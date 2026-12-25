// SPDX-License-Identifier: Apache-2.0
package core

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"fmt"
)

const (
	LifeRatchetLabel = "bubble ratchet"
	LifeKeyBytes     = 32
	LifeNonceBytes   = 12
	LifeTagBytes     = 16
	LifeMaxEpoch     = 100000
)

// LifeError reports a Bubble life-policy or seal refusal.
type LifeError struct{ Message string }

func (e *LifeError) Error() string { return e.Message }

func lifeErr(format string, args ...any) error {
	return &LifeError{Message: fmt.Sprintf(format, args...)}
}

func checkLifeKey(key []byte) error {
	if len(key) != LifeKeyBytes {
		return lifeErr("Key must be %d bytes", LifeKeyBytes)
	}
	return nil
}

// Ratchet advances the key for epoch >= 2.
func Ratchet(dek []byte, epoch int) ([]byte, error) {
	if err := checkLifeKey(dek); err != nil {
		return nil, err
	}
	if epoch < 2 {
		return nil, lifeErr("epoch must be an integer >= 2 for ratchet")
	}
	if epoch > LifeMaxEpoch {
		return nil, lifeErr("epoch exceeds the supported maximum")
	}
	info := append([]byte(LifeRatchetLabel), Uint64BE(uint64(epoch))...)
	return hkdf.Key(sha256.New, dek, nil, string(info), LifeKeyBytes)
}

// KeyAt returns the epoch key for epoch >= 1.
func KeyAt(seed []byte, epoch int) ([]byte, error) {
	if err := checkLifeKey(seed); err != nil {
		return nil, err
	}
	if epoch < 1 {
		return nil, lifeErr("epoch must be an integer >= 1 for key_at")
	}
	if epoch > LifeMaxEpoch {
		return nil, lifeErr("epoch exceeds the supported maximum")
	}
	key := append([]byte(nil), seed...)
	if epoch == 1 {
		return key, nil
	}
	for e := 2; e <= epoch; e++ {
		var err error
		key, err = Ratchet(key, e)
		if err != nil {
			return nil, err
		}
	}
	return key, nil
}

func makeAAD(epoch int, habitat []byte) ([]byte, error) {
	if epoch < 1 || epoch > LifeMaxEpoch {
		return nil, lifeErr("epoch must be an integer in [1, MAX_EPOCH] for AAD")
	}
	if len(habitat) > 0xffffffff {
		return nil, lifeErr("habitat is too long for AAD")
	}
	out := make([]byte, 0, 12+len(habitat))
	out = append(out, Uint64BE(uint64(epoch))...)
	out = append(out, Uint32BE(uint32(len(habitat)))...)
	out = append(out, habitat...)
	return out, nil
}

// Seal encrypts plaintext as nonce(12) || ciphertext || tag(16).
func Seal(key, plaintext []byte, epoch int, habitat []byte) ([]byte, error) {
	if err := checkLifeKey(key); err != nil {
		return nil, err
	}
	aad, err := makeAAD(epoch, habitat)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, lifeErr("%v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, lifeErr("%v", err)
	}
	nonce, err := RandomBytes(LifeNonceBytes)
	if err != nil {
		return nil, lifeErr("%v", err)
	}
	ct := gcm.Seal(nil, nonce, plaintext, aad)
	return append(nonce, ct...), nil
}

// Open decrypts a seal blob for epoch and habitat.
func Open(key, blob []byte, epoch int, habitat []byte) ([]byte, error) {
	if err := checkLifeKey(key); err != nil {
		return nil, err
	}
	if len(blob) < LifeNonceBytes+LifeTagBytes {
		return nil, lifeErr("blob is too short")
	}
	aad, err := makeAAD(epoch, habitat)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, lifeErr("decryption failed")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, lifeErr("decryption failed")
	}
	nonce := blob[:LifeNonceBytes]
	ct := blob[LifeNonceBytes:]
	pt, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, lifeErr("decryption failed")
	}
	return pt, nil
}

// LifePolicy is the Python reference's death/dormancy policy.
type LifePolicy struct {
	Name             string
	StaleAfterDays   int
	DestroyAfterDays *int
	RetainsPast      bool
}

// MakePolicy validates a policy.
func MakePolicy(policy LifePolicy) (LifePolicy, error) {
	if policy.Name != "death" && policy.Name != "dormancy" {
		return LifePolicy{}, lifeErr("unknown policy")
	}
	if policy.StaleAfterDays < 0 {
		return LifePolicy{}, lifeErr("stale_after_days must be a non-negative integer")
	}
	if policy.DestroyAfterDays != nil {
		if *policy.DestroyAfterDays < 0 {
			return LifePolicy{}, lifeErr("destroy_after_days must be a non-negative integer")
		}
		if *policy.DestroyAfterDays < policy.StaleAfterDays {
			return LifePolicy{}, lifeErr("destroy_after_days must be >= stale_after_days")
		}
	} else if policy.Name == "dormancy" {
		return LifePolicy{}, lifeErr("dormancy requires destroy_after_days")
	}
	if policy.Name == "death" && policy.RetainsPast {
		return LifePolicy{}, lifeErr("death policy cannot retain past epochs")
	}
	return policy, nil
}

// DeathPolicy builds a death policy (stale_after_days default 2).
func DeathPolicy(staleAfterDays int) (LifePolicy, error) {
	if staleAfterDays < 0 {
		return LifePolicy{}, lifeErr("stale_after_days must be a non-negative integer")
	}
	destroy := staleAfterDays
	return MakePolicy(LifePolicy{Name: "death", StaleAfterDays: staleAfterDays, DestroyAfterDays: &destroy, RetainsPast: false})
}

// DormancyPolicy builds a dormancy policy.
func DormancyPolicy(staleAfterDays, destroyAfterDays int) (LifePolicy, error) {
	if staleAfterDays < 0 || destroyAfterDays < 0 {
		return LifePolicy{}, lifeErr("day counts must be non-negative")
	}
	if destroyAfterDays < staleAfterDays {
		return LifePolicy{}, lifeErr("destroy_after_days must be >= stale_after_days")
	}
	destroy := destroyAfterDays
	return MakePolicy(LifePolicy{Name: "dormancy", StaleAfterDays: staleAfterDays, DestroyAfterDays: &destroy, RetainsPast: true})
}

// LifeHealth returns alive, starving or dead.
func LifeHealth(policy LifePolicy, daysIdle int) (string, error) {
	if daysIdle < 0 {
		return "", lifeErr("days_idle cannot be negative")
	}
	switch policy.Name {
	case "death":
		if daysIdle <= policy.StaleAfterDays {
			return "alive", nil
		}
		return "dead", nil
	case "dormancy":
		if daysIdle <= policy.StaleAfterDays {
			return "alive", nil
		}
		if policy.DestroyAfterDays == nil {
			return "", lifeErr("dormancy requires destroy_after_days")
		}
		if daysIdle <= *policy.DestroyAfterDays {
			return "starving", nil
		}
		return "dead", nil
	default:
		return "", lifeErr("unknown policy")
	}
}

// LifeOpenable reports whether a blob at blobEpoch remains openable.
func LifeOpenable(policy LifePolicy, blobEpoch, currentEpoch, daysIdle int) (bool, error) {
	if blobEpoch < 1 || blobEpoch > LifeMaxEpoch || currentEpoch < 1 || currentEpoch > LifeMaxEpoch {
		return false, lifeErr("epoch arguments must be integers in [1, MAX_EPOCH]")
	}
	if blobEpoch > currentEpoch {
		return false, nil
	}
	state, err := LifeHealth(policy, daysIdle)
	if err != nil {
		return false, err
	}
	if state == "dead" {
		return false, nil
	}
	if policy.Name == "death" {
		return blobEpoch == currentEpoch, nil
	}
	if policy.Name == "dormancy" {
		if policy.DestroyAfterDays == nil {
			return false, nil
		}
		return currentEpoch-blobEpoch <= *policy.DestroyAfterDays, nil
	}
	return false, lifeErr("unknown policy")
}

// Advance returns the next epoch, refusing past MAX_EPOCH.
func Advance(currentEpoch int) (int, error) {
	if currentEpoch < 1 {
		return 0, lifeErr("current_epoch must be a positive integer")
	}
	if currentEpoch >= LifeMaxEpoch {
		return 0, lifeErr("current_epoch cannot advance past MAX_EPOCH")
	}
	return currentEpoch + 1, nil
}
