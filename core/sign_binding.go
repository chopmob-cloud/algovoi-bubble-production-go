// SPDX-License-Identifier: Apache-2.0
package core

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"regexp"
	"strconv"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

var suiteIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// Ed25519PublicKey is a 32-byte Ed25519 public key.
type Ed25519PublicKey struct{ raw [32]byte }

// Ed25519PrivateKey retains the 32-byte seed as its private bytes.
type Ed25519PrivateKey struct {
	seed [32]byte
	pub  Ed25519PublicKey
}

// Ed25519PublicKeyFromBytes constructs a public key.
func Ed25519PublicKeyFromBytes(b []byte) (Ed25519PublicKey, error) {
	var out Ed25519PublicKey
	if len(b) != 32 {
		return out, fmt.Errorf("Ed25519 public key must be 32 bytes")
	}
	copy(out.raw[:], b)
	return out, nil
}

// PublicBytesRaw returns a copy of the public key bytes.
func (k Ed25519PublicKey) PublicBytesRaw() []byte { return append([]byte(nil), k.raw[:]...) }

// Verify checks a signature over message.
func (k Ed25519PublicKey) Verify(sig, message []byte) bool {
	if len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(k.raw[:]), message, sig)
}

// Ed25519Generate makes a random Ed25519 key.
func Ed25519Generate() (Ed25519PrivateKey, error) {
	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return Ed25519PrivateKey{}, err
	}
	return Ed25519FromSeed(seed[:])
}

// Ed25519FromPrivateBytes constructs from a 32-byte seed.
func Ed25519FromPrivateBytes(seed []byte) (Ed25519PrivateKey, error) {
	if len(seed) != 32 {
		return Ed25519PrivateKey{}, fmt.Errorf("Ed25519 private key must be 32 bytes")
	}
	return Ed25519FromSeed(seed)
}

// Ed25519FromSeed constructs from a 32-byte seed.
func Ed25519FromSeed(seed []byte) (Ed25519PrivateKey, error) {
	if len(seed) != 32 {
		return Ed25519PrivateKey{}, fmt.Errorf("Ed25519 private key must be 32 bytes")
	}
	var out Ed25519PrivateKey
	copy(out.seed[:], seed)
	pub := ed25519.NewKeyFromSeed(out.seed[:]).Public().(ed25519.PublicKey)
	copy(out.pub.raw[:], pub)
	return out, nil
}

// PublicKey returns the public half.
func (k Ed25519PrivateKey) PublicKey() Ed25519PublicKey { return k.pub }

// PrivateBytesRaw returns a copy of the seed.
func (k Ed25519PrivateKey) PrivateBytesRaw() []byte { return append([]byte(nil), k.seed[:]...) }

// Sign returns the raw 64-byte Ed25519 signature.
func (k Ed25519PrivateKey) Sign(message []byte) []byte {
	return ed25519.Sign(ed25519.NewKeyFromSeed(k.seed[:]), message)
}

// MLDSA65PublicKey is a 1952-byte ML-DSA-65 public key.
type MLDSA65PublicKey struct{ pub *mldsa65.PublicKey }

// MLDSA65PrivateKey retains seed and expanded private key.
type MLDSA65PrivateKey struct {
	sk   *mldsa65.PrivateKey
	pub  MLDSA65PublicKey
	seed [32]byte
}

// MLDSA65PublicKeyFromBytes constructs a public key.
func MLDSA65PublicKeyFromBytes(b []byte) (MLDSA65PublicKey, error) {
	if len(b) != mldsa65.PublicKeySize {
		return MLDSA65PublicKey{}, fmt.Errorf("ML-DSA-65 public key must be 1952 bytes")
	}
	var pk mldsa65.PublicKey
	if err := pk.UnmarshalBinary(b); err != nil {
		return MLDSA65PublicKey{}, fmt.Errorf("invalid ML-DSA-65 public key: %v", err)
	}
	return MLDSA65PublicKey{pub: &pk}, nil
}

// PublicBytesRaw returns the 1952-byte public key.
func (k MLDSA65PublicKey) PublicBytesRaw() []byte {
	if k.pub == nil {
		return nil
	}
	b, err := k.pub.MarshalBinary()
	if err != nil {
		return nil
	}
	return b
}

// Verify checks a 3309-byte ML-DSA-65 signature.
func (k MLDSA65PublicKey) Verify(sig, message []byte) bool {
	if k.pub == nil || len(sig) != mldsa65.SignatureSize {
		return false
	}
	return mldsa65.Verify(k.pub, message, nil, sig)
}

// MLDSA65Generate makes a random key retaining its 32-byte seed.
func MLDSA65Generate() (MLDSA65PrivateKey, error) {
	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return MLDSA65PrivateKey{}, err
	}
	return MLDSA65FromSeed(seed[:])
}

// MLDSA65FromSeed builds the key from a 32-byte seed.
func MLDSA65FromSeed(seed []byte) (MLDSA65PrivateKey, error) {
	if len(seed) != 32 {
		return MLDSA65PrivateKey{}, fmt.Errorf("ML-DSA-65 seed must be exactly 32 bytes")
	}
	var s [32]byte
	copy(s[:], seed)
	pk, sk := mldsa65.NewKeyFromSeed(&s)
	return MLDSA65PrivateKey{sk: sk, pub: MLDSA65PublicKey{pub: pk}, seed: s}, nil
}

// PublicKey returns the public half.
func (k MLDSA65PrivateKey) PublicKey() MLDSA65PublicKey { return k.pub }

// PrivateBytesRaw returns the 32-byte seed.
func (k MLDSA65PrivateKey) PrivateBytesRaw() []byte { return append([]byte(nil), k.seed[:]...) }

// Sign returns a 3309-byte ML-DSA-65 signature.
func (k MLDSA65PrivateKey) Sign(message []byte) []byte {
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(k.sk, message, nil, true, sig); err != nil {
		return nil
	}
	return sig
}

// PQCKeyFromSeed constructs an ML-DSA-65 private key from a seed.
func PQCKeyFromSeed(seed []byte) (MLDSA65PrivateKey, error) { return MLDSA65FromSeed(seed) }

// ContextString returns bubble-sig-v1|suite|era=N.
func ContextString(suiteID string, era int) (string, error) {
	if !suiteIDRe.MatchString(suiteID) {
		return "", fmt.Errorf("suite_id is not a valid token (allowed: [A-Za-z0-9._-], 1-64 chars; separators are not permitted inside fields)")
	}
	if era < 0 {
		return "", fmt.Errorf("era must be a non-negative int")
	}
	return "bubble-sig-v1|" + suiteID + "|era=" + strconv.Itoa(era), nil
}

// ContextMessage returns context bytes || sha256(payload).
func ContextMessage(suiteID string, era int, payload []byte) ([]byte, error) {
	ctx, err := ContextString(suiteID, era)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(payload)
	return ConcatBytes([]byte(ctx), sum[:]), nil
}

// Verify checks one signature over the context message.
func Verify(publicKey any, signature []byte, suiteID string, era int, payload []byte) bool {
	msg, err := ContextMessage(suiteID, era, payload)
	if err != nil {
		return false
	}
	switch k := publicKey.(type) {
	case Ed25519PublicKey:
		return k.Verify(signature, msg)
	case *Ed25519PublicKey:
		return k != nil && k.Verify(signature, msg)
	case MLDSA65PublicKey:
		return k.Verify(signature, msg)
	case *MLDSA65PublicKey:
		return k != nil && k.Verify(signature, msg)
	default:
		return false
	}
}

// SignatureBundle carries the two signature halves.
type SignatureBundle struct {
	ClassicalSig []byte
	PQCSig       []byte
}

// Verify checks both halves with distinct keys.
func (b SignatureBundle) Verify(classicalPub, pqcPub any, suiteID string, era int, payload []byte) bool {
	if b.ClassicalSig == nil || b.PQCSig == nil {
		return false
	}
	left, err := publicBytes(classicalPub)
	if err != nil {
		return false
	}
	right, err := publicBytes(pqcPub)
	if err != nil {
		return false
	}
	if ConstantTimeEqual(left, right) {
		return false
	}
	return Verify(classicalPub, b.ClassicalSig, suiteID, era, payload) &&
		Verify(pqcPub, b.PQCSig, suiteID, era, payload)
}

func publicBytes(key any) ([]byte, error) {
	switch k := key.(type) {
	case Ed25519PublicKey:
		return k.PublicBytesRaw(), nil
	case *Ed25519PublicKey:
		if k == nil {
			return nil, fmt.Errorf("nil public key")
		}
		return k.PublicBytesRaw(), nil
	case MLDSA65PublicKey:
		return k.PublicBytesRaw(), nil
	case *MLDSA65PublicKey:
		if k == nil {
			return nil, fmt.Errorf("nil public key")
		}
		return k.PublicBytesRaw(), nil
	default:
		return nil, fmt.Errorf("public key must expose publicBytesRaw()")
	}
}

// SigningHalf is implemented by software and HSM signing keys.
type SigningHalf interface {
	PublicKeyBytes() []byte
	Sign(message []byte) ([]byte, error)
}

// SoftwareSigningHalf adapts an Ed25519 or ML-DSA-65 private key.
type SoftwareSigningHalf struct {
	classical *Ed25519PrivateKey
	pqc       *MLDSA65PrivateKey
}

func NewSoftwareSigningHalf(privateKey any) (SoftwareSigningHalf, error) {
	switch k := privateKey.(type) {
	case Ed25519PrivateKey:
		return SoftwareSigningHalf{classical: &k}, nil
	case Ed25519PrivateKeyAlias:
		return NewSoftwareSigningHalf(k.Key)
	case MLDSA65PrivateKey:
		return SoftwareSigningHalf{pqc: &k}, nil
	default:
		return SoftwareSigningHalf{}, fmt.Errorf("private_key must be an Ed25519 or ML-DSA-65 private key object")
	}
}

// Ed25519PrivateKeyAlias accommodates callers passing a typed wrapper.
type Ed25519PrivateKeyAlias struct{ Key Ed25519PrivateKey }

func (h SoftwareSigningHalf) PublicKeyBytes() []byte {
	if h.classical != nil {
		return h.classical.PublicKey().PublicBytesRaw()
	}
	if h.pqc != nil {
		return h.pqc.PublicKey().PublicBytesRaw()
	}
	return nil
}

func (h SoftwareSigningHalf) Sign(message []byte) ([]byte, error) {
	if len(message) == 0 {
		// Empty messages are valid; only nil message is ambiguous in Go. Keep.
	}
	if h.classical != nil {
		return h.classical.Sign(message), nil
	}
	if h.pqc != nil {
		sig := h.pqc.Sign(message)
		if sig == nil {
			return nil, fmt.Errorf("ML-DSA-65 signing failed")
		}
		return sig, nil
	}
	return nil, fmt.Errorf("empty signing half")
}

// HsmSigningHalf wraps a caller-supplied signing half.
type HsmSigningHalf struct{ key SigningHalf }

func NewHsmSigningHalf(key SigningHalf) (HsmSigningHalf, error) {
	if key == nil {
		return HsmSigningHalf{}, fmt.Errorf("hsm_key must expose publicKeyBytes() and sign()")
	}
	return HsmSigningHalf{key: key}, nil
}

func (h HsmSigningHalf) PublicKeyBytes() []byte              { return h.key.PublicKeyBytes() }
func (h HsmSigningHalf) Sign(message []byte) ([]byte, error) { return h.key.Sign(message) }

// BundleFromHalves signs with two distinct signing halves.
func BundleFromHalves(classicalHalf, pqcHalf SigningHalf, suiteID string, era int, payload []byte) (SignatureBundle, error) {
	if classicalHalf == nil || pqcHalf == nil {
		return SignatureBundle{}, fmt.Errorf("classical_half and pqc_half must be SigningHalf values")
	}
	classicalPub := classicalHalf.PublicKeyBytes()
	pqcPub := pqcHalf.PublicKeyBytes()
	if len(classicalPub) == 0 || len(pqcPub) == 0 {
		return SignatureBundle{}, fmt.Errorf("signing half publicKeyBytes() must return non-empty bytes")
	}
	if ConstantTimeEqual(classicalPub, pqcPub) {
		return SignatureBundle{}, fmt.Errorf("classical and PQC keys must be distinct: one key cannot occupy both roles")
	}
	msg, err := ContextMessage(suiteID, era, payload)
	if err != nil {
		return SignatureBundle{}, err
	}
	csig, err := classicalHalf.Sign(msg)
	if err != nil {
		return SignatureBundle{}, err
	}
	qsig, err := pqcHalf.Sign(msg)
	if err != nil {
		return SignatureBundle{}, err
	}
	return SignatureBundle{ClassicalSig: csig, PQCSig: qsig}, nil
}

// BundleFor signs using software keys.
func BundleFor(classicalKey Ed25519PrivateKey, pqcKey MLDSA65PrivateKey, suiteID string, era int, payload []byte) (SignatureBundle, error) {
	ch, err := NewSoftwareSigningHalf(classicalKey)
	if err != nil {
		return SignatureBundle{}, err
	}
	qh, err := NewSoftwareSigningHalf(pqcKey)
	if err != nil {
		return SignatureBundle{}, err
	}
	return BundleFromHalves(ch, qh, suiteID, era, payload)
}
