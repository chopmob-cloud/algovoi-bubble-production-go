// SPDX-License-Identifier: Apache-2.0
package core

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

const (
	EraVerifyFormat = "bubble-era-seal-v1"
	EraDemoEra      = 7
)

var (
	EraDemoVaultKey = func() []byte {
		sum := sha256.Sum256([]byte("bubble-era-verify-demo-vault-key"))
		return sum[:]
	}()
	EraDemoMessage = []byte("this message is sealed under era 7 and dies when era 7 is shredded")
	EraDemoHabitat = func() []byte {
		d, err := MakeHabitatDigestEvm(11155111, "sepolia")
		if err != nil {
			panic(err)
		}
		return d
	}()
)

// EraVerifyError reports a seal record or vault-key refusal.
type EraVerifyError struct{ Message string }

func (e *EraVerifyError) Error() string { return e.Message }

func eraVerifyErr(format string, args ...any) error {
	return &EraVerifyError{Message: fmt.Sprintf(format, args...)}
}

func isHexEven(value any, length int) (string, bool) {
	s, ok := value.(string)
	if !ok || s == "" || len(s)%2 != 0 {
		return "", false
	}
	if length != 0 && len(s) != length {
		return "", false
	}
	for _, ch := range []byte(s) {
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')) {
			return "", false
		}
	}
	return s, true
}

func checkEraValue(name string, value any) (int, error) {
	n, ok := intFromAny(value)
	if !ok {
		return 0, eraVerifyErr("%s must be an integer", name)
	}
	if n < 1 || n > LifeMaxEpoch {
		return 0, eraVerifyErr("%s must be in [1, %d]", name, LifeMaxEpoch)
	}
	return n, nil
}

func decodeBase64Strict(text string) ([]byte, error) {
	if text == "" || len(text)%4 != 0 {
		return nil, eraVerifyErr("blob must be valid base64")
	}
	for _, c := range []byte(text) {
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=') {
			return nil, eraVerifyErr("blob must be valid base64")
		}
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(text)
	if err != nil || base64.StdEncoding.EncodeToString(raw) != text {
		return nil, eraVerifyErr("blob must be valid base64")
	}
	return raw, nil
}

// ParsedRecord is a validated seal record.
type ParsedRecord struct {
	Era      int
	Epoch    int
	Habitat  []byte
	Blob     []byte
	Expected string
}

// ParseRecord validates a seal record map.
func ParseRecord(record any) (*ParsedRecord, error) {
	obj, ok := record.(map[string]any)
	if !ok || obj == nil {
		return nil, eraVerifyErr("seal record must be a JSON object")
	}
	fmtVal, ok := obj["format"].(string)
	if !ok || fmtVal != EraVerifyFormat {
		return nil, eraVerifyErr("unsupported seal format: %v", obj["format"])
	}
	era, err := checkEraValue("era", obj["era"])
	if err != nil {
		return nil, err
	}
	epoch, err := checkEraValue("epoch", obj["epoch"])
	if err != nil {
		return nil, err
	}
	habitatHex, ok := isHexEven(obj["habitat"], 0)
	if !ok {
		return nil, eraVerifyErr("habitat must be an even-length hex string")
	}
	habitat, err := hex.DecodeString(habitatHex)
	if err != nil {
		return nil, eraVerifyErr("habitat must be an even-length hex string")
	}
	blobText, ok := obj["blob"].(string)
	if !ok || blobText == "" {
		return nil, eraVerifyErr("blob must be a non-empty base64 string")
	}
	blob, err := decodeBase64Strict(blobText)
	if err != nil {
		return nil, err
	}
	if len(blob) < LifeNonceBytes+LifeTagBytes {
		return nil, eraVerifyErr("blob is too short")
	}
	expected, ok := isHexEven(obj["plaintext_sha256"], 64)
	if !ok {
		return nil, eraVerifyErr("plaintext_sha256 must be 64 hex characters")
	}
	return &ParsedRecord{Era: era, Epoch: epoch, Habitat: habitat, Blob: blob, Expected: strings.ToLower(expected)}, nil
}

func vaultKeyOrThrow(value []byte) error {
	if len(value) != 32 {
		return eraVerifyErr("vault key must be exactly 32 bytes")
	}
	return nil
}

// VerifyResult is the status of a seal verification.
type VerifyResult struct {
	Status string
	Reason string
	Era    int
}

// VerifySeal attempts to open a seal from the store.
func VerifySeal(record any, storeRoot string, vaultKey []byte, window int) (VerifyResult, error) {
	if vaultKey == nil {
		vaultKey = EraDemoVaultKey
	}
	if err := vaultKeyOrThrow(vaultKey); err != nil {
		return VerifyResult{}, err
	}
	if window == 0 {
		window = 1
	}
	parsed, err := ParseRecord(record)
	if err != nil {
		return VerifyResult{}, err
	}
	store, err := NewEpochStore(storeRoot, window)
	if err != nil {
		return VerifyResult{}, err
	}
	current := int64(parsed.Epoch)
	key, err := store.Get(int64(parsed.Era), vaultKey, &current)
	if err != nil {
		if _, ok := err.(*StoreError); ok {
			return VerifyResult{Status: "REFUSED", Reason: err.Error(), Era: parsed.Era}, nil
		}
		return VerifyResult{}, err
	}
	plain, err := Open(key, parsed.Blob, parsed.Epoch, parsed.Habitat)
	if err != nil {
		if _, ok := err.(*LifeError); ok {
			return VerifyResult{Status: "REFUSED", Reason: err.Error(), Era: parsed.Era}, nil
		}
		return VerifyResult{}, err
	}
	sum := sha256.Sum256(plain)
	actual := BytesToHex(sum[:])
	if actual != parsed.Expected {
		return VerifyResult{Status: "REFUSED", Reason: "plaintext digest mismatch", Era: parsed.Era}, nil
	}
	return VerifyResult{Status: "OPENED", Reason: "era key present and message recovered", Era: parsed.Era}, nil
}

// ShredEra prunes the store so era is destroyed.
func ShredEra(storeRoot string, era int, vaultKey []byte, window int) ([]uint64, error) {
	if era < 1 || era > LifeMaxEpoch {
		return nil, eraVerifyErr("era must be in [1, %d]", LifeMaxEpoch)
	}
	if vaultKey == nil {
		vaultKey = EraDemoVaultKey
	}
	if err := vaultKeyOrThrow(vaultKey); err != nil {
		return nil, err
	}
	if window == 0 {
		window = 1
	}
	store, err := NewEpochStore(storeRoot, window)
	if err != nil {
		return nil, err
	}
	return store.Prune(int64(era+window+1), vaultKey)
}

// SealRecord builds a seal record map.
func MakeDemoSeal(storeRoot string, era int, message, vaultKey []byte) (map[string]any, error) {
	if era == 0 {
		era = EraDemoEra
	}
	if era < 1 || era > LifeMaxEpoch {
		return nil, eraVerifyErr("era must be in [1, %d]", LifeMaxEpoch)
	}
	if message == nil {
		message = EraDemoMessage
	}
	if len(message) == 0 {
		return nil, eraVerifyErr("message must be non-empty bytes")
	}
	if vaultKey == nil {
		vaultKey = EraDemoVaultKey
	}
	if err := vaultKeyOrThrow(vaultKey); err != nil {
		return nil, err
	}
	store, err := NewEpochStore(storeRoot, 1)
	if err != nil {
		return nil, eraVerifyErr("%v", err)
	}
	key, err := store.Create(int64(era), vaultKey)
	if err != nil {
		return nil, eraVerifyErr("%v", err)
	}
	blob, err := Seal(key, message, era, EraDemoHabitat)
	if err != nil {
		return nil, eraVerifyErr("%v", err)
	}
	sum := sha256.Sum256(message)
	return map[string]any{
		"format":           EraVerifyFormat,
		"era":              era,
		"epoch":            era,
		"habitat":          BytesToHex(EraDemoHabitat),
		"blob":             base64.StdEncoding.EncodeToString(blob),
		"plaintext_sha256": BytesToHex(sum[:]),
	}, nil
}

// DemoResult captures the four lifecycle checks.
type DemoResult struct {
	Record    map[string]any
	Before    VerifyResult
	Destroyed []uint64
	After     VerifyResult
	Checks    [][2]any
}

// RunDemo runs the ERA lifecycle demo.
func RunDemo(storeRoot string) (*DemoResult, error) {
	record, err := MakeDemoSeal(storeRoot, EraDemoEra, nil, nil)
	if err != nil {
		return nil, err
	}
	before, err := VerifySeal(record, storeRoot, nil, 0)
	if err != nil {
		return nil, err
	}
	recordEra, _ := intFromAny(record["era"])
	destroyed, err := ShredEra(storeRoot, recordEra, nil, 0)
	if err != nil {
		return nil, err
	}
	after, err := VerifySeal(record, storeRoot, nil, 0)
	if err != nil {
		return nil, err
	}
	listed := false
	for _, e := range destroyed {
		if int(e) == recordEra {
			listed = true
		}
	}
	checks := [][2]any{
		{"message opened before shred", before.Status == "OPENED"},
		{"era listed as destroyed", listed},
		{"message refused after shred", after.Status == "REFUSED"},
		{"refusal names the destroyed era", strings.Contains(strings.ToLower(after.Reason), "destroyed")},
	}
	return &DemoResult{Record: record, Before: before, Destroyed: destroyed, After: after, Checks: checks}, nil
}

// LoadVaultKey reads a 64-hex vault key file.
func LoadVaultKey(filePath string) ([]byte, error) {
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return nil, eraVerifyErr("vault key file must contain exactly 64 hex characters")
	}
	text := strings.TrimSpace(string(raw))
	if len(text) != 64 {
		return nil, eraVerifyErr("vault key file must contain exactly 64 hex characters")
	}
	if _, ok := isHexEven(text, 64); !ok {
		return nil, eraVerifyErr("vault key file must contain exactly 64 hex characters")
	}
	out, err := hex.DecodeString(text)
	if err != nil {
		return nil, eraVerifyErr("vault key file must contain exactly 64 hex characters")
	}
	return out, nil
}
