// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"crypto/sha256"
	"fmt"
	"os"
	"runtime"

	"github.com/chopmob-cloud/algovoi-bubble-production-go/core"
)

// ProductionSuite is the hybrid-signature suite for the production overlays.
const ProductionSuite = "bubble-production-v1"

var pcStatementKeys = map[string]bool{
	"payload":             true,
	"suite_id":            true,
	"era":                 true,
	"classical_signature": true,
	"pqc_signature":       true,
}

// CryptoError is a hybrid-key or statement refusal.
type CryptoError struct{ Message string }

func (e *CryptoError) Error() string { return e.Message }

// CryptoUnavailableError reports unavailable cryptographic material.
type CryptoUnavailableError struct{ Message string }

func (e *CryptoUnavailableError) Error() string { return e.Message }

func (e *CryptoUnavailableError) Unwrap() error { return &CryptoError{Message: e.Message} }

// HybridPublicKey is an Ed25519 + ML-DSA-65 public key pair.
type HybridPublicKey struct {
	Classical []byte
	PQC       []byte
}

// NewHybridPublicKey validates and copies raw public key bytes.
func NewHybridPublicKey(classical, pqc []byte) (*HybridPublicKey, error) {
	if len(classical) != 32 {
		return nil, &CryptoError{Message: "classical public key must be 32 bytes"}
	}
	if len(pqc) != 1952 {
		return nil, &CryptoError{Message: "ML-DSA-65 public key must be 1952 bytes"}
	}
	return &HybridPublicKey{
		Classical: append([]byte(nil), classical...),
		PQC:       append([]byte(nil), pqc...),
	}, nil
}

// ToDict returns the hex mapping shape used by fixtures and statements.
func (k *HybridPublicKey) ToDict() map[string]any {
	return map[string]any{
		"classical": core.BytesToHex(k.Classical),
		"pqc":       core.BytesToHex(k.PQC),
	}
}

// HybridPublicKeyFromDict parses {classical, pqc} hex mapping.
func HybridPublicKeyFromDict(value any) (*HybridPublicKey, error) {
	m, ok := bpAsMap(value)
	if !ok || m == nil {
		return nil, &CryptoError{Message: "public key mapping must have classical and pqc"}
	}
	if len(m) != 2 {
		return nil, &CryptoError{Message: "public key mapping must have classical and pqc"}
	}
	_, hasClassical := m["classical"]
	_, hasPQC := m["pqc"]
	if !hasClassical || !hasPQC {
		return nil, &CryptoError{Message: "public key mapping must have classical and pqc"}
	}
	classical, okClassical := m["classical"].(string)
	pqc, okPQC := m["pqc"].(string)
	if !okClassical || !okPQC {
		return nil, &CryptoError{Message: "malformed public key hex"}
	}
	classicalBytes, err := core.HexToBytes(classical)
	if err != nil {
		return nil, &CryptoError{Message: "malformed public key hex"}
	}
	pqcBytes, err := core.HexToBytes(pqc)
	if err != nil {
		return nil, &CryptoError{Message: "malformed public key hex"}
	}
	key, err := NewHybridPublicKey(classicalBytes, pqcBytes)
	if err != nil {
		return nil, &CryptoError{Message: "malformed public key hex"}
	}
	return key, nil
}

// HybridKeyPair holds the Ed25519 and ML-DSA-65 private keys.
type HybridKeyPair struct {
	ClassicalKey core.Ed25519PrivateKey
	PQCKey       core.MLDSA65PrivateKey
	public       *HybridPublicKey
}

// Public returns the hybrid public key.
func (k *HybridKeyPair) Public() *HybridPublicKey {
	if k == nil {
		return nil
	}
	return k.public
}

// NewHybridKeyPair builds a key pair from existing private keys.
func NewHybridKeyPair(classical core.Ed25519PrivateKey, pqc core.MLDSA65PrivateKey) (*HybridKeyPair, error) {
	pub, err := NewHybridPublicKey(
		classical.PublicKey().PublicBytesRaw(),
		pqc.PublicKey().PublicBytesRaw(),
	)
	if err != nil {
		return nil, err
	}
	return &HybridKeyPair{ClassicalKey: classical, PQCKey: pqc, public: pub}, nil
}

// GenerateHybridKeyPair creates fresh random keys.
func GenerateHybridKeyPair() (*HybridKeyPair, error) {
	classical, err := core.Ed25519Generate()
	if err != nil {
		return nil, &CryptoUnavailableError{Message: "classical key generation failed"}
	}
	pqc, err := core.MLDSA65Generate()
	if err != nil {
		return nil, &CryptoUnavailableError{Message: "PQC key generation failed"}
	}
	return NewHybridKeyPair(classical, pqc)
}

// HybridKeyPairFromPrivateSeeds derives keys from 32-byte seeds.
func HybridKeyPairFromPrivateSeeds(classicalSeed, pqcSeed []byte) (*HybridKeyPair, error) {
	if len(classicalSeed) != 32 {
		return nil, &CryptoError{Message: "classical seed must be 32 bytes"}
	}
	if len(pqcSeed) != 32 {
		return nil, &CryptoError{Message: "PQC seed must be 32 bytes"}
	}
	classical, err := core.Ed25519FromPrivateBytes(classicalSeed)
	if err != nil {
		return nil, &CryptoError{Message: "classical seed must be 32 bytes"}
	}
	pqc, err := core.PQCKeyFromSeed(pqcSeed)
	if err != nil {
		return nil, &CryptoError{Message: "PQC seed must be 32 bytes"}
	}
	return NewHybridKeyPair(classical, pqc)
}

// SignedStatement is the hybrid-signed statement mapping shape.
type SignedStatement = map[string]any

// SignOptions configures SignPayload.
type SignOptions struct {
	Era     int
	SuiteID string
}

// VerifyOptions configures VerifySignedStatement.
type VerifyOptions struct {
	ExpectedSuite string
	ExpectedEra   int
}

func pcCanonicalPayload(payload map[string]any) ([]byte, error) {
	if payload == nil {
		return nil, &CryptoError{Message: "statement payload must be a dict"}
	}
	return core.CanonicalBytes(payload)
}

// SignPayload signs a payload with a hybrid key pair.
func SignPayload(keypair *HybridKeyPair, payload map[string]any, options SignOptions) (SignedStatement, error) {
	suiteID := options.SuiteID
	if suiteID == "" {
		suiteID = ProductionSuite
	}
	if keypair == nil || keypair.public == nil {
		return nil, &CryptoError{Message: "signer must be a HybridKeyPair"}
	}
	encoded, err := pcCanonicalPayload(payload)
	if err != nil {
		return nil, err
	}
	bundle, err := core.BundleFor(keypair.ClassicalKey, keypair.PQCKey, suiteID, options.Era, encoded)
	if err != nil {
		return nil, err
	}
	return SignedStatement{
		"payload":             payload,
		"suite_id":            suiteID,
		"era":                 options.Era,
		"classical_signature": core.BytesToHex(bundle.ClassicalSig),
		"pqc_signature":       core.BytesToHex(bundle.PQCSig),
	}, nil
}

// VerifySignedStatement verifies a hybrid-signed statement, failing closed.
func VerifySignedStatement(statement any, publicKey any, options VerifyOptions) (result bool) {
	defer func() {
		if recover() != nil {
			result = false
		}
	}()
	expectedSuite := options.ExpectedSuite
	if expectedSuite == "" {
		expectedSuite = ProductionSuite
	}
	expectedEra := options.ExpectedEra
	stmt, ok := bpAsMap(statement)
	if !ok || stmt == nil {
		return false
	}
	if len(stmt) != len(pcStatementKeys) {
		return false
	}
	for key := range stmt {
		if !pcStatementKeys[key] {
			return false
		}
	}
	pub, ok := publicKey.(*HybridPublicKey)
	if !ok || pub == nil {
		return false
	}
	suiteVal, ok := stmt["suite_id"].(string)
	if !ok || suiteVal != expectedSuite {
		return false
	}
	if expectedEra < 0 {
		return false
	}
	stmtEra, ok := bpIntFromAny(stmt["era"])
	if !ok || stmtEra != expectedEra {
		return false
	}
	payload, ok := bpAsMap(stmt["payload"])
	if !ok || payload == nil {
		return false
	}
	encoded, err := pcCanonicalPayload(payload)
	if err != nil {
		return false
	}
	classicalText, ok := stmt["classical_signature"].(string)
	if !ok {
		return false
	}
	pqcText, ok := stmt["pqc_signature"].(string)
	if !ok {
		return false
	}
	classicalSig, err := core.HexToBytes(classicalText)
	if err != nil || len(classicalSig) == 0 {
		return false
	}
	pqcSig, err := core.HexToBytes(pqcText)
	if err != nil || len(pqcSig) == 0 {
		return false
	}
	edPub, err := core.Ed25519PublicKeyFromBytes(pub.Classical)
	if err != nil {
		return false
	}
	pqcPub, err := core.MLDSA65PublicKeyFromBytes(pub.PQC)
	if err != nil {
		return false
	}
	bundle := core.SignatureBundle{ClassicalSig: classicalSig, PQCSig: pqcSig}
	return bundle.Verify(edPub, pqcPub, expectedSuite, expectedEra, encoded)
}

// PayloadDigest returns the hex SHA-256 of the canonical payload.
func PayloadDigest(payload map[string]any) (string, error) {
	encoded, err := pcCanonicalPayload(payload)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(encoded)
	return core.BytesToHex(sum[:]), nil
}

// FsyncDirectory fsyncs a directory; a no-op on Windows as in the references.
func FsyncDirectory(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := f.Sync(); err != nil {
		return fmt.Errorf("fsync directory failed: %w", err)
	}
	return nil
}
