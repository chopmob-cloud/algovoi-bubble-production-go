// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"regexp"

	"github.com/chopmob-cloud/algovoi-bubble-production-go/core"
)

// SignerAlgorithm is the hybrid signer algorithm identifier.
const SignerAlgorithm = "bubble-production-hybrid-v1"

var (
	saKeyIDRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$`)
	saKeyVersionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,31}$`)
)

// SignerAdapterError reports a signer adapter refusal.
type SignerAdapterError struct{ Message string }

func (e *SignerAdapterError) Error() string { return e.Message }

// KeyRef is an opaque bounded key reference.
type KeyRef struct {
	KeyID   string
	Version string
}

// NewKeyRef validates a key id and optional version (default "1").
func NewKeyRef(keyID string, version ...string) (*KeyRef, error) {
	if !saKeyIDRe.MatchString(keyID) {
		return nil, &SignerAdapterError{Message: "key_id must be a bounded token"}
	}
	ver := "1"
	if len(version) > 0 {
		ver = version[0]
	}
	if !saKeyVersionRe.MatchString(ver) {
		return nil, &SignerAdapterError{Message: "key version must be a bounded token"}
	}
	return &KeyRef{KeyID: keyID, Version: ver}, nil
}

// SignerProvider is the common hybrid signer contract.
type SignerProvider interface {
	AlgorithmID() string
	KeyID() string
	KeyRef() *KeyRef
	Public() *HybridPublicKey
	Health() bool
	Sign(message []byte) (SignedStatement, error)
}

// SoftwareSigner is an in-process hybrid signer.
type SoftwareSigner struct {
	ref     *KeyRef
	keypair *HybridKeyPair
}

// NewSoftwareSigner builds a software signer for a hybrid key pair.
func NewSoftwareSigner(keyID string, keypair any, keyVersion ...string) (*SoftwareSigner, error) {
	version := "1"
	if len(keyVersion) > 0 {
		version = keyVersion[0]
	}
	ref, err := NewKeyRef(keyID, version)
	if err != nil {
		return nil, err
	}
	kp, ok := keypair.(*HybridKeyPair)
	if !ok || kp == nil || kp.public == nil {
		return nil, &SignerAdapterError{Message: "signer keypair must be a HybridKeyPair"}
	}
	return &SoftwareSigner{ref: ref, keypair: kp}, nil
}

func (s *SoftwareSigner) AlgorithmID() string      { return SignerAlgorithm }
func (s *SoftwareSigner) KeyID() string            { return s.ref.KeyID }
func (s *SoftwareSigner) KeyRef() *KeyRef          { return s.ref }
func (s *SoftwareSigner) Public() *HybridPublicKey { return s.keypair.Public() }
func (s *SoftwareSigner) Health() bool             { return true }
func (s *SoftwareSigner) String() string           { return "SoftwareSigner(<private material hidden>)" }

// Sign signs a non-empty message as a hybrid statement at era 0.
func (s *SoftwareSigner) Sign(message []byte) (SignedStatement, error) {
	if len(message) == 0 {
		return nil, &SignerAdapterError{Message: "message must be non-empty bytes"}
	}
	payload := map[string]any{"message_hex": core.BytesToHex(message)}
	return SignPayload(s.keypair, payload, SignOptions{Era: 0, SuiteID: ProductionSuite})
}
