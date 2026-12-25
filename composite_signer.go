// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"reflect"

	"github.com/chopmob-cloud/algovoi-bubble-production-go/core"
)

// SigningBackend is implemented by PKCS#11, KMS and test backends.
type SigningBackend interface {
	Capability(keyRef *KeyRef, role string) (bool, error)
	Health() (bool, error)
	PublicBytes(keyRef *KeyRef) ([]byte, error)
	Sign(keyRef *KeyRef, message []byte) ([]byte, error)
}

// SigningHalf is one role-bound half of a composite signer.
type SigningHalf interface {
	Role() string
	KeyRef() *KeyRef
	PublicBytes() []byte
	Health() bool
	Sign(message []byte) ([]byte, error)
}

type csHalfConfig struct {
	role          string
	expectedBytes int
}

// BackendSigningHalf adapts a SigningBackend for one hybrid half.
type BackendSigningHalf struct {
	role          string
	expectedBytes int
	name          string
	backend       SigningBackend
	ref           *KeyRef
	public        []byte
}

func csIsNilValue(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Ptr, reflect.Interface, reflect.Slice, reflect.Map, reflect.Func, reflect.Chan:
		return rv.IsNil()
	}
	return false
}

func csSafeCapability(backend SigningBackend, ref *KeyRef, role string) (supported bool, err error) {
	defer func() {
		if recover() != nil {
			supported = false
			err = &SignerAdapterError{Message: "capability panic"}
		}
	}()
	return backend.Capability(ref, role)
}

func csSafeHealth(backend SigningBackend) (healthy bool) {
	defer func() {
		if recover() != nil {
			healthy = false
		}
	}()
	ok, err := backend.Health()
	if err != nil {
		return false
	}
	return ok
}

func csSafePublicBytes(backend SigningBackend, ref *KeyRef) (raw []byte, err error) {
	defer func() {
		if recover() != nil {
			raw = nil
			err = &SignerAdapterError{Message: "public key panic"}
		}
	}()
	return backend.PublicBytes(ref)
}

func csSafeSign(backend SigningBackend, ref *KeyRef, message []byte) (sig []byte, err error) {
	defer func() {
		if recover() != nil {
			sig = nil
			err = &SignerAdapterError{Message: "sign panic"}
		}
	}()
	return backend.Sign(ref, message)
}

// NewBackendSigningHalf validates and binds a backend half.
func NewBackendSigningHalf(backend SigningBackend, keyRef any, config csHalfConfig) (*BackendSigningHalf, error) {
	ref, ok := keyRef.(*KeyRef)
	if !ok || ref == nil {
		return nil, &SignerAdapterError{Message: "half key_ref must be a KeyRef"}
	}
	if backend == nil || csIsNilValue(backend) {
		return nil, &SignerAdapterError{Message: "half backend is not a signing backend"}
	}
	half := &BackendSigningHalf{
		role:          config.role,
		expectedBytes: config.expectedBytes,
		name:          "BackendSigningHalf",
		backend:       backend,
		ref:           ref,
	}
	supported, err := csSafeCapability(backend, ref, half.role)
	if err != nil {
		return nil, &SignerAdapterError{Message: "signing provider capability check failed"}
	}
	if !supported {
		return nil, &SignerAdapterError{Message: "signing provider does not support the required half"}
	}
	raw, err := csSafePublicBytes(backend, ref)
	if err != nil {
		return nil, &SignerAdapterError{Message: "signing provider public key unavailable"}
	}
	if len(raw) != half.expectedBytes {
		return nil, &SignerAdapterError{Message: "signing provider public key has wrong length"}
	}
	half.public = append([]byte(nil), raw...)
	return half, nil
}

func (h *BackendSigningHalf) Role() string        { return h.role }
func (h *BackendSigningHalf) KeyRef() *KeyRef     { return h.ref }
func (h *BackendSigningHalf) PublicBytes() []byte { return append([]byte(nil), h.public...) }
func (h *BackendSigningHalf) Health() bool        { return csSafeHealth(h.backend) }
func (h *BackendSigningHalf) String() string      { return h.name + "(<provider hidden>)" }

func (h *BackendSigningHalf) Sign(message []byte) ([]byte, error) {
	if len(message) == 0 {
		return nil, &SignerAdapterError{Message: "half signing message must be non-empty bytes"}
	}
	sig, err := csSafeSign(h.backend, h.ref, message)
	if err != nil {
		return nil, &SignerAdapterError{Message: "signing provider unavailable"}
	}
	if len(sig) == 0 {
		return nil, &SignerAdapterError{Message: "signing provider returned no signature"}
	}
	return append([]byte(nil), sig...), nil
}

// PKCS11SigningHalf is a PKCS#11-backed signing half.
type PKCS11SigningHalf struct{ *BackendSigningHalf }

// NewPKCS11SigningHalf builds a PKCS#11 half (role defaults to classical).
func NewPKCS11SigningHalf(backend SigningBackend, keyRef any, role ...string) (*PKCS11SigningHalf, error) {
	r := "classical"
	if len(role) > 0 {
		r = role[0]
	}
	if r != "classical" && r != "pqc" {
		return nil, &SignerAdapterError{Message: "PKCS#11 half role must be classical or pqc"}
	}
	expected := 1952
	if r == "classical" {
		expected = 32
	}
	base, err := NewBackendSigningHalf(backend, keyRef, csHalfConfig{role: r, expectedBytes: expected})
	if err != nil {
		return nil, err
	}
	base.name = "PKCS11SigningHalf"
	return &PKCS11SigningHalf{BackendSigningHalf: base}, nil
}

// KmsSigningHalf is a cloud-KMS-backed signing half.
type KmsSigningHalf struct{ *BackendSigningHalf }

// NewKmsSigningHalf builds a KMS half (role defaults to pqc).
func NewKmsSigningHalf(backend SigningBackend, keyRef any, role ...string) (*KmsSigningHalf, error) {
	r := "pqc"
	if len(role) > 0 {
		r = role[0]
	}
	if r != "classical" && r != "pqc" {
		return nil, &SignerAdapterError{Message: "KMS half role must be classical or pqc"}
	}
	expected := 1952
	if r == "classical" {
		expected = 32
	}
	base, err := NewBackendSigningHalf(backend, keyRef, csHalfConfig{role: r, expectedBytes: expected})
	if err != nil {
		return nil, err
	}
	base.name = "KmsSigningHalf"
	return &KmsSigningHalf{BackendSigningHalf: base}, nil
}

// CompositeHybridSigner presents one SignerProvider over two backend halves.
type CompositeHybridSigner struct {
	ref       *KeyRef
	classical SigningHalf
	pqc       SigningHalf
	public    *HybridPublicKey
}

func csSafeHalfHealth(half SigningHalf) (healthy bool) {
	defer func() {
		if recover() != nil {
			healthy = false
		}
	}()
	return half.Health()
}

func csSafeHalfSign(half SigningHalf, message []byte) (sig []byte, err error) {
	defer func() {
		if recover() != nil {
			sig = nil
			err = &SignerAdapterError{Message: "half sign panic"}
		}
	}()
	return half.Sign(message)
}

// NewCompositeHybridSigner validates and combines the classical and PQC halves.
func NewCompositeHybridSigner(keyID string, classical any, pqc any, keyVersion ...string) (*CompositeHybridSigner, error) {
	version := "1"
	if len(keyVersion) > 0 {
		version = keyVersion[0]
	}
	ref, err := NewKeyRef(keyID, version)
	if err != nil {
		return nil, err
	}
	classicalHalf, okClassical := classical.(SigningHalf)
	pqcHalf, okPQC := pqc.(SigningHalf)
	if !okClassical || !okPQC || csIsNilValue(classical) || csIsNilValue(pqc) {
		return nil, &SignerAdapterError{Message: "both halves must be SigningHalf instances"}
	}
	if classicalHalf.Role() != "classical" {
		return nil, &SignerAdapterError{Message: "classical half has the wrong role"}
	}
	if pqcHalf.Role() != "pqc" {
		return nil, &SignerAdapterError{Message: "PQC half has the wrong role"}
	}
	publicKey, err := NewHybridPublicKey(classicalHalf.PublicBytes(), pqcHalf.PublicBytes())
	if err != nil {
		return nil, &SignerAdapterError{Message: "hybrid public key is invalid"}
	}
	if core.ConstantTimeEqual(publicKey.Classical, publicKey.PQC) {
		return nil, &SignerAdapterError{Message: "classical and PQC halves must use distinct keys"}
	}
	return &CompositeHybridSigner{ref: ref, classical: classicalHalf, pqc: pqcHalf, public: publicKey}, nil
}

func (c *CompositeHybridSigner) AlgorithmID() string      { return SignerAlgorithm }
func (c *CompositeHybridSigner) KeyID() string            { return c.ref.KeyID }
func (c *CompositeHybridSigner) KeyRef() *KeyRef          { return c.ref }
func (c *CompositeHybridSigner) Public() *HybridPublicKey { return c.public }
func (c *CompositeHybridSigner) String() string {
	return "CompositeHybridSigner(<provider handles and private material hidden>)"
}

func (c *CompositeHybridSigner) Health() bool {
	if csIsNilValue(c.classical) || csIsNilValue(c.pqc) {
		return false
	}
	return csSafeHalfHealth(c.classical) && csSafeHalfHealth(c.pqc)
}

// Sign builds a hybrid statement using both backend halves.
func (c *CompositeHybridSigner) Sign(message []byte) (SignedStatement, error) {
	if len(message) == 0 {
		return nil, &SignerAdapterError{Message: "message must be non-empty bytes"}
	}
	if !c.Health() {
		return nil, &SignerAdapterError{Message: "sign provider unavailable"}
	}
	payload := map[string]any{"message_hex": core.BytesToHex(message)}
	encoded, err := core.CanonicalBytes(payload)
	if err != nil {
		return nil, &SignerAdapterError{Message: "signing provider unavailable"}
	}
	signedMessage, err := core.ContextMessage(ProductionSuite, 0, encoded)
	if err != nil {
		return nil, &SignerAdapterError{Message: "signing provider unavailable"}
	}
	classicalSig, err := csSafeHalfSign(c.classical, signedMessage)
	if err != nil {
		return nil, &SignerAdapterError{Message: "signing provider unavailable"}
	}
	pqcSig, err := csSafeHalfSign(c.pqc, signedMessage)
	if err != nil {
		return nil, &SignerAdapterError{Message: "signing provider unavailable"}
	}
	statement := SignedStatement{
		"payload":             payload,
		"suite_id":            ProductionSuite,
		"era":                 0,
		"classical_signature": core.BytesToHex(classicalSig),
		"pqc_signature":       core.BytesToHex(pqcSig),
	}
	if !VerifySignedStatement(statement, c.public, VerifyOptions{ExpectedEra: 0}) {
		return nil, &SignerAdapterError{Message: "signer returned invalid statement"}
	}
	return statement, nil
}
