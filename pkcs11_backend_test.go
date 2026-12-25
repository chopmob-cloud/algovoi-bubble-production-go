// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
)

type pkcs11FakeMechanism struct{ value int }

var pkcs11TestAPI = &PKCS11API{
	AttributeClass:   "class",
	AttributeLabel:   "label",
	AttributeID:      "id",
	AttributeECPoint: "point",
	PublicKeyClass:   "PUBLIC_KEY",
	PrivateKeyClass:  "PRIVATE_KEY",
	Mechanism:        func(value int) any { return pkcs11FakeMechanism{value: value} },
}

type pkcs11FakeObject struct {
	point     []byte
	getAttrFn func(string) any
	signFn    func([]byte, any) any
}

func (o *pkcs11FakeObject) GetAttribute(attribute string) any {
	if o.getAttrFn != nil {
		return o.getAttrFn(attribute)
	}
	if attribute == pkcs11TestAPI.AttributeECPoint {
		return o.point
	}
	panic("no attr")
}

func (o *pkcs11FakeObject) Sign(message []byte, mechanism any) any {
	if o.signFn != nil {
		return o.signFn(message, mechanism)
	}
	return nil
}

type pkcs11Fake struct {
	mechanisms []any
	objects    map[string]PKCS11Object
	signer     func([]byte) []byte
	noToken    bool
	signFail   bool
	signature  []byte
	signCalls  int
	opened     int
	point      []byte
}

func (f *pkcs11Fake) signMessage(message []byte) []byte {
	f.signCalls++
	if f.signFail {
		panic("PIN=1234 TOP-SECRET")
	}
	if f.signer != nil {
		return f.signer(message)
	}
	return f.signature
}

type pkcs11FakeSlot struct {
	fake *pkcs11Fake
}

func (s *pkcs11FakeSlot) GetMechanisms() []any { return s.fake.mechanisms }

type pkcs11FakeSession struct {
	fake  *pkcs11Fake
	token PKCS11Token
}

func (s *pkcs11FakeSession) Token() PKCS11Token { return s.token }

func (s *pkcs11FakeSession) GetObjects(attrs map[string]any) []PKCS11Object {
	class, _ := attrs[pkcs11TestAPI.AttributeClass].(string)
	label, _ := attrs[pkcs11TestAPI.AttributeLabel].(string)
	id, _ := attrs[pkcs11TestAPI.AttributeID].([]byte)
	key := fmt.Sprintf("%s|%s|%s", class, label, hex.EncodeToString(id))
	if obj, ok := s.fake.objects[key]; ok {
		return []PKCS11Object{obj}
	}
	return nil
}

func (s *pkcs11FakeSession) Close() {}

type pkcs11FakeToken struct {
	fake *pkcs11Fake
}

func (t *pkcs11FakeToken) Slot() PKCS11Slot { return &pkcs11FakeSlot{fake: t.fake} }

func (t *pkcs11FakeToken) Open(userPIN string, rw bool) PKCS11Session {
	if userPIN != "1234" {
		panic("bad pin")
	}
	t.fake.opened++
	return &pkcs11FakeSession{fake: t.fake, token: t}
}

type pkcs11FakeLib struct {
	fake *pkcs11Fake
}

func (l *pkcs11FakeLib) GetTokens(tokenLabel string) []PKCS11Token {
	if l.fake.noToken || tokenLabel != "bubble" {
		return nil
	}
	return []PKCS11Token{&pkcs11FakeToken{fake: l.fake}}
}

func pkcs11MakeFake(point []byte) (*pkcs11Fake, PKCS11LibLoader) {
	mechanisms := []any{"EDDSA"}
	fake := &pkcs11Fake{
		mechanisms: mechanisms,
		objects:    map[string]PKCS11Object{},
		signature:  []byte{1, 2, 3},
		point:      point,
	}
	loader := func(string) PKCS11Lib { return &pkcs11FakeLib{fake: fake} }
	return fake, loader
}

func pkcs11MustKeyRef(t *testing.T, keyID, version string) *KeyRef {
	t.Helper()
	ref, err := NewKeyRef(keyID, version)
	if err != nil {
		t.Fatalf("key ref: %v", err)
	}
	return ref
}

func pkcs11MustSpec(t *testing.T, label string, id []byte, role string, mechanism any) *PKCS11KeySpec {
	t.Helper()
	spec, err := NewPKCS11KeySpec(label, id, role, mechanism)
	if err != nil {
		t.Fatalf("key spec: %v", err)
	}
	return spec
}

func pkcs11BackendWith(t *testing.T, point []byte) (*PKCS11TokenBackend, *pkcs11Fake) {
	t.Helper()
	fake, loader := pkcs11MakeFake(point)
	if point == nil {
		point = append([]byte{0x04, 0x20}, bytes.Repeat([]byte{0x11}, 32)...)
	}
	spec := pkcs11MustSpec(t, "ed", []byte{1}, "classical", 4183)
	ref := pkcs11MustKeyRef(t, "ed-k1", "1")
	backend, err := NewPKCS11TokenBackend(PKCS11BackendOptions{
		ModulePath: "/fake.so",
		TokenLabel: "bubble",
		UserPIN:    "1234",
		KeySpecs:   map[*KeyRef]*PKCS11KeySpec{ref: spec},
		LibLoader:  loader,
		API:        pkcs11TestAPI,
	})
	if err != nil {
		t.Fatalf("backend: %v", err)
	}
	fake.point = point
	fake.objects["PUBLIC_KEY|ed|01"] = &pkcs11FakeObject{
		getAttrFn: func(attr string) any {
			if attr == pkcs11TestAPI.AttributeECPoint {
				return fake.point
			}
			panic("no attr")
		},
		signFn: func([]byte, any) any { return fake.signMessage(nil) },
	}
	fake.objects["PRIVATE_KEY|ed|01"] = &pkcs11FakeObject{
		getAttrFn: func(string) any { return nil },
		signFn: func(message []byte, mechanism any) any {
			typed, ok := mechanism.(pkcs11FakeMechanism)
			if !ok || typed.value != 4183 {
				t.Fatalf("unexpected mechanism: %#v", mechanism)
			}
			return fake.signMessage(message)
		},
	}
	return backend, fake
}

func TestPKCS11CapabilityHealthAndPointDecoding(t *testing.T) {
	backend, _ := pkcs11BackendWith(t, nil)
	ref := pkcs11MustKeyRef(t, "ed-k1", "1")
	if ok, err := backend.Capability(ref, "classical"); err != nil || !ok {
		t.Fatalf("classical capability: %v %v", ok, err)
	}
	if ok, err := backend.Capability(ref, "pqc"); err != nil || ok {
		t.Fatalf("pqc capability should be false: %v %v", ok, err)
	}
	if healthy, err := backend.Health(); err != nil || !healthy {
		t.Fatalf("health: %v %v", healthy, err)
	}
	raw, err := backend.PublicBytes(ref)
	if err != nil || !bytes.Equal(raw, bytes.Repeat([]byte{0x11}, 32)) {
		t.Fatalf("public bytes: %x %v", raw, err)
	}
	if backend.String() != "PKCS11TokenBackend(<PIN, session and private objects hidden>)" {
		t.Fatalf("unexpected String: %s", backend.String())
	}
	if strings.Contains(backend.String(), "1234") {
		t.Fatal("String leaked the PIN")
	}

	rawBackend, _ := pkcs11BackendWith(t, bytes.Repeat([]byte{0x22}, 32))
	rawPoint, err := rawBackend.PublicBytes(ref)
	if err != nil || !bytes.Equal(rawPoint, bytes.Repeat([]byte{0x22}, 32)) {
		t.Fatalf("raw point: %x %v", rawPoint, err)
	}

	missing, missingFake := pkcs11BackendWith(t, nil)
	missingFake.noToken = true
	if healthy, _ := missing.Health(); healthy {
		t.Fatal("health should be false without token")
	}
	if ok, _ := missing.Capability(ref, "classical"); ok {
		t.Fatal("capability should be false without token")
	}

	noObjects, noObjectsFake := pkcs11BackendWith(t, nil)
	noObjectsFake.objects = map[string]PKCS11Object{}
	if ok, _ := noObjects.Capability(ref, "classical"); ok {
		t.Fatal("capability should be false without objects")
	}

	noMech, noMechFake := pkcs11BackendWith(t, nil)
	noMechFake.mechanisms = []any{}
	if ok, _ := noMech.Capability(ref, "classical"); ok {
		t.Fatal("capability should be false without mechanism")
	}
}

type pkcs11PQCBackend struct {
	keypair *HybridKeyPair
}

func (b *pkcs11PQCBackend) Capability(ref *KeyRef, role string) (bool, error) {
	return role == "pqc", nil
}

func (b *pkcs11PQCBackend) Health() (bool, error) { return true, nil }

func (b *pkcs11PQCBackend) PublicBytes(ref *KeyRef) ([]byte, error) {
	return append([]byte(nil), b.keypair.Public().PQC...), nil
}

func (b *pkcs11PQCBackend) Sign(ref *KeyRef, message []byte) ([]byte, error) {
	return b.keypair.PQCKey.Sign(message), nil
}

func TestPKCS11SignsThroughCompositeHybridSigner(t *testing.T) {
	kp, err := HybridKeyPairFromPrivateSeeds(bytes.Repeat([]byte{0x00}, 32), bytes.Repeat([]byte{0x11}, 32))
	if err != nil {
		t.Fatalf("keypair: %v", err)
	}
	classicalPoint := append([]byte{0x04, 0x20}, kp.Public().Classical...)
	fake, loader := pkcs11MakeFake(classicalPoint)
	fake.signer = func(message []byte) []byte { return kp.ClassicalKey.Sign(message) }
	spec := pkcs11MustSpec(t, "ed", []byte{1}, "classical", 4183)
	ref := pkcs11MustKeyRef(t, "ed-k1", "1")
	backend, err := NewPKCS11TokenBackend(PKCS11BackendOptions{
		ModulePath: "/fake.so",
		TokenLabel: "bubble",
		UserPIN:    "1234",
		KeySpecs:   []PKCS11KeySpecEntry{{Ref: ref, Spec: spec}},
		LibLoader:  loader,
		API:        pkcs11TestAPI,
	})
	if err != nil {
		t.Fatalf("backend: %v", err)
	}
	fake.objects["PUBLIC_KEY|ed|01"] = &pkcs11FakeObject{
		getAttrFn: func(string) any { return fake.point },
		signFn:    func([]byte, any) any { return nil },
	}
	fake.objects["PRIVATE_KEY|ed|01"] = &pkcs11FakeObject{
		getAttrFn: func(string) any { return nil },
		signFn:    func(message []byte, mechanism any) any { return fake.signMessage(message) },
	}
	classicalHalf, err := NewPKCS11SigningHalf(backend, ref)
	if err != nil {
		t.Fatalf("classical half: %v", err)
	}
	pqcHalf, err := NewKmsSigningHalf(&pkcs11PQCBackend{keypair: kp}, pkcs11MustKeyRef(t, "pqc-k1", "1"))
	if err != nil {
		t.Fatalf("pqc half: %v", err)
	}
	signer, err := NewCompositeHybridSigner("hybrid-k1", classicalHalf, pqcHalf)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	statement, err := signer.Sign([]byte("hello"))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if statement["suite_id"] != ProductionSuite {
		t.Fatalf("unexpected suite: %v", statement["suite_id"])
	}
	if !VerifySignedStatement(statement, signer.Public(), VerifyOptions{ExpectedEra: 0}) {
		t.Fatal("statement did not verify")
	}
	if fake.signCalls != 1 {
		t.Fatalf("signCalls = %d", fake.signCalls)
	}
}

func TestPKCS11FailuresFailClosedWithoutLeakingSecrets(t *testing.T) {
	backend, fake := pkcs11BackendWith(t, nil)
	ref := pkcs11MustKeyRef(t, "ed-k1", "1")
	fake.signFail = true
	_, err := backend.Sign(ref, []byte("message"))
	if err == nil {
		t.Fatal("expected signing failure")
	}
	var signerErr *SignerAdapterError
	if !errors.As(err, &signerErr) {
		t.Fatalf("expected SignerAdapterError, got %T %v", err, err)
	}
	if !strings.Contains(err.Error(), "PKCS#11 signing failed") {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(err.Error(), "TOP-SECRET") || strings.Contains(err.Error(), "1234") {
		t.Fatalf("error leaked secret: %v", err)
	}
	if _, err := backend.Sign(ref, nil); err == nil || !strings.Contains(err.Error(), "PKCS#11 signing message must be non-empty") {
		t.Fatalf("empty message error: %v", err)
	}
	if _, err := backend.Sign(pkcs11MustKeyRef(t, "other", "1"), []byte{1}); err == nil || !strings.Contains(err.Error(), "not provisioned") {
		t.Fatalf("unprovisioned ref error: %v", err)
	}

	malformed, _ := pkcs11BackendWith(t, []byte{0x01, 0x02})
	if _, err := malformed.PublicBytes(ref); err == nil || !strings.Contains(err.Error(), "PKCS#11 public key unavailable") {
		t.Fatalf("malformed point error: %v", err)
	}
	if ok, _ := malformed.Capability(pkcs11MustKeyRef(t, "other", "1"), "classical"); ok {
		t.Fatal("capability should be false for unknown ref")
	}
}

func TestPKCS11ConstructorAndKeySpecValidation(t *testing.T) {
	expectSpecErr := func(err error, want string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("expected %q, got %v", want, err)
		}
		var signerErr *SignerAdapterError
		if err != nil && !errors.As(err, &signerErr) {
			t.Fatalf("expected SignerAdapterError, got %T", err)
		}
	}
	_, err := NewPKCS11KeySpec("", []byte{1}, "classical", 4183)
	expectSpecErr(err, "label must be non-empty")
	_, err = NewPKCS11KeySpec("lbl", []byte{}, "classical", 4183)
	expectSpecErr(err, "key id must be non-empty")
	_, err = NewPKCS11KeySpec("lbl", "not-bytes", "classical", 4183)
	expectSpecErr(err, "key id must be non-empty")
	_, err = NewPKCS11KeySpec("lbl", []byte{1}, "other", 4183)
	expectSpecErr(err, "role must be classical or pqc")
	_, err = NewPKCS11KeySpec("lbl", []byte{1}, "classical", "eddsa")
	expectSpecErr(err, "mechanism must be an int")

	spec := pkcs11MustSpec(t, "lbl", []byte{1}, "classical", 4183)
	ref := pkcs11MustKeyRef(t, "k", "1")
	emptyLib := func(string) PKCS11Lib { return pkcs11EmptyLib{} }
	base := func() PKCS11BackendOptions {
		return PKCS11BackendOptions{
			ModulePath: "/m.so",
			TokenLabel: "bubble",
			UserPIN:    "1234",
			KeySpecs:   map[*KeyRef]*PKCS11KeySpec{ref: spec},
			LibLoader:  emptyLib,
			API:        pkcs11TestAPI,
		}
	}
	expectBackendErr := func(options PKCS11BackendOptions, want string) {
		t.Helper()
		_, err := NewPKCS11TokenBackend(options)
		expectSpecErr(err, want)
	}
	opt := base()
	opt.ModulePath = ""
	expectBackendErr(opt, "module path must be non-empty")
	opt = base()
	opt.TokenLabel = ""
	expectBackendErr(opt, "token label must be non-empty")
	opt = base()
	opt.UserPIN = ""
	expectBackendErr(opt, "user PIN must be non-empty")
	opt = base()
	opt.KeySpecs = map[*KeyRef]*PKCS11KeySpec{}
	expectBackendErr(opt, "key specs must be a mapping")
	opt = base()
	opt.KeySpecs = []any{"not-a-ref"}
	expectBackendErr(opt, "invalid PKCS#11 key spec entry")
	opt = base()
	opt.KeySpecs = []PKCS11KeySpecEntry{{Ref: nil, Spec: spec}}
	expectBackendErr(opt, "invalid PKCS#11 key spec entry")
	opt = base()
	opt.LibLoader = nil
	expectBackendErr(opt, "native binding is not installed")
	opt = base()
	opt.API = nil
	expectBackendErr(opt, "binding API is required")
}

type pkcs11EmptyLib struct{}

func (pkcs11EmptyLib) GetTokens(string) []PKCS11Token { return nil }
