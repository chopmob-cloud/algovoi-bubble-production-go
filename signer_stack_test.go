// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/chopmob-cloud/algovoi-bubble-production-go/core"
)

type csTestBackend struct {
	pub           []byte
	role          string
	classicalSign func([]byte) []byte
	pqcSign       func([]byte) []byte
	capFn         func(*KeyRef, string) (bool, error)
	healthFn      func() (bool, error)
	pubFn         func(*KeyRef) ([]byte, error)
	signFn        func(*KeyRef, []byte) ([]byte, error)
}

func (b *csTestBackend) Capability(ref *KeyRef, role string) (bool, error) {
	if b.capFn != nil {
		return b.capFn(ref, role)
	}
	if b.role != "" {
		return ref != nil && role == b.role, nil
	}
	return true, nil
}

func (b *csTestBackend) Health() (bool, error) {
	if b.healthFn != nil {
		return b.healthFn()
	}
	return true, nil
}

func (b *csTestBackend) PublicBytes(ref *KeyRef) ([]byte, error) {
	if b.pubFn != nil {
		return b.pubFn(ref)
	}
	return b.pub, nil
}

func (b *csTestBackend) Sign(ref *KeyRef, message []byte) ([]byte, error) {
	if b.signFn != nil {
		return b.signFn(ref, message)
	}
	if b.classicalSign != nil {
		return b.classicalSign(message), nil
	}
	if b.pqcSign != nil {
		return b.pqcSign(message), nil
	}
	return nil, errors.New("no test signer configured")
}

func backendFor(kp *HybridKeyPair, half string) *csTestBackend {
	if half == "classical" {
		return &csTestBackend{
			pub: kp.Public().Classical, role: "classical",
			classicalSign: func(message []byte) []byte { return kp.ClassicalKey.Sign(message) },
		}
	}
	return &csTestBackend{
		pub: kp.Public().PQC, role: "pqc",
		pqcSign: func(message []byte) []byte { return kp.PQCKey.Sign(message) },
	}
}

func expectSignerError(t *testing.T, err error, contains string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error containing %q, got nil", contains)
	}
	var target *SignerAdapterError
	if !errors.As(err, &target) {
		t.Fatalf("expected SignerAdapterError, got %T %v", err, err)
	}
	if !strings.Contains(err.Error(), contains) {
		t.Fatalf("error %q does not contain %q", err.Error(), contains)
	}
}

func TestSignerAdapterMatchesPython(t *testing.T) {
	fx := loadCoreVectors(t)
	S := mustMap(t, fx["signer_adapter"])
	kp, err := HybridKeyPairFromPrivateSeeds(mustHex(t, S["classical_seed"]), mustHex(t, S["pqc_seed"]))
	if err != nil {
		t.Fatalf("keypair: %v", err)
	}
	keyID := mustString(t, S["key_id"])
	keyVersion := mustString(t, S["key_version"])
	signer, err := NewSoftwareSigner(keyID, kp, keyVersion)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	if signer.KeyID() != keyID || signer.KeyRef().KeyID != keyID || signer.KeyRef().Version != keyVersion {
		t.Fatal("key ref mismatch")
	}
	if signer.AlgorithmID() != mustString(t, S["algorithm_id"]) {
		t.Fatal("algorithm mismatch")
	}
	assertCanonEqual(t, signer.Public().ToDict(), S["public"])
	if !signer.Health() {
		t.Fatal("expected healthy signer")
	}
	if signer.String() != "SoftwareSigner(<private material hidden>)" {
		t.Fatalf("unexpected string: %s", signer.String())
	}
	message := mustHex(t, S["message"])
	statement, err := signer.Sign(message)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	fixtureStatement := mustMap(t, S["statement"])
	if statement["classical_signature"] != fixtureStatement["classical_signature"] {
		t.Fatalf("classical signature mismatch:\n got %v\nwant %v", statement["classical_signature"], fixtureStatement["classical_signature"])
	}
	assertCanonEqual(t, statement["payload"], fixtureStatement["payload"])
	if mustInt(t, statement["era"]) != 0 {
		t.Fatalf("era=%v", statement["era"])
	}
	if !VerifySignedStatement(fixtureStatement, signer.Public(), VerifyOptions{ExpectedEra: 0}) {
		t.Fatal("fixture statement failed verification")
	}
	if !VerifySignedStatement(statement, signer.Public(), VerifyOptions{ExpectedEra: 0}) {
		t.Fatal("fresh statement failed verification")
	}
	_, err = signer.Sign([]byte{})
	expectSignerError(t, err, "message must be non-empty bytes")
	_, err = NewSoftwareSigner("bad id!", kp)
	expectSignerError(t, err, "key_id must be a bounded token")
	_, err = NewSoftwareSigner("key-1", map[string]any{})
	expectSignerError(t, err, "signer keypair must be a HybridKeyPair")
	_, err = NewSoftwareSigner("key-1", kp, strings.Repeat("x", 33))
	expectSignerError(t, err, "key version must be a bounded token")
	_, err = NewKeyRef("-bad")
	expectSignerError(t, err, "key_id must be a bounded token")
}

func TestCompositeSignerMatchesPython(t *testing.T) {
	fx := loadCoreVectors(t)
	C := mustMap(t, fx["composite_signer"])
	kp, err := HybridKeyPairFromPrivateSeeds(mustHex(t, C["classical_seed"]), mustHex(t, C["pqc_seed"]))
	if err != nil {
		t.Fatalf("keypair: %v", err)
	}
	ref, err := NewKeyRef("comp-1", "1")
	if err != nil {
		t.Fatalf("ref: %v", err)
	}
	classical, err := NewPKCS11SigningHalf(backendFor(kp, "classical"), ref)
	if err != nil {
		t.Fatalf("classical half: %v", err)
	}
	pqc, err := NewKmsSigningHalf(backendFor(kp, "pqc"), ref)
	if err != nil {
		t.Fatalf("pqc half: %v", err)
	}
	composite, err := NewCompositeHybridSigner("comp-1", classical, pqc)
	if err != nil {
		t.Fatalf("composite: %v", err)
	}
	assertCanonEqual(t, composite.Public().ToDict(), C["public"])
	if !composite.Health() {
		t.Fatal("expected healthy composite")
	}
	if composite.String() != "CompositeHybridSigner(<provider handles and private material hidden>)" {
		t.Fatalf("unexpected string: %s", composite.String())
	}
	message := mustHex(t, C["message"])
	statement, err := composite.Sign(message)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if mustInt(t, statement["era"]) != 0 {
		t.Fatalf("era=%v", statement["era"])
	}
	if mustMap(t, statement["payload"])["message_hex"] != core.BytesToHex(message) {
		t.Fatal("payload message_hex mismatch")
	}
	if !VerifySignedStatement(statement, composite.Public(), VerifyOptions{ExpectedEra: 0}) {
		t.Fatal("fresh statement failed verification")
	}
	fixtureStatement := mustMap(t, C["statement"])
	if fixtureStatement["classical_signature"] != statement["classical_signature"] {
		t.Fatalf("classical signature mismatch:\n got %v\nwant %v", statement["classical_signature"], fixtureStatement["classical_signature"])
	}
	if !VerifySignedStatement(fixtureStatement, composite.Public(), VerifyOptions{ExpectedEra: 0}) {
		t.Fatal("fixture statement failed verification")
	}
}

func TestCompositeSignerRefusals(t *testing.T) {
	kp, err := GenerateHybridKeyPair()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	ref, _ := NewKeyRef("comp-1", "1")
	baseClassical, err := NewBackendSigningHalf(backendFor(kp, "classical"), ref, csHalfConfig{role: "classical", expectedBytes: 32})
	if err != nil {
		t.Fatalf("base classical: %v", err)
	}
	basePQC, err := NewBackendSigningHalf(backendFor(kp, "pqc"), ref, csHalfConfig{role: "pqc", expectedBytes: 1952})
	if err != nil {
		t.Fatalf("base pqc: %v", err)
	}
	classical, err := NewPKCS11SigningHalf(backendFor(kp, "classical"), ref)
	if err != nil {
		t.Fatalf("pkcs11: %v", err)
	}
	pqc, err := NewKmsSigningHalf(backendFor(kp, "pqc"), ref)
	if err != nil {
		t.Fatalf("kms: %v", err)
	}
	_, err = NewPKCS11SigningHalf(backendFor(kp, "classical"), ref, "bogus")
	expectSignerError(t, err, "PKCS#11 half role must be")
	_, err = NewKmsSigningHalf(backendFor(kp, "pqc"), ref, "bogus")
	expectSignerError(t, err, "KMS half role must be")
	_, err = NewCompositeHybridSigner("comp-1", pqc, classical)
	expectSignerError(t, err, "classical half has the wrong role")
	_, err = NewCompositeHybridSigner("comp-1", classical, classical)
	expectSignerError(t, err, "PQC half has the wrong role")
	_, err = NewCompositeHybridSigner("comp-1", classical, "nope")
	expectSignerError(t, err, "both halves must be SigningHalf instances")
	_, err = NewCompositeHybridSigner("comp-1", classical, nil)
	expectSignerError(t, err, "both halves must be SigningHalf instances")

	// invalid half public material makes the hybrid public key invalid
	badClassical, err := NewBackendSigningHalf(&csTestBackend{pub: make([]byte, 32)}, ref, csHalfConfig{role: "classical", expectedBytes: 32})
	if err != nil {
		t.Fatalf("badClassical: %v", err)
	}
	badPQC, err := NewBackendSigningHalf(&csTestBackend{pub: make([]byte, 32)}, ref, csHalfConfig{role: "pqc", expectedBytes: 32})
	if err != nil {
		t.Fatalf("badPQC: %v", err)
	}
	_, err = NewCompositeHybridSigner("comp-1", badClassical, badPQC)
	expectSignerError(t, err, "hybrid public key is invalid")

	_, err = NewPKCS11SigningHalf(backendFor(kp, "classical"), ref)
	if err != nil {
		t.Fatalf("sanity: %v", err)
	}
	_, err = NewBackendSigningHalf(backendFor(kp, "classical"), "not-ref", csHalfConfig{role: "classical", expectedBytes: 32})
	expectSignerError(t, err, "half key_ref must be a KeyRef")
	_, err = NewBackendSigningHalf(nil, ref, csHalfConfig{role: "classical", expectedBytes: 32})
	expectSignerError(t, err, "half backend is not a signing backend")
	_, err = NewBackendSigningHalf(backendFor(kp, "classical"), map[string]any{"key_id": "x"}, csHalfConfig{role: "classical", expectedBytes: 32})
	expectSignerError(t, err, "half key_ref must be a KeyRef")

	capFalse := backendFor(kp, "classical")
	capFalse.capFn = func(*KeyRef, string) (bool, error) { return false, nil }
	_, err = NewPKCS11SigningHalf(capFalse, ref)
	expectSignerError(t, err, "does not support the required half")

	capPanic := backendFor(kp, "classical")
	capPanic.capFn = func(*KeyRef, string) (bool, error) { panic("boom") }
	_, err = NewPKCS11SigningHalf(capPanic, ref)
	expectSignerError(t, err, "capability check failed")

	wrongLen := backendFor(kp, "classical")
	wrongLen.pubFn = func(*KeyRef) ([]byte, error) { return make([]byte, 31), nil }
	_, err = NewPKCS11SigningHalf(wrongLen, ref)
	expectSignerError(t, err, "public key has wrong length")

	unavailable := backendFor(kp, "classical")
	unavailable.pubFn = func(*KeyRef) ([]byte, error) { return nil, errors.New("down") }
	_, err = NewPKCS11SigningHalf(unavailable, ref)
	expectSignerError(t, err, "public key unavailable")

	_, err = baseClassical.Sign(nil)
	expectSignerError(t, err, "half signing message must be non-empty bytes")
	failingSign := backendFor(kp, "classical")
	failingSign.signFn = func(*KeyRef, []byte) ([]byte, error) { return nil, errors.New("down") }
	failingHalf, err := NewBackendSigningHalf(failingSign, ref, csHalfConfig{role: "classical", expectedBytes: 32})
	if err != nil {
		t.Fatalf("failingHalf: %v", err)
	}
	_, err = failingHalf.Sign([]byte{1})
	expectSignerError(t, err, "signing provider unavailable")

	sickBackend := backendFor(kp, "classical")
	sickBackend.healthFn = func() (bool, error) { return false, nil }
	sickClassical, err := NewPKCS11SigningHalf(sickBackend, ref)
	if err != nil {
		t.Fatalf("sickClassical: %v", err)
	}
	sick, err := NewCompositeHybridSigner("comp-1", sickClassical, pqc)
	if err != nil {
		t.Fatalf("sick composite: %v", err)
	}
	if sick.Health() {
		t.Fatal("expected sick composite to be unhealthy")
	}
	_, err = sick.Sign([]byte{1})
	expectSignerError(t, err, "sign provider unavailable")
	healthy, err := NewCompositeHybridSigner("comp-1", classical, pqc)
	if err != nil {
		t.Fatalf("healthy: %v", err)
	}
	_, err = healthy.Sign([]byte{})
	expectSignerError(t, err, "message must be non-empty bytes")

	// base halves unused but kept for clarity
	_ = basePQC
	_ = baseClassical
}

func TestKeyStoreRoundTripAndGuards(t *testing.T) {
	fx := loadCoreVectors(t)
	K := mustMap(t, fx["key_store"])
	dir := t.TempDir()
	fixturePath := filepath.Join("test", "fixtures", mustString(t, K["file"]))
	fromPython := filepath.Join(dir, "python-key.json")
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	if err := os.WriteFile(fromPython, raw, 0o600); err != nil {
		t.Fatalf("write python key: %v", err)
	}
	if err := os.Chmod(fromPython, 0o600); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	loaded, err := LoadHybridKeypair(fromPython)
	if err != nil {
		t.Fatalf("load python key: %v", err)
	}
	assertCanonEqual(t, loaded.Public().ToDict(), K["public"])
	if core.BytesToHex(loaded.ClassicalKey.PrivateBytesRaw()) != mustString(t, K["classical_seed"]) {
		t.Fatal("classical seed mismatch")
	}
	if core.BytesToHex(loaded.PQCKey.PrivateBytesRaw()) != mustString(t, K["pqc_seed"]) {
		t.Fatal("pqc seed mismatch")
	}
	freshPath := filepath.Join(dir, "fresh-key.json")
	if err := SaveHybridKeypair(loaded, freshPath); err != nil {
		t.Fatalf("save fresh: %v", err)
	}
	saved, err := os.ReadFile(freshPath)
	if err != nil {
		t.Fatalf("read fresh: %v", err)
	}
	gotText := strings.ReplaceAll(string(saved), "\r\n", "\n")
	wantText := strings.ReplaceAll(mustString(t, K["bytes"]), "\r\n", "\n")
	if gotText != wantText {
		t.Fatalf("saved key mismatch:\n got %q\nwant %q", gotText, wantText)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(freshPath)
		if err != nil {
			t.Fatalf("stat fresh: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("fresh key mode=%o want 600", info.Mode().Perm())
		}
		loosePath := filepath.Join(dir, "loose-key.json")
		if err := os.WriteFile(loosePath, []byte(gotText), 0o644); err != nil {
			t.Fatalf("write loose: %v", err)
		}
		if err := os.Chmod(loosePath, 0o644); err != nil {
			t.Fatalf("chmod loose: %v", err)
		}
		_, err = LoadHybridKeypair(loosePath)
		expectKeyStoreError(t, err, "key file must be owner-only (0600)")
	}
	if KeyRepr(loaded) != "<hybrid key pair: private material hidden>" {
		t.Fatalf("unexpected repr: %s", KeyRepr(loaded))
	}
	err = SaveHybridKeypair(loaded, freshPath)
	expectKeyStoreError(t, err, "refusing to overwrite existing key file")
	inside := filepath.Join(ProjectRoot, "test", "should-not-write.json")
	err = SaveHybridKeypair(loaded, inside)
	expectKeyStoreError(t, err, "outside the project tree and not a symlink")
	_, err = LoadHybridKeypair(inside)
	expectKeyStoreError(t, err, "outside the project tree and not a symlink")
	linkDir := filepath.Join(dir, "project-link")
	targetDir := filepath.Join(ProjectRoot, "test")
	if trySymlink(targetDir, linkDir) {
		escaped := filepath.Join(linkDir, "rt-written-key.json")
		writtenInside := filepath.Join(targetDir, "rt-written-key.json")
		_ = os.Remove(writtenInside)
		err = SaveHybridKeypair(loaded, escaped)
		expectKeyStoreError(t, err, "outside the project tree and not a symlink")
		if _, statErr := os.Stat(writtenInside); !os.IsNotExist(statErr) {
			t.Fatalf("key was written inside project tree at %s", writtenInside)
		}
		_ = os.Remove(writtenInside)
	}
	err = SaveHybridKeypair(map[string]any{}, freshPath+"x")
	expectKeyStoreError(t, err, "keypair must be a HybridKeyPair")
	_, err = LoadHybridKeypair(filepath.Join(dir, "missing.json"))
	expectKeyStoreError(t, err, "key file is missing or unsafe")
}

func expectKeyStoreError(t *testing.T, err error, contains string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error containing %q, got nil", contains)
	}
	var target *KeyStoreError
	if !errors.As(err, &target) {
		t.Fatalf("expected KeyStoreError, got %T %v", err, err)
	}
	if !strings.Contains(err.Error(), contains) {
		t.Fatalf("error %q does not contain %q", err.Error(), contains)
	}
}

func TestKeyStoreMalformedFiles(t *testing.T) {
	fx := loadCoreVectors(t)
	K := mustMap(t, fx["key_store"])
	dir := t.TempDir()
	write := func(name, text string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		_ = os.Chmod(p, 0o600)
		return p
	}
	classicalSeed := mustString(t, K["classical_seed"])
	pqcSeed := mustString(t, K["pqc_seed"])
	mustJSON := func(value any) string {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		return string(data)
	}
	_, err := LoadHybridKeypair(write("a.json", "{not json"))
	expectKeyStoreError(t, err, "key file is unreadable or malformed")
	_, err = LoadHybridKeypair(write("b.json", mustJSON(map[string]any{
		"classical_seed": classicalSeed, "pqc_seed": pqcSeed, "schema": "wrong",
	})))
	expectKeyStoreError(t, err, "key file schema is not supported")
	_, err = LoadHybridKeypair(write("c.json", mustJSON(map[string]any{
		"classical_seed": classicalSeed, "pqc_seed": pqcSeed,
	})))
	expectKeyStoreError(t, err, "key file has unexpected fields")
	_, err = LoadHybridKeypair(write("d.json", mustJSON(map[string]any{
		"classical_seed": classicalSeed, "pqc_seed": pqcSeed, "schema": KeyStoreSchema, "extra": 1,
	})))
	expectKeyStoreError(t, err, "key file has unexpected fields")
	_, err = LoadHybridKeypair(write("e.json", mustJSON(map[string]any{
		"schema": KeyStoreSchema, "classical_seed": "zz", "pqc_seed": pqcSeed,
	})))
	expectKeyStoreError(t, err, "key seeds must be hex")
	_, err = LoadHybridKeypair(write("f.json", mustJSON(map[string]any{
		"schema": KeyStoreSchema, "classical_seed": strings.Repeat("00", 16), "pqc_seed": pqcSeed,
	})))
	expectKeyStoreError(t, err, "key seeds must be 32 bytes each")
	_, err = LoadHybridKeypair(write("g.json", mustJSON(map[string]any{
		"classical_seed": classicalSeed, "pqc_seed": pqcSeed, "schema": KeyStoreSchema,
	})+strings.Repeat(" ", 70000)))
	expectKeyStoreError(t, err, "key file is too large")
	linkTarget := write("h.json", mustJSON(map[string]any{
		"classical_seed": classicalSeed, "pqc_seed": pqcSeed, "schema": KeyStoreSchema,
	}))
	link := filepath.Join(dir, "link.json")
	if trySymlink(linkTarget, link) {
		_, err = LoadHybridKeypair(link)
		expectKeyStoreError(t, err, "outside the project tree and not a symlink")
	}
	insideTarget := filepath.Join(ProjectRoot, "test", "fixtures", "tls", "server.key")
	linkInside := filepath.Join(dir, "link-inside.json")
	if trySymlink(insideTarget, linkInside) {
		_, err = LoadHybridKeypair(linkInside)
		expectKeyStoreError(t, err, "outside the project tree and not a symlink")
	}
}

func TestKeyStoreRootCwdStillRefusesDescendants(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("chdir to filesystem root is POSIX-only in the TS suite")
	}
	dir := t.TempDir()
	before, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	target := filepath.Join(dir, "root-cwd.json")
	defer func() {
		_ = os.Chdir(before)
		_ = os.Remove(target)
	}()
	if err := os.Chdir("/"); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	kp, err := GenerateHybridKeyPair()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	err = SaveHybridKeypair(kp, target)
	expectKeyStoreError(t, err, "outside the project tree and not a symlink")
}

func TestKeyStoreDoubleDotNameRefused(t *testing.T) {
	target := filepath.Join(ProjectRoot, fmt.Sprintf("..test-key-%d.json", os.Getpid()))
	defer os.Remove(target)
	kp, err := GenerateHybridKeyPair()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	err = SaveHybridKeypair(kp, target)
	expectKeyStoreError(t, err, "outside the project tree and not a symlink")
	if _, statErr := os.Stat(target); !os.IsNotExist(statErr) {
		t.Fatalf("double-dot key file exists at %s", target)
	}
}
