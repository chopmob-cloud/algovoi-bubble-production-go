// SPDX-License-Identifier: Apache-2.0
package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadFixture(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "test", "fixtures", "core_vectors.json"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	fx, err := Loads(string(raw))
	if err != nil {
		t.Fatalf("parse fixture: %v", err)
	}
	return fx
}

func asMap(t *testing.T, v any) map[string]any {
	t.Helper()
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("expected object, got %T", v)
	}
	return m
}

func asList(t *testing.T, v any) []any {
	t.Helper()
	l, ok := v.([]any)
	if !ok {
		t.Fatalf("expected array, got %T", v)
	}
	return l
}

func asString(t *testing.T, v any) string {
	t.Helper()
	s, ok := v.(string)
	if !ok {
		t.Fatalf("expected string, got %T", v)
	}
	return s
}

func asInt(t *testing.T, v any) int {
	t.Helper()
	n, ok := intFromAny(v)
	if !ok {
		t.Fatalf("expected integer, got %T %v", v, v)
	}
	return n
}

func hexList(t *testing.T, v any) [][]byte {
	t.Helper()
	list := asList(t, v)
	out := make([][]byte, 0, len(list))
	for _, item := range list {
		b, err := HexToBytes(asString(t, item))
		if err != nil {
			t.Fatalf("hex: %v", err)
		}
		out = append(out, b)
	}
	return out
}

func TestCanonMatchesPython(t *testing.T) {
	fx := loadFixture(t)
	for _, raw := range asList(t, fx["canon"]) {
		sample := asMap(t, raw)
		got, err := Dumps(sample["input"])
		if err != nil {
			t.Fatalf("dumps: %v", err)
		}
		if got != asString(t, sample["dumps"]) {
			t.Fatalf("dumps mismatch:\n got %q\nwant %q", got, asString(t, sample["dumps"]))
		}
	}
}

func TestCanonFloatsAndStrictness(t *testing.T) {
	cases := []struct {
		v    any
		want string
	}{
		{float64(1.5), "1.5"},
		{float64(1e-4), "0.0001"},
		{float64(1e-5), "1e-05"},
		{float64(1e-7), "1e-07"},
		{float64(0.1), "0.1"},
		{PyFloat(math.Copysign(0, -1)), "-0.0"},
		{float64(123.456), "123.456"},
		{PyFloat(1.0), "1.0"},
		{PyFloat(1e16), "1e+16"},
		{int64(1), "1"},
		{int64(1000000000000000), "1000000000000000"},
	}
	for _, tc := range cases {
		got, err := Dumps(tc.v)
		if err != nil {
			t.Fatalf("dumps %v: %v", tc.v, err)
		}
		if got != tc.want {
			t.Fatalf("dumps %v = %q, want %q", tc.v, got, tc.want)
		}
	}
	if _, err := Dumps(math.Inf(1)); err == nil {
		t.Fatal("expected NaN/Inf refusal")
	}
	if _, err := Dumps(string([]byte{0xed, 0xa0, 0x80})); err == nil {
		t.Fatal("expected lone surrogate refusal")
	}
	keyed := map[string]any{"\u00e9": 1, "e": 2, "\U0001F600": 3, "\ue000": 4}
	got, err := Dumps(keyed)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"e": 2, "\u00e9": 1, "\ue000": 4, "\ud83d\ude00": 3}`
	if got != want {
		t.Fatalf("code point order = %s, want %s", got, want)
	}
}

func TestCanonLoadsStrictAndRoundtrips(t *testing.T) {
	if _, err := Loads(`{"a":1,"a":2}`); err == nil || !strings.Contains(err.Error(), "duplicate key: a") {
		t.Fatalf("duplicate key error = %v", err)
	}
	if _, err := Loads(`[1,2]`); err == nil {
		t.Fatal("expected top-level array refusal")
	}
	if _, err := Loads(`{"a": NaN}`); err == nil || !strings.Contains(err.Error(), "invalid constant: NaN") {
		t.Fatalf("NaN error = %v", err)
	}
	ok, err := Loads(`{"a": [1, 2], "b": "x"}`)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := Dumps(ok)
	if got != `{"a": [1, 2], "b": "x"}` {
		t.Fatalf("got %s", got)
	}
	if !Roundtrips(`{"a": [1, 2], "b": "x"}`) {
		t.Fatal("expected roundtrip")
	}
	if Roundtrips(`{"b": "x", "a": [1, 2]}`) {
		t.Fatal("expected non-roundtrip for unsorted input")
	}
	if !Roundtrips(`{"x": 1.0}`) {
		t.Fatal("expected float token roundtrip")
	}
	if Roundtrips(`{"x": 1e16}`) {
		t.Fatal("expected 1e16 non-roundtrip")
	}
	exp, _ := Loads(`{"x": 1e16}`)
	out, err := Dumps(exp)
	if err != nil {
		t.Fatal(err)
	}
	if out != `{"x": 1e+16}` {
		t.Fatalf("1e16 dumps = %s", out)
	}
	zero, _ := Loads(`{"a": -0, "b": -0.0}`)
	got, _ = Dumps(zero)
	if got != `{"a": 0, "b": -0.0}` {
		t.Fatalf("negative zero = %s", got)
	}
	proto, err := Loads(`{"__proto__": {"polluted": true}, "b": 2}`)
	if err != nil {
		t.Fatal(err)
	}
	got, _ = Dumps(proto)
	if got != `{"__proto__": {"polluted": true}, "b": 2}` {
		t.Fatalf("proto = %s", got)
	}
}

func TestEraKdfMatchesPython(t *testing.T) {
	fx := loadFixture(t)
	kdf := asMap(t, fx["era_kdf"])
	d := asMap(t, kdf["derive"])
	got, err := DeriveEraKey(
		MustHexToBytes(asString(t, kdf["secret"])),
		asString(t, d["suite_id"]), asInt(t, d["era"]),
		MustHexToBytes(asString(t, kdf["habitat_digest"])),
		MustHexToBytes(asString(t, kdf["mlkem_ct_digest"])),
		asString(t, d["purpose"]),
	)
	if err != nil {
		t.Fatal(err)
	}
	if BytesToHex(got) != asString(t, d["out"]) {
		t.Fatalf("derive mismatch")
	}
	rs := asMap(t, kdf["ratchet_step"])
	step, err := RatchetStep(MustHexToBytes(asString(t, rs["prev"])), asInt(t, rs["era"]), asString(t, rs["purpose"]))
	if err != nil {
		t.Fatal(err)
	}
	if BytesToHex(step) != asString(t, rs["out"]) {
		t.Fatalf("ratchet mismatch")
	}
	if _, err := DeriveEraKey(MustHexToBytes(asString(t, kdf["secret"])), asString(t, d["suite_id"]), asInt(t, d["era"]), nil, MustHexToBytes(asString(t, kdf["mlkem_ct_digest"])), "era"); err == nil {
		t.Fatal("expected empty habitat refusal")
	}
	if _, err := DeriveEraKey(MustHexToBytes(asString(t, kdf["secret"])), asString(t, d["suite_id"]), 1025, MustHexToBytes(asString(t, kdf["habitat_digest"])), MustHexToBytes(asString(t, kdf["mlkem_ct_digest"])), "era"); err == nil {
		t.Fatal("expected era refusal")
	}
}

func TestBubbleLifeMatchesPython(t *testing.T) {
	fx := loadFixture(t)
	life := asMap(t, fx["bubble_life"])
	seed := MustHexToBytes(asString(t, life["seed"]))
	k3, err := KeyAt(seed, 3)
	if err != nil {
		t.Fatal(err)
	}
	if BytesToHex(k3) != asString(t, asMap(t, life["key_at"])["3"]) {
		t.Fatal("key_at mismatch")
	}
	sealKey, err := KeyAt(seed, 7)
	if err != nil {
		t.Fatal(err)
	}
	seal := asMap(t, life["seal"])
	if BytesToHex(sealKey) != asString(t, seal["key"]) {
		t.Fatal("seal key mismatch")
	}
	opened, err := Open(sealKey, MustHexToBytes(asString(t, seal["blob"])), asInt(t, seal["epoch"]), MustHexToBytes(asString(t, seal["habitat"])))
	if err != nil {
		t.Fatal(err)
	}
	if BytesToHex(opened) != asString(t, seal["plaintext"]) {
		t.Fatal("open mismatch")
	}
	if _, err := Open(sealKey, MustHexToBytes(asString(t, seal["blob"])), 8, MustHexToBytes(asString(t, seal["habitat"]))); err == nil {
		t.Fatal("expected wrong epoch refusal")
	}
	blob, err := Seal(sealKey, []byte("fresh"), 7, []byte("h"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := Open(sealKey, blob, 7, []byte("h"))
	if err != nil || string(pt) != "fresh" {
		t.Fatalf("roundtrip: %q %v", pt, err)
	}
	blob[len(blob)-1] ^= 1
	if _, err := Open(sealKey, blob, 7, []byte("h")); err == nil {
		t.Fatal("expected tamper refusal")
	}
	p, _ := DeathPolicy(2)
	if h, _ := LifeHealth(p, 2); h != "alive" {
		t.Fatal("health alive")
	}
	if h, _ := LifeHealth(p, 3); h != "dead" {
		t.Fatal("health dead")
	}
	d, _ := DormancyPolicy(1, 3)
	if ok, _ := LifeOpenable(d, 2, 5, 2); !ok {
		t.Fatal("expected openable")
	}
	if ok, _ := LifeOpenable(d, 1, 5, 2); ok {
		t.Fatal("expected not openable")
	}
	if n, _ := Advance(1); n != 2 {
		t.Fatal("advance")
	}
}

func TestShamirAndCustody(t *testing.T) {
	fx := loadFixture(t)
	custody := asMap(t, fx["era_custody"])
	shards := hexList(t, custody["shards"])
	if ShamirCommitment(shards[0]) != asString(t, fx["shamir_commitment"]) {
		t.Fatal("commitment mismatch")
	}
	parts, err := SplitSecret([]byte("00112233445566778899aabbccddeeff"), 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := CombineShards(parts.Shards[:2], 2)
	if err != nil || !bytes.Equal(rec, []byte("00112233445566778899aabbccddeeff")) {
		t.Fatal("combine mismatch")
	}
	if _, err := CombineVerified(parts.Shards[:2], 2, []string{parts.Commitments[1], parts.Commitments[0]}); err == nil {
		t.Fatal("expected commitment mismatch")
	}
	if _, err := CombineVerified(parts.Shards[:2], 2, parts.Commitments); err != nil {
		t.Fatal(err)
	}
	meta := asMap(t, custody["metadata"])
	root, err := ReconstructRoot(shards[:2], meta)
	if err != nil {
		t.Fatal(err)
	}
	if BytesToHex(root) != asString(t, custody["root"]) {
		t.Fatal("root mismatch")
	}
	bad := map[string]any{}
	for k, v := range meta {
		bad[k] = v
	}
	bad["root_commitment"] = strings.Repeat("00", 32)
	if _, err := ReconstructRoot(shards[:2], bad); err == nil {
		t.Fatal("expected bad root commitment refusal")
	}
	badHex := map[string]any{}
	for k, v := range meta {
		badHex[k] = v
	}
	comms := asList(t, meta["commitments"])
	badComms := append([]any{}, comms...)
	badComms[0] = strings.Repeat("zz", 32)
	badHex["commitments"] = badComms
	if _, err := ValidateMetadata(badHex); err == nil || !strings.Contains(err.Error(), "64-character hex strings") {
		t.Fatalf("bad commitment error = %v", err)
	}
	freshRoot := bytes.Repeat([]byte{0xaa}, 32)
	fresh, err := SplitRoot(freshRoot, 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	gotRoot, err := ReconstructRoot(fresh.Shards[1:], fresh.Metadata)
	if err != nil || !bytes.Equal(gotRoot, freshRoot) {
		t.Fatal("fresh root mismatch")
	}
	ctx := NewRootCustody(shards, meta)
	if _, err := ctx.Enter(); err != nil {
		t.Fatal(err)
	}
	k, err := ctx.KeyAt(1)
	if err != nil || BytesToHex(k) != asString(t, custody["root"]) {
		t.Fatal("custody key mismatch")
	}
	if _, err := ctx.Seal([]byte{1}, 1, []byte("h")); err == nil {
		t.Fatal("expected seal refusal")
	}
	ctx.Exit()
	if _, err := ctx.KeyAt(1); err == nil {
		t.Fatal("expected closed refusal")
	}
	if _, err := ctx.Enter(); err == nil {
		t.Fatal("expected reenter refusal")
	}
}

func TestSignBindingMatchesPython(t *testing.T) {
	fx := loadFixture(t)
	sb := asMap(t, fx["sign_binding"])
	ctx, err := ContextString("bubble-production-v1", 7)
	if err != nil || ctx != asString(t, sb["context"]) {
		t.Fatalf("context = %q %v", ctx, err)
	}
	if _, err := ContextString("bad|suite", 0); err == nil {
		t.Fatal("expected bad suite refusal")
	}
	edPriv, err := Ed25519FromPrivateBytes(MustHexToBytes(asString(t, sb["classical_seed"])))
	if err != nil {
		t.Fatal(err)
	}
	pqcPriv, err := PQCKeyFromSeed(MustHexToBytes(asString(t, sb["pqc_seed"])))
	if err != nil {
		t.Fatal(err)
	}
	if BytesToHex(edPriv.PublicKey().PublicBytesRaw()) != asString(t, sb["classical_public"]) {
		t.Fatal("ed public mismatch")
	}
	if BytesToHex(pqcPriv.PublicKey().PublicBytesRaw()) != asString(t, sb["pqc_public"]) {
		t.Fatal("pqc public mismatch")
	}
	payload := []byte("hello payload")
	bundle, err := BundleFor(edPriv, pqcPriv, "bubble-production-v1", 7, payload)
	if err != nil {
		t.Fatal(err)
	}
	if !bundle.Verify(edPriv.PublicKey(), pqcPriv.PublicKey(), "bubble-production-v1", 7, payload) {
		t.Fatal("expected verify")
	}
	if bundle.Verify(edPriv.PublicKey(), pqcPriv.PublicKey(), "bubble-production-v1", 8, payload) {
		t.Fatal("expected era refusal")
	}
}

func TestChainContextMatchesPython(t *testing.T) {
	fx := loadFixture(t)
	cc := asMap(t, fx["chain_context"])
	evm, err := MakeHabitatDigestEvm(11155111, "sepolia")
	if err != nil || BytesToHex(evm) != asString(t, cc["evm_sepolia"]) {
		t.Fatalf("sepolia mismatch: %v", err)
	}
	eth, err := MakeHabitatDigestEvm(1, "ethereum")
	if err != nil || BytesToHex(eth) != asString(t, cc["evm_ethereum"]) {
		t.Fatalf("ethereum mismatch: %v", err)
	}
	near, err := MakeHabitatDigestNamed("near:mainnet")
	if err != nil || BytesToHex(near) != asString(t, cc["named_near"]) {
		t.Fatalf("named mismatch: %v", err)
	}
	if _, err := MakeHabitatDigestEvm(0, "x"); err == nil {
		t.Fatal("expected zero chain id refusal")
	}
	if _, err := MakeHabitatDigestEvm(1, "bad\x00name"); err == nil {
		t.Fatal("expected NUL refusal")
	}
	if _, err := MakeHabitatDigestNamed(""); err == nil {
		t.Fatal("expected empty name refusal")
	}
}

func tempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "algovoi-bp-go-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestEpochStoreFixtureAndLifecycle(t *testing.T) {
	fx := loadFixture(t)
	f := asMap(t, fx["epoch_store"])
	vaultKey := MustHexToBytes(asString(t, f["vault_key"]))
	store, err := NewEpochStore(filepath.Join("..", "test", "fixtures", asString(t, f["dir"])), asInt(t, f["window"]))
	if err != nil {
		t.Fatal(err)
	}
	eras, err := store.Eras()
	if err != nil {
		t.Fatal(err)
	}
	wantEras := asList(t, f["eras"])
	if len(eras) != len(wantEras) {
		t.Fatalf("eras = %v want %v", eras, wantEras)
	}
	for i, w := range wantEras {
		if int(eras[i]) != asInt(t, w) {
			t.Fatalf("eras = %v want %v", eras, wantEras)
		}
	}
	keys := asMap(t, f["keys"])
	k2, err := store.Get(2, vaultKey, nil)
	if err != nil || BytesToHex(k2) != asString(t, keys["2"]) {
		t.Fatal("fixture key 2 mismatch")
	}
	cur := int64(6)
	k4, err := store.Get(4, vaultKey, &cur)
	if err != nil || BytesToHex(k4) != asString(t, keys["4"]) {
		t.Fatal("fixture key 4 mismatch")
	}
	if _, err := store.Get(1, vaultKey, nil); err == nil || !strings.Contains(err.Error(), "destroyed") {
		t.Fatal("expected destroyed refusal")
	}
	if _, err := store.Get(2, bytes.Repeat([]byte{0xff}, 32), nil); err == nil {
		t.Fatal("expected wrong key refusal")
	}
	cur8 := int64(8)
	if _, err := store.Get(4, vaultKey, &cur8); err == nil || !strings.Contains(err.Error(), "outside retained window") {
		t.Fatal("expected window refusal")
	}

	dir := tempDir(t)
	s, err := NewEpochStore(dir, 3)
	if err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{7}, 32)
	if err := s.Put(5, key, vaultKey); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Get(5, vaultKey, nil); !bytes.Equal(got, key) {
		t.Fatal("put/get mismatch")
	}
	if err := s.Put(5, key, vaultKey); err == nil || !strings.Contains(err.Error(), "already stored") {
		t.Fatal("expected duplicate refusal")
	}
	if err := s.Put(0, key, vaultKey); err == nil {
		t.Fatal("expected era 0 refusal")
	}
	if err := s.Put(5, bytes.Repeat([]byte{1}, 31), vaultKey); err == nil {
		t.Fatal("expected short key refusal")
	}
	for era := 1; era <= 6; era++ {
		if era != 5 {
			if err := s.Put(int64(era), bytes.Repeat([]byte{byte(era)}, 32), vaultKey); err != nil {
				t.Fatal(err)
			}
		}
	}
	pruned, err := s.Prune(5, vaultKey)
	if err != nil || len(pruned) != 1 || pruned[0] != 1 {
		t.Fatalf("prune = %v %v", pruned, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "000000000001")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("expected pruned file absent")
	}
	if err := s.Put(1, key, vaultKey); err == nil || !strings.Contains(err.Error(), "resurrect") {
		t.Fatal("expected resurrect refusal")
	}
	d1, err := s.Destroy(2, vaultKey)
	if err != nil || !d1 {
		t.Fatalf("destroy = %v %v", d1, err)
	}
	d2, err := s.Destroy(2, vaultKey)
	if err != nil || d2 {
		t.Fatalf("second destroy = %v %v", d2, err)
	}
	if _, err := s.Prune(7, bytes.Repeat([]byte{0xab}, 32)); err == nil {
		t.Fatal("expected wrong vault key prune refusal")
	}
	if got, _ := s.Get(5, vaultKey, nil); !bytes.Equal(got, key) {
		t.Fatal("key 5 lost")
	}
	reopened, err := NewEpochStore(dir, 3)
	if err != nil {
		t.Fatal(err)
	}
	eras, _ = reopened.Eras()
	if len(eras) != 4 || eras[0] != 3 || eras[3] != 6 {
		t.Fatalf("reopened eras = %v", eras)
	}
}

func TestEraVerifyFixtureAndDemo(t *testing.T) {
	fx := loadFixture(t)
	f := asMap(t, fx["era_verify"])
	work := tempDir(t)
	copyDir(t, filepath.Join("..", "test", "fixtures", asString(t, f["store_dir"])), work)
	rec := asMap(t, f["record"])
	before, err := VerifySeal(rec, work, nil, 0)
	if err != nil || before.Status != "OPENED" {
		t.Fatalf("before = %+v %v", before, err)
	}
	if BytesToHex(EraDemoHabitat) != asString(t, f["demo_habitat"]) {
		t.Fatal("demo habitat mismatch")
	}
	if BytesToHex(EraDemoVaultKey) != asString(t, f["demo_vault_key"]) {
		t.Fatal("demo vault key mismatch")
	}
	wrong, err := VerifySeal(rec, work, bytes.Repeat([]byte{0}, 32), 0)
	if err != nil || wrong.Status != "REFUSED" {
		t.Fatalf("wrong key = %+v %v", wrong, err)
	}
	era := asInt(t, rec["era"])
	destroyed, err := ShredEra(work, era, nil, 0)
	if err != nil || len(destroyed) != 1 || int(destroyed[0]) != era {
		t.Fatalf("shred = %v %v", destroyed, err)
	}
	after, err := VerifySeal(rec, work, nil, 0)
	if err != nil || after.Status != "REFUSED" || !strings.Contains(strings.ToLower(after.Reason), "destroyed") {
		t.Fatalf("after = %+v %v", after, err)
	}

	demoDir := tempDir(t)
	demo, err := RunDemo(demoDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(demo.Checks) != 4 {
		t.Fatal("expected four checks")
	}
	for _, c := range demo.Checks {
		if c[1] != true {
			t.Fatalf("demo check failed: %v", c)
		}
	}

	bad := map[string]any{}
	for k, v := range rec {
		bad[k] = v
	}
	bad["format"] = "other"
	if _, err := ParseRecord(bad); err == nil {
		t.Fatal("expected format refusal")
	}
	bad["format"] = rec["format"]
	bad["era"] = 0
	if _, err := ParseRecord(bad); err == nil {
		t.Fatal("expected era refusal")
	}
	bad["era"] = rec["era"]
	bad["habitat"] = "zz"
	if _, err := ParseRecord(bad); err == nil {
		t.Fatal("expected habitat refusal")
	}
	bad["habitat"] = rec["habitat"]
	bad["blob"] = "!!!"
	if _, err := ParseRecord(bad); err == nil {
		t.Fatal("expected blob refusal")
	}
	bad["blob"] = rec["blob"]
	bad["plaintext_sha256"] = "00"
	if _, err := ParseRecord(bad); err == nil {
		t.Fatal("expected digest refusal")
	}
	if _, err := ParseRecord([]any{}); err == nil {
		t.Fatal("expected non-object refusal")
	}
	if _, err := LoadVaultKey(filepath.Join("..", "test", "fixtures", "core_vectors.json")); err == nil {
		t.Fatal("expected bad vault key refusal")
	}
}

func copyDir(t *testing.T, src, dst string) {
	t.Helper()
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, ent := range entries {
		info, err := ent.Info()
		if err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(dst, ent.Name())
		if ent.IsDir() {
			if err := os.MkdirAll(target, 0o700); err != nil {
				t.Fatal(err)
			}
			copyDir(t, filepath.Join(src, ent.Name()), target)
		} else {
			data, err := os.ReadFile(filepath.Join(src, ent.Name()))
			if err != nil {
				t.Fatal(err)
			}
			mode := os.FileMode(0o600)
			if info != nil {
				mode = info.Mode().Perm()
			}
			if err := os.WriteFile(target, data, mode); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestJSONNumberCompatibility(t *testing.T) {
	var m map[string]any
	if err := json.Unmarshal([]byte(`{"n":1}`), &m); err != nil {
		t.Fatal(err)
	}
	// Plain JSON-decoded numbers are float64 in Go; the compatibility contract
	// is that they stay numeric and integer-valued, while Loads/Dumps preserve
	// the integer lexeme for canonical callers.
	n, ok := m["n"].(float64)
	if !ok || n != 1 {
		t.Fatalf("plain JSON number = %#v (%T), want float64(1)", m["n"], m["n"])
	}
	parsed, err := Loads(`{"n":1}`)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Dumps(parsed)
	if err != nil {
		t.Fatal(err)
	}
	if got != `{"n": 1}` {
		t.Fatalf("Loads/Dumps roundtrip = %q, want integral JSON", got)
	}
}
