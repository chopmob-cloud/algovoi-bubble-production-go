// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"errors"
	"strings"
	"testing"
)

func surfacingCustodianFromFixture(t *testing.T, S map[string]any) *Custodian {
	t.Helper()
	raw := mustMap(t, S["custodian"])
	pub, err := HybridPublicKeyFromDict(raw["public"])
	if err != nil {
		t.Fatalf("custodian public: %v", err)
	}
	cust, err := NewCustodian(CustodianInput{
		CustodianID:     mustString(t, raw["custodian_id"]),
		Domain:          mustString(t, raw["domain"]),
		ShareCommitment: mustString(t, raw["share_commitment"]),
		Public:          pub,
	})
	if err != nil {
		t.Fatalf("custodian: %v", err)
	}
	return cust
}

func TestSurfacingMonitorAcceptsPythonRecord(t *testing.T) {
	fx := loadCoreVectors(t)
	S := mustMap(t, fx["surfacing"])
	cust := surfacingCustodianFromFixture(t, S)
	monitor, err := NewSurfacingMonitor([]*Custodian{cust})
	if err != nil {
		t.Fatalf("monitor: %v", err)
	}
	seen := make([]string, 0)
	anchor := SurfacingAnchorFunc(func(digest string) (any, error) {
		seen = append(seen, digest)
		return map[string]any{"digest": digest, "anchor_id": "anchor-1"}, nil
	})
	digest, err := monitor.Submit(S["record"], anchor)
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	if digest != mustString(t, S["digest"]) {
		t.Fatalf("digest mismatch: got %s want %s", digest, mustString(t, S["digest"]))
	}
	assertStringsEqual(t, seen, stringsFromFixture(t, S["anchor_calls"]))
	report, err := monitor.Evaluate(5)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	assertCanonEqual(t, report.ToDict(), S["report"])
	if !report.OK || report.SharesDestroyed || !report.DestructionIndependent {
		t.Fatalf("unexpected report flags: %+v", report)
	}
	later, err := monitor.Evaluate(6)
	if err != nil {
		t.Fatalf("evaluate later: %v", err)
	}
	assertCanonEqual(t, later.ToDict(), S["report_later"])
	if later.OK || !later.RequiresRotation {
		t.Fatalf("unexpected later flags: %+v", later)
	}
}

func TestSurfacingCounterStrictAndAnchorBinding(t *testing.T) {
	fx := loadCoreVectors(t)
	S := mustMap(t, fx["surfacing"])
	cust := surfacingCustodianFromFixture(t, S)
	monitor, _ := NewSurfacingMonitor([]*Custodian{cust})
	okAnchor := SurfacingAnchorFunc(func(digest string) (any, error) {
		return map[string]any{"digest": digest, "anchor_id": "a"}, nil
	})
	if _, err := monitor.Submit(S["record"], okAnchor); err != nil {
		t.Fatalf("first submit: %v", err)
	}
	expectSurfacingError := func(err error, contains string) {
		t.Helper()
		if err == nil {
			t.Fatalf("expected error containing %q, got nil", contains)
		}
		var target *SurfacingError
		if !errors.As(err, &target) {
			t.Fatalf("expected SurfacingError, got %T %v", err, err)
		}
		if !strings.Contains(err.Error(), contains) {
			t.Fatalf("error %q missing %q", err.Error(), contains)
		}
	}
	_, err := monitor.Submit(S["record"], okAnchor)
	expectSurfacingError(err, "strictly increasing")
	d2, err := monitor.Submit(S["record2"], okAnchor)
	if err != nil {
		t.Fatalf("second submit: %v", err)
	}
	if d2 == mustString(t, S["digest"]) {
		t.Fatal("record2 digest should differ")
	}
	_, err = monitor.Submit(S["record2"], okAnchor)
	expectSurfacingError(err, "strictly increasing")

	breaking, _ := NewSurfacingMonitor([]*Custodian{cust})
	_, err = breaking.Submit(S["record"], nil)
	expectSurfacingError(err, "external anchor is required")
	_, err = breaking.Submit(S["record"], "x")
	expectSurfacingError(err, "anchor must be callable")
	_, err = breaking.Submit(S["record"], SurfacingAnchorFunc(func(string) (any, error) { return "nope", nil }))
	expectSurfacingError(err, "anchor receipt must be a mapping")
	_, err = breaking.Submit(S["record"], SurfacingAnchorFunc(func(string) (any, error) {
		return map[string]any{"digest": strings.Repeat("00", 32), "anchor_id": "a"}, nil
	}))
	expectSurfacingError(err, "does not bind this record")
	_, err = breaking.Submit(S["record"], SurfacingAnchorFunc(func(digest string) (any, error) {
		return map[string]any{"digest": digest, "anchor_id": "  "}, nil
	}))
	expectSurfacingError(err, "must identify its anchor")
	_, err = breaking.Submit(S["record"], SurfacingAnchorFunc(func(string) (any, error) {
		return nil, errors.New("down")
	}))
	expectSurfacingError(err, "anchor failed")
	relaxed, err := NewSurfacingMonitor([]*Custodian{cust}, false)
	if err != nil {
		t.Fatalf("relaxed: %v", err)
	}
	digest, err := relaxed.Submit(S["record"], nil)
	if err != nil || digest != mustString(t, S["digest"]) {
		t.Fatalf("relaxed submit: %v %s", err, digest)
	}
}

func TestSurfacingMalformedRecordsAndRegistriesFailClosed(t *testing.T) {
	fx := loadCoreVectors(t)
	S := mustMap(t, fx["surfacing"])
	cust := surfacingCustodianFromFixture(t, S)
	monitor, _ := NewSurfacingMonitor([]*Custodian{cust})
	anchor := SurfacingAnchorFunc(func(digest string) (any, error) {
		return map[string]any{"digest": digest, "anchor_id": "a"}, nil
	})
	expectSurfacing := func(err error, contains string) {
		t.Helper()
		if err == nil {
			t.Fatalf("expected error containing %q, got nil", contains)
		}
		var target *SurfacingError
		if !errors.As(err, &target) {
			t.Fatalf("expected SurfacingError, got %T %v", err, err)
		}
		if !strings.Contains(err.Error(), contains) {
			t.Fatalf("error %q missing %q", err.Error(), contains)
		}
	}
	mutateRecord := func(key string, value any) map[string]any {
		record := cloneJSONMap(t, mustMap(t, S["record"]))
		mustMap(t, record["payload"])[key] = value
		return record
	}
	_, err := monitor.Submit("nope", anchor)
	expectSurfacing(err, "signed statement")
	_, err = monitor.Submit(mutateRecord("extra", 1), anchor)
	expectSurfacing(err, "malformed surfacing record payload")
	_, err = monitor.Submit(mutateRecord("custodian_id", "other"), anchor)
	expectSurfacing(err, "unregistered custodian")
	_, err = monitor.Submit(mutateRecord("era", 0), anchor)
	expectSurfacing(err, "era must be")
	_, err = monitor.Submit(mutateRecord("type", "x"), anchor)
	expectSurfacing(err, "wrong surfacing schema or type")
	_, err = monitor.Submit(mutateRecord("domain", "dom-b"), anchor)
	expectSurfacing(err, "does not match registered custodian")
	_, err = monitor.Submit(mutateRecord("counter", 2), anchor)
	expectSurfacing(err, "surfacing signature is invalid")
	_, err = monitor.Evaluate(0)
	expectSurfacing(err, "era must be")

	expectMonitorError := func(registry any, contains string) {
		t.Helper()
		_, err := NewSurfacingMonitor(registry)
		if err == nil {
			t.Fatalf("expected error containing %q, got nil", contains)
		}
		var target *SurfacingError
		if !errors.As(err, &target) {
			t.Fatalf("expected SurfacingError, got %T %v", err, err)
		}
		if !strings.Contains(err.Error(), contains) {
			t.Fatalf("error %q missing %q", err.Error(), contains)
		}
	}
	expectMonitorError([]*Custodian{}, "must not be empty")
	expectMonitorError("x", "mapping or iterable")
	expectMonitorError([]*Custodian{cust, cust}, "duplicate custodian: cust-1")
	other, err := NewCustodian(CustodianInput{
		CustodianID:     "cust-2",
		Domain:          "dom-b",
		ShareCommitment: cust.ShareCommitment,
		Public:          cust.Public,
	})
	if err != nil {
		t.Fatalf("other: %v", err)
	}
	expectMonitorError([]*Custodian{cust, other}, "duplicate custodian public key across registry entries")
	sameDomain, err := NewCustodian(CustodianInput{
		CustodianID:     "cust-3",
		Domain:          cust.Domain,
		ShareCommitment: strings.Repeat("ab", 32),
		Public:          cust.Public,
	})
	if err != nil {
		t.Fatalf("sameDomain: %v", err)
	}
	// Use a distinct public key so the domain check is reached first.
	fresh, _, err := RegisterCustodian("cust-3", cust.Domain, strings.Repeat("ab", 32))
	if err != nil {
		t.Fatalf("fresh custodian: %v", err)
	}
	_ = sameDomain
	expectMonitorError([]*Custodian{cust, fresh}, "duplicate custodian domain")
	expectMonitorError(map[string]*Custodian{"k": cust}, "registry keys must match")
	expectMonitorError([]any{map[string]any{"not": "custodian"}}, "Custodian objects")
}

func TestSurfacingRecordsAndBurstReceiptsMatchPython(t *testing.T) {
	fx := loadCoreVectors(t)
	S := mustMap(t, fx["surfacing"])
	kpRaw := mustMap(t, S["key"])
	kp, err := HybridKeyPairFromPrivateSeeds(mustHex(t, kpRaw["classical_seed"]), mustHex(t, kpRaw["pqc_seed"]))
	if err != nil {
		t.Fatalf("keypair: %v", err)
	}
	custRaw := mustMap(t, S["custodian"])
	cust, err := NewCustodian(CustodianInput{
		CustodianID:     mustString(t, custRaw["custodian_id"]),
		Domain:          mustString(t, custRaw["domain"]),
		ShareCommitment: mustString(t, custRaw["share_commitment"]),
		Public:          kp.Public(),
	})
	if err != nil {
		t.Fatalf("custodian: %v", err)
	}
	rec, err := MakeSurfacingRecord(cust, kp, 5, 1)
	if err != nil {
		t.Fatalf("make record: %v", err)
	}
	fixtureRecord := mustMap(t, S["record"])
	if rec["classical_signature"] != fixtureRecord["classical_signature"] {
		t.Fatalf("record classical signature mismatch: got %v want %v", rec["classical_signature"], fixtureRecord["classical_signature"])
	}
	assertCanonEqual(t, rec["payload"], fixtureRecord["payload"])
	burst, err := MakeBurstReceipt(cust, kp, 5, 2, "authority ended")
	if err != nil {
		t.Fatalf("make burst: %v", err)
	}
	fixtureBurst := mustMap(t, S["burst"])
	if burst["classical_signature"] != fixtureBurst["classical_signature"] {
		t.Fatalf("burst classical signature mismatch: got %v want %v", burst["classical_signature"], fixtureBurst["classical_signature"])
	}
	assertCanonEqual(t, burst["payload"], fixtureBurst["payload"])
	if !VerifyBurstReceipt(S["burst"], cust) {
		t.Fatal("fixture burst did not verify")
	}
	if !VerifyBurstReceipt(S["burst"], cust, BurstVerifyOptions{ExpectedEra: intPtr(5)}) {
		t.Fatal("fixture burst expected era 5 failed")
	}
	if VerifyBurstReceipt(S["burst"], cust, BurstVerifyOptions{ExpectedEra: intPtr(4)}) {
		t.Fatal("fixture burst expected era 4 should fail")
	}
	if !VerifyBurstReceipt(burst, cust) {
		t.Fatal("fresh burst did not verify")
	}
	tampered := cloneJSONMap(t, mustMap(t, S["burst"]))
	mustMap(t, tampered["payload"])["reason"] = "x"
	if VerifyBurstReceipt(tampered, cust) {
		t.Fatal("tampered burst should fail")
	}
	if VerifyBurstReceipt(S["burst"], "x") {
		t.Fatal("bad custodian should fail")
	}
	if VerifyBurstReceipt("x", cust) {
		t.Fatal("bad receipt should fail")
	}
	expectSurfacingError := func(err error, contains string) {
		t.Helper()
		if err == nil {
			t.Fatalf("expected error containing %q, got nil", contains)
		}
		var target *SurfacingError
		if !errors.As(err, &target) {
			t.Fatalf("expected SurfacingError, got %T %v", err, err)
		}
		if contains != "" && !strings.Contains(err.Error(), contains) {
			t.Fatalf("error %q missing %q", err.Error(), contains)
		}
	}
	_, err = MakeSurfacingRecord(cust, kp, 0, 1)
	expectSurfacingError(err, "")
	_, err = MakeSurfacingRecord(cust, kp, 1, 0)
	expectSurfacingError(err, "")
	_, err = MakeBurstReceipt(cust, kp, 1, -1, "x")
	expectSurfacingError(err, "")
	_, err = MakeBurstReceipt(cust, kp, 1, 1, " ")
	expectSurfacingError(err, "")
	_, err = MakeSurfacingRecord(cust, mustGenerateKeyPair(t), 1, 1)
	expectSurfacingError(err, "does not match custodian")

	freshCust, freshKey, err := RegisterCustodian("c-9", "dom-9", strings.Repeat("cd", 32))
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if freshCust.Domain != "dom-9" {
		t.Fatal("fresh domain mismatch")
	}
	assertCanonEqual(t, freshCust.Public.ToDict(), freshKey.Public().ToDict())
	_, _, err = RegisterCustodian("c-9", "dom-9", "short")
	expectSurfacingError(err, "")
}

func mustGenerateKeyPair(t *testing.T) *HybridKeyPair {
	t.Helper()
	kp, err := GenerateHybridKeyPair()
	if err != nil {
		t.Fatalf("generate keypair: %v", err)
	}
	return kp
}
