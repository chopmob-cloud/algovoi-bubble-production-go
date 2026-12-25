// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"errors"
	"strings"
	"testing"
)

func amphibiousRegistryFromFixture(t *testing.T, A map[string]any) map[string]*Approver {
	t.Helper()
	registry := map[string]*Approver{}
	for _, raw := range mustList(t, A["approvers"]) {
		item := mustMap(t, raw)
		pub, err := HybridPublicKeyFromDict(item["public"])
		if err != nil {
			t.Fatalf("approver public: %v", err)
		}
		approver, err := NewApprover(ApproverInput{
			ApproverID: mustString(t, item["approver_id"]),
			Domain:     mustString(t, item["domain"]),
			Phase:      mustString(t, item["phase"]),
			Public:     pub,
		})
		if err != nil {
			t.Fatalf("approver: %v", err)
		}
		registry[approver.ApproverID] = approver
	}
	return registry
}

func keypairFromFixture(t *testing.T, raw any) *HybridKeyPair {
	t.Helper()
	k := mustMap(t, raw)
	kp, err := HybridKeyPairFromPrivateSeeds(mustHex(t, k["classical_seed"]), mustHex(t, k["pqc_seed"]))
	if err != nil {
		t.Fatalf("keypair: %v", err)
	}
	return kp
}

func TestAmphibiousQuorumEvaluatesPythonApprovals(t *testing.T) {
	fx := loadCoreVectors(t)
	A := mustMap(t, fx["amphibious_quorum"])
	registry := amphibiousRegistryFromFixture(t, A)
	requestFixture := mustMap(t, A["request"])
	request, err := CreateRequest(
		mustString(t, requestFixture["request_id"]),
		mustString(t, requestFixture["action_digest"]),
		mustInt(t, requestFixture["era"]),
		mustString(t, requestFixture["nonce"]),
	)
	if err != nil {
		t.Fatalf("create request: %v", err)
	}
	assertCanonEqual(t, request, A["request"])
	approvals := mustList(t, A["approvals"])
	decision, err := EvaluateQuorum(A["request"], A["approvals"], registry, QuorumOptions{Threshold: 2})
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	assertCanonEqual(t, decision.ToDict(), A["decision"])
	if !decision.OK {
		t.Fatal("expected decision ok")
	}
	waterOnly, err := EvaluateQuorum(A["request"], []any{approvals[0]}, registry, QuorumOptions{Threshold: 2})
	if err != nil {
		t.Fatalf("water only: %v", err)
	}
	assertCanonEqual(t, waterOnly.ToDict(), A["water_only_decision"])
	if waterOnly.OK {
		t.Fatal("water-only must not be ok")
	}
	assertStringsEqual(t, waterOnly.Reasons, []string{"missing_phase:air", "insufficient_domains:1<2"})
}

func TestAmphibiousQuorumSignApproval(t *testing.T) {
	fx := loadCoreVectors(t)
	A := mustMap(t, fx["amphibious_quorum"])
	registry := amphibiousRegistryFromFixture(t, A)
	k := mustMap(t, mustMap(t, A["keys"])["water-1"])
	kp := keypairFromFixture(t, k)
	approverRaw := mustMap(t, mustList(t, A["approvers"])[0])
	approver, err := NewApprover(ApproverInput{
		ApproverID: mustString(t, approverRaw["approver_id"]),
		Domain:     mustString(t, approverRaw["domain"]),
		Phase:      mustString(t, approverRaw["phase"]),
		Public:     kp.Public(),
	})
	if err != nil {
		t.Fatalf("approver: %v", err)
	}
	signed, err := SignApproval(approver, kp, A["request"])
	if err != nil {
		t.Fatalf("sign approval: %v", err)
	}
	py := mustMap(t, mustList(t, A["approvals"])[0])
	if signed["classical_signature"] != py["classical_signature"] {
		t.Fatalf("classical signature mismatch: got %v want %v", signed["classical_signature"], py["classical_signature"])
	}
	assertCanonEqual(t, signed["payload"], py["payload"])
	if mustInt(t, signed["era"]) != mustInt(t, py["era"]) {
		t.Fatal("era mismatch")
	}
	verifyRegistry := map[string]*Approver{approver.ApproverID: approver}
	minDomains := 1
	decision, err := EvaluateQuorum(A["request"], []any{signed}, verifyRegistry, QuorumOptions{
		Threshold: 1, MinDomains: &minDomains, RequiredPhases: []string{approver.Phase},
	})
	if err != nil {
		t.Fatalf("evaluate signed: %v", err)
	}
	if !decision.OK {
		t.Fatalf("signed approval rejected: %v", decision.Reasons)
	}
	other := keypairFromFixture(t, mustMap(t, A["keys"])["air-1"])
	if _, err := SignApproval(approver, other, A["request"]); err == nil {
		t.Fatal("mismatched keypair should fail")
	} else {
		var target *AmphibiousError
		if !errors.As(err, &target) {
			t.Fatalf("expected AmphibiousError, got %v", err)
		}
	}
	badRequest := cloneJSONMap(t, mustMap(t, A["request"]))
	badRequest["nonce"] = "bad nonce!"
	if _, err := SignApproval(approver, kp, badRequest); err == nil {
		t.Fatal("bad nonce should fail")
	} else {
		var target *AmphibiousError
		if !errors.As(err, &target) {
			t.Fatalf("expected AmphibiousError, got %v", err)
		}
	}
	if _, err := SignApproval("x", kp, A["request"]); err == nil {
		t.Fatal("non-approver should fail")
	} else {
		var target *AmphibiousError
		if !errors.As(err, &target) {
			t.Fatalf("expected AmphibiousError, got %v", err)
		}
	}
	_ = registry
}

func TestAmphibiousQuorumEvaluationRejectionsFailClosed(t *testing.T) {
	fx := loadCoreVectors(t)
	A := mustMap(t, fx["amphibious_quorum"])
	reg := amphibiousRegistryFromFixture(t, A)
	request := mustMap(t, A["request"])
	approvals := mustList(t, A["approvals"])
	extraRequest := cloneJSONMap(t, request)
	extraRequest["extra"] = 1
	decision, err := EvaluateQuorum(extraRequest, A["approvals"], reg, QuorumOptions{Threshold: 2})
	if err != nil {
		t.Fatalf("malformed request: %v", err)
	}
	assertStringsEqual(t, decision.Reasons, []string{"malformed_request"})
	dupRegistry := []*Approver{reg["air-1"], reg["air-1"]}
	decision, err = EvaluateQuorum(A["request"], A["approvals"], dupRegistry, QuorumOptions{Threshold: 2})
	if err != nil {
		t.Fatalf("malformed registry: %v", err)
	}
	assertStringsEqual(t, decision.Reasons, []string{"malformed_registry"})
	decision, err = EvaluateQuorum(A["request"], "nope", reg, QuorumOptions{Threshold: 2})
	if err != nil {
		t.Fatalf("malformed approvals string: %v", err)
	}
	assertStringsEqual(t, decision.Reasons, []string{"malformed_approvals"})
	decision, err = EvaluateQuorum(A["request"], map[string]any{"0": approvals[0]}, reg, QuorumOptions{Threshold: 2})
	if err != nil {
		t.Fatalf("malformed approvals map: %v", err)
	}
	assertStringsEqual(t, decision.Reasons, []string{"malformed_approvals"})
	stranger := cloneJSONMap(t, mustMap(t, approvals[0]))
	mustMap(t, stranger["payload"])["approver_id"] = "ghost"
	decision, err = EvaluateQuorum(A["request"], []any{stranger}, reg, QuorumOptions{Threshold: 2})
	if err != nil {
		t.Fatalf("stranger: %v", err)
	}
	if len(decision.Reasons) == 0 || decision.Reasons[0] != "unregistered_approver:ghost" {
		t.Fatalf("stranger reasons: %v", decision.Reasons)
	}
	decision, err = EvaluateQuorum(A["request"], []any{approvals[0], approvals[0]}, reg, QuorumOptions{Threshold: 2})
	if err != nil {
		t.Fatalf("duplicate: %v", err)
	}
	if !bpContainsString(decision.Reasons, "duplicate_approver:water-1") {
		t.Fatalf("duplicate reasons: %v", decision.Reasons)
	}
	tampered := cloneJSONMap(t, mustMap(t, approvals[0]))
	mustMap(t, tampered["payload"])["nonce"] = "other"
	decision, err = EvaluateQuorum(A["request"], []any{tampered}, reg, QuorumOptions{Threshold: 2})
	if err != nil {
		t.Fatalf("tampered: %v", err)
	}
	if !bpContainsString(decision.Reasons, "invalid_approval:water-1") {
		t.Fatalf("tampered reasons: %v", decision.Reasons)
	}
	expectAmphibiousError := func(err error) {
		t.Helper()
		var target *AmphibiousError
		if !errors.As(err, &target) {
			t.Fatalf("expected AmphibiousError, got %v", err)
		}
	}
	_, err = EvaluateQuorum(A["request"], A["approvals"], reg, QuorumOptions{Threshold: 0})
	expectAmphibiousError(err)
	_, err = EvaluateQuorum(A["request"], A["approvals"], reg, QuorumOptions{Threshold: 1, RequiredPhases: []string{}})
	expectAmphibiousError(err)
	_, err = EvaluateQuorum(A["request"], A["approvals"], reg, QuorumOptions{Threshold: 1, RequiredPhases: []string{"water", "water"}})
	expectAmphibiousError(err)
}

func TestAmphibiousQuorumFoamMarginMatchesPython(t *testing.T) {
	fx := loadCoreVectors(t)
	A := mustMap(t, fx["amphibious_quorum"])
	okReport, err := AssessFoamMargin(map[string]any{"dom-a": 0.4, "dom-b": 0.35, "dom-c": 0.25}, FoamOptions{Threshold: 0.6})
	if err != nil {
		t.Fatalf("foam ok: %v", err)
	}
	assertCanonEqual(t, okReport.ToDict(), A["foam_ok"])
	if !okReport.OK {
		t.Fatal("foam ok expected ok")
	}
	if err := AssertFoamMargin(okReport); err != nil {
		t.Fatalf("assert foam ok: %v", err)
	}
	coarse, err := AssessFoamMargin(map[string]any{"dom-a": 0.7, "dom-b": 0.3}, FoamOptions{Threshold: 0.6})
	if err != nil {
		t.Fatalf("foam coarse: %v", err)
	}
	assertCanonEqual(t, coarse.ToDict(), A["foam_coarse"])
	if coarse.OK {
		t.Fatal("coarse expected not ok")
	}
	err = AssertFoamMargin(coarse)
	var policyErr *FoamPolicyError
	if !errors.As(err, &policyErr) || !strings.Contains(err.Error(), "foam margin refused: thin_margin, coarsened") {
		t.Fatalf("coarse assert: %v", err)
	}
	short, err := AssessFoamMargin(map[string]any{"dom-a": 0.2, "dom-b": 0.2}, FoamOptions{Threshold: 0.6})
	if err != nil {
		t.Fatalf("foam short: %v", err)
	}
	assertCanonEqual(t, short.ToDict(), A["foam_short"])
	assertStringsEqual(t, short.Reasons, []string{"insufficient_shares"})
	for _, bad := range []any{map[string]any{"nope": true}, nil} {
		err := AssertFoamMargin(bad)
		if !errors.As(err, &policyErr) {
			t.Fatalf("assert bad %v: %v", bad, err)
		}
	}
	expectAmphibious := func(err error) {
		t.Helper()
		var target *AmphibiousError
		if !errors.As(err, &target) {
			t.Fatalf("expected AmphibiousError, got %v", err)
		}
	}
	_, err = AssessFoamMargin(map[string]any{}, FoamOptions{Threshold: 0.6})
	expectAmphibious(err)
	_, err = AssessFoamMargin(map[string]any{"a": 1}, FoamOptions{Threshold: 0})
	expectAmphibious(err)
	zero := 0.0
	_, err = AssessFoamMargin(map[string]any{"a": 1}, FoamOptions{Threshold: 0.5, MaxDomainWeight: &zero})
	expectAmphibious(err)
	_, err = AssessFoamMargin(map[string]any{"a": 0}, FoamOptions{Threshold: 0.5})
	expectAmphibious(err)
	_, err = AssessFoamMargin(map[string]any{"bad domain": 1}, FoamOptions{Threshold: 0.5})
	expectAmphibious(err)
}

func TestAmphibiousRegisterApprover(t *testing.T) {
	approver, keypair, err := RegisterApprover("air-9", "dom-z", "air")
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if approver.Phase != "air" || approver.Domain != "dom-z" || approver.ApproverID != "air-9" {
		t.Fatalf("unexpected approver: %+v", approver)
	}
	assertCanonEqual(t, approver.Public.ToDict(), keypair.Public().ToDict())
	if _, _, err := RegisterApprover("x", "dom", "fire"); err == nil {
		t.Fatal("invalid phase should fail")
	} else {
		var target *AmphibiousError
		if !errors.As(err, &target) {
			t.Fatalf("expected AmphibiousError, got %v", err)
		}
	}
	if _, _, err := RegisterApprover("-bad", "dom", "air"); err == nil {
		t.Fatal("invalid approver id should fail")
	} else {
		var target *AmphibiousError
		if !errors.As(err, &target) {
			t.Fatalf("expected AmphibiousError, got %v", err)
		}
	}
}
