// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"errors"
	"strings"
	"testing"

	"github.com/chopmob-cloud/algovoi-bubble-production-go/core"
)

func TestGermlineSomaOpensPythonApprovalAndRotates(t *testing.T) {
	fx := loadCoreVectors(t)
	G := mustMap(t, fx["germline_soma"])
	pc := mustMap(t, fx["production_common"])
	kp, err := HybridKeyPairFromPrivateSeeds(mustHex(t, pc["classical_seed"]), mustHex(t, pc["pqc_seed"]))
	if err != nil {
		t.Fatalf("keypair: %v", err)
	}
	germline, err := CreateGermline(kp)
	if err != nil {
		t.Fatalf("create germline: %v", err)
	}
	assertCanonEqual(t, germline.Public().ToDict(), G["germline_public"])
	if germline.String() != "GermlineAuthority(<governance key hidden>)" {
		t.Fatalf("unexpected string: %s", germline.String())
	}
	soma, err := CreateSoma(&SomaOptions{
		Root:       mustHex(t, G["soma_root"]),
		Generation: intPtr(mustInt(t, G["generation"])),
		Era:        intPtr(mustInt(t, G["era"])),
	})
	if err != nil {
		t.Fatalf("create soma: %v", err)
	}
	if soma.Commitment() != mustString(t, G["commitment"]) {
		t.Fatal("commitment mismatch")
	}
	somaKey, err := soma.EraKey()
	if err != nil || core.BytesToHex(somaKey) != mustString(t, G["era_key"]) {
		t.Fatalf("era key mismatch: %v %x", err, somaKey)
	}
	newRoot := mustHex(t, G["new_root"])
	approval, err := ApproveRotation(germline, soma, newRoot, "rotating the soma")
	if err != nil {
		t.Fatalf("approve rotation: %v", err)
	}
	fixtureApproval := mustMap(t, G["approval"])
	if approval["classical_signature"] != fixtureApproval["classical_signature"] {
		t.Fatalf("classical signature mismatch:\n got %v\nwant %v", approval["classical_signature"], fixtureApproval["classical_signature"])
	}
	digest, err := ApprovalDigest(approval)
	if err != nil || digest != mustString(t, G["approval_digest"]) {
		t.Fatalf("approval digest mismatch: %v %q", err, digest)
	}
	if approval["suite_id"] != ProductionSuite {
		t.Fatal("suite mismatch")
	}
	era := mustInt(t, G["era"])
	if !VerifySignedStatement(G["approval"], germline.Public(), VerifyOptions{ExpectedSuite: ProductionSuite, ExpectedEra: era}) {
		t.Fatal("fixture approval did not verify")
	}
	if !VerifySignedStatement(approval, germline.Public(), VerifyOptions{ExpectedSuite: ProductionSuite, ExpectedEra: era}) {
		t.Fatal("fresh approval did not verify")
	}
	rotatedFromFresh, err := ApplyRotation(soma, approval, newRoot, germline.Public())
	if err != nil || rotatedFromFresh.Era != mustInt(t, mustMap(t, G["rotated"])["era"]) {
		t.Fatalf("rotate fresh: %v", err)
	}
	fixturePublic, err := HybridPublicKeyFromDict(G["germline_public"])
	if err != nil {
		t.Fatalf("germline public: %v", err)
	}
	rotated, err := ApplyRotation(soma, G["approval"], newRoot, fixturePublic)
	if err != nil {
		t.Fatalf("rotate fixture approval: %v", err)
	}
	rotatedFixture := mustMap(t, G["rotated"])
	if rotated.Generation != mustInt(t, rotatedFixture["generation"]) ||
		rotated.Era != mustInt(t, rotatedFixture["era"]) ||
		rotated.Commitment() != mustString(t, rotatedFixture["commitment"]) {
		t.Fatalf("rotated mismatch: %+v", rotated)
	}
	rotatedKey, err := rotated.EraKey()
	if err != nil || core.BytesToHex(rotatedKey) != mustString(t, rotatedFixture["era_key"]) {
		t.Fatalf("rotated era key mismatch: %v", err)
	}
	if core.BytesToHex(rotated.Root()) != mustString(t, G["new_root"]) {
		t.Fatal("rotated root mismatch")
	}
	explicitKey, err := rotated.EraKey(rotated.Era)
	if err != nil || core.BytesToHex(explicitKey) != mustString(t, rotatedFixture["era_key"]) {
		t.Fatal("explicit era key mismatch")
	}
	lifeKey, err := core.KeyAt(mustHex(t, G["soma_root"]), era)
	if err != nil || core.BytesToHex(lifeKey) != mustString(t, G["era_key"]) {
		t.Fatal("life key mismatch")
	}
}

func TestGermlineSomaRotationRefusals(t *testing.T) {
	fx := loadCoreVectors(t)
	G := mustMap(t, fx["germline_soma"])
	pc := mustMap(t, fx["production_common"])
	kp, _ := HybridKeyPairFromPrivateSeeds(mustHex(t, pc["classical_seed"]), mustHex(t, pc["pqc_seed"]))
	germline, _ := CreateGermline(kp)
	soma, _ := CreateSoma(&SomaOptions{
		Root:       mustHex(t, G["soma_root"]),
		Generation: intPtr(mustInt(t, G["generation"])),
		Era:        intPtr(mustInt(t, G["era"])),
	})
	pub := germline.Public()
	newRoot := mustHex(t, G["new_root"])
	approval := G["approval"]
	expectRotationError := func(err error, contains string) {
		t.Helper()
		if err == nil {
			t.Fatalf("expected error containing %q, got nil", contains)
		}
		var target *GermlineSomaError
		if !errors.As(err, &target) {
			t.Fatalf("expected GermlineSomaError via unwrap, got %T %v", err, err)
		}
		if !strings.Contains(err.Error(), contains) {
			t.Fatalf("error %q missing %q", err.Error(), contains)
		}
	}
	_, err := ApplyRotation(soma, approval, mustHex(t, G["soma_root"]), pub)
	expectRotationError(err, "new soma root does not match")
	_, err = ApplyRotation(soma, approval, make([]byte, 31), pub)
	expectRotationError(err, "new soma root")
	_, err = ApplyRotation(soma, approval, newRoot, pub, "other")
	expectRotationError(err, "unsupported approval type")
	otherGerm, _ := CreateGermline(nil)
	_, err = ApplyRotation(soma, approval, newRoot, otherGerm.Public())
	expectRotationError(err, "signature is invalid")
	older, _ := CreateSoma(&SomaOptions{
		Root:       mustHex(t, G["soma_root"]),
		Generation: intPtr(mustInt(t, G["generation"])),
		Era:        intPtr(mustInt(t, G["era"]) - 1),
	})
	_, err = ApplyRotation(older, approval, newRoot, pub)
	expectRotationError(err, "signature is invalid")
	tampered := cloneJSONMap(t, mustMap(t, approval))
	mustMap(t, tampered["payload"])["generation"] = 99
	_, err = ApplyRotation(soma, tampered, newRoot, pub)
	expectRotationError(err, "signature is invalid")

	_, err = ApproveRotation(germline, soma, newRoot, "   ")
	expectRotationError(err, "reason")
	_, err = ApproveRotation(germline, soma, newRoot, strings.Repeat("x", 257))
	expectRotationError(err, "reason")
	_, err = ApproveRotation(germline, soma, make([]byte, 33), "ok")
	expectRotationError(err, "new soma root")
	_, err = ApproveRotation(nil, soma, newRoot, "ok")
	expectRotationError(err, "germline must be")
}

func TestGermlineSomaVeto(t *testing.T) {
	fx := loadCoreVectors(t)
	G := mustMap(t, fx["germline_soma"])
	pc := mustMap(t, fx["production_common"])
	kp, _ := HybridKeyPairFromPrivateSeeds(mustHex(t, pc["classical_seed"]), mustHex(t, pc["pqc_seed"]))
	germline, _ := CreateGermline(kp)
	digest := mustString(t, G["veto_action_digest"])
	era := mustInt(t, G["era"])
	veto, err := SignVeto(germline, digest, era, "veto action")
	if err != nil {
		t.Fatalf("sign veto: %v", err)
	}
	fixtureVeto := mustMap(t, G["veto"])
	if veto["classical_signature"] != fixtureVeto["classical_signature"] {
		t.Fatalf("veto classical signature mismatch: got %v want %v", veto["classical_signature"], fixtureVeto["classical_signature"])
	}
	if !VerifyVeto(G["veto"], germline.Public()) {
		t.Fatal("fixture veto did not verify")
	}
	if !VerifyVeto(veto, germline.Public()) {
		t.Fatal("fresh veto did not verify")
	}
	if !VerifyVeto(veto, germline.Public(), VetoVerifyOptions{ExpectedActionDigest: &digest}) {
		t.Fatal("veto expected digest failed")
	}
	if !VerifyVeto(veto, germline.Public(), VetoVerifyOptions{ExpectedEra: &era}) {
		t.Fatal("veto expected era failed")
	}
	otherDigest := strings.Repeat("00", 32)
	if VerifyVeto(veto, germline.Public(), VetoVerifyOptions{ExpectedActionDigest: &otherDigest}) {
		t.Fatal("wrong expected digest should fail")
	}
	wrongEra := era + 1
	if VerifyVeto(veto, germline.Public(), VetoVerifyOptions{ExpectedEra: &wrongEra}) {
		t.Fatal("wrong expected era should fail")
	}
	changedReason := cloneJSONMap(t, mustMap(t, veto))
	mustMap(t, changedReason["payload"])["reason"] = "changed"
	if VerifyVeto(changedReason, germline.Public()) {
		t.Fatal("changed reason should fail")
	}
	extra := cloneJSONMap(t, mustMap(t, veto))
	mustMap(t, extra["payload"])["extra"] = 1
	if VerifyVeto(extra, germline.Public()) {
		t.Fatal("extra payload field should fail")
	}
	eraChanged := copyMap(veto)
	eraChanged["era"] = era + 1
	if VerifyVeto(eraChanged, germline.Public()) {
		t.Fatal("changed statement era should fail")
	}
	if VerifyVeto("nope", germline.Public()) {
		t.Fatal("non-map veto should fail")
	}
	if VerifyVeto(veto, "nope") {
		t.Fatal("bad public should fail")
	}
	for _, tc := range []struct {
		digest string
		era    int
		reason string
	}{
		{strings.Repeat("AB", 32), 1, "x"},
		{strings.Repeat("aa", 32), 0, "x"},
		{strings.Repeat("aa", 32), 1, ""},
	} {
		_, err := SignVeto(germline, tc.digest, tc.era, tc.reason)
		var target *GermlineSomaError
		if !errors.As(err, &target) {
			t.Fatalf("expected GermlineSomaError for %+v, got %v", tc, err)
		}
	}
}

func TestGermlineSomaStateValidation(t *testing.T) {
	fx := loadCoreVectors(t)
	G := mustMap(t, fx["germline_soma"])
	expect := func(err error) {
		t.Helper()
		var target *GermlineSomaError
		if !errors.As(err, &target) {
			t.Fatalf("expected GermlineSomaError, got %v", err)
		}
	}
	_, err := CreateSoma(&SomaOptions{Root: make([]byte, 31)})
	expect(err)
	_, err = CreateSoma(&SomaOptions{Root: mustHex(t, G["soma_root"]), Generation: intPtr(-1)})
	expect(err)
	_, err = CreateSoma(&SomaOptions{Root: mustHex(t, G["soma_root"]), Era: intPtr(0)})
	expect(err)
	soma, err := CreateSoma(&SomaOptions{Root: mustHex(t, G["soma_root"]), Era: intPtr(2)})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	_, err = soma.EraKey(0)
	expect(err)
	fresh, err := CreateSoma(nil)
	if err != nil {
		t.Fatalf("fresh: %v", err)
	}
	if len(fresh.Root()) != 32 {
		t.Fatal("fresh root length")
	}
	anotherRoot, _ := CreateSomaRoot()
	if core.BytesToHex(fresh.Root()) == core.BytesToHex(anotherRoot) {
		t.Fatal("fresh roots should differ")
	}
	input := mustHex(t, G["soma_root"])
	copied, err := CreateSoma(&SomaOptions{
		Root:       input,
		Generation: intPtr(mustInt(t, G["generation"])),
		Era:        intPtr(mustInt(t, G["era"])),
	})
	if err != nil {
		t.Fatalf("copied: %v", err)
	}
	before := copied.Commitment()
	input[0] ^= 0xff
	if copied.Commitment() != before {
		t.Fatal("input mutation changed commitment")
	}
	exposed := copied.Root()
	exposed[0] ^= 0xff
	if copied.Commitment() != before {
		t.Fatal("exposed root mutation changed commitment")
	}
	if core.BytesToHex(exposed) == core.BytesToHex(copied.Root()) {
		t.Fatal("exposed root should be a copy")
	}
}
