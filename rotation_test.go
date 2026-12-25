// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chopmob-cloud/algovoi-bubble-production-go/core"
)

type rotFixtureSetup struct {
	germline  *GermlineAuthority
	oldSoma   *SomaState
	newRoot   []byte
	plan      *RotationPlan
	ownerKp   *HybridKeyPair
	quorumKps map[string]*HybridKeyPair
	policy    *RevocationPolicy
	options   RotationManagerOptions
	F         map[string]any
}

func rotKPFromSeeds(t *testing.T, seedsAny any) *HybridKeyPair {
	t.Helper()
	list := mustList(t, seedsAny)
	if len(list) != 2 {
		t.Fatalf("seed pair must have 2 entries, got %d", len(list))
	}
	kp, err := HybridKeyPairFromPrivateSeeds(mustHex(t, list[0]), mustHex(t, list[1]))
	if err != nil {
		t.Fatalf("keypair: %v", err)
	}
	return kp
}

func rotSetup(t *testing.T, dir, mode string) *rotFixtureSetup {
	t.Helper()
	fx := loadCoreVectors(t)
	F := mustMap(t, fx["rotation"])
	germline, err := CreateGermline(rotKPFromSeeds(t, F["germline_seeds"]))
	if err != nil {
		t.Fatalf("germline: %v", err)
	}
	oldSoma, err := NewSomaState(mustHex(t, F["old_root"]), mustInt(t, F["generation"]), mustInt(t, F["era"]))
	if err != nil {
		t.Fatalf("soma: %v", err)
	}
	newRoot := mustHex(t, F["new_root"])
	plan, err := PlanRotation(oldSoma, newRoot, germline, RotationPlanOptions{Reason: "rotate", Mode: mode})
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	ownerKp := rotKPFromSeeds(t, F["owner_seeds"])
	quorumSeeds := mustMap(t, F["quorum_seeds"])
	quorumKps := map[string]*HybridKeyPair{}
	quorumPubs := map[string]any{}
	for name, seeds := range quorumSeeds {
		kp := rotKPFromSeeds(t, seeds)
		quorumKps[name] = kp
		quorumPubs[name] = kp.Public()
	}
	policy, err := NewRevocationPolicy(RevocationPolicyOptions{
		OwnerPublic:     ownerKp.Public(),
		QuorumPublics:   quorumPubs,
		QuorumThreshold: 2,
	})
	if err != nil {
		t.Fatalf("policy: %v", err)
	}
	oldSplit := mustMap(t, F["old_split"])
	newSplit := mustMap(t, F["new_split"])
	toShards := func(v any) [][]byte {
		raw := mustList(t, v)
		out := make([][]byte, len(raw))
		for i, item := range raw {
			out[i] = mustHex(t, item)
		}
		return out
	}
	options := RotationManagerOptions{
		OldShards:        toShards(oldSplit["shards"]),
		OldMetadata:      oldSplit["metadata"],
		NewShards:        toShards(newSplit["shards"]),
		NewMetadata:      newSplit["metadata"],
		GermlinePublic:   germline.Public(),
		RevocationPolicy: policy,
		StatePath:        filepath.Join(dir, "state.json"),
	}
	return &rotFixtureSetup{
		germline: germline, oldSoma: oldSoma, newRoot: newRoot, plan: plan,
		ownerKp: ownerKp, quorumKps: quorumKps, policy: policy, options: options, F: F,
	}
}

func rotAssertErrContains(t *testing.T, err error, substr string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error containing %q, got nil", substr)
	}
	if !strings.Contains(err.Error(), substr) {
		t.Fatalf("expected error containing %q, got %q", substr, err.Error())
	}
}

func rotReadState(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read state: %v", err)
	}
	state, err := core.Loads(string(raw))
	if err != nil {
		t.Fatalf("parse state: %v", err)
	}
	return state
}

func rotWriteState(t *testing.T, path string, state map[string]any) {
	t.Helper()
	data, err := json.Marshal(state)
	if err != nil {
		t.Fatalf("marshal state: %v", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write state: %v", err)
	}
}

func rotCopyFixture(t *testing.T, work string) {
	t.Helper()
	copyDir(t, filepath.Join("test", "fixtures", "rotation"), work)
}

func TestRotationResumesVerifiesFinalizesRetires(t *testing.T) {
	dir := t.TempDir()
	work := filepath.Join(dir, "rotation")
	rotCopyFixture(t, work)
	s := rotSetup(t, work, "routine")
	F := s.F

	if s.plan.ActionDigest != mustString(t, mustMap(t, F["plan"])["action_digest"]) {
		t.Fatalf("action digest mismatch")
	}
	if s.plan.OldCommitment() != s.oldSoma.Commitment() {
		t.Fatalf("old commitment mismatch")
	}
	if s.plan.NewCommitment() != rotSha256Hex(s.newRoot) {
		t.Fatalf("new commitment mismatch")
	}
	if !strings.Contains(s.plan.String(), "new_root=<redacted>") || !strings.Contains(s.plan.String(), `mode="routine"`) {
		t.Fatalf("plan string: %s", s.plan.String())
	}
	veto := mustMap(t, F["veto"])
	expectedDigest := s.plan.ActionDigest
	expectedEra := mustInt(t, F["era"])
	if !VerifyVeto(veto, s.germline.Public(), VetoVerifyOptions{ExpectedActionDigest: &expectedDigest, ExpectedEra: &expectedEra}) {
		t.Fatalf("fixture veto did not verify")
	}

	manager, err := NewRotationManager(s.plan, s.options)
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	if manager.String() != "RotationManager(<roots hidden>)" {
		t.Fatalf("manager string: %s", manager.String())
	}
	verified, err := manager.VerifyReseal()
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if mustInt(t, verified["verified"]) != mustInt(t, mustMap(t, F["verified"])["verified"]) {
		t.Fatalf("verified mismatch: %v", verified)
	}
	if _, err := manager.Finalize(FinalizeOptions{Vetoes: []any{veto}}); err == nil || !strings.Contains(err.Error(), "rotation vetoed by governance") {
		t.Fatalf("expected veto error, got %v", err)
	}
	newSoma, err := manager.Finalize()
	if err != nil {
		t.Fatalf("finalize: %v", err)
	}
	if newSoma.Era != mustInt(t, F["era"])+1 || newSoma.Generation != mustInt(t, F["generation"])+1 {
		t.Fatalf("soma transition wrong: era=%d gen=%d", newSoma.Era, newSoma.Generation)
	}
	if newSoma.Commitment() != s.plan.NewCommitment() {
		t.Fatalf("new commitment mismatch")
	}
	retired, err := manager.RetireOldRoot()
	if err != nil {
		t.Fatalf("retire: %v", err)
	}
	if retired["retired"] != true || retired["old_shards_destroyed"] != false || retired["old_commitment"] != s.plan.OldCommitment() {
		t.Fatalf("retired payload: %v", retired)
	}
	if again, err := manager.Finalize(); err != nil || again.Commitment() != newSoma.Commitment() {
		t.Fatalf("idempotent finalize: %v %v", again, err)
	}
	if _, err := manager.ResealBatch(map[string]any{"extra": map[string]any{
		"old_blob": []byte{1}, "habitat": mustHex(t, F["habitat"]),
	}}, ResealBatchOptions{BatchSize: 1}); err == nil || !strings.Contains(err.Error(), "rotation is already finalized") {
		t.Fatalf("expected finalized error, got %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(work, "state.json"))
	if err != nil {
		t.Fatalf("read state: %v", err)
	}
	text := string(raw)
	if strings.Contains(text, mustString(t, F["old_root"])) || strings.Contains(text, mustString(t, F["new_root"])) {
		t.Fatalf("state leaked root material")
	}
	state := rotReadState(t, filepath.Join(work, "state.json"))
	wantFinal := mustMap(t, F["state_final"])
	assertCanonEqual(t, state["items"], wantFinal["items"])
	assertCanonEqual(t, state["expected_items"], wantFinal["expected_items"])
	if state["expected_mac"] != wantFinal["expected_mac"] {
		t.Fatalf("expected_mac mismatch: got %v want %v", state["expected_mac"], wantFinal["expected_mac"])
	}
	if state["finalized"] != true || state["retired"] != true {
		t.Fatalf("finalized/retired wrong: %v %v", state["finalized"], state["retired"])
	}
}

func TestRotationEmptyMacRefused(t *testing.T) {
	dir := t.TempDir()
	work := filepath.Join(dir, "rotation")
	rotCopyFixture(t, work)
	statePath := filepath.Join(work, "state.json")
	s := rotSetup(t, work, "routine")
	forged := rotReadState(t, statePath)
	forged["expected_items"] = []any{}
	forged["expected_mac"] = ""
	rotWriteState(t, statePath, forged)
	manager, err := NewRotationManager(s.plan, s.options)
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	if _, err := manager.VerifyReseal(); err == nil || !strings.Contains(err.Error(), "unauthenticated") {
		t.Fatalf("expected unauthenticated, got %v", err)
	}
	if _, err := manager.Finalize(); err == nil || !strings.Contains(err.Error(), "unauthenticated") {
		t.Fatalf("expected unauthenticated, got %v", err)
	}
}

func TestRotationLegacyDowngradeRefused(t *testing.T) {
	dir := t.TempDir()
	work := filepath.Join(dir, "rotation")
	rotCopyFixture(t, work)
	statePath := filepath.Join(work, "state.json")
	s := rotSetup(t, work, "routine")
	forged := rotReadState(t, statePath)
	delete(forged, "expected_items")
	delete(forged, "expected_mac")
	items := mustMap(t, forged["items"])
	delete(items, "item-1")
	rotWriteState(t, statePath, forged)
	if _, err := NewRotationManager(s.plan, s.options); err == nil || !strings.Contains(err.Error(), "rotation state is malformed or for another plan") {
		t.Fatalf("expected malformed error, got %v", err)
	}
}

func TestRotationCopiedItemEntryRefused(t *testing.T) {
	dir := t.TempDir()
	work := filepath.Join(dir, "rotation")
	rotCopyFixture(t, work)
	statePath := filepath.Join(work, "state.json")
	s := rotSetup(t, work, "routine")
	state := rotReadState(t, statePath)
	items := mustMap(t, state["items"])
	items["item-1"] = items["item-0"]
	rotWriteState(t, statePath, state)
	manager, err := NewRotationManager(s.plan, s.options)
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	if _, err := manager.VerifyReseal(); err == nil || (!strings.Contains(err.Error(), "unauthenticated") && !strings.Contains(err.Error(), "duplicated")) {
		t.Fatalf("expected unauthenticated/duplicated, got %v", err)
	}
	if _, err := manager.Finalize(); err == nil || (!strings.Contains(err.Error(), "unauthenticated") && !strings.Contains(err.Error(), "duplicated")) {
		t.Fatalf("expected unauthenticated/duplicated, got %v", err)
	}
}

func TestRotationForgedFinalizedFlagRechecks(t *testing.T) {
	dir := t.TempDir()
	work := filepath.Join(dir, "rotation")
	rotCopyFixture(t, work)
	statePath := filepath.Join(work, "state.json")
	s := rotSetup(t, work, "routine")
	badMac := rotReadState(t, statePath)
	badMac["finalized"] = true
	badMac["expected_mac"] = strings.Repeat("0", 64)
	rotWriteState(t, statePath, badMac)
	forgedMac, err := NewRotationManager(s.plan, s.options)
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	if _, err := forgedMac.Finalize(); err == nil || !strings.Contains(err.Error(), "unauthenticated") {
		t.Fatalf("expected unauthenticated, got %v", err)
	}
	if _, err := forgedMac.RetireOldRoot(); err == nil {
		t.Fatalf("expected retire error")
	} else {
		var rotErr *RotationError
		if !errors.As(err, &rotErr) {
			t.Fatalf("expected RotationError, got %T", err)
		}
	}

	rotCopyFixture(t, work)
	forgedFlag := rotReadState(t, statePath)
	forgedFlag["finalized"] = true
	rotWriteState(t, statePath, forgedFlag)
	vetoed, err := NewRotationManager(s.plan, s.options)
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	veto := mustMap(t, s.F["veto"])
	if _, err := vetoed.Finalize(FinalizeOptions{Vetoes: []any{veto}}); err == nil || !strings.Contains(err.Error(), "vetoed") {
		t.Fatalf("expected vetoed, got %v", err)
	}
	if _, err := vetoed.RetireOldRoot(); err == nil {
		t.Fatalf("expected retire error")
	}
}

func TestRotationForgedOrTamperedStateRefused(t *testing.T) {
	dir := t.TempDir()
	work := filepath.Join(dir, "rotation")
	statePath := filepath.Join(work, "state.json")

	rotCopyFixture(t, work)
	s := rotSetup(t, work, "routine")
	forged := rotReadState(t, statePath)
	forged["expected_items"] = []any{"item-0"}
	rotWriteState(t, statePath, forged)
	bad, err := NewRotationManager(s.plan, s.options)
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	if _, err := bad.VerifyReseal(); err == nil || !strings.Contains(err.Error(), "rotation expected item set is unauthenticated") {
		t.Fatalf("expected unauthenticated, got %v", err)
	}
	if _, err := bad.Finalize(); err == nil || !strings.Contains(err.Error(), "rotation expected item set is unauthenticated") {
		t.Fatalf("expected unauthenticated, got %v", err)
	}
	if _, err := bad.RetireOldRoot(); err == nil {
		t.Fatalf("expected retire error")
	}
	forgedItems := mustMap(t, forged["items"])
	entry := mustMap(t, forgedItems["item-1"])
	if _, err := bad.ResealBatch(map[string]any{
		"item-1": map[string]any{
			"old_blob": mustHex(t, entry["old_blob"]),
			"habitat":  mustHex(t, entry["habitat"]),
		},
	}, ResealBatchOptions{BatchSize: 1}); err == nil || !strings.Contains(err.Error(), "rotation expected item set is unauthenticated") {
		t.Fatalf("expected unauthenticated, got %v", err)
	}
	after := rotReadState(t, statePath)
	assertCanonEqual(t, after["expected_items"], []any{"item-0"})
	if _, err := bad.VerifyReseal(); err == nil || !strings.Contains(err.Error(), "rotation expected item set is unauthenticated") {
		t.Fatalf("expected unauthenticated after, got %v", err)
	}

	// tamper stored new ciphertext while keeping expected_items intact
	rotCopyFixture(t, work)
	state := rotReadState(t, statePath)
	items := mustMap(t, state["items"])
	item0 := mustMap(t, items["item-0"])
	blob := mustHex(t, item0["new_blob"])
	blob[len(blob)-1] ^= 1
	item0["new_blob"] = core.BytesToHex(blob)
	rotWriteState(t, statePath, state)
	tampered, err := NewRotationManager(s.plan, s.options)
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	if _, err := tampered.VerifyReseal(); err == nil || (!strings.Contains(err.Error(), "unauthenticated") && !strings.Contains(err.Error(), "verification failed")) {
		t.Fatalf("expected unauthenticated/verification failed, got %v", err)
	}
	if _, err := tampered.Finalize(); err == nil || (!strings.Contains(err.Error(), "unauthenticated") && !strings.Contains(err.Error(), "verification failed")) {
		t.Fatalf("expected unauthenticated/verification failed, got %v", err)
	}
	if _, err := tampered.RetireOldRoot(); err == nil {
		t.Fatalf("expected retire error")
	}

	// state for another plan refused on load
	otherRoot := make([]byte, 32)
	for i := range otherRoot {
		otherRoot[i] = 9
	}
	otherPlan, err := PlanRotation(s.oldSoma, otherRoot, s.germline, RotationPlanOptions{Reason: "rotate"})
	if err != nil {
		t.Fatalf("other plan: %v", err)
	}
	otherSplit, err := core.SplitRoot(otherRoot, 2, 3)
	if err != nil {
		t.Fatalf("other split: %v", err)
	}
	otherOptions := s.options
	otherOptions.NewShards = otherSplit.Shards
	otherOptions.NewMetadata = map[string]any{
		"version": otherSplit.Version, "k": otherSplit.K, "n": otherSplit.N,
		"commitments": otherSplit.Commitments, "root_commitment": otherSplit.RootCommitment,
	}
	if _, err := NewRotationManager(otherPlan, otherOptions); err == nil || !strings.Contains(err.Error(), "rotation state is malformed or for another plan") {
		t.Fatalf("expected malformed for other plan, got %v", err)
	}
	mismatchOptions := s.options
	mismatchOptions.NewShards = otherSplit.Shards
	mismatchOptions.NewMetadata = otherOptions.NewMetadata
	if _, err := NewRotationManager(s.plan, mismatchOptions); err == nil || !strings.Contains(err.Error(), "rotation new shards do not match the approved root") {
		t.Fatalf("expected new shards mismatch, got %v", err)
	}
	if err := os.WriteFile(statePath, []byte("{not json"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := NewRotationManager(s.plan, s.options); err == nil || !strings.Contains(err.Error(), "rotation state is unreadable") {
		t.Fatalf("expected unreadable, got %v", err)
	}
}

func TestRotationFinalizedBranchRechecksApprovalAndResealData(t *testing.T) {
	dir := t.TempDir()
	work := filepath.Join(dir, "rotation")
	s := rotSetup(t, work, "routine")
	otherKeypair, err := GenerateHybridKeyPair()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	otherGermline, err := CreateGermline(otherKeypair)
	if err != nil {
		t.Fatalf("germline: %v", err)
	}
	otherApproval, err := ApproveRotation(otherGermline, s.oldSoma, s.newRoot, "rotate")
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	otherDigest, err := ApprovalDigest(otherApproval)
	if err != nil {
		t.Fatalf("digest: %v", err)
	}
	badPlan := &RotationPlan{
		OldSoma: s.oldSoma, newRoot: s.newRoot, approval: otherApproval,
		Mode: "routine", ActionDigest: otherDigest,
	}
	rec := mustMap(t, mustMap(t, s.F["state_final"])["items"])
	recItem := mustMap(t, rec["item-0"])
	oldBlob := mustHex(t, recItem["old_blob"])
	habitat := mustHex(t, recItem["habitat"])
	manager, err := NewRotationManager(badPlan, s.options)
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	data := map[string]any{"item-0": map[string]any{"old_blob": oldBlob, "habitat": habitat}}
	done, err := manager.ResealBatch(data, ResealBatchOptions{BatchSize: 1})
	if err != nil {
		t.Fatalf("reseal: %v", err)
	}
	assertStringsEqual(t, done, []string{"item-0"})
	statePath := filepath.Join(work, "state.json")
	forged := rotReadState(t, statePath)
	forged["finalized"] = true
	rotWriteState(t, statePath, forged)
	reloaded, err := NewRotationManager(badPlan, s.options)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if _, err := reloaded.Finalize(); err == nil || !strings.Contains(err.Error(), "approval signature is invalid") {
		t.Fatalf("expected approval signature invalid, got %v", err)
	}
	if _, err := reloaded.RetireOldRoot(); err == nil {
		t.Fatalf("expected retire error")
	}

	goodOptions := s.options
	goodOptions.StatePath = filepath.Join(dir, "good-state.json")
	good, err := NewRotationManager(s.plan, goodOptions)
	if err != nil {
		t.Fatalf("good manager: %v", err)
	}
	done, err = good.ResealBatch(data, ResealBatchOptions{BatchSize: 1})
	if err != nil {
		t.Fatalf("good reseal: %v", err)
	}
	assertStringsEqual(t, done, []string{"item-0"})
	flipped := append([]byte(nil), oldBlob...)
	flipped[len(flipped)-1] ^= 1
	if _, err := good.ResealBatch(map[string]any{
		"item-0": map[string]any{"old_blob": flipped, "habitat": habitat},
	}, ResealBatchOptions{BatchSize: 1}); err == nil || !strings.Contains(err.Error(), "rotation existing item does not match supplied data") {
		t.Fatalf("expected existing item mismatch, got %v", err)
	}

	otherRoot := make([]byte, 32)
	for i := range otherRoot {
		otherRoot[i] = 9
	}
	otherSplit, err := core.SplitRoot(otherRoot, 2, 3)
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	badOldOptions := s.options
	badOldOptions.OldShards = otherSplit.Shards
	badOldOptions.OldMetadata = map[string]any{
		"version": otherSplit.Version, "k": otherSplit.K, "n": otherSplit.N,
		"commitments": otherSplit.Commitments, "root_commitment": otherSplit.RootCommitment,
	}
	if _, err := NewRotationManager(s.plan, badOldOptions); err == nil || !strings.Contains(err.Error(), "rotation old shards do not match the plan") {
		t.Fatalf("expected old shards mismatch, got %v", err)
	}
}

func TestRotationProtoItemPersistsReloadsVerifies(t *testing.T) {
	dir := t.TempDir()
	s := rotSetup(t, dir, "revocation")
	manager, err := NewRotationManager(s.plan, s.options)
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	habitat := mustHex(t, s.F["habitat"])
	key, err := core.KeyAt(mustHex(t, s.F["old_root"]), mustInt(t, s.F["era"]))
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	oldBlob, err := core.Seal(key, []byte("payload-proto"), mustInt(t, s.F["era"]), habitat)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	done, err := manager.ResealBatch(map[string]any{
		"__proto__": map[string]any{"old_blob": oldBlob, "habitat": habitat},
	}, ResealBatchOptions{BatchSize: 1})
	if err != nil {
		t.Fatalf("reseal: %v", err)
	}
	assertStringsEqual(t, done, []string{"__proto__"})
	verified, err := manager.VerifyReseal()
	if err != nil || mustInt(t, verified["verified"]) != 1 {
		t.Fatalf("verify: %v %v", verified, err)
	}
	statePath := filepath.Join(dir, "state.json")
	state := rotReadState(t, statePath)
	items := mustMap(t, state["items"])
	if _, ok := items["__proto__"]; !ok {
		t.Fatalf("__proto__ item missing")
	}
	reloaded, err := NewRotationManager(s.plan, s.options)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if verified, err := reloaded.VerifyReseal(); err != nil || mustInt(t, verified["verified"]) != 1 {
		t.Fatalf("reloaded verify: %v %v", verified, err)
	}
	tampered := rotReadState(t, statePath)
	titems := mustMap(t, tampered["items"])
	tentry := mustMap(t, titems["__proto__"])
	blob := mustHex(t, tentry["new_blob"])
	blob[len(blob)-1] ^= 1
	tentry["new_blob"] = core.BytesToHex(blob)
	rotWriteState(t, statePath, tampered)
	bad, err := NewRotationManager(s.plan, s.options)
	if err != nil {
		t.Fatalf("bad manager: %v", err)
	}
	if _, err := bad.VerifyReseal(); err == nil || !strings.Contains(err.Error(), "unauthenticated") {
		t.Fatalf("expected unauthenticated, got %v", err)
	}
}

func TestRotationRevocationNeedsSignedProofs(t *testing.T) {
	dir := t.TempDir()
	s := rotSetup(t, dir, "revocation")
	resumedPlan := mustMap(t, s.F["resumed_plan"])
	if s.plan.ActionDigest != mustString(t, resumedPlan["action_digest"]) {
		t.Fatalf("resumed action digest mismatch")
	}
	manager, err := NewRotationManager(s.plan, s.options)
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	habitat := mustHex(t, s.F["habitat"])
	key, err := core.KeyAt(mustHex(t, s.F["old_root"]), mustInt(t, s.F["era"]))
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	oldBlob, err := core.Seal(key, []byte("payload-rev"), mustInt(t, s.F["era"]), habitat)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if _, err := manager.ResealBatch(map[string]any{
		"item-0": map[string]any{"old_blob": oldBlob, "habitat": habitat},
	}, ResealBatchOptions{BatchSize: 0}); err == nil || !strings.Contains(err.Error(), "batch_size must be a positive int") {
		t.Fatalf("expected batch_size error, got %v", err)
	}
	if _, err := manager.ResealBatch(map[string]any{
		"item-0": map[string]any{"old_blob": "not-bytes", "habitat": habitat},
	}); err == nil || !strings.Contains(err.Error(), "rotation item is malformed") {
		t.Fatalf("expected malformed item, got %v", err)
	}
	empty, err := manager.ResealBatch(map[string]any{}, ResealBatchOptions{BatchSize: 1})
	if err != nil || len(empty) != 0 {
		t.Fatalf("expected empty batch, got %v %v", empty, err)
	}
	done, err := manager.ResealBatch(map[string]any{
		"item-0": map[string]any{"old_blob": oldBlob, "habitat": habitat},
	}, ResealBatchOptions{BatchSize: 1})
	if err != nil {
		t.Fatalf("reseal: %v", err)
	}
	assertStringsEqual(t, done, []string{"item-0"})
	if verified, err := manager.VerifyReseal(); err != nil || mustInt(t, verified["verified"]) != 1 {
		t.Fatalf("verify: %v %v", verified, err)
	}
	if _, err := manager.RetireOldRoot(); err == nil || !strings.Contains(err.Error(), "old root cannot be retired before finalize") {
		t.Fatalf("expected retire before finalize error, got %v", err)
	}
	if _, err := manager.Finalize(); err == nil || !strings.Contains(err.Error(), "revocation requires signed owner authorization") {
		t.Fatalf("expected owner authorization error, got %v", err)
	}
	veto, err := SignVeto(s.germline, s.plan.ActionDigest, mustInt(t, s.F["era"]), "cannot block revocation")
	if err != nil {
		t.Fatalf("veto: %v", err)
	}
	if _, err := manager.Finalize(FinalizeOptions{
		Vetoes: []any{veto}, OwnerApproval: true, RevocationQuorum: true,
	}); err == nil || !strings.Contains(err.Error(), "not caller booleans") {
		t.Fatalf("expected booleans refusal, got %v", err)
	}
	ownerProof, err := SignOwnerAuthorization(s.ownerKp, s.plan, "owner approves")
	if err != nil {
		t.Fatalf("owner proof: %v", err)
	}
	quorumProofs := make([]any, 0, 2)
	for _, signer := range []string{"q1", "q2"} {
		proof, err := SignQuorumAuthorization(s.quorumKps[signer], s.plan, signer, "quorum approves")
		if err != nil {
			t.Fatalf("quorum %s: %v", signer, err)
		}
		quorumProofs = append(quorumProofs, proof)
	}
	if _, err := manager.Finalize(FinalizeOptions{
		Vetoes: []any{veto}, OwnerAuthorization: ownerProof,
	}); err == nil || !strings.Contains(err.Error(), "revocation requires signed quorum authorizations") {
		t.Fatalf("expected quorum missing, got %v", err)
	}
	forgedKeypair, err := GenerateHybridKeyPair()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	forgedOwner, err := SignOwnerAuthorization(forgedKeypair, s.plan, "forged")
	if err != nil {
		t.Fatalf("forged owner: %v", err)
	}
	if _, err := manager.Finalize(FinalizeOptions{
		Vetoes: []any{veto}, OwnerAuthorization: forgedOwner, QuorumAuthorizations: quorumProofs,
	}); err == nil || !strings.Contains(err.Error(), "revocation owner authorization is invalid") {
		t.Fatalf("expected owner invalid, got %v", err)
	}
	if _, err := manager.Finalize(FinalizeOptions{
		Vetoes: []any{veto}, OwnerAuthorization: ownerProof,
		QuorumAuthorizations: quorumProofs[:1],
	}); err == nil || !strings.Contains(err.Error(), "revocation quorum authorization threshold not met") {
		t.Fatalf("expected threshold not met, got %v", err)
	}
	if _, err := manager.Finalize(FinalizeOptions{
		Vetoes: []any{veto}, OwnerAuthorization: ownerProof,
		QuorumAuthorizations: []any{quorumProofs[0], quorumProofs[0]},
	}); err == nil || !strings.Contains(err.Error(), "revocation quorum authorization duplicates a signer") {
		t.Fatalf("expected duplicate signer, got %v", err)
	}
	if _, err := manager.Finalize(FinalizeOptions{
		Vetoes: []any{veto}, OwnerAuthorization: ownerProof,
		QuorumAuthorizations: "not-a-sequence",
	}); err == nil || !strings.Contains(err.Error(), "revocation quorum authorizations must be a sequence") {
		t.Fatalf("expected sequence error, got %v", err)
	}
	newSoma, err := manager.Finalize(FinalizeOptions{
		Vetoes: []any{veto}, OwnerAuthorization: ownerProof, QuorumAuthorizations: quorumProofs,
	})
	if err != nil {
		t.Fatalf("finalize: %v", err)
	}
	if newSoma.Commitment() != s.plan.NewCommitment() || newSoma.Era != mustInt(t, s.F["era"])+1 {
		t.Fatalf("soma mismatch")
	}
	retired, err := manager.RetireOldRoot()
	if err != nil || retired["retired"] != true {
		t.Fatalf("retire: %v %v", retired, err)
	}
}

func TestRotationPolicyAndConstructorValidation(t *testing.T) {
	dir := t.TempDir()
	s := rotSetup(t, dir, "routine")
	ownerPub := s.ownerKp.Public()

	cases := []struct {
		options RevocationPolicyOptions
		want    string
	}{
		{RevocationPolicyOptions{OwnerPublic: nil, QuorumPublics: map[string]any{"q1": ownerPub}, QuorumThreshold: 1}, "owner_public must be a HybridPublicKey"},
		{RevocationPolicyOptions{OwnerPublic: ownerPub, QuorumPublics: map[string]any{}, QuorumThreshold: 1}, "quorum_publics must be a non-empty map"},
		{RevocationPolicyOptions{OwnerPublic: ownerPub, QuorumPublics: map[string]any{"bad id": ownerPub}, QuorumThreshold: 1}, "signer id is invalid"},
		{RevocationPolicyOptions{OwnerPublic: ownerPub, QuorumPublics: map[string]any{"q1": "x"}, QuorumThreshold: 1}, "quorum public key is invalid"},
		{RevocationPolicyOptions{OwnerPublic: ownerPub, QuorumPublics: map[string]any{"q1": ownerPub}, QuorumThreshold: 2}, "threshold is invalid"},
		{RevocationPolicyOptions{OwnerPublic: ownerPub, QuorumPublics: map[string]any{"q1": ownerPub, "q2": ownerPub}, QuorumThreshold: 1}, "must be distinct"},
	}
	for _, c := range cases {
		if _, err := NewRevocationPolicy(c.options); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("expected %q, got %v", c.want, err)
		}
	}
	if _, err := PlanRotation(nil, s.newRoot, s.germline, RotationPlanOptions{Reason: "x"}); err == nil || !strings.Contains(err.Error(), "old_soma must be a SomaState") {
		t.Fatalf("expected old_soma error, got %v", err)
	}
	if _, err := PlanRotation(s.oldSoma, make([]byte, 31), s.germline, RotationPlanOptions{Reason: "x"}); err == nil || !strings.Contains(err.Error(), "new_root must be exactly 32 bytes") {
		t.Fatalf("expected new_root error, got %v", err)
	}
	if _, err := PlanRotation(s.oldSoma, s.newRoot, nil, RotationPlanOptions{Reason: "x"}); err == nil || !strings.Contains(err.Error(), "germline must be a GermlineAuthority") {
		t.Fatalf("expected germline error, got %v", err)
	}
	if _, err := PlanRotation(s.oldSoma, s.newRoot, s.germline, RotationPlanOptions{Reason: "x", Mode: "bogus"}); err == nil || !strings.Contains(err.Error(), "mode must be routine or revocation") {
		t.Fatalf("expected mode error, got %v", err)
	}
	if _, err := NewRotationManager(nil, s.options); err == nil || !strings.Contains(err.Error(), "plan must be a RotationPlan") {
		t.Fatalf("expected plan error, got %v", err)
	}
	noGermline := s.options
	noGermline.GermlinePublic = nil
	if _, err := NewRotationManager(s.plan, noGermline); err == nil || !strings.Contains(err.Error(), "germline_public is required") {
		t.Fatalf("expected germline_public error, got %v", err)
	}
	routineManager, err := NewRotationManager(s.plan, s.options)
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	if _, err := routineManager.Finalize(); err == nil || !strings.Contains(err.Error(), "rotation has no re-sealed items") {
		t.Fatalf("expected no items error, got %v", err)
	}
	if _, err := routineManager.RetireOldRoot(); err == nil || !strings.Contains(err.Error(), "old root cannot be retired before finalize") {
		t.Fatalf("expected retire error, got %v", err)
	}
	if _, err := SignOwnerAuthorization(nil, s.plan, "x"); err == nil || !strings.Contains(err.Error(), "owner signer must be a HybridKeyPair") {
		t.Fatalf("expected owner signer error, got %v", err)
	}
	if _, err := SignOwnerAuthorization(s.ownerKp, s.plan, "x"); err == nil || !strings.Contains(err.Error(), "revocation authorization requires a revocation plan") {
		t.Fatalf("expected revocation plan error, got %v", err)
	}
	if _, err := SignQuorumAuthorization(nil, s.plan, "q1", "x"); err == nil || !strings.Contains(err.Error(), "quorum signer must be a HybridKeyPair") {
		t.Fatalf("expected quorum signer error, got %v", err)
	}
}
