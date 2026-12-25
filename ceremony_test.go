// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chopmob-cloud/algovoi-bubble-production-go/core"
)

const (
	crSuite       = "bubble-production-ceremony-v1"
	crNow   int64 = 1700000000
)

func TestMain(m *testing.M) {
	if handled, code := RunCeremonyWorkerCLI(os.Args[1:]); handled {
		os.Exit(code)
	}
	os.Exit(m.Run())
}

func crDomains(t *testing.T) ([]*HybridKeyPair, map[string]*HybridPublicKey) {
	t.Helper()
	keys := make([]*HybridKeyPair, 0, 3)
	for i := 0; i < 3; i++ {
		kp, err := GenerateHybridKeyPair()
		if err != nil {
			t.Fatalf("domain key %d: %v", i, err)
		}
		keys = append(keys, kp)
	}
	return keys, map[string]*HybridPublicKey{
		"d1": keys[0].Public(), "d2": keys[1].Public(), "d3": keys[2].Public(),
	}
}

func crPolicy(t *testing.T, domainKeys map[string]*HybridPublicKey, k int) *CeremonyPolicy {
	t.Helper()
	if k == 0 {
		k = 2
	}
	policy, err := NewCeremonyPolicy(CeremonyPolicyInit{
		K: k, N: 3, DomainKeys: domainKeys,
		AllowedActions: []string{"derive_era_key", "seal", "open"},
		MaxClockSkew:   60, MaxEra: core.LifeMaxEpoch,
	})
	if err != nil {
		t.Fatalf("policy: %v", err)
	}
	return policy
}

func crRequest(t *testing.T, overrides map[string]any) map[string]any {
	t.Helper()
	values := map[string]any{
		"action":          "derive_era_key",
		"root_commitment": strings.Repeat("11", 32),
		"target_era":      4,
		"purpose":         "era-use",
		"suite_id":        crSuite,
		"certificate_id":  "cert-1",
		"topology": map[string]any{
			"k": 2, "n": 3, "domains": []any{"d1", "d2", "d3"},
		},
		"nonce":      strings.Repeat("ab", 32),
		"created_at": int64(crNow),
	}
	for key, value := range overrides {
		values[key] = value
	}
	request, err := MakeCeremonyRequest(CeremonyRequestArgs{
		Action:         values["action"],
		RootCommitment: values["root_commitment"],
		TargetEra:      values["target_era"],
		Purpose:        values["purpose"],
		SuiteID:        values["suite_id"],
		CertificateID:  values["certificate_id"],
		Topology:       values["topology"],
		Nonce:          values["nonce"],
		CreatedAt:      values["created_at"],
	})
	if err != nil {
		t.Fatalf("make request: %v", err)
	}
	return request
}

func crApprovals(t *testing.T, request map[string]any, keys []*HybridKeyPair, domains ...string) []any {
	t.Helper()
	if len(domains) == 0 {
		domains = []string{"d1", "d2"}
	}
	out := make([]any, 0, len(domains))
	for index, domain := range domains {
		approval, err := SignCeremonyApproval(keys[index], request, domain)
		if err != nil {
			t.Fatalf("approval %s: %v", domain, err)
		}
		out = append(out, approval)
	}
	return out
}

func crSplit(t *testing.T) ([]byte, *core.SplitRootResult) {
	t.Helper()
	root, err := CreateSomaRoot()
	if err != nil {
		t.Fatalf("root: %v", err)
	}
	split, err := core.SplitRoot(root, 2, 3)
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	return root, split
}

func crMetadataMap(split *core.SplitRootResult) map[string]any {
	commitments := make([]any, len(split.Metadata.Commitments))
	for i, value := range split.Metadata.Commitments {
		commitments[i] = value
	}
	return map[string]any{
		"version":         split.Metadata.Version,
		"k":               split.Metadata.K,
		"n":               split.Metadata.N,
		"commitments":     commitments,
		"root_commitment": split.Metadata.RootCommitment,
	}
}

func crSha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return core.BytesToHex(sum[:])
}

func crOperation(t *testing.T, dir string, split *core.SplitRootResult, request map[string]any, opts map[string]any) map[string]any {
	t.Helper()
	habitat := []byte("ceremony-habitat")
	plaintext := []byte("ceremony-secret")
	if value, ok := opts["plaintext"].([]byte); ok {
		plaintext = value
	}
	shards := make([]any, len(split.Shards))
	for i, shard := range split.Shards {
		shards[i] = base64.StdEncoding.EncodeToString(shard)
	}
	rootCommitment, _ := request["root_commitment"].(string)
	if len(rootCommitment) > 16 {
		rootCommitment = rootCommitment[:16]
	}
	blobHex := ""
	if blob, ok := opts["blob"].([]byte); ok {
		blobHex = core.BytesToHex(blob)
	}
	purpose, _ := request["purpose"].(string)
	return map[string]any{
		"shards":          shards,
		"metadata":        crMetadataMap(split),
		"habitat":         core.BytesToHex(habitat),
		"habitat_digest":  crSha256Hex(habitat),
		"mlkem_ct_digest": crSha256Hex([]byte("ct")),
		"purpose":         purpose,
		"plaintext":       core.BytesToHex(plaintext),
		"blob":            blobHex,
		"vault_store":     filepath.Join(dir, "vault-"+rootCommitment),
	}
}

func crCoordinator(t *testing.T, dir string, domainKeys map[string]*HybridPublicKey, opts ...CeremonyCoordinatorOptions) *CeremonyCoordinator {
	t.Helper()
	var options CeremonyCoordinatorOptions
	if len(opts) > 0 {
		options = opts[0]
	}
	if options.Clock == nil {
		options.Clock = func() int64 { return crNow }
	}
	coordinator, err := NewCeremonyCoordinator(crPolicy(t, domainKeys, 2), filepath.Join(dir, "ceremony-state.json"), options)
	if err != nil {
		t.Fatalf("coordinator: %v", err)
	}
	return coordinator
}

func crExecute(t *testing.T, coordinator *CeremonyCoordinator, request map[string]any, approvals []any, operation map[string]any) map[string]any {
	t.Helper()
	result, err := coordinator.Execute(request, approvals, map[string]any{"operation": operation})
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	return result
}

func crSpawnWorker(t *testing.T, command []string, input string) (string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, command[0], command[1:]...)
	cmd.Stdin = strings.NewReader(input)
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	env := WorkerEnvironment()
	keys := make([]string, 0, len(env))
	for key := range env {
		keys = append(keys, key)
	}
	sortStrings(keys)
	envList := make([]string, 0, len(env))
	for _, key := range keys {
		envList = append(envList, key+"="+env[key])
	}
	cmd.Env = envList
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		t.Fatalf("worker timed out; stdout=%s stderr=%s", stdout.String(), stderr.String())
	}
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code = exitErr.ExitCode()
		} else {
			t.Fatalf("worker start: %v", err)
		}
	}
	return stdout.String() + "\n" + stderr.String(), code
}

func TestCeremonyOpenReadsLegacyRootDerivedBlob(t *testing.T) {
	dir := t.TempDir()
	root, split := crSplit(t)
	keys, domainKeys := crDomains(t)
	request := crRequest(t, map[string]any{
		"action": "open", "root_commitment": split.Metadata.RootCommitment,
		"certificate_id": "cert-legacy-open", "nonce": strings.Repeat("cd", 32),
	})
	habitat := []byte("ceremony-habitat")
	key, err := core.KeyAt(root, 4)
	if err != nil {
		t.Fatalf("keyAt: %v", err)
	}
	legacyBlob, err := core.Seal(key, []byte("legacy-ceremony-secret"), 4, habitat)
	if err != nil {
		t.Fatalf("seal legacy: %v", err)
	}
	coordinator := crCoordinator(t, dir, domainKeys)
	operation := crOperation(t, dir, split, request, map[string]any{"blob": legacyBlob})
	opened := crExecute(t, coordinator, request, crApprovals(t, request, keys), operation)
	plaintextHex, _ := opened["plaintext"].(string)
	plaintext, err := core.HexToBytes(plaintextHex)
	if err != nil || string(plaintext) != "legacy-ceremony-secret" {
		t.Fatalf("legacy open plaintext = %q, %v", plaintext, err)
	}
}

func TestCeremonyDerivesEraKeyWithoutRoot(t *testing.T) {
	dir := t.TempDir()
	root, split := crSplit(t)
	keys, domainKeys := crDomains(t)
	request := crRequest(t, map[string]any{"root_commitment": split.Metadata.RootCommitment})
	metrics := NewProductionMetrics()
	coordinator := crCoordinator(t, dir, domainKeys, CeremonyCoordinatorOptions{
		Clock: func() int64 { return crNow }, Metrics: metrics,
	})
	operation := crOperation(t, dir, split, request, nil)
	// Go callers may pass the core.CustodyMetadata value directly; the worker
	// payload converts it to the JSON metadata shape.
	operation["metadata"] = split.Metadata
	result := crExecute(t, coordinator, request, crApprovals(t, request, keys), operation)
	habitat := []byte("ceremony-habitat")
	expected, err := core.DeriveEraKey(root, crSuite, 4, mustSHA256(t, habitat), mustSHA256(t, []byte("ct")), "era-use")
	if err != nil {
		t.Fatalf("derive expected: %v", err)
	}
	if result["era_key"] != core.BytesToHex(expected) {
		t.Fatalf("era_key = %v", result["era_key"])
	}
	serialized, _ := json.Marshal(result)
	if strings.Contains(string(serialized), core.BytesToHex(root)) {
		t.Fatal("result leaked root")
	}
	rendered := metrics.RenderPrometheus()
	if !strings.Contains(rendered, "ceremony_latency_seconds ") {
		t.Fatalf("metrics = %s", rendered)
	}
	if _, hasRoot := result["root"]; hasRoot {
		t.Fatal("result has root key")
	}
}

func mustSHA256(t *testing.T, data []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(data)
	return sum[:]
}

func TestCeremonySealAndOpenScopedRoundTrip(t *testing.T) {
	dir := t.TempDir()
	root, split := crSplit(t)
	keys, domainKeys := crDomains(t)
	request := crRequest(t, map[string]any{
		"action": "seal", "root_commitment": split.Metadata.RootCommitment,
		"certificate_id": "cert-seal",
	})
	coordinator := crCoordinator(t, dir, domainKeys)
	operation := crOperation(t, dir, split, request, map[string]any{"plaintext": []byte("sealed-by-ceremony")})
	sealed := crExecute(t, coordinator, request, crApprovals(t, request, keys), operation)
	blobHex, _ := sealed["blob"].(string)
	blob, err := core.HexToBytes(blobHex)
	if err != nil {
		t.Fatalf("blob hex: %v", err)
	}
	opened, err := OpenWithShares(blob, coordinator.VaultStorePath(), split.Shards, crMetadataMap(split), 4, []byte("ceremony-habitat"))
	if err != nil {
		t.Fatalf("open with shares: %v", err)
	}
	if string(opened) != "sealed-by-ceremony" {
		t.Fatalf("opened = %q", opened)
	}
	serialized, _ := json.Marshal(sealed)
	if strings.Contains(string(serialized), core.BytesToHex(root)) {
		t.Fatal("seal result leaked root")
	}
	openRequest := crRequest(t, map[string]any{
		"action": "open", "root_commitment": split.Metadata.RootCommitment,
		"certificate_id": "cert-open", "nonce": strings.Repeat("cd", 32),
	})
	openOperation := crOperation(t, dir, split, openRequest, map[string]any{"blob": blob})
	openedResult := crExecute(t, coordinator, openRequest, crApprovals(t, openRequest, keys), openOperation)
	plaintextHex, _ := openedResult["plaintext"].(string)
	plaintext, _ := core.HexToBytes(plaintextHex)
	if string(plaintext) != "sealed-by-ceremony" {
		t.Fatalf("open plaintext = %q", plaintext)
	}
}

func TestCeremonyRefusesDuplicateCertNonceBadTopologyStale(t *testing.T) {
	dir := t.TempDir()
	_, split := crSplit(t)
	keys, domainKeys := crDomains(t)
	coordinator := crCoordinator(t, dir, domainKeys)
	root := split.Metadata.RootCommitment
	request := crRequest(t, map[string]any{"root_commitment": root})
	crExecute(t, coordinator, request, crApprovals(t, request, keys), crOperation(t, dir, split, request, nil))
	duplicateCert := crRequest(t, map[string]any{
		"root_commitment": root, "nonce": strings.Repeat("cd", 32),
	})
	_, err := coordinator.Execute(duplicateCert, crApprovals(t, duplicateCert, keys), map[string]any{
		"operation": crOperation(t, dir, split, duplicateCert, nil),
	})
	var replayErr *CeremonyReplayError
	if !errors.As(err, &replayErr) || replayErr.Message != "certificate already used" {
		t.Fatalf("duplicate cert error = %T %v", err, err)
	}
	duplicateNonce := crRequest(t, map[string]any{
		"root_commitment": root, "certificate_id": "cert-2",
	})
	_, err = coordinator.Execute(duplicateNonce, crApprovals(t, duplicateNonce, keys), map[string]any{
		"operation": crOperation(t, dir, split, duplicateNonce, nil),
	})
	if !errors.As(err, &replayErr) || replayErr.Message != "nonce already used" {
		t.Fatalf("duplicate nonce error = %T %v", err, err)
	}
	badTopology := crRequest(t, map[string]any{
		"root_commitment": root, "certificate_id": "cert-3", "nonce": strings.Repeat("ef", 32),
	})
	badTopology["topology"] = map[string]any{"k": 1, "n": 3, "domains": []any{"d1", "d2", "d3"}}
	_, err = coordinator.Execute(badTopology, crApprovals(t, badTopology, keys), map[string]any{
		"operation": crOperation(t, dir, split, badTopology, nil),
	})
	var policyErr *CeremonyPolicyError
	if !errors.As(err, &policyErr) {
		t.Fatalf("bad topology error = %T %v", err, err)
	}
	stale := crRequest(t, map[string]any{
		"root_commitment": root, "certificate_id": "cert-4",
		"nonce": strings.Repeat("12", 32), "created_at": int64(crNow - 61),
	})
	_, err = coordinator.Execute(stale, crApprovals(t, stale, keys), map[string]any{
		"operation": crOperation(t, dir, split, stale, nil),
	})
	if !errors.As(err, &policyErr) {
		t.Fatalf("stale error = %T %v", err, err)
	}
}

func TestCeremonyRequiresDistinctRegisteredDomainsAndValidApprovals(t *testing.T) {
	dir := t.TempDir()
	_, split := crSplit(t)
	keys, domainKeys := crDomains(t)
	coordinator := crCoordinator(t, dir, domainKeys)
	request := crRequest(t, map[string]any{"root_commitment": split.Metadata.RootCommitment})
	one, err := SignCeremonyApproval(keys[0], request, "d1")
	if err != nil {
		t.Fatalf("one approval: %v", err)
	}
	_, err = coordinator.Execute(request, []any{one}, map[string]any{"operation": crOperation(t, dir, split, request, nil)})
	var policyErr *CeremonyPolicyError
	if !errors.As(err, &policyErr) || policyErr.Message != "insufficient ceremony approvals" {
		t.Fatalf("one approval error = %T %v", err, err)
	}
	dup1, _ := SignCeremonyApproval(keys[0], request, "d1")
	dup2, _ := SignCeremonyApproval(keys[0], request, "d1")
	_, err = coordinator.Execute(request, []any{dup1, dup2}, map[string]any{"operation": crOperation(t, dir, split, request, nil)})
	if !errors.As(err, &policyErr) || policyErr.Message != "duplicate approval domain" {
		t.Fatalf("duplicate domain error = %T %v", err, err)
	}
	unreg1, _ := SignCeremonyApproval(keys[0], request, "d1")
	unreg2, _ := SignCeremonyApproval(keys[1], request, "d9")
	_, err = coordinator.Execute(request, []any{unreg1, unreg2}, map[string]any{"operation": crOperation(t, dir, split, request, nil)})
	if !errors.As(err, &policyErr) || policyErr.Message != "approval names an unregistered domain" {
		t.Fatalf("unregistered domain error = %T %v", err, err)
	}
	wrongRequest := crRequest(t, map[string]any{
		"root_commitment": split.Metadata.RootCommitment, "certificate_id": "cert-other",
	})
	wrong1, _ := SignCeremonyApproval(keys[0], wrongRequest, "d1")
	wrong2, _ := SignCeremonyApproval(keys[1], request, "d2")
	_, err = coordinator.Execute(request, []any{wrong1, wrong2}, map[string]any{"operation": crOperation(t, dir, split, request, nil)})
	if !errors.As(err, &policyErr) || policyErr.Message != "approval is not bound to this request" {
		t.Fatalf("wrong request approval error = %T %v", err, err)
	}
}

func TestCeremonyRefusesBelowThresholdBadRootRootAction(t *testing.T) {
	dir := t.TempDir()
	_, split := crSplit(t)
	keys, domainKeys := crDomains(t)
	coordinator := crCoordinator(t, dir, domainKeys)
	request := crRequest(t, map[string]any{"root_commitment": split.Metadata.RootCommitment})
	below := crOperation(t, dir, split, request, nil)
	shards := below["shards"].([]any)
	below["shards"] = shards[:1]
	_, err := coordinator.Execute(request, crApprovals(t, request, keys), map[string]any{"operation": below})
	var workerErr *CeremonyWorkerError
	if !errors.As(err, &workerErr) {
		t.Fatalf("below threshold error = %T %v", err, err)
	}
	wrongRoot := crRequest(t, map[string]any{
		"root_commitment": strings.Repeat("00", 32),
		"certificate_id":  "cert-wrong-root", "nonce": strings.Repeat("22", 32),
	})
	_, err = coordinator.Execute(wrongRoot, crApprovals(t, wrongRoot, keys), map[string]any{
		"operation": crOperation(t, dir, split, wrongRoot, nil),
	})
	if !errors.As(err, &workerErr) || !strings.Contains(workerErr.Message, "root commitment mismatch") {
		t.Fatalf("wrong root error = %T %v", err, err)
	}
	rootRequest := crRequest(t, map[string]any{
		"action": "root", "root_commitment": split.Metadata.RootCommitment,
		"certificate_id": "cert-root", "nonce": strings.Repeat("33", 32),
	})
	_, err = coordinator.Execute(rootRequest, crApprovals(t, rootRequest, keys), map[string]any{
		"operation": crOperation(t, dir, split, rootRequest, nil),
	})
	var policyErr *CeremonyPolicyError
	if !errors.As(err, &policyErr) || policyErr.Message != "ceremony action is not allowed" {
		t.Fatalf("root action error = %T %v", err, err)
	}
}

func TestCeremonyWorkerRefusesRootOperationAndInvalidPayload(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("executable: %v", err)
	}
	out, code := crSpawnWorker(t, []string{exe, CeremonyWorkerMarker}, `{"request":{"action":"root"},"operation":{}}`)
	if code == 0 {
		t.Fatalf("worker unexpectedly succeeded: %s", out)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	var output map[string]any
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &output); err != nil {
		t.Fatalf("worker output parse: %v; %s", err, out)
	}
	if okValue, _ := output["ok"].(bool); okValue {
		t.Fatalf("worker output ok: %#v", output)
	}
	if errText, _ := output["error"].(string); !strings.Contains(errText, "action") {
		t.Fatalf("worker error = %q", errText)
	}
	badOut, badCode := crSpawnWorker(t, []string{exe, CeremonyWorkerMarker}, "not json")
	if badCode == 0 {
		t.Fatal("invalid worker input succeeded")
	}
	if !strings.Contains(badOut, "invalid worker input") {
		t.Fatalf("invalid worker output = %s", badOut)
	}
}

func TestCeremonyCrossCoordinatorReplayAndDeletedStateRefused(t *testing.T) {
	dir := t.TempDir()
	_, split := crSplit(t)
	keys, domainKeys := crDomains(t)
	request := crRequest(t, map[string]any{
		"root_commitment": split.Metadata.RootCommitment,
		"certificate_id":  "cert-race", "nonce": strings.Repeat("cd", 32),
	})
	approvals := crApprovals(t, request, keys)
	operation := crOperation(t, dir, split, request, nil)
	first := crCoordinator(t, dir, domainKeys)
	second := crCoordinator(t, dir, domainKeys)
	crExecute(t, first, request, approvals, operation)
	_, err := second.Execute(request, approvals, map[string]any{"operation": operation})
	var replayErr *CeremonyReplayError
	if !errors.As(err, &replayErr) {
		t.Fatalf("cross coordinator error = %T %v", err, err)
	}
	// Deleted state after use is refused.
	dir2 := t.TempDir()
	_, split2 := crSplit(t)
	keys2, domainKeys2 := crDomains(t)
	request2 := crRequest(t, map[string]any{
		"root_commitment": split2.Metadata.RootCommitment,
		"certificate_id":  "cert-deleted", "nonce": strings.Repeat("ef", 32),
	})
	approvals2 := crApprovals(t, request2, keys2)
	operation2 := crOperation(t, dir2, split2, request2, nil)
	coordinator := crCoordinator(t, dir2, domainKeys2)
	crExecute(t, coordinator, request2, approvals2, operation2)
	if err := os.Remove(filepath.Join(dir2, "ceremony-state.json")); err != nil {
		t.Fatalf("remove state: %v", err)
	}
	_, err = coordinator.Execute(request2, approvals2, map[string]any{"operation": operation2})
	var ceremonyErr *CeremonyError
	if !errors.As(err, &ceremonyErr) {
		t.Fatalf("deleted state error = %T %v", err, err)
	}
}

func TestCeremonyRelativeStatePathResolvesAgainstCwd(t *testing.T) {
	dir := t.TempDir()
	_, domainKeys := crDomains(t)
	previous, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	defer func() { _ = os.Chdir(previous) }()
	coordinator, err := NewCeremonyCoordinator(crPolicy(t, domainKeys, 2), "relative-state.json", CeremonyCoordinatorOptions{
		Clock: func() int64 { return crNow },
	})
	if err != nil {
		t.Fatalf("coordinator: %v", err)
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd after: %v", err)
	}
	expected := filepath.Join(wd, "relative-state.json.vault")
	if coordinator.VaultStorePath() != expected {
		t.Fatalf("vault path = %q, want %q", coordinator.VaultStorePath(), expected)
	}
}

func TestCeremonyWorkerEnvironmentAllowlisted(t *testing.T) {
	t.Setenv("BUBBLE_TEST_SECRET", "must-not-leak")
	t.Setenv("PYTHONPATH", "/tmp/evil")
	env := WorkerEnvironment()
	if _, exists := env["BUBBLE_TEST_SECRET"]; exists {
		t.Fatal("worker env leaked BUBBLE_TEST_SECRET")
	}
	if _, exists := env["PYTHONPATH"]; exists {
		t.Fatal("worker env leaked PYTHONPATH")
	}
}

func TestCeremonyPolicyAndRequestValidationCoverage(t *testing.T) {
	// Policy validation refusals.
	keys, domainKeys := crDomains(t)
	twoDomains := map[string]*HybridPublicKey{"d1": domainKeys["d1"], "d2": domainKeys["d2"]}
	if _, err := NewCeremonyPolicy(CeremonyPolicyInit{K: 1, N: 2, DomainKeys: twoDomains, AllowedActions: []any{"seal"}}); err == nil || !strings.Contains(err.Error(), "2 <= k <= n") {
		t.Fatalf("invalid threshold error = %v", err)
	}
	if _, err := NewCeremonyPolicy(CeremonyPolicyInit{K: 4, N: 3, DomainKeys: domainKeys, AllowedActions: []any{"seal"}}); err == nil || !strings.Contains(err.Error(), "2 <= k <= n") {
		t.Fatalf("k > n error = %v", err)
	}
	if _, err := NewCeremonyPolicy(CeremonyPolicyInit{
		K: 2, N: 3, DomainKeys: domainKeys, AllowedActions: []any{"root"},
	}); err == nil || !strings.Contains(err.Error(), "root-return actions are never allowed") {
		t.Fatalf("root action policy error = %v", err)
	}
	if _, err := NewCeremonyPolicy(CeremonyPolicyInit{
		K: 2, N: 3, DomainKeys: domainKeys, AllowedActions: []any{"seal", "seal"},
	}); err == nil || !strings.Contains(err.Error(), "allowed_actions must be unique") {
		t.Fatalf("duplicate action policy error = %v", err)
	}
	if _, err := NewCeremonyPolicy(CeremonyPolicyInit{
		K: 2, N: 3, DomainKeys: domainKeys, AllowedActions: []any{"seal"}, MaxClockSkew: 0,
	}); err == nil || !strings.Contains(err.Error(), "max_clock_skew must be a positive int") {
		t.Fatalf("max clock error = %v", err)
	}
	if _, err := NewCeremonyPolicy(CeremonyPolicyInit{
		K: 2, N: 3, DomainKeys: map[string]any{"d1": keys[0].Public(), "d2": keys[1].Public()}, AllowedActions: []any{"seal"},
	}); err == nil || !strings.Contains(err.Error(), "ceremony needs at least n registered domains") {
		t.Fatalf("domain count error = %v", err)
	}
	if _, err := MakeCeremonyRequest(CeremonyRequestArgs{
		Action: "seal", RootCommitment: strings.Repeat("11", 32), TargetEra: 1,
		Purpose: "era-use", SuiteID: crSuite, CertificateID: "cert-1",
		Topology: map[string]any{"k": 2, "n": 3, "domains": []any{"d1", "d2"}},
		Nonce:    strings.Repeat("ab", 32), CreatedAt: 1,
	}); err == nil || !strings.Contains(err.Error(), "topology domains must match n") {
		t.Fatalf("topology domains error = %v", err)
	}
	if _, err := MakeCeremonyRequest(CeremonyRequestArgs{
		Action: "seal", RootCommitment: "bad", TargetEra: 1,
		Purpose: "era-use", SuiteID: crSuite, CertificateID: "cert-1",
		Topology: map[string]any{"k": 2, "n": 3, "domains": []any{"d1", "d2", "d3"}},
		Nonce:    strings.Repeat("ab", 32), CreatedAt: 1,
	}); err == nil || !strings.Contains(err.Error(), "root_commitment must be 64 lowercase hex") {
		t.Fatalf("root commitment error = %v", err)
	}
	if _, err := SignCeremonyApproval(keys[0], map[string]any{}, "bad domain"); err == nil || !strings.Contains(err.Error(), "domain must be a bounded token") {
		t.Fatalf("approval domain error = %v", err)
	}
}

func TestCeremonyCoordinatorConstructionRefusals(t *testing.T) {
	dir := t.TempDir()
	_, domainKeys := crDomains(t)
	policy := crPolicy(t, domainKeys, 2)
	statePath := filepath.Join(dir, "state.json")
	if _, err := NewCeremonyCoordinator("not-policy", statePath); err == nil || !strings.Contains(err.Error(), "policy must be a CeremonyPolicy") {
		t.Fatalf("policy type error = %v", err)
	}
	if _, err := NewCeremonyCoordinator(policy, statePath, CeremonyCoordinatorOptions{Metrics: map[string]any{}}); err == nil || !strings.Contains(err.Error(), "metrics must be a ProductionMetrics") {
		t.Fatalf("metrics type error = %v", err)
	}
	if _, err := NewCeremonyCoordinator(policy, statePath, CeremonyCoordinatorOptions{WorkerTimeout: 0}); err == nil || !strings.Contains(err.Error(), "worker_timeout must be positive") {
		t.Fatalf("timeout error = %v", err)
	}
	// A malformed state file is refused.
	if err := os.WriteFile(statePath, []byte(`{"schema":"bubble-production-ceremony-state-v1","certificates":[],"nonces":["bad"]}`), 0o600); err != nil {
		t.Fatalf("write state: %v", err)
	}
	if _, err := NewCeremonyCoordinator(policy, statePath); err == nil || !strings.Contains(err.Error(), "ceremony state is malformed") {
		t.Fatalf("malformed state error = %v", err)
	}
	if err := os.WriteFile(statePath, []byte(`{"schema":"bubble-production-ceremony-state-v1","certificates":[],"nonces":[]}`), 0o600); err != nil {
		t.Fatalf("write valid state: %v", err)
	}
	if _, err := NewCeremonyCoordinator(policy, statePath); err != nil {
		t.Fatalf("valid state refused: %v", err)
	}
	if err := os.WriteFile(statePath, []byte("not json"), 0o600); err != nil {
		t.Fatalf("write bad state: %v", err)
	}
	if _, err := NewCeremonyCoordinator(policy, statePath); err == nil || !strings.Contains(err.Error(), "ceremony state is unreadable") {
		t.Fatalf("bad state error = %v", err)
	}
}

func TestCeremonyExecuteOperationShapeRefusal(t *testing.T) {
	dir := t.TempDir()
	_, split := crSplit(t)
	keys, domainKeys := crDomains(t)
	coordinator := crCoordinator(t, dir, domainKeys)
	request := crRequest(t, map[string]any{"root_commitment": split.Metadata.RootCommitment})
	approvals := crApprovals(t, request, keys)
	for _, bad := range []any{nil, map[string]any{}, map[string]any{"operation": "not-object"}, map[string]any{"operation": []any{}}} {
		if _, err := coordinator.Execute(request, approvals, bad); err == nil || !strings.Contains(err.Error(), "operation must be a dict") {
			t.Fatalf("operation shape %#v error = %v", bad, err)
		}
	}
	// No state was created by the shape refusals.
	if _, err := os.Stat(filepath.Join(dir, "ceremony-state.json")); err == nil {
		t.Fatal("state created despite operation shape refusal")
	}
}

func randomHex32(t *testing.T) string {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return core.BytesToHex(raw)
}
