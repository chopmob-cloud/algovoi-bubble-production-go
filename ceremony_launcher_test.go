// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/chopmob-cloud/algovoi-bubble-production-go/core"
)

func celPolicyDict(t *testing.T) ([]*HybridKeyPair, map[string]any) {
	t.Helper()
	keys := make([]*HybridKeyPair, 0, 3)
	domains := map[string]any{}
	for i := 0; i < 3; i++ {
		kp, err := GenerateHybridKeyPair()
		if err != nil {
			t.Fatalf("policy key %d: %v", i, err)
		}
		keys = append(keys, kp)
		domains[fmt.Sprintf("d%d", i+1)] = kp.Public().ToDict()
	}
	dict := map[string]any{
		"k": 2, "n": 3,
		"domain_keys":     domains,
		"allowed_actions": []any{"derive_era_key", "seal"},
	}
	return keys, dict
}

func celWriteJSON(t *testing.T, file string, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal %s: %v", file, err)
	}
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", file, err)
	}
	return file
}

type celInputs struct {
	policyFile    string
	requestFile   string
	approvalsFile string
	operationFile string
	statePath     string
}

func celCeremonyInputs(t *testing.T, dir string, keys []*HybridKeyPair, policyDict map[string]any) celInputs {
	t.Helper()
	now := time.Now().Unix()
	root, err := CreateSomaRoot()
	if err != nil {
		t.Fatalf("root: %v", err)
	}
	split, err := core.SplitRoot(root, 2, 3)
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	request, err := MakeCeremonyRequest(CeremonyRequestArgs{
		Action: "derive_era_key", RootCommitment: split.Metadata.RootCommitment,
		TargetEra: 4, Purpose: "era-use", SuiteID: crSuite,
		CertificateID: "cert-launch-1",
		Topology:      map[string]any{"k": 2, "n": 3, "domains": []any{"d1", "d2", "d3"}},
		Nonce:         randomHex32(t), CreatedAt: now,
	})
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	approval1, err := SignCeremonyApproval(keys[0], request, "d1")
	if err != nil {
		t.Fatalf("approval1: %v", err)
	}
	approval2, err := SignCeremonyApproval(keys[1], request, "d2")
	if err != nil {
		t.Fatalf("approval2: %v", err)
	}
	habitat := []byte("ceremony-habitat")
	shards := make([]any, len(split.Shards))
	for i, shard := range split.Shards {
		shards[i] = base64.StdEncoding.EncodeToString(shard)
	}
	operation := map[string]any{
		"shards":          shards,
		"metadata":        crMetadataMap(split),
		"habitat":         core.BytesToHex(habitat),
		"habitat_digest":  crSha256Hex(habitat),
		"mlkem_ct_digest": crSha256Hex([]byte("ct")),
		"purpose":         "era-use",
		"plaintext":       core.BytesToHex([]byte("ceremony-secret")),
		"blob":            "",
	}
	policyFile := celWriteJSON(t, filepath.Join(dir, "policy.json"), policyDict)
	return celInputs{
		policyFile:    policyFile,
		requestFile:   celWriteJSON(t, filepath.Join(dir, "request.json"), request),
		approvalsFile: celWriteJSON(t, filepath.Join(dir, "approvals.json"), map[string]any{"approvals": []any{approval1, approval2}}),
		operationFile: celWriteJSON(t, filepath.Join(dir, "operation.json"), operation),
		statePath:     filepath.Join(dir, "state.json"),
	}
}

func TestCeremonyLauncherLoadPolicyValid(t *testing.T) {
	dir := t.TempDir()
	_, dict := celPolicyDict(t)
	policyFile := celWriteJSON(t, filepath.Join(dir, "policy.json"), dict)
	policy, err := LoadCeremonyPolicy(policyFile)
	if err != nil {
		t.Fatalf("load policy: %v", err)
	}
	if policy.K != 2 || policy.N != 3 {
		t.Fatalf("policy = %#v", policy)
	}
	actions := append([]string(nil), policy.AllowedActions...)
	sort.Strings(actions)
	if len(actions) != 2 || actions[0] != "derive_era_key" || actions[1] != "seal" {
		t.Fatalf("actions = %v", actions)
	}
}

func TestCeremonyLauncherLoadPolicyRefusals(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "policy.json")
	_, dict := celPolicyDict(t)
	writeAndExpect := func(value any, want string) {
		t.Helper()
		celWriteJSON(t, file, value)
		_, err := LoadCeremonyPolicy(file)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("expected %q, got %v", want, err)
		}
	}
	with := func(key string, value any) map[string]any {
		out := map[string]any{}
		for k, v := range dict {
			out[k] = v
		}
		out[key] = value
		return out
	}
	writeAndExpect(with("unexpected", 1), "policy contains unknown fields")
	missing := map[string]any{}
	for k, v := range dict {
		if k == "allowed_actions" {
			continue
		}
		missing[k] = v
	}
	writeAndExpect(missing, "policy is missing required fields")
	writeAndExpect(with("allowed_actions", []any{"root"}), "root-return actions are never allowed")
	writeAndExpect(with("domain_keys", []any{}), "policy domain_keys must be an object")
	writeAndExpect(with("domain_keys", map[string]any{"d1": map[string]any{}, "d2": map[string]any{}, "d3": map[string]any{}}), "policy domain key is invalid")
	writeAndExpect(with("allowed_actions", "derive_era_key"), "policy allowed_actions must be a list of strings")
	if _, err := LoadCeremonyPolicy(filepath.Join(dir, "missing-policy.json")); err == nil || !strings.Contains(err.Error(), "policy is unreadable") {
		t.Fatalf("missing policy error = %v", err)
	}
	if err := os.WriteFile(file, []byte("[]"), 0o600); err != nil {
		t.Fatalf("write []: %v", err)
	}
	if _, err := LoadCeremonyPolicy(file); err == nil || !strings.Contains(err.Error(), "policy must be a JSON object") {
		t.Fatalf("array policy error = %v", err)
	}
	if err := os.WriteFile(file, []byte("not json"), 0o600); err != nil {
		t.Fatalf("write not json: %v", err)
	}
	if _, err := LoadCeremonyPolicy(file); err == nil || !strings.Contains(err.Error(), "policy is not JSON") {
		t.Fatalf("not json policy error = %v", err)
	}
	if err := os.WriteFile(file, []byte(strings.Repeat("x", CeremonyLauncherMaxInputBytes+1)), 0o600); err != nil {
		t.Fatalf("write huge policy: %v", err)
	}
	if _, err := LoadCeremonyPolicy(file); err == nil || !strings.Contains(err.Error(), "policy is too large") {
		t.Fatalf("huge policy error = %v", err)
	}
	if runtime.GOOS != "windows" {
		celWriteJSON(t, file, dict)
		link := filepath.Join(dir, "policy-link.json")
		if err := os.Symlink(file, link); err == nil {
			if _, err := LoadCeremonyPolicy(link); err == nil || !strings.Contains(err.Error(), "policy is unreadable") {
				t.Fatalf("symlink policy error = %v", err)
			}
		}
	}
}

func TestCeremonyLauncherRunWritesSnapshotAndResultFile(t *testing.T) {
	dir := t.TempDir()
	keys, dict := celPolicyDict(t)
	inputs := celCeremonyInputs(t, dir, keys, dict)
	snapshot := filepath.Join(dir, "metrics.prom")
	resultFile := filepath.Join(dir, "result.json")
	result, err := RunCeremony(CeremonyRunParams{
		PolicyPath: inputs.policyFile, StatePath: inputs.statePath,
		RequestPath: inputs.requestFile, ApprovalsPath: inputs.approvalsFile,
		OperationPath: inputs.operationFile, MetricsSnapshot: snapshot, ResultFile: resultFile,
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	eraKey, okKey := result["era_key"].(string)
	if !okKey || len(eraKey) != 64 {
		t.Fatalf("era_key = %#v", result["era_key"])
	}
	snapshotData, err := os.ReadFile(snapshot)
	if err != nil {
		t.Fatalf("read snapshot: %v", err)
	}
	if !regexp.MustCompile(`ceremony_latency_seconds \d`).Match(snapshotData) {
		t.Fatalf("snapshot = %s", snapshotData)
	}
	resultData, err := os.ReadFile(resultFile)
	if err != nil {
		t.Fatalf("read result: %v", err)
	}
	var written map[string]any
	if err := json.Unmarshal(resultData, &written); err != nil {
		t.Fatalf("result json: %v", err)
	}
	if okValue, _ := written["ok"].(bool); !okValue {
		t.Fatalf("written = %#v", written)
	}
	writtenResult, _ := written["result"].(map[string]any)
	if writtenResult["era_key"] != eraKey {
		t.Fatalf("written era_key = %#v", writtenResult["era_key"])
	}
	_, err = RunCeremony(CeremonyRunParams{
		PolicyPath: inputs.policyFile, StatePath: inputs.statePath,
		RequestPath: inputs.requestFile, ApprovalsPath: inputs.approvalsFile,
		OperationPath: inputs.operationFile,
	})
	var ceremonyErr *CeremonyError
	if !errors.As(err, &ceremonyErr) {
		t.Fatalf("replay error = %T %v", err, err)
	}
}

func TestCeremonyLauncherDestinationFailuresRefusedBeforeExecution(t *testing.T) {
	dir := t.TempDir()
	_, dict := celPolicyDict(t)
	policyFile := celWriteJSON(t, filepath.Join(dir, "policy.json"), dict)
	requestFile := celWriteJSON(t, filepath.Join(dir, "request.json"), map[string]any{})
	approvalsFile := celWriteJSON(t, filepath.Join(dir, "approvals.json"), map[string]any{"approvals": []any{}})
	operationFile := celWriteJSON(t, filepath.Join(dir, "operation.json"), map[string]any{})
	statePath := filepath.Join(dir, "state.json")
	base := CeremonyRunParams{
		PolicyPath: policyFile, StatePath: statePath,
		RequestPath: requestFile, ApprovalsPath: approvalsFile, OperationPath: operationFile,
	}
	existing := filepath.Join(dir, "existing.json")
	if err := os.WriteFile(existing, []byte("x"), 0o600); err != nil {
		t.Fatalf("write existing: %v", err)
	}
	expect := func(params CeremonyRunParams, want string) {
		t.Helper()
		_, err := RunCeremony(params)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("expected %q, got %v", want, err)
		}
	}
	params := base
	params.ResultFile = existing
	expect(params, "result file is not writable")
	params = base
	params.MetricsSnapshot = filepath.Join(dir, "missing", "metrics.prom")
	expect(params, "metrics snapshot is not writable")
	params = base
	params.MetricsSnapshot = dir
	expect(params, "metrics snapshot is not writable")
	same := filepath.Join(dir, "same.out")
	params = base
	params.MetricsSnapshot = same
	params.ResultFile = same
	expect(params, "result and snapshot destinations must differ")
	if runtime.GOOS != "windows" {
		realParent := filepath.Join(dir, "real-parent")
		linkParent := filepath.Join(dir, "link-parent")
		if err := os.Mkdir(realParent, 0o755); err != nil {
			t.Fatalf("mkdir real: %v", err)
		}
		if err := os.Symlink(realParent, linkParent); err == nil {
			params = base
			params.MetricsSnapshot = filepath.Join(linkParent, "out")
			params.ResultFile = filepath.Join(realParent, "out")
			expect(params, "result and snapshot destinations must differ")
		}
	}
	if _, err := os.Stat(statePath); err == nil {
		t.Fatal("state file created despite destination refusals")
	}
}

func TestCeremonyLauncherRunRefusesBadApprovalsShape(t *testing.T) {
	dir := t.TempDir()
	_, dict := celPolicyDict(t)
	policyFile := celWriteJSON(t, filepath.Join(dir, "policy.json"), dict)
	_, err := RunCeremony(CeremonyRunParams{
		PolicyPath: policyFile, StatePath: filepath.Join(dir, "state.json"),
		RequestPath:   celWriteJSON(t, filepath.Join(dir, "request.json"), map[string]any{}),
		ApprovalsPath: celWriteJSON(t, filepath.Join(dir, "approvals.json"), map[string]any{"approvals": "bad"}),
		OperationPath: celWriteJSON(t, filepath.Join(dir, "operation.json"), map[string]any{}),
	})
	if err == nil || !strings.Contains(err.Error(), "approvals file must contain an approvals list") {
		t.Fatalf("bad approvals error = %v", err)
	}
}

func celCapture(fn func()) (string, string) {
	oldOut := os.Stdout
	oldErr := os.Stderr
	rOut, wOut, errOut := os.Pipe()
	if errOut != nil {
		fn()
		return "", ""
	}
	rErr, wErr, errErr := os.Pipe()
	if errErr != nil {
		_ = rOut.Close()
		_ = wOut.Close()
		fn()
		return "", ""
	}
	os.Stdout = wOut
	os.Stderr = wErr
	func() {
		defer func() {
			os.Stdout = oldOut
			os.Stderr = oldErr
			_ = wOut.Close()
			_ = wErr.Close()
		}()
		fn()
	}()
	outData, _ := io.ReadAll(rOut)
	errData, _ := io.ReadAll(rErr)
	_ = rOut.Close()
	_ = rErr.Close()
	return string(outData), string(errData)
}

func TestCeremonyLauncherMainNeverPrintsSecretValues(t *testing.T) {
	dir := t.TempDir()
	keys, dict := celPolicyDict(t)
	inputs := celCeremonyInputs(t, dir, keys, dict)
	args := []string{
		"--policy", inputs.policyFile,
		"--state", inputs.statePath,
		"--request", inputs.requestFile,
		"--approvals", inputs.approvalsFile,
		"--operation", inputs.operationFile,
	}
	var rc int
	stdout, _ := celCapture(func() { rc = CeremonyMain(args) })
	if rc != 0 {
		t.Fatalf("rc = %d stdout=%s", rc, stdout)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &out); err != nil {
		t.Fatalf("main output json: %v; %s", err, stdout)
	}
	if okValue, _ := out["ok"].(bool); !okValue {
		t.Fatalf("main output = %#v", out)
	}
	keysList, _ := out["result_keys"].([]any)
	if len(keysList) != 1 || keysList[0] != "era_key" {
		t.Fatalf("result_keys = %#v", out["result_keys"])
	}
	hex64 := regexp.MustCompile(`[0-9a-f]{64}`)
	if hex64.MatchString(stdout) {
		t.Fatalf("main printed secret hex: %s", stdout)
	}
	var replay int
	replayOut, _ := celCapture(func() { replay = CeremonyMain(args) })
	if replay != 1 {
		t.Fatalf("replay rc = %d out=%s", replay, replayOut)
	}
	var replayJSON map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(replayOut)), &replayJSON); err != nil {
		t.Fatalf("replay json: %v; %s", err, replayOut)
	}
	if okValue, _ := replayJSON["ok"].(bool); okValue {
		t.Fatalf("replay ok = %#v", replayJSON)
	}
	if errText, _ := replayJSON["error"].(string); errText == "" {
		t.Fatalf("replay error empty: %#v", replayJSON)
	}
	if hex64.MatchString(replayOut) {
		t.Fatalf("replay printed secret hex: %s", replayOut)
	}
	var usage int
	_, usageErr := celCapture(func() { usage = CeremonyMain([]string{"--policy", inputs.policyFile}) })
	if usage != 2 || !strings.Contains(usageErr, "the following arguments are required") {
		t.Fatalf("usage rc=%d stderr=%q", usage, usageErr)
	}
	var unknown int
	_, unknownErr := celCapture(func() { unknown = CeremonyMain([]string{"--bogus", "1"}) })
	if unknown != 2 || !strings.Contains(unknownErr, "unrecognized arguments") {
		t.Fatalf("unknown rc=%d stderr=%q", unknown, unknownErr)
	}
	var missingValue int
	_, missingErr := celCapture(func() { missingValue = CeremonyMain([]string{"--policy"}) })
	if missingValue != 2 || !strings.Contains(missingErr, "expected one argument") {
		t.Fatalf("missing value rc=%d stderr=%q", missingValue, missingErr)
	}
}

func TestCeremonyLauncherBuildValidatesMetricsAndReturnsCoordinator(t *testing.T) {
	dir := t.TempDir()
	_, dict := celPolicyDict(t)
	policyFile := celWriteJSON(t, filepath.Join(dir, "policy.json"), dict)
	statePath := filepath.Join(dir, "state.json")
	if _, err := BuildCeremony(policyFile, statePath, CeremonyBuildOptions{Metrics: map[string]any{}}); err == nil || !strings.Contains(err.Error(), "metrics must be a ProductionMetrics") {
		t.Fatalf("metrics refusal = %v", err)
	}
	metrics := NewProductionMetrics()
	built, err := BuildCeremony(policyFile, statePath, CeremonyBuildOptions{Metrics: metrics})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if built.Coordinator == nil || built.Metrics != metrics {
		t.Fatalf("built = %#v", built)
	}
	if built.Coordinator.VaultStorePath() != filepath.Join(filepath.Dir(statePath), filepath.Base(statePath)+".vault") {
		t.Fatalf("vault path = %q", built.Coordinator.VaultStorePath())
	}
}

func TestCeremonyWorkerSymlinkedEntrypoint(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink worker test skipped on Windows")
	}
	dir := t.TempDir()
	root := make([]byte, 32)
	for i := range root {
		root[i] = 5
	}
	split, err := core.SplitRoot(root, 2, 3)
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	habitat := []byte("worker-habitat")
	shards := make([]any, len(split.Shards))
	for i, shard := range split.Shards {
		shards[i] = base64.StdEncoding.EncodeToString(shard)
	}
	payload := map[string]any{
		"request": map[string]any{
			"schema":          CeremonySchema,
			"action":          "derive_era_key",
			"root_commitment": split.Metadata.RootCommitment,
			"target_era":      1,
			"suite_id":        "worker-suite",
			"purpose":         "worker-test",
		},
		"operation": map[string]any{
			"shards":          shards,
			"metadata":        crMetadataMap(split),
			"habitat":         core.BytesToHex(habitat),
			"habitat_digest":  crSha256Hex(habitat),
			"mlkem_ct_digest": crSha256Hex([]byte("worker-ct")),
			"purpose":         "worker-test",
		},
	}
	inputBytes, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	input := string(inputBytes)
	real, err := os.Executable()
	if err != nil {
		t.Fatalf("executable: %v", err)
	}
	link := filepath.Join(dir, "ceremony-workerexe-link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatalf("symlink worker: %v", err)
	}
	for _, entry := range []string{real, link} {
		out, code := crSpawnWorker(t, []string{entry, CeremonyWorkerMarker}, input)
		if code != 0 {
			t.Fatalf("worker %s rc=%d out=%s", entry, code, out)
		}
		lines := []string{}
		for _, line := range strings.Split(out, "\n") {
			line = strings.TrimSuffix(line, "\r")
			if strings.TrimSpace(line) != "" {
				lines = append(lines, line)
			}
		}
		var parsed map[string]any
		if err := json.Unmarshal([]byte(lines[len(lines)-1]), &parsed); err != nil {
			t.Fatalf("worker %s output: %v; %s", entry, err, out)
		}
		if okValue, _ := parsed["ok"].(bool); !okValue {
			t.Fatalf("worker %s output not ok: %#v", entry, parsed)
		}
	}
}
