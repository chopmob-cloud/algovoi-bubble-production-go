// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

// Reference ceremony launcher: loads a ceremony policy JSON file, runs a
// single ceremony request with signed domain approvals, optionally writes the
// result to an exclusive result file and a Prometheus metrics snapshot.
// Port of ceremony_launcher.ts / ceremony_launcher.py
// (algovoi-bubble-production 0.1.0).
//
// Deviations from the TypeScript reference:
// - Synchronous throughout, matching the reference.
// - main(argv) returns the exit code; usage errors print to stderr and return
//   2 (no argparse SystemExit).
// - Directory fsync after renames is skipped on Windows (FSyncDirectory is a
//   no-op there).
// - Input/output open calls use O_NOFOLLOW on POSIX and an Lstat symlink guard
//   on Windows.

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/chopmob-cloud/algovoi-bubble-production-go/core"
)

const CeremonyLauncherMaxInputBytes = 1048576

var ceremonyLauncherPolicyKeys = map[string]bool{
	"k": true, "n": true, "domain_keys": true, "allowed_actions": true,
	"max_clock_skew": true, "max_era": true,
}

// CeremonyLauncherError reports launcher configuration or I/O refusal.
type CeremonyLauncherError struct{ Message string }

func (e *CeremonyLauncherError) Error() string { return e.Message }

func clLoadJSONObject(filePath string, what string) (map[string]any, error) {
	handle, err := clOpenNoFollow(filePath, os.O_RDONLY, 0)
	if err != nil {
		return nil, &CeremonyLauncherError{Message: what + " is unreadable"}
	}
	defer handle.Close()
	info, statErr := handle.Stat()
	if statErr != nil {
		return nil, &CeremonyLauncherError{Message: what + " is unreadable"}
	}
	if !info.Mode().IsRegular() {
		return nil, &CeremonyLauncherError{Message: what + " must be a regular file"}
	}
	if info.Size() > CeremonyLauncherMaxInputBytes {
		return nil, &CeremonyLauncherError{Message: what + " is too large"}
	}
	data, readErr := io.ReadAll(io.LimitReader(handle, CeremonyLauncherMaxInputBytes+1))
	if readErr != nil {
		return nil, &CeremonyLauncherError{Message: what + " is unreadable"}
	}
	if len(data) > CeremonyLauncherMaxInputBytes {
		return nil, &CeremonyLauncherError{Message: what + " is too large"}
	}
	if !utf8.Valid(data) {
		return nil, &CeremonyLauncherError{Message: what + " is not JSON"}
	}
	parsed, parseErr := brokerParseJSONAny(data)
	if parseErr != nil {
		return nil, &CeremonyLauncherError{Message: what + " is not JSON"}
	}
	obj, ok := parsed.(map[string]any)
	if !ok || obj == nil {
		return nil, &CeremonyLauncherError{Message: what + " must be a JSON object"}
	}
	return obj, nil
}

// LoadCeremonyPolicy loads and validates a ceremony policy JSON file.
func LoadCeremonyPolicy(policyPath string) (*CeremonyPolicy, error) {
	raw, err := clLoadJSONObject(policyPath, "policy")
	if err != nil {
		return nil, err
	}
	for key := range raw {
		if !ceremonyLauncherPolicyKeys[key] {
			return nil, &CeremonyLauncherError{Message: "policy contains unknown fields"}
		}
	}
	for _, required := range []string{"k", "n", "domain_keys", "allowed_actions"} {
		if _, exists := raw[required]; !exists {
			return nil, &CeremonyLauncherError{Message: "policy is missing required fields"}
		}
	}
	rawKeys, okKeys := raw["domain_keys"].(map[string]any)
	if !okKeys || rawKeys == nil {
		return nil, &CeremonyLauncherError{Message: "policy domain_keys must be an object"}
	}
	domainKeys := map[string]*HybridPublicKey{}
	for name, rawKey := range rawKeys {
		publicKey, keyErr := HybridPublicKeyFromDict(rawKey)
		if keyErr != nil {
			return nil, &CeremonyLauncherError{Message: "policy domain key is invalid"}
		}
		domainKeys[name] = publicKey
	}
	rawActions, okActions := bpAsList(raw["allowed_actions"])
	if !okActions {
		return nil, &CeremonyLauncherError{Message: "policy allowed_actions must be a list of strings"}
	}
	actions := make([]string, 0, len(rawActions))
	for _, rawAction := range rawActions {
		action, okString := rawAction.(string)
		if !okString {
			return nil, &CeremonyLauncherError{Message: "policy allowed_actions must be a list of strings"}
		}
		actions = append(actions, action)
	}
	init := CeremonyPolicyInit{
		K:              raw["k"],
		N:              raw["n"],
		DomainKeys:     domainKeys,
		AllowedActions: actions,
	}
	if value, exists := raw["max_clock_skew"]; exists {
		init.MaxClockSkew = value
	}
	if value, exists := raw["max_era"]; exists {
		init.MaxEra = value
	}
	policy, policyErr := NewCeremonyPolicy(init)
	if policyErr != nil {
		var ceremonyErr *CeremonyError
		if errors.As(policyErr, &ceremonyErr) {
			return nil, &CeremonyLauncherError{Message: ceremonyErr.Message}
		}
		return nil, policyErr
	}
	return policy, nil
}

// LoadPolicy is an alias for LoadCeremonyPolicy.
func LoadPolicy(policyPath string) (*CeremonyPolicy, error) {
	return LoadCeremonyPolicy(policyPath)
}

// CeremonyBuildOptions configures BuildCeremony.
type CeremonyBuildOptions struct {
	Metrics any
}

// CeremonyBuildResult is the coordinator and metrics built by BuildCeremony.
type CeremonyBuildResult struct {
	Coordinator *CeremonyCoordinator
	Metrics     *ProductionMetrics
}

// BuildCeremony loads the policy and constructs a coordinator with metrics.
func BuildCeremony(policyPath string, statePath string, options ...CeremonyBuildOptions) (*CeremonyBuildResult, error) {
	var metrics *ProductionMetrics = NewProductionMetrics()
	if len(options) > 0 && options[0].Metrics != nil {
		value, ok := options[0].Metrics.(*ProductionMetrics)
		if !ok || value == nil {
			return nil, &CeremonyLauncherError{Message: "metrics must be a ProductionMetrics"}
		}
		metrics = value
	}
	policy, err := LoadCeremonyPolicy(policyPath)
	if err != nil {
		return nil, err
	}
	coordinator, err := NewCeremonyCoordinator(policy, statePath, CeremonyCoordinatorOptions{Metrics: metrics})
	if err != nil {
		return nil, err
	}
	return &CeremonyBuildResult{Coordinator: coordinator, Metrics: metrics}, nil
}

func clResolvedDestination(filePath string) string {
	absolute, err := filepath.Abs(filePath)
	if err != nil {
		absolute = filePath
	}
	directory := filepath.Dir(absolute)
	if resolved, resolveErr := filepath.EvalSymlinks(directory); resolveErr == nil {
		directory = resolved
	}
	return filepath.Join(directory, filepath.Base(absolute))
}

type clPreparedSnapshot struct {
	file   *os.File
	tmp    string
	target string
}

func clPrepareSnapshot(targetPath string) (*clPreparedSnapshot, error) {
	if targetPath == "" {
		return nil, nil
	}
	target, err := filepath.Abs(targetPath)
	if err != nil {
		target = targetPath
	}
	if info, statErr := os.Lstat(target); statErr == nil {
		if !info.Mode().IsRegular() {
			return nil, &CeremonyLauncherError{Message: "metrics snapshot is not writable"}
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return nil, &CeremonyLauncherError{Message: "metrics snapshot is not writable"}
	}
	directory := filepath.Dir(target)
	base := filepath.Base(target)
	var handle *os.File
	tmp := ""
	for attempt := 0; attempt < 8; attempt++ {
		random := make([]byte, 8)
		if _, randErr := rand.Read(random); randErr != nil {
			return nil, &CeremonyLauncherError{Message: "metrics snapshot is not writable"}
		}
		tmp = filepath.Join(directory, "."+base+"."+core.BytesToHex(random)+".tmp")
		opened, openErr := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if openErr == nil {
			handle = opened
			break
		}
		if !errors.Is(openErr, os.ErrExist) {
			return nil, &CeremonyLauncherError{Message: "metrics snapshot is not writable"}
		}
	}
	if handle == nil {
		return nil, &CeremonyLauncherError{Message: "metrics snapshot is not writable"}
	}
	return &clPreparedSnapshot{file: handle, tmp: tmp, target: target}, nil
}

func clWriteSnapshot(prepared *clPreparedSnapshot, metrics *ProductionMetrics) error {
	cleanup := func() {
		if prepared.file != nil {
			_ = prepared.file.Close()
			prepared.file = nil
		}
		_ = os.Remove(prepared.tmp)
	}
	if prepared.file == nil {
		cleanup()
		return &CeremonyLauncherError{Message: "metrics snapshot is not writable"}
	}
	if err := brokerWriteFileAll(prepared.file, []byte(metrics.RenderPrometheus())); err != nil {
		cleanup()
		return &CeremonyLauncherError{Message: "metrics snapshot is not writable"}
	}
	if err := prepared.file.Sync(); err != nil {
		cleanup()
		return &CeremonyLauncherError{Message: "metrics snapshot is not writable"}
	}
	if err := prepared.file.Close(); err != nil {
		prepared.file = nil
		cleanup()
		return &CeremonyLauncherError{Message: "metrics snapshot is not writable"}
	}
	prepared.file = nil
	if err := os.Rename(prepared.tmp, prepared.target); err != nil {
		cleanup()
		return &CeremonyLauncherError{Message: "metrics snapshot is not writable"}
	}
	if err := FsyncDirectory(filepath.Dir(prepared.target)); err != nil {
		cleanup()
		return &CeremonyLauncherError{Message: "metrics snapshot is not writable"}
	}
	return nil
}

func clDiscardSnapshot(prepared *clPreparedSnapshot) {
	if prepared == nil {
		return
	}
	if prepared.file != nil {
		_ = prepared.file.Close()
		prepared.file = nil
	}
	_ = os.Remove(prepared.tmp)
}

// CeremonyRunParams configures RunCeremony.
type CeremonyRunParams struct {
	PolicyPath      string
	StatePath       string
	RequestPath     string
	ApprovalsPath   string
	OperationPath   string
	MetricsSnapshot string
	ResultFile      string
}

// RunCeremony loads inputs, executes one ceremony and optionally writes the
// exclusive result file and metrics snapshot.
func RunCeremony(params CeremonyRunParams) (map[string]any, error) {
	built, err := BuildCeremony(params.PolicyPath, params.StatePath)
	if err != nil {
		return nil, err
	}
	coordinator := built.Coordinator
	metrics := built.Metrics
	request, err := clLoadJSONObject(params.RequestPath, "request")
	if err != nil {
		return nil, err
	}
	approvalsRaw, err := clLoadJSONObject(params.ApprovalsPath, "approvals")
	if err != nil {
		return nil, err
	}
	approvals, okApprovals := bpAsList(approvalsRaw["approvals"])
	if !okApprovals {
		return nil, &CeremonyLauncherError{Message: "approvals file must contain an approvals list"}
	}
	operation, err := clLoadJSONObject(params.OperationPath, "operation")
	if err != nil {
		return nil, err
	}
	metricsSnapshot := params.MetricsSnapshot
	resultTarget := params.ResultFile
	if resultTarget != "" && metricsSnapshot != "" {
		if clResolvedDestination(resultTarget) == clResolvedDestination(metricsSnapshot) {
			return nil, &CeremonyLauncherError{Message: "result and snapshot destinations must differ"}
		}
	}
	var resultFile *os.File
	if resultTarget != "" {
		opened, openErr := clOpenNoFollow(resultTarget, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if openErr != nil {
			return nil, &CeremonyLauncherError{Message: "result file is not writable"}
		}
		resultFile = opened
	}
	var prepared *clPreparedSnapshot
	resultWritten := false
	success := false
	defer func() {
		if success {
			return
		}
		clDiscardSnapshot(prepared)
		hadResultFd := resultFile != nil
		if resultFile != nil {
			_ = resultFile.Close()
			resultFile = nil
		}
		if hadResultFd || !resultWritten {
			if resultTarget != "" {
				_ = os.Remove(resultTarget)
			}
		}
	}()
	prepared, err = clPrepareSnapshot(metricsSnapshot)
	if err != nil {
		return nil, err
	}
	result, err := coordinator.Execute(request, approvals, map[string]any{"operation": operation})
	if err != nil {
		return nil, err
	}
	if resultFile != nil {
		payload := []byte(DumpSorted(map[string]any{"ok": true, "result": result}) + "\n")
		writeErr := brokerWriteFileAll(resultFile, payload)
		if writeErr == nil {
			writeErr = resultFile.Sync()
		}
		if writeErr == nil {
			writeErr = resultFile.Close()
			if writeErr == nil {
				resultFile = nil
			}
		}
		if writeErr != nil {
			return nil, &CeremonyLauncherError{Message: "result file is not writable"}
		}
		resultWritten = true
	}
	if prepared != nil {
		if err := clWriteSnapshot(prepared, metrics); err != nil {
			return nil, err
		}
		prepared = nil
	}
	success = true
	return result, nil
}

var ceremonyLauncherFlags = [][2]string{
	{"--policy", "policy_path"},
	{"--state", "state_path"},
	{"--request", "request_path"},
	{"--approvals", "approvals_path"},
	{"--operation", "operation_path"},
	{"--metrics-snapshot", "metrics_snapshot"},
	{"--result-file", "result_file"},
}

var ceremonyLauncherRequiredFlags = []string{
	"--policy", "--state", "--request", "--approvals", "--operation",
}

func clParseArgs(argv []string) (map[string]string, bool) {
	byFlag := map[string]string{}
	for _, entry := range ceremonyLauncherFlags {
		byFlag[entry[0]] = entry[1]
	}
	parsed := map[string]string{}
	for i := 0; i < len(argv); i++ {
		token := argv[i]
		flag := token
		value := ""
		hasValue := false
		if strings.HasPrefix(token, "--") {
			if equals := strings.Index(token, "="); equals > 0 {
				flag = token[:equals]
				value = token[equals+1:]
				hasValue = true
			}
		}
		key, known := byFlag[flag]
		if !known {
			fmt.Fprintf(os.Stderr, "ceremony_launcher: error: unrecognized arguments: %s\n", token)
			return nil, false
		}
		if !hasValue {
			if i+1 >= len(argv) {
				fmt.Fprintf(os.Stderr, "ceremony_launcher: error: argument %s: expected one argument\n", flag)
				return nil, false
			}
			i++
			value = argv[i]
		}
		parsed[key] = value
	}
	missing := []string{}
	for _, flag := range ceremonyLauncherRequiredFlags {
		key := byFlag[flag]
		if _, exists := parsed[key]; !exists {
			missing = append(missing, flag)
		}
	}
	if len(missing) > 0 {
		fmt.Fprintf(os.Stderr, "ceremony_launcher: error: the following arguments are required: %s\n", strings.Join(missing, ", "))
		return nil, false
	}
	return parsed, true
}

// CeremonyMain runs the launcher CLI contract and returns the exit code.
func CeremonyMain(argv []string) int {
	args, ok := clParseArgs(argv)
	if !ok {
		return 2
	}
	result, err := RunCeremony(CeremonyRunParams{
		PolicyPath:      args["policy_path"],
		StatePath:       args["state_path"],
		RequestPath:     args["request_path"],
		ApprovalsPath:   args["approvals_path"],
		OperationPath:   args["operation_path"],
		MetricsSnapshot: args["metrics_snapshot"],
		ResultFile:      args["result_file"],
	})
	if err != nil {
		var ceremonyErr *CeremonyError
		if errors.As(err, &ceremonyErr) {
			fmt.Println(DumpSorted(map[string]any{"ok": false, "error": ceremonyErr.Message}))
			return 1
		}
		var launcherErr *CeremonyLauncherError
		if errors.As(err, &launcherErr) {
			fmt.Println(DumpSorted(map[string]any{"ok": false, "error": launcherErr.Message}))
			return 2
		}
		fmt.Println(DumpSorted(map[string]any{"ok": false, "error": "ceremony execution failed"}))
		return 3
	}
	if args["result_file"] != "" {
		fmt.Println(DumpSorted(map[string]any{"ok": true, "result_written": true}))
	} else {
		keys := make([]string, 0, len(result))
		for key := range result {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		fmt.Println(DumpSorted(map[string]any{"ok": true, "result_keys": keys}))
	}
	return 0
}

// RunCeremonyCLI runs the launcher CLI using os.Args[1:].
func RunCeremonyCLI() int { return CeremonyMain(os.Args[1:]) }
