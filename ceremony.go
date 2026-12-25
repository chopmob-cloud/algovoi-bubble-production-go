// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

// Phase 3 transient ceremony coordinator.
// Port of ceremony.ts / ceremony.py (algovoi-bubble-production 0.1.0).
//
// The coordinator validates a short-lived ceremony request and signed domain
// approvals, consumes the one-time certificate and nonce, then performs the
// requested operation in a separate worker subprocess. The coordinator never
// reconstructs the root; the worker does so transiently and returns only a
// scoped result (an era key hex value, a sealed blob or plaintext), never root
// material.
//
// Deviations from the TypeScript reference:
// - The default worker command is the current executable with the
//   CeremonyWorkerMarker argument; the embedding binary (or the test harness)
//   must dispatch RunCeremonyWorkerCLI before normal startup. Explicit
//   WorkerCommand remains supported.
// - `<state>.lock` is created and left in place as the reference marker, and
//   is held with an OS file lock plus an in-process per-path mutex so concurrent
//   goroutines and cooperating processes serialise the one-time guard.
// - execute() and the worker invocation are synchronous.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/chopmob-cloud/algovoi-bubble-production-go/core"
)

const (
	CeremonySchema              = "bubble-production-ceremony-request-v1"
	CeremonyApprovalType        = "bubble-production-ceremony-approval-v1"
	CeremonyStateSchema         = "bubble-production-ceremony-state-v1"
	CeremonyDefaultMaxClockSkew = 60
)

var (
	ceremonyRequestKeys = []string{
		"schema", "action", "root_commitment", "target_era", "purpose",
		"suite_id", "certificate_id", "topology", "nonce", "created_at",
	}
	ceremonyApprovalPayloadKeys = []string{
		"schema", "type", "request_digest", "domain",
	}
	ceremonyWorkerEnvKeys = []string{
		"PATH", "SYSTEMROOT", "WINDIR", "PATHEXT", "TEMP", "TMP",
		"HOME", "LANG", "LC_ALL",
	}
)

// CeremonyError is the base ceremony refusal.
type CeremonyError struct{ Message string }

func (e *CeremonyError) Error() string { return e.Message }

// CeremonyPolicyError reports a malformed request, policy or approval.
type CeremonyPolicyError struct{ Message string }

func (e *CeremonyPolicyError) Error() string { return e.Message }

func (e *CeremonyPolicyError) Unwrap() error { return &CeremonyError{Message: e.Message} }

// CeremonyReplayError reports a reused certificate or nonce.
type CeremonyReplayError struct{ Message string }

func (e *CeremonyReplayError) Error() string { return e.Message }

func (e *CeremonyReplayError) Unwrap() error { return &CeremonyError{Message: e.Message} }

// CeremonyWorkerError reports a worker refusal or malformed worker output.
type CeremonyWorkerError struct{ Message string }

func (e *CeremonyWorkerError) Error() string { return e.Message }

func (e *CeremonyWorkerError) Unwrap() error { return &CeremonyError{Message: e.Message} }

func ceremonyIsHex64(value any) (string, bool) {
	text, ok := value.(string)
	if !ok || !auditHex64Re.MatchString(text) {
		return "", false
	}
	return text, true
}

func ceremonyIsToken(value any) (string, bool) {
	text, ok := value.(string)
	if !ok || !auditTokenRe.MatchString(text) {
		return "", false
	}
	return text, true
}

// WorkerEnvironment returns the allowlisted child environment.
func WorkerEnvironment() map[string]string {
	env := map[string]string{}
	for _, key := range ceremonyWorkerEnvKeys {
		if value, exists := os.LookupEnv(key); exists {
			env[key] = value
		}
	}
	return env
}

// CeremonyWorkerEnvironment is an alias for WorkerEnvironment.
func CeremonyWorkerEnvironment() map[string]string { return WorkerEnvironment() }

// CeremonyPolicyInit configures NewCeremonyPolicy.
type CeremonyPolicyInit struct {
	K              any
	N              any
	DomainKeys     any
	AllowedActions any
	MaxClockSkew   any
	MaxEra         any
}

// CeremonyPolicy is a validated ceremony threshold policy.
type CeremonyPolicy struct {
	K              int
	N              int
	DomainKeys     map[string]*HybridPublicKey
	AllowedActions []string
	MaxClockSkew   int
	MaxEra         int
}

func ceremonyExtractDomainKeys(value any) ([]struct {
	name string
	key  *HybridPublicKey
}, bool) {
	type entry = struct {
		name string
		key  *HybridPublicKey
	}
	out := []entry{}
	switch typed := value.(type) {
	case map[string]*HybridPublicKey:
		if typed == nil {
			return nil, false
		}
		for name, key := range typed {
			out = append(out, entry{name: name, key: key})
		}
		return out, true
	case map[string]any:
		if typed == nil {
			return nil, false
		}
		for name, raw := range typed {
			key, _ := raw.(*HybridPublicKey)
			out = append(out, entry{name: name, key: key})
		}
		return out, true
	case map[string]HybridPublicKey:
		for name, key := range typed {
			copied := key
			out = append(out, entry{name: name, key: &copied})
		}
		return out, true
	}
	return nil, false
}

// NewCeremonyPolicy validates and constructs a ceremony policy.
func NewCeremonyPolicy(init CeremonyPolicyInit) (*CeremonyPolicy, error) {
	k, okK := bpIntFromAny(init.K)
	n, okN := bpIntFromAny(init.N)
	if !okK || !okN || k < 2 || n < k {
		return nil, &CeremonyPolicyError{Message: "ceremony requires 2 <= k <= n"}
	}
	entries, okEntries := ceremonyExtractDomainKeys(init.DomainKeys)
	if !okEntries {
		return nil, &CeremonyPolicyError{Message: "ceremony needs at least n registered domains"}
	}
	if len(entries) < n {
		return nil, &CeremonyPolicyError{Message: "ceremony needs at least n registered domains"}
	}
	domainKeys := map[string]*HybridPublicKey{}
	for _, entry := range entries {
		if _, ok := ceremonyIsToken(entry.name); !ok {
			return nil, &CeremonyPolicyError{Message: "domain names must be bounded tokens"}
		}
		if entry.key == nil {
			return nil, &CeremonyPolicyError{Message: "domain keys must be HybridPublicKey objects"}
		}
		domainKeys[entry.name] = entry.key
	}
	rawActions, okActions := bpAsList(init.AllowedActions)
	if !okActions || len(rawActions) == 0 {
		return nil, &CeremonyPolicyError{Message: "allowed_actions must be a non-empty tuple"}
	}
	actions := make([]string, 0, len(rawActions))
	seen := map[string]bool{}
	for _, rawAction := range rawActions {
		action, ok := ceremonyIsToken(rawAction)
		if !ok {
			return nil, &CeremonyPolicyError{Message: "actions must be bounded tokens"}
		}
		if action == "root" {
			return nil, &CeremonyPolicyError{Message: "root-return actions are never allowed"}
		}
		if seen[action] {
			return nil, &CeremonyPolicyError{Message: "allowed_actions must be unique"}
		}
		seen[action] = true
		actions = append(actions, action)
	}
	maxClockSkew := CeremonyDefaultMaxClockSkew
	if init.MaxClockSkew != nil {
		value, ok := bpIntFromAny(init.MaxClockSkew)
		if !ok || value <= 0 {
			return nil, &CeremonyPolicyError{Message: "max_clock_skew must be a positive int"}
		}
		maxClockSkew = value
	}
	maxEra := core.LifeMaxEpoch
	if init.MaxEra != nil {
		value, ok := bpIntFromAny(init.MaxEra)
		if !ok || value < 1 || value > core.LifeMaxEpoch {
			return nil, &CeremonyPolicyError{Message: "max_era is out of range"}
		}
		maxEra = value
	}
	return &CeremonyPolicy{
		K:              k,
		N:              n,
		DomainKeys:     domainKeys,
		AllowedActions: actions,
		MaxClockSkew:   maxClockSkew,
		MaxEra:         maxEra,
	}, nil
}

// CeremonyRequestArgs configures MakeCeremonyRequest.
type CeremonyRequestArgs struct {
	Action         any
	RootCommitment any
	TargetEra      any
	Purpose        any
	SuiteID        any
	CertificateID  any
	Topology       any
	Nonce          any
	CreatedAt      any
}

// MakeCeremonyRequest validates fields and builds a ceremony request mapping.
func MakeCeremonyRequest(args CeremonyRequestArgs) (map[string]any, error) {
	action, ok := ceremonyIsToken(args.Action)
	if !ok {
		return nil, &CeremonyPolicyError{Message: "action must be a bounded token"}
	}
	rootCommitment, ok := ceremonyIsHex64(args.RootCommitment)
	if !ok {
		return nil, &CeremonyPolicyError{Message: "root_commitment must be 64 lowercase hex"}
	}
	targetEra, okEra := bpIntFromAny(args.TargetEra)
	if !okEra || targetEra < 1 || targetEra > core.LifeMaxEpoch {
		return nil, &CeremonyPolicyError{Message: "target_era is out of range"}
	}
	purpose, ok := ceremonyIsToken(args.Purpose)
	if !ok {
		return nil, &CeremonyPolicyError{Message: "purpose must be a bounded token"}
	}
	suiteID, ok := ceremonyIsToken(args.SuiteID)
	if !ok {
		return nil, &CeremonyPolicyError{Message: "suite_id must be a bounded token"}
	}
	certificateID, ok := ceremonyIsToken(args.CertificateID)
	if !ok {
		return nil, &CeremonyPolicyError{Message: "certificate_id must be a bounded token"}
	}
	nonce, ok := ceremonyIsHex64(args.Nonce)
	if !ok {
		return nil, &CeremonyPolicyError{Message: "nonce must be 64 lowercase hex"}
	}
	createdAt, okCreated := bpIntFromAny(args.CreatedAt)
	if !okCreated || createdAt < 0 {
		return nil, &CeremonyPolicyError{Message: "created_at must be a non-negative int"}
	}
	topologyRaw, okTopo := bpAsMap(args.Topology)
	if !okTopo || !brokerHasExactKeys(topologyRaw, []string{"k", "n", "domains"}) {
		return nil, &CeremonyPolicyError{Message: "topology must contain k, n and domains"}
	}
	topoK, okTopoK := bpIntFromAny(topologyRaw["k"])
	topoN, okTopoN := bpIntFromAny(topologyRaw["n"])
	if !okTopoK || !okTopoN || topoK < 2 || topoN < topoK {
		return nil, &CeremonyPolicyError{Message: "topology threshold is invalid"}
	}
	rawDomains, okDomains := bpAsList(topologyRaw["domains"])
	if !okDomains || len(rawDomains) != topoN {
		return nil, &CeremonyPolicyError{Message: "topology domains must match n"}
	}
	domains := make([]any, 0, len(rawDomains))
	seen := map[string]bool{}
	for _, rawDomain := range rawDomains {
		domain, ok := ceremonyIsToken(rawDomain)
		if !ok {
			return nil, &CeremonyPolicyError{Message: "topology domains must be bounded tokens"}
		}
		if seen[domain] {
			return nil, &CeremonyPolicyError{Message: "topology domains must be unique"}
		}
		seen[domain] = true
		domains = append(domains, domain)
	}
	return map[string]any{
		"schema":          CeremonySchema,
		"action":          action,
		"root_commitment": rootCommitment,
		"target_era":      targetEra,
		"purpose":         purpose,
		"suite_id":        suiteID,
		"certificate_id":  certificateID,
		"topology": map[string]any{
			"k":       topoK,
			"n":       topoN,
			"domains": domains,
		},
		"nonce":      nonce,
		"created_at": createdAt,
	}, nil
}

// SignCeremonyApproval signs one domain approval for a request.
func SignCeremonyApproval(keypair any, request any, domain any) (map[string]any, error) {
	kp, ok := keypair.(*HybridKeyPair)
	if !ok || kp == nil || kp.public == nil {
		return nil, &CeremonyPolicyError{Message: "approval keypair must be a HybridKeyPair"}
	}
	req, ok := bpAsMap(request)
	if !ok || req == nil {
		return nil, &CeremonyPolicyError{Message: "request must be a dict"}
	}
	domainText, ok := ceremonyIsToken(domain)
	if !ok {
		return nil, &CeremonyPolicyError{Message: "domain must be a bounded token"}
	}
	digest, err := PayloadDigest(req)
	if err != nil {
		return nil, err
	}
	payload := map[string]any{
		"schema":         CeremonySchema,
		"type":           CeremonyApprovalType,
		"request_digest": digest,
		"domain":         domainText,
	}
	statement, err := SignPayload(kp, payload, SignOptions{Era: 0, SuiteID: ProductionSuite})
	if err != nil {
		return nil, err
	}
	return map[string]any(statement), nil
}

type ceremonyState struct {
	Schema       string
	Certificates []string
	Nonces       []string
}

func ceremonyJSONReady(value any) any {
	switch typed := value.(type) {
	case core.CustodyMetadata:
		commitments := make([]any, len(typed.Commitments))
		for i, item := range typed.Commitments {
			commitments[i] = item
		}
		return map[string]any{
			"version":         typed.Version,
			"k":               typed.K,
			"n":               typed.N,
			"commitments":     commitments,
			"root_commitment": typed.RootCommitment,
		}
	case *core.CustodyMetadata:
		if typed == nil {
			return nil
		}
		return ceremonyJSONReady(*typed)
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, item := range typed {
			out[key] = ceremonyJSONReady(item)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i, item := range typed {
			out[i] = ceremonyJSONReady(item)
		}
		return out
	case []string:
		out := make([]any, len(typed))
		for i, item := range typed {
			out[i] = item
		}
		return out
	}
	return value
}

func ceremonySortedJSON(value any) string {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(ceremonyJSONReady(value)); err != nil {
		return "{}"
	}
	return strings.TrimSuffix(buffer.String(), "\n")
}

var ceremonyLocksMu sync.Mutex
var ceremonyLocks = map[string]*sync.Mutex{}

func ceremonyLockFor(key string) *sync.Mutex {
	ceremonyLocksMu.Lock()
	defer ceremonyLocksMu.Unlock()
	mu, ok := ceremonyLocks[key]
	if !ok {
		mu = &sync.Mutex{}
		ceremonyLocks[key] = mu
	}
	return mu
}

func ceremonyWithFileLock(statePath string, callback func(lockExisted bool) error) error {
	lockPath := filepath.Join(filepath.Dir(statePath), filepath.Base(statePath)+".lock")
	if abs, err := filepath.Abs(lockPath); err == nil {
		lockPath = abs
	}
	mu := ceremonyLockFor(lockPath)
	mu.Lock()
	defer mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o755); err != nil {
		return err
	}
	existed := false
	if _, err := os.Stat(lockPath); err == nil {
		existed = true
	}
	handle, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer handle.Close()
	_ = os.Chmod(lockPath, 0o600)
	if err := ceremonyLockFile(handle); err != nil {
		return err
	}
	defer func() { _ = ceremonyUnlockFile(handle) }()
	return callback(existed)
}

// CeremonyCoordinatorOptions configures NewCeremonyCoordinator.
type CeremonyCoordinatorOptions struct {
	Clock         func() int64
	WorkerCommand any
	WorkerTimeout any
	Metrics       any
}

// CeremonyCoordinator validates and consumes ceremony requests and invokes the
// isolated worker.
type CeremonyCoordinator struct {
	policy        *CeremonyPolicy
	statePath     string
	clock         func() int64
	workerCommand []string
	hasWorkerCmd  bool
	workerTimeout float64
	metrics       *ProductionMetrics
	state         ceremonyState
}

// NewCeremonyCoordinator validates configuration and loads existing state.
func NewCeremonyCoordinator(policy any, statePath string, options ...CeremonyCoordinatorOptions) (*CeremonyCoordinator, error) {
	var opts CeremonyCoordinatorOptions
	if len(options) > 0 {
		opts = options[0]
	}
	var metrics *ProductionMetrics
	if opts.Metrics != nil {
		value, ok := opts.Metrics.(*ProductionMetrics)
		if !ok || value == nil {
			return nil, &CeremonyPolicyError{Message: "metrics must be a ProductionMetrics"}
		}
		metrics = value
	}
	policyValue, ok := policy.(*CeremonyPolicy)
	if !ok || policyValue == nil {
		return nil, &CeremonyPolicyError{Message: "policy must be a CeremonyPolicy"}
	}
	workerTimeout := 30.0
	if opts.WorkerTimeout != nil {
		value, okNum := bpFiniteNumber(opts.WorkerTimeout)
		if !okNum || value <= 0 {
			return nil, &CeremonyPolicyError{Message: "worker_timeout must be positive"}
		}
		workerTimeout = value
	}
	absState, err := filepath.Abs(statePath)
	if err != nil {
		absState = statePath
	}
	clock := opts.Clock
	if clock == nil {
		clock = func() int64 { return time.Now().Unix() }
	}
	var workerCommand []string
	hasWorkerCmd := false
	if opts.WorkerCommand != nil {
		switch typed := opts.WorkerCommand.(type) {
		case []string:
			if typed != nil {
				workerCommand = append([]string(nil), typed...)
				hasWorkerCmd = true
			}
		default:
			if items, okList := bpAsList(opts.WorkerCommand); okList {
				command := make([]string, 0, len(items))
				valid := true
				for _, item := range items {
					text, okText := item.(string)
					if !okText {
						valid = false
						break
					}
					command = append(command, text)
				}
				if valid {
					workerCommand = command
					hasWorkerCmd = true
				}
			}
		}
	}
	coordinator := &CeremonyCoordinator{
		policy:        policyValue,
		statePath:     absState,
		clock:         clock,
		workerCommand: workerCommand,
		hasWorkerCmd:  hasWorkerCmd,
		workerTimeout: workerTimeout,
		metrics:       metrics,
		state:         ceremonyState{Schema: CeremonyStateSchema, Certificates: []string{}, Nonces: []string{}},
	}
	loaded, err := coordinator.loadState()
	if err != nil {
		return nil, err
	}
	coordinator.state = loaded
	return coordinator, nil
}

func (c *CeremonyCoordinator) loadState() (ceremonyState, error) {
	if _, err := os.Stat(c.statePath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ceremonyState{Schema: CeremonyStateSchema, Certificates: []string{}, Nonces: []string{}}, nil
		}
		return ceremonyState{}, &CeremonyError{Message: "ceremony state is unreadable"}
	}
	data, err := os.ReadFile(c.statePath)
	if err != nil {
		return ceremonyState{}, &CeremonyError{Message: "ceremony state is unreadable"}
	}
	raw, parseErr := brokerParseJSONAny(data)
	if parseErr != nil {
		return ceremonyState{}, &CeremonyError{Message: "ceremony state is unreadable"}
	}
	obj, ok := raw.(map[string]any)
	if !ok || obj == nil || len(obj) != 3 {
		return ceremonyState{}, &CeremonyError{Message: "ceremony state is malformed"}
	}
	for _, key := range []string{"schema", "certificates", "nonces"} {
		if _, exists := obj[key]; !exists {
			return ceremonyState{}, &CeremonyError{Message: "ceremony state is malformed"}
		}
	}
	schema, _ := obj["schema"].(string)
	if schema != CeremonyStateSchema {
		return ceremonyState{}, &CeremonyError{Message: "ceremony state is malformed"}
	}
	rawCertificates, okCerts := bpAsList(obj["certificates"])
	rawNonces, okNonces := bpAsList(obj["nonces"])
	if !okCerts || !okNonces {
		return ceremonyState{}, &CeremonyError{Message: "ceremony state is malformed"}
	}
	certificates := make([]string, 0, len(rawCertificates))
	for _, rawCert := range rawCertificates {
		cert, ok := ceremonyIsToken(rawCert)
		if !ok {
			return ceremonyState{}, &CeremonyError{Message: "ceremony state is malformed"}
		}
		certificates = append(certificates, cert)
	}
	nonces := make([]string, 0, len(rawNonces))
	for _, rawNonce := range rawNonces {
		nonce, ok := ceremonyIsHex64(rawNonce)
		if !ok {
			return ceremonyState{}, &CeremonyError{Message: "ceremony state is malformed"}
		}
		nonces = append(nonces, nonce)
	}
	return ceremonyState{Schema: CeremonyStateSchema, Certificates: certificates, Nonces: nonces}, nil
}

func (c *CeremonyCoordinator) saveState(state ceremonyState) error {
	if err := os.MkdirAll(filepath.Dir(c.statePath), 0o755); err != nil {
		return err
	}
	temp := c.statePath + ".tmp"
	data, err := json.Marshal(map[string]any{
		"certificates": state.Certificates,
		"nonces":       state.Nonces,
		"schema":       state.Schema,
	})
	if err != nil {
		return err
	}
	handle, err := os.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	writeErr := func() error {
		if err := brokerWriteFileAll(handle, data); err != nil {
			return err
		}
		return handle.Sync()
	}()
	closeErr := handle.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	if err := os.Rename(temp, c.statePath); err != nil {
		return err
	}
	_ = FsyncDirectory(filepath.Dir(c.statePath))
	_ = os.Chmod(c.statePath, 0o600)
	return nil
}

func (c *CeremonyCoordinator) validateRequest(request any, approvals any) (map[string]any, error) {
	if !brokerHasExactKeys(request, ceremonyRequestKeys) {
		return nil, &CeremonyPolicyError{Message: "ceremony request has an unexpected shape"}
	}
	req, _ := bpAsMap(request)
	if schema, _ := req["schema"].(string); schema != CeremonySchema {
		return nil, &CeremonyPolicyError{Message: "ceremony request schema mismatch"}
	}
	action, okAction := ceremonyIsToken(req["action"])
	if !okAction || !bpContainsString(c.policy.AllowedActions, action) {
		return nil, &CeremonyPolicyError{Message: "ceremony action is not allowed"}
	}
	if _, ok := ceremonyIsHex64(req["root_commitment"]); !ok {
		return nil, &CeremonyPolicyError{Message: "root_commitment must be 64 lowercase hex"}
	}
	targetEra, okEra := bpIntFromAny(req["target_era"])
	if !okEra || !(1 <= targetEra && targetEra <= c.policy.MaxEra) {
		return nil, &CeremonyPolicyError{Message: "target_era is out of range"}
	}
	if _, ok := ceremonyIsToken(req["purpose"]); !ok {
		return nil, &CeremonyPolicyError{Message: "purpose must be a bounded token"}
	}
	if _, ok := ceremonyIsToken(req["suite_id"]); !ok {
		return nil, &CeremonyPolicyError{Message: "suite_id must be a bounded token"}
	}
	if _, ok := ceremonyIsToken(req["certificate_id"]); !ok {
		return nil, &CeremonyPolicyError{Message: "certificate_id must be a bounded token"}
	}
	if _, ok := ceremonyIsHex64(req["nonce"]); !ok {
		return nil, &CeremonyPolicyError{Message: "nonce must be 64 lowercase hex"}
	}
	createdAt, okCreated := bpIntFromAny(req["created_at"])
	if !okCreated {
		return nil, &CeremonyPolicyError{Message: "created_at must be an integer"}
	}
	now := c.clock()
	skew := now - int64(createdAt)
	if skew < 0 {
		skew = -skew
	}
	if skew > int64(c.policy.MaxClockSkew) {
		return nil, &CeremonyPolicyError{Message: "ceremony request is stale or not yet valid"}
	}
	topology, okTopo := bpAsMap(req["topology"])
	if !okTopo || !brokerHasExactKeys(topology, []string{"k", "n", "domains"}) {
		return nil, &CeremonyPolicyError{Message: "topology must contain k, n and domains"}
	}
	topoK, okTopoK := bpIntFromAny(topology["k"])
	topoN, okTopoN := bpIntFromAny(topology["n"])
	if !okTopoK || !okTopoN || topoK != c.policy.K || topoN != c.policy.N {
		return nil, &CeremonyPolicyError{Message: "topology threshold does not match policy"}
	}
	domainsRaw, okDomains := bpAsList(topology["domains"])
	policyDomainCount := len(c.policy.DomainKeys)
	if !okDomains || len(domainsRaw) != c.policy.N || len(domainsRaw) != policyDomainCount {
		return nil, &CeremonyPolicyError{Message: "topology domains do not match registered domains"}
	}
	seenDomains := map[string]bool{}
	domains := make([]string, 0, len(domainsRaw))
	for _, rawDomain := range domainsRaw {
		domain, okString := rawDomain.(string)
		if !okString || c.policy.DomainKeys[domain] == nil || seenDomains[domain] {
			return nil, &CeremonyPolicyError{Message: "topology domains do not match registered domains"}
		}
		seenDomains[domain] = true
		domains = append(domains, domain)
	}
	if len(domains) != c.policy.N {
		return nil, &CeremonyPolicyError{Message: "topology domains do not match registered domains"}
	}
	approvalsList, okApprovals := bpAsList(approvals)
	if !okApprovals {
		return nil, &CeremonyPolicyError{Message: "approvals must be a list"}
	}
	digest, err := PayloadDigest(req)
	if err != nil {
		return nil, err
	}
	seenApprovalDomains := map[string]bool{}
	verified := make([]string, 0, len(approvalsList))
	for _, approvalRaw := range approvalsList {
		approval, okApproval := bpAsMap(approvalRaw)
		if !okApproval || approval == nil {
			return nil, &CeremonyPolicyError{Message: "approval must be a signed statement"}
		}
		payloadRaw, exists := approval["payload"]
		if !exists || !brokerHasExactKeys(payloadRaw, ceremonyApprovalPayloadKeys) {
			return nil, &CeremonyPolicyError{Message: "approval payload has an unexpected shape"}
		}
		payload, _ := bpAsMap(payloadRaw)
		domain, okDomain := ceremonyIsToken(payload["domain"])
		if !okDomain || c.policy.DomainKeys[domain] == nil {
			return nil, &CeremonyPolicyError{Message: "approval names an unregistered domain"}
		}
		if seenApprovalDomains[domain] {
			return nil, &CeremonyPolicyError{Message: "duplicate approval domain"}
		}
		domainKey := c.policy.DomainKeys[domain]
		if !VerifySignedStatement(approval, domainKey, VerifyOptions{ExpectedSuite: ProductionSuite, ExpectedEra: 0}) {
			return nil, &CeremonyPolicyError{Message: "approval signature is invalid"}
		}
		payloadSchema, _ := payload["schema"].(string)
		payloadType, _ := payload["type"].(string)
		payloadDigest, _ := payload["request_digest"].(string)
		if payloadSchema != CeremonySchema || payloadType != CeremonyApprovalType || payloadDigest != digest {
			return nil, &CeremonyPolicyError{Message: "approval is not bound to this request"}
		}
		seenApprovalDomains[domain] = true
		verified = append(verified, domain)
	}
	if len(verified) < c.policy.K {
		return nil, &CeremonyPolicyError{Message: "insufficient ceremony approvals"}
	}
	return req, nil
}

func (c *CeremonyCoordinator) consume(request map[string]any) error {
	return ceremonyWithFileLock(c.statePath, func(lockExisted bool) error {
		if _, err := os.Stat(c.statePath); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				if lockExisted {
					return &CeremonyError{Message: "ceremony state is missing after prior use"}
				}
				c.state = ceremonyState{Schema: CeremonyStateSchema, Certificates: []string{}, Nonces: []string{}}
			} else {
				return &CeremonyError{Message: "ceremony state is unreadable"}
			}
		} else {
			loaded, err := c.loadState()
			if err != nil {
				return err
			}
			c.state = loaded
		}
		certificates := map[string]bool{}
		for _, cert := range c.state.Certificates {
			certificates[cert] = true
		}
		nonces := map[string]bool{}
		for _, nonce := range c.state.Nonces {
			nonces[nonce] = true
		}
		certificateID, _ := request["certificate_id"].(string)
		nonce, _ := request["nonce"].(string)
		if certificates[certificateID] {
			return &CeremonyReplayError{Message: "certificate already used"}
		}
		if nonces[nonce] {
			return &CeremonyReplayError{Message: "nonce already used"}
		}
		certificates[certificateID] = true
		nonces[nonce] = true
		nextCertificates := make([]string, 0, len(certificates))
		for cert := range certificates {
			nextCertificates = append(nextCertificates, cert)
		}
		sort.Strings(nextCertificates)
		nextNonces := make([]string, 0, len(nonces))
		for usedNonce := range nonces {
			nextNonces = append(nextNonces, usedNonce)
		}
		sort.Strings(nextNonces)
		nextState := ceremonyState{Schema: CeremonyStateSchema, Certificates: nextCertificates, Nonces: nextNonces}
		if err := c.saveState(nextState); err != nil {
			return err
		}
		c.state = nextState
		return nil
	})
}

func (c *CeremonyCoordinator) invokeWorker(request map[string]any, operation map[string]any) (result map[string]any, err error) {
	started := time.Now()
	defer func() {
		if c.metrics != nil {
			elapsed := time.Since(started).Seconds()
			_ = c.metrics.SetValue("ceremony_latency_seconds", elapsed)
		}
	}()
	command := c.workerCommand
	if !c.hasWorkerCmd {
		executable, exeErr := os.Executable()
		if exeErr != nil {
			return nil, &CeremonyWorkerError{Message: "ceremony worker failed to start or timed out"}
		}
		command = []string{executable, CeremonyWorkerMarker}
	}
	if len(command) == 0 || command[0] == "" {
		return nil, &CeremonyWorkerError{Message: "ceremony worker failed to start or timed out"}
	}
	payload := ceremonySortedJSON(map[string]any{"request": request, "operation": operation})
	timeout := time.Duration(c.workerTimeout * float64(time.Second))
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, command[0], command[1:]...)
	cmd.Stdin = strings.NewReader(payload)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = io.Discard
	env := WorkerEnvironment()
	envList := make([]string, 0, len(env))
	keys := make([]string, 0, len(env))
	for key := range env {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		envList = append(envList, key+"="+env[key])
	}
	cmd.Env = envList
	runErr := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return nil, &CeremonyWorkerError{Message: "ceremony worker failed to start or timed out"}
	}
	if runErr != nil {
		var exitErr *exec.ExitError
		if !errors.As(runErr, &exitErr) {
			return nil, &CeremonyWorkerError{Message: "ceremony worker failed to start or timed out"}
		}
	}
	lines := []string{}
	for _, line := range strings.Split(stdout.String(), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if strings.TrimSpace(line) != "" {
			lines = append(lines, line)
		}
	}
	if len(lines) == 0 {
		return nil, &CeremonyWorkerError{Message: "ceremony worker returned no result"}
	}
	parsed, parseErr := brokerParseJSONAny([]byte(lines[len(lines)-1]))
	if parseErr != nil {
		return nil, &CeremonyWorkerError{Message: "ceremony worker result is not JSON"}
	}
	output, okOutput := bpAsMap(parsed)
	if !okOutput || output == nil || len(output) != 3 {
		return nil, &CeremonyWorkerError{Message: "ceremony worker result has an unexpected shape"}
	}
	for _, key := range []string{"ok", "result", "error"} {
		if _, exists := output[key]; !exists {
			return nil, &CeremonyWorkerError{Message: "ceremony worker result has an unexpected shape"}
		}
	}
	okValue, isBool := output["ok"].(bool)
	if !isBool || !okValue {
		errorValue, _ := output["error"].(string)
		if errorValue == "" {
			errorValue = "invalid error"
		}
		return nil, &CeremonyWorkerError{Message: "ceremony worker refused: " + errorValue}
	}
	if runErr != nil {
		return nil, &CeremonyWorkerError{Message: "ceremony worker exited non-zero"}
	}
	resultMap, okResult := bpAsMap(output["result"])
	if !okResult || resultMap == nil {
		return nil, &CeremonyWorkerError{Message: "ceremony worker result payload is invalid"}
	}
	return resultMap, nil
}

// Execute validates a request and approvals, consumes the one-time values and
// runs the operation in the worker subprocess. options must be an object with
// an `operation` object.
func (c *CeremonyCoordinator) Execute(request any, approvals any, options any) (map[string]any, error) {
	opts, okOpts := bpAsMap(options)
	if !okOpts || opts == nil {
		return nil, &CeremonyPolicyError{Message: "operation must be a dict"}
	}
	operationRaw, exists := opts["operation"]
	if !exists {
		return nil, &CeremonyPolicyError{Message: "operation must be a dict"}
	}
	operation, okOperation := bpAsMap(operationRaw)
	if !okOperation || operation == nil {
		return nil, &CeremonyPolicyError{Message: "operation must be a dict"}
	}
	validRequest, err := c.validateRequest(request, approvals)
	if err != nil {
		return nil, err
	}
	if err := c.consume(validRequest); err != nil {
		return nil, err
	}
	workerOperation := map[string]any{}
	for key, value := range operation {
		workerOperation[key] = value
	}
	action, _ := validRequest["action"].(string)
	if action == "seal" || action == "open" {
		workerOperation["vault_store"] = c.VaultStorePath()
	}
	return c.invokeWorker(validRequest, workerOperation)
}

// VaultStorePath returns the era-vault store path adjacent to the state file.
func (c *CeremonyCoordinator) VaultStorePath() string {
	return filepath.Join(filepath.Dir(c.statePath), filepath.Base(c.statePath)+".vault")
}

// StatePath returns the absolute ceremony state path.
func (c *CeremonyCoordinator) StatePath() string { return c.statePath }

// Policy returns the coordinator policy.
func (c *CeremonyCoordinator) Policy() *CeremonyPolicy { return c.policy }
