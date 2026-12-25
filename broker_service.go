// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

// Phase 2 out-of-process custody broker engine and Unix socket service.
// Port of broker_service.ts / broker_service.py (algovoi-bubble-production
// 0.1.0).
//
// Deviations from the TypeScript reference:
// - Unix domain sockets are supported on POSIX hosts. On Linux SO_PEERCRED is
//   used to enforce allowed_uids; platforms without SO_PEERCRED refuse a
//   non-null allowed_uids set at construction (fail closed), and Windows
//   refuses AF_UNIX matching the reference platform guard.
// - start()/stop() are synchronous Go methods. Connections are handled on
//   bounded goroutines with per-connection deadlines.

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/chopmob-cloud/algovoi-bubble-production-go/core"
)

const (
	BrokerProtocol          = "bubble-production-broker-v1"
	SignAlgorithm           = SignerAlgorithm
	BrokerMaxRequestBytes   = 65536
	BrokerMaxBodyBytes      = 32768
	BrokerDefaultClockSkew  = 60
	BrokerDefaultRateLimit  = 10
	BrokerDefaultRateWindow = 60
	BrokerDefaultNonceTTL   = 86400
	BrokerStateSchema       = "bubble-production-broker-state-v1"
)

var (
	brokerRequestPayloadKeys = []string{
		"protocol", "caller_id", "operation", "key_id", "algorithm",
		"nonce", "created_at", "body", "body_digest",
	}
	brokerResponsePayloadKeys = []string{
		"protocol", "broker_version", "request_digest", "ok", "result", "error", "created_at",
	}
	brokerStatementKeys = []string{
		"payload", "suite_id", "era", "classical_signature", "pqc_signature",
	}
	brokerOperations = map[string]bool{
		"health": true, "public_key": true, "sign": true, "ceremony": true,
	}
	brokerBadAuthReasons = map[string]bool{
		"unknown caller":                            true,
		"invalid request signature":                 true,
		"caller mismatch":                           true,
		"stale request":                             true,
		"invalid request timestamp":                 true,
		"nonce must be 64 lowercase hex characters": true,
		"replayed nonce":                            true,
	}
)

// BrokerError is the base broker refusal and transport failure.
type BrokerError struct{ Message string }

func (e *BrokerError) Error() string { return e.Message }

// BrokerPolicyError reports malformed policy or unsupported operations.
type BrokerPolicyError struct{ Message string }

func (e *BrokerPolicyError) Error() string { return e.Message }

func (e *BrokerPolicyError) Unwrap() error { return &BrokerError{Message: e.Message} }

// BrokerStateError reports persistent nonce or rate state unreadable or
// unwritable.
type BrokerStateError struct{ Message string }

func (e *BrokerStateError) Error() string { return e.Message }

func (e *BrokerStateError) Unwrap() error { return &BrokerError{Message: e.Message} }

func brokerRequireToken(value any, name string) (string, error) {
	s, ok := value.(string)
	if !ok || !auditTokenRe.MatchString(s) {
		return "", &BrokerPolicyError{Message: name + " must be a bounded token"}
	}
	return s, nil
}

func brokerHasExactKeys(value any, keys []string) bool {
	m, ok := bpAsMap(value)
	if !ok || m == nil {
		return false
	}
	if len(m) != len(keys) {
		return false
	}
	for _, key := range keys {
		if _, exists := m[key]; !exists {
			return false
		}
	}
	return true
}

// KeyFingerprint returns the stable 64-hex fingerprint for broker-key pinning.
func KeyFingerprint(publicKey any) (string, error) {
	pub, ok := publicKey.(*HybridPublicKey)
	if !ok || pub == nil {
		return "", &BrokerPolicyError{Message: "public key must be a HybridPublicKey"}
	}
	prefix := []byte("bubble-production-broker-key-v1")
	material := make([]byte, 0, len(prefix)+len(pub.Classical)+len(pub.PQC))
	material = append(material, prefix...)
	material = append(material, pub.Classical...)
	material = append(material, pub.PQC...)
	sum := sha256.Sum256(material)
	return core.BytesToHex(sum[:]), nil
}

// CallerPolicyInit configures NewCallerPolicy.
type CallerPolicyInit struct {
	CallerID   any
	PublicKey  any
	Operations any
	Algorithms any
	KeyIDs     any
}

// CallerPolicy is one authenticated broker caller's policy.
type CallerPolicy struct {
	CallerID   string
	PublicKey  *HybridPublicKey
	Operations []string
	Algorithms []string
	KeyIDs     []string
}

func brokerStringList(value any, fieldName string, allowEmpty bool) ([]string, error) {
	if value == nil {
		return nil, &BrokerPolicyError{Message: fieldName + " must be a tuple"}
	}
	if _, isBytes := value.([]byte); isBytes {
		return nil, &BrokerPolicyError{Message: fieldName + " must be a tuple"}
	}
	items, ok := bpAsList(value)
	if !ok {
		return nil, &BrokerPolicyError{Message: fieldName + " must be a tuple"}
	}
	if !allowEmpty && len(items) == 0 {
		return nil, &BrokerPolicyError{Message: fieldName + " must be a non-empty tuple"}
	}
	out := make([]string, 0, len(items))
	seen := map[string]bool{}
	for _, item := range items {
		s, ok := item.(string)
		if !ok || !auditTokenRe.MatchString(s) {
			return nil, &BrokerPolicyError{Message: fieldName + " must be a bounded token"}
		}
		if seen[s] {
			return nil, &BrokerPolicyError{Message: fieldName + " must be unique"}
		}
		seen[s] = true
		out = append(out, s)
	}
	return out, nil
}

// NewCallerPolicy validates and builds a CallerPolicy.
func NewCallerPolicy(init CallerPolicyInit) (*CallerPolicy, error) {
	callerID, err := brokerRequireToken(init.CallerID, "caller_id")
	if err != nil {
		return nil, err
	}
	pub, ok := init.PublicKey.(*HybridPublicKey)
	if !ok || pub == nil {
		return nil, &BrokerPolicyError{Message: "caller public_key must be a HybridPublicKey"}
	}
	operations, err := brokerStringList(init.Operations, "operations", false)
	if err != nil {
		return nil, err
	}
	algorithms, err := brokerStringList(init.Algorithms, "algorithms", false)
	if err != nil {
		return nil, err
	}
	keyIDs := []string{}
	if init.KeyIDs != nil {
		keyIDs, err = brokerStringList(init.KeyIDs, "key_ids", true)
		if err != nil {
			return nil, err
		}
	}
	for _, operation := range operations {
		if !brokerOperations[operation] {
			return nil, &BrokerPolicyError{Message: "unsupported caller operation: " + operation}
		}
	}
	return &CallerPolicy{
		CallerID:   callerID,
		PublicKey:  pub,
		Operations: operations,
		Algorithms: algorithms,
		KeyIDs:     keyIDs,
	}, nil
}

type brokerStateData struct {
	Schema string
	Nonces map[string]int64
	Rate   map[string][]int64
}

// BrokerState is durable nonce replay and caller rate state with atomic file
// updates.
type BrokerState struct {
	mu    sync.Mutex
	path  string
	state brokerStateData
}

func brokerStateSerialise(state brokerStateData) ([]byte, error) {
	nonces := make(map[string]any, len(state.Nonces))
	for key, value := range state.Nonces {
		nonces[key] = value
	}
	rate := make(map[string]any, len(state.Rate))
	for key, value := range state.Rate {
		list := make([]any, len(value))
		for i, stamp := range value {
			list[i] = stamp
		}
		rate[key] = list
	}
	return core.CanonicalBytes(map[string]any{
		"nonces": nonces,
		"rate":   rate,
		"schema": state.Schema,
	})
}

// NewBrokerState loads or initialises persistent broker state.
func NewBrokerState(statePath string) (*BrokerState, error) {
	state := &BrokerState{
		path: statePath,
		state: brokerStateData{
			Schema: BrokerStateSchema,
			Nonces: map[string]int64{},
			Rate:   map[string][]int64{},
		},
	}
	if err := state.load(); err != nil {
		return nil, err
	}
	return state, nil
}

func (s *BrokerState) load() error {
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return &BrokerStateError{Message: "broker state is unreadable"}
	}
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return &BrokerStateError{Message: "broker state is unreadable"}
	}
	obj, ok := parsed.(map[string]any)
	if !ok || obj == nil || len(obj) != 3 {
		return &BrokerStateError{Message: "broker state is malformed"}
	}
	for _, key := range []string{"schema", "nonces", "rate"} {
		if _, exists := obj[key]; !exists {
			return &BrokerStateError{Message: "broker state is malformed"}
		}
	}
	schema, _ := obj["schema"].(string)
	rawNonces, okNonces := obj["nonces"].(map[string]any)
	rawRate, okRate := obj["rate"].(map[string]any)
	if schema != BrokerStateSchema || !okNonces || !okRate {
		return &BrokerStateError{Message: "broker state is malformed"}
	}
	nonces := make(map[string]int64, len(rawNonces))
	for nonce, expiryRaw := range rawNonces {
		if !auditHex64Re.MatchString(nonce) {
			return &BrokerStateError{Message: "broker state nonce entry is malformed"}
		}
		expiry, ok := bpIntFromAny(expiryRaw)
		if !ok || expiry < 0 {
			return &BrokerStateError{Message: "broker state nonce entry is malformed"}
		}
		nonces[nonce] = int64(expiry)
	}
	rate := make(map[string][]int64, len(rawRate))
	for caller, stampsRaw := range rawRate {
		if !auditTokenRe.MatchString(caller) {
			return &BrokerStateError{Message: "broker state rate entry is malformed"}
		}
		items, ok := bpAsList(stampsRaw)
		if !ok {
			return &BrokerStateError{Message: "broker state rate entry is malformed"}
		}
		stamps := make([]int64, 0, len(items))
		for _, stampRaw := range items {
			stamp, ok := bpIntFromAny(stampRaw)
			if !ok || stamp < 0 {
				return &BrokerStateError{Message: "broker state rate entry is malformed"}
			}
			stamps = append(stamps, int64(stamp))
		}
		rate[caller] = stamps
	}
	s.state = brokerStateData{Schema: BrokerStateSchema, Nonces: nonces, Rate: rate}
	return nil
}

func (s *BrokerState) save(state brokerStateData) error {
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	temp := s.path + ".tmp"
	data, err := brokerStateSerialise(state)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	writeErr := func() error {
		if err := brokerWriteFileAll(f, data); err != nil {
			return err
		}
		return f.Sync()
	}()
	closeErr := f.Close()
	if writeErr != nil {
		_ = os.Remove(temp)
		return writeErr
	}
	if closeErr != nil {
		_ = os.Remove(temp)
		return closeErr
	}
	if err := os.Rename(temp, s.path); err != nil {
		_ = os.Remove(temp)
		return err
	}
	_ = FsyncDirectory(dir)
	_ = os.Chmod(s.path, 0o600)
	return nil
}

func brokerWriteFileAll(f *os.File, data []byte) error {
	offset := 0
	for offset < len(data) {
		n, err := f.Write(data[offset:])
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		offset += n
	}
	return nil
}

// BrokerStateCheckArgs configures BrokerState.CheckAndRecord.
type BrokerStateCheckArgs struct {
	CallerID string
	Nonce    string
	Now      int64
	Limit    int
	Window   int
	NonceTTL int
}

// CheckAndRecord validates replay and rate limits and persists the new state.
func (s *BrokerState) CheckAndRecord(args BrokerStateCheckArgs) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	nonces := make(map[string]int64, len(s.state.Nonces))
	for key, expiry := range s.state.Nonces {
		if expiry > args.Now {
			nonces[key] = expiry
		}
	}
	rate := make(map[string][]int64, len(s.state.Rate))
	for caller, stamps := range s.state.Rate {
		filtered := make([]int64, 0, len(stamps))
		cutoff := args.Now - int64(args.Window)
		for _, stamp := range stamps {
			if stamp > cutoff {
				filtered = append(filtered, stamp)
			}
		}
		rate[caller] = filtered
	}
	if _, exists := nonces[args.Nonce]; exists {
		next := brokerStateData{Schema: BrokerStateSchema, Nonces: nonces, Rate: rate}
		s.state = next
		if err := s.save(next); err != nil {
			return "", &BrokerStateError{Message: "broker state could not be persisted"}
		}
		return "replayed nonce", nil
	}
	entries := rate[args.CallerID]
	if len(entries) >= args.Limit {
		next := brokerStateData{Schema: BrokerStateSchema, Nonces: nonces, Rate: rate}
		s.state = next
		if err := s.save(next); err != nil {
			return "", &BrokerStateError{Message: "broker state could not be persisted"}
		}
		return "rate limit exceeded", nil
	}
	nonces[args.Nonce] = args.Now + int64(args.NonceTTL)
	entries = append(entries, args.Now)
	rate[args.CallerID] = entries
	next := brokerStateData{Schema: BrokerStateSchema, Nonces: nonces, Rate: rate}
	if err := s.save(next); err != nil {
		return "", &BrokerStateError{Message: "broker state could not be persisted"}
	}
	s.state = next
	return "", nil
}

// Snapshot returns the in-memory state in its serialised mapping shape.
func (s *BrokerState) Snapshot() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	nonces := make(map[string]any, len(s.state.Nonces))
	for key, value := range s.state.Nonces {
		nonces[key] = value
	}
	rate := make(map[string]any, len(s.state.Rate))
	for key, value := range s.state.Rate {
		list := make([]any, len(value))
		for i, stamp := range value {
			list[i] = stamp
		}
		rate[key] = list
	}
	return map[string]any{"schema": s.state.Schema, "nonces": nonces, "rate": rate}
}

// BrokerCeremonyHandler handles the ceremony broker operation.
type BrokerCeremonyHandler func(callerID string, body map[string]any) (any, error)

// BrokerEngineOptions configures NewBrokerEngine.
type BrokerEngineOptions struct {
	Audit           *AuditLog
	StatePath       string
	Signers         any
	CeremonyHandler any
	RateLimit       any
	RateWindow      any
	MaxClockSkew    any
	NonceTTL        any
	Clock           func() int64
	Metrics         *ProductionMetrics
}

type brokerSignerBinding struct {
	KeyID       string
	Version     string
	AlgorithmID string
	PublicKey   *HybridPublicKey
}

// BrokerEngine is the transport-independent signed-request broker engine.
type BrokerEngine struct {
	mu              sync.Mutex
	brokerKeypair   *HybridKeyPair
	public          *HybridPublicKey
	callers         map[string]*CallerPolicy
	audit           *AuditLog
	state           *BrokerState
	signers         map[string]SignerProvider
	signerBindings  map[string]brokerSignerBinding
	ceremonyHandler BrokerCeremonyHandler
	rateLimit       int
	rateWindow      int
	maxClockSkew    int
	nonceTTL        int
	clock           func() int64
	metrics         *ProductionMetrics
}

func brokerOptionPositiveInt(value any, fallback int, name string) (int, error) {
	if value == nil {
		return fallback, nil
	}
	parsed, ok := bpIntFromAny(value)
	if !ok || parsed <= 0 {
		return 0, &BrokerPolicyError{Message: name + " must be a positive int"}
	}
	return parsed, nil
}

func brokerExtractCallers(callers any) ([]*CallerPolicy, error) {
	switch value := callers.(type) {
	case []*CallerPolicy:
		return value, nil
	case map[string]*CallerPolicy:
		out := make([]*CallerPolicy, 0, len(value))
		for _, item := range value {
			out = append(out, item)
		}
		return out, nil
	}
	if value, ok := bpAsList(callers); ok {
		out := make([]*CallerPolicy, 0, len(value))
		for _, item := range value {
			policy, ok := item.(*CallerPolicy)
			if !ok {
				return nil, &BrokerPolicyError{Message: "callers must be CallerPolicy objects"}
			}
			out = append(out, policy)
		}
		return out, nil
	}
	if m, ok := bpAsMap(callers); ok {
		out := make([]*CallerPolicy, 0, len(m))
		for _, item := range m {
			policy, ok := item.(*CallerPolicy)
			if !ok || policy == nil {
				return nil, &BrokerPolicyError{Message: "callers must be CallerPolicy objects"}
			}
			out = append(out, policy)
		}
		return out, nil
	}
	return nil, &BrokerPolicyError{Message: "callers must be CallerPolicy objects"}
}

func brokerExtractSigners(signers any) (map[string]SignerProvider, error) {
	out := map[string]SignerProvider{}
	if signers == nil || csIsNilValue(signers) {
		return out, nil
	}
	switch value := signers.(type) {
	case map[string]SignerProvider:
		for key, signer := range value {
			out[key] = signer
		}
		return out, nil
	case map[string]any:
		for key, raw := range value {
			signer, ok := raw.(SignerProvider)
			if !ok || csIsNilValue(signer) {
				return nil, &BrokerPolicyError{Message: "signer must implement SignerProvider"}
			}
			out[key] = signer
		}
		return out, nil
	}
	if m, ok := bpAsMap(signers); ok {
		keys := bpSortedKeys(m)
		for _, key := range keys {
			signer, ok := m[key].(SignerProvider)
			if !ok || csIsNilValue(signer) {
				return nil, &BrokerPolicyError{Message: "signer must implement SignerProvider"}
			}
			out[key] = signer
		}
		return out, nil
	}
	return nil, &BrokerPolicyError{Message: "signers must be a mapping"}
}

// NewBrokerEngine validates configuration and constructs a broker engine.
func NewBrokerEngine(brokerKeypair any, callers any, options BrokerEngineOptions) (*BrokerEngine, error) {
	kp, ok := brokerKeypair.(*HybridKeyPair)
	if !ok || kp == nil || kp.public == nil {
		return nil, &BrokerPolicyError{Message: "broker keypair must be a HybridKeyPair"}
	}
	if options.Audit == nil {
		return nil, &BrokerPolicyError{Message: "audit must be an AuditLog"}
	}
	rateLimit, err := brokerOptionPositiveInt(options.RateLimit, BrokerDefaultRateLimit, "rate_limit")
	if err != nil {
		return nil, err
	}
	rateWindow, err := brokerOptionPositiveInt(options.RateWindow, BrokerDefaultRateWindow, "rate_window")
	if err != nil {
		return nil, err
	}
	maxClockSkew, err := brokerOptionPositiveInt(options.MaxClockSkew, BrokerDefaultClockSkew, "max_clock_skew")
	if err != nil {
		return nil, err
	}
	nonceTTL, err := brokerOptionPositiveInt(options.NonceTTL, BrokerDefaultNonceTTL, "nonce_ttl")
	if err != nil {
		return nil, err
	}
	if options.StatePath == "" {
		return nil, &BrokerPolicyError{Message: "state_path is required"}
	}
	callerList, err := brokerExtractCallers(callers)
	if err != nil {
		return nil, err
	}
	callersMap := map[string]*CallerPolicy{}
	for _, caller := range callerList {
		if caller == nil {
			return nil, &BrokerPolicyError{Message: "callers must be CallerPolicy objects"}
		}
		if _, exists := callersMap[caller.CallerID]; exists {
			return nil, &BrokerPolicyError{Message: "duplicate caller_id"}
		}
		callersMap[caller.CallerID] = caller
	}
	signersMap, err := brokerExtractSigners(options.Signers)
	if err != nil {
		return nil, err
	}
	bindings := map[string]brokerSignerBinding{}
	for keyID, signer := range signersMap {
		if !auditTokenRe.MatchString(keyID) {
			return nil, &BrokerPolicyError{Message: "signer key_id is invalid"}
		}
		if signer == nil || csIsNilValue(signer) {
			return nil, &BrokerPolicyError{Message: "signer must implement SignerProvider"}
		}
		algorithmID := brokerSafeCallString(func() string { return signer.AlgorithmID() })
		if algorithmID == "" {
			return nil, &BrokerPolicyError{Message: "signer algorithm is not supported"}
		}
		if algorithmID != SignAlgorithm {
			return nil, &BrokerPolicyError{Message: "signer algorithm is not supported"}
		}
		ref := brokerSafeCallKeyRef(signer)
		if ref == nil {
			return nil, &BrokerPolicyError{Message: "signer key reference is invalid"}
		}
		if ref.KeyID != keyID {
			return nil, &BrokerPolicyError{Message: "signer key reference key_id does not match"}
		}
		liveKeyID := brokerSafeCallString(func() string { return signer.KeyID() })
		if liveKeyID != keyID {
			return nil, &BrokerPolicyError{Message: "signer must match its key_id"}
		}
		var signerPublic *HybridPublicKey
		func() {
			defer func() { _ = recover() }()
			signerPublic = signer.Public()
		}()
		bindings[keyID] = brokerSignerBinding{
			KeyID:       keyID,
			Version:     ref.Version,
			AlgorithmID: algorithmID,
			PublicKey:   signerPublic,
		}
	}
	var ceremonyHandler BrokerCeremonyHandler
	if options.CeremonyHandler != nil {
		switch handler := options.CeremonyHandler.(type) {
		case BrokerCeremonyHandler:
			ceremonyHandler = handler
		case func(string, map[string]any) (any, error):
			ceremonyHandler = BrokerCeremonyHandler(handler)
		case func(string, map[string]any) any:
			ceremonyHandler = func(callerID string, body map[string]any) (any, error) {
				return handler(callerID, body), nil
			}
		default:
			return nil, &BrokerPolicyError{Message: "ceremony_handler must be callable"}
		}
	}
	clock := options.Clock
	if clock == nil {
		clock = func() int64 { return time.Now().Unix() }
	}
	state, err := NewBrokerState(options.StatePath)
	if err != nil {
		return nil, err
	}
	return &BrokerEngine{
		brokerKeypair:   kp,
		public:          kp.public,
		callers:         callersMap,
		audit:           options.Audit,
		state:           state,
		signers:         signersMap,
		signerBindings:  bindings,
		ceremonyHandler: ceremonyHandler,
		rateLimit:       rateLimit,
		rateWindow:      rateWindow,
		maxClockSkew:    maxClockSkew,
		nonceTTL:        nonceTTL,
		clock:           clock,
		metrics:         options.Metrics,
	}, nil
}

func brokerSafeCallString(fn func() string) (value string) {
	defer func() {
		if recover() != nil {
			value = ""
		}
	}()
	return fn()
}

func brokerSafeCallKeyRef(signer SignerProvider) (ref *KeyRef) {
	defer func() {
		if recover() != nil {
			ref = nil
		}
	}()
	return signer.KeyRef()
}

// BrokerPublic returns the broker public key.
func (e *BrokerEngine) BrokerPublic() *HybridPublicKey { return e.public }

// Fingerprint returns the pinned fingerprint for the broker public key.
func (e *BrokerEngine) Fingerprint() string {
	fp, _ := KeyFingerprint(e.public)
	return fp
}

func brokerSamePublic(a, b *HybridPublicKey) bool {
	if a == nil || b == nil {
		return false
	}
	return subtle.ConstantTimeCompare(a.Classical, b.Classical) == 1 &&
		subtle.ConstantTimeCompare(a.PQC, b.PQC) == 1
}

func (e *BrokerEngine) signerBindingCurrent(keyID string, signer SignerProvider) (current bool) {
	defer func() {
		if recover() != nil {
			current = false
		}
	}()
	binding, ok := e.signerBindings[keyID]
	if !ok || binding.PublicKey == nil {
		return false
	}
	if signer.AlgorithmID() != binding.AlgorithmID {
		return false
	}
	if signer.KeyID() != binding.KeyID {
		return false
	}
	ref := signer.KeyRef()
	if ref == nil || ref.KeyID != binding.KeyID || ref.Version != binding.Version {
		return false
	}
	livePublic := signer.Public()
	if livePublic == nil {
		return false
	}
	return brokerSamePublic(livePublic, binding.PublicKey)
}

func (e *BrokerEngine) signerPublicFor(keyID string) *HybridPublicKey {
	binding, ok := e.signerBindings[keyID]
	if !ok {
		return nil
	}
	return binding.PublicKey
}

func (e *BrokerEngine) statementBindsMessage(statement any, publicKey *HybridPublicKey, message []byte) bool {
	if publicKey == nil {
		return false
	}
	stmt, ok := bpAsMap(statement)
	if !ok || stmt == nil {
		return false
	}
	if !VerifySignedStatement(stmt, publicKey, VerifyOptions{ExpectedEra: 0}) {
		return false
	}
	payload, ok := bpAsMap(stmt["payload"])
	if !ok || payload == nil || len(payload) != 1 {
		return false
	}
	value, ok := payload["message_hex"].(string)
	if !ok {
		return false
	}
	return value == core.BytesToHex(message)
}

func (e *BrokerEngine) signerHealthy(signer SignerProvider) (healthy bool) {
	defer func() {
		if recover() != nil {
			healthy = false
		}
	}()
	return signer.Health() == true
}

func (e *BrokerEngine) response(ok bool, result map[string]any, errText, requestDigest string) (SignedStatement, error) {
	if result == nil {
		result = map[string]any{}
	}
	payload := map[string]any{
		"protocol":       BrokerProtocol,
		"broker_version": BrokerVersion,
		"request_digest": requestDigest,
		"ok":             ok,
		"result":         result,
		"error":          errText,
		"created_at":     e.clock(),
	}
	return SignPayload(e.brokerKeypair, payload, SignOptions{Era: 0})
}

type brokerRefuseBase struct {
	Caller        any
	Operation     any
	KeyID         any
	Algorithm     any
	RequestDigest any
	MessageDigest string
}

func brokerSanitizeToken(value any) string {
	if s, ok := value.(string); ok && auditTokenRe.MatchString(s) {
		return s
	}
	return "unknown"
}

func brokerSanitizeDigest(value any) string {
	if s, ok := value.(string); ok && auditHex64Re.MatchString(s) {
		return s
	}
	sum := sha256.Sum256([]byte("malformed-request"))
	return core.BytesToHex(sum[:])
}

func (e *BrokerEngine) refuse(reason string, base brokerRefuseBase) (SignedStatement, error) {
	caller := brokerSanitizeToken(base.Caller)
	operation := brokerSanitizeToken(base.Operation)
	keyID := brokerSanitizeToken(base.KeyID)
	algorithm := brokerSanitizeToken(base.Algorithm)
	requestDigest := brokerSanitizeDigest(base.RequestDigest)
	if _, err := e.audit.Append(AuditEntry{
		RecordType:    "policy_refusal",
		Caller:        caller,
		Operation:     operation,
		KeyID:         keyID,
		Algorithm:     algorithm,
		RequestDigest: requestDigest,
		MessageDigest: base.MessageDigest,
		Outcome:       "refused",
	}); err != nil {
		return nil, err
	}
	if e.metrics != nil {
		lower := strings.ToLower(reason)
		label := "bad_policy"
		if strings.Contains(lower, "rate limit") {
			label = "rate_limit"
		} else if brokerBadAuthReasons[reason] {
			label = "bad_auth"
		}
		_ = e.metrics.Inc("broker_refusals_total", 1, MetricOptions{Reason: label})
		if label == "rate_limit" {
			_ = e.metrics.Inc("broker_rate_limit_hits_total", 1, MetricOptions{Reason: label})
		}
	}
	return e.response(false, map[string]any{}, reason, requestDigest)
}

func (e *BrokerEngine) payloadDigestOf(payload any) any {
	m, ok := bpAsMap(payload)
	if !ok || m == nil {
		return nil
	}
	digest, err := PayloadDigest(m)
	if err != nil {
		return nil
	}
	return digest
}

// HandleRequest validates and handles one broker request mapping. It satisfies
// BrokerTLSRequestHandler.
func (e *BrokerEngine) HandleRequest(request map[string]any) (SignedStatement, error) {
	return e.HandleRequestValue(request)
}

// HandleRequestValue validates and handles any decoded JSON request value.
func (e *BrokerEngine) HandleRequestValue(request any) (SignedStatement, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.clock()
	if !brokerHasExactKeys(request, brokerStatementKeys) {
		return e.refuse("malformed request", brokerRefuseBase{})
	}
	req, _ := bpAsMap(request)
	payloadRaw, ok := req["payload"]
	if !ok {
		return e.refuse("malformed request payload", brokerRefuseBase{})
	}
	payload, ok := bpAsMap(payloadRaw)
	if !ok || payload == nil {
		return e.refuse("malformed request payload", brokerRefuseBase{})
	}
	requestDigest := e.payloadDigestOf(payload)
	callerID := payload["caller_id"]
	operation := payload["operation"]
	keyID := payload["key_id"]
	algorithm := payload["algorithm"]
	base := brokerRefuseBase{
		Caller:        callerID,
		Operation:     operation,
		KeyID:         keyID,
		Algorithm:     algorithm,
		RequestDigest: requestDigest,
	}
	callerText, ok := callerID.(string)
	if !ok || !auditTokenRe.MatchString(callerText) {
		return e.refuse("malformed request payload", base)
	}
	policy, exists := e.callers[callerText]
	if !exists {
		return e.refuse("unknown caller", base)
	}
	if !VerifySignedStatement(req, policy.PublicKey, VerifyOptions{ExpectedEra: 0}) {
		return e.refuse("invalid request signature", base)
	}
	if !brokerHasExactKeys(payload, brokerRequestPayloadKeys) {
		return e.refuse("malformed request payload", base)
	}
	if protocol, _ := payload["protocol"].(string); protocol != BrokerProtocol {
		return e.refuse("protocol mismatch", base)
	}
	operationText, okOp := operation.(string)
	if !okOp || !bpContainsString(policy.Operations, operationText) || !brokerOperations[operationText] {
		return e.refuse("operation not allowed", base)
	}
	algorithmText, okAlg := algorithm.(string)
	if !okAlg || !bpContainsString(policy.Algorithms, algorithmText) || algorithmText != SignAlgorithm {
		return e.refuse("algorithm not allowed", base)
	}
	keyIDText, okKeyID := keyID.(string)
	if !okKeyID || !auditTokenRe.MatchString(keyIDText) {
		return e.refuse("invalid key id", base)
	}
	nonce, okNonce := payload["nonce"].(string)
	if !okNonce || !auditHex64Re.MatchString(nonce) {
		return e.refuse("nonce must be 64 lowercase hex characters", base)
	}
	createdAtRaw, okCreated := bpIntFromAny(payload["created_at"])
	if !okCreated {
		return e.refuse("invalid request timestamp", base)
	}
	createdAt := int64(createdAtRaw)
	var skewMagnitude uint64
	if now >= createdAt {
		skewMagnitude = uint64(now) - uint64(createdAt)
	} else {
		skewMagnitude = uint64(createdAt) - uint64(now)
	}
	if e.metrics != nil {
		value := float64(skewMagnitude)
		if skewMagnitude > uint64(MaxMetricAbsValue) {
			value = MaxMetricAbsValue
		}
		_ = e.metrics.SetValue("clock_skew_seconds", value)
	}
	if skewMagnitude > uint64(e.maxClockSkew) {
		return e.refuse("stale request", base)
	}
	body, okBody := bpAsMap(payload["body"])
	if !okBody || body == nil {
		return e.refuse("request body must be an object", base)
	}
	bodyBytes, err := core.CanonicalBytes(body)
	if err != nil {
		return e.refuse("request body is not canonicalizable", base)
	}
	if len(bodyBytes) > BrokerMaxBodyBytes {
		return e.refuse("request body too large", base)
	}
	bodySum := sha256.Sum256(bodyBytes)
	bodyDigest := core.BytesToHex(bodySum[:])
	claimedBodyDigest, okDigest := payload["body_digest"].(string)
	if !okDigest || !brokerTimingSafeEqual(claimedBodyDigest, bodyDigest) {
		return e.refuse("body digest mismatch", base)
	}
	var signer SignerProvider
	var message []byte
	messageDigest := ""
	switch operationText {
	case "public_key", "sign":
		signer = e.signers[keyIDText]
		if signer == nil || csIsNilValue(signer) {
			return e.refuse("unknown key", base)
		}
		if !bpContainsString(policy.KeyIDs, keyIDText) {
			return e.refuse("key not allowed", base)
		}
		if operationText == "sign" {
			if !brokerHasExactKeys(body, []string{"message_hex"}) {
				return e.refuse("invalid sign body", base)
			}
			messageHex, okHex := body["message_hex"].(string)
			if !okHex || len(messageHex)%2 != 0 || len(messageHex) == 0 {
				return e.refuse("invalid sign body", base)
			}
			for i := 0; i < len(messageHex); i++ {
				c := messageHex[i]
				if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
					return e.refuse("invalid sign body", base)
				}
			}
			decoded, hexErr := core.HexToBytes(messageHex)
			if hexErr != nil {
				return e.refuse("invalid sign body", base)
			}
			message = decoded
			sum := sha256.Sum256(message)
			messageDigest = core.BytesToHex(sum[:])
		}
	case "ceremony":
		if e.ceremonyHandler == nil {
			return e.refuse("ceremony unavailable", base)
		}
	}
	stateError, stateErr := e.state.CheckAndRecord(BrokerStateCheckArgs{
		CallerID: callerText,
		Nonce:    nonce,
		Now:      now,
		Limit:    e.rateLimit,
		Window:   e.rateWindow,
		NonceTTL: e.nonceTTL,
	})
	if stateErr != nil {
		return nil, stateErr
	}
	if stateError != "" {
		return e.refuse(stateError, base)
	}
	if signer != nil {
		if !e.signerBindingCurrent(keyIDText, signer) {
			return e.refuse("sign provider binding changed", base)
		}
		if !e.signerHealthy(signer) {
			return e.refuse("sign provider unavailable", base)
		}
	}
	switch operationText {
	case "health":
		if _, err := e.audit.Append(AuditEntry{
			RecordType:    "capability_request",
			Caller:        callerText,
			Operation:     operationText,
			KeyID:         keyIDText,
			Algorithm:     algorithmText,
			RequestDigest: requestDigest.(string),
			Outcome:       "authorized",
		}); err != nil {
			return nil, err
		}
		return e.response(true, map[string]any{
			"status":         "ok",
			"broker_version": BrokerVersion,
		}, "", requestDigest.(string))
	case "public_key":
		if signer == nil || csIsNilValue(signer) {
			return e.refuse("unknown key", base)
		}
		publicKey := e.signerPublicFor(keyIDText)
		if publicKey == nil {
			return e.refuse("sign provider unavailable", base)
		}
		if _, err := e.audit.Append(AuditEntry{
			RecordType:    "public_key",
			Caller:        callerText,
			Operation:     operationText,
			KeyID:         keyIDText,
			Algorithm:     algorithmText,
			RequestDigest: requestDigest.(string),
			Outcome:       "authorized",
		}); err != nil {
			return nil, err
		}
		return e.response(true, map[string]any{
			"key_id":     keyIDText,
			"algorithm":  algorithmText,
			"public_key": publicKey.ToDict(),
		}, "", requestDigest.(string))
	case "sign":
		if signer == nil || csIsNilValue(signer) || message == nil {
			return e.refuse("unknown key", base)
		}
		var statement SignedStatement
		signFailed := false
		func() {
			defer func() {
				if recover() != nil {
					signFailed = true
				}
			}()
			signed, err := signer.Sign(message)
			if err != nil {
				signFailed = true
				return
			}
			statement = signed
		}()
		if signFailed {
			return e.refuse("sign provider failed", brokerRefuseBase{
				Caller: callerID, Operation: operation, KeyID: keyID, Algorithm: algorithm,
				RequestDigest: requestDigest, MessageDigest: messageDigest,
			})
		}
		if !e.signerBindingCurrent(keyIDText, signer) {
			return e.refuse("sign provider binding changed", brokerRefuseBase{
				Caller: callerID, Operation: operation, KeyID: keyID, Algorithm: algorithm,
				RequestDigest: requestDigest, MessageDigest: messageDigest,
			})
		}
		if !e.statementBindsMessage(statement, e.signerPublicFor(keyIDText), message) {
			return e.refuse("sign provider returned invalid statement", brokerRefuseBase{
				Caller: callerID, Operation: operation, KeyID: keyID, Algorithm: algorithm,
				RequestDigest: requestDigest, MessageDigest: messageDigest,
			})
		}
		if _, err := e.audit.Append(AuditEntry{
			RecordType:    "sign",
			Caller:        callerText,
			Operation:     operationText,
			KeyID:         keyIDText,
			Algorithm:     algorithmText,
			RequestDigest: requestDigest.(string),
			MessageDigest: messageDigest,
			Outcome:       "authorized",
		}); err != nil {
			return nil, err
		}
		return e.response(true, map[string]any{
			"key_id":    keyIDText,
			"algorithm": algorithmText,
			"statement": statement,
		}, "", requestDigest.(string))
	case "ceremony":
		if _, err := e.audit.Append(AuditEntry{
			RecordType:    "ceremony_request",
			Caller:        callerText,
			Operation:     operationText,
			KeyID:         keyIDText,
			Algorithm:     algorithmText,
			RequestDigest: requestDigest.(string),
			Outcome:       "authorized",
		}); err != nil {
			return nil, err
		}
		var result any
		var handlerErr error
		func() {
			defer func() {
				if recover() != nil {
					result = nil
					handlerErr = errors.New("ceremony handler panicked")
				}
			}()
			result, handlerErr = e.ceremonyHandler(callerText, body)
		}()
		if handlerErr != nil {
			return e.refuse("ceremony refused", base)
		}
		resultMap, ok := bpAsMap(result)
		if !ok || resultMap == nil {
			return e.refuse("ceremony result is invalid", base)
		}
		return e.response(true, resultMap, "", requestDigest.(string))
	}
	return e.refuse("operation not allowed", base)
}

func brokerTimingSafeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// BrokerUnixServerOptions configures NewBrokerUnixServer.
type BrokerUnixServerOptions struct {
	AllowedUIDs          any
	Mode                 any
	MaxRequestBytes      any
	MaxConnectionSeconds any
	MaxConnections       any
	Clock                func() int64
}

// BrokerUnixServer is a Unix-domain socket broker transport.
type BrokerUnixServer struct {
	Metrics *ProductionMetrics

	engine               *BrokerEngine
	path                 string
	mode                 os.FileMode
	maxRequestBytes      int
	maxConnectionSeconds float64
	slots                int
	allowedUIDs          map[int]bool

	mu         sync.Mutex
	active     int
	stopping   bool
	started    bool
	listener   net.Listener
	conns      map[net.Conn]struct{}
	wg         sync.WaitGroup
	acceptDone chan struct{}
}

func brokerParseAllowedUIDs(value any) (map[int]bool, bool) {
	if value == nil || csIsNilValue(value) {
		return nil, true
	}
	out := map[int]bool{}
	switch typed := value.(type) {
	case map[int]bool:
		for uid, allowed := range typed {
			if allowed {
				out[uid] = true
			}
		}
		return out, true
	case map[int]any:
		for uid, raw := range typed {
			allowed, ok := raw.(bool)
			if !ok {
				return nil, false
			}
			if allowed {
				out[uid] = true
			}
		}
		return out, true
	case map[any]any:
		for key, raw := range typed {
			uid, ok := bpIntFromAny(key)
			if !ok {
				return nil, false
			}
			allowed, ok := raw.(bool)
			if !ok {
				return nil, false
			}
			if allowed {
				out[uid] = true
			}
		}
		return out, true
	}
	items, ok := bpAsList(value)
	if !ok {
		return nil, false
	}
	for _, item := range items {
		uid, ok := bpIntFromAny(item)
		if !ok {
			return nil, false
		}
		out[uid] = true
	}
	return out, true
}

// NewBrokerUnixServer validates configuration and constructs a broker server.
func NewBrokerUnixServer(engine any, socketPath string, options BrokerUnixServerOptions) (*BrokerUnixServer, error) {
	if err := brokerUnixPlatformError(); err != nil {
		return nil, err
	}
	engineValue, ok := engine.(*BrokerEngine)
	if !ok || engineValue == nil {
		return nil, &BrokerPolicyError{Message: "engine must be a BrokerEngine"}
	}
	allowedUIDs, ok := brokerParseAllowedUIDs(options.AllowedUIDs)
	if !ok {
		return nil, &BrokerPolicyError{Message: "allowed_uids must be a frozenset or None"}
	}
	if allowedUIDs != nil && !brokerPeerCredentialsSupported() {
		return nil, &BrokerPolicyError{
			Message: "allowed_uids requires SO_PEERCRED, which is unavailable on this platform; refusing to start",
		}
	}
	maxConnectionSeconds := 10.0
	if options.MaxConnectionSeconds != nil {
		value, okNum := bpFiniteNumber(options.MaxConnectionSeconds)
		if !okNum || value <= 0 {
			return nil, &BrokerPolicyError{Message: "max_connection_seconds must be positive"}
		}
		maxConnectionSeconds = value
	}
	maxConnections := 32
	if options.MaxConnections != nil {
		value, okInt := bpIntFromAny(options.MaxConnections)
		if !okInt || value <= 0 {
			return nil, &BrokerPolicyError{Message: "max_connections must be a positive int"}
		}
		maxConnections = value
	}
	mode := os.FileMode(0o600)
	if options.Mode != nil {
		value, okInt := bpIntFromAny(options.Mode)
		if !okInt || value < 0 || value&^0o600 != 0 {
			return nil, &BrokerPolicyError{Message: "mode must permit owner read/write only"}
		}
		mode = os.FileMode(value)
	}
	maxRequestBytes := BrokerMaxRequestBytes
	if options.MaxRequestBytes != nil {
		value, okInt := bpIntFromAny(options.MaxRequestBytes)
		if !okInt || value <= 0 || value > BrokerMaxRequestBytes {
			return nil, &BrokerPolicyError{Message: "max_request_bytes is out of range"}
		}
		maxRequestBytes = value
	}
	return &BrokerUnixServer{
		engine:               engineValue,
		path:                 socketPath,
		mode:                 mode,
		maxRequestBytes:      maxRequestBytes,
		maxConnectionSeconds: maxConnectionSeconds,
		slots:                maxConnections,
		allowedUIDs:          allowedUIDs,
		conns:                map[net.Conn]struct{}{},
	}, nil
}

func (s *BrokerUnixServer) handle(conn net.Conn, deadline time.Time) {
	defer func() {
		_ = conn.Close()
		s.mu.Lock()
		delete(s.conns, conn)
		if s.active > 0 {
			s.active--
		}
		s.mu.Unlock()
	}()
	if !brokerPeerAllowed(conn, s.allowedUIDs) {
		return
	}
	data, ok := s.readLine(conn, deadline)
	if !ok {
		return
	}
	line := data
	if idx := bytes.IndexByte(line, 0x0a); idx >= 0 {
		line = line[:idx]
	}
	if len(line) == 0 {
		return
	}
	request, err := brokerParseJSONAny(line)
	if err != nil {
		return
	}
	response, err := s.engine.HandleRequestValue(request)
	if err != nil || response == nil {
		return
	}
	payload, err := core.CanonicalBytes(response)
	if err != nil {
		return
	}
	out := append(append([]byte(nil), payload...), 0x0a)
	if time.Until(deadline) <= 0 {
		return
	}
	_ = conn.SetWriteDeadline(deadline)
	offset := 0
	for offset < len(out) {
		n, writeErr := conn.Write(out[offset:])
		if writeErr != nil || n <= 0 {
			return
		}
		offset += n
	}
}

func (s *BrokerUnixServer) readLine(conn net.Conn, deadline time.Time) ([]byte, bool) {
	data := []byte{}
	buf := make([]byte, 4096)
	for {
		if time.Until(deadline) <= 0 {
			return nil, false
		}
		_ = conn.SetReadDeadline(deadline)
		n, err := conn.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			data = append(data, chunk...)
			if bytes.IndexByte(chunk, 0x0a) >= 0 {
				if len(data) > s.maxRequestBytes {
					return nil, false
				}
				return data, true
			}
			if len(data) > s.maxRequestBytes {
				return nil, false
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if len(data) == 0 {
					return nil, false
				}
				if len(data) > s.maxRequestBytes {
					return nil, false
				}
				return data, true
			}
			return nil, false
		}
	}
}

// Start removes a stale socket, binds the socket path and begins accepting.
func (s *BrokerUnixServer) Start() error {
	s.mu.Lock()
	if s.listener != nil {
		s.mu.Unlock()
		return &BrokerError{Message: "broker server already started"}
	}
	s.mu.Unlock()
	info, err := os.Lstat(s.path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return &BrokerError{Message: "broker socket path is not inspectable"}
		}
	} else {
		if info.Mode()&os.ModeSocket == 0 {
			return &BrokerError{Message: "broker socket path exists and is not a socket"}
		}
		if !brokerPathOwnedByCurrentUser(info) {
			return &BrokerError{Message: "broker socket path is owned by another account"}
		}
		if err := os.Remove(s.path); err != nil {
			return &BrokerError{Message: "stale broker socket could not be removed"}
		}
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return &BrokerError{Message: "broker listener failed"}
	}
	listener, err := net.Listen("unix", s.path)
	if err != nil {
		return &BrokerError{Message: "broker listener failed"}
	}
	_ = os.Chmod(s.path, s.mode)
	done := make(chan struct{})
	s.mu.Lock()
	s.listener = listener
	s.started = true
	s.stopping = false
	s.acceptDone = done
	s.mu.Unlock()
	go s.acceptLoop(listener, done)
	return nil
}

func (s *BrokerUnixServer) acceptLoop(listener net.Listener, done chan struct{}) {
	defer close(done)
	for {
		conn, err := listener.Accept()
		if err != nil {
			s.mu.Lock()
			stopping := s.stopping
			s.mu.Unlock()
			if stopping || errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		s.mu.Lock()
		if s.stopping || s.active >= s.slots {
			s.mu.Unlock()
			_ = conn.Close()
			continue
		}
		s.active++
		s.conns[conn] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		deadline := time.Now().Add(time.Duration(s.maxConnectionSeconds * float64(time.Second)))
		go func(c net.Conn) {
			defer s.wg.Done()
			s.handle(c, deadline)
		}(conn)
	}
}

// Stop closes the listener and active connections and removes the socket.
func (s *BrokerUnixServer) Stop() error {
	s.mu.Lock()
	s.stopping = true
	listener := s.listener
	done := s.acceptDone
	wasStarted := s.started
	s.listener = nil
	s.acceptDone = nil
	s.started = false
	conns := make([]net.Conn, 0, len(s.conns))
	for conn := range s.conns {
		conns = append(conns, conn)
	}
	s.mu.Unlock()
	if listener != nil {
		_ = listener.Close()
	}
	for _, conn := range conns {
		_ = conn.Close()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	}
	waitDone := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(waitDone)
	}()
	select {
	case <-waitDone:
	case <-time.After(time.Duration(s.maxConnectionSeconds*float64(time.Second)) + time.Second):
	}
	if wasStarted {
		if _, err := os.Lstat(s.path); err == nil {
			_ = os.Remove(s.path)
		}
	}
	s.mu.Lock()
	s.active = 0
	s.conns = map[net.Conn]struct{}{}
	s.mu.Unlock()
	return nil
}

// brokerParseJSONAny decodes one JSON value preserving integer numbers.
func brokerParseJSONAny(line []byte) (any, error) {
	if !utf8.Valid(line) {
		return nil, errors.New("invalid utf8")
	}
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.UseNumber()
	var raw any
	if err := decoder.Decode(&raw); err != nil {
		return nil, err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, errors.New("trailing data")
	}
	return brokerNormalizeJSONNumbers(raw), nil
}

func brokerNormalizeJSONNumbers(value any) any {
	switch typed := value.(type) {
	case json.Number:
		text := typed.String()
		if strings.ContainsAny(text, ".eE") {
			if f, err := typed.Float64(); err == nil {
				return f
			}
			return nil
		}
		if n, err := typed.Int64(); err == nil {
			return n
		}
		if f, err := typed.Float64(); err == nil {
			return f
		}
		return nil
	case []any:
		for i, item := range typed {
			typed[i] = brokerNormalizeJSONNumbers(item)
		}
		return typed
	case map[string]any:
		for key, item := range typed {
			typed[key] = brokerNormalizeJSONNumbers(item)
		}
		return typed
	}
	return value
}
