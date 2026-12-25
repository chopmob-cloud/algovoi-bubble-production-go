// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/chopmob-cloud/algovoi-bubble-production-go/core"
)

const (
	AuditSchema   = "bubble-production-audit-v1"
	BrokerVersion = "0.1.0"
	PolicyVersion = "bubble-production-profile-v1"
	GenesisHash   = "0000000000000000000000000000000000000000000000000000000000000000"
)

var (
	auditTokenRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$`)
	auditRecordTypeRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	auditHex64Re      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	auditRecordKeys   = []string{
		"classical_signature",
		"era",
		"payload",
		"pqc_signature",
		"record_hash",
		"suite_id",
	}
)

// AuditError reports an audit log refusal.
type AuditError struct{ Message string }

func (e *AuditError) Error() string { return e.Message }

// AuditAnchorError reports an audit anchor refusal.
type AuditAnchorError struct{ Message string }

func (e *AuditAnchorError) Error() string { return e.Message }

func (e *AuditAnchorError) Unwrap() error { return &AuditError{Message: e.Message} }

// AuditAnchorFunc anchors a log head and returns a receipt.
type AuditAnchorFunc func(streamID string, sequence int, digest string) (any, error)

// AuditAnchorVerifier verifies an anchor receipt.
type AuditAnchorVerifier func(receipt map[string]any) bool

// AuditLogOptions configures NewAuditLog.
type AuditLogOptions struct {
	Anchor         AuditAnchorFunc
	AnchorPublic   *HybridPublicKey
	AnchorVerifier AuditAnchorVerifier
	AnchorOwner    any
	StreamID       string
	Clock          func() int64
	PolicyVersion  string
	BrokerVersion  string
	Metrics        *ProductionMetrics
}

// AuditEntry is one append request.
type AuditEntry struct {
	RecordType    string
	Caller        string
	Operation     string
	KeyID         string
	Algorithm     string
	RequestDigest string
	Outcome       string
	MessageDigest string
}

// AuditLog is a durable append-only signed hash-chained audit log.
type AuditLog struct {
	mu             sync.Mutex
	metrics        *ProductionMetrics
	keypair        *HybridKeyPair
	public         *HybridPublicKey
	path           string
	anchor         AuditAnchorFunc
	anchorOwner    any
	anchorPublic   *HybridPublicKey
	anchorVerifier AuditAnchorVerifier
	streamID       string
	clock          func() int64
	policyVersion  string
	brokerVersion  string
	sequence       int
	head           string
}

// RecordHash returns the hex SHA-256 of the canonical payload.
func RecordHash(payload map[string]any) (string, error) {
	encoded, err := core.CanonicalBytes(payload)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(encoded)
	return core.BytesToHex(sum[:]), nil
}

func auditRequireHex64(value any, name string, allowEmpty bool) (string, error) {
	if allowEmpty {
		if s, ok := value.(string); ok && s == "" {
			return s, nil
		}
	}
	s, ok := value.(string)
	if !ok || !auditHex64Re.MatchString(s) {
		return "", &AuditError{Message: name + " must be 64 lowercase hex characters"}
	}
	return s, nil
}

func auditRequireToken(value any, name string) (string, error) {
	s, ok := value.(string)
	if !ok || !auditTokenRe.MatchString(s) {
		return "", &AuditError{Message: name + " must be a bounded token"}
	}
	return s, nil
}

func auditEqualStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func auditSortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func auditCloneMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for key, value := range m {
		out[key] = value
	}
	return out
}

// NewAuditLog validates options, loads and verifies an existing log.
func NewAuditLog(filePath string, keypair *HybridKeyPair, options AuditLogOptions) (*AuditLog, error) {
	if keypair == nil || keypair.public == nil {
		return nil, &AuditError{Message: "audit keypair must be a HybridKeyPair"}
	}
	if options.Anchor == nil {
		return nil, &AuditError{Message: "audit anchor callback is required"}
	}
	streamID := options.StreamID
	if streamID == "" {
		streamID = "broker-audit"
	}
	if _, err := auditRequireToken(streamID, "stream_id"); err != nil {
		return nil, err
	}
	policyVersion := options.PolicyVersion
	if policyVersion == "" {
		policyVersion = PolicyVersion
	}
	if _, err := auditRequireToken(policyVersion, "policy_version"); err != nil {
		return nil, err
	}
	brokerVersion := options.BrokerVersion
	if brokerVersion == "" {
		brokerVersion = BrokerVersion
	}
	if _, err := auditRequireToken(brokerVersion, "broker_version"); err != nil {
		return nil, err
	}
	absPath, err := filepath.Abs(filePath)
	if err != nil {
		absPath = filePath
	}
	clock := options.Clock
	if clock == nil {
		clock = func() int64 { return time.Now().Unix() }
	}
	log := &AuditLog{
		metrics:        options.Metrics,
		keypair:        keypair,
		public:         keypair.public,
		path:           absPath,
		anchor:         options.Anchor,
		anchorOwner:    options.AnchorOwner,
		anchorPublic:   options.AnchorPublic,
		anchorVerifier: options.AnchorVerifier,
		streamID:       streamID,
		clock:          clock,
		policyVersion:  policyVersion,
		brokerVersion:  brokerVersion,
		head:           GenesisHash,
	}
	if _, statErr := os.Stat(absPath); statErr == nil {
		records, readErr := log.readAndVerify()
		if readErr != nil {
			log.countChainFailure()
			return nil, readErr
		}
		if len(records) > 0 {
			last := records[len(records)-1]
			payload, _ := bpAsMap(last["payload"])
			if seq, ok := bpIntFromAny(payload["sequence"]); ok {
				log.sequence = seq
			}
			if hash, ok := payload["_record_hash"].(string); ok {
				log.head = hash
			}
		}
		if recErr := log.recoverPending(); recErr != nil {
			return nil, recErr
		}
	}
	if alignErr := log.checkWitnessAlignment(); alignErr != nil {
		return nil, alignErr
	}
	return log, nil
}

// KeypairPublic returns the audit signing public key.
func (l *AuditLog) KeypairPublic() *HybridPublicKey { return l.public }

// StreamID returns the configured stream identifier.
func (l *AuditLog) StreamID() string { return l.streamID }

// Head returns the local sequence and head hash.
func (l *AuditLog) Head() (int, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sequence, l.head
}

func auditSplitLines(text string) []string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	lines := strings.Split(text, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

func (l *AuditLog) readLines() ([]map[string]any, error) {
	raw, err := os.ReadFile(l.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, &AuditError{Message: "audit log is unreadable"}
	}
	records := make([]map[string]any, 0)
	lines := auditSplitLines(string(raw))
	for i, line := range lines {
		index := i + 1
		if strings.TrimSpace(line) == "" {
			return nil, &AuditError{Message: "audit log line " + itoa(index) + " is blank"}
		}
		var probe any
		if err := json.Unmarshal([]byte(line), &probe); err != nil {
			return nil, &AuditError{Message: "audit log line " + itoa(index) + " is not JSON"}
		}
		if _, ok := probe.(map[string]any); !ok {
			return nil, &AuditError{Message: "audit log line " + itoa(index) + " is not an object"}
		}
		record, err := core.Loads(line)
		if err != nil || record == nil {
			return nil, &AuditError{Message: "audit log line " + itoa(index) + " is not JSON"}
		}
		records = append(records, record)
	}
	return records, nil
}

func itoa(value int) string {
	if value == 0 {
		return "0"
	}
	negative := value < 0
	if negative {
		value = -value
	}
	digits := make([]byte, 0, 20)
	for value > 0 {
		digits = append(digits, byte('0'+value%10))
		value /= 10
	}
	if negative {
		digits = append(digits, '-')
	}
	for i, j := 0, len(digits)-1; i < j; i, j = i+1, j-1 {
		digits[i], digits[j] = digits[j], digits[i]
	}
	return string(digits)
}

func (l *AuditLog) readAndVerify() ([]map[string]any, error) {
	records, err := l.readLines()
	if err != nil {
		return nil, err
	}
	previous := GenesisHash
	expectedSequence := 1
	for index, record := range records {
		keys := auditSortedKeys(record)
		if !auditEqualStrings(keys, auditRecordKeys) {
			return nil, &AuditError{Message: "audit record has an unexpected shape"}
		}
		payload, ok := bpAsMap(record["payload"])
		if !ok || payload == nil {
			return nil, &AuditError{Message: "audit record payload is not an object"}
		}
		schema, _ := payload["schema"].(string)
		if schema != AuditSchema {
			return nil, &AuditError{Message: "audit record schema is not supported"}
		}
		sequence, ok := bpIntFromAny(payload["sequence"])
		if !ok || sequence != expectedSequence {
			return nil, &AuditError{Message: "audit sequence is not contiguous"}
		}
		previousHash, _ := payload["previous_hash"].(string)
		if previousHash != previous {
			return nil, &AuditError{Message: "audit previous hash mismatch"}
		}
		recordHash, _ := record["record_hash"].(string)
		computed, err := RecordHash(payload)
		if err != nil || recordHash != computed {
			return nil, &AuditError{Message: "audit record hash mismatch"}
		}
		statementOnly := make(map[string]any, len(record))
		for key, value := range record {
			if key != "record_hash" {
				statementOnly[key] = value
			}
		}
		if !VerifySignedStatement(statementOnly, l.public, VerifyOptions{ExpectedSuite: ProductionSuite, ExpectedEra: 0}) {
			return nil, &AuditError{Message: "audit record signature is invalid"}
		}
		withHash := auditCloneMap(payload)
		withHash["_record_hash"] = recordHash
		updated := auditCloneMap(record)
		updated["payload"] = withHash
		records[index] = updated
		previous = recordHash
		expectedSequence++
	}
	return records, nil
}

func (l *AuditLog) countChainFailure() {
	if l.metrics == nil {
		return
	}
	_ = l.metrics.Inc("audit_chain_failures_total", 1, MetricOptions{Reason: "audit_chain_failure"})
}

func (l *AuditLog) countAnchorFailure() {
	if l.metrics == nil {
		return
	}
	_ = l.metrics.Inc("anchor_failures_total", 1, MetricOptions{Reason: "anchor_failure"})
}

// Verify re-verifies the whole chain against the in-memory head.
func (l *AuditLog) Verify() ([]map[string]any, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	records, err := l.readAndVerify()
	if err != nil {
		var auditErr *AuditError
		if errors.As(err, &auditErr) {
			l.countChainFailure()
		}
		return nil, err
	}
	if len(records) != l.sequence {
		l.countChainFailure()
		return nil, &AuditError{Message: "audit log truncation detected"}
	}
	lastHash := GenesisHash
	if len(records) > 0 {
		if value, ok := records[len(records)-1]["record_hash"].(string); ok {
			lastHash = value
		}
	}
	if lastHash != l.head {
		l.countChainFailure()
		return nil, &AuditError{Message: "audit head mismatch"}
	}
	return records, nil
}

func (l *AuditLog) validateAnchor(receipt any, streamID string, sequence int, digest string) error {
	r, ok := bpAsMap(receipt)
	if !ok || r == nil {
		return &AuditAnchorError{Message: "anchor receipt must be a mapping"}
	}
	if value, _ := r["stream_id"].(string); value != streamID {
		return &AuditAnchorError{Message: "anchor receipt stream mismatch"}
	}
	if value, ok := bpIntFromAny(r["sequence"]); !ok || value != sequence {
		return &AuditAnchorError{Message: "anchor receipt sequence mismatch"}
	}
	if value, _ := r["digest"].(string); value != digest {
		return &AuditAnchorError{Message: "anchor receipt digest mismatch"}
	}
	anchorID, _ := r["anchor_id"].(string)
	if !auditTokenRe.MatchString(anchorID) {
		return &AuditAnchorError{Message: "anchor receipt id is invalid"}
	}
	verified := false
	if l.anchorVerifier != nil {
		func() {
			defer func() { _ = recover() }()
			verified = l.anchorVerifier(r)
		}()
	} else if l.anchorPublic != nil {
		func() {
			defer func() { _ = recover() }()
			verified = VerifyReceipt(r, l.anchorPublic)
		}()
	} else {
		return &AuditAnchorError{Message: "anchor receipt verification key is unavailable"}
	}
	if !verified {
		return &AuditAnchorError{Message: "anchor receipt signature is invalid"}
	}
	return nil
}

func (l *AuditLog) pendingPath() string { return l.path + ".pending" }

var auditRemoveFile = os.Remove

func (l *AuditLog) clearPending() error {
	pending := l.pendingPath()
	if err := auditRemoveFile(pending); err != nil && !errors.Is(err, os.ErrNotExist) {
		return &AuditAnchorError{Message: "audit pending anchor file could not be cleared"}
	}
	_ = FsyncDirectory(filepath.Dir(l.path))
	return nil
}

func (l *AuditLog) writePending(line []byte, sequence int, digest string) error {
	pending := l.pendingPath()
	payload := map[string]any{
		"digest":   digest,
		"line":     string(line),
		"sequence": sequence,
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return &AuditAnchorError{Message: "audit pending anchor file could not be written"}
	}
	dir := filepath.Dir(pending)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return &AuditAnchorError{Message: "audit pending anchor file could not be written"}
	}
	temp := pending + ".tmp"
	f, err := os.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return &AuditAnchorError{Message: "audit pending anchor file could not be written"}
	}
	writeErr := func() error {
		if err := WriteAllSync(int(f.Fd()), data); err != nil {
			return err
		}
		return f.Sync()
	}()
	closeErr := f.Close()
	if writeErr != nil || closeErr != nil {
		_ = os.Remove(temp)
		return &AuditAnchorError{Message: "audit pending anchor file could not be written"}
	}
	if err := os.Rename(temp, pending); err != nil {
		_ = os.Remove(temp)
		return &AuditAnchorError{Message: "audit pending anchor file could not be written"}
	}
	_ = os.Chmod(pending, 0o600)
	if err := FsyncDirectory(dir); err != nil {
		return &AuditAnchorError{Message: "audit pending anchor file could not be written"}
	}
	return nil
}

func (l *AuditLog) recoverPending() error {
	pending := l.pendingPath()
	if _, err := os.Stat(pending); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return &AuditAnchorError{Message: "audit pending anchor file is unreadable"}
	}
	raw, err := os.ReadFile(pending)
	if err != nil {
		return &AuditAnchorError{Message: "audit pending anchor file is unreadable"}
	}
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return &AuditAnchorError{Message: "audit pending anchor file is unreadable"}
	}
	r, ok := parsed.(map[string]any)
	if !ok || r == nil {
		return &AuditAnchorError{Message: "audit pending anchor file is malformed"}
	}
	keys := make([]string, 0, len(r))
	for key := range r {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	if !auditEqualStrings(keys, []string{"digest", "line", "sequence"}) {
		return &AuditAnchorError{Message: "audit pending anchor file is malformed"}
	}
	sequence, okSeq := bpIntFromAny(r["sequence"])
	digest, _ := r["digest"].(string)
	line, okLine := r["line"].(string)
	if !okSeq || !auditHex64Re.MatchString(digest) || !okLine || !strings.HasSuffix(line, "\n") {
		return &AuditAnchorError{Message: "audit pending anchor file is malformed"}
	}
	if sequence != l.sequence && sequence != l.sequence+1 {
		return &AuditAnchorError{Message: "audit pending anchor sequence does not follow local head"}
	}
	if sequence == l.sequence && digest != l.head {
		return &AuditAnchorError{Message: "audit pending anchor does not match local head"}
	}
	var lineRecord any
	if err := json.Unmarshal([]byte(line), &lineRecord); err != nil {
		return &AuditAnchorError{Message: "audit pending anchor line is not JSON"}
	}
	lineMap, ok := lineRecord.(map[string]any)
	if !ok || lineMap == nil {
		return &AuditAnchorError{Message: "audit pending anchor line does not match digest"}
	}
	if value, _ := lineMap["record_hash"].(string); value != digest {
		return &AuditAnchorError{Message: "audit pending anchor line does not match digest"}
	}
	receipt, err := l.anchor(l.streamID, sequence, digest)
	if err != nil {
		var anchorErr *AuditAnchorError
		if errors.As(err, &anchorErr) {
			return anchorErr
		}
		return &AuditAnchorError{Message: "audit anchor failed: " + err.Error()}
	}
	if err := l.validateAnchor(receipt, l.streamID, sequence, digest); err != nil {
		return err
	}
	if sequence == l.sequence+1 {
		dir := filepath.Dir(l.path)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return &AuditAnchorError{Message: "audit pending anchor line could not be appended"}
		}
		f, err := os.OpenFile(l.path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
		if err != nil {
			return &AuditAnchorError{Message: "audit pending anchor line could not be appended"}
		}
		writeErr := func() error {
			if err := WriteAllSync(int(f.Fd()), []byte(line)); err != nil {
				return err
			}
			return f.Sync()
		}()
		closeErr := f.Close()
		if writeErr != nil || closeErr != nil {
			return &AuditAnchorError{Message: "audit pending anchor line could not be appended"}
		}
		_ = FsyncDirectory(dir)
		l.sequence = sequence
		l.head = digest
	}
	return l.clearPending()
}

type auditHeadOwner interface {
	Head(streamID string) (map[string]any, error)
}

func (l *AuditLog) checkWitnessAlignment() error {
	if l.anchorOwner == nil {
		return nil
	}
	owner, ok := l.anchorOwner.(auditHeadOwner)
	if !ok {
		return nil
	}
	var remote map[string]any
	var err error
	var panicked any
	func() {
		defer func() { panicked = recover() }()
		remote, err = owner.Head(l.streamID)
	}()
	if panicked != nil {
		return &AuditAnchorError{Message: fmt.Sprintf("audit anchor head panicked: %v", panicked)}
	}
	if err != nil {
		return &AuditAnchorError{Message: "audit anchor head could not be read: " + err.Error()}
	}
	if remote == nil {
		if l.sequence != 0 {
			return &AuditAnchorError{Message: "audit anchor has no head for a non-empty local log"}
		}
		return nil
	}
	seq, okSeq := bpIntFromAny(remote["sequence"])
	digest, okDigest := remote["digest"].(string)
	if !okSeq || !okDigest {
		return &AuditAnchorError{Message: "audit anchor head is malformed"}
	}
	if seq != l.sequence || digest != l.head {
		return &AuditAnchorError{Message: "audit anchor head does not match local audit head"}
	}
	return nil
}

func (l *AuditLog) ensureAnchorCurrent() error {
	if l.sequence == 0 {
		return nil
	}
	receipt, err := l.anchor(l.streamID, l.sequence, l.head)
	if err == nil {
		err = l.validateAnchor(receipt, l.streamID, l.sequence, l.head)
	}
	if err != nil {
		l.countAnchorFailure()
		var anchorErr *AuditAnchorError
		if errors.As(err, &anchorErr) {
			return anchorErr
		}
		return &AuditAnchorError{Message: "audit anchor failed: " + err.Error()}
	}
	return nil
}

// ReconcileAnchor re-anchors the current local head.
func (l *AuditLog) ReconcileAnchor() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.ensureAnchorCurrent()
}

func (l *AuditLog) appendEntry(entry AuditEntry) (map[string]any, error) {
	if !auditRecordTypeRe.MatchString(entry.RecordType) {
		return nil, &AuditError{Message: "record_type must be a lowercase token"}
	}
	if _, err := auditRequireToken(entry.Caller, "caller"); err != nil {
		return nil, err
	}
	if _, err := auditRequireToken(entry.Operation, "operation"); err != nil {
		return nil, err
	}
	if _, err := auditRequireToken(entry.KeyID, "key_id"); err != nil {
		return nil, err
	}
	if _, err := auditRequireToken(entry.Algorithm, "algorithm"); err != nil {
		return nil, err
	}
	if _, err := auditRequireToken(entry.Outcome, "outcome"); err != nil {
		return nil, err
	}
	if _, err := auditRequireHex64(entry.RequestDigest, "request_digest", false); err != nil {
		return nil, err
	}
	if _, err := auditRequireHex64(entry.MessageDigest, "message_digest", true); err != nil {
		return nil, err
	}
	timestamp := l.clock()
	if timestamp < 0 {
		return nil, &AuditError{Message: "audit timestamp must be a non-negative int"}
	}
	if err := l.recoverPending(); err != nil {
		return nil, err
	}
	sequence := l.sequence + 1
	payload := map[string]any{
		"schema":         AuditSchema,
		"version":        1,
		"sequence":       sequence,
		"previous_hash":  l.head,
		"timestamp":      timestamp,
		"record_type":    entry.RecordType,
		"caller":         entry.Caller,
		"operation":      entry.Operation,
		"key_id":         entry.KeyID,
		"algorithm":      entry.Algorithm,
		"request_digest": entry.RequestDigest,
		"message_digest": entry.MessageDigest,
		"outcome":        entry.Outcome,
		"policy_version": l.policyVersion,
		"broker_version": l.brokerVersion,
	}
	statement, err := SignPayload(l.keypair, payload, SignOptions{Era: 0, SuiteID: ProductionSuite})
	if err != nil {
		return nil, err
	}
	digest, err := RecordHash(payload)
	if err != nil {
		return nil, &AuditError{Message: "audit record hash mismatch"}
	}
	record := auditCloneMap(statement)
	record["record_hash"] = digest
	canonical, err := core.CanonicalBytes(record)
	if err != nil {
		return nil, &AuditError{Message: "audit record could not be encoded"}
	}
	line := append(append([]byte(nil), canonical...), 0x0a)
	dir := filepath.Dir(l.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, &AuditAnchorError{Message: "audit log could not be written"}
	}
	size := int64(0)
	if info, statErr := os.Stat(l.path); statErr == nil {
		size = info.Size()
	}
	if err := l.writePending(line, sequence, digest); err != nil {
		return nil, err
	}
	appendErr := func() error {
		f, err := os.OpenFile(l.path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		_ = os.Chmod(l.path, 0o600)
		writeErr := func() error {
			if err := WriteAllSync(int(f.Fd()), line); err != nil {
				return err
			}
			return f.Sync()
		}()
		closeErr := f.Close()
		if writeErr != nil {
			return writeErr
		}
		return closeErr
	}()
	if appendErr != nil {
		_ = l.clearPending()
		return nil, appendErr
	}
	_ = FsyncDirectory(dir)

	receipt, anchorErr := l.anchor(l.streamID, sequence, digest)
	if anchorErr == nil {
		anchorErr = l.validateAnchor(receipt, l.streamID, sequence, digest)
	}
	if anchorErr != nil {
		l.countAnchorFailure()
		if f, err := os.OpenFile(l.path, os.O_RDWR, 0o600); err == nil {
			if truncErr := f.Truncate(size); truncErr == nil {
				_ = f.Sync()
			}
			_ = f.Close()
			_ = FsyncDirectory(dir)
		}
		_ = l.clearPending()
		var auditAnchorErr *AuditAnchorError
		if errors.As(anchorErr, &auditAnchorErr) {
			return nil, auditAnchorErr
		}
		return nil, &AuditAnchorError{Message: "audit anchor failed: " + anchorErr.Error()}
	}
	l.sequence = sequence
	l.head = digest
	if err := l.clearPending(); err != nil {
		return nil, err
	}
	return record, nil
}

// Append writes, fsyncs and anchors one audit record.
func (l *AuditLog) Append(entry AuditEntry) (map[string]any, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.appendEntry(entry)
}
