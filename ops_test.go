// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func opsKeypair(t *testing.T, fx map[string]any) *HybridKeyPair {
	t.Helper()
	WF := mustMap(t, fx["witness"])
	kp, err := HybridKeyPairFromPrivateSeeds(mustHex(t, WF["classical_seed"]), mustHex(t, WF["pqc_seed"]))
	if err != nil {
		t.Fatalf("keypair: %v", err)
	}
	return kp
}

func opsExpectWitnessError(t *testing.T, err error, wantType any, message string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %q, got nil", message)
	}
	if err.Error() != message {
		t.Fatalf("expected error %q, got %q", message, err.Error())
	}
	switch wantType.(type) {
	case *WitnessError:
		var target *WitnessError
		if !errors.As(err, &target) {
			t.Fatalf("expected WitnessError, got %T", err)
		}
	case *WitnessRollbackError:
		var target *WitnessRollbackError
		if !errors.As(err, &target) {
			t.Fatalf("expected WitnessRollbackError, got %T", err)
		}
	case *WitnessConflictError:
		var target *WitnessConflictError
		if !errors.As(err, &target) {
			t.Fatalf("expected WitnessConflictError, got %T", err)
		}
	}
}

func TestWitnessInheritedObjectNamesNotEntries(t *testing.T) {
	fx := loadCoreVectors(t)
	dir := t.TempDir()
	w, err := NewWitness(opsKeypair(t, fx), filepath.Join(dir, "state.json"), WitnessOptions{
		Host: "h-witness", BrokerHost: "h-broker",
	})
	if err != nil {
		t.Fatalf("witness: %v", err)
	}
	if head, err := w.Head("constructor"); err != nil || head != nil {
		t.Fatalf("constructor head: %v %v", head, err)
	}
	if _, err := w.Anchor("constructor", 1, strings.Repeat("2", 64)); err != nil {
		t.Fatalf("anchor: %v", err)
	}
	head, err := w.Head("constructor")
	if err != nil || mustInt(t, head["sequence"]) != 1 {
		t.Fatalf("constructor head after anchor: %v %v", head, err)
	}
	if head, err := w.Head("toString"); err != nil || head != nil {
		t.Fatalf("toString head: %v %v", head, err)
	}
}

func TestWitnessLiveLockNotStolenByAge(t *testing.T) {
	fx := loadCoreVectors(t)
	dir := t.TempDir()
	w, err := NewWitness(opsKeypair(t, fx), filepath.Join(dir, "state.json"), WitnessOptions{
		Host: "h-witness", BrokerHost: "h-broker",
	})
	if err != nil {
		t.Fatalf("witness: %v", err)
	}
	lockPath := filepath.Join(dir, "state.json.lock.go")
	if err := os.WriteFile(lockPath, []byte(`{"pid":424242,"ts":1,"token":"foreign"}`), 0o600); err != nil {
		t.Fatalf("write lock: %v", err)
	}
	realNow := witnessNow
	realAlive := witnessProcessAlive
	defer func() {
		witnessNow = realNow
		witnessProcessAlive = realAlive
	}()
	base := time.Unix(1000, 0)
	counter := 0
	witnessNow = func() time.Time {
		counter++
		return base.Add(time.Duration(counter*20) * time.Second)
	}
	witnessProcessAlive = func(int) bool { return true }
	_, err = w.Anchor("s1", 1, strings.Repeat("3", 64))
	if err == nil || !strings.Contains(err.Error(), "witness state lock could not be acquired") {
		t.Fatalf("expected lock timeout, got %v", err)
	}
	var witnessErr *WitnessError
	if !errors.As(err, &witnessErr) {
		t.Fatalf("expected WitnessError, got %T", err)
	}
}

func TestWitnessLockPreviousProcessSamePIDStale(t *testing.T) {
	fx := loadCoreVectors(t)
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	w, err := NewWitness(opsKeypair(t, fx), statePath, WitnessOptions{
		Host: "h-witness", BrokerHost: "h-broker",
	})
	if err != nil {
		t.Fatalf("witness: %v", err)
	}
	lockPath := statePath + ".lock.go"
	payload := []byte(`{"pid":` + itoa(os.Getpid()) + `,"ts":0,"token":"old","proc":"another-instance"}`)
	if err := os.WriteFile(lockPath, payload, 0o600); err != nil {
		t.Fatalf("write lock: %v", err)
	}
	receipt, err := w.Anchor("s3", 1, strings.Repeat("5", 64))
	if err != nil {
		t.Fatalf("anchor: %v", err)
	}
	if mustInt(t, receipt["sequence"]) != 1 {
		t.Fatalf("sequence mismatch")
	}
	if _, err := os.Stat(lockPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lock file was not removed")
	}
}

func TestWitnessLoadsPythonStateEnforcesHeads(t *testing.T) {
	fx := loadCoreVectors(t)
	WF := mustMap(t, fx["witness"])
	dir := t.TempDir()
	work := filepath.Join(dir, "witness")
	copyDir(t, filepath.Join("test", "fixtures", "witness"), work)
	kp := opsKeypair(t, fx)
	w, err := NewWitness(kp, filepath.Join(work, "state.json"), WitnessOptions{
		Host: "h-witness", BrokerHost: "h-broker",
	})
	if err != nil {
		t.Fatalf("witness: %v", err)
	}
	if w.String() != "Witness(<private key hidden>)" || w.AnchorID() != "witness-1" {
		t.Fatalf("witness identity mismatch")
	}
	head, err := w.Head(mustString(t, WF["stream"]))
	if err != nil {
		t.Fatalf("head: %v", err)
	}
	assertCanonEqual(t, head, WF["head"])
	if !VerifyReceipt(WF["first_receipt"], w.Public()) || WF["verify_first"] != true {
		t.Fatalf("fixture receipt verification failed")
	}
	if absent, err := w.Head("no-such-stream"); err != nil || absent != nil {
		t.Fatalf("absent head: %v %v", absent, err)
	}

	d1 := strings.Repeat("1", 64)
	d2 := strings.Repeat("2", 64)
	d3 := strings.Repeat("3", 64)
	d4 := strings.Repeat("4", 64)
	errorsMap := mustMap(t, WF["errors"])
	_, err = w.Anchor("s1", 1, d2)
	opsExpectWitnessError(t, err, &WitnessRollbackError{}, "witness head rollback refused")
	_, err = w.Anchor("s1", 4, d2)
	opsExpectWitnessError(t, err, &WitnessRollbackError{}, mustString(t, errorsMap["gap"]))
	_, err = w.Anchor("s1", 0, d1)
	opsExpectWitnessError(t, err, &WitnessError{}, mustString(t, errorsMap["bad_seq"]))
	_, err = w.Anchor("s1", 2, strings.Repeat("zz", 32))
	opsExpectWitnessError(t, err, &WitnessError{}, mustString(t, errorsMap["bad_digest"]))
	_, err = w.Anchor("s2", 2, d1)
	opsExpectWitnessError(t, err, &WitnessRollbackError{}, mustString(t, errorsMap["genesis"]))

	// Torn lock file left by a crashed writer must not wedge the witness.
	lockPath := filepath.Join(work, "state.json.lock.go")
	if err := os.WriteFile(lockPath, []byte("{partial"), 0o600); err != nil {
		t.Fatalf("write lock: %v", err)
	}
	r3, err := w.Anchor("s1", 3, d3)
	if err != nil {
		t.Fatalf("anchor 3: %v", err)
	}
	if _, err := os.Stat(lockPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lock file not removed")
	}
	if !VerifyReceipt(r3, w.Public()) {
		t.Fatalf("r3 receipt invalid")
	}
	again, err := w.Anchor("s1", 3, d3)
	if err != nil {
		t.Fatalf("idempotent anchor: %v", err)
	}
	assertCanonEqual(t, again, r3)
	_, err = w.Anchor("s1", 3, d4)
	opsExpectWitnessError(t, err, &WitnessConflictError{}, mustString(t, errorsMap["conflict"]))
	headAfter, err := w.Head("s1")
	if err != nil || mustInt(t, headAfter["sequence"]) != 3 {
		t.Fatalf("head after conflict: %v %v", headAfter, err)
	}

	bad := cloneJSONMap(t, r3)
	bad["digest"] = strings.Repeat("9", 64)
	if VerifyReceipt(bad, w.Public()) {
		t.Fatalf("tampered digest verified")
	}
	bad2 := cloneJSONMap(t, r3)
	statement := mustMap(t, bad2["statement"])
	payload := mustMap(t, statement["payload"])
	payload["sequence"] = 4
	if VerifyReceipt(bad2, w.Public()) {
		t.Fatalf("tampered payload verified")
	}
	if _, err := NewWitness(kp, filepath.Join(dir, "x.json"), WitnessOptions{
		Host: "h-broker", BrokerHost: "h-broker.",
	}); err == nil || !strings.Contains(err.Error(), "separate host from the broker") {
		t.Fatalf("expected host separation error, got %v", err)
	}
	if _, err := NewWitness(kp, filepath.Join(dir, "x.json"), WitnessOptions{
		Host: "h!w", BrokerHost: "h-broker",
	}); err == nil || !strings.Contains(err.Error(), "witness host must be a bounded token") {
		t.Fatalf("expected token error, got %v", err)
	}
}

func TestWitnessNullLockReclaimed(t *testing.T) {
	fx := loadCoreVectors(t)
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	w, err := NewWitness(opsKeypair(t, fx), statePath, WitnessOptions{
		Host: "h-witness", BrokerHost: "h-broker",
	})
	if err != nil {
		t.Fatalf("witness: %v", err)
	}
	lockPath := statePath + ".lock.go"
	if err := os.WriteFile(lockPath, []byte("null"), 0o600); err != nil {
		t.Fatalf("write lock: %v", err)
	}
	receipt, err := w.Anchor("stream-1", 1, strings.Repeat("2", 64))
	if err != nil {
		t.Fatalf("anchor: %v", err)
	}
	if mustInt(t, receipt["sequence"]) != 1 {
		t.Fatalf("sequence mismatch")
	}
	if _, err := os.Stat(lockPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lock file not reclaimed")
	}
	head, err := w.Head("stream-1")
	if err != nil || mustInt(t, head["sequence"]) != 1 {
		t.Fatalf("head: %v %v", head, err)
	}
}

func opsRecordsAsAny(records []map[string]any) []any {
	out := make([]any, len(records))
	for i, record := range records {
		out[i] = record
	}
	return out
}

func TestAuditLogLoadsVerifiesExtends(t *testing.T) {
	fx := loadCoreVectors(t)
	AF := mustMap(t, fx["audit_log"])
	dir := t.TempDir()
	work := filepath.Join(dir, "audit")
	copyDir(t, filepath.Join("test", "fixtures", "audit"), work)
	kp := opsKeypair(t, fx)
	witness, err := NewWitness(kp, filepath.Join(work, "witness.json"), WitnessOptions{
		Host: "h-witness", BrokerHost: "h-broker",
	})
	if err != nil {
		t.Fatalf("witness: %v", err)
	}
	log, err := NewAuditLog(filepath.Join(work, "audit.jsonl"), kp, AuditLogOptions{
		Anchor: func(streamID string, sequence int, digest string) (any, error) {
			return witness.Anchor(streamID, sequence, digest)
		},
		AnchorVerifier: func(receipt map[string]any) bool {
			return VerifyReceipt(receipt, witness.Public())
		},
		StreamID: mustString(t, AF["stream_id"]),
		Clock:    func() int64 { return 1002 },
	})
	if err != nil {
		t.Fatalf("audit log: %v", err)
	}
	if log.StreamID() != mustString(t, AF["stream_id"]) {
		t.Fatalf("stream mismatch")
	}
	expectedHead := mustList(t, AF["head"])
	seq, headHash := log.Head()
	if seq != mustInt(t, expectedHead[0]) || headHash != mustString(t, expectedHead[1]) {
		t.Fatalf("head mismatch: %d %s", seq, headHash)
	}
	records, err := log.Verify()
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	assertCanonEqual(t, opsRecordsAsAny(records), AF["records"])

	fixtureRecords := mustList(t, AF["records"])
	firstRecord := mustMap(t, fixtureRecords[0])
	firstPayload := mustMap(t, firstRecord["payload"])
	third, err := log.Append(AuditEntry{
		RecordType:    "broker_request",
		Caller:        "app-c",
		Operation:     "sign",
		KeyID:         "key-1",
		Algorithm:     mustString(t, firstPayload["algorithm"]),
		RequestDigest: strings.Repeat("d", 64),
		Outcome:       "ok",
	})
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	records, err = log.Verify()
	if err != nil {
		t.Fatalf("verify after append: %v", err)
	}
	if len(records) != 3 {
		t.Fatalf("expected 3 records, got %d", len(records))
	}
	payload := mustMap(t, records[2]["payload"])
	if mustInt(t, payload["sequence"]) != 3 || payload["previous_hash"] != mustString(t, expectedHead[1]) {
		t.Fatalf("third payload wrong: %v", payload)
	}
	if mustInt(t, payload["timestamp"]) != 1002 {
		t.Fatalf("timestamp mismatch")
	}
	if records[2]["record_hash"] != third["record_hash"] {
		t.Fatalf("record hash mismatch")
	}
	head, err := witness.Head(mustString(t, AF["stream_id"]))
	if err != nil || mustInt(t, head["sequence"]) != 3 || head["digest"] != third["record_hash"] {
		t.Fatalf("witness head wrong: %v %v", head, err)
	}
	_, err = log.Append(AuditEntry{
		RecordType:    "Bad-Type",
		Caller:        "app-a",
		Operation:     "sign",
		KeyID:         "key-1",
		Algorithm:     mustString(t, firstPayload["algorithm"]),
		RequestDigest: strings.Repeat("a", 64),
		Outcome:       "ok",
	})
	if err == nil {
		t.Fatalf("expected bad record type error")
	}
	var auditErr *AuditError
	if !errors.As(err, &auditErr) || auditErr.Message != mustString(t, mustMap(t, AF["errors"])["bad_record_type"]) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestAuditLogRefusesRolledBackAndMissingLog(t *testing.T) {
	fx := loadCoreVectors(t)
	AF := mustMap(t, fx["audit_log"])
	dir := t.TempDir()
	kp := opsKeypair(t, fx)
	witness, err := NewWitness(kp, filepath.Join(dir, "witness.json"), WitnessOptions{
		Host: "h-witness", BrokerHost: "h-broker",
	})
	if err != nil {
		t.Fatalf("witness: %v", err)
	}
	logPath := filepath.Join(dir, "audit.jsonl")
	opts := AuditLogOptions{
		Anchor: func(streamID string, sequence int, digest string) (any, error) {
			return witness.Anchor(streamID, sequence, digest)
		},
		AnchorVerifier: func(receipt map[string]any) bool {
			return VerifyReceipt(receipt, witness.Public())
		},
		AnchorOwner: witness,
		StreamID:    mustString(t, AF["stream_id"]),
		Clock:       func() int64 { return 1002 },
	}
	log, err := NewAuditLog(logPath, kp, opts)
	if err != nil {
		t.Fatalf("audit log: %v", err)
	}
	fixtureRecords := mustList(t, AF["records"])
	firstPayload := mustMap(t, mustMap(t, fixtureRecords[0])["payload"])
	for _, caller := range []string{"app-a", "app-b", "app-c"} {
		if _, err := log.Append(AuditEntry{
			RecordType: "broker_request", Caller: caller, Operation: "sign", KeyID: "key-1",
			Algorithm: mustString(t, firstPayload["algorithm"]), RequestDigest: strings.Repeat("e", 64), Outcome: "ok",
		}); err != nil {
			t.Fatalf("append %s: %v", caller, err)
		}
	}
	head, err := witness.Head(mustString(t, AF["stream_id"]))
	if err != nil || mustInt(t, head["sequence"]) != 3 {
		t.Fatalf("witness head: %v %v", head, err)
	}
	log, err = NewAuditLog(logPath, kp, opts)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if records, err := log.Verify(); err != nil || len(records) != 3 {
		t.Fatalf("verify after reload: %v %v", records, err)
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	lines := strings.Split(string(raw), "\n")
	filtered := make([]string, 0, len(lines))
	for _, line := range lines {
		if line != "" {
			filtered = append(filtered, line)
		}
	}
	if err := os.WriteFile(logPath, []byte(filtered[0]+"\n"), 0o600); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	if _, err := NewAuditLog(logPath, kp, opts); err == nil || !strings.Contains(err.Error(), "audit anchor head does not match local audit head") {
		t.Fatalf("expected rolled back alignment error, got %v", err)
	}

	// Missing local log behind anchored witness head is refused.
	missingWitness, err := NewWitness(kp, filepath.Join(dir, "witness-missing.json"), WitnessOptions{
		Host: "h-witness", BrokerHost: "h-broker",
	})
	if err != nil {
		t.Fatalf("witness: %v", err)
	}
	missingPath := filepath.Join(dir, "missing.jsonl")
	missingOpts := AuditLogOptions{
		Anchor: func(streamID string, sequence int, digest string) (any, error) {
			return missingWitness.Anchor(streamID, sequence, digest)
		},
		AnchorVerifier: func(receipt map[string]any) bool {
			return VerifyReceipt(receipt, missingWitness.Public())
		},
		AnchorOwner: missingWitness,
		StreamID:    mustString(t, AF["stream_id"]),
		Clock:       func() int64 { return 1002 },
	}
	missingLog, err := NewAuditLog(missingPath, kp, missingOpts)
	if err != nil {
		t.Fatalf("missing log: %v", err)
	}
	if _, err := missingLog.Append(AuditEntry{
		RecordType: "broker_request", Caller: "app-a", Operation: "sign", KeyID: "key-1",
		Algorithm: mustString(t, firstPayload["algorithm"]), RequestDigest: strings.Repeat("a", 64), Outcome: "ok",
	}); err != nil {
		t.Fatalf("append: %v", err)
	}
	if err := os.Remove(missingPath); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if _, err := NewAuditLog(missingPath, kp, missingOpts); err == nil || !strings.Contains(err.Error(), "audit anchor head does not match local audit head") {
		t.Fatalf("expected missing head error, got %v", err)
	}
}

func TestAuditLogPendingCleanupFailureKeepsHead(t *testing.T) {
	fx := loadCoreVectors(t)
	AF := mustMap(t, fx["audit_log"])
	dir := t.TempDir()
	kp := opsKeypair(t, fx)
	witness, err := NewWitness(kp, filepath.Join(dir, "witness.json"), WitnessOptions{
		Host: "h-witness", BrokerHost: "h-broker",
	})
	if err != nil {
		t.Fatalf("witness: %v", err)
	}
	logPath := filepath.Join(dir, "audit.jsonl")
	log, err := NewAuditLog(logPath, kp, AuditLogOptions{
		Anchor: func(streamID string, sequence int, digest string) (any, error) {
			return witness.Anchor(streamID, sequence, digest)
		},
		AnchorVerifier: func(receipt map[string]any) bool {
			return VerifyReceipt(receipt, witness.Public())
		},
		AnchorOwner: witness,
		StreamID:    mustString(t, AF["stream_id"]),
		Clock:       func() int64 { return 1002 },
	})
	if err != nil {
		t.Fatalf("audit log: %v", err)
	}
	firstPayload := mustMap(t, mustMap(t, mustList(t, AF["records"])[0])["payload"])
	entry := func(caller string) AuditEntry {
		return AuditEntry{
			RecordType: "broker_request", Caller: caller, Operation: "sign", KeyID: "key-1",
			Algorithm: mustString(t, firstPayload["algorithm"]), RequestDigest: strings.Repeat("f", 64), Outcome: "ok",
		}
	}
	realRemove := auditRemoveFile
	defer func() { auditRemoveFile = realRemove }()
	failPending := true
	auditRemoveFile = func(name string) error {
		if failPending && strings.HasSuffix(name, ".pending") {
			failPending = false
			return errors.New("simulated EPERM")
		}
		return os.Remove(name)
	}
	if _, err := log.Append(entry("app-a")); err == nil || !strings.Contains(err.Error(), "audit pending anchor file could not be cleared") {
		t.Fatalf("expected pending clear error, got %v", err)
	}
	if seq, _ := log.Head(); seq != 1 {
		t.Fatalf("expected head 1, got %d", seq)
	}
	auditRemoveFile = realRemove
	if _, err := log.Append(entry("app-b")); err != nil {
		t.Fatalf("second append: %v", err)
	}
	records, err := log.Verify()
	if err != nil || len(records) != 2 {
		t.Fatalf("verify: %d %v", len(records), err)
	}
}

func TestAuditLogAnchorFailureRollsBackAndTamperingDetected(t *testing.T) {
	fx := loadCoreVectors(t)
	AF := mustMap(t, fx["audit_log"])
	errorsMap := mustMap(t, AF["errors"])
	dir := t.TempDir()
	kp := opsKeypair(t, fx)
	logPath := filepath.Join(dir, "fail.jsonl")
	log, err := NewAuditLog(logPath, kp, AuditLogOptions{
		Anchor: func(streamID string, sequence int, digest string) (any, error) {
			return nil, errors.New("anchor down")
		},
		AnchorVerifier: func(receipt map[string]any) bool { return true },
		StreamID:       "broker-audit",
		Clock:          func() int64 { return 1234 },
	})
	if err != nil {
		t.Fatalf("audit log: %v", err)
	}
	_, err = log.Append(AuditEntry{
		RecordType: "broker_request", Caller: "app-a", Operation: "sign", KeyID: "key-1",
		Algorithm: "bubble-production-v1", RequestDigest: strings.Repeat("a", 64), Outcome: "ok",
	})
	if err == nil {
		t.Fatalf("expected anchor error")
	}
	var anchorErr *AuditAnchorError
	if !errors.As(err, &anchorErr) || anchorErr.Message != mustString(t, errorsMap["anchor_failed"]) {
		t.Fatalf("unexpected anchor error: %v", err)
	}
	records, err := log.Verify()
	if err != nil || len(records) != 0 {
		t.Fatalf("verify: %d %v", len(records), err)
	}
	seq, head := log.Head()
	if seq != mustInt(t, errorsMap["anchor_fail_head"]) || head != GenesisHash {
		t.Fatalf("head after failure: %d %s", seq, head)
	}
	info, err := os.Stat(logPath)
	if err != nil || info.Size() != int64(mustInt(t, errorsMap["anchor_fail_size"])) {
		t.Fatalf("log size after rollback: %v %v", info, err)
	}

	tampered := filepath.Join(dir, "tampered.jsonl")
	raw, err := os.ReadFile(filepath.Join("test", "fixtures", "audit", "audit.jsonl"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	replaced := strings.Replace(string(raw), `"sequence": 2`, `"sequence": 3`, 1)
	if err := os.WriteFile(tampered, []byte(replaced), 0o600); err != nil {
		t.Fatalf("write tampered: %v", err)
	}
	_, err = NewAuditLog(tampered, kp, AuditLogOptions{
		Anchor:         func(streamID string, sequence int, digest string) (any, error) { return map[string]any{}, nil },
		AnchorVerifier: func(receipt map[string]any) bool { return true },
		StreamID:       "broker-audit",
	})
	if err == nil {
		t.Fatalf("expected tampered error")
	}
	var auditErr *AuditError
	if !errors.As(err, &auditErr) || auditErr.Message != mustString(t, errorsMap["tampered"]) {
		t.Fatalf("unexpected tampered error: %v", err)
	}
}

func TestWitnessLockPublishFailureHonoursTimeout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("long-basename name limit differs on Windows")
	}
	fx := loadCoreVectors(t)
	dir := t.TempDir()
	statePath := filepath.Join(dir, strings.Repeat("a", 225))
	w, err := NewWitness(opsKeypair(t, fx), statePath, WitnessOptions{
		Host: "h-witness", BrokerHost: "h-broker",
	})
	if err != nil {
		t.Fatalf("witness: %v", err)
	}
	realNow := witnessNow
	defer func() { witnessNow = realNow }()
	base := time.Unix(1000, 0)
	counter := 0
	witnessNow = func() time.Time {
		counter++
		return base.Add(time.Duration(counter*20) * time.Second)
	}
	done := make(chan error, 1)
	go func() {
		_, err := w.Anchor("s1", 1, strings.Repeat("7", 64))
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "witness state lock could not be acquired") {
			t.Fatalf("expected lock timeout error, got %v", err)
		}
		var witnessErr *WitnessError
		if !errors.As(err, &witnessErr) {
			t.Fatalf("expected WitnessError, got %T", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("witness lock loop spun past its timeout when lock publish failed")
	}
}
