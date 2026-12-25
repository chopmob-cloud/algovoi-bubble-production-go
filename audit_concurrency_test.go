// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
)

func TestAuditLogConcurrentAppendsSerialise(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")
	keypair, err := GenerateHybridKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	anchor := func(streamID string, sequence int, digest string) (any, error) {
		return map[string]any{
			"stream_id": streamID, "sequence": sequence, "digest": digest,
			"anchor_id": "test-anchor", "signature": "verified-by-stub",
		}, nil
	}
	options := AuditLogOptions{
		Anchor:         anchor,
		AnchorVerifier: func(map[string]any) bool { return true },
		StreamID:       "broker-audit",
		Clock:          func() int64 { return 1000 },
	}
	log, err := NewAuditLog(logPath, keypair, options)
	if err != nil {
		t.Fatal(err)
	}
	const workers = 8
	const perWorker = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers*perWorker)
	for worker := 0; worker < workers; worker++ {
		worker := worker
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				if _, err := log.Append(AuditEntry{
					RecordType: "broker_request", Caller: "app-a", Operation: "health",
					KeyID: "key-1", Algorithm: ProductionSuite,
					RequestDigest: fmt.Sprintf("%064x", worker*perWorker+i+1),
					Outcome:       "authorized",
				}); err != nil {
					errs <- err
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	var firstErr error
	count := 0
	for err := range errs {
		if firstErr == nil {
			firstErr = err
		}
		count++
	}
	if count != 0 {
		t.Fatalf("concurrent appends produced %d errors, first: %v", count, firstErr)
	}
	reopened, err := NewAuditLog(logPath, keypair, options)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	seq, _ := reopened.Head()
	if seq != workers*perWorker {
		t.Fatalf("head sequence = %d, want %d", seq, workers*perWorker)
	}
	if records, err := reopened.Verify(); err != nil || len(records) != workers*perWorker {
		t.Fatalf("verify records=%d err=%v", len(records), err)
	}
}

type auditHeadErrorOwner struct{}

func (auditHeadErrorOwner) Head(string) (map[string]any, error) {
	return nil, errors.New("witness unreadable")
}

func TestAuditLogRefusesAnchorOwnerHeadError(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")
	keypair, err := GenerateHybridKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	anchor := func(streamID string, sequence int, digest string) (any, error) {
		return map[string]any{
			"stream_id": streamID, "sequence": sequence, "digest": digest,
			"anchor_id": "test-anchor", "signature": "verified-by-stub",
		}, nil
	}
	base := AuditLogOptions{
		Anchor:         anchor,
		AnchorVerifier: func(map[string]any) bool { return true },
		StreamID:       "broker-audit",
		Clock:          func() int64 { return 1000 },
	}
	log, err := NewAuditLog(logPath, keypair, base)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.Append(AuditEntry{
		RecordType: "broker_request", Caller: "app-a", Operation: "health",
		KeyID: "key-1", Algorithm: ProductionSuite,
		RequestDigest: fmt.Sprintf("%064x", 1), Outcome: "authorized",
	}); err != nil {
		t.Fatal(err)
	}
	base.AnchorOwner = auditHeadErrorOwner{}
	if _, err := NewAuditLog(logPath, keypair, base); err == nil {
		t.Fatal("audit log accepted an unreadable anchor owner head")
	}
}

type auditPanicOwner struct{}

func (auditPanicOwner) Head(string) (map[string]any, error) {
	panic("witness panicked")
}

func TestAuditLogRefusesAnchorOwnerHeadPanic(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")
	keypair, err := GenerateHybridKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	options := AuditLogOptions{
		AnchorOwner: auditPanicOwner{},
		Anchor: func(streamID string, sequence int, digest string) (any, error) {
			return map[string]any{
				"stream_id": streamID, "sequence": sequence, "digest": digest,
				"anchor_id": "test-anchor", "signature": "verified-by-stub",
			}, nil
		},
		AnchorVerifier: func(map[string]any) bool { return true },
		StreamID:       "broker-audit",
		Clock:          func() int64 { return 1000 },
	}
	if _, err := NewAuditLog(logPath, keypair, options); err == nil {
		t.Fatal("audit log accepted an empty log after the anchor owner panicked")
	}
}
