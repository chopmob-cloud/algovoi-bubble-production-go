// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestCeremonyWithFileLockExcludesConcurrentGoroutines pins the in-process
// exclusion the ceremony state machine relies on to make certificate and nonce
// consumption one-time.
func TestCeremonyWithFileLockExcludesConcurrentGoroutines(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	entered := make(chan struct{})
	release := make(chan struct{})
	firstDone := make(chan error, 1)
	go func() {
		firstDone <- ceremonyWithFileLock(statePath, func(bool) error {
			close(entered)
			<-release
			return nil
		})
	}()
	select {
	case <-entered:
	case err := <-firstDone:
		t.Fatalf("first ceremonyWithFileLock returned before entering callback: %v", err)
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("first ceremonyWithFileLock did not enter its callback")
	}
	secondEntered := make(chan struct{})
	secondDone := make(chan error, 1)
	go func() {
		secondDone <- ceremonyWithFileLock(statePath, func(bool) error {
			close(secondEntered)
			return nil
		})
	}()
	select {
	case <-secondEntered:
		close(release)
		firstErr := <-firstDone
		secondErr := <-secondDone
		t.Fatalf("ceremonyWithFileLock admitted a second goroutine while the first callback was active (first err=%v, second err=%v)", firstErr, secondErr)
	case <-time.After(150 * time.Millisecond):
	}
	close(release)
	if err := <-firstDone; err != nil {
		t.Fatalf("first ceremonyWithFileLock error: %v", err)
	}
	if err := <-secondDone; err != nil {
		t.Fatalf("second ceremonyWithFileLock error: %v", err)
	}
}

// TestCeremonyConsumeConcurrentAcceptsOnce drives separate coordinator
// instances sharing one state path, as an operator or concurrent RPC handlers
// would, and requires the certificate and nonce to be accepted exactly once.
func TestCeremonyConsumeConcurrentAcceptsOnce(t *testing.T) {
	const parallel = 16
	dir := t.TempDir()
	_, domainKeys := crDomains(t)
	statePath := filepath.Join(dir, "ceremony-state.json")
	empty := `{"schema":"bubble-production-ceremony-state-v1","certificates":[],"nonces":[]}`
	if err := os.WriteFile(statePath, []byte(empty), 0o600); err != nil {
		t.Fatal(err)
	}
	coordinators := make([]*CeremonyCoordinator, parallel)
	for i := 0; i < parallel; i++ {
		coordinator, err := NewCeremonyCoordinator(crPolicy(t, domainKeys, 2), statePath, CeremonyCoordinatorOptions{
			Clock: func() int64 { return crNow },
		})
		if err != nil {
			t.Fatalf("coordinator %d: %v", i, err)
		}
		coordinators[i] = coordinator
	}
	request := map[string]any{
		"certificate_id": "cert-consume-race",
		"nonce":          strings.Repeat("cd", 32),
	}
	start := make(chan struct{})
	results := make(chan error, parallel)
	for i := 0; i < parallel; i++ {
		coordinator := coordinators[i]
		go func() {
			<-start
			results <- coordinator.consume(request)
		}()
	}
	close(start)
	accepted := 0
	replays := 0
	var other []error
	for i := 0; i < parallel; i++ {
		err := <-results
		if err == nil {
			accepted++
			continue
		}
		var replay *CeremonyReplayError
		if errors.As(err, &replay) {
			replays++
			continue
		}
		other = append(other, err)
	}
	if accepted != 1 || replays != parallel-1 || len(other) != 0 {
		t.Fatalf("accepted=%d replays=%d other=%v, want 1 accepted and %d replay refusals", accepted, replays, other, parallel-1)
	}
	reloaded, err := NewCeremonyCoordinator(crPolicy(t, domainKeys, 2), statePath, CeremonyCoordinatorOptions{
		Clock: func() int64 { return crNow },
	})
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if len(reloaded.state.Certificates) != 1 || reloaded.state.Certificates[0] != "cert-consume-race" {
		t.Fatalf("persisted certificates = %v", reloaded.state.Certificates)
	}
	if len(reloaded.state.Nonces) != 1 || reloaded.state.Nonces[0] != strings.Repeat("cd", 32) {
		t.Fatalf("persisted nonces = %v", reloaded.state.Nonces)
	}
}

// TestCeremonyExecuteConcurrentReplay exercises the full one-time guard.
func TestCeremonyExecuteConcurrentReplay(t *testing.T) {
	const parallel = 8
	dir := t.TempDir()
	_, split := crSplit(t)
	keys, domainKeys := crDomains(t)
	nonce := strings.Repeat("ef", 32)
	request := crRequest(t, map[string]any{
		"root_commitment": split.Metadata.RootCommitment,
		"certificate_id":  "cert-exec-race",
		"nonce":           nonce,
	})
	approvals := crApprovals(t, request, keys)
	coordinator, err := NewCeremonyCoordinator(crPolicy(t, domainKeys, 2), filepath.Join(dir, "ceremony-state.json"), CeremonyCoordinatorOptions{
		Clock: func() int64 { return crNow },
	})
	if err != nil {
		t.Fatalf("coordinator: %v", err)
	}
	operation := crOperation(t, dir, split, request, nil)
	start := make(chan struct{})
	results := make(chan error, parallel)
	var wg sync.WaitGroup
	for i := 0; i < parallel; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, execErr := coordinator.Execute(request, approvals, map[string]any{"operation": operation})
			results <- execErr
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	accepted := 0
	replays := 0
	var other []error
	for err := range results {
		if err == nil {
			accepted++
			continue
		}
		var replay *CeremonyReplayError
		if errors.As(err, &replay) {
			replays++
			continue
		}
		other = append(other, err)
	}
	if accepted != 1 || replays != parallel-1 || len(other) != 0 {
		t.Fatalf("accepted=%d replays=%d other=%v, want 1 accepted and %d replay refusals", accepted, replays, other, parallel-1)
	}
}
