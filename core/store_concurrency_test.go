// SPDX-License-Identifier: Apache-2.0
package core

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestWithStoreLockExcludesConcurrentGoroutines(t *testing.T) {
	root := t.TempDir()
	entered := make(chan struct{})
	release := make(chan struct{})
	firstDone := make(chan struct{})
	go func() {
		defer close(firstDone)
		_ = WithStoreLock(root, func() error {
			close(entered)
			<-release
			return nil
		})
	}()
	<-entered
	secondEntered := make(chan struct{})
	secondDone := make(chan struct{})
	go func() {
		defer close(secondDone)
		_ = WithStoreLock(root, func() error {
			close(secondEntered)
			return nil
		})
	}()
	select {
	case <-secondEntered:
		close(release)
		<-firstDone
		<-secondDone
		t.Fatal("WithStoreLock admitted a concurrent goroutine on the same store root")
	case <-time.After(150 * time.Millisecond):
	}
	close(release)
	<-firstDone
	<-secondDone
}

func TestEpochStoreConcurrentOperations(t *testing.T) {
	root := t.TempDir()
	store, err := NewEpochStore(root, 64)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	vault := bytes.Repeat([]byte{7}, 32)
	const workers = 8
	const perWorker = 10
	var wg sync.WaitGroup
	errs := make(chan error, workers*perWorker*3)
	for worker := 0; worker < workers; worker++ {
		worker := worker
		wg.Add(1)
		go func() {
			defer wg.Done()
			for iter := 0; iter < perWorker; iter++ {
				era := int64(1 + worker*perWorker + iter)
				key := bytes.Repeat([]byte{byte(era)}, 32)
				if err := store.Put(era, key, vault); err != nil {
					errs <- fmt.Errorf("put %d: %w", era, err)
				}
				got, err := store.Get(era, vault, nil)
				if err != nil {
					errs <- fmt.Errorf("get %d: %w", era, err)
				} else if !bytes.Equal(got, key) {
					errs <- fmt.Errorf("get %d returned wrong key", era)
				}
				if _, err := store.Eras(); err != nil {
					errs <- fmt.Errorf("eras: %w", err)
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
		t.Fatalf("concurrent EpochStore operations produced %d errors, first: %v", count, firstErr)
	}
	eras, err := store.Eras()
	if err != nil {
		t.Fatalf("final eras: %v", err)
	}
	if len(eras) != workers*perWorker {
		t.Fatalf("eras = %d, want %d", len(eras), workers*perWorker)
	}
}

func TestWithStoreLockReleaseDoesNotRemoveForeignLock(t *testing.T) {
	root := t.TempDir()
	lockPath := filepath.Join(root, EpochLockName)
	err := WithStoreLock(root, func() error {
		return os.WriteFile(lockPath, []byte("999999 1 foreign\n"), 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(lockPath); err != nil {
		t.Fatalf("WithStoreLock release removed a foreign lock: %v", err)
	}
}

func TestStoreRemoveIfMatchesRequiresExactContent(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), EpochLockName)
	if err := os.WriteFile(lockPath, []byte("owner-a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if storeRemoveIfMatches(lockPath, "owner-b\n") {
		t.Fatal("storeRemoveIfMatches removed a lock with different content")
	}
	if _, err := os.Stat(lockPath); err != nil {
		t.Fatalf("lock disappeared after mismatched remove: %v", err)
	}
	if !storeRemoveIfMatches(lockPath, "owner-a\n") {
		t.Fatal("storeRemoveIfMatches did not remove the matching lock")
	}
	if _, err := os.Stat(lockPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lock still present after matching remove: %v", err)
	}
}

func TestEpochStoreReadEraKeyUsesOpenedHandle(t *testing.T) {
	vault := bytes.Repeat([]byte{9}, 32)
	redRoot := t.TempDir()
	red, err := NewEpochStore(redRoot, 10)
	if err != nil {
		t.Fatal(err)
	}
	keyA := bytes.Repeat([]byte{1}, 32)
	if err := red.Put(1, keyA, vault); err != nil {
		t.Fatal(err)
	}
	greenRoot := t.TempDir()
	green, err := NewEpochStore(greenRoot, 10)
	if err != nil {
		t.Fatal(err)
	}
	keyB := bytes.Repeat([]byte{2}, 32)
	if err := green.Put(1, keyB, vault); err != nil {
		t.Fatal(err)
	}
	path := eraFilePath(redRoot, 1)
	replacement, err := os.ReadFile(eraFilePath(greenRoot, 1))
	if err != nil {
		t.Fatal(err)
	}
	var swapErr error
	oldHook := eraKeyAfterOpenHook
	defer func() { eraKeyAfterOpenHook = oldHook }()
	eraKeyAfterOpenHook = func() {
		tempPath := path + ".replacement"
		if err := os.WriteFile(tempPath, replacement, 0o600); err != nil {
			swapErr = err
			return
		}
		swapErr = os.Rename(tempPath, path)
	}
	got, err := red.readEraKey(1, vault)
	if swapErr != nil {
		t.Skipf("cannot replace open era file on this platform: %v", swapErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, keyA) {
		t.Fatal("readEraKey read the replaced path instead of the opened handle")
	}
	eraKeyAfterOpenHook = nil
	viaPath, err := red.readEraKey(1, vault)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(viaPath, keyB) {
		t.Fatal("test setup did not replace the era path with the second ciphertext")
	}
}
