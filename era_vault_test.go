// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chopmob-cloud/algovoi-bubble-production-go/core"
)

func vaultShards(t *testing.T, C map[string]any) [][]byte {
	t.Helper()
	list := mustList(t, C["shards"])
	shards := make([][]byte, 0, len(list))
	for _, item := range list {
		shards = append(shards, mustHex(t, item))
	}
	return shards
}

func TestEraVaultMatchesPython(t *testing.T) {
	fx := loadCoreVectors(t)
	V := mustMap(t, fx["era_vault"])
	C := mustMap(t, fx["era_custody"])
	shards := vaultShards(t, C)
	habitat := mustHex(t, V["habitat"])
	key, err := VaultKeyFromShares(shards, C["metadata"], habitat)
	if err != nil {
		t.Fatalf("vault key: %v", err)
	}
	if core.BytesToHex(key) != mustString(t, V["vault_key"]) {
		t.Fatalf("vault key mismatch: got %s want %s", core.BytesToHex(key), mustString(t, V["vault_key"]))
	}
	storePath := filepath.Join("test", "fixtures", mustString(t, V["dir"]))
	blob := mustHex(t, V["blob"])
	_, err = OpenWithShares(blob, storePath, shards, C["metadata"], mustInt(t, V["era"]), habitat)
	var vaultErr *EraVaultError
	if !errors.As(err, &vaultErr) {
		t.Fatalf("expected EraVaultError, got %v", err)
	}
	if vaultErr.Message != mustString(t, V["open_after_destroy"]) {
		t.Fatalf("message=%q want %q", vaultErr.Message, mustString(t, V["open_after_destroy"]))
	}
}

func TestEraVaultLifecycleOnFreshStore(t *testing.T) {
	fx := loadCoreVectors(t)
	V := mustMap(t, fx["era_vault"])
	C := mustMap(t, fx["era_custody"])
	shards := vaultShards(t, C)
	habitat := mustHex(t, V["habitat"])
	storePath := filepath.Join(t.TempDir(), "store")
	plaintext := []byte("ts vault secret")
	blob, err := SealWithShares(plaintext, storePath, shards, C["metadata"], 3, habitat)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	opened, err := OpenWithShares(blob, storePath, shards, C["metadata"], 3, habitat)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatalf("opened=%q want %q", opened, plaintext)
	}
	otherHabitat := bytes.Repeat([]byte{9}, 32)
	if _, err := OpenWithShares(blob, storePath, shards, C["metadata"], 3, otherHabitat); err == nil {
		t.Fatal("wrong habitat must fail")
	} else {
		var target *EraVaultError
		if !errors.As(err, &target) {
			t.Fatalf("expected EraVaultError, got %v", err)
		}
	}
	destroyed, err := DestroyEra(storePath, shards, C["metadata"], 3, habitat)
	if err != nil || !destroyed {
		t.Fatalf("first destroy: %v %v", destroyed, err)
	}
	destroyed, err = DestroyEra(storePath, shards, C["metadata"], 3, habitat)
	if err != nil || destroyed {
		t.Fatalf("second destroy: %v %v", destroyed, err)
	}
	_, err = OpenWithShares(blob, storePath, shards, C["metadata"], 3, habitat)
	if err == nil || !strings.Contains(err.Error(), "era vault open failed: era has been destroyed") {
		t.Fatalf("open after destroy: %v", err)
	}
	var target *EraVaultError
	if !errors.As(err, &target) {
		t.Fatalf("expected EraVaultError, got %T", err)
	}
}

func TestEraVaultRefusalsFailClosed(t *testing.T) {
	fx := loadCoreVectors(t)
	V := mustMap(t, fx["era_vault"])
	C := mustMap(t, fx["era_custody"])
	shards := vaultShards(t, C)
	habitat := mustHex(t, V["habitat"])
	_, err := SealWithShares("not-bytes", "unused", shards, C["metadata"], 1, habitat)
	if err == nil || !strings.Contains(err.Error(), "plaintext must be bytes") {
		t.Fatalf("non-bytes plaintext: %v", err)
	}
	_, err = VaultKeyFromShares([][]byte{make([]byte, 8)}, C["metadata"], habitat)
	var vaultErr *EraVaultError
	if !errors.As(err, &vaultErr) || vaultErr.Message != "era vault key derivation failed" {
		t.Fatalf("bad shares: %v", err)
	}
	dir := t.TempDir()
	notadir := filepath.Join(dir, "notadir")
	if err := os.WriteFile(notadir, []byte("x"), 0o600); err != nil {
		t.Fatalf("write notadir: %v", err)
	}
	_, err = OpenWithShares(mustHex(t, V["blob"]), notadir, shards, C["metadata"], mustInt(t, V["era"]), habitat)
	if err == nil || !strings.Contains(err.Error(), "era vault store refused") {
		t.Fatalf("file store: %v", err)
	}
}

func TestEraVaultOpensCopiedPythonStore(t *testing.T) {
	fx := loadCoreVectors(t)
	V := mustMap(t, fx["era_vault"])
	C := mustMap(t, fx["era_custody"])
	shards := vaultShards(t, C)
	habitat := mustHex(t, V["habitat"])
	work := filepath.Join(t.TempDir(), "store")
	copyDir(t, filepath.Join("test", "fixtures", mustString(t, V["dir"])), work)
	opened, err := OpenWithShares(mustHex(t, V["blob_keep"]), work, shards, C["metadata"], mustInt(t, V["era_keep"]), habitat)
	if err != nil {
		t.Fatalf("open kept blob: %v", err)
	}
	if core.BytesToHex(opened) != mustString(t, V["plaintext_keep"]) {
		t.Fatalf("plaintext keep mismatch: got %s want %s", core.BytesToHex(opened), mustString(t, V["plaintext_keep"]))
	}
	_, err = OpenWithShares(mustHex(t, V["blob"]), work, shards, C["metadata"], mustInt(t, V["era"]), habitat)
	if err == nil || !strings.Contains(err.Error(), "era vault open failed: era has been destroyed") {
		t.Fatalf("destroyed era on copy: %v", err)
	}
}
