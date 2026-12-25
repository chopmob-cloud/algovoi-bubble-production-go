// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/chopmob-cloud/algovoi-bubble-production-go/core"
)

func etvSandbox(t *testing.T) *core.ReferenceCustodian {
	t.Helper()
	cust, err := core.NewReferenceCustodian(core.ReferenceCustodianOptions{AllowInsecureSandbox: true})
	if err != nil {
		t.Fatalf("sandbox custodian: %v", err)
	}
	return cust
}

type etvFlakyCustodian struct {
	*core.ReferenceCustodian
	failDestroy bool
	failEra     int
}

func (c *etvFlakyCustodian) Destroy(storeID []byte, era int) (bool, error) {
	if c.failDestroy {
		return false, &core.CustodianError{Message: "custodian refused"}
	}
	if c.failEra != 0 && era == c.failEra {
		return false, &core.CustodianError{Message: "custodian refused era 1"}
	}
	return c.ReferenceCustodian.Destroy(storeID, era)
}

func etvRequireVaultError(t *testing.T, err error, label string) *EraVaultError {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: expected EraVaultError, got nil", label)
	}
	var target *EraVaultError
	if !errors.As(err, &target) {
		t.Fatalf("%s: expected EraVaultError, got %T (%v)", label, err, err)
	}
	return target
}

func TestTerminalEraVaultSealOpenDestroyAndRefuse(t *testing.T) {
	dir := t.TempDir()
	cust := etvSandbox(t)
	habitat := []byte("terminal-habitat")
	vault, err := NewTerminalEraVault(dir, cust, 3)
	if err != nil {
		t.Fatalf("new vault: %v", err)
	}
	plaintext := []byte("terminal vault secret")
	blob, err := vault.Seal(plaintext, 1, habitat)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	opened, err := vault.Open(blob, 1, habitat)
	if err != nil || !bytes.Equal(opened, plaintext) {
		t.Fatalf("open=%q err=%v", opened, err)
	}
	if eras, err := vault.Eras(); err != nil || !reflect.DeepEqual(eras, []int{1}) {
		t.Fatalf("eras=%v err=%v", eras, err)
	}
	if status, err := vault.Status(1); err != nil || status != core.StatusAlive {
		t.Fatalf("status=%q err=%v", status, err)
	}
	storeID, err := vault.StoreId()
	if err != nil || len(storeID) != 32 {
		t.Fatalf("store id=%x err=%v", storeID, err)
	}
	aliasID, err := vault.StoreID()
	if err != nil || !bytes.Equal(aliasID, storeID) {
		t.Fatalf("store id alias mismatch: %x err=%v", aliasID, err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "index.json"))
	if err != nil {
		t.Fatalf("read index: %v", err)
	}
	if bytes.Contains(raw, plaintext) {
		t.Fatal("index must not contain plaintext")
	}
	_, err = vault.Open(blob, 1, []byte("wrong"))
	etvRequireVaultError(t, err, "wrong habitat")
	_, err = vault.Open(blob, 2, habitat)
	target := etvRequireVaultError(t, err, "unknown era open")
	if !strings.Contains(target.Message, "unknown era") {
		t.Fatalf("unknown era message=%q", target.Message)
	}
	_, err = vault.Seal("not-bytes", 1, habitat)
	target = etvRequireVaultError(t, err, "non-bytes plaintext")
	if target.Message != "plaintext must be bytes" {
		t.Fatalf("plaintext message=%q", target.Message)
	}
	destroyed, err := vault.Destroy(1)
	if err != nil || !destroyed {
		t.Fatalf("destroy=%v err=%v", destroyed, err)
	}
	destroyed, err = vault.Destroy(1)
	if err != nil || destroyed {
		t.Fatalf("second destroy=%v err=%v", destroyed, err)
	}
	if status, err := vault.Status(1); err != nil || status != core.StatusDestroyed {
		t.Fatalf("status after destroy=%q err=%v", status, err)
	}
	_, err = vault.Open(blob, 1, habitat)
	target = etvRequireVaultError(t, err, "open after destroy")
	if !strings.Contains(target.Message, "destroyed") {
		t.Fatalf("destroyed message=%q", target.Message)
	}
}

func TestTerminalEraVaultStoreIdWrapsIndexErrors(t *testing.T) {
	dir := t.TempDir()
	cust := etvSandbox(t)
	vault, err := NewTerminalEraVault(dir, cust, 3)
	if err != nil {
		t.Fatalf("new vault: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "index.json"), []byte("{not-json"), 0o600); err != nil {
		t.Fatalf("write corrupt index: %v", err)
	}
	_, err = vault.StoreId()
	target := etvRequireVaultError(t, err, "store id corrupt")
	if !strings.Contains(target.Message, "store index is corrupt") {
		t.Fatalf("store id message=%q", target.Message)
	}
	_, err = vault.Eras()
	target = etvRequireVaultError(t, err, "eras corrupt")
	if !strings.Contains(target.Message, "era vault eras failed") {
		t.Fatalf("eras message=%q", target.Message)
	}
	_, err = vault.Status(1)
	target = etvRequireVaultError(t, err, "status corrupt")
	if !strings.Contains(target.Message, "era vault status failed") {
		t.Fatalf("status message=%q", target.Message)
	}
}

func TestTerminalEraVaultRestoringBackupCannotReopenDestroyedEra(t *testing.T) {
	dir := t.TempDir()
	cust := etvSandbox(t)
	habitat := []byte("terminal-habitat")
	vault, err := NewTerminalEraVault(dir, cust, 3)
	if err != nil {
		t.Fatalf("new vault: %v", err)
	}
	plaintext := []byte("backup protected")
	blob, err := vault.Seal(plaintext, 2, habitat)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	indexBackup, err := os.ReadFile(filepath.Join(dir, "index.json"))
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}
	if destroyed, err := vault.Destroy(2); err != nil || !destroyed {
		t.Fatalf("destroy=%v err=%v", destroyed, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "index.json"), indexBackup, 0o600); err != nil {
		t.Fatalf("restore backup: %v", err)
	}
	restored, err := NewTerminalEraVault(dir, cust, 3)
	if err != nil {
		t.Fatalf("new restored vault: %v", err)
	}
	_, err = restored.Open(blob, 2, habitat)
	target := etvRequireVaultError(t, err, "restored open")
	if !strings.Contains(target.Message, "destroyed") {
		t.Fatalf("restored message=%q", target.Message)
	}
	if status, err := restored.Status(2); err != nil || status != core.StatusDestroyed {
		t.Fatalf("restored status=%q err=%v", status, err)
	}
}

func TestTerminalEraVaultWrongCustodianDoesNotTombstoneLiveEra(t *testing.T) {
	dir := t.TempDir()
	owner := etvSandbox(t)
	other := etvSandbox(t)
	habitat := []byte("terminal-habitat")
	vault, err := NewTerminalEraVault(dir, owner, 3)
	if err != nil {
		t.Fatalf("new vault: %v", err)
	}
	plaintext := []byte("owned")
	blob, err := vault.Seal(plaintext, 3, habitat)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	wrong, err := NewTerminalEraVault(dir, other, 3)
	if err != nil {
		t.Fatalf("wrong vault: %v", err)
	}
	if status, err := wrong.Status(3); err != nil || status != core.StatusUnknown {
		t.Fatalf("wrong status=%q err=%v", status, err)
	}
	if eras, err := wrong.Eras(); err != nil || len(eras) != 0 {
		t.Fatalf("wrong eras=%v err=%v", eras, err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "index.json"))
	if err != nil {
		t.Fatalf("read index: %v", err)
	}
	var parsed struct {
		Destroyed []int `json:"destroyed"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("parse index: %v", err)
	}
	for _, era := range parsed.Destroyed {
		if era == 3 {
			t.Fatal("wrong custodian must not tombstone era 3")
		}
	}
	opened, err := vault.Open(blob, 3, habitat)
	if err != nil || !bytes.Equal(opened, plaintext) {
		t.Fatalf("owner open=%q err=%v", opened, err)
	}
	if destroyed, err := vault.Destroy(3); err != nil || !destroyed {
		t.Fatalf("owner destroy=%v err=%v", destroyed, err)
	}
}

func TestTerminalEraVaultConstructorRefusesInvalidCustodianOrWindow(t *testing.T) {
	dir := t.TempDir()
	_, err := NewTerminalEraVault(dir, struct{}{})
	target := etvRequireVaultError(t, err, "invalid custodian")
	if !strings.Contains(target.Message, "store refused") {
		t.Fatalf("invalid custodian message=%q", target.Message)
	}
	_, err = NewTerminalEraVault(dir, nil)
	target = etvRequireVaultError(t, err, "nil custodian")
	if !strings.Contains(target.Message, "store refused") {
		t.Fatalf("nil custodian message=%q", target.Message)
	}
	_, err = NewTerminalEraVault(dir, etvSandbox(t), 0)
	target = etvRequireVaultError(t, err, "window zero")
	if !strings.Contains(target.Message, "store refused") {
		t.Fatalf("window message=%q", target.Message)
	}
	vault, err := NewTerminalEraVault(dir, etvSandbox(t))
	if err != nil {
		t.Fatalf("default vault: %v", err)
	}
	if vault.Window != VaultWindow || VaultWindow != 64 {
		t.Fatalf("window=%d vault window=%d", vault.Window, VaultWindow)
	}
}

func TestTerminalEraVaultDestroyFailureLeavesPendingAndRetries(t *testing.T) {
	cust := &etvFlakyCustodian{ReferenceCustodian: etvSandbox(t), failDestroy: true}
	dir := t.TempDir()
	habitat := []byte("h")
	vault, err := NewTerminalEraVault(dir, cust, 3)
	if err != nil {
		t.Fatalf("new vault: %v", err)
	}
	blob, err := vault.Seal([]byte("pending guard"), 7, habitat)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	_, err = vault.Destroy(7)
	target := etvRequireVaultError(t, err, "flaky destroy")
	if !strings.Contains(target.Message, "destroy failed") {
		t.Fatalf("destroy message=%q", target.Message)
	}
	if status, err := vault.Status(7); err != nil || status != core.StatusPending {
		t.Fatalf("status=%q err=%v", status, err)
	}
	_, err = vault.Open(blob, 7, habitat)
	target = etvRequireVaultError(t, err, "open pending")
	if !strings.Contains(target.Message, "pending") {
		t.Fatalf("pending message=%q", target.Message)
	}
	cust.failDestroy = false
	if destroyed, err := vault.Destroy(7); err != nil || !destroyed {
		t.Fatalf("retry destroy=%v err=%v", destroyed, err)
	}
	if status, err := vault.Status(7); err != nil || status != core.StatusDestroyed {
		t.Fatalf("status after=%q err=%v", status, err)
	}
	_, err = vault.Open(blob, 7, habitat)
	target = etvRequireVaultError(t, err, "open destroyed")
	if !strings.Contains(target.Message, "destroyed") {
		t.Fatalf("destroyed message=%q", target.Message)
	}
}

func TestTerminalEraVaultPruneAndCopiedStore(t *testing.T) {
	cust := etvSandbox(t)
	dir := t.TempDir()
	vault, err := NewTerminalEraVault(dir, cust, 2)
	if err != nil {
		t.Fatalf("new vault: %v", err)
	}
	for _, era := range []int{1, 2, 3} {
		if _, err := vault.Seal([]byte(fmt.Sprintf("era-%d", era)), era, []byte("h")); err != nil {
			t.Fatalf("seal %d: %v", era, err)
		}
	}
	if destroyed, err := vault.Prune(3); err != nil || len(destroyed) != 0 {
		t.Fatalf("prune 3=%v err=%v", destroyed, err)
	}
	copied := filepath.Join(t.TempDir(), "copied")
	copyDir(t, dir, copied)
	copiedVault, err := NewTerminalEraVault(copied, cust, 2)
	if err != nil {
		t.Fatalf("copied vault: %v", err)
	}
	blob, err := copiedVault.Seal([]byte("scratch"), 9, []byte("h"))
	if err != nil {
		t.Fatalf("copied seal: %v", err)
	}
	opened, err := copiedVault.Open(blob, 9, []byte("h"))
	if err != nil || !bytes.Equal(opened, []byte("scratch")) {
		t.Fatalf("copied open=%q err=%v", opened, err)
	}
	destroyed, err := vault.Prune(10)
	if err != nil || !reflect.DeepEqual(destroyed, []int{1, 2, 3}) {
		t.Fatalf("prune 10=%v err=%v", destroyed, err)
	}
}

func TestTerminalEraVaultPruneMapsIncompleteError(t *testing.T) {
	cust := &etvFlakyCustodian{ReferenceCustodian: etvSandbox(t), failEra: 1}
	dir := t.TempDir()
	vault, err := NewTerminalEraVault(dir, cust, 2)
	if err != nil {
		t.Fatalf("new vault: %v", err)
	}
	for _, era := range []int{1, 2, 3} {
		if _, err := vault.Seal([]byte(fmt.Sprintf("era-%d", era)), era, []byte("h")); err != nil {
			t.Fatalf("seal %d: %v", era, err)
		}
	}
	destroyed, err := vault.Prune(10)
	target := etvRequireVaultError(t, err, "prune incomplete")
	want := "era vault prune failed: prune incomplete: destroyed 2, 3; failed 1 (CustodianError)"
	if target.Message != want {
		t.Fatalf("prune message=%q want %q", target.Message, want)
	}
	if !reflect.DeepEqual(destroyed, []int{2, 3}) {
		t.Fatalf("destroyed=%v", destroyed)
	}
	if status, err := vault.Status(1); err != nil || status != core.StatusPending {
		t.Fatalf("status 1=%q err=%v", status, err)
	}
	if status, err := vault.Status(2); err != nil || status != core.StatusDestroyed {
		t.Fatalf("status 2=%q err=%v", status, err)
	}
}

func TestTerminalEraVaultExplicitEpochAndCreate(t *testing.T) {
	dir := t.TempDir()
	cust := etvSandbox(t)
	habitat := []byte("h")
	vault, err := NewTerminalEraVault(dir, cust, 3)
	if err != nil {
		t.Fatalf("new vault: %v", err)
	}
	if err := vault.Create(1); err != nil {
		t.Fatalf("create: %v", err)
	}
	err = vault.Create(1)
	target := etvRequireVaultError(t, err, "duplicate create")
	if !strings.Contains(target.Message, "era vault create failed") || !strings.Contains(target.Message, "era already exists") {
		t.Fatalf("duplicate create message=%q", target.Message)
	}
	blob, err := vault.Seal([]byte("secret"), 1, habitat, 2)
	if err != nil {
		t.Fatalf("seal epoch 2: %v", err)
	}
	opened, err := vault.Open(blob, 1, habitat, 2)
	if err != nil || !bytes.Equal(opened, []byte("secret")) {
		t.Fatalf("open epoch 2=%q err=%v", opened, err)
	}
	_, err = vault.Open(blob, 1, habitat)
	target = etvRequireVaultError(t, err, "default epoch mismatch")
	if !strings.Contains(target.Message, "era vault open failed") {
		t.Fatalf("default epoch message=%q", target.Message)
	}
	_, err = vault.Open("not-bytes", 1, habitat, 2)
	target = etvRequireVaultError(t, err, "non-bytes blob")
	if target.Message != "blob must be bytes" {
		t.Fatalf("blob message=%q", target.Message)
	}
	_, err = vault.Open(blob, 1, "not-bytes", 2)
	target = etvRequireVaultError(t, err, "non-bytes habitat")
	if !strings.Contains(target.Message, "habitat must be bytes") {
		t.Fatalf("habitat message=%q", target.Message)
	}
}
