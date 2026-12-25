// SPDX-License-Identifier: Apache-2.0
package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func edExpectErrAs[T error](t *testing.T, err error, label string) T {
	t.Helper()
	var zero T
	if err == nil {
		t.Fatalf("%s: expected error, got nil", label)
		return zero
	}
	var target T
	if !errors.As(err, &target) {
		t.Fatalf("%s: expected %T, got %T (%v)", label, target, err, err)
		return zero
	}
	return target
}

func edSandbox(t *testing.T) *ReferenceCustodian {
	t.Helper()
	cust, err := NewReferenceCustodian(ReferenceCustodianOptions{AllowInsecureSandbox: true})
	if err != nil {
		t.Fatalf("sandbox custodian: %v", err)
	}
	return cust
}

func edNewStore(t *testing.T, cust any, window ...int) *DestroyableEraStore {
	t.Helper()
	store, err := NewDestroyableEraStore(t.TempDir(), cust, window...)
	if err != nil {
		t.Fatalf("new destroyable era store: %v", err)
	}
	return store
}

type edMissingCapability struct{ *ReferenceCustodian }

func (c *edMissingCapability) Capabilities() map[string]bool {
	return map[string]bool{"era-bound-key": true}
}

type edFlakyCustodian struct {
	*ReferenceCustodian
	failDestroy bool
	failEra     int
}

func (c *edFlakyCustodian) Destroy(storeID []byte, era int) (bool, error) {
	if c.failDestroy {
		return false, &CustodianError{Message: "custodian refused"}
	}
	if c.failEra != 0 && era == c.failEra {
		return false, &CustodianError{Message: "custodian refused era 1"}
	}
	return c.ReferenceCustodian.Destroy(storeID, era)
}

type edUnconfirmedCustodian struct{ *ReferenceCustodian }

func (c *edUnconfirmedCustodian) Destroy([]byte, int) (bool, error) { return false, nil }
func (c *edUnconfirmedCustodian) Status([]byte, int) (string, error) {
	return StatusUnknown, nil
}

type edLyingDestroyCustodian struct{ *ReferenceCustodian }

func (c *edLyingDestroyCustodian) Destroy([]byte, int) (bool, error) { return true, nil }

type edPendingStatusCustodian struct {
	*ReferenceCustodian
	aliveAsPending bool
}

func (c *edPendingStatusCustodian) Status(storeID []byte, era int) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.requireOpen(); err != nil {
		return "", err
	}
	_, key, err := c.entryKey(storeID, era)
	if err != nil {
		return "", err
	}
	if c.aliveAsPending {
		return StatusPending, nil
	}
	if c.destroyed[key] {
		return StatusDestroyed, nil
	}
	if _, ok := c.keys[key]; ok {
		return StatusPending, nil
	}
	return StatusUnknown, nil
}

type edUnknownStatusCustodian struct {
	*ReferenceCustodian
	raiseUnknown bool
}

func (c *edUnknownStatusCustodian) Status(storeID []byte, era int) (string, error) {
	if c.raiseUnknown {
		return "", &EraUnknownError{Message: "key reported lost"}
	}
	return c.ReferenceCustodian.Status(storeID, era)
}

type edUnknownAfterDestroyCustodian struct{ *ReferenceCustodian }

func (c *edUnknownAfterDestroyCustodian) Status(storeID []byte, era int) (string, error) {
	status, err := c.ReferenceCustodian.Status(storeID, era)
	if err != nil {
		return "", err
	}
	if status == StatusDestroyed {
		return StatusUnknown, nil
	}
	return status, nil
}

type edUnknownOnDestroyCustodian struct{ *ReferenceCustodian }

func (c *edUnknownOnDestroyCustodian) Destroy([]byte, int) (bool, error) {
	return false, &EraUnknownError{Message: "key reported lost"}
}

func TestEraDestroyReferenceCustodianRequiresSandboxFlag(t *testing.T) {
	if _, err := NewReferenceCustodian(); err == nil {
		t.Fatal("expected CustodianError without sandbox flag")
	} else {
		edExpectErrAs[*CustodianError](t, err, "no options")
	}
	_, err := NewReferenceCustodian(ReferenceCustodianOptions{AllowInsecureSandbox: false})
	target := edExpectErrAs[*CustodianError](t, err, "false flag")
	if !strings.Contains(target.Message, "test double") {
		t.Fatalf("unexpected message %q", target.Message)
	}
	cust := edSandbox(t)
	caps := cust.Capabilities()
	if !caps["terminal-destroy"] || !caps["era-bound-key"] {
		t.Fatalf("caps=%v", caps)
	}
	if !RequiredCapabilities["terminal-destroy"] || !RequiredCapabilities["era-bound-key"] {
		t.Fatalf("required capabilities=%v", RequiredCapabilities)
	}
	if err := cust.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
}

func TestEraDestroyStoreRefusesUnsupportedCustodian(t *testing.T) {
	dir := t.TempDir()
	_, err := NewDestroyableEraStore(dir, struct{}{})
	edExpectErrAs[*CustodianUnsupported](t, err, "non-custodian")
	cust := edSandbox(t)
	missing := &edMissingCapability{ReferenceCustodian: cust}
	_, err = NewDestroyableEraStore(dir, missing)
	target := edExpectErrAs[*CustodianUnsupported](t, err, "missing capability")
	if !strings.Contains(target.Message, "terminal-destroy") {
		t.Fatalf("message=%q", target.Message)
	}
	_, err = NewDestroyableEraStore(dir, cust, 0)
	edExpectErrAs[*EraDestroyError](t, err, "window zero")
	store, err := NewDestroyableEraStore(dir, cust)
	if err != nil {
		t.Fatalf("default store: %v", err)
	}
	if store.Window != 64 {
		t.Fatalf("default window=%d want 64", store.Window)
	}
}

func TestEraDestroyStoreSealOpenDestroyAndIdempotentDestroy(t *testing.T) {
	cust := edSandbox(t)
	store := edNewStore(t, cust, 3)
	habitat := []byte("habitat-a")
	storeID, err := store.StoreID()
	if err != nil || len(storeID) != 32 {
		t.Fatalf("store id=%x err=%v", storeID, err)
	}
	aliasID, err := store.StoreId()
	if err != nil || !bytes.Equal(aliasID, storeID) {
		t.Fatalf("store id alias mismatch: %x %v", aliasID, err)
	}
	if err := store.Create(1); err != nil {
		t.Fatalf("create: %v", err)
	}
	plaintext := []byte("terminal secret")
	blob, err := store.Seal(1, plaintext, 1, habitat)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	opened, err := store.Open(1, blob, 1, habitat)
	if err != nil || !bytes.Equal(opened, plaintext) {
		t.Fatalf("open=%q err=%v", opened, err)
	}
	if status, err := store.Status(1); err != nil || status != StatusAlive {
		t.Fatalf("status=%q err=%v", status, err)
	}
	if eras, err := store.Eras(); err != nil || !reflect.DeepEqual(eras, []int{1}) {
		t.Fatalf("eras=%v err=%v", eras, err)
	}
	_, err = store.Open(1, blob, 1, []byte("other"))
	edExpectErrAs[*CustodianError](t, err, "wrong habitat")
	_, err = store.Open(1, blob, 2, habitat)
	edExpectErrAs[*CustodianError](t, err, "wrong epoch")
	raw, err := os.ReadFile(filepath.Join(store.Root, "index.json"))
	if err != nil {
		t.Fatalf("read index: %v", err)
	}
	if bytes.Contains(raw, plaintext) {
		t.Fatal("index must not contain plaintext")
	}
	destroyed, err := store.Destroy(1)
	if err != nil || !destroyed {
		t.Fatalf("destroy=%v err=%v", destroyed, err)
	}
	destroyed, err = store.Destroy(1)
	if err != nil || destroyed {
		t.Fatalf("second destroy=%v err=%v", destroyed, err)
	}
	if status, err := store.Status(1); err != nil || status != StatusDestroyed {
		t.Fatalf("status after destroy=%q err=%v", status, err)
	}
	_, err = store.Open(1, blob, 1, habitat)
	edExpectErrAs[*EraDestroyedError](t, err, "open after destroy")
	_, err = store.Seal(1, []byte("x"), 1, habitat)
	edExpectErrAs[*EraDestroyedError](t, err, "seal after destroy")
	err = store.Create(1)
	edExpectErrAs[*EraDestroyedError](t, err, "create after destroy")
	if eras, err := store.Eras(); err != nil || len(eras) != 0 {
		t.Fatalf("eras after destroy=%v err=%v", eras, err)
	}
}

func TestEraDestroyStoreHoldsNoKeyMaterial(t *testing.T) {
	cust := edSandbox(t)
	store := edNewStore(t, cust, 3)
	if err := store.Create(1); err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := store.Seal(1, []byte("terminal secret"), 1, []byte("habitat-a")); err != nil {
		t.Fatalf("seal: %v", err)
	}
	cust.mu.Lock()
	keys := make([][]byte, 0, len(cust.keys))
	for _, key := range cust.keys {
		keys = append(keys, append([]byte(nil), key...))
	}
	cust.mu.Unlock()
	if len(keys) != 1 || len(keys[0]) != 32 {
		t.Fatalf("custodian keys=%d len=%d", len(keys), len(keys[0]))
	}
	raw, err := os.ReadFile(filepath.Join(store.Root, "index.json"))
	if err != nil {
		t.Fatalf("read index: %v", err)
	}
	if bytes.Contains(raw, keys[0]) || bytes.Contains(raw, []byte(BytesToHex(keys[0]))) {
		t.Fatal("index must not contain key material")
	}
	if bytes.Contains(raw, []byte("vault_key")) || bytes.Contains(raw, []byte("vault")) {
		t.Fatal("index must not mention vault keys")
	}
	entries, err := os.ReadDir(store.Root)
	if err != nil {
		t.Fatalf("read root: %v", err)
	}
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(store.Root, entry.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", entry.Name(), err)
		}
		if bytes.Contains(data, keys[0]) || bytes.Contains(data, []byte(BytesToHex(keys[0]))) {
			t.Fatalf("%s contains key material", entry.Name())
		}
		if bytes.Contains(data, []byte("vault_key")) {
			t.Fatalf("%s contains vault_key", entry.Name())
		}
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("parse index: %v", err)
	}
	if len(parsed) != 5 {
		t.Fatalf("index keys=%v", parsed)
	}
	for _, key := range []string{"version", "store_id", "eras", "destroyed", "pending"} {
		if _, ok := parsed[key]; !ok {
			t.Fatalf("index missing %s", key)
		}
	}
	if _, ok := parsed["key"]; ok {
		t.Fatal("index must not have key field")
	}
}

func TestEraDestroyStoreIndependentIdsAndCrossOpenRefused(t *testing.T) {
	cust := edSandbox(t)
	habitat := []byte("habitat-a")
	store := edNewStore(t, cust, 3)
	other := edNewStore(t, cust, 3)
	id1, err := store.StoreID()
	if err != nil {
		t.Fatalf("store id: %v", err)
	}
	id2, err := other.StoreID()
	if err != nil {
		t.Fatalf("other store id: %v", err)
	}
	if bytes.Equal(id1, id2) {
		t.Fatal("two stores must have independent ids")
	}
	if err := store.Create(7); err != nil {
		t.Fatalf("create: %v", err)
	}
	blob, err := store.Seal(7, []byte("terminal era payload"), 1, habitat)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if err := other.Create(7); err != nil {
		t.Fatalf("other create: %v", err)
	}
	_, err = other.Open(7, blob, 1, habitat)
	edExpectErrAs[*CustodianError](t, err, "cross-store open")
}

func TestEraDestroyStoreUnknownAndDuplicateEra(t *testing.T) {
	cust := edSandbox(t)
	store := edNewStore(t, cust, 3)
	habitat := []byte("habitat-a")
	if err := store.Create(1); err != nil {
		t.Fatalf("create: %v", err)
	}
	err := store.Create(1)
	target := edExpectErrAs[*EraDestroyError](t, err, "duplicate create")
	if target.Message != "era already exists" {
		t.Fatalf("duplicate message=%q", target.Message)
	}
	_, err = store.Open(9, []byte("blob"), 1, habitat)
	edExpectErrAs[*EraUnknownError](t, err, "unknown open")
	_, err = store.Seal(9, []byte("x"), 1, habitat)
	edExpectErrAs[*EraUnknownError](t, err, "unknown seal")
	if _, err := store.Destroy(9); err == nil {
		t.Fatal("expected destroy unknown era error")
	} else {
		edExpectErrAs[*EraUnknownError](t, err, "unknown destroy")
	}
	if status, err := store.Status(9); err != nil || status != StatusUnknown {
		t.Fatalf("unknown status=%q err=%v", status, err)
	}
}

func TestEraDestroyStoreTamperedBlobAndWrongEraRefused(t *testing.T) {
	cust := edSandbox(t)
	store := edNewStore(t, cust, 3)
	habitat := []byte("habitat-a")
	if err := store.Create(7); err != nil {
		t.Fatalf("create: %v", err)
	}
	blob, err := store.Seal(7, []byte("terminal era payload"), 1, habitat)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	bad := append([]byte(nil), blob...)
	bad[0] ^= 0x01
	_, err = store.Open(7, bad, 1, habitat)
	edExpectErrAs[*CustodianError](t, err, "tampered")
	_, err = store.Open(7, blob[:len(blob)-1], 1, habitat)
	edExpectErrAs[*CustodianError](t, err, "truncated")
	if err := store.Create(8); err != nil {
		t.Fatalf("create 8: %v", err)
	}
	_, err = store.Open(8, blob, 1, habitat)
	edExpectErrAs[*CustodianError](t, err, "wrong era")
}

func TestEraDestroyStoreBackupCannotResurrectDestroyedEra(t *testing.T) {
	cust := edSandbox(t)
	habitat := []byte("habitat-a")
	store := edNewStore(t, cust, 3)
	indexPath := filepath.Join(store.Root, "index.json")
	if err := store.Create(2); err != nil {
		t.Fatalf("create: %v", err)
	}
	blob, err := store.Seal(2, []byte("backup secret"), 2, habitat)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	backup, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}
	if destroyed, err := store.Destroy(2); err != nil || !destroyed {
		t.Fatalf("destroy=%v err=%v", destroyed, err)
	}
	if err := os.WriteFile(indexPath, backup, 0o600); err != nil {
		t.Fatalf("restore index: %v", err)
	}
	restored, err := NewDestroyableEraStore(store.Root, cust, 3)
	if err != nil {
		t.Fatalf("reopen restored: %v", err)
	}
	_, err = restored.Open(2, blob, 2, habitat)
	edExpectErrAs[*EraDestroyedError](t, err, "restored open")
	if status, err := restored.Status(2); err != nil || status != StatusDestroyed {
		t.Fatalf("restored status=%q err=%v", status, err)
	}
	if destroyed, err := restored.Destroy(2); err != nil || destroyed {
		t.Fatalf("restored destroy=%v err=%v", destroyed, err)
	}
	raw, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatalf("read repaired index: %v", err)
	}
	var parsed struct {
		Destroyed []int `json:"destroyed"`
		Eras      []int `json:"eras"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("parse repaired index: %v", err)
	}
	foundDestroyed := false
	for _, era := range parsed.Destroyed {
		if era == 2 {
			foundDestroyed = true
		}
	}
	if !foundDestroyed {
		t.Fatalf("destroyed=%v lacks 2", parsed.Destroyed)
	}
	for _, era := range parsed.Eras {
		if era == 2 {
			t.Fatalf("eras=%v still contains 2", parsed.Eras)
		}
	}
}

func TestEraDestroyStoreStatusRepairsTombstoneAfterBackupRestore(t *testing.T) {
	cust := edSandbox(t)
	habitat := []byte("habitat-a")
	store := edNewStore(t, cust, 3)
	indexPath := filepath.Join(store.Root, "index.json")
	if err := store.Create(7); err != nil {
		t.Fatalf("create: %v", err)
	}
	blob, err := store.Seal(7, []byte("terminal era payload"), 1, habitat)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	backup, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}
	if destroyed, err := store.Destroy(7); err != nil || !destroyed {
		t.Fatalf("destroy=%v err=%v", destroyed, err)
	}
	if err := os.WriteFile(indexPath, backup, 0o600); err != nil {
		t.Fatalf("restore index: %v", err)
	}
	restored, err := NewDestroyableEraStore(store.Root, cust, 3)
	if err != nil {
		t.Fatalf("reopen restored: %v", err)
	}
	if status, err := restored.Status(7); err != nil || status != StatusDestroyed {
		t.Fatalf("status=%q err=%v", status, err)
	}
	if eras, err := restored.Eras(); err != nil || len(eras) != 0 {
		t.Fatalf("eras=%v err=%v", eras, err)
	}
	raw, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatalf("read repaired index: %v", err)
	}
	var parsed struct {
		Destroyed []int `json:"destroyed"`
		Eras      []int `json:"eras"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("parse repaired index: %v", err)
	}
	found := false
	for _, era := range parsed.Destroyed {
		if era == 7 {
			found = true
		}
	}
	if !found {
		t.Fatalf("destroyed=%v lacks 7", parsed.Destroyed)
	}
	for _, era := range parsed.Eras {
		if era == 7 {
			t.Fatalf("eras=%v still contains 7", parsed.Eras)
		}
	}
	_, err = restored.Open(7, blob, 1, habitat)
	edExpectErrAs[*EraDestroyedError](t, err, "restored open")
	err = restored.Create(7)
	edExpectErrAs[*EraDestroyedError](t, err, "restored create")
}

func TestEraDestroyStoreWrongCustodianDoesNotBrickLiveEra(t *testing.T) {
	owner := edSandbox(t)
	other := edSandbox(t)
	habitat := []byte("habitat-a")
	store := edNewStore(t, owner, 3)
	if err := store.Create(3); err != nil {
		t.Fatalf("create: %v", err)
	}
	plaintext := []byte("still alive")
	blob, err := store.Seal(3, plaintext, 3, habitat)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	wrong, err := NewDestroyableEraStore(store.Root, other, 3)
	if err != nil {
		t.Fatalf("wrong store: %v", err)
	}
	if status, err := wrong.Status(3); err != nil || status != StatusUnknown {
		t.Fatalf("wrong status=%q err=%v", status, err)
	}
	if eras, err := wrong.Eras(); err != nil || len(eras) != 0 {
		t.Fatalf("wrong eras=%v err=%v", eras, err)
	}
	raw, err := os.ReadFile(filepath.Join(store.Root, "index.json"))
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
	if status, err := store.Status(3); err != nil || status != StatusAlive {
		t.Fatalf("owner status=%q err=%v", status, err)
	}
	opened, err := store.Open(3, blob, 3, habitat)
	if err != nil || !bytes.Equal(opened, plaintext) {
		t.Fatalf("owner open=%q err=%v", opened, err)
	}
	if destroyed, err := store.Destroy(3); err != nil || !destroyed {
		t.Fatalf("owner destroy=%v err=%v", destroyed, err)
	}
}

func TestEraDestroyStoreRolledBackIndexStillDestroysHiddenEra(t *testing.T) {
	cust := edSandbox(t)
	habitat := []byte("habitat-a")
	store := edNewStore(t, cust, 3)
	indexPath := filepath.Join(store.Root, "index.json")
	if err := store.Create(4); err != nil {
		t.Fatalf("create 4: %v", err)
	}
	backup, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}
	if err := store.Create(5); err != nil {
		t.Fatalf("create 5: %v", err)
	}
	blob, err := store.Seal(5, []byte("hidden"), 5, habitat)
	if err != nil {
		t.Fatalf("seal 5: %v", err)
	}
	if err := os.WriteFile(indexPath, backup, 0o600); err != nil {
		t.Fatalf("restore index: %v", err)
	}
	restored, err := NewDestroyableEraStore(store.Root, cust, 3)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if status, err := restored.Status(5); err != nil || status != StatusUnknown {
		t.Fatalf("status 5=%q err=%v", status, err)
	}
	if destroyed, err := restored.Destroy(5); err != nil || !destroyed {
		t.Fatalf("destroy hidden=%v err=%v", destroyed, err)
	}
	if status, err := restored.Status(5); err != nil || status != StatusDestroyed {
		t.Fatalf("status after destroy=%q err=%v", status, err)
	}
	_, err = restored.Open(5, blob, 5, habitat)
	edExpectErrAs[*EraDestroyedError](t, err, "open hidden after destroy")
}

func TestEraDestroyStoreUnlistedEraPendingInCustodianCanBeDestroyed(t *testing.T) {
	cust := &edPendingStatusCustodian{ReferenceCustodian: edSandbox(t)}
	habitat := []byte("habitat-a")
	store := edNewStore(t, cust, 3)
	indexPath := filepath.Join(store.Root, "index.json")
	if err := store.Create(1); err != nil {
		t.Fatalf("create 1: %v", err)
	}
	backup, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}
	if err := store.Create(9); err != nil {
		t.Fatalf("create 9: %v", err)
	}
	blob9, err := store.Seal(9, []byte("nine"), 1, habitat)
	if err != nil {
		t.Fatalf("seal 9: %v", err)
	}
	if err := os.WriteFile(indexPath, backup, 0o600); err != nil {
		t.Fatalf("restore index: %v", err)
	}
	restored, err := NewDestroyableEraStore(store.Root, cust, 3)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if status, err := restored.Status(9); err != nil || status != StatusUnknown {
		t.Fatalf("status 9=%q err=%v", status, err)
	}
	if destroyed, err := restored.Destroy(9); err != nil || !destroyed {
		t.Fatalf("destroy 9=%v err=%v", destroyed, err)
	}
	if status, err := restored.Status(9); err != nil || status != StatusDestroyed {
		t.Fatalf("status 9 after=%q err=%v", status, err)
	}
	_, err = restored.Open(9, blob9, 1, habitat)
	edExpectErrAs[*EraDestroyedError](t, err, "open 9")
}

func TestEraDestroyStoreFailedDestroyStaysPendingAndRetries(t *testing.T) {
	base := edSandbox(t)
	cust := &edFlakyCustodian{ReferenceCustodian: base, failDestroy: true}
	habitat := []byte("habitat-a")
	store := edNewStore(t, cust, 3)
	if err := store.Create(7); err != nil {
		t.Fatalf("create: %v", err)
	}
	blob, err := store.Seal(7, []byte("pending guard"), 7, habitat)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	_, err = store.Destroy(7)
	target := edExpectErrAs[*CustodianError](t, err, "flaky destroy")
	if target.Message != "custodian destroy failed" {
		t.Fatalf("message=%q", target.Message)
	}
	if status, err := store.Status(7); err != nil || status != StatusPending {
		t.Fatalf("status=%q err=%v", status, err)
	}
	_, err = store.Open(7, blob, 7, habitat)
	edExpectErrAs[*EraDestroyPendingError](t, err, "open pending")
	cust.failDestroy = false
	if destroyed, err := store.Destroy(7); err != nil || !destroyed {
		t.Fatalf("retry destroy=%v err=%v", destroyed, err)
	}
	if status, err := store.Status(7); err != nil || status != StatusDestroyed {
		t.Fatalf("status after=%q err=%v", status, err)
	}
	_, err = store.Open(7, blob, 7, habitat)
	edExpectErrAs[*EraDestroyedError](t, err, "open destroyed")
}

func TestEraDestroyStoreUnconfirmedDestroyStaysPending(t *testing.T) {
	cust := &edUnconfirmedCustodian{ReferenceCustodian: edSandbox(t)}
	habitat := []byte("habitat-a")
	store := edNewStore(t, cust, 3)
	if err := store.Create(8); err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := store.Seal(8, []byte("unconfirmed"), 8, habitat); err != nil {
		t.Fatalf("seal: %v", err)
	}
	_, err := store.Destroy(8)
	target := edExpectErrAs[*CustodianError](t, err, "unconfirmed destroy")
	if !strings.Contains(target.Message, "did not confirm destruction") {
		t.Fatalf("message=%q", target.Message)
	}
	if status, err := store.Status(8); err != nil || status != StatusPending {
		t.Fatalf("status=%q err=%v", status, err)
	}
	if eras, err := store.Eras(); err != nil || len(eras) != 0 {
		t.Fatalf("eras=%v err=%v", eras, err)
	}
}

func TestEraDestroyStoreLyingDestroyOnlyRefused(t *testing.T) {
	cust := &edLyingDestroyCustodian{ReferenceCustodian: edSandbox(t)}
	store := edNewStore(t, cust, 3)
	if err := store.Create(1); err != nil {
		t.Fatalf("create: %v", err)
	}
	_, err := store.Destroy(1)
	target := edExpectErrAs[*CustodianError](t, err, "lying destroy")
	if !strings.Contains(target.Message, "did not report the era as destroyed") {
		t.Fatalf("message=%q", target.Message)
	}
	if status, err := store.Status(1); err != nil || status != StatusPending {
		t.Fatalf("status=%q err=%v", status, err)
	}
}

func TestEraDestroyStoreDestroyWhenCustodianKeyLostLeavesPending(t *testing.T) {
	cust := edSandbox(t)
	habitat := []byte("habitat-a")
	store := edNewStore(t, cust, 3)
	if err := store.Create(7); err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := store.Seal(7, []byte("terminal era payload"), 1, habitat); err != nil {
		t.Fatalf("seal: %v", err)
	}
	storeID, err := store.StoreID()
	if err != nil {
		t.Fatalf("store id: %v", err)
	}
	_, key, err := cust.entryKey(storeID, 7)
	if err != nil {
		t.Fatalf("entry key: %v", err)
	}
	cust.mu.Lock()
	delete(cust.keys, key)
	cust.mu.Unlock()
	_, err = store.Destroy(7)
	edExpectErrAs[*CustodianError](t, err, "key lost destroy")
	if status, err := store.Status(7); err != nil || status != StatusPending {
		t.Fatalf("status=%q err=%v", status, err)
	}
}

func TestEraDestroyStoreDestroyWithCustodianStatusUnknownAfterSuccess(t *testing.T) {
	cust := &edUnknownAfterDestroyCustodian{ReferenceCustodian: edSandbox(t)}
	habitat := []byte("habitat-a")
	store := edNewStore(t, cust, 3)
	if err := store.Create(1); err != nil {
		t.Fatalf("create: %v", err)
	}
	blob, err := store.Seal(1, []byte("x"), 1, habitat)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if destroyed, err := store.Destroy(1); err != nil || !destroyed {
		t.Fatalf("destroy=%v err=%v", destroyed, err)
	}
	if status, err := store.Status(1); err != nil || status != StatusDestroyed {
		t.Fatalf("status=%q err=%v", status, err)
	}
	_, err = store.Open(1, blob, 1, habitat)
	edExpectErrAs[*EraDestroyedError](t, err, "open destroyed")
}

func TestEraDestroyStoreInconsistentCustodianLeavesPending(t *testing.T) {
	cust := &edUnknownOnDestroyCustodian{ReferenceCustodian: edSandbox(t)}
	store := edNewStore(t, cust, 3)
	if err := store.Create(1); err != nil {
		t.Fatalf("create: %v", err)
	}
	_, err := store.Destroy(1)
	edExpectErrAs[*CustodianError](t, err, "inconsistent destroy")
	if status, err := store.Status(1); err != nil || status != StatusPending {
		t.Fatalf("status=%q err=%v", status, err)
	}
}

func TestEraDestroyStoreStatusCustodianPendingMapped(t *testing.T) {
	cust := &edPendingStatusCustodian{ReferenceCustodian: edSandbox(t), aliveAsPending: true}
	store := edNewStore(t, cust, 3)
	if err := store.Create(1); err != nil {
		t.Fatalf("create: %v", err)
	}
	if status, err := store.Status(1); err != nil || status != StatusPending {
		t.Fatalf("status=%q err=%v", status, err)
	}
	// Eras filters non-alive candidates; confirm it still validates cleanly.
	if _, err := store.Eras(); err != nil {
		t.Fatalf("eras: %v", err)
	}
}

func TestEraDestroyStoreCreateRetryAfterSaveFailureAdoptsKey(t *testing.T) {
	cust := edSandbox(t)
	habitat := []byte("habitat-a")
	store := edNewStore(t, cust, 3)
	calls := 0
	store.saveOverride = func(index *edIndex) error {
		calls++
		if calls == 1 {
			return &EraDestroyError{Message: "simulated index save failure"}
		}
		return store.saveDirect(index)
	}
	err := store.Create(10)
	if err == nil || !strings.Contains(err.Error(), "simulated index save failure") {
		t.Fatalf("create failure: %v", err)
	}
	if err := store.Create(10); err != nil {
		t.Fatalf("retry create: %v", err)
	}
	blob, err := store.Seal(10, []byte("ten"), 1, habitat)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	opened, err := store.Open(10, blob, 1, habitat)
	if err != nil || !bytes.Equal(opened, []byte("ten")) {
		t.Fatalf("open=%q err=%v", opened, err)
	}
}

func TestEraDestroyStoreDestroyPendingWhenFinalIndexSaveFails(t *testing.T) {
	cust := edSandbox(t)
	habitat := []byte("habitat-a")
	store := edNewStore(t, cust, 3)
	if err := store.Create(7); err != nil {
		t.Fatalf("create: %v", err)
	}
	blob, err := store.Seal(7, []byte("terminal era payload"), 1, habitat)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	calls := 0
	store.saveOverride = func(index *edIndex) error {
		calls++
		if calls == 2 {
			return &EraDestroyError{Message: "simulated final save failure"}
		}
		return store.saveDirect(index)
	}
	_, err = store.Destroy(7)
	if err == nil || !strings.Contains(err.Error(), "simulated final save failure") {
		t.Fatalf("destroy save failure: %v", err)
	}
	if status, err := store.Status(7); err != nil || status != StatusPending {
		t.Fatalf("status=%q err=%v", status, err)
	}
	_, err = store.Open(7, blob, 1, habitat)
	edExpectErrAs[*EraDestroyPendingError](t, err, "open pending")
	if destroyed, err := store.Destroy(7); err != nil || destroyed {
		t.Fatalf("retry destroy=%v err=%v", destroyed, err)
	}
	if status, err := store.Status(7); err != nil || status != StatusDestroyed {
		t.Fatalf("status after=%q err=%v", status, err)
	}
}

func TestEraDestroyStoreStatusUnknownDoesNotTombstone(t *testing.T) {
	cust := &edUnknownStatusCustodian{ReferenceCustodian: edSandbox(t)}
	store := edNewStore(t, cust, 3)
	if err := store.Create(1); err != nil {
		t.Fatalf("create: %v", err)
	}
	cust.raiseUnknown = true
	if status, err := store.Status(1); err != nil || status != StatusUnknown {
		t.Fatalf("status=%q err=%v", status, err)
	}
	if eras, err := store.Eras(); err != nil || len(eras) != 0 {
		t.Fatalf("eras=%v err=%v", eras, err)
	}
	raw, err := os.ReadFile(filepath.Join(store.Root, "index.json"))
	if err != nil {
		t.Fatalf("read index: %v", err)
	}
	var parsed struct {
		Eras      []int `json:"eras"`
		Destroyed []int `json:"destroyed"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("parse index: %v", err)
	}
	for _, era := range parsed.Destroyed {
		if era == 1 {
			t.Fatalf("unknown status tombstoned era: %v", parsed.Destroyed)
		}
	}
	foundEra := false
	for _, era := range parsed.Eras {
		if era == 1 {
			foundEra = true
		}
	}
	if !foundEra {
		t.Fatalf("unknown status removed era from index: %v", parsed.Eras)
	}
	cust.raiseUnknown = false
	if status, err := store.Status(1); err != nil || status != StatusAlive {
		t.Fatalf("restored status=%q err=%v", status, err)
	}
}

func TestEraDestroyStorePruneDestroysOnlyOldEras(t *testing.T) {
	cust := edSandbox(t)
	habitat := []byte("habitat-a")
	store := edNewStore(t, cust, 2)
	for _, era := range []int{1, 2, 3, 4} {
		if err := store.Create(era); err != nil {
			t.Fatalf("create %d: %v", era, err)
		}
	}
	blob3, err := store.Seal(3, []byte("three"), 1, habitat)
	if err != nil {
		t.Fatalf("seal 3: %v", err)
	}
	destroyed, err := store.Prune(5)
	if err != nil || !reflect.DeepEqual(destroyed, []int{1, 2}) {
		t.Fatalf("prune 5=%v err=%v", destroyed, err)
	}
	if eras, err := store.Eras(); err != nil || !reflect.DeepEqual(eras, []int{3, 4}) {
		t.Fatalf("eras=%v err=%v", eras, err)
	}
	opened, err := store.Open(3, blob3, 1, habitat)
	if err != nil || !bytes.Equal(opened, []byte("three")) {
		t.Fatalf("open 3=%q err=%v", opened, err)
	}
	if status, err := store.Status(1); err != nil || status != StatusDestroyed {
		t.Fatalf("status 1=%q err=%v", status, err)
	}
	if destroyed, err := store.Prune(2); err != nil || len(destroyed) != 0 {
		t.Fatalf("prune 2=%v err=%v", destroyed, err)
	}
	_, err = store.Prune(-1)
	edExpectErrAs[*EraDestroyError](t, err, "prune negative")
}

func TestEraDestroyStorePruneContinuesPastStuckEraAndReports(t *testing.T) {
	cust := &edFlakyCustodian{ReferenceCustodian: edSandbox(t), failEra: 1}
	store := edNewStore(t, cust, 2)
	for _, era := range []int{1, 2, 3} {
		if err := store.Create(era); err != nil {
			t.Fatalf("create %d: %v", era, err)
		}
	}
	destroyed, err := store.Prune(5)
	target := edExpectErrAs[*PruneIncompleteError](t, err, "prune incomplete")
	if !reflect.DeepEqual(destroyed, []int{2}) || !reflect.DeepEqual(target.Destroyed, []int{2}) {
		t.Fatalf("destroyed=%v target=%v", destroyed, target.Destroyed)
	}
	if len(target.Failures) != 1 {
		t.Fatalf("failures=%v", target.Failures)
	}
	if _, ok := target.Failures[1]; !ok {
		t.Fatalf("failures=%v lacks 1", target.Failures)
	}
	if target.Message != "prune incomplete: destroyed 2; failed 1 (CustodianError)" {
		t.Fatalf("message=%q", target.Message)
	}
	if status, err := store.Status(1); err != nil || status != StatusPending {
		t.Fatalf("status 1=%q err=%v", status, err)
	}
	if status, err := store.Status(2); err != nil || status != StatusDestroyed {
		t.Fatalf("status 2=%q err=%v", status, err)
	}
	if eras, err := store.Eras(); err != nil || !reflect.DeepEqual(eras, []int{3}) {
		t.Fatalf("eras=%v err=%v", eras, err)
	}
}

func TestEraDestroyStoreValidationAndCorruptIndex(t *testing.T) {
	cust := edSandbox(t)
	habitat := []byte("habitat-a")
	store := edNewStore(t, cust, 3)
	if err := store.Create(1); err != nil {
		t.Fatalf("create: %v", err)
	}
	for _, bad := range []int{0, -1} {
		err := store.Create(bad)
		edExpectErrAs[*EraDestroyError](t, err, "bad era create")
		_, err = store.Open(bad, []byte("blob"), 1, habitat)
		edExpectErrAs[*EraDestroyError](t, err, "bad era open")
	}
	_, err := store.Seal(1, []byte("x"), 0, habitat)
	edExpectErrAs[*EraDestroyError](t, err, "epoch zero")
	_, err = store.Seal(1, []byte("x"), 1, "not-bytes")
	edExpectErrAs[*EraDestroyError](t, err, "habitat string")
	_, err = store.Seal(1, "not-bytes", 1, habitat)
	edExpectErrAs[*EraDestroyError](t, err, "plaintext string")
	_, err = store.Open(1, "not-bytes", 1, habitat)
	edExpectErrAs[*EraDestroyError](t, err, "blob string")

	indexPath := filepath.Join(store.Root, "index.json")
	if err := os.WriteFile(indexPath, []byte("{not json"), 0o600); err != nil {
		t.Fatalf("write corrupt: %v", err)
	}
	_, err = store.Eras()
	target := edExpectErrAs[*EraDestroyError](t, err, "corrupt index")
	if target.Message != "store index is corrupt" {
		t.Fatalf("corrupt message=%q", target.Message)
	}
	badIndexes := []struct {
		raw     string
		message string
	}{
		{`{"version":1,"store_id":"abc","eras":[],"destroyed":[],"pending":[]}`, "store index has an invalid store_id"},
		{`{"version":2,"store_id":"` + strings.Repeat("0", 64) + `","eras":[],"destroyed":[],"pending":[]}`, "store index has an unsupported version"},
		{`{"version":1,"store_id":"` + strings.Repeat("0", 64) + `","eras":[1],"destroyed":[1],"pending":[]}`, "store index has inconsistent era sets"},
		{`{"version":1,"store_id":"` + strings.Repeat("0", 64) + `","eras":[],"destroyed":[],"pending":[1]}`, "store index has inconsistent era sets"},
		{`{"version":1,"store_id":"` + strings.Repeat("0", 64) + `","eras":[1,1],"destroyed":[],"pending":[]}`, "store index field eras has a duplicate"},
		{`[]`, "store index has an unsupported version"},
	}
	for _, tc := range badIndexes {
		if err := os.WriteFile(indexPath, []byte(tc.raw), 0o600); err != nil {
			t.Fatalf("write bad index: %v", err)
		}
		_, err := store.Eras()
		got := edExpectErrAs[*EraDestroyError](t, err, tc.message)
		if got.Message != tc.message {
			t.Fatalf("message=%q want %q", got.Message, tc.message)
		}
	}
}

func TestEraDestroyStoreSymlinkRootRefused(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatalf("mkdir target: %v", err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink creation not available: %v", err)
	}
	cust := edSandbox(t)
	_, err := NewDestroyableEraStore(link, cust)
	edExpectErrAs[*EraDestroyError](t, err, "symlink root")
}

func TestEraDestroyStoreClosedCustodianRefusesCalls(t *testing.T) {
	cust := edSandbox(t)
	habitat := []byte("habitat-a")
	store := edNewStore(t, cust, 3)
	if err := store.Create(1); err != nil {
		t.Fatalf("create: %v", err)
	}
	blob, err := store.Seal(1, []byte("x"), 1, habitat)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	storeID, err := store.StoreID()
	if err != nil {
		t.Fatalf("store id: %v", err)
	}
	if err := cust.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	cust.mu.Lock()
	remaining := len(cust.keys)
	cust.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("closed custodian still holds %d keys", remaining)
	}
	_, err = cust.Status(storeID, 1)
	edExpectErrAs[*CustodianError](t, err, "closed status")
	_, err = store.Open(1, blob, 1, habitat)
	edExpectErrAs[*CustodianError](t, err, "closed open")
	if _, err := store.Seal(1, []byte("x"), 1, habitat); err == nil {
		t.Fatal("expected sealed closed custodian refusal")
	} else {
		edExpectErrAs[*CustodianError](t, err, "closed seal")
	}
}

func TestReferenceCustodianValidationAndSealFormat(t *testing.T) {
	cust := edSandbox(t)
	id := make([]byte, 32)
	for i := range id {
		id[i] = byte(i + 1)
	}
	habitat := []byte("habitat-a")
	err := cust.Create([]byte("short"), 1)
	edExpectErrAs[*EraDestroyError](t, err, "bad store id")
	_, err = cust.Destroy(make([]byte, 32), 1)
	edExpectErrAs[*EraUnknownError](t, err, "unknown destroy")
	if err := cust.Create(id, 0); err == nil {
		t.Fatal("expected bad era")
	} else {
		edExpectErrAs[*EraDestroyError](t, err, "bad era")
	}
	if err := cust.Create(id, 1); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := cust.Create(id, 1); err != nil {
		t.Fatalf("idempotent create: %v", err)
	}
	_, err = cust.Seal(id, 1, "not-bytes", 1, habitat)
	target := edExpectErrAs[*CustodianError](t, err, "bad plaintext")
	if target.Message != "plaintext must be bytes" {
		t.Fatalf("message=%q", target.Message)
	}
	_, err = cust.Open(id, 1, "not-bytes", 1, habitat)
	target = edExpectErrAs[*CustodianError](t, err, "bad blob")
	if target.Message != "blob must be bytes" {
		t.Fatalf("message=%q", target.Message)
	}
	_, err = cust.Seal(id, 1, []byte("x"), 0, habitat)
	target = edExpectErrAs[*CustodianError](t, err, "bad epoch")
	if !strings.HasPrefix(target.Message, "seal refused: ") {
		t.Fatalf("message=%q", target.Message)
	}
	_, err = cust.Open(id, 1, []byte("short"), 1, habitat)
	target = edExpectErrAs[*CustodianError](t, err, "short blob")
	if target.Message != "open refused: blob is not a valid era-destroy seal" {
		t.Fatalf("message=%q", target.Message)
	}
	blob, err := cust.Seal(id, 1, []byte("payload"), 1, habitat)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if !bytes.HasPrefix(blob, []byte(edSealMagic)) {
		t.Fatal("blob missing seal magic")
	}
	tampered := append([]byte(nil), blob...)
	tampered[len(edSealMagic)+edNonceBytes] ^= 0x01
	_, err = cust.Open(id, 1, tampered, 1, habitat)
	target = edExpectErrAs[*CustodianError](t, err, "tampered blob")
	if target.Message != "open refused: decryption failed" {
		t.Fatalf("message=%q", target.Message)
	}
	emptyBlob, err := cust.Seal(id, 1, []byte{}, 1, habitat)
	if err != nil {
		t.Fatalf("seal empty: %v", err)
	}
	emptyOpened, err := cust.Open(id, 1, emptyBlob, 1, habitat)
	if err != nil || len(emptyOpened) != 0 {
		t.Fatalf("open empty=%v err=%v", emptyOpened, err)
	}
	destroyed, err := cust.Destroy(id, 1)
	if err != nil || !destroyed {
		t.Fatalf("destroy=%v err=%v", destroyed, err)
	}
	destroyed, err = cust.Destroy(id, 1)
	if err != nil || destroyed {
		t.Fatalf("second destroy=%v err=%v", destroyed, err)
	}
	if err := cust.Create(id, 1); err == nil {
		t.Fatal("expected recreate destroyed refusal")
	} else {
		edExpectErrAs[*EraDestroyedError](t, err, "recreate destroyed")
	}
	if status, err := cust.Status(id, 1); err != nil || status != StatusDestroyed {
		t.Fatalf("status=%q err=%v", status, err)
	}
	if status, err := cust.Status(id, 2); err != nil || status != StatusUnknown {
		t.Fatalf("unknown status=%q err=%v", status, err)
	}
}

func TestEraDestroyStoreConcurrentOperations(t *testing.T) {
	cust := edSandbox(t)
	habitat := []byte("habitat-a")
	store := edNewStore(t, cust, 3)
	if err := store.Create(7); err != nil {
		t.Fatalf("create 7: %v", err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			era := 100 + n
			plaintext := []byte("p" + string(rune('0'+n)))
			if err := store.Create(era); err != nil {
				errs <- err
				return
			}
			blob, err := store.Seal(era, plaintext, 1, habitat)
			if err != nil {
				errs <- err
				return
			}
			opened, err := store.Open(era, blob, 1, habitat)
			if err != nil {
				errs <- err
				return
			}
			if !bytes.Equal(opened, plaintext) {
				errs <- errors.New("round trip mismatch")
				return
			}
			destroyed, err := store.Destroy(era)
			if err != nil || !destroyed {
				errs <- errors.New("destroy failed")
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("worker: %v", err)
	}
	eras, err := store.Eras()
	if err != nil || !reflect.DeepEqual(eras, []int{7}) {
		t.Fatalf("eras=%v err=%v", eras, err)
	}
}
