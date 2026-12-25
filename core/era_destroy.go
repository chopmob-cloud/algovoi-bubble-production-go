// SPDX-License-Identifier: Apache-2.0
package core

// Port of era_destroy.py (Bubble v1.0.1 core module).
//
// Custodian-bound era store with terminal destruction. Era keys live only in
// an EraDestroyCustodian; the store directory holds a random store_id, era
// sets and tombstones, never key material. ReferenceCustodian is an in-process
// test double only and requires AllowInsecureSandbox.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

const (
	edIndexVersion = 1
	edStoreIDBytes = 32
	edSealMagic    = "BUBBLE-ERA-DESTROY-V1\x00"
	edNonceBytes   = 12
	edTagBytes     = 16
	edIndexName    = "index.json"
)

var edSealMagicBytes = []byte(edSealMagic)

// Status values returned by DestroyableEraStore and EraDestroyCustodian.
const (
	StatusAlive     = "alive"
	StatusDestroyed = "destroyed"
	StatusPending   = "pending"
	StatusUnknown   = "unknown"
)

// Python-style constant names retained as aliases.
const (
	STATUS_ALIVE     = StatusAlive
	STATUS_DESTROYED = StatusDestroyed
	STATUS_PENDING   = StatusPending
	STATUS_UNKNOWN   = StatusUnknown
)

// RequiredCapabilities is the capability set every custodian must provide.
var RequiredCapabilities = map[string]bool{
	"era-bound-key":    true,
	"terminal-destroy": true,
}

// REQUIRED_CAPABILITIES is the Python-style alias for RequiredCapabilities.
var REQUIRED_CAPABILITIES = RequiredCapabilities

// EraDestroyError is the base error for the custodian-bound era store.
type EraDestroyError struct{ Message string }

func (e *EraDestroyError) Error() string { return e.Message }

// EraUnknownError reports that the store or custodian has no key for an era.
type EraUnknownError struct{ Message string }

func (e *EraUnknownError) Error() string { return e.Message }
func (e *EraUnknownError) Unwrap() error { return &EraDestroyError{Message: e.Message} }

// EraDestroyedError reports that an era key has been terminally destroyed.
type EraDestroyedError struct{ Message string }

func (e *EraDestroyedError) Error() string { return e.Message }
func (e *EraDestroyedError) Unwrap() error { return &EraDestroyError{Message: e.Message} }

// EraDestroyPendingError reports that a destroy is pending or was interrupted.
type EraDestroyPendingError struct{ Message string }

func (e *EraDestroyPendingError) Error() string { return e.Message }
func (e *EraDestroyPendingError) Unwrap() error {
	return &EraDestroyError{Message: e.Message}
}

// CustodianUnsupported reports a custodian missing required capabilities.
type CustodianUnsupported struct{ Message string }

func (e *CustodianUnsupported) Error() string { return e.Message }
func (e *CustodianUnsupported) Unwrap() error { return &EraDestroyError{Message: e.Message} }

// CustodianError reports that the custodian failed or refused an operation.
type CustodianError struct{ Message string }

func (e *CustodianError) Error() string { return e.Message }

// PruneIncompleteError reports that prune destroyed some eras but failed on
// others.
type PruneIncompleteError struct {
	Message   string
	Destroyed []int
	Failures  map[int]error
}

func (e *PruneIncompleteError) Error() string { return e.Message }
func (e *PruneIncompleteError) Unwrap() error { return &EraDestroyError{Message: e.Message} }

// NewPruneIncompleteError builds a PruneIncompleteError with the reference
// message formatting.
func NewPruneIncompleteError(destroyed []int, failures map[int]error) *PruneIncompleteError {
	destroyedCopy := make([]int, len(destroyed))
	copy(destroyedCopy, destroyed)
	failuresCopy := make(map[int]error, len(failures))
	for era, err := range failures {
		failuresCopy[era] = err
	}
	destroyedParts := make([]string, 0, len(destroyedCopy))
	for _, era := range destroyedCopy {
		destroyedParts = append(destroyedParts, strconv.Itoa(era))
	}
	destroyedText := "none"
	if len(destroyedParts) > 0 {
		destroyedText = strings.Join(destroyedParts, ", ")
	}
	eras := make([]int, 0, len(failuresCopy))
	for era := range failuresCopy {
		eras = append(eras, era)
	}
	sort.Ints(eras)
	failureParts := make([]string, 0, len(eras))
	for _, era := range eras {
		failureParts = append(failureParts, fmt.Sprintf("%d (%s)", era, edErrorName(failuresCopy[era])))
	}
	return &PruneIncompleteError{
		Message:   fmt.Sprintf("prune incomplete: destroyed %s; failed %s", destroyedText, strings.Join(failureParts, ", ")),
		Destroyed: destroyedCopy,
		Failures:  failuresCopy,
	}
}

func edErrorName(err error) string {
	var prune *PruneIncompleteError
	if errors.As(err, &prune) {
		return "PruneIncompleteError"
	}
	var unknown *EraUnknownError
	if errors.As(err, &unknown) {
		return "EraUnknownError"
	}
	var destroyed *EraDestroyedError
	if errors.As(err, &destroyed) {
		return "EraDestroyedError"
	}
	var pending *EraDestroyPendingError
	if errors.As(err, &pending) {
		return "EraDestroyPendingError"
	}
	var unsupported *CustodianUnsupported
	if errors.As(err, &unsupported) {
		return "CustodianUnsupported"
	}
	var base *EraDestroyError
	if errors.As(err, &base) {
		return "EraDestroyError"
	}
	var custodian *CustodianError
	if errors.As(err, &custodian) {
		return "CustodianError"
	}
	if err == nil {
		return "None"
	}
	t := reflect.TypeOf(err)
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t != nil && t.Name() != "" {
		return t.Name()
	}
	return "Error"
}

func isEraUnknownError(err error) bool {
	var target *EraUnknownError
	return errors.As(err, &target)
}

func isEraDestroyedError(err error) bool {
	var target *EraDestroyedError
	return errors.As(err, &target)
}

func isEraDestroyError(err error) bool {
	var target *EraDestroyError
	return errors.As(err, &target)
}

func isCustodianError(err error) bool {
	var target *CustodianError
	return errors.As(err, &target)
}

func edCheckEra(era int) error {
	if era <= 0 {
		return &EraDestroyError{Message: "era must be an integer in [1, 2**64 - 1]"}
	}
	return nil
}

func edCheckEpochHabitat(epoch int, habitat any) (int, []byte, error) {
	if epoch < 1 || epoch > LifeMaxEpoch {
		return 0, nil, &EraDestroyError{Message: "epoch must be an integer in [1, MAX_EPOCH]"}
	}
	hb, ok := habitat.([]byte)
	if !ok {
		return 0, nil, &EraDestroyError{Message: "habitat must be bytes"}
	}
	if uint64(len(hb)) > 0xffffffff {
		return 0, nil, &EraDestroyError{Message: "habitat is too long"}
	}
	return epoch, append([]byte(nil), hb...), nil
}

func edCheckStoreID(storeID any) ([]byte, error) {
	raw, ok := storeID.([]byte)
	if !ok || len(raw) != edStoreIDBytes {
		return nil, &EraDestroyError{Message: "store_id must be exactly 32 bytes"}
	}
	return append([]byte(nil), raw...), nil
}

func edSealAAD(storeID []byte, era, epoch int, habitat []byte) []byte {
	return ConcatBytes(
		[]byte("bubble-era-destroy-v1|"),
		storeID,
		Uint64BE(uint64(era)),
		Uint64BE(uint64(epoch)),
		Uint32BE(uint32(len(habitat))),
		habitat,
	)
}

// EraDestroyCustodian is the boundary that holds per-era keys and destroys
// them terminally.
type EraDestroyCustodian interface {
	Capabilities() map[string]bool
	Create(storeID []byte, era int) error
	Seal(storeID []byte, era int, plaintext any, epoch int, habitat any) ([]byte, error)
	Open(storeID []byte, era int, blob any, epoch int, habitat any) ([]byte, error)
	Destroy(storeID []byte, era int) (bool, error)
	Status(storeID []byte, era int) (string, error)
	Close() error
}

type edIndex struct {
	storeID   []byte
	eras      map[int]bool
	destroyed map[int]bool
	pending   map[int]bool
}

func edIndexNew(storeID []byte) *edIndex {
	return &edIndex{
		storeID:   append([]byte(nil), storeID...),
		eras:      map[int]bool{},
		destroyed: map[int]bool{},
		pending:   map[int]bool{},
	}
}

func edSortedEras(set map[int]bool) []int {
	out := make([]int, 0, len(set))
	for era := range set {
		out = append(out, era)
	}
	sort.Ints(out)
	return out
}

func (idx *edIndex) toJSON() ([]byte, error) {
	payload := struct {
		Version   int    `json:"version"`
		StoreID   string `json:"store_id"`
		Eras      []int  `json:"eras"`
		Destroyed []int  `json:"destroyed"`
		Pending   []int  `json:"pending"`
	}{
		Version:   edIndexVersion,
		StoreID:   BytesToHex(idx.storeID),
		Eras:      edSortedEras(idx.eras),
		Destroyed: edSortedEras(idx.destroyed),
		Pending:   edSortedEras(idx.pending),
	}
	return json.Marshal(payload)
}

func edJSONNumberIsOne(value any) bool {
	num, ok := value.(json.Number)
	if !ok {
		return false
	}
	text := string(num)
	if i, err := strconv.ParseInt(text, 10, 64); err == nil {
		return i == 1
	}
	if f, err := strconv.ParseFloat(text, 64); err == nil {
		return f == 1
	}
	return false
}

func edIndexReadSet(obj map[string]any, name string) (map[int]bool, error) {
	raw, exists := obj[name]
	if !exists {
		return nil, &EraDestroyError{Message: fmt.Sprintf("store index field %s is invalid", name)}
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, &EraDestroyError{Message: fmt.Sprintf("store index field %s is invalid", name)}
	}
	out := map[int]bool{}
	for _, item := range list {
		num, ok := item.(json.Number)
		if !ok {
			return nil, &EraDestroyError{Message: fmt.Sprintf("store index field %s has an invalid era", name)}
		}
		value, err := strconv.ParseInt(string(num), 10, 64)
		if err != nil || value <= 0 {
			return nil, &EraDestroyError{Message: fmt.Sprintf("store index field %s has an invalid era", name)}
		}
		era := int(value)
		if int64(era) != value {
			return nil, &EraDestroyError{Message: fmt.Sprintf("store index field %s has an invalid era", name)}
		}
		if out[era] {
			return nil, &EraDestroyError{Message: fmt.Sprintf("store index field %s has a duplicate", name)}
		}
		out[era] = true
	}
	return out, nil
}

func edIndexFromBytes(raw []byte) (*edIndex, error) {
	if !utf8.Valid(raw) {
		return nil, &EraDestroyError{Message: "store index is corrupt"}
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var data any
	if err := decoder.Decode(&data); err != nil {
		return nil, &EraDestroyError{Message: "store index is corrupt"}
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, &EraDestroyError{Message: "store index is corrupt"}
	}
	obj, ok := data.(map[string]any)
	if !ok {
		return nil, &EraDestroyError{Message: "store index has an unsupported version"}
	}
	if !edJSONNumberIsOne(obj["version"]) {
		return nil, &EraDestroyError{Message: "store index has an unsupported version"}
	}
	storeHexRaw, ok := obj["store_id"].(string)
	if !ok {
		return nil, &EraDestroyError{Message: "store index has an invalid store_id"}
	}
	storeHex := strings.ToLower(storeHexRaw)
	if len(storeHex) != 2*edStoreIDBytes {
		return nil, &EraDestroyError{Message: "store index has an invalid store_id"}
	}
	for _, ch := range []byte(storeHex) {
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
			return nil, &EraDestroyError{Message: "store index has an invalid store_id"}
		}
	}
	storeID, err := HexToBytes(storeHex)
	if err != nil {
		return nil, &EraDestroyError{Message: "store index has an invalid store_id"}
	}
	eras, err := edIndexReadSet(obj, "eras")
	if err != nil {
		return nil, err
	}
	destroyed, err := edIndexReadSet(obj, "destroyed")
	if err != nil {
		return nil, err
	}
	pending, err := edIndexReadSet(obj, "pending")
	if err != nil {
		return nil, err
	}
	for era := range eras {
		if destroyed[era] {
			return nil, &EraDestroyError{Message: "store index has inconsistent era sets"}
		}
	}
	for era := range pending {
		if destroyed[era] || !eras[era] {
			return nil, &EraDestroyError{Message: "store index has inconsistent era sets"}
		}
	}
	return &edIndex{storeID: storeID, eras: eras, destroyed: destroyed, pending: pending}, nil
}

var edStoreLocksMu sync.Mutex
var edStoreLocks = map[string]*sync.Mutex{}

func edStoreLock(root string) *sync.Mutex {
	key := lockKey(root)
	edStoreLocksMu.Lock()
	defer edStoreLocksMu.Unlock()
	mu, ok := edStoreLocks[key]
	if !ok {
		mu = &sync.Mutex{}
		edStoreLocks[key] = mu
	}
	return mu
}

func edCustodianFromAny(value any) (EraDestroyCustodian, bool) {
	if value == nil {
		return nil, false
	}
	custodian, ok := value.(EraDestroyCustodian)
	if !ok || custodian == nil {
		return nil, false
	}
	rv := reflect.ValueOf(custodian)
	switch rv.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		if rv.IsNil() {
			return nil, false
		}
	}
	return custodian, true
}

// DestroyableEraStore is an era store backed by an EraDestroyCustodian.
type DestroyableEraStore struct {
	Root         string
	Window       int
	custodian    EraDestroyCustodian
	indexPath    string
	saveOverride func(*edIndex) error
}

// NewDestroyableEraStore opens or creates a custodian-bound store. The window
// defaults to 64.
func NewDestroyableEraStore(root string, custodian any, window ...int) (*DestroyableEraStore, error) {
	w := 64
	if len(window) > 0 {
		w = window[0]
	}
	if w < 1 {
		return nil, &EraDestroyError{Message: "window must be an integer >= 1"}
	}
	cust, ok := edCustodianFromAny(custodian)
	if !ok {
		return nil, &CustodianUnsupported{Message: "custodian must implement EraDestroyCustodian"}
	}
	caps := cust.Capabilities()
	if !caps["era-bound-key"] || !caps["terminal-destroy"] {
		return nil, &CustodianUnsupported{
			Message: "custodian does not provide the required capabilities: era-bound-key, terminal-destroy",
		}
	}
	if isSymlink(root) {
		return nil, &EraDestroyError{Message: "store root must not be a symlink"}
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, err
	}
	if isSymlink(root) {
		return nil, &EraDestroyError{Message: "store root must not be a symlink"}
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(root, 0o700); err != nil {
			return nil, &EraDestroyError{Message: "cannot restrict store root permissions"}
		}
	}
	store := &DestroyableEraStore{
		Root:      root,
		Window:    w,
		custodian: cust,
		indexPath: filepath.Join(root, edIndexName),
	}
	mu := edStoreLock(root)
	mu.Lock()
	defer mu.Unlock()
	err := WithStoreLock(root, func() error {
		if _, statErr := os.Lstat(store.indexPath); errors.Is(statErr, os.ErrNotExist) {
			storeID, err := RandomBytes(edStoreIDBytes)
			if err != nil {
				return &EraDestroyError{Message: "random source failed"}
			}
			return store.saveDirect(edIndexNew(storeID))
		}
		_, err := store.load()
		return err
	})
	if err != nil {
		return nil, err
	}
	return store, nil
}

func (s *DestroyableEraStore) load() (*edIndex, error) {
	raw, err := os.ReadFile(s.indexPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, &EraDestroyError{Message: "store index is missing"}
		}
		return nil, &EraDestroyError{Message: "cannot read store index"}
	}
	return edIndexFromBytes(raw)
}

func (s *DestroyableEraStore) saveDirect(index *edIndex) error {
	raw, err := index.toJSON()
	if err != nil {
		return &EraDestroyError{Message: "cannot save store index"}
	}
	if err := atomicWrite(s.indexPath, raw); err != nil {
		return &EraDestroyError{Message: "cannot save store index"}
	}
	return nil
}

func (s *DestroyableEraStore) save(index *edIndex) error {
	if s.saveOverride == nil {
		return s.saveDirect(index)
	}
	err := s.saveOverride(index)
	if err == nil {
		return nil
	}
	if isEraDestroyError(err) {
		return err
	}
	return &EraDestroyError{Message: "cannot save store index"}
}

func edRequireReadable(index *edIndex, era int) error {
	if index.destroyed[era] {
		return &EraDestroyedError{Message: "era has been destroyed"}
	}
	if index.pending[era] {
		return &EraDestroyPendingError{Message: "era destruction is pending"}
	}
	if !index.eras[era] {
		return &EraUnknownError{Message: "unknown era"}
	}
	return nil
}

// recordCustodianDestroyed repairs a local tombstone after the custodian
// reports the era destroyed (for example after restoring an older index).
func (s *DestroyableEraStore) recordCustodianDestroyed(era int) {
	index, err := s.load()
	if err != nil {
		return
	}
	changed := false
	if index.eras[era] {
		delete(index.eras, era)
		changed = true
	}
	if index.pending[era] {
		delete(index.pending, era)
		changed = true
	}
	if !index.destroyed[era] {
		index.destroyed[era] = true
		changed = true
	}
	if changed {
		_ = s.save(index)
	}
}

// StoreID returns the random store id persisted in the index.
func (s *DestroyableEraStore) StoreID() ([]byte, error) {
	var out []byte
	mu := edStoreLock(s.Root)
	mu.Lock()
	defer mu.Unlock()
	err := WithStoreLock(s.Root, func() error {
		index, err := s.load()
		if err != nil {
			return err
		}
		out = append([]byte(nil), index.storeID...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// StoreId is the camel-case alias for StoreID.
func (s *DestroyableEraStore) StoreId() ([]byte, error) { return s.StoreID() }

// Status reports the custodian-authoritative status of an era. An explicit
// custodian destroyed status repairs the local tombstone; unknown status or
// EraUnknownError never tombstones a live era.
func (s *DestroyableEraStore) Status(era int) (string, error) {
	if err := edCheckEra(era); err != nil {
		return "", err
	}
	mu := edStoreLock(s.Root)
	mu.Lock()
	defer mu.Unlock()
	status := ""
	err := WithStoreLock(s.Root, func() error {
		index, err := s.load()
		if err != nil {
			return err
		}
		if index.destroyed[era] {
			status = StatusDestroyed
			return nil
		}
		if index.pending[era] {
			status = StatusPending
			return nil
		}
		if !index.eras[era] {
			status = StatusUnknown
			return nil
		}
		custodianStatus, cerr := s.custodian.Status(index.storeID, era)
		if cerr != nil {
			if isEraUnknownError(cerr) {
				status = StatusUnknown
				return nil
			}
			return &CustodianError{Message: "custodian status failed"}
		}
		switch custodianStatus {
		case StatusAlive:
			status = StatusAlive
			return nil
		case StatusPending:
			status = StatusPending
			return nil
		case StatusDestroyed:
			s.recordCustodianDestroyed(era)
			status = StatusDestroyed
			return nil
		case StatusUnknown:
			status = StatusUnknown
			return nil
		default:
			return &CustodianError{Message: "custodian returned an unknown status value"}
		}
	})
	if err != nil {
		return "", err
	}
	return status, nil
}

// Eras returns the index eras whose custodian status is alive.
func (s *DestroyableEraStore) Eras() ([]int, error) {
	var candidates []int
	mu := edStoreLock(s.Root)
	err := func() error {
		mu.Lock()
		defer mu.Unlock()
		return WithStoreLock(s.Root, func() error {
			index, err := s.load()
			if err != nil {
				return err
			}
			for _, era := range edSortedEras(index.eras) {
				if !index.pending[era] {
					candidates = append(candidates, era)
				}
			}
			return nil
		})
	}()
	if err != nil {
		return nil, err
	}
	out := make([]int, 0)
	for _, era := range candidates {
		status, err := s.Status(era)
		if err != nil {
			return nil, err
		}
		if status == StatusAlive {
			out = append(out, era)
		}
	}
	return out, nil
}

// Create asks the custodian for a fresh independent era key and records the
// era in the index.
func (s *DestroyableEraStore) Create(era int) error {
	if err := edCheckEra(era); err != nil {
		return err
	}
	mu := edStoreLock(s.Root)
	mu.Lock()
	defer mu.Unlock()
	return WithStoreLock(s.Root, func() error {
		index, err := s.load()
		if err != nil {
			return err
		}
		if index.destroyed[era] {
			return &EraDestroyedError{Message: "cannot re-create a destroyed era"}
		}
		if index.pending[era] {
			return &EraDestroyPendingError{Message: "era destruction is pending"}
		}
		if index.eras[era] {
			return &EraDestroyError{Message: "era already exists"}
		}
		if err := s.custodian.Create(index.storeID, era); err != nil {
			if isEraDestroyError(err) {
				return err
			}
			return &CustodianError{Message: "custodian create failed"}
		}
		index.eras[era] = true
		if err := s.save(index); err != nil {
			if isEraDestroyError(err) {
				return err
			}
			return &EraDestroyError{Message: "cannot save store index"}
		}
		return nil
	})
}

// Seal encrypts plaintext under the custodian-held era key.
func (s *DestroyableEraStore) Seal(era int, plaintext any, epoch int, habitat any) ([]byte, error) {
	if err := edCheckEra(era); err != nil {
		return nil, err
	}
	plaintextBytes, ok := plaintext.([]byte)
	if !ok {
		return nil, &EraDestroyError{Message: "plaintext must be bytes"}
	}
	if plaintextBytes == nil {
		plaintextBytes = []byte{}
	}
	epochValue, habitatBytes, err := edCheckEpochHabitat(epoch, habitat)
	if err != nil {
		return nil, err
	}
	var blob []byte
	mu := edStoreLock(s.Root)
	mu.Lock()
	defer mu.Unlock()
	err = WithStoreLock(s.Root, func() error {
		index, err := s.load()
		if err != nil {
			return err
		}
		if err := edRequireReadable(index, era); err != nil {
			return err
		}
		result, cerr := s.custodian.Seal(index.storeID, era, plaintextBytes, epochValue, habitatBytes)
		if cerr != nil {
			if isEraDestroyedError(cerr) {
				s.recordCustodianDestroyed(era)
			}
			if isEraDestroyError(cerr) {
				return cerr
			}
			return &CustodianError{Message: "custodian seal failed"}
		}
		if result == nil {
			return &CustodianError{Message: "custodian returned a non-bytes blob"}
		}
		blob = result
		return nil
	})
	if err != nil {
		return nil, err
	}
	return blob, nil
}

// Open decrypts a blob under the custodian-held era key.
func (s *DestroyableEraStore) Open(era int, blob any, epoch int, habitat any) ([]byte, error) {
	if err := edCheckEra(era); err != nil {
		return nil, err
	}
	blobBytes, ok := blob.([]byte)
	if !ok {
		return nil, &EraDestroyError{Message: "blob must be bytes"}
	}
	epochValue, habitatBytes, err := edCheckEpochHabitat(epoch, habitat)
	if err != nil {
		return nil, err
	}
	var plaintext []byte
	mu := edStoreLock(s.Root)
	mu.Lock()
	defer mu.Unlock()
	err = WithStoreLock(s.Root, func() error {
		index, err := s.load()
		if err != nil {
			return err
		}
		if err := edRequireReadable(index, era); err != nil {
			return err
		}
		result, cerr := s.custodian.Open(index.storeID, era, blobBytes, epochValue, habitatBytes)
		if cerr != nil {
			if isEraDestroyedError(cerr) {
				s.recordCustodianDestroyed(era)
			}
			if isEraDestroyError(cerr) {
				return cerr
			}
			return &CustodianError{Message: "custodian open failed"}
		}
		if result == nil {
			return &CustodianError{Message: "custodian returned non-bytes plaintext"}
		}
		plaintext = result
		return nil
	})
	if err != nil {
		return nil, err
	}
	return plaintext, nil
}

// Destroy terminally destroys the era key in the custodian and records a
// tombstone. It returns true only if this call destroyed the key.
func (s *DestroyableEraStore) Destroy(era int) (bool, error) {
	if err := edCheckEra(era); err != nil {
		return false, err
	}
	destroyedNow := false
	mu := edStoreLock(s.Root)
	mu.Lock()
	defer mu.Unlock()
	err := WithStoreLock(s.Root, func() error {
		index, err := s.load()
		if err != nil {
			return err
		}
		if index.destroyed[era] {
			destroyedNow = false
			return nil
		}
		if !index.eras[era] && !index.pending[era] {
			custodianStatus, cerr := s.custodian.Status(index.storeID, era)
			if cerr != nil {
				if isEraUnknownError(cerr) {
					custodianStatus = StatusUnknown
				} else {
					return &CustodianError{Message: "custodian status failed"}
				}
			}
			if custodianStatus == StatusDestroyed {
				index.destroyed[era] = true
				return s.save(index)
			}
			if custodianStatus == StatusAlive || custodianStatus == StatusPending {
				index.eras[era] = true
			} else if custodianStatus == StatusUnknown {
				return &EraUnknownError{Message: "unknown era"}
			} else {
				return &CustodianError{Message: "custodian returned an unknown status value"}
			}
		}
		if !index.pending[era] {
			index.pending[era] = true
			if err := s.save(index); err != nil {
				return err
			}
		}
		didDestroy, derr := s.custodian.Destroy(index.storeID, era)
		if derr != nil {
			if isEraUnknownError(derr) {
				destroyedNow = false
			} else if isEraDestroyError(derr) {
				return derr
			} else {
				return &CustodianError{Message: "custodian destroy failed"}
			}
		} else {
			destroyedNow = didDestroy
		}
		status, serr := s.custodian.Status(index.storeID, era)
		if serr != nil {
			if isEraUnknownError(serr) {
				status = StatusUnknown
			} else {
				return &CustodianError{Message: "custodian status failed"}
			}
		}
		if status == StatusAlive || status == StatusPending {
			return &CustodianError{Message: "custodian did not report the era as destroyed after destroy"}
		}
		if status != StatusDestroyed && status != StatusUnknown {
			return &CustodianError{Message: "custodian returned an unknown status value"}
		}
		if status == StatusUnknown && !destroyedNow {
			return &CustodianError{Message: "custodian did not confirm destruction; era left pending"}
		}
		delete(index.eras, era)
		delete(index.pending, era)
		index.destroyed[era] = true
		return s.save(index)
	})
	if err != nil {
		return false, err
	}
	return destroyedNow, nil
}

// Prune destroys eras older than current - window, attempting every candidate.
func (s *DestroyableEraStore) Prune(current int) ([]int, error) {
	if current < 0 {
		return nil, &EraDestroyError{Message: "current must be a non-negative integer"}
	}
	threshold := current - s.Window
	if threshold <= 1 {
		return []int{}, nil
	}
	var candidates []int
	mu := edStoreLock(s.Root)
	err := func() error {
		mu.Lock()
		defer mu.Unlock()
		return WithStoreLock(s.Root, func() error {
			index, err := s.load()
			if err != nil {
				return err
			}
			for _, era := range edSortedEras(index.eras) {
				if era < threshold {
					candidates = append(candidates, era)
				}
			}
			return nil
		})
	}()
	if err != nil {
		return nil, err
	}
	destroyed := make([]int, 0)
	failures := map[int]error{}
	for _, era := range candidates {
		didDestroy, err := s.Destroy(era)
		if err != nil {
			if isEraDestroyError(err) || isCustodianError(err) {
				failures[era] = err
				continue
			}
			return nil, err
		}
		if didDestroy {
			destroyed = append(destroyed, era)
		}
	}
	if len(failures) > 0 {
		return destroyed, NewPruneIncompleteError(destroyed, failures)
	}
	return destroyed, nil
}

// ReferenceCustodianOptions configures the in-process test custodian.
type ReferenceCustodianOptions struct {
	AllowInsecureSandbox bool
}

// ReferenceCustodianConfig is an alias for ReferenceCustodianOptions.
type ReferenceCustodianConfig = ReferenceCustodianOptions

// ReferenceCustodian is an in-memory custodian for tests and demos only.
type ReferenceCustodian struct {
	keys      map[string][]byte
	destroyed map[string]bool
	closed    bool
	mu        sync.Mutex
}

// NewReferenceCustodian constructs the in-process test custodian. It refuses
// unless AllowInsecureSandbox is explicitly true.
func NewReferenceCustodian(options ...ReferenceCustodianOptions) (*ReferenceCustodian, error) {
	allow := false
	if len(options) > 0 {
		allow = options[0].AllowInsecureSandbox
	}
	if !allow {
		return nil, &CustodianError{Message: "ReferenceCustodian is a test double; pass allowInsecureSandbox=True"}
	}
	return &ReferenceCustodian{
		keys:      map[string][]byte{},
		destroyed: map[string]bool{},
	}, nil
}

func (c *ReferenceCustodian) Capabilities() map[string]bool {
	return map[string]bool{
		"era-bound-key":     true,
		"terminal-destroy":  true,
		"reference-sandbox": true,
	}
}

func (c *ReferenceCustodian) requireOpen() error {
	if c.closed {
		return &CustodianError{Message: "custodian is closed"}
	}
	return nil
}

func (c *ReferenceCustodian) entryKey(storeID any, era int) ([]byte, string, error) {
	id, err := edCheckStoreID(storeID)
	if err != nil {
		return nil, "", err
	}
	if err := edCheckEra(era); err != nil {
		return nil, "", err
	}
	return id, BytesToHex(id) + ":" + strconv.Itoa(era), nil
}

func (c *ReferenceCustodian) keyFor(key string) ([]byte, error) {
	if c.destroyed[key] {
		return nil, &EraDestroyedError{Message: "era has been destroyed"}
	}
	keyBytes, ok := c.keys[key]
	if !ok {
		return nil, &EraUnknownError{Message: "era key does not exist in the custodian"}
	}
	return keyBytes, nil
}

func (c *ReferenceCustodian) Create(storeID []byte, era int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.requireOpen(); err != nil {
		return err
	}
	_, key, err := c.entryKey(storeID, era)
	if err != nil {
		return err
	}
	if c.destroyed[key] {
		return &EraDestroyedError{Message: "cannot re-create a destroyed era"}
	}
	if _, exists := c.keys[key]; exists {
		return nil
	}
	keyBytes, err := RandomBytes(32)
	if err != nil {
		return &CustodianError{Message: "random source failed"}
	}
	c.keys[key] = keyBytes
	return nil
}

func (c *ReferenceCustodian) Seal(storeID []byte, era int, plaintext any, epoch int, habitat any) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.requireOpen(); err != nil {
		return nil, err
	}
	id, key, err := c.entryKey(storeID, era)
	if err != nil {
		return nil, err
	}
	keyBytes, err := c.keyFor(key)
	if err != nil {
		return nil, err
	}
	plaintextBytes, ok := plaintext.([]byte)
	if !ok {
		return nil, &CustodianError{Message: "plaintext must be bytes"}
	}
	if plaintextBytes == nil {
		plaintextBytes = []byte{}
	}
	epochValue, habitatBytes, err := edCheckEpochHabitat(epoch, habitat)
	if err != nil {
		return nil, &CustodianError{Message: "seal refused: " + err.Error()}
	}
	aad := edSealAAD(id, era, epochValue, habitatBytes)
	nonce, err := RandomBytes(edNonceBytes)
	if err != nil {
		return nil, &CustodianError{Message: "seal refused: random source failed"}
	}
	block, err := aes.NewCipher(keyBytes)
	if err != nil {
		return nil, &CustodianError{Message: "seal refused: " + err.Error()}
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, &CustodianError{Message: "seal refused: " + err.Error()}
	}
	ciphertext := gcm.Seal(nil, nonce, plaintextBytes, aad)
	return ConcatBytes(edSealMagicBytes, nonce, ciphertext), nil
}

func (c *ReferenceCustodian) Open(storeID []byte, era int, blob any, epoch int, habitat any) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.requireOpen(); err != nil {
		return nil, err
	}
	id, key, err := c.entryKey(storeID, era)
	if err != nil {
		return nil, err
	}
	keyBytes, err := c.keyFor(key)
	if err != nil {
		return nil, err
	}
	blobBytes, ok := blob.([]byte)
	if !ok {
		return nil, &CustodianError{Message: "blob must be bytes"}
	}
	epochValue, habitatBytes, err := edCheckEpochHabitat(epoch, habitat)
	if err != nil {
		return nil, &CustodianError{Message: "open refused: " + err.Error()}
	}
	if len(blobBytes) < len(edSealMagicBytes)+edNonceBytes+edTagBytes ||
		!ConstantTimeEqual(blobBytes[:len(edSealMagicBytes)], edSealMagicBytes) {
		return nil, &CustodianError{Message: "open refused: blob is not a valid era-destroy seal"}
	}
	nonce := blobBytes[len(edSealMagicBytes) : len(edSealMagicBytes)+edNonceBytes]
	ciphertext := blobBytes[len(edSealMagicBytes)+edNonceBytes:]
	aad := edSealAAD(id, era, epochValue, habitatBytes)
	block, err := aes.NewCipher(keyBytes)
	if err != nil {
		return nil, &CustodianError{Message: "open refused: decryption failed"}
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, &CustodianError{Message: "open refused: decryption failed"}
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, &CustodianError{Message: "open refused: decryption failed"}
	}
	if plaintext == nil {
		plaintext = []byte{}
	}
	return plaintext, nil
}

func (c *ReferenceCustodian) Destroy(storeID []byte, era int) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.requireOpen(); err != nil {
		return false, err
	}
	_, key, err := c.entryKey(storeID, era)
	if err != nil {
		return false, err
	}
	if c.destroyed[key] {
		return false, nil
	}
	keyBytes, ok := c.keys[key]
	if !ok {
		return false, &EraUnknownError{Message: "era key does not exist in the custodian"}
	}
	for i := range keyBytes {
		keyBytes[i] = 0
	}
	delete(c.keys, key)
	c.destroyed[key] = true
	return true, nil
}

func (c *ReferenceCustodian) Status(storeID []byte, era int) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.requireOpen(); err != nil {
		return "", err
	}
	_, key, err := c.entryKey(storeID, era)
	if err != nil {
		return "", err
	}
	if c.destroyed[key] {
		return StatusDestroyed, nil
	}
	if _, ok := c.keys[key]; ok {
		return StatusAlive, nil
	}
	return StatusUnknown, nil
}

func (c *ReferenceCustodian) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	for _, keyBytes := range c.keys {
		for i := range keyBytes {
			keyBytes[i] = 0
		}
	}
	c.keys = map[string][]byte{}
	c.closed = true
	return nil
}
