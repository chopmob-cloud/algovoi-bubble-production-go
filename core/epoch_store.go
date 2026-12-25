// SPDX-License-Identifier: Apache-2.0
package core

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	EpochLockName  = ".epoch-store.lock"
	EpochIndexName = "index.json"
)

// StoreError reports an epoch-store refusal.
type StoreError struct{ Message string }

func (e *StoreError) Error() string { return e.Message }

func storeErr(format string, args ...any) error {
	return &StoreError{Message: fmt.Sprintf(format, args...)}
}

var storeLocksMu sync.Mutex
var storeLocks = map[string]*sync.Mutex{}

func lockKey(root string) string {
	abs, err := filepath.Abs(root)
	if err != nil {
		abs = root
	}
	if os.PathSeparator == '\\' {
		abs = strings.ToLower(abs)
	}
	return abs
}

func storeLockFor(key string) *sync.Mutex {
	storeLocksMu.Lock()
	defer storeLocksMu.Unlock()
	mu, ok := storeLocks[key]
	if !ok {
		mu = &sync.Mutex{}
		storeLocks[key] = mu
	}
	return mu
}

func storeLockPayload() string {
	token := "0"
	if rnd, err := RandomBytes(8); err == nil {
		token = BytesToHex(rnd)
	}
	return fmt.Sprintf("%d %d %s\n", os.Getpid(), time.Now().UnixNano(), token)
}

func storeLockStale(raw string, mtime time.Time) bool {
	text := strings.TrimSpace(raw)
	if text == "" {
		return time.Since(mtime) > 5*time.Second
	}
	fields := strings.Fields(text)
	pid, err := strconv.Atoi(fields[0])
	if err != nil || pid <= 0 || pid == os.Getpid() {
		return true
	}
	return !processAlive(pid)
}

func storeRemoveIfMatches(path, expected string) bool {
	raw, err := os.ReadFile(path)
	if err != nil || string(raw) != expected {
		return false
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false
	}
	return true
}

func storeTryPublishExclusive(target, payload string) (bool, error) {
	rnd, err := RandomBytes(8)
	if err != nil {
		return false, err
	}
	tempPath := target + "." + BytesToHex(rnd) + ".tmp"
	f, err := os.OpenFile(tempPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return false, err
	}
	writeErr := func() error {
		if _, werr := f.WriteString(payload); werr != nil {
			return werr
		}
		return f.Sync()
	}()
	closeErr := f.Close()
	if writeErr != nil {
		_ = os.Remove(tempPath)
		return false, writeErr
	}
	if closeErr != nil {
		_ = os.Remove(tempPath)
		return false, closeErr
	}
	defer func() { _ = os.Remove(tempPath) }()
	if err := os.Link(tempPath, target); err != nil {
		if errors.Is(err, os.ErrExist) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// WithStoreLock serialises access to a store root across goroutines and
// cooperating processes. It is not reentrant; callers must not nest calls on
// the same root.
func WithStoreLock(root string, fn func() error) error {
	key := lockKey(root)
	mu := storeLockFor(key)
	mu.Lock()
	defer mu.Unlock()

	info, err := os.Lstat(root)
	if err != nil {
		return storeErr("%v", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return storeErr("store root must not be a symlink")
	}
	lockPath := filepath.Join(root, EpochLockName)
	deadline := time.Now().Add(60 * time.Second)
	payload := storeLockPayload()
	for {
		f, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			writeErr := func() error {
				if _, werr := f.WriteString(payload); werr != nil {
					return werr
				}
				return f.Sync()
			}()
			closeErr := f.Close()
			if writeErr != nil || closeErr != nil {
				_ = os.Remove(lockPath)
				return storeErr("cannot open store lock")
			}
			defer storeRemoveIfMatches(lockPath, payload)
			return fn()
		}
		if !errors.Is(err, os.ErrExist) {
			return storeErr("cannot open store lock")
		}
		// Reclaim a stale owner only through an exclusive reclaim marker and a
		// compare-before-remove check, so a waiter cannot delete a live lock
		// another waiter created after the stale one was removed.
		if raw, rerr := os.ReadFile(lockPath); rerr == nil {
			content := string(raw)
			mtime := time.Time{}
			if st, serr := os.Stat(lockPath); serr == nil {
				mtime = st.ModTime()
			}
			if storeLockStale(content, mtime) {
				reclaimPath := lockPath + ".reclaim"
				claim := storeLockPayload()
				claimed, cerr := storeTryPublishExclusive(reclaimPath, claim)
				if cerr == nil && claimed {
					func() {
						defer storeRemoveIfMatches(reclaimPath, claim)
						current, readErr := os.ReadFile(lockPath)
						if readErr == nil && string(current) == content {
							storeRemoveIfMatches(lockPath, content)
						}
					}()
					continue
				}
				if rawReclaim, rerr := os.ReadFile(reclaimPath); rerr == nil {
					if st, serr := os.Stat(reclaimPath); serr == nil && storeLockStale(string(rawReclaim), st.ModTime()) {
						storeRemoveIfMatches(reclaimPath, string(rawReclaim))
					}
				}
			}
		}
		if time.Now().After(deadline) {
			return storeErr("cannot lock store")
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	return processAlivePlatform(pid)
}

func checkVaultKey(vaultKey []byte) error {
	if len(vaultKey) != 32 {
		return storeErr("vault_key must be exactly 32 bytes")
	}
	return nil
}

func pendingProof(vaultKey []byte, era uint64) string {
	mac := hmac.New(sha256.New, vaultKey)
	mac.Write([]byte("epoch-store-pending-v1:"))
	mac.Write(Uint64BE(era))
	return BytesToHex(mac.Sum(nil))
}

type indexState struct {
	destroyed    map[uint64]bool
	pending      map[uint64]bool
	pendingProof map[uint64]string
}

func readIndexFile(indexPath string) (*indexState, error) {
	state := &indexState{destroyed: map[uint64]bool{}, pending: map[uint64]bool{}, pendingProof: map[uint64]string{}}
	raw, err := os.ReadFile(indexPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return state, nil
		}
		return nil, storeErr("Failed to load index")
	}
	var data map[string]json.RawMessage
	if err := json.Unmarshal(raw, &data); err != nil || data == nil {
		return nil, storeErr("Failed to load index")
	}
	var destroyedRaw, pendingRaw []any
	if v, ok := data["destroyed"]; ok {
		if err := json.Unmarshal(v, &destroyedRaw); err != nil {
			return nil, storeErr("Failed to load index")
		}
	}
	if v, ok := data["pending"]; ok {
		if err := json.Unmarshal(v, &pendingRaw); err != nil {
			return nil, storeErr("Failed to load index")
		}
	}
	proofsRaw := map[string]any{}
	if v, ok := data["pending_proofs"]; ok {
		if err := json.Unmarshal(v, &proofsRaw); err != nil {
			return nil, storeErr("Failed to load index")
		}
	}
	for _, item := range destroyedRaw {
		era, ok := uintFromAny(item)
		if !ok {
			return nil, storeErr("Failed to load index")
		}
		state.destroyed[era] = true
	}
	for _, item := range pendingRaw {
		era, ok := uintFromAny(item)
		if !ok {
			return nil, storeErr("Failed to load index")
		}
		state.pending[era] = true
	}
	for key, value := range proofsRaw {
		s, ok := value.(string)
		if !ok {
			continue
		}
		if key == "" || strings.Trim(key, "0123456789") != "" {
			return nil, storeErr("Failed to load index")
		}
		era, err := strconv.ParseUint(key, 10, 64)
		if err != nil {
			return nil, storeErr("Failed to load index")
		}
		if state.pending[era] {
			state.pendingProof[era] = s
		}
	}
	return state, nil
}

func uintFromAny(v any) (uint64, bool) {
	switch n := v.(type) {
	case float64:
		if n < 0 || float64(uint64(n)) != n {
			return 0, false
		}
		return uint64(n), true
	case int:
		if n < 0 {
			return 0, false
		}
		return uint64(n), true
	case int64:
		if n < 0 {
			return 0, false
		}
		return uint64(n), true
	case uint64:
		return n, true
	case json.Number:
		u, err := strconv.ParseUint(string(n), 10, 64)
		return u, err == nil
	}
	return 0, false
}

func atomicWrite(filePath string, data []byte) error {
	root := filepath.Dir(filePath)
	if root == "" {
		root = "."
	}
	var tmp string
	var f *os.File
	var err error
	for attempt := 0; attempt < 128; attempt++ {
		rnd, rerr := RandomBytes(8)
		if rerr != nil {
			return rerr
		}
		tmp = filepath.Join(root, ".tmp-"+BytesToHex(rnd))
		f, err = os.OpenFile(tmp, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			break
		}
		if errors.Is(err, os.ErrExist) {
			continue
		}
		return err
	}
	if f == nil {
		return fmt.Errorf("cannot create temporary file")
	}
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(tmp)
	}
	if _, err = f.Write(data); err != nil {
		cleanup()
		return err
	}
	if err = f.Sync(); err != nil {
		cleanup()
		return err
	}
	if err = f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	_ = os.Chmod(tmp, 0o600)
	if err = os.Rename(tmp, filePath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if dir, derr := os.Open(root); derr == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

// OpenRegularFile opens a regular file without following symlinks.
func OpenRegularFile(filePath string) (*os.File, os.FileInfo, error) {
	lst, err := os.Lstat(filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, err
		}
		return nil, nil, storeErr("cannot stat era file")
	}
	if !lst.Mode().IsRegular() {
		return nil, nil, storeErr("era path must be a regular file")
	}
	f, err := os.OpenFile(filePath, os.O_RDWR, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, err
		}
		return nil, nil, storeErr("cannot open era file")
	}
	fst, err := f.Stat()
	if err != nil || !fst.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, storeErr("era path must be a regular file")
	}
	if !os.SameFile(lst, fst) {
		_ = f.Close()
		return nil, nil, storeErr("era path changed while opening")
	}
	return f, fst, nil
}

// EpochStore is the encrypted at-rest era key store.
type EpochStore struct {
	Root         string
	Window       int
	indexPath    string
	destroyed    map[uint64]bool
	pending      map[uint64]bool
	pendingProof map[uint64]string
}

// NewEpochStore creates or opens a store.
func NewEpochStore(root string, window int) (*EpochStore, error) {
	if root == "" {
		return nil, storeErr("root must be a non-empty path")
	}
	if window < 1 {
		return nil, storeErr("window must be >= 1")
	}
	if isSymlink(root) {
		return nil, storeErr("store root must not be a symlink")
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, storeErr("cannot create store root")
	}
	if isSymlink(root) {
		return nil, storeErr("store root must not be a symlink")
	}
	_ = os.Chmod(root, 0o700)
	s := &EpochStore{Root: root, Window: window, indexPath: filepath.Join(root, EpochIndexName)}
	if err := s.loadIndex(); err != nil {
		return nil, err
	}
	return s, nil
}

func isSymlink(p string) bool {
	info, err := os.Lstat(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false
		}
		return false
	}
	return info.Mode()&os.ModeSymlink != 0
}

func (s *EpochStore) loadIndex() error {
	st, err := readIndexFile(s.indexPath)
	if err != nil {
		return err
	}
	s.destroyed = st.destroyed
	s.pending = st.pending
	s.pendingProof = st.pendingProof
	return nil
}

func (s *EpochStore) saveIndex() error {
	destroyed := make([]uint64, 0, len(s.destroyed))
	for era := range s.destroyed {
		destroyed = append(destroyed, era)
	}
	sort.Slice(destroyed, func(i, j int) bool { return destroyed[i] < destroyed[j] })
	pending := make([]uint64, 0, len(s.pending))
	for era := range s.pending {
		pending = append(pending, era)
	}
	sort.Slice(pending, func(i, j int) bool { return pending[i] < pending[j] })
	proofs := map[string]string{}
	for _, era := range pending {
		if proof, ok := s.pendingProof[era]; ok {
			proofs[strconv.FormatUint(era, 10)] = proof
		}
	}
	payload := map[string]any{"destroyed": destroyed, "pending": pending, "pending_proofs": proofs}
	data, err := json.Marshal(payload)
	if err != nil {
		return storeErr("Failed to save index")
	}
	if err := atomicWrite(s.indexPath, data); err != nil {
		return storeErr("Failed to save index")
	}
	return nil
}

func eraFilePath(root string, era uint64) string {
	return filepath.Join(root, fmt.Sprintf("%012d", era))
}

func ensureValidEra(era uint64) (uint64, error) {
	if era == 0 {
		return 0, storeErr("era must be a positive integer")
	}
	return era, nil
}

// Eras returns stored eras excluding destroyed and pending ones.
func (s *EpochStore) Eras() ([]uint64, error) {
	var out []uint64
	err := WithStoreLock(s.Root, func() error {
		if err := s.loadIndex(); err != nil {
			return err
		}
		entries, err := os.ReadDir(s.Root)
		if err != nil {
			return storeErr("cannot read store root")
		}
		for _, ent := range entries {
			name := ent.Name()
			if name == EpochIndexName {
				continue
			}
			if len(name) < 12 || len(name) > 20 {
				continue
			}
			if strings.Trim(name, "0123456789") != "" {
				continue
			}
			era, err := strconv.ParseUint(name, 10, 64)
			if err != nil || era == 0 {
				continue
			}
			if name != fmt.Sprintf("%012d", era) {
				continue
			}
			if !s.destroyed[era] && !s.pending[era] {
				out = append(out, era)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

// Put stores an era key encrypted under vaultKey.
func (s *EpochStore) Put(era int64, key, vaultKey []byte) error {
	if era <= 0 {
		return storeErr("era must be a positive integer")
	}
	if err := checkVaultKey(vaultKey); err != nil {
		return err
	}
	if len(key) != 32 {
		return storeErr("key must be exactly 32 bytes")
	}
	eraNum := uint64(era)
	return WithStoreLock(s.Root, func() error {
		if err := s.loadIndex(); err != nil {
			return err
		}
		return s.putLocked(eraNum, key, vaultKey)
	})
}

func (s *EpochStore) putLocked(era uint64, key, vaultKey []byte) error {
	if s.destroyed[era] || s.pending[era] {
		return storeErr("cannot resurrect a destroyed or pending-destroy era")
	}
	filePath := eraFilePath(s.Root, era)
	if _, err := os.Lstat(filePath); err == nil {
		return storeErr("era already stored")
	}
	nonce, err := RandomBytes(12)
	if err != nil {
		return storeErr("failed to write era file")
	}
	block, err := aes.NewCipher(vaultKey)
	if err != nil {
		return storeErr("failed to write era file")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return storeErr("failed to write era file")
	}
	ct := gcm.Seal(nil, nonce, key, Uint64BE(era))
	data := append(nonce, ct...)
	if err := atomicWrite(filePath, data); err != nil {
		return storeErr("failed to write era file")
	}
	return nil
}

// Create generates and stores a random era key.
func (s *EpochStore) Create(era int64, vaultKey []byte) ([]byte, error) {
	key, err := RandomBytes(32)
	if err != nil {
		return nil, storeErr("random source failed")
	}
	if err := s.Put(era, key, vaultKey); err != nil {
		return nil, err
	}
	return key, nil
}

// Destroy wipes one era's stored bytes and tombstones it.
func (s *EpochStore) Destroy(era int64, vaultKey []byte) (bool, error) {
	if era <= 0 {
		return false, storeErr("era must be a positive integer")
	}
	if err := checkVaultKey(vaultKey); err != nil {
		return false, err
	}
	var destroyed bool
	err := WithStoreLock(s.Root, func() error {
		if err := s.loadIndex(); err != nil {
			return err
		}
		if s.destroyed[uint64(era)] {
			destroyed = false
			return nil
		}
		out, err := s.destroyLocked([]uint64{uint64(era)}, vaultKey)
		if err != nil {
			return err
		}
		destroyed = len(out) == 1
		return nil
	})
	return destroyed, err
}

// Get decrypts an era key, enforcing current/window when current is non-nil.
func (s *EpochStore) Get(era int64, vaultKey []byte, current *int64) ([]byte, error) {
	if era <= 0 {
		return nil, storeErr("era must be a positive integer")
	}
	if err := checkVaultKey(vaultKey); err != nil {
		return nil, err
	}
	var out []byte
	err := WithStoreLock(s.Root, func() error {
		if err := s.loadIndex(); err != nil {
			return err
		}
		var cur *uint64
		if current != nil {
			if *current < 0 {
				return storeErr("invalid current value")
			}
			u := uint64(*current)
			cur = &u
		}
		var err error
		out, err = s.getLocked(uint64(era), vaultKey, cur)
		return err
	})
	return out, err
}

func (s *EpochStore) getLocked(era uint64, vaultKey []byte, current *uint64) ([]byte, error) {
	if s.destroyed[era] {
		return nil, storeErr("era has been destroyed")
	}
	if s.pending[era] {
		return nil, storeErr("era destruction is pending")
	}
	if current != nil {
		if era > *current {
			return nil, storeErr("era is in the future")
		}
		if int64(era) < int64(*current)-int64(s.Window) {
			return nil, storeErr("era outside retained window")
		}
	}
	return s.readEraKey(era, vaultKey)
}

// eraKeyAfterOpenHook is a test seam for replacing an era path between the
// regular-file validation and the read; production leaves it nil.
var eraKeyAfterOpenHook func()

func readEraKeyFromHandle(f *os.File, era uint64, vaultKey []byte) ([]byte, error) {
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, storeErr("cannot read era file")
	}
	if len(data) < 12 {
		return nil, storeErr("corrupt era file")
	}
	nonce := data[:12]
	ct := data[12:]
	block, err := aes.NewCipher(vaultKey)
	if err != nil {
		return nil, storeErr("decryption failed")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, storeErr("decryption failed")
	}
	key, err := gcm.Open(nil, nonce, ct, Uint64BE(era))
	if err != nil {
		return nil, storeErr("decryption failed")
	}
	if len(key) != 32 {
		return nil, storeErr("decrypted key has invalid length")
	}
	return key, nil
}

func (s *EpochStore) readEraKey(era uint64, vaultKey []byte) ([]byte, error) {
	filePath := eraFilePath(s.Root, era)
	f, _, err := OpenRegularFile(filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, storeErr("unknown era")
		}
		if _, ok := err.(*StoreError); ok {
			return nil, err
		}
		return nil, storeErr("cannot read era file")
	}
	defer f.Close()
	if eraKeyAfterOpenHook != nil {
		eraKeyAfterOpenHook()
	}
	return readEraKeyFromHandle(f, era, vaultKey)
}

// Prune destroys eras older than current-window.
func (s *EpochStore) Prune(current int64, vaultKey []byte) ([]uint64, error) {
	if current < 0 {
		return nil, storeErr("invalid current value")
	}
	if err := checkVaultKey(vaultKey); err != nil {
		return nil, err
	}
	threshold := int64(current) - int64(s.Window)
	if threshold <= 1 {
		return []uint64{}, nil
	}
	var out []uint64
	err := WithStoreLock(s.Root, func() error {
		if err := s.loadIndex(); err != nil {
			return err
		}
		eras, err := s.erasLocked()
		if err != nil {
			return err
		}
		candidates := map[uint64]bool{}
		for _, era := range eras {
			if int64(era) < threshold {
				candidates[era] = true
			}
		}
		for era := range s.pending {
			if int64(era) < threshold {
				candidates[era] = true
			}
		}
		list := make([]uint64, 0, len(candidates))
		for era := range candidates {
			list = append(list, era)
		}
		sort.Slice(list, func(i, j int) bool { return list[i] < list[j] })
		if len(list) == 0 {
			out = []uint64{}
			return nil
		}
		out, err = s.destroyLocked(list, vaultKey)
		return err
	})
	return out, err
}

func (s *EpochStore) erasLocked() ([]uint64, error) {
	entries, err := os.ReadDir(s.Root)
	if err != nil {
		return nil, storeErr("cannot read store root")
	}
	var out []uint64
	for _, ent := range entries {
		name := ent.Name()
		if name == EpochIndexName {
			continue
		}
		if len(name) < 12 || len(name) > 20 || strings.Trim(name, "0123456789") != "" {
			continue
		}
		era, err := strconv.ParseUint(name, 10, 64)
		if err != nil || era == 0 || name != fmt.Sprintf("%012d", era) {
			continue
		}
		if !s.destroyed[era] && !s.pending[era] {
			out = append(out, era)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

func (s *EpochStore) destroyLocked(eras []uint64, vaultKey []byte) ([]uint64, error) {
	for _, era := range eras {
		if s.pending[era] {
			proof, ok := s.pendingProof[era]
			if !ok || proof == "" {
				return nil, storeErr("pending era has no completion proof")
			}
			if !constantTimeStringEqual(proof, pendingProof(vaultKey, era)) {
				return nil, storeErr("invalid pending completion proof")
			}
		} else {
			if _, err := s.getLocked(era, vaultKey, nil); err != nil {
				return nil, err
			}
		}
	}
	destroyedNow := make([]uint64, 0)
	for _, era := range eras {
		filePath := eraFilePath(s.Root, era)
		if !s.pending[era] {
			s.pending[era] = true
			s.pendingProof[era] = pendingProof(vaultKey, era)
			if err := s.saveIndex(); err != nil {
				delete(s.pending, era)
				delete(s.pendingProof, era)
				return nil, err
			}
		}
		if _, err := os.Lstat(filePath); err == nil {
			f, _, err := OpenRegularFile(filePath)
			if err != nil {
				return nil, storeErr("failed to delete era file")
			}
			info, _ := f.Stat()
			size := info.Size()
			zeros := make([]byte, size)
			off := int64(0)
			for off < size {
				n, werr := f.WriteAt(zeros[off:], off)
				if werr != nil || n <= 0 {
					_ = f.Close()
					return nil, storeErr("zero-progress write while destroying era data")
				}
				off += int64(n)
			}
			_ = f.Sync()
			_ = f.Close()
			if err := os.Remove(filePath); err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, storeErr("failed to delete era file")
			}
		}
		s.destroyed[era] = true
		delete(s.pending, era)
		delete(s.pendingProof, era)
		if err := s.saveIndex(); err != nil {
			delete(s.destroyed, era)
			s.pending[era] = true
			s.pendingProof[era] = pendingProof(vaultKey, era)
			return nil, err
		}
		destroyedNow = append(destroyedNow, era)
	}
	sort.Slice(destroyedNow, func(i, j int) bool { return destroyedNow[i] < destroyedNow[j] })
	return destroyedNow, nil
}
