// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/chopmob-cloud/algovoi-bubble-production-go/core"
)

// KeyStoreSchema is the key file schema identifier.
const KeyStoreSchema = "bubble-production-key-v1"

// ProjectRoot is the repository root containing this package, with symlinks
// in the source path resolved so the project-tree guard compares real paths.
var ProjectRoot = func() string {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		cwd, err := os.Getwd()
		if err != nil {
			return "."
		}
		return ksRealResolve(cwd)
	}
	return ksRealResolve(filepath.Dir(file))
}()

// KeyStoreError reports a key-store refusal.
type KeyStoreError struct{ Message string }

func (e *KeyStoreError) Error() string { return e.Message }

func ksRealResolve(target string) string {
	current, err := filepath.Abs(target)
	if err != nil {
		current = target
	}
	tail := make([]string, 0)
	for {
		if real, err := filepath.EvalSymlinks(current); err == nil {
			if len(tail) == 0 {
				return real
			}
			parts := make([]string, 0, len(tail)+1)
			parts = append(parts, real)
			for i := len(tail) - 1; i >= 0; i-- {
				parts = append(parts, tail[i])
			}
			return filepath.Join(parts...)
		}
		parent := filepath.Dir(current)
		if parent == current {
			abs, err := filepath.Abs(target)
			if err != nil {
				return target
			}
			return abs
		}
		tail = append(tail, filepath.Base(current))
		current = parent
	}
}

func ksIsInsideProject(target string) bool {
	resolved := ksRealResolve(target)
	cwd, err := os.Getwd()
	if err != nil {
		cwd = ProjectRoot
	}
	roots := []string{ksRealResolve(ProjectRoot), ksRealResolve(cwd)}
	for _, root := range roots {
		rel, err := filepath.Rel(root, resolved)
		if err != nil {
			continue
		}
		parentTraversal := rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator))
		if rel == "" || (!parentTraversal && !filepath.IsAbs(rel)) {
			return true
		}
	}
	return false
}

func ksIsSymlink(target string) bool {
	info, err := os.Lstat(target)
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeSymlink != 0
}

func ksExists(target string) bool {
	_, err := os.Lstat(target)
	return err == nil
}

// KeyRepr returns the redacted key pair representation.
func KeyRepr(_ *HybridKeyPair) string {
	return "<hybrid key pair: private material hidden>"
}

// SaveHybridKeypair writes an owner-only key file outside the project tree.
func SaveHybridKeypair(keypair any, filePath string) error {
	kp, ok := keypair.(*HybridKeyPair)
	if !ok || kp == nil || kp.public == nil {
		return &KeyStoreError{Message: "keypair must be a HybridKeyPair"}
	}
	target, err := filepath.Abs(filePath)
	if err != nil {
		target = filePath
	}
	if ksIsSymlink(target) || ksIsInsideProject(target) {
		return &KeyStoreError{Message: "key file must be outside the project tree and not a symlink"}
	}
	if ksExists(target) {
		return &KeyStoreError{Message: "refusing to overwrite existing key file"}
	}
	payload := fmt.Sprintf(
		`{"classical_seed":"%s","pqc_seed":"%s","schema":"%s"}`,
		core.BytesToHex(kp.ClassicalKey.PrivateBytesRaw()),
		core.BytesToHex(kp.PQCKey.PrivateBytesRaw()),
		KeyStoreSchema,
	)
	data := []byte(payload + "\n")
	f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return &KeyStoreError{Message: "cannot create owner-only key file"}
	}
	writeErr := func() error {
		offset := 0
		for offset < len(data) {
			written, werr := f.Write(data[offset:])
			if werr != nil {
				return &KeyStoreError{Message: "cannot write key file"}
			}
			if written <= 0 {
				return &KeyStoreError{Message: "short key file write"}
			}
			offset += written
		}
		if serr := f.Sync(); serr != nil {
			return &KeyStoreError{Message: "cannot write key file"}
		}
		return nil
	}()
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return &KeyStoreError{Message: "cannot write key file"}
	}
	return nil
}

// LoadHybridKeypair reads and validates an owner-only key file.
func LoadHybridKeypair(filePath string) (*HybridKeyPair, error) {
	target, err := filepath.Abs(filePath)
	if err != nil {
		target = filePath
	}
	if ksIsSymlink(target) || ksIsInsideProject(target) {
		return nil, &KeyStoreError{Message: "key file must be outside the project tree and not a symlink"}
	}
	f, err := ksOpenReadOnly(target)
	if err != nil {
		return nil, &KeyStoreError{Message: "key file is missing or unsafe"}
	}
	info, statErr := f.Stat()
	if statErr != nil {
		_ = f.Close()
		return nil, &KeyStoreError{Message: "key file is unreadable or malformed"}
	}
	if !info.Mode().IsRegular() || !ksSingleLink(info) {
		_ = f.Close()
		return nil, &KeyStoreError{Message: "key file must be a regular single-link file"}
	}
	if !ksOwnerOnly(info) {
		_ = f.Close()
		return nil, &KeyStoreError{Message: "key file must be owner-only (0600)"}
	}
	chunks := make([][]byte, 0)
	total := 0
	buf := make([]byte, 65536)
	for {
		n, rerr := f.Read(buf)
		if n > 0 {
			total += n
			if total > 65536 {
				_ = f.Close()
				return nil, &KeyStoreError{Message: "key file is too large"}
			}
			chunks = append(chunks, append([]byte(nil), buf[:n]...))
		}
		if rerr != nil {
			if rerr == io.EOF {
				break
			}
			_ = f.Close()
			return nil, &KeyStoreError{Message: "key file is unreadable or malformed"}
		}
	}
	_ = f.Close()
	raw := make([]byte, 0, total)
	for _, chunk := range chunks {
		raw = append(raw, chunk...)
	}
	var data any
	if err := json.Unmarshal(raw, &data); err != nil {
		return nil, &KeyStoreError{Message: "key file is unreadable or malformed"}
	}
	record, ok := data.(map[string]any)
	if !ok || record == nil || len(record) != 3 {
		return nil, &KeyStoreError{Message: "key file has unexpected fields"}
	}
	if _, ok := record["schema"]; !ok {
		return nil, &KeyStoreError{Message: "key file has unexpected fields"}
	}
	if _, ok := record["classical_seed"]; !ok {
		return nil, &KeyStoreError{Message: "key file has unexpected fields"}
	}
	if _, ok := record["pqc_seed"]; !ok {
		return nil, &KeyStoreError{Message: "key file has unexpected fields"}
	}
	schemaVal, ok := record["schema"].(string)
	if !ok || schemaVal != KeyStoreSchema {
		return nil, &KeyStoreError{Message: "key file schema is not supported"}
	}
	classicalText, okClassical := record["classical_seed"].(string)
	pqcText, okPQC := record["pqc_seed"].(string)
	if !okClassical || !okPQC {
		return nil, &KeyStoreError{Message: "key seeds must be hex"}
	}
	classical, err := core.HexToBytes(classicalText)
	if err != nil {
		return nil, &KeyStoreError{Message: "key seeds must be hex"}
	}
	pqc, err := core.HexToBytes(pqcText)
	if err != nil {
		return nil, &KeyStoreError{Message: "key seeds must be hex"}
	}
	if len(classical) != 32 || len(pqc) != 32 {
		return nil, &KeyStoreError{Message: "key seeds must be 32 bytes each"}
	}
	return HybridKeyPairFromPrivateSeeds(classical, pqc)
}
