// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/chopmob-cloud/algovoi-bubble-production-go/core"
)

func loadCoreVectors(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("test", "fixtures", "core_vectors.json"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	fx, err := core.Loads(string(raw))
	if err != nil {
		t.Fatalf("parse fixture: %v", err)
	}
	return fx
}

func mustMap(t *testing.T, v any) map[string]any {
	t.Helper()
	m, ok := bpAsMap(v)
	if !ok {
		t.Fatalf("expected mapping, got %T", v)
	}
	return m
}

func mustList(t *testing.T, v any) []any {
	t.Helper()
	list, ok := bpAsList(v)
	if !ok {
		t.Fatalf("expected list, got %T", v)
	}
	return list
}

func mustString(t *testing.T, v any) string {
	t.Helper()
	s, ok := v.(string)
	if !ok {
		t.Fatalf("expected string, got %T", v)
	}
	return s
}

func mustInt(t *testing.T, v any) int {
	t.Helper()
	n, ok := bpIntFromAny(v)
	if !ok {
		t.Fatalf("expected int, got %T %v", v, v)
	}
	return n
}

func mustBool(t *testing.T, v any) bool {
	t.Helper()
	b, ok := v.(bool)
	if !ok {
		t.Fatalf("expected bool, got %T", v)
	}
	return b
}

func mustHex(t *testing.T, v any) []byte {
	t.Helper()
	out, err := core.HexToBytes(mustString(t, v))
	if err != nil {
		t.Fatalf("hex: %v", err)
	}
	return out
}

func stringsFromFixture(t *testing.T, v any) []string {
	t.Helper()
	list := mustList(t, v)
	out := make([]string, 0, len(list))
	for _, item := range list {
		out = append(out, mustString(t, item))
	}
	return out
}

func cloneJSONMap(t *testing.T, m map[string]any) map[string]any {
	t.Helper()
	encoded, err := core.Dumps(m)
	if err != nil {
		t.Fatalf("clone dumps: %v", err)
	}
	out, err := core.Loads(encoded)
	if err != nil {
		t.Fatalf("clone loads: %v", err)
	}
	return out
}

func copyMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func assertCanonEqual(t *testing.T, got, want any) {
	t.Helper()
	gotText, err := core.Dumps(got)
	if err != nil {
		t.Fatalf("dumps got: %v", err)
	}
	wantText, err := core.Dumps(want)
	if err != nil {
		t.Fatalf("dumps want: %v", err)
	}
	if gotText != wantText {
		t.Fatalf("canonical mismatch:\n got: %s\nwant: %s", gotText, wantText)
	}
}

func assertStringsEqual(t *testing.T, got, want []string) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("strings mismatch:\n got: %#v\nwant: %#v", got, want)
	}
}

func intPtr(v int) *int           { return &v }
func floatPtr(v float64) *float64 { return &v }
func stringPtr(v string) *string  { return &v }

func copyDir(t *testing.T, src, dst string) {
	t.Helper()
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatalf("read dir %s: %v", src, err)
	}
	if err := os.MkdirAll(dst, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", dst, err)
	}
	for _, entry := range entries {
		srcPath := filepath.Join(src, entry.Name())
		dstPath := filepath.Join(dst, entry.Name())
		if entry.IsDir() {
			copyDir(t, srcPath, dstPath)
			continue
		}
		data, err := os.ReadFile(srcPath)
		if err != nil {
			t.Fatalf("read %s: %v", srcPath, err)
		}
		info, err := entry.Info()
		mode := os.FileMode(0o600)
		if err == nil {
			mode = info.Mode().Perm()
		}
		if err := os.WriteFile(dstPath, data, mode); err != nil {
			t.Fatalf("write %s: %v", dstPath, err)
		}
	}
}

func trySymlink(target, link string) bool {
	if err := os.Symlink(target, link); err != nil {
		return false
	}
	return true
}
