// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKeyStoreProjectRootSymlinkResolved(t *testing.T) {
	base := t.TempDir()
	realRoot := filepath.Join(base, "real-project")
	if err := os.MkdirAll(filepath.Join(realRoot, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "linked-project")
	if err := os.Symlink(realRoot, link); err != nil {
		t.Skipf("symlink unavailable on this platform: %v", err)
	}
	old := ProjectRoot
	defer func() { ProjectRoot = old }()
	ProjectRoot = link

	inside := filepath.Join(realRoot, "keys", "secret.json")
	if !ksIsInsideProject(inside) {
		t.Fatalf("ksIsInsideProject(%q) = false with symlinked ProjectRoot %q", inside, link)
	}
	_, err := LoadHybridKeypair(inside)
	if err == nil || !strings.Contains(err.Error(), "outside the project tree") {
		t.Fatalf("LoadHybridKeypair inside symlinked project = %v, want project-tree refusal", err)
	}
	if ksIsInsideProject(filepath.Join(base, "outside.json")) {
		t.Fatal("ksIsInsideProject accepted a file outside the project tree")
	}
}
