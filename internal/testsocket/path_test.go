// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package testsocket

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestDirAndPathHonorShortTMPDIR(t *testing.T) {
	shortBase, err := os.MkdirTemp("/tmp", "plk-s-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shortBase) })
	t.Setenv("TMPDIR", shortBase)

	var createdDir string
	t.Run("sub", func(t *testing.T) {
		p := Path(t, "test.sock")
		createdDir = filepath.Dir(p)
		if !strings.HasPrefix(createdDir, shortBase+string(os.PathSeparator)) {
			t.Fatalf("dir = %q, want under short TMPDIR %q", createdDir, shortBase)
		}
		info, err := os.Stat(createdDir)
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o700 {
			t.Fatalf("dir mode = %o, want 0700", info.Mode().Perm())
		}
		if len(p) > pathBudget {
			t.Fatalf("path length %d exceeds budget %d: %q", len(p), pathBudget, p)
		}
	})
	if _, err := os.Stat(createdDir); !os.IsNotExist(err) {
		t.Fatalf("cleanup did not remove %q: %v", createdDir, err)
	}
}

func TestPathFallsBackToShortDirUnderLongTMPDIRAndBindsUnixSocket(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX TMPDIR fallback test")
	}
	longBase := filepath.Join("/tmp", strings.Repeat("a", 85))
	if err := os.MkdirAll(longBase, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(longBase) })
	t.Setenv("TMPDIR", longBase)

	p := Path(t, "notify.sock")
	if strings.HasPrefix(p, longBase) {
		t.Fatalf("path %q unexpectedly stayed under long TMPDIR %q", p, longBase)
	}
	if len(p) > pathBudget {
		t.Fatalf("path length %d exceeds budget %d: %q", len(p), pathBudget, p)
	}
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", p)
	if err != nil {
		t.Fatalf("listen unix %q: %v", p, err)
	}
	_ = ln.Close()
}

func TestValidateSocketNameRejectsTraversalAndInvalidNames(t *testing.T) {
	for _, bad := range []string{"", ".", "..", "../leak.sock", "sub/a.sock", `sub\a.sock`, "/tmp/abs.sock"} {
		if err := validateSocketName(bad); err == nil {
			t.Errorf("validateSocketName(%q) = nil, want error", bad)
		}
	}
	for _, good := range []string{"a.sock", "notify.sock", "X99"} {
		if err := validateSocketName(good); err != nil {
			t.Errorf("validateSocketName(%q) = %v, want nil", good, err)
		}
	}
}
