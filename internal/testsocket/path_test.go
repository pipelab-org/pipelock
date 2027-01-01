// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package testsocket

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type fakeFatalError struct {
	msg string
}

type fakeTB struct {
	testing.TB
	cleanups []func()
}

func (f *fakeTB) Helper() {}

func (f *fakeTB) Cleanup(fn func()) {
	f.cleanups = append(f.cleanups, fn)
}

func (f *fakeTB) runCleanups() {
	for i := len(f.cleanups) - 1; i >= 0; i-- {
		f.cleanups[i]()
	}
}

func (f *fakeTB) Fatalf(format string, args ...any) {
	panic(fakeFatalError{msg: fmt.Sprintf(format, args...)})
}

func expectFatal(t *testing.T, fn func(testing.TB), wantSubstr string) {
	t.Helper()
	ftb := &fakeTB{TB: t}
	defer ftb.runCleanups()
	var got string
	var panicked bool
	func() {
		defer func() {
			if r := recover(); r != nil {
				if fe, ok := r.(fakeFatalError); ok {
					panicked = true
					got = fe.msg
					return
				}
				panic(r)
			}
		}()
		fn(ftb)
	}()
	if !panicked {
		t.Fatalf("expected Fatalf containing %q, but function succeeded", wantSubstr)
	}
	if !strings.Contains(got, wantSubstr) {
		t.Fatalf("Fatalf = %q, want substring %q", got, wantSubstr)
	}
}

func TestDirAndPathHonorThresholdBoundary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX TMPDIR threshold test")
	}

	// Build a unique directory whose exact path length equals maxTempDirLen (24 bytes).
	root, err := os.MkdirTemp("/tmp", "ts")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	padLen := maxTempDirLen - len(root) - 1
	if padLen < 1 {
		t.Fatalf("unexpected temp root length %d for %q", len(root), root)
	}
	atLimit := filepath.Join(root, strings.Repeat("a", padLen))
	overLimit := filepath.Join(root, strings.Repeat("b", padLen+1))
	for _, d := range []string{atLimit, overLimit} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if len(atLimit) != maxTempDirLen || len(overLimit) != maxTempDirLen+1 {
		t.Fatalf("lengths = %d/%d, want %d/%d", len(atLimit), len(overLimit), maxTempDirLen, maxTempDirLen+1)
	}

	// Exactly at maxTempDirLen: honor TMPDIR and verify cleanup removes it.
	t.Setenv("TMPDIR", atLimit)
	var createdDir string
	t.Run("at-limit", func(t *testing.T) {
		p := Path(t, "test.sock")
		createdDir = filepath.Dir(p)
		if !strings.HasPrefix(createdDir, atLimit+string(os.PathSeparator)) {
			t.Fatalf("dir = %q, want under TMPDIR at limit %q", createdDir, atLimit)
		}
		info, err := os.Stat(createdDir)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o700 {
			t.Fatalf("dir mode = %o, want 0700", info.Mode().Perm())
		}
	})
	if _, err := os.Stat(createdDir); !os.IsNotExist(err) {
		t.Fatalf("cleanup did not remove %q: %v", createdDir, err)
	}

	// One byte above maxTempDirLen: fall back to /tmp.
	t.Setenv("TMPDIR", overLimit)
	p := Path(t, "over.sock")
	if strings.HasPrefix(p, overLimit) {
		t.Fatalf("path %q unexpectedly stayed under over-limit TMPDIR %q", p, overLimit)
	}
	if len(p) > pathBudget {
		t.Fatalf("path length %d exceeds budget %d: %q", len(p), pathBudget, p)
	}
}

func TestPathFallsBackToShortDirUnderLongTMPDIRAndBindsUnixSocket(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX TMPDIR fallback test")
	}
	root, err := os.MkdirTemp("/tmp", "plk-long-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	longBase := filepath.Join(root, strings.Repeat("a", 75))
	if err := os.MkdirAll(longBase, 0o700); err != nil {
		t.Fatal(err)
	}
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

func TestPathEnforcesNameValidationAndBudget(t *testing.T) {
	for _, bad := range []string{"", ".", "..", "../leak.sock", "sub/a.sock", `sub\a.sock`, "/tmp/abs.sock"} {
		expectFatal(t, func(tb testing.TB) {
			Path(tb, bad)
		}, "invalid socket test name")
	}
	expectFatal(t, func(tb testing.TB) {
		Path(tb, strings.Repeat("x", pathBudget)+".sock")
	}, "exceeds")
}

func TestEnsureShortTempDirShortensLongTMPDIRAndRestores(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX TMPDIR test")
	}
	root, err := os.MkdirTemp("/tmp", "plk-env-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	longBase := filepath.Join(root, strings.Repeat("z", 75))
	if err := os.MkdirAll(longBase, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", longBase)
	t.Setenv("GOTMPDIR", longBase)

	cleanup, err := EnsureShortTempDir()
	if err != nil {
		t.Fatalf("EnsureShortTempDir: %v", err)
	}
	shortDir := os.Getenv("TMPDIR")
	if len(shortDir) > maxTempDirLen {
		cleanup()
		t.Fatalf("shortened TMPDIR %q length %d > %d", shortDir, len(shortDir), maxTempDirLen)
	}
	if _, ok := os.LookupEnv("GOTMPDIR"); ok {
		cleanup()
		t.Fatal("expected GOTMPDIR to be unset while short TMPDIR is active")
	}
	cleanup()
	if got := os.Getenv("TMPDIR"); got != longBase {
		t.Fatalf("TMPDIR after cleanup = %q, want %q", got, longBase)
	}
	if got := os.Getenv("GOTMPDIR"); got != longBase {
		t.Fatalf("GOTMPDIR after cleanup = %q, want %q", got, longBase)
	}
	if _, err := os.Stat(shortDir); !os.IsNotExist(err) {
		t.Fatalf("short TMPDIR %q not removed on cleanup: %v", shortDir, err)
	}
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
