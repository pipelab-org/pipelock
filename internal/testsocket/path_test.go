// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package testsocket

import (
	"errors"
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

	// Pin literal 24-byte limit (24 kept, 25 and 40 shortened) so mutating
	// maxTempDirLen up or down cannot pass vacuously.
	const literalLimit = 24
	root, err := os.MkdirTemp("/tmp", "ts")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	padLen := literalLimit - len(root) - 1
	if padLen < 1 {
		t.Fatalf("unexpected temp root length %d for %q", len(root), root)
	}
	atLimit := filepath.Join(root, strings.Repeat("a", padLen))
	overLimit := filepath.Join(root, strings.Repeat("b", padLen+1))
	fortyBytes := filepath.Join(root, strings.Repeat("c", 40-len(root)-1))
	for _, d := range []string{atLimit, overLimit, fortyBytes} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if len(atLimit) != 24 || len(overLimit) != 25 || len(fortyBytes) != 40 {
		t.Fatalf("lengths = %d/%d/%d, want 24/25/40", len(atLimit), len(overLimit), len(fortyBytes))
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

	// One byte above 24 and a literal 40-byte TMPDIR: both fall back to /tmp.
	for _, over := range []string{overLimit, fortyBytes} {
		t.Setenv("TMPDIR", over)
		p := Path(t, "over.sock")
		if strings.HasPrefix(p, over) {
			t.Fatalf("path %q unexpectedly stayed under over-limit TMPDIR %q", p, over)
		}
		if len(p) > pathBudget {
			t.Fatalf("path length %d exceeds budget %d: %q", len(p), pathBudget, p)
		}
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

	if runtime.GOOS != "windows" {
		f, err := os.CreateTemp("/tmp", "ts")
		if err != nil {
			t.Fatal(err)
		}
		filePath := f.Name()
		_ = f.Close()
		t.Cleanup(func() { _ = os.Remove(filePath) })
		if len(filePath) > maxTempDirLen {
			t.Fatalf("regular file path %q length %d > %d", filePath, len(filePath), maxTempDirLen)
		}
		t.Setenv("TMPDIR", filePath)
		expectFatal(t, func(tb testing.TB) {
			Dir(tb)
		}, "create socket test directory")
	}
}

func TestTmpFallbackPinsEffectiveGroupAndCleansUpOnChownError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX /tmp group ownership test")
	}
	root, err := os.MkdirTemp("/tmp", "plk-gid-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	longBase := filepath.Join(root, strings.Repeat("g", 75))
	if err := os.MkdirAll(longBase, 0o700); err != nil {
		t.Fatal(err)
	}

	origChown := chownDir
	t.Cleanup(func() { chownDir = origChown })

	t.Run("EnsureShortTempDir pins egid", func(t *testing.T) {
		var gotPath string
		var gotUID, gotGID int
		chownDir = func(name string, uid, gid int) error {
			gotPath, gotUID, gotGID = name, uid, gid
			return origChown(name, uid, gid)
		}
		t.Setenv(shortTempDirMarkerEnv, "")
		t.Setenv("TMPDIR", longBase)
		cleanup, err := EnsureShortTempDir()
		if err != nil {
			t.Fatalf("EnsureShortTempDir: %v", err)
		}
		shortDir := os.Getenv("TMPDIR")
		cleanup()
		if gotPath != shortDir || gotUID != -1 || gotGID != os.Getegid() {
			t.Fatalf("chownDir(%q, %d, %d), want (%q, -1, %d)", gotPath, gotUID, gotGID, shortDir, os.Getegid())
		}
	})

	t.Run("EnsureShortTempDir cleans up on chown error", func(t *testing.T) {
		var createdDir string
		chownDir = func(name string, uid, gid int) error {
			createdDir = name
			return errors.New("simulated chown failure")
		}
		t.Setenv(shortTempDirMarkerEnv, "")
		t.Setenv("TMPDIR", longBase)
		t.Setenv("GOTMPDIR", longBase)
		_, err := EnsureShortTempDir()
		if err == nil || !strings.Contains(err.Error(), "set short test TMPDIR group") {
			t.Fatalf("EnsureShortTempDir err = %v, want group error", err)
		}
		if createdDir == "" {
			t.Fatal("expected chownDir to be called")
		}
		if _, statErr := os.Stat(createdDir); !os.IsNotExist(statErr) {
			t.Fatalf("failed short TMPDIR %q was not removed: %v", createdDir, statErr)
		}
		if got := os.Getenv("TMPDIR"); got != longBase {
			t.Fatalf("TMPDIR changed on failure: got %q, want %q", got, longBase)
		}
		if got := os.Getenv("GOTMPDIR"); got != longBase {
			t.Fatalf("GOTMPDIR changed on failure: got %q, want %q", got, longBase)
		}
		if got := os.Getenv(shortTempDirMarkerEnv); got != "" {
			t.Fatalf("%s set on failure: %q", shortTempDirMarkerEnv, got)
		}
	})

	t.Run("Dir pins egid and cleans up on chown error", func(t *testing.T) {
		var gotPath string
		var gotUID, gotGID int
		chownDir = func(name string, uid, gid int) error {
			gotPath, gotUID, gotGID = name, uid, gid
			return origChown(name, uid, gid)
		}
		t.Setenv("TMPDIR", longBase)
		dir := Dir(t)
		if gotPath != dir || gotUID != -1 || gotGID != os.Getegid() {
			t.Fatalf("chownDir(%q, %d, %d), want (%q, -1, %d)", gotPath, gotUID, gotGID, dir, os.Getegid())
		}

		var failedDir string
		chownDir = func(name string, uid, gid int) error {
			failedDir = name
			return errors.New("simulated dir chown failure")
		}
		expectFatal(t, func(tb testing.TB) {
			Dir(tb)
		}, "set socket test directory group")
		if failedDir == "" {
			t.Fatal("expected chownDir to be called on Dir failure path")
		}
		if _, statErr := os.Stat(failedDir); !os.IsNotExist(statErr) {
			t.Fatalf("failed socket dir %q was not removed: %v", failedDir, statErr)
		}
	})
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
	t.Setenv(shortTempDirMarkerEnv, "")
	t.Setenv("TMPDIR", longBase)
	t.Setenv("GOTMPDIR", longBase)

	cleanup, err := EnsureShortTempDir()
	if err != nil {
		t.Fatalf("EnsureShortTempDir: %v", err)
	}
	shortDir := os.Getenv("TMPDIR")
	if len(shortDir) > 24 {
		cleanup()
		t.Fatalf("shortened TMPDIR %q length %d > 24", shortDir, len(shortDir))
	}
	if got := os.Getenv(shortTempDirMarkerEnv); got != "1" {
		cleanup()
		t.Fatalf("%s = %q, want 1", shortTempDirMarkerEnv, got)
	}
	if _, ok := os.LookupEnv("GOTMPDIR"); ok {
		cleanup()
		t.Fatal("expected GOTMPDIR to be unset while short TMPDIR is active")
	}

	// Re-exec'd children inherit shortTempDirMarkerEnv and must keep whatever
	// TMPDIR their parent test explicitly assigned (e.g. Landlock workspace).
	childDir := filepath.Join(root, strings.Repeat("c", 60))
	if err := os.MkdirAll(childDir, 0o700); err != nil {
		cleanup()
		t.Fatal(err)
	}
	if err := os.Setenv("TMPDIR", childDir); err != nil {
		cleanup()
		t.Fatal(err)
	}
	childCleanup, err := EnsureShortTempDir()
	if err != nil {
		cleanup()
		t.Fatalf("nested EnsureShortTempDir: %v", err)
	}
	if got := os.Getenv("TMPDIR"); got != childDir {
		childCleanup()
		cleanup()
		t.Fatalf("nested EnsureShortTempDir overrode child TMPDIR: got %q, want %q", got, childDir)
	}
	childCleanup()

	cleanup()
	if got := os.Getenv("TMPDIR"); got != longBase {
		t.Fatalf("TMPDIR after cleanup = %q, want %q", got, longBase)
	}
	if got := os.Getenv("GOTMPDIR"); got != longBase {
		t.Fatalf("GOTMPDIR after cleanup = %q, want %q", got, longBase)
	}
	if got := os.Getenv(shortTempDirMarkerEnv); got != "" {
		t.Fatalf("%s after cleanup = %q, want empty", shortTempDirMarkerEnv, got)
	}
	if _, err := os.Stat(shortDir); !os.IsNotExist(err) {
		t.Fatalf("short TMPDIR %q not removed on cleanup: %v", shortDir, err)
	}
}

func TestEnsureShortTempDirSetsMarkerOnShortTMPDIRAndUnsetsLongGOTMPDIR(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX TMPDIR test")
	}
	root, err := os.MkdirTemp("/tmp", "plk-gt-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	longGoTmp := filepath.Join(root, strings.Repeat("g", 60))
	if err := os.MkdirAll(longGoTmp, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv(shortTempDirMarkerEnv, "")
	t.Setenv("TMPDIR", "/tmp")
	t.Setenv("GOTMPDIR", longGoTmp)

	cleanup, err := EnsureShortTempDir()
	if err != nil {
		t.Fatalf("EnsureShortTempDir: %v", err)
	}
	if got := os.Getenv("TMPDIR"); got != "/tmp" {
		cleanup()
		t.Fatalf("TMPDIR = %q, want /tmp", got)
	}
	if got := os.Getenv(shortTempDirMarkerEnv); got != "1" {
		cleanup()
		t.Fatalf("%s = %q, want 1", shortTempDirMarkerEnv, got)
	}
	if _, ok := os.LookupEnv("GOTMPDIR"); ok {
		cleanup()
		t.Fatal("expected long GOTMPDIR to be unset even when TMPDIR is short")
	}
	cleanup()
	if got := os.Getenv("GOTMPDIR"); got != longGoTmp {
		t.Fatalf("GOTMPDIR after cleanup = %q, want %q", got, longGoTmp)
	}
	if got := os.Getenv(shortTempDirMarkerEnv); got != "" {
		t.Fatalf("%s after cleanup = %q, want empty", shortTempDirMarkerEnv, got)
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
