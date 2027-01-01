// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package testsocket creates private test fixtures for Unix socket paths.
package testsocket

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// pathBudget keeps Unix domain socket paths below the Linux (108-byte) and
// macOS (104-byte) sun_path limits, leaving room for the NUL terminator and
// abstract-address prefixes.
const pathBudget = 100

// maxTempDirLen keeps short host/supervisor TMPDIR directories (such as /tmp
// or /tmp/t3g-XXXXXX) in use while falling back to /tmp when TMPDIR is too
// deep to leave headroom for test subdirectories and socket filenames under
// pathBudget (including production-created control sockets under os.TempDir()).
const maxTempDirLen = 24

// shortTempDirMarkerEnv is set by EnsureShortTempDir in the parent test process
// so re-executed helper subprocesses that inherit the process environment keep
// whatever TMPDIR their parent test configured (such as a Landlock-writable
// workspace).
const shortTempDirMarkerEnv = "PIPELOCK_TESTSOCKET_SHORT_TMPDIR"

// chownDir is overridden in tests to verify group-pinning calls and error cleanup.
var chownDir = os.Chown

// EnsureShortTempDir pins TMPDIR to a private 0700 directory under /tmp when
// the process's current os.TempDir() exceeds maxTempDirLen on Unix, and unsets
// GOTMPDIR when either TMPDIR or GOTMPDIR exceeds maxTempDirLen. It sets an
// inherited environment marker so re-executed test helper children that inherit
// the process environment do not override a TMPDIR chosen for them by a parent
// test.
//
// Callers invoke this from TestMain before m.Run() and always invoke cleanup()
// before os.Exit.
func EnsureShortTempDir() (cleanup func(), err error) {
	if runtime.GOOS == "windows" || os.Getenv(shortTempDirMarkerEnv) != "" {
		return func() {}, nil
	}
	priorMarker, hadMarker := os.LookupEnv(shortTempDirMarkerEnv)
	priorTmp, hadTmp := os.LookupEnv("TMPDIR")
	priorGoTmp, hadGoTmp := os.LookupEnv("GOTMPDIR")

	needShortTmp := len(os.TempDir()) > maxTempDirLen
	needUnsetGoTmp := needShortTmp || len(priorGoTmp) > maxTempDirLen

	var dir string
	if needShortTmp {
		dir, err = os.MkdirTemp("/tmp", "plk-t-")
		if err != nil {
			return func() {}, fmt.Errorf("create short test TMPDIR: %w", err)
		}
		// BSD/macOS inherits the parent directory's group (/tmp is wheel),
		// unlike per-user TMPDIR (/var/folders), which breaks GID assertions.
		if err := chownDir(dir, -1, os.Getegid()); err != nil {
			_ = os.RemoveAll(dir)
			return func() {}, fmt.Errorf("set short test TMPDIR group: %w", err)
		}
	}

	restore := func() {
		if hadMarker {
			_ = os.Setenv(shortTempDirMarkerEnv, priorMarker)
		} else {
			_ = os.Unsetenv(shortTempDirMarkerEnv)
		}
		if hadTmp {
			_ = os.Setenv("TMPDIR", priorTmp)
		} else {
			_ = os.Unsetenv("TMPDIR")
		}
		if hadGoTmp {
			_ = os.Setenv("GOTMPDIR", priorGoTmp)
		} else {
			_ = os.Unsetenv("GOTMPDIR")
		}
		if dir != "" {
			_ = os.RemoveAll(dir)
		}
	}

	if err := os.Setenv(shortTempDirMarkerEnv, "1"); err != nil {
		restore()
		return func() {}, fmt.Errorf("set short test TMPDIR marker: %w", err)
	}
	if needShortTmp {
		if err := os.Setenv("TMPDIR", dir); err != nil {
			restore()
			return func() {}, fmt.Errorf("set short test TMPDIR: %w", err)
		}
	}
	if needUnsetGoTmp {
		if err := os.Unsetenv("GOTMPDIR"); err != nil {
			restore()
			return func() {}, fmt.Errorf("unset GOTMPDIR: %w", err)
		}
	}
	return restore, nil
}

// Dir returns a private 0700 directory with a short path removed after the test.
func Dir(t testing.TB) string {
	t.Helper()
	base := "/tmp"
	if runtime.GOOS == "windows" || len(os.TempDir()) <= maxTempDirLen {
		base = ""
	}
	dir, err := os.MkdirTemp(base, "plk-sock-")
	if err != nil {
		t.Fatalf("create socket test directory: %v", err)
	}
	if base == "/tmp" {
		// BSD/macOS inherits the parent directory's group (/tmp is wheel).
		if err := chownDir(dir, -1, os.Getegid()); err != nil {
			_ = os.RemoveAll(dir)
			t.Fatalf("set socket test directory group: %v", err)
		}
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// Path returns a socket path inside a private directory removed after the test.
// name must be a single clean filename component without path separators.
func Path(t testing.TB, name string) string {
	t.Helper()
	if err := validateSocketName(name); err != nil {
		t.Fatalf("invalid socket test name %q: %v", name, err)
	}
	dir := Dir(t)
	path := filepath.Join(dir, name)
	if len(path) > pathBudget {
		t.Fatalf("socket test path exceeds %d bytes: %q", pathBudget, path)
	}
	return path
}

func validateSocketName(name string) error {
	if name == "" || name == "." || name == ".." || filepath.IsAbs(name) ||
		strings.ContainsAny(name, `/\`) || filepath.Base(name) != name {
		return os.ErrInvalid
	}
	return nil
}
