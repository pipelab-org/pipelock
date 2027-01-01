// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package testsocket creates private test fixtures for Unix socket paths.
package testsocket

import (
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

// maxTempDirLen keeps short host/supervisor TMPDIR directories (such as
// /tmp/t3g-XXXXXX) in use while falling back to /tmp when TMPDIR is too deep
// to leave headroom for directory and socket filenames under pathBudget.
const maxTempDirLen = 40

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
	if filepath.Dir(path) != dir {
		t.Fatalf("socket test path escapes directory: %q", path)
	}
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
