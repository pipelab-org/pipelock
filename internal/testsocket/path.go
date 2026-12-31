// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package testsocket creates private test fixtures for Unix socket paths.
package testsocket

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// Path returns a socket path in a private directory removed after the test.
func Path(t testing.TB, name string) string {
	t.Helper()
	base := "/tmp"
	if runtime.GOOS == "windows" {
		base = ""
	}
	dir, err := os.MkdirTemp(base, "plk-sock-")
	if err != nil {
		t.Fatalf("create socket test directory: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	// Keep below the Linux and macOS sun_path limits, including the
	// terminator and room for callers that prefix an abstract address.
	const pathBudget = 100
	path := filepath.Join(dir, name)
	if len(path) > pathBudget {
		t.Fatalf("socket test path exceeds %d bytes: %q", pathBudget, path)
	}
	return path
}
