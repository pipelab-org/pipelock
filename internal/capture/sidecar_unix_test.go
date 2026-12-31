// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package capture

import (
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// A directory symlink before ".." makes filepath.Clean name a different file
// than the kernel opens. A failed write has to delete the file it created.
func TestWriteNewSidecarFailureRemovesOnlyTheCreatedFile(t *testing.T) {
	dir := t.TempDir()
	for _, sub := range []string{"a", filepath.Join("b", "sub")} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(dir, "b", "sub"), filepath.Join(dir, "a", "link")); err != nil {
		t.Skipf("symlinks unsupported here: %v", err)
	}
	precious := filepath.Join(dir, "b", "sidecar.enc")
	if err := os.WriteFile(precious, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	sep := string(filepath.Separator)
	winding := filepath.Join(dir, "a", "link") + sep + ".." + sep + "sidecar.enc"
	created := filepath.Join(dir, "a", "sidecar.enc")

	signal.Ignore(unix.SIGXFSZ)
	t.Cleanup(func() { signal.Reset(unix.SIGXFSZ) })
	var old unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}
	if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &unix.Rlimit{Cur: 0, Max: old.Max}); err != nil {
		t.Skipf("cannot set file size limit: %v", err)
	}
	t.Cleanup(func() {
		if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &old); err != nil {
			t.Errorf("restore file size limit: %v", err)
		}
	})

	err := writeNewSidecar(winding, []byte("ciphertext"), 0o600)
	if err == nil {
		t.Fatal("write succeeded with a zero file size limit")
	}
	data, readErr := os.ReadFile(filepath.Clean(precious))
	if readErr != nil || string(data) != "keep" {
		t.Fatalf("kernel spelling = %q, %v; a failed write must not delete it", data, readErr)
	}
	if _, statErr := os.Stat(created); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("created sidecar stat = %v, want removed", statErr)
	}
}
