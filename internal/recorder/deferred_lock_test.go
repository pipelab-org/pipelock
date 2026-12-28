// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package recorder

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLockDeferredJournal(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "deferred-actions.jsonl")
	if file, _, err := LockDeferredJournal(path, false); err != nil || file != nil {
		t.Fatalf("missing recovery journal: file=%v err=%v", file, err)
	}
	if _, _, err := LockDeferredJournal(dir, true); err == nil {
		t.Fatal("accepted a directory")
	}
	file, _, err := LockDeferredJournal(path, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	// Windows locks must leave the actual journal bytes accessible.
	if err := os.WriteFile(filepath.Clean(path), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A read-only inspection must still contend with the live owner.
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o600) })
	if competing, _, err := LockDeferredJournal(path, false); err == nil || !strings.Contains(err.Error(), "another proxy") {
		if competing != nil {
			_ = competing.Close()
		}
		t.Fatalf("recovery must refuse a journal with a live owner: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	reader, _, err := LockDeferredJournal(path, false)
	if err != nil || reader == nil {
		t.Fatalf("recovery after owner exit: file=%v err=%v", reader, err)
	}
	defer func() { _ = reader.Close() }()
	if got, err := os.ReadFile(filepath.Clean(path)); err != nil || string(got) != "{}\n" {
		t.Fatalf("changed journal: %q, %v", got, err)
	}
}
