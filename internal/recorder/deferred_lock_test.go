// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package recorder

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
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

func TestLockDeferredJournalReadOnlyInspection(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux NFS requires a writable handle for an exclusive lock")
	}
	path := filepath.Join(t.TempDir(), "deferred-actions.jsonl")
	writer, err := os.OpenFile(filepath.Clean(path), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Close() }()
	if err := writer.Chmod(0o400); err != nil {
		t.Fatal(err)
	}

	// Two read-only inspections can coexist, but neither may race a writer.
	for range 2 {
		reader, readOnly, err := LockDeferredJournal(path, false)
		if err != nil || reader == nil {
			t.Fatalf("inspect journal: file=%v err=%v", reader, err)
		}
		defer func() { _ = reader.Close() }()
		if !readOnly {
			t.Skip("test user can write read-only files")
		}
		if err := lockEvidenceAppend(writer); !errors.Is(err, errAppendLockBusy) {
			t.Fatalf("expected writer exclusion during inspection, got %v", err)
		}
	}
}
