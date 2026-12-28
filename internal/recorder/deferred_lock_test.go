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
	"time"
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

	if f, err := os.OpenFile(filepath.Clean(path), os.O_RDWR, 0); err == nil {
		_ = f.Close()
		t.Skip("test user can write read-only files")
	}

	if err := lockEvidenceAppend(writer); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LockDeferredJournal(path, false); err == nil || !strings.Contains(err.Error(), "another proxy") {
		t.Fatalf("inspection ignored a live owner: %v", err)
	}
	if err := unlockEvidenceAppend(writer); err != nil {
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
			t.Fatal("expected a read-only inspection")
		}
		if err := lockEvidenceAppend(writer); !errors.Is(err, errAppendLockBusy) {
			t.Fatalf("expected writer exclusion during inspection, got %v", err)
		}
	}
}

// A sibling replaying many calls holds the lock past one wait. Its new rows
// tell it apart from an owner that is only holding calls.
func TestWaitForDeferredJournal(t *testing.T) {
	for _, tc := range []struct {
		name      string
		grow      bool
		freeAfter int
		wantWaits int
		wantErr   error
	}{
		{"idle owner", false, 8, 1, ErrAppendLockTimeout}, // must give up before 8 waits
		{"replay finishes", true, 3, 3, nil},
		{"busy owner", true, 0, maxDeferredJournalWaits, ErrAppendLockTimeout},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, err := os.OpenFile(filepath.Join(t.TempDir(), "journal"), os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			const wait = 50 * time.Millisecond
			started := time.Now()
			// Every wait calls lock first, so a growing journal always adds a row.
			err = waitForDeferredJournal(f, 0, wait, func(f *os.File) error {
				if tc.freeAfter > 0 && time.Since(started) >= time.Duration(tc.freeAfter)*wait {
					return nil
				}
				if tc.grow {
					if _, err := f.WriteString("row\n"); err != nil {
						return err
					}
				}
				return errAppendLockBusy
			})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got %v, want %v", err, tc.wantErr)
			}
			if got := time.Since(started); got < time.Duration(tc.wantWaits)*wait {
				t.Fatalf("returned after %v, want at least %d waits", got, tc.wantWaits)
			}
		})
	}
}
