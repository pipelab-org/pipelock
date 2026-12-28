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
	"testing/synctest"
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
	if competing, _, err := LockDeferredJournal(path, false); err == nil || !strings.Contains(err.Error(), "retry after recovery") || !strings.Contains(err.Error(), "flight_recorder.dir") {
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

// Test the entire wait budget without relying on wall-clock scheduling.
func TestWaitForDeferredJournal(t *testing.T) {
	const wait = defaultAppendLockWait
	for _, tc := range []struct {
		name    string
		grow    bool
		release time.Duration
		want    time.Duration
		wantErr error
	}{
		{"idle owner", false, 0, wait, ErrAppendLockTimeout},
		{"replay finishes", true, 5 * wait / 2, 5 * wait / 2, nil},
		{"busy owner", true, 0, maxDeferredJournalWaits * wait, ErrAppendLockTimeout},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, err := os.CreateTemp(t.TempDir(), "journal")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			synctest.Test(t, func(t *testing.T) {
				started := time.Now()
				err := waitForDeferredJournal(f, 0, func(f *os.File) error {
					if tc.release > 0 && time.Since(started) >= tc.release {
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
				if got := time.Since(started); got != tc.want {
					t.Fatalf("waited %v, want %v", got, tc.want)
				}
			})
		})
	}
}

func TestLockDeferredJournalSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "retained")
	path := filepath.Join(dir, "deferred-actions.jsonl")
	if err := os.Symlink(target, path); err != nil {
		t.Skipf("cannot create test symlink: %v", err)
	}
	for _, exists := range []bool{false, true} {
		if exists {
			if err := os.WriteFile(target, []byte("saved"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		for _, create := range []bool{false, true} {
			file, _, err := LockDeferredJournal(path, create)
			if file != nil {
				_ = file.Close()
			}
			if err == nil || !strings.Contains(err.Error(), "symbolic link") || !strings.Contains(err.Error(), "regular file") {
				t.Fatalf("exists=%v create=%v: %v", exists, create, err)
			}
		}
		data, err := os.ReadFile(filepath.Clean(target))
		if !exists && !errors.Is(err, os.ErrNotExist) || exists && (err != nil || string(data) != "saved") {
			t.Fatalf("target changed: %q, %v", data, err)
		}
	}
}
