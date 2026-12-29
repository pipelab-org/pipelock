// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package v3

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

func TestWindowsWriterDirectoryAncestorAccess(t *testing.T) {
	parent := t.TempDir()
	sd, err := windows.SecurityDescriptorFromString("D:P(D;;0x00000004;;;WD)(A;;FA;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(parent, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	// A token with an enabled restore privilege passes any access list, so no
	// ancestor is unwritable to it.
	name, err := windows.UTF16PtrFromString(parent)
	if err != nil {
		t.Fatal(err)
	}
	if h, err := windows.CreateFile(name, windows.FILE_APPEND_DATA, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0); err == nil {
		_ = windows.CloseHandle(h)
		t.Skip("this token bypasses directory access lists")
	}
	failure := errors.New("flush must remain fatal")
	for _, created := range []bool{false, true} {
		t.Run(map[bool]string{false: "existing", true: "created"}[created], func(t *testing.T) {
			called := false
			err := syncWriterDirectoryParent(parent, created, func(string) error { called = true; return failure })
			if created {
				if !called || !errors.Is(err, failure) {
					t.Fatalf("created parent skipped flush: %t, %v", called, err)
				}
			} else if called || err != nil {
				t.Fatalf("unmodifiable ancestor was flushed: %t, %v", called, err)
			}
		})
	}
	if err := syncWriterDirectoryParent(filepath.Join(parent, "missing"), false, func(string) error { return nil }); err == nil {
		t.Fatal("missing ancestor silently accepted")
	}
}

func TestWindowsWriterDirectoryFlushFailure(t *testing.T) {
	for _, created := range []bool{false, true} {
		failure := errors.New("flush failed after access succeeded")
		if err := syncWriterDirectoryParent(t.TempDir(), created, func(string) error { return failure }); !errors.Is(err, failure) {
			t.Fatalf("flush failure suppressed: %v", err)
		}
	}
	parent := t.TempDir()
	path := filepath.Join(parent, "file")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := syncWriterDirectoryParent(path, false, func(string) error { return nil }); err == nil {
		t.Fatal("non-directory ancestor silently accepted")
	}
}

// Exercise the existing required-receipt lifecycle and verifier while the
// directory lock is held, then roll over and reopen the same evidence folder.
func TestWindowsRequiredReceiptV3Lifecycle(t *testing.T) {
	TestStreamWriterLifecycleAndRotation(t)
}

func TestWindowsWriterReflushAndTemporaryPublication(t *testing.T) {
	dir := t.TempDir()
	file, err := createWriterTemp(dir, writerTempPrefix)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if _, err := file.Write([]byte("receipt data")); err != nil {
		t.Fatal(err)
	}
	final := filepath.Join(dir, "published.jsonl")
	if err := os.Link(file.Name(), final); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(file.Name()); err != nil {
		t.Fatalf("remove temporary alias while writer is live: %v", err)
	}
	if err := syncWriterFile(final); err != nil {
		t.Fatalf("reflush old artifact through writable handle: %v", err)
	}
	if contents, err := os.ReadFile(final); err != nil || string(contents) != "receipt data" {
		t.Fatalf("published file unreadable: %q, %v", contents, err)
	}
}

// The writable reopen must reach the file that was checked, not whatever took
// its name since.
func TestWindowsWriterReflushRefusesReplacedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "published.jsonl")
	if err := os.WriteFile(path, []byte("checked"), 0o600); err != nil {
		t.Fatal(err)
	}
	checked, _, err := recorder.OpenEvidenceFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = checked.Close() }()
	if err := syncOpenedWriterEvidence(checked); err != nil {
		t.Fatalf("control: unchanged file: %v", err)
	}
	if err := os.Rename(path, path+".moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("replacement"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := syncOpenedWriterEvidence(checked); err == nil || !strings.Contains(err.Error(), "changed before flush") {
		t.Fatalf("flush of a replaced file = %v, want a refusal", err)
	}
}
