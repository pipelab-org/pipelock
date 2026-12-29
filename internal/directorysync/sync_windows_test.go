// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package directorysync

import (
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestSyncDirectoryWindows(t *testing.T) {
	t.Parallel()
	if err := Sync(t.TempDir()); err != nil {
		t.Fatalf("Sync existing directory: %v", err)
	}
	if err := Sync(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("Sync accepted a missing directory")
	}
}

// Explicit deny entries apply to an ordinary administrator too. Denying add-file
// while allowing add-subdirectory catches accidental GENERIC_WRITE requests.
func TestWindowsSyncDirectoryNarrowAccess(t *testing.T) {
	path := t.TempDir()
	sd, err := windows.SecurityDescriptorFromString("D:P(D;;0x00000002;;;WD)(A;;FA;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	h, broadErr := windows.CreateFile(name, windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if broadErr == nil {
		_ = windows.CloseHandle(h)
		// An enabled restore privilege passes any access list, deny entries
		// included, so this token can't show which right was asked for.
		t.Skip("this token bypasses directory access lists")
	}
	if err := Sync(path); err != nil {
		t.Fatalf("flush with directory append access: %v", err)
	}
}
