// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package recorder

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// A directory cannot carry a LockFileEx byte-range lock. Keep this file
// permanently: unlinking it would let later openers lock a different object.
const evidenceDirectoryLockName = "writer-evidence-directory.lock"

// openEvidenceLockDirectory opens dir itself and refuses a symlink or junction,
// which Go's own open would follow: Windows has no O_NOFOLLOW.
func openEvidenceLockDirectory(dir string) (*os.File, error) {
	path := filepath.Clean(dir)
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(h), path)
	if err := validateWindowsHandle(f, true); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// evidenceSegmentAccess adds read access: an append-only handle carries neither
// GENERIC_READ nor GENERIC_WRITE, and LockFileEx refuses it without one.
const evidenceSegmentAccess = os.O_RDWR

func openDirectoryEvidenceLock(directory *os.File) (*os.File, error) {
	path := filepath.Join(directory.Name(), evidenceDirectoryLockName)
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	// Do not share delete: replacement must not split the coordination object.
	h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_ALWAYS,
		windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(h), path)
	if err := validateWindowsHandle(f, false); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func evidenceAdmissionDirectory(_ *os.File, path string) (*os.File, bool, error) {
	f, err := OpenEvidenceDirectory(path)
	return f, true, err
}
