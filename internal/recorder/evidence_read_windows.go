// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package recorder

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

const (
	evidenceReadNoFollowFlag = 0
	evidenceReadNonblockFlag = 0
)

func supportsEvidenceCeremonyLock() bool {
	return true
}

func tryLockEvidenceFileForCeremonyWrite(f *os.File) error {
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_FAIL_IMMEDIATELY,
		0, 1, 0, evidencePresenceOffset())
}

// validateEvidenceFileAccess permits evidence access through the Windows
// descriptor-identity validation path.
func validateEvidenceFileAccess() error {
	return nil
}

// Presence uses a byte beyond evidence data. Windows byte locks are mandatory,
// so locking the data would prevent verifiers and backups from reading it.
// Keep this range separate from the append and deferred-journal locks.
func evidencePresenceOffset() *windows.Overlapped {
	return &windows.Overlapped{OffsetHigh: 0x7ffffffe}
}

// lockEvidenceFileForWrite advertises a live writer. It waits: another start's
// probe can hold the byte exclusively for a moment, and failing there would
// cost the writer its evidence.
func lockEvidenceFileForWrite(f *os.File) error {
	return windows.LockFileEx(windows.Handle(f.Fd()), 0, 0, 1, 0, evidencePresenceOffset())
}

func lockEvidenceAppend(f *os.File) error {
	return lockByte(f, &windows.Overlapped{})
}

// Windows byte locks also deny reads and writes through other handles.
// Reserve a byte beyond the journal data, released when the handle closes.
func lockDeferredFile(f *os.File, _ bool) error {
	return lockByte(f, &windows.Overlapped{OffsetHigh: 0x7fffffff})
}

func lockByte(f *os.File, offset *windows.Overlapped) error {
	err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, offset)
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return errAppendLockBusy
	}
	return err
}

func unlockEvidenceAppend(f *os.File) error {
	return windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, &windows.Overlapped{})
}

func unlockEvidenceFile(f *os.File) error {
	return windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, evidencePresenceOffset())
}

// An overlapping shared lock, including this handle's own lock, refuses the
// exclusive probe. Never drop presence to emulate flock conversion: expiry
// could otherwise claim a live writer's file. The only conversion caller uses
// this probe to trim unused reservations, which may safely remain allocated.
func tryLockEvidenceFileForExpiry(f *os.File) (bool, error) {
	err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0, 1, 0, evidencePresenceOffset())
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return false, nil
	}
	return err == nil, err
}

func isWriteProtected(err error) bool { return errors.Is(err, windows.ERROR_WRITE_PROTECT) }

// Expiry must retain its exclusive probe through deletion. Go's ordinary
// OpenFile omits FILE_SHARE_DELETE, which would make its own handle veto it.
func openEvidenceReadHandle(path string) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}
