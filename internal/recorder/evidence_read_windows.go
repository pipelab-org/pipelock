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
	return false
}

func tryLockEvidenceFileForCeremonyWrite(_ *os.File) error {
	return nil
}

// validateEvidenceFileAccess permits evidence access through the Windows
// descriptor-identity validation path.
func validateEvidenceFileAccess() error {
	return nil
}

// Windows has no advisory whole-file lock equivalent to flock here, so the
// writer-presence lock is a no-op. That is safe on its own: it only means
// writers advertise nothing.
func lockEvidenceFileForWrite(_ *os.File) error {
	return nil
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

// unlockEvidenceFile mirrors the no-op Windows writer lock.
func unlockEvidenceFile(_ *os.File) error {
	return nil
}

// tryLockEvidenceFileForExpiry reports that the exclusive lock could NOT be
// acquired on Windows.
//
// It must never return true here. The caller treats true as "no other process
// holds this file, so it is safe to delete", and with lockEvidenceFileForWrite
// a no-op there is nothing on this platform that could contradict that claim.
// Returning true would therefore let automatic expiry delete a file a live
// writer is still appending to, with no coordination at all - a fail-open on a
// destructive path. Refusing the lock makes expiry skip the file instead, which
// merely retains evidence longer. Retaining too much is recoverable; deleting
// evidence is not.
//
// Real Windows locking via LockFileEx would let expiry run here safely and is
// the follow-up; until then this fails closed.
func tryLockEvidenceFileForExpiry(_ *os.File) (bool, error) {
	return false, nil
}

func isWriteProtected(err error) bool { return errors.Is(err, windows.ERROR_WRITE_PROTECT) }
