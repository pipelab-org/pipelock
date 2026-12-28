// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package recorder

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// AppendLockFileName is the recorder's empty per-directory append lock.
// Directory scanners that refuse unknown files must allow it (and only while
// it is an empty regular file, so it can never carry evidence bytes).
const AppendLockFileName = ".append.lock"

// defaultAppendLockWait keeps a request from waiting long on another writer.
const defaultAppendLockWait = time.Second

// maxDeferredJournalWaits bounds how long a start waits on a growing journal.
const maxDeferredJournalWaits = 10

var errAppendLockBusy = errors.New("evidence append lock busy")

// ErrAppendLockTimeout means receipt persistence could not acquire its append
// lock within the bounded wait. Callers must handle it as a persistence failure.
var ErrAppendLockTimeout = errors.New("evidence append lock timed out")

func waitAppendLock(f *os.File, wait time.Duration) error {
	return waitForFileLock(f, wait, lockEvidenceAppend)
}

func waitForFileLock(f *os.File, wait time.Duration, lock func(*os.File) error) error {
	if wait <= 0 {
		wait = defaultAppendLockWait
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		err := lock(f)
		if !errors.Is(err, errAppendLockBusy) {
			return err
		}
		select {
		case <-timer.C:
			return ErrAppendLockTimeout
		case <-ticker.C:
		}
	}
}

// acquireAppendLock serializes tail inspection and append for legacy sessions
// which can still have multiple writers. A shared evidence-presence lock cannot
// do this: inspecting another writer's in-progress append would report TORN.
// This lock contains no evidence or recovery metadata.
// One stable inode per directory bounds lock files across run sessions and
// rotations. Never unlink on unlock: waiters must lock the same inode.
func acquireAppendLock(dir string, wait time.Duration) (func(), error) {
	path := filepath.Join(filepath.Clean(dir), AppendLockFileName)
	f, err := os.OpenFile(filepath.Clean(path), os.O_CREATE|os.O_RDWR|evidenceReadNoFollowFlag, filePermissions)
	if err != nil {
		return nil, fmt.Errorf("open evidence append lock: %w", err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("stat evidence append lock: %w", err)
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("evidence append lock is not a regular file")
	}
	if err := waitAppendLock(f, wait); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("acquire evidence append lock: %w", err)
	}
	return func() {
		_ = unlockEvidenceAppend(f)
		_ = f.Close()
	}, nil
}

// InspectSession runs a read-only integrity check while recorder writes are
// excluded. inspect must not call methods which take the recorder mutex.
func (r *Recorder) InspectSession(_ string, inspect func() error) error {
	if inspect == nil {
		return fmt.Errorf("evidence session inspection callback is required")
	}
	if r.IsNop() {
		return inspect()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	unlock, err := acquireAppendLock(r.cfg.Dir, r.cfg.AppendLockWait)
	if err != nil {
		return err
	}
	defer unlock()
	return inspect()
}

// waitForDeferredJournal waits again while the journal grows. A sibling's replay
// syncs a row per call and can outlast one wait, while an idle owner writes
// nothing. The cap still refuses a start if a live owner keeps adding calls.
func waitForDeferredJournal(f *os.File, size int64, lock func(*os.File) error) error {
	for range maxDeferredJournalWaits {
		err := waitForFileLock(f, defaultAppendLockWait, lock)
		if !errors.Is(err, ErrAppendLockTimeout) {
			return err
		}
		info, statErr := f.Stat()
		if statErr != nil {
			return statErr
		}
		if info.Size() <= size {
			return err
		}
		size = info.Size()
	}
	return ErrAppendLockTimeout
}

// LockDeferredJournal excludes competing restart recovery and new holds.
// The journal itself is stable across recorder session and epoch changes.
// A recovery-only caller gets nil if there is no journal to read. It must
// then skip replay, since another proxy could create the file immediately.
// A read-only lock permits inspection only. The caller must refuse pending
// work before it emits a resolution receipt that it cannot journal.
func LockDeferredJournal(path string, create bool) (file *os.File, readOnly bool, err error) {
	// Give an actionable error even for a dangling link, before a create
	// could touch its target. Still check the opened file under the lock.
	if link, statErr := os.Lstat(filepath.Clean(path)); statErr == nil && link.Mode()&os.ModeSymlink != 0 {
		return nil, false, fmt.Errorf("deferred journal %q is a symbolic link. Stop all proxies using this directory, preserve the journal and its signed evidence, and restore the original journal as a regular file at this path", path)
	}
	flag := os.O_RDWR | os.O_APPEND | evidenceReadNoFollowFlag | evidenceReadNonblockFlag
	if create {
		flag |= os.O_CREATE
	}
	file, err = os.OpenFile(filepath.Clean(path), flag, filePermissions)
	if errors.Is(err, os.ErrPermission) || isWriteProtected(err) {
		if create {
			return nil, false, fmt.Errorf("open deferred journal: %w. The active defer policy needs a writable journal at startup. Ask the operator to restore write access for this proxy and restart", err)
		}
		readOnly = true
		file, err = os.OpenFile(filepath.Clean(path), os.O_RDONLY|evidenceReadNoFollowFlag|evidenceReadNonblockFlag, 0)
	}
	if err != nil {
		if !create && errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("open deferred journal: %w", err)
	}
	info, err := file.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = errors.New("expected a regular deferred journal")
	}
	if err == nil {
		// Concurrent starts may briefly inspect the same settled journal.
		err = waitForDeferredJournal(file, info.Size(), func(f *os.File) error {
			return lockDeferredFile(f, readOnly)
		})
	}
	if err == nil {
		var current os.FileInfo
		current, err = os.Lstat(filepath.Clean(path))
		if err == nil && (!current.Mode().IsRegular() || !os.SameFile(info, current)) {
			err = errors.New("deferred journal changed while locking")
		}
	}
	if err != nil {
		_ = file.Close()
		if errors.Is(err, ErrAppendLockTimeout) {
			return nil, false, errors.New("another proxy is using the deferred call journal. If it is starting up, retry after recovery finishes. If both proxies need to run, use a separate flight_recorder.dir for each")
		}
		return nil, false, fmt.Errorf("lock deferred journal: %w", err)
	}
	return file, readOnly, nil
}
