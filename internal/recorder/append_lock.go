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

var errAppendLockBusy = errors.New("evidence append lock busy")

// ErrAppendLockTimeout means receipt persistence could not acquire its append
// lock within the bounded wait. Callers must handle it as a persistence failure.
var ErrAppendLockTimeout = errors.New("evidence append lock timed out")

func waitAppendLock(f *os.File, wait time.Duration) error {
	if wait <= 0 {
		wait = defaultAppendLockWait
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		err := lockEvidenceAppend(f)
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
