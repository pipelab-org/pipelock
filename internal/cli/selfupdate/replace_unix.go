// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package selfupdate

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

func replaceBinary(tmpPath, target string) error {
	if err := os.Rename(tmpPath, target); err != nil {
		return fmt.Errorf("original unchanged: %w", err)
	}
	return nil
}

// CleanupOnStart is a no-op on systems that can replace a running executable.
func CleanupOnStart(_ io.Writer) {}

// acquireReplacementLock keeps two updates of one install from interleaving. The
// file is private, so a user who can't write to the binary's folder can't hold the
// lock and block updates. It stays, because removing it would let two updates lock
// different files. On a filesystem without locks the update goes on: the replacement
// itself is atomic, and the next release repeats every revocation.
func acquireReplacementLock(target string) (func(), error) {
	return acquireReplacementLockWith(target, func() {})
}

// acquireReplacementLockWith calls beforeLock between opening and locking the file.
func acquireReplacementLockWith(target string, beforeLock func()) (func(), error) {
	path := target + replacementSuffix + ".lock"
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		if _, statErr := os.Lstat(path); statErr != nil {
			return nil, fmt.Errorf("creating self-update lock %s; original unchanged: %w", path, err)
		}
		return nil, replacementLockError(path, err)
	}
	lock := os.NewFile(uintptr(fd), path) // #nosec G115 -- a successful open returns a non-negative descriptor
	err = lockReplacementFile(lock, path, beforeLock)
	if err != nil {
		_ = lock.Close()
		return nil, err
	}
	return func() { _ = lock.Close() }, nil
}

func lockReplacementFile(lock *os.File, path string, beforeLock func()) error {
	// Check before changing the mode, or a hard link could aim it at another file.
	if err := checkReplacementLock(lock, path); err != nil {
		return err
	}
	// The owner isn't checked. Whoever can put a file here can also write to the
	// binary's folder, a filesystem can report another owner for our own files, and
	// root must be able to update after an ordinary user did. For the same reason a
	// filesystem that can't store the mode doesn't stop the update.
	_ = lock.Chmod(0o600)
	beforeLock()
	err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	for errors.Is(err, syscall.EINTR) {
		err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	}
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return fmt.Errorf("%w and holds %s; retry after it finishes; original unchanged", errReplacementBusy, path)
	}
	if err != nil && !locksUnsupported(err) {
		return replacementLockError(path, err)
	}
	// Two updates must not hold different files.
	return checkReplacementLock(lock, path)
}

// checkReplacementLock confirms the open file is the only name for the file at path.
func checkReplacementLock(lock *os.File, path string) error {
	info, err := lock.Stat()
	if err != nil {
		return replacementLockError(path, err)
	}
	if !info.Mode().IsRegular() {
		return replacementLockError(path, errors.New("not a regular file"))
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Nlink != 1 {
		return replacementLockError(path, errors.New("the file has another name or was removed"))
	}
	if current, err := os.Lstat(path); err != nil || !os.SameFile(info, current) {
		return replacementLockError(path, errors.New("the file was replaced"))
	}
	return nil
}

func replacementLockError(path string, err error) error {
	return fmt.Errorf("can't use the self-update lock %s; if no update is running, delete it, or have its owner delete it; original unchanged: %w", path, err)
}

func locksUnsupported(err error) bool {
	return errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.ENOTSUP) ||
		errors.Is(err, syscall.ENOSYS) || errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOLCK)
}

func checkReplacementReady(_ string) error { return nil }

func restoreBinary(tmpPath, target string) error { return replaceBinary(tmpPath, target) }
