// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package selfupdate

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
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

// acquireReplacementLock keeps two updates of one install from interleaving. Only
// the user who can replace the binary can open the file, so nobody else can hold
// the lock and block updates. The file stays, because removing it would let two
// updates lock different files. On a filesystem without locks the update goes on:
// the replacement itself is atomic, and the next release repeats every revocation.
func acquireReplacementLock(target string) (func(), error) {
	return acquireReplacementLockFor(target, os.Geteuid(), nil)
}

func acquireReplacementLockFor(target string, euid int, beforeLock func()) (func(), error) {
	path := target + replacementSuffix + ".lock"
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			if statInfo, statErr := os.Lstat(path); statErr == nil && statInfo.Mode().IsRegular() {
				return nil, lockAccessError(path, statInfo, euid, err)
			}
		}
		return nil, fmt.Errorf("opening self-update lock %s; original unchanged: %w", path, err)
	}
	lock := os.NewFile(uintptr(fd), path) // #nosec G115 -- a successful open returns a non-negative descriptor
	info, err := lock.Stat()
	if err != nil {
		_ = lock.Close()
		return nil, fmt.Errorf("checking self-update lock %s; original unchanged: %w", path, err)
	}
	if err := verifyLockIdentity(path, info, euid); err != nil {
		_ = lock.Close()
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		if err := lock.Chmod(0o600); err != nil {
			_ = lock.Close()
			return nil, fmt.Errorf("checking self-update lock %s; original unchanged: %w", path, err)
		}
	}
	if beforeLock != nil {
		beforeLock()
	}
	if err := flockExclusiveNB(fd); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			_ = lock.Close()
			return nil, fmt.Errorf("%w; retry after it finishes; original unchanged", errReplacementBusy)
		}
		if !isFlockUnsupported(err) {
			_ = lock.Close()
			return nil, fmt.Errorf("locking self-update lock %s; original unchanged: %w", path, err)
		}
	}
	pathInfo, statErr := os.Lstat(path)
	if statErr != nil || !os.SameFile(info, pathInfo) {
		_ = lock.Close()
		return nil, fmt.Errorf("self-update lock %s changed while locking; original unchanged", path)
	}
	postInfo, postErr := lock.Stat()
	if postErr != nil {
		_ = lock.Close()
		return nil, fmt.Errorf("checking self-update lock %s; original unchanged: %w", path, postErr)
	}
	if err := verifyLockIdentity(path, postInfo, euid); err != nil {
		_ = lock.Close()
		return nil, err
	}
	return func() { _ = lock.Close() }, nil
}

func verifyLockIdentity(path string, info os.FileInfo, euid int) error {
	if !info.Mode().IsRegular() {
		return fmt.Errorf("checking self-update lock %s; original unchanged: not a regular file", path)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("checking self-update lock %s; original unchanged: missing file ownership metadata", path)
	}
	if st.Nlink != 1 {
		return fmt.Errorf("checking self-update lock %s; original unchanged: file has %d links, expected 1", path, st.Nlink)
	}
	if int64(st.Uid) != int64(euid) {
		return lockAccessError(path, info, euid, os.ErrPermission)
	}
	return nil
}

func lockAccessError(path string, statInfo os.FileInfo, euid int, cause error) error {
	st, ok := statInfo.Sys().(*syscall.Stat_t)
	if !ok || int64(st.Uid) == int64(euid) {
		return fmt.Errorf("%s is not readable and writable; delete it if no update is running; original unchanged: %w", path, cause)
	}
	if cannotUnlinkInStickyDir(filepath.Dir(path), euid) {
		return fmt.Errorf("%s belongs to another user, from an earlier update; ask its owner or an administrator to delete it if no update is running, or run the update as that user; original unchanged: %w", path, cause)
	}
	return fmt.Errorf("%s belongs to another user, from an earlier update; delete it if no update is running; original unchanged: %w", path, cause)
}

func cannotUnlinkInStickyDir(dir string, euid int) bool {
	if euid == 0 {
		return false
	}
	dirInfo, err := os.Stat(dir)
	if err != nil || dirInfo.Mode()&os.ModeSticky == 0 {
		return false
	}
	dirStat, ok := dirInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return true
	}
	return int64(dirStat.Uid) != int64(euid)
}

func flockExclusiveNB(fd int) error {
	for {
		err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
		if !errors.Is(err, syscall.EINTR) {
			return err
		}
	}
}

func isFlockUnsupported(err error) bool {
	return errors.Is(err, syscall.EOPNOTSUPP) ||
		errors.Is(err, syscall.ENOTSUP) ||
		errors.Is(err, syscall.ENOSYS) ||
		errors.Is(err, syscall.EINVAL) ||
		errors.Is(err, syscall.ENOLCK)
}

func checkReplacementReady(_ string) error { return nil }

func restoreBinary(tmpPath, target string) error { return replaceBinary(tmpPath, target) }
