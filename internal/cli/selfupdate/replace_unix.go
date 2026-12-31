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

// acquireReplacementLock keeps two updates of one install from interleaving. Only
// the user who can replace the binary can open the file, so nobody else can hold
// the lock and block updates. The file stays, because removing it would let two
// updates lock different files. On a filesystem without locks the update goes on:
// the replacement itself is atomic, and the next release repeats every revocation.
func acquireReplacementLock(target string) (func(), error) {
	path := target + replacementSuffix + ".lock"
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0o600)
	if _, statErr := os.Lstat(path); errors.Is(err, os.ErrPermission) && statErr == nil {
		return nil, fmt.Errorf("%s belongs to another user, from an earlier update; delete it if no update is running; original unchanged: %w", path, err)
	}
	if err != nil {
		return nil, fmt.Errorf("opening self-update lock %s; original unchanged: %w", path, err)
	}
	lock := os.NewFile(uintptr(fd), path) // #nosec G115 -- a successful open returns a non-negative descriptor
	info, err := lock.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = errors.New("not a regular file")
	}
	if err == nil && info.Mode().Perm()&0o077 != 0 {
		err = lock.Chmod(0o600)
	}
	if err != nil {
		_ = lock.Close()
		return nil, fmt.Errorf("checking self-update lock %s; original unchanged: %w", path, err)
	}
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); errors.Is(err, syscall.EWOULDBLOCK) {
		_ = lock.Close()
		return nil, fmt.Errorf("%w; retry after it finishes; original unchanged", errReplacementBusy)
	}
	return func() { _ = lock.Close() }, nil
}

func checkReplacementReady(_ string) error { return nil }

func restoreBinary(tmpPath, target string) error { return replaceBinary(tmpPath, target) }
