// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

package setup

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Opening the known file does not require permission to list the directory.
func lockPiFile(path string) (func(), error) {
	const flags = unix.O_RDWR | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
	path = filepath.Clean(path)
	fd, err := unix.Open(path, flags, 0)
	if errors.Is(err, unix.ENOENT) {
		if err := publishPiLock(path); err != nil {
			return nil, err
		}
		fd, err = unix.Open(path, flags, 0)
	}
	if err != nil {
		return nil, err
	}
	var info unix.Stat_t
	if err := unix.Fstat(fd, &info); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	if info.Mode&unix.S_IFMT != unix.S_IFREG || info.Size != 0 {
		_ = unix.Close(fd)
		return nil, errors.New("expected an empty regular lock file")
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return func() { _ = unix.Close(fd) }, nil
}

// Prepare owner access before publishing the lock. A restrictive umask and
// an interruption during chmod can then strand only an unused temporary file.
// Link never replaces a lock published by a concurrent command. Both open
// and validate the same stable name, regardless of which one won the race.
func publishPiLock(path string) error {
	staged, err := stageInstallerFile(path, nil)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(staged) }()
	if err := os.Link(staged, path); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return nil
}
