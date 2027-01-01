// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package contain

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

func singleLogFile(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.Mode().IsRegular() && stat.Nlink == 1
}

// The proxy owns these paths. Hold the object across getfacl and setfacl,
// refusing symlinks in every component. Cleanup may inspect a linked backup
// to see if it needs a change. Only a single-link file can be changed.
func openLogACLTarget(path string) (*os.File, error) {
	parent, err := openNoFollowDir(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer parent.close()
	fd, err := unix.Openat(int(parent.file.Fd()), filepath.Base(path), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	kind := st.Mode & unix.S_IFMT
	if kind != unix.S_IFDIR && kind != unix.S_IFREG {
		_ = unix.Close(fd)
		return nil, errors.New("expected a directory or a regular file")
	}
	return os.NewFile(uintptr(fd), path), nil
}
