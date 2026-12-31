// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package contain

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// The proxy owns these paths. Hold the object across getfacl and setfacl,
// rejecting links in every component and files with a second name.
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
	if kind != unix.S_IFDIR && (kind != unix.S_IFREG || st.Nlink != 1) {
		_ = unix.Close(fd)
		return nil, errors.New("expected a directory or a single-link regular file")
	}
	return os.NewFile(uintptr(fd), path), nil
}
