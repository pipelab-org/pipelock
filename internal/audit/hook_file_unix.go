// Copyright 2026 Pipelab
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package audit

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// openHookAuditFile opens the final path component without following symlinks
// or blocking on a FIFO, and checks that the open descriptor is a regular file.
func openHookAuditFile(cleanPath string) (*os.File, error) {
	flags := syscall.O_APPEND | syscall.O_WRONLY | syscall.O_CREAT | syscall.O_EXCL | syscall.O_CLOEXEC | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	fd, err := syscall.Open(cleanPath, flags, 0o600)
	if errors.Is(err, fs.ErrExist) {
		fd, err = syscall.Open(cleanPath, syscall.O_APPEND|syscall.O_WRONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	}
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	file := os.NewFile(uintptr(fd), cleanPath)
	if file == nil {
		_ = syscall.Close(fd)
		return nil, errors.New("wrap audit log file descriptor")
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("check audit log: %w", err)
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, errors.New("audit log is not a regular file")
	}
	return file, nil
}
