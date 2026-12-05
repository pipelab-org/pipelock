// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || freebsd || openbsd || netbsd

package hitl

import (
	"math"
	"os"

	"golang.org/x/sys/unix"
)

func isFileTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	rawConn, err := f.SyscallConn()
	if err != nil {
		return false
	}
	var isTTY bool
	ctrlErr := rawConn.Control(func(fd uintptr) {
		if fd > math.MaxInt {
			return
		}
		_, ioctlErr := unix.IoctlGetTermios(int(fd), unix.TIOCGETA)
		isTTY = ioctlErr == nil
	})
	return ctrlErr == nil && isTTY
}
