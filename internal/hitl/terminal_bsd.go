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
	fd := f.Fd()
	if fd > math.MaxInt {
		return false
	}
	_, err := unix.IoctlGetTermios(int(fd), unix.TIOCGETA)
	return err == nil
}
