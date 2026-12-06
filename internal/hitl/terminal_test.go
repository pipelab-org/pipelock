// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin

package hitl

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestIsFileTerminalRejectsNonTerminalCharDevices(t *testing.T) {
	t.Parallel()
	check := func(name string, f *os.File, err error) {
		t.Helper()
		if err != nil {
			t.Skipf("open %s: %v", name, err)
		}
		got := isFileTerminal(f)
		_ = f.Close()
		if got {
			t.Errorf("isFileTerminal(%s) = true, want false", name)
		}
	}
	devNull, err := os.Open(os.DevNull)
	check(os.DevNull, devNull, err)
	devZero, err := os.Open("/dev/zero")
	check("/dev/zero", devZero, err)
	if isFileTerminal(nil) {
		t.Error("isFileTerminal(nil) = true, want false")
	}
}

func TestIsFileTerminalAcceptsPseudoTerminal(t *testing.T) {
	t.Parallel()
	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("open /dev/ptmx: %v", err)
	}
	defer func() { _ = ptmx.Close() }()
	if !isFileTerminal(ptmx) {
		t.Error("isFileTerminal(/dev/ptmx) = false, want true")
	}
}

func TestIsFileTerminalPreservesNonBlockingPipe(t *testing.T) {
	t.Parallel()
	var fds [2]int
	if err := unix.Pipe(fds[:]); err != nil {
		t.Fatalf("unix.Pipe: %v", err)
	}
	unix.CloseOnExec(fds[0])
	unix.CloseOnExec(fds[1])
	if err := unix.SetNonblock(fds[0], true); err != nil {
		_ = unix.Close(fds[0])
		_ = unix.Close(fds[1])
		t.Fatalf("unix.SetNonblock: %v", err)
	}
	r := os.NewFile(uintptr(fds[0]), "nonblock-pipe-r")
	w := os.NewFile(uintptr(fds[1]), "nonblock-pipe-w")
	defer func() {
		_ = r.Close()
		_ = w.Close()
	}()

	if isFileTerminal(r) {
		t.Fatal("isFileTerminal(nonblock pipe) = true, want false")
	}
	rawConn, err := r.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	var flags int
	var fcntlErr error
	if err := rawConn.Control(func(fd uintptr) {
		flags, fcntlErr = unix.FcntlInt(fd, unix.F_GETFL, 0)
	}); err != nil {
		t.Fatalf("Control: %v", err)
	}
	if fcntlErr != nil {
		t.Fatalf("F_GETFL: %v", fcntlErr)
	}
	if flags&unix.O_NONBLOCK == 0 {
		t.Fatalf("isFileTerminal cleared O_NONBLOCK on pipe (flags=%#x)", flags)
	}
}
