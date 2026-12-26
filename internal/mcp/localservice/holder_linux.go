// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package localservice

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"os"
	"runtime"
	"strconv"
)

// CheckHolder returns nil only when the given process observably holds the server
// end of an established loopback connection. This is a diagnostic observation,
// not a check of exclusive ownership, executable identity, or a service pin.
// It looks at only the requested process and never reads its environment.
func (v *Verifier) CheckHolder(ctx context.Context, conn net.Conn, pid int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if pid <= 0 || conn == nil {
		return ErrSocketNotFound
	}
	local, remote, err := loopbackEndpoints(conn)
	if err != nil {
		return err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	first, err := v.readIncarnation(pid)
	if err != nil {
		return err
	}
	// The HTTP response headers have already arrived. There is no pending
	// accept to retry and no reason to wait for a subsequent connection.
	row, err := v.findServerRow(local, remote)
	if err != nil {
		return err
	}
	fds, err := os.Open(v.pidPath(pid, "fd"))
	if err != nil {
		return err
	}
	defer func() { _ = fds.Close() }()
	want := "socket:[" + strconv.FormatUint(row.inode, 10) + "]"
	for ctx.Err() == nil {
		names, err := fds.Readdirnames(1)
		if err != nil || len(names) != 1 {
			return ErrOwnerNotVisible
		}
		path := v.pidPath(pid, "fd", names[0])
		link, err := os.Readlink(path)
		if errors.Is(err, fs.ErrPermission) {
			return err
		}
		if err != nil || link != want {
			continue
		}
		if v.beforeRecheck != nil {
			v.beforeRecheck()
		}
		last, err := v.findServerRow(local, remote)
		if err != nil || last.inode != row.inode {
			return ErrOwnerChanged
		}
		if link, err := os.Readlink(path); err != nil || link != want {
			return ErrOwnerChanged
		}
		second, err := v.readIncarnation(pid)
		if err != nil || first != second {
			return ErrOwnerChanged
		}
		return ctx.Err()
	}
	return ctx.Err()
}
