// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package diag

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
)

// enumerateListenerHolders builds a map of TCP listen port -> holding
// process by reading /proc/net/tcp and /proc/net/tcp6 (the inode column),
// then walking /proc/<pid>/fd/ to map inodes back to PIDs.
//
// The check is best-effort. Running without privileges to read another
// user's /proc/<pid>/fd entries leaves those holders identified by inode
// but unmapped (PID=0); callers surface that as "another process - re-run
// as root to identify".
func enumerateListenerHolders() (map[uint16][]procListener, error) {
	holders := make(map[uint16][]procListener)

	// First pass: read /proc/net/tcp[6] for ports in LISTEN state with
	// their backing socket inodes. The kernel format documented in
	// proc(5): hex remote/local addresses, state column at index 3,
	// inode column at index 9.
	for _, file := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		if err := parseProcNetTCP(file, holders); err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("parse %s: %w", file, err)
		}
	}
	if len(holders) == 0 {
		// No listen sockets in /proc/net/tcp[6] - unusual but possible in
		// minimal containers. Return empty map (callers treat as "no
		// holder," not as an error) so configured listeners are reported
		// as free.
		return holders, nil
	}

	// Second pass: invert /proc/<pid>/fd/ symlinks to map socket inode -> PID.
	// Skipping unreadable entries is intentional; running without root
	// privileges restricts visibility to PIDs the calling user owns.
	matchInodeToPID(holders)
	return holders, nil
}

// Record the inode until matchInodeToPID fills in the PID and command line.
func parseProcNetTCP(path string, holders map[uint16][]procListener) error {
	return cliutil.WalkTCPListeners(path, func(ip net.IP, port uint16, inode uint64) {
		holders[port] = append(holders[port], procListener{Port: port, IP: ip, Cmdline: "inode:" + strconv.FormatUint(inode, 10)})
	})
}

// matchInodeToPID walks /proc/<pid>/fd/ and looks for symlink targets of
// the form "socket:[INODE]". When we find one whose inode matches a
// holder we recorded from /proc/net/tcp, we replace the placeholder
// Cmdline with the real PID + cmdline. PIDs the calling user cannot
// readdir on are silently skipped.
func matchInodeToPID(holders map[uint16][]procListener) {
	// Build inverse map: inode -> port for the holders we still need PIDs for.
	type holderRef struct {
		port uint16
		idx  int
	}
	pending := make(map[uint64]holderRef, len(holders))
	for port, portHolders := range holders {
		for i, h := range portHolders {
			if strings.HasPrefix(h.Cmdline, "inode:") {
				inodeStr := strings.TrimPrefix(h.Cmdline, "inode:")
				n, err := strconv.ParseUint(inodeStr, 10, 64)
				if err == nil {
					pending[n] = holderRef{port: port, idx: i}
				}
			}
		}
	}
	if len(pending) == 0 {
		return
	}

	procEntries, err := os.ReadDir("/proc")
	if err != nil {
		return
	}
	for _, ent := range procEntries {
		if !ent.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(ent.Name())
		if err != nil {
			continue
		}
		fdDir := filepath.Join("/proc", ent.Name(), "fd")
		fdEntries, err := os.ReadDir(fdDir)
		if err != nil {
			continue // typical when run as non-root against another user's process
		}
		for _, fd := range fdEntries {
			link, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil {
				continue
			}
			if !strings.HasPrefix(link, "socket:[") {
				continue
			}
			inodeStr := strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")
			inode, err := strconv.ParseUint(inodeStr, 10, 64)
			if err != nil {
				continue
			}
			if ref, ok := pending[inode]; ok {
				cmdline := readProcCmdline(pid)
				holders[ref.port][ref.idx].PID = pid
				holders[ref.port][ref.idx].Cmdline = cmdline
				delete(pending, inode)
			}
		}
		if len(pending) == 0 {
			return
		}
	}
	// Any holder still keyed by inode is one whose PID we couldn't see -
	// reset its Cmdline to empty so callers surface "unknown holder (PID 0)"
	// rather than the internal inode marker.
	for port, portHolders := range holders {
		for i, h := range portHolders {
			if strings.HasPrefix(h.Cmdline, "inode:") {
				holders[port][i].PID = 0
				holders[port][i].Cmdline = ""
			}
		}
	}
}
