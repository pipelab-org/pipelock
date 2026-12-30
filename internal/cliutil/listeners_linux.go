// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package cliutil

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"net"
	"os"
	"strconv"
	"strings"
)

// WalkTCPListeners visits the listening sockets in one Linux /proc/net/tcp
// or /proc/net/tcp6 table. The inode identifies the open socket, independent
// of the account or process that created it.
func WalkTCPListeners(path string, visit func(ip net.IP, port uint16, inode uint64)) error {
	const tcpStateListen = "0A" // hex 10, LISTEN per include/net/tcp_states.h
	f, err := os.Open(path)     // #nosec G304 -- /proc path is constant
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	first := true
	for scanner.Scan() {
		if first {
			first = false // header row
			continue
		}
		fields := strings.Fields(scanner.Text())
		// Required columns: local_address, state (index 3), inode (index 9).
		if len(fields) < 10 {
			continue
		}
		if fields[3] != tcpStateListen {
			continue
		}
		// fields[1] is "ADDR:PORT" hex. Take last 4 chars (port).
		localCol := fields[1]
		idx := strings.LastIndex(localCol, ":")
		if idx < 0 || idx+1 >= len(localCol) {
			continue
		}
		ip := parseProcNetIP(localCol[:idx], strings.HasSuffix(path, "tcp6"))
		port64, err := strconv.ParseUint(localCol[idx+1:], 16, 16)
		if err != nil {
			continue
		}
		inode, err := strconv.ParseUint(fields[9], 10, 64)
		if err != nil || inode == 0 {
			continue
		}
		visit(ip, uint16(port64), inode)
	}
	return scanner.Err()
}

func parseProcNetIP(hexAddr string, isIPv6 bool) net.IP {
	raw, err := hex.DecodeString(hexAddr)
	if err != nil {
		return nil
	}
	if !isIPv6 {
		if len(raw) != net.IPv4len {
			return nil
		}
		return net.IPv4(raw[3], raw[2], raw[1], raw[0])
	}
	if len(raw) != net.IPv6len {
		return nil
	}
	// /proc/net/tcp6 prints each 32-bit word in host byte order. Convert
	// little-endian host words back to network byte order for net.IP.
	if binary.NativeEndian.Uint16([]byte{1, 0}) == 1 {
		for i := 0; i < len(raw); i += 4 {
			raw[i], raw[i+3] = raw[i+3], raw[i]
			raw[i+1], raw[i+2] = raw[i+2], raw[i+1]
		}
	}
	return net.IP(raw)
}
