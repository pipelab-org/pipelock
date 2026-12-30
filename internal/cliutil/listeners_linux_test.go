// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package cliutil

import (
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestWalkTCPListeners(t *testing.T) {
	const table = "sl local_address rem_address st tx_queue tr tm retrnsmt uid inode\n" +
		"0: 0100007F:22B8 0100007F:FFFF 01 0:0 0:0 0 1000 0 77\n" + // connected
		"1: 0100007F:22B8 00000000:0000 0A\n" + // missing socket identity
		"2: 0100007F: 00000000:0000 0A 0:0 0:0 0 1000 0 78\n" +
		"3: 0100007F:XXXX 00000000:0000 0A 0:0 0:0 0 1000 0 79\n" +
		"4: 0100007F:22B8 00000000:0000 0A 0:0 0:0 0 1000 0 0\n" +
		"5: 0100007F:49C1 00000000:0000 0A 0:0 0:0 0 1000 0 4294967297\n"
	dir := t.TempDir()
	path := filepath.Join(dir, "tcp")
	calls := 0
	visit := func(ip net.IP, port uint16, inode uint64) {
		calls++
		if !ip.Equal(net.IPv4(127, 0, 0, 1)) || port != 18881 || inode != 4294967297 {
			t.Errorf("unexpected listener %v, port %d, inode %d", ip, port, inode)
		}
	}
	if err := WalkTCPListeners(path, visit); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing table: %v", err)
	}
	if err := WalkTCPListeners(dir, visit); err == nil {
		t.Fatal("read failure reported as an empty listener table")
	}
	if err := os.WriteFile(path, []byte(table), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WalkTCPListeners(path, visit); err != nil || calls != 1 {
		t.Fatalf("visits = %d, err = %v", calls, err)
	}
}

func TestParseProcNetIP_IPv4(t *testing.T) {
	// /proc/net/tcp encodes IPv4 as 8 uppercase hex digits in REVERSE
	// host byte order: 127.0.0.1 -> 0100007F, 0.0.0.0 -> 00000000.
	tests := []struct {
		hex  string
		want string // dotted-quad
	}{
		{"0100007F", "127.0.0.1"},
		{"00000000", "0.0.0.0"},
		// 203.0.113.1 is RFC 5737 TEST-NET-3 (documentation block).
		// Bytes CB.00.71.01 stored in /proc's little-endian form become 017100CB.
		{"017100CB", "203.0.113.1"},
	}
	for _, tc := range tests {
		t.Run(tc.hex, func(t *testing.T) {
			got := parseProcNetIP(tc.hex, false)
			if got == nil {
				t.Fatalf("got nil IP for %q", tc.hex)
			}
			if got.String() != tc.want {
				t.Errorf("parseProcNetIP(%q) = %s, want %s", tc.hex, got, tc.want)
			}
		})
	}
}

func TestParseProcNetIP_IPv4_BadHex(t *testing.T) {
	// Wrong length must return nil (not panic, not stretched).
	if got := parseProcNetIP("FF", false); got != nil {
		t.Errorf("short hex got %v, want nil", got)
	}
	if got := parseProcNetIP("XYZ12345", false); got != nil {
		t.Errorf("non-hex got %v, want nil", got)
	}
}

func TestParseProcNetIP_IPv6_BadLength(t *testing.T) {
	if got := parseProcNetIP("DEADBEEF", true); got != nil {
		t.Errorf("short IPv6 hex got %v, want nil", got)
	}
}

func TestParseProcNetIP_IPv6_AnyAddr(t *testing.T) {
	// All-zero IPv6 = :: (the unspecified address).
	got := parseProcNetIP("00000000000000000000000000000000", true)
	if got == nil {
		t.Fatal("got nil for all-zero IPv6")
	}
	if !got.IsUnspecified() {
		t.Errorf("got %v, want unspecified (::)", got)
	}
}
