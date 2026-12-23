// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// The MCP transport starts this executable again as its tool server.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "serve-mcp" {
		if err := serveMCP(os.Args[2:]); err != nil {
			_, _ = fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	os.Exit(m.Run())
}

// One round over every transport against the real binary: each response, each
// signed receipt pair and the sealed chain are checked by the harness itself.
func TestRunMeasuresEveryTransport(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and starts the real binary")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "pipelock")
	build := exec.CommandContext(t.Context(), "go", "build")
	build.Args = append(build.Args, "-o", bin, "./cmd/pipelock")
	build.Dir = filepath.Join("..", "..")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v: %s", err, out)
	}
	for _, transport := range []string{"get", "post", "sse", "fetch", "connect", "mcp"} {
		t.Run(transport, func(t *testing.T) {
			t.Parallel()
			measureTransport(t, bin, transport)
		})
	}
}

func measureTransport(t *testing.T, bin, transport string) {
	t.Helper()
	dir := t.TempDir()
	root := filepath.Join(dir, "out")
	err := execute([]string{
		"-binary", "before=" + bin, "-binary", "after=" + bin, "-out", root,
		"-rounds", "1", "-requests", "2", "-receipts", "required", "-targets", "mixed",
		"-transports", transport, "-upstream-delay", "1ms", "-lock", filepath.Join(dir, "lock"),
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Clean(filepath.Join(root, "results.json")))
	if err != nil {
		t.Fatal(err)
	}
	var r report
	if err = json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	// Two binaries, each with a cold, a restart and three warm cells.
	if len(r.Cells) != 10 || r.Failure != "" {
		t.Fatalf("%d cells, failure %q", len(r.Cells), r.Failure)
	}
	for _, c := range r.Cells {
		if c.Errors != 0 || c.IntentCount != c.Count || c.OutcomeCount != c.Count || c.WarmupPairs != c.WarmupCount || c.LatencyMS.P50 <= 0 || c.ResponseSHA == "" {
			t.Errorf("incomplete cell %+v", c)
		}
	}
	summary, err := os.ReadFile(filepath.Clean(filepath.Join(root, "summary.md")))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(summary), "| after | "); got != 5 {
		t.Fatalf("summary has %d comparisons, want 5", got)
	}
}

func TestLockExcludesUntilRelease(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	release, err := holdLock(path)
	if err != nil {
		t.Fatal(err)
	}
	other, err := os.Open(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	try := func() error { return syscall.Flock(int(other.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) }
	if err = try(); !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Fatalf("second lock while held = %v", err)
	}
	release()
	if err = try(); err != nil {
		t.Fatalf("lock after release = %v", err)
	}
}

func TestExecuteRefusesUnusableArguments(t *testing.T) {
	pair := []string{"-binary", "a=/none", "-binary", "b=/none"}
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"one binary":        {pair[:2], "invalid arguments"},
		"repeated label":    {[]string{"-binary", "a=/none", "-binary", "a=/none"}, "duplicate label"},
		"bad label":         {[]string{"-binary", "a/b=/none"}, "expected label=path"},
		"unknown flag":      {append([]string{"-unknown"}, pair...), "not defined: -unknown"},
		"unknown transport": {append([]string{"-transports", "carrier"}, pair...), `unknown transport "carrier"`},
		"unknown receipts":  {append([]string{"-receipts", "some"}, pair...), "unknown receipt mode"},
		"missing binary":    {pair, "open /none"},
	} {
		t.Run(name, func(t *testing.T) {
			err := execute(append([]string{"-out", filepath.Join(t.TempDir(), "out")}, tc.args...))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v, want %q", err, tc.want)
			}
		})
	}
}

// The port is free again before the proxy binds it. On a shared address another
// proxy could take it and answer this one's client.
func TestProxiesUseSeparateAddresses(t *testing.T) {
	seen := map[string]bool{"127.0.0.1": true}
	for range 20 {
		addr, err := freeAddress(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatal(err)
		}
		if seen[host] || !net.ParseIP(host).IsLoopback() {
			t.Fatalf("address %s is shared or not loopback", addr)
		}
		seen[host] = true
		for _, other := range []string{net.JoinHostPort("127.0.0.1", port), addr} {
			ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", other)
			if err != nil {
				if other != addr { // an unrelated program can hold this one
					continue
				}
				t.Fatal(err)
			}
			defer func() { _ = ln.Close() }()
		}
	}
}
