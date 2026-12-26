// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"sync/atomic"
	"testing"
	"time"
	"weak"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/edition"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func TestReturnIdleMemory(t *testing.T) {
	const mib = 1 << 20
	for _, tc := range []struct {
		name string
		// readings holds the bytes allocated so far: at the start, then at each tick.
		readings []uint64
		want     []int // the ticks that returned memory
	}{
		{"after startup, once", []uint64{100 * mib, 100 * mib, 100 * mib, 100 * mib}, []int{1}},
		{"not while busy", []uint64{0, 90 * mib, 180 * mib, 182 * mib}, nil},
		{"when the work ends", []uint64{0, 90 * mib, 180 * mib, 180*mib + 10}, []int{3}},
		{"again after more work", []uint64{50 * mib, 50 * mib, 90 * mib, 90 * mib, 90 * mib}, []int{1, 3}},
		{"not for a little work", []uint64{50 * mib, 50 * mib, 60 * mib, 60 * mib}, []int{1}},
		{"small work adds up", []uint64{50 * mib, 50 * mib, 60 * mib, 60 * mib, 70 * mib, 70 * mib}, []int{1, 5}},
		{"no reading available", []uint64{0, 0, 0}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ticks := make(chan time.Time)
			done := make(chan struct{})
			at := -1
			var got []int
			go func() {
				defer close(done)
				returnIdleMemory(ctx, ticks, func() uint64 { at++; return tc.readings[at] }, func() { got = append(got, at) })
			}()
			for range tc.readings[1:] {
				ticks <- time.Time{}
			}
			cancel()
			<-done
			if !slices.Equal(got, tc.want) {
				t.Fatalf("returned memory at ticks %v, want %v", got, tc.want)
			}
		})
	}
}

func TestAllocatedBytesCountsAllocations(t *testing.T) {
	before := allocatedBytes()
	block := make([]byte, 8<<20)
	after := allocatedBytes()
	goruntime.KeepAlive(block)
	if before == 0 || after-before < 8<<20 {
		t.Fatalf("allocated %d then %d after 8 MiB more", before, after)
	}
}

func TestMcpProxyCmd_ReturnsIdleMemoryWhileItRuns(t *testing.T) {
	running := func() bool {
		stacks := make([]byte, 4<<20)
		return bytes.Contains(stacks[:goruntime.Stack(stacks, true)], []byte("runtime.returnIdleMemory("))
	}
	if running() {
		t.Fatal("an earlier proxy still runs it")
	}
	waitFor, stop := runIdleProxy(t)
	waitFor("it to start", running)
	stop()
	waitFor("it to end", func() bool { return !running() })
}

// The startup scanner only resolves the profile. Its tables are as large as
// those of the scanner that does the work.
func TestMcpProxyCmd_LetsTheStartupScannerGo(t *testing.T) {
	var startup atomic.Pointer[weak.Pointer[scanner.Scanner]]
	newEdition := edition.NewEditionFunc
	t.Cleanup(func() { edition.NewEditionFunc = newEdition })
	edition.NewEditionFunc = func(cfg *config.Config, sc *scanner.Scanner) (edition.Edition, error) {
		kept := weak.Make(sc)
		startup.CompareAndSwap(nil, &kept)
		return newEdition(cfg, sc)
	}
	waitFor, _ := runIdleProxy(t)
	waitFor("the startup scanner to be freed", func() bool {
		goruntime.GC()
		kept := startup.Load()
		return kept != nil && kept.Value() == nil
	})
}

func TestLimitStdioProxyCPUs(t *testing.T) {
	before := goruntime.GOMAXPROCS(0)
	t.Cleanup(func() { goruntime.GOMAXPROCS(before) })
	for _, tc := range []struct {
		name         string
		chosen       string
		machine, use int
	}{
		{"large machine", "", 32, 4},
		{"small machine", "", 2, 2},
		{"operator's choice", "32", 32, 32},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("GOMAXPROCS", tc.chosen)
			goruntime.GOMAXPROCS(tc.machine)
			restore := limitStdioProxyCPUs()
			if got := goruntime.GOMAXPROCS(0); got != tc.use {
				t.Errorf("uses %d CPUs, want %d", got, tc.use)
			}
			restore()
			if got := goruntime.GOMAXPROCS(0); got != tc.machine {
				t.Errorf("leaves %d CPUs, want %d", got, tc.machine)
			}
		})
	}
}

func TestMcpProxyCmd_LimitsCPUsForOneClient(t *testing.T) {
	before := goruntime.GOMAXPROCS(stdioProxyCPUs + 4)
	t.Cleanup(func() { goruntime.GOMAXPROCS(before) })
	t.Setenv("GOMAXPROCS", "")
	waitFor, stop := runIdleProxy(t)
	waitFor("the limit", func() bool { return goruntime.GOMAXPROCS(0) == stdioProxyCPUs })
	stop()
	waitFor("the limit to end", func() bool { return goruntime.GOMAXPROCS(0) == stdioProxyCPUs+4 })
}

// runIdleProxy runs a proxy whose client says nothing. waitFor fails the test
// when a condition doesn't come true while the proxy runs or, after stop, ends.
func runIdleProxy(t *testing.T) (waitFor func(string, func() bool), stop func()) {
	t.Helper()
	configPath := filepath.Join(t.TempDir(), "pipelock.yaml")
	if err := os.WriteFile(configPath, []byte("mode: balanced\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	inputR, inputW := io.Pipe()
	cmd := McpCmd()
	cmd.SetIn(inputR)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"proxy", "--config", configPath, "--env", "PIPELOCK_TEST_MCP_HELPER=1", "--", os.Args[0], "-test.run=TestMCPRuntimeHelperProcess$"})
	stopped := false
	closeInput := func() {
		_ = inputW.Close()
		_ = inputR.Close()
	}
	done := runJoined(t, ctx, func(runCtx context.Context) error {
		cmd.SetContext(runCtx)
		return cmd.Execute()
	}, closeInput)
	deadline := time.Now().Add(testwait.Deadline(mcpChildProcessDeadline))
	waitFor = func(what string, ready func() bool) {
		t.Helper()
		for !ready() {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", what)
			}
			select {
			case err := <-done:
				if !stopped {
					t.Fatalf("proxy ended early: %v", err)
				}
				done = nil
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	return waitFor, func() { stopped = true; closeInput() }
}
