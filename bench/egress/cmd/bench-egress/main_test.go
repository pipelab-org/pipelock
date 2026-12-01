// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/bench/egress/harness"
)

func populatedReport() *Report {
	sample := harness.TransportResult{
		Direct:  harness.Stats{N: 1},
		Proxied: harness.Stats{N: 1},
	}
	return &Report{
		Latency: LatencyResults{
			HTTP:      sample,
			SSE:       sample,
			Toolchain: sample,
			WebSocket: sample,
			MCPStdio:  sample,
		},
		Memory: harness.MemoryResult{
			Samples: []harness.MemorySample{{RSSKB: 1024}},
		},
		ColdStart: []harness.ColdStartResult{
			{
				Config:         "minimal",
				ProcessStarted: harness.Stats{N: 1},
				HealthReady:    harness.Stats{N: 1},
				FirstRequest:   harness.Stats{N: 1},
			},
		},
	}
}

func TestValidateFlags(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		f         flags
		wantErr   bool
		wantSubst string
	}{
		{
			name: "valid quick flags",
			f:    flags{iterations: 10, warmup: 2, coldStartIter: 1, memoryInterval: 10 * time.Second},
		},
		{
			name: "valid release flags",
			f:    flags{iterations: 100, warmup: 10, coldStartIter: 3, memoryDuration: time.Minute, memoryInterval: 5 * time.Second},
		},
		{
			name:      "negative iterations",
			f:         flags{iterations: -1, memoryInterval: time.Second},
			wantErr:   true,
			wantSubst: "--iterations",
		},
		{
			name:      "negative warmup",
			f:         flags{warmup: -1, memoryInterval: time.Second},
			wantErr:   true,
			wantSubst: "--warmup",
		},
		{
			name:      "negative coldstart iterations",
			f:         flags{coldStartIter: -1, memoryInterval: time.Second},
			wantErr:   true,
			wantSubst: "--coldstart-iterations",
		},
		{
			name:      "negative memory duration",
			f:         flags{memoryDuration: -time.Second, memoryInterval: time.Second},
			wantErr:   true,
			wantSubst: "--memory-duration",
		},
		{
			name:      "negative memory interval",
			f:         flags{memoryInterval: -time.Second},
			wantErr:   true,
			wantSubst: "--memory-interval",
		},
		{
			name:      "zero memory interval with memory enabled",
			f:         flags{memoryDuration: time.Second, memoryInterval: 0},
			wantErr:   true,
			wantSubst: "--memory-interval",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := validateFlags(tc.f)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tc.wantSubst)
				}
				if !strings.Contains(err.Error(), tc.wantSubst) {
					t.Fatalf("error %q does not contain %q", err.Error(), tc.wantSubst)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestCheckReportErrors(t *testing.T) {
	t.Parallel()

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	fullFlags := flags{
		iterations:     1,
		coldStartIter:  1,
		memoryDuration: time.Second,
		memoryInterval: time.Second,
	}

	tests := []struct {
		name      string
		ctx       context.Context
		f         flags
		report    *Report
		wantErr   bool
		wantSubst string
	}{
		{
			name:   "clean populated report passes",
			ctx:    context.Background(),
			f:      fullFlags,
			report: populatedReport(),
		},
		{
			name:      "canceled context fails",
			ctx:       canceledCtx,
			f:         fullFlags,
			report:    populatedReport(),
			wantErr:   true,
			wantSubst: "benchmark canceled",
		},
		{
			name: "http error fails",
			ctx:  context.Background(),
			f:    flags{},
			report: &Report{
				Latency: LatencyResults{HTTP: harness.TransportResult{Error: "dial refused"}},
			},
			wantErr:   true,
			wantSubst: "http: dial refused",
		},
		{
			name: "sse error fails",
			ctx:  context.Background(),
			f:    flags{},
			report: &Report{
				Latency: LatencyResults{SSE: harness.TransportResult{Error: "stream broken"}},
			},
			wantErr:   true,
			wantSubst: "sse: stream broken",
		},
		{
			name: "toolchain error fails",
			ctx:  context.Background(),
			f:    flags{},
			report: &Report{
				Latency: LatencyResults{Toolchain: harness.TransportResult{Error: "bad status"}},
			},
			wantErr:   true,
			wantSubst: "toolchain: bad status",
		},
		{
			name: "websocket error fails",
			ctx:  context.Background(),
			f:    flags{},
			report: &Report{
				Latency: LatencyResults{WebSocket: harness.TransportResult{Error: "upgrade failed"}},
			},
			wantErr:   true,
			wantSubst: "websocket: upgrade failed",
		},
		{
			name: "mcp_stdio error fails",
			ctx:  context.Background(),
			f:    flags{},
			report: &Report{
				Latency: LatencyResults{MCPStdio: harness.TransportResult{Error: "eof"}},
			},
			wantErr:   true,
			wantSubst: "mcp_stdio: eof",
		},
		{
			name: "missing latency samples fail when iterations enabled",
			ctx:  context.Background(),
			f:    flags{iterations: 5},
			report: func() *Report {
				r := populatedReport()
				r.Latency.HTTP.Proxied.N = 0
				return r
			}(),
			wantErr:   true,
			wantSubst: "http: no samples collected",
		},
		{
			name: "memory error fails",
			ctx:  context.Background(),
			f:    flags{},
			report: &Report{
				Memory: harness.MemoryResult{Error: "proc read failed"},
			},
			wantErr:   true,
			wantSubst: "memory: proc read failed",
		},
		{
			name: "transient metrics scrape error with samples passes",
			ctx:  context.Background(),
			f:    fullFlags,
			report: func() *Report {
				r := populatedReport()
				r.Memory.Error = "metrics scrape: context deadline exceeded"
				return r
			}(),
		},
		{
			name: "metrics scrape error without samples fails",
			ctx:  context.Background(),
			f:    fullFlags,
			report: func() *Report {
				r := populatedReport()
				r.Memory.Samples = nil
				r.Memory.Error = "metrics scrape: connection refused"
				return r
			}(),
			wantErr:   true,
			wantSubst: "memory: metrics scrape: connection refused",
		},
		{
			name: "missing memory samples fail when memory enabled",
			ctx:  context.Background(),
			f:    fullFlags,
			report: func() *Report {
				r := populatedReport()
				r.Memory.Samples = nil
				return r
			}(),
			wantErr:   true,
			wantSubst: "memory: no samples collected",
		},
		{
			name: "cold start error fails",
			ctx:  context.Background(),
			f:    flags{},
			report: &Report{
				ColdStart: []harness.ColdStartResult{
					{Config: "minimal"},
					{Config: "default", Error: "context canceled"},
				},
			},
			wantErr:   true,
			wantSubst: "cold_start[default]: context canceled",
		},
		{
			name: "empty cold start slice fails when cold start enabled",
			ctx:  context.Background(),
			f:    fullFlags,
			report: func() *Report {
				r := populatedReport()
				r.ColdStart = nil
				return r
			}(),
			wantErr:   true,
			wantSubst: "cold_start: no results collected",
		},
		{
			name: "zero cold start samples fail when cold start enabled",
			ctx:  context.Background(),
			f:    fullFlags,
			report: func() *Report {
				r := populatedReport()
				r.ColdStart[0].FirstRequest.N = 0
				return r
			}(),
			wantErr:   true,
			wantSubst: "cold_start[minimal]: no samples collected",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := checkReportErrors(tc.ctx, tc.f, tc.report)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tc.wantSubst)
				}
				if !strings.Contains(err.Error(), tc.wantSubst) {
					t.Fatalf("error %q does not contain %q", err.Error(), tc.wantSubst)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestFinalizeReport_PreservesExistingOnError(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	outPath := filepath.Join(dir, "results.json")
	sentinel := []byte("{\"bench_version\":\"0.1.0\",\"mode\":\"good-prior-run\"}\n")
	if err := os.WriteFile(outPath, sentinel, 0o600); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}

	bad := populatedReport()
	bad.Latency.HTTP.Error = "upstream reset"
	err := finalizeReport(context.Background(), flags{output: outPath, iterations: 1, coldStartIter: 1}, bad)
	if err == nil {
		t.Fatal("expected finalizeReport error for failed measurement, got nil")
	}

	got, readErr := os.ReadFile(filepath.Clean(outPath))
	if readErr != nil {
		t.Fatalf("read %s: %v", outPath, readErr)
	}
	if string(got) != string(sentinel) {
		t.Fatalf("existing output was overwritten on report error: got %q, want %q", got, sentinel)
	}
}

func TestWriteJSON_AtomicAndPreservesExisting(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	outPath := filepath.Join(dir, "results.json")
	ctx := context.Background()

	first := &Report{BenchVersion: "0.1.0", Mode: "quick"}
	if err := writeJSON(ctx, outPath, first); err != nil {
		t.Fatalf("first writeJSON: %v", err)
	}
	info, err := os.Stat(outPath)
	if err != nil {
		t.Fatalf("stat %s: %v", outPath, err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("mode = %o, want 0600", perm)
	}

	second := &Report{BenchVersion: "0.1.0", Mode: "release"}
	if err := writeJSON(ctx, outPath, second); err != nil {
		t.Fatalf("second writeJSON: %v", err)
	}
	raw, err := os.ReadFile(filepath.Clean(outPath))
	if err != nil {
		t.Fatalf("read %s: %v", outPath, err)
	}
	var decoded Report
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if decoded.Mode != "release" {
		t.Fatalf("decoded mode = %q, want release", decoded.Mode)
	}

	// Verify no temp files were left behind.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "results.json" {
		t.Fatalf("unexpected directory entries: %v", entries)
	}

	// Canceled context must abort before renaming onto the existing good report.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	third := &Report{BenchVersion: "0.1.0", Mode: "canceled-run"}
	if err := writeJSON(canceledCtx, outPath, third); !errors.Is(err, context.Canceled) {
		t.Fatalf("writeJSON with canceled ctx = %v, want context.Canceled", err)
	}
	afterCancel, err := os.ReadFile(filepath.Clean(outPath))
	if err != nil {
		t.Fatalf("read after canceled write: %v", err)
	}
	if string(afterCancel) != string(raw) {
		t.Fatalf("canceled writeJSON modified existing output: got %q, want %q", afterCancel, raw)
	}
	entries, err = os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir after canceled write: %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".bench-egress-") {
			t.Fatalf("leftover temp file after canceled write: %s", e.Name())
		}
	}

	// Attempting to write onto a non-regular path (such as an existing directory
	// or FIFO) must fail before staging any temp file.
	dirTarget := filepath.Join(dir, "existing-dir")
	if err := os.Mkdir(dirTarget, 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := writeJSON(ctx, dirTarget, second); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("writeJSON onto directory = %v, want not a regular file error", err)
	}
	entries, err = os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir after failed write: %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".bench-egress-") {
			t.Fatalf("leftover temp file after failed write: %s", e.Name())
		}
	}
}

func TestWriteJSON_PreservesSymlink(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	canonical := filepath.Join(dir, "canonical.json")
	if err := os.WriteFile(canonical, []byte("{\"mode\":\"old\"}\n"), 0o600); err != nil {
		t.Fatalf("write canonical: %v", err)
	}
	linkPath := filepath.Join(dir, "latest.json")
	if err := os.Symlink(canonical, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	if err := writeJSON(context.Background(), linkPath, &Report{BenchVersion: "0.1.0", Mode: "updated"}); err != nil {
		t.Fatalf("writeJSON through symlink: %v", err)
	}

	linfo, err := os.Lstat(linkPath)
	if err != nil {
		t.Fatalf("lstat %s: %v", linkPath, err)
	}
	if linfo.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("expected %s to remain a symlink, got mode %v", linkPath, linfo.Mode())
	}

	raw, err := os.ReadFile(filepath.Clean(canonical))
	if err != nil {
		t.Fatalf("read canonical: %v", err)
	}
	var decoded Report
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal canonical: %v", err)
	}
	if decoded.Mode != "updated" {
		t.Fatalf("canonical mode = %q, want updated", decoded.Mode)
	}

	// Dangling symlink (first publish before canonical target exists) must
	// create the target and preserve the symlink.
	danglingTarget := filepath.Join(dir, "first-publish.json")
	danglingLink := filepath.Join(dir, "dangling.json")
	if err := os.Symlink(danglingTarget, danglingLink); err != nil {
		t.Fatalf("dangling symlink: %v", err)
	}
	if err := writeJSON(context.Background(), danglingLink, &Report{BenchVersion: "0.1.0", Mode: "first"}); err != nil {
		t.Fatalf("writeJSON through dangling symlink: %v", err)
	}
	linfo, err = os.Lstat(danglingLink)
	if err != nil {
		t.Fatalf("lstat %s: %v", danglingLink, err)
	}
	if linfo.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("expected %s to remain a symlink, got mode %v", danglingLink, linfo.Mode())
	}
	raw, err = os.ReadFile(filepath.Clean(danglingTarget))
	if err != nil {
		t.Fatalf("read dangling target: %v", err)
	}
	var firstDecoded Report
	if err := json.Unmarshal(raw, &firstDecoded); err != nil {
		t.Fatalf("unmarshal dangling target: %v", err)
	}
	if firstDecoded.Mode != "first" {
		t.Fatalf("dangling target mode = %q, want first", firstDecoded.Mode)
	}

	// Symlink destination containing ".." after an intermediate directory
	// symlink must resolve through the symlinked directory rather than
	// lexically collapsing to the outer directory.
	subChild := filepath.Join(dir, "sub", "child")
	if err := os.MkdirAll(subChild, 0o750); err != nil {
		t.Fatalf("mkdir sub/child: %v", err)
	}
	if err := os.Symlink(subChild, filepath.Join(dir, "nested")); err != nil {
		t.Fatalf("symlink nested: %v", err)
	}
	outerFile := filepath.Join(dir, "out.json")
	outerSentinel := []byte("{\"mode\":\"outer-untouched\"}\n")
	if err := os.WriteFile(outerFile, outerSentinel, 0o600); err != nil {
		t.Fatalf("write outer sentinel: %v", err)
	}
	reportLink := filepath.Join(dir, "report.json")
	if err := os.Symlink("nested/../out.json", reportLink); err != nil {
		t.Fatalf("symlink report.json: %v", err)
	}
	if err := writeJSON(context.Background(), reportLink, &Report{BenchVersion: "0.1.0", Mode: "sub-out"}); err != nil {
		t.Fatalf("writeJSON through nested/../out.json symlink: %v", err)
	}
	gotOuter, err := os.ReadFile(filepath.Clean(outerFile))
	if err != nil {
		t.Fatalf("read outer file: %v", err)
	}
	if string(gotOuter) != string(outerSentinel) {
		t.Fatalf("outer file was overwritten: got %q, want %q", gotOuter, outerSentinel)
	}
	gotSub, err := os.ReadFile(filepath.Clean(filepath.Join(dir, "sub", "out.json")))
	if err != nil {
		t.Fatalf("read sub/out.json: %v", err)
	}
	var subDecoded Report
	if err := json.Unmarshal(gotSub, &subDecoded); err != nil {
		t.Fatalf("unmarshal sub/out.json: %v", err)
	}
	if subDecoded.Mode != "sub-out" {
		t.Fatalf("sub/out.json mode = %q, want sub-out", subDecoded.Mode)
	}

	// Relative symlink reached through an intermediate directory symlink with
	// ".." (nested/../latest-sub.json where sub/latest-sub.json -> rel-out.json)
	// must publish to sub/rel-out.json, not dir/rel-out.json.
	if err := os.Symlink("rel-out.json", filepath.Join(dir, "sub", "latest-sub.json")); err != nil {
		t.Fatalf("symlink sub/latest-sub.json: %v", err)
	}
	outerRel := filepath.Join(dir, "rel-out.json")
	if err := os.WriteFile(outerRel, outerSentinel, 0o600); err != nil {
		t.Fatalf("write outer rel-out.json: %v", err)
	}
	if err := writeJSON(context.Background(), dir+string(os.PathSeparator)+"nested/../latest-sub.json", &Report{BenchVersion: "0.1.0", Mode: "sub-rel"}); err != nil {
		t.Fatalf("writeJSON through nested/../latest-sub.json: %v", err)
	}
	gotOuterRel, err := os.ReadFile(filepath.Clean(outerRel))
	if err != nil {
		t.Fatalf("read outer rel-out.json: %v", err)
	}
	if string(gotOuterRel) != string(outerSentinel) {
		t.Fatalf("outer rel-out.json was overwritten: got %q, want %q", gotOuterRel, outerSentinel)
	}
	gotSubRel, err := os.ReadFile(filepath.Clean(filepath.Join(dir, "sub", "rel-out.json")))
	if err != nil {
		t.Fatalf("read sub/rel-out.json: %v", err)
	}
	var subRelDecoded Report
	if err := json.Unmarshal(gotSubRel, &subRelDecoded); err != nil {
		t.Fatalf("unmarshal sub/rel-out.json: %v", err)
	}
	if subRelDecoded.Mode != "sub-rel" {
		t.Fatalf("sub/rel-out.json mode = %q, want sub-rel", subRelDecoded.Mode)
	}

	// Symlink with a missing intermediate directory before ".."
	// (broken.json -> missing/../out.json) must fail rather than lexically
	// collapsing "missing/.." and overwriting the sibling out.json.
	brokenLink := filepath.Join(dir, "broken.json")
	if err := os.Symlink("missing/../out.json", brokenLink); err != nil {
		t.Fatalf("symlink broken.json: %v", err)
	}
	if err := writeJSON(context.Background(), brokenLink, &Report{BenchVersion: "0.1.0", Mode: "should-fail"}); err == nil {
		t.Fatal("expected error writing through missing/../out.json symlink, got nil")
	}
	gotOuterAfterBroken, err := os.ReadFile(filepath.Clean(outerFile))
	if err != nil {
		t.Fatalf("read outer file after broken symlink: %v", err)
	}
	if string(gotOuterAfterBroken) != string(outerSentinel) {
		t.Fatalf("outer file was overwritten through missing/../out.json: got %q, want %q", gotOuterAfterBroken, outerSentinel)
	}

	// Plain user path containing ".." with a not-yet-existing parent directory
	// must create the parent directory and publish cleanly.
	dotDotNew := dir + string(os.PathSeparator) + "sub" + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "new-results" + string(os.PathSeparator) + "results.json"
	if err := writeJSON(context.Background(), dotDotNew, &Report{BenchVersion: "0.1.0", Mode: "dotdot-new"}); err != nil {
		t.Fatalf("writeJSON with plain .. and absent parent: %v", err)
	}
	gotDotDot, err := os.ReadFile(filepath.Clean(filepath.Join(dir, "new-results", "results.json")))
	if err != nil {
		t.Fatalf("read new-results/results.json: %v", err)
	}
	var dotDotDecoded Report
	if err := json.Unmarshal(gotDotDot, &dotDotDecoded); err != nil {
		t.Fatalf("unmarshal new-results/results.json: %v", err)
	}
	if dotDotDecoded.Mode != "dotdot-new" {
		t.Fatalf("new-results/results.json mode = %q, want dotdot-new", dotDotDecoded.Mode)
	}

	// Plain user path traversing a symlinked directory followed by ".." and a
	// not-yet-existing child directory (nested/../absent-child/results.json)
	// must publish under sub/absent-child/results.json, NOT dir/absent-child/results.json.
	symlinkDotDotNew := dir + string(os.PathSeparator) + "nested" + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "absent-child" + string(os.PathSeparator) + "results.json"
	if err := writeJSON(context.Background(), symlinkDotDotNew, &Report{BenchVersion: "0.1.0", Mode: "symlink-dotdot-new"}); err != nil {
		t.Fatalf("writeJSON with nested/../absent-child/results.json: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "absent-child", "results.json")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("lexical path dir/absent-child/results.json should not exist (stat err = %v)", statErr)
	}
	gotSymlinkDotDot, err := os.ReadFile(filepath.Clean(filepath.Join(dir, "sub", "absent-child", "results.json")))
	if err != nil {
		t.Fatalf("read sub/absent-child/results.json: %v", err)
	}
	var symlinkDotDotDecoded Report
	if err := json.Unmarshal(gotSymlinkDotDot, &symlinkDotDotDecoded); err != nil {
		t.Fatalf("unmarshal sub/absent-child/results.json: %v", err)
	}
	if symlinkDotDotDecoded.Mode != "symlink-dotdot-new" {
		t.Fatalf("sub/absent-child/results.json mode = %q, want symlink-dotdot-new", symlinkDotDotDecoded.Mode)
	}
}

func TestWriteJSON_PreservesExistingMode(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	outPath := filepath.Join(dir, "shared.json")
	f, err := os.OpenFile(filepath.Clean(outPath), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatalf("create shared.json: %v", err)
	}
	if _, err := f.WriteString("{\"mode\":\"old\"}\n"); err != nil {
		_ = f.Close()
		t.Fatalf("write shared.json: %v", err)
	}
	if err := f.Chmod(0o644); err != nil {
		_ = f.Close()
		t.Fatalf("chmod shared.json: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close shared.json: %v", err)
	}

	if err := writeJSON(context.Background(), outPath, &Report{BenchVersion: "0.1.0", Mode: "preserved"}); err != nil {
		t.Fatalf("writeJSON onto 0644 file: %v", err)
	}
	info, err := os.Stat(outPath)
	if err != nil {
		t.Fatalf("stat shared.json: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o644 {
		t.Fatalf("mode = %o, want 0644", perm)
	}
}

func TestRunWithContext_EarlyCancelDoesNotSpawnPipelock(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	marker := filepath.Join(dir, "pipelock-invoked")
	binA := filepath.Join(dir, "pipelock")
	binB := filepath.Join(dir, "mcpstdio")
	stub := "#!/bin/sh\necho spawned > \"" + marker + "\"\nexit 0\n"
	writeExecStub := func(path, content string) {
		t.Helper()
		f, err := os.OpenFile(filepath.Clean(path), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			t.Fatalf("create stub binary: %v", err)
		}
		if _, err := f.WriteString(content); err != nil {
			_ = f.Close()
			t.Fatalf("write stub binary: %v", err)
		}
		if err := f.Chmod(0o700); err != nil {
			_ = f.Close()
			t.Fatalf("chmod stub binary: %v", err)
		}
		if err := f.Close(); err != nil {
			t.Fatalf("close stub binary: %v", err)
		}
	}
	writeExecStub(binA, stub)
	writeExecStub(binB, "#!/bin/sh\nexit 0\n")
	cfgDir := filepath.Join(dir, "configs")
	if err := os.MkdirAll(cfgDir, 0o750); err != nil {
		t.Fatalf("mkdir configs: %v", err)
	}
	for _, name := range []string{"minimal.yaml", "default.yaml", "full.yaml"} {
		if err := os.WriteFile(filepath.Join(cfgDir, name), []byte("version: 1\n"), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	outPath := filepath.Join(dir, "results.json")
	sentinel := []byte("{\"bench_version\":\"0.1.0\",\"mode\":\"good-prior-run\"}\n")
	if err := os.WriteFile(outPath, sentinel, 0o600); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := runWithContext(ctx, flags{
		pipelockBinary: binA,
		mcpStdioBinary: binB,
		configDir:      cfgDir,
		output:         outPath,
		iterations:     1,
		coldStartIter:  1,
		memoryInterval: time.Second,
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("runWithContext error = %v, want context.Canceled", err)
	}
	if _, statErr := os.Stat(marker); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("pipelock stub should not have been spawned on canceled context (stat err = %v)", statErr)
	}

	got, readErr := os.ReadFile(filepath.Clean(outPath))
	if readErr != nil {
		t.Fatalf("read %s: %v", outPath, readErr)
	}
	if string(got) != string(sentinel) {
		t.Fatalf("existing output was modified on cancel: got %q, want %q", got, sentinel)
	}

	// Non-regular output target must fail early in runWithContext before
	// spawning pipelock, even with a live context.
	badOutDir := filepath.Join(dir, "out-is-dir")
	if err := os.Mkdir(badOutDir, 0o750); err != nil {
		t.Fatalf("mkdir out-is-dir: %v", err)
	}
	err = runWithContext(context.Background(), flags{
		pipelockBinary: binA,
		mcpStdioBinary: binB,
		configDir:      cfgDir,
		output:         badOutDir,
		iterations:     1,
		coldStartIter:  1,
		memoryInterval: time.Second,
	})
	if err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("runWithContext with directory output = %v, want not a regular file error", err)
	}
	if _, statErr := os.Stat(marker); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("pipelock stub should not have been spawned for invalid output path (stat err = %v)", statErr)
	}
}
