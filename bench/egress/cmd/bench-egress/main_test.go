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

	"github.com/luckyPipewrench/pipelock/bench/egress/harness"
)

func TestCheckReportErrors(t *testing.T) {
	t.Parallel()

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	tests := []struct {
		name      string
		ctx       context.Context
		report    *Report
		wantErr   bool
		wantSubst string
	}{
		{
			name:   "clean report passes",
			ctx:    context.Background(),
			report: &Report{},
		},
		{
			name:      "canceled context fails",
			ctx:       canceledCtx,
			report:    &Report{},
			wantErr:   true,
			wantSubst: "benchmark canceled",
		},
		{
			name: "http error fails",
			ctx:  context.Background(),
			report: &Report{
				Latency: LatencyResults{HTTP: harness.TransportResult{Error: "dial refused"}},
			},
			wantErr:   true,
			wantSubst: "http: dial refused",
		},
		{
			name: "sse error fails",
			ctx:  context.Background(),
			report: &Report{
				Latency: LatencyResults{SSE: harness.TransportResult{Error: "stream broken"}},
			},
			wantErr:   true,
			wantSubst: "sse: stream broken",
		},
		{
			name: "toolchain error fails",
			ctx:  context.Background(),
			report: &Report{
				Latency: LatencyResults{Toolchain: harness.TransportResult{Error: "bad status"}},
			},
			wantErr:   true,
			wantSubst: "toolchain: bad status",
		},
		{
			name: "websocket error fails",
			ctx:  context.Background(),
			report: &Report{
				Latency: LatencyResults{WebSocket: harness.TransportResult{Error: "upgrade failed"}},
			},
			wantErr:   true,
			wantSubst: "websocket: upgrade failed",
		},
		{
			name: "mcp_stdio error fails",
			ctx:  context.Background(),
			report: &Report{
				Latency: LatencyResults{MCPStdio: harness.TransportResult{Error: "eof"}},
			},
			wantErr:   true,
			wantSubst: "mcp_stdio: eof",
		},
		{
			name: "memory error fails",
			ctx:  context.Background(),
			report: &Report{
				Memory: harness.MemoryResult{Error: "proc read failed"},
			},
			wantErr:   true,
			wantSubst: "memory: proc read failed",
		},
		{
			name: "cold start error fails",
			ctx:  context.Background(),
			report: &Report{
				ColdStart: []harness.ColdStartResult{
					{Config: "minimal"},
					{Config: "default", Error: "context canceled"},
				},
			},
			wantErr:   true,
			wantSubst: "cold_start[default]: context canceled",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := checkReportErrors(tc.ctx, tc.report)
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

func TestWriteJSON_AtomicAndPreservesExistingOnError(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	outPath := filepath.Join(dir, "results.json")

	first := &Report{BenchVersion: "0.1.0", Mode: "quick"}
	if err := writeJSON(outPath, first); err != nil {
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
	if err := writeJSON(outPath, second); err != nil {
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

	// Attempting to write onto a directory path fails on rename and must leave
	// no leftover temp file in the parent directory.
	dirTarget := filepath.Join(dir, "existing-dir")
	if err := os.Mkdir(dirTarget, 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := writeJSON(dirTarget, second); err == nil {
		t.Fatal("expected error writing JSON onto directory path, got nil")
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

func TestRunWithContext_PreservesExistingOutputOnCancel(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	binA := filepath.Join(dir, "pipelock")
	binB := filepath.Join(dir, "mcpstdio")
	if err := os.WriteFile(binA, []byte("#!/bin/sh\nexit 0\n"), 0o600); err != nil {
		t.Fatalf("write stub binary: %v", err)
	}
	if err := os.WriteFile(binB, []byte("#!/bin/sh\nexit 0\n"), 0o600); err != nil {
		t.Fatalf("write stub binary: %v", err)
	}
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
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("runWithContext error = %v, want context.Canceled", err)
	}

	got, readErr := os.ReadFile(filepath.Clean(outPath))
	if readErr != nil {
		t.Fatalf("read %s: %v", outPath, readErr)
	}
	if string(got) != string(sentinel) {
		t.Fatalf("existing output was modified on cancel: got %q, want %q", got, sentinel)
	}
}
