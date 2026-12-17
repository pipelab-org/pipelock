// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/mcp"
	"github.com/luckyPipewrench/pipelock/internal/mcp/transport"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func testMCPEvidenceManager(t *testing.T, mode egressevidence.Transport, dir string) *mcpEgressEvidenceManager {
	t.Helper()
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = []config.DLPPattern{{Name: "ExampleMarker", Regex: "BENIGN_EGRESS_MARKER", Severity: config.SeverityMedium}}
	cfg.FlightRecorder.Enabled = true
	cfg.FlightRecorder.Dir = dir
	enabled := true
	cfg.FlightRecorder.EvidenceHealth.Enabled = &enabled
	cfg.CrossRequestDetection.Enabled = true
	cfg.CrossRequestDetection.FragmentReassembly.Enabled = true
	cfg.MCPInputScanning.Enabled = true
	cfg.A2AScanning.Enabled = true
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.ScanHeaders = true
	cfg.ApplyDefaults()
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	stats := metrics.New()
	stats.SetEvidenceHealthFunc(func() (metrics.EvidenceHealthStats, bool) {
		return metrics.EvidenceHealthStats{LocalRecorderOperational: true, DurabilityInvariantOK: true}, true
	})
	m, err := newMCPEgressEvidenceManager(cfg, key, sc, stats, mode, "https://api.vendor.example")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close(true) })
	return m
}

func mcpStats(t *testing.T, m *mcpEgressEvidenceManager) metrics.EgressEvidenceStats {
	t.Helper()
	w := httptest.NewRecorder()
	m.metrics.StatsHandler()(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/stats", nil))
	var data struct {
		Evidence metrics.EgressEvidenceStats `json:"egress_evidence"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &data); err != nil {
		t.Fatal(err)
	}
	if data.Evidence.Scope != string(m.mode) || data.Evidence.ProcessID == "" {
		t.Fatalf("missing scope: %+v", data.Evidence)
	}
	return data.Evidence
}

func mcpReport(t *testing.T, m *mcpEgressEvidenceManager) EgressEvidenceReportFile {
	t.Helper()
	path := filepath.Join(m.recDir, "egress-evidence", string(m.mode)+"-last-report.json")
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	var report EgressEvidenceReportFile
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	return report
}

func TestMCPEgressEvidenceLifecycle(t *testing.T) {
	dir := t.TempDir()
	for _, mode := range []egressevidence.Transport{egressevidence.TransportMCPStdio, egressevidence.TransportMCPHTTPUpstream, egressevidence.TransportMCPHTTPListener, egressevidence.TransportMCPWS} {
		t.Run(string(mode), func(t *testing.T) {
			m := testMCPEvidenceManager(t, mode, dir)
			initial := mcpReport(t, m)
			stats := mcpStats(t, m)
			if stats.CurrentRun == nil || stats.LastClosedRun != nil || initial.Scope != stats.Scope || initial.ProcessID != stats.ProcessID || initial.RunSession != stats.CurrentRun.RunSession || initial.Report.Status != "unverified" {
				t.Fatalf("startup: %+v %+v", stats, initial)
			}
			opts := mcp.MCPProxyOpts{Scanner: m.active.sc, PolicyHash: m.active.policyHash}
			m.attach(&opts)
			m.ObserveInterval(time.Now())
			expected := "checked_no_findings"
			if mode == egressevidence.TransportMCPStdio {
				expected = "findings"
				input := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"BENIGN_EGRESS_MARKER"}}}` + "\n")
				mcp.ForwardScannedInput(transport.NewStdioReader(input), transport.NewStdioWriter(io.Discard), io.Discard, config.ActionWarn, config.ActionBlock, make(chan mcp.BlockedRequest, 1), nil, mcp.NewRequestTracker(), opts)
			}
			if err := m.Close(false); err != nil {
				t.Fatal(err)
			}
			final := mcpReport(t, m)
			stats = mcpStats(t, m)
			if !ReportFileMatchesStats(final, stats) || stats.CurrentRun != nil || final.Report.Status != expected {
				t.Fatalf("close: %+v %+v", final, stats)
			}
			if expected == "findings" && final.Report.Observed.Paired != 1 {
				t.Fatal("missing signed pair")
			}
		})
	}
	entries, err := os.ReadDir(filepath.Join(dir, egressEvidenceSubdir))
	if err != nil || len(entries) != 4 {
		t.Fatalf("scoped files %v: %v", entries, err)
	}
}

func TestMCPEgressEvidenceHealth(t *testing.T) {
	for _, scenario := range []string{"fault", "missing", "disabled", "startup", "drain", "sampler"} {
		t.Run(scenario, func(t *testing.T) {
			m := testMCPEvidenceManager(t, egressevidence.TransportMCPStdio, t.TempDir())
			if scenario != "startup" {
				m.ActivateCurrent()
			}
			switch scenario {
			case "fault":
				m.metrics.RecordFsyncError(false, 1)
			case "missing":
				m.metrics.SetEvidenceHealthFunc(nil)
			case "disabled":
				m.active.cfg.A2AScanning.Enabled = false
			case "drain":
				m.drainTimeout = time.Millisecond
				release, _ := m.active.run.BeginUse()
				defer release()
			case "sampler":
				m.healthInterval = time.Millisecond
				m.healthCheckFn = func() bool { return false }
				ctx, cancel := context.WithCancel(t.Context())
				var wg sync.WaitGroup
				m.Start(ctx, &wg)
				testwait.For(t, 2*time.Second, m.active.run.Interrupted, "health interruption")
				cancel()
				wg.Wait()
				m.healthCheckFn = m.defaultHealthCheck
			}
			m.ObserveInterval(time.Now())
			if err := m.Close(false); err != nil {
				t.Fatal(err)
			}
			if r := mcpReport(t, m); r.Report.Status != "unverified" {
				t.Fatalf("unexpected report: %+v", r)
			}
		})
	}
}

func TestMCPEgressEvidenceTimeouts(t *testing.T) {
	for _, stage := range []string{"probe", "close", "publish", "rename"} {
		t.Run(stage, func(t *testing.T) {
			m := testMCPEvidenceManager(t, egressevidence.TransportMCPStdio, t.TempDir())
			m.ActivateCurrent()
			m.probeTimeout = 50 * time.Millisecond
			m.closeTimeout = 75 * time.Millisecond
			m.drainTimeout = 25 * time.Millisecond
			stall := make(chan struct{})
			release := sync.OnceFunc(func() { close(stall) })
			defer release()
			switch stage {
			case "probe":
				m.healthCheckFn = func() bool { <-stall; return true }
			case "close":
				m.closeRecFn = func(r *recorder.Recorder) error { <-stall; return r.Close() }
			case "publish":
				m.syncTempFn = func(*os.File) error { <-stall; return nil }
			case "rename":
				m.renameReportFn = func(a, b string) error { <-stall; return os.Rename(a, b) }
			}
			done := make(chan error, 1)
			go func() { done <- m.Close(false) }()
			select {
			case err := <-done:
				if err == nil || !strings.Contains(err.Error(), "timed out") {
					t.Fatalf("close: %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("unbounded close")
			}
			m.syncTempFn = nil
			m.renameReportFn = nil
			release()
			m.retireWG.Wait()
			stats := mcpStats(t, m)
			if stats.LastClosedRun == nil || stats.LastClosedRun.Status != "unverified" || mcpReport(t, m).Report.Status != "unverified" {
				t.Fatalf("timeout masked: %+v", stats)
			}
		})
	}
}

func TestMCPEgressEvidenceConcurrentRotation(t *testing.T) {
	m := testMCPEvidenceManager(t, egressevidence.TransportMCPHTTPListener, t.TempDir())
	m.ActivateCurrent()
	entered, stall := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(stall) })
	defer release()
	first := sync.OnceFunc(func() { close(entered) })
	m.syncDirFn = func(string) error { first(); <-stall; return nil }
	old := m.RunPtr().Load()
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			next, unpin, err := m.RotateOnCapacity(old)
			if err != nil {
				t.Error(err)
				return
			}
			defer unpin()
			if next == old {
				t.Error("retired run returned")
			}
		})
	}
	wg.Wait()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("no directory sync")
	}
	stats := mcpStats(t, m)
	if stats.CurrentRun == nil || stats.LastClosedRun == nil || stats.CurrentRun.Generation != 2 || stats.LastClosedRun.Generation != 1 {
		t.Fatalf("generation mismatch: %+v", stats)
	}
	_, unpin, err := m.RotateOnCapacity(m.RunPtr().Load())
	if err != nil {
		t.Fatal(err)
	}
	unpin()
	testwait.For(t, 3*time.Second, func() bool {
		stats, _ := m.Stats()
		return stats.LastClosedRun != nil && stats.LastClosedRun.Generation == 2
	}, "second publication during stalled directory sync")
	release()
	if err := m.Close(false); err != nil {
		t.Fatal(err)
	}
	stats = mcpStats(t, m)
	if !ReportFileMatchesStats(mcpReport(t, m), stats) || stats.LastClosedRun.Generation != 3 {
		t.Fatal("latest generation lost")
	}
}

func TestMCPEgressEvidenceCommand(t *testing.T) {
	_, key := writeReceiptSigningKey(t)
	for _, scenario := range []string{"signed", "unsigned", "disabled", "required"} {
		t.Run(scenario, func(t *testing.T) {
			dir := t.TempDir()
			signing := key
			if scenario == "unsigned" {
				signing = ""
			}
			path := writeMCPProxyConfig(t, dir, signing, scenario != "disabled")
			if scenario == "unsigned" {
				b, err := os.ReadFile(filepath.Clean(path))
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(strings.Replace(string(b), "flight_recorder:", "flight_recorder:\n  sign_checkpoints: false", 1)), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if scenario == "required" {
				if err := os.WriteFile(filepath.Join(dir, egressEvidenceSubdir), []byte("not a directory"), 0o600); err != nil {
					t.Fatal(err)
				}
				b, err := os.ReadFile(filepath.Clean(path))
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(strings.Replace(string(b), "flight_recorder:", "flight_recorder:\n  require_receipts: true", 1)), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			_, stderr, err := runMCPProxyCommand(t, path)
			if scenario == "required" {
				if err == nil || !strings.Contains(err.Error(), "required MCP egress evidence") {
					t.Fatalf("startup err=%v stderr=%s", err, stderr)
				}
				return
			}
			if err != nil {
				t.Fatalf("command: %v, %s", err, stderr)
			}
			data, err := os.ReadFile(filepath.Clean(filepath.Join(dir, egressEvidenceSubdir, "mcp_stdio-last-report.json")))
			if scenario != "signed" {
				if !os.IsNotExist(err) {
					t.Fatalf("unexpected report: %v", err)
				}
				return
			}
			var doc EgressEvidenceReportFile
			if err != nil || json.Unmarshal(data, &doc) != nil || doc.Report.End.IsZero() || doc.Report.Status != "unverified" {
				t.Fatalf("disabled inspection report: %+v, %v", doc, err)
			}
		})
	}
}

func TestMCPEgressEvidenceMetricsListen(t *testing.T) {
	_, _, err := runMCPProxyCommandWithArgs(t, []string{"proxy", "--metrics-listen", "invalid", "--", os.Args[0], "-test.run=TestMCPRuntimeHelperProcess$"})
	if err == nil || !strings.Contains(err.Error(), "invalid metrics_listen") {
		t.Fatalf("expected configuration validation before launch, got %v", err)
	}
}
