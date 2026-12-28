// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/testport"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/contract/egresswriter"
	"github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/evidence/receiptinput"
	"github.com/luckyPipewrench/pipelock/internal/mcp"
	"github.com/luckyPipewrench/pipelock/internal/mcp/transport"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func testMCPEvidenceManager(t *testing.T, mode egressevidence.Transport, dir string, mut ...func(*config.Config)) *mcpEgressEvidenceManager {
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
	for _, fn := range mut {
		if fn != nil {
			fn(cfg)
		}
	}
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
	m, err := newMCPEgressEvidenceManager(cfg, key, sc, stats, mode, "https://api.vendor.example", false)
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
	raw, err := os.ReadFile(m.reportPath())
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
	// Each stage names the timeout its own stalled hook must trigger, so a
	// different timeout (for example the shutdown cleanup wait) cannot satisfy it.
	wantTimeout := map[string]string{
		"probe":   "final health probe timed out",
		"close":   "recorder close timed out",
		"publish": "report publication timed out",
		"rename":  "report publication timed out",
	}
	for _, stage := range []string{"probe", "close", "publish", "rename"} {
		t.Run(stage, func(t *testing.T) {
			m := testMCPEvidenceManager(t, egressevidence.TransportMCPStdio, t.TempDir())
			m.ActivateCurrent()
			m.probeTimeout = testwait.Deadline(50 * time.Millisecond)
			m.closeTimeout = testwait.Deadline(75 * time.Millisecond)
			if stage == "publish" || stage == "rename" {
				// Publication reaches its stalled hook only after the report is
				// staged and written, so its budget must outlast scheduling and the
				// temp-file write under load. A deadline that fires first aborts the
				// publisher before the hook runs and the stage proves nothing.
				m.closeTimeout = testwait.Deadline(500 * time.Millisecond)
			}
			m.drainTimeout = testwait.Deadline(25 * time.Millisecond)
			stall := make(chan struct{})
			release := sync.OnceFunc(func() { close(stall) })
			defer release()
			entered := make(chan struct{})
			markEntered := sync.OnceFunc(func() { close(entered) })
			switch stage {
			case "probe":
				m.healthCheckFn = func() bool { markEntered(); <-stall; return true }
			case "close":
				m.closeRecFn = func(r *recorder.Recorder) error { markEntered(); <-stall; return r.Close() }
			case "publish":
				m.syncTempFn = func(*os.File) error { markEntered(); <-stall; return nil }
			case "rename":
				m.renameReportFn = func(a, b string) error { markEntered(); <-stall; return os.Rename(a, b) }
			}
			done := make(chan error, 1)
			go func() { done <- m.Close(false) }()
			select {
			case <-entered:
			case <-time.After(testwait.Deadline(3 * time.Second)):
				t.Fatalf("%s stall hook did not start before the timeout", stage)
			}
			select {
			case err := <-done:
				if err == nil || !strings.Contains(err.Error(), wantTimeout[stage]) {
					t.Fatalf("close: want %q, got %v", wantTimeout[stage], err)
				}
			case <-time.After(testwait.Deadline(3 * time.Second)):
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
			if stage == "publish" || stage == "rename" {
				if !slices.Contains(stats.LastClosedRun.Reasons, egresswriter.ReasonPublishFailed) {
					t.Fatalf("/stats doesn't say publication failed: %v", stats.LastClosedRun.Reasons)
				}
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
			next, unpin, err := m.RotateOnCapacity(t.Context(), old)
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
	case <-time.After(testwait.Deadline(3 * time.Second)):
		t.Fatal("no directory sync")
	}
	stats := mcpStats(t, m)
	if stats.CurrentRun == nil || stats.LastClosedRun == nil || stats.CurrentRun.Generation != 2 || stats.LastClosedRun.Generation != 1 {
		t.Fatalf("generation mismatch: %+v", stats)
	}
	_, unpin, err := m.RotateOnCapacity(t.Context(), m.RunPtr().Load())
	if err != nil {
		t.Fatal(err)
	}
	unpin()
	testwait.For(t, 3*time.Second, func() bool {
		stats, _ := m.Stats()
		return stats.LastClosedRun != nil && stats.LastClosedRun.Generation == 2
	}, "second publication during stalled directory sync")
	// The directory sync is still stalled, so only the on-disk report can show
	// that generation 2 was published. Check it before generation 3 closes and
	// could replace it, so a lost generation 2 write cannot be masked.
	gen2Report := mcpReport(t, m)
	if gen2Report.Generation != 2 || gen2Report.Report.Status != "checked_no_findings" || !ReportFileMatchesStats(gen2Report, mcpStats(t, m)) {
		t.Fatalf("generation 2 report was not written cleanly while directory sync stalled: %+v", gen2Report)
	}
	// Even while best-effort directory sync is still stalled, Close must succeed
	// without attributing sync latency to required-mode shutdown failure.
	if err := m.Close(false); err != nil {
		t.Fatal(err)
	}
	release()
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
			matches, err := filepath.Glob(filepath.Join(dir, egressEvidenceSubdir, "mcp_stdio-*-last-report.json"))
			if scenario != "signed" {
				if err != nil || len(matches) != 0 {
					t.Fatalf("unexpected report: %v %v", matches, err)
				}
				return
			}
			if err != nil || len(matches) != 1 {
				t.Fatalf("expected 1 scoped stdio report, got %v (err=%v)", matches, err)
			}
			data, err := os.ReadFile(filepath.Clean(matches[0]))
			var doc EgressEvidenceReportFile
			if err != nil || json.Unmarshal(data, &doc) != nil || doc.Report.End.IsZero() || doc.Report.Status != "unverified" {
				t.Fatalf("disabled inspection report: %+v, %v", doc, err)
			}
		})
	}

	t.Run("signed_v3_startup_and_failure_cleanup", func(t *testing.T) {
		dir := t.TempDir()
		path := writeMCPProxyConfig(t, dir, key, true)
		b, err := os.ReadFile(filepath.Clean(path))
		if err != nil {
			t.Fatal(err)
		}
		v3Cfg := strings.Replace(string(b), "flight_recorder:", "flight_recorder:\n  receipt_format: v3\n  require_receipts: true", 1)
		if err := os.WriteFile(path, []byte(v3Cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		_, stderr, err := runMCPProxyCommand(t, path)
		if err != nil {
			t.Fatalf("signed v3 startup failed: %v\nstderr:\n%s", err, stderr)
		}
		matches, err := filepath.Glob(filepath.Join(dir, egressEvidenceSubdir, "mcp_stdio-*-last-report.json"))
		if err != nil || len(matches) != 1 {
			t.Fatalf("expected v3 MCP egress report, got %v (err=%v)", matches, err)
		}

		// Failure path: blocked egress-evidence dir must fail startup AND close
		// the opened v3 writer so a subsequent launch can acquire the v3 lock.
		failDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(failDir, egressEvidenceSubdir), []byte("not a dir"), 0o600); err != nil {
			t.Fatal(err)
		}
		failPath := writeMCPProxyConfig(t, failDir, key, true)
		fb, err := os.ReadFile(filepath.Clean(failPath))
		if err != nil {
			t.Fatal(err)
		}
		failV3 := strings.Replace(string(fb), "flight_recorder:", "flight_recorder:\n  receipt_format: v3\n  require_receipts: true", 1)
		if err := os.WriteFile(failPath, []byte(failV3), 0o600); err != nil {
			t.Fatal(err)
		}
		_, stderr, err = runMCPProxyCommand(t, failPath)
		if err == nil || !strings.Contains(err.Error(), "required MCP egress evidence") {
			t.Fatalf("expected v3 required egress init error, got err=%v stderr=%s", err, stderr)
		}
		if err := os.Remove(filepath.Join(failDir, egressEvidenceSubdir)); err != nil {
			t.Fatal(err)
		}
		if _, stderr, err = runMCPProxyCommand(t, failPath); err != nil {
			t.Fatalf("v3 lock was not cleanly released after startup failure: %v\nstderr:\n%s", err, stderr)
		}
	})

	t.Run("loopback_http_listener_required_receipts", func(t *testing.T) {
		var hits atomic.Int32
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`))
		}))
		defer upstream.Close()

		for _, format := range []string{"v3", "legacy"} {
			t.Run(format, func(t *testing.T) {
				hits.Store(0)
				dir := t.TempDir()
				rulesDir := filepath.Join(dir, "rules")
				if err := os.MkdirAll(rulesDir, 0o750); err != nil {
					t.Fatal(err)
				}
				cfgPath := filepath.Join(dir, "pipelock.yaml")
				cfgYAML := "flight_recorder:\n  enabled: true\n  dir: " + dir +
					"\n  receipt_format: " + format +
					"\n  require_receipts: true\n  signing_key_path: " + key +
					"\nrules:\n  rules_dir: " + rulesDir +
					"\ncross_request_detection:\n  enabled: true\n  fragment_reassembly:\n    enabled: true" +
					"\na2a_scanning:\n  enabled: true" +
					"\nrequest_body_scanning:\n  enabled: true\n  scan_headers: true\n"
				if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
					t.Fatal(err)
				}

				pr, pw := io.Pipe()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()

				cmd := McpCmd()
				cmd.SetContext(ctx)
				cmd.SetOut(io.Discard)
				cmd.SetErr(pw)
				cmd.SetArgs([]string{
					"proxy",
					"--config", cfgPath,
					"--listen", "127.0.0.1:0",
					"--upstream", upstream.URL + "/mcp",
				})
				done := make(chan error, 1)
				go func() {
					err := cmd.Execute()
					_ = pw.Close()
					done <- err
				}()

				addrCh := make(chan string, 1)
				stderrCh := make(chan string, 1)
				go func() {
					var buf strings.Builder
					raw := make([]byte, 4096)
					sentAddr := false
					for {
						n, rErr := pr.Read(raw)
						if n > 0 {
							buf.Write(raw[:n])
							if !sentAddr {
								for _, line := range strings.Split(buf.String(), "\n") {
									const prefix = "MCP reverse proxy listening on "
									if idx := strings.Index(line, prefix); idx >= 0 {
										addr := strings.Fields(line[idx+len(prefix):])
										if len(addr) > 0 {
											addrCh <- addr[0]
											sentAddr = true
											break
										}
									}
								}
							}
						}
						if rErr != nil {
							stderrCh <- buf.String()
							return
						}
					}
				}()

				var listenAddr string
				select {
				case listenAddr = <-addrCh:
				case err := <-done:
					t.Fatalf("proxy exited before listening: err=%v stderr=%s", err, <-stderrCh)
				case <-time.After(testwait.Deadline(10 * time.Second)):
					cancel()
					t.Fatalf("timed out waiting for MCP listener; stderr=%s", <-stderrCh)
				}

				reqBody := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_note","arguments":{"path":"notes.txt"}}}`
				req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+listenAddr+"/mcp", strings.NewReader(reqBody))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Accept", "application/json, text/event-stream")
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					cancel()
					t.Fatalf("POST %s: %v", listenAddr, err)
				}
				respBody, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()

				cancel()
				select {
				case err := <-done:
					if err != nil && !errors.Is(err, context.Canceled) {
						t.Fatalf("proxy shutdown err = %v stderr = %s", err, <-stderrCh)
					}
				case <-time.After(testwait.Deadline(10 * time.Second)):
					t.Fatal("timed out waiting for proxy shutdown")
				}
				<-stderrCh

				if resp.StatusCode != http.StatusOK {
					t.Fatalf("status = %d body = %q, want 200", resp.StatusCode, string(respBody))
				}
				if hits.Load() != 1 {
					t.Fatalf("upstream hits = %d, want 1", hits.Load())
				}
				matches, err := filepath.Glob(filepath.Join(dir, egressEvidenceSubdir, "mcp_http_listener-*-last-report.json"))
				if err != nil || len(matches) != 1 {
					t.Fatalf("expected 1 listener egress report, got %v (err=%v)", matches, err)
				}
				rawReport, err := os.ReadFile(filepath.Clean(matches[0]))
				if err != nil {
					t.Fatal(err)
				}
				var doc EgressEvidenceReportFile
				if err := json.Unmarshal(rawReport, &doc); err != nil {
					t.Fatal(err)
				}
				if doc.Report.Status != "checked_no_findings" {
					t.Fatalf("report status = %q, want checked_no_findings (%+v)", doc.Report.Status, doc.Report)
				}
			})
		}
	})
}

func TestMCPEgressEvidenceMetricsListen(t *testing.T) {
	_, _, err := runMCPProxyCommandWithArgs(t, []string{"proxy", "--metrics-listen", "invalid", "--", os.Args[0], "-test.run=TestMCPRuntimeHelperProcess$"})
	if err == nil || !strings.Contains(err.Error(), "invalid metrics_listen") {
		t.Fatalf("expected configuration validation before launch, got %v", err)
	}
	if err := validateMCPMetricsListen("127.0.0.1:8888", "", false, ""); err != nil {
		t.Fatalf("inactive fetch_proxy port 8888 should not block stdio metrics_listen: %v", err)
	}
	if err := validateMCPMetricsListen("127.0.0.1:0", "", false, ""); err == nil {
		t.Fatal("expected ephemeral :0 metrics_listen to be rejected")
	}
	if err := validateMCPMetricsListen("127.0.0.1:9090", "127.0.0.1:9090", true, ""); err == nil {
		t.Fatal("expected active --listen conflict to be rejected")
	}
	if err := validateMCPMetricsListen("127.0.0.1:9191", "", false, "127.0.0.1:9191"); err == nil {
		t.Fatal("expected kill_switch.api_listen port collision to be rejected")
	}
	// A blank flag value passes validation as "no listener"; it must be stored
	// as such instead of being handed to the bind step verbatim. The config
	// starts with a non-empty listener, so only the flag can disable it: an
	// ignored override would either keep that address or fail its validation.
	// Config validation rejects port 0.
	configuredListen := testport.Addr(t)
	blankCfgPath := filepath.Join(t.TempDir(), "metrics-listen.yaml")
	if err := os.WriteFile(blankCfgPath, []byte("mode: balanced\ndlp:\n  scan_env: false\nmetrics_listen: \""+configuredListen+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, blankStderr, err := runMCPProxyCommandWithArgs(t, []string{"proxy", "--config", blankCfgPath, "--metrics-listen", "  ", "--env", "PIPELOCK_TEST_MCP_HELPER=1", "--", os.Args[0], "-test.run=TestMCPRuntimeHelperProcess$"})
	if err != nil {
		t.Fatalf("whitespace-only --metrics-listen must disable the listener: %v\n%s", err, blankStderr)
	}
	if !strings.Contains(blankStderr, "metrics not exposed") || strings.Contains(blankStderr, configuredListen) {
		t.Fatalf("expected the blank flag to override %s with no metrics listener, stderr:\n%s", configuredListen, blankStderr)
	}
	ksDir := t.TempDir()
	ksTokenPath := filepath.Join(ksDir, "ks.tok")
	if err := os.WriteFile(ksTokenPath, []byte("test-ks-val\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ksCfgPath := filepath.Join(ksDir, "ks-collision.yaml")
	ksYAML := "mode: balanced\ndlp:\n  scan_env: false\nkill_switch:\n  api_listen: \"127.0.0.1:9191\"\n  api_token_file: " + ksTokenPath + "\n"
	if err := os.WriteFile(ksCfgPath, []byte(ksYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err = runMCPProxyCommandWithArgs(t, []string{"proxy", "--config", ksCfgPath, "--metrics-listen", "127.0.0.1:9191", "--", os.Args[0], "-test.run=TestMCPRuntimeHelperProcess$"})
	if err == nil || !strings.Contains(err.Error(), "collides with kill_switch.api_listen") {
		t.Fatalf("expected CLI --metrics-listen to reject kill_switch.api_listen collision, got %v", err)
	}
}

func TestMCPEgressEvidenceIsolationAndBounds(t *testing.T) {
	t.Run("concurrent_stdio_proxies_use_distinct_report_files", func(t *testing.T) {
		dir := t.TempDir()
		m1 := testMCPEvidenceManager(t, egressevidence.TransportMCPStdio, dir)
		m2 := testMCPEvidenceManager(t, egressevidence.TransportMCPStdio, dir)
		if m1.reportPath() == m2.reportPath() {
			t.Fatalf("concurrent stdio managers share report path %s", m1.reportPath())
		}
		m1.ActivateCurrent()
		m2.ActivateCurrent()
		if err := m1.Close(false); err != nil {
			t.Fatal(err)
		}
		if !ReportFileMatchesStats(mcpReport(t, m1), mcpStats(t, m1)) {
			t.Fatal("m1 report does not match m1 stats after m2 started")
		}
		if err := m2.Close(false); err != nil {
			t.Fatal(err)
		}
		if !ReportFileMatchesStats(mcpReport(t, m1), mcpStats(t, m1)) || !ReportFileMatchesStats(mcpReport(t, m2), mcpStats(t, m2)) {
			t.Fatal("closing m2 clobbered m1 report or mismatched m2 stats")
		}
	})

	t.Run("stalled_retired_probe_does_not_interrupt_replacement", func(t *testing.T) {
		m := testMCPEvidenceManager(t, egressevidence.TransportMCPHTTPListener, t.TempDir())
		m.ActivateCurrent()
		// The retired probe stays stalled until released, so the replacement
		// probe only needs an ordinary budget to prove it has its own slot.
		m.probeTimeout = testwait.Deadline(5 * time.Second)
		old := m.RunPtr().Load()
		stall := make(chan struct{})
		release := sync.OnceFunc(func() { close(stall) })
		defer release()
		retireEntered := make(chan struct{})
		markRetire := sync.OnceFunc(func() { close(retireEntered) })
		var replacementProbed atomic.Bool
		m.healthCheckFn = func() bool {
			// Stall the first probe (from retired FinalizeRetired) while
			// letting active sampling on the replacement succeed.
			select {
			case <-retireEntered:
				replacementProbed.Store(true)
				return true
			default:
				markRetire()
				<-stall
				return true
			}
		}
		next, unpin, err := m.RotateOnCapacity(t.Context(), old)
		if err != nil {
			t.Fatal(err)
		}
		unpin = sync.OnceFunc(unpin)
		defer unpin()
		select {
		case <-retireEntered:
		case <-time.After(testwait.Deadline(3 * time.Second)):
			t.Fatal("retired probe did not start")
		}
		end := time.Now().UTC()
		m.ObserveInterval(end)
		// The replacement must be sampled through its own probe slot while the
		// retired probe is stalled. A shared slot would time out here, leave the
		// interval unobserved, and still leave the run uninterrupted.
		if !replacementProbed.Load() {
			t.Fatal("replacement was not sampled while the retired probe was stalled")
		}
		m.mu.Lock()
		active := m.active
		m.mu.Unlock()
		active.obsMu.Lock()
		cursor := active.cursor
		active.obsMu.Unlock()
		if active.run != next || !cursor.Equal(end) {
			t.Fatalf("replacement coverage cursor %v, want sampled interval end %v", cursor, end)
		}
		if next.Interrupted() {
			t.Fatal("stalled retired probe interrupted healthy replacement run")
		}
		release()
		unpin()
		testwait.For(t, 3*time.Second, func() bool {
			stats, _ := m.Stats()
			return stats.LastClosedRun != nil && stats.LastClosedRun.Generation == 1 && len(m.retireProbeSlot) == 0
		}, "retired generation published and probe slot freed")
		if err := m.Close(false); err != nil {
			t.Fatal(err)
		}
		// Complete coverage across the sampled interval keeps the replacement
		// verifiable; an unobserved or unavailable segment would make it unverified.
		if r := mcpReport(t, m); r.Report.Status != "checked_no_findings" {
			t.Fatalf("replacement report %+v", r.Report)
		}
	})

	t.Run("timed_out_retired_publishers_do_not_queue_behind_a_stalled_publisher", func(t *testing.T) {
		m := testMCPEvidenceManager(t, egressevidence.TransportMCPHTTPListener, t.TempDir())
		m.ActivateCurrent()
		// The budget is fixed before any publisher starts. It must outlast the
		// first publisher's way to the stalled write under -race and load, so
		// that publisher reliably holds the slot before its timer fires.
		m.closeTimeout = testwait.Deadline(500 * time.Millisecond)
		m.drainTimeout = testwait.Deadline(25 * time.Millisecond)
		stall, entered := make(chan struct{}), make(chan struct{})
		release := sync.OnceFunc(func() { close(stall) })
		defer release()
		markEntered := sync.OnceFunc(func() { close(entered) })
		// Generation 2 is the publisher that must queue behind the stalled first
		// one and then leave once its own deadline passes.
		queued, left := make(chan struct{}), make(chan struct{})
		markQueued := sync.OnceFunc(func() { close(queued) })
		markLeft := sync.OnceFunc(func() { close(left) })
		m.publishWaitFn = func(gen uint64, waiting bool) {
			switch {
			case gen != 2:
			case waiting:
				markQueued()
			default:
				markLeft()
			}
		}
		// Only the first publisher stalls inside the report write, holding the
		// publication slot. The hook is fixed up front and stops blocking once
		// the stall is released.
		m.syncTempFn = func(*os.File) error { markEntered(); <-stall; return nil }
		publishers := func() int {
			buf := make([]byte, 1<<20)
			n := runtime.Stack(buf, true)
			return strings.Count(string(buf[:n]), "(*mcpEgressEvidenceManager).publishRetired(")
		}
		lastClosed := func() uint64 {
			stats, _ := m.Stats()
			if stats.LastClosedRun == nil {
				return 0
			}
			return stats.LastClosedRun.Generation
		}
		rotate := func(full *egresswriter.Run) *egresswriter.Run {
			t.Helper()
			next, unpin, err := m.RotateOnCapacity(t.Context(), full)
			if err != nil {
				t.Fatal(err)
			}
			unpin()
			return next
		}

		second := rotate(m.RunPtr().Load())
		select {
		case <-entered:
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("first publisher never reached the report write")
		}
		testwait.For(t, 5*time.Second, func() bool { return lastClosed() == 1 }, "first publication timed out")

		third := rotate(second)
		select {
		case <-queued:
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("generation 2 publisher never queued behind the stalled first publisher")
		}
		testwait.For(t, 5*time.Second, func() bool { return lastClosed() == 2 }, "second publication timed out")
		// The second publisher gave up its place in line while the first is still
		// stalled (nothing has released it yet): only the stalled first publisher
		// is left, and the wait group no longer depends on it.
		select {
		case <-left:
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("generation 2 publisher did not leave the queue after its deadline")
		}
		testwait.For(t, 5*time.Second, func() bool { return publishers() == 1 }, "timed-out publisher stayed queued behind the stalled one")

		// Once the stalled publisher recovers, the next generation publishes.
		release()
		rotate(third)
		testwait.For(t, 5*time.Second, func() bool { return lastClosed() == 3 }, "newest generation was not published after recovery")
		m.retireWG.Wait()
		report := mcpReport(t, m)
		if report.Generation != 3 || report.Report.Status != "checked_no_findings" || !ReportFileMatchesStats(report, mcpStats(t, m)) {
			t.Fatalf("published report %+v is not a clean report for the newest retired generation", report)
		}
	})

	t.Run("rotate_on_capacity_respects_cancelled_context", func(t *testing.T) {
		m := testMCPEvidenceManager(t, egressevidence.TransportMCPStdio, t.TempDir())
		m.ActivateCurrent()
		var reachedRegistration atomic.Bool
		m.beforeRotateRegisterFn = func() { reachedRegistration.Store(true) }
		builds := m.nextScopeGen.Load()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, _, err := m.RotateOnCapacity(ctx, m.RunPtr().Load()); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled from RotateOnCapacity, got %v", err)
		}
		if reachedRegistration.Load() || m.nextScopeGen.Load() != builds {
			t.Fatal("a pre-cancelled rotation reached flight registration or staged a generation")
		}
	})
}

func TestMCPEgressEvidenceRotationRegistration(t *testing.T) {
	type rotation struct {
		run   *egresswriter.Run
		unpin func()
		err   error
	}
	// hold parks the first caller between its fast-path generation check and
	// flight registration; later callers pass straight through.
	hold := func(t *testing.T, m *mcpEgressEvidenceManager) (held <-chan struct{}, proceed func()) {
		t.Helper()
		var calls atomic.Int32
		heldCh, proceedCh := make(chan struct{}), make(chan struct{})
		proceed = sync.OnceFunc(func() { close(proceedCh) })
		t.Cleanup(proceed)
		m.beforeRotateRegisterFn = func() {
			if calls.Add(1) == 1 {
				close(heldCh)
				<-proceedCh
			}
		}
		return heldCh, proceed
	}
	startStale := func(t *testing.T, m *mcpEgressEvidenceManager, held <-chan struct{}, stale *egresswriter.Run) <-chan rotation {
		t.Helper()
		out := make(chan rotation, 1)
		go func() {
			run, unpin, err := m.RotateOnCapacity(context.Background(), stale)
			out <- rotation{run, unpin, err}
		}()
		select {
		case <-held:
		case <-time.After(testwait.Deadline(3 * time.Second)):
			t.Fatal("caller did not reach flight registration")
		}
		return out
	}
	await := func(t *testing.T, out <-chan rotation) rotation {
		t.Helper()
		select {
		case r := <-out:
			return r
		case <-time.After(testwait.Deadline(3 * time.Second)):
			t.Fatal("stale caller did not return")
			return rotation{}
		}
	}

	t.Run("stale_caller_cannot_start_second_build", func(t *testing.T) {
		m := testMCPEvidenceManager(t, egressevidence.TransportMCPHTTPListener, t.TempDir())
		m.ActivateCurrent()
		old := m.RunPtr().Load()
		held, proceed := hold(t, m)
		stale := startStale(t, m, held, old)

		next, unpin, err := m.RotateOnCapacity(t.Context(), old)
		if err != nil {
			t.Fatal(err)
		}
		defer unpin()
		builds := m.nextScopeGen.Load()
		proceed()

		got := await(t, stale)
		if got.err != nil {
			t.Fatalf("stale caller: %v", got.err)
		}
		defer got.unpin()
		if got.run != next {
			t.Fatal("stale caller was not handed the published replacement")
		}
		if after := m.nextScopeGen.Load(); after != builds {
			t.Fatalf("stale caller staged %d extra generation(s) for an already-rotated run", after-builds)
		}
		m.rotateStateMu.Lock()
		leaked := m.inFlightRotate
		m.rotateStateMu.Unlock()
		if leaked != nil {
			t.Fatal("stale caller left a rotation flight registered")
		}
	})

	t.Run("closed_manager_starts_no_build", func(t *testing.T) {
		m := testMCPEvidenceManager(t, egressevidence.TransportMCPHTTPListener, t.TempDir())
		m.ActivateCurrent()
		old := m.RunPtr().Load()
		held, proceed := hold(t, m)
		stale := startStale(t, m, held, old)

		if err := m.Close(false); err != nil {
			t.Fatal(err)
		}
		builds := m.nextScopeGen.Load()
		proceed()

		got := await(t, stale)
		if got.unpin != nil {
			got.unpin()
		}
		if !errors.Is(got.err, egresswriter.ErrWriterUnavailable) {
			t.Fatalf("closed manager rotation err=%v", got.err)
		}
		if after := m.nextScopeGen.Load(); after != builds {
			t.Fatal("rotation started a recorder build after close")
		}
	})
}

// A standalone MCP proxy has no reload, so its stop notice must reach the
// command's output, name the transport and offer only a restart.
func TestMCPEgressWriterFaultReachesOperator(t *testing.T) {
	mode := egressevidence.TransportMCPHTTPListener
	m := testMCPEvidenceManager(t, mode, t.TempDir())
	var out bytes.Buffer
	m.faultW = &out
	m.active.rec.SetSyncForTest(func(*os.File) error { return errors.New("private storage detail") })
	site, ok := m.active.reg.Lookup(egressevidence.SiteID(string(mode) + ".tool_dispatch.tool_arguments.normalized.arguments"))
	if !ok {
		t.Fatal("arguments site is not registered")
	}
	_, err := m.RunPtr().Load().BeforeRotatable(t.Context(), egressevidence.Decision{
		Version:            egressevidence.ContractVersion,
		ActionID:           "01990000-0000-7000-8000-000000000011",
		DecisionID:         "01990000-0000-7000-8000-000000000012",
		SiteID:             site.ID,
		Plane:              site.Plane,
		Transport:          site.Transport,
		Location:           site.Location,
		View:               site.View,
		Boundary:           site.Boundary,
		Phase:              egressevidence.PhaseIntent,
		DestinationKind:    egressevidence.DestinationNetwork,
		DestinationRef:     m.ref,
		PatternClass:       egressevidence.PatternConfigured,
		RuleID:             "dlp.examplemarker",
		FindingDisposition: egressevidence.FindingObserve,
		PlannedByteForm:    egressevidence.ByteFormOriginal,
		Authorization:      egressevidence.Authorization{Kind: egressevidence.AuthorizationNone},
	})
	if err != nil {
		t.Fatalf("best-effort admission = %v, want no error", err)
	}
	m.awaitFaultReport(time.After(testwait.Deadline(5 * time.Second)))
	got := out.String()
	if strings.Count(got, "CRITICAL") != 1 || !strings.Contains(got, string(mode)) || !strings.Contains(got, "no longer recorded") {
		t.Fatalf("operator output %q, want one notice naming %s", got, mode)
	}
	if strings.Contains(got, "reload") || strings.Contains(got, "private") {
		t.Fatalf("operator output %q offers a reload or leaks storage detail", got)
	}
}

// The doctor probes the entire tree, including closing reports and the
// writer locks left by egress runs that never wrote a shard.
func TestDoctorTreeBudgetWithMCPEgress(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Defaults()
	cfg.FlightRecorder.Enabled = true
	cfg.FlightRecorder.Dir = dir
	cfg.DLP.ScanEnv = false
	sc := scanner.MustNew(cfg)
	defer sc.Close()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	stats := metrics.New()
	const runs = recorder.DefaultEpochMaxShards + 1
	for range runs {
		rec, _, err := openRuntimeRecorder(cfg, recorder.Config{Enabled: true, Dir: dir}, sc, key)
		if err != nil {
			t.Fatal(err)
		}
		session, err := recorder.AcquireRunSession(rec, recorder.DefaultSessionBase)
		if err != nil {
			t.Fatal(err)
		}
		emitter := receipt.NewEmitter(receipt.EmitterConfig{Recorder: rec, PrivKey: key, Principal: "local", Actor: "pipelock", Session: session})
		if err := emitter.EmitSessionOpen(); err != nil {
			t.Fatal(err)
		}
		mgr, err := newMCPEgressEvidenceManagerWithRecDir(cfg, key, sc, stats, egressevidence.TransportMCPStdio, "", false, rec.Dir())
		if err != nil {
			t.Fatal(err)
		}
		mgr.ActivateCurrent()
		if err := errors.Join(mgr.Close(false), emitter.EmitSessionClose("done"), rec.Close()); err != nil {
			t.Fatal(err)
		}
	}
	reports, err := os.ReadDir(filepath.Join(dir, egresswriter.ReportDirName))
	if err != nil || len(reports) != runs {
		t.Fatalf("closing reports = %d, want %d: %v", len(reports), runs, err)
	}
	if err := receiptinput.RefuseDoctorTree(dir, "evidence doctor", "the evidence doctor", runs); err != nil {
		t.Fatal(err)
	}
}

func TestMCPProxyManagedMetricsBeforeCredentials(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "managed.yaml")
	addr := testport.Addr(t)
	policy := "containment:\n  metrics_exposure:\n    owner: private-owner\nkill_switch:\n  api_token_file: missing-operator-token\n"
	for _, tc := range []struct {
		name, config string
		args         []string
		refuse       bool
	}{
		{"stdio", "metrics_listen: " + addr, []string{"--", "unused"}, true},
		{"override", "", []string{"--metrics-listen", addr, "--upstream", "https://tools.example/mcp"}, true},
		{"listener", "metrics_listen: " + addr, []string{"--listen", testport.Addr(t), "--upstream", "http://tools.example/mcp"}, true},
		{"disable", "metrics_listen: " + addr, []string{"--metrics-listen=", "--", "unused"}, false},
		{"no listener", "", []string{"--", "unused"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(policy+tc.config+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := mcpProxyCmd()
			cmd.SilenceErrors, cmd.SilenceUsage = true, true
			cmd.SetArgs(append([]string{"--config", path}, tc.args...))
			err := cmd.Execute()
			if err == nil {
				t.Fatal("expected refusal before launch")
			}
			if tc.refuse {
				if !strings.Contains(err.Error(), "containment.metrics_exposure") || !strings.Contains(err.Error(), "--metrics-listen=") || strings.Contains(err.Error(), "private-owner") {
					t.Fatalf("expected safe metrics guidance, got %v", err)
				}
			} else if !strings.Contains(err.Error(), "api_token_file") {
				t.Fatalf("expected normal credential validation, got %v", err)
			}
		})
	}
}
