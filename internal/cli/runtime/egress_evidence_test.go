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
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/contract/egresswriter"
	"github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/proxy"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/signing"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func writeTestReceiptSigningKey(t *testing.T, dir string) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "receipt-signing.key")
	if err := signing.SavePrivateKey(priv, path); err != nil {
		t.Fatal(err)
	}
	return path
}

func readReportFile(t *testing.T, recDir string) EgressEvidenceReportFile {
	t.Helper()
	reportDir := filepath.Clean(filepath.Join(recDir, egressEvidenceSubdir))
	root, err := os.OpenRoot(reportDir)
	if err != nil {
		t.Fatalf("open report dir: %v", err)
	}
	defer func() { _ = root.Close() }()
	raw, err := root.ReadFile(egressEvidenceReportFile)
	if err != nil {
		t.Fatalf("read %s: %v", egressEvidenceReportFile, err)
	}
	var doc EgressEvidenceReportFile
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal %s: %v", egressEvidenceReportFile, err)
	}
	return doc
}

// serverStartHandle broadcasts Start completion via channel close so both
// readiness waiters and t.Cleanup can observe the result without blocking.
type serverStartHandle struct {
	done chan struct{}
	err  error
}

func startServerAsync(ctx context.Context, srv *Server) *serverStartHandle {
	h := &serverStartHandle{done: make(chan struct{})}
	go func() {
		h.err = srv.Start(ctx)
		close(h.done)
	}()
	return h
}

func (h *serverStartHandle) wait() error {
	<-h.done
	return h.err
}

func waitServerReady(t *testing.T, srv *Server, h *serverStartHandle) {
	t.Helper()
	select {
	case <-srv.startupNotified():
	case <-h.done:
		t.Fatalf("server exited early before startup ready: %v", h.err)
	case <-time.After(testwait.Deadline(10 * time.Second)):
		t.Fatal("timed out waiting for server startup readiness")
	}
}

func fetchStatsJSON(t *testing.T, addr string, h *serverStartHandle) map[string]any {
	t.Helper()
	statsURL := "http://" + addr + "/stats"
	var out map[string]any
	testwait.For(t, 5*time.Second, func() bool {
		select {
		case <-h.done:
			t.Fatalf("server exited early before /stats ready: %v", h.err)
		default:
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, statsURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return false
		}
		raw, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil || resp.StatusCode != http.StatusOK {
			return false
		}
		var parsed map[string]any
		if jsonErr := json.Unmarshal(raw, &parsed); jsonErr != nil {
			return false
		}
		out = parsed
		return true
	}, "stats endpoint %s", statsURL)
	return out
}

func TestServerEgressEvidenceLifecycle(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(upstream.Close)

	t.Run("verified_on_reload_and_findings_on_shutdown", func(t *testing.T) {
		tmp := t.TempDir()
		recDir := filepath.Join(tmp, "recorder")
		keyPath := writeTestReceiptSigningKey(t, tmp)
		proxyAddr := freeLoopbackAddr(t)
		metricsAddr := freeLoopbackAddr(t)
		rpAddr := freeLoopbackAddr(t)

		cfgYAML := strings.Join([]string{
			"mode: balanced",
			"metrics_listen: " + metricsAddr,
			"dlp:",
			"  scan_env: false",
			"  patterns:",
			"    - name: BenignMarker",
			"      regex: BENIGN_EGRESS_MARKER",
			"      severity: medium",
			"request_body_scanning:",
			"  enabled: true",
			"  action: block",
			"  scan_headers: true",
			"  header_mode: all",
			"reverse_proxy:",
			"  enabled: true",
			"  listen: " + rpAddr,
			"  upstream: " + upstream.URL,
			"flight_recorder:",
			"  enabled: true",
			"  dir: " + recDir,
			"  signing_key_path: " + keyPath,
			"  sign_checkpoints: true",
			"  evidence_health:",
			"    enabled: true",
			"    self_audit_interval: 5s",
		}, "\n") + "\n"
		cfgPath := filepath.Join(tmp, "pipelock.yaml")
		if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
			t.Fatal(err)
		}

		var outBuf, errBuf bytes.Buffer
		srv, err := NewServer(ServerOpts{
			ConfigFile:    cfgPath,
			Listen:        proxyAddr,
			ListenChanged: true,
			Stdout:        &outBuf,
			Stderr:        &errBuf,
		})
		if err != nil {
			t.Fatalf("NewServer: %v\nstderr:\n%s", err, errBuf.String())
		}
		ctx, cancel := context.WithCancel(t.Context())
		h := startServerAsync(ctx, srv)
		t.Cleanup(func() {
			cancel()
			if err := h.wait(); err != nil {
				t.Errorf("Start cleanup: %v", err)
			}
		})

		// Wait for full listener readiness (including reverse proxy) before requests.
		waitServerReady(t, srv, h)

		// Verify /stats reports open run as unverified.
		stats0 := fetchStatsJSON(t, metricsAddr, h)
		ev0, ok := stats0["egress_evidence"].(map[string]any)
		if !ok {
			t.Fatalf("expected egress_evidence in /stats: %+v", stats0)
		}
		if ev0["scope"] != "reverse_proxy" {
			t.Fatalf("scope = %v, want reverse_proxy", ev0["scope"])
		}
		cur0, _ := ev0["current_run"].(map[string]any)
		if cur0["status"] != "unverified" {
			t.Fatalf("open run status = %v, want unverified", cur0["status"])
		}
		se0, _ := stats0["secret_egress"].(map[string]any)
		if se0["coverage"] != "unavailable" {
			t.Fatalf("secret_egress.coverage = %v, want unavailable", se0["coverage"])
		}

		// Send benign clean POST through reverse proxy.
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+rpAddr+"/benign", strings.NewReader(`{"note":"clean benign"}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("benign POST: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("benign POST status = %d, want 200", resp.StatusCode)
		}

		// Reload closes generation 1 -> last_closed_run must become checked_no_findings.
		reloadedCfg, err := config.Load(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.Reload(reloadedCfg); err != nil {
			t.Fatalf("Reload: %v", err)
		}
		stats1 := fetchStatsJSON(t, metricsAddr, h)
		ev1, _ := stats1["egress_evidence"].(map[string]any)
		last1, ok := ev1["last_closed_run"].(map[string]any)
		if !ok || last1["status"] != "checked_no_findings" {
			t.Fatalf("after clean reload last_closed_run = %+v, want checked_no_findings", ev1)
		}

		// In generation 2, send benign synthetic DLP marker -> blocked 403 -> shutdown seal -> findings.
		req2, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+rpAddr+"/benign", strings.NewReader(`{"note":"BENIGN_EGRESS_MARKER"}`))
		if err != nil {
			t.Fatal(err)
		}
		req2.Header.Set("Content-Type", "application/json")
		resp2, err := http.DefaultClient.Do(req2)
		if err != nil {
			t.Fatalf("marker POST: %v", err)
		}
		_ = resp2.Body.Close()
		if resp2.StatusCode != http.StatusForbidden {
			t.Fatalf("marker POST status = %d, want 403", resp2.StatusCode)
		}

		cancel()
		if err := h.wait(); err != nil {
			t.Fatalf("Start shutdown: %v", err)
		}

		// Legacy single-location discovery must stay unambiguous ('.' only).
		loc, err := recorder.ResolveEvidenceLocation(recDir, "")
		if err != nil || loc.ID != "" {
			t.Fatalf("ResolveEvidenceLocation(%q) = (%+v, %v), want single root location", recDir, loc, err)
		}

		doc := readReportFile(t, recDir)
		if doc.Scope != "reverse_proxy" || doc.Generation != 2 || doc.Report.Status != "findings" || doc.Report.Observed.Decisions != 1 || !doc.Report.Observed.PairedAll {
			t.Fatalf("shutdown report = %+v, want gen 2 findings with 1 paired decision", doc)
		}
	})

	t.Run("disabled_evidence_health_keeps_report_unverified", func(t *testing.T) {
		tmp := t.TempDir()
		recDir := filepath.Join(tmp, "recorder")
		keyPath := writeTestReceiptSigningKey(t, tmp)
		proxyAddr := freeLoopbackAddr(t)
		metricsAddr := freeLoopbackAddr(t)
		rpAddr := freeLoopbackAddr(t)

		cfgYAML := strings.Join([]string{
			"mode: balanced",
			"metrics_listen: " + metricsAddr,
			"dlp:",
			"  scan_env: false",
			"reverse_proxy:",
			"  enabled: true",
			"  listen: " + rpAddr,
			"  upstream: " + upstream.URL,
			"flight_recorder:",
			"  enabled: true",
			"  dir: " + recDir,
			"  signing_key_path: " + keyPath,
			"  sign_checkpoints: true",
			"  evidence_health:",
			"    enabled: false",
		}, "\n") + "\n"
		cfgPath := filepath.Join(tmp, "pipelock.yaml")
		if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
			t.Fatal(err)
		}

		var outBuf, errBuf bytes.Buffer
		srv, err := NewServer(ServerOpts{
			ConfigFile:    cfgPath,
			Listen:        proxyAddr,
			ListenChanged: true,
			Stdout:        &outBuf,
			Stderr:        &errBuf,
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		h := startServerAsync(ctx, srv)
		t.Cleanup(func() {
			cancel()
			if err := h.wait(); err != nil {
				t.Errorf("Start cleanup: %v", err)
			}
		})

		waitServerReady(t, srv, h)
		_ = fetchStatsJSON(t, metricsAddr, h)
		cancel()
		if err := h.wait(); err != nil {
			t.Fatalf("Start shutdown: %v", err)
		}

		doc := readReportFile(t, recDir)
		if doc.Report.Status != "unverified" {
			t.Fatalf("disabled-health report = %+v, want unverified", doc)
		}
	})

	t.Run("default_no_recorder_keeps_unverified_and_writes_nothing", func(t *testing.T) {
		tmp := t.TempDir()
		proxyAddr := freeLoopbackAddr(t)
		metricsAddr := freeLoopbackAddr(t)
		rpAddr := freeLoopbackAddr(t)

		cfgYAML := strings.Join([]string{
			"mode: balanced",
			"metrics_listen: " + metricsAddr,
			"dlp:",
			"  scan_env: false",
			"reverse_proxy:",
			"  enabled: true",
			"  listen: " + rpAddr,
			"  upstream: " + upstream.URL,
		}, "\n") + "\n"
		cfgPath := filepath.Join(tmp, "pipelock.yaml")
		if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
			t.Fatal(err)
		}

		var outBuf, errBuf bytes.Buffer
		srv, err := NewServer(ServerOpts{
			ConfigFile:    cfgPath,
			Listen:        proxyAddr,
			ListenChanged: true,
			Stdout:        &outBuf,
			Stderr:        &errBuf,
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		if srv.egressEvidence != nil {
			t.Fatal("expected nil egressEvidence manager without flight_recorder.dir")
		}
		ctx, cancel := context.WithCancel(t.Context())
		h := startServerAsync(ctx, srv)
		t.Cleanup(func() {
			cancel()
			if err := h.wait(); err != nil {
				t.Errorf("Start cleanup: %v", err)
			}
		})

		waitServerReady(t, srv, h)
		stats := fetchStatsJSON(t, metricsAddr, h)
		ev, _ := stats["egress_evidence"].(map[string]any)
		cur, _ := ev["current_run"].(map[string]any)
		if ev["scope"] != "reverse_proxy" || cur["status"] != "unverified" {
			t.Fatalf("default no-recorder /stats = %+v, want scope=reverse_proxy status=unverified", ev)
		}
		cancel()
		if err := h.wait(); err != nil {
			t.Fatalf("Start shutdown: %v", err)
		}
	})
}

func newTestEgressManager(t *testing.T, mut func(*config.Config)) (*egressEvidenceManager, *config.Config, *scanner.Scanner, *metrics.Metrics) {
	t.Helper()
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
		Name:     "BenignMarker",
		Regex:    "BENIGN_EGRESS_MARKER",
		Severity: config.SeverityMedium,
	})
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.Action = config.ActionWarn
	cfg.RequestBodyScanning.ScanHeaders = true
	cfg.RequestBodyScanning.HeaderMode = config.HeaderModeAll
	cfg.ReverseProxy.Enabled = true
	cfg.ReverseProxy.Upstream = "https://api.vendor.example"
	cfg.FlightRecorder.Enabled = true
	cfg.FlightRecorder.Dir = t.TempDir()
	enabled := true
	cfg.FlightRecorder.EvidenceHealth.Enabled = &enabled
	if mut != nil {
		mut(cfg)
	}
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
	m, err := newEgressEvidenceManager(cfg, key, sc, stats)
	if err != nil {
		t.Fatal(err)
	}
	m.ActivateCurrent()
	return m, cfg, sc, stats
}

func TestServerEgressEvidenceReportFailure(t *testing.T) {
	m, _, _, _ := newTestEgressManager(t, nil)
	reportPath := filepath.Join(m.reportDir, egressEvidenceReportFile)
	// Startup writes an explicit unverified marker so a prior process's clean
	// report never survives an ungraceful exit.
	startupDoc := readReportFile(t, m.recDir)
	if startupDoc.Report.Status != "unverified" || startupDoc.ProcessID == "" {
		t.Fatalf("startup report = %+v, want unverified with process_id", startupDoc)
	}
	if err := os.Remove(reportPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(reportPath, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(false); err == nil {
		t.Fatal("report publication failed silently")
	}
}

func TestServerEgressEvidencePublicationFailureRemovesStaleReport(t *testing.T) {
	m, cfg, sc, _ := newTestEgressManager(t, nil)
	if err := m.Rotate(cfg, sc); err != nil {
		t.Fatalf("clean Rotate: %v", err)
	}
	doc1 := readReportFile(t, m.recDir)
	if doc1.Report.Status != "checked_no_findings" {
		t.Fatalf("gen1 report = %+v, want checked_no_findings", doc1)
	}
	stats1, ok := m.Stats()
	if !ok || !ReportFileMatchesStats(doc1, stats1) {
		t.Fatalf("expected gen1 report to match live stats: doc=%+v stats=%+v", doc1, stats1)
	}
	m.writeReportFn = func(string, []byte, os.FileMode) error {
		return errors.New("simulated disk full")
	}
	if err := m.Close(false); err == nil {
		t.Fatal("expected Close error on publication failure")
	}
	if _, err := os.Lstat(filepath.Join(m.reportDir, egressEvidenceReportFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale last-report.json still present after failed publication: err=%v", err)
	}
	stats, ok := m.Stats()
	if !ok || stats.LastClosedRun == nil || stats.LastClosedRun.Status != "unverified" {
		t.Fatalf("stats after failed publication = (%+v, %v), want last_closed_run=unverified", stats, ok)
	}
	// Even if a prior clean file remained readable (for example on a read-only
	// mount where removal also fails), ReportFileMatchesStats detects the
	// generation/session/status mismatch against live /stats.
	if ReportFileMatchesStats(doc1, stats) {
		t.Fatalf("stale gen1 report falsely matched post-failure stats: doc=%+v stats=%+v", doc1, stats)
	}

	// Starting a new process manager against the same flight_recorder.dir must
	// immediately overwrite any prior process's clean last-report.json with an
	// unverified marker carrying a distinct process_id.
	m2, cfg2, sc2, stats2 := newTestEgressManager(t, nil)
	if err := m2.Close(false); err != nil {
		t.Fatalf("m2 clean Close: %v", err)
	}
	cleanDoc := readReportFile(t, m2.recDir)
	if cleanDoc.Report.Status != "checked_no_findings" {
		t.Fatalf("m2 clean report = %+v, want checked_no_findings", cleanDoc)
	}
	m3, err := newEgressEvidenceManager(cfg2, m2.privKey, sc2, stats2)
	if err != nil {
		t.Fatalf("restart manager: %v", err)
	}
	t.Cleanup(func() { _ = m3.Close(false) })
	restartedDoc := readReportFile(t, m2.recDir)
	if restartedDoc.Report.Status != "unverified" || restartedDoc.ProcessID == "" || restartedDoc.ProcessID == cleanDoc.ProcessID {
		t.Fatalf("post-restart startup report = %+v (prev process=%q), want unverified with fresh process_id", restartedDoc, cleanDoc.ProcessID)
	}
}

func TestServerEgressEvidenceHealthFaultLatchesUnverified(t *testing.T) {
	for _, state := range []string{"missing", "unhealthy"} {
		t.Run(state, func(t *testing.T) {
			m, _, _, stats := newTestEgressManager(t, nil)
			if state == "missing" {
				stats.SetEvidenceHealthFunc(nil)
			} else {
				stats.SetEvidenceHealthFunc(func() (metrics.EvidenceHealthStats, bool) {
					return metrics.EvidenceHealthStats{LocalRecorderOperational: true, DurabilityInvariantOK: true, DurabilityBlocks: 1}, true
				})
			}
			m.ObserveInterval(time.Now().UTC())
			// Subsequent recovery must not erase an unavailable interval.
			stats.SetEvidenceHealthFunc(func() (metrics.EvidenceHealthStats, bool) {
				return metrics.EvidenceHealthStats{LocalRecorderOperational: true, DurabilityInvariantOK: true}, true
			})
			m.ObserveInterval(time.Now().UTC())
			if err := m.Close(false); err != nil {
				t.Fatalf("Close: %v", err)
			}
			got, ok := m.LastClosedReport()
			if !ok || got.Status != "unverified" {
				t.Fatalf("transient health fault report = (%+v, %v), want unverified", got, ok)
			}
		})
	}
}

func TestServerEgressEvidenceDisabledSitesStayUnverified(t *testing.T) {
	for _, tc := range []struct {
		name string
		mut  func(*config.Config)
	}{
		{
			name: "body_scanning_disabled",
			mut: func(cfg *config.Config) {
				cfg.RequestBodyScanning.Enabled = false
			},
		},
		{
			name: "header_scanning_disabled",
			mut: func(cfg *config.Config) {
				cfg.RequestBodyScanning.Enabled = true
				cfg.RequestBodyScanning.ScanHeaders = false
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, _, _, _ := newTestEgressManager(t, tc.mut)
			m.ObserveInterval(time.Now().UTC())
			if err := m.Close(false); err != nil {
				t.Fatalf("Close: %v", err)
			}
			got, ok := m.LastClosedReport()
			if !ok || got.Status != "unverified" {
				t.Fatalf("disabled-site report = (%+v, %v), want unverified", got, ok)
			}
		})
	}
}

func TestServerEgressEvidenceRotateDrainsPinnedRequests(t *testing.T) {
	t.Run("drains_pre_before_and_inflight_outcomes", func(t *testing.T) {
		m, cfg, sc, _ := newTestEgressManager(t, nil)
		// Before and Finish run receipt DLP on each record, which takes
		// seconds under -race. The default drain window would then expire
		// mid-test; the drain_timeout subtest covers expiry.
		m.drainTimeout = testwait.Deadline(30 * time.Second)
		t.Cleanup(func() { _ = m.Close(false) })

		run1 := m.RunPtr().Load()
		rel, ok := run1.BeginUse()
		if !ok {
			t.Fatal("BeginUse failed on active run")
		}

		rotDone := make(chan error, 1)
		go func() { rotDone <- m.Rotate(cfg, sc) }()

		testwait.For(t, 2*time.Second, func() bool {
			return m.RunPtr().Load() != run1
		}, "replacement run published")

		select {
		case err := <-rotDone:
			t.Fatalf("Rotate finished while request still held run1: %v", err)
		default:
		}

		// A pinned request calling Before and Finish during retirement must succeed.
		ticket, err := run1.Before(t.Context(), egressevidence.Decision{
			Version:            egressevidence.ContractVersion,
			ActionID:           "01990000-0000-7000-8000-000000000011",
			DecisionID:         "01990000-0000-7000-8000-000000000012",
			SiteID:             proxy.SiteReverseBodyOriginal,
			Plane:              egressevidence.PlaneProxy,
			Transport:          egressevidence.TransportReverse,
			Location:           egressevidence.LocationBody,
			View:               egressevidence.ViewOriginal,
			Boundary:           egressevidence.BoundaryUpstreamRequest,
			Phase:              egressevidence.PhaseIntent,
			DestinationKind:    egressevidence.DestinationNetwork,
			DestinationRef:     "api.vendor.example",
			PatternClass:       egressevidence.PatternConfigured,
			RuleID:             "dlp.benignmarker",
			FindingDisposition: egressevidence.FindingObserve,
			PlannedByteForm:    egressevidence.ByteFormOriginal,
			Authorization:      egressevidence.Authorization{Kind: egressevidence.AuthorizationNone},
		})
		if err != nil || ticket == nil {
			t.Fatalf("Before on retiring pinned run = (%v, %v), want ticket", ticket, err)
		}
		if err := ticket.Finish(t.Context(), egressevidence.Outcome{
			Release:  egressevidence.ReleaseComplete,
			ByteForm: egressevidence.ByteFormOriginal,
		}); err != nil {
			t.Fatalf("Finish on retiring pinned run: %v", err)
		}
		rel()

		select {
		case err := <-rotDone:
			if err != nil {
				t.Fatalf("Rotate: %v", err)
			}
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("Rotate did not finish after pinned request released")
		}

		got, ok := m.LastClosedReport()
		if !ok || got.Status != "findings" || got.Observed.Decisions != 1 || !got.Observed.PairedAll {
			t.Fatalf("retired report = (%+v, %v), want findings with 1 paired decision", got, ok)
		}
	})

	t.Run("drain_timeout_interrupts_and_stays_unverified", func(t *testing.T) {
		m, cfg, sc, _ := newTestEgressManager(t, nil)
		m.drainTimeout = 40 * time.Millisecond
		t.Cleanup(func() { _ = m.Close(false) })

		run1 := m.RunPtr().Load()
		rel, ok := run1.BeginUse()
		if !ok {
			t.Fatal("BeginUse failed")
		}
		defer rel()

		if err := m.Rotate(cfg, sc); err != nil {
			t.Fatalf("Rotate with drain timeout: %v", err)
		}
		got, ok := m.LastClosedReport()
		if !ok || got.Status != "unverified" {
			t.Fatalf("drain-timeout report = (%+v, %v), want unverified", got, ok)
		}
	})
}

func TestServerEgressEvidenceBoundedCloseTimeout(t *testing.T) {
	t.Run("stalled_recorder_close_and_shutdown_wait_timeout", func(t *testing.T) {
		m, cfg, sc, _ := newTestEgressManager(t, nil)
		m.drainTimeout = 40 * time.Millisecond
		m.closeTimeout = 150 * time.Millisecond
		// Keep report writes fast and non-blocking here so only the fake
		// recorder close stalls under slow CI storage.
		m.writeReportFn = func(dst string, data []byte, mode os.FileMode) error {
			return os.WriteFile(dst, data, mode)
		}
		unblock := make(chan struct{})
		var releaseOnce sync.Once
		releaseUnblock := func() { releaseOnce.Do(func() { close(unblock) }) }
		t.Cleanup(func() {
			releaseUnblock()
			m.retireWG.Wait()
		})
		closeStarted := make(chan struct{})
		var closeCount atomic.Int32
		m.closeRecFn = func(rec *recorder.Recorder) error {
			if closeCount.Add(1) == 1 {
				close(closeStarted)
				<-unblock
			}
			return rec.Close()
		}

		rotDone := make(chan error, 1)
		go func() { rotDone <- m.Rotate(cfg, sc) }()

		select {
		case <-closeStarted:
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("recorder close did not start")
		}

		// /stats must not block while recorder retirement is stalled.
		statsDone := make(chan bool, 1)
		go func() {
			_, ok := m.Stats()
			statsDone <- ok
		}()
		select {
		case ok := <-statsDone:
			if !ok {
				t.Fatal("Stats returned false")
			}
		case <-time.After(testwait.Deadline(5 * time.Second)):
			releaseUnblock()
			t.Fatal("Stats blocked while recorder retirement was stalled")
		}

		select {
		case err := <-rotDone:
			if err == nil {
				t.Fatal("expected Rotate to report bounded close timeout")
			}
		case <-time.After(testwait.Deadline(5 * time.Second)):
			releaseUnblock()
			t.Fatal("Rotate blocked past bounded close timeout")
		}

		got, ok := m.LastClosedReport()
		if !ok || got.Status != "unverified" {
			t.Fatalf("stalled-close report = (%+v, %v), want unverified", got, ok)
		}

		// While the first stalled recorder close is still in flight, Close must
		// report a timeout error when waitBudget expires without joining retireWG.
		if err := m.Close(false); err == nil {
			t.Fatal("expected Close to return cleanup timeout error while prior close is stalled")
		}
		releaseUnblock()
		m.retireWG.Wait()
	})

	t.Run("stalled_report_publish_is_bounded_and_never_renames_clean_report", func(t *testing.T) {
		m, cfg, sc, _ := newTestEgressManager(t, nil)
		m.closeTimeout = 300 * time.Millisecond
		unblock := make(chan struct{})
		var releaseOnce sync.Once
		releaseUnblock := func() { releaseOnce.Do(func() { close(unblock) }) }
		t.Cleanup(func() {
			releaseUnblock()
			m.retireWG.Wait()
		})
		writeStarted := make(chan struct{})
		var syncCalls atomic.Int32
		m.syncTempFn = func(f *os.File) error {
			if syncCalls.Add(1) == 1 {
				close(writeStarted)
				<-unblock
			}
			return f.Sync()
		}

		rotDone := make(chan error, 1)
		go func() { rotDone <- m.Rotate(cfg, sc) }()

		select {
		case <-writeStarted:
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("report publish temp-file sync did not start")
		}

		select {
		case err := <-rotDone:
			if err == nil {
				t.Fatal("expected Rotate to report bounded report-publish timeout")
			}
		case <-time.After(testwait.Deadline(5 * time.Second)):
			releaseUnblock()
			t.Fatal("Rotate blocked past bounded report-publish timeout")
		}

		got, ok := m.LastClosedReport()
		if !ok || got.Status != "unverified" {
			t.Fatalf("stalled-publish report = (%+v, %v), want unverified", got, ok)
		}

		// Release the stalled temp-file sync and wait for the worker to finish.
		// It must discard its temp file instead of renaming checked_no_findings
		// into last-report.json or reverting /stats to verified.
		releaseUnblock()
		m.retireWG.Wait()

		if gotAfter, okAfter := m.LastClosedReport(); !okAfter || gotAfter.Status != "unverified" {
			t.Fatalf("post-unblock LastClosedReport = (%+v, %v), want unverified", gotAfter, okAfter)
		}
		diskDoc := readReportFile(t, m.recDir)
		if diskDoc.Report.Status != "unverified" {
			t.Fatalf("timed-out publisher overwrote last-report.json with %q, want unverified", diskDoc.Report.Status)
		}
		entries, err := os.ReadDir(m.reportDir)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), ".last-report-") {
				t.Fatalf("aborted temp report file left behind: %s", entry.Name())
			}
		}

		// Restore normal close timeout before final graceful Close.
		m.closeTimeout = egressCloseTimeout
		if err := m.Close(false); err != nil {
			t.Fatalf("Close after unblocking publish: %v", err)
		}
	})

	t.Run("stalled_report_rename_is_bounded_and_never_leaves_clean_report", func(t *testing.T) {
		m, cfg, sc, _ := newTestEgressManager(t, nil)
		m.closeTimeout = 300 * time.Millisecond
		// Keep temp-file sync fast so slow CI disks never abort before the
		// stalled rename seam is reached.
		m.syncTempFn = func(*os.File) error { return nil }
		unblock := make(chan struct{})
		var releaseOnce sync.Once
		releaseUnblock := func() { releaseOnce.Do(func() { close(unblock) }) }
		t.Cleanup(func() {
			releaseUnblock()
			m.retireWG.Wait()
		})
		renameStarted := make(chan struct{})
		var renameCalls atomic.Int32
		m.renameReportFn = func(oldPath, newPath string) error {
			if renameCalls.Add(1) == 1 {
				close(renameStarted)
				<-unblock
			}
			return os.Rename(oldPath, newPath)
		}

		rotDone := make(chan error, 1)
		go func() { rotDone <- m.Rotate(cfg, sc) }()

		select {
		case <-renameStarted:
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("report publish rename did not start")
		}

		select {
		case err := <-rotDone:
			if err == nil {
				t.Fatal("expected Rotate to report bounded report-publish timeout while rename is stalled")
			}
		case <-time.After(testwait.Deadline(5 * time.Second)):
			releaseUnblock()
			t.Fatal("Rotate blocked past bounded close timeout while rename was stalled")
		}

		got, ok := m.LastClosedReport()
		if !ok || got.Status != "unverified" {
			t.Fatalf("stalled-rename report = (%+v, %v), want unverified", got, ok)
		}

		releaseUnblock()
		m.retireWG.Wait()

		if gotAfter, okAfter := m.LastClosedReport(); !okAfter || gotAfter.Status != "unverified" {
			t.Fatalf("post-unblock LastClosedReport = (%+v, %v), want unverified", gotAfter, okAfter)
		}
		diskDoc := readReportFile(t, m.recDir)
		if diskDoc.Report.Status != "unverified" {
			t.Fatalf("timed-out rename left last-report.json with %q, want unverified", diskDoc.Report.Status)
		}

		m.closeTimeout = egressCloseTimeout
		if err := m.Close(false); err != nil {
			t.Fatalf("final Close: %v", err)
		}
	})

	t.Run("stalled_dir_sync_after_rename_preserves_committed_clean_report", func(t *testing.T) {
		m, cfg, sc, _ := newTestEgressManager(t, nil)
		m.closeTimeout = 200 * time.Millisecond
		m.syncTempFn = func(*os.File) error { return nil }
		unblock := make(chan struct{})
		var releaseOnce sync.Once
		releaseUnblock := func() { releaseOnce.Do(func() { close(unblock) }) }
		t.Cleanup(func() {
			releaseUnblock()
			m.retireWG.Wait()
		})
		syncStarted := make(chan struct{})
		var syncCalls atomic.Int32
		m.syncDirFn = func(string) error {
			if syncCalls.Add(1) == 1 {
				close(syncStarted)
				<-unblock
			}
			return nil
		}

		if err := m.Rotate(cfg, sc); err != nil {
			t.Fatalf("Rotate with stalled post-rename dir sync: %v", err)
		}
		select {
		case <-syncStarted:
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("post-rename dir sync did not start")
		}

		// Both /stats and last-report.json must agree on checked_no_findings
		// even while best-effort directory sync is still running, and a second
		// rotation must publish promptly without blocking behind the stalled sync.
		got, ok := m.LastClosedReport()
		if !ok || got.Status != "checked_no_findings" {
			t.Fatalf("LastClosedReport = (%+v, %v), want checked_no_findings", got, ok)
		}
		diskDoc := readReportFile(t, m.recDir)
		if diskDoc.Report.Status != "checked_no_findings" || diskDoc.Generation != 1 {
			t.Fatalf("last-report.json = (gen=%d status=%q), want (1, checked_no_findings)", diskDoc.Generation, diskDoc.Report.Status)
		}

		if err := m.Rotate(cfg, sc); err != nil {
			t.Fatalf("second Rotate while first dir sync is stalled: %v", err)
		}
		if got2, ok2 := m.LastClosedReport(); !ok2 || got2.Status != "checked_no_findings" {
			t.Fatalf("second LastClosedReport = (%+v, %v), want checked_no_findings", got2, ok2)
		}
		diskDoc2 := readReportFile(t, m.recDir)
		if diskDoc2.Report.Status != "checked_no_findings" || diskDoc2.Generation != 2 {
			t.Fatalf("second last-report.json = (gen=%d status=%q), want (2, checked_no_findings)", diskDoc2.Generation, diskDoc2.Report.Status)
		}

		releaseUnblock()
		m.retireWG.Wait()
		m.closeTimeout = egressCloseTimeout
		if err := m.Close(false); err != nil {
			t.Fatalf("final Close: %v", err)
		}
	})

	t.Run("overlapping_healthy_probes_wait_for_slot", func(t *testing.T) {
		m, cfg, sc, _ := newTestEgressManager(t, nil)
		m.probeTimeout = testwait.Deadline(10 * time.Second)
		probeEntered := make(chan struct{}, 2)
		releaseFirst := make(chan struct{})
		var releaseOnce sync.Once
		unlockFirst := func() { releaseOnce.Do(func() { close(releaseFirst) }) }
		t.Cleanup(func() {
			unlockFirst()
			m.retireWG.Wait()
		})
		var probeCalls atomic.Int32
		m.healthCheckFn = func() bool {
			if probeCalls.Add(1) == 1 {
				probeEntered <- struct{}{}
				<-releaseFirst
			}
			return true
		}

		// Start a periodic probe that holds m.probeSlot briefly, then overlap
		// Rotate's final health probe on the same slot and wait until Rotate
		// actually encounters the occupied slot before releasing the first.
		slotContended := make(chan struct{}, 1)
		m.probeSlotWaitFn = func() {
			select {
			case slotContended <- struct{}{}:
			default:
			}
		}
		obsDone := make(chan struct{})
		go func() {
			defer close(obsDone)
			m.ObserveInterval(time.Now().UTC())
		}()
		select {
		case <-probeEntered:
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("first health probe did not start")
		}

		rotDone := make(chan error, 1)
		go func() { rotDone <- m.Rotate(cfg, sc) }()
		select {
		case <-slotContended:
		case <-time.After(testwait.Deadline(5 * time.Second)):
			unlockFirst()
			t.Fatal("second health probe did not encounter occupied probeSlot")
		}
		// Let the first probe complete well within m.probeTimeout.
		unlockFirst()

		select {
		case <-obsDone:
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("overlapping ObserveInterval did not finish")
		}
		select {
		case err := <-rotDone:
			if err != nil {
				t.Fatalf("Rotate with overlapping healthy probe failed: %v", err)
			}
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("Rotate did not finish")
		}
		if got, ok := m.LastClosedReport(); !ok || got.Status != "checked_no_findings" {
			t.Fatalf("overlapping healthy probe report = (%+v, %v), want checked_no_findings", got, ok)
		}
		if err := m.Close(false); err != nil {
			t.Fatalf("Close: %v", err)
		}
	})

	t.Run("pre_bind_reload_stays_unverified_until_listener_activates", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.Internal = nil
		cfg.DLP.ScanEnv = false
		cfg.RequestBodyScanning.Enabled = true
		cfg.RequestBodyScanning.Action = config.ActionWarn
		cfg.RequestBodyScanning.ScanHeaders = true
		cfg.RequestBodyScanning.HeaderMode = config.HeaderModeAll
		cfg.ReverseProxy.Enabled = true
		cfg.ReverseProxy.Upstream = "https://api.vendor.example"
		cfg.FlightRecorder.Enabled = true
		cfg.FlightRecorder.Dir = t.TempDir()
		enabled := true
		cfg.FlightRecorder.EvidenceHealth.Enabled = &enabled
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
		m, err := newEgressEvidenceManager(cfg, key, sc, stats)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.Close(false) })

		// Retire gen 1 before ActivateCurrent (simulating a file-triggered
		// reload before reverse_proxy.listen binds).
		if err := m.Rotate(cfg, sc); err != nil {
			t.Fatalf("pre-bind Rotate: %v", err)
		}
		if got, ok := m.LastClosedReport(); !ok || got.Status != "unverified" {
			t.Fatalf("pre-bind retired generation report = (%+v, %v), want unverified", got, ok)
		}

		// Once the listener binds and activates the current generation, a
		// subsequent reload must verify cleanly.
		m.ActivateCurrent()
		if err := m.Rotate(cfg, sc); err != nil {
			t.Fatalf("post-bind Rotate: %v", err)
		}
		if got, ok := m.LastClosedReport(); !ok || got.Status != "checked_no_findings" {
			t.Fatalf("post-bind retired generation report = (%+v, %v), want checked_no_findings", got, ok)
		}
	})

	t.Run("stalled_final_probe_is_bounded_and_unverified", func(t *testing.T) {
		m, cfg, sc, _ := newTestEgressManager(t, nil)
		m.probeTimeout = 120 * time.Millisecond
		unblock := make(chan struct{})
		var releaseOnce sync.Once
		releaseUnblock := func() { releaseOnce.Do(func() { close(unblock) }) }
		t.Cleanup(func() {
			releaseUnblock()
			m.retireWG.Wait()
		})
		probeStarted := make(chan struct{})
		var probeCalls atomic.Int32
		m.healthCheckFn = func() bool {
			if probeCalls.Add(1) == 1 {
				close(probeStarted)
				<-unblock
			}
			return true
		}

		rotDone := make(chan error, 1)
		go func() { rotDone <- m.Rotate(cfg, sc) }()

		select {
		case <-probeStarted:
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("final health probe did not start")
		}

		select {
		case err := <-rotDone:
			if err == nil {
				t.Fatal("expected Rotate to report bounded final health probe timeout")
			}
		case <-time.After(testwait.Deadline(5 * time.Second)):
			releaseUnblock()
			t.Fatal("Rotate blocked past bounded final health probe timeout")
		}

		got, ok := m.LastClosedReport()
		if !ok || got.Status != "unverified" {
			t.Fatalf("stalled-probe report = (%+v, %v), want unverified", got, ok)
		}

		releaseUnblock()
		m.retireWG.Wait()
		if gotAfter, okAfter := m.LastClosedReport(); !okAfter || gotAfter.Status != "unverified" {
			t.Fatalf("late probe changed report to (%+v, %v), want unverified", gotAfter, okAfter)
		}
		m.probeTimeout = egressCloseTimeout
		if err := m.Close(false); err != nil {
			t.Fatalf("Close after stalled probe: %v", err)
		}
	})

	t.Run("periodic_sampler_exits_promptly_on_shutdown_while_probe_stalled", func(t *testing.T) {
		m, _, _, _ := newTestEgressManager(t, nil)
		m.healthInterval = 20 * time.Millisecond
		m.probeTimeout = testwait.Deadline(5 * time.Second)
		unblock := make(chan struct{})
		var releaseOnce sync.Once
		releaseUnblock := func() { releaseOnce.Do(func() { close(unblock) }) }
		t.Cleanup(func() {
			releaseUnblock()
			m.retireWG.Wait()
			_ = m.Close(false)
		})
		probeStarted := make(chan struct{})
		var probeCalls atomic.Int32
		m.healthCheckFn = func() bool {
			if probeCalls.Add(1) == 1 {
				close(probeStarted)
				<-unblock
			}
			return true
		}

		ctx, cancel := context.WithCancel(t.Context())
		var wg sync.WaitGroup
		m.Start(ctx, &wg)

		select {
		case <-probeStarted:
		case <-time.After(testwait.Deadline(5 * time.Second)):
			cancel()
			t.Fatal("periodic health probe did not start")
		}

		// Canceling shutdown ctx must unblock the joined sampler goroutine
		// without waiting for the stalled probe to return.
		cancel()
		joined := make(chan struct{})
		go func() {
			wg.Wait()
			close(joined)
		}()
		select {
		case <-joined:
		case <-time.After(testwait.Deadline(2 * time.Second)):
			releaseUnblock()
			t.Fatal("periodic sampler hung lifecycleWG.Wait while storage probe was stalled")
		}
		releaseUnblock()
		m.retireWG.Wait()
	})
}

func TestServerEgressEvidenceCapacityRotation(t *testing.T) {
	upstreamEntered := make(chan struct{}, 4)
	releaseFirst := make(chan struct{})
	var releaseOnce sync.Once
	unlockFirst := func() { releaseOnce.Do(func() { close(releaseFirst) }) }
	var reqCount atomic.Int32
	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := reqCount.Add(1)
		upstreamEntered <- struct{}{}
		if n == 1 {
			<-releaseFirst
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(upstreamSrv.Close)
	t.Cleanup(unlockFirst)
	upstreamURL, err := url.Parse(upstreamSrv.URL)
	if err != nil {
		t.Fatal(err)
	}

	m, cfg, sc, _ := newTestEgressManager(t, func(c *config.Config) {
		c.ReverseProxy.Upstream = upstreamSrv.URL
		c.FlightRecorder.RequireReceipts = true
	})
	m.maxDecisions = 2
	// Rotate once immediately so the active run uses maxDecisions=2.
	if err := m.Rotate(cfg, sc); err != nil {
		t.Fatalf("initial Rotate: %v", err)
	}
	fullRun := m.RunPtr().Load()

	var cfgPtr atomic.Pointer[config.Config]
	cfgPtr.Store(cfg)
	var scPtr atomic.Pointer[scanner.Scanner]
	scPtr.Store(sc)
	rp := proxy.NewReverseProxy(upstreamURL, &cfgPtr, &scPtr, audit.NewNop(), metrics.New(), nil, nil, nil)
	_, rcptPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rcptRec, err := recorder.NewWithScanner(recorder.Config{Enabled: true, Dir: t.TempDir(), Redact: true, SignCheckpoints: true}, sc, rcptPriv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rcptRec.Close() })
	var emPtr atomic.Pointer[receipt.Emitter]
	emPtr.Store(receipt.NewEmitter(receipt.EmitterConfig{
		Recorder:   rcptRec,
		PrivKey:    rcptPriv,
		ConfigHash: cfg.CanonicalPolicyHash(),
		Principal:  "local",
		Actor:      "pipelock",
	}))
	rp.SetReceiptEmitter(&emPtr)
	rp.SetEgressEvidenceRun(m.RunPtr())
	rp.SetEgressEvidenceRotate(m.RotateOnCapacity)

	sendWarn := func() (int, string) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/benign", strings.NewReader(`{"note":"BENIGN_EGRESS_MARKER"}`))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		rp.ServeHTTP(w, req)
		return w.Code, w.Body.String()
	}

	// Request 1 takes decision 1 on fullRun and stays in flight at upstream.
	type warnResp struct {
		code int
		body string
	}
	req1Done := make(chan warnResp, 1)
	go func() {
		code, body := sendWarn()
		req1Done <- warnResp{code: code, body: body}
	}()
	select {
	case <-upstreamEntered:
	case <-time.After(testwait.Deadline(5 * time.Second)):
		unlockFirst()
		t.Fatal("request 1 did not reach upstream")
	}

	// Request 2 fills decision 2 on fullRun and completes.
	if code, body := sendWarn(); code != http.StatusOK {
		unlockFirst()
		t.Fatalf("request 2 status = %d, want 200 (body=%s)", code, body)
	}

	// Request 3 hits MaxDecisions on fullRun, triggers capacity rotation, and
	// succeeds under require_receipts: true while request 1 is still in flight.
	if code, body := sendWarn(); code != http.StatusOK {
		unlockFirst()
		t.Fatalf("request 3 (post-capacity) status = %d, want 200 (body=%s)", code, body)
	}
	if m.RunPtr().Load() == fullRun {
		unlockFirst()
		t.Fatal("expected capacity rotation to publish a replacement run")
	}

	// Release request 1 so its pending outcome finishes on fullRun cleanly.
	unlockFirst()
	if resp := <-req1Done; resp.code != http.StatusOK {
		t.Fatalf("request 1 status = %d, want 200 (body=%s)", resp.code, resp.body)
	}

	// Wait for background retirement of fullRun to finish cleanly.
	testwait.For(t, 5*time.Second, func() bool {
		got, ok := m.LastClosedReport()
		return ok && got.Status == "findings" && got.Observed.Decisions == 2 && got.Observed.PairedAll
	}, "retired full run report with 2 paired decisions")

	if err := m.Close(false); err != nil {
		t.Fatalf("Close: %v", err)
	}
	finalDoc := readReportFile(t, m.recDir)
	if finalDoc.Report.Status != "findings" || finalDoc.Report.Observed.Decisions != 1 || !finalDoc.Report.Observed.PairedAll {
		t.Fatalf("replacement run report = %+v, want findings with 1 paired decision", finalDoc)
	}
}

func TestServerReloadAbortsOnEgressPrepareFailure(t *testing.T) {
	newReloadServer := func(t *testing.T, requireReceipts bool) (*Server, string, string) {
		t.Helper()
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(upstream.Close)

		tmp := t.TempDir()
		recDir := filepath.Join(tmp, "recorder")
		keyPath := writeTestReceiptSigningKey(t, tmp)
		reqLine := "  require_receipts: false"
		if requireReceipts {
			reqLine = "  require_receipts: true"
		}
		cfgYAML := strings.Join([]string{
			"mode: balanced",
			"dlp:",
			"  scan_env: false",
			"request_body_scanning:",
			"  enabled: true",
			"  action: block",
			"  scan_headers: true",
			"  header_mode: all",
			"reverse_proxy:",
			"  enabled: true",
			"  listen: " + freeLoopbackAddr(t),
			"  upstream: " + upstream.URL,
			"flight_recorder:",
			"  enabled: true",
			"  dir: " + recDir,
			"  signing_key_path: " + keyPath,
			"  sign_checkpoints: true",
			reqLine,
			"  evidence_health:",
			"    enabled: true",
		}, "\n") + "\n"
		cfgPath := filepath.Join(tmp, "pipelock.yaml")
		if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		var outBuf, errBuf bytes.Buffer
		srv, err := NewServer(ServerOpts{
			ConfigFile:    cfgPath,
			Listen:        freeLoopbackAddr(t),
			ListenChanged: true,
			Stdout:        &outBuf,
			Stderr:        &errBuf,
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		t.Cleanup(func() {
			if srv.proxy != nil {
				srv.proxy.Close()
			}
			srv.cleanup()
		})
		return srv, cfgPath, tmp
	}

	t.Run("required_mode_aborts_reload", func(t *testing.T) {
		srv, cfgPath, tmp := newReloadServer(t, true)
		origRun := srv.egressEvidence.RunPtr().Load()
		origMode := srv.proxy.ConfigPtr().Load().Mode

		blocker := filepath.Join(tmp, "not-a-dir")
		if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		srv.egressEvidence.recDir = blocker

		newCfg, err := config.Load(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		newCfg.Mode = config.ModeStrict
		if err := srv.Reload(newCfg); err == nil {
			t.Fatal("expected Reload to abort under require_receipts when replacement egress run preparation fails")
		}
		if srv.proxy.ConfigPtr().Load().Mode != origMode {
			t.Fatalf("live mode changed to %q after failed reload, want %q", srv.proxy.ConfigPtr().Load().Mode, origMode)
		}
		if srv.egressEvidence.RunPtr().Load() != origRun {
			t.Fatal("active egress run changed after failed reload")
		}
	})

	t.Run("best_effort_allows_security_reload_and_detaches_run", func(t *testing.T) {
		srv, cfgPath, tmp := newReloadServer(t, false)

		blocker := filepath.Join(tmp, "not-a-dir")
		if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		srv.egressEvidence.recDir = blocker

		newCfg, err := config.Load(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		newCfg.Mode = config.ModeStrict
		if err := srv.Reload(newCfg); err != nil {
			t.Fatalf("best-effort security reload rejected: %v", err)
		}
		if srv.proxy.ConfigPtr().Load().Mode != config.ModeStrict {
			t.Fatalf("live mode = %q, want strict", srv.proxy.ConfigPtr().Load().Mode)
		}
		if srv.egressEvidence.RunPtr().Load() != nil {
			t.Fatal("expected active egress run to detach when best-effort replacement fails")
		}
		got, ok := srv.egressEvidence.LastClosedReport()
		if !ok || got.Status != "unverified" {
			t.Fatalf("detached run report = (%+v, %v), want unverified", got, ok)
		}
	})

	t.Run("require_receipts_reload_rejected_without_egress_manager", func(t *testing.T) {
		srv, cfgPath, _ := newReloadServer(t, false)
		_ = srv.egressEvidence.Close(true)
		srv.egressEvidence = nil

		newCfg, err := config.Load(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		newCfg.FlightRecorder.RequireReceipts = true
		if err := srv.Reload(newCfg); err == nil {
			t.Fatal("expected Reload enabling require_receipts without egress manager to be rejected")
		}
		if srv.proxy.ConfigPtr().Load().FlightRecorder.RequireReceipts {
			t.Fatal("require_receipts unexpectedly activated without egress manager")
		}
	})

	t.Run("closed_manager_aborts_reload_without_committing_policy", func(t *testing.T) {
		srv, cfgPath, _ := newReloadServer(t, false)
		origMode := srv.proxy.ConfigPtr().Load().Mode
		if err := srv.egressEvidence.Close(false); err != nil {
			t.Fatalf("Close: %v", err)
		}
		newCfg, err := config.Load(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		newCfg.Mode = config.ModeStrict
		if err := srv.Reload(newCfg); err == nil {
			t.Fatal("expected Reload to fail when egress manager is already closed")
		}
		if srv.proxy.ConfigPtr().Load().Mode != origMode {
			t.Fatalf("live mode changed to %q after closed-manager reload refusal, want %q", srv.proxy.ConfigPtr().Load().Mode, origMode)
		}
	})

	t.Run("shutdown_waits_for_inflight_reload_and_rejects_new_reloads", func(t *testing.T) {
		srv, cfgPath, _ := newReloadServer(t, false)
		ctx, cancel := context.WithCancel(t.Context())
		h := startServerAsync(ctx, srv)
		t.Cleanup(func() {
			cancel()
			_ = h.wait()
		})
		waitServerReady(t, srv, h)

		reloadPaused := make(chan struct{})
		releaseReload := make(chan struct{})
		var releaseOnce sync.Once
		unlockReload := func() { releaseOnce.Do(func() { close(releaseReload) }) }
		t.Cleanup(unlockReload)
		var pausedOnce sync.Once
		t.Cleanup(setReloadBeforeProxySwapHookForTest(func(s *Server) {
			if s != srv {
				return
			}
			pausedOnce.Do(func() {
				close(reloadPaused)
				<-releaseReload
			})
		}))

		reloadCfg1, err := config.Load(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		reloadCfg1.Mode = config.ModeStrict
		reload1Done := make(chan error, 1)
		go func() { reload1Done <- srv.Reload(reloadCfg1) }()

		select {
		case <-reloadPaused:
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("in-flight reload did not reach swap hook")
		}

		// Begin shutdown while the in-flight reload holds s.reloadMu. Shutdown
		// must wait for that reload before closing egress evidence.
		cancel()
		select {
		case <-h.done:
			unlockReload()
			t.Fatal("server shutdown finished before in-flight reload completed")
		case <-time.After(80 * time.Millisecond):
		}

		unlockReload()
		select {
		case err := <-reload1Done:
			if err != nil {
				t.Fatalf("in-flight reload failed: %v", err)
			}
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("in-flight reload did not finish")
		}
		if err := h.wait(); err != nil {
			t.Fatalf("Start shutdown: %v", err)
		}

		// Once shuttingDown is latched, any subsequent Reload must be rejected
		// early without mutating live policy or active run state.
		modeAfterShutdown := srv.proxy.ConfigPtr().Load().Mode
		reloadCfg2, err := config.Load(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		reloadCfg2.Mode = config.ModeAudit
		err = srv.Reload(reloadCfg2)
		if err == nil || !strings.Contains(err.Error(), "shutting down") {
			t.Fatalf("post-shutdown Reload err = %v, want shutting down rejection", err)
		}
		if srv.proxy.ConfigPtr().Load().Mode != modeAfterShutdown {
			t.Fatalf("policy mutated after shutdown rejection: got %q want %q", srv.proxy.ConfigPtr().Load().Mode, modeAfterShutdown)
		}
	})

	t.Run("bind_failure_keeps_startup_report_unverified", func(t *testing.T) {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(upstream.Close)

		// Occupy the reverse-proxy listen address so Start fails to bind.
		occupied, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = occupied.Close() })

		tmp := t.TempDir()
		recDir := filepath.Join(tmp, "recorder")
		keyPath := writeTestReceiptSigningKey(t, tmp)
		cfgYAML := strings.Join([]string{
			"mode: balanced",
			"dlp:",
			"  scan_env: false",
			"request_body_scanning:",
			"  enabled: true",
			"  action: block",
			"  scan_headers: true",
			"  header_mode: all",
			"reverse_proxy:",
			"  enabled: true",
			"  listen: " + occupied.Addr().String(),
			"  upstream: " + upstream.URL,
			"flight_recorder:",
			"  enabled: true",
			"  dir: " + recDir,
			"  signing_key_path: " + keyPath,
			"  sign_checkpoints: true",
			"  evidence_health:",
			"    enabled: true",
		}, "\n") + "\n"
		cfgPath := filepath.Join(tmp, "pipelock.yaml")
		if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		var outBuf, errBuf bytes.Buffer
		srv, err := NewServer(ServerOpts{
			ConfigFile:    cfgPath,
			Listen:        freeLoopbackAddr(t),
			ListenChanged: true,
			Stdout:        &outBuf,
			Stderr:        &errBuf,
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		if err := srv.Start(t.Context()); err == nil {
			t.Fatal("expected Start to fail on occupied reverse_proxy.listen")
		}
		doc := readReportFile(t, recDir)
		if doc.Report.Status != "unverified" {
			t.Fatalf("bind-failure last-report.json = %+v, want unverified (must not certify coverage when listener never bound)", doc)
		}
	})
}

func TestServerEgressEvidenceLifecycleHardening(t *testing.T) {
	t.Run("activation_ordered_report_publication_across_concurrent_reload_and_capacity", func(t *testing.T) {
		m, cfg, sc, _ := newTestEgressManager(t, nil)
		t.Cleanup(func() { _ = m.Close(false) })

		// Stage a reload generation BEFORE a capacity rotation runs so the
		// staged reload gets a lower scopeGen than the capacity replacement.
		staged, err := m.PrepareRotate(cfg, sc)
		if err != nil {
			t.Fatalf("PrepareRotate: %v", err)
		}
		fullRun := m.RunPtr().Load()
		capRun, capRel, err := m.RotateOnCapacity(fullRun)
		if err != nil {
			staged.Abort()
			t.Fatalf("RotateOnCapacity: %v", err)
		}
		capRel()

		// Now publish the earlier-staged reload generation AFTER capRun.
		retiredCap, ok := staged.Publish()
		if !ok || retiredCap == nil || retiredCap.run != capRun {
			t.Fatalf("staged.Publish = (%v, %v), want retired capRun", retiredCap, ok)
		}
		if err := m.FinalizeRetired(retiredCap, false, egressevidence.CoverageReasonReloadGap); err != nil {
			t.Fatalf("FinalizeRetired(capRun): %v", err)
		}
		reloadSession := m.RunPtr().Load().Session()
		if err := m.Close(false); err != nil {
			t.Fatalf("Close(reloadRun): %v", err)
		}
		doc := readReportFile(t, m.recDir)
		if doc.RunSession != reloadSession || doc.Report.Status != "checked_no_findings" {
			t.Fatalf("final report = %+v, want reload session %q checked_no_findings (not dropped as stale)", doc, reloadSession)
		}
	})

	t.Run("coverage_window_starts_at_activation_not_preparation", func(t *testing.T) {
		m, cfg, sc, _ := newTestEgressManager(t, nil)
		t.Cleanup(func() { _ = m.Close(false) })

		staged, err := m.PrepareRotate(cfg, sc)
		if err != nil {
			t.Fatalf("PrepareRotate: %v", err)
		}
		prepStart := staged.gen.run.Start()
		testwait.For(t, time.Second, func() bool {
			return time.Now().UTC().After(prepStart.Add(20 * time.Millisecond))
		}, "wall clock advances after preparation")

		beforePublish := time.Now().UTC()
		retired, ok := staged.Publish()
		if !ok {
			t.Fatal("staged.Publish returned false")
		}
		_ = m.FinalizeRetired(retired, false, egressevidence.CoverageReasonReloadGap)
		activeStart := m.RunPtr().Load().Start()
		if activeStart.Before(beforePublish) {
			t.Fatalf("active run start %v precedes publish time %v (prep=%v)", activeStart, beforePublish, prepStart)
		}
	})

	t.Run("off_lock_health_probe_does_not_block_publish_or_stats", func(t *testing.T) {
		m, cfg, sc, _ := newTestEgressManager(t, nil)
		t.Cleanup(func() { _ = m.Close(false) })

		probeStarted := make(chan struct{})
		releaseProbe := make(chan struct{})
		var releaseOnce sync.Once
		unlockProbe := func() { releaseOnce.Do(func() { close(releaseProbe) }) }
		t.Cleanup(unlockProbe)
		var blockedOnce sync.Once
		m.healthCheckFn = func() bool {
			blockedOnce.Do(func() {
				close(probeStarted)
				<-releaseProbe
			})
			return true
		}

		staged, err := m.PrepareRotate(cfg, sc)
		if err != nil {
			t.Fatalf("PrepareRotate: %v", err)
		}
		obsDone := make(chan struct{})
		go func() {
			defer close(obsDone)
			m.ObserveInterval(time.Now().UTC())
		}()
		select {
		case <-probeStarted:
		case <-time.After(testwait.Deadline(2 * time.Second)):
			t.Fatal("ObserveInterval probe did not start")
		}

		pubDone := make(chan *egressGeneration, 1)
		go func() {
			ret, ok := staged.Publish()
			if ok {
				pubDone <- ret
			} else {
				pubDone <- nil
			}
		}()
		var retired *egressGeneration
		select {
		case retired = <-pubDone:
			if retired == nil {
				t.Fatal("Publish failed while health probe was stalled")
			}
		case <-time.After(testwait.Deadline(2 * time.Second)):
			unlockProbe()
			t.Fatal("Publish blocked behind stalled health probe")
		}

		statsDone := make(chan bool, 1)
		go func() {
			_, ok := m.Stats()
			statsDone <- ok
		}()
		select {
		case ok := <-statsDone:
			if !ok {
				t.Fatal("Stats returned false")
			}
		case <-time.After(testwait.Deadline(2 * time.Second)):
			unlockProbe()
			t.Fatal("Stats blocked behind stalled health probe")
		}

		unlockProbe()
		<-obsDone
		if err := m.FinalizeRetired(retired, false, egressevidence.CoverageReasonReloadGap); err != nil {
			t.Fatalf("FinalizeRetired: %v", err)
		}
	})

	t.Run("full_run_health_sample_before_capacity_rotation_stays_verified", func(t *testing.T) {
		m, cfg, sc, _ := newTestEgressManager(t, nil)
		m.maxDecisions = 1
		t.Cleanup(func() { _ = m.Close(false) })
		if err := m.Rotate(cfg, sc); err != nil {
			t.Fatalf("Rotate to maxDecisions=1: %v", err)
		}
		fullRun := m.RunPtr().Load()
		reg := fullRun.Registry()
		site, ok := reg.Lookup(proxy.SiteReverseBodyOriginal)
		if !ok {
			t.Fatal("missing SiteReverseBodyOriginal")
		}
		ticket, err := fullRun.BeforeRotatable(t.Context(), egressevidence.Decision{
			Version:            egressevidence.ContractVersion,
			ActionID:           "01990000-0000-7000-8000-000000000061",
			DecisionID:         "01990000-0000-7000-8000-000000000062",
			SiteID:             site.ID,
			Plane:              site.Plane,
			Transport:          site.Transport,
			Location:           site.Location,
			View:               site.View,
			Boundary:           site.Boundary,
			Phase:              egressevidence.PhaseIntent,
			DestinationKind:    egressevidence.DestinationNetwork,
			DestinationRef:     "api.vendor.example",
			PatternClass:       egressevidence.PatternConfigured,
			RuleID:             "syntheticmarker",
			FindingDisposition: egressevidence.FindingBlock,
			PlannedByteForm:    egressevidence.ByteFormNone,
			Authorization:      egressevidence.Authorization{Kind: egressevidence.AuthorizationNone},
		})
		if err != nil {
			t.Fatalf("BeforeRotatable: %v", err)
		}
		if err := ticket.Finish(t.Context(), egressevidence.Outcome{
			Release:  egressevidence.ReleaseNone,
			ByteForm: egressevidence.ByteFormNone,
		}); err != nil {
			t.Fatalf("Finish: %v", err)
		}
		// Sample health AFTER reaching capacity (at a closed past/now timestamp)
		// and BEFORE capacity rotation.
		testwait.For(t, time.Second, func() bool {
			return time.Now().UTC().After(fullRun.Start())
		}, "wall clock advances past fullRun start")
		m.ObserveInterval(time.Now().UTC())
		if fullRun.Interrupted() {
			t.Fatal("health sample interrupted healthy full run before rotation")
		}
		_, rel, err := m.RotateOnCapacity(fullRun)
		if err != nil {
			t.Fatalf("RotateOnCapacity: %v", err)
		}
		rel()
		testwait.For(t, 5*time.Second, func() bool {
			got, ok := m.LastClosedReport()
			return ok && got.Status == "findings" && got.Observed.Decisions == 1 && got.Observed.PairedAll
		}, "full run sampled before rotation publishes findings")
	})

	t.Run("profile_scoped_registry_generic_vs_submit", func(t *testing.T) {
		mGeneric, _, _, _ := newTestEgressManager(t, func(c *config.Config) {
			c.ReverseProxy.Profile = ""
		})
		if _, ok := mGeneric.RunPtr().Load().Registry().Lookup(proxy.SiteReverseURLTarget); ok {
			t.Fatal("generic profile manager must not register SiteReverseURLTarget")
		}
		if err := mGeneric.Close(false); err != nil {
			t.Fatalf("generic Close: %v", err)
		}
		if got, ok := mGeneric.LastClosedReport(); !ok || got.Status != "checked_no_findings" {
			t.Fatalf("generic profile clean report = (%+v, %v), want checked_no_findings", got, ok)
		}

		mSubmit, _, _, _ := newTestEgressManager(t, func(c *config.Config) {
			c.ReverseProxy.Profile = config.ReverseProxyProfileSubmit
		})
		if _, ok := mSubmit.RunPtr().Load().Registry().Lookup(proxy.SiteReverseURLTarget); !ok {
			t.Fatal("submit profile manager must register SiteReverseURLTarget")
		}
		if err := mSubmit.Close(false); err != nil {
			t.Fatalf("submit Close: %v", err)
		}
		if got, ok := mSubmit.LastClosedReport(); !ok || got.Status != "checked_no_findings" {
			t.Fatalf("submit profile clean report = (%+v, %v), want checked_no_findings", got, ok)
		}
	})

	t.Run("rotation_on_first_finding_releases_old_pin_during_slow_response", func(t *testing.T) {
		upstreamEntered := make(chan struct{}, 2)
		releaseResponse := make(chan struct{})
		var releaseOnce sync.Once
		unlockResponse := func() { releaseOnce.Do(func() { close(releaseResponse) }) }
		var reqNum atomic.Int32
		upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if reqNum.Add(1) == 2 {
				upstreamEntered <- struct{}{}
				<-releaseResponse
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		t.Cleanup(upstreamSrv.Close)
		t.Cleanup(unlockResponse)
		upstreamURL, err := url.Parse(upstreamSrv.URL)
		if err != nil {
			t.Fatal(err)
		}

		m, cfg, sc, _ := newTestEgressManager(t, func(c *config.Config) {
			c.ReverseProxy.Upstream = upstreamSrv.URL
			c.FlightRecorder.RequireReceipts = true
		})
		m.maxDecisions = 1
		m.drainTimeout = 100 * time.Millisecond
		t.Cleanup(func() { _ = m.Close(false) })
		if err := m.Rotate(cfg, sc); err != nil {
			t.Fatalf("initial Rotate: %v", err)
		}

		var cfgPtr atomic.Pointer[config.Config]
		cfgPtr.Store(cfg)
		var scPtr atomic.Pointer[scanner.Scanner]
		scPtr.Store(sc)
		rp := proxy.NewReverseProxy(upstreamURL, &cfgPtr, &scPtr, audit.NewNop(), metrics.New(), nil, nil, nil)
		_, rcptPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		rcptRec, err := recorder.NewWithScanner(recorder.Config{Enabled: true, Dir: t.TempDir(), Redact: true, SignCheckpoints: true}, sc, rcptPriv)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rcptRec.Close() })
		var emPtr atomic.Pointer[receipt.Emitter]
		emPtr.Store(receipt.NewEmitter(receipt.EmitterConfig{
			Recorder:   rcptRec,
			PrivKey:    rcptPriv,
			ConfigHash: cfg.CanonicalPolicyHash(),
			Principal:  "local",
			Actor:      "pipelock",
		}))
		rp.SetReceiptEmitter(&emPtr)
		rp.SetEgressEvidenceRun(m.RunPtr())
		rp.SetEgressEvidenceRotate(m.RotateOnCapacity)

		sendWarn := func() int {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/benign", strings.NewReader(`{"note":"BENIGN_EGRESS_MARKER"}`))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			rp.ServeHTTP(w, req)
			return w.Code
		}

		// Request 1 fills the active run (maxDecisions=1) and completes.
		if code := sendWarn(); code != http.StatusOK {
			t.Fatalf("request 1 status = %d, want 200", code)
		}

		// Request 2 hits capacity on its FIRST finding, rotates to a new run,
		// and holds the upstream response open past m.drainTimeout.
		req2Done := make(chan int, 1)
		go func() { req2Done <- sendWarn() }()

		select {
		case <-upstreamEntered:
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("request 2 did not reach upstream after capacity rotation")
		}

		// Because request 2 had no pending tickets on the full run, it must
		// have released the full run's pin immediately so the full run drains
		// cleanly and reports findings while request 2 is still streaming.
		testwait.For(t, 5*time.Second, func() bool {
			got, ok := m.LastClosedReport()
			return ok && got.Status == "findings" && got.Observed.Decisions == 1 && got.Observed.PairedAll
		}, "full run drains cleanly while slow post-rotation response is still open")

		unlockResponse()
		if code := <-req2Done; code != http.StatusOK {
			t.Fatalf("request 2 status = %d, want 200", code)
		}
	})
}

// A run that stops accepting records must say so once, name its scope and say
// what the operator can do, without leaking the storage error.
func TestEgressWriterFaultReachesOperator(t *testing.T) {
	for _, required := range []bool{true, false} {
		t.Run(fmt.Sprintf("required=%t", required), func(t *testing.T) {
			var buf bytes.Buffer
			reportEgressWriterFault(&buf, "http_proxy", "a record could not be signed or stored", required)
			got := buf.String()
			for _, want := range []string{"CRITICAL", "http_proxy", "could not be signed or stored", "reloaded or Pipelock restarts"} {
				if !strings.Contains(got, want) {
					t.Fatalf("message %q lacks %q", got, want)
				}
			}
			if strings.Contains(got, "refused") != required {
				t.Fatalf("message %q misstates the effect for required=%t", got, required)
			}
			if strings.Count(got, "\n") != 1 {
				t.Fatalf("message %q is not one line", got)
			}
		})
	}
	var standalone bytes.Buffer
	reportEgressWriterFault(&standalone, string(egressevidence.TransportMCPStdio), "timeout", true)
	if strings.Contains(standalone.String(), "reload") || !strings.Contains(standalone.String(), "restarts") {
		t.Fatalf("standalone recovery advice = %q", standalone.String())
	}
	reportEgressWriterFault(nil, "http_proxy", "x", true) // no output configured

	// Through a real manager: a storage fault is reported, and a new run
	// under the same policy accepts records again.
	m, cfg, sc, _ := newTestEgressManager(t, func(c *config.Config) { c.FlightRecorder.RequireReceipts = true })
	t.Cleanup(func() { _ = m.Close(false) })
	reader, output := io.Pipe()
	defer func() { _ = reader.Close() }()
	defer func() { _ = output.Close() }()
	m.faultW = output
	d := egressevidence.Decision{
		Version:            egressevidence.ContractVersion,
		ActionID:           "01990000-0000-7000-8000-000000000011",
		DecisionID:         "01990000-0000-7000-8000-000000000012",
		SiteID:             proxy.SiteReverseBodyOriginal,
		Plane:              egressevidence.PlaneProxy,
		Transport:          egressevidence.TransportReverse,
		Location:           egressevidence.LocationBody,
		View:               egressevidence.ViewOriginal,
		Boundary:           egressevidence.BoundaryUpstreamRequest,
		Phase:              egressevidence.PhaseIntent,
		DestinationKind:    egressevidence.DestinationNetwork,
		DestinationRef:     "api.vendor.example",
		PatternClass:       egressevidence.PatternConfigured,
		RuleID:             "dlp.benignmarker",
		FindingDisposition: egressevidence.FindingObserve,
		PlannedByteForm:    egressevidence.ByteFormOriginal,
		Authorization:      egressevidence.Authorization{Kind: egressevidence.AuthorizationNone},
	}
	m.active.rec.SetSyncForTest(func(*os.File) error { return errors.New("private storage detail") })
	refused := make(chan error, 1)
	go func() {
		_, err := m.RunPtr().Load().Before(t.Context(), d)
		refused <- err
	}()
	var buf [1024]byte
	timer := time.AfterFunc(testwait.Deadline(5*time.Second), func() { _ = reader.Close() })
	defer timer.Stop()
	// Read only the first byte so the diagnostic is known to be in
	// progress and its writer remains blocked until after the refusal.
	if _, err := io.ReadFull(reader, buf[:1]); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-refused:
		if !errors.Is(err, egresswriter.ErrWriterUnavailable) {
			t.Fatalf("Before with failed storage = %v, want unavailable", err)
		}
	case <-time.After(testwait.Deadline(time.Second)):
		t.Fatal("blocked diagnostic output delayed refusal")
	}
	if _, err := m.RunPtr().Load().Before(t.Context(), d); !errors.Is(err, egresswriter.ErrWriterUnavailable) {
		t.Fatalf("retry = %v, want unavailable", err)
	}
	n, err := reader.Read(buf[1:])
	if err != nil {
		t.Fatal(err)
	}
	if got := string(buf[:n+1]); strings.Count(got, "CRITICAL") != 1 || !strings.Contains(got, m.scopeName()) || strings.Contains(got, "private") {
		t.Fatalf("operator output %q, want one report naming the scope", got)
	}
	// The failed run can't be closed cleanly, and Rotate says so, but the new
	// run is live.
	if err := m.Rotate(cfg, sc); !errors.Is(err, recorder.ErrDurabilityInherited) {
		t.Fatalf("Rotate = %v, want the failed run's close error", err)
	}
	if ticket, err := m.RunPtr().Load().Before(t.Context(), d); err != nil || ticket == nil {
		t.Fatalf("Before on the new run = (%v, %v), want a ticket", ticket, err)
	}
}

// A stop reported while an earlier notice is stuck must not be lost, and
// shutdown must wait for a notice in progress without hanging on a stuck one.
func TestEgressFaultNoticesSurviveStalledOutput(t *testing.T) {
	reader, output := io.Pipe()
	defer func() { _ = reader.Close() }()
	m := &egressEvidenceManager{faultW: output}
	m.reportFault(nil, "first", "stuck", true)
	var got [4096]byte
	if _, err := io.ReadFull(reader, got[:1]); err != nil {
		t.Fatal(err)
	}
	m.reportFault(nil, "second", "superseded", true)
	m.reportFault(nil, "third", "newest", true)

	expired := make(chan time.Time)
	close(expired)
	m.awaitFaultReport(expired) // the stuck notice must not hold shutdown

	waited := make(chan struct{})
	go func() { defer close(waited); m.awaitFaultReport(nil) }()
	text := string(got[:1])
	for !strings.Contains(text, "third") {
		n, err := reader.Read(got[:])
		if err != nil {
			t.Fatal(err)
		}
		text += string(got[:n])
	}
	select {
	case <-waited:
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("shutdown did not see the notices finish")
	}
	if !strings.Contains(text, "first") || strings.Contains(text, "second") || strings.Count(text, "CRITICAL") != 2 {
		t.Fatalf("notices = %q, want the first and the newest", text)
	}
	m.awaitFaultReport(nil) // idle: returns at once
}

// A request can still be finishing on a run that was already replaced. If that
// append fails, the notice must not say the healthy replacement has stopped.
func TestEgressFaultOnReplacedRunIsNotReportedAsStopped(t *testing.T) {
	m, cfg, sc, _ := newTestEgressManager(t, func(c *config.Config) { c.FlightRecorder.RequireReceipts = true })
	t.Cleanup(func() { _ = m.Close(false) })
	var out bytes.Buffer
	m.faultW = &out
	old := m.RunPtr().Load()
	entered, release := make(chan struct{}), make(chan struct{})
	enter := sync.OnceFunc(func() { close(entered) })
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	m.active.rec.SetSyncForTest(func(*os.File) error { enter(); <-release; return errors.New("sync failed") })
	d := egressevidence.Decision{
		Version:            egressevidence.ContractVersion,
		ActionID:           "01990000-0000-7000-8000-000000000011",
		DecisionID:         "01990000-0000-7000-8000-000000000012",
		SiteID:             proxy.SiteReverseBodyOriginal,
		Plane:              egressevidence.PlaneProxy,
		Transport:          egressevidence.TransportReverse,
		Location:           egressevidence.LocationBody,
		View:               egressevidence.ViewOriginal,
		Boundary:           egressevidence.BoundaryUpstreamRequest,
		Phase:              egressevidence.PhaseIntent,
		DestinationKind:    egressevidence.DestinationNetwork,
		DestinationRef:     "api.vendor.example",
		PatternClass:       egressevidence.PatternConfigured,
		RuleID:             "dlp.benignmarker",
		FindingDisposition: egressevidence.FindingObserve,
		PlannedByteForm:    egressevidence.ByteFormOriginal,
		Authorization:      egressevidence.Authorization{Kind: egressevidence.AuthorizationNone},
	}
	done := make(chan error, 1)
	go func() { _, err := old.Before(t.Context(), d); done <- err }()
	select {
	case <-entered:
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("append never started")
	}
	staged, err := m.PrepareRotate(cfg, sc)
	if err != nil {
		t.Fatal(err)
	}
	retired, ok := staged.Publish()
	if !ok {
		t.Fatal("replacement was not published")
	}
	unblock()
	if err := <-done; !errors.Is(err, egresswriter.ErrWriterUnavailable) {
		t.Fatalf("append on the replaced run = %v, want unavailable", err)
	}
	m.awaitFaultReport(time.After(testwait.Deadline(5 * time.Second)))
	if got := out.String(); strings.Count(got, "CRITICAL") != 1 || !strings.Contains(got, "earlier run") || strings.Contains(got, "refused") {
		t.Fatalf("notice = %q, want one about an earlier run", got)
	}
	if ticket, err := m.RunPtr().Load().Before(t.Context(), d); err != nil || ticket == nil {
		t.Fatalf("replacement = (%v, %v), want a ticket", ticket, err)
	}
	_ = m.FinalizeRetired(retired, false, egressevidence.CoverageReasonReloadGap)
}

// While a notice is stuck, a late failure on a replaced run must not displace
// the waiting notice that the active run has stopped.
func TestEgressFaultKeepsActiveStopOverReplacedRun(t *testing.T) {
	reader, output := io.Pipe()
	defer func() { _ = reader.Close() }()
	active, replaced := new(egresswriter.Run), new(egresswriter.Run)
	m := &egressEvidenceManager{faultW: output}
	m.activeRunPtr.Store(active)
	m.reportFault(replaced, "http_proxy", "stuck", true)
	var got [4096]byte
	if _, err := io.ReadFull(reader, got[:1]); err != nil {
		t.Fatal(err)
	}
	m.reportFault(replaced, "http_proxy", "old one", true)
	m.reportFault(active, "http_proxy", "current stop", true)
	m.reportFault(replaced, "http_proxy", "old two", true)
	text := string(got[:1])
	timer := time.AfterFunc(testwait.Deadline(5*time.Second), func() { _ = reader.Close() })
	defer timer.Stop()
	for strings.Count(text, "\n") < 2 {
		n, err := reader.Read(got[:])
		if err != nil {
			t.Fatalf("read %q: %v", text, err)
		}
		text += string(got[:n])
	}
	m.awaitFaultReport(time.After(testwait.Deadline(5 * time.Second)))
	if !strings.Contains(text, "stopped for http_proxy: current stop") || strings.Contains(text, "old") {
		t.Fatalf("notices = %q, want the active run's stop", text)
	}
}
