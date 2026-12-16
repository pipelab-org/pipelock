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
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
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
	return m, cfg, sc, stats
}

func TestServerEgressEvidenceReportFailure(t *testing.T) {
	m, _, _, _ := newTestEgressManager(t, nil)
	if err := os.Mkdir(filepath.Join(m.reportDir, egressEvidenceReportFile), 0o750); err != nil {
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
	m, cfg, sc, _ := newTestEgressManager(t, nil)
	m.closeTimeout = 50 * time.Millisecond
	unblock := make(chan struct{})
	closeStarted := make(chan struct{})
	m.closeRecFn = func(rec *recorder.Recorder) error {
		close(closeStarted)
		<-unblock
		return rec.Close()
	}

	rotDone := make(chan error, 1)
	go func() { rotDone <- m.Rotate(cfg, sc) }()

	select {
	case <-closeStarted:
	case <-time.After(testwait.Deadline(2 * time.Second)):
		t.Fatal("recorder close did not start")
	}

	// /stats must not block while recorder retirement is stalled.
	if _, ok := m.Stats(); !ok {
		t.Fatal("Stats returned false")
	}

	select {
	case err := <-rotDone:
		if err == nil {
			t.Fatal("expected Rotate to report bounded close timeout")
		}
	case <-time.After(testwait.Deadline(2 * time.Second)):
		close(unblock)
		t.Fatal("Rotate blocked past bounded close timeout")
	}

	got, ok := m.LastClosedReport()
	if !ok || got.Status != "unverified" {
		t.Fatalf("stalled-close report = (%+v, %v), want unverified", got, ok)
	}

	// Release the stalled close and verify the manager retains ownership cleanly.
	m.closeRecFn = nil
	close(unblock)
	if err := m.Close(false); err != nil {
		t.Fatalf("Close after unblocking: %v", err)
	}
}

func TestServerEgressEvidenceCapacityRotation(t *testing.T) {
	upstreamEntered := make(chan struct{}, 4)
	releaseFirst := make(chan struct{})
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

	sendWarn := func() int {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/benign", strings.NewReader(`{"note":"BENIGN_EGRESS_MARKER"}`))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		rp.ServeHTTP(w, req)
		return w.Code
	}

	// Request 1 takes decision 1 on fullRun and stays in flight at upstream.
	req1Done := make(chan int, 1)
	go func() { req1Done <- sendWarn() }()
	select {
	case <-upstreamEntered:
	case <-time.After(testwait.Deadline(5 * time.Second)):
		close(releaseFirst)
		t.Fatal("request 1 did not reach upstream")
	}

	// Request 2 fills decision 2 on fullRun and completes.
	if code := sendWarn(); code != http.StatusOK {
		close(releaseFirst)
		t.Fatalf("request 2 status = %d, want 200", code)
	}

	// Request 3 hits MaxDecisions on fullRun, triggers capacity rotation, and
	// succeeds under require_receipts: true while request 1 is still in flight.
	if code := sendWarn(); code != http.StatusOK {
		close(releaseFirst)
		t.Fatalf("request 3 (post-capacity) status = %d, want 200", code)
	}
	if m.RunPtr().Load() == fullRun {
		close(releaseFirst)
		t.Fatal("expected capacity rotation to publish a replacement run")
	}

	// Release request 1 so its pending outcome finishes on fullRun cleanly.
	close(releaseFirst)
	if code := <-req1Done; code != http.StatusOK {
		t.Fatalf("request 1 status = %d, want 200", code)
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
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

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
		"  listen: " + freeLoopbackAddr(t),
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
	t.Cleanup(func() {
		if srv.egressEvidence != nil {
			_ = srv.egressEvidence.Close(false)
		}
		if srv.proxy != nil {
			srv.proxy.Close()
		}
	})

	origRun := srv.egressEvidence.RunPtr().Load()
	origMode := srv.proxy.ConfigPtr().Load().Mode

	// Point recDir at a regular file so replacement recorder creation fails.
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
		t.Fatal("expected Reload to abort when replacement egress run preparation fails")
	}
	if srv.proxy.ConfigPtr().Load().Mode != origMode {
		t.Fatalf("live mode changed to %q after failed reload, want %q", srv.proxy.ConfigPtr().Load().Mode, origMode)
	}
	if srv.egressEvidence.RunPtr().Load() != origRun {
		t.Fatal("active egress run changed after failed reload")
	}
}
