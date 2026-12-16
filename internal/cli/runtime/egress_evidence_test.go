// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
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

func fetchStatsJSON(t *testing.T, addr string, done <-chan error) map[string]any {
	t.Helper()
	url := "http://" + addr + "/stats"
	var out map[string]any
	testwait.For(t, 5*time.Second, func() bool {
		select {
		case err := <-done:
			t.Fatalf("server exited early before /stats ready: %v", err)
		default:
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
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
	}, "stats endpoint %s", url)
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
		done := make(chan error, 1)
		go func() { done <- srv.Start(ctx) }()
		stopped := false
		t.Cleanup(func() {
			cancel()
			if !stopped {
				if err := <-done; err != nil {
					t.Errorf("Start cleanup: %v", err)
				}
			}
		})

		// Wait for /stats and verify open run is unverified.
		stats0 := fetchStatsJSON(t, metricsAddr, done)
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
		stats1 := fetchStatsJSON(t, metricsAddr, done)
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
		stopped = true
		if err := <-done; err != nil {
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
		done := make(chan error, 1)
		go func() { done <- srv.Start(ctx) }()

		_ = fetchStatsJSON(t, metricsAddr, done)
		cancel()
		if err := <-done; err != nil {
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
		done := make(chan error, 1)
		go func() { done <- srv.Start(ctx) }()

		stats := fetchStatsJSON(t, metricsAddr, done)
		ev, _ := stats["egress_evidence"].(map[string]any)
		cur, _ := ev["current_run"].(map[string]any)
		if ev["scope"] != "reverse_proxy" || cur["status"] != "unverified" {
			t.Fatalf("default no-recorder /stats = %+v, want scope=reverse_proxy status=unverified", ev)
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("Start shutdown: %v", err)
		}
	})
}

func TestServerEgressEvidenceReportFailure(t *testing.T) {
	cfg := config.Defaults()
	cfg.ReverseProxy.Enabled = true
	cfg.ReverseProxy.Upstream = "https://api.vendor.example"
	cfg.FlightRecorder.Enabled = true
	cfg.FlightRecorder.Dir = t.TempDir()
	cfg.ApplyDefaults()
	sc := scanner.MustNew(cfg)
	defer sc.Close()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m, err := newEgressEvidenceManager(cfg, key, sc, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(m.reportDir, egressEvidenceReportFile), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(false); err == nil {
		t.Fatal("report publication failed silently")
	}
}

func TestServerEgressEvidenceHealthFaultLatchesUnverified(t *testing.T) {
	cfg := config.Defaults()
	cfg.ReverseProxy.Enabled = true
	cfg.ReverseProxy.Upstream = "https://api.vendor.example"
	cfg.FlightRecorder.Enabled = true
	cfg.FlightRecorder.Dir = t.TempDir()
	enabled := true
	cfg.FlightRecorder.EvidenceHealth.Enabled = &enabled
	cfg.ApplyDefaults()
	sc := scanner.MustNew(cfg)
	defer sc.Close()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"missing", "unhealthy"} {
		t.Run(state, func(t *testing.T) {
			stats := metrics.New()
			m, err := newEgressEvidenceManager(cfg, key, sc, stats)
			if err != nil {
				t.Fatal(err)
			}
			if state == "unhealthy" {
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
