// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/proxy"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func readWSReportFile(t *testing.T, recDir string) EgressEvidenceReportFile {
	t.Helper()
	reportDir := filepath.Clean(filepath.Join(recDir, egressEvidenceSubdir))
	root, err := os.OpenRoot(reportDir)
	if err != nil {
		t.Fatalf("open %s: %v", reportDir, err)
	}
	defer func() { _ = root.Close() }()
	raw, err := root.ReadFile(wsEgressEvidenceReportFile)
	if err != nil {
		t.Fatalf("read %s: %v", wsEgressEvidenceReportFile, err)
	}
	var doc EgressEvidenceReportFile
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal %s: %v", wsEgressEvidenceReportFile, err)
	}
	return doc
}

func TestServerWebSocketEgressEvidenceLifecycle(t *testing.T) {
	t.Parallel()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	dir := t.TempDir()
	recDir := filepath.Join(dir, "receipts")
	keyPath := writeTestReceiptSigningKey(t, dir)
	cfgYAML := strings.Join([]string{
		"mode: balanced",
		"dlp:",
		"  scan_env: false",
		"websocket_proxy:",
		"  enabled: true",
		"request_body_scanning:",
		"  enabled: true",
		"  scan_headers: true",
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
		"    self_audit_interval: 5s",
	}, "\n") + "\n"
	cfgPath := filepath.Join(dir, "pipelock.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	srv, err := NewServer(ServerOpts{
		ConfigFile:    cfgPath,
		Listen:        freeLoopbackAddr(t),
		ListenChanged: true,
		Stdout:        &stdout,
		Stderr:        &stderr,
	})
	if err != nil {
		t.Fatalf("NewServer: %v\nstderr:\n%s", err, stderr.String())
	}
	defer srv.cleanup()
	if srv.wsEgressEvidence == nil {
		t.Fatal("expected active wsEgressEvidence manager")
	}
	if srv.egressEvidence == nil {
		t.Fatal("expected active reverse-proxy egressEvidence manager alongside websocket")
	}

	// Verify /stats surfaces both legacy egress_evidence and multi-scope map.
	statsRec := httptest.NewRecorder()
	srv.metrics.StatsHandler().ServeHTTP(statsRec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/stats", nil))
	if statsRec.Code != http.StatusOK {
		t.Fatalf("/stats status = %d", statsRec.Code)
	}
	var payload struct {
		EgressEvidence       *metrics.EgressEvidenceStats           `json:"egress_evidence"`
		EgressEvidenceScopes map[string]metrics.EgressEvidenceStats `json:"egress_evidence_scopes"`
	}
	if err := json.Unmarshal(statsRec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal /stats: %v", err)
	}
	if payload.EgressEvidence == nil || payload.EgressEvidence.Scope != proxy.ReverseProxyEgressScope {
		t.Fatalf("expected legacy egress_evidence for reverse_proxy, got %+v", payload.EgressEvidence)
	}
	wsStats, ok := payload.EgressEvidenceScopes[proxy.WebSocketEgressScope]
	if !ok || wsStats.Scope != proxy.WebSocketEgressScope || wsStats.CurrentRun == nil {
		t.Fatalf("expected websocket scope in egress_evidence_scopes, got %+v", payload.EgressEvidenceScopes)
	}
	if _, ok := payload.EgressEvidenceScopes[proxy.ReverseProxyEgressScope]; !ok {
		t.Fatalf("expected reverse_proxy scope in egress_evidence_scopes, got %+v", payload.EgressEvidenceScopes)
	}

	// Startup writes an explicit unverified marker before activation.
	startupDoc := readWSReportFile(t, recDir)
	if startupDoc.Scope != proxy.WebSocketEgressScope || startupDoc.Report.Status != "unverified" {
		t.Fatalf("unexpected startup websocket report: %+v", startupDoc)
	}

	// Activate and close cleanly (Close observes [activated, sealEnd] with healthCheckFn).
	srv.wsEgressEvidence.ActivateCurrent()
	srv.wsEgressEvidence.healthCheckFn = func() bool { return true }
	if err := srv.wsEgressEvidence.Close(false); err != nil {
		t.Fatalf("wsEgressEvidence.Close: %v", err)
	}

	finalDoc := readWSReportFile(t, recDir)
	if finalDoc.Scope != proxy.WebSocketEgressScope || finalDoc.Report.Status != "checked_no_findings" {
		t.Fatalf("expected checked_no_findings websocket report, got %+v", finalDoc)
	}
	finalStats, ok := srv.wsEgressEvidence.Stats()
	if !ok || !ReportFileMatchesStats(finalDoc, finalStats) {
		t.Fatalf("ReportFileMatchesStats mismatch: doc=%+v stats=%+v", finalDoc, finalStats)
	}
}

func TestServerWebSocketEgressEvidenceDisabledSitesStayUnverified(t *testing.T) {
	t.Parallel()

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	disabled := false
	cfg := config.Defaults()
	cfg.WebSocketProxy.Enabled = true
	cfg.WebSocketProxy.ScanTextFrames = &disabled
	cfg.FlightRecorder.Enabled = true
	cfg.FlightRecorder.Dir = t.TempDir()
	cfg.DLP.ScanEnv = false
	cfg.Internal = nil

	sc := scanner.MustNew(cfg)
	defer sc.Close()
	m := metrics.New()

	mgr, err := newWebSocketEgressEvidenceManager(cfg, priv, sc, m)
	if err != nil {
		t.Fatalf("newWebSocketEgressEvidenceManager: %v", err)
	}
	mgr.healthCheckFn = func() bool { return true }
	mgr.ActivateCurrent()
	if err := mgr.Close(false); err != nil {
		t.Fatalf("Close: %v", err)
	}
	doc := readWSReportFile(t, cfg.FlightRecorder.Dir)
	if doc.Report.Status != "unverified" {
		t.Fatalf("disabled scan_text_frames produced %q, want unverified", doc.Report.Status)
	}
}

func TestServerWebSocketEgressEvidenceReloadRegistryAndRequiredGate(t *testing.T) {
	t.Parallel()

	t.Run("reload_to_cross_request_updates_registry_hash", func(t *testing.T) {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		cfg := config.Defaults()
		cfg.WebSocketProxy.Enabled = true
		cfg.CrossRequestDetection.Enabled = false
		cfg.FlightRecorder.Enabled = true
		cfg.FlightRecorder.Dir = t.TempDir()
		cfg.DLP.ScanEnv = false
		cfg.Internal = nil

		sc := scanner.MustNew(cfg)
		defer sc.Close()
		m := metrics.New()
		mgr, err := newWebSocketEgressEvidenceManager(cfg, priv, sc, m)
		if err != nil {
			t.Fatalf("newWebSocketEgressEvidenceManager: %v", err)
		}
		mgr.healthCheckFn = func() bool { return true }
		mgr.ActivateCurrent()
		firstDoc := readWSReportFile(t, cfg.FlightRecorder.Dir)

		cfg2 := config.Defaults()
		cfg2.WebSocketProxy.Enabled = true
		cfg2.CrossRequestDetection.Enabled = true
		cfg2.FlightRecorder.Enabled = true
		cfg2.FlightRecorder.Dir = cfg.FlightRecorder.Dir
		cfg2.DLP.ScanEnv = false
		cfg2.Internal = nil
		sc2 := scanner.MustNew(cfg2)
		defer sc2.Close()

		if err := mgr.Rotate(cfg2, sc2); err != nil {
			t.Fatalf("Rotate: %v", err)
		}
		if err := mgr.Close(false); err != nil {
			t.Fatalf("Close: %v", err)
		}
		secondDoc := readWSReportFile(t, cfg.FlightRecorder.Dir)
		if secondDoc.RegistryHash == firstDoc.RegistryHash {
			t.Fatalf("expected RegistryHash to change when enabling cross_request_detection, both = %s", secondDoc.RegistryHash)
		}
		if secondDoc.Report.Status != "checked_no_findings" {
			t.Fatalf("expected checked_no_findings after reload, got %+v", secondDoc)
		}
	})

	t.Run("unverified_stats_when_disabled_and_reload_rejects_require_receipts", func(t *testing.T) {
		dir := t.TempDir()
		cfgYAML := strings.Join([]string{
			"mode: balanced",
			"dlp:",
			"  scan_env: false",
			"websocket_proxy:",
			"  enabled: true",
			"flight_recorder:",
			"  enabled: false",
		}, "\n") + "\n"
		cfgPath := filepath.Join(dir, "pipelock.yaml")
		if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
			t.Fatal(err)
		}

		var stdout, stderr bytes.Buffer
		srv, err := NewServer(ServerOpts{
			ConfigFile:    cfgPath,
			Listen:        freeLoopbackAddr(t),
			ListenChanged: true,
			Stdout:        &stdout,
			Stderr:        &stderr,
		})
		if err != nil {
			t.Fatalf("NewServer: %v\nstderr:\n%s", err, stderr.String())
		}
		defer srv.cleanup()
		if srv.wsEgressEvidence != nil {
			t.Fatal("expected nil wsEgressEvidence when flight_recorder disabled")
		}
		scopes, ok := srv.metrics.EgressEvidenceScopeStatsSnapshot()
		if !ok || scopes[proxy.WebSocketEgressScope].CurrentRun == nil || scopes[proxy.WebSocketEgressScope].CurrentRun.Status != "unverified" {
			t.Fatalf("expected unverified websocket stats, got %+v (ok=%v)", scopes, ok)
		}

		// With an active primary receipt emitter but wsEgressEvidence unavailable
		// at best-effort startup (blocked egress-evidence subdir), reloading to
		// require_receipts must be rejected cleanly by our reload guard.
		dir2 := t.TempDir()
		recDir2 := filepath.Join(dir2, "receipts")
		if err := os.MkdirAll(recDir2, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(recDir2, egressEvidenceSubdir), []byte("blocker"), 0o600); err != nil {
			t.Fatal(err)
		}
		keyPath := writeTestReceiptSigningKey(t, dir2)
		cfg2YAML := strings.Join([]string{
			"mode: balanced",
			"dlp:",
			"  scan_env: false",
			"websocket_proxy:",
			"  enabled: true",
			"flight_recorder:",
			"  enabled: true",
			"  dir: " + recDir2,
			"  signing_key_path: " + keyPath,
		}, "\n") + "\n"
		cfg2Path := filepath.Join(dir2, "pipelock.yaml")
		if err := os.WriteFile(cfg2Path, []byte(cfg2YAML), 0o600); err != nil {
			t.Fatal(err)
		}
		var stdout2, stderr2 bytes.Buffer
		srv2, err := NewServer(ServerOpts{
			ConfigFile:    cfg2Path,
			Listen:        freeLoopbackAddr(t),
			ListenChanged: true,
			Stdout:        &stdout2,
			Stderr:        &stderr2,
		})
		if err != nil {
			t.Fatalf("NewServer (srv2): %v\nstderr:\n%s", err, stderr2.String())
		}
		defer srv2.cleanup()
		if srv2.wsEgressEvidence != nil {
			t.Fatal("expected nil wsEgressEvidence when egress-evidence directory creation fails in best-effort mode")
		}
		reqCfg := config.Defaults()
		reqCfg.WebSocketProxy.Enabled = true
		reqCfg.FlightRecorder.Enabled = true
		reqCfg.FlightRecorder.Dir = recDir2
		reqCfg.FlightRecorder.SigningKeyPath = keyPath
		reqCfg.FlightRecorder.RequireReceipts = true
		reqCfg.DLP.ScanEnv = false
		if err := srv2.Reload(reqCfg); err == nil || !strings.Contains(err.Error(), "websocket egress evidence manager") {
			t.Fatalf("expected reload rejection for missing websocket egress evidence manager, got: %v", err)
		}
	})
}
