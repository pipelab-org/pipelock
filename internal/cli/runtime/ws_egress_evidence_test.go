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
	"sync/atomic"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/testport"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/contract/egress"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/proxy"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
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
		"  listen: " + testport.Addr(t),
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
		Listen:        testport.Addr(t),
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
		cfg2.CrossRequestDetection.FragmentReassembly.Enabled = true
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

	t.Run("entropy_only_cross_request_omits_fragment_session_sites", func(t *testing.T) {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		cfg := config.Defaults()
		cfg.WebSocketProxy.Enabled = true
		cfg.CrossRequestDetection.Enabled = true
		cfg.CrossRequestDetection.EntropyBudget.Enabled = true
		cfg.CrossRequestDetection.FragmentReassembly.Enabled = false
		cfg.FlightRecorder.Enabled = true
		cfg.FlightRecorder.Dir = t.TempDir()
		cfg.DLP.ScanEnv = false
		cfg.Internal = nil

		reg, err := proxy.WebSocketEgressRegistryForConfig(cfg)
		if err != nil {
			t.Fatalf("WebSocketEgressRegistryForConfig: %v", err)
		}
		if _, ok := reg.Lookup(proxy.SiteWSHandshakeSession); ok {
			t.Fatal("entropy-only config must not register SiteWSHandshakeSession")
		}
		if _, ok := reg.Lookup(proxy.SiteWSFrameSession); ok {
			t.Fatal("entropy-only config must not register SiteWSFrameSession")
		}
		if webSocketSiteEnabled(cfg, proxy.SiteWSHandshakeSession) || webSocketSiteEnabled(cfg, proxy.SiteWSFrameSession) {
			t.Fatal("entropy-only config must not enable WebSocket fragment session sites")
		}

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
		wantRegHash, err := egress.RegistryHash(reg)
		if err != nil {
			t.Fatalf("RegistryHash: %v", err)
		}
		doc := readWSReportFile(t, cfg.FlightRecorder.Dir)
		if doc.RegistryHash != wantRegHash {
			t.Fatalf("RegistryHash = %s, want entropy-only registry hash %s", doc.RegistryHash, wantRegHash)
		}
		if doc.Report.Status != "checked_no_findings" {
			t.Fatalf("expected checked_no_findings for active non-fragment sites, got %+v", doc)
		}
	})

	t.Run("prepare_rotate_faults_and_required_startup_failure", func(t *testing.T) {
		// Required-mode startup must fail closed when WebSocket egress evidence
		// initialization fails.
		failDir := t.TempDir()
		failRecDir := filepath.Join(failDir, "receipts")
		if err := os.MkdirAll(failRecDir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(failRecDir, egressEvidenceSubdir), []byte("blocker"), 0o600); err != nil {
			t.Fatal(err)
		}
		failKey := writeTestReceiptSigningKey(t, failDir)
		failYAML := strings.Join([]string{
			"mode: balanced",
			"dlp:",
			"  scan_env: false",
			"websocket_proxy:",
			"  enabled: true",
			"flight_recorder:",
			"  enabled: true",
			"  require_receipts: true",
			"  dir: " + failRecDir,
			"  signing_key_path: " + failKey,
		}, "\n") + "\n"
		failCfgPath := filepath.Join(failDir, "pipelock.yaml")
		if err := os.WriteFile(failCfgPath, []byte(failYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		var fOut, fErr bytes.Buffer
		if _, err := NewServer(ServerOpts{
			ConfigFile: failCfgPath, Listen: testport.Addr(t), ListenChanged: true, Stdout: &fOut, Stderr: &fErr,
		}); err == nil {
			t.Fatal("expected NewServer to reject startup when required websocket egress evidence init fails")
		}

		// With an active server running both reverse-proxy and WebSocket managers,
		// force wsEgressEvidence.PrepareRotate to fail while reverse-proxy succeeds.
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
			"reverse_proxy:",
			"  enabled: true",
			"  listen: " + testport.Addr(t),
			"  upstream: " + upstream.URL,
			"flight_recorder:",
			"  enabled: true",
			"  dir: " + recDir,
			"  signing_key_path: " + keyPath,
		}, "\n") + "\n"
		cfgPath := filepath.Join(dir, "pipelock.yaml")
		if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		srv, err := NewServer(ServerOpts{
			ConfigFile: cfgPath, Listen: testport.Addr(t), ListenChanged: true, Stdout: &stdout, Stderr: &stderr,
		})
		if err != nil {
			t.Fatalf("NewServer: %v\nstderr:\n%s", err, stderr.String())
		}
		defer srv.cleanup()
		if srv.wsEgressEvidence == nil || srv.egressEvidence == nil {
			t.Fatal("expected both reverse-proxy and websocket egress evidence managers")
		}
		initialHash := srv.proxy.CurrentConfig().CanonicalPolicyHash()
		initialRP := srv.egressEvidence.RunPtr().Load()
		initialWS := srv.wsEgressEvidence.RunPtr().Load()

		// Inject a PrepareRotate fault only on the WebSocket manager via a
		// non-directory path; reverse-proxy PrepareRotate still stages cleanly
		// and must be aborted if required-mode WebSocket preparation fails.
		origWSRecDir := srv.wsEgressEvidence.recDir
		brokenWSPath := filepath.Join(dir, "broken-ws-recdir")
		if err := os.WriteFile(brokenWSPath, []byte("not-a-dir"), 0o600); err != nil {
			t.Fatal(err)
		}
		srv.wsEgressEvidence.recDir = brokenWSPath

		reqCfg := srv.proxy.CurrentConfig().Clone()
		reqCfg.FlightRecorder.RequireReceipts = true
		if err := srv.Reload(reqCfg); err == nil || !strings.Contains(err.Error(), "websocket egress evidence run preparation failed") {
			t.Fatalf("expected required reload rejection on ws PrepareRotate fault, got: %v", err)
		}
		if srv.proxy.CurrentConfig().CanonicalPolicyHash() != initialHash {
			t.Fatal("failed required reload mutated live proxy config")
		}
		if srv.egressEvidence.RunPtr().Load() != initialRP || srv.wsEgressEvidence.RunPtr().Load() != initialWS {
			t.Fatal("failed required reload mutated live run pointers")
		}

		// In best-effort mode, the same fault publishes the new policy, detaches
		// the WebSocket run, reports unverified, and recovers on the next reload.
		bestCfg := srv.proxy.CurrentConfig().Clone()
		bestCfg.WebSocketProxy.MaxMessageBytes = 128 * 1024
		if err := srv.Reload(bestCfg); err != nil {
			t.Fatalf("best-effort reload should succeed despite ws PrepareRotate fault: %v", err)
		}
		if srv.proxy.CurrentConfig().WebSocketProxy.MaxMessageBytes != 128*1024 {
			t.Fatal("best-effort reload did not publish new policy")
		}
		if srv.wsEgressEvidence.RunPtr().Load() != nil {
			t.Fatal("expected detached nil WebSocket run pointer after best-effort PrepareRotate fault")
		}
		if wsStats, ok := srv.wsEgressEvidence.Stats(); !ok || wsStats.CurrentRun == nil || wsStats.CurrentRun.Status != "unverified" {
			t.Fatalf("expected unverified WebSocket stats while detached, got %+v (ok=%v)", wsStats, ok)
		}

		// Restore ws recDir and reload again: WebSocket evidence must recover.
		srv.wsEgressEvidence.recDir = origWSRecDir
		recoverCfg := srv.proxy.CurrentConfig().Clone()
		recoverCfg.WebSocketProxy.MaxMessageBytes = 256 * 1024
		if err := srv.Reload(recoverCfg); err != nil {
			t.Fatalf("recovery reload failed: %v", err)
		}
		if srv.wsEgressEvidence.RunPtr().Load() == nil {
			t.Fatal("expected WebSocket run pointer to recover on next successful reload")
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
			Listen:        testport.Addr(t),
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
			Listen:        testport.Addr(t),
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

	t.Run("reverse_publish_failure_aborts_staged_ws_generation", func(t *testing.T) {
		dir := t.TempDir()
		recDir := filepath.Join(dir, "receipts")
		keyPath := writeTestReceiptSigningKey(t, dir)
		cfgYAML := strings.Join([]string{
			"mode: balanced",
			"dlp:",
			"  scan_env: false",
			"reverse_proxy:",
			"  enabled: true",
			"  listen: " + testport.Addr(t),
			"  upstream: http://127.0.0.1:1",
			"websocket_proxy:",
			"  enabled: true",
			"flight_recorder:",
			"  enabled: true",
			"  dir: " + recDir,
			"  signing_key_path: " + keyPath,
		}, "\n") + "\n"
		cfgPath := filepath.Join(dir, "pipelock.yaml")
		if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		srv, err := NewServer(ServerOpts{
			ConfigFile:    cfgPath,
			Listen:        testport.Addr(t),
			ListenChanged: true,
			Stdout:        &stdout,
			Stderr:        &stderr,
		})
		if err != nil {
			t.Fatalf("NewServer: %v\nstderr:\n%s", err, stderr.String())
		}
		defer srv.cleanup()
		if srv.egressEvidence == nil || srv.wsEgressEvidence == nil {
			t.Fatal("expected both reverse and websocket egress evidence managers")
		}
		beforeWS := srv.wsEgressEvidence.RunPtr().Load()
		var stagedRevClosed, stagedWSClosed atomic.Int32
		srv.egressEvidence.mu.Lock()
		activeRevRec := srv.egressEvidence.active.rec
		srv.egressEvidence.closeRecFn = func(rec *recorder.Recorder) error {
			if rec != activeRevRec {
				stagedRevClosed.Add(1)
			}
			return rec.Close()
		}
		srv.egressEvidence.mu.Unlock()
		srv.wsEgressEvidence.mu.Lock()
		activeWSRec := srv.wsEgressEvidence.active.rec
		srv.wsEgressEvidence.closeRecFn = func(rec *recorder.Recorder) error {
			if rec != activeWSRec {
				stagedWSClosed.Add(1)
			}
			return rec.Close()
		}
		srv.wsEgressEvidence.mu.Unlock()
		// Close reverse manager right before ReloadWithPublish runs publishEgress
		// so both PrepareRotate calls succeed, stagedEgress.Publish() returns
		// false, and the combined callback must short-circuit without publishing
		// stagedWSEgress.
		var hookCalled bool
		t.Cleanup(setReloadBeforeProxySwapHookForTest(func(s *Server) {
			if s == srv && !hookCalled {
				hookCalled = true
				_ = s.egressEvidence.Close(false)
			}
		}))
		nextCfg := srv.proxy.CurrentConfig().Clone()
		nextCfg.RequestBodyScanning.Action = config.ActionWarn
		if err := srv.Reload(nextCfg); err == nil {
			t.Fatal("expected reload failure when reverse publish fails")
		}
		if !hookCalled {
			t.Fatal("before-proxy-swap hook did not fire")
		}
		if gotWS := srv.wsEgressEvidence.RunPtr().Load(); gotWS != beforeWS {
			t.Fatal("WS egress run was published despite reverse publish failure")
		}
		if stagedRevClosed.Load() != 1 || stagedWSClosed.Load() != 1 {
			t.Fatalf("staged recorder closes = rev:%d ws:%d, want 1/1", stagedRevClosed.Load(), stagedWSClosed.Load())
		}
	})

	t.Run("ws_publish_failure_aborts_staged_reverse_generation", func(t *testing.T) {
		dir := t.TempDir()
		recDir := filepath.Join(dir, "receipts")
		keyPath := writeTestReceiptSigningKey(t, dir)
		cfgYAML := strings.Join([]string{
			"mode: balanced",
			"dlp:",
			"  scan_env: false",
			"reverse_proxy:",
			"  enabled: true",
			"  listen: " + testport.Addr(t),
			"  upstream: http://127.0.0.1:1",
			"websocket_proxy:",
			"  enabled: true",
			"flight_recorder:",
			"  enabled: true",
			"  dir: " + recDir,
			"  signing_key_path: " + keyPath,
		}, "\n") + "\n"
		cfgPath := filepath.Join(dir, "pipelock.yaml")
		if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		srv, err := NewServer(ServerOpts{
			ConfigFile:    cfgPath,
			Listen:        testport.Addr(t),
			ListenChanged: true,
			Stdout:        &stdout,
			Stderr:        &stderr,
		})
		if err != nil {
			t.Fatalf("NewServer: %v\nstderr:\n%s", err, stderr.String())
		}
		defer srv.cleanup()
		if srv.egressEvidence == nil || srv.wsEgressEvidence == nil {
			t.Fatal("expected both reverse and websocket egress evidence managers")
		}
		beforeRev := srv.egressEvidence.RunPtr().Load()
		var stagedRevClosed, stagedWSClosed atomic.Int32
		srv.egressEvidence.mu.Lock()
		activeRevRec := srv.egressEvidence.active.rec
		srv.egressEvidence.closeRecFn = func(rec *recorder.Recorder) error {
			if rec != activeRevRec {
				stagedRevClosed.Add(1)
			}
			return rec.Close()
		}
		srv.egressEvidence.mu.Unlock()
		srv.wsEgressEvidence.mu.Lock()
		activeWSRec := srv.wsEgressEvidence.active.rec
		srv.wsEgressEvidence.closeRecFn = func(rec *recorder.Recorder) error {
			if rec != activeWSRec {
				stagedWSClosed.Add(1)
			}
			return rec.Close()
		}
		srv.wsEgressEvidence.mu.Unlock()
		var hookCalled bool
		t.Cleanup(setReloadBeforeProxySwapHookForTest(func(s *Server) {
			if s == srv && !hookCalled {
				hookCalled = true
				_ = s.wsEgressEvidence.Close(false)
			}
		}))
		nextCfg := srv.proxy.CurrentConfig().Clone()
		nextCfg.RequestBodyScanning.Action = config.ActionWarn
		if err := srv.Reload(nextCfg); err == nil {
			t.Fatal("expected reload failure when WS publish fails")
		}
		if !hookCalled {
			t.Fatal("before-proxy-swap hook did not fire")
		}
		if gotRev := srv.egressEvidence.RunPtr().Load(); gotRev != beforeRev {
			t.Fatal("reverse egress run was published despite WS publish failure")
		}
		if stagedRevClosed.Load() != 1 || stagedWSClosed.Load() != 1 {
			t.Fatalf("staged recorder closes = rev:%d ws:%d, want 1/1", stagedRevClosed.Load(), stagedWSClosed.Load())
		}
	})
}
