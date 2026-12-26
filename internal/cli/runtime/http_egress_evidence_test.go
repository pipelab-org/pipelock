// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/testport"

	"github.com/luckyPipewrench/pipelock/internal/certgen"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/proxy"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// httpEgressMarker is a harmless synthetic pattern registered only in these
// tests. It stands in for a credential so a block decision can be proved
// without handling secret-shaped data.
const httpEgressMarker = "benign-egress-marker"

func readHTTPReportFile(t *testing.T, recDir string) EgressEvidenceReportFile {
	t.Helper()
	reportDir := filepath.Clean(filepath.Join(recDir, egressEvidenceSubdir))
	root, err := os.OpenRoot(reportDir)
	if err != nil {
		t.Fatalf("open %s: %v", reportDir, err)
	}
	defer func() { _ = root.Close() }()
	raw, err := root.ReadFile(httpEgressEvidenceReport)
	if err != nil {
		t.Fatalf("read %s: %v", httpEgressEvidenceReport, err)
	}
	var doc EgressEvidenceReportFile
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal %s: %v", httpEgressEvidenceReport, err)
	}
	return doc
}

// httpEgressScopeRun returns egress_evidence_scopes.http_proxy.<run> from /stats.
func httpEgressScopeRun(t *testing.T, stats map[string]any, run string) map[string]any {
	t.Helper()
	scopes, ok := stats["egress_evidence_scopes"].(map[string]any)
	if !ok {
		t.Fatalf("missing egress_evidence_scopes in /stats: %+v", stats)
	}
	scope, ok := scopes[proxy.HTTPProxyEgressScope].(map[string]any)
	if !ok {
		t.Fatalf("missing %s scope in /stats: %+v", proxy.HTTPProxyEgressScope, scopes)
	}
	if scope["scope"] != proxy.HTTPProxyEgressScope {
		t.Fatalf("scope label = %v", scope["scope"])
	}
	out, _ := scope[run].(map[string]any)
	return out
}

// httpEgressFullConfig enables every stage behind an HTTP egress site so a
// clean run can report complete coverage.
func httpEgressFullConfig(t *testing.T, dir string, extra ...string) (cfgPath, recDir string, roots *x509.CertPool) {
	t.Helper()
	recDir = filepath.Join(dir, "recorder")
	keyPath := writeTestReceiptSigningKey(t, dir)
	ca, key, pem, err := certgen.GenerateCA("Test CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	caCert, caKey := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca.key")
	if err := certgen.SaveCA(caCert, caKey, ca, key); err != nil {
		t.Fatal(err)
	}
	roots = x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("test CA not loaded")
	}
	lines := []string{
		"mode: balanced",
		"internal: []",
		"ssrf:",
		"  ip_allowlist: [127.0.0.0/8, \"::1/128\"]",
		"dlp:",
		"  scan_env: false",
		"  patterns:",
		"    - name: BenignEgressMarker",
		"      regex: " + httpEgressMarker,
		"      severity: medium",
		"forward_proxy:",
		"  enabled: true",
		"  sni_verification: false",
		"  sni_require_tls: false",
		"tls_interception:",
		"  enabled: true",
		"  ca_cert: " + strconv.Quote(caCert),
		"  ca_key: " + strconv.Quote(caKey),
		"  passthrough_domains: [localhost]",
		"request_body_scanning:",
		"  enabled: true",
		"  action: block",
		"  scan_headers: true",
		"  issuer_bound_session_cookies: true",
		"cross_request_detection:",
		"  enabled: true",
		"  fragment_reassembly:",
		"    enabled: true",
		"a2a_scanning:",
		"  enabled: true",
		"flight_recorder:",
		"  enabled: true",
		"  dir: " + strconv.Quote(recDir),
		"  signing_key_path: " + strconv.Quote(keyPath),
		"  sign_checkpoints: true",
		"  require_receipts: true",
		"  evidence_health:",
		"    enabled: true",
		"    self_audit_interval: 5s",
	}
	lines = append(lines, extra...)
	cfgPath = filepath.Join(dir, "pipelock.yaml")
	if err := os.WriteFile(cfgPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath, recDir, roots
}

func httpGetStatus(t *testing.T, client *http.Client, target string) int {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", target, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode
}

// openTunnel sends CONNECT through the proxy and returns the raw tunnel.
func openTunnel(t *testing.T, proxyAddr, target string) (net.Conn, int) {
	t.Helper()
	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("CONNECT %s: %v", target, err)
	}
	_ = resp.Body.Close()
	return conn, resp.StatusCode
}

// roundTripOver sends one GET over an established connection.
func roundTripOver(t *testing.T, conn net.Conn, host, path string) int {
	t.Helper()
	if _, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", path, host); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("GET %s over tunnel: %v", path, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode
}

// TestServerHTTPProxyEgressEvidenceEndToEnd drives benign and synthetic-marker
// traffic through fetch, forward, CONNECT, and TLS interception on a started
// server that requires receipts, then checks /stats and the sealed report.
func TestServerHTTPProxyEgressEvidenceEndToEnd(t *testing.T) {
	testHTTPProxyEgressEndToEnd(t)
}

func testHTTPProxyEgressEndToEnd(t *testing.T, extra ...string) {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(upstream.Close)
	upstreamURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, upstreamPort, err := net.SplitHostPort(upstreamURL.Host)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	metricsAddr := testport.Addr(t)
	proxyAddr := testport.Addr(t)
	cfgPath, recDir, roots := httpEgressFullConfig(t, dir, append(extra, "metrics_listen: "+metricsAddr)...)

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
	if srv.httpEgressEvidence == nil {
		t.Fatal("expected an active http proxy egress evidence manager")
	}
	ctx, cancel := context.WithCancel(t.Context())
	h := startServerAsync(ctx, srv)
	t.Cleanup(func() {
		cancel()
		_ = h.wait()
	})
	waitServerReady(t, srv, h)

	stats0 := fetchStatsJSON(t, metricsAddr, h)
	if cur := httpEgressScopeRun(t, stats0, "current_run"); cur["status"] != "unverified" {
		t.Fatalf("open http_proxy run status = %v, want unverified", cur["status"])
	}

	proxyURL := &url.URL{Scheme: "http", Host: proxyAddr}
	forwardClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 10 * time.Second}
	direct := &http.Client{Timeout: 10 * time.Second}

	// Generation 1: benign traffic on every HTTP transport must pass.
	fetchURL := "http://" + proxyAddr + "/fetch?url=" + url.QueryEscape(upstream.URL+"/clean")
	if got := httpGetStatus(t, direct, fetchURL); got != http.StatusOK {
		t.Fatalf("benign fetch status = %d, want 200\nstderr:\n%s", got, errBuf.String())
	}
	if got := httpGetStatus(t, forwardClient, upstream.URL+"/clean"); got != http.StatusOK {
		t.Fatalf("benign forward status = %d, want 200", got)
	}
	tunnelTarget := net.JoinHostPort("localhost", upstreamPort)
	tunnel, status := openTunnel(t, proxyAddr, tunnelTarget)
	if status != http.StatusOK {
		t.Fatalf("benign CONNECT status = %d, want 200", status)
	}
	if got := roundTripOver(t, tunnel, tunnelTarget, "/clean"); got != http.StatusOK {
		t.Fatalf("GET through benign CONNECT tunnel = %d, want 200", got)
	}
	_ = tunnel.Close()

	reloaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Reload(reloaded); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	stats1 := fetchStatsJSON(t, metricsAddr, h)
	if last := httpEgressScopeRun(t, stats1, "last_closed_run"); last["status"] != "checked_no_findings" {
		t.Fatalf("after clean reload http_proxy last_closed_run = %+v, want checked_no_findings", last)
	}

	// Generation 2: the synthetic marker is refused on every HTTP transport.
	markerFetch := "http://" + proxyAddr + "/fetch?url=" + url.QueryEscape(upstream.URL+"/?note="+httpEgressMarker)
	if got := httpGetStatus(t, direct, markerFetch); got != http.StatusForbidden {
		t.Fatalf("marker fetch status = %d, want 403", got)
	}
	if got := httpGetStatus(t, forwardClient, upstream.URL+"/?note="+httpEgressMarker); got != http.StatusForbidden {
		t.Fatalf("marker forward status = %d, want 403", got)
	}
	if _, status := openTunnel(t, proxyAddr, net.JoinHostPort(httpEgressMarker+".localhost", upstreamPort)); status != http.StatusForbidden {
		t.Fatalf("marker CONNECT status = %d, want 403", status)
	}
	interceptTarget := net.JoinHostPort("127.0.0.1", upstreamPort)
	raw, status := openTunnel(t, proxyAddr, interceptTarget)
	if status != http.StatusOK {
		t.Fatalf("intercept CONNECT status = %d, want 200", status)
	}
	tlsConn := tls.Client(raw, &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12})
	if err := tlsConn.HandshakeContext(t.Context()); err != nil {
		t.Fatalf("intercept handshake: %v", err)
	}
	if got := roundTripOver(t, tlsConn, interceptTarget, "/?note="+httpEgressMarker); got != http.StatusForbidden {
		t.Fatalf("marker intercept status = %d, want 403", got)
	}

	cancel()
	if err := h.wait(); err != nil {
		t.Fatalf("Start shutdown: %v", err)
	}
	doc := readHTTPReportFile(t, recDir)
	if doc.Scope != proxy.HTTPProxyEgressScope || doc.Generation != 2 {
		t.Fatalf("shutdown report scope/generation = %s/%d, want %s/2", doc.Scope, doc.Generation, proxy.HTTPProxyEgressScope)
	}
	if doc.Report.Status != "findings" || doc.Report.Observed.Decisions != 4 || !doc.Report.Observed.PairedAll {
		t.Fatalf("shutdown report = %+v, want findings with 4 paired decisions (fetch, forward, CONNECT, intercept)", doc.Report)
	}
}

func TestHTTPProxyEgressEvidenceManagerConstruction(t *testing.T) {
	t.Parallel()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	base := func() *config.Config {
		cfg := config.Defaults()
		cfg.FlightRecorder.Enabled = true
		cfg.FlightRecorder.Dir = t.TempDir()
		cfg.DLP.ScanEnv = false
		cfg.Internal = nil
		return cfg
	}
	sc := scanner.MustNew(base())
	defer sc.Close()

	for _, tt := range []struct {
		name string
		cfg  *config.Config
		key  ed25519.PrivateKey
	}{
		{"nil_config", nil, priv},
		{"recorder_disabled", func() *config.Config { c := base(); c.FlightRecorder.Enabled = false; return c }(), priv},
		{"no_dir", func() *config.Config { c := base(); c.FlightRecorder.Dir = " "; return c }(), priv},
		{"no_signing_key", base(), nil},
	} {
		mgr, err := newHTTPProxyEgressEvidenceManager(tt.cfg, tt.key, sc, metrics.New())
		if err != nil || mgr != nil {
			t.Fatalf("%s: got (%v, %v), want no manager and no error", tt.name, mgr, err)
		}
	}

	// Forward proxy off: fetch alone is served, so the scope still exists but
	// the run reports the forward, CONNECT, and intercept sites as disabled.
	cfg := base()
	mgr, err := newHTTPProxyEgressEvidenceManager(cfg, priv, sc, metrics.New())
	if err != nil || mgr == nil {
		t.Fatalf("newHTTPProxyEgressEvidenceManager: (%v, %v)", mgr, err)
	}
	if mgr.scopeName() != proxy.HTTPProxyEgressScope || mgr.sessionName() != httpEgressEvidenceSession {
		t.Fatalf("scope/session = %s/%s", mgr.scopeName(), mgr.sessionName())
	}
	startup := readHTTPReportFile(t, cfg.FlightRecorder.Dir)
	if startup.Scope != proxy.HTTPProxyEgressScope || startup.Report.Status != "unverified" {
		t.Fatalf("startup report = %+v, want unverified http_proxy marker", startup)
	}
	mgr.healthCheckFn = func() bool { return true }
	mgr.ActivateCurrent()
	if err := mgr.Close(false); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if doc := readHTTPReportFile(t, cfg.FlightRecorder.Dir); doc.Report.Status != "unverified" {
		t.Fatalf("partially enabled HTTP scope sealed as %q, want unverified", doc.Report.Status)
	}
}

func TestServerHTTPProxyEgressEvidenceStatsAndGuards(t *testing.T) {
	t.Run("recorder_off_leaves_stats_unchanged", func(t *testing.T) {
		cfgPath := writeServerTestConfig(t, "mode: balanced\ndlp:\n  scan_env: false\n")
		var stdout, stderr bytes.Buffer
		srv, err := NewServer(ServerOpts{ConfigFile: cfgPath, Listen: testport.Addr(t), ListenChanged: true, Stdout: &stdout, Stderr: &stderr})
		if err != nil {
			t.Fatalf("NewServer: %v\nstderr:\n%s", err, stderr.String())
		}
		defer srv.cleanup()
		if srv.httpEgressEvidence != nil {
			t.Fatal("no manager expected without a flight recorder")
		}
		if scopes, _ := srv.metrics.EgressEvidenceScopeStatsSnapshot(); scopes != nil {
			if _, ok := scopes[proxy.HTTPProxyEgressScope]; ok {
				t.Fatalf("http_proxy scope must stay absent without a flight recorder: %+v", scopes)
			}
		}
	})

	t.Run("v3_receipts_leave_http_evidence_off", func(t *testing.T) {
		dir := t.TempDir()
		keyPath := writeTestReceiptSigningKey(t, dir)
		cfgPath := writeServerTestConfig(t, fmt.Sprintf("dlp:\n  scan_env: false\nflight_recorder:\n  enabled: true\n  dir: %q\n  signing_key_path: %q\n  receipt_format: v3\n", filepath.Join(dir, "evidence"), keyPath))
		var stdout, stderr bytes.Buffer
		srv, err := NewServer(ServerOpts{ConfigFile: cfgPath, Listen: testport.Addr(t), ListenChanged: true, Stdout: &stdout, Stderr: &stderr})
		if err != nil {
			t.Fatalf("NewServer: %v\nstderr:\n%s", err, stderr.String())
		}
		defer srv.cleanup()
		if srv.httpEgressEvidence != nil {
			t.Fatal("v3 receipt mode must not open the legacy HTTP egress evidence writer")
		}
		scopes, ok := srv.metrics.EgressEvidenceScopeStatsSnapshot()
		if !ok || scopes[proxy.HTTPProxyEgressScope].CurrentRun == nil || scopes[proxy.HTTPProxyEgressScope].CurrentRun.Status != "unverified" {
			t.Fatalf("expected unverified http_proxy scope under v3, got %+v (ok=%v)", scopes, ok)
		}
		if got := scopes[proxy.HTTPProxyEgressScope].CurrentRun.Reasons; !slices.Equal(got, []string{string(egressevidence.CoverageReasonCollectionDisabled)}) {
			t.Fatalf("v3 reasons: %v", got)
		}
	})

	t.Run("required_startup_fails_closed", func(t *testing.T) {
		dir := t.TempDir()
		recDir := filepath.Join(dir, "receipts")
		if err := os.MkdirAll(recDir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(recDir, egressEvidenceSubdir), []byte("blocker"), 0o600); err != nil {
			t.Fatal(err)
		}
		keyPath := writeTestReceiptSigningKey(t, dir)
		cfgPath := writeServerTestConfig(t, fmt.Sprintf("dlp:\n  scan_env: false\nflight_recorder:\n  enabled: true\n  require_receipts: true\n  dir: %q\n  signing_key_path: %q\n", recDir, keyPath))
		var stdout, stderr bytes.Buffer
		_, err := NewServer(ServerOpts{ConfigFile: cfgPath, Listen: testport.Addr(t), ListenChanged: true, Stdout: &stdout, Stderr: &stderr})
		if err == nil || !strings.Contains(err.Error(), "http proxy egress evidence writer") {
			t.Fatalf("expected required startup to fail on the HTTP writer, got %v", err)
		}
	})

	t.Run("best_effort_failure_is_visible_and_blocks_required_reload", func(t *testing.T) {
		dir := t.TempDir()
		recDir := filepath.Join(dir, "receipts")
		if err := os.MkdirAll(recDir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(recDir, egressEvidenceSubdir), []byte("blocker"), 0o600); err != nil {
			t.Fatal(err)
		}
		keyPath := writeTestReceiptSigningKey(t, dir)
		cfgPath := writeServerTestConfig(t, fmt.Sprintf("dlp:\n  scan_env: false\nflight_recorder:\n  enabled: true\n  dir: %q\n  signing_key_path: %q\n", recDir, keyPath))
		var stdout, stderr bytes.Buffer
		srv, err := NewServer(ServerOpts{ConfigFile: cfgPath, Listen: testport.Addr(t), ListenChanged: true, Stdout: &stdout, Stderr: &stderr})
		if err != nil {
			t.Fatalf("NewServer: %v\nstderr:\n%s", err, stderr.String())
		}
		defer srv.cleanup()
		if srv.httpEgressEvidence != nil {
			t.Fatal("expected no HTTP manager after a best-effort open failure")
		}
		if !strings.Contains(stderr.String(), "http proxy egress evidence unavailable (best-effort)") {
			t.Fatalf("missing best-effort warning; stderr:\n%s", stderr.String())
		}
		scopes, ok := srv.metrics.EgressEvidenceScopeStatsSnapshot()
		if !ok || scopes[proxy.HTTPProxyEgressScope].CurrentRun == nil || scopes[proxy.HTTPProxyEgressScope].CurrentRun.Status != "unverified" {
			t.Fatalf("expected unverified http_proxy scope, got %+v (ok=%v)", scopes, ok)
		}
		if got := scopes[proxy.HTTPProxyEgressScope].CurrentRun.Reasons; !slices.Equal(got, []string{string(egressevidence.CoverageReasonWriterUnavailable)}) {
			t.Fatalf("open failure reasons: %v", got)
		}
		before := srv.proxy.CurrentConfig().CanonicalPolicyHash()
		reqCfg := srv.proxy.CurrentConfig().Clone()
		reqCfg.FlightRecorder.RequireReceipts = true
		if err := srv.Reload(reqCfg); err == nil || !strings.Contains(err.Error(), "http proxy egress evidence manager") {
			t.Fatalf("expected required reload rejection, got %v", err)
		}
		if srv.proxy.CurrentConfig().CanonicalPolicyHash() != before {
			t.Fatal("rejected reload changed live policy")
		}
	})

	t.Run("reload_prepare_fault_required_and_best_effort", func(t *testing.T) {
		dir := t.TempDir()
		recDir := filepath.Join(dir, "receipts")
		keyPath := writeTestReceiptSigningKey(t, dir)
		cfgPath := writeServerTestConfig(t, fmt.Sprintf("dlp:\n  scan_env: false\nforward_proxy:\n  enabled: true\nflight_recorder:\n  enabled: true\n  dir: %q\n  signing_key_path: %q\n", recDir, keyPath))
		var stdout, stderr bytes.Buffer
		srv, err := NewServer(ServerOpts{ConfigFile: cfgPath, Listen: testport.Addr(t), ListenChanged: true, Stdout: &stdout, Stderr: &stderr})
		if err != nil {
			t.Fatalf("NewServer: %v\nstderr:\n%s", err, stderr.String())
		}
		defer srv.cleanup()
		if srv.httpEgressEvidence == nil {
			t.Fatal("expected an HTTP egress evidence manager")
		}
		reportEgressWriterFault(srv.httpEgressEvidence.faultW, proxy.HTTPProxyEgressScope, "run-1", "wiring check", false)
		if !strings.Contains(stderr.String(), "wiring check") {
			t.Fatal("HTTP evidence faults do not reach the operator output")
		}
		initialHash := srv.proxy.CurrentConfig().CanonicalPolicyHash()
		initialRun := srv.httpEgressEvidence.RunPtr().Load()
		origRecDir := srv.httpEgressEvidence.recDir
		broken := filepath.Join(dir, "broken-http-recdir")
		if err := os.WriteFile(broken, []byte("not-a-dir"), 0o600); err != nil {
			t.Fatal(err)
		}
		srv.httpEgressEvidence.recDir = broken

		reqCfg := srv.proxy.CurrentConfig().Clone()
		reqCfg.FlightRecorder.RequireReceipts = true
		if err := srv.Reload(reqCfg); err == nil || !strings.Contains(err.Error(), "http proxy egress evidence run preparation failed") {
			t.Fatalf("expected required reload rejection, got %v", err)
		}
		if srv.proxy.CurrentConfig().CanonicalPolicyHash() != initialHash || srv.httpEgressEvidence.RunPtr().Load() != initialRun {
			t.Fatal("rejected reload changed live policy or run")
		}

		bestCfg := srv.proxy.CurrentConfig().Clone()
		bestCfg.ForwardProxy.MaxTunnelSeconds = 120
		if err := srv.Reload(bestCfg); err != nil {
			t.Fatalf("best-effort reload must still apply policy: %v", err)
		}
		if srv.proxy.CurrentConfig().ForwardProxy.MaxTunnelSeconds != 120 {
			t.Fatal("best-effort reload did not publish the new policy")
		}
		if srv.httpEgressEvidence.RunPtr().Load() != nil {
			t.Fatal("expected the HTTP run to detach after a best-effort prepare fault")
		}
		if st, ok := srv.httpEgressEvidence.Stats(); !ok || st.CurrentRun == nil || st.CurrentRun.Status != "unverified" {
			t.Fatalf("detached HTTP scope stats = %+v (ok=%v), want unverified", st, ok)
		}

		srv.httpEgressEvidence.recDir = origRecDir
		recoverCfg := srv.proxy.CurrentConfig().Clone()
		recoverCfg.ForwardProxy.MaxTunnelSeconds = 240
		if err := srv.Reload(recoverCfg); err != nil {
			t.Fatalf("recovery reload: %v", err)
		}
		if srv.httpEgressEvidence.RunPtr().Load() == nil {
			t.Fatal("HTTP run did not recover on the next reload")
		}
	})

	t.Run("http_publish_failure_aborts_other_staged_scopes", func(t *testing.T) {
		dir := t.TempDir()
		recDir := filepath.Join(dir, "receipts")
		keyPath := writeTestReceiptSigningKey(t, dir)
		cfgPath := writeServerTestConfig(t, fmt.Sprintf("dlp:\n  scan_env: false\nwebsocket_proxy:\n  enabled: true\nflight_recorder:\n  enabled: true\n  dir: %q\n  signing_key_path: %q\n", recDir, keyPath))
		var stdout, stderr bytes.Buffer
		srv, err := NewServer(ServerOpts{ConfigFile: cfgPath, Listen: testport.Addr(t), ListenChanged: true, Stdout: &stdout, Stderr: &stderr})
		if err != nil {
			t.Fatalf("NewServer: %v\nstderr:\n%s", err, stderr.String())
		}
		defer srv.cleanup()
		if srv.httpEgressEvidence == nil || srv.wsEgressEvidence == nil {
			t.Fatal("expected HTTP and WebSocket managers")
		}
		beforeWS := srv.wsEgressEvidence.RunPtr().Load()
		beforeHash := srv.proxy.CurrentConfig().CanonicalPolicyHash()
		var hookCalled bool
		t.Cleanup(setReloadBeforeProxySwapHookForTest(func(s *Server) {
			if s == srv && !hookCalled {
				hookCalled = true
				_ = s.httpEgressEvidence.Close(false)
			}
		}))
		next := srv.proxy.CurrentConfig().Clone()
		next.RequestBodyScanning.Action = config.ActionWarn
		if err := srv.Reload(next); err == nil {
			t.Fatal("expected reload failure when the HTTP publish fails")
		}
		if !hookCalled {
			t.Fatal("before-proxy-swap hook did not fire")
		}
		if srv.wsEgressEvidence.RunPtr().Load() != beforeWS {
			t.Fatal("WebSocket run published despite the HTTP publish failure")
		}
		if srv.proxy.CurrentConfig().CanonicalPolicyHash() != beforeHash {
			t.Fatal("policy published despite the HTTP publish failure")
		}
	})
}
