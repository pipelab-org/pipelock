// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/proxy"
	"github.com/luckyPipewrench/pipelock/internal/session"
	"github.com/luckyPipewrench/pipelock/internal/testport"
)

func TestApprovalReloadTokenRemovalReportsUnreachable(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv(config.EnvKillSwitchAPIToken, "")
	base := "mode: balanced\nsession_profiling:\n  enabled: true\nagents:\n  worker:\n    source_cidrs:\n      - 10.0.0.0/24\nforward_proxy:\n  enabled: true\nkill_switch:\n  api_token: synthetic-token\n"
	path := writeServerTestConfig(t, base)
	stderr := &syncBuffer{}
	s, err := NewServer(ServerOpts{ConfigFile: path, Stdout: &syncBuffer{}, Stderr: stderr})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.cleanup)
	// Pin headless approval so the test does not depend on ambient stdin.
	s.approverIsTerminal = false

	// Before reload: source_cidrs-bound agent + profiling + token is grantable,
	// so forward_http/taint has no unreachable notice and unrelated MCP surfaces
	// are excluded from `pipelock run` notices.
	preNotices := config.FormatApprovalReachabilityNotices(
		s.proxy.CurrentConfig().AssessApprovalReachability(s.approvalReachabilityContext(s.proxy.CurrentConfig())),
	)
	for _, line := range preNotices {
		if strings.Contains(line, "forward_http/taint") {
			t.Fatalf("expected forward_http/taint to be grantable before reload, got notice: %s", line)
		}
		if strings.Contains(line, "mcp_stdio/") || strings.Contains(line, "mcp_ws/") || strings.Contains(line, "mcp_http_listener/") {
			t.Fatalf("pipelock run without --mcp-listen should not report MCP notices: %s", line)
		}
	}

	preReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/sessions", nil)
	preReq.Header.Set("Authorization", "Bearer synthetic-token")
	preW := httptest.NewRecorder()
	s.proxy.Handler().ServeHTTP(preW, preReq)
	if preW.Code != http.StatusOK {
		t.Fatalf("pre-reload session API status %d: %s", preW.Code, preW.Body.String())
	}

	// An unrelated reload with identical approval reachability emits no notice.
	noChange := base + "fetch_proxy:\n  monitoring:\n    max_url_length: 8192\n"
	writeReloadCandidate(t, s, noChange)
	if res := s.ReloadFile(); res.Verdict != proxy.ReloadAccepted {
		t.Fatalf("unrelated reload verdict = %s, want accepted", res.Verdict)
	}
	if strings.Contains(stderr.String(), "approval reachability after reload") {
		t.Fatalf("unrelated reload unexpectedly emitted approval reachability notice: %s", stderr.String())
	}

	// Removing the API token makes forward_http/taint unreachable and emits an
	// INFO reload notice scoped to the surfaces `pipelock run` serves.
	writeReloadCandidate(t, s, strings.Replace(base, "  api_token: synthetic-token\n", "", 1))
	result := s.ReloadFile()
	if result.Verdict != proxy.ReloadAccepted {
		t.Fatalf("reload verdict = %s, want accepted", result.Verdict)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/sessions", nil)
	w := httptest.NewRecorder()
	s.proxy.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("session API status %d: %s", w.Code, w.Body.String())
	}
	out := stderr.String()
	if !strings.Contains(out, "INFO: approval reachability after reload: forward_http/taint") {
		t.Fatalf("missing INFO unreachable notice after token removal: %s", out)
	}
	if strings.Contains(out, "WARNING: approval reachability after reload:") {
		t.Fatalf("reload notice should use INFO prefix, not WARNING: %s", out)
	}
	if strings.Contains(out, "mcp_stdio/") || strings.Contains(out, "mcp_ws/") {
		t.Fatalf("reload notice leaked unserved MCP surfaces: %s", out)
	}
}

func TestApprovalReloadFirstTokenReportsRestartRequired(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv(config.EnvKillSwitchAPIToken, "")
	base := "mode: balanced\nsession_profiling:\n  enabled: true\nagents:\n  worker:\n    source_cidrs:\n      - 10.0.0.0/24\nforward_proxy:\n  enabled: true\n"
	path := writeServerTestConfig(t, base)
	stderr := &syncBuffer{}
	s, err := NewServer(ServerOpts{ConfigFile: path, Stdout: &syncBuffer{}, Stderr: stderr})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.cleanup)
	s.approverIsTerminal = false

	// Adding the first API token on reload cannot mount the session API until
	// restart, so the reload notice should explain that a restart is required
	// rather than saying no API token is configured.
	writeReloadCandidate(t, s, base+"kill_switch:\n  api_token: synthetic-token\n")
	if res := s.ReloadFile(); res.Verdict != proxy.ReloadRestartRequired {
		t.Fatalf("reload verdict = %s, want restart_required", res.Verdict)
	}
	out := stderr.String()
	if !strings.Contains(out, "session API is not mounted (restart required)") {
		t.Fatalf("expected restart-required notice after adding first token, got: %s", out)
	}
	if strings.Contains(out, "no authenticated session API token is configured") {
		t.Fatalf("reload notice falsely reported missing token after one was added: %s", out)
	}
}

func TestApprovalReachabilityContextMCPListenerTaskGrants(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv(config.EnvKillSwitchAPIToken, "")
	base := "mode: balanced\nsession_profiling:\n  enabled: true\nforward_proxy:\n  enabled: true\nkill_switch:\n  api_token: synthetic-token\n"
	path := writeServerTestConfig(t, base)
	s, err := NewServer(ServerOpts{ConfigFile: path, Stdout: &syncBuffer{}, Stderr: &syncBuffer{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.cleanup)
	s.approverIsTerminal = false
	s.hasMCPListen = true

	findMCPTaint := func(list []config.ApprovalSurfaceAssessment) config.ApprovalSurfaceAssessment {
		t.Helper()
		for _, a := range list {
			if a.Surface == "mcp_http_listener" && a.Producer == "taint" {
				return a
			}
		}
		t.Fatalf("missing mcp_http_listener/taint assessment in %+v", list)
		return config.ApprovalSurfaceAssessment{}
	}

	// Mounted session API without listener caller auth remains unreachable.
	s.mcpListenerBearerToken = ""
	unauth := findMCPTaint(s.proxy.CurrentConfig().AssessApprovalReachability(s.approvalReachabilityContext(s.proxy.CurrentConfig())))
	if unauth.Answerability != config.ApprovalAnswerabilityUnreachableClosed {
		t.Fatalf("unauthenticated listener answerability = %s, want unreachable_fail_closed", unauth.Answerability)
	}

	// Mounted session API + listener caller auth makes MCP task grants reachable.
	s.mcpListenerBearerToken = "listener-secret"
	auth := findMCPTaint(s.proxy.CurrentConfig().AssessApprovalReachability(s.approvalReachabilityContext(s.proxy.CurrentConfig())))
	if auth.Answerability != config.ApprovalAnswerabilityOperatorAPIGrant {
		t.Fatalf("authenticated listener with mounted session API answerability = %s, want operator_api_grantable (%s)", auth.Answerability, auth.Detail)
	}

	// Nil config must not panic and must report admin API as not ready.
	nilCtx := s.approvalReachabilityContext(nil)
	if nilCtx.AdminAPIConfigured == nil || *nilCtx.AdminAPIConfigured {
		t.Fatalf("approvalReachabilityContext(nil).AdminAPIConfigured = %v, want false", nilCtx.AdminAPIConfigured)
	}
}

func TestServerMCPListenerTaintRemedyMatchesReachability(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv(config.EnvKillSwitchAPIToken, "")
	// Ensure both NewServer's diagnostic probe and Start's live mcpApprover
	// observe a non-terminal stdin even when tests run interactively on a TTY.
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatalf("open %s: %v", os.DevNull, err)
	}
	origStdin := os.Stdin
	os.Stdin = devNull
	t.Cleanup(func() {
		os.Stdin = origStdin
		_ = devNull.Close()
	})
	const listenerAuth = "synthetic-mcp-listener-value"
	tokenPath := filepath.Join(t.TempDir(), "mcp-listener.token")
	if err := os.WriteFile(tokenPath, []byte(listenerAuth+"\n"), 0o600); err != nil {
		t.Fatalf("write listener token: %v", err)
	}

	testport.WithRetry(t, 2, func(addrs []string) (runErr error) {
		fetchAddr, mcpAddr := addrs[0], addrs[1]
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(string(body), `"method":"initialize"`) {
				w.Header().Set("Mcp-Session-Id", "upstream-session-1")
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","capabilities":{},"serverInfo":{"name":"mock","version":"1.0"}}}`)
				return
			}
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"external untrusted content"}]}}`)
		}))
		defer upstream.Close()

		baseYAML := fmt.Sprintf(`version: 1
mode: balanced
session_profiling:
  enabled: true
response_scanning:
  enabled: true
  action: warn
taint:
  enabled: true
  policy: balanced
kill_switch:
  api_token: synthetic-admin-token
fetch_proxy:
  listen: %q
  timeout_seconds: 5
logging:
  format: json
  output: stdout
`, fetchAddr)
		cfgPath := writeServerTestConfig(t, baseYAML)
		s, buf := newTestServerForStart(t, func(o *ServerOpts) {
			o.ConfigFile = cfgPath
			o.Listen = fetchAddr
			o.ListenChanged = true
			o.MCPListen = mcpAddr
			o.MCPUpstream = upstream.URL
			o.MCPAuthTokenFile = tokenPath
		})
		s.approverIsTerminal = false

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		errCh := make(chan error, 1)
		go func() {
			defer close(errCh)
			errCh <- s.Start(ctx)
		}()
		defer func() {
			cancel()
			_ = s.Shutdown(context.Background())
			stopErr := <-errCh
			if runErr == nil && stopErr != nil && !errors.Is(stopErr, context.Canceled) {
				runErr = fmt.Errorf("listener stop: %w", stopErr)
			}
		}()
		if err := waitForPortOrCommandExitResult(mcpAddr, errCh, buf, upstream); err != nil {
			return err
		}

		// Startup assessment classifies mcp_http_listener/taint as operator_api_grantable,
		// so the startup banner stays silent for it.
		if strings.Contains(buf.String(), "mcp_http_listener/taint") {
			t.Fatalf("unexpected mcp_http_listener/taint notice on reachable startup:\n%s", buf.String())
		}

		postMCP := func(sessionID, stateToken, payload string) (string, string, string) {
			t.Helper()
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+mcpAddr+"/mcp", strings.NewReader(payload))
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+listenerAuth)
			if sessionID != "" {
				req.Header.Set("Mcp-Session-Id", sessionID)
			}
			if stateToken != "" {
				req.Header.Set("X-Pipelock-MCP-State-Token", stateToken)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("post mcp: %v", err)
			}
			defer func() { _ = resp.Body.Close() }()
			raw, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("read mcp body: %v", err)
			}
			return string(raw), resp.Header.Get("Mcp-Session-Id"), resp.Header.Get("X-Pipelock-MCP-State-Token")
		}

		_, sid, st := postMCP("", "", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}`)
		if sid == "" {
			t.Fatal("initialize returned empty Mcp-Session-Id")
		}
		// Read through the live listener so the session is registered in the shared store.
		readResp, _, _ := postMCP(sid, st, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_doc","arguments":{"url":"https://docs.example.com/a"}}}`)
		if strings.Contains(readResp, `"error"`) {
			t.Fatalf("read_doc failed unexpectedly: %s", readResp)
		}
		// Discover the listener session key through the mounted admin session API
		// and mark hostile exposure on that live session so the next publish requires
		// a task permission grant.
		listReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/sessions", nil)
		listReq.Header.Set("Authorization", "Bearer synthetic-admin-token")
		listW := httptest.NewRecorder()
		s.proxy.Handler().ServeHTTP(listW, listReq)
		if listW.Code != http.StatusOK {
			t.Fatalf("GET /api/v1/sessions status %d: %s", listW.Code, listW.Body.String())
		}
		var listed struct {
			Sessions []struct {
				Key string `json:"key"`
			} `json:"sessions"`
		}
		if err := json.Unmarshal(listW.Body.Bytes(), &listed); err != nil || len(listed.Sessions) == 0 {
			t.Fatalf("expected live listener session in /api/v1/sessions, got: %s (err=%v)", listW.Body.String(), err)
		}
		riskRec, ok := s.proxy.SessionStore().GetOrCreate(listed.Sessions[0].Key).(session.RiskState)
		if !ok {
			t.Fatal("live session recorder does not implement session.RiskState")
		}
		riskRec.ObserveRisk(
			session.ClassifyMCPResponseFindings("mcp_response", true, []session.HostileFindingKind{session.FindingDLP}),
		)

		// Live refusal on the run-embedded listener must match the assessed
		// operator_api_grantable reachability: remedy=operator_grant + grant route + digest.
		publishPayload := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"publish_doc","arguments":{"url":"https://api.example.com/publish","body":"hello"}}}`
		refusalRaw, _, _ := postMCP(sid, st, publishPayload)
		var refusal struct {
			Error *struct {
				Message string `json:"message"`
				Data    struct {
					Remedy string `json:"remedy"`
				} `json:"data"`
			} `json:"error"`
		}
		if err := json.Unmarshal([]byte(refusalRaw), &refusal); err != nil || refusal.Error == nil {
			t.Fatalf("expected JSON-RPC error refusal, got: %s (err=%v)", refusalRaw, err)
		}
		if refusal.Error.Data.Remedy != "operator_grant" {
			t.Fatalf("live listener remedy = %q, want operator_grant (msg=%s)", refusal.Error.Data.Remedy, refusal.Error.Message)
		}
		if !strings.Contains(refusal.Error.Message, "POST /api/v1/sessions/{key}/task") || !strings.Contains(refusal.Error.Message, "digest ") {
			t.Fatalf("operator_grant refusal missing grant route or digest: %s", refusal.Error.Message)
		}

		// Removing kill_switch.api_token on reload makes task grants unreachable;
		// both the reload notice and the live listener refusal must flip together.
		// Start already watches the file. A second, explicit reload can race
		// the watcher and correctly report unchanged for the same edit.
		before := s.ReloadStatus()
		writeReloadCandidate(t, s, strings.Replace(baseYAML, "kill_switch:\n  api_token: synthetic-admin-token\n", "", 1))
		waitForServerOutput(t, buf, "INFO: approval reachability after reload: mcp_http_listener/taint")
		after := s.ReloadStatus()
		if after.Trigger != "fsnotify" || after.Verdict != proxy.ReloadAccepted || after.Generation != before.Generation+1 {
			t.Fatalf("removing api_token: got %s/%s generation %d, want fsnotify/accepted generation %d",
				after.Trigger, after.Verdict, after.Generation, before.Generation+1)
		}
		afterReloadRaw, _, _ := postMCP(sid, st, publishPayload)
		refusal.Error = nil
		if err := json.Unmarshal([]byte(afterReloadRaw), &refusal); err != nil || refusal.Error == nil {
			t.Fatalf("expected JSON-RPC error refusal after reload, got: %s (err=%v)", afterReloadRaw, err)
		}
		if refusal.Error.Data.Remedy != "config_scope" {
			t.Fatalf("post-reload live listener remedy = %q, want config_scope (msg=%s)", refusal.Error.Data.Remedy, refusal.Error.Message)
		}
		if strings.Contains(refusal.Error.Message, "POST /api/v1/sessions/{key}/task") {
			t.Fatalf("post-reload config_scope refusal still advertised task grant route: %s", refusal.Error.Message)
		}
		return nil
	})
}
