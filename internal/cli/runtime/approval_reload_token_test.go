// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/proxy"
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
}
