// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"strings"
	"testing"
)

func TestAssessApprovalReachability_FreshBalancedHeadless(t *testing.T) {
	cfg := Defaults()
	cfg.ForwardProxy.Enabled = true
	cfg.TLSInterception.Enabled = true
	cfg.WebSocketProxy.Enabled = true

	got := cfg.AssessApprovalReachability(ApprovalReachabilityContext{StdinIsTerminal: false})
	byKey := make(map[string]ApprovalSurfaceAssessment, len(got))
	for _, a := range got {
		byKey[a.Surface+"/"+a.Producer] = a
	}

	// Headless fresh default: taint asks on forward_http, tls_intercept, and
	// mcp_stdio/mcp_http_upstream/mcp_http_listener have no reachable approver.
	for _, key := range []string{
		"forward_http/taint",
		"tls_intercept/taint",
		"mcp_stdio/taint",
		"mcp_http_upstream/taint",
		"mcp_http_listener/taint",
	} {
		a, ok := byKey[key]
		if !ok {
			t.Fatalf("missing assessment for %s", key)
		}
		if a.Answerability != ApprovalAnswerabilityUnreachableClosed {
			t.Errorf("%s answerability = %q, want %q", key, a.Answerability, ApprovalAnswerabilityUnreachableClosed)
		}
		if a.ExplicitAskWarn {
			t.Errorf("%s should not set ExplicitAskWarn on default taint", key)
		}
	}

	// Opaque surfaces (B7) must be disclosed explicitly as unsupported_opaque.
	for _, key := range []string{"connect_passthrough/transport", "websocket/websocket"} {
		a, ok := byKey[key]
		if !ok {
			t.Fatalf("missing opaque assessment for %s", key)
		}
		if a.Answerability != ApprovalAnswerabilityUnsupportedOpaque {
			t.Errorf("%s answerability = %q, want %q", key, a.Answerability, ApprovalAnswerabilityUnsupportedOpaque)
		}
	}

	notices := FormatApprovalReachabilityNotices(got)
	if len(notices) == 0 {
		t.Fatal("expected non-empty startup notices on headless default config")
	}
}

func TestAssessApprovalReachability_ExplicitAskHardcodedBlocksAndTTY(t *testing.T) {
	cfg := Defaults()
	cfg.ForwardProxy.Enabled = true
	cfg.TLSInterception.Enabled = true
	cfg.ReverseProxy.Enabled = true
	cfg.WebSocketProxy.Enabled = true
	cfg.ResponseScanning.Enabled = true
	cfg.ResponseScanning.Action = ActionAsk
	cfg.SessionProfiling.Enabled = true
	cfg.BehavioralBaseline.Enabled = true
	cfg.BehavioralBaseline.DeviationAction = ActionAsk
	cfg.A2AScanning.Enabled = true
	cfg.A2AScanning.Action = ActionAsk
	cfg.MCPInputScanning.Enabled = true
	cfg.MCPInputScanning.Action = ActionAsk

	got := cfg.AssessApprovalReachability(ApprovalReachabilityContext{StdinIsTerminal: true})
	byKey := make(map[string]ApprovalSurfaceAssessment, len(got))
	for _, a := range got {
		byKey[a.Surface+"/"+a.Producer] = a
	}

	// Interactive TTY reaches taint on forward/intercept/reverse/listener and /fetch response_scanning.
	for _, key := range []string{
		"forward_http/taint",
		"tls_intercept/taint",
		"reverse_http/taint",
		"fetch/response_scanning",
		"mcp_http_listener/taint",
	} {
		if a := byKey[key]; a.Answerability != ApprovalAnswerabilityInteractiveTTY {
			t.Errorf("%s with TTY = %q, want interactive_tty", key, a.Answerability)
		}
	}

	// Even with a live TTY, hardcoded fail-closed ActionAsk surfaces and stdio MCP cannot prompt.
	for _, key := range []string{
		"forward_http/response_scanning",
		"forward_http/behavioral_baseline",
		"forward_http/a2a_scanning",
		"tls_intercept/response_scanning",
		"tls_intercept/a2a_scanning",
		"reverse_http/response_scanning",
		"mcp_stdio/response_scanning",
		"mcp_stdio/mcp_input_or_baseline",
	} {
		a, ok := byKey[key]
		if !ok {
			t.Fatalf("missing assessment for %s", key)
		}
		if a.Answerability != ApprovalAnswerabilityUnreachableClosed || !a.ExplicitAskWarn {
			t.Errorf("%s = (%q, warn=%v), want (unreachable_fail_closed, true)", key, a.Answerability, a.ExplicitAskWarn)
		}
	}
}

func TestAssessApprovalReachability_OperatorAPIAndDefer(t *testing.T) {
	cfg := Defaults()
	cfg.ForwardProxy.Enabled = true
	cfg.SessionProfiling.Enabled = true
	cfg.KillSwitch.APIListen = "127.0.0.1:9999"
	cfg.KillSwitch.APIToken = "test-operator-token-not-real"
	cfg.Agents = map[string]AgentProfile{"worker": {}}
	cfg.Defer.Enabled = true
	cfg.Defer.TimeoutSeconds = 5
	cfg.MCPToolPolicy.Enabled = true
	cfg.MCPToolPolicy.Rules = []ToolPolicyRule{{Name: "defer-writes", ToolPattern: "^write_", Action: ActionDefer}}

	got := cfg.AssessApprovalReachability(ApprovalReachabilityContext{StdinIsTerminal: false})
	byKey := make(map[string]ApprovalSurfaceAssessment, len(got))
	for _, a := range got {
		byKey[a.Surface+"/"+a.Producer] = a
	}

	if a := byKey["forward_http/taint"]; a.Answerability != ApprovalAnswerabilityOperatorAPIGrant {
		t.Errorf("forward_http/taint = %q, want operator_api_grantable", a.Answerability)
	}
	if a := byKey["mcp_stdio/defer"]; a.Answerability != ApprovalAnswerabilityOperatorAPIGrant || !strings.Contains(a.Detail, "timeout=5s") {
		t.Errorf("mcp_stdio/defer = %+v", a)
	}

	// Defer with resolver profile only (no admin API) reports defer_resolver_only.
	cfg.KillSwitch.APIListen = ""
	cfg.KillSwitch.APIToken = ""
	cfg.MCPToolPolicy.DeferResolverProfiles = map[string]DeferResolverProfile{
		"resolver": {Exec: []string{"/usr/bin/true"}},
	}
	gotResolver := cfg.AssessApprovalReachability(ApprovalReachabilityContext{
		StdinIsTerminal: false,
		RuntimeSurface:  "mcp_stdio",
	})
	foundDefer := false
	for _, a := range gotResolver {
		if a.Surface == "mcp_stdio" && a.Producer == "defer" {
			foundDefer = true
			if a.Answerability != ApprovalAnswerabilityDeferResolverOnly {
				t.Errorf("resolver-only defer = %q, want defer_resolver_only", a.Answerability)
			}
		}
	}
	if !foundDefer {
		t.Fatal("expected mcp_stdio/defer assessment")
	}

	// Defer on unsupported listener / WS reports unsupported_opaque + warning.
	for _, surface := range []string{"mcp_http_listener", "mcp_ws"} {
		gotSurf := cfg.AssessApprovalReachability(ApprovalReachabilityContext{
			StdinIsTerminal: false,
			RuntimeSurface:  surface,
		})
		found := false
		for _, a := range gotSurf {
			if a.Surface == surface && a.Producer == "defer" {
				found = true
				if a.Answerability != ApprovalAnswerabilityUnsupportedOpaque || !a.ExplicitAskWarn {
					t.Errorf("%s/defer = (%q, warn=%v), want (unsupported_opaque, true)", surface, a.Answerability, a.ExplicitAskWarn)
				}
			}
		}
		if !found {
			t.Errorf("missing %s/defer assessment", surface)
		}
	}
}

func TestAssessApprovalReachability_EdgeAndNilBranches(t *testing.T) {
	var nilCfg *Config
	if got := nilCfg.AssessApprovalReachability(ApprovalReachabilityContext{}); got != nil {
		t.Fatalf("nil config returned %+v, want nil", got)
	}

	// Bound agents without admin API, and admin API without bound agents.
	cfg := Defaults()
	cfg.ForwardProxy.Enabled = true
	cfg.Agents = map[string]AgentProfile{"worker": {}}
	gotBoundNoAPI := cfg.AssessApprovalReachability(ApprovalReachabilityContext{RuntimeSurface: "forward_http"})
	if len(gotBoundNoAPI) != 1 || !strings.Contains(gotBoundNoAPI[0].Detail, "no authenticated session API token") {
		t.Fatalf("bound without API = %+v", gotBoundNoAPI)
	}

	cfg.Agents = nil
	cfg.SessionProfiling.Enabled = true
	cfg.KillSwitch.APIToken = "synthetic-token"
	gotAPINoBound := cfg.AssessApprovalReachability(ApprovalReachabilityContext{RuntimeSurface: "forward_http"})
	if len(gotAPINoBound) != 1 || !strings.Contains(gotAPINoBound[0].Detail, "no bound agent identities") {
		t.Fatalf("API without bound agents = %+v", gotAPINoBound)
	}

	// Defer policy via top-level action=defer with no admin API or resolvers warns fail-closed.
	cfgDefer := Defaults()
	cfgDefer.Taint.Enabled = false
	cfgDefer.Defer.TimeoutSeconds = 0
	cfgDefer.MCPToolPolicy.Enabled = true
	cfgDefer.MCPToolPolicy.Action = ActionDefer
	adminFalse := false
	gotDefer := cfgDefer.AssessApprovalReachability(ApprovalReachabilityContext{
		RuntimeSurface:     "mcp_stdio",
		AdminAPIConfigured: &adminFalse,
	})
	if len(gotDefer) != 1 || gotDefer[0].Answerability != ApprovalAnswerabilityUnreachableClosed || !gotDefer[0].ExplicitAskWarn || !strings.Contains(gotDefer[0].Detail, "timeout=2s") {
		t.Fatalf("unbacked defer = %+v", gotDefer)
	}

	// MCP HTTP listener with admin API and explicit AdminAPIConfigured=true.
	adminTrue := true
	cfgListener := Defaults()
	cfgListener.ResponseScanning.Enabled = true
	cfgListener.ResponseScanning.Action = ActionAsk
	gotListener := cfgListener.AssessApprovalReachability(ApprovalReachabilityContext{
		StdinIsTerminal:    false,
		RuntimeSurface:     "mcp_http_listener",
		AdminAPIConfigured: &adminTrue,
	})
	if len(gotListener) != 2 || gotListener[0].Answerability != ApprovalAnswerabilityOperatorAPIGrant || gotListener[1].Answerability != ApprovalAnswerabilityUnreachableClosed {
		t.Fatalf("listener with admin API + response ask = %+v", gotListener)
	}
}
