// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"slices"
	"strings"
	"testing"
)

func TestAssessApprovalReachability_FreshBalancedHeadless(t *testing.T) {
	cfg := Defaults()
	cfg.ForwardProxy.Enabled = true
	cfg.TLSInterception.Enabled = true
	cfg.WebSocketProxy.Enabled = true

	got := cfg.AssessApprovalReachability(ApprovalReachabilityContext{})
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

	// Opaque surfaces (B7) and non-mediated sibling channels must be disclosed explicitly as unsupported_opaque.
	for _, key := range []string{
		"connect_passthrough/transport",
		"websocket/websocket",
		"native_hooks/channel",
		"browser/channel",
	} {
		a, ok := byKey[key]
		if !ok {
			t.Fatalf("missing opaque assessment for %s", key)
		}
		if a.Answerability != ApprovalAnswerabilityUnsupportedOpaque || a.ExplicitAskWarn {
			t.Errorf("%s = (%q, warn=%v), want (unsupported_opaque, false)", key, a.Answerability, a.ExplicitAskWarn)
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
	cfg.BehavioralBaseline.ProfileDir = t.TempDir()
	cfg.BehavioralBaseline.DeviationAction = ActionAsk
	cfg.A2AScanning.Enabled = true
	cfg.A2AScanning.Action = ActionAsk
	cfg.MCPInputScanning.Enabled = true
	cfg.MCPInputScanning.Action = ActionAsk

	got := cfg.AssessApprovalReachability(ApprovalReachabilityContext{})
	byKey := make(map[string]ApprovalSurfaceAssessment, len(got))
	for _, a := range got {
		byKey[a.Surface+"/"+a.Producer] = a
	}

	// Interactive traffic approval is retired, so every ask/taint surface fails
	// closed without an interactive TTY path.
	for _, key := range []string{
		"forward_http/taint",
		"tls_intercept/taint",
		"reverse_http/taint",
		"mcp_http_listener/taint",
	} {
		a, ok := byKey[key]
		if !ok {
			t.Fatalf("missing assessment for %s", key)
		}
		if a.Answerability != ApprovalAnswerabilityUnreachableClosed || a.ExplicitAskWarn {
			t.Errorf("%s with TTY = (%q, warn=%v), want (unreachable_fail_closed, false)", key, a.Answerability, a.ExplicitAskWarn)
		}
	}
	if a, ok := byKey["fetch/response_scanning"]; !ok || a.Answerability != ApprovalAnswerabilityUnreachableClosed || !a.ExplicitAskWarn {
		t.Errorf("fetch/response_scanning with TTY = (%q, warn=%v, ok=%v), want (unreachable_fail_closed, true, true)", a.Answerability, a.ExplicitAskWarn, ok)
	}
	if a, ok := byKey["mcp_http_listener/response_scanning"]; !ok || a.Answerability != ApprovalAnswerabilityUnreachableClosed || a.ExplicitAskWarn {
		t.Errorf("full-config mcp_http_listener/response_scanning with TTY = (%q, warn=%v, ok=%v), want (unreachable_fail_closed, false, true)", a.Answerability, a.ExplicitAskWarn, ok)
	}

	// Even with a live TTY, hardcoded fail-closed ActionAsk surfaces cannot prompt.
	// On full-config diagnostics, shared response_scanning.action=ask stays info on
	// MCP transports while MCP-specific mcp_input_scanning.action=ask still warns.
	for _, key := range []string{
		"forward_http/response_scanning",
		"forward_http/behavioral_baseline",
		"forward_http/a2a_scanning",
		"tls_intercept/response_scanning",
		"tls_intercept/a2a_scanning",
		"reverse_http/response_scanning",
		"mcp_stdio/mcp_input_or_baseline",
		"mcp_http_listener/mcp_input_or_baseline",
		"mcp_ws/mcp_input_or_baseline",
	} {
		a, ok := byKey[key]
		if !ok {
			t.Fatalf("missing assessment for %s", key)
		}
		if a.Answerability != ApprovalAnswerabilityUnreachableClosed || !a.ExplicitAskWarn {
			t.Errorf("%s = (%q, warn=%v), want (unreachable_fail_closed, true)", key, a.Answerability, a.ExplicitAskWarn)
		}
	}
	for _, key := range []string{
		"mcp_stdio/response_scanning",
		"mcp_ws/response_scanning",
	} {
		a, ok := byKey[key]
		if !ok {
			t.Fatalf("missing assessment for %s", key)
		}
		if a.Answerability != ApprovalAnswerabilityUnreachableClosed || a.ExplicitAskWarn {
			t.Errorf("full-config %s = (%q, warn=%v), want (unreachable_fail_closed, false)", key, a.Answerability, a.ExplicitAskWarn)
		}
	}
}

func TestAssessApprovalReachability_OperatorAPIAndDefer(t *testing.T) {
	cfg := Defaults()
	cfg.ForwardProxy.Enabled = true
	cfg.SessionProfiling.Enabled = true
	cfg.KillSwitch.APIListen = "127.0.0.1:9999"
	cfg.KillSwitch.APIToken = "test-operator-token-not-real"
	cfg.Agents = map[string]AgentProfile{"worker": {Listeners: []string{"127.0.0.1:18081"}}}
	cfg.Defer.Enabled = true
	cfg.Defer.TimeoutSeconds = 5
	cfg.MCPToolPolicy.Enabled = true
	cfg.MCPToolPolicy.Rules = []ToolPolicyRule{{
		Name:        "defer-writes",
		ToolPattern: "^write_",
		Action:      ActionDefer,
		ResolutionPolicy: &DeferResolutionPolicy{
			ResolverProfile: "resolver",
			AllowOn:         DeferAllowOn{Approval: true},
		},
	}}

	got := cfg.AssessApprovalReachability(ApprovalReachabilityContext{})
	byKey := make(map[string]ApprovalSurfaceAssessment, len(got))
	for _, a := range got {
		byKey[a.Surface+"/"+a.Producer] = a
	}

	if a := byKey["forward_http/taint"]; a.Answerability != ApprovalAnswerabilityOperatorAPIGrant {
		t.Errorf("forward_http/taint = %q, want operator_api_grantable", a.Answerability)
	}
	if a := byKey["mcp_ws/taint"]; a.Answerability != ApprovalAnswerabilityOperatorAPIGrant {
		t.Errorf("mcp_ws/taint = %q, want operator_api_grantable", a.Answerability)
	}
	if a := byKey["mcp_stdio/defer"]; a.Answerability != ApprovalAnswerabilityOperatorAPIGrant || !strings.Contains(a.Detail, "timeout=5s") {
		t.Errorf("mcp_stdio/defer = %+v", a)
	}
	// Static full-config diagnostics report unsupported defer transports as info (no spurious warn on valid stdio defer).
	for _, key := range []string{"mcp_http_listener/defer", "mcp_ws/defer"} {
		if a := byKey[key]; a.Answerability != ApprovalAnswerabilityUnsupportedOpaque || a.ExplicitAskWarn {
			t.Errorf("static %s = (%q, warn=%v), want (unsupported_opaque, false)", key, a.Answerability, a.ExplicitAskWarn)
		}
	}

	// Defer with resolver profile only (no admin API) reports defer_resolver_only.
	cfg.KillSwitch.APIListen = ""
	cfg.KillSwitch.APIToken = ""
	cfg.MCPToolPolicy.DeferResolverProfiles = map[string]DeferResolverProfile{
		"resolver": {Exec: []string{"/usr/bin/true"}},
	}
	gotResolver := cfg.AssessApprovalReachability(ApprovalReachabilityContext{
		RuntimeSurface: "mcp_stdio",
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
			RuntimeSurface: surface,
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

	// Bound agents without session_profiling vs without token vs token without bound agents.
	cfg := Defaults()
	cfg.ForwardProxy.Enabled = true
	cfg.Agents = map[string]AgentProfile{"worker": {Listeners: []string{"127.0.0.1:18081"}}}
	cfg.SessionProfiling.Enabled = true
	gotBoundNoAPI := cfg.AssessApprovalReachability(ApprovalReachabilityContext{RuntimeSurface: "forward_http"})
	if len(gotBoundNoAPI) != 1 || !strings.Contains(gotBoundNoAPI[0].Detail, "no authenticated session API token") {
		t.Fatalf("bound without API = %+v", gotBoundNoAPI)
	}

	cfgProfOff := cfg.Clone()
	cfgProfOff.SessionProfiling.Enabled = false
	cfgProfOff.KillSwitch.APIToken = "synthetic-token"
	gotProfOff := cfgProfOff.AssessApprovalReachability(ApprovalReachabilityContext{RuntimeSurface: "forward_http"})
	if len(gotProfOff) != 1 || !strings.Contains(gotProfOff[0].Detail, "session_profiling.enabled is false") || strings.Contains(gotProfOff[0].Detail, "no authenticated session API token") {
		t.Fatalf("bound with token but session_profiling=false = %+v", gotProfOff)
	}

	cfg.Agents = nil
	cfg.SessionProfiling.Enabled = true
	cfg.KillSwitch.APIToken = "synthetic-token"
	gotAPINoBound := cfg.AssessApprovalReachability(ApprovalReachabilityContext{RuntimeSurface: "forward_http"})
	if len(gotAPINoBound) != 1 || !strings.Contains(gotAPINoBound[0].Detail, "no listener/source_cidrs-bound agent identities") {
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
		RuntimeSurface:        "mcp_stdio",
		MCPDeferAPIConfigured: &adminFalse,
	})
	if len(gotDefer) != 1 || gotDefer[0].Answerability != ApprovalAnswerabilityUnreachableClosed || !gotDefer[0].ExplicitAskWarn || !strings.Contains(gotDefer[0].Detail, "timeout=2s") {
		t.Fatalf("unbacked defer = %+v", gotDefer)
	}

	// MCP HTTP listener with admin API and caller auth (MCPTaskAPIConfigured=true,
	// MCPListenerAuthConfigured=true) reports operator_api_grantable for taint and
	// unreachable_fail_closed for response_scanning=ask; without caller auth it
	// reports unreachable_fail_closed for taint too.
	adminTrue := true
	authTrue := true
	cfgListener := Defaults()
	cfgListener.ResponseScanning.Enabled = true
	cfgListener.ResponseScanning.Action = ActionAsk
	gotListener := cfgListener.AssessApprovalReachability(ApprovalReachabilityContext{
		RuntimeSurface:            "mcp_http_listener",
		MCPTaskAPIConfigured:      &adminTrue,
		MCPListenerAuthConfigured: &authTrue,
	})
	if len(gotListener) != 2 || gotListener[0].Answerability != ApprovalAnswerabilityOperatorAPIGrant || gotListener[1].Answerability != ApprovalAnswerabilityUnreachableClosed {
		t.Fatalf("listener with admin API + caller auth + response ask = %+v", gotListener)
	}
	gotListenerNoAuth := cfgListener.AssessApprovalReachability(ApprovalReachabilityContext{
		RuntimeSurface:       "mcp_http_listener",
		MCPTaskAPIConfigured: &adminTrue,
	})
	if len(gotListenerNoAuth) != 2 || gotListenerNoAuth[0].Answerability != ApprovalAnswerabilityUnreachableClosed || !strings.Contains(gotListenerNoAuth[0].Detail, "no listener caller authentication") {
		t.Fatalf("listener with admin API but no caller auth = %+v", gotListenerNoAuth)
	}
}

func TestAssessApprovalReachability_DeferRulePolicyAccuracy(t *testing.T) {
	// 1. Valid tool_inventory_baseline-only defer rule + unrelated resolver profile
	// MUST NOT report defer_resolver_only (nor operator_api_grantable with admin API).
	cfg := Defaults()
	cfg.Taint.Enabled = false
	cfg.Defer.Enabled = true
	cfg.MCPToolPolicy.Enabled = true
	cfg.MCPToolPolicy.DeferResolverProfiles = map[string]DeferResolverProfile{
		"unrelated": {Exec: []string{"/usr/bin/true"}},
	}
	cfg.MCPToolPolicy.Rules = []ToolPolicyRule{{
		Name:        "defer-inventory-only",
		ToolPattern: "^sync_",
		Action:      ActionDefer,
		ResolutionPolicy: &DeferResolutionPolicy{
			AllowOn: DeferAllowOn{ToolInventoryBaseline: true},
		},
	}}

	for _, adminAPI := range []bool{false, true} {
		a := adminAPI
		got := cfg.AssessApprovalReachability(ApprovalReachabilityContext{
			RuntimeSurface:        "mcp_stdio",
			MCPDeferAPIConfigured: &a,
		})
		if len(got) != 1 {
			t.Fatalf("inventory-only (adminAPI=%v) len=%d, want 1: %+v", adminAPI, len(got), got)
		}
		if got[0].Answerability != ApprovalAnswerabilityUnreachableClosed || got[0].ExplicitAskWarn || !strings.Contains(got[0].Detail, "tool_inventory_baseline") {
			t.Errorf("inventory-only (adminAPI=%v) = %+v, want unreachable_fail_closed info mentioning tool_inventory_baseline", adminAPI, got[0])
		}
	}

	// 2. Approval rule whose resolver_profile is missing/unknown MUST warn
	// unreachable_fail_closed even when an unrelated resolver profile exists.
	cfgUnbound := Defaults()
	cfgUnbound.Taint.Enabled = false
	cfgUnbound.Defer.Enabled = true
	cfgUnbound.MCPToolPolicy.Enabled = true
	cfgUnbound.MCPToolPolicy.DeferResolverProfiles = map[string]DeferResolverProfile{
		"other": {Exec: []string{"/usr/bin/true"}},
	}
	cfgUnbound.MCPToolPolicy.Rules = []ToolPolicyRule{{
		Name:        "defer-unbound-approval",
		ToolPattern: "^write_",
		Action:      ActionDefer,
		ResolutionPolicy: &DeferResolutionPolicy{
			ResolverProfile: "missing",
			AllowOn:         DeferAllowOn{Approval: true},
		},
	}}
	adminFalse := false
	gotUnbound := cfgUnbound.AssessApprovalReachability(ApprovalReachabilityContext{
		RuntimeSurface:        "mcp_stdio",
		MCPDeferAPIConfigured: &adminFalse,
	})
	if len(gotUnbound) != 1 || gotUnbound[0].Answerability != ApprovalAnswerabilityUnreachableClosed || !gotUnbound[0].ExplicitAskWarn {
		t.Fatalf("unbound approval defer = %+v, want unreachable_fail_closed warn", gotUnbound)
	}

	// 3. Step-up-only defer rule (without allow_on.approval) warns fail-closed even with admin API.
	cfgStepUp := Defaults()
	cfgStepUp.Taint.Enabled = false
	cfgStepUp.Defer.Enabled = true
	cfgStepUp.MCPToolPolicy.Enabled = true
	cfgStepUp.MCPToolPolicy.Rules = []ToolPolicyRule{{
		Name:        "defer-step-up-only",
		ToolPattern: "^delete_",
		Action:      ActionDefer,
		ResolutionPolicy: &DeferResolutionPolicy{
			StepUpOn: DeferStepUpOn{ApprovalRequestsHuman: true},
		},
	}}
	adminTrue := true
	gotStepUp := cfgStepUp.AssessApprovalReachability(ApprovalReachabilityContext{
		RuntimeSurface:        "mcp_stdio",
		MCPDeferAPIConfigured: &adminTrue,
	})
	if len(gotStepUp) != 1 || gotStepUp[0].Answerability != ApprovalAnswerabilityUnreachableClosed || !gotStepUp[0].ExplicitAskWarn {
		t.Fatalf("step-up-only defer = %+v, want unreachable_fail_closed warn", gotStepUp)
	}

	// 3b. Mixed step_up_on + allow_on.tool_inventory_baseline can still release
	// on clean baseline confirmation, so it must NOT report step-up-only warn.
	cfgMixedStepUpInv := Defaults()
	cfgMixedStepUpInv.Taint.Enabled = false
	cfgMixedStepUpInv.Defer.Enabled = true
	cfgMixedStepUpInv.MCPToolPolicy.Enabled = true
	cfgMixedStepUpInv.MCPToolPolicy.Rules = []ToolPolicyRule{{
		Name:        "defer-step-up-and-inventory",
		ToolPattern: "^sync_",
		Action:      ActionDefer,
		ResolutionPolicy: &DeferResolutionPolicy{
			AllowOn:  DeferAllowOn{ToolInventoryBaseline: true},
			StepUpOn: DeferStepUpOn{ApprovalRequestsHuman: true},
		},
	}}
	gotMixedStepUpInv := cfgMixedStepUpInv.AssessApprovalReachability(ApprovalReachabilityContext{
		RuntimeSurface:        "mcp_stdio",
		MCPDeferAPIConfigured: &adminTrue,
	})
	if len(gotMixedStepUpInv) != 1 || gotMixedStepUpInv[0].Answerability != ApprovalAnswerabilityUnreachableClosed || gotMixedStepUpInv[0].ExplicitAskWarn || !strings.Contains(gotMixedStepUpInv[0].Detail, "tool_inventory_baseline") {
		t.Fatalf("mixed step-up+inventory defer = %+v, want unreachable_fail_closed info mentioning tool_inventory_baseline", gotMixedStepUpInv)
	}

	// 4. Mixed approval + inventory-baseline rules note the inventory-baseline-only rule count.
	cfgMixed := Defaults()
	cfgMixed.Taint.Enabled = false
	cfgMixed.Defer.Enabled = true
	cfgMixed.MCPToolPolicy.Enabled = true
	cfgMixed.MCPToolPolicy.Action = ActionDefer
	cfgMixed.MCPToolPolicy.DeferResolverProfiles = map[string]DeferResolverProfile{
		"bound": {Exec: []string{"/usr/bin/true"}},
	}
	cfgMixed.MCPToolPolicy.Rules = []ToolPolicyRule{
		{
			Name:        "defer-approval",
			ToolPattern: "^write_",
			// inherits top-level ActionDefer
			ResolutionPolicy: &DeferResolutionPolicy{
				ResolverProfile: "bound",
				AllowOn:         DeferAllowOn{Approval: true},
			},
		},
		{
			Name:        "defer-inventory",
			ToolPattern: "^sync_",
			Action:      ActionDefer,
			ResolutionPolicy: &DeferResolutionPolicy{
				AllowOn: DeferAllowOn{ToolInventoryBaseline: true},
			},
		},
		{
			Name:        "block-shell",
			ToolPattern: "^shell$",
			Action:      ActionBlock,
		},
	}
	gotMixedResolver := cfgMixed.AssessApprovalReachability(ApprovalReachabilityContext{
		RuntimeSurface:        "mcp_stdio",
		MCPDeferAPIConfigured: &adminFalse,
	})
	if len(gotMixedResolver) != 1 || gotMixedResolver[0].Answerability != ApprovalAnswerabilityDeferResolverOnly || !strings.Contains(gotMixedResolver[0].Detail, "1 tool_inventory_baseline-only") {
		t.Fatalf("mixed defer (resolver) = %+v", gotMixedResolver)
	}
	gotMixedAdmin := cfgMixed.AssessApprovalReachability(ApprovalReachabilityContext{
		RuntimeSurface:        "mcp_stdio",
		MCPDeferAPIConfigured: &adminTrue,
	})
	if len(gotMixedAdmin) != 1 || gotMixedAdmin[0].Answerability != ApprovalAnswerabilityOperatorAPIGrant || !strings.Contains(gotMixedAdmin[0].Detail, "1 tool_inventory_baseline-only") {
		t.Fatalf("mixed defer (admin) = %+v", gotMixedAdmin)
	}

	// 5. Top-level ActionDefer overridden on every rule to ActionBlock has no active defer policy.
	cfgOverridden := Defaults()
	cfgOverridden.Taint.Enabled = false
	cfgOverridden.MCPToolPolicy.Enabled = true
	cfgOverridden.MCPToolPolicy.Action = ActionDefer
	cfgOverridden.MCPToolPolicy.Rules = []ToolPolicyRule{{Name: "block-all", ToolPattern: ".*", Action: ActionBlock}}
	if got := cfgOverridden.AssessApprovalReachability(ApprovalReachabilityContext{RuntimeSurface: "mcp_stdio"}); len(got) != 0 {
		t.Fatalf("overridden defer rules unexpectedly emitted %+v", got)
	}
}

func TestAssessApprovalReachability_MCPWSResponseAskWithoutTaint(t *testing.T) {
	cfg := Defaults()
	cfg.Taint.Enabled = false
	cfg.ResponseScanning.Enabled = true
	cfg.ResponseScanning.Action = ActionAsk

	got := cfg.AssessApprovalReachability(ApprovalReachabilityContext{
		RuntimeSurface: "mcp_ws",
	})
	if len(got) != 1 {
		t.Fatalf("mcp_ws with taint=false response_scanning=ask len=%d, want 1: %+v", len(got), got)
	}
	if got[0].Surface != "mcp_ws" || got[0].Producer != "response_scanning" || got[0].Answerability != ApprovalAnswerabilityUnreachableClosed || !got[0].ExplicitAskWarn {
		t.Fatalf("mcp_ws response_scanning = %+v, want (mcp_ws, response_scanning, unreachable_fail_closed, warn=true)", got[0])
	}
}

func TestAssessApprovalReachability_MCPTaskAPIRequiresSessionProfiling(t *testing.T) {
	// Taint enabled + session_profiling disabled + APIListen + APIToken:
	// MCP /api/v1/sessions/{key}/task is NOT mounted (mcp.go:1249 requires
	// session_profiling.enabled), while /api/v1/deferred IS mounted when defer
	// is enabled. Forward HTTP still mounts /api/v1/sessions/{key}/task via
	// sessionManagerEnabled(cfg) when bound agents exist.
	cfg := Defaults()
	cfg.ForwardProxy.Enabled = true
	cfg.Taint.Enabled = true
	cfg.Taint.Policy = ModeBalanced
	cfg.SessionProfiling.Enabled = false
	cfg.KillSwitch.APIListen = "127.0.0.1:9999"
	cfg.KillSwitch.APIToken = "synthetic-operator-token"
	cfg.Agents = map[string]AgentProfile{"worker": {Listeners: []string{"127.0.0.1:18081"}}}
	cfg.Defer.Enabled = true
	cfg.MCPToolPolicy.Enabled = true
	cfg.MCPToolPolicy.Rules = []ToolPolicyRule{{
		Name:        "defer-writes",
		ToolPattern: "^write_",
		Action:      ActionDefer,
		ResolutionPolicy: &DeferResolutionPolicy{
			AllowOn: DeferAllowOn{Approval: true},
		},
	}}

	got := cfg.AssessApprovalReachability(ApprovalReachabilityContext{})
	byKey := make(map[string]ApprovalSurfaceAssessment, len(got))
	for _, a := range got {
		byKey[a.Surface+"/"+a.Producer] = a
	}

	for _, key := range []string{"mcp_stdio/taint", "mcp_http_upstream/taint", "mcp_http_listener/taint", "mcp_ws/taint"} {
		if a := byKey[key]; a.Answerability != ApprovalAnswerabilityUnreachableClosed {
			t.Errorf("%s with session_profiling=false = %q, want unreachable_fail_closed", key, a.Answerability)
		}
	}
	if a := byKey["mcp_stdio/defer"]; a.Answerability != ApprovalAnswerabilityOperatorAPIGrant {
		t.Errorf("mcp_stdio/defer with defer=true + api_listen + token = %q, want operator_api_grantable", a.Answerability)
	}
	if a := byKey["forward_http/taint"]; a.Answerability != ApprovalAnswerabilityUnreachableClosed {
		t.Errorf("forward_http/taint with session_profiling=false = %q, want unreachable_fail_closed", a.Answerability)
	}

	// MCP HTTP listener with session_profiling=true + APIToken + caller auth
	// + empty APIListen MUST NOT inherit proxyAdminAPI (pipelock mcp proxy
	// requires api_listen). Control with APIListen set MUST be grantable.
	authTrue := true
	cfgNoListen := Defaults()
	cfgNoListen.Taint.Enabled = true
	cfgNoListen.SessionProfiling.Enabled = true
	cfgNoListen.KillSwitch.APIListen = ""
	cfgNoListen.KillSwitch.APIToken = "synthetic-operator-token"
	gotNoListen := cfgNoListen.AssessApprovalReachability(ApprovalReachabilityContext{
		RuntimeSurface:            "mcp_http_listener",
		MCPListenerAuthConfigured: &authTrue,
	})
	if len(gotNoListen) != 1 || gotNoListen[0].Answerability != ApprovalAnswerabilityUnreachableClosed {
		t.Fatalf("mcp_http_listener without api_listen = %+v, want unreachable_fail_closed", gotNoListen)
	}

	cfgWithListen := cfgNoListen.Clone()
	cfgWithListen.KillSwitch.APIListen = "127.0.0.1:9999"
	gotWithListen := cfgWithListen.AssessApprovalReachability(ApprovalReachabilityContext{
		RuntimeSurface:            "mcp_http_listener",
		MCPListenerAuthConfigured: &authTrue,
	})
	if len(gotWithListen) != 1 || gotWithListen[0].Answerability != ApprovalAnswerabilityOperatorAPIGrant {
		t.Fatalf("mcp_http_listener with api_listen + caller auth = %+v, want operator_api_grantable", gotWithListen)
	}
}

// Only listener or source_cidrs binding yields the "bound" identity grade that
// carries a verified task subject on the HTTP proxy. A header-matched profile
// or a bound default identity is "matched"/"config-default" at runtime and gets
// no task subject, so the assessment must not claim an exact grant is possible.
func TestAssessApprovalReachability_OnlyInfrastructureBindingIsGrantable(t *testing.T) {
	newCfg := func() *Config {
		cfg := Defaults()
		cfg.ForwardProxy.Enabled = true
		cfg.Taint.Enabled = true
		cfg.Taint.Policy = ModeBalanced
		cfg.SessionProfiling.Enabled = true
		cfg.KillSwitch.APIToken = "synthetic-operator-token"
		return cfg
	}
	cases := []struct {
		name  string
		setup func(*Config)
		want  ApprovalAnswerability
	}{
		{"header_matched_profile_only", func(c *Config) { c.Agents = map[string]AgentProfile{"worker": {}} }, ApprovalAnswerabilityUnreachableClosed},
		{"bound_default_identity_only", func(c *Config) {
			c.Agents = map[string]AgentProfile{"worker": {}}
			c.DefaultAgentIdentity = "worker"
			c.BindDefaultAgentIdentity = true
		}, ApprovalAnswerabilityUnreachableClosed},
		{"listener_bound", func(c *Config) {
			c.Agents = map[string]AgentProfile{"worker": {Listeners: []string{"127.0.0.1:18081"}}}
		}, ApprovalAnswerabilityOperatorAPIGrant},
		{"source_cidr_bound", func(c *Config) {
			c.Agents = map[string]AgentProfile{"worker": {SourceCIDRs: []string{"10.0.0.0/24"}}}
		}, ApprovalAnswerabilityOperatorAPIGrant},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := newCfg()
			tc.setup(cfg)
			for _, surface := range []string{"forward_http", "tls_intercept"} {
				cfg.TLSInterception.Enabled = surface == "tls_intercept"
				got := cfg.AssessApprovalReachability(ApprovalReachabilityContext{RuntimeSurface: surface})
				if len(got) != 1 || got[0].Answerability != tc.want {
					t.Fatalf("%s = %+v, want answerability %s", surface, got, tc.want)
				}
			}
		})
	}
}

func TestAssessApprovalReachability_MCPHTTPListenerRequiresCallerAuth(t *testing.T) {
	boolPtr := func(v bool) *bool { return &v }
	newCfg := func() *Config {
		cfg := Defaults()
		cfg.Taint.Enabled = true
		cfg.Taint.Policy = ModeBalanced
		cfg.SessionProfiling.Enabled = true
		cfg.KillSwitch.APIListen = "127.0.0.1:9999"
		cfg.KillSwitch.APIToken = "synthetic-operator-token"
		return cfg
	}

	cases := []struct {
		name         string
		setup        func(*Config)
		listenerAuth *bool
		taskAPI      *bool
		want         ApprovalAnswerability
		wantSubstr   string
	}{
		{
			name:       "static_no_mcp_door",
			want:       ApprovalAnswerabilityUnreachableClosed,
			wantSubstr: "no listener caller authentication",
		},
		{
			name: "static_mcp_door_empty_enrollments",
			setup: func(c *Config) {
				c.MCPDoor.Enabled = true
			},
			want:       ApprovalAnswerabilityUnreachableClosed,
			wantSubstr: "no listener caller authentication",
		},
		{
			name: "static_mcp_door_with_enrollment",
			setup: func(c *Config) {
				c.MCPDoor.Enabled = true
				c.MCPDoor.Enrollments = []MCPDoorEnrollment{{Subject: "agent-a", ClientID: "client-a"}}
			},
			want:       ApprovalAnswerabilityOperatorAPIGrant,
			wantSubstr: "authenticated caller sessions",
		},
		{
			name:         "runtime_bearer_token_with_task_api",
			listenerAuth: boolPtr(true),
			want:         ApprovalAnswerabilityOperatorAPIGrant,
			wantSubstr:   "authenticated caller sessions",
		},
		{
			name:         "runtime_bearer_token_without_task_api",
			listenerAuth: boolPtr(true),
			taskAPI:      boolPtr(false),
			want:         ApprovalAnswerabilityUnreachableClosed,
			wantSubstr:   "no authenticated MCP task API",
		},
		{
			name:         "runtime_unauthenticated_with_task_api",
			listenerAuth: boolPtr(false),
			want:         ApprovalAnswerabilityUnreachableClosed,
			wantSubstr:   "no listener caller authentication",
		},
		{
			name:         "runtime_neither_task_api_nor_auth",
			listenerAuth: boolPtr(false),
			taskAPI:      boolPtr(false),
			want:         ApprovalAnswerabilityUnreachableClosed,
			wantSubstr:   "no authenticated MCP task API",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := newCfg()
			if tc.setup != nil {
				tc.setup(cfg)
			}
			got := cfg.AssessApprovalReachability(ApprovalReachabilityContext{
				RuntimeSurface:            "mcp_http_listener",
				MCPTaskAPIConfigured:      tc.taskAPI,
				MCPListenerAuthConfigured: tc.listenerAuth,
			})
			if len(got) != 1 || got[0].Answerability != tc.want || !strings.Contains(got[0].Detail, tc.wantSubstr) {
				t.Fatalf("mcp_http_listener = %+v, want answerability=%s containing %q", got, tc.want, tc.wantSubstr)
			}
		})
	}
}

func TestValidate_LegacyAskActionsLoadWithDeprecationWarnings(t *testing.T) {
	cfg := Defaults()
	cfg.ResponseScanning.Enabled = true
	cfg.ResponseScanning.Action = ActionAsk
	cfg.SessionProfiling.Enabled = true
	cfg.BehavioralBaseline.Enabled = true
	cfg.BehavioralBaseline.ProfileDir = t.TempDir()
	cfg.BehavioralBaseline.DeviationAction = ActionAsk

	warnings, err := cfg.ValidateWithWarnings()
	if err != nil {
		t.Fatalf("legacy ask config should validate cleanly, got err: %v", err)
	}
	var sawResp, sawBase bool
	for _, w := range warnings {
		if w.Field == "response_scanning.action" && strings.Contains(w.Message, "deprecated") {
			sawResp = true
		}
		if w.Field == "behavioral_baseline.deviation_action" &&
			strings.Contains(w.Message, "deprecated") &&
			strings.Contains(w.Message, "fails closed as \"block\" on HTTP and failed MCP checks") &&
			strings.Contains(w.Message, "completed MCP deviations are observed as \"warn\" when enforce is false") {
			sawBase = true
		}
	}
	if !sawResp || !sawBase {
		t.Fatalf("expected deprecation warnings for response_scanning.action and behavioral_baseline.deviation_action, got: %+v", warnings)
	}
}

func TestAssessApprovalReachability_MCPBaselineAskAuditModeObserved(t *testing.T) {
	cfg := Defaults()
	enforce := false
	cfg.Enforce = &enforce
	cfg.Taint.Enabled = false
	cfg.SessionProfiling.Enabled = true
	cfg.BehavioralBaseline.Enabled = true
	cfg.BehavioralBaseline.ProfileDir = t.TempDir()
	cfg.BehavioralBaseline.DeviationAction = ActionAsk
	cfg.MCPInputScanning.Enabled = true
	cfg.MCPInputScanning.Action = ActionWarn

	got := cfg.AssessApprovalReachability(ApprovalReachabilityContext{})
	byKey := make(map[string]ApprovalSurfaceAssessment, len(got))
	for _, a := range got {
		byKey[a.Surface+"/"+a.Producer] = a
	}
	for _, surface := range []string{"mcp_stdio", "mcp_http_upstream", "mcp_http_listener", "mcp_ws"} {
		a, ok := byKey[surface+"/mcp_input_or_baseline"]
		if !ok {
			t.Fatalf("missing %s/mcp_input_or_baseline", surface)
		}
		if !a.AuditObserved || !strings.Contains(a.Detail, "observed as warn while enforce=false") {
			t.Errorf("%s audit baseline ask = %+v, want AuditObserved=true with audit-mode detail", surface, a)
		}
	}
}

func TestAssessApprovalReachability_RuntimeSurfacesMarksExplicitAskWarn(t *testing.T) {
	cfg := Defaults()
	cfg.Taint.Enabled = false
	cfg.ResponseScanning.Enabled = true
	cfg.ResponseScanning.Action = ActionAsk
	cfg.SessionProfiling.Enabled = true
	cfg.BehavioralBaseline.Enabled = true
	cfg.BehavioralBaseline.ProfileDir = t.TempDir()
	cfg.BehavioralBaseline.DeviationAction = ActionAsk
	cfg.MCPInputScanning.Enabled = true
	cfg.MCPInputScanning.Action = ActionBlock
	cfg.Defer.Enabled = true
	cfg.MCPToolPolicy.Enabled = true
	cfg.MCPToolPolicy.Rules = []ToolPolicyRule{{Name: "defer-writes", ToolPattern: "^write_", Action: ActionDefer}}

	// Full-config doctor context keeps ExplicitAskWarn false on shared MCP
	// response/baseline ask and unsupported-transport defer notices.
	unscoped := cfg.AssessApprovalReachability(ApprovalReachabilityContext{})
	unscopedByKey := make(map[string]ApprovalSurfaceAssessment, len(unscoped))
	for _, a := range unscoped {
		unscopedByKey[a.Surface+"/"+a.Producer] = a
	}
	for _, key := range []string{
		"mcp_http_listener/response_scanning",
		"mcp_http_listener/mcp_input_or_baseline",
		"mcp_http_listener/defer",
		"mcp_ws/response_scanning",
		"mcp_ws/mcp_input_or_baseline",
		"mcp_ws/defer",
	} {
		if a, ok := unscopedByKey[key]; !ok || a.ExplicitAskWarn {
			t.Errorf("unscoped %s = (%+v, ok=%v), want ExplicitAskWarn=false", key, a, ok)
		}
	}

	// Multi-surface runtime scoping (e.g., pipelock run --mcp-listen) must mark
	// explicit asks and unsupported defer on every included MCP surface.
	scoped := cfg.AssessApprovalReachability(ApprovalReachabilityContext{
		RuntimeSurfaces: []string{"forward_http", "mcp_stdio", "mcp_http_upstream", "mcp_http_listener", "mcp_ws"},
	})
	scopedByKey := make(map[string]ApprovalSurfaceAssessment, len(scoped))
	for _, a := range scoped {
		scopedByKey[a.Surface+"/"+a.Producer] = a
	}
	for _, key := range []string{
		"mcp_stdio/response_scanning",
		"mcp_stdio/mcp_input_or_baseline",
		"mcp_http_upstream/response_scanning",
		"mcp_http_upstream/mcp_input_or_baseline",
		"mcp_http_listener/response_scanning",
		"mcp_http_listener/mcp_input_or_baseline",
		"mcp_http_listener/defer",
		"mcp_ws/response_scanning",
		"mcp_ws/mcp_input_or_baseline",
		"mcp_ws/defer",
	} {
		if a, ok := scopedByKey[key]; !ok || !a.ExplicitAskWarn {
			t.Errorf("RuntimeSurfaces %s = (%+v, ok=%v), want ExplicitAskWarn=true", key, a, ok)
		}
	}
}

// Defaults share one line at start. A check the operator set to ask, or a defer
// rule, keeps its full notice on every surface.
func TestStartupApprovalNotices(t *testing.T) {
	unreachable := ApprovalAnswerabilityUnreachableClosed
	taint := ApprovalSurfaceAssessment{Surface: "forward_http", Producer: "taint", Answerability: unreachable, Detail: "taint detail"}
	tunnel := ApprovalSurfaceAssessment{Surface: "connect_passthrough", Producer: "transport", Answerability: ApprovalAnswerabilityUnsupportedOpaque, Detail: "tunnel detail"}
	ask := ApprovalSurfaceAssessment{Surface: "fetch", Producer: "response_scanning", Answerability: unreachable, ExplicitAskWarn: true, Detail: "ask detail"}
	hold := ApprovalSurfaceAssessment{Surface: "mcp_stdio", Producer: "defer", Answerability: unreachable, Detail: "defer detail"}
	reachable := ApprovalSurfaceAssessment{Surface: "mcp_stdio", Producer: "taint", Answerability: ApprovalAnswerabilityOperatorAPIGrant, Detail: "reachable"}
	for _, tc := range []struct {
		name string
		in   []ApprovalSurfaceAssessment
		want []string
	}{
		{"nothing to say", []ApprovalSurfaceAssessment{reachable}, nil},
		{"defaults only", []ApprovalSurfaceAssessment{taint, tunnel}, []string{ApprovalStartupNotice}},
		{"operator choices only", []ApprovalSurfaceAssessment{ask, hold}, []string{"fetch/response_scanning: ask detail", "mcp_stdio/defer: defer detail"}},
		{"both", []ApprovalSurfaceAssessment{taint, ask}, []string{"fetch/response_scanning: ask detail", ApprovalStartupNotice}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := StartupApprovalNotices(tc.in); !slices.Equal(got, tc.want) {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}
