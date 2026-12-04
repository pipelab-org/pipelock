// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/hitl"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

// TestApprovalBaseline_MCPTruthfulHints verifies the Slice 1 diagnosis-only
// MCP baseline across B3 (non-path SaaS calendar/mail tools), B4 (remote/HTTP
// listener verified vs anonymous), and B8 (ambiguous tools): truthful surface
// remedies, zero argument/canary leakage in hints, and identical allow/block
// decisions.
func TestApprovalBaseline_MCPTruthfulHints(t *testing.T) {
	t.Parallel()
	const syntheticCanary = "CANARY-MCP-ARG-77aa88bb-DO-NOT-ECHO"

	t.Run("B3_non_path_tool_hostile_branches_operator_grant_vs_config_scope_vs_unsupported", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name            string
			taskOperatorAPI bool
			taskSubject     string
			wantRemedy      session.TaintRefusalRemedy
		}{
			{
				name:            "verified_with_operator_api",
				taskOperatorAPI: true,
				taskSubject:     "mcp:calendar-server",
				wantRemedy:      session.TaintRemedyOperatorGrant,
			},
			{
				name:            "verified_without_operator_api",
				taskOperatorAPI: false,
				taskSubject:     "mcp:calendar-server",
				wantRemedy:      session.TaintRemedyConfigScope,
			},
			{
				name:            "unbound_subject_unsupported_surface",
				taskOperatorAPI: true,
				taskSubject:     "",
				wantRemedy:      session.TaintRemedyUnsupportedSurface,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				approver := hitl.New(1, hitl.WithTerminal(false))
				t.Cleanup(approver.Close)

				taintCfg := config.Defaults().Taint
				taintCfg.Enabled = true
				taintCfg.Policy = config.ModeBalanced

				opts := MCPProxyOpts{
					Approver:        approver,
					TaintCfg:        &taintCfg,
					TaskOperatorAPI: tc.taskOperatorAPI,
					taskSubject:     tc.taskSubject,
					ServerBinding:   "calendar-mcp",
				}
				rawReq := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"manage_event","arguments":{"calendar_id":"primary","summary":"` + syntheticCanary + `"}}}`)
				frame := ParseMCPFrame(rawReq)
				decision := taintDecision{
					ActionClass: session.ActionClassWrite,
					Result:      session.PolicyDecisionResult{Decision: session.PolicyAsk, Reason: session.TaskPermissionRequired},
					taskAction:  mcpTaskAction(opts, frame),
				}

				if ok := resolveMCPTaskApproval(opts, &decision, "manage_event"); ok {
					t.Fatal("headless non-terminal approval must fail closed")
				}
				if !decision.approvalUnavailable {
					t.Fatal("expected approvalUnavailable=true on non-terminal stdin")
				}
				if decision.refusalRemedy != tc.wantRemedy {
					t.Fatalf("refusalRemedy = %v, want %v", decision.refusalRemedy, tc.wantRemedy)
				}

				wantHint := session.TaintApprovalUnavailableHintFor(session.ActionClassWrite, tc.wantRemedy)
				msg := decision.refusalMessage()
				if !strings.Contains(msg, wantHint) {
					t.Fatalf("refusalMessage = %q, missing hint %q", msg, wantHint)
				}
				if strings.Contains(msg, syntheticCanary) {
					t.Fatalf("refusalMessage leaked synthetic argument canary: %q", msg)
				}

				var data struct {
					Hint   string `json:"hint"`
					Remedy string `json:"remedy"`
				}
				if err := json.Unmarshal(decision.refusalData(), &data); err != nil {
					t.Fatalf("unmarshal refusalData: %v", err)
				}
				if data.Hint != wantHint || data.Remedy != tc.wantRemedy.String() {
					t.Fatalf("refusalData = %+v, want hint=%q remedy=%q", data, wantHint, tc.wantRemedy.String())
				}
				if strings.Contains(data.Hint, syntheticCanary) {
					t.Fatalf("refusalData leaked canary")
				}
			})
		}
	})

	t.Run("B8_ambiguous_tool_clean_allowed_and_untrusted_refusal_uses_config_scope", func(t *testing.T) {
		t.Parallel()
		taintCfg := config.Defaults().Taint
		taintCfg.Enabled = true
		taintCfg.Policy = config.ModeBalanced

		// Clean session: ambiguous tool allowed (no clean-session nag gate).
		cleanDecision := evaluateMCPTaint(MCPProxyOpts{TaintCfg: &taintCfg}, "sync_item", `{"id":"42","note":"`+syntheticCanary+`"}`)
		if cleanDecision.Result.Decision != session.PolicyAllow {
			t.Fatalf("clean session ambiguous tool decision = %v (%s), want allow", cleanDecision.Result.Decision, cleanDecision.Result.Reason)
		}

		// Non-hostile untrusted refusal carries config_scope remedy (MCP invocation
		// sessions reject /trust overrides), with zero arg leakage.
		untrusted := taintDecision{
			ActionClass:         session.ActionClassPublish,
			Result:              session.PolicyDecisionResult{Decision: session.PolicyBlock, Reason: "external_publish_after_untrusted_external_exposure"},
			approvalUnavailable: true,
			refusalRemedy:       session.TaintRemedyConfigScope,
		}
		var data struct {
			Hint   string `json:"hint"`
			Remedy string `json:"remedy"`
		}
		if err := json.Unmarshal(untrusted.refusalData(), &data); err != nil {
			t.Fatalf("unmarshal refusalData: %v", err)
		}
		wantHint := session.TaintApprovalUnavailableHintFor(session.ActionClassPublish, session.TaintRemedyConfigScope)
		if data.Hint != wantHint || data.Remedy != "config_scope" {
			t.Fatalf("untrusted MCP refusalData = %+v, want hint=%q remedy=config_scope", data, wantHint)
		}
		if strings.Contains(data.Hint, "operator session API") || strings.Contains(data.Hint, syntheticCanary) {
			t.Fatalf("unsafe or misleading untrusted MCP hint: %q", data.Hint)
		}
	})

	t.Run("B4_remote_http_listener_verified_vs_anonymous_stateless", func(t *testing.T) {
		t.Parallel()
		taintCfg := config.Defaults().Taint
		taintCfg.Enabled = true
		taintCfg.Policy = config.ModeBalanced

		approver := hitl.New(1, hitl.WithTerminal(false))
		t.Cleanup(approver.Close)
		rawReq := []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"create_ticket","arguments":{"body":"` + syntheticCanary + `"}}}`)
		frame := ParseMCPFrame(rawReq)

		// Anonymous/stateless listener request (empty taskSubject) reports unsupported_surface.
		anonOpts := MCPProxyOpts{
			Approver:        approver,
			TaintCfg:        &taintCfg,
			TaskOperatorAPI: true,
			taskSubject:     "",
			ServerBinding:   "remote-mcp",
			Transport:       "mcp_http_listener",
		}
		anonDecision := taintDecision{
			ActionClass: session.ActionClassPublish,
			Result:      session.PolicyDecisionResult{Decision: session.PolicyAsk, Reason: session.TaskPermissionRequired},
			taskAction:  mcpTaskAction(anonOpts, frame),
		}
		if resolveMCPTaskApproval(anonOpts, &anonDecision, "create_ticket") {
			t.Fatal("anonymous HTTP listener task approval must fail closed")
		}
		if anonDecision.refusalRemedy != session.TaintRemedyUnsupportedSurface {
			t.Fatalf("anonymous HTTP listener remedy = %v, want unsupported_surface", anonDecision.refusalRemedy)
		}

		// Verified HTTP listener session with operator task API reports operator_grant.
		verifiedOpts := anonOpts
		verifiedOpts.taskSubject = "mcp-http:verified-session"
		verifiedDecision := taintDecision{
			ActionClass: session.ActionClassPublish,
			Result:      session.PolicyDecisionResult{Decision: session.PolicyAsk, Reason: session.TaskPermissionRequired},
			taskAction:  mcpTaskAction(verifiedOpts, frame),
		}
		if resolveMCPTaskApproval(verifiedOpts, &verifiedDecision, "create_ticket") {
			t.Fatal("headless verified HTTP listener task approval must fail closed")
		}
		if verifiedDecision.refusalRemedy != session.TaintRemedyOperatorGrant {
			t.Fatalf("verified HTTP listener remedy = %v, want operator_grant", verifiedDecision.refusalRemedy)
		}
	})

	t.Run("audit_mode_permissive_taint_unchanged", func(t *testing.T) {
		t.Parallel()
		taintCfg := config.Defaults().Taint
		taintCfg.Enabled = true
		taintCfg.Policy = config.ModePermissive
		decision := evaluateMCPTaint(MCPProxyOpts{TaintCfg: &taintCfg, AuditMode: true}, "publish_post", `{"body":"`+syntheticCanary+`"}`)
		if decision.Result.Decision != session.PolicyAllow {
			t.Fatalf("audit/permissive MCP taint decision = %v (%s), want allow", decision.Result.Decision, decision.Result.Reason)
		}
		if decision.approvalUnavailable {
			t.Fatal("audit/permissive MCP decision must not mark approvalUnavailable")
		}
	})
}
