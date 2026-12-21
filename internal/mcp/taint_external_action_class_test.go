// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"context"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

// TestExternalVsLocalMCPActionClassification proves both sides of the
// three-layer MCP action-class model end-to-end through the MCP taint gates:
//  1. Outbound writes on remote/external MCP servers (and pinned SaaS tools
//     over stdio) classify as publish and trigger balanced taint approval.
//  2. Routine reads on external servers and local workspace edits on local
//     stdio servers remain allowed without extra prompts.
//  3. Operator-declared taint.mcp_tool_classes pins custom tools and overrides
//     non-secret/non-exec classification cleanly.
func TestExternalVsLocalMCPActionClassification(t *testing.T) {
	t.Parallel()

	taintedRecorder := func() *taintRecorder {
		rec := &taintRecorder{}
		rec.ObserveRisk(session.RiskObservation{
			Source: session.TaintSourceRef{
				URL:   "https://external.example/issue/123",
				Kind:  "http_response",
				Level: session.TaintExternalUntrusted,
			},
		})
		return rec
	}

	t.Run("remote_external_server_promotes_writes_but_allows_reads", func(t *testing.T) {
		t.Parallel()
		cfg := config.Defaults()
		// Strict keeps the ordinary-exposure publish hold these cases classify against.
		cfg.Taint.Policy = config.ModeStrict
		cfg.Taint.MCPToolClasses = map[string]string{"edit_page": "write"}
		opts := MCPProxyOpts{
			Scanner:             testScannerWithAction(t, config.ActionWarn),
			Rec:                 taintedRecorder(),
			TaintCfg:            &cfg.Taint,
			TaintExternalSource: true,
			Transport:           transportMCPHTTP,
		}

		// Outbound write with arbitrary/dotted/camelCase spelling promotes to publish -> blocked headless.
		for _, msg := range []string{
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"create.comment","arguments":{"body":"posted"}}}`,
			`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"merge_request_update_notes","arguments":{"body":"note"}}}`,
			`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"edit_page","arguments":{"id":"p1","content":"v2"}}}`,
		} {
			blocked := scanHTTPInput([]byte(msg), &bytes.Buffer{}, "sess", "sess", opts)
			if blocked == nil {
				t.Fatalf("expected external write to be refused headless: %s", msg)
			}
		}

		// Balanced no longer holds the same writes after an ordinary read.
		balancedCfg := cfg.Clone()
		balancedCfg.Taint.Policy = config.ModeBalanced
		balancedOpts := opts
		balancedOpts.Rec = taintedRecorder()
		balancedOpts.TaintCfg = &balancedCfg.Taint
		for _, msg := range []string{
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"create.comment","arguments":{"body":"posted"}}}`,
			`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"edit_page","arguments":{"id":"p1","content":"v2"}}}`,
		} {
			if blocked := scanHTTPInput([]byte(msg), &bytes.Buffer{}, "sess", "sess", balancedOpts); blocked != nil {
				t.Fatalf("balanced external write after ordinary read blocked: %+v (%s)", blocked, msg)
			}
		}

		// Routine reads on the same external server stay allowed with zero prompts.
		for _, msg := range []string{
			`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"list_issues","arguments":{"owner":"o","repo":"r"}}}`,
			`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"get_ticket","arguments":{"id":"OPS-1"}}}`,
		} {
			if blocked := scanHTTPInput([]byte(msg), &bytes.Buffer{}, "sess", "sess", opts); blocked != nil {
				t.Fatalf("routine read on external server unexpectedly blocked: %+v (%s)", blocked, msg)
			}
		}
	})

	t.Run("local_stdio_workspace_edits_allowed_while_pinned_saas_tools_ask", func(t *testing.T) {
		t.Parallel()
		cfg := config.Defaults()
		// Strict keeps the ordinary-exposure publish hold these cases classify against.
		cfg.Taint.Policy = config.ModeStrict
		opts := MCPProxyOpts{
			Scanner:             testScannerWithAction(t, config.ActionWarn),
			Rec:                 taintedRecorder(),
			TaintCfg:            &cfg.Taint,
			TaintExternalSource: false,
			Transport:           transportMCPStdio,
		}

		// Local workspace edits stay ActionClassWrite -> allowed on normal workspace paths.
		localEdit := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"edit_file","arguments":{"path":"/repo/src/main.go","content":"ok"}}}`)
		evalLocal := EvaluateMCPInputGatesStdio(context.Background(), ParseMCPFrame(localEdit), localEdit, localEdit, nil, opts, config.ActionWarn, config.ActionBlock)
		if evalLocal.BlockingGate != "" || evalLocal.TaintDecision.ActionClass != session.ActionClassWrite {
			t.Fatalf("local edit_file unexpectedly gated: gate=%q decision=%+v", evalLocal.BlockingGate, evalLocal.TaintDecision)
		}

		// Pinned SaaS publication tools over local stdio (e.g. edit_issue_comment,
		// discussion_comment_write method=reply) still classify as publish and ask.
		for _, raw := range []string{
			`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"edit_issue_comment","arguments":{"comment_id":7,"body":"edited"}}}`,
			`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"discussion_comment_write","arguments":{"method":"reply","body":"replied"}}}`,
			`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"slack_reply_to_thread","arguments":{"channel":"C1","text":"hi"}}}`,
		} {
			msg := []byte(raw)
			evalPub := EvaluateMCPInputGatesStdio(context.Background(), ParseMCPFrame(msg), msg, msg, nil, opts, config.ActionWarn, config.ActionBlock)
			if evalPub.BlockingGate != blockingGateTaintAskDenied || evalPub.TaintDecision.ActionClass != session.ActionClassPublish {
				t.Fatalf("pinned SaaS tool %s: gate=%q decision=%+v, want taint ask denied / publish", raw, evalPub.BlockingGate, evalPub.TaintDecision)
			}
		}
	})

	t.Run("trusted_mcp_server_and_operator_mcp_tool_classes", func(t *testing.T) {
		t.Parallel()
		cfg := config.Defaults()
		// Strict keeps the ordinary-exposure publish hold these cases classify against.
		cfg.Taint.Policy = config.ModeStrict
		cfg.Taint.MCPToolClasses = map[string]string{
			"reply_to_threads": "publish",
			"edit_scratch":     "write",
		}

		// Operator-trusted external server keeps non-pinned writes as write, while
		// operator-pinned publish tool still asks.
		trustedOpts := MCPProxyOpts{
			Scanner:             testScannerWithAction(t, config.ActionWarn),
			Rec:                 taintedRecorder(),
			TaintCfg:            &cfg.Taint,
			TaintExternalSource: true,
			TaintTrustedSource:  true,
			Transport:           transportMCPStdio,
		}
		writeMsg := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"edit_scratch","arguments":{"path":"/tmp/a.txt"}}}`)
		if blocked := scanHTTPInput(writeMsg, &bytes.Buffer{}, "sess", "sess", trustedOpts); blocked != nil {
			t.Fatalf("trusted/write-pinned tool blocked: %+v", blocked)
		}
		pinnedPubMsg := []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"reply_to_threads","arguments":{"thread_id":"t1","body":"hi"}}}`)
		if blocked := scanHTTPInput(pinnedPubMsg, &bytes.Buffer{}, "sess", "sess", trustedOpts); blocked == nil {
			t.Fatal("operator-pinned publish tool reply_to_threads was not refused headless")
		}
	})
}

func TestTrustedRemoteWriteStillPublishes(t *testing.T) {
	for _, transport := range []string{transportMCPHTTP, "mcp_http_upstream", "mcp_http_listener", "mcp_ws"} {
		t.Run(transport, func(t *testing.T) {
			cfg := config.Defaults()
			rec := &taintRecorder{}
			rec.ObserveRisk(session.RiskObservation{Source: session.TaintSourceRef{Level: session.TaintExternalUntrusted}})
			opts := MCPProxyOpts{Rec: rec, TaintCfg: &cfg.Taint, TaintExternalSource: true, TaintTrustedSource: true, Transport: transport}
			got := evaluateMCPTaskTaint(opts, "edit_page", `{"path":"/tmp/page"}`, session.TaskAction{})
			if got.ActionClass != session.ActionClassPublish {
				t.Fatalf("class = %s, want publish", got.ActionClass)
			}
		})
	}
}

func TestExternalPublishURLOnlyOverrideDoesNotBypassProtectedPath(t *testing.T) {
	t.Parallel()
	cfg := config.Defaults()
	cfg.Taint.Enabled = true
	cfg.Taint.Policy = config.ModeBalanced
	cfg.Taint.ProtectedPaths = []string{"*/auth/*"}
	cfg.Taint.TrustOverrides = []config.TaintTrustOverride{{
		Scope:       "action",
		ActionMatch: "*api.vendor.example*",
		Reason:      "allow pages API only",
	}}

	rec := &taintRecorder{}
	rec.ObserveRisk(session.RiskObservation{Source: session.TaintSourceRef{Level: session.TaintExternalUntrusted}})
	opts := MCPProxyOpts{Rec: rec, TaintCfg: &cfg.Taint, TaintExternalSource: true, Transport: transportMCPHTTP}

	withProtectedPath := evaluateMCPTaskTaint(opts, "edit_page", `{"path":"/repo/auth/policy.json","url":"https://api.vendor.example/pages/7"}`, session.TaskAction{})
	if withProtectedPath.Result.Decision == session.PolicyAllow {
		t.Fatalf("URL-only override bypassed protected path: decision=%+v refs=%v", withProtectedPath.Result, withProtectedPath.OverrideRefs)
	}

	urlOnly := evaluateMCPTaskTaint(opts, "edit_page", `{"url":"https://api.vendor.example/pages/7"}`, session.TaskAction{})
	if urlOnly.Result.Decision != session.PolicyAllow {
		t.Fatalf("URL-only publication should match URL override: decision=%+v refs=%v", urlOnly.Result, urlOnly.OverrideRefs)
	}
}
