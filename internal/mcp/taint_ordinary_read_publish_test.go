// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

// After an ordinary read, balanced lets an unknown or write-named tool on an
// external MCP server through; strict holds both, and hostile exposure holds
// both under balanced.
func TestEvaluateMCPTaintExternalServerAfterOrdinaryRead(t *testing.T) {
	// An unrecognised tool name has no publish evidence on the MCP stdio-style
	// path, so it was never held; a write-named tool is a publish.
	calls := []struct {
		name, tool, args string
		wantClass        session.ActionClass
		wantReason       string
	}{
		{"unknown_tool", "vendor_frobnicate", `{"id":"1"}`, session.ActionClassUnknown, "no_taint_escalation_required"},
		{"write_named_tool", "create_item", `{"title":"x"}`, session.ActionClassPublish, session.TaintPublishObservedReason},
	}
	for _, tc := range calls {
		t.Run(tc.name, func(t *testing.T) {
			evaluate := func(policy string, hostile bool) taintDecision {
				cfg := config.Defaults()
				cfg.Taint.Enabled = true
				cfg.Taint.Policy = policy
				opts := MCPProxyOpts{Scanner: testScannerWithAction(t, config.ActionWarn), Rec: &taintRecorder{}, TaintCfg: &cfg.Taint, TaintExternalSource: true, Transport: transportMCPHTTP}
				observeMCPResponseTaint(opts, hostile)
				return evaluateMCPTaint(opts, tc.tool, tc.args)
			}

			balanced := evaluate(config.ModeBalanced, false)
			if balanced.ActionClass != tc.wantClass || balanced.Result.Decision != session.PolicyAllow || balanced.Result.Reason != tc.wantReason || balanced.Risk.Level != session.TaintExternalUntrusted {
				t.Fatalf("balanced ordinary: class=%s %+v level=%s, want %s allow %s", balanced.ActionClass, balanced.Result, balanced.Risk.Level, tc.wantClass, tc.wantReason)
			}
			hostile := evaluate(config.ModeBalanced, true)
			if hostile.Risk.Level != session.TaintExternalHostile || hostile.Result.Decision == session.PolicyAllow {
				t.Fatalf("balanced hostile: level=%s %+v, want refusal", hostile.Risk.Level, hostile.Result)
			}
			strict := evaluate(config.ModeStrict, false)
			if tc.wantClass == session.ActionClassPublish && (strict.Result.Decision != session.PolicyAsk || strict.Result.Reason != session.TaintExternalPublishAfterUntrustedReason) {
				t.Fatalf("strict ordinary: %+v, want ask %s", strict.Result, session.TaintExternalPublishAfterUntrustedReason)
			}
		})
	}
}
