// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

// genericPublish is the classifier return used for a method or publish-shaped
// call that is not an external write. A protected path on that call has to
// stay in the override refs, or a trust override for the URL (or the bare
// tool, when there is no URL) clears a target it never named.
func TestGenericPublishProtectedPathSurvivesNarrowOverride(t *testing.T) {
	t.Parallel()
	const (
		pageURL = "https://api.vendor.example/pages/7"
		guarded = "/repo/auth/policy.json"
	)
	both := `{"path":"` + guarded + `","url":"` + pageURL + `","method":"DELETE"}`
	pathOnly := `{"path":"` + guarded + `","method":"DELETE"}`
	urlOnly := `{"url":"` + pageURL + `","method":"DELETE"}`

	urlOverride := []config.TaintTrustOverride{{
		Scope:       "action",
		ActionMatch: "*api.vendor.example*",
		Reason:      "pages API only",
	}}
	// One action pattern has to match every ref. This names the tool's
	// targets, so it covers the URL and the protected path together.
	bothOverride := []config.TaintTrustOverride{{
		Scope:       "action",
		ActionMatch: "mcp:http_request:*",
		Reason:      "this tool's named targets",
	}}
	toolOverride := []config.TaintTrustOverride{{
		Scope:       "action",
		ActionMatch: "mcp:http_request",
		Reason:      "the tool, no target",
	}}

	cases := []struct {
		name   string
		args   string
		grants []config.TaintTrustOverride
		want   session.PolicyDecision
	}{
		{"url_override_keeps_protected_path", both, urlOverride, session.PolicyAsk},
		{"both_targets_named_allows", both, bothOverride, session.PolicyAllow},
		{"tool_only_keeps_protected_path", pathOnly, toolOverride, session.PolicyAsk},
		{"ordinary_url_clears", urlOnly, urlOverride, session.PolicyAllow},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := config.Defaults()
			cfg.Taint.Enabled = true
			cfg.Taint.Policy = config.ModeBalanced
			cfg.Taint.ProtectedPaths = []string{"*/auth/*"}
			cfg.Taint.TrustOverrides = tc.grants
			rec := &taintRecorder{}
			rec.ObserveRisk(session.RiskObservation{Source: session.TaintSourceRef{Level: session.TaintExternalUntrusted}})
			opts := MCPProxyOpts{Rec: rec, TaintCfg: &cfg.Taint, Transport: transportMCPStdio}
			got := evaluateMCPTaskTaint(opts, "http_request", tc.args, session.TaskAction{})
			if got.ActionClass != session.ActionClassPublish {
				t.Fatalf("class = %s, want publish (refs %v)", got.ActionClass, got.OverrideRefs)
			}
			if got.Result.Decision != tc.want {
				t.Fatalf("decision = %s (%s) refs=%v, want %s", got.Result.Decision, got.Result.Reason, got.OverrideRefs, tc.want)
			}
		})
	}
}
