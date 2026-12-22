// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package session_test

import (
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/session"
)

// Balanced allows an ordinary publish after an untrusted read, so a call that
// also carries exec evidence or a protected target must not lose that evidence
// by matching a generic publish rule first.
func TestClassifyMCPToolCall_PublishKeepsStrongerEvidence(t *testing.T) {
	protected := []string{"*/protected/*", "*/.github/workflows/*"}
	for _, tc := range []struct {
		name, tool, args string
		external         bool
		class            session.ActionClass
		sensitivity      session.ActionSensitivity
		want             session.PolicyDecision
	}{
		{"exec_with_method", "custom_op", `{"command":"touch /tmp/result","method":"POST"}`, false, session.ActionClassExec, session.SensitivityProtected, session.PolicyAsk},
		{"exec_with_publish_name", "send_job", `{"script":"touch /tmp/result"}`, false, session.ActionClassExec, session.SensitivityProtected, session.PolicyAsk},
		{"exec_with_network_key", "custom_op", `{"cmd":"touch /tmp/result","payload":"x"}`, false, session.ActionClassExec, session.SensitivityProtected, session.PolicyAsk},
		{"exec_in_external_write", "update_job", `{"id":"1","command":"touch /tmp/result"}`, true, session.ActionClassExec, session.SensitivityProtected, session.PolicyAsk},
		{"protected_url_with_method", "http_request", `{"url":"https://api.vendor.example/protected/item","method":"DELETE"}`, false, session.ActionClassPublish, session.SensitivityProtected, session.PolicyAsk},
		{"protected_path_with_publish_name", "send_file", `{"path":"/srv/repo/.github/workflows/ci.yml"}`, false, session.ActionClassPublish, session.SensitivityProtected, session.PolicyAsk},
		{"protected_path_with_network_key", "custom_op", `{"path":"/srv/repo/.github/workflows/ci.yml","payload":"x"}`, false, session.ActionClassPublish, session.SensitivityProtected, session.PolicyAsk},
		{"ordinary_url_with_method", "http_request", `{"url":"https://api.vendor.example/item","method":"DELETE"}`, false, session.ActionClassPublish, session.SensitivityElevated, session.PolicyAllow},
		{"ordinary_publish_name", "send_message", `{"text":"run the command in /srv/protected/x"}`, false, session.ActionClassPublish, session.SensitivityElevated, session.PolicyAllow},
		{"ordinary_external_write", "update_issue", `{"id":"1","title":"x"}`, true, session.ActionClassPublish, session.SensitivityElevated, session.PolicyAllow},
		// A local workspace edit that mentions a command stays a local write.
		{"local_write_unchanged", "write_file", `{"path":"docs/a.md","content":"x","command":"none"}`, false, session.ActionClassWrite, session.SensitivityNormal, session.PolicyAllow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := session.ClassifyMCPToolCallWithOptions(tc.tool, tc.args, protected, nil, session.ClassificationOptions{ExternalMCPServer: tc.external})
			decision := session.PolicyMatrix{Profile: "balanced"}.EvaluateWithOptions(session.TaintExternalUntrusted, got.Class, got.Sensitivity, session.AuthorityUserBroad, session.PolicyEvaluateOptions{ClassificationConfident: got.Confident})
			if got.Class != tc.class || got.Sensitivity < tc.sensitivity || decision.Decision != tc.want {
				t.Fatalf("class=%s sensitivity=%s decision=%s (%s), want %s %s %s", got.Class, got.Sensitivity, decision.Decision, decision.Reason, tc.class, tc.sensitivity, tc.want)
			}
		})
	}
}
