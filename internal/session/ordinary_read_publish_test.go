// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package session_test

import (
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/session"
)

// An ordinary untrusted read proves only that outside content was seen. Under
// balanced it must not hold a later publish-class action, matching the write
// and network tiers. Every stronger signal keeps its hold.
func TestPolicyMatrix_PublishAfterOrdinaryRead(t *testing.T) {
	confident := session.PolicyEvaluateOptions{ClassificationConfident: true}
	failSafe := session.PolicyEvaluateOptions{FailSafeClassification: true}
	redirect := session.PolicyEvaluateOptions{ClassificationConfident: true, AutomaticRedirect: true}
	taskCheck := session.PolicyEvaluateOptions{ClassificationConfident: true, CheckTaskPermission: true}

	tests := []struct {
		name        string
		profile     string
		level       session.TaintLevel
		sensitivity session.ActionSensitivity
		opts        session.PolicyEvaluateOptions
		want        session.PolicyDecision
		reason      string
	}{
		{"balanced_normal", "balanced", session.TaintExternalUntrusted, session.SensitivityNormal, confident, session.PolicyAllow, session.TaintPublishObservedReason},
		{"balanced_elevated", "balanced", session.TaintExternalUntrusted, session.SensitivityElevated, confident, session.PolicyAllow, session.TaintPublishObservedReason},
		{"default_profile", "", session.TaintExternalUntrusted, session.SensitivityNormal, confident, session.PolicyAllow, session.TaintPublishObservedReason},
		{"balanced_protected", "balanced", session.TaintExternalUntrusted, session.SensitivityProtected, confident, session.PolicyAsk, session.TaintExternalPublishAfterUntrustedReason},
		{"balanced_fail_safe_low_confidence", "balanced", session.TaintExternalUntrusted, session.SensitivityNormal, failSafe, session.PolicyAsk, session.TaintExternalPublishAfterUntrustedReason},
		{"balanced_automatic_redirect", "balanced", session.TaintExternalUntrusted, session.SensitivityNormal, redirect, session.PolicyAsk, session.TaintExternalPublishAfterUntrustedReason},
		{"balanced_hostile", "balanced", session.TaintExternalHostile, session.SensitivityNormal, confident, session.PolicyBlock, "sensitive_action_after_hostile_external_exposure"},
		{"balanced_hostile_task_check", "balanced", session.TaintExternalHostile, session.SensitivityNormal, taskCheck, session.PolicyAsk, session.TaskPermissionRequired},
		{"strict_normal", "strict", session.TaintExternalUntrusted, session.SensitivityNormal, confident, session.PolicyAsk, session.TaintExternalPublishAfterUntrustedReason},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := session.PolicyMatrix{Profile: tt.profile}.EvaluateWithOptions(tt.level, session.ActionClassPublish, tt.sensitivity, session.AuthorityUserBroad, tt.opts)
			if got.Decision != tt.want || got.Reason != tt.reason {
				t.Fatalf("got %s %s, want %s %s", got.Decision, got.Reason, tt.want, tt.reason)
			}
		})
	}
}
