// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"strings"
	"testing"
)

func TestOnlyContentFindings(t *testing.T) {
	for _, tc := range []struct {
		name  string
		kinds []HostileFindingKind
		want  bool
	}{
		{"empty", nil, false},
		{"dlp", []HostileFindingKind{FindingDLP}, true},
		{"url_entropy", []HostileFindingKind{FindingURL, FindingEntropy}, true},
		{"wording_only", []HostileFindingKind{FindingWording}, false},
		{"url_with_wording", []HostileFindingKind{FindingURL, FindingWording}, false},
		{"dlp_with_drift", []HostileFindingKind{FindingDLP, FindingToolDrift}, false},
		{"dlp_with_incomplete", []HostileFindingKind{FindingDLP, FindingInspectionIncomplete}, false},
		{"unattributed", []HostileFindingKind{FindingUnattributed}, false},
		{"unknown_label", []HostileFindingKind{"future_kind"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := OnlyContentFindings(tc.kinds); got != tc.want {
				t.Fatalf("OnlyContentFindings(%v)=%t, want %t", tc.kinds, got, tc.want)
			}
		})
	}
}

func TestContentFindingsAsWarningsKeepEvidenceWithoutHostile(t *testing.T) {
	for _, tc := range []struct {
		name        string
		kinds       []HostileFindingKind
		promptHit   bool
		wantHostile bool
	}{
		{"dlp", []HostileFindingKind{FindingDLP}, false, false},
		{"url_and_entropy", []HostileFindingKind{FindingURL, FindingEntropy}, false, false},
		// Instructions next to a URL or secret are a mixed event and still latch.
		{"url_and_wording", []HostileFindingKind{FindingURL, FindingWording}, false, true},
		{"dlp_and_wording", []HostileFindingKind{FindingDLP, FindingWording}, false, true},
		// Evidence that is not a secret does not make wording a mixed event.
		{"informational", []HostileFindingKind{FindingDLPInformational}, false, false},
		{"informational_and_wording", []HostileFindingKind{FindingDLPInformational, FindingWording}, false, false},
		{"informational_wording_and_dlp", []HostileFindingKind{FindingDLPInformational, FindingWording, FindingDLP}, false, true},
		{"informational_wording_and_url", []HostileFindingKind{FindingDLPInformational, FindingWording, FindingURL}, false, true},
		{"informational_wording_and_incomplete", []HostileFindingKind{FindingDLPInformational, FindingWording, FindingInspectionIncomplete}, false, true},
		{"informational_and_drift", []HostileFindingKind{FindingDLPInformational, FindingToolDrift}, false, true},
		{"wording_with_prompt_hit", []HostileFindingKind{FindingWording}, true, true},
		{"entropy_with_prompt_hit", []HostileFindingKind{FindingEntropy}, true, false},
		{"tool_drift", []HostileFindingKind{FindingToolDrift}, false, true},
		{"dlp_and_provenance", []HostileFindingKind{FindingDLP, FindingToolProvenance}, false, true},
		{"incomplete_inspection", []HostileFindingKind{FindingInspectionIncomplete}, false, true},
		{"unknown_label", []HostileFindingKind{"future_kind"}, false, true},
		{"prompt_hit_without_cause", nil, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obs := ClassifyMCPResponseFindings("mcp_response", true, tc.kinds)
			obs.PromptHit = obs.PromptHit || tc.promptHit
			var sr SessionRisk
			sr.Observe(obs.WithContentFindingsAsWarnings())
			if hostile := sr.Level >= TaintExternalHostile || sr.PromptHit; hostile != tc.wantHostile {
				t.Fatalf("level=%s prompt_hit=%t, want hostile=%t", sr.Level, sr.PromptHit, tc.wantHostile)
			}
			if len(tc.kinds) > 0 && len(sr.HostileFindingKinds()) == 0 {
				t.Fatalf("finding evidence dropped: %+v", sr)
			}
			if !tc.wantHostile && (sr.Level != TaintExternalUntrusted || !sr.Contaminated) {
				t.Fatalf("content warning lost source exposure: level=%s contaminated=%t", sr.Level, sr.Contaminated)
			}
		})
	}
	// Without the opt-in, the same content finding still latches (strict).
	var strict SessionRisk
	strict.Observe(ClassifyMCPResponseFindings("mcp_response", true, []HostileFindingKind{FindingDLP}))
	if strict.Level != TaintExternalHostile || !strict.PromptHit {
		t.Fatalf("unopted DLP observation level=%s prompt_hit=%t, want hostile", strict.Level, strict.PromptHit)
	}
	var strictMixed SessionRisk
	strictMixed.Observe(ClassifyMCPResponseFindings("mcp_response", true, []HostileFindingKind{FindingDLPInformational, FindingWording}))
	if strictMixed.Level != TaintExternalHostile || !strictMixed.PromptHit {
		t.Fatalf("strict informational evidence with wording level=%s prompt_hit=%t, want hostile", strictMixed.Level, strictMixed.PromptHit)
	}
	if got, want := strictMixed.HostileCause(), "informational DLP, prompt-injection wording"; !strings.Contains(got, want) {
		t.Errorf("cause=%q, want it to name %q", got, want)
	}
	// A later content warning never clears an earlier hostile latch.
	strict.Observe(ClassifyMCPResponseFindings("mcp_response", true, []HostileFindingKind{FindingDLP}).WithContentFindingsAsWarnings())
	if strict.Level != TaintExternalHostile || !strict.PromptHit {
		t.Fatalf("content warning cleared hostile: level=%s prompt_hit=%t", strict.Level, strict.PromptHit)
	}
}
