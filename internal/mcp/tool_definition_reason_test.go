// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/capture"
	"github.com/luckyPipewrench/pipelock/internal/mcp/tools"
)

func TestDeniedDefinitionDiagnostics(t *testing.T) {
	const remedy = "review baseline"
	for _, tt := range []struct {
		name                            string
		match                           tools.ToolScanMatch
		reason, logLabel, pattern, kind string
	}{
		{"repeat", tools.ToolScanMatch{RepeatRejection: true, DriftDetected: true, DriftCues: []string{tools.DriftCueNewTool}, ToolPoison: []string{"original"}}, "unchanged rejected tool definition", "unchanged rejected tool definition", "original", capture.KindToolDrift},
		{"new with scan finding", tools.ToolScanMatch{DriftDetected: true, DriftCues: []string{tools.DriftCueNewTool}, ToolPoison: []string{"current"}}, "new tool withheld", "new-tool withheld", "current", capture.KindToolDrift},
		{"new", tools.ToolScanMatch{DriftDetected: true, DriftCues: []string{tools.DriftCueNewTool}}, "new tool withheld; " + remedy, "new-tool withheld", "tool_new_withheld", capture.KindToolDrift},
		{"changed", tools.ToolScanMatch{DriftDetected: true, PreviousHash: "trusted", DriftCues: []string{"change"}}, "tool definition drift detected; " + remedy, "definition-drift", "tool_definition_drift", capture.KindToolDrift},
	} {
		t.Run(tt.name, func(t *testing.T) {
			result := tools.ToolScanResult{Matches: []tools.ToolScanMatch{tt.match}}
			var log strings.Builder
			tools.LogToolFindings(&log, 1, result)
			if !strings.Contains(log.String(), tt.logLabel) || (tt.match.RepeatRejection && (strings.Contains(log.String(), "new-tool") || strings.Contains(log.String(), "definition-drift") || !strings.Contains(log.String(), "original"))) {
				t.Errorf("log = %q", log.String())
			}
			if got := toolDefinitionReason(result, remedy); got != tt.reason {
				t.Errorf("reason = %q", got)
			}
			if got := toolReceiptPattern(result); got != tt.pattern {
				t.Errorf("receipt = %q", got)
			}
			findings := toolScanMatchesToFindings(result.Matches)
			if len(findings) == 0 || findings[len(findings)-1].Kind != tt.kind {
				t.Errorf("capture = %+v", findings)
			}
			if !result.HasNonWordingFinding() {
				t.Error("lost enforcement cue")
			}
		})
	}
}

func TestDeniedDefinitionHistory(t *testing.T) {
	b := tools.NewToolBaseline()
	in := tools.DefinitionEvaluation{Name: "example", Hash: "first", ReadOnly: true, RejectedByScan: true}
	b.EvaluateDefinition(in)
	in.ReadOnly = false
	if got := b.EvaluateDefinition(in); got.RepeatRejection || got.Promoted || got.Drifted {
		t.Fatalf("first = %+v", got)
	}
	in.EstablishedBeforeResponse = true
	in.BlockNewTools = true
	for range 2 {
		if got := b.EvaluateDefinition(in); !got.RepeatRejection || got.Detail != "" || got.Promoted || !got.NewTool || len(got.Cues) != 1 || got.Cues[0] != tools.DriftCueNewTool {
			t.Fatalf("repeat = %+v", got)
		}
	}
	in.Hash = "second"
	if got := b.EvaluateDefinition(in); got.RepeatRejection || !got.NewTool || got.Promoted {
		t.Fatalf("different = %+v", got)
	}
	b.ResetDriftState()
	if got := b.EvaluateDefinition(in); got.RepeatRejection {
		t.Fatal("reset retained rejection")
	}
	in.BlockNewTools = false
	in.RejectedByScan = false
	in.PromoteNew = true
	if got := b.EvaluateDefinition(in); got.RepeatRejection || !got.Promoted {
		t.Fatalf("promotion = %+v", got)
	}
	in.Hash = "third"
	in.Classify = func(string, bool) []string { return []string{"change"} }
	if got := b.EvaluateDefinition(in); got.NewTool || got.RepeatRejection || got.PreviousHash != "second" || !got.Drifted || got.Promoted {
		t.Fatalf("trusted change = %+v", got)
	}
}

func TestDeniedDefinitionPolicyOnly(t *testing.T) {
	b := tools.NewToolBaseline()
	in := tools.DefinitionEvaluation{Name: "example", Hash: "same", BlockNewTools: true, EstablishedBeforeResponse: true, PromoteNew: true}
	for range 2 {
		got := b.EvaluateDefinition(in)
		if got.RepeatRejection || !got.NewTool || got.Promoted || len(got.Cues) != 1 || got.Cues[0] != tools.DriftCueNewTool {
			t.Fatalf("policy-only withholding = %+v", got)
		}
	}
	in.PromoteNew = false
	in.RejectedByScan = true
	if b.EvaluateDefinition(in).RepeatRejection {
		t.Fatal("policy-only withholding was remembered as an independent rejection")
	}
}

func TestDeniedDefinitionReasonMixedList(t *testing.T) {
	const remedy = "review baseline"
	repeat := tools.ToolScanMatch{ToolName: "old", RepeatRejection: true, ToolPoison: []string{"original"}}
	fresh := tools.ToolScanMatch{ToolName: "fresh", ToolPoison: []string{"current"}}
	added := tools.ToolScanMatch{ToolName: "added", DriftDetected: true, DriftCues: []string{tools.DriftCueNewTool}}
	changed := tools.ToolScanMatch{ToolName: "changed", DriftDetected: true, DriftCues: []string{"change"}}
	for _, tt := range []struct {
		name    string
		matches []tools.ToolScanMatch
		want    string
	}{
		{"only repeats", []tools.ToolScanMatch{repeat, repeat}, tools.ReasonRepeatRejection},
		{"repeat with fresh rejection", []tools.ToolScanMatch{repeat, fresh}, ""},
		{"fresh rejection with repeat", []tools.ToolScanMatch{fresh, repeat}, ""},
		{"repeat with new tool", []tools.ToolScanMatch{repeat, added}, tools.ReasonNewTool},
		{"new tool with drift", []tools.ToolScanMatch{added, changed}, tools.ReasonDefinitionDrift + "; " + remedy},
		{"repeat then drift", []tools.ToolScanMatch{repeat, changed}, tools.ReasonDefinitionDrift},
		{"drift then repeat", []tools.ToolScanMatch{changed, repeat}, tools.ReasonDefinitionDrift},
		{"drift with scan finding", []tools.ToolScanMatch{{DriftDetected: true, ToolPoison: []string{"current"}}}, tools.ReasonDefinitionDrift},
		{"no matches", nil, ""},
		{"new then fresh", []tools.ToolScanMatch{added, fresh}, ""},
		{"fresh then new", []tools.ToolScanMatch{fresh, added}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := toolDefinitionReason(tools.ToolScanResult{Matches: tt.matches}, remedy); got != tt.want {
				t.Errorf("reason = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestDeniedDefinitionReceiptPriority(t *testing.T) {
	added := tools.ToolScanMatch{DriftDetected: true, DriftCues: []string{tools.DriftCueNewTool}, DriftDetail: "outside baseline"}
	changed := tools.ToolScanMatch{DriftDetected: true, DriftDetail: "updated"}
	repeat := tools.ToolScanMatch{RepeatRejection: true, ToolPoison: []string{"earlier"}}
	fresh := tools.ToolScanMatch{ToolPoison: []string{"current"}}
	for _, tc := range []struct {
		a, b tools.ToolScanMatch
		want string
	}{
		{added, fresh, "current"},
		{repeat, fresh, "current"},
		{added, changed, "tool_definition_drift"},
		{repeat, changed, "tool_definition_drift"},
		{repeat, added, "tool_new_withheld"},
	} {
		for _, matches := range [][]tools.ToolScanMatch{{tc.a, tc.b}, {tc.b, tc.a}} {
			if got := toolReceiptPattern(tools.ToolScanResult{Matches: matches}); got != tc.want {
				t.Errorf("matches %+v: got %q, want %q", matches, got, tc.want)
			}
		}
	}
	got := toolScanMatchesToFindings([]tools.ToolScanMatch{added, changed, repeat})
	if len(got) != 3 || got[0].Kind != capture.KindToolDrift || got[0].DriftType != "new tool withheld: outside baseline" || got[1].DriftType != "updated" || got[2].Kind != capture.KindToolPoison {
		t.Fatalf("capture findings = %+v", got)
	}
}
