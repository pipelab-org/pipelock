// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package compliance

import (
	"strings"
	"testing"
)

func TestFramework_CoverageSummary(t *testing.T) {
	f := Framework{
		ID:             frameworkOWASPMCPTop10,
		Name:           "OWASP MCP Top 10",
		Version:        "2025",
		MappingVersion: 1,
		Controls: []ControlMapping{
			{ID: "MCP01", Name: "Token Exposure", Status: StatusCovered, Features: []string{featureDLP, featureEnvLeak}},
			{ID: "MCP02", Name: "Privilege Escalation", Status: StatusCovered, Features: []string{featureToolPolicy}},
			{ID: "MCP03", Name: "Third Risk", Status: StatusPartial, Features: []string{featureSandbox}},
			{ID: "MCP04", Name: "Not Covered", Status: StatusNotCovered},
		},
	}

	summary := f.CoverageSummary()

	if summary.Total != 4 {
		t.Errorf("total: got %d", summary.Total)
	}
	if summary.Covered != 2 {
		t.Errorf("covered: got %d", summary.Covered)
	}
	if summary.Partial != 1 {
		t.Errorf("partial: got %d", summary.Partial)
	}
	if summary.NotCovered != 1 {
		t.Errorf("not_covered: got %d", summary.NotCovered)
	}
}

func TestCatalog_ReturnsFrameworks(t *testing.T) {
	frameworks := Catalog()
	// Catalog ordering is part of the rendered output contract - both
	// the free-tier compliance grid and the paid annex iterate in this
	// order, and any reorder is a visible UI change.
	wantOrder := []string{
		"owasp_mcp_top_10",
		"owasp_agentic_top_10",
		"mitre_atlas",
		"eu_ai_act",
		"nist_ai_rmf",
		"hipaa_security",
		"soc2_tsc",
	}
	if len(frameworks) != len(wantOrder) {
		t.Fatalf("Catalog() = %d frameworks, want %d", len(frameworks), len(wantOrder))
	}
	for i, want := range wantOrder {
		if frameworks[i].ID != want {
			t.Errorf("frameworks[%d].ID = %q, want %q", i, frameworks[i].ID, want)
		}
	}
}

func TestCatalog_ExcludesRetiredInteractiveHITL(t *testing.T) {
	wantVersions := map[string]int{
		frameworkEUAIAct:           2,
		frameworkOWASPMCPTop10:     2,
		frameworkOWASPAgenticTop10: 3,
		frameworkMITREATLAS:        3,
		frameworkNISTAIRMF:         2,
	}
	seenVersions := make(map[string]int)
	var sawA14, sawASI02, sawASI06, sawASI09, sawATLAS14 bool

	for _, f := range Catalog() {
		if want, ok := wantVersions[f.ID]; ok {
			seenVersions[f.ID] = f.MappingVersion
			if f.MappingVersion != want {
				t.Errorf("%s MappingVersion = %d, want %d", f.ID, f.MappingVersion, want)
			}
		}
		for _, c := range f.Controls {
			for _, feat := range c.Features {
				if feat == "hitl" {
					t.Errorf("%s/%s still advertises retired interactive hitl feature", f.ID, c.ID)
				}
			}
			switch f.ID + "/" + c.ID {
			case frameworkEUAIAct + "/A14":
				sawA14 = true
				if c.Status != StatusPartial {
					t.Errorf("eu_ai_act/A14 status = %q, want %q", c.Status, StatusPartial)
				}
				if len(c.Features) != 2 || c.Features[0] != featureKillSwitch || c.Features[1] != featureSimulate {
					t.Errorf("eu_ai_act/A14 features = %v, want [%s %s]", c.Features, featureKillSwitch, featureSimulate)
				}
			case frameworkOWASPAgenticTop10 + "/ASI02":
				sawASI02 = true
				if c.Status != StatusCovered || len(c.Features) != 2 || c.Features[0] != featureMCPToolPolicy || c.Features[1] != featureSandbox {
					t.Errorf("owasp_agentic_top_10/ASI02 = (%q, %v)", c.Status, c.Features)
				}
			case frameworkOWASPAgenticTop10 + "/ASI06":
				sawASI06 = true
				if !strings.Contains(c.Evidence, "reaches the cross-agent observation point") ||
					!strings.Contains(c.Evidence, "on TLS interception, readable A2A observations emit a zero-point warning") ||
					!strings.Contains(c.Limitation, "without proving the target is another agent or that the call was delivered") {
					t.Errorf("owasp_agentic_top_10/ASI06 wording drifted: evidence=%q limitation=%q", c.Evidence, c.Limitation)
				}
			case frameworkOWASPAgenticTop10 + "/ASI09":
				sawASI09 = true
				if c.Status != StatusPartial || len(c.Features) != 2 || c.Features[0] != featureKillSwitch || c.Features[1] != featureMCPToolPolicy {
					t.Errorf("owasp_agentic_top_10/ASI09 = (%q, %v)", c.Status, c.Features)
				}
			case frameworkMITREATLAS + "/ATLAS14":
				sawATLAS14 = true
				if c.Status != StatusPartial || len(c.Features) != 3 ||
					c.Features[0] != featureFlightRecorder || c.Features[1] != featureAttestation || c.Features[2] != featureKillSwitch {
					t.Errorf("mitre_atlas/ATLAS14 = (%q, %v)", c.Status, c.Features)
				}
			}
		}
	}
	if len(seenVersions) != len(wantVersions) {
		t.Fatalf("missing expected versioned frameworks: saw %v", seenVersions)
	}
	if !sawA14 || !sawASI02 || !sawASI06 || !sawASI09 || !sawATLAS14 {
		t.Fatalf("missing expected controls: A14=%t ASI02=%t ASI06=%t ASI09=%t ATLAS14=%t", sawA14, sawASI02, sawASI06, sawASI09, sawATLAS14)
	}
}

// Wording rules match known phrases, so nothing about injected text is "covered".
func TestCatalog_PromptInjectionIsNotReportedCovered(t *testing.T) {
	partial := map[string]bool{
		frameworkOWASPMCPTop10 + "/MCP03":       true,
		frameworkOWASPMCPTop10 + "/MCP06":       true,
		frameworkOWASPMCPTop10 + "/MCP10":       true,
		frameworkOWASPAgenticTop10 + "/ASI01":   true,
		frameworkOWASPAgenticTop10 + "/ASI06":   true,
		frameworkMITREATLAS + "/ATLAS03":        true,
		frameworkMITREATLAS + "/ATLAS04":        true,
		frameworkMITREATLAS + "/ATLAS05":        true,
		frameworkMITREATLAS + "/ATLAS06":        true,
		frameworkMITREATLAS + "/ATLAS07":        true,
		frameworkMITREATLAS + "/ATLAS08":        true,
		frameworkMITREATLAS + "/ATLAS11":        true,
		frameworkMITREATLAS + "/ATLAS13":        true,
		frameworkNISTAIRMF + "/GENAI_INTEGRITY": true,
	}
	seen := 0
	for _, f := range Catalog() {
		for _, c := range f.Controls {
			if !partial[f.ID+"/"+c.ID] {
				continue
			}
			seen++
			if c.Status != StatusPartial || !strings.Contains(strings.ToLower(c.Limitation), "wording rules match known phrases and are optional") {
				t.Errorf("%s/%s = %q, limitation %q", f.ID, c.ID, c.Status, c.Limitation)
			}
		}
	}
	if seen != len(partial) {
		t.Errorf("checked %d controls, want %d", seen, len(partial))
	}
}
