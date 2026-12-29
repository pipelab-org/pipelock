// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
)

func TestAggregate_CategoriesReconcileAllShippedScannersAndFallback(t *testing.T) {
	base := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	events := []Event{
		{Time: base, Event: "blocked", Scanner: "core_dlp", URL: "https://api.vendor.example/1"},
		{Time: base.Add(time.Second), Event: "blocked", Scanner: "core_ssrf", URL: "http://169.254.169.254/"},
		{Time: base.Add(2 * time.Second), Event: "blocked", Scanner: "ssrf_metadata", URL: "http://169.254.169.254/latest"},
		{Time: base.Add(3 * time.Second), Event: "blocked", Scanner: "mcp_tool_policy", Protocol: "mcp", Transport: "mcp_stdio"},
		{Time: base.Add(4 * time.Second), Event: "blocked", Scanner: "mcp_input_dlp", Protocol: "mcp", Transport: "mcp_http"},
		{Time: base.Add(5 * time.Second), Event: "blocked", Scanner: "taint_policy", URL: "https://api.vendor.example/2"},
		{Time: base.Add(6 * time.Second), Event: "blocked", Scanner: "contract", URL: "https://api.vendor.example/3"},
		{Time: base.Add(7 * time.Second), Event: "blocked", Scanner: "browser_shield", URL: "https://api.vendor.example/4"},
		{Time: base.Add(8 * time.Second), Event: "blocked", Scanner: "path_traversal", URL: "https://api.vendor.example/../etc"},
		{Time: base.Add(9 * time.Second), Event: "airlock_deny", Scanner: "airlock", URL: "https://api.vendor.example/5"},
		{Time: base.Add(10 * time.Second), Event: "blocked", Scanner: "policy", Protocol: "hook", Tool: "Bash"},
		{Time: base.Add(11 * time.Second), Event: "blocked", Scanner: "future_unknown_scanner", URL: "https://api.vendor.example/6"},
		{Time: base.Add(12 * time.Second), Event: "allowed", Scanner: "allowlist", URL: "https://api.vendor.example/ok"},
		{Time: base.Add(13 * time.Second), Event: "response_scan", Action: "allow"},
		{Time: base.Add(14 * time.Second), Event: "anomaly", Scanner: "future_warning", Message: "unmapped audit detail"},
	}

	r := Aggregate(events, Options{})
	if r.Summary.Blocks != 12 {
		t.Fatalf("Summary.Blocks = %d, want 12", r.Summary.Blocks)
	}
	catTotal := 0
	cats := map[string]int{}
	for _, c := range r.Categories {
		catTotal += c.Count
		cats[c.Name] = c.Count
		if c.Name == categoryOther && len(c.SampleEvidence) != 0 {
			t.Errorf("Other repeated unclassified event text: %v", c.SampleEvidence)
		}
	}
	if catTotal != r.Summary.Blocks+r.Summary.Warnings {
		t.Fatalf("sum(Categories) = %d, want Blocks+Warnings = %d (cats=%v)", catTotal, r.Summary.Blocks+r.Summary.Warnings, cats)
	}
	for name, want := range map[string]int{
		"DLP / Exfiltration": 1,
		"SSRF":               2,
		"MCP / Tool Abuse":   4,
		"Response Scanning":  1,
		"Domain Policy":      2,
		"Agent Hooks":        1,
		"Other":              2,
	} {
		if cats[name] != want {
			t.Errorf("category %q = %d, want %d (all=%v)", name, cats[name], want, cats)
		}
	}

	dlp := map[string]int{}
	for _, entry := range r.DLPBreakdown {
		dlp[entry.Surface] = entry.Blocks
	}
	if dlp["URL"] != 1 || dlp["MCP Arguments"] != 1 {
		t.Errorf("DLPBreakdown = %+v, want URL=1 and MCP Arguments=1", r.DLPBreakdown)
	}

	transports := map[string]int{}
	for _, entry := range r.TransportBreakdown {
		transports[entry.Transport] = entry.Blocks
	}
	if transports["Agent Hook"] != 1 {
		t.Errorf("TransportBreakdown Agent Hook = %d, want 1 (%+v)", transports["Agent Hook"], r.TransportBreakdown)
	}
	if transports["MCP"] != 2 {
		t.Errorf("TransportBreakdown MCP = %d, want 2 (%+v)", transports["MCP"], r.TransportBreakdown)
	}
}

// Labels the proxy and MCP paths pass to the audit logger as literals or local
// constants, outside the shared scanner constants.
func TestLookupCategory_LocalProducerLabels(t *testing.T) {
	for label, want := range map[string]string{
		"a2a_card_drift":                 categoryMCPToolAbuse,
		"authenticated_artifact":         categoryResponseScanning,
		"connect_name":                   categoryDomainPolicy,
		"connect_port":                   categoryDomainPolicy,
		"credential_audience_receipt":    categoryEnforcement,
		"cross_request_path_depth":       categoryDLP,
		"identity_reload":                categoryEnforcement,
		"issuer_allow_receipt":           categoryEnforcement,
		"issuer_numeric_card_join_stale": categoryEnforcement,
		"issuer_query_replay_stale":      categoryEnforcement,
		"mcp_reset_authority":            categoryMCPToolAbuse,
		"response_memory":                categoryResponseScanning,
		"session_capacity":               categoryRequestLimit,
		"tls_authority_mismatch":         categoryDomainFronting,
		"tls_handshake_error":            categoryEnforcement,
		"shield_oversize_scan_head":      categoryResponseScanning,
		"shield_uninspectable":           categoryResponseScanning,
		"structured_response":            categoryResponseScanning,
		"tool_drift":                     categoryMCPToolAbuse,
	} {
		if got := lookupCategory(&Event{Event: "blocked", Scanner: label}); got != want {
			t.Errorf("%s = %q, want %q", label, got, want)
		}
	}
}

func TestGenerate_InformationalProxyEventsAreNotFindings(t *testing.T) {
	var logs bytes.Buffer
	logger, err := audit.NewWithStream("json", "stdout", "", true, true, &logs)
	if err != nil {
		t.Fatal(err)
	}
	ctx := audit.NewResourceLogContext("GET", "https://api.vendor.example")
	logger.LogAnomaly(ctx, "tls_intercept", "TLS MITM interception active", 0)
	logger.LogAnomaly(ctx, "mediation_envelope_directory", "well-known signature directory requested", 0)
	logger.LogAnomaly(ctx, "authenticated_artifact", "official signed artifact verified before response release", 0)
	logger.LogAnomaly(ctx, "shield_oversize_scan_head", "only a prefix was scanned", 0)
	logger.LogBlocked(ctx, "authenticated_artifact", "artifact verification failed")
	logger.Close()

	r, err := Generate(&logs, ParseOptions{}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if r.Summary.Blocks != 1 || r.Summary.Warnings != 1 {
		t.Errorf("got %d blocks and %d warnings, want one of each", r.Summary.Blocks, r.Summary.Warnings)
	}
	if len(r.Categories) != 1 || r.Categories[0].Name != categoryResponseScanning || r.Categories[0].Count != 2 {
		t.Errorf("categories = %+v, want two response scanning findings", r.Categories)
	}
	if len(r.Evidence) != 2 {
		t.Errorf("evidence = %d rows, want only the warning and block", len(r.Evidence))
	}
}

// Records that differ from a routine shape in any one field stay in the report.
func TestAggregate_NearMissContextEventsStayInReport(t *testing.T) {
	shapes := map[string]string{
		"tls_intercept":                "TLS MITM interception active",
		"mediation_envelope_directory": "well-known signature directory requested",
		"authenticated_artifact":       "official signed artifact verified before response release",
	}
	for scanner, reason := range shapes {
		routine := Event{Event: "anomaly", Scanner: scanner, Reason: reason}
		for name, mutate := range map[string]func(*Event){
			"reason": func(ev *Event) { ev.Reason += ": failed" },
			"score":  func(ev *Event) { ev.Score = 0.8 },
			"action": func(ev *Event) { ev.Action = actionWarn },
			"event":  func(ev *Event) { ev.Event = "blocked" },
		} {
			t.Run(scanner+"/"+name, func(t *testing.T) {
				ev := routine
				mutate(&ev)
				r := Aggregate([]Event{ev}, Options{})
				if r.Summary.TotalEvents != 1 || r.Summary.Blocks+r.Summary.Warnings != 1 {
					t.Errorf("summary = %+v, want one finding", r.Summary)
				}
				if len(r.Evidence) != 1 {
					t.Errorf("evidence = %d rows, want 1", len(r.Evidence))
				}
			})
		}
	}
}
