// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"fmt"
	"strings"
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

func TestAggregate_AirlockDenyDeduplication(t *testing.T) {
	base := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)

	t.Run("paired MCP stdio airlock_deny and blocked count once", func(t *testing.T) {
		r := Aggregate([]Event{
			{Time: base, Event: "airlock_deny", Transport: "mcp_stdio", Method: "tools/call", Reason: "hard"},
			{Time: base.Add(time.Millisecond), Event: "blocked", Protocol: "mcp", Transport: "mcp_stdio", Scanner: "airlock", RequestID: "1", Reason: "airlock active"},
		}, Options{})
		if r.Summary.Blocks != 1 {
			t.Fatalf("Summary.Blocks = %d, want 1", r.Summary.Blocks)
		}
		if len(r.Categories) != 1 || r.Categories[0].Name != categoryDomainPolicy || r.Categories[0].Count != 1 {
			t.Fatalf("Categories = %+v, want Domain Policy = 1", r.Categories)
		}
	})

	t.Run("paired MCP HTTP and redirect airlock_deny share request_id and count once", func(t *testing.T) {
		r := Aggregate([]Event{
			{Time: base, Event: "airlock_deny", Transport: "mcp_http", RequestID: "rpc-7", Reason: "hard"},
			{Time: base.Add(time.Millisecond), Event: "blocked", Protocol: "mcp", Transport: "mcp_http", Scanner: "airlock", RequestID: "rpc-7"},
			{Time: base.Add(time.Second), Event: "airlock_deny", Transport: "fetch", RequestID: "req-redir", Reason: "drain"},
			{Time: base.Add(time.Second + time.Millisecond), Event: "blocked", Scanner: "airlock", RequestID: "req-redir"},
		}, Options{})
		if r.Summary.Blocks != 2 {
			t.Fatalf("Summary.Blocks = %d, want 2", r.Summary.Blocks)
		}
		if len(r.Categories) != 1 || r.Categories[0].Count != 2 {
			t.Fatalf("Categories = %+v, want count 2", r.Categories)
		}
	})

	t.Run("standalone MCP and HTTP airlock_deny stay counted", func(t *testing.T) {
		r := Aggregate([]Event{
			{Time: base, Event: "airlock_deny", Transport: "mcp_stdio", Method: "tools/call", Reason: "hard"},
			{Time: base.Add(time.Second), Event: "airlock_deny", Transport: "fetch", RequestID: "req-direct", Reason: "drain"},
			{Time: base.Add(2 * time.Second), Event: "airlock_deny", Transport: "connect", RequestID: "req-tun", Reason: "drain"},
			{Time: base.Add(3 * time.Second), Event: "airlock_deny", Transport: "connect", RequestID: "req-tun", Reason: "drain"},
			{Time: base.Add(3*time.Second + time.Millisecond), Event: "blocked", Scanner: "airlock", RequestID: "req-tun"},
		}, Options{})
		if r.Summary.Blocks != 4 {
			t.Fatalf("Summary.Blocks = %d, want 4", r.Summary.Blocks)
		}
		if len(r.Categories) != 1 || r.Categories[0].Name != categoryDomainPolicy || r.Categories[0].Count != 4 {
			t.Fatalf("Categories = %+v, want Domain Policy = 4", r.Categories)
		}
	})

	t.Run("earlier MCP blocked row does not consume a later standalone airlock_deny", func(t *testing.T) {
		r := Aggregate([]Event{
			{Time: base, Event: "blocked", Protocol: "mcp", Transport: "mcp_stdio", Scanner: "airlock", RequestID: "1"},
			{Time: base.Add(time.Minute), Event: "airlock_deny", Transport: "mcp_stdio", Method: "tools/call", Reason: "hard"},
		}, Options{})
		if r.Summary.Blocks != 2 {
			t.Fatalf("Summary.Blocks = %d, want 2", r.Summary.Blocks)
		}
	})

	t.Run("shared tunnel ID keeps standalone denial in its own timeline bucket", func(t *testing.T) {
		morning := base.Add(time.Minute)
		noon := base.Add(2 * time.Hour)
		r := Aggregate([]Event{
			{Time: morning, Event: "airlock_deny", Transport: "connect", RequestID: "req-tun", Reason: "drain"},
			{Time: noon, Event: "airlock_deny", Transport: "connect", RequestID: "req-tun", Reason: "drain"},
			{Time: noon.Add(time.Millisecond), Event: "blocked", Scanner: "airlock", RequestID: "req-tun"},
		}, Options{})
		if r.Summary.Blocks != 2 {
			t.Fatalf("Summary.Blocks = %d, want 2", r.Summary.Blocks)
		}
		nonZeroBuckets := 0
		for _, b := range r.Timeline {
			if b.Blocks > 0 {
				if b.Blocks != 1 {
					t.Fatalf("timeline bucket %v has %d blocks, want 1 in each separate bucket (%+v)", b.Start, b.Blocks, r.Timeline)
				}
				nonZeroBuckets++
			}
		}
		if nonZeroBuckets != 2 {
			t.Fatalf("non-zero block buckets = %d, want 2 (%+v)", nonZeroBuckets, r.Timeline)
		}
	})
}

func TestAggregate_StrippedAndAskResponseOrWSScansStayInCategories(t *testing.T) {
	base := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	events := []Event{
		{Time: base, Event: "response_scan", Action: "strip", URL: "https://api.vendor.example/1", Patterns: []string{"Prompt Injection"}},
		{Time: base.Add(time.Second), Event: "response_scan", Action: "ask:strip", URL: "https://api.vendor.example/2", Patterns: []string{"Prompt Injection"}},
		{Time: base.Add(2 * time.Second), Event: "ws_scan", Action: "strip", Target: "wss://socket.vendor.example/stream", Patterns: []string{"Prompt Injection"}},
		{Time: base.Add(3 * time.Second), Event: "response_scan", Action: "ask", URL: "https://api.vendor.example/3", Patterns: []string{"Prompt Injection"}},
		{Time: base.Add(4 * time.Second), Event: "response_scan", Action: "allow", URL: "https://api.vendor.example/ok"},
	}

	r := Aggregate(events, Options{})
	if r.Summary.Blocks != 1 || r.Summary.Warnings != 3 {
		t.Fatalf("summary = %+v, want 1 block and 3 warnings", r.Summary)
	}
	cats := map[string]int{}
	for _, c := range r.Categories {
		cats[c.Name] = c.Count
	}
	if len(cats) != 2 || cats[categoryResponseScanning] != 3 || cats["WebSocket Scanning"] != 1 {
		t.Fatalf("categories = %+v, want Response Scanning = 3 and WebSocket Scanning = 1", r.Categories)
	}
	timelineBlocks, timelineWarns := 0, 0
	for _, b := range r.Timeline {
		timelineBlocks += b.Blocks
		timelineWarns += b.Warns
	}
	if timelineBlocks != 1 || timelineWarns != 3 {
		t.Fatalf("timeline blocks=%d warns=%d, want 1/3", timelineBlocks, timelineWarns)
	}
}

// MCP HTTP writes the client's JSON-RPC id on airlock_deny and a generated id
// on the companion blocked row, so the two IDs never match.
func TestAggregate_AirlockMCPHTTPPairCountsOnce(t *testing.T) {
	at := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	for _, transport := range []string{"mcp_http_upstream", "mcp_http_listener", "mcp_ws"} {
		t.Run(transport, func(t *testing.T) {
			r := Aggregate([]Event{
				{Time: at, Event: "airlock_deny", Transport: transport, RequestID: "1"},
				{Time: at, Event: "blocked", Protocol: "mcp", Transport: transport, Scanner: "airlock", RequestID: "req-generated"},
			}, Options{})
			if r.Summary.Blocks != 1 {
				t.Fatalf("Summary.Blocks = %d, want 1", r.Summary.Blocks)
			}
		})
	}
}

func TestParseEvents_SameSecondAirlockPairsKeepLogOrder(t *testing.T) {
	var log strings.Builder
	const pairs = 40
	for i := range pairs {
		ts := fmt.Sprintf("2026-04-01T10:00:%02dZ", 1+i/8)
		fmt.Fprintf(&log, `{"time":%q,"event":"airlock_deny","transport":"connect","request_id":"r%d"}`+"\n", ts, i)
		fmt.Fprintf(&log, `{"time":%q,"event":"blocked","scanner":"airlock","request_id":"r%d"}`+"\n", ts, i)
	}
	// Out-of-order lines force the sort to move records.
	for i := range 8 {
		fmt.Fprintf(&log, `{"time":"2026-04-01T09:59:%02dZ","event":"startup"}`+"\n", 59-i)
	}
	parsed, err := ParseEvents(strings.NewReader(log.String()), ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got := Aggregate(parsed.Events, Options{}).Summary.Blocks; got != pairs {
		t.Fatalf("Summary.Blocks = %d, want %d", got, pairs)
	}
}

func TestAggregate_AirlockPairingStopsAtWindow(t *testing.T) {
	at := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		gap  time.Duration
		want int
	}{{airlockPairWindow, 1}, {airlockPairWindow + time.Second, 2}} {
		r := Aggregate([]Event{
			{Time: at, Event: "airlock_deny", Transport: "connect", RequestID: "req-tun"},
			{Time: at.Add(tc.gap), Event: "blocked", Scanner: "airlock", RequestID: "req-tun"},
		}, Options{})
		if r.Summary.Blocks != tc.want {
			t.Fatalf("gap %v: Summary.Blocks = %d, want %d", tc.gap, r.Summary.Blocks, tc.want)
		}
	}
}

func TestAggregate_UnsortedEventsAndClientIPPreservedOnAirlockPair(t *testing.T) {
	at := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	events := []Event{
		{Time: at, Event: "airlock_deny", Transport: "mcp_http_listener", RequestID: "1", ClientIP: "198.51.100.7"},
		{Time: at.Add(-10 * time.Second), Event: "allowed", URL: "https://api.vendor.example/earlier"},
		{Time: at, Event: "blocked", Protocol: "mcp", Transport: "mcp_http_listener", Scanner: "airlock", RequestID: "req-generated"},
	}
	r := Aggregate(events, Options{})
	if r.Summary.Blocks != 1 {
		t.Fatalf("Summary.Blocks = %d, want 1", r.Summary.Blocks)
	}
	if len(r.AgentBreakdown) != 1 || r.AgentBreakdown[0].Agent != "198.51.100.7" || r.AgentBreakdown[0].Blocks != 1 {
		t.Fatalf("AgentBreakdown = %+v, want 198.51.100.7 with 1 block", r.AgentBreakdown)
	}
	if events[2].ClientIP != "" {
		t.Fatalf("caller event slice was mutated: ClientIP = %q", events[2].ClientIP)
	}
}
