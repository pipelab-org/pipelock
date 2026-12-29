// Copyright 2026 Pipelab
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// A locked session writes an upgrade line and then the refusal. They are one
// refusal, and the refusal names the request.
func TestExplainEvent_LockedSessionIsOneRefusal(t *testing.T) {
	log := writeAuditLines(t,
		`{"event":"adaptive_upgrade","session":"agent|192.0.2.1","escalation_level":"high","from_action":"","to_action":"block","scanner":"session_deny","request_id":"locked","time":"2026-03-01T09:30:00Z"}`,
		`{"event":"blocked","method":"GET","url":"https://api.vendor.example/","scanner":"adaptive_enforcement","reason":"session denied","request_id":"locked","time":"2026-03-01T09:30:00Z"}`)
	report := recentJSON(t, "--log", log, "--blocked")
	if len(report.Events) != 1 || !strings.Contains(report.Events[0].Target, "api.vendor.example") {
		t.Fatalf("events = %+v", report.Events)
	}
	out, err := runExplainCmd(t, "event", "locked", "--log", log, "--json")
	var event explainEventReport
	if err != nil || json.Unmarshal([]byte(out), &event) != nil || event.CorrelatedBlocked != 1 || event.MultipleBlocks {
		t.Fatalf("err = %v: %s", err, out)
	}
}

func TestExplainEvent_WebSocketCapacitySummary(t *testing.T) {
	log := writeAuditLines(t,
		`{"event":"blocked","scanner":"`+scanner.ScannerRateLimit+`","reason":"`+scanner.WebSocketCapacityReason+`","request_id":"ws-cap","time":"2026-03-01T09:30:00Z"}`,
		`{"event":"blocked","scanner":"`+scanner.ScannerRateLimit+`","reason":"rate limit exceeded","request_id":"rpm-cap","time":"2026-03-01T09:31:00Z"}`,
	)
	report := recentJSON(t, "--log", log, "--blocked")
	if len(report.Events) != 2 {
		t.Fatalf("events = %+v", report.Events)
	}
	byID := map[string]recentEvent{}
	for _, ev := range report.Events {
		byID[ev.ID] = ev
	}
	if !strings.Contains(byID["ws-cap"].Summary, scanner.WebSocketCapacityReason) || strings.Contains(byID["ws-cap"].Summary, "too many requests in a short time") {
		t.Fatalf("ws-cap summary = %q, want %q without rate-limit wording", byID["ws-cap"].Summary, scanner.WebSocketCapacityReason)
	}
	if !strings.Contains(byID["rpm-cap"].Summary, "too many requests in a short time") {
		t.Fatalf("rpm-cap summary = %q, want rate-limit wording", byID["rpm-cap"].Summary)
	}
	out, err := runExplainCmd(t, "event", "ws-cap", "--log", log)
	if err != nil || !strings.Contains(out, scanner.WebSocketCapacityReason) || strings.Contains(out, "too many requests in a short time") || !strings.Contains(out, "websocket_proxy.max_concurrent_connections") {
		t.Fatalf("explain event ws-cap err=%v:\n%s", err, out)
	}
}

func TestExplainEvent_SubmitQueryDestinationSummary(t *testing.T) {
	const reason = "nested URL in query parameter at position 1: destination check refused the address"
	log := writeAuditLines(t,
		`{"event":"blocked","url":"http://submit.vendor.example","scanner":"blocklist","reason":"`+reason+`","request_id":"submit-query","time":"2026-03-01T09:30:00Z"}`,
		`{"event":"blocked","method":"GET","url":"https://api.vendor.example","scanner":"ssrf_metadata","reason":"nested URL in query parameter at position 1: SSRF blocked: 169.254.169.254 is a cloud metadata endpoint","request_id":"forward-nested-meta","time":"2026-03-01T09:31:00Z"}`,
		`{"event":"blocked","method":"GET","url":"https://api.vendor.example","scanner":"ssrf_metadata","reason":"database URI query value points to cloud metadata endpoint 169.254.169.254","request_id":"forward-db-meta","time":"2026-03-01T09:32:00Z"}`,
		`{"event":"blocked","url":"http://submit.vendor.example","scanner":"ssrf","reason":"database URI query value points to a restricted destination","request_id":"submit-db-ip","time":"2026-03-01T09:33:00Z"}`,
		`{"event":"blocked","method":"GET","url":"https://api.vendor.example","scanner":"allowlist","reason":"nested URL in query parameter at position 2: domain not in allowlist: blocked.vendor.example","request_id":"forward-nested-allow","time":"2026-03-01T09:33:30Z"}`,
		`{"event":"blocked","method":"GET","url":"https://api.vendor.example","scanner":"ssrf","reason":"nested URL in query parameter at position 1: SSRF blocked: 192.0.2.12 is an internal IP","request_id":"forward-nested-ssrf","time":"2026-03-01T09:33:45Z"}`,
		`{"event":"blocked","url":"http://submit.vendor.example","scanner":"ssrf","display_label":"dns_no_such_host","block_class":"infrastructure_error","reason":"nested URL in query parameter at position 2: destination check refused the address","request_id":"submit-nested-dns","time":"2026-03-01T09:33:50Z"}`,
		`{"event":"blocked","method":"GET","url":"https://api.vendor.example","scanner":"ssrf","display_label":"dns_sinkhole","block_class":"infrastructure_error","reason":"nested URL in query parameter \"next\": DNS for filtered.vendor.example answered 0.0.0.0, the address DNS filters use for a blocked name","request_id":"older-nested-dns","time":"2026-03-01T09:33:55Z"}`,
		`{"event":"blocked","method":"GET","url":"https://api.vendor.example","scanner":"ssrf","display_label":"dns_sinkhole","reason":"nested URL in query parameter \"next\": DNS for filtered.vendor.example answered 0.0.0.0, the address DNS filters use for a blocked name","request_id":"pre2215-quoted-dns","time":"2026-03-01T09:33:56Z"}`,
		`{"event":"blocked","method":"GET","url":"https://api.vendor.example","scanner":"ssrf","display_label":"dns_no_such_host","reason":"nested URL in query parameter at position 1: DNS lookup for missing.vendor.example returned no such host","request_id":"pre2215-pos-dns","time":"2026-03-01T09:33:57Z"}`,
		`{"event":"blocked","method":"GET","url":"https://missing.vendor.example","scanner":"ssrf","display_label":"dns_no_such_host","block_class":"infrastructure_error","reason":"DNS lookup for missing.vendor.example returned no such host","request_id":"direct-dns","time":"2026-03-01T09:33:58Z"}`,
		`{"event":"blocked","method":"GET","url":"https://api.vendor.example","scanner":"blocklist","reason":"nested URL in query parameter \"next\": domain blocked: blocked.vendor.example matches blocked.vendor.example","request_id":"older-quoted-nested","time":"2026-03-01T09:34:00Z"}`,
		`{"event":"blocked","method":"GET","url":"https://api.vendor.example","scanner":"entropy","reason":"nested URL in query parameter \"redirect\": high entropy query param \"sig\"","request_id":"older-quoted-entropy","time":"2026-03-01T09:34:30Z"}`,
		`{"event":"anomaly","action":"warn","method":"GET","url":"https://api.vendor.example","scanner":"blocklist","reason":"nested URL in query parameter at position 1: domain blocked: blocked.vendor.example matches blocked.vendor.example","request_id":"warn-nested","time":"2026-03-01T09:35:00Z"}`,
	)
	recent := recentJSON(t, "--log", log, "--limit", "20")
	byID := map[string]recentEvent{}
	for _, ev := range recent.Events {
		byID[ev.ID] = ev
	}
	for _, tc := range []struct {
		id, want, forbid string
	}{
		{"submit-query", "nested URL in query parameter at position 1 is on the blocklist", "destination is on the blocklist"},
		{"forward-nested-meta", "nested URL in query parameter at position 1: cloud credential service address", "destination check refused"},
		{"forward-db-meta", "database URI query value points to a cloud credential service address", "restricted destination"},
		{"submit-db-ip", "database URI query value points to a restricted destination", "private or internal network address"},
		{"forward-nested-allow", "nested URL in query parameter at position 2 is not on the allowlist", "destination is not on the allowlist"},
		{"forward-nested-ssrf", "nested URL in query parameter at position 1: restricted destination address", "private or internal network address"},
		{"submit-nested-dns", "nested URL in query parameter at position 2: destination could not be verified", "private or internal network address"},
		{"older-nested-dns", "nested URL in query parameter: destination could not be verified", "private or internal network address"},
		{"pre2215-quoted-dns", "nested URL in query parameter: destination could not be verified", "restricted destination address"},
		{"pre2215-pos-dns", "nested URL in query parameter at position 1: destination could not be verified", "restricted destination address"},
		{"direct-dns", "destination could not be verified", "private or internal network address"},
		{"older-quoted-nested", "nested URL in query parameter is on the blocklist", "destination is on the blocklist"},
		{"older-quoted-entropy", "address contains random-looking text", "destination check"},
		{"warn-nested", "nested URL in query parameter at position 1 is on the blocklist", "refused"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			ev, ok := byID[tc.id]
			if !ok {
				t.Fatalf("missing recent event %s in %+v", tc.id, recent.Events)
			}
			if !strings.Contains(ev.Summary, tc.want) || strings.Contains(ev.Summary, tc.forbid) {
				t.Fatalf("recent summary = %q, want %q without %q", ev.Summary, tc.want, tc.forbid)
			}
			if tc.id == "older-quoted-nested" && strings.Contains(ev.Summary, `"next"`) {
				t.Fatalf("recent summary echoed quoted query key: %q", ev.Summary)
			}
			out, err := runExplainCmd(t, "event", tc.id, "--log", log)
			if err != nil || !strings.Contains(out, tc.want) || strings.Contains(out, tc.forbid) {
				t.Fatalf("explain event %s err=%v:\n%s", tc.id, err, out)
			}
		})
	}
}

func TestExplainEvent_ResponseRefusalSummary(t *testing.T) {
	log := writeAuditLines(t,
		`{"event":"blocked","url":"http://api.vendor.example","scanner":"a2a_response","reason":"a2a: prompt injection finding","request_id":"a2a","time":"2026-03-01T09:30:00Z"}`,
		`{"event":"blocked","url":"http://api.vendor.example","scanner":"browser_cache","reason":"response_incomplete","request_id":"partial","time":"2026-03-01T09:31:00Z"}`,
		`{"event":"blocked","url":"http://api.vendor.example","scanner":"browser_cache","reason":"`+scanner.UnboundPartialResponseReason+`","request_id":"forward-206","time":"2026-03-01T09:31:10Z"}`,
		`{"event":"blocked","url":"http://api.vendor.example","scanner":"browser_cache","reason":"`+scanner.UnboundNotModifiedResponseReason+`","request_id":"forward-304","time":"2026-03-01T09:31:20Z"}`,
		`{"event":"blocked","url":"http://api.vendor.example","scanner":"browser_cache","reason":"Finite, suffix and multiple Range requests are not supported through inspection; request the complete resource without Range","request_id":"range","time":"2026-03-01T09:32:00Z"}`,
		`{"action_id":"act-range","request_id":"range-action","verdict":"block","method":"GET","target":"http://api.vendor.example/file","layer":"browser_cache","pattern":"response_incomplete","time":"2026-03-01T09:33:00Z"}`,
	)
	recent := recentJSON(t, "--log", log, "--blocked")
	if len(recent.Events) != 6 {
		t.Fatalf("recent events = %+v, want six refusals", recent.Events)
	}
	for _, event := range recent.Events {
		t.Run(event.ID, func(t *testing.T) {
			out, err := runExplainCmd(t, "event", event.ID, "--log", log, "--json")
			var report explainEventReport
			if err != nil || json.Unmarshal([]byte(out), &report) != nil {
				t.Fatalf("explain event %s err=%v:\n%s", event.ID, err, out)
			}
			if event.ID == "range" || event.ID == "range-action" {
				if !strings.Contains(report.Summary, "stopped a request") || strings.Contains(event.Summary, "response withheld") {
					t.Fatalf("request refusal described incorrectly: %+v, recent %q", report, event.Summary)
				}
				return
			}
			if report.NotSent || report.Outcome != "blocked" || !strings.Contains(report.Summary, "withheld a response") ||
				!strings.Contains(event.Summary, "response withheld") {
				t.Fatalf("response refusal described incorrectly: %+v, recent %q", report, event.Summary)
			}
		})
	}
}

// These refusals can end a stream partway, so the text must not say that the
// whole response was withheld or that the request was not sent.
func TestExplainEvent_StoppedResponse(t *testing.T) {
	log := writeAuditLines(t,
		`{"event":"blocked","method":"GET","url":"https://api.vendor.example","scanner":"`+scanner.AuditResponseScanError+`","reason":"response scan failed: response read error","request_id":"scan","time":"2026-03-01T09:30:00Z"}`,
		`{"event":"blocked","method":"GET","url":"https://api.vendor.example","scanner":"`+scanner.AuditResponseReceiptFailed+`","reason":"receipt emission failed","request_id":"receipt","time":"2026-03-01T09:31:00Z"}`,
	)
	recent := recentJSON(t, "--log", log, "--blocked")
	if len(recent.Events) != 2 {
		t.Fatalf("recent events = %+v", recent.Events)
	}
	for _, event := range recent.Events {
		out, err := runExplainCmd(t, "event", event.ID, "--log", log, "--json")
		var report explainEventReport
		if err != nil || json.Unmarshal([]byte(out), &report) != nil {
			t.Fatalf("explain event %s err=%v:\n%s", event.ID, err, out)
		}
		if report.NotSent || !strings.Contains(report.Summary, "stopped a response") || !strings.Contains(report.Summary, "may already have reached the client") ||
			!strings.Contains(event.Summary, "response stopped: ") {
			t.Fatalf("%s: summary = %q, recent = %q, not sent = %v", event.ID, report.Summary, event.Summary, report.NotSent)
		}
	}
}
