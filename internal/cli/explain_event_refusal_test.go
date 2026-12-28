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
	log := writeAuditLines(t, `{"event":"blocked","url":"http://submit.vendor.example","scanner":"blocklist","reason":"`+reason+`","request_id":"submit-query","time":"2026-03-01T09:30:00Z"}`)
	recent := recentJSON(t, "--log", log, "--blocked")
	if len(recent.Events) != 1 || !strings.Contains(recent.Events[0].Summary, reason) {
		t.Fatalf("recent events = %+v, want the query destination in the summary", recent.Events)
	}
	out, err := runExplainCmd(t, "event", "submit-query", "--log", log)
	if err != nil || !strings.Contains(out, reason) || strings.Contains(out, "destination is on the blocklist") {
		t.Fatalf("explain event submit-query err=%v:\n%s", err, out)
	}
}
