// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
)

const (
	corrReqID = "req-multi"

	corrEntropyAnomaly = `{"time":"2026-07-06T01:00:01Z","event":"anomaly","method":"CONNECT","url":"https://api.vendor.example","request_id":"req-multi","scanner":"cross_request_entropy","reason":"entropy budget exceeded","remediation_hint":"Raise the cross-request entropy budget."}`
	corrTLSAnomaly     = `{"time":"2026-07-06T01:00:02Z","event":"anomaly","method":"CONNECT","url":"https://api.vendor.example","request_id":"req-multi","scanner":"tls_intercept","reason":"certificate pinned upstream"}`
	corrResponseBlock  = `{"time":"2026-07-06T01:00:03Z","event":"response_scan","method":"GET","url":"https://api.vendor.example","request_id":"req-multi","scanner":"response_scan","action":"block","patterns":["prompt_override"],"remediation_hint":"Review the response_scanning pattern set."}`
	corrSecondBlock    = `{"time":"2026-07-06T01:00:04Z","event":"blocked","method":"GET","url":"https://api.vendor.example","request_id":"req-multi","scanner":"dlp","reason":"credential pattern","remediation_hint":"Add a narrow DLP exemption."}`
	corrInterceptHTTP  = `{"time":"2026-07-06T01:00:05Z","event":"intercept_http","method":"GET","url":"https://api.vendor.example","request_id":"req-multi","status_code":403}`
)

func corrScan(t *testing.T, lines ...string) explainEventLookup {
	t.Helper()
	lookup, err := scanExplainEvent(strings.NewReader(strings.Join(lines, "\n")+"\n"), corrReqID)
	if err != nil {
		t.Fatalf("scanExplainEvent: %v", err)
	}
	if !lookup.found {
		t.Fatal("expected a match")
	}
	return lookup
}

func corrSequences(events []explainEventCorrelatedEvent) []int {
	seqs := make([]int, 0, len(events))
	for _, ev := range events {
		seqs = append(seqs, ev.Sequence)
	}
	return seqs
}

func TestScanExplainEvent_CorrelatedEvents(t *testing.T) {
	tests := []struct {
		name          string
		lines         []string
		wantScanner   string
		wantOutcome   string
		wantHint      string
		wantTotal     int
		wantBlocked   int
		wantMultiple  bool
		wantPrimary   int
		wantNoteParts []string
	}{
		{
			name:          "anomaly then block",
			lines:         []string{corrEntropyAnomaly, corrTLSAnomaly, corrResponseBlock, corrInterceptHTTP},
			wantScanner:   "response_scan",
			wantOutcome:   explainEventOutcomeBlocked,
			wantHint:      "Review the response_scanning pattern set.",
			wantTotal:     4,
			wantBlocked:   1,
			wantPrimary:   3,
			wantNoteParts: []string{"reporting the blocking event (sequence 3)"},
		},
		{
			name:          "block then anomaly",
			lines:         []string{corrResponseBlock, corrEntropyAnomaly, corrTLSAnomaly},
			wantScanner:   "response_scan",
			wantOutcome:   explainEventOutcomeBlocked,
			wantHint:      "Review the response_scanning pattern set.",
			wantTotal:     3,
			wantBlocked:   1,
			wantPrimary:   1,
			wantNoteParts: []string{"reporting the blocking event (sequence 1)"},
		},
		{
			name:          "two blocks reports the first by log order",
			lines:         []string{corrEntropyAnomaly, corrResponseBlock, corrSecondBlock, corrInterceptHTTP},
			wantScanner:   "response_scan",
			wantOutcome:   explainEventOutcomeBlocked,
			wantHint:      "Review the response_scanning pattern set.",
			wantTotal:     4,
			wantBlocked:   2,
			wantMultiple:  true,
			wantPrimary:   2,
			wantNoteParts: []string{"2 of 4 events", "first blocking event by log order (sequence 2)", "the other blocks are listed"},
		},
		{
			name:          "two blocks in reverse order reports the other block",
			lines:         []string{corrSecondBlock, corrResponseBlock},
			wantScanner:   "dlp",
			wantOutcome:   explainEventOutcomeBlocked,
			wantHint:      "Add a narrow DLP exemption.",
			wantTotal:     2,
			wantBlocked:   2,
			wantMultiple:  true,
			wantPrimary:   1,
			wantNoteParts: []string{"first blocking event by log order (sequence 1)"},
		},
		{
			name:          "no block keeps the first event",
			lines:         []string{corrEntropyAnomaly, corrTLSAnomaly, corrInterceptHTTP},
			wantScanner:   "cross_request_entropy",
			wantOutcome:   "",
			wantHint:      "Raise the cross-request entropy budget.",
			wantTotal:     3,
			wantBlocked:   0,
			wantPrimary:   1,
			wantNoteParts: []string{"none recorded a block (3 with unknown outcome); reporting the first by log order"},
		},
		{
			name:          "a flagged event is reported over an earlier allow",
			lines:         []string{`{"event":"allowed","request_id":"req-multi"}`, `{"event":"response_scan","request_id":"req-multi","action":"warn"}`},
			wantOutcome:   explainEventOutcomeWarned,
			wantTotal:     2,
			wantPrimary:   2,
			wantNoteParts: []string{"none were blocked; reporting the first flagged event (sequence 2)"},
		},
		{
			name:          "known outcomes without a block or finding",
			lines:         []string{`{"event":"allowed","request_id":"req-multi"}`, `{"event":"allowed","request_id":"req-multi"}`},
			wantOutcome:   explainEventOutcomeAllowed,
			wantTotal:     2,
			wantPrimary:   1,
			wantNoteParts: []string{"none were blocked; reporting the first by log order"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report := corrScan(t, tt.lines...).report
			if report.Scanner != tt.wantScanner || report.Outcome != tt.wantOutcome || report.RemediationHint != tt.wantHint {
				t.Fatalf("primary = scanner %q outcome %q hint %q, want %q %q %q",
					report.Scanner, report.Outcome, report.RemediationHint, tt.wantScanner, tt.wantOutcome, tt.wantHint)
			}
			if report.CorrelatedTotal != tt.wantTotal || report.CorrelatedBlocked != tt.wantBlocked || report.MultipleBlocks != tt.wantMultiple {
				t.Fatalf("total/blocked/multiple = %d/%d/%t, want %d/%d/%t",
					report.CorrelatedTotal, report.CorrelatedBlocked, report.MultipleBlocks, tt.wantTotal, tt.wantBlocked, tt.wantMultiple)
			}
			if report.CorrelatedTruncated {
				t.Fatal("correlated_truncated set for a short list")
			}
			if len(report.CorrelatedEvents) != tt.wantTotal {
				t.Fatalf("listed %d events, want %d", len(report.CorrelatedEvents), tt.wantTotal)
			}
			for i, ev := range report.CorrelatedEvents {
				if ev.Sequence != i+1 {
					t.Fatalf("event %d has sequence %d; list must stay in log order", i, ev.Sequence)
				}
				if ev.Primary != (ev.Sequence == tt.wantPrimary) {
					t.Fatalf("event %d primary = %t, want primary sequence %d", ev.Sequence, ev.Primary, tt.wantPrimary)
				}
				if ev.Outcome == "" {
					t.Fatalf("event %d has empty outcome; unknown must be explicit", ev.Sequence)
				}
			}
			joined := strings.Join(report.Notes, "\n")
			for _, part := range tt.wantNoteParts {
				if !strings.Contains(joined, part) {
					t.Fatalf("notes missing %q:\n%s", part, joined)
				}
			}
		})
	}
}

// The case that motivated the report: the entropy anomaly came first and used
// to be reported with an unknown outcome, hiding the later block.
func TestExplainEventCmd_CorrelatedBlockIsNamedWithRemediation(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.log")
	body := strings.Join([]string{corrEntropyAnomaly, corrTLSAnomaly, corrResponseBlock, corrInterceptHTTP}, "\n") + "\n"
	if err := os.WriteFile(logPath, []byte(body), 0o600); err != nil {
		t.Fatalf("write audit log: %v", err)
	}

	out, err := runExplainCmd(t, "event", corrReqID, "--log", logPath)
	if err != nil {
		t.Fatalf("explain event: %v\n%s", err, out)
	}
	head, related, ok := strings.Cut(out, "Related events")
	if !ok {
		t.Fatalf("output has no Related events section:\n%s", out)
	}
	for _, want := range []string{"Event:   response_scan", "Verdict: BLOCKED", "Scanner: response_scan", "Review the response_scanning pattern set."} {
		if !strings.Contains(head, want) {
			t.Fatalf("reported event missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(head, "entropy budget") || strings.Contains(head, "Verdict: UNKNOWN") {
		t.Fatalf("reported event still describes the anomaly:\n%s", out)
	}
	for _, want := range []string{
		"(4 with this id, 1 blocked",
		"   1. UNKNOWN anomaly scanner=cross_request_entropy why=entropy budget exceeded",
		"   2. UNKNOWN anomaly scanner=tls_intercept",
		" * 3. BLOCKED response_scan scanner=response_scan",
		"   4. UNKNOWN intercept_http",
	} {
		if !strings.Contains(related, want) {
			t.Fatalf("related events missing %q:\n%s", want, related)
		}
	}

	jsonOut, err := runExplainCmd(t, "event", corrReqID, "--log", logPath, "--json")
	if err != nil {
		t.Fatalf("explain event --json: %v\n%s", err, jsonOut)
	}
	var generic map[string]any
	if err := json.Unmarshal([]byte(jsonOut), &generic); err != nil {
		t.Fatalf("decode JSON: %v\n%s", err, jsonOut)
	}
	for _, key := range []string{"correlated_events", "correlated_total", "correlated_blocked"} {
		if _, ok := generic[key]; !ok {
			t.Fatalf("JSON missing %q:\n%s", key, jsonOut)
		}
	}
	for _, key := range []string{"correlated_truncated", "multiple_blocks"} {
		if _, ok := generic[key]; ok {
			t.Fatalf("JSON has %q set for one block in four events:\n%s", key, jsonOut)
		}
	}
	if generic["outcome"] != explainEventOutcomeBlocked || generic["scanner"] != "response_scan" {
		t.Fatalf("JSON primary = outcome %v scanner %v", generic["outcome"], generic["scanner"])
	}
}

func TestExplainEventCmd_MultipleBlocksSurfaced(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.log")
	body := strings.Join([]string{corrResponseBlock, corrSecondBlock}, "\n") + "\n"
	if err := os.WriteFile(logPath, []byte(body), 0o600); err != nil {
		t.Fatalf("write audit log: %v", err)
	}

	out, err := runExplainCmd(t, "event", corrReqID, "--log", logPath)
	if err != nil {
		t.Fatalf("explain event: %v\n%s", err, out)
	}
	for _, want := range []string{
		"(2 with this id, 2 blocked",
		" * 1. BLOCKED response_scan",
		"   2. BLOCKED blocked scanner=dlp why=credential pattern",
		"remediation: Add a narrow DLP exemption.",
		"note: 2 of 2 events sharing this request id were blocked",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("output missing %q:\n%s", want, out)
		}
	}

	jsonOut, err := runExplainCmd(t, "event", corrReqID, "--log", logPath, "--json")
	if err != nil {
		t.Fatalf("explain event --json: %v", err)
	}
	var report explainEventReport
	if err := json.Unmarshal([]byte(jsonOut), &report); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
	if !report.MultipleBlocks || report.CorrelatedBlocked != 2 {
		t.Fatalf("multiple_blocks=%t correlated_blocked=%d, want true/2", report.MultipleBlocks, report.CorrelatedBlocked)
	}
	if got := report.CorrelatedEvents[1].RemediationHint; got != "Add a narrow DLP exemption." {
		t.Fatalf("second block remediation = %q", got)
	}
}

// A lone event keeps its report shape and includes the full malformed-line count.
func TestExplainEventCmd_SingleEventReport(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	line := `{"time":"2026-07-06T01:02:03Z","event":"blocked","method":"GET","url":"https://api.vendor.example/path","request_id":"req-single","scanner":"entropy","reason":"high entropy query param","remediation_hint":"Add a narrow query entropy exemption."}`
	// Malformed and unrelated lines after the match used to go uncounted.
	body := line + "\n{not json\n" + `{"event":"allowed","request_id":"other"}` + "\n"
	if err := os.WriteFile(logPath, []byte(body), 0o600); err != nil {
		t.Fatalf("write audit log: %v", err)
	}

	out, err := runExplainCmd(t, "event", "req-single", "--log", logPath)
	if err != nil {
		t.Fatalf("explain event: %v\n%s", err, out)
	}
	want := strings.Join([]string{
		"Pipelock Explain Event",
		"======================",
		"Pipelock stopped a request to https://api.vendor.example: address contains random-looking text.",
		"",
		"ID:      req-single (request_id)",
		"Config:  (built-in defaults)",
		"Log:     " + logPath,
		"Time:    2026-07-06T01:02:03Z",
		"Event:   blocked",
		"Verdict: BLOCKED",
		"Method:  GET",
		"Target:  https://api.vendor.example",
		"View:    path",
		"Scanner: entropy",
		"Layer:   entropy",
		"Why:     high entropy query param",
		"",
		"Remediation:",
		"  Add a narrow query entropy exemption.",
		"note: 1 malformed audit log line(s) skipped",
		"",
		"This report comes from the audit log, which is not signed. For a signed record of",
		"this one decision that someone else can check, add:  --save-receipt event.json",
		"",
	}, "\n")
	if out != want {
		t.Fatalf("single-event text changed.\n got:\n%s\nwant:\n%s", out, want)
	}

	jsonOut, err := runExplainCmd(t, "event", "req-single", "--log", logPath, "--json")
	if err != nil {
		t.Fatalf("explain event --json: %v", err)
	}
	// A single event omits correlation fields.
	wantJSON := fmt.Sprintf(`{
  "id": "req-single",
  "matched_field": "request_id",
  "config_file": "(built-in defaults)",
  "audit_log": %q,
  "version": %q,
  "time": "2026-07-06T01:02:03Z",
  "event": "blocked",
  "outcome": "blocked",
  "method": "GET",
  "target": "https://api.vendor.example",
  "target_view": "path",
  "scanner": "entropy",
  "layer": "entropy",
  "reason": "high entropy query param",
  "remediation_hint": "Add a narrow query entropy exemption.",
  "notes": [
    "1 malformed audit log line(s) skipped"
  ],
  "summary": "Pipelock stopped a request to https://api.vendor.example: address contains random-looking text."
}
`, logPath, cliutil.Version)
	if jsonOut != wantJSON {
		t.Fatalf("single-event JSON changed.\n got:\n%s\nwant:\n%s", jsonOut, wantJSON)
	}
}

func TestScanExplainEvent_MalformedLineCount(t *testing.T) {
	tests := []struct {
		name        string
		body        string
		wantSkipped int
	}{
		{"single match counts later malformed lines", corrResponseBlock + "\n{bad\n", 1},
		{"malformed before match is counted", "{bad\n" + corrResponseBlock + "\n{bad\n", 2},
		{"malformed between matches is counted", corrEntropyAnomaly + "\n{bad\n" + corrResponseBlock + "\n{bad\n", 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lookup, err := scanExplainEvent(strings.NewReader(tt.body), corrReqID)
			if err != nil || !lookup.found {
				t.Fatalf("found=%t err=%v", lookup.found, err)
			}
			if lookup.skippedLines != tt.wantSkipped {
				t.Fatalf("skippedLines = %d, want %d", lookup.skippedLines, tt.wantSkipped)
			}
		})
	}
}

func TestExplainEventCmd_UnreadableAndUnknownNotes(t *testing.T) {
	for _, tc := range []struct {
		name    string
		lines   []string
		unknown bool
	}{
		{"single", []string{corrEntropyAnomaly, "{bad"}, false},
		{"correlated", []string{corrEntropyAnomaly, corrTLSAnomaly, "{bad"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "audit.log")
			if err := os.WriteFile(path, []byte(strings.Join(tc.lines, "\n")+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			for _, jsonOutput := range []bool{false, true} {
				args := []string{"event", corrReqID, "--log", path}
				if jsonOutput {
					args = append(args, "--json")
				}
				out, err := runExplainCmd(t, args...)
				if err != nil {
					t.Fatalf("output: %s, error: %v", out, err)
				}
				if !strings.Contains(out, "1 malformed audit log line(s) skipped") {
					t.Fatalf("missing skipped note: %s", out)
				}
				if tc.unknown && !strings.Contains(out, "none recorded a block (2 with unknown outcome)") {
					t.Fatalf("missing unknown note: %s", out)
				}
			}
		})
	}
}

func TestScanExplainEvent_CorrelationCap(t *testing.T) {
	anomaly := func(i int) string {
		return fmt.Sprintf(`{"time":"2026-07-06T02:00:%02dZ","event":"anomaly","request_id":"req-multi","scanner":"cross_request_entropy","reason":"entropy budget exceeded"}`, i%60)
	}
	extra := 10
	lines := make([]string, 0, explainEventMaxCorrelated+extra+2)
	for i := 0; i < explainEventMaxCorrelated+extra; i++ {
		lines = append(lines, anomaly(i))
	}

	t.Run("no block truncates the listing and keeps counts", func(t *testing.T) {
		report := corrScan(t, lines...).report
		if report.CorrelatedTotal != len(lines) || !report.CorrelatedTruncated || len(report.CorrelatedEvents) != explainEventMaxCorrelated {
			t.Fatalf("total=%d truncated=%t listed=%d", report.CorrelatedTotal, report.CorrelatedTruncated, len(report.CorrelatedEvents))
		}
		if !strings.Contains(strings.Join(report.Notes, "\n"), fmt.Sprintf("%d with unknown outcome", len(lines))) {
			t.Fatalf("unknown count excludes omitted events: %v", report.Notes)
		}
		if !strings.Contains(strings.Join(report.Notes, "\n"), fmt.Sprintf("only the first %d events are listed, plus later blocking events up to %d blocks in total", explainEventMaxCorrelated, explainEventMaxCorrelatedBlocks)) {
			t.Fatalf("truncation not stated in notes: %v", report.Notes)
		}
		var buf bytes.Buffer
		printExplainEventReport(&buf, report)
		if !strings.Contains(buf.String(), "listing capped at") {
			t.Fatalf("text output does not say the list was capped:\n%s", buf.String())
		}
	})

	t.Run("blocks past the bound stay listed with their own remediation", func(t *testing.T) {
		all := append(append([]string(nil), lines...), corrResponseBlock, corrSecondBlock)
		report := corrScan(t, all...).report
		if report.Outcome != explainEventOutcomeBlocked || report.Scanner != "response_scan" {
			t.Fatalf("primary = %q/%q, want the first block", report.Outcome, report.Scanner)
		}
		if report.CorrelatedBlocked != 2 || !report.MultipleBlocks || !report.CorrelatedTruncated {
			t.Fatalf("blocked=%d multiple=%t truncated=%t", report.CorrelatedBlocked, report.MultipleBlocks, report.CorrelatedTruncated)
		}
		if len(report.CorrelatedEvents) != explainEventMaxCorrelated+2 {
			t.Fatalf("listed %d events, want the bound plus both blocks", len(report.CorrelatedEvents))
		}
		primary := report.CorrelatedEvents[len(report.CorrelatedEvents)-2]
		second := report.CorrelatedEvents[len(report.CorrelatedEvents)-1]
		if !primary.Primary || primary.Sequence != len(lines)+1 || primary.RemediationHint == "" {
			t.Fatalf("primary block = %+v, want sequence %d", primary, len(lines)+1)
		}
		if second.Primary || second.Sequence != len(lines)+2 || second.Outcome != explainEventOutcomeBlocked || second.RemediationHint != "Add a narrow DLP exemption." {
			t.Fatalf("later block = %+v, want its own remediation kept", second)
		}
		seqs := corrSequences(report.CorrelatedEvents)
		if !sort.IntsAreSorted(seqs) {
			t.Fatalf("sequences not in log order: %v", seqs)
		}
	})

	t.Run("a block on the bound is not reported as truncated", func(t *testing.T) {
		exact := make([]string, 0, explainEventMaxCorrelated+1)
		for i := 0; i < explainEventMaxCorrelated; i++ {
			exact = append(exact, anomaly(i))
		}
		exact = append(exact, corrResponseBlock)
		report := corrScan(t, exact...).report
		if report.CorrelatedTruncated || report.CorrelatedTotal != len(exact) || len(report.CorrelatedEvents) != len(exact) {
			t.Fatalf("total=%d listed=%d truncated=%t, want every event and no truncation", report.CorrelatedTotal, len(report.CorrelatedEvents), report.CorrelatedTruncated)
		}
		if report.Scanner != "response_scan" || report.Outcome != explainEventOutcomeBlocked {
			t.Fatalf("primary = %q/%q, want the block", report.Scanner, report.Outcome)
		}
	})
}

// Deny records that the audit logger writes without action=block or event=blocked.
// An earlier anomaly must not keep the headline remediation.
func TestScanExplainEvent_DenyByNameBeatsEarlierAnomaly(t *testing.T) {
	tests := []struct {
		name  string
		event string
		line  string
	}{
		{
			name:  "kill switch",
			event: string(audit.EventKillSwitchDeny),
			line:  `{"time":"2026-07-06T03:00:02Z","event":"kill_switch_deny","request_id":"req-multi","transport":"http","endpoint":"https://api.vendor.example","source":"global","deny_message":"all traffic halted","remediation_hint":"Turn the kill switch off."}`,
		},
		{
			name:  "airlock",
			event: string(audit.EventAirlockDeny),
			line:  `{"time":"2026-07-06T03:00:02Z","event":"airlock_deny","request_id":"req-multi","method":"GET","session":"sess-1","tier":"hard","transport":"fetch","reason":"quarantine","remediation_hint":"Release the airlock tier."}`,
		},
		{
			name:  "websocket",
			event: string(audit.EventWSBlocked),
			line:  `{"time":"2026-07-06T03:00:02Z","event":"ws_blocked","request_id":"req-multi","scanner":"dlp","reason":"credential pattern","remediation_hint":"Narrow the WebSocket DLP rule."}`,
		},
		{
			name:  "sni mismatch",
			event: string(audit.EventSNIMismatch),
			line:  `{"time":"2026-07-06T03:00:02Z","event":"sni_mismatch","request_id":"req-multi","connect_host":"api.vendor.example","category":"mismatch","remediation_hint":"Send a ClientHello whose SNI matches the CONNECT target."}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report := corrScan(t, corrEntropyAnomaly, tt.line).report
			if report.Event != tt.event || report.Outcome != explainEventOutcomeBlocked {
				t.Fatalf("primary = event %q outcome %q, want %q blocked", report.Event, report.Outcome, tt.event)
			}
			if report.RemediationHint == "" || strings.Contains(report.RemediationHint, "entropy") {
				t.Fatalf("remediation = %q, want the deny event's hint", report.RemediationHint)
			}
			if report.CorrelatedBlocked != 1 || report.MultipleBlocks {
				t.Fatalf("blocked=%d multiple=%t", report.CorrelatedBlocked, report.MultipleBlocks)
			}
			joined := strings.Join(report.Notes, "\n")
			if strings.Contains(joined, "recorded outcome is unknown") || strings.Contains(joined, "none were blocked") {
				t.Fatalf("blocking deny still described as unknown:\n%s", joined)
			}
		})
	}
}

// A lone deny-by-name event keeps the pre-correlation verdict. Selection must
// not relabel a single-event report.
func TestScanExplainEvent_ExplicitVerdictBeatsDenyEventName(t *testing.T) {
	// A recorded non-block verdict must not be promoted because of the event name.
	allowedSNI := `{"event":"sni_mismatch","request_id":"req-multi","action":"allow","remediation_hint":"ignored"}`
	report := corrScan(t, allowedSNI, corrResponseBlock).report
	if report.Event != "response_scan" || report.Outcome != explainEventOutcomeBlocked || report.Scanner != "response_scan" {
		t.Fatalf("primary = event %q outcome %q scanner %q, want the later response_scan block", report.Event, report.Outcome, report.Scanner)
	}
	if report.CorrelatedBlocked != 1 {
		t.Fatalf("blocked=%d, want only the response_scan line", report.CorrelatedBlocked)
	}
}

// A lone deny event gets the same blocked verdict it gets beside other events.
func TestScanExplainEvent_SingleDenyByNameIsBlocked(t *testing.T) {
	for _, name := range []audit.EventType{audit.EventKillSwitchDeny, audit.EventAirlockDeny, audit.EventWSBlocked, audit.EventSNIMismatch} {
		t.Run(string(name), func(t *testing.T) {
			line := `{"event":"` + string(name) + `","request_id":"req-multi","remediation_hint":"Clear the denial."}` + "\n"
			lookup, err := scanExplainEvent(strings.NewReader(line), corrReqID)
			if err != nil || !lookup.found {
				t.Fatalf("found=%t err=%v", lookup.found, err)
			}
			report := lookup.report
			if report.Event != string(name) || report.Outcome != explainEventOutcomeBlocked || len(report.CorrelatedEvents) != 0 || report.CorrelatedTotal != 0 {
				t.Fatalf("lone deny report = %+v, want outcome blocked and no correlation", report)
			}
			if strings.Contains(strings.Join(report.Notes, "\n"), "recorded outcome is unknown") {
				t.Fatalf("notes = %v, want no unknown-outcome note", report.Notes)
			}
		})
	}
	// An explicit non-block verdict on a deny-named line still wins.
	line := `{"event":"kill_switch_deny","request_id":"req-multi","action":"allow"}` + "\n"
	lookup, err := scanExplainEvent(strings.NewReader(line), corrReqID)
	if err != nil || !lookup.found || lookup.report.Outcome != explainEventOutcomeAllowed {
		t.Fatalf("explicit allow on a deny-named line = %+v err=%v, want allowed", lookup.report, err)
	}
}

// Lookups by non-request ids keep reporting one event and ignore correlation.
func TestScanExplainEvent_FallbackIDsUnchanged(t *testing.T) {
	body := strings.Join([]string{
		`{"event":"blocked","event_id":"evt-1","scanner":"dlp","reason":"first"}`,
		`{"event":"blocked","event_id":"evt-1","scanner":"dlp","reason":"second"}`,
		"",
	}, "\n")
	lookup, err := scanExplainEvent(strings.NewReader(body), "evt-1")
	if err != nil || !lookup.found {
		t.Fatalf("found=%t err=%v", lookup.found, err)
	}
	r := lookup.report
	if r.MatchedField != explainEventIDEvent || r.Reason != "first" {
		t.Fatalf("report = %+v, want the first event_id match", r)
	}
	if len(r.CorrelatedEvents) != 0 || r.CorrelatedTotal != 0 || r.MultipleBlocks {
		t.Fatalf("fallback lookup gained correlation fields: %+v", r)
	}
}

func TestScanExplainEvent_OversizedLineAfterMatchStillRefused(t *testing.T) {
	body := corrResponseBlock + "\n" + strings.Repeat("x", 1<<20+1) + "\n"
	lookup, err := scanExplainEvent(strings.NewReader(body), corrReqID)
	if err == nil || lookup.found {
		t.Fatalf("found=%t err=%v, want oversized-line refusal", lookup.found, err)
	}
}

// TestScanExplainEvent_BlockListingBound covers one intercepted tunnel whose
// inner requests share a request id and are all denied: the listing stays
// bounded, the first block stays the reported one, and the omission is stated.
func TestScanExplainEvent_BlockListingBound(t *testing.T) {
	const blocks = explainEventMaxCorrelatedBlocks + 25
	lines := make([]string, 0, explainEventMaxCorrelated+blocks)
	for i := 0; i < explainEventMaxCorrelated; i++ {
		lines = append(lines, fmt.Sprintf(`{"event":"anomaly","request_id":"req-multi","scanner":"cross_request_entropy","reason":"entropy budget exceeded","n":%d}`, i))
	}
	for i := 0; i < blocks; i++ {
		lines = append(lines, fmt.Sprintf(`{"event":"airlock_deny","request_id":"req-multi","tier":"hard","n":%d}`, i))
	}
	report := corrScan(t, lines...).report
	if report.CorrelatedBlocked != blocks || report.CorrelatedTotal != len(lines) {
		t.Fatalf("blocked=%d total=%d, want every match counted", report.CorrelatedBlocked, report.CorrelatedTotal)
	}
	listedBlocks := 0
	for _, ev := range report.CorrelatedEvents {
		if ev.Outcome == explainEventOutcomeBlocked {
			listedBlocks++
		}
	}
	if listedBlocks != explainEventMaxCorrelatedBlocks || !report.CorrelatedTruncated {
		t.Fatalf("listed %d blocks truncated=%t, want %d and truncated", listedBlocks, report.CorrelatedTruncated, explainEventMaxCorrelatedBlocks)
	}
	if report.Event != "airlock_deny" || report.Outcome != explainEventOutcomeBlocked {
		t.Fatalf("primary = %q/%q, want the first airlock denial", report.Event, report.Outcome)
	}
	joined := strings.Join(report.Notes, "\n")
	want := fmt.Sprintf("%d later blocking events are not listed", blocks-explainEventMaxCorrelatedBlocks)
	if !strings.Contains(joined, want) {
		t.Fatalf("notes %v do not state %q", report.Notes, want)
	}
	// The count above is the disclosure. A note that says the other blocks are
	// listed denies it, and an operator can stop at that sentence.
	if strings.Contains(joined, "the other blocks are listed") {
		t.Fatalf("notes claim omitted blocks are listed:\n%s", joined)
	}
}

// One block followed by more non-blocking lines than the display bound must
// not say every other event is listed. The cap note is the disclosure.
func TestScanExplainEvent_SingleBlockTruncationDoesNotClaimFullList(t *testing.T) {
	lines := make([]string, 0, explainEventMaxCorrelated+5)
	lines = append(lines, corrResponseBlock)
	for i := 0; i < explainEventMaxCorrelated+4; i++ {
		lines = append(lines, fmt.Sprintf(`{"event":"anomaly","request_id":"req-multi","scanner":"tls_intercept","reason":"certificate pinned upstream","n":%d}`, i))
	}
	report := corrScan(t, lines...).report
	if report.CorrelatedBlocked != 1 || !report.CorrelatedTruncated {
		t.Fatalf("blocked=%d truncated=%t, want one block and a capped list", report.CorrelatedBlocked, report.CorrelatedTruncated)
	}
	joined := strings.Join(report.Notes, "\n")
	if strings.Contains(joined, "the others are listed") {
		t.Fatalf("notes claim a complete related list:\n%s", joined)
	}
	if report.Scanner != "response_scan" || report.CorrelatedEvents[0].Sequence != 1 || !report.CorrelatedEvents[0].Primary {
		t.Fatalf("primary block was not kept: scanner %q first %+v", report.Scanner, report.CorrelatedEvents[0])
	}
}

func TestExplainEventCmd_HelpStatesBlockListingCap(t *testing.T) {
	long := explainEventCmd().Long
	if strings.Contains(long, "never hidden") {
		t.Fatalf("help still claims a later block is never hidden:\n%s", long)
	}
	want := fmt.Sprintf("at most %d", explainEventMaxCorrelatedBlocks)
	if !strings.Contains(long, want) {
		t.Fatalf("help missing %q:\n%s", want, long)
	}
}

func TestExplainEventCmd_HelpStatesWhenUpstreamTimingIsSelected(t *testing.T) {
	long := explainEventCmd().Long
	if !strings.Contains(long, "only if the first event is a tunnel or TLS interception") {
		t.Fatalf("help omits when an event with upstream timing is selected:\n%s", long)
	}
}
