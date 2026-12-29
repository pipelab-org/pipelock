// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
)

func TestExplainEvent_LastFlag(t *testing.T) {
	lines := []string{
		`{"time":"2026-04-01T10:00:00Z","event":"blocked","method":"GET","url":"https://api.vendor.example/first","request_id":"req-019d0000-0000-7000-8000-000000000001","scanner":"blocklist","reason":"destination is on the blocklist"}`,
		`{"time":"2026-04-01T10:01:00Z","event":"blocked","method":"POST","url":"https://api.vendor.example/second","request_id":"req-019d0000-0000-7000-8000-000000000002","scanner":"core_ssrf","reason":"private IP literal"}`,
		`{"time":"2026-04-01T10:02:00Z","event":"allowed","method":"GET","url":"https://api.vendor.example/third","request_id":"req-019d0000-0000-7000-8000-000000000003","status_code":200}`,
	}
	log := writeAuditLines(t, lines...)

	t.Run("latest overall", func(t *testing.T) {
		out, err := runExplainCmd(t, "event", "--last", "--json", "--log", log)
		if err != nil {
			t.Fatalf("unexpected error: %v\n%s", err, out)
		}
		var rep explainEventReport
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatalf("unmarshal report: %v\n%s", err, out)
		}
		if rep.ID != "req-019d0000-0000-7000-8000-000000000003" || rep.Outcome != explainEventOutcomeAllowed {
			t.Fatalf("got ID=%q outcome=%q, want third allowed event", rep.ID, rep.Outcome)
		}
	})

	t.Run("latest blocked", func(t *testing.T) {
		out, err := runExplainCmd(t, "event", "--blocked", "--last", "--json", "--log", log)
		if err != nil {
			t.Fatalf("unexpected error: %v\n%s", err, out)
		}
		var rep explainEventReport
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatalf("unmarshal report: %v\n%s", err, out)
		}
		if rep.ID != "req-019d0000-0000-7000-8000-000000000002" || rep.Outcome != explainEventOutcomeBlocked || rep.Scanner != "core_ssrf" {
			t.Fatalf("got ID=%q outcome=%q scanner=%q, want second blocked event", rep.ID, rep.Outcome, rep.Scanner)
		}
	})

	t.Run("latest blocked within window", func(t *testing.T) {
		out, err := runExplainCmd(t, "event", "--blocked", "--last", "--until", "2026-04-01T10:00:30Z", "--json", "--log", log)
		if err != nil {
			t.Fatalf("unexpected error: %v\n%s", err, out)
		}
		var rep explainEventReport
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatalf("unmarshal report: %v\n%s", err, out)
		}
		if rep.ID != "req-019d0000-0000-7000-8000-000000000001" {
			t.Fatalf("got ID=%q, want first blocked event in window", rep.ID)
		}
	})

	t.Run("latest explanation excludes related decisions outside window", func(t *testing.T) {
		sharedID := strings.ReplaceAll(lines[1], "000000000002", "000000000001")
		log := writeAuditLines(t, lines[0], sharedID)
		out, err := runExplainCmd(t, "event", "--last", "--blocked", "--since", "2026-04-01T10:00:30Z", "--until", "2026-04-01T10:01:30Z", "--json", "--log", log)
		if err != nil {
			t.Fatal(err)
		}
		var rep explainEventReport
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatal(err)
		}
		if rep.Scanner != "core_ssrf" || rep.Time != "2026-04-01T10:01:00Z" || rep.NotSent {
			t.Fatalf("unexpected windowed report: %s", out)
		}
	})

	t.Run("latest adjacent event with no request ID", func(t *testing.T) {
		log := writeAuditLines(t, lines[0], `{"time":"2026-04-01T10:01:00Z","event":"blocked","event_id":"evt_adjacent","scanner":"blocklist"}`)
		out, err := runExplainCmd(t, "event", "--last", "--blocked", "--json", "--log", log)
		if err != nil {
			t.Fatal(err)
		}
		var rep explainEventReport
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatal(err)
		}
		if rep.ID != "evt_adjacent" || rep.MatchedField != "event_id" || rep.NotSent {
			t.Fatalf("unexpected adjacent event report: %s", out)
		}
	})

	t.Run("shared request ID reports latest block under --last and first under direct ID lookup", func(t *testing.T) {
		sharedLog := writeAuditLines(t,
			`{"time":"2026-04-01T10:00:00Z","event":"tunnel_open","method":"CONNECT","target":"api.vendor.example:443","request_id":"req-shared-tunnel"}`,
			`{"time":"2026-04-01T10:00:05Z","event":"blocked","method":"POST","url":"https://api.vendor.example/first","request_id":"req-shared-tunnel","scanner":"dlp","reason":"first block"}`,
			`{"time":"2026-04-01T10:00:10Z","event":"blocked","method":"POST","url":"https://api.vendor.example/second","request_id":"req-shared-tunnel","scanner":"core_ssrf","reason":"second block"}`,
		)

		lastOut, err := runExplainCmd(t, "event", "--last", "--blocked", "--json", "--log", sharedLog)
		if err != nil {
			t.Fatalf("--last error: %v\n%s", err, lastOut)
		}
		var lastRep explainEventReport
		if err := json.Unmarshal([]byte(lastOut), &lastRep); err != nil {
			t.Fatal(err)
		}
		if lastRep.Scanner != "core_ssrf" || lastRep.Time != "2026-04-01T10:00:10Z" || lastRep.CorrelatedBlocked != 2 {
			t.Fatalf("--last report = %+v, want latest block core_ssrf at 10:00:10Z", lastRep)
		}
		if !strings.Contains(strings.Join(lastRep.Notes, "\n"), "reporting the latest blocking event by log order") {
			t.Errorf("--last notes = %v, want latest-block note", lastRep.Notes)
		}

		directOut, err := runExplainCmd(t, "event", "req-shared-tunnel", "--json", "--log", sharedLog)
		if err != nil {
			t.Fatalf("direct ID error: %v\n%s", err, directOut)
		}
		var directRep explainEventReport
		if err := json.Unmarshal([]byte(directOut), &directRep); err != nil {
			t.Fatal(err)
		}
		if directRep.Scanner != "dlp" || directRep.Time != "2026-04-01T10:00:05Z" {
			t.Fatalf("direct report = %+v, want first block dlp at 10:00:05Z", directRep)
		}
	})

	t.Run("long tunnel under --last stays within block cap and reports exact omissions", func(t *testing.T) {
		longLines := make([]string, 0, explainEventMaxCorrelatedBlocks+2)
		base := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
		for i := 1; i <= explainEventMaxCorrelatedBlocks+2; i++ {
			ts := base.Add(time.Duration(i) * time.Second).Format(time.RFC3339)
			longLines = append(longLines, fmt.Sprintf(
				`{"time":%q,"event":"blocked","method":"POST","url":"https://api.vendor.example/%d","request_id":"req-long-tunnel","scanner":"dlp","reason":"block %d"}`,
				ts, i, i,
			))
		}
		longLog := writeAuditLines(t, longLines...)
		out, err := runExplainCmd(t, "event", "--last", "--blocked", "--json", "--log", longLog)
		if err != nil {
			t.Fatalf("--last long tunnel error: %v\n%s", err, out)
		}
		var rep explainEventReport
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatal(err)
		}
		if len(rep.CorrelatedEvents) != explainEventMaxCorrelatedBlocks {
			t.Fatalf("len(CorrelatedEvents) = %d, want cap %d", len(rep.CorrelatedEvents), explainEventMaxCorrelatedBlocks)
		}
		lastEv := rep.CorrelatedEvents[len(rep.CorrelatedEvents)-1]
		if !lastEv.Primary || lastEv.Sequence != explainEventMaxCorrelatedBlocks+2 {
			t.Fatalf("last correlated event = %+v, want primary seq %d", lastEv, explainEventMaxCorrelatedBlocks+2)
		}
		if !strings.Contains(strings.Join(rep.Notes, "\n"), "2 other blocking events are not listed") {
			t.Fatalf("notes = %v, want exact 2 omitted blocking events", rep.Notes)
		}
	})

	t.Run("long tunnel preserves log order when warning follows 200th block", func(t *testing.T) {
		longLines := make([]string, 0, explainEventMaxCorrelatedBlocks+2)
		base := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
		for i := 1; i <= explainEventMaxCorrelatedBlocks; i++ {
			ts := base.Add(time.Duration(i) * time.Second).Format(time.RFC3339)
			longLines = append(longLines, fmt.Sprintf(
				`{"time":%q,"event":"blocked","method":"POST","url":"https://api.vendor.example/%d","request_id":"req-order-tunnel","scanner":"dlp","reason":"block %d"}`,
				ts, i, i,
			))
		}
		longLines = append(longLines,
			fmt.Sprintf(`{"time":%q,"event":"response_scan","action":"warn","url":"https://api.vendor.example/warn","request_id":"req-order-tunnel"}`, base.Add(201*time.Second).Format(time.RFC3339)),
			fmt.Sprintf(`{"time":%q,"event":"blocked","method":"POST","url":"https://api.vendor.example/final","request_id":"req-order-tunnel","scanner":"core_ssrf","reason":"final block"}`, base.Add(202*time.Second).Format(time.RFC3339)),
		)
		out, err := runExplainCmd(t, "event", "--last", "--blocked", "--json", "--log", writeAuditLines(t, longLines...))
		if err != nil {
			t.Fatalf("unexpected error: %v\n%s", err, out)
		}
		var rep explainEventReport
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatal(err)
		}
		n := len(rep.CorrelatedEvents)
		if n < 2 || rep.CorrelatedEvents[n-2].Sequence != 201 || rep.CorrelatedEvents[n-1].Sequence != 202 || !rep.CorrelatedEvents[n-1].Primary {
			t.Fatalf("trailing sequences = %+v, want [..., 201, 202(primary)]", rep.CorrelatedEvents[max(0, n-3):])
		}
	})

	t.Run("capped latest block is listed before later warnings", func(t *testing.T) {
		last := explainEventMaxCorrelatedBlocks + 1
		base := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
		lines := make([]string, 0, last+1)
		for i := 1; i <= last; i++ {
			lines = append(lines, fmt.Sprintf(
				`{"time":%q,"event":"blocked","method":"POST","url":"https://api.vendor.example/%d","request_id":"req-order-tail","scanner":"dlp","reason":"block %d"}`,
				base.Add(time.Duration(i)*time.Second).Format(time.RFC3339), i, i,
			))
		}
		lines = append(lines, fmt.Sprintf(`{"time":%q,"event":"response_scan","action":"warn","url":"https://api.vendor.example/warn","request_id":"req-order-tail"}`, base.Add(time.Duration(last+1)*time.Second).Format(time.RFC3339)))
		out, err := runExplainCmd(t, "event", "--last", "--blocked", "--json", "--log", writeAuditLines(t, lines...))
		if err != nil {
			t.Fatalf("unexpected error: %v\n%s", err, out)
		}
		var rep explainEventReport
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatal(err)
		}
		n := len(rep.CorrelatedEvents)
		if n < 2 || rep.CorrelatedEvents[n-2].Sequence != last || !rep.CorrelatedEvents[n-2].Primary || rep.CorrelatedEvents[n-1].Sequence != last+1 {
			t.Fatalf("trailing events = %+v, want [..., %d(primary), %d]", rep.CorrelatedEvents[max(0, n-3):], last, last+1)
		}
	})

	t.Run("stdin config hints name the audit log", func(t *testing.T) {
		auditPath := writeAuditLines(t, `{"time":"2026-04-01T10:00:00Z","event":"blocked","url":"https://api.vendor.example/x","request_id":"r1","scanner":"dlp","reason":"x"}`)
		cfg := fmt.Sprintf("logging:\n  format: json\n  output: file\n  file: %q\n", auditPath)
		stdinPath := filepath.Join(t.TempDir(), "stdin.yaml")
		if err := os.WriteFile(stdinPath, []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		stdin, err := os.Open(filepath.Clean(stdinPath))
		if err != nil {
			t.Fatal(err)
		}
		orig := os.Stdin
		os.Stdin = stdin
		t.Cleanup(func() { os.Stdin = orig; _ = stdin.Close() })

		out, err := runExplainCmd(t, "event", "--config", "-")
		if err != nil {
			t.Fatalf("unexpected error: %v\n%s", err, out)
		}
		want := "pipelock explain event --blocked --last --log " + cliutil.QuoteCommandArg(auditPath, runtime.GOOS)
		if !strings.Contains(out, want) || strings.Contains(out, "--config -") {
			t.Fatalf("output = %q, want %q and no --config -", out, want)
		}
	})

	t.Run("later block with no ID is disclosed", func(t *testing.T) {
		// LogAirlockDenyReason writes this shape for MCP: no request ID.
		noID := `{"time":"2026-04-01T10:03:00Z","event":"airlock_deny","session":"s","tier":"hard","transport":"mcp_stdio"}`
		const note = "a later block in this log has no ID"
		for name, tc := range map[string]struct {
			rows []string
			want bool
		}{
			"after request ID":  {[]string{lines[0], noID}, true},
			"after event ID":    {[]string{`{"time":"2026-04-01T10:01:00Z","event":"blocked","event_id":"evt_adjacent"}`, noID}, true},
			"before request ID": {[]string{noID, lines[1]}, false},
			"not a block":       {[]string{lines[0], `{"time":"2026-04-01T10:03:00Z","event":"config_reload"}`}, false},
		} {
			for _, extra := range [][]string{nil, {"--blocked"}} {
				args := append([]string{"event", "--last", "--log", writeAuditLines(t, tc.rows...)}, extra...)
				out, err := runExplainCmd(t, args...)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if got := strings.Contains(out, note); got != tc.want {
					t.Errorf("%s %v: note present = %v, want %v\n%s", name, extra, got, tc.want, out)
				}
			}
		}
		_, err := runExplainCmd(t, "event", "--last", "--blocked", "--log", writeAuditLines(t, noID))
		if err == nil || !strings.Contains(err.Error(), "block with no ID") {
			t.Errorf("a log whose only block has no ID must say so, got %v", err)
		}
	})

	t.Run("flag rejections", func(t *testing.T) {
		for _, args := range [][]string{
			{"event", "req-019d0000", "--last", "--log", log},
			{"event", "--last", "--limit", "5", "--log", log},
		} {
			if out, err := runExplainCmd(t, args...); err == nil {
				t.Errorf("%v unexpectedly succeeded:\n%s", args, out)
			}
		}
	})

	t.Run("no matching blocked event", func(t *testing.T) {
		allowedOnly := writeAuditLines(t, lines[2])
		out, err := runExplainCmd(t, "event", "--blocked", "--last", "--log", allowedOnly)
		if err == nil {
			t.Fatalf("expected error when no blocked event exists, got:\n%s", out)
		}
		if !strings.Contains(err.Error(), "no blocked event with an ID found") {
			t.Errorf("unexpected error message: %v", err)
		}
	})

	t.Run("malformed only log reports skipped lines", func(t *testing.T) {
		badLog := writeAuditLines(t, "not-json")
		_, err := runExplainCmd(t, "event", "--last", "--log", badLog)
		if err == nil || !strings.Contains(err.Error(), "malformed or undated") {
			t.Fatalf("expected malformed/undated error, got: %v", err)
		}
	})
}

func TestExplainEvent_LastSaveReceipt(t *testing.T) {
	reqID := "req-019d5555-6666-7000-8000-000000000001"
	blockedLine := strings.ReplaceAll(recentBlockedLine, `"req-no"`, `"`+reqID+`"`)
	fx := newReceiptFixture(t, []receipt.EmitOpts{
		{ActionID: "act-other", RequestID: "req-other", Verdict: config.ActionAllow},
		{ActionID: "act-no", RequestID: reqID, Verdict: config.ActionBlock, Layer: "core_dlp"},
	}, blockedLine)

	for _, tc := range []struct {
		name string
		args []string
	}{
		{"via --blocked --last", []string{"event", "--blocked", "--last", "--config", fx.cfgPath}},
		{"via unique short prefix", []string{"event", "req-019d5555", "--config", fx.cfgPath}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			outPath := filepath.Join(t.TempDir(), "proof.json")
			out, err := runExplainCmd(t, append(tc.args, "--save-receipt", outPath)...)
			if err != nil {
				t.Fatalf("save receipt failed: %v\n%s", err, out)
			}
			data, err := os.ReadFile(filepath.Clean(outPath))
			if err != nil {
				t.Fatalf("read saved receipt: %v", err)
			}
			rec, err := receipt.Unmarshal(data)
			if err != nil {
				t.Fatalf("unmarshal saved receipt: %v", err)
			}
			if err := receipt.VerifyWithKey(rec, fx.keyHex); err != nil {
				t.Fatalf("verify saved receipt: %v", err)
			}
			if !strings.Contains(out, "pipelock verify-receipt") {
				t.Errorf("expected verify-receipt hint in output:\n%s", out)
			}
		})
	}
}

func TestExplainEvent_ShortIDPrefix(t *testing.T) {
	t.Run("prefix length boundaries", func(t *testing.T) {
		for _, prefix := range []string{"req-", "act_", "evt_", "def_"} {
			if explainEventPrefixEligible(prefix+"abc") || !explainEventPrefixEligible(prefix+"abcd") {
				t.Errorf("wrong length boundary for typed prefix %q", prefix)
			}
		}
		if explainEventPrefixEligible("act-a") || !explainEventPrefixEligible("act-ab") {
			t.Error("wrong length boundary for an untyped prefix")
		}
		if explainEventPrefixEligible("ééééé") || !explainEventPrefixEligible("éééééé") {
			t.Error("untyped minimum counts characters, not bytes")
		}
	})

	lines := []string{
		`{"time":"2026-04-01T10:00:00Z","event":"tunnel_open","method":"CONNECT","target":"api.vendor.example:443","request_id":"req-019daabb-1111-7000-8000-000000000001"}`,
		`{"time":"2026-04-01T10:00:01Z","event":"blocked","method":"POST","url":"https://api.vendor.example/upload","request_id":"req-019daabb-1111-7000-8000-000000000001","scanner":"blocklist","reason":"blocked host"}`,
		`{"time":"2026-04-01T10:00:02Z","event":"blocked","method":"GET","url":"https://api.vendor.example/other","request_id":"req-019daabb-2222-7000-8000-000000000002","scanner":"core_ssrf","reason":"private IP"}`,
		`{"time":"2026-04-01T10:00:03Z","event":"blocked","method":"GET","url":"https://api.vendor.example/exact","request_id":"req-019daabb","scanner":"allowlist","reason":"not allowlisted"}`,
		`{"time":"2026-04-01T10:00:04Z","event":"blocked","method":"GET","url":"https://api.vendor.example/act","action_id":"act_99887766aabb","scanner":"blocklist","reason":"fallback match"}`,
		`{"time":"2026-04-01T10:00:05Z","event":"blocked","method":"GET","url":"https://api.vendor.example/act2","action_id":"act_55443322ccdd","scanner":"blocklist","reason":"other action"}`,
		`{"time":"2026-04-01T10:00:06Z","event":"blocked","method":"GET","url":"https://api.vendor.example/act3","action_id":"act_55443322eeff","scanner":"blocklist","reason":"ambiguous action"}`,
	}
	log := writeAuditLines(t, lines...)

	t.Run("unique request_id prefix resolves and correlates all lines", func(t *testing.T) {
		out, err := runExplainCmd(t, "event", "req-019daabb-1111", "--json", "--log", log)
		if err != nil {
			t.Fatalf("unexpected error: %v\n%s", err, out)
		}
		var rep explainEventReport
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if rep.ID != "req-019daabb-1111-7000-8000-000000000001" {
			t.Fatalf("ID = %q, want full request_id", rep.ID)
		}
		if rep.CorrelatedTotal != 2 || rep.CorrelatedBlocked != 1 {
			t.Fatalf("correlated total=%d blocked=%d, want 2/1", rep.CorrelatedTotal, rep.CorrelatedBlocked)
		}
		if !strings.Contains(strings.Join(rep.Notes, "\n"), "matched request_id by unique prefix") {
			t.Errorf("expected prefix match note, got notes=%v", rep.Notes)
		}
	})

	t.Run("exact match always wins over longer prefixes", func(t *testing.T) {
		out, err := runExplainCmd(t, "event", "req-019daabb", "--json", "--log", log)
		if err != nil {
			t.Fatalf("unexpected error: %v\n%s", err, out)
		}
		var rep explainEventReport
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if rep.ID != "req-019daabb" || rep.Scanner != "allowlist" {
			t.Fatalf("got ID=%q scanner=%q, want exact match allowlist", rep.ID, rep.Scanner)
		}
	})

	t.Run("ambiguous request_id prefix fails closed with candidates", func(t *testing.T) {
		noExact := writeAuditLines(t, lines[0], lines[1], lines[2])
		_, err := runExplainCmd(t, "event", "req-019daabb", "--log", noExact)
		if err == nil {
			t.Fatal("expected ambiguity error")
		}
		for _, want := range []string{
			"ambiguous event id prefix",
			"req-019daabb-1111-7000-8000-000000000001",
			"req-019daabb-2222-7000-8000-000000000002",
		} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q missing %q", err.Error(), want)
			}
		}
	})

	t.Run("short prefix below minimum fails closed as not found", func(t *testing.T) {
		_, err := runExplainCmd(t, "event", "req-019", "--log", log)
		if err == nil || !strings.Contains(err.Error(), "not found") {
			t.Fatalf("expected not found for too-short prefix, got: %v", err)
		}
	})

	t.Run("unique fallback action_id prefix resolves", func(t *testing.T) {
		out, err := runExplainCmd(t, "event", "act_9988", "--json", "--log", log)
		if err != nil {
			t.Fatalf("unexpected error: %v\n%s", err, out)
		}
		var rep explainEventReport
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if rep.ID != "act_99887766aabb" || rep.MatchedField != "action_id" {
			t.Fatalf("got ID=%q matched_field=%q", rep.ID, rep.MatchedField)
		}
	})

	t.Run("ambiguous fallback action_id prefix fails closed", func(t *testing.T) {
		_, err := runExplainCmd(t, "event", "act_5544", "--log", log)
		if err == nil || !strings.Contains(err.Error(), "ambiguous event id prefix") {
			t.Fatalf("expected ambiguity error, got: %v", err)
		}
	})

	t.Run("distinct IDs across fields on one row are ambiguous", func(t *testing.T) {
		log := writeAuditLines(t, `{"event":"blocked","request_id":"lookup-req","event_id":"lookup-event","action_id":"lookup-act"}`)
		_, err := runExplainCmd(t, "event", "lookup-", "--log", log)
		for _, want := range []string{"ambiguous event id prefix", "lookup-req", "lookup-event", "lookup-act"} {
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("error %v missing %q", err, want)
			}
		}
	})

	t.Run("unreadable rows leave prefix uniqueness unproven", func(t *testing.T) {
		log := writeAuditLines(t, lines[4], "not-json")
		if _, err := runExplainCmd(t, "event", "act_9988", "--log", log); err == nil || !strings.Contains(err.Error(), "cannot verify event id prefix") {
			t.Fatalf("expected an incomplete lookup error, got %v", err)
		}
		if _, err := runExplainCmd(t, "event", "act_99887766aabb", "--log", log); err != nil {
			t.Fatalf("exact lookup must still work: %v", err)
		}
	})

	t.Run("sanitizes secret-bearing ambiguous prefix candidates", func(t *testing.T) {
		fakeKey := "AKIA" + "IOSFODNN7EXAMPLE"
		secretLog := writeAuditLines(t,
			`{"time":"2026-04-01T10:00:00Z","event":"blocked","request_id":"req-secr1111-`+fakeKey+`","scanner":"dlp"}`,
			`{"time":"2026-04-01T10:00:01Z","event":"blocked","request_id":"req-secr1111-safe","scanner":"dlp"}`,
		)
		_, err := runExplainCmd(t, "event", "req-secr1111", "--log", secretLog)
		if err == nil || !strings.Contains(err.Error(), "ambiguous") {
			t.Fatalf("expected ambiguity error, got: %v", err)
		}
		if strings.Contains(err.Error(), fakeKey) {
			t.Fatalf("secret leaked in ambiguity error: %v", err)
		}
	})
}
