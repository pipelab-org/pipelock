// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/contententropy"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

func writeAuditLines(t *testing.T, lines ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("write audit log: %v", err)
	}
	return path
}

func recentJSON(t *testing.T, args ...string) recentEventsReport {
	t.Helper()
	out, err := runExplainCmd(t, append([]string{"event", "--json"}, args...)...)
	if err != nil {
		t.Fatalf("explain event %v: %v\n%s", args, err, out)
	}
	var report recentEventsReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("decode: %v\n%s", err, out)
	}
	return report
}

const (
	recentAllowedLine = `{"event":"forward_http","method":"GET","url":"http://docs.vendor.example","request_id":"req-ok","time":"2026-07-06T01:00:00Z"}`
	recentBlockedLine = `{"event":"blocked","method":"GET","url":"http://docs.vendor.example/[redacted]","request_id":"req-no","action_id":"act-no","scanner":"core_dlp","reason":"core DLP match: AWS Access ID (critical)","time":"2026-07-06T01:01:00Z"}`
)

func TestExplainEventRecent_ListsRequestsNewestFirst(t *testing.T) {
	log := writeAuditLines(t,
		`{"event":"startup","time":"2026-07-06T00:59:00Z"}`,
		recentAllowedLine,
		recentBlockedLine,
		`not json`,
		`{"event":"tunnel_open","target":"api.vendor.example:443","request_id":"req-tun","time":"2026-07-06T01:02:00Z"}`,
		`{"event":"tunnel_close","target":"api.vendor.example:443","request_id":"req-tun","time":"2026-07-06T01:03:00Z"}`,
		`{"event":"tunnel_close","target":"old.vendor.example:443","request_id":"req-old","time":"2026-07-06T01:04:00Z"}`,
	)
	report := recentJSON(t, "--log", log)
	var got []string
	for _, ev := range report.Events {
		got = append(got, ev.ID+"="+ev.Outcome)
	}
	if want := "req-tun=allowed req-no=blocked req-ok=allowed"; strings.Join(got, " ") != want {
		t.Fatalf("events = %v, want %s", got, want)
	}
	if report.SkippedLines != 1 {
		t.Fatalf("skipped = %d, want 1", report.SkippedLines)
	}
	if s := report.Events[0].Summary; !strings.Contains(s, "not covered") {
		t.Fatalf("an uninspected tunnel must say its contents are not covered: %q", s)
	}
	if blocked := recentJSON(t, "--log", log, "--blocked"); len(blocked.Events) != 1 || blocked.Events[0].ID != "req-no" {
		t.Fatalf("--blocked = %+v", blocked.Events)
	}

	text, err := runExplainCmd(t, "event", "--log", log)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"BLOCKED", "AWS Access ID", "req-no", "web requests that went through Pipelock"} {
		if !strings.Contains(text, want) {
			t.Errorf("text missing %q:\n%s", want, text)
		}
	}
}

func TestExplainEventRecent_RefusalSurvivesLaterTraffic(t *testing.T) {
	lines := []string{recentBlockedLine}
	for i := range 500 {
		lines = append(lines, fmt.Sprintf(`{"event":"forward_http","method":"GET","url":"http://docs.vendor.example","request_id":"req-%d"}`, i))
	}
	log := writeAuditLines(t, lines...)
	if got := recentJSON(t, "--log", log, "--blocked", "--limit", "2"); len(got.Events) != 1 || got.Events[0].ID != "req-no" {
		t.Fatalf("refusal lost behind later traffic: %+v", got.Events)
	}
	if got := recentJSON(t, "--log", log, "--limit", "2"); len(got.Events) != 2 || got.Events[0].ID != "req-499" {
		t.Fatalf("latest = %+v", got.Events)
	}
}

func TestExplainEventRecent_BlockPastLineCapStillReported(t *testing.T) {
	lines := []string{`{"event":"tunnel_open","target":"api.vendor.example:443","request_id":"req-long"}`}
	for range 500 {
		lines = append(lines, `{"event":"intercept_http","request_id":"req-long"}`)
	}
	lines = append(lines, `{"event":"blocked","url":"https://api.vendor.example","scanner":"core_dlp","reason":"x","request_id":"req-long"}`)
	got := recentJSON(t, "--log", writeAuditLines(t, lines...))
	if len(got.Events) != 1 || got.Events[0].Outcome != explainEventOutcomeBlocked {
		t.Fatalf("a late block must not read as allowed: %+v", got.Events)
	}
}

func TestExplainEvent_LateWarningIsNotReportedAsAllowed(t *testing.T) {
	lines := []string{`{"event":"tunnel_open","target":"api.vendor.example:443","request_id":"req-long"}`}
	for range 500 {
		lines = append(lines, `{"event":"intercept_http","request_id":"req-long","upstream_ms":1}`)
	}
	lines = append(lines, `{"event":"body_dlp","action":"warn","url":"https://api.vendor.example","request_id":"req-long"}`)
	log := writeAuditLines(t, lines...)
	if got := recentJSON(t, "--log", log).Events; len(got) != 1 || got[0].Outcome != explainEventOutcomeWarned {
		t.Fatalf("list = %+v", got)
	}
	out, err := runExplainCmd(t, "event", "req-long", "--log", log)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Verdict: WARNED") || !strings.Contains(out, "* "+fmt.Sprint(len(lines))+". WARNED") {
		t.Fatalf("late warning not reported and marked:\n%s", out)
	}
}

func TestExplainEvent_BodySecretReasonShownOnlyForKnownPatterns(t *testing.T) {
	for reason, want := range map[string]string{
		"request body contains secret: AWS Access ID":          "Why:     request body contains secret: AWS Access ID\n",
		"request body contains secret: hunter2":                "Why:     [redacted]\n",
		"request body contains secret: AWS Access ID, hunter2": "Why:     [redacted]\n",
	} {
		line := fmt.Sprintf(`{"event":"blocked","scanner":"body_dlp","url":"https://a.vendor.example","request_id":"r","reason":%q}`, reason)
		out, err := runExplainCmd(t, "event", "r", "--log", writeAuditLines(t, line))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out, want) || strings.Contains(out, "hunter2") {
			t.Errorf("reason %q: want %q in\n%s", reason, want, out)
		}
	}
}

// A body refusal can name a warning-only match or a failed scan after the
// secret. The summary names only the secret, and the rest stays untrusted text.
func TestExplainEvent_BodySecretReasonWithNotes(t *testing.T) {
	const secret = "request body contains secret: AWS Access ID"
	const failed = "; request body scan failed: compressed content exceeds the inspection limit"
	for _, tt := range []struct{ logged, want string }{
		{secret + "; warning only: Stripe Key", secret + "; warning only: Stripe Key"},
		{secret + failed, secret + failed},
		{secret + "; warning only: Stripe Key" + failed, secret + "; warning only: Stripe Key" + failed},
		{secret + "; warning only: secret: hunter2", secret + "; [redacted]"},
		{secret + "; warning only: Stripe Key; secret: hunter2", secret + "; [redacted]"},
	} {
		line := fmt.Sprintf(`{"event":"blocked","scanner":"body_dlp","url":"https://a.vendor.example","request_id":"r","reason":%q}`, tt.logged)
		log := writeAuditLines(t, line)
		out, err := runExplainCmd(t, "event", "r", "--log", log)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out, "Why:     "+tt.want+"\n") || strings.Contains(out, "hunter2") {
			t.Errorf("reason %q: want %q in\n%s", tt.logged, tt.want, out)
		}
		got := recentJSON(t, "--log", log).Events
		if len(got) != 1 || !strings.HasSuffix(got[0].Summary, "looks like it contains a secret: AWS Access ID") {
			t.Errorf("reason %q: summary = %+v", tt.logged, got)
		}
	}
}

// An unread body refusal with a warning-only note must not be summarized as an
// enforcing secret just because the audit record retains the body_dlp scanner.
func TestExplainEvent_UnreadWarningSummary(t *testing.T) {
	for _, reason := range []string{
		"RAR upload not fully read: no reader; warning only: Example Note; " + scanner.IncompleteFileGovernedSuffix,
		"compressed content (zstd) cannot be inspected; warning only: Inventory DLP match: Format Marker; " + scanner.IncompleteFileGovernedSuffix,
		scanner.RequestMemoryReason + "; warning only: Example Note",
		contententropy.Reason(&contententropy.Finding{Entropy: 5, Threshold: 4.5, Length: 100}) + "; warning only: Example Note",
		contententropy.Reason(&contententropy.Finding{Encoding: "hex", Entropy: 4, Threshold: 3.5, Length: 100}) + "; warning only: Example Note",
	} {
		line := fmt.Sprintf(`{"event":"blocked","scanner":"body_dlp","url":"wss://a.vendor.example/notes","request_id":"r","reason":%q}`, reason)
		log := writeAuditLines(t, line)
		got := recentJSON(t, "--log", log).Events
		if len(got) != 1 {
			t.Fatalf("reason %q: events = %+v, want 1", reason, got)
		}
		if strings.Contains(got[0].Summary, "contains a secret") {
			t.Errorf("reason %q: unread warning summarized as secret: %q", reason, got[0].Summary)
		}
		if !strings.Contains(got[0].Summary, reason) {
			t.Errorf("reason %q: summary dropped the cause: %q", reason, got[0].Summary)
		}
	}
}

// A secret found before the body could not be fully read keeps both facts in
// the reason, and the summary names only the secret.
func TestExplainEvent_SecretThenUnreadNamesOnlySecret(t *testing.T) {
	const secret = "request body contains secret: AWS Access ID; "
	const phrase = "request body contains prompt injection: Example Phrase"
	for _, reason := range []string{
		secret + "RAR upload not fully read: no reader; " + scanner.IncompleteFileGovernedSuffix,
		secret + "RAR upload not fully read: no reader; " + phrase + "; " + scanner.IncompleteFileGovernedSuffix,
		secret + scanner.RequestMemoryReason,
		secret + scanner.RequestMemoryReason + "; " + phrase,
	} {
		line := fmt.Sprintf(`{"event":"blocked","scanner":"body_dlp","url":"https://a.vendor.example","request_id":"r","reason":%q}`, reason)
		log := writeAuditLines(t, line)
		out, err := runExplainCmd(t, "event", "r", "--log", log)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out, "Why:     "+reason+"\n") {
			t.Errorf("reason %q not shown in full:\n%s", reason, out)
		}
		got := recentJSON(t, "--log", log).Events
		if len(got) != 1 || !strings.HasSuffix(got[0].Summary, "looks like it contains a secret: AWS Access ID") {
			t.Errorf("reason %q: summary = %+v", reason, got)
		}
	}
	// Text after a memory stop is still untrusted.
	sanitizer, err := newExplainEventSanitizer(config.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got, want := sanitizer.reason(secret+scanner.RequestMemoryReason+"; secret: hunter2"), secret+explainEventRedacted; got != want {
		t.Errorf("untrusted tail = %q, want %q", got, want)
	}
}

// When a non-DLP cause leads and a known secret clause follows after "; ",
// explain event must preserve both instead of redacting the entire reason.
func TestExplainEvent_AppendedBodySecretReason(t *testing.T) {
	reason := "request body contains prompt injection: Example Phrase; request body contains secret: AWS Access ID; warning only: Example Note"
	line := fmt.Sprintf(`{"event":"blocked","scanner":"body_dlp","url":"https://a.vendor.example","request_id":"r","reason":%q}`, reason)
	log := writeAuditLines(t, line)
	out, err := runExplainCmd(t, "event", "r", "--log", log)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Why:     "+reason+"\n") {
		t.Errorf("want full reason in explain event output:\n%s", out)
	}
	got := recentJSON(t, "--log", log).Events
	if len(got) != 1 || strings.Contains(got[0].Summary, "[redacted]") || !strings.Contains(got[0].Summary, "AWS Access ID") {
		t.Errorf("summary redacted appended secret clause: %+v", got)
	}
}

func TestExplainEventRecent_EmptyIsNotHealthy(t *testing.T) {
	out, err := runExplainCmd(t, "event", "--log", writeAuditLines(t, `{"event":"startup"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "none recorded") || !strings.Contains(out, "do not assume Pipelock checked them") {
		t.Fatalf("empty log output:\n%s", out)
	}
}

// With allowed requests left out of the log, an empty list says nothing about
// whether the agent is connected, so neither command may claim it does.
func TestRecentActivity_AllowedRequestsNotLogged(t *testing.T) {
	fx := newReceiptFixture(t, nil)
	data, err := os.ReadFile(fx.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	body := strings.Replace(string(data), "logging:\n", "logging:\n  include_allowed: false\n", 1)
	if err := os.WriteFile(fx.cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, run := range []func() (string, error){
		func() (string, error) { return runExplainCmd(t, "event", "--config", fx.cfgPath) },
		func() (string, error) { return runStatusCmd(t, "--config", fx.cfgPath) },
	} {
		out, err := run()
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out, "does not record allowed requests") || strings.Contains(out, "do not assume") {
			t.Errorf("claimed routing from a log that omits allowed requests:\n%s", out)
		}
	}
}

func TestExplainEventRecent_RedactsUntrustedLogText(t *testing.T) {
	secret := "AKIA" + strings.Repeat("Q", 16)
	line := fmt.Sprintf(`{"event":"blocked","url":"http://docs.vendor.example/?k=%s","request_id":"req-\u001b[31m","reason":"saw %s","scanner":"custom"}`, secret, secret)
	out, err := runExplainCmd(t, "event", "--log", writeAuditLines(t, line))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, secret) || strings.Contains(out, "\x1b") {
		t.Fatalf("raw log content reached the terminal:\n%q", out)
	}
}

func TestExplainEvent_FlagCombinations(t *testing.T) {
	log := writeAuditLines(t, recentBlockedLine)
	for _, args := range [][]string{
		{"event", "req-no", "--blocked"},
		{"event", "req-no", "--limit", "3"},
		{"event", "--save-receipt", "x.json"},
		{"event", "--limit", "0"},
		{"event", "--limit", "1001"},
		{"event", "a", "b"},
	} {
		if out, err := runExplainCmd(t, append(args, "--log", log)...); err == nil {
			t.Errorf("%v succeeded:\n%s", args, out)
		}
	}
}

// Only a refusal made on the request address, with nothing delivered under the
// same id, supports "refused before being sent".
func TestExplainEvent_NotSentClaim(t *testing.T) {
	block := func(extra string) string {
		return `{"event":"blocked","method":"GET","request_id":"r",` + extra + `}`
	}
	urlBlock := block(`"url":"http://a.vendor.example","scanner":"core_dlp","reason":"core DLP match: X (critical)"`)
	for _, tc := range []struct {
		name  string
		lines []string
		want  bool
	}{
		{"address refusal", []string{urlBlock}, true},
		{"refusal inside an inspected tunnel", []string{`{"event":"tunnel_open","request_id":"r"}`, urlBlock, `{"event":"intercept_http","request_id":"r"}`}, true},
		{"connect refusal", []string{`{"event":"blocked","method":"CONNECT","target":"10.0.0.1:443","request_id":"r","scanner":"core_ssrf","reason":"x"}`}, true},
		{"request body refusal", []string{block(`"url":"https://a.vendor.example","scanner":"body_dlp","reason":"request body contains secret: AWS Access ID"`)}, true},
		{"websocket body refusal", []string{block(`"url":"wss://a.vendor.example","scanner":"body_dlp","reason":"request body contains secret: AWS Access ID"`)}, false},
		{"redirect replay body refusal", []string{block(`"url":"https://a.vendor.example","scanner":"body_dlp","reason":"redirect replay changes destination authority"`)}, false},
		{"redirect hop", []string{block(`"url":"http://b.vendor.example","scanner":"ssrf","reason":"redirect from http://a.vendor.example blocked: x"`)}, false},
		{"after a followed redirect", []string{`{"event":"redirect","request_id":"r"}`, urlBlock}, false},
		{"after an intercepted request was sent", []string{`{"event":"intercept_http","request_id":"r","upstream_ms":0}`, urlBlock}, false},
		{"after delivered traffic", []string{`{"event":"forward_http","url":"http://a.vendor.example","request_id":"r"}`, urlBlock}, false},
		{"response finding", []string{block(`"url":"http://a.vendor.example","scanner":"response_scan","reason":"x"`)}, false},
		{"tool call", []string{block(`"tool":"send","scanner":"core_dlp","reason":"x"`)}, false},
		{"warning", []string{`{"event":"anomaly","action":"warn","url":"http://a.vendor.example","scanner":"dlp","request_id":"r"}`}, false},
		{"allowed", []string{`{"event":"allowed","url":"http://a.vendor.example","request_id":"r"}`}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := runExplainCmd(t, "event", "r", "--log", writeAuditLines(t, tc.lines...))
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(out, "refused before being sent"); got != tc.want {
				t.Fatalf("not-sent claim = %t, want %t:\n%s", got, tc.want, out)
			}
		})
	}
}

func TestExplainEvent_InterceptTimingLineIsNotAnAllow(t *testing.T) {
	out, err := runExplainCmd(t, "event", "r", "--log", writeAuditLines(t, `{"event":"intercept_http","url":"https://a.vendor.example","status_code":403,"request_id":"r"}`))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "Pipelock allowed") {
		t.Fatalf("a timing line written on every exit path read as an allow:\n%s", out)
	}
}

func TestExplainEvent_InspectedConnections(t *testing.T) {
	const opened = `{"event":"anomaly","method":"CONNECT","target":"[redacted-url]","scanner":"tls_intercept","reason":"TLS MITM interception active","request_id":"r"}`
	inner := func(extra string) string {
		return `{"event":"intercept_http","method":"GET","url":"https://a.vendor.example","request_id":"r"` + extra + `}`
	}
	warn := `{"event":"body_dlp","action":"warn","method":"POST","url":"https://a.vendor.example","patterns":["AWS Access ID"],"request_id":"r"}`
	for _, tc := range []struct {
		name    string
		lines   []string
		outcome string
		summary string
	}{
		{"sent upstream", []string{opened, inner(`,"upstream_ms":0.5`)}, explainEventOutcomeUnknown, "no final decision"},
		{"response refusal omitted from log", []string{opened, inner(`,"status_code":403,"upstream_ms":0.5`)}, explainEventOutcomeUnknown, "no final decision"},
		{"no upstream timing", []string{opened, inner(`,"status_code":502`)}, explainEventOutcomeUnknown, "no final decision"},
		{"client rejected the certificate", []string{opened}, explainEventOutcomeUnknown, "may not trust Pipelock's certificate"},
		{"flagged and let through", []string{opened, warn, inner(`,"upstream_ms":0.5`)}, explainEventOutcomeWarned, ""},
		{"flagged after a plain tunnel", []string{`{"event":"tunnel_open","target":"a.vendor.example:443","request_id":"r"}`, warn}, explainEventOutcomeWarned, ""},
		{"stopped after another request succeeded", []string{opened, inner(`,"upstream_ms":0.5`), `{"event":"blocked","method":"POST","url":"https://a.vendor.example","scanner":"body_dlp","reason":"request body contains secret: AWS Access ID","request_id":"r"}`}, explainEventOutcomeBlocked, "secret: AWS Access ID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := recentJSON(t, "--log", writeAuditLines(t, tc.lines...)).Events
			if len(got) != 1 || got[0].Outcome != tc.outcome || !strings.Contains(got[0].Summary, tc.summary) {
				t.Fatalf("got %+v, want %s / %q", got, tc.outcome, tc.summary)
			}
		})
	}
}

type receiptFixture struct {
	cfgPath, logPath, dir, keyHex string
}

// newReceiptFixture records real signed decisions and matching audit lines.
func newReceiptFixture(t *testing.T, emits []receipt.EmitOpts, auditLines ...string) receiptFixture {
	t.Helper()
	root := t.TempDir()
	pub, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(root, "recorder.key")
	if err := signing.SavePrivateKey(priv, keyPath); err != nil {
		t.Fatal(err)
	}
	if err := signing.SavePublicKeyHexFromPrivateKey(priv, keyPath+".pub", 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "recorder with spaces")
	rec, err := recorder.New(recorder.Config{Enabled: true, Dir: dir, SignCheckpoints: true}, nil, priv)
	if err != nil {
		t.Fatal(err)
	}
	emitter := receipt.NewEmitter(receipt.EmitterConfig{Recorder: rec, PrivKey: priv, ConfigHash: "cfg"})
	for _, opts := range emits {
		opts.Transport, opts.Method, opts.Target = "forward", "GET", "http://docs.vendor.example"
		if err := emitter.Emit(opts); err != nil {
			t.Fatal(err)
		}
	}
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(root, "audit.jsonl")
	if err := os.WriteFile(logPath, []byte(strings.Join(auditLines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(root, "pipelock.yaml")
	body := fmt.Sprintf("mode: balanced\nlogging:\n  output: both\n  file: %q\nflight_recorder:\n  enabled: true\n  dir: %q\n  signing_key_path: %q\n", logPath, dir, keyPath)
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return receiptFixture{cfgPath: cfgPath, logPath: logPath, dir: dir, keyHex: fmt.Sprintf("%x", []byte(pub))}
}

func TestExplainEvent_SaveReceiptRoundTrip(t *testing.T) {
	fx := newReceiptFixture(t, []receipt.EmitOpts{
		{ActionID: "act-other", RequestID: "req-other", Verdict: config.ActionAllow},
		{ActionID: "act-no", RequestID: "req-no", Verdict: config.ActionBlock, Layer: "core_dlp"},
	}, recentBlockedLine)
	out := filepath.Join(t.TempDir(), "event.json")
	text, err := runExplainCmd(t, "event", "req-no", "--config", fx.cfgPath, "--save-receipt", out)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	if want := "pipelock verify-receipt " + cliutil.QuoteCommandArg(out, "linux") + " --key " + fx.keyHex; !strings.Contains(text, want) {
		t.Fatalf("missing check command %q:\n%s", want, text)
	}
	data, err := os.ReadFile(filepath.Clean(out))
	if err != nil {
		t.Fatal(err)
	}
	saved, err := receipt.Unmarshal(data)
	if err != nil {
		t.Fatal(err)
	}
	if saved.ActionRecord.ActionID != "act-no" {
		t.Fatalf("saved %s", saved.ActionRecord.ActionID)
	}
	if err := receipt.VerifyWithKey(saved, fx.keyHex); err != nil {
		t.Fatal(err)
	}
	saved.ActionRecord.Verdict = config.ActionAllow
	if receipt.VerifyWithKey(saved, fx.keyHex) == nil {
		t.Fatal("altered record verified")
	}
	// An existing file is evidence someone kept; never overwrite it.
	if _, err := runExplainCmd(t, "event", "req-no", "--config", fx.cfgPath, "--save-receipt", out); !errors.Is(err, os.ErrExist) {
		t.Fatalf("second save err = %v, want exists", err)
	}
}

func TestExplainEvent_SaveReceiptRefusals(t *testing.T) {
	block := receipt.EmitOpts{ActionID: "act-no", RequestID: "req-no", Verdict: config.ActionBlock, Layer: "core_dlp"}
	noAction := strings.Replace(recentBlockedLine, `"action_id":"act-no",`, "", 1)
	for _, tc := range []struct {
		name        string
		emits       []receipt.EmitOpts
		line        string
		setup       func(*testing.T, receiptFixture)
		want        string
		sessionHint bool
	}{
		{name: "no signed record", emits: []receipt.EmitOpts{{ActionID: "act-x", RequestID: "req-x", Verdict: config.ActionBlock}}, line: recentBlockedLine, want: "no signed record"},
		{name: "action id never falls back to request id", emits: []receipt.EmitOpts{{ActionID: "act-x", RequestID: "req-no", Verdict: config.ActionBlock}}, line: recentBlockedLine, want: "no signed record"},
		{name: "several decisions share the id", emits: []receipt.EmitOpts{block, {ActionID: "act-2", RequestID: "req-no", Verdict: config.ActionBlock}}, line: noAction, want: "2 signed decisions", sessionHint: true},
		{name: "record disagrees with the log", emits: []receipt.EmitOpts{{ActionID: "act-no", RequestID: "req-no", Verdict: config.ActionAllow}}, line: recentBlockedLine, want: "nothing was saved"},
		{name: "signed action belongs to a different request", emits: []receipt.EmitOpts{{ActionID: "act-no", RequestID: "req-other", Verdict: config.ActionBlock}}, line: recentBlockedLine, want: "no signed record"},
		{name: "blocked MCP response names no action", emits: []receipt.EmitOpts{{ActionID: "act-response", RequestID: "3", Verdict: config.ActionBlock}}, line: `{"event":"blocked","method":"MCP","scanner":"response_scan","reason":"inbound DLP","request_id":"req-no","protocol":"mcp","transport":"mcp_stdio","direction":"response"}`, want: "A signed record may still exist", sessionHint: true},
		{name: "timing is not a verdict", emits: []receipt.EmitOpts{{ActionID: "act-yes", RequestID: "req-no", Verdict: config.ActionAllow}}, line: `{"event":"intercept_http","url":"https://a.vendor.example","request_id":"req-no","upstream_ms":0}`, want: "no final audit decision"},
		{name: "different signer", emits: []receipt.EmitOpts{block}, line: recentBlockedLine, want: "does not verify", setup: func(t *testing.T, fx receiptFixture) {
			_, priv, err := signing.GenerateKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			pubPath := filepath.Join(filepath.Dir(fx.cfgPath), "recorder.key.pub")
			if err := os.Remove(pubPath); err != nil {
				t.Fatal(err)
			}
			if err := signing.SavePublicKeyHexFromPrivateKey(priv, pubPath, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "public key missing", emits: []receipt.EmitOpts{block}, line: recentBlockedLine, want: "public key", setup: func(t *testing.T, fx receiptFixture) {
			if err := os.Remove(filepath.Join(filepath.Dir(fx.cfgPath), "recorder.key.pub")); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newReceiptFixture(t, tc.emits, tc.line)
			if tc.setup != nil {
				tc.setup(t, fx)
			}
			out := filepath.Join(t.TempDir(), "event.json")
			text, err := runExplainCmd(t, "event", "req-no", "--config", fx.cfgPath, "--save-receipt", out)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q\n%s", err, tc.want, text)
			}
			if tc.sessionHint {
				want := "pipelock evidence view --receipt-dir " + cliutil.QuoteCommandArg(fx.dir, runtime.GOOS) + " --session SESSION"
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("expected session hint %q in %v", want, err)
				}
			}
			if _, statErr := os.Stat(out); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("a refused export left a file: %v", statErr)
			}
		})
	}
	if _, err := runExplainCmd(t, "event", "req-no", "--log", writeAuditLines(t, recentBlockedLine), "--save-receipt", filepath.Join(t.TempDir(), "x")); err == nil || !strings.Contains(err.Error(), "no flight_recorder") {
		t.Fatalf("recorder off: err = %v", err)
	}
}

func TestReadOnlyCommandsDescribeSavedConfig(t *testing.T) {
	fx := newReceiptFixture(t, nil, recentAllowedLine)
	prev := resolveInspectionConfig
	t.Cleanup(func() { resolveInspectionConfig = prev })
	resolveInspectionConfig = func(path string) (string, error) {
		if path != "" {
			return path, nil
		}
		return fx.cfgPath, nil
	}
	out, err := runStatusCmd(t)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Config:  " + fx.cfgPath, "Last request: ", "ALLOWED GET http://docs.vendor.example", "does not check that Pipelock is running"} {
		if !strings.Contains(out, want) {
			t.Errorf("status missing %q:\n%s", want, out)
		}
	}
	out, err = runStatusCmd(t, "--config", fx.cfgPath)
	if want := "pipelock explain event --config " + cliutil.QuoteCommandArg(fx.cfgPath, runtime.GOOS); err != nil || !strings.Contains(out, want) {
		t.Fatalf("status follow-up must use the named config: %v\n%s", err, out)
	}
	if out, err := runExplainCmd(t, "event"); err != nil || !strings.Contains(out, "req-ok") {
		t.Fatalf("explain event: %v\n%s", err, out)
	}

	if err := os.WriteFile(fx.logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := runStatusCmd(t); err != nil || !strings.Contains(out, "none recorded") {
		t.Fatalf("status with an empty log: %v\n%s", err, out)
	}

	// An unusable saved config must not turn into a built-in defaults report.
	resolveInspectionConfig = func(string) (string, error) { return "", errors.New("cannot be read") }
	if out, err := runStatusCmd(t); err == nil {
		t.Fatalf("status hid an unusable saved config:\n%s", out)
	}
	if out, err := runExplainCmd(t, "event"); err == nil {
		t.Fatalf("explain event hid an unusable saved config:\n%s", out)
	}
	// Naming the log is enough to read it, with a notice about the config.
	log := writeAuditLines(t, recentBlockedLine)
	for _, args := range [][]string{{"event", "--log", log}, {"event", "req-no", "--log", log}, {"event", "--json", "--log", log}, {"event", "req-no", "--json", "--log", log}} {
		if out, err := runExplainCmd(t, args...); err != nil || !strings.Contains(out, "AWS Access ID") || !strings.Contains(out, "only the built-in redaction rules were applied to this log") {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
	}
	if out, err := runExplainCmd(t, "event", "req-no", "--log", log, "--save-receipt", filepath.Join(t.TempDir(), "x")); err == nil {
		t.Fatalf("exported a receipt without the config that names the recorder:\n%s", out)
	}
}

func TestExplainEventRecent_ExplicitLogInFollowUpCommands(t *testing.T) {
	log := writeAuditLines(t, recentAllowedLine)
	out, err := runExplainCmd(t, "event", "--log", log)
	if err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"pipelock explain event ID", "pipelock explain event --blocked"} {
		want := command + " --log " + cliutil.QuoteCommandArg(log, runtime.GOOS)
		if !strings.Contains(out, want) {
			t.Errorf("missing follow-up command %q", want)
		}
	}
}

func TestExplainEvent_ProducerTimingWithBlockLoggingOff(t *testing.T) {
	var log bytes.Buffer
	logger, err := audit.NewWithStream(config.DefaultLogFormat, config.DefaultLogOutput, "", true, false, &log)
	if err != nil {
		t.Fatal(err)
	}
	connect, err := audit.NewConnectLogContext("api.vendor.example:443", "192.0.2.1", "req-example", "")
	if err != nil {
		t.Fatal(err)
	}
	request, err := audit.NewHTTPLogContext(http.MethodGet, "https://api.vendor.example", "192.0.2.1", "req-example", "")
	if err != nil {
		t.Fatal(err)
	}
	logger.LogAnomaly(connect, "tls_intercept", "TLS MITM interception active", 0)
	logger.LogBlocked(request, "tls_response_blocked", "response could not be scanned")
	logger.LogInterceptHTTP(request, audit.InterceptTiming{StatusCode: http.StatusForbidden, ReachedUpstream: true})

	report := recentJSON(t, "--log", writeAuditLines(t, log.String()))
	if len(report.Events) != 1 || report.Events[0].Outcome != explainEventOutcomeUnknown ||
		!strings.Contains(report.Events[0].Summary, "HTTP 403 (source unknown)") ||
		!strings.Contains(report.Events[0].Summary, "request sent upstream; no final decision recorded") {
		t.Fatalf("unexpected recent events: %+v", report.Events)
	}
}

func TestExplainEvent_PlainWebSocketConnection(t *testing.T) {
	log := writeAuditLines(t, `{"event":"ws_open","target":"ws://api.vendor.example","request_id":"req-ws"}`)
	report := recentJSON(t, "--log", log)
	if len(report.Events) != 1 || report.Events[0].Outcome != explainEventOutcomeAllowed ||
		strings.Contains(report.Events[0].Summary, "encrypted") {
		t.Fatalf("incorrect WebSocket summary: %+v", report.Events)
	}
	out, err := runExplainCmd(t, "event", "req-ws", "--log", log)
	if err != nil || !strings.Contains(out, "Pipelock allowed a WebSocket connection") {
		t.Fatalf("incorrect WebSocket report: %v\n%s", err, out)
	}
}

// A long connection can fall out of the first pass and return with one late
// line. The list must still show the finding the full lookup shows.
func TestExplainEventRecent_AgreesWithLookupAfterEviction(t *testing.T) {
	for _, tc := range []struct{ name, finding, want string }{
		{"stopped", `{"event":"blocked","url":"https://api.vendor.example","scanner":"core_dlp","reason":"x","request_id":"req-long"}`, explainEventOutcomeBlocked},
		{"flagged", `{"event":"body_dlp","action":"warn","url":"https://api.vendor.example","request_id":"req-long"}`, explainEventOutcomeWarned},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lines := []string{tc.finding}
			for i := range 200 {
				lines = append(lines, fmt.Sprintf(`{"event":"forward_http","method":"GET","url":"http://docs.vendor.example","request_id":"req-%d"}`, i))
			}
			lines = append(lines, `{"event":"intercept_http","url":"https://api.vendor.example","upstream_ms":1,"request_id":"req-long"}`)
			log := writeAuditLines(t, lines...)
			found := false
			for _, ev := range recentJSON(t, "--log", log, "--limit", "2").Events {
				if ev.ID == "req-long" {
					found = true
					if ev.Outcome != tc.want {
						t.Errorf("list outcome = %s, want %s", ev.Outcome, tc.want)
					}
				}
			}
			if !found {
				t.Fatal("the request that just returned is not listed, so the case is not exercised")
			}
			out, err := runExplainCmd(t, "event", "req-long", "--log", log)
			if err != nil || !strings.Contains(out, "Verdict: "+strings.ToUpper(tc.want)) {
				t.Fatalf("lookup: %v\n%s", err, out)
			}
		})
	}
}

func TestExplainEventRecent_InspectedRequestReadsAsSent(t *testing.T) {
	log := writeAuditLines(t, `{"event":"anomaly","scanner":"tls_intercept","reason":"x","request_id":"r"}`, `{"event":"intercept_http","method":"GET","url":"https://a.vendor.example","upstream_ms":1,"request_id":"r"}`)
	list, err := runExplainCmd(t, "event", "--log", log)
	if err != nil || !strings.Contains(list, "SENT ") || strings.Contains(list, "ALLOWED") {
		t.Fatalf("list: %v\n%s", err, list)
	}
	one, err := runExplainCmd(t, "event", "r", "--log", log)
	if err != nil || !strings.Contains(one, "Pipelock sent a request to https://a.vendor.example. The log records no final decision") {
		t.Fatalf("lookup: %v\n%s", err, one)
	}
}

func TestExplainEventRecent_InvalidTimingIsNotSent(t *testing.T) {
	for _, timing := range []string{"null", `"1"`, "-1"} {
		log := writeAuditLines(t, `{"event":"intercept_http","request_id":"r","upstream_ms":`+timing+"}")
		report := recentJSON(t, "--log", log)
		if len(report.Events) != 1 || report.Events[0].Sent || report.Events[0].Outcome != explainEventOutcomeUnknown {
			t.Errorf("upstream_ms=%s: %+v", timing, report.Events)
		}
	}
}

type changingAuditLog struct {
	*strings.Reader
	next string
}

func (r *changingAuditLog) Seek(offset int64, whence int) (int64, error) {
	if offset == 0 && whence == io.SeekStart {
		r.Reset(r.next)
	}
	return r.Reader.Seek(offset, whence)
}

func TestExplainEventRecent_LogChangesBetweenPasses(t *testing.T) {
	old := recentBlockedLine + "\n"
	newLine := recentAllowedLine + "\n"
	sanitizer, err := newExplainEventSanitizer(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("append", func(t *testing.T) {
		r := &changingAuditLog{strings.NewReader(old), old + newLine}
		events, _, err := scanRecentEvents(r, 2, recentFilter{}, sanitizer)
		if err != nil || len(events) != 1 || events[0].Outcome != explainEventOutcomeBlocked {
			t.Fatalf("events=%+v err=%v", events, err)
		}
	})
	t.Run("rewrite with same ID", func(t *testing.T) {
		replacement := strings.Replace(newLine, "req-ok", "req-no", 1)
		// Preserve the original length so a size check alone cannot detect it.
		replacement = strings.TrimSpace(replacement)
		replacement += strings.Repeat(" ", len(old)-len(replacement)-1) + "\n"
		r := &changingAuditLog{strings.NewReader(old), replacement}
		events, _, err := scanRecentEvents(r, 2, recentFilter{blockedOnly: true}, sanitizer)
		if err == nil || !strings.Contains(err.Error(), "audit log changed") || len(events) != 0 {
			t.Fatalf("events=%+v err=%v", events, err)
		}
	})
}

// Selection and trimming use one rule: the latest refusal with --blocked, and
// the latest activity otherwise. Later unrelated lines must not displace them.
func TestExplainEventRecent_RanksByLatestRelevantLine(t *testing.T) {
	block := func(id string) string {
		return fmt.Sprintf(`{"event":"blocked","url":"https://a.vendor.example","scanner":"core_dlp","reason":"x","request_id":%q}`, id)
	}
	lines := []string{
		block("a"), block("b"), block("c"),
		`{"event":"tunnel_close","request_id":"a"}`, `{"event":"intercept_http","upstream_ms":1,"request_id":"b"}`,
	}
	for i := range 100 {
		lines = append(lines, fmt.Sprintf(`{"event":"forward_http","url":"http://docs.vendor.example","request_id":"req-%d"}`, i))
	}
	lines = append(lines, `{"event":"tunnel_close","request_id":"a"}`)
	log := writeAuditLines(t, lines...)
	ids := func(args ...string) string {
		var got []string
		for _, ev := range recentJSON(t, append([]string{"--log", log}, args...)...).Events {
			got = append(got, ev.ID)
		}
		return strings.Join(got, " ")
	}
	if got := ids("--blocked", "--limit", "1"); got != "c" {
		t.Errorf("latest refusal = %q, want c", got)
	}
	if got := ids("--blocked", "--limit", "3"); got != "c b a" {
		t.Errorf("refusals = %q, want c b a", got)
	}
	if got := ids("--limit", "2"); got != "req-99 req-98" {
		t.Errorf("latest = %q, want req-99 req-98", got)
	}

	// A new refusal on an old id makes it the latest again.
	log = writeAuditLines(t, append(lines, block("a"))...)
	if got := ids("--blocked", "--limit", "2"); got != "a c" {
		t.Errorf("after a new refusal = %q, want a c", got)
	}
}

func TestStatus_ReportsUnreadableAuditLines(t *testing.T) {
	for name, tc := range map[string]struct {
		lines []string
		want  string
	}{
		"nothing readable": {[]string{"{broken", "also broken"}, "Last request: unknown; 2 audit log line(s) could not be read"},
		"some readable":    {[]string{recentAllowedLine, "{broken"}, "note: 1 audit log line(s) could not be read, so a newer request may be missing"},
	} {
		t.Run(name, func(t *testing.T) {
			fx := newReceiptFixture(t, nil, tc.lines...)
			out, err := runStatusCmd(t, "--config", fx.cfgPath)
			if err != nil || !strings.Contains(out, tc.want) || strings.Contains(out, "none recorded") {
				t.Fatalf("err = %v, want %q in\n%s", err, tc.want, out)
			}
			// JSON readers get the same warning as the text.
			out, err = runStatusCmd(t, "--config", fx.cfgPath, "--json")
			var report statusReport
			if err != nil || json.Unmarshal([]byte(out), &report) != nil || !strings.Contains(tc.want, report.LastRequestNote) || report.LastRequestNote == "" ||
				strings.Contains(tc.want, "may be missing") != strings.Contains(report.LastRequestNote, "may be missing") {
				t.Fatalf("err = %v, JSON note = %q, want the note in %q", err, report.LastRequestNote, tc.want)
			}
		})
	}
}

func TestExplainEventRecent_UnreadableLogIsNotEmpty(t *testing.T) {
	out, err := runExplainCmd(t, "event", "--log", writeAuditLines(t, "{broken"))
	if err != nil || strings.Contains(out, "none recorded") || !strings.Contains(out, "unknown; nothing readable") {
		t.Fatalf("err = %v\n%s", err, out)
	}
}

func TestExplainEvent_MCPIncompleteEvidence(t *testing.T) {
	const (
		request = `{"event":"blocked","protocol":"mcp","direction":"input","method":"MCP","scanner":"mcp_tool_policy","request_id":"r","event_id":"ev"}`
		timeout = `{"event":"blocked","method":"MCP","scanner":"mcp_response_inspection","reason":"response_timeout","request_id":"r"`
		oldHint = `The MCP response could not be inspected safely. Correct the malformed upstream response or restore scanner health and retry; no pattern suppression repairs a failed inspection.`
	)
	for _, tc := range []struct {
		name  string
		lines []string
	}{
		{"earlier send", []string{`{"event":"forward_http","request_id":"r"}`, request}},
		{"unreadable line", []string{"not json", request}},
		{"no direction", []string{strings.Replace(request, `"direction":"input",`, "", 1)}},
		{"unconfirmed input", []string{strings.Replace(request, "mcp_tool_policy", "mcp_redirect", 1)}},
		{"deferred release", []string{strings.Replace(request, "mcp_tool_policy", scanner.AuditMCPDefer, 1)}},
		{"old reply", []string{`{"event":"blocked","method":"MCP","resource":"[redacted]","scanner":"response_scan","request_id":"r"}`}},
		{"missing hint", []string{timeout + `}`}},
		{"old hint", []string{timeout + `,"remediation_hint":"` + oldHint + `"}`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := writeAuditLines(t, tc.lines...)
			recent := recentJSON(t, "--log", log)
			out, err := runExplainCmd(t, "event", "r", "--json", "--log", log)
			var report explainEventReport
			if err != nil || json.Unmarshal([]byte(out), &report) != nil || len(recent.Events) != 1 {
				t.Fatalf("lookup failed: %v, %s, %+v", err, out, recent)
			}
			if report.NotSent || !strings.Contains(report.Summary, "does not show") || recent.Events[0].Summary != report.Summary {
				t.Fatalf("unexpected outcome claim: %s, %+v", out, recent)
			}
			if report.Scanner == scanner.AuditMCPResponseInspection && (!strings.Contains(report.RemediationHint, "timed out") || strings.Contains(out, "and retry")) {
				t.Fatalf("unsafe timeout advice: %s", out)
			}
		})
	}
	log := writeAuditLines(t, request, timeout+`,"remediation_hint":"Check the calendar."}`)
	out, err := runExplainCmd(t, "event", "ev", "--log", log)
	if err != nil || strings.Contains(out, "before forwarding") || !strings.Contains(out, "Check the destination") {
		t.Fatalf("single-line lookup claimed no send: %v, %s", err, out)
	}
	out, err = runExplainCmd(t, "event", "r", "--log", log)
	if err != nil || !strings.Contains(out, "Check the calendar.") {
		t.Fatalf("lost recorded guidance: %v, %s", err, out)
	}
}

// The recent list has one line for the reason, so guidance about the outcome
// must not replace the recorded cause.
func TestExplainEvent_MCPBlockKeepsCause(t *testing.T) {
	for _, tc := range []struct{ direction, scanner, reason, want string }{
		{"input", scanner.AuditMCPToolPolicy, "MCP tool policy blocked", "before forwarding it: MCP tool policy blocked."},
		{"input", scanner.ScannerBlocklist, "domain_blocklist", "before forwarding it: destination is on the blocklist."},
		{"input", scanner.ScannerDLP, "dlp_match", "before forwarding it: the request may contain a secret."},
		{"input", scanner.AuditChainDetection, "review before publish", "before forwarding it: review before publish."},
		{"input", scanner.ScannerDenialOfWallet, "tool budget exceeded", "before forwarding it: tool budget exceeded."},
		{"input", scanner.AuditMCPSessionBinding, "MCP session binding blocked", "before forwarding it: MCP session binding blocked."},
		{"input", scanner.ScannerDataBudget, "data_budget", "before forwarding it: data budget exceeded."},
		{"input", scanner.AuditToolScanning, "tool definition changed", "before forwarding it: tool definition changed."},
		{"input", scanner.AuditRedaction, "MCP redaction blocked the request", "before forwarding it: MCP redaction blocked the request."},
		{"response", scanner.ScannerBlocklist, "domain_blocklist", "The record does not show"},
		{"input", scanner.AuditKillSwitch, "MCP kill switch active", "before forwarding it: MCP kill switch active."},
		{"input", scanner.AuditTaintPolicy, "MCP taint policy blocked the request", "before forwarding it: MCP taint policy blocked the request."},
		{"input", scanner.AuditAgentIdentity, "MCP server identity is no longer authorized", "before forwarding it: MCP server identity is no longer authorized."},
		{"input", scanner.AuditMCPHeaderDLP, "Example Token", "before forwarding it: Example Token."},
		{"input", scanner.AuditMCPHeaderInjection, "Prompt Injection", "before forwarding it: Prompt Injection."},
		{"input", scanner.AuditMCPHeaderInspection, "malformed header", "before forwarding it: malformed header."},
		{"input", scanner.AuditCrossRequestEntropy, "cross-request entropy budget exceeded", "before forwarding it: cross-request entropy budget exceeded."},
		{"input", scanner.AuditCrossRequestFragment, "fragment limit exceeded", "before forwarding it: fragment limit exceeded."},
		{"input", scanner.AuditCrossRequestFragmentOwnerMismatch, "stream belongs to another identity", "before forwarding it: stream belongs to another identity."},
		{"input", scanner.AuditCrossRequestFragmentCapacity, "session capacity exhausted", "before forwarding it: session capacity exhausted."},
		{"input", scanner.AuditReceiptEmission, "MCP receipt emission failed", "MCP traffic: MCP receipt emission failed. The record does not show"},
		{"input", scanner.AuditScannerUnavailable, "MCP scanner unavailable", "MCP traffic: MCP scanner unavailable. The record does not show"},
		{"response", scanner.AuditKillSwitch, "MCP kill switch active", "MCP traffic: MCP kill switch active. The record does not show"},
		{"response", scanner.AuditAgentIdentity, "MCP server identity is no longer authorized", "MCP traffic: MCP server identity is no longer authorized. The record does not show"},
		{"response", scanner.AuditResponseScan, "prompt injection detected", "reply: prompt injection detected. The action may have"},
		{"response", scanner.AuditToolScanning, "tool definition changed", "MCP traffic: tool definition changed. The record does not show"},
	} {
		t.Run(tc.scanner, func(t *testing.T) {
			log := writeAuditLines(t, fmt.Sprintf(`{"event":"blocked","protocol":"mcp","direction":%q,"method":"MCP","scanner":%q,"reason":%q,"request_id":"r"}`,
				tc.direction, tc.scanner, tc.reason))
			recent := recentJSON(t, "--log", log)
			if len(recent.Events) != 1 || !strings.Contains(recent.Events[0].Summary, tc.want) {
				t.Fatalf("want %q, got %+v", tc.want, recent.Events)
			}
			out, err := runExplainCmd(t, "event", "r", "--json", "--log", log)
			var report explainEventReport
			if err != nil || json.Unmarshal([]byte(out), &report) != nil || report.NotSent ||
				report.Summary != recent.Events[0].Summary || report.Reason != tc.reason {
				t.Fatalf("inconsistent MCP explanation: %v, %s", err, out)
			}
		})
	}
}

// An action id lookup reads one line, so it must not claim nothing was sent,
// whether or not the request had already been delivered.
func TestExplainEvent_ActionIDLookupMakesNoSendClaim(t *testing.T) {
	block := `{"event":"blocked","method":"GET","url":"http://a.vendor.example","scanner":"core_dlp","reason":"x","request_id":"r","action_id":"act","event_id":"ev"}`
	log := writeAuditLines(t, `{"event":"forward_http","url":"http://a.vendor.example","request_id":"r"}`, block)
	for _, id := range []string{"act", "ev", "r"} {
		out, err := runExplainCmd(t, "event", id, "--log", log)
		if err != nil || strings.Contains(out, "refused before being sent") {
			t.Errorf("%s: err = %v\n%s", id, err, out)
		}
	}
}

// On a shared install the config can name a license the caller cannot read.
// Looking up an event does not need it; status reports on it, so it stops.
func TestSavedConfigWithUnreadableLicense(t *testing.T) {
	fx := newReceiptFixture(t, []receipt.EmitOpts{{ActionID: "act-no", RequestID: "req-no", Verdict: config.ActionBlock}}, recentBlockedLine)
	data, err := os.ReadFile(fx.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, []byte("license_file: "+filepath.Join(t.TempDir(), "service-owned.token")+"\n")...)
	if err := os.WriteFile(fx.cfgPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	prev := resolveInspectionConfig
	t.Cleanup(func() { resolveInspectionConfig = prev })
	resolveInspectionConfig = func(path string) (string, error) {
		if path != "" {
			return path, nil
		}
		return fx.cfgPath, nil
	}
	for _, args := range [][]string{{"event"}, {"event", "req-no", "--save-receipt", filepath.Join(t.TempDir(), "e.json")}} {
		if out, err := runExplainCmd(t, args...); err != nil || !strings.Contains(out, "AWS Access ID") {
			t.Errorf("%v: %v\n%s", args, err, out)
		}
	}
	if out, err := runStatusCmd(t); err == nil || !strings.Contains(err.Error(), "pass --config") || !strings.Contains(err.Error(), fx.cfgPath) {
		t.Errorf("status err = %v\n%s", err, out)
	}
	if _, err := runStatusCmd(t, "--config", fx.cfgPath); err == nil || strings.Contains(err.Error(), "was found") {
		t.Errorf("status with a named config: err = %v", err)
	}
}

// A saved config that does not parse must not stop someone reading a log they
// named, but naming that config or exporting a record still fails.
func TestExplainEvent_ExplicitLogWithBrokenSavedConfig(t *testing.T) {
	broken := filepath.Join(t.TempDir(), "pipelock.yaml")
	const invalidConfigValue = "sample7"
	if err := os.WriteFile(broken, []byte("enforce: "+invalidConfigValue+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	prev := resolveInspectionConfig
	t.Cleanup(func() { resolveInspectionConfig = prev })
	resolveInspectionConfig = func(path string) (string, error) {
		if path != "" {
			return path, nil
		}
		return broken, nil
	}
	log := writeAuditLines(t, recentBlockedLine)
	for _, args := range [][]string{{"event", "req-no", "--log", log}, {"event", "--json", "--log", log}} {
		if out, err := runExplainCmd(t, args...); err != nil || !strings.Contains(out, "only the built-in redaction rules") || strings.Contains(out, invalidConfigValue) {
			t.Errorf("%v: %v\n%s", args, err, out)
		}
	}
	for _, args := range [][]string{
		{"event"},
		{"event", "req-no", "--log", log, "--config", broken},
		{"event", "req-no", "--log", log, "--save-receipt", filepath.Join(t.TempDir(), "x")},
	} {
		if out, err := runExplainCmd(t, args...); err == nil {
			t.Errorf("%v hid a broken config:\n%s", args, out)
		}
	}
}

// A proxy killed mid-write leaves a torn session behind. It must not stop the
// export of a record found elsewhere by its own action id.
func TestExplainEvent_SaveReceiptWithDamagedOtherSession(t *testing.T) {
	block := receipt.EmitOpts{ActionID: "act-no", RequestID: "req-no", Verdict: config.ActionBlock, Layer: "core_dlp"}
	noAction := strings.Replace(recentBlockedLine, `"action_id":"act-no",`, "", 1)
	missing := strings.Replace(recentBlockedLine, "act-no", "act-gone", 1)
	for _, tc := range []struct{ name, line, want string }{
		{"action id finds its record", recentBlockedLine, ""},
		{"request id alone cannot rule out another decision", noAction, "read recorder session"},
		{"a record that is not found says what was unread", missing, "could not be read"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newReceiptFixture(t, []receipt.EmitOpts{block}, tc.line)
			shards, err := filepath.Glob(filepath.Join(fx.dir, "evidence-*.jsonl"))
			if err != nil || len(shards) == 0 {
				t.Fatalf("shards = %v, err = %v", shards, err)
			}
			data, err := os.ReadFile(filepath.Clean(shards[0]))
			if err != nil {
				t.Fatal(err)
			}
			torn := data[:len(data)-len(data)/8]
			if err := os.WriteFile(filepath.Join(fx.dir, "evidence-proxy.run."+strings.Repeat("a", 32)+"-0.jsonl"), torn, 0o600); err != nil {
				t.Fatal(err)
			}
			out := filepath.Join(t.TempDir(), "e.json")
			text, err := runExplainCmd(t, "event", "req-no", "--config", fx.cfgPath, "--save-receipt", out)
			if tc.want == "" {
				if err != nil || !strings.Contains(text, "1 other recorder session(s) could not be read") {
					t.Fatalf("err = %v\n%s", err, text)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q\n%s", err, tc.want, text)
			}
			if _, statErr := os.Stat(out); !errors.Is(statErr, os.ErrNotExist) {
				t.Error("a refused export left a file")
			}
		})
	}
}

// A running proxy keeps writing while an operator exports one record.
func TestExplainEvent_SaveReceiptWhileProxyWrites(t *testing.T) {
	block := receipt.EmitOpts{ActionID: "act-no", RequestID: "req-no", Verdict: config.ActionBlock, Layer: "core_dlp"}
	noAction := strings.Replace(recentBlockedLine, `"action_id":"act-no",`, "", 1)
	for _, tc := range []struct {
		name, line string
		// otherWrites is how many session reads are followed by a write to
		// another session; ownChanges is how many reads find their own changed.
		otherWrites, ownChanges int
		want                    string
	}{
		{"another session never stops changing", recentBlockedLine, 1000, 0, ""},
		{"own session changes once", recentBlockedLine, 0, 1, ""},
		{"own session never stops changing", recentBlockedLine, 0, 1000, "try again"},
		{"request id alone, one write", noAction, 1, 0, ""},
		{"request id alone, never stops changing", noAction, 1000, 0, "try again"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newReceiptFixture(t, []receipt.EmitOpts{block}, tc.line)
			prev := extractSessionReceipts
			t.Cleanup(func() { extractSessionReceipts = prev })
			reads := 0
			extractSessionReceipts = func(dir, session string) ([]receipt.Receipt, error) {
				reads++
				if reads <= tc.ownChanges {
					return nil, fmt.Errorf("read: %w", recorder.ErrEvidenceChanged)
				}
				receipts, err := prev(dir, session)
				if reads <= tc.otherWrites {
					// An empty shard is a new session that has no entries yet.
					name := fmt.Sprintf("evidence-proxy.run.%032x-0.jsonl", reads)
					if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				return receipts, err
			}
			out := filepath.Join(t.TempDir(), "e.json")
			text, err := runExplainCmd(t, "event", "req-no", "--config", fx.cfgPath, "--save-receipt", out)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("%v\n%s", err, text)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q\n%s", err, tc.want, text)
			}
			if _, statErr := os.Stat(out); !errors.Is(statErr, os.ErrNotExist) {
				t.Error("a refused export left a file")
			}
		})
	}
}

// The printed check command must work for every name the export accepts.
func TestExplainEvent_SaveReceiptOutputNames(t *testing.T) {
	block := receipt.EmitOpts{ActionID: "act-no", RequestID: "req-no", Verdict: config.ActionBlock, Layer: "core_dlp"}
	fx := newReceiptFixture(t, []receipt.EmitOpts{block}, recentBlockedLine)
	t.Chdir(t.TempDir())
	for _, name := range []string{"event.jsonl", "event.JSONL"} {
		if _, err := runExplainCmd(t, "event", "req-no", "--config", fx.cfgPath, "--save-receipt", name); err == nil || !strings.Contains(err.Error(), "whole chain") {
			t.Errorf("%s: err = %v", name, err)
		}
		if _, err := os.Stat(name); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: a refused export left a file", name)
		}
	}
	text, err := runExplainCmd(t, "event", "req-no", "--config", fx.cfgPath, "--save-receipt=-e.json")
	want := "verify-receipt " + cliutil.QuoteCommandArg("."+string(filepath.Separator)+"-e.json", runtime.GOOS)
	if err != nil || !strings.Contains(text, want) {
		t.Errorf("err = %v, want %q\n%s", err, want, text)
	}
}

func TestExplainEvent_RejectsUnsafeDLPSecretsFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows uses ACLs rather than permission bits")
	}
	dir := t.TempDir()
	secrets := filepath.Join(dir, "secrets.txt")
	if err := os.WriteFile(secrets, []byte("local-test-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "pipelock.yaml")
	if err := os.WriteFile(cfg, []byte("dlp:\n  secrets_file: secrets.txt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	log := writeAuditLines(t, recentBlockedLine)
	args := []string{"event", "req-no", "--log", log, "--config", cfg}
	if out, err := runExplainCmd(t, args...); err != nil || !strings.Contains(out, "AWS Access ID") {
		t.Fatalf("with private secrets file: err = %v\n%s", err, out)
	}
	worldReadableMode := os.FileMode(0o600 | 0o044)
	if err := os.Chmod(secrets, worldReadableMode); err != nil {
		t.Fatal(err)
	}
	if out, err := runExplainCmd(t, args...); err == nil || !strings.Contains(err.Error(), "unsafe permissions") || out != "" {
		t.Fatalf("with unsafe secrets file: err = %v\n%s", err, out)
	}
}

// The config supplies the redaction rules, so a lookup must refuse any setting
// the proxy would refuse, not only the ones checked by hand.
func TestExplainEvent_RejectsInvalidRedactionSettings(t *testing.T) {
	log := writeAuditLines(t, recentBlockedLine)
	for name, body := range map[string]string{
		"seed detector length no phrase has": "seed_phrase_detection:\n  enabled: true\n  min_words: 30\n",
		"unknown mode":                       "mode: not-a-mode\n",
	} {
		t.Run(name, func(t *testing.T) {
			cfg := filepath.Join(t.TempDir(), "pipelock.yaml")
			if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if out, err := runExplainCmd(t, "event", "req-no", "--log", log, "--config", cfg); err == nil || out != "" {
				t.Fatalf("read a log with invalid settings: err = %v\n%s", err, out)
			}
		})
	}
}

func TestExplainEvent_PlainReasons(t *testing.T) {
	for scannerName, want := range map[string]string{
		"ssrf_metadata":     "cloud credential service address",
		"ssrf":              "private or internal network address",
		"core_ssrf":         "private or internal network address",
		"blocklist":         "destination is on the blocklist",
		"allowlist":         "destination is not on the allowlist",
		"ratelimit":         "too many requests in a short time",
		"subdomain_entropy": "address contains random-looking text",
		"some_new_scanner":  "why it was refused",
	} {
		line := fmt.Sprintf(`{"event":"blocked","method":"GET","url":"http://a.vendor.example","scanner":%q,"reason":"why it was refused","request_id":"r"}`, scannerName)
		if got := recentJSON(t, "--log", writeAuditLines(t, line)).Events; len(got) != 1 || got[0].Summary != want {
			t.Errorf("%s: %+v, want %q", scannerName, got, want)
		}
	}
	line := `{"event":"blocked","request_id":"r"}`
	out, err := runExplainCmd(t, "event", "r", "--log", writeAuditLines(t, line))
	if err != nil || !strings.Contains(out, "Pipelock stopped a request to an unrecorded destination: no reason recorded.") {
		t.Errorf("sparse record: %v\n%s", err, out)
	}
}

// A configured pattern name can hold the separator the refusal notes use.
func TestExplainEvent_BodySecretNameWithSemicolon(t *testing.T) {
	cfg := config.Defaults()
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: "Acme; Production", Regex: `acme-\d{9}`, Severity: "high"})
	sanitizer, err := newExplainEventSanitizer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, reason := range []string{
		"request body contains secret: Acme; Production",
		"request body contains secret: Acme; Production, AWS Access ID; request body scan failed: context canceled",
	} {
		if got := sanitizer.reason(reason); got != reason {
			t.Errorf("reason(%q) = %q", reason, got)
		}
	}
	report := buildExplainEventReport(map[string]any{"scanner": scanner.ScannerBodyDLP, "reason": "request body contains secret: Acme; Production; warning only: Stripe Key"}, "r", explainEventIDRequest, sanitizer)
	if got := explainEventSecretName(report); got != "Acme; Production" {
		t.Errorf("secret name = %q", got)
	}
	unreadClause := "RAR upload not fully read" + scanner.IncompleteFileGovernedSuffix
	for _, reason := range []string{
		"request body contains secret: Acme; Production; " + unreadClause,
		"request body contains secret: Acme; Production; " + unreadClause + "; warning only: Stripe Key",
	} {
		if got := sanitizer.reason(reason); got != reason {
			t.Errorf("reason with unread clause(%q) = %q", reason, got)
		}
	}
	unknown := "request body contains secret: Unknown Pattern; " + unreadClause
	if got := sanitizer.reason(unknown); got != explainEventRedacted {
		t.Errorf("unknown pattern with unread clause = %q, want %q", got, explainEventRedacted)
	}
}

// A refusal recorded as an infrastructure error stopped on an inspection
// limit or an unfinished scan. The summary must not send the reader looking for
// a secret, whatever the logged reason says. A record with a finding carries no
// class and still names a secret.
func TestExplainEvent_UnfinishedInspectionIsNotCalledASecret(t *testing.T) {
	const reason = "request body contains secret: " + scanner.UninspectableJSONNumberPattern
	for _, tt := range []struct{ event, scanner string }{
		{string(audit.EventWSBlocked), scanner.ScannerBodyDLP},
		{string(audit.EventBlocked), scanner.ScannerDLP},
	} {
		for _, unfinished := range []bool{true, false} {
			class := ""
			if unfinished {
				class = fmt.Sprintf(`,"block_class":%q`, audit.BlockClassInfrastructureError)
			}
			line := fmt.Sprintf(`{"event":%q,"scanner":%q,"target":"wss://a.vendor.example","request_id":"r","reason":%q%s}`, tt.event, tt.scanner, reason, class)
			log := writeAuditLines(t, line)
			got := recentJSON(t, "--log", log).Events
			if len(got) != 1 {
				t.Fatalf("events = %+v, want 1", got)
			}
			out, err := runExplainCmd(t, "event", "r", "--log", log)
			if err != nil {
				t.Fatal(err)
			}
			claimsSecret := strings.Contains(got[0].Summary, "looks like it contains a secret")
			if claimsSecret == unfinished || strings.Contains(out, "Remove the secret") == unfinished {
				t.Errorf("%s unfinished=%t: summary %q\n%s", tt.event, unfinished, got[0].Summary, out)
			}
			if unfinished && got[0].Summary != explainEventUnfinishedSummary {
				t.Errorf("%s: summary = %q", tt.event, got[0].Summary)
			}
		}
	}
}

func TestExplainEventHTTPAttribution(t *testing.T) {
	const sent = `{"event":"intercept_http","request_id":"r","upstream_ms":0,"status_code":429}`
	const denied = `{"event":"blocked","request_id":"r","scanner":"taint_policy","reason":"task_approval_unavailable"}`
	const blockedAfterCancellation = "block after cancellation"
	for _, tc := range []struct {
		name         string
		lines        []string
		want, absent string
	}{
		{"sent", []string{sent}, "HTTP 429 (source unknown)", "provider returned"},
		{"normal", []string{`{"event":"intercept_http","request_id":"r","upstream_ms":1,"status_code":200}`}, "no final decision", "HTTP 200"},
		{"canceled", []string{`{"event":"intercept_http","request_id":"r","status_code":503,"request_canceled":true}`}, "HTTP 503 (source unknown), request canceled", "sent upstream"},
		{"ambiguous", []string{`{"event":"intercept_http","request_id":"r","status_code":403}`}, "HTTP 403", "Pipelock stopped"},
		{"forward", []string{`{"event":"forward_http","request_id":"r","status_code":502}`}, "HTTP 502", "Pipelock stopped"},
		{"approval", []string{sent, denied}, "outside the granted task and had no matching task grant", "HTTP 429"},
		{"later send", []string{`{"event":"anomaly","scanner":"tls_intercept","request_id":"r"}`, `{"event":"intercept_http","request_id":"r","status_code":503,"request_canceled":true}`, sent}, "HTTP 429", "request canceled"},
		{"tunnel opener", []string{`{"event":"tunnel_open","request_id":"r"}`, `{"event":"intercept_http","request_id":"r","status_code":502}`}, "First request inside the connection: HTTP 502 (source unknown)", "sent upstream"},
		{"first request succeeded", []string{`{"event":"anomaly","scanner":"tls_intercept","request_id":"r"}`, `{"event":"intercept_http","request_id":"r","status_code":200}`, `{"event":"intercept_http","request_id":"r","status_code":502}`}, "", "HTTP 502"},
		{"approval with remedy", []string{`{"event":"blocked","request_id":"r","scanner":"taint_policy","reason":"task_approval_unavailable (this action is outside the granted task and interactive traffic approval is retired; additional detail)"}`}, "outside the granted task and had no matching task grant", "additional detail"},
		{"different policy", []string{`{"event":"blocked","request_id":"r","scanner":"taint_policy","reason":"other policy"}`}, "other policy", "granted task"},
		{blockedAfterCancellation, []string{
			`{"event":"anomaly","scanner":"tls_intercept","request_id":"r"}`,
			`{"event":"request_canceled","request_id":"r","reason":"context canceled"}`,
			`{"event":"blocked","request_id":"r","scanner":"taint_policy","reason":"other policy"}`,
		}, "other policy", "request canceled"},
		{"malformed", []string{`{"event":"intercept_http","request_id":"r","upstream_ms":1,"status_code":"429","request_canceled":"true"}`}, "no final decision", "HTTP 429"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeAuditLines(t, tc.lines...)
			list := recentJSON(t, "--log", path)
			out, err := runExplainCmd(t, "event", "r", "--log", path, "--json")
			if err != nil {
				t.Fatal(err)
			}
			var report explainEventReport
			if err := json.Unmarshal([]byte(out), &report); err != nil {
				t.Fatal(err)
			}
			for _, summary := range []string{list.Events[0].Summary, report.Summary} {
				if !strings.Contains(summary, tc.want) || strings.Contains(summary, tc.absent) {
					t.Errorf("summary = %q, want %q without %q", summary, tc.want, tc.absent)
				}
				if tc.name == "approval" && strings.Contains(summary, "was unavailable") {
					t.Errorf("summary = %q, must not contain retired %q wording", summary, "was unavailable")
				}
			}
			if tc.name == blockedAfterCancellation {
				if recent := list.Events[0]; recent.Outcome != explainEventOutcomeBlocked || report.Outcome != explainEventOutcomeBlocked {
					t.Errorf("outcomes = %q and %q, want blocked in both reports", recent.Outcome, report.Outcome)
				}
			}
		})
	}
}

func TestExplainEventInterceptedRefusalAndCancellation(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		denied     bool
	}{
		{"canceled", "First request inside the connection: HTTP 503 (source unknown), request canceled", false},
		{"task refusal", "outside the granted task and had no matching task grant", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger, err := audit.NewWithStream(config.DefaultLogFormat, config.DefaultLogOutput, "", true, true, &buf)
			if err != nil {
				t.Fatal(err)
			}
			connect, err := audit.NewConnectLogContext("api.vendor.example:443", "192.0.2.1", "r", "")
			if err != nil {
				t.Fatal(err)
			}
			request, err := audit.NewHTTPLogContext(http.MethodPost, "https://api.vendor.example", "192.0.2.1", "r", "")
			if err != nil {
				t.Fatal(err)
			}
			logger.LogAnomaly(connect, "tls_intercept", "TLS MITM interception active", 0)
			if tc.denied {
				logger.LogTaintDecision(request, audit.TaintDecision{Decision: "ask", Reason: "task_permission_required"})
				logger.LogBlocked(request, scanner.AuditTaintPolicy, "task_approval_unavailable (this action is outside the granted task and interactive traffic approval is retired)")
				logger.LogInterceptHTTP(request, audit.InterceptTiming{StatusCode: http.StatusForbidden})
			} else {
				logger.LogRequestCanceled(request, "context canceled")
				logger.LogInterceptHTTP(request, audit.InterceptTiming{StatusCode: http.StatusServiceUnavailable, RequestCanceled: true})
			}
			path := writeAuditLines(t, buf.String())
			recent := recentJSON(t, "--log", path).Events[0]
			out, err := runExplainCmd(t, "event", "r", "--log", path, "--json")
			if err != nil {
				t.Fatal(err)
			}
			var report explainEventReport
			if err := json.Unmarshal([]byte(out), &report); err != nil {
				t.Fatal(err)
			}
			for _, summary := range []string{recent.Summary, report.Summary} {
				if !strings.Contains(summary, tc.want) || strings.Contains(summary, "retired") || strings.Contains(summary, "HTTP 403") {
					t.Errorf("unexpected summary %q", summary)
				}
			}
			if recent.Sent || report.NotSent || (tc.denied && report.Event != "blocked") || (!tc.denied && (report.Event != "anomaly" || recent.Outcome != explainEventOutcomeUnknown)) {
				t.Errorf("unexpected primary event %s or outcome %s", report.Event, recent.Outcome)
			}
		})
	}
}

func TestExplainEventFetchStatus(t *testing.T) {
	for _, tc := range []struct {
		status int
		note   string
	}{
		{http.StatusOK, ""},
		{http.StatusTooManyRequests, "HTTP 429"},
		{http.StatusInternalServerError, "HTTP 500"},
	} {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			var buf bytes.Buffer
			logger, err := audit.NewWithStream(config.DefaultLogFormat, config.DefaultLogOutput, "", true, true, &buf)
			if err != nil {
				t.Fatal(err)
			}
			request, err := audit.NewHTTPLogContext(http.MethodGet, "https://api.vendor.example", "192.0.2.1", "r", "")
			if err != nil {
				t.Fatal(err)
			}
			logger.LogAllowed(request, tc.status, 0, 0)
			path := writeAuditLines(t, buf.String())
			recent := recentJSON(t, "--log", path).Events[0]
			out, err := runExplainCmd(t, "event", "r", "--log", path, "--json")
			if err != nil {
				t.Fatal(err)
			}
			var report explainEventReport
			if err := json.Unmarshal([]byte(out), &report); err != nil {
				t.Fatal(err)
			}
			if recent.Outcome != explainEventOutcomeAllowed || report.Outcome != explainEventOutcomeAllowed {
				t.Errorf("outcomes = %q and %q, want allowed", recent.Outcome, report.Outcome)
			}
			for _, summary := range []string{recent.Summary, report.Summary} {
				if strings.Contains(summary, "source unknown") || strings.Contains(summary, "HTTP ") != (tc.note != "") || !strings.HasPrefix(summary, tc.note) {
					t.Errorf("summary = %q, want note %q", summary, tc.note)
				}
			}
		})
	}
}

func TestExplainEventStandaloneCancellation(t *testing.T) {
	var buf bytes.Buffer
	logger, err := audit.NewWithStream(config.DefaultLogFormat, config.DefaultLogOutput, "", true, true, &buf)
	if err != nil {
		t.Fatal(err)
	}
	request, err := audit.NewHTTPLogContext(http.MethodGet, "https://api.vendor.example", "192.0.2.1", "r", "")
	if err != nil {
		t.Fatal(err)
	}
	logger.LogRequestCanceled(request, "context canceled")
	path := writeAuditLines(t, buf.String())
	recent := recentJSON(t, "--log", path).Events[0]
	out, err := runExplainCmd(t, "event", "r", "--log", path, "--json")
	if err != nil {
		t.Fatal(err)
	}
	var report explainEventReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	for _, summary := range []string{recent.Summary, report.Summary} {
		if !strings.HasPrefix(summary, "request canceled") {
			t.Errorf("summary = %q, want the cancellation", summary)
		}
	}
	if recent.Outcome != explainEventOutcomeUnknown || recent.Sent || report.Outcome != "" || report.NotSent {
		t.Errorf("cancellation changed the verdict: %+v, outcome %q, not sent %t", recent, report.Outcome, report.NotSent)
	}
}

func TestExplainEventInterceptedCancellationWithoutTiming(t *testing.T) {
	var buf bytes.Buffer
	logger, err := audit.NewWithStream(config.DefaultLogFormat, config.DefaultLogOutput, "", false, true, &buf)
	if err != nil {
		t.Fatal(err)
	}
	connect, err := audit.NewConnectLogContext("api.vendor.example:443", "192.0.2.1", "r", "")
	if err != nil {
		t.Fatal(err)
	}
	request, err := audit.NewHTTPLogContext(http.MethodGet, "https://api.vendor.example", "192.0.2.1", "r", "")
	if err != nil {
		t.Fatal(err)
	}
	logger.LogAnomaly(connect, "tls_intercept", "TLS MITM interception active", 0)
	logger.LogRequestCanceled(request, "context canceled")
	logger.LogInterceptHTTP(request, audit.InterceptTiming{StatusCode: http.StatusServiceUnavailable, RequestCanceled: true})
	path := writeAuditLines(t, buf.String())
	recent := recentJSON(t, "--log", path).Events[0]
	out, err := runExplainCmd(t, "event", "r", "--log", path, "--json")
	if err != nil {
		t.Fatal(err)
	}
	var report explainEventReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	for _, summary := range []string{recent.Summary, report.Summary} {
		if summary != "request canceled" && summary != "request canceled — no final decision recorded" {
			t.Errorf("summary = %q, want cancellation without a claim about which phase canceled", summary)
		}
	}
	if recent.Outcome != explainEventOutcomeUnknown || recent.Sent || report.Event != "anomaly" || report.Outcome != "" || report.NotSent {
		t.Errorf("unexpected recent event %+v or detailed report %+v", recent, report)
	}
}

const hookRefusalLine = `{"level":"warn","event":"blocked","method":"TOOL","resource":"Claude Code: Bash","request_id":"hook-1","scanner":"policy","reason":"Credential File Access","protocol":"hook","time":"2026-03-01T09:30:00Z"}`

func TestExplainEvent_HookRefusal(t *testing.T) {
	log := writeAuditLines(t, hookRefusalLine,
		`{"event":"blocked","method":"TOOL","resource":"Claude Code: Write","request_id":"hook-2","scanner":"dlp","reason":"GitHub Token","pattern":"GitHub Token","protocol":"hook","time":"2026-03-01T09:31:00Z"}`,
		`{"event":"blocked","method":"TOOL","resource":"Claude Code: WebFetch","request_id":"hook-3","scanner":"core_dlp","reason":"core DLP inspection limit: URL encoding could not be fully decoded","block_class":"infrastructure_error","protocol":"hook","time":"2026-03-01T09:32:00Z"}`)
	report := recentJSON(t, "--log", log, "--blocked")
	if len(report.Events) != 3 || report.Events[2].Target != "Claude Code: Bash" || report.Events[2].Summary != "Credential File Access" {
		t.Fatalf("events = %+v", report.Events)
	}
	for id, want := range map[string]string{
		"hook-1": "Pipelock refused a tool call (Claude Code: Bash). Reason: Credential File Access.",
		"hook-2": "looks like it contains a secret: GitHub Token",
		"hook-3": "the data being sent could not be fully inspected",
	} {
		var out bytes.Buffer
		cmd := explainEventCmd()
		cmd.SetArgs([]string{id, "--log", log})
		cmd.SetOut(&out)
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		got := out.String()
		if !strings.Contains(got, want) || !strings.Contains(got, "Hooks make no signed record") || strings.Contains(got, "--save-receipt") {
			t.Fatalf("%s: %s", id, got)
		}
		// Advice about web addresses would name settings a hook never reads.
		if id == "hook-2" && strings.Contains(got, "Remediation") {
			t.Fatalf("%s: %s", id, got)
		}
		if id == "hook-3" && (strings.Contains(got, "contains a secret") || strings.Contains(got, "whoever issued it") || !strings.Contains(got, "Remediation")) {
			t.Fatalf("%s: inspection limit misrendered as secret or lost remediation: %s", id, got)
		}
	}

	// --save-receipt must refuse hook refusals cleanly without writing a file.
	receiptOut := filepath.Join(t.TempDir(), "hook.json")
	cmd := explainEventCmd()
	cmd.SetArgs([]string{"hook-1", "--log", log, "--save-receipt", receiptOut})
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "hooks refuse tool calls without signing anything") {
		t.Fatalf("--save-receipt on hook refusal err = %v", err)
	}
	if _, statErr := os.Stat(receiptOut); !os.IsNotExist(statErr) {
		t.Fatalf("unexpected receipt file created: %v", statErr)
	}
}

func TestExplainEventRecent_TimeWindow(t *testing.T) {
	line := func(id, at string) string {
		return `{"event":"blocked","request_id":"` + id + `","time":"` + at + `"}`
	}
	log := writeAuditLines(t, line("early", "2026-03-01T08:00:00Z"), line("edge", "2026-03-01T09:00:00Z"),
		line("nano", "2026-03-01T09:00:00.500Z"), line("late", "2026-03-01T10:00:00Z"), line("undated", "soon"))
	for _, tc := range []struct {
		name    string
		args    []string
		want    string
		skipped int
	}{
		{"no window", nil, "undated late nano edge early", 0},
		{"since includes its own moment", []string{"--since", "2026-03-01T09:00:00Z"}, "late nano edge", 1},
		{"until leaves its own moment out", []string{"--until", "2026-03-01T10:00:00Z"}, "nano edge early", 1},
		{"both", []string{"--since", "2026-03-01T08:30:00Z", "--until", "2026-03-01T09:30:00Z"}, "nano edge", 1},
		{"nothing in it", []string{"--since", "2026-03-02T00:00:00Z"}, "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := recentJSON(t, append([]string{"--log", log}, tc.args...)...)
			var ids []string
			for _, ev := range report.Events {
				ids = append(ids, ev.ID)
			}
			if got := strings.Join(ids, " "); got != tc.want || report.SkippedLines != tc.skipped {
				t.Fatalf("ids = %q skipped = %d", got, report.SkippedLines)
			}
		})
	}

	cmd := explainEventCmd()
	cmd.SetArgs([]string{"edge", "--log", log, "--since", ""})
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "leave out the id") {
		t.Fatalf("id with --since err = %v", err)
	}
}

// One request can have lines on both sides of a window. The list must describe
// only what happened inside it.
func TestExplainEventRecent_WindowLimitsTheResultToo(t *testing.T) {
	line := func(event, at, target string) string {
		return `{"event":"` + event + `","request_id":"shared","url":"https://` + target + `/","scanner":"blocklist","reason":"r","time":"` + at + `"}`
	}
	log := writeAuditLines(t,
		line("tunnel_open", "2026-03-01T07:00:00Z", "open.vendor.example"),
		line("blocked", "2026-03-01T08:00:00Z", "first.vendor.example"),
		line("blocked", "2026-03-01T10:00:00Z", "second.vendor.example"),
		`{"event":"intercept_http","request_id":"shared","url":"https://refused.vendor.example/","time":"2026-03-01T11:00:00Z"}`,
		`{"event":"intercept_http","request_id":"shared","url":"https://sent.vendor.example/","upstream_ms":4,"time":"2026-03-01T11:01:00Z"}`)
	for _, tc := range []struct {
		name          string
		args          []string
		outcome, host string
		sent          bool
	}{
		{"no window", nil, "blocked", "first.", false},
		{"earlier block left out", []string{"--blocked", "--since", "2026-03-01T09:00:00Z"}, "blocked", "second.", false},
		{"later block left out", []string{"--until", "2026-03-01T07:30:00Z"}, "allowed", "open.", false},
		{"both blocks left out", []string{"--since", "2026-03-01T10:30:00Z"}, "unknown", "sent.", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := recentJSON(t, append([]string{"--log", log}, tc.args...)...)
			if len(report.Events) != 1 {
				t.Fatalf("events = %+v", report.Events)
			}
			if ev := report.Events[0]; ev.Outcome != tc.outcome || !strings.Contains(ev.Target, tc.host) || ev.Sent != tc.sent {
				t.Fatalf("event = %+v", ev)
			}
		})
	}
}

// A lone line in the window cannot show that nothing was sent earlier.
func TestExplainEventRecent_WindowMakesNoNotSentClaim(t *testing.T) {
	block := `{"event":"blocked","request_id":"m","method":"MCP","resource":"tool","scanner":"mcp_tool_policy","reason":"rule","protocol":"mcp","direction":"input","transport":"stdio","time":"2026-03-01T10:00:00Z"}`
	alone := recentJSON(t, "--log", writeAuditLines(t, block), "--since", "2026-03-01T09:00:00Z")
	shared := recentJSON(t, "--log", writeAuditLines(t, `{"event":"allowed","request_id":"m","time":"2026-03-01T08:00:00Z"}`, block), "--since", "2026-03-01T09:00:00Z")
	if len(alone.Events) != 1 || len(shared.Events) != 1 || alone.Events[0].Summary == shared.Events[0].Summary {
		t.Fatalf("alone = %+v shared = %+v", alone.Events, shared.Events)
	}
}

// A hook refuses a call before any request exists, so status must not offer it
// as evidence that a client's traffic reaches Pipelock.
func TestStatus_HookRefusalIsNotARequest(t *testing.T) {
	for name, tc := range map[string]struct {
		lines []string
		want  string
	}{
		"only a hook refusal": {[]string{hookRefusalLine}, "Last request: none recorded"},
		"an earlier request":  {[]string{recentAllowedLine, hookRefusalLine}, "Last request: "},
	} {
		t.Run(name, func(t *testing.T) {
			fx := newReceiptFixture(t, nil, tc.lines...)
			out, err := runStatusCmd(t, "--config", fx.cfgPath)
			if err != nil || !strings.Contains(out, tc.want) || strings.Contains(out, "Claude Code") {
				t.Fatalf("err = %v, want %q in\n%s", err, tc.want, out)
			}
			if name == "an earlier request" && !strings.Contains(out, "ALLOWED") {
				t.Fatalf("the real request is missing:\n%s", out)
			}
		})
	}
}

func TestParseEventWindow(t *testing.T) {
	zone := time.FixedZone("test", -5*60*60)
	now := time.Date(2026, 3, 1, 14, 30, 0, 0, zone)
	at := func(day, hour, minute int) time.Time { return time.Date(2026, 3, day, hour, minute, 0, 0, zone) }
	for _, tc := range []struct {
		since, until         string
		wantSince, wantUntil time.Time
		wantErr              string
	}{
		{since: "90m", wantSince: at(1, 13, 0)},
		{since: "14:00", wantSince: at(1, 14, 0)},
		{since: "23:00", wantSince: at(0, 23, 0)}, // not reached yet today
		{since: "14:00", until: "15:00", wantSince: at(1, 14, 0), wantUntil: at(1, 15, 0)},
		{since: "23:00", until: "00:30", wantSince: at(0, 23, 0), wantUntil: at(1, 0, 30)},
		{since: "2026-03-01", until: "2026-03-01", wantSince: at(1, 0, 0), wantUntil: at(2, 0, 0)},
		{since: "2026-03-01 09:15", wantSince: at(1, 9, 15)},
		{since: "2026-03-01T09:15:00Z", wantSince: at(1, 4, 15)},
		{since: "yesterday", wantErr: "cannot read"},
		{since: "-2h", wantErr: "before now"},
		{since: "1h", until: "2h", wantErr: "later than --since"},
		{since: "14:00", until: "14:00", wantErr: "later than --since"},
		{since: "23:00", until: "23:00", wantErr: "later than --since"},
		{since: "2026-03-01 14:00", until: "14:00", wantErr: "later than --since"},
	} {
		got, err := parseEventWindow(tc.since, tc.until, now)
		if tc.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("%q to %q: %v", tc.since, tc.until, err)
			}
			continue
		}
		if err != nil || !got.since.Equal(tc.wantSince) || !got.until.Equal(tc.wantUntil) {
			t.Errorf("%q to %q = %v, %v", tc.since, tc.until, got, err)
		}
	}

	// Clock window crossing midnight while now is still before midnight.
	lateNow := time.Date(2026, 3, 1, 23, 30, 0, 0, zone)
	got, err := parseEventWindow("23:00", "00:30", lateNow)
	if err != nil || !got.since.Equal(at(1, 23, 0)) || !got.until.Equal(at(2, 0, 30)) {
		t.Fatalf("late cross-midnight = %v, %v", got, err)
	}

	// Daylight saving transitions: full-day --until spans 23h (spring) and 25h (fall).
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skipf("America/New_York tzdata unavailable: %v", err)
	}
	springNow := time.Date(2026, 3, 8, 12, 0, 0, 0, ny)
	springDay, err := parseEventWindow("2026-03-08", "2026-03-08", springNow)
	if err != nil || springDay.until.Sub(springDay.since) != 23*time.Hour {
		t.Fatalf("spring DST day = %v (dur %v), %v", springDay, springDay.until.Sub(springDay.since), err)
	}
	fallNow := time.Date(2026, 11, 1, 12, 0, 0, 0, ny)
	fallDay, err := parseEventWindow("2026-11-01", "2026-11-01", fallNow)
	if err != nil || fallDay.until.Sub(fallDay.since) != 25*time.Hour {
		t.Fatalf("fall DST day = %v (dur %v), %v", fallDay, fallDay.until.Sub(fallDay.since), err)
	}
}

// Clock changes repeat an hour and skip another.
func TestParseEventTime_ClockChanges(t *testing.T) {
	zone, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skipf("no time zone data: %v", err)
	}
	for _, tc := range []struct{ name, now, value, want string }{
		{"repeated time, second showing", "2026-11-01T01:45:00-05:00", "01:30", "2026-11-01T01:30:00-05:00"},
		{"repeated time, first showing", "2026-11-01T01:45:00-04:00", "01:30", "2026-11-01T01:30:00-04:00"},
		{"second showing still to come", "2026-11-01T01:15:00-05:00", "01:30", "2026-11-01T01:30:00-04:00"},
		{"skipped time", "2026-03-08T12:00:00-04:00", "02:30", "2026-03-07T02:30:00-05:00"},
		{"ordinary day", "2026-06-10T12:00:00-04:00", "14:30", "2026-06-09T14:30:00-04:00"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now, err := time.Parse(time.RFC3339, tc.now)
			if err != nil {
				t.Fatal(err)
			}
			got, err := parseEventTime(tc.value, now.In(zone))
			if err != nil || got.Format(time.RFC3339) != tc.want {
				t.Fatalf("got %v, %v; want %s", got, err, tc.want)
			}
		})
	}
}

func TestParseEventTime_HalfHourClockChange(t *testing.T) {
	zone, err := time.LoadLocation("Australia/Lord_Howe")
	if err != nil {
		t.Skipf("no time zone data: %v", err)
	}
	now := time.Date(2026, 4, 4, 14, 50, 0, 0, time.UTC).In(zone)
	got, err := parseEventTime("01:45", now)
	const want = "2026-04-05T01:45:00+11:00"
	if err != nil || got.Format(time.RFC3339) != want {
		t.Fatalf("got %v, %v; want %s", got, err, want)
	}

	now = time.Date(2026, 4, 4, 14, 55, 0, 0, time.UTC).In(zone)
	window, err := parseEventWindow("01:50", "01:45", now)
	const wantUntil = "2026-04-05T01:45:00+10:30"
	if err != nil || window.until.Format(time.RFC3339) != wantUntil {
		t.Fatalf("until = %v, %v; want %s", window.until, err, wantUntil)
	}
}

func TestExplainEventRecent_ReportsTheExactWindow(t *testing.T) {
	report := recentJSON(t, "--log", writeAuditLines(t, recentAllowedLine), "--since", "2026-03-01T09:00:00.5Z", "--until", "2026-03-01T10:00:00.25Z")
	if report.Since != "2026-03-01T09:00:00.5Z" || report.Until != "2026-03-01T10:00:00.25Z" {
		t.Fatalf("since = %q until = %q", report.Since, report.Until)
	}
}
