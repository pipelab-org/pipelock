// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/evidence/receiptinput"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

const (
	recentEventsDefaultLimit = 10
	recentEventsMaxLimit     = 1000
	maxAuditLineBytes        = 1 << 20
)

// recentEvent is one request in the recent-activity list.
type recentEvent struct {
	ID      string `json:"id"`
	Time    string `json:"time,omitempty"`
	Outcome string `json:"outcome"`
	// Sent marks a request that reached its destination with no decision logged.
	Sent    bool   `json:"sent_without_decision,omitempty"`
	Method  string `json:"method,omitempty"`
	Target  string `json:"target,omitempty"`
	Summary string `json:"summary"`
}

type recentEventsReport struct {
	ConfigFile   string        `json:"config_file"`
	AuditLog     string        `json:"audit_log"`
	Version      string        `json:"version"`
	BlockedOnly  bool          `json:"blocked_only"`
	Events       []recentEvent `json:"events"`
	SkippedLines int           `json:"skipped_lines,omitempty"`
	// AllowedNotLogged is set when the config leaves allowed requests out of
	// the log, so a missing request says nothing about routing.
	AllowedNotLogged bool   `json:"allowed_not_logged,omitempty"`
	Note             string `json:"note,omitempty"`
}

// recentRequest tracks one request while the scan chooses which to list.
type recentRequest struct {
	id      string
	first   int
	last    int
	blocked bool
	decided bool
	corr    explainEventCorrelation
}

func (r *recentRequest) note(raw map[string]any, seq int) {
	r.last = seq
	name := eventFieldString(raw, "event")
	r.blocked = r.blocked || explainEventIsBlocking(name, explainEventVerdict(raw), raw)
	// A lone close line is the tail of a request whose start is older than the
	// window. It records no decision, so it is not listed on its own.
	if name != string(audit.EventTunnelClose) && name != string(audit.EventWSClose) {
		r.decided = true
	}
}

// readRecentEvents lists the newest requests in the audit log, newest first.
func readRecentEvents(path string, limit int, blockedOnly bool, sanitizer explainEventSanitizer) ([]recentEvent, int, error) {
	resolved, err := filepath.Abs(path)
	if err != nil {
		return nil, 0, fmt.Errorf("resolve audit log path: %w", err)
	}
	if err := receiptinput.Refuse(resolved, "explain event", "the audit event reader"); err != nil {
		return nil, 0, fmt.Errorf("open audit log: %w", err)
	}
	f, err := os.Open(filepath.Clean(resolved))
	if err != nil {
		return nil, 0, fmt.Errorf("open audit log %s: %w", resolved, err)
	}
	defer func() { _ = f.Close() }()
	return scanRecentEvents(f, limit, blockedOnly, sanitizer)
}

// eachAuditRequestLine calls visit for every readable line that has a request
// id, and returns how many lines could not be parsed.
func eachAuditRequestLine(r io.Reader, visit func(raw map[string]any, id string, seq int)) (int, error) {
	br := bufio.NewReaderSize(r, 64*1024)
	skipped, seq := 0, 0
	for {
		line, tooLong, err := readExplainEventAuditLine(br, maxAuditLineBytes)
		if tooLong && err == nil {
			return skipped, fmt.Errorf("explain event cannot inspect an oversized line: %w", bufio.ErrTooLong)
		}
		if errors.Is(err, io.EOF) {
			return skipped, nil
		}
		if err != nil {
			return skipped, fmt.Errorf("scan audit log: %w", err)
		}
		if err := receiptinput.RefusePayload(line, "explain event", "the audit event reader"); err != nil {
			return skipped, err
		}
		if strings.TrimSpace(string(line)) == "" {
			continue
		}
		var raw map[string]any
		if err := json.Unmarshal(line, &raw); err != nil {
			skipped++
			continue
		}
		if id := eventFieldString(raw, explainEventIDRequest); id != "" {
			seq++
			visit(raw, id, seq)
		}
	}
}

// scanRecentEvents reads the log twice. The first pass chooses requests with
// bounded memory. The second gives every line of the chosen requests to the
// correlation a single lookup uses. Both passes must see the same file prefix.
func scanRecentEvents(r io.ReadSeeker, limit int, blockedOnly bool, sanitizer explainEventSanitizer) ([]recentEvent, int, error) {
	requests := map[string]*recentRequest{}
	checksum := sha256.New()
	skipped, err := eachAuditRequestLine(io.TeeReader(r, checksum), func(raw map[string]any, id string, seq int) {
		req := requests[id]
		if req == nil {
			req = &recentRequest{id: id, first: seq}
			requests[id] = req
		}
		req.note(raw, seq)
		if len(requests) > 8*limit {
			pruneRecentRequests(requests, limit, blockedOnly)
		}
	})
	if err != nil {
		return nil, skipped, err
	}
	prefixSize, err := r.Seek(0, io.SeekCurrent)
	if err != nil {
		return nil, skipped, fmt.Errorf("measure audit log prefix: %w", err)
	}
	prefixChecksum := checksum.Sum(nil)
	var picked []*recentRequest
	for _, req := range requests {
		if req.decided && (!blockedOnly || req.blocked) {
			picked = append(picked, req)
		}
	}
	newestFirst := func(a, b *recentRequest) int { return b.first - a.first }
	slices.SortFunc(picked, newestFirst)
	if len(picked) > limit {
		picked = picked[:limit]
	}

	chosen := make(map[string]*recentRequest, len(picked))
	for _, req := range picked {
		req.first = 0
		req.corr.primaryOnly = true
		chosen[req.id] = req
	}
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return nil, skipped, fmt.Errorf("reread audit log: %w", err)
	}
	checksum.Reset()
	prefix := &io.LimitedReader{R: r, N: prefixSize}
	if _, err := eachAuditRequestLine(io.TeeReader(prefix, checksum), func(raw map[string]any, id string, seq int) {
		req := chosen[id]
		if req == nil {
			return
		}
		if req.first == 0 {
			req.first = seq
		}
		req.corr.add(raw, id, sanitizer)
	}); err != nil {
		return nil, skipped, err
	}
	if prefix.N != 0 || !bytes.Equal(prefixChecksum, checksum.Sum(nil)) {
		return nil, skipped, errors.New("the audit log changed while it was being read; run the command again")
	}
	slices.SortFunc(picked, newestFirst)

	events := make([]recentEvent, 0, len(picked))
	for _, req := range picked {
		report := req.corr.finish()
		outcome := report.Outcome
		if outcome == "" {
			outcome = explainEventOutcomeUnknown
		}
		events = append(events, recentEvent{
			ID:      sanitizer.field(req.id),
			Time:    report.Time,
			Outcome: outcome,
			Sent:    explainEventSentWithoutDecision(report),
			Method:  report.Method,
			Target:  report.Target,
			Summary: explainEventShortReason(report),
		})
	}
	return events, skipped, nil
}

// explainEventSentWithoutDecision reports a recorded upstream send for the
// primary intercepted request when there is no recorded final decision.
func explainEventSentWithoutDecision(report explainEventReport) bool {
	return report.Outcome == "" && report.interceptSent
}

// recentEventLabel is the one-word result shown to a person.
func recentEventLabel(ev recentEvent) string {
	if ev.Sent {
		return "SENT"
	}
	return strings.ToUpper(ev.Outcome)
}

// pruneRecentRequests drops requests that can no longer be listed. With
// blockedOnly, the newest blocked requests survive any amount of later allowed
// traffic, so a refusal is not lost behind ordinary requests.
func pruneRecentRequests(requests map[string]*recentRequest, limit int, blockedOnly bool) {
	all := make([]*recentRequest, 0, len(requests))
	for _, req := range requests {
		all = append(all, req)
	}
	slices.SortFunc(all, func(a, b *recentRequest) int { return b.last - a.last })
	blocked := 0
	for i, req := range all {
		keep := i < 4*limit
		if blockedOnly && req.blocked && blocked < 2*limit {
			blocked++
			keep = true
		}
		if !keep {
			delete(requests, req.id)
		}
	}
}

var explainEventDLPReasonRe = regexp.MustCompile(`(?i)DLP match: (.+?)(?: \((?:critical|high|medium|low)\))?$`)

// explainEventSecretName names the credential pattern behind a DLP refusal, or
// returns "" when this event is not one.
func explainEventSecretName(report explainEventReport) string {
	switch report.Scanner {
	case scanner.ScannerCoreDLP, scanner.ScannerDLP, scanner.ScannerBodyDLP:
	default:
		return ""
	}
	if report.PatternName != "" {
		return report.PatternName
	}
	if names, ok := strings.CutPrefix(report.Reason, explainEventBodySecretPrefix); ok {
		return names
	}
	if m := explainEventDLPReasonRe.FindStringSubmatch(report.Reason); m != nil {
		return m[1]
	}
	return "secret or credential"
}

// explainEventSecretLocation says which part of the request held the secret,
// when the record shows it.
func explainEventSecretLocation(report explainEventReport) string {
	if explainEventSecretName(report) == "" {
		return ""
	}
	if report.Scanner == scanner.ScannerBodyDLP {
		return "the data being sent"
	}
	if strings.Contains(report.Target, "://") {
		return "the web address"
	}
	return ""
}

// explainEventShortReason says in a few plain words why the request got its
// outcome. The scanner's own wording stays in the full report.
func explainEventShortReason(report explainEventReport) string {
	if where := explainEventSecretLocation(report); where != "" && report.Outcome != explainEventOutcomeAllowed {
		return where + " looks like it contains a secret: " + explainEventSecretName(report)
	}
	switch report.Outcome {
	case explainEventOutcomeAllowed:
		if report.Event == string(audit.EventWSOpen) {
			return "WebSocket connection allowed; messages not covered by this record"
		}
		if explainEventIsTunnel(report) {
			return "encrypted connection allowed; contents not covered by this record"
		}
		return "no blocking finding"
	case explainEventOutcomeBlocked, explainEventOutcomeWarned:
	case "":
		if explainEventSentWithoutDecision(report) {
			return "request sent upstream; no final decision recorded"
		}
		if report.inspectedInside {
			return "request recorded inside the connection; no final decision recorded"
		}
		if report.Scanner == explainEventScannerTLSIntercept {
			return "encrypted connection opened, but no request was recorded inside it; the program may not trust Pipelock's certificate (start it with pipelock exec)"
		}
		if report.Reason != "" {
			return report.Reason
		}
		return "no outcome recorded"
	default:
		return report.Outcome
	}
	if name := explainEventSecretName(report); name != "" {
		return "looks like it contains a secret: " + name
	}
	switch report.Scanner {
	case scanner.ScannerSSRFMetadata:
		return "cloud credential service address"
	case scanner.ScannerSSRF, scanner.ScannerCoreSSRF:
		return "private or internal network address"
	case scanner.ScannerBlocklist:
		return "destination is on the blocklist"
	case scanner.ScannerAllowlist:
		return "destination is not on the allowlist"
	case scanner.ScannerRateLimit:
		return "too many requests in a short time"
	case scanner.ScannerEntropy, scanner.ScannerSubdomainEntropy:
		return "address contains random-looking text"
	}
	if report.Reason != "" {
		return report.Reason
	}
	return "no reason recorded"
}

func explainEventIsTunnel(report explainEventReport) bool {
	return report.Event == string(audit.EventTunnelOpen) || report.Event == string(audit.EventWSOpen)
}

// explainEventPlainSummary is the one-sentence answer at the top of the report.
func explainEventPlainSummary(report explainEventReport) string {
	where := report.Target
	if where == "" {
		where = "an unrecorded destination"
	}
	switch report.Outcome {
	case explainEventOutcomeBlocked:
		return fmt.Sprintf("Pipelock stopped a request to %s: %s.", where, explainEventShortReason(report))
	case explainEventOutcomeWarned:
		return fmt.Sprintf("Pipelock recorded a warning for a request to %s: %s.", where, explainEventShortReason(report))
	case explainEventOutcomeAllowed:
		if report.Event == string(audit.EventWSOpen) {
			return fmt.Sprintf("Pipelock allowed a WebSocket connection to %s. This record does not cover the messages sent inside it.", where)
		}
		if explainEventIsTunnel(report) {
			return fmt.Sprintf("Pipelock allowed an encrypted connection to %s. This record does not cover what was sent inside it.", where)
		}
		return fmt.Sprintf("Pipelock allowed a request to %s.", where)
	default:
		if explainEventSentWithoutDecision(report) {
			return fmt.Sprintf("Pipelock sent a request to %s. The log records no final decision about it.", where)
		}
		return ""
	}
}

// explainEventNotSent reports whether the record supports saying the request
// never went to its destination. Only a refusal by a check that runs on
// the request address qualifies. A redirect hop, a response finding or an id
// that also covers delivered traffic may already have sent something.
func explainEventNotSent(report explainEventReport) bool {
	if report.Event != string(audit.EventBlocked) || report.mayHaveSent ||
		strings.Contains(strings.ToLower(report.Reason), "redirect") {
		return false
	}
	if !strings.Contains(report.Target, "://") && report.Method != http.MethodConnect {
		return false
	}
	switch report.Scanner {
	case scanner.ScannerCoreDLP, scanner.ScannerDLP, scanner.ScannerSSRF, scanner.ScannerSSRFMetadata, scanner.ScannerCoreSSRF,
		scanner.ScannerAllowlist, scanner.ScannerBlocklist, scanner.ScannerRateLimit, scanner.ScannerEntropy,
		scanner.ScannerSubdomainEntropy, scanner.ScannerPathTraversal, scanner.ScannerCRLF, scanner.ScannerScheme, scanner.ScannerLength:
		return true
	case scanner.ScannerBodyDLP:
		// HTTP bodies are held and scanned whole before anything is forwarded.
		return strings.HasPrefix(report.Target, "http") && strings.HasPrefix(report.Reason, explainEventBodySecretPrefix)
	default:
		return false
	}
}

type recentEventsOptions struct {
	logPath     string
	explicitLog bool
	configLabel string
	configPath  string
	discovered  bool
	limit       int
	blockedOnly bool
	jsonOutput  bool
	allowedOff  bool
	note        string
	sanitizer   explainEventSanitizer
}

func runRecentEvents(cmd *cobra.Command, opts recentEventsOptions) error {
	events, skipped, err := readRecentEvents(opts.logPath, opts.limit, opts.blockedOnly, opts.sanitizer)
	if err != nil {
		return cliutil.ExitCodeError(cliutil.ExitConfig, err)
	}
	report := recentEventsReport{
		ConfigFile: opts.configLabel, AuditLog: opts.logPath, Version: cliutil.Version,
		BlockedOnly: opts.blockedOnly, Events: events, SkippedLines: skipped, AllowedNotLogged: opts.allowedOff, Note: opts.note,
	}
	if opts.jsonOutput {
		enc := json.NewEncoder(cmd.OutOrStdout())
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return fmt.Errorf("encode recent events JSON: %w", err)
		}
		return nil
	}
	configArg := ""
	if opts.configPath != "" {
		configArg = " --config " + cliutil.QuoteCommandArg(opts.configPath, runtime.GOOS)
	}
	lookupArg := configArg
	if opts.discovered {
		lookupArg = ""
	}
	if opts.explicitLog {
		lookupArg += " --log " + cliutil.QuoteCommandArg(opts.logPath, runtime.GOOS)
	}
	printRecentEvents(cmd.OutOrStdout(), report, terminalDisplay(configArg), terminalDisplay(lookupArg))
	return nil
}

func recentEventRequest(ev recentEvent) string {
	if ev.Target == "" || ev.Target == explainEventRedactedURL {
		return strings.TrimSpace(ev.Method + " (address not recorded)")
	}
	return strings.TrimSpace(ev.Method + " " + ev.Target)
}

func recentEventTime(raw string) string {
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return raw
	}
	return t.Local().Format("Jan _2 15:04:05")
}

// printRecentEvents lists the requests. exec does not look for a saved config,
// so its command always names one; the lookup commands need it only when the
// user had to.
func printRecentEvents(w io.Writer, report recentEventsReport, configArg, lookupArg string) {
	what := "Recent requests"
	if report.BlockedOnly {
		what = "Recent stopped requests"
	}
	if len(report.Events) == 0 {
		_, _ = fmt.Fprintf(w, "%s: none recorded in %s\n", what, terminalDisplay(report.AuditLog))
		switch {
		case report.BlockedOnly:
		case report.AllowedNotLogged:
			_, _ = fmt.Fprintln(w, "This config does not record allowed requests, so the list cannot show them.")
		default:
			_, _ = fmt.Fprintln(w, "If your agent has already made web requests, do not assume Pipelock checked them.")
			_, _ = fmt.Fprintf(w, "To send a program's traffic through it:  pipelock exec%s -- YOUR-AGENT\n", configArg)
		}
	} else {
		_, _ = fmt.Fprintf(w, "%s, newest first (local time):\n\n", what)
		for _, ev := range report.Events {
			_, _ = fmt.Fprintf(w, "  %s  %-8s %s\n", terminalDisplay(recentEventTime(ev.Time)), terminalDisplay(recentEventLabel(ev)),
				terminalDisplay(recentEventRequest(ev)))
			_, _ = fmt.Fprintf(w, "    why: %s\n    id:  %s\n", terminalDisplay(ev.Summary), terminalDisplay(ev.ID))
		}
		_, _ = fmt.Fprintf(w, "\nExplain one:        pipelock explain event ID%s\n", lookupArg)
		if !report.BlockedOnly {
			_, _ = fmt.Fprintf(w, "Only stopped ones:  pipelock explain event --blocked%s\n", lookupArg)
		}
		if report.AllowedNotLogged {
			_, _ = fmt.Fprintln(w, "This config does not record allowed requests.")
		}
		_, _ = fmt.Fprintln(w, "This list covers web requests that went through Pipelock. Some MCP tool calls have no id and are not listed.")
	}
	if report.Note != "" {
		_, _ = fmt.Fprintf(w, "note: %s\n", terminalDisplay(report.Note))
	}
	if report.SkippedLines > 0 {
		_, _ = fmt.Fprintf(w, "note: %d malformed audit log line(s) skipped\n", report.SkippedLines)
	}
}
