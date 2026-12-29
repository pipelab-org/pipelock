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
	"maps"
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
	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/evidence/receiptinput"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

const (
	recentEventsDefaultLimit = 10
	recentEventsMaxLimit     = 1000
	maxAuditLineBytes        = audit.MaxLogLineBytes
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
	Since        string        `json:"since,omitempty"`
	Until        string        `json:"until,omitempty"`
	Events       []recentEvent `json:"events"`
	SkippedLines int           `json:"skipped_lines,omitempty"`
	// AllowedNotLogged is set when the config leaves allowed requests out of
	// the log, so a missing request says nothing about routing.
	AllowedNotLogged bool   `json:"allowed_not_logged,omitempty"`
	Note             string `json:"note,omitempty"`

	window eventWindow
}

// recentRanks maps a request id to the log position of its latest line that
// counts for the list. Because only the latest such line matters, an id dropped
// by trim and seen again gets its exact rank back, so a bounded map still picks
// the right requests.
type recentRanks map[string]int

// eventWindow limits a list to part of the log. A zero bound is open.
type eventWindow struct{ since, until time.Time }

func (w eventWindow) set() bool { return !w.since.IsZero() || !w.until.IsZero() }

// contains reports whether a line falls in the window, and whether its time
// could be read at all.
func (w eventWindow) contains(raw map[string]any) (in, readable bool) {
	if !w.set() {
		return true, true
	}
	at, err := time.Parse(time.RFC3339, eventFieldString(raw, "time"))
	if err != nil {
		return false, false
	}
	return (w.since.IsZero() || !at.Before(w.since)) && (w.until.IsZero() || at.Before(w.until)), true
}

func (w eventWindow) String() string {
	const layout = "2006-01-02 15:04"
	switch {
	case w.until.IsZero():
		return "since " + w.since.Local().Format(layout)
	case w.since.IsZero():
		return "before " + w.until.Local().Format(layout)
	}
	return "from " + w.since.Local().Format(layout) + " to " + w.until.Local().Format(layout)
}

func parseEventWindow(since, until string, now time.Time) (eventWindow, error) {
	var w eventWindow
	var err error
	if since != "" {
		if w.since, err = parseEventTime(since, now); err != nil {
			return w, fmt.Errorf("--since: %w", err)
		}
	}
	if until != "" {
		if w.until, err = parseEventTime(until, now); err != nil {
			return w, fmt.Errorf("--until: %w", err)
		}
		_, dateErr := time.Parse(time.DateOnly, until)
		clock, clockErr := time.Parse("15:04", until)
		switch {
		case dateErr == nil:
			w.until = w.until.AddDate(0, 0, 1) // the whole of that day
		case clockErr == nil && !w.since.IsZero() && w.until.Before(w.since):
			w.until = eventClockOccurrence(clock, w.since.In(now.Location()), true)
			if w.until.IsZero() {
				return w, errors.New("--until: no matching local clock time")
			}
		}
	}
	if !w.since.IsZero() && !w.until.IsZero() && !w.until.After(w.since) {
		return w, errors.New("--until must be later than --since")
	}
	return w, nil
}

// parseEventTime reads the ways a person names a moment, in local time. A bare
// clock time means the last time the clock showed it.
func parseEventTime(value string, now time.Time) (time.Time, error) {
	if ago, err := time.ParseDuration(value); err == nil {
		if ago <= 0 {
			return time.Time{}, fmt.Errorf("%q is not a length of time before now", value)
		}
		return now.Add(-ago), nil
	}
	if at, err := time.Parse(time.RFC3339, value); err == nil {
		return at, nil
	}
	for _, layout := range []string{time.DateTime, "2006-01-02 15:04", time.DateOnly} {
		if at, err := time.ParseInLocation(layout, value, now.Location()); err == nil {
			return at, nil
		}
	}
	if clock, err := time.Parse("15:04", value); err == nil {
		if at := eventClockOccurrence(clock, now, false); !at.IsZero() {
			return at, nil
		}
	}
	return time.Time{}, fmt.Errorf("cannot read %q as a time; use 2h, 14:30, 2026-03-01 or \"2026-03-01 14:30\"", value)
}

// eventClockOccurrence finds the latest showing at or before ref, or the
// earliest showing strictly after ref when forward is true.
func eventClockOccurrence(clock, ref time.Time, forward bool) time.Time {
	loc := ref.Location()
	day := time.Date(ref.Year(), ref.Month(), ref.Day(), clock.Hour(), clock.Minute(), 0, 0, time.UTC)
	step := -1
	if forward {
		step = 1
	}
	for dayOffset := range 3 {
		wall := day.AddDate(0, 0, step*dayOffset)
		// Walk the zone intervals that could contain this local time. Round
		// trips reject skipped times and admit both sides of a repeated time.
		var best time.Time
		lastZone := wall.Add(24 * time.Hour)
		for zone := wall.Add(-24 * time.Hour).In(loc); !zone.After(lastZone); {
			_, offset := zone.Zone()
			at := wall.Add(-time.Duration(offset) * time.Second).In(loc)
			_, end := zone.ZoneBounds()
			if _, actualOffset := at.Zone(); actualOffset == offset {
				switch {
				case forward && at.After(ref) && (best.IsZero() || at.Before(best)):
					best = at
				case !forward && !at.After(ref) && (best.IsZero() || at.After(best)):
					best = at
				}
			}
			if end.IsZero() || !end.After(zone) {
				break
			}
			zone = end
		}
		if !best.IsZero() {
			return best
		}
	}
	return time.Time{}
}

func (ranks recentRanks) note(raw map[string]any, id string, seq int, blockedOnly bool) {
	if recentEventCandidate(raw, blockedOnly) {
		ranks[id] = seq
	}
}

func recentEventCandidate(raw map[string]any, blockedOnly bool) bool {
	name := eventFieldString(raw, "event")
	if blockedOnly {
		return explainEventIsBlocking(name, explainEventVerdict(raw), raw)
	}
	// A close line ends a connection and records no decision of its own.
	return name != string(audit.EventTunnelClose) && name != string(audit.EventWSClose)
}

// latest returns at most limit ids, latest first.
func (ranks recentRanks) latest(limit int) []string {
	ids := slices.Collect(maps.Keys(ranks))
	slices.SortFunc(ids, func(a, b string) int { return ranks[b] - ranks[a] })
	return ids[:min(limit, len(ids))]
}

func (ranks recentRanks) trim(limit int) {
	keep := make(map[string]bool, limit)
	for _, id := range ranks.latest(limit) {
		keep[id] = true
	}
	maps.DeleteFunc(ranks, func(id string, _ int) bool { return !keep[id] })
}

// recentFilter chooses which audit lines a list is about.
type recentFilter struct {
	window      eventWindow
	blockedOnly bool
	explainLast *explainEventLookup
	// proxiedOnly leaves out agent hook refusals, which say nothing about
	// whether a client's traffic reaches Pipelock.
	proxiedOnly bool
}

// readRecentEvents lists the requests with the latest activity, latest first.
func readRecentEvents(path string, limit int, filter recentFilter, sanitizer explainEventSanitizer) ([]recentEvent, int, error) {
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
	return scanRecentEvents(f, limit, filter, sanitizer)
}

// eachAuditLine calls visit for every readable line, and returns how many
// lines could not be parsed.
func eachAuditLine(r io.Reader, visit func(raw map[string]any, id string, seq int)) (int, error) {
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
		seq++
		visit(raw, eventFieldString(raw, explainEventIDRequest), seq)
	}
}

// scanRecentEvents reads the log twice. The first pass chooses requests with
// bounded memory. The second gives the chosen requests' lines inside the window
// to the correlation a single lookup uses. Both passes must see the same file prefix.
func scanRecentEvents(r io.ReadSeeker, limit int, filter recentFilter, sanitizer explainEventSanitizer) ([]recentEvent, int, error) {
	ranks := recentRanks{}
	checksum := sha256.New()
	undated := 0
	var adjacent map[string]any
	var adjacentID, adjacentField string
	var adjacentSeq, noIDBlockSeq int
	skipped, err := eachAuditLine(io.TeeReader(r, checksum), func(raw map[string]any, id string, seq int) {
		if filter.proxiedOnly && raw["protocol"] == audit.ProtocolHook {
			return
		}
		if id == "" && filter.explainLast == nil {
			return
		}
		in, readable := filter.window.contains(raw)
		if !readable {
			undated++
		}
		if !in {
			return
		}
		if id == "" {
			if !recentEventCandidate(raw, filter.blockedOnly) {
				return
			}
			for _, field := range explainEventIDFields[1:] {
				if value := eventFieldString(raw, field); value != "" {
					adjacent, adjacentID, adjacentField, adjacentSeq = raw, value, field, seq
					return
				}
			}
			if recentEventCandidate(raw, true) {
				noIDBlockSeq = seq
			}
			return
		}
		ranks.note(raw, id, seq, filter.blockedOnly)
		if len(ranks) > 8*limit {
			ranks.trim(limit)
		}
	})
	if err != nil {
		return nil, skipped, err
	}
	skipped += undated // a line with no readable time may belong in the window
	prefixSize, err := r.Seek(0, io.SeekCurrent)
	if err != nil {
		return nil, skipped, fmt.Errorf("measure audit log prefix: %w", err)
	}
	prefixChecksum := checksum.Sum(nil)
	picked := ranks.latest(limit)
	chosen := make(map[string]*explainEventCorrelation, len(picked))
	for _, id := range picked {
		chosen[id] = &explainEventCorrelation{
			primaryOnly:  filter.explainLast == nil,
			preferLatest: filter.explainLast != nil,
		}
	}
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return nil, skipped, fmt.Errorf("reread audit log: %w", err)
	}
	checksum.Reset()
	prefix := &io.LimitedReader{R: r, N: prefixSize}
	if _, err := eachAuditLine(io.TeeReader(prefix, checksum), func(raw map[string]any, id string, _ int) {
		corr := chosen[id]
		if corr == nil {
			return
		}
		if in, _ := filter.window.contains(raw); in {
			corr.add(raw, id, sanitizer)
		} else {
			corr.addOutside(raw)
		}
	}); err != nil {
		return nil, skipped, err
	}
	if prefix.N != 0 || !bytes.Equal(prefixChecksum, checksum.Sum(nil)) {
		return nil, skipped, errors.New("the audit log changed while it was being read; run the command again")
	}
	if adjacent != nil && (len(picked) == 0 || adjacentSeq > ranks[picked[0]]) {
		report := buildExplainEventReport(adjacent, adjacentID, adjacentField, sanitizer)
		report = explainEventPromoteDeny(report, explainEventIsBlocking(eventFieldString(adjacent, "event"), explainEventVerdict(adjacent), adjacent))
		*filter.explainLast = explainEventLookup{report: report, found: true, skippedLines: skipped, newerBlockNoID: noIDBlockSeq > adjacentSeq}
		return nil, skipped, nil
	}
	if filter.explainLast != nil && len(picked) == 0 {
		filter.explainLast.newerBlockNoID = noIDBlockSeq > 0
		return nil, skipped, nil
	}

	events := make([]recentEvent, 0, len(picked))
	for _, id := range picked {
		corr := chosen[id]
		report := corr.finish(skipped + corr.outside)
		if filter.explainLast != nil {
			if corr.outside > 0 {
				report.Notes = append(report.Notes, fmt.Sprintf("%d related audit log line(s) outside the requested time window", corr.outside))
			}
			*filter.explainLast = explainEventLookup{report: report, found: true, skippedLines: skipped, newerBlockNoID: noIDBlockSeq > ranks[id]}
			return nil, skipped, nil
		}
		outcome := report.Outcome
		if outcome == "" {
			outcome = explainEventOutcomeUnknown
		}
		events = append(events, recentEvent{
			ID:      sanitizer.field(id),
			Time:    report.Time,
			Outcome: outcome,
			Sent:    explainEventSentWithoutDecision(report),
			Method:  report.Method,
			Target:  report.Target,
			Summary: report.withHTTPNote(explainEventShortReason(report)),
		})
	}
	return events, skipped, nil
}

// Keep timing evidence on its own row. Several requests can share a tunnel ID.
func explainEventHTTPNote(event string, raw map[string]any) string {
	if event == string(audit.EventRequestCanceled) {
		return "request canceled"
	}
	intercept := event == string(audit.EventInterceptHTTP)
	// Fetch records the destination's status on its allowed event.
	if !intercept && event != string(audit.EventForwardHTTP) && event != string(audit.EventAllowed) {
		return ""
	}
	var notes []string
	if status, ok := raw["status_code"].(float64); ok && status >= http.StatusBadRequest && status < 600 && status == float64(int(status)) {
		note := fmt.Sprintf("HTTP %d", int(status))
		if intercept {
			// A local response refusal can follow a successful upstream send.
			note += " (source unknown)"
		}
		notes = append(notes, note)
	}
	if intercept && raw["request_canceled"] == true {
		notes = append(notes, "request canceled")
	}
	return strings.Join(notes, ", ")
}

func (report explainEventReport) withHTTPNote(summary string) string {
	if report.httpNote == "" {
		return summary
	}
	if summary == "" {
		return report.httpNote
	}
	return report.httpNote + " — " + summary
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

var explainEventDLPReasonRe = regexp.MustCompile(`(?i)DLP match: (.+?)(?: \((?:critical|high|medium|low)\))?$`)

// explainEventUnfinishedSummary is the plain answer for a refusal that stopped
// before inspection completed.
const explainEventUnfinishedSummary = "the data being sent could not be fully inspected"

const explainEventGenericSecret = "secret or credential"

// explainEventSecretName names the credential pattern behind a DLP refusal, or
// returns "" when this event is not one.
func explainEventSecretName(report explainEventReport) string {
	if report.unfinished {
		return ""
	}
	switch report.Scanner {
	case scanner.ScannerCoreDLP, scanner.ScannerDLP, scanner.ScannerBodyDLP:
	default:
		return ""
	}
	if report.PatternName != "" {
		return report.PatternName
	}
	if report.secretNames != "" {
		return report.secretNames
	}
	if report.Scanner == scanner.ScannerBodyDLP && explainEventBodyNonSecretReason(report.Reason) {
		return ""
	}
	if m := explainEventDLPReasonRe.FindStringSubmatch(report.Reason); m != nil {
		return m[1]
	}
	return explainEventGenericSecret
}

// explainEventBodyNonSecretReason reports a body_dlp refusal reason whose
// cause is not an enforcing secret (for example an unread upload, warning-only
// note, scan failure, prompt injection, address finding, or high entropy).
func explainEventBodyNonSecretReason(reason string) bool {
	if scanner.IsUnreadBodyReason(reason) {
		return true
	}
	for _, prefix := range []string{
		scanner.RefusalWarningNote,
		scanner.RefusalScanFailedNote,
		"request body contains prompt injection: ",
		"address poisoning detected: ",
		"high entropy request body content",
		"opaque ",
	} {
		if strings.HasPrefix(reason, prefix) {
			return true
		}
	}
	return false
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
	if report.mcpDirection != "" {
		return explainEventMCPBlock(report)
	}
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
	case explainEventOutcomeBlocked:
		if explainEventResponseStopped(report) {
			return "response stopped: " + explainEventFindingReason(report)
		}
		if reason := explainEventResponseRefusalReason(report); reason != "" {
			return "response withheld: " + reason
		}
	case explainEventOutcomeWarned:
	case "":
		if explainEventSentWithoutDecision(report) {
			return "request sent upstream; no final decision recorded"
		}
		if report.inspectedInside {
			return "request recorded inside the connection; no final decision recorded"
		}
		if report.Scanner == explainEventScannerTLSIntercept {
			if report.httpNote != "" {
				return "no final decision recorded"
			}
			return "encrypted connection opened, but no request was recorded inside it; the program may not trust Pipelock's certificate (start it with pipelock exec)"
		}
		if report.Reason != "" {
			return report.Reason
		}
		return "no outcome recorded"
	default:
		return report.Outcome
	}
	return explainEventFindingReason(report)
}

func explainEventFindingReason(report explainEventReport) string {
	if name := explainEventSecretName(report); name != "" {
		if report.mcpDirection == "input" && name == explainEventGenericSecret {
			return "the request may contain a secret"
		}
		return "looks like it contains a secret: " + name
	}
	if report.unfinished {
		return explainEventUnfinishedSummary
	}
	if summary, ok := explainEventQueryDestinationReason(report); ok {
		return summary
	}
	switch report.Scanner {
	case scanner.AuditTaintPolicy:
		// Intercepted requests include the standard detail in parentheses.
		reason, detail := session.TaskApprovalRefusal()
		if report.Reason == reason || report.Reason == reason+" ("+detail+")" ||
			(strings.HasPrefix(report.Reason, reason+" ("+detail+"; ") && strings.HasSuffix(report.Reason, ")")) {
			return "the action was outside the granted task and had no matching task grant"
		}
	case scanner.ScannerSSRFMetadata:
		return "cloud credential service address"
	case scanner.ScannerSSRF, scanner.ScannerCoreSSRF:
		if report.destinationUnverified {
			return "destination could not be verified"
		}
		return "private or internal network address"
	case scanner.ScannerBlocklist:
		return "destination is on the blocklist"
	case scanner.ScannerAllowlist:
		return "destination is not on the allowlist"
	case scanner.ScannerRateLimit:
		if report.Reason == scanner.WebSocketCapacityReason {
			return report.Reason
		}
		return "too many requests in a short time"
	case scanner.ScannerDataBudget:
		if report.mcpDirection == "input" {
			return "data budget exceeded"
		}
	case scanner.ScannerEntropy, scanner.ScannerSubdomainEntropy:
		return "address contains random-looking text"
	}
	if report.Reason != "" {
		return report.Reason
	}
	return "no reason recorded"
}

func explainEventQueryDestinationReason(report explainEventReport) (string, bool) {
	origin, databaseURI, ok := scanner.URLQueryDestinationOrigin(report.Reason)
	if !ok {
		return "", false
	}
	if databaseURI {
		switch report.Scanner {
		case scanner.ScannerSSRFMetadata:
			return origin + "a cloud credential service address", true
		case scanner.ScannerSSRF, scanner.ScannerCoreSSRF:
			return origin + "a restricted destination", true
		default:
			return "", false
		}
	}
	switch report.Scanner {
	case scanner.ScannerSSRFMetadata:
		return origin + ": cloud credential service address", true
	case scanner.ScannerSSRF, scanner.ScannerCoreSSRF:
		if report.destinationUnverified {
			return origin + ": destination could not be verified", true
		}
		return origin + ": restricted destination address", true
	case scanner.ScannerBlocklist:
		return origin + " is on the blocklist", true
	case scanner.ScannerAllowlist:
		return origin + " is not on the allowlist", true
	default:
		return "", false
	}
}

// A response block says what Pipelock withheld. It cannot establish whether
// the action took effect. Keep the cause in the summary for the recent list.
func explainEventMCPBlock(report explainEventReport) string {
	const check = " Check the destination before repeating the action."
	beforeSend := report.mcpDirection == "input" && explainEventMCPPreForward(report.Scanner)
	reason := report.Reason
	if beforeSend && reason != "" {
		reason = explainEventFindingReason(report)
	}
	cause := "."
	if text := strings.TrimSuffix(reason, "."); text != "" {
		cause = ": " + text + "."
	}
	if beforeSend {
		return "Pipelock refused the MCP request before forwarding it" + cause
	}
	if report.mcpDirection == "response" {
		switch report.Scanner {
		case scanner.AuditResponseScan:
			return "Pipelock withheld the MCP reply" + cause + " The action may have taken effect." + check
		case scanner.AuditMCPResponseInspection:
			if report.Reason == "response_timeout" {
				return "Pipelock timed out waiting for the MCP reply. The outcome is unknown." + check
			}
		}
	}
	return "Pipelock blocked MCP traffic" + cause + " The record does not show whether the action took effect." + check
}

// Only include labels that the MCP input path emits before a send. Other
// input records can describe a redirect handler, a failed deferred release or
// a refusal that Pipelock could not classify.
func explainEventMCPPreForward(label string) bool {
	switch label {
	case scanner.AuditMCPToolPolicy, scanner.AuditMCPInputDLP, scanner.AuditMCPInputInjection, scanner.AuditMCPInputInspection,
		scanner.AuditAddressProtection, scanner.AuditMCPSessionBinding, scanner.AuditChainDetection, scanner.AuditSessionAnomaly,
		scanner.AuditToolScanning, scanner.AuditRedaction, scanner.AuditAdaptiveEnforcement, scanner.AuditA2AScan,
		scanner.AuditMCPProtocol, scanner.AuditContract, scanner.AuditMediationEnvelope, scanner.AuditAirlock,
		scanner.AuditRequestPolicy, scanner.AuditFrozenTool, scanner.AuditTaintPolicy, scanner.AuditKillSwitch, scanner.AuditAgentIdentity,
		scanner.AuditMCPHeaderDLP, scanner.AuditMCPHeaderInjection, scanner.AuditMCPHeaderInspection,
		scanner.AuditCrossRequestEntropy, scanner.AuditCrossRequestFragment,
		scanner.AuditCrossRequestFragmentOwnerMismatch, scanner.AuditCrossRequestFragmentCapacity,
		scanner.ScannerDenialOfWallet, scanner.ScannerParser, scanner.ScannerContext, scanner.ScannerDataBudget:
		return true
	}
	return explainEventURLCheck(label)
}

func explainEventIsTunnel(report explainEventReport) bool {
	return report.Event == string(audit.EventTunnelOpen) || report.Event == string(audit.EventWSOpen)
}

// explainEventResponseStopped reports a refusal that can end a response partway,
// such as a stream, so the summary cannot say that all of it was withheld.
func explainEventResponseStopped(report explainEventReport) bool {
	return report.Scanner == scanner.AuditResponseScanError || report.Scanner == scanner.AuditResponseReceiptFailed
}

// The browser-cache check also refuses some requests before sending them, and
// its action records use the same response_incomplete pattern for both.
func explainEventResponseRefusalReason(report explainEventReport) string {
	switch {
	case report.Scanner == scanner.AuditA2AResponse:
		return explainEventFindingReason(report)
	case report.Event != string(audit.EventBlocked) || report.Scanner != "browser_cache":
		return ""
	case report.Reason == string(blockreason.ResponseIncomplete):
		return "upstream response was incomplete"
	case report.Reason == scanner.UnboundPartialResponseReason, report.Reason == scanner.UnboundNotModifiedResponseReason:
		return report.Reason
	default:
		return ""
	}
}

// explainEventPlainSummary is the short answer at the top of the report.
func explainEventPlainSummary(report explainEventReport) string {
	if report.hook {
		return fmt.Sprintf("Pipelock refused a tool call (%s). Reason: %s.", report.Target, explainEventShortReason(report))
	}
	if report.mcpDirection != "" {
		return explainEventMCPBlock(report)
	}
	where := report.Target
	if where == "" {
		where = "an unrecorded destination"
	}
	switch report.Outcome {
	case explainEventOutcomeBlocked:
		if explainEventResponseStopped(report) {
			return fmt.Sprintf("Pipelock stopped a response from %s: %s. Part of it may already have reached the client.", where, explainEventFindingReason(report))
		}
		if reason := explainEventResponseRefusalReason(report); reason != "" {
			return fmt.Sprintf("Pipelock withheld a response from %s: %s.", where, reason)
		}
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
	// Only a request_id lookup reads every line of the request. A match on an
	// action or event id describes one line and cannot rule out an earlier send.
	if report.MatchedField != explainEventIDRequest || report.mcpDirection != "" {
		return false
	}
	if report.Event != string(audit.EventBlocked) || report.mayHaveSent ||
		strings.Contains(strings.ToLower(report.Reason), "redirect") {
		return false
	}
	if !strings.Contains(report.Target, "://") && report.Method != http.MethodConnect {
		return false
	}
	if report.Scanner == scanner.ScannerBodyDLP {
		// HTTP bodies are held and scanned whole before anything is forwarded.
		return strings.HasPrefix(report.Target, "http") && strings.HasPrefix(report.Reason, explainEventBodySecretPrefix)
	}
	return explainEventURLCheck(report.Scanner)
}

func explainEventURLCheck(label string) bool {
	switch label {
	case scanner.ScannerCoreDLP, scanner.ScannerDLP, scanner.ScannerSSRF, scanner.ScannerSSRFMetadata, scanner.ScannerCoreSSRF,
		scanner.ScannerAllowlist, scanner.ScannerBlocklist, scanner.ScannerRateLimit, scanner.ScannerEntropy,
		scanner.ScannerSubdomainEntropy, scanner.ScannerPathTraversal, scanner.ScannerCRLF, scanner.ScannerScheme, scanner.ScannerLength:
		return true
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
	window      eventWindow
	blockedOnly bool
	jsonOutput  bool
	allowedOff  bool
	note        string
	sanitizer   explainEventSanitizer
}

func runRecentEvents(cmd *cobra.Command, opts recentEventsOptions) error {
	events, skipped, err := readRecentEvents(opts.logPath, opts.limit, recentFilter{window: opts.window, blockedOnly: opts.blockedOnly}, opts.sanitizer)
	if err != nil {
		return cliutil.ExitCodeError(cliutil.ExitConfig, err)
	}
	report := recentEventsReport{
		ConfigFile: opts.configLabel, AuditLog: opts.logPath, Version: cliutil.Version,
		BlockedOnly: opts.blockedOnly, Events: events, SkippedLines: skipped, AllowedNotLogged: opts.allowedOff, Note: opts.note,
	}
	if !opts.window.since.IsZero() {
		report.Since = opts.window.since.Format(time.RFC3339Nano)
	}
	if !opts.window.until.IsZero() {
		report.Until = opts.window.until.Format(time.RFC3339Nano)
	}
	report.window = opts.window
	if opts.jsonOutput {
		enc := json.NewEncoder(cmd.OutOrStdout())
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return fmt.Errorf("encode recent events JSON: %w", err)
		}
		return nil
	}
	// A config read from stdin cannot be read again by a pasted command, so
	// those hints name the audit log instead.
	stdinConfig := opts.configPath == "-"
	configArg := ""
	if opts.configPath != "" && !stdinConfig {
		configArg = " --config " + cliutil.QuoteCommandArg(opts.configPath, runtime.GOOS)
	}
	lookupArg := configArg
	if opts.discovered {
		lookupArg = ""
	}
	if opts.explicitLog || stdinConfig {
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
		what = "Recent blocks"
	}
	if report.window.set() {
		what = strings.TrimPrefix(what, "Recent ") + " " + report.window.String()
		what = strings.ToUpper(what[:1]) + what[1:]
	}
	if len(report.Events) == 0 {
		found := "none recorded"
		if report.SkippedLines > 0 {
			// The unreadable lines may be the requests, so this is not an empty log.
			found = "unknown; nothing readable"
		}
		_, _ = fmt.Fprintf(w, "%s: %s in %s\n", what, found, terminalDisplay(report.AuditLog))
		switch {
		case report.BlockedOnly, report.window.set():
		case report.AllowedNotLogged:
			_, _ = fmt.Fprintln(w, "This config does not record allowed requests, so the list cannot show them.")
		default:
			_, _ = fmt.Fprintln(w, "If your agent has already made web requests, do not assume Pipelock checked them.")
			_, _ = fmt.Fprintf(w, "To send a program's traffic through it:  pipelock exec%s -- YOUR-AGENT\n", configArg)
		}
	} else {
		_, _ = fmt.Fprintf(w, "%s, latest activity first (local time):\n\n", what)
		for _, ev := range report.Events {
			_, _ = fmt.Fprintf(w, "  %s  %-8s %s\n", terminalDisplay(recentEventTime(ev.Time)), terminalDisplay(recentEventLabel(ev)),
				terminalDisplay(recentEventRequest(ev)))
			_, _ = fmt.Fprintf(w, "    why: %s\n    id:  %s\n", terminalDisplay(ev.Summary), terminalDisplay(ev.ID))
		}
		_, _ = fmt.Fprintf(w, "\nExplain one:        pipelock explain event ID%s\n", lookupArg)
		if !report.BlockedOnly {
			_, _ = fmt.Fprintf(w, "Only blocks:        pipelock explain event --blocked%s\n", lookupArg)
			_, _ = fmt.Fprintf(w, "Latest block:       pipelock explain event --blocked --last%s\n", lookupArg)
		} else {
			_, _ = fmt.Fprintf(w, "Latest block:       pipelock explain event --blocked --last%s\n", lookupArg)
		}
		if report.AllowedNotLogged {
			_, _ = fmt.Fprintln(w, "This config does not record allowed requests.")
		}
		_, _ = fmt.Fprintln(w, "This list covers web requests that went through Pipelock, MCP events with a request ID and tool calls a hook refused. Other tool calls are not listed.")
	}
	if report.Note != "" {
		_, _ = fmt.Fprintf(w, "note: %s\n", terminalDisplay(report.Note))
	}
	if report.SkippedLines > 0 {
		_, _ = fmt.Fprintf(w, "note: %d malformed audit log line(s) skipped\n", report.SkippedLines)
	}
}
