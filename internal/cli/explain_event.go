// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/evidence/receiptinput"

	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/destination"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

const (
	explainEventIDRequest = "request_id"
	explainEventIDEvent   = "event_id"
	explainEventIDGeneric = "id"

	explainEventOutcomeAllowed  = "allowed"
	explainEventOutcomeBlocked  = "blocked"
	explainEventOutcomeWarned   = "warned"
	explainEventOutcomeModified = "modified"
	explainEventOutcomePartial  = "partial"
	explainEventRedacted        = "[redacted]"
	explainEventRedactedURL     = "[redacted-url]"
	explainEventRedactedValue   = "[redacted-value]"

	// explainEventScannerTLSIntercept labels the line written when Pipelock
	// starts reading an encrypted connection. It is not a finding.
	explainEventScannerTLSIntercept = "tls_intercept"

	// explainEventOutcomeUnknown labels an event whose recorded outcome is
	// empty in the correlated-event summary list.
	explainEventOutcomeUnknown = "unknown"

	// explainEventUnknownOutcomeNote is the single-event note for an empty
	// verdict. Correlation drops it when that event is selected as the block.
	explainEventUnknownOutcomeNote = "recorded outcome is unknown; fields shown are the available audit evidence"

	// explainEventMaxCorrelated bounds how many correlated events a report
	// lists before non-blocking lines are omitted. Counts cover every match.
	// A blocking event past the bound is still listed.
	explainEventMaxCorrelated = 50

	// explainEventMaxCorrelatedBlocks bounds how many blocking events are
	// listed in total. Every inner request of one intercepted tunnel shares the
	// tunnel's request id, so a long tunnel under a standing denial can log
	// thousands of blocks under one id. The first block is always listed.
	explainEventMaxCorrelatedBlocks = 200
)

var (
	explainEventAuthorizationAssignmentRe = regexp.MustCompile(`(?i)\bauthorization\b\s*[:=]\s*(?:bearer\s+)?[^,\s;&]+`)
	explainEventBearerValueRe             = regexp.MustCompile(`(?i)\bbearer\s+[^,\s;&]+`)
	explainEventSecretAssignmentRe        = regexp.MustCompile(`(?i)\b(?:token|access_token|api_key|apikey|secret|password|passwd|client_secret)\b\s*[:=]\s*[^,\s;&]+`)
)

// resolveInspectionConfig is a seam so tests never read the developer's own
// saved config.
var resolveInspectionConfig = cliutil.ResolveConfigForInspection

type explainEventReport struct {
	ID              string   `json:"id"`
	MatchedField    string   `json:"matched_field"`
	ConfigFile      string   `json:"config_file"`
	AuditLog        string   `json:"audit_log"`
	Version         string   `json:"version"`
	Time            string   `json:"time,omitempty"`
	Event           string   `json:"event,omitempty"`
	Outcome         string   `json:"outcome,omitempty"`
	Method          string   `json:"method,omitempty"`
	Target          string   `json:"target,omitempty"`
	TargetView      string   `json:"target_view,omitempty"`
	MatchView       string   `json:"match_view,omitempty"`
	Scanner         string   `json:"scanner,omitempty"`
	Layer           string   `json:"layer,omitempty"`
	PatternName     string   `json:"pattern_name,omitempty"`
	Reason          string   `json:"reason,omitempty"`
	StatusCode      string   `json:"status_code,omitempty"`
	RemediationHint string   `json:"remediation_hint,omitempty"`
	Notes           []string `json:"notes,omitempty"`

	// Summary is the plain-language answer. NotSent is set only when the
	// record shows the request was refused before it went to its destination.
	Summary      string             `json:"summary,omitempty"`
	NotSent      bool               `json:"not_sent,omitempty"`
	SavedReceipt *savedEventReceipt `json:"saved_receipt,omitempty"`

	// actionID and requestID link the reported event to its signed record.
	actionID     string
	requestID    string
	mcpTransport string

	// Only the proxy's route fields identify which side it blocked. Older
	// MCP events without a direction must not look like request refusals.
	mcpDirection string

	// secretNames are the pattern names a body refusal's reason starts with,
	// set only when this config knows every one of them.
	secretNames string

	// hook is set for a tool call an agent hook refused. No request passed
	// through Pipelock, and hooks sign nothing.
	hook bool

	// unfinished is set when a body or DLP refusal is recorded as an
	// infrastructure error: inspection stopped and no finding was recorded.
	unfinished bool

	// An infrastructure failure gives no verified address classification.
	destinationUnverified bool

	// inspectedInside is set when requests inside an encrypted connection were
	// inspected. mayHaveSent is set when another event under the same id shows
	// traffic reached a destination or a redirect was followed.
	inspectedInside bool
	mayHaveSent     bool
	interceptSent   bool
	httpNote        string

	// Correlation fields are set only when more than one audit event carries
	// the requested request_id. A single-event report omits all of them.
	CorrelatedEvents    []explainEventCorrelatedEvent `json:"correlated_events,omitempty"`
	CorrelatedTotal     int                           `json:"correlated_total,omitempty"`
	CorrelatedBlocked   int                           `json:"correlated_blocked,omitempty"`
	CorrelatedTruncated bool                          `json:"correlated_truncated,omitempty"`
	MultipleBlocks      bool                          `json:"multiple_blocks,omitempty"`
}

// explainEventCorrelatedEvent summarizes one audit event that shares the
// requested request_id. Sequence is the 1-based position among those events in
// log order. RemediationHint is carried for blocked events only.
type explainEventCorrelatedEvent struct {
	Sequence        int    `json:"sequence"`
	Time            string `json:"time,omitempty"`
	Event           string `json:"event,omitempty"`
	Outcome         string `json:"outcome"`
	Scanner         string `json:"scanner,omitempty"`
	Reason          string `json:"reason,omitempty"`
	RemediationHint string `json:"remediation_hint,omitempty"`
	Primary         bool   `json:"primary,omitempty"`
}

type explainEventLookup struct {
	report       explainEventReport
	found        bool
	skippedLines int
	// newerBlockNoID is set by --last when a block after the selected event has
	// no ID. Without it, an older block would be presented as the latest one.
	newerBlockNoID bool
}

func explainEventCmd() *cobra.Command {
	var configFile string
	var auditLog string
	var jsonOutput bool
	var blockedOnly bool
	var lastEvent bool
	var limit int
	var receiptOut string
	var since, until string

	cmd := &cobra.Command{
		Use:   "event [id]",
		Short: "Show what Pipelock recently did, or explain one event by id",
		Long: fmt.Sprintf(`Without an id, list the requests in the audit log with the latest activity,
latest first, with each one's result, reason and id. Add --blocked to list the
latest blocks, including withheld replies. Add --last to immediately explain
the latest matching request (combine with --blocked, --since, --until, or
--save-receipt). Add --since and --until when you know roughly when something
happened. The list also has tool calls that a Claude Code or Cursor hook
refused. Hooks do not record the calls they allow.

With an id, look up that past decision event in a Pipelock JSON audit log and explain
the operator-facing reason. The lookup matches request_id first, then event_id,
id, action_id, and defer_id for adjacent JSONL event streams. When no exact match
exists, a unique prefix of at least 8 characters for req-/act_/evt_/def_ IDs (or 6
characters otherwise) resolves the event; ambiguous prefixes fail closed and
list matching candidates. For blocks, the report uses the recorded remediation
hint when available. Missing hints and obsolete MCP response retry advice use
the current guidance from pipelock explain.

When several events share one request_id, the report describes the first block
or, if none blocked, the first warning. If neither exists, it selects a request
with upstream timing only if the first event is a tunnel or TLS interception
event. Otherwise it describes the first event. The list of related events keeps
the first block and at most %d blocking events in total. It also states how many
later blocks were left off.
Malformed lines anywhere in the log are counted in the report; they may belong
to the requested event.

The audit log is not signed. --save-receipt writes the signed record of that one
decision to a new file, after checking its signature, and prints the command
anyone with Pipelock can use to check the file offline. Tool calls refused by a
hook have no signed record to save.

Without --config, the saved Pipelock config is used when there is one.`, explainEventMaxCorrelatedBlocks),
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 1 && lastEvent {
				return errors.New("--last cannot be combined with an event id")
			}
			if lastEvent && cmd.Flags().Changed("limit") {
				return errors.New("--last cannot be combined with --limit")
			}
			if len(args) == 1 && (cmd.Flags().Changed("blocked") || cmd.Flags().Changed("limit") || cmd.Flags().Changed("since") || cmd.Flags().Changed("until")) {
				return errors.New("--blocked, --limit, --since and --until list recent requests; leave out the id to use them")
			}
			window, err := parseEventWindow(since, until, time.Now())
			if err != nil {
				return err
			}
			if len(args) == 0 && !lastEvent && receiptOut != "" {
				return errors.New("--save-receipt needs the id of one event or --last; run 'pipelock explain event' to list ids")
			}
			if limit < 1 || limit > recentEventsMaxLimit {
				return fmt.Errorf("--limit must be between 1 and %d", recentEventsMaxLimit)
			}
			var redactionNote string
			resolved, err := resolveInspectionConfig(configFile)
			var cfg *config.Config
			var cfgLabel string
			if err == nil {
				cfg, cfgLabel, err = explainLoadLookupConfig(resolved)
				err = cliutil.DiscoveredConfigError(configFile, resolved, err)
			}
			if err != nil {
				if configFile != "" || auditLog == "" || receiptOut != "" {
					return cliutil.ExitCodeError(cliutil.ExitConfig, err)
				}
				// The user named the log, so a saved config supplies only extra
				// redaction rules. Continue, and say those are missing.
				// Config parse errors can quote values from the YAML. Keep them
				// out of the report, which the operator may share.
				redactionNote = "the saved config could not be used; only the built-in redaction rules were applied to this log"
				resolved = ""
				if cfg, cfgLabel, err = explainLoadConfig(""); err != nil {
					return cliutil.ExitCodeError(cliutil.ExitConfig, err)
				}
			}
			logPath, err := resolveExplainEventLogPath(cfg, auditLog, resolved != "")
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}

			sanitizer, err := newExplainEventSanitizer(cfg)
			if err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			if len(args) == 0 && !lastEvent {
				return runRecentEvents(cmd, recentEventsOptions{
					logPath: logPath, explicitLog: auditLog != "", configLabel: cfgLabel, configPath: resolved, discovered: configFile == "",
					limit: limit, window: window, blockedOnly: blockedOnly, jsonOutput: jsonOutput, allowedOff: !cfg.Logging.IncludeAllowed, note: redactionNote, sanitizer: sanitizer,
				})
			}
			var lookup explainEventLookup
			if lastEvent {
				_, skipped, recentErr := readRecentEvents(logPath, 1, recentFilter{window: window, blockedOnly: blockedOnly, explainLast: &lookup}, sanitizer)
				if recentErr != nil {
					return cliutil.ExitCodeError(cliutil.ExitConfig, recentErr)
				}
				if !lookup.found {
					err := noMatchingLastEventError(logPath, blockedOnly, window, skipped)
					if lookup.newerBlockNoID {
						err = fmt.Errorf("%w; the log has a block with no ID, which this command cannot explain", err)
					}
					return cliutil.ExitCodeError(cliutil.ExitConfig, err)
				}
			} else {
				lookup, err = lookupExplainEvent(logPath, args[0], sanitizer)
				if err != nil {
					return cliutil.ExitCodeError(cliutil.ExitConfig, err)
				}
				if !lookup.found {
					return cliutil.ExitCodeError(cliutil.ExitConfig, fmt.Errorf("audit event %q not found in %s", sanitizer.field(args[0]), logPath))
				}
			}
			report := lookup.report
			report.ConfigFile = cfgLabel
			report.AuditLog = logPath
			report.Version = cliutil.Version
			if lookup.skippedLines > 0 {
				report.Notes = append(report.Notes, fmt.Sprintf("%d malformed audit log line(s) skipped", lookup.skippedLines))
			}
			if lookup.newerBlockNoID {
				report.Notes = append(report.Notes, "a later block in this log has no ID, so this command cannot explain it; this is the latest event that has one")
			}
			if redactionNote != "" {
				report.Notes = append(report.Notes, redactionNote)
			}
			report.Summary = report.withHTTPNote(explainEventPlainSummary(report))
			report.NotSent = lookup.skippedLines == 0 && explainEventNotSent(report)
			if receiptOut != "" {
				report.SavedReceipt, err = saveEventReceipt(cfg, report, receiptOut)
				if err != nil {
					return cliutil.ExitCodeError(cliutil.ExitConfig, err)
				}
			}

			if jsonOutput {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				if err := enc.Encode(report); err != nil {
					return fmt.Errorf("encode explain event report JSON: %w", err)
				}
				return nil
			}
			printExplainEventReport(cmd.OutOrStdout(), report)
			return nil
		},
	}
	cmd.Flags().StringVarP(&configFile, "config", "c", "", "config file path (default: the saved config, else built-in defaults)")
	cmd.Flags().BoolVar(&blockedOnly, "blocked", false, "list recent blocks, including withheld replies (or with --last, explain the latest block)")
	cmd.Flags().BoolVar(&lastEvent, "last", false, "explain the latest matching event instead of listing recent requests")
	cmd.Flags().IntVar(&limit, "limit", recentEventsDefaultLimit, "how many recent requests to list")
	cmd.Flags().StringVar(&since, "since", "", "list only what happened after this time: 2h, 14:30, 2026-03-01 or \"2026-03-01 14:30\" (local time)")
	cmd.Flags().StringVar(&until, "until", "", "list only what happened before this time (same forms as --since)")
	cmd.Flags().StringVar(&receiptOut, "save-receipt", "", "write this event's signed record to a new file (not for hook refusals, which are unsigned)")
	cmd.Flags().StringVar(&auditLog, "log", "", "audit JSONL log path (default: logging.file from config when output is file or both)")
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "output report as JSON")
	return cmd
}

// explainLoadLookupConfig loads and fully validates the config except for its
// license, which on a shared install the person looking up an event often
// cannot read. Validation matters here: the redaction rules come from this
// config, and an invalid detector setting could let a secret through.
func explainLoadLookupConfig(path string) (*config.Config, string, error) {
	if path == "" {
		return explainLoadConfig("")
	}
	cfg, err := config.LoadForAuditLookup(path)
	if err != nil {
		return nil, "", fmt.Errorf("config load error: %w", err)
	}
	return cfg, path, nil
}

func resolveExplainEventLogPath(cfg *config.Config, auditLog string, configGiven bool) (string, error) {
	if strings.TrimSpace(auditLog) != "" {
		return filepath.Clean(auditLog), nil
	}
	if cfg.Logging.File != "" && (cfg.Logging.Output == config.OutputFile || cfg.Logging.Output == config.OutputBoth) {
		return filepath.Clean(cfg.Logging.File), nil
	}
	if !configGiven {
		// Built-in defaults never name an audit file, so the lookup needs the
		// config the proxy runs with. The proxy startup banner prints it.
		return "", errors.New("audit log path required: pass --config with the config file the proxy runs with, or --log with its audit log")
	}
	return "", errors.New("audit log path required: pass --log or set logging.output to file/both with logging.file")
}

func lookupExplainEvent(path, id string, sanitizer explainEventSanitizer) (explainEventLookup, error) {
	// Audit paths may be bare names relative to the working directory. The
	// receipt input guard still requires an explicit evidence directory.
	resolvedPath, err := filepath.Abs(path)
	if err != nil {
		return explainEventLookup{}, fmt.Errorf("resolve audit log path: %w", err)
	}
	if err := receiptinput.Refuse(resolvedPath, "explain event", "the audit event reader"); err != nil {
		if errors.Is(err, receiptinput.ErrUnsupported) {
			return explainEventLookup{}, err
		}
		return explainEventLookup{}, fmt.Errorf("open audit log: %w", err)
	}
	f, err := os.Open(filepath.Clean(resolvedPath))
	if err != nil {
		return explainEventLookup{}, fmt.Errorf("open audit log %s: %w", resolvedPath, err)
	}
	defer func() {
		_ = f.Close()
	}()
	return scanExplainEventWithSanitizer(f, strings.TrimSpace(id), sanitizer)
}

func scanExplainEvent(r io.Reader, id string) (explainEventLookup, error) {
	sanitizer, err := newExplainEventSanitizer(nil)
	if err != nil {
		return explainEventLookup{}, err
	}
	return scanExplainEventWithSanitizer(r, id, sanitizer)
}

func noMatchingLastEventError(logPath string, blockedOnly bool, window eventWindow, skipped int) error {
	what := "event"
	if blockedOnly {
		what = "blocked event"
	}
	where := logPath
	if window.set() {
		where = fmt.Sprintf("%s (%s)", logPath, window.String())
	}
	if skipped > 0 {
		return fmt.Errorf("no readable %s with an ID found in %s (%d malformed or undated audit log line(s) skipped)", what, where, skipped)
	}
	return fmt.Errorf("no %s with an ID found in %s", what, where)
}

const (
	explainEventMinPrefixLen       = 6
	explainEventMinTypedPrefixLen  = 8
	explainEventMaxAmbiguousListed = 5
)

func explainEventPrefixEligible(id string) bool {
	length := utf8.RuneCountInString(id)
	for _, typed := range []string{"req-", "act_", "evt_", "def_"} {
		if strings.HasPrefix(id, typed) {
			return length >= explainEventMinTypedPrefixLen
		}
	}
	return length >= explainEventMinPrefixLen
}

type explainEventPrefixTracker struct {
	query      string
	candidates []string
	more       bool
	corr       explainEventCorrelation
	fallback   explainEventReport
}

func (p *explainEventPrefixTracker) observe(raw map[string]any, sanitizer explainEventSanitizer) {
	for _, field := range explainEventIDFields {
		value := eventFieldString(raw, field)
		if !strings.HasPrefix(value, p.query) {
			continue
		}
		if !slices.Contains(p.candidates, value) {
			if len(p.candidates) == explainEventMaxAmbiguousListed {
				p.more = true
			} else {
				p.candidates = append(p.candidates, value)
			}
		}
		if len(p.candidates) != 1 {
			continue
		}
		if field == explainEventIDRequest {
			p.corr.add(raw, value, sanitizer)
		} else if p.corr.total == 0 && p.fallback.MatchedField == "" {
			p.fallback = buildExplainEventReport(raw, value, field, sanitizer)
		}
	}
}

func (p *explainEventPrefixTracker) ambiguousError(sanitizer explainEventSanitizer) error {
	candidates := make([]string, 0, len(p.candidates))
	for _, value := range p.candidates {
		candidates = append(candidates, sanitizer.field(value))
	}
	extra := ""
	if p.more {
		extra = " (additional matches omitted)"
	}
	return fmt.Errorf("ambiguous event id prefix %q matches multiple IDs: %s%s; provide a longer prefix or full id",
		sanitizer.field(p.query), strings.Join(candidates, ", "), extra)
}

var explainEventIDFields = [...]string{explainEventIDRequest, explainEventIDEvent, explainEventIDGeneric, "action_id", "defer_id"}

func scanExplainEventWithSanitizer(r io.Reader, id string, sanitizer explainEventSanitizer) (explainEventLookup, error) {
	var out explainEventLookup
	if id == "" {
		return out, errors.New("event id cannot be empty")
	}

	const maxAuditLineBytes = 1 << 20
	br := bufio.NewReaderSize(r, 64*1024)
	var (
		corr          explainEventCorrelation
		fallback      explainEventReport
		fallbackFound bool
		skipped       int
		prefix        = explainEventPrefixTracker{query: id}
		tryPrefix     = explainEventPrefixEligible(id)
	)
	for {
		lineBytes, tooLong, err := readExplainEventAuditLine(br, maxAuditLineBytes)
		if tooLong && err == nil {
			return out, fmt.Errorf("explain event cannot inspect an oversized line; for receipt evidence use 'pipelock verify-receipt <path>': %w", bufio.ErrTooLong)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				switch {
				case corr.total > 0:
					out.report = corr.finish(skipped)
					out.found = true
					out.skippedLines = skipped
				case fallbackFound:
					out.report = fallback
					out.found = true
					out.skippedLines = skipped
				case len(prefix.candidates) > 1:
					return out, prefix.ambiguousError(sanitizer)
				case len(prefix.candidates) == 1:
					if skipped > 0 {
						return out, fmt.Errorf("cannot verify event id prefix %q against %d unreadable audit log line(s); provide the full id", sanitizer.field(id), skipped)
					}
					out.report = prefix.fallback
					if prefix.corr.total > 0 {
						out.report = prefix.corr.finish(skipped)
					}
					out.report.Notes = append(out.report.Notes, fmt.Sprintf("matched %s by unique prefix %q", out.report.MatchedField, sanitizer.field(id)))
					out.found = true
					out.skippedLines = skipped
				default:
					out.skippedLines = skipped
				}
				return out, nil
			}
			return out, fmt.Errorf("scan audit log: %w", err)
		}
		if err := receiptinput.RefusePayload(lineBytes, "explain event", "the audit event reader"); err != nil {
			return out, err
		}
		line := strings.TrimSpace(string(lineBytes))
		if line == "" {
			continue
		}
		var raw map[string]any
		if err := json.Unmarshal([]byte(line), &raw); err != nil {
			skipped++
			continue
		}
		reqID := eventFieldString(raw, explainEventIDRequest)
		if reqID == id {
			corr.add(raw, id, sanitizer)
			continue
		}
		if fallbackFound {
			continue
		}
		matchedField := matchedExplainEventFallbackID(raw, id)
		if matchedField != "" {
			fallback = buildExplainEventReport(raw, id, matchedField, sanitizer)
			fallbackFound = true
			continue
		}
		if tryPrefix && corr.total == 0 {
			prefix.observe(raw, sanitizer)
		}
	}
}

// explainEventCorrelation accumulates every audit event that carries the
// requested request_id. A request can produce several events (an anomaly, a
// block, a transport record), so the report must not stop at the first one.
//
// The primary event is the first blocking event in log order, or the first
// event when none blocked. Log order is the only ordering the audit log
// guarantees (timestamps can tie or be absent), and the first block is the
// decision that ended the request. Later blocks within the listing cap are
// summarized with their own remediation. Blocks past that cap stay in the
// counts and in an omission note.
type explainEventCorrelation struct {
	primaryOnly  bool
	preferLatest bool
	total        int
	blocked      int
	unknown      int

	first             explainEventReport
	block             explainEventReport
	blockSummary      explainEventCorrelatedEvent
	lastBlockEventPos int // 1-indexed position of the last blocking entry in events

	events        []explainEventCorrelatedEvent
	truncated     bool
	omittedBlocks int

	inspectedInside        bool
	mayHaveSent            bool
	sawRequestCancellation bool

	// A list limited to a time window describes only the lines inside it.
	// outside counts this request's other lines, and openedOutside is set when
	// one of them opened an encrypted connection.
	outside       int
	openedOutside bool

	// warned is the first flagged event and delivered the first intercepted
	// request that reached its destination. Either describes the request better
	// than an opening line does, so a finding is never hidden behind an allow.
	warned, delivered               *explainEventReport
	warnedSummary, deliveredSummary explainEventCorrelatedEvent
}

// addOutside notes a line of this request that is outside the listed window. It
// never supplies the result, but it can rule out a claim that nothing was sent.
func (c *explainEventCorrelation) addOutside(raw map[string]any) {
	c.outside++
	c.mayHaveSent = true
	c.openedOutside = c.openedOutside || eventFieldString(raw, "event") == string(audit.EventTunnelOpen)
}

func (c *explainEventCorrelation) add(raw map[string]any, id string, sanitizer explainEventSanitizer) {
	c.total++
	seq := c.total
	eventName := eventFieldString(raw, "event")
	// The audit producer writes a nonnegative JSON number only when it
	// observed an upstream write or response. Zero milliseconds is valid.
	upstreamMS, hasUpstreamTiming := raw["upstream_ms"].(float64)
	interceptSent := eventName == string(audit.EventInterceptHTTP) && hasUpstreamTiming && upstreamMS >= 0
	switch eventName {
	case string(audit.EventInterceptHTTP):
		// Without upstream timing, the opener may remain primary. Describe
		// the first inner request separately without changing its verdict.
		if !c.inspectedInside && !interceptSent && (c.first.Event == string(audit.EventTunnelOpen) ||
			(c.first.Event == string(audit.EventAnomaly) && c.first.Scanner == explainEventScannerTLSIntercept)) {
			if note := explainEventHTTPNote(eventName, raw); note != "" {
				c.first.httpNote = "First request inside the connection: " + note
			}
		}
		c.inspectedInside = true
		// An invalid field is not proof either way. Only use it to
		// suppress an assertion that nothing was sent.
		_, timingPresent := raw["upstream_ms"]
		c.mayHaveSent = c.mayHaveSent || timingPresent
	case string(audit.EventRequestCanceled):
		c.sawRequestCancellation = true
	case string(audit.EventRedirect), string(audit.EventAllowed), string(audit.EventForwardHTTP), string(audit.EventWSOpen), string(audit.EventResponseScan):
		c.mayHaveSent = true
	}
	isBlock := explainEventIsBlocking(eventName, explainEventVerdict(raw), raw)
	keepBlock := false
	if isBlock {
		c.blocked++
		keepBlock = c.blocked == 1 || c.preferLatest
	} else if explainEventOutcome(eventName, explainEventVerdict(raw), raw) == "" {
		c.unknown++
	}
	// Non-blocking lines past the display bound are omitted. Blocking lines
	// stay until explainEventMaxCorrelatedBlocks, and the primary block is
	// always kept. Past that cap a later block is counted and left off the
	// listing (while preferLatest still updates the reported primary block).
	// Flagged lines stay visible too so a finding never turns into an allow.
	outcome := explainEventOutcome(eventName, explainEventVerdict(raw), raw)
	keepWarn := outcome == explainEventOutcomeWarned && (c.warned == nil || c.preferLatest)
	keepDelivered := interceptSent && (c.delivered == nil || c.preferLatest)
	if c.primaryOnly && seq != 1 && !keepBlock && !keepWarn && !keepDelivered {
		return
	}
	appendToEvents := !c.primaryOnly
	if len(c.events) >= explainEventMaxCorrelated {
		if !isBlock {
			if !keepWarn && !keepDelivered {
				c.truncated = true
				return
			}
			// Keep the display list bounded when preferLatest refreshes an
			// already-captured warning or delivery; finish() appends primary.
			if c.preferLatest && ((keepWarn && c.warned != nil) || (keepDelivered && c.delivered != nil)) {
				c.truncated = true
				appendToEvents = false
			}
		} else if c.blocked > explainEventMaxCorrelatedBlocks {
			c.truncated = true
			c.omittedBlocks++
			if !c.preferLatest {
				return
			}
			appendToEvents = false
		}
	}

	report := buildExplainEventReport(raw, id, explainEventIDRequest, sanitizer)
	report.interceptSent = interceptSent
	summary := explainEventCorrelatedEvent{
		Sequence: seq,
		Time:     report.Time,
		Event:    report.Event,
		Outcome:  report.Outcome,
		Scanner:  report.Scanner,
		Reason:   report.Reason,
	}
	if summary.Outcome == "" {
		if isBlock {
			summary.Outcome = explainEventOutcomeBlocked
		} else {
			summary.Outcome = explainEventOutcomeUnknown
		}
	}
	if isBlock {
		summary.RemediationHint = report.RemediationHint
	}
	if seq == 1 {
		c.first = report
	}
	if keepWarn {
		c.warned, c.warnedSummary = &report, summary
	}
	if keepDelivered {
		c.delivered, c.deliveredSummary = &report, summary
	}
	if keepBlock {
		c.block = report
		c.blockSummary = summary
	}
	if appendToEvents {
		c.events = append(c.events, summary)
		if isBlock {
			c.lastBlockEventPos = len(c.events)
		}
	}
}

// explainEventPromoteDeny labels a blocking deny event that recorded no
// verdict (kill_switch_deny and the other deny names) as blocked.
func explainEventPromoteDeny(report explainEventReport, blocking bool) explainEventReport {
	if blocking && report.Outcome == "" {
		report.Outcome = explainEventOutcomeBlocked
		report.Notes = withoutExplainEventUnknownOutcome(report.Notes)
	}
	return report
}

// finish selects the primary event. Only a lone input refusal in a readable
// log can support a claim about what happened before forwarding.
func (c *explainEventCorrelation) finish(skipped int) explainEventReport {
	if c.total == 1 {
		// A lone deny event such as kill_switch_deny carries no action
		// field. It is the same denial as when it shares a request id, so
		// it gets the same verdict.
		report := explainEventPromoteDeny(c.first, c.blocked > 0)
		report.inspectedInside, report.mayHaveSent = c.inspectedInside, c.mayHaveSent
		if skipped > 0 && report.mcpDirection == "input" {
			report.mcpDirection = explainEventOutcomeUnknown
		}
		return report
	}
	report := c.first
	primarySeq := 1
	var primary explainEventCorrelatedEvent
	switch {
	case c.blocked > 0:
		report = explainEventPromoteDeny(c.block, true)
		primary = c.blockSummary
	case c.warned != nil:
		report, primary = *c.warned, c.warnedSummary
	case c.delivered != nil && (c.openedOutside || explainEventIsTunnel(c.first) || c.first.Scanner == explainEventScannerTLSIntercept):
		report, primary = *c.delivered, c.deliveredSummary
	}
	// Without timing, a cancellation can describe the handshake or an inner
	// request. Report it without attributing it to either phase.
	if c.sawRequestCancellation && !c.inspectedInside && report.Event == string(audit.EventAnomaly) && report.Scanner == explainEventScannerTLSIntercept {
		report.httpNote = "request canceled"
	}
	report.inspectedInside, report.mayHaveSent = c.inspectedInside, c.mayHaveSent
	// An input refusal on a shared ID cannot rule out earlier work.
	if report.mcpDirection == "input" {
		report.mcpDirection = explainEventOutcomeUnknown
	}
	if c.primaryOnly {
		return report
	}
	if primary.Sequence > 0 {
		primarySeq = primary.Sequence
	}
	events := append([]explainEventCorrelatedEvent(nil), c.events...)
	marked := false
	for i := range events {
		if events[i].Sequence == primarySeq {
			events[i].Primary = true
			marked = true
		}
	}
	if !marked {
		// The primary event fell past the listing bound. It stays listed so
		// the reported event can always be found in the list without exceeding
		// the cap when preferLatest refreshes a capped stream.
		primary.Primary = true
		switch {
		case c.preferLatest && c.blocked > explainEventMaxCorrelatedBlocks && c.lastBlockEventPos > 0 && c.lastBlockEventPos <= len(events):
			idx := c.lastBlockEventPos - 1
			events = slices.Delete(events, idx, idx+1)
			// A warning or delivery listed after the omitted block stays after it.
			at := slices.IndexFunc(events, func(e explainEventCorrelatedEvent) bool { return e.Sequence > primary.Sequence })
			if at < 0 {
				at = len(events)
			}
			events = slices.Insert(events, at, primary)
		case c.preferLatest && c.blocked == 0 && len(events) >= explainEventMaxCorrelated:
			events[len(events)-1] = primary
		default:
			events = append(events, primary)
		}
	}
	report.CorrelatedEvents = events
	report.CorrelatedTotal = c.total
	report.CorrelatedBlocked = c.blocked
	report.CorrelatedTruncated = c.truncated
	report.MultipleBlocks = c.blocked > 1
	report.Notes = append(report.Notes, c.notes(primarySeq)...)
	return report
}

func (c *explainEventCorrelation) unblockedChoice(primarySeq int) string {
	which := "first"
	if c.preferLatest {
		which = "latest"
	}
	switch {
	case primarySeq == 1:
		return "the first by log order"
	case c.warned != nil:
		return fmt.Sprintf("the %s flagged event (sequence %d)", which, primarySeq)
	default:
		return fmt.Sprintf("the %s request with upstream timing (sequence %d)", which, primarySeq)
	}
}

func (c *explainEventCorrelation) notes(primarySeq int) []string {
	var notes []string
	switch c.blocked {
	case 0:
		if c.unknown > 0 {
			notes = append(notes, fmt.Sprintf("%d events share this request id; none recorded a block (%d with unknown outcome); reporting %s", c.total, c.unknown, c.unblockedChoice(primarySeq)))
		} else {
			notes = append(notes, fmt.Sprintf("%d events share this request id and none were blocked; reporting %s", c.total, c.unblockedChoice(primarySeq)))
		}
	case 1:
		one := fmt.Sprintf("%d events share this request id; reporting the blocking event (sequence %d)", c.total, primarySeq)
		if !c.truncated {
			one += "; the others are listed as related events"
		}
		notes = append(notes, one)
	default:
		which := "first"
		if c.preferLatest {
			which = "latest"
		}
		many := fmt.Sprintf("%d of %d events sharing this request id were blocked; reporting the %s blocking event by log order (sequence %d)", c.blocked, c.total, which, primarySeq)
		if c.omittedBlocks > 0 {
			many += "; listed blocks may differ in cause and remediation"
		} else {
			many += "; the other blocks are listed as related events and may differ in cause and remediation"
		}
		notes = append(notes, many)
	}
	if c.truncated {
		notes = append(notes, fmt.Sprintf("only the first %d events are listed, plus later blocking events up to %d blocks in total; counts cover every event", explainEventMaxCorrelated, explainEventMaxCorrelatedBlocks))
	}
	if c.omittedBlocks > 0 {
		if c.preferLatest {
			notes = append(notes, fmt.Sprintf("%d other blocking events are not listed", c.omittedBlocks))
		} else {
			notes = append(notes, fmt.Sprintf("%d later blocking events are not listed", c.omittedBlocks))
		}
	}
	return notes
}

func readExplainEventAuditLine(r *bufio.Reader, maxBytes int) ([]byte, bool, error) {
	line := make([]byte, 0, 4096)
	for {
		frag, err := r.ReadSlice('\n')
		if len(line)+len(frag) > maxBytes {
			if err != nil && !errors.Is(err, bufio.ErrBufferFull) && !errors.Is(err, io.EOF) {
				return nil, true, fmt.Errorf("scan audit log: %w", err)
			}
			return nil, true, nil
		}
		line = append(line, frag...)
		switch {
		case err == nil:
			return line, false, nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF):
			if len(line) == 0 {
				return nil, false, io.EOF
			}
			return line, false, nil
		default:
			return nil, false, err
		}
	}
}

func matchedExplainEventFallbackID(raw map[string]any, id string) string {
	for _, field := range explainEventIDFields[1:] {
		if eventFieldString(raw, field) == id {
			return field
		}
	}
	return ""
}

func explainEventMCPDirection(raw map[string]any, scannerName, matchedField string) string {
	if raw["protocol"] == "mcp" {
		switch raw["direction"] {
		case "response":
			return "response"
		case "input":
			if matchedField == explainEventIDRequest {
				return "input"
			}
		}
		return explainEventOutcomeUnknown
	}
	// Older records may identify MCP but lack the proxy-owned direction.
	// An HTTP method or a resource name alone cannot establish the route.
	if strings.HasPrefix(scannerName, "mcp_") || (raw["method"] == "MCP" && raw["resource"] != nil && raw["url"] == nil) {
		return explainEventOutcomeUnknown
	}
	return ""
}

func buildExplainEventReport(raw map[string]any, id, matchedField string, sanitizer explainEventSanitizer) explainEventReport {
	eventName := eventFieldString(raw, "event")
	reason := firstEventField(raw, "reason", "pattern")
	patterns := explainEventStructuredPatterns(raw)
	scannerName := firstEventField(raw, "scanner", "layer")
	target := firstEventField(raw, "url", "target", "resource", "endpoint", "tool", "session")
	report := explainEventReport{
		ID:              sanitizer.field(id),
		MatchedField:    matchedField,
		Time:            sanitizer.field(eventFieldString(raw, "time")),
		Event:           sanitizer.field(eventName),
		Outcome:         explainEventOutcome(eventName, explainEventVerdict(raw), raw),
		Method:          sanitizer.field(eventFieldString(raw, "method")),
		Target:          sanitizer.eventTarget(target, scannerName),
		TargetView:      explainEventTargetView(scannerName, reason, target, raw),
		MatchView:       sanitizer.field(eventFieldString(raw, "match_view")),
		Scanner:         sanitizer.field(scannerName),
		Layer:           sanitizer.field(scannerName),
		PatternName:     sanitizer.field(explainEventPatternName(raw)),
		Reason:          sanitizer.reason(reason),
		StatusCode:      sanitizer.field(eventFieldString(raw, "status_code")),
		httpNote:        explainEventHTTPNote(eventName, raw),
		RemediationHint: sanitizer.field(eventFieldString(raw, "remediation_hint")),
		actionID:        eventFieldString(raw, "action_id"),
		requestID:       eventFieldString(raw, explainEventIDRequest),
	}
	if head, names, _, ok := sanitizer.bodySecret(reason); ok && head == "" {
		report.secretNames = names
	}
	switch scannerName {
	case scanner.ScannerCoreDLP, scanner.ScannerDLP, scanner.ScannerBodyDLP:
		report.unfinished = eventFieldString(raw, "block_class") == audit.BlockClassInfrastructureError
	}
	if scannerName == scanner.ScannerSSRF {
		blockClass := eventFieldString(raw, "block_class")
		report.destinationUnverified = blockClass == audit.BlockClassInfrastructureError ||
			(blockClass == "" && strings.HasPrefix(eventFieldString(raw, "display_label"), "dns_"))
	}
	if eventName == string(audit.EventBlocked) {
		report.mcpDirection = explainEventMCPDirection(raw, scannerName, matchedField)
		if raw["protocol"] == "mcp" {
			report.mcpTransport = eventFieldString(raw, "transport")
		}
		report.hook = raw["protocol"] == audit.ProtocolHook
	}
	// Refresh only the old built-in hint. Preserve operator-specific advice
	// and never rewrite the original audit log.
	const oldMCPHint = "The MCP response could not be inspected safely. Correct the malformed upstream response or restore scanner health and retry; no pattern suppression repairs a failed inspection."
	stale := scannerName == scanner.AuditMCPResponseInspection && eventFieldString(raw, "remediation_hint") == oldMCPHint
	hookSecret := report.hook && audit.HookFoundSecret(scannerName) && !report.unfinished
	if scannerName != "" && !hookSecret && (report.RemediationHint == "" || stale) {
		guidance, _ := scanner.GuidanceForResultWithPatterns(scannerName, reason, patterns)
		report.RemediationHint = sanitizer.field(guidance.OperatorKnob)
	}
	for _, note := range explainEventOutcomeNotes(raw, report.Outcome) {
		report.Notes = append(report.Notes, sanitizer.field(note))
	}
	return report
}

// explainEventIsBlocking reports whether this audit line is a denial.
// explainEventOutcome covers event=blocked and an action, verdict or decision
// (taint_decision) of block. The
// audit logger also writes denials that carry neither: kill_switch_deny,
// airlock_deny, ws_blocked, and sni_mismatch (logged only when the tunnel
// is refused). Those names are the denial record.
func explainEventIsBlocking(eventName, action string, raw map[string]any) bool {
	outcome := explainEventOutcome(eventName, action, raw)
	if outcome == explainEventOutcomeBlocked {
		return true
	}
	// An explicit allow, warn, strip, or partial verdict wins over the event
	// name. The name is a denial only when the line recorded no verdict.
	if outcome != "" {
		return false
	}
	switch eventName {
	case string(audit.EventKillSwitchDeny), string(audit.EventAirlockDeny), string(audit.EventWSBlocked), string(audit.EventSNIMismatch):
		return true
	default:
		return false
	}
}

// explainEventVerdict reads the recorded verdict. Most lines write it as
// action or verdict; a taint_decision line writes it only as decision.
func explainEventVerdict(raw map[string]any) string {
	return firstEventField(raw, "action", "verdict", "decision")
}

func explainEventOutcome(eventName, action string, raw map[string]any) string {
	if eventName == explainEventOutcomeBlocked || action == config.ActionBlock {
		return explainEventOutcomeBlocked
	}
	if explainEventMalformedPartialEvidence(raw, eventName) {
		return ""
	}
	if explainEventPartialResponse(raw, eventName, action) {
		return explainEventOutcomePartial
	}
	switch {
	case action == config.ActionStrip || action == "ask:strip" || eventName == "shield_rewrite":
		return explainEventOutcomeModified
	case action == config.ActionWarn:
		return explainEventOutcomeWarned
	case action == "" && explainEventCompletedRequest(eventName):
		return explainEventOutcomeAllowed
	case eventName == explainEventOutcomeAllowed || action == config.ActionAllow || action == config.ActionForward || action == "ask:allow":
		return explainEventOutcomeAllowed
	default:
		return ""
	}
}

// explainEventCompletedRequest names the lines the proxy writes only after it
// let a request or connection through. They carry no separate verdict field.
// intercept_http is not one of them: it is a timing line, also written for
// requests that were refused.
func explainEventCompletedRequest(eventName string) bool {
	switch eventName {
	case string(audit.EventForwardHTTP), string(audit.EventTunnelOpen), string(audit.EventWSOpen):
		return true
	default:
		return false
	}
}

func explainEventMalformedPartialEvidence(raw map[string]any, eventName string) bool {
	if shieldValue, ok := raw["shield"]; ok {
		shieldFields, ok := shieldValue.(map[string]any)
		if !ok {
			return true
		}
		if partial, ok := shieldFields["partial"]; ok {
			if _, ok := partial.(bool); !ok {
				return true
			}
		}
		for _, field := range []string{"body_bytes", "scanned_bytes"} {
			if value, present := shieldFields[field]; present {
				n, ok := value.(float64)
				if !ok || n < 0 || n > 1<<53-1 || n != math.Trunc(n) {
					return true
				}
			}
		}
		body, bodyOK := shieldFields["body_bytes"].(float64)
		scanned, scannedOK := shieldFields["scanned_bytes"].(float64)
		if bodyOK != scannedOK && !nestedEventBool(raw, "shield", "partial") {
			return true
		}
		if bodyOK && scannedOK && scanned > body {
			return true
		}
	}
	if eventName != "response_scan_exempt" {
		return false
	}
	if effect, ok := raw["effect"]; ok {
		_, ok := effect.(string)
		return !ok
	}
	return false
}

func explainEventPartialResponse(raw map[string]any, eventName, action string) bool {
	if nestedEventBool(raw, "shield", "partial") {
		return true
	}
	if shieldFields, ok := raw["shield"].(map[string]any); ok {
		body, bodyOK := shieldFields["body_bytes"].(float64)
		scanned, scannedOK := shieldFields["scanned_bytes"].(float64)
		if bodyOK && scannedOK && scanned < body {
			return true
		}
	}
	if eventName == "response_scan_exempt" &&
		strings.Contains(strings.ToLower(eventFieldString(raw, "effect")), "stream unscanned") {
		return true
	}
	return eventName == "anomaly" && action == "" &&
		strings.EqualFold(eventFieldString(raw, "scanner"), "shield_oversize_scan_head")
}

func withoutExplainEventUnknownOutcome(notes []string) []string {
	kept := make([]string, 0, len(notes))
	for _, note := range notes {
		if note == explainEventUnknownOutcomeNote {
			continue
		}
		kept = append(kept, note)
	}
	return kept
}

func explainEventOutcomeNotes(raw map[string]any, outcome string) []string {
	switch outcome {
	case explainEventOutcomeAllowed:
		if explainEventVerdict(raw) == "ask:allow" {
			return []string{"an operator allowed the response after a finding; this is not a clean scan verdict"}
		}
		return nil
	case explainEventOutcomePartial:
		bodyBytes := nestedEventFieldString(raw, "shield", "body_bytes")
		scannedBytes := nestedEventFieldString(raw, "shield", "scanned_bytes")
		if bodyBytes != "" && scannedBytes != "" {
			return []string{fmt.Sprintf("response handling was partial: %s of %s recorded bytes were scanned; this is not a clean full-response verdict", scannedBytes, bodyBytes)}
		}
		return []string{"response handling was partial; this record does not establish that the full response was scanned"}
	case explainEventOutcomeWarned:
		return []string{"a finding was recorded with action warn; this event does not show a block"}
	case explainEventOutcomeModified:
		return []string{"response content was modified before forwarding; this is not a clean full-response verdict"}
	case "":
		return []string{explainEventUnknownOutcomeNote}
	default:
		return nil
	}
}

func explainEventTargetView(scannerName, reason, target string, raw map[string]any) string {
	switch {
	case target == "":
		return ""
	case eventFieldString(raw, "tool") != "":
		return explainSurfaceTool
	case eventFieldString(raw, "resource") != "":
		return "resource"
	case eventFieldString(raw, "session") != "":
		return "session"
	}
	if view := explainTargetViewFromMatch(eventFieldString(raw, "match_view")); view != "" {
		return view
	}
	if strings.Contains(target, "://") {
		return explainTargetView(scanner.Result{Scanner: scannerName, Reason: reason}, target)
	}
	if strings.Contains(target, "/") {
		return explainViewPath
	}
	return explainViewHost
}

func firstEventField(raw map[string]any, fields ...string) string {
	for _, field := range fields {
		if value := eventFieldString(raw, field); value != "" {
			return value
		}
	}
	return ""
}

// Display labels are presentation only. Inspect the original fields separately
// so a substring or comma inside one name cannot become a refusal identifier.
func explainEventStructuredPatterns(raw map[string]any) []string {
	var patterns []string
	for _, field := range []string{"pattern_name", "pattern"} {
		if pattern, ok := raw[field].(string); ok {
			patterns = append(patterns, pattern)
		}
	}
	for _, field := range []string{"patterns", "findings"} {
		if values, ok := raw[field].([]any); ok {
			for _, value := range values {
				if pattern, ok := value.(string); ok {
					patterns = append(patterns, pattern)
				}
			}
		}
	}
	return patterns
}

func explainEventPatternName(raw map[string]any) string {
	if value := firstEventField(raw, "pattern_name", "pattern", "display_label"); value != "" {
		return value
	}
	values, ok := raw["patterns"].([]any)
	if !ok {
		return ""
	}
	patterns := make([]string, 0, len(values))
	for _, value := range values {
		pattern, ok := value.(string)
		if !ok || strings.TrimSpace(pattern) == "" {
			continue
		}
		patterns = append(patterns, strings.TrimSpace(pattern))
	}
	return strings.Join(patterns, ", ")
}

func eventFieldString(raw map[string]any, field string) string {
	v, ok := raw[field]
	if !ok || v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case float64:
		if x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	default:
		return ""
	}
}

func nestedEventFieldString(raw map[string]any, parent, field string) string {
	v, ok := raw[parent].(map[string]any)
	if !ok {
		return ""
	}
	return eventFieldString(v, field)
}

func nestedEventBool(raw map[string]any, parent, field string) bool {
	v, ok := raw[parent].(map[string]any)
	if !ok {
		return false
	}
	b, ok := v[field].(bool)
	return ok && b
}

type explainEventSanitizer struct {
	scanner *scanner.Scanner
	// patternNames are the credential pattern names this config knows.
	patternNames map[string]bool
}

const explainEventBodySecretPrefix = "request body contains secret: "

func (s explainEventSanitizer) knownPatternList(names string) bool {
	if names == "" {
		return false
	}
	for name := range strings.SplitSeq(names, ", ") {
		if !s.patternNames[name] {
			return false
		}
	}
	return true
}

func (s explainEventSanitizer) splitKnownNamesAndUnread(names string) (known, unread string, ok bool) {
	if s.knownPatternList(names) {
		return names, "", true
	}
	for offset := 0; offset < len(names); {
		idx := strings.Index(names[offset:], "; ")
		if idx < 0 {
			break
		}
		cut := offset + idx
		candidate := names[:cut]
		tail := names[cut+2:]
		if s.knownPatternList(candidate) && explainEventUnreadClause(tail) {
			return candidate, tail, true
		}
		offset = cut + 2
	}
	return "", "", false
}

// explainEventUnreadClause reports whether clause, the text after the names in
// a refusal, says the body was not fully read. A blocking phrase can follow a
// memory stop.
func explainEventUnreadClause(clause string) bool {
	return scanner.IsUnreadBodyReason(clause) || strings.HasPrefix(clause, scanner.RequestMemoryReason+"; ")
}

// bodySecret splits a body refusal into the text before its secret clause, the
// pattern names, and the text after them. It fails unless this config knows
// every name. The text around the names is still untrusted.
func (s explainEventSanitizer) bodySecret(value string) (head, names, notes string, ok bool) {
	head, rest, ok := strings.Cut(value, explainEventBodySecretPrefix)
	if !ok || (head != "" && !strings.HasSuffix(head, "; ")) {
		return "", "", "", false
	}
	names, notes = scanner.CutRefusalNotes(rest)
	names, unread, ok := s.splitKnownNamesAndUnread(names)
	if !ok {
		return "", "", "", false
	}
	if unread != "" && notes != "" {
		unread += "; "
	}
	return head, names, unread + notes, true
}

// reason renders a logged reason. Pipelock's own body refusal reads "contains
// secret: NAME", which the redactor would otherwise take for a credential
// assignment and hide. Log text is untrusted, so the phrase is shown only when
// every name in it is a pattern this config knows. Notes after the names are
// redacted like any other text.
func (s explainEventSanitizer) reason(value string) string {
	head, names, notes, ok := s.bodySecret(value)
	if !ok {
		return s.field(value)
	}
	if head != "" {
		head = s.field(strings.TrimSuffix(head, "; ")) + "; "
	}
	if notes != "" {
		notes = "; " + s.field(notes)
	}
	return head + explainEventBodySecretPrefix + names + notes
}

func newExplainEventSanitizer(cfg *config.Config) (explainEventSanitizer, error) {
	if cfg == nil {
		cfg = config.Defaults()
	}
	sc, err := scanner.New(cfg)
	if err != nil {
		return explainEventSanitizer{}, fmt.Errorf("create scanner: %w", err)
	}
	names := map[string]bool{}
	for _, name := range scanner.CoreDLPPatternNames() {
		names[name] = true
	}
	for _, pattern := range cfg.DLP.Patterns {
		// A configured name is operator text, so it still has to pass the redactor.
		if name := pattern.Name; name != "" && escapeExplainEventTerminalControls(name) == name && sc.ScanTextForDLPQuiet(context.Background(), name).Clean {
			names[name] = true
		}
	}
	return explainEventSanitizer{scanner: sc, patternNames: names}, nil
}

func (s explainEventSanitizer) clean(value string) bool {
	if value == "" {
		return true
	}
	return s.scanner.ScanTextForDLPQuiet(context.Background(), value).Clean
}

func (s explainEventSanitizer) field(value string) string {
	if explainEventAmbiguousCredentialText(value) {
		return explainEventRedacted
	}
	if !s.clean(value) {
		return explainEventRedacted
	}
	return escapeExplainEventTerminalControls(value)
}

// eventTarget renders a logged target the way the audit writer retained it.
// Path-diagnostic events (path traversal, CRLF) keep the URL path because it
// is the finding; query, fragment and userinfo are still dropped and the DLP
// check still applies. Every other event shows only the destination.
func (s explainEventSanitizer) eventTarget(value, scannerName string) string {
	if value != "" && audit.KeepsDiagnosticPath(scannerName) &&
		(strings.Contains(value, "://") || strings.HasPrefix(value, "//")) {
		value = destination.RedactURLContent(value, true)
		if !s.clean(value) {
			return explainEventRedacted
		}
		return escapeExplainEventTerminalControls(value)
	}
	return s.target(value)
}

func (s explainEventSanitizer) target(value string) string {
	if value == "" {
		return ""
	}
	if strings.Contains(value, "://") || strings.ContainsAny(value, "?#") {
		if parsed, err := url.Parse(value); err == nil {
			parsed.User = nil
			parsed.Fragment = ""
			parsed.RawFragment = ""
			if parsed.RawQuery != "" {
				query := parsed.Query()
				for key := range query {
					if explainEventSecretQueryParam(key) {
						query.Set(key, explainEventRedactedValue)
					}
				}
				parsed.RawQuery = query.Encode()
			}
			value = parsed.String()
		}
	}
	value = receipt.SanitizeTarget(value, s.clean)
	if !s.clean(value) {
		return explainEventRedacted
	}
	return escapeExplainEventTerminalControls(value)
}

func explainEventAmbiguousCredentialText(value string) bool {
	return explainEventAuthorizationAssignmentRe.MatchString(value) ||
		explainEventBearerValueRe.MatchString(value) ||
		explainEventSecretAssignmentRe.MatchString(value)
}

func explainEventSecretQueryParam(key string) bool {
	normalized := strings.NewReplacer("-", "_", ".", "_").Replace(strings.ToLower(key))
	if strings.Contains(normalized, "token") || strings.Contains(normalized, "credential") {
		return true
	}
	switch normalized {
	case "token", "access_token", "api_key", "apikey", "secret", "password", "passwd", "key",
		"auth", "authorization", "client_secret", "client_id", "sig", "signature", "code":
		return true
	default:
		return false
	}
}

func escapeExplainEventTerminalControls(value string) string {
	var b strings.Builder
	changed := false
	for _, r := range value {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			changed = true
			quoted := strconv.QuoteToASCII(string(r))
			b.WriteString(strings.Trim(quoted, `"`))
			continue
		}
		b.WriteRune(r)
	}
	if !changed {
		return value
	}
	return b.String()
}

func printExplainEventReport(w io.Writer, report explainEventReport) {
	_, _ = fmt.Fprintln(w, "Pipelock Explain Event")
	_, _ = fmt.Fprintln(w, "======================")
	if report.Summary != "" {
		_, _ = fmt.Fprintln(w, terminalDisplay(report.Summary))
		if report.NotSent {
			_, _ = fmt.Fprintln(w, "It was refused before being sent to that destination.")
		}
		if report.Outcome == explainEventOutcomeBlocked && explainEventSecretName(report) != "" {
			_, _ = fmt.Fprintln(w, "Trying again will not help. Remove the secret from what your agent sends. If it is")
			_, _ = fmt.Fprintln(w, "real and may have been shared before, replace it with whoever issued it.")
		}
		_, _ = fmt.Fprintln(w)
	}
	_, _ = fmt.Fprintf(w, "ID:      %s (%s)\n", terminalDisplay(report.ID), terminalDisplay(report.MatchedField))
	_, _ = fmt.Fprintf(w, "Config:  %s\n", terminalDisplay(report.ConfigFile))
	_, _ = fmt.Fprintf(w, "Log:     %s\n", terminalDisplay(report.AuditLog))
	if report.Time != "" {
		_, _ = fmt.Fprintf(w, "Time:    %s\n", terminalDisplay(report.Time))
	}
	if report.Event != "" {
		_, _ = fmt.Fprintf(w, "Event:   %s\n", terminalDisplay(report.Event))
	}
	if report.Outcome != "" {
		_, _ = fmt.Fprintf(w, "Verdict: %s\n", terminalDisplay(strings.ToUpper(report.Outcome)))
	}
	if report.Method != "" {
		_, _ = fmt.Fprintf(w, "Method:  %s\n", terminalDisplay(report.Method))
	}
	if report.Target != "" {
		_, _ = fmt.Fprintf(w, "Target:  %s\n", terminalDisplay(report.Target))
	}
	if report.TargetView != "" {
		_, _ = fmt.Fprintf(w, "View:    %s\n", terminalDisplay(report.TargetView))
	}
	if report.MatchView != "" {
		_, _ = fmt.Fprintf(w, "Match view: %s\n", terminalDisplay(report.MatchView))
	}
	if report.Scanner != "" {
		_, _ = fmt.Fprintf(w, "Scanner: %s\n", terminalDisplay(report.Scanner))
		_, _ = fmt.Fprintf(w, "Layer:   %s\n", terminalDisplay(report.Layer))
	}
	if report.PatternName != "" {
		_, _ = fmt.Fprintf(w, "Pattern: %s\n", terminalDisplay(report.PatternName))
	}
	if report.Reason != "" {
		_, _ = fmt.Fprintf(w, "Why:     %s\n", terminalDisplay(report.Reason))
	} else if report.Outcome == explainEventOutcomeAllowed {
		_, _ = fmt.Fprintln(w, "Why:     request completed without a blocking scanner verdict")
	}
	if report.StatusCode != "" {
		_, _ = fmt.Fprintf(w, "Status:  %s\n", terminalDisplay(report.StatusCode))
	}
	if report.RemediationHint != "" {
		_, _ = fmt.Fprintln(w)
		_, _ = fmt.Fprintln(w, "Remediation:")
		_, _ = fmt.Fprintf(w, "  %s\n", terminalDisplay(report.RemediationHint))
	}
	printExplainEventCorrelated(w, report)
	for _, note := range report.Notes {
		_, _ = fmt.Fprintf(w, "note: %s\n", terminalDisplay(note))
	}
	_, _ = fmt.Fprintln(w)
	if saved := report.SavedReceipt; saved != nil {
		if saved.UnreadSessions > 0 {
			_, _ = fmt.Fprintf(w, "note: %d other recorder session(s) could not be read; this event's own record was found and checked\n", saved.UnreadSessions)
		}
		_, _ = fmt.Fprintf(w, "Signed record saved to %s (%s). Its signature was checked.\n", terminalDisplay(saved.Path), terminalDisplay(saved.Verdict))
		if report.mcpTransport != "" && report.requestID != "" {
			_, _ = fmt.Fprintf(w, "The audit log links request %s to signed action %s. Look for this action ID when you verify the file.\n", terminalDisplay(report.requestID), terminalDisplay(saved.ActionID))
		}
		_, _ = fmt.Fprintln(w, "Anyone with Pipelock can check that file, offline, with:")
		_, _ = fmt.Fprintf(w, "  pipelock verify-receipt %s --key %s\n", terminalDisplay(cliutil.QuoteCommandArg(saved.Path, runtime.GOOS)), saved.SignerKey)
		_, _ = fmt.Fprintln(w, "The long value identifies this Pipelock. Give it to them separately from the file.")
		_, _ = fmt.Fprintln(w, "The record shows what this Pipelock decided. It says nothing about traffic that went around it.")
		return
	}
	if report.hook {
		_, _ = fmt.Fprintln(w, "This report comes from the audit log, which is not signed. Hooks make no signed record.")
		return
	}
	_, _ = fmt.Fprintln(w, "This report comes from the audit log, which is not signed. For a signed record of")
	_, _ = fmt.Fprintln(w, "this one decision that someone else can check, add:  --save-receipt event.json")
}

// printExplainEventCorrelated lists every event that shares the request id. It
// prints nothing for a single-event report.
func printExplainEventCorrelated(w io.Writer, report explainEventReport) {
	if len(report.CorrelatedEvents) == 0 {
		return
	}
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintf(w, "Related events (%d with this id, %d blocked; * = reported above):\n", report.CorrelatedTotal, report.CorrelatedBlocked)
	for _, ev := range report.CorrelatedEvents {
		marker := " "
		if ev.Primary {
			marker = "*"
		}
		parts := []string{terminalDisplay(strings.ToUpper(ev.Outcome))}
		if ev.Event != "" {
			parts = append(parts, terminalDisplay(ev.Event))
		}
		if ev.Scanner != "" {
			parts = append(parts, "scanner="+terminalDisplay(ev.Scanner))
		}
		if ev.Reason != "" {
			parts = append(parts, "why="+terminalDisplay(ev.Reason))
		}
		_, _ = fmt.Fprintf(w, " %s %d. %s", marker, ev.Sequence, strings.Join(parts, " "))
		if ev.Time != "" {
			_, _ = fmt.Fprintf(w, " (%s)", terminalDisplay(ev.Time))
		}
		_, _ = fmt.Fprintln(w)
		if !ev.Primary && ev.RemediationHint != "" {
			_, _ = fmt.Fprintf(w, "      remediation: %s\n", terminalDisplay(ev.RemediationHint))
		}
	}
	if report.CorrelatedTruncated {
		_, _ = fmt.Fprintf(w, "   ... listing capped at %d events plus later blocking events up to %d blocks; %d events match in total\n", explainEventMaxCorrelated, explainEventMaxCorrelatedBlocks, report.CorrelatedTotal)
	}
}

func terminalDisplay(value string) string {
	if value == "" || !needsTerminalQuoting(value) {
		return value
	}
	return strconv.QuoteToASCII(value)
}

func needsTerminalQuoting(value string) bool {
	for _, r := range value {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return true
		}
	}
	return false
}
