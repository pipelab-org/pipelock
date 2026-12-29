// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package hermes

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/internal/cli/runtimeconfig"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/extract"
	"github.com/luckyPipewrench/pipelock/internal/jsonnumber"
	"github.com/luckyPipewrench/pipelock/internal/rules"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/termsafe"
)

// defaultHookTimeout caps an individual hook invocation. Hermes' default
// shell-hook ceiling is 60s; we exit well before that so the agent never sees
// pipelock as the slow link.
const defaultHookTimeout = 25 * time.Second

// maxHookPayloadBytes bounds stdin so a malformed or hostile hook invocation
// cannot force the command to buffer unbounded tool output. Oversize payloads
// fail closed like any other unreadable hook input.
const maxHookPayloadBytes = 4 * 1024 * 1024

// Hermes hook event names recognised by the hook command. The set mirrors the
// hooks registered by the bundled Python plugin. Any other event name is
// treated as a contract violation and blocks. New upstream hooks need an
// explicit classification here so scanner-bearing surfaces cannot silently
// downgrade to allow.
const (
	HookPreToolCall         = "pre_tool_call"
	HookTransformToolResult = "transform_tool_result"
	HookPreGatewayDispatch  = "pre_gateway_dispatch"
	HookOnSessionStart      = "on_session_start"
	HookOnSessionEnd        = "on_session_end"
)

// Hook decisions tell the consumer to refuse an action or replace inbound text.
const (
	DecisionBlock = "block"
	// DecisionTransform requires negotiated support for replacing the original.
	DecisionTransform = "transform"
)

// HookEvent is the inbound JSON shape Hermes pipes on stdin for every hook
// invocation. Field names match Hermes' documented wire schema so the same
// payload works for both the bundled plugin and an operator who wires
// `pipelock hermes hook` directly from `~/.hermes/config.yaml`.
type HookEvent struct {
	HookEventName string          `json:"hook_event_name"`
	ToolName      string          `json:"tool_name,omitempty"`
	ToolInput     json.RawMessage `json:"tool_input,omitempty"`
	SessionID     string          `json:"session_id,omitempty"`
	CWD           string          `json:"cwd,omitempty"`
	Extra         json.RawMessage `json:"extra,omitempty"`
	Capabilities  []string        `json:"capabilities,omitempty"`
}

// HookDecision is the outbound JSON shape written to stdout. An empty struct
// (`{}`) means "allow"; Decision="block" tells Hermes to refuse the action.
// Decision="transform" requires replacing the original string with Result.
// Context is reserved for the pre_llm_call hook contract but is unused at this
// release.
type HookDecision struct {
	warnings []string     // operator records written to stderr, outside the decision schema
	findings hookFindings // rule names behind a block, for the audit log
	Decision string       `json:"decision,omitempty"`
	Reason   string       `json:"reason,omitempty"`
	Context  string       `json:"context,omitempty"`
	Result   string       `json:"result,omitempty"`
}

// hookCmd returns the `pipelock hermes hook` subcommand. Hermes invokes it as
// a subprocess per hook event, piping a JSON payload on stdin and reading a
// JSON decision off stdout. The command is fail-closed: any internal error
// (stdin read failure, malformed payload, config load failure, oversize
// payload, timeout) produces a block decision.
func hookCmd() *cobra.Command {
	var configFile string
	var timeout time.Duration

	cmd := &cobra.Command{
		Use:   "hook",
		Short: "Scan a Hermes Agent hook event from stdin (subprocess entrypoint)",
		Long: `Bridges a single Hermes Agent hook event into pipelock's scanner pipeline.

Reads a JSON Hermes hook event on stdin, runs the appropriate scan (DLP and
any wording rules that are on), and writes a JSON decision to stdout. Fail-closed: any
error path emits a block decision.

This is the subprocess entrypoint the bundled Python plugin invokes (installed
via 'pipelock hermes install'). Operators can also wire it directly from
~/.hermes/config.yaml under hooks: with no Python runtime involvement.

Wire schema (stdin):

  {"hook_event_name": "pre_tool_call",
   "tool_name": "...", "tool_input": {...},
   "session_id": "...", "cwd": "...",
   "extra": {...}}

Wire schema (stdout):

  {"decision": "block", "reason": "..."}    or    {}

The bundled plugin advertises capabilities: ["transform"] for inbound string
results and gateway text. Only then may stdout contain
  {"decision": "transform", "result": "<masked string>", "reason": "..."}
The consumer must replace the original text with result, or refuse delivery.

Exit code is 0 when the command completes successfully; the decision JSON
drives Hermes-side behaviour.

When the config keeps blocked events in a log file, a refusal is also recorded
there and its reason names the event ID. A failed or slow write never changes the
decision.`,
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, cancel := context.WithTimeout(cmd.Context(), timeout)
			defer cancel()
			return runHook(ctx, cmd, configFile)
		},
	}

	cmd.Flags().StringVarP(&configFile, "config", "c", "",
		"pipelock config file path (defaults to built-in defaults if unset)")
	cmd.Flags().DurationVar(&timeout, "timeout", defaultHookTimeout,
		"per-invocation timeout; falls back to a block decision on expiry")

	return cmd
}

// runHook is the post-flag-parse entry point. Split out from RunE so tests can
// drive it with a fully constructed context and synthetic stdin.
func runHook(ctx context.Context, cmd *cobra.Command, configFile string) error {
	if ctx == nil {
		ctx = context.Background()
	}

	stdout := cmd.OutOrStdout()
	stderr := cmd.ErrOrStderr()

	recorder := hookRecorder{ctx: ctx, stderr: stderr, configFile: configFile, tool: hookToolOther}

	raw, err := readAllWithCtx(ctx, cmd.InOrStdin(), maxHookPayloadBytes)
	if err != nil {
		decision := blockDecision(fmt.Sprintf("pipelock hermes hook: stdin read failed: %v", err))
		if ctx.Err() != nil {
			// The invocation deadline has already elapsed; emit the fail-closed
			// block immediately instead of waiting on a config or audit write.
			return emitDecision(stdout, decision)
		}
		return emitDecision(stdout, recorder.referenceInput(decision, "the hook input could not be read"))
	}
	if len(raw) == 0 {
		return emitDecision(stdout, recorder.referenceInput(
			blockDecision("pipelock hermes hook: empty stdin"), "the hook input was empty"))
	}

	var event HookEvent
	if err := json.Unmarshal(raw, &event); err != nil {
		return emitDecision(stdout, recorder.referenceInput(
			blockDecision(fmt.Sprintf("pipelock hermes hook: invalid hook event JSON: %v", err)), "the hook input was not valid JSON"))
	}
	recorder.tool = hookToolLabel(&event)

	cfg, err := cliutil.LoadConfigOrDefault(configFile)
	if err != nil {
		return emitDecision(stdout, blockDecision(fmt.Sprintf("pipelock hermes hook: config load failed: %v", err)))
	}

	logging := func() config.LoggingConfig { return cfg.Logging }
	var bundleErr error
	cfg, _ = runtimeconfig.ResolveAndReportConfig(cfg, config.RuntimeResolveOpts{
		Mode: config.RuntimeMCPScan,
		MergeBundles: func(c *config.Config) {
			result := rules.MergeIntoConfig(c, cliutil.Version)
			bundleErr = rules.StrictIntegrityError(c, result)
			for _, e := range result.Errors {
				_, _ = fmt.Fprintf(stderr, "pipelock hermes hook: warning: bundle %s: %s\n", e.Name, e.Reason)
			}
			for _, w := range result.Warnings {
				_, _ = fmt.Fprintf(stderr, "pipelock hermes hook: warning: %s\n", w)
			}
		},
	}, stderr, "hermes hook")
	if bundleErr != nil {
		return emitDecision(stdout, recorder.reference(
			blockDecision("pipelock hermes hook: "+bundleErr.Error()), problemRefusal("a rule bundle failed its integrity check"), logging))
	}

	// A terminal command is code about to run, and a tool result or gateway
	// message is text the agent receives; neither is sent anywhere as written.
	// There, an assignment whose whole statement is one environment lookup is
	// code, not a credential. Other tools' arguments can be sent to a server
	// as literal bytes, so they keep the full check, as do the proxy's scanners.
	toolCommand := event.HookEventName != HookPreToolCall || event.ToolName == hermesTerminalTool
	sc, err := scanner.NewWithOptions(cfg, scanner.Options{ToolCommandEnvLookups: toolCommand})
	if err != nil {
		return emitDecision(stdout, recorder.reference(
			blockDecision(fmt.Sprintf("pipelock hermes hook: scanner startup failed: %v", err)), problemRefusal("the checks could not start"), logging))
	}
	defer sc.Close()
	// Global warn-only wording findings never change the decision; report
	// them by pattern name so warn-only is not silent.
	sc.SetInjectionWarnHook(func(_ context.Context, names []string) {
		_, _ = fmt.Fprintf(stderr, "pipelock: warning: warn-only prompt-injection wording match: %s\n", strings.Join(names, ", "))
	})

	decision := evaluate(ctx, sc, &event)
	for _, warning := range decision.warnings {
		_, _ = fmt.Fprintln(stderr, warning)
	}
	return emitDecision(stdout, recorder.reference(decision, decision.findings.refusal(), logging))
}

// blockDecision is the canonical fail-closed response.
func blockDecision(reason string) HookDecision {
	return HookDecision{Decision: DecisionBlock, Reason: reason}
}

// allowDecision is the canonical "no findings" response. Defined alongside
// blockDecision so callers don't reach for a zero-value HookDecision literal,
// which would be easy to typo into the wrong shape.
func allowDecision() HookDecision {
	return HookDecision{}
}

// evaluate dispatches the parsed event to the right scanner path and returns
// the decision to emit.
func evaluate(ctx context.Context, sc *scanner.Scanner, event *HookEvent) HookDecision {
	switch event.HookEventName {
	case HookPreToolCall:
		// Outbound: the agent is invoking a tool; arguments may egress.
		text, cards, truncated := extractToolInputViews(event.ToolInput)
		if truncated {
			return blockDecision("pipelock: tool arguments exceed maximum inspectable nesting depth")
		}
		return scanCombinedViews(ctx, sc, hookScanViews{text: text, cards: cards, raw: event.ToolInput},
			fmt.Sprintf("tool %q arguments", event.ToolName), directionOutbound)
	case HookTransformToolResult:
		// Inbound: a tool result flowing back to the agent.
		text, cards, truncated := extractToolInputViews(event.ToolInput)
		if truncated {
			return blockDecision("pipelock: tool result exceeds maximum inspectable nesting depth")
		}
		return scanCombinedViews(ctx, sc, inboundScanViews(event, text, cards),
			fmt.Sprintf("tool %q result", event.ToolName), directionInbound)
	case HookPreGatewayDispatch:
		// Inbound: an operator->agent message being dispatched. The plugin
		// sends {"text": ..., "sender": ...} on every release, so a binary of
		// any version scans the sender. A plugin that can rewrite text also
		// advertises the transform capability; only then is text split from
		// the sender so a mask can apply to the one field Hermes replaces.
		// extra.sender is a second copy of that metadata. It is block-only
		// on every path; leaving it unscanned allowed the credential through.
		extraSender, extraErr := gatewayExtraSender(event)
		if extraErr != nil {
			return blockDecision("pipelock: invalid gateway metadata")
		}
		var decision HookDecision
		if gw, ok := gatewayEnvelope(event); ok {
			decision = scanGatewayDispatch(ctx, sc, event, gw)
		} else {
			text, cards, truncated := extractToolInputViews(event.ToolInput)
			if truncated {
				decision = blockDecision("pipelock: gateway dispatch exceeds maximum inspectable nesting depth")
			} else {
				decision = scanCombinedViews(ctx, sc, hookScanViews{text: text, cards: cards, raw: event.ToolInput},
					"inbound gateway dispatch", directionInbound)
			}
		}
		return applyGatewayExtraSender(ctx, sc, decision, extraSender)
	case HookOnSessionStart, HookOnSessionEnd:
		// Observer hooks. The current release emits no decision; a follow-up
		// release may hook these to receipt emission.
		return allowDecision()
	case "":
		return blockDecision("pipelock hermes hook: missing hook_event_name")
	default:
		return blockDecision(fmt.Sprintf("pipelock hermes hook: unsupported hook_event_name %q", event.HookEventName))
	}
}

type gatewayDispatch struct {
	text   string
	sender json.RawMessage
}

// gatewayEnvelope accepts only the exact {"text": string, "sender": any}
// object from a plugin that advertised transform support. Any other shape
// keeps the legacy whole-envelope, block-only scan.
func gatewayEnvelope(event *HookEvent) (gatewayDispatch, bool) {
	if !slices.Contains(event.Capabilities, DecisionTransform) {
		return gatewayDispatch{}, false
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(event.ToolInput, &fields); err != nil {
		return gatewayDispatch{}, false
	}
	for key := range fields {
		if key != "text" && key != "sender" {
			return gatewayDispatch{}, false
		}
	}
	var text string
	if raw, ok := fields["text"]; !ok || json.Unmarshal(raw, &text) != nil {
		return gatewayDispatch{}, false
	}
	return gatewayDispatch{text: text, sender: fields["sender"]}, true
}

// gatewayExtraSender returns a sender copy carried beside the envelope.
// Empty extra is absent. A non-object extra is refused so malformed
// metadata cannot skip the scan. The error text is not returned to the
// caller: unmarshal diagnostics can echo the payload.
func gatewayExtraSender(event *HookEvent) (json.RawMessage, error) {
	if len(strings.TrimSpace(string(event.Extra))) == 0 {
		return nil, nil
	}
	var extra struct {
		Sender json.RawMessage `json:"sender"`
	}
	if err := json.Unmarshal(event.Extra, &extra); err != nil {
		return nil, err
	}
	return extra.Sender, nil
}

func scanGatewaySenderValue(ctx context.Context, sc *scanner.Scanner, raw json.RawMessage) HookDecision {
	if len(raw) == 0 {
		return allowDecision()
	}
	text, cards, truncated := extractToolInputViews(raw)
	if truncated {
		return blockDecision("pipelock: gateway sender exceeds maximum inspectable nesting depth")
	}
	return scanCombinedViews(ctx, sc, hookScanViews{
		text: text, cards: cards, raw: raw,
	}, "gateway sender", directionInbound)
}

func applyGatewayExtraSender(ctx context.Context, sc *scanner.Scanner, decision HookDecision, sender json.RawMessage) HookDecision {
	extra := scanGatewaySenderValue(ctx, sc, sender)
	if extra.Decision == "" {
		decision.warnings = append(decision.warnings, extra.warnings...)
		return decision
	}
	reasons := make([]string, 0, 2)
	if decision.Reason != "" {
		reasons = append(reasons, decision.Reason)
	}
	if extra.Reason != "" {
		reasons = append(reasons, extra.Reason)
	}
	blocked := blockDecision(strings.Join(reasons, "; "))
	blocked.warnings = append(decision.warnings, extra.warnings...)
	blocked.findings = decision.findings.merge(extra.findings)
	return blocked
}

func scanGatewayDispatch(ctx context.Context, sc *scanner.Scanner, event *HookEvent, gw gatewayDispatch) HookDecision {
	rawText, _ := json.Marshal(gw.text) // Encoding a Go string cannot fail.
	text, cards, truncated := extractToolInputViews(rawText)
	if truncated {
		return blockDecision("pipelock: gateway dispatch exceeds maximum inspectable nesting depth")
	}
	textEvent := *event
	textEvent.ToolInput = rawText
	decision := scanCombinedViews(ctx, sc, inboundScanViews(&textEvent, text, cards),
		"inbound gateway dispatch", directionInbound)
	// The sender is never rewritten, so any sender finding refuses the whole
	// dispatch.
	sender := scanGatewaySenderValue(ctx, sc, gw.sender)
	if sender.Decision != "" {
		reasons := []string{sender.Reason}
		if decision.Reason != "" {
			reasons = append([]string{decision.Reason}, reasons...)
		}
		blocked := blockDecision(strings.Join(reasons, "; "))
		blocked.warnings = append(decision.warnings, sender.warnings...)
		blocked.findings = decision.findings.merge(sender.findings)
		return blocked
	}
	decision.warnings = append(decision.warnings, sender.warnings...)
	return decision
}

// scanDirection classifies a hook event for DLP scan selection.
//
//   - directionOutbound: text the agent is SENDING (a tool call's arguments may
//     egress). Gets the full DLP scan, including the agent's-own-secret exfil
//     checks (env-var and file-secret value matching) — this is the surface
//     where a secret actually leaves.
//   - directionInbound: text the agent is RECEIVING (an operator->agent gateway
//     dispatch, or a tool result flowing back). Gets injection scanning plus DLP
//     WITHOUT the exfil checks: a value the agent received is not something it
//     exfiltrated, so running the exfil checks here only false-positives and
//     blocks normal operation. Generic detectors (regex patterns, seed phrases,
//     canary, hostname-exfil) still run in both directions; inbound enforcement
//     uses scanner.EnforceableInboundTextDLPMatches so narrow precision filters
//     stay centralized with the scanner evidence model.
type scanDirection int

const (
	directionOutbound scanDirection = iota
	directionInbound
)

// scanCombined applies DLP and response/injection scans to text and returns a
// block decision listing all enforceable findings. The direction selects the DLP variant
// (see scanDirection). Empty text short-circuits to allow: nothing to scan
// means nothing to flag, and a spurious block on an empty-arguments tool call
// would be a denial of service.
// hermesTerminalTool is the Hermes tool whose arguments are a local command.
const hermesTerminalTool = "terminal"

func scanCombined(ctx context.Context, sc *scanner.Scanner, text, surface string, dir scanDirection) HookDecision {
	return scanCombinedViews(ctx, sc, hookScanViews{text: text, cards: text}, surface, dir)
}

type hookScanViews struct {
	text, cards                string
	raw                        json.RawMessage
	transform, requireComplete bool
}

func inboundScanViews(event *HookEvent, text, cards string) hookScanViews {
	views := hookScanViews{text: text, cards: cards, raw: event.ToolInput}
	var delivered string
	// Structured values have no proven string replacement contract with Hermes.
	// Never project joined or decoded leaf coordinates back onto their encoding.
	views.transform = slices.Contains(event.Capabilities, DecisionTransform) &&
		json.Unmarshal(event.ToolInput, &delivered) == nil && delivered == text
	// Completeness gates only the masked re-scan: requiring it here would
	// newly block clean results whose encoded views were partly inspected,
	// which the block-only path delivers with a warning today.
	return views
}

// cardPatternName is the built-in card rule, whose recorded matches keep their
// own warning text.
const cardPatternName = "Credit Card Number"

func scanCombinedViews(ctx context.Context, sc *scanner.Scanner, views hookScanViews, surface string, dir scanDirection) (decision HookDecision) {
	numberOnly := false
	partialEncoded := false
	var recorded []string
	var findings hookFindings
	defer func() {
		if decision.Decision == DecisionBlock {
			decision.findings = findings
		}
		// A masked result is scanned again, so its warnings may already be here.
		add := func(text string) {
			if text = "pipelock: warning: " + text + " (action=warn)"; !slices.Contains(decision.warnings, text) {
				decision.warnings = append(decision.warnings, text)
			}
		}
		for _, name := range recorded {
			add(termsafe.Escape(name))
		}
		if numberOnly {
			add("informational JSON card run detected")
		}
		if partialEncoded {
			add(scanner.PartialEncodedContentPattern)
		}
	}()
	text, cards := views.text, views.cards
	masking := dir == directionInbound && views.transform
	var spans []scanner.MatchSpan
	var maskedReasons []string
	unmaskable := false
	urlMaskable := true
	var reasons []string
	seen := make(map[string]bool)
	addReason := func(reason string) {
		// Combined and leaf views can report the same finding. Keep each
		// distinct diagnostic without repeating it for every scanned view.
		if !seen[reason] {
			seen[reason] = true
			reasons = append(reasons, reason)
		}
	}
	refuse := func(reason string) {
		unmaskable = true
		urlMaskable = false
		addReason(reason)
	}
	// Inspect the original document and complete JSON documents stored in
	// individual string leaves, before envelope text joins erase their shape.
	documents := []string{string(views.raw)}
	leaves := extract.AllStringsFromJSONResult(views.raw)
	for _, leaf := range leaves.Strings {
		trimmed := strings.TrimSpace(leaf)
		if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
			documents = append(documents, leaf)
		}
	}
	for _, document := range documents {
		for _, match := range sc.ScanJSONCardRuns(ctx, document) {
			if match.IsInformational() {
				numberOnly = true
				continue
			}
			findings.addDLP(match)
			refuse(dlpBlockReason(surface, match))
		}
	}
	if strings.TrimSpace(text) == "" {
		if len(reasons) > 0 {
			return blockDecision(strings.Join(reasons, "; "))
		}
		return allowDecision()
	}

	// Outbound runs the full exfil-aware scan; inbound skips the agent's-own-
	// secret exfil checks. Exactly one variant runs — calling the full scan for
	// an inbound event would run the exfil checks and emit warn telemetry before
	// being discarded. Accumulate DLP findings without returning early so
	// injection scanning also runs when a credential or card was found.
	var enforced []scanner.TextDLPMatch
	collectEnforceable := func(dlp scanner.TextDLPResult, scanned string) {
		if err := dlp.Err(); err != nil {
			refuse(fmt.Sprintf("pipelock scan failed on %s: %s", surface, err))
		}
		var enforceable []scanner.TextDLPMatch
		for _, match := range dlp.Findings() {
			if match.IsInformational() {
				if match.PatternName == scanner.PartialEncodedContentPattern {
					partialEncoded = true
					if views.requireComplete {
						refuse("pipelock: incomplete encoded inspection on " + surface)
					}
				} else if match.PatternName == cardPatternName {
					numberOnly = true
				} else if !slices.Contains(recorded, match.PatternName) {
					recorded = append(recorded, match.PatternName)
				}
			} else {
				enforceable = append(enforceable, match)
			}
		}
		if dir == directionInbound {
			enforceable = scanner.EnforceableInboundTextDLPMatches(scanned, enforceable)
		}
		enforced = append(enforced, enforceable...)
		for _, match := range enforceable {
			findings.addDLP(match)
			reason := dlpBlockReason(surface, match)
			addReason(reason)
			// Limit this remediation to the reported AWS pattern. Other
			// credentials, cards, canaries and inspection refusals still block.
			if masking && scanned == text && match.PatternName == "AWS Access ID" && !sc.HasModifiedDLPPattern(match.PatternName) {
				if raw := maskableInboundSpans(match, text); len(raw) > 0 {
					spans = append(spans, raw...)
					maskedReasons = append(maskedReasons, strings.Replace(reason, "DLP match", "DLP masked", 1))
					continue
				}
				// Joined siblings may describe the same token. They cannot
				// authorize masking; a complete re-scan must clear them. A raw
				// hit that ends on the sibling's prefix is refused below, or
				// deleting that prefix would make the re-scan miss the tail.
				if match.Encoded == "whitespace" || match.Encoded == "subdomain" {
					continue
				}
			}
			unmaskable = true
		}
	}
	var dlp scanner.TextDLPResult
	if dir == directionInbound {
		dlp = sc.ScanTextForDLPInboundWithTypedCardView(ctx, text, cards)
	} else {
		dlp = sc.ScanTextForDLPWithTypedCardView(ctx, text, cards)
	}
	collectEnforceable(dlp, text)
	// A joined view cannot retain each leaf's scalar spelling, so a string
	// leaf holding an exponent card spelling reads as ordinary text once a
	// key precedes it. Inspect leaves independently with their card views,
	// as MCP input and the scan API do.
	for _, atom := range leaves.Atoms {
		var leaf scanner.TextDLPResult
		if dir == directionInbound {
			leaf = sc.ScanTextForDLPInboundWithCardView(ctx, atom.Text, atom.Card)
		} else {
			leaf = sc.ScanTextForDLPWithCardView(ctx, atom.Text, atom.Card)
		}
		collectEnforceable(leaf, atom.Text)
	}

	resp := sc.ScanResponse(ctx, text)
	if resp.Failed() {
		refuse(fmt.Sprintf("pipelock scan failed on %s: %s", surface, resp.ScanError))
	}
	if views.requireComplete && resp.InspectionIncomplete {
		refuse("pipelock: incomplete injection inspection on " + surface)
	}
	if !resp.Clean && len(resp.Matches) > 0 {
		for _, match := range resp.Matches {
			findings.addWording(match.PatternName)
			refuse(fmt.Sprintf("pipelock injection match on %s: %s",
				surface, match.PatternName))
		}
	}

	if len(reasons) > 0 {
		if !unmaskable && len(spans) > 0 && !rawSpansHideSplitAWSKey(ctx, sc, text, spans) {
			masked := maskInboundSpans(text, spans)
			raw, _ := json.Marshal(masked) // Encoding a Go string cannot fail.
			checked := scanCombinedViews(ctx, sc, hookScanViews{
				text: masked, cards: jsonnumber.EscapeCardBoundaries(masked), raw: raw, requireComplete: true,
			}, surface, dir)
			if checked.Decision != "" || ctx.Err() != nil {
				findings = findings.merge(checked.findings)
				return blockDecision(strings.Join(reasons, "; ") + "; pipelock: masked result refused: " + checked.Reason)
			}
			reason := strings.Join(slices.Compact(maskedReasons), "; ")
			for _, original := range reasons {
				if !slices.Contains(maskedReasons, strings.Replace(original, "DLP match", "DLP masked", 1)) {
					reason += "; cleared after masking: " + original
				}
			}
			decision = HookDecision{Decision: DecisionTransform, Result: masked, Reason: reason}
			decision.warnings = append(checked.warnings, reason)
			return decision
		}
		// URL masking only repairs DLP matches. Preserve refusals from the
		// JSON card scan, injection scan and scan errors, even if removing a
		// URL value would make the replacement scan clean.
		if masking && urlMaskable && !partialEncoded && !resp.InspectionIncomplete {
			if masked, rules := sc.MaskReceivedURLValues(ctx, text); len(rules) > 0 && scanner.MaskCovers(enforced, rules) {
				raw, _ := json.Marshal(masked) // Encoding a Go string cannot fail.
				checked := scanCombinedViews(ctx, sc, hookScanViews{
					text: masked, cards: jsonnumber.EscapeCardBoundaries(masked), raw: raw, requireComplete: true,
				}, surface, dir)
				if checked.Decision == "" && ctx.Err() == nil {
					reason := "masked values inside web addresses: " + strings.Join(reasons, "; ")
					return HookDecision{Decision: DecisionTransform, Result: masked, Reason: reason, warnings: append(checked.warnings, reason)}
				}
			}
		}
		return blockDecision(strings.Join(reasons, "; "))
	}
	return allowDecision()
}

// inboundMaskPlaceholder contains no JSON quoting or escape bytes. Its safety
// against configured patterns is established by scanning the complete result.
const inboundMaskPlaceholder = "[pipelock:masked:aws-access-id]"

// rawAWSAccessIDRe is the built-in AWS Access ID detector applied to the raw
// text with the scanner's case folding. Masking uses raw hits rather than the
// finding's span: that span indexes normalize.ForDLP(text), which deletes line
// breaks and folds Unicode, so it neither maps onto raw bytes nor keeps a token
// at a line end apart from the next line.
var rawAWSAccessIDRe = regexp.MustCompile("(?i)" + config.AWSAccessIDRegex)

// maskableInboundSpans returns the raw byte ranges to mask for a plain-view
// AWS Access ID finding, or nil when the finding is not eligible or the raw
// text holds no hit. A token that only exists after normalization
// (interleaved zero-width or control bytes, fullwidth letters, a key split
// across lines) has no raw hit, so the finding stays unmaskable and the
// result is refused. A raw hit can still end on a later key's prefix;
// rawSpansHideSplitAWSKey refuses that mask because the re-scan would no
// longer see the second key.
func maskableInboundSpans(match scanner.TextDLPMatch, text string) []scanner.MatchSpan {
	span := match.Span()
	if match.PatternName != "AWS Access ID" || match.Encoded != "" || !span.Valid() ||
		span.ViewLabel != scanner.ViewDLPNormalized {
		return nil
	}
	var spans []scanner.MatchSpan
	for _, hit := range rawAWSAccessIDRe.FindAllStringIndex(text, -1) {
		// Case-insensitive Go regexes also fold Kelvin signs and long s into
		// ASCII. Those bytes need normalization and cannot authorize a raw
		// rewrite or the ASCII prefix-boundary check below.
		for i := hit[0]; i < hit[1]; i++ {
			if text[i] >= utf8.RuneSelf {
				return nil
			}
		}
		spans = append(spans, scanner.MatchSpan{ByteStart: hit[0], ByteEnd: hit[1]})
	}
	return spans
}

// awsDetectorPrefixes returns the literal prefix alternation of the built-in
// AWS Access ID detector. A shape this masker cannot split returns nil, and
// the caller then refuses the mask.
func awsDetectorPrefixes(pattern string) []string {
	const tail = ")[A-Z0-9]{16,}"
	end := strings.IndexByte(pattern, ')')
	if !strings.HasPrefix(pattern, "(") || end <= 1 || !strings.HasSuffix(pattern, tail) || end != len(pattern)-len(tail) {
		return nil
	}
	parts := strings.Split(pattern[1:end], "|")
	for _, part := range parts {
		if part == "" {
			return nil
		}
		for i := 0; i < len(part); i++ {
			c := part[i]
			if (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
				return nil
			}
		}
	}
	return parts
}

// rawSpansHideSplitAWSKey reports whether masking spans would delete part of
// an enforceable AWS key whose tail sits past the hit. The raw detector is
// greedy and has no word boundary, so one hit can swallow the next key's
// prefix, stop at a space, line break, dot, or ignored character, and leave
// the body. A prefix with sixteen alnum still inside the hit is fully masked.
// A prefix in the last fifteen of those alnum is not: the re-scan would no
// longer see it, and the body would be delivered. The detector matches either
// case, while an inbound key is enforced in uppercase, so the check spells
// that inside tail in uppercase before asking.
func rawSpansHideSplitAWSKey(ctx context.Context, sc *scanner.Scanner, text string, spans []scanner.MatchSpan) bool {
	prefixes := awsDetectorPrefixes(config.AWSAccessIDRegex)
	if len(prefixes) == 0 {
		return true
	}
	for _, span := range spans {
		if span.ByteStart < 0 || span.ByteEnd > len(text) || span.ByteEnd <= span.ByteStart {
			return true
		}
		for _, prefix := range prefixes {
			n := len(prefix)
			// Sixteen alnum after the prefix means that minimum key is inside
			// the hit. Only a later prefix, with a shorter inside tail, can
			// continue past the separator.
			from := span.ByteEnd - (n + 15)
			if from < span.ByteStart {
				from = span.ByteStart
			}
			for i := from; i < span.ByteEnd; i++ {
				// A prefix can cross the raw hit's end: normalization may
				// join AK + zero-width + IA, for example. Keep even a partial
				// prefix and let the scanner decide whether it forms a key.
				inside := min(n, span.ByteEnd-i)
				if span.ByteEnd-(i+n) >= 16 || !strings.EqualFold(text[i:i+inside], prefix[:inside]) {
					continue
				}
				kept := exciseSpansExcept(upperASCIIRange(text, i, span.ByteEnd), spans, i, span.ByteEnd)
				if keptHasEnforceableAWSAccessID(ctx, sc, kept) {
					return true
				}
			}
		}
	}
	return false
}

// upperASCIIRange returns text with ASCII letters in [start, end) uppercased.
// Only a-z changes, so the byte length and every span offset stay put.
func upperASCIIRange(text string, start, end int) string {
	if start < 0 || end > len(text) || start >= end {
		return text
	}
	var buf []byte
	for i := start; i < end; i++ {
		c := text[i]
		if c < 'a' || c > 'z' {
			continue
		}
		if buf == nil {
			buf = []byte(text)
		}
		buf[i] = c - ('a' - 'A')
	}
	if buf == nil {
		return text
	}
	return string(buf)
}

// exciseSpansExcept returns text with every span removed except the half-open
// range [keepStart, keepEnd), which is the prefix a split key still needs.
func exciseSpansExcept(text string, spans []scanner.MatchSpan, keepStart, keepEnd int) string {
	cuts := make([][2]int, 0, len(spans)+1)
	add := func(lo, hi int) {
		if lo < 0 {
			lo = 0
		}
		if hi > len(text) {
			hi = len(text)
		}
		if hi > lo {
			cuts = append(cuts, [2]int{lo, hi})
		}
	}
	for _, span := range spans {
		lo, hi := span.ByteStart, span.ByteEnd
		if hi <= keepStart || lo >= keepEnd {
			add(lo, hi)
			continue
		}
		add(lo, keepStart)
		add(keepEnd, hi)
	}
	slices.SortFunc(cuts, func(a, b [2]int) int {
		if a[0] != b[0] {
			return a[0] - b[0]
		}
		return a[1] - b[1]
	})
	var out strings.Builder
	pos := 0
	for _, cut := range cuts {
		lo, hi := cut[0], cut[1]
		if lo < pos {
			lo = pos
		}
		if lo >= len(text) {
			break
		}
		if hi > len(text) {
			hi = len(text)
		}
		if lo > pos {
			out.WriteString(text[pos:lo])
		}
		if hi > pos {
			pos = hi
		}
	}
	if pos < len(text) {
		out.WriteString(text[pos:])
	}
	return out.String()
}

func keptHasEnforceableAWSAccessID(ctx context.Context, sc *scanner.Scanner, text string) bool {
	dlp := sc.ScanTextForDLPInbound(ctx, text)
	if dlp.Err() != nil {
		return true
	}
	matches := make([]scanner.TextDLPMatch, 0, len(dlp.Matches))
	for _, match := range dlp.Findings() {
		if !match.IsInformational() {
			matches = append(matches, match)
		}
	}
	for _, match := range scanner.EnforceableInboundTextDLPMatches(text, matches) {
		if match.PatternName == "AWS Access ID" {
			return true
		}
	}
	return false
}

func maskInboundSpans(text string, spans []scanner.MatchSpan) string {
	slices.SortFunc(spans, func(a, b scanner.MatchSpan) int {
		if a.ByteStart != b.ByteStart {
			return a.ByteStart - b.ByteStart
		}
		return a.ByteEnd - b.ByteEnd
	})
	var out strings.Builder
	end := 0
	for i := 0; i < len(spans); {
		start, stop := spans[i].ByteStart, spans[i].ByteEnd
		i++
		// Core/config duplicates and overlapping spans describe one removal.
		for i < len(spans) && spans[i].ByteStart <= stop {
			stop = max(stop, spans[i].ByteEnd)
			i++
		}
		out.WriteString(text[end:start])
		out.WriteString(inboundMaskPlaceholder)
		end = stop
	}
	out.WriteString(text[end:])
	return out.String()
}

func dlpBlockReason(surface string, match scanner.TextDLPMatch) string {
	reason := fmt.Sprintf("pipelock DLP match on %s: %s (severity=%s)",
		surface, match.PatternName, match.Severity)
	if match.Encoded != "" {
		reason += fmt.Sprintf(" encoded=%s", match.Encoded)
	}
	if span := match.Span(); span.Valid() && span.ViewLabel != "" {
		reason += fmt.Sprintf(" view=%s", span.ViewLabel)
	}
	// An unreadable or over-limit compressed wrapper names its cause.
	if detail := match.InspectionDetail(); detail != "" {
		reason += "; " + detail
	}
	return reason
}

// extractToolInputText collapses the structured tool_input JSON value into a
// single text blob for the scanner. It reuses extract.AllStringsFromJSON so
// JSON object keys are scanned too: an agent can exfiltrate by putting secrets
// in argument names just as easily as in values. Newlines retain the existing
// injection and split-secret views; the card-only view uses spaces to preserve
// value boundaries through card normalization.
func extractToolInputText(raw json.RawMessage) (string, bool) {
	text, _, truncated := extractToolInputViews(raw)
	return text, truncated
}

func extractToolInputViews(raw json.RawMessage) (string, string, bool) {
	if len(raw) == 0 {
		return "", "", false
	}
	// Some Hermes events carry tool_input as a plain JSON string (gateway
	// text, simple shell commands). Try the string case first so we don't
	// drop into the recursive walker for what is already a leaf value.
	var asString string
	if err := json.Unmarshal(raw, &asString); err == nil {
		return asString, jsonnumber.EscapeCardBoundaries(asString), false
	}
	extracted := extract.AllStringsFromJSONResult(raw)
	strs := extracted.Strings
	if len(strs) == 0 {
		return "", "", extracted.Truncated
	}
	return strings.Join(strs, "\n"), extract.JoinCardAtoms(extracted.Atoms, " "), extracted.Truncated
}

// readAllWithCtx is io.ReadAll bounded by ctx and a byte ceiling. If ctx fires
// before the read completes, the call returns ctx.Err and the in-flight read
// goroutine finishes when the OS unblocks it (the process is one-shot, so the
// leak is harmless). Returning early lets the caller emit a block decision
// inside Hermes' hook-timeout window.
func readAllWithCtx(ctx context.Context, r io.Reader, maxBytes int64) ([]byte, error) {
	type readResult struct {
		data []byte
		err  error
	}
	ch := make(chan readResult, 1)
	go func() {
		limit := maxBytes
		if limit <= 0 {
			limit = maxHookPayloadBytes
		}
		data, err := io.ReadAll(io.LimitReader(r, limit+1))
		if err == nil && int64(len(data)) > limit {
			err = fmt.Errorf("stdin payload exceeds %d byte limit", limit)
			data = nil
		}
		ch <- readResult{data: data, err: err}
	}()
	select {
	case res := <-ch:
		return res.data, res.err
	case <-ctx.Done():
		return nil, fmt.Errorf("stdin read aborted: %w", ctx.Err())
	}
}

// emitDecision writes decision as a single JSON object plus a trailing
// newline. The newline keeps the output friendly to operators piping through
// `jq` without breaking Hermes' parse (Hermes reads until EOF and re-parses).
func emitDecision(w io.Writer, decision HookDecision) error {
	buf, err := json.Marshal(decision)
	if err != nil {
		return fmt.Errorf("pipelock hermes hook: marshal decision: %w", err)
	}
	if _, err := w.Write(append(buf, '\n')); err != nil {
		return fmt.Errorf("pipelock hermes hook: write decision: %w", err)
	}
	return nil
}
