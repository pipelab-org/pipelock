// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package decide

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/checker"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/extract"
	"github.com/luckyPipewrench/pipelock/internal/mcp/policy"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// EventKind identifies the type of agent action being evaluated.
type EventKind string

const (
	EventShellExecution EventKind = "beforeShellExecution"
	EventMCPExecution   EventKind = "beforeMCPExecution"
	EventReadFile       EventKind = "beforeReadFile"

	// Claude Code hook event kinds (tool_name values, no "before" prefix).
	EventWebFetch  EventKind = "WebFetch"
	EventWriteFile EventKind = "WriteFile"

	// EventToolUse is the generic catch-all for any tool call whose schema
	// pipelock does not parse specifically. Runs DLP + injection scanning on
	// every string extracted from tool_input.
	EventToolUse EventKind = "ToolUse"
)

// ShellPayload holds fields specific to shell execution events.
type ShellPayload struct {
	Command string `json:"command"`
	CWD     string `json:"cwd"`
}

// MCPPayload holds fields specific to MCP tool execution events.
type MCPPayload struct {
	Server    string `json:"server"`
	ToolName  string `json:"tool_name"`
	ToolInput string `json:"tool_input"` // escaped JSON string
	Command   string `json:"command"`
}

// FilePayload holds fields specific to file read events.
type FilePayload struct {
	FilePath string `json:"file_path"`
	Content  string `json:"content"`
}

// WebFetchPayload holds fields specific to URL fetch events.
type WebFetchPayload struct {
	URL string `json:"url"`
}

// WritePayload holds fields specific to file write/edit events.
type WritePayload struct {
	FilePath string `json:"file_path"`
	Content  string `json:"content"`
	// OldString is the content being replaced (Edit tool). It is intentionally
	// not scanned: it represents text already in the file, not new output from
	// the agent, so it carries no exfiltration or injection risk.
	OldString string `json:"old_string,omitempty"`
}

// ToolUsePayload holds the raw tool_input for generic catch-all scanning.
type ToolUsePayload struct {
	ToolName  string `json:"tool_name"`
	ToolInput string `json:"tool_input"` // escaped JSON string
}

// Action describes an agent action to be evaluated.
type Action struct {
	Source string    // originating IDE (e.g., "cursor")
	Kind   EventKind // event type

	// Exactly one payload is set, matching Kind.
	Shell    *ShellPayload
	MCP      *MCPPayload
	File     *FilePayload
	WebFetch *WebFetchPayload
	Write    *WritePayload
	ToolUse  *ToolUsePayload
}

// Outcome is the decision result: allow or deny.
type Outcome string

const (
	Allow Outcome = "allow"
	Deny  Outcome = "deny"
)

// Evidence records why a decision was made.
type Evidence struct {
	// checkerBlock retains external scan failures and response refusals through audit mode.
	checkerBlock bool
	Scanner      string `json:"scanner"`            // which scanner triggered (dlp, injection, policy)
	Pattern      string `json:"pattern"`            // pattern name or rule name
	Severity     string `json:"severity,omitempty"` // critical, high, medium, low
	Detail       string `json:"detail,omitempty"`   // human-readable detail
	Action       string `json:"action"`             // block, warn (determines outcome)
	// core marks a finding from the built-in core credential floor, which
	// blocks even when enforce is off.
	core bool
	// inspectionIncomplete marks a scan refusal rather than a completed finding.
	inspectionIncomplete bool
}

// Decision is the result of evaluating an Action.
type Decision struct {
	Outcome      Outcome    `json:"outcome"`
	Evidence     []Evidence `json:"evidence,omitempty"`
	UserMessage  string     `json:"user_message,omitempty"`  // shown to the user
	AgentMessage string     `json:"agent_message,omitempty"` // shown to the agent
}

// Decide evaluates an agent action against pipelock's scanning pipeline.
// policyCfg may be nil if tool policy is disabled. The cfg.Enforce flag
// controls whether block-level findings deny the action or just warn.
func Decide(ctx context.Context, cfg *config.Config, sc *scanner.Scanner, policyCfg *policy.Config, action Action) Decision {
	switch action.Kind {
	case EventShellExecution:
		return decideShell(ctx, cfg, sc, policyCfg, action.Shell)
	case EventMCPExecution:
		return decideMCP(cfg, sc, policyCfg, action.MCP)
	case EventReadFile:
		return decideFile(cfg, sc, policyCfg, action.File)
	case EventWebFetch:
		return decideWebFetch(ctx, cfg, sc, action.WebFetch)
	case EventWriteFile:
		return decideWrite(cfg, sc, policyCfg, action.Write)
	case EventToolUse:
		return decideToolUse(cfg, sc, policyCfg, action.ToolUse)
	default:
		return Decision{
			Outcome:     Deny,
			UserMessage: "pipelock: unknown event type",
			Evidence:    []Evidence{{Scanner: scanner.DecideStructuralLabel, Detail: "unrecognized event kind: " + string(action.Kind), Action: config.ActionBlock}},
		}
	}
}

func decideShell(ctx context.Context, cfg *config.Config, sc *scanner.Scanner, policyCfg *policy.Config, p *ShellPayload) Decision {
	if p == nil {
		return deny("pipelock: missing shell payload")
	}

	var evidence []Evidence

	// DLP: scan the command; informational card evidence remains a warning.
	dlpResult := sc.ScanTextForDLP(context.Background(), p.Command)
	evidence = append(evidence, evidenceFromDLP(dlpResult)...)

	// Injection: scan command for prompt injection relay.
	// sc.ResponseScanningEnabled()/ResponseAction(), not the raw config: the core
	// response patterns are the immutable floor and keep running when the
	// operator turns the optional layer off, and the action resolves to block
	// when only the floor is live.
	if sc.ResponseScanningEnabled() {
		injResult := sc.ScanHookInjection(checker.WithItemContext(context.Background(), checker.FileFields("")...), p.Command, "decide", false)
		evidence = append(evidence, evidenceFromHookInjection(injResult, sc.ResponseAction(), false)...)
	}

	// Policy: map shell execution to tool name "bash" to reuse existing rules.
	if policyCfg != nil {
		rawArgs := json.RawMessage(`{"command":` + strconv.Quote(p.Command) + `}`)
		policyVerdict := policyCfg.CheckShellCommand(p.Command, rawArgs)
		evidence = append(evidence, evidenceFromPolicy(policyVerdict)...)
	}

	// Destinations named in the command take the same URL pipeline as WebFetch.
	// A command with none keeps the decision the checks above already made.
	// A hostname is not resolved. A name that points at a private or metadata
	// address is not detected by the hook; the proxy enforces DNS-based SSRF
	// when traffic is routed through it.
	urls, over := shellDestinationURLs(p.Command)
	if over {
		evidence = append(evidence, shellURLCapEvidence())
		return buildDecision(cfg, evidence)
	}
	for _, rawURL := range urls {
		found := shellDestinationEvidence(ctx, sc, rawURL)
		for i := range found {
			// A cancelled context or a deadline is a refusal, including when
			// enforce is off. Skipping it would allow the command.
			if found[i].Scanner == scanner.ScannerContext {
				found[i].inspectionIncomplete = true
			}
		}
		evidence = append(evidence, found...)
	}

	return buildDecision(cfg, evidence)
}

func decideMCP(cfg *config.Config, sc *scanner.Scanner, policyCfg *policy.Config, p *MCPPayload) Decision {
	if p == nil {
		return deny("pipelock: missing MCP payload")
	}

	var evidence []Evidence

	// Extract all strings from tool_input for scanning. Keys and values feed
	// DLP and injection scanning; policy also matches the values on their
	// own, as the MCP proxy does (see policy.CheckToolCallJSON).
	var argStrings, policyArgs []string
	var scanText string
	if p.ToolInput != "" {
		if !json.Valid([]byte(p.ToolInput)) {
			// Malformed JSON in tool_input: block-level finding (fail-closed).
			// Still scan the raw text for diagnostic DLP/injection evidence.
			evidence = append(evidence, Evidence{
				Scanner:  scanner.DecideStructuralLabel,
				Pattern:  "Malformed MCP Input",
				Severity: config.SeverityHigh,
				Detail:   "tool_input is not valid JSON",
				Action:   config.ActionBlock,
			})
			scanText = p.ToolInput
		} else {
			extracted := ExtractAllStringsFromJSONResult(json.RawMessage(p.ToolInput))
			var valuesTruncated bool
			policyArgs, valuesTruncated = policy.ArgValues(json.RawMessage(p.ToolInput))
			if extracted.Truncated || valuesTruncated {
				evidence = append(evidence, uninspectableJSONEvidence())
			}
			argStrings = extracted.Strings
			scanText = strings.Join(argStrings, " ")
		}
	}

	// DLP retains the MCP input toggle. An explicit hook selection owns
	// injection independently; absent a selection, preserve the legacy gate.
	if p.ToolInput != "" && cfg.MCPInputScanning.Enabled {
		evidence = append(evidence, evidenceFromJSONDLP(sc, scanText, p.ToolInput, argStrings)...)
	}
	selection := sc.InjectionPolicy().For(config.InjectionSurfaceHookToolInput)
	if p.ToolInput != "" && (cfg.MCPInputScanning.Enabled || selection.Source == config.InjectionPolicySourceSurface) {
		action := cfg.MCPInputScanning.Action
		if selection.Source == config.InjectionPolicySourceSurface {
			action = selection.Mode
		}
		injResult := sc.ScanHookInjection(hookToolInputContext(p.ToolInput), scanText, "decide", false)
		evidence = append(evidence, evidenceFromHookInjection(injResult, action, false)...)
	}

	// Policy: check tool name + args. Pass raw JSON so arg_key rules can
	// scope to specific argument keys.
	if policyCfg != nil {
		var rawArgs json.RawMessage
		if p.ToolInput != "" && json.Valid([]byte(p.ToolInput)) {
			rawArgs = json.RawMessage(p.ToolInput)
		}
		policyVerdict := policyCfg.CheckToolCallJSON(p.ToolName, policyArgs, argStrings, rawArgs)
		evidence = append(evidence, evidenceFromPolicy(policyVerdict)...)
	}

	return buildDecision(cfg, evidence)
}

func decideFile(cfg *config.Config, sc *scanner.Scanner, policyCfg *policy.Config, p *FilePayload) Decision {
	if p == nil {
		return deny("pipelock: missing file payload")
	}
	return decideFileContent(cfg, sc, policyCfg, "read_file", p.FilePath, p.Content)
}

func decideWebFetch(ctx context.Context, cfg *config.Config, sc *scanner.Scanner, p *WebFetchPayload) Decision {
	if p == nil {
		return deny("pipelock: missing WebFetch payload")
	}

	// Empty URL: fail-closed on missing input.
	if p.URL == "" {
		return deny("pipelock: missing WebFetch URL")
	}

	return buildDecision(cfg, urlDestinationEvidence(ctx, sc, p.URL))
}

// shellDestinationEvidence scans one destination named in a shell command.
// A hostname is not resolved here. A name that points at a private or
// metadata address is not detected by the hook; the proxy enforces DNS-based
// SSRF when traffic is routed through it.
//
// A literal metadata or link-local address is refused before the scan. The
// shell scanner's private-literal allowlist lets every other literal private
// address through the core SSRF floor, so credential and entropy checks still
// run. Dropping the core SSRF result instead would skip those stages.
// A ws or wss destination is a WebSocket handshake over HTTP or HTTPS
// (RFC 6455 section 3), so it takes the scanner's WebSocket entry point, which
// maps the scheme the way the WebSocket proxy does, and the core floor reads
// the mapped HTTP form. Every other destination takes the same URL pipeline
// as WebFetch.
func shellDestinationEvidence(ctx context.Context, sc *scanner.Scanner, rawURL string) []Evidence {
	host := shellDestinationHost(rawURL)
	if ip := scanner.ParseIPLiteral(host); ip != nil && shellHookMetadataOrLinkLocal(ip) {
		return shellHookFloorEvidence(host, ip)
	}
	floorURL := rawURL
	var result scanner.Result
	if mapped, ok := webSocketHTTPForm(rawURL); ok {
		floorURL = mapped
		result = sc.ScanWebSocket(ctx, rawURL)
	} else {
		result = sc.Scan(ctx, rawURL)
	}
	return scanDestinationEvidence(result, sc, floorURL)
}

// webSocketHTTPForm reports whether rawURL has a ws or wss scheme and, if so,
// returns it with the scheme mapped to http or https.
func webSocketHTTPForm(rawURL string) (string, bool) {
	scheme, rest, ok := strings.Cut(rawURL, "://")
	if !ok {
		return "", false
	}
	switch strings.ToLower(scheme) {
	case "ws":
		return "http://" + rest, true
	case "wss":
		return "https://" + rest, true
	}
	return "", false
}

// urlDestinationEvidence runs the WebFetch URL pipeline. An allowed URL
// produces no evidence. When an earlier stage stops the scan, the core
// credential floor still runs, matching decideWebFetch.
func urlDestinationEvidence(ctx context.Context, sc *scanner.Scanner, rawURL string) []Evidence {
	return scanDestinationEvidence(sc.Scan(ctx, rawURL), sc, rawURL)
}

// scanDestinationEvidence turns one URL scan result into evidence, adding the
// core floor's finding for floorURL when an earlier stage stopped the scan.
func scanDestinationEvidence(result scanner.Result, sc *scanner.Scanner, floorURL string) []Evidence {
	if result.Allowed {
		return nil
	}

	core := scanner.IsCoreCriticalResult(result)
	evidence := []Evidence{{
		Scanner:  result.Scanner,
		Pattern:  result.Reason,
		Severity: config.SeverityHigh,
		Action:   config.ActionBlock,
		core:     core,
	}}
	// The URL scan stops at its first failing stage, so check the core floor
	// directly when an earlier stage refused the URL. Its own evidence entry
	// names the credential, which is why the request stays denied in audit
	// mode even though the earlier stage alone would only warn.
	if !core {
		if floor := sc.ScanURLCoreFloor(floorURL); !floor.Allowed {
			evidence = append(evidence, Evidence{
				Scanner:  floor.Scanner,
				Pattern:  floor.Reason,
				Severity: config.SeverityCritical,
				Action:   config.ActionBlock,
				core:     true,
			})
		}
	}
	return evidence
}

func decideWrite(cfg *config.Config, sc *scanner.Scanner, policyCfg *policy.Config, p *WritePayload) Decision {
	if p == nil {
		return deny("pipelock: missing WriteFile payload")
	}
	return decideFileContent(cfg, sc, policyCfg, "write_file", p.FilePath, p.Content)
}

// decideToolUse is the generic catch-all path for tool calls whose schema
// pipelock does not parse specifically. It extracts every string from
// tool_input and runs DLP + injection scanning, so unknown tools cannot
// silently exfiltrate secrets or relay prompt injection. Malformed JSON is a
// block-level finding (fail-closed).
func decideToolUse(cfg *config.Config, sc *scanner.Scanner, policyCfg *policy.Config, p *ToolUsePayload) Decision {
	if p == nil {
		return deny("pipelock: missing ToolUse payload")
	}

	var evidence []Evidence
	var argStrings, policyArgs []string
	var rawArgs json.RawMessage
	var scanText string

	if p.ToolInput != "" {
		if !json.Valid([]byte(p.ToolInput)) {
			evidence = append(evidence, Evidence{
				Scanner:  scanner.DecideStructuralLabel,
				Pattern:  "Malformed Tool Input",
				Severity: config.SeverityHigh,
				Detail:   "tool_input is not valid JSON",
				Action:   config.ActionBlock,
			})
			scanText = p.ToolInput
		} else {
			rawArgs = json.RawMessage(p.ToolInput)
			extracted := ExtractAllStringsFromJSONResult(rawArgs)
			var valuesTruncated bool
			policyArgs, valuesTruncated = policy.ArgValues(rawArgs)
			if extracted.Truncated || valuesTruncated {
				evidence = append(evidence, uninspectableJSONEvidence())
			}
			argStrings = extracted.Strings
			scanText = strings.Join(argStrings, " ")
		}
	}

	if p.ToolInput != "" {
		evidence = append(evidence, evidenceFromJSONDLP(sc, scanText, p.ToolInput, argStrings)...)

		if sc.ResponseScanningEnabled() {
			injResult := sc.ScanHookInjection(hookToolInputContext(p.ToolInput), scanText, "decide", false)
			evidence = append(evidence, evidenceFromHookInjection(injResult, sc.ResponseAction(), false)...)
		}
	}

	if policyCfg != nil {
		policyVerdict := policyCfg.CheckToolCallJSON(p.ToolName, policyArgs, argStrings, rawArgs)
		evidence = append(evidence, evidenceFromPolicy(policyVerdict)...)
	}

	return buildDecision(cfg, evidence)
}

// decideFileContent is the shared logic for file read and write events.
// It runs policy checks (using toolName to distinguish read vs write rules),
// then DLP and injection scanning on the file content.
func decideFileContent(cfg *config.Config, sc *scanner.Scanner, policyCfg *policy.Config, toolName, filePath, content string) Decision {
	var evidence []Evidence

	if policyCfg != nil {
		// Synthesize raw JSON so arg_key rules can scope to file_path.
		rawArgs := json.RawMessage(`{"file_path":` + strconv.Quote(filePath) + `}`)
		policyVerdict := policyCfg.CheckToolCallWithArgs(toolName, []string{filePath}, rawArgs)
		evidence = append(evidence, evidenceFromPolicy(policyVerdict)...)
	}

	if content != "" {
		dlpResult := sc.ScanTextForDLP(context.Background(), content)
		evidence = append(evidence, evidenceFromDLP(dlpResult)...)

		if sc.ResponseScanningEnabled() {
			injResult := sc.ScanHookInjection(checker.WithItemContext(context.Background(), checker.FileFields(filePath)...), content, "decide", toolName == "read_file")
			evidence = append(evidence, evidenceFromHookInjection(injResult, sc.ResponseAction(), toolName == "read_file")...)
		}
	}

	return buildDecision(cfg, evidence)
}

func deny(msg string) Decision {
	return Decision{
		Outcome:     Deny,
		UserMessage: msg,
	}
}

// buildDecision determines the outcome from evidence, respecting action
// semantics (block vs warn) and the enforce flag.
func buildDecision(cfg *config.Config, evidence []Evidence) Decision {
	if len(evidence) == 0 {
		return Decision{Outcome: Allow}
	}

	// Find the strictest action across all evidence.
	strictest := ""
	for _, e := range evidence {
		strictest = policy.StricterAction(strictest, e.Action)
	}

	// Build a human-readable message from evidence.
	var parts []string
	for _, e := range evidence {
		parts = append(parts, e.Pattern)
	}
	summary := strings.Join(parts, ", ")

	// Warn-only findings or enforce=false: allow with advisory message. Audit
	// mode never releases incomplete typed inspection or the core credential
	// floor, matching the proxy transports.
	mustBlock := slices.ContainsFunc(evidence, func(e Evidence) bool { return e.core || e.inspectionIncomplete || e.checkerBlock })
	if !mustBlock && (strictest == config.ActionWarn || !cfg.EnforceEnabled()) {
		verb := "warning"
		if !cfg.EnforceEnabled() {
			verb = "detected (enforce off)"
		}
		return Decision{
			Outcome:      Allow,
			Evidence:     evidence,
			UserMessage:  "pipelock: " + verb + " (" + summary + ")",
			AgentMessage: "Pipelock detected a potential issue but allowed the action.",
		}
	}

	return Decision{
		Outcome:      Deny,
		Evidence:     evidence,
		UserMessage:  "pipelock: blocked (" + summary + ")",
		AgentMessage: "This action was blocked by pipelock security scanning.",
	}
}

// evidenceFromJSONDLP preserves scalar boundaries in synthetic argument joins.
// The existing extractor keeps its limits and string-only injection/policy view.
func evidenceFromJSONDLP(sc *scanner.Scanner, text, raw string, values []string) []Evidence {
	if !json.Valid([]byte(raw)) {
		return evidenceFromDLP(sc.ScanTextForDLP(context.Background(), text))
	}
	atoms := extract.AllStringsFromJSONResult(json.RawMessage(raw)).Atoms
	cardView := extract.JoinCardAtoms(atoms, " ")
	result := sc.ScanTextForDLPWithTypedCardView(context.Background(), text, cardView)
	evidence := evidenceFromDLP(result)
	for _, value := range values {
		evidence = append(evidence, evidenceFromDLP(sc.ScanTextForDLP(context.Background(), value))...)
	}
	evidence = append(evidence, evidenceFromDLP(scanner.TextDLPResult{Matches: sc.ScanJSONCardRuns(context.Background(), raw)})...)
	return evidence
}

func evidenceFromDLP(result scanner.TextDLPResult) []Evidence {
	var ev []Evidence
	for _, m := range result.Findings() {
		action := config.ActionBlock
		if m.IsInformational() {
			action = config.ActionWarn
		}
		ev = append(ev, Evidence{
			Scanner:              scanner.ScannerDLP,
			Pattern:              m.PatternName,
			Severity:             m.Severity,
			Action:               action,
			core:                 scanner.IsCoreCriticalMatch(m),
			inspectionIncomplete: m.IsInspectionLimit(),
		})
	}
	return ev
}

// evidenceFromHookInjection preserves the side's existing audit policy. Completed
// request findings are observed with enforce=false; external response refusals
// and checker failures keep their unconditional refusal.
func evidenceFromHookInjection(result scanner.ResponseScanResult, cfgAction string, inbound bool) []Evidence {
	evidence := evidenceFromInjection(result, cfgAction)
	if !inbound && !result.Failed() {
		for i := range evidence {
			evidence[i].checkerBlock = false
		}
	}
	return evidence
}

func evidenceFromInjection(result scanner.ResponseScanResult, cfgAction string) []Evidence {
	if result.Failed() {
		return []Evidence{{Scanner: scanner.DecideStructuralLabel, Detail: "response scan failed: " + result.ScanError, Action: config.ActionBlock, checkerBlock: result.Assessment.Checker != "" && result.Assessment.Checker != scanner.InjectionCheckerBasic}}
	}
	// Global warn-only wording findings are advisory evidence: they surface to
	// the user without enforcing, and never carry the matched text.
	var ev []Evidence
	for _, m := range result.WarnedMatches {
		ev = append(ev, Evidence{
			Scanner: scanner.DecideInjectionLabel,
			Pattern: m.PatternName,
			Detail:  "prompt_injection_detection: warn-only",
			Action:  config.ActionWarn,
		})
	}
	if result.Clean {
		return ev
	}
	action := result.EnforcementAction(cfgAction)
	if action == "" {
		action = config.ActionBlock // fail-closed default
	}
	for _, m := range result.Matches {
		ev = append(ev, Evidence{
			Scanner:      scanner.DecideInjectionLabel,
			Pattern:      m.PatternName,
			Detail:       m.MatchText,
			Action:       action,
			checkerBlock: result.CheckerBlocked(),
		})
	}
	return ev
}

func uninspectableJSONEvidence() Evidence {
	return Evidence{
		Scanner:  scanner.DecideStructuralLabel,
		Pattern:  "Uninspectable JSON",
		Severity: config.SeverityCritical,
		Detail:   "tool_input exceeds maximum inspectable JSON depth or size",
		Action:   config.ActionBlock,
	}
}

func evidenceFromPolicy(verdict policy.Verdict) []Evidence {
	if !verdict.Matched {
		return nil
	}
	action := verdict.Action
	if action == "" {
		action = config.ActionBlock // fail-closed default
	}
	var ev []Evidence
	for _, rule := range verdict.Rules {
		sev := "high"
		if action == config.ActionWarn {
			sev = "medium"
		}
		detail := "action=" + action
		if rule == policy.IncompletePairCheckRule && len(verdict.IncompleteRules) > 0 {
			detail += "; rules=" + strings.Join(verdict.IncompleteRules, ", ")
		}
		ev = append(ev, Evidence{
			Scanner:  scanner.DecidePolicyLabel,
			Pattern:  rule,
			Severity: sev,
			Detail:   detail,
			Action:   action,
		})
	}
	return ev
}

// IncompleteCheckLine returns a log line naming the tool policy rules whose
// check could not rule out a match, or "" when there are none. Hooks write
// it to stderr so a warn verdict still leaves a record.
func IncompleteCheckLine(d Decision) string {
	for _, e := range d.Evidence {
		if e.Scanner == scanner.DecidePolicyLabel && e.Pattern == policy.IncompletePairCheckRule {
			return "pipelock: " + policy.IncompletePairCheckRule + " (" + e.Detail + ")"
		}
	}
	return ""
}

// hookFilePathKeys are the tool-input keys hook clients use to name a file.
var hookFilePathKeys = []string{"file_path", "path", "notebook_path"}

// hookToolInputContext derives checker file categories from a hook's tool
// input. Only the categories leave this function, never the path itself.
func hookToolInputContext(toolInput string) context.Context {
	unparseable := []checker.ContextValue{
		checker.AbsentField(checker.FieldFileKind, checker.AbsentUnparseable),
		checker.AbsentField(checker.FieldPathRole, checker.AbsentUnparseable),
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal([]byte(toolInput), &fields) != nil || fields == nil {
		// fields stays nil for a top-level JSON null.
		return checker.WithItemContext(context.Background(), unparseable...)
	}
	for _, key := range hookFilePathKeys {
		raw, present := fields[key]
		if !present {
			continue
		}
		var path string
		if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || json.Unmarshal(raw, &path) != nil {
			// A path key whose value isn't a string (null included) can't be classified.
			return checker.WithItemContext(context.Background(), unparseable...)
		}
		if path != "" {
			return checker.WithItemContext(context.Background(), checker.FileFields(path)...)
		}
	}
	return checker.WithItemContext(context.Background(), checker.FileFields("")...)
}
