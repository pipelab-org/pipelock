// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package decide

import (
	"context"
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/destination"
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
	Scanner  string `json:"scanner"`            // which scanner triggered (dlp, injection, policy)
	Pattern  string `json:"pattern"`            // pattern name or rule name
	Severity string `json:"severity,omitempty"` // critical, high, medium, low
	Detail   string `json:"detail,omitempty"`   // human-readable detail
	Action   string `json:"action"`             // block, warn (determines outcome)
	// core marks a finding from the built-in core credential floor, which
	// blocks even when enforce is off.
	core bool
	// inspectionIncomplete marks a scan refusal rather than a completed finding.
	inspectionIncomplete bool
	// decidingRule marks a policy rule whose own action is the policy verdict,
	// so advice in the refusal comes from the rule that refused.
	decidingRule bool
}

// Decision is the result of evaluating an Action.
type Decision struct {
	Outcome      Outcome    `json:"outcome"`
	Evidence     []Evidence `json:"evidence,omitempty"`
	UserMessage  string     `json:"user_message,omitempty"`  // shown to the user
	AgentMessage string     `json:"agent_message,omitempty"` // shown to the agent

	safeUserMessage    string
	refusedBy          string
	refusedFor         string
	refusedPolicyRules []string
	refusedSecrets     []string
	refusedUnfinished  bool
}

// Refusal names the check that refused the action and the reason, for a local
// record. Like SafeUserMessage, it never holds matched or agent-supplied text.
func (d Decision) Refusal() (scannerName, reason string) {
	if d.refusedBy == "" {
		return scanner.DecideStructuralLabel, "the tool call could not be checked"
	}
	return d.refusedBy, d.refusedFor
}

// RefusalDetails separates deciding tool policy rules, secret patterns, and
// DLP inspection-limit refusals for local hook records.
func (d Decision) RefusalDetails() (policyRules, secretPatterns []string, unfinished bool) {
	return slices.Clone(d.refusedPolicyRules), slices.Clone(d.refusedSecrets), d.refusedUnfinished
}

// SafeUserMessage returns the operator-facing message without matched values.
func (d Decision) SafeUserMessage() string {
	if d.safeUserMessage != "" {
		return d.safeUserMessage
	}
	return d.UserMessage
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
			Outcome:      Deny,
			UserMessage:  "pipelock: unknown event type",
			AgentMessage: "pipelock: unknown event type",
			Evidence:     []Evidence{{Scanner: scanner.DecideStructuralLabel, Detail: "unrecognized event kind: " + string(action.Kind), Action: config.ActionBlock}},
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
		injResult := sc.ScanResponse(context.Background(), p.Command)
		evidence = append(evidence, evidenceFromInjection(injResult, sc.ResponseAction())...)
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
		found := shellDestinationEvidence(ctx, cfg, sc, rawURL)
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

	if p.ToolInput != "" && cfg.MCPInputScanning.Enabled {
		evidence = append(evidence, evidenceFromJSONDLP(sc, scanText, p.ToolInput, argStrings)...)
		injResult := sc.ScanResponse(context.Background(), scanText)
		evidence = append(evidence, evidenceFromInjection(injResult, cfg.MCPInputScanning.Action)...)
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
//
// Text that is not a URL as written is judged by the host it names when it has
// one of the shapes readableDestinations knows. Strict mode refuses it, because
// text the shell has yet to expand can't be compared with the allowlist.
func shellDestinationEvidence(ctx context.Context, cfg *config.Config, sc *scanner.Scanner, rawURL string) []Evidence {
	if _, err := url.Parse(rawURL); err != nil && cfg.Mode != config.ModeStrict {
		if readable, ok := readableDestinations(rawURL); ok {
			evidence := coreFloorEvidence(sc, rawURL)
			for _, target := range readable {
				evidence = append(evidence, shellDestinationEvidence(ctx, cfg, sc, target)...)
			}
			return evidence
		}
	}
	host := shellDestinationHost(rawURL)
	if ip := scanner.ParseIPLiteral(host); ip != nil && shellHookMetadataOrLinkLocal(ip) {
		return shellHookFloorEvidence(host, ip)
	}
	if destination.IsCloudMetadataHost(host) {
		return []Evidence{{
			Scanner:  scanner.ScannerSSRFMetadata,
			Pattern:  "SSRF blocked: " + host + " is a cloud metadata endpoint",
			Severity: config.SeverityCritical,
			Action:   config.ActionBlock,
			core:     true,
		}}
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
		evidence = append(evidence, coreFloorEvidence(sc, floorURL)...)
	}
	return evidence
}

// coreFloorEvidence runs only the core credential floor on rawURL, which also
// reads text that does not parse as a URL.
func coreFloorEvidence(sc *scanner.Scanner, rawURL string) []Evidence {
	floor := sc.ScanURLCoreFloor(rawURL)
	if floor.Allowed {
		return nil
	}
	return []Evidence{{
		Scanner:  floor.Scanner,
		Pattern:  floor.Reason,
		Severity: config.SeverityCritical,
		Action:   config.ActionBlock,
		core:     true,
	}}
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
			injResult := sc.ScanResponse(context.Background(), scanText)
			evidence = append(evidence, evidenceFromInjection(injResult, sc.ResponseAction())...)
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
			injResult := sc.ScanResponse(context.Background(), content)
			evidence = append(evidence, evidenceFromInjection(injResult, sc.ResponseAction())...)
		}
	}

	return buildDecision(cfg, evidence)
}

// deny refuses an action for a fixed protocol reason. The agent is told the
// same reason the user sees, so a host that surfaces only the agent message
// still explains the refusal.
func deny(msg string) Decision {
	return Decision{
		Outcome:      Deny,
		UserMessage:  msg,
		AgentMessage: msg,
		refusedBy:    scanner.DecideStructuralLabel,
		refusedFor:   strings.TrimPrefix(msg, "pipelock: "),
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

	// Build a human-readable message from evidence. Several views of one
	// argument can report the same finding; name each finding once.
	var parts []string
	for _, e := range evidence {
		if !slices.Contains(parts, e.Pattern) {
			parts = append(parts, e.Pattern)
		}
	}
	summary := strings.Join(parts, ", ")

	// Warn-only findings or enforce=false: allow with advisory message. Audit
	// mode never releases incomplete typed inspection or the core credential
	// floor, matching the proxy transports.
	mustBlock := slices.ContainsFunc(evidence, evidenceRequiresBlock)
	if !mustBlock && (strictest == config.ActionWarn || !cfg.EnforceEnabled()) {
		verb := "warning"
		if !cfg.EnforceEnabled() {
			verb = "detected (enforce off)"
		}
		return Decision{
			Outcome:         Allow,
			Evidence:        evidence,
			UserMessage:     "pipelock: " + verb + " (" + summary + ")",
			AgentMessage:    "Pipelock detected a potential issue but allowed the action.",
			safeUserMessage: safeDecisionMessage(verb, messageRuleNames(evidence)),
		}
	}

	var deciding []Evidence
	for _, e := range evidence {
		if evidenceRequiresBlock(e) || (cfg.EnforceEnabled() && e.Action != config.ActionWarn) {
			deciding = append(deciding, e)
		}
	}
	names := messageRuleNames(deciding)
	guidance := refusalGuidance(deciding)
	policyRules, secretPatterns, unfinished := classifyDecidingEvidence(deciding)
	return Decision{
		Outcome:            Deny,
		Evidence:           evidence,
		UserMessage:        "pipelock: blocked (" + summary + ")" + guidance,
		AgentMessage:       blockedAgentMessage(names) + guidance,
		safeUserMessage:    safeDecisionMessage("blocked", names) + guidance,
		refusedBy:          refusingScanner(deciding, len(secretPatterns) > 0),
		refusedFor:         strings.Join(names, ", "),
		refusedPolicyRules: policyRules,
		refusedSecrets:     secretPatterns,
		refusedUnfinished:  unfinished,
	}
}

// refusingScanner names the check to record for a refusal. A secret, or content
// that could not be fully inspected, stays refused whatever another check's
// setting says, so it comes before a check the person could be told to change.
func refusingScanner(deciding []Evidence, foundSecret bool) string {
	for _, e := range deciding {
		if (e.Scanner == scanner.ScannerDLP || e.Scanner == scanner.ScannerCoreDLP) && isDLPInspectionLimitEvidence(e) != foundSecret {
			return e.Scanner
		}
	}
	return deciding[0].Scanner
}

func classifyDecidingEvidence(deciding []Evidence) (policyRules, secretPatterns []string, unfinished bool) {
	dlpInspectionLimit := false
	for _, e := range deciding {
		switch e.Scanner {
		case scanner.DecidePolicyLabel:
			if e.decidingRule && e.Pattern != "" && e.Pattern != policy.IncompletePairCheckRule && !slices.Contains(policyRules, e.Pattern) {
				policyRules = append(policyRules, e.Pattern)
			}
		case scanner.ScannerDLP, scanner.ScannerCoreDLP:
			if isDLPInspectionLimitEvidence(e) {
				dlpInspectionLimit = true
				continue
			}
			if name := dlpSecretPatternName(e.Pattern); name != "" && !slices.Contains(secretPatterns, name) {
				secretPatterns = append(secretPatterns, name)
			}
		}
	}
	return policyRules, secretPatterns, dlpInspectionLimit && len(secretPatterns) == 0
}

func isDLPInspectionLimitEvidence(e Evidence) bool {
	if e.inspectionIncomplete {
		return true
	}
	return e.Pattern == scanner.UninspectableEncodedContentPattern ||
		e.Pattern == scanner.UninspectableJSONNumberPattern ||
		strings.HasPrefix(e.Pattern, "core DLP inspection limit:")
}

func dlpSecretPatternName(pattern string) string {
	for _, prefix := range []string{"core DLP match: ", "DLP match: "} {
		if rest, ok := strings.CutPrefix(pattern, prefix); ok {
			pattern = rest
			// A decoded match ends with how it was encoded, such as " [hex]".
			if i := strings.LastIndex(pattern, ") ["); i > 0 && strings.HasSuffix(pattern, "]") {
				pattern = pattern[:i+1]
			}
			for _, suffix := range []string{" (critical)", " (high)", " (medium)", " (low)"} {
				if trimmed, ok := strings.CutSuffix(pattern, suffix); ok {
					pattern = trimmed
					break
				}
			}
			break
		}
	}
	return strings.TrimSpace(pattern)
}

// refusalGuidance returns the reason and next step for the policy rules that
// decided a block, with a leading space, or "".
func refusalGuidance(deciding []Evidence) string {
	var rules []string
	for _, e := range deciding {
		if e.Scanner == scanner.DecidePolicyLabel && e.decidingRule {
			rules = append(rules, e.Pattern)
		}
	}
	if text := policy.RefusalGuidance(rules); text != "" {
		return " " + text
	}
	return ""
}

func evidenceRequiresBlock(e Evidence) bool {
	return e.core || e.inspectionIncomplete
}

func safeDecisionMessage(verb string, names []string) string {
	message := "pipelock: " + verb
	if len(names) > 0 {
		message += " (" + strings.Join(names, ", ") + ")"
	}
	return message
}

// messageRuleNames projects evidence to safe rule names or scanner labels.
// DLP, policy, injection and structural evidence carries a fixed pattern or
// rule name. Every other scanner puts its reason text in Pattern, and that text
// quotes hostnames, subdomain labels and resolved addresses; the matched value
// can ride inside it. Those scanners are reported by their fixed label alone,
// so the agent learns which control refused it, never what it matched.
func messageRuleNames(evidence []Evidence) []string {
	var names []string
	seen := make(map[string]struct{}, len(evidence))
	for _, e := range evidence {
		name := e.Scanner
		switch e.Scanner {
		case scanner.ScannerDLP, scanner.ScannerCoreDLP, scanner.DecidePolicyLabel,
			scanner.DecideInjectionLabel, scanner.DecideStructuralLabel:
			if e.Pattern != "" {
				name = e.Pattern
			}
		}
		if _, dup := seen[name]; name == "" || dup {
			continue
		}
		seen[name] = struct{}{}
		names = append(names, name)
	}
	return names
}

// blockedAgentMessage tells the agent which controls decided the block.
func blockedAgentMessage(rules []string) string {
	const base = "This action was blocked by pipelock security scanning"
	if len(rules) == 0 {
		return base + "."
	}
	return base + " (" + strings.Join(rules, ", ") + ")."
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

func evidenceFromInjection(result scanner.ResponseScanResult, cfgAction string) []Evidence {
	if result.Failed() {
		return []Evidence{{Scanner: scanner.DecideStructuralLabel, Detail: "response scan failed: " + result.ScanError, Action: config.ActionBlock}}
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
	action := cfgAction
	if action == "" {
		action = config.ActionBlock // fail-closed default
	}
	for _, m := range result.Matches {
		ev = append(ev, Evidence{
			Scanner: scanner.DecideInjectionLabel,
			Pattern: m.PatternName,
			Detail:  m.MatchText,
			Action:  action,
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

			decidingRule: slices.Contains(verdict.DecidingRules, rule),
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
