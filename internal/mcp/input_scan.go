// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"

	"golang.org/x/net/idna"

	"github.com/luckyPipewrench/pipelock/internal/addressprotect"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/egressobserve"
	"github.com/luckyPipewrench/pipelock/internal/extract"
	"github.com/luckyPipewrench/pipelock/internal/jsonnumber"
	"github.com/luckyPipewrench/pipelock/internal/mcp/jsonrpc"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
	"github.com/luckyPipewrench/pipelock/internal/redact"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

const uninspectableJSONDepthReason = "input exceeds maximum inspectable nesting depth"

const uninspectableSplitSecretFieldsReason = "input exceeds maximum inspectable split-secret fields"

// redactedDLPMarker is appended to an MCP input verdict's reasons when a
// finding survives only because redaction scrubbed it (RedactedDLPOnly). It
// tells an operator reading the warn log that the credential was removed before
// forwarding rather than leaked, distinguishing this warn from a raw residual.
const redactedDLPMarker = "redacted"

// restoreRedactedDLPEvidence repairs the evidence surface when argument
// redaction scrubbed a DLP finding out of an MCP input request. When the
// pre-redaction scan matched DLP patterns (preRedactionDLP), redaction actually
// rewrote content (the report applied at least one redaction), and the
// post-redaction rescan came back clean, the request still forwards scrubbed --
// but taking the all-clean path would credit the session a clean request and
// emit no warning, no capture verdict, and an allow receipt, silently dropping
// the original match from every evidence surface. This restores the
// pre-redaction findings on the verdict as the configured action so the
// downstream dirty path records them, matching the request-body floor's
// RedactedDLPOnly handling in internal/proxy/bodyscan.go.
//
// It never changes the block/forward decision. The immutable core floor already
// ran on the redacted payload (preRedactionBlock plus the post-redaction
// mcpInputVerdictAction), and this path is only reached when the configured
// action is non-blocking, so the retained findings carry that same non-blocking
// action -- evidence is repaired, enforcement is untouched.
func restoreRedactedDLPEvidence(verdict InputVerdict, preRedactionDLP []scanner.TextDLPMatch, report *redact.Report, configuredAction string) InputVerdict {
	if !verdict.Clean || len(preRedactionDLP) == 0 {
		return verdict
	}
	if report == nil || !report.Applied || report.TotalRedactions == 0 {
		return verdict
	}
	verdict.Clean = false
	verdict.Matches = preRedactionDLP
	verdict.RedactedDLPOnly = true
	verdict.Action = configuredAction
	return verdict
}

// extractToolCallName extracts the tool name from a tools/call JSON-RPC request.
// Returns "" if the message is not a tools/call or the name cannot be extracted.
func extractToolCallName(line []byte) string {
	var req struct {
		Method string `json:"method"`
		Params struct {
			Name string `json:"name"`
		} `json:"params"`
	}
	if json.Unmarshal(line, &req) != nil {
		return ""
	}
	if req.Method != methodToolsCall {
		return ""
	}
	return req.Params.Name
}

// extractToolCallArgs extracts the raw arguments JSON from a tools/call
// request for denial-of-wallet tracking. Returns empty string if not a
// tools/call or if arguments are absent.
func extractToolCallArgs(line []byte) string {
	var req struct {
		Method string `json:"method"`
		Params struct {
			Arguments json.RawMessage `json:"arguments"`
		} `json:"params"`
	}
	if json.Unmarshal(line, &req) != nil || req.Method != methodToolsCall {
		return ""
	}
	return string(req.Params.Arguments)
}

func withMCPRequestWarnContext(ctx context.Context, resource string) context.Context {
	if resource == "" {
		return ctx
	}
	wc := scanner.DLPWarnContextFromCtx(ctx)
	if wc.Transport == "" {
		return ctx
	}
	wc.Method = mcpWarnMethod
	wc.Resource = resource
	return scanner.WithDLPWarnContext(ctx, wc)
}

func mcpWarnResource(method string, line []byte) string {
	if method == methodToolsCall {
		if toolName := extractToolCallName(line); toolName != "" {
			return toolName
		}
	}
	return method
}

func mcpInputVerdictAction(action string, dlpMatches []scanner.TextDLPMatch, injMatches []scanner.ResponseMatch) string {
	// Immutable core credential floor: a core-critical credential (a class the
	// operator cannot suppress) hard-blocks regardless of the configured MCP
	// input action, matching the request-body floor. Fail direction: if the
	// floor predicate cannot classify a match it treats it as non-core and the
	// configured action still applies below, but a positive core match here can
	// only ever raise the action to block, never lower it. On the redaction
	// path the floor decision is deferred to the post-redaction rescan (see
	// preRedactionBlock), so this call sees the redacted bytes and blocks only a
	// core credential redaction failed to scrub.
	if scanner.ContainsCoreCriticalMatch(dlpMatches) {
		return config.ActionBlock
	}
	return mcpContentActionIgnoringCoreFloor(action, dlpMatches, injMatches)
}

// mcpContentActionIgnoringCoreFloor resolves the MCP input content action for a
// dirty verdict WITHOUT applying the immutable core credential floor. It still
// force-blocks other non-suppressible content reasons: hostname exfiltration,
// incomplete typed JSON inspection, and uninspectable split-secret verdicts. It
// otherwise follows the configured action for any DLP/injection finding. The
// pre-redaction gate uses this to ask "would this verdict block for a reason
// redaction cannot fix", treating a core credential as an ordinary finding that
// redaction may scrub.
func mcpContentActionIgnoringCoreFloor(action string, dlpMatches []scanner.TextDLPMatch, injMatches []scanner.ResponseMatch) string {
	if scanner.HasInspectionLimit(dlpMatches) || scanner.ContainsHostnameExfilMatch(dlpMatches) {
		return config.ActionBlock
	}
	for _, match := range dlpMatches {
		if match.PatternName == uninspectableSplitSecretFieldsReason {
			return config.ActionBlock
		}
	}
	if len(dlpMatches) > 0 || len(injMatches) > 0 {
		if len(injMatches) == 0 {
			return scanner.CardRunAction(dlpMatches, action)
		}
		return action
	}
	return ""
}

// resolveInputVerdictAction merges the DLP/injection action, the strictest
// address-finding action, and resource-URL findings into a single effective
// verdict action, applying the precedence both dirty-verdict paths in
// scanRequestForAgent use: URL findings always force block, and an address
// block overrides a non-block content action.
func resolveInputVerdictAction(action string, dlpMatches []scanner.TextDLPMatch, injMatches []scanner.ResponseMatch, addrFindings []addressprotect.Finding, urlFindings []scanner.Result) string {
	return mergeInputVerdictAction(mcpInputVerdictAction(action, dlpMatches, injMatches), addrFindings, urlFindings)
}

// mergeInputVerdictAction folds the address-finding and resource-URL escalations
// into an already-resolved content action. URL findings always force block; an
// address block overrides a non-block content action.
func mergeInputVerdictAction(contentAction string, addrFindings []addressprotect.Finding, urlFindings []scanner.Result) string {
	verdictAction := contentAction
	if addrAction := addressprotect.StrictestAction(addrFindings); addrAction != "" {
		if verdictAction == "" || addrAction == config.ActionBlock {
			verdictAction = addrAction
		}
	}
	if len(urlFindings) > 0 {
		verdictAction = config.ActionBlock
	}
	return verdictAction
}

// preRedactionBlock reports whether the pre-redaction content scan must block a
// request outright, before argument redaction runs. It mirrors the request-body
// floor (internal/proxy shouldHardBlockBodyCriticalDLP): the immutable core
// credential floor is the one block reason redaction can remove, so when the
// core floor is the ONLY thing forcing the block, the decision is deferred to
// the post-redaction rescan, which re-applies the floor to the redacted bytes.
//
// The reduction treats a core-critical match as an ORDINARY finding that
// follows the configured action rather than force-blocking. So under a warn
// configured action a core-only verdict collapses to warn and defers to
// redaction; under a block configured action it stays block (the operator asked
// to block findings, and redaction rescue does not override that) exactly as a
// non-core critical would. Every other effective-block reason -- a parse or scan
// error, a resource URL finding, a hostname-exfil DLP match, an uninspectable
// split-secret verdict, or an address block -- is not something argument
// redaction rewrites, so it keeps the pre-redaction block.
//
// Fail direction: a warn-mode request whose block is core-floor-only forwards
// ONLY if redaction then scrubs the credential and the post-redaction rescan is
// clean; if redaction is absent, incomplete, or the rescan still finds a core
// match, the post-redaction path blocks. A core-critical match from multi-field
// split-secret reassembly never defers here because per-scalar redaction cannot
// scrub a credential spread across separate fields. Any non-core block reason,
// and any block-mode finding, still short-circuits here.
func preRedactionBlock(verdict InputVerdict, configuredAction string) bool {
	if inputVerdictEffectiveAction(verdict, configuredAction) != config.ActionBlock {
		return false
	}
	if verdict.splitCoreDLP {
		return true
	}
	reduced := verdict
	reduced.Action = mergeInputVerdictAction(
		mcpContentActionIgnoringCoreFloor(configuredAction, verdict.Matches, verdict.Inject),
		verdict.AddressFindings,
		verdict.URLFindings,
	)
	return inputVerdictEffectiveAction(reduced, configuredAction) == config.ActionBlock
}

func inputVerdictEffectiveAction(verdict InputVerdict, configuredAction string) string {
	if verdict.Error != "" {
		return config.ActionBlock
	}
	if len(verdict.URLFindings) > 0 {
		return config.ActionBlock
	}
	if verdict.Action != "" {
		return verdict.Action
	}
	contentAction := ""
	if len(verdict.Matches) > 0 || len(verdict.Inject) > 0 {
		contentAction = configuredAction
	}
	if len(verdict.AddressFindings) == 0 {
		return contentAction
	}
	addrAction := addressprotect.StrictestAction(verdict.AddressFindings)
	if addrAction == config.ActionBlock {
		return config.ActionBlock
	}
	if contentAction != "" {
		return contentAction
	}
	if addrAction != "" {
		return addrAction
	}
	return configuredAction
}

func scanMCPResourceURI(ctx context.Context, method string, params json.RawMessage, sc *scanner.Scanner) []scanner.Result {
	if sc == nil || method != methodResourcesRead {
		return nil
	}
	trimmed := bytes.TrimSpace(params)
	if len(trimmed) == 0 || string(trimmed) == jsonrpc.Null {
		return mcpResourceURIParserFinding("missing resources/read params")
	}
	if err := redact.NoDuplicateJSONKeys(trimmed); err != nil {
		return mcpResourceURIParserFinding("resources/read params: " + messageParseRefusalReason(err))
	}
	var req struct {
		URI string `json:"uri"`
	}
	if err := json.Unmarshal(trimmed, &req); err != nil {
		return mcpResourceURIParserFinding("invalid resources/read params: expected an object with a string uri")
	}
	uri := strings.TrimSpace(req.URI)
	if uri == "" {
		return mcpResourceURIParserFinding("missing resources/read uri")
	}
	view, ok, err := httpResourceURLView(uri)
	if !ok {
		return nil
	}
	if err != nil {
		return mcpResourceURIParserFinding("invalid resource URL host")
	}
	// Preserve checks on a submitted HTTP(S) URL without consuming a second
	// rate-limit slot. The resolved view below records the actual request.
	lower := strings.ToLower(uri)
	if view != uri && (strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")) {
		preflightCheck := egressMetrics(ctx).BeginEgressCheck()
		result := sc.ScanPreflight(ctx, uri)
		preflightCheck.Finish(egressobserve.URL(result))
		egressTracker(ctx).observe(resourceSite, egressobserve.URL(result), nil)
		if !result.Allowed {
			return []scanner.Result{result}
		}
	}
	resourceCheck := egressMetrics(ctx).BeginEgressCheck()
	result := sc.Scan(ctx, view)
	resourceCheck.Finish(egressobserve.URL(result))
	egressTracker(ctx).observe(resourceSite, egressobserve.URL(result), nil)
	if !result.Allowed {
		return []scanner.Result{result}
	}
	return nil
}

// httpResourceURLView returns the HTTP(S) URL a WHATWG URL reader makes of
// uri, or false when that reader would not treat it as HTTP(S). It applies
// the standard's input preprocessing and its separator handling for special
// schemes before the authority.
func httpResourceURLView(uri string) (string, bool, error) {
	s := normalize.URLInput(uri)
	colon := strings.IndexByte(s, ':')
	if colon <= 0 {
		return "", false, nil
	}
	scheme := strings.ToLower(s[:colon])
	if scheme != "http" && scheme != "https" {
		return "", false, nil
	}
	rest := strings.TrimLeft(s[colon+1:], `/\`)
	end := strings.IndexAny(rest, "?#")
	if end < 0 {
		end = len(rest)
	}
	rest = strings.ReplaceAll(rest[:end], `\`, "/") + rest[end:]
	authority, err := asciiAuthorityHost(rest)
	return scheme + "://" + authority, true, err
}

// WHATWG URL Standard, domain parser ToASCII with beStrict=false. The shared
// destination.LookupASCII profile validates configured DNS names using STD3;
// URL hosts also permit characters such as underscores. Keep this local to the
// resource URL view rather than changing configured-domain matching.
var resourceHostIDNAProfile = idna.New(
	idna.MapForLookup(),
	idna.BidiRule(),
	idna.CheckHyphens(false),
	idna.StrictDomainName(false),
)

// asciiAuthorityHost rewrites the host of rest (authority, then any path,
// query or fragment) the way the WHATWG host parser reads a host that is not
// plain ASCII: percent-decoded, then mapped with UTS 46, so an ideographic full
// stop or a full-width digit reads as the address it names and meets the
// literal-address floor. An IPv6 literal, a host with neither a non-ASCII byte
// nor an escape come back unchanged. A rejected mapping returns an error so
// the caller cannot mistake an uninspected destination for a clean resource.
func asciiAuthorityHost(rest string) (string, error) {
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	authority, tail := rest[:end], rest[end:]
	at := strings.LastIndexByte(authority, '@')
	userinfo, hostport := authority[:at+1], authority[at+1:]
	if strings.HasPrefix(hostport, "[") {
		return rest, nil
	}
	host, port := hostport, ""
	if colon := strings.LastIndexByte(hostport, ':'); colon >= 0 {
		host, port = hostport[:colon], hostport[colon:]
	}
	if !strings.ContainsFunc(host, func(r rune) bool { return r >= 0x80 || r == '%' }) {
		return rest, nil
	}
	ascii, err := resourceHostIDNAProfile.ToASCII(normalize.PercentUnescapePartial(host))
	if err != nil || ascii == "" {
		return "", fmt.Errorf("host mapping failed")
	}
	return userinfo + ascii + port + tail, nil
}

func mcpResourceURIParserFinding(reason string) []scanner.Result {
	return []scanner.Result{{
		Allowed: false,
		Reason:  reason,
		Scanner: scanner.ScannerParser,
	}}
}

// ScanRequest parses a JSON-RPC 2.0 request and scans its params for
// DLP patterns, injection patterns, and env secret leaks. Fail-closed
// on parse errors (configurable via onParseError).
func ScanRequest(ctx context.Context, line []byte, sc *scanner.Scanner, action, onParseError string) InputVerdict {
	return scanRequestForAgent(ctx, line, sc, action, onParseError, "")
}

// scanFieldsForInjection adds a scan of each field to the scan of the joined text.
// The first wording finding decides the wording verdict. A scan that didn't finish
// overrides it wherever it occurs, because a finding in one field says nothing
// about what could not be read in another.
func scanFieldsForInjection(ctx context.Context, sc *scanner.Scanner, fields []string, joined scanner.ResponseScanResult) scanner.ResponseScanResult {
	result := joined
	for _, field := range fields {
		if result.Failed() {
			break
		}
		r := sc.ScanRequestFieldForInjection(ctx, field)
		switch {
		case r.Failed():
			result = r
		case result.Clean:
			assessment := mergeInputViewAssessment(result, field, r)
			result.Assessment = assessment
			if !r.Clean {
				result = r
			}
		}
	}
	return result
}

func incompleteInputVerdict(id json.RawMessage, method, reason string, dlp scanner.TextDLPResult) InputVerdict {
	found, _ := mcpEgressMatches(dlp.Findings())
	return InputVerdict{
		ID: id, Method: method, Action: config.ActionBlock,
		Error: "response scan incomplete: " + reason, partialDLP: found,
	}
}

func scanRequestForAgent(ctx context.Context, line []byte, sc *scanner.Scanner, action, onParseError, agentID string) (final InputVerdict) {
	ctx = stdioFieldContext(ctx)
	// Detect batch request (JSON array).
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		ctx = withMCPRequestWarnContext(ctx, "batch")
		return scanRequestBatch(ctx, trimmed, sc, action, onParseError, agentID)
	}
	// The field, joined, pairwise and raw scans overlap within this one
	// message. Share exact decodes, leaving each scan its own allowance,
	// finding order and warning context. Batch members enter separately.
	ctx, release := scanner.WithSharedDecodes(ctx)
	defer release()
	return scanSingleInput(ctx, trimmed, sc, action, onParseError, agentID)
}

func scanSingleInput(ctx context.Context, trimmed []byte, sc *scanner.Scanner, action, onParseError, agentID string) (final InputVerdict) {
	recoveredID := recoverTopLevelJSONRPCID(trimmed)

	// Fail closed on duplicate envelope keys before json.Unmarshal would
	// silently collapse them. A duplicate `method` or `params` lets an
	// attacker hide a tools/call with secret-bearing arguments behind a
	// benign sibling that wins last-wins, while upstream first-wins
	// parsers still see the real attack. external review C-1.
	//
	// Every key-validation error fails closed before structural parsing.
	if err := jsonrpc.ValidateMessageKeys(trimmed); err != nil {
		verdict := InputVerdict{ID: recoveredID, Clean: false, Action: config.ActionBlock}
		if !redact.IsDuplicateKeyBlock(err) {
			// Retain raw content diagnostics, but never forward guard failures.
			verdict = scanRawBeforeForward(ctx, trimmed, sc, action)
			verdict.ID = recoveredID
			verdict.Clean = false
			verdict.Action = config.ActionBlock
		}
		verdict.Error = messageParseRefusalReason(err)
		return verdict
	}

	var rpc jsonrpc.RPCResponse // Reuse struct - has Method and Params fields.
	if err := json.Unmarshal(trimmed, &rpc); err != nil {
		if onParseError == config.ActionForward {
			// Still scan raw text for secrets/injection before forwarding.
			return scanRawBeforeForward(ctx, trimmed, sc, action)
		}
		return InputVerdict{ID: recoveredID, Clean: false, Error: messageParseRefusalReason(err)}
	}

	if rpc.JSONRPC != jsonrpc.Version {
		if onParseError == config.ActionForward {
			// Still scan raw text for secrets/injection before forwarding.
			return scanRawBeforeForward(ctx, trimmed, sc, action)
		}
		return InputVerdict{
			ID:    rpc.ID,
			Clean: false,
			Error: "not a JSON-RPC 2.0 message",
		}
	}

	ctx = withMCPRequestWarnContext(ctx, mcpWarnResource(rpc.Method, trimmed))

	// No params - but result/error/unknown fields may carry exfiltrable
	// content (e.g., a compromised agent sending response-shaped messages).
	// Extract individual string values and scan each one separately so that
	// encoded-secret detection (base64, hex) works on field values, not on
	// the whole JSON blob (which is never valid base64/hex as a unit).
	if len(rpc.Params) == 0 || string(rpc.Params) == jsonrpc.Null {
		raw := string(trimmed)

		// Extract individual strings for per-field encoded DLP checks.
		extracted := extract.AllStringsFromJSONResult(trimmed)
		if extracted.Truncated {
			return InputVerdict{ID: rpc.ID, Method: rpc.Method, Clean: false, Action: config.ActionBlock, Error: uninspectableJSONDepthReason}
		}
		strs := extracted.Strings
		ctx = scanner.WithStructuredCompressionSources(ctx, strs)
		cards := extracted.CardStrings
		joined := joinStrings(strs)

		// Run DLP on joined strings first (catches raw patterns).
		dlpResult := sc.ScanTextForDLPWithTypedCardView(ctx, joined, extract.JoinCardAtoms(extracted.Atoms, " "))

		// Catch secrets split across multiple JSON fields.
		dlpResult, partial, view, _, splitCoreDLP := scanInputSplit(ctx, sc, dlpResult, inputSplitViews{raw: trimmed, joined: joined, atoms: extracted.Atoms})
		defer egressTracker(ctx).observeInput(&view, &final)
		if partial {
			defer func() { final.partialDLP = true }()
		}
		if splitCoreDLP {
			defer func() { final.splitCoreDLP = true }()
		}

		// Scan each extracted string individually for encoded secrets
		// (base64, hex). The joined string is not valid base64/hex as a
		// unit, so encoding checks only work on individual field values.
		if dlpResult.Clean || scanner.OnlyInformational(dlpResult.Findings()) {
			for i, s := range strs {
				if r := sc.ScanRequestFieldForDLP(ctx, s, cards[i]); r.Err() != nil || len(r.Findings()) > 0 {
					dlpResult = mergeInputDLP(dlpResult, r)
					if scanner.HasEnforcingMatch(r.Matches) {
						break
					}
				}
			}
		}

		// Fall back to scanning full raw JSON for DLP patterns that span
		// across JSON structure (catches patterns split by JSON syntax).
		// Also unescape JSON \uXXXX sequences so DLP patterns match
		// secrets encoded with JSON unicode escapes (parser differential fix).
		if dlpResult.Clean || scanner.OnlyInformational(dlpResult.Findings()) {
			if len(dlpResult.Matches) == 0 && len(dlpResult.InformationalMatches) == 0 {
				view = rawSite
			}
			dlpResult = mergeInputDLP(dlpResult, sc.ScanRequestFieldForDLP(ctx, raw, jsonnumber.CardView(raw, extract.MaxExtractDepth)))
		}
		if dlpResult.Clean || scanner.OnlyInformational(dlpResult.Findings()) {
			if unescaped := unescapeJSONUnicode(raw); unescaped != raw {
				dlpResult = mergeInputDLP(dlpResult, sc.ScanRequestFieldForDLP(ctx, unescaped, unescapeJSONUnicode(jsonnumber.CardView(raw, extract.MaxExtractDepth))))
			}
		}

		// Run injection patterns on the full raw text (injection patterns
		// match phrases, not encoded blobs -- full text is appropriate).
		injResult := sc.ScanRequestFieldForInjection(ctx, raw)

		// Also scan each extracted string individually for encoded injection
		// (e.g. base64-encoded phrases) that don't decode in the full blob.
		injResult = scanFieldsForInjection(ctx, sc, strs, injResult)

		if err := dlpResult.Err(); err != nil {
			return incompleteInputVerdict(rpc.ID, rpc.Method, err.Error(), dlpResult)
		}
		if injResult.Failed() {
			return incompleteInputVerdict(rpc.ID, rpc.Method, injResult.ScanError, dlpResult)
		}

		// Address poisoning detection. Empty agentID means global allowlist only.
		var addrFindings []addressprotect.Finding
		if checker := sc.AddressChecker(); checker != nil {
			addrResult := checker.CheckText(joined, agentID)
			if len(addrResult.Findings) > 0 {
				addrFindings = addrResult.Findings
			}
		}
		urlFindings := scanMCPResourceURI(ctx, rpc.Method, rpc.Params, sc)

		if len(dlpResult.Findings()) == 0 && injResult.Clean && len(addrFindings) == 0 && len(urlFindings) == 0 {
			return InputVerdict{ID: rpc.ID, Method: rpc.Method, Clean: true, Assessment: injResult.RecoveryAssessment()}
		}
		var dlpMatches []scanner.TextDLPMatch
		var injMatches []scanner.ResponseMatch
		if len(dlpResult.Findings()) > 0 {
			dlpMatches = dlpResult.Findings()
		}
		if !injResult.Clean {
			injMatches = injResult.Matches
		}

		// Resolve strictest action: DLP/injection use MCP input action,
		// address findings carry their own per-verdict action.
		verdictAction := resolveInputVerdictAction(action, dlpMatches, injMatches, addrFindings, urlFindings)

		return InputVerdict{
			ID:              rpc.ID,
			Method:          rpc.Method,
			Clean:           false,
			Action:          verdictAction,
			Matches:         dlpMatches,
			Inject:          injMatches,
			URLFindings:     urlFindings,
			AddressFindings: addrFindings,
		}
	}

	// The forwarded envelope can contain extension fields outside params.
	// Inspect all of it before treating the request as clean.
	extracted := extract.AllStringsFromJSONResult(trimmed)
	if extracted.Truncated {
		return InputVerdict{ID: rpc.ID, Method: rpc.Method, Clean: false, Action: config.ActionBlock, Error: uninspectableJSONDepthReason}
	}
	strs := extracted.Strings
	ctx = scanner.WithStructuredCompressionSources(ctx, strs)
	cards := extracted.CardStrings
	atoms := extracted.Atoms
	if len(strs) == 0 {
		// Fallback: serialize params to string for non-string JSON values.
		strs = []string{string(rpc.Params)}
		cards = []string{jsonnumber.CardView(string(rpc.Params), extract.MaxExtractDepth)}
		atoms = []extract.DLPAtom{{Text: strs[0], Card: cards[0]}}
	}

	baseCount := len(strs)

	// Include method name and ID in DLP scan - agents can exfiltrate
	// secrets by encoding them into method names or request IDs.
	if rpc.Method != "" {
		strs = append(strs, rpc.Method)
		cards = append(cards, rpc.Method)
		atoms = append(atoms, extract.DLPAtom{Text: rpc.Method, Card: rpc.Method})
	}
	if len(rpc.ID) > 0 && string(rpc.ID) != jsonrpc.Null {
		strs = append(strs, string(rpc.ID))
		cardID := jsonnumber.CardView(string(rpc.ID), extract.MaxExtractDepth)
		cards = append(cards, cardID)
		idRaw := bytes.TrimSpace(rpc.ID)
		idNumber := len(idRaw) > 0 && (idRaw[0] == '-' || idRaw[0] >= '0' && idRaw[0] <= '9')
		atoms = append(atoms, extract.DLPAtom{Text: string(rpc.ID), Card: cardID, Number: idNumber})
	}

	joined := joinStrings(strs)

	// Run DLP patterns + env leak checks.
	dlpResult := sc.ScanTextForDLPWithTypedCardView(ctx, joined, extract.JoinCardAtoms(atoms, " "))

	// Catch secrets split across multiple JSON fields.
	dlpResult, partial, view, allInArgs, splitCoreDLP := scanInputSplit(ctx, sc, dlpResult, inputSplitViews{
		raw: trimmed, joined: joined, atoms: extracted.Atoms,
		method: rpc.Method, strs: strs, baseCount: baseCount,
	})
	defer egressTracker(ctx).observeInput(&view, &final)
	if partial {
		defer func() { final.partialDLP = true }()
	}
	if splitCoreDLP {
		defer func() { final.splitCoreDLP = true }()
	}

	// Scan each extracted string individually for encoded secrets (base64,
	// hex). The joined string is not valid base64/hex as a unit, so encoding
	// checks only work on individual field values.
	if dlpResult.Clean || scanner.OnlyInformational(dlpResult.Findings()) {
		hadFinding := len(dlpResult.Matches)+len(dlpResult.InformationalMatches) > 0
		for i, s := range strs {
			if r := sc.ScanRequestFieldForDLP(ctx, s, cards[i]); r.Err() != nil || len(r.Findings()) > 0 {
				dlpResult = mergeInputDLP(dlpResult, r)
				if len(r.Findings()) > 0 {
					inArgs := rpc.Method == methodToolsCall && i < len(allInArgs) && allInArgs[i]
					if !hadFinding {
						if inArgs {
							view = argumentsSite
						} else {
							view = rawSite
						}
						hadFinding = true
					} else if !inArgs {
						view = rawSite
					}
				}
			}
		}
	}
	if dlpResult.Clean || scanner.OnlyInformational(dlpResult.Findings()) {
		rawRes := sc.ScanRequestFieldForDLP(ctx, string(trimmed), jsonnumber.CardView(string(trimmed), extract.MaxExtractDepth))
		if len(rawRes.Findings()) > 0 || (len(dlpResult.Matches) == 0 && len(dlpResult.InformationalMatches) == 0) {
			view = rawSite
		}
		dlpResult = mergeInputDLP(dlpResult, rawRes)
	}
	if dlpResult.Clean || scanner.OnlyInformational(dlpResult.Findings()) {
		if unescaped := unescapeJSONUnicode(string(trimmed)); unescaped != string(trimmed) {
			unescapedRes := sc.ScanRequestFieldForDLP(ctx, unescaped, unescapeJSONUnicode(jsonnumber.CardView(string(trimmed), extract.MaxExtractDepth)))
			if len(unescapedRes.Findings()) > 0 {
				view = rawSite
			}
			dlpResult = mergeInputDLP(dlpResult, unescapedRes)
		}
	}

	// Run injection patterns (reuses response scanning patterns).
	// First scan joined text for injection phrases that span fields.
	// strs repeats the method after the last parameter for the DLP views. That
	// copy is not on the wire there, so a tool named "phone_call" followed by
	// it would read as the instruction "call tools/call". The envelope strings
	// already hold the method and ID where the sender put them. An unknown
	// method is sender-chosen text, so it keeps the full join.
	injJoined := joined
	if isStandardMCPMethod(rpc.Method) && len(extracted.Strings) > 0 {
		injJoined = joinStrings(extracted.Strings)
	}
	injResult := sc.ScanRequestFieldForInjection(ctx, injJoined)

	// Also scan each extracted string individually for injection. Catches
	// encoded injection (e.g. base64) in a single field that doesn't decode
	// cleanly when concatenated with other fields.
	injResult = scanFieldsForInjection(ctx, sc, strs, injResult)

	if err := dlpResult.Err(); err != nil {
		return incompleteInputVerdict(rpc.ID, rpc.Method, err.Error(), dlpResult)
	}
	if injResult.Failed() {
		return incompleteInputVerdict(rpc.ID, rpc.Method, injResult.ScanError, dlpResult)
	}

	var dlpMatches []scanner.TextDLPMatch
	var injMatches []scanner.ResponseMatch

	if len(dlpResult.Findings()) > 0 {
		dlpMatches = dlpResult.Findings()
	}
	if !injResult.Clean {
		injMatches = injResult.Matches
	}

	// Run address poisoning detection alongside DLP.
	var addrFindings []addressprotect.Finding
	if checker := sc.AddressChecker(); checker != nil {
		addrResult := checker.CheckText(joined, agentID)
		if len(addrResult.Findings) > 0 {
			addrFindings = addrResult.Findings
		}
	}
	urlFindings := scanMCPResourceURI(ctx, rpc.Method, rpc.Params, sc)

	if len(dlpMatches) == 0 && len(injMatches) == 0 && len(addrFindings) == 0 && len(urlFindings) == 0 {
		return InputVerdict{ID: rpc.ID, Method: rpc.Method, Clean: true, Assessment: injResult.RecoveryAssessment()}
	}

	// Resolve the strictest action: DLP/injection use the MCP input action,
	// address findings carry their own per-verdict action (block or warn).
	// The strictest across all finding types wins.
	verdictAction := resolveInputVerdictAction(action, dlpMatches, injMatches, addrFindings, urlFindings)

	return InputVerdict{
		ID:              rpc.ID,
		Method:          rpc.Method,
		Clean:           false,
		Action:          verdictAction,
		Matches:         dlpMatches,
		Inject:          injMatches,
		URLFindings:     urlFindings,
		AddressFindings: addrFindings,
	}
}

// scanRawBeforeForward scans the raw bytes of an unparseable request for
// DLP patterns and injection before forwarding in on_parse_error=forward mode.
// This prevents malformed JSON from being a trivial bypass for all scanning.
// Extracts individual strings for per-field encoded DLP checks (base64, hex).
func scanRawBeforeForward(ctx context.Context, raw []byte, sc *scanner.Scanner, action string) (final InputVerdict) {
	text := string(raw)
	recoveredID := recoverTopLevelJSONRPCID(bytes.TrimSpace(raw))

	// Extract individual strings for encoded DLP checks.
	extracted := extract.AllStringsFromJSONResult(raw)
	if extracted.Truncated {
		return InputVerdict{ID: recoveredID, Clean: false, Action: config.ActionBlock, Error: uninspectableJSONDepthReason}
	}
	strs := extracted.Strings
	// Keep field boundaries for compressed-carrier checks, as the parsed
	// request paths do: joined and split-secret views are not wire carriers.
	ctx = scanner.WithStructuredCompressionSources(ctx, strs)
	cards := extracted.CardStrings
	joined := joinStrings(strs)

	dlpResult := sc.ScanTextForDLPWithTypedCardView(ctx, joined, extract.JoinCardAtoms(extracted.Atoms, " "))

	// Catch secrets split across multiple JSON fields.
	dlpResult, partial, view, _, splitCoreDLP := scanInputSplit(ctx, sc, dlpResult, inputSplitViews{raw: raw, joined: joined, atoms: extracted.Atoms})
	defer egressTracker(ctx).observeInput(&view, &final)
	if partial {
		defer func() { final.partialDLP = true }()
	}
	if splitCoreDLP {
		defer func() { final.splitCoreDLP = true }()
	}

	// Scan each extracted string individually for encoded secrets.
	if dlpResult.Clean || scanner.OnlyInformational(dlpResult.Findings()) {
		for i, s := range strs {
			if r := sc.ScanRequestFieldForDLP(ctx, s, cards[i]); r.Err() != nil || len(r.Findings()) > 0 {
				dlpResult = mergeInputDLP(dlpResult, r)
			}
		}
	}

	// Fall back to full raw text for cross-structure patterns.
	if dlpResult.Clean || scanner.OnlyInformational(dlpResult.Findings()) {
		if len(dlpResult.Matches) == 0 && len(dlpResult.InformationalMatches) == 0 {
			view = rawSite
		}
		dlpResult = mergeInputDLP(dlpResult, sc.ScanRequestFieldForDLP(ctx, text, jsonnumber.CardView(text, extract.MaxExtractDepth)))
	}
	// JSON unicode unescape: resolve \uXXXX sequences in raw text so DLP
	// patterns match secrets encoded with JSON unicode escapes.
	if dlpResult.Clean || scanner.OnlyInformational(dlpResult.Findings()) {
		if unescaped := unescapeJSONUnicode(text); unescaped != text {
			dlpResult = mergeInputDLP(dlpResult, sc.ScanRequestFieldForDLP(ctx, unescaped, unescapeJSONUnicode(jsonnumber.CardView(string(raw), extract.MaxExtractDepth))))
		}
	}

	injResult := sc.ScanRequestFieldForInjection(ctx, text)

	// JSON unicode unescape for injection scanning: same parser differential
	// fix as DLP above. \u0069gnore → "ignore" must be caught.
	if !injResult.Failed() {
		if unescaped := unescapeJSONUnicode(text); unescaped != text {
			r := sc.ScanRequestFieldForInjection(ctx, unescaped)
			if injResult.Clean || r.Failed() {
				assessment := injResult.RecoveryAssessment().Merge(r.RecoveryAssessment())
				injResult = r
				injResult.Assessment = assessment
			}
		}
	}

	// Also scan each extracted string individually for encoded injection
	// (e.g. base64-encoded phrases) that don't decode in the full blob.
	injResult = scanFieldsForInjection(ctx, sc, strs, injResult)

	if err := dlpResult.Err(); err != nil {
		return incompleteInputVerdict(recoveredID, "", err.Error(), dlpResult)
	}
	if injResult.Failed() {
		return incompleteInputVerdict(recoveredID, "", injResult.ScanError, dlpResult)
	}

	var dlpMatches []scanner.TextDLPMatch
	var injMatches []scanner.ResponseMatch

	if len(dlpResult.Findings()) > 0 {
		dlpMatches = dlpResult.Findings()
	}
	if !injResult.Clean {
		injMatches = injResult.Matches
	}

	if len(dlpMatches) == 0 && len(injMatches) == 0 {
		return InputVerdict{ID: recoveredID, Clean: true, Assessment: injResult.RecoveryAssessment()}
	}

	return InputVerdict{
		ID:      recoveredID,
		Clean:   false,
		Action:  mcpInputVerdictAction(action, dlpMatches, injMatches),
		Matches: dlpMatches,
		Inject:  injMatches,
	}
}

// mergeInputViewAssessment folds one extracted string into the request's
// assessment. A blank view with no assessment neither adds nor removes coverage.
// A configured pattern can still match blank text; retain that finding even
// when warn policy permits delivery.
func mergeInputViewAssessment(aggregate scanner.ResponseScanResult, view string, viewResult scanner.ResponseScanResult) scanner.InjectionAssessment {
	if scanner.BlankViewAddsNoCoverage(view, viewResult) {
		return aggregate.RecoveryAssessment()
	}
	return aggregate.RecoveryAssessment().Merge(viewResult.RecoveryAssessment())
}

// scanRequestBatch scans a JSON-RPC 2.0 batch request (array of requests).
func scanRequestBatch(ctx context.Context, line []byte, sc *scanner.Scanner, action, onParseError, agentID string) InputVerdict {
	var batch []json.RawMessage
	if err := json.Unmarshal(line, &batch); err != nil {
		if onParseError == config.ActionForward {
			return scanRawBeforeForward(ctx, line, sc, action)
		}
		return InputVerdict{Clean: false, Error: messageParseRefusalReason(err)}
	}

	if len(batch) == 0 {
		return InputVerdict{Clean: true}
	}

	var assessment scanner.InjectionAssessment
	var allDLP []scanner.TextDLPMatch
	var allInj []scanner.ResponseMatch
	var allURL []scanner.Result
	var allAddr []addressprotect.Finding
	var firstID json.RawMessage
	var hasError, partialDLP, splitCoreDLP bool
	var firstError string
	var batchAction string // track strictest action across batch elements

	for i, elem := range batch {
		v := scanRequestForAgent(ctx, elem, sc, action, onParseError, agentID)
		if i == 0 {
			assessment = v.Assessment
		} else {
			assessment = assessment.Merge(v.Assessment)
		}
		if firstID == nil && len(v.ID) > 0 {
			firstID = v.ID
		}
		if v.Action != "" {
			if batchAction == "" {
				batchAction = v.Action
			} else if v.Action == config.ActionBlock {
				batchAction = config.ActionBlock
			}
		}
		partialDLP = partialDLP || v.partialDLP
		splitCoreDLP = splitCoreDLP || v.splitCoreDLP
		if v.Error != "" {
			hasError = true
			if firstError == "" {
				firstError = v.Error
			}
		}
		if !v.Clean && v.Error == "" {
			allDLP = append(allDLP, v.Matches...)
			allInj = append(allInj, v.Inject...)
			allURL = append(allURL, v.URLFindings...)
			allAddr = append(allAddr, v.AddressFindings...)
		}
	}

	if len(allDLP) == 0 && len(allInj) == 0 && len(allURL) == 0 && len(allAddr) == 0 {
		if hasError {
			errText := "one or more batch elements failed to parse"
			if firstError == uninspectableJSONDepthReason {
				errText = uninspectableJSONDepthReason
			}
			return InputVerdict{ID: firstID, Clean: false, Action: batchAction, Error: errText, partialDLP: partialDLP}
		}
		return InputVerdict{ID: firstID, Clean: true, Assessment: assessment}
	}
	if batchAction == "" {
		batchAction = action
	}
	v := InputVerdict{
		ID: firstID, Clean: false, Action: batchAction, partialDLP: partialDLP, splitCoreDLP: splitCoreDLP,
		Matches: allDLP, Inject: allInj, URLFindings: allURL, AddressFindings: allAddr,
	}
	if hasError {
		v.Error = "one or more batch elements also failed to parse"
	}
	return v
}

// maxPairwiseSplitFields caps exhaustive pairwise split-secret scanning.
// The pairwise strategy is O(n^2), so larger inputs cannot be safely inspected
// without a first-class denial. Sampling a subset would create an evasion gap.
const maxPairwiseSplitFields = 64

// maxPairwiseSplitWorkBytes bounds the bytes the pairwise scan hands to text
// DLP, the same 8 MiB the scanner allows one scan to expand to while decoding.
// Every value is joined with every other one in both orders, so the same
// payload costs more the more fields it is spread across.
const maxPairwiseSplitWorkBytes = 8 * 1024 * 1024

// pairwiseSplitUnboundedValues is the number of extracted strings up to which
// the work bound does not apply. A tools/call with one or two string arguments
// extracts at most five: the protocol version, the method, the tool name and
// either a string id with one argument or two arguments. At that count the
// pairwise scan costs at most eight times the message, which the transport
// size limit already bounds, and refusing it would refuse an ordinary call
// that carries one large value.
const pairwiseSplitUnboundedValues = 5

// pairwiseSplitWorkExceeded reports whether the pairwise scan of vals would
// pass maxPairwiseSplitWorkBytes.
func pairwiseSplitWorkExceeded(vals []string) bool {
	var n, total int
	for _, v := range vals {
		if v != "" {
			n++
			total += len(v)
		}
	}
	return n > pairwiseSplitUnboundedValues && 2*(n-1)*total > maxPairwiseSplitWorkBytes
}

// scanSplitSecret checks for secrets split across multiple JSON fields.
// The bool preserves an earlier detection for diagnostics when an inspection
// limit replaces the result used for the verdict.
// Strategies:
//  1. Sorted-key concatenation: joins all string values in deterministic sorted-key order.
//  2. Written-order concatenation: joins string values in JSON wire order (and checks
//     repeated-field-name AWS key splits) so multi-field splits whose keys defeat
//     alphabetical sort are still reassembled.
//  3. Pairwise concatenation: tries both orderings (a+b, b+a) for every pair
//     of field values, catching 2-field splits regardless of order.
//
// The pass stops only when another view cannot change enforcement. An ordinary
// enforcing finding does not stop it, because a warn or audit-mode request
// would then forward a core credential split across its other fields.
func scanSplitSecret(ctx context.Context, raw json.RawMessage, joined string, sc *scanner.Scanner, result scanner.TextDLPResult) (scanner.TextDLPResult, bool) {
	res, partial, _, _ := scanSplitSecretWithProvenance(ctx, raw, joined, extract.AllStringsFromJSONResult(raw).Atoms, sc, result, nil)
	return res, partial
}

type writtenFieldGroup struct {
	vals   []string
	inArgs []bool
}

type writtenStringsExtraction struct {
	vals      []string
	inArgs    []bool
	byKey     []writtenFieldGroup
	truncated bool
}

// extractWrittenStringsWithArgFlags walks raw JSON in wire order, returning
// string values (excluding object keys), per-value params.arguments membership
// flags matching mcpToolsCallArgFlags, and repeated-key value groups for
// array-of-objects split detection. An array element belongs to the field that
// holds the array. The top-level protocol version is fixed metadata, so it is
// left out: many clients write it right after params, where it would extend a
// URL that ends the last argument. The sorted and pairwise views still hold it.
func extractWrittenStringsWithArgFlags(raw json.RawMessage) writtenStringsExtraction {
	if len(raw) == 0 || !json.Valid(raw) {
		return writtenStringsExtraction{}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	type frame struct {
		object    bool
		expectKey bool
		key       string // an array keeps the name of the field that holds it
		inParams  bool
		inArgs    bool
	}
	var stack []frame
	var vals []string
	var inArgs []bool
	byKeyIndex := make(map[string]int)
	var byKey []writtenFieldGroup
	depth := 0
	truncated := false

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return writtenStringsExtraction{}
		}
		switch v := tok.(type) {
		case json.Delim:
			switch v {
			case '{', '[':
				var childInParams, childInArgs bool
				var childKey string
				if len(stack) > 0 {
					parent := stack[len(stack)-1]
					if v == '[' {
						childKey = parent.key
					}
					if parent.object {
						childInParams = depth == 1 && parent.key == "params"
						childInArgs = parent.inArgs || (parent.inParams && parent.key == "arguments")
					} else {
						childInArgs = parent.inArgs
					}
				}
				depth++
				stack = append(stack, frame{
					object:    v == '{',
					expectKey: v == '{',
					key:       childKey,
					inParams:  childInParams,
					inArgs:    childInArgs,
				})
				if depth > extract.MaxExtractDepth+1 {
					truncated = true
				}
			case '}', ']':
				if depth > 0 {
					depth--
					stack = stack[:len(stack)-1]
				}
			}
		case string:
			isKey := len(stack) > 0 && stack[len(stack)-1].object && stack[len(stack)-1].expectKey
			if isKey {
				stack[len(stack)-1].key = v
				stack[len(stack)-1].expectKey = false
				continue
			}
			var owner frame
			if len(stack) > 0 {
				owner = stack[len(stack)-1]
			}
			isVersion := depth == 1 && owner.object && owner.key == "jsonrpc" && v == jsonrpc.Version
			if depth > extract.MaxExtractDepth {
				truncated = true
			} else if !isVersion {
				valInArgs := owner.inArgs || (owner.object && owner.inParams && owner.key == "arguments")
				vals = append(vals, v)
				inArgs = append(inArgs, valInArgs)
				idx, ok := byKeyIndex[owner.key]
				if !ok {
					idx = len(byKey)
					byKeyIndex[owner.key] = idx
					byKey = append(byKey, writtenFieldGroup{})
				}
				byKey[idx].vals = append(byKey[idx].vals, v)
				byKey[idx].inArgs = append(byKey[idx].inArgs, valInArgs)
			}
		case json.Number, bool, nil:
			if depth > extract.MaxExtractDepth {
				truncated = true
			}
		}
		if len(stack) > 0 && stack[len(stack)-1].object && !stack[len(stack)-1].expectKey {
			stack[len(stack)-1].expectKey = true
		}
	}
	return writtenStringsExtraction{
		vals:      vals,
		inArgs:    inArgs,
		byKey:     byKey,
		truncated: truncated,
	}
}

// splitAWSKeyIDs returns the AWS key IDs split over the group's values, and
// those that its values inside params.arguments hold without help from outside.
func (g writtenFieldGroup) splitAWSKeyIDs(ctx context.Context) (ids, inArgs []string) {
	ids = scanner.SplitAWSAccessKeyIDsWithContext(ctx, g.vals)
	if len(ids) == 0 || !slices.Contains(g.inArgs, true) {
		return ids, nil
	}
	if !slices.Contains(g.inArgs, false) {
		return ids, ids
	}
	var inside []string
	for i, v := range g.vals {
		if g.inArgs[i] {
			inside = append(inside, v)
		}
	}
	return ids, scanner.SplitAWSAccessKeyIDsWithContext(ctx, inside)
}

// splitScanSettled reports whether result already refuses the request whatever
// the configured action is, apart from a core credential that redaction removes
// before the post-redaction rescan runs this pass again.
func splitScanSettled(result scanner.TextDLPResult) bool {
	return result.Incomplete ||
		scanner.ContainsCoreCriticalMatch(result.Matches) ||
		scanner.HasInspectionLimit(result.Matches)
}

// splitLimitResult refuses a payload the split pass cannot inspect. Earlier
// enforcing findings stay on the verdict; an informational-only history is
// reported through the returned flag instead.
func splitLimitResult(prior scanner.TextDLPResult, reason string) (scanner.TextDLPResult, bool) {
	found, _ := mcpEgressMatches(prior.Findings())
	var matches []scanner.TextDLPMatch
	if scanner.HasEnforcingMatch(prior.Matches) {
		matches = slices.Clone(prior.Matches)
	}
	return scanner.TextDLPResult{
		Clean: false,
		Matches: append(matches, scanner.TextDLPMatch{
			PatternName: reason,
			Severity:    config.SeverityCritical,
		}),
	}, found
}

func scanSplitSecretWithProvenance(ctx context.Context, raw json.RawMessage, joined string, cardAtoms []extract.DLPAtom, sc *scanner.Scanner, result scanner.TextDLPResult, valInArgs []bool) (scanner.TextDLPResult, bool, bool, bool) {
	if splitScanSettled(result) {
		return result, false, false, false
	}
	extracted, versionIndex := jsonrpc.ExtractStringsWithVersion(raw)
	if extracted.Truncated {
		limited, found := splitLimitResult(result, uninspectableJSONDepthReason)
		return limited, found, false, false
	}
	vals := extracted.Strings
	if len(vals) <= 1 {
		return result, false, false, false
	}

	matchedAny := false
	allMatchedInArgs := true
	splitCoreDLP := false
	recordMatch := func(r scanner.TextDLPResult, inArgsOK bool) bool {
		matchedAny = true
		allMatchedInArgs = allMatchedInArgs && inArgsOK
		if scanner.ContainsCoreCriticalMatch(r.Findings()) {
			splitCoreDLP = true
		}
		return allMatchedInArgs
	}

	// Strategy 1: sorted-key concatenation (catches N-field splits in sorted order).
	concat := strings.Join(vals, "")
	if concat != joined {
		if r := sc.ScanTextForDLPWithTypedCardView(scanner.WithJoinedText(ctx, vals...), concat, extract.JoinCardAtoms(cardAtoms, "")); r.Err() != nil || len(r.Findings()) > 0 {
			result = mergeInputDLP(result, r)
			concatIndices := splitMatchedIndices(vals, r)
			inArgsOK := recordMatch(r, mcpIndicesAllInArguments(concatIndices, valInArgs, len(vals)))
			if splitScanSettled(result) {
				return result, false, inArgsOK, splitCoreDLP
			}
		}
	}

	// Strategy 2: written-order concatenation and repeated-key AWS split parity
	// (mirrors bodyscan.go so 3+ field splits whose keys defeat alphabetical sort
	// or sit in repeated array-object fields are still reassembled).
	written := extractWrittenStringsWithArgFlags(raw)
	if written.truncated {
		limited, found := splitLimitResult(result, uninspectableJSONDepthReason)
		return limited, found, false, false
	}
	if len(written.vals) > 1 {
		writtenConcat := strings.Join(written.vals, "")
		if writtenConcat != concat && writtenConcat != joined {
			if r := sc.ScanTextForDLPWithTypedCardView(scanner.WithJoinedText(ctx, written.vals...), writtenConcat, ""); r.Err() != nil || len(r.Findings()) > 0 {
				result = mergeInputDLP(result, r)
				writtenIndices := splitMatchedIndices(written.vals, r)
				inArgsOK := recordMatch(r, mcpIndicesAllInArguments(writtenIndices, written.inArgs, len(written.vals)))
				if splitScanSettled(result) {
					return result, false, inArgsOK, splitCoreDLP
				}
			}
		}
		if len(written.byKey) > 1 {
			for _, group := range written.byKey {
				ids, idsInArgs := group.splitAWSKeyIDs(ctx)
				for _, id := range ids {
					if r := sc.ScanTextForDLPWithTypedCardView(ctx, id, ""); r.Err() != nil || len(r.Findings()) > 0 {
						result = mergeInputDLP(result, r)
						inArgsOK := recordMatch(r, slices.Contains(idsInArgs, id))
						if splitScanSettled(result) {
							return result, false, inArgsOK, splitCoreDLP
						}
					}
				}
			}
		}
	}

	if len(vals) > maxPairwiseSplitFields || pairwiseSplitWorkExceeded(vals) {
		limited, found := splitLimitResult(result, uninspectableSplitSecretFieldsReason)
		// A core match found above keeps its split origin past this limit.
		return limited, found, false, splitCoreDLP
	}

	// Strategy 3: pairwise concatenation (catches 2-field splits regardless of key order).
	scanPair := func(left, right int) scanner.TextDLPResult {
		if right == versionIndex {
			return sc.ScanTextForDLPWithProtocolSuffix(ctx, vals[left], vals[right])
		}
		return sc.ScanTextForDLPWithTypedCardView(scanner.WithJoinedText(ctx, vals[left], vals[right]), vals[left]+vals[right], "")
	}
	for i := 0; i < len(vals); i++ {
		if len(vals[i]) == 0 {
			continue
		}
		for j := i + 1; j < len(vals); j++ {
			if len(vals[j]) == 0 {
				continue
			}
			// Generic cards use the source-ordered typed sequence above. Pairwise
			// reconstruction belongs only to other credential detectors; it must
			// not erase keys or scalar interruptions or reverse card pieces.
			if r := scanPair(i, j); r.Err() != nil || len(r.Findings()) > 0 {
				result = mergeInputDLP(result, r)
				inArgsOK := recordMatch(r, mcpIndicesAllInArguments([]int{i, j}, valInArgs, len(vals)))
				if splitScanSettled(result) {
					return result, false, inArgsOK, splitCoreDLP
				}
			}
			if r := scanPair(j, i); r.Err() != nil || len(r.Findings()) > 0 {
				result = mergeInputDLP(result, r)
				inArgsOK := recordMatch(r, mcpIndicesAllInArguments([]int{j, i}, valInArgs, len(vals)))
				if splitScanSettled(result) {
					return result, false, inArgsOK, splitCoreDLP
				}
			}
		}
	}

	return result, false, matchedAny && allMatchedInArgs, splitCoreDLP
}

func splitMatchedIndices(vals []string, r scanner.TextDLPResult) []int {
	var matched []int
	seen := make([]bool, len(vals))
	for _, m := range r.Findings() {
		if m.IsInspectionLimit() {
			continue
		}
		span := m.Span()
		if span.ViewLabel != scanner.ViewDLPNormalized {
			continue
		}
		if span.ByteStart < 0 || span.ByteEnd <= span.ByteStart {
			return nil
		}
		pos := 0
		for i, v := range vals {
			end := pos + len(normalize.ForDLP(v))
			if end > span.ByteStart && pos < span.ByteEnd && !seen[i] {
				seen[i] = true
				matched = append(matched, i)
			}
			pos = end
		}
	}
	return matched
}

// mergeInputDLP retains informational evidence while later views find stricter matches.
func mergeInputDLP(prior, next scanner.TextDLPResult) scanner.TextDLPResult {
	prior.Matches = appendUniqueA2ADLPFindings(prior.Matches, next.Matches)
	prior.InformationalMatches = append(prior.InformationalMatches, next.InformationalMatches...)
	prior.Incomplete = prior.Incomplete || next.Incomplete
	prior.Clean = !prior.Incomplete && !scanner.HasEnforcingMatch(prior.Matches)
	return prior
}

// A stdio connection has one caller. Keep its clean fields separate from
// authenticated HTTP scopes, which always contain a NUL separator.
func stdioFieldContext(ctx context.Context) context.Context {
	wc := scanner.DLPWarnContextFromCtx(ctx)
	if wc.Transport != transportMCPStdio || strings.ContainsRune(wc.Agent, 0) {
		return ctx
	}
	return scanner.WithCleanScanScope(ctx, "stdio:"+wc.Agent)
}
