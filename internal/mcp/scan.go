// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package mcp provides scanning of MCP (Model Context Protocol) JSON-RPC 2.0
// responses for prompt injection and inbound generic credentials. It extracts
// text content from tool result blocks and runs the response and inbound-DLP
// scanners for pattern matching.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/checker"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/extract"
	"github.com/luckyPipewrench/pipelock/internal/jsonnumber"
	"github.com/luckyPipewrench/pipelock/internal/mcp/jsonrpc"
	"github.com/luckyPipewrench/pipelock/internal/mcp/provenance"
	"github.com/luckyPipewrench/pipelock/internal/mcp/tools"
	"github.com/luckyPipewrench/pipelock/internal/mcp/transport"
	"github.com/luckyPipewrench/pipelock/internal/redact"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

// ResponseScanOptions carries per-server suppression context for stdio MCP
// response scanning. It mirrors GenericSSEScanOptions (the SSE transport) so
// the stdio transport reaches suppression parity: an operator can suppress a
// named response-scan pattern for a specific MCP server's responses without
// weakening scanning for any other server. The zero value preserves prior
// (no-suppression) behavior, so existing callers are unaffected.
type ResponseScanOptions struct {
	// Context carries scanner observation attribution. Its cancellation is
	// detached so it cannot change a verdict.
	Context context.Context
	// Target identifies the MCP server's response surface for suppress-rule
	// matching, e.g. "mcp://code-assistant/response". Empty disables target-scoped
	// suppression (an empty target matches no path-scoped suppress entry).
	Target string
	// Suppress holds the operator's suppress rules (config Suppress list).
	Suppress []config.SuppressEntry
	// ActionOverride is the effective MCP response-scan action for this server.
	// Empty preserves scanner.ResponseAction() for diagnostic callers; the
	// runtime proxy sets this from the fail-closed trust class decision.
	ActionOverride string
	// TrustClass is the effective response trust class used for operator logs.
	// Empty is treated as untrusted.
	TrustClass string
	// OnDroppedDLP receives a deliberately non-enforced inbound DLP match.
	// Runtime callers connect it to audit and metrics; nil preserves diagnostic
	// scan behavior and can never affect the verdict.
	OnDroppedDLP func(scanner.TextDLPMatch, string)
	// OnSuppressedResponse receives a response-scanning match removed by a
	// destination-scoped suppression. It is observational only.
	OnSuppressedResponse func(scanner.ResponseMatch)

	// OnObservedCoreResponse receives a core-floor finding that a declared
	// operator exception downgraded from block to observe. It is separate from
	// OnSuppressedResponse because ordinary suppression cannot reach the
	// immutable floor, so the two must stay distinguishable in evidence.
	OnObservedCoreResponse func(scanner.ObservedCoreMatch)
}

// scanContext returns the attribution context with cancellation detached. A
// canceled caller must not turn an unfinished scan into a "response scan
// failed" block or a tool finding; verdicts match a context.Background scan.
func (o ResponseScanOptions) scanContext() context.Context {
	if o.Context != nil {
		return context.WithoutCancel(o.Context)
	}
	return context.Background()
}

// ScanResponse parses a single JSON-RPC 2.0 response and scans its text
// content for prompt injection and enforceable inbound DLP. Parse errors produce
// a verdict with Clean=false and the Error field set. Both result content and
// error messages are scanned. Server notifications (method+params, no id) are
// also scanned. Batch responses (JSON arrays) are detected and each element
// scanned individually.
func ScanResponse(line []byte, sc *scanner.Scanner) jsonrpc.ScanVerdict {
	return ScanResponseOpts(line, sc, ResponseScanOptions{})
}

// ScanResponseInjection parses an MCP response and scans only for prompt
// injection. Callers that separately scan outbound DLP with a contextual warn
// hook use this to avoid emitting an unscoped duplicate DLP warning.
func ScanResponseInjection(line []byte, sc *scanner.Scanner) jsonrpc.ScanVerdict {
	return scanResponseOpts(line, sc, ResponseScanOptions{}, false)
}

// ScanResponseOpts is ScanResponse with per-server suppression context. The
// stdio MCP forwarding path passes the server's Target and the operator's
// Suppress rules so a response-scan false positive can be remediated for one
// server without a global config change. ScanResponse delegates here with an
// empty options value (no suppression).
func ScanResponseOpts(line []byte, sc *scanner.Scanner, opts ResponseScanOptions) jsonrpc.ScanVerdict {
	return scanResponseOpts(line, sc, opts, true)
}

// incompleteMediaVerdict is the verdict for a response whose media payloads
// could not all be inspected. It blocks whatever the configured action is: a
// scan that did not finish certifies nothing, and warn, strip and ask all
// forward content a finished scan would have judged.
func incompleteMediaVerdict(id json.RawMessage, reason string) jsonrpc.ScanVerdict {
	return jsonrpc.ScanVerdict{ID: id, Action: config.ActionBlock, Error: reason}
}

// oversizedResponseVerdict refuses a direct scan of more bytes than a transport
// could have framed. Framed messages are already bounded by the transports;
// this holds the same bound for callers that reach the scanner directly, since
// the media text allowance is sized from it.
func oversizedResponseVerdict(line []byte) jsonrpc.ScanVerdict {
	return jsonrpc.ScanVerdict{
		ID:     recoverTopLevelJSONRPCID(bytes.TrimSpace(line)),
		Action: config.ActionBlock,
		Error:  fmt.Sprintf("response exceeds the %d byte scan limit and was not inspected", transport.MaxLineSize),
	}
}

func responseKeyErrorVerdict(line []byte, err error) jsonrpc.ScanVerdict {
	reason := "invalid JSON"
	if redact.IsDuplicateKeyBlock(err) {
		reason = "duplicate JSON object key"
	}
	id := recoverTopLevelJSONRPCID(line)
	trimmed := bytes.TrimSpace(line)
	if id == nil && len(trimmed) > 0 && trimmed[0] == '[' {
		var batch []json.RawMessage
		if json.Unmarshal(trimmed, &batch) == nil {
			for _, item := range batch {
				if id = recoverTopLevelJSONRPCID(item); id != nil {
					break
				}
			}
		}
	}
	return jsonrpc.ScanVerdict{ID: id, Clean: false, Error: fmt.Sprintf("%s: %v", reason, err)}
}

func scanResponseOpts(line []byte, sc *scanner.Scanner, opts ResponseScanOptions, includeDLP bool) jsonrpc.ScanVerdict {
	if len(line) > transport.MaxLineSize {
		return oversizedResponseVerdict(line)
	}
	trimmed := bytes.TrimSpace(line)
	if err := jsonrpc.ValidateMessageKeys(trimmed); err != nil {
		return responseKeyErrorVerdict(trimmed, err)
	}
	// Preflight the whole batch before a member can emit observations.
	if len(trimmed) > 0 && trimmed[0] == '[' {
		verdict, _ := scanBatch(trimmed, sc, opts, includeDLP)
		return verdict
	}

	return scanResponseObject(trimmed, sc, opts, includeDLP)
}

// scanResponseObject consumes one member of an already key-validated message.
// Nested arrays are not JSON-RPC response objects and fail structural decoding.
func scanResponseObject(trimmed []byte, sc *scanner.Scanner, opts ResponseScanOptions, includeDLP bool) jsonrpc.ScanVerdict {
	var rpc jsonrpc.RPCResponse
	if err := json.Unmarshal(trimmed, &rpc); err != nil {
		return jsonrpc.ScanVerdict{Clean: false, Error: fmt.Sprintf("invalid JSON: %v", err)}
	}

	if rpc.JSONRPC != jsonrpc.Version {
		return jsonrpc.ScanVerdict{
			ID:    rpc.ID,
			Clean: false,
			Error: fmt.Sprintf("not a JSON-RPC 2.0 response: jsonrpc=%q", rpc.JSONRPC),
		}
	}

	// Extract text from result (handles standard ToolResult and arbitrary shapes).
	// An injection-only scan never consults the numeric channel, so it also
	// skips building one: a message can be megabytes, and walking it a second
	// time for a channel nobody reads is pure cost.
	//
	// One media budget covers every extraction over this response, so splitting
	// payloads across result, error, params and the envelope cannot reset it.
	var budget jsonrpc.MediaTextBudget
	extract := func(raw json.RawMessage) jsonrpc.TextResult {
		return jsonrpc.ExtractTextResultWithMediaBudget(raw, includeDLP, &budget)
	}
	textResult := extract(rpc.Result)
	if textResult.Truncated {
		return jsonrpc.ScanVerdict{ID: rpc.ID, Clean: false, Error: uninspectableJSONDepthReason}
	}
	if textResult.IncompleteReason != "" {
		return incompleteMediaVerdict(rpc.ID, textResult.IncompleteReason)
	}
	text := textResult.Text
	cardText := textResult.CardText
	cardKeys := textResult.CardKeys
	// Numeric leaves travel on their own channel and are only ever compared
	// against known values (canaries, configured secrets); they never join
	// text, which feeds the injection cascade and pattern DLP.
	numeric := textResult.Numeric

	// Also scan error messages for prompt injection.
	// Attackers can inject via error.message and error.data returned by malicious
	// tool servers. Falls back to recursive string extraction for non-standard
	// error shapes (e.g., plain string error), matching the Result field pattern.
	if len(rpc.Error) > 0 && string(rpc.Error) != jsonrpc.Null {
		var rpcErr jsonrpc.RPCError
		if err := json.Unmarshal(rpc.Error, &rpcErr); err == nil && rpcErr.Message != "" {
			text = joinResponseText(text, rpcErr.Message)
			cardText = jsonrpc.JoinResponseCardViews(cardText, jsonnumber.EscapeCardBoundaries(rpcErr.Message))
			// Also scan error.data if present.
			errData := extract(rpcErr.Data)
			if errData.Truncated {
				return jsonrpc.ScanVerdict{ID: rpc.ID, Clean: false, Error: uninspectableJSONDepthReason}
			}
			if errData.IncompleteReason != "" {
				return incompleteMediaVerdict(rpc.ID, errData.IncompleteReason)
			}
			cardKeys = append(cardKeys, errData.CardKeys...)
			if errData.Text != "" {
				text = joinResponseText(text, errData.Text)
				cardText = jsonrpc.JoinResponseCardViews(cardText, errData.CardText)
			}
			numeric = joinNumericChannel(numeric, errData.Numeric)
		} else {
			// Fallback: extract all strings from non-standard error shapes.
			errText := extract(rpc.Error)
			if errText.Truncated {
				return jsonrpc.ScanVerdict{ID: rpc.ID, Clean: false, Error: uninspectableJSONDepthReason}
			}
			if errText.IncompleteReason != "" {
				return incompleteMediaVerdict(rpc.ID, errText.IncompleteReason)
			}
			cardKeys = append(cardKeys, errText.CardKeys...)
			if errText.Text != "" {
				text = joinResponseText(text, errText.Text)
				cardText = jsonrpc.JoinResponseCardViews(cardText, errText.CardText)
			}
			numeric = joinNumericChannel(numeric, errText.Numeric)
		}
	}

	// Scan notification params for injection content.
	// MCP server notifications (method+params, no id) can carry payloads.
	if len(rpc.Params) > 0 && string(rpc.Params) != jsonrpc.Null {
		paramsText := extract(rpc.Params)
		if paramsText.Truncated {
			return jsonrpc.ScanVerdict{ID: rpc.ID, Clean: false, Error: uninspectableJSONDepthReason}
		}
		if paramsText.IncompleteReason != "" {
			return incompleteMediaVerdict(rpc.ID, paramsText.IncompleteReason)
		}
		cardKeys = append(cardKeys, paramsText.CardKeys...)
		if paramsText.Text != "" {
			text = joinResponseText(text, paramsText.Text)
			cardText = jsonrpc.JoinResponseCardViews(cardText, paramsText.CardText)
		}
		numeric = joinNumericChannel(numeric, paramsText.Numeric)
	}

	// Every action inspects envelope strings not already owned by the typed
	// extractor. Resource URIs retain injection coverage without becoming
	// inbound response-DLP text.
	envelope, inspectable := responseEnvelopeRemainder(trimmed, rpc, &budget)
	envelopeText, resourceURIs := envelope.text, envelope.uris
	cardKeys = append(cardKeys, envelope.keys...)
	if reason := budget.Reason(); reason != "" {
		return incompleteMediaVerdict(rpc.ID, reason)
	}
	if !inspectable {
		return jsonrpc.ScanVerdict{ID: rpc.ID, Action: config.ActionBlock, Error: uninspectableJSONDepthReason}
	}

	if text == "" && envelopeText == "" && resourceURIs == "" && (!includeDLP || numeric == "") {
		return jsonrpc.ScanVerdict{ID: rpc.ID, Clean: true}
	}

	// An all-numeric response has nothing for the injection scanner; it is
	// treated as a clean response scan and only the numeric channel runs.
	// The agent reads typed text and envelope strings as one message, so they
	// are scanned as one view: a finding split across result text and _meta
	// must match as if it sat in one field. Resource URIs get injection
	// coverage on their own view and stay out of inbound DLP.
	joined := joinResponseText(text, envelopeText)
	views := []string{joined, resourceURIs}
	var dlpViews []responseDLPView
	if includeDLP {
		dlpViews = []responseDLPView{
			{text: joined, card: jsonrpc.JoinResponseCardViews(cardText, envelope.card)},
			{text: text, card: cardText},
			{text: envelopeText, card: envelope.card, structural: true},
		}
		// Whole keys remain ordinary text, but never join one another or values.
		for _, key := range cardKeys {
			dlpViews = append(dlpViews, responseDLPView{text: key, card: key, structural: true})
		}
	}
	surfaceCtx := withMCPResultContext(scanner.WithInjectionSurface(opts.scanContext(), config.InjectionSurfaceMCPToolResult), rpc)
	result, dlpMatches, droppedDLP := scanResponseViewsWithCards(surfaceCtx, sc, opts, views, dlpViews)
	if result.Failed() {
		return jsonrpc.ScanVerdict{ID: rpc.ID, Action: config.ActionBlock, Error: "response scan failed: " + result.ScanError}
	}
	for _, match := range result.SuppressedMatches {
		if opts.OnSuppressedResponse != nil {
			opts.OnSuppressedResponse(match)
		}
	}
	for _, observed := range result.ObservedCoreMatches {
		if opts.OnObservedCoreResponse != nil {
			opts.OnObservedCoreResponse(observed)
		}
	}
	for _, match := range droppedDLP {
		if opts.OnDroppedDLP != nil {
			opts.OnDroppedDLP(match, "low_confidence")
		}
	}
	if includeDLP {
		dlpMatches = append(dlpMatches, sc.ScanNumericChannelForKnownValues(numeric)...)
		dlpMatches = appendUniqueA2ADLPFindings(dlpMatches, responseJSONCardMatches(sc, trimmed, false))
	}
	if result.Clean && len(dlpMatches) == 0 {
		return applyResponseChecker(surfaceCtx, sc, opts, len(trimmed), jsonrpc.ScanVerdict{ID: rpc.ID, Clean: true, Assessment: result.RecoveryAssessment()}, joined, resourceURIs)
	}

	return applyResponseChecker(surfaceCtx, sc, opts, len(trimmed), jsonrpc.ScanVerdict{
		ID:         rpc.ID,
		Clean:      false,
		Action:     responseFindingAction(sc, opts, result.Matches, dlpMatches),
		Matches:    result.Matches,
		DLPMatches: dlpMatches,
	}, joined, resourceURIs)
}

// responseJSONCardMatches retains the original number spellings in every
// response payload field, including extensions and tools/list siblings. Routing
// metadata is not payload. Complete JSON documents in string leaves receive
// their own pass before extracted text joins can erase their shape.
func responseJSONCardMatches(sc *scanner.Scanner, line []byte, toolsList bool) []scanner.TextDLPMatch {
	var fields map[string]json.RawMessage
	if json.Unmarshal(line, &fields) != nil {
		return nil
	}
	keys := make([]string, 0, len(fields))
	for key := range fields {
		if key != "jsonrpc" && key != "id" && key != "method" {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	var matches []scanner.TextDLPMatch
	for _, key := range keys {
		raw := fields[key]
		maxDepth := extract.MaxExtractDepth
		if toolsList && key == "result" {
			// tools/list extraction and its tool gate count from result.tools.
			// This raw result view adds exactly one surrounding object; see
			// TestForwardScanned_SchemaDepthGateMatchesEnvelopeExtraction.
			maxDepth++
		}
		matches = appendUniqueA2ADLPFindings(matches, sc.ScanJSONCardRunsWithDepth(context.Background(), string(raw), maxDepth))
		for _, leaf := range jsonrpc.ExtractStringsFromJSONResult(raw).Strings {
			trimmed := strings.TrimSpace(leaf)
			if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
				matches = appendUniqueA2ADLPFindings(matches, sc.ScanJSONCardRuns(context.Background(), leaf))
			}
		}
	}
	return matches
}

// appendUniqueResponseViewMatches keeps the primary view's coordinates when
// the same finding appears in another view. Repetition within a view remains.
func appendUniqueResponseViewMatches(existing, incoming []scanner.ResponseMatch) []scanner.ResponseMatch {
	prior := existing
	for _, match := range incoming {
		if !slices.ContainsFunc(prior, func(old scanner.ResponseMatch) bool {
			return sameResponseViewMatch(old, match)
		}) {
			existing = append(existing, match)
		}
	}
	return existing
}

func sameResponseViewMatch(a, b scanner.ResponseMatch) bool {
	return a.PatternName == b.PatternName && a.MatchText == b.MatchText && a.Bundle == b.Bundle && a.BundleVersion == b.BundleVersion
}

// joinResponseText joins the non-empty parts of one message into one view.
// DLP normalization deletes control characters, so a bare newline would glue
// the last word of one part to the first word of the next and erase the word
// boundary a pattern may end on. The space survives normalization and keeps
// that boundary; the whitespace-collapsed DLP view still rejoins a credential
// split across the parts.
func joinResponseText(parts ...string) string {
	nonEmpty := make([]string, 0, len(parts))
	for _, part := range parts {
		if part != "" {
			nonEmpty = append(nonEmpty, part)
		}
	}
	return strings.Join(nonEmpty, " \n")
}

// uniqueResponseMatches keeps the first of each repeated finding. The
// tools/list joined view carries result-sibling strings twice (typed text and
// envelope), and one string must not report as two findings.
func uniqueResponseMatches(matches []scanner.ResponseMatch) []scanner.ResponseMatch {
	unique := make([]scanner.ResponseMatch, 0, len(matches))
	for _, match := range matches {
		if !slices.ContainsFunc(unique, func(prior scanner.ResponseMatch) bool {
			return sameResponseViewMatch(prior, match)
		}) {
			unique = append(unique, match)
		}
	}
	return unique
}

// structural marks a key or envelope view, which repeats across responses.
type responseDLPView struct {
	text, card string
	structural bool
}

// scanResponseViewsWithCards scans each non-empty view on its own and merges
// the findings, so a string seen by two views is reported once. A failed
// injection scan returns the failed result; the caller must fail closed.
func scanResponseViewsWithCards(ctx context.Context, sc *scanner.Scanner, opts ResponseScanOptions, injectionViews []string, dlpViews []responseDLPView) (scanner.ResponseScanResult, []scanner.TextDLPMatch, []scanner.TextDLPMatch) {
	result := scanner.ResponseScanResult{Clean: true}
	firstView := true
	for _, view := range injectionViews {
		if view == "" {
			continue
		}
		viewResult := sc.ScanResponseWithSuppress(ctx, view, opts.Target, opts.Suppress)
		if viewResult.Failed() {
			return viewResult, nil, nil
		}
		switch {
		case scanner.BlankViewAddsNoCoverage(view, viewResult):
			// A blank view holds no wording; it neither adds nor removes coverage.
		case firstView:
			result.Assessment = viewResult.RecoveryAssessment()
			firstView = false
		default:
			result.Assessment = result.Assessment.Merge(viewResult.RecoveryAssessment())
		}
		result.WarnedMatches = appendUniqueResponseViewMatches(result.WarnedMatches, viewResult.WarnedMatches)
		result.Clean = result.Clean && viewResult.Clean
		result.Matches = appendUniqueResponseViewMatches(result.Matches, viewResult.Matches)
		result.SuppressedMatches = appendUniqueResponseViewMatches(result.SuppressedMatches, viewResult.SuppressedMatches)
		for _, observed := range viewResult.ObservedCoreMatches {
			if !slices.ContainsFunc(result.ObservedCoreMatches, func(prior scanner.ObservedCoreMatch) bool {
				return sameResponseViewMatch(prior.Match, observed.Match) && prior.Reason == observed.Reason
			}) {
				result.ObservedCoreMatches = append(result.ObservedCoreMatches, observed)
			}
		}
	}
	var dlpMatches, droppedDLP []scanner.TextDLPMatch
	// The views overlap, so their scans reuse one another's decoded text.
	ctx, release := scanner.WithSharedDecodes(ctx)
	defer release()
	for _, view := range dlpViews {
		if view.text == "" {
			continue
		}
		// Response card views omit object keys. Reconstruct only that view;
		// the ordinary text join can contain JSON-shaped key fragments.
		// These are untrusted text views, not extractor boundary markers.
		cardView := view.card
		if view.structural {
			cardView = jsonnumber.EscapeCardBoundaries(cardView)
		}
		var dlpResult scanner.TextDLPResult
		if view.structural {
			dlpResult = sc.ScanTextForDLPInboundStructuralView(ctx, view.text, cardView)
		} else {
			dlpResult = sc.ScanTextForDLPInboundWithTypedCardView(ctx, view.text, cardView)
		}
		if err := dlpResult.Err(); err != nil {
			return scanner.ResponseScanResult{ScanError: err.Error()}, nil, nil
		}
		matches, lowConfidence := scanner.PartitionInboundTextDLPMatches(view.text, dlpResult.Findings())
		dlpMatches = appendUniqueA2ADLPFindings(dlpMatches, matches)
		droppedDLP = appendUniqueA2ADLPFindings(droppedDLP, lowConfidence)
	}
	return result, dlpMatches, droppedDLP
}

// toolsListEnvelopeViews returns the visible strings and keys of a tools/list
// message outside result.tools, which the tool scanner owns.
func toolsListEnvelopeViews(trimmed []byte, budget *jsonrpc.MediaTextBudget) (responseEnvelopeViews, bool) {
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &envelope); err != nil {
		return responseEnvelopeViews{}, false
	}
	var result map[string]json.RawMessage
	if raw, ok := envelope["result"]; ok && json.Unmarshal(raw, &result) == nil {
		delete(result, "tools")
		encoded, err := json.Marshal(result)
		if err != nil {
			return responseEnvelopeViews{}, false
		}
		envelope["result"] = encoded
	}
	encoded, err := json.Marshal(envelope)
	if err != nil {
		return responseEnvelopeViews{}, false
	}
	values := jsonrpc.ExtractVisibleStringsFromJSONResultWithMediaBudget(encoded, budget)
	keys := jsonrpc.ExtractKeysFromJSONResult(encoded)
	if values.Truncated || keys.Truncated {
		return responseEnvelopeViews{}, false
	}
	return responseEnvelopeViews{
		text: joinResponseText(append(values.Strings, keys.Keys...)...),
		card: jsonrpc.ResponseCardText(values.CardAtoms),
		keys: keys.Keys,
	}, true
}

// responseFindingAction refuses incomplete inspection and keeps informational
// card evidence out of content-action escalation.
func responseFindingAction(sc *scanner.Scanner, opts ResponseScanOptions, injection []scanner.ResponseMatch, dlp []scanner.TextDLPMatch) string {
	if scanner.HasInspectionLimit(dlp) {
		return config.ActionBlock
	}
	if len(injection) == 0 && scanner.OnlyInformational(dlp) {
		return config.ActionWarn
	}
	return responseScanAction(sc, opts)
}

// responseScanAction resolves the effective response-scan action. A per-server
// trust override may only make scanning stricter than the section action, never
// weaker, so the override is clamped against it rather than replacing it. The
// callers that build the override clamp it too; this is the enforcement-side
// backstop, and clamping twice is idempotent.
func responseScanAction(sc *scanner.Scanner, opts ResponseScanOptions) string {
	sectionAction := sc.ResponseAction()
	if opts.ActionOverride == "" {
		return sectionAction
	}
	return config.StricterAction(opts.ActionOverride, sectionAction)
}

func responseScanTrustClass(opts ResponseScanOptions) string {
	if opts.TrustClass != "" {
		return opts.TrustClass
	}
	return config.ResponseTrustUntrusted
}

// ScanResponseDispatch scans an MCP response the way ForwardScanned does, so a
// diagnostic caller (pipelock explain mcp-response) reports the same verdict the
// runtime proxy would. When tool scanning is enabled and the response is a
// tools/list payload, the tool-description fields are scanned by the dedicated
// tool scanner (not the injection scanner), so only the non-tool sibling fields
// go through response scanning here; otherwise the full response is scanned.
// Per-server suppression applies in both paths. ForwardScanned implements the
// equivalent dispatch inline (it computes isToolsList via tools.ScanTools, which
// also drives provenance/baseline side effects this read-only path omits).
func ScanResponseDispatch(line []byte, sc *scanner.Scanner, toolScanning bool, opts ResponseScanOptions) jsonrpc.ScanVerdict {
	if !toolScanning {
		return ScanResponseOpts(line, sc, opts)
	}
	switch shape, _ := toolsListShape(line); shape {
	case toolsListScannable:
		return scanToolsListNonToolFields(line, sc, opts)
	case toolsListUninspectable:
		// This path excludes tool text from injection scanning because the tool
		// scanner is expected to read it. When the array cannot be read, saying
		// nothing would report a diagnostic clean over definitions no scanner
		// looked at, which is the same gap the stream path fails closed on.
		verdict := scanToolsListNonToolFields(line, sc, opts)
		if verdict.Error != "" {
			return verdict
		}
		verdict.Clean = false
		verdict.Unscanned = appendUniqueScanScopes(verdict.Unscanned, []string{jsonrpc.ScanScopeToolScanning})
		return verdict
	}
	return ScanResponseOpts(line, sc, opts)
}

// scanToolsListCertified scans a tools/list response the way the runtime
// proxy's full pipeline does: sibling fields (error, params, non-tools result
// keys) go through response scanning, and tool definitions go through the
// dedicated tool-definition scanner (poisoning + drift), which is the only
// scanner precise enough to catch instruction-tag and file-exfiltration
// wording in a tool description without false-positiving on ordinary
// capability text.
//
// toolCfg == nil means tool scanning is unavailable (operator explicitly
// disabled mcp_tool_scanning). The verdict then reports Unscanned instead of
// silently certifying the tool-definition text clean: a diagnostic caller
// that never ran the tool scanner must not claim it did.
func scanToolsListCertified(line []byte, sc *scanner.Scanner, toolCfg *tools.ToolScanConfig, opts ResponseScanOptions) jsonrpc.ScanVerdict {
	if toolCfg == nil {
		// No dedicated tool scanner available (operator explicitly disabled
		// mcp_tool_scanning). Fall back to the pre-tool-scanning behavior -
		// full-text response scanning that still covers the tool description
		// text with the generic injection/DLP patterns - so this path is
		// strictly additive to prior detection, never a regression. The
		// verdict still reports Unscanned: the generic scanner is not the
		// dedicated tool-poisoning/drift scanner and must not be credited as
		// having run it.
		verdict := ScanResponseOpts(line, sc, opts)
		if verdict.Error != "" {
			return verdict
		}
		verdict.Clean = false
		verdict.Unscanned = append(verdict.Unscanned, jsonrpc.ScanScopeToolScanning)
		return verdict
	}

	verdict := scanToolsListNonToolFields(line, sc, opts)
	if verdict.Error != "" {
		return verdict
	}

	result := tools.ScanToolsForMethodContext(opts.scanContext(), line, sc, toolCfg, "")
	if result.ResourceLimit != "" {
		// A tool-definition scan that cannot complete (uninspectable text,
		// baseline capacity, epoch reset) is a failure to inspect, not a
		// verified-clean result. Fail closed the same way the uninspectable-
		// depth path above does: Error set, Clean false, no finding claimed.
		// Keep what the sibling-field scan already found. A hostile response can
		// carry an injection in result._meta and an oversized tool definition at
		// once; reporting only the tool-scan error loses the finding, and a
		// finding outranks an inspection failure.
		return jsonrpc.ScanVerdict{
			ID:         verdict.ID,
			Clean:      false,
			Action:     verdict.Action,
			Matches:    verdict.Matches,
			DLPMatches: verdict.DLPMatches,
			Error:      "tool definition scan: " + result.ResourceLimit,
		}
	}

	if len(result.Matches) == 0 {
		return verdict
	}

	verdict.TaintFindingKinds = taintFindingLabels(session.MergeFindingKinds(ResponseTaintFindingKinds(verdict), toolTaintFindingKinds(result, true, result.CredentialAckApplied())))
	verdict.Clean = false
	for _, m := range result.Matches {
		verdict.ToolFindings = append(verdict.ToolFindings, jsonrpc.ToolFinding{
			ToolName:   m.ToolName,
			Matches:    m.Injection,
			ToolPoison: m.ToolPoison,
		})
	}
	if verdict.Action == "" {
		verdict.Action = toolCfg.Action
	} else {
		verdict.Action = config.StricterAction(verdict.Action, toolCfg.Action)
	}
	// A configured acknowledgment that no longer matches its tool is a
	// reviewed exception gone stale. It refuses under every action rather
	// than quietly becoming a warning.
	if result.CredentialAckRefused() {
		verdict.Action = config.ActionBlock
	}
	return verdict
}

// isToolsListResponse reports whether line is a JSON-RPC response whose result
// carries a valid "tools" array (the tools/list shape). It mirrors the
// shape detection in internal/mcp/tools (isToolsListResult); kept here as a
// lightweight check so the explain path need not run the full tool scanner.
func isToolsListResponse(line []byte) bool {
	shape, _ := toolsListShape(line)
	return shape != toolsListNone
}

// toolsListShape classifies a line by its "tools" array. The distinction is
// security-relevant: a response CARRYING a tools array is a tools/list response
// whatever its elements look like, and one whose elements are not all objects
// cannot be handed to the tool-definition scanner. Collapsing those two into a
// single false made a mixed-type array fall through to the generic scanner,
// which returned clean:true over a poisoned tool description because the
// poisoning patterns live only in the tool scanner.
type toolsListKind int

const (
	// toolsListNone: no tools array, so this is not a tools/list response.
	toolsListNone toolsListKind = iota
	// toolsListScannable: every element is an object; the tool scanner can run.
	toolsListScannable
	// toolsListUninspectable: a tools array the tool scanner cannot read.
	toolsListUninspectable
)

func toolsListShape(line []byte) (toolsListKind, json.RawMessage) {
	var rpc jsonrpc.RPCResponse
	if json.Unmarshal(line, &rpc) != nil {
		return toolsListNone, nil
	}
	switch tools.ClassifyToolsListResult(rpc.Result) {
	case tools.ToolsListValid:
		return toolsListScannable, rpc.ID
	case tools.ToolsListMalformed:
		return toolsListUninspectable, rpc.ID
	}
	return toolsListNone, nil
}

// scanToolsListNonToolFields scans a tools/list response for injection in
// non-tool fields (error, params, and any sibling keys in result besides "tools").
// Tool descriptions are scanned separately by the dedicated tool scanning
// subsystem (internal/mcp/tools), so injection scanning skips result.tools to
// avoid FPs from instructional text. Inbound DLP still scans result.tools:
// credential patterns do not share that instructional-text false-positive class.
// A malicious server can also inject into sibling fields like result.note or
// result.cursor, so those remain in both scan inputs.
func scanToolsListNonToolFields(line []byte, sc *scanner.Scanner, opts ResponseScanOptions) jsonrpc.ScanVerdict {
	return scanToolsListNonToolFieldsContext(opts.scanContext(), line, sc, opts)
}

func scanToolsListNonToolFieldsContext(ctx context.Context, line []byte, sc *scanner.Scanner, opts ResponseScanOptions) jsonrpc.ScanVerdict {
	if len(line) > transport.MaxLineSize {
		return oversizedResponseVerdict(line)
	}
	trimmed := bytes.TrimSpace(line)
	if err := jsonrpc.ValidateMessageKeys(trimmed); err != nil {
		return responseKeyErrorVerdict(trimmed, err)
	}

	var rpc jsonrpc.RPCResponse
	if err := json.Unmarshal(trimmed, &rpc); err != nil {
		return jsonrpc.ScanVerdict{Clean: false, Error: fmt.Sprintf("invalid JSON: %v", err)}
	}

	if rpc.JSONRPC != jsonrpc.Version {
		return jsonrpc.ScanVerdict{
			ID:    rpc.ID,
			Clean: false,
			Error: fmt.Sprintf("not a JSON-RPC 2.0 response: jsonrpc=%q", rpc.JSONRPC),
		}
	}

	var text, toolText, cardText, toolCardText, numeric string
	var cardKeys []string

	// One media budget covers every extraction over this response; see
	// scanResponseOpts.
	var budget jsonrpc.MediaTextBudget
	extract := func(raw json.RawMessage) jsonrpc.TextResult {
		return jsonrpc.ExtractTextResultWithMediaBudget(raw, true, &budget)
	}

	// Scan non-"tools" sibling fields in the result object.
	// A malicious server can include extra fields alongside tools[].
	// Keys are sorted for deterministic concatenation order.
	if len(rpc.Result) > 0 && string(rpc.Result) != jsonrpc.Null {
		var resultMap map[string]json.RawMessage
		if json.Unmarshal(rpc.Result, &resultMap) == nil {
			keys := make([]string, 0, len(resultMap))
			for k := range resultMap {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, key := range keys {
				if key == "tools" {
					extracted := extract(resultMap[key])
					if extracted.Truncated {
						return jsonrpc.ScanVerdict{ID: rpc.ID, Clean: false, Error: uninspectableJSONDepthReason}
					}
					if extracted.IncompleteReason != "" {
						return incompleteMediaVerdict(rpc.ID, extracted.IncompleteReason)
					}
					toolText = extracted.Text
					toolCardText = extracted.CardText
					cardKeys = append(cardKeys, extracted.CardKeys...)
					numeric = joinNumericChannel(numeric, extracted.Numeric)
					continue
				}
				siblingText := extract(resultMap[key])
				if siblingText.Truncated {
					return jsonrpc.ScanVerdict{ID: rpc.ID, Clean: false, Error: uninspectableJSONDepthReason}
				}
				if siblingText.IncompleteReason != "" {
					return incompleteMediaVerdict(rpc.ID, siblingText.IncompleteReason)
				}
				cardKeys = append(cardKeys, siblingText.CardKeys...)
				if siblingText.Text != "" {
					text = joinResponseText(text, siblingText.Text)
					cardText = jsonrpc.JoinResponseCardViews(cardText, siblingText.CardText)
				}
				numeric = joinNumericChannel(numeric, siblingText.Numeric)
			}
		}
	}

	// Scan error field (injection can hide in error messages).
	if len(rpc.Error) > 0 && string(rpc.Error) != jsonrpc.Null {
		var rpcErr jsonrpc.RPCError
		if err := json.Unmarshal(rpc.Error, &rpcErr); err == nil && rpcErr.Message != "" {
			text = joinResponseText(text, rpcErr.Message)
			cardText = jsonrpc.JoinResponseCardViews(cardText, jsonnumber.EscapeCardBoundaries(rpcErr.Message))
			errData := extract(rpcErr.Data)
			if errData.Truncated {
				return jsonrpc.ScanVerdict{ID: rpc.ID, Clean: false, Error: uninspectableJSONDepthReason}
			}
			if errData.IncompleteReason != "" {
				return incompleteMediaVerdict(rpc.ID, errData.IncompleteReason)
			}
			cardKeys = append(cardKeys, errData.CardKeys...)
			if errData.Text != "" {
				text = joinResponseText(text, errData.Text)
				cardText = jsonrpc.JoinResponseCardViews(cardText, errData.CardText)
			}
			numeric = joinNumericChannel(numeric, errData.Numeric)
		} else {
			errText := extract(rpc.Error)
			if errText.Truncated {
				return jsonrpc.ScanVerdict{ID: rpc.ID, Clean: false, Error: uninspectableJSONDepthReason}
			}
			if errText.IncompleteReason != "" {
				return incompleteMediaVerdict(rpc.ID, errText.IncompleteReason)
			}
			cardKeys = append(cardKeys, errText.CardKeys...)
			if errText.Text != "" {
				text = joinResponseText(text, errText.Text)
				cardText = jsonrpc.JoinResponseCardViews(cardText, errText.CardText)
			}
			numeric = joinNumericChannel(numeric, errText.Numeric)
		}
	}

	// Scan params (server notifications can carry payloads).
	if len(rpc.Params) > 0 && string(rpc.Params) != jsonrpc.Null {
		paramsText := extract(rpc.Params)
		if paramsText.Truncated {
			return jsonrpc.ScanVerdict{ID: rpc.ID, Clean: false, Error: uninspectableJSONDepthReason}
		}
		if paramsText.IncompleteReason != "" {
			return incompleteMediaVerdict(rpc.ID, paramsText.IncompleteReason)
		}
		cardKeys = append(cardKeys, paramsText.CardKeys...)
		if paramsText.Text != "" {
			text = joinResponseText(text, paramsText.Text)
			cardText = jsonrpc.JoinResponseCardViews(cardText, paramsText.CardText)
		}
		numeric = joinNumericChannel(numeric, paramsText.Numeric)
	}

	dlpText := text
	if toolText != "" {
		if dlpText != "" {
			dlpText += "\n"
		}
		dlpText += toolText
	}

	// Envelope members outside result, and keys of result's siblings, get the
	// same inspection as on every other response path.
	envelope, ok := toolsListEnvelopeViews(trimmed, &budget)
	envelopeText := envelope.text
	cardKeys = append(cardKeys, envelope.keys...)
	if reason := budget.Reason(); reason != "" {
		return incompleteMediaVerdict(rpc.ID, reason)
	}
	if !ok {
		return jsonrpc.ScanVerdict{ID: rpc.ID, Action: config.ActionBlock, Error: uninspectableJSONDepthReason}
	}

	if text == "" && dlpText == "" && envelopeText == "" && numeric == "" {
		return jsonrpc.ScanVerdict{ID: rpc.ID, Clean: true}
	}

	// As on every other response path, sibling, error, params and envelope
	// strings form one view so a finding split across them still matches.
	// Tool text joins only the DLP view; the tool scanner owns its injection.
	dlpViews := []responseDLPView{{text: joinResponseText(dlpText, envelopeText), card: jsonrpc.JoinResponseCardViews(cardText, toolCardText, envelope.card)}}
	for _, key := range cardKeys {
		dlpViews = append(dlpViews, responseDLPView{text: key, card: key, structural: true})
	}
	siblingCtx := withMCPResultContext(scanner.WithInjectionSurface(ctx, config.InjectionSurfaceMCPToolResult), rpc)
	siblingText := joinResponseText(text, envelopeText)
	result, dlpMatches, droppedDLP := scanResponseViewsWithCards(siblingCtx, sc, opts, []string{siblingText}, dlpViews)
	if result.Failed() {
		return jsonrpc.ScanVerdict{ID: rpc.ID, Action: config.ActionBlock, Error: "response scan failed: " + result.ScanError}
	}
	result.Matches = uniqueResponseMatches(result.Matches)
	result.SuppressedMatches = uniqueResponseMatches(result.SuppressedMatches)
	observed := result.ObservedCoreMatches[:0:0]
	for _, match := range result.ObservedCoreMatches {
		if !slices.ContainsFunc(observed, func(prior scanner.ObservedCoreMatch) bool {
			return sameResponseViewMatch(prior.Match, match.Match) && prior.Reason == match.Reason
		}) {
			observed = append(observed, match)
		}
	}
	result.ObservedCoreMatches = observed
	for _, match := range result.SuppressedMatches {
		if opts.OnSuppressedResponse != nil {
			opts.OnSuppressedResponse(match)
		}
	}
	for _, observed := range result.ObservedCoreMatches {
		if opts.OnObservedCoreResponse != nil {
			opts.OnObservedCoreResponse(observed)
		}
	}
	for _, match := range droppedDLP {
		if opts.OnDroppedDLP != nil {
			opts.OnDroppedDLP(match, "low_confidence")
		}
	}
	dlpMatches = append(dlpMatches, sc.ScanNumericChannelForKnownValues(numeric)...)
	dlpMatches = appendUniqueA2ADLPFindings(dlpMatches, responseJSONCardMatches(sc, trimmed, true))
	if result.Clean && len(dlpMatches) == 0 {
		return applyResponseChecker(siblingCtx, sc, opts, len(trimmed), jsonrpc.ScanVerdict{ID: rpc.ID, Clean: true}, siblingText)
	}

	return applyResponseChecker(siblingCtx, sc, opts, len(trimmed), jsonrpc.ScanVerdict{
		ID:         rpc.ID,
		Clean:      false,
		Action:     responseFindingAction(sc, opts, result.Matches, dlpMatches),
		Matches:    result.Matches,
		DLPMatches: dlpMatches,
	}, siblingText)
}

// scanBatch scans a JSON-RPC 2.0 batch response (array of responses).
// Returns a combined verdict aggregating matches from all elements. The
// suppression options apply to every element so a per-server suppress rule
// covers batched responses too.
func scanBatch(line []byte, sc *scanner.Scanner, opts ResponseScanOptions, includeDLP bool) (jsonrpc.ScanVerdict, bool) {
	var batch []json.RawMessage
	if err := json.Unmarshal(line, &batch); err != nil {
		return jsonrpc.ScanVerdict{Clean: false, Error: fmt.Sprintf("invalid JSON batch: %v", err)}, false
	}

	return scanBatchElements(batch, func(elem []byte) jsonrpc.ScanVerdict {
		return scanResponseObject(bytes.TrimSpace(elem), sc, opts, includeDLP)
	})
}

// scanBatchElements preserves element scan outcomes while aggregating a batch.
func scanBatchElements(batch []json.RawMessage, scan func([]byte) jsonrpc.ScanVerdict) (jsonrpc.ScanVerdict, bool) {
	if len(batch) == 0 {
		return jsonrpc.ScanVerdict{Clean: true}, false
	}

	var assessment scanner.InjectionAssessment
	var allKinds []session.HostileFindingKind
	var allMatches []scanner.ResponseMatch
	var allDLPMatches []scanner.TextDLPMatch
	var allToolFindings []jsonrpc.ToolFinding
	var allUnscanned []string
	var firstID json.RawMessage
	var action string
	var hasError bool
	var firstError string
	var errorAction string

	for i, elem := range batch {
		v := scan(elem)
		if i == 0 {
			assessment = v.Assessment
		} else {
			assessment = assessment.Merge(v.Assessment)
		}
		if firstID == nil && len(v.ID) > 0 {
			firstID = v.ID
		}
		if v.Error != "" {
			hasError = true
			if v.Action == config.ActionBlock {
				errorAction = config.ActionBlock
			}
			if firstError == "" {
				firstError = v.Error
			}
		}
		if !v.Clean && v.Error == "" {
			allKinds = session.MergeFindingKinds(allKinds, ResponseTaintFindingKinds(v))
			allMatches = append(allMatches, v.Matches...)
			allDLPMatches = append(allDLPMatches, v.DLPMatches...)
			allToolFindings = append(allToolFindings, v.ToolFindings...)
			allUnscanned = appendUniqueScanScopes(allUnscanned, v.Unscanned)
			if v.Action != "" {
				if action == "" {
					action = v.Action
				} else {
					action = config.StricterAction(action, v.Action)
				}
			}
		}
	}

	if hasError {
		return jsonrpc.ScanVerdict{ID: firstID, Clean: false, Action: errorAction, Error: firstError}, len(allMatches) > 0 || len(allDLPMatches) > 0 || len(allToolFindings) > 0
	}
	if len(allMatches) == 0 && len(allDLPMatches) == 0 && len(allToolFindings) == 0 && len(allUnscanned) == 0 {
		return jsonrpc.ScanVerdict{ID: firstID, Clean: true, Assessment: assessment}, false
	}
	return jsonrpc.ScanVerdict{
		ID: firstID, Clean: false, Action: action, Matches: allMatches, DLPMatches: allDLPMatches, TaintFindingKinds: taintFindingLabels(allKinds),
		ToolFindings: allToolFindings, Unscanned: allUnscanned,
	}, len(allMatches) > 0 || len(allDLPMatches) > 0 || len(allToolFindings) > 0
}

func appendUniqueScanScopes(scopes, additions []string) []string {
	for _, addition := range additions {
		found := false
		for _, scope := range scopes {
			if scope == addition {
				found = true
				break
			}
		}
		if !found {
			scopes = append(scopes, addition)
		}
	}
	return scopes
}

// ScanStreamResult scans a stream and reports security findings and malformed
// input separately.
//
// The two are different answers and must not share one. A line this command
// could not fully inspect was not verified clean, so reporting it alongside
// verified-clean input tells a caller the opposite of the truth. Callers that
// gate on process status need to distinguish "nothing was found" from
// "something could not be looked at".
//
// toolCfg, when non-nil, routes tools/list responses through the dedicated
// tool-definition scanner (poisoning + drift) in addition to response
// scanning, matching the runtime proxy's pipeline. A nil toolCfg means tool
// scanning is unavailable; a tools/list response then reports Unscanned
// instead of a false Clean=true.
func ScanStreamResult(r io.Reader, w io.Writer, sc *scanner.Scanner, jsonOutput bool, toolCfg *tools.ToolScanConfig) (found, malformed bool, err error) {
	reader := bufio.NewReaderSize(r, 64*1024)

	foundFinding := false
	sawMalformed := false
	lineNum := 0

	for {
		raw, overLimit, readErr := readBoundedLine(reader, transport.MaxLineSize)
		if len(raw) == 0 && !overLimit && readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return foundFinding, sawMalformed, fmt.Errorf("reading input: %w", readErr)
		}
		lineNum++

		// An over-limit record was drained rather than ending the stream. Ending
		// it would let an upstream prepend one oversized record to stop every
		// later line from being inspected, which downgrades a real finding after
		// it into a bad-input result and destroys the exit-status distinction
		// this function exists to provide.
		if overLimit {
			sawMalformed = true
			verdict := jsonrpc.ScanVerdict{
				Line:  lineNum,
				Clean: false,
				Error: fmt.Sprintf("line exceeds the %d byte scan limit and was not inspected", transport.MaxLineSize),
			}
			if writeErr := emitVerdict(w, verdict, jsonOutput); writeErr != nil {
				return foundFinding, sawMalformed, writeErr
			}
			if readErr != nil && !errors.Is(readErr, io.EOF) {
				return foundFinding, sawMalformed, fmt.Errorf("reading input: %w", readErr)
			}
			continue
		}

		line := strings.TrimSpace(string(raw))
		if line == "" {
			if readErr != nil && !errors.Is(readErr, io.EOF) {
				return foundFinding, sawMalformed, fmt.Errorf("reading input: %w", readErr)
			}
			if errors.Is(readErr, io.EOF) {
				break
			}
			continue
		}

		verdict, lineFound := scanStreamResponse([]byte(line), sc, toolCfg)
		verdict.Line = lineNum
		verdict.Scanned = scanVerdictScopes([]byte(line), toolCfg, verdict)

		// An Unscanned field family (e.g. tool scanning explicitly disabled)
		// is not a protocol error, but the line still was not fully
		// inspected, so it must share the malformed exit path rather than
		// the clean one - unless it also carries a real finding, which
		// lineFound already reports and which must win (a finding outranks
		// an inspection gap, matching the Error case immediately above).
		if verdict.Error != "" || (len(verdict.Unscanned) > 0 && !lineFound) {
			sawMalformed = true
		}
		if lineFound {
			foundFinding = true
		}

		if writeErr := emitVerdict(w, verdict, jsonOutput); writeErr != nil {
			return foundFinding, sawMalformed, writeErr
		}

		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return foundFinding, sawMalformed, fmt.Errorf("reading input: %w", readErr)
		}
	}

	return foundFinding, sawMalformed, nil
}

// readBoundedLine reads one newline-terminated record, capped at limit bytes.
//
// A record longer than the cap is DRAINED to its newline and reported as
// over-limit, so the stream continues. bufio.Scanner cannot do this: it fails
// permanently on an over-long token, which would let one oversized record
// suppress inspection of everything after it.
//
// Returns the record without its newline, whether it exceeded the cap, and any
// read error. A final record without a trailing newline is returned with io.EOF.
func readBoundedLine(r *bufio.Reader, limit int) (line []byte, overLimit bool, err error) {
	var buf []byte
	// During accumulation the terminator has not necessarily arrived yet:
	// ReadSlice can hand back "\r" at the end of one fragment and "\n" at the
	// start of the next, so a per-fragment terminator test misclassifies a legal
	// CRLF record sitting exactly on the boundary. Accumulate against a two-byte
	// grace, which is the longest terminator, and make the exact decision once the
	// whole record is in hand. The grace bounds memory; the final check bounds the
	// record.
	const maxTerminator = 2
	for {
		chunk, readErr := r.ReadSlice('\n')
		if len(buf)+len(chunk) > limit+maxTerminator {
			overLimit = true
			// Keep draining to the newline so the next read starts at a record
			// boundary rather than mid-record.
			buf = nil
		} else if !overLimit {
			buf = append(buf, chunk...)
		}
		if errors.Is(readErr, bufio.ErrBufferFull) {
			continue
		}
		// The record is complete. Decide against its content length, with the
		// terminator removed, so LF and CRLF senders get the same maximum.
		record := trimTrailingNewline(buf)
		if !overLimit && len(record) > limit {
			overLimit = true
			record = nil
		}
		if readErr != nil {
			return record, overLimit, readErr
		}
		return record, overLimit, nil
	}
}

func trimTrailingNewline(b []byte) []byte {
	b = bytes.TrimSuffix(b, []byte("\n"))
	return bytes.TrimSuffix(b, []byte("\r"))
}

func emitVerdict(w io.Writer, verdict jsonrpc.ScanVerdict, jsonOutput bool) error {
	if !jsonOutput {
		return writeTextVerdict(w, verdict)
	}
	data, err := json.Marshal(verdict)
	if err != nil {
		return fmt.Errorf("marshaling verdict: %w", err)
	}
	data = append(data, '\n')
	if _, err := w.Write(data); err != nil {
		return fmt.Errorf("writing verdict: %w", err)
	}
	return nil
}

// scanStreamResponse returns the regular stream verdict and whether any
// successfully inspected batch element contained a security finding. A batch
// parse error still owns the public verdict so callers retain the existing
// fail-closed parse semantics, while the stream result preserves a sibling
// finding for its exit-status contract.
func scanStreamResponse(line []byte, sc *scanner.Scanner, toolCfg *tools.ToolScanConfig) (jsonrpc.ScanVerdict, bool) {
	if err := jsonrpc.ValidateMessageKeys(line); err != nil {
		// Preserve the raw finding signal without running stateful tool scanning.
		raw := sc.ScanResponse(context.Background(), string(line))
		return responseKeyErrorVerdict(line, err), !raw.Clean
	}
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var batch []json.RawMessage
		if err := json.Unmarshal(trimmed, &batch); err != nil {
			return jsonrpc.ScanVerdict{Clean: false, Error: fmt.Sprintf("invalid JSON batch: %v", err)}, false
		}
		return scanBatchElements(batch, func(elem []byte) jsonrpc.ScanVerdict {
			verdict, _ := scanStreamResponseObject(elem, sc, toolCfg)
			return verdict
		})
	}

	return scanStreamResponseObject(line, sc, toolCfg)
}

func scanStreamResponseObject(line []byte, sc *scanner.Scanner, toolCfg *tools.ToolScanConfig) (jsonrpc.ScanVerdict, bool) {
	switch shape, id := toolsListShape(line); shape {
	case toolsListScannable:
		verdict := scanToolsListCertified(line, sc, toolCfg, ResponseScanOptions{})
		found := !verdict.Clean && verdict.Error == "" && (len(verdict.Matches) > 0 || len(verdict.DLPMatches) > 0 || len(verdict.ToolFindings) > 0)
		return verdict, found
	case toolsListUninspectable:
		// A tools array the tool scanner cannot read. Scan the sibling fields
		// and the text as usual, then report the tool definitions as
		// uninspected. Falling through to the generic scanner instead reported
		// clean:true over a poisoned tool description, because the poisoning
		// patterns live only in the tool scanner.
		verdict := ScanResponse(line, sc)
		if verdict.Error != "" {
			return verdict, false
		}
		if len(verdict.ID) == 0 {
			verdict.ID = id
		}
		verdict.Clean = false
		verdict.Unscanned = appendUniqueScanScopes(verdict.Unscanned, []string{jsonrpc.ScanScopeToolScanning})
		return verdict, len(verdict.Matches) > 0 || len(verdict.DLPMatches) > 0
	}

	verdict := ScanResponse(line, sc)
	return verdict, !verdict.Clean && verdict.Error == ""
}

func scanVerdictScopes(line []byte, toolCfg *tools.ToolScanConfig, verdict jsonrpc.ScanVerdict) []string {
	// An incomplete scan completed no scope. Listing response injection and DLP
	// on an error verdict claims two checks finished when the line was never
	// fully inspected.
	if verdict.Error != "" {
		return nil
	}
	scopes := []string{jsonrpc.ScanScopeResponseInjection, jsonrpc.ScanScopeResponseDLP}
	if toolCfg != nil && hasScannableToolsList(line) {
		scopes = append(scopes, jsonrpc.ScanScopeToolScanning)
	}
	return scopes
}

// hasScannableToolsList reports whether the line carries a tools/list the tool
// scanner could actually read. It gates the tool_scanning SCOPE, which claims a
// completed check, so an array the scanner cannot read must not satisfy it.
func hasScannableToolsList(line []byte) bool {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var batch []json.RawMessage
		if json.Unmarshal(trimmed, &batch) != nil {
			return false
		}
		for _, elem := range batch {
			if shape, _ := toolsListShape(elem); shape == toolsListScannable {
				return true
			}
		}
		return false
	}
	shape, _ := toolsListShape(trimmed)
	return shape == toolsListScannable
}

// A2AResponseOpts groups A2A-specific dependencies for response scanning.
// All fields are nil-safe: when nil, A2A response scanning is skipped.
type A2AResponseOpts struct {
	// ConfirmCardAcceptance confirms evidence before accepting a verified
	// signature or a first/changed baseline. An error denies adoption and
	// delivery. Nil preserves callers without required receipt confirmation.
	ConfirmCardAcceptance func(AgentCardScanResult) error
	Cfg                   *config.A2AScanning
	Baseline              *CardBaseline
	// OnCardDriftAdopted observes a benign descriptive Agent Card change that
	// was accepted as the new baseline. It must not change the scan verdict:
	// adoption remains clean, while the transport records the audit event.
	OnCardDriftAdopted func()
	// OnCardBaselineCommitted observes a first-seen or drift-adopted baseline
	// after the write has applied and before the transport delivers the card.
	OnCardBaselineCommitted func()
	// CardKey identifies the Agent Card origin for drift detection.
	// Used for GetExtendedAgentCard / agent/getAuthenticatedExtendedCard
	// responses and for card-shaped results when the method is unknown.
	CardKey cardCacheKey
	// Method is the JSON-RPC method from the corresponding request.
	// When non-empty, allows precise A2A response routing without
	// relying on response shape heuristics.
	Method string
	// ScanOpts is the per-server suppression context used when A2A
	// scanning is disabled or the response is ordinary MCP traffic.
	// The zero value preserves ScanResponse (no suppression) behavior.
	ScanOpts ResponseScanOptions
	// ScanTimeout bounds the field-aware A2A response and Agent Card scans.
	// A scan that runs past it blocks as incomplete. Zero leaves the scan
	// unbounded.
	ScanTimeout time.Duration
}

// scanContext returns the context for one A2A response scan, bounded by
// ScanTimeout when it is positive.
//
// A2A-shaped content here arrived as an MCP response, so its wording follows
// the MCP result surface selection; a2a_scanning still decides A2A actions.
func (o *A2AResponseOpts) scanContext() (context.Context, context.CancelFunc) {
	ctx := scanner.WithInjectionSurface(o.ScanOpts.scanContext(), config.InjectionSurfaceMCPToolResult)
	if o.ScanTimeout > 0 {
		return context.WithTimeout(ctx, o.ScanTimeout)
	}
	return ctx, func() {}
}

// ScanResponseA2A scans a JSON-RPC 2.0 response with optional A2A-aware
// routing. When a2aOpts is non-nil and the response matches an A2A method
// (by tracked method name or response shape), field-aware A2A scanning runs
// instead of generic text extraction. Falls back to ScanResponseOpts for
// non-A2A traffic or when A2A scanning is disabled so per-server suppression
// stays in effect on the generic path.
func ScanResponseA2A(line []byte, sc *scanner.Scanner, a2aOpts *A2AResponseOpts) jsonrpc.ScanVerdict {
	// Nil-safe: no A2A config means standard MCP scanning.
	if a2aOpts == nil || a2aOpts.Cfg == nil || !a2aOpts.Cfg.Enabled {
		return a2aFallbackScan(line, sc, a2aOpts)
	}

	// Route by tracked method name when available (most precise). Without
	// request correlation, only a complete Agent Card shape is specific enough
	// to use A2A scanning: ordinary MCP responses can also carry task-like
	// status and history fields, and must retain their response policy.
	isA2A := a2aOpts.Method != "" && IsA2AMethod(a2aOpts.Method)
	if !isA2A {
		isA2A = isAgentCardResultShape(line)
	}
	if isA2A {
		if verdict, batch := validateA2AResponseEnvelope(line); batch {
			return a2aFallbackScan(line, sc, a2aOpts)
		} else if !verdict.Clean {
			return verdict
		}
		verdict, injection := scanA2AResponseDispatchClass(line, sc, a2aOpts)
		numberOnly := verdict.Action == config.ActionWarn && verdict.Error == "" && len(verdict.Matches) == 0 && scanner.OnlyInformational(verdict.DLPMatches)
		if !verdict.Clean && !numberOnly {
			verdict.Action = config.StricterAction(a2aDefaultAction(a2aOpts.Cfg), verdict.Action)
			// This path replaces the response scan, so the response action
			// still applies. Without the optional layer, that action is the
			// core floor's block, which governs only its own pattern class.
			if sc.ResponseLayerEnabled() || injection {
				verdict.Action = config.StricterAction(responseScanAction(sc, a2aOpts.ScanOpts), verdict.Action)
			}
		}
		// A2A-shaped content arrived as an MCP response: an external
		// checker owning the result surface decides its wording, over every
		// string the message carries.
		var budget jsonrpc.MediaTextBudget
		whole := jsonrpc.ExtractTextResultWithMediaBudget(json.RawMessage(bytes.TrimSpace(line)), false, &budget)
		if whole.Truncated || whole.IncompleteReason != "" {
			if sc.ExternalInjectionSurface(config.InjectionSurfaceMCPToolResult) {
				return jsonrpc.ScanVerdict{ID: verdict.ID, Action: config.ActionBlock, Error: uninspectableJSONDepthReason}
			}
			return verdict
		}
		// The checker's own timeout bounds its call, not the A2A scan budget.
		ctx := scanner.WithInjectionSurface(a2aOpts.ScanOpts.scanContext(), config.InjectionSurfaceMCPToolResult)
		var rpc jsonrpc.RPCResponse
		if json.Unmarshal(bytes.TrimSpace(line), &rpc) == nil {
			ctx = withMCPResultContext(ctx, rpc) // same envelope categories as the ordinary result path
		}
		return applyResponseChecker(ctx, sc, a2aOpts.ScanOpts, len(line), verdict, whole.Text)
	}

	return a2aFallbackScan(line, sc, a2aOpts)
}

// validateA2AResponseEnvelope preserves the JSON-RPC gate shared by generic
// MCP response scanning before a field-aware A2A scanner handles the result.
// It reports a batch separately because ScanResponseOpts owns element-wise
// batch validation and routing.
func validateA2AResponseEnvelope(line []byte) (jsonrpc.ScanVerdict, bool) {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		return jsonrpc.ScanVerdict{}, true
	}
	if err := jsonrpc.ValidateMessageKeys(trimmed); err != nil {
		return responseKeyErrorVerdict(trimmed, err), false
	}
	var rpc jsonrpc.RPCResponse
	if err := json.Unmarshal(trimmed, &rpc); err != nil {
		return jsonrpc.ScanVerdict{Clean: false, Error: fmt.Sprintf("invalid JSON: %v", err)}, false
	}
	if rpc.JSONRPC != jsonrpc.Version {
		return jsonrpc.ScanVerdict{
			ID:    rpc.ID,
			Clean: false,
			Error: fmt.Sprintf("not a JSON-RPC 2.0 response: jsonrpc=%q", rpc.JSONRPC),
		}, false
	}
	return jsonrpc.ScanVerdict{ID: rpc.ID, Clean: true}, false
}

func a2aFallbackScan(line []byte, sc *scanner.Scanner, a2aOpts *A2AResponseOpts) jsonrpc.ScanVerdict {
	if a2aOpts == nil {
		return ScanResponseOpts(line, sc, ResponseScanOptions{})
	}
	return ScanResponseOpts(line, sc, a2aOpts.ScanOpts)
}

// scanA2AResponseDispatch routes an A2A response through the appropriate
// scanner based on method type and result shape. Card methods and card-shaped
// results always take the Agent Card path so signature and drift checks cannot
// be skipped by omitting a tracked method or by a case-folded method name.
func scanA2AResponseDispatch(line []byte, sc *scanner.Scanner, a2aOpts *A2AResponseOpts) jsonrpc.ScanVerdict {
	verdict, _ := scanA2AResponseDispatchClass(line, sc, a2aOpts)
	return verdict
}

// scanA2AResponseDispatchClass also reports whether the A2A scan found a
// response-pattern injection, the class the core response floor governs.
func scanA2AResponseDispatchClass(line []byte, sc *scanner.Scanner, a2aOpts *A2AResponseOpts) (jsonrpc.ScanVerdict, bool) {
	// The size bound applies to the bytes received, before any view drops the
	// verified signature and shortens the line under the limit.
	if len(line) > transport.MaxLineSize {
		return oversizedResponseVerdict(line), false
	}
	rpcID := extractRPCID(line)
	isCard := isAgentCardMethod(a2aOpts.Method) || isAgentCardResultShape(line)

	// Protocol routing adds field-aware checks without replacing the joined
	// text, media, and complete-message bounds shared by MCP responses. For an
	// Agent Card that joined scan reads the whole line, so it gets the same
	// view the card scan does: without the one signature string that verified.
	joinedLine := line
	if isCard {
		joinedLine = lineWithoutVerifiedCardSignature(line, a2aOpts)
	}
	joined := a2aFallbackScan(joinedLine, sc, a2aOpts)
	if joined.Error != "" {
		return joined, false
	}

	if isCard {
		return scanAgentCardRPCResponse(line, sc, a2aOpts, rpcID, joined)
	}

	// All other A2A methods: field-aware body scanning.
	ctx, cancel := a2aOpts.scanContext()
	defer cancel()
	result := ScanA2AResponseBody(ctx, line, sc, a2aOpts.Cfg)
	return mergeA2AResponseVerdicts(a2aScanToVerdict(rpcID, result), joined), len(result.InjectFindings) > 0 || len(joined.Matches) > 0
}

// lineWithoutVerifiedCardSignature returns line with the verified Agent Card
// signature string blanked, or line itself when there is nothing to exempt.
// Only a result-bearing response is eligible: an error response is scanned
// whole, as is any card whose signature does not verify against a trusted key
// scoped to the card's origin.
func lineWithoutVerifiedCardSignature(line []byte, a2aOpts *A2AResponseOpts) []byte {
	if !CardSignatureVerificationActive(a2aOpts.Cfg) {
		return line
	}
	var rpc jsonrpc.RPCResponse
	if json.Unmarshal(line, &rpc) != nil || (len(rpc.Error) > 0 && string(rpc.Error) != jsonrpc.Null) {
		return line
	}
	sig := VerifyAgentCardSignatures(rpc.Result, CardOriginFromURL(a2aOpts.CardKey.cardURL), a2aOpts.Cfg)
	return cardBodyWithoutVerifiedSignature(line, []string{"result"}, sig)
}

func mergeA2AResponseVerdicts(verdict, joined jsonrpc.ScanVerdict) jsonrpc.ScanVerdict {
	if verdict.Error != "" || joined.Clean {
		if verdict.Error == "" && verdict.Clean && joined.Clean {
			// The field-aware A2A verdict carries no wording assessment; the
			// joined scan does. Keep it so a clean reply can earn clean credit.
			verdict.Assessment = joined.Assessment
		}
		return verdict
	}
	kinds := session.MergeFindingKinds(ResponseTaintFindingKinds(verdict), ResponseTaintFindingKinds(joined))
	verdict.TaintFindingKinds = taintFindingLabels(kinds)
	verdict.Clean = false
	verdict.Action = config.StricterAction(verdict.Action, joined.Action)
	verdict.Matches = appendUniqueResponseViewMatches(verdict.Matches, joined.Matches)
	verdict.DLPMatches = appendUniqueA2ADLPFindings(verdict.DLPMatches, joined.DLPMatches)
	if a2aDLPForcesBlock(joined.DLPMatches) {
		verdict.Action = config.ActionBlock
	}
	return verdict
}

func scanAgentCardRPCResponse(line []byte, sc *scanner.Scanner, a2aOpts *A2AResponseOpts, rpcID json.RawMessage, joined jsonrpc.ScanVerdict) (jsonrpc.ScanVerdict, bool) {
	var rpc jsonrpc.RPCResponse
	if err := json.Unmarshal(line, &rpc); err != nil {
		return jsonrpc.ScanVerdict{Clean: false, Error: fmt.Sprintf("invalid JSON: %v", err)}, false
	}
	// Scan error payloads: a malicious server can inject content via
	// error.message and error.data. Don't skip scanning just because
	// the response is an error instead of a result.
	if len(rpc.Error) > 0 && string(rpc.Error) != jsonrpc.Null {
		ctx, cancel := a2aOpts.scanContext()
		defer cancel()
		errResult := ScanA2AResponseBody(ctx, line, sc, a2aOpts.Cfg)
		return mergeA2AResponseVerdicts(a2aScanToVerdict(rpcID, errResult), joined), len(errResult.InjectFindings) > 0 || len(joined.Matches) > 0
	}
	if len(rpc.Result) == 0 || string(rpc.Result) == jsonrpc.Null {
		return mergeA2AResponseVerdicts(jsonrpc.ScanVerdict{ID: rpcID, Clean: true}, joined), len(joined.Matches) > 0
	}
	ctx, cancel := a2aOpts.scanContext()
	defer cancel()
	cardResult := scanAgentCard(
		ctx, rpc.Result, sc,
		a2aOpts.Baseline, a2aOpts.CardKey, agentCardScanOptions{cfg: a2aOpts.Cfg, commitBaseline: joined.Clean, confirmAcceptance: a2aOpts.ConfirmCardAcceptance},
	)
	if (cardResult.FirstSeen || cardResult.DriftAdopted) && a2aOpts.OnCardBaselineCommitted != nil {
		a2aOpts.OnCardBaselineCommitted()
	}
	if cardResult.DriftAdopted && a2aOpts.OnCardDriftAdopted != nil {
		a2aOpts.OnCardDriftAdopted()
	}
	verdict := agentCardToVerdict(rpcID, cardResult, a2aOpts.Cfg)
	injection := len(cardResult.Findings.InjectFindings) > 0 || len(joined.Matches) > 0
	return mergeA2AResponseVerdicts(verdict, joined), injection
}

// isA2AResponseShape returns true if the JSON-RPC result object has fields
// characteristic of A2A protocol responses (task with status/artifacts/history,
// or an Agent Card shape with skills/supportedInterfaces).
func isA2AResponseShape(line []byte) bool {
	fields, ok := a2aResultObjectFields(line)
	if !ok {
		return false
	}
	return isA2ATaskFields(fields) || isAgentCardFields(fields)
}

func isAgentCardResultShape(line []byte) bool {
	fields, ok := a2aResultObjectFields(line)
	return ok && isAgentCardFields(fields)
}

func a2aResultObjectFields(line []byte) (map[string]json.RawMessage, bool) {
	var probe struct {
		Result json.RawMessage `json:"result"`
	}
	if json.Unmarshal(line, &probe) != nil || len(probe.Result) == 0 {
		return nil, false
	}
	var resultFields map[string]json.RawMessage
	if json.Unmarshal(probe.Result, &resultFields) != nil {
		return nil, false
	}
	return resultFields, true
}

func isA2ATaskFields(resultFields map[string]json.RawMessage) bool {
	_, hasStatus := resultFields["status"]
	_, hasArtifacts := resultFields["artifacts"]
	_, hasHistory := resultFields["history"]
	return hasStatus && (hasArtifacts || hasHistory)
}

func isAgentCardFields(resultFields map[string]json.RawMessage) bool {
	_, hasSkills := resultFields["skills"]
	_, hasInterfaces := resultFields["supportedInterfaces"]
	return hasSkills && hasInterfaces
}

// a2aScanToVerdict converts an A2AScanResult into a jsonrpc.ScanVerdict
// for use in the standard response forwarding pipeline.
func a2aScanToVerdict(rpcID json.RawMessage, result A2AScanResult) jsonrpc.ScanVerdict {
	if result.ScanError != "" {
		return jsonrpc.ScanVerdict{ID: rpcID, Action: config.ActionBlock, Error: "response scan failed: " + result.ScanError}
	}
	if result.Clean {
		return jsonrpc.ScanVerdict{ID: rpcID, Clean: true}
	}

	var matches []scanner.ResponseMatch
	// Promote injection findings directly.
	matches = append(matches, result.InjectFindings...)
	// Wrap URL findings as ResponseMatch for the verdict.
	for _, u := range result.URLFindings {
		matches = append(matches, scanner.ResponseMatch{
			PatternName: u.Reason,
		})
	}
	if result.EntropyFinding != nil {
		matches = append(matches, scanner.ResponseMatch{
			PatternName: scanner.AuditBodyEntropy,
		})
	}

	return jsonrpc.ScanVerdict{
		ID:                rpcID,
		Clean:             false,
		Action:            result.Action,
		Matches:           matches,
		DLPMatches:        result.DLPFindings,
		TaintFindingKinds: taintFindingLabels(A2ATaintFindingKinds(result)),
	}
}

// agentCardToVerdict converts an AgentCardScanResult into a jsonrpc.ScanVerdict.
func agentCardToVerdict(rpcID json.RawMessage, result AgentCardScanResult, cfg *config.A2AScanning) jsonrpc.ScanVerdict {
	verdict := a2aScanToVerdict(rpcID, result.Findings)
	if verdict.Error != "" {
		return verdict
	}
	if result.Clean {
		return jsonrpc.ScanVerdict{ID: rpcID, Clean: true}
	}

	action := result.Action
	if action == "" && cfg != nil {
		action = cfg.Action
	}

	kinds := ResponseTaintFindingKinds(verdict)
	if result.BaselineCapacityExceeded || result.DriftRejected || result.SignatureFailed {
		kinds = session.MergeFindingKinds(kinds, []session.HostileFindingKind{session.FindingAgentCard})
	}
	if len(kinds) == 0 {
		kinds = []session.HostileFindingKind{session.FindingUnattributed}
	}
	var matches []scanner.ResponseMatch
	if result.BaselineCapacityExceeded {
		matches = append(matches, scanner.ResponseMatch{
			PatternName: "a2a_card_baseline_capacity",
		})
	}
	if result.DriftDetected {
		matches = append(matches, scanner.ResponseMatch{
			PatternName: "a2a_card_drift",
		})
	}
	// Include field-level findings from the card scan.
	matches = append(matches, verdict.Matches...)

	return jsonrpc.ScanVerdict{
		ID:                rpcID,
		Clean:             false,
		Action:            action,
		Matches:           matches,
		DLPMatches:        verdict.DLPMatches,
		TaintFindingKinds: taintFindingLabels(kinds),
	}
}

// writeTextVerdict writes a human-readable verdict to w.
// Clean lines produce no output; only findings are reported.
func writeTextVerdict(w io.Writer, v jsonrpc.ScanVerdict) error {
	if v.Clean {
		return nil
	}

	if v.Error != "" {
		_, err := fmt.Fprintf(w, "line %d: [ERROR] %s\n", v.Line, v.Error) //nolint:gosec // G705: CLI output, not web
		return err
	}

	names := make([]string, 0, len(v.Matches)+len(v.DLPMatches)+len(v.ToolFindings))
	for _, m := range v.Matches {
		names = append(names, m.PatternName)
	}
	for _, m := range v.DLPMatches {
		names = append(names, m.PatternName)
	}
	for _, tf := range v.ToolFindings {
		for _, m := range tf.Matches {
			names = append(names, tf.ToolName+":"+m.PatternName)
		}
		for _, p := range tf.ToolPoison {
			names = append(names, tf.ToolName+":"+p)
		}
		// A drift-only finding carries neither, and the scan still reports the
		// line as not clean. Naming the tool keeps text mode from printing
		// nothing for a line the JSON verdict flags.
		if len(tf.Matches) == 0 && len(tf.ToolPoison) == 0 && tf.ToolName != "" {
			names = append(names, tf.ToolName+":definition changed")
		}
	}

	if len(names) == 0 {
		// No matches: this is not a finding, either an uninspected-field
		// notice or an inert verdict this branch does not otherwise print.
		if len(v.Unscanned) > 0 {
			_, err := io.WriteString(w, fmt.Sprintf("line %d: [UNSCANNED] %s not inspected\n", v.Line, strings.Join(v.Unscanned, ", ")))
			return err
		}
		return nil
	}

	kind := "INJECTION"
	if len(v.DLPMatches) > 0 {
		kind = "DLP"
		if len(v.Matches) > 0 {
			kind = "SECURITY FINDING"
		}
	}
	if len(v.ToolFindings) > 0 {
		kind = "TOOL POISON"
		if len(v.Matches) > 0 || len(v.DLPMatches) > 0 {
			kind = "SECURITY FINDING"
		}
	}
	_, err := io.WriteString(w, fmt.Sprintf("line %d: [%s] %s (action: %s)\n", v.Line, kind, strings.Join(names, ", "), v.Action))
	return err
}

// ProvenanceVerdict holds the outcome of provenance verification on a
// tools/list response, including per-tool results for logging in warn mode.
type ProvenanceVerdict struct {
	// Block is true when the response should be blocked.
	Block bool
	// Action is the configured provenance action ("block" or "warn").
	Action string
	// Results contains per-tool verification outcomes.
	Results []provenance.VerificationResult
	// Error describes why blocking was triggered (empty when clean or warn-only).
	Error string
}

// VerifyToolsListProvenance runs cryptographic provenance verification on a
// tools/list response. It maps config.MCPToolProvenance to provenance.VerifyConfig,
// calls provenance.VerifyToolsList, and returns a ProvenanceVerdict.
//
// Returns a clean verdict (Block=false, nil Results) when cfg is nil or disabled.
// Parse errors and verification failures follow fail-closed semantics.
func VerifyToolsListProvenance(response []byte, cfg *config.MCPToolProvenance) ProvenanceVerdict {
	if cfg == nil || !cfg.Enabled {
		return ProvenanceVerdict{}
	}

	vcfg, err := mapProvenanceConfig(cfg)
	if err != nil {
		return ProvenanceVerdict{
			Block:  true,
			Action: cfg.Action,
			Error:  fmt.Sprintf("provenance config error: %v", err),
		}
	}

	results, err := provenance.VerifyToolsList(response, vcfg)
	if err != nil {
		// Fail closed: unparseable tools/list response blocks.
		return ProvenanceVerdict{
			Block:  true,
			Action: cfg.Action,
			Error:  fmt.Sprintf("provenance verification error: %v", err),
		}
	}

	if len(results) == 0 {
		// No tools in response - nothing to verify.
		return ProvenanceVerdict{
			Action:  cfg.Action,
			Results: results,
		}
	}

	shouldBlock, blockErr := provenance.ShouldBlock(results, cfg.Action)
	verdict := ProvenanceVerdict{
		Block:   shouldBlock,
		Action:  cfg.Action,
		Results: results,
	}
	if blockErr != nil {
		verdict.Error = blockErr.Error()
	}
	return verdict
}

// provenancePatternName is the pattern name used in ScanVerdict matches
// for provenance verification failures.
const provenancePatternName = "mcp_tool_provenance"

// ProvenanceVerdictToScanVerdict converts a ProvenanceVerdict into a
// jsonrpc.ScanVerdict for use in the standard response forwarding pipeline.
// The rpcID is extracted from the original response for correlation.
func ProvenanceVerdictToScanVerdict(pv ProvenanceVerdict, rpcID json.RawMessage) jsonrpc.ScanVerdict {
	if !pv.Block {
		return jsonrpc.ScanVerdict{ID: rpcID, Clean: true}
	}

	var matches []scanner.ResponseMatch
	for _, r := range pv.Results {
		if r.Status == provenance.StatusFailed || r.Status == provenance.StatusError ||
			(r.Status == provenance.StatusUnsigned && pv.Action == config.ActionBlock) {
			matches = append(matches, scanner.ResponseMatch{
				PatternName: provenancePatternName,
				MatchText:   fmt.Sprintf("%s: %s (%s)", r.ToolName, r.Status, r.Detail),
			})
		}
	}

	return jsonrpc.ScanVerdict{
		ID:                rpcID,
		Clean:             false,
		Action:            pv.Action,
		Matches:           matches,
		TaintFindingKinds: []string{string(session.FindingToolProvenance)},
	}
}

// mapProvenanceConfig converts config.MCPToolProvenance to provenance.VerifyConfig.
// TrustedKeys are hex-encoded Ed25519 public keys; each is used as both the
// key ID and the decoded key value.
func mapProvenanceConfig(cfg *config.MCPToolProvenance) (provenance.VerifyConfig, error) {
	vcfg := provenance.VerifyConfig{
		Mode:        cfg.Mode,
		OfflineOnly: cfg.OfflineOnly,
	}

	if len(cfg.TrustedKeys) > 0 {
		vcfg.TrustedKeys = make(map[string]ed25519.PublicKey, len(cfg.TrustedKeys))
		for _, hexKey := range cfg.TrustedKeys {
			raw, err := hex.DecodeString(hexKey)
			if err != nil {
				return provenance.VerifyConfig{}, fmt.Errorf("decoding trusted key %q: %w", hexKey, err)
			}
			if len(raw) != ed25519.PublicKeySize {
				return provenance.VerifyConfig{}, fmt.Errorf(
					"trusted key %q: invalid length %d, want %d",
					hexKey, len(raw), ed25519.PublicKeySize,
				)
			}
			vcfg.TrustedKeys[hexKey] = ed25519.PublicKey(raw)
		}
	}

	return vcfg, nil
}

// joinNumericChannel concatenates two numeric channels with the same comma
// separator the extractor uses, so a known value split by the JSON-RPC
// envelope boundary (result versus error data) is still one contiguous run.
func joinNumericChannel(existing, more string) string {
	switch {
	case more == "":
		return existing
	case existing == "":
		return more
	default:
		return existing + "," + more
	}
}

// withMCPResultContext attaches the checker categories an MCP result's own
// envelope proves. The request method comes from the proxy's request tracker
// (withRequestMethod); without a matched request it is marked absent instead
// of guessed.
func withMCPResultContext(ctx context.Context, rpc jsonrpc.RPCResponse) context.Context {
	hasID := len(rpc.ID) > 0 && string(rpc.ID) != "null"
	hasError := len(rpc.Error) > 0 && string(rpc.Error) != "null"
	// A null result is still a result on its own, but beside a real error it
	// carries nothing and does not make the envelope claim a second kind.
	hasResult := len(rpc.Result) > 0 && (!hasError || string(rpc.Result) != "null")
	ctx = checker.WithItemContext(ctx, checker.MCPMessageField(hasID, rpc.Method, hasError, hasResult))
	return checker.WithItemContextDefaults(ctx, checker.AbsentField(checker.FieldMCPMethod, checker.AbsentNotCorrelated))
}

// withRequestMethod returns options whose checker items name the method of the
// request this response answers, as a fixed category. An empty method (no
// matched request) leaves the field absent:not_correlated.
func (o ResponseScanOptions) withRequestMethod(method string) ResponseScanOptions {
	if method == "" {
		return o
	}
	o.Context = withRequestMethodContext(o.scanContext(), method)
	return o
}

// withRequestMethodContext is withRequestMethod for paths that scan with an
// explicit context instead of the options' context.
func withRequestMethodContext(ctx context.Context, method string) context.Context {
	if method == "" {
		return ctx
	}
	return checker.WithItemContext(ctx, checker.MCPMethodField(method))
}
