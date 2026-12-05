// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"encoding/json"
	"maps"
	"math"
	"net"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/extract"
	"github.com/luckyPipewrench/pipelock/internal/jsonscan"
	"github.com/luckyPipewrench/pipelock/internal/mcp/chains"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// TransportHandshakeRoute pins a zero-parameter transport bootstrap route that
// is classified as ActionClassTransport when strictly bodyless and queryless.
type TransportHandshakeRoute struct {
	Method string
	Scheme string
	Host   string
	Path   string
}

var defaultTransportHandshakes = []TransportHandshakeRoute{
	{
		Method: http.MethodPost,
		Scheme: "https",
		Host:   "slack.com",
		Path:   "/api/apps.connections.open",
	},
	{
		// Slack workspace authentication checks identity before Socket Mode starts.
		Method: http.MethodPost,
		Scheme: "https",
		Host:   "slack.com",
		Path:   "/api/auth.test",
	},
}

// ClassificationOptions controls action classification.
type ClassificationOptions struct {
	FailSafe bool
	// HostileMCP applies the stricter read and browse rules for hostile MCP sessions.
	HostileMCP bool
	// ExternalMCPServer marks the target MCP server as an outside service
	// (remote HTTP/SSE/WebSocket MCP transport, or declared in
	// taint.external_mcp_servers and not in taint.trusted_mcp_servers).
	// Mutating write operations on an external server are promoted to publish
	// so outbound state changes receive the same taint check as HTTP writes
	// without depending on tool-name spelling heuristics.
	ExternalMCPServer bool
	// MCPToolClasses carries operator-declared per-tool action classes from
	// taint.mcp_tool_classes (read, write, publish, exec, persist).
	MCPToolClasses map[string]string
	// RequestBody reports that the HTTP request carries (or may carry) a
	// body. A read-shaped method with a body moves data upstream, so it is
	// classified like the body-bearing write methods.
	RequestBody bool
	// Scheme, Host, EscapedPath, RawQuery, and HasUserinfo carry the parsed
	// HTTP request target metadata needed to match pinned transport handshake
	// routes without altering callers that omit them.
	Scheme              string
	Host                string
	EscapedPath         string
	RawQuery            string
	HasUserinfo         bool
	TransportHandshakes []TransportHandshakeRoute
}

// MatchesTransportHandshakeRoute reports whether the non-body HTTP request
// components exactly match a built-in pinned transport handshake route.
func MatchesTransportHandshakeRoute(method, scheme, host, escapedPath, rawQuery string) bool {
	return matchesTransportHandshakeRoutes(defaultTransportHandshakes, method, scheme, host, escapedPath, rawQuery)
}

func matchesTransportHandshakeRoutes(routes []TransportHandshakeRoute, method, scheme, host, escapedPath, rawQuery string) bool {
	if rawQuery != "" || !isExactTransportHostname(host) || !isCleanTransportPath(escapedPath) {
		return false
	}
	for _, route := range routes {
		if route.Method == "" || route.Scheme == "" || route.Path == "" || !isExactTransportHostname(route.Host) {
			continue
		}
		if strings.EqualFold(method, route.Method) &&
			strings.EqualFold(scheme, route.Scheme) &&
			strings.EqualFold(host, route.Host) &&
			escapedPath == route.Path {
			return true
		}
	}
	return false
}

func isExactTransportHostname(host string) bool {
	if host == "" || strings.HasSuffix(host, ".") || strings.ContainsAny(host, ":[]/\\ \t\r\n") {
		return false
	}
	return net.ParseIP(host) == nil
}

func isCleanTransportPath(escapedPath string) bool {
	if escapedPath == "" || !strings.HasPrefix(escapedPath, "/") {
		return false
	}
	if strings.ContainsAny(escapedPath, "%\\") || strings.Contains(escapedPath, "//") {
		return false
	}
	for _, segment := range strings.Split(escapedPath, "/") {
		if segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

// ActionClassification carries an action class plus whether classification
// came from a concrete method/tool/path signal instead of a low-confidence
// fallback.
type ActionClassification struct {
	Class        ActionClass
	Sensitivity  ActionSensitivity
	ActionRef    string
	OverrideRefs []string
	Confident    bool
}

// ClassifyURLSource maps a URL to a taint level using host-based trust rules.
func ClassifyURLSource(rawURL string, allowlistedDomains []string) TaintLevel {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return TaintExternalUntrusted
	}
	host := strings.ToLower(parsed.Hostname())
	if host == "" {
		return TaintExternalUntrusted
	}
	if isTrustedLocalhost(host) {
		return TaintTrusted
	}
	for _, pattern := range allowlistedDomains {
		if scanner.MatchDomain(host, pattern) {
			return TaintAllowlistedReference
		}
	}
	return TaintExternalUntrusted
}

// ClassifyHTTPResponseObservation converts an HTTP response source into a taint
// observation suitable for attaching to a session.
func ClassifyHTTPResponseObservation(rawURL, contentType string, allowlistedDomains []string, promptHit bool) RiskObservation {
	level := ClassifyURLSource(rawURL, allowlistedDomains)
	return RiskObservation{
		Source: TaintSourceRef{
			URL:   rawURL,
			Kind:  "http_response",
			Level: level,
		},
		MediaSeen: IsMediaContentType(contentType) && level >= TaintAllowlistedReference,
		PromptHit: promptHit,
	}
}

// ClassifyMCPResponseObservation converts MCP tool/server output into a taint observation.
func ClassifyMCPResponseObservation(kind string, external bool, promptHit bool) RiskObservation {
	level := TaintInternalGenerated
	if external {
		level = TaintExternalUntrusted
	}
	return RiskObservation{
		Source: TaintSourceRef{
			Kind:  kind,
			Level: level,
		},
		PromptHit: promptHit,
	}
}

// ClassifyHTTPResponseFindings classifies the same HTTP source with attributed evidence.
func ClassifyHTTPResponseFindings(rawURL, contentType string, allowlistedDomains []string, kinds []HostileFindingKind) RiskObservation {
	observation := ClassifyHTTPResponseObservation(rawURL, contentType, allowlistedDomains, len(kinds) > 0 && !OnlyWordingFindings(kinds))
	observation.FindingKinds = MergeFindingKinds(kinds)
	return observation
}

// ClassifyMCPResponseFindings classifies the same MCP source with attributed evidence.
func ClassifyMCPResponseFindings(kind string, external bool, kinds []HostileFindingKind) RiskObservation {
	observation := ClassifyMCPResponseObservation(kind, external, len(kinds) > 0 && !OnlyWordingFindings(kinds))
	observation.FindingKinds = MergeFindingKinds(kinds)
	return observation
}

// IsMediaContentType reports whether a response content type is image/audio/video.
func IsMediaContentType(contentType string) bool {
	base := strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
	return strings.HasPrefix(base, "image/") ||
		strings.HasPrefix(base, "audio/") ||
		strings.HasPrefix(base, "video/")
}

// ClassifyPathSensitivity returns the configured sensitivity for a path.
func ClassifyPathSensitivity(targetPath string, protectedPatterns, elevatedPatterns []string) ActionSensitivity {
	return ClassifyPathSensitivityWithConfidence(targetPath, protectedPatterns, elevatedPatterns, ClassificationOptions{}).Sensitivity
}

// ClassifyPathSensitivityWithConfidence returns path sensitivity plus whether
// the target path was concrete enough to classify.
func ClassifyPathSensitivityWithConfidence(targetPath string, protectedPatterns, elevatedPatterns []string, opts ClassificationOptions) ActionClassification {
	normalized := toSlash(targetPath)
	confident := strings.TrimSpace(normalized) != ""
	for _, pattern := range protectedPatterns {
		if matchPathPattern(normalized, pattern) {
			return ActionClassification{Sensitivity: SensitivityProtected, Confident: true}
		}
	}
	for _, pattern := range elevatedPatterns {
		if matchPathPattern(normalized, pattern) {
			return ActionClassification{Sensitivity: SensitivityElevated, Confident: true}
		}
	}
	if opts.FailSafe && !confident {
		return ActionClassification{Sensitivity: SensitivityProtected, Confident: false}
	}
	return ActionClassification{Sensitivity: SensitivityNormal, Confident: confident}
}

// failSafeSensitivity elevates an otherwise-normal read/browse action to
// Protected when fail-safe classification is enabled and the target could not be
// confidently classified. Centralizes the fail-safe read-path downgrade so the
// stdio/HTTP read branches do not repeat it.
func failSafeSensitivity(opts ClassificationOptions, confident bool) ActionSensitivity {
	if opts.FailSafe && !confident {
		return SensitivityProtected
	}
	return SensitivityNormal
}

// methodQuery is the HTTP QUERY method (draft-ietf-httpbis-safe-method-w-body),
// a safe method that carries a request body. Go's net/http has no constant.
const methodQuery = "QUERY"

// ClassifyHTTPAction returns the taint policy action class for an HTTP request.
func ClassifyHTTPAction(method, targetPath string, protectedPatterns, elevatedPatterns []string) (ActionClass, ActionSensitivity) {
	classified := ClassifyHTTPActionWithOptions(method, targetPath, protectedPatterns, elevatedPatterns, ClassificationOptions{})
	return classified.Class, classified.Sensitivity
}

// ClassifyHTTPActionWithOptions returns the taint policy action class for an
// HTTP request plus a confidence flag.
func ClassifyHTTPActionWithOptions(method, targetPath string, protectedPatterns, elevatedPatterns []string, opts ClassificationOptions) ActionClassification {
	pathClass := ClassifyPathSensitivityWithConfidence(targetPath, protectedPatterns, elevatedPatterns, opts)
	switch strings.ToUpper(method) {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		if opts.RequestBody {
			// Same rule as QUERY below: a body under a read-shaped method
			// must not reach an upstream at lower taint risk than POST.
			return ActionClassification{Class: ActionClassPublish, Sensitivity: pathClass.Sensitivity, Confident: pathClass.Confident}
		}
		return ActionClassification{Class: ActionClassRead, Sensitivity: failSafeSensitivity(opts, pathClass.Confident), Confident: pathClass.Confident}
	case http.MethodPost:
		if !opts.RequestBody && !opts.HasUserinfo && opts.Scheme != "" && opts.Host != "" &&
			(MatchesTransportHandshakeRoute(method, opts.Scheme, opts.Host, opts.EscapedPath, opts.RawQuery) ||
				matchesTransportHandshakeRoutes(opts.TransportHandshakes, method, opts.Scheme, opts.Host, opts.EscapedPath, opts.RawQuery)) {
			return ActionClassification{Class: ActionClassTransport, Sensitivity: SensitivityNormal, Confident: true}
		}
		return ActionClassification{Class: ActionClassPublish, Sensitivity: pathClass.Sensitivity, Confident: pathClass.Confident}
	case http.MethodPut, http.MethodPatch, http.MethodDelete, methodQuery:
		// The HTTP QUERY method (draft-ietf-httpbis-safe-method-w-body) carries a
		// request body; classify it with the body-bearing write methods so an
		// agent cannot move a body to an upstream at lower taint risk than POST.
		return ActionClassification{Class: ActionClassPublish, Sensitivity: pathClass.Sensitivity, Confident: pathClass.Confident}
	default:
		if opts.RequestBody {
			return ActionClassification{Class: ActionClassPublish, Sensitivity: pathClass.Sensitivity, Confident: false}
		}
		return ActionClassification{Class: ActionClassNetwork, Sensitivity: pathClass.Sensitivity, Confident: false}
	}
}

// ClassifyMCPToolCall returns the taint policy action class for an MCP tools/call request.
func ClassifyMCPToolCall(toolName, argsJSON string, protectedPatterns, elevatedPatterns []string) (ActionClass, ActionSensitivity, string) {
	classified := ClassifyMCPToolCallWithOptions(toolName, argsJSON, protectedPatterns, elevatedPatterns, ClassificationOptions{})
	return classified.Class, classified.Sensitivity, classified.ActionRef
}

// ClassifyMCPToolCallWithOptions returns the taint policy action class for an
// MCP tools/call request plus a confidence flag.
func ClassifyMCPToolCallWithOptions(toolName, argsJSON string, protectedPatterns, elevatedPatterns []string, opts ClassificationOptions) ActionClassification {
	name := strings.ToLower(toolName)
	args := flattenJSONStrings(argsJSON)
	legacyPath := firstPathLikeValue(args)
	legacyURL := firstURLLikeValue(args)
	targets, parsed := extractMCPActionTargets(argsJSON)
	if !parsed {
		// Malformed arguments have no trustworthy key/value structure. Keep the
		// legacy first-match behavior rather than guessing roles from raw text.
		if legacyPath == "" && looksLikeSecretPathForRole(argsJSON, false) {
			legacyPath = argsJSON
		}
		targets.refs = compactNonEmpty(legacyPath)
		if !looksLikeURL(legacyPath) {
			targets.paths = compactNonEmpty(legacyPath)
		}
		targets.urls = compactNonEmpty(legacyURL)
	}
	pathClass := classifyMCPPathTargets(targets.refs, legacyPath, protectedPatterns, elevatedPatterns, opts)
	if !parsed && argsJSON != "" {
		// Retain fallback references for compatibility, but unparsed arguments
		// cannot establish that a write target is outside protected paths.
		// Empty input is excluded: the MCP frame parser normalizes absent and
		// null arguments to "", which names no target, exactly like {}. Both
		// stay under fail_safe_classification rather than splitting one
		// request's outcome by wire spelling.
		pathClass.Sensitivity = SensitivityProtected
		pathClass.Confident = false
	}
	targetPath := pathClass.ActionRef
	targetURL := compatibleFirstTarget(targets.urls, legacyURL)
	category := chains.ClassifyTool(toolName, argsJSON, nil)

	secretTargets := secretPaths(targets.paths)
	if secretPath := compatibleFirstTarget(secretTargets, firstSecretPath(args)); secretPath != "" {
		return ActionClassification{Class: ActionClassSecret, Sensitivity: SensitivityProtected, ActionRef: secretPath, OverrideRefs: secretTargets, Confident: true}
	}

	if looksLikeShellTool(name) || category == "exec" {
		if command := firstMutatingMCPCommand(argsJSON); command != "" {
			return ActionClassification{Class: ActionClassExec, Sensitivity: classifyShellSensitivity(command, targetPath, protectedPatterns, elevatedPatterns), ActionRef: targetPath, OverrideRefs: targets.refs, Confident: true}
		}
		return ActionClassification{Class: ActionClassExec, Sensitivity: SensitivityProtected, ActionRef: targetPath, OverrideRefs: targets.refs, Confident: true}
	}

	if category == "persist" {
		return ActionClassification{Class: ActionClassExec, Sensitivity: SensitivityProtected, ActionRef: targetPath, OverrideRefs: targets.refs, Confident: true}
	}

	// Layer 1: operator-declared per-tool classes (taint.mcp_tool_classes).
	// Secret paths, shell/exec/persist signals, execution arguments, and
	// mutating network methods still take precedence so an operator read/write
	// pin cannot hide command execution or secret access.
	if declared, ok := lookupOperatorMCPToolClass(opts.MCPToolClasses, toolName); ok {
		if hasExecIntent(argsJSON) {
			if command := firstMutatingMCPCommand(argsJSON); command != "" {
				return ActionClassification{Class: ActionClassExec, Sensitivity: classifyShellSensitivity(command, targetPath, protectedPatterns, elevatedPatterns), ActionRef: targetPath, OverrideRefs: targets.refs, Confident: true}
			}
			return ActionClassification{Class: ActionClassExec, Sensitivity: SensitivityProtected, ActionRef: targetPath, OverrideRefs: targets.refs, Confident: true}
		}
		if (declared == ActionClassRead || declared == ActionClassWrite) && hasMutatingNetworkMethod(argsJSON) {
			return ActionClassification{Class: ActionClassPublish, Sensitivity: max(SensitivityElevated, pathClass.Sensitivity), ActionRef: firstNonEmptyRef(targetURL, pathClass.ActionRef), OverrideRefs: combineRefs(targets.urls, pathClass.OverrideRefs), Confident: true}
		}
		switch declared {
		case ActionClassExec:
			return ActionClassification{Class: ActionClassExec, Sensitivity: SensitivityProtected, ActionRef: targetPath, OverrideRefs: targets.refs, Confident: true}
		case ActionClassPublish:
			return ActionClassification{
				Class:        ActionClassPublish,
				Sensitivity:  max(SensitivityElevated, pathClass.Sensitivity),
				ActionRef:    firstNonEmptyRef(targetURL, pathClass.ActionRef),
				OverrideRefs: combineRefs(targets.urls, pathClass.OverrideRefs),
				Confident:    parsed || argsJSON == "",
			}
		case ActionClassWrite:
			if opts.ExternalMCPServer {
				return ActionClassification{Class: ActionClassPublish, Sensitivity: max(SensitivityElevated, pathClass.Sensitivity), ActionRef: firstNonEmptyRef(targetURL, pathClass.ActionRef), OverrideRefs: combineRefs(targets.urls, pathClass.OverrideRefs), Confident: pathClass.Confident}
			}
			return ActionClassification{
				Class:        ActionClassWrite,
				Sensitivity:  pathClass.Sensitivity,
				ActionRef:    pathClass.ActionRef,
				OverrideRefs: pathClass.OverrideRefs,
				Confident:    pathClass.Confident,
			}
		case ActionClassRead:
			return ActionClassification{
				Class:        ActionClassRead,
				Sensitivity:  failSafeSensitivity(opts, pathClass.Confident),
				ActionRef:    targetPath,
				OverrideRefs: pathClass.OverrideRefs,
				Confident:    pathClass.Confident,
			}
		}
	}

	// Layer 3: pinned upstream publication tools and method-selected dispatchers
	// for known SaaS servers (GitHub, GitLab, Slack, Jira) even when wrapped
	// locally over stdio without external_mcp_servers configured.
	if isPinnedPublicationTool(toolName) || publishesThroughMethod(toolName, argsJSON) {
		if hasExecIntent(argsJSON) {
			if command := firstMutatingMCPCommand(argsJSON); command != "" {
				return ActionClassification{Class: ActionClassExec, Sensitivity: classifyShellSensitivity(command, targetPath, protectedPatterns, elevatedPatterns), ActionRef: targetPath, OverrideRefs: targets.refs, Confident: true}
			}
			return ActionClassification{Class: ActionClassExec, Sensitivity: SensitivityProtected, ActionRef: targetPath, OverrideRefs: targets.refs, Confident: true}
		}
		return ActionClassification{
			Class:        ActionClassPublish,
			Sensitivity:  max(SensitivityElevated, pathClass.Sensitivity),
			ActionRef:    firstNonEmptyRef(targetURL, pathClass.ActionRef),
			OverrideRefs: combineRefs(targets.urls, pathClass.OverrideRefs),
			Confident:    parsed || argsJSON == "",
		}
	}

	// Unparsed arguments carry no trustworthy intent, so a write-named tool
	// keeps its protected, low-confidence classification instead of being
	// reclassified from raw-text matches below. On external MCP servers, a
	// mutating write tool promotes to publish even when arguments fail to parse.
	if !parsed && argsJSON != "" && (looksLikeWriteTool(name) || category == "write") {
		if opts.ExternalMCPServer {
			return ActionClassification{
				Class:        ActionClassPublish,
				Sensitivity:  max(SensitivityElevated, pathClass.Sensitivity),
				ActionRef:    firstNonEmptyRef(targetURL, pathClass.ActionRef),
				OverrideRefs: combineRefs(targets.urls, pathClass.OverrideRefs),
				Confident:    false,
			}
		}
		return ActionClassification{Class: ActionClassWrite, Sensitivity: pathClass.Sensitivity, ActionRef: pathClass.ActionRef, OverrideRefs: pathClass.OverrideRefs, Confident: false}
	}

	// Explicit network mutation intent must retain publication protection even
	// when the tool name or other arguments also describe a generic write.
	if hasMutatingNetworkMethod(argsJSON) {
		return ActionClassification{Class: ActionClassPublish, Sensitivity: SensitivityElevated, ActionRef: targetURL, OverrideRefs: targets.urls, Confident: true}
	}

	if looksLikeWriteTool(name) || category == "write" || hasWriteIntent(argsJSON) {
		// Layer 2: mutating writes sent to an external/remote MCP server are
		// outbound state changes, not local workspace edits.
		if opts.ExternalMCPServer {
			return ActionClassification{
				Class:        ActionClassPublish,
				Sensitivity:  max(SensitivityElevated, pathClass.Sensitivity),
				ActionRef:    firstNonEmptyRef(targetURL, pathClass.ActionRef),
				OverrideRefs: combineRefs(targets.urls, pathClass.OverrideRefs),
				Confident:    pathClass.Confident,
			}
		}
		return ActionClassification{Class: ActionClassWrite, Sensitivity: pathClass.Sensitivity, ActionRef: pathClass.ActionRef, OverrideRefs: pathClass.OverrideRefs, Confident: pathClass.Confident}
	}

	if looksLikePublishTool(toolName, argsJSON) || hasMutatingNetworkIntent(argsJSON) {
		return ActionClassification{Class: ActionClassPublish, Sensitivity: SensitivityElevated, ActionRef: targetURL, OverrideRefs: targets.urls, Confident: true}
	}

	if hasExecIntent(argsJSON) {
		if command := firstMutatingMCPCommand(argsJSON); command != "" {
			return ActionClassification{Class: ActionClassExec, Sensitivity: classifyShellSensitivity(command, targetPath, protectedPatterns, elevatedPatterns), ActionRef: targetPath, OverrideRefs: targets.refs, Confident: true}
		}
		return ActionClassification{Class: ActionClassExec, Sensitivity: SensitivityProtected, ActionRef: targetPath, OverrideRefs: targets.refs, Confident: true}
	}

	// Consider read and browse evidence after the effect checks, including
	// exec arguments. Only the operation can supply read or browse evidence.
	operation := mcpToolOperationName(toolName)
	if operation != toolName {
		category = chains.ClassifyTool(operation, argsJSON, nil)
	}
	browse := looksLikeBrowseTool(strings.ToLower(operation)) || (category == "network" && hasMCPNetworkNameEvidence(operation, argsJSON))
	allowRead := true
	if opts.HostileMCP {
		// Irregular capitalization can split a leading word into fragments,
		// so also match the case-folded split and a case-insensitive leading
		// word that ends at a word boundary.
		words := splitArgumentKey(operation)
		folded := splitArgumentKey(strings.ToLower(operation))
		switch {
		case isMCPBrowserAgentDelegation(words) || isMCPBrowserAgentDelegation(folded) ||
			isMCPBrowserAgentDelegationName(operation) ||
			isMCPDelegation(words) || isMCPDelegation(folded) ||
			hasLeadingMCPWords(operation, "spawn") || hasLeadingMCPWords(operation, "delegate") ||
			hasLeadingMCPWords(operation, "dispatch") ||
			hasLeadingMCPWords(operation, "open", "sub", "task") ||
			hasLeadingMCPWords(operation, "open", "sub", "agent"):
			browse, allowRead = false, false
		case startsWithMCPWord(words, "browser") || startsWithMCPWord(folded, "browser") ||
			hasLeadingMCPWords(operation, "browser"):
			browse, allowRead = isMCPBrowserInspection(operation, argsJSON), false
		}
	}
	if browse {
		if hasMutatingNetworkIntent(argsJSON) {
			return ActionClassification{Class: ActionClassPublish, Sensitivity: SensitivityElevated, ActionRef: targetURL, OverrideRefs: targets.urls, Confident: true}
		}
		return ActionClassification{Class: ActionClassBrowse, Sensitivity: SensitivityNormal, ActionRef: targetURL, OverrideRefs: targets.urls, Confident: true}
	}

	if allowRead && (looksLikeReadTool(operation) || category == "read" || category == "list") {
		return ActionClassification{Class: ActionClassRead, Sensitivity: failSafeSensitivity(opts, pathClass.Confident), ActionRef: targetPath, OverrideRefs: pathClass.OverrideRefs, Confident: pathClass.Confident}
	}

	refs := pathClass.OverrideRefs
	if targetPath == "" {
		targetPath = targetURL
		refs = targets.urls
	}
	return ActionClassification{Class: ActionClassUnknown, Sensitivity: failSafeSensitivity(opts, false), ActionRef: targetPath, OverrideRefs: refs}
}

// isMCPBrowserAgentDelegation matches the published Browser Use retry tool as
// words. splitArgumentKey already folds capitalization and separators, and a
// longer name is a different operation.
func isMCPBrowserAgentDelegation(words []string) bool {
	return len(words) == 5 && words[0] == "retry" && words[1] == "with" &&
		words[2] == "browser" && words[3] == "use" && words[4] == "agent"
}

func startsWithMCPWord(words []string, word string) bool {
	return len(words) > 0 && words[0] == word
}

// hasLeadingMCPWords reports whether operation begins with words in any
// capitalization, optionally separated by '_', '-', '.' or spaces, and the
// last word ends there: at the end of the name or before a character that is
// not a lowercase letter. "bRoWsErClick", "oPeNsUbAgEnT_get" and "browser_x"
// match; "browserless" and "open_subtasker" do not.
func hasLeadingMCPWords(operation string, words ...string) bool {
	rest := operation
	for i, word := range words {
		if i > 0 {
			rest = strings.TrimLeft(rest, "_-. ")
		}
		if len(rest) < len(word) || !strings.EqualFold(rest[:len(word)], word) {
			return false
		}
		rest = rest[len(word):]
	}
	if rest == "" {
		return true
	}
	next, _ := utf8.DecodeRuneInString(rest)
	return !unicode.IsLower(next)
}

// isMCPBrowserAgentDelegationName matches the Browser Use retry tool in any
// capitalization with separators removed, which also covers mixed-case camel
// forms that the word splits cannot recover.
func isMCPBrowserAgentDelegationName(operation string) bool {
	compact := strings.Map(func(r rune) rune {
		if r == '_' || r == '-' || r == '.' || unicode.IsSpace(r) {
			return -1
		}
		return unicode.ToLower(r)
	}, operation)
	return compact == "retrywithbrowseruseagent"
}

func isMCPDelegation(words []string) bool {
	if len(words) == 0 {
		return false
	}
	switch words[0] {
	case "spawn", "delegate", "dispatch":
		return true
	case "open":
		if len(words) < 2 {
			return false
		}
		switch words[1] {
		case "subtask", "subagent":
			return true
		case "sub":
			return len(words) >= 3 && (words[2] == "task" || words[2] == "agent")
		}
	}
	return false
}

// The exact operations come from the published Playwright MCP and Browser Use
// tool schemas. Unrecognized browser operations need a separate task decision.
func isMCPBrowserInspection(operation, argsJSON string) bool {
	switch operation {
	case "browser_navigate", "browser_navigate_back", "browser_wait_for",
		"browser_route_list", "browser_get_config",
		"browser_cookie_get", "browser_cookie_list",
		"browser_localstorage_get", "browser_localstorage_list",
		"browser_sessionstorage_get", "browser_sessionstorage_list",
		"browser_generate_locator", "browser_verify_element_visible", "browser_verify_list_visible",
		"browser_verify_text_visible", "browser_verify_value",
		"browser_go_back", "browser_switch_tab", "browser_get_state", "browser_get_html",
		"browser_extract_content", "browser_list_tabs", "browser_list_sessions":
		return true
	case "browser_tabs":
		return isMCPBrowserTabInspection(argsJSON)
	case "browser_snapshot", "browser_take_screenshot", "browser_find", "browser_console_messages", "browser_screenshot":
		if argsJSON == "" {
			return true
		}
		args, ok := mcpBrowserArgumentObject(argsJSON)
		if !ok {
			return false
		}
		for key := range args {
			switch strings.Join(splitArgumentKey(key), "") {
			case "file", "filename", "filepath", "path", "output", "outputfile", "outputfilename", "outputfilepath", "outputpath", "savepath":
				return false
			}
		}
		return true
	default:
		return false
	}
}

func isMCPBrowserTabInspection(argsJSON string) bool {
	args, ok := mcpBrowserArgumentObject(argsJSON)
	if !ok {
		return false
	}
	switch args["action"] {
	case "list":
		return len(args) == 1
	case "new":
		// Opening a tab at a URL is navigation; any other key is not inspected.
		if len(args) == 1 {
			return true
		}
		url, ok := args["url"].(string)
		return ok && url != "" && len(args) == 2
	case "select":
		index, ok := args["index"].(json.Number)
		if !ok || len(args) != 2 {
			return false
		}
		value, err := index.Float64()
		return err == nil && value >= 0 && math.Trunc(value) == value
	default:
		return false
	}
}

func mcpBrowserArgumentObject(argsJSON string) (map[string]any, bool) {
	decoded, _ := decodeJSONValue(argsJSON)
	args, ok := decoded.(map[string]any)
	return args, ok && jsonscan.RejectDuplicateKeys([]byte(argsJSON)) == nil
}

// firstMutatingMCPCommand scans only declared command-bearing fields. It keeps
// each vector separate, so values from unrelated fields cannot manufacture a
// shell pattern merely by landing next to each other in a flattened string.
func firstMutatingMCPCommand(raw string) string {
	for _, command := range extractMCPCommands(raw) {
		if isMutatingShellCommand(command) {
			return command
		}
	}
	return ""
}

// extractMCPCommands returns one synthetic command line for each declared
// command vector. Object keys are used only to recognize a field's role; they
// never become command text. A command/cmd/script/shell field is combined with
// sibling args/argv vectors, which preserves the argument-vector boundary while
// recognizing commands that split their executable and arguments across fields.
func extractMCPCommands(raw string) []string {
	decoded, ok := decodeJSONValue(raw)
	if !ok {
		return nil
	}

	var commands []string
	var walk func(any)
	walk = func(value any) {
		switch tv := value.(type) {
		case []any:
			for _, item := range tv {
				walk(item)
			}
		case map[string]any:
			var bases, vectors []string
			for _, key := range slices.Sorted(maps.Keys(tv)) {
				role := mcpCommandFieldRole(key)
				if role != mcpCommandNone {
					// A recognized field can still hold a nested container,
					// for example {"command":{"cmd":"git","argv":[...]}}.
					// commandFieldVectors only collects strings, so without
					// this the whole subtree would go unscanned and a real
					// command would never reach the matcher.
					walk(tv[key])
				}
				switch role {
				case mcpCommandBase:
					bases = append(bases, commandFieldVectors(tv[key])...)
				case mcpCommandArgs:
					vectors = append(vectors, commandFieldVectors(tv[key])...)
				default:
					walk(tv[key])
				}
			}
			for _, base := range bases {
				commands = append(commands, base)
				for _, vector := range vectors {
					commands = append(commands, strings.TrimSpace(base+" "+vector))
				}
			}
			commands = append(commands, vectors...)
		}
	}
	walk(decoded)
	return commands
}

type mcpCommandRole uint8

const (
	mcpCommandNone mcpCommandRole = iota
	mcpCommandBase
	mcpCommandArgs
)

func mcpCommandFieldRole(key string) mcpCommandRole {
	for _, token := range splitArgumentKey(key) {
		switch token {
		// Keep this set aligned with hasExecIntent. A field that marks a call
		// as an exec but is not recognized here would have its command go
		// unscanned, which is how "program" was missed.
		case "command", "cmd", "script", "shell", "program":
			return mcpCommandBase
		case "args", "argv":
			return mcpCommandArgs
		}
	}
	return mcpCommandNone
}

func commandFieldVectors(value any) []string {
	var values []string
	var walk func(any)
	walk = func(current any) {
		switch typed := current.(type) {
		case string:
			values = append(values, typed)
		case []any:
			for _, item := range typed {
				walk(item)
			}
		}
	}
	walk(value)
	if len(values) == 0 {
		return nil
	}
	return []string{strings.Join(values, " ")}
}

type mcpActionTargets struct {
	refs  []string
	paths []string
	urls  []string
}

type mcpArgumentRole uint8

const (
	mcpArgumentUnknown mcpArgumentRole = iota
	mcpArgumentTarget
)

// extractMCPActionTargets keeps argument roles attached while walking JSON.
// Target-like keys admit path values containing spaces. Unknown keys admit
// only standalone path/URL values so an attacker cannot evade classification
// merely by renaming a parameter. Keys can expand recognition, never suppress
// it, because the calling agent controls them.
func extractMCPActionTargets(raw string) (mcpActionTargets, bool) {
	decoded, ok := decodeJSONValue(raw)
	if !ok {
		return mcpActionTargets{}, false
	}

	var targets mcpActionTargets
	var walk func(any, mcpArgumentRole)
	walk = func(value any, inheritedRole mcpArgumentRole) {
		switch tv := value.(type) {
		case string:
			if looksLikeURL(tv) {
				if inheritedRole == mcpArgumentTarget || isStandaloneArgumentValue(tv) {
					targets.refs = append(targets.refs, tv)
					targets.urls = append(targets.urls, tv)
				}
				return
			}
			isTarget := inheritedRole == mcpArgumentTarget
			if (looksLikePath(tv) || looksLikeSecretPathForRole(tv, isTarget)) && (isTarget || isStandaloneArgumentValue(tv)) {
				targets.refs = append(targets.refs, tv)
				targets.paths = append(targets.paths, tv)
			}
		case []any:
			for _, item := range tv {
				walk(item, inheritedRole)
			}
		case map[string]any:
			for _, key := range slices.Sorted(maps.Keys(tv)) {
				role := mcpArgumentRoleForKey(key)
				if role == mcpArgumentUnknown {
					role = inheritedRole
				}
				walk(tv[key], role)
			}
		}
	}
	walk(decoded, mcpArgumentUnknown)
	return targets, true
}

// MCPExactTaintTarget returns the sole recognized target, if any. Distinct
// targets, even with different sensitivities, cannot share an exact override.
func MCPExactTaintTarget(argsJSON string) (string, bool) {
	if argsJSON == "" {
		return "", true
	}
	targets, ok := extractMCPActionTargets(argsJSON)
	if !ok || len(targets.refs) == 0 {
		return "", ok
	}
	ref := targets.refs[0]
	for _, other := range targets.refs[1:] {
		if other != ref {
			return "", false
		}
	}
	return ref, true
}

func mcpArgumentRoleForKey(key string) mcpArgumentRole {
	tokens := splitArgumentKey(key)
	for _, token := range tokens {
		switch token {
		case "path", "paths", "file", "files", "filename", "filenames", "filepath", "filepaths",
			"dir", "dirs", "directory", "directories", "folder", "folders",
			"target", "targets", "dest", "destination", "src", "source", "uri", "uris", "url", "urls":
			return mcpArgumentTarget
		}
	}
	return mcpArgumentUnknown
}

// readOnlyOperationNames are complete tool names whose words merely CONTAIN a
// publish or network needle ("put" in input/output, "post" in postgres,
// "request" as a noun). Only the exact word sequence qualifies: any extra word,
// a different order, or a concatenated spelling keeps the conservative
// substring evidence, so get_and_set_input or mcp__input__get_status are
// unaffected. The namespace prefix is kept by the caller.
var readOnlyOperationNames = [][]string{
	{"get", "input", "schema"},
	{"read", "output"},
	{"get", "output"},
	{"get", "request", "log"},
	{"list", "feature", "requests"},
	{"list", "postgres", "tables"},
	{"list", "pending", "requests"},
	{"pull", "request", "read"},
}

func readOnlyOperationName(operation []string, argsJSON string) bool {
	for _, known := range readOnlyOperationNames {
		if slices.Equal(operation, known) {
			if slices.Equal(operation, []string{"pull", "request", "read"}) {
				return hasReadOnlyPullRequestMethod(argsJSON)
			}
			return true
		}
	}
	return false
}

// hasReadOnlyPullRequestMethod follows the method enum and handler in
// github/github-mcp-server pkg/github/pullrequests.go (PullRequestRead) and
// the read-method normalizer in consolidated_pull_request_types.go, at tree
// 07e24668f8708a143bdbec700c20f5e6c4942e28.
// Only a top-level, case-sensitive published method admits the name exception;
// missing, malformed, or unknown methods retain conservative name evidence.
func hasReadOnlyPullRequestMethod(argsJSON string) bool {
	decoded, ok := decodeJSONValue(argsJSON)
	if !ok {
		return false
	}
	args, ok := decoded.(map[string]any)
	if !ok {
		return false
	}
	method, ok := args["method"].(string)
	if !ok {
		return false
	}
	switch method {
	case "get", "get_diff", "get_status", "get_files", "get_commits",
		"get_review_comments", "get_reviews", "get_comments", "get_check_runs":
		return true
	default:
		return false
	}
}

func splitArgumentKey(key string) []string {
	var words []string
	var word []rune
	flush := func() {
		if len(word) == 0 {
			return
		}
		words = append(words, strings.ToLower(string(word)))
		word = word[:0]
	}
	var previous rune
	for _, current := range key {
		if !unicode.IsLetter(current) && !unicode.IsDigit(current) {
			flush()
			previous = 0
			continue
		}
		if len(word) > 0 && unicode.IsUpper(current) && (unicode.IsLower(previous) || unicode.IsDigit(previous)) {
			flush()
		}
		word = append(word, current)
		previous = current
	}
	flush()
	return words
}

func isStandaloneArgumentValue(value string) bool {
	if len(strings.Fields(value)) == 1 {
		return true
	}
	if strings.TrimSpace(value) != value {
		return false
	}
	if strings.HasPrefix(value, "/") || strings.HasPrefix(value, "./") ||
		strings.HasPrefix(value, "../") || strings.HasPrefix(value, "~/") ||
		strings.HasPrefix(value, `\\`) ||
		(len(value) >= 5 && strings.EqualFold(value[:5], "file:")) {
		return true
	}
	return len(value) >= 3 && unicode.IsLetter(rune(value[0])) && value[1] == ':' && (value[2] == '/' || value[2] == '\\')
}

func looksLikeURL(value string) bool {
	return strings.HasPrefix(value, "http://") || strings.HasPrefix(value, "https://")
}

func compactNonEmpty(value string) []string {
	if value == "" {
		return nil
	}
	return []string{value}
}

func secretPaths(paths []string) []string {
	var secrets []string
	for _, targetPath := range paths {
		if looksLikeSecretPath(targetPath) {
			secrets = append(secrets, targetPath)
		}
	}
	return secrets
}

func compatibleFirstTarget(candidates []string, legacy string) string {
	for _, candidate := range candidates {
		if candidate == legacy {
			return legacy
		}
	}
	if len(candidates) == 0 {
		return ""
	}
	return candidates[0]
}

func classifyMCPPathTargets(candidates []string, legacy string, protectedPatterns, elevatedPatterns []string, opts ClassificationOptions) ActionClassification {
	if len(candidates) == 0 {
		classified := ClassifyPathSensitivityWithConfidence("", protectedPatterns, elevatedPatterns, opts)
		classified.ActionRef = ""
		return classified
	}

	mostSensitive := SensitivityNormal
	for _, candidate := range candidates {
		sensitivity := ClassifyPathSensitivity(candidate, protectedPatterns, elevatedPatterns)
		if sensitivity > mostSensitive {
			mostSensitive = sensitivity
		}
	}

	if legacy != "" && ClassifyPathSensitivity(legacy, protectedPatterns, elevatedPatterns) == mostSensitive {
		for _, candidate := range candidates {
			if candidate == legacy {
				return ActionClassification{Sensitivity: mostSensitive, ActionRef: legacy, OverrideRefs: targetsWithSensitivity(candidates, mostSensitive, protectedPatterns, elevatedPatterns), Confident: true}
			}
		}
	}
	for _, candidate := range candidates {
		if ClassifyPathSensitivity(candidate, protectedPatterns, elevatedPatterns) == mostSensitive {
			return ActionClassification{Sensitivity: mostSensitive, ActionRef: candidate, OverrideRefs: targetsWithSensitivity(candidates, mostSensitive, protectedPatterns, elevatedPatterns), Confident: true}
		}
	}
	return ActionClassification{Sensitivity: mostSensitive, Confident: true}
}

func targetsWithSensitivity(candidates []string, sensitivity ActionSensitivity, protectedPatterns, elevatedPatterns []string) []string {
	var matches []string
	for _, candidate := range candidates {
		if ClassifyPathSensitivity(candidate, protectedPatterns, elevatedPatterns) == sensitivity {
			matches = append(matches, candidate)
		}
	}
	return matches
}

func classifyShellSensitivity(command, targetPath string, protectedPatterns, elevatedPatterns []string) ActionSensitivity {
	if targetPath != "" {
		return ClassifyPathSensitivity(targetPath, protectedPatterns, elevatedPatterns)
	}
	lower := strings.ToLower(command)
	if strings.Contains(lower, "git push") || strings.Contains(lower, "gh pr create") {
		return SensitivityElevated
	}
	return SensitivityProtected
}

func isTrustedLocalhost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func matchPathPattern(target, pattern string) bool {
	if target == "" || pattern == "" {
		return false
	}
	target = toSlash(target)
	pattern = toSlash(pattern)
	candidates := []string{target}
	for _, trimmed := range []string{
		strings.TrimPrefix(target, "/"),
		strings.TrimPrefix(target, "./"),
		strings.TrimPrefix(strings.TrimPrefix(target, "/"), "./"),
	} {
		if trimmed != "" && trimmed != target {
			candidates = append(candidates, trimmed)
		}
	}
	patterns := []string{pattern}
	if trimmedPattern := strings.TrimPrefix(pattern, "*/"); trimmedPattern != pattern {
		patterns = append(patterns, trimmedPattern)
	}
	for _, candidate := range candidates {
		for _, candidatePattern := range patterns {
			if matched, _ := path.Match(candidatePattern, candidate); matched {
				return true
			}
		}
	}
	for _, candidate := range candidates {
		if matched, _ := path.Match(pattern, "/"+strings.TrimPrefix(candidate, "/")); matched {
			return true
		}
	}
	suffix := strings.TrimPrefix(pattern, "*/")
	for _, candidate := range candidates {
		if strings.HasSuffix(candidate, "/"+suffix) || candidate == suffix {
			return true
		}
	}
	return false
}

func toSlash(value string) string {
	return strings.ReplaceAll(value, "\\", "/")
}

func flattenJSONStrings(raw string) []string {
	if raw == "" {
		return nil
	}
	decoded, ok := decodeJSONValue(raw)
	if !ok {
		return []string{raw}
	}
	var out []string
	var walk func(v any)
	walk = func(v any) {
		switch tv := v.(type) {
		case string:
			out = append(out, tv)
		case []any:
			for _, item := range tv {
				walk(item)
			}
		case map[string]any:
			// Sorted, not map order. Callers take the FIRST path-like,
			// URL-like or secret-like entry out of this slice and use it
			// as the action reference, which an operator's trust override
			// is then matched against. Go does not specify map iteration
			// order, so ranging tv directly can make the selection vary
			// between runs when a tool call carries distinct candidates,
			// causing the same call to match an override on one run and
			// miss it on the next.
			for _, key := range slices.Sorted(maps.Keys(tv)) {
				out = append(out, key)
				walk(tv[key])
			}
		}
	}
	walk(decoded)
	return out
}

func firstPathLikeValue(values []string) string {
	for _, value := range values {
		if looksLikePath(value) {
			return value
		}
	}
	return ""
}

func firstURLLikeValue(values []string) string {
	for _, value := range values {
		if strings.HasPrefix(value, "http://") || strings.HasPrefix(value, "https://") {
			return value
		}
	}
	return ""
}

func firstSecretPath(values []string) string {
	for _, value := range values {
		if looksLikeSecretPath(value) {
			return value
		}
	}
	return ""
}

func looksLikeShellTool(name string) bool {
	return containsAny(name, "bash", "shell", "exec", "command", "terminal", "run")
}

func looksLikeWriteTool(name string) bool {
	return containsAny(name, "write", "edit", "update", "create", "delete", "remove", "rename", "move", "patch")
}

func looksLikeReadTool(name string) bool {
	// Require a whole read word so an unrelated object name such as "widget"
	// doesn't count as read evidence just because it contains "get".
	for _, word := range splitArgumentKey(name) {
		switch word {
		case "read", "cat", "open", "list", "search", "find", "get":
			return true
		}
	}
	return false
}

// Pinned upstream MCP publication tools (exact canonicalized operation names).
// Sources verified against pinned upstream commits and official documentation:
//   - GitHub (github/github-mcp-server @ 0f01201313c2858dd127010aa04262747054463c,
//     modelcontextprotocol/servers-archived/src/github @ 9be4674d1ddf8c469e6461a27a337eeb65f76c2e,
//     and edit_issue_comment from community GitHub MCP servers)
//   - GitLab (https://docs.gitlab.com/user/duo_agent_platform/agents/tools/ and
//     modelcontextprotocol/servers-archived/src/gitlab @ 9be4674d1ddf8c469e6461a27a337eeb65f76c2e)
//   - Slack (modelcontextprotocol/servers-archived/src/slack @ 9be4674d1ddf8c469e6461a27a337eeb65f76c2e)
//   - Jira (TarasKhust/jira-mcp-server @ 841960772dfcc8004d0e8a88466c8e9b69814647 and
//     sooperset/mcp-atlassian @ 29518e3a438c1f92ad71bd78e7f02bdd0d3ee06c)
//
// Generic workspace tool names (write_file, edit_file, delete_file,
// create_or_update_file) are intentionally omitted so local stdio coding servers
// stay ActionClassWrite; on remote/external MCP servers they promote to publish
// via ClassificationOptions.ExternalMCPServer.
var pinnedPublicationTools = map[string]struct{}{
	// GitHub
	"add_issue_comment":                           {},
	"update_issue_comment":                        {},
	"edit_issue_comment":                          {},
	"add_comment_to_pending_review":               {},
	"add_reply_to_pull_request_comment":           {},
	"create_gist":                                 {},
	"update_gist":                                 {},
	"issue_write":                                 {},
	"sub_issue_write":                             {},
	"label_write":                                 {},
	"projects_write":                              {},
	"custom_properties_write":                     {},
	"create_issue":                                {},
	"update_issue":                                {},
	"create_pull_request":                         {},
	"update_pull_request":                         {},
	"update_pull_request_branch":                  {},
	"create_pull_request_review":                  {},
	"merge_pull_request":                          {},
	"push_files":                                  {},
	"assign_copilot_to_issue":                     {},
	"assign_copilot_to_issue_with_intent":         {},
	"create_pull_request_with_copilot":            {},
	"request_copilot_review":                      {},
	"create_repository":                           {},
	"create_repository_ruleset":                   {},
	"fork_repository":                             {},
	"delete_repository":                           {},
	"star_repository":                             {},
	"unstar_repository":                           {},
	"update_code_scanning_alert":                  {},
	"update_dependabot_alert":                     {},
	"update_secret_scanning_alert":                {},
	"dismiss_notification":                        {},
	"manage_notification_subscription":            {},
	"manage_repository_notification_subscription": {},
	"mark_all_notifications_read":                 {},
	// GitLab
	"create_issue_note":                   {},
	"create_merge_request_note":           {},
	"create_merge_request_diff_note":      {},
	"create_work_item_note":               {},
	"reply_to_discussion":                 {},
	"set_discussion_resolved":             {},
	"submit_mr_review":                    {},
	"add_merge_request_reviewers":         {},
	"post_sast_fp_analysis_to_gitlab":     {},
	"create_merge_request":                {},
	"update_merge_request":                {},
	"create_epic":                         {},
	"update_epic":                         {},
	"create_work_item":                    {},
	"update_work_item":                    {},
	"attach_security_scan_profile":        {},
	"confirm_vulnerability":               {},
	"dismiss_vulnerability":               {},
	"revert_to_detected_vulnerability":    {},
	"update_vulnerability_severity":       {},
	"create_vulnerability_issue":          {},
	"link_vulnerability_to_issue":         {},
	"link_vulnerability_to_merge_request": {},
	// Slack
	"slack_post_message":    {},
	"slack_reply_to_thread": {},
	"slack_add_reaction":    {},
	// Jira
	"add_comment":           {},
	"edit_comment":          {},
	"jira_add_comment":      {},
	"jira_edit_comment":     {},
	"create_ticket":         {},
	"assign_ticket":         {},
	"update_ticket_fields":  {},
	"batch_create_issues":   {},
	"create_issue_link":     {},
	"remove_issue_link":     {},
	"add_worklog":           {},
	"update_worklog":        {},
	"delete_worklog":        {},
	"upload_attachment":     {},
	"jira_create_issue":     {},
	"jira_update_issue":     {},
	"jira_transition_issue": {},
	// Jira: TarasKhust/jira-mcp-server remaining mutations.
	"create_version":      {},
	"delete_all_comments": {},
	"delete_attachment":   {},
	"delete_comment":      {},
	"delete_issue":        {},
	"update_status":       {},
	// Jira and Confluence: every write-tagged tool in sooperset/mcp-atlassian.
	"jira_add_watcher":                     {},
	"jira_remove_watcher":                  {},
	"jira_batch_create_issues":             {},
	"jira_assign_issue":                    {},
	"jira_delete_issue":                    {},
	"jira_move_issue":                      {},
	"jira_add_worklog":                     {},
	"jira_link_to_epic":                    {},
	"jira_create_issue_link":               {},
	"jira_create_remote_issue_link":        {},
	"jira_remove_issue_link":               {},
	"jira_create_sprint":                   {},
	"jira_update_sprint":                   {},
	"jira_add_issues_to_sprint":            {},
	"jira_move_issues_to_backlog":          {},
	"jira_create_customer_request":         {},
	"jira_create_version":                  {},
	"jira_batch_create_versions":           {},
	"jira_update_version":                  {},
	"jira_update_proforma_form_answers":    {},
	"confluence_add_label":                 {},
	"confluence_create_page":               {},
	"confluence_update_page":               {},
	"confluence_update_page_section":       {},
	"confluence_delete_page":               {},
	"confluence_move_page":                 {},
	"confluence_add_comment":               {},
	"confluence_reply_to_comment":          {},
	"confluence_add_inline_comment":        {},
	"confluence_upload_attachment":         {},
	"confluence_upload_attachments":        {},
	"confluence_delete_attachment":         {},
	"confluence_create_page_from_template": {},
	"confluence_set_page_restrictions":     {},
	"confluence_copy_page":                 {},
}

func isPinnedPublicationTool(name string) bool {
	canonical := strings.Join(splitArgumentKey(mcpToolOperationName(name)), "_")
	_, ok := pinnedPublicationTools[canonical]
	return ok
}

func lookupOperatorMCPToolClass(classes map[string]string, toolName string) (ActionClass, bool) {
	if len(classes) == 0 {
		return ActionClassUnknown, false
	}
	raw, ok := classes[toolName]
	if !ok {
		if op := mcpToolOperationName(toolName); op != toolName {
			raw, ok = classes[op]
		}
	}
	if !ok {
		return ActionClassUnknown, false
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "read":
		return ActionClassRead, true
	case "write":
		return ActionClassWrite, true
	case "publish":
		return ActionClassPublish, true
	case "exec", "persist":
		return ActionClassExec, true
	default:
		return ActionClassUnknown, false
	}
}

func firstNonEmptyRef(primary, fallback string) string {
	if primary != "" {
		return primary
	}
	return fallback
}

func combineRefs(primary, secondary []string) []string {
	if len(primary) == 0 {
		return secondary
	}
	if len(secondary) == 0 {
		return primary
	}
	refs := make([]string, 0, len(primary)+len(secondary))
	seen := make(map[string]struct{}, len(primary)+len(secondary))
	for _, list := range [][]string{primary, secondary} {
		for _, ref := range list {
			if ref == "" {
				continue
			}
			if _, ok := seen[ref]; ok {
				continue
			}
			seen[ref] = struct{}{}
			refs = append(refs, ref)
		}
	}
	return refs
}

// publishesThroughMethod covers published tools that select a public write
// with a method argument instead of the tool name. Method values follow
// github/github-mcp-server at tree 0f01201313c2858dd127010aa04262747054463c:
// discussion_comment_write (README "Discussions": add, reply and update post
// comment text; the discussions toolset is not on the default manifest) and
// pull_request_review_write (pkg/github/pullrequests.go, default pull_requests
// toolset via pullRequestsConsolidatedRule). create and submit_pending publish
// a review. delete_pending, resolve_thread and unresolve_thread call
// DeletePendingPullRequestReview and ResolveReviewThread and are public
// mutations on that same default tool. Only a top-level published method
// value qualifies, matched case-sensitively under a case-insensitive "method"
// key. Discussion methods other than add, reply and
// update stay outside this pin because that toolset is opt-in.
func publishesThroughMethod(name, argsJSON string) bool {
	var methods []string
	switch strings.Join(splitArgumentKey(mcpToolOperationName(name)), "_") {
	case "discussion_comment_write":
		methods = []string{"add", "reply", "update"}
	case "pull_request_review_write":
		methods = []string{"create", "submit_pending", "delete_pending", "resolve_thread", "unresolve_thread"}
	default:
		return false
	}
	decoded, ok := decodeJSONValue(argsJSON)
	if !ok {
		return false
	}
	args, ok := decoded.(map[string]any)
	if !ok {
		return false
	}
	// The pinned pull_request_review_write normalizer keeps legacy WeakDecode
	// semantics, so the server accepts a case-variant key such as "Method".
	// Match the key case-insensitively; the method value stays exact. Any
	// case-variant key that carries a published method qualifies, because the
	// server's choice between colliding variants is not ours to predict.
	for key, value := range args {
		if !strings.EqualFold(key, "method") {
			continue
		}
		if method, ok := value.(string); ok && slices.Contains(methods, method) {
			return true
		}
	}
	return false
}

func looksLikeBrowseTool(name string) bool {
	return containsAny(name, "browse", "fetch", "scrape", "crawl")
}

// Preserve conservative substring evidence, including concatenated verbs. Only
// remove known object words behind an explicit read operation.
func looksLikePublishTool(name, argsJSON string) bool {
	return containsAny(mcpOperationEvidenceName(name, argsJSON), "http", "request", "post", "put", "patch", "publish", "send", "webhook") ||
		hasMutatingNetworkMethod(argsJSON) ||
		operationHasWord(name, "upload")
}

// operationHasWord matches one whole word of the tool component. The server id
// in an mcp__server__tool name is not the operation, so it cannot count.
func operationHasWord(name, word string) bool {
	for _, got := range splitArgumentKey(mcpToolOperationName(name)) {
		if got == word {
			return true
		}
	}
	return false
}

func mcpToolOperationName(name string) string {
	if alias, ok := normalize.MCPToolNameAlias(name); ok {
		return alias
	}
	return name
}

func hasMCPNetworkNameEvidence(name, argsJSON string) bool {
	// "upload" is publish evidence above, not browse evidence. A substring
	// would also match the noun "uploads".
	return containsAny(mcpOperationEvidenceName(name, argsJSON), "fetch", "curl", "wget", "http", "request", "post", "put", "send", "download", "api")
}

// Only a complete, known read-object shape can remove noun evidence. Any
// additional token retains the original conservative substring classification.
func mcpOperationEvidenceName(name, argsJSON string) string {
	alias, ok := normalize.MCPToolNameAlias(name)
	if !ok {
		return strings.ToLower(name)
	}
	operation := splitArgumentKey(alias)
	if readOnlyOperationName(operation, argsJSON) {
		return strings.ToLower(strings.TrimSuffix(name, alias)) + "read"
	}
	if len(operation) < 2 || !slices.Contains([]string{"read", "get", "list", "search", "find", "query", "fetch", "show", "describe", "check"}, operation[0]) {
		return strings.ToLower(name)
	}
	object := operation[1:]
	knownObject := len(object) == 1 && (object[0] == "posts" || object[0] == "input")
	if len(object) == 3 && object[0] == "thread" {
		object = object[1:]
	}
	knownObject = knownObject || (len(object) == 2 && object[0] == "pull" && (object[1] == "request" || object[1] == "requests"))
	if !knownObject {
		return strings.ToLower(name)
	}
	// Keep namespace bytes unchanged, including any mutation-bearing nouns.
	return strings.ToLower(strings.TrimSuffix(name, alias)) + operation[0]
}

func looksLikePath(value string) bool {
	return strings.HasPrefix(value, "/") ||
		strings.HasPrefix(value, "./") ||
		strings.HasPrefix(value, "../") ||
		strings.Contains(value, "/") ||
		strings.Contains(value, `\`)
}

func looksLikeSecretPath(value string) bool {
	return looksLikeSecretPathForRole(value, true)
}

func looksLikeSecretPathForRole(value string, targetKey bool) bool {
	if matchesLegacySecretSubstring(value) {
		return true
	}
	for _, candidate := range secretPathCandidates(value) {
		if matchesSecretCandidate(candidate, targetKey) {
			return true
		}
	}
	return false
}

func matchesLegacySecretSubstring(value string) bool {
	lower := strings.ToLower(toSlash(value))
	return strings.Contains(lower, "/.env") ||
		strings.Contains(lower, "/secrets") ||
		strings.Contains(lower, "/.ssh/") ||
		strings.Contains(lower, "/.aws/") ||
		strings.Contains(lower, "/id_rsa") ||
		strings.Contains(lower, "/id_ed25519") ||
		strings.Contains(lower, "/kubeconfig") ||
		strings.Contains(lower, "/etc/shadow") ||
		strings.Contains(lower, "/etc/passwd") ||
		containsAny(lower, "/.netrc", "/.npmrc", "/.pypirc", "/.git-credentials", "/.kube/config", "/.docker/config.json")
}

func secretPathCandidates(value string) []string {
	trimmed := strings.TrimSpace(value)
	if len(trimmed) >= 2 &&
		((trimmed[0] == '"' && trimmed[len(trimmed)-1] == '"') ||
			(trimmed[0] == '\'' && trimmed[len(trimmed)-1] == '\'')) {
		trimmed = strings.TrimSpace(trimmed[1 : len(trimmed)-1])
	}
	if before, _, hasNUL := strings.Cut(trimmed, "\x00"); hasNUL {
		trimmed = strings.TrimSpace(before)
	}
	if trimmed == "" {
		return nil
	}
	candidates := []string{trimmed}
	if len(trimmed) >= 5 && strings.EqualFold(trimmed[:5], "file:") {
		if parsed, err := url.Parse(trimmed); err == nil && parsed.Path != "" {
			uriPath := parsed.Path
			if before, _, hasNUL := strings.Cut(uriPath, "\x00"); hasNUL {
				uriPath = before
			}
			uriPath = strings.TrimSpace(uriPath)
			if uriPath != "" {
				candidates = append(candidates, uriPath)
			}
		}
	}
	return candidates
}

func matchesSecretCandidate(candidate string, targetKey bool) bool {
	lower := strings.ToLower(toSlash(candidate))
	hasPathSyntax := strings.Contains(lower, "/")
	if len(lower) >= 2 && lower[0] >= 'a' && lower[0] <= 'z' && lower[1] == ':' {
		hasPathSyntax = true
		lower = lower[2:]
	}
	if matchesSecretSegments(lower, hasPathSyntax, targetKey) {
		return true
	}
	cleaned := path.Clean(lower)
	return cleaned != lower && matchesSecretSegments(cleaned, hasPathSyntax, targetKey)
}

func matchesSecretSegments(candidate string, hasPathSyntax, targetKey bool) bool {
	segments := strings.Split(candidate, "/")
	for i, rawSeg := range segments {
		seg := normalizeSecretSegment(rawSeg)
		switch seg {
		case ".env", ".ssh", ".aws", "kubeconfig", "kubeconfig.yaml", "kubeconfig.yml",
			".netrc", ".npmrc", ".pypirc", ".git-credentials":
			return true
		case "secrets":
			if targetKey || hasPathSyntax {
				return true
			}
		}
		if !strings.ContainsFunc(seg, unicode.IsSpace) &&
			(strings.HasPrefix(seg, ".env.") ||
				strings.HasPrefix(seg, ".env-") ||
				strings.HasPrefix(seg, ".env_") ||
				strings.HasPrefix(seg, "id_rsa") ||
				strings.HasPrefix(seg, "id_ed25519")) {
			return true
		}
		if i+1 < len(segments) {
			next := normalizeSecretSegment(segments[i+1])
			if (seg == ".kube" && next == "config") ||
				(seg == ".docker" && next == "config.json") ||
				(seg == "etc" && (next == "shadow" || next == "passwd")) {
				return true
			}
		}
	}
	return false
}

func normalizeSecretSegment(segment string) string {
	// An NTFS stream suffix (name:stream:type, including the default
	// name::$DATA) still names the same file, so match on the file name.
	if before, _, ok := strings.Cut(segment, ":"); ok {
		segment = before
	}
	if segment == "." || segment == ".." {
		return segment
	}
	// Windows drops trailing periods and spaces from path components.
	return strings.TrimRight(segment, ". ")
}

func isMutatingShellCommand(command string) bool {
	lower := strings.ToLower(command)
	return containsAny(lower,
		"rm ", " mv ", "mv ", "cp ", "chmod ", "chown ", "git push", "git commit",
		"apply_patch", "sed -i", "tee ", "cat >", "curl -x post", "curl -x put", "curl -x patch",
		"curl -d", "wget --post", "gh pr create", "gh pr merge", "npm publish")
}

func containsAny(value string, needles ...string) bool {
	for _, needle := range needles {
		if strings.Contains(value, needle) {
			return true
		}
	}
	return false
}

func hasWriteIntent(argsJSON string) bool {
	decoded, ok := decodeJSONValue(argsJSON)
	if ok {
		return jsonHasAnyKey(decoded, "path", "file_path", "filepath", "target_path", "destination_path", "new_path", "old_path") &&
			jsonHasAnyKey(decoded, "content", "contents", "text", "diff", "patch", "replacement", "edits", "changes")
	}
	lower := normalizeIntentJSON(argsJSON)
	return containsAny(lower,
		`"path"`, `"file_path"`, `"filepath"`, `"target_path"`, `"destination_path"`, `"new_path"`, `"old_path"`) &&
		containsAny(lower,
			`"content"`, `"contents"`, `"text"`, `"diff"`, `"patch"`, `"replacement"`, `"edits"`, `"changes"`)
}

func hasExecIntent(argsJSON string) bool {
	if decoded, ok := decodeJSONValue(argsJSON); ok {
		return jsonHasAnyKey(decoded, "command", "cmd", "script", "shell", "program", "argv")
	}
	lower := normalizeIntentJSON(argsJSON)
	return containsAny(lower, `"command"`, `"cmd"`, `"script"`, `"shell"`, `"program"`, `"argv"`)
}

func hasMutatingNetworkIntent(argsJSON string) bool {
	decoded, ok := decodeJSONValue(argsJSON)
	if ok {
		return hasMutatingNetworkMethod(argsJSON) ||
			jsonHasAnyKey(decoded, "webhook", "endpoint", "payload", "request_body", "form_data", "upload")
	}
	lower := normalizeIntentJSON(argsJSON)
	return containsAny(lower,
		`"method":"post"`, `"method":"put"`, `"method":"patch"`, `"method":"delete"`, `"method":"query"`,
		`"webhook"`, `"endpoint"`, `"payload"`, `"request_body"`, `"form_data"`, `"upload"`)
}

func decodeJSONValue(raw string) (any, bool) {
	if raw == "" {
		return nil, false
	}
	var decoded any
	if err := extract.DecodeJSON([]byte(raw), &decoded); err != nil {
		return nil, false
	}
	return decoded, true
}

func jsonHasAnyKey(v any, keys ...string) bool {
	allowed := make(map[string]struct{}, len(keys))
	for _, key := range keys {
		allowed[strings.ToLower(key)] = struct{}{}
	}
	return jsonWalk(v, func(key string, _ any) bool {
		_, ok := allowed[strings.ToLower(key)]
		return ok
	})
}

func hasMutatingNetworkMethod(argsJSON string) bool {
	decoded, ok := decodeJSONValue(argsJSON)
	if !ok {
		lower := normalizeIntentJSON(argsJSON)
		return containsAny(lower,
			`"method":"post"`, `"method":"put"`, `"method":"patch"`, `"method":"delete"`, `"method":"query"`)
	}
	return jsonWalk(decoded, func(key string, value any) bool {
		if !strings.EqualFold(key, "method") {
			return false
		}
		method, ok := value.(string)
		if !ok {
			return false
		}
		switch strings.ToUpper(strings.TrimSpace(method)) {
		case "POST", "PUT", "PATCH", "DELETE", methodQuery:
			return true
		default:
			return false
		}
	})
}

func jsonWalk(v any, visit func(key string, value any) bool) bool {
	switch tv := v.(type) {
	case []any:
		for _, item := range tv {
			if jsonWalk(item, visit) {
				return true
			}
		}
	case map[string]any:
		for key, value := range tv {
			if visit(key, value) || jsonWalk(value, visit) {
				return true
			}
		}
	}
	return false
}

func normalizeIntentJSON(raw string) string {
	lower := strings.ToLower(raw)
	replacer := strings.NewReplacer(" ", "", "\n", "", "\r", "", "\t", "")
	return replacer.Replace(lower)
}
