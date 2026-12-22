// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"mime"
	"net/http"
	"slices"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/mcp"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

const (
	mcpHTTPMethodInitialize               = "initialize"
	mcpHTTPMethodNotificationsInitialized = "notifications/initialized"
	mcpHTTPMethodPing                     = "ping"
	mcpHTTPMethodToolsList                = "tools/list"
	mcpHTTPMethodResourcesList            = "resources/list"
	mcpHTTPMethodResourcesTemplatesList   = "resources/templates/list"
	mcpHTTPMethodPromptsList              = "prompts/list"
	mcpHTTPMethodResourcesRead            = "resources/read"
	mcpHTTPMethodToolsCall                = "tools/call"
)

type mcpHTTPClassification struct {
	Class                session.ActionClass
	Sensitivity          session.ActionSensitivity
	Confident            bool
	ActionRef            string
	OverrideRefs         []string
	ExactAfterHostileRef string
	// Readable is set when ok is false but the body was one unambiguous
	// JSON-RPC 2.0 message, so an unrecognized operation is known not to hide
	// a tools/call or resources/read this classifier would have held.
	Readable bool
}

// shouldBufferBodyForMCPHTTPTaint reports whether req targets a configured
// remote HTTP MCP endpoint under the wire preconditions required for MCP
// JSON-RPC taint classification.
func shouldBufferBodyForMCPHTTPTaint(cfg *config.Config, req *http.Request) bool {
	if cfg == nil || !cfg.Taint.Enabled || len(cfg.Taint.MCPHTTPEndpoints) == 0 || req == nil || req.URL == nil {
		return false
	}
	if req.Method != http.MethodPost || req.URL.User != nil {
		return false
	}
	if !cfg.Taint.MatchesMCPHTTPEndpoint(req.URL) {
		return false
	}
	if len(req.Trailer) > 0 || len(req.Header.Values("Trailer")) > 0 ||
		hasHTTPMethodOverrideHeader(req.Header) || hasNonIdentityContentEncoding(req.Header) ||
		hasMCPParamMirrorHeader(req.Header) {
		return false
	}
	return isSingleJSONContentType(req.Header)
}

// bufferBoundedRequestBody reads req's body when it fits within maxBytes and
// makes it replayable. An oversized, failed, or unbounded read returns ok=false
// and leaves the body unbound for classification, but still forwards every byte
// in order: the consumed prefix is replayed ahead of the unread remainder.
func bufferBoundedRequestBody(req *http.Request, maxBytes int) ([]byte, bool) {
	if req == nil || req.Body == nil || req.Body == http.NoBody || maxBytes <= 0 {
		return nil, false
	}
	orig := req.Body
	limit := int64(maxBytes)
	if limit < math.MaxInt64 {
		limit++
	}
	body, err := io.ReadAll(io.LimitReader(orig, limit))
	if err != nil {
		req.Body = multiReadCloser{
			Reader: io.MultiReader(bytes.NewReader(body), bodyReadFailure{err: err}),
			Closer: orig,
		}
		return nil, false
	}
	if len(body) > maxBytes {
		req.Body = multiReadCloser{
			Reader: io.MultiReader(bytes.NewReader(body), orig),
			Closer: orig,
		}
		return nil, false
	}
	_ = orig.Close()
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = int64(len(body))
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(body)), nil
	}
	return body, true
}

func hasHTTPMethodOverrideHeader(h http.Header) bool {
	for _, name := range []string{"X-HTTP-Method-Override", "X-Method-Override", "X-HTTP-Method"} {
		if len(h.Values(name)) > 0 {
			return true
		}
	}
	return false
}

// hasMCPParamMirrorHeader reports whether any MCP 2026-07-28 mirrored
// parameter header (Mcp-Param-*) is present. The forward/intercept proxy does
// not hold the upstream tool schema required to validate mirrored parameters
// against the JSON-RPC body, so any mirrored header fails closed to publish.
func hasMCPParamMirrorHeader(h http.Header) bool {
	const prefix = "Mcp-Param-"
	for name := range h {
		if len(name) >= len(prefix) && strings.EqualFold(name[:len(prefix)], prefix) {
			return true
		}
	}
	return false
}

func hasNonIdentityContentEncoding(h http.Header) bool {
	for _, raw := range h.Values("Content-Encoding") {
		for _, part := range strings.Split(raw, ",") {
			enc := strings.ToLower(strings.TrimSpace(part))
			if enc != "" && enc != "identity" {
				return true
			}
		}
	}
	return false
}

// isSingleJSONContentType requires exactly one application/json Content-Type
// whose charset, if declared, is exact UTF-8 without duplicate or RFC 2231
// extended charset parameters. RFC 8259 requires UTF-8 JSON between systems
// and defines no charset parameter, while common MCP servers decode a declared
// charset (body-parser accepts any "utf-*", including UTF-7). A body
// classified as UTF-8 here could then decode upstream to a different message.
func isSingleJSONContentType(h http.Header) bool {
	values := h.Values("Content-Type")
	if len(values) != 1 {
		return false
	}
	raw := values[0]
	if hasAmbiguousCharsetParam(raw) {
		return false
	}
	mediaType, params, err := mime.ParseMediaType(raw)
	if err != nil || !strings.EqualFold(mediaType, "application/json") {
		return false
	}
	if cs, ok := params["charset"]; ok && !strings.EqualFold(cs, "utf-8") {
		return false
	}
	return true
}

// hasAmbiguousCharsetParam rejects duplicate charset parameters and RFC 2231
// extended/continued charset parameters (charset*, charset*0, ...) outside
// quoted parameter values so parsers cannot disagree on the declared charset.
func hasAmbiguousCharsetParam(raw string) bool {
	inQuotes := false
	escaped := false
	charsetCount := 0
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if inQuotes {
			if escaped {
				escaped = false
				continue
			}
			switch ch {
			case '\\':
				escaped = true
			case '"':
				inQuotes = false
			}
			continue
		}
		if ch == '"' {
			inQuotes = true
			continue
		}
		if ch != ';' {
			continue
		}
		start := i + 1
		for start < len(raw) && (raw[start] == ' ' || raw[start] == '\t') {
			start++
		}
		end := start
		for end < len(raw) && raw[end] != '=' && raw[end] != ';' {
			end++
		}
		name := strings.ToLower(strings.TrimSpace(raw[start:end]))
		if name == "charset" {
			charsetCount++
			if charsetCount > 1 {
				return true
			}
		} else if strings.HasPrefix(name, "charset*") {
			return true
		}
	}
	return false
}

// classifyMCPHTTPRequest classifies a buffered POST JSON-RPC 2.0 body sent to a
// configured remote HTTP MCP endpoint. Any wire, JSON-RPC, or unknown-method
// failure returns ok=false so callers fail closed to ActionClassPublish. When
// the message itself was unambiguous, Readable is set on that result.
func classifyMCPHTTPRequest(
	cfg *config.Config,
	req *http.Request,
	body []byte,
	risk session.SessionRisk,
	automaticRedirect bool,
) (mcpHTTPClassification, bool) {
	if automaticRedirect || len(body) == 0 || !shouldBufferBodyForMCPHTTPTaint(cfg, req) {
		return mcpHTTPClassification{}, false
	}
	if len(body) > cfg.RequestBodyScanning.MaxBodyBytes {
		return mcpHTTPClassification{}, false
	}
	frame := mcp.ParseMCPFrame(body)
	if frame.ParseErr != nil || frame.KeyValidationErr != nil || frame.IsBatch ||
		!frame.MatchesHTTPRoutingHeaders(req.Header) {
		return mcpHTTPClassification{}, false
	}
	var env struct {
		JSONRPC json.RawMessage `json:"jsonrpc"`
		Params  json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return mcpHTTPClassification{}, false
	}
	var version string
	if len(env.JSONRPC) == 0 || json.Unmarshal(env.JSONRPC, &version) != nil || version != "2.0" {
		return mcpHTTPClassification{}, false
	}
	if frame.Method == "" {
		return mcpHTTPClassification{Readable: isMCPClientResponse(body)}, false
	}

	switch frame.Method {
	case mcpHTTPMethodInitialize:
		ref := "mcp:" + frame.Method
		return mcpHTTPClassification{
			Class:        session.ActionClassTransport,
			Sensitivity:  session.SensitivityNormal,
			Confident:    true,
			ActionRef:    ref,
			OverrideRefs: []string{ref},
		}, true

	case mcpHTTPMethodNotificationsInitialized, mcpHTTPMethodPing:
		if !hasEmptyOrAbsentMCPParams(env.Params) {
			return mcpHTTPClassification{Readable: true}, false
		}
		ref := "mcp:" + frame.Method
		return mcpHTTPClassification{
			Class:        session.ActionClassTransport,
			Sensitivity:  session.SensitivityNormal,
			Confident:    true,
			ActionRef:    ref,
			OverrideRefs: []string{ref},
		}, true

	case mcpHTTPMethodToolsList, mcpHTTPMethodResourcesList, mcpHTTPMethodResourcesTemplatesList, mcpHTTPMethodPromptsList:
		if !hasCursorOnlyMCPParams(env.Params) {
			return mcpHTTPClassification{Readable: true}, false
		}
		ref := "mcp:" + frame.Method
		return mcpHTTPClassification{
			Class:        session.ActionClassRead,
			Sensitivity:  session.SensitivityNormal,
			Confident:    true,
			ActionRef:    ref,
			OverrideRefs: []string{ref},
		}, true

	case mcpHTTPMethodResourcesRead:
		var params struct {
			URI json.RawMessage `json:"uri"`
		}
		if len(env.Params) == 0 || json.Unmarshal(env.Params, &params) != nil || len(params.URI) == 0 {
			return mcpHTTPClassification{}, false
		}
		var uri string
		if json.Unmarshal(params.URI, &uri) != nil || strings.TrimSpace(uri) == "" {
			return mcpHTTPClassification{}, false
		}
		classified := session.ClassifyMCPToolCallWithOptions(
			"resources_read",
			string(env.Params),
			cfg.Taint.ProtectedPaths,
			cfg.Taint.ElevatedPaths,
			session.ClassificationOptions{
				FailSafe:   cfg.Taint.FailSafeClassification,
				HostileMCP: risk.Level >= session.TaintExternalHostile,
			},
		)
		ref := mcpHTTPActionRef(mcpHTTPMethodResourcesRead, uri)
		exactRef := ""
		if classified.Class != session.ActionClassSecret && classified.Class != session.ActionClassExec {
			exactRef = "mcp:" + mcpHTTPMethodResourcesRead + ":" + uri
		}
		return mcpHTTPClassification{
			Class:                classified.Class,
			Sensitivity:          classified.Sensitivity,
			Confident:            classified.Confident,
			ActionRef:            ref,
			OverrideRefs:         []string{ref},
			ExactAfterHostileRef: exactRef,
		}, true

	case mcpHTTPMethodToolsCall:
		if strings.TrimSpace(frame.ToolCallName) == "" {
			return mcpHTTPClassification{}, false
		}
		argsJSON := ""
		if len(frame.Args) > 0 {
			argsJSON = string(frame.Args)
		}
		opts := session.ClassificationOptions{
			FailSafe:          cfg.Taint.FailSafeClassification,
			HostileMCP:        risk.Level >= session.TaintExternalHostile,
			ExternalMCPServer: true,
			MCPToolClasses:    cfg.Taint.MCPToolClasses,
		}
		classified := session.ClassifyMCPToolCallWithOptions(
			frame.ToolCallName, argsJSON, cfg.Taint.ProtectedPaths, cfg.Taint.ElevatedPaths, opts,
		)
		// An unknown tool keeps the HTTP publish fallback and its HTTP
		// references. Apply the shared publish target checks to that fallback.
		if classified.Class == session.ActionClassUnknown {
			opts.MCPToolClasses = map[string]string{frame.ToolCallName: session.ActionClassPublish.String()}
			target := session.ClassifyMCPToolCallWithOptions(
				frame.ToolCallName, argsJSON, cfg.Taint.ProtectedPaths, cfg.Taint.ElevatedPaths, opts,
			)
			return mcpHTTPClassification{Readable: true, Sensitivity: target.Sensitivity}, false
		}
		primaryRef := mcpHTTPActionRef(frame.ToolCallName, classified.ActionRef)
		overrideRefs := mcpHTTPOverrideRefs(frame.ToolCallName, classified.OverrideRefs, primaryRef)
		reportedRef := primaryRef
		if len(overrideRefs) > 1 {
			reportedRef = strings.Join(overrideRefs, ", ")
		}
		exactRef := ""
		if classified.Class != session.ActionClassSecret && classified.Class != session.ActionClassExec {
			if target, ok := session.MCPExactTaintTarget(argsJSON); ok {
				exactRef = "mcp:" + frame.ToolCallName
				if target != "" {
					exactRef += ":" + target
				}
			}
		}
		return mcpHTTPClassification{
			Class:                classified.Class,
			Sensitivity:          classified.Sensitivity,
			Confident:            classified.Confident,
			ActionRef:            reportedRef,
			OverrideRefs:         overrideRefs,
			ExactAfterHostileRef: exactRef,
		}, true

	default:
		// A server that folds case or trims the method would run this as a
		// call the exact match above did not inspect.
		folded := strings.ToLower(strings.TrimSpace(frame.Method))
		hidden := folded == mcpHTTPMethodToolsCall || folded == mcpHTTPMethodResourcesRead
		return mcpHTTPClassification{Readable: !hidden}, false
	}
}

// isMCPClientResponse reports whether body is a JSON-RPC response to a server
// request (sampling, elicitation, roots). Only the exact response members are
// accepted, so an aliased or misspelled method cannot pass as a response.
func isMCPClientResponse(body []byte) bool {
	var members map[string]json.RawMessage
	if json.Unmarshal(body, &members) != nil {
		return false
	}
	_, hasResult := members["result"]
	_, hasError := members["error"]
	for name := range members {
		switch name {
		case "jsonrpc", "id", "result", "error":
		default:
			return false
		}
	}
	return hasResult != hasError
}

func hasEmptyOrAbsentMCPParams(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return true
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil || obj == nil {
		return false
	}
	for k, v := range obj {
		if k != "_meta" || !isEmptyMCPMeta(v) {
			return false
		}
	}
	return true
}

// isEmptyMCPMeta reports whether raw is a JSON object with no members. MCP
// reserves params._meta for protocol metadata, and the official Python SDK
// sends an empty one on every request (for example tools/list with
// {"_meta":{}}). An empty object carries no data, so it cannot widen a read
// or transport classification. A non-empty _meta, or any other JSON type,
// still fails closed to publish.
func isEmptyMCPMeta(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return false
	}
	var meta map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &meta); err != nil || meta == nil {
		return false
	}
	return len(meta) == 0
}

func hasCursorOnlyMCPParams(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return true
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil || obj == nil {
		return false
	}
	for k, v := range obj {
		if k == "_meta" {
			if !isEmptyMCPMeta(v) {
				return false
			}
			continue
		}
		if k != "cursor" {
			return false
		}
		var cursor *string
		if err := json.Unmarshal(v, &cursor); err != nil || cursor == nil {
			return false
		}
	}
	return true
}

func mcpHTTPActionRef(toolName, target string) string {
	parts := []string{"mcp", strings.ToLower(strings.TrimSpace(toolName))}
	if trimmed := strings.TrimSpace(target); trimmed != "" {
		parts = append(parts, strings.ToLower(trimmed))
	}
	return strings.Join(parts, ":")
}

func mcpHTTPOverrideRefs(toolName string, targets []string, primary string) []string {
	if len(targets) == 0 {
		return []string{primary}
	}
	refs := make([]string, 0, len(targets))
	for _, target := range targets {
		ref := mcpHTTPActionRef(toolName, target)
		if !slices.Contains(refs, ref) {
			refs = append(refs, ref)
		}
	}
	return refs
}

func trustOverrideAppliesAll(overrides []config.TaintTrustOverride, risk session.SessionRisk, actionRefs []string) bool {
	if len(actionRefs) == 0 {
		return false
	}
	for _, ref := range actionRefs {
		if !trustOverrideApplies(overrides, risk, ref) {
			return false
		}
	}
	return true
}

func runtimeTrustOverrideAppliesAll(overrides []session.TrustOverride, task session.TaskContext, risk session.SessionRisk, actionRefs []string) bool {
	if len(actionRefs) == 0 {
		return false
	}
	for _, ref := range actionRefs {
		if !runtimeTrustOverrideApplies(overrides, task, risk, ref) {
			return false
		}
	}
	return true
}
