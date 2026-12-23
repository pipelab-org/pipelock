// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/jsonscan"
	"github.com/luckyPipewrench/pipelock/internal/mcp/jsonrpc"
)

// mcpToolUseIDMetaKey is the _meta key where Claude Code puts the ID of the
// model's tool-use block on each MCP tools/call request.
const mcpToolUseIDMetaKey = "claudecode/toolUseId"

const (
	// toolUseIDPrefix starts every client tool-use ID in the publisher's API
	// reference (platform.claude.com, "Handle tool calls").
	toolUseIDPrefix = "toolu_"
	// The publisher shows examples, not a format. Its example has 23 letters
	// and digits after the prefix and an observed request has 24, so nothing
	// shorter or longer is accepted.
	toolUseIDMinSuffix = 23
	toolUseIDMaxSuffix = 24
)

// withoutMCPToolUseID returns texts without the client's own tool-use ID when
// body is a single MCP tools/call request that carries one in params._meta.
//
// The ID is shorter than the content entropy minimum, so it is never scored
// alone. Joined with the other fields of a short call it is most of the text,
// and an ordinary call then scores as opaque data. Only the ID leaves the
// view: one occurrence, at that exact path, matching isToolUseID, and
// under minLength. Credential, injection and address checks do not use this
// view, and a copy of the ID anywhere else in the body is still scored.
func withoutMCPToolUseID(body []byte, texts []string, minLength int) []string {
	if !bytes.Contains(body, []byte(mcpToolUseIDMetaKey)) {
		return texts
	}
	if jsonscan.ValidateKeys(body, jsonscan.MaxDecoderNestingDepth) != nil {
		return texts
	}
	// Maps keep key matching exact; struct fields match case-insensitively.
	var message, params, meta map[string]json.RawMessage
	var version, method, id string
	if json.Unmarshal(body, &message) != nil ||
		json.Unmarshal(message["jsonrpc"], &version) != nil || version != jsonrpc.Version ||
		json.Unmarshal(message["method"], &method) != nil || method != mcpHTTPMethodToolsCall ||
		json.Unmarshal(message["params"], &params) != nil ||
		json.Unmarshal(params["_meta"], &meta) != nil ||
		json.Unmarshal(meta[mcpToolUseIDMetaKey], &id) != nil ||
		len(id) >= minLength || !isToolUseID(id) {
		return texts
	}
	if i := slices.Index(texts, id); i >= 0 {
		return slices.Concat(texts[:i], texts[i+1:])
	}
	return texts
}

func isToolUseID(id string) bool {
	suffix, ok := strings.CutPrefix(id, toolUseIDPrefix)
	if !ok || len(suffix) < toolUseIDMinSuffix || len(suffix) > toolUseIDMaxSuffix {
		return false
	}
	for _, c := range []byte(suffix) {
		if (c < '0' || c > '9') && (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') {
			return false
		}
	}
	return true
}
