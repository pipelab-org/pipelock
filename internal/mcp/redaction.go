// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"

	"github.com/luckyPipewrench/pipelock/internal/mcp/jsonrpc"
	"github.com/luckyPipewrench/pipelock/internal/redact"
)

// applyMCPToolCallRedaction rewrites callable request params through the shared
// redaction engine. tools/call rewrites params.arguments; A2A methods rewrite
// params. A nil matcher disables the feature. Fail-closed: malformed JSON-RPC
// envelopes or callable params that cannot be safely rewritten return a
// *redact.BlockError.
func applyMCPToolCallRedaction(line []byte, opts MCPProxyOpts) ([]byte, *redact.Report, error) {
	return applyMCPToolCallRedactionWithConfig(line, opts.redactionConfig())
}

func applyMCPToolCallRedactionWithConfig(line []byte, cfg MCPRedactionConfig) ([]byte, *redact.Report, error) {
	if cfg.Matcher == nil {
		if cfg.Required {
			return nil, nil, &redact.BlockError{
				Reason: redact.ReasonInternalError,
				Detail: "redaction runtime unavailable during reload",
			}
		}
		return line, nil, nil
	}

	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return line, nil, nil
	}
	leading := len(line) - len(bytes.TrimLeft(line, " \t\r\n"))
	trailing := len(line) - len(bytes.TrimRight(line, " \t\r\n"))
	prefix := line[:leading]
	suffix := line[len(line)-trailing:]

	// Fail closed on duplicate envelope keys before the map decode would
	// silently collapse them. A duplicate `method` lets an attacker hide
	// a tools/call with secret-bearing arguments behind a benign sibling
	// (or vice versa) - Go last-wins vs upstream first-wins parser
	// differential. Every key-validation error fails closed.
	if err := jsonrpc.ValidateMessageKeys(trimmed); err != nil {
		return nil, nil, err
	}

	env, err := decodeOrderedRawObject(trimmed)
	if err != nil {
		return nil, nil, &redact.BlockError{
			Reason: redact.ReasonBodyUnparseable,
			Detail: fmt.Sprintf("invalid MCP JSON-RPC message: %v", err),
		}
	}

	methodRaw, ok := env.get("method")
	if !ok {
		return line, nil, nil
	}
	if isNullRawMessage(methodRaw) {
		return line, nil, nil
	}
	var method string
	if err := json.Unmarshal(methodRaw, &method); err != nil {
		return line, nil, nil
	}
	if method != methodToolsCall && !IsA2AMethod(method) {
		return line, nil, nil
	}

	paramsRaw, ok := env.get("params")
	if !ok || len(paramsRaw) == 0 || string(paramsRaw) == jsonrpc.Null {
		return line, nil, nil
	}

	if IsA2AMethod(method) {
		rewrittenParams, report, err := rewriteRedactableJSON(paramsRaw, cfg, "A2A params")
		if err != nil {
			return nil, nil, err
		}
		env.set("params", rewrittenParams)

		rewrittenLine, err := env.marshal()
		if err != nil {
			return nil, nil, &redact.BlockError{
				Reason:             redact.ReasonRemarshalFailed,
				MatchesBeforeBlock: reportTotal(report),
				Detail:             fmt.Sprintf("marshal rewritten A2A message: %v", err),
			}
		}
		if len(prefix) == 0 && len(suffix) == 0 {
			return rewrittenLine, report, nil
		}
		var rewritten bytes.Buffer
		_, _ = rewritten.Write(prefix)
		_, _ = rewritten.Write(rewrittenLine)
		_, _ = rewritten.Write(suffix)
		return rewritten.Bytes(), report, nil
	}

	// Same dup-key trap on params: a duplicate `arguments` could hide
	// secret-bearing args behind a benign sibling that wins last-wins.
	if err := redact.NoDuplicateJSONKeys(paramsRaw); err != nil {
		return nil, nil, err
	}

	params, err := decodeOrderedRawObject(paramsRaw)
	if err != nil {
		return nil, nil, &redact.BlockError{
			Reason: redact.ReasonBodyUnparseable,
			Detail: fmt.Sprintf("invalid tools/call params object: %v", err),
		}
	}

	argsRaw, ok := params.get("arguments")
	if !ok || len(argsRaw) == 0 || string(argsRaw) == jsonrpc.Null {
		return line, nil, nil
	}

	rewrittenArgs, report, err := rewriteRedactableJSON(argsRaw, cfg, "tools/call arguments")
	if err != nil {
		return nil, nil, err
	}
	params.set("arguments", rewrittenArgs)

	rewrittenParams, err := params.marshal()
	if err != nil {
		return nil, nil, &redact.BlockError{
			Reason:             redact.ReasonRemarshalFailed,
			MatchesBeforeBlock: reportTotal(report),
			Detail:             fmt.Sprintf("marshal rewritten tools/call params: %v", err),
		}
	}
	env.set("params", rewrittenParams)

	rewrittenLine, err := env.marshal()
	if err != nil {
		return nil, nil, &redact.BlockError{
			Reason:             redact.ReasonRemarshalFailed,
			MatchesBeforeBlock: reportTotal(report),
			Detail:             fmt.Sprintf("marshal rewritten MCP message: %v", err),
		}
	}
	if len(prefix) == 0 && len(suffix) == 0 {
		return rewrittenLine, report, nil
	}
	var rewritten bytes.Buffer
	_, _ = rewritten.Write(prefix)
	_, _ = rewritten.Write(rewrittenLine)
	_, _ = rewritten.Write(suffix)
	return rewritten.Bytes(), report, nil
}

func rewriteRedactableJSON(raw json.RawMessage, cfg MCPRedactionConfig, objectKind string) ([]byte, *redact.Report, error) {
	if err := redact.NoDuplicateJSONKeys(raw); err != nil {
		return nil, nil, err
	}
	// A non-object value fails closed for every callable kind. The redaction
	// engine walks object members, so it cannot mask a secret carried directly
	// in a string, array, or number: returning the original bytes forwarded an
	// unredacted credential while reporting success. A tools/call whose
	// arguments are absent or null is handled by the caller and never reaches
	// here, so refusing this shape costs no legitimate traffic.
	if !redact.IsJSONObject(raw) {
		return nil, nil, &redact.BlockError{
			Reason: redact.ReasonBodyUnparseable,
			Detail: fmt.Sprintf("invalid %s object: expected JSON object", objectKind),
		}
	}
	rewritten, report, err := redact.RewriteJSON(raw, cfg.Matcher, redact.NewRedactor(), cfg.Limits)
	if err != nil {
		return nil, nil, err
	}
	return rewritten, report, nil
}

type orderedRawMember struct {
	key string
	val json.RawMessage
}

type orderedRawObject struct {
	members []orderedRawMember
}

func decodeOrderedRawObject(raw []byte) (orderedRawObject, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return orderedRawObject{}, err
	}
	if tok != json.Delim('{') {
		return orderedRawObject{}, fmt.Errorf("expected JSON object")
	}
	var members []orderedRawMember
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return orderedRawObject{}, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return orderedRawObject{}, fmt.Errorf("expected object key string")
		}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return orderedRawObject{}, err
		}
		members = append(members, orderedRawMember{key: key, val: val})
	}
	end, err := dec.Token()
	if err != nil {
		return orderedRawObject{}, err
	}
	if end != json.Delim('}') {
		return orderedRawObject{}, fmt.Errorf("expected closing object brace")
	}
	if _, err := dec.Token(); err != io.EOF {
		return orderedRawObject{}, fmt.Errorf("unexpected trailing JSON token")
	}
	return orderedRawObject{members: members}, nil
}

func (o orderedRawObject) get(key string) (json.RawMessage, bool) {
	for _, m := range o.members {
		if m.key == key {
			return m.val, true
		}
	}
	return nil, false
}

func (o *orderedRawObject) set(key string, val json.RawMessage) {
	for i := range o.members {
		if o.members[i].key == key {
			o.members[i].val = val
			return
		}
	}
	o.members = append(o.members, orderedRawMember{key: key, val: val})
}

func (o orderedRawObject) marshal() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteByte('{')
	for i, m := range o.members {
		if i > 0 {
			buf.WriteByte(',')
		}
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(m.key); err != nil {
			return nil, err
		}
		if b := buf.Bytes(); len(b) > 0 && b[len(b)-1] == '\n' {
			buf.Truncate(len(b) - 1)
		}
		buf.WriteByte(':')
		if err := json.Compact(&buf, m.val); err != nil {
			return nil, err
		}
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

func marshalMCPMessage(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

func reportTotal(report *redact.Report) int {
	if report == nil {
		return 0
	}
	return report.TotalRedactions
}

func isNullRawMessage(raw json.RawMessage) bool {
	return len(raw) != 0 && bytes.Equal(bytes.TrimSpace(raw), []byte(jsonrpc.Null))
}
