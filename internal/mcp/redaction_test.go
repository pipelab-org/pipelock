// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/redact"
)

func TestApplyMCPToolCallRedaction_PreservesWhitespace(t *testing.T) {
	secret := mcpRedactionSecret()
	line := []byte("  " +
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"prompt":"use ` +
		secret + ` to deploy"}}}` + "\n")

	rewritten, report, err := applyMCPToolCallRedaction(line, MCPProxyOpts{
		RedactMatcher: testRedactionMatcher(),
		RedactLimits:  redact.DefaultLimits().ToLimits(),
	})
	if err != nil {
		t.Fatalf("applyMCPToolCallRedaction: %v", err)
	}
	if !bytes.HasPrefix(rewritten, []byte("  ")) {
		t.Fatalf("rewritten line lost leading whitespace: %q", string(rewritten))
	}
	if !bytes.HasSuffix(rewritten, []byte("\n")) {
		t.Fatalf("rewritten line lost trailing newline: %q", string(rewritten))
	}
	if bytes.Contains(rewritten, []byte(secret)) {
		t.Fatalf("rewritten line leaked secret: %s", rewritten)
	}
	if !bytes.Contains(rewritten, []byte(mcpPlaceholderAWS)) {
		t.Fatalf("rewritten line missing placeholder: %s", rewritten)
	}
	if reportTotal(report) != 1 {
		t.Fatalf("report total = %d, want 1", reportTotal(report))
	}
}

func TestApplyMCPToolCallRedaction_RedactsA2AParams(t *testing.T) {
	secret := mcpRedactionSecret()
	line := []byte("  " +
		`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"messageId":"msg-1","role":"user","parts":[{"kind":"text","text":"use ` +
		secret + ` to deploy"}]}}}` + "\n")

	rewritten, report, err := applyMCPToolCallRedaction(line, MCPProxyOpts{
		RedactMatcher: testRedactionMatcher(),
		RedactLimits:  redact.DefaultLimits().ToLimits(),
	})
	if err != nil {
		t.Fatalf("applyMCPToolCallRedaction: %v", err)
	}
	if !bytes.HasPrefix(rewritten, []byte("  ")) {
		t.Fatalf("rewritten line lost leading whitespace: %q", string(rewritten))
	}
	if !bytes.HasSuffix(rewritten, []byte("\n")) {
		t.Fatalf("rewritten line lost trailing newline: %q", string(rewritten))
	}
	if bytes.Contains(rewritten, []byte(secret)) {
		t.Fatalf("rewritten A2A line leaked secret: %s", rewritten)
	}
	if !bytes.Contains(rewritten, []byte(mcpPlaceholderAWS)) {
		t.Fatalf("rewritten A2A line missing placeholder: %s", rewritten)
	}
	if reportTotal(report) != 1 {
		t.Fatalf("report total = %d, want 1", reportTotal(report))
	}
}

func TestApplyMCPToolCallRedaction_A2AMalformedParamsFailClosed(t *testing.T) {
	line := []byte(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":"oops"}`)

	_, _, err := applyMCPToolCallRedaction(line, MCPProxyOpts{
		RedactMatcher: testRedactionMatcher(),
		RedactLimits:  redact.DefaultLimits().ToLimits(),
	})
	if err == nil {
		t.Fatal("expected block error")
	}
	var blockErr *redact.BlockError
	if !errors.As(err, &blockErr) {
		t.Fatalf("expected BlockError, got %T", err)
	}
	if blockErr.Reason != redact.ReasonBodyUnparseable {
		t.Fatalf("reason = %q, want %q", blockErr.Reason, redact.ReasonBodyUnparseable)
	}
}

func TestApplyMCPToolCallRedaction_A2ADuplicateParamsFailClosed(t *testing.T) {
	line := []byte(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"parts":[{"kind":"text","text":"safe"}]},"message":{"parts":[{"kind":"text","text":"secret"}]}}}`)

	_, _, err := applyMCPToolCallRedaction(line, MCPProxyOpts{
		RedactMatcher: testRedactionMatcher(),
		RedactLimits:  redact.DefaultLimits().ToLimits(),
	})
	if err == nil {
		t.Fatal("expected duplicate-key block error")
	}
	if !redact.IsDuplicateKeyBlock(err) {
		t.Fatalf("expected duplicate-key block error, got %T: %v", err, err)
	}
}

func TestApplyMCPToolCallRedaction_NonToolsCallBypasses(t *testing.T) {
	line := []byte(" " + jsonToolsList + "\n")

	rewritten, report, err := applyMCPToolCallRedaction(line, MCPProxyOpts{
		RedactMatcher: testRedactionMatcher(),
		RedactLimits:  redact.DefaultLimits().ToLimits(),
	})
	if err != nil {
		t.Fatalf("applyMCPToolCallRedaction: %v", err)
	}
	if !bytes.Equal(rewritten, line) {
		t.Fatalf("non-tools/call message should pass through unchanged\ngot:  %q\nwant: %q", rewritten, line)
	}
	if report != nil {
		t.Fatalf("report should be nil for bypassed message, got %+v", report)
	}
}

func TestApplyMCPToolCallRedaction_MethodMustBeStringBypasses(t *testing.T) {
	line := []byte(`{"jsonrpc":"2.0","id":1,"method":{}}`)

	rewritten, report, err := applyMCPToolCallRedaction(line, MCPProxyOpts{
		RedactMatcher: testRedactionMatcher(),
		RedactLimits:  redact.DefaultLimits().ToLimits(),
	})
	if err != nil {
		t.Fatalf("applyMCPToolCallRedaction: %v", err)
	}
	if !bytes.Equal(rewritten, line) {
		t.Fatalf("non-string method should pass through unchanged\ngot:  %q\nwant: %q", rewritten, line)
	}
	if report != nil {
		t.Fatalf("report should be nil for bypassed malformed method, got %+v", report)
	}
}

func TestApplyMCPToolCallRedaction_MethodNullBypasses(t *testing.T) {
	line := []byte(`{"jsonrpc":"2.0","id":1,"method":null}`)

	rewritten, report, err := applyMCPToolCallRedaction(line, MCPProxyOpts{
		RedactMatcher: testRedactionMatcher(),
		RedactLimits:  redact.DefaultLimits().ToLimits(),
	})
	if err != nil {
		t.Fatalf("applyMCPToolCallRedaction: %v", err)
	}
	if !bytes.Equal(rewritten, line) {
		t.Fatalf("null method should pass through unchanged\ngot:  %q\nwant: %q", rewritten, line)
	}
	if report != nil {
		t.Fatalf("report should be nil for bypassed null method, got %+v", report)
	}
}

func TestApplyMCPToolCallRedaction_ToolsCallWithInvalidParamsBlocks(t *testing.T) {
	line := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":"oops"}`)

	_, _, err := applyMCPToolCallRedaction(line, MCPProxyOpts{
		RedactMatcher: testRedactionMatcher(),
		RedactLimits:  redact.DefaultLimits().ToLimits(),
	})
	if err == nil {
		t.Fatal("expected block error")
	}
	var blockErr *redact.BlockError
	if !errors.As(err, &blockErr) {
		t.Fatalf("expected BlockError, got %T", err)
	}
	if blockErr.Reason != redact.ReasonBodyUnparseable {
		t.Fatalf("reason = %q, want %q", blockErr.Reason, redact.ReasonBodyUnparseable)
	}
}

func TestApplyMCPToolCallRedaction_RequiredWithoutMatcherBlocks(t *testing.T) {
	line := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"prompt":"hi"}}}`)

	_, _, err := applyMCPToolCallRedactionWithConfig(line, MCPRedactionConfig{
		Required: true,
	})
	if err == nil {
		t.Fatal("expected block error")
	}
	var blockErr *redact.BlockError
	if !errors.As(err, &blockErr) {
		t.Fatalf("expected BlockError, got %T", err)
	}
	if blockErr.Reason != redact.ReasonInternalError {
		t.Fatalf("reason = %q, want %q", blockErr.Reason, redact.ReasonInternalError)
	}
}

func TestApplyMCPToolCallRedaction_NoArgumentsBypasses(t *testing.T) {
	line := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}`)

	rewritten, report, err := applyMCPToolCallRedaction(line, MCPProxyOpts{
		RedactMatcher: testRedactionMatcher(),
		RedactLimits:  redact.DefaultLimits().ToLimits(),
	})
	if err != nil {
		t.Fatalf("applyMCPToolCallRedaction: %v", err)
	}
	if string(rewritten) != string(line) {
		t.Fatalf("tools/call without arguments should pass through unchanged\ngot:  %s\nwant: %s", rewritten, line)
	}
	if report != nil {
		t.Fatalf("report should be nil when arguments are absent, got %+v", report)
	}
}

// TestApplyMCPToolCallRedaction_NullArgumentsBypasses keeps the one non-object
// shape that is a legitimate no-op. Absent or null arguments carry no content,
// so there is nothing to mask and passing the line through unchanged forwards no
// secret. This is the availability half of the fail-closed rule below: refusing
// it would break every tool that takes no arguments.
func TestApplyMCPToolCallRedaction_NullArgumentsBypasses(t *testing.T) {
	line := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":null}}`)

	rewritten, report, err := applyMCPToolCallRedaction(line, MCPProxyOpts{
		RedactMatcher: testRedactionMatcher(),
		RedactLimits:  redact.DefaultLimits().ToLimits(),
	})
	if err != nil {
		t.Fatalf("applyMCPToolCallRedaction: %v", err)
	}
	if !bytes.Equal(rewritten, line) {
		t.Fatalf("null arguments should pass through unchanged\ngot:  %s\nwant: %s", rewritten, line)
	}
	if report != nil {
		t.Fatalf("report should be nil for null arguments, got %+v", report)
	}
}

// TestApplyMCPToolCallRedaction_NonObjectArgumentsFailClosed pins the direction
// for arguments that carry content the redaction engine cannot walk. The engine
// masks object members, so a credential placed directly in a string or an array
// was previously forwarded verbatim while the call reported success: enabling
// redaction masked an object-shaped secret and silently passed the same secret
// one shape over. A2A params at the sibling call site already failed closed here.
func TestApplyMCPToolCallRedaction_NonObjectArgumentsFailClosed(t *testing.T) {
	secret := mcpRedactionSecret()
	tests := []struct {
		name string
		line []byte
	}{
		{
			name: "string carrying a credential",
			line: []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":"` + secret + `"}}`),
		},
		{
			name: "array carrying a credential",
			line: []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":["` + secret + `"]}}`),
		},
		{
			name: "empty array",
			line: []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":[]}}`),
		},
		{
			name: "number",
			line: []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":7}}`),
		},
		{
			name: "boolean",
			line: []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":true}}`),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rewritten, _, err := applyMCPToolCallRedaction(tt.line, MCPProxyOpts{
				RedactMatcher: testRedactionMatcher(),
				RedactLimits:  redact.DefaultLimits().ToLimits(),
			})
			if err == nil {
				t.Fatalf("non-object arguments should block, got %s", rewritten)
			}
			var blockErr *redact.BlockError
			if !errors.As(err, &blockErr) {
				t.Fatalf("expected BlockError, got %T: %v", err, err)
			}
			if blockErr.Reason != redact.ReasonBodyUnparseable {
				t.Fatalf("reason = %q, want %q", blockErr.Reason, redact.ReasonBodyUnparseable)
			}
			if bytes.Contains(rewritten, []byte(secret)) {
				t.Fatalf("blocked call still returned the secret: %s", rewritten)
			}
		})
	}
}

// TestApplyMCPToolCallRedaction_OversizeArgumentsFailClosed covers the engine's
// own refusal reaching the caller. An operator can lower max_body_bytes, and
// arguments above that bound cannot be walked, so the call must block rather
// than forward the bytes the engine declined to inspect.
func TestApplyMCPToolCallRedaction_OversizeArgumentsFailClosed(t *testing.T) {
	secret := mcpRedactionSecret()
	line := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"note":"` + secret + `"}}}`)

	limits := redact.DefaultLimits()
	// Below the arguments object, so the engine refuses to walk it.
	limits.MaxBodyBytes = 8

	rewritten, _, err := applyMCPToolCallRedaction(line, MCPProxyOpts{
		RedactMatcher: testRedactionMatcher(),
		RedactLimits:  limits.ToLimits(),
	})
	if err == nil {
		t.Fatalf("oversize arguments should block, got %s", rewritten)
	}
	var blockErr *redact.BlockError
	if !errors.As(err, &blockErr) {
		t.Fatalf("expected BlockError, got %T: %v", err, err)
	}
	if blockErr.Reason != redact.ReasonBodyTooLarge {
		t.Fatalf("reason = %q, want %q", blockErr.Reason, redact.ReasonBodyTooLarge)
	}
	if bytes.Contains(rewritten, []byte(secret)) {
		t.Fatalf("blocked call still returned the secret: %s", rewritten)
	}
}

// TestRewriteRedactableJSON_DuplicateKeysFailClosed exercises the helper
// directly, because the duplicate-key guard inside it is defence in depth that
// the current callers cannot reach: applyMCPToolCallRedaction already screens
// the whole envelope, and that walk recurses, so a duplicate nested inside
// params or arguments is caught before the helper runs. The guard is kept for
// the next call site, which may not screen its input first, and this test is
// what keeps it honest rather than dead.
func TestRewriteRedactableJSON_DuplicateKeysFailClosed(t *testing.T) {
	cfg := MCPRedactionConfig{
		Matcher: testRedactionMatcher(),
		Limits:  redact.DefaultLimits().ToLimits(),
	}
	raw := json.RawMessage(`{"note":"safe","note":"` + mcpRedactionSecret() + `"}`)

	rewritten, _, err := rewriteRedactableJSON(raw, cfg, "tools/call arguments")
	if err == nil {
		t.Fatalf("duplicate keys should block, got %s", rewritten)
	}
	if !redact.IsDuplicateKeyBlock(err) {
		t.Fatalf("expected duplicate-key block, got %T: %v", err, err)
	}
	if rewritten != nil {
		t.Fatalf("blocked call should return no bytes, got %s", rewritten)
	}
}

func TestReportTotal(t *testing.T) {
	if got := reportTotal(nil); got != 0 {
		t.Fatalf("reportTotal(nil) = %d, want 0", got)
	}
	report := &redact.Report{
		Applied:         true,
		TotalRedactions: 2,
	}
	if got := reportTotal(report); got != 2 {
		t.Fatalf("reportTotal(report) = %d, want 2", got)
	}
	if strings.Contains(mcpPlaceholderAWS, " ") {
		t.Fatal("placeholder constant unexpectedly contains whitespace")
	}
}

func TestOrderedRawObject_ErrorsAndAppend(t *testing.T) {
	for _, bad := range []string{
		"",
		"[]",
		`{"a":`,
		`{"a":1} {}`,
	} {
		if _, err := decodeOrderedRawObject([]byte(bad)); err == nil {
			t.Fatalf("decodeOrderedRawObject(%q) succeeded, want error", bad)
		}
	}
	obj, err := decodeOrderedRawObject([]byte(`{"b":1}`))
	if err != nil {
		t.Fatalf("decodeOrderedRawObject: %v", err)
	}
	obj.set("a", json.RawMessage(`2`))
	got, err := obj.marshal()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if string(got) != `{"b":1,"a":2}` {
		t.Fatalf("marshal = %s, want %s", got, `{"b":1,"a":2}`)
	}
	obj.set("a", json.RawMessage(`{bad`))
	if _, err := obj.marshal(); err == nil {
		t.Fatal("marshal accepted invalid raw JSON value, want error")
	}
}
