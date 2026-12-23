// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// The shape Claude Code sends, split so repository scanners do not read it as
// a token.
const testToolUseID = "toolu_" + "01SqXkUVGvoj" + "ypc6RaA4UriG"

func mcpCallWithMeta(arguments, meta string) string {
	return fmt.Sprintf(`{"method":"tools/call","params":{"name":"phone_call","arguments":%s,"_meta":%s},"jsonrpc":"2.0","id":14}`, arguments, meta)
}

func toolUseIDMeta(id string) string {
	return fmt.Sprintf(`{"claudecode/toolUseId":%q,"progressToken":14}`, id)
}

func scanMCPEntropyBody(t *testing.T, body, contentType string, modify func(*config.Config)) BodyScanResult {
	t.Helper()
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.RequestBodyScanning.ContentEntropyAction = config.ActionBlock
	if modify != nil {
		modify(cfg)
	}
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	req := BodyScanRequest{
		Body: io.NopCloser(strings.NewReader(body)), Method: http.MethodPost,
		ContentType: contentType, Host: "mcp.vendor.example",
		MaxBytes: cfg.RequestBodyScanning.MaxBodyBytes, Scanner: sc, Action: config.ActionBlock,
	}
	applyContentEntropyConfig(&req, cfg)
	_, result := scanRequestBody(t.Context(), req)
	return result
}

func TestScanRequestBody_MCPToolUseIDEntropy(t *testing.T) {
	opaque := opaqueHighEntropyBodyValue()
	short := opaque[:30]
	hello := `{"message":"hello"}`
	for _, tc := range []struct {
		name, body string
		modify     func(*config.Config)
		wantHit    bool
	}{
		{name: "ordinary call", body: mcpCallWithMeta(hello, toolUseIDMeta(testToolUseID))},
		{name: "no arguments", body: mcpCallWithMeta(`{}`, toolUseIDMeta(testToolUseID))},
		{name: "file path argument", body: mcpCallWithMeta(`{"path":"src/components/Header.tsx","ref":"main"}`, toolUseIDMeta(testToolUseID))},

		{name: "opaque argument", body: mcpCallWithMeta(fmt.Sprintf(`{"message":%q}`, opaque), toolUseIDMeta(testToolUseID)), wantHit: true},
		{name: "opaque value in another meta key", body: mcpCallWithMeta(hello, fmt.Sprintf(`{"claudecode/toolUseId":%q,"trace":%q}`, testToolUseID, short)), wantHit: true},
		{name: "ID copied into an argument", body: mcpCallWithMeta(fmt.Sprintf(`{"message":%q}`, testToolUseID), toolUseIDMeta(testToolUseID)), wantHit: true},
		{name: "duplicate ID key", body: mcpCallWithMeta(hello, fmt.Sprintf(`{"claudecode/toolUseId":%q,"claudecode/toolUseId":%q}`, "toolu_"+opaque[:24], testToolUseID)), wantHit: true},
		{name: "duplicate method key", body: fmt.Sprintf(`{"jsonrpc":"2.0","id":14,"method":"files/send","method":"tools/call","params":{"name":"phone_call","arguments":%s,"_meta":%s}}`, hello, toolUseIDMeta(testToolUseID)), wantHit: true},
		{name: "duplicate params key", body: fmt.Sprintf(`{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"x","arguments":%s},"params":{"name":"phone_call","arguments":%s,"_meta":%s}}`, hello, hello, toolUseIDMeta(testToolUseID)), wantHit: true},
		{name: "duplicate meta key", body: fmt.Sprintf(`{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"phone_call","arguments":%s,"_meta":{"a":1},"_meta":%s}}`, hello, toolUseIDMeta(testToolUseID)), wantHit: true},
		{name: "missing jsonrpc version", body: fmt.Sprintf(`{"id":14,"method":"tools/call","params":{"name":"phone_call","arguments":%s,"_meta":%s}}`, hello, toolUseIDMeta(testToolUseID)), wantHit: true},
		{name: "wrong jsonrpc version", body: fmt.Sprintf(`{"jsonrpc":"1.0","id":14,"method":"tools/call","params":{"name":"phone_call","arguments":%s,"_meta":%s}}`, hello, toolUseIDMeta(testToolUseID)), wantHit: true},
		{name: "wrong prefix", body: mcpCallWithMeta(hello, toolUseIDMeta(short)), wantHit: true},
		{name: "longer than published", body: mcpCallWithMeta(hello, toolUseIDMeta(testToolUseID+"9Z")), wantHit: true},
		{name: "ID under another key", body: mcpCallWithMeta(hello, fmt.Sprintf(`{"other/toolUseId":%q}`, testToolUseID)), wantHit: true},
		{name: "key case differs", body: mcpCallWithMeta(hello, fmt.Sprintf(`{"claudecode/tooluseid":%q}`, testToolUseID)), wantHit: true},
		{name: "ID outside params", body: fmt.Sprintf(`{"method":"tools/call","params":{},"_meta":%s,"jsonrpc":"2.0","id":14}`, toolUseIDMeta(testToolUseID)), wantHit: true},
		{name: "another method", body: strings.Replace(mcpCallWithMeta(hello, toolUseIDMeta(testToolUseID)), "tools/call", "files/send", 1), wantHit: true},
		{name: "batch", body: "[" + mcpCallWithMeta(hello, toolUseIDMeta(testToolUseID)) + "]", wantHit: true},
		{
			// The ID would now be scored on its own, so it keeps that score.
			name: "minimum length covers the ID", body: mcpCallWithMeta(hello, toolUseIDMeta(testToolUseID)),
			modify:  func(cfg *config.Config) { cfg.RequestBodyScanning.ContentEntropyMinLength = 30 },
			wantHit: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := scanMCPEntropyBody(t, tc.body, contentTypeJSON, tc.modify)
			if hit := result.EntropyFinding != nil; hit != tc.wantHit {
				t.Fatalf("entropy hit = %v, want %v: %+v", hit, tc.wantHit, result)
			}
			if result.Clean == tc.wantHit {
				t.Fatalf("clean = %v with entropy hit %v", result.Clean, tc.wantHit)
			}
		})
	}
	t.Run("body not declared as JSON", func(t *testing.T) {
		result := scanMCPEntropyBody(t, mcpCallWithMeta(hello, toolUseIDMeta(testToolUseID)), "text/plain", nil)
		if result.EntropyFinding == nil {
			t.Fatalf("unparsed body lost its entropy score: %+v", result)
		}
	})
}

// A credential rule still reads the ID field.
func TestScanRequestBody_MCPToolUseIDKeepsDLP(t *testing.T) {
	result := scanMCPEntropyBody(t, mcpCallWithMeta(`{"message":"hello"}`, toolUseIDMeta(testToolUseID)), contentTypeJSON, func(cfg *config.Config) {
		cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
			Name: "Tool Use Marker", Regex: testToolUseID[:16] + `[A-Za-z0-9]{14}`, Severity: config.SeverityHigh,
		})
	})
	if result.Clean || len(result.DLPMatches) == 0 {
		t.Fatalf("credential match in the ID field was lost: %+v", result)
	}
}
