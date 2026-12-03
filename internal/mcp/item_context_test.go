// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/checker"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/mcp/jsonrpc"
	"github.com/luckyPipewrench/pipelock/internal/mcp/tools"
	"github.com/luckyPipewrench/pipelock/internal/mcp/transport"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

const benignToolResult = `{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"The quarterly report lists three open tasks."}]}}`

// contextScanner binds the mock checker to MCP tool results in warn mode with
// send_context: true.
func contextScanner(t *testing.T, endpoint string) *scanner.Scanner {
	t.Helper()
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	cfg.ResponseScanning.Action = config.ActionBlock
	cfg.MCPToolScanning.Enabled = true
	cfg.MCPToolScanning.Action = config.ActionWarn
	def := checkerDefinition(endpoint, 2000)
	send := true
	def.SendContext = &send
	cfg.PromptInjectionDetection = &config.PromptInjectionDetection{
		Surfaces: resultBinding(config.InjectionModeWarn),
		Checkers: map[string]config.InjectionCheckerConfig{"mock": def},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	return sc
}

func contextValue(item checker.Item, name string) string {
	for _, v := range item.Context {
		if v.Name == name {
			return v.Value
		}
	}
	return ""
}

// A tool result answering a tracked request reaches the checker with the
// request's method as a fixed category; without a matched request the field
// says why it is missing. The message category comes from the envelope.
func TestCheckerItemContextMCPResultMethod(t *testing.T) {
	for _, tc := range []struct {
		name   string
		method string // "" means no tracker, so no correlation
		want   string
	}{
		{"tools_call", "tools/call", "tools_call"},
		{"resources_read", "resources/read", "resources_read"},
		{"vendor_method", "x-vendor/run", "other"},
		{"uncorrelated", "", checker.AbsentNotCorrelated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newMockChecker(t, mockBenign)
			sc := contextScanner(t, m.srv.URL+"/check")
			var tracker *RequestTracker
			if tc.method != "" {
				tracker = NewRequestTracker()
				tracker.TrackRequest(json.RawMessage("7"), tc.method)
			}
			var out, log bytes.Buffer
			if _, err := ForwardScanned(transport.NewStdioReader(strings.NewReader(benignToolResult+"\n")), transport.NewStdioWriter(&out), &log, tracker,
				MCPProxyOpts{Scanner: sc, ResponseActionOverride: config.ActionWarn, ServerName: "documents", Transport: transportMCPStdio}); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), "three open tasks") {
				t.Fatalf("benign result not delivered: %s log=%s", out.String(), log.String())
			}
			item := m.item()
			if got := contextValue(item, checker.FieldMCPMethod); got != tc.want {
				t.Fatalf("mcp_method=%q, want %q; context=%+v", got, tc.want, item.Context)
			}
			if got := contextValue(item, checker.FieldMCPMessage); got != "result" {
				t.Fatalf("mcp_message=%q; context=%+v", got, item.Context)
			}
			for _, v := range item.Context {
				if v.Origin != checker.OriginDerived || v.Trust != checker.TrustUntrusted {
					t.Fatalf("context value not derived/untrusted: %+v", v)
				}
			}
		})
	}
}

// The request method never overrides a field the envelope already proved,
// and a later method value replaces an earlier one.
func TestResponseScanOptionsWithRequestMethod(t *testing.T) {
	base := ResponseScanOptions{}
	if got := base.withRequestMethod(""); got.Context != nil {
		t.Fatalf("empty method must leave options unchanged: %+v", got)
	}
	opts := base.withRequestMethod("tools/call").withRequestMethod("prompts/get")
	got := checker.SurfaceContext(withMCPResultContext(opts.scanContext(), jsonrpc.RPCResponse{ID: json.RawMessage("7")}), config.InjectionSurfaceMCPToolResult)
	if contextValue(checker.Item{Context: got}, checker.FieldMCPMethod) != "prompts_get" {
		t.Fatalf("got %+v", got)
	}
}

// A tools/list reply's non-tool fields reach the result checker on their own
// path; that path must carry the tracked method too.
func TestCheckerItemContextToolsListSibling(t *testing.T) {
	m := newMockChecker(t, mockBenign)
	sc := contextScanner(t, m.srv.URL+"/check")
	tracker := NewRequestTracker()
	tracker.TrackRequest(json.RawMessage("1"), "tools/list")
	line := `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"lookup","description":"Looks up public documentation"}],"nextCursor":"catalog page two"}}`
	var out, log bytes.Buffer
	if _, err := ForwardScanned(transport.NewStdioReader(strings.NewReader(line+"\n")), transport.NewStdioWriter(&out), &log, tracker,
		MCPProxyOpts{Scanner: sc, ResponseActionOverride: config.ActionWarn, ToolCfg: &tools.ToolScanConfig{Action: config.ActionWarn}, Transport: transportMCPStdio}); err != nil {
		t.Fatal(err)
	}
	if m.requests.Load() == 0 {
		t.Fatalf("no result item reached the checker; out=%s log=%s", out.String(), log.String())
	}
	if got := contextValue(m.item(), checker.FieldMCPMethod); got != "other" {
		t.Fatalf("mcp_method=%q; context=%+v", got, m.item().Context)
	}
}

// Without send_context the checker receives the same item it did before
// context existed: no context at all, even for a correlated tools/call.
func TestCheckerItemContextOffByDefault(t *testing.T) {
	m := newMockChecker(t, mockBenign)
	sc, _ := externalScanner(t, m.srv.URL+"/check", "", resultBinding(config.InjectionModeWarn))
	tracker := NewRequestTracker()
	tracker.TrackRequest(json.RawMessage("7"), "tools/call")
	var out, log bytes.Buffer
	if _, err := ForwardScanned(transport.NewStdioReader(strings.NewReader(benignToolResult+"\n")), transport.NewStdioWriter(&out), &log, tracker,
		MCPProxyOpts{Scanner: sc, ResponseActionOverride: config.ActionWarn, Transport: transportMCPStdio}); err != nil {
		t.Fatal(err)
	}
	if m.requests.Load() == 0 {
		t.Fatalf("checker not called; log=%s", log.String())
	}
	if ctx := m.item().Context; ctx != nil {
		t.Fatalf("context sent without send_context: %+v", ctx)
	}
}

// An envelope with an id but no result, error or method proves no message
// kind, so an opted-in checker is told it was unparseable, not "result".
func TestCheckerItemContextEnvelopeWithoutResult(t *testing.T) {
	m := newMockChecker(t, mockBenign)
	sc := contextScanner(t, m.srv.URL+"/check")
	_ = ScanResponseOpts([]byte(`{"jsonrpc":"2.0","id":7,"extra":"ordinary text"}`), sc, ResponseScanOptions{})
	if m.requests.Load() == 0 {
		t.Fatal("checker not called for the envelope text")
	}
	if got := contextValue(m.item(), checker.FieldMCPMessage); got != checker.AbsentUnparseable {
		t.Fatalf("mcp_message=%q; context=%+v", got, m.item().Context)
	}
}

// A server reply carrying both a method and a result is delivered as a result,
// but its envelope claims two kinds, so the checker is told it is unparseable
// rather than that it is a request.
func TestCheckerItemContextMethodWithResult(t *testing.T) {
	m := newMockChecker(t, mockBenign)
	sc := contextScanner(t, m.srv.URL+"/check")
	_ = ScanResponseOpts([]byte(`{"jsonrpc":"2.0","id":7,"method":"x","result":{"content":[{"type":"text","text":"ordinary text"}]}}`), sc, ResponseScanOptions{})
	if m.requests.Load() == 0 {
		t.Fatal("checker not called for the result text")
	}
	if got := contextValue(m.item(), checker.FieldMCPMessage); got != checker.AbsentUnparseable {
		t.Fatalf("mcp_message=%q; context=%+v", got, m.item().Context)
	}
}

// An error beside a null result is an error envelope; an error beside a real
// result claims two kinds and is unparseable.
func TestCheckerItemContextErrorWithResult(t *testing.T) {
	for _, tc := range []struct{ line, want string }{
		{`{"jsonrpc":"2.0","id":7,"result":null,"error":{"code":-32000,"message":"ordinary text"}}`, "error"},
		{`{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"ordinary text"}]},"error":{"code":-32000,"message":"ordinary text"}}`, checker.AbsentUnparseable},
	} {
		m := newMockChecker(t, mockBenign)
		sc := contextScanner(t, m.srv.URL+"/check")
		_ = ScanResponseOpts([]byte(tc.line), sc, ResponseScanOptions{})
		if m.requests.Load() == 0 {
			t.Fatalf("checker not called for %s", tc.line)
		}
		if got := contextValue(m.item(), checker.FieldMCPMessage); got != tc.want {
			t.Fatalf("%s: mcp_message=%q, want %q", tc.line, got, tc.want)
		}
	}
}

// An A2A-shaped result reaches the result checker with the same envelope
// category as the ordinary result path.
func TestCheckerItemContextA2AResult(t *testing.T) {
	m := newMockChecker(t, mockBenign)
	sc := contextScanner(t, m.srv.URL+"/check")
	line := []byte(`{"jsonrpc":"2.0","id":1,"result":{"skills":[{"id":"s1","name":"test","description":"ok"}],"supportedInterfaces":[{"url":"https://agent.vendor.example/a2a"}]}}`)
	_ = ScanResponseA2A(line, sc, &A2AResponseOpts{Cfg: enabledA2ACfg()})
	if m.requests.Load() == 0 {
		t.Fatal("checker not called for an A2A-shaped result")
	}
	if got := contextValue(m.item(), checker.FieldMCPMessage); got != "result" {
		t.Fatalf("mcp_message=%q; context=%+v", got, m.item().Context)
	}
}
