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
)

const benignToolResult = `{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"The quarterly report lists three open tasks."}]}}`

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
			sc, _ := externalScanner(t, m.srv.URL+"/check", "", resultBinding(config.InjectionModeWarn))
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
	sc, _ := externalScanner(t, m.srv.URL+"/check", "", resultBinding(config.InjectionModeWarn))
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
