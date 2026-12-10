// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package audit

import "testing"

func TestNewClientRequestLogContextOmitsRequestContent(t *testing.T) {
	ctx := NewClientRequestLogContext("ADAPTIVE", "10.0.0.7", "req-1")
	if ctx.Method() != "ADAPTIVE" || ctx.ClientIP() != "10.0.0.7" || ctx.RequestID() != "req-1" {
		t.Fatalf("context = %+v", ctx)
	}
	if ctx.URL() != "" || ctx.target != "" || ctx.resource != "" {
		t.Fatalf("context carries request content: %+v", ctx)
	}
}

// An MCP context takes the proxy-minted request ID once, and never lets a later
// value replace it. HTTP contexts get theirs at construction and are untouched.
func TestLogContextWithRequestID(t *testing.T) {
	mcpCtx := func() LogContext {
		ctx, err := NewMCPLogContext("MCP", "mcp_input", "")
		if err != nil {
			t.Fatal(err)
		}
		return ctx
	}
	if got := mcpCtx().WithRequestID("req-1").RequestID(); got != "req-1" {
		t.Errorf("MCP context request ID = %q, want req-1", got)
	}
	if got := mcpCtx().WithRequestID("req-1").WithRequestID("req-2").RequestID(); got != "req-1" {
		t.Errorf("a later ID replaced the first: %q", got)
	}
	if got := mcpCtx().WithRequestID("").RequestID(); got != "" {
		t.Errorf("an empty ID must leave the context unchanged, got %q", got)
	}
	httpCtx, err := NewHTTPLogContext("GET", "https://api.vendor.example/x", "203.0.113.7", "req-http", "")
	if err != nil {
		t.Fatal(err)
	}
	if got := httpCtx.WithRequestID("req-other").RequestID(); got != "req-http" {
		t.Errorf("HTTP context ID changed to %q", got)
	}
	if got := NewMethodLogContext("MCP").WithRequestID("req-1").RequestID(); got != "" {
		t.Errorf("a non-MCP context took an ID it has no field for: %q", got)
	}
}
