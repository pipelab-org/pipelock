// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"bytes"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestEmitApprovalReachabilityNotices_NilWriterIsSafe(t *testing.T) {
	cfgAsk := config.Defaults()
	cfgAsk.Taint.Enabled = false
	cfgAsk.ResponseScanning.Action = config.ActionAsk
	emitApprovalReachabilityNotices(nil, "x", cfgAsk, config.ApprovalReachabilityContext{StdinIsTerminal: true})
}

func TestEmitApprovalReachabilityNotices(t *testing.T) {
	cfg := config.Defaults()
	cfg.ForwardProxy.Enabled = true
	cfg.WebSocketProxy.Enabled = true

	var buf bytes.Buffer
	adminReady := false
	emitApprovalReachabilityNotices(&buf, "  Approvals: ", cfg, config.ApprovalReachabilityContext{
		StdinIsTerminal:    false,
		AdminAPIConfigured: &adminReady,
	})
	out := buf.String()
	if !strings.Contains(out, "forward_http/taint") || !strings.Contains(out, "unreachable_fail_closed") {
		t.Fatalf("expected headless forward_http/taint notice, got:\n%s", out)
	}
	if !strings.Contains(out, "connect_passthrough/transport") || !strings.Contains(out, "unsupported_opaque") {
		t.Fatalf("expected connect_passthrough opaque notice, got:\n%s", out)
	}

	// Single-surface MCP stdio notice omits HTTP surfaces.
	buf.Reset()
	emitApprovalReachabilityNotices(&buf, "pipelock: approvals: ", cfg, config.ApprovalReachabilityContext{
		StdinIsTerminal:       false,
		RuntimeSurface:        "mcp_stdio",
		MCPTaskAPIConfigured:  &adminReady,
		MCPDeferAPIConfigured: &adminReady,
	})
	mcpOut := buf.String()
	if !strings.Contains(mcpOut, "mcp_stdio/taint") || strings.Contains(mcpOut, "forward_http/") {
		t.Fatalf("expected scoped mcp_stdio notice only, got:\n%s", mcpOut)
	}
}
