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
	emitApprovalReachabilityNotices(nil, "x", cfgAsk, config.ApprovalReachabilityContext{})
}

func TestEmitApprovalReachabilityNotices(t *testing.T) {
	cfg := config.Defaults()
	cfg.ForwardProxy.Enabled = true
	cfg.WebSocketProxy.Enabled = true

	var buf bytes.Buffer
	adminReady := false
	emitApprovalReachabilityNotices(&buf, "  Approvals: ", cfg, config.ApprovalReachabilityContext{
		AdminAPIConfigured: &adminReady,
	})
	out := buf.String()
	short := "  Approvals: " + config.ApprovalStartupNotice + "\n"
	if out != short {
		t.Fatalf("default config: got\n%swant one short line\n%s", out, short)
	}

	// A check the operator set to ask keeps its full notice.
	asks := cfg.Clone()
	asks.ResponseScanning.Enabled = true
	asks.ResponseScanning.Action = config.ActionAsk
	buf.Reset()
	emitApprovalReachabilityNotices(&buf, "  Approvals: ", asks, config.ApprovalReachabilityContext{
		RuntimeSurface: "forward_http", AdminAPIConfigured: &adminReady,
	})
	if out := buf.String(); !strings.Contains(out, "forward_http/response_scanning: answerability=unreachable_fail_closed") || !strings.HasSuffix(out, short) || strings.Contains(out, "forward_http/taint") {
		t.Fatalf("explicit ask: got\n%s", out)
	}

	// Single-surface MCP stdio notice omits HTTP surfaces.
	buf.Reset()
	emitApprovalReachabilityNotices(&buf, "pipelock: approvals: ", cfg, config.ApprovalReachabilityContext{
		RuntimeSurface:        "mcp_stdio",
		MCPTaskAPIConfigured:  &adminReady,
		MCPDeferAPIConfigured: &adminReady,
	})
	mcpOut := buf.String()
	if mcpOut != "pipelock: approvals: "+config.ApprovalStartupNotice+"\n" {
		t.Fatalf("mcp_stdio: got\n%s", mcpOut)
	}
}
