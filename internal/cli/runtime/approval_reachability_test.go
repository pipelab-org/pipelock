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

func TestEmitApprovalReachabilityNotices_InventoryOnlyDefer(t *testing.T) {
	cfg := config.Defaults()
	cfg.Taint.Enabled = false
	cfg.Defer.Enabled = true
	cfg.MCPToolPolicy.Enabled = true
	cfg.MCPToolPolicy.Rules = []config.ToolPolicyRule{{
		Action: config.ActionDefer,
		ResolutionPolicy: &config.DeferResolutionPolicy{
			AllowOn: config.DeferAllowOn{ToolInventoryBaseline: true},
		},
	}}

	var buf bytes.Buffer
	emitApprovalReachabilityNotices(&buf, "pipelock: approvals: ", cfg, config.ApprovalReachabilityContext{
		RuntimeSurface: "mcp_stdio",
	})
	out := buf.String()
	if !strings.Contains(out, "mcp_stdio/defer:") || !strings.Contains(out, "tool_inventory_baseline") || strings.Contains(out, config.ApprovalStartupNotice) {
		t.Fatalf("inventory-only defer: got\n%s", out)
	}
}

func TestEmitApprovalReachabilityNotices_RunMCPListenerExplicitAsk(t *testing.T) {
	cfg := config.Defaults()
	cfg.ForwardProxy.Enabled = false
	cfg.Taint.Enabled = false
	cfg.SessionProfiling.Enabled = true
	cfg.BehavioralBaseline.Enabled = true
	cfg.BehavioralBaseline.ProfileDir = t.TempDir()
	cfg.BehavioralBaseline.DeviationAction = config.ActionAsk
	cfg.ResponseScanning.Enabled = true
	cfg.ResponseScanning.Action = config.ActionAsk

	adminReady := false
	mcpTaskReady := false
	mcpDeferReady := false
	mcpListenerAuth := false
	ctx := config.ApprovalReachabilityContext{
		RuntimeSurfaces:           []string{"forward_http", "tls_intercept", "connect_passthrough", "fetch", "reverse_http", "websocket", "mcp_http_listener"},
		AdminAPIConfigured:        &adminReady,
		MCPTaskAPIConfigured:      &mcpTaskReady,
		MCPDeferAPIConfigured:     &mcpDeferReady,
		MCPListenerAuthConfigured: &mcpListenerAuth,
	}

	var buf bytes.Buffer
	emitApprovalReachabilityNotices(&buf, "  Approvals: ", cfg, ctx)
	out := buf.String()
	for _, want := range []string{
		"fetch/response_scanning: answerability=unreachable_fail_closed",
		"mcp_http_listener/response_scanning: answerability=unreachable_fail_closed",
		"mcp_http_listener/mcp_input_or_baseline: answerability=unreachable_fail_closed",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("run --mcp-listen explicit ask missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, config.ApprovalStartupNotice) {
		t.Errorf("run --mcp-listen explicit ask unexpectedly collapsed into summary:\n%s", out)
	}
}
