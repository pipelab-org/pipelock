// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"bytes"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/hitl"
)

func TestHITLApproverHelpers(t *testing.T) {
	if needsHITLApprover(nil) {
		t.Fatal("nil config should not need approver")
	}
	if got := newRuntimeApprover(nil); got != nil {
		t.Fatalf("newRuntimeApprover(nil) = %v, want nil", got)
	}
	if approverIsTerminal(nil) {
		t.Fatal("nil approver should not be terminal")
	}

	cfgAsk := config.Defaults()
	cfgAsk.Taint.Enabled = false
	cfgAsk.ResponseScanning.Action = config.ActionAsk
	if !needsHITLApprover(cfgAsk) {
		t.Fatal("response_scanning.action=ask should need approver")
	}
	a := newRuntimeApprover(cfgAsk)
	if a == nil {
		t.Fatal("expected non-nil approver for action=ask")
	}
	a.Close()

	nonTerm := hitl.New(1, hitl.WithTerminal(false))
	defer nonTerm.Close()
	if approverIsTerminal(nonTerm) {
		t.Fatal("non-terminal approver reported terminal=true")
	}
	emitApprovalReachabilityNotices(nil, "x", cfgAsk, config.ApprovalReachabilityContext{})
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
