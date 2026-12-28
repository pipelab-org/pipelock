// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/receipt"
)

func TestMCPEventReceiptCorrelation(t *testing.T) {
	sanit, err := newExplainEventSanitizer(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sanit.scanner.Close()
	for _, tc := range []struct {
		name, protocol, transport, signedTransport, action, request string
		want                                                        bool
	}{
		{"stdio", "mcp", "mcp_stdio", "mcp_stdio", "act", "", true},
		{"http", "mcp", "mcp_http", "mcp_http", "act", "", true},
		{"upstream", "mcp", "mcp_http_upstream", "mcp_http_upstream", "act", "", true},
		{"listener", "mcp", "mcp_http_listener", "mcp_http_listener", "act", "", true},
		{"websocket", "mcp", "mcp_ws", "mcp_ws", "act", "", true},
		{"conflicting request", "mcp", "mcp_stdio", "mcp_stdio", "act", "other", false},
		{"conflicting action", "mcp", "mcp_stdio", "mcp_stdio", "other", "", false},
		{"no action", "mcp", "mcp_stdio", "mcp_stdio", "", "", false},
		{"different transport", "mcp", "mcp_stdio", "mcp_http", "act", "", false},
		{"unknown transport", "mcp", "other", "other", "act", "", false},
		{"no protocol", "", "mcp_stdio", "mcp_stdio", "act", "", false},
		{"web", "http", "forward", "forward", "act", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := map[string]any{"event": "blocked", "protocol": tc.protocol, "direction": "input", "transport": tc.transport, "action_id": tc.action, "request_id": "req"}
			report := buildExplainEventReport(raw, "req", explainEventIDRequest, sanit)
			rec := receipt.Receipt{ActionRecord: receipt.ActionRecord{Transport: tc.signedTransport, ActionID: "act", RequestID: tc.request}}
			got := appendEventReceipts(nil, map[string]bool{}, []receipt.Receipt{rec}, report)
			if (len(got) == 1) != tc.want {
				t.Fatalf("matched %d receipts, want match %v", len(got), tc.want)
			}
		})
	}
}
