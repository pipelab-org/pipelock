// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/cardtest"
	"github.com/luckyPipewrench/pipelock/internal/config"
)

// Explain must report what the proxy does with a received public identifier or
// a removable value.
func TestExplainMCPResponseReceivedValues(t *testing.T) {
	segment := base64.RawURLEncoding.EncodeToString
	token := segment([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + segment([]byte(`{"sub":"user-1001","x":1}`)) + "." + strings.Repeat("Sg4_", 10)
	clientID := "123456789012-" + strings.Repeat("ab3d", 8) + ".apps.googleusercontent.com"
	card := cardtest.Issuer("4019", 16)
	for name, tc := range map[string]struct {
		sectionAction, text, action, note string
		allowed                           bool
		a2a                               mcpExplainA2AContext
	}{
		"client id under block": {config.ActionBlock, clientID, config.ActionWarn, "public identifier", true, mcpExplainA2AContext{}},
		"token under block":     {config.ActionBlock, token, config.ActionBlock, "cannot be suppressed", false, mcpExplainA2AContext{}},
		"card under block":      {config.ActionBlock, card, config.ActionBlock, "cannot be suppressed", false, mcpExplainA2AContext{}},
		"card under strip":      {config.ActionStrip, card, config.ActionStrip, "card numbers and JWTs removed", true, mcpExplainA2AContext{}},
		"token under strip":     {config.ActionStrip, token, config.ActionStrip, "card numbers and JWTs removed", true, mcpExplainA2AContext{}},
		// The proxy keeps an A2A refusal even when a2a_scanning is off.
		"A2A token, scanning off": {config.ActionStrip, token, config.ActionBlock, "cannot be suppressed", false, mcpExplainA2AContext{Method: "SendMessage", Origin: "https://agent.vendor.example"}},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.ResponseScanning.Action = tc.sectionAction
			cfg.A2AScanning.Enabled = false
			line := []byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"` + tc.text + `"}]}}`)
			report, err := buildMCPExplainReportWithA2AContext(cfg, "test", "browser", line, tc.a2a)
			if err != nil {
				t.Fatal(err)
			}
			if report.Action != tc.action || report.Allowed != tc.allowed || !strings.Contains(strings.Join(report.Notes, "\n"), tc.note) {
				t.Fatalf("action=%s allowed=%v notes=%q", report.Action, report.Allowed, report.Notes)
			}
			if strings.Contains(strings.Join(report.Notes, "\n"), tc.text) {
				t.Fatal("notes contain the matched value")
			}
		})
	}
}
