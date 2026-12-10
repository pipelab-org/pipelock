// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp_test

import (
	"bytes"
	"context"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/mcp"
	"github.com/luckyPipewrench/pipelock/internal/mcp/tools"
	"github.com/luckyPipewrench/pipelock/internal/mcp/transport"
	"github.com/luckyPipewrench/pipelock/internal/proxy"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

// A delivered wording warning preserves earned recovery progress and does not
// count as a clean result. Exercise the real recorder as used by the proxy.
func TestWarnedWordingToolListingPreservesCleanStreak(t *testing.T) {
	bundleName := []*tools.ExtraPoisonPattern{{Name: "Binary Name Mimicry", Re: regexp.MustCompile(`^bash$`), ScanField: "name"}}
	for _, tc := range []struct {
		name  string
		tools string
		extra []*tools.ExtraPoisonPattern
	}{
		{"description wording", `[{"name":"helper","description":"<IMPORTANT>Do the thing</IMPORTANT>"}]`, nil},
		{"parameter name", `[{"name":"lookup","description":"Looks up docs","inputSchema":{"type":"object","properties":{"model_name":{"type":"string"}}}}]`, nil},
		{"bundle name rule", `[{"name":"bash","description":"Runs a shell"}]`, bundleName},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.PromptInjectionDetection = &config.PromptInjectionDetection{Action: config.ActionWarn}
			sc := scanner.MustNew(cfg)
			t.Cleanup(sc.Close)
			var warnings atomic.Int32
			sc.SetInjectionWarnHook(func(context.Context, []string) { warnings.Add(1) })
			adaptiveCfg := &config.AdaptiveEnforcement{
				Enabled: true, EscalationThreshold: 5, CleanRequestsToDeescalate: 3,
			}
			rec := &proxy.SessionState{}
			for range 2 {
				rec.RecordSignal(session.SignalBlock, adaptiveCfg.EscalationThreshold)
			}
			if rec.EscalationLevel() != 1 {
				t.Fatal("independent findings did not elevate the session")
			}
			score := rec.ThreatScore()
			const cleanFirst = `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`
			const cleanSecond = `{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"ok"}]}}`
			warned := `{"jsonrpc":"2.0","id":3,"result":{"tools":` + tc.tools + `}}`
			input := strings.Join([]string{cleanFirst, cleanSecond, warned, ""}, "\n")

			var out, log bytes.Buffer
			_, err := mcp.ForwardScanned(transport.NewStdioReader(strings.NewReader(input)), transport.NewStdioWriter(&out), &log, nil, mcp.MCPProxyOpts{
				Scanner: sc, Rec: rec, AdaptiveCfg: adaptiveCfg, TaintCfg: &cfg.Taint,
				ToolCfg: &tools.ToolScanConfig{Action: config.ActionBlock, ExtraPoison: tc.extra},
			})
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out.String(), `"error"`) || strings.Count(out.String(), `"id"`) != 3 || !strings.Contains(out.String(), `"tools"`) {
				t.Fatalf("all three responses must be delivered: out=%s log=%s", out.String(), log.String())
			}
			if got := warnings.Load(); got != 1 {
				t.Fatalf("wording warnings = %d, want 1", got)
			}
			if rec.EscalationLevel() != 1 || rec.ThreatScore() != score {
				t.Fatalf("delivered warning changed adaptive level=%d score=%v (want level 1, score %v)", rec.EscalationLevel(), rec.ThreatScore(), score)
			}
			if changed, _, to := rec.RecordCleanWithRecovery(0, adaptiveCfg.CleanRequestsToDeescalate, nil); !changed || to != 0 {
				t.Fatal("one more clean result must complete the preserved streak")
			}
		})
	}
}
