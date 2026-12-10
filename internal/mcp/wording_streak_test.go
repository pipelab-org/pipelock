// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"regexp"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/mcp/tools"
	"github.com/luckyPipewrench/pipelock/internal/mcp/transport"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

// streakRecorder models the adaptive clean-request streak: a clean credit adds
// one, any signal (the zero-point warning included) resets it, and the session
// drops a level when the streak reaches cleanToDrop.
type streakRecorder struct {
	level   int
	streak  int
	signals []session.SignalType
}

func (r *streakRecorder) RecordSignal(sig session.SignalType, _ float64) (bool, string, string) {
	r.signals = append(r.signals, sig)
	r.streak = 0
	return false, "", ""
}

func (r *streakRecorder) RecordClean(_ float64) {}

func (r *streakRecorder) EscalationLevel() int { return r.level }

func (r *streakRecorder) ThreatScore() float64 { return 0 }

func (r *streakRecorder) RecordCleanWithRecovery(_ float64, cleanToDrop int, _ func(int) bool) (bool, int, int) {
	if cleanToDrop <= 0 || r.level <= 0 {
		return false, 0, 0
	}
	r.streak++
	if r.streak < cleanToDrop {
		return false, 0, 0
	}
	from := r.level
	r.level--
	r.streak = 0
	return true, from, r.level
}

func (r *streakRecorder) warnings() int {
	n := 0
	for _, sig := range r.signals {
		if sig == session.SignalWarning {
			n++
		}
	}
	return n
}

// Under prompt_injection_detection warn, a phrase-only tool-listing match is
// delivered, but it is still a warning observation: it adds no points and no
// taint, and it must interrupt the clean-request streak. Otherwise the two
// clean listings before it plus the warned one count as three, and an
// escalated session drops a level one response early.
func TestWarnedWordingToolListingInterruptsCleanStreak(t *testing.T) {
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
			cfg.PromptInjectionDetection = wordingTestPolicy(config.ActionWarn)
			sc := scannerForConfig(t, cfg)
			adaptiveCfg := &config.AdaptiveEnforcement{
				Enabled: true, EscalationThreshold: 5, DecayPerCleanRequest: 0.5, CleanRequestsToDeescalate: 3,
			}
			rec := &streakRecorder{level: 1}
			// Ordinary tool results earn the clean credit that a clean tools/list
			// does not under a warn wording switch.
			clean := `{"jsonrpc":"2.0","id":%d,"result":{"content":[{"type":"text","text":"ok"}]}}`
			warned := `{"jsonrpc":"2.0","id":3,"result":{"tools":` + tc.tools + `}}`
			input := strings.ReplaceAll(clean, "%d", "1") + "\n" + strings.ReplaceAll(clean, "%d", "2") + "\n" + warned + "\n"

			var out, log bytes.Buffer
			_, err := ForwardScanned(transport.NewStdioReader(strings.NewReader(input)), transport.NewStdioWriter(&out), &log, nil, MCPProxyOpts{
				Scanner: sc, Rec: rec, AdaptiveCfg: adaptiveCfg, TaintCfg: &cfg.Taint,
				ToolCfg: &tools.ToolScanConfig{Action: config.ActionBlock, ExtraPoison: tc.extra},
			})
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out.String(), `"error"`) || strings.Count(out.String(), `"id"`) != 3 || !strings.Contains(out.String(), `"tools"`) {
				t.Fatalf("all three responses must be delivered: out=%s log=%s", out.String(), log.String())
			}
			if got := rec.warnings(); got != 1 {
				t.Fatalf("zero-point warnings recorded = %d, want 1 (signals=%v)", got, rec.signals)
			}
			if rec.level != 1 {
				t.Fatalf("level = %d after two clean results and one warned listing, want 1: the warned listing must reset the streak (log=%s)", rec.level, log.String())
			}
			if rec.streak != 0 {
				t.Fatalf("streak = %d, want 0 after the warned listing", rec.streak)
			}
		})
	}
}
