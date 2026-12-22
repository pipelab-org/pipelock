// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/mcp/policy"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// Only an observed (warn) gate may sit beside a neutral refusal. A gate that
// refuses, or whose action is anything else, keeps the refusal scored.
func TestNeutralRefusalBesideOtherGates(t *testing.T) {
	gates := []struct {
		name string
		set  func(e *MCPInputEvaluation, action string) (baseline string)
	}{
		{"chain", func(e *MCPInputEvaluation, a string) string { e.ChainAction = a; return "" }},
		{"binding", func(e *MCPInputEvaluation, a string) string { e.BindingAction = a; return "" }},
		{"budget", func(e *MCPInputEvaluation, a string) string { e.DoWAllowed, e.DoWAction = false, a; return "" }},
		{"baseline", func(_ *MCPInputEvaluation, a string) string { return a }},
	}
	contents := []struct {
		name    string
		verdict InputVerdict
		policy  policy.Verdict
	}{
		{"policy rule", InputVerdict{Clean: true}, policy.Verdict{Matched: true, Action: config.ActionBlock, RuleDecision: true}},
		{"wording", InputVerdict{Inject: []scanner.ResponseMatch{{PatternName: "wording"}}}, policy.Verdict{}},
	}
	for _, c := range contents {
		for _, g := range gates {
			for _, action := range []string{config.ActionWarn, config.ActionBlock, config.ActionAsk, "unknown"} {
				t.Run(c.name+"/"+g.name+"/"+action, func(t *testing.T) {
					e := MCPInputEvaluation{ContentVerdict: c.verdict, PolicyVerdict: c.policy, DoWAllowed: true}
					baseline := g.set(&e, action)
					want := action == config.ActionWarn
					if got := e.neutralInputRefusal(c.verdict, config.ActionBlock, baseline); got != want {
						t.Errorf("neutral = %t, want %t", got, want)
					}
					// An escalated session raised the warning itself, so the
					// refusal keeps interrupting the clean-request streak.
					if e.neutralInputRefusal(c.verdict, config.ActionWarn, baseline) {
						t.Error("upgraded warning beside another gate was neutral")
					}
				})
			}
		}
	}
}
