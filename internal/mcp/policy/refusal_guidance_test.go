// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestRefusalGuidance(t *testing.T) {
	control := refusalGuidance[agentControlFileWriteRule]
	deletes := refusalGuidance[destructiveFileDeleteRule]
	for _, tc := range []struct {
		name  string
		rules []string
		want  string
	}{
		{"none", nil, ""},
		{"rule without guidance", []string{"Reverse Shell"}, ""},
		{"one rule", []string{agentControlFileWriteRule}, control},
		{"repeated rule", []string{agentControlFileWriteRule, agentControlFileWriteRule}, control},
		{"two rules", []string{"Reverse Shell", agentControlFileWriteRule, destructiveFileDeleteRule}, control + " " + deletes},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := RefusalGuidance(tc.rules); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// A renamed rule must not leave its guidance behind, and the delete advice must
// describe a command the rule allows.
func TestRefusalGuidanceMatchesRules(t *testing.T) {
	names := make(map[string]bool)
	for _, rule := range config.Defaults().MCPToolPolicy.Rules {
		names[rule.Name] = true
	}
	for _, rule := range DefaultToolPolicyRules() {
		names[rule.Name] = true
	}
	for rule := range refusalGuidance {
		if !names[rule] {
			t.Errorf("guidance names %q, which no built-in rule uses", rule)
		}
	}
	cfg := New(config.MCPToolPolicy{Enabled: true, Action: config.ActionBlock, Rules: DefaultToolPolicyRules()})
	if v := cfg.CheckToolCall("bash", []string{"rm build/out.txt"}); v.Matched {
		t.Errorf("guidance suggests a plain rm, but it matched %s", strings.Join(v.Rules, ", "))
	}
}

// Advice must come from a rule that refused the call, not one that only warned.
func TestVerdictRefusalGuidanceFollowsDecidingRule(t *testing.T) {
	control := refusalGuidance[agentControlFileWriteRule]
	deletes := refusalGuidance[destructiveFileDeleteRule]
	rule := func(name, arg, action string) config.ToolPolicyRule {
		return config.ToolPolicyRule{Name: name, ToolPattern: "^edit$", ArgPattern: arg, Action: action}
	}
	const both = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"edit","arguments":{"a":"control","b":"delete"}}}`
	const split = `[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"edit","arguments":{"a":"control"}}},` +
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"edit","arguments":{"a":"delete"}}}]`
	for _, tc := range []struct{ name, control, deletes, want string }{
		{"first only warns", config.ActionWarn, config.ActionBlock, deletes},
		{"second only warns", config.ActionBlock, config.ActionWarn, control},
		{"both block", config.ActionBlock, config.ActionBlock, control + " " + deletes},
		{"both warn", config.ActionWarn, config.ActionWarn, ""},
	} {
		cfg := New(config.MCPToolPolicy{Enabled: true, Action: config.ActionWarn, Rules: []config.ToolPolicyRule{
			rule(agentControlFileWriteRule, "control", tc.control), rule(destructiveFileDeleteRule, "delete", tc.deletes),
		}})
		for shape, line := range map[string]string{"one call": both, "batch": split} {
			t.Run(tc.name+" in "+shape, func(t *testing.T) {
				v := cfg.CheckRequest([]byte(line))
				if len(v.Rules) != 2 {
					t.Fatalf("matched rules = %v, want both", v.Rules)
				}
				if got := v.RefusalGuidance(); got != tc.want {
					t.Errorf("got %q, want %q", got, tc.want)
				}
			})
		}
		merged := mergeVerdicts(
			Verdict{Matched: true, Action: tc.control, Rules: []string{agentControlFileWriteRule}, DecidingRules: []string{agentControlFileWriteRule}},
			Verdict{Matched: true, Action: tc.deletes, Rules: []string{destructiveFileDeleteRule}, DecidingRules: []string{destructiveFileDeleteRule}},
		)
		if got := merged.RefusalGuidance(); got != tc.want {
			t.Errorf("%s, merged: got %q, want %q", tc.name, got, tc.want)
		}
	}
}
