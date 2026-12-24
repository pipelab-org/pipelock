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
