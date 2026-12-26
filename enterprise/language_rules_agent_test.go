//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package enterprise

import (
	"slices"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestMergeAgentProfileKeepsLanguageChoice(t *testing.T) {
	base, err := config.LoadBytes([]byte("mode: balanced\nresponse_scanning:\n  enabled: true\n  action: block\n  patterns:\n    - name: \"System Override\"\n      regex: '(?im)^\\s*system\\s*:'\n    - name: \"Purple Elephant\"\n      regex: \"purple elephant\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	merged, err := MergeAgentProfile(base, nil)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(merged.ResponseScanning.Patterns))
	for _, p := range merged.ResponseScanning.Patterns {
		names = append(names, p.Name)
	}
	if !slices.Equal(names, []string{"Purple Elephant"}) {
		t.Fatalf("agent rules = %v", names)
	}
	if got, want := merged.InactiveLanguageRules(), base.InactiveLanguageRules(); !slices.Equal(got, want) {
		t.Fatalf("inactive = %v, base %v", got, want)
	}
	if merged.BuiltInLanguageMode() != config.ActionAllow {
		t.Fatalf("the merge turned the built-in rules on: %s", merged.BuiltInLanguageMode())
	}
	if merged.PromptInjectionMode() != base.PromptInjectionMode() || merged.OperatorLanguageMode() != base.OperatorLanguageMode() {
		t.Fatalf("agent mode %s/%s, base %s/%s", merged.PromptInjectionMode(), merged.OperatorLanguageMode(), base.PromptInjectionMode(), base.OperatorLanguageMode())
	}
}
