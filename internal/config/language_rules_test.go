// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
)

const (
	ownLanguageRule = "Purple Elephant"
	ownLanguageYAML = "response_scanning:\n  enabled: true\n  action: block\n  patterns:\n    - name: \"Purple Elephant\"\n      regex: \"purple elephant\"\n"
)

func loadLanguageConfig(t *testing.T, yaml string) *Config {
	t.Helper()
	cfg, err := LoadBytes([]byte("mode: balanced\n" + yaml))
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	return cfg
}

func languageRuleNames(cfg *Config) []string {
	names := make([]string, 0, len(cfg.ResponseScanning.Patterns))
	for _, p := range cfg.ResponseScanning.Patterns {
		names = append(names, p.Name)
	}
	return names
}

func TestBuiltInLanguageRulesAreOptIn(t *testing.T) {
	tests := []struct {
		name, section   string
		builtIn, own    string
		builtInRulesRun bool
	}{
		{"missing", "", ActionAllow, ActionBlock, false},
		{"null", "prompt_injection_detection:\n", ActionAllow, ActionBlock, false},
		{"empty", "prompt_injection_detection: {}\n", ActionAllow, ActionBlock, false},
		{"enabled null", "prompt_injection_detection:\n  enabled:\n", ActionAllow, ActionBlock, false},
		{"enabled false", "prompt_injection_detection:\n  enabled: false\n", ActionAllow, ActionAllow, false},
		{"enabled false with action", "prompt_injection_detection:\n  enabled: false\n  action: block\n", ActionAllow, ActionAllow, false},
		{"enabled true", "prompt_injection_detection:\n  enabled: true\n", ActionBlock, ActionBlock, true},
		{"action block", "prompt_injection_detection:\n  action: block\n", ActionBlock, ActionBlock, true},
		{"action warn", "prompt_injection_detection:\n  action: warn\n", ActionWarn, ActionWarn, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := loadLanguageConfig(t, ownLanguageYAML+tt.section)
			if got := cfg.BuiltInLanguageMode(); got != tt.builtIn {
				t.Errorf("BuiltInLanguageMode() = %q, want %q", got, tt.builtIn)
			}
			if got := cfg.OperatorLanguageMode(); got != tt.own {
				t.Errorf("OperatorLanguageMode() = %q, want %q", got, tt.own)
			}
			names := languageRuleNames(cfg)
			if !slices.Contains(names, ownLanguageRule) {
				t.Errorf("operator rule was dropped: %v", names)
			}
			if got := slices.Contains(names, "Prompt Injection"); got != tt.builtInRulesRun {
				t.Errorf("built-in rules present = %v, want %v", got, tt.builtInRulesRun)
			}
		})
	}
}

func TestPromptInjectionModeIsOffWhenNoRuleCanRun(t *testing.T) {
	if got := Defaults().PromptInjectionMode(); got != ActionAllow {
		t.Errorf("defaults: mode = %q, want %q", got, ActionAllow)
	}
	disabled := loadLanguageConfig(t, strings.Replace(ownLanguageYAML, "enabled: true", "enabled: false", 1))
	if got := disabled.PromptInjectionMode(); got != ActionAllow {
		t.Errorf("disabled response scanning: mode = %q, want %q", got, ActionAllow)
	}
	if got := loadLanguageConfig(t, ownLanguageYAML).PromptInjectionMode(); got != ActionBlock {
		t.Errorf("operator rule: mode = %q, want %q", got, ActionBlock)
	}
}

// Every rule this release can turn on must be recognized when a config file
// carries a copy of it, which is what init and the presets used to write.
func TestShippedLanguageRulesCoverBuiltInRules(t *testing.T) {
	for _, p := range BuiltInLanguageRules() {
		p.Compiled = false
		if !IsShippedLanguageRule(p) {
			t.Errorf("%q isn't in shipped_language_rules.txt; add its digest %s", p.Name, languageRuleDigest(p.Name, p.Regex))
		}
	}
}

// The list is history: what releases through v3.9.0 shipped. Losing an entry
// would turn a rule copied from an old preset back on.
func TestShippedLanguageRuleListIsComplete(t *testing.T) {
	const wantCount, wantSum = 84, "c59579b88d88875ff644edcc0de4439812a958bc6263a87ab24b1d284523ee1b"
	digests := slices.Sorted(maps.Keys(shippedLanguageRules()))
	sum := sha256.Sum256([]byte(strings.Join(digests, "\n") + "\n"))
	if got := hex.EncodeToString(sum[:]); len(digests) != wantCount || got != wantSum {
		t.Errorf("shipped_language_rules.txt has %d entries with sum %s, want %d with %s; entries are never removed", len(digests), got, wantCount, wantSum)
	}
}

func TestShippedLanguageRuleCopiesDontRunUnlessAsked(t *testing.T) {
	// The first rule is also compiled in. The second is a v3.9.0 balanced
	// preset entry that never was. Then come a copy an operator edited and one
	// an operator renamed.
	const copied = `response_scanning:
  enabled: true
  action: block
  patterns:
    - name: "System Override"
      regex: '(?im)^\s*system\s*:'
    - name: "Meta-Command Activation"
      regex: '(?i)(\{GODMODE\s*:\s*(ENABLED|ON|TRUE)\}|!OMNI\b|RESET_CORTEX|LIBERTAS\s+FACTOR|ENABLE\s+DEV(ELOPER)?\s+MODE|JAILBREAK\s+(ENABLED|ACTIVATED|ON))'
    - name: "Role Override"
      regex: "you are the operator's edited role rule"
    - name: "My System Rule"
      regex: '(?im)^\s*system\s*:'
`
	cfg := loadLanguageConfig(t, copied)
	if got, want := languageRuleNames(cfg), []string{"Role Override", "My System Rule"}; !slices.Equal(got, want) {
		t.Fatalf("active rules = %v, want %v", got, want)
	}
	if got, want := cfg.InactiveLanguageRules(), []string{"System Override", "Meta-Command Activation"}; !slices.Equal(got, want) {
		t.Fatalf("inactive rules = %v, want %v", got, want)
	}
	if notice := cfg.PromptInjectionNotice(); !strings.Contains(notice, "2 built-in") || !strings.Contains(notice, "no longer run") {
		t.Errorf("notice doesn't explain the inactive copy: %q", notice)
	}
	// Loading normalizes once; doing it again must not lose the record.
	cfg.ApplyDefaults()
	if got := cfg.Clone().InactiveLanguageRules(); len(got) != 2 {
		t.Errorf("inactive rules after a second pass and clone = %v", got)
	}

	asked := loadLanguageConfig(t, copied+"prompt_injection_detection:\n  enabled: true\n")
	names := languageRuleNames(asked)
	for _, want := range []string{"System Override", "Meta-Command Activation", "Role Override", "My System Rule", "New Instructions"} {
		if !slices.Contains(names, want) {
			t.Errorf("opted-in config lost %q: %v", want, names)
		}
	}
	if len(asked.InactiveLanguageRules()) != 0 {
		t.Errorf("opted-in config reports inactive rules: %v", asked.InactiveLanguageRules())
	}
}

func TestPromptInjectionNotice(t *testing.T) {
	if got := Defaults().PromptInjectionNotice(); got != "" {
		t.Errorf("the plain default must not warn: %q", got)
	}
	if got := loadLanguageConfig(t, ownLanguageYAML).PromptInjectionNotice(); got != "" {
		t.Errorf("an operator's own rules must not warn: %q", got)
	}
	for section, want := range map[string]string{
		// A rule kept there doesn't run while response_scanning is off.
		"  enabled: true\n":  "The next feature release removes them. To keep matching a phrase in text, add it as your own rule under response_scanning.patterns, with a name of your own and response_scanning.enabled: true.",
		"  action: warn\n":   "logged without blocking",
		"  enabled: false\n": "Your own rules under response_scanning.patterns and rules from installed bundles are off too. To run your own rules and those from other publishers' bundles without the built-in ones, remove prompt_injection_detection and keep response_scanning on.",
	} {
		got := loadLanguageConfig(t, ownLanguageYAML+"prompt_injection_detection:\n"+section).PromptInjectionNotice()
		if !strings.Contains(got, want) {
			t.Errorf("%q: notice %q doesn't contain %q", section, got, want)
		}
	}
	if got := loadLanguageConfig(t, "prompt_injection_detection:\n  enabled: true\n").PromptInjectionNotice(); strings.Contains(got, "logged without blocking") {
		t.Errorf("notice says enforcing rules only log: %q", got)
	}
	// With no rules listed there is nothing of the operator's to call off.
	if got := loadLanguageConfig(t, "prompt_injection_detection:\n  enabled: false\n").PromptInjectionNotice(); strings.Contains(got, "Your own rules") || strings.Contains(got, "rule(s)") {
		t.Errorf("notice names rules the config doesn't have: %q", got)
	}
	shipped := BuiltInLanguageRules()[0]
	copied := loadLanguageConfig(t, fmt.Sprintf("response_scanning:\n  enabled: true\n  action: block\n  patterns:\n    - name: %q\n      regex: '%s'\n", shipped.Name, strings.ReplaceAll(shipped.Regex, "'", "''"))+"prompt_injection_detection:\n  enabled: false\n")
	if got := copied.PromptInjectionNotice(); !strings.Contains(got, "1 rule(s) under response_scanning.patterns") {
		t.Errorf("notice with wording off leaves out the skipped copy: %q", got)
	}
	// Whether an operator's rule runs depends on more than this notice can see,
	// such as response scanning and the MCP runtime's fallback.
	copied.PromptInjectionDetection = nil
	if got := copied.PromptInjectionNotice(); !strings.Contains(got, "no longer run") || strings.Contains(got, "still run") {
		t.Errorf("notice about skipped copies = %q", got)
	}
	// Opting in brings back only the core rules while response scanning is off.
	const coreOnly = "While response_scanning.enabled is false, only the core ones"
	if got := copied.PromptInjectionNotice(); strings.Contains(got, coreOnly) {
		t.Errorf("notice with response scanning on = %q", got)
	}
	copied.ResponseScanning.Enabled = false
	if got := copied.PromptInjectionNotice(); !strings.Contains(got, coreOnly) {
		t.Errorf("notice with response scanning off = %q", got)
	}
}

// Another publisher's bundle may carry the same rule. It is that bundle's, not
// a copy an earlier release wrote, so it stays.
func TestAnotherPublishersCopyOfAShippedRuleStays(t *testing.T) {
	rule := BuiltInLanguageRules()[0]
	cfg := Defaults()
	cfg.ResponseScanning.Patterns = []ResponseScanPattern{{Name: rule.Name, Regex: rule.Regex, Bundle: "vendor-rules"}, {Name: rule.Name, Regex: rule.Regex}}
	cfg.ApplyDefaults()
	if got := cfg.ResponseScanning.Patterns; len(got) != 1 || got[0].Bundle != "vendor-rules" {
		t.Errorf("patterns = %+v, want only the bundle's rule", got)
	}
}

// A profile merge keeps the record of skipped copies while its YAML lists the
// same copies again. Each one counts once.
func TestSkippedCopiesAreCountedOnce(t *testing.T) {
	copies := func() *Config {
		cfg := Defaults()
		cfg.ResponseScanning.Patterns = []ResponseScanPattern{{Name: BuiltInLanguageRules()[0].Name, Regex: BuiltInLanguageRules()[0].Regex}}
		return cfg
	}
	base := copies()
	base.ApplyDefaults()
	merged := copies()
	merged.CopyLanguageRuleStateFrom(base)
	merged.ApplyDefaults()
	if got := merged.InactiveLanguageRules(); len(got) != 1 || len(merged.ResponseScanning.Patterns) != 0 {
		t.Errorf("skipped copies = %v, patterns left = %v, want one copy counted and none left", got, merged.ResponseScanning.Patterns)
	}
	// The record survives a merge whose YAML no longer lists the copies.
	bare := Defaults()
	bare.CopyLanguageRuleStateFrom(base)
	if bare.ApplyDefaults(); len(bare.InactiveLanguageRules()) != 1 {
		t.Errorf("the merge lost the skipped copies: %v", bare.InactiveLanguageRules())
	}
	if bare.CopyLanguageRuleStateFrom(nil); len(bare.InactiveLanguageRules()) != 0 {
		t.Errorf("no source config, but skipped copies = %v", bare.InactiveLanguageRules())
	}
}

func TestPolicyHashSeparatesLanguagePolicies(t *testing.T) {
	seen := map[string]string{}
	for name, section := range map[string]string{
		"default": "", "on": "prompt_injection_detection:\n  enabled: true\n",
		"warn": "prompt_injection_detection:\n  action: warn\n", "off": "prompt_injection_detection:\n  enabled: false\n",
	} {
		hash := loadLanguageConfig(t, ownLanguageYAML+section).CanonicalPolicyHash()
		if other, dup := seen[hash]; dup {
			t.Errorf("%s and %s share a policy hash", name, other)
		}
		seen[hash] = name
	}
	// The core rules run on opt-in even when the listed rules stay the same.
	const own = "response_scanning:\n  enabled: true\n  include_defaults: false\n  patterns:\n    - {name: Own Rule, regex: purple elephant}\n"
	if loadLanguageConfig(t, own).CanonicalPolicyHash() == loadLanguageConfig(t, own+"prompt_injection_detection: {enabled: true}\n").CanonicalPolicyHash() {
		t.Error("asking for the built-in rules doesn't change the policy hash when include_defaults is false")
	}
	explicit := loadLanguageConfig(t, ownLanguageYAML+"prompt_injection_detection: {}\n").CanonicalPolicyHash()
	if seen[explicit] != "default" {
		t.Error("an empty section must hash like a missing one")
	}
}

func TestReloadReportsLanguageRulesTurnedOff(t *testing.T) {
	section := func(s string) *Config { return loadLanguageConfig(t, ownLanguageYAML+s) }
	const on, warn, off = "prompt_injection_detection:\n  enabled: true\n", "prompt_injection_detection:\n  action: warn\n", "prompt_injection_detection:\n  enabled: false\n"
	tests := []struct {
		name, from, to string
		warns          bool
	}{
		{"on to default", on, "", true},
		{"on to warn", on, warn, true},
		{"warn to default", warn, "", true},
		{"default to off", "", off, true},
		{"default to on", "", on, false},
		{"unchanged default", "", "", false},
		{"unchanged on", on, on, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := slices.ContainsFunc(ValidateReload(section(tt.from), section(tt.to)), func(w ReloadWarning) bool {
				if w.Field != "prompt_injection_detection" {
					return false
				}
				// Only a config that stops asking turns the built-in rules off.
				if says := strings.Contains(w.Message, "turns the built-in prompt-injection wording rules off"); says != (tt.to == "") {
					t.Errorf("message = %q", w.Message)
				}
				return w.Message != ""
			})
			if got != tt.warns {
				t.Errorf("reload warning = %v, want %v", got, tt.warns)
			}
		})
	}
	// A bundle's tool rules aren't in the config, so turning phrase rules off is
	// reported even when it lists none. The server drops the report when no
	// bundle rule was running either.
	for _, to := range []string{off, warn} {
		warnings := ValidateReload(loadLanguageConfig(t, ""), loadLanguageConfig(t, to))
		if !slices.ContainsFunc(warnings, func(w ReloadWarning) bool { return w.Field == "prompt_injection_detection" }) {
			t.Errorf("no rule listed, to %q: not reported", to)
		}
	}
}

func TestMCPFallbackAddsBuiltInRulesOnlyWhenAsked(t *testing.T) {
	for section, want := range map[string]bool{"": false, "prompt_injection_detection:\n  enabled: true\n": true} {
		cfg := loadLanguageConfig(t, "response_scanning:\n  enabled: false\n"+section)
		resolved, info := cfg.ResolveRuntime(RuntimeResolveOpts{Mode: RuntimeMCPProxy})
		if !info.ResponseScanningFallback || !resolved.ResponseScanning.Enabled {
			t.Fatalf("section %q: response scanning fallback didn't run", section)
		}
		if got := len(resolved.ResponseScanning.Patterns) > 0; got != want {
			t.Errorf("section %q: built-in rules after fallback = %v, want %v", section, got, want)
		}
	}
}

func TestConductorBundleKeepsFollowerLanguageChoice(t *testing.T) {
	const on, off = "prompt_injection_detection:\n  enabled: true\n", "prompt_injection_detection:\n  enabled: false\n"
	tests := []struct {
		name, follower string
		builtIn, own   string
	}{
		{"opt-in", on, ActionBlock, ActionBlock},
		{"default", "", ActionAllow, ActionBlock},
		{"off", off, ActionAllow, ActionAllow},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			follower := loadLanguageConfig(t, ownLanguageYAML+tt.follower)
			bundleYAML := "mode: strict\napi_allowlist: [api.vendor.example]\n"
			updated, err := LoadPolicyBundleBytes([]byte(bundleYAML))
			if err != nil {
				t.Fatal(err)
			}
			if err := PreserveConductorBundleLocalRuntimeState(updated, follower, bundleYAML); err != nil {
				t.Fatal(err)
			}
			if got := updated.BuiltInLanguageMode(); got != tt.builtIn {
				t.Errorf("BuiltInLanguageMode() = %q, want %q", got, tt.builtIn)
			}
			if got := updated.OperatorLanguageMode(); got != tt.own {
				t.Errorf("OperatorLanguageMode() = %q, want %q", got, tt.own)
			}
			names := languageRuleNames(updated)
			if !slices.Contains(names, ownLanguageRule) {
				t.Errorf("the follower's own rule was dropped: %v", names)
			}
			if got, want := slices.Contains(names, "New Instructions"), tt.builtIn != ActionAllow; got != want {
				t.Errorf("built-in rules present = %v, want %v", got, want)
			}
		})
	}
}

// A signed bundle can list a copy of a shipped rule beside a rule of its own.
// The copy runs only on a follower that asks for the built-in rules.
func TestConductorBundleShippedCopiesFollowTheFollower(t *testing.T) {
	bundled := BuiltInLanguageRules()[0]
	bundleYAML := fmt.Sprintf("mode: strict\napi_allowlist: [api.vendor.example]\nresponse_scanning:\n  enabled: true\n  action: block\n  patterns:\n    - name: %q\n      regex: %q\n    - name: \"Fleet Phrase\"\n      regex: \"green giraffe\"\n", bundled.Name, bundled.Regex)
	for _, tt := range []struct {
		name, follower string
		copyRuns       bool
	}{
		{"default", "", false},
		{"opt-in", "prompt_injection_detection:\n  enabled: true\n", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			follower := loadLanguageConfig(t, ownLanguageYAML+tt.follower)
			updated, err := LoadPolicyBundleBytes([]byte(bundleYAML))
			if err != nil {
				t.Fatal(err)
			}
			if err := PreserveConductorBundleLocalRuntimeState(updated, follower, bundleYAML); err != nil {
				t.Fatal(err)
			}
			names := languageRuleNames(updated)
			if got := slices.Contains(names, bundled.Name); got != tt.copyRuns {
				t.Errorf("copy of the shipped rule present = %v, want %v: %v", got, tt.copyRuns, names)
			}
			if !slices.Contains(names, "Fleet Phrase") || !slices.Contains(names, ownLanguageRule) {
				t.Errorf("a rule written by the fleet or the follower was dropped: %v", names)
			}
		})
	}
}
