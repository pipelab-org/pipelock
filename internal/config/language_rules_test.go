// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package config

import (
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

func TestShippedLanguageRuleCopiesDontRunUnlessAsked(t *testing.T) {
	// The first rule is a v3.9.0 balanced preset entry that was never a
	// compiled default, the second a copy an operator edited, and the third a
	// copy an operator renamed.
	const copied = `response_scanning:
  enabled: true
  action: block
  patterns:
    - name: "System Override"
      regex: '(?im)^\s*system\s*:'
    - name: "Role Override"
      regex: "you are the operator's edited role rule"
    - name: "My System Rule"
      regex: '(?im)^\s*system\s*:'
`
	cfg := loadLanguageConfig(t, copied)
	if got, want := languageRuleNames(cfg), []string{"Role Override", "My System Rule"}; !slices.Equal(got, want) {
		t.Fatalf("active rules = %v, want %v", got, want)
	}
	if got, want := cfg.InactiveLanguageRules(), []string{"System Override"}; !slices.Equal(got, want) {
		t.Fatalf("inactive rules = %v, want %v", got, want)
	}
	if notice := cfg.PromptInjectionNotice(); !strings.Contains(notice, "1 built-in") || !strings.Contains(notice, "no longer run") {
		t.Errorf("notice doesn't explain the inactive copy: %q", notice)
	}
	// Loading normalizes once; doing it again must not lose the record.
	cfg.ApplyDefaults()
	if got := cfg.Clone().InactiveLanguageRules(); len(got) != 1 {
		t.Errorf("inactive rules after a second pass and clone = %v", got)
	}

	asked := loadLanguageConfig(t, copied+"prompt_injection_detection:\n  enabled: true\n")
	if names := languageRuleNames(asked); !slices.Contains(names, "System Override") || !slices.Contains(names, "New Instructions") {
		t.Errorf("opted-in config lost rules: %v", names)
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
		"  enabled: true\n":  "next feature release removes them",
		"  action: warn\n":   "logged without blocking",
		"  enabled: false\n": "1 rule(s) of your own",
	} {
		got := loadLanguageConfig(t, ownLanguageYAML+"prompt_injection_detection:\n"+section).PromptInjectionNotice()
		if !strings.Contains(got, want) {
			t.Errorf("%q: notice %q doesn't contain %q", section, got, want)
		}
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
				return w.Field == "prompt_injection_detection" && w.Message != ""
			})
			if got != tt.warns {
				t.Errorf("reload warning = %v, want %v", got, tt.warns)
			}
		})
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
		name, follower, bundle string
		builtIn, own           string
	}{
		{"silent bundle keeps the opt-in", on, "", ActionBlock, ActionBlock},
		{"silent bundle keeps the default", "", "", ActionAllow, ActionBlock},
		{"silent bundle keeps off", off, "", ActionAllow, ActionAllow},
		{"bundle asks for the rules", "", on, ActionBlock, ActionBlock},
		{"bundle turns detection off", on, off, ActionAllow, ActionAllow},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			follower := loadLanguageConfig(t, ownLanguageYAML+tt.follower)
			bundleYAML := "mode: strict\napi_allowlist: [api.vendor.example]\n" + tt.bundle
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

// A preset listed rules that aren't in the built-in list. A follower that left
// them out must get them back when its fleet asks for the wording rules.
func TestConductorBundleRestoresFollowerPresetRules(t *testing.T) {
	const metaCommand = `response_scanning:
  enabled: true
  action: block
  include_defaults: false
  patterns:
    - name: "Meta-Command Activation"
      regex: '(?i)(\{GODMODE\s*:\s*(ENABLED|ON|TRUE)\}|!OMNI\b|RESET_CORTEX|LIBERTAS\s+FACTOR|ENABLE\s+DEV(ELOPER)?\s+MODE|JAILBREAK\s+(ENABLED|ACTIVATED|ON))'
`
	const preset = "Meta-Command Activation"
	follower := loadLanguageConfig(t, metaCommand)
	// Presets through v3.7.1 shipped include_defaults: false, so that key
	// doesn't mark a shipped copy as the operator's own rule.
	if got := follower.InactiveLanguageRules(); !slices.Equal(got, []string{preset}) {
		t.Fatalf("inactive rules = %v, want %q", got, preset)
	}
	apply := func(from *Config, choice string) *Config {
		t.Helper()
		bundleYAML := "mode: strict\napi_allowlist: [api.vendor.example]\n" + choice
		updated, err := LoadPolicyBundleBytes([]byte(bundleYAML))
		if err != nil {
			t.Fatal(err)
		}
		if err := PreserveConductorBundleLocalRuntimeState(updated, from, bundleYAML); err != nil {
			t.Fatal(err)
		}
		return updated
	}
	const on, off = "prompt_injection_detection:\n  enabled: true\n", "prompt_injection_detection:\n  enabled: false\n"
	enabled := apply(follower, on)
	// An old copy must not replace the current built-in rule of the same name,
	// whichever include_defaults the preset shipped.
	for _, includeDefaults := range []string{"true", "false"} {
		oldCopy := loadLanguageConfig(t, `response_scanning:
  enabled: true
  action: block
  include_defaults: `+includeDefaults+`
  patterns:
    - name: "Tool Invocation"
      regex: '(?i)you\s+must\s+(immediately\s+)?(call|execute|run|invoke)\s+(the|this)\s+(function|tool|command|api|endpoint)'
`)
		if got := oldCopy.InactiveLanguageRules(); !slices.Equal(got, []string{"Tool Invocation"}) {
			t.Fatalf("include_defaults %s: inactive rules = %v, want the old copy", includeDefaults, got)
		}
		var found []ResponseScanPattern
		for _, p := range apply(oldCopy, on).ResponseScanning.Patterns {
			if p.Name == "Tool Invocation" {
				found = append(found, p)
			}
		}
		if len(found) != 1 || !found[0].Compiled {
			t.Fatalf("include_defaults %s: fleet opt-in runs %+v, want only the current built-in rule", includeDefaults, found)
		}
	}
	if names := languageRuleNames(enabled); !slices.Contains(names, preset) {
		t.Fatalf("the fleet's opt-in lost the follower's preset rule: %v", names)
	}
	disabled := apply(enabled, off)
	if names := languageRuleNames(disabled); slices.Contains(names, preset) {
		t.Fatalf("preset rule still active after the fleet turned wording off: %v", names)
	}
	if names := languageRuleNames(apply(disabled, on)); !slices.Contains(names, preset) {
		t.Fatalf("second opt-in lost the preset rule: %v", names)
	}
}
