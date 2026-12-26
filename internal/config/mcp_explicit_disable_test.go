// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const disabledMCPSections = "mcp_input_scanning: {enabled: false, action: warn}\nmcp_tool_scanning: {enabled: false, action: warn}\nmcp_tool_policy: {enabled: false, action: warn}\n"

func TestCopyMCPCompatibilityWarningsFrom(t *testing.T) {
	src := &Config{mcpCompatibilityWarnings: []Warning{{Field: "mcp_input_scanning", Message: "loaded source"}}}
	var dst Config
	dst.CopyMCPCompatibilityWarningsFrom(src)
	src.mcpCompatibilityWarnings[0].Message = "mutated source"
	if got := dst.MCPCompatibilityWarnings(); len(got) != 1 || got[0].Message != "loaded source" {
		t.Fatalf("copy shared source warnings: %v", got)
	}
	got := dst.MCPCompatibilityWarnings()
	got[0].Message = "mutated caller"
	if dst.MCPCompatibilityWarnings()[0].Message != "loaded source" {
		t.Fatal("getter exposed mutable warnings")
	}
	dst.CopyMCPCompatibilityWarningsFrom(nil)
	if len(dst.MCPCompatibilityWarnings()) != 0 {
		t.Fatal("nil source retained stale warnings")
	}
	dst.CopyMCPCompatibilityWarningsFrom(src)
	dst.CopyMCPCompatibilityWarningsFrom(&Config{})
	if len(dst.MCPCompatibilityWarnings()) != 0 {
		t.Fatal("empty source retained stale warnings")
	}
}

func TestResolveRuntimeMCPYAMLIntent(t *testing.T) {
	for _, tc := range []struct {
		name, section  string
		unset, enabled bool
	}{
		{name: "omitted", unset: true},
		{name: "empty section", section: "{}", unset: true},
		{name: "null section", section: "null", unset: true},
		{name: "null enabled", section: "{enabled: null}", unset: true},
		{name: "blank enabled", section: "{enabled: }", unset: true},
		{name: "false", section: "{enabled: false}", unset: true},
		{name: "false empty action", section: `{enabled: false, action: ""}`, unset: true},
		{name: "false null action", section: "{enabled: false, action: null}", unset: true},
		{name: "false warn", section: "{enabled: false, action: warn}"},
		{name: "false block", section: "{enabled: false, action: block}"},
		{name: "true", section: "{enabled: true}", enabled: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := "mode: " + ModeBalanced + "\n"
			if tc.section != "" {
				for _, section := range []string{"mcp_input_scanning", "mcp_tool_scanning", "mcp_tool_policy"} {
					value := tc.section
					if tc.enabled && section == "mcp_tool_policy" {
						value = "{enabled: true, rules: [{name: deny, tool_pattern: '^denied$'}]}"
					}
					body += section + ": " + value + "\n"
				}
			}
			cfg, err := LoadBytes([]byte(body))
			if err != nil {
				t.Fatal(err)
			}
			rawHash, loadedHash := cfg.Hash(), cfg.CanonicalPolicyHash()
			if rawHash != fmt.Sprintf("%x", sha256.Sum256([]byte(body))) {
				t.Fatal("raw hash no longer describes original YAML bytes")
			}
			for _, mode := range []RuntimeMode{RuntimeForward, RuntimeForwardWithMCPListener, RuntimeMCPProxy, RuntimeMCPScan} {
				t.Run(fmt.Sprint(mode), func(t *testing.T) {
					opts := RuntimeResolveOpts{Mode: mode, DefaultToolPolicyRules: func() []ToolPolicyRule {
						return []ToolPolicyRule{{Name: "deny", ToolPattern: "^denied$", Action: ActionBlock}}
					}}
					resolved, info := cfg.Clone().ResolveRuntime(opts)
					mcp := mode == RuntimeMCPProxy || mode == RuntimeForwardWithMCPListener
					wantInput := tc.enabled || tc.unset && mcp
					wantTool := tc.enabled || tc.unset && mode != RuntimeForward
					if resolved.MCPInputScanning.Enabled != wantInput || resolved.MCPToolScanning.Enabled != wantTool || resolved.MCPToolPolicy.Enabled != wantInput {
						t.Fatalf("enabled input/tool/policy = %t/%t/%t, want %t/%t/%t", resolved.MCPInputScanning.Enabled, resolved.MCPToolScanning.Enabled, resolved.MCPToolPolicy.Enabled, wantInput, wantTool, wantInput)
					}
					if info.MCPInputScanningAutoEnabled != (tc.unset && mcp) || info.MCPToolScanningAutoEnabled != (tc.unset && mode != RuntimeForward) || info.MCPToolPolicyAutoEnabled != (tc.unset && mcp) {
						t.Fatalf("unexpected auto-enable decisions: %+v", info)
					}
					if tc.unset && mcp && (resolved.MCPInputScanning.Action != ActionBlock || len(resolved.MCPToolPolicy.Rules) != 1) {
						t.Fatal("omission lost input block or default policy rules")
					}
					if !tc.unset {
						wantAction := ActionWarn
						if strings.Contains(tc.section, ActionBlock) {
							wantAction = ActionBlock
						}
						if resolved.MCPInputScanning.Action != wantAction || resolved.MCPToolScanning.Action != wantAction || resolved.MCPToolPolicy.Action != wantAction {
							t.Fatal("explicit configuration lost its action")
						}
					}
					again, againInfo := resolved.ResolveRuntime(opts)
					if again.CanonicalPolicyHash() != resolved.CanonicalPolicyHash() || againInfo.MCPInputScanningAutoEnabled || againInfo.MCPToolScanningAutoEnabled || againInfo.MCPToolPolicyAutoEnabled {
						t.Fatal("resolution is not idempotent")
					}
					if cfg.Hash() != rawHash || resolved.Hash() != rawHash || cfg.CanonicalPolicyHash() != loadedHash {
						t.Fatal("resolution changed original identity")
					}
				})
			}
		})
	}
}

func TestMCPExplicitDisableSharedLoadersAndIdentity(t *testing.T) {
	body := []byte("mcp_input_scanning: &off {enabled: false, action: warn}\nmcp_tool_scanning: {<<: *off}\nmcp_tool_policy: *off\n")
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	explicit, err := LoadBytes([]byte(strings.ReplaceAll(string(body), "action: warn", "action: block")))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		load func() (*Config, error)
	}{
		{"file", func() (*Config, error) { return Load(path) }},
		{"bytes", func() (*Config, error) { return LoadBytes(body) }},
		{"rules", func() (*Config, error) { return LoadForRules(path) }},
		{"inspection", func() (*Config, error) { return LoadForInspection(path) }},
		{"bundle", func() (*Config, error) { return LoadPolicyBundleBytes(body) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := tc.load()
			if err != nil {
				t.Fatal(err)
			}
			resolved, _ := cfg.Clone().ResolveRuntime(RuntimeResolveOpts{Mode: RuntimeMCPProxy})
			assertMCPDisabled(t, resolved)
			if cfg.Hash() == explicit.Hash() || cfg.Clone().CanonicalPolicyHash() != cfg.CanonicalPolicyHash() {
				t.Fatal("normalization must preserve raw identity and clone canonical identity")
			}
			// Bundle preservation must carry the normalized state, rather than infer
			// intent from the new bundle's unrelated raw bytes.
			bundle, err := LoadPolicyBundleBytes([]byte("mode: balanced\n"))
			if err != nil {
				t.Fatal(err)
			}
			if err := PreserveConductorBundleLocalRuntimeState(bundle, resolved, "mode: balanced\n"); err != nil {
				t.Fatal(err)
			}
			preserved, _ := bundle.ResolveRuntime(RuntimeResolveOpts{Mode: RuntimeForwardWithMCPListener})
			assertMCPDisabled(t, preserved)
			if !reflect.DeepEqual(preserved.MCPInputScanning, resolved.MCPInputScanning) {
				t.Fatal("input options changed during preservation")
			}
		})
	}
	implicit, err := LoadBytes(body)
	if err != nil {
		t.Fatal(err)
	}
	if implicit.CanonicalPolicyHash() == explicit.CanonicalPolicyHash() {
		t.Fatal("different actions have the same canonical identity")
	}
	omitted, err := LoadBytes([]byte("mode: balanced\n"))
	if err != nil {
		t.Fatal(err)
	}
	on, _ := omitted.ResolveRuntime(RuntimeResolveOpts{Mode: RuntimeMCPProxy})
	off, _ := explicit.ResolveRuntime(RuntimeResolveOpts{Mode: RuntimeMCPProxy})
	if on.CanonicalPolicyHash() == off.CanonicalPolicyHash() {
		t.Fatal("effective enabled and disabled policy identities collided")
	}
}

func assertMCPDisabled(t *testing.T, cfg *Config) {
	t.Helper()
	if cfg.MCPInputScanning.Enabled || cfg.MCPToolScanning.Enabled || cfg.MCPToolPolicy.Enabled {
		t.Fatal("explicitly disabled MCP section was enabled")
	}
	if cfg.MCPInputScanning.Action != ActionWarn || cfg.MCPToolScanning.Action != ActionWarn || cfg.MCPToolPolicy.Action != ActionWarn {
		t.Fatal("disabled action default was not retained")
	}
}

func TestMCPYAMLValidationPreserved(t *testing.T) {
	for _, section := range []string{"mcp_input_scanning", "mcp_tool_scanning", "mcp_tool_policy"} {
		t.Run(section, func(t *testing.T) {
			rules := ""
			if section == "mcp_tool_policy" {
				rules = ", rules: [{name: deny, tool_pattern: '^denied$'}]"
			}
			if _, err := LoadBytes([]byte(section + ": {enabled: true, action: invalid" + rules + "}\n")); err == nil || !strings.Contains(err.Error(), "action") {
				t.Fatalf("invalid action error = %v", err)
			}
		})
	}
	if _, err := LoadBytes([]byte("mcp_tool_policy: {enabled: true}\n")); err == nil || !strings.Contains(err.Error(), "has no rules") {
		t.Fatalf("missing rules error = %v", err)
	}
}

func TestMCPExplicitDisableFileReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reload.yaml")
	r := NewReloader(path)
	defer r.Close()
	for _, tc := range []struct {
		name, body string
		disabled   bool
	}{
		{"initial", disabledMCPSections, true},
		{"unchanged", disabledMCPSections, true},
		{"unrelated", disabledMCPSections + "logging: {format: json}\n", true},
		{"removed", "mode: balanced\n", false},
		{"restored", disabledMCPSections, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			r.tryReload(ReloadTriggerFile)
			event := <-r.Reloads()
			if event.Err != nil {
				t.Fatal(event.Err)
			}
			<-r.Changes()
			resolved, _ := event.Config.ResolveRuntime(RuntimeResolveOpts{Mode: RuntimeMCPProxy})
			if tc.disabled {
				assertMCPDisabled(t, resolved)
			} else if !resolved.MCPInputScanning.Enabled || !resolved.MCPToolScanning.Enabled || !resolved.MCPToolPolicy.Enabled {
				t.Fatal("removing opt-out did not restore runtime defaults")
			}
		})
	}
}

func TestMCPExplicitDisableDoesNotDisableSiblings(t *testing.T) {
	for _, section := range []string{"mcp_input_scanning", "mcp_tool_scanning", "mcp_tool_policy"} {
		t.Run(section, func(t *testing.T) {
			cfg, err := LoadBytes([]byte(section + ": {enabled: false, action: warn}\n"))
			if err != nil {
				t.Fatal(err)
			}
			resolved, _ := cfg.ResolveRuntime(RuntimeResolveOpts{Mode: RuntimeMCPProxy})
			for name, enabled := range map[string]bool{"mcp_input_scanning": resolved.MCPInputScanning.Enabled, "mcp_tool_scanning": resolved.MCPToolScanning.Enabled, "mcp_tool_policy": resolved.MCPToolPolicy.Enabled} {
				if enabled != (name != section) {
					t.Fatalf("%s enabled=%t after disabling %s", name, enabled, section)
				}
			}
		})
	}
	cfg, err := LoadBytes([]byte("mcp_input_scanning: {enabled: false, action: warn, response_timeout_seconds: 10}\n"))
	if err != nil {
		t.Fatal(err)
	}
	resolved, _ := cfg.ResolveRuntime(RuntimeResolveOpts{Mode: RuntimeMCPProxy})
	if resolved.MCPInputScanning.Enabled || resolved.MCPInputScanning.ResponseTimeoutSeconds != 10 {
		t.Fatal("disabled scanning changed the independent response timeout")
	}
}

func TestMCPCompatibilityWarnings(t *testing.T) {
	for _, tc := range []struct {
		name, section string
		want          bool
	}{
		{name: "omitted"},
		{name: "null", section: "null"},
		{name: "null enabled", section: "{enabled: null}"},
		{name: "false", section: "{enabled: false}", want: true},
		{name: "empty action", section: `{enabled: false, action: ""}`, want: true},
		{name: "null action", section: "{enabled: false, action: null}", want: true},
		{name: "merged false", section: "{<<: {enabled: false}}", want: true},
		{name: "disabled", section: "{enabled: false, action: warn}"},
		{name: "enabled", section: "{enabled: true}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var body string
			for _, section := range []string{"mcp_input_scanning", "mcp_tool_scanning", "mcp_tool_policy"} {
				if tc.section != "" {
					value := tc.section
					if tc.name == "enabled" && section == "mcp_tool_policy" {
						value = "{enabled: true, rules: [{name: deny, tool_pattern: '^denied$'}]}"
					}
					body += section + ": " + value + "\n"
				}
			}
			path := filepath.Join(t.TempDir(), "legacy.yaml")
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(path)
			if err != nil {
				t.Fatal(err)
			}
			warnings := cfg.MCPCompatibilityWarnings()
			want := 0
			if tc.want {
				want = 3
			}
			if len(warnings) != want {
				t.Fatalf("warnings = %+v, want %d", warnings, want)
			}
			for _, warning := range warnings {
				for _, text := range []string{path, warning.Field, `"action: warn"`, "retaining runtime defaults"} {
					if !strings.Contains(warning.Message, text) {
						t.Fatalf("warning lacks %q: %s", text, warning.Message)
					}
				}
			}
			if len(warnings) > 0 {
				warnings[0].Message = "changed"
				if cfg.MCPCompatibilityWarnings()[0].Message == "changed" {
					t.Fatal("caller mutated stored warning")
				}
			}
			validated, err := cfg.ValidateWithWarnings()
			if err != nil {
				t.Fatal(err)
			}
			found := 0
			for _, warning := range validated {
				if strings.Contains(warning.Message, "ambiguous") {
					found++
				}
			}
			if found != want {
				t.Fatalf("validation returned %d compatibility warnings, want %d", found, want)
			}
		})
	}
}

func TestMCPCompatibilityWarningsAliases(t *testing.T) {
	cfg, err := LoadBytes([]byte("mcp_input_scanning: &off {enabled: false}\nmcp_tool_scanning: *off\nmcp_tool_policy: {<<: *off}\n"))
	if err != nil {
		t.Fatal(err)
	}
	warnings := cfg.MCPCompatibilityWarnings()
	if len(warnings) != 3 {
		t.Fatalf("aliased ambiguous sections: warnings = %+v, want 3", warnings)
	}
	for i, field := range []string{"mcp_input_scanning", "mcp_tool_scanning", "mcp_tool_policy"} {
		if warnings[i].Field != field {
			t.Fatalf("warning %d names %q, want %q", i, warnings[i].Field, field)
		}
	}
}

// TestMCPCompatibilityRemedyOnGeneratedYAML applies the printed remedy to the
// four-space shape an older generator wrote (an explicit empty action line):
// adding a second action key cannot load, replacing the line disables the
// section, and the warning says which one to do.
func TestMCPCompatibilityRemedyOnGeneratedYAML(t *testing.T) {
	legacy := "mode: " + ModeBalanced + "\n" +
		"mcp_input_scanning:\n    enabled: false\n    action: \"\"\n" +
		"mcp_tool_scanning:\n    enabled: false\n    action: \"\"\n" +
		"mcp_tool_policy:\n    enabled: false\n    action: \"\"\n    rules: []\n"
	cfg, err := LoadBytes([]byte(legacy))
	if err != nil {
		t.Fatal(err)
	}
	warnings := cfg.MCPCompatibilityWarnings()
	if len(warnings) != 3 {
		t.Fatalf("warnings = %+v, want 3", warnings)
	}
	for _, warning := range warnings {
		if !strings.Contains(warning.Message, "replacing any existing action line") {
			t.Fatalf("remedy does not say to replace the action line: %s", warning.Message)
		}
	}
	inserted := strings.ReplaceAll(legacy, "    enabled: false\n", "    enabled: false\n    action: warn\n")
	if _, err := LoadBytes([]byte(inserted)); err == nil || !strings.Contains(err.Error(), "already defined") {
		t.Fatalf("inserting a second action key: err = %v, want duplicate-key error", err)
	}
	replaced := strings.ReplaceAll(legacy, "action: \"\"", "action: warn")
	fixed, err := LoadBytes([]byte(replaced))
	if err != nil {
		t.Fatal(err)
	}
	if len(fixed.MCPCompatibilityWarnings()) != 0 {
		t.Fatalf("replaced remedy still warns: %+v", fixed.MCPCompatibilityWarnings())
	}
	resolved, _ := fixed.ResolveRuntime(RuntimeResolveOpts{Mode: RuntimeMCPProxy})
	if resolved.MCPInputScanning.Enabled || resolved.MCPToolScanning.Enabled || resolved.MCPToolPolicy.Enabled {
		t.Fatal("replacing the action line did not disable the sections")
	}
}

// TestMCPActionWithoutEnabledKeepsSectionOn covers a section that names an
// action (or rules) and leaves `enabled` out or blank. Only an explicit
// `enabled: false` may turn it off.
func TestMCPActionWithoutEnabledKeepsSectionOn(t *testing.T) {
	builtIn := func() []ToolPolicyRule {
		return []ToolPolicyRule{{Name: "built-in", ToolPattern: "^denied$"}}
	}
	for _, enabled := range []string{"", "enabled: null, ", "enabled: , ", "enabled: false, ", "enabled: true, "} {
		for _, action := range []string{ActionWarn, ActionBlock} {
			t.Run(enabled+action, func(t *testing.T) {
				rules := ""
				if strings.Contains(enabled, "true") { // explicit true needs its own rules
					rules = ", rules: [{name: own, tool_pattern: '^denied$'}]"
				}
				section := "{" + enabled + "action: " + action
				cfg, err := LoadBytes([]byte("mcp_input_scanning: " + section + "}\nmcp_tool_scanning: " + section + "}\nmcp_tool_policy: " + section + rules + "}\n"))
				if err != nil {
					t.Fatal(err)
				}
				want := !strings.Contains(enabled, "false")
				for _, mode := range []RuntimeMode{RuntimeMCPProxy, RuntimeForwardWithMCPListener} {
					got, _ := cfg.ResolveRuntime(RuntimeResolveOpts{Mode: mode, DefaultToolPolicyRules: builtIn})
					if got.MCPInputScanning.Enabled != want || got.MCPToolScanning.Enabled != want || got.MCPToolPolicy.Enabled != want {
						t.Fatalf("mode %v: input/tool/policy = %t/%t/%t, want all %t", mode, got.MCPInputScanning.Enabled, got.MCPToolScanning.Enabled, got.MCPToolPolicy.Enabled, want)
					}
					if got.MCPInputScanning.Action != action || got.MCPToolScanning.Action != action || got.MCPToolPolicy.Action != action {
						t.Fatalf("mode %v lost the configured action %q", mode, action)
					}
					if want && len(got.MCPToolPolicy.Rules) != 1 {
						t.Fatalf("mode %v: policy is on with %d rules", mode, len(got.MCPToolPolicy.Rules))
					}
					again, _ := got.ResolveRuntime(RuntimeResolveOpts{Mode: mode, DefaultToolPolicyRules: builtIn})
					if again.CanonicalPolicyHash() != got.CanonicalPolicyHash() {
						t.Fatal("resolution is not idempotent")
					}
				}
				scan, _ := cfg.ResolveRuntime(RuntimeResolveOpts{Mode: RuntimeMCPScan})
				if scan.MCPToolScanning.Enabled != want {
					t.Fatalf("scan mode tool scanning = %t, want %t", scan.MCPToolScanning.Enabled, want)
				}
			})
		}
	}
}

func TestMCPActionWithoutEnabledDriftDetection(t *testing.T) {
	for _, tc := range []struct {
		section string
		want    bool
	}{
		{"{action: warn}", true}, // same as leaving the section out
		{"{action: warn, detect_drift: null}", true},
		{"{action: warn, detect_drift: false}", false},
		{"{action: warn, detect_drift: true}", true},
		{"{enabled: true, action: warn}", false}, // documented field default
	} {
		cfg, err := LoadBytes([]byte("mcp_tool_scanning: " + tc.section + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		got, _ := cfg.ResolveRuntime(RuntimeResolveOpts{Mode: RuntimeMCPProxy})
		if !got.MCPToolScanning.Enabled || got.MCPToolScanning.DetectDrift != tc.want {
			t.Errorf("%s: enabled=%t drift=%t, want true/%t", tc.section, got.MCPToolScanning.Enabled, got.MCPToolScanning.DetectDrift, tc.want)
		}
	}
}

func TestMCPToolPolicyRulesWithoutEnabled(t *testing.T) {
	const rules = "rules: [{name: deny, tool_pattern: '^denied$', action: block}]"
	for section, want := range map[string]bool{
		"{" + rules + "}":                 true,
		"{enabled: null, " + rules + "}":  true,
		"{action: block, " + rules + "}":  true,
		"{enabled: false, " + rules + "}": false,
	} {
		cfg, err := LoadBytes([]byte("mcp_tool_policy: " + section + "\nagents: {worker: {mcp_tool_policy: " + section + "}}\n"))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.MCPToolPolicy.Enabled != want {
			t.Errorf("%s: enabled = %t, want %t", section, cfg.MCPToolPolicy.Enabled, want)
		}
		if profile, ok := cfg.Agents["worker"]; ok && profile.MCPToolPolicy.Enabled != want {
			t.Errorf("%s: agent profile enabled = %t, want %t", section, profile.MCPToolPolicy.Enabled, want)
		}
	}
	// Rules that now apply are validated, so a broken one cannot pass unseen.
	if _, err := LoadBytes([]byte("mcp_tool_policy: {rules: [{name: deny, tool_pattern: '('}]}\n")); err == nil {
		t.Error("an invalid rule loaded without an error")
	}
}

func TestMCPToolPolicyActionOnlyIdentity(t *testing.T) {
	load := func(section string) *Config {
		t.Helper()
		cfg, err := LoadBytes([]byte("mcp_tool_policy: " + section + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	on, off := load("{action: block}"), load("{enabled: false, action: block}")
	if on.CanonicalPolicyHash() == off.CanonicalPolicyHash() {
		t.Error("an omitted enabled and an explicit false share a policy hash")
	}
	data, err := yaml.Marshal(on)
	if err != nil {
		t.Fatal(err)
	}
	again, err := LoadBytes(data)
	if err != nil {
		t.Fatal(err)
	}
	if !again.MCPToolPolicy.BuiltInRules {
		t.Error("writing the config back out turned the policy off")
	}
	for _, section := range []string{"{action: redirect}", "{action: defer}", "{action: nope}", "{action: warn, on_incomplete_check: nope}"} {
		if _, err := LoadBytes([]byte("mcp_tool_policy: " + section + "\n")); err == nil {
			t.Errorf("%s loaded without an error", section)
		}
	}
}

func TestMCPActionWithoutEnabledFileReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reload.yaml")
	r := NewReloader(path)
	defer r.Close()
	const on = "mcp_input_scanning: {action: warn}\nmcp_tool_scanning: {action: warn}\nmcp_tool_policy: {action: warn}\n"
	for _, tc := range []struct {
		body string
		want bool
	}{{on, true}, {on, true}, {on + "logging: {format: json}\n", true}, {disabledMCPSections, false}, {on, true}} {
		if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
			t.Fatal(err)
		}
		r.tryReload(ReloadTriggerFile)
		event := <-r.Reloads()
		if event.Err != nil {
			t.Fatal(event.Err)
		}
		<-r.Changes()
		got, _ := event.Config.ResolveRuntime(RuntimeResolveOpts{Mode: RuntimeMCPProxy})
		if got.MCPInputScanning.Enabled != tc.want || got.MCPToolScanning.Enabled != tc.want || got.MCPToolPolicy.Enabled != tc.want {
			t.Fatalf("after loading %q: input/tool/policy = %t/%t/%t, want all %t", tc.body, got.MCPInputScanning.Enabled, got.MCPToolScanning.Enabled, got.MCPToolPolicy.Enabled, tc.want)
		}
	}
}

func TestMCPProfileActionOnlyPolicyValidated(t *testing.T) {
	_, err := LoadBytes([]byte("agents: {worker: {mcp_tool_policy: {action: redirect}}}"))
	if err == nil || !strings.Contains(err.Error(), "agents.worker") {
		t.Fatalf("err = %v, want the agent's unsupported action refused", err)
	}
}

func TestMCPProfileOmittedEnabledWithScalarNames(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pipelock.yaml")
	if err := os.WriteFile(path, []byte(`agents:
  123:
    mcp_tool_policy: &rules
      rules: [{name: example, tool_pattern: '^example$', action: block}]
  true:
    mcp_tool_policy: *rules
  worker:
    mcp_tool_policy: *rules
  disabled:
    mcp_tool_policy:
      <<: *rules
      enabled: false
`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadForAuditLookup(path)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"123": true, "true": true, "worker": true, "disabled": false} {
		profile, ok := cfg.Agents[name]
		if !ok || profile.MCPToolPolicy == nil || profile.MCPToolPolicy.Enabled != want {
			t.Errorf("agent %q: missing policy or enabled does not match %t", name, want)
		}
	}
}

func TestMCPProfileOmittedEnabledValidatesActiveRules(t *testing.T) {
	for _, tc := range []struct {
		name    string
		policy  string
		wantErr string
	}{
		{"valid", "rules: [{name: example, tool_pattern: '^example$'}]", ""},
		{"tool pattern", "rules: [{name: example, tool_pattern: '('}]", "invalid tool_pattern"},
		{"argument pattern", "rules: [{name: example, tool_pattern: '^example$', arg_pattern: '('}]", "invalid arg_pattern"},
		{"argument key", "rules: [{name: example, tool_pattern: '^example$', arg_pattern: '.', arg_key: '('}]", "invalid arg_key"},
		{"incomplete action", "on_incomplete_check: invalid, rules: [{name: example, tool_pattern: '^example$'}]", "invalid mcp_tool_policy on_incomplete_check"},
		{"explicitly disabled", "enabled: false, rules: [{name: example, tool_pattern: '('}]", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			yaml := "agents: {worker: {mcp_tool_policy: {" + tc.policy + "}}}"
			path := filepath.Join(t.TempDir(), "pipelock.yaml")
			if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := LoadForAuditLookup(path)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				if tc.name == "valid" && cfg.Agents["worker"].MCPToolPolicy.Action != ActionWarn {
					t.Fatal("newly enabled profile policy did not get the default warn action")
				}
			} else if err == nil || !strings.Contains(err.Error(), "agents.worker") || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want agent policy error mentioning %q", err, tc.wantErr)
			}
		})
	}
}

func TestEnabledAgentToolPolicyActionDefaultsToWarn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pipelock.yaml")
	if err := os.WriteFile(path, []byte(`mode: balanced
agents:
  reviewer:
    mcp_tool_policy:
      enabled: true
      rules:
        - name: shell
          tool_pattern: "^bash$"
`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadForAuditLookup(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Agents["reviewer"].MCPToolPolicy.Action; got != ActionWarn {
		t.Fatalf("action = %q, want %q", got, ActionWarn)
	}
}

func TestLoadPolicyBundleAcceptsEnabledEmptyAgentToolPolicy(t *testing.T) {
	if _, err := LoadPolicyBundleBytes([]byte("agents: {worker: {mcp_tool_policy: {enabled: true}}}")); err != nil {
		t.Fatalf("LoadPolicyBundleBytes rejected agent profile policy that main accepts: %v", err)
	}
}
