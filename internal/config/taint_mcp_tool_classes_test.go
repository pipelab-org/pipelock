// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTaintMCPToolClassPersist(t *testing.T) {
	cfg := Defaults()
	cfg.Taint.Enabled = true
	cfg.Taint.MCPToolClasses = map[string]string{"custom_operation": "persist"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("persist class rejected: %v", err)
	}
	weaker := cfg.Clone()
	weaker.Taint.MCPToolClasses["custom_operation"] = "read"
	for _, warning := range ValidateReload(cfg, weaker) {
		if warning.Field == "taint.mcp_tool_classes" {
			return
		}
	}
	t.Fatal("persist to read downgrade was not warned")
}

func TestValidateTaintMCPToolClasses(t *testing.T) {
	t.Parallel()

	t.Run("accepts_valid_classes_and_normalizes_case", func(t *testing.T) {
		t.Parallel()
		yamlData := []byte(`
mode: balanced
taint:
  mcp_tool_classes:
    custom_query: " READ "
    local_scratch: "Write"
    mcp__crm__post_customer_reply: "PUBLISH"
    run_migration: "exec"
`)
		path := filepath.Join(t.TempDir(), "pipelock.yaml")
		if err := os.WriteFile(path, yamlData, 0o600); err != nil {
			t.Fatalf("write temp config: %v", err)
		}
		cfg, err := Load(path)
		if err != nil {
			t.Fatalf("Load() unexpected error: %v", err)
		}
		if got := cfg.Taint.MCPToolClasses["custom_query"]; got != "read" {
			t.Errorf("normalized custom_query = %q, want read", got)
		}
		if got := cfg.Taint.MCPToolClasses["mcp__crm__post_customer_reply"]; got != "publish" {
			t.Errorf("normalized publish entry = %q, want publish", got)
		}
	})

	t.Run("rejects_invalid_keys_and_values", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name    string
			entries map[string]string
		}{
			{"empty_key", map[string]string{"": "publish"}},
			{"leading_space_key", map[string]string{" add_comment": "publish"}},
			{"trailing_space_key", map[string]string{"add_comment ": "publish"}},
			{"embedded_space_key", map[string]string{"add comment": "publish"}},
			{"control_char_key", map[string]string{"add\ncomment": "publish"}},
			{"invalid_class", map[string]string{"add_comment": "allow"}},
			{"unknown_class", map[string]string{"add_comment": "unknown"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				cfg := Defaults()
				cfg.Taint.MCPToolClasses = tc.entries
				if err := cfg.Validate(); err == nil {
					t.Fatalf("Validate() succeeded for %s (%v), want error", tc.name, tc.entries)
				}
			})
		}
	})
}

func TestTaintMCPToolClasses_CloneCanonicalAndReloadDowngrade(t *testing.T) {
	t.Parallel()

	// Clone isolates map mutations.
	base := Defaults()
	base.Taint.MCPToolClasses = map[string]string{"custom_publish": "publish"}
	cloned := base.Clone()
	cloned.Taint.MCPToolClasses["custom_publish"] = "read"
	if base.Taint.MCPToolClasses["custom_publish"] != "publish" {
		t.Fatal("Clone() aliased Taint.MCPToolClasses")
	}

	// Omitted vs empty map hash identically; adding a class changes policy hash.
	nilMap := Defaults()
	emptyMap := Defaults()
	emptyMap.Taint.MCPToolClasses = map[string]string{}
	if nilMap.CanonicalPolicyHash() != emptyMap.CanonicalPolicyHash() {
		t.Fatal("nil and empty Taint.MCPToolClasses produced different canonical hashes")
	}
	if nilMap.CanonicalPolicyHash() == base.CanonicalPolicyHash() {
		t.Fatal("non-empty Taint.MCPToolClasses did not change canonical policy hash")
	}

	// Reload downgrade guard: weakening, removing write/publish/exec, or adding
	// read/write overrides produces a security-downgrade warning; strictly
	// stricter updates produce none.
	oldCfg := Defaults()
	oldCfg.Taint.Enabled = true
	oldCfg.Taint.MCPToolClasses = map[string]string{
		"tool_a": "publish",
		"tool_b": "exec",
		"tool_c": "write",
		"tool_d": "read",
	}

	stricter := oldCfg.Clone()
	stricter.Taint.MCPToolClasses["tool_c"] = "publish"
	stricter.Taint.MCPToolClasses["tool_d"] = "write"
	stricter.Taint.MCPToolClasses["tool_e"] = "publish"
	stricter.Taint.MCPToolClasses["tool_f"] = "exec"
	for _, w := range ValidateReload(oldCfg, stricter) {
		if w.Field == "taint.mcp_tool_classes" {
			t.Fatalf("strictly stricter mcp_tool_classes update triggered downgrade warning: %+v", w)
		}
	}

	weaker := oldCfg.Clone()
	weaker.Taint.MCPToolClasses["tool_a"] = "write"  // lowered rank
	delete(weaker.Taint.MCPToolClasses, "tool_b")    // removed exec
	weaker.Taint.MCPToolClasses["tool_new"] = "read" // added read override
	found := false
	for _, w := range ValidateReload(oldCfg, weaker) {
		if w.Field == "taint.mcp_tool_classes" {
			found = true
			for _, want := range []string{"tool_a (publish->write)", "tool_b (removed exec)", "tool_new (added read)"} {
				if !strings.Contains(w.Message, want) {
					t.Errorf("warning %q missing %q", w.Message, want)
				}
			}
		}
	}
	if !found {
		t.Fatal("expected taint.mcp_tool_classes reload downgrade warning")
	}
}

func TestTaintMCPToolClassesReloadExactDeclaration(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, exact, previous, next string
		wantWarning                 bool
	}{
		{"claude alias", "mcp__vendor__custom_job", "exec", "publish", true},
		{"dotted alias", "vendor.custom_job", "persist", "publish", true},
		{"colon alias", "vendor:custom_job", "exec", "publish", true},
		{"same protection", "vendor.custom_job", "persist", "exec", false},
		{"stronger protection", "vendor.custom_job", "publish", "persist", false},
		{"unrelated dotted name", "first.vendor.custom_job", "exec", "publish", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := Defaults()
			old.Taint.Enabled = true
			old.Taint.MCPToolClasses = map[string]string{"custom_job": tc.previous}
			updated := old.Clone()
			updated.Taint.MCPToolClasses[tc.exact] = tc.next

			for _, warning := range ValidateReload(old, updated) {
				if warning.Field != "taint.mcp_tool_classes" {
					continue
				}
				detail := tc.exact + " (" + tc.previous + "->" + tc.next + ")"
				if !tc.wantWarning || !strings.Contains(warning.Message, detail) {
					t.Errorf("unexpected downgrade warning: %s", warning.Message)
				}
				return
			}
			if tc.wantWarning {
				t.Errorf("expected downgrade warning for %s", tc.exact)
			}
		})
	}
}

// TestTaintMCPToolClassesCanonicalHashIgnoresSpelling pins the canonical-view
// normalization: programmatic configs that skip ApplyDefaults must hash the
// same as their normalized spelling, and a real class change must not.
func TestTaintMCPToolClassesCanonicalHashIgnoresSpelling(t *testing.T) {
	t.Parallel()

	spelled := Defaults()
	spelled.Taint.MCPToolClasses = map[string]string{"custom_operation": " PERSIST "}
	normalized := Defaults()
	normalized.Taint.MCPToolClasses = map[string]string{"custom_operation": "persist"}
	if spelled.CanonicalPolicyHash() != normalized.CanonicalPolicyHash() {
		t.Fatal("equivalent mcp_tool_classes spellings produced different canonical hashes")
	}
	other := Defaults()
	other.Taint.MCPToolClasses = map[string]string{"custom_operation": "read"}
	if other.CanonicalPolicyHash() == normalized.CanonicalPolicyHash() {
		t.Fatal("different mcp_tool_classes value produced the same canonical hash")
	}
}

func TestTaintMCPToolClassesReloadWriteAdvisoryVsDowngrade(t *testing.T) {
	t.Parallel()
	oldCfg := Defaults()
	oldCfg.Taint.Enabled = true
	oldCfg.Taint.MCPToolClasses = map[string]string{
		"add_comment":       "write",
		"write_file":        "write",
		"custom_pinned":     "write",
		"custom_job":        "publish",
		"vendor:custom_job": "write",
		"deploy_prod":       "publish",
	}

	// Removing a write pin whose fallback is proven >= write (pinned publish,
	// built-in write, or an active publish operation pin) or adding a write pin
	// for an unclassified tool emits only an advisory warning so strict reloads
	// that tighten policy aren't blocked.
	writeTightened := oldCfg.Clone()
	delete(writeTightened.Taint.MCPToolClasses, "add_comment")
	delete(writeTightened.Taint.MCPToolClasses, "write_file")
	delete(writeTightened.Taint.MCPToolClasses, "vendor:custom_job")
	writeTightened.Taint.MCPToolClasses["custom_tool"] = "write"
	var sawAdvisory bool
	for _, w := range ValidateReload(oldCfg, writeTightened) {
		if w.Field != "taint.mcp_tool_classes" {
			continue
		}
		if w.Disposition != ReloadWarningDispositionAdvisory {
			t.Fatalf("tightening write-only pin change emitted non-advisory warning: %+v", w)
		}
		sawAdvisory = true
	}
	if !sawAdvisory {
		t.Fatal("expected advisory notice for tightening write pin changes")
	}

	// Adding a write pin for a tool with built-in publish classification must
	// emit a rejectable downgrade warning (blocked by strict reload).
	for _, tool := range []string{"add_comment", "create_issue", "github:add_issue_comment", "pull_request_review_write", "post_message", "upload_artifact"} {
		t.Run("add_write_downgrades_"+tool, func(t *testing.T) {
			fresh := Defaults()
			fresh.Taint.Enabled = true
			updated := fresh.Clone()
			updated.Taint.MCPToolClasses = map[string]string{tool: "write"}
			var sawRejectable bool
			for _, w := range ValidateReload(fresh, updated) {
				if w.Field == "taint.mcp_tool_classes" && w.Disposition == "" && strings.Contains(w.Message, tool+" (added write)") {
					sawRejectable = true
				}
			}
			if !sawRejectable {
				t.Fatalf("expected rejectable downgrade warning when adding %s: write", tool)
			}
		})
	}

	// Removing a write pin for an unclassified tool can weaken protection and
	// must emit a rejectable downgrade warning.
	unclassifiedRemoved := oldCfg.Clone()
	delete(unclassifiedRemoved.Taint.MCPToolClasses, "custom_pinned")
	var sawRemovedWriteRejectable bool
	for _, w := range ValidateReload(oldCfg, unclassifiedRemoved) {
		if w.Field == "taint.mcp_tool_classes" && w.Disposition == "" && strings.Contains(w.Message, "custom_pinned (removed write)") {
			sawRemovedWriteRejectable = true
		}
	}
	if !sawRemovedWriteRejectable {
		t.Fatal("expected rejectable downgrade warning when removing write pin on unclassified tool")
	}

	// Removing an exact write pin when a remaining operation pin is weaker
	// (e.g. write_file: read) must emit a rejectable downgrade warning rather
	// than falling through to built-in write-name heuristics.
	opDowngradeOld := Defaults()
	opDowngradeOld.Taint.Enabled = true
	opDowngradeOld.Taint.MCPToolClasses = map[string]string{
		"write_file":        "read",
		"vendor:write_file": "write",
	}
	opDowngradeUpdated := opDowngradeOld.Clone()
	delete(opDowngradeUpdated.Taint.MCPToolClasses, "vendor:write_file")
	var sawOpDowngradeRejectable bool
	for _, w := range ValidateReload(opDowngradeOld, opDowngradeUpdated) {
		if w.Field == "taint.mcp_tool_classes" && w.Disposition == "" && strings.Contains(w.Message, "vendor:write_file (removed write)") {
			sawOpDowngradeRejectable = true
		}
	}
	if !sawOpDowngradeRejectable {
		t.Fatal("expected rejectable downgrade warning when removing vendor:write_file exposes write_file: read")
	}

	// Removing a publish pin remains a rejectable downgrade warning.
	publishRemoved := oldCfg.Clone()
	delete(publishRemoved.Taint.MCPToolClasses, "deploy_prod")
	var sawRejectable bool
	for _, w := range ValidateReload(oldCfg, publishRemoved) {
		if w.Field == "taint.mcp_tool_classes" && w.Disposition == "" && strings.Contains(w.Message, "deploy_prod (removed publish)") {
			sawRejectable = true
		}
	}
	if !sawRejectable {
		t.Fatal("expected rejectable downgrade warning when removing publish pin")
	}
}
