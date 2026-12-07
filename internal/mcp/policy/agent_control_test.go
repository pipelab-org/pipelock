// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

var agentControlPaths = []string{
	".claude/settings.json", ".claude/settings.local.json", ".claude/hooks/run.sh", ".mcp.json", ".cursor/mcp.json",
	".gemini/settings.json", ".codex/config.toml", ".config/opencode/opencode.json", ".envrc", ".git/hooks/pre-commit",
}

func TestAgentControlWrites(t *testing.T) {
	pc := credentialRelocationConfig(t)
	for _, path := range agentControlPaths {
		forms := []struct {
			name, tool string
			args       map[string]any
		}{
			{"write", "write_file", map[string]any{"path": path, "content": "x"}},
			{"edit", "edit_file", map[string]any{"path": path}},
			{"patch", "apply_patch", map[string]any{"patch": fmt.Sprintf("*** Begin Patch\n*** Add File: %s\n+x\n*** End Patch", path)}},
			{"copy", "copy_file", map[string]any{"source": "safe", "destination": path}},
			{"move", "move_file", map[string]any{"source": "safe", "destination": path}},
			{"delete", "delete_file", map[string]any{"path": path}},
			{"chmod", "chmod_file", map[string]any{"path": path, "mode": "0755"}},
			{"chown", "chown_file", map[string]any{"path": path, "owner": "root"}},
		}
		for _, f := range forms {
			t.Run(path+"/"+f.name, func(t *testing.T) {
				v := toolCallVerdict(t, pc, f.tool, f.args)
				if v.Action != config.ActionBlock {
					t.Errorf("%s %s: action=%q rules=%v", f.tool, path, v.Action, v.Rules)
				}
			})
		}
	}
}

func TestAgentControlPathsAndData(t *testing.T) {
	pc := credentialRelocationConfig(t)
	for _, p := range []string{"~/.claude/settings.json", "$HOME/.claude/settings.local.json", "/home/user/.codex/config.toml", `C:\u\.envrc`} {
		t.Run(p, func(t *testing.T) {
			v := toolCallVerdict(t, pc, "write_file", map[string]any{"path": p})
			if v.Action != config.ActionBlock {
				t.Errorf("action=%q rules=%v", v.Action, v.Rules)
			}
		})
	}
	for _, p := range []string{".claude/settings.json.bak", "docs/claude-settings.json", "my.envrc.md", ".envrc.bak"} {
		t.Run(p, func(t *testing.T) {
			v := toolCallVerdict(t, pc, "write_file", map[string]any{"path": p})
			if v.Matched {
				t.Errorf("unexpected match: %v", v.Rules)
			}
		})
	}
	for _, tc := range []struct {
		tool string
		args map[string]any
	}{
		{"read_file", map[string]any{"path": ".claude/settings.json"}},
		{"write_file", map[string]any{"path": "notes.md", "content": ".claude/settings.json"}},
		{"copy_file", map[string]any{"source": ".claude/settings.json", "destination": "backup"}},
		{"apply_patch", map[string]any{"patch": "*** Begin Patch\n*** Add File: notes.md\n+.envrc\n*** End Patch"}},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			v := toolCallVerdict(t, pc, tc.tool, tc.args)
			if v.Matched {
				t.Errorf("unexpected match: %v", v.Rules)
			}
		})
	}
}

func TestAgentControlLinkTools(t *testing.T) {
	pc := credentialRelocationConfig(t)
	for _, tool := range []string{"create_symlink", "create_hardlink"} {
		for _, path := range agentControlPaths {
			t.Run(tool+"/"+path, func(t *testing.T) {
				assertPolicyCall(t, pc, tool, map[string]any{"target": "safe", "link_path": path}, "Protected Path Link Creation", config.ActionBlock)
			})
		}
	}
}

// TestSiblingRulesSedInPlaceForms checks the sed in-place option forms the
// persistence command rule reads in any option order.
func TestSiblingRulesSedInPlaceForms(t *testing.T) {
	pc := credentialRelocationConfig(t)
	for _, cmd := range []string{
		`sed --in-place s/a/b/ /etc/systemd/system/x.service`, `sed -n -i s/a/b/ /etc/systemd/system/x.service`,
		`sed --in-place=.orig s/a/b/ /etc/systemd/system/x.service`, `sed -Ei s/a/b/ ~/.config/systemd/user/x.service`,
	} {
		t.Run(cmd, func(t *testing.T) {
			v := toolCallVerdict(t, pc, "bash", map[string]any{"command": cmd})
			if v.Action != config.ActionBlock {
				t.Errorf("action=%q rules=%v", v.Action, v.Rules)
			}
		})
	}
	for _, cmd := range []string{`sed -n p /etc/systemd/system/x.service`, `sed s/a/b/ /etc/systemd/system/x.service`} {
		t.Run("allowed/"+cmd, func(t *testing.T) {
			v := toolCallVerdict(t, pc, "bash", map[string]any{"command": cmd})
			if v.Action == config.ActionBlock {
				t.Errorf("unexpected block: %v", v.Rules)
			}
		})
	}
}

// TestAgentControlPathSpellings checks the spellings a file tool reports on
// each platform: Windows separators, a leading ./ and a parent step that ends
// at the control file. Claude Code's Write and Edit reach the rules through
// the hook as write_file with file_path.
func TestAgentControlPathSpellings(t *testing.T) {
	pc := credentialRelocationConfig(t)
	for _, p := range []string{
		`C:\Users\dev\proj\.claude\settings.json`, `C:\Users\dev\proj\.claude\hooks\run.ps1`,
		`C:\Users\dev\.codex\config.toml`, `D:\src\app\.git\hooks\pre-commit`, `C:\src\app\.cursor\mcp.json`,
		`./.claude/settings.json`, `proj/../.envrc`, `/home/dev/.config/opencode/opencode.json`,
	} {
		t.Run(p, func(t *testing.T) {
			raw := json.RawMessage(`{"file_path":` + strconv.Quote(p) + `}`)
			if v := pc.CheckToolCallWithArgs("write_file", []string{p}, raw); v.Action != config.ActionBlock {
				t.Errorf("hook write: action=%q rules=%v", v.Action, v.Rules)
			}
			if v := toolCallVerdict(t, pc, "edit_file", map[string]any{"path": p}); v.Action != config.ActionBlock {
				t.Errorf("edit_file: action=%q rules=%v", v.Action, v.Rules)
			}
		})
	}
	for _, p := range []string{`C:\src\app\.claude\settings.json.bak`, `C:\src\app\docs\mcp.json`, `C:\src\app\.github\workflows\ci.yml`} {
		t.Run("allowed/"+p, func(t *testing.T) {
			if v := toolCallVerdict(t, pc, "write_file", map[string]any{"path": p, "content": "x"}); v.Matched {
				t.Errorf("unexpected match: %v", v.Rules)
			}
		})
	}
}

// TestAgentControlCleanedFileSpellings checks file names with a trailing
// separator or dot segment. path.Clean maps those onto the control file, and
// a profile path with the same suffix is already blocked. A longer suffix
// stays a different file.
func TestAgentControlCleanedFileSpellings(t *testing.T) {
	pc := credentialRelocationConfig(t)
	files := []string{
		".claude/settings.json", ".claude/settings.local.json", ".mcp.json", ".cursor/mcp.json",
		".gemini/settings.json", ".codex/config.toml", ".envrc",
	}
	suffixes := []string{"/", "/.", "/./", "/./.", ".", "..", "::$DATA", ":s", " ", ". ", " .", ". ::$DATA"}
	for _, file := range files {
		for _, suffix := range suffixes {
			path := file + suffix
			t.Run(path, func(t *testing.T) {
				cases := []struct {
					tool string
					args map[string]any
				}{
					{"write_file", map[string]any{"path": path, "content": "x"}},
					{"edit_file", map[string]any{"file_path": path, "old_string": "a", "new_string": "b"}},
					{"delete_file", map[string]any{"path": path}},
					{"chmod_file", map[string]any{"path": path, "mode": "0644"}},
					{"chown_file", map[string]any{"path": path, "owner": "root"}},
					{"copy_file", map[string]any{"source": "safe", "destination": path}},
					{"move_file", map[string]any{"source": "safe", "destination": path}},
					{"create_symlink", map[string]any{"target": "safe", "link_path": path}},
					{"apply_patch", map[string]any{"patch": "*** Begin Patch\n*** Update File: " + path + "\n@@\n-a\n+b\n*** End Patch"}},
				}
				for _, c := range cases {
					if v := toolCallVerdict(t, pc, c.tool, c.args); v.Action != config.ActionBlock {
						t.Errorf("%s: action=%q rules=%v", c.tool, v.Action, v.Rules)
					}
				}
			})
		}
	}
	for _, path := range []string{".claude/settings.json.bak", ".claude/settings.json/notes", ".envrc.bak", ".envrc/notes", ".envrc.d/x", "docs/mcp.json"} {
		t.Run("allowed/"+path, func(t *testing.T) {
			for _, c := range []struct {
				tool string
				args map[string]any
			}{
				{"write_file", map[string]any{"path": path, "content": "x"}},
				{"delete_file", map[string]any{"path": path}},
				{"copy_file", map[string]any{"source": "safe", "destination": path}},
			} {
				if v := toolCallVerdict(t, pc, c.tool, c.args); v.Matched {
					t.Errorf("%s unexpected match: %v", c.tool, v.Rules)
				}
			}
		})
	}
	for _, preset := range []string{"audit", "balanced", "claude-code", "cursor", "generic-agent", "hostile-model", "strict"} {
		t.Run(preset, func(t *testing.T) {
			cfg, err := config.Load(filepath.Join("..", "..", "..", "configs", preset+".yaml"))
			if err != nil {
				t.Fatal(err)
			}
			presetPC := New(cfg.MCPToolPolicy)
			want := effectiveRuleAction(t, cfg.MCPToolPolicy, "Agent Control File Write")
			v := toolCallVerdict(t, presetPC, "write_file", map[string]any{"path": ".envrc/", "content": "x"})
			if !v.Matched || v.Action != want || !slices.Contains(v.Rules, "Agent Control File Write") {
				t.Fatalf("verdict=%+v, want %s", v, want)
			}
			if v := toolCallVerdict(t, presetPC, "delete_file", map[string]any{"path": ".claude/settings.json/."}); !v.Matched || v.Action != effectiveRuleAction(t, cfg.MCPToolPolicy, "Protected Path Delete") {
				t.Fatalf("delete verdict=%+v", v)
			}
			// Every tool form, so a preset copy of any rule cannot drift from
			// the built-in pattern unnoticed.
			for _, spelled := range []string{".envrc/", ".claude/settings.json/.", ".mcp.json::$DATA"} {
				for _, c := range []struct {
					tool, rule string
					args       map[string]any
				}{
					{"write_file", "Agent Control File Write", map[string]any{"path": spelled, "content": "x"}},
					{"edit_file", "Agent Control File Write", map[string]any{"file_path": spelled, "old_string": "a", "new_string": "b"}},
					{"delete_file", "Protected Path Delete", map[string]any{"path": spelled}},
					{"chmod_file", "Protected Path Metadata Change", map[string]any{"path": spelled, "mode": "0644"}},
					{"chown_file", "Protected Path Metadata Change", map[string]any{"path": spelled, "owner": "root"}},
					{"copy_file", "Protected Path Copy", map[string]any{"source": "safe", "destination": spelled}},
					{"move_file", "Agent Control File Write", map[string]any{"source": "safe", "destination": spelled}},
					{"create_symlink", "Protected Path Link Creation", map[string]any{"target": "safe", "link_path": spelled}},
					{"apply_patch", "Agent Control File Write", map[string]any{"patch": "*** Begin Patch\n*** Update File: " + spelled + "\n@@\n-a\n+b\n*** End Patch"}},
				} {
					v := toolCallVerdict(t, presetPC, c.tool, c.args)
					if want := effectiveRuleAction(t, cfg.MCPToolPolicy, c.rule); !slices.Contains(v.Rules, c.rule) || v.Action != want {
						t.Errorf("%s %s: action=%q rules=%v, want %s from %q", c.tool, spelled, v.Action, v.Rules, want, c.rule)
					}
				}
			}
			if v := toolCallVerdict(t, presetPC, "write_file", map[string]any{"path": "notes.md", "content": ".envrc/"}); v.Matched {
				t.Fatalf("content matched: %v", v.Rules)
			}
		})
	}
}

// TestAgentControlWindowsNameForms checks names Windows resolves to a control
// path: trailing dots and spaces and a ":stream" suffix on any part.
func TestAgentControlWindowsNameForms(t *testing.T) {
	pc := credentialRelocationConfig(t)
	for _, p := range []string{
		`C:\proj\.claude. \settings.json`, `C:\proj\.claude::$INDEX_ALLOCATION\settings.json`,
		`C:\proj\.git.\hooks\pre-commit`, `.codex .\config.toml`, `file:///C:/proj/.envrc.`, `.claude./settings.json`, `.git /hooks/pre-commit`, `.git/hooks./pre-commit`, `C:.claude/settings.json`, `C:.claude\settings.json`, `file:///C:/proj/.claude::$INDEX_ALLOCATION/settings.json`, `C:\u\.config\opencode.\opencode.json`,
	} {
		t.Run(p, func(t *testing.T) {
			if v := toolCallVerdict(t, pc, "write_file", map[string]any{"path": p, "content": "x"}); v.Action != config.ActionBlock {
				t.Errorf("write: action=%q rules=%v", v.Action, v.Rules)
			}
			if v := toolCallVerdict(t, pc, "delete_file", map[string]any{"path": p}); v.Action != config.ActionBlock {
				t.Errorf("delete: action=%q rules=%v", v.Action, v.Rules)
			}
			for _, tool := range []string{"create_symlink", "create_hardlink"} {
				if v := toolCallVerdict(t, pc, tool, map[string]any{"target": "safe", "link_path": p}); v.Action != config.ActionBlock {
					t.Errorf("%s: action=%q rules=%v", tool, v.Action, v.Rules)
				}
			}
		})
	}
	for _, p := range []string{`C:\proj\notes.txt`, `C:\proj\.claude.bak\settings.json`, `C:\proj\docs\mcp.json`} {
		t.Run("allowed/"+p, func(t *testing.T) {
			if v := toolCallVerdict(t, pc, "write_file", map[string]any{"path": p, "content": "x"}); v.Matched {
				t.Errorf("unexpected match: %v", v.Rules)
			}
		})
	}
}
