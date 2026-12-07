// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"encoding/json"
	"fmt"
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
