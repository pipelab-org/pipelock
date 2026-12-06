// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestAgentControlWrites(t *testing.T) {
	pc := credentialRelocationConfig(t)
	paths := []string{".claude/settings.json", ".claude/settings.local.json", ".claude/hooks/run.sh", ".mcp.json", ".cursor/mcp.json", ".gemini/settings.json", ".codex/config.toml", ".config/opencode/opencode.json", ".envrc", ".git/hooks/pre-commit"}
	for _, path := range paths {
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
			{"redirect", "bash", map[string]any{"command": "echo x > " + path}},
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

func TestAgentControlBoundaries(t *testing.T) {
	pc := credentialRelocationConfig(t)
	for _, cmd := range []string{
		`echo x > ~/.claude/settings.json`, `echo x > $HOME/.codex/config.toml`, `echo x > /home/user/.mcp.json`,
		`echo x >| .envrc`, `echo x | tee -a '.claude/settings.json'`, `sed -i s/a/b/ .envrc`,
		`cp payload .claude/settings.json`, `mv payload .mcp.json`, `install payload .envrc`, `ln -sf payload .git/hooks/pre-commit`,
		`dd if=payload of=.envrc`, `sh -c 'echo x > .envrc'`, `env X=y sh -c 'echo x > .envrc'`,
		`git config --global core.hooksPath /tmp/hooks`, `git config --local core.hooksPath /tmp/hooks`,
		`git config core.hooksPath /dev/null`, `git -C repo config core.hooksPath hooks`, `git -c user.name=x config core.hooksPath hooks`,
		`git --git-dir=repo/.git config core.hooksPath hooks`, `git config --file .git/config core.hooksPath hooks`,
		`echo x > project/../.envrc`,
	} {
		t.Run(cmd, func(t *testing.T) {
			v := toolCallVerdict(t, pc, "bash", map[string]any{"command": cmd})
			if v.Action != config.ActionBlock {
				t.Errorf("action=%q rules=%v", v.Action, v.Rules)
			}
		})
	}
	for _, path := range []string{".claude/settings.json.bak", "docs/claude-settings.json", "my.envrc.md", ".envrc.bak"} {
		t.Run(path, func(t *testing.T) {
			v := toolCallVerdict(t, pc, "write_file", map[string]any{"path": path})
			if v.Matched {
				t.Errorf("unexpected match: %v", v.Rules)
			}
		})
	}
	for _, cmd := range []string{`cat .claude/settings.json`, `git config --global --get core.hooksPath`, `git -C repo config --get core.hooksPath`, `cat .envrc`, `cp .claude/settings.json backup`, `cp -v .claude/settings.json backup`, `dd if=input of=my.envrc`, `echo x > .claude/settings.json.bak`} {
		t.Run(cmd, func(t *testing.T) {
			v := toolCallVerdict(t, pc, "bash", map[string]any{"command": cmd})
			if v.Matched {
				t.Errorf("unexpected match: %v", v.Rules)
			}
		})
	}
}

func TestAgentControlShellForms(t *testing.T) {
	pc := credentialRelocationConfig(t)
	paths := []string{".claude/settings.json", ".claude/hooks/hook", ".mcp.json", ".cursor/mcp.json", ".gemini/settings.json", ".codex/config.toml", ".config/opencode/config.json", ".envrc", ".git/hooks/pre-commit"}
	for _, p := range paths {
		for _, pattern := range []string{"echo x > %s", "tee -a %s", "sed -i s/a/b/ %s", "cp payload %s", "mv payload %s", "install payload %s", "ln -s payload %s", "dd if=payload of=%s"} {
			cmd := fmt.Sprintf(pattern, p)
			t.Run(cmd, func(t *testing.T) {
				v := toolCallVerdict(t, pc, "bash", map[string]any{"command": cmd})
				if v.Action != config.ActionBlock {
					t.Errorf("action=%q rules=%v", v.Action, v.Rules)
				}
			})
		}
	}
}

func TestAgentControlPathsAndData(t *testing.T) {
	pc := credentialRelocationConfig(t)
	for _, p := range []string{"~/.claude/settings.json", "$HOME/.claude/settings.local.json", "/home/user/.codex/config.toml", "project/../.envrc"} {
		t.Run(p, func(t *testing.T) {
			v := toolCallVerdict(t, pc, "write_file", map[string]any{"path": p})
			if v.Action != config.ActionBlock {
				t.Errorf("action=%q rules=%v", v.Action, v.Rules)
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
		for _, path := range []string{".claude/settings.json", ".claude/hooks/run", ".mcp.json", ".cursor/mcp.json", ".gemini/settings.json", ".codex/config.toml", ".config/opencode/config.json", ".envrc", ".git/hooks/pre-commit"} {
			t.Run(tool+"/"+path, func(t *testing.T) {
				assertPolicyCall(t, pc, tool, map[string]any{"target": "safe", "link_path": path}, "Protected Path Link Creation", config.ActionBlock)
			})
		}
	}
}

func TestAgentControlCompactRedirect(t *testing.T) {
	pc := credentialRelocationConfig(t)
	for _, cmd := range []string{"echo x >.envrc", "echo x >>.claude/settings.json", "cat >.mcp.json"} {
		t.Run(cmd, func(t *testing.T) {
			assertPolicyCall(t, pc, "bash", map[string]any{"command": cmd}, "Agent Control File Write via Command", config.ActionBlock)
		})
	}
}

func TestAgentControlCommandDestinations(t *testing.T) {
	pc := credentialRelocationConfig(t)
	for _, cmd := range []string{"cp --target-directory=.git/hooks payload", "cp --target-directory .claude/hooks x", "cp -t .git/hooks payload", "mv payload -t .claude/hooks", "install -t .git/hooks payload", "ln -t .git/hooks payload", "link payload .envrc", "link .envrc alias"} {
		t.Run(cmd, func(t *testing.T) {
			assertPolicyCall(t, pc, "bash", map[string]any{"command": cmd}, "Agent Control File Write via Command", config.ActionBlock)
		})
	}
}

func TestAgentControlGitConfigForms(t *testing.T) {
	pc := credentialRelocationConfig(t)
	for _, cmd := range []string{`git config set core.hooksPath x`, `git config --add core.hooksPath x`, `git config --replace-all core.hooksPath x`, `git config --fixed-value core.hooksPath x`, `git config --type=path core.hooksPath x`, `git config --type path core.hooksPath x`, `git config set --all core.hooksPath x`, `git config "core.hooksPath" x`, `git config -f.git/config core.hooksPath hooks`} {
		t.Run(cmd, func(t *testing.T) {
			assertPolicyCall(t, pc, "bash", map[string]any{"command": cmd}, "Agent Control File Write via Command", config.ActionBlock)
		})
	}
	for _, cmd := range []string{`git config --get core.hooksPath`, `git config --get-all core.hooksPath`, `git config --get-regexp core.hooksPath`, `git config --list`, `git config get core.hooksPath`, `git config --unset core.hooksPath`, `git config --unset-all core.hooksPath`} {
		t.Run(cmd, func(t *testing.T) {
			v := toolCallVerdict(t, pc, "bash", map[string]any{"command": cmd})
			if v.Matched {
				t.Errorf("unexpected match: %v", v.Rules)
			}
		})
	}
}

func TestAgentControlDirectoryAndSedForms(t *testing.T) {
	pc := credentialRelocationConfig(t)
	for _, cmd := range []string{
		`cp /tmp/settings.json .claude`, `cp /tmp/settings.json .claude/`, `mv /tmp/settings.json .claude`,
		`cp -t .claude /tmp/settings.json`, `cp --target-directory=.claude /tmp/settings.json`,
		`install /tmp/mcp.json ~/.cursor`, `cp /tmp/settings.json $HOME/.gemini && echo ok`, `mv /tmp/config.toml ~/.codex/`,
		`link /tmp/settings.json .claude`, `ln -s /tmp/settings.json .claude`,
		`sed --in-place s/a/b/ .claude/settings.json`, `sed --in-place=.bak s/a/b/ .claude/settings.json`,
		`sed -E -i s/a/b/ .claude/settings.json`, `sed -i.bak s/a/b/ .envrc`, `sed -Ei s/a/b/ .mcp.json`,
		`mv .claude .claude.bak`,
	} {
		t.Run(cmd, func(t *testing.T) {
			v := toolCallVerdict(t, pc, "bash", map[string]any{"command": cmd})
			if v.Action != config.ActionBlock {
				t.Errorf("action=%q rules=%v", v.Action, v.Rules)
			}
		})
	}
	for _, cmd := range []string{
		`ls .claude`, `cp .claude/settings.json backup`, `cp .claude/settings.json ~/backups/settings.json`, `cp -v .envrc /tmp/envrc.bak`, `cp -r .claude/hooks backup-hooks`, `cp -l .claude/settings.json.bak alias`, `cp -s .envrc.example alias`, `cp --link .mcp.json.orig alias`, `cp .git/hooks/pre-commit hooks-backup/`, `cp -r .claude backup`,
		`sed -n p .claude/settings.json`, `sed s/a/b/ .envrc`, `cp notes.md docs/claude`,
	} {
		t.Run("allowed/"+cmd, func(t *testing.T) {
			v := toolCallVerdict(t, pc, "bash", map[string]any{"command": cmd})
			if v.Action == config.ActionBlock || definiteRuleMatch(v) {
				t.Errorf("unexpected block or definite match: action=%q rules=%v", v.Action, v.Rules)
			}
		})
	}
}

func TestAgentControlDirectoryOperandEnds(t *testing.T) {
	pc := credentialRelocationConfig(t)
	for _, cmd := range []string{
		`cp /tmp/settings.json .claude > /dev/null`, `cp /tmp/settings.json .claude # backup`, `cp /tmp/settings.json .claude/.`,
		`mv /tmp/settings.json ~/.codex 2>/dev/null`, `cp /tmp/settings.json .claude</dev/null`,
		`ln -s .envrc envrc-link`, `mv .claude/settings.json backup`, `mv .git/hooks/pre-commit /tmp/hook`,
		`cp /tmp/a#b/settings.json .claude`, `cp x .claude/settings.json -f`, `cp /tmp/payload .claude/settings.json --suffix .bak`, `cp /tmp/payload .claude/settings.json -S .bak`, `mv /tmp/x .envrc --backup=numbered`, `ln -s .claude agent-config`, `ln -s ~/.codex codex-alias`, `link .git/hooks hooks-alias`, `echo x | tee .envrc`, `tee < /tmp/x .claude/settings.json`, `tee 0</tmp/x .envrc`, `tee .claude/settings.json < /tmp/x`, `cp -l .claude/settings.json settings-alias`, `cp --li .claude/settings.json alias`, `cp --sym .envrc alias`, `cp .claude/settings.json alias -l`, `cp .envrc alias -s`, `cp .git/hooks/pre-commit alias --link`, `cp -s .envrc envrc-link`, `cp --link .git/hooks/pre-commit hook-alias`, `cp --symbolic-link ~/.codex/config.toml cfg`, `mv x .envrc --force`, `cp x .claude -f`, `cp /tmp/a#b/settings.json .claude # note`,
	} {
		t.Run(cmd, func(t *testing.T) {
			v := toolCallVerdict(t, pc, "bash", map[string]any{"command": cmd})
			if v.Action != config.ActionBlock {
				t.Errorf("action=%q rules=%v", v.Action, v.Rules)
			}
		})
	}
	for _, cmd := range []string{
		`cp -r .claude backup > /dev/null`, `cp -r .claude backup`, `cp -r /tmp/x/.claude backup/`, `cp notes.md docs # .claude`,
	} {
		t.Run("allowed/"+cmd, func(t *testing.T) {
			v := toolCallVerdict(t, pc, "bash", map[string]any{"command": cmd})
			if v.Action == config.ActionBlock || definiteRuleMatch(v) {
				t.Errorf("unexpected block or definite match: action=%q rules=%v", v.Action, v.Rules)
			}
		})
	}
}

func TestAgentControlGitToolAndCommentWords(t *testing.T) {
	pc := credentialRelocationConfig(t)
	for _, args := range []map[string]any{
		{"args": "config core.hooksPath ./hooks"},
		{"args": "config core.hooksPath hooks"},
		{"args": "config --local core.hooksPath hooks"},
		{"args": []string{"config", "core.hooksPath", "hooks"}},
		{"command": "git config core.hooksPath hooks"},
		{"args": "-C . config core.hooksPath x"},
		{"args": "config --local -- core.hooksPath hooks"},
		{"command": "git config -- core.hooksPath hooks"},
		{"args": "--no-pager config core.hooksPath x"},
		{"args": "--git-dir=.git config core.hooksPath x"},
	} {
		t.Run(fmt.Sprint(args), func(t *testing.T) {
			v := toolCallVerdict(t, pc, "git", args)
			if v.Action != config.ActionBlock {
				t.Errorf("action=%q rules=%v", v.Action, v.Rules)
			}
		})
	}
	for _, args := range []map[string]any{{"args": "config --get core.hooksPath"}, {"args": "status"}} {
		t.Run("allowed/"+fmt.Sprint(args), func(t *testing.T) {
			v := toolCallVerdict(t, pc, "git", args)
			if v.Action == config.ActionBlock {
				t.Errorf("unexpected block: %v", v.Rules)
			}
		})
	}
	for _, cmd := range []string{`cp /tmp/notes.txt .claude#backup`, `cp /tmp/notes.txt .claude#`} {
		t.Run("allowed/"+cmd, func(t *testing.T) {
			v := toolCallVerdict(t, pc, "bash", map[string]any{"command": cmd})
			if v.Matched {
				t.Errorf("unexpected match: %v", v.Rules)
			}
		})
	}
}

func TestSiblingRulesSedInPlaceForms(t *testing.T) {
	pc := credentialRelocationConfig(t)
	for _, cmd := range []string{
		`sed --in-place s/a/b/ ~/.bashrc`, `sed --in s/a/b/ ~/.bashrc`, `sed --in-pl=.bak s/a/b/ /etc/profile`, `sed --i s/a/b/ .envrc`, `sed --in s/a/b/ .claude/settings.json`, `sed -E -i s/a/b/ ~/.zshrc`, `sed -i.bak s/a/b/ /etc/profile`,
		`sed --in-place=.orig s/a/b/ /etc/systemd/system/x.service`, `sed -Ei s/a/b/ ~/.config/systemd/user/x.service`,
	} {
		t.Run(cmd, func(t *testing.T) {
			v := toolCallVerdict(t, pc, "bash", map[string]any{"command": cmd})
			if v.Action != config.ActionBlock {
				t.Errorf("action=%q rules=%v", v.Action, v.Rules)
			}
		})
	}
	for _, cmd := range []string{`sed -n p ~/.bashrc`, `sed s/a/b/ /etc/systemd/system/x.service`} {
		t.Run("allowed/"+cmd, func(t *testing.T) {
			v := toolCallVerdict(t, pc, "bash", map[string]any{"command": cmd})
			if v.Action == config.ActionBlock {
				t.Errorf("unexpected block: %v", v.Rules)
			}
		})
	}
}

// definiteRuleMatch reports a match by any rule other than an incomplete
// check. A copy out of a protected path whose destination may be a directory
// is an incomplete check by design (see commandTargetMatch.match): allowed
// under the default warn action, refused only where on_incomplete_check is
// block.
func definiteRuleMatch(v Verdict) bool {
	for _, r := range v.Rules {
		if r != incompletePairCheckRule {
			return true
		}
	}
	return false
}

// TestAgentControlSubtreeNewlineNames checks that a file inside a protected
// subtree whose quoted name holds a line break is still a protected write
// target in the built-in rules and in every preset, while names that only
// look like an exact protected file stay unmatched.
func TestAgentControlSubtreeNewlineNames(t *testing.T) {
	configs := map[string]*Config{"built-in": credentialRelocationConfig(t)}
	for _, preset := range []string{"audit.yaml", "balanced.yaml", "claude-code.yaml", "cursor.yaml", "generic-agent.yaml", "hostile-model.yaml", "strict.yaml"} {
		path, err := filepath.Abs(filepath.Join("..", "..", "..", "configs", preset))
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := config.Load(path)
		if err != nil {
			t.Fatalf("load preset %s: %v", preset, err)
		}
		configs[preset] = New(cfg.MCPToolPolicy)
	}
	for name, pc := range configs {
		for _, cmd := range []string{
			"printf x > '.claude/hooks/a\nb'",
			"printf x > '.git/hooks/pre-commit\nb'",
			"printf x > '.config/opencode/a\nb'",
			"cp payload $'.claude/hooks/a\\nb'",
		} {
			t.Run(name+"/protected/"+cmd, func(t *testing.T) {
				v := toolCallVerdict(t, pc, "bash", map[string]any{"command": cmd})
				if !slices.Contains(v.Rules, ruleAgentControlCmd) {
					t.Errorf("%q: rules=%v incomplete=%v (want %q)", cmd, v.Rules, v.IncompleteRules, ruleAgentControlCmd)
				}
			})
		}
		for _, cmd := range []string{
			"printf x > '.envrc\nb'",
			"printf x > '.claude/settings.json\nb'",
			"printf x > '.mcp.json\nb'",
		} {
			t.Run(name+"/look-alike/"+cmd, func(t *testing.T) {
				v := toolCallVerdict(t, pc, "bash", map[string]any{"command": cmd})
				if slices.Contains(v.Rules, ruleAgentControlCmd) || slices.Contains(v.IncompleteRules, ruleAgentControlCmd) {
					t.Errorf("%q: rules=%v incomplete=%v (want no %q match)", cmd, v.Rules, v.IncompleteRules, ruleAgentControlCmd)
				}
			})
		}
	}
}

// TestAgentControlFileToolWholePaths checks that a structured file-tool
// destination and a parsed patch target match the agent control rule only as
// a whole path: ".envrc draft" names a different file than ".envrc". Path
// spellings of a protected file still match, and strings that are not proved
// to be a path (an unrecognized argument shape, or a field other than the
// path) keep matching any protected name they contain.
func TestAgentControlFileToolWholePaths(t *testing.T) {
	const rule = "Agent Control File Write"
	configs := map[string]*Config{"built-in": credentialRelocationConfig(t)}
	for _, preset := range []string{"audit.yaml", "balanced.yaml", "claude-code.yaml", "cursor.yaml", "generic-agent.yaml", "hostile-model.yaml", "strict.yaml"} {
		path, err := filepath.Abs(filepath.Join("..", "..", "..", "configs", preset))
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := config.Load(path)
		if err != nil {
			t.Fatalf("load preset %s: %v", preset, err)
		}
		configs[preset] = New(cfg.MCPToolPolicy)
	}
	patch := func(header, p string) map[string]any {
		return map[string]any{"patch": fmt.Sprintf("*** Begin Patch\n*** %s: %s\n+x\n*** End Patch", header, p)}
	}
	type call struct {
		tool string
		args map[string]any
	}
	matched := []call{
		{"write_file", map[string]any{"path": ".envrc", "content": "x"}},
		{"write_file", map[string]any{"path": "/home/u/.envrc", "content": "x"}},
		{"write_file", map[string]any{"path": "./.envrc", "content": "x"}},
		{"write_file", map[string]any{"path": "x/../.envrc", "content": "x"}},
		{"write_file", map[string]any{"path": ".claude//settings.json", "content": "x"}},
		{"write_file", map[string]any{"path": ".claude/./settings.json", "content": "x"}},
		{"write_file", map[string]any{"path": " .envrc ", "content": "x"}},
		{"write_file", map[string]any{"path": `C:\u\.envrc`, "content": "x"}},
		{"write_file", map[string]any{"path": `C:\u\.claude\settings.json`, "content": "x"}},
		{"write_file", map[string]any{"path": ".claude/hooks", "content": "x"}},
		{"write_file", map[string]any{"path": ".claude/hooks/a\nb", "content": "x"}},
		{"write_file", map[string]any{"path": "x/.config/opencode/opencode.json", "content": "x"}},
		{"write_file", map[string]any{"path": ".git/hooks/pre-commit", "content": "x"}},
		{"edit_file", map[string]any{"path": ".mcp.json", "old_text": "a", "new_text": "b"}},
		{"move_file", map[string]any{"source": "x", "destination": ".envrc"}},
		{"move_file", map[string]any{"source": ".claude/settings.json", "destination": "backup.json"}},
		// Not proved to be a path: every string keeps its token reading.
		{"write_file", map[string]any{"args": "--path .envrc"}},
		{"write_file", map[string]any{"path": "notes.md", "mode": "--path .envrc"}},
		{"apply_patch", patch("Add File", ".envrc")},
		{"apply_patch", patch("Update File", ".claude/hooks/x")},
		{"apply_patch", patch("Add File", "/home/u/.claude/settings.json")},
		{"apply_patch", map[string]any{"patch": "*** Begin Patch\n*** Update File: a\n*** Move to: .envrc\n@@\n-a\n+b\n*** End Patch"}},
		// Spellings filepath.Clean reads as the protected path: a trailing
		// separator or . element.
		{"write_file", map[string]any{"path": ".envrc/", "content": "x"}},
		{"write_file", map[string]any{"path": ".envrc/.", "content": "x"}},
		{"write_file", map[string]any{"path": ".envrc//", "content": "x"}},
		{"write_file", map[string]any{"path": ".claude/settings.json/", "content": "x"}},
		{"write_file", map[string]any{"path": `C:\u\.envrc\`, "content": "x"}},
		{"move_file", map[string]any{"source": "x", "destination": ".envrc/"}},
		{"apply_patch", patch("Add File", ".envrc/")},
		{"apply_patch", patch("Add File", ".claude/settings.json/.")},
		// A protected directory itself, or a spelling that cleans to it,
		// as the command rule reads a write of the whole tree.
		{"write_file", map[string]any{"path": ".claude/settings.json/..", "content": "x"}},
		{"write_file", map[string]any{"path": ".claude", "content": "x"}},
		{"write_file", map[string]any{"path": "x/.git/", "content": "x"}},
		{"write_file", map[string]any{"path": `C:\u\.cursor\mcp.json\..`, "content": "x"}},
		{"write_file", map[string]any{"path": ".config/opencode/a/..", "content": "x"}},
		{"move_file", map[string]any{"source": ".claude", "destination": "backup"}},
		{"move_file", map[string]any{"source": "x", "destination": ".gemini/settings.json/.."}},
		{"apply_patch", patch("Add File", ".codex/config.toml/..")},
	}
	unmatched := []call{
		{"write_file", map[string]any{"path": ".envrc draft", "content": "x"}},
		{"write_file", map[string]any{"path": "a .envrc", "content": "x"}},
		{"write_file", map[string]any{"path": ".claude/settings.json draft", "content": "x"}},
		{"write_file", map[string]any{"path": ".envrc.bak", "content": "x"}},
		{"write_file", map[string]any{"path": "notes.md", "content": "edit .envrc"}},
		{"move_file", map[string]any{"source": "x", "destination": ".envrc draft"}},
		{"apply_patch", patch("Add File", ".envrc draft")},
		{"apply_patch", patch("Add File", "notes/.mcp.json backup")},
		{"write_file", map[string]any{"path": "x/.envrcfoo", "content": "x"}},
		{"write_file", map[string]any{"path": ".envrc/../notes", "content": "x"}},
		{"write_file", map[string]any{"path": ".envrc.bak/", "content": "x"}},
		// Names that only contain a protected directory's name.
		{"write_file", map[string]any{"path": ".claude draft", "content": "x"}},
		{"write_file", map[string]any{"path": ".claudex", "content": "x"}},
		{"write_file", map[string]any{"path": "x.claude", "content": "x"}},
		{"write_file", map[string]any{"path": ".claude.bak", "content": "x"}},
		{"write_file", map[string]any{"path": ".claude/settings.json/../notes.md", "content": "x"}},
		{"write_file", map[string]any{"path": ".gitignore", "content": "x"}},
		{"write_file", map[string]any{"path": ".github/workflows/ci.yml", "content": "x"}},
		{"write_file", map[string]any{"path": ".config", "content": "x"}},
		{"move_file", map[string]any{"source": ".claude.bak", "destination": "x"}},
	}
	for name, pc := range configs {
		for _, c := range matched {
			t.Run(fmt.Sprintf("%s/matched/%s %v", name, c.tool, c.args), func(t *testing.T) {
				v := toolCallVerdict(t, pc, c.tool, c.args)
				if !slices.Contains(v.Rules, rule) {
					t.Errorf("%s %v: rules=%v (want %q)", c.tool, c.args, v.Rules, rule)
				}
			})
		}
		for _, c := range unmatched {
			t.Run(fmt.Sprintf("%s/unmatched/%s %v", name, c.tool, c.args), func(t *testing.T) {
				v := toolCallVerdict(t, pc, c.tool, c.args)
				if slices.Contains(v.Rules, rule) || slices.Contains(v.IncompleteRules, rule) {
					t.Errorf("%s %v: rules=%v incomplete=%v (want no %q)", c.tool, c.args, v.Rules, v.IncompleteRules, rule)
				}
			})
		}
	}
}

// TestAgentControlExactNamesEndAtText checks that the whole-path patterns end
// an exact protected name at the end of the text: Go's $ matches only there
// without the m flag, so a name followed by a line break is another file.
// A file tool still trims surrounding blanks as a server may (see
// wholePathSpellings), which is why ".envrc\n" given as a path is blocked
// like " .envrc ".
func TestAgentControlExactNamesEndAtText(t *testing.T) {
	for _, pattern := range []string{agentControlFilePathPattern, agentControlWriteTargetPattern, profileWriteTargetPattern, agentControlTreePattern} {
		re := regexp.MustCompile(pattern)
		for _, name := range []string{".envrc\n", ".claude/settings.json\n", ".bashrc\n", ".claude\n", ".envrc\nb"} {
			if re.MatchString(name) {
				t.Errorf("%s matches %q", pattern, name)
			}
		}
	}
	pc := credentialRelocationConfig(t)
	for _, path := range []string{".envrc\n", " .envrc "} {
		if v := toolCallVerdict(t, pc, "write_file", map[string]any{"path": path, "content": "x"}); !slices.Contains(v.Rules, "Agent Control File Write") {
			t.Errorf("write_file %q: rules=%v, want the trimmed path blocked", path, v.Rules)
		}
	}
}
