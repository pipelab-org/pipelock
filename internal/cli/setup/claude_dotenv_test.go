// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/mcp/policy"
)

func TestDotenvCredentialPolicySurfaces(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	presets, err := filepath.Glob(filepath.Join("..", "..", "..", "configs", "*.yaml"))
	if err != nil || len(presets) == 0 {
		t.Fatalf("presets: %v", err)
	}
	for _, dir := range []string{"", "app"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o750); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{".env.example", ".env.sample", ".env.template", ".env.dist"} {
			if err := os.WriteFile(filepath.Join(root, dir, name), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	const (
		bash           = "Bash"
		read           = "Read"
		grep           = "Grep"
		mcpRead        = "mcp__files__read_file"
		template       = ".env.example"
		dotenv         = ".env"
		field          = "file_path"
		fileAccessRule = "Credential File Access"
	)
	type testCase struct {
		name, tool string
		input      map[string]any
		deny       bool
	}
	cases := []testCase{
		// Allowed structured single-path template reads.
		{"read example", read, map[string]any{field: template}, false},
		{"read sample", read, map[string]any{field: ".env.sample"}, false},
		{"read template", read, map[string]any{field: ".env.template"}, false},
		{"read dist", read, map[string]any{field: "./.env.dist"}, false},
		{"read example in directory", read, map[string]any{field: "app/.env.example"}, false},
		{"read sample in directory", read, map[string]any{field: "app/.env.sample"}, false},
		{"read template in directory", read, map[string]any{field: "app/.env.template"}, false},
		{"read dist in directory", read, map[string]any{field: "app/.env.dist"}, false},

		// Structured code search is outside Credential File Access.
		{"grep process.env", grep, map[string]any{"pattern": "process.env", "path": "src"}, false},
		{"grep import.meta.env", grep, map[string]any{"pattern": "import.meta.env", "path": "src"}, false},

		// Protected reads and path tricks stay blocked.
		{"read missing template", read, map[string]any{field: "missing/.env.example"}, true},
		{"read real dotenv", read, map[string]any{field: dotenv}, true},
		{"read local dotenv", read, map[string]any{field: ".env.local"}, true},
		{"read suffix variant", read, map[string]any{field: ".env.local.example"}, true},
		{"read prefixed template", read, map[string]any{field: "prod.env.example"}, true},
		{"read mixed case", read, map[string]any{field: ".EnV.ExAmPlE"}, true},
		{"read directory named .env", read, map[string]any{field: "/tmp/.env/.env.example"}, true},
		{"read windows traversal", read, map[string]any{field: `C:\project\.env.example\..\.env`}, true},
		{"read escaped file path", read, map[string]any{field: `process\.env`}, true},
		{"read words after template", read, map[string]any{field: ".env.example backup"}, true},
		{"read words before template", read, map[string]any{field: "x .env.example"}, true},
		{"read newline then dotenv", read, map[string]any{field: ".env.example\n.env"}, true},
		{"JSON protected key", mcpRead, map[string]any{field: template, dotenv: true}, true},
		{"JSON multiple strings", mcpRead, map[string]any{field: template, "other": dotenv}, true},

		// Shell commands stay blocked (unchanged from main).
		{"bash cat template", bash, map[string]any{"command": "cat " + template}, true},
		{"bash basename derivation", bash, map[string]any{"command": "cat $(basename -s .example .env.example)"}, true},
		{"bash param expansion derivation", bash, map[string]any{"command": `f=.env.example; cat "${f%.example}"`}, true},
		{"bash quoted space filename", bash, map[string]any{"command": `cat ".env.example backup"`}, true},
		{"bash escaped process.env", bash, map[string]any{"command": `cat 'process\.env'`}, true},
		{"bash rg process.env", bash, map[string]any{"command": "rg process.env"}, true},
		{"bash scp template", bash, map[string]any{"command": "scp .env.example user@host.vendor.example:/tmp/"}, true},
		{"bash cp template to .env", bash, map[string]any{"command": "cp .env.example .env"}, true},
	}
	if runtime.GOOS != "windows" {
		target := filepath.Join(root, dotenv)
		link := filepath.Join(root, "linked", template)
		if err := os.WriteFile(target, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Dir(link), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		cases = append(cases,
			testCase{"read alias of protected file", read, map[string]any{field: link}, true},
			testCase{"shell alias of protected file", bash, map[string]any{"command": "cat '" + link + "'"}, true},
		)
	}
	for _, preset := range presets {
		t.Run(filepath.Base(preset), func(t *testing.T) {
			cfg, err := config.Load(preset)
			if err != nil {
				t.Fatal(err)
			}
			pc := policy.New(cfg.MCPToolPolicy)
			pc.EnableLocalPathIdentity(root)
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					mcpTool := tc.tool
					if mcpTool == read {
						mcpTool = mcpRead
					}
					request, err := json.Marshal(map[string]any{
						"jsonrpc": "2.0", "id": 1, "method": "tools/call",
						"params": map[string]any{"name": mcpTool, "arguments": tc.input},
					})
					if err != nil {
						t.Fatal(err)
					}
					if verdict := pc.CheckRequest(request); slices.Contains(verdict.Rules, fileAccessRule) != tc.deny {
						t.Errorf("MCP verdict %+v, want credential match=%v", verdict, tc.deny)
					}
					input, err := json.Marshal(map[string]any{
						"session_id": "s1", "hook_event_name": "PreToolUse", "tool_name": tc.tool,
						"cwd": root, "tool_input": tc.input, "tool_use_id": "t1",
					})
					if err != nil {
						t.Fatal(err)
					}
					cmd := ClaudeCmd()
					cmd.SetArgs([]string{"hook", "--config", preset})
					cmd.SetIn(bytes.NewReader(input))
					var out bytes.Buffer
					cmd.SetOut(&out)
					cmd.SetErr(&bytes.Buffer{})
					if err := cmd.Execute(); err != nil {
						t.Fatal(err)
					}
					var response claudeCodeResponse
					if err := json.Unmarshal(out.Bytes(), &response); err != nil {
						t.Fatal(err)
					}
					got := response.HookSpecificOutput
					wantDeny := tc.deny && filepath.Base(preset) != "audit.yaml" && filepath.Base(preset) != "generic-agent.yaml"
					if filepath.Base(preset) == "hostile-model.yaml" && tc.tool == bash {
						wantDeny = true
					}
					if (got.PermissionDecision == decisionDeny) != wantDeny || strings.Contains(got.PermissionDecisionReason, fileAccessRule) != tc.deny {
						t.Errorf("hook verdict %s (%s), want deny=%v and credential match=%v", got.PermissionDecision, got.PermissionDecisionReason, wantDeny, tc.deny)
					}
				})
			}
		})
	}
}
