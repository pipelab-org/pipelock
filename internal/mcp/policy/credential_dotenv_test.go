// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestDotenvTemplateReadPolicy(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)

	cfg := config.MCPToolPolicy{
		Enabled: true,
		Rules:   DefaultToolPolicyRules(),
	}
	pc := New(cfg)
	pc.EnableLocalPathIdentity(root)

	const (
		ruleName = "Credential File Access"
		readTool = "read_file"
		bashTool = "bash"
		grepTool = "grep"
	)

	cases := []struct {
		name      string
		tool      string
		args      map[string]any
		wantMatch bool
	}{
		// Allowed structured single-path template reads with localPathIdentity enabled.
		{"read .env.example", readTool, map[string]any{"path": ".env.example"}, false},
		{"read .env.sample", readTool, map[string]any{"path": ".env.sample"}, false},
		{"read .env.template", readTool, map[string]any{"path": ".env.template"}, false},
		{"read .env.dist", readTool, map[string]any{"path": ".env.dist"}, false},
		{"read relative template", readTool, map[string]any{"path": "./.env.example"}, false},
		{"read nested template", readTool, map[string]any{"path": "app/config/.env.sample"}, false},
		{"read windows template", readTool, map[string]any{"path": `app\config\.env.template`}, false},
		{"read aliased MCP tool", "mcp__files__read_file", map[string]any{"file_path": ".env.dist"}, false},
		{"read with numeric offset and limit", readTool, map[string]any{"file_path": ".env.example", "offset": 1, "limit": 50}, false},

		// Structured code search is outside Credential File Access.
		{"grep process.env", grepTool, map[string]any{"pattern": "process.env"}, false},
		{"grep import.meta.env", grepTool, map[string]any{"pattern": "import.meta.env"}, false},

		// Protected dotenv files and path tricks stay blocked on Read.
		{"read real .env", readTool, map[string]any{"path": ".env"}, true},
		{"read .env.local", readTool, map[string]any{"path": ".env.local"}, true},
		{"read .env.local.example", readTool, map[string]any{"path": ".env.local.example"}, true},
		{"read prod.env.example", readTool, map[string]any{"path": "prod.env.example"}, true},
		{"read mixed case template", readTool, map[string]any{"path": ".EnV.ExAmPlE"}, true},
		{"read directory named .env", readTool, map[string]any{"path": "/tmp/.env/.env.example"}, true},
		{"read traversal out of template", readTool, map[string]any{"path": ".env.example/../.env"}, true},
		{"read windows traversal", readTool, map[string]any{"path": `C:\project\.env.example\..\.env`}, true},
		{"read trailing slash", readTool, map[string]any{"path": ".env.example/"}, true},
		{"read NTFS stream", readTool, map[string]any{"path": ".env.example:stream"}, true},
		{"read trailing words", readTool, map[string]any{"path": ".env.example backup"}, true},
		{"read leading words", readTool, map[string]any{"path": "x .env.example"}, true},
		{"read newline plus .env", readTool, map[string]any{"path": ".env.example\n.env"}, true},
		{"read quote-split obfuscation", readTool, map[string]any{"path": ".e''nv.example"}, true},
		{"read escaped process.env", readTool, map[string]any{"path": `process\.env`}, true},
		{"read protected JSON key", readTool, map[string]any{".env": true, "path": ".env.example"}, true},
		{"read multiple string args", readTool, map[string]any{"path": ".env.example", "extra": "note"}, true},

		// Non-read file tools stay blocked.
		{"copy_file template", "copy_file", map[string]any{"source": ".env.example", "destination": "/tmp/out"}, true},
		{"copy_file single arg", "copy_file", map[string]any{"path": ".env.example"}, true},
		{"move_file single arg", "move_file", map[string]any{"path": ".env.example"}, true},
		{"create_symlink single arg", "create_symlink", map[string]any{"path": ".env.example"}, true},

		// All shell commands stay blocked (unchanged from main).
		{"bash cat .env.example", bashTool, map[string]any{"command": "cat .env.example"}, true},
		{"bash basename derivation", bashTool, map[string]any{"command": "cat $(basename -s .example .env.example)"}, true},
		{"bash param expansion derivation", bashTool, map[string]any{"command": `f=.env.example; cat "${f%.example}"`}, true},
		{"bash quoted space filename", bashTool, map[string]any{"command": `cat ".env.example backup"`}, true},
		{"bash escaped process.env", bashTool, map[string]any{"command": `cat 'process\.env'`}, true},
		{"bash rg process.env", bashTool, map[string]any{"command": "rg process.env src/"}, true},
		{"bash scp .env.example", bashTool, map[string]any{"command": "scp .env.example user@host.vendor.example:/tmp/"}, true},
		{"bash cp .env.example .env", bashTool, map[string]any{"command": "cp .env.example .env"}, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := json.Marshal(map[string]any{
				"jsonrpc": "2.0", "id": 1, "method": "tools/call",
				"params": map[string]any{"name": tc.tool, "arguments": tc.args},
			})
			if err != nil {
				t.Fatal(err)
			}
			v := pc.CheckRequest(req)
			got := slices.Contains(v.Rules, ruleName)
			if got != tc.wantMatch {
				t.Errorf("CheckRequest(%s, %v) matched=%v (rules=%v), want %v", tc.tool, tc.args, got, v.Rules, tc.wantMatch)
			}
		})
	}
}

func TestDotenvTemplateRequiresLocalPathIdentity(t *testing.T) {
	cfg := config.MCPToolPolicy{
		Enabled: true,
		Rules:   DefaultToolPolicyRules(),
	}
	// Remote/HTTP MCP listener config: localPaths is nil.
	pc := New(cfg)
	req, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "read_file", "arguments": map[string]any{"path": ".env.example"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	v := pc.CheckRequest(req)
	if !slices.Contains(v.Rules, "Credential File Access") {
		t.Fatalf("expected template read without local path identity to remain blocked, got verdict %+v", v)
	}
}

func TestDotenvTemplateSymlinkToProtectedFileBlocked(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink test requires unix")
	}
	root := t.TempDir()
	t.Setenv("HOME", root)

	dotenv := filepath.Join(root, ".env")
	if err := os.WriteFile(dotenv, []byte("SECRET=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	awsDir := filepath.Join(root, ".aws")
	if err := os.MkdirAll(awsDir, 0o750); err != nil {
		t.Fatal(err)
	}
	awsCreds := filepath.Join(awsDir, "credentials")
	if err := os.WriteFile(awsCreds, []byte("[default]\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	linkEnv := filepath.Join(root, "sub", ".env.example")
	linkAWS := filepath.Join(root, "sub", ".env.sample")
	if err := os.MkdirAll(filepath.Dir(linkEnv), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dotenv, linkEnv); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(awsCreds, linkAWS); err != nil {
		t.Fatal(err)
	}

	pc := New(config.MCPToolPolicy{
		Enabled: true,
		Rules:   DefaultToolPolicyRules(),
	})
	pc.EnableLocalPathIdentity(root)

	for _, tc := range []struct {
		name string
		path string
	}{
		{"symlink to .env", linkEnv},
		{"symlink to .aws/credentials", linkAWS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := json.Marshal(map[string]any{
				"jsonrpc": "2.0", "id": 1, "method": "tools/call",
				"params": map[string]any{"name": "read_file", "arguments": map[string]any{"path": tc.path}},
			})
			if err != nil {
				t.Fatal(err)
			}
			v := pc.CheckRequest(req)
			if !slices.Contains(v.Rules, "Credential File Access") {
				t.Errorf("expected symlink %s to remain blocked, got verdict %+v", tc.path, v)
			}
		})
	}
}

func TestDotenvTemplateCustomRuleUnaffected(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)

	pc := New(config.MCPToolPolicy{
		Enabled: true,
		Rules: []config.ToolPolicyRule{
			{
				Name:        "Credential File Access",
				ToolPattern: `(?i)^read_file$`,
				ArgPattern:  `(?i)(\.env\b)`,
				Action:      config.ActionBlock,
			},
		},
	})
	pc.EnableLocalPathIdentity(root)

	req, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "read_file", "arguments": map[string]any{"path": ".env.example"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	v := pc.CheckRequest(req)
	if !slices.Contains(v.Rules, "Credential File Access") {
		t.Fatalf("expected custom rule to retain ordinary matching, got verdict %+v", v)
	}
}
