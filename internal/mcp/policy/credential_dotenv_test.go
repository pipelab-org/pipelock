// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestDotenvTemplateReadPolicy(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)

	for _, name := range []string{
		".env.example", ".env.sample", ".env.template", ".env.dist", "app/config/.env.sample", "app/config/.env.template",
		// These exist so the name boundary, not a missing file, keeps them blocked.
		".env.local.example", "prod.env.example", "x .env.example", ".env.example backup", "nested/.env/.env.example",
	} {
		writeDotenvFixture(t, filepath.Join(root, filepath.FromSlash(name)))
	}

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
		{"read windows template", readTool, map[string]any{"path": `app\config\.env.template`}, runtime.GOOS != "windows"},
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
		{"read directory named .env", readTool, map[string]any{"path": "nested/.env/.env.example"}, true},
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

func writeDotenvFixture(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("KEY=\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The exemption needs a path Pipelock resolved to an ordinary file. A spelling
// it cannot resolve may still open a link to a protected file on the server.
func TestDotenvTemplateRequiresResolvedPlainFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links and newline names require unix")
	}
	root := t.TempDir()
	t.Setenv("HOME", t.TempDir())
	secret := filepath.Join(root, ".env")
	writeDotenvFixture(t, secret)
	plain := filepath.Join(root, "plain", ".env.example")
	writeDotenvFixture(t, plain)
	for _, dir := range []string{"sym", "new\nline", "hard", "dir/.env.example"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range []string{"sym", "new\nline"} {
		if err := os.Symlink(secret, filepath.Join(root, dir, ".env.example")); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(secret, filepath.Join(root, "hard", ".env.example")); err != nil {
		t.Fatal(err)
	}
	pc := New(config.MCPToolPolicy{Enabled: true, Rules: DefaultToolPolicyRules()})
	pc.EnableLocalPathIdentity(root)

	for _, tc := range []struct {
		name, path string
		wantMatch  bool
	}{
		{"absolute", plain, false},
		{"relative", "plain/.env.example", false},
		{"file URI", "file://" + plain, false},
		{"symlink", root + "/sym/.env.example", true},
		{"file URI symlink", "file://" + root + "/sym/.env.example", true},
		{"symlink past the length limit", root + "/sym/" + strings.Repeat("./", localPathMaxLen/2) + ".env.example", true},
		{"symlink after a leading space", " " + root + "/sym/.env.example", true},
		{"symlink under a newline name", root + "/new\nline/.env.example", true},
		{"glob over a symlink", root + "/s*/.env.example", true},
		{"unexpanded variable", "$ROOT/sym/.env.example", true},
		{"hard link", root + "/hard/.env.example", true},
		{"directory", root + "/dir/.env.example", true},
		{"file only the server can find", "elsewhere/.env.example", true},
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
			if got := slices.Contains(v.Rules, "Credential File Access"); got != tc.wantMatch {
				t.Errorf("credential match=%v (rules=%v), want %v", got, v.Rules, tc.wantMatch)
			}
		})
	}
}

func TestDotenvTemplateRequiresLocalPathIdentity(t *testing.T) {
	template := filepath.Join(t.TempDir(), ".env.example")
	writeDotenvFixture(t, template)
	cfg := config.MCPToolPolicy{
		Enabled: true,
		Rules:   DefaultToolPolicyRules(),
	}
	// Remote/HTTP MCP listener config: localPaths is nil.
	pc := New(cfg)
	req, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "read_file", "arguments": map[string]any{"path": template}},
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
	writeDotenvFixture(t, filepath.Join(root, ".env.example"))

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

func TestDotenvTemplateUnixBackslashFilenameBlocked(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("backslash is a path separator on windows")
	}
	root := t.TempDir()
	t.Setenv("HOME", root)

	backslashFile := filepath.Join(root, `prod\.env.example`)
	writeDotenvFixture(t, backslashFile)
	plainFile := filepath.Join(root, "proj", ".env.example")
	writeDotenvFixture(t, plainFile)

	pc := New(config.MCPToolPolicy{
		Enabled: true,
		Rules:   DefaultToolPolicyRules(),
	})
	pc.EnableLocalPathIdentity(root)

	for _, tc := range []struct {
		name      string
		path      string
		wantMatch bool
	}{
		{"literal backslash filename stays blocked", backslashFile, true},
		{"bare backslash filename stays blocked", `prod\.env.example`, true},
		{"ordinary template path stays allowed", plainFile, false},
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
			if got := slices.Contains(v.Rules, "Credential File Access"); got != tc.wantMatch {
				t.Errorf("path %q: credential match=%v (rules=%v), want %v", tc.path, got, v.Rules, tc.wantMatch)
			}
		})
	}
}

func TestDotenvTemplateUnreadableBaseFailsClosed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX directory permission test requires unix")
	}
	root := t.TempDir()
	t.Setenv("HOME", root)

	readableBase := filepath.Join(root, "readable")
	unreadableBase := filepath.Join(root, "unreadable")
	writeDotenvFixture(t, filepath.Join(readableBase, ".env.example"))
	if err := os.MkdirAll(unreadableBase, 0o750); err != nil {
		t.Fatal(err)
	}
	origInfo, err := os.Stat(unreadableBase)
	if err != nil {
		t.Fatal(err)
	}
	origMode := origInfo.Mode().Perm()
	t.Cleanup(func() { _ = os.Chmod(unreadableBase, origMode) })
	if err := os.Chmod(unreadableBase, 0o000); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(unreadableBase, ".env.example")); err == nil || os.IsNotExist(err) {
		t.Skip("environment ignores 0000 directory permissions (e.g. root)")
	}

	req, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "read_file", "arguments": map[string]any{"path": ".env.example"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	pcBlocked := New(config.MCPToolPolicy{
		Enabled: true,
		Rules:   DefaultToolPolicyRules(),
	})
	pcBlocked.EnableLocalPathIdentity(readableBase, unreadableBase)
	vBlocked := pcBlocked.CheckRequest(req)
	if !slices.Contains(vBlocked.Rules, "Credential File Access") {
		t.Fatalf("expected unreadable base to fail closed for bare .env.example, got verdict %+v", vBlocked)
	}

	pcAllowed := New(config.MCPToolPolicy{
		Enabled: true,
		Rules:   DefaultToolPolicyRules(),
	})
	pcAllowed.EnableLocalPathIdentity(readableBase)
	vAllowed := pcAllowed.CheckRequest(req)
	if slices.Contains(vAllowed.Rules, "Credential File Access") {
		t.Fatalf("expected readable base alone to allow bare .env.example, got verdict %+v", vAllowed)
	}
}
