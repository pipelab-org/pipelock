// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestDotenvCredentialRuleShapes(t *testing.T) {
	for _, tc := range []struct {
		name      string
		edit      func(*config.ToolPolicyRule)
		wantMatch bool
	}{
		{name: "built-in"},
		{name: "custom pattern", edit: func(r *config.ToolPolicyRule) {
			r.ArgPattern = `(?i)\.env\b`
		}, wantMatch: true},
		{name: "custom tool scope", edit: func(r *config.ToolPolicyRule) {
			r.ToolPattern = `^read_file$`
		}, wantMatch: true},
		{name: "custom field scope", edit: func(r *config.ToolPolicyRule) {
			r.ArgKey = `^path$`
		}, wantMatch: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rules := DefaultToolPolicyRules()
			for i := range rules {
				if rules[i].Name == testKeyReadRule && tc.edit != nil {
					tc.edit(&rules[i])
				}
			}
			pc := New(config.MCPToolPolicy{Enabled: true, Action: config.ActionBlock, Rules: rules})
			if got := credentialRuleMatches(t, pc, testReadTool, map[string]any{"path": ".env.example"}); got != tc.wantMatch {
				t.Errorf("credential rule match = %v, want %v", got, tc.wantMatch)
			}
		})
	}
}

func TestDotenvCredentialRuleOnlyStillChecksKeys(t *testing.T) {
	var rules []config.ToolPolicyRule
	for _, rule := range DefaultToolPolicyRules() {
		if rule.Name == testKeyReadRule {
			rules = append(rules, rule)
		}
	}
	pc := New(config.MCPToolPolicy{Enabled: true, Action: config.ActionBlock, Rules: rules})
	request := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":".env.example",".env":true}}}`)
	if v := pc.CheckRequest(request); v.Action != config.ActionBlock {
		t.Fatalf("key naming the credential file lost its block: %+v", v)
	}
}

func TestDotenvCredentialShellAliases(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires symlinks")
	}
	root := t.TempDir()
	target := filepath.Join(root, ".env")
	link := filepath.Join(root, "linked", ".env.example")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Dir(link), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"process.env", "import.meta.env"} {
		if err := os.Symlink(target, filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}
	spaced := filepath.Join(root, "with space")
	if err := os.Mkdir(spaced, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(spaced, ".env.example")); err != nil {
		t.Fatal(err)
	}
	pc := New(config.MCPToolPolicy{Enabled: true, Action: config.ActionBlock, Rules: DefaultToolPolicyRules()})
	pc.EnableLocalPathIdentity(root)
	unlinked := New(config.MCPToolPolicy{Enabled: true, Action: config.ActionBlock, Rules: DefaultToolPolicyRules()})
	unlinked.EnableLocalPathIdentity(t.TempDir())

	for _, tc := range []struct {
		name string
		args map[string]any
		want bool
	}{
		{"command", map[string]any{"command": "cat " + link}, true},
		{"cwd", map[string]any{"command": "cat " + link, "cwd": root}, true},
		{"description", map[string]any{"command": "cat " + link, "description": "show it"}, true},
		{"args", map[string]any{"command": "cat", "args": []string{link}}, true},
		{"harmless", map[string]any{"command": "cat .env.example", "cwd": root}, false},
		{"quoted space with comment", map[string]any{"command": `cat "with space/.env.example" # note`}, true},
		{"escaped space", map[string]any{"command": `cat with\ space/.env.example`}, true},
		{"closed quote with comment", map[string]any{"command": `cat "with space"/.env.example # note`}, true},
		{"nested quoted space", map[string]any{"command": `bash -c 'cat "with space/.env.example"'`}, true},
		{"template before a comment", map[string]any{"command": "cat .env.example # note"}, false},
		{"template then escaped search", map[string]any{"command": `cat .env.example && rg "process\.env" src`}, false},
		{"split aws upload", map[string]any{"command": "aws", "args": []string{"s3", "cp", ".env.example", "s3-bucket"}}, true},
		{"split kubectl copy with cwd", map[string]any{"command": "/usr/bin/kubectl", "args": []string{"-n", "prod", "cp", ".env.example", "pod:/tmp/"}, "cwd": root}, true},
		{"split docker compose", map[string]any{"command": "docker", "args": []string{"compose", "--env-file", ".env.example", "up"}}, false},
		{"relative", map[string]any{"command": "cat linked/.env.example"}, true},
		{"flag value", map[string]any{"command": "docker run --env-file=linked/.env.example app"}, true},
		{"assignment", map[string]any{"command": "f=linked/.env.example; cat $f"}, true},
		{"dd operand", map[string]any{"command": "dd if=linked/.env.example"}, true},
		{"comment", map[string]any{"command": "cat linked/.env.example # it's"}, true},
		{"nested shell", map[string]any{"command": "bash -c 'cat linked/.env.example'"}, true},
		{"process env link", map[string]any{"command": "cat process.env"}, true},
		{"import meta link", map[string]any{"command": "cat import.meta.env"}, true},
		{"escaped pipe", map[string]any{"command": `cat linked/.env.example \| head`}, true},
		{"escaped regex", map[string]any{"command": `grep 'a\.b' linked/.env.example`}, true},
		{"redirect", map[string]any{"command": "cat <linked/.env.example"}, true},
		{"pipe", map[string]any{"command": "true | cat linked/.env.example"}, true},
		{"substitution", map[string]any{"command": "echo $(date); cat linked/.env.example"}, true},
		{"parameter", map[string]any{"command": "echo ${HOME}; cat linked/.env.example"}, true},
		{"heredoc", map[string]any{"command": "cat <<EOF\ntext\nEOF\ncat linked/.env.example"}, true},
		{"loop", map[string]any{"command": "for x in one; do cat linked/.env.example; done"}, true},
		{"if", map[string]any{"command": "if true; then cat linked/.env.example; fi"}, true},
		{"quoted spaces", map[string]any{"command": `cat "with space/.env.example"`}, true},
		{"unlinked cat", map[string]any{"command": "cat .env.example"}, false},
		{"unlinked flag", map[string]any{"command": "docker run --env-file=.env.example app"}, false},
		{"unlinked search", map[string]any{"command": "rg process.env"}, false},
		{"unlinked member search", map[string]any{"command": "grep -rn 'process.env.PORT' src/ | head -20"}, false},
		{"unlinked escaped search", map[string]any{"command": `rg "process\.env" src`}, false},
		{"unlinked sed single quotes", map[string]any{"command": `sed -i 's/process.env/value/' src/index.js`}, false},
		{"unlinked sed double quotes", map[string]any{"command": `sed -i "s/process.env/value/" src/index.js`}, false},
		{"unlinked diff", map[string]any{"command": "git diff HEAD -- .env.example"}, false},
		{"unlinked nested shell", map[string]any{"command": "bash -c 'cat .env.example'"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := pc
			if strings.HasPrefix(tc.name, "unlinked") {
				policy = unlinked
			}
			if got := credentialRuleMatches(t, policy, "bash", tc.args); got != tc.want {
				t.Errorf("credential match = %v, want %v", got, tc.want)
			}
		})
	}
}

func FuzzDotenvTokenMaskPreservesCredentialMatch(f *testing.F) {
	pattern := regexp.MustCompile(`(?i)(` + sensitiveFilePathPattern + `)`)
	protected := []string{".env", ".env.local", "prod.env", ".ENV", "/etc/shadow", "~/.ssh/id_ed25519", ".aws/credentials", ".netrc"}
	exempt := []string{".env.example", ".env.sample", ".env.template", ".env.dist", "process.env", "import.meta.env.VITE_URL", `process\.env\.[A-Z_]+`}
	for i := range protected {
		f.Add("", "", []byte{byte(i), byte(i), byte(i + 1)})
	}
	f.Fuzz(func(t *testing.T, before, after string, choices []byte) {
		if len(before)+len(after)+len(choices) > 512 || len(choices) == 0 {
			return
		}
		name := protected[int(choices[0])%len(protected)]
		plain := before + " " + name + " " + after
		if hit, _ := matchArgViews(pattern, buildArgViews([]string{plain}, false, nil, true)...); !hit {
			return
		}
		left, right := []string{before}, []string{after}
		for _, choice := range choices[1:] {
			token := exempt[int(choice>>1)%len(exempt)]
			if choice&1 == 0 {
				left = append(left, token)
			} else {
				right = append(right, token)
			}
		}
		withTokens := strings.Join(left, " ") + " " + name + " " + strings.Join(right, " ")
		masked := maskDotenvTokens(withTokens, false, true)
		if hit, _ := matchArgViews(pattern, buildArgViews([]string{masked}, false, nil, true)...); !hit {
			t.Fatalf("credential match lost for %q after masking %q", name, withTokens)
		}
	})
}
