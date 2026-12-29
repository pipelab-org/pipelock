// Copyright 2026 Pipelab
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/cli/hookaudit"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
	"github.com/spf13/cobra"
)

// hookLogConfig writes a config that records blocks, or not, in its own folder.
func hookLogConfig(t *testing.T, logging string) (configFile, logFile string) {
	t.Helper()
	dir := t.TempDir()
	configFile = filepath.Join(dir, "pipelock.yaml")
	body := "mcp_tool_policy:\n  enabled: true\n  action: block\n  rules:\n    - name: Credential File Access\n      tool_pattern: .*\n      arg_pattern: id_rsa\nmcp_input_scanning:\n  enabled: true\n  action: block\n" + logging
	if err := os.WriteFile(configFile, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return configFile, filepath.Join(dir, "audit.jsonl")
}

const hookLogOn = "logging:\n  output: file\n  file: audit.jsonl\n  include_blocked: true\n"

var hookEventID = regexp.MustCompile(`explain event (req-[0-9a-f-]{36})`)

func runRefusalHook(t *testing.T, client, configFile, input string) (stdout, stderr string) {
	t.Helper()
	cmd := &cobra.Command{}
	var out, errOut bytes.Buffer
	cmd.SetIn(strings.NewReader(input))
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetContext(t.Context())
	var err error
	if client == cursorClientName {
		err = runCursorHook(cmd, configFile)
	} else {
		err = runClaudeHook(cmd, configFile, "", false)
	}
	if err != nil {
		t.Fatal(err)
	}
	return out.String(), errOut.String()
}

func TestHookRefusalIsRecordedWithoutAgentText(t *testing.T) {
	secret := "ghp_" + strings.Repeat("a1B2c3", 6)
	claude := func(tool, input string) string {
		return `{"hook_event_name":"PreToolUse","tool_name":"` + tool + `","tool_input":` + input + `}`
	}
	for _, tc := range []struct {
		name, client, input, resource, reason string
	}{
		{"claude shell", claudeClientName, claude("Bash", `{"command":"cat ~/.ssh/id_rsa"}`), "Claude Code: Bash", "Credential File Access"},
		{"claude read", claudeClientName, claude("Read", `{"file_path":"/home/u/.ssh/id_rsa"}`), "Claude Code: Read", "Credential File Access"},
		{"claude mcp secret", claudeClientName, claude("mcp__"+secret, `{"text":"`+secret+`"}`), "Claude Code: MCP tool", "GitHub Token"},
		{"claude other tool", claudeClientName, claude("Tool"+secret, `{"text":"`+secret+`"}`), "Claude Code: tool", "GitHub Token"},
		{"claude unreadable input", claudeClientName, claude("Bash", `{"command":["`+secret+`"]}`), "Claude Code: Bash", "the tool input could not be read"},
		{"cursor shell", cursorClientName, `{"hook_event_name":"beforeShellExecution","command":"cat ~/.ssh/id_rsa"}`, "Cursor: shell command", "Credential File Access"},
		{"claude broken input", claudeClientName, "{" + secret, "Claude Code: tool", "the hook input was not valid JSON"},
		{"claude no input", claudeClientName, "", "Claude Code: tool", "the hook input could not be read"},
		{"claude oversized input", claudeClientName, strings.Repeat(" ", maxStdinBytes+1), "Claude Code: tool", "the hook input was too large"},
		{"claude other event", claudeClientName, `{"hook_event_name":"Stop"}`, "Claude Code: tool", "the hook event is not supported"},
		{"cursor broken input", cursorClientName, "{" + secret, "Cursor: tool", "the hook input was not valid JSON"},
		{"cursor oversized input", cursorClientName, strings.Repeat(" ", maxStdinBytes+1), "Cursor: tool", "the hook input was too large"},
		{"cursor unknown event", cursorClientName, `{"hook_event_name":"` + secret + `"}`, "Cursor: tool", "the tool call could not be checked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			configFile, logFile := hookLogConfig(t, hookLogOn)
			stdout, _ := runRefusalHook(t, tc.client, configFile, tc.input)
			match := hookEventID.FindStringSubmatch(stdout)
			if !strings.Contains(stdout, `"deny"`) || match == nil || !strings.Contains(stdout, "Do not retry it") {
				t.Fatalf("answer = %s", stdout)
			}
			if tc.client == cursorClientName {
				var resp cursorResponse
				if err := json.Unmarshal([]byte(stdout), &resp); err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(resp.AgentMessage, "event ID "+match[1]) {
					t.Fatalf("agent message = %q", resp.AgentMessage)
				}
			}
			data, err := os.ReadFile(filepath.Clean(logFile))
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(data, []byte(secret)) || bytes.Contains(data, []byte("id_rsa")) {
				t.Fatalf("log holds text from the agent: %s", data)
			}
			var row map[string]any
			if err := json.Unmarshal(data, &row); err != nil {
				t.Fatalf("want exactly one line: %v: %s", err, data)
			}
			hint, _ := row["remediation_hint"].(string)
			if tc.reason == "Credential File Access" && (!strings.Contains(hint, "mcp_tool_policy.rules") || strings.Contains(hint, "incomplete")) {
				t.Fatalf("advice is not about the rule that matched: %q", hint)
			}
			if row["request_id"] != match[1] || row["resource"] != tc.resource || !strings.Contains(row["reason"].(string), tc.reason) {
				t.Fatalf("row = %v", row)
			}
		})
	}
}

// Recording must never change the answer or promise a record that is missing.
func TestHookRefusalWithoutARecordShowsNoID(t *testing.T) {
	inputs := map[string]string{
		claudeClientName: `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"cat ~/.ssh/id_rsa"}}`,
		cursorClientName: `{"hook_event_name":"beforeShellExecution","command":"cat ~/.ssh/id_rsa"}`,
	}
	for _, tc := range []struct {
		name, logging, wantStderr string
	}{
		{"no log file", "logging:\n  output: stdout\n", ""},
		{"blocks left out", "logging:\n  output: file\n  file: audit.jsonl\n  include_blocked: false\n", ""},
		{"log cannot be written", "logging:\n  output: file\n  file: missing/audit.jsonl\n  include_blocked: true\n", "could not be recorded"},
	} {
		for client, input := range inputs {
			t.Run(tc.name+"/"+client, func(t *testing.T) {
				configFile, logFile := hookLogConfig(t, tc.logging)
				stdout, stderr := runRefusalHook(t, client, configFile, input)
				if !strings.Contains(stdout, `"deny"`) || !strings.Contains(stdout, "Do not retry it") ||
					strings.Contains(stdout, "explain event") || strings.Contains(stdout, "event ID") {
					t.Fatalf("answer = %s", stdout)
				}
				if strings.Contains(stdout, "could not be recorded") != (tc.wantStderr != "") {
					t.Fatalf("answer = %s", stdout)
				}
				if !strings.Contains(stderr, tc.wantStderr) || (tc.wantStderr == "" && stderr != "") {
					t.Fatalf("stderr = %q", stderr)
				}
				if _, err := os.Stat(logFile); !os.IsNotExist(err) {
					t.Fatalf("log file: %v", err)
				}
			})
		}
	}
}

func TestHookAllowedCallIsNotRecorded(t *testing.T) {
	configFile, logFile := hookLogConfig(t, hookLogOn)
	stdout, _ := runRefusalHook(t, claudeClientName, configFile, `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}`)
	if !strings.Contains(stdout, `"allow"`) {
		t.Fatalf("answer = %s", stdout)
	}
	if _, err := os.Stat(logFile); !os.IsNotExist(err) {
		t.Fatalf("log file: %v", err)
	}
}

func TestHookRecordNote(t *testing.T) {
	on, logFile := hookLogConfig(t, hookLogOn)
	off, _ := hookLogConfig(t, "logging:\n  output: stdout\n")
	broken, _ := hookLogConfig(t, "logging:\n  output: nowhere\n")
	noFolder, _ := hookLogConfig(t, "logging:\n  output: file\n  file: missing/audit.jsonl\n  include_blocked: true\n")
	notAFile, folder := hookLogConfig(t, hookLogOn)
	if err := os.Mkdir(folder, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, config, want string }{
		{"recorded", on, "recorded in " + logFile},
		{"config keeps no log", off, "will not be recorded, because this config"},
		{"missing folder", noFolder, "cannot be written"},
		{"log is a folder", notAFile, "cannot be written"},
		{"broken config", broken, "will refuse every tool call"},
		{"no saved config", "", "run pipelock init, then pipelock claude setup again"},
	} {
		if got := hookRecordNote(tc.config, "pipelock claude setup"); !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q", tc.name, got)
		}
	}
	if _, err := os.Stat(logFile); !os.IsNotExist(err) {
		t.Fatalf("setup created the log: %v", err)
	}
}

// A rule that only warns did not refuse the call, so the advice must not name it.
func TestHookRefusalLeavesOutWarnOnlyRules(t *testing.T) {
	configFile, logFile := hookLogConfig(t, hookLogOn)
	data, err := os.ReadFile(filepath.Clean(configFile))
	if err != nil {
		t.Fatal(err)
	}
	withWarn := strings.Replace(string(data), "  rules:\n", "  rules:\n    - name: Only A Warning\n      tool_pattern: .*\n      arg_pattern: ssh\n      action: warn\n", 1)
	if err := os.WriteFile(configFile, []byte(withWarn), 0o600); err != nil {
		t.Fatal(err)
	}
	runRefusalHook(t, claudeClientName, configFile, `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"cat ~/.ssh/id_rsa"}}`)
	line, err := os.ReadFile(filepath.Clean(logFile))
	if err != nil {
		t.Fatal(err)
	}
	var row map[string]any
	if err := json.Unmarshal(line, &row); err != nil {
		t.Fatal(err)
	}
	if hint, _ := row["remediation_hint"].(string); !strings.Contains(hint, "Credential File Access") || strings.Contains(hint, "Only A Warning") {
		t.Fatalf("hint = %q", hint)
	}
}

// When a secret and another check both refuse a call, changing the other
// check's setting cannot lift the refusal, so it must not be the advice.
func TestHookRefusalNamesTheSecretBeforeAnotherCheck(t *testing.T) {
	awsKey := "AKIA" + "IOSFODNN7EXAMPLE"
	for _, tc := range []struct{ name, query, wantScanner string }{
		{"secret", "k=" + awsKey, scanner.ScannerCoreDLP},
		{"decode limit", "x=%" + strings.Repeat("25", 505) + "41", scanner.ScannerCoreDLP},
		{"neither", "q=1", scanner.ScannerAllowlist},
	} {
		t.Run(tc.name, func(t *testing.T) {
			configFile, logFile := hookLogConfig(t, "mode: strict\napi_allowlist:\n  - other.vendor.example\n"+hookLogOn)
			runRefusalHook(t, claudeClientName, configFile, `{"hook_event_name":"PreToolUse","tool_name":"WebFetch","tool_input":{"url":"https://api.vendor.example/?`+tc.query+`"}}`)
			data, err := os.ReadFile(filepath.Clean(logFile))
			if err != nil {
				t.Fatal(err)
			}
			var row map[string]any
			if err := json.Unmarshal(data, &row); err != nil {
				t.Fatal(err)
			}
			hint, _ := row["remediation_hint"].(string)
			if row["scanner"] != tc.wantScanner || strings.Contains(hint, "allowlist") != (tc.wantScanner == scanner.ScannerAllowlist) {
				t.Fatalf("row = %v", row)
			}
		})
	}
}

func TestHookRefusalMixedAndInspectionLimitClassification(t *testing.T) {
	secret := "ghp_" + strings.Repeat("a1B2c3", 6)
	awsKey := "AKIA" + "IOSFODNN7EXAMPLE"

	t.Run("mixed policy and dlp keeps pattern and rule advice separate", func(t *testing.T) {
		for _, tc := range []struct {
			name, input string
		}{
			{"write policy then dlp", `{"hook_event_name":"PreToolUse","tool_name":"Write","tool_input":{"file_path":"/home/u/.ssh/id_rsa","content":"` + secret + `"}}`},
			{"bash dlp then policy", `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"cat ~/.ssh/id_rsa # ` + secret + `"}}`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				configFile, logFile := hookLogConfig(t, hookLogOn)
				stdout, _ := runRefusalHook(t, claudeClientName, configFile, tc.input)
				if !strings.Contains(stdout, `"deny"`) || hookEventID.FindStringSubmatch(stdout) == nil {
					t.Fatalf("answer = %s", stdout)
				}
				data, err := os.ReadFile(filepath.Clean(logFile))
				if err != nil {
					t.Fatal(err)
				}
				var row map[string]any
				if err := json.Unmarshal(data, &row); err != nil {
					t.Fatalf("unmarshal: %v: %s", err, data)
				}
				if got, _ := row["pattern"].(string); got != "GitHub Token" {
					t.Fatalf("pattern = %q, want %q (row=%v)", got, "GitHub Token", row)
				}
				hint, _ := row["remediation_hint"].(string)
				if !strings.Contains(hint, "Credential File Access") || strings.Contains(hint, "GitHub Token") {
					t.Fatalf("hint = %q, want only policy rule name", hint)
				}
			})
		}
	})

	t.Run("webfetch core dlp records clean pattern name", func(t *testing.T) {
		configFile, logFile := hookLogConfig(t, hookLogOn)
		input := `{"hook_event_name":"PreToolUse","tool_name":"WebFetch","tool_input":{"url":"https://api.vendor.example/?k=` + awsKey + `"}}`
		stdout, _ := runRefusalHook(t, claudeClientName, configFile, input)
		if !strings.Contains(stdout, `"deny"`) || hookEventID.FindStringSubmatch(stdout) == nil {
			t.Fatalf("answer = %s", stdout)
		}
		data, err := os.ReadFile(filepath.Clean(logFile))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte(awsKey)) {
			t.Fatalf("log leaked credential: %s", data)
		}
		var row map[string]any
		if err := json.Unmarshal(data, &row); err != nil {
			t.Fatalf("unmarshal: %v: %s", err, data)
		}
		if got, _ := row["pattern"].(string); got != "AWS Access ID" {
			t.Fatalf("pattern = %q, want %q", got, "AWS Access ID")
		}
		if _, hasHint := row["remediation_hint"]; hasHint {
			t.Fatalf("unexpected web-address remediation_hint on hook secret: %v", row["remediation_hint"])
		}
	})

	t.Run("webfetch url decode limit is unfinished not a secret", func(t *testing.T) {
		configFile, logFile := hookLogConfig(t, hookLogOn)
		// Nested percent encoding past ScannerQueryUnescapeMaxRounds (500) without any secret.
		encoded := strings.Repeat("25", 505) + "41"
		input := `{"hook_event_name":"PreToolUse","tool_name":"WebFetch","tool_input":{"url":"https://api.vendor.example/?x=%` + encoded + `"}}`
		stdout, _ := runRefusalHook(t, claudeClientName, configFile, input)
		if !strings.Contains(stdout, `"deny"`) || hookEventID.FindStringSubmatch(stdout) == nil {
			t.Fatalf("answer = %s", stdout)
		}
		data, err := os.ReadFile(filepath.Clean(logFile))
		if err != nil {
			t.Fatal(err)
		}
		var row map[string]any
		if err := json.Unmarshal(data, &row); err != nil {
			t.Fatalf("unmarshal: %v: %s", err, data)
		}
		if got, _ := row["block_class"].(string); got != audit.BlockClassInfrastructureError {
			t.Fatalf("block_class = %q, want %q (row=%v)", got, audit.BlockClassInfrastructureError, row)
		}
		if got, _ := row["pattern"].(string); got != "" {
			t.Fatalf("inspection limit mislabeled as secret pattern %q", got)
		}
		if hint, _ := row["remediation_hint"].(string); hint == "" {
			t.Fatalf("expected remediation_hint for inspection limit, got empty (row=%v)", row)
		}
	})

	t.Run("grep over credential dir records accurate reason without path", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home) // Windows
		if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o750); err != nil {
			t.Fatal(err)
		}
		configFile, logFile := hookLogConfig(t, hookLogOn)
		input, err := json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Grep", "tool_input": map[string]string{"path": home}})
		if err != nil {
			t.Fatal(err)
		}
		stdout, _ := runRefusalHook(t, claudeClientName, configFile, string(input))
		if !strings.Contains(stdout, `"deny"`) || hookEventID.FindStringSubmatch(stdout) == nil {
			t.Fatalf("answer = %s", stdout)
		}
		data, err := os.ReadFile(filepath.Clean(logFile))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte(home)) {
			t.Fatalf("log leaked path: %s", data)
		}
		var row map[string]any
		if err := json.Unmarshal(data, &row); err != nil {
			t.Fatalf("unmarshal: %v: %s", err, data)
		}
		if got, _ := row["reason"].(string); got != "the search target covers a credential directory" {
			t.Fatalf("reason = %q, want credential directory reason", got)
		}
	})
}

func TestHookRefusalExitCodeModeAndRelativeConfigLookup(t *testing.T) {
	t.Run("claude exit-code mode records refusal and exits 2", func(t *testing.T) {
		configFile, logFile := hookLogConfig(t, hookLogOn)
		cmd := &cobra.Command{}
		var out, errOut bytes.Buffer
		cmd.SetIn(strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"cat ~/.ssh/id_rsa"}}`))
		cmd.SetOut(&out)
		cmd.SetErr(&errOut)
		cmd.SetContext(t.Context())
		err := runClaudeHook(cmd, configFile, "", true)
		if err == nil || cliutil.ExitCodeOf(err) != 2 {
			t.Fatalf("err = %v, want exit code 2", err)
		}
		if out.Len() != 0 {
			t.Fatalf("expected empty stdout in --exit-code mode, got %q", out.String())
		}
		match := hookEventID.FindStringSubmatch(errOut.String())
		if match == nil || !strings.Contains(errOut.String(), "Do not retry it") {
			t.Fatalf("stderr = %q", errOut.String())
		}
		data, err := os.ReadFile(filepath.Clean(logFile))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(data, []byte(match[1])) {
			t.Fatalf("log missing event id %s: %s", match[1], data)
		}
	})

	t.Run("lookup omits --config only when the person's terminal finds the same file", func(t *testing.T) {
		home, xdg := t.TempDir(), t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home) // Windows
		t.Setenv("XDG_CONFIG_HOME", xdg)
		t.Setenv("PIPELOCK_CONFIG", "")
		saved := filepath.Join(home, ".config", "pipelock", "pipelock.yaml")
		if err := os.MkdirAll(filepath.Dir(saved), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(saved, []byte("mode: balanced\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Chdir(filepath.Dir(saved))
		h := hookRefusals{configFile: "pipelock.yaml"}
		if got := h.lookup("evt-1"); got != "pipelock explain event evt-1" {
			t.Fatalf("lookup = %q, want no --config flag", got)
		}
		// Only the agent's environment may have this variable.
		t.Setenv("PIPELOCK_CONFIG", saved)
		if got := h.lookup("evt-1"); !strings.Contains(got, "--config") {
			t.Fatalf("with PIPELOCK_CONFIG: lookup = %q, want --config", got)
		}
		t.Setenv("PIPELOCK_CONFIG", "")
		// explain event stops at an earlier location it cannot use.
		if err := os.MkdirAll(filepath.Join(xdg, "pipelock", "pipelock.yaml"), 0o750); err != nil {
			t.Fatal(err)
		}
		if got := h.lookup("evt-1"); !strings.Contains(got, "--config") {
			t.Fatalf("with an unusable earlier location: lookup = %q, want --config", got)
		}
	})

	t.Run("cursor bundle error tells agent to stop with event ID", func(t *testing.T) {
		dir := t.TempDir()
		rulesDir := filepath.Join(dir, "rules")
		if err := os.MkdirAll(filepath.Join(rulesDir, "broken-bundle"), 0o750); err != nil {
			t.Fatal(err)
		}
		cfg := filepath.Join(dir, "pipelock.yaml")
		body := "version: 1\nmode: strict\napi_allowlist: [api.vendor.example]\nrules:\n  rules_dir: " + rulesDir + "\n" + hookLogOn
		if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		stdout, _ := runRefusalHook(t, cursorClientName, cfg, `{"hook_event_name":"beforeShellExecution","command":"ls"}`)
		var resp cursorResponse
		if err := json.Unmarshal([]byte(stdout), &resp); err != nil {
			t.Fatalf("unmarshal: %v: %s", err, stdout)
		}
		match := hookEventID.FindStringSubmatch(resp.UserMessage)
		if resp.Permission != decisionDeny || match == nil {
			t.Fatalf("resp = %+v", resp)
		}
		if !strings.Contains(resp.AgentMessage, "Do not retry it") || !strings.Contains(resp.AgentMessage, match[1]) || strings.Contains(resp.AgentMessage, "broken-bundle") {
			t.Fatalf("agent_message = %q", resp.AgentMessage)
		}
	})
}

// The checks can fail to start after the config loads. That refusal is recorded
// without the error, which can name private files.
func TestHookRefusalWhenChecksCannotStart(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("file permissions do not stop this user from reading")
	}
	for _, client := range []string{claudeClientName, cursorClientName} {
		t.Run(client, func(t *testing.T) {
			dir := t.TempDir()
			secrets := filepath.Join(dir, "private-values")
			// The config accepts this file, but reading it fails.
			if err := os.WriteFile(secrets, []byte("a-private-value\n"), 0o200); err != nil {
				t.Fatal(err)
			}
			configFile, logFile := hookLogConfig(t, "dlp:\n  secrets_file: "+secrets+"\n"+hookLogOn)
			input := `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}`
			if client == cursorClientName {
				input = `{"hook_event_name":"beforeShellExecution","command":"ls"}`
			}
			stdout, _ := runRefusalHook(t, client, configFile, input)
			data, err := os.ReadFile(filepath.Clean(logFile))
			if err != nil {
				t.Fatalf("%v; answer = %s", err, stdout)
			}
			if !strings.Contains(stdout, `"deny"`) || hookEventID.FindString(stdout) == "" || !strings.Contains(string(data), "the checks could not start") {
				t.Fatalf("answer = %s\nlog = %s", stdout, data)
			}
			if strings.Contains(stdout+string(data), "private-values") {
				t.Fatalf("the error names a private file: %s\n%s", stdout, data)
			}
		})
	}
}

// The client must hear the refusal even when the log never answers.
func TestHookRecordDoesNotHoldUpTheRefusal(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	for name, write := range map[string]func(string, audit.HookRefusal) error{
		"stuck": func(string, audit.HookRefusal) error { <-release; return nil },
		"crash": func(string, audit.HookRefusal) error { panic("disk") },
	} {
		t.Run(name, func(t *testing.T) {
			var stderr bytes.Buffer
			h := hookRefusals{stderr: &stderr, client: claudeClientName, tool: "Bash", write: write}
			h.logging.Output, h.logging.File, h.logging.IncludeBlocked = "file", "audit.jsonl", true
			answered := make(chan hookRecord, 1)
			go func() { answered <- h.recordProblem("reason") }()
			select {
			case record := <-answered:
				if !record.failed || record.id != "" || !strings.Contains(stderr.String(), "could not be recorded") {
					t.Fatalf("record = %+v, stderr = %q", record, stderr.String())
				}
			case <-time.After(testwait.Deadline(5 * hookaudit.Deadline)):
				t.Fatal("the refusal waited for the audit log")
			}
		})
	}
}

func TestHookRecordDoesNotAppendAfterConfigLookupDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var stderr bytes.Buffer
		written := false
		h := hookRefusals{stderr: &stderr, write: func(string, audit.HookRefusal) error {
			written = true
			return nil
		}}
		release := make(chan struct{})
		record := h.recordWithLogging(audit.HookRefusal{}, func() config.LoggingConfig {
			<-release
			return config.LoggingConfig{Output: "file", File: "audit.jsonl", IncludeBlocked: true}
		})
		close(release)
		synctest.Wait()
		if !record.failed || record.id != "" || !strings.Contains(stderr.String(), "took too long") {
			t.Fatalf("record = %+v, stderr = %q", record, stderr.String())
		}
		if written {
			t.Fatal("a config lookup that completed after the deadline started a write")
		}
	})
}

// explain event refuses names reserved for signed receipts, so an ID recorded
// there could never be looked up.
func TestHookRefusalSkipsALogNamedLikeReceipts(t *testing.T) {
	name := "audit.receipt-v3.jsonl"
	configFile, _ := hookLogConfig(t, strings.Replace(hookLogOn, "audit.jsonl", name, 1))
	stdout, stderr := runRefusalHook(t, claudeClientName, configFile, `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"cat ~/.ssh/id_rsa"}}`)
	if !strings.Contains(stdout, `"deny"`) || strings.Contains(stdout, "event ID") || !strings.Contains(stderr, "could not be recorded") {
		t.Fatalf("answer = %s\nstderr = %s", stdout, stderr)
	}
	if note := hookRecordNote(configFile, "pipelock claude setup"); !strings.Contains(note, "will not be recorded") {
		t.Fatalf("note = %q", note)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(configFile), name)); !os.IsNotExist(err) {
		t.Fatalf("log file: %v", err)
	}
}
