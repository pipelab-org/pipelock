// Copyright 2026 Pipelab
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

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

var hookEventID = regexp.MustCompile(`explain event ([0-9a-f-]{36})`)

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
		{"cursor unknown event", cursorClientName, `{"hook_event_name":"` + secret + `"}`, "Cursor: tool", "the tool call could not be checked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			configFile, logFile := hookLogConfig(t, hookLogOn)
			stdout, _ := runRefusalHook(t, tc.client, configFile, tc.input)
			match := hookEventID.FindStringSubmatch(stdout)
			if !strings.Contains(stdout, `"deny"`) || match == nil || !strings.Contains(stdout, "Do not retry it") {
				t.Fatalf("answer = %s", stdout)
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
	const refused = `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"cat ~/.ssh/id_rsa"}}`
	for _, tc := range []struct {
		name, logging, wantStderr string
	}{
		{"no log file", "logging:\n  output: stdout\n", ""},
		{"blocks left out", "logging:\n  output: file\n  file: audit.jsonl\n  include_blocked: false\n", ""},
		{"log cannot be written", "logging:\n  output: file\n  file: missing/audit.jsonl\n  include_blocked: true\n", "could not be recorded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			configFile, logFile := hookLogConfig(t, tc.logging)
			stdout, stderr := runRefusalHook(t, claudeClientName, configFile, refused)
			if !strings.Contains(stdout, `"deny"`) || strings.Contains(stdout, "explain event") {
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
	for _, tc := range []struct{ name, config, want string }{
		{"recorded", on, "recorded in " + logFile},
		{"config keeps no log", off, "will not be recorded, because this config"},
		{"broken config", broken, "will refuse every tool call"},
		{"no saved config", "", "run pipelock init, then pipelock claude setup again"},
	} {
		if got := hookRecordNote(tc.config, "pipelock claude setup"); !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q", tc.name, got)
		}
	}
}
