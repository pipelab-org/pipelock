// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func requireHookJSONEqual(t *testing.T, got []byte, want string) {
	t.Helper()
	decode := func(data []byte) any {
		t.Helper()
		var value any
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.UseNumber()
		if err := decoder.Decode(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	if !reflect.DeepEqual(decode(got), decode([]byte(want))) {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func runHookSettingsCommand(t *testing.T, cmd *cobra.Command, args ...string) string {
	t.Helper()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs(args)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func readHookSettingsTestFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestClaudeHookFailureSettings(t *testing.T) {
	const block = `"onFailure": "block"`
	const userHooks = `{"type":"command","command":"user-check","onFailure":"continue","args":["--check"],"async":false,"if":"Bash(ls *)","shell":"bash","statusMessage":null},
		{"type":"http","url":"https://api.vendor.example","headers":{"X-Test":"value"}},
		{"type":"mcp_tool","server":"example","tool":"inspect","extra":9007199254740993},
		{"type":"prompt","prompt":"Inspect the action","model":null}`
	const other = `"FutureEvent":[{"hooks":[{"type":"future","extra":null}],"extra":9007199254740993}],"Empty":[],"Null":null`
	const original = `{"hooks":{"PreToolUse":[{"matcher":".*","groupExtra":null,"hooks":[` + userHooks + `]}],` + other + `},"extra":9007199254740993}`
	const installed = `{"hooks":{"PreToolUse":[{"matcher":".*","groupExtra":null,"hooks":[{"type":"command","command":"/usr/bin/pipelock claude hook","timeout":10},` + userHooks + `]}],` + other + `},"extra":9007199254740993}`

	for _, tc := range []struct {
		name, seed string
	}{
		{name: "fresh"},
		{name: "upgrade", seed: installed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("HOME", dir)
			t.Setenv("USERPROFILE", dir)
			settingsDir := filepath.Join(dir, ".claude")
			path := filepath.Join(settingsDir, "settings.json")
			if tc.seed != "" {
				if err := os.MkdirAll(settingsDir, 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(tc.seed), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			dryRun := runHookSettingsCommand(t, claudeSetupCmd(), "--dry-run")
			output := dryRun[strings.IndexByte(dryRun, '\n')+1:]
			runHookSettingsCommand(t, claudeSetupCmd())
			first := readHookSettingsTestFile(t, path)
			if !bytes.Equal(first, []byte(output)) {
				t.Error("dry-run JSON differs from installed JSON")
			}
			if !bytes.Contains(first, []byte(block)) {
				t.Errorf("missing failure policy in %s", first)
			}
			runHookSettingsCommand(t, claudeSetupCmd())
			if !bytes.Equal(first, readHookSettingsTestFile(t, path)) {
				t.Error("second setup changed JSON")
			}
			if tc.seed != "" {
				// Reuse the generated command and check its position among the user hooks.
				parsed, _, err := parseClaudeSettingsRaw(first)
				if err != nil {
					t.Fatal(err)
				}
				groups := parsed.Hooks[claudeHookEventPreToolUse]
				if len(groups) != 1 || len(groups[0].Hooks) != 5 || !isClaudePipelockHook(groups[0].Hooks[0]) {
					t.Fatalf("old hook was not upgraded in place: %s", first)
				}
			}
			runHookSettingsCommand(t, claudeRemoveCmd())
			want := `{"hooks":{}}`
			if tc.seed != "" {
				want = original
			}
			requireHookJSONEqual(t, readHookSettingsTestFile(t, path), want)
		})
	}
	t.Run("remove legacy entry directly", func(t *testing.T) {
		dir := t.TempDir()
		t.Chdir(dir)
		if err := os.Mkdir(".claude", 0o750); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(".claude", "settings.json")
		if err := os.WriteFile(path, []byte(installed), 0o600); err != nil {
			t.Fatal(err)
		}
		runHookSettingsCommand(t, claudeRemoveCmd(), "--project")
		requireHookJSONEqual(t, readHookSettingsTestFile(t, path), original)
	})
}

func TestCursorHookFailureSettings(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.Mkdir(".cursor", 0o750); err != nil {
		t.Fatal(err)
	}
	const existing = `{"version":1,"extra":9007199254740993,"hooks":{"stop":[{"type":"prompt","prompt":"Summarize","model":null}],"beforeShellExecution":[{"command":"user-check","failClosed":false,"matcher":"echo","unknown":null}],"other":null}}`
	path := filepath.Join(".cursor", "hooks.json")
	if err := os.WriteFile(path, []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}
	runHookSettingsCommand(t, cursorInstallCmd(), "--project")
	data := readHookSettingsTestFile(t, path)
	if got := bytes.Count(data, []byte(`"failClosed": true`)); got != 3 {
		t.Errorf("found %d protected hooks, want 3", got)
	}
	runHookSettingsCommand(t, cursorRemoveCmd(), "--project")
	requireHookJSONEqual(t, readHookSettingsTestFile(t, path), existing)
}

// A field Pipelock does not use must not decide whether it can edit the file.
func TestHookSettingsKeepUserValuesOfAnyType(t *testing.T) {
	const user = `{"type":"command","command":"user-check","timeout":1.5,"onFailure":null}`
	for _, tc := range []struct {
		name, dir, file, existing string
		install, remove           func() *cobra.Command
	}{
		{"claude", ".claude", "settings.json", `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[` + user + `]}]}}`, claudeSetupCmd, claudeRemoveCmd},
		{"cursor", ".cursor", "hooks.json", `{"version":1,"hooks":{"beforeShellExecution":[` + user + `]}}`, cursorInstallCmd, cursorRemoveCmd},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			if err := os.Mkdir(tc.dir, 0o750); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(tc.dir, tc.file)
			if err := os.WriteFile(path, []byte(tc.existing), 0o600); err != nil {
				t.Fatal(err)
			}
			runHookSettingsCommand(t, tc.install(), "--project")
			runHookSettingsCommand(t, tc.remove(), "--project")
			requireHookJSONEqual(t, readHookSettingsTestFile(t, path), tc.existing)
		})
	}
}
