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

// Settings Pipelock cannot understand stop the command and stay as they were.
func TestHookSettingsRefuseUnreadableFiles(t *testing.T) {
	type agent struct {
		dir, file       string
		install, remove func() *cobra.Command
	}
	claude := agent{".claude", "settings.json", claudeSetupCmd, claudeRemoveCmd}
	cursor := agent{".cursor", "hooks.json", cursorInstallCmd, cursorRemoveCmd}
	for _, tc := range []struct {
		name, contents string
		agent          agent
	}{
		{"claude not an object", `null`, claude},
		{"claude group is a string", `{"hooks":{"PreToolUse":["x"]}}`, claude},
		{"claude hook is a string", `{"hooks":{"PreToolUse":[{"hooks":["x"]}]}}`, claude},
		{"cursor version is a string", `{"version":"1","hooks":{}}`, cursor},
		{"cursor hooks is a string", `{"version":1,"hooks":"x"}`, cursor},
		{"cursor hook is a string", `{"version":1,"hooks":{"stop":["x"]}}`, cursor},
		{"cursor legacy hook is a string", `{"hooks":["x"]}`, cursor},
		{"cursor legacy event is missing", `{"hooks":[{"command":"x"}]}`, cursor},
		{"cursor legacy event is null", `{"hooks":[{"event":null,"command":"x"}]}`, cursor},
		{"cursor legacy event is a number", `{"hooks":[{"event":1,"command":"x"}]}`, cursor},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			if err := os.Mkdir(tc.agent.dir, 0o750); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(tc.agent.dir, tc.agent.file)
			if err := os.WriteFile(path, []byte(tc.contents), 0o600); err != nil {
				t.Fatal(err)
			}
			for name, cmd := range map[string]*cobra.Command{"install": tc.agent.install(), "remove": tc.agent.remove()} {
				cmd.SetOut(&bytes.Buffer{})
				cmd.SetErr(&bytes.Buffer{})
				cmd.SetArgs([]string{"--project"})
				if err := cmd.Execute(); err == nil {
					t.Errorf("%s accepted %s", name, tc.contents)
				}
			}
			if got := readHookSettingsTestFile(t, path); string(got) != tc.contents {
				t.Errorf("file changed to %s", got)
			}
		})
	}
}

func TestClaudeSettingsKeepNullGroup(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.Mkdir(".claude", 0o750); err != nil {
		t.Fatal(err)
	}
	const existing = `{"hooks":{"PreToolUse":[null,{"matcher":"Bash","hooks":[{"type":"command","command":"user-check"}]}]}}`
	path := filepath.Join(".claude", "settings.json")
	if err := os.WriteFile(path, []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}
	runHookSettingsCommand(t, claudeSetupCmd(), "--project")
	runHookSettingsCommand(t, claudeRemoveCmd(), "--project")
	requireHookJSONEqual(t, readHookSettingsTestFile(t, path), existing)
}

func TestClaudeHookFailurePolicy(t *testing.T) {
	const hook = `{"hooks":{"PreToolUse":[{"matcher":".*","hooks":[{"type":"command","command":"/usr/bin/pipelock claude hook%s"%s}]}]}}`
	fill := func(args, field string) string {
		return strings.Replace(strings.Replace(hook, "%s", args, 1), "%s", field, 1)
	}
	for _, tc := range []struct {
		name, contents, repair string
		link                   string
		installed, wantErr     bool
	}{
		{name: "missing file"},
		{name: "other hooks only", contents: strings.Replace(fill("", ""), "pipelock claude hook", "user-check", 1)},
		{name: "blocks on failure", contents: fill("", `,"onFailure":"block"`), installed: true},
		{name: "no failure setting", contents: fill("", ""), installed: true, repair: "pipelock claude setup --project"},
		{name: "continue on failure", contents: fill("", `,"onFailure":"continue"`), installed: true, repair: "pipelock claude setup --project"},
		{name: "config path kept", contents: fill(" --config /etc/pipelock/p.yaml", ""), installed: true, repair: "pipelock claude setup --project --config /etc/pipelock/p.yaml"},
		{name: "omitted matcher", contents: strings.Replace(fill("", `,"onFailure":"block"`), `"matcher":".*",`, "", 1), installed: true},
		{name: "harmless fields", contents: fill("", `,"onFailure":"block","async":false,"asyncRewake":null,"if":""`), installed: true},
		{name: "background", contents: fill("", `,"onFailure":"block","async":true`), installed: true, repair: "pipelock claude setup --project"},
		{name: "background with rewake", contents: fill("", `,"onFailure":"block","asyncRewake":true`), installed: true, repair: "pipelock claude setup --project"},
		{name: "conditional", contents: fill("", `,"onFailure":"block","if":"Bash(git *)"`), installed: true, repair: "pipelock claude setup --project"},
		{name: "one tool only", contents: strings.Replace(fill("", `,"onFailure":"block"`), ".*", "Bash", 1), installed: true, repair: "pipelock claude setup --project"},
		{name: "all hooks disabled", contents: strings.Replace(fill("", `,"onFailure":"block"`), "{", `{"disableAllHooks":true,`, 1), installed: true, wantErr: true},
		{name: "hooks not disabled", contents: strings.Replace(fill("", `,"onFailure":"block"`), "{", `{"disableAllHooks":false,`, 1), installed: true},
		{name: "hooks with different configs", contents: strings.Replace(fill("", `,"onFailure":"block"`), `"hooks":[{"type"`, `"hooks":[{"type":"command","command":"/usr/bin/pipelock claude hook --config /etc/other.yaml"},{"type"`, 1), installed: true, wantErr: true},
		{name: "same config quoted differently", contents: strings.Replace(fill(" --config /etc/p.yaml", `,"onFailure":"block"`), `"hooks":[{"type"`, `"hooks":[{"type":"command","command":"/usr/bin/pipelock claude hook --config '/etc/p.yaml'","onFailure":"block"},{"type"`, 1), installed: true},
		{name: "folded hooks spelling", contents: strings.Replace(fill("", ""), `"hooks":[{`, `"hookſ":[{`, 1), wantErr: true},
		{name: "two matcher spellings", contents: strings.Replace(fill("", ""), `"matcher":".*"`, `"matcher":"Bash","Matcher":".*"`, 1), wantErr: true},
		{name: "symlinked settings", contents: fill("", ""), link: "real.json", installed: true, repair: "pipelock claude setup --project"},
		{name: "dangling symlink", link: "gone.json", wantErr: true},
		{name: "empty file", contents: " "},
		{name: "malformed", contents: "{", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setClaudeManagedSettings(t)
			isolateHome(t)
			t.Setenv("CLAUDE_CONFIG_DIR", "")
			t.Chdir(t.TempDir())
			if err := os.Mkdir(".claude", 0o750); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(".claude", "settings.json")
			target := path
			if tc.link != "" {
				target = filepath.Join(".claude", tc.link)
				if err := os.Symlink(tc.link, path); err != nil {
					t.Skipf("symlinks unavailable: %v", err)
				}
			}
			if tc.contents != "" {
				if err := os.WriteFile(target, []byte(strings.TrimSpace(tc.contents)), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got, repair, installed, err := ClaudeHookFailurePolicy(true)
			if got != path || repair != tc.repair || installed != tc.installed || (err != nil) != tc.wantErr {
				t.Fatalf("got path %q repair %q installed %t err %v", got, repair, installed, err)
			}
		})
	}
}

func TestClaudeHookArgumentBoundaries(t *testing.T) {
	setClaudeManagedSettings(t)
	dir := t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", dir)
	const prefix = "pipelock claude hook --config "
	first := prefix + shellQuote("policy --settings-dir "+dir)
	second := prefix + "policy --settings-dir " + shellQuote(dir)
	data, err := json.Marshal(claudeSettings{Hooks: map[string][]claudeMatcherGroup{
		claudeHookEventPreToolUse: {{Hooks: []claudeHookEntry{
			{Type: "command", Command: first},
			{Type: "command", Command: second},
		}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "settings.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, repair, installed, err := ClaudeHookFailurePolicy(false); !installed || repair != "" || err == nil || !strings.Contains(err.Error(), "hooks differ") {
		t.Fatalf("expected conflicting policies, got installed=%v repair=%q err=%v", installed, repair, err)
	}
}

// setClaudeManagedSettings points managed settings away from the real machine.
func setClaudeManagedSettings(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "managed-settings.json")
	previous := claudeManagedSettingsPath
	claudeManagedSettingsPath = func() string { return path }
	t.Cleanup(func() { claudeManagedSettingsPath = previous })
	return path
}

func TestClaudeHooksDisabledBy(t *testing.T) {
	const on = `{"disableAllHooks":true}`
	for _, tc := range []struct{ name, contents, file string }{
		{"no files", "", "user"},
		{"unset", `{}`, "project"},
		{"false", `{"disableAllHooks":false}`, "local"},
		{"null", `{"disableAllHooks":null}`, "user"},
		{"not JSON", `{`, "local"},
		{"beside hooks of another shape", `{"hooks":{"PreToolUse":"x"},"disableAllHooks":true}`, "local"},
		{"hooks of another shape", `{"hooks":{"PreToolUse":"x"}}`, "local"},
		{"user", on, "user"},
		{"moved user directory", on, "moved"},
		{"project", on, "project"},
		{"local", on, "local"},
		{"managed", on, "managed"},
		{"managed drop-in", on, "drop-in"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			managed := setClaudeManagedSettings(t)
			home, moved := isolateHome(t), t.TempDir()
			t.Setenv("CLAUDE_CONFIG_DIR", "")
			t.Chdir(t.TempDir())
			if tc.file == "moved" {
				t.Setenv("CLAUDE_CONFIG_DIR", moved)
			}
			path := map[string]string{
				"user":    filepath.Join(home, ".claude", "settings.json"),
				"moved":   filepath.Join(moved, "settings.json"),
				"project": filepath.Join(".claude", "settings.json"),
				"local":   filepath.Join(".claude", "settings.local.json"),
				"managed": managed,
				"drop-in": filepath.Join(filepath.Dir(managed), "managed-settings.d", "10-hooks.json"),
			}[tc.file]
			if tc.contents != "" {
				if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(tc.contents), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want, wantUnread := "", ""
			switch {
			case strings.Contains(tc.contents, `"disableAllHooks":true`):
				want = path
			case tc.contents == "{":
				wantUnread = path
			}
			if got, unread := claudeHooksDisabledBy(); got != want || unread != wantUnread {
				t.Fatalf("disabled by %q, unread %q, want %q and %q", got, unread, want, wantUnread)
			}
		})
	}
}

func TestClaudeHooksDisabledByUnreadableDropIns(t *testing.T) {
	dropIns := filepath.Join(filepath.Dir(setClaudeManagedSettings(t)), "managed-settings.d")
	isolateHome(t)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Chdir(t.TempDir())
	if err := os.Mkdir(dropIns, 0o000); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadDir(dropIns); err == nil {
		t.Skip("this user can read a folder without permission")
	}
	if source, unread := claudeHooksDisabledBy(); source != "" || unread != dropIns {
		t.Fatalf("disabled by %q, unread %q, want %q", source, unread, dropIns)
	}
}

// Claude Code reads its user settings from CLAUDE_CONFIG_DIR when that is set.
func TestClaudeHookFailurePolicyMovedConfig(t *testing.T) {
	setClaudeManagedSettings(t)
	home := isolateHome(t)
	t.Chdir(t.TempDir())
	dir := filepath.Join(home, ".claude")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	const hook = `{"hooks":{"PreToolUse":[{"matcher":".*","hooks":[{"type":"command","command":"/usr/bin/pipelock claude hook","onFailure":"block"}]}]}}`
	if err := os.WriteFile(filepath.Join(dir, "settings.json"), []byte(hook), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := map[string]bool{"": false, dir: false, dir + string(filepath.Separator): false, t.TempDir(): true, filepath.Join(home, "missing"): true}
	link := filepath.Join(t.TempDir(), "claude")
	if err := os.Symlink(dir, link); err == nil {
		cases[link] = false
	}
	for configDir, wantErr := range cases {
		t.Setenv("CLAUDE_CONFIG_DIR", configDir)
		_, repair, installed, err := ClaudeHookFailurePolicy(false)
		if !installed || repair != "" || (err != nil) != wantErr || wantErr && !strings.Contains(err.Error(), "CLAUDE_CONFIG_DIR") {
			t.Fatalf("CLAUDE_CONFIG_DIR %q: installed %t, repair %q, err %v", configDir, installed, repair, err)
		}
	}
}

func TestClaudeCustomSettingsDir(t *testing.T) {
	home := isolateHome(t)
	t.Setenv("USERPROFILE", home)
	t.Chdir(t.TempDir())
	setClaudeManagedSettings(t)
	run := func(args ...string) string {
		t.Helper()
		cmd := ClaudeCmd()
		var buf bytes.Buffer
		cmd.SetOut(&buf)
		cmd.SetArgs(args)
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		return buf.String()
	}
	custom := filepath.Join(home, "other profile")
	active := filepath.Join(custom, "settings.json")
	legacy := filepath.Join(home, ".claude", "settings.json")
	t.Setenv("CLAUDE_CONFIG_DIR", custom)
	run("setup", "--global")
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatalf("unexpected default settings: %v", err)
	}
	data, err := os.ReadFile(filepath.Clean(active))
	if err != nil || !bytes.Contains(data, []byte("claude hook")) {
		t.Fatalf("custom settings: %s, %v", data, err)
	}
	const hook = `{"theme":"dark","hooks":{"PreToolUse":[{"matcher":".*","hooks":[{"type":"command","command":"/usr/bin/pipelock claude hook","onFailure":"block"}]}]}}`
	for _, path := range []string{active, legacy} {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(hook), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if path, repair, installed, err := ClaudeHookFailurePolicy(false); path != active || repair != "" || !installed || err != nil {
		t.Fatalf("doctor: %s %s %t %v", path, repair, installed, err)
	}
	out := run("remove", "--dry-run")
	if !strings.Contains(out, active) || !strings.Contains(out, legacy) {
		t.Fatal(out)
	}
	run("remove", "--global")
	for _, path := range []string{active, legacy} {
		data, err := os.ReadFile(filepath.Clean(path))
		if err != nil || bytes.Contains(data, []byte("claude hook")) || !bytes.Contains(data, []byte("dark")) {
			t.Fatalf("%s: %s, %v", path, data, err)
		}
	}
	t.Setenv("CLAUDE_CONFIG_DIR", "relative")
	for _, action := range []string{"setup", "remove"} {
		cmd := ClaudeCmd()
		cmd.SetArgs([]string{action})
		if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "CLAUDE_CONFIG_DIR") {
			t.Fatalf("%s: %v", action, err)
		}
		run(action, "--project")
	}
}

// An install made before CLAUDE_CONFIG_DIR was honored must still be reported,
// against its own file, with a remedy that keeps its policy file.
func TestClaudeHookFailurePolicyOldInstall(t *testing.T) {
	setClaudeManagedSettings(t)
	home := isolateHome(t)
	t.Setenv("USERPROFILE", home)
	t.Chdir(t.TempDir())
	custom := filepath.Join(home, "profile")
	legacy := filepath.Join(home, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(legacy), 0o750); err != nil {
		t.Fatal(err)
	}
	const hook = `{"hooks":{"PreToolUse":[{"matcher":".*","hooks":[{"type":"command","command":"/usr/bin/pipelock claude hook --config /srv/strict.yaml","onFailure":"block"}]}]}}`
	for _, tc := range []struct {
		name, env, contents, want string
		installed                 bool
	}{
		{"absolute", custom, hook, "pipelock claude setup --global --config " + shellQuote("/srv/strict.yaml"), true},
		{"relative", "profile", hook, "CLAUDE_CONFIG_DIR must be an absolute path", true},
		{"unparseable", custom, "{", "parsing settings", false},
		{"relative unparseable", "profile", "{", "CLAUDE_CONFIG_DIR", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("CLAUDE_CONFIG_DIR", tc.env)
			if err := os.WriteFile(legacy, []byte(tc.contents), 0o600); err != nil {
				t.Fatal(err)
			}
			path, repair, installed, err := ClaudeHookFailurePolicy(false)
			if path != legacy || repair != "" || installed != tc.installed || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("path %q, repair %q, installed %t, err %v", path, repair, installed, err)
			}
		})
	}
}

// Without a home directory there is no earlier install to look for, so an
// absolute CLAUDE_CONFIG_DIR must still work on its own.
func TestClaudeCustomSettingsDirWithoutHome(t *testing.T) {
	setClaudeManagedSettings(t)
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")
	t.Chdir(t.TempDir())
	custom := t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", custom)
	if _, _, installed, err := ClaudeHookFailurePolicy(false); installed || err != nil {
		t.Fatalf("doctor: installed %t, err %v", installed, err)
	}
	cmd := ClaudeCmd()
	cmd.SetArgs([]string{"remove"})
	cmd.SetOut(&bytes.Buffer{})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("remove: %v", err)
	}
	link := filepath.Join(custom, "settings.json")
	if err := os.Symlink("missing.json", link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	cmd = ClaudeCmd()
	cmd.SetArgs([]string{"setup", "--global"})
	cmd.SetOut(&bytes.Buffer{})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "repair the link") {
		t.Fatalf("expected refusal for a dangling link without a home, got %v", err)
	}
	if dest, err := os.Readlink(link); err != nil || dest != "missing.json" {
		t.Fatalf("link changed: %q, %v", dest, err)
	}
}

// remove must not rewrite a file it has nothing to take out of, and must treat
// two names for one directory as one.
func TestClaudeRemoveLeavesUnaffectedFiles(t *testing.T) {
	home := isolateHome(t)
	t.Setenv("USERPROFILE", home)
	dir := filepath.Join(home, ".claude")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "settings.json")
	remove := func(args ...string) string {
		t.Helper()
		cmd := ClaudeCmd()
		var buf bytes.Buffer
		cmd.SetOut(&buf)
		cmd.SetArgs(append([]string{"remove"}, args...))
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		return buf.String()
	}

	const other = `{"theme":"dark"}`
	if err := os.WriteFile(path, []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
	remove()
	if data, err := os.ReadFile(filepath.Clean(path)); err != nil || string(data) != other {
		t.Fatalf("rewritten: %s, %v", data, err)
	}
	if _, err := os.Stat(path + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("unexpected backup: %v", err)
	}

	link := filepath.Join(t.TempDir(), "claude")
	if err := os.Symlink(dir, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	const hook = `{"hooks":{"PreToolUse":[{"matcher":".*","hooks":[{"type":"command","command":"/usr/bin/pipelock claude hook"}]}]}}`
	if err := os.WriteFile(path, []byte(hook), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLAUDE_CONFIG_DIR", link)
	if out := remove("--dry-run"); strings.Count(out, "Would write to") != 1 || strings.Contains(out, "No Pipelock hooks") {
		t.Fatal(out)
	}

	// An atomic rewrite of one hard link leaves the other name unchanged.
	custom := t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", custom)
	otherPath := filepath.Join(custom, "settings.json")
	if err := os.Link(path, otherPath); err != nil {
		t.Skipf("hard links unavailable: %v", err)
	}
	remove("--global")
	for _, file := range []string{path, otherPath} {
		if bytes.Contains(readHookSettingsTestFile(t, file), []byte("claude hook")) {
			t.Fatalf("hook remains in %s", file)
		}
	}
}

func TestClaudeRemoveSharedSettingsFile(t *testing.T) {
	for _, customIsLink := range []bool{true, false} {
		home := isolateHome(t)
		t.Setenv("USERPROFILE", home)
		custom := t.TempDir()
		t.Setenv("CLAUDE_CONFIG_DIR", custom)
		def := filepath.Join(home, ".claude")
		if err := os.MkdirAll(def, 0o750); err != nil {
			t.Fatal(err)
		}
		link, target := filepath.Join(custom, "settings.json"), filepath.Join(def, "settings.json")
		if !customIsLink {
			link, target = target, link
		}
		const hook = `{"theme":"dark","hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"/usr/bin/pipelock claude hook"}]}]}}`
		if err := os.WriteFile(target, []byte(hook), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		for _, args := range [][]string{{"remove", "--dry-run"}, {"remove", "--global"}, {"setup", "--global"}, {"remove", "--global"}} {
			cmd := ClaudeCmd()
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetArgs(args)
			if err := cmd.Execute(); err != nil {
				t.Fatal(err)
			}
			if dest, err := os.Readlink(link); err != nil || dest != target {
				t.Fatalf("shared settings link changed: %q, %v", dest, err)
			}
			if args[1] == "--dry-run" && (strings.Count(out.String(), "Would write") != 1 || !strings.Contains(out.String(), target)) {
				t.Fatalf("expected one target: %s", out.String())
			}
		}
		data, err := os.ReadFile(filepath.Clean(target))
		if err != nil || bytes.Contains(data, []byte("claude hook")) || !bytes.Contains(data, []byte("dark")) {
			t.Fatalf("shared settings: %s, %v", data, err)
		}
	}
}

// A link can be created before the settings file it shares. Setup must create
// that file, not replace the link and split the two profiles.
func TestClaudeSetupSharedSettingsNotCreatedYet(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		defaultIsLink, relative    bool
		customDirIsLink, noDefault bool
	}{
		{name: "custom links to default"},
		{name: "no default directory", noDefault: true},
		{name: "relative link", relative: true},
		{name: "relative link in linked directory", relative: true, customDirIsLink: true},
		{name: "default links to custom", defaultIsLink: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := isolateHome(t)
			t.Setenv("USERPROFILE", home)
			def := filepath.Join(home, ".claude")
			custom := filepath.Join(home, "nested", "profile")
			dirs := []string{custom}
			if !tc.noDefault {
				dirs = append(dirs, def)
			}
			for _, dir := range dirs {
				if err := os.MkdirAll(dir, 0o750); err != nil {
					t.Fatal(err)
				}
			}
			link, target := filepath.Join(custom, "settings.json"), filepath.Join(def, "settings.json")
			if tc.defaultIsLink {
				link, target = target, link
			}
			dest := target
			if tc.relative {
				dest = filepath.Join("..", "..", ".claude", "settings.json")
			}
			if err := os.Symlink(dest, link); err != nil {
				t.Skipf("symlinks unavailable: %v", err)
			}
			if tc.customDirIsLink {
				alias := filepath.Join(home, "alias")
				if err := os.Symlink(custom, alias); err != nil {
					t.Fatal(err)
				}
				custom = alias
			}
			t.Setenv("CLAUDE_CONFIG_DIR", custom)
			for _, action := range []string{"setup", "remove"} {
				cmd := ClaudeCmd()
				cmd.SetOut(&bytes.Buffer{})
				cmd.SetArgs([]string{action, "--global"})
				if err := cmd.Execute(); err != nil {
					t.Fatal(err)
				}
				if got, err := os.Readlink(link); err != nil || got != dest {
					t.Fatalf("%s changed the link: %q, %v", action, got, err)
				}
				data, err := os.ReadFile(filepath.Clean(target))
				if err != nil || bytes.Contains(data, []byte("claude hook")) != (action == "setup") {
					t.Fatalf("%s: shared settings: %s, %v", action, data, err)
				}
			}
		})
	}
}

func TestClaudeCustomProfileControlFiles(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", dir)
	for _, tc := range []struct{ tool, path, want string }{
		{"Write", "settings.json", decisionDeny},
		{"Edit", "settings.json", decisionDeny},
		{"Write", "settings.local.json", decisionDeny},
		{"Write", "hooks/pre", decisionDeny},
		{"Write", "settings.json.example", decisionAllow},
		{"Write", "other/settings.json", decisionAllow},
	} {
		payload, err := json.Marshal(map[string]any{
			"tool_name": tc.tool, "hook_event_name": "PreToolUse",
			"tool_input": map[string]string{"file_path": filepath.Join(dir, tc.path), "content": "test", "old_string": "one", "new_string": "two"},
		})
		if err != nil {
			t.Fatal(err)
		}
		got, err := runClaudeHookDecision(t, string(payload))
		if err != nil || got != tc.want {
			t.Errorf("%s %s: got %s, %v, want %s", tc.tool, tc.path, got, err, tc.want)
		}
	}
}

func TestClaudeSharedExternalSettings(t *testing.T) {
	home := isolateHome(t)
	t.Setenv("USERPROFILE", home)
	custom := t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", custom)
	target := filepath.Join(t.TempDir(), "shared.json")
	const contents = `{"theme":"dark"}`
	if err := os.WriteFile(target, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{custom, filepath.Join(home, ".claude")} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(dir, "settings.json")); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
	}
	for _, action := range []string{"setup", "remove"} {
		cmd := ClaudeCmd()
		cmd.SetArgs([]string{action})
		if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "shared settings") {
			t.Fatalf("%s: %v", action, err)
		}
	}
	if data, err := os.ReadFile(filepath.Clean(target)); err != nil || string(data) != contents {
		t.Fatalf("unexpected shared settings: %s, %v", data, err)
	}
}

func TestClaudeRemoveReportsEachBrokenProfile(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		badCustom, badDefault bool
	}{
		{"custom", true, false},
		{"default", false, true},
		{"both", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := isolateHome(t)
			t.Setenv("USERPROFILE", home)
			custom := t.TempDir()
			t.Setenv("CLAUDE_CONFIG_DIR", custom)
			legacy := filepath.Join(home, ".claude")
			if err := os.MkdirAll(legacy, 0o750); err != nil {
				t.Fatal(err)
			}
			files := map[string]bool{
				filepath.Join(custom, "settings.json"): tc.badCustom,
				filepath.Join(legacy, "settings.json"): tc.badDefault,
			}
			for path, broken := range files {
				content := `{"theme":"dark","hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"/usr/bin/pipelock claude hook"}]}]}}`
				if broken {
					content = "{"
				}
				if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cmd := ClaudeCmd()
			cmd.SetArgs([]string{"remove", "--global"})
			cmd.SetOut(&bytes.Buffer{})
			err := cmd.Execute()
			if err == nil {
				t.Fatal("expected a settings error")
			}
			for path, broken := range files {
				if strings.Contains(err.Error(), path) != broken {
					t.Errorf("unexpected path reporting for %s: %v", path, err)
				}
				data, readErr := os.ReadFile(filepath.Clean(path))
				if readErr != nil {
					t.Fatal(readErr)
				}
				if broken {
					if string(data) != "{" {
						t.Errorf("overwrote malformed settings in %s", path)
					}
				} else if bytes.Contains(data, []byte("claude hook")) || !bytes.Contains(data, []byte("dark")) {
					t.Errorf("unexpected settings in %s: %s", path, data)
				}
			}
		})
	}
}

func TestClaudeHookFailurePolicyProfileFallback(t *testing.T) {
	managed := setClaudeManagedSettings(t)
	home := isolateHome(t)
	t.Setenv("USERPROFILE", home)
	t.Chdir(t.TempDir())
	custom := t.TempDir()
	active := filepath.Join(custom, "settings.json")
	legacy := filepath.Join(home, ".claude", "settings.json")
	check := func(wantPath string, wantInstalled bool, warning string) {
		t.Helper()
		path, repair, installed, err := ClaudeHookFailurePolicy(false)
		if path != wantPath || installed != wantInstalled || repair != "" ||
			(err != nil) != (warning != "") || err != nil && !strings.Contains(err.Error(), warning) {
			t.Fatalf("path %q, repair %q, installed %t, error %v, want %q, %t, %q", path, repair, installed, err, wantPath, wantInstalled, warning)
		}
	}

	t.Setenv("CLAUDE_CONFIG_DIR", "relative")
	check("", false, "CLAUDE_CONFIG_DIR")
	t.Setenv("CLAUDE_CONFIG_DIR", custom)
	check(active, false, "")

	// Doctor must not select one of two different policies on the user's behalf.
	if err := os.MkdirAll(filepath.Dir(legacy), 0o750); err != nil {
		t.Fatal(err)
	}
	const first = `{"type":"command","command":"/usr/bin/pipelock claude hook --config /one.yaml","onFailure":"block"}`
	const second = `{"type":"command","command":"/usr/bin/pipelock claude hook --config /two.yaml","onFailure":"block"}`
	const prefix = `{"hooks":{"PreToolUse":[{"matcher":".*","hooks":[`
	const suffix = `]}]}}`
	if err := os.WriteFile(legacy, []byte(prefix+first+","+second+suffix), 0o600); err != nil {
		t.Fatal(err)
	}
	check(legacy, true, "with the --config you want")

	if err := os.WriteFile(active, []byte(prefix+first+suffix), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(managed, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	check(active, true, managed)

	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	check("", false, "home directory")
}

func TestClaudeSetupAmbiguousSettingsLink(t *testing.T) {
	for _, relative := range []bool{false, true} {
		home := isolateHome(t)
		t.Setenv("USERPROFILE", home)
		custom, other := filepath.Join(home, "custom"), t.TempDir()
		t.Setenv("CLAUDE_CONFIG_DIR", custom)
		for _, dir := range []string{custom, filepath.Join(home, ".claude"), filepath.Join(other, "child"), filepath.Join(other, ".claude")} {
			if err := os.MkdirAll(dir, 0o750); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(filepath.Join(other, "child"), filepath.Join(home, "alias")); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		start := home
		if relative {
			start = ".."
		}
		dest := start + filepath.FromSlash("/alias/../.claude/settings.json")
		link := filepath.Join(custom, "settings.json")
		if err := os.Symlink(dest, link); err != nil {
			t.Fatal(err)
		}
		cmd := ClaudeCmd()
		cmd.SetArgs([]string{"setup", "--global"})
		cmd.SetOut(&bytes.Buffer{})
		if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "settings.json") {
			t.Errorf("expected an error for the ambiguous link, got %v", err)
		}
		if got, err := os.Readlink(link); err != nil || got != dest {
			t.Fatalf("link changed: %q, %v", got, err)
		}
		for _, root := range []string{home, other} {
			if _, err := os.Stat(filepath.Join(root, ".claude", "settings.json")); !os.IsNotExist(err) {
				t.Fatalf("unexpected write under %s: %v", root, err)
			}
		}
	}
}

func TestClaudeInstalledProfileWithoutEnvironment(t *testing.T) {
	preset, err := filepath.Abs("../../../configs/claude-code.yaml")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PIPELOCK_CONFIG", preset)
	home := isolateHome(t)
	t.Setenv("USERPROFILE", home)
	t.Chdir(t.TempDir())
	setClaudeManagedSettings(t)
	dir := filepath.Join(home, "team's profile")
	t.Setenv("CLAUDE_CONFIG_DIR", dir)
	runHookSettingsCommand(t, ClaudeCmd(), "setup", "--global")
	runHookSettingsCommand(t, ClaudeCmd(), "setup", "--global")
	path := filepath.Join(dir, "settings.json")
	settings, err := readClaudeSettings(path)
	if err != nil || settings == nil {
		t.Fatalf("reading settings: %v", err)
	}
	group := settings.Hooks[claudeHookEventPreToolUse][0]
	if len(group.Hooks) != 1 || !isClaudePipelockHook(group.Hooks[0]) {
		t.Fatalf("unexpected hooks: %+v", group.Hooks)
	}
	args, ok := splitHookCommandFields(group.Hooks[0].Command)
	if !ok || len(args) < 3 {
		t.Fatalf("invalid command: %v", args)
	}
	if repair := claudeHookRepairCommand(false, group.Hooks[0].Command); repair != "pipelock claude setup --global --config "+shellQuote(preset) {
		t.Fatalf("lost policy path: %s", repair)
	}
	for _, env := range []string{"", t.TempDir()} {
		t.Setenv("CLAUDE_CONFIG_DIR", env)
		payload, err := json.Marshal(map[string]any{"tool_name": "Write", "tool_input": map[string]string{"file_path": path, "content": "test"}})
		if err != nil {
			t.Fatal(err)
		}
		cmd := ClaudeCmd()
		cmd.SetIn(bytes.NewReader(payload))
		out := runHookSettingsCommand(t, cmd, args[2:]...)
		var resp claudeCodeResponse
		if err := json.Unmarshal([]byte(out), &resp); err != nil || resp.HookSpecificOutput.PermissionDecision != decisionDeny {
			t.Fatalf("installed hook with profile %q: %s, %v", env, out, err)
		}
	}
}

func TestClaudeHookSettingsDirArgument(t *testing.T) {
	dir := t.TempDir()
	command := "pipelock claude hook --settings-dir " + shellQuote(dir)
	for _, op := range []string{"&&", "||", ";", "|", ">", "<", "&", "\n"} {
		user := claudeHookEntry{Type: "command", Command: command + op + "notify-hook"}
		if isClaudePipelockHook(user) {
			t.Errorf("claimed a user command with operator %q", op)
		}
		user.Command = "pipelock claude hook --settings-dir " + shellQuote(dir+op+"profile")
		if !isClaudePipelockHook(user) {
			t.Errorf("missed a quoted directory containing %q", op)
		}
	}
	if !isClaudePipelockHook(claudeHookEntry{Type: "command", Command: command}) || claudeHookRepairCommand(false, command) != "pipelock claude setup --global" {
		t.Fatal("expected a managed hook with no explicit policy")
	}
	for _, extra := range []string{"relative", shellQuote(dir) + " --extra"} {
		if isClaudePipelockHook(claudeHookEntry{Type: "command", Command: "pipelock claude hook --settings-dir " + extra}) {
			t.Fatalf("unexpected ownership of hook with %s", extra)
		}
	}
	cmd := ClaudeCmd()
	cmd.SetIn(strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"Write","tool_input":{"file_path":"notes.txt","content":"test"}}`))
	out := runHookSettingsCommand(t, cmd, "hook", "--settings-dir", "relative")
	if !strings.Contains(out, `"permissionDecision":"deny"`) || !strings.Contains(out, "--settings-dir must be an absolute path") {
		t.Fatalf("expected a denial for a relative directory: %s", out)
	}
}
