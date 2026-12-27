// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package diag

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// Managed settings live at a fixed system path, so a machine that has them
// can't run these cases.
func skipWithManagedClaudeSettings(t *testing.T) {
	t.Helper()
	for _, dir := range []string{"/etc/claude-code", "/Library/Application Support/ClaudeCode", `C:\Program Files\ClaudeCode`} {
		if matches, _ := filepath.Glob(filepath.Join(dir, "managed-settings*")); len(matches) != 0 {
			t.Skip("this machine has managed Claude settings")
		}
	}
}

func TestDoctorClaudeHookFailurePolicy(t *testing.T) {
	skipWithManagedClaudeSettings(t)
	const before = `{"hooks":{"PreToolUse":[{"matcher":".*","hooks":[{"type":"command","command":"/usr/bin/pipelock claude hook"`
	const after = `}]}]}}`
	for _, tc := range []struct {
		name, contents, status, next string
		project                      bool
	}{
		{name: "not installed"},
		{name: "other hook", contents: strings.ReplaceAll(before+after, "pipelock claude hook", "user-check")},
		{name: "healthy", contents: before + `,"onFailure":"block"` + after, status: doctorStatusOK},
		{name: "legacy global", contents: before + after, status: doctorStatusWarn, next: "pipelock claude setup --global"},
		{name: "legacy config", contents: strings.ReplaceAll(before, "claude hook", "claude hook --config '/etc/pipelock/custom config.yaml'") + after, status: doctorStatusWarn, next: "pipelock claude setup --global --config '/etc/pipelock/custom config.yaml'"},
		{name: "legacy project", contents: before + after, status: doctorStatusWarn, next: "pipelock claude setup --project", project: true},
		{name: "malformed", contents: "{broken", status: doctorStatusWarn},
		{name: "unreadable", status: doctorStatusWarn},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home, project := t.TempDir(), t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("USERPROFILE", home)
			t.Setenv("CLAUDE_CONFIG_DIR", "")
			t.Chdir(project)
			path := filepath.Join(home, ".claude", "settings.json")
			if tc.project {
				path = filepath.Join(project, ".claude", "settings.json")
			}
			switch {
			case tc.name == "unreadable":
				if err := os.MkdirAll(path, 0o750); err != nil {
					t.Fatal(err)
				}
			case tc.contents != "":
				if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(tc.contents), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			var got doctorReportCheck
			for _, check := range buildDoctorReport(config.Defaults(), configLabelDefaults).Checks {
				if check.Name == "claude_hook_failure_policy" {
					got = check
					break
				}
			}
			// A repair without --config lets setup pick up a config file the hook
			// was not using, so the report has to say so.
			wantNote := tc.next != "" && !strings.Contains(tc.next, " --config ")
			if gotNote := strings.Contains(got.Detail, "setup will use a Pipelock config file if it finds one"); gotNote != wantNote {
				t.Errorf("config note = %t, want %t: %s", gotNote, wantNote, got.Detail)
			}
			if got.Status != tc.status || got.Next != tc.next {
				t.Fatalf("check = %+v, want status %q and next %q", got, tc.status, tc.next)
			}
		})
	}
}

// Service accounts and minimal containers often have no home directory, so
// there is no user-level settings file to report on.
func TestDoctorClaudeHookWithoutHome(t *testing.T) {
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")
	t.Chdir(t.TempDir())
	if got := checkDoctorClaudeHook(); len(got) != 0 {
		t.Fatalf("checks without a home directory = %+v, want none", got)
	}
}

func TestDoctorClaudeHookLinkedSettings(t *testing.T) {
	skipWithManagedClaudeSettings(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Chdir(t.TempDir())
	dir := filepath.Join(home, ".claude")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	shared := filepath.Join(home, "shared.json")
	if err := os.WriteFile(shared, []byte(`{"hooks":{"PreToolUse":[{"matcher":".*","hooks":[{"type":"command","command":"/usr/bin/pipelock claude hook"}]}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(shared, filepath.Join(dir, "settings.json")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	got := checkDoctorClaudeHook()
	if len(got) != 1 || got[0].Status != doctorStatusWarn || !strings.Contains(got[0].Detail, "setup replaces it with a separate file") {
		t.Fatalf("checks = %+v", got)
	}
}

// Doctor must describe what setup does with a file both profiles share, and
// must not offer setup where setup refuses.
func TestDoctorClaudeHookProfilesShareSettings(t *testing.T) {
	skipWithManagedClaudeSettings(t)
	for _, external := range []bool{false, true} {
		home, custom := t.TempDir(), t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		t.Setenv("CLAUDE_CONFIG_DIR", custom)
		t.Chdir(t.TempDir())
		def := filepath.Join(home, ".claude", "settings.json")
		if err := os.Mkdir(filepath.Dir(def), 0o750); err != nil {
			t.Fatal(err)
		}
		shared, links := def, []string{filepath.Join(custom, "settings.json")}
		want, next := "setup updates "+def, "pipelock claude setup --global"
		if external {
			shared, links = filepath.Join(home, "shared.json"), append(links, def)
			want, next = "edit that file directly", ""
		}
		if err := os.WriteFile(shared, []byte(`{"hooks":{"PreToolUse":[{"matcher":".*","hooks":[{"type":"command","command":"/usr/bin/pipelock claude hook"}]}]}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, link := range links {
			if err := os.Symlink(shared, link); err != nil {
				t.Skipf("symlinks unavailable: %v", err)
			}
		}
		got := checkDoctorClaudeHook()
		if len(got) != 1 || got[0].Status != doctorStatusWarn || got[0].Next != next ||
			!strings.Contains(got[0].Detail, want) || strings.Contains(got[0].Detail, "separate file") {
			t.Fatalf("external %t: checks = %+v", external, got)
		}
	}
}

// Another settings file that can't be read may turn every hook off.
func TestDoctorClaudeHookUnreadableLocalSettings(t *testing.T) {
	skipWithManagedClaudeSettings(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Chdir(t.TempDir())
	local := filepath.Join(".claude", "settings.local.json")
	for path, contents := range map[string]string{
		filepath.Join(home, ".claude", "settings.json"): `{"hooks":{"PreToolUse":[{"matcher":".*","hooks":[{"type":"command","command":"/usr/bin/pipelock claude hook","onFailure":"block"}]}]}}`,
		local: "{broken",
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got := checkDoctorClaudeHook()
	if len(got) != 1 || got[0].Status != doctorStatusWarn || !strings.Contains(got[0].Detail, "could not read "+local) {
		t.Fatalf("checks = %+v", got)
	}
}

func TestDoctorClaudeHookRelativeProfile(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("CLAUDE_CONFIG_DIR", "relative")
	for _, home := range []string{t.TempDir(), ""} {
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		got := checkDoctorClaudeHook()
		if len(got) != 1 || got[0].Status != doctorStatusWarn || !strings.Contains(got[0].Detail, "CLAUDE_CONFIG_DIR must be an absolute path") {
			t.Fatalf("checks for invalid profile = %+v", got)
		}
	}
}
