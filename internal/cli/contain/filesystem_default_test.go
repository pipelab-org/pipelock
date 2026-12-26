// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestApplyFreshFilesystemDefault(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	fresh, err := applyFreshFilesystemDefault(env, []byte("mode: balanced\nmetrics_listen: 127.0.0.1:9091\n"))
	if err != nil {
		t.Fatal(err)
	}
	const wantFresh = "mode: balanced\nmetrics_listen: 127.0.0.1:9091\ncontainment:\n  filesystem:\n    mode: enforce\n"
	if string(fresh) != wantFresh {
		t.Fatalf("fresh config = %q", fresh)
	}

	explicit := []byte("containment:\n  filesystem:\n    mode: off\n")
	kept, err := applyFreshFilesystemDefault(env, explicit)
	if err != nil {
		t.Fatal(err)
	}
	if string(kept) != string(explicit) {
		t.Fatalf("explicit off was rewritten: %q", kept)
	}

	nullMode := []byte("containment:\n  filesystem:\n    mode:\n")
	keptNull, err := applyFreshFilesystemDefault(env, nullMode)
	if err != nil {
		t.Fatal(err)
	}
	if string(keptNull) != string(nullMode) {
		t.Fatalf("null mode was rewritten: %q", keptNull)
	}

	dst := managedPipelockConfigPath(env)
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("mode: balanced\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	existing := []byte("mode: strict\n")
	unchanged, err := applyFreshFilesystemDefault(env, existing)
	if err != nil {
		t.Fatal(err)
	}
	if string(unchanged) != string(existing) {
		t.Fatalf("existing install was rewritten: %q", unchanged)
	}

	env.stat = func(string) (os.FileInfo, error) { return nil, errors.New("stat denied") }
	if _, err := applyFreshFilesystemDefault(env, existing); err == nil || !strings.Contains(err.Error(), "stat managed config") {
		t.Fatalf("stat failure = %v", err)
	}
}

// A new config that says nothing about confinement must not switch it off.
func TestReplacingConfigKeepsFilesystemEnforcement(t *testing.T) {
	const enforced = "containment:\n  filesystem:\n    mode: enforce\n"
	for _, tc := range []struct {
		name, installed, candidate string
		wantEnforce                bool
	}{
		{name: "omitted", installed: enforced, candidate: "tls_interception:\n  enabled: true\n", wantEnforce: true},
		{name: "null section, as init writes it", installed: enforced, candidate: "containment:\n  filesystem: null\n", wantEnforce: true},
		{name: "installed through an alias", installed: "x: &m enforce\ncontainment:\n  filesystem:\n    mode: *m\n", candidate: "mode: strict\n", wantEnforce: true},
		{name: "explicit off", installed: enforced, candidate: "containment:\n  filesystem:\n    mode: off\n"},
		{name: "off through a merge key", installed: enforced, candidate: "off: &o {mode: \"off\"}\ncontainment:\n  filesystem:\n    <<: *o\n"},
		{name: "off through a merge key higher up", installed: enforced, candidate: "c: &c {filesystem: {mode: \"off\"}}\ncontainment:\n  <<: *c\n"},
		{name: "never enforced", installed: "mode: balanced\n", candidate: "mode: strict\n"},
		{name: "installed config unreadable as YAML", installed: "mode: [\n", candidate: "mode: strict\n", wantEnforce: true},
		{name: "invalid installed mode", installed: "containment:\n  filesystem:\n    mode: enforc\n", candidate: "mode: strict\n", wantEnforce: true},
		{name: "extra installed document", installed: "mode: balanced\n---\n" + enforced, candidate: "mode: strict\n", wantEnforce: true},
		{name: "unreadable but the new config decides", installed: "mode: [\n", candidate: enforced, wantEnforce: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, _, out := newFakeEnv(t)
			mustWriteFile(t, managedPipelockConfigPath(env), tc.installed)
			got, err := applyFreshFilesystemDefault(env, []byte(tc.candidate))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(got), "mode: enforce") != tc.wantEnforce {
				t.Fatalf("config = %q, want enforce = %v", got, tc.wantEnforce)
			}
			carried := tc.wantEnforce && !strings.Contains(tc.candidate, "enforce")
			if strings.Contains(out.String(), "containment.filesystem.mode: enforce") != carried {
				t.Fatalf("notice = %q, want carried = %v", out.String(), carried)
			}
		})
	}
}

func TestFreshInstallKeepsAMergedFilesystemMode(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	candidate := "containment:\n  filesystem:\n    <<: {mode: \"off\"}\n"
	got, err := applyFreshFilesystemDefault(env, []byte(candidate))
	if err != nil || string(got) != candidate {
		t.Fatalf("config = %q err = %v, want the operator's own setting untouched", got, err)
	}
}

func TestFreshInstallPreservesInheritedContainmentSettings(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	const listener = "127.0.0.1:8888"
	candidate := "<<: {containment: {agent_listener: " + listener + "}}\n"
	got, err := applyFreshFilesystemDefault(env, []byte(candidate))
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Containment struct {
			Listener   string `yaml:"agent_listener"`
			Filesystem struct{ Mode string }
		}
	}
	if err := yaml.Unmarshal(got, &config); err != nil {
		t.Fatal(err)
	}
	if config.Containment.Listener != listener || config.Containment.Filesystem.Mode != "enforce" {
		t.Fatalf("agent listener = %q, mode = %q, config = %s", config.Containment.Listener, config.Containment.Filesystem.Mode, got)
	}
}

func TestInheritedContainmentValuesKeepTheirSpelling(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	candidate := "base: &b {containment: {published_services: [{name: n, owner: 0x123, reason: 007}]}}\n<<: *b\n"
	got, err := applyFreshFilesystemDefault(env, []byte(candidate))
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Containment struct {
			Services   []struct{ Owner, Reason string } `yaml:"published_services"`
			Filesystem struct{ Mode string }
		}
	}
	if err := yaml.Unmarshal(got, &config); err != nil {
		t.Fatalf("%v in %s", err, got)
	}
	services := config.Containment.Services
	if len(services) != 1 || services[0].Owner != "0x123" || services[0].Reason != "007" || config.Containment.Filesystem.Mode != "enforce" {
		t.Fatalf("containment = %+v from %s", config.Containment, got)
	}
}

func TestInheritedContainmentAliasKeepsItsOriginalBinding(t *testing.T) {
	const candidate = `logging: {format: &setting json}
<<: {containment: {published_services: [{name: example, reason: *setting}]}}
mode: &setting strict
`
	got, err := injectFreshFilesystemMode([]byte(candidate))
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Containment struct {
			Services []struct{ Reason string } `yaml:"published_services"`
		}
	}
	if err := yaml.Unmarshal(got, &decoded); err != nil {
		t.Fatal(err)
	}
	if services := decoded.Containment.Services; len(services) != 1 || services[0].Reason != "json" {
		t.Fatalf("published services = %+v in %s", services, got)
	}
}

func TestInheritedFilesystemAliasPreservesItsMapping(t *testing.T) {
	const candidate = `<<:
  - containment:
      filesystem: *filesystem
`
	// An earlier anchor supplies the inherited map. The nested key must
	// survive the installer adding mode to the resulting effective map.
	got, err := injectFreshFilesystemMode([]byte("profile: &filesystem {setting: 007}\n" + candidate))
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Profile     map[string]string
		Containment struct{ Filesystem map[string]string }
	}
	if err := yaml.Unmarshal(got, &decoded); err != nil {
		t.Fatal(err)
	}
	filesystem := decoded.Containment.Filesystem
	if filesystem["setting"] != "007" || filesystem["mode"] != "enforce" || decoded.Profile["mode"] != "" {
		t.Fatalf("unexpected filesystem override in %s", got)
	}
}

func TestUnreadableInstalledConfigStopsTheInstall(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	mustWriteFile(t, managedPipelockConfigPath(env), "mode: strict\n")
	env.readFile = func(string) ([]byte, error) { return nil, os.ErrPermission }
	if got, err := applyFreshFilesystemDefault(env, []byte("mode: strict\n")); !errors.Is(err, os.ErrPermission) || got != nil {
		t.Fatalf("config = %q err = %v, want the read error and no config", got, err)
	}
}
