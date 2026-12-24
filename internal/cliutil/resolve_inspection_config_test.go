// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// isolateConfigDiscovery points every discovery candidate at an empty temp
// tree, including the system path, so the developer's own config and this
// host's /etc config are never consulted.
func isolateConfigDiscovery(t *testing.T) (home, systemPath string) {
	t.Helper()
	home = t.TempDir()
	t.Setenv("PIPELOCK_CONFIG", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("AppData", filepath.Join(home, "AppData"))
	systemPath = filepath.Join(t.TempDir(), "system", "pipelock.yaml")
	old := defaultSystemConfigPath
	defaultSystemConfigPath = systemPath
	t.Cleanup(func() { defaultSystemConfigPath = old })
	return home, systemPath
}

func writeInspectionConfig(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("mode: balanced\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Chmod after writing so the umask cannot hide the bits under test.
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func TestResolveConfigForInspection(t *testing.T) {
	savedPath := func(home string) string {
		return filepath.Join(home, ".config", "pipelock", "pipelock.yaml")
	}

	t.Run("explicit path is returned untouched", func(t *testing.T) {
		home, _ := isolateConfigDiscovery(t)
		// An unsafe saved config must not matter when a path was named.
		writeInspectionConfig(t, savedPath(home), 0o666)
		const explicit = "./does/not/../exist.yaml"
		got, err := ResolveConfigForInspection(explicit)
		if err != nil || got != explicit {
			t.Fatalf("got (%q, %v), want (%q, nil)", got, err, explicit)
		}
	})

	t.Run("none found", func(t *testing.T) {
		isolateConfigDiscovery(t)
		got, err := ResolveConfigForInspection("")
		if err != nil || got != "" {
			t.Fatalf("got (%q, %v), want empty path and no error", got, err)
		}
	})

	t.Run("saved config under HOME/.config", func(t *testing.T) {
		home, _ := isolateConfigDiscovery(t)
		writeInspectionConfig(t, savedPath(home), 0o600)
		got, err := ResolveConfigForInspection("")
		if err != nil || got != savedPath(home) {
			t.Fatalf("got (%q, %v), want (%q, nil)", got, err, savedPath(home))
		}
	})

	for _, tc := range []struct {
		name string
		mode os.FileMode
		want string
	}{
		{"group writable", 0o620, "writable by group or other"},
		{"other writable", 0o602, "writable by group or other"},
		{"unreadable", 0o000, "cannot be read"},
	} {
		t.Run(tc.name+" saved config is an error", func(t *testing.T) {
			if runtime.GOOS == "windows" {
				t.Skip("POSIX permission bits are not enforced on Windows")
			}
			if tc.mode == 0 && os.Geteuid() == 0 {
				t.Skip("root can read a 0000 file")
			}
			home, systemPath := isolateConfigDiscovery(t)
			writeInspectionConfig(t, savedPath(home), tc.mode)
			// A usable lower-priority config must not be silently substituted.
			writeInspectionConfig(t, systemPath, 0o600)
			got, err := ResolveConfigForInspection("")
			if err == nil || got != "" {
				t.Fatalf("got (%q, %v), want an error and no path", got, err)
			}
			for _, want := range []string{"--config", tc.want} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not mention %q", err, want)
				}
			}
		})
	}
}

func TestConfigPathCandidatesPlatformConfigDir(t *testing.T) {
	for _, tc := range []struct {
		name string
		xdg  bool
	}{
		{name: "xdg unset"},
		{name: "xdg set", xdg: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, systemPath := isolateConfigDiscovery(t)
			if tc.xdg {
				t.Setenv("XDG_CONFIG_HOME", t.TempDir())
			}
			dir, err := os.UserConfigDir()
			if err != nil {
				t.Fatal(err)
			}
			want := filepath.Join(dir, "pipelock", "pipelock.yaml")
			got := configPathCandidates(systemPath)
			at := slices.Index(got, want)
			if at < 0 || at >= slices.Index(got, systemPath) {
				t.Fatalf("candidates = %q, want %q before the system path", got, want)
			}
			if slices.Contains(got[at+1:], want) {
				t.Fatalf("candidates = %q, %q is listed twice", got, want)
			}
		})
	}
}

// Any local user can create a folder at a Windows drive root, so a config there
// must never be picked up without being named.
func TestSystemConfigPath_NotUsedOnWindows(t *testing.T) {
	if got := SystemConfigPath("windows"); got != "" {
		t.Errorf("windows system config = %q, want none", got)
	}
	for _, goos := range []string{"linux", "darwin"} {
		if got := SystemConfigPath(goos); got != "/etc/pipelock/pipelock.yaml" {
			t.Errorf("%s system config = %q", goos, got)
		}
	}
	t.Setenv("PIPELOCK_CONFIG", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", t.TempDir())
	t.Setenv("AppData", t.TempDir())
	for _, candidate := range configPathCandidates(SystemConfigPath("windows")) {
		if strings.Contains(filepath.ToSlash(candidate), "/etc/pipelock") {
			t.Errorf("candidate %q is outside the user's directories", candidate)
		}
	}
}
