// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/secperm"
)

const piTestProxyURL = "http://127.0.0.1:18889"

func TestPiReportFailurePreservesOperationResult(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(piConfigDirEnv, dir)
	settings := filepath.Join(dir, piSettingsFilename)
	install := []string{"install", "--config", writePiPipelockConfig(t, piTestProxyURL), "--proxy", piTestProxyURL}
	for _, step := range []struct {
		args      []string
		installed bool
	}{
		{append(install, "--dry-run"), false},
		{install, true},
		{install, true},
		{[]string{"remove", "--dry-run"}, true},
		{[]string{"remove"}, false},
	} {
		cmd := PiCmd()
		cmd.SetArgs(step.args)
		cmd.SetOut(failingWriter{})
		if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "command completed") || !strings.Contains(err.Error(), "writer rejected") {
			t.Fatalf("%v: lost report failure: %v", step.args, err)
		}
		for _, path := range []string{settings, piStatePath(settings)} {
			_, err := os.Stat(path)
			if (step.installed && err != nil) || (!step.installed && !errors.Is(err, os.ErrNotExist)) {
				t.Fatalf("%v: %s after report failure: %v", step.args, path, err)
			}
		}
		if step.installed && stringValue(t, readPiSettingsForTest(t, settings)[piHTTPProxyKey]) != piTestProxyURL {
			t.Fatalf("%v: lost the installed proxy", step.args)
		}
	}
}

func TestPiInstallAndRemovePreserveSettings(t *testing.T) {
	t.Setenv(piConfigDirEnv, t.TempDir())
	settingsPath, err := piSettingsPath()
	if err != nil {
		t.Fatalf("piSettingsPath: %v", err)
	}
	if err := os.WriteFile(settingsPath, []byte(`{"theme":"dark","future":{"enabled":true},"httpProxy":"http://previous.example:8080"}`), 0o600); err != nil {
		t.Fatalf("seed settings: %v", err)
	}
	configPath := writePiPipelockConfig(t, piTestProxyURL)

	if _, _, err := runPiCommand(t, "install", "--config", configPath, "--proxy", piTestProxyURL); err != nil {
		t.Fatalf("install: %v", err)
	}
	settings := readPiSettingsForTest(t, settingsPath)
	if got := stringValue(t, settings[piHTTPProxyKey]); got != piTestProxyURL {
		t.Fatalf("httpProxy = %q, want %q", got, piTestProxyURL)
	}
	if got := stringValue(t, settings["theme"]); got != "dark" {
		t.Fatalf("theme = %q, want dark", got)
	}
	var future map[string]bool
	if err := json.Unmarshal(settings["future"], &future); err != nil || !future["enabled"] {
		t.Fatalf("future setting was not preserved: %s, %v", settings["future"], err)
	}
	info, err := os.Lstat(piStatePath(settingsPath))
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("expected regular state file, got %v, %v", info, err)
	}
	if got := info.Mode().Perm(); secperm.Enforced && got != 0o600 {
		t.Fatalf("state permissions = %#o, want 0600", got)
	}

	settings["theme"] = json.RawMessage(`"light"`)
	data, err := marshalPiSettings(settings)
	if err != nil {
		t.Fatalf("marshal post-install change: %v", err)
	}
	if err := os.WriteFile(settingsPath, data, 0o600); err != nil {
		t.Fatalf("write post-install change: %v", err)
	}
	if _, _, err := runPiCommand(t, "remove"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	settings = readPiSettingsForTest(t, settingsPath)
	if got := stringValue(t, settings[piHTTPProxyKey]); got != "http://previous.example:8080" {
		t.Fatalf("restored httpProxy = %q", got)
	}
	if got := stringValue(t, settings["theme"]); got != "light" {
		t.Fatalf("post-install setting was overwritten: %q", got)
	}
	if _, err := os.Stat(piStatePath(settingsPath)); !os.IsNotExist(err) {
		t.Fatalf("state remains after remove: %v", err)
	}
}

func TestPiInstallAndRemoveWhenNoPriorProxy(t *testing.T) {
	t.Setenv(piConfigDirEnv, t.TempDir())
	settingsPath, err := piSettingsPath()
	if err != nil {
		t.Fatalf("piSettingsPath: %v", err)
	}
	configPath := writePiPipelockConfig(t, piTestProxyURL)
	if _, _, err := runPiCommand(t, "install", "--config", configPath, "--proxy", piTestProxyURL); err != nil {
		t.Fatalf("install: %v", err)
	}
	if _, _, err := runPiCommand(t, "remove"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if _, err := os.Stat(settingsPath); !os.IsNotExist(err) {
		t.Fatalf("new settings file remained after remove: %v", err)
	}
}

// TestPiRemoveReportsWhatItDid pins the remove message to the outcome: a file
// install created is removed, a prior proxy is restored, and a proxy added where
// none existed is removed. Claiming a restore in the other two cases misstates
// what happened to the operator's settings.
func TestPiRemoveReportsWhatItDid(t *testing.T) {
	cases := []struct {
		name    string
		seed    string // "" means no settings file before install
		dryRun  string
		applied string
		notSaid string
	}{
		{"created file", "", "which pipelock pi install created", "which pipelock pi install created", "Restored"},
		{"prior proxy", `{"theme":"dark","httpProxy":"http://previous.example:8080"}`, "Would restore Pi's previous httpProxy", "Restored Pi's previous HTTP proxy setting", "Removed"},
		{"no prior proxy", `{"theme":"dark"}`, "Would remove httpProxy from ", "Removed the Pipelock HTTP proxy setting", "Restored"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(piConfigDirEnv, t.TempDir())
			settingsPath, err := piSettingsPath()
			if err != nil {
				t.Fatalf("piSettingsPath: %v", err)
			}
			if tc.seed != "" {
				if err := os.WriteFile(settingsPath, []byte(tc.seed), 0o600); err != nil {
					t.Fatalf("seed settings: %v", err)
				}
			}
			configPath := writePiPipelockConfig(t, piTestProxyURL)
			if _, _, err := runPiCommand(t, "install", "--config", configPath, "--proxy", piTestProxyURL); err != nil {
				t.Fatalf("install: %v", err)
			}
			stdout, _, err := runPiCommand(t, "remove", "--dry-run")
			if err != nil || !strings.Contains(stdout, tc.dryRun) || strings.Contains(stdout, tc.notSaid) {
				t.Fatalf("dry-run remove = %q, %v; want %q and not %q", stdout, err, tc.dryRun, tc.notSaid)
			}
			stdout, _, err = runPiCommand(t, "remove")
			if err != nil || !strings.Contains(stdout, tc.applied) || strings.Contains(stdout, tc.notSaid) {
				t.Fatalf("remove = %q, %v; want %q and not %q", stdout, err, tc.applied, tc.notSaid)
			}
		})
	}
}

func TestPiDryRunDoesNotWriteSettingsOrState(t *testing.T) {
	t.Setenv(piConfigDirEnv, t.TempDir())
	settingsPath, err := piSettingsPath()
	if err != nil {
		t.Fatalf("piSettingsPath: %v", err)
	}
	configPath := writePiPipelockConfig(t, piTestProxyURL)
	stdout, _, err := runPiCommand(t, "install", "--config", configPath, "--proxy", piTestProxyURL, "--dry-run")
	if err != nil {
		t.Fatalf("dry-run install: %v", err)
	}
	if !strings.Contains(stdout, piHTTPProxyKey) || !strings.Contains(stdout, piTestProxyURL) {
		t.Fatalf("dry-run output did not show change: %s", stdout)
	}
	if _, err := os.Stat(settingsPath); !os.IsNotExist(err) {
		t.Fatalf("settings written by dry run: %v", err)
	}
	if _, err := os.Stat(piStatePath(settingsPath)); !os.IsNotExist(err) {
		t.Fatalf("state written by dry run: %v", err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(settingsPath), piLockFilename)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lock created by dry run: %v", err)
	}
}

func TestPiRemoveDryRunAndMissingState(t *testing.T) {
	t.Run("dry run", func(t *testing.T) {
		t.Setenv(piConfigDirEnv, t.TempDir())
		settingsPath, err := piSettingsPath()
		if err != nil {
			t.Fatalf("piSettingsPath: %v", err)
		}
		configPath := writePiPipelockConfig(t, piTestProxyURL)
		if _, _, err := runPiCommand(t, "install", "--config", configPath, "--proxy", piTestProxyURL); err != nil {
			t.Fatalf("install: %v", err)
		}
		stdout, _, err := runPiCommand(t, "remove", "--dry-run")
		if err != nil || !strings.Contains(stdout, "Would remove "+settingsPath) {
			t.Fatalf("dry-run remove = %q, %v", stdout, err)
		}
		if got := stringValue(t, readPiSettingsForTest(t, settingsPath)[piHTTPProxyKey]); got != piTestProxyURL {
			t.Fatalf("dry-run changed proxy to %q", got)
		}
		if state, found, err := readPiState(piStatePath(settingsPath)); err != nil || !found || state.Phase != piStatePhaseActive {
			t.Fatalf("dry-run changed state: %#v, %t, %v", state, found, err)
		}
	})
	t.Run("missing state", func(t *testing.T) {
		t.Setenv(piConfigDirEnv, t.TempDir())
		_, _, err := runPiCommand(t, "remove")
		if err == nil || !strings.Contains(err.Error(), "no Pi integration state") {
			t.Fatalf("remove error = %v, want missing-state refusal", err)
		}
	})
	t.Run("missing directory", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "absent")
		t.Setenv(piConfigDirEnv, dir)
		for _, args := range [][]string{{"remove", "--dry-run"}, {"remove"}} {
			if _, _, err := runPiCommand(t, args...); err == nil || !strings.Contains(err.Error(), "no Pi integration state") {
				t.Fatalf("%v: expected missing state, got %v", args, err)
			}
			if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("%v created a directory: %v", args, err)
			}
		}
	})
}

func TestPiInstallIsIdempotentAndRefusesAmbiguousState(t *testing.T) {
	t.Setenv(piConfigDirEnv, t.TempDir())
	settingsPath, err := piSettingsPath()
	if err != nil {
		t.Fatalf("piSettingsPath: %v", err)
	}
	configPath := writePiPipelockConfig(t, piTestProxyURL)
	if _, _, err := runPiCommand(t, "install", "--config", configPath, "--proxy", piTestProxyURL); err != nil {
		t.Fatalf("install: %v", err)
	}
	stdout, _, err := runPiCommand(t, "install", "--config", configPath, "--proxy", piTestProxyURL)
	if err != nil || !strings.Contains(stdout, "already configured") {
		t.Fatalf("idempotent install = %q, %v", stdout, err)
	}
	if err := writePiState(piStatePath(settingsPath), piState{Version: piStateVersion, Phase: piStatePhaseRemoving, Proxy: piTestProxyURL}); err != nil {
		t.Fatalf("write removing state: %v", err)
	}
	_, _, err = runPiCommand(t, "install", "--config", configPath, "--proxy", piTestProxyURL)
	if err == nil || !strings.Contains(err.Error(), "pi remove --dry-run") {
		t.Fatalf("install error = %v, want ambiguous-state refusal", err)
	}
}

func TestPiInstallRecoversPreparedState(t *testing.T) {
	tests := []struct {
		name        string
		settings    string
		state       piState
		wantOutput  string
		wantProxy   string
		wantActive  bool
		wantFailure string
	}{
		{
			name:       "settings rename completed",
			settings:   `{"httpProxy":"http://127.0.0.1:18889"}`,
			state:      piState{Version: piStateVersion, Phase: piStatePhasePrepared, Proxy: piTestProxyURL, SettingsExisted: true},
			wantOutput: "Recovered Pi integration",
			wantProxy:  piTestProxyURL,
			wantActive: true,
		},
		{
			name:       "settings rename did not happen",
			settings:   `{"httpProxy":"http://previous.example:8080"}`,
			state:      piState{Version: piStateVersion, Phase: piStatePhasePrepared, Proxy: piTestProxyURL, SettingsExisted: true, HadHTTPProxy: true, PriorHTTPProxy: json.RawMessage(`"http://previous.example:8080"`)},
			wantOutput: "Configured Pi",
			wantProxy:  piTestProxyURL,
			wantActive: true,
		},
		{
			name:        "operator drift",
			settings:    `{"httpProxy":"http://operator.example:8080"}`,
			state:       piState{Version: piStateVersion, Phase: piStatePhasePrepared, Proxy: piTestProxyURL, SettingsExisted: true, HadHTTPProxy: true, PriorHTTPProxy: json.RawMessage(`"http://previous.example:8080"`)},
			wantFailure: "changed during an interrupted install",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv(piConfigDirEnv, dir)
			settingsPath := filepath.Join(dir, piSettingsFilename)
			if err := os.WriteFile(settingsPath, []byte(test.settings), 0o600); err != nil {
				t.Fatalf("seed settings: %v", err)
			}
			if err := writePiState(piStatePath(settingsPath), test.state); err != nil {
				t.Fatalf("seed state: %v", err)
			}
			configPath := writePiPipelockConfig(t, piTestProxyURL)
			stdout, _, err := runPiCommand(t, "install", "--config", configPath, "--proxy", piTestProxyURL)
			if test.wantFailure != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantFailure) {
					t.Fatalf("install error = %v, want %q", err, test.wantFailure)
				}
				return
			}
			if err != nil || !strings.Contains(stdout, test.wantOutput) {
				t.Fatalf("install = %q, %v", stdout, err)
			}
			if got := stringValue(t, readPiSettingsForTest(t, settingsPath)[piHTTPProxyKey]); got != test.wantProxy {
				t.Fatalf("httpProxy = %q, want %q", got, test.wantProxy)
			}
			state, found, err := readPiState(piStatePath(settingsPath))
			if err != nil || !found || (state.Phase == piStatePhaseActive) != test.wantActive {
				t.Fatalf("state = %#v, found=%t, err=%v", state, found, err)
			}
		})
	}
}

func TestPiPreparedRecoveryDryRunPreservesFiles(t *testing.T) {
	for _, settings := range []string{`{}`, `{"httpProxy":"http://127.0.0.1:18889"}`, `{"httpProxy":"http://changed.example:8080"}`} {
		t.Run(settings, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv(piConfigDirEnv, dir)
			path := filepath.Join(dir, piSettingsFilename)
			if err := os.WriteFile(path, []byte(settings), 0o600); err != nil {
				t.Fatal(err)
			}
			statePath := piStatePath(path)
			if err := writePiState(statePath, piState{Version: piStateVersion, Phase: piStatePhasePrepared, Proxy: piTestProxyURL}); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(filepath.Clean(statePath))
			if err != nil {
				t.Fatal(err)
			}
			_, _, err = runPiCommand(t, "install", "--config", writePiPipelockConfig(t, piTestProxyURL), "--proxy", piTestProxyURL, "--dry-run")
			if strings.Contains(settings, "changed.example") != (err != nil) {
				t.Fatalf("dry run error=%v", err)
			}
			after, readErr := os.ReadFile(filepath.Clean(statePath))
			if readErr != nil || string(before) != string(after) {
				t.Fatalf("dry run changed state: %v", readErr)
			}
			current, readErr := os.ReadFile(filepath.Clean(path))
			if readErr != nil || string(current) != settings {
				t.Fatalf("dry run changed settings: %v", readErr)
			}
		})
	}
}

func TestPiPreparedRecoveryRefusesDifferentProxy(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(piConfigDirEnv, dir)
	path := filepath.Join(dir, piSettingsFilename)
	statePath := piStatePath(path)
	state := piState{Version: piStateVersion, Phase: piStatePhasePrepared, Proxy: "http://127.0.0.1:18890"}
	if err := writePiState(statePath, state); err != nil {
		t.Fatal(err)
	}
	alternative := "http://127.0.0.1:18891"
	_, stderr, err := runPiCommand(t, "install", "--config", writePiPipelockConfig(t, alternative), "--proxy", alternative)
	if stderr != "" {
		t.Fatalf("command printed an error instead of returning it: %s", stderr)
	}
	if err == nil || !strings.Contains(err.Error(), "different proxy") {
		t.Fatalf("mismatched recovery error = %v", err)
	}
	got, found, err := readPiState(statePath)
	if err != nil || !found || got.Proxy != state.Proxy || got.Phase != piStatePhasePrepared {
		t.Fatalf("recovery changed state: %+v, %v", got, err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("recovery created settings: %v", err)
	}
}

func TestPiMissingHomeFailsBeforeWriting(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv(piConfigDirEnv, "")
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")
	for _, args := range [][]string{
		{"install", "--config", writePiPipelockConfig(t, piTestProxyURL), "--proxy", piTestProxyURL},
		{"remove"},
	} {
		_, _, err := runPiCommand(t, args...)
		if err == nil || !strings.Contains(err.Error(), "home directory") {
			t.Fatalf("missing home error = %v", err)
		}
		entries, readErr := os.ReadDir(dir)
		if readErr != nil {
			t.Fatalf("read working directory: %v", readErr)
		}
		if len(entries) != 0 {
			names := make([]string, 0, len(entries))
			for _, entry := range entries {
				names = append(names, entry.Name())
			}
			t.Fatalf("missing-home command wrote %v", names)
		}
	}
}

func TestPiPreparedRecoveryReportsFilesystemFailures(t *testing.T) {
	t.Run("activation write fails", func(t *testing.T) {
		state := piState{Version: piStateVersion, Phase: piStatePhasePrepared, Proxy: piTestProxyURL}
		settings := map[string]json.RawMessage{piHTTPProxyKey: json.RawMessage(`"http://127.0.0.1:18889"`)}
		recovered, err := recoverPreparedPiInstall(t.TempDir(), state, settings)
		if recovered || err == nil || !strings.Contains(err.Error(), "recording recovered") {
			t.Fatalf("activation result = %v, %v", recovered, err)
		}
	})
	t.Run("stale state removal fails", func(t *testing.T) {
		state := piState{Version: piStateVersion, Phase: piStatePhasePrepared, Proxy: piTestProxyURL}
		recovered, err := recoverPreparedPiInstall(filepath.Join(t.TempDir(), "missing.json"), state, map[string]json.RawMessage{})
		if recovered || err == nil || !strings.Contains(err.Error(), "removing stale Pi integration state") {
			t.Fatalf("stale state result = %v, %v", recovered, err)
		}
	})
}

func TestPiRemoveRefusesDrift(t *testing.T) {
	t.Setenv(piConfigDirEnv, t.TempDir())
	settingsPath, err := piSettingsPath()
	if err != nil {
		t.Fatalf("piSettingsPath: %v", err)
	}
	configPath := writePiPipelockConfig(t, piTestProxyURL)
	if _, _, err := runPiCommand(t, "install", "--config", configPath, "--proxy", piTestProxyURL); err != nil {
		t.Fatalf("install: %v", err)
	}
	if err := os.WriteFile(settingsPath, []byte(`{"httpProxy":"http://operator.example:8080"}`), 0o600); err != nil {
		t.Fatalf("seed drift: %v", err)
	}
	_, _, err = runPiCommand(t, "remove")
	if err == nil || !strings.Contains(err.Error(), "changed after installation") {
		t.Fatalf("remove error = %v, want drift refusal", err)
	}
}

// A competing writer must wait only for the update, never for its report.
type piOverlapWriter struct {
	t      *testing.T
	args   []string
	called bool
}

func (w *piOverlapWriter) Write(p []byte) (int, error) {
	w.called = true
	if _, _, err := runPiCommand(w.t, w.args...); err != nil {
		w.t.Errorf("%s blocked by prior report: %v", w.args[0], err)
	}
	return len(p), nil
}

func TestPiSerializesSettingsUpdates(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(piConfigDirEnv, dir)
	install := []string{"install", "--config", writePiPipelockConfig(t, piTestProxyURL), "--proxy", piTestProxyURL}
	if _, _, err := runPiCommand(t, install...); err != nil {
		t.Fatal(err)
	}
	release, err := lockPiFile(filepath.Join(dir, piLockFilename))
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	for _, args := range [][]string{install, {"remove"}} {
		if _, _, err := runPiCommand(t, args...); err == nil || !strings.Contains(err.Error(), "lock Pi settings") {
			t.Fatalf("%s: expected lock refusal, got %v", args[0], err)
		}
		out, _, err := runPiCommand(t, append(args, "--dry-run")...)
		if err != nil || !strings.Contains(out, "Concurrent updates") {
			t.Fatalf("%s preview: %q, %v", args[0], out, err)
		}
	}
}

func TestPiUnlocksBeforeReporting(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(piConfigDirEnv, dir)
	settings := filepath.Join(dir, piSettingsFilename)
	const prior = "http://prior.vendor.example:8080"
	if err := os.WriteFile(settings, []byte(`{"httpProxy":"`+prior+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	install := []string{"install", "--config", writePiPipelockConfig(t, piTestProxyURL), "--proxy", piTestProxyURL}
	remove := []string{"remove"}
	for _, step := range []struct {
		first, second []string
		want          string
	}{
		{install, remove, prior},
		{remove, install, piTestProxyURL},
	} {
		if step.first[0] == "remove" {
			if _, _, err := runPiCommand(t, install...); err != nil {
				t.Fatal(err)
			}
		}
		writer := &piOverlapWriter{t: t, args: step.second}
		cmd := PiCmd()
		cmd.SetArgs(step.first)
		cmd.SetOut(writer)
		if err := cmd.Execute(); err != nil || !writer.called {
			t.Fatalf("%s: no report or failed: %v", step.first[0], err)
		}
		if got := stringValue(t, readPiSettingsForTest(t, settings)[piHTTPProxyKey]); got != step.want {
			t.Fatalf("proxy after second update: %q, want %q", got, step.want)
		}
	}
}

func TestPiRemoveInterruptedChange(t *testing.T) {
	// The state writer escapes '&' in JSON. The old settings need not.
	const prior = "http://prior.vendor.example:8080/?a=1&b=2"
	for _, tc := range []struct {
		name, phase, proxy, report string
	}{
		{"target saved", piStatePhasePrepared, piTestProxyURL, "Restored"},
		{"prior still present", piStatePhasePrepared, prior, "Cleared"},
		{"operator change", piStatePhasePrepared, "http://edited.vendor.example:8080", ""},
		{"removal started", piStatePhaseRemoving, piTestProxyURL, "Restored"},
		{"already restored", piStatePhaseRemoving, prior, "Cleared"},
		{"operator change during removal", piStatePhaseRemoving, "http://edited.vendor.example:8080", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv(piConfigDirEnv, dir)
			settings := filepath.Join(dir, piSettingsFilename)
			state := piStatePath(settings)
			before := []byte(`{"theme":"paper","httpProxy":"` + tc.proxy + `"}`)
			if err := os.WriteFile(settings, before, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := writePiState(state, piState{
				Version: piStateVersion, Phase: tc.phase, Proxy: piTestProxyURL,
				SettingsExisted: true, HadHTTPProxy: true, PriorHTTPProxy: json.RawMessage(`"` + prior + `"`),
			}); err != nil {
				t.Fatal(err)
			}
			record, err := os.ReadFile(filepath.Clean(state))
			if err != nil {
				t.Fatal(err)
			}
			for _, args := range [][]string{{"remove", "--dry-run"}, {"remove"}} {
				out, _, err := runPiCommand(t, args...)
				if tc.report == "" {
					if err == nil || !strings.Contains(err.Error(), "refusing to overwrite") {
						t.Fatalf("%v should refuse changed settings: %v", args, err)
					}
				} else if err != nil || (len(args) == 2 && !strings.Contains(out, "Would")) ||
					(len(args) == 1 && !strings.Contains(out, tc.report)) {
					t.Fatalf("%v: got %q, %v", args, out, err)
				}
				if len(args) == 2 || tc.report == "" {
					for path, want := range map[string][]byte{settings: before, state: record} {
						if got, err := os.ReadFile(filepath.Clean(path)); err != nil || !bytes.Equal(got, want) {
							t.Fatalf("%v changed %s: %v", args, path, err)
						}
					}
					continue
				}
				if _, err := os.Stat(state); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("expected no state after rollback: %v", err)
				}
				got := readPiSettingsForTest(t, settings)
				if stringValue(t, got[piHTTPProxyKey]) != prior || stringValue(t, got["theme"]) != "paper" {
					t.Fatalf("incorrect rollback: %s", got)
				}
				if tc.proxy == prior {
					if raw, err := os.ReadFile(filepath.Clean(settings)); err != nil || !bytes.Equal(raw, before) {
						t.Fatalf("rewrote unchanged Pi settings: %v", err)
					}
				}
			}
		})
	}
}

func TestPiPriorProxyValues(t *testing.T) {
	// Absence, an explicit null and an empty string are distinct settings.
	values := []json.RawMessage{nil, json.RawMessage("null"), json.RawMessage(`""`)}
	for i, prior := range values {
		state := piState{HadHTTPProxy: prior != nil, PriorHTTPProxy: prior}
		for j, current := range values {
			settings := make(map[string]json.RawMessage)
			if current != nil {
				settings[piHTTPProxyKey] = current
			}
			if piSettingsMatchPrior(settings, state) != (i == j) {
				t.Errorf("comparison of saved %q and current %q", prior, current)
			}
		}
	}
}

func TestPiProfileValidation(t *testing.T) {
	configPath := writePiPipelockConfig(t, piTestProxyURL)
	tests := []struct {
		name    string
		profile string
		proxy   string
		wantErr string
	}{
		{name: "matching named listener", profile: piDefaultProfile, proxy: piTestProxyURL},
		{name: "default profile rejected", profile: "_default", proxy: piTestProxyURL, wantErr: "named Pipelock profile"},
		{name: "listener mismatch", profile: piDefaultProfile, proxy: "http://127.0.0.1:18890", wantErr: "no listener matching"},
		{name: "alias is not a declaration", profile: piDefaultProfile, proxy: "http://[::ffff:127.0.0.1]:18889", wantErr: "no listener matching"},
		{name: "proxy requires port", profile: piDefaultProfile, proxy: "http://127.0.0.1", wantErr: "host and port"},
		{name: "https rejected", profile: piDefaultProfile, proxy: "https://127.0.0.1:18889", wantErr: "http URL"},
		{name: "path rejected", profile: piDefaultProfile, proxy: piTestProxyURL + "/path", wantErr: "http URL"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validatePiProfile(configPath, test.profile, test.proxy)
			if test.wantErr == "" {
				if err != nil {
					t.Fatalf("validatePiProfile: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("validatePiProfile error = %v, want %q", err, test.wantErr)
			}
		})
	}
}

func TestPiListenerDeclarations(t *testing.T) {
	const publication = "containment:\n  published_services:\n    - name: viewer\n" +
		"      operator_user: operator\n      owner: team\n      reason: preview\n      "
	const publishedTCP = publication + "agent_port: 5900\n      host_listen: '127.0.0.1:18889'\n      expires_at: "
	const localService = "containment:\n  loopback_services:\n    - host: 127.0.0.1\n" +
		"      port: 18889\n      owner: team\n      reason: catalog\n      expires_at: "
	const future = "'2099-01-01T00:00:00Z'"
	const target = "127.0.0.1:18889"
	for _, tc := range []struct {
		name, listener, extra, conflict string
	}{
		{"shared", target, "fetch_proxy: {listen: '127.0.0.1:18889'}", "fetch_proxy.listen"},
		{"published TCP", target, publishedTCP + future, "containment.published_services[].host_listen"},
		{"expired publication", target, publishedTCP + "'2000-01-01T00:00:00Z'", ""},
		{"invalid publication", target, publishedTCP + "invalid", "expires_at"},
		{"namespace only", target, publication + "agent_port: 18889\n      expires_at: " + future, ""},
		{"loopback destination", target, localService + future, "containment.loopback_services"},
		{"expired loopback destination", target, localService + "'2000-01-01T00:00:00Z'", ""},
		{"invalid loopback grant", target, localService + "invalid", "expires_at"},
		{"separate loopback family", "[::1]:18889", localService + future, ""},
		{"mapped", target, "fetch_proxy: {listen: '[::ffff:127.0.0.1]:18889'}", "fetch_proxy.listen"},
		{"equivalent decimal port", target, "fetch_proxy: {listen: '127.0.0.1:018889'}", "fetch_proxy.listen"},
		{"signed decimal port", target, "metrics_listen: '127.0.0.1:+18889'", "metrics_listen"},
		{"distinct decimal port", target, "metrics_listen: '127.0.0.1:+18890'", ""},
		{"wildcard", target, "fetch_proxy: {listen: ':18889'}", "fetch_proxy.listen"},
		{"IPv6 wildcard", target, "fetch_proxy: {listen: '[::]:18889'}", "fetch_proxy.listen"},
		{"selected wildcard", "0.0.0.0:18889", "metrics_listen: '127.0.0.1:18889'", "metrics_listen"},
		{"IPv6", "[::1]:18889", "metrics_listen: '[0:0:0:0:0:0:0:1]:18889'", "metrics_listen"},
		{"IPv6 loopback zone", "[::1]:18889", "metrics_listen: '[::1%lo]:18889'", "metrics_listen"},
		{"IPv6 wildcard zone", target, "metrics_listen: '[::%lo]:18889'", "metrics_listen"},
		{"control", target, "kill_switch: {api_listen: '127.0.0.1:18889'}", "kill_switch.api_listen"},
		{"scan", target, "scan_api: {listen: '[::ffff:127.0.0.1]:18889'}", "scan_api.listen"},
		{"reverse", target, "reverse_proxy: {enabled: true, listen: ':18889'}", "reverse_proxy.listen"},
		{"disabled reverse", target, "reverse_proxy: {enabled: false, listen: '127.0.0.1:18889'}", ""},
		{"same host spelling", "proxy.vendor.example:18889", "metrics_listen: 'PROXY.vendor.example:18889'", "metrics_listen"},
		{"other IP", target, "metrics_listen: '127.0.0.2:18889'", ""},
		{"other family", target, "metrics_listen: '[::1]:18889'", ""},
		{"other port", target, "fetch_proxy: {listen: '127.0.0.1:18888'}", ""},
		{"different host", "proxy.vendor.example:18889", "metrics_listen: 'other.vendor.example:18889'", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "pipelock.yaml")
			body := "forward_proxy: {enabled: true}\nagents:\n  pi: {listeners: ['" + tc.listener + "']}\n" + tc.extra + "\n"
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			err := validatePiProfile(path, piDefaultProfile, "http://"+tc.listener)
			if tc.conflict == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.conflict) {
				t.Fatalf("expected conflict with %q, got %v", tc.conflict, err)
			}
		})
	}
}

func TestPiConflictingProfileLeavesSettingsAndRecoveryAlone(t *testing.T) {
	for _, tc := range []struct{ name, extra string }{
		{"same", "      - 127.0.0.1:18889"},
		{"mapped", "      - '[::ffff:127.0.0.1]:18889'"},
		{"other", "  editor: {listeners: ['127.0.0.1:18889']}"},
		{"default", "  _default: {listeners: ['0.0.0.0:18889']}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv(piConfigDirEnv, dir)
			path := filepath.Join(dir, "pipelock.yaml")
			body := "forward_proxy: {enabled: true}\nagents:\n  pi:\n    listeners:\n      - 127.0.0.1:18889\n" + tc.extra + "\n"
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			settings := filepath.Join(dir, piSettingsFilename)
			state := piStatePath(settings)
			args := []string{"install", "--config", path, "--proxy", piTestProxyURL}
			for _, a := range [][]string{append(args, "--dry-run"), args} {
				if out, _, err := runPiCommand(t, a...); err == nil || !strings.Contains(err.Error(), "conflicts") || out != "" {
					t.Fatalf("install: %q, %v", out, err)
				}
				for _, f := range []string{settings, state} {
					if _, err := os.Stat(f); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("unexpected file %s: %v", f, err)
					}
				}
			}
			prev := []byte(`{"theme":"dark","httpProxy":"` + piTestProxyURL + `"}`)
			if err := os.WriteFile(settings, prev, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := writePiState(state, piState{Version: piStateVersion, Phase: piStatePhasePrepared, Proxy: piTestProxyURL, SettingsExisted: true}); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(filepath.Clean(state))
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := runPiCommand(t, args...); err == nil || !strings.Contains(err.Error(), "move the conflicting listener") {
				t.Fatalf("recovery: %v", err)
			}
			for file, want := range map[string][]byte{settings: prev, state: before} {
				if got, err := os.ReadFile(filepath.Clean(file)); err != nil || !bytes.Equal(got, want) {
					t.Fatalf("%s changed during refused recovery: %v", file, err)
				}
			}
			if _, _, err := runPiCommand(t, "remove"); err != nil {
				t.Fatalf("rollback with a conflicting declaration: %v", err)
			}
			got := readPiSettingsForTest(t, settings)
			if len(got) != 1 || stringValue(t, got["theme"]) != "dark" {
				t.Fatalf("rollback lost the original settings: %s", got)
			}
		})
	}
}

func TestPiListenerPortBounds(t *testing.T) {
	for _, port := range []string{"0", "65536", "999999999999999999999"} {
		t.Run(port, func(t *testing.T) {
			proxyURL := "http://127.0.0.1:" + port
			configPath := filepath.Join(t.TempDir(), "pipelock.yaml")
			body := "forward_proxy:\n  enabled: true\nagents:\n  pi:\n    listeners: [127.0.0.1:" + port + "]\n"
			if err := os.WriteFile(configPath, []byte(body), 0o600); err != nil {
				t.Fatalf("write invalid listener config: %v", err)
			}
			if err := validatePiProfile(configPath, piDefaultProfile, proxyURL); err == nil {
				t.Fatal("invalid matching listener accepted")
			}
		})
	}
	for _, port := range []string{"1", "65535"} {
		t.Run(port, func(t *testing.T) {
			proxyURL := "http://127.0.0.1:" + port
			configPath := writePiPipelockConfig(t, proxyURL)
			if err := validatePiProfile(configPath, piDefaultProfile, proxyURL); err != nil {
				t.Fatalf("valid matching listener rejected: %v", err)
			}
		})
	}
}

func TestPiProfileValidationConfigurationFailures(t *testing.T) {
	tests := []struct {
		name string
		body string
		want string
	}{
		{name: "forward proxy disabled", body: "agents:\n  pi:\n    listeners: [127.0.0.1:18889]\n", want: "forward_proxy.enabled"},
		{name: "profile missing", body: "forward_proxy:\n  enabled: true\n", want: "does not define"},
		{name: "malformed config", body: "agents: [\n", want: "loading Pipelock config"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "pipelock.yaml")
			if err := os.WriteFile(path, []byte(test.body), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			err := validatePiProfile(path, piDefaultProfile, piTestProxyURL)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("validatePiProfile error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestPiSettingsAndStateFailurePaths(t *testing.T) {
	t.Run("settings", func(t *testing.T) {
		dir := t.TempDir()
		tests := []struct {
			name string
			path string
			body string
			want string
		}{
			{name: "malformed JSON", path: filepath.Join(dir, "bad.json"), body: "{", want: "parsing Pi settings"},
			{name: "JSON null", path: filepath.Join(dir, "null.json"), body: "null", want: "expected a JSON object"},
			{name: "directory", path: dir, want: "reading Pi settings"},
		}
		for _, test := range tests {
			t.Run(test.name, func(t *testing.T) {
				if test.body != "" {
					if err := os.WriteFile(test.path, []byte(test.body), 0o600); err != nil {
						t.Fatalf("seed settings: %v", err)
					}
				}
				_, _, err := readPiSettings(test.path)
				if err == nil || !strings.Contains(err.Error(), test.want) {
					t.Fatalf("readPiSettings error = %v, want %q", err, test.want)
				}
			})
		}
	})
	t.Run("state", func(t *testing.T) {
		dir := t.TempDir()
		tests := []struct {
			name string
			path string
			body string
			want string
		}{
			{name: "malformed JSON", path: filepath.Join(dir, "bad.json"), body: "{", want: "parsing Pi integration state"},
			{name: "invalid shape", path: filepath.Join(dir, "invalid.json"), body: `{"version":0,"phase":"other","proxy":""}`, want: "invalid"},
			{name: "missing settings flag", path: filepath.Join(dir, "missing-settings.json"), body: `{"version":1,"phase":"prepared","proxy":"http://127.0.0.1:18889","had_http_proxy":false}`, want: "incomplete"},
			{name: "null prior flag", path: filepath.Join(dir, "null-prior.json"), body: `{"version":1,"phase":"prepared","proxy":"http://127.0.0.1:18889","settings_existed":true,"had_http_proxy":null}`, want: "incomplete"},
			{name: "inconsistent flags", path: filepath.Join(dir, "contradiction.json"), body: `{"version":1,"phase":"prepared","proxy":"http://127.0.0.1:18889","settings_existed":false,"had_http_proxy":true,"prior_http_proxy":null}`, want: "inconsistent"},
			{name: "missing prior value", path: filepath.Join(dir, "missing-prior.json"), body: `{"version":1,"phase":"active","proxy":"http://127.0.0.1:18889","settings_existed":true,"had_http_proxy":true}`, want: "invalid prior"},
			{name: "unexpected prior value", path: filepath.Join(dir, "unexpected-prior.json"), body: `{"version":1,"phase":"active","proxy":"http://127.0.0.1:18889","settings_existed":true,"had_http_proxy":false,"prior_http_proxy":"http://previous.example:8080"}`, want: "unexpected prior"},
			{name: "directory", path: dir, want: "reading Pi integration state"},
		}
		for _, test := range tests {
			t.Run(test.name, func(t *testing.T) {
				if test.body != "" {
					if err := os.WriteFile(test.path, []byte(test.body), 0o600); err != nil {
						t.Fatalf("seed state: %v", err)
					}
				}
				_, _, err := readPiState(test.path)
				if err == nil || !strings.Contains(err.Error(), test.want) {
					t.Fatalf("readPiState error = %v, want %q", err, test.want)
				}
			})
		}
	})
	t.Run("state write failures", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "missing", "state.json")
		if err := writePiState(path, piState{Version: piStateVersion, Phase: piStatePhaseActive, Proxy: piTestProxyURL}); err == nil {
			t.Fatal("writePiState succeeded in missing directory")
		}
		if err := writePiState(filepath.Join(t.TempDir(), "invalid.json"), piState{PriorHTTPProxy: json.RawMessage("{")}); err == nil {
			t.Fatal("writePiState accepted invalid raw JSON")
		}
	})
	t.Run("invalid settings marshal", func(t *testing.T) {
		if _, err := marshalPiSettings(map[string]json.RawMessage{"bad": json.RawMessage("{")}); err == nil {
			t.Fatal("marshalPiSettings accepted invalid raw JSON")
		}
	})
}

func TestPiCommandFailurePaths(t *testing.T) {
	t.Run("file in place of settings directory", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "file")
		t.Setenv(piConfigDirEnv, path)
		if err := os.WriteFile(path, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, _, err := runPiCommand(t, "install", "--config", writePiPipelockConfig(t, piTestProxyURL), "--proxy", piTestProxyURL)
		if err == nil || !strings.Contains(err.Error(), "creating Pi config directory") {
			t.Fatalf("expected directory error, got %v", err)
		}
		if data, err := os.ReadFile(filepath.Clean(path)); err != nil || string(data) != "keep" {
			t.Fatalf("file changed: %v", err)
		}
	})
	t.Run("retry cleanup after settings were restored", func(t *testing.T) {
		if !secperm.Enforced || os.Geteuid() == 0 {
			t.Skip("requires directory write restrictions from Unix mode bits")
		}
		dir := t.TempDir()
		t.Setenv(piConfigDirEnv, dir)
		settings := filepath.Join(dir, piSettingsFilename)
		path := piStatePath(settings)
		state := piState{Version: piStateVersion, Phase: piStatePhaseRemoving, Proxy: piTestProxyURL}
		if err := writePiState(path, state); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, piLockFilename), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, os.ModeDir|0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { restoreDirPerms(dir) })
		_, _, err := runPiCommand(t, "remove")
		restoreDirPerms(dir)
		if !errors.Is(err, os.ErrPermission) || !strings.Contains(err.Error(), "removing stale Pi integration state") {
			t.Fatalf("expected cleanup refusal, got %v", err)
		}
		if _, _, err := runPiCommand(t, "remove"); err != nil {
			t.Fatalf("retry after cleanup refusal: %v", err)
		}
		for _, file := range []string{settings, path} {
			if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("expected %s to be absent: %v", file, err)
			}
		}
	})
	t.Run("install rejects invalid config", func(t *testing.T) {
		t.Setenv(piConfigDirEnv, t.TempDir())
		configPath := filepath.Join(t.TempDir(), "invalid.yaml")
		if err := os.WriteFile(configPath, []byte("agents: [\n"), 0o600); err != nil {
			t.Fatalf("seed config: %v", err)
		}
		_, _, err := runPiCommand(t, "install", "--config", configPath, "--proxy", piTestProxyURL)
		if err == nil || !strings.Contains(err.Error(), "loading Pipelock config") {
			t.Fatalf("install error = %v, want config refusal", err)
		}
	})
	t.Run("install rejects malformed settings and state", func(t *testing.T) {
		for _, test := range []struct {
			name      string
			settings  string
			state     string
			wantError string
		}{
			{name: "settings", settings: "{", wantError: "parsing Pi settings"},
			{name: "state", settings: "{}", state: "{", wantError: "parsing Pi integration state"},
		} {
			t.Run(test.name, func(t *testing.T) {
				dir := t.TempDir()
				t.Setenv(piConfigDirEnv, dir)
				settingsPath := filepath.Join(dir, piSettingsFilename)
				if err := os.WriteFile(settingsPath, []byte(test.settings), 0o600); err != nil {
					t.Fatalf("seed settings: %v", err)
				}
				if test.state != "" {
					if err := os.WriteFile(piStatePath(settingsPath), []byte(test.state), 0o600); err != nil {
						t.Fatalf("seed state: %v", err)
					}
				}
				configPath := writePiPipelockConfig(t, piTestProxyURL)
				_, _, err := runPiCommand(t, "install", "--config", configPath, "--proxy", piTestProxyURL)
				if err == nil || !strings.Contains(err.Error(), test.wantError) {
					t.Fatalf("install error = %v, want %q", err, test.wantError)
				}
			})
		}
	})
	t.Run("remove rejects malformed state and settings", func(t *testing.T) {
		for _, test := range []struct {
			name      string
			settings  string
			state     string
			wantError string
		}{
			{name: "state", settings: "{}", state: "{", wantError: "parsing Pi integration state"},
			{name: "settings", settings: "{", state: `{"version":1,"phase":"active","proxy":"http://127.0.0.1:18889","settings_existed":true,"had_http_proxy":false}`, wantError: "parsing Pi settings"},
		} {
			t.Run(test.name, func(t *testing.T) {
				dir := t.TempDir()
				t.Setenv(piConfigDirEnv, dir)
				settingsPath := filepath.Join(dir, piSettingsFilename)
				if err := os.WriteFile(settingsPath, []byte(test.settings), 0o600); err != nil {
					t.Fatalf("seed settings: %v", err)
				}
				if err := os.WriteFile(piStatePath(settingsPath), []byte(test.state), 0o600); err != nil {
					t.Fatalf("seed state: %v", err)
				}
				_, _, err := runPiCommand(t, "remove")
				if err == nil || !strings.Contains(err.Error(), test.wantError) {
					t.Fatalf("remove error = %v, want %q", err, test.wantError)
				}
			})
		}
	})
}

func TestPiSettingsPathUsesEnvironmentOverride(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(piConfigDirEnv, dir)
	path, err := piSettingsPath()
	if err != nil {
		t.Fatalf("piSettingsPath: %v", err)
	}
	if want := filepath.Join(dir, piSettingsFilename); path != want {
		t.Fatalf("path = %q, want %q", path, want)
	}
}

func TestPiSettingsPathDefaultAndProxyMatchFailures(t *testing.T) {
	t.Setenv(piConfigDirEnv, "")
	path, err := piSettingsPath()
	if err != nil {
		t.Fatalf("piSettingsPath: %v", err)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("os.UserHomeDir: %v", err)
	}
	if want := filepath.Join(home, piConfigDirname, piSettingsFilename); path != want {
		t.Fatalf("path = %q, want %q", path, want)
	}
	if _, err := piListenerAddress("http://[::1"); err == nil {
		t.Fatal("piListenerAddress accepted malformed URL")
	}
	if piHTTPProxyMatches(map[string]json.RawMessage{}, piTestProxyURL) {
		t.Fatal("piHTTPProxyMatches accepted missing value")
	}
	if piHTTPProxyMatches(map[string]json.RawMessage{piHTTPProxyKey: json.RawMessage(`1`)}, piTestProxyURL) {
		t.Fatal("piHTTPProxyMatches accepted non-string value")
	}
	if piHTTPProxyMatches(map[string]json.RawMessage{piHTTPProxyKey: json.RawMessage(`null`)}, "") {
		t.Fatal("piHTTPProxyMatches treated null as an empty string")
	}
}

func writePiPipelockConfig(t *testing.T, proxyURL string) string {
	t.Helper()
	listener, err := piListenerAddress(proxyURL)
	if err != nil {
		t.Fatalf("piListenerAddress: %v", err)
	}
	path := filepath.Join(t.TempDir(), "pipelock.yaml")
	body := "forward_proxy:\n  enabled: true\nagents:\n  pi:\n    listeners:\n      - " + listener + "\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write Pipelock config: %v", err)
	}
	return path
}

func runPiCommand(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	cmd := PiCmd()
	cmd.SetArgs(args)
	var stdout, stderr bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	err := cmd.Execute()
	return stdout.String(), stderr.String(), err
}

func readPiSettingsForTest(t *testing.T, path string) map[string]json.RawMessage {
	t.Helper()
	settings, _, err := readPiSettings(path)
	if err != nil {
		t.Fatalf("readPiSettings: %v", err)
	}
	return settings
}

func stringValue(t *testing.T, raw json.RawMessage) string {
	t.Helper()
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatalf("unmarshal string: %v", err)
	}
	return value
}
