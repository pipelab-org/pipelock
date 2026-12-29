// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package diag

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDoctorLegacyAskWarnings_EachFieldIndependently(t *testing.T) {
	cases := []struct {
		name             string
		responseAction   string
		baselineAction   string
		wantResponseWarn bool
		wantBaselineWarn bool
	}{
		{
			name:             "response_scanning_ask_only",
			responseAction:   "ask",
			baselineAction:   "block",
			wantResponseWarn: true,
			wantBaselineWarn: false,
		},
		{
			name:             "behavioral_baseline_ask_only",
			responseAction:   "block",
			baselineAction:   "ask",
			wantResponseWarn: false,
			wantBaselineWarn: true,
		},
		{
			name:             "clean_block_only",
			responseAction:   "block",
			baselineAction:   "block",
			wantResponseWarn: false,
			wantBaselineWarn: false,
		},
	}

	for _, tc := range cases {
		for _, enforce := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/enforce_%t", tc.name, enforce), func(t *testing.T) {
				dir := t.TempDir()
				profileDir := filepath.ToSlash(filepath.Join(dir, "profiles"))
				if err := os.MkdirAll(profileDir, 0o700); err != nil {
					t.Fatal(err)
				}
				cfgPath := filepath.Join(dir, "pipelock.yaml")
				body := fmt.Sprintf(
					"version: 1\nenforce: %t\nflight_recorder: {enabled: false}\nsession_profiling: {enabled: true}\nresponse_scanning:\n  enabled: true\n  action: %s\nbehavioral_baseline:\n  enabled: true\n  profile_dir: %q\n  deviation_action: %s\n",
					enforce, tc.responseAction, profileDir, tc.baselineAction,
				)
				if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}

				for _, mode := range []struct {
					label string
					args  []string
					json  bool
				}{
					{label: "text", args: []string{"--no-color", "--config", cfgPath}, json: false},
					{label: "json", args: []string{"--json", "--config", cfgPath}, json: true},
					{label: "startup_json", args: []string{"--startup", "--json", "--config", cfgPath}, json: true},
				} {
					t.Run(mode.label, func(t *testing.T) {
						cmd := DoctorCmd()
						var out, errOut bytes.Buffer
						cmd.SetOut(&out)
						cmd.SetErr(&errOut)
						cmd.SetArgs(mode.args)
						// doctor exits non-zero when warnings/failures exist; inspect output directly.
						_ = cmd.Execute()

						if !mode.json {
							text := out.String()
							wantRespCount := 0
							if tc.wantResponseWarn {
								wantRespCount = 1
							}
							if got := strings.Count(text, "response_scanning.action_deprecated"); got != wantRespCount {
								t.Errorf("text response_scanning.action_deprecated count = %d, want %d\n%s", got, wantRespCount, text)
							}
							wantBaseCount := 0
							if tc.wantBaselineWarn {
								wantBaseCount = 1
							}
							if got := strings.Count(text, "behavioral_baseline.deviation_action_deprecated"); got != wantBaseCount {
								t.Errorf("text behavioral_baseline.deviation_action_deprecated count = %d, want %d\n%s", got, wantBaseCount, text)
							}
							return
						}

						var report doctorReport
						if err := json.Unmarshal(out.Bytes(), &report); err != nil {
							t.Fatalf("unmarshal doctor JSON: %v\nstdout=%s\nstderr=%s", err, out.String(), errOut.String())
						}

						var respCount, baseCount int
						for _, chk := range report.Checks {
							switch chk.Name {
							case "response_scanning.action_deprecated":
								respCount++
								if chk.Status != doctorStatusWarn || chk.Surface != doctorSurfaceConfig {
									t.Errorf("unexpected response_scanning.action_deprecated check: %+v", chk)
								}
								if !strings.Contains(chk.Detail, `legacy "ask" action is deprecated`) {
									t.Errorf("response_scanning.action_deprecated detail missing deprecation text: %q", chk.Detail)
								}
							case "behavioral_baseline.deviation_action_deprecated":
								baseCount++
								if chk.Status != doctorStatusWarn || chk.Surface != doctorSurfaceConfig {
									t.Errorf("unexpected behavioral_baseline.deviation_action_deprecated check: %+v", chk)
								}
								if !strings.Contains(chk.Detail, `legacy "ask" action is deprecated`) {
									t.Errorf("behavioral_baseline.deviation_action_deprecated detail missing deprecation text: %q", chk.Detail)
								}
							}
							if tc.wantBaselineWarn && !enforce && strings.HasSuffix(chk.Name, "_mcp_input_or_baseline") && chk.Enforcing {
								t.Errorf("audit mode baseline check %s unexpectedly reported enforcing=true: %+v", chk.Name, chk)
							}
						}

						wantRespCount := 0
						if tc.wantResponseWarn {
							wantRespCount = 1
						}
						if respCount != wantRespCount {
							t.Errorf("response_scanning.action_deprecated count = %d, want %d", respCount, wantRespCount)
						}
						wantBaseCount := 0
						if tc.wantBaselineWarn {
							wantBaseCount = 1
						}
						if baseCount != wantBaseCount {
							t.Errorf("behavioral_baseline.deviation_action_deprecated count = %d, want %d", baseCount, wantBaseCount)
						}
						if (tc.wantResponseWarn || tc.wantBaselineWarn) && report.Summary.Warnings < 1 {
							t.Errorf("summary.warnings = %d, want >= 1", report.Summary.Warnings)
						}
					})
				}
			})
		}
	}
}

func TestDiagnoseAndTestCmdLegacyAskWarnings(t *testing.T) {
	dir := t.TempDir()
	profileDir := filepath.ToSlash(filepath.Join(dir, "profiles"))
	if err := os.MkdirAll(profileDir, 0o700); err != nil {
		t.Fatal(err)
	}
	legacyPath := filepath.Join(dir, "legacy-ask.yaml")
	legacyBody := fmt.Sprintf(
		"version: 1\nflight_recorder: {enabled: false}\nsession_profiling: {enabled: true}\nresponse_scanning:\n  enabled: true\n  action: ask\nbehavioral_baseline:\n  enabled: true\n  profile_dir: %q\n  deviation_action: ask\n",
		profileDir,
	)
	if err := os.WriteFile(legacyPath, []byte(legacyBody), 0o600); err != nil {
		t.Fatal(err)
	}
	cleanPath := filepath.Join(dir, "clean-block.yaml")
	cleanBody := fmt.Sprintf(
		"version: 1\nflight_recorder: {enabled: false}\nsession_profiling: {enabled: true}\nresponse_scanning:\n  enabled: true\n  action: block\nbehavioral_baseline:\n  enabled: true\n  profile_dir: %q\n  deviation_action: block\n",
		profileDir,
	)
	if err := os.WriteFile(cleanPath, []byte(cleanBody), 0o600); err != nil {
		t.Fatal(err)
	}

	wantWarnings := []string{
		`pipelock: warning: response_scanning.action: legacy "ask" action is deprecated`,
		`pipelock: warning: behavioral_baseline.deviation_action: legacy "ask" action is deprecated`,
	}

	for _, tc := range []struct {
		name     string
		cfgPath  string
		wantOnce bool
	}{
		{name: "legacy", cfgPath: legacyPath, wantOnce: true},
		{name: "clean", cfgPath: cleanPath, wantOnce: false},
	} {
		t.Run("diagnose/"+tc.name, func(t *testing.T) {
			cmd := DiagnoseCmd()
			var out, errOut bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&errOut)
			cmd.SetArgs([]string{"--json", "--config", tc.cfgPath})
			if err := cmd.Execute(); err != nil {
				t.Fatalf("diagnose (%s): %v; stderr=%s", tc.name, err, errOut.String())
			}
			var parsed map[string]any
			if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
				t.Fatalf("diagnose (%s) stdout JSON invalid: %v; stdout=%s", tc.name, err, out.String())
			}
			for _, want := range wantWarnings {
				wantCount := 0
				if tc.wantOnce {
					wantCount = 1
				}
				if got := strings.Count(errOut.String(), want); got != wantCount {
					t.Errorf("diagnose (%s) stderr count for %q = %d, want %d\n%s", tc.name, want, got, wantCount, errOut.String())
				}
			}
		})

		t.Run("test/"+tc.name, func(t *testing.T) {
			cmd := TestCmd()
			var out, errOut bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&errOut)
			cmd.SetArgs([]string{"--json", "--category", "dlp", "--config", tc.cfgPath})
			if err := cmd.Execute(); err != nil {
				t.Fatalf("test (%s): %v; stderr=%s", tc.name, err, errOut.String())
			}
			var parsed map[string]any
			if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
				t.Fatalf("test (%s) stdout JSON invalid: %v; stdout=%s", tc.name, err, out.String())
			}
			for _, want := range wantWarnings {
				wantCount := 0
				if tc.wantOnce {
					wantCount = 1
				}
				if got := strings.Count(errOut.String(), want); got != wantCount {
					t.Errorf("test (%s) stderr count for %q = %d, want %d\n%s", tc.name, want, got, wantCount, errOut.String())
				}
			}
		})
	}
}

func TestDoctorLegacyAskWarnings_ExplicitAskTimeoutSeconds(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "timeout.yaml")
	body := "version: 1\nflight_recorder: {enabled: false}\nresponse_scanning:\n  enabled: true\n  action: block\n  ask_timeout_seconds: 15\n"
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := DoctorCmd()
	var out, errOut bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs([]string{"--json", "--config", cfgPath})
	_ = cmd.Execute()

	var report doctorReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal doctor JSON: %v\nstdout=%s\nstderr=%s", err, out.String(), errOut.String())
	}

	var count int
	for _, chk := range report.Checks {
		if chk.Name == "response_scanning.ask_timeout_seconds_deprecated" {
			count++
			if chk.Status != doctorStatusWarn || chk.Surface != doctorSurfaceConfig {
				t.Errorf("unexpected ask_timeout_seconds check: %+v", chk)
			}
			if !strings.Contains(chk.Detail, "deprecated no-op") {
				t.Errorf("unexpected ask_timeout_seconds detail: %q", chk.Detail)
			}
		}
	}
	if count != 1 {
		t.Fatalf("response_scanning.ask_timeout_seconds_deprecated count = %d, want 1", count)
	}
}
