// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/cli/diag"
)

// A config init just wrote has opt-in controls off and detection set to warn.
// verify-install must say so as inactive controls, not as six failures, while
// the checks that do run still pass.
func TestInitConfigVerifyInstallReadsInactiveNotFailed(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("AppData", filepath.Join(home, "AppData"))
	configPath := filepath.Join(home, "pipelock.yaml")

	initCmd := rootCmd()
	initCmd.SetArgs([]string{"init", "--scan-home", home, "--output", configPath, "--no-auditor", "--skip-canary", "--skip-validate"})
	var initOut bytes.Buffer
	initCmd.SetOut(&initOut)
	initCmd.SetErr(&initOut)
	if err := initCmd.Execute(); err != nil {
		t.Fatalf("init: %v\n%s", err, initOut.String())
	}

	verify := rootCmd()
	verify.SetArgs([]string{"verify-install", "--config", configPath, "--json", "--no-color"})
	var out bytes.Buffer
	verify.SetOut(&out)
	verify.SetErr(&bytes.Buffer{})
	// On a host the run exits 0; inside a container the inconclusive
	// containment probes exit 2. Either way the scanning verdict is in the report.
	_ = verify.Execute()

	var report diag.VerifyReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("verify-install output is not a report: %v\n%s", err, out.String())
	}

	wantInactive := map[string]bool{
		"scanning_websocket":         true,
		"scanning_injection":         true,
		"browser_shield":             true,
		"file_sentry":                true,
		"mcp_binary_integrity_smoke": true,
		"mcp_tool_provenance_smoke":  true,
	}
	for _, c := range report.Checks {
		// Containment probes depend on the host (a container with working
		// egress fails them correctly), so only scanning checks are asserted.
		if c.Category == "scanning" && c.Status == "fail" {
			t.Errorf("check %s failed on init's own config: %s", c.Name, c.Detail)
		}
		if wantInactive[c.Name] && c.Status != "inactive" {
			t.Errorf("check %s status = %s, want inactive (%s)", c.Name, c.Status, c.Detail)
		}
		if !wantInactive[c.Name] && c.Category == "scanning" && c.Status != "pass" {
			t.Errorf("scanning check %s status = %s, want pass (%s)", c.Name, c.Status, c.Detail)
		}
	}
	if report.Summary.Inactive != len(wantInactive) {
		t.Errorf("summary = %+v, want %d inactive", report.Summary, len(wantInactive))
	}
	if report.Summary.Scanning != "partial" {
		t.Errorf("scanning = %q, want partial", report.Summary.Scanning)
	}
}
