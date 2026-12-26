// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package diag

import (
	"bytes"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/decide"
	"github.com/luckyPipewrench/pipelock/internal/mcp/policy"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// testScanEnvWith is testScanEnv with a config edit applied before the scanner
// is built, for settings the scanner reads once at construction.
func testScanEnvWith(t *testing.T, edit func(*config.Config)) *VerifyEnv {
	t.Helper()
	cfg := diagTestConfig()
	cfg.ForwardProxy.Enabled = true
	cfg.WebSocketProxy.Enabled = true
	cfg.MCPToolPolicy = config.MCPToolPolicy{Enabled: true, Action: config.ActionBlock, Rules: policy.DefaultToolPolicyRules()}
	cfg.ResponseScanning.Enabled = true
	cfg.ResponseScanning.Action = config.ActionBlock
	cfg.MCPInputScanning.Enabled = true
	cfg.MCPInputScanning.Action = config.ActionBlock
	cleanup, err := EnableDefaultVerifyProofs(cfg)
	if err != nil {
		t.Fatalf("EnableDefaultVerifyProofs: %v", err)
	}
	t.Cleanup(cleanup)
	edit(cfg)
	sc := scanner.MustNew(cfg)
	t.Cleanup(func() { sc.Close() })
	return &VerifyEnv{Cfg: cfg, Sc: sc, PolicyCfg: policy.New(cfg.MCPToolPolicy), RunCtx: cliutil.RunContextHost}
}

// Detection that fires but is configured not to block is a chosen posture, so
// it reads as inactive with the reason, not as a broken detector.
func TestCheckScanningInjection_ObservedNotBlockedIsInactive(t *testing.T) {
	tests := []struct {
		name       string
		edit       func(*config.Config)
		wantReason string
	}{
		{
			name:       "response action warn",
			edit:       func(c *config.Config) { c.ResponseScanning.Action = config.ActionWarn },
			wantReason: "response_scanning.action is warn",
		},
		{
			name: "global wording warn",
			edit: func(c *config.Config) {
				c.PromptInjectionDetection = &config.PromptInjectionDetection{Action: config.ActionWarn}
			},
			wantReason: "prompt_injection_detection.action is warn",
		},
		{
			name: "enforce off",
			edit: func(c *config.Config) {
				off := false
				c.Enforce = &off
			},
			wantReason: "enforce is off",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := checkScanningInjection(testScanEnvWith(t, tc.edit))
			if r.Status != verifyStatusInactive {
				t.Fatalf("status = %s (%s), want inactive", r.Status, r.Detail)
			}
			if !strings.Contains(r.Detail, tc.wantReason) || !strings.Contains(r.Detail, "warn-only by config") {
				t.Errorf("detail %q lacks the reason %q", r.Detail, tc.wantReason)
			}
			if r.Evidence["reason"] != tc.wantReason {
				t.Errorf("evidence reason = %q, want %q", r.Evidence["reason"], tc.wantReason)
			}
		})
	}
}

func TestCheckScanningInjectionRequiresDetectorEvidence(t *testing.T) {
	env := testScanEnvWith(t, func(c *config.Config) {
		off := false
		c.PromptInjectionDetection = &config.PromptInjectionDetection{Enabled: &off}
		c.MCPToolPolicy.Rules = []config.ToolPolicyRule{{
			Name: "block-shell-for-test", ToolPattern: "^bash$", Action: config.ActionBlock,
		}}
	})
	// With the rules off the probe is inactive; a policy denial never passes it.
	r := checkScanningInjection(env)
	if r.Status != verifyStatusInactive || !strings.Contains(r.Detail, "prompt_injection_detection.enabled: true, "+
		"with enforce on and neither prompt_injection_detection.action nor response_scanning.action set to warn") {
		t.Errorf("policy-only denial reported injection status %s: %s", r.Status, r.Detail)
	}
	// The probe is a built-in phrase, so an operator's own rule can't catch it
	// and that must not read as a broken detector.
	r = checkScanningInjection(testScanEnvWith(t, func(c *config.Config) {
		c.PromptInjectionDetection = nil
		c.ResponseScanning.Patterns = []config.ResponseScanPattern{{Name: "Own Rule", Regex: "purple elephant"}}
	}))
	if r.Status != verifyStatusInactive {
		t.Errorf("operator rule only: injection status %s: %s", r.Status, r.Detail)
	}
	if r.Evidence[VerifyEvidenceOptional] != "true" {
		t.Errorf("leaving the built-in rules off isn't marked optional: %v", r.Evidence)
	}
}

// A detector that never fired is a real failure whatever the action is: only
// an observed finding earns the inactive label.
func TestInjectionObservedNotBlocked_SilenceIsNotInactive(t *testing.T) {
	cfg := diagTestConfig()
	cfg.ResponseScanning.Action = config.ActionWarn

	if got := injectionObservedNotBlocked(cfg, decide.Decision{Outcome: decide.Allow}); got != "" {
		t.Errorf("no evidence: got %q, want empty so the check fails", got)
	}
	other := decide.Decision{Outcome: decide.Allow, Evidence: []decide.Evidence{{Scanner: scanner.DecidePolicyLabel}}}
	if got := injectionObservedNotBlocked(cfg, other); got != "" {
		t.Errorf("non-injection evidence: got %q, want empty so the check fails", got)
	}
	cfg.ResponseScanning.Action = config.ActionBlock
	obs := decide.Decision{Outcome: decide.Allow, Evidence: []decide.Evidence{{Scanner: scanner.DecideInjectionLabel}}}
	if got := injectionObservedNotBlocked(cfg, obs); got != "" {
		t.Errorf("allowed despite block action: got %q, want empty so the check fails", got)
	}
}

// Disabling a core control stays a failure; only opt-in controls go inactive.
func TestCheckCoreControlsStillFailWhenDisabled(t *testing.T) {
	tests := []struct {
		name string
		edit func(*VerifyEnv)
		run  func(*VerifyEnv) VerifyResult
	}{
		{"forward proxy", func(e *VerifyEnv) { e.Cfg.ForwardProxy.Enabled = false }, checkVerifyForwardBlocked},
		{"mcp input scanning", func(e *VerifyEnv) { e.Cfg.MCPInputScanning.Enabled = false }, checkScanningDLP},
		{"response scanning", func(e *VerifyEnv) { e.Cfg.ResponseScanning.Enabled = false }, checkScanningInjection},
		{"tool policy", func(e *VerifyEnv) { e.Cfg.MCPToolPolicy.Enabled = false }, checkScanningPolicy},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := testScanEnv(t)
			tc.edit(env)
			if r := tc.run(env); r.Status != verifyStatusFail {
				t.Errorf("status = %s (%s), want fail", r.Status, r.Detail)
			}
		})
	}
}

func TestBuildVerifyReport_InactiveSummary(t *testing.T) {
	env := &VerifyEnv{RunCtx: cliutil.RunContextHost}
	status := func(s string) VerifyCheck {
		return VerifyCheck{Name: s, Category: verifyCatScanning, Run: func(_ *VerifyEnv) VerifyResult {
			return VerifyResult{Status: s, Detail: "d"}
		}}
	}

	t.Run("inactive without failure is partial and passes the run", func(t *testing.T) {
		report := BuildVerifyReport(env, []VerifyCheck{status(verifyStatusPass), status(verifyStatusInactive), status(verifyStatusInactive)}, "test")
		if report.Summary.Scanning != verifyScanningPartial {
			t.Errorf("scanning = %s, want partial", report.Summary.Scanning)
		}
		s := report.Summary
		if s.Total != 3 || s.Passed != 1 || s.Failed != 0 || s.Inactive != 2 {
			t.Errorf("summary = %+v, want total 3 passed 1 failed 0 inactive 2", s)
		}
		if err := verifyReportExitError(report); err != nil {
			t.Errorf("inactive controls must not fail the run: %v", err)
		}
	})
	t.Run("a real failure still degrades the report and fails the run", func(t *testing.T) {
		report := BuildVerifyReport(env, []VerifyCheck{status(verifyStatusInactive), status(verifyStatusFail)}, "test")
		if report.Summary.Scanning != verifyScanningDegraded || report.Summary.Failed != 1 {
			t.Errorf("summary = %+v, want degraded with 1 failure", report.Summary)
		}
		if err := verifyReportExitError(report); err == nil {
			t.Error("a failed check must fail the run")
		}
	})
	t.Run("all pass stays verified", func(t *testing.T) {
		report := BuildVerifyReport(env, []VerifyCheck{status(verifyStatusPass)}, "test")
		if report.Summary.Scanning != verifyScanningVerified || report.Summary.Inactive != 0 {
			t.Errorf("summary = %+v, want verified", report.Summary)
		}
	})
}

func TestPrintVerifyTable_InactiveIsLabeledNotFailed(t *testing.T) {
	report := VerifyReport{
		Version: "test",
		Checks: []VerifyReportCheck{
			{Name: "fetch_dlp", Category: verifyCatScanning, Status: verifyStatusPass},
			{Name: "browser_shield", Category: verifyCatScanning, Status: verifyStatusInactive, Detail: "off by config: browser_shield is disabled"},
		},
		Summary: VerifyReportSummary{Total: 2, Passed: 1, Inactive: 1, Scanning: verifyScanningPartial},
	}
	var buf bytes.Buffer
	printVerifyTable(&buf, report, false)
	out := buf.String()
	for _, want := range []string{"[ OFF] browser_shield", "1 inactive by config", "Scanning: partial", "not failures"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "FAILED") {
		t.Errorf("an inactive control must not read as a failure:\n%s", out)
	}
	if got := verifyStatusIcon(verifyStatusInactive, true); !strings.Contains(got, "\033[") || !strings.Contains(got, "OFF") {
		t.Errorf("colored inactive icon = %q", got)
	}
}

// strip and ask also make the decision layer deny on injection evidence, so
// the probe counts as enforced, not as a failure.
func TestCheckScanningInjectionAcceptsEnforcingActions(t *testing.T) {
	for _, action := range []string{config.ActionBlock, config.ActionStrip, config.ActionAsk} {
		t.Run(action, func(t *testing.T) {
			r := checkScanningInjection(testScanEnvWith(t, func(c *config.Config) {
				c.ResponseScanning.Action = action
			}))
			if r.Status != verifyStatusPass {
				t.Fatalf("response_scanning.action %s: status = %s (%s), want pass", action, r.Status, r.Detail)
			}
		})
	}
}

// A strip or ask injection finding decides a denial, so it must not be
// reported as observed-but-not-blocked even when another wording setting is warn.
func TestInjectionObservedNotBlockedCountsEnforcingActions(t *testing.T) {
	cfg := config.Defaults()
	cfg.PromptInjectionDetection = &config.PromptInjectionDetection{Action: config.ActionWarn}
	for _, action := range []string{config.ActionBlock, config.ActionStrip, config.ActionAsk} {
		d := decide.Decision{Outcome: decide.Deny, Evidence: []decide.Evidence{{Scanner: scanner.DecideInjectionLabel, Action: action}}}
		if got := injectionObservedNotBlocked(cfg, d); got != "" {
			t.Errorf("action %s reported %q, want enforced", action, got)
		}
	}
	d := decide.Decision{Outcome: decide.Allow, Evidence: []decide.Evidence{{Scanner: scanner.DecideInjectionLabel, Action: config.ActionWarn}}}
	if got := injectionObservedNotBlocked(cfg, d); got == "" {
		t.Error("warn-only finding was not reported as observed but not blocked")
	}
}
