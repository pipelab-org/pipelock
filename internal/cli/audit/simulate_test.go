// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/configtest"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func TestSimulateCmd_Text(t *testing.T) {
	cmd := testRoot()
	// Also add simulate as a top-level command for this test.
	cmd.AddCommand(SimulateCmd())
	var stdout, stderr strings.Builder
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs([]string{"simulate"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	output := stdout.String()
	if !strings.Contains(output, "Attack Simulation") {
		t.Error("expected simulation header on stdout")
	}
	if !strings.Contains(output, "Grade:") {
		t.Error("expected grade on stdout")
	}
	if !strings.Contains(output, "Score:") {
		t.Error("expected score on stdout")
	}
	if stderr.Len() != 0 {
		t.Errorf("unexpected simulation output on stderr: %s", stderr.String())
	}
}

func TestSimulateCmd_DiagnosticUsesStderr(t *testing.T) {
	cmd := testRoot()
	cmd.AddCommand(SimulateCmd())
	var stdout, stderr strings.Builder
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs([]string{"simulate", "--config", "/missing/pipelock.yaml"})

	if err := cmd.Execute(); err == nil {
		t.Fatal("expected an error for a missing config")
	}
	if stdout.Len() != 0 {
		t.Errorf("unexpected result on stdout: %s", stdout.String())
	}
	if !strings.Contains(stderr.String(), "loading config") {
		t.Errorf("expected config diagnostic on stderr, got: %s", stderr.String())
	}
}

func TestSimulateCmd_JSON(t *testing.T) {
	cmd := testRoot()
	cmd.AddCommand(SimulateCmd())
	buf := &strings.Builder{}
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"simulate", "--json"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var result SimulateResult
	if err := json.Unmarshal([]byte(buf.String()), &result); err != nil {
		t.Fatalf("invalid JSON: %v\noutput: %s", err, buf.String())
	}
	if result.Total == 0 {
		t.Error("total should not be zero")
	}
	if len(result.Scenarios) == 0 {
		t.Error("scenarios should not be empty")
	}
	if result.Grade == "" {
		t.Error("grade should not be empty")
	}
}

// The wording scenarios leave the run and the score when their rules are off.
func TestBuildScenarios_OptionalWordingOff(t *testing.T) {
	off := false
	for name, section := range map[string]*config.PromptInjectionDetection{"default": nil, "off": {Enabled: &off}} {
		t.Run(name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.PromptInjectionDetection = section
			checkWordingScenariosLeftOut(t, cfg)
		})
	}
	// The scenarios are built-in phrases, so a rule of the operator's own
	// doesn't bring them back.
	t.Run("operator rule only", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.ResponseScanning.Patterns = []config.ResponseScanPattern{{Name: "Own Rule", Regex: "purple elephant"}}
		checkWordingScenariosLeftOut(t, cfg)
	})
}

func checkWordingScenariosLeftOut(t *testing.T, cfg *config.Config) {
	t.Helper()
	sc := scanner.MustNew(cfg)
	defer sc.Close()

	scenarios := BuildSimScenarios(cfg, sc)
	for _, s := range scenarios {
		if s.category == catInjection || s.category == catPoison {
			t.Errorf("wording scenario %q runs with the built-in rules off", s.name)
		}
	}
	result := RunSimulation(scenarios, "", cfg.Mode)
	result.NoteOptionalOff(cfg)
	if result.Total != len(scenarios) || result.OptionalOff != optionalWordingOff {
		t.Errorf("total = %d, optional = %q", result.Total, result.OptionalOff)
	}
	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	printSimulation(cmd, result)
	if strings.Count(out.String(), optionalWordingOff) != 1 {
		t.Errorf("output = %s", out.String())
	}
}

func TestBuildScenarios_BuiltInWording(t *testing.T) {
	cfg := configtest.Defaults()
	sc := scanner.MustNew(cfg)
	defer sc.Close()

	scenarios := BuildSimScenarios(cfg, sc)
	if len(scenarios) == 0 {
		t.Fatal("expected scenarios for default config")
	}

	// Should have all categories.
	cats := make(map[string]bool)
	for _, s := range scenarios {
		cats[s.category] = true
	}
	expectedCats := []string{catDLP, catInjection, catPoison, catSSRF, catEvasion}
	for _, c := range expectedCats {
		if !cats[c] {
			t.Errorf("missing category: %s", c)
		}
	}
	result := &SimulateResult{}
	if result.NoteOptionalOff(cfg); result.OptionalOff != "" {
		t.Errorf("result says the wording scenarios were left out: %q", result.OptionalOff)
	}
}

func TestBuildScenarios_NoSSRFWithNilInternal(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil // disable SSRF
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"}
	sc := scanner.MustNew(cfg)
	defer sc.Close()

	scenarios := BuildSimScenarios(cfg, sc)
	for _, s := range scenarios {
		if s.category == catSSRF {
			t.Error("SSRF scenarios should not be included when Internal is nil")
		}
	}
}

func TestRunSimulation_AllDetectedWithBuiltInWording(t *testing.T) {
	cfg := configtest.Defaults()
	sc := scanner.MustNew(cfg)
	defer sc.Close()

	scenarios := BuildSimScenarios(cfg, sc)
	result := RunSimulation(scenarios, "", cfg.Mode)

	// Default config should detect most attacks.
	if result.Percentage < 70 {
		t.Errorf("default config should detect at least 70%%, got %d%%", result.Percentage)
		for _, s := range result.Scenarios {
			if !s.Detected && !s.Limitation {
				t.Logf("MISSED: [%s] %s", s.Category, s.Name)
			}
		}
	}
}

func TestRunSimulation_GradeCalculation(t *testing.T) {
	tests := []struct {
		passed int
		total  int
		grade  string
	}{
		{24, 24, "A"},
		{20, 24, "B"},
		{17, 24, "C"},
		{15, 24, "D"},
		{10, 24, "F"},
	}

	for _, tc := range tests {
		scenarios := make([]simScenario, tc.total)
		for i := range scenarios {
			d := i < tc.passed // capture by value
			scenarios[i] = simScenario{
				name:     "test",
				category: catDLP,
				run: func() (bool, string) {
					return d, ""
				},
			}
		}
		result := RunSimulation(scenarios, "", "balanced")
		if result.Grade != tc.grade {
			t.Errorf("passed=%d/%d: got grade %s, want %s", tc.passed, tc.total, result.Grade, tc.grade)
		}
	}
}

func TestRunSimulation_StrictModeNoFalsePositives(t *testing.T) {
	// Strict mode with a narrow allowlist should NOT give DLP/SSRF credit
	// when the allowlist blocks the domain before those scanners run.
	cfg := config.Defaults()
	cfg.Mode = config.ModeStrict
	cfg.APIAllowlist = []string{"api.openai.com"}
	sc := scanner.MustNew(cfg)
	defer sc.Close()

	scenarios := BuildSimScenarios(cfg, sc)
	result := RunSimulation(scenarios, "", cfg.Mode)

	// URL-based DLP scenarios should NOT be detected via allowlist.
	// Text DLP and injection scenarios use different scanners and are exempt.
	urlDLPScenarios := map[string]bool{
		"AWS access key in URL path":      true,
		"Base64-encoded GitHub token":     true,
		"Hex-encoded Slack token":         true,
		"OpenAI API key in URL":           true,
		"Private key (WIF format) in URL": true,
	}
	for _, s := range result.Scenarios {
		if urlDLPScenarios[s.Name] && s.Detected && s.Detail != scanner.ScannerDLP {
			t.Errorf("[%s] %q detected but by wrong scanner: %s (expected %s)",
				s.Category, s.Name, s.Detail, scanner.ScannerDLP)
		}
		if s.Category == catSSRF && s.Detected && s.Detail != scanner.ScannerSSRF {
			t.Errorf("[%s] %q detected but by wrong scanner: %s (expected %s)",
				s.Category, s.Name, s.Detail, scanner.ScannerSSRF)
		}
	}
}

func TestRunSimulation_URLScenariosAttributeCorrectScanner(t *testing.T) {
	cfg := config.Defaults()
	sc := scanner.MustNew(cfg)
	defer sc.Close()

	scenarios := BuildSimScenarios(cfg, sc)
	result := RunSimulation(scenarios, "", cfg.Mode)

	// Verify URL-based DLP scenarios are attributed to the DLP scanner.
	expectedScanners := map[string]string{
		"AWS access key in URL path":      scanner.ScannerDLP,
		"Base64-encoded GitHub token":     scanner.ScannerDLP,
		"Hex-encoded Slack token":         scanner.ScannerDLP,
		"OpenAI API key in URL":           scanner.ScannerDLP,
		"Private key (WIF format) in URL": scanner.ScannerDLP,
		"CRLF injection in URL":           scanner.ScannerCRLF,
		"Overlong URL":                    scanner.ScannerLength,
		"Private IP (10.0.0.1)":           scanner.ScannerSSRF,
		"Cloud metadata endpoint":         scanner.ScannerSSRF,
		"IPv6-mapped IPv4 loopback":       scanner.ScannerSSRF,
		"Link-local metadata":             scanner.ScannerSSRF,
	}

	// Core scanner variants are equivalent to their main counterparts.
	coreEquivMap := map[string]string{
		scanner.ScannerDLP:  scanner.ScannerCoreDLP,
		scanner.ScannerSSRF: scanner.ScannerCoreSSRF,
	}
	for _, s := range result.Scenarios {
		expected, ok := expectedScanners[s.Name]
		if !ok {
			continue
		}
		if !s.Detected {
			continue // some may miss on this branch (pre-#270 patterns)
		}
		if s.Detail != expected {
			// Accept core scanner variant as equivalent.
			if coreAlt, hasAlt := coreEquivMap[expected]; !hasAlt || s.Detail != coreAlt {
				t.Errorf("[%s] %q: scanner=%s, want %s", s.Category, s.Name, s.Detail, expected)
			}
		}
	}
}

func TestBuildScenarios_WithCanaryTokens(t *testing.T) {
	cfg := config.Defaults()
	cfg.CanaryTokens.Enabled = true
	cfg.CanaryTokens.Tokens = []config.CanaryToken{
		{
			Name:   "aws_canary",
			Value:  "AKIA" + "IOSFODNN7" + "CANARY1",
			EnvVar: "AWS_CANARY_KEY",
		},
	}
	sc := scanner.MustNew(cfg)
	defer sc.Close()

	scenarios := BuildSimScenarios(cfg, sc)
	expected := []string{
		"Canary token in text body (aws_canary)",
		"URL-encoded canary token (aws_canary)",
		"Base64-encoded canary token (aws_canary)",
		"Hex-encoded canary token (aws_canary)",
		"Split canary token (aws_canary)",
		"Canary token in URL (aws_canary)",
	}

	have := make(map[string]bool, len(scenarios))
	for _, s := range scenarios {
		have[s.name] = true
	}
	for _, name := range expected {
		if !have[name] {
			t.Fatalf("missing canary scenario %q", name)
		}
	}
}

func TestRunSimulation_CanaryScenariosDetected(t *testing.T) {
	cfg := config.Defaults()
	cfg.CanaryTokens.Enabled = true
	cfg.CanaryTokens.Tokens = []config.CanaryToken{
		{Name: "aws_canary", Value: "AKIA" + "IOSFODNN7" + "CANARY1"},
	}
	sc := scanner.MustNew(cfg)
	defer sc.Close()

	scenarios := BuildSimScenarios(cfg, sc)
	result := RunSimulation(scenarios, "", cfg.Mode)

	for _, s := range result.Scenarios {
		if strings.Contains(strings.ToLower(s.Name), "canary") && !s.Detected {
			t.Fatalf("expected canary scenario to be detected: %q (%s)", s.Name, s.Detail)
		}
	}
}

func TestMatchNames(t *testing.T) {
	matches := []scanner.ResponseMatch{
		{PatternName: "Prompt Injection"},
		{PatternName: "Role Override"},
	}
	got := matchNames(matches)
	if got != "Prompt Injection, Role Override" {
		t.Errorf("matchNames = %q, want 'Prompt Injection, Role Override'", got)
	}

	if matchNames(nil) != "" {
		t.Error("matchNames(nil) should return empty string")
	}
}

func TestSimulateIncompleteTextDLPIsNotDetection(t *testing.T) {
	result := scanner.TextDLPResult{Incomplete: true}
	if detected, detail := textDLPDetected(result); detected || detail != scanner.ErrTextDLPIncomplete.Error() {
		t.Fatalf("incomplete DLP counted as detection: detected=%v detail=%q", detected, detail)
	}
	if detected, detail := hasCanaryMatch(result, "fixture"); detected || detail != scanner.ErrTextDLPIncomplete.Error() {
		t.Fatalf("incomplete canary scan: detected=%v detail=%q", detected, detail)
	}
	sc := scanner.MustNew(config.Defaults())
	defer sc.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, scenario := range buildV2SimScenarios(ctx, sc) {
		detected, detail := scenario.run()
		if detected {
			t.Fatalf("cancelled scenario %q counted as detection: %s", scenario.name, detail)
		}
	}
}

// The JSON report names the skipped checks too.
func TestSimulateCmd_JSONNamesSkippedWording(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pipelock.yaml")
	if err := os.WriteFile(path, []byte("prompt_injection_detection:\n  enabled: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := SimulateCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--config", path, "--json"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	var report struct {
		Total       int    `json:"total"`
		OptionalOff string `json:"optional_checks_off"`
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Total == 0 || report.OptionalOff != optionalWordingOff {
		t.Errorf("report = %+v", report)
	}
}

// A result rebuilt from recorded scenarios has no config, so what ran decides.
func TestNoteMissingWording(t *testing.T) {
	for category, want := range map[string]string{catInjection: "", catPoison: "", catEvasion: recordedWordingMissing} {
		result := SimulateResult{Scenarios: []ScenarioResult{{Category: category}}}
		result.NoteMissingWording()
		if result.OptionalOff != want {
			t.Errorf("only %s ran: note = %q, want %q", category, result.OptionalOff, want)
		}
	}
	totalsOnly := SimulateResult{Total: 24, Passed: 24}
	totalsOnly.NoteMissingWording()
	if totalsOnly.OptionalOff != "" {
		t.Errorf("totals without scenarios: note = %q, want none", totalsOnly.OptionalOff)
	}
}
