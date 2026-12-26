// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package diag

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/configtest"
	"github.com/luckyPipewrench/pipelock/internal/projectscan"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/spf13/cobra"
)

// testRoot creates a minimal root command with the test subcommand registered.
// SilenceErrors/SilenceUsage match the real root command so that cobra does
// not inject "Error: ..." text into the output buffer (which would corrupt
// JSON output in tests that parse cmd.OutOrStdout).
func testRoot() *cobra.Command {
	root := &cobra.Command{
		Use:           "pipelock",
		SilenceErrors: true,
		SilenceUsage:  true,
	}
	root.AddCommand(TestCmd())
	return root
}

func TestTestCmd(t *testing.T) {
	cmd := testRoot()
	buf := &strings.Builder{}
	cmd.SetOut(buf)
	cmd.SetArgs([]string{"test"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	output := buf.String()

	t.Run("header", func(t *testing.T) {
		if !strings.Contains(output, "Pipelock Test Suite") {
			t.Error("expected test suite header in output")
		}
	})

	t.Run("contains_pass", func(t *testing.T) {
		if !strings.Contains(output, "[PASS]") {
			t.Error("expected [PASS] markers in output")
		}
	})

	t.Run("no_failures", func(t *testing.T) {
		if strings.Contains(output, "[FAIL]") {
			t.Errorf("expected no [FAIL] with default config, got:\n%s", output)
		}
	})

	t.Run("results_line", func(t *testing.T) {
		if !strings.Contains(output, "passed") {
			t.Error("expected 'passed' in results summary")
		}
	})

	t.Run("categories_present", func(t *testing.T) {
		for _, cat := range []string{"dlp", "scheme", "clean"} {
			if !strings.Contains(output, cat) {
				t.Errorf("expected category %q in output", cat)
			}
		}
	})
}

func TestTestCmd_JSON(t *testing.T) {
	cmd := testRoot()
	buf := &strings.Builder{}
	cmd.SetOut(buf)
	cmd.SetArgs([]string{"test", "--json"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var report testReport
	if err := json.Unmarshal([]byte(buf.String()), &report); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, buf.String())
	}

	t.Run("mode", func(t *testing.T) {
		if report.Mode != config.ModeBalanced {
			t.Errorf("mode = %q, want balanced", report.Mode)
		}
	})

	t.Run("total_matches_vectors", func(t *testing.T) {
		if report.Total != len(report.Vectors) {
			t.Errorf("total = %d, vectors = %d", report.Total, len(report.Vectors))
		}
	})

	t.Run("counts_add_up", func(t *testing.T) {
		sum := report.Passed + report.Failed + report.Skipped
		if sum != report.Total {
			t.Errorf("passed(%d) + failed(%d) + skipped(%d) = %d, want %d",
				report.Passed, report.Failed, report.Skipped, sum, report.Total)
		}
	})

	t.Run("no_failures", func(t *testing.T) {
		if report.Failed != 0 {
			for _, v := range report.Vectors {
				if v.Status == "fail" {
					t.Errorf("unexpected failure: %s (%s)", v.Name, v.Detail)
				}
			}
		}
	})

	t.Run("vectors_have_fields", func(t *testing.T) {
		for _, v := range report.Vectors {
			if v.Name == "" {
				t.Error("vector with empty name")
			}
			if v.Category == "" {
				t.Error("vector with empty category")
			}
			if v.Status == "" {
				t.Error("vector with empty status")
			}
		}
	})
}

func TestTestCmd_ConfigFile(t *testing.T) {
	// Write a balanced config to a temp file. No DLP patterns means
	// DLP vectors are skipped, but that's fine -- this test verifies
	// that --config loads the file and populates the JSON report.
	cfgYAML := `version: 1
mode: balanced
fetch_proxy:
  listen: "127.0.0.1:8888"
  monitoring:
    max_url_length: 2048
    entropy_threshold: 4.5
    blocklist:
      - "*.pastebin.com"
      - "*.transfer.sh"
response_scanning:
  enabled: true
  action: block
mcp_input_scanning:
  enabled: true
  action: block
mcp_tool_scanning:
  enabled: true
  action: block
`
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "test-config.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := testRoot()
	buf := &strings.Builder{}
	cmd.SetOut(buf)
	cmd.SetArgs([]string{"test", "--config", cfgPath, "--json"})

	// Config without DLP patterns will skip DLP vectors and fail
	// MCP input DLP checks; tolerate ErrTestFailed since this test
	// verifies config loading, not vector outcomes.
	err := cmd.Execute()
	if err != nil && !errors.Is(err, ErrTestFailed) {
		t.Fatalf("unexpected error: %v", err)
	}

	var report testReport
	if err := json.Unmarshal([]byte(buf.String()), &report); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	if report.Mode != config.ModeBalanced {
		t.Errorf("mode = %q, want balanced", report.Mode)
	}

	if report.ConfigFile != cfgPath {
		t.Errorf("config_file = %q, want %q", report.ConfigFile, cfgPath)
	}
}

func TestTestCmd_CategoryFilter(t *testing.T) {
	cmd := testRoot()
	buf := &strings.Builder{}
	cmd.SetOut(buf)
	cmd.SetArgs([]string{"test", "--json", "--category", "dlp"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var report testReport
	if err := json.Unmarshal([]byte(buf.String()), &report); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	for _, v := range report.Vectors {
		if v.Category != "dlp" {
			t.Errorf("expected only dlp vectors, got category %q", v.Category)
		}
	}

	if report.Total == 0 {
		t.Error("expected at least one vector with --category dlp")
	}
}

func TestTestCmd_MultipleCategoryFilter(t *testing.T) {
	cmd := testRoot()
	buf := &strings.Builder{}
	cmd.SetOut(buf)
	cmd.SetArgs([]string{"test", "--json", "--category", "dlp,scheme"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var report testReport
	if err := json.Unmarshal([]byte(buf.String()), &report); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	allowed := map[string]bool{"dlp": true, "scheme": true}
	for _, v := range report.Vectors {
		if !allowed[v.Category] {
			t.Errorf("unexpected category %q with --category dlp,scheme", v.Category)
		}
	}
}

func TestTestCmd_NoColorFlag(t *testing.T) {
	cmd := testRoot()
	buf := &strings.Builder{}
	cmd.SetOut(buf)
	cmd.SetArgs([]string{"test", "--no-color"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	output := buf.String()
	if strings.Contains(output, "\033[") {
		t.Error("expected no ANSI escape codes with --no-color flag")
	}
	if !strings.Contains(output, "[PASS]") {
		t.Error("expected [PASS] markers in no-color output")
	}
}

func TestTestCmd_InvalidConfig(t *testing.T) {
	cmd := testRoot()
	buf := &strings.Builder{}
	cmd.SetOut(buf)
	cmd.SetArgs([]string{"test", "--config", "/nonexistent/path/config.yaml"})

	err := cmd.Execute()
	if err == nil {
		t.Error("expected error for invalid config path")
	}
}

func TestTestCmd_HelpRegistered(t *testing.T) {
	cmd := testRoot()
	buf := &strings.Builder{}
	cmd.SetOut(buf)
	cmd.SetArgs([]string{"--help"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !strings.Contains(buf.String(), "test") {
		t.Error("expected test command in help output")
	}
}

func TestBuildTestVectors_Count(t *testing.T) {
	vectors := buildTestVectors(nil)
	if len(vectors) != 30 {
		t.Errorf("expected 30 vectors, got %d", len(vectors))
	}
	for i, v := range vectors {
		if v.Name == "" {
			t.Errorf("vector %d has empty name", i)
		}
		if v.Category == "" {
			t.Errorf("vector %d has empty category", i)
		}
		if v.Attack == "" {
			t.Errorf("vector %d has empty attack description", i)
		}
		if v.Run == nil {
			t.Errorf("vector %d has nil run function", i)
		}
	}
}

func TestBuildTestVectors_AllCategories(t *testing.T) {
	vectors := buildTestVectors(nil)
	categories := make(map[string]int)
	for _, v := range vectors {
		categories[v.Category]++
	}

	expected := []string{
		"dlp", "blocklist", "entropy", "scheme",
		"response_injection", "mcp_response", "mcp_input", "mcp_tools", "clean",
	}
	for _, cat := range expected {
		if categories[cat] == 0 {
			t.Errorf("no vectors for category %q", cat)
		}
	}
}

func TestTestCmd_SkippedCategories(t *testing.T) {
	// Write a config with response/MCP scanning disabled and no DLP patterns.
	// config.Load + ApplyDefaults will set entropy_threshold=4.5 but not DLP patterns.
	cfgYAML := `version: 1
mode: balanced
response_scanning:
  enabled: false
mcp_input_scanning:
  enabled: false
mcp_tool_scanning:
  enabled: false
`
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "minimal.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := testRoot()
	buf := &strings.Builder{}
	cmd.SetOut(buf)
	cmd.SetArgs([]string{"test", "--config", cfgPath, "--json"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var report testReport
	if err := json.Unmarshal([]byte(buf.String()), &report); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	if report.Skipped == 0 {
		t.Error("expected skipped vectors with disabled scanners")
	}

	// Verify skipped vectors are from expected categories.
	skippableCats := map[string]bool{
		"dlp":                true,
		"blocklist":          true,
		"response_injection": true,
		"mcp_response":       true,
		"mcp_input":          true,
		"mcp_tools":          true,
	}
	for _, v := range report.Vectors {
		if v.Status == "skip" && !skippableCats[v.Category] {
			t.Errorf("unexpected skip for category %q", v.Category)
		}
	}

	if len(report.Gaps) == 0 {
		t.Error("expected gaps reported for disabled scanners")
	}
}

func TestTestCmd_ExitCodeOnFailure(t *testing.T) {
	// Config with incomplete DLP patterns - only Anthropic pattern included.
	// Disable entropy so high-entropy tokens aren't caught by entropy scanner.
	// Core DLP covers AWS and GitHub. OpenAI (sk-proj-) is NOT in core.
	// With entropy disabled, OpenAI vector should fail (no matching pattern).
	cfgYAML := `version: 1
mode: balanced
fetch_proxy:
  monitoring:
    entropy_threshold: 99
    subdomain_entropy_threshold: 99
dlp:
  include_defaults: false
  patterns:
    - name: "Anthropic API Key"
      regex: "sk-ant-api03-[A-Za-z0-9_-]{20,}"
      severity: critical
response_scanning:
  enabled: false
mcp_input_scanning:
  enabled: false
mcp_tool_scanning:
  enabled: false
`
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "incomplete.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := testRoot()
	buf := &strings.Builder{}
	cmd.SetOut(buf)
	cmd.SetArgs([]string{"test", "--config", cfgPath, "--category", "dlp"})

	err := cmd.Execute()
	output := buf.String()
	if err == nil {
		t.Error("expected error (exit code 1) for incomplete DLP config")
	}
	if err != nil && !errors.Is(err, ErrTestFailed) {
		t.Errorf("expected ErrTestFailed, got: %v", err)
	}

	if !strings.Contains(output, "[FAIL]") {
		t.Error("expected [FAIL] markers for missing DLP patterns")
	}
}

func TestTestCmd_JSONExitCodeOnFailure(t *testing.T) {
	// JSON mode must also return ErrTestFailed when vectors fail.
	// Same incomplete DLP config as text mode test (entropy disabled).
	cfgYAML := `version: 1
mode: balanced
fetch_proxy:
  monitoring:
    entropy_threshold: 99
    subdomain_entropy_threshold: 99
dlp:
  include_defaults: false
  patterns:
    - name: "Anthropic API Key"
      regex: "sk-ant-api03-[A-Za-z0-9_-]{20,}"
      severity: critical
response_scanning:
  enabled: false
mcp_input_scanning:
  enabled: false
mcp_tool_scanning:
  enabled: false
`
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "incomplete.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := testRoot()
	buf := &strings.Builder{}
	cmd.SetOut(buf)
	cmd.SetArgs([]string{"test", "--config", cfgPath, "--json", "--category", "dlp"})

	err := cmd.Execute()
	if err == nil {
		t.Error("expected error for incomplete DLP config in JSON mode")
	}
	if err != nil && !errors.Is(err, ErrTestFailed) {
		t.Errorf("expected ErrTestFailed, got: %v", err)
	}

	// Verify the JSON output still has the failure data.
	var report testReport
	if err := json.Unmarshal([]byte(buf.String()), &report); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}
	if report.Failed == 0 {
		t.Error("expected failed > 0 in JSON report")
	}
}

func TestTestCmd_AllVectorsRunWithBuiltInWording(t *testing.T) {
	// Run every vector directly with the built-in wording rules on and verify expected outcomes.
	cfg := configtest.Defaults()
	cfg.Internal = nil
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"}
	cfg.DLP.ScanEnv = false

	sc := scanner.MustNew(cfg)
	defer sc.Close()

	vectors := buildTestVectors(nil)
	for _, v := range vectors {
		t.Run(v.Name, func(t *testing.T) {
			vr := v.Run(sc)
			if vr.Blocked != vr.Expected {
				if vr.Expected {
					t.Errorf("expected block, got allowed: %s", vr.Detail)
				} else {
					t.Errorf("expected allow, got blocked: %s", vr.Detail)
				}
			}
		})
	}
}

func TestBuildSkipSet(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		cfg := config.Defaults()
		skip := buildSkipSet(cfg)
		// Default config has DLP patterns, response scanning, blocklist, and entropy enabled.
		if _, ok := skip["dlp"]; ok {
			t.Error("DLP should not be skipped with default config")
		}
		if _, ok := skip["scheme"]; ok {
			t.Error("scheme should never be skipped")
		}
		if _, ok := skip["clean"]; ok {
			t.Error("clean should never be skipped")
		}
	})

	t.Run("all_disabled", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.DLP.Patterns = nil
		cfg.ResponseScanning.Enabled = false
		cfg.MCPInputScanning.Enabled = false
		cfg.MCPToolScanning.Enabled = false
		cfg.FetchProxy.Monitoring.Blocklist = nil
		cfg.FetchProxy.Monitoring.EntropyThreshold = 0

		skip := buildSkipSet(cfg)
		expected := []string{"dlp", "response_injection", "mcp_response", "mcp_input", "mcp_tools", "blocklist", "entropy"}
		for _, cat := range expected {
			if _, ok := skip[cat]; !ok {
				t.Errorf("expected %q to be skipped when disabled", cat)
			}
		}
	})
}

func TestParseCategoryFilter(t *testing.T) {
	t.Run("empty", func(t *testing.T) {
		f := parseCategoryFilter("")
		if f != nil {
			t.Error("expected nil for empty filter")
		}
	})

	t.Run("single", func(t *testing.T) {
		f := parseCategoryFilter("dlp")
		if !f["dlp"] {
			t.Error("expected dlp in filter")
		}
	})

	t.Run("multiple", func(t *testing.T) {
		f := parseCategoryFilter("dlp, entropy, scheme")
		for _, cat := range []string{"dlp", "entropy", "scheme"} {
			if !f[cat] {
				t.Errorf("expected %q in filter", cat)
			}
		}
	})
}

func TestDetectGaps(t *testing.T) {
	t.Run("no_skips", func(t *testing.T) {
		gaps := detectGaps(map[string]string{}, nil)
		if len(gaps) != 0 {
			t.Errorf("expected no gaps, got %v", gaps)
		}
	})

	t.Run("deduplication", func(t *testing.T) {
		skip := map[string]string{
			"response_injection": "response scanning disabled",
			"mcp_response":       "response scanning disabled",
		}
		gaps := detectGaps(skip, nil)
		if len(gaps) != 1 {
			t.Errorf("expected 1 deduplicated gap, got %d: %v", len(gaps), gaps)
		}
	})

	t.Run("filtered_out", func(t *testing.T) {
		skip := map[string]string{
			"mcp_input": "MCP input scanning disabled",
		}
		filter := map[string]bool{"dlp": true}
		gaps := detectGaps(skip, filter)
		if len(gaps) != 0 {
			t.Errorf("expected no gaps when category filtered out, got %v", gaps)
		}
	})
}

func TestTestCmd_FailOnGap(t *testing.T) {
	// Config with everything disabled -- should have gaps.
	cfgYAML := `version: 1
mode: balanced
response_scanning:
  enabled: false
mcp_input_scanning:
  enabled: false
mcp_tool_scanning:
  enabled: false
`
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "gappy.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := testRoot()
	buf := &strings.Builder{}
	cmd.SetOut(buf)
	cmd.SetArgs([]string{"test", "--config", cfgPath, "--json", "--fail-on-gap"})

	err := cmd.Execute()
	if err == nil {
		t.Error("expected error with --fail-on-gap and disabled scanners")
	}
	if err != nil && !errors.Is(err, ErrGapsDetected) {
		t.Errorf("expected ErrGapsDetected, got: %v", err)
	}

	var report testReport
	if jsonErr := json.Unmarshal([]byte(buf.String()), &report); jsonErr != nil {
		t.Fatalf("invalid JSON: %v", jsonErr)
	}
	if len(report.Gaps) == 0 {
		t.Error("expected gaps in report")
	}
	if report.Failed != 0 {
		t.Error("expected no explicit failures, just gaps")
	}
}

func TestTestCmd_FailOnGap_NoGaps(t *testing.T) {
	// Verify --fail-on-gap succeeds when the config has no gaps.
	// Build the full config programmatically (config.Load doesn't
	// populate DLP patterns; config.Defaults does).
	cfg := configtest.Defaults()
	cfg.Internal = nil
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"}
	cfg.DLP.ScanEnv = false
	cfg.ResponseScanning.Enabled = true
	cfg.MCPInputScanning.Enabled = true
	cfg.MCPToolScanning.Enabled = true

	sc := scanner.MustNew(cfg)
	defer sc.Close()

	vectors := buildTestVectors(nil)
	skipSet := buildSkipSet(cfg)
	if len(skipSet) != 0 {
		t.Fatalf("expected no skips with full config, got: %v", skipSet)
	}

	cmd := testRoot()
	buf := &strings.Builder{}
	cmd.SetOut(buf)

	testSub, _, _ := cmd.Find([]string{"test"})
	if testSub == nil {
		t.Fatal("test subcommand not found")
	}

	err := runTests(testSub, cfg, "defaults", vectors, skipSet, nil, true, false, true)
	if err != nil {
		t.Fatalf("unexpected error with full config and failOnGap=true: %v", err)
	}

	var report testReport
	if jsonErr := json.Unmarshal([]byte(buf.String()), &report); jsonErr != nil {
		t.Fatalf("invalid JSON: %v", jsonErr)
	}
	if len(report.Gaps) != 0 {
		t.Errorf("expected no gaps, got: %v", report.Gaps)
	}
}

func TestTestCmd_CleanAllowlistDenialsAreSkipped(t *testing.T) {
	cfg, err := config.Load("../../../configs/hostile-model.yaml")
	if err != nil {
		t.Fatal(err)
	}
	// Run every vector so only the allowlist skips anything.
	configtest.EnableBuiltInLanguageRules(cfg)
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false

	cmd := testRoot()
	buf := &strings.Builder{}
	cmd.SetOut(buf)

	testSub, _, _ := cmd.Find([]string{"test"})
	if testSub == nil {
		t.Fatal("test subcommand not found")
	}

	reportErr := runTests(testSub, cfg, "configs/hostile-model.yaml", buildTestVectors(nil), buildSkipSet(cfg), nil, true, false, true)
	if reportErr != nil {
		t.Fatalf("runTests() = %v, want nil for allowlist-skipped clean vectors", reportErr)
	}

	var report testReport
	if err := json.Unmarshal([]byte(buf.String()), &report); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, buf.String())
	}
	if report.Failed != 0 {
		t.Fatalf("failed = %d, want 0", report.Failed)
	}
	if report.Skipped != 5 {
		t.Fatalf("skipped = %d, want 5", report.Skipped)
	}
	for _, v := range report.Vectors {
		if v.Status == statusSkip && !strings.Contains(v.Detail, "allowlist excludes the test domain") {
			t.Fatalf("unexpected skip reason for %q: %q", v.Name, v.Detail)
		}
	}
}

func TestTestCmd_UnknownCategory(t *testing.T) {
	cmd := testRoot()
	buf := &strings.Builder{}
	cmd.SetOut(buf)
	cmd.SetArgs([]string{"test", "--category", "nope"})

	err := cmd.Execute()
	if err == nil {
		t.Error("expected error for unknown category")
	}
	if err != nil && !strings.Contains(err.Error(), "unknown category") {
		t.Errorf("expected 'unknown category' error, got: %v", err)
	}
}

func TestTestCmd_UnknownCategoryMixed(t *testing.T) {
	// One valid and one invalid category.
	cmd := testRoot()
	buf := &strings.Builder{}
	cmd.SetOut(buf)
	cmd.SetArgs([]string{"test", "--category", "dlp,bogus"})

	err := cmd.Execute()
	if err == nil {
		t.Error("expected error for unknown category in mixed list")
	}
	if err != nil && !strings.Contains(err.Error(), "bogus") {
		t.Errorf("expected error mentioning 'bogus', got: %v", err)
	}
}

func TestValidateCategoryFilter(t *testing.T) {
	t.Run("nil_filter", func(t *testing.T) {
		if err := validateCategoryFilter(nil); err != nil {
			t.Errorf("unexpected error for nil filter: %v", err)
		}
	})

	t.Run("valid", func(t *testing.T) {
		filter := map[string]bool{"dlp": true, "scheme": true}
		if err := validateCategoryFilter(filter); err != nil {
			t.Errorf("unexpected error for valid filter: %v", err)
		}
	})

	t.Run("invalid", func(t *testing.T) {
		filter := map[string]bool{"dlp": true, "nonexistent": true}
		err := validateCategoryFilter(filter)
		if err == nil {
			t.Error("expected error for invalid category")
		}
	})
}

func TestTestCmd_ColorOutput(t *testing.T) {
	cmd := testRoot()
	buf := &strings.Builder{}
	cmd.SetOut(buf)

	// Run directly with color=true.
	cfg := configtest.Defaults()
	cfg.Internal = nil
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"}
	cfg.DLP.ScanEnv = false

	vectors := buildTestVectors(nil)
	skipSet := buildSkipSet(cfg)

	testSub, _, _ := cmd.Find([]string{"test"})
	if testSub == nil {
		t.Fatal("test subcommand not found")
	}

	err := runTests(testSub, cfg, "defaults", vectors, skipSet, nil, false, true, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	output := buf.String()
	if !strings.Contains(output, "\033[1m") {
		t.Error("expected ANSI bold escape in color output")
	}
	if !strings.Contains(output, "\033[0m") {
		t.Error("expected ANSI reset escape in color output")
	}
	if !strings.Contains(output, "[PASS]") {
		t.Error("expected [PASS] in color output")
	}
}

func TestTestCmd_ConfigLoadError_ExitCode2(t *testing.T) {
	// A nonexistent config file should produce an ExitError with code 2.
	cmd := testRoot()
	buf := &strings.Builder{}
	cmd.SetOut(buf)
	cmd.SetArgs([]string{"test", "--config", "/nonexistent/path/pipelock.yaml"})

	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected error for nonexistent config file")
	}

	var ee *cliutil.ExitError
	if !errors.As(err, &ee) {
		t.Fatalf("expected *cliutil.ExitError, got %T: %v", err, err)
	}
	if ee.Code != 2 {
		t.Errorf("ExitError.Code = %d, want 2", ee.Code)
	}
	if !strings.Contains(err.Error(), "config load error") {
		t.Errorf("error should mention config load, got: %v", err)
	}
}

func TestTestCmd_ConfigLoadError_InvalidYAML(t *testing.T) {
	// Invalid YAML content should also produce exit code 2.
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(cfgPath, []byte("{{not yaml"), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := testRoot()
	buf := &strings.Builder{}
	cmd.SetOut(buf)
	cmd.SetArgs([]string{"test", "--config", cfgPath})

	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected error for invalid YAML config")
	}

	var ee *cliutil.ExitError
	if !errors.As(err, &ee) {
		t.Fatalf("expected *cliutil.ExitError for invalid YAML, got %T: %v", err, err)
	}
	if ee.Code != 2 {
		t.Errorf("ExitError.Code = %d, want 2", ee.Code)
	}
}

func TestTestCmd_AuditSuggestedEntropy(t *testing.T) {
	for _, preset := range []string{projectscan.AgentGeneric, projectscan.AgentClaudeCode, projectscan.AgentCursor} {
		t.Run(preset, func(t *testing.T) {
			suggestion := &projectscan.SuggestCfg{Preset: preset}
			policy, err := suggestion.RenderYAML()
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "suggested.yaml")
			if err := os.WriteFile(path, []byte(policy), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := testRoot()
			var out strings.Builder
			cmd.SetOut(&out)
			cmd.SetArgs([]string{"test", "--config", path, "--category", "entropy", "--fail-on-gap", "--json"})
			if err := cmd.Execute(); err != nil {
				t.Fatalf("audit-suggested policy: %v; output: %s", err, &out)
			}
			var report testReport
			if err := json.Unmarshal([]byte(out.String()), &report); err != nil {
				t.Fatal(err)
			}
			if report.Passed != 3 || report.Failed != 0 || report.Skipped != 0 {
				t.Fatalf("entropy report: %+v", report)
			}
			found := false
			for _, vector := range report.Vectors {
				if vector.Name == "High-entropy path segment" {
					found = true
					if !vector.Blocked || !strings.HasPrefix(vector.Detail, "high entropy path segment") {
						t.Fatalf("path vector did not exercise path entropy: %+v", vector)
					}
				}
			}
			if !found {
				t.Fatal("path entropy vector missing")
			}
		})
	}
}

// Wording vectors run only when their rules do; skipping them is not a gap.
func TestTestCmd_OptionalWordingVectors(t *testing.T) {
	optedIn := configtest.Defaults()
	// An operator's own rule reads text, but it doesn't know the built-in phrases.
	ownRule := config.Defaults()
	ownRule.ResponseScanning.Patterns = []config.ResponseScanPattern{{Name: "Own Rule", Regex: "purple elephant"}}
	for _, v := range buildTestVectors(nil) {
		if !v.BuiltInPhrase && !v.NeedsWording {
			continue
		}
		if optionalWordingSkip(config.Defaults(), v) == "" {
			t.Errorf("%s runs with the built-in rules off", v.Name)
		}
		if skipped := optionalWordingSkip(ownRule, v) != ""; skipped != v.BuiltInPhrase {
			t.Errorf("%s with an operator rule only: skipped = %v, want %v", v.Name, skipped, v.BuiltInPhrase)
		}
		if reason := optionalWordingSkip(optedIn, v); reason != "" {
			t.Errorf("%s skipped when opted in: %s", v.Name, reason)
		}
	}
}

// Naming a category asks for it to be tested. If the optional rules behind it
// are off, no vector runs, and a CI gate must not pass on that.
func TestTestCmd_FailOnGap_NamedCategoryRanNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pipelock.yaml")
	if err := os.WriteFile(path, []byte("mode: balanced\nmcp_tool_scanning:\n  enabled: true\n  action: block\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (testReport, error) {
		t.Helper()
		cmd := testRoot()
		buf := &strings.Builder{}
		cmd.SetOut(buf)
		cmd.SetErr(&strings.Builder{})
		cmd.SetArgs(append([]string{"test", "--config", path, "--json"}, args...))
		err := cmd.Execute()
		var report testReport
		if jsonErr := json.Unmarshal([]byte(buf.String()), &report); jsonErr != nil {
			t.Fatalf("invalid JSON: %v", jsonErr)
		}
		return report, err
	}
	// Some of these run harmless vectors, which don't show an attack is caught.
	for _, category := range []string{"response_injection", "mcp_response", "mcp_tools"} {
		report, err := run("--category", category, "--fail-on-gap")
		if !errors.Is(err, ErrGapsDetected) {
			t.Errorf("%s: error = %v, want ErrGapsDetected", category, err)
		}
		if report.Failed != 0 || len(report.Gaps) != 1 || !strings.Contains(report.Gaps[0], category) {
			t.Errorf("%s: report = %+v, want one gap", category, report)
		}
	}
	if _, err := run("--category", "response_injection"); err != nil {
		t.Errorf("without --fail-on-gap: %v", err)
	}
	if report, err := run("--category", "dlp", "--fail-on-gap"); err != nil || len(report.Gaps) != 0 {
		t.Errorf("a category that ran: err = %v, gaps = %v", err, report.Gaps)
	}

	// Secret attacks run in mcp_input too. They don't cover its skipped phrase
	// attack, which failed this gate before phrase vectors were skipped.
	if err := os.WriteFile(path, []byte("prompt_injection_detection:\n  enabled: false\nmcp_input_scanning:\n  enabled: true\n  action: block\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := run("--category", "mcp_input", "--fail-on-gap")
	if !errors.Is(err, ErrGapsDetected) || report.Passed == 0 || report.Failed != 0 || len(report.Gaps) != 1 || !strings.Contains(report.Gaps[0], "mcp_input") {
		t.Errorf("mcp_input: err = %v, report = %+v, want passing secret attacks and one gap", err, report)
	}

	// With the scanner off too, the reason names both settings.
	if err := os.WriteFile(path, []byte("prompt_injection_detection:\n  enabled: false\nresponse_scanning:\n  enabled: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err = run("--category", "response_injection")
	if err != nil || len(report.Vectors) == 0 {
		t.Fatalf("err = %v, report = %+v", err, report)
	}
	for _, v := range report.Vectors {
		if !strings.Contains(v.Detail, "response scanning disabled") || !strings.Contains(v.Detail, "wording rule") {
			t.Errorf("%s: reason %q leaves out a setting", v.Name, v.Detail)
		}
	}
}
