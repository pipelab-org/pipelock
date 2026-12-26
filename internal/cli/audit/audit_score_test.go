// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/redact"
)

func TestScoreConfig_Defaults(t *testing.T) {
	cfg := config.Defaults()
	result := ScoreConfig(cfg, "")

	// Defaults score modestly - many features disabled by default.
	// DLP + response scanning + enforcement mode are the main defaults.
	if result.Percentage < 20 {
		t.Errorf("defaults should score at least 20%%, got %d%%", result.Percentage)
	}
	if result.TotalScore == 0 {
		t.Error("defaults should have nonzero score (DLP + response scanning)")
	}
	// Schema v2 (2026-05) added 11 new categories for features that
	// shipped in pipelock v2.1-v2.5: live-lock contracts, redaction,
	// browser shield, mediation envelope, flight recorder, request
	// body scanning, cross-request detection, address protection,
	// seed-phrase detection, git protection, file sentry.
	const wantCategories = 23
	if len(result.Categories) != wantCategories {
		t.Errorf("expected %d categories, got %d", wantCategories, len(result.Categories))
	}
}

func TestScoreConfig_FullyConfigured(t *testing.T) {
	cfg := config.Defaults()
	cfg.Mode = config.ModeStrict
	cfg.MCPToolScanning.Enabled = true
	cfg.MCPToolScanning.Action = config.ActionBlock
	cfg.MCPToolPolicy.Enabled = true
	cfg.MCPToolPolicy.Rules = []config.ToolPolicyRule{
		{Name: "r1", ToolPattern: "bash", ArgPattern: "curl", Action: config.ActionBlock},
		{Name: "r2", ToolPattern: "exec", ArgPattern: "rm", Action: config.ActionBlock},
		{Name: "r3", ToolPattern: "shell", Action: config.ActionBlock},
		{Name: "r4", ToolPattern: "write_file", Action: config.ActionBlock},
		{Name: "r5", ToolPattern: "delete", Action: config.ActionBlock},
		{Name: "r6", ToolPattern: "run_command", Action: config.ActionBlock},
		{Name: "r7", ToolPattern: "terminal", Action: config.ActionBlock},
		{Name: "r8", ToolPattern: "execute", Action: config.ActionBlock},
		{Name: "r9", ToolPattern: "modify_file", Action: config.ActionBlock},
		{Name: "r10", ToolPattern: "create_file", Action: config.ActionBlock},
	}
	cfg.MCPInputScanning.Enabled = true
	cfg.MCPSessionBinding.Enabled = true
	cfg.KillSwitch.Enabled = true
	cfg.KillSwitch.APIListen = "127.0.0.1:9090"
	cfg.KillSwitch.SentinelFile = "/tmp/pipelock-kill"
	cfg.ResponseScanning.Action = config.ActionBlock
	cfg.FetchProxy.Monitoring.Blocklist = []string{"evil.com"}
	cfg.AdaptiveEnforcement.Enabled = true
	cfg.ToolChainDetection.Enabled = true
	cfg.ToolChainDetection.CustomPatterns = []config.ChainPattern{{Name: "test", Sequence: []string{"read", "write"}}}
	cfg.Sandbox.Enabled = true

	// Schema-v2 features. Each block exercises a non-trivial fraction of
	// the per-category point budget so the "fully configured" config
	// scores A across both the v1 and v2 surfaces.
	cfg.LearnLock.Enabled = true
	cfg.LearnLock.Mode = config.LockModeLive
	cfg.Redaction.Enabled = true
	cfg.Redaction.DefaultProfile = "default"
	cfg.Redaction.Profiles = map[string]redact.ProfileSpec{"default": {}}
	cfg.Redaction.StrictReload = true
	cfg.BrowserShield.Enabled = true
	cfg.BrowserShield.Strictness = "aggressive"
	cfg.MediationEnvelope.Enabled = true
	cfg.MediationEnvelope.Sign = true
	cfg.FlightRecorder.Enabled = true
	cfg.FlightRecorder.SignCheckpoints = true
	cfg.FlightRecorder.Redact = true
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.Action = config.ActionBlock
	cfg.RequestBodyScanning.ScanHeaders = true
	cfg.CrossRequestDetection.Enabled = true
	cfg.CrossRequestDetection.EntropyBudget.Enabled = true
	cfg.CrossRequestDetection.FragmentReassembly.Enabled = true
	cfg.AddressProtection.Enabled = true
	cfg.AddressProtection.Action = config.ActionBlock
	cfg.AddressProtection.UnknownAction = config.ActionBlock
	// Seed-phrase detection is on by default (nil = true).
	cfg.GitProtection.Enabled = true
	cfg.GitProtection.PrePushScan = true
	cfg.GitProtection.BlockedCommands = []string{"force-push"}
	cfg.FileSentry.Enabled = true
	cfg.FileSentry.WatchPaths = []config.WatchPath{{Path: "/etc/secrets"}}

	result := ScoreConfig(cfg, "test.yaml")

	if result.Percentage < 90 {
		t.Errorf("fully configured should score 90%%+, got %d%%", result.Percentage)
	}
	if result.Grade != "A" {
		t.Errorf("fully configured should be grade A, got %s", result.Grade)
	}
	if result.ConfigFile != "test.yaml" {
		t.Errorf("expected config file 'test.yaml', got %q", result.ConfigFile)
	}
}

func TestScoreConfig_Minimal(t *testing.T) {
	// Empty config with no features enabled.
	cfg := &config.Config{}

	result := ScoreConfig(cfg, "")

	if result.Percentage > 30 {
		t.Errorf("minimal config should score below 30%%, got %d%%", result.Percentage)
	}
	if len(result.Findings) == 0 {
		t.Error("minimal config should have findings/recommendations")
	}

	// Should have critical findings.
	hasCritical := false
	for _, f := range result.Findings {
		if f.Severity == scoreSevCritical {
			hasCritical = true
		}
	}
	if !hasCritical {
		t.Error("minimal config should have critical findings")
	}
}

func TestScoreConfig_ToolPolicyOverpermission(t *testing.T) {
	cfg := config.Defaults()
	cfg.MCPToolPolicy.Enabled = true
	cfg.MCPToolPolicy.Action = config.ActionWarn
	cfg.MCPToolPolicy.Rules = []config.ToolPolicyRule{
		{Name: "wildcard", ToolPattern: "bash", ArgPattern: ".*", Action: config.ActionWarn},
		{Name: "high-risk-warn", ToolPattern: "exec", Action: config.ActionWarn},
	}

	result := ScoreConfig(cfg, "")

	// Should flag wildcard arg pattern and warn-on-high-risk.
	foundWildcard := false
	foundHighRisk := false
	for _, f := range result.Findings {
		if strings.Contains(f.Message, "wildcard arg_pattern") {
			foundWildcard = true
		}
		if strings.Contains(f.Message, "high-risk tools but effective action") {
			foundHighRisk = true
		}
	}
	if !foundWildcard {
		t.Error("should flag wildcard arg_pattern")
	}
	if !foundHighRisk {
		t.Error("should flag warn on high-risk tool pattern")
	}
}

func TestScoreConfig_NoBlockRules(t *testing.T) {
	cfg := config.Defaults()
	cfg.MCPToolPolicy.Enabled = true
	cfg.MCPToolPolicy.Rules = []config.ToolPolicyRule{
		{Name: "warn-only", ToolPattern: "test", Action: config.ActionWarn},
	}

	result := ScoreConfig(cfg, "")

	found := false
	for _, f := range result.Findings {
		if strings.Contains(f.Message, "No tool policy rules effectively block") {
			found = true
		}
	}
	if !found {
		t.Error("should warn about no blocking rules")
	}
}

func TestScoreConfig_InheritedBlockAction(t *testing.T) {
	cfg := config.Defaults()
	cfg.MCPToolPolicy.Enabled = true
	cfg.MCPToolPolicy.Action = config.ActionBlock // section-level default
	cfg.MCPToolPolicy.Rules = []config.ToolPolicyRule{
		{Name: "block-shell", ToolPattern: "bash"}, // no per-rule action - inherits block
	}

	result := ScoreConfig(cfg, "")

	// Should NOT flag "high-risk tools but action is warn" since effective action is block.
	for _, f := range result.Findings {
		if strings.Contains(f.Message, "high-risk tools but effective action") {
			t.Errorf("should not flag inherited block action as warning: %s", f.Message)
		}
	}
	// Should NOT flag "no rules use block" since inherited action is block.
	for _, f := range result.Findings {
		if strings.Contains(f.Message, "No tool policy rules effectively block") {
			t.Errorf("should not flag missing block when section default is block: %s", f.Message)
		}
	}
}

func TestAuditScoreCmd_Text(t *testing.T) {
	cmd := testRoot()
	var stdout, stderr strings.Builder
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs([]string{"audit", "score"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	output := stdout.String()
	if !strings.Contains(output, "Config Security Score") {
		t.Error("expected score header on stdout")
	}
	if !strings.Contains(output, "Grade:") {
		t.Error("expected grade on stdout")
	}
	if stderr.Len() != 0 {
		t.Errorf("unexpected scorecard output on stderr: %s", stderr.String())
	}
}

func TestAuditScoreCmd_DiagnosticUsesStderr(t *testing.T) {
	cmd := testRoot()
	var stdout, stderr strings.Builder
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs([]string{"audit", "score", "--config", "/missing/pipelock.yaml"})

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

func TestAuditScoreCmd_JSON(t *testing.T) {
	cmd := testRoot()
	buf := &strings.Builder{}
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"audit", "score", "--json"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var result ScoreResult
	if err := json.Unmarshal([]byte(buf.String()), &result); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if result.MaxScore == 0 {
		t.Error("max_score should not be zero")
	}
	if len(result.Categories) == 0 {
		t.Error("categories should not be empty")
	}
}

func TestScoreGrade(t *testing.T) {
	tests := []struct {
		pct   int
		grade string
	}{
		{95, "A"},
		{90, "A"},
		{85, "B"},
		{75, "C"},
		{65, "D"},
		{50, "F"},
		{0, "F"},
	}
	for _, tc := range tests {
		t.Run(tc.grade, func(t *testing.T) {
			if got := scoreGrade(tc.pct); got != tc.grade {
				t.Errorf("scoreGrade(%d) = %q, want %q", tc.pct, got, tc.grade)
			}
		})
	}
}

func TestIsHighRiskToolPattern(t *testing.T) {
	tests := []struct {
		pattern  string
		expected bool
	}{
		{"bash", true},
		{"(?i)^(bash|shell|exec)$", true},
		{"write_file", true},
		{"delete", true},
		{"search", false},
		{"list_files", false},
		{"read_url", false},
	}
	for _, tc := range tests {
		t.Run(tc.pattern, func(t *testing.T) {
			if got := isHighRiskToolPattern(tc.pattern); got != tc.expected {
				t.Errorf("isHighRiskToolPattern(%q) = %v, want %v", tc.pattern, got, tc.expected)
			}
		})
	}
}

func TestScoreBar(t *testing.T) {
	tests := []struct {
		score, max int
		expected   string
	}{
		{10, 10, "[##########]"},
		{5, 10, "[#####-----]"},
		{0, 10, "[----------]"},
		{0, 0, "[----------]"},
	}
	for _, tc := range tests {
		t.Run(tc.expected, func(t *testing.T) {
			if got := scoreBar(tc.score, tc.max); got != tc.expected {
				t.Errorf("scoreBar(%d, %d) = %q, want %q", tc.score, tc.max, got, tc.expected)
			}
		})
	}
}

func TestScoreMCPToolScanning_Disabled(t *testing.T) {
	cfg := config.Defaults()
	cfg.MCPToolScanning.Enabled = false

	var findings []ScoreFinding
	cat := scoreMCPToolScanning(cfg, &findings)

	if cat.Score != 0 {
		t.Errorf("disabled tool scanning should score 0, got %d", cat.Score)
	}
	hasCritical := false
	for _, f := range findings {
		if f.Severity == scoreSevCritical && strings.Contains(f.Message, "tool scanning is disabled") {
			hasCritical = true
		}
	}
	if !hasCritical {
		t.Error("disabled tool scanning should produce critical finding")
	}
}

func TestScoreMCPToolScanning_Actions(t *testing.T) {
	tests := []struct {
		name     string
		action   string
		minScore int
		maxScore int
		finding  bool // expect warning finding
	}{
		{
			name:     "block action gives full score",
			action:   config.ActionBlock,
			minScore: maxMCPToolScanningScore,
			maxScore: maxMCPToolScanningScore,
			finding:  false,
		},
		{
			name:     "ask action gives near full score",
			action:   config.ActionAsk,
			minScore: 9,
			maxScore: 9,
			finding:  false,
		},
		{
			name:     "warn action gives partial score with finding",
			action:   config.ActionWarn,
			minScore: 7,
			maxScore: 7,
			finding:  true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.MCPToolScanning.Enabled = true
			cfg.MCPToolScanning.Action = tc.action

			var findings []ScoreFinding
			cat := scoreMCPToolScanning(cfg, &findings)

			if cat.Score < tc.minScore || cat.Score > tc.maxScore {
				t.Errorf("score = %d, want [%d, %d]", cat.Score, tc.minScore, tc.maxScore)
			}
			hasWarning := false
			for _, f := range findings {
				if f.Severity == scoreSevWarning && strings.Contains(f.Message, "poisoned tool descriptions") {
					hasWarning = true
				}
			}
			if tc.finding && !hasWarning {
				t.Error("expected warning finding for non-block action")
			}
			if !tc.finding && hasWarning {
				t.Error("unexpected warning finding for blocking action")
			}
		})
	}
}

func TestScoreEnforcement_EnforceFalse(t *testing.T) {
	cfg := config.Defaults()
	enforceFalse := false
	cfg.Enforce = &enforceFalse
	cfg.Mode = config.ModeStrict

	var findings []ScoreFinding
	cat := scoreEnforcement(cfg, &findings)

	// enforce=false loses 5 points; strict mode adds 5.
	if cat.Score != 5 {
		t.Errorf("enforce=false + strict should score 5, got %d", cat.Score)
	}
	hasCritical := false
	for _, f := range findings {
		if f.Severity == scoreSevCritical && strings.Contains(f.Message, "Enforcement is disabled") {
			hasCritical = true
		}
	}
	if !hasCritical {
		t.Error("enforce=false should produce critical finding")
	}
}

func TestScoreEnforcement_AuditMode(t *testing.T) {
	cfg := config.Defaults()
	cfg.Mode = config.ModeAudit

	var findings []ScoreFinding
	cat := scoreEnforcement(cfg, &findings)

	// enforce defaults true (+5), audit mode (+1) = 6.
	if cat.Score != 6 {
		t.Errorf("enforce=true + audit should score 6, got %d", cat.Score)
	}
	hasAuditInfo := false
	for _, f := range findings {
		if f.Severity == scoreSevInfo && strings.Contains(f.Message, "audit") {
			hasAuditInfo = true
		}
	}
	if !hasAuditInfo {
		t.Error("audit mode should produce info finding")
	}
	for _, f := range findings {
		if strings.Contains(f.Message, "forwarded") {
			t.Errorf("enforce=true audit finding claims traffic is forwarded: %q", f.Message)
		}
	}
	for _, f := range findings {
		if f.Severity == scoreSevInfo && strings.Contains(f.Message, "ordinary URL findings still block") {
			return
		}
	}
	t.Errorf("enforce=true audit finding should say ordinary URL findings still block, got %+v", findings)
}

func TestScoreEnforcement_AuditModeEnforceFalse(t *testing.T) {
	cfg := config.Defaults()
	cfg.Mode = config.ModeAudit
	off := false
	cfg.Enforce = &off

	var findings []ScoreFinding
	scoreEnforcement(cfg, &findings)
	for _, f := range findings {
		if f.Severity == scoreSevInfo && strings.Contains(f.Message, "logged and forwarded") {
			return
		}
	}
	t.Errorf("audit mode with enforce=false should explain forwarding, got %+v", findings)
}

func TestScoreEnforcement_BalancedMode(t *testing.T) {
	cfg := config.Defaults()
	cfg.Mode = config.ModeBalanced

	var findings []ScoreFinding
	cat := scoreEnforcement(cfg, &findings)

	// enforce defaults true (+5), balanced mode (+3) = 8.
	if cat.Score != 8 {
		t.Errorf("enforce=true + balanced should score 8, got %d", cat.Score)
	}
}

func TestIsWildcardArgPattern(t *testing.T) {
	tests := []struct {
		pattern string
		want    bool
	}{
		{".*", true},
		{".+", true},
		{"^.*$", true},
		{"^.+$", true},
		{"curl.*", false},
		{"", false},
		{"^specific-pattern$", false},
	}
	for _, tc := range tests {
		t.Run(tc.pattern, func(t *testing.T) {
			if got := isWildcardArgPattern(tc.pattern); got != tc.want {
				t.Errorf("isWildcardArgPattern(%q) = %v, want %v", tc.pattern, got, tc.want)
			}
		})
	}
}

func TestEffectiveAction(t *testing.T) {
	tests := []struct {
		name       string
		ruleAction string
		defAction  string
		want       string
	}{
		{"rule overrides default", config.ActionBlock, config.ActionWarn, config.ActionBlock},
		{"empty rule inherits default", "", config.ActionWarn, config.ActionWarn},
		{"both empty", "", "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := effectiveAction(tc.ruleAction, tc.defAction); got != tc.want {
				t.Errorf("effectiveAction(%q, %q) = %q, want %q", tc.ruleAction, tc.defAction, got, tc.want)
			}
		})
	}
}

func TestScoreEnforcementObservationScope(t *testing.T) {
	off := false
	cfg := config.Defaults()
	cfg.Mode = config.ModeAudit
	cfg.Enforce = &off
	var findings []ScoreFinding
	scoreEnforcement(cfg, &findings)
	for _, f := range findings {
		if !strings.Contains(f.Message, "ordinary URL") || !strings.Contains(f.Message, "still block") {
			t.Errorf("finding overstates observation scope: %q", f.Message)
		}
	}
}

func TestScoreActionOnlyToolPolicyIsNotCalledDisabled(t *testing.T) {
	for _, actionOnly := range []bool{true, false} {
		cfg := config.Defaults()
		cfg.MCPToolPolicy = config.MCPToolPolicy{Action: config.ActionBlock, BuiltInRules: actionOnly}
		category, findings := scoreMCPToolPolicy(cfg)
		if category.Score != 0 || len(findings) != 1 || strings.Contains(findings[0].Message, "is disabled") == actionOnly {
			t.Fatalf("action only %v: %+v %+v", actionOnly, category, findings)
		}
	}
}
