// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"strings"
	"testing"
)

func TestMCPTaintDiagnostics_ConfigAndReload(t *testing.T) {
	for _, tc := range []struct {
		name, body, recorder string
	}{
		{"omitted", "", "the pipelock run HTTP proxy and its MCP listener share a session store"},
		{"null", "taint: {enabled: null}\nsession_profiling: {enabled: null}\nmcp_session_binding: {listener_require_state_token: null}\n", "the pipelock run HTTP proxy and its MCP listener share a session store"},
		{"false", "taint: {enabled: false}\nsession_profiling: {enabled: false}\nmcp_session_binding: {listener_require_state_token: false}\n", "taint is disabled"},
		{"true", "taint: {enabled: true}\nsession_profiling: {enabled: true}\nmcp_session_binding: {listener_require_state_token: true}\n", "invocation-scoped recorder"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := LoadBytes([]byte(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			before := cfg.CanonicalPolicyHash()
			for _, phase := range []string{"first_load", "unrelated_reload", "changed_reload", "restored_reload"} {
				wantRecorder := tc.recorder
				switch phase {
				case "unrelated_reload":
					cfg.Logging.Format = "json"
				case "changed_reload":
					cfg.Taint.Enabled = false
					wantRecorder = "taint is disabled"
				case "restored_reload":
					cfg, err = LoadBytes([]byte(tc.body))
					if err != nil {
						t.Fatal(err)
					}
				}
				_, err := cfg.ValidateWithWarnings()
				if err != nil {
					t.Fatal(err)
				}
				want := map[string][]string{
					"taint.mcp_recorder": {wantRecorder, "config-only"},
					"taint.mcp_listener": {"authenticated principal", "legacy", "2026-07-28", "request-local only", "NOT active", "verified caller identity", "shared listener bearer"},
					"taint.mcp_origin":   {"origin is undeclared", "internal_generated", "taint.external_mcp_servers", "taint.trusted_mcp_servers", "source classification applies to wording-only findings too"},
					"taint.mcp_recovery": {"inline terminal approval is unavailable", "runtime trust grants are rejected for all", "taint.trust_overrides", "record no origin URL", "pipelock run applies it on reload", "reads taint config only at startup"},
				}
				if cfg.Taint.Enabled {
					want["taint.mcp_recorder"] = append(want["taint.mcp_recorder"], "Anomaly detection, adaptive enforcement, airlock, behavioral baselines, and the session admin API still require session profiling")
				}
				if cfg.MCPSessionBinding.ListenerRequireStateToken != nil && *cfg.MCPSessionBinding.ListenerRequireStateToken {
					want["taint.mcp_listener"] = append(want["taint.mcp_listener"], "listener_require_state_token requires verified caller identity")
				}
				for _, w := range cfg.MCPTaintDiagnostics() {
					if strings.Contains(w.Message, "persistent") {
						t.Errorf("%s implies restart persistence", w.Field)
					}
					for _, fragment := range want[w.Field] {
						if !strings.Contains(w.Message, fragment) {
							t.Errorf("%s %s missing %q: %s", phase, w.Field, fragment, w.Message)
						}
					}
					delete(want, w.Field)
				}
				if len(want) != 0 {
					t.Fatalf("%s diagnostics never ran: %v", phase, want)
				}
			}
			if cfg.CanonicalPolicyHash() != before {
				t.Fatal("diagnostics changed policy identity")
			}
		})
	}
	var absent *Config
	if absent.MCPTaintDiagnostics() != nil {
		t.Fatal("nil config produced diagnostics")
	}
}

func TestMCPTaintDiagnostics_RecoveryParity(t *testing.T) {
	cfg := Defaults()
	var guidance string
	for _, d := range cfg.MCPTaintDiagnostics() {
		if d.Field == "taint.mcp_recovery" {
			guidance = d.Message
		}
	}
	docs, err := os.ReadFile("../../docs/configuration.md")
	if err != nil {
		t.Fatal(err)
	}
	// Doctor, explain and the dashboard serve this canonical guidance. The docs
	// must retain the same paragraph without implying a runtime log producer.
	if guidance != MCPTaintRecoveryGuidance || guidance == "" || !strings.Contains(string(docs), guidance) {
		t.Fatal("configuration recovery guidance and docs differ")
	}
	for _, want := range []string{"Every MCP session", "runtime trust grants are rejected for all", "scope: action, after_hostile: true, and an exact action_match", "Leave source_match empty", "Secret and exec calls and tool redirects", "pipelock run applies it on reload", "standalone pipelock mcp proxy reads taint config only at startup"} {
		if !strings.Contains(guidance, want) {
			t.Errorf("recovery omitted %q", want)
		}
	}
}

func TestMCPTaintRecoveryGuidanceNamesTaskPermission(t *testing.T) {
	if !strings.Contains(MCPTaintRecoveryGuidance, "exact task permission") {
		t.Fatal("recovery guidance does not name the task permission an invocation can receive")
	}
	if strings.Contains(MCPTaintRecoveryGuidance, "The only configured override") {
		t.Fatal("recovery guidance still calls a trust override the only remedy for hostile history")
	}
	docs, err := os.ReadFile("../../docs/configuration.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(docs), MCPTaintRecoveryGuidance) {
		t.Fatal("configuration.md does not carry the task-permission recovery guidance")
	}
}

func TestMCPTaintDiagnostics_DocsPreserveHeadlessAndHTTPOverrideScope(t *testing.T) {
	docs, err := os.ReadFile("../../docs/configuration.md")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(strings.Fields(string(docs)), " ")
	start := strings.Index(text, "### Common taint decisions")
	end := strings.Index(text, "### Trust overrides")
	if start < 0 || end <= start {
		t.Fatal("common taint documentation missing")
	}
	section := text[start:end]
	for _, want := range []string{
		"the agent sends chat requests through the forward proxy",
		"Interactive terminal approval on application traffic is retired: Pipelock never pauses traffic to prompt on a terminal or wait for user input.",
		"When taint policy returns `decision: \"ask\"`, Pipelock returns an immediate fail-closed denial.",
		"Satisfy a task-permission ask with an exact operator task grant, or configure an exact `after_hostile` override for eligible direct actions.",
		"A matching trust override can cover an ordinary taint-policy ask.",
		"HTTP GET and MCP calls classified as browsing may still deliver low-entropy query values",
		"Configured overrides accept risk only within their matching scope and expiry (for MCP, only the action scope can match)",
	} {
		if !strings.Contains(section, want) {
			t.Errorf("common taint guidance omitted %q", want)
		}
	}
	headless := strings.Index(section, "Interactive terminal approval on application traffic is retired")
	mcp := strings.Index(section, MCPTaintRecoveryGuidance)
	if headless < 0 || mcp <= headless {
		t.Error("generic retired-approval guidance must precede the MCP-specific paragraph")
	}
}

func TestPublishedDocsDoNotAdvertiseRetiredTrafficHITL(t *testing.T) {
	docs := []string{
		"../../README.md",
		"../../CONTRIBUTING.md",
		"../../docs/configuration.md",
		"../../docs/comparison.md",
		"../../docs/bypass-resistance.md",
		"../../docs/cli/session.md",
		"../../docs/guides/claude-code.md",
		"../../docs/guides/upgrading-to-3.9.md",
		"../../docs/owasp-mapping.md",
		"../../docs/owasp-agentic-top15-mapping.md",
		"../../docs/owasp-llm-top10-mapping.md",
		"../../docs/observability/agent-threat-detection.md",
		"../../docs/compliance/eu-ai-act-mapping.md",
		"../../docs/policy-spec-v0.1.md",
		"../../docs/security-assurance.md",
		"../../docs/security/clock-skew-inventory.md",
		"../../docs/specs/block-reason-header.md",
	}
	forbidden := []string{
		"pause and prompt the operator for approval",
		"one-time terminal approval",
		"terminal confirmation authorizes",
		"Terminal y/N/s prompt",
		"Yes (terminal y/N/s)",
		"terminal y/N/s dialog",
		"HITL terminal approval",
		"HITL module compiled into binary",
		"Pause for human approval (requires interactive terminal)",
		"HITL approval",
		"HITL timeout",
		"HITL timed out",
		"HITL modes",
		"HITL / defer",
		"`ask` (human approval)",
		"internal/hitl",
		"hitl/                Human-in-the-loop",
		"ask (HITL)",
		"Actions are `block`, `strip`, `warn`, or `ask`",
		"`warn`, `ask`, or `block`",
		"The downstream human approval (yes/no) resolving to allow/block",
		"refused when no approver can answer",
		"whether approval asks can reach an operator",
		"without blocking, stripping, or asking",
		"takes the normal approval path",
		"trigger warn/ask",
		"don't gain unnecessary prompts",
		"requires approval but no approval channel is available",
	}
	for _, path := range docs {
		raw, err := os.ReadFile(path) //nolint:gosec // static repo doc paths in test table
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		content := string(raw)
		for _, phrase := range forbidden {
			if strings.Contains(content, phrase) {
				t.Errorf("%s still advertises retired traffic HITL phrase %q", path, phrase)
			}
		}
	}
}

func TestMCPTaintDiagnostics_PromptHitNoteFollowsWordingMode(t *testing.T) {
	for _, tc := range []struct {
		name, body, want, notWant string
	}{
		{"default", "", "no phrase rule in this config file reads responses, though an installed bundle may add one; wording alone doesn't raise hostile taint, whichever rule matches", "can still raise hostile taint"},
		{"explicit_block", "prompt_injection_detection: {enabled: true, action: block}\n", "wording alone does not make the session hostile", "raise no hostile taint"},
		{"operator rule only", "response_scanning: {enabled: true, patterns: [{name: Own Rule, regex: purple elephant}]}\n", "response delivery follows the configured scan action", "no phrase rule in this config file"},
		{"off", "prompt_injection_detection: {enabled: false}\n", "prompt_injection_detection is off, so wording matches raise no hostile taint", "can still raise hostile taint"},
		{"warn", "prompt_injection_detection: {action: warn}\n", "prompt_injection_detection is warn-only, so wording matches are logged but raise no hostile taint", "can still raise hostile taint"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := LoadBytes([]byte(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			var origin string
			for _, w := range cfg.MCPTaintDiagnostics() {
				if w.Field == "taint.mcp_origin" {
					origin = w.Message
				}
			}
			if !strings.Contains(origin, tc.want) || strings.Contains(origin, tc.notWant) {
				t.Fatalf("taint.mcp_origin = %q, want %q and not %q", origin, tc.want, tc.notWant)
			}
		})
	}
}
