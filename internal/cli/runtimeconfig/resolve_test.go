// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtimeconfig

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func loadConfigYAML(t *testing.T, yaml string) *config.Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pipelock.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	return cfg
}

func TestResolveAndReportConfig_ResponseScanningBooleanStates(t *testing.T) {
	tests := []struct {
		name        string
		yaml        string
		wantWarning bool
	}{
		{name: "omitted", yaml: "version: 1\n", wantWarning: false},
		{name: "null", yaml: "version: 1\nresponse_scanning:\n  enabled: null\n", wantWarning: false},
		{name: "false", yaml: "version: 1\nresponse_scanning:\n  enabled: false\n", wantWarning: true},
		{name: "true", yaml: "version: 1\nresponse_scanning:\n  enabled: true\n", wantWarning: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			ResolveAndReportConfig(loadConfigYAML(t, tc.yaml), config.RuntimeResolveOpts{Mode: config.RuntimeMCPScan}, &stderr, "scan")
			gotWarning := strings.Contains(stderr.String(), ResponseScanningMCPDisabledWarning)
			if gotWarning != tc.wantWarning {
				t.Fatalf("warning = %v, want %v; stderr:\n%s", gotWarning, tc.wantWarning, stderr.String())
			}
		})
	}
}

func TestResolveAndReportConfig_ResponseScanningReloadStates(t *testing.T) {
	trueCfg := loadConfigYAML(t, "version: 1\nresponse_scanning:\n  enabled: true\n")
	falseCfg := loadConfigYAML(t, "version: 1\nresponse_scanning:\n  enabled: false\n")

	var stderr bytes.Buffer
	ResolveAndReportConfig(trueCfg, config.RuntimeResolveOpts{Mode: config.RuntimeMCPScan}, &stderr, "reload")
	if strings.Contains(stderr.String(), ResponseScanningMCPDisabledWarning) {
		t.Fatalf("reload without disable should not warn:\n%s", stderr.String())
	}

	stderr.Reset()
	ResolveAndReportConfig(falseCfg, config.RuntimeResolveOpts{Mode: config.RuntimeMCPScan}, &stderr, "reload")
	if !strings.Contains(stderr.String(), ResponseScanningMCPDisabledWarning) {
		t.Fatalf("reload with disable should warn:\n%s", stderr.String())
	}

	stderr.Reset()
	ResolveAndReportConfig(falseCfg, config.RuntimeResolveOpts{Mode: config.RuntimeMCPScan}, &stderr, "reload")
	if !strings.Contains(stderr.String(), ResponseScanningMCPDisabledWarning) {
		t.Fatalf("reload without config change should still warn when fallback fires:\n%s", stderr.String())
	}
}

func TestEmitResolveInfoLogs_AllBranches(t *testing.T) {
	EmitResolveInfoLogs(nil, config.ResolveRuntimeInfo{
		ResponseScanningFallback:    true,
		MCPInputScanningAutoEnabled: true,
		MCPToolScanningAutoEnabled:  true,
		MCPToolPolicyAutoEnabled:    true,
	}, "proxy")

	var stderr bytes.Buffer
	EmitResolveInfoLogs(&stderr, config.ResolveRuntimeInfo{
		ResponseScanningFallback:    true,
		MCPInputScanningAutoEnabled: true,
		MCPToolScanningAutoEnabled:  true,
		MCPToolPolicyAutoEnabled:    true,
	}, "proxy")

	out := stderr.String()
	for _, want := range []string{
		ResponseScanningMCPDisabledWarning,
		"auto-enabling MCP input scanning for proxy mode",
		"auto-enabling MCP tool scanning for proxy mode",
		"auto-enabling MCP tool call policy for proxy mode",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in stderr:\n%s", want, out)
		}
	}
}

func TestResolveAndReportConfig_MCPCompatibility(t *testing.T) {
	cfg := loadConfigYAML(t, "mcp_input_scanning: {enabled: false}\nmcp_tool_scanning: {enabled: false, action: null}\nmcp_tool_policy: {enabled: false}\n")
	for _, mode := range []config.RuntimeMode{config.RuntimeMCPProxy, config.RuntimeForwardWithMCPListener, config.RuntimeMCPScan, config.RuntimeForward} {
		var stderr bytes.Buffer
		resolved, _ := ResolveAndReportConfig(cfg, config.RuntimeResolveOpts{Mode: mode}, &stderr, "test")
		for _, warning := range cfg.MCPCompatibilityWarnings() {
			if !strings.Contains(stderr.String(), warning.Message) {
				t.Fatalf("startup omitted warning: %s", stderr.String())
			}
		}
		if mode.WrapsMCP() && (!resolved.MCPInputScanning.Enabled || !resolved.MCPToolScanning.Enabled || !resolved.MCPToolPolicy.Enabled) {
			t.Fatal("legacy configuration disabled MCP protection")
		}
		ResolveAndReportConfig(cfg, config.RuntimeResolveOpts{Mode: mode}, nil, "test")
	}
}

func TestResolveAndReportConfig_LegacyAskWarnings(t *testing.T) {
	profileDir := filepath.ToSlash(t.TempDir())
	legacyCfg := loadConfigYAML(t, "version: 1\nsession_profiling:\n  enabled: true\nresponse_scanning:\n  enabled: true\n  action: ask\nbehavioral_baseline:\n  enabled: true\n  profile_dir: "+profileDir+"\n  deviation_action: ask\n")
	for _, mode := range []config.RuntimeMode{config.RuntimeMCPProxy, config.RuntimeForwardWithMCPListener, config.RuntimeMCPScan, config.RuntimeForward} {
		var stderr bytes.Buffer
		ResolveAndReportConfig(legacyCfg, config.RuntimeResolveOpts{Mode: mode}, &stderr, "test")
		out := stderr.String()
		for _, want := range []string{
			`pipelock: warning: response_scanning.action: legacy "ask" action is deprecated`,
			`pipelock: warning: behavioral_baseline.deviation_action: legacy "ask" action is deprecated`,
		} {
			if !strings.Contains(out, want) {
				t.Fatalf("mode %v missing %q in stderr:\n%s", mode, want, out)
			}
		}
		// Passing nil writer must not panic (server/reload/doctor emit via ValidateWithWarnings).
		ResolveAndReportConfig(legacyCfg, config.RuntimeResolveOpts{Mode: mode}, nil, "test")
	}

	cleanCfg := loadConfigYAML(t, "version: 1\nsession_profiling:\n  enabled: true\nresponse_scanning:\n  enabled: true\n  action: block\nbehavioral_baseline:\n  enabled: true\n  profile_dir: "+profileDir+"\n  deviation_action: block\n")
	var cleanStderr bytes.Buffer
	ResolveAndReportConfig(cleanCfg, config.RuntimeResolveOpts{Mode: config.RuntimeMCPProxy}, &cleanStderr, "proxy")
	if strings.Contains(cleanStderr.String(), `legacy "ask" action is deprecated`) {
		t.Fatalf("non-ask config emitted legacy ask warning:\n%s", cleanStderr.String())
	}
}

func TestResolveAndReportConfig_AskTimeoutWarningSurvivesFallback(t *testing.T) {
	for _, tc := range []struct {
		name      string
		yaml      string
		wantCount int
	}{
		{name: "explicit disabled", yaml: "response_scanning: {enabled: false, ask_timeout_seconds: 15}", wantCount: 1},
		{name: "explicit enabled", yaml: "response_scanning: {enabled: true, ask_timeout_seconds: 30}", wantCount: 1},
		{name: "defaulted disabled", yaml: "response_scanning: {enabled: false, action: ask}", wantCount: 0},
		{name: "defaulted enabled", yaml: "response_scanning: {enabled: true, action: ask}", wantCount: 0},
		{name: "unconfigured", yaml: "version: 1", wantCount: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, mode := range []config.RuntimeMode{config.RuntimeMCPProxy, config.RuntimeMCPScan, config.RuntimeForwardWithMCPListener, config.RuntimeForward} {
				cfg := loadConfigYAML(t, tc.yaml)
				var stderr bytes.Buffer
				resolved, _ := ResolveAndReportConfig(cfg, config.RuntimeResolveOpts{Mode: mode}, &stderr, "test")
				if got := strings.Count(stderr.String(), "response_scanning.ask_timeout_seconds:"); got != tc.wantCount {
					t.Fatalf("mode %v warning count = %d, want %d; stderr: %s", mode, got, tc.wantCount, stderr.String())
				}
				if mode.NeedsResponseScanningFallback() && !resolved.ResponseScanning.Enabled {
					t.Fatal("response scanning fallback must remain enabled")
				}
				ResolveAndReportConfig(cfg, config.RuntimeResolveOpts{Mode: mode}, nil, "test")
			}
		})
	}
}
