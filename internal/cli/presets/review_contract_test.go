// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package presets

import (
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// These fixed expectations describe the bundled policy and the named presets'
// established omission contract, without deriving a baseline through their parser.
func TestNamedPresetFixedPolicyContract(t *testing.T) {
	for _, tc := range []struct{ name, mode, scanAction, policyAction string }{
		{PresetClaudeCode, config.ModeBalanced, config.ActionBlock, config.ActionWarn},
		{PresetCursor, config.ModeBalanced, config.ActionBlock, config.ActionWarn},
		{PresetGenericAgent, config.ModeBalanced, config.ActionWarn, config.ActionWarn},
		{PresetHostileModel, config.ModeStrict, config.ActionBlock, config.ActionBlock},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Config(tc.name)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Mode != tc.mode || cfg.ResponseScanning.Action != tc.scanAction || cfg.MCPInputScanning.Action != tc.scanAction || cfg.MCPToolScanning.Action != tc.scanAction || cfg.MCPToolPolicy.Action != tc.policyAction {
				t.Fatal("named preset changed its published mode or scanning actions")
			}
			if !cfg.DLP.ScanEnv || !cfg.ResponseScanning.Enabled || !cfg.RequestBodyScanning.Enabled || !cfg.RequestBodyScanning.ScanHeaders || !cfg.MCPInputScanning.Enabled || !cfg.MCPToolScanning.Enabled || !cfg.MCPToolPolicy.Enabled {
				t.Fatal("named preset disabled an explicitly enabled scanning surface")
			}
			// These omitted fields must stay false on the legacy parsing path.
			// A migration to load-time security defaults is outside this contract.
			for name, value := range map[string]bool{
				"embedded key trust":           cfg.Rules.TrustEmbeddedKeys,
				"unversioned bundle trust":     cfg.Rules.AllowUnversionedBundleLoad,
				"cooperative scoring discount": cfg.AdaptiveEnforcement.CooperativeToolDownweight,
				"issuer-bound session cookies": cfg.RequestBodyScanning.IssuerBoundSessionCookies,
				"scan API URL kind":            cfg.ScanAPI.Kinds.URL,
				"scan API DLP kind":            cfg.ScanAPI.Kinds.DLP,
				"scan API injection kind":      cfg.ScanAPI.Kinds.PromptInjection,
				"scan API tool-call kind":      cfg.ScanAPI.Kinds.ToolCall,
			} {
				if value {
					t.Errorf("omitted %s changed from false", name)
				}
			}
		})
	}
}
