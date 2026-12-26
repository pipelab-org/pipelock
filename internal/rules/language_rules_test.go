// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/configtest"
)

// Official bundles' wording rules follow the built-in choice. Their DLP rules
// and every rule of another publisher's bundle stay.
func TestMergeIntoConfigOfficialLanguageRulesFollowChoice(t *testing.T) {
	// Non-parallel: mutates keyring globals.
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	setupKeyring(t, pub)
	const official, other = "pipelock-community", "vendor-pack"
	rulesOf := func(id string) []Rule {
		return []Rule{testDLPRule("dlp-"+id, confidenceHigh, StatusStable), testInjectionRule("inj-"+id, confidenceHigh), testToolPoisonRule("poison-"+id, "description")}
	}

	for _, broken := range []bool{false, true} {
		for _, asked := range []bool{false, true} {
			name := map[bool]string{false: "defaults", true: "opted in"}[asked]
			if broken {
				name += " beside a broken bundle"
			}
			t.Run(name, func(t *testing.T) {
				dir := t.TempDir()
				officialDir := filepath.Join(dir, official)
				if err := os.MkdirAll(officialDir, 0o750); err != nil {
					t.Fatal(err)
				}
				writeSignedBundle(t, officialDir, testBundle(official, rulesOf("official")), pub, priv)
				installUnsignedMergeTestBundle(t, dir, other, rulesOf("other"))
				if broken {
					brokenDir := installUnsignedMergeTestBundle(t, dir, "broken-pack", rulesOf("broken"))
					if err := os.Remove(filepath.Join(brokenDir, lockFilename)); err != nil {
						t.Fatal(err)
					}
				}
				cfg := config.Defaults()
				if asked {
					cfg = configtest.Defaults()
				}
				cfg.Rules.RulesDir = dir

				result := MergeIntoConfig(cfg, testPipelockVersion)
				if (len(result.Errors) > 0) != broken {
					t.Fatalf("errors = %v", result.Errors)
				}
				count := func(bundle string) (dlp, injection, poison int) {
					for _, p := range result.DLP {
						if p.Bundle == bundle {
							dlp++
						}
					}
					for _, p := range result.Injection {
						if p.Bundle == bundle {
							injection++
						}
					}
					for _, p := range result.ToolPoison {
						if p.Bundle == bundle {
							poison++
						}
					}
					return dlp, injection, poison
				}
				wantOfficial, wantInactive := 1, 0
				if !asked {
					wantOfficial, wantInactive = 0, 2
				}
				if dlp, inj, poison := count(official); dlp != 1 || inj != wantOfficial || poison != wantOfficial {
					t.Errorf("official bundle: dlp=%d injection=%d poison=%d", dlp, inj, poison)
				}
				if dlp, inj, poison := count(other); dlp != 1 || inj != 1 || poison != 1 {
					t.Errorf("other bundle: dlp=%d injection=%d poison=%d", dlp, inj, poison)
				}
				if result.InactiveLanguageRules != wantInactive {
					t.Errorf("InactiveLanguageRules = %d, want %d", result.InactiveLanguageRules, wantInactive)
				}
				warned := slices.ContainsFunc(result.Warnings, func(w string) bool {
					return strings.HasPrefix(w, "2 prompt-injection wording rule(s) from installed pipelock-* bundles don't run")
				})
				if warned != !asked {
					t.Errorf("warnings = %q, want the skipped rules named: %v", result.Warnings, !asked)
				}
				off := false
				offCfg := config.Defaults()
				offCfg.Rules.RulesDir = dir
				offCfg.PromptInjectionDetection = &config.PromptInjectionDetection{Enabled: &off}
				if got := MergeIntoConfig(offCfg, testPipelockVersion).Warnings; len(got) != 0 {
					t.Errorf("wording turned off on purpose still warns: %q", got)
				}
				// A load failure leaves the config's own patterns alone.
				if broken {
					return
				}
				if got := countDLPPatternsFromBundle(cfg, official); got != 1 {
					t.Errorf("merged official DLP = %d, want 1", got)
				}
				if got := countResponsePatternsFromBundle(cfg, official); got != wantOfficial {
					t.Errorf("merged official wording = %d, want %d", got, wantOfficial)
				}
				if got := countResponsePatternsFromBundle(cfg, other); got != 1 {
					t.Errorf("merged other wording = %d, want 1", got)
				}
				if !asked && len(cfg.ResponseScanning.Patterns) != 1 {
					t.Errorf("defaults gained built-in wording: %d patterns", len(cfg.ResponseScanning.Patterns))
				}
			})
		}
	}
}

// A config with no wording rules must resolve to the same value it loaded as,
// or an identical reload candidate looks different from the live policy.
func TestMergeIntoConfigKeepsAbsentPatternsNil(t *testing.T) {
	cfg := config.Defaults()
	cfg.ResponseScanning.Patterns = nil
	cfg.Rules.RulesDir = t.TempDir()
	MergeIntoConfig(cfg, testPipelockVersion)
	if cfg.ResponseScanning.Patterns != nil {
		t.Errorf("patterns = %#v, want nil", cfg.ResponseScanning.Patterns)
	}
}

// A bundle load failure keeps a resolved config's patterns, but not official
// wording rules the config no longer asks for.
func TestMergeIntoConfigLoadFailureDropsUnrequestedWording(t *testing.T) {
	for _, asked := range []bool{false, true} {
		cfg := config.Defaults()
		if asked {
			cfg.PromptInjectionDetection = &config.PromptInjectionDetection{Action: config.ActionBlock}
		}
		cfg.ResponseScanning.Patterns = []config.ResponseScanPattern{
			{Name: "official", Regex: "a", Bundle: "pipelock-community"},
			{Name: "vendor", Regex: "b", Bundle: "vendor-pack"},
			{Name: "own", Regex: "c"},
		}
		cfg.Rules.RulesDir = t.TempDir()
		if err := os.Mkdir(filepath.Join(cfg.Rules.RulesDir, "broken"), 0o750); err != nil {
			t.Fatal(err)
		}
		if result := MergeIntoConfig(cfg, testPipelockVersion); len(result.Errors) == 0 {
			t.Fatal("the broken bundle loaded")
		}
		want := []string{"vendor", "own"}
		if asked {
			want = []string{"official", "vendor", "own"}
		}
		var got []string
		for _, p := range cfg.ResponseScanning.Patterns {
			got = append(got, p.Name)
		}
		if !slices.Equal(got, want) {
			t.Errorf("asked=%v: kept %v, want %v", asked, got, want)
		}
	}
}
