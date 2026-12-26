// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package diag

import (
	"slices"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/configtest"
)

func TestDoctorPromptInjectionDetection(t *testing.T) {
	if check := checkDoctorPromptInjectionDetection(config.Defaults()); check.Status != doctorStatusOK ||
		!strings.Contains(check.Detail, "no wording rule of its own") {
		t.Fatalf("default check: %+v", check)
	}
	noResponses := config.Defaults()
	noResponses.ResponseScanning.Enabled = false
	if check := checkDoctorPromptInjectionDetection(noResponses); !strings.Contains(check.Detail, "Response scanning is off too") {
		t.Fatalf("check with response scanning off: %+v", check)
	}
	ownRule := config.Defaults()
	ownRule.ResponseScanning.Patterns = []config.ResponseScanPattern{{Name: "Own Rule", Regex: "purple elephant"}}
	if check := checkDoctorPromptInjectionDetection(ownRule); check.Status != doctorStatusOK || !strings.Contains(check.Detail, "Your 1 own rule(s)") {
		t.Fatalf("check with an operator rule only: %+v", check)
	}
	for _, mode := range []string{config.ActionBlock, config.ActionWarn, config.ActionAllow} {
		t.Run(mode, func(t *testing.T) {
			cfg := configtest.Defaults()
			enabled := mode != config.ActionAllow
			cfg.PromptInjectionDetection = &config.PromptInjectionDetection{Enabled: &enabled}
			if mode == config.ActionWarn {
				cfg.PromptInjectionDetection.Action = mode
			}
			check := checkDoctorPromptInjectionDetection(cfg)
			if check.Status != doctorStatusWarn || check.Detail != cfg.PromptInjectionNotice() {
				t.Fatalf("check: %+v", check)
			}
			if strings.Contains(check.Next, "can block or strip again") != (mode == config.ActionWarn) {
				t.Fatalf("next step: %s", check.Next)
			}
			if mode != config.ActionBlock && !strings.Contains(check.Detail, "DLP and destination controls") {
				t.Fatal(check.Detail)
			}
		})
	}
}

func TestDoctorCoreObserveExceptionInertWithoutBuiltInRules(t *testing.T) {
	inert := func(cfg *config.Config) bool {
		cfg.ResponseScanning.CoreObserveExceptions = []config.CoreObserveException{{}}
		for _, f := range analyzeDoctorInertExemptions(cfg) {
			if f.Scope == ConfigScopeCoreObserveExceptions && f.Kind == ConfigSemanticKindInert {
				return true
			}
		}
		return false
	}
	if !inert(config.Defaults()) {
		t.Error("not reported inert with the built-in rules off")
	}
	if inert(configtest.Defaults()) {
		t.Error("reported inert with the built-in rules on")
	}
}

// An observe entry matches by name, so a rule of the operator's own can use it.
func TestDoctorObserveExceptionsInertOnlyWithoutAMatchingRule(t *testing.T) {
	core, other := config.CoreResponsePatternNames()[0], config.CoreResponsePatternNames()[1]
	for name, tc := range map[string]struct {
		rule     string
		off      bool
		layerOff bool
		inert    bool
	}{
		"no rule":               {"", false, false, true},
		"rule of another name":  {"Team Codename", false, false, true},
		"rule sharing the name": {core, false, false, false},
		"rule of another core":  {other, false, false, true},
		"padded core name":      {core + " ", false, false, true},
		"wording off":           {core, true, false, true},
		"response scanning off": {core, false, true, true},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.ResponseScanning.CoreObserveExceptions = []config.CoreObserveException{{Host: "api.vendor.example", Pattern: core}}
			if tc.rule != "" {
				cfg.ResponseScanning.Patterns = []config.ResponseScanPattern{{Name: tc.rule, Regex: "purple elephant"}}
			}
			cfg.ResponseScanning.Enabled = !tc.layerOff
			if tc.off {
				off := false
				cfg.PromptInjectionDetection = &config.PromptInjectionDetection{Enabled: &off}
			}
			got := slices.ContainsFunc(analyzeDoctorInertExemptions(cfg), func(f ConfigSemanticFinding) bool { return f.Scope == ConfigScopeCoreObserveExceptions })
			if got != tc.inert {
				t.Errorf("reported inert = %v, want %v", got, tc.inert)
			}
		})
	}
}

// Removing action: warn also lets a bundle's rules block again, and doctor
// can't see those in the config.
func TestDoctorSaysRemovingWarnBringsBlockingBack(t *testing.T) {
	cfg := config.Defaults()
	cfg.PromptInjectionDetection = &config.PromptInjectionDetection{Action: config.ActionWarn}
	if check := checkDoctorPromptInjectionDetection(cfg); !strings.Contains(check.Next, "other publishers' bundles can block or strip again") {
		t.Errorf("next step = %q", check.Next)
	}
	if check := checkDoctorPromptInjectionDetection(configtest.Defaults()); strings.Contains(check.Next, "can block or strip again") {
		t.Errorf("next step with no warn cap = %q", check.Next)
	}
}
