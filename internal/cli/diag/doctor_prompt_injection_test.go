// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package diag

import (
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
