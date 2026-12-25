// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package configtest

import (
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestHelpersAskForTheBuiltInRules(t *testing.T) {
	warn := config.Defaults()
	warn.PromptInjectionDetection = &config.PromptInjectionDetection{Action: config.ActionWarn}
	for name, tt := range map[string]struct {
		cfg  *config.Config
		mode string
	}{
		"defaults":                {Defaults(), config.ActionBlock},
		"keeps the chosen action": {EnableBuiltInLanguageRules(warn), config.ActionWarn},
	} {
		section := tt.cfg.PromptInjectionDetection
		if section == nil || section.Enabled == nil || !*section.Enabled {
			t.Errorf("%s: the config doesn't ask for the rules: %+v", name, section)
		}
		if got := tt.cfg.PromptInjectionMode(); got != tt.mode {
			t.Errorf("%s: mode = %q, want %q", name, got, tt.mode)
		}
	}
}
