// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

// Package configtest builds configs for tests.
package configtest

import (
	"slices"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// Defaults returns config.Defaults() with the built-in language rules on. Use
// it only for tests about those rules; every other test should run on the real
// defaults, where they are off.
func Defaults() *config.Config {
	return EnableBuiltInLanguageRules(config.Defaults())
}

// EnableBuiltInLanguageRules turns the built-in language rules on in cfg and
// returns cfg. It adds the whole list. Loading a config also applies
// include_defaults and lets a rule with the same name replace a built-in one. Calling it twice is the same as calling it once.
func EnableBuiltInLanguageRules(cfg *config.Config) *config.Config {
	enabled := true
	if cfg.PromptInjectionDetection == nil {
		cfg.PromptInjectionDetection = &config.PromptInjectionDetection{}
	}
	cfg.PromptInjectionDetection.Enabled = &enabled
	if !slices.ContainsFunc(cfg.ResponseScanning.Patterns, func(p config.ResponseScanPattern) bool { return p.Compiled }) {
		cfg.ResponseScanning.Patterns = append(config.BuiltInLanguageRules(), cfg.ResponseScanning.Patterns...)
	}
	return cfg
}
