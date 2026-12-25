// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

// Package configtest builds configs for tests.
package configtest

import "github.com/luckyPipewrench/pipelock/internal/config"

// Defaults returns config.Defaults() with the built-in wording rules asked for.
// Use it in tests about those rules, so each one says what it depends on.
func Defaults() *config.Config {
	return EnableBuiltInLanguageRules(config.Defaults())
}

// EnableBuiltInLanguageRules asks for the built-in wording rules in cfg, as a
// config with prompt_injection_detection.enabled: true does, and returns cfg.
func EnableBuiltInLanguageRules(cfg *config.Config) *config.Config {
	enabled := true
	if cfg.PromptInjectionDetection == nil {
		cfg.PromptInjectionDetection = &config.PromptInjectionDetection{}
	}
	cfg.PromptInjectionDetection.Enabled = &enabled
	return cfg
}
