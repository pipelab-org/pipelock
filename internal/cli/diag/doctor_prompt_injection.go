// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package diag

import (
	"fmt"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func checkDoctorPromptInjectionDetection(cfg *config.Config) doctorReportCheck {
	check := doctorReportCheck{
		Name: "prompt_injection_detection", Surface: doctorSurfaceConfig, Status: doctorStatusOK,
		Detail: "Built-in prompt-injection wording rules are off, which is the default. This config has no wording rule of its own. Rules from other publishers' bundles still run and aren't counted here.",
	}
	if cfg.PromptInjectionMode() != config.ActionAllow {
		check.Detail = fmt.Sprintf("Built-in prompt-injection wording rules are off, which is the default. Your %d own rule(s) under response_scanning.patterns still run, and so do rules from other publishers' bundles.", len(cfg.ResponseScanning.Patterns))
	}
	if !cfg.ResponseScanning.Enabled {
		check.Detail = "Built-in prompt-injection wording rules are off, which is the default. Response scanning is off too, so no wording rule reads web pages. `pipelock mcp proxy` and `pipelock mcp scan` turn response scanning back on."
	}
	if notice := cfg.PromptInjectionNotice(); notice != "" {
		check.Status = doctorStatusWarn
		check.Configured = true
		check.Detail = notice
		check.Next = "remove prompt_injection_detection and the listed built-in patterns to use the default, and keep any phrase you want matched in text as your own rule under response_scanning.patterns with response_scanning on"
		if cfg.OperatorLanguageMode() == config.ActionWarn {
			check.Next += ". Without action: warn, your own rules and rules from other publishers' bundles can block or strip again"
		}
	}
	return check
}
