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
		Detail: "Built-in prompt-injection wording rules are off, which is the default. No wording rule reads this traffic.",
	}
	if cfg.PromptInjectionMode() != config.ActionAllow {
		check.Detail = fmt.Sprintf("Built-in prompt-injection wording rules are off, which is the default. Your %d own rule(s) under response_scanning.patterns still run.", len(cfg.ResponseScanning.Patterns))
	}
	if notice := cfg.PromptInjectionNotice(); notice != "" {
		check.Status = doctorStatusWarn
		check.Configured = true
		check.Detail = notice
		check.Next = "remove prompt_injection_detection and the listed built-in patterns to use the default, and keep any phrase you rely on as your own rule under response_scanning.patterns"
	}
	return check
}
