// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package diag

import (
	"github.com/luckyPipewrench/pipelock/internal/config"
)

func checkDoctorApprovalReachability(cfg *config.Config) []doctorReportCheck {
	if cfg == nil {
		return nil
	}
	// Doctor inspects static YAML and cannot know whether the deployed proxy
	// process runs attached to an interactive terminal. Evaluate headless so an
	// operator running `pipelock doctor` from SSH never gets a false OK for a
	// daemon or container deployment.
	assessments := cfg.AssessApprovalReachability(config.ApprovalReachabilityContext{
		StdinIsTerminal: false,
	})
	checks := make([]doctorReportCheck, 0, len(assessments))
	for _, a := range assessments {
		checks = append(checks, approvalAssessmentToDoctorCheck(a))
	}
	return checks
}

func approvalAssessmentToDoctorCheck(a config.ApprovalSurfaceAssessment) doctorReportCheck {
	surface := doctorSurfaceHTTP
	switch a.Surface {
	case "mcp_stdio", "mcp_http_upstream", "mcp_http_listener", "mcp_ws":
		surface = doctorSurfaceMCP
	case "native_hooks", "browser":
		surface = doctorSurfaceHost
	}

	reachable := false
	status := doctorStatusInfo
	switch a.Answerability {
	case config.ApprovalAnswerabilityInteractiveTTY,
		config.ApprovalAnswerabilityOperatorAPIGrant,
		config.ApprovalAnswerabilityDeferResolverOnly:
		reachable = true
		status = doctorStatusOK
	case config.ApprovalAnswerabilityUnreachableClosed,
		config.ApprovalAnswerabilityUnsupportedOpaque:
		reachable = false
		if a.ExplicitAskWarn {
			status = doctorStatusWarn
		} else {
			status = doctorStatusInfo
		}
	}

	return doctorReportCheck{
		Name:       "approval_reachability_" + a.Surface + "_" + a.Producer,
		Surface:    surface,
		Status:     status,
		Configured: a.Configured,
		Reachable:  reachable,
		Enforcing:  a.Answerability == config.ApprovalAnswerabilityUnreachableClosed,
		Detail:     a.Detail,
		Next:       a.Next,
	}
}
