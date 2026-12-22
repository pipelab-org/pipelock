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
	// Interactive traffic approval is retired; assess static config reachability
	// using operator session APIs and opt-in defer resolvers only.
	assessments := cfg.AssessApprovalReachability(config.ApprovalReachabilityContext{})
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
	case config.ApprovalAnswerabilityOperatorAPIGrant,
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
		Enforcing:  a.Answerability == config.ApprovalAnswerabilityUnreachableClosed && !a.AuditObserved,
		Detail:     a.Detail,
		Next:       a.Next,
	}
}
