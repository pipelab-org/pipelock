// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package session

// TaintRefusalRemedy classifies what recovery control is actually available on
// the refusing surface when interactive taint approval is unavailable.
type TaintRefusalRemedy uint8

const (
	// TaintRemedyConfigScope indicates no runtime operator task-grant route is
	// active on this surface; an operator can perform the action or add an
	// explicit scoped override.
	TaintRemedyConfigScope TaintRefusalRemedy = iota
	// TaintRemedyOperatorGrant indicates a verified task subject and an
	// authenticated operator session task API are both active on this surface.
	TaintRemedyOperatorGrant
	// TaintRemedyUnsupportedSurface indicates this surface cannot accept a
	// runtime grant (for example an anonymous HTTP session with no verified
	// task subject, a reverse proxy, or an automatic redirect).
	TaintRemedyUnsupportedSurface
)

// String returns the stable machine-readable label for r.
func (r TaintRefusalRemedy) String() string {
	switch r {
	case TaintRemedyOperatorGrant:
		return "operator_grant"
	case TaintRemedyUnsupportedSurface:
		return "unsupported_surface"
	default:
		return "config_scope"
	}
}

// TaintApprovalUnavailableHint describes a refusal without exposing request data.
// Callers that know the surface's grant capability should prefer
// TaintApprovalUnavailableHintFor so anonymous or non-grantable surfaces never
// advertise an inert runtime grant.
func TaintApprovalUnavailableHint(action ActionClass) string {
	return TaintApprovalUnavailableHintFor(action, TaintRemedyConfigScope)
}

// TaintApprovalUnavailableHintFor describes a taint refusal without exposing
// request data, branching honestly on whether a runtime grant exists on the
// refusing surface.
func TaintApprovalUnavailableHintFor(action ActionClass, remedy TaintRefusalRemedy) string {
	prefix := "Refused " + action.String() + ": this session read untrusted content and interactive traffic approval is retired"
	switch remedy {
	case TaintRemedyOperatorGrant:
		return prefix + ", so a retry will be refused too. Tell the user so they can perform it or grant it via the operator session API."
	case TaintRemedyUnsupportedSurface:
		return prefix + "; this surface cannot accept a runtime grant, so retries will be refused. Tell the user so they can perform it."
	default:
		return prefix + ", so a retry will be refused too. Tell the user so they can perform it or add an explicit scoped rule."
	}
}
