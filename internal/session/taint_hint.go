// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package session

// TaintApprovalUnavailableHint describes a refusal without exposing request data.
func TaintApprovalUnavailableHint(action ActionClass) string {
	return "Refused " + action.String() + ": untrusted content was seen earlier in this session and no approval channel is available. Run the step in a clean session or ask the user to perform it."
}
