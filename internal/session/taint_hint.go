// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package session

// TaintApprovalUnavailableHint describes a refusal without exposing request data.
func TaintApprovalUnavailableHint(action ActionClass) string {
	return "Refused " + action.String() + ": this session read untrusted content and no approver is available, so a retry will be refused too. Tell the user what you were trying to do so they can do it or grant it."
}
