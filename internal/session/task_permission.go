// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"crypto/sha256"
	"encoding/hex"
	"time"
)

const (
	TaskPermissionRequired         = "task_permission_required"
	TaintTrustOverrideAfterHostile = "taint_trust_override_after_hostile"
	TaskPermissionGranted          = "task_permission_granted"
	TaskApprovalGranted            = "task_approval_granted"
	TaskApprovalStale              = "task_approval_stale"
)

// TaskAction identifies the effect-bearing parts of a request. Digest covers
// its arguments or payload. A display name or a partial match is insufficient.
type TaskAction struct {
	Method      string `json:"method"`
	Destination string `json:"destination"`
	Tool        string `json:"tool,omitempty"`
	Digest      string `json:"digest"`
}

func (a TaskAction) Valid() bool {
	if a.Method == "" || a.Destination == "" || len(a.Digest) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(a.Digest)
	return err == nil
}

// TaskPermission is installed by an authenticated operator into one live
// task generation. The sink derives the bound subject from its own identity.
type TaskPermission struct {
	Action    TaskAction `json:"action"`
	ExpiresAt time.Time  `json:"expires_at"`
}

// TaskPermissionState exposes task permission decisions to transport adapters.
type TaskPermissionState interface {
	BindTaskSubject(subject string)
	TaskPolicySnapshot(subject string, action TaskAction) (SessionRisk, TaskContext, bool)
}

// BindTaskSubject records a verified transport subject on the live recorder.
func BindTaskSubject(rec Recorder, subject string) {
	if state, ok := rec.(TaskPermissionState); ok && subject != "" {
		state.BindTaskSubject(subject)
	}
}

// TaskApprovalRefusal returns the deterministic machine reason and detail
// visible to the caller when an action outside the granted task is refused.
func TaskApprovalRefusal() (reason, detail string) {
	return "task_approval_unavailable", "this action is outside the granted task and interactive traffic approval is retired"
}
