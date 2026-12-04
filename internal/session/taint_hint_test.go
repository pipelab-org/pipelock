// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"strings"
	"testing"
)

func TestTaintApprovalUnavailableHint(t *testing.T) {
	for _, tc := range []struct {
		class ActionClass
		want  string
	}{
		{ActionClassPublish, "publish"}, {ActionClassWrite, "write"}, {ActionClass(255), "unknown"},
	} {
		hint := TaintApprovalUnavailableHint(tc.class)
		if !strings.Contains(hint, tc.want) || !strings.Contains(hint, "untrusted") || !strings.Contains(hint, "approver") || !strings.Contains(hint, "Tell the user") || strings.Contains(hint, "clean session") {
			t.Errorf("hint = %q", hint)
		}
		if len(hint) > 256 || strings.ContainsAny(hint, "\r\n") {
			t.Errorf("unsafe hint %q", hint)
		}
	}
}
