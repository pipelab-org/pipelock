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
		if !strings.Contains(hint, tc.want) || !strings.Contains(hint, "untrusted") || !strings.Contains(hint, "interactive traffic approval is retired") || !strings.Contains(hint, "Tell the user") || strings.Contains(hint, "clean session") {
			t.Errorf("hint = %q", hint)
		}
		if len(hint) > 256 || strings.ContainsAny(hint, "\r\n") {
			t.Errorf("unsafe hint %q", hint)
		}
	}
}

func TestTaintApprovalUnavailableHintForRemedies(t *testing.T) {
	cases := []struct {
		remedy      TaintRefusalRemedy
		wantLabel   string
		wantSubstr  string
		forbidGrant bool
	}{
		{
			remedy:      TaintRemedyOperatorGrant,
			wantLabel:   "operator_grant",
			wantSubstr:  "operator session API",
			forbidGrant: false,
		},
		{
			remedy:      TaintRemedyConfigScope,
			wantLabel:   "config_scope",
			wantSubstr:  "explicit scoped rule",
			forbidGrant: true,
		},
		{
			remedy:      TaintRemedyUnsupportedSurface,
			wantLabel:   "unsupported_surface",
			wantSubstr:  "cannot accept a runtime grant",
			forbidGrant: false, // mentions "cannot accept a runtime grant" explicitly
		},
		{
			remedy:      TaintRefusalRemedy(99),
			wantLabel:   "config_scope",
			wantSubstr:  "explicit scoped rule",
			forbidGrant: true,
		},
	}

	for _, tc := range cases {
		if got := tc.remedy.String(); got != tc.wantLabel {
			t.Errorf("remedy(%d).String() = %q, want %q", tc.remedy, got, tc.wantLabel)
		}
		hint := TaintApprovalUnavailableHintFor(ActionClassPublish, tc.remedy)
		if !strings.Contains(hint, "publish") || !strings.Contains(hint, tc.wantSubstr) || !strings.Contains(hint, "Tell the user") {
			t.Errorf("remedy %s hint = %q, missing %q", tc.wantLabel, hint, tc.wantSubstr)
		}
		if tc.forbidGrant && strings.Contains(hint, "grant it") {
			t.Errorf("remedy %s hint must not advertise runtime grant: %q", tc.wantLabel, hint)
		}
		if strings.Contains(hint, "clean session") || len(hint) > 256 || strings.ContainsAny(hint, "\r\n") {
			t.Errorf("unsafe hint for %s: %q", tc.wantLabel, hint)
		}
	}
}
