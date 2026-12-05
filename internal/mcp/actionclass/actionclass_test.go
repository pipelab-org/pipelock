// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package actionclass

import "testing"

func TestHasPublishNameEvidenceAndFallbackAtLeastWrite(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name                 string
		wantPublishEvidence  bool
		wantFallbackAtLeastW bool
	}{
		{"add_comment", true, true},
		{"github:add_comment", true, true},
		{"mcp__github__create_issue", true, true},
		{"create_release", true, true},
		{"update_release", true, true},
		{"pull_request_review_write", true, true},
		{"discussion_comment_write", true, true},
		{"post_message", true, false},
		{"upload_artifact", true, false},
		{"write_file", false, true},
		{"custom_tool", false, false},
		{"read_notes", false, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := HasPublishNameEvidence(tc.name); got != tc.wantPublishEvidence {
				t.Errorf("HasPublishNameEvidence(%q) = %v, want %v", tc.name, got, tc.wantPublishEvidence)
			}
			if got := FallbackAtLeastWrite(tc.name); got != tc.wantFallbackAtLeastW {
				t.Errorf("FallbackAtLeastWrite(%q) = %v, want %v", tc.name, got, tc.wantFallbackAtLeastW)
			}
		})
	}
}
