// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"strings"
	"testing"
)

func TestWithDecisionEvidence(t *testing.T) {
	validHash := strings.Repeat("a", 64)
	base, err := NewHTTPLogContext("GET", "https://blocked.example/", "192.0.2.1", "req-1", "agent-1")
	if err != nil {
		t.Fatal(err)
	}

	got := base.WithDecisionEvidence("act-1", "sha256:"+validHash)
	if got.actionID != "act-1" || got.policyHash != validHash {
		t.Fatalf("prefixed hash = (%q, %q), want (act-1, %q)", got.actionID, got.policyHash, validHash)
	}

	raw := base.WithDecisionEvidence("act-2", validHash)
	if raw.actionID != "act-2" || raw.policyHash != validHash {
		t.Fatalf("raw hash = (%q, %q), want (act-2, %q)", raw.actionID, raw.policyHash, validHash)
	}

	for _, bad := range []string{"", "short", strings.Repeat("z", 64), "sha256:not-hex"} {
		rejected := base.WithDecisionEvidence("", bad)
		if rejected.actionID != "" || rejected.policyHash != "" {
			t.Fatalf("bad hash %q not rejected: (%q, %q)", bad, rejected.actionID, rejected.policyHash)
		}
	}

	var buf bytes.Buffer
	logger, err := NewWithStream("json", "stdout", "", true, true, &buf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(logger.Close)
	logger.LogBlockedDetail(got, "blocklist", "blocked", BlockDetail{})
	out := buf.String()
	if !strings.Contains(out, `"action_id":"act-1"`) || !strings.Contains(out, `"policy_hash":"`+validHash+`"`) {
		t.Fatalf("logged event missing decision evidence: %s", out)
	}
}
