// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package receipt

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/verification"
)

func TestPredecessorProbeFailureIsVisible(t *testing.T) {
	for _, session := range []string{"old-session", "proxy.run.missing"} {
		t.Run(session, func(t *testing.T) {
			dir := t.TempDir()
			candidate := predecessorCandidate{session: session, latest: filepath.Join(dir, "missing.jsonl")}
			if available, err := candidate.available(dir); available || err == nil || !strings.Contains(err.Error(), "probe predecessor") {
				t.Fatalf("failed probe hidden: %t, %v", available, err)
			}
			if _, err := stoppedCandidates(dir, []predecessorCandidate{candidate}, verification.Options{}, pauseBetweenProbes); err == nil {
				t.Fatal("predecessor verification ignored failed ownership probe")
			}
		})
	}
}
