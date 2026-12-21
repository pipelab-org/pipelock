// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/session"
)

func TestTaintUnavailableHintSafety(t *testing.T) {
	for _, reason := range []string{"interactive approval retired\r\nX-Injected: secret", "explicitly denied", "task_approval_denied"} {
		w := httptest.NewRecorder()
		if got := setTaintUnavailableHint(w, reason, session.ActionClass(255)); got != "" || w.Header().Get("X-Pipelock-Hint") != "" {
			t.Fatalf("unexpected hint for %q: %q", reason, got)
		}
	}
	w := httptest.NewRecorder()
	hint := setTaintUnavailableHint(w, "reason\r\nX-Injected: secret (interactive approval retired)", session.ActionClass(255))
	if hint == "" || strings.ContainsAny(hint, "\r\n") || strings.Contains(hint, "secret") || len(hint) > 256 || w.Header().Get("X-Pipelock-Hint") != hint {
		t.Fatalf("unsafe hint %q", hint)
	}
}
