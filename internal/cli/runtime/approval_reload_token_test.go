// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/proxy"
)

func TestApprovalReloadTokenRemovalReportsUnreachable(t *testing.T) {
	t.Setenv(config.EnvKillSwitchAPIToken, "")
	base := "mode: balanced\nsession_profiling:\n  enabled: true\ndefault_agent_identity: worker\nbind_default_agent_identity: true\nforward_proxy:\n  enabled: true\nkill_switch:\n  api_token: synthetic-token\n"
	path := writeServerTestConfig(t, base)
	stderr := &syncBuffer{}
	s, err := NewServer(ServerOpts{ConfigFile: path, Stdout: &syncBuffer{}, Stderr: stderr})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.cleanup)
	preReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/sessions", nil)
	preReq.Header.Set("Authorization", "Bearer synthetic-token")
	preW := httptest.NewRecorder()
	s.proxy.Handler().ServeHTTP(preW, preReq)
	if preW.Code != http.StatusOK {
		t.Fatalf("pre-reload session API status %d: %s", preW.Code, preW.Body.String())
	}
	writeReloadCandidate(t, s, strings.Replace(base, "  api_token: synthetic-token\n", "", 1))
	result := s.ReloadFile()
	if result.Verdict != proxy.ReloadAccepted {
		t.Fatalf("reload verdict = %s, want accepted", result.Verdict)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/sessions", nil)
	w := httptest.NewRecorder()
	s.proxy.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("session API status %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(stderr.String(), "forward_http/taint") {
		t.Fatalf("missing unreachable notice after token removal: %s", stderr.String())
	}
}
