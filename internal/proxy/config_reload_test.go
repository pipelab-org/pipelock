// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/killswitch"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
)

func TestConfigControlAuthenticationAndInput(t *testing.T) {
	for _, tc := range []struct {
		name, method, token, query, body string
		status                           int
		configured                       bool
	}{
		{"accepted", http.MethodPost, testSessionAPIToken, "", "", http.StatusOK, true},
		{"missing", http.MethodPost, "", "", "", http.StatusUnauthorized, true},
		{"wrong", http.MethodPost, "wrong", "", "", http.StatusUnauthorized, true},
		{"query path", http.MethodPost, testSessionAPIToken, "?path=/other", "", http.StatusBadRequest, true},
		{"body path", http.MethodPost, testSessionAPIToken, "", `{"path":"/other"}`, http.StatusBadRequest, true},
		{"method", http.MethodGet, testSessionAPIToken, "", "", http.StatusMethodNotAllowed, true},
		{"unavailable", http.MethodPost, testSessionAPIToken, "", "", http.StatusServiceUnavailable, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestSessionAPIHandler(t, nil)
			calls := 0
			if tc.configured {
				h.SetConfigControl(nil, func() ReloadOutcome { calls++; return ReloadOutcome{Verdict: ReloadAccepted} })
			}
			req := httptest.NewRequestWithContext(t.Context(), tc.method, "/api/v1/config/reload"+tc.query, strings.NewReader(tc.body))
			if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}
			w := httptest.NewRecorder()
			h.HandleConfigReload(w, req)
			if w.Code != tc.status {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
			if (calls == 1) != (tc.status == http.StatusOK) {
				t.Fatalf("calls=%d", calls)
			}
		})
	}
}

func TestConfigControlRotatedCredential(t *testing.T) {
	h := newTestSessionAPIHandler(t, nil)
	h.SetConfigControl(func() ReloadOutcome { return ReloadOutcome{InstanceID: "daemon"} }, nil)
	rotated := "rotated-" + testSessionAPIToken
	h.SetAPIToken(rotated)
	for _, tc := range []struct {
		token  string
		status int
	}{{testSessionAPIToken, http.StatusUnauthorized}, {rotated, http.StatusOK}, {"", http.StatusUnauthorized}} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/config/status", nil)
		req.Header.Set("Authorization", "Bearer "+tc.token)
		w := httptest.NewRecorder()
		h.HandleConfigStatus(w, req)
		if w.Code != tc.status {
			t.Fatalf("status=%d want=%d", w.Code, tc.status)
		}
	}
	h.SetAPIToken("")
	w := httptest.NewRecorder()
	h.HandleConfigStatus(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/config/status", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("disabled=%d", w.Code)
	}
}

func TestConfigControlDuringUncertainActivation(t *testing.T) {
	for _, tc := range []struct {
		name, method, path, token string
		apiExempt, separate       bool
		status, calls             int
	}{
		{"status", http.MethodGet, "/api/v1/config/status", testSessionAPIToken, true, false, http.StatusOK, 1},
		{"reload", http.MethodPost, "/api/v1/config/reload", testSessionAPIToken, true, false, http.StatusOK, 1},
		{"missing token", http.MethodPost, "/api/v1/config/reload", "", true, false, http.StatusUnauthorized, 0},
		{"wrong token", http.MethodGet, "/api/v1/config/status", "wrong", true, false, http.StatusUnauthorized, 0},
		{"disabled exemption", http.MethodGet, "/api/v1/config/status", testSessionAPIToken, false, false, http.StatusServiceUnavailable, 0},
		{"separate listener", http.MethodPost, "/api/v1/config/reload", testSessionAPIToken, true, true, http.StatusServiceUnavailable, 0},
		{"ordinary traffic", http.MethodGet, "/fetch?url=https://api.vendor.example/", testSessionAPIToken, true, false, http.StatusServiceUnavailable, 0},
		{"destination path", http.MethodGet, "https://api.vendor.example/api/v1/config/status", testSessionAPIToken, true, false, http.StatusForbidden, 0},
		{"connect", http.MethodConnect, "https://api.vendor.example/api/v1/config/status", testSessionAPIToken, true, false, http.StatusServiceUnavailable, 0},
		{"encoded path", http.MethodGet, "/api/v1/config/%73tatus", testSessionAPIToken, true, false, http.StatusServiceUnavailable, 0},
		{"path suffix", http.MethodGet, "/api/v1/config/status/extra", testSessionAPIToken, true, false, http.StatusServiceUnavailable, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Internal = nil
			cfg.KillSwitch.APIToken = testSessionAPIToken
			cfg.KillSwitch.APIExempt = &tc.apiExempt
			if tc.separate {
				cfg.KillSwitch.APIListen = "127.0.0.1:0"
			}
			ks := killswitch.New(cfg)
			ks.SetSeparateAPIPort(tc.separate)
			ks.SetConductorApplyFailure(true, "activation uncertain")
			p, err := New(cfg, audit.NewNop(), nil, metrics.New(), WithKillSwitch(ks))
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			calls := 0
			callback := func() ReloadOutcome { calls++; return ReloadOutcome{Verdict: ReloadAccepted} }
			p.SessionAPI().SetConfigControl(callback, callback)
			req := httptest.NewRequestWithContext(t.Context(), tc.method, tc.path, nil)
			if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}
			w := httptest.NewRecorder()
			p.buildHandler(p.buildMux()).ServeHTTP(w, req)
			if w.Code != tc.status || calls != tc.calls {
				t.Fatalf("status=%d want=%d calls=%d want=%d body=%s", w.Code, tc.status, calls, tc.calls, w.Body.String())
			}
			if !ks.ConductorApplyFailure() {
				t.Fatal("config control cleared uncertainty")
			}
		})
	}
}

func TestConfigControlResponseLimit(t *testing.T) {
	encode := func(t *testing.T, out ReloadOutcome) []byte {
		t.Helper()
		var buf bytes.Buffer
		if err := json.NewEncoder(&buf).Encode(out); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	transaction := func(reason string) ReloadOutcome {
		return ReloadOutcome{
			InstanceID: "daemon", Generation: 3, Trigger: "api", Verdict: ReloadUncertain, Reason: reason,
			PendingRestart: true, RestartRequiredFields: []string{"metrics_listen"}, WatcherState: "watching",
		}
	}
	observed := func(reason string) *RuntimeStatus {
		return &RuntimeStatus{
			Mode: config.ModeBalanced, Listeners: []ListenerStatus{{Listen: "127.0.0.1:8000", State: "bound"}},
			UnavailableProfiles: []UnavailableProfile{{Profile: "reader", Reason: reason}},
		}
	}
	withRuntime := transaction("needs attention")
	withRuntime.Runtime = observed("")
	room := MaxAdminResponseBytes - len(encode(t, withRuntime))

	for _, tc := range []struct {
		name            string
		reason, padding string
		runtime         bool
		size            int // encoded size of the complete report, when exact
		keepsRuntime    bool
	}{
		{"ordinary", "needs attention", "license_unavailable", true, 0, true},
		{"exact fit", "needs attention", strings.Repeat("x", room), true, MaxAdminResponseBytes, true},
		{"newline over", "needs attention", strings.Repeat("x", room+1), true, MaxAdminResponseBytes + 1, false},
		{"escaping over", "needs attention", strings.Repeat("<", room/6+1), true, 0, false},
		{"no runtime", "needs attention", "", false, 0, false},
		{"oversized transaction", strings.Repeat("r", MaxAdminResponseBytes), "license_unavailable", true, 0, false},
		{"oversized transaction without runtime", strings.Repeat("r", MaxAdminResponseBytes), "", false, 0, false},
	} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			t.Run(tc.name+" "+method, func(t *testing.T) {
				source := transaction(tc.reason)
				bare := encode(t, source)
				if tc.runtime {
					source.Runtime = observed(tc.padding)
				}
				complete := encode(t, source)
				if tc.size != 0 && len(complete) != tc.size {
					t.Fatalf("fixture is %d bytes, want %d", len(complete), tc.size)
				}
				want := bare
				if tc.keepsRuntime {
					want = complete
				}
				calls := 0
				operation := func() ReloadOutcome { calls++; return source }
				h := newTestSessionAPIHandler(t, nil)
				handle := h.HandleConfigReload
				if method == http.MethodGet {
					h.SetConfigControl(operation, nil)
					handle = h.HandleConfigStatus
				} else {
					h.SetConfigControl(nil, operation)
				}
				req := httptest.NewRequestWithContext(t.Context(), method, "/api/v1/config/control", nil)
				req.Header.Set("Authorization", "Bearer "+testSessionAPIToken)
				w := httptest.NewRecorder()
				handle(w, req)
				if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" {
					t.Fatalf("status=%d headers=%v", w.Code, w.Header())
				}
				if !bytes.Equal(w.Body.Bytes(), want) {
					t.Errorf("response is %d bytes, want %d (runtime kept=%t)", w.Body.Len(), len(want), tc.keepsRuntime)
				}
				if calls != 1 {
					t.Errorf("operation ran %d times", calls)
				}
				if !bytes.Equal(encode(t, source), complete) {
					t.Error("publishing changed the source snapshot")
				}
			})
		}
	}
}
