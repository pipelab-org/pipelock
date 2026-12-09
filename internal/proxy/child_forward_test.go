// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/edition"
	"github.com/luckyPipewrench/pipelock/internal/envelope"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func newChildForwardTestProxy(t *testing.T, opts ...Option) *Proxy {
	t.Helper()
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.ForwardProxy.Enabled = true
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	p, err := New(cfg, audit.NewNop(), sc, metrics.New(), opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

// TestChildForwardHandlerAuthentication pins the helper's data-plane gate:
// only proxy-form requests are considered, and only the exact per-session
// credential, presented once, reaches the forward proxy.
func TestChildForwardHandlerAuthentication(t *testing.T) {
	const good = "Basic cGlwZWxvY2s6Zml4dHVyZQ==" // pipelock:fixture
	bound := newChildForwardTestProxy(t, WithChildForwardIdentity(
		edition.AgentIdentity{Name: "fixture", Profile: "fixture", Auth: envelope.ActorAuthBound}, nil))
	unbound := newChildForwardTestProxy(t)

	// The metadata floor refuses this destination, so a request that gets
	// past authentication is answered 403 by the scanner, not 407 or 404.
	const blocked = "http://169.254.169.254/latest"
	for _, tc := range []struct {
		name    string
		p       *Proxy
		gate    string
		method  string
		target  string
		headers []string
		want    int
	}{
		{"local route is not proxied", bound, good, http.MethodGet, "/health", []string{good}, http.StatusNotFound},
		{"missing credential", bound, good, http.MethodGet, blocked, nil, http.StatusProxyAuthRequired},
		{"wrong credential", bound, good, http.MethodGet, blocked, []string{"Basic d3Jvbmc6d3Jvbmc="}, http.StatusProxyAuthRequired},
		{"duplicate credential", bound, good, http.MethodGet, blocked, []string{good, good}, http.StatusProxyAuthRequired},
		{"CONNECT without credential", bound, good, http.MethodConnect, "169.254.169.254:443", nil, http.StatusProxyAuthRequired},
		{"empty configured credential", bound, "", http.MethodGet, blocked, []string{good}, http.StatusProxyAuthRequired},
		{"helper without bound identity", unbound, good, http.MethodGet, blocked, []string{good}, http.StatusProxyAuthRequired},
		{"valid credential reaches the scanner", bound, good, http.MethodGet, blocked, []string{good}, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), tc.method, tc.target, nil)
			if tc.method == http.MethodConnect {
				req.URL.Host = tc.target
				req.Host = tc.target
			}
			for _, h := range tc.headers {
				req.Header.Add("Proxy-Authorization", h)
			}
			rec := httptest.NewRecorder()
			tc.p.ChildForwardHandler(tc.gate).ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d (body %q)", rec.Code, tc.want, rec.Body.String())
			}
			if tc.want == http.StatusProxyAuthRequired && rec.Header().Get("Proxy-Authenticate") == "" {
				t.Fatal("407 without a Proxy-Authenticate challenge")
			}
		})
	}
}
