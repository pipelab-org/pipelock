// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/edition"
	"github.com/luckyPipewrench/pipelock/internal/envelope"
	"github.com/luckyPipewrench/pipelock/internal/killswitch"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func TestSelfDeclaredAgentNameHoldsNoSecret(t *testing.T) {
	cfg := testScannerConfig()
	logger, _, _ := identityAuditLogger(t)
	p, err := New(cfg, logger, scanner.MustNew(cfg), metrics.New())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	key := "AKIA" + "IOSFODNN7" + "QWERTYZ"
	for name, tc := range map[string]struct{ header, query, want string }{
		"ordinary header":      {header: "crewai-research", want: "crewai-research"},
		"ordinary query":       {query: "build.bot_7", want: "build.bot_7"},
		"no name":              {},
		"secret header":        {header: key, want: redactedAgentName},
		"secret query":         {query: key, want: redactedAgentName},
		"secret inside a name": {header: "bot-" + key, want: redactedAgentName},
		// The logged name would end partway through the key.
		"secret cut by the length limit": {header: strings.Repeat("a", 55) + " " + key, want: redactedAgentName},
	} {
		t.Run(name, func(t *testing.T) {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/fetch?agent="+url.QueryEscape(tc.query), nil)
			if tc.header != "" {
				r.Header.Set(AgentHeader, tc.header)
			}
			_, id := p.resolveAgentFromRequest(r)
			if id.Name != tc.want || id.Auth != envelope.ActorAuthSelfDeclared {
				t.Fatalf("identity = %+v, want name %q", id, tc.want)
			}
			if got := r.Header.Get(AgentHeader); got != tc.header {
				t.Fatalf("header = %q; scanning must still see what was sent", got)
			}
		})
	}
	t.Run("operator name", func(t *testing.T) {
		r := httptest.NewRequestWithContext(edition.WithAgentOverride(t.Context(), key), http.MethodGet, "/", nil)
		if _, id := p.resolveAgentFromRequest(r); id.Name != key {
			t.Fatalf("a name from the configuration was changed to %q", id.Name)
		}
	})
}

// A refusal names the agent in several log lines. None may keep the secret.
func TestAgentNameSecretStaysOutOfTheAuditLog(t *testing.T) {
	key := "AKIA" + "IOSFODNN7" + "QWERTYZ"
	const target = "http://169.254.169.254/latest"
	for _, surface := range []string{TransportFetch, TransportForward, TransportConnect, TransportWS, TransportReverse} {
		t.Run(surface, func(t *testing.T) {
			cfg := testScannerConfig()
			cfg.ForwardProxy.Enabled = true
			cfg.WebSocketProxy.Enabled = true
			cfg.RequestBodyScanning.Enabled = true
			cfg.RequestBodyScanning.ScanHeaders = true
			cfg.RequestBodyScanning.Action = config.ActionBlock
			logger, logs, sink := identityAuditLogger(t)
			p, err := New(cfg, logger, scanner.MustNew(cfg), metrics.New())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(p.Close)
			method, address := http.MethodGet, target
			var handler http.Handler
			switch surface {
			case TransportFetch:
				address, handler = "/fetch?url="+url.QueryEscape(target), http.HandlerFunc(p.handleFetch)
			case TransportForward:
				handler = http.HandlerFunc(p.handleForwardHTTP)
			case TransportConnect:
				method, address, handler = http.MethodConnect, "//169.254.169.254:443", http.HandlerFunc(p.handleConnect)
			case TransportWS:
				address, handler = "/ws?url="+url.QueryEscape("ws://169.254.169.254/latest"), http.HandlerFunc(p.handleWebSocket)
			case TransportReverse:
				upstream, err := url.Parse("http://api.vendor.example")
				if err != nil {
					t.Fatal(err)
				}
				address, handler = "/content", NewReverseProxy(upstream, p.ConfigPtr(), p.ScannerPtr(), logger, metrics.New(), killswitch.New(cfg), nil, nil)
			}
			r := httptest.NewRequestWithContext(t.Context(), method, address, nil)
			r.Header.Set(AgentHeader, key)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want the request refused: %s", w.Code, w.Body.String())
			}
			if !strings.Contains(logs.String(), `"request_id"`) || len(sink.eventsSnapshot()) == 0 {
				t.Fatalf("the refusal was not logged:\n%s", logs.String())
			}
			if strings.Contains(logs.String(), key) || strings.Contains(fmt.Sprintf("%+v", sink.eventsSnapshot()), key) {
				t.Fatalf("the secret reached the audit log or its sinks:\n%s", logs.String())
			}
		})
	}
}
