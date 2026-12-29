// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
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
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
		Name: "test warning", Regex: "fixture-warn-[0-9]+", Severity: config.SeverityHigh, Action: config.ActionWarn,
	})
	logger, _, _ := identityAuditLogger(t)
	p, err := New(cfg, logger, scanner.MustNew(cfg), metrics.New())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	key := "AKIA" + "IOSFODNN7" + "QWERTYZ"
	for name, tc := range map[string]struct{ header, query, want string }{
		"ordinary header":      {header: "crewai-research", want: "crewai-research"},
		"ordinary redacted":    {header: "redacted", want: "redacted"},
		"header wins":          {header: "research", query: key, want: "research"},
		"ordinary query":       {query: "build.bot_7", want: "build.bot_7"},
		"no name":              {},
		"secret header":        {header: key, want: redactedAgentName},
		"warn-only secret":     {header: "fixture-warn-" + "127", want: redactedAgentName},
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
			wantStatus := http.StatusForbidden
			if surface == TransportReverse {
				// The kill-switch refusal logs the actor on the reverse path.
				cfg.KillSwitch.Enabled = true
				wantStatus = http.StatusServiceUnavailable
			}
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
			if w.Code != wantStatus {
				t.Fatalf("status = %d, want refusal %d: %s", w.Code, wantStatus, w.Body.String())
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

type agentNameProfileEdition struct {
	edition.Edition
	resolved *edition.ResolvedAgent
}

func (e agentNameProfileEdition) ResolveAgent(_ context.Context, r *http.Request) (*edition.ResolvedAgent, edition.AgentIdentity) {
	return e.resolved, edition.ResolveAgentIdentity(r, nil, "", false)
}

func TestSelfDeclaredAgentNameUsesProfileDLP(t *testing.T) {
	cfg := testScannerConfig()
	profileCfg := testScannerConfig()
	profileCfg.DLP.Patterns = append(profileCfg.DLP.Patterns, config.DLPPattern{
		Name: "profile credential", Regex: "fixture-profile-[0-9]+", Severity: config.SeverityHigh,
	})
	profileScanner := scanner.MustNew(profileCfg)
	t.Cleanup(profileScanner.Close)
	logger, _, _ := identityAuditLogger(t)
	p, err := New(cfg, logger, scanner.MustNew(cfg), metrics.New())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	ed := agentNameProfileEdition{
		Edition:  p.editionPtr.Load().Edition,
		resolved: &edition.ResolvedAgent{Config: profileCfg, Scanner: profileScanner},
	}
	p.editionPtr.Store(&editionSnapshot{ed})
	reverse := &ReverseProxyHandler{scPtr: p.ScannerPtr()}
	for _, name := range []string{"fixture-profile-" + "235", "ordinary-worker"} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		r.Header.Set(AgentHeader, name)
		want := name
		if name != "ordinary-worker" {
			want = redactedAgentName
		}
		resolved, forwardID := p.resolveAgentFromRequest(r)
		reverseID := reverse.resolveAgentIdentity(r, cfg, ed)
		if resolved != ed.resolved || forwardID.Name != want || reverseID.Name != want {
			t.Fatalf("forward name=%q reverse name=%q want=%q; profile selection preserved=%t",
				forwardID.Name, reverseID.Name, want, resolved == ed.resolved)
		}
	}
}

func TestReverseSecretAgentHintStaysOutOfUpstreamRequest(t *testing.T) {
	cfg := testScannerConfig()
	cfg.RequestBodyScanning.Enabled = false
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
		Name: "test reverse warning", Regex: "fixture-warn-[0-9]+", Severity: config.SeverityHigh, Action: config.ActionWarn,
	})
	logger, _, _ := identityAuditLogger(t)
	p, err := New(cfg, logger, scanner.MustNew(cfg), metrics.New())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	upstream := &url.URL{Scheme: "http", Host: "api.vendor.example"}
	rp := NewReverseProxy(upstream, p.ConfigPtr(), p.ScannerPtr(), logger, metrics.New(), killswitch.New(cfg), nil, nil)
	key := "AKIA" + "IOSFODNN7" + "QWERTYZ"
	for _, tt := range []struct {
		name, header, query, wantHeader string
	}{
		{name: "secret header", header: key},
		{name: "secret query", query: "&agent=" + "fixture-warn-" + "127"},
		{name: "ordinary header", header: "redacted", wantHeader: "redacted"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			hit := false
			rp.proxy.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				hit = true
				if r.Header.Get(AgentHeader) != tt.wantHeader || r.URL.RawQuery != "view=details" {
					t.Error("upstream request did not preserve ordinary input and remove the secret identity hint")
				}
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
			})
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/content?view=details"+tt.query, nil)
			if tt.header != "" {
				r.Header.Set(AgentHeader, tt.header)
			}
			w := httptest.NewRecorder()
			rp.ServeHTTP(w, r)
			if w.Code != http.StatusOK || !hit {
				t.Fatalf("status=%d upstream hit=%t, want 200 and upstream reached", w.Code, hit)
			}
		})
	}
}

func TestSelfDeclaredAgentNameRedactsWhenInspectionIsUnavailable(t *testing.T) {
	cfg := testScannerConfig()
	sc := scanner.MustNew(cfg)
	defer sc.Close()
	var active atomic.Pointer[scanner.Scanner]
	active.Store(sc)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil)
	r.Header.Set(AgentHeader, "ordinary-worker")
	id := edition.ResolveAgentIdentity(r, nil, "", false)
	if got := withoutSecretName(r, id, &active, nil); got.Name != redactedAgentName {
		t.Fatal("canceled inspection kept the name")
	}
	r = r.WithContext(t.Context())
	sc.Close()
	if got := withoutSecretName(r, id, &active, nil); got.Name != redactedAgentName {
		t.Fatal("closed scanner kept the name")
	}
	active.Store(nil)
	if got := withoutSecretName(r, id, &active, nil); got.Name != redactedAgentName {
		t.Fatal("missing scanner kept the name")
	}
}
