// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/edition"
	"github.com/luckyPipewrench/pipelock/internal/envelope"
	"github.com/luckyPipewrench/pipelock/internal/killswitch"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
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

// A match that only warns lets the request through, and its log lines name the
// agent. The server still gets the request as the client sent it.
func TestAllowedRequestKeepsAgentNameSecretOutOfTheAuditLog(t *testing.T) {
	cfg := testScannerConfig()
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
		Name: "test warning", Regex: "fixture-warn-[0-9]+", Severity: config.SeverityHigh, Action: config.ActionWarn,
	})
	logger, logs, _ := identityAuditLogger(t)
	p, err := New(cfg, logger, scanner.MustNew(cfg), metrics.New())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	upstream := &url.URL{Scheme: "http", Host: "api.vendor.example"}
	rp := NewReverseProxy(upstream, p.ConfigPtr(), p.ScannerPtr(), logger, metrics.New(), killswitch.New(cfg), nil, nil)
	secret := "fixture-warn-" + "127"
	var got string
	rp.proxy.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		got = r.URL.RawQuery
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	})
	sent := "view=details&agent=" + secret + "&a=1"
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/content?"+sent, nil)
	if id := rp.resolveAgentIdentity(r, cfg, nil); id.Name != redactedAgentName {
		t.Fatalf("name = %q", id.Name)
	}
	w := httptest.NewRecorder()
	rp.ServeHTTP(w, r)
	if w.Code != http.StatusOK || got != sent {
		t.Fatalf("status = %d, server got query %q, want %q", w.Code, got, sent)
	}
	if strings.Contains(logs.String(), secret) {
		t.Fatalf("audit log:\n%s", logs.String())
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
	if got := withoutSecretName(r, id, active.Load(), nil); got.Name != redactedAgentName {
		t.Fatal("canceled inspection kept the name")
	}
	r = r.WithContext(t.Context())
	sc.Close()
	if got := withoutSecretName(r, id, active.Load(), nil); got.Name != redactedAgentName {
		t.Fatal("closed scanner kept the name")
	}
	active.Store(nil)
	if got := withoutSecretName(r, id, active.Load(), nil); got.Name != redactedAgentName {
		t.Fatal("missing scanner kept the name")
	}
	profileSc := scanner.MustNew(cfg)
	defer profileSc.Close()
	if got := withoutSecretName(r, id, nil, profileSc); got.Name != redactedAgentName {
		t.Fatal("missing base scanner beside profile scanner kept the name")
	}
}

func TestReverseProxyNilBaseScannerRedactsSecretBesideProfileScanner(t *testing.T) {
	baseCfg := reverseTestConfig()
	baseCfg.DLP.Patterns = []config.DLPPattern{
		{Name: "base-only", Regex: "base-only-secret-[0-9]+", Severity: config.SeverityHigh},
	}
	incFalse := false
	profileCfg := reverseTestConfig()
	profileCfg.DLP.IncludeDefaults = &incFalse
	profileCfg.DLP.Patterns = []config.DLPPattern{
		{Name: "profile-only", Regex: "profile-only-[0-9]+", Severity: config.SeverityHigh},
	}
	profileSc := scanner.MustNew(profileCfg)
	t.Cleanup(profileSc.Close)

	logger, logs, _ := identityAuditLogger(t)
	upstream := &url.URL{Scheme: "http", Host: "api.vendor.example"}
	var cfgPtr atomic.Pointer[config.Config]
	cfgPtr.Store(baseCfg)
	var scPtr atomic.Pointer[scanner.Scanner]
	scPtr.Store(nil)
	rp := NewReverseProxy(upstream, &cfgPtr, &scPtr, logger, metrics.New(), killswitch.New(baseCfg), nil, nil)
	var edPtr atomic.Pointer[editionSnapshot]
	edPtr.Store(&editionSnapshot{Edition: agentNameProfileEdition{
		resolved: &edition.ResolvedAgent{Config: profileCfg, Scanner: profileSc},
	}})
	rp.setEditionPtr(&edPtr)

	dir := t.TempDir()
	emitter, rec, _ := newCoverageEmitter(t, dir)
	t.Cleanup(func() { _ = rec.Close() })
	var rcptPtr atomic.Pointer[receipt.Emitter]
	rcptPtr.Store(emitter)
	rp.SetReceiptEmitter(&rcptPtr)

	secret := "base-only-secret-" + "999"
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/content", nil)
	r.Header.Set(AgentHeader, secret)
	w := httptest.NewRecorder()
	rp.ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", w.Code)
	}
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}
	got := findReceiptByLayer(t, extractReceiptsFromDir(t, dir), scannerLabelUnavailable)
	if got.ActionRecord.Actor != redactedAgentName {
		t.Fatalf("receipt actor = %q, want %q", got.ActionRecord.Actor, redactedAgentName)
	}
	if strings.Contains(logs.String(), secret) {
		t.Fatalf("audit log kept secret:\n%s", logs.String())
	}
}

func TestOrdinaryAgentNameSurvivesConcurrentReload(t *testing.T) {
	newCfg := func() *config.Config {
		cfg := reverseTestConfig()
		cfg.KillSwitch.APIToken = "reload-test-" + "tok-123456"
		cfg.SessionProfiling.Enabled = true
		cfg.AdaptiveEnforcement.Enabled = true
		cfg.Agents = map[string]config.AgentProfile{
			edition.ProfileDefault: {},
		}
		return cfg
	}
	cfg := newCfg()
	logger, _, _ := identityAuditLogger(t)
	p, err := New(cfg, logger, scanner.MustNew(cfg), metrics.New())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)

	upstream := &url.URL{Scheme: "http", Host: "api.vendor.example"}
	rp := NewReverseProxy(upstream, p.ConfigPtr(), p.ScannerPtr(), logger, metrics.New(), killswitch.New(cfg), nil, nil)
	p.BindReverseProxyIdentity(rp)
	rp.SetReloadLock(p.ReloadLock())

	var upstreamCalls atomic.Int64
	var badActor atomic.Value
	rp.proxy.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		upstreamCalls.Add(1)
		if got, _ := r.Context().Value(ctxKeyAgent).(string); got != "ordinary-worker" {
			badActor.Store(got)
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	})

	const requestCount = 60
	// Pre-build a few reload configs/scanners so reloads overlap the request
	// loop closely without spending the test budget compiling regexes under -race.
	const reloadCount = 8
	reloadCfgs := make([]*config.Config, reloadCount)
	reloadScs := make([]*scanner.Scanner, reloadCount)
	for i := range reloadCount {
		reloadCfgs[i] = newCfg()
		reloadScs[i] = scanner.MustNew(reloadCfgs[i])
	}
	start := make(chan struct{})
	var reloads atomic.Int64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		for i := range reloadCount {
			if p.Reload(reloadCfgs[i], reloadScs[i]) {
				reloads.Add(1)
			}
		}
	}()

	close(start)
	for range requestCount {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/adaptive/whoami", nil)
		r.Header.Set("Authorization", "Bearer reload-test-"+"tok-123456")
		r.Header.Set(AgentHeader, "ordinary-worker")
		w := httptest.NewRecorder()
		p.sessionAPI.HandleAdaptiveWhoami(w, r)
		if w.Code != http.StatusOK {
			wg.Wait()
			t.Fatalf("whoami status = %d", w.Code)
		}
		var body AdaptiveWhoami
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			wg.Wait()
			t.Fatalf("decode whoami: %v", err)
		}
		if body.Agent != "ordinary-worker" {
			wg.Wait()
			t.Fatalf("whoami agent = %q during reload, want ordinary-worker", body.Agent)
		}

		rr := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/content", nil)
		rr.Header.Set(AgentHeader, "ordinary-worker")
		rw := httptest.NewRecorder()
		rp.ServeHTTP(rw, rr)
		if rw.Code != http.StatusOK {
			wg.Wait()
			t.Fatalf("reverse status = %d", rw.Code)
		}
	}
	wg.Wait()
	if reloads.Load() != reloadCount {
		t.Fatalf("completed reloads = %d, want %d", reloads.Load(), reloadCount)
	}
	if upstreamCalls.Load() != requestCount {
		t.Fatalf("upstream calls = %d, want %d", upstreamCalls.Load(), requestCount)
	}
	if got, ok := badActor.Load().(string); ok {
		t.Fatalf("reverse envelope actor = %q during reload, want ordinary-worker", got)
	}
}
