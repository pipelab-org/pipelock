// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"

	"github.com/luckyPipewrench/pipelock/internal/authority"
	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
	contractruntime "github.com/luckyPipewrench/pipelock/internal/contract/runtime"
	"github.com/luckyPipewrench/pipelock/internal/contract/runtime/contractruntimetest"
	"github.com/luckyPipewrench/pipelock/internal/edition"
	"github.com/luckyPipewrench/pipelock/internal/envelope"
	"github.com/luckyPipewrench/pipelock/internal/killswitch"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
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
		"reserved name":        {header: "redacted", want: redactedAgentName},
		"reserved in a label":  {query: "-redacted-", want: redactedAgentName},
		"close to reserved":    {header: "redacted-2", want: "redacted-2"},
		"long name":            {header: strings.Repeat("a", 100), want: strings.Repeat("a", 64)},
		"name past the check":  {header: strings.Repeat("a", maxDeclaredAgentName+1), want: redactedAgentName},
		"header wins":          {header: "research", query: key, want: "research"},
		"ordinary query":       {query: "build.bot_7", want: "build.bot_7"},
		"no name":              {},
		"secret header":        {header: key, want: redactedAgentName},
		"warn-only secret":     {header: "fixture-warn-" + "127", want: redactedAgentName},
		"secret query":         {query: key, want: redactedAgentName},
		"secret inside a name": {header: "bot-" + key, want: redactedAgentName},
		// The logged name would end partway through the key.
		"secret completed by cleaning":   {header: "ghp " + strings.Repeat("a1B2c3D4e5F6", 3), want: redactedAgentName},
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
	resolved  *edition.ResolvedAgent
	onResolve func()
}

func (e agentNameProfileEdition) ResolveAgent(_ context.Context, r *http.Request) (*edition.ResolvedAgent, edition.AgentIdentity) {
	if e.onResolve != nil {
		e.onResolve()
	}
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
	reverse := &ReverseProxyHandler{scPtr: p.ScannerPtr(), editionPtr: &p.editionPtr}
	for _, name := range []string{"fixture-profile-" + "235", "ordinary-worker"} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		r.Header.Set(AgentHeader, name)
		want := name
		if name != "ordinary-worker" {
			want = redactedAgentName
		}
		resolved, forwardID := p.resolveAgentFromRequest(r)
		reverseID := reverse.resolveAgentIdentity(r, cfg, ed, p.ScannerPtr().Load())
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
	if id := rp.resolveAgentIdentity(r, cfg, nil, p.ScannerPtr().Load()); id.Name != redactedAgentName {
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
	liveSc := scanner.MustNew(cfg)
	defer liveSc.Close()
	if got := withoutSecretName(r, id, liveSc, profileSc); got.Name != id.Name {
		t.Fatalf("two live scanners changed the name to %q", got.Name)
	}
	profileSc.Close()
	if got := withoutSecretName(r, id, liveSc, profileSc); got.Name != redactedAgentName {
		t.Fatal("closed profile scanner beside a live base scanner kept the name")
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

// A reload that arrives while a request is being named must not swap or close the
// scanners that check the name: a secret would show, or an ordinary name would not.
func TestReverseAgentNameSurvivesAReload(t *testing.T) {
	lenient := reverseTestConfig()
	withPattern := func(regex string) *config.Config {
		cfg := reverseTestConfig()
		cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: "removed by the reload", Regex: regex, Severity: config.SeverityHigh})
		return cfg
	}
	open := func(cfg *config.Config) *scanner.Scanner {
		sc := scanner.MustNew(cfg)
		t.Cleanup(sc.Close)
		return sc
	}
	for name, want := range map[string]string{
		"ordinary-worker":          "ordinary-worker",
		"fixture-base-" + "127":    redactedAgentName,
		"fixture-profile-" + "127": redactedAgentName,
	} {
		t.Run(name, func(t *testing.T) {
			oldBase, oldProfile := open(withPattern("fixture-base-[0-9]+")), open(withPattern("fixture-profile-[0-9]+"))
			newBase, newProfile := open(lenient), open(lenient)
			var cfgPtr atomic.Pointer[config.Config]
			cfgPtr.Store(lenient)
			var base atomic.Pointer[scanner.Scanner]
			base.Store(oldBase)
			var current atomic.Pointer[editionSnapshot]
			reloadMu := new(sync.RWMutex)
			reloaded := make(chan struct{})
			current.Store(&editionSnapshot{Edition: agentNameProfileEdition{
				resolved: &edition.ResolvedAgent{Config: lenient, Scanner: oldProfile},
				onResolve: func() {
					if reloadMu.TryLock() {
						reloadMu.Unlock()
						t.Error("a reload can run while the agent is being named")
					}
					go func() {
						defer close(reloaded)
						reloadMu.Lock()
						base.Store(newBase)
						current.Store(&editionSnapshot{Edition: agentNameProfileEdition{resolved: &edition.ResolvedAgent{Config: lenient, Scanner: newProfile}}})
						reloadMu.Unlock()
						oldProfile.Close()
						oldBase.Close()
					}()
				},
			}})
			rp := &ReverseProxyHandler{cfgPtr: &cfgPtr, scPtr: &base, editionPtr: &current, reloadMu: reloadMu}
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			r.Header.Set(AgentHeader, name)
			snap := rp.snapshotRuntime(r)
			<-reloaded
			if snap.identity.Name != want {
				t.Fatalf("name = %q, want %q", snap.identity.Name, want)
			}
		})
	}
}

// The placeholder must not read like a name that a client chose.
func TestRedactedAgentNameIsReservedInSignedLabels(t *testing.T) {
	label := func(name string) string {
		got, err := envelope.FormatActor(name, envelope.ActorFormatSPIFFE, "vendor.example")
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if !strings.HasSuffix(label(redactedAgentName), "/"+reservedAgentName) {
		t.Fatalf("label = %q; update reservedAgentName", label(redactedAgentName))
	}
}

// warnedNameProxy only warns about names like fixture-warn-1, so nothing but policy
// refuses a request that carries one.
func warnedNameProxy(t *testing.T, cfgMod func(*config.Config)) (string, *Proxy, *auditLogBuffer, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	backend := newIPv4Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, "http://evil.example.com/v1/chat", http.StatusFound)
	}))
	t.Cleanup(backend.Close)
	logger, logs, _ := identityAuditLogger(t)
	addr, p, cleanup := setupForwardProxyWithLogger(t, logger, func(cfg *config.Config) {
		cfg.WebSocketProxy.Enabled = true
		cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
			Name: "test warning", Regex: "fixture-warn-[0-9]+", Severity: config.SeverityHigh, Action: config.ActionWarn,
		})
		if cfgMod != nil {
			cfgMod(cfg)
		}
	})
	t.Cleanup(cleanup)
	installForwardTestDialer(p, backend.Listener.Addr().String())
	return addr, p, logs, &hits
}

// Contract rules are selected by agent name. Hiding a name must not switch off the
// rules that refuse its requests.
func TestRedactedAgentNameKeepsItsContract(t *testing.T) {
	secret := "fixture-warn-" + "127"
	loader := func(t *testing.T) *contractruntime.Loader {
		return testContractLoaderFor(t, secret, contractruntime.ModeLive,
			contractruntimetest.HTTPEnforceRule("r-chat", "api.example.com", "/v1/chat", http.MethodGet))
	}
	check := func(t *testing.T, status int, reason string, logs *auditLogBuffer) {
		t.Helper()
		if status != http.StatusForbidden || !strings.HasPrefix(reason, "contract_") {
			t.Fatalf("status = %d, reason = %q; want the refusal of the agent's contract", status, reason)
		}
		if got := logs.String(); !strings.Contains(got, redactedAgentName) || strings.Contains(got, secret) {
			t.Fatalf("audit log:\n%s", got)
		}
	}
	const fetchPath = "/fetch?url="
	for name, tc := range map[string]struct {
		method, address string
		handler         func(*Proxy) http.HandlerFunc
		wantHits        int32
	}{
		"fetch":          {address: fetchPath + "http://evil.example.com/v1/chat", handler: func(p *Proxy) http.HandlerFunc { return p.handleFetch }},
		"fetch redirect": {address: fetchPath + "http://api.example.com/v1/chat", handler: func(p *Proxy) http.HandlerFunc { return p.handleFetch }, wantHits: 1},
		"forward":        {address: "http://evil.example.com/v1/chat", handler: func(p *Proxy) http.HandlerFunc { return p.handleForwardHTTP }},
		"connect":        {method: http.MethodConnect, address: "//evil.example.com:443", handler: func(p *Proxy) http.HandlerFunc { return p.handleConnect }},
		"websocket":      {address: "/ws?url=ws://evil.example.com/v1/chat", handler: func(p *Proxy) http.HandlerFunc { return p.handleWebSocket }},
		"reverse": {address: "/v1/chat", handler: func(p *Proxy) http.HandlerFunc {
			rp := NewReverseProxy(&url.URL{Scheme: "http", Host: "evil.example.com"}, p.ConfigPtr(), p.ScannerPtr(), p.logger, metrics.New(), nil, nil, nil)
			rp.SetContractLoader(&p.contractLoaderPtr)
			return rp.ServeHTTP
		}},
	} {
		t.Run(name, func(t *testing.T) {
			_, p, logs, hits := warnedNameProxy(t, nil)
			p.contractLoaderPtr.Store(loader(t))
			r := httptest.NewRequestWithContext(t.Context(), tc.method, tc.address, nil)
			r.Header.Set(AgentHeader, secret)
			w := httptest.NewRecorder()
			tc.handler(p)(w, r)
			check(t, w.Code, w.Header().Get(blockreason.HeaderReason), logs)
			if hits.Load() != tc.wantHits {
				t.Fatalf("server hits = %d, want %d", hits.Load(), tc.wantHits)
			}
		})
	}
	t.Run("intercepted request", func(t *testing.T) {
		addr, p, logs, _ := warnedNameProxy(t, interceptEverything)
		target := listenHold(t)
		t.Cleanup(func() { _ = target.Close() })
		// The contract arrives once the tunnel is open, so only the inner request can
		// be refused by it.
		status, reason := interceptedRequest(t, p, addr, target.Addr().String(), secret, "", func() { p.contractLoaderPtr.Store(loader(t)) })
		check(t, status, reason, logs)
	})
}

func interceptEverything(cfg *config.Config) {
	sniOff := false
	cfg.TLSInterception.Enabled = true
	cfg.TLSInterception.MaxResponseBytes = 1 << 20
	cfg.ForwardProxy.SNIVerification = &sniOff
}

// interceptedRequest sends one POST through an intercepted tunnel that names agent,
// and returns the status and block reason.
func interceptedRequest(t *testing.T, p *Proxy, proxyAddr, host, agent, body string, tunnelOpen func()) (int, string) {
	t.Helper()
	cache, pool, _, _, _, _ := testInterceptSetup(t)
	p.certCachePtr.Store(cache)
	conn := dialProxy(t, proxyAddr)
	t.Cleanup(func() { _ = conn.Close() })
	// A target that never answers would hang a request that gets past the proxy.
	_ = conn.SetDeadline(time.Now().Add(testwait.Deadline(5 * time.Second)))
	_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s: %s\r\n\r\n", host, host, AgentHeader, agent)
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d", resp.StatusCode)
	}
	if tunnelOpen != nil {
		tunnelOpen()
	}
	inner := tls.Client(conn, &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS13})
	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+host+"/v1/chat", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "text/plain")
	if err := r.Write(inner); err != nil {
		t.Fatal(err)
	}
	resp, err = http.ReadResponse(bufio.NewReader(inner), r)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode, resp.Header.Get(blockreason.HeaderReason)
}

// Authority grants name an agent too. A grant for the original name must still match.
func TestRedactedAgentNameKeepsItsAuthority(t *testing.T) {
	secret := "fixture-warn-" + "127"
	for transport, tc := range map[string]struct {
		method, address string
		handler         func(*Proxy) http.HandlerFunc
	}{
		TransportFetch:   {address: "/fetch?url=http://api.example.com/v1/chat", handler: func(p *Proxy) http.HandlerFunc { return p.handleFetch }},
		TransportForward: {address: "http://api.example.com/v1/chat", handler: func(p *Proxy) http.HandlerFunc { return p.handleForwardHTTP }},
		TransportConnect: {method: http.MethodConnect, address: "//api.example.com:443", handler: func(p *Proxy) http.HandlerFunc { return p.handleConnect }},
		// The grant is checked after the upgrade, which needs a real connection.
		TransportWS: {},
	} {
		t.Run(transport, func(t *testing.T) {
			_, p, logs, _ := warnedNameProxy(t, nil)
			actor := make(chan string, 1)
			p.authorityVerifier = proxyAuthorityVerifierFunc(func(_ context.Context, request authority.Request) authority.Result {
				actor <- request.Actor
				return authority.Result{Decision: authority.DecisionDeny, Reason: authority.ReasonActionMismatch}
			})
			header := http.Header{AgentHeader: {secret}, authority.HTTPHeader: {"grant"}}
			if transport == TransportWS {
				srv := newIPv4Server(t, http.HandlerFunc(p.handleWebSocket))
				defer srv.Close()
				conn, err := dialWSConnWithHeader(srv.Listener.Addr().String(), "api.example.com", header)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(testwait.Deadline(5 * time.Second)))
				if frame, err := io.ReadAll(conn); err != nil || !strings.Contains(string(frame), string(blockreason.AuthorityMismatch)) {
					t.Fatalf("close frame = %q, error %v", frame, err)
				}
			} else {
				r := httptest.NewRequestWithContext(t.Context(), tc.method, tc.address, nil)
				r.Header = header
				w := httptest.NewRecorder()
				tc.handler(p)(w, r)
				if got := w.Header().Get(blockreason.HeaderReason); got != string(blockreason.AuthorityMismatch) {
					t.Fatalf("status = %d, reason = %q", w.Code, got)
				}
			}
			select {
			case got := <-actor:
				if got != secret {
					t.Fatalf("the grant was checked for agent %q", got)
				}
			default:
				t.Fatal("the grant was not checked")
			}
			if got := logs.String(); !strings.Contains(got, redactedAgentName) || strings.Contains(got, secret) {
				t.Fatalf("audit log:\n%s", got)
			}
		})
	}
}

// Address allowlists are chosen by agent name too. The build without agent profiles
// keeps the one for _default, which a client can also declare.
func TestRedactedAgentNameKeepsItsAddressAllowlist(t *testing.T) {
	address := "0x" + strings.Repeat("1", 40)
	setup := func(t *testing.T) (string, *Proxy, *auditLogBuffer) {
		t.Helper()
		logger, logs, _ := identityAuditLogger(t)
		addr, p, cleanup := setupForwardProxyWithLogger(t, logger, func(cfg *config.Config) {
			interceptEverything(cfg)
			cfg.WebSocketProxy.Enabled = true
			cfg.AddressProtection.Enabled = true
			cfg.AddressProtection.AllowedAddresses = []string{"0x" + strings.Repeat("2", 40)}
			cfg.AddressProtection.UnknownAction = config.ActionBlock
			cfg.Agents = map[string]config.AgentProfile{edition.ProfileDefault: {AllowedAddresses: []string{address}}}
			cfg.RequestBodyScanning.Enabled = true
			cfg.RequestBodyScanning.Action = config.ActionBlock
			cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
				Name: "test warning", Regex: "^_default$", Severity: config.SeverityHigh, Action: config.ActionWarn,
			})
		})
		t.Cleanup(cleanup)
		return addr, p, logs
	}
	webSocket := func(messages ...string) func(*testing.T, string, *Proxy, string) bool {
		return func(t *testing.T, _ string, p *Proxy, agent string) bool {
			got := make(chan string, len(messages))
			backend := newIPv4Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				conn, _, _, err := ws.UpgradeHTTP(r, w)
				if err != nil {
					return
				}
				defer func() { _ = conn.Close() }()
				defer close(got)
				for range messages {
					msg, err := wsutil.ReadClientText(conn)
					if err != nil {
						return
					}
					got <- string(msg)
				}
			}))
			defer backend.Close()
			front := newIPv4Server(t, http.HandlerFunc(p.handleWebSocket))
			defer front.Close()
			conn, err := dialWSConnWithHeader(front.Listener.Addr().String(), backend.Listener.Addr().String(), http.Header{AgentHeader: {agent}})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			for _, msg := range messages {
				if err := wsutil.WriteClientText(conn, []byte(msg)); err != nil {
					t.Fatal(err)
				}
			}
			var received int
			for range got {
				received++
			}
			return received == len(messages)
		}
	}
	for name, allowed := range map[string]func(*testing.T, string, *Proxy, string) bool{
		"forward": func(t *testing.T, _ string, p *Proxy, agent string) bool {
			backend := newIPv4Server(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			defer backend.Close()
			installForwardTestDialer(p, backend.Listener.Addr().String())
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://api.example.com/v1/chat", strings.NewReader(address))
			r.Header.Set(AgentHeader, agent)
			r.Header.Set("Content-Type", "text/plain")
			w := httptest.NewRecorder()
			p.handleForwardHTTP(w, r)
			return w.Code == http.StatusOK
		},
		"intercepted request": func(t *testing.T, proxyAddr string, p *Proxy, agent string) bool {
			backend := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			defer backend.Close()
			// The proxy does not trust this server, so an allowed request ends in 502.
			status, _ := interceptedRequest(t, p, proxyAddr, backend.Listener.Addr().String(), agent, address, nil)
			return status == http.StatusBadGateway
		},
		"websocket message":     webSocket(address),
		"websocket split field": webSocket(`{"to":"`+address[:21]+`"}`, `{"to":"`+address[21:]+`"}`),
	} {
		t.Run(name, func(t *testing.T) {
			for agent, want := range map[string]bool{edition.ProfileDefault: true, "ordinary-worker": false} {
				addr, p, logs := setup(t)
				if got := allowed(t, addr, p, agent); got != want {
					t.Fatalf("agent %q: allowed = %t, want %t\n%s", agent, got, want, logs.String())
				}
				// A build with agent profiles recognizes _default and shows it.
				r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
				r.Header.Set(AgentHeader, agent)
				_, id := p.resolveAgentFromRequest(r)
				if want && id.Auth == envelope.ActorAuthSelfDeclared && (!strings.Contains(logs.String(), redactedAgentName) || strings.Contains(logs.String(), `"agent":"_default"`)) {
					t.Fatalf("audit log:\n%s", logs.String())
				}
			}
		})
	}
}
