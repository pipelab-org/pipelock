// Copyright 2026 Pipelab
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/edition"
	"github.com/luckyPipewrench/pipelock/internal/envelope"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

// refusalTestSecret stands in for a credential in a refused request.
var refusalTestSecret = "AKIA" + "IOSFODNN7" + "EXAMPLE"

func bufferLogger(t *testing.T) (*audit.Logger, *bytes.Buffer) {
	t.Helper()
	var buf bytes.Buffer
	logger, err := audit.NewWithStream(config.DefaultLogFormat, config.DefaultLogOutput, "", true, true, &buf)
	if err != nil {
		t.Fatal(err)
	}
	return logger, &buf
}

// requireLoggedRefusal checks that the ID a refused caller received leads to
// exactly one blocked line for the expected check.
func requireLoggedRefusal(t *testing.T, log *bytes.Buffer, resp *httptest.ResponseRecorder, wantScanner string) {
	t.Helper()
	id := resp.Header().Get(blockreason.HeaderRequestID)
	if resp.Code < http.StatusBadRequest || id == "" {
		t.Fatalf("status = %d, request ID = %q, want a refusal: %s", resp.Code, id, resp.Body.String())
	}
	// Most of these refusals come before any secret check, so nothing the
	// caller sent may reach the log.
	if strings.Contains(log.String(), refusalTestSecret) {
		t.Fatalf("the log holds a secret from the request:\n%s", log.String())
	}
	var found []string
	for line := range strings.Lines(log.String()) {
		var row map[string]any
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			t.Fatalf("line %q: %v", line, err)
		}
		if row["request_id"] == id && row["event"] == string(audit.EventBlocked) {
			found = append(found, row["scanner"].(string))
		}
	}
	if len(found) != 1 || found[0] != wantScanner {
		t.Fatalf("blocked lines for %s = %q, want one from %s\n%s", id, found, wantScanner, log.String())
	}
}

func TestReverseRefusalsAreLogged(t *testing.T) {
	quiet := func(cfg *config.Config) {
		cfg.CrossRequestDetection.Enabled = false
		cfg.RequestBodyScanning.ScanHeaders = false
	}
	for _, tc := range []struct {
		name, method, body string
		query, queryMarker string
		includeSecret      bool
		configure          func(*config.Config)
		prepare            func(*ReverseProxyHandler)
		want               string
	}{
		{name: "body too large", body: "0123456789", configure: func(cfg *config.Config) {
			cfg.RequestBodyScanning.Enabled = true
			cfg.RequestBodyScanning.MaxBodyBytes = 4
		}, want: scanner.ScannerDataBudget},
		{name: "scan memory in use", body: "0123456789", configure: func(cfg *config.Config) {
			cfg.RequestBodyScanning.Enabled = true
		}, prepare: func(rp *ReverseProxyHandler) {
			rp.requestScanBudget.inflightBytes.Store(1 << 50)
		}, want: reverseRequestScanInflightBudgetLabel},
		{name: "scanner unavailable", includeSecret: true, prepare: func(rp *ReverseProxyHandler) {
			rp.scPtr.Load().Close()
		}, want: scannerLabelUnavailable},
		{name: "unverified envelope", includeSecret: true, prepare: func(rp *ReverseProxyHandler) {
			cfg := rp.cfgPtr.Load().Clone()
			cfg.MediationEnvelope.VerifyInbound.Enabled = true
			rp.cfgPtr.Store(cfg)
		}, want: blockLayerMediationEnvelope},
		{name: "submit upstream URL", configure: func(cfg *config.Config) {
			cfg.ReverseProxy.Profile = config.ReverseProxyProfileSubmit
			cfg.ReverseProxy.AllowedPaths = []config.ReverseProxyPathRule{{Exact: "/x"}}
			cfg.FetchProxy.Monitoring.Blocklist = []string{"127.0.0.1"}
		}, want: scanner.ScannerBlocklist},
		{name: "submit nested destination", query: "next=https://review-nested-marker.blocked.example/", queryMarker: "review-nested-marker", configure: func(cfg *config.Config) {
			cfg.ReverseProxy.Profile = config.ReverseProxyProfileSubmit
			cfg.ReverseProxy.AllowedPaths = []config.ReverseProxyPathRule{{Exact: "/x"}}
			cfg.FetchProxy.Monitoring.Blocklist = []string{"*.blocked.example"}
		}, want: scanner.ScannerBlocklist},
		{name: "submit database URI", query: "next=postgres://192.0.2.200/db", queryMarker: "192.0.2.200", configure: func(cfg *config.Config) {
			cfg.ReverseProxy.Profile = config.ReverseProxyProfileSubmit
			cfg.ReverseProxy.AllowedPaths = []config.ReverseProxyPathRule{{Exact: "/x"}}
		}, want: scanner.ScannerSSRF},
		{name: "submit path", includeSecret: true, configure: func(cfg *config.Config) {
			cfg.ReverseProxy.Profile = config.ReverseProxyProfileSubmit
			cfg.ReverseProxy.AllowedMethods = []string{http.MethodPost}
		}, want: scannerLabelSubmitProfile},
		{name: "submit profile", includeSecret: true, method: "REVIEW-METHOD-MARKER", configure: func(cfg *config.Config) {
			cfg.ReverseProxy.Profile = config.ReverseProxyProfileSubmit
		}, want: scannerLabelSubmitProfile},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := reverseParityBaseConfig(t)
			quiet(cfg)
			if tc.configure != nil {
				tc.configure(cfg)
			}
			logger, log := bufferLogger(t)
			rp, _, upstream := newReverseParityHarnessWithLogger(t, cfg, logger, nil)
			if tc.prepare != nil {
				tc.prepare(rp)
			}
			method := tc.method
			if method == "" {
				method = http.MethodPost
			}
			target := "http://reverse.example/x"
			if tc.includeSecret {
				target += "/" + refusalTestSecret + "?k=" + refusalTestSecret
			}
			if tc.query != "" {
				target += "?" + tc.query
			}
			req := httptest.NewRequestWithContext(t.Context(), method, target, strings.NewReader(tc.body))
			req.RemoteAddr = "192.0.2.10:5555"
			req.Header.Set(edition.AgentHeader, "review-agent-marker")
			resp := httptest.NewRecorder()
			rp.ServeHTTP(resp, req)
			requireLoggedRefusal(t, log, resp, tc.want)
			requireNoCallerLabel(t, log, "review-agent-marker")
			if want := `"url":"http://` + upstream.Host; !strings.Contains(log.String(), want) {
				t.Fatalf("the refusal does not name the upstream %s:\n%s", want, log.String())
			}
			if tc.queryMarker != "" {
				if resp.Code != http.StatusForbidden || !strings.Contains(resp.Body.String(), tc.queryMarker) {
					t.Fatal("submit URL refusal changed the response")
				}
				if strings.Contains(log.String(), tc.queryMarker) {
					t.Fatal("submit URL refusal logged caller query data")
				}
			}
			if tc.name == "submit profile" {
				if resp.Code != http.StatusMethodNotAllowed || !strings.Contains(resp.Body.String(), method) {
					t.Fatal("submit profile method refusal changed its response")
				}
				if strings.Contains(log.String(), method) {
					t.Fatal("submit profile refusal logged the caller's method")
				}
			}
		})
	}
}

// Approval is not available for a proxied request, so a decision to ask is a
// refusal and has to be recorded as one.
func TestReverseTaintAskIsLogged(t *testing.T) {
	cfg := reverseParityBaseConfig(t)
	cfg.CrossRequestDetection.Enabled = false
	cfg.Taint.Policy = config.ModeStrict
	cfg.SessionProfiling.Enabled = true
	cfg.SessionProfiling.MaxSessions = 1000
	cfg.SessionProfiling.DomainBurst = 100
	logger, log := bufferLogger(t)
	rp, p, _ := newReverseParityHarnessWithLogger(t, cfg, logger, nil)
	const client = "192.0.2.11"
	rec := p.SessionMgrPtr().Load().GetOrCreate(responseTaintSessionKey(cfg, "", client, ""))
	rec.ObserveRisk(session.RiskObservation{
		Source: session.TaintSourceRef{URL: "https://hostile.vendor.example/", Kind: "http_response", Level: session.TaintExternalUntrusted},
	})
	resp := reverseParityRequest(t, rp, http.MethodPost, "http://reverse.example/publish", client+":5555", []byte("x=1"))
	requireLoggedRefusal(t, log, resp, scanner.AuditTaintPolicy)
}

func TestForwardEarlyTaintRefusalIsLogged(t *testing.T) {
	cfg := reverseParityBaseConfig(t)
	cfg.ForwardProxy.Enabled = true
	cfg.SessionProfiling.Enabled = true
	cfg.Taint.Policy = config.ModeStrict
	logger, log := bufferLogger(t)
	p, err := New(cfg, logger, scanner.MustNew(cfg), metrics.New())
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://api.vendor.example/private-path?q=private-query", strings.NewReader("x=1"))
	req.Header.Set(edition.AgentHeader, "review-agent-marker")
	clientIP, _ := requestMeta(req)
	rec := p.SessionMgrPtr().Load().GetOrCreate(ceeSessionKey(cfg, "", clientIP, ""))
	observeHTTPResponseTaint(rec, cfg, "http://api.vendor.example/source", "text/plain", "forward_response", false)
	resp := httptest.NewRecorder()
	p.buildHandler(http.NewServeMux()).ServeHTTP(resp, req)
	requireLoggedRefusal(t, log, resp, scanner.AuditTaintPolicy)
	requireNoCallerLabel(t, log, "review-agent-marker")
	requireNoCallerLabel(t, log, "private-")
	if !strings.Contains(log.String(), `"url":"http://api.vendor.example/[redacted]"`) {
		t.Fatalf("the refusal does not name its destination:\n%s", log.String())
	}
}

// A missing scanner or an unverified envelope refuses the request before the
// handler looks at its target.
func TestEarlyRefusalIsLoggedOnEveryRoute(t *testing.T) {
	for _, tc := range []struct{ name, method, target string }{
		{"fetch", http.MethodGet, "/fetch?url=https://api.vendor.example/" + refusalTestSecret},
		{"forward", http.MethodGet, "http://api.vendor.example/" + refusalTestSecret + "?k=" + refusalTestSecret},
		{"connect", http.MethodConnect, "api.vendor.example:443"},
		{"websocket", http.MethodGet, "/ws?url=wss://api.vendor.example/" + refusalTestSecret},
	} {
		for _, want := range []string{scannerLabelUnavailable, blockLayerMediationEnvelope} {
			t.Run(tc.name+"/"+want, func(t *testing.T) {
				cfg := reverseParityBaseConfig(t)
				cfg.ForwardProxy.Enabled = true
				cfg.WebSocketProxy.Enabled = true
				if want == blockLayerMediationEnvelope {
					pub, _, err := ed25519.GenerateKey(rand.Reader)
					if err != nil {
						t.Fatal(err)
					}
					cfg.MediationEnvelope.VerifyInbound.Enabled = true
					cfg.MediationEnvelope.VerifyInbound.TrustList = []config.MediationEnvelopeTrustedKey{{KeyID: "test", PublicKey: hex.EncodeToString(pub)}}
					cfg.MediationEnvelope.VerifyInbound.ReplayCache.Window = "2m"
					cfg.MediationEnvelope.VerifyInbound.ReplayCache.MaxEntries = 16
				}
				logger, log := bufferLogger(t)
				sc := scanner.MustNew(cfg)
				p, err := New(cfg, logger, sc, metrics.New())
				if err != nil {
					t.Fatal(err)
				}
				defer p.Close()
				if want == scannerLabelUnavailable {
					sc.Close()
				}
				mux := http.NewServeMux()
				mux.HandleFunc("/fetch", p.handleFetch)
				mux.HandleFunc("/ws", p.handleWebSocket)
				req := httptest.NewRequestWithContext(t.Context(), tc.method, tc.target, http.NoBody)
				req.Header.Set(edition.AgentHeader, "review-agent-marker")
				resp := httptest.NewRecorder()
				p.buildHandler(mux).ServeHTTP(resp, req)
				requireLoggedRefusal(t, log, resp, want)
				if strings.Contains(log.String(), "review-agent-marker") {
					t.Fatal("early refusal logged the unverified caller label")
				}
			})
		}
	}
}

func TestSessionProfilingRefusalsAreLogged(t *testing.T) {
	for _, tc := range []struct{ name, method, target string }{
		{"fetch", http.MethodGet, "/fetch?url=https://api.vendor.example/"},
		{"forward", http.MethodGet, "http://api.vendor.example/"},
		{"connect", http.MethodConnect, "api.vendor.example:443"},
		{"websocket", http.MethodGet, "/ws?url=wss://api.vendor.example/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := reverseParityBaseConfig(t)
			cfg.ForwardProxy.Enabled = true
			cfg.WebSocketProxy.Enabled = true
			cfg.SessionProfiling.Enabled = true
			cfg.SessionProfiling.DomainBurst = 1
			cfg.SessionProfiling.AnomalyAction = config.ActionBlock
			logger, log := bufferLogger(t)
			p, err := New(cfg, logger, scanner.MustNew(cfg), metrics.New())
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()

			req := httptest.NewRequestWithContext(t.Context(), tc.method, tc.target, http.NoBody)
			req.Header.Set(edition.AgentHeader, "review-agent-marker")
			clientIP, _ := requestMeta(req)
			p.SessionMgrPtr().Load().RecordIPDomain(clientIP, "previous.example", &cfg.SessionProfiling)
			mux := http.NewServeMux()
			mux.HandleFunc("/fetch", p.handleFetch)
			mux.HandleFunc("/ws", p.handleWebSocket)
			resp := httptest.NewRecorder()
			p.buildHandler(mux).ServeHTTP(resp, req)
			if resp.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403: %s", resp.Code, resp.Body.String())
			}
			requireLoggedRefusal(t, log, resp, scanner.AuditSessionAnomaly)
			requireNoCallerLabel(t, log, "review-agent-marker")
		})
	}
}

// requireNoCallerLabel checks the refused line only. A session warning logged
// before it names the agent whose activity it describes.
func requireNoCallerLabel(t *testing.T, log *bytes.Buffer, label string) {
	t.Helper()
	for line := range strings.Lines(log.String()) {
		if strings.Contains(line, `"event":"`+string(audit.EventBlocked)+`"`) && strings.Contains(line, label) {
			t.Fatalf("the refused line holds the unchecked caller label: %s", line)
		}
	}
}

// A WebSocket over the limit is refused before its headers are checked for
// secrets, so its caller label stays out of the log.
func TestConnectionLimitRefusalsAreLogged(t *testing.T) {
	for _, tc := range []struct {
		name, method, target, want string
		sem                        *tunnelSemaphore
	}{
		{"connect", http.MethodConnect, "api.vendor.example:443", scanner.AuditTunnelCapacity, getTunnelSemaphore()},
		{"websocket", http.MethodGet, "/ws?url=wss://api.vendor.example/", scanner.ScannerRateLimit, getWSSemaphore(128)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := reverseParityBaseConfig(t)
			cfg.ForwardProxy.Enabled = true
			cfg.WebSocketProxy.Enabled = true
			logger, log := bufferLogger(t)
			p, err := New(cfg, logger, scanner.MustNew(cfg), metrics.New())
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			for tc.sem.TryAcquire() {
				defer tc.sem.Release()
			}
			mux := http.NewServeMux()
			mux.HandleFunc("/ws", p.handleWebSocket)
			req := httptest.NewRequestWithContext(t.Context(), tc.method, tc.target, http.NoBody)
			req.Header.Set(edition.AgentHeader, "review-agent-marker")
			resp := httptest.NewRecorder()
			p.buildHandler(mux).ServeHTTP(resp, req)
			requireLoggedRefusal(t, log, resp, tc.want)
			requireNoCallerLabel(t, log, "review-agent-marker")
		})
	}
}

// Forward task denials already log through writeTaskDenialResponse, so
// writeTaskDenial must not write a second blocked line for the same request.
func TestForwardTaskDenialLogsOnce(t *testing.T) {
	const actor = "bound-worker"
	logger, log := bufferLogger(t)
	_, p, stop := setupForwardProxyWithLogger(t, logger, func(cfg *config.Config) {
		cfg.SessionProfiling.Enabled = true
		cfg.RequestBodyScanning.Enabled = false
		cfg.KillSwitch.APIToken = "test-operator"
		cfg.Agents = map[string]config.AgentProfile{actor: {}}
	})
	t.Cleanup(stop)

	req := httptest.NewRequestWithContext(edition.WithAgentOverride(t.Context(), actor), http.MethodPost, "http://peer.vendor.example/update", strings.NewReader("ready"))
	_, id := p.resolveAgentFromRequest(req)
	clientIP, _ := requestMeta(req)
	cfg := p.cfgPtr.Load()
	rec := p.sessionMgrPtr.Load().GetOrCreate(responseTaintSessionKey(cfg, id.Name, clientIP, id.Auth))
	observeHTTPResponseFindings(rec, cfg, "http://status.vendor.example/source", "text/plain", "forward_response", []session.HostileFindingKind{session.FindingInspectionIncomplete})

	resp := httptest.NewRecorder()
	p.handleForwardHTTP(resp, req)
	if resp.Code != http.StatusForbidden || !strings.Contains(resp.Body.String(), "task_approval_unavailable") {
		t.Fatalf("status = %d body = %q, want 403 task_approval_unavailable", resp.Code, resp.Body.String())
	}
	requireLoggedRefusal(t, log, resp, scanner.AuditTaintPolicy)
}

// Exports can select one agent, so an early refusal keeps a name the operator
// configured and drops one the caller made up.
func TestEarlyRefusalNamesOnlyConfiguredAgents(t *testing.T) {
	const profile = "configured-agent"
	for _, tc := range []struct {
		name, header string
		bound        bool
		want         any
	}{
		{name: "bound", bound: true, want: profile},
		{name: "made up", header: "review-agent-marker"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := reverseParityBaseConfig(t)
			cfg.ForwardProxy.Enabled = true
			cfg.A2AScanning.Enabled = true
			cfg.A2AScanning.Action = config.ActionBlock
			cfg.FetchProxy.Monitoring.Blocklist = []string{"blocked.example"}
			cfg.Agents = map[string]config.AgentProfile{profile: {}}
			logger, log := bufferLogger(t)
			p, err := New(cfg, logger, scanner.MustNew(cfg), metrics.New())
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			ctx := t.Context()
			if tc.bound {
				ctx = edition.WithAgentOverride(ctx, profile)
			}
			req := httptest.NewRequestWithContext(ctx, http.MethodPost, "http://api.vendor.example/message:send", strings.NewReader("{}"))
			req.Header.Set("Content-Type", "application/a2a+json")
			req.Header.Set("A2A-Extensions", "https://blocked.example/v1")
			if tc.header != "" {
				req.Header.Set(edition.AgentHeader, tc.header)
			}
			resp := httptest.NewRecorder()
			p.buildHandler(http.NewServeMux()).ServeHTTP(resp, req)
			requireLoggedRefusal(t, log, resp, scanner.AuditA2AHeader)
			for line := range strings.Lines(log.String()) {
				var row map[string]any
				if err := json.Unmarshal([]byte(line), &row); err != nil {
					t.Fatal(err)
				}
				if row["event"] == string(audit.EventBlocked) && (row["agent"] != tc.want || (row["agent_auth"] == nil) != (tc.want == nil)) {
					t.Fatalf("agent = %v, grade = %v, want %v", row["agent"], row["agent_auth"], tc.want)
				}
			}
		})
	}
}

func TestEarlyRefusalAgentGrades(t *testing.T) {
	for auth, want := range map[envelope.ActorAuth]bool{
		envelope.ActorAuthBound:         true,
		envelope.ActorAuthMatched:       true,
		envelope.ActorAuthConfigDefault: true,
		envelope.ActorAuthSelfDeclared:  false,
		envelope.ActorAuthUnknown:       false,
		"":                              false,
	} {
		t.Run(string(auth), func(t *testing.T) {
			logger, log := bufferLogger(t)
			ctx := withAgentProvenance(t.Context(), auth, edition.Attribution{})
			logEarlyRefusal(ctx, logger, earlyRefusal{
				layer: scanner.AuditA2AHeader, reason: "fixed reason",
				clientIP: "192.0.2.10", requestID: "req-1", agent: "review-agent",
			})
			if got := strings.Contains(log.String(), "review-agent"); got != want {
				t.Fatalf("agent logged = %t, want %t: %s", got, want, log.String())
			}
		})
	}
}

// The correlation tag is vetted before a handler can use it, so an export of an
// early refusal carries it like any other decision.
func TestEarlyRefusalExportsCorrelationTag(t *testing.T) {
	for _, tc := range []struct{ name, tag, want string }{
		{"clean", "case-0042", "case-0042"},
		{"holds a key", corrTestAWSKey(), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := reverseParityBaseConfig(t)
			withCorrelationHeader(cfg)
			cfg.ForwardProxy.Enabled = true
			cfg.A2AScanning.Enabled = true
			cfg.A2AScanning.Action = config.ActionBlock
			cfg.FetchProxy.Monitoring.Blocklist = []string{"blocked.example"}
			logger, sink := newCorrelationAuditLogger(t)
			p, err := New(cfg, logger, scanner.MustNew(cfg), metrics.New())
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://api.vendor.example/message:send", strings.NewReader("{}"))
			req.Header.Set("Content-Type", "application/a2a+json")
			req.Header.Set("A2A-Extensions", "https://blocked.example/v1")
			req.Header.Set(corrTestHeader, tc.tag)
			resp := httptest.NewRecorder()
			p.buildHandler(http.NewServeMux()).ServeHTTP(resp, req)
			event := waitForEvent(t, sink, string(audit.EventBlocked))
			got, _ := event.Fields["correlation_id"].(string)
			if resp.Code != http.StatusForbidden || got != tc.want {
				t.Fatalf("status = %d, correlation tag = %q, want 403 and %q", resp.Code, got, tc.want)
			}
		})
	}
}

// Every early refusal line keeps what an export selects or joins on, whichever
// route and check produced it.
func TestEarlyRefusalsKeepAgentAndTagOnEveryRoute(t *testing.T) {
	const profile = "configured-agent"
	burst := func(cfg *config.Config) {
		cfg.SessionProfiling.Enabled = true
		cfg.SessionProfiling.DomainBurst = 1
		cfg.SessionProfiling.AnomalyAction = config.ActionBlock
	}
	for _, tc := range []struct {
		name, method, target, scanner string
		configure                     func(*config.Config)
		hold                          *tunnelSemaphore
		closeScanner                  bool
	}{
		{name: "fetch session", method: http.MethodGet, target: "/fetch?url=https://api.vendor.example/", scanner: scanner.AuditSessionAnomaly, configure: burst},
		{name: "forward session", method: http.MethodGet, target: "http://api.vendor.example/", scanner: scanner.AuditSessionAnomaly, configure: burst},
		{name: "connect session", method: http.MethodConnect, target: "api.vendor.example:443", scanner: scanner.AuditSessionAnomaly, configure: burst},
		{name: "websocket session", method: http.MethodGet, target: "/ws?url=wss://api.vendor.example/", scanner: scanner.AuditSessionAnomaly, configure: burst},
		{name: "connect limit", method: http.MethodConnect, target: "api.vendor.example:443", scanner: scanner.AuditTunnelCapacity, hold: getTunnelSemaphore()},
		{name: "websocket limit", method: http.MethodGet, target: "/ws?url=wss://api.vendor.example/", scanner: scanner.ScannerRateLimit, hold: getWSSemaphore(128)},
		// Without a scanner the tag cannot be vetted, so only the name is kept.
		{name: "fetch no scanner", method: http.MethodGet, target: "/fetch?url=https://api.vendor.example/", scanner: scannerLabelUnavailable, closeScanner: true},
		{name: "forward no scanner", method: http.MethodGet, target: "http://api.vendor.example/", scanner: scannerLabelUnavailable, closeScanner: true},
		{name: "connect no scanner", method: http.MethodConnect, target: "api.vendor.example:443", scanner: scannerLabelUnavailable, closeScanner: true},
		{name: "websocket no scanner", method: http.MethodGet, target: "/ws?url=wss://api.vendor.example/", scanner: scannerLabelUnavailable, closeScanner: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := reverseParityBaseConfig(t)
			withCorrelationHeader(cfg)
			cfg.ForwardProxy.Enabled = true
			cfg.WebSocketProxy.Enabled = true
			ctx := t.Context()
			if tc.closeScanner {
				// A profile can have its own scanner, so name the agent by default.
				cfg.DefaultAgentIdentity, cfg.BindDefaultAgentIdentity = profile, true
			} else {
				cfg.Agents = map[string]config.AgentProfile{profile: {}}
				ctx = edition.WithAgentOverride(ctx, profile)
			}
			if tc.configure != nil {
				tc.configure(cfg)
			}
			logger, sink := newCorrelationAuditLogger(t)
			sc := scanner.MustNew(cfg)
			p, err := New(cfg, logger, sc, metrics.New())
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			req := httptest.NewRequestWithContext(ctx, tc.method, tc.target, http.NoBody)
			req.Header.Set(corrTestHeader, corrTestTag)
			if manager := p.SessionMgrPtr().Load(); manager != nil {
				clientIP, _ := requestMeta(req)
				manager.RecordIPDomain(clientIP, "previous.example", &cfg.SessionProfiling)
				manager.GetOrCreate(sessionKeyFor(cfg, profile, clientIP, envelope.ActorAuthBound)).RecordRequest("previous.example", &cfg.SessionProfiling)
			}
			if tc.hold != nil {
				for tc.hold.TryAcquire() {
					defer tc.hold.Release()
				}
			}
			if tc.closeScanner {
				sc.Close()
			}
			mux := http.NewServeMux()
			mux.HandleFunc("/fetch", p.handleFetch)
			mux.HandleFunc("/ws", p.handleWebSocket)
			resp := httptest.NewRecorder()
			p.buildHandler(mux).ServeHTTP(resp, req)
			requireRefusalFields(t, sink, resp.Code, tc.scanner, profile, !tc.closeScanner)
		})
	}
}

func requireRefusalFields(t *testing.T, sink *reverseEmitSink, status int, wantScanner, wantAgent string, wantTag bool) {
	t.Helper()
	if status < http.StatusBadRequest {
		t.Fatalf("status = %d, want a refusal", status)
	}
	event := waitForEvent(t, sink, string(audit.EventBlocked))
	tag, _ := event.Fields["correlation_id"].(string)
	if event.Fields["scanner"] != wantScanner || event.Fields["agent"] != wantAgent || (tag == corrTestTag) != wantTag {
		t.Fatalf("scanner = %v, agent = %v, tag = %q, want %s, %s, tag kept: %t", event.Fields["scanner"], event.Fields["agent"], tag, wantScanner, wantAgent, wantTag)
	}
}

func TestReverseEarlyRefusalsKeepAgentAndTag(t *testing.T) {
	const profile = "configured-agent"
	for _, tc := range []struct {
		name, scanner string
		configure     func(*config.Config)
		closeScanner  bool
	}{
		{name: "too large", scanner: scanner.ScannerDataBudget, configure: func(cfg *config.Config) {
			cfg.RequestBodyScanning.Enabled = true
			cfg.RequestBodyScanning.MaxBodyBytes = 4
		}},
		{name: "submit", scanner: scannerLabelSubmitProfile, configure: func(cfg *config.Config) {
			cfg.ReverseProxy.Profile = config.ReverseProxyProfileSubmit
		}},
		{name: "no scanner", scanner: scannerLabelUnavailable, configure: func(*config.Config) {}, closeScanner: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := reverseParityBaseConfig(t)
			withCorrelationHeader(cfg)
			cfg.CrossRequestDetection.Enabled = false
			tc.configure(cfg)
			logger, sink := newCorrelationAuditLogger(t)
			rp, _, _ := newReverseParityHarnessWithLogger(t, cfg, logger, nil)
			if tc.closeScanner {
				rp.scPtr.Load().Close()
			}
			ctx := withAgentProvenance(context.WithValue(t.Context(), ctxKeyAgent, profile), envelope.ActorAuthBound, edition.Attribution{})
			req := httptest.NewRequestWithContext(ctx, http.MethodPost, "http://reverse.example/x", strings.NewReader("0123456789"))
			req.RemoteAddr = "192.0.2.10:5555"
			req.Header.Set(corrTestHeader, corrTestTag)
			resp := httptest.NewRecorder()
			rp.ServeHTTP(resp, req)
			requireRefusalFields(t, sink, resp.Code, tc.scanner, profile, !tc.closeScanner)
		})
	}
}

// An intercepted request is refused when the live cross-request policy is gone.
func TestInterceptMissingCrossRequestPolicyIsLogged(t *testing.T) {
	cfg := testScannerConfig()
	cfg.DNS.HostOverrides = map[string][]string{"api.vendor.example": {"93.184.216.34"}}
	cfg.CrossRequestDetection.Enabled = true
	cfg.CrossRequestDetection.EntropyBudget.Enabled = true
	logger, logs, _ := identityAuditLogger(t)
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	p, err := New(cfg, logger, sc, metrics.New())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	p.ceeAdmissionLocked = func() { p.cfgPtr.Store(nil) }
	h := newInterceptHandler(&InterceptContext{TargetHost: "api.vendor.example", TargetPort: "443", Config: cfg, Scanner: sc, Logger: logger, Metrics: p.metrics, ClientIP: "192.0.2.1", RequestID: "stale-policy", Proxy: p}, roundTripperFunc(func(*http.Request) (*http.Response, error) {
		t.Error("the refused request was sent")
		return nil, http.ErrAbortHandler
	}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://api.vendor.example/content", nil))
	p.cfgPtr.Store(cfg)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "live cross-request policy unavailable") {
		t.Fatalf("status=%d body=%q", w.Code, w.Body.String())
	}
	requireOneBlockedLine(t, logs.String(), scanner.AuditScannerUnavailable)
	if !strings.Contains(logs.String(), `"request_id":"stale-policy"`) {
		t.Fatalf("no request ID: %s", logs.String())
	}
}

func TestInterceptResponseReceiptUsesInterceptLogger(t *testing.T) {
	cfg := testScannerConfig()
	cfg.FlightRecorder.RequireReceipts = true
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	p, err := New(cfg, audit.NewNop(), sc, metrics.New())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	logger, logs, _ := identityAuditLogger(t)
	ic := &InterceptContext{
		TargetHost: "api.vendor.example", TargetPort: "443",
		Config: cfg, Scanner: sc, Logger: logger, Metrics: p.metrics,
		ClientIP: "192.0.2.1", RequestID: "ic-receipt", Proxy: p,
	}
	w := httptest.NewRecorder()
	blocked := interceptConfirmResponseOrBlock(ic, w, receipt.EmitOpts{
		ActionID: receipt.NewActionID(), Verdict: config.ActionAllow,
		Transport: "intercept", Method: http.MethodGet,
		Target: "https://api.vendor.example/data", RequestID: ic.RequestID,
	}, t.Context())
	if !blocked || w.Code != http.StatusForbidden {
		t.Fatalf("blocked=%t status=%d", blocked, w.Code)
	}
	entry := requireOneBlockedLine(t, logs.String(), scanner.AuditResponseReceiptFailed)
	if entry["request_id"] != ic.RequestID || entry["client_ip"] != ic.ClientIP {
		t.Fatalf("blocked entry = %+v", entry)
	}
}

// A server that ends its response early gets the same blocked line on each route.
func TestTruncatedResponseIsFindable(t *testing.T) {
	for _, surface := range []string{TransportForward, "intercept"} {
		t.Run(surface, func(t *testing.T) {
			cfg := testScannerConfig()
			cfg.DNS.HostOverrides = map[string][]string{"api.vendor.example": {"93.184.216.34"}}
			cfg.ForwardProxy.Enabled = true
			cfg.ResponseScanning.Enabled = true
			logger, logs, _ := identityAuditLogger(t)
			sc := scanner.MustNew(cfg)
			t.Cleanup(sc.Close)
			p, err := New(cfg, logger, sc, metrics.New())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(p.Close)
			rt := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				body := io.MultiReader(strings.NewReader("partial"), iotest.ErrReader(io.ErrUnexpectedEOF))
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/plain"}}, ContentLength: 500, Body: io.NopCloser(body), Request: r}, nil
			})
			w := httptest.NewRecorder()
			if surface == TransportForward {
				p.client = &http.Client{Transport: rt}
				p.handleForwardHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://api.vendor.example/content", nil))
			} else {
				h := newInterceptHandler(&InterceptContext{TargetHost: "api.vendor.example", TargetPort: "443", Config: cfg, Scanner: sc, Logger: logger, Metrics: p.metrics, ClientIP: "192.0.2.1", RequestID: "req-42", Proxy: p}, rt)
				h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://api.vendor.example/content", nil))
			}
			if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "response read error") {
				t.Fatalf("status=%d body=%q", w.Code, w.Body.String())
			}
			entry := requireOneBlockedLine(t, logs.String(), scanner.AuditResponseScanError)
			if id := w.Header().Get(blockreason.HeaderRequestID); id == "" || entry["request_id"] != id || entry["client_ip"] != "192.0.2.1" {
				t.Fatalf("blocked entry = %v, want request ID %q", entry, id)
			}
		})
	}
}
