// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

const slackTransportHandshakeURL = "https://slack.com/api/apps.connections.open"

func TestSlackAuthTestTaintBootstrap(t *testing.T) {
	const authPath = "/api/auth.test"
	for _, level := range []session.TaintLevel{session.TaintExternalUntrusted, session.TaintExternalHostile} {
		t.Run(level.String(), func(t *testing.T) {
			p, _, rec, _, ic := newTaintInterceptFixture(t, func(cfg *config.Config) {
				cfg.RequestBodyScanning.Enabled = false
				cfg.Taint.Enabled = true
				cfg.Taint.Policy = config.ModeStrict
				cfg.Taint.FailSafeClassification = true
			})
			ic.TargetHost = "slack.com"
			ic.TargetPort = "443"
			receipts := newReceiptProxyHelperWithMetrics(t, p.metrics)
			receipts.emitSessionOpen(t)
			p.receiptEmitterPtr.Store(receipts.emitter)
			taintTransportExposure(t, rec, p.CurrentConfig(), level)

			var upstreamCalls atomic.Int32
			handler := newInterceptHandler(ic, roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				upstreamCalls.Add(1)
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": {"application/json; charset=utf-8"}},
					Body:       io.NopCloser(strings.NewReader(`{"ok":true,"team_id":"T0123456789"}`)),
					Request:    r,
				}, nil
			}))
			var unknownBodies atomic.Int32
			server := httptest.NewUnstartedServer(shapeRecorder(handler, &unknownBodies))
			server.EnableHTTP2 = true
			server.StartTLS()
			t.Cleanup(server.Close)

			for _, tc := range []struct {
				name                string
				path                string
				body                string
				wantStatus          int
				wantCalls           int32
				differentCredential bool
				reload              bool
				unknownLength       bool
			}{
				{name: "unconfirmed workspace", path: authPath + "?team_id=T0123456789", wantStatus: http.StatusForbidden},
				{name: "identity check", path: authPath, wantStatus: http.StatusOK, wantCalls: 1},
				{name: "confirmed workspace", path: authPath + "?team_id=T0123456789", wantStatus: http.StatusOK, wantCalls: 1},
				{name: "confirmed workspace after reload over HTTP2", path: authPath + "?team_id=T0123456789", reload: true, unknownLength: true, wantStatus: http.StatusOK, wantCalls: 1},
				{name: "confirmed workspace with body", path: authPath + "?team_id=T0123456789", unknownLength: true, body: "fixture", wantStatus: http.StatusForbidden},
				{name: "different credential", path: authPath + "?team_id=T0123456789", differentCredential: true, wantStatus: http.StatusForbidden},
				{name: "other workspace", path: authPath + "?team_id=T0987654321", wantStatus: http.StatusForbidden},
				{name: "query", path: authPath + "?example=1", wantStatus: http.StatusForbidden},
				{name: "body", path: authPath, body: "example=1", wantStatus: http.StatusForbidden},
				{name: "message publish", path: "/api/chat.postMessage", wantStatus: http.StatusForbidden},
			} {
				t.Run(tc.name, func(t *testing.T) {
					req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+tc.path, strings.NewReader(tc.body))
					if err != nil {
						t.Fatal(err)
					}
					if tc.reload {
						cfg := p.CurrentConfig().Clone()
						if !p.Reload(cfg, scanner.MustNew(cfg)) {
							t.Fatal("fixture config reload failed")
						}
					}
					if tc.unknownLength {
						req.ContentLength = -1
						req.Body = io.NopCloser(strings.NewReader(tc.body))
					}
					req.Host = "slack.com:443"
					req.Header.Set("Authorization", "Bearer fixture-only")
					if tc.differentCredential {
						req.Header.Set("Authorization", "Bearer other-fixture")
					}
					beforeShape := unknownBodies.Load()
					before := upstreamCalls.Load()
					resp, err := server.Client().Do(req)
					if err != nil {
						t.Fatal(err)
					}
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
					if tc.unknownLength && (resp.ProtoMajor != 2 || unknownBodies.Load() != beforeShape+1) {
						t.Fatalf("expected HTTP/2, got %s", resp.Proto)
					}
					calls := upstreamCalls.Load() - before
					if resp.StatusCode != tc.wantStatus || calls != tc.wantCalls {
						t.Fatalf("status=%d upstream calls=%d, want %d/%d", resp.StatusCode, calls, tc.wantStatus, tc.wantCalls)
					}
				})
			}
			// The signed authority reference uses the complete mediated URI.
			assertVerifiedTransportReceipt(t, receipts, "https://slack.com:443")
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://slack.com/api/auth.test?team_id=T0123456789", nil)
			req.Header.Set("Authorization", "Bearer fixture-only")
			ic.Recorder = rec
			initInterceptTaint(ic, req)
			if ic.taint.ActionRef != "transport:post:"+req.URL.String() {
				t.Fatalf("unexpected action reference %q", ic.taint.ActionRef)
			}
			rec.Reset(false)
			if ic.confirmedSlackQuery(req) {
				t.Fatal("reset retained workspace proof")
			}
		})
	}
}

// A successful identity response can be delivered without being inspected, and
// delivery alone cannot confer trust. Inspection that completes does, with or
// without wording rules.
func TestSlackStartupProofRequiresAssessment(t *testing.T) {
	off := false
	for _, tc := range []struct {
		name      string
		configure func(*config.Config)
		response  string
		wantProof bool
	}{
		{"eligible control", nil, "", true},
		{"scanning disabled", func(c *config.Config) { c.ResponseScanning.Enabled = false }, "", true},
		{"wording disabled", func(c *config.Config) { c.PromptInjectionDetection = &config.PromptInjectionDetection{Enabled: &off} }, "", true},
		{"domain exempt", func(c *config.Config) { c.ResponseScanning.ExemptDomains = []string{"slack.com"} }, "", false},
		{"audit only", func(c *config.Config) { c.Enforce = &off }, "", false},
		{"api error", nil, `{"ok":false,"team_id":"T123"}`, false},
		{"duplicate team", nil, `{"ok":true,"team_id":"T123","team_id":"T123"}`, false},
		{"case folded key", nil, `{"OK":true,"team_id":"T123"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, rec, _, ic := newTaintInterceptFixture(t, func(c *config.Config) {
				c.Taint.Enabled = true
				if tc.configure != nil {
					tc.configure(c)
				}
			})
			// The normal fixture builds its scanner before applying per-test config.
			ic.Scanner = scanner.MustNew(ic.Config)
			t.Cleanup(ic.Scanner.Close)
			ic.TargetHost = "slack.com"
			ic.TargetPort = "443"
			ic.Recorder = rec
			response := tc.response
			if response == "" {
				response = `{"ok":true,"team_id":"T123"}`
			}
			handler := newInterceptHandler(ic, roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json; charset=utf-8"}}, Body: io.NopCloser(strings.NewReader(response)), Request: r}, nil
			}))
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://slack.com/api/auth.test", nil)
			req.Header.Set("Authorization", "Bearer fixture-only")
			result := httptest.NewRecorder()
			handler.ServeHTTP(result, req)
			if result.Code != http.StatusOK {
				t.Fatalf("startup status %d", result.Code)
			}
			rec.mu.Lock()
			proof := rec.slackIdentity
			rec.mu.Unlock()
			if (proof != nil) != tc.wantProof {
				t.Fatalf("workspace identity recorded=%t, want %t", proof != nil, tc.wantProof)
			}
		})
	}
}

func TestSlackStartupResetGeneration(t *testing.T) {
	_, _, rec, _, ic := newTaintInterceptFixture(t, func(c *config.Config) {
		c.Taint.Enabled = true
	})
	ic.Recorder = rec
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://slack.com/api/auth.test", nil)
	req.Header.Set("Authorization", "Bearer fixture-only")
	resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}}
	body := []byte(`{"ok":true,"team_id":"T123"}`)

	ic.slackStartup = ic.beginSlackIdentityStartup(req)
	if ic.slackStartup.state != rec {
		t.Fatal("startup did not capture the session")
	}
	rec.Reset(false)
	ic.rememberSlackIdentity(req, resp, body)
	rec.mu.Lock()
	stale := rec.slackIdentity
	rec.mu.Unlock()
	if stale != nil {
		t.Fatal("response from an earlier session generation was recorded")
	}

	ic.slackStartup = ic.beginSlackIdentityStartup(req)
	ic.rememberSlackIdentity(req, resp, body)
	rec.mu.Lock()
	fresh := rec.slackIdentity
	rec.mu.Unlock()
	if fresh == nil {
		t.Fatal("startup in the current generation did not establish proof")
	}
}

func taintTransportExposure(t *testing.T, rec session.Recorder, cfg *config.Config, level session.TaintLevel) {
	t.Helper()
	switch level {
	case session.TaintExternalUntrusted:
		observeHTTPResponseTaint(rec, cfg, "https://untrusted.vendor.example/page", "text/plain", "forward_response", false)
	case session.TaintExternalHostile:
		// Incomplete inspection still raises the session to hostile; a content
		// finding such as DLP alone does not under the balanced profile.
		observeHTTPResponseFindings(rec, cfg, "https://untrusted.vendor.example/page", "text/plain", "forward_response", []session.HostileFindingKind{session.FindingInspectionIncomplete})
	default:
		t.Fatalf("unexpected taint level %s", level)
	}
}

func assertVerifiedTransportReceipt(t *testing.T, receipts *receiptProxyHelper, wantTarget string) {
	t.Helper()
	chain := receipts.findReceipts(t)
	if len(chain) == 0 {
		t.Fatal("expected at least one signed receipt")
	}
	res := receipt.VerifyChain(chain, receipts.pubHex)
	if !res.Valid {
		t.Fatalf("receipt.VerifyChain failed: %s (broken at seq %d)", res.Error, res.BrokenAtSeq)
	}
	for _, r := range chain {
		if r.ActionRecord.TaintDecisionReason == session.TaintSafeTransportHandshakeReason &&
			r.ActionRecord.TaintDecision == session.PolicyAllow.String() &&
			r.ActionRecord.Verdict == config.ActionAllow &&
			r.ActionRecord.Target == wantTarget {
			return
		}
	}
	for i, r := range chain {
		t.Logf("receipt[%d]: target=%q decision=%q reason=%q verdict=%q",
			i, r.ActionRecord.Target, r.ActionRecord.TaintDecision, r.ActionRecord.TaintDecisionReason, r.ActionRecord.Verdict)
	}
	t.Fatalf("no signed receipt found with taint_decision=allow reason=%s target=%s (got %d receipts)",
		session.TaintSafeTransportHandshakeReason, wantTarget, len(chain))
}

func TestForwardTaintTransportHandshake(t *testing.T) {
	for _, route := range []struct {
		name string
		url  string
	}{
		{name: "apps_connections_open", url: slackTransportHandshakeURL},
		{name: "auth_test", url: "https://slack.com/api/auth.test"},
	} {
		for _, level := range []session.TaintLevel{session.TaintExternalUntrusted, session.TaintExternalHostile} {
			t.Run("allowed_"+route.name+"_"+level.String(), func(t *testing.T) {
				p, _, rec, _, _ := newTaintInterceptFixture(t, func(cfg *config.Config) {
					cfg.ForwardProxy.Enabled = true
					cfg.Taint.Enabled = true
					cfg.Taint.Policy = config.ModeStrict
					cfg.Taint.FailSafeClassification = true
					cfg.Taint.ProtectedPaths = append(cfg.Taint.ProtectedPaths, "*/api/*")
					cfg.Taint.ElevatedPaths = append(cfg.Taint.ElevatedPaths, "*apps.connections.open*", "*auth.test*")
					cfg.DNS.HostOverrides = map[string][]string{"slack.com": {"127.0.0.1"}}
					cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8"}
				})
				receipts := newReceiptProxyHelperWithMetrics(t, p.metrics)
				receipts.emitSessionOpen(t)
				p.receiptEmitterPtr.Store(receipts.emitter)

				var upstreamCalls atomic.Int32
				p.client = &http.Client{Transport: forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
					upstreamCalls.Add(1)
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": {"application/json"}},
						Body:       io.NopCloser(strings.NewReader(`{"ok":true,"url":"wss://wss-primary.slack.com/link/?ticket=1"}`)),
						Request:    r,
					}, nil
				})}

				taintTransportExposure(t, rec, p.CurrentConfig(), level)

				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, route.url, http.NoBody)
				req.RemoteAddr = net.JoinHostPort(testLoopbackIP, "43210")
				w := httptest.NewRecorder()
				p.handleForwardHTTP(w, req)

				if w.Code != http.StatusOK || upstreamCalls.Load() != 1 {
					t.Fatalf("forward handshake status=%d calls=%d body=%s", w.Code, upstreamCalls.Load(), w.Body.String())
				}
				assertVerifiedTransportReceipt(t, receipts, "https://slack.com")
			})
		}
	}

	negatives := []struct {
		name     string
		target   string
		buildReq func(r *http.Request)
	}{
		{
			name:   "chat_postMessage",
			target: "https://slack.com/api/chat.postMessage",
		},
		{
			name:   "non_empty_query",
			target: "https://slack.com/api/apps.connections.open?x=1",
		},
		{
			name:   "auth_test_with_team_id_query",
			target: "https://slack.com/api/auth.test?team_id=T123",
		},
		{
			name:   "one_byte_body",
			target: slackTransportHandshakeURL,
			buildReq: func(r *http.Request) {
				r.Body = io.NopCloser(strings.NewReader("x"))
				r.ContentLength = 1
			},
		},
		{
			name:   "empty_json_object_body",
			target: slackTransportHandshakeURL,
			buildReq: func(r *http.Request) {
				r.Body = io.NopCloser(strings.NewReader("{}"))
				r.ContentLength = 2
			},
		},
		{
			name:   "chunked_encoding",
			target: slackTransportHandshakeURL,
			buildReq: func(r *http.Request) {
				r.Body = io.NopCloser(strings.NewReader(""))
				r.ContentLength = -1
				r.TransferEncoding = []string{"chunked"}
			},
		},
		{
			name:   "declared_trailers",
			target: slackTransportHandshakeURL,
			buildReq: func(r *http.Request) {
				r.Trailer = http.Header{"X-Exfil": nil}
			},
		},
		{
			name:   "http_scheme",
			target: "http://slack.com/api/apps.connections.open",
		},
		{
			name:   "other_host",
			target: "https://api.vendor.example/api/apps.connections.open",
		},
	}

	for _, tc := range negatives {
		t.Run("blocked_"+tc.name, func(t *testing.T) {
			p, _, rec, _, _ := newTaintInterceptFixture(t, func(cfg *config.Config) {
				cfg.ForwardProxy.Enabled = true
				cfg.Taint.Enabled = true
				// Strict keeps the untrusted-exposure publish hold this test exercises.
				cfg.Taint.Policy = config.ModeStrict
				cfg.DNS.HostOverrides = map[string][]string{
					"slack.com":          {"127.0.0.1"},
					"api.vendor.example": {"127.0.0.1"},
				}
				cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8"}
			})
			var upstreamCalls atomic.Int32
			p.client = &http.Client{Transport: forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
				upstreamCalls.Add(1)
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": {"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
					Request:    r,
				}, nil
			})}
			taintTransportExposure(t, rec, p.CurrentConfig(), session.TaintExternalUntrusted)

			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, tc.target, http.NoBody)
			req.RemoteAddr = net.JoinHostPort(testLoopbackIP, "43210")
			if tc.buildReq != nil {
				tc.buildReq(req)
			}
			w := httptest.NewRecorder()
			p.handleForwardHTTP(w, req)

			if w.Code != http.StatusForbidden || upstreamCalls.Load() != 0 {
				t.Fatalf("%s: status=%d calls=%d body=%s, want 403/0", tc.name, w.Code, upstreamCalls.Load(), w.Body.String())
			}
		})
	}
}

func TestInterceptTaintTransportHandshake(t *testing.T) {
	newSlackIntercept := func(t *testing.T, targetHost, targetPort string, configure func(*config.Config)) (*Proxy, http.Handler, *SessionState, *atomic.Int32, *receiptProxyHelper) {
		t.Helper()
		p, _, rec, _, ic := newTaintInterceptFixture(t, func(cfg *config.Config) {
			cfg.Taint.Enabled = true
			cfg.Taint.Policy = config.ModeStrict
			cfg.Taint.FailSafeClassification = true
			cfg.Taint.ProtectedPaths = append(cfg.Taint.ProtectedPaths, "*/api/*")
			cfg.Taint.ElevatedPaths = append(cfg.Taint.ElevatedPaths, "*apps.connections.open*")
			if configure != nil {
				configure(cfg)
			}
		})
		receipts := newReceiptProxyHelperWithMetrics(t, p.metrics)
		receipts.emitSessionOpen(t)
		p.receiptEmitterPtr.Store(receipts.emitter)

		ic.TargetHost = targetHost
		ic.TargetPort = targetPort
		var upstreamCalls atomic.Int32
		handler := newInterceptHandler(ic, roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			upstreamCalls.Add(1)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
				Request:    r,
			}, nil
		}))
		return p, handler, rec, &upstreamCalls, receipts
	}

	for _, level := range []session.TaintLevel{session.TaintExternalUntrusted, session.TaintExternalHostile} {
		t.Run("allowed_"+level.String(), func(t *testing.T) {
			p, handler, rec, upstreamCalls, receipts := newSlackIntercept(t, "slack.com", "443", nil)
			taintTransportExposure(t, rec, p.CurrentConfig(), level)

			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://slack.com:443/api/apps.connections.open", http.NoBody)
			req.Host = "slack.com:443"
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)

			if w.Code != http.StatusOK || upstreamCalls.Load() != 1 {
				t.Fatalf("intercept handshake status=%d calls=%d body=%s", w.Code, upstreamCalls.Load(), w.Body.String())
			}
			assertVerifiedTransportReceipt(t, receipts, "https://slack.com:443")
		})
	}

	negatives := []struct {
		name       string
		targetHost string
		targetPort string
		level      session.TaintLevel
		path       string
		buildReq   func(r *http.Request)
	}{
		{
			name:       "chat_postMessage",
			targetHost: "slack.com",
			path:       "/api/chat.postMessage",
		},
		{
			name:       "non_empty_query",
			targetHost: "slack.com",
			path:       "/api/apps.connections.open?x=1",
		},
		{
			name:       "one_byte_body",
			targetHost: "slack.com",
			path:       "/api/apps.connections.open",
			buildReq: func(r *http.Request) {
				r.Body = io.NopCloser(strings.NewReader("x"))
				r.ContentLength = 1
			},
		},
		{
			name:       "empty_json_object_body",
			targetHost: "slack.com",
			path:       "/api/apps.connections.open",
			buildReq: func(r *http.Request) {
				r.Body = io.NopCloser(strings.NewReader("{}"))
				r.ContentLength = 2
			},
		},
		{
			name:       "chunked_encoding",
			targetHost: "slack.com",
			path:       "/api/apps.connections.open",
			buildReq: func(r *http.Request) {
				r.Body = io.NopCloser(strings.NewReader(""))
				r.ContentLength = -1
				r.TransferEncoding = []string{"chunked"}
			},
		},
		{
			name:       "declared_trailers",
			targetHost: "slack.com",
			path:       "/api/apps.connections.open",
			buildReq: func(r *http.Request) {
				r.Trailer = http.Header{"X-Exfil": nil}
			},
		},
		{
			name:       "other_host",
			targetHost: "api.vendor.example",
			path:       "/api/apps.connections.open",
		},
		{
			name:       "non_default_port_8443_hostile",
			targetHost: "slack.com",
			targetPort: "8443",
			level:      session.TaintExternalHostile,
			path:       "/api/apps.connections.open",
		},
	}

	for _, tc := range negatives {
		t.Run("blocked_"+tc.name, func(t *testing.T) {
			port := tc.targetPort
			if port == "" {
				port = "443"
			}
			level := tc.level
			if level == 0 {
				level = session.TaintExternalUntrusted
			}
			p, handler, rec, upstreamCalls, _ := newSlackIntercept(t, tc.targetHost, port, nil)
			taintTransportExposure(t, rec, p.CurrentConfig(), level)

			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+tc.targetHost+":"+port+tc.path, http.NoBody)
			req.Host = tc.targetHost + ":" + port
			if tc.buildReq != nil {
				tc.buildReq(req)
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)

			if w.Code != http.StatusForbidden || upstreamCalls.Load() != 0 {
				t.Fatalf("%s: status=%d calls=%d body=%s, want 403/0", tc.name, w.Code, upstreamCalls.Load(), w.Body.String())
			}
		})
	}
}

func TestSettleUnknownLengthBody_TransportHandshakePOST(t *testing.T) {
	newH2Post := func(rawURL string, body io.ReadCloser) *http.Request {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, rawURL, body)
		r.ProtoMajor = 2
		r.ContentLength = -1
		r.Body = body
		return r
	}

	t.Run("handshake_empty_settles", func(t *testing.T) {
		r := newH2Post(slackTransportHandshakeURL, io.NopCloser(strings.NewReader("")))
		got := settleUnknownLengthBody(r, time.Second)
		if got == r || requestHasBody(got) || got.Body != http.NoBody || got.ContentLength != 0 {
			t.Fatalf("expected handshake POST to settle to bodyless, got hasBody=%v len=%d", requestHasBody(got), got.ContentLength)
		}
	})

	t.Run("handshake_non_empty_keeps_body", func(t *testing.T) {
		r := newH2Post(slackTransportHandshakeURL, io.NopCloser(strings.NewReader("{}")))
		got := settleUnknownLengthBody(r, time.Second)
		if !requestHasBody(got) {
			t.Fatal("expected non-empty handshake POST to keep body")
		}
		data, err := io.ReadAll(got.Body)
		if err != nil || string(data) != "{}" {
			t.Fatalf("replayed body=%q err=%v, want {}", data, err)
		}
	})

	t.Run("non_handshake_post_not_peeked", func(t *testing.T) {
		for name, rawURL := range map[string]string{
			"chat_postMessage": "https://slack.com/api/chat.postMessage",
			"query_present":    "https://slack.com/api/apps.connections.open?x=1",
			"userinfo":         "https://alice@slack.com/api/apps.connections.open",
			"http_scheme":      "http://slack.com/api/apps.connections.open",
			"other_host":       "https://api.vendor.example/api/apps.connections.open",
			"non_default_port": "https://slack.com:8443/api/apps.connections.open",
		} {
			body := &countingEOFReader{}
			r := newH2Post(rawURL, io.NopCloser(body))
			if got := settleUnknownLengthBody(r, time.Second); got != r {
				t.Errorf("%s: request was rewritten", name)
			}
			if body.reads.Load() != 0 {
				t.Errorf("%s: non-handshake POST body was peeked (%d reads)", name, body.reads.Load())
			}
		}
	})
}

func TestInterceptTaintTransportHandshakeHTTP2UnknownLength(t *testing.T) {
	for _, level := range []session.TaintLevel{session.TaintExternalUntrusted, session.TaintExternalHostile} {
		t.Run(level.String(), func(t *testing.T) {
			p, _, rec, _, ic := newTaintInterceptFixture(t, func(cfg *config.Config) {
				cfg.Taint.Enabled = true
				cfg.Taint.Policy = config.ModeStrict
				cfg.Taint.FailSafeClassification = true
				cfg.RequestBodyScanning.Enabled = false
			})
			ic.TargetHost = "slack.com"
			ic.TargetPort = "443"
			receipts := newReceiptProxyHelperWithMetrics(t, p.metrics)
			receipts.emitSessionOpen(t)
			p.receiptEmitterPtr.Store(receipts.emitter)
			taintTransportExposure(t, rec, p.CurrentConfig(), level)

			var upstreamCalls atomic.Int32
			handler := newInterceptHandler(ic, roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				upstreamCalls.Add(1)
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": {"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
					Request:    r,
				}, nil
			}))

			var sawShape atomic.Int32
			delayedArrived := make(chan struct{})
			var delayedOnce sync.Once
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-Test-Delayed-Data") == "1" {
					delayedOnce.Do(func() { close(delayedArrived) })
				}
				shapeRecorder(handler, &sawShape).ServeHTTP(w, r)
			}))
			srv.EnableHTTP2 = true
			srv.StartTLS()
			t.Cleanup(srv.Close)

			client := srv.Client()
			client.Transport.(*http.Transport).ForceAttemptHTTP2 = true

			// 1. Unknown-length empty DATA settles and is allowed.
			emptyReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/api/apps.connections.open", io.NopCloser(strings.NewReader("")))
			if err != nil {
				t.Fatal(err)
			}
			emptyReq.ContentLength = -1
			emptyReq.Host = "slack.com:443"
			resp, err := client.Do(emptyReq)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.ProtoMajor != 2 || resp.StatusCode != http.StatusOK || upstreamCalls.Load() != 1 {
				t.Fatalf("empty h2 handshake proto=%d status=%d calls=%d, want 2/200/1", resp.ProtoMajor, resp.StatusCode, upstreamCalls.Load())
			}

			// 2. Delayed non-empty DATA stays blocked (403) with no upstream call.
			pr, pw := io.Pipe()
			go func() {
				defer func() { _ = pw.Close() }()
				timer := time.NewTimer(5 * time.Second)
				defer timer.Stop()
				select {
				case <-delayedArrived:
					_, _ = io.WriteString(pw, "{}")
				case <-timer.C:
				}
			}()
			delayedReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/api/apps.connections.open", pr)
			if err != nil {
				t.Fatal(err)
			}
			delayedReq.ContentLength = -1
			delayedReq.Host = "slack.com:443"
			delayedReq.Header.Set("X-Test-Delayed-Data", "1")
			resp2, err := client.Do(delayedReq)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp2.Body)
			_ = resp2.Body.Close()
			if resp2.ProtoMajor != 2 || resp2.StatusCode != http.StatusForbidden || upstreamCalls.Load() != 1 {
				t.Fatalf("delayed bodied h2 handshake proto=%d status=%d calls=%d, want 2/403/1", resp2.ProtoMajor, resp2.StatusCode, upstreamCalls.Load())
			}

			if got := sawShape.Load(); got != 2 {
				t.Fatalf("requests with unknown-length HTTP/2 shape=%d, want 2", got)
			}
		})
	}
}
