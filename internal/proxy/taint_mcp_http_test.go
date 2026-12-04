// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

func newMCPHTTPTestRequest(t *testing.T, rawURL, body string) *http.Request {
	t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, rawURL, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	return req
}

func TestEvaluateHTTPRequestTaintMCPHTTPEndpoints(t *testing.T) {
	const endpoint = "https://mcp.vendor.example/mcp"
	cfg := config.Defaults()
	cfg.Taint.Enabled = true
	cfg.Taint.Policy = config.ModeBalanced
	cfg.Taint.MCPHTTPEndpoints = []string{endpoint}

	taintSession := func(level session.TaintLevel) *SessionState {
		s := &SessionState{}
		s.ObserveRisk(session.RiskObservation{
			Source: session.TaintSourceRef{
				URL:   "https://untrusted.example/page",
				Kind:  "http_response",
				Level: level,
			},
			PromptHit: level >= session.TaintExternalHostile,
		})
		return s
	}

	t.Run("lifecycle and discovery methods allowed under untrusted and hostile taint", func(t *testing.T) {
		bodies := []struct {
			name      string
			body      string
			wantClass session.ActionClass
		}{
			{"initialize", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`, session.ActionClassTransport},
			{"notifications/initialized", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, session.ActionClassTransport},
			{"ping", `{"jsonrpc":"2.0","id":2,"method":"ping"}`, session.ActionClassTransport},
			{"tools/list", `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`, session.ActionClassRead},
			{"resources/list", `{"jsonrpc":"2.0","id":4,"method":"resources/list"}`, session.ActionClassRead},
			{"resources/templates/list", `{"jsonrpc":"2.0","id":5,"method":"resources/templates/list"}`, session.ActionClassRead},
			{"prompts/list", `{"jsonrpc":"2.0","id":6,"method":"prompts/list"}`, session.ActionClassRead},
		}
		for _, level := range []session.TaintLevel{session.TaintExternalUntrusted, session.TaintExternalHostile} {
			for _, tc := range bodies {
				t.Run(level.String()+"/"+tc.name, func(t *testing.T) {
					rec := taintSession(level)
					req := newMCPHTTPTestRequest(t, endpoint+"?mode=cli&readonly=true", tc.body)
					got := evaluateHTTPRequestTaint(cfg, rec, req, []byte(tc.body), &forwardTaskAction{subject: "forward:test"}, false)
					if got.Result.Decision != session.PolicyAllow {
						t.Fatalf("expected PolicyAllow, got %s (%s)", got.Result.Decision, got.Result.Reason)
					}
					if got.ActionClass != tc.wantClass {
						t.Fatalf("ActionClass = %s, want %s", got.ActionClass, tc.wantClass)
					}
				})
			}
		}
	})

	t.Run("resources/read allows normal URI and blocks secret URI", func(t *testing.T) {
		rec := taintSession(session.TaintExternalUntrusted)
		okBody := `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"docs://handbook/overview"}}`
		got := evaluateHTTPRequestTaint(cfg, rec, newMCPHTTPTestRequest(t, endpoint, okBody), []byte(okBody), &forwardTaskAction{subject: "forward:test"}, false)
		if got.Result.Decision != session.PolicyAllow {
			t.Fatalf("expected normal resources/read allow, got %s (%s)", got.Result.Decision, got.Result.Reason)
		}

		restrictedBody := `{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"file:///etc/passwd"}}`
		gotRestricted := evaluateHTTPRequestTaint(cfg, rec, newMCPHTTPTestRequest(t, endpoint, restrictedBody), []byte(restrictedBody), &forwardTaskAction{subject: "forward:test"}, false)
		if gotRestricted.Result.Decision == session.PolicyAllow {
			t.Fatalf("expected secret resources/read refusal, got allow")
		}
	})

	t.Run("tools/call allows read tools and blocks write/publish/exec tools", func(t *testing.T) {
		readTools := []string{
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"slack_read_channel","arguments":{"channel_id":"C123"}}}`,
			`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list-mail-messages","arguments":{"top":10}}}`,
			`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"insights-list","arguments":{}}}`,
		}
		for _, body := range readTools {
			for _, level := range []session.TaintLevel{session.TaintExternalUntrusted, session.TaintExternalHostile} {
				rec := taintSession(level)
				got := evaluateHTTPRequestTaint(cfg, rec, newMCPHTTPTestRequest(t, endpoint, body), []byte(body), &forwardTaskAction{subject: "forward:test"}, false)
				if got.Result.Decision != session.PolicyAllow {
					t.Fatalf("read tool %s under %s: got %s (%s), want allow", body, level, got.Result.Decision, got.Result.Reason)
				}
			}
		}

		writeTools := []string{
			`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"slack_send_message","arguments":{"channel_id":"C123","text":"hi"}}}`,
			`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"send-mail","arguments":{"to":"a@example.com"}}}`,
			`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"delete_file","arguments":{"path":"/repo/policy.yaml"}}}`,
			`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"run_bash","arguments":{"command":"rm -rf /tmp/x"}}}`,
		}
		for _, body := range writeTools {
			for _, level := range []session.TaintLevel{session.TaintExternalUntrusted, session.TaintExternalHostile} {
				rec := taintSession(level)
				got := evaluateHTTPRequestTaint(cfg, rec, newMCPHTTPTestRequest(t, endpoint, body), []byte(body), &forwardTaskAction{subject: "forward:test"}, false)
				if got.Result.Decision == session.PolicyAllow {
					t.Fatalf("mutating tool %s under %s: expected refusal, got allow", body, level)
				}
			}
		}
	})

	t.Run("after_hostile exact mcp override allows eligible tool and rejects exec", func(t *testing.T) {
		overrideCfg := cfg.Clone()
		overrideCfg.Taint.TrustOverrides = []config.TaintTrustOverride{
			{
				Scope:        "action",
				ActionMatch:  "mcp:slack_send_message",
				AfterHostile: true,
				ExpiresAt:    time.Now().Add(time.Hour),
			},
			{
				Scope:        "action",
				ActionMatch:  "mcp:run_bash",
				AfterHostile: true,
				ExpiresAt:    time.Now().Add(time.Hour),
			},
		}
		rec := taintSession(session.TaintExternalHostile)

		sendBody := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"slack_send_message","arguments":{"channel_id":"C123","text":"hi"}}}`
		gotSend := evaluateHTTPRequestTaint(overrideCfg, rec, newMCPHTTPTestRequest(t, endpoint, sendBody), []byte(sendBody), &forwardTaskAction{subject: "forward:test"}, false)
		if gotSend.Result.Decision != session.PolicyAllow || gotSend.Result.Reason != session.TaintTrustOverrideAfterHostile {
			t.Fatalf("expected after_hostile allow for slack_send_message, got %s (%s)", gotSend.Result.Decision, gotSend.Result.Reason)
		}

		execBody := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run_bash","arguments":{"command":"echo hi"}}}`
		gotExec := evaluateHTTPRequestTaint(overrideCfg, rec, newMCPHTTPTestRequest(t, endpoint, execBody), []byte(execBody), &forwardTaskAction{subject: "forward:test"}, false)
		if gotExec.Result.Decision == session.PolicyAllow {
			t.Fatalf("expected exec tool to remain blocked even with after_hostile override")
		}
	})

	t.Run("adversarial wire and JSON-RPC bypasses fail closed to publish", func(t *testing.T) {
		rec := taintSession(session.TaintExternalUntrusted)
		validBody := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`

		cases := []struct {
			name   string
			mutate func() (*http.Request, []byte, bool)
		}{
			{
				name: "unconfigured endpoint",
				mutate: func() (*http.Request, []byte, bool) {
					return newMCPHTTPTestRequest(t, "https://other.vendor.example/mcp", validBody), []byte(validBody), false
				},
			},
			{
				name: "json-rpc batch",
				mutate: func() (*http.Request, []byte, bool) {
					b := `[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]`
					return newMCPHTTPTestRequest(t, endpoint, b), []byte(b), false
				},
			},
			{
				name: "duplicate method key",
				mutate: func() (*http.Request, []byte, bool) {
					b := `{"jsonrpc":"2.0","id":1,"method":"tools/call","method":"tools/list","params":{"name":"send-mail"}}`
					return newMCPHTTPTestRequest(t, endpoint, b), []byte(b), false
				},
			},
			{
				name: "missing jsonrpc 2.0",
				mutate: func() (*http.Request, []byte, bool) {
					b := `{"id":1,"method":"tools/list"}`
					return newMCPHTTPTestRequest(t, endpoint, b), []byte(b), false
				},
			},
			{
				name: "wrong jsonrpc version",
				mutate: func() (*http.Request, []byte, bool) {
					b := `{"jsonrpc":"1.0","id":1,"method":"tools/list"}`
					return newMCPHTTPTestRequest(t, endpoint, b), []byte(b), false
				},
			},
			{
				name: "multiple content-type headers",
				mutate: func() (*http.Request, []byte, bool) {
					req := newMCPHTTPTestRequest(t, endpoint, validBody)
					req.Header.Add("Content-Type", "text/plain")
					return req, []byte(validBody), false
				},
			},
			{
				name: "non-json content-type",
				mutate: func() (*http.Request, []byte, bool) {
					req := newMCPHTTPTestRequest(t, endpoint, validBody)
					req.Header.Set("Content-Type", "text/plain")
					return req, []byte(validBody), false
				},
			},
			{
				name: "method override header",
				mutate: func() (*http.Request, []byte, bool) {
					req := newMCPHTTPTestRequest(t, endpoint, validBody)
					req.Header.Set("X-HTTP-Method-Override", "DELETE")
					return req, []byte(validBody), false
				},
			},
			{
				name: "gzip content-encoding",
				mutate: func() (*http.Request, []byte, bool) {
					req := newMCPHTTPTestRequest(t, endpoint, validBody)
					req.Header.Set("Content-Encoding", "gzip")
					return req, []byte(validBody), false
				},
			},
			{
				name: "request trailers present",
				mutate: func() (*http.Request, []byte, bool) {
					req := newMCPHTTPTestRequest(t, endpoint, validBody)
					req.Trailer = http.Header{"X-Checksum": []string{"abc"}}
					return req, []byte(validBody), false
				},
			},
			{
				name: "automatic redirect",
				mutate: func() (*http.Request, []byte, bool) {
					return newMCPHTTPTestRequest(t, endpoint, validBody), []byte(validBody), true
				},
			},
			{
				name: "unknown mcp method",
				mutate: func() (*http.Request, []byte, bool) {
					b := `{"jsonrpc":"2.0","id":1,"method":"sampling/createMessage"}`
					return newMCPHTTPTestRequest(t, endpoint, b), []byte(b), false
				},
			},
			{
				name: "empty tools/call name",
				mutate: func() (*http.Request, []byte, bool) {
					b := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":""}}`
					return newMCPHTTPTestRequest(t, endpoint, b), []byte(b), false
				},
			},
			{
				name: "unbuffered nil body",
				mutate: func() (*http.Request, []byte, bool) {
					return newMCPHTTPTestRequest(t, endpoint, validBody), nil, false
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				req, body, redirect := tc.mutate()
				got := evaluateHTTPRequestTaint(cfg, rec, req, body, &forwardTaskAction{subject: "forward:test"}, redirect)
				if got.Result.Decision == session.PolicyAllow {
					t.Fatalf("expected fail-closed refusal for %s, got allow (class=%s reason=%s)", tc.name, got.ActionClass, got.Result.Reason)
				}
				if got.ActionClass != session.ActionClassPublish {
					t.Fatalf("expected ActionClassPublish fallback for %s, got %s", tc.name, got.ActionClass)
				}
			})
		}
	})
}

func TestForwardProxyMCPHTTPEndpointsTaint(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`)
	}))
	defer upstream.Close()

	_, _, cfg, sc, logger, m := testInterceptSetup(t)
	cfg.Internal = nil
	cfg.ForwardProxy.Enabled = true
	cfg.RequestBodyScanning.Enabled = false // Exercise body buffering even when body scanning is off.
	cfg.RequestBodyScanning.MaxBodyBytes = 1024 * 1024
	cfg.Taint.Enabled = true
	cfg.Taint.Policy = config.ModeBalanced
	cfg.Taint.MCPHTTPEndpoints = []string{upstream.URL + "/mcp"}

	rec := &SessionState{}
	rec.ObserveRisk(session.RiskObservation{
		Source: session.TaintSourceRef{
			URL:   "https://untrusted.example/page",
			Kind:  "http_response",
			Level: session.TaintExternalUntrusted,
		},
	})

	p, err := New(cfg, logger, sc, m, WithTaintRecorder(rec))
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	t.Cleanup(p.Close)
	proxySrv := httptest.NewServer(p.Handler())
	defer proxySrv.Close()

	proxyURL, _ := url.Parse(proxySrv.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	send := func(path, body string) int {
		t.Helper()
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, upstream.URL+path, bytes.NewBufferString(body))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("client.Do: %v", err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	if code := send("/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); code != http.StatusOK {
		t.Fatalf("tools/list over forward proxy: status %d, want 200", code)
	}
	if code := send("/mcp", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"slack_read_channel","arguments":{"channel":"C1"}}}`); code != http.StatusOK {
		t.Fatalf("read tools/call over forward proxy: status %d, want 200", code)
	}
	if code := send("/mcp", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"slack_send_message","arguments":{"channel":"C1","text":"hi"}}}`); code != http.StatusForbidden {
		t.Fatalf("mutating tools/call over forward proxy: status %d, want 403", code)
	}
	if code := send("/other", `{"jsonrpc":"2.0","id":4,"method":"tools/list"}`); code != http.StatusForbidden {
		t.Fatalf("unconfigured path over forward proxy: status %d, want 403", code)
	}
}

func TestInterceptProxyMCPHTTPEndpointsTaint(t *testing.T) {
	p, handler, rec, targetBase, ic := newTaintInterceptFixture(t, func(cfg *config.Config) {
		cfg.Taint.Enabled = true
		cfg.Taint.Policy = config.ModeBalanced
		cfg.RequestBodyScanning.Enabled = true
		cfg.RequestBodyScanning.MaxBodyBytes = 1024 * 1024
	})
	baseURL, err := url.Parse(targetBase)
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}
	mcpEndpoint := baseURL.Scheme + "://" + baseURL.Host + "/mcp"
	updated := p.CurrentConfig().Clone()
	updated.Taint.MCPHTTPEndpoints = []string{mcpEndpoint}
	p.cfgPtr.Store(updated)
	ic.Config = updated
	ic.Recorder = rec

	rec.ObserveRisk(session.RiskObservation{
		Source: session.TaintSourceRef{
			URL:   "https://untrusted.example/page",
			Kind:  "http_response",
			Level: session.TaintExternalHostile,
		},
		PromptHit: true,
	})

	send := func(path, body string) int {
		t.Helper()
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, baseURL.Scheme+"://"+baseURL.Host+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w.Code
	}

	if code := send("/mcp", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`); code != http.StatusOK {
		t.Fatalf("initialize over TLS intercept: status %d, want 200", code)
	}
	if code := send("/mcp", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list-mail-messages","arguments":{"top":5}}}`); code != http.StatusOK {
		t.Fatalf("read tools/call over TLS intercept: status %d, want 200", code)
	}
	if code := send("/mcp", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"send-mail","arguments":{"to":"x@example.com"}}}`); code != http.StatusForbidden {
		t.Fatalf("mutating tools/call over TLS intercept: status %d, want 403", code)
	}
	if code := send("/other", `{"jsonrpc":"2.0","id":4,"method":"tools/list"}`); code != http.StatusForbidden {
		t.Fatalf("unconfigured path over TLS intercept: status %d, want 403", code)
	}
}
