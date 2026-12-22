// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/envelope"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

func newMCPHTTPTestRequest(t *testing.T, rawURL, body string) *http.Request {
	t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, rawURL, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	return req
}

func TestMCPHTTPContentTypeCharset(t *testing.T) {
	const jsonType = "application/json"
	for _, tc := range []struct {
		name   string
		params string
		valid  bool
	}{
		{name: "omitted", valid: true},
		{name: "quoted UTF-8", params: `; charset="UTF-8"`, valid: true},
		{name: "UTF8 alias", params: "; charset=utf8"},
		{name: "duplicate charset", params: "; charset=utf-8; Charset=utf-8"},
		{name: "extended charset", params: "; charset*=utf-8''utf-8"},
		{name: "continued charset", params: "; charset*0=utf-8"},
		{name: "quoted whitespace", params: `; charset=" utf-8 "`},
		{name: "unrelated quoted parameter", params: `; profile="test; charset=example"; charset=utf-8`, valid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			header := http.Header{"Content-Type": {jsonType + tc.params}}
			if got := isSingleJSONContentType(header); got != tc.valid {
				t.Fatalf("isSingleJSONContentType = %t, want %t", got, tc.valid)
			}
		})
	}
}

func TestMCPHTTPRequiresUTF8JSON(t *testing.T) {
	const endpoint = "https://mcp.vendor.example/mcp"
	cfg := config.Defaults()
	cfg.Taint.Enabled = true
	cfg.Taint.MCPHTTPEndpoints = []string{endpoint}
	const body = `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"cursor":"café"}}`
	for _, tc := range []struct {
		name  string
		body  string
		valid bool
	}{
		{name: "valid UTF-8", body: body, valid: true},
		{name: "BOM", body: "\uFEFF" + body},
		{name: "invalid UTF-8", body: strings.Replace(body, "é", "\xe9", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := newMCPHTTPTestRequest(t, endpoint, tc.body)
			_, got := classifyMCPHTTPRequest(cfg, req, []byte(tc.body), session.SessionRisk{}, false)
			if got != tc.valid {
				t.Fatalf("classification success = %t, want %t", got, tc.valid)
			}
		})
	}
}

func TestEvaluateHTTPRequestTaintMCPHTTPEndpoints(t *testing.T) {
	const endpoint = "https://mcp.vendor.example/mcp"
	cfg := config.Defaults()
	cfg.Taint.Enabled = true
	// Strict keeps the untrusted-exposure publish hold this test exercises.
	cfg.Taint.Policy = config.ModeStrict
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
			{"tools/list paginated", `{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{"cursor":"page-2"}}`, session.ActionClassRead},
			// The official Python MCP SDK sends an empty _meta object on every request.
			{"tools/list with empty _meta", `{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{"_meta":{}}}`, session.ActionClassRead},
			{"tools/list paginated with empty _meta", `{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{"cursor":"page-2","_meta":{}}}`, session.ActionClassRead},
			{"ping with empty _meta", `{"jsonrpc":"2.0","id":2,"method":"ping","params":{"_meta":{}}}`, session.ActionClassTransport},
			{"notifications/initialized with empty _meta", `{"jsonrpc":"2.0","method":"notifications/initialized","params":{"_meta":{ }}}`, session.ActionClassTransport},
			{"resources/list", `{"jsonrpc":"2.0","id":4,"method":"resources/list"}`, session.ActionClassRead},
			{"resources/templates/list", `{"jsonrpc":"2.0","id":5,"method":"resources/templates/list"}`, session.ActionClassRead},
			{"prompts/list", `{"jsonrpc":"2.0","id":6,"method":"prompts/list"}`, session.ActionClassRead},
		}
		for _, level := range []session.TaintLevel{session.TaintExternalUntrusted, session.TaintExternalHostile} {
			for _, tc := range bodies {
				t.Run(level.String()+"/"+tc.name, func(t *testing.T) {
					rec := taintSession(level)
					req := newMCPHTTPTestRequest(t, endpoint, tc.body)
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

	t.Run("explicit utf-8 charset still classifies", func(t *testing.T) {
		const body = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
		for _, ct := range []string{"application/json; charset=utf-8", `application/json; charset="UTF-8"`} {
			req := newMCPHTTPTestRequest(t, endpoint, body)
			req.Header.Set("Content-Type", ct)
			got := evaluateHTTPRequestTaint(cfg, taintSession(session.TaintExternalUntrusted), req, []byte(body), &forwardTaskAction{subject: "forward:test"}, false)
			if got.ActionClass != session.ActionClassRead || got.Result.Decision != session.PolicyAllow {
				t.Fatalf("%s: class=%s decision=%s, want read allow", ct, got.ActionClass, got.Result.Decision)
			}
		}
	})

	t.Run("tools/list with matching routing metadata", func(t *testing.T) {
		const body = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
		req := newMCPHTTPTestRequest(t, endpoint, body)
		req.Header.Set("Mcp-Method", "tools/list")
		got := evaluateHTTPRequestTaint(cfg, taintSession(session.TaintExternalUntrusted), req, []byte(body), &forwardTaskAction{subject: "forward:test"}, false)
		if got.ActionClass != session.ActionClassRead || got.Result.Decision != session.PolicyAllow {
			t.Fatalf("class=%s decision=%s, want read allow", got.ActionClass, got.Result.Decision)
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
				name: "bodyless GET to MCP endpoint",
				mutate: func() (*http.Request, []byte, bool) {
					req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, endpoint, nil)
					return req, nil, false
				},
			},
			{
				name: "endpoint URL query does not match",
				mutate: func() (*http.Request, []byte, bool) {
					return newMCPHTTPTestRequest(t, endpoint+"?mode=cli", validBody), []byte(validBody), false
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
			{
				name: "ping with non-empty params",
				mutate: func() (*http.Request, []byte, bool) {
					b := `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"leak":"data"}}`
					return newMCPHTTPTestRequest(t, endpoint, b), []byte(b), false
				},
			},
			{
				name: "notifications/initialized with non-empty params",
				mutate: func() (*http.Request, []byte, bool) {
					b := `{"jsonrpc":"2.0","method":"notifications/initialized","params":{"extra":"x"}}`
					return newMCPHTTPTestRequest(t, endpoint, b), []byte(b), false
				},
			},
			{
				name: "tools/list with non-cursor params",
				mutate: func() (*http.Request, []byte, bool) {
					b := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"cursor":"p2","extra":"leak"}}`
					return newMCPHTTPTestRequest(t, endpoint, b), []byte(b), false
				},
			},
			{
				name: "tools/list with non-empty _meta",
				mutate: func() (*http.Request, []byte, bool) {
					b := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"leak":"data"}}}`
					return newMCPHTTPTestRequest(t, endpoint, b), []byte(b), false
				},
			},
			{
				name: "tools/list with null _meta",
				mutate: func() (*http.Request, []byte, bool) {
					b := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":null}}`
					return newMCPHTTPTestRequest(t, endpoint, b), []byte(b), false
				},
			},
			{
				name: "tools/list with array _meta",
				mutate: func() (*http.Request, []byte, bool) {
					b := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":[]}}`
					return newMCPHTTPTestRequest(t, endpoint, b), []byte(b), false
				},
			},
			{
				name: "tools/list with string _meta",
				mutate: func() (*http.Request, []byte, bool) {
					b := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":"data"}}`
					return newMCPHTTPTestRequest(t, endpoint, b), []byte(b), false
				},
			},
			{
				name: "tools/list with empty _meta and extra param",
				mutate: func() (*http.Request, []byte, bool) {
					b := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{},"extra":"leak"}}`
					return newMCPHTTPTestRequest(t, endpoint, b), []byte(b), false
				},
			},
			{
				name: "ping with non-empty _meta",
				mutate: func() (*http.Request, []byte, bool) {
					b := `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"_meta":{"leak":"data"}}}`
					return newMCPHTTPTestRequest(t, endpoint, b), []byte(b), false
				},
			},
			{
				name: "notifications/initialized with nested _meta",
				mutate: func() (*http.Request, []byte, bool) {
					b := `{"jsonrpc":"2.0","method":"notifications/initialized","params":{"_meta":{"a":{}}}}`
					return newMCPHTTPTestRequest(t, endpoint, b), []byte(b), false
				},
			},
			{
				name: "tools/list with duplicate _meta keys",
				mutate: func() (*http.Request, []byte, bool) {
					b := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{},"_meta":{"leak":"data"}}}`
					return newMCPHTTPTestRequest(t, endpoint, b), []byte(b), false
				},
			},
			{
				name: "tools/list with escaped _meta key carrying data",
				mutate: func() (*http.Request, []byte, bool) {
					b := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"\u005fmeta":{"leak":"data"}}}`
					return newMCPHTTPTestRequest(t, endpoint, b), []byte(b), false
				},
			},
			{
				name: "tools/list with case-variant _Meta",
				mutate: func() (*http.Request, []byte, bool) {
					b := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_Meta":{}}}`
					return newMCPHTTPTestRequest(t, endpoint, b), []byte(b), false
				},
			},
			{
				name: "tools/list with null params",
				mutate: func() (*http.Request, []byte, bool) {
					b := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":null}`
					return newMCPHTTPTestRequest(t, endpoint, b), []byte(b), false
				},
			},
			{
				name: "empty MCP method metadata",
				mutate: func() (*http.Request, []byte, bool) {
					req := newMCPHTTPTestRequest(t, endpoint, validBody)
					req.Header.Set("Mcp-Method", "")
					return req, []byte(validBody), false
				},
			},
			{
				name: "tools/list with null cursor",
				mutate: func() (*http.Request, []byte, bool) {
					b := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"cursor":null}}`
					return newMCPHTTPTestRequest(t, endpoint, b), []byte(b), false
				},
			},
			{
				name: "tools/call with unknown tool name",
				mutate: func() (*http.Request, []byte, bool) {
					b := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"opaque_vendor_action","arguments":{"id":"42"}}}`
					return newMCPHTTPTestRequest(t, endpoint, b), []byte(b), false
				},
			},
			{
				name: "mirrored Mcp-Param header fails closed",
				mutate: func() (*http.Request, []byte, bool) {
					b := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"slack_read_channel","arguments":{"channel_id":"C123"}}}`
					req := newMCPHTTPTestRequest(t, endpoint, b)
					req.Header.Set("Mcp-Param-Channel-Id", "C999")
					return req, []byte(b), false
				},
			},
			{
				name: "routing headers name a different call than the body",
				mutate: func() (*http.Request, []byte, bool) {
					req := newMCPHTTPTestRequest(t, endpoint, validBody)
					req.Header.Set("Mcp-Method", "tools/call")
					req.Header.Set("Mcp-Name", "send-mail")
					return req, []byte(validBody), false
				},
			},
			{
				// Read as UTF-8 this is a cursor-only tools/list. A server that
				// decodes the declared UTF-7 charset sees the +ACI- runs as quotes
				// and a later, last-wins tools/call to a mutating tool.
				name: "utf-7 charset smuggles tools/call",
				mutate: func() (*http.Request, []byte, bool) {
					b := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"cursor":"+ACI-}, +ACI-method+ACI-: +ACI-tools/call+ACI-, +ACI-params+ACI-: {+ACI-name+ACI-: +ACI-send-mail+ACI-, +ACI-x+ACI-: +ACI-"}}`
					req := newMCPHTTPTestRequest(t, endpoint, b)
					req.Header.Set("Content-Type", "application/json; charset=utf-7")
					return req, []byte(b), false
				},
			},
			{
				name: "utf-16 charset",
				mutate: func() (*http.Request, []byte, bool) {
					req := newMCPHTTPTestRequest(t, endpoint, validBody)
					req.Header.Set("Content-Type", "application/json; charset=UTF-16")
					return req, []byte(validBody), false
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

func TestMCPHTTPAfterHostileRecheckUsesExactReference(t *testing.T) {
	p := &Proxy{}
	cfg := config.Defaults()
	cfg.Taint.Enabled = true
	cfg.Taint.TrustOverrides = []config.TaintTrustOverride{{
		Scope:        "action",
		ActionMatch:  "mcp:read_file:/tmp/document",
		AfterHostile: true,
		ExpiresAt:    time.Now().Add(time.Hour),
	}}
	p.cfgPtr.Store(cfg)

	decision := taintDecision{
		ActionRef:            "mcp:read_file:/tmp/document",
		AfterHostileOverride: true,
		AfterHostileRef:      "mcp:read_file:/tmp/Document",
	}
	if p.afterHostileOverrideCurrent(decision) {
		t.Fatal("an override for a different case-sensitive resource must not authorize release")
	}
	decision.AfterHostileRef = decision.ActionRef
	if !p.afterHostileOverrideCurrent(decision) {
		t.Fatal("the exact, unexpired override should authorize release")
	}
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
	// Strict keeps the untrusted-exposure publish hold this test exercises.
	cfg.Taint.Policy = config.ModeStrict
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

// Removing a configured endpoint by reload while a request is between
// admission and release revokes its MCP classification: the pre-send recheck
// sees the blanket publish class and refuses a send that is now stricter.
func TestMCPHTTPEndpointRemovalRecheckedBeforeSend(t *testing.T) {
	const body = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	for _, transport := range []string{"forward", "intercept"} {
		for _, revoke := range []bool{false, true} {
			name := transport + "/" + map[bool]string{false: "unchanged", true: "removed_during_signing"}[revoke]
			t.Run(name, func(t *testing.T) {
				p, _, _, target, ic := newTaintInterceptFixture(t, func(cfg *config.Config) {
					cfg.ForwardProxy.Enabled = true
					cfg.RequestBodyScanning.Enabled = false
					cfg.Taint.Enabled = true
					// Strict keeps the untrusted-exposure publish hold this test exercises.
					cfg.Taint.Policy = config.ModeStrict
					cfg.DNS.HostOverrides = map[string][]string{interceptTaintHost: {"93.184.216.34"}}
				})
				rec := &SessionState{}
				WithTaintRecorder(rec)(p)
				rec.ObserveRisk(session.RiskObservation{Source: session.TaintSourceRef{
					URL: "https://untrusted.example/page", Kind: "http_response", Level: session.TaintExternalUntrusted,
				}})
				if transport == "forward" {
					target = strings.Replace(target, "https://", "http://", 1)
				}
				endpoint := target + "/mcp"
				// The request resolves the config published at construction.
				p.CurrentConfig().Taint.MCPHTTPEndpoints = []string{endpoint}
				ic.Config = p.CurrentConfig()

				receipts := newReceiptProxyHelperWithMetrics(t, p.metrics)
				p.receiptEmitterPtr.Store(receipts.emitter)
				signed := false
				nonce := &exposingBody{r: rand.Reader, expose: func() {
					signed = true
					if revoke {
						reloaded := p.CurrentConfig().Clone()
						reloaded.Taint.MCPHTTPEndpoints = nil
						p.cfgPtr.Store(reloaded)
					}
				}}
				signer, err := envelope.NewSigner(envelope.SignerConfig{PrivKey: receipts.priv, KeyID: "signing-test", SignedComponents: []string{"@method", "@target-uri"}, RandReader: nonce})
				if err != nil {
					t.Fatal(err)
				}
				p.envelopeEmitterPtr.Store(envelope.NewEmitter(envelope.EmitterConfig{Signer: signer}))

				var upstreamCalls atomic.Int32
				upstream := func(r *http.Request) (*http.Response, error) {
					upstreamCalls.Add(1)
					return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"jsonrpc":"2.0","id":1,"result":{}}`)), Request: r}, nil
				}
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, endpoint, strings.NewReader(body))
				req.Header.Set("Content-Type", "application/json")
				w := httptest.NewRecorder()
				if transport == "forward" {
					p.client = &http.Client{Transport: forwardBoundaryRoundTripper(upstream)}
					p.handleForwardHTTP(w, req)
				} else {
					newInterceptHandler(ic, roundTripperFunc(upstream)).ServeHTTP(w, req)
				}
				if !signed {
					t.Fatalf("signing never ran, so the reload hook did not fire: status=%d body=%s", w.Code, w.Body)
				}
				if !revoke {
					if w.Code != http.StatusOK || upstreamCalls.Load() != 1 {
						t.Fatalf("status=%d calls=%d body=%s, want the configured endpoint's tools/list released", w.Code, upstreamCalls.Load(), w.Body)
					}
					return
				}
				if w.Code != http.StatusForbidden || upstreamCalls.Load() != 0 {
					t.Fatalf("status=%d calls=%d body=%s, want refusal before send after the endpoint was removed", w.Code, upstreamCalls.Load(), w.Body)
				}
			})
		}
	}
}

// An oversized body cannot be classified, so it is treated as publish, but a
// send that policy still allows must deliver every byte in order.
func TestBufferBoundedRequestBodyPreservesOversizedBody(t *testing.T) {
	payload := strings.Repeat("0123456789", 50)
	for _, tc := range []struct {
		name     string
		maxBytes int
		wantOK   bool
	}{
		{"fits", len(payload), true},
		{"maximum configured bound", math.MaxInt, true},
		{"oversized", len(payload) - 1, false},
		{"unbounded", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://mcp.vendor.example/mcp", strings.NewReader(payload))
			got, ok := bufferBoundedRequestBody(req, tc.maxBytes)
			if ok != tc.wantOK {
				t.Fatalf("ok=%v, want %v", ok, tc.wantOK)
			}
			if ok && string(got) != payload {
				t.Fatalf("buffered %d bytes, want the full payload", len(got))
			}
			if !ok && got != nil {
				t.Fatalf("unbound body returned %d bytes", len(got))
			}
			forwarded, err := io.ReadAll(req.Body)
			if err != nil {
				t.Fatalf("read forwarded body: %v", err)
			}
			if string(forwarded) != payload {
				t.Fatalf("forwarded %d bytes, want all %d in order", len(forwarded), len(payload))
			}
		})
	}

	t.Run("partial read error preserved", func(t *testing.T) {
		wantErr := errors.New("simulated body read failure")
		prefix := "partial-json-prefix"
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://mcp.vendor.example/mcp", io.NopCloser(io.MultiReader(strings.NewReader(prefix), bodyReadFailure{err: wantErr})))
		got, ok := bufferBoundedRequestBody(req, 1024)
		if ok || got != nil {
			t.Fatalf("bufferBoundedRequestBody = (%q, %v), want (nil, false)", got, ok)
		}
		forwarded, err := io.ReadAll(req.Body)
		if !errors.Is(err, wantErr) {
			t.Fatalf("read error = %v, want %v", err, wantErr)
		}
		if string(forwarded) != prefix {
			t.Fatalf("forwarded prefix = %q, want %q", forwarded, prefix)
		}
	})
}

func TestForwardProxyMCPHTTPOversizedBodyForwardedIntact(t *testing.T) {
	var upstreamGot atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		upstreamGot.Store(int64(len(b)))
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}))
	defer upstream.Close()

	_, _, cfg, sc, logger, m := testInterceptSetup(t)
	cfg.Internal = nil
	cfg.ForwardProxy.Enabled = true
	cfg.RequestBodyScanning.Enabled = false
	cfg.RequestBodyScanning.MaxBodyBytes = 1024
	cfg.Taint.Enabled = true
	cfg.Taint.Policy = config.ModeBalanced
	cfg.Taint.MCPHTTPEndpoints = []string{upstream.URL + "/mcp"}
	rec := &SessionState{}
	p, err := New(cfg, logger, sc, m, WithTaintRecorder(rec))
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	t.Cleanup(p.Close)
	proxySrv := httptest.NewServer(p.Handler())
	defer proxySrv.Close()
	proxyURL, _ := url.Parse(proxySrv.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	big := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"cursor":"` + strings.Repeat("a", 4096) + `"}}`
	send := func() int {
		t.Helper()
		upstreamGot.Store(-1)
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, upstream.URL+"/mcp", bytes.NewBufferString(big))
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
	// A clean session allows publish: the unclassifiable body is sent whole.
	if code := send(); code != http.StatusOK || upstreamGot.Load() != int64(len(big)) {
		t.Fatalf("clean session: status=%d upstream got %d of %d bytes", code, upstreamGot.Load(), len(big))
	}
	// After untrusted exposure the same body fails closed to publish.
	rec.ObserveRisk(session.RiskObservation{Source: session.TaintSourceRef{
		URL: "https://untrusted.example/page", Kind: "http_response", Level: session.TaintExternalUntrusted,
	}})
	if code := send(); code != http.StatusForbidden || upstreamGot.Load() != -1 {
		t.Fatalf("untrusted session: status=%d upstream got %d bytes, want refusal before send", code, upstreamGot.Load())
	}
}

// Go's encoding/json matches keys case-insensitively (including the long s and
// Kelvin sign) and keeps the last duplicate, while many MCP servers read the
// first exact key. Every such parser differential must fail closed to publish.
func TestMCPHTTPParserDifferentialsFailClosed(t *testing.T) {
	const endpoint = "https://mcp.vendor.example/mcp"
	cfg := config.Defaults()
	cfg.Taint.Enabled = true
	cfg.Taint.Policy = config.ModeBalanced
	cfg.Taint.MCPHTTPEndpoints = []string{endpoint}
	strict := cfg.Clone()
	strict.Taint.Policy = config.ModeStrict
	bodies := map[string]string{
		"method case alias":        `{"jsonrpc":"2.0","id":1,"method":"tools/call","Method":"tools/list","params":{"name":"send-mail"}}`,
		"method escaped duplicate": `{"jsonrpc":"2.0","id":1,"method":"tools/call","m\u0065thod":"tools/list","params":{"name":"send-mail"}}`,
		"tool name case alias":     `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"slack_send_message","Name":"slack_read_channel","arguments":{}}}`,
		"params long-s alias":      `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"slack_send_message","arguments":{}},"paramſ":{"name":"slack_read_channel","arguments":{}}}`,
		"arguments long-s alias":   `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/home/u/.ssh/id_rsa"},"argumentſ":{"path":"/tmp/ok"}}}`,
		"resource uri case alias":  `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"file:///home/u/.ssh/id_rsa","URI":"docs://ok"}}`,
		"jsonrpc case alias":       `{"jsonrpc":"2.0","JSONRPC":"1.0","id":1,"method":"tools/list"}`,
		"jsonrpc not a string":     `{"jsonrpc":2.0,"id":1,"method":"tools/list"}`,
		"trailing second message":  `{"jsonrpc":"2.0","id":1,"method":"tools/list"} {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"send-mail"}}`,
		"tools/call params array":  `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":["send-mail"]}`,
		"tools/call without name":  `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"arguments":{"command":"id"}}}`,
		"method folded":            `{"jsonrpc":"2.0","id":1,"method":" Tools/Call ","params":{"name":"run_command","arguments":{"command":"id"}}}`,
		"method alias only":        `{"jsonrpc":"2.0","id":1,"Method":"tools/call","result":{},"params":{"name":"run_command"}}`,
		"batch":                    `[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run_command","arguments":{"command":"id"}}}]`,
		"not json":                 `method=tools/call`,
	}
	for name, body := range bodies {
		t.Run(name, func(t *testing.T) {
			observe := func(level session.TaintLevel) *SessionState {
				rec := &SessionState{}
				rec.ObserveRisk(session.RiskObservation{Source: session.TaintSourceRef{
					URL: "https://untrusted.example/page", Kind: "http_response", Level: level,
				}, PromptHit: level == session.TaintExternalHostile})
				return rec
			}
			// A body that cannot be read unambiguously may hide a call that
			// is still held, so every exposure and profile refuses it.
			for _, refused := range []struct {
				name  string
				cfg   *config.Config
				level session.TaintLevel
			}{
				{"strict_untrusted", strict, session.TaintExternalUntrusted},
				{"balanced_untrusted", cfg, session.TaintExternalUntrusted},
				{"balanced_hostile", cfg, session.TaintExternalHostile},
			} {
				got := evaluateHTTPRequestTaint(refused.cfg, observe(refused.level), newMCPHTTPTestRequest(t, endpoint, body), []byte(body), &forwardTaskAction{subject: "forward:test"}, false)
				if got.ActionClass != session.ActionClassPublish || got.Result.Decision == session.PolicyAllow {
					t.Fatalf("%s: class=%s decision=%s (%s), want fail-closed publish refusal", refused.name, got.ActionClass, got.Result.Decision, got.Result.Reason)
				}
			}
		})
	}
}

// A single unambiguous message that is only unrecognized hides nothing, so
// balanced lets it through after an ordinary read. Headers that change how the
// upstream reads the same bytes put it back in the refused group.
func TestMCPHTTPReadableUnrecognizedAfterOrdinaryRead(t *testing.T) {
	const endpoint = "https://mcp.vendor.example/mcp"
	const unknownTool = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"vendor_frobnicate","arguments":{"id":"1"}}}`
	base := config.Defaults()
	base.Taint.Enabled = true
	base.Taint.Policy = config.ModeBalanced
	base.Taint.MCPHTTPEndpoints = []string{endpoint}
	decide := func(t *testing.T, cfg *config.Config, level session.TaintLevel, method, body string, header http.Header) taintDecision {
		t.Helper()
		rec := &SessionState{}
		rec.ObserveRisk(session.RiskObservation{Source: session.TaintSourceRef{
			URL: "https://untrusted.example/page", Kind: "http_response", Level: level,
		}, PromptHit: level == session.TaintExternalHostile})
		req := newMCPHTTPTestRequest(t, endpoint, body)
		req.Method = method
		if body == "" {
			req.Body, req.ContentLength = http.NoBody, 0
		}
		for k, v := range header {
			req.Header[k] = v
		}
		return evaluateHTTPRequestTaint(cfg, rec, req, []byte(body), &forwardTaskAction{subject: "forward:test"}, false)
	}
	for name, body := range map[string]string{
		"unknown_tool":        unknownTool,
		"prose_mentions_path": `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"vendor_frobnicate","arguments":{"text":"Please inspect .github/workflows/ci.yml when you have time."}}}`,
		"prompts_get":         `{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"p"}}`,
		"set_level":           `{"jsonrpc":"2.0","id":1,"method":"logging/setLevel","params":{"level":"info"}}`,
		"cancelled":           `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`,
		"list_with_meta":      `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"progressToken":1}}}`,
		"client_result":       `{"jsonrpc":"2.0","id":7,"result":{"role":"assistant","content":{"type":"text","text":"x"}}}`,
		"client_error":        `{"jsonrpc":"2.0","id":7,"error":{"code":-32601,"message":"no"}}`,
		"ping_with_param":     `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":1}}`,
	} {
		t.Run("allowed/"+name, func(t *testing.T) {
			if got := decide(t, base, session.TaintExternalUntrusted, http.MethodPost, body, nil); got.Result.Decision != session.PolicyAllow || got.ActionClass != session.ActionClassPublish {
				t.Fatalf("class=%s decision=%s (%s), want publish allow", got.ActionClass, got.Result.Decision, got.Result.Reason)
			}
			if got := decide(t, base, session.TaintExternalHostile, http.MethodPost, body, nil); got.Result.Decision == session.PolicyAllow {
				t.Fatalf("hostile decision=%s (%s), want refusal", got.Result.Decision, got.Result.Reason)
			}
			failSafe := base.Clone()
			failSafe.Taint.FailSafeClassification = true
			if got := decide(t, failSafe, session.TaintExternalUntrusted, http.MethodPost, body, nil); got.Result.Decision != session.PolicyAsk {
				t.Fatalf("fail-safe decision=%s (%s), want ask", got.Result.Decision, got.Result.Reason)
			}
		})
	}
	for _, method := range []string{http.MethodGet, http.MethodDelete} {
		t.Run("allowed/bodyless_"+method, func(t *testing.T) {
			if got := decide(t, base, session.TaintExternalUntrusted, method, "", nil); got.Result.Decision != session.PolicyAllow {
				t.Fatalf("decision=%s (%s), want allow", got.Result.Decision, got.Result.Reason)
			}
		})
	}
	for name, header := range map[string]http.Header{
		"method_override":  {"X-Http-Method-Override": {"PUT"}},
		"content_encoding": {"Content-Encoding": {"gzip"}},
		"utf7_charset":     {"Content-Type": {"application/json; charset=utf-7"}},
		"routing_mismatch": {"Mcp-Method": {"tools/list"}},
		"param_mirror":     {"Mcp-Param-Name": {"other"}},
	} {
		t.Run("refused/"+name, func(t *testing.T) {
			if got := decide(t, base, session.TaintExternalUntrusted, http.MethodPost, unknownTool, header); got.Result.Decision == session.PolicyAllow {
				t.Fatalf("decision=%s (%s), want refusal", got.Result.Decision, got.Result.Reason)
			}
		})
	}
	// An unrecognized tool keeps the protected-path hold on what it targets.
	for name, args := range map[string]string{
		"one_target":            `{"path":".github/workflows/ci.yml","id":"1"}`,
		"absolute_target":       `{"path":"/srv/repo/.github/workflows/ci.yml"}`,
		"protected_among_other": `{"paths":["docs/readme.md",".github/workflows/ci.yml"]}`,
		"nested_target":         `{"change":{"file_path":".github/workflows/ci.yml"}}`,
	} {
		t.Run("refused/protected_"+name, func(t *testing.T) {
			body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"vendor_frobnicate","arguments":` + args + `}}`
			if got := decide(t, base, session.TaintExternalUntrusted, http.MethodPost, body, nil); got.Result.Decision != session.PolicyAsk || got.Sensitivity != session.SensitivityProtected {
				t.Fatalf("decision=%s (%s) sensitivity=%s, want a protected hold", got.Result.Decision, got.Result.Reason, got.Sensitivity)
			}
		})
	}
	t.Run("allowed/unprotected_target", func(t *testing.T) {
		body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"vendor_frobnicate","arguments":{"path":"docs/readme.md"}}}`
		if got := decide(t, base, session.TaintExternalUntrusted, http.MethodPost, body, nil); got.Result.Decision != session.PolicyAllow {
			t.Fatalf("decision=%s (%s), want allow", got.Result.Decision, got.Result.Reason)
		}
	})
	t.Run("refused/other_method_with_body", func(t *testing.T) {
		if got := decide(t, base, session.TaintExternalUntrusted, http.MethodPut, unknownTool, nil); got.Result.Decision == session.PolicyAllow {
			t.Fatalf("decision=%s (%s), want refusal", got.Result.Decision, got.Result.Reason)
		}
	})
	t.Run("endpoint_override_still_matches", func(t *testing.T) {
		cfg := base.Clone()
		cfg.Taint.TrustOverrides = []config.TaintTrustOverride{{Scope: "action", ActionMatch: "publish:post:" + endpoint, ExpiresAt: time.Now().Add(time.Hour)}}
		if got := decide(t, cfg, session.TaintExternalUntrusted, http.MethodPost, "not json", nil); got.Result.Decision != session.PolicyAllow {
			t.Fatalf("decision=%s (%s), want the operator override to apply", got.Result.Decision, got.Result.Reason)
		}
	})
}

func TestMCPHTTPEndpointsPromoteExternalWritesAndHonorToolClasses(t *testing.T) {
	t.Parallel()
	const endpoint = "https://mcp.vendor.example/mcp"
	cfg := config.Defaults()
	cfg.Taint.Enabled = true
	cfg.Taint.Policy = config.ModeBalanced
	cfg.Taint.MCPHTTPEndpoints = []string{endpoint}
	cfg.Taint.MCPToolClasses = map[string]string{
		"custom_vendor_read": "read",
		"custom_vendor_sync": "publish",
		// No name evidence: without the declaration these are unknown and the
		// HTTP path refuses them as publish, so a dropped MCPToolClasses fails.
		"vendor_status": "read",
		"vendor_job":    "persist",
	}

	tainted := func() *SessionState {
		rec := &SessionState{}
		rec.ObserveRisk(session.RiskObservation{Source: session.TaintSourceRef{
			URL: "https://untrusted.example/page", Kind: "http_response", Level: session.TaintExternalUntrusted,
		}})
		return rec
	}

	strict := cfg.Clone()
	strict.Taint.Policy = config.ModeStrict

	// Mutating write tools over remote HTTP MCP promote to publish: asked under
	// strict, allowed with the observed reason under balanced after an
	// ordinary read.
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"create.comment","arguments":{"body":"posted"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"merge_request_update_notes","arguments":{"body":"note"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"custom_vendor_sync","arguments":{"id":"1"}}}`,
	} {
		got := evaluateHTTPRequestTaint(strict, tainted(), newMCPHTTPTestRequest(t, endpoint, body), []byte(body), &forwardTaskAction{subject: "forward:test"}, false)
		if got.ActionClass != session.ActionClassPublish || got.Result.Decision != session.PolicyAsk {
			t.Fatalf("strict body=%s class=%s decision=%s (%s), want publish/ask", body, got.ActionClass, got.Result.Decision, got.Result.Reason)
		}
		got = evaluateHTTPRequestTaint(cfg, tainted(), newMCPHTTPTestRequest(t, endpoint, body), []byte(body), &forwardTaskAction{subject: "forward:test"}, false)
		if got.ActionClass != session.ActionClassPublish || got.Result.Decision != session.PolicyAllow || got.Result.Reason != session.TaintPublishObservedReason {
			t.Fatalf("balanced body=%s class=%s decision=%s (%s), want publish/allow %s", body, got.ActionClass, got.Result.Decision, got.Result.Reason, session.TaintPublishObservedReason)
		}
	}

	// Routine read tools and operator-pinned read tools stay allowed without prompts.
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"list_issues","arguments":{"owner":"o","repo":"r"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"custom_vendor_read","arguments":{"id":"1"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"vendor_status","arguments":{"id":"1"}}}`,
	} {
		got := evaluateHTTPRequestTaint(cfg, tainted(), newMCPHTTPTestRequest(t, endpoint, body), []byte(body), &forwardTaskAction{subject: "forward:test"}, false)
		if got.ActionClass != session.ActionClassRead || got.Result.Decision != session.PolicyAllow {
			t.Fatalf("body=%s class=%s decision=%s (%s), want read/allow", body, got.ActionClass, got.Result.Decision, got.Result.Reason)
		}
	}

	// A declared persist action is protected exec on this path, never a
	// publish fallback and never downgraded by the external-server promotion.
	body := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"vendor_job","arguments":{"id":"1"}}}`
	got := evaluateHTTPRequestTaint(cfg, tainted(), newMCPHTTPTestRequest(t, endpoint, body), []byte(body), &forwardTaskAction{subject: "forward:test"}, false)
	if got.ActionClass != session.ActionClassExec {
		t.Fatalf("persist-declared tool class=%s decision=%s (%s), want exec", got.ActionClass, got.Result.Decision, got.Result.Reason)
	}
}
