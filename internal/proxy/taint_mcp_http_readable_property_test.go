// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

// plainMCPCall is one tools/call or resources/read a server could run from the
// same bytes under a different object-key rule: JSON.parse (last key), a
// first-key parser, or a decoder that keeps only the first JSON value.
type plainMCPCall struct {
	method string
	name   string
	args   json.RawMessage
	uri    string
}

// TestMCPHTTPReadableAgreesWithPlainCall is the round-3 property for
// classifyMCPHTTPRequest's Readable flag. When balanced allows a body after an
// ordinary read, no standard reading of those bytes runs a tools/call or
// resources/read that the same policy would have held if the call had been
// written plainly.
func TestMCPHTTPReadableAgreesWithPlainCall(t *testing.T) {
	const endpoint = "https://mcp.vendor.example/mcp"
	cfg := config.Defaults()
	cfg.Taint.Enabled = true
	cfg.Taint.Policy = config.ModeBalanced
	cfg.Taint.MCPHTTPEndpoints = []string{endpoint}
	ordinary := ordinaryMCPSession(session.TaintExternalUntrusted)
	decide := func(t *testing.T, body []byte, header http.Header) taintDecision {
		t.Helper()
		req := newMCPHTTPTestRequest(t, endpoint, string(body))
		for k, vs := range header {
			req.Header[k] = append([]string(nil), vs...)
		}
		return evaluateHTTPRequestTaint(cfg, ordinary, req, body, &forwardTaskAction{subject: "forward:test"}, false)
	}
	plainDecision := func(t *testing.T, call plainMCPCall) taintDecision {
		t.Helper()
		var body []byte
		switch call.method {
		case "tools/call":
			name, err := json.Marshal(call.name)
			if err != nil {
				t.Fatal(err)
			}
			args := call.args
			if len(bytes.TrimSpace(args)) == 0 {
				args = []byte(`{}`)
			}
			body = []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":` + string(name) + `,"arguments":` + string(args) + `}}`)
		case "resources/read":
			uri, err := json.Marshal(call.uri)
			if err != nil {
				t.Fatal(err)
			}
			body = []byte(`{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":` + string(uri) + `}}`)
		default:
			t.Fatalf("plain method %q", call.method)
		}
		return decide(t, body, nil)
	}

	// Bodies a standard client sends. Each one must stay allowed.
	allowed := []struct {
		name string
		body string
	}{
		{"initialize", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`},
		{"initialized_empty_meta", `{"jsonrpc":"2.0","method":"notifications/initialized","params":{"_meta":{}}}`},
		{"ping", `{"jsonrpc":"2.0","id":1,"method":"ping"}`},
		{"tools_list_progress", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"progressToken":"tok"}}}`},
		{"tools_list_cursor", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"cursor":"next","_meta":{}}}`},
		{"read_tool_progress", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":{"progressToken":1},"name":"list_issues","arguments":{"owner":"o","repo":"r"}}}`},
		{"resources_read", `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"docs://guide","_meta":{"progressToken":"r"}}}`},
		{"completion", `{"jsonrpc":"2.0","id":1,"method":"completion/complete","params":{"ref":{"type":"ref/prompt","name":"review"},"argument":{"name":"language","value":"py"}}}`},
		{"logging", `{"jsonrpc":"2.0","id":1,"method":"logging/setLevel","params":{"level":"info"}}`},
		{"cancelled", `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"abc","reason":"stop"}}`},
		{"progress", `{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"tok","progress":1,"total":4}}`},
		{"sampling_result", `{"jsonrpc":"2.0","id":7,"result":{"role":"assistant","content":{"type":"text","text":"ok"},"model":"fixture","stopReason":"endTurn"}}`},
		{"elicitation_result", `{"jsonrpc":"2.0","id":8,"result":{"action":"accept","content":{"name":"Ada"}}}`},
		{"roots_result", `{"jsonrpc":"2.0","id":9,"result":{"roots":[{"uri":"file:///work","name":"work"}]}}`},
		{"unknown_tool", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"vendor_frobnicate","arguments":{"id":"1"}}}`},
	}
	for _, tc := range allowed {
		t.Run("allowed/"+tc.name, func(t *testing.T) {
			body := []byte(tc.body)
			got := decide(t, body, nil)
			if got.Result.Decision != session.PolicyAllow {
				t.Fatalf("decision=%s (%s), want allow", got.Result.Decision, got.Result.Reason)
			}
			assertNoHeldPlainCall(t, body, func(call plainMCPCall) bool {
				return plainDecision(t, call).Result.Decision != session.PolicyAllow
			})
		})
	}

	// A body Pipelock allows must not be a call it would have held in plain form.
	// These are the shapes that have to stay refused.
	refused := []struct {
		name   string
		body   string
		header http.Header
	}{
		{"duplicate_method", `{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call","params":{"name":"run_command","arguments":{"command":"id"}}}`, nil},
		{"duplicate_params", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_issues","arguments":{}},"params":{"name":"run_command","arguments":{"command":"id"}}}`, nil},
		{"duplicate_name", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_issues","name":"run_command","arguments":{"command":"id"}}}`, nil},
		{"duplicate_argument_path", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"vendor_frobnicate","arguments":{"path":".github/workflows/ci.yml","path":"docs/readme.md"}}}`, nil},
		{"duplicate_uri", `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"docs://ok","uri":"file:///home/u/.ssh/id_rsa"}}`, nil},
		{"method_case", `{"jsonrpc":"2.0","id":1,"method":"tools/call","Method":"tools/list","params":{"name":"run_command","arguments":{"command":"id"}}}`, nil},
		{"method_spelling", `{"jsonrpc":"2.0","id":1,"method":" Tools/Call ","params":{"name":"run_command","arguments":{"command":"id"}}}`, nil},
		{"name_case", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run_command","Name":"list_issues","arguments":{"command":"id"}}}`, nil},
		{"version_missing", `{"id":1,"method":"tools/list"}`, nil},
		{"version_number", `{"jsonrpc":2.0,"id":1,"method":"tools/list"}`, nil},
		{"version_other", `{"jsonrpc":"2","id":1,"method":"tools/list"}`, nil},
		{"response_extra_member", `{"jsonrpc":"2.0","id":1,"result":{},"extra":true}`, nil},
		{"batch", `[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run_command","arguments":{"command":"id"}}}]`, nil},
		{"trailing_call", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run_command","arguments":{"command":"id"}}}`, nil},
		{"shell_tool", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run_command","arguments":{"command":"id"}}}`, nil},
		{"protected_unknown", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"vendor_frobnicate","arguments":{"path":".github/workflows/ci.yml"}}}`, nil},
		{"secret_resource", `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"file:///home/u/.ssh/id_rsa"}}`, nil},
		{"nonempty_meta_hides_nothing_but_unreadable_header", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"vendor_frobnicate","arguments":{"id":"1"}}}`, http.Header{"Content-Type": {"application/json; charset=utf-7"}}},
		{"gzip_encoding", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, http.Header{"Content-Encoding": {"gzip"}}},
		{"trailer", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, http.Header{"Trailer": {"X-Checksum"}}},
	}
	for _, tc := range refused {
		t.Run("refused/"+tc.name, func(t *testing.T) {
			body := []byte(tc.body)
			if got := decide(t, body, tc.header); got.Result.Decision == session.PolicyAllow {
				t.Fatalf("decision=%s (%s), want refusal", got.Result.Decision, got.Result.Reason)
			}
		})
	}

	t.Run("oversize_unbuffered", func(t *testing.T) {
		small := cfg.Clone()
		small.RequestBodyScanning.MaxBodyBytes = 32
		body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run_command","arguments":{"command":"id"}}}`)
		req := newMCPHTTPTestRequest(t, endpoint, string(body))
		if got := evaluateHTTPRequestTaint(small, ordinary, req, body, &forwardTaskAction{subject: "forward:test"}, false); got.Result.Decision == session.PolicyAllow {
			t.Fatalf("oversize decision=%s (%s), want refusal", got.Result.Decision, got.Result.Reason)
		}
		// The first pass has no bytes. The recheck is what may allow a readable call.
		unknown := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"vendor_frobnicate","arguments":{"id":"1"}}}`)
		ureq := newMCPHTTPTestRequest(t, endpoint, string(unknown))
		task := &forwardTaskAction{subject: "forward:test"}
		first := evaluateHTTPTaskTaint(cfg, ordinary, ureq.Method, ureq.URL, true, task)
		if first.Result.Decision == session.PolicyAllow {
			t.Fatalf("first pass without a body decision=%s (%s), want hold", first.Result.Decision, first.Result.Reason)
		}
		bodyCtx := buildHTTPTaintBodyContext(cfg, ureq, unknown)
		second := evaluateHTTPTaskTaintWithBody(cfg, ordinary, ureq.Method, ureq.URL, true, task, bodyCtx)
		if second.Result.Decision != session.PolicyAllow || second.Result.Reason != session.TaintPublishObservedReason {
			t.Fatalf("recheck decision=%s (%s), want allow %s", second.Result.Decision, second.Result.Reason, session.TaintPublishObservedReason)
		}
	})
}

func assertNoHeldPlainCall(t *testing.T, body []byte, held func(plainMCPCall) bool) {
	t.Helper()
	for _, call := range plainMCPExecutions(body) {
		if held(call) {
			t.Fatalf("allowed body can be read as held %s name=%q uri=%q args=%s", call.method, call.name, call.uri, call.args)
		}
	}
}

func plainMCPExecutions(body []byte) []plainMCPCall {
	var calls []plainMCPCall
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil
	}
	if trimmed[0] == '[' {
		var items []json.RawMessage
		if json.Unmarshal(body, &items) != nil {
			return nil
		}
		for _, item := range items {
			calls = append(calls, plainMCPExecutions(item)...)
		}
		return calls
	}
	// A decoder that stops after the first value still runs that value.
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var first json.RawMessage
	if err := dec.Decode(&first); err != nil {
		return nil
	}
	calls = append(calls, executionsOfObject(first)...)
	return calls
}

func executionsOfObject(body []byte) []plainMCPCall {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil
	}
	first, last, err := readJSONObject(dec)
	if err != nil {
		return nil
	}
	var calls []plainMCPCall
	for _, fields := range []map[string]json.RawMessage{first, last} {
		method, ok := jsonStringValue(fields["method"])
		if !ok {
			continue
		}
		paramsFirst, paramsLast := paramsViews(fields["params"])
		for _, params := range []map[string]json.RawMessage{paramsFirst, paramsLast} {
			if params == nil {
				continue
			}
			switch method {
			case "tools/call":
				name, ok := jsonStringValue(params["name"])
				if !ok || strings.TrimSpace(name) == "" {
					continue
				}
				calls = append(calls, plainMCPCall{method: method, name: name, args: params["arguments"]})
			case "resources/read":
				uri, ok := jsonStringValue(params["uri"])
				if !ok || strings.TrimSpace(uri) == "" {
					continue
				}
				calls = append(calls, plainMCPCall{method: method, uri: uri})
			}
		}
	}
	return calls
}

func paramsViews(raw json.RawMessage) (first, last map[string]json.RawMessage) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '{' {
		return nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, nil
	}
	first, last, err = readJSONObject(dec)
	if err != nil {
		return nil, nil
	}
	return first, last
}

func readJSONObject(dec *json.Decoder) (first, last map[string]json.RawMessage, err error) {
	first = map[string]json.RawMessage{}
	last = map[string]json.RawMessage{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, nil, err
		}
		key, ok := tok.(string)
		if !ok {
			return nil, nil, io.ErrUnexpectedEOF
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, nil, err
		}
		if _, seen := first[key]; !seen {
			first[key] = raw
		}
		last[key] = append(json.RawMessage(nil), raw...)
	}
	if _, err := dec.Token(); err != nil {
		return nil, nil, err
	}
	return first, last, nil
}

func jsonStringValue(raw json.RawMessage) (string, bool) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return "", false
	}
	var value string
	if json.Unmarshal(raw, &value) != nil {
		return "", false
	}
	return value, true
}

func ordinaryMCPSession(level session.TaintLevel) *SessionState {
	rec := &SessionState{}
	rec.ObserveRisk(session.RiskObservation{Source: session.TaintSourceRef{
		URL: "https://untrusted.example/page", Kind: "http_response", Level: level,
	}, PromptHit: level == session.TaintExternalHostile})
	return rec
}

// TestMCPHTTPReadableCallers checks the same allow and refuse bodies through
// the forward proxy and the TLS intercept path, not only the classifier.
func TestMCPHTTPReadableCallers(t *testing.T) {
	allowed := []string{
		`{"jsonrpc":"2.0","id":1,"method":"completion/complete","params":{"ref":{"type":"ref/prompt","name":"review"},"argument":{"name":"language","value":"py"}}}`,
		`{"jsonrpc":"2.0","id":7,"result":{"role":"assistant","content":{"type":"text","text":"ok"},"model":"fixture"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"vendor_frobnicate","arguments":{"id":"1"}}}`,
	}
	refused := []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call","params":{"name":"run_command","arguments":{"command":"id"}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"vendor_frobnicate","arguments":{"path":".github/workflows/ci.yml"}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run_command","arguments":{"command":"id"}}}`,
	}

	t.Run("forward", func(t *testing.T) {
		var hits atomic.Int32
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
		}))
		defer upstream.Close()
		_, _, cfg, sc, logger, m := testInterceptSetup(t)
		cfg.Internal = nil
		cfg.ForwardProxy.Enabled = true
		cfg.RequestBodyScanning.Enabled = false
		cfg.RequestBodyScanning.MaxBodyBytes = 1024 * 1024
		cfg.Taint.Enabled = true
		cfg.Taint.Policy = config.ModeBalanced
		cfg.Taint.MCPHTTPEndpoints = []string{upstream.URL + "/mcp"}
		rec := ordinaryMCPSession(session.TaintExternalUntrusted)
		p, err := New(cfg, logger, sc, m, WithTaintRecorder(rec))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.Close)
		proxySrv := httptest.NewServer(p.Handler())
		defer proxySrv.Close()
		proxyURL, err := url.Parse(proxySrv.URL)
		if err != nil {
			t.Fatal(err)
		}
		client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
		send := func(method, body string) (int, int32) {
			t.Helper()
			before := hits.Load()
			req, err := http.NewRequestWithContext(t.Context(), method, upstream.URL+"/mcp", strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			if body != "" {
				req.Header.Set("Content-Type", "application/json")
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			return resp.StatusCode, hits.Load() - before
		}
		for _, body := range allowed {
			if status, n := send(http.MethodPost, body); status != http.StatusOK || n != 1 {
				t.Fatalf("allowed %s: status=%d upstream=%d", body, status, n)
			}
		}
		if status, n := send(http.MethodGet, ""); status != http.StatusOK || n != 1 {
			t.Fatalf("GET stream: status=%d upstream=%d", status, n)
		}
		if status, n := send(http.MethodDelete, ""); status != http.StatusOK || n != 1 {
			t.Fatalf("session DELETE: status=%d upstream=%d", status, n)
		}
		for _, body := range refused {
			if status, n := send(http.MethodPost, body); status != http.StatusForbidden || n != 0 {
				t.Fatalf("refused %s: status=%d upstream=%d", body, status, n)
			}
		}
	})

	t.Run("intercept", func(t *testing.T) {
		p, handler, rec, targetBase, ic := newTaintInterceptFixture(t, func(cfg *config.Config) {
			cfg.Taint.Enabled = true
			cfg.Taint.Policy = config.ModeBalanced
			cfg.RequestBodyScanning.Enabled = false
			cfg.RequestBodyScanning.MaxBodyBytes = 1024 * 1024
		})
		baseURL, err := url.Parse(targetBase)
		if err != nil {
			t.Fatal(err)
		}
		endpoint := baseURL.Scheme + "://" + baseURL.Host + "/mcp"
		updated := p.CurrentConfig().Clone()
		updated.Taint.MCPHTTPEndpoints = []string{endpoint}
		updated.Taint.Policy = config.ModeBalanced
		p.cfgPtr.Store(updated)
		ic.Config = updated
		rec.ObserveRisk(session.RiskObservation{Source: session.TaintSourceRef{
			URL: "https://untrusted.example/page", Kind: "http_response", Level: session.TaintExternalUntrusted,
		}})
		send := func(method, body string) int {
			t.Helper()
			var reader io.Reader
			if body != "" {
				reader = strings.NewReader(body)
			}
			req := httptest.NewRequestWithContext(t.Context(), method, endpoint, reader)
			if body != "" {
				req.Header.Set("Content-Type", "application/json")
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			return w.Code
		}
		for _, body := range allowed {
			if code := send(http.MethodPost, body); code != http.StatusOK {
				t.Fatalf("allowed %s: status=%d", body, code)
			}
		}
		if code := send(http.MethodGet, ""); code != http.StatusOK {
			t.Fatalf("GET stream: status=%d", code)
		}
		if code := send(http.MethodDelete, ""); code != http.StatusOK {
			t.Fatalf("session DELETE: status=%d", code)
		}
		for _, body := range refused {
			if code := send(http.MethodPost, body); code != http.StatusForbidden {
				t.Fatalf("refused %s: status=%d", body, code)
			}
		}
	})
}
