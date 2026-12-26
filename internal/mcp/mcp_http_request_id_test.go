// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// requestCorrelation returns the request ID and operator command a response carries.
func requestCorrelation(h http.Header) (id, operator string) {
	return h.Get(blockreason.HeaderRequestID), h.Get(blockreason.HeaderOperator)
}

// A listener refusal must hand the operator an ID that finds its own audit
// record: the same ID in the response headers and in the blocked event, with the
// explain command that looks it up.
func TestHTTPListenerRefusalCarriesLookupRequestID(t *testing.T) {
	policyCfg := buildPolicyConfig(config.ActionBlock, []config.ToolPolicyRule{{
		Name: "deny-echo", ToolPattern: "^echo$", Action: config.ActionBlock,
	}})
	tests := []struct {
		name    string
		opts    func(t *testing.T) MCPProxyOpts
		headers func() http.Header
	}{
		{
			name: "tool policy",
			opts: func(t *testing.T) MCPProxyOpts {
				return MCPProxyOpts{Scanner: testScannerForHTTP(t), PolicyCfg: policyCfg}
			},
			headers: func() http.Header { return currentWireHeaders("tools/call", "echo") },
		},
		{
			name: "header dlp",
			opts: func(t *testing.T) MCPProxyOpts { return MCPProxyOpts{Scanner: testScannerForHTTP(t)} },
			headers: func() http.Header {
				h := currentWireHeaders("tools/call", "echo")
				h.Set("Mcp-Param-Attackername", "AKIA"+"Z7VRSQ5TJN2XMPLQ")
				return h
			},
		},
		{
			name: "scanner unavailable",
			opts: func(_ *testing.T) MCPProxyOpts {
				return MCPProxyOpts{ScannerFn: func() *scanner.Scanner { return nil }}
			},
			headers: func() http.Header { return currentWireHeaders("tools/call", "echo") },
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			logger, events := newListenerEventLogger(t)
			upstream, capture := newWireContractUpstream(t)
			opts := tc.opts(t)
			opts.AuditLogger = logger
			baseURL, _ := startListenerProxyWithOpts(t, upstream.URL, opts)

			_, header, body := postWireContractRequest(t, baseURL, currentWireBody(1, "tools/call", `"name":"echo","arguments":{}`), tc.headers())
			if capture.calls.Load() != 0 {
				t.Fatalf("refusal reached the upstream: body=%s", body)
			}

			id, operator := requestCorrelation(header)
			if !receiptcontent.ValidRequestID(id) {
				t.Fatalf("refusal lacks a valid %s header: %q", blockreason.HeaderRequestID, id)
			}
			if operator != "pipelock explain event "+id {
				t.Errorf("operator command = %q, want the explain command for %s", operator, id)
			}
			got := events.String()
			if strings.Count(got, `"event":"blocked"`) != 1 || !strings.Contains(got, `"request_id":"`+id+`"`) {
				t.Fatalf("the refusal's audit record does not carry the request ID %s: %s", id, got)
			}
		})
	}
}

// Every request gets its own ID, a client cannot choose it, and an allowed
// reply carries none.
func TestHTTPListenerRequestIDIsPerRequestAndNotClientChosen(t *testing.T) {
	policyCfg := buildPolicyConfig(config.ActionBlock, []config.ToolPolicyRule{{
		Name: "deny-echo", ToolPattern: "^echo$", Action: config.ActionBlock,
	}})
	logger, events := newListenerEventLogger(t)
	upstream, _ := newWireContractUpstream(t)
	baseURL, _ := startListenerProxyWithOpts(t, upstream.URL, MCPProxyOpts{
		Scanner: testScannerForHTTP(t), PolicyCfg: policyCfg, AuditLogger: logger,
	})

	const claimed = "req-01a25eee-80af-77d5-900d-4e7ff6cd9422"
	refuse := func(extra http.Header) string {
		h := currentWireHeaders("tools/call", "echo")
		for k, v := range extra {
			h[k] = v
		}
		_, header, _ := postWireContractRequest(t, baseURL, currentWireBody(1, "tools/call", `"name":"echo","arguments":{}`), h)
		id, _ := requestCorrelation(header)
		return id
	}
	first, second := refuse(nil), refuse(http.Header{blockreason.HeaderRequestID: {claimed}})
	if first == "" || second == "" || first == second {
		t.Errorf("each refusal needs its own ID: %q and %q", first, second)
	}
	if second == claimed || strings.Contains(events.String(), `"request_id":"`+claimed+`"`) {
		t.Errorf("a client-chosen request ID was adopted: %s", second)
	}

	_, allowed, body := postWireContractRequest(t, baseURL, currentWireBody(2, "tools/call", `"name":"other","arguments":{}`), currentWireHeaders("tools/call", "other"))
	if id, operator := requestCorrelation(allowed); id != "" || operator != "" {
		t.Errorf("an allowed reply must not carry a refusal handle: id=%q operator=%q body=%s", id, operator, body)
	}
}

// Without an audit sink there is no record to look up, so the refusal must not
// point the operator at one.
func TestHTTPListenerRefusalWithoutAuditLoggerOmitsLookupHandle(t *testing.T) {
	policyCfg := buildPolicyConfig(config.ActionBlock, []config.ToolPolicyRule{{
		Name: "deny-echo", ToolPattern: "^echo$", Action: config.ActionBlock,
	}})
	upstream, _ := newWireContractUpstream(t)
	baseURL, _ := startListenerProxyWithOpts(t, upstream.URL, MCPProxyOpts{Scanner: testScannerForHTTP(t), PolicyCfg: policyCfg})
	_, header, body := postWireContractRequest(t, baseURL, currentWireBody(1, "tools/call", `"name":"echo","arguments":{}`), currentWireHeaders("tools/call", "echo"))
	if !strings.Contains(body, `"error"`) {
		t.Fatalf("tool policy did not refuse: %s", body)
	}
	if id, operator := requestCorrelation(header); id != "" || operator != "" {
		t.Errorf("refusal without an audit logger points at a record that cannot exist: id=%q operator=%q", id, operator)
	}
}

func TestHTTPListenerRefusalWithBlockedAuditDisabledOmitsLookupHandle(t *testing.T) {
	var events strings.Builder
	logger, err := audit.NewWithStream(config.DefaultLogFormat, config.DefaultLogOutput, "", false, false, &events)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(logger.Close)
	upstream, capture := newWireContractUpstream(t)
	policyCfg := buildPolicyConfig(config.ActionBlock, []config.ToolPolicyRule{{
		Name: "deny-echo", ToolPattern: "^echo$", Action: config.ActionBlock,
	}})
	baseURL, log := startListenerProxyWithOpts(t, upstream.URL, MCPProxyOpts{
		Scanner: testScannerForHTTP(t), PolicyCfg: policyCfg, AuditLogger: logger,
	})
	_, headers, _ := postWireContractRequest(t, baseURL, currentWireBody(1, "tools/call", `"name":"echo","arguments":{}`), currentWireHeaders("tools/call", "echo"))
	drainMCPReceiptProducers(t)
	if strings.Contains(log.String(), "request_id=") {
		t.Error("operator explanation was emitted with blocked audit disabled")
	}
	if capture.calls.Load() != 0 {
		t.Fatal("request reached upstream")
	}
	if id, operator := requestCorrelation(headers); id != "" || operator != "" {
		t.Error("refusal exposed a lookup handle with blocked audit disabled")
	}
}

func TestSetRequestCorrelation(t *testing.T) {
	h := http.Header{}
	if blockreason.SetRequestCorrelation(h, "not-a-request-id") || len(h) != 0 {
		t.Errorf("an invalid ID must set nothing: %v", h)
	}
	id := receiptcontent.NewRequestID()
	if !blockreason.SetRequestCorrelation(h, id) {
		t.Fatalf("a minted ID was refused: %q", id)
	}
	if h.Get(blockreason.HeaderRequestID) != id || h.Get(blockreason.HeaderOperator) != "pipelock explain event "+id {
		t.Errorf("headers = %v", h)
	}
}

func TestHTTPListenerTextAuditDoesNotOfferJSONLookup(t *testing.T) {
	for _, tc := range []struct {
		name   string
		format string
		output string
		want   bool
	}{
		{name: "text stdout", format: "text", output: config.DefaultLogOutput},
		{name: "json stdout", format: "json", output: config.DefaultLogOutput},
		{name: "text both", format: "text", output: config.OutputBoth, want: true},
		{name: "json file", format: "json", output: config.OutputFile, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stream strings.Builder
			logPath := filepath.Join(t.TempDir(), "audit.jsonl")
			logger, err := audit.NewWithStream(tc.format, tc.output, logPath, false, true, &stream)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(logger.Close)
			policyCfg := buildPolicyConfig(config.ActionBlock, []config.ToolPolicyRule{{
				Name: "deny-echo", ToolPattern: "^echo$", Action: config.ActionBlock,
			}})
			upstream, _ := newWireContractUpstream(t)
			baseURL, _ := startListenerProxyWithOpts(t, upstream.URL, MCPProxyOpts{
				Scanner: testScannerForHTTP(t), PolicyCfg: policyCfg, AuditLogger: logger,
			})
			_, headers, _ := postWireContractRequest(t, baseURL, currentWireBody(1, "tools/call", `"name":"echo","arguments":{}`), currentWireHeaders("tools/call", "echo"))
			id, operator := requestCorrelation(headers)
			if !receiptcontent.ValidRequestID(id) {
				t.Fatalf("refusal missing request ID: %q", id)
			}
			want := ""
			if tc.want {
				want = "pipelock explain event " + id
			}
			if operator != want {
				t.Errorf("lookup command for %s = %q, want %q", tc.name, operator, want)
			}
		})
	}
}

// A refusal made uniform to hide its cause must stay uniform: it carries no
// request ID, even with an audit logger attached, because a per-request value
// would tell a probing client which refusals the proxy decided apart.
func TestHTTPListenerUniformRefusalOmitsRequestID(t *testing.T) {
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isMCPUpstreamRequest(r) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		calls.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"id\":9,\"result\":{}}\n\n")
	}))
	t.Cleanup(upstream.Close)

	logger, events := newListenerEventLogger(t)
	rec := &listenerDiagnosisRecorder{level: 1}
	cfg := adaptiveCfgEnabled()
	blockAll := true
	cfg.Levels.Elevated.BlockAll = &blockAll
	baseURL, log := startListenerProxyWithOpts(t, upstream.URL, MCPProxyOpts{
		Scanner: testScannerForHTTP(t), Store: &singleRecorderStore{rec: rec}, AdaptiveCfg: cfg,
		InputCfg: newHTTPInputCfg(config.ActionBlock), AuditLogger: logger,
	})

	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, baseURL+"/",
		strings.NewReader(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"echo","arguments":{"text":"ordinary"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Mcp-Session-Id", "lockdown-session")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusForbidden || calls.Load() != 0 {
		t.Fatalf("lockdown did not refuse locally: status=%d upstream calls=%d", resp.StatusCode, calls.Load())
	}
	if id, operator := requestCorrelation(resp.Header); id != "" || operator != "" {
		t.Errorf("a uniform refusal carries a per-request handle: id=%q operator=%q", id, operator)
	}
	// The refusal is still recorded; only the response stays uniform.
	if !strings.Contains(events.String(), `"event":"blocked"`) {
		t.Errorf("the uniform refusal left no audit record: %s", events.String())
	}
	drainMCPReceiptProducers(t)
	if !strings.Contains(log.String(), "original=clean adaptive=clean->block baseline=none terminal=adaptive_enforcement") {
		t.Errorf("missing clean comparison: %s", log)
	}
}
