// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/envelope"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	v3 "github.com/luckyPipewrench/pipelock/internal/receipt/v3"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

// After an ordinary outside read, a balanced session no longer holds a
// publish-class request. The provider owns authorization for the write.
// Explicit rules, outbound DLP, hostile exposure and the strict profile
// still refuse before any upstream call.

const (
	ordinaryDriveUploadPath = "/v1.0/me/drive/root:/Folder/File.txt:/content?@microsoft.graph.conflictBehavior=fail"
	ordinaryDriveItemPath   = "/v1.0/drives/drive-1/items/item-1/content"
	ordinaryDrivePatchPath  = "/v1.0/me/drive/items/item-1"
	ordinaryRecordPath      = "/records/1"
	ordinaryPutBody         = `{"name":"x"}`
	ordinaryBlockedStatus   = http.StatusForbidden
	ordinaryOnlyUpstream    = int32(1)
	ordinaryIfMatchHeader   = "If-Match"
	ordinaryIfMatchValue    = `"etag-1"`
)

type ordinaryPublishCase struct {
	name, method, path, body string
	header                   http.Header
}

func ordinaryPublishCases() []ordinaryPublishCase {
	return []ordinaryPublishCase{
		{name: "graph_upload_colon_path", method: http.MethodPut, path: ordinaryDriveUploadPath, body: ordinaryPutBody},
		{name: "graph_content_if_match", method: http.MethodPut, path: ordinaryDriveItemPath, body: ordinaryPutBody, header: http.Header{ordinaryIfMatchHeader: {ordinaryIfMatchValue}}},
		{name: "graph_item_patch", method: http.MethodPatch, path: ordinaryDrivePatchPath, body: ordinaryPutBody},
		{name: "delete_record", method: http.MethodDelete, path: ordinaryRecordPath},
	}
}

// sendHeaders is send with extra request headers.
func (f *effectFixture) sendHeaders(method, target, body string, header http.Header) (int, string, int32) {
	f.t.Helper()
	before := f.calls.Load()
	req, err := http.NewRequestWithContext(f.t.Context(), method, target, strings.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	req.Close = true
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return 0, err.Error(), f.calls.Load() - before
	}
	out, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		f.t.Fatal(err)
	}
	return resp.StatusCode, string(out), f.calls.Load() - before
}

func (f *effectFixture) expectHeaders(step string, c ordinaryPublishCase, body string, wantStatus int, wantUpstream int32) {
	f.t.Helper()
	status, out, upstream := f.sendHeaders(c.method, f.bizBase+c.path, body, c.header)
	if status != wantStatus || upstream != wantUpstream {
		f.t.Fatalf("%s: status=%d upstream=%d, want status=%d upstream=%d; body=%q risk=%+v",
			step, status, upstream, wantStatus, wantUpstream, out, f.rec.(session.RiskState).RiskSnapshot())
	}
}

func (f *effectFixture) makeHostile() {
	f.t.Helper()
	f.rec.(session.RiskState).ObserveRisk(session.ClassifyMCPResponseFindings("fixture-evidence", true,
		[]session.HostileFindingKind{session.FindingInspectionIncomplete}).WithContentFindingsAsWarnings())
	if got := f.rec.(session.RiskState).RiskSnapshot().Level; got != session.TaintExternalHostile {
		f.t.Fatalf("exposure=%s, want hostile", got)
	}
}

func TestTaintOrdinaryReadPublishReachesUpstreamIntercept(t *testing.T) {
	f := newEffectFixture(t, config.ModeBalanced, nil)
	f.readOutside()
	for _, c := range ordinaryPublishCases() {
		f.expectHeaders(c.name, c, c.body, http.StatusOK, ordinaryOnlyUpstream)
		if got := f.rec.(session.RiskState).RiskSnapshot().Level; got != session.TaintExternalUntrusted {
			t.Fatalf("%s: recorded taint level=%s, want %s", c.name, got, session.TaintExternalUntrusted)
		}
	}

	// Controls on the same session, each refused with zero upstream calls.
	secretBody := `{"name":"` + effectSecret() + `"}`
	put := ordinaryPublishCases()[0]
	f.expectHeaders("outbound DLP", put, secretBody, ordinaryBlockedStatus, 0)
	if got := f.rec.(session.RiskState).RiskSnapshot().Level; got != session.TaintExternalUntrusted {
		t.Fatalf("DLP refusal changed exposure to %s", got)
	}

	f.makeHostile()
	f.expectHeaders("PUT after hostile exposure", put, put.body, ordinaryBlockedStatus, 0)

	chain := f.verifiedReceipts()
	counts := map[string]int{}
	for _, r := range chain {
		a := r.ActionRecord
		// A DLP-refused PUT also carries the taint allow, but its verdict is block.
		if a.TaintDecisionReason != session.TaintPublishObservedReason || a.Verdict != config.ActionAllow {
			continue
		}
		if a.TaintDecision != session.PolicyAllow.String() || a.SessionTaintLevel != session.TaintExternalUntrusted.String() {
			t.Fatalf("observed-publish receipt = %+v", a)
		}
		counts[a.Method]++
	}
	for method, want := range map[string]int{http.MethodPut: 2, http.MethodPatch: 1, http.MethodDelete: 1} {
		if counts[method] != want {
			t.Fatalf("signed observed-publish receipts for %s = %d, want %d (all=%v)", method, counts[method], want, counts)
		}
	}
}

func TestTaintOrdinaryReadPublishControlsIntercept(t *testing.T) {
	put := ordinaryPublishCases()[0]
	del := ordinaryPublishCases()[3]

	t.Run("request_policy_deny", func(t *testing.T) {
		f := newEffectFixture(t, config.ModeBalanced, func(cfg *config.Config) {
			cfg.RequestPolicy.Rules = append(cfg.RequestPolicy.Rules, config.RequestPolicyRule{
				Name: "fixture-deny-delete", Action: config.ActionBlock,
				Route:  config.RequestPolicyRoute{Hosts: []string{effectBizHost}, Methods: []string{http.MethodDelete}, PathPrefixes: []string{ordinaryRecordPath}},
				Reason: "fixture deletes require an operator",
			})
		})
		f.readOutside()
		f.expectHeaders("PUT on the same session", put, put.body, http.StatusOK, ordinaryOnlyUpstream)
		status, out, upstream := f.sendHeaders(del.method, f.bizBase+del.path, "", nil)
		if status != ordinaryBlockedStatus || upstream != 0 || !strings.Contains(out, "request policy") {
			t.Fatalf("explicit DELETE deny: status=%d upstream=%d body=%q", status, upstream, out)
		}
	})

	t.Run("strict_profile", func(t *testing.T) {
		f := newEffectFixture(t, config.ModeStrict, nil)
		f.readOutside()
		for _, c := range ordinaryPublishCases() {
			f.expectHeaders("strict "+c.name, c, c.body, ordinaryBlockedStatus, 0)
		}
	})
}

// The forward path (plain HTTP through the proxy) applies the same decision.
func TestTaintOrdinaryReadPublishForward(t *testing.T) {
	type fixture struct {
		p     *Proxy
		rec   *SessionState
		calls *int
	}
	newFixture := func(t *testing.T, policy string, configure func(*config.Config)) fixture {
		t.Helper()
		calls := 0
		p := newForwardBoundaryProxy(t, func(cfg *config.Config) {
			cfg.Taint.Enabled = true
			cfg.Taint.Policy = policy
			cfg.RequestBodyScanning.Enabled = true
			cfg.RequestBodyScanning.Action = config.ActionBlock
			cfg.DLP.ScanEnv = false
			if configure != nil {
				configure(cfg)
			}
		}, forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
			calls++
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"ok":true}`)), Request: r}, nil
		}))
		rec := &SessionState{}
		WithTaintRecorder(rec)(p)
		observeHTTPResponseTaint(rec, p.CurrentConfig(), "http://reference.vendor.example/ordinary", "text/plain", "forward_response", false)
		return fixture{p: p, rec: rec, calls: &calls}
	}
	send := func(t *testing.T, f fixture, c ordinaryPublishCase, body string) (int, int) {
		t.Helper()
		before := *f.calls
		req := httptest.NewRequestWithContext(t.Context(), c.method, "http://api.vendor.example"+c.path, strings.NewReader(body))
		req.RemoteAddr = testRemoteAddr
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, v := range c.header {
			req.Header[k] = v
		}
		w := httptest.NewRecorder()
		f.p.handleForwardHTTP(w, req)
		return w.Code, *f.calls - before
	}

	t.Run("balanced_reaches_upstream", func(t *testing.T) {
		f := newFixture(t, config.ModeBalanced, nil)
		for _, c := range ordinaryPublishCases() {
			if status, upstream := send(t, f, c, c.body); status != http.StatusOK || upstream != 1 {
				t.Fatalf("%s: status=%d upstream=%d, want 200/1", c.name, status, upstream)
			}
			if got := f.rec.RiskSnapshot().Level; got != session.TaintExternalUntrusted {
				t.Fatalf("%s: recorded taint level=%s, want %s", c.name, got, session.TaintExternalUntrusted)
			}
		}
		put := ordinaryPublishCases()[0]
		if status, upstream := send(t, f, put, `{"name":"`+effectSecret()+`"}`); status != ordinaryBlockedStatus || upstream != 0 {
			t.Fatalf("outbound DLP: status=%d upstream=%d, want refusal", status, upstream)
		}
		f.rec.ObserveRisk(session.ClassifyMCPResponseFindings("fixture-evidence", true,
			[]session.HostileFindingKind{session.FindingInspectionIncomplete}).WithContentFindingsAsWarnings())
		if status, upstream := send(t, f, put, put.body); status != ordinaryBlockedStatus || upstream != 0 {
			t.Fatalf("PUT after hostile exposure: status=%d upstream=%d, want refusal", status, upstream)
		}
	})

	t.Run("request_policy_deny", func(t *testing.T) {
		f := newFixture(t, config.ModeBalanced, func(cfg *config.Config) {
			cfg.RequestPolicy = config.RequestPolicy{
				Enabled: true, OnParseError: config.ActionBlock, OnOpaqueOperation: config.ActionBlock,
				Rules: []config.RequestPolicyRule{{
					Name: "fixture-deny-delete", Action: config.ActionBlock,
					Route:  config.RequestPolicyRoute{Hosts: []string{"api.vendor.example"}, Methods: []string{http.MethodDelete}, PathPrefixes: []string{ordinaryRecordPath}},
					Reason: "fixture deletes require an operator",
				}},
			}
		})
		put, del := ordinaryPublishCases()[0], ordinaryPublishCases()[3]
		if status, upstream := send(t, f, put, put.body); status != http.StatusOK || upstream != 1 {
			t.Fatalf("PUT on the same session: status=%d upstream=%d", status, upstream)
		}
		if status, upstream := send(t, f, del, ""); status != ordinaryBlockedStatus || upstream != 0 {
			t.Fatalf("explicit DELETE deny: status=%d upstream=%d, want refusal", status, upstream)
		}
	})

	t.Run("strict_refuses", func(t *testing.T) {
		f := newFixture(t, config.ModeStrict, nil)
		for _, c := range ordinaryPublishCases() {
			if status, upstream := send(t, f, c, c.body); status != ordinaryBlockedStatus || upstream != 0 {
				t.Fatalf("strict %s: status=%d upstream=%d, want refusal", c.name, status, upstream)
			}
		}
	})
}

// A configured MCP HTTP endpoint classifies the JSON-RPC call itself. After an
// ordinary read, balanced lets an unknown or write-named tool call through; a
// hostile session refuses both.
func TestTaintOrdinaryReadMCPHTTPEndpointToolCalls(t *testing.T) {
	const endpoint = "https://mcp.vendor.example/mcp"
	cfg := config.Defaults()
	cfg.Taint.Enabled = true
	cfg.Taint.Policy = config.ModeBalanced
	cfg.Taint.MCPHTTPEndpoints = []string{endpoint}

	bodies := map[string]string{
		"unknown_tool":     `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"vendor_frobnicate","arguments":{"id":"1"}}}`,
		"write_named_tool": `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"create_item","arguments":{"title":"x"}}}`,
	}
	observe := func(level session.TaintLevel) *SessionState {
		rec := &SessionState{}
		rec.ObserveRisk(session.RiskObservation{Source: session.TaintSourceRef{
			URL: "https://untrusted.example/page", Kind: "http_response", Level: level,
		}, PromptHit: level == session.TaintExternalHostile})
		return rec
	}
	for name, body := range bodies {
		t.Run(name, func(t *testing.T) {
			ordinary := observe(session.TaintExternalUntrusted)
			got := evaluateHTTPRequestTaint(cfg, ordinary, newMCPHTTPTestRequest(t, endpoint, body), []byte(body), &forwardTaskAction{subject: "forward:test"}, false)
			if got.Result.Decision != session.PolicyAllow || got.Result.Reason != session.TaintPublishObservedReason || got.Risk.Level != session.TaintExternalUntrusted {
				t.Fatalf("ordinary exposure: class=%s decision=%s (%s) level=%s, want allow %s", got.ActionClass, got.Result.Decision, got.Result.Reason, got.Risk.Level, session.TaintPublishObservedReason)
			}
			hostile := observe(session.TaintExternalHostile)
			got = evaluateHTTPRequestTaint(cfg, hostile, newMCPHTTPTestRequest(t, endpoint, body), []byte(body), &forwardTaskAction{subject: "forward:test"}, false)
			if got.Result.Decision == session.PolicyAllow {
				t.Fatalf("hostile exposure: decision=%s (%s), want refusal", got.Result.Decision, got.Result.Reason)
			}
			strict := cfg.Clone()
			strict.Taint.Policy = config.ModeStrict
			got = evaluateHTTPRequestTaint(strict, observe(session.TaintExternalUntrusted), newMCPHTTPTestRequest(t, endpoint, body), []byte(body), &forwardTaskAction{subject: "forward:test"}, false)
			if got.Result.Decision != session.PolicyAsk {
				t.Fatalf("strict: decision=%s (%s), want ask", got.Result.Decision, got.Result.Reason)
			}
		})
	}
}

// An endpoint whose own path is protected keeps the publish hold for calls the
// classifier recognizes. Reads and protocol messages to it stay available.
func TestTaintOrdinaryReadProtectedMCPHTTPEndpoint(t *testing.T) {
	const endpoint = "https://mcp.vendor.example/protected/mcp"
	cfg := config.Defaults()
	cfg.Taint.Enabled = true
	cfg.Taint.Policy = config.ModeBalanced
	cfg.Taint.MCPHTTPEndpoints = []string{endpoint}
	cfg.Taint.ProtectedPaths = []string{"*/protected/*"}
	for name, tc := range map[string]struct {
		body string
		want session.PolicyDecision
	}{
		"publish":    {`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"create_item","arguments":{"title":"x"}}}`, session.PolicyAsk},
		"unknown":    {`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"vendor_frobnicate","arguments":{"id":"1"}}}`, session.PolicyAsk},
		"read":       {`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_items","arguments":{}}}`, session.PolicyAllow},
		"initialize": {`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`, session.PolicyAllow},
	} {
		t.Run(name, func(t *testing.T) {
			rec := &SessionState{}
			rec.ObserveRisk(session.RiskObservation{Source: session.TaintSourceRef{
				URL: "https://untrusted.example/page", Kind: "http_response", Level: session.TaintExternalUntrusted,
			}})
			got := evaluateHTTPRequestTaint(cfg, rec, newMCPHTTPTestRequest(t, endpoint, tc.body), []byte(tc.body), &forwardTaskAction{subject: "forward:test"}, false)
			if got.Result.Decision != tc.want {
				t.Fatalf("class=%s sensitivity=%s decision=%s (%s), want %s", got.ActionClass, got.Sensitivity, got.Result.Decision, got.Result.Reason, tc.want)
			}
		})
	}
}

// The same two calls through the real forward proxy to a configured endpoint.
func TestTaintOrdinaryReadMCPHTTPEndpointForward(t *testing.T) {
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`)
	}))
	defer upstream.Close()

	_, _, cfg, sc, logger, m := testInterceptSetup(t)
	cfg.Internal = nil
	cfg.ForwardProxy.Enabled = true
	cfg.RequestBodyScanning.MaxBodyBytes = 1024 * 1024
	cfg.Taint.Enabled = true
	cfg.Taint.Policy = config.ModeBalanced
	cfg.Taint.MCPHTTPEndpoints = []string{upstream.URL + "/mcp"}
	rec := &SessionState{}
	rec.ObserveRisk(session.RiskObservation{Source: session.TaintSourceRef{
		URL: "https://untrusted.example/page", Kind: "http_response", Level: session.TaintExternalUntrusted,
	}})
	p, err := New(cfg, logger, sc, m, WithTaintRecorder(rec))
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	t.Cleanup(p.Close)
	proxySrv := httptest.NewServer(p.Handler())
	defer proxySrv.Close()
	proxyURL, err := url.Parse(proxySrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	send := func(body string) (int, int32) {
		t.Helper()
		before := upstreamCalls.Load()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, upstream.URL+"/mcp", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode, upstreamCalls.Load() - before
	}
	calls := []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"vendor_frobnicate","arguments":{"id":"1"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"create_item","arguments":{"title":"x"}}}`,
	}
	for _, body := range calls {
		if status, upstreamN := send(body); status != http.StatusOK || upstreamN != 1 {
			t.Fatalf("ordinary exposure %s: status=%d upstream=%d, want 200/1", body, status, upstreamN)
		}
	}
	if got := rec.RiskSnapshot().Level; got != session.TaintExternalUntrusted {
		t.Fatalf("recorded taint level=%s, want %s", got, session.TaintExternalUntrusted)
	}
	// The same session cannot hide an exec call in a duplicate-key body.
	if status, upstreamN := send(`{"jsonrpc":"2.0","id":3,"method":"tools/list","method":"tools/call","params":{"name":"run_command","arguments":{"command":"id"}}}`); status != http.StatusForbidden || upstreamN != 0 {
		t.Fatalf("ambiguous body: status=%d upstream=%d, want 403/0", status, upstreamN)
	}
	rec.ObserveRisk(session.ClassifyMCPResponseFindings("fixture-evidence", true,
		[]session.HostileFindingKind{session.FindingInspectionIncomplete}).WithContentFindingsAsWarnings())
	for _, body := range calls {
		if status, upstreamN := send(body); status != http.StatusForbidden || upstreamN != 0 {
			t.Fatalf("hostile exposure %s: status=%d upstream=%d, want 403/0", body, status, upstreamN)
		}
	}
}

// Exposure that turns hostile after the first check must still stop a reverse
// request, and an allowed one must record the exposure it was released under.
func TestReverseTaintRecheckedBeforeSendAndRecorded(t *testing.T) {
	for _, tc := range []struct {
		name    string
		hostile bool
	}{{"stays_ordinary", false}, {"turns_hostile", true}} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := reverseParityBaseConfig(t)
			cfg.SessionProfiling.Enabled = true
			cfg.RequestBodyScanning.Enabled = false
			// Reverse writes an allow receipt only when receipts are required.
			cfg.FlightRecorder.RequireReceipts = true
			cfg.CrossRequestDetection.Enabled = true
			cfg.CrossRequestDetection.EntropyBudget.Enabled = true
			cfg.CrossRequestDetection.EntropyBudget.BitsPerWindow = 1 << 20
			cfg.CrossRequestDetection.EntropyBudget.WindowMinutes = 5
			cfg.CrossRequestDetection.EntropyBudget.Action = config.ActionBlock
			cfg.Taint.Enabled = true
			cfg.Taint.Policy = config.ModeBalanced
			var hits atomic.Int32
			rp, p, _, dir, closeRecorder, _ := newReverseParityHarnessWithReceipts(t, cfg, func(w http.ResponseWriter, _ *http.Request) {
				hits.Add(1)
				w.WriteHeader(http.StatusOK)
			})
			rec := p.SessionMgrPtr().Load().GetOrCreate(responseTaintSessionKey(cfg, "", "192.0.2.1", envelope.ActorAuthSelfDeclared))
			observeHTTPResponseTaint(rec, cfg, "https://untrusted.vendor.example/page", "text/html", "forward_response", false)
			// The body is first read after the initial taint check.
			body := &onReadBody{Reader: strings.NewReader(ordinaryPutBody), onRead: func() {
				if tc.hostile {
					rec.ObserveRisk(session.RiskObservation{Source: session.TaintSourceRef{
						URL: "https://untrusted.vendor.example/other", Kind: "forward_response", Level: session.TaintExternalHostile,
					}, PromptHit: true})
				}
			}}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPut, "http://api.vendor.example"+ordinaryRecordPath, body)
			req.ContentLength = int64(len(ordinaryPutBody))
			req.RemoteAddr = testRemoteAddrReverse
			w := httptest.NewRecorder()
			rp.ServeHTTP(w, req)
			if !body.read {
				t.Fatal("fixture body was never read")
			}
			closeRecorder()
			if tc.hostile {
				if w.Code != http.StatusForbidden || hits.Load() != 0 {
					t.Fatalf("status=%d hits=%d body=%s, want refusal before send", w.Code, hits.Load(), w.Body)
				}
				return
			}
			if w.Code != http.StatusOK || hits.Load() != 1 {
				t.Fatalf("status=%d hits=%d body=%s, want allowed", w.Code, hits.Load(), w.Body)
			}
			for _, r := range extractReceiptsFromDir(t, dir) {
				if a := r.ActionRecord; a.Verdict == config.ActionAllow && a.SessionTaintLevel == session.TaintExternalUntrusted.String() && a.TaintDecisionReason == session.TaintPublishObservedReason {
					return
				}
			}
			t.Fatal("no reverse allow receipt records the ordinary exposure")
		})
	}
}

// Exposure recorded while the required allow receipt is written still stops the
// send, and the admitted action closes with a refused outcome.
func TestReverseTaintRecheckedAfterRequiredReceipt(t *testing.T) {
	cfg := reverseParityBaseConfig(t)
	cfg.SessionProfiling.Enabled = true
	cfg.FlightRecorder.RequireReceipts = true
	cfg.Taint.Enabled = true
	cfg.Taint.Policy = config.ModeBalanced
	var hits atomic.Int32
	rp, p, _ := newReverseParityHarness(t, cfg, func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	})
	rec := p.SessionMgrPtr().Load().GetOrCreate(responseTaintSessionKey(cfg, "", "192.0.2.1", envelope.ActorAuthSelfDeclared))
	observeHTTPResponseTaint(rec, cfg, "https://untrusted.vendor.example/page", "text/html", "forward_response", false)
	receipts := newReceiptProxyHelperWithMetrics(t, p.metrics)
	intents := 0
	receipts.emitter = receipt.NewEmitter(receipt.EmitterConfig{
		Recorder: receipts.rec, PrivKey: receipts.priv,
		OnReceipt: func(r *receipt.Receipt) {
			if r.ActionRecord.DecisionPhase != receipt.DecisionPhaseIntent || r.ActionRecord.Verdict != config.ActionAllow {
				return
			}
			intents++
			rec.ObserveRisk(session.RiskObservation{Source: session.TaintSourceRef{
				URL: "https://untrusted.vendor.example/other", Kind: "forward_response", Level: session.TaintExternalHostile,
			}, PromptHit: true})
		},
	})
	var emitter atomic.Pointer[receipt.Emitter]
	emitter.Store(receipts.emitter)
	rp.SetReceiptEmitter(&emitter)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodPut, "http://api.vendor.example"+ordinaryRecordPath, strings.NewReader(ordinaryPutBody))
	req.RemoteAddr = testRemoteAddrReverse
	w := httptest.NewRecorder()
	rp.ServeHTTP(w, req)
	if intents != 1 || w.Code != http.StatusForbidden || hits.Load() != 0 {
		t.Fatalf("intents=%d status=%d hits=%d body=%s, want one intent and a refusal before send", intents, w.Code, hits.Load(), w.Body)
	}
	var admitted string
	settled, refused := false, false
	for _, r := range receipts.findReceipts(t) {
		a := r.ActionRecord
		switch {
		case a.DecisionPhase == receipt.DecisionPhaseIntent && a.Verdict == config.ActionAllow:
			admitted = a.ActionID
		case a.DecisionPhase == receipt.DecisionPhaseOutcome && a.ActionID == admitted:
			settled = strings.Contains(a.Pattern, "status=403") && strings.Contains(a.Pattern, "reason=taint_policy")
		case a.Verdict == config.ActionBlock && a.Layer == "taint_policy":
			refused = true
		}
	}
	if admitted == "" || !settled || !refused {
		t.Fatalf("admitted=%q settled=%v refused=%v, want the intent closed and a taint refusal recorded", admitted, settled, refused)
	}
}

// When the refusal's own receipt can't be recorded, the response must not point
// at the earlier allow receipt.
func TestReverseLateRefusalDropsAllowReceiptHeader(t *testing.T) {
	cfg := reverseParityBaseConfig(t)
	cfg.SessionProfiling.Enabled = true
	cfg.FlightRecorder.RequireReceipts = true
	cfg.Taint.Enabled = true
	cfg.Taint.Policy = config.ModeBalanced
	var hits atomic.Int32
	rp, p, _ := newReverseParityHarness(t, cfg, func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	})
	rec := p.SessionMgrPtr().Load().GetOrCreate(responseTaintSessionKey(cfg, "", "192.0.2.1", envelope.ActorAuthSelfDeclared))
	observeHTTPResponseTaint(rec, cfg, "https://untrusted.vendor.example/page", "text/html", "forward_response", false)
	receipts := newReceiptProxyHelperWithMetrics(t, p.metrics)
	var emitter atomic.Pointer[receipt.Emitter]
	allowed := false
	emitter.Store(receipt.NewEmitter(receipt.EmitterConfig{
		Recorder: receipts.rec, PrivKey: receipts.priv,
		OnReceipt: func(*receipt.Receipt) {
			allowed = true
			emitter.Store(nil)
			rec.ObserveRisk(session.RiskObservation{Source: session.TaintSourceRef{
				URL: "https://untrusted.vendor.example/other", Kind: "forward_response", Level: session.TaintExternalHostile,
			}, PromptHit: true})
		},
	}))
	rp.SetReceiptEmitter(&emitter)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPut, "http://api.vendor.example"+ordinaryRecordPath, strings.NewReader(ordinaryPutBody))
	req.RemoteAddr = testRemoteAddrReverse
	w := httptest.NewRecorder()
	rp.ServeHTTP(w, req)
	if !allowed || w.Code != http.StatusForbidden || hits.Load() != 0 {
		t.Fatalf("allow receipt=%v status=%d hits=%d body=%s, want a late refusal", allowed, w.Code, hits.Load(), w.Body)
	}
	if got := w.Header().Get(blockreason.HeaderRecordedReceipt); got != "" {
		t.Fatalf("refusal points at receipt %q, want none", got)
	}
}

// The v3 receipt path admits inside the transport, so it needs its own check
// between the durable intent and the upstream send.
func TestV3ReverseRecheckedAfterReceiptAdmission(t *testing.T) {
	for _, tc := range []struct {
		name, layer string
		change      func(*SessionState)
		code        blockreason.Reason
	}{
		{name: "unchanged"},
		{name: "turns_hostile", layer: "taint_policy", code: blockreason.AuthorityMismatch, change: func(rec *SessionState) {
			rec.ObserveRisk(session.RiskObservation{Source: session.TaintSourceRef{
				URL: "https://untrusted.vendor.example/other", Kind: "forward_response", Level: session.TaintExternalHostile,
			}, PromptHit: true})
		}},
		{name: "airlocked", layer: "airlock", code: blockreason.AirlockActive, change: func(rec *SessionState) {
			rec.AirlockForScope(adaptiveScopeForHost("127.0.0.1")).ForceSetTier(config.AirlockTierHard)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var rec *SessionState
			opened, written := false, false
			createTemp := func(dir, pattern string) (v3.StreamFile, error) {
				file, err := os.CreateTemp(dir, pattern)
				if err != nil || opened {
					return file, err
				}
				opened = true
				// Write 1 opens the stream; write 2 is the upstream intent.
				return &hookedStreamFile{File: file, at: 2, hook: func() {
					written = true
					if tc.change != nil {
						tc.change(rec)
					}
				}}, nil
			}
			p, writer, dir, keys := newTestV3HTTPProxy(t, TransportReverse, true, createTemp, func(cfg *config.Config) {
				cfg.SessionProfiling.Enabled = true
				cfg.Airlock.Enabled = true
				cfg.Taint.Enabled = true
				cfg.Taint.Policy = config.ModeBalanced
				cfg.DefaultAgentIdentity = ""
				cfg.BindDefaultAgentIdentity = false
			})
			cfg := p.CurrentConfig()
			var hits atomic.Int32
			backend := newIPv4Server(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				hits.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(backend.Close)
			target, err := url.Parse(backend.URL)
			if err != nil {
				t.Fatal(err)
			}
			rp := NewReverseProxy(target, p.ConfigPtr(), p.ScannerPtr(), audit.NewNop(), p.metrics, nil, nil, nil)
			rp.SetOwnerProxy(p)
			rec = p.SessionMgrPtr().Load().GetOrCreate(responseTaintSessionKey(cfg, "", "192.0.2.1", envelope.ActorAuthSelfDeclared))
			observeHTTPResponseTaint(rec, cfg, "https://untrusted.vendor.example/page", "text/html", "forward_response", false)

			req := httptest.NewRequestWithContext(t.Context(), http.MethodPut, "http://api.vendor.example"+ordinaryRecordPath, strings.NewReader(ordinaryPutBody))
			req.RemoteAddr = testRemoteAddrReverse
			w := httptest.NewRecorder()
			rp.ServeHTTP(w, req)
			if !written {
				t.Fatal("fixture never reached the receipt write")
			}
			if tc.change == nil {
				if w.Code != http.StatusOK || hits.Load() != 1 {
					t.Fatalf("status=%d hits=%d body=%s, want allowed", w.Code, hits.Load(), w.Body)
				}
				return
			}
			if w.Code != http.StatusForbidden || hits.Load() != 0 {
				t.Fatalf("status=%d hits=%d body=%s, want refusal before send", w.Code, hits.Load(), w.Body)
			}
			if got := w.Header().Get(blockreason.HeaderReason); got != string(tc.code) {
				t.Fatalf("block reason=%q, want %q", got, tc.code)
			}
			if err := writer.Close(t.Context(), nil); err != nil {
				t.Fatal(err)
			}
			result, err := v3.VerifyPaths(t.Context(), []string{dir}, v3.Options{Directory: true, Keys: keys})
			if err != nil || result.Verdict != "VALID" {
				t.Fatalf("verification: %+v (%v)", result, err)
			}
			intent, refused := "", false
			for _, a := range readV3TransportActions(t, dir) {
				if a.EffectBoundary != boundaryUpstreamSend {
					continue
				}
				switch a.Phase {
				case "intent":
					intent = a.ActionID
				case "outcome":
					refused = a.ActionID == intent && a.OutcomeClass == "not_released" && a.Verdict == config.ActionBlock
				}
			}
			if intent == "" || !refused {
				t.Fatalf("intent=%q refused=%v, want the admitted send closed as refused", intent, refused)
			}
			if got := w.Header().Get(blockreason.HeaderRecordedReceipt); got != intent {
				t.Fatalf("recorded receipt=%q, want the refused action %q", got, intent)
			}
		})
	}
}

// With body scanning off, signing reads the rest of a large body after the
// handler's checks, so a slow upload can outlast them. The last check has to run
// at the send in every receipt mode.
func TestReverseRecheckedAfterSigningReadsBody(t *testing.T) {
	for _, required := range []bool{false, true} {
		t.Run(map[bool]string{false: "best_effort", true: "required"}[required], func(t *testing.T) {
			cfg := reverseParityBaseConfig(t)
			cfg.SessionProfiling.Enabled = true
			cfg.RequestBodyScanning.Enabled = false
			cfg.CrossRequestDetection.Enabled = false
			cfg.FlightRecorder.RequireReceipts = required
			cfg.Taint.Enabled = true
			cfg.Taint.Policy = config.ModeBalanced
			var hits atomic.Int32
			rp, p, _, dir, closeRecorder, _ := newReverseParityHarnessWithReceipts(t, cfg, func(w http.ResponseWriter, _ *http.Request) {
				hits.Add(1)
				w.WriteHeader(http.StatusOK)
			})
			var emitter atomic.Pointer[envelope.Emitter]
			emitter.Store(newReverseSigningTestEmitter(t))
			rp.SetEnvelopeEmitter(&emitter)
			rec := p.SessionMgrPtr().Load().GetOrCreate(responseTaintSessionKey(cfg, "", "192.0.2.1", envelope.ActorAuthSelfDeclared))
			observeHTTPResponseTaint(rec, cfg, "https://untrusted.vendor.example/page", "text/html", "forward_response", false)
			tail := &onReadBody{Reader: strings.NewReader("tail"), onRead: func() {
				rec.ObserveRisk(session.RiskObservation{Source: session.TaintSourceRef{
					URL: "https://untrusted.vendor.example/other", Kind: "forward_response", Level: session.TaintExternalHostile,
				}, PromptHit: true})
			}}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPut, "http://api.vendor.example"+ordinaryRecordPath,
				io.NopCloser(io.MultiReader(strings.NewReader(strings.Repeat("a", maxCEEBodyRead)), tail)))
			req.ContentLength = int64(maxCEEBodyRead + len("tail"))
			req.RemoteAddr = testRemoteAddrReverse
			w := httptest.NewRecorder()
			rp.ServeHTTP(w, req)
			if !tail.read {
				t.Fatal("fixture body was never read")
			}
			if w.Code != http.StatusForbidden || hits.Load() != 0 {
				t.Fatalf("status=%d hits=%d body=%s, want refusal before send", w.Code, hits.Load(), w.Body)
			}
			if got := w.Header().Get(blockreason.HeaderReason); got != string(blockreason.AuthorityMismatch) {
				t.Fatalf("block reason=%q, want %q", got, blockreason.AuthorityMismatch)
			}
			closeRecorder()
			for _, r := range extractReceiptsFromDir(t, dir) {
				if a := r.ActionRecord; a.Verdict == config.ActionBlock && a.Layer == "taint_policy" && a.SessionTaintLevel == session.TaintExternalHostile.String() {
					return
				}
			}
			t.Fatal("no block receipt records the hostile exposure")
		})
	}
}

// Issuer history holds what the upstream receives, so a send refused after its
// receipt was admitted must not be recorded, and a real send is recorded first.
func TestV3ReverseRefusedSendLeavesNoIssuerHistory(t *testing.T) {
	for _, refuse := range []bool{true, false} {
		t.Run(map[bool]string{true: "refused", false: "sent"}[refuse], func(t *testing.T) {
			p, _, _, _ := newTestV3HTTPProxy(t, TransportReverse, true, nil)
			store := newIssuerQueryStore()
			p.issuerCookieRuntime.Store(&issuerCookieRuntime{query: store})
			target, err := url.Parse("https://api.vendor.example/")
			if err != nil {
				t.Fatal(err)
			}
			rp := NewReverseProxy(target, p.ConfigPtr(), p.ScannerPtr(), audit.NewNop(), p.metrics, nil, nil, nil)
			rp.SetOwnerProxy(p)
			entries := func() int {
				store.mu.Lock()
				defer store.mu.Unlock()
				return store.sentEntries
			}
			sends, atSend := 0, 0
			transport := &reverseSigningRoundTripper{rp: rp, base: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
				sends, atSend = sends+1, entries()
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody, Request: req}, nil
			})}
			ctx := context.WithValue(t.Context(), ctxKeyReverseIssuerSend, reverseIssuerSend{cfg: p.CurrentConfig(), agent: "agent-one", clientIP: "192.0.2.1", actorAuth: envelope.ActorAuthBound})
			ctx = context.WithValue(ctx, reverseReceiptEffectKey{}, reverseReceiptEffect{
				owner: p, cfg: p.CurrentConfig(),
				options: receipt.EmitOpts{ActionID: receipt.NewActionID(), Verdict: config.ActionAllow, Transport: TransportReverse, Method: http.MethodGet, Target: "https://api.vendor.example/"},
			})
			ctx = context.WithValue(ctx, reverseSendRecheckKey{}, func() *blockedRequestError {
				if refuse {
					return &blockedRequestError{layer: "taint_policy", reason: "refused", code: blockreason.AuthorityMismatch}
				}
				return nil
			})
			req := httptest.NewRequestWithContext(ctx, http.MethodGet, "https://api.vendor.example/items?seed=483920175566", nil)
			resp, err := transport.RoundTrip(req)
			if resp != nil {
				_ = resp.Body.Close()
			}
			if refuse {
				if err == nil || sends != 0 || entries() != 0 {
					t.Fatalf("err=%v sends=%d history=%d, want a refusal with no history", err, sends, entries())
				}
				return
			}
			if err != nil || sends != 1 || atSend == 0 {
				t.Fatalf("err=%v sends=%d history at send=%d, want history recorded before the send", err, sends, atSend)
			}
		})
	}
}

type hookedStreamFile struct {
	*os.File
	writes, at int
	hook       func()
}

func (f *hookedStreamFile) Write(data []byte) (int, error) {
	f.writes++
	n, err := f.File.Write(data)
	if f.writes == f.at {
		f.hook()
	}
	return n, err
}

const testRemoteAddrReverse = "192.0.2.1:1234"

type onReadBody struct {
	io.Reader
	onRead func()
	read   bool
}

func (b *onReadBody) Read(p []byte) (int, error) {
	if !b.read {
		b.read = true
		b.onRead()
	}
	return b.Reader.Read(p)
}

func (b *onReadBody) Close() error { return nil }

func newReverseSigningTestEmitter(t *testing.T) *envelope.Emitter {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := envelope.NewSigner(envelope.SignerConfig{
		PrivKey: priv, KeyID: config.DefaultEnvelopeSignKeyID,
		SignedComponents: config.DefaultEnvelopeSignedComponents(),
		MaxBodyBytes:     config.DefaultEnvelopeSignMaxBodyBytes,
	})
	if err != nil {
		t.Fatal(err)
	}
	return envelope.NewEmitter(envelope.EmitterConfig{ConfigHash: testEnvelopeConfigHash, Signer: signer})
}
