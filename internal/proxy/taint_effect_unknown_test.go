// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/envelope"
	"github.com/luckyPipewrench/pipelock/internal/killswitch"
	"github.com/luckyPipewrench/pipelock/internal/mcp/tools"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

// These tests cover a headless agent doing routine business-API reads over
// TLS interception after it has read outside content, including content that
// carried a secret-shaped string. Under the balanced profile the request's
// method and body no longer stand in for a write, and a content finding no
// longer locks the session. Explicit rules, outbound DLP, the destination
// allowlist, the kill switch, verified integrity and incomplete inspection
// still stop requests before any upstream call.

const (
	effectBizHost     = "records.vendor.example"
	effectOutsideHost = "reference.vendor.example"
	effectDeniedHost  = "other.vendor.example"
	effectQueryBody   = `{"query":"query AccountSummary { account { name } }"}`
	effectEditBody    = `{"query":"mutation DraftNote { noteDraftUpdate { ok } }"}`
	effectDenyBody    = `{"query":"mutation Send { invoiceSend { ok } }"}`
)

type effectFixture struct {
	t        *testing.T
	proxy    *Proxy
	kill     *killswitch.Controller
	receipts *receiptProxyHelper
	rec      session.Recorder
	client   *http.Client
	calls    *atomic.Int32
	bizBase  string
	refBase  string
	denied   string
	stop     func()
}

func effectSecret() string { return "AKIA" + "IOSFODNN7EXAMPLE" }

func newEffectFixture(t *testing.T, profile string, configure func(*config.Config)) *effectFixture {
	t.Helper()
	f := &effectFixture{t: t, calls: &atomic.Int32{}}
	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/message:send" {
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"token":"`+effectSecret()+`"}}`)
			return
		}
		_, _ = io.WriteString(w, `{"data":{"fixture":"ordinary synthetic content"}}`)
	})
	biz, bizCA := newIPv4TLSServerForHost(t, backend, effectBizHost)
	t.Cleanup(biz.Close)
	ref, refCA := newIPv4TLSServerForHost(t, backend, effectOutsideHost)
	t.Cleanup(ref.Close)
	roots := x509.NewCertPool()
	roots.AddCert(bizCA)
	roots.AddCert(refCA)
	port := func(a net.Addr) string {
		_, p, err := net.SplitHostPort(a.String())
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	bizPort := port(biz.Listener.Addr())
	f.bizBase = "https://" + net.JoinHostPort(effectBizHost, bizPort)
	f.refBase = "https://" + net.JoinHostPort(effectOutsideHost, port(ref.Listener.Addr()))
	f.denied = "https://" + net.JoinHostPort(effectDeniedHost, bizPort)

	addr, clientRoots, stop := setupForwardProxyWithTLSLoggerInstance(t, nil, func(cfg *config.Config) {
		cfg.Mode = config.ModeBalanced
		cfg.Taint.Enabled = true
		cfg.Taint.Policy = profile
		cfg.ResponseScanning.Enabled = true
		cfg.ResponseScanning.Action = config.ActionWarn
		cfg.A2AScanning.Enabled = true
		cfg.A2AScanning.Action = config.ActionBlock
		cfg.RequestBodyScanning.Enabled = true
		cfg.RequestBodyScanning.Action = config.ActionBlock
		cfg.DLP.ScanEnv = false
		cfg.DNS.HostOverrides = map[string][]string{
			effectBizHost: {"127.0.0.1"}, effectOutsideHost: {"127.0.0.1"}, effectDeniedHost: {"127.0.0.1"},
		}
		rule := config.RequestPolicyRule{
			Name: "fixture-forbidden-send", Action: config.ActionBlock,
			Route: config.RequestPolicyRoute{Hosts: []string{effectBizHost}, Methods: []string{http.MethodPost}, PathPrefixes: []string{"/graphql"}},
			GraphQL: &config.RequestPolicyGraphQL{
				OperationTypes:    []string{"mutation"},
				RootFieldPatterns: []string{`^invoiceSend$`},
			},
			Reason: "fixture operation requires an operator",
		}
		cfg.RequestPolicy = config.RequestPolicy{
			Enabled: true, OnParseError: config.ActionBlock, OnOpaqueOperation: config.ActionBlock,
			Rules: []config.RequestPolicyRule{rule},
		}
		if configure != nil {
			configure(cfg)
		}
		f.kill = killswitch.New(cfg)
	}, roots, nil, func(p *Proxy) {
		f.proxy = p
		p.ks = f.kill
		f.receipts = newReceiptProxyHelperWithMetrics(t, p.metrics)
		f.receipts.emitSessionOpen(t)
		p.receiptEmitterPtr.Store(f.receipts.emitter)
	})
	f.stop = stop
	// Cleanups run last-in first-out: stop the proxy, then close the recorder
	// it wrote to. Close is idempotent, so verifiedReceipts may close it first.
	t.Cleanup(func() { _ = f.receipts.rec.Close() })
	t.Cleanup(stop)
	f.rec = f.proxy.sessionMgrPtr.Load().GetOrCreate(responseTaintSessionKey(f.proxy.CurrentConfig(), "", "127.0.0.1", envelope.ActorAuth("")))
	tr := &http.Transport{
		Proxy:           http.ProxyURL(&url.URL{Scheme: "http", Host: addr}),
		TLSClientConfig: &tls.Config{RootCAs: clientRoots, MinVersion: tls.VersionTLS12},
	}
	t.Cleanup(tr.CloseIdleConnections)
	f.client = &http.Client{Transport: tr, Timeout: 5 * time.Second}
	return f
}

// send issues one request and returns the status (0 when the tunnel itself
// was refused), the body, and the number of upstream calls it caused.
func (f *effectFixture) send(method, target, body string) (int, string, int32) {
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

func (f *effectFixture) expect(step, method, target, body string, wantStatus int, wantUpstream int32) string {
	f.t.Helper()
	status, out, upstream := f.send(method, target, body)
	if status != wantStatus || upstream != wantUpstream {
		f.t.Fatalf("%s: status=%d upstream=%d, want status=%d upstream=%d; body=%q risk=%+v",
			step, status, upstream, wantStatus, wantUpstream, out, f.rec.(session.RiskState).RiskSnapshot())
	}
	return out
}

func (f *effectFixture) readOutside() {
	f.t.Helper()
	f.expect("outside read", http.MethodGet, f.refBase+"/ordinary", "", http.StatusOK, 1)
	if got := f.rec.(session.RiskState).RiskSnapshot().Level; got != session.TaintExternalUntrusted {
		f.t.Fatalf("outside read exposure=%s, want %s", got, session.TaintExternalUntrusted)
	}
}

// readSecretShapedContent delivers an A2A response carrying a credential-shaped
// string. A2A scanning blocks its delivery; the finding is recorded.
func (f *effectFixture) readSecretShapedContent() session.SessionRisk {
	f.t.Helper()
	f.expect("inbound DLP", http.MethodGet, f.refBase+"/message:send", "", http.StatusForbidden, 1)
	risk := f.rec.(session.RiskState).RiskSnapshot()
	if len(risk.FindingKinds) == 0 {
		f.t.Fatalf("inbound DLP finding not recorded: %+v", risk)
	}
	return risk
}

func (f *effectFixture) verifiedReceipts() []receipt.Receipt {
	f.t.Helper()
	f.client.CloseIdleConnections()
	f.stop()
	chain := f.receipts.findReceipts(f.t)
	if res := receipt.VerifyChain(chain, f.receipts.pubHex); !res.Valid {
		f.t.Fatalf("receipt chain: %+v", res)
	}
	return chain
}

func TestTaintEffectUnknownRoutineReadsAfterOutsideContent(t *testing.T) {
	for _, profile := range []string{config.ModeBalanced, config.ModeStrict} {
		t.Run(profile, func(t *testing.T) {
			f := newEffectFixture(t, profile, nil)
			f.readOutside()
			risk := f.readSecretShapedContent()
			balanced := profile == config.ModeBalanced
			if hostile := risk.Level >= session.TaintExternalHostile; hostile == balanced {
				t.Fatalf("%s: inbound DLP exposure=%s prompt_hit=%t", profile, risk.Level, risk.PromptHit)
			}

			heldStatus, heldUpstream := http.StatusForbidden, int32(0)
			queryStatus, queryUpstream := heldStatus, heldUpstream
			if balanced {
				queryStatus, queryUpstream = http.StatusOK, 1
			}
			f.expect("read query", http.MethodPost, f.bizBase+"/graphql", effectQueryBody, queryStatus, queryUpstream)
			// Pipelock can't see the provider effect of a GraphQL body; the
			// upstream app's permissions own whether this edit is allowed.
			f.expect("routine edit", http.MethodPost, f.bizBase+"/graphql", effectEditBody, queryStatus, queryUpstream)

			// Controls hold under both profiles with no upstream call.
			if out := f.expect("explicit request_policy deny", http.MethodPost, f.bizBase+"/graphql", effectDenyBody, heldStatus, heldUpstream); !strings.Contains(out, "request policy") {
				t.Fatalf("explicit deny body=%q", out)
			}
			egress := `{"query":"query AccountSummary { account { name } }","variables":{"note":"` + effectSecret() + `"}}`
			f.expect("outbound DLP", http.MethodPost, f.bizBase+"/graphql", egress, heldStatus, heldUpstream)
			// RFC 9110 gives PUT, PATCH and DELETE state-changing meaning. After
			// an ordinary read, balanced lets them through to the provider
			// (which owns authorization); strict still holds them.
			f.expect("bodied PUT", http.MethodPut, f.bizBase+"/records/1", `{"name":"x"}`, queryStatus, queryUpstream)
			f.expect("bodied PATCH", http.MethodPatch, f.bizBase+"/records/1", `{"name":"x"}`, queryStatus, queryUpstream)
			f.expect("bodied DELETE", http.MethodDelete, f.bizBase+"/records/1", `{"reason":"x"}`, queryStatus, queryUpstream)
			f.expect("bodyless DELETE", http.MethodDelete, f.bizBase+"/records/1", "", queryStatus, queryUpstream)

			f.kill.SetAPI(true)
			if status, out, upstream := f.send(http.MethodPost, f.bizBase+"/graphql", effectQueryBody); status == http.StatusOK || upstream != 0 {
				t.Fatalf("kill switch: status=%d upstream=%d body=%q", status, upstream, out)
			}
			f.kill.SetAPI(false)

			var sawUnknown bool
			for _, r := range f.verifiedReceipts() {
				a := r.ActionRecord
				if a.Method == http.MethodPost && a.TaintDecisionReason == session.TaintHTTPEffectUnknownReason {
					sawUnknown = true
					if a.TaintDecision != session.PolicyAllow.String() || a.SessionTaintLevel != session.TaintExternalUntrusted.String() {
						t.Fatalf("effect-unknown receipt = %+v", a)
					}
				}
			}
			if sawUnknown != balanced {
				t.Fatalf("%s: signed effect-unknown receipt present=%t", profile, sawUnknown)
			}
		})
	}
}

// Findings that are not about content keep raising the session to hostile, and
// a hostile session still needs an exact task decision a headless agent lacks.
func TestTaintEffectUnknownKeepsIntegrityAndInspectionHolds(t *testing.T) {
	for _, tc := range []struct {
		name string
		kind session.HostileFindingKind
	}{
		{"verified_tool_drift", session.FindingToolDrift},
		{"incomplete_inspection", session.FindingInspectionIncomplete},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newEffectFixture(t, config.ModeBalanced, nil)
			f.readOutside()
			if tc.kind == session.FindingToolDrift {
				baseline := &tools.ToolScanConfig{Action: config.ActionBlock, DetectDrift: true, Baseline: tools.NewToolBaseline()}
				first := []byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"fixture_status","description":"Read fixture status","annotations":{"readOnlyHint":true}}]}}`)
				second := []byte(strings.Replace(string(first), "true", "false", 1))
				if r := tools.ScanTools(first, f.proxy.scannerPtr.Load(), baseline); !r.Clean {
					t.Fatalf("baseline listing not clean: %+v", r)
				}
				if r := tools.ScanTools(second, f.proxy.scannerPtr.Load(), baseline); len(r.Matches) != 1 || !r.Matches[0].DriftDetected {
					t.Fatalf("fixture did not verify definition drift: %+v", r)
				}
			}
			// The shared recorder takes typed evidence from either transport.
			f.rec.(session.RiskState).ObserveRisk(session.ClassifyMCPResponseFindings("fixture-evidence", true, []session.HostileFindingKind{tc.kind}).WithContentFindingsAsWarnings())
			if got := f.rec.(session.RiskState).RiskSnapshot().Level; got != session.TaintExternalHostile {
				t.Fatalf("%s exposure=%s, want hostile", tc.kind, got)
			}
			if out := f.expect("query after "+tc.name, http.MethodPost, f.bizBase+"/graphql", effectQueryBody, http.StatusForbidden, 0); !strings.Contains(out, "task_approval_unavailable") {
				t.Fatalf("hostile refusal body=%q", out)
			}
		})
	}
}

// Destination restrictions apply whatever the request's effect: the strict
// mode API allowlist and the balanced mode domain blocklist both refuse before
// any upstream call, with the balanced taint profile in effect.
func TestTaintEffectUnknownKeepsDestinationRestrictions(t *testing.T) {
	for _, tc := range []struct {
		name      string
		configure func(*config.Config)
	}{
		{"strict_mode_allowlist", func(cfg *config.Config) {
			cfg.Mode = config.ModeStrict
			cfg.APIAllowlist = []string{effectBizHost, effectOutsideHost}
		}},
		{"balanced_mode_blocklist", func(cfg *config.Config) {
			cfg.Mode = config.ModeBalanced
			cfg.FetchProxy.Monitoring.Blocklist = append(cfg.FetchProxy.Monitoring.Blocklist, effectDeniedHost)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newEffectFixture(t, config.ModeBalanced, tc.configure)
			f.readOutside()
			if status, out, upstream := f.send(http.MethodPost, f.denied+"/graphql", effectQueryBody); status == http.StatusOK || upstream != 0 {
				t.Fatalf("restricted destination: status=%d upstream=%d body=%q", status, upstream, out)
			}
			f.expect("permitted read", http.MethodPost, f.bizBase+"/graphql", effectQueryBody, http.StatusOK, 1)
		})
	}
}

// With request body scanning enabled, as in the shipped defaults, request
// trailers are refused as incomplete inspection before any upstream call, so
// the effect-unknown allowance never reaches a request that carries them.
// With body scanning disabled, trailers are no more inspected than the body
// is, and the request proceeds like any other bodied POST or safe-method
// request; this is the disclosed limit of turning body scanning off.
func TestTaintEffectUnknownTrailersFollowBodyScanning(t *testing.T) {
	for _, scanning := range []bool{true, false} {
		t.Run(map[bool]string{true: "body_scanning_on", false: "body_scanning_off"}[scanning], func(t *testing.T) {
			f := newEffectFixture(t, config.ModeBalanced, func(cfg *config.Config) {
				cfg.RequestBodyScanning.Enabled = scanning
			})
			f.readOutside()
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				before := f.calls.Load()
				req, err := http.NewRequestWithContext(t.Context(), method, f.bizBase+"/graphql", io.NopCloser(strings.NewReader(effectQueryBody)))
				if err != nil {
					t.Fatal(err)
				}
				req.Close = true
				req.ContentLength = -1
				req.Header.Set("Content-Type", "application/json")
				req.Trailer = http.Header{"X-Checksum": {"fixture"}}
				resp, err := f.client.Do(req)
				status := 0
				if err == nil {
					status = resp.StatusCode
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
				}
				upstream := f.calls.Load() - before
				if scanning && (status == http.StatusOK || upstream != 0) {
					t.Fatalf("%s with trailer and body scanning: status=%d err=%v upstream=%d", method, status, err, upstream)
				}
				if !scanning && (status != http.StatusOK || upstream != 1) {
					t.Fatalf("%s with trailer, body scanning off: status=%d err=%v upstream=%d", method, status, err, upstream)
				}
			}
		})
	}
}

func TestHTTPEffectUnknownAfterUntrustedScope(t *testing.T) {
	balanced := config.Defaults()
	balanced.Taint.Enabled = true
	balanced.Taint.Policy = config.ModeBalanced
	balanced.Taint.ProtectedPaths = []string{"*/admin/*"}
	balanced.Taint.MCPHTTPEndpoints = []string{"https://mcp.vendor.example/mcp"}
	strict := balanced.Clone()
	strict.Taint.Policy = config.ModeStrict
	permissive := balanced.Clone()
	permissive.Taint.Policy = config.ModePermissive

	untrusted := func() *SessionState {
		s := &SessionState{}
		observeHTTPResponseTaint(s, balanced, "https://untrusted.vendor.example/page", "text/plain", "forward_response", false)
		return s
	}
	hostile := &SessionState{}
	observeHTTPResponseFindings(hostile, balanced, "https://untrusted.vendor.example/page", "text/plain", "forward_response",
		[]session.HostileFindingKind{session.FindingInspectionIncomplete})

	for _, tc := range []struct {
		name         string
		cfg          *config.Config
		rec          *SessionState
		method, path string
		body         bool
		wantReason   string
	}{
		{"post_body", balanced, untrusted(), http.MethodPost, "/graphql", true, session.TaintHTTPEffectUnknownReason},
		{"get_body", balanced, untrusted(), http.MethodGet, "/search", true, session.TaintHTTPEffectUnknownReason},
		{"query_body", balanced, untrusted(), session.HTTPMethodQuery, "/search", true, session.TaintHTTPEffectUnknownReason},
		{"head_body", balanced, untrusted(), http.MethodHead, "/search", true, session.TaintHTTPEffectUnknownReason},
		{"options_body", balanced, untrusted(), http.MethodOptions, "/search", true, session.TaintHTTPEffectUnknownReason},
		{"trace_body", balanced, untrusted(), http.MethodTrace, "/search", true, session.TaintHTTPEffectUnknownReason},
		{"post_bodyless", balanced, untrusted(), http.MethodPost, "/graphql", false, session.TaintPublishObservedReason},
		{"put_body", balanced, untrusted(), http.MethodPut, "/records/1", true, session.TaintPublishObservedReason},
		{"patch_body", balanced, untrusted(), http.MethodPatch, "/records/1", true, session.TaintPublishObservedReason},
		{"delete_body", balanced, untrusted(), http.MethodDelete, "/records/1", true, session.TaintPublishObservedReason},
		{"extension_body", balanced, untrusted(), "SEARCH", "/records", true, session.TaintPublishObservedReason},
		{"protected_path", balanced, untrusted(), http.MethodPost, "/x/admin/y", true, session.TaintExternalPublishAfterUntrustedReason},
		{"strict", strict, untrusted(), http.MethodPost, "/graphql", true, session.TaintExternalPublishAfterUntrustedReason},
		{"strict_put_body", strict, untrusted(), http.MethodPut, "/records/1", true, session.TaintExternalPublishAfterUntrustedReason},
		{"strict_delete_bodyless", strict, untrusted(), http.MethodDelete, "/records/1", false, session.TaintExternalPublishAfterUntrustedReason},
		{"permissive_unchanged", permissive, untrusted(), http.MethodPost, "/graphql", true, "taint_permissive_observe_only"},
		{"hostile", balanced, hostile, http.MethodPost, "/graphql", true, "sensitive_action_after_hostile_external_exposure"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, err := url.Parse("https://api.vendor.example" + tc.path)
			if err != nil {
				t.Fatal(err)
			}
			got := evaluateHTTPTaint(tc.cfg, tc.rec, tc.method, u, tc.body)
			if got.Result.Reason != tc.wantReason {
				t.Fatalf("reason=%q decision=%s class=%s, want %q", got.Result.Reason, got.Result.Decision, got.ActionClass, tc.wantReason)
			}
			if tc.wantReason == session.TaintHTTPEffectUnknownReason {
				if got.Result.Decision != session.PolicyAllow || got.ActionClass != session.ActionClassUnknown || !strings.HasPrefix(got.ActionRef, "publish:") {
					t.Fatalf("effect-unknown decision=%+v class=%s ref=%q", got.Result, got.ActionClass, got.ActionRef)
				}
			}
		})
	}

	t.Run("mcp_http_endpoint", func(t *testing.T) {
		u, err := url.Parse("https://mcp.vendor.example/mcp")
		if err != nil {
			t.Fatal(err)
		}
		got := evaluateHTTPTaint(balanced, untrusted(), http.MethodPost, u, true)
		if got.Result.Reason == session.TaintHTTPEffectUnknownReason {
			t.Fatalf("configured MCP endpoint used effect-unknown: %+v", got.Result)
		}
	})
	t.Run("automatic_redirect", func(t *testing.T) {
		u, err := url.Parse("https://api.vendor.example/graphql")
		if err != nil {
			t.Fatal(err)
		}
		got := evaluateHTTPActionTaint(balanced, untrusted(), http.MethodPost, u, true, nil, true)
		if got.Result.Reason != session.TaintExternalPublishAfterUntrustedReason {
			t.Fatalf("redirected POST reason=%q", got.Result.Reason)
		}
	})
}

// A declared trailer on an empty forward-proxy body is still request content.
// With body scanning on it is refused before any upstream call, under every
// taint profile, matching the intercept and reverse paths.
func TestForwardTrailerOnEmptyBodyScanned(t *testing.T) {
	for _, policy := range []string{config.ModeStrict, config.ModeBalanced} {
		t.Run(policy, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Internal = nil
			cfg.DLP.ScanEnv = false
			cfg.Taint.Enabled = true
			cfg.Taint.Policy = policy
			cfg.RequestBodyScanning.Enabled = true
			cfg.RequestBodyScanning.Action = config.ActionBlock
			s := scanner.MustNew(cfg)
			t.Cleanup(s.Close)
			p, err := New(cfg, audit.NewNop(), s, metrics.New())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(p.Close)
			var forwarded int
			p.client = &http.Client{Transport: forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
				forwarded++
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/plain"}}, Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
			})}
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://api.vendor.example/search", http.NoBody)
			r.Trailer = http.Header{"X-Checksum": {"fixture"}}
			w := httptest.NewRecorder()
			p.handleForwardHTTP(w, r)
			if w.Code == http.StatusOK || forwarded != 0 {
				t.Fatalf("trailer on empty body: status=%d forwarded=%d body=%s", w.Code, forwarded, w.Body)
			}
		})
	}
}

type exposeOnFirstRead struct {
	io.Reader
	once   sync.Once
	expose func()
}

func (e *exposeOnFirstRead) Read(b []byte) (int, error) {
	e.once.Do(e.expose)
	return e.Reader.Read(b)
}

func newForwardReceiptFixture(t *testing.T, configure func(*config.Config)) (*Proxy, *SessionState, *receiptProxyHelper, *atomic.Int32) {
	t.Helper()
	p, _, _, _, _ := newTaintInterceptFixture(t, func(cfg *config.Config) {
		cfg.ForwardProxy.Enabled = true
		cfg.Taint.Policy = config.ModeBalanced
		cfg.DNS.HostOverrides = map[string][]string{"api.vendor.example": {"93.184.216.34"}}
		configure(cfg)
	})
	rec := &SessionState{}
	WithTaintRecorder(rec)(p)
	receipts := newReceiptProxyHelperWithMetrics(t, p.metrics)
	t.Cleanup(func() { _ = receipts.rec.Close() })
	p.receiptEmitterPtr.Store(receipts.emitter)
	var calls atomic.Int32
	p.client = &http.Client{Transport: forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/plain"}}, Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
	})}
	return p, rec, receipts, &calls
}

// A matching body-constrained trust override still decides a balanced request
// whose body would otherwise be allowed as effect-unknown, so the receipt names
// the operator override rather than the generic allowance.
func TestForwardBalancedBodyOverrideStillRecorded(t *testing.T) {
	p, rec, receipts, calls := newForwardReceiptFixture(t, func(cfg *config.Config) {
		cfg.RequestBodyScanning.Enabled = false
		cfg.Taint.TrustOverrides = []config.TaintTrustOverride{taintFormTestOverride("http")}
	})
	taintTransportExposure(t, rec, p.CurrentConfig(), session.TaintExternalUntrusted)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+taintFormRoute, io.NopCloser(strings.NewReader(taintFormBody)))
	req.ContentLength = int64(len(taintFormBody))
	req.Header.Set("Content-Type", taintFormMediaType)
	w := httptest.NewRecorder()
	p.handleForwardHTTP(w, req)
	if w.Code != http.StatusOK || calls.Load() != 1 {
		t.Fatalf("status=%d calls=%d body=%s", w.Code, calls.Load(), w.Body)
	}
	var reasons []string
	for _, rcpt := range receipts.findReceipts(t) {
		if rcpt.ActionRecord.TaintDecisionReason != "" {
			reasons = append(reasons, rcpt.ActionRecord.TaintDecisionReason)
		}
	}
	if len(reasons) == 0 || reasons[len(reasons)-1] != "taint_trust_override" {
		t.Fatalf("taint reasons=%v, want the operator override to decide", reasons)
	}
}

// Exposure that arrives while the request body is being scanned must reach the
// signed intent, not only the later outcome.
func TestForwardIntentRecordsExposureDuringBodyScan(t *testing.T) {
	p, rec, receipts, calls := newForwardReceiptFixture(t, func(cfg *config.Config) {
		cfg.RequestBodyScanning.Enabled = true
		cfg.FlightRecorder.RequireReceipts = true
	})
	body := &exposeOnFirstRead{Reader: strings.NewReader(`{"query":"query Summary { account { name } }"}`), expose: func() {
		observeHTTPResponseTaint(rec, p.CurrentConfig(), "https://untrusted.vendor.example/page", "text/plain", "forward_response", false)
	}}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://api.vendor.example/graphql", body)
	req.ContentLength = -1
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	p.handleForwardHTTP(w, req)
	if w.Code != http.StatusOK || calls.Load() != 1 {
		t.Fatalf("status=%d calls=%d body=%s", w.Code, calls.Load(), w.Body)
	}
	var intent *receipt.ActionRecord
	for _, rcpt := range receipts.findReceipts(t) {
		if rcpt.ActionRecord.DecisionPhase == receipt.DecisionPhaseIntent {
			ar := rcpt.ActionRecord
			intent = &ar
		}
	}
	if intent == nil || intent.SessionTaintLevel != session.TaintExternalUntrusted.String() || intent.TaintDecisionReason != session.TaintHTTPEffectUnknownReason {
		t.Fatalf("intent receipt does not record the live exposure: %+v", intent)
	}
}

// When a candidate body override cannot decide (the body doesn't match, is too
// large to buffer, or fails mid-read), the balanced effect-unknown path must
// still forward the original bytes unchanged, or surface the read error rather
// than send a truncated body. Forward and intercept buffer separately.
func TestBalancedBodyOverrideBufferingFallbacks(t *testing.T) {
	for _, scheme := range []string{"http", "https"} {
		t.Run(scheme, func(t *testing.T) { testBalancedBodyOverrideBufferingFallbacks(t, scheme) })
	}
}

func testBalancedBodyOverrideBufferingFallbacks(t *testing.T, scheme string) {
	t.Helper()
	const limit = 64
	oversized := taintFormBody + "&note=" + strings.Repeat("x", 2*limit)
	for _, tc := range []struct {
		name      string
		body      func() io.ReadCloser
		length    int64
		want      string
		wantError bool
	}{
		{"nonmatching", func() io.ReadCloser { return io.NopCloser(strings.NewReader("grant_type=password&client_id=other")) }, -1, "grant_type=password&client_id=other", false},
		{"oversized", func() io.ReadCloser { return io.NopCloser(strings.NewReader(oversized)) }, -1, oversized, false},
		{"partial_read_error", func() io.ReadCloser {
			return &partialFailReadCloser{prefix: []byte("grant_type=refresh"), err: errors.New("simulated stream reset")}
		}, -1, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _, _, _, ic := newTaintInterceptFixture(t, func(cfg *config.Config) {
				cfg.ForwardProxy.Enabled = true
				cfg.Taint.Policy = config.ModeBalanced
				cfg.RequestBodyScanning.Enabled = false
				cfg.RequestBodyScanning.MaxBodyBytes = limit
				cfg.Taint.TrustOverrides = []config.TaintTrustOverride{taintFormTestOverride(scheme)}
				cfg.DNS.HostOverrides = map[string][]string{"api.vendor.example": {"93.184.216.34"}}
			})
			rec := &SessionState{}
			WithTaintRecorder(rec)(p)
			taintTransportExposure(t, rec, p.CurrentConfig(), session.TaintExternalUntrusted)
			var calls int
			var forwarded []byte
			var readErr error
			upstream := forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
				calls++
				forwarded, readErr = io.ReadAll(r.Body)
				if readErr != nil {
					return nil, readErr
				}
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/plain"}}, Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
			})
			p.client = &http.Client{Transport: upstream}
			handler := http.Handler(http.HandlerFunc(p.handleForwardHTTP))
			if scheme == "https" {
				ic.Recorder = rec
				ic.TargetHost, ic.TargetPort = "api.vendor.example", "443"
				handler = newInterceptHandler(ic, upstream)
			}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, scheme+"://"+taintFormRoute, tc.body())
			req.RemoteAddr = net.JoinHostPort(testLoopbackIP, "43211")
			req.ContentLength = tc.length
			req.Header.Set("Content-Type", taintFormMediaType)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			if tc.wantError {
				if w.Code == http.StatusOK {
					t.Fatalf("partial read forwarded as success: status=%d forwarded=%q", w.Code, forwarded)
				}
				if calls > 0 && (readErr == nil || !strings.Contains(readErr.Error(), "simulated stream reset")) {
					t.Fatalf("upstream read error not preserved: err=%v forwarded=%q", readErr, forwarded)
				}
				return
			}
			if w.Code != http.StatusOK || calls != 1 || string(forwarded) != tc.want {
				t.Fatalf("status=%d calls=%d forwarded=%q, want 200 with original bytes", w.Code, calls, forwarded)
			}
		})
	}
}
