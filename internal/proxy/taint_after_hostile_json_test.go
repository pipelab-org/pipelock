// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/edition"
	"github.com/luckyPipewrench/pipelock/internal/killswitch"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

func TestAfterHostileJSONFields_InterceptAdversarialMatrix(t *testing.T) {
	future := time.Now().UTC().Add(time.Hour)
	past := time.Now().UTC().Add(-time.Hour)

	const (
		chatHost     = "chat.vendor.example"
		postPath     = "/api/chat.postMessage"
		actionRef    = "publish:post:https://" + chatHost + postPath
		allowedChan  = "D0123456789"
		deniedChan   = "C0999999999"
		allowedTs    = "1700000000.000100"
		otherTs      = "1700000000.000200"
		contentUTF8  = "application/json; charset=utf-8"
		contentPlain = "application/json"
	)

	channelPinned := []config.TaintTrustOverride{{
		Scope:        "action",
		AfterHostile: true,
		ActionMatch:  actionRef,
		JSONFields:   map[string][]string{"channel": {allowedChan}},
		ExpiresAt:    future,
	}}
	threadPinned := []config.TaintTrustOverride{{
		Scope:        "action",
		AfterHostile: true,
		ActionMatch:  actionRef,
		JSONFields: map[string][]string{
			"channel":   {allowedChan},
			"thread_ts": {allowedTs},
		},
		ExpiresAt: future,
	}}
	expiredPinned := []config.TaintTrustOverride{{
		Scope:        "action",
		AfterHostile: true,
		ActionMatch:  actionRef,
		JSONFields:   map[string][]string{"channel": {allowedChan}},
		ExpiresAt:    past,
	}}

	for _, bodyScanEnabled := range []bool{true, false} {
		scanName := "bodyscan_on"
		if !bodyScanEnabled {
			scanName = "bodyscan_off"
		}
		for _, level := range []session.TaintLevel{session.TaintExternalHostile, session.TaintExternalUntrusted} {
			wantReason := session.TaintTrustOverrideAfterHostile
			wantBlockSubstr := "task_approval_unavailable"
			if level == session.TaintExternalUntrusted {
				wantReason = "taint_trust_override"
				wantBlockSubstr = "external_publish_after_untrusted_external_exposure"
			}

			t.Run(scanName+"/"+level.String(), func(t *testing.T) {
				cases := []struct {
					name        string
					overrides   []config.TaintTrustOverride
					path        string
					contentType string
					extraHeader map[string]string
					addTrailer  bool
					maxBody     int
					body        string
					wantStatus  int
					wantCalls   int32
					wantSubstr  string
				}{
					{
						name:        "in_scope_channel_allowed",
						overrides:   channelPinned,
						path:        postPath,
						contentType: contentUTF8,
						body:        `{"channel":"` + allowedChan + `","thread_ts":"` + allowedTs + `","text":"status update"}`,
						wantStatus:  http.StatusOK,
						wantCalls:   1,
					},
					{
						name:        "in_scope_channel_and_thread_allowed",
						overrides:   threadPinned,
						path:        postPath,
						contentType: contentUTF8,
						body:        `{"channel":"` + allowedChan + `","thread_ts":"` + allowedTs + `","text":"threaded reply"}`,
						wantStatus:  http.StatusOK,
						wantCalls:   1,
					},
					{
						name:        "out_of_scope_channel_denied",
						overrides:   channelPinned,
						path:        postPath,
						contentType: contentPlain,
						body:        `{"channel":"` + deniedChan + `","text":"wrong channel"}`,
						wantStatus:  http.StatusForbidden,
						wantCalls:   0,
						wantSubstr:  wantBlockSubstr,
					},
					{
						name:        "out_of_scope_thread_denied",
						overrides:   threadPinned,
						path:        postPath,
						contentType: contentPlain,
						body:        `{"channel":"` + allowedChan + `","thread_ts":"` + otherTs + `","text":"wrong thread"}`,
						wantStatus:  http.StatusForbidden,
						wantCalls:   0,
						wantSubstr:  wantBlockSubstr,
					},
					{
						name:        "missing_thread_ts_on_thread_pin_denied",
						overrides:   threadPinned,
						path:        postPath,
						contentType: contentPlain,
						body:        `{"channel":"` + allowedChan + `","text":"top-level message"}`,
						wantStatus:  http.StatusForbidden,
						wantCalls:   0,
						wantSubstr:  wantBlockSubstr,
					},
					{
						name:        "missing_channel_denied",
						overrides:   channelPinned,
						path:        postPath,
						contentType: contentPlain,
						body:        `{"text":"no channel"}`,
						wantStatus:  http.StatusForbidden,
						wantCalls:   0,
						wantSubstr:  wantBlockSubstr,
					},
					{
						name:        "non_string_channel_denied",
						overrides:   channelPinned,
						path:        postPath,
						contentType: contentPlain,
						body:        `{"channel":["` + allowedChan + `"],"text":"array channel"}`,
						wantStatus:  http.StatusForbidden,
						wantCalls:   0,
						wantSubstr:  wantBlockSubstr,
					},
					{
						name:        "duplicate_channel_key_denied",
						overrides:   channelPinned,
						path:        postPath,
						contentType: contentPlain,
						body:        `{"channel":"` + allowedChan + `","channel":"` + deniedChan + `","text":"dup"}`,
						wantStatus:  http.StatusForbidden,
						wantCalls:   0,
						wantSubstr:  wantBlockSubstr,
					},
					{
						name:        "case_aliased_channel_key_denied",
						overrides:   channelPinned,
						path:        postPath,
						contentType: contentPlain,
						body:        `{"channel":"` + allowedChan + `","Channel":"` + deniedChan + `","text":"alias"}`,
						wantStatus:  http.StatusForbidden,
						wantCalls:   0,
						wantSubstr:  wantBlockSubstr,
					},
					{
						name:        "trailing_json_object_denied",
						overrides:   channelPinned,
						path:        postPath,
						contentType: contentPlain,
						body:        `{"channel":"` + allowedChan + `","text":"ok"}{"channel":"` + deniedChan + `"}`,
						wantStatus:  http.StatusForbidden,
						wantCalls:   0,
						wantSubstr: func() string {
							if bodyScanEnabled {
								return "multiple JSON values"
							}
							return wantBlockSubstr
						}(),
					},
					{
						name:        "malformed_json_denied",
						overrides:   channelPinned,
						path:        postPath,
						contentType: contentPlain,
						body:        `{"channel":"` + allowedChan + `",`,
						wantStatus:  http.StatusForbidden,
						wantCalls:   0,
						wantSubstr: func() string {
							if bodyScanEnabled {
								return "decoding JSON body for DLP"
							}
							return wantBlockSubstr
						}(),
					},
					{
						name:        "form_encoded_body_denied",
						overrides:   channelPinned,
						path:        postPath,
						contentType: "application/x-www-form-urlencoded",
						body:        `channel=` + allowedChan + `&text=hi`,
						wantStatus:  http.StatusForbidden,
						wantCalls:   0,
						wantSubstr:  wantBlockSubstr,
					},
					{
						name:        "method_override_header_denied",
						overrides:   channelPinned,
						path:        postPath,
						contentType: contentPlain,
						extraHeader: map[string]string{"X-HTTP-Method-Override": http.MethodDelete},
						body:        `{"channel":"` + allowedChan + `","text":"override"}`,
						wantStatus:  http.StatusForbidden,
						wantCalls:   0,
						wantSubstr:  wantBlockSubstr,
					},
					{
						name:        "trailer_header_denied",
						overrides:   channelPinned,
						path:        postPath,
						contentType: contentPlain,
						addTrailer:  true,
						body:        `{"channel":"` + allowedChan + `","text":"trailer"}`,
						wantStatus:  http.StatusForbidden,
						wantCalls:   0,
					},
					{
						name:        "different_endpoint_denied",
						overrides:   channelPinned,
						path:        "/api/chat.delete",
						contentType: contentPlain,
						body:        `{"channel":"` + allowedChan + `","ts":"` + allowedTs + `"}`,
						wantStatus:  http.StatusForbidden,
						wantCalls:   0,
						wantSubstr:  wantBlockSubstr,
					},
					{
						name:        "oversized_body_denied",
						overrides:   channelPinned,
						path:        postPath,
						contentType: contentPlain,
						maxBody:     64,
						body:        `{"channel":"` + allowedChan + `","text":"` + strings.Repeat("a", 128) + `"}`,
						wantStatus:  http.StatusForbidden,
						wantCalls:   0,
					},
					{
						name:        "expired_override_denied",
						overrides:   expiredPinned,
						path:        postPath,
						contentType: contentPlain,
						body:        `{"channel":"` + allowedChan + `","text":"expired"}`,
						wantStatus:  http.StatusForbidden,
						wantCalls:   0,
						wantSubstr:  wantBlockSubstr,
					},
				}

				for _, tc := range cases {
					t.Run(tc.name, func(t *testing.T) {
						maxBody := 64 * 1024
						if tc.maxBody > 0 {
							maxBody = tc.maxBody
						}
						p, _, rec, _, ic := newTaintInterceptFixture(t, func(cfg *config.Config) {
							cfg.RequestBodyScanning.Enabled = bodyScanEnabled
							cfg.RequestBodyScanning.MaxBodyBytes = maxBody
							cfg.Taint.Enabled = true
							cfg.Taint.Policy = config.ModeBalanced
							cfg.Taint.TrustOverrides = tc.overrides
						})
						receipts := newReceiptProxyHelperWithMetrics(t, p.metrics)
						receipts.emitSessionOpen(t)
						p.receiptEmitterPtr.Store(receipts.emitter)
						ic.TargetHost = chatHost
						ic.TargetPort = "443"
						taintTransportExposure(t, rec, p.CurrentConfig(), level)

						var upstreamCalls atomic.Int32
						var gotBody string
						handler := newInterceptHandler(ic, roundTripperFunc(func(r *http.Request) (*http.Response, error) {
							upstreamCalls.Add(1)
							b, _ := io.ReadAll(r.Body)
							gotBody = string(b)
							return &http.Response{
								StatusCode: http.StatusOK,
								Header:     http.Header{"Content-Type": {"application/json"}},
								Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
								Request:    r,
							}, nil
						}))

						req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+chatHost+tc.path, strings.NewReader(tc.body))
						req.Header.Set("Content-Type", tc.contentType)
						for k, v := range tc.extraHeader {
							req.Header.Set(k, v)
						}
						if tc.addTrailer {
							req.Trailer = http.Header{"X-Check": nil}
							req.ContentLength = -1
						}
						w := httptest.NewRecorder()
						handler.ServeHTTP(w, req)

						if w.Code != tc.wantStatus || upstreamCalls.Load() != tc.wantCalls {
							t.Fatalf("status=%d calls=%d body=%q, want status=%d calls=%d",
								w.Code, upstreamCalls.Load(), w.Body.String(), tc.wantStatus, tc.wantCalls)
						}
						if tc.wantSubstr != "" && !strings.Contains(w.Body.String(), tc.wantSubstr) {
							t.Fatalf("body=%q, want substring %q", w.Body.String(), tc.wantSubstr)
						}
						if tc.wantStatus == http.StatusOK {
							if gotBody != tc.body {
								t.Fatalf("upstream body = %q, want %q", gotBody, tc.body)
							}
							assertVerifiedTaintOverrideReceipt(t, receipts, wantReason)
						}
					})
				}
			})
		}
	}
}

func TestAfterHostileJSONFields_ForwardHTTPAndRedirectAndUserinfo(t *testing.T) {
	future := time.Now().UTC().Add(time.Hour)
	var upstreamCalls atomic.Int32
	upstream := newIPv4Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	targetURL := upstream.URL + "/api/chat.postMessage"
	actionRef := "publish:post:" + targetURL

	for _, bodyScanEnabled := range []bool{true, false} {
		name := "bodyscan_on"
		if !bodyScanEnabled {
			name = "bodyscan_off"
		}
		for _, level := range []session.TaintLevel{session.TaintExternalHostile, session.TaintExternalUntrusted} {
			t.Run(name+"/"+level.String(), func(t *testing.T) {
				upstreamCalls.Store(0)
				p, _, rec, _, _ := newTaintInterceptFixture(t, func(cfg *config.Config) {
					cfg.ForwardProxy.Enabled = true
					cfg.RequestBodyScanning.Enabled = bodyScanEnabled
					cfg.RequestBodyScanning.MaxBodyBytes = 64 * 1024
					cfg.Taint.Enabled = true
					cfg.Taint.Policy = config.ModeBalanced
					cfg.Taint.TrustOverrides = []config.TaintTrustOverride{{
						Scope:        "action",
						AfterHostile: true,
						ActionMatch:  actionRef,
						JSONFields:   map[string][]string{"channel": {"D0123456789"}},
						ExpiresAt:    future,
					}}
					cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8"}
				})
				WithTaintRecorder(rec)(p)
				taintTransportExposure(t, rec, p.CurrentConfig(), level)

				handler := p.buildHandler(http.NewServeMux())
				allowedReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, targetURL, strings.NewReader(`{"channel":"D0123456789","text":"hello"}`))
				allowedReq.Header.Set("Content-Type", "application/json; charset=utf-8")
				allowedW := httptest.NewRecorder()
				handler.ServeHTTP(allowedW, allowedReq)
				if allowedW.Code != http.StatusOK || upstreamCalls.Load() != 1 {
					t.Fatalf("allowed forward request: status=%d calls=%d body=%q", allowedW.Code, upstreamCalls.Load(), allowedW.Body.String())
				}

				deniedReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, targetURL, strings.NewReader(`{"channel":"C0999999999","text":"wrong"}`))
				deniedReq.Header.Set("Content-Type", "application/json")
				deniedW := httptest.NewRecorder()
				handler.ServeHTTP(deniedW, deniedReq)
				if deniedW.Code != http.StatusForbidden || upstreamCalls.Load() != 1 {
					t.Fatalf("denied forward request: status=%d calls=%d body=%q", deniedW.Code, upstreamCalls.Load(), deniedW.Body.String())
				}
			})
		}
	}

	// Userinfo URLs and automatic redirects must stay ineligible even when the
	// JSON body matches an after_hostile json_fields override.
	cfg := config.Defaults()
	cfg.Taint.Enabled = true
	cfg.Taint.Policy = config.ModeBalanced
	cfg.Taint.TrustOverrides = []config.TaintTrustOverride{{
		Scope:        "action",
		AfterHostile: true,
		ActionMatch:  "publish:post:https://chat.vendor.example/api/chat.postMessage",
		JSONFields:   map[string][]string{"channel": {"D0123456789"}},
		ExpiresAt:    future,
	}}
	sess := &SessionState{}
	observeHTTPResponseFindings(sess, cfg, "https://untrusted.vendor.example/page", "text/html", "forward_response", []session.HostileFindingKind{session.FindingDLP})

	raw := []byte(`{"channel":"D0123456789","text":"hi"}`)
	userinfoReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://user:pass@chat.vendor.example/api/chat.postMessage", bytes.NewReader(raw))
	userinfoReq.Header.Set("Content-Type", "application/json")
	if got := evaluateHTTPRequestTaint(cfg, sess, userinfoReq, raw, &forwardTaskAction{}, false); got.Result.Decision == session.PolicyAllow {
		t.Fatalf("userinfo request allowed under after_hostile json_fields: %+v", got.Result)
	}

	normalReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://chat.vendor.example/api/chat.postMessage", bytes.NewReader(raw))
	normalReq.Header.Set("Content-Type", "application/json")
	if got := evaluateHTTPRequestTaint(cfg, sess, normalReq, raw, &forwardTaskAction{}, true); got.Result.Decision == session.PolicyAllow {
		t.Fatalf("automatic redirect allowed under after_hostile json_fields: %+v", got.Result)
	}

	// Bodyless evaluation (such as reverse proxy) must fail closed.
	if got := evaluateHTTPTaskTaint(cfg, sess, http.MethodPost, mustParseURL(t, "https://chat.vendor.example/api/chat.postMessage"), true, &forwardTaskAction{}); got.Result.Decision == session.PolicyAllow {
		t.Fatalf("bodyless evaluation allowed after_hostile json_fields: %+v", got.Result)
	}
}

func TestAfterHostileJSONFields_IndependentControlsStillEnforce(t *testing.T) {
	future := time.Now().UTC().Add(time.Hour)
	const (
		chatHost  = "chat.vendor.example"
		postPath  = "/api/chat.postMessage"
		actionRef = "publish:post:https://" + chatHost + postPath
	)
	override := []config.TaintTrustOverride{{
		Scope:        "action",
		AfterHostile: true,
		ActionMatch:  actionRef,
		JSONFields:   map[string][]string{"channel": {"D0123456789"}},
		ExpiresAt:    future,
	}}

	t.Run("body_dlp_blocks_secret_in_pinned_channel", func(t *testing.T) {
		p, _, rec, _, ic := newTaintInterceptFixture(t, func(cfg *config.Config) {
			cfg.RequestBodyScanning.Enabled = true
			cfg.RequestBodyScanning.Action = config.ActionBlock
			cfg.RequestBodyScanning.MaxBodyBytes = 64 * 1024
			cfg.Taint.Enabled = true
			cfg.Taint.Policy = config.ModeBalanced
			cfg.Taint.TrustOverrides = override
		})
		ic.TargetHost = chatHost
		ic.TargetPort = "443"
		taintTransportExposure(t, rec, p.CurrentConfig(), session.TaintExternalHostile)

		var calls atomic.Int32
		handler := newInterceptHandler(ic, roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			calls.Add(1)
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"ok":true}`)), Request: r}, nil
		}))
		fakeSecret := "AKIA" + "IOSFODNN7EXAMPLE"
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+chatHost+postPath,
			strings.NewReader(`{"channel":"D0123456789","text":"key=`+fakeSecret+`"}`))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)

		if w.Code != http.StatusForbidden || calls.Load() != 0 {
			t.Fatalf("secret in pinned channel: status=%d calls=%d body=%q, want 403/0", w.Code, calls.Load(), w.Body.String())
		}
	})

	t.Run("request_policy_blocks_pinned_channel", func(t *testing.T) {
		p, _, rec, _, ic := newTaintInterceptFixture(t, func(cfg *config.Config) {
			cfg.RequestBodyScanning.Enabled = true
			cfg.RequestBodyScanning.MaxBodyBytes = 64 * 1024
			cfg.Taint.Enabled = true
			cfg.Taint.Policy = config.ModeBalanced
			cfg.Taint.TrustOverrides = override
			cfg.RequestPolicy.Enabled = true
			cfg.RequestPolicy.Rules = []config.RequestPolicyRule{{
				Name:   "deny-chat-post",
				Action: config.ActionBlock,
				Route: config.RequestPolicyRoute{
					Hosts:        []string{chatHost},
					Methods:      []string{http.MethodPost},
					PathPrefixes: []string{postPath},
				},
			}}
		})
		ic.TargetHost = chatHost
		ic.TargetPort = "443"
		taintTransportExposure(t, rec, p.CurrentConfig(), session.TaintExternalHostile)

		var calls atomic.Int32
		handler := newInterceptHandler(ic, roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			calls.Add(1)
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"ok":true}`)), Request: r}, nil
		}))
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+chatHost+postPath,
			strings.NewReader(`{"channel":"D0123456789","text":"blocked by request policy"}`))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)

		if w.Code != http.StatusForbidden || calls.Load() != 0 {
			t.Fatalf("request_policy block: status=%d calls=%d body=%q, want 403/0", w.Code, calls.Load(), w.Body.String())
		}
	})

	t.Run("kill_switch_blocks_pinned_channel", func(t *testing.T) {
		p, _, rec, _, ic := newTaintInterceptFixture(t, func(cfg *config.Config) {
			cfg.RequestBodyScanning.Enabled = true
			cfg.RequestBodyScanning.MaxBodyBytes = 64 * 1024
			cfg.Taint.Enabled = true
			cfg.Taint.Policy = config.ModeBalanced
			cfg.Taint.TrustOverrides = override
			cfg.KillSwitch.Enabled = true
		})
		ks := killswitch.New(p.CurrentConfig())
		p.ks = ks
		ic.KillSwitch = ks
		ic.TargetHost = chatHost
		ic.TargetPort = "443"
		taintTransportExposure(t, rec, p.CurrentConfig(), session.TaintExternalHostile)

		var calls atomic.Int32
		handler := newInterceptHandler(ic, roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			calls.Add(1)
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"ok":true}`)), Request: r}, nil
		}))
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+chatHost+postPath,
			strings.NewReader(`{"channel":"D0123456789","text":"blocked by kill switch"}`))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)

		if w.Code == http.StatusOK || calls.Load() != 0 {
			t.Fatalf("kill switch block: status=%d calls=%d body=%q, want non-200/0", w.Code, calls.Load(), w.Body.String())
		}
	})
}

func TestAfterHostileJSONFields_PreSendRecheckAndProfileReload(t *testing.T) {
	future := time.Now().UTC().Add(time.Hour)
	const target = "https://chat.vendor.example/api/chat.postMessage"
	const actionRef = "publish:post:" + target

	baseCfg := config.Defaults()
	baseCfg.RequestBodyScanning.Enabled = true
	baseCfg.RequestBodyScanning.MaxBodyBytes = 64 * 1024
	baseCfg.Taint.Enabled = true
	baseCfg.Taint.Policy = config.ModeBalanced
	baseCfg.Taint.TrustOverrides = []config.TaintTrustOverride{{
		Scope:        "action",
		AfterHostile: true,
		ActionMatch:  actionRef,
		JSONFields:   map[string][]string{"channel": {"D0123456789"}},
		ExpiresAt:    future,
	}}

	narrowedOtherChan := baseCfg.Clone()
	narrowedOtherChan.Taint.TrustOverrides[0].JSONFields = map[string][]string{"channel": {"D9999999999"}}

	smallerLimit := baseCfg.Clone()
	smallerLimit.RequestBodyScanning.MaxBodyBytes = 10

	strictAgentCfg := baseCfg.Clone()
	strictAgentCfg.Taint.TrustOverrides = nil

	payload := []byte(`{"channel":"D0123456789","text":"release recheck"}`)
	makeReq := func() *http.Request {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, target, bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		return req
	}

	sess := &SessionState{}
	observeHTTPResponseFindings(sess, baseCfg, "https://untrusted.vendor.example/page", "text/html", "forward_response", []session.HostileFindingKind{session.FindingDLP})

	admitted := evaluateHTTPRequestTaint(baseCfg, sess, makeReq(), payload, &forwardTaskAction{}, false)
	if admitted.Result.Decision != session.PolicyAllow || admitted.Result.Reason != session.TaintTrustOverrideAfterHostile {
		t.Fatalf("admitted = %+v, want allow/%s", admitted.Result, session.TaintTrustOverrideAfterHostile)
	}

	p := &Proxy{}
	p.cfgPtr.Store(baseCfg)
	p.editionPtr.Store(&editionSnapshot{Edition: &namedProfileTestEdition{
		fallback: &edition.ResolvedAgent{Name: edition.ProfileDefault, Config: baseCfg, Budget: edition.NoopBudget},
		profiles: map[string]*edition.ResolvedAgent{
			"worker":       {Name: "worker", Config: baseCfg.Clone(), Budget: edition.NoopBudget},
			"strict-agent": {Name: "strict-agent", Config: strictAgentCfg, Budget: edition.NoopBudget},
		},
	}})

	bodyCtx := buildHTTPTaintBodyContext(baseCfg, makeReq(), payload)
	if !p.afterHostileOverrideCurrentForProfile("worker", admitted, bodyCtx) {
		t.Fatal("worker should stay authorized when its live profile retains the matching json_fields override")
	}
	if p.afterHostileOverrideCurrentForProfile("strict-agent", admitted, bodyCtx) {
		t.Fatal("strict-agent must not inherit the global after_hostile json_fields override")
	}
	if p.afterHostileOverrideCurrentForProfile("worker", admitted, nil) {
		t.Fatal("missing bodyCtx must fail closed on after_hostile json_fields release check")
	}

	// Reload worker profile to pin a different channel while global still allows D0123456789.
	p.editionPtr.Store(&editionSnapshot{Edition: &namedProfileTestEdition{
		fallback: &edition.ResolvedAgent{Name: edition.ProfileDefault, Config: baseCfg, Budget: edition.NoopBudget},
		profiles: map[string]*edition.ResolvedAgent{
			"worker":       {Name: "worker", Config: narrowedOtherChan, Budget: edition.NoopBudget},
			"strict-agent": {Name: "strict-agent", Config: strictAgentCfg, Budget: edition.NoopBudget},
		},
	}})
	if p.afterHostileOverrideCurrentForProfile("worker", admitted, bodyCtx) {
		t.Fatal("reloading worker json_fields to a different channel must fail release check")
	}

	ic := &InterceptContext{
		Proxy:         p,
		Config:        baseCfg,
		taintConfig:   baseCfg,
		Agent:         "worker",
		Profile:       "worker",
		taintRecorder: sess,
		taint:         admitted,
	}
	if reason := recheckInterceptTaint(ic, makeReq(), payload); reason != session.TaskApprovalStale {
		t.Fatalf("intercept recheck after channel revocation: reason=%q, want %q", reason, session.TaskApprovalStale)
	}

	// Tightening max_body_bytes below payload size on reload must also fail closed.
	p.editionPtr.Store(&editionSnapshot{Edition: &namedProfileTestEdition{
		fallback: &edition.ResolvedAgent{Name: edition.ProfileDefault, Config: baseCfg, Budget: edition.NoopBudget},
		profiles: map[string]*edition.ResolvedAgent{
			"worker": {Name: "worker", Config: smallerLimit, Budget: edition.NoopBudget},
		},
	}})
	if p.afterHostileOverrideCurrentForProfile("worker", admitted, bodyCtx) {
		t.Fatal("tightening max_body_bytes below body size on reload must fail closed")
	}
}
