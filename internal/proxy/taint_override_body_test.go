// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"compress/gzip"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("url.Parse(%q) error = %v", raw, err)
	}
	return u
}

func assertVerifiedTaintOverrideReceipt(t *testing.T, receipts *receiptProxyHelper, wantReason string) {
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
		if r.ActionRecord.TaintDecisionReason == wantReason &&
			r.ActionRecord.TaintDecision == session.PolicyAllow.String() &&
			r.ActionRecord.Verdict == config.ActionAllow {
			return
		}
	}
	for i, r := range chain {
		t.Logf("receipt[%d]: target=%q decision=%q reason=%q verdict=%q",
			i, r.ActionRecord.Target, r.ActionRecord.TaintDecision, r.ActionRecord.TaintDecisionReason, r.ActionRecord.Verdict)
	}
	t.Fatalf("no signed receipt found with taint_decision=allow reason=%q", wantReason)
}

func gzipPayload(t *testing.T, data string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write([]byte(data)); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestDecodeHTTPTaintOverrideBodyBound(t *testing.T) {
	body := strings.Repeat("x", 256)
	ctx := &httpTaintBodyContext{
		headers:  http.Header{"Content-Encoding": {"gzip"}},
		rawBody:  gzipPayload(t, body),
		maxBytes: len(body),
	}
	if got, ok := decodeHTTPTaintOverrideBody(ctx); !ok || string(got) != body {
		t.Fatalf("decoding at the limit: size=%d accepted=%t", len(got), ok)
	}
	ctx.maxBytes--
	if got, ok := decodeHTTPTaintOverrideBody(ctx); ok || got != nil {
		t.Fatalf("decoding above the limit: size=%d accepted=%t", len(got), ok)
	}
}

func TestTaintOverrideBodyConstraints_AdversarialMatrix(t *testing.T) {
	t.Parallel()

	future := time.Now().UTC().Add(time.Hour)
	gqlOverride := config.TaintTrustOverride{
		Scope:       "action",
		ActionMatch: "publish:post:https://api.vendor.example/api/graphql",
		GraphQL:     &config.TaintTrustOverrideGraphQL{OperationTypes: []string{"query"}},
		ExpiresAt:   future,
	}
	jsonOverride := config.TaintTrustOverride{
		Scope:       "action",
		ActionMatch: "publish:post:https://chat.vendor.example/api/chat.postMessage",
		JSONFields:  map[string][]string{"channel": {"D0123456789"}},
		ExpiresAt:   future,
	}
	combinedOverride := config.TaintTrustOverride{
		Scope:       "action",
		ActionMatch: "publish:post:https://api.vendor.example/api/graphql",
		GraphQL:     &config.TaintTrustOverrideGraphQL{OperationTypes: []string{"query"}},
		JSONFields:  map[string][]string{"operationName": {"ListJobs"}},
		ExpiresAt:   future,
	}

	tests := []struct {
		name        string
		override    config.TaintTrustOverride
		contentType string
		encoding    string
		extraHeader map[string]string
		hasTrailer  bool
		body        []byte
		bodyMissing bool
		want        bool
	}{
		// GraphQL positive cases
		{
			name:        "graphql_query_allowed",
			override:    gqlOverride,
			contentType: "application/json",
			body:        []byte(`{"query":"query { jobs(first: 25) { nodes { id } } }"}`),
			want:        true,
		},
		{
			name:        "graphql_shorthand_query_allowed",
			override:    gqlOverride,
			contentType: "application/json; charset=utf-8",
			body:        []byte(`{"query":"{ account { id name } }"}`),
			want:        true,
		},
		{
			name:        "graphql_batch_all_queries_allowed",
			override:    gqlOverride,
			contentType: "application/json",
			body:        []byte(`[{"query":"{ a { id } }"},{"query":"query B { b { id } }"}]`),
			want:        true,
		},
		{
			name:        "graphql_gzip_query_allowed",
			override:    gqlOverride,
			contentType: "application/json",
			encoding:    "gzip",
			body:        gzipPayload(t, `{"query":"query { jobs { totalCount } }"}`),
			want:        true,
		},
		// GraphQL fail-closed negative / adversarial cases
		{
			name:        "graphql_mutation_denied",
			override:    gqlOverride,
			contentType: "application/json",
			body:        []byte(`{"query":"mutation { invoiceCreate(input:{}) { invoice { id } } }"}`),
			want:        false,
		},
		{
			name:        "graphql_subscription_denied",
			override:    gqlOverride,
			contentType: "application/json",
			body:        []byte(`{"query":"subscription { jobUpdated { id } }"}`),
			want:        false,
		},
		{
			name:        "graphql_mixed_query_and_mutation_with_operationName_denied",
			override:    gqlOverride,
			contentType: "application/json",
			body:        []byte(`{"query":"query Read { a } mutation Write { b }","operationName":"Read"}`),
			want:        false,
		},
		{
			name:        "graphql_mixed_batch_denied",
			override:    gqlOverride,
			contentType: "application/json",
			body:        []byte(`[{"query":"{ a }"},{"query":"mutation { invoiceSend { id } }"}]`),
			want:        false,
		},
		{
			name:        "graphql_opaque_apq_denied",
			override:    gqlOverride,
			contentType: "application/json",
			body:        []byte(`{"extensions":{"persistedQuery":{"version":1,"sha256Hash":"abcdef"}}}`),
			want:        false,
		},
		{
			name:        "graphql_empty_query_denied",
			override:    gqlOverride,
			contentType: "application/json",
			body:        []byte(`{"query":""}`),
			want:        false,
		},
		{
			name:        "graphql_duplicate_query_key_denied",
			override:    gqlOverride,
			contentType: "application/json",
			body:        []byte(`{"query":"{ a }","query":"mutation { b }"}`),
			want:        false,
		},
		{
			name:        "graphql_case_folded_query_alias_denied",
			override:    gqlOverride,
			contentType: "application/json",
			body:        []byte(`{"Query":"{ a }","query":"mutation { b }"}`),
			want:        false,
		},
		{
			name:        "graphql_non_json_content_type_denied",
			override:    gqlOverride,
			contentType: "text/plain",
			body:        []byte(`{"query":"{ a }"}`),
			want:        false,
		},
		{
			name:        "graphql_utf16_charset_denied",
			override:    gqlOverride,
			contentType: "application/json; charset=utf-16",
			body:        []byte(`{"query":"{ a }"}`),
			want:        false,
		},
		{
			name:        "graphql_corrupt_gzip_denied",
			override:    gqlOverride,
			contentType: "application/json",
			encoding:    "gzip",
			body:        []byte("not-gzip"),
			want:        false,
		},
		{
			name:        "graphql_unsupported_br_encoding_denied",
			override:    gqlOverride,
			contentType: "application/json",
			encoding:    "br",
			body:        []byte(`{"query":"{ a }"}`),
			want:        false,
		},
		{
			name:        "graphql_method_override_header_denied",
			override:    gqlOverride,
			contentType: "application/json",
			extraHeader: map[string]string{"X-HTTP-Method-Override": http.MethodDelete},
			body:        []byte(`{"query":"{ a }"}`),
			want:        false,
		},
		{
			name:        "graphql_trailer_denied",
			override:    gqlOverride,
			contentType: "application/json",
			hasTrailer:  true,
			body:        []byte(`{"query":"{ a }"}`),
			want:        false,
		},
		{
			name:        "graphql_unbuffered_body_denied",
			override:    gqlOverride,
			contentType: "application/json",
			bodyMissing: true,
			want:        false,
		},
		// JSONFields positive cases
		{
			name:        "json_fields_exact_channel_allowed",
			override:    jsonOverride,
			contentType: "application/json",
			body:        []byte(`{"channel":"D0123456789","text":"hello"}`),
			want:        true,
		},
		{
			name:        "json_fields_gzip_channel_allowed",
			override:    jsonOverride,
			contentType: "application/json; charset=UTF-8",
			encoding:    "gzip",
			body:        gzipPayload(t, `{"channel":"D0123456789","text":"hello"}`),
			want:        true,
		},
		// JSONFields fail-closed negative / adversarial cases
		{
			name:        "json_fields_wrong_channel_denied",
			override:    jsonOverride,
			contentType: "application/json",
			body:        []byte(`{"channel":"C_PUBLIC","text":"hello"}`),
			want:        false,
		},
		{
			name:        "json_fields_missing_channel_denied",
			override:    jsonOverride,
			contentType: "application/json",
			body:        []byte(`{"text":"hello"}`),
			want:        false,
		},
		{
			name:        "json_fields_non_string_value_denied",
			override:    jsonOverride,
			contentType: "application/json",
			body:        []byte(`{"channel":["D0123456789"],"text":"hello"}`),
			want:        false,
		},
		{
			name:        "json_fields_duplicate_key_smuggling_denied",
			override:    jsonOverride,
			contentType: "application/json",
			body:        []byte(`{"channel":"C_PUBLIC","channel":"D0123456789","text":"hello"}`),
			want:        false,
		},
		{
			name:        "json_fields_case_alias_smuggling_denied",
			override:    jsonOverride,
			contentType: "application/json",
			body:        []byte(`{"Channel":"C_PUBLIC","channel":"D0123456789","text":"hello"}`),
			want:        false,
		},
		{
			name:        "json_fields_form_encoded_denied",
			override:    jsonOverride,
			contentType: "application/x-www-form-urlencoded",
			body:        []byte(`channel=D0123456789&text=hello`),
			want:        false,
		},
		{
			name:        "json_fields_trailing_object_denied",
			override:    jsonOverride,
			contentType: "application/json",
			body:        []byte(`{"channel":"D0123456789"}{"channel":"C_PUBLIC"}`),
			want:        false,
		},
		{
			name:        "json_fields_array_body_denied",
			override:    jsonOverride,
			contentType: "application/json",
			body:        []byte(`[{"channel":"D0123456789"}]`),
			want:        false,
		},
		// Combined conjunctive predicate
		{
			name:        "combined_both_match_allowed",
			override:    combinedOverride,
			contentType: "application/json",
			body:        []byte(`{"operationName":"ListJobs","query":"query ListJobs { jobs { totalCount } }"}`),
			want:        true,
		},
		{
			name:        "combined_graphql_ok_but_field_mismatch_denied",
			override:    combinedOverride,
			contentType: "application/json",
			body:        []byte(`{"operationName":"Other","query":"query Other { jobs { totalCount } }"}`),
			want:        false,
		},
		{
			name:        "combined_field_ok_but_mutation_denied",
			override:    combinedOverride,
			contentType: "application/json",
			body:        []byte(`{"operationName":"ListJobs","query":"mutation ListJobs { invoiceCreate { id } }"}`),
			want:        false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			headers := make(http.Header)
			if tc.contentType != "" {
				headers.Set("Content-Type", tc.contentType)
			}
			if tc.encoding != "" {
				headers.Set("Content-Encoding", tc.encoding)
			}
			for k, v := range tc.extraHeader {
				headers.Set(k, v)
			}
			ctx := &httpTaintBodyContext{
				headers:     headers,
				hasTrailer:  tc.hasTrailer,
				rawBody:     tc.body,
				bodyPresent: !tc.bodyMissing,
				maxBytes:    1024 * 1024,
			}
			if got := taintOverrideBodyMatches(tc.override, ctx); got != tc.want {
				t.Fatalf("taintOverrideBodyMatches() = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestInterceptTaint_BodyConstrainedOverridesAndHostileImmunity(t *testing.T) {
	future := time.Now().UTC().Add(time.Hour)
	overrides := []config.TaintTrustOverride{
		{
			Scope:       "action",
			ActionMatch: "publish:post:https://llm.vendor.example:8318/v1/chat/completions",
			ExpiresAt:   future,
			GrantedBy:   "operator",
			Reason:      "configured model endpoint",
		},
		{
			Scope:       "action",
			ActionMatch: "publish:post:https://slack.com/api/chat.postMessage",
			JSONFields:  map[string][]string{"channel": {"D0123456789"}},
			ExpiresAt:   future,
			GrantedBy:   "operator",
			Reason:      "operator DM replies only",
		},
		{
			Scope:       "action",
			ActionMatch: "publish:post:https://api.vendor.example/api/graphql",
			GraphQL:     &config.TaintTrustOverrideGraphQL{OperationTypes: []string{"query"}},
			ExpiresAt:   future,
			GrantedBy:   "operator",
			Reason:      "read-only GraphQL preflight",
		},
	}

	for _, bodyScanEnabled := range []bool{true, false} {
		modeName := "body_scan_off"
		if bodyScanEnabled {
			modeName = "body_scan_on"
		}
		t.Run(modeName, func(t *testing.T) {
			for _, level := range []session.TaintLevel{session.TaintExternalUntrusted, session.TaintExternalHostile} {
				t.Run(level.String(), func(t *testing.T) {
					hostile := level == session.TaintExternalHostile
					wantAllowed := http.StatusOK
					wantCallsAllowed := int32(1)
					if hostile {
						wantAllowed = http.StatusForbidden
						wantCallsAllowed = 0
					}

					cases := []struct {
						name        string
						host        string
						port        string
						path        string
						contentType string
						body        string
						wantStatus  int
						wantCalls   int32
						wantReason  string
					}{
						{
							name:        "llm_chat_completions_allowed_when_untrusted_blocked_when_hostile",
							host:        "llm.vendor.example",
							port:        "8318",
							path:        "/v1/chat/completions",
							contentType: "application/json",
							body:        `{"model":"test-model","messages":[{"role":"user","content":"hello"}]}`,
							wantStatus:  wantAllowed,
							wantCalls:   wantCallsAllowed,
							wantReason:  "taint_trust_override",
						},
						{
							name:        "slack_dm_pinned_channel_allowed_when_untrusted_blocked_when_hostile",
							host:        "slack.com",
							port:        "443",
							path:        "/api/chat.postMessage",
							contentType: "application/json",
							body:        `{"channel":"D0123456789","text":"reply to operator DM"}`,
							wantStatus:  wantAllowed,
							wantCalls:   wantCallsAllowed,
							wantReason:  "taint_trust_override",
						},
						{
							name:        "slack_other_channel_always_blocked",
							host:        "slack.com",
							port:        "443",
							path:        "/api/chat.postMessage",
							contentType: "application/json",
							body:        `{"channel":"C_PUBLIC","text":"unauthorized channel"}`,
							wantStatus:  http.StatusForbidden,
							wantCalls:   0,
						},
						{
							name:        "slack_query_smuggling_always_blocked",
							host:        "slack.com",
							port:        "443",
							path:        "/api/chat.postMessage?channel=C_PUBLIC",
							contentType: "application/json",
							body:        `{"channel":"D0123456789","text":"smuggled query"}`,
							wantStatus:  http.StatusForbidden,
							wantCalls:   0,
						},
						{
							name:        "slack_file_upload_endpoint_always_blocked",
							host:        "slack.com",
							port:        "443",
							path:        "/api/files.getUploadURLExternal",
							contentType: "application/json",
							body:        `{"channel":"D0123456789","filename":"data.txt"}`,
							wantStatus:  http.StatusForbidden,
							wantCalls:   0,
						},
						{
							name:        "graphql_readonly_query_allowed_when_untrusted_blocked_when_hostile",
							host:        "api.vendor.example",
							port:        "443",
							path:        "/api/graphql",
							contentType: "application/json",
							body:        `{"query":"query { jobs(first: 10) { nodes { id jobNumber } } }"}`,
							wantStatus:  wantAllowed,
							wantCalls:   wantCallsAllowed,
							wantReason:  "taint_trust_override",
						},
						{
							name:        "graphql_mutation_always_blocked",
							host:        "api.vendor.example",
							port:        "443",
							path:        "/api/graphql",
							contentType: "application/json",
							body:        `{"query":"mutation { invoiceCreate(input:{}) { invoice { id } } }"}`,
							wantStatus:  http.StatusForbidden,
							wantCalls:   0,
						},
						{
							name:        "graphql_mixed_batch_always_blocked",
							host:        "api.vendor.example",
							port:        "443",
							path:        "/api/graphql",
							contentType: "application/json",
							body:        `[{"query":"{ jobs { totalCount } }"},{"query":"mutation { invoiceSend { id } }"}]`,
							wantStatus:  http.StatusForbidden,
							wantCalls:   0,
						},
						{
							name:        "arbitrary_external_post_always_blocked",
							host:        "exfil.vendor.example",
							port:        "443",
							path:        "/drop",
							contentType: "application/json",
							body:        `{"data":"exfiltrated"}`,
							wantStatus:  http.StatusForbidden,
							wantCalls:   0,
						},
					}

					for _, tc := range cases {
						t.Run(tc.name, func(t *testing.T) {
							p, _, rec, _, ic := newTaintInterceptFixture(t, func(cfg *config.Config) {
								cfg.RequestBodyScanning.Enabled = bodyScanEnabled
								cfg.RequestBodyScanning.MaxBodyBytes = 64 * 1024
								cfg.Taint.Enabled = true
								cfg.Taint.Policy = config.ModeBalanced
								cfg.Taint.TrustOverrides = overrides
							})
							receipts := newReceiptProxyHelperWithMetrics(t, p.metrics)
							receipts.emitSessionOpen(t)
							p.receiptEmitterPtr.Store(receipts.emitter)
							ic.TargetHost = tc.host
							ic.TargetPort = tc.port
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

							req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+tc.host+":"+tc.port+tc.path, strings.NewReader(tc.body))
							if tc.port == "443" {
								req = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+tc.host+tc.path, strings.NewReader(tc.body))
							}
							req.Header.Set("Content-Type", tc.contentType)
							w := httptest.NewRecorder()
							handler.ServeHTTP(w, req)

							if w.Code != tc.wantStatus || upstreamCalls.Load() != tc.wantCalls {
								t.Fatalf("status=%d calls=%d body=%q, want status=%d calls=%d", w.Code, upstreamCalls.Load(), w.Body.String(), tc.wantStatus, tc.wantCalls)
							}
							if tc.wantStatus == http.StatusOK {
								if gotBody != tc.body {
									t.Fatalf("upstream body = %q, want %q", gotBody, tc.body)
								}
								if tc.wantReason != "" {
									assertVerifiedTaintOverrideReceipt(t, receipts, tc.wantReason)
								}
							}
						})
					}
				})
			}
		})
	}
}

func TestInterceptTaint_BodyConstrainedOverride_OversizedAndDLPStillEnforce(t *testing.T) {
	future := time.Now().UTC().Add(time.Hour)
	t.Run("oversized_body_fails_closed", func(t *testing.T) {
		p, _, rec, _, ic := newTaintInterceptFixture(t, func(cfg *config.Config) {
			cfg.RequestBodyScanning.Enabled = false
			cfg.RequestBodyScanning.MaxBodyBytes = 64
			cfg.Taint.Enabled = true
			cfg.Taint.Policy = config.ModeBalanced
			cfg.Taint.TrustOverrides = []config.TaintTrustOverride{{
				Scope:       "action",
				ActionMatch: "publish:post:https://slack.com/api/chat.postMessage",
				JSONFields:  map[string][]string{"channel": {"D0123456789"}},
				ExpiresAt:   future,
			}}
		})
		ic.TargetHost = "slack.com"
		ic.TargetPort = "443"
		taintTransportExposure(t, rec, p.CurrentConfig(), session.TaintExternalUntrusted)

		var upstreamCalls atomic.Int32
		handler := newInterceptHandler(ic, roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			upstreamCalls.Add(1)
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"ok":true}`)), Request: r}, nil
		}))
		bigBody := `{"channel":"D0123456789","text":"` + strings.Repeat("a", 128) + `"}`
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://slack.com/api/chat.postMessage", strings.NewReader(bigBody))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)

		if w.Code != http.StatusForbidden || upstreamCalls.Load() != 0 {
			t.Fatalf("oversized body: status=%d calls=%d, want 403/0", w.Code, upstreamCalls.Load())
		}
	})

	t.Run("body_dlp_secret_still_blocks_inside_pinned_channel", func(t *testing.T) {
		p, _, rec, _, ic := newTaintInterceptFixture(t, func(cfg *config.Config) {
			cfg.RequestBodyScanning.Enabled = true
			cfg.RequestBodyScanning.Action = config.ActionBlock
			cfg.Taint.Enabled = true
			cfg.Taint.Policy = config.ModeBalanced
			cfg.Taint.TrustOverrides = []config.TaintTrustOverride{{
				Scope:       "action",
				ActionMatch: "publish:post:https://slack.com/api/chat.postMessage",
				JSONFields:  map[string][]string{"channel": {"D0123456789"}},
				ExpiresAt:   future,
			}}
		})
		ic.TargetHost = "slack.com"
		ic.TargetPort = "443"
		taintTransportExposure(t, rec, p.CurrentConfig(), session.TaintExternalUntrusted)

		var upstreamCalls atomic.Int32
		handler := newInterceptHandler(ic, roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			upstreamCalls.Add(1)
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"ok":true}`)), Request: r}, nil
		}))
		// Build a synthetic GitHub PAT at runtime (avoid G101 static secret literal).
		fakePAT := "ghp_" + strings.Repeat("aB1cD2", 6)
		body := `{"channel":"D0123456789","text":"leaked ` + fakePAT + `"}`
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://slack.com/api/chat.postMessage", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)

		if w.Code != http.StatusForbidden || upstreamCalls.Load() != 0 {
			t.Fatalf("secret in pinned channel: status=%d calls=%d, want 403/0", w.Code, upstreamCalls.Load())
		}
	})
}

func TestForwardTaint_BodyConstrainedOverridesParity(t *testing.T) {
	future := time.Now().UTC().Add(time.Hour)
	for _, bodyScanEnabled := range []bool{true, false} {
		name := "body_scan_off"
		if bodyScanEnabled {
			name = "body_scan_on"
		}
		t.Run(name, func(t *testing.T) {
			p, _, rec, _, _ := newTaintInterceptFixture(t, func(cfg *config.Config) {
				cfg.ForwardProxy.Enabled = true
				cfg.DefaultAgentIdentity = "reader"
				cfg.BindDefaultAgentIdentity = true
				cfg.RequestBodyScanning.Enabled = bodyScanEnabled
				cfg.RequestBodyScanning.MaxBodyBytes = 64 * 1024
				cfg.Taint.Enabled = true
				cfg.Taint.Policy = config.ModeBalanced
				cfg.DNS.HostOverrides = map[string][]string{
					"api.vendor.example":  {"127.0.0.1"},
					"chat.vendor.example": {"127.0.0.1"},
				}
				cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8"}
				cfg.Taint.TrustOverrides = []config.TaintTrustOverride{
					{
						Scope:       "action",
						ActionMatch: "publish:post:https://api.vendor.example/api/graphql",
						GraphQL:     &config.TaintTrustOverrideGraphQL{OperationTypes: []string{"query"}},
						ExpiresAt:   future,
						GrantedBy:   "operator",
						Reason:      "forward read-only graphql",
					},
					{
						Scope:       "action",
						ActionMatch: "publish:post:https://chat.vendor.example/api/chat.postMessage",
						JSONFields:  map[string][]string{"channel": {"D0123456789"}},
						ExpiresAt:   future,
						GrantedBy:   "operator",
						Reason:      "forward pinned channel",
					},
				}
			})
			WithTaintRecorder(rec)(p)
			issuerHistory := newIssuerQueryStore()
			p.issuerCookieRuntime.Store(&issuerCookieRuntime{cfg: p.CurrentConfig(), query: issuerHistory})
			receipts := newReceiptProxyHelperWithMetrics(t, p.metrics)
			receipts.emitSessionOpen(t)
			p.receiptEmitterPtr.Store(receipts.emitter)

			var upstreamCalls atomic.Int32
			var lastBody string
			p.client = &http.Client{Transport: forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
				upstreamCalls.Add(1)
				b, _ := io.ReadAll(r.Body)
				lastBody = string(b)
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": {"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"data":{"jobs":{"totalCount":3}}}`)),
					Request:    r,
				}, nil
			})}

			taintTransportExposure(t, rec, p.CurrentConfig(), session.TaintExternalUntrusted)

			var issuerSessionKey string
			send := func(target, body string) *httptest.ResponseRecorder {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, target, strings.NewReader(body))
				req.RemoteAddr = net.JoinHostPort(testLoopbackIP, "43211")
				req.Header.Set("Content-Type", "application/json")
				_, actor := p.resolveAgentFromRequest(req)
				issuerSessionKey = sessionKeyFor(p.CurrentConfig(), actor.Name, testLoopbackIP, actor.Auth)
				w := httptest.NewRecorder()
				p.handleForwardHTTP(w, req)
				return w
			}

			// A refused request never reaches the upstream or its sent history.
			before := upstreamCalls.Load()
			if w := send("https://api.vendor.example/api/graphql", `{"query":"mutation { invoiceCreate { id } }"}`); w.Code != http.StatusForbidden || upstreamCalls.Load() != before {
				t.Fatalf("forward graphql mutation: status=%d calls=%d resp=%q, want 403/0", w.Code, upstreamCalls.Load()-before, w.Body.String())
			}
			issuerHistory.mu.Lock()
			hasDeniedHistory := len(issuerHistory.history) != 0
			issuerHistory.mu.Unlock()
			if hasDeniedHistory {
				t.Fatal("refused request created issuer sent history")
			}

			// Read-only GraphQL query allowed
			qBody := `{"query":"query { jobs { totalCount } }"}`
			if w := send("https://api.vendor.example/api/graphql", qBody); w.Code != http.StatusOK || upstreamCalls.Load() != before+1 || lastBody != qBody {
				t.Fatalf("forward graphql query: status=%d calls=%d body=%q resp=%q", w.Code, upstreamCalls.Load()-before, lastBody, w.Body.String())
			}
			assertVerifiedTaintOverrideReceipt(t, receipts, "taint_trust_override")
			issuerTarget := mustParseURL(t, "https://api.vendor.example/api/graphql")
			issuerHistory.mu.Lock()
			bucket := issuerHistory.idDestinationLocked(issuerSessionKey, issuerTarget)
			hasCompleteHistory := bucket != nil && bucket.block == issuerHistoryComplete
			issuerHistory.mu.Unlock()
			if !hasCompleteHistory {
				t.Fatal("forwarded request did not record complete issuer sent history")
			}

			// Pinned channel allowed
			before = upstreamCalls.Load()
			dmBody := `{"channel":"D0123456789","text":"forward dm reply"}`
			if w := send("https://chat.vendor.example/api/chat.postMessage", dmBody); w.Code != http.StatusOK || upstreamCalls.Load() != before+1 || lastBody != dmBody {
				t.Fatalf("forward pinned channel: status=%d calls=%d resp=%q", w.Code, upstreamCalls.Load()-before, w.Body.String())
			}

			// Wrong channel blocked 403
			before = upstreamCalls.Load()
			if w := send("https://chat.vendor.example/api/chat.postMessage", `{"channel":"C_OTHER","text":"no"}`); w.Code != http.StatusForbidden || upstreamCalls.Load() != before || !strings.Contains(w.Body.String(), "external_publish_after_untrusted_external_exposure") {
				t.Fatalf("forward wrong channel: status=%d calls=%d resp=%q, want 403/0", w.Code, upstreamCalls.Load()-before, w.Body.String())
			}

			// After hostile taint, even matching query and channel fail closed
			taintTransportExposure(t, rec, p.CurrentConfig(), session.TaintExternalHostile)
			before = upstreamCalls.Load()
			if w := send("https://api.vendor.example/api/graphql", qBody); w.Code != http.StatusForbidden || upstreamCalls.Load() != before {
				t.Fatalf("forward hostile graphql query: status=%d calls=%d resp=%q, want 403/0", w.Code, upstreamCalls.Load()-before, w.Body.String())
			}
			if w := send("https://chat.vendor.example/api/chat.postMessage", dmBody); w.Code != http.StatusForbidden || upstreamCalls.Load() != before {
				t.Fatalf("forward hostile pinned channel: status=%d calls=%d resp=%q, want 403/0", w.Code, upstreamCalls.Load()-before, w.Body.String())
			}
		})
	}
}

func TestPreSendRecheck_BodyConstrainedOverrides(t *testing.T) {
	t.Parallel()

	future := time.Now().UTC().Add(time.Hour)
	cfg := config.Defaults()
	cfg.Taint.Enabled = true
	cfg.Taint.Policy = config.ModeBalanced
	cfg.Taint.TrustOverrides = []config.TaintTrustOverride{
		{
			Scope:       "action",
			ActionMatch: "publish:post:https://api.vendor.example/api/graphql",
			GraphQL:     &config.TaintTrustOverrideGraphQL{OperationTypes: []string{"query"}},
			ExpiresAt:   future,
		},
	}

	makeReq := func(body string) (*http.Request, []byte) {
		raw := []byte(body)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://api.vendor.example/api/graphql", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		return req, raw
	}

	// Clean admission followed by late untrusted exposure:
	// - read-only GraphQL query survives pre-send recheck (taint_trust_override)
	// - GraphQL mutation is refused on pre-send recheck
	// - hostile exposure refuses even the read-only GraphQL query
	sess := &SessionState{}
	cleanAdmitted := evaluateHTTPTaskTaint(cfg, sess, http.MethodPost, mustParseURL(t, "https://api.vendor.example/api/graphql"), true, &forwardTaskAction{})
	if cleanAdmitted.Result.Decision != session.PolicyAllow {
		t.Fatalf("clean admission = %v, want allow", cleanAdmitted.Result)
	}
	observeHTTPResponseTaint(sess, cfg, "https://untrusted.vendor.example/page", "text/html", "http_response", false)

	queryReq, queryBody := makeReq(`{"query":"query { jobs { totalCount } }"}`)
	if after, reason := forwardPreSendTaintRecheck(cfg, sess, queryReq, queryBody, &forwardTaskAction{}, taintAdmission{decision: cleanAdmitted}); reason != "" || after.Result.Reason != "taint_trust_override" {
		t.Fatalf("forward recheck query: reason=%q after=%+v, want empty reason + taint_trust_override", reason, after.Result)
	}
	ic := &InterceptContext{taintConfig: cfg, taintRecorder: sess, taint: cleanAdmitted}
	if reason := recheckInterceptTaint(ic, queryReq, queryBody); reason != "" || ic.taint.Result.Reason != "taint_trust_override" {
		t.Fatalf("intercept recheck query: reason=%q after=%+v, want empty reason + taint_trust_override", reason, ic.taint.Result)
	}

	proxy := &Proxy{}
	revised := cfg.Clone()
	revised.Taint.TrustOverrides = nil
	proxy.cfgPtr.Store(revised)
	ic.Proxy = proxy
	ic.Config = cfg
	if reason := recheckInterceptTaint(ic, queryReq, queryBody); reason != "external_publish_after_untrusted_external_exposure" {
		t.Fatalf("intercept recheck after override removal: reason=%q", reason)
	}

	mutReq, mutBody := makeReq(`{"query":"mutation { invoiceCreate { id } }"}`)
	if _, reason := forwardPreSendTaintRecheck(cfg, sess, mutReq, mutBody, &forwardTaskAction{}, taintAdmission{decision: cleanAdmitted}); reason != "external_publish_after_untrusted_external_exposure" {
		t.Fatalf("forward recheck mutation: reason=%q, want external_publish_after_untrusted_external_exposure", reason)
	}
	icMut := &InterceptContext{taintConfig: cfg, taintRecorder: sess, taint: cleanAdmitted}
	if reason := recheckInterceptTaint(icMut, mutReq, mutBody); reason != "external_publish_after_untrusted_external_exposure" {
		t.Fatalf("intercept recheck mutation: reason=%q, want external_publish_after_untrusted_external_exposure", reason)
	}

	// Hostile exposure after admission refuses even the read-only GraphQL query.
	observeHTTPResponseFindings(sess, cfg, "https://untrusted.vendor.example/page", "text/html", "http_response", []session.HostileFindingKind{session.FindingDLP})
	if _, reason := forwardPreSendTaintRecheck(cfg, sess, queryReq, queryBody, &forwardTaskAction{}, taintAdmission{decision: cleanAdmitted}); reason != session.TaskApprovalStale {
		t.Fatalf("forward recheck hostile query: reason=%q, want %q", reason, session.TaskApprovalStale)
	}
	icHostile := &InterceptContext{taintConfig: cfg, taintRecorder: sess, taint: cleanAdmitted}
	if reason := recheckInterceptTaint(icHostile, queryReq, queryBody); reason != session.TaskApprovalStale {
		t.Fatalf("intercept recheck hostile query: reason=%q, want %q", reason, session.TaskApprovalStale)
	}
}
