// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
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
	"github.com/luckyPipewrench/pipelock/internal/edition"
	"github.com/luckyPipewrench/pipelock/internal/envelope"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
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
			if w := send("https://api.vendor.example/api/graphql", `{"query":"mutation { invoiceCreate { id } }"}`); w.Code != http.StatusForbidden || upstreamCalls.Load() != before || w.Header().Get("X-Pipelock-Hint") != session.TaintApprovalUnavailableHintFor(session.ActionClassPublish, session.TaintRemedyUnsupportedSurface) || !strings.Contains(w.Body.String(), w.Header().Get("X-Pipelock-Hint")) {
				t.Fatalf("forward graphql mutation: status=%d calls=%d hint=%q resp=%q, want 403/0", w.Code, upstreamCalls.Load()-before, w.Header().Get("X-Pipelock-Hint"), w.Body.String())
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

func TestTaintTrustOverride_BodyConstrainedExplicitDefaultPorts(t *testing.T) {
	future := time.Now().UTC().Add(time.Hour)
	cfg := config.Defaults()
	cfg.Taint.Enabled = true
	cfg.Taint.Policy = config.ModeBalanced
	cfg.Taint.TrustOverrides = []config.TaintTrustOverride{
		{
			Scope:       "action",
			ActionMatch: "publish:post:https://api.vendor.example:443/api/graphql",
			GraphQL:     &config.TaintTrustOverrideGraphQL{OperationTypes: []string{"query"}},
			ExpiresAt:   future,
		},
		{
			Scope:       "action",
			ActionMatch: "publish:post:http://api.vendor.example:80/api/chat.postMessage",
			JSONFields:  map[string][]string{"channel": {"D0123456789"}},
			ExpiresAt:   future,
		},
		{
			Scope:       "action",
			ActionMatch: "publish:post:https://alt.vendor.example:8443/api/graphql",
			GraphQL:     &config.TaintTrustOverrideGraphQL{OperationTypes: []string{"query"}},
			ExpiresAt:   future,
		},
		{
			Scope:       "action",
			ActionMatch: "publish:post:https://*.wild.example:443/api/graphql",
			GraphQL:     &config.TaintTrustOverrideGraphQL{OperationTypes: []string{"query"}},
			ExpiresAt:   future,
		},
		{
			Scope:       "action",
			ActionMatch: "publish:post:https://*:443/wildcard-only",
			GraphQL:     &config.TaintTrustOverrideGraphQL{OperationTypes: []string{"query"}},
			ExpiresAt:   future,
		},
		{
			Scope:       "action",
			ActionMatch: "publish:post:https://portwild.vendor.example:*/api/graphql",
			GraphQL:     &config.TaintTrustOverrideGraphQL{OperationTypes: []string{"query"}},
			ExpiresAt:   future,
		},
		{
			Scope:       "action",
			ActionMatch: "publish:post:http://api.vendor.example:80/submit*",
			JSONFields:  map[string][]string{"channel": {"D0123456789"}},
			ExpiresAt:   future,
		},
	}

	sess := &SessionState{}
	observeHTTPResponseTaint(sess, cfg, "https://untrusted.vendor.example/page", "text/html", "http_response", false)
	risk := sess.RiskSnapshot()

	tests := []struct {
		name          string
		target        string
		body          string
		wantCandidate bool
		wantDecision  session.PolicyDecision
	}{
		{
			name:          "https canonical matches explicit :443 override query",
			target:        "https://api.vendor.example/api/graphql",
			body:          `{"query":"query { jobs { totalCount } }"}`,
			wantCandidate: true,
			wantDecision:  session.PolicyAllow,
		},
		{
			name:          "https explicit :443 matches explicit :443 override query",
			target:        "https://api.vendor.example:443/api/graphql",
			body:          `{"query":"query { jobs { totalCount } }"}`,
			wantCandidate: true,
			wantDecision:  session.PolicyAllow,
		},
		{
			name:          "https explicit :443 still blocks mutation",
			target:        "https://api.vendor.example/api/graphql",
			body:          `{"query":"mutation { invoiceCreate { id } }"}`,
			wantCandidate: true,
			wantDecision:  session.PolicyAsk,
		},
		{
			name:          "https non-default :8443 does not match :443 override",
			target:        "https://api.vendor.example:8443/api/graphql",
			body:          `{"query":"query { jobs { totalCount } }"}`,
			wantCandidate: false,
			wantDecision:  session.PolicyAsk,
		},
		{
			name:          "http canonical matches explicit :80 override channel",
			target:        "http://api.vendor.example/api/chat.postMessage",
			body:          `{"channel":"D0123456789","text":"ok"}`,
			wantCandidate: true,
			wantDecision:  session.PolicyAllow,
		},
		{
			name:          "http explicit :80 matches explicit :80 override channel",
			target:        "http://api.vendor.example:80/api/chat.postMessage",
			body:          `{"channel":"D0123456789","text":"ok"}`,
			wantCandidate: true,
			wantDecision:  session.PolicyAllow,
		},
		{
			name:          "http explicit :80 still blocks wrong channel",
			target:        "http://api.vendor.example/api/chat.postMessage",
			body:          `{"channel":"C_OTHER","text":"no"}`,
			wantCandidate: true,
			wantDecision:  session.PolicyAsk,
		},
		{
			name:          "http non-default :8080 does not match :80 override",
			target:        "http://api.vendor.example:8080/api/chat.postMessage",
			body:          `{"channel":"D0123456789","text":"ok"}`,
			wantCandidate: false,
			wantDecision:  session.PolicyAsk,
		},
		{
			name:          "non-default :8443 pattern preserved and matches :8443",
			target:        "https://alt.vendor.example:8443/api/graphql",
			body:          `{"query":"query { jobs { totalCount } }"}`,
			wantCandidate: true,
			wantDecision:  session.PolicyAllow,
		},
		{
			name:          "non-default :8443 pattern does not match default :443",
			target:        "https://alt.vendor.example/api/graphql",
			body:          `{"query":"query { jobs { totalCount } }"}`,
			wantCandidate: false,
			wantDecision:  session.PolicyAsk,
		},
		{
			name:          "wildcard host :443 matches omitted default port",
			target:        "https://sub.wild.example/api/graphql",
			body:          `{"query":"query { jobs { totalCount } }"}`,
			wantCandidate: true,
			wantDecision:  session.PolicyAllow,
		},
		{
			name:          "wildcard host :443 matches explicit :443",
			target:        "https://sub.wild.example:443/api/graphql",
			body:          `{"query":"query { jobs { totalCount } }"}`,
			wantCandidate: true,
			wantDecision:  session.PolicyAllow,
		},
		{
			name:          "wildcard host :443 rejects explicit non-default :8443",
			target:        "https://sub.wild.example:8443/api/graphql",
			body:          `{"query":"query { jobs { totalCount } }"}`,
			wantCandidate: false,
			wantDecision:  session.PolicyAsk,
		},
		{
			name:          "star host :443 matches default port and rejects :8443",
			target:        "https://any.vendor.example/wildcard-only",
			body:          `{"query":"query { jobs { totalCount } }"}`,
			wantCandidate: true,
			wantDecision:  session.PolicyAllow,
		},
		{
			name:          "star host :443 rejects non-default :8443",
			target:        "https://any.vendor.example:8443/wildcard-only",
			body:          `{"query":"query { jobs { totalCount } }"}`,
			wantCandidate: false,
			wantDecision:  session.PolicyAsk,
		},
		{
			name:          "wildcard port pattern agrees on explicit :443 candidate and final match",
			target:        "https://portwild.vendor.example:443/api/graphql",
			body:          `{"query":"query { jobs { totalCount } }"}`,
			wantCandidate: true,
			wantDecision:  session.PolicyAllow,
		},
		{
			name:          "http :80 override matches request with https URL in query",
			target:        "http://api.vendor.example/submit?next=https://docs.vendor.example/",
			body:          `{"channel":"D0123456789","text":"ok"}`,
			wantCandidate: true,
			wantDecision:  session.PolicyAllow,
		},
		{
			name:          "http :80 override rejects non-default :8080 even with https URL in query",
			target:        "http://api.vendor.example:8080/submit?next=https://docs.vendor.example/",
			body:          `{"channel":"D0123456789","text":"ok"}`,
			wantCandidate: false,
			wantDecision:  session.PolicyAsk,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			u := mustParseURL(t, tc.target)
			actionRef := httpActionRef(session.ActionClassPublish, http.MethodPost, u)
			legacyRef := actionRef
			if host := strings.ToLower(u.Host); host != canonicalActionRefHost(strings.ToLower(u.Scheme), u) {
				legacyRef = formatHTTPActionRef(session.ActionClassPublish, http.MethodPost, u, host)
			}
			if got := hasCandidateBodyTrustOverride(cfg.Taint.TrustOverrides, risk, actionRef, legacyRef); got != tc.wantCandidate {
				t.Fatalf("hasCandidateBodyTrustOverride(%q, %q) = %t, want %t", actionRef, legacyRef, got, tc.wantCandidate)
			}
			raw := []byte(tc.body)
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, tc.target, bytes.NewReader(raw))
			req.Header.Set("Content-Type", "application/json")
			bodyCtx := buildHTTPTaintBodyContext(cfg, req, raw)
			dec := evaluateHTTPTaskTaintWithBody(cfg, sess, http.MethodPost, u, true, &forwardTaskAction{}, bodyCtx)
			if dec.Result.Decision != tc.wantDecision {
				t.Fatalf("decision = %v (%q), want %v", dec.Result.Decision, dec.Result.Reason, tc.wantDecision)
			}
		})
	}

	// Runtime task override with wildcard host + explicit :443 must also reject :8443.
	rtOverrides := []session.TrustOverride{
		{
			Scope:       taintScopeTask,
			TaskID:      "task-1",
			ActionMatch: "publish:post:https://*:443/api/graphql",
			ExpiresAt:   future,
		},
	}
	taskCtx := session.TaskContext{CurrentTaskID: "task-1"}
	if !runtimeTrustOverrideApplies(rtOverrides, taskCtx, risk, "publish:post:https://api.vendor.example/api/graphql") {
		t.Fatal("runtime override with *:443 did not match omitted default port")
	}
	if runtimeTrustOverrideApplies(rtOverrides, taskCtx, risk, "publish:post:https://api.vendor.example:8443/api/graphql") {
		t.Fatal("runtime override with *:443 matched explicit non-default port :8443")
	}

	// End-to-end forward proxy: explicit :443 request matching wildcard-port pattern
	// must defer body admission and allow a read-only GraphQL query headlessly.
	fp, _, frec, _, _ := newTaintInterceptFixture(t, func(c *config.Config) {
		c.ForwardProxy.Enabled = true
		c.RequestBodyScanning.Enabled = false
		c.Taint.Enabled = true
		c.Taint.Policy = config.ModeBalanced
		c.Taint.TrustOverrides = []config.TaintTrustOverride{
			{
				Scope:       "action",
				ActionMatch: "publish:post:https://portwild.vendor.example:*/api/graphql",
				GraphQL:     &config.TaintTrustOverrideGraphQL{OperationTypes: []string{"query"}},
				ExpiresAt:   future,
			},
		}
		c.DNS.HostOverrides = map[string][]string{"portwild.vendor.example": {"127.0.0.1"}}
		c.SSRF.IPAllowlist = []string{"127.0.0.0/8"}
	})
	WithTaintRecorder(frec)(fp)
	var calls atomic.Int32
	fp.client = &http.Client{Transport: forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"data":{}}`)),
			Request:    r,
		}, nil
	})}
	taintTransportExposure(t, frec, fp.CurrentConfig(), session.TaintExternalUntrusted)
	fwdReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://portwild.vendor.example:443/api/graphql", strings.NewReader(`{"query":"query { jobs { totalCount } }"}`))
	fwdReq.Header.Set("Content-Type", "application/json")
	fwdReq.RemoteAddr = net.JoinHostPort(testLoopbackIP, "43225")
	fwdW := httptest.NewRecorder()
	fp.handleForwardHTTP(fwdW, fwdReq)
	if fwdW.Code != http.StatusOK || calls.Load() != 1 {
		t.Fatalf("forward explicit :443 wildcard-port override: status=%d calls=%d body=%q, want 200/1", fwdW.Code, calls.Load(), fwdW.Body.String())
	}
}

type partialFailReadCloser struct {
	prefix []byte
	read   bool
	err    error
	closed atomic.Bool
}

func (p *partialFailReadCloser) Read(dst []byte) (int, error) {
	if !p.read {
		p.read = true
		n := copy(dst, p.prefix)
		p.prefix = p.prefix[n:]
		if len(p.prefix) == 0 {
			return n, nil
		}
		p.read = false
		return n, nil
	}
	return 0, p.err
}

func (p *partialFailReadCloser) Close() error {
	p.closed.Store(true)
	return nil
}

func TestTaintTrustOverride_BufferBodyPartialReadFailure(t *testing.T) {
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
	sess := &SessionState{}
	observeHTTPResponseTaint(sess, cfg, "https://untrusted.vendor.example/page", "text/html", "http_response", false)
	u := mustParseURL(t, "https://api.vendor.example/api/graphql")

	t.Run("successful read control", func(t *testing.T) {
		payload := `{"query":"query { jobs { totalCount } }"}`
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, u.String(), io.NopCloser(strings.NewReader(payload)))
		req.ContentLength = -1
		req.Header.Set("Content-Type", "application/json")

		got := bufferRequestBodyForTaint(req, nil, 1024)
		if string(got) != payload {
			t.Fatalf("bufferRequestBodyForTaint() = %q, want %q", got, payload)
		}
		bodyCtx := buildHTTPTaintBodyContext(cfg, req, got)
		dec := evaluateHTTPTaskTaintWithBody(cfg, sess, http.MethodPost, u, true, &forwardTaskAction{}, bodyCtx)
		if dec.Result.Decision != session.PolicyAllow || dec.Result.Reason != "taint_trust_override" {
			t.Fatalf("control decision = %+v, want allow/taint_trust_override", dec.Result)
		}
		restored, err := io.ReadAll(req.Body)
		if err != nil || string(restored) != payload {
			t.Fatalf("restored body = %q err=%v, want %q/nil", restored, err, payload)
		}
	})

	t.Run("partial read failure restores prefix error and closes original", func(t *testing.T) {
		wantErr := errors.New("simulated stream reset")
		orig := &partialFailReadCloser{prefix: []byte(`{"query":"query`), err: wantErr}
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, u.String(), orig)
		req.ContentLength = -1
		req.Header.Set("Content-Type", "application/json")

		if got := bufferRequestBodyForTaint(req, nil, 1024); got != nil {
			t.Fatalf("bufferRequestBodyForTaint() = %q, want nil on read error", got)
		}
		bodyCtx := buildHTTPTaintBodyContext(cfg, req, nil)
		dec := evaluateHTTPTaskTaintWithBody(cfg, sess, http.MethodPost, u, true, &forwardTaskAction{}, bodyCtx)
		if dec.Result.Decision != session.PolicyAsk {
			t.Fatalf("partial-failure decision = %+v, want ask", dec.Result)
		}
		data, err := io.ReadAll(req.Body)
		if string(data) != `{"query":"query` {
			t.Fatalf("restored prefix = %q, want %q", data, `{"query":"query`)
		}
		if !errors.Is(err, wantErr) {
			t.Fatalf("restored err = %v, want %v", err, wantErr)
		}
		if err := req.Body.Close(); err != nil {
			t.Fatalf("Close() error = %v", err)
		}
		if !orig.closed.Load() {
			t.Fatal("closing restored body did not close original body")
		}
	})
}

type namedProfileTestEdition struct {
	profiles map[string]*edition.ResolvedAgent
	fallback *edition.ResolvedAgent
}

func (e *namedProfileTestEdition) ResolveAgent(_ context.Context, r *http.Request) (*edition.ResolvedAgent, edition.AgentIdentity) {
	if name := r.Header.Get("X-Test-Agent"); name != "" {
		if ra, ok := e.profiles[name]; ok {
			return ra, edition.AgentIdentity{Name: name, Profile: name, Auth: envelope.ActorAuthBound}
		}
	}
	return e.fallback, edition.AgentIdentity{Name: edition.ProfileDefault, Profile: edition.ProfileDefault, Auth: envelope.ActorAuthUnknown}
}

func (e *namedProfileTestEdition) LookupProfile(name string) (*edition.ResolvedAgent, bool) {
	if ra, ok := e.profiles[name]; ok {
		return ra, true
	}
	return e.fallback, name == "" || name == edition.ProfileDefault
}

func (e *namedProfileTestEdition) Reload(_ *config.Config, _ *scanner.Scanner) (edition.Edition, error) {
	return e, nil
}

func (e *namedProfileTestEdition) KnownProfiles() map[string]bool {
	known := make(map[string]bool, len(e.profiles))
	for name := range e.profiles {
		known[name] = true
	}
	return known
}

func (e *namedProfileTestEdition) Ports() map[string]string { return nil }
func (e *namedProfileTestEdition) Close()                   {}

func TestTaintTrustOverride_NamedAgentReleaseRecheckIsolation(t *testing.T) {
	future := time.Now().UTC().Add(time.Hour)
	queryOverride := []config.TaintTrustOverride{
		{
			Scope:       "action",
			ActionMatch: "publish:post:https://api.vendor.example/api/graphql",
			GraphQL:     &config.TaintTrustOverrideGraphQL{OperationTypes: []string{"query"}},
			ExpiresAt:   future,
		},
	}

	globalCfg := config.Defaults()
	globalCfg.ForwardProxy.Enabled = true
	globalCfg.Taint.Enabled = true
	globalCfg.Taint.Policy = config.ModeBalanced
	globalCfg.Taint.TrustOverrides = queryOverride
	globalCfg.DNS.HostOverrides = map[string][]string{"api.vendor.example": {"127.0.0.1"}}
	globalCfg.SSRF.IPAllowlist = []string{"127.0.0.0/8"}

	strictAgentCfg := globalCfg.Clone()
	strictAgentCfg.Taint.TrustOverrides = nil

	workerWithOverrideCfg := globalCfg.Clone()
	workerRevokedCfg := globalCfg.Clone()
	workerRevokedCfg.Taint.TrustOverrides = nil

	makeEdition := func(workerCfg *config.Config) *namedProfileTestEdition {
		return &namedProfileTestEdition{
			fallback: &edition.ResolvedAgent{Name: edition.ProfileDefault, Config: globalCfg, Budget: edition.NoopBudget},
			profiles: map[string]*edition.ResolvedAgent{
				"strict-agent": {Name: "strict-agent", Config: strictAgentCfg, Budget: edition.NoopBudget},
				"worker":       {Name: "worker", Config: workerCfg, Budget: edition.NoopBudget},
			},
		}
	}

	p := &Proxy{}
	p.cfgPtr.Store(globalCfg)
	p.editionPtr.Store(&editionSnapshot{Edition: makeEdition(workerWithOverrideCfg)})

	// Global has a body override, while strict-agent has none.
	// Intercept and forward liveAgentConfig must keep strict-agent's own policy.
	if got := p.liveAgentConfig("strict-agent"); got != strictAgentCfg {
		t.Fatal("liveAgentConfig(strict-agent) did not return strict-agent's own config")
	}

	queryPayload := []byte(`{"query":"query { jobs { totalCount } }"}`)
	makeQueryReq := func() *http.Request {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://api.vendor.example/api/graphql", bytes.NewReader(queryPayload))
		req.Header.Set("Content-Type", "application/json")
		return req
	}

	// Intercept recheck: strict-agent admitted clean, then tainted untrusted.
	// Must refuse under strict-agent's policy instead of inheriting globalCfg's override.
	strictSess := &SessionState{}
	cleanStrict := evaluateHTTPTaskTaint(strictAgentCfg, strictSess, http.MethodPost, mustParseURL(t, "https://api.vendor.example/api/graphql"), true, &forwardTaskAction{})
	observeHTTPResponseTaint(strictSess, strictAgentCfg, "https://untrusted.vendor.example/page", "text/html", "http_response", false)

	icStrict := &InterceptContext{
		Proxy:         p,
		Config:        strictAgentCfg,
		taintConfig:   strictAgentCfg,
		Agent:         "strict-agent",
		Profile:       "strict-agent",
		taintRecorder: strictSess,
		taint:         cleanStrict,
	}
	if reason := recheckInterceptTaint(icStrict, makeQueryReq(), queryPayload); reason != "external_publish_after_untrusted_external_exposure" {
		t.Fatalf("intercept recheck strict-agent: reason=%q, want refusal (global override leaked)", reason)
	}

	// Intercept recheck: worker starts with override (allowed), then reload revokes
	// worker's override while globalCfg still retains its override -> must refuse.
	workerSess := &SessionState{}
	cleanWorker := evaluateHTTPTaskTaint(workerWithOverrideCfg, workerSess, http.MethodPost, mustParseURL(t, "https://api.vendor.example/api/graphql"), true, &forwardTaskAction{})
	observeHTTPResponseTaint(workerSess, workerWithOverrideCfg, "https://untrusted.vendor.example/page", "text/html", "http_response", false)

	icWorker := &InterceptContext{
		Proxy:         p,
		Config:        workerWithOverrideCfg,
		taintConfig:   workerWithOverrideCfg,
		Agent:         "worker",
		Profile:       "worker",
		taintRecorder: workerSess,
		taint:         cleanWorker,
	}
	if reason := recheckInterceptTaint(icWorker, makeQueryReq(), queryPayload); reason != "" {
		t.Fatalf("intercept recheck worker before reload: reason=%q, want allow", reason)
	}

	p.editionPtr.Store(&editionSnapshot{Edition: makeEdition(workerRevokedCfg)})
	if reason := recheckInterceptTaint(icWorker, makeQueryReq(), queryPayload); reason != "external_publish_after_untrusted_external_exposure" {
		t.Fatalf("intercept recheck worker after reload revocation: reason=%q, want refusal", reason)
	}

	// Intercept recheck: named profile starts permissive with no body overrides
	// (and global also has no body overrides), then reloads to balanced with its
	// first profile-local body override for another endpoint. Release recheck
	// must inspect the live named profile, refresh, and refuse the untrusted publish.
	globalNoOverrides := globalCfg.Clone()
	globalNoOverrides.Taint.TrustOverrides = nil
	migratingPermissive := globalNoOverrides.Clone()
	migratingPermissive.Taint.Policy = config.ModePermissive
	migratingBalanced := globalNoOverrides.Clone()
	migratingBalanced.Taint.Policy = config.ModeBalanced
	migratingBalanced.Taint.TrustOverrides = []config.TaintTrustOverride{
		{
			Scope:       "action",
			ActionMatch: "publish:post:https://other.vendor.example/api/graphql",
			GraphQL:     &config.TaintTrustOverrideGraphQL{OperationTypes: []string{"query"}},
			ExpiresAt:   future,
		},
	}
	pMig := &Proxy{}
	pMig.cfgPtr.Store(globalNoOverrides)
	pMig.editionPtr.Store(&editionSnapshot{Edition: &namedProfileTestEdition{
		fallback: &edition.ResolvedAgent{Name: edition.ProfileDefault, Config: globalNoOverrides, Budget: edition.NoopBudget},
		profiles: map[string]*edition.ResolvedAgent{
			"migrating": {Name: "migrating", Config: migratingPermissive, Budget: edition.NoopBudget},
		},
	}})
	migSess := &SessionState{}
	observeHTTPResponseTaint(migSess, migratingPermissive, "https://untrusted.vendor.example/page", "text/html", "http_response", false)
	permAdmitted := evaluateHTTPTaskTaint(migratingPermissive, migSess, http.MethodPost, mustParseURL(t, "https://api.vendor.example/api/graphql"), true, &forwardTaskAction{})
	if permAdmitted.Result.Decision != session.PolicyAllow {
		t.Fatalf("permissive admission = %+v, want allow", permAdmitted.Result)
	}
	icMig := &InterceptContext{
		Proxy:         pMig,
		Config:        migratingPermissive,
		taintConfig:   migratingPermissive,
		Agent:         "migrating",
		Profile:       "migrating",
		taintRecorder: migSess,
		taint:         permAdmitted,
	}
	pMig.editionPtr.Store(&editionSnapshot{Edition: &namedProfileTestEdition{
		fallback: &edition.ResolvedAgent{Name: edition.ProfileDefault, Config: globalNoOverrides, Budget: edition.NoopBudget},
		profiles: map[string]*edition.ResolvedAgent{
			"migrating": {Name: "migrating", Config: migratingBalanced, Budget: edition.NoopBudget},
		},
	}})
	if reason := recheckInterceptTaint(icMig, makeQueryReq(), queryPayload); reason != "external_publish_after_untrusted_external_exposure" {
		t.Fatalf("intercept recheck migrating profile after first local override reload: reason=%q, want refusal", reason)
	}

	// Forward path end-to-end: trigger late untrusted exposure during request-body
	// reading (after clean initial admission) so the decision reaches the pre-send
	// release recheck at forward.go.
	for _, tc := range []struct {
		name           string
		agent          string
		onBodyRead     func(fp *Proxy, frec *SessionState, strictCfg, revokedCfg *config.Config, sc *scanner.Scanner)
		wantStatusCode int
		wantCalls      int32
	}{
		{
			name:  "worker control keeps own override on release recheck",
			agent: "worker",
			onBodyRead: func(_ *Proxy, frec *SessionState, strictCfg, _ *config.Config, _ *scanner.Scanner) {
				observeHTTPResponseTaint(frec, strictCfg, "https://untrusted.vendor.example/page", "text/html", "http_response", false)
			},
			wantStatusCode: http.StatusOK,
			wantCalls:      1,
		},
		{
			name:  "strict-agent does not inherit global override on release recheck",
			agent: "strict-agent",
			onBodyRead: func(_ *Proxy, frec *SessionState, strictCfg, _ *config.Config, _ *scanner.Scanner) {
				observeHTTPResponseTaint(frec, strictCfg, "https://untrusted.vendor.example/page", "text/html", "http_response", false)
			},
			wantStatusCode: http.StatusForbidden,
			wantCalls:      0,
		},
		{
			name:  "worker reload revocation blocks on release recheck despite global override",
			agent: "worker",
			onBodyRead: func(fp *Proxy, frec *SessionState, strictCfg, revokedCfg *config.Config, sc *scanner.Scanner) {
				observeHTTPResponseTaint(frec, revokedCfg, "https://untrusted.vendor.example/page", "text/html", "http_response", false)
				fp.editionPtr.Store(&editionSnapshot{Edition: &namedProfileTestEdition{
					fallback: &edition.ResolvedAgent{Name: edition.ProfileDefault, Config: fp.CurrentConfig(), Scanner: sc, Budget: edition.NoopBudget},
					profiles: map[string]*edition.ResolvedAgent{
						"strict-agent": {Name: "strict-agent", Config: strictCfg, Scanner: sc, Budget: edition.NoopBudget},
						"worker":       {Name: "worker", Config: revokedCfg, Scanner: sc, Budget: edition.NoopBudget},
					},
				}})
			},
			wantStatusCode: http.StatusForbidden,
			wantCalls:      0,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fp, _, frec, _, _ := newTaintInterceptFixture(t, func(cfg *config.Config) {
				cfg.ForwardProxy.Enabled = true
				cfg.RequestBodyScanning.Enabled = true
				cfg.RequestBodyScanning.MaxBodyBytes = 64 * 1024
				cfg.Taint.Enabled = true
				cfg.Taint.Policy = config.ModeBalanced
				cfg.Taint.TrustOverrides = queryOverride
				cfg.DNS.HostOverrides = map[string][]string{"api.vendor.example": {"127.0.0.1"}}
				cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8"}
			})
			WithTaintRecorder(frec)(fp)
			sc := fp.scannerPtr.Load()
			strictForwardCfg := fp.CurrentConfig().Clone()
			strictForwardCfg.Taint.TrustOverrides = nil
			workerInitCfg := fp.CurrentConfig().Clone()
			workerRevokedForwardCfg := fp.CurrentConfig().Clone()
			workerRevokedForwardCfg.Taint.TrustOverrides = nil

			fp.editionPtr.Store(&editionSnapshot{Edition: &namedProfileTestEdition{
				fallback: &edition.ResolvedAgent{Name: edition.ProfileDefault, Config: fp.CurrentConfig(), Scanner: sc, Budget: edition.NoopBudget},
				profiles: map[string]*edition.ResolvedAgent{
					"strict-agent": {Name: "strict-agent", Config: strictForwardCfg, Scanner: sc, Budget: edition.NoopBudget},
					"worker":       {Name: "worker", Config: workerInitCfg, Scanner: sc, Budget: edition.NoopBudget},
				},
			}})

			var upstreamCalls atomic.Int32
			fp.client = &http.Client{Transport: forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
				upstreamCalls.Add(1)
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": {"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"data":{}}`)),
					Request:    r,
				}, nil
			})}

			var triggered atomic.Bool
			hookBody := &callbackReadCloser{
				r: bytes.NewReader(queryPayload),
				onRead: func() {
					if triggered.CompareAndSwap(false, true) {
						tc.onBodyRead(fp, frec, strictForwardCfg, workerRevokedForwardCfg, sc)
					}
				},
			}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://api.vendor.example/api/graphql", hookBody)
			req.ContentLength = int64(len(queryPayload))
			req.Header.Set("Content-Type", "application/json")
			req.RemoteAddr = net.JoinHostPort(testLoopbackIP, "43219")
			req.Header.Set("X-Test-Agent", tc.agent)
			w := httptest.NewRecorder()
			fp.handleForwardHTTP(w, req)
			if !triggered.Load() {
				t.Fatal("request body hook did not fire; request never reached release recheck")
			}
			if w.Code != tc.wantStatusCode || upstreamCalls.Load() != tc.wantCalls {
				t.Fatalf("%s: status=%d calls=%d body=%q, want %d/%d", tc.name, w.Code, upstreamCalls.Load(), w.Body.String(), tc.wantStatusCode, tc.wantCalls)
			}
		})
	}
}

type callbackReadCloser struct {
	r      io.Reader
	onRead func()
}

func (c *callbackReadCloser) Read(p []byte) (int, error) {
	if c.onRead != nil {
		c.onRead()
	}
	return c.r.Read(p)
}

func (c *callbackReadCloser) Close() error { return nil }

type eofTrailerReadCloser struct {
	r     io.Reader
	onEOF func()
	fired atomic.Bool
}

func (e *eofTrailerReadCloser) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if errors.Is(err, io.EOF) && e.onEOF != nil && e.fired.CompareAndSwap(false, true) {
		e.onEOF()
	}
	return n, err
}

func (e *eofTrailerReadCloser) Close() error { return nil }

func TestForwardTaint_EOFTrailerAndLateOverrideEvidence(t *testing.T) {
	future := time.Now().UTC().Add(time.Hour)
	queryPayload := `{"query":"query { jobs { totalCount } }"}`

	t.Run("undeclared EOF trailer blocks override while trailer-free control allows", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			withTrailer bool
			wantStatus  int
			wantCalls   int32
		}{
			{name: "trailer-free control", withTrailer: false, wantStatus: http.StatusOK, wantCalls: 1},
			{name: "undeclared EOF trailer", withTrailer: true, wantStatus: http.StatusForbidden, wantCalls: 0},
		} {
			t.Run(tc.name, func(t *testing.T) {
				fp, _, frec, _, _ := newTaintInterceptFixture(t, func(cfg *config.Config) {
					cfg.ForwardProxy.Enabled = true
					cfg.RequestBodyScanning.Enabled = false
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
					cfg.DNS.HostOverrides = map[string][]string{"api.vendor.example": {"127.0.0.1"}}
					cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8"}
				})
				WithTaintRecorder(frec)(fp)
				var calls atomic.Int32
				fp.client = &http.Client{Transport: forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
					calls.Add(1)
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": {"application/json"}},
						Body:       io.NopCloser(strings.NewReader(`{"data":{}}`)),
						Request:    r,
					}, nil
				})}
				taintTransportExposure(t, frec, fp.CurrentConfig(), session.TaintExternalUntrusted)

				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://api.vendor.example/api/graphql", nil)
				req.ContentLength = -1
				req.TransferEncoding = []string{"chunked"}
				req.Header.Set("Content-Type", "application/json")
				req.RemoteAddr = net.JoinHostPort(testLoopbackIP, "43228")
				req.Body = &eofTrailerReadCloser{
					r: strings.NewReader(queryPayload),
					onEOF: func() {
						if tc.withTrailer {
							req.Trailer = http.Header{"X-Undeclared-Trailer": {"1"}}
						}
					},
				}

				w := httptest.NewRecorder()
				fp.handleForwardHTTP(w, req)
				if w.Code != tc.wantStatus || calls.Load() != tc.wantCalls {
					t.Fatalf("%s: status=%d calls=%d body=%q, want %d/%d", tc.name, w.Code, calls.Load(), w.Body.String(), tc.wantStatus, tc.wantCalls)
				}
			})
		}
	})

	t.Run("clean start allowed by late body override records untrusted override evidence", func(t *testing.T) {
		fp, _, frec, _, _ := newTaintInterceptFixture(t, func(cfg *config.Config) {
			cfg.ForwardProxy.Enabled = true
			cfg.RequestBodyScanning.Enabled = true
			cfg.RequestBodyScanning.MaxBodyBytes = 64 * 1024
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
			cfg.DNS.HostOverrides = map[string][]string{"api.vendor.example": {"127.0.0.1"}}
			cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8"}
		})
		WithTaintRecorder(frec)(fp)
		receipts := newReceiptProxyHelperWithMetrics(t, fp.metrics)
		receipts.emitSessionOpen(t)
		fp.receiptEmitterPtr.Store(receipts.emitter)

		var calls atomic.Int32
		fp.client = &http.Client{Transport: forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
			calls.Add(1)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"data":{}}`)),
				Request:    r,
			}, nil
		})}

		var tainted atomic.Bool
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://api.vendor.example/api/graphql", &callbackReadCloser{
			r: strings.NewReader(queryPayload),
			onRead: func() {
				if tainted.CompareAndSwap(false, true) {
					observeHTTPResponseTaint(frec, fp.CurrentConfig(), "https://untrusted.vendor.example/page", "text/html", "http_response", false)
				}
			},
		})
		req.ContentLength = int64(len(queryPayload))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = net.JoinHostPort(testLoopbackIP, "43229")

		w := httptest.NewRecorder()
		fp.handleForwardHTTP(w, req)
		if !tainted.Load() {
			t.Fatal("body hook did not fire")
		}
		if w.Code != http.StatusOK || calls.Load() != 1 {
			t.Fatalf("late body override allow: status=%d calls=%d body=%q, want 200/1", w.Code, calls.Load(), w.Body.String())
		}
		assertVerifiedTaintOverrideReceipt(t, receipts, "taint_trust_override")
		chain := receipts.findReceipts(t)
		var sawUntrustedOverride bool
		for _, rcp := range chain {
			if rcp.ActionRecord.TaintDecisionReason == "taint_trust_override" && rcp.ActionRecord.SessionTaintLevel == session.TaintExternalUntrusted.String() {
				sawUntrustedOverride = true
			}
		}
		if !sawUntrustedOverride {
			t.Fatalf("allow receipt did not record external_untrusted + taint_trust_override")
		}
	})
}
