// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"compress/zlib"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

const (
	taintFormMediaType = "application/x-www-form-urlencoded"
	taintFormRoute     = "api.vendor.example/oauth/token"
	taintFormBody      = "grant_type=refresh_token&client_id=worker"
)

func taintFormTestOverride(scheme string) config.TaintTrustOverride {
	return config.TaintTrustOverride{
		Scope: "action",
		// A query-bearing URL can match this glob, so the form predicate
		// must enforce the query restriction itself.
		ActionMatch: "publish:post:" + scheme + "://" + taintFormRoute + "*",
		FormFields:  map[string][]string{"grant_type": {"refresh_token", "client_credentials"}, "client_id": {"worker"}},
		ExpiresAt:   time.Now().Add(time.Hour),
	}
}

func TestTaintFormFieldsHTTPTransports(t *testing.T) {
	for _, tc := range []struct {
		name, scheme string
		bodyScan     bool
	}{
		{"forward_buffered", "http", true},
		{"forward_deferred", "http", false},
		{"intercept_buffered", "https", true},
		{"intercept_deferred", "https", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testTaintFormFieldsHTTPTransport(t, tc.scheme, tc.bodyScan)
		})
	}
}

func testTaintFormFieldsHTTPTransport(t *testing.T, scheme string, bodyScan bool) {
	t.Helper()
	const maxBodyBytes = 512
	p, _, rec, _, ic := newTaintInterceptFixture(t, func(cfg *config.Config) {
		cfg.ForwardProxy.Enabled = true
		cfg.DefaultAgentIdentity = "reader"
		cfg.BindDefaultAgentIdentity = true
		cfg.Taint.Enabled = true
		// Strict keeps the untrusted-exposure publish hold these overrides lift;
		// balanced no longer holds a bodied POST on its shape alone.
		cfg.Taint.Policy = config.ModeStrict
		cfg.Taint.TrustOverrides = []config.TaintTrustOverride{taintFormTestOverride(scheme)}
		cfg.RequestBodyScanning.Enabled = bodyScan
		cfg.RequestBodyScanning.Action = config.ActionBlock
		cfg.RequestBodyScanning.MaxBodyBytes = maxBodyBytes
		cfg.DNS.HostOverrides = map[string][]string{"api.vendor.example": {"127.0.0.1"}}
		cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8"}
	})
	WithTaintRecorder(rec)(p)
	ic.TargetHost, ic.TargetPort = "api.vendor.example", "443"
	taintTransportExposure(t, rec, p.CurrentConfig(), session.TaintExternalUntrusted)

	var upstreamCalls int
	var upstreamBody []byte
	upstream := forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
		upstreamCalls++
		var err error
		upstreamBody, err = io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"text/plain"}},
			Body:       io.NopCloser(strings.NewReader("received")),
			Request:    r,
		}, nil
	})
	p.client = &http.Client{Transport: upstream}
	handler := http.Handler(http.HandlerFunc(p.handleForwardHTTP))
	if scheme == "https" {
		handler = newInterceptHandler(ic, upstream)
	}

	send := func(t *testing.T, suffix string, body []byte, headers http.Header, trailer bool, wantStatus int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, scheme+"://"+taintFormRoute+suffix, bytes.NewReader(body))
		req.RemoteAddr = net.JoinHostPort(testLoopbackIP, "43211")
		req.Header.Set("Content-Type", taintFormMediaType)
		for name, values := range headers {
			req.Header[name] = values
		}
		if trailer {
			req.Trailer = http.Header{"X-Checksum": {"sample"}}
		}
		before := upstreamCalls
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		wantCalls := 0
		if wantStatus == http.StatusOK {
			wantCalls = 1
		}
		if w.Code != wantStatus || upstreamCalls-before != wantCalls {
			t.Fatalf("status=%d upstream calls=%d response=%q, want status=%d upstream calls=%d", w.Code, upstreamCalls-before, w.Body, wantStatus, wantCalls)
		}
		if wantCalls == 1 && !bytes.Equal(upstreamBody, body) {
			t.Fatal("forwarding changed the request body bytes")
		}
		return w
	}

	for _, tc := range []struct {
		name, suffix, body string
		headers            http.Header
		trailer, allow     bool
	}{
		{name: "exact values", body: taintFormBody, allow: true},
		{name: "standard form encoder", body: (url.Values{
			"grant_type": {"refresh_token"}, "client_id": {"worker"}, "label": {"café + tea"},
		}).Encode(), allow: true},
		{name: "second allowed value", body: "grant_type=client_credentials&client_id=worker", allow: true},
		{name: "url decoding and extra fields", body: "%67rant_type=refresh%5Ftoken&client_id=worker&scope=team+read%2Bwrite%3B&extra=", allow: true},
		{name: "quoted UTF-8 and unrelated parameter", body: taintFormBody, headers: http.Header{
			"Content-Type": {taintFormMediaType + `; profile="test; charset=example"; charset="UTF-8"`},
		}, allow: true},
		{name: "unrelated nested fields", body: taintFormBody + "&metadata[a]=1&metadata[b]=2&user.name=x", allow: true},
		{name: "wrong value", body: "grant_type=authorization_code&client_id=worker"},
		{name: "value case", body: "grant_type=REFRESH_TOKEN&client_id=worker"},
		{name: "key case", body: "Grant_type=refresh_token&client_id=worker"},
		{name: "missing field", body: "grant_type=refresh_token"},
		{name: "empty pinned value", body: "grant_type=&client_id=worker"},
		{name: "duplicate field", body: taintFormBody + "&grant_type=refresh_token"},
		{name: "case alias after decoding", body: taintFormBody + "&%47rant_type=refresh_token"},
		{name: "duplicate extra field", body: taintFormBody + "&scope=read&%73cope=read"},
		{name: "unicode case alias in extra field", body: taintFormBody + "&key=one&%E2%84%AAey=two"},
		// Lenient parsers such as PHP map these keys onto grant_type, and a
		// later occurrence replaces the value Pipelock checked.
		{name: "dot alias of pinned field", body: taintFormBody + "&grant.type=password"},
		{name: "space alias of pinned field", body: taintFormBody + "&grant+type=password"},
		{name: "leading space alias of pinned field", body: taintFormBody + "&+grant_type=password"},
		{name: "unmatched bracket alias of pinned field", body: taintFormBody + "&grant%5Btype=password"},
		{name: "array alias of pinned field", body: taintFormBody + "&grant_type%5B%5D=password"},
		{name: "method override field", body: taintFormBody + "&_method=DELETE"},
		{name: "mangled method override field", body: taintFormBody + "&.method=DELETE"},
		{name: "nested method override field", body: taintFormBody + "&_method[x]=DELETE"},
		// PHP treats decoded names as C strings, so a NUL truncates the name.
		{name: "NUL-truncated alias of pinned field", body: taintFormBody + "&grant_type%00x=password"},
		{name: "raw semicolon", body: taintFormBody + "&scope=read;write"},
		{name: "empty segment", body: taintFormBody + "&&scope=read"},
		{name: "trailing delimiter", body: taintFormBody + "&"},
		{name: "missing equals", body: taintFormBody + "&scope"},
		{name: "empty key", body: taintFormBody + "&=read"},
		{name: "malformed percent in name", body: taintFormBody + "&sc%XXpe=read"},
		{name: "malformed percent in value", body: taintFormBody + "&scope=%"},
		{name: "invalid UTF-8 in name", body: taintFormBody + "&%FF=read"},
		{name: "invalid UTF-8 in value", body: taintFormBody + "&scope=%C0%AF"},
		{name: "percent decoding once", body: "grant_type=refresh%255Ftoken&client_id=worker"},
		{name: "query", body: taintFormBody, suffix: "?scope=read"},
		{name: "non form", body: taintFormBody, headers: http.Header{"Content-Type": {"application/json"}}},
		{name: "missing content type", body: taintFormBody, headers: http.Header{"Content-Type": nil}},
		{name: "multiple content types", body: taintFormBody, headers: http.Header{"Content-Type": {taintFormMediaType, taintFormMediaType}}},
		{name: "wrong charset", body: taintFormBody, headers: http.Header{"Content-Type": {taintFormMediaType + "; charset=iso-8859-1"}}},
		{name: "duplicate charset", body: taintFormBody, headers: http.Header{"Content-Type": {taintFormMediaType + "; charset=utf-8; Charset=utf-8"}}},
		{name: "extended charset", body: taintFormBody, headers: http.Header{"Content-Type": {taintFormMediaType + "; charset*=utf-8''utf-8"}}},
		{name: "continued charset", body: taintFormBody, headers: http.Header{"Content-Type": {taintFormMediaType + "; charset*0=utf-8"}}},
		{name: "padded charset", body: taintFormBody, headers: http.Header{"Content-Type": {taintFormMediaType + `; charset=" UTF-8 "`}}},
		{name: "empty charset", body: taintFormBody, headers: http.Header{"Content-Type": {taintFormMediaType + `; charset=""`}}},
		{name: "method override", body: taintFormBody, headers: http.Header{"X-Http-Method-Override": {"PUT"}}},
		{name: "empty method override", body: taintFormBody, headers: http.Header{"X-Method-Override": {""}}},
		{name: "form method override header", body: taintFormBody, headers: http.Header{"_method": {"PUT"}}},
		{name: "hop nominated method override", body: taintFormBody, headers: http.Header{"Connection": {"X-Method-Override"}, "X-Method-Override": {"PUT"}}},
		{name: "trailer", body: taintFormBody, trailer: true},
		{name: "declared trailer", body: taintFormBody, headers: http.Header{"Trailer": {"X-Checksum"}}},
		{name: "missing body"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wantStatus := http.StatusForbidden
			if tc.allow {
				wantStatus = http.StatusOK
			}
			send(t, tc.suffix, []byte(tc.body), tc.headers, tc.trailer, wantStatus)
		})
	}

	t.Run("compressed bodies", func(t *testing.T) {
		gzipped := gzipPayload(t, taintFormBody)
		gzipHeader := http.Header{"Content-Encoding": {"gzip"}}
		send(t, "", gzipped, gzipHeader, false, http.StatusOK)
		send(t, "", gzipped[:len(gzipped)-1], gzipHeader, false, http.StatusForbidden)
		send(t, "", gzipped, http.Header{"Content-Encoding": {"gzip, identity"}}, false, http.StatusForbidden)

		var compressed bytes.Buffer
		zw := zlib.NewWriter(&compressed)
		if _, err := io.WriteString(zw, taintFormBody); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		send(t, "", compressed.Bytes(), http.Header{"Content-Encoding": {"deflate"}}, false, http.StatusOK)
	})

	if bodyScan {
		t.Run("independent body DLP", func(t *testing.T) {
			fixture := "ghp_" + strings.Repeat("aB1cD2", 6)
			send(t, "", []byte(taintFormBody+"&note="+fixture), nil, false, http.StatusForbidden)
		})
	} else {
		t.Run("raw and decoded size bounds", func(t *testing.T) {
			big := taintFormBody + "&note=" + strings.Repeat("a", maxBodyBytes)
			send(t, "", []byte(big), nil, false, http.StatusForbidden)
			send(t, "", gzipPayload(t, big), http.Header{"Content-Encoding": {"gzip"}}, false, http.StatusForbidden)
		})
	}

	t.Run("hostile exposure still requires permission", func(t *testing.T) {
		taintTransportExposure(t, rec, p.CurrentConfig(), session.TaintExternalHostile)
		w := send(t, "", []byte(taintFormBody), nil, false, http.StatusForbidden)
		if !strings.Contains(w.Body.String(), "task_approval_unavailable") {
			t.Fatalf("hostile request did not report task permission requirement: %s", w.Body)
		}
	})
}

func TestTaintFormFieldsPreSendRecheck(t *testing.T) {
	cfg := config.Defaults()
	// Strict keeps the publish hold the override lifts (see above).
	cfg.Taint.Policy = config.ModeStrict
	cfg.Taint.TrustOverrides = []config.TaintTrustOverride{taintFormTestOverride("https")}
	const target = "https://" + taintFormRoute
	makeReq := func(t *testing.T, body, query string) *http.Request {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, target+query, strings.NewReader(body))
		r.Header.Set("Content-Type", taintFormMediaType)
		return r
	}

	sess := &SessionState{}
	admitted := evaluateHTTPTaskTaint(cfg, sess, http.MethodPost, makeReq(t, taintFormBody, "").URL, true, &forwardTaskAction{})
	if admitted.Result.Decision != session.PolicyAllow {
		t.Fatalf("clean admission = %+v, want allow", admitted.Result)
	}
	taintTransportExposure(t, sess, cfg, session.TaintExternalUntrusted)

	const denied = "external_publish_after_untrusted_external_exposure"
	for _, tc := range []struct {
		name, body, query, want string
		ingressOverride         bool
		incomplete              bool
		lateTrailer             bool
	}{
		{name: "matching body", body: taintFormBody},
		{name: "wrong body", body: "grant_type=other&client_id=worker", want: denied},
		{name: "query", body: taintFormBody, query: "?scope=read", want: denied},
		{name: "method override stripped on egress", body: taintFormBody, ingressOverride: true, want: denied},
		{name: "incomplete body", body: taintFormBody, incomplete: true, want: denied},
		{name: "trailer visible after ingress capture", body: taintFormBody, lateTrailer: true, want: denied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := makeReq(t, tc.body, tc.query)
			if tc.incomplete {
				req.ContentLength++
			}
			ingress := req.Clone(req.Context())
			if tc.ingressOverride {
				ingress.Header.Set("_method", "PUT")
			}
			capturedIngress := captureHTTPTaintIngress(ingress)
			ingress.Header.Del("_method")
			if tc.lateTrailer {
				ingress.Trailer = http.Header{"X-Checksum": {"sample"}}
			}
			body := []byte(tc.body)
			after, reason := forwardPreSendTaintRecheck(cfg, sess, req, body, &forwardTaskAction{}, taintAdmission{
				decision: admitted,
				ingress:  capturedIngress,
			})
			ic := &InterceptContext{taintConfig: cfg, taintRecorder: sess, taint: admitted, taintIngress: capturedIngress}
			if reason != tc.want {
				t.Fatalf("forward recheck reason = %q, want %q", reason, tc.want)
			}
			if got := recheckInterceptTaint(ic, req, body); got != tc.want {
				t.Fatalf("intercept recheck reason = %q, want %q", got, tc.want)
			}
			if tc.want == "" && (after.Result.Reason != "taint_trust_override" || ic.taint.Result.Reason != after.Result.Reason) {
				t.Fatalf("form override missing from release decisions: forward=%+v intercept=%+v", after.Result, ic.taint.Result)
			}
		})
	}
}

// Rack 2 and qs read a leading bracket group as the root name, and Rack 2
// also treats stray closing brackets as separators. Both transports call
// this matcher; the transport table above covers the wiring.
func TestTaintFormFieldsBracketAliases(t *testing.T) {
	fields := map[string][]string{"grant_type": {"refresh_token"}, "client_id": {"worker"}}
	if !taintOverrideFormFieldsMatch(fields, taintFormBody) {
		t.Fatal("baseline form body did not match")
	}
	for _, tc := range []struct{ name, extra string }{
		{"leading bracket alias of pinned field", "&%5Bgrant_type%5D=password"},
		{"trailing bracket alias of pinned field", "&grant_type%5D=password"},
		{"doubled bracket alias of pinned field", "&%5B%5Bgrant_type%5D%5D=password"},
		{"leading bracket method override field", "&%5B_method%5D=DELETE"},
		{"trailing bracket method override field", "&_method%5D=DELETE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if taintOverrideFormFieldsMatch(fields, taintFormBody+tc.extra) {
				t.Fatalf("form body with %q matched", tc.extra)
			}
		})
	}
	t.Run("php single-space append index conflicts with index 0", func(t *testing.T) {
		spaceAppendFields := map[string][]string{"grant[ ]": {"refresh_token"}}
		if !taintOverrideFormFieldsMatch(spaceAppendFields, "grant%5B+%5D=refresh_token") {
			t.Fatal("matching space-append form body did not match")
		}
		if taintOverrideFormFieldsMatch(spaceAppendFields, "grant%5B+%5D=refresh_token&grant%5B0%5D=password") {
			t.Fatal("space-append form body with index-0 overwrite matched")
		}
	})
	t.Run("qs text between bracket groups conflicts with pinned nested field", func(t *testing.T) {
		nestedFields := map[string][]string{"grant[type]": {"refresh_token"}}
		if !taintOverrideFormFieldsMatch(nestedFields, "grant%5Btype%5D=refresh_token") {
			t.Fatal("matching nested form body did not match")
		}
		if taintOverrideFormFieldsMatch(nestedFields, "grant%5Btype%5D=refresh_token&%5Bgrant%5Dsuffix%5Btype%5D=password") {
			t.Fatal("qs bracket-suffix alias overwrite matched")
		}
		if taintOverrideFormFieldsMatch(nestedFields, "grant%5Btype%5D=refresh_token&%5Bgrant%5Dsuffix%5B%5Btype%5D%5D=password") {
			t.Fatal("qs nested-open bracket-suffix alias overwrite matched")
		}
		indexedFields := map[string][]string{"grant[type][0]": {"refresh_token"}}
		if !taintOverrideFormFieldsMatch(indexedFields, "grant%5Btype%5D%5B0%5D=refresh_token") {
			t.Fatal("matching indexed form body did not match")
		}
		if taintOverrideFormFieldsMatch(indexedFields, "%5Bgrant%5Dsuffix%5Btype%5D%5B%5Bother=password&grant%5Btype%5D%5B0%5D=refresh_token") {
			t.Fatal("qs unclosed trailing bracket suffix alias overwrite matched")
		}
	})
}

func TestTaintFormFieldAliases(t *testing.T) {
	for _, tc := range []struct {
		name, left, right string
		conflict          bool
	}{
		{"array suffix", "details[name]suffix", "details[name]", true},
		{"scalar and nested", "details", "details[name]", true},
		{"append and index", "details[]", "details[0]", true},
		{"leading bracket root", "[details]", "details", true},
		{"leading append root", "[]details", "details[name]", true},
		{"closing bracket separator", "details]name", "details[name]", true},
		{"doubled brackets", "details[[name]]", "details[name]", true},
		{"bracket root and append index", "[details][]", "details[0]", true},
		{"distinct siblings", "details[name]", "details[color]", false},
		{"distinct bracket siblings", "[details][name]", "details[color]", false},
		{"distinct roots", "details.extra[name]", "details[name]", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := config.TaintFormAliasesConflict(config.TaintFormFieldAlias(tc.left), config.TaintFormFieldAlias(tc.right)); got != tc.conflict {
				t.Fatalf("alias conflict = %t, want %t", got, tc.conflict)
			}
		})
	}
}
