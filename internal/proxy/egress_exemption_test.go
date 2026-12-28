// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	ev "github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

const (
	exemptSeedRule   = "BIP-39 Seed Phrase"
	exemptSeedPhrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	exemptMarkerRule = "BenignMarker"
)

func disableBenignMarker(cfg *config.Config) {
	cfg.RequestBodyScanning.DisablePatterns = []string{exemptMarkerRule}
}

func requireExemptDecision(t *testing.T, d ev.Decision, site ev.SiteID, rule, ref string, form ev.ByteForm) {
	t.Helper()
	want := ev.Authorization{Kind: ev.AuthorizationExemption, Origin: ev.PolicyOriginOperator, Ref: ref}
	if d.SiteID != site || d.RuleID != egressRuleID(rule) || d.FindingDisposition != ev.FindingExempt || d.Authorization != want || d.PlannedByteForm != form {
		t.Fatalf("exempt decision = %+v, want site %s rule %s authorization %+v form %s", d, site, rule, want, form)
	}
}

func TestEgressExemptionConfigured(t *testing.T) {
	cfg := config.Defaults()
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.DisablePatterns = []string{exemptSeedRule, awsAccessIDRule}
	cfg.Suppress = []config.SuppressEntry{
		{Rule: "bip-39 SEED phrase", Path: "https://" + httpTestHost + "/upload"},
		{Rule: "Elsewhere", Path: "https://other.vendor.example/upload"},
		{Rule: "Wildcard Host", Path: "https://api*.example/*"},
	}
	cfg.RequestBodyScanning.SigV4CredentialRoutes = []config.RequestBodySigV4CredentialRoute{
		{Host: httpTestHost, Expires: temporaryExpiryDate(24 * time.Hour)},
	}
	configured := func(kind, rule string) ev.Decision {
		d := httpTestDecision(httpBodyOriginal.site(ev.TransportForward))
		d.RuleID, d.FindingDisposition, d.PlannedByteForm = egressRuleID(rule), ev.FindingExempt, ev.ByteFormOriginal
		d.Authorization = ev.Authorization{Kind: ev.AuthorizationExemption, Origin: ev.PolicyOriginOperator, Ref: httpExemptionRef(kind, rule)}
		return d
	}
	at := func(d ev.Decision, site ev.Site, form ev.ByteForm) ev.Decision {
		d.SiteID, d.Transport, d.Location, d.PlannedByteForm = site.ID, site.Transport, site.Location, form
		return d
	}
	with := func(d ev.Decision, change func(*ev.Decision)) ev.Decision {
		change(&d)
		return d
	}
	seed := configured("disabled", exemptSeedRule)
	route := with(seed, func(d *ev.Decision) {
		d.PatternClass, d.RuleID, d.Authorization.Ref = ev.PatternCoreFloor, egressRuleID(awsAccessIDRule), sigV4RouteRef
	})
	builtIn := with(at(route, httpHeaders.site(ev.TransportForward), ev.ByteFormOriginal), func(d *ev.Decision) {
		d.RuleID, d.DestinationRef = egressRuleID(sigV4ExemptionRef), "sts.us-east-1.amazonaws.com"
		d.Authorization.Ref, d.Authorization.Origin = sigV4ExemptionRef, ev.PolicyOriginBuiltin
	})
	withheld := func(d *ev.Decision) {
		d.DestinationRef, d.DestinationRedaction = "", &ev.DestinationRedaction{Reason: ev.DestinationClassifiedSensitive}
	}
	for _, tc := range []struct {
		name string
		d    ev.Decision
		want bool
	}{
		// A finding with no entry in the pattern list can still be exempted.
		{"suppressed_rule_outside_pattern_list", configured("suppress", exemptSeedRule), true},
		{"disabled_rule_outside_pattern_list", seed, true},
		{"unconfigured_rule", configured("disabled", "Elsewhere"), false},
		// The record holds only the host, so signing can't check an entry's path.
		{"suppressed_rule_with_any_path", configured("suppress", "Elsewhere"), true},
		{"suppressed_rule_not_listed", configured("suppress", "Missing"), false},
		{"suppressed_by_wildcard_host", configured("suppress", "Wildcard Host"), true},
		{"core_rule", configured("disabled", awsAccessIDRule), false},
		{"reference_for_another_rule", with(seed, func(d *ev.Decision) { d.RuleID = "dlp.other" }), false},
		{"builtin_origin_claimed", with(seed, func(d *ev.Decision) { d.Authorization.Origin = ev.PolicyOriginBuiltin }), false},
		{"rewritten_without_redaction", with(seed, func(d *ev.Decision) { d.PlannedByteForm = ev.ByteFormTransformed }), false},
		{"body_never_forwarded", with(seed, func(d *ev.Decision) { d.PlannedByteForm = ev.ByteFormNone }), false},
		{"normalized_body_site", at(seed, httpBodyNormalized.site(ev.TransportForward), ev.ByteFormOriginal), false},
		// The proxy reads fetch and CONNECT headers and never forwards them.
		{"fetch_header_not_forwarded", at(seed, httpHeaders.site(ev.TransportFetch), ev.ByteFormNone), true},
		{"fetch_header_claimed_forwarded", at(seed, httpHeaders.site(ev.TransportFetch), ev.ByteFormOriginal), false},
		{"connect_header_not_forwarded", at(seed, httpHeaders.site(ev.TransportConnect), ev.ByteFormNone), true},
		{"operator_sigv4_route", route, true},
		{"operator_sigv4_route_claimed_builtin", with(route, func(d *ev.Decision) { d.Authorization.Origin = ev.PolicyOriginBuiltin }), false},
		{"operator_sigv4_route_on_header", at(route, httpHeaders.site(ev.TransportForward), ev.ByteFormOriginal), false},
		{"builtin_sigv4", builtIn, true},
		{"builtin_sigv4_fetch_header", at(builtIn, httpHeaders.site(ev.TransportFetch), ev.ByteFormNone), true},
		{"builtin_sigv4_connect_header", at(builtIn, httpHeaders.site(ev.TransportConnect), ev.ByteFormNone), true},
		{"builtin_sigv4_fetch_header_claimed_forwarded", at(builtIn, httpHeaders.site(ev.TransportFetch), ev.ByteFormOriginal), false},
		{"builtin_sigv4_forwarded_header_claimed_unsent", at(builtIn, httpHeaders.site(ev.TransportForward), ev.ByteFormNone), false},
		// The host was withheld as sensitive, so there is none to compare.
		{"builtin_sigv4_withheld_host", with(builtIn, withheld), true},
		{"operator_sigv4_route_withheld_host", with(route, withheld), true},
		{"builtin_sigv4_outside_aws", with(builtIn, func(d *ev.Decision) { d.DestinationRef = httpTestHost }), false},
		{"builtin_sigv4_lookalike_host", with(builtIn, func(d *ev.Decision) { d.DestinationRef = "s3.amazonaws.com.vendor.example" }), false},
		{"builtin_sigv4_on_body", at(builtIn, httpBodyOriginal.site(ev.TransportForward), ev.ByteFormOriginal), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := egressExemptionConfigured(cfg, tc.d); got != tc.want {
				t.Fatalf("configured = %t, want %t for %+v", got, tc.want, tc.d)
			}
		})
	}
	off := *cfg
	off.RequestBodyScanning.Enabled = false
	if egressExemptionConfigured(&off, seed) || egressExemptionConfigured(nil, builtIn) {
		t.Fatal("exemption accepted with body scanning off or no config")
	}
}

func TestSigV4ExemptionConfiguredDoesNotRecheckExpiredRoute(t *testing.T) {
	cfg := config.Defaults()
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.SigV4CredentialRoutes = []config.RequestBodySigV4CredentialRoute{{
		Host: httpTestHost, Expires: temporaryExpiryDate(-48 * time.Hour),
	}}
	d := httpTestDecision(httpBodyOriginal.site(ev.TransportForward))
	d.PatternClass = ev.PatternCoreFloor
	d.RuleID = egressRuleID(awsAccessIDRule)
	d.FindingDisposition = ev.FindingExempt
	d.PlannedByteForm = ev.ByteFormOriginal
	d.Authorization = ev.Authorization{Kind: ev.AuthorizationExemption, Origin: ev.PolicyOriginOperator, Ref: sigV4RouteRef}
	if !sigV4ExemptionConfigured(cfg, d) {
		t.Fatal("signer rejected a route decision accepted by the request scan before expiry")
	}
}

type exemptOutcome struct {
	code int
	hits int32
	ds   []ev.Decision
}

func runRequiredExemption(t *testing.T, reject bool, configure func(*config.Config), serve func(*Proxy, string) int) exemptOutcome {
	t.Helper()
	p, cfg, sc := httpEvidenceProxyWith(t, config.ActionBlock, true, configure)
	p.receiptEmitterPtr.Store(newReceiptProxyHelper(t).emitter)
	run, dir := attachHTTPTestRun(t, p, cfg, sc, 10, reject)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()
	out := exemptOutcome{code: serve(p, srv.URL)}
	out.hits = hits.Load()
	if !reject {
		out.ds = httpDecisions(t, run, dir, 1)
	}
	return out
}

func connectWithHeader(t *testing.T, p *Proxy, target, value string) int {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(p.handleConnect))
	defer server.Close()
	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	addr := strings.TrimPrefix(target, "http://")
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nX-Note: %s\r\n\r\n", addr, addr, value); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode
	}
	if _, err := fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", addr); err != nil {
		t.Fatal(err)
	}
	inner, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = inner.Body.Close()
	return resp.StatusCode
}

func runRequiredInterceptExemption(t *testing.T, reject bool, request func(string) *http.Request) exemptOutcome {
	t.Helper()
	p, handler, _, target, ic := newTaintInterceptFixture(t, func(cfg *config.Config) {
		cfg.FlightRecorder.RequireReceipts = true
		cfg.RequestBodyScanning.Enabled = true
		cfg.RequestBodyScanning.ScanHeaders = true
		cfg.RequestBodyScanning.HeaderMode = config.HeaderModeAll
		cfg.RequestBodyScanning.Action = config.ActionBlock
		cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: exemptMarkerRule, Regex: "BENIGN[_-]EGRESS[_-]MARKER", Severity: config.SeverityMedium})
		disableBenignMarker(cfg)
	})
	ic.Scanner = scanner.MustNew(ic.Config)
	t.Cleanup(ic.Scanner.Close)
	p.receiptEmitterPtr.Store(newReceiptProxyHelper(t).emitter)
	run, dir := attachHTTPTestRun(t, p, ic.Config, ic.Scanner, 10, reject)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, request(target))
	out := exemptOutcome{code: w.Code}
	if w.Body.String() == "reference material" {
		out.hits = 1
	}
	if !reject {
		out.ds = httpDecisions(t, run, dir, 1)
	}
	return out
}

// Each path must let an exempt value through with a signed record, and refuse
// it when receipts are required and the record can't be written.
func TestRequiredReceiptsCoverExemptions(t *testing.T) {
	markerRef := httpExemptionRef("disabled", exemptMarkerRule)
	for _, tc := range []struct {
		name string
		site httpEgressSite
		tr   ev.Transport
		form ev.ByteForm
		rule string
		ref  string
		run  func(*testing.T, bool) exemptOutcome
	}{
		{"forward_body_rule_outside_pattern_list", httpBodyOriginal, ev.TransportForward, ev.ByteFormOriginal, exemptSeedRule, httpExemptionRef("suppress", exemptSeedRule), func(t *testing.T, reject bool) exemptOutcome {
			return runRequiredExemption(t, reject, func(cfg *config.Config) {
				cfg.Suppress = []config.SuppressEntry{{Rule: exemptSeedRule, Path: "*"}}
			}, func(p *Proxy, target string) int {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, target, strings.NewReader(exemptSeedPhrase))
				req.Header.Set("Content-Type", "text/plain")
				w := httptest.NewRecorder()
				p.handleForwardHTTP(w, req)
				return w.Code
			})
		}},
		{"forward_header", httpHeaders, ev.TransportForward, ev.ByteFormOriginal, exemptMarkerRule, markerRef, func(t *testing.T, reject bool) exemptOutcome {
			return runRequiredExemption(t, reject, disableBenignMarker, func(p *Proxy, target string) int {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
				req.Header.Set("X-Note", httpMarker)
				w := httptest.NewRecorder()
				p.handleForwardHTTP(w, req)
				return w.Code
			})
		}},
		{"forward_write_condition", httpHeaders, ev.TransportForward, ev.ByteFormOriginal, exemptMarkerRule, markerRef, func(t *testing.T, reject bool) exemptOutcome {
			return runRequiredExemption(t, reject, disableBenignMarker, func(p *Proxy, target string) int {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPut, target, nil)
				req.Header.Set("If-None-Match", `"`+httpMarker+`"`)
				w := httptest.NewRecorder()
				p.handleForwardHTTP(w, req)
				return w.Code
			})
		}},
		{"fetch_header", httpHeaders, ev.TransportFetch, ev.ByteFormNone, exemptMarkerRule, markerRef, func(t *testing.T, reject bool) exemptOutcome {
			return runRequiredExemption(t, reject, disableBenignMarker, func(p *Proxy, target string) int {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/fetch?url="+url.QueryEscape(target), nil)
				req.Header.Set("X-Note", httpMarker)
				w := httptest.NewRecorder()
				p.handleFetch(w, req)
				return w.Code
			})
		}},
		{"connect_header", httpHeaders, ev.TransportConnect, ev.ByteFormNone, exemptMarkerRule, markerRef, func(t *testing.T, reject bool) exemptOutcome {
			return runRequiredExemption(t, reject, disableBenignMarker, func(p *Proxy, target string) int {
				return connectWithHeader(t, p, target, httpMarker)
			})
		}},
		{"intercept_body", httpBodyOriginal, ev.TransportIntercept, ev.ByteFormOriginal, exemptMarkerRule, markerRef, func(t *testing.T, reject bool) exemptOutcome {
			return runRequiredInterceptExemption(t, reject, func(target string) *http.Request {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, target, strings.NewReader(httpMarker))
				req.Header.Set("Content-Type", "text/plain")
				return req
			})
		}},
		{"intercept_write_condition", httpHeaders, ev.TransportIntercept, ev.ByteFormOriginal, exemptMarkerRule, markerRef, func(t *testing.T, reject bool) exemptOutcome {
			return runRequiredInterceptExemption(t, reject, func(target string) *http.Request {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPut, target, nil)
				req.Header.Set("If-None-Match", `"`+httpMarker+`"`)
				return req
			})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.run(t, false)
			if got.code != http.StatusOK || got.hits != 1 {
				t.Fatalf("recorded exemption was refused: status=%d hits=%d", got.code, got.hits)
			}
			requireExemptDecision(t, got.ds[0], tc.site.site(tc.tr).ID, tc.rule, tc.ref, tc.form)
			if refused := tc.run(t, true); refused.code == http.StatusOK || refused.hits != 0 {
				t.Fatalf("unrecorded exemption was released: status=%d hits=%d", refused.code, refused.hits)
			}
		})
	}
}

// A signed AWS header on a fetch or CONNECT request is read by the proxy and not
// forwarded. Requiring receipts must not turn it into a refusal.
func TestRequiredReceiptsKeepSigV4HeadersWorking(t *testing.T) {
	const awsURL = "https://sts.us-east-1.amazonaws.com/"
	for _, tr := range []ev.Transport{ev.TransportFetch, ev.TransportConnect, ev.TransportForward} {
		t.Run(string(tr), func(t *testing.T) {
			p, cfg, sc := httpEvidenceProxyWith(t, config.ActionBlock, true, nil)
			run, dir := attachHTTPTestRun(t, p, cfg, sc, 10, false)
			u, err := url.Parse(awsURL)
			if err != nil {
				t.Fatal(err)
			}
			tracker := p.newHTTPEgress(t.Context(), cfg, sc, u, tr)
			blocked, _, reason, err := p.evalHeaderDLP(t.Context(), headerDLPParams{
				headers: http.Header{"Authorization": {buildSigV4Authorization(sigV4HeaderTestKey())}},
				cfg:     cfg, sc: sc, hostname: u.Hostname(), target: awsURL, start: time.Now(), egress: tracker,
			})
			if blocked || err != nil || tracker.failed {
				t.Fatalf("blocked=%t reason=%q err=%v failed=%t", blocked, reason, err, tracker.failed)
			}
			form := ev.ByteFormNone
			if tr == ev.TransportForward {
				form = ev.ByteFormOriginal
			}
			tracker.finishForwarded(t.Context(), true)
			tracker.close()
			d := httpDecisions(t, run, dir, 1)[0]
			if d.Authorization.Ref != "exemption.sigv4" || d.FindingDisposition != ev.FindingExempt || d.PlannedByteForm != form {
				t.Fatalf("decision = %+v", d)
			}
		})
	}
}

// The proxy strips headers named by Connection, so an exempt value there never
// leaves and must not be recorded as sent.
func TestStrippedHeaderExemptionIsNotRecordedAsSent(t *testing.T) {
	cfg := testScannerConfig()
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: exemptMarkerRule, Regex: "BENIGN[_-]EGRESS[_-]MARKER", Severity: config.SeverityMedium})
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.ScanHeaders = true
	cfg.RequestBodyScanning.HeaderMode = config.HeaderModeSensitive
	cfg.RequestBodyScanning.SensitiveHeaders = []string{"Authorization", "Upgrade", "X-Api-Key", "If-None-Match"}
	disableBenignMarker(cfg)
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	signed := buildSigV4Authorization(sigV4HeaderTestKey())
	for _, tc := range []struct {
		name    string
		headers http.Header
		want    []string
	}{
		{"sent", http.Header{"Authorization": {httpMarker}}, []string{httpExemptionRef("disabled", exemptMarkerRule)}},
		{"stripped_validator", http.Header{"If-None-Match": {`"` + httpMarker + `"`}}, nil},
		{"stripped", http.Header{"Connection": {"Authorization"}, "Authorization": {httpMarker}}, nil},
		{"stripped_beside_clean_header", http.Header{"Connection": {"Authorization"}, "Authorization": {httpMarker}, "X-Api-Key": {"plain"}}, nil},
		{"stripped_and_also_sent", http.Header{"Connection": {"Authorization"}, "Authorization": {httpMarker}, "X-Api-Key": {httpMarker}}, []string{httpExemptionRef("disabled", exemptMarkerRule)}},
		{"stripped_beside_other_value_sent", http.Header{"Connection": {"Authorization"}, "Authorization": {"BENIGN_EGRESS_MARKER"}, "X-Api-Key": {"BENIGN-EGRESS_MARKER"}}, []string{httpExemptionRef("disabled", exemptMarkerRule)}},
		{"signature_sent", http.Header{"Authorization": {signed}}, []string{sigV4ExemptionRef}},
		{"upgrade_stripped", http.Header{"Connection": {"Upgrade"}, "Upgrade": {httpMarker}}, nil},
		{"reverse_upgrade_sent", http.Header{"Connection": {"keep-alive, upgrade"}, "Upgrade": {httpMarker}}, []string{httpExemptionRef("disabled", exemptMarkerRule)}},
		{"reverse_upgrade_not_requested", http.Header{"Upgrade": {httpMarker}}, nil},
		{"stripped_beside_sent_parts", http.Header{"Connection": {"Authorization"}, "Authorization": {"BENIGN_EGRESS_MARKER"}, "X-Api-Key": {"BENIGN_", "EGRESS_MARKER"}}, []string{httpExemptionRef("disabled", exemptMarkerRule)}},
		{"reverse_later_upgrade_value", http.Header{"Connection": {"upgrade"}, "Upgrade": {"websocket", httpMarker}}, nil},
		{"reverse_first_upgrade_value", http.Header{"Connection": {"upgrade"}, "Upgrade": {httpMarker, "websocket"}}, []string{httpExemptionRef("disabled", exemptMarkerRule)}},
		{"stripped_value_between_sent_parts", http.Header{"Connection": {"Authorization"}, "Authorization": {"C"}, "X-Api-Key": {"BENIGN_", "EGRESS_MARKER"}}, []string{httpExemptionRef("disabled", exemptMarkerRule)}},
		{"parts_only_in_stripped_headers", http.Header{"Connection": {"Authorization"}, "Authorization": {"BENIGN_", "EGRESS_MARKER"}, "X-Api-Key": {"plain"}}, nil},
		{"signature_stripped", http.Header{"Connection": {"authorization"}, "Authorization": {signed}}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var observed httpEgressObservation
			ctx := observed.withContext(t.Context())
			if strings.HasPrefix(tc.name, "reverse_") {
				ctx = context.WithValue(ctx, headerDLPReverseKey{}, http.MethodGet)
			}
			if got := scanRequestHeadersForTarget(ctx, tc.headers, cfg, sc, sigV4HeaderAWSTarget); got != nil && !got.Clean {
				t.Fatalf("headers were not clean: %+v", got)
			}
			var refs []string
			for _, x := range observed.headerExemptions() {
				refs = append(refs, x.auth.Ref)
			}
			if !slices.Equal(refs, tc.want) {
				t.Fatalf("exemptions = %v, want %v", refs, tc.want)
			}
		})
	}
	// A secret that no setting exempts is still refused in any of these headers.
	secret := "AKIA" + "IOSFODNN7EXAMPLE"
	for _, name := range []string{"Upgrade", "Authorization"} {
		got := scanRequestHeadersForTarget(t.Context(), http.Header{"Connection": {name}, name: {secret}}, cfg, sc, "https://api.vendor.example/")
		if got == nil || got.Clean {
			t.Fatalf("secret in a stripped %s header was no longer found", name)
		}
	}
}

// The record is only as good as this prediction, so compare it with what an
// upstream receives through each proxy.
func TestSentRequestHeadersMatchTheUpstream(t *testing.T) {
	client := http.Header{"Connection": {"X-Nominated, Upgrade"}, "X-Nominated": {"a"}, "Upgrade": {"example", "second"}, "X-Repeated": {"one", "two"}, "Authorization": {"Bearer plain"}}
	for _, name := range append([]string{
		AgentHeader, "Range", "If-Range", "If-None-Match", "If-Modified-Since", "If-Match", "Te", "Keep-Alive", "Proxy-Authorization",
		"Proxy-Connection", "Accept-Encoding", "Accept", "Cookie", "Referer", "Origin", "User-Agent", "X-Api-Key", "X-Custom",
	}, forwardedClientHeaders...) {
		client.Set(name, "value")
	}
	client.Set("Range", "bytes=0-") // The only range form inspection accepts.
	var got http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r.Header.Clone() }))
	defer upstream.Close()
	u, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	for _, reverse := range []bool{false, true} {
		t.Run(fmt.Sprintf("reverse=%t", reverse), func(t *testing.T) {
			got = nil
			target := upstream.URL + "/"
			if reverse {
				target = "/"
			}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
			req.Header = client.Clone()
			w := httptest.NewRecorder()
			if reverse {
				cfg := testScannerConfig()
				sc := scanner.MustNew(cfg)
				defer sc.Close()
				var cfgPtr atomic.Pointer[config.Config]
				var scPtr atomic.Pointer[scanner.Scanner]
				cfgPtr.Store(cfg)
				scPtr.Store(sc)
				NewReverseProxy(u, &cfgPtr, &scPtr, audit.NewNop(), metrics.New(), nil, nil, nil).ServeHTTP(w, req)
			} else {
				p, _, _ := httpEvidenceProxyWith(t, config.ActionBlock, false, nil)
				p.handleForwardHTTP(w, req)
			}
			if got == nil {
				t.Fatalf("nothing reached the upstream: %d %s", w.Code, w.Body)
			}
			want := sentRequestHeaders(client, req.Method, reverse)
			for name := range client {
				received := got[http.CanonicalHeaderKey(name)]
				if name == "Accept-Encoding" || name == "Connection" {
					continue // Set by the proxy or transport, not copied.
				}
				if name == "X-Forwarded-For" && len(received) > 0 {
					received = []string{strings.TrimSuffix(received[0], ", 192.0.2.1")} // The reverse proxy appends the client.
				}
				if !slices.Equal(received, want[http.CanonicalHeaderKey(name)]) {
					t.Errorf("%s: upstream got %q, predicted %q", name, received, want[http.CanonicalHeaderKey(name)])
				}
			}
		})
	}
}

// The ?agent= hint is read by the proxy and removed, so only a value elsewhere
// in the URL is sent.
func TestAgentHintExemptionIsNotRecordedAsSent(t *testing.T) {
	for _, tc := range []struct {
		name, query string
		want        int
	}{
		{"hint_only", "agent=" + httpMarker + "&q=plain", 0},
		{"other_parameter", "agent=me&q=" + httpMarker, 1},
		{"both", "agent=" + httpMarker + "&q=" + httpMarker, 1},
		{"no_hint", "q=" + httpMarker, 1},
		{"hint_beside_split_value", "agent=" + httpMarker + "&a=BENIGN-&b=EGRESS-MARKER", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got string
			srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r.URL.RawQuery }))
			defer srv.Close()
			p, cfg, sc := httpEvidenceProxyWith(t, config.ActionBlock, false, func(cfg *config.Config) {
				cfg.DLP.Patterns[len(cfg.DLP.Patterns)-1].ExemptDomains = []string{"127.0.0.1"}
			})
			run, dir := attachHTTPTestRun(t, p, cfg, sc, 10, false)
			w := httptest.NewRecorder()
			p.handleForwardHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/?"+tc.query, nil))
			if w.Code != http.StatusOK || strings.Contains(got, "agent=") || (tc.want == 0 && strings.Contains(got, httpMarker)) {
				t.Fatalf("status=%d upstream query=%q", w.Code, got)
			}
			httpDecisions(t, run, dir, tc.want)
		})
	}
}

// The TLS-intercepting path removes the ?agent= hint too.
func TestInterceptAgentHintExemptionIsNotRecordedAsSent(t *testing.T) {
	for _, tc := range []struct {
		name, query string
		want        int
	}{
		{"hint_only", "agent=" + httpMarker + "&q=plain", 0},
		{"other_parameter", "agent=me&q=" + httpMarker, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, handler, _, target, ic := newTaintInterceptFixture(t, func(cfg *config.Config) {
				cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: exemptMarkerRule, Regex: "BENIGN[_-]EGRESS[_-]MARKER", Severity: config.SeverityMedium, ExemptDomains: []string{interceptTaintHost}})
			})
			ic.Scanner = scanner.MustNew(ic.Config)
			t.Cleanup(ic.Scanner.Close)
			run, dir := attachHTTPTestRun(t, p, ic.Config, ic.Scanner, 10, false)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, strings.TrimSuffix(target, "/")+"/?"+tc.query, nil))
			if w.Code != http.StatusOK {
				t.Fatalf("status = %d, body = %s", w.Code, w.Body)
			}
			httpDecisions(t, run, dir, tc.want)
		})
	}
}

func TestSentURLFindingsWithoutARescan(t *testing.T) {
	cfg := testScannerConfig()
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	want := scanner.Result{Exemptions: []scanner.DLPExemption{{PatternName: exemptMarkerRule}}}
	raw := "http://" + httpTestHost + "/?agent=" + httpMarker
	for _, tc := range []struct {
		name     string
		ctx      context.Context
		sc       *scanner.Scanner
		result   scanner.Result
		blocked  bool
		complete bool
	}{
		{"blocked_url_is_not_scanned_again", t.Context(), nil, want, true, true},
		{"unfinished_scan_keeps_the_record", cancelled, sc, want, false, false},
		{"unfinished_scan_without_exemptions", cancelled, sc, scanner.Result{}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, complete := sentURLFindings(tc.ctx, tc.sc, raw, "http://"+httpTestHost+"/", tc.result, tc.blocked)
			if len(got.Exemptions) != len(tc.result.Exemptions) || complete != tc.complete {
				t.Fatalf("exemptions = %+v, complete = %t, want %t", got.Exemptions, complete, tc.complete)
			}
		})
	}
}

// Token authorizations and warnings follow the sent URL too. The scanner's own
// result is left alone, because audit and ordinary receipts report from it.
func TestSentURLFindingsCoverAudienceAllowsAndWarnings(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: exemptMarkerRule, Regex: httpMarker, Severity: config.SeverityMedium, Action: config.ActionWarn})
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	enc, now := base64.RawURLEncoding, time.Now().Unix()
	token := enc.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." +
		enc.EncodeToString(fmt.Appendf(nil, `{"aud":"release-assets.githubusercontent.com","iss":"github.com","path":"releaseassetproduction.blob.core.windows.net","nbf":%d,"exp":%d}`, now-60, now+300)) + "." +
		enc.EncodeToString([]byte(strings.Repeat("s", 32)))
	for _, tc := range []struct {
		name, query   string
		allows, warns int
		wantA, wantW  int
	}{
		{"token_in_hint", "agent=" + token, 1, 0, 0, 0},
		{"token_also_sent", "agent=" + token + "&jwt=" + token, 1, 0, 1, 0},
		{"warning_in_hint", "agent=" + httpMarker, 0, 1, 0, 0},
		{"warning_also_sent", "agent=" + httpMarker + "&q=" + httpMarker, 0, 1, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, err := url.Parse("https://release-assets.githubusercontent.com/asset?" + tc.query)
			if err != nil {
				t.Fatal(err)
			}
			result := sc.Scan(t.Context(), u.String())
			if !result.Allowed || len(result.CredentialAudienceAllows) != tc.allows || len(result.WarnMatches) != tc.warns {
				t.Fatalf("scan = %+v", result)
			}
			got, complete := sentURLFindings(t.Context(), sc, u.String(), withoutAgentHint(u), result, false)
			if !complete || len(got.CredentialAudienceAllows) != tc.wantA || len(got.WarnMatches) != tc.wantW {
				t.Fatalf("complete = %t, allows = %+v, warnings = %+v", complete, got.CredentialAudienceAllows, got.WarnMatches)
			}
			if len(result.CredentialAudienceAllows) != tc.allows || len(result.WarnMatches) != tc.warns {
				t.Fatalf("the scanner's result changed: %+v", result)
			}
		})
	}
}

// A fetch URL's fragment is never sent. In a proxy request line, "#" is part of
// the query and is.
func TestFragmentExemptionIsNotRecordedAsSent(t *testing.T) {
	for _, tc := range []struct {
		name, suffix string
		sent         map[string]int
	}{
		{"fragment", "/?q=plain#" + httpMarker, map[string]int{"fetch": 0, "forward": 1}},
		{"fragment_with_hint", "/?agent=me&q=plain#" + httpMarker, map[string]int{"fetch": 0, "forward": 1}},
		{"query", "/?q=" + httpMarker + "#plain", map[string]int{"fetch": 1, "forward": 1}},
		{"both", "/?q=" + httpMarker + "#" + httpMarker, map[string]int{"fetch": 1, "forward": 1}},
	} {
		for via, want := range tc.sent {
			t.Run(tc.name+"/"+via, func(t *testing.T) {
				var got string
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					got = r.RequestURI
					w.Header().Set("Content-Type", "text/plain")
					_, _ = w.Write([]byte("ok"))
				}))
				defer srv.Close()
				p, cfg, sc := httpEvidenceProxyWith(t, config.ActionBlock, false, func(cfg *config.Config) {
					cfg.DLP.Patterns[len(cfg.DLP.Patterns)-1].ExemptDomains = []string{"127.0.0.1"}
				})
				run, dir := attachHTTPTestRun(t, p, cfg, sc, 10, false)
				w := httptest.NewRecorder()
				if via == "fetch" {
					p.handleFetch(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/fetch?url="+url.QueryEscape(srv.URL+tc.suffix), nil))
				} else {
					p.handleForwardHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+tc.suffix, nil))
				}
				if w.Code != http.StatusOK || strings.Contains(got, httpMarker) != (want == 1) {
					t.Fatalf("status = %d, upstream saw %q", w.Code, got)
				}
				httpDecisions(t, run, dir, want)
			})
		}
	}
}

// The handshake drops a fragment, so an authorized credential or an exempt value
// found only there gets no record.
func TestWebSocketURLFragmentIsNotRecordedAsSent(t *testing.T) {
	key := "tstaud-" + strings.Repeat("a1", 12)
	for _, tc := range []struct {
		name, suffix string
		want         int
	}{
		{"credential_in_fragment", "/?q=plain#" + key, 0},
		{"credential_in_query", "/?q=" + key, 1},
		{"exempt_in_fragment", "/?q=plain#" + wsMarker, 0},
		{"exempt_in_query", "/?q=" + wsMarker, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newWSEvidenceFixture(t, func(cfg *config.Config) {
				cfg.DLP.Patterns[len(cfg.DLP.Patterns)-2].ExemptDomains = []string{httpTestHost}
			})
			run := f.start(t, tc.name)
			cfg, sc := f.p.CurrentConfig(), f.p.ScannerPtr().Load()
			raw := "wss://" + httpTestHost + tc.suffix
			result := sc.Scan(t.Context(), strings.Replace(raw, "wss:", "https:", 1))
			if !result.Allowed || len(result.CredentialAudienceAllows)+len(result.Exemptions) != 1 {
				t.Fatalf("scan = %+v", result)
			}
			tracker := f.p.newWSEgressTrackerForPolicy(t.Context(), cfg, cfg.CanonicalPolicyHash(), sc, &url.URL{Scheme: "wss", Host: httpTestHost})
			sent := tracker.sentURL(sc, raw, result, false)
			tracker.allows(SiteWSURLTarget, sent.CredentialAudienceAllows)
			tracker.urlResult(sent, false)
			tracker.finish(true)
			if ds := readSignedReverseDecisions(t, f.dir, run.Session()); len(ds) != 2*tc.want {
				t.Fatalf("decisions = %+v, want %d pairs", ds, tc.want)
			}
		})
	}
}

// A scan that didn't finish can't say what was sent, so nothing is recorded and
// the run is marked incomplete.
func TestUnfinishedSeamScanMarksTheRunIncomplete(t *testing.T) {
	f := newWSEvidenceFixture(t, func(cfg *config.Config) { cfg.RequestBodyScanning.DisablePatterns = []string{"Marker"} })
	run := f.start(t, "unfinished-seam")
	p, cfg, sc := f.p, f.p.CurrentConfig(), f.p.ScannerPtr().Load()
	u := &url.URL{Scheme: "wss", Host: httpTestHost, Path: "/"}
	ctx, cancel := context.WithCancel(t.Context())
	tracker := p.newWSEgressTrackerForPolicy(ctx, cfg, cfg.CanonicalPolicyHash(), sc, u)
	defer tracker.close()
	r := &wsRelay{cfg: cfg, scanner: sc, targetURL: u.String(), egress: tracker}
	matches := sc.ScanTextForDLPQuiet(ctx, wsMarker+" clean").Findings()
	if len(matches) == 0 {
		t.Fatal("the marker did not match")
	}
	cancel()
	r.recordExemptSends(ctx, SiteWSMessages, matches, wsLookback{tail: wsMarker + " ", tailCards: wsMarker + " ", message: "clean", messageCards: "clean"})
	if !run.Interrupted() {
		t.Fatal("the run was not marked incomplete")
	}
	if ds := readSignedReverseDecisions(t, f.dir, run.Session()); len(ds) != 0 {
		t.Fatalf("decisions = %+v, want none", ds)
	}
}

// An unfinished URL check only affects the run if the request is then sent.
func TestUnfinishedURLCheckWaitsForTheSend(t *testing.T) {
	result := scanner.Result{Allowed: true, Exemptions: []scanner.DLPExemption{{PatternName: exemptMarkerRule, Kind: "exempt_domains"}}}
	for _, tc := range []struct {
		name string
		sent bool
	}{{"refused", false}, {"sent", true}} {
		t.Run("http/"+tc.name, func(t *testing.T) {
			p, cfg, sc := httpEvidenceProxyWith(t, config.ActionBlock, false, exemptMarkerOnTestHost)
			run, _ := attachHTTPTestRun(t, p, cfg, sc, 10, false)
			raw := "https://" + httpTestHost + "/%zz"
			tracker := p.newHTTPEgress(t.Context(), cfg, sc, &url.URL{Scheme: schemeHTTPS, Host: httpTestHost}, ev.TransportForward)
			defer tracker.close()
			tracker.sentURLResult(httpTarget, sc, raw, "https://"+httpTestHost+"/", result, false)
			if run.Interrupted() {
				t.Fatal("marked incomplete before the request was sent")
			}
			if tc.sent {
				tracker.finishForwarded(t.Context(), true)
			}
			if run.Interrupted() != tc.sent {
				t.Fatalf("incomplete = %t, want %t", run.Interrupted(), tc.sent)
			}
		})
		t.Run("websocket/"+tc.name, func(t *testing.T) {
			f := newWSEvidenceFixture(t, func(cfg *config.Config) {
				cfg.DLP.Patterns[len(cfg.DLP.Patterns)-2].ExemptDomains = []string{httpTestHost}
			})
			run := f.start(t, "unfinished-url-"+tc.name)
			p, cfg, sc := f.p, f.p.CurrentConfig(), f.p.ScannerPtr().Load()
			result := sc.Scan(t.Context(), "https://"+httpTestHost+"/?q="+wsMarker)
			if len(result.Exemptions) != 1 {
				t.Fatalf("scan = %+v", result)
			}
			long := "wss://" + httpTestHost + "/?q=" + strings.Repeat("a", cfg.FetchProxy.Monitoring.MaxURLLength) + "#x"
			tracker := p.newWSEgressTrackerForPolicy(t.Context(), cfg, cfg.CanonicalPolicyHash(), sc, &url.URL{Scheme: "wss", Host: httpTestHost})
			tracker.urlResult(tracker.sentURL(sc, long, result, false), false)
			if run.Interrupted() {
				t.Fatal("marked incomplete before the handshake was sent")
			}
			if tc.sent {
				tracker.finish(true)
			} else {
				tracker.close() // how a refused handshake settles
			}
			if run.Interrupted() != tc.sent {
				t.Fatalf("incomplete = %t, want %t", run.Interrupted(), tc.sent)
			}
		})
	}
}

func exemptMarkerOnTestHost(cfg *config.Config) {
	cfg.DLP.Patterns[len(cfg.DLP.Patterns)-1].ExemptDomains = []string{httpTestHost}
}

// Other rules that match in the tail neither hide nor invent a record.
func TestSeamRepeatIsFoundPerRule(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte("BENIGN_EGRESS_MARKER"))
	for _, tc := range []struct {
		name          string
		rules         map[string]string
		tail, message string
		want          []string
	}{
		{"overlapping_rule_does_not_hide_it", map[string]string{"P1": "ABCDEF", "P2": "BC"}, "ABCDEFABC", "DEF", []string{"P1"}},
		{"cut_does_not_invent_a_match", map[string]string{"P": "BENIGN_EGRESS_MARKER", "Q": "^ENIGN_EGRESS_MARKER_END"}, "BENIGN_EGRESS_MARKER", "_END", nil},
		{"message_start_does_not_invent_a_match", map[string]string{"P": "KEY-[0-9]{4}", "Q": "^plain"}, "KEY-1111 ", "plain", nil},
		{"second_value_of_one_rule", map[string]string{"P": "KEY-[0-9]{4}"}, "KEY-1111 ", "KEY-2222", []string{"P"}},
		{"anchored_alternative", map[string]string{"P": "SECRET|^[SC]"}, "SECRETCCCCSEC", "RET", []string{"P"}},
		{"anchored_alternative_without_a_repeat", map[string]string{"P": "SECRET|^[SC]"}, "SECRETCCCCSEC", "OND", nil},
		{"encoded_repeat", map[string]string{"P": "BENIGN_EGRESS_MARKER"}, encoded + " " + encoded[:12], encoded[12:], []string{"P"}},
		{"second_value_across_the_seam", map[string]string{"P": "KEY-[0-9]{4}"}, "KEY-1111 KEY-22", "22", []string{"P"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testScannerConfig()
			for name, regex := range tc.rules {
				cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: name, Regex: regex, Severity: config.SeverityMedium})
				cfg.RequestBodyScanning.DisablePatterns = append(cfg.RequestBodyScanning.DisablePatterns, name)
			}
			sc := scanner.MustNew(cfg)
			t.Cleanup(sc.Close)
			r := &wsRelay{cfg: cfg, scanner: sc, targetURL: "wss://" + httpTestHost + "/"}
			back := wsLookback{tail: tc.tail, tailCards: tc.tail, message: tc.message, messageCards: tc.message}
			all, err := r.scanExempt(t.Context(), back.tail+back.message, back.tailCards+back.messageCards, false)
			if err != nil {
				t.Fatal(err)
			}
			if len(all) == 0 {
				t.Fatal("the joined text did not match")
			}
			var got []string
			sent, err := r.sentNow(t.Context(), all, back)
			if err != nil {
				t.Fatal(err)
			}
			for _, drop := range sent {
				if !slices.Contains(got, drop.match.PatternName) {
					got = append(got, drop.match.PatternName)
				}
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("sent now = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestExemptMatchesKeepsTheCallersFindings(t *testing.T) {
	cfg := config.Defaults()
	disableBenignMarker(cfg)
	r := &wsRelay{cfg: cfg, targetURL: "wss://" + httpTestHost + "/"}
	matches := []scanner.TextDLPMatch{{PatternName: exemptMarkerRule}, {PatternName: "Kept"}}
	if got := r.exemptMatches(matches); len(got) != 1 {
		t.Fatalf("exempt matches = %+v, want one", got)
	}
	if matches[0].PatternName != exemptMarkerRule || matches[1].PatternName != "Kept" {
		t.Fatalf("the caller's findings changed: %+v", matches)
	}
}

// A number split across JSON messages is joined from its typed parts.
func TestTypedNumberSeamRepeatIsRecorded(t *testing.T) {
	cfg := testScannerConfig()
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: exemptMarkerRule, Regex: "7319955173199551", Severity: config.SeverityMedium})
	disableBenignMarker(cfg)
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	r := &wsRelay{cfg: cfg, scanner: sc, targetURL: "wss://" + httpTestHost + "/"}
	const first, second = "73199551", "73199551"
	for _, tc := range []struct {
		name, tail, message string
		want                bool
	}{
		{"second_copy_completed", first + second + " " + first, second, true},
		{"only_an_earlier_copy", first + second + " ", "42", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			back := wsLookback{tail: tc.tail, tailCards: "\x1f" + tc.tail, message: tc.message, messageCards: "\x1f" + tc.message, typedCards: true}
			all, err := r.scanExempt(t.Context(), back.tail+back.message, back.tailCards+back.messageCards, true)
			if err != nil {
				t.Fatal(err)
			}
			if len(all) == 0 {
				t.Fatal("the joined numbers did not match")
			}
			if got, err := r.sentNow(t.Context(), all, back); err != nil || (len(got) > 0) != tc.want {
				t.Fatalf("sent now = %+v, want recorded=%t", got, tc.want)
			}
		})
	}
}

func TestExemptionWithRewrittenAndSentValuesCountsOnce(t *testing.T) {
	drop := func(transformed bool) droppedBodyDLPMatch {
		return droppedBodyDLPMatch{match: scanner.TextDLPMatch{PatternName: exemptMarkerRule}, reason: dropDisabled, transformed: transformed}
	}
	for name, tc := range map[string]struct {
		drops []droppedBodyDLPMatch
		want  ev.ByteForm
	}{
		"rewritten_then_sent": {[]droppedBodyDLPMatch{drop(true), drop(false)}, ev.ByteFormOriginal},
		"sent_then_rewritten": {[]droppedBodyDLPMatch{drop(false), drop(true)}, ev.ByteFormOriginal},
		"all_rewritten":       {[]droppedBodyDLPMatch{drop(true), drop(true)}, ev.ByteFormTransformed},
	} {
		t.Run(name, func(t *testing.T) {
			if xs := droppedExemptions(tc.drops); len(xs) != 1 || xs[0].form != tc.want {
				t.Fatalf("exemptions = %+v, want one with form %s", xs, tc.want)
			}
		})
	}
}

func TestRedirectHeaderExemptionIsRecorded(t *testing.T) {
	p, cfg, sc := httpEvidenceProxyWith(t, config.ActionBlock, false, disableBenignMarker)
	run, dir := attachHTTPTestRun(t, p, cfg, sc, 10, false)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/done", http.StatusFound)
		}
	}))
	defer srv.Close()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Note", httpMarker)
	tracker := p.newHTTPEgress(t.Context(), cfg, sc, req.URL, ev.TransportFetch)
	resp, err := tracker.do(p.client, req)
	tracker.close()
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	requireExemptDecision(t, httpDecisions(t, run, dir, 1)[0], httpRedirectHeaders.site(ev.TransportFetch).ID,
		exemptMarkerRule, httpExemptionRef("disabled", exemptMarkerRule), ev.ByteFormOriginal)
}

// The reverse proxy must stop an exempt header or body value it can't record.
// Its URL check ignores exempt_domains, so an exempt URL value is refused anyway.
func TestReverseProxyRefusesUnrecordedExemption(t *testing.T) {
	for _, tc := range []struct {
		name, method, header, value, body string
	}{
		{name: "header", method: http.MethodGet, header: "X-Note", value: httpMarker},
		{name: "write condition", method: http.MethodPut, header: "If-None-Match", value: `"` + httpMarker + `"`},
		{name: "body", method: http.MethodPost, body: httpMarker},
	} {
		for _, writerWorks := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/writer_works=%t", tc.name, writerWorks), func(t *testing.T) {
				rp, run, _ := newTestReverseEgressSetupWith(t, config.ActionBlock, true, disableBenignMarker)
				var emitter atomic.Pointer[receipt.Emitter]
				emitter.Store(newReceiptProxyHelper(t).emitter)
				rp.SetReceiptEmitter(&emitter)
				if !writerWorks {
					start, end := run.Seal()
					observeAllReverseSites(t, run, start, end)
				}
				req := httptest.NewRequestWithContext(t.Context(), tc.method, "/", strings.NewReader(tc.body))
				req.Header.Set("Content-Type", "text/plain")
				if tc.header != "" {
					req.Header.Set(tc.header, tc.value)
				}
				w := httptest.NewRecorder()
				rp.ServeHTTP(w, req)
				want := http.StatusOK
				if !writerWorks {
					want = http.StatusForbidden
				}
				if w.Code != want {
					t.Fatalf("status = %d, want %d: %s", w.Code, want, w.Body)
				}
			})
		}
	}
}

func TestExemptionIsRecordedOncePerRequest(t *testing.T) {
	rp, run, dir := newTestReverseEgressSetupWith(t, config.ActionBlock, false, disableBenignMarker)
	variants := []string{"BENIGN_EGRESS_MARKER", "BENIGN-EGRESS-MARKER", "BENIGN-EGRESS_MARKER"}
	var body strings.Builder
	for i := range 30 {
		_, _ = fmt.Fprintf(&body, "%q:%q,", fmt.Sprintf("field%d", i), variants[i%len(variants)])
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", strings.NewReader("{"+strings.TrimSuffix(body.String(), ",")+"}"))
	req.Header.Set("Content-Type", contentTypeJSON)
	req.Header.Set("X-Note", httpMarker)
	w := httptest.NewRecorder()
	rp.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d %s", w.Code, w.Body)
	}
	counts := map[ev.SiteID]int{}
	for _, d := range readSignedReverseDecisions(t, dir, run.Session()) {
		if d.Phase == ev.PhaseIntent {
			requireExemptDecision(t, d, d.SiteID, exemptMarkerRule, httpExemptionRef("disabled", exemptMarkerRule), ev.ByteFormOriginal)
			counts[d.SiteID]++
		}
	}
	if len(counts) != 2 || counts[SiteReverseHeader] != 1 || counts[SiteReverseBodyOriginal] != 1 {
		t.Fatalf("exempt records by site = %v, want one header and one body", counts)
	}
}

func TestSigV4AllowancesAreNamedWithoutDroppedMatches(t *testing.T) {
	cfg := sigV4CredentialRouteTestConfig()
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.ScanHeaders = true
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	var reasons []string
	dropped := func(_ scanner.TextDLPMatch, reason string) { reasons = append(reasons, reason) }

	req := BodyScanRequest{
		Body: strings.NewReader(`{"url":"` + sigV4CredentialRouteTestURL() + `"}`), Method: http.MethodPost, ContentType: contentTypeJSON, MaxBytes: 1 << 20, Scanner: sc,
		Host: httpTestHost, Path: "/v1/graphql", EntropyRoutePath: "/v1/graphql", Scheme: schemeHTTPS, Target: "https://" + httpTestHost + "/v1/graphql", Action: config.ActionBlock, OnDroppedDLP: dropped,
	}
	applySigV4CredentialRouteConfig(&req, cfg)
	_, result := scanRequestBody(t.Context(), req)
	if !result.Clean {
		t.Fatalf("routed body was not clean: %+v", result)
	}
	xs := result.exemptions(nil)
	if len(xs) != 1 || xs[0].auth.Ref != sigV4RouteRef || xs[0].auth.Origin != ev.PolicyOriginOperator || xs[0].rule != awsAccessIDRule {
		t.Fatalf("body exemptions = %+v", xs)
	}

	headers := http.Header{"Authorization": {buildSigV4Authorization(sigV4HeaderTestKey())}}
	var observed httpEgressObservation
	if got := scanRequestHeadersForTargetWithDropped(observed.withContext(t.Context()), headers, cfg, sc, sigV4HeaderAWSTarget, dropped); got != nil && !got.Clean {
		t.Fatalf("AWS header was not clean: %+v", got)
	}
	xs = observed.headerExemptions()
	if len(xs) != 1 || xs[0].auth.Ref != "exemption.sigv4" || xs[0].auth.Origin != ev.PolicyOriginBuiltin {
		t.Fatalf("header exemptions = %+v", xs)
	}
	// Ordinary AWS traffic must not appear in the dropped-match log or metric.
	if len(reasons) != 0 {
		t.Fatalf("SigV4 allowances reported as dropped matches: %v", reasons)
	}
}

// Redacting one value must not make another, sent untouched, look rewritten.
func TestExemptValueBesideRedactedOneStaysOriginal(t *testing.T) {
	cfg := testScannerConfig()
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: exemptMarkerRule, Regex: "BENIGN[_-]EGRESS[_-]MARKER", Severity: config.SeverityMedium})
	disableBenignMarker(cfg)
	applyWSRedactionTestProfile(cfg)
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	p, err := New(cfg, audit.NewNop(), sc, metrics.New())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	key := wsRedactionE2ESecret()
	encoded := base64.StdEncoding.EncodeToString([]byte(httpMarker))
	const form = "application/x-www-form-urlencoded"
	part := func(name, value string) string {
		return "--b\r\nContent-Disposition: form-data; name=\"" + name + "\"\r\n\r\n" + value + "\r\n"
	}
	for _, tc := range []struct{ name, contentType, body, stays string }{
		{"separate_fields", contentTypeJSON, `{"note":"` + httpMarker + `","key":"` + key + `"}`, "MARKER"},
		{"same_field", contentTypeJSON, `{"note":"` + key + ` and ` + httpMarker + `"}`, "MARKER"},
		{"adjacent", contentTypeJSON, `{"note":"` + key + ` ` + httpMarker + `"}`, "MARKER"},
		{"nested_and_array", contentTypeJSON, `{"a":[{"note":"x ` + httpMarker + ` y"},"` + key + `"]}`, "MARKER"},
		{"escaped", contentTypeJSON, `{"note":"BENIGN\u005fEGRESS_MARKER","key":"` + key + `"}`, "MARKER"},
		{"encoded", contentTypeJSON, `{"note":"` + encoded + `","key":"` + key + `"}`, encoded},
		{"form", form, "note=" + httpMarker + "&key=" + key, "MARKER"},
		{"multipart", "multipart/form-data; boundary=b", part("note", httpMarker) + part("key", key) + "--b--\r\n", "MARKER"},
		{"plain_text", "text/plain", httpMarker + " " + key, "MARKER"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dropped []droppedBodyDLPMatch
			req := BodyScanRequest{
				Body: strings.NewReader(tc.body), Method: http.MethodPost, ContentType: tc.contentType, MaxBytes: 1 << 20, Scanner: sc,
				Host: httpTestHost, Target: "https://" + httpTestHost + "/", Action: config.ActionWarn, DisablePatterns: cfg.RequestBodyScanning.DisablePatterns,
				OnDroppedDLP: func(m scanner.TextDLPMatch, reason string) {
					dropped = append(dropped, droppedBodyDLPMatch{match: m, reason: reason})
				},
			}
			applyBodyScanRedaction(&req, p.currentRedactionRuntimeFor(cfg))
			sent, result := scanRequestBody(t.Context(), req)
			if result.RedactionBlockReason != "" {
				// Redaction can't rewrite this format, so the request is refused.
				if result.Clean || result.Action != config.ActionBlock || tc.contentType == contentTypeJSON {
					t.Fatalf("clean=%t action=%s reason=%s", result.Clean, result.Action, result.RedactionBlockReason)
				}
				return
			}
			if !strings.Contains(string(sent), tc.stays) {
				t.Fatalf("marker missing from the forwarded body, %d bytes", len(sent))
			}
			if strings.Contains(string(sent), key) {
				t.Fatal("redacted value was forwarded unchanged")
			}
			var raw bool
			for _, x := range result.exemptions(dropped) {
				raw = raw || x.form == ev.ByteFormOriginal
			}
			if !raw {
				t.Fatalf("value sent unchanged was recorded as %+v", result.exemptions(dropped))
			}
		})
	}
}

// A body can carry an AWS signature under an operator route in several shapes.
func TestSigV4RouteExemptionAcrossBodyShapes(t *testing.T) {
	cfg := sigV4CredentialRouteTestConfig()
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.SigV4CredentialRoutes[0].ContentTypes = []string{contentTypeJSON, "multipart/form-data"}
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	signed := `{"url":"` + sigV4CredentialRouteTestURL() + `"}`
	var zipped bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	if _, err := zw.Write([]byte(signed)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, contentType, coding, body string
		want                            int
	}{
		{"json", contentTypeJSON, "", signed, 1},
		{"gzip", contentTypeJSON, "gzip", zipped.String(), 1},
		{"multipart", "multipart/form-data; boundary=b", "", "--b\r\nContent-Disposition: form-data; name=\"url\"\r\n\r\n" + sigV4CredentialRouteTestURL() + "\r\n--b--\r\n", 1},
		{"no_signature", contentTypeJSON, "", `{"url":"https://api.vendor.example/"}`, 0},
		{"empty", contentTypeJSON, "", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The second pass reuses what the scanner remembers about clean text.
			for range 2 {
				req := BodyScanRequest{
					Body: strings.NewReader(tc.body), Method: http.MethodPost, ContentType: tc.contentType, ContentEncoding: tc.coding, MaxBytes: 1 << 20, Scanner: sc,
					Host: httpTestHost, Path: "/v1/graphql", EntropyRoutePath: "/v1/graphql", Scheme: schemeHTTPS, Target: "https://" + httpTestHost + "/v1/graphql", Action: config.ActionBlock,
				}
				applySigV4CredentialRouteConfig(&req, cfg)
				_, result := scanRequestBody(scanner.WithCleanScanScope(t.Context(), "agent"), req)
				if !result.Clean {
					t.Fatalf("body was not clean: action=%s reason=%s matches=%d", result.Action, result.Reason, len(result.DLPMatches))
				}
				if xs := result.exemptions(nil); len(xs) != tc.want {
					t.Fatalf("exemptions = %+v, want %d", xs, tc.want)
				}
			}
		})
	}
}

// Whatever host and rule spelling the scan accepted, signing must accept too.
func TestSigningAcceptsWhatTheScanExempted(t *testing.T) {
	const marker = "BENIGN_EGRESS_MARKER"
	longRule := strings.Repeat("Very Long Rule Name ", 12)
	for _, tc := range []struct {
		name, rule, target, suppress string
		exempt                       []string
		profile                      bool
	}{
		{name: "trailing_dot_host", rule: exemptMarkerRule, target: "https://api.vendor.example./x", exempt: []string{"api.vendor.example"}},
		{name: "upper_case_host_and_port", rule: exemptMarkerRule, target: "https://API.vendor.example:8443/x", exempt: []string{"*.VENDOR.example"}},
		{name: "ipv6_host", rule: exemptMarkerRule, target: "https://[2001:db8::1]:8443/x", exempt: []string{"2001:db8::1"}},
		{name: "long_rule_name", rule: longRule, target: "https://api.vendor.example/x", exempt: []string{"api.vendor.example"}},
		{name: "non_ascii_rule_name", rule: "Clé privée", target: "https://api.vendor.example/x", exempt: []string{"api.vendor.example"}},
		{name: "agent_profile_pattern", rule: exemptMarkerRule, target: "https://api.vendor.example/x", exempt: []string{"api.vendor.example"}, profile: true},
		{name: "suppress_directory", rule: exemptMarkerRule, target: "https://api.vendor.example/v1/x", suppress: "https://api.vendor.example/v1/"},
		{name: "suppress_port", rule: exemptMarkerRule, target: "https://api.vendor.example/v1", suppress: "https://api.vendor.example:443/v1"},
		{name: "suppress_domain_glob", rule: exemptMarkerRule, target: "https://api.vendor.example/v1", suppress: "*.vendor.example*"},
		{name: "suppress_basename_glob", rule: exemptMarkerRule, target: "https://api.vendor.example/a/b.txt", suppress: "*.txt"},
		{name: "suppress_question_mark", rule: exemptMarkerRule, target: "https://api1.vendor.example/v1", suppress: "https://api?.vendor.example/*"},
		{name: "suppress_url_in_query", rule: exemptMarkerRule, target: "https://api.vendor.example/x?callback=https://app.vendor.example/done", suppress: "*callback=https://app.vendor.example/*"},
		{name: "suppress_ipv6", rule: exemptMarkerRule, target: "https://[2001:db8::1]/v1", suppress: "https://[2001:db8::1]/v1"},
		{name: "suppress_long_rule", rule: longRule, target: "https://api.vendor.example/v1", suppress: "https://api.vendor.example/v1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pattern := config.DLPPattern{Name: tc.rule, Regex: marker, Severity: config.SeverityMedium, ExemptDomains: tc.exempt}
			scanCfg := config.Defaults()
			scanCfg.Internal = nil
			scanCfg.RequestBodyScanning.Enabled = true
			scanCfg.DLP.Patterns = append(scanCfg.DLP.Patterns, pattern)
			if tc.suppress != "" {
				scanCfg.Suppress = []config.SuppressEntry{{Rule: tc.rule, Path: tc.suppress}}
			}
			sc := scanner.MustNew(scanCfg)
			t.Cleanup(sc.Close)
			signCfg := scanCfg
			if tc.profile {
				signCfg = config.Defaults()
				signCfg.Agents = map[string]config.AgentProfile{"a": {DLP: &config.AgentDLP{Patterns: []config.DLPPattern{pattern}}}}
			}
			var xs []egressExemption
			site := httpTarget
			if tc.suppress == "" {
				sc.Scan(t.Context(), tc.target+"?note="+marker) // a repeat must still report it
				xs = urlExemptions(sc.Scan(t.Context(), tc.target+"?note="+marker))
			} else {
				site = httpBodyOriginal
				var dropped []droppedBodyDLPMatch
				_, result := scanRequestBody(t.Context(), BodyScanRequest{
					Body: strings.NewReader(marker), Method: http.MethodPost, ContentType: "text/plain", MaxBytes: 1 << 10, Scanner: sc, Target: tc.target, Suppress: scanCfg.Suppress, Action: config.ActionBlock,
					OnDroppedDLP: func(m scanner.TextDLPMatch, reason string) {
						dropped = append(dropped, droppedBodyDLPMatch{match: m, reason: reason})
					},
				})
				xs = result.exemptions(dropped)
			}
			if len(xs) != 1 {
				t.Fatalf("scan exempted %+v, want one", xs)
			}
			u, err := url.Parse(tc.target)
			if err != nil {
				t.Fatal(err)
			}
			host, redacted := reverseEgressDestination(t.Context(), sc, u)
			d := httpTestDecision(site.site(ev.TransportForward))
			d.DestinationRef, d.DestinationRedaction = host, redacted
			d.PatternClass, d.RuleID, d.FindingDisposition = xs[0].class, egressRuleID(xs[0].rule), ev.FindingExempt
			d.PlannedByteForm, d.Authorization = xs[0].form, xs[0].auth
			if err := d.Validate(); err != nil {
				t.Fatalf("decision is not valid: %v", err)
			}
			if !egressExemptionConfigured(signCfg, d) {
				t.Fatalf("signing refused what the scan exempted: %+v", d)
			}
		})
	}
}

func TestWebSocketExemptionForms(t *testing.T) {
	disableMarker := func(cfg *config.Config) { cfg.RequestBodyScanning.DisablePatterns = []string{"Marker"} }
	t.Run("redacted_value_is_not_recorded_as_sent_unchanged", func(t *testing.T) {
		f := newWSEvidenceFixture(t, func(cfg *config.Config) {
			cfg.Enforce = ptrBool(false)
			cfg.RequestBodyScanning.Enabled = true
			cfg.RequestBodyScanning.Action = config.ActionWarn
			cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: "ExemptKey", Regex: wsRedactionE2ESecret(), Severity: config.SeverityMedium})
			cfg.RequestBodyScanning.DisablePatterns = []string{"ExemptKey"}
			applyWSRedactionTestProfile(cfg)
		})
		run := f.start(t, "exempt-redacted")
		reply := wsEvidenceEcho(t, f.dial(t), `{"prompt":"use `+wsRedactionE2ESecret()+` to deploy"}`)
		if reply != `{"prompt":"use `+wsPlaceholderAnthropic+` to deploy"}` {
			t.Fatal("echo did not match the redacted frame")
		}
		wsEvidenceDrain(t, run)
		var found int
		for _, d := range readSignedReverseDecisions(t, f.dir, run.Session()) {
			if d.Phase == ev.PhaseIntent && d.FindingDisposition == ev.FindingExempt {
				found++
				requireExemptDecision(t, d, SiteWSContentOriginal, "ExemptKey", httpExemptionRef("disabled", "ExemptKey"), ev.ByteFormTransformed)
			}
		}
		if found != 1 || run.Interrupted() {
			t.Fatalf("exempt records = %d, interrupted = %t", found, run.Interrupted())
		}
	})
	t.Run("value_split_across_messages", func(t *testing.T) {
		f := newWSEvidenceFixture(t, disableMarker)
		run := f.start(t, "exempt-split")
		c := f.dial(t)
		half := len(wsMarker) / 2
		wsEvidenceEcho(t, c, wsMarker[:half])
		wsEvidenceEcho(t, c, wsMarker[half:])
		f.pair(t, run, SiteWSMessages, ev.FindingExempt, ev.ByteFormOriginal)
	})
	t.Run("control_frame", func(t *testing.T) {
		f := newWSEvidenceFixture(t, disableMarker)
		run := f.start(t, "exempt-control")
		c := f.dial(t)
		if err := wsutil.WriteClientMessage(c, ws.OpPing, []byte(wsMarker)); err != nil {
			t.Fatal(err)
		}
		wsEvidenceEcho(t, c, "hello")
		f.pair(t, run, SiteWSControl, ev.FindingExempt, ev.ByteFormOriginal)
	})
	t.Run("header", func(t *testing.T) {
		f := newWSEvidenceFixture(t, disableMarker)
		run := f.start(t, "exempt-header")
		target := &url.URL{Scheme: "wss", Host: httpTestHost}
		tracker := f.p.newWSEgressTracker(t.Context(), f.p.CurrentConfig(), f.p.ScannerPtr().Load(), target)
		ctx := context.WithValue(t.Context(), wsEgressKey{}, tracker)
		headers := http.Header{"User-Agent": {wsMarker}, "Cookie": {wsMarker}}
		if blocked, _, _, _, _, err := f.p.dlpScanWSHeaders(ctx, headers, f.p.ScannerPtr().Load(), f.p.CurrentConfig(), target.String()+"/", audit.LogContext{}); err != nil || blocked {
			t.Fatalf("blocked=%t err=%v", blocked, err)
		}
		tracker.finish(true)
		f.pair(t, run, SiteWSHeader, ev.FindingExempt, ev.ByteFormOriginal)
	})
	// The relay rescans the end of earlier messages. Only the message that sends
	// a value, or completes it, may be recorded for it.
	for _, mode := range []string{"text", "body", "redacting"} {
		for _, tc := range []struct {
			name     string
			messages []string
			control  bool
			want     int
		}{
			{"exempt_then_clean", []string{wsMarker, "hello", "again"}, false, 1},
			{"exempt_twice", []string{wsMarker, "hello", wsMarker}, false, 2},
			{"split_then_clean", []string{wsMarker[:len(wsMarker)/2], wsMarker[len(wsMarker)/2:], "hello"}, false, 1},
			{"exempt_then_split_copy", []string{wsMarker, wsMarker[:len(wsMarker)/2], wsMarker[len(wsMarker)/2:], "hello"}, false, 2},
			{"labelled_parts", []string{"part 1: " + wsMarker, "part 2: goodbye"}, false, 1},
			{"json_numbers_after", []string{`{"note":"` + wsMarker + `","n":1}`, `{"n":2}`, `{"n":3}`}, false, 1},
			{"control_then_clean", []string{wsMarker, "hello", "again"}, true, 1},
		} {
			// Redaction accepts only JSON, so a value can't be split there.
			if mode == "redacting" && tc.name != "exempt_then_clean" && tc.name != "exempt_twice" {
				continue
			}
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				f := newWSEvidenceFixture(t, func(cfg *config.Config) {
					disableMarker(cfg)
					cfg.RequestBodyScanning.Enabled = mode != "text"
					if mode == "redacting" {
						applyWSRedactionTestProfile(cfg)
					}
				})
				run := f.start(t, "exempt-lookback")
				c := f.dial(t)
				last := "done"
				if mode == "redacting" {
					last = `"done"`
				}
				for _, message := range tc.messages {
					if mode == "redacting" {
						message = `{"note":"` + message + `"}`
					}
					if !tc.control {
						wsEvidenceEcho(t, c, message)
						continue
					}
					if err := wsutil.WriteClientMessage(c, ws.OpPing, []byte(message)); err != nil {
						t.Fatal(err)
					}
				}
				wsEvidenceEcho(t, c, last)
				wsEvidenceDrain(t, run)
				records := 0
				for _, d := range readSignedReverseDecisions(t, f.dir, run.Session()) {
					if d.Phase == ev.PhaseIntent {
						records++
					}
				}
				if records != tc.want || run.Interrupted() {
					t.Fatalf("records = %d, want %d, interrupted = %t", records, tc.want, run.Interrupted())
				}
			})
		}
	}
	t.Run("handshake_url_and_header_count_separately", func(t *testing.T) {
		f := newWSEvidenceFixture(t, nil)
		run := f.start(t, "exempt-handshake")
		target := &url.URL{Scheme: "wss", Host: "sts.us-east-1.amazonaws.com"}
		tracker := f.p.newWSEgressTracker(t.Context(), f.p.CurrentConfig(), f.p.ScannerPtr().Load(), target)
		for _, site := range []ev.SiteID{SiteWSURLTarget, SiteWSHeader, SiteWSHeader} {
			tracker.exemptions(site, []egressExemption{sigV4Exemption()})
		}
		tracker.finish(true)
		var sites []ev.SiteID
		for _, d := range readSignedReverseDecisions(t, f.dir, run.Session()) {
			if d.Phase == ev.PhaseIntent {
				sites = append(sites, d.SiteID)
			}
		}
		if !slices.Equal(sites, []ev.SiteID{SiteWSURLTarget, SiteWSHeader}) {
			t.Fatalf("recorded sites = %v", sites)
		}
	})
	t.Run("required_and_unrecorded_frame_is_refused", func(t *testing.T) {
		f := newWSEvidenceFixture(t, func(cfg *config.Config) {
			cfg.FlightRecorder.RequireReceipts = true
			disableMarker(cfg)
		})
		f.cfg.Authorize = func(ev.Decision) bool { return false }
		f.start(t, "exempt-refused")
		backend, _, delivered, done := websocketBoundaryBackend(t)
		f.backend = backend
		c := f.dial(t)
		if err := wsutil.WriteClientMessage(c, ws.OpText, []byte(wsMarker)); err != nil {
			t.Fatal(err)
		}
		if frame, err := ws.ReadFrame(c); err != nil || frame.Header.OpCode != ws.OpClose {
			t.Fatalf("expected refusal, got %v, %v", frame.Header, err)
		}
		assertWebSocketBoundaryBackendReceivedNothing(t, delivered, done)
	})
}
