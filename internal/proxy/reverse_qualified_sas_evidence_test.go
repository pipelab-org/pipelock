// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/contract/egresswriter"
	"github.com/luckyPipewrench/pipelock/internal/contract/proxydecision"
	"github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// TestReverseProxyEgressEvidenceQualifiedSASLegitimateRefused checks the
// released v3.8 behavior for a legitimate qualified attestation SAS download in
// submit profile under request_body_scanning.action=block: the full-URL scan
// records its permit on the target site, the path+query finding is refused and
// recorded on the path site, and nothing reaches the upstream.
func TestReverseProxyEgressEvidenceQualifiedSASLegitimateRefused(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	cfg.ReverseProxy.Enabled = true
	cfg.ReverseProxy.Profile = config.ReverseProxyProfileSubmit
	cfg.ReverseProxy.Upstream = "https://tmaproduction.blob.core.windows.net"
	cfg.ReverseProxy.AllowedMethods = []string{http.MethodGet}
	cfg.ReverseProxy.AllowedPaths = []config.ReverseProxyPathRule{{Exact: "/attestations/1152497359/2026/10/03/52325653.json.sn"}}
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.Action = config.ActionBlock
	cfg.FlightRecorder.Enabled = true
	cfg.FlightRecorder.RequireReceipts = true
	cfg.ApplyDefaults()
	// Disable DNS SSRF lookups after ApplyDefaults so unit tests never depend
	// on external DNS resolution for the public attestation hostname.
	cfg.Internal = nil

	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	upstreamURL, err := url.Parse(cfg.ReverseProxy.Upstream)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := ReverseProxyEgressRegistryForProfile(cfg.ReverseProxy.Profile)
	if err != nil {
		t.Fatal(err)
	}
	recDir := t.TempDir()
	rec, err := recorder.NewWithScanner(recorder.Config{Enabled: true, Dir: recDir, Redact: true, SignCheckpoints: true}, sc, priv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	authFn := AuthorizeReverseEgressDecision(reg, cfg, sc, upstreamURL)
	run, err := egresswriter.NewRun(egresswriter.WriterConfig{
		Registry:     reg,
		Recorder:     rec,
		Session:      "egress",
		Principal:    "local",
		Actor:        "pipelock",
		PolicyHash:   cfg.CanonicalPolicyHash(),
		Signer:       proxydecision.NewKeyedSigner(priv),
		PublicKey:    pub,
		Timeout:      time.Minute,
		MaxDecisions: 10,
		Authorize:    authFn,
	}, egressevidence.HealthScope{
		Generation:    1,
		AgentID:       "local",
		SessionID:     ReverseProxyEgressScope,
		DestinationID: "rp:github-blob-sas",
	}, true)
	if err != nil {
		t.Fatal(err)
	}

	var cfgPtr atomic.Pointer[config.Config]
	cfgPtr.Store(cfg)
	var scPtr atomic.Pointer[scanner.Scanner]
	scPtr.Store(sc)
	var runPtr atomic.Pointer[egresswriter.Run]
	runPtr.Store(run)

	rp := NewReverseProxy(upstreamURL, &cfgPtr, &scPtr, audit.NewNop(), metrics.New(), nil, nil, nil)
	attachTestReceiptEmitter(t, rp, cfg, sc, priv)
	rp.SetEgressEvidenceRun(&runPtr)
	forwarded := false
	rp.proxy.Transport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		forwarded = true
		httptrace.ContextClientTrace(r.Context()).WroteRequest(httptrace.WroteRequestInfo{})
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("{}")), Request: r}, nil
	})

	now := time.Now().UTC().Truncate(time.Second)
	sum := sha256.Sum256([]byte("test-attestation-bundle-sas"))
	v := url.Values{}
	v.Set("sp", "r")
	v.Set("sv", "2026-12-06")
	v.Set("sr", "b")
	v.Set("spr", "https")
	v.Set("st", now.Add(-5*time.Minute).Format(time.RFC3339))
	v.Set("se", now.Add(30*time.Minute).Format(time.RFC3339))
	v.Set("skoid", "322a4be5-8e0b-4548-9b48-4e436a2c7c75")
	v.Set("sktid", "398a6654-997b-47e9-b12b-9515b896b4de")
	v.Set("skt", now.Add(-5*time.Minute).Format(time.RFC3339))
	v.Set("ske", now.Add(45*time.Minute).Format(time.RFC3339))
	v.Set("sks", "b")
	v.Set("skv", "2026-12-06")
	v.Set("sig", base64.StdEncoding.EncodeToString(sum[:]))

	reqPath := "/attestations/1152497359/2026/10/03/52325653.json.sn?" + v.Encode()
	targetURL := cfg.ReverseProxy.Upstream + reqPath
	urlRes := sc.Scan(t.Context(), targetURL)
	if !urlRes.Allowed || len(urlRes.CredentialAudienceAllows) == 0 {
		t.Fatalf("sc.Scan(%q) = allowed:%v allows:%+v, want allowed with qualified SAS allow", targetURL, urlRes.Allowed, urlRes.CredentialAudienceAllows)
	}
	if gotRule := urlRes.CredentialAudienceAllows[0].QualifiedRule; gotRule != scanner.AudienceRuleGitHubAttestationBundleSAS {
		t.Fatalf("QualifiedRule = %q, want %q", gotRule, scanner.AudienceRuleGitHubAttestationBundleSAS)
	}

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, reqPath, nil)
	w := httptest.NewRecorder()
	rp.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden || forwarded {
		t.Fatalf("legitimate qualified SAS = (status=%d forwarded=%v), want (403, false), body=%s", w.Code, forwarded, w.Body.String())
	}
	start, end := run.Seal()
	observeAllReverseSites(t, run, start, end)
	if got := run.Report(); got.Status != "findings" || got.Observed.Decisions != 2 || !got.Observed.PairedAll {
		t.Fatalf("report = %+v, want findings with 2 paired decisions (target permit + path block)", got)
	}
	wantPermitRef := egressRuleID("audience.Azure SAS Token." + scanner.AudienceRuleGitHubAttestationBundleSAS)
	var targetPermit, pathBlock bool
	for _, dec := range readSignedReverseDecisions(t, recDir, run.Session()) {
		if dec.Phase != egressevidence.PhaseIntent {
			continue
		}
		switch {
		case dec.SiteID == SiteReverseURLTarget && dec.FindingDisposition == egressevidence.FindingAuthorize &&
			dec.Authorization.Kind == egressevidence.AuthorizationPermit && dec.Authorization.Ref == wantPermitRef:
			targetPermit = true
		case dec.SiteID == SiteReverseURLPath && dec.FindingDisposition == egressevidence.FindingBlock:
			pathBlock = true
		}
	}
	if !targetPermit || !pathBlock {
		t.Fatalf("decisions: targetPermit=%v pathBlock=%v, want both", targetPermit, pathBlock)
	}
}
