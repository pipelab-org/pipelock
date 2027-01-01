// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/contract/egresswriter"
	"github.com/luckyPipewrench/pipelock/internal/contract/proxydecision"
	contractreceipt "github.com/luckyPipewrench/pipelock/internal/contract/receipt"
	"github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/mcp"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/redact"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

var httpTestRunPubKeys sync.Map

type countingTestDialer struct {
	base  contextDialer
	calls *atomic.Int32
}

func (d countingTestDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.calls.Add(1)
	return d.base.DialContext(ctx, network, addr)
}

const (
	httpTestHost = "api.vendor.example"
	httpMarker   = "BENIGN-EGRESS-MARKER"
)

func httpEvidenceProxy(t *testing.T, action string, required bool) (*Proxy, *config.Config, *scanner.Scanner) {
	t.Helper()
	return httpEvidenceProxyWith(t, action, required, nil)
}

func httpEvidenceProxyWith(t *testing.T, action string, required bool, configure func(*config.Config)) (*Proxy, *config.Config, *scanner.Scanner) {
	t.Helper()
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"}
	cfg.ForwardProxy.Enabled = true
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
		Name:     "BenignMarker",
		Regex:    "BENIGN[_-]EGRESS[_-]MARKER",
		Severity: config.SeverityMedium,
	})
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.Action = action
	cfg.RequestBodyScanning.ScanHeaders = true
	cfg.RequestBodyScanning.HeaderMode = config.HeaderModeAll
	cfg.FlightRecorder.Enabled = true
	cfg.FlightRecorder.RequireReceipts = required
	if configure != nil {
		configure(cfg)
	}
	cfg.ApplyDefaults()
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, audienceReceiptTestPattern(httpTestHost))

	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)

	p, err := New(cfg, audit.NewNop(), sc, metrics.New())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p, p.CurrentConfig(), sc
}

func attachHTTPTestRun(t *testing.T, p *Proxy, cfg *config.Config, sc *scanner.Scanner, limit int, reject bool) (*egresswriter.Run, string) {
	t.Helper()
	var override func(egressevidence.Decision) bool
	if reject {
		override = func(egressevidence.Decision) bool { return false }
	}
	return attachHTTPTestRunWithAuthorize(t, p, cfg, sc, limit, override)
}

func attachHTTPTestRunWithAuthorize(t *testing.T, p *Proxy, cfg *config.Config, sc *scanner.Scanner, limit int, override func(egressevidence.Decision) bool) (*egresswriter.Run, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	recDir := t.TempDir()
	rec, err := recorder.NewWithScanner(recorder.Config{
		Enabled:         true,
		Dir:             recDir,
		Redact:          true,
		SignCheckpoints: true,
	}, sc, priv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	reg, err := HTTPProxyEgressRegistry()
	if err != nil {
		t.Fatal(err)
	}
	authorize := AuthorizeHTTPProxyEgressDecision(reg, cfg, sc)
	if override != nil {
		base := authorize
		authorize = func(d egressevidence.Decision) bool {
			return base(d) && override(d)
		}
	}
	run, err := egresswriter.NewRun(egresswriter.WriterConfig{
		Registry:   reg,
		Recorder:   rec,
		Session:    "egress",
		Principal:  "local",
		Actor:      "pipelock",
		PolicyHash: cfg.CanonicalPolicyHash(),
		Signer:     proxydecision.NewKeyedSigner(priv),
		PublicKey:  pub,
		// Allow for full scanner-backed receipt reconstruction under race instrumentation.
		Timeout:      time.Minute,
		MaxDecisions: limit,
		Authorize:    authorize,
	}, egressevidence.HealthScope{
		Generation:    1,
		AgentID:       "local",
		SessionID:     "http",
		DestinationID: "http:test",
	}, cfg.FlightRecorder.RequireReceipts)
	if err != nil {
		t.Fatal(err)
	}
	httpTestRunPubKeys.Store(run, pub)
	t.Cleanup(func() { httpTestRunPubKeys.Delete(run) })

	var ptr atomic.Pointer[egresswriter.Run]
	ptr.Store(run)
	p.SetHTTPEgressEvidenceRun(&ptr)
	return run, recDir
}

func httpTestDecision(site egressevidence.Site) egressevidence.Decision {
	return egressevidence.Decision{
		Version: egressevidence.ContractVersion, ActionID: receiptcontent.NewGeneratedID().String(), DecisionID: receiptcontent.NewGeneratedID().String(),
		SiteID: site.ID, Plane: site.Plane, Transport: site.Transport, Location: site.Location, View: site.View, Boundary: site.Boundary, Phase: egressevidence.PhaseIntent,
		DestinationKind: egressevidence.DestinationNetwork, DestinationRef: httpTestHost, PatternClass: egressevidence.PatternConfigured,
		RuleID: "dlp.test", FindingDisposition: egressevidence.FindingBlock, PlannedByteForm: egressevidence.ByteFormNone, PersistencePolicy: egressevidence.PersistenceBestEffort, Authorization: egressevidence.Authorization{Kind: egressevidence.AuthorizationNone},
	}
}

func TestHTTPProxyEgressEvidenceRegistry(t *testing.T) {
	reg, err := HTTPProxyEgressRegistry()
	if err != nil {
		t.Fatal(err)
	}
	if got := len(reg.All()); got != 26 {
		t.Fatalf("got %d classification sites", got)
	}
	for _, s := range reg.All() {
		if s.Plane != egressevidence.PlaneProxy {
			t.Fatal(s)
		}
	}
}

func TestAuthorizeHTTPProxyEgressDecision(t *testing.T) {
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	pat := audienceReceiptTestPattern(httpTestHost)
	pat.CredentialAudienceAuthorizationOnly = true
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, pat)
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.ScanHeaders = true
	cfg.RequestBodyScanning.IssuerBoundSessionCookies = true
	cfg.TLSInterception.Enabled = true
	cfg.RequestBodyScanning.Action = config.ActionRedact
	cfg.FlightRecorder.RequireReceipts = false
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	reg, err := HTTPProxyEgressRegistry()
	if err != nil {
		t.Fatal(err)
	}
	accept := AuthorizeHTTPProxyEgressDecision(reg, cfg, sc)
	for _, site := range reg.All() {
		t.Run(string(site.ID), func(t *testing.T) {
			d := httpTestDecision(site)
			if err := d.ValidateAt(reg); err != nil || !accept(d) {
				t.Fatalf("invalid block: %v", err)
			}
			proxyOnly := isProxyOnlyHTTPHeaderSite(site.Transport, site.ID)
			d.FindingDisposition = egressevidence.FindingObserve
			d.PlannedByteForm = egressevidence.ByteFormOriginal
			if accept(d) != !proxyOnly {
				t.Fatalf("wrong original observation policy for proxyOnly=%t", proxyOnly)
			}
			d.PlannedByteForm = egressevidence.ByteFormNone
			if accept(d) != proxyOnly {
				t.Fatalf("wrong unreleased observation policy for proxyOnly=%t", proxyOnly)
			}
			d.PlannedByteForm = egressevidence.ByteFormTransformed
			if accept(d) != strings.HasSuffix(string(site.ID), ".content") {
				t.Fatal("wrong transformed observation policy")
			}
			d.FindingDisposition = egressevidence.FindingRedact
			if accept(d) != (site.View == egressevidence.ViewPostTransform) {
				t.Fatal("wrong redaction policy")
			}
			d.FindingDisposition = egressevidence.FindingAuthorize
			d.PlannedByteForm = egressevidence.ByteFormOriginal
			if proxyOnly {
				d.PlannedByteForm = egressevidence.ByteFormNone
			}
			d.Authorization = egressevidence.Authorization{Kind: egressevidence.AuthorizationPermit, Origin: egressevidence.PolicyOriginOperator, Ref: egressRuleID("audience." + pat.Name)}
			if accept(d) != (site.Location == egressevidence.LocationHeader && site.View == egressevidence.ViewOriginal) {
				t.Fatal("wrong header permit policy")
			}
			if proxyOnly {
				d.PlannedByteForm = egressevidence.ByteFormOriginal
				if accept(d) {
					t.Fatal("proxy-only header permit accepted with ByteFormOriginal")
				}
				d.PlannedByteForm = egressevidence.ByteFormNone
			}
			d.Authorization.Origin = egressevidence.PolicyOriginBuiltin
			if accept(d) {
				t.Fatal("operator permit accepted with builtin provenance")
			}
			d.Authorization.Ref = issuerCookieRef
			if accept(d) != (site.View == egressevidence.ViewAuthorization) {
				t.Fatal("wrong issuer permit policy")
			}
			d.DestinationRef = ""
			d.DestinationRedaction = &egressevidence.DestinationRedaction{Reason: egressevidence.DestinationClassifiedSensitive}
			if accept(d) {
				t.Fatal("permit with withheld destination")
			}
		})
	}
	d := httpTestDecision(httpTarget.site(egressevidence.TransportFetch))
	d.DestinationRef = "2001:db8::1"
	if !accept(d) {
		t.Fatal("IPv6 rejected")
	}
	d.PersistencePolicy = egressevidence.PersistenceRequired
	if accept(d) {
		t.Fatal("persistence mismatch")
	}
}

func TestAuthorizeHTTPProxyConfiguredExemptions(t *testing.T) {
	const pattern = "BenignMarker"
	for _, tc := range []struct {
		name  string
		kind  string
		site  httpEgressSite
		setup func(*config.Config)
	}{
		{name: "domain", kind: "exempt_domains", site: httpTarget, setup: func(cfg *config.Config) {
			cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: pattern, Regex: "BENIGN[_-]EGRESS[_-]MARKER", Severity: config.SeverityMedium, ExemptDomains: []string{httpTestHost}})
		}},
		{name: "suppress", kind: "suppress", site: httpBodyOriginal, setup: func(cfg *config.Config) {
			cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: pattern, Regex: "BENIGN[_-]EGRESS[_-]MARKER", Severity: config.SeverityMedium})
			cfg.Suppress = []config.SuppressEntry{{Rule: pattern, Path: "https://" + httpTestHost + "/upload"}}
		}},
		{name: "suppress_header", kind: "suppress", site: httpHeaders, setup: func(cfg *config.Config) {
			cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: pattern, Regex: "BENIGN[_-]EGRESS[_-]MARKER", Severity: config.SeverityMedium})
			cfg.Suppress = []config.SuppressEntry{{Rule: pattern, Path: "https://" + httpTestHost + "/upload"}}
		}},
		{name: "disabled", kind: "disabled", site: httpBodyOriginal, setup: func(cfg *config.Config) {
			cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: pattern, Regex: "BENIGN[_-]EGRESS[_-]MARKER", Severity: config.SeverityMedium})
			cfg.RequestBodyScanning.DisablePatterns = []string{pattern}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.DLP.ScanEnv = false
			cfg.RequestBodyScanning.Enabled = true
			cfg.RequestBodyScanning.ScanHeaders = true
			tc.setup(cfg)
			for i := range cfg.DLP.Patterns {
				if cfg.DLP.Patterns[i].Name == "AWS Access ID" {
					cfg.DLP.Patterns[i].Compiled = false
					switch tc.kind {
					case "exempt_domains":
						cfg.DLP.Patterns[i].ExemptDomains = []string{httpTestHost}
					case "disabled":
						cfg.RequestBodyScanning.DisablePatterns = append(cfg.RequestBodyScanning.DisablePatterns, "AWS Access ID")
					case "suppress":
						cfg.Suppress = append(cfg.Suppress, config.SuppressEntry{Rule: "AWS Access ID", Path: "https://" + httpTestHost + "/upload"})
					}
				}
			}
			sc := scanner.MustNew(cfg)
			t.Cleanup(sc.Close)
			reg, err := HTTPProxyEgressRegistry()
			if err != nil {
				t.Fatal(err)
			}
			d := httpTestDecision(tc.site.site(egressevidence.TransportForward))
			d.PatternClass = egressevidence.PatternConfigured
			d.RuleID = egressRuleID(pattern)
			d.FindingDisposition = egressevidence.FindingExempt
			d.PlannedByteForm = egressevidence.ByteFormOriginal
			d.Authorization = egressevidence.Authorization{Kind: egressevidence.AuthorizationExemption, Origin: egressevidence.PolicyOriginOperator, Ref: httpExemptionRef(tc.kind, pattern)}
			if !AuthorizeHTTPProxyEgressDecision(reg, cfg, sc)(d) {
				t.Fatal("authorizer rejected configured exemption")
			}
			forged := d
			forged.Authorization.Ref = httpExemptionRef(tc.kind, "other")
			if AuthorizeHTTPProxyEgressDecision(reg, cfg, sc)(forged) {
				t.Fatal("authorizer accepted unconfigured exemption reference")
			}
			core := d
			core.PatternClass = egressevidence.PatternCoreFloor
			core.RuleID = egressRuleID("AWS Access ID")
			core.Authorization.Ref = httpExemptionRef(tc.kind, "AWS Access ID")
			core.Authorization.Origin = egressevidence.PolicyOriginOperator
			if AuthorizeHTTPProxyEgressDecision(reg, cfg, sc)(core) {
				t.Fatal("authorizer accepted operator exemption for core pattern")
			}
		})
	}
}

func TestHTTPProxyEgressEvidenceConfiguredExemption(t *testing.T) {
	for _, tc := range []struct {
		name, kind string
		location   egressevidence.Location
		blocked    bool
	}{
		{name: "domain_url", kind: "exempt_domains", location: egressevidence.LocationURL},
		{name: "suppress_body", kind: "suppress", location: egressevidence.LocationBody},
		{name: "suppress_header", kind: "suppress", location: egressevidence.LocationHeader},
		{name: "disabled_body", kind: "disabled", location: egressevidence.LocationBody},
		{name: "blocked_by_other_finding", kind: "suppress", location: egressevidence.LocationBody, blocked: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			site := httpBodyOriginal
			switch tc.location {
			case egressevidence.LocationURL:
				site = httpTarget
			case egressevidence.LocationHeader:
				site = httpHeaders
			}
			var hits atomic.Int32
			var received string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				body, _ := io.ReadAll(r.Body)
				received = r.URL.String() + " " + string(body) + " " + r.Header.Get("x-note")
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()
			p, cfg, sc := httpEvidenceProxyWith(t, config.ActionBlock, false, func(cfg *config.Config) {
				for i := range cfg.DLP.Patterns {
					if cfg.DLP.Patterns[i].Name == "BenignMarker" && tc.kind == "exempt_domains" {
						target, err := url.Parse(srv.URL)
						if err != nil {
							t.Fatal(err)
						}
						cfg.DLP.Patterns[i].ExemptDomains = []string{target.Hostname()}
					}
				}
				if tc.kind == "suppress" {
					cfg.Suppress = []config.SuppressEntry{{Rule: "BenignMarker", Path: srv.URL + "/"}}
				}
				if tc.kind == "disabled" {
					cfg.RequestBodyScanning.DisablePatterns = []string{"BenignMarker"}
				}
				if tc.blocked {
					cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: "SecondMarker", Regex: "SECOND[_-]EGRESS[_-]MARKER", Severity: config.SeverityMedium})
				}
			})
			run, dir := attachHTTPTestRun(t, p, cfg, sc, 10, false)
			body := httpMarker
			if tc.blocked {
				body += " SECOND_EGRESS_MARKER"
			}
			if tc.location == egressevidence.LocationHeader {
				body = ""
			}
			url := srv.URL + "/"
			method := http.MethodPost
			if tc.kind == "exempt_domains" {
				url += "?note=" + body
				method = http.MethodGet
				body = ""
			}
			req := httptest.NewRequestWithContext(t.Context(), method, url, strings.NewReader(body))
			if tc.location == egressevidence.LocationHeader {
				req.Header.Set("X-Note", httpMarker)
			}
			if body != "" {
				req.Header.Set("Content-Type", "text/plain")
			}
			w := httptest.NewRecorder()
			p.handleForwardHTTP(w, req)
			if tc.blocked {
				if hits.Load() != 0 || w.Code != http.StatusForbidden {
					t.Fatalf("blocked request released: hits=%d status=%d body=%s", hits.Load(), w.Code, w.Body)
				}
			} else if hits.Load() != 1 || w.Code != http.StatusOK || !strings.Contains(received, httpMarker) {
				t.Fatalf("exempt request mismatch: hits=%d status=%d received=%q", hits.Load(), w.Code, received)
			}
			want := 1
			if tc.blocked {
				want = 2
			}
			decisions := httpDecisions(t, run, dir, want)
			var exempt, foundBlock bool
			for _, decision := range decisions {
				if decision.RuleID == egressRuleID("BenignMarker") {
					exempt = decision.SiteID == site.site(egressevidence.TransportForward).ID &&
						decision.FindingDisposition == egressevidence.FindingExempt &&
						decision.Authorization.Kind == egressevidence.AuthorizationExemption &&
						decision.Authorization.Origin == egressevidence.PolicyOriginOperator &&
						decision.Authorization.Ref == httpExemptionRef(tc.kind, "BenignMarker") &&
						decision.PlannedByteForm == egressevidence.ByteFormOriginal
					if tc.blocked {
						exempt = exempt && decision.Outcome != nil && decision.Outcome.Release == egressevidence.ReleaseNone
					}
				}
				if decision.RuleID == egressRuleID("SecondMarker") {
					foundBlock = decision.FindingDisposition == egressevidence.FindingBlock && decision.Outcome != nil && decision.Outcome.Release == egressevidence.ReleaseNone
				}
			}
			if !exempt || tc.blocked && !foundBlock {
				t.Fatalf("unexpected exemption/block decisions: %+v", decisions)
			}
			start, end := run.Seal()
			for _, site := range run.Registry().All() {
				if err := run.Observe(run.Scope(), egressevidence.CoverageSegment{SiteID: site.ID, Start: start, End: end, State: egressevidence.CoverageComplete}); err != nil {
					t.Fatalf("observe %s: %v", site.ID, err)
				}
			}
			if run.Report().Status != "findings" {
				t.Fatalf("report status = %q, want findings", run.Report().Status)
			}
		})
	}
}

func TestHTTPProxyRequireReceiptsBlocksUnrecordedExemption(t *testing.T) {
	p, cfg, sc := httpEvidenceProxyWith(t, config.ActionBlock, true, func(cfg *config.Config) {
		cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: "SecondMarker", Regex: "SECOND[_-]EGRESS[_-]MARKER", Severity: config.SeverityMedium})
	})
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	cfg.Suppress = []config.SuppressEntry{
		{Rule: "BenignMarker", Path: srv.URL + "/"},
		{Rule: "SecondMarker", Path: srv.URL + "/"},
	}
	_, _ = attachHTTPTestRun(t, p, cfg, sc, 1, false)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/", strings.NewReader(httpMarker+" SECOND_EGRESS_MARKER"))
	req.Header.Set("Content-Type", "text/plain")
	w := httptest.NewRecorder()
	p.handleForwardHTTP(w, req)
	if hits.Load() != 0 || w.Code != http.StatusForbidden {
		t.Fatalf("failed exemption recording was released: hits=%d status=%d body=%s", hits.Load(), w.Code, w.Body)
	}
}

func httpDecisions(t *testing.T, run *egresswriter.Run, dir string, n int) []egressevidence.Decision {
	t.Helper()
	rawPub, ok := httpTestRunPubKeys.Load(run)
	if !ok {
		t.Fatal("missing public key for HTTP egress test run")
	}
	pub := rawPub.(ed25519.PublicKey)
	expectedKeyID := contractreceipt.SignerKeyID(pub)
	var ds []egressevidence.Decision
	if err := recorder.WalkSessionHistory(dir, run.Session(), func(e recorder.Entry) error {
		var r contractreceipt.EvidenceReceipt
		if err := json.Unmarshal(e.RawDetail, &r); err != nil {
			t.Fatalf("unmarshal stored evidence receipt: %v", err)
		}
		if r.PayloadKind != contractreceipt.PayloadSecretEgressDecisionV1 {
			return nil
		}
		if err := contractreceipt.VerifyWithKey(r, pub, expectedKeyID); err != nil {
			t.Fatalf("verify stored evidence receipt signature: %v", err)
		}
		var payload struct {
			Decision egressevidence.Decision `json:"decision"`
		}
		if err := json.Unmarshal(r.Payload, &payload); err != nil {
			t.Fatalf("unmarshal evidence payload: %v", err)
		}
		if payload.Decision.DecisionID != "" {
			ds = append(ds, payload.Decision)
		}
		return nil
	}); err != nil {
		t.Fatalf("walk session history: %v", err)
	}
	if len(ds) != 2*n {
		t.Fatalf("want %d intent and outcome pairs, got %d records, interrupted=%v: %+v", n, len(ds), run.Interrupted(), ds)
	}
	intents := map[string]egressevidence.Decision{}
	var outcomes []egressevidence.Decision
	for _, d := range ds {
		if err := d.ValidateAt(run.Registry()); err != nil {
			t.Fatal(err)
		}
		if d.Phase == egressevidence.PhaseIntent {
			intents[d.DecisionID] = d
			continue
		}
		if err := d.ValidateOutcomeOf(intents[d.DecisionID]); err != nil {
			t.Fatal(err)
		}
		delete(intents, d.DecisionID)
		outcomes = append(outcomes, d)
	}
	if len(intents) != 0 {
		t.Fatal("unclosed intents")
	}
	return outcomes
}

func TestHTTPProxyEgressEvidenceForward(t *testing.T) {
	for _, action := range []string{config.ActionBlock, config.ActionWarn} {
		t.Run(action, func(t *testing.T) {
			p, cfg, sc := httpEvidenceProxy(t, action, false)
			run, dir := attachHTTPTestRun(t, p, cfg, sc, 10, false)
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1); w.WriteHeader(http.StatusOK) }))
			defer srv.Close()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL, strings.NewReader(httpMarker))
			req.Header.Set("Content-Type", "text/plain")
			w := httptest.NewRecorder()
			p.handleForwardHTTP(w, req)
			want := egressevidence.ReleaseNone
			if action == config.ActionWarn {
				want = egressevidence.ReleaseComplete
			}
			if (hits.Load() != 0) != (action == config.ActionWarn) {
				t.Fatalf("upstream hits %d status %d %s", hits.Load(), w.Code, w.Body)
			}
			d := httpDecisions(t, run, dir, 1)[0]
			if d.SiteID != "forward.upstream_request.body.original.content" || d.Outcome.Release != want {
				t.Fatalf("%+v outcome=%+v", d, d.Outcome)
			}
		})
	}
}

func TestHTTPProxyEgressEvidenceFetchRedirect(t *testing.T) {
	p, cfg, sc := httpEvidenceProxy(t, config.ActionBlock, false)
	run, dir := attachHTTPTestRun(t, p, cfg, sc, 10, false)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://api.vendor.example/"+httpMarker, http.StatusFound)
	}))
	defer srv.Close()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/fetch?url="+url.QueryEscape(srv.URL), nil)
	w := httptest.NewRecorder()
	p.handleFetch(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status %d %s", w.Code, w.Body)
	}
	d := httpDecisions(t, run, dir, 1)[0]
	if d.SiteID != "fetch.upstream_request.url.original.redirect" || d.DestinationRef != httpTestHost || d.Outcome.Release != egressevidence.ReleaseNone {
		t.Fatalf("wrong hop %+v", d)
	}
}

func TestHTTPProxyEgressEvidenceIntercept(t *testing.T) {
	p, handler, _, target, ic := newTaintInterceptFixture(t, func(cfg *config.Config) {
		cfg.RequestBodyScanning.Enabled = true
		cfg.RequestBodyScanning.Action = config.ActionBlock
	})
	run, dir := attachHTTPTestRun(t, p, ic.Config, ic.Scanner, 10, false)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, target, strings.NewReader("AKIA"+"IOSFODNN7EXAMPLE"))
	req.Header.Set("Content-Type", "text/plain")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status %d %s", w.Code, w.Body)
	}
	d := httpDecisions(t, run, dir, 1)[0]
	if d.Transport != egressevidence.TransportIntercept || d.Outcome.Release != egressevidence.ReleaseNone {
		t.Fatal(d)
	}
}

func TestHTTPProxyEgressEvidenceConnectPin(t *testing.T) {
	p, cfg, sc := httpEvidenceProxy(t, config.ActionWarn, false)
	run, dir := attachHTTPTestRun(t, p, cfg, sc, 10, false)
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer upstream.Close()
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
	addr := upstream.Listener.Addr().String()
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nX-Test: %s\r\n\r\n", addr, addr, httpMarker); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("status %d %s", resp.StatusCode, b)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if !run.BeginRetire(ctx) {
		t.Fatal("idle tunnel retained writer")
	}
	d := httpDecisions(t, run, dir, 1)[0]
	if d.SiteID != "connect.tunnel_admission.header.original.headers" || d.Outcome.Release != egressevidence.ReleaseNone || d.Outcome.ByteForm != egressevidence.ByteFormNone {
		t.Fatal(d)
	}
}

func TestHTTPProxyEgressEvidenceBodyViews(t *testing.T) {
	p, cfg, sc := httpEvidenceProxy(t, config.ActionWarn, false)
	cfg = cfg.Clone()
	cfg.Redaction.Enabled = true
	run, dir := attachHTTPTestRun(t, p, cfg, sc, 10, false)
	tr := p.newHTTPEgress(t.Context(), cfg, sc, &url.URL{Host: httpTestHost, Scheme: schemeHTTPS}, egressevidence.TransportForward)
	defer tr.close()
	tr.body(BodyScanResult{DLPMatches: []scanner.TextDLPMatch{{PatternName: "configured"}, {PatternName: config.CoreDLPPatterns()[0].Name, Encoded: "base64"}}}, true)
	tr.body(BodyScanResult{DLPMatches: []scanner.TextDLPMatch{{PatternName: "remaining", Warn: true}}, RedactionReport: &redact.Report{Applied: true, TotalRedactions: 1}}, false)
	tr.finishForwarded(t.Context(), true)
	ds := httpDecisions(t, run, dir, 3)
	if ds[0].PatternClass != egressevidence.PatternCoreFloor || ds[0].View != egressevidence.ViewNormalized || ds[1].FindingDisposition != egressevidence.FindingRedact || ds[1].View != egressevidence.ViewPostTransform || ds[2].FindingDisposition != egressevidence.FindingObserve || ds[2].Outcome.ByteForm != egressevidence.ByteFormTransformed {
		t.Fatal(ds)
	}
}

func TestHTTPProxyEgressEvidenceIncomplete(t *testing.T) {
	p, cfg, sc := httpEvidenceProxy(t, config.ActionWarn, false)
	run, _ := attachHTTPTestRun(t, p, cfg, sc, 10, false)
	tr := p.newHTTPEgress(t.Context(), cfg, sc, &url.URL{Host: httpTestHost}, egressevidence.TransportForward)
	defer tr.close()
	tr.a2a(httpA2ABody, mcp.A2AScanResult{InspectionIncomplete: true}, cfg)
	if !run.Interrupted() {
		t.Fatal("partial A2A inspection verified")
	}
}

func TestHTTPProxyEgressEvidenceWriterFailure(t *testing.T) {
	for _, required := range []bool{true, false} {
		t.Run(fmt.Sprintf("required=%t", required), func(t *testing.T) {
			p, cfg, sc := httpEvidenceProxy(t, config.ActionWarn, required)
			run, dir := attachHTTPTestRun(t, p, cfg, sc, 10, true)
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1); w.WriteHeader(http.StatusOK) }))
			defer srv.Close()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
			req.Header.Set("X-Test", httpMarker)
			w := httptest.NewRecorder()
			p.handleForwardHTTP(w, req)
			if !run.Interrupted() || required != (hits.Load() == 0) || required != (w.Code == http.StatusForbidden) {
				t.Fatalf("interrupted=%v hits=%d status=%d %s", run.Interrupted(), hits.Load(), w.Code, w.Body)
			}
			httpDecisions(t, run, dir, 0)
		})
	}
}

func TestHTTPProxyEgressEvidencePolicy(t *testing.T) {
	p, cfg, sc := httpEvidenceProxy(t, config.ActionWarn, true)
	u := &url.URL{Host: httpTestHost, Scheme: schemeHTTPS}
	begin := func() *httpEgressTracker {
		return p.newHTTPEgress(t.Context(), cfg, sc, u, egressevidence.TransportFetch)
	}
	if begin() != nil {
		t.Fatal("unexpected tracker with no attachment")
	}
	p.SetHTTPEgressEvidenceRun(&atomic.Pointer[egresswriter.Run]{})
	missing := begin()
	if !missing.refuse(httptest.NewRecorder(), audit.NewNop(), audit.NewRequestLogContext("req"), "") {
		t.Fatal("missing required writer allowed")
	}
	missing.close()
	run, _ := attachHTTPTestRun(t, p, cfg, sc, 10, false)
	cfg = cfg.Clone()
	cfg.RequestBodyScanning.Action = config.ActionBlock
	stale := begin()
	if !stale.failed || run.Interrupted() {
		t.Fatalf("stale policy against required run: failed=%t interrupted=%t", stale.failed, run.Interrupted())
	}
	stale.close()
	retireCtx1, cancel1 := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel1()
	if !run.BeginRetire(retireCtx1) {
		t.Fatal("pin leak")
	}

	// Best-effort -> required reload publication window: replacement required
	// run is published while proxy cfgPtr and connection cfg still carry the
	// pre-reload best-effort policy. Must fail closed without poisoning newRun.
	bp, bestEffortCfg, bestEffortSc := httpEvidenceProxy(t, config.ActionWarn, false)
	reqCfg := bestEffortCfg.Clone()
	reqCfg.FlightRecorder.RequireReceipts = true
	reqSc := scanner.MustNew(reqCfg)
	t.Cleanup(reqSc.Close)
	newRun, _ := attachHTTPTestRun(t, bp, reqCfg, reqSc, 10, false)
	if !newRun.RequiresReceipts() || bp.CurrentConfig().FlightRecorder.RequireReceipts {
		t.Fatal("precondition: expected required run with pre-reload best-effort cfgPtr")
	}
	midPublish := bp.newHTTPEgress(t.Context(), bestEffortCfg, bestEffortSc, u, egressevidence.TransportIntercept)
	if midPublish == nil || !midPublish.failed || newRun.Interrupted() {
		t.Fatalf("mid-publish required run admission: tracker=%v interrupted=%t", midPublish, newRun.Interrupted())
	}
	midPublish.close()
	retireCtx2, cancel2 := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel2()
	if !newRun.BeginRetire(retireCtx2) {
		t.Fatal("pin leak on required replacement run")
	}
}

func TestHTTPProxyEgressEvidenceRotation(t *testing.T) {
	p, cfg, sc := httpEvidenceProxy(t, config.ActionWarn, true)
	next, nextDir := attachHTTPTestRun(t, p, cfg, sc, 1, false)
	old, oldDir := attachHTTPTestRun(t, p, cfg, sc, 1, false)
	p.SetHTTPEgressEvidenceRotate(func(r *egresswriter.Run) (*egresswriter.Run, func(), error) {
		if r != old {
			t.Fatal("rotated the wrong run")
		}
		return next, nil, nil
	})
	tr := p.newHTTPEgress(t.Context(), cfg, sc, &url.URL{Host: httpTestHost, Scheme: schemeHTTPS}, egressevidence.TransportIntercept)
	defer tr.close()
	tr.matches(httpHeaders, []scanner.TextDLPMatch{{PatternName: "first"}}, false, egressevidence.ByteFormOriginal)
	tr.session(ceeAdmission{PolicyHash: cfg.CanonicalPolicyHash(), Result: ceeResult{FragmentHit: true, BlockKind: scanner.UninspectableEncodedContentPattern}}, "")
	tr.session(ceeAdmission{PolicyHash: cfg.CanonicalPolicyHash(), Result: ceeResult{FragmentHit: true}}, "")
	if tr.failed || tr.run != next || !old.Interrupted() || !next.Interrupted() {
		t.Fatal("incomplete inspection lost across rotation")
	}
	tr.close()
	for r, dir := range map[*egresswriter.Run]string{old: oldDir, next: nextDir} {
		if d := httpDecisions(t, r, dir, 1)[0]; d.Outcome.Release != egressevidence.ReleaseNone {
			t.Fatal(d)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		if !r.BeginRetire(ctx) {
			t.Fatal("writer still pinned")
		}
		cancel()
	}
}

func TestHTTPProxyEgressEvidenceCanceledBlock(t *testing.T) {
	p, cfg, sc := httpEvidenceProxy(t, config.ActionBlock, true)
	run, dir := attachHTTPTestRun(t, p, cfg, sc, 10, false)
	ctx, cancel := context.WithCancel(t.Context())
	tr := p.newHTTPEgress(ctx, cfg, sc, &url.URL{Host: httpTestHost}, egressevidence.TransportConnect)
	defer tr.close()
	cancel()
	tr.check(metrics.EgressFinding)
	tr.urlResult(httpTarget, scanner.Result{Scanner: scanner.ScannerCoreDLP}, true)
	d := httpDecisions(t, run, dir, 1)[0]
	if !run.Interrupted() || d.FindingDisposition != egressevidence.FindingBlock || d.Outcome.Release != egressevidence.ReleaseNone {
		t.Fatal(d)
	}
}

func TestHTTPProxyEgressEvidencePermits(t *testing.T) {
	p, cfg, sc := httpEvidenceProxy(t, config.ActionWarn, true)
	cfg = cfg.Clone()
	cfg.RequestBodyScanning.IssuerBoundSessionCookies = true
	cfg.TLSInterception.Enabled = true
	run, dir := attachHTTPTestRun(t, p, cfg, sc, 10, false)
	u := &url.URL{Host: httpTestHost, Scheme: schemeHTTPS}
	tr := p.newHTTPEgress(t.Context(), cfg, sc, u, egressevidence.TransportIntercept)
	defer tr.close()
	allow := scanner.CredentialAudienceAllow{PatternName: audienceReceiptTestPattern(httpTestHost).Name, Destination: httpTestHost}
	tr.audience(httpHeaders, []scanner.CredentialAudienceAllow{allow, allow})
	tr.issuer([]issuerCookieAllowance{{Patterns: []string{config.CoreDLPPatterns()[0].Name}}})
	tr.finishForwarded(t.Context(), true)
	if tr.failed {
		t.Fatal("valid HTTPS permits failed")
	}
	u.Scheme = schemeHTTP
	tr.audience(httpHeaders, []scanner.CredentialAudienceAllow{allow})
	if !tr.failed || !run.Interrupted() {
		t.Fatal("cleartext permit accepted")
	}
	ds := httpDecisions(t, run, dir, 2)
	if ds[0].Authorization.Origin != egressevidence.PolicyOriginOperator || ds[1].Authorization.Ref != issuerCookieRef || ds[1].PatternClass != egressevidence.PatternCoreFloor {
		t.Fatal(ds)
	}
}

func TestHTTPProxyEgressEvidenceFetchWrites(t *testing.T) {
	p, cfg, sc := httpEvidenceProxy(t, config.ActionWarn, false)
	run, dir := attachHTTPTestRun(t, p, cfg, sc, 10, false)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Test", httpMarker)
	tr := p.newHTTPEgress(t.Context(), cfg, sc, req.URL, egressevidence.TransportFetch)
	defer tr.close()
	tr.matches(httpHeaders, []scanner.TextDLPMatch{{PatternName: "BenignMarker"}}, false, egressevidence.ByteFormOriginal)
	resp, err := tr.do(p.client, req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	ds := httpDecisions(t, run, dir, 2)
	if ds[0].SiteID != "fetch.upstream_request.header.original.headers" || ds[1].SiteID != "fetch.upstream_request.header.original.redirect" || ds[0].Outcome.Release != egressevidence.ReleaseNone || ds[0].Outcome.ByteForm != egressevidence.ByteFormNone || ds[1].Outcome.Release != egressevidence.ReleaseComplete {
		t.Fatal(ds)
	}
}

func TestHTTPProxyEgressEvidenceA2AAndSession(t *testing.T) {
	p, cfg, sc := httpEvidenceProxy(t, config.ActionWarn, false)
	run, dir := attachHTTPTestRun(t, p, cfg, sc, 10, false)
	tr := p.newHTTPEgress(t.Context(), cfg, sc, &url.URL{Host: httpTestHost}, egressevidence.TransportForward)
	defer tr.close()
	matches := []scanner.TextDLPMatch{{PatternName: "ordinary"}, {PatternName: config.CoreDLPPatterns()[0].Name}}
	tr.a2a(httpA2AHeaders, mcp.A2AScanResult{DLPFindings: matches, Action: config.ActionWarn}, cfg)
	tr.a2a(httpA2ABody, mcp.A2AScanResult{DLPFindings: matches[:1], Action: config.ActionWarn}, cfg)
	tr.session(ceeAdmission{PolicyHash: cfg.CanonicalPolicyHash(), Result: ceeResult{FragmentHit: true, Blocked: true, BlockKind: matches[1].PatternName}}, "")
	tr.finishForwarded(t.Context(), true)
	ds := httpDecisions(t, run, dir, 3)
	if ds[0].PatternClass != egressevidence.PatternCoreFloor || ds[1].View != egressevidence.ViewReassembled || ds[1].PatternClass != egressevidence.PatternCoreFloor || ds[2].FindingDisposition != egressevidence.FindingObserve {
		t.Fatal(ds)
	}
}

func TestHTTPProxyEgressEvidenceUnknownWrite(t *testing.T) {
	p, cfg, sc := httpEvidenceProxy(t, config.ActionWarn, false)
	run, dir := attachHTTPTestRun(t, p, cfg, sc, 10, false)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://api.vendor.example/", nil)
	tr := p.newHTTPEgress(t.Context(), cfg, sc, req.URL, egressevidence.TransportIntercept)
	defer tr.close()
	tr.urlResult(httpTarget, scanner.Result{Allowed: true, WarnMatches: []scanner.WarnMatch{{PatternName: "warning"}}}, false)
	rt := httpEgressTransport{roundTripperFunc(func(*http.Request) (*http.Response, error) { return nil, io.ErrUnexpectedEOF }), tr}
	resp, err := rt.RoundTrip(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if err == nil || !run.Interrupted() {
		t.Fatal("missing write trace verified")
	}
	if d := httpDecisions(t, run, dir, 1)[0]; d.Outcome.Release != egressevidence.ReleaseUnknown {
		t.Fatal(d)
	}
}

func TestHTTPProxyEgressEvidenceHeaderAdmission(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprintf("legacy_failure=%t", fail), func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/plain")
				_, _ = io.WriteString(w, "ok")
			}))
			defer srv.Close()
			host, _, err := net.SplitHostPort(srv.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			p, _ := fetchAudienceRequireReceiptsProxy(t, true, fail, host)
			t.Cleanup(p.Close)
			p.client.Transport = srv.Client().Transport
			run, dir := attachHTTPTestRun(t, p, p.CurrentConfig(), p.scannerPtr.Load(), 10, false)
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/fetch?url="+url.QueryEscape(srv.URL), nil)
			req.Header.Set("Authorization", "Bearer "+audienceReceiptTestCredential)
			w := httptest.NewRecorder()
			p.handleFetch(w, req)
			if (w.Code == http.StatusForbidden) != fail {
				t.Fatalf("status %d %s", w.Code, w.Body)
			}
			d := httpDecisions(t, run, dir, 1)[0]
			// Inbound /fetch headers are not forwarded upstream, so their
			// outcome is always ReleaseNone regardless of fetch completion.
			if d.FindingDisposition != egressevidence.FindingAuthorize || d.Outcome.Release != egressevidence.ReleaseNone || d.Outcome.ByteForm != egressevidence.ByteFormNone {
				t.Fatalf("permit=%+v, release=%+v", d, d.Outcome)
			}
		})
	}
}

func TestHTTPProxyEgressEvidenceWrongRotation(t *testing.T) {
	p, cfg, sc := httpEvidenceProxy(t, config.ActionWarn, true)
	other := cfg.Clone()
	other.FlightRecorder.RequireReceipts = false
	wrong, wrongDir := attachHTTPTestRun(t, p, other, sc, 10, false)
	run, dir := attachHTTPTestRun(t, p, cfg, sc, 1, false)
	released := false
	p.SetHTTPEgressEvidenceRotate(func(*egresswriter.Run) (*egresswriter.Run, func(), error) {
		return wrong, func() { released = true }, nil
	})
	tr := p.newHTTPEgress(t.Context(), cfg, sc, &url.URL{Host: httpTestHost}, egressevidence.TransportFetch)
	defer tr.close()
	tr.urlResult(httpTarget, scanner.Result{Scanner: scanner.ScannerDLP}, true)
	tr.matches(httpHeaders, []scanner.TextDLPMatch{{PatternName: "warn"}}, false, egressevidence.ByteFormOriginal)
	if !released || !tr.failed || !run.Interrupted() || wrong.Interrupted() {
		t.Fatalf("replacement policy mismatch state = (released=%t failed=%t oldInterrupted=%t wrongInterrupted=%t)", released, tr.failed, run.Interrupted(), wrong.Interrupted())
	}
	httpDecisions(t, wrong, wrongDir, 0)
	httpDecisions(t, run, dir, 1)
}

func TestHTTPProxyEgressEvidenceIncompleteSources(t *testing.T) {
	p, cfg, sc := httpEvidenceProxy(t, config.ActionWarn, false)
	tests := map[string]func(*httpEgressTracker){
		"fragment capacity": func(tr *httpEgressTracker) {
			tr.session(ceeAdmission{PolicyHash: cfg.CanonicalPolicyHash(), Result: ceeResult{BlockKind: ceeBlockKindSessionCapacity}}, "")
		},
		"partition depth": func(tr *httpEgressTracker) {
			tr.session(ceeAdmission{PolicyHash: cfg.CanonicalPolicyHash()}, ceeJSONPartitionReasonIncomplete)
		},
		"session policy changed": func(tr *httpEgressTracker) { tr.session(ceeAdmission{PolicyHash: "different"}, "") },
		"issuer":                 func(tr *httpEgressTracker) { tr.issuer([]issuerCookieAllowance{{incomplete: true}}) },
		"header inspection limit": func(tr *httpEgressTracker) {
			tr.matches(httpHeaders, []scanner.TextDLPMatch{{PatternName: scanner.UninspectableEncodedContentPattern}}, true, egressevidence.ByteFormNone)
		},
		"destination mismatch": func(tr *httpEgressTracker) {
			tr.audience(httpHeaders, []scanner.CredentialAudienceAllow{{PatternName: "ordinary", Destination: "other.vendor.example"}})
		},
		"unknown rule": func(tr *httpEgressTracker) {
			tr.audience(httpHeaders, []scanner.CredentialAudienceAllow{{PatternName: "ordinary", Destination: httpTestHost, QualifiedRule: "unknown"}})
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			run, _ := attachHTTPTestRun(t, p, cfg, sc, 10, false)
			tr := p.newHTTPEgress(t.Context(), cfg, sc, &url.URL{Host: httpTestHost, Scheme: schemeHTTPS}, egressevidence.TransportIntercept)
			defer tr.close()
			test(tr)
			if !run.Interrupted() || tr.failed {
				t.Fatal("best-effort inspection failure must interrupt only the report")
			}
		})
	}
}

func TestHTTPProxyEgressEvidenceBlockedHeader(t *testing.T) {
	p, cfg, sc := httpEvidenceProxy(t, config.ActionBlock, false)
	run, dir := attachHTTPTestRun(t, p, cfg, sc, 10, false)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer srv.Close()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/fetch?url="+url.QueryEscape(srv.URL), nil)
	req.Header.Set("X-Test", httpMarker)
	w := httptest.NewRecorder()
	p.handleFetch(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status=%d %s", w.Code, w.Body)
	}
	d := httpDecisions(t, run, dir, 1)[0]
	if d.FindingDisposition != egressevidence.FindingBlock || d.Location != egressevidence.LocationHeader {
		t.Fatal(d)
	}
}

func TestHTTPProxyEgressEvidenceNoWriter(t *testing.T) {
	p, cfg, sc := httpEvidenceProxy(t, config.ActionWarn, false)
	p.SetHTTPEgressEvidenceRun(&atomic.Pointer[egresswriter.Run]{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer srv.Close()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL, strings.NewReader(httpMarker))
	r.Header.Set("Content-Type", "text/plain")
	w := httptest.NewRecorder()
	p.handleForwardHTTP(w, r)
	if w.Code != http.StatusNoContent {
		t.Fatalf("best-effort unavailable: %d %s", w.Code, w.Body)
	}
	d := httpTestDecision(httpHeaders.site(egressevidence.TransportFetch))
	if AuthorizeHTTPProxyEgressDecision(nil, cfg, sc)(d) {
		t.Fatal("unbound signer accepted a decision")
	}
}

func TestHTTPProxyEgressEvidenceUnregisteredAndWithheld(t *testing.T) {
	p, cfg, sc := httpEvidenceProxy(t, config.ActionWarn, true)
	run, dir := attachHTTPTestRun(t, p, cfg, sc, 10, false)
	d := httpTestDecision(httpHeaders.site(egressevidence.TransportFetch))
	d.PersistencePolicy = egressevidence.PersistenceRequired
	d.DestinationRef = "benign-egress-marker.vendor.example"
	sensitive := cfg.Clone()
	sensitive.DLP.Patterns = append(sensitive.DLP.Patterns, config.DLPPattern{Name: "host marker", Regex: "benign-egress-marker", Severity: config.SeverityMedium})
	sensitiveScanner := scanner.MustNew(sensitive)
	defer sensitiveScanner.Close()
	if AuthorizeHTTPProxyEgressDecision(run.Registry(), sensitive, sensitiveScanner)(d) {
		t.Fatal("raw sensitive destination accepted")
	}
	tr := p.newHTTPEgress(t.Context(), cfg, sc, &url.URL{Host: httpTestHost}, egressevidence.TransportFetch)
	defer tr.close()
	tr.body(BodyScanResult{RedactedDLPOnly: true}, false)
	if !tr.failed || !run.Interrupted() {
		t.Fatal("fetch cannot claim body redaction")
	}
	httpDecisions(t, run, dir, 0)
}

func TestHTTPProxyEgressEvidenceCanceledHeader(t *testing.T) {
	p, cfg, sc := httpEvidenceProxy(t, config.ActionWarn, true)
	run, _ := attachHTTPTestRun(t, p, cfg, sc, 10, false)
	ctx, cancel := context.WithCancel(t.Context())
	tr := p.newHTTPEgress(ctx, cfg, sc, &url.URL{Host: httpTestHost}, egressevidence.TransportForward)
	defer tr.close()
	cancel()
	_, _, _, err := p.evalHeaderDLP(ctx, headerDLPParams{cfg: cfg, sc: sc, headers: http.Header{"X-Test": []string{"ordinary"}}, egress: tr})
	if !errors.Is(err, scanner.ErrTextDLPIncomplete) || !run.Interrupted() {
		t.Fatalf("canceled header: %v", err)
	}
}

func TestHTTPProxyEgressEvidenceInformationalHeaderAndWarnURL(t *testing.T) {
	p, cfg, _ := httpEvidenceProxy(t, config.ActionBlock, false)
	cfg = cfg.Clone()
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
		Name:     "InfoOnlyHeader",
		Regex:    "INFO_HEADER_TOKEN",
		Severity: config.SeverityLow,
		Action:   config.ActionWarn,
	})
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	p.cfgPtr.Store(cfg)
	p.scannerPtr.Store(sc)

	run, dir := attachHTTPTestRun(t, p, cfg, sc, 10, false)
	tr := p.newHTTPEgress(t.Context(), cfg, sc, &url.URL{Scheme: schemeHTTPS, Host: httpTestHost}, egressevidence.TransportForward)
	blocked, hadFinding, _, err := p.evalHeaderDLP(t.Context(), headerDLPParams{
		headers: http.Header{"X-Info": []string{"INFO_HEADER_TOKEN"}},
		cfg:     cfg, sc: sc, logger: audit.NewNop(), hostname: httpTestHost, target: "https://" + httpTestHost + "/",
		egress: tr,
	})
	if err != nil || blocked || hadFinding {
		t.Fatalf("informational header changed enforcement: blocked=%t hadFinding=%t err=%v", blocked, hadFinding, err)
	}
	tr.finishForwarded(t.Context(), true)
	tr.close()
	d := httpDecisions(t, run, dir, 1)[0]
	if d.SiteID != "forward.upstream_request.header.original.headers" || d.FindingDisposition != egressevidence.FindingObserve || d.Outcome.Release != egressevidence.ReleaseComplete {
		t.Fatalf("informational header decision = %+v outcome=%+v", d, d.Outcome)
	}

	// Co-occurring informational + enforced header match must record both (R1-F4).
	runCo, dirCo := attachHTTPTestRun(t, p, cfg, sc, 10, false)
	trCo := p.newHTTPEgress(t.Context(), cfg, sc, &url.URL{Scheme: schemeHTTPS, Host: httpTestHost}, egressevidence.TransportForward)
	blockedCo, hadFindingCo, _, errCo := p.evalHeaderDLP(t.Context(), headerDLPParams{
		headers: http.Header{"X-Info": []string{"INFO_HEADER_TOKEN"}, "X-Secret": []string{httpMarker}},
		cfg:     cfg, sc: sc, logger: audit.NewNop(), hostname: httpTestHost, target: "https://" + httpTestHost + "/",
		egress: trCo,
	})
	if errCo != nil || !blockedCo || !hadFindingCo {
		t.Fatalf("co-occurring header: blocked=%t hadFinding=%t err=%v", blockedCo, hadFindingCo, errCo)
	}
	trCo.close()
	dsCo := httpDecisions(t, runCo, dirCo, 2)
	if dsCo[0].FindingDisposition != egressevidence.FindingBlock || dsCo[1].FindingDisposition != egressevidence.FindingObserve || dsCo[1].Outcome.Release != egressevidence.ReleaseNone {
		t.Fatalf("co-occurring header decisions = %+v", dsCo)
	}

	// WarnMatches on a URL blocked by another layer stay FindingObserve and
	// settle as ReleaseNone when the request closes without forwarding.
	run2, dir2 := attachHTTPTestRun(t, p, cfg, sc, 10, false)
	tr2 := p.newHTTPEgress(t.Context(), cfg, sc, &url.URL{Scheme: schemeHTTPS, Host: httpTestHost}, egressevidence.TransportFetch)
	tr2.urlResult(httpTarget, scanner.Result{Allowed: false, Scanner: "blocklist", WarnMatches: []scanner.WarnMatch{{PatternName: "InfoOnlyHeader"}}}, true)
	tr2.close()
	d2 := httpDecisions(t, run2, dir2, 1)[0]
	if d2.FindingDisposition != egressevidence.FindingObserve || d2.Outcome.Release != egressevidence.ReleaseNone {
		t.Fatalf("warn match on blocked URL = %+v outcome=%+v", d2, d2.Outcome)
	}
}

func TestHTTPProxyEgressEvidenceNonDLPRefusalDoesNotInterruptRun(t *testing.T) {
	p, cfg, sc := httpEvidenceProxyWith(t, config.ActionBlock, false, func(cfg *config.Config) {
		cfg.FetchProxy.Monitoring.Blocklist = []string{"*.blocked.example"}
	})

	run, _ := attachHTTPTestRun(t, p, cfg, sc, 10, false)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://x.blocked.example/path", nil)
	w := httptest.NewRecorder()
	p.handleForwardHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 blocklisted forward, got %d %s", w.Code, w.Body)
	}
	if run.Interrupted() {
		t.Fatal("non-DLP URL refusal interrupted shared run even though zero bytes left")
	}

	// Unverified status that actually forwards still interrupts the run on both
	// CONNECT finishForwarded and HTTP RoundTrip (audit/warn mode).
	tr := p.newHTTPEgress(t.Context(), cfg, sc, &url.URL{Scheme: schemeHTTPS, Host: httpTestHost}, egressevidence.TransportForward)
	tr.checkURL(metrics.EgressUnverified)
	if run.Interrupted() {
		t.Fatal("unverified check interrupted before any bytes forwarded")
	}
	// A clean relief rescan must supersede the initial unverified URL status
	// so forwarding after relief leaves the run uninterrupted.
	tr.checkURL(metrics.EgressClean)
	tr.finishForwarded(t.Context(), true)
	tr.close()
	if run.Interrupted() {
		t.Fatal("clean rescan did not supersede initial unverified URL status")
	}

	// Forwarding via finishForwarded while still unverified interrupts the run.
	tr2 := p.newHTTPEgress(t.Context(), cfg, sc, &url.URL{Scheme: schemeHTTPS, Host: httpTestHost}, egressevidence.TransportConnect)
	tr2.checkURL(metrics.EgressUnverified)
	tr2.finishForwarded(t.Context(), true)
	tr2.close()
	if !run.Interrupted() {
		t.Fatal("forwarding after unverified check must interrupt the run")
	}

	// Handler-level RoundTrip escalation: in audit mode (enforce:false), a
	// non-DLP URL denial (blocklist) still forwards through RoundTrip and must
	// escalate unverifiedURL into a run interruption.
	ap, acfg, asc := httpEvidenceProxyWith(t, config.ActionBlock, false, func(cfg *config.Config) {
		cfg.Enforce = ptrBool(false)
		cfg.FetchProxy.Monitoring.Blocklist = []string{"127.0.0.1"}
	})
	arun, _ := attachHTTPTestRun(t, ap, acfg, asc, 10, false)
	var auditHits atomic.Int32
	auditSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		auditHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer auditSrv.Close()
	areq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, auditSrv.URL+"/audit-unverified", nil)
	aw := httptest.NewRecorder()
	ap.handleForwardHTTP(aw, areq)
	if aw.Code != http.StatusOK || auditHits.Load() != 1 {
		t.Fatalf("expected audit-mode forward to reach backend, status=%d hits=%d body=%s", aw.Code, auditHits.Load(), aw.Body)
	}
	if !arun.Interrupted() {
		t.Fatal("audit-mode forward after unverified URL result did not interrupt run via RoundTrip")
	}

	// Explicit inspection-limit and scan-error paths interrupt immediately even
	// when the request is refused (zero bytes forwarded).
	runLimit, _ := attachHTTPTestRun(t, p, cfg, sc, 10, false)
	trLimit := p.newHTTPEgress(t.Context(), cfg, sc, &url.URL{Scheme: schemeHTTPS, Host: httpTestHost}, egressevidence.TransportForward)
	limitRes := sc.Scan(t.Context(), "https://api.vendor.example/?a=%"+strings.Repeat("25", 502)+"41")
	if !scanner.IsURLInspectionLimitResult(limitRes) {
		t.Fatalf("precondition: expected URL inspection limit result, got %+v", limitRes)
	}
	trLimit.urlResult(httpTarget, limitRes, true)
	trLimit.close()
	if !runLimit.Interrupted() {
		t.Fatal("URL inspection limit did not interrupt run")
	}

	runBodyErr, _ := attachHTTPTestRun(t, p, cfg, sc, 10, false)
	trBodyErr := p.newHTTPEgress(t.Context(), cfg, sc, &url.URL{Scheme: schemeHTTPS, Host: httpTestHost}, egressevidence.TransportForward)
	trBodyErr.body(BodyScanResult{ScanError: "body scan incomplete"}, true)
	trBodyErr.close()
	if !runBodyErr.Interrupted() {
		t.Fatal("body ScanError did not interrupt run")
	}
}

func TestHTTPProxyEgressEvidenceRequiredRefusalGates(t *testing.T) {
	// Every transport gate must pass with a healthy legacy receipt emitter and
	// healthy evidence writer, and fail closed (403, 0 upstream hits) when the
	// evidence writer rejects.
	t.Run("forward", func(t *testing.T) {
		for _, reject := range []bool{false, true} {
			p, cfg, sc := httpEvidenceProxy(t, config.ActionWarn, true)
			p.receiptEmitterPtr.Store(newReceiptProxyHelper(t).emitter)
			attachHTTPTestRun(t, p, cfg, sc, 10, reject)
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				hits.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL, strings.NewReader(httpMarker))
			req.Header.Set("Content-Type", "text/plain")
			w := httptest.NewRecorder()
			p.handleForwardHTTP(w, req)
			if reject != (w.Code == http.StatusForbidden) || reject != (hits.Load() == 0) {
				t.Fatalf("forward reject=%t: status=%d hits=%d body=%s", reject, w.Code, hits.Load(), w.Body)
			}
		}
	})

	t.Run("fetch", func(t *testing.T) {
		for _, reject := range []bool{false, true} {
			p, cfg, sc := httpEvidenceProxy(t, config.ActionWarn, true)
			p.receiptEmitterPtr.Store(newReceiptProxyHelper(t).emitter)
			attachHTTPTestRun(t, p, cfg, sc, 10, reject)
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				hits.Add(1)
				w.Header().Set("Content-Type", "text/plain")
				_, _ = io.WriteString(w, "ok")
			}))
			defer srv.Close()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/fetch?url="+url.QueryEscape(srv.URL), nil)
			req.Header.Set("X-Test", httpMarker)
			w := httptest.NewRecorder()
			p.handleFetch(w, req)
			if reject != (w.Code == http.StatusForbidden) || reject != (hits.Load() == 0) {
				t.Fatalf("fetch reject=%t: status=%d hits=%d body=%s", reject, w.Code, hits.Load(), w.Body)
			}
		}
	})

	t.Run("fetch_redirect", func(t *testing.T) {
		for _, reject := range []bool{false, true} {
			p, cfg, sc := httpEvidenceProxyWith(t, config.ActionWarn, true, func(c *config.Config) {
				c.DLP.Patterns = append(c.DLP.Patterns, config.DLPPattern{
					Name: "RedirectWarnMarker", Regex: "REDIRECT[_-]WARN[_-]MARKER", Severity: config.SeverityMedium, Action: config.ActionWarn,
				})
			})
			p.receiptEmitterPtr.Store(newReceiptProxyHelper(t).emitter)
			redirectSite := httpRedirectURL.site(egressevidence.TransportFetch).ID
			var override func(egressevidence.Decision) bool
			if reject {
				override = func(d egressevidence.Decision) bool { return d.SiteID != redirectSite }
			}
			attachHTTPTestRunWithAuthorize(t, p, cfg, sc, 10, override)
			var hop1Hits, hop2Hits atomic.Int32
			hop2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				hop2Hits.Add(1)
				w.Header().Set("Content-Type", "text/plain")
				_, _ = io.WriteString(w, "hop2")
			}))
			defer hop2.Close()
			hop1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hop1Hits.Add(1)
				http.Redirect(w, r, hop2.URL+"/REDIRECT-WARN-MARKER", http.StatusFound)
			}))
			defer hop1.Close()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/fetch?url="+url.QueryEscape(hop1.URL), nil)
			req.Header.Set("X-Test", httpMarker)
			w := httptest.NewRecorder()
			p.handleFetch(w, req)
			if hop1Hits.Load() != 1 {
				t.Fatalf("fetch_redirect reject=%t: hop1Hits=%d, want 1 (initial fetch must reach hop1)", reject, hop1Hits.Load())
			}
			if reject {
				if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "receipt emission") || hop2Hits.Load() != 0 {
					t.Fatalf("fetch_redirect reject=true: status=%d hop2Hits=%d body=%s", w.Code, hop2Hits.Load(), w.Body)
				}
			} else if w.Code != http.StatusOK || hop2Hits.Load() != 1 {
				t.Fatalf("fetch_redirect reject=false: status=%d hop2Hits=%d body=%s", w.Code, hop2Hits.Load(), w.Body)
			}
		}
	})

	t.Run("connect", func(t *testing.T) {
		for _, reject := range []bool{false, true} {
			p, cfg, sc := httpEvidenceProxy(t, config.ActionWarn, true)
			p.receiptEmitterPtr.Store(newReceiptProxyHelper(t).emitter)
			attachHTTPTestRun(t, p, cfg, sc, 10, reject)
			var dialAttempts atomic.Int32
			p.dialer = countingTestDialer{base: p.dialer, calls: &dialAttempts}
			ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ln.Close() }()
			go func() {
				for {
					c, acceptErr := ln.Accept()
					if acceptErr != nil {
						return
					}
					_ = c.Close()
				}
			}()
			srv := httptest.NewServer(http.HandlerFunc(p.handleConnect))
			defer srv.Close()
			conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", srv.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			_ = conn.SetDeadline(time.Now().Add(time.Minute))
			addr := ln.Addr().String()
			if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nX-Test: %s\r\n\r\n", addr, addr, httpMarker); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			_ = conn.Close()
			if reject {
				if resp.StatusCode != http.StatusForbidden || dialAttempts.Load() != 0 {
					t.Fatalf("connect reject=true: status=%d dialAttempts=%d", resp.StatusCode, dialAttempts.Load())
				}
			} else if resp.StatusCode != http.StatusOK || dialAttempts.Load() != 1 {
				t.Fatalf("connect reject=false: status=%d dialAttempts=%d", resp.StatusCode, dialAttempts.Load())
			}
		}
	})

	t.Run("intercept", func(t *testing.T) {
		for _, reject := range []bool{false, true} {
			var upstreamHits atomic.Int32
			upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				upstreamHits.Add(1)
				w.Header().Set("Content-Type", "text/plain")
				_, _ = io.WriteString(w, "ok")
			}))
			defer upstream.Close()
			p, _, _, _, ic := newTaintInterceptFixture(t, func(cfg *config.Config) {
				cfg.RequestBodyScanning.Enabled = true
				cfg.RequestBodyScanning.Action = config.ActionWarn
				cfg.FlightRecorder.Enabled = true
				cfg.FlightRecorder.RequireReceipts = true
				cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
					Name: "BenignMarker", Regex: "BENIGN[_-]EGRESS[_-]MARKER", Severity: config.SeverityMedium,
				})
			})
			ic.Scanner = scanner.MustNew(ic.Config)
			t.Cleanup(ic.Scanner.Close)
			u, err := url.Parse(upstream.URL)
			if err != nil {
				t.Fatal(err)
			}
			_, port, err := net.SplitHostPort(u.Host)
			if err != nil {
				t.Fatal(err)
			}
			rt := upstream.Client().Transport.(*http.Transport).Clone()
			rt.TLSClientConfig.ServerName = u.Hostname()
			rt.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, upstream.Listener.Addr().String())
			}
			t.Cleanup(rt.CloseIdleConnections)
			u.Host = net.JoinHostPort(interceptTaintHost, port)
			ic.TargetPort = port
			handler := newInterceptHandler(ic, rt)
			p.receiptEmitterPtr.Store(newReceiptProxyHelper(t).emitter)
			attachHTTPTestRun(t, p, ic.Config, ic.Scanner, 10, reject)
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, u.String(), strings.NewReader(httpMarker))
			req.Header.Set("Content-Type", "text/plain")
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			if reject != (w.Code == http.StatusForbidden) || reject != (upstreamHits.Load() == 0) {
				t.Fatalf("intercept reject=%t: status=%d upstreamHits=%d body=%s", reject, w.Code, upstreamHits.Load(), w.Body)
			}
		}
	})
}

func TestHTTPProxyEgressEvidenceStalePolicyClosesConnection(t *testing.T) {
	bp, bestEffortCfg, bestEffortSc := httpEvidenceProxy(t, config.ActionWarn, false)
	reqCfg := bestEffortCfg.Clone()
	reqCfg.FlightRecorder.RequireReceipts = true
	reqSc := scanner.MustNew(reqCfg)
	t.Cleanup(reqSc.Close)

	// liveCfg required half: cfgPtr already holds required config while run is
	// still the pre-reload best-effort run. Must fail closed and close conn.
	oldRun, _ := attachHTTPTestRun(t, bp, bestEffortCfg, bestEffortSc, 10, false)
	bp.cfgPtr.Store(reqCfg)
	bp.scannerPtr.Store(reqSc)
	tr := bp.newHTTPEgress(t.Context(), bestEffortCfg, bestEffortSc, &url.URL{Scheme: schemeHTTPS, Host: httpTestHost}, egressevidence.TransportIntercept)
	if tr == nil || !tr.failed || !tr.policyStale || oldRun.Interrupted() {
		t.Fatalf("liveCfg required half: tr=%+v interrupted=%t", tr, oldRun.Interrupted())
	}
	w := httptest.NewRecorder()
	var logs bytes.Buffer
	logger, err := audit.NewWithStream("json", "stdout", "", true, true, &logs)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(logger.Close)
	if !tr.refuse(w, logger, audit.NewRequestLogContext("req-stale"), "req-stale") {
		t.Fatal("expected refuse to block stale policy tracker")
	}
	if w.Code != http.StatusForbidden || w.Header().Get("Connection") != "close" || !strings.Contains(w.Body.String(), "reconnect required") {
		t.Fatalf("stale policy response: code=%d conn=%q body=%q", w.Code, w.Header().Get("Connection"), w.Body.String())
	}
	requireOneBlockedLine(t, logs.String(), scanner.AuditReceiptEmission)
	tr.close()

	// Rotation guard: if rotate returns a newer required replacement run with a
	// different policy hash, the replacement run must NOT be interrupted.
	p2, cfg2, sc2 := httpEvidenceProxy(t, config.ActionWarn, true)
	newerCfg := cfg2.Clone()
	newerCfg.RequestBodyScanning.Action = config.ActionBlock
	newerRun, _ := attachHTTPTestRun(t, p2, newerCfg, sc2, 10, false)
	oldRun2, _ := attachHTTPTestRun(t, p2, cfg2, sc2, 1, false)
	p2.SetHTTPEgressEvidenceRotate(func(*egresswriter.Run) (*egresswriter.Run, func(), error) {
		rel, _ := newerRun.BeginUse()
		return newerRun, rel, nil
	})
	tr2 := p2.newHTTPEgress(t.Context(), cfg2, sc2, &url.URL{Scheme: schemeHTTPS, Host: httpTestHost}, egressevidence.TransportForward)
	tr2.urlResult(httpTarget, scanner.Result{Scanner: scanner.ScannerDLP}, true)
	tr2.matches(httpHeaders, []scanner.TextDLPMatch{{PatternName: "warn"}}, false, egressevidence.ByteFormOriginal)
	tr2.close()
	if !tr2.failed || newerRun.Interrupted() {
		t.Fatalf("rotation into newer required run: failed=%t newerInterrupted=%t", tr2.failed, newerRun.Interrupted())
	}

	// Mismatched run hash while connection config matches live config: must
	// fail closed without claiming the connection is stale or forcing close.
	p3, cfg3, sc3 := httpEvidenceProxy(t, config.ActionWarn, true)
	mismatchCfg := cfg3.Clone()
	mismatchCfg.RequestBodyScanning.Action = config.ActionBlock
	attachHTTPTestRun(t, p3, mismatchCfg, sc3, 10, false)
	tr3 := p3.newHTTPEgress(t.Context(), cfg3, sc3, &url.URL{Scheme: schemeHTTPS, Host: httpTestHost}, egressevidence.TransportForward)
	if tr3 == nil || !tr3.failed || tr3.policyStale {
		t.Fatalf("matching liveCfg with mismatched run: tr=%+v, want failed=true policyStale=false", tr3)
	}
	w3 := httptest.NewRecorder()
	if !tr3.refuse(w3, audit.NewNop(), audit.NewRequestLogContext("req"), "req-mismatch") {
		t.Fatal("expected refuse to block mismatched run")
	}
	if w3.Code != http.StatusForbidden || w3.Header().Get("Connection") == "close" || strings.Contains(w3.Body.String(), "reconnect required") {
		t.Fatalf("non-stale mismatch response: code=%d conn=%q body=%q", w3.Code, w3.Header().Get("Connection"), w3.Body.String())
	}
	tr3.close()

	// Nil liveCfg must also leave policyStale=false on a run mismatch.
	p3.cfgPtr.Store(nil)
	trNil := p3.newHTTPEgress(t.Context(), cfg3, sc3, &url.URL{Scheme: schemeHTTPS, Host: httpTestHost}, egressevidence.TransportForward)
	if trNil == nil || !trNil.failed || trNil.policyStale {
		t.Fatalf("nil liveCfg with mismatched run: tr=%+v, want failed=true policyStale=false", trNil)
	}
	trNil.close()
	if !oldRun2.Interrupted() {
		t.Fatal("exhausted old run must still be interrupted on failed rotation")
	}
}

func TestHTTPProxyEgressEvidenceHandlerWiringSites(t *testing.T) {
	t.Run("forward_method", func(t *testing.T) {
		p, cfg, sc := httpEvidenceProxyWith(t, config.ActionBlock, false, func(cfg *config.Config) {
			addMethodMarkerPattern(cfg)
			enableInboundEnvelopeVerificationForTest(t, cfg)
		})
		run, dir := attachHTTPTestRun(t, p, cfg, sc, 10, false)
		req := httptest.NewRequestWithContext(t.Context(), methodMarker, "http://api.vendor.example/", nil)
		w := httptest.NewRecorder()
		p.handleForwardHTTP(w, req)
		if w.Code != http.StatusForbidden || w.Header().Get(blockreason.HeaderReason) != string(blockreason.DLPMatch) {
			t.Fatalf("forward method status=%d %s", w.Code, w.Body)
		}
		d := httpDecisions(t, run, dir, 1)[0]
		if d.SiteID != "forward.upstream_request.envelope.original.method" || d.FindingDisposition != egressevidence.FindingBlock {
			t.Fatalf("forward method decision = %+v", d)
		}
	})

	t.Run("forward_url_and_a2a_headers", func(t *testing.T) {
		p, cfg, sc := httpEvidenceProxyWith(t, config.ActionBlock, false, func(cfg *config.Config) {
			cfg.A2AScanning.Enabled = true
			cfg.A2AScanning.Action = config.ActionBlock
		})

		run, dir := attachHTTPTestRun(t, p, cfg, sc, 10, false)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://api.vendor.example/"+httpMarker, nil)
		w := httptest.NewRecorder()
		p.handleForwardHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("forward URL status=%d %s", w.Code, w.Body)
		}
		d := httpDecisions(t, run, dir, 1)[0]
		if d.SiteID != "forward.upstream_request.url.original.target" || d.FindingDisposition != egressevidence.FindingBlock {
			t.Fatalf("forward URL decision = %+v", d)
		}

		runA2A, dirA2A := attachHTTPTestRun(t, p, cfg, sc, 10, false)
		reqA2A := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://api.vendor.example/tasks/send", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tasks/send"}`))
		reqA2A.Header.Set("Content-Type", "application/json")
		reqA2A.Header.Set("A2A-Extensions", "https://api.vendor.example/"+httpMarker)
		wA2A := httptest.NewRecorder()
		p.handleForwardHTTP(wA2A, reqA2A)
		if wA2A.Code != http.StatusForbidden {
			t.Fatalf("forward A2A header status=%d %s", wA2A.Code, wA2A.Body)
		}
		dA2A := httpDecisions(t, runA2A, dirA2A, 1)[0]
		if dA2A.SiteID != "forward.upstream_request.header.original.a2a" {
			t.Fatalf("forward A2A header decision = %+v", dA2A)
		}
	})

	t.Run("connect_url_target", func(t *testing.T) {
		p, cfg, sc := httpEvidenceProxy(t, config.ActionBlock, false)
		run, dir := attachHTTPTestRun(t, p, cfg, sc, 10, false)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodConnect, "http://"+httpMarker+".vendor.example:443", nil)
		req.Host = httpMarker + ".vendor.example:443"
		w := httptest.NewRecorder()
		p.handleConnect(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("connect URL status=%d %s", w.Code, w.Body)
		}
		d := httpDecisions(t, run, dir, 1)[0]
		if d.SiteID != "connect.tunnel_admission.url.original.target" {
			t.Fatalf("connect URL decision = %+v", d)
		}
	})

	t.Run("intercept_informational_and_issuer_and_redirect_informational", func(t *testing.T) {
		// Intercept informational header wiring (both clean and co-occurring !Clean).
		p, handler, _, target, ic := newTaintInterceptFixture(t, func(cfg *config.Config) {
			cfg.RequestBodyScanning.Enabled = true
			cfg.RequestBodyScanning.ScanHeaders = true
			cfg.RequestBodyScanning.HeaderMode = config.HeaderModeAll
			cfg.RequestBodyScanning.Action = config.ActionBlock
			cfg.DLP.Patterns = append(cfg.DLP.Patterns,
				config.DLPPattern{Name: "BenignMarker", Regex: "BENIGN[_-]EGRESS[_-]MARKER", Severity: config.SeverityMedium},
				config.DLPPattern{Name: "InfoOnlyHeader", Regex: "INFO_HEADER_TOKEN", Severity: config.SeverityLow, Action: config.ActionWarn},
			)
		})
		ic.Scanner = scanner.MustNew(ic.Config)
		t.Cleanup(ic.Scanner.Close)
		run, dir := attachHTTPTestRun(t, p, ic.Config, ic.Scanner, 10, false)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
		req.Header.Set("X-Info", "INFO_HEADER_TOKEN")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("intercept informational status=%d %s", w.Code, w.Body)
		}
		d := httpDecisions(t, run, dir, 1)[0]
		if d.SiteID != "intercept.upstream_request.header.original.headers" || d.FindingDisposition != egressevidence.FindingObserve {
			t.Fatalf("intercept informational decision = %+v", d)
		}

		// Co-occurring blocking + informational header on intercept must record both.
		runCo, dirCo := attachHTTPTestRun(t, p, ic.Config, ic.Scanner, 10, false)
		reqCo := httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
		reqCo.Header.Set("X-Secret", httpMarker)
		reqCo.Header.Set("X-Info", "INFO_HEADER_TOKEN")
		wCo := httptest.NewRecorder()
		handler.ServeHTTP(wCo, reqCo)
		if wCo.Code != http.StatusForbidden {
			t.Fatalf("intercept co-occurring status=%d %s", wCo.Code, wCo.Body)
		}
		dsCo := httpDecisions(t, runCo, dirCo, 2)
		if dsCo[0].FindingDisposition != egressevidence.FindingBlock || dsCo[1].FindingDisposition != egressevidence.FindingObserve {
			t.Fatalf("intercept co-occurring decisions = %+v", dsCo)
		}

		// Fetch redirect informational header wiring (both clean and co-occurring !Clean).
		fp, fcfg, fsc := httpEvidenceProxyWith(t, config.ActionBlock, false, func(cfg *config.Config) {
			cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
				Name: "InfoOnlyHeader", Regex: "INFO_HEADER_TOKEN", Severity: config.SeverityLow, Action: config.ActionWarn,
			})
		})
		frun, fdir := attachHTTPTestRun(t, fp, fcfg, fsc, 10, false)
		hop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/" {
				http.Redirect(w, r, "/done", http.StatusFound)
				return
			}
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, "ok")
		}))
		defer hop.Close()
		freq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, hop.URL+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		freq.Header.Set("X-Info", "INFO_HEADER_TOKEN")
		ftr := fp.newHTTPEgress(t.Context(), fcfg, fsc, freq.URL, egressevidence.TransportFetch)
		fresp, ferr := ftr.do(fp.client, freq)
		ftr.close()
		if ferr != nil {
			t.Fatalf("fetch redirect informational err=%v", ferr)
		}
		_ = fresp.Body.Close()
		fds := httpDecisions(t, frun, fdir, 1)
		if fds[0].SiteID != "fetch.upstream_request.header.original.redirect" || fds[0].FindingDisposition != egressevidence.FindingObserve {
			t.Fatalf("fetch redirect informational decision = %+v", fds)
		}

		// Co-occurring blocking + informational header on fetch redirect must record both.
		frunCo, fdirCo := attachHTTPTestRun(t, fp, fcfg, fsc, 10, false)
		freqCo, err := http.NewRequestWithContext(t.Context(), http.MethodGet, hop.URL+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		freqCo.Header.Set("X-Secret", httpMarker)
		freqCo.Header.Set("X-Info", "INFO_HEADER_TOKEN")
		ftrCo := fp.newHTTPEgress(t.Context(), fcfg, fsc, freqCo.URL, egressevidence.TransportFetch)
		frespCo, ferrCo := ftrCo.do(fp.client, freqCo)
		if frespCo != nil && frespCo.Body != nil {
			_ = frespCo.Body.Close()
		}
		ftrCo.close()
		if ferrCo == nil {
			t.Fatal("expected fetch redirect blocking header to fail")
		}
		fdsCo := httpDecisions(t, frunCo, fdirCo, 2)
		if fdsCo[0].SiteID != "fetch.upstream_request.header.original.redirect" || fdsCo[0].FindingDisposition != egressevidence.FindingBlock || fdsCo[1].FindingDisposition != egressevidence.FindingObserve {
			t.Fatalf("fetch redirect co-occurring decisions = %+v", fdsCo)
		}
	})
}

func TestHTTPProxyEgressEvidenceReliefRescanSupersedesUnverified(t *testing.T) {
	t.Run("fetch_redirect", func(t *testing.T) {
		good := delegationFilesURL(delegationFilesPath, delegationTicketQuery())
		p, cfg, sc := delegationFetchProxy(t, nil)
		run, _ := attachHTTPTestRun(t, p, cfg, sc, 10, false)
		var hops atomic.Int32
		p.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if hops.Add(1) == 1 {
				return &http.Response{
					StatusCode: http.StatusFound,
					Header:     http.Header{"Location": []string{good}},
					Body:       io.NopCloser(strings.NewReader("")),
					Request:    r,
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("ok")),
				Request:    r,
			}, nil
		})
		ctx := context.WithValue(t.Context(), ctxKeyClientIP, "127.0.0.1")
		ctx = context.WithValue(ctx, ctxKeyRequestID, "req-delegation")
		ctx = context.WithValue(ctx, ctxKeyAgent, agentAnonymous)
		ctx = context.WithValue(ctx, ctxKeyAgentConfig, cfg)
		ctx = context.WithValue(ctx, ctxKeyAgentScanner, sc)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, delegationSourceURL(), nil)
		if err != nil {
			t.Fatal(err)
		}
		tr := p.newHTTPEgress(ctx, cfg, sc, req.URL, egressevidence.TransportFetch)
		resp, err := tr.do(p.client, req)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		tr.close()
		if err != nil {
			t.Fatalf("delegated redirect fetch failed: %v", err)
		}
		if hops.Load() != 2 {
			t.Fatalf("hops = %d, want 2", hops.Load())
		}
		if run.Interrupted() {
			t.Fatal("clean fetch redirect relief rescan interrupted egress run")
		}

		// Control: without issued-redirect delegation relief, forwarding an
		// entropy-flagged redirect URL in audit mode keeps the unverified URL
		// observation and interrupts the egress run.
		enforceFalse := false
		cp, ccfg, csc := delegationFetchProxy(t, func(c *config.Config) {
			c.Enforce = &enforceFalse
			c.FetchProxy.Monitoring.IssuedRedirectDelegations = nil
		})
		crun, _ := attachHTTPTestRun(t, cp, ccfg, csc, 10, false)
		var chops atomic.Int32
		cp.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if chops.Add(1) == 1 {
				return &http.Response{
					StatusCode: http.StatusFound,
					Header:     http.Header{"Location": []string{good}},
					Body:       io.NopCloser(strings.NewReader("")),
					Request:    r,
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("ok")),
				Request:    r,
			}, nil
		})
		cctx := context.WithValue(t.Context(), ctxKeyClientIP, "127.0.0.1")
		cctx = context.WithValue(cctx, ctxKeyRequestID, "req-delegation-control")
		cctx = context.WithValue(cctx, ctxKeyAgent, agentAnonymous)
		cctx = context.WithValue(cctx, ctxKeyAgentConfig, ccfg)
		cctx = context.WithValue(cctx, ctxKeyAgentScanner, csc)
		creq, err := http.NewRequestWithContext(cctx, http.MethodGet, delegationSourceURL(), nil)
		if err != nil {
			t.Fatal(err)
		}
		ctr := cp.newHTTPEgress(cctx, ccfg, csc, creq.URL, egressevidence.TransportFetch)
		cresp, cerr := ctr.do(cp.client, creq)
		if cresp != nil && cresp.Body != nil {
			_ = cresp.Body.Close()
		}
		ctr.close()
		if cerr != nil || chops.Load() != 2 {
			t.Fatalf("control audit redirect err=%v hops=%d, want nil/2", cerr, chops.Load())
		}
		if !crun.Interrupted() {
			t.Fatal("unrelieved entropy redirect did not interrupt egress run")
		}
	})

	t.Run("connect_and_intercept", func(t *testing.T) {
		preflight := newIPv4Server(t, http.NotFoundHandler())
		defer preflight.Close()
		_, port, err := net.SplitHostPort(preflight.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		var host string
		e := newDelegationEnv(t, func(c *config.Config) {
			probe := scanner.MustNew(c)
			host = heuristicEntropyHost(t, probe)
			probe.Close()
			c.DefaultAgentIdentity = "agent-one"
			c.ForwardProxy.Enabled = true
			c.APIAllowlist = nil
			c.DNS.HostOverrides = map[string][]string{host: {"127.0.0.1"}, delegationSourceHost: {"127.0.0.1"}}
			c.FetchProxy.Monitoring.IssuedRedirectDelegations[0].TargetOrigins = []string{"https://" + net.JoinHostPort(host, port)}
		})
		e.p.certCachePtr.Store(e.cache)
		e.p.tlsTransport = e.rt.(*http.Transport)
		e.p.dialer = issuedRedirectTestDialer{address: preflight.Listener.Addr().String()}
		run, _ := attachHTTPTestRun(t, e.p, e.cfg, e.sc, 10, false)
		srv := httptest.NewServer(e.p.buildHandler(http.NewServeMux()))
		defer srv.Close()

		issued := "https://" + net.JoinHostPort(host, port) + "/dl/archive.bin?id=7"
		request := func(raw string) (int, int) {
			t.Helper()
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			deadline, _ := ctx.Deadline()
			if err := conn.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			target, err := url.Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target.Host, target.Host); err != nil {
				t.Fatal(err)
			}
			reader := bufio.NewReader(conn)
			resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != http.StatusOK {
				_ = resp.Body.Close()
				return resp.StatusCode, 0
			}
			tunnel := tls.Client(readerConn{Reader: reader, Conn: conn}, &tls.Config{RootCAs: e.pool, ServerName: target.Hostname(), MinVersion: tls.VersionTLS12})
			if err := tunnel.HandshakeContext(ctx); err != nil {
				t.Fatal(err)
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Close = true
			if err := req.Write(tunnel); err != nil {
				t.Fatal(err)
			}
			inner, err := http.ReadResponse(bufio.NewReader(tunnel), req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = inner.Body.Close() }()
			if _, err := io.Copy(io.Discard, inner.Body); err != nil {
				t.Fatal(err)
			}
			return resp.StatusCode, inner.StatusCode
		}

		e.issue(http.StatusFound, issued)
		if connect, inner := request(delegationSourceURL()); connect != http.StatusOK || inner != http.StatusFound {
			t.Fatalf("source CONNECT/GET = %d/%d, want 200/302", connect, inner)
		}
		if connect, inner := request(issued); connect != http.StatusOK || inner != http.StatusOK {
			t.Fatalf("issued CONNECT/GET = %d/%d, want 200/200", connect, inner)
		}
		if run.Interrupted() {
			t.Fatal("clean CONNECT/intercept relief rescan interrupted egress run")
		}

		// Control: without an issued delegation grant, forwarding the same
		// entropy-flagged host in audit mode keeps the unverified URL
		// observation and interrupts the egress run.
		enforceFalse := false
		ce := newDelegationEnv(t, func(c *config.Config) {
			c.Enforce = &enforceFalse
			c.DefaultAgentIdentity = "agent-one"
			c.ForwardProxy.Enabled = true
			c.APIAllowlist = nil
			c.DNS.HostOverrides = map[string][]string{host: {"127.0.0.1"}, delegationSourceHost: {"127.0.0.1"}}
			c.FetchProxy.Monitoring.IssuedRedirectDelegations = nil
		})
		ce.p.certCachePtr.Store(ce.cache)
		ce.p.tlsTransport = ce.rt.(*http.Transport)
		ce.p.dialer = issuedRedirectTestDialer{address: preflight.Listener.Addr().String()}
		crun, _ := attachHTTPTestRun(t, ce.p, ce.cfg, ce.sc, 10, false)
		crunInner, _ := attachHTTPTestRun(t, &Proxy{}, ce.cfg, ce.sc, 10, false)
		csrv := httptest.NewServer(ce.p.buildHandler(http.NewServeMux()))
		defer csrv.Close()
		ctrlConnect, ctrlInner := func(raw string) (int, int) {
			t.Helper()
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			target, err := url.Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", csrv.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			if deadline, ok := ctx.Deadline(); ok {
				_ = conn.SetDeadline(deadline)
			}
			if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target.Host, target.Host); err != nil {
				t.Fatal(err)
			}
			reader := bufio.NewReader(conn)
			resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != http.StatusOK {
				_ = resp.Body.Close()
				return resp.StatusCode, 0
			}
			// Verify CONNECT interrupted its own run independently before swapping
			// a fresh run for the intercepted inner request.
			testwait.For(t, 5*time.Second, crun.Interrupted, "unrelieved CONNECT did not interrupt its egress run")
			ce.p.httpEgressRun.Store(crunInner)
			tunnel := tls.Client(readerConn{Reader: reader, Conn: conn}, &tls.Config{RootCAs: ce.pool, ServerName: target.Hostname(), MinVersion: tls.VersionTLS12})
			if err := tunnel.HandshakeContext(ctx); err != nil {
				t.Fatal(err)
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Close = true
			if err := req.Write(tunnel); err != nil {
				t.Fatal(err)
			}
			inner, err := http.ReadResponse(bufio.NewReader(tunnel), req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = inner.Body.Close() }()
			if _, err := io.Copy(io.Discard, inner.Body); err != nil {
				t.Fatal(err)
			}
			return resp.StatusCode, inner.StatusCode
		}(issued)
		if ctrlConnect != http.StatusOK || ctrlInner != http.StatusOK {
			t.Fatalf("control audit CONNECT/GET = %d/%d, want 200/200", ctrlConnect, ctrlInner)
		}
		if !crunInner.Interrupted() {
			t.Fatal("unrelieved intercepted GET entropy URL did not interrupt its egress run")
		}
	})
}

func TestHTTPProxyEgressEvidenceReviewRegressions(t *testing.T) {
	t.Run("trailing_dot_upstream_matches_canonical_audience_and_destination", func(t *testing.T) {
		p, cfg, sc := httpEvidenceProxy(t, config.ActionWarn, true)
		run, dir := attachHTTPTestRun(t, p, cfg, sc, 10, false)
		allow := scanner.CredentialAudienceAllow{PatternName: audienceReceiptTestPattern(httpTestHost).Name, Destination: httpTestHost}
		for _, rawHost := range []string{httpTestHost, httpTestHost + "."} {
			u := &url.URL{Scheme: schemeHTTPS, Host: rawHost, Path: "/v1"}
			tr := p.newHTTPEgress(t.Context(), cfg, sc, u, egressevidence.TransportIntercept)
			if tr == nil {
				t.Fatalf("expected tracker for host %q", rawHost)
			}
			tr.audience(httpHeaders, []scanner.CredentialAudienceAllow{allow})
			tr.finishForwarded(t.Context(), true)
			tr.close()
			if tr.failed {
				t.Fatalf("audience failed for host %q", rawHost)
			}
		}
		if run.Interrupted() {
			t.Fatal("trailing-dot audience unexpectedly interrupted run")
		}
		ds := httpDecisions(t, run, dir, 2)
		if ds[0].DestinationRef != httpTestHost || ds[1].DestinationRef != httpTestHost {
			t.Fatalf("signed destinations = %q, %q; want both %q", ds[0].DestinationRef, ds[1].DestinationRef, httpTestHost)
		}
	})
	t.Run("retry_drops_stale_required_posture", func(t *testing.T) {
		// Required-to-best-effort reload: first load sees a retiring required run,
		// retry loads the replacement best-effort run matching cfg.
		p, bestCfg, bestSC := httpEvidenceProxy(t, config.ActionWarn, false)
		reqCfg := bestCfg.Clone()
		reqCfg.FlightRecorder.RequireReceipts = true
		reqSC := scanner.MustNew(reqCfg)
		reqRun, _ := attachHTTPTestRun(t, p, reqCfg, reqSC, 10, true)
		if !reqRun.BeginRetire(t.Context()) {
			t.Fatal("expected retiring required run to drain")
		}
		bestRun, _ := attachHTTPTestRun(t, p, bestCfg, bestSC, 10, false)

		var calls int
		loadRun := func() *egresswriter.Run {
			calls++
			if calls == 1 {
				return reqRun
			}
			return bestRun
		}
		u := &url.URL{Scheme: schemeHTTPS, Host: httpTestHost, Path: "/"}
		tr := p.newHTTPEgressFrom(t.Context(), bestCfg, bestSC, u, egressevidence.TransportFetch, loadRun)
		if tr == nil {
			t.Fatal("expected active best-effort tracker after retry, got nil")
		}
		defer tr.close()
		if tr.failed || tr.required {
			t.Fatalf("stale required posture leaked across retry: failed=%v required=%v", tr.failed, tr.required)
		}
		if calls < 3 {
			t.Fatalf("expected retry loop to load retiring run and replacement run, calls=%d", calls)
		}
		if bestRun.Interrupted() {
			t.Fatal("replacement best-effort run unexpectedly interrupted")
		}
	})

	t.Run("issuer_cookies_skip_unmatched_and_dedupe_by_class", func(t *testing.T) {
		p, cfg, sc := httpEvidenceProxy(t, config.ActionWarn, false)
		cfg = cfg.Clone()
		cfg.RequestBodyScanning.IssuerBoundSessionCookies = true
		cfg.TLSInterception.Enabled = true
		run, dir := attachHTTPTestRun(t, p, cfg, sc, 10, false)
		u := &url.URL{Scheme: schemeHTTPS, Host: httpTestHost, Path: "/"}
		tr := p.newHTTPEgress(t.Context(), cfg, sc, u, egressevidence.TransportIntercept)
		if tr == nil {
			t.Fatal("expected tracker")
		}
		coreName := config.CoreDLPPatterns()[0].Name
		tr.issuer([]issuerCookieAllowance{
			{Name: "session_a"},
			{Name: "session_b", Patterns: nil},
			{Name: "secret_1", Patterns: []string{coreName}},
			{Name: "secret_2", Patterns: []string{coreName}},
			{Name: "cfg_1", Patterns: []string{"BenignMarker"}},
			{Name: "cfg_2", Patterns: []string{"BenignMarker"}},
		})
		tr.finishForwarded(t.Context(), true)
		tr.close()
		if tr.failed || run.Interrupted() {
			t.Fatalf("unexpected failure: failed=%v interrupted=%v", tr.failed, run.Interrupted())
		}
		ds := httpDecisions(t, run, dir, 2)
		if ds[0].PatternClass != egressevidence.PatternCoreFloor || ds[1].PatternClass != egressevidence.PatternConfigured {
			t.Fatalf("unexpected issuer permit classes: %+v", ds)
		}

		// Benign cookies alone emit zero signed permit decisions.
		runZero, dirZero := attachHTTPTestRun(t, p, cfg, sc, 10, false)
		trZero := p.newHTTPEgress(t.Context(), cfg, sc, u, egressevidence.TransportIntercept)
		trZero.issuer([]issuerCookieAllowance{{Name: "session_a"}, {Name: "session_b"}})
		trZero.finishForwarded(t.Context(), true)
		trZero.close()
		httpDecisions(t, runZero, dirZero, 0)
		if runZero.Interrupted() {
			t.Fatal("benign issuer cookies unexpectedly interrupted run")
		}
	})

	t.Run("stale_policy_reported_even_without_pinnable_run", func(t *testing.T) {
		p, cfgA, scA := httpEvidenceProxy(t, config.ActionWarn, true)
		cfgB := cfgA.Clone()
		cfgB.DLP.Patterns = append(cfgB.DLP.Patterns, config.DLPPattern{Name: "OtherMarker", Regex: "OTHER_MARKER_VALUE", Severity: config.SeverityMedium})
		p.cfgPtr.Store(cfgB)

		u := &url.URL{Scheme: schemeHTTPS, Host: httpTestHost, Path: "/"}
		for _, mode := range []string{"nil_run", "retiring_run"} {
			t.Run(mode, func(t *testing.T) {
				var ptr atomic.Pointer[egresswriter.Run]
				if mode == "retiring_run" {
					retiring, _ := attachHTTPTestRun(t, &Proxy{}, cfgB, scanner.MustNew(cfgB), 10, false)
					if !retiring.BeginRetire(t.Context()) {
						t.Fatal("expected retiring run to drain")
					}
					ptr.Store(retiring)
				}
				p.SetHTTPEgressEvidenceRun(&ptr)
				tr := p.newHTTPEgress(t.Context(), cfgA, scA, u, egressevidence.TransportIntercept)
				if tr == nil || !tr.failed || !tr.policyStale {
					t.Fatalf("expected failed stale tracker for %s, got %+v", mode, tr)
				}
				rec := httptest.NewRecorder()
				if !tr.refuse(rec, audit.NewNop(), audit.NewRequestLogContext("req"), "req-stale") {
					t.Fatal("expected refuse to write stale response")
				}
				if rec.Code != http.StatusForbidden || rec.Header().Get("Connection") != "close" || !strings.Contains(rec.Body.String(), "reconnect required") {
					t.Fatalf("stale refusal = (code=%d conn=%q body=%q)", rec.Code, rec.Header().Get("Connection"), rec.Body.String())
				}
			})
		}

		// Control: matching hashes with nil run stay generic without Connection: close.
		var emptyPtr atomic.Pointer[egresswriter.Run]
		p.SetHTTPEgressEvidenceRun(&emptyPtr)
		trSame := p.newHTTPEgress(t.Context(), cfgB, scanner.MustNew(cfgB), u, egressevidence.TransportIntercept)
		if trSame == nil || !trSame.failed || trSame.policyStale {
			t.Fatalf("expected generic non-stale failure, got %+v", trSame)
		}
		recSame := httptest.NewRecorder()
		if !trSame.refuse(recSame, audit.NewNop(), audit.NewRequestLogContext("req"), "req-same") {
			t.Fatal("expected refuse to write generic response")
		}
		if recSame.Header().Get("Connection") != "" || strings.Contains(recSame.Body.String(), "reconnect required") {
			t.Fatalf("matching-policy refusal unexpectedly marked stale: conn=%q body=%q", recSame.Header().Get("Connection"), recSame.Body.String())
		}

		// Reload racing between initial CurrentConfig read and loadRun must still
		// classify the refusal as stale by re-reading CurrentConfig.
		pRace, raceCfgA, raceSCA := httpEvidenceProxy(t, config.ActionWarn, true)
		raceCfgB := raceCfgA.Clone()
		raceCfgB.DLP.Patterns = append(raceCfgB.DLP.Patterns, config.DLPPattern{Name: "RaceMarker", Regex: "RACE_MARKER_VALUE", Severity: config.SeverityMedium})
		raceRunB, _ := attachHTTPTestRun(t, &Proxy{}, raceCfgB, scanner.MustNew(raceCfgB), 10, false)
		trRace := pRace.newHTTPEgressFrom(t.Context(), raceCfgA, raceSCA, u, egressevidence.TransportIntercept, func() *egresswriter.Run {
			pRace.cfgPtr.Store(raceCfgB)
			return raceRunB
		})
		if trRace == nil || !trRace.failed || !trRace.policyStale {
			t.Fatalf("expected stale tracker after concurrent reload, got %+v", trRace)
		}
		recRace := httptest.NewRecorder()
		if !trRace.refuse(recRace, audit.NewNop(), audit.NewRequestLogContext("req"), "req-race") || recRace.Header().Get("Connection") != "close" {
			t.Fatalf("race stale refusal = (conn=%q body=%q)", recRace.Header().Get("Connection"), recRace.Body.String())
		}
	})

	t.Run("mismatched_best_effort_run_interrupted_only_on_forward_and_not_by_refused_required_rotation", func(t *testing.T) {
		p, cfgA, scA := httpEvidenceProxy(t, config.ActionWarn, false)
		cfgB := cfgA.Clone()
		cfgB.DLP.Patterns = append(cfgB.DLP.Patterns, config.DLPPattern{Name: "OtherMarker", Regex: "OTHER_MARKER_VALUE", Severity: config.SeverityMedium})
		scB := scanner.MustNew(cfgB)
		u := &url.URL{Scheme: schemeHTTPS, Host: httpTestHost, Path: "/"}

		// Scanner-blocked best-effort /fetch with stale policy hits checkURL
		// without panicking, never forwards, and leaves the live run healthy.
		withHostOverride := func(c *config.Config) {
			c.DNS.HostOverrides = map[string][]string{httpTestHost: {"127.0.0.1"}}
		}
		pFetchBlocked, fetchCfgA, _ := httpEvidenceProxyWith(t, config.ActionBlock, false, withHostOverride)
		fetchCfgB := fetchCfgA.Clone()
		fetchCfgB.DLP.Patterns = append(fetchCfgB.DLP.Patterns, config.DLPPattern{Name: "OtherMarker", Regex: "OTHER_MARKER_VALUE", Severity: config.SeverityMedium})
		fetchSCB := scanner.MustNew(fetchCfgB)
		var blockedHits atomic.Int32
		pFetchBlocked.client.Transport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			blockedHits.Add(1)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"text/plain"}},
				Body:       io.NopCloser(strings.NewReader("ok")),
				Request:    r,
			}, nil
		})
		runBlocked, _ := attachHTTPTestRun(t, pFetchBlocked, fetchCfgB, fetchSCB, 10, false)
		wBlocked := httptest.NewRecorder()
		reqBlocked := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/fetch?url="+url.QueryEscape("https://"+httpTestHost+"/leak?token="+"AKIA"+"IOSFODNN7EXAMPLE"), nil)
		pFetchBlocked.handleFetch(wBlocked, reqBlocked)
		if wBlocked.Code != http.StatusForbidden || blockedHits.Load() != 0 {
			t.Fatalf("blocked mismatched /fetch = (code=%d hits=%d), want 403 and 0 hits", wBlocked.Code, blockedHits.Load())
		}
		if runBlocked.Interrupted() {
			t.Fatal("blocked mismatched best-effort /fetch interrupted live run")
		}

		// Forwarded best-effort /fetch with stale policy hits checkURL and
		// httpEgressTransport.RoundTrip without panicking and interrupts the live run.
		pFetchFwd, fwdCfgA, _ := httpEvidenceProxyWith(t, config.ActionBlock, false, withHostOverride)
		fwdCfgB := fwdCfgA.Clone()
		fwdCfgB.DLP.Patterns = append(fwdCfgB.DLP.Patterns, config.DLPPattern{Name: "OtherMarker", Regex: "OTHER_MARKER_VALUE", Severity: config.SeverityMedium})
		fwdSCB := scanner.MustNew(fwdCfgB)
		var fwdHits atomic.Int32
		pFetchFwd.client.Transport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			fwdHits.Add(1)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"text/plain"}},
				Body:       io.NopCloser(strings.NewReader("ok")),
				Request:    r,
			}, nil
		})
		runFwd, _ := attachHTTPTestRun(t, pFetchFwd, fwdCfgB, fwdSCB, 10, false)
		wFwd := httptest.NewRecorder()
		reqFwd := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/fetch?url="+url.QueryEscape("https://"+httpTestHost+"/clean"), nil)
		pFetchFwd.handleFetch(wFwd, reqFwd)
		if wFwd.Code != http.StatusOK || fwdHits.Load() != 1 {
			t.Fatalf("forwarded mismatched /fetch = (code=%d hits=%d), want 200 and 1 hit", wFwd.Code, fwdHits.Load())
		}
		if !runFwd.Interrupted() {
			t.Fatal("forwarded mismatched best-effort /fetch did not interrupt live run via RoundTrip")
		}

		// Pre-write transport failure (no connection/bytes crossed boundary) must
		// NOT interrupt the mismatched best-effort run.
		pFetchDialErr, dialErrCfgA, _ := httpEvidenceProxyWith(t, config.ActionBlock, false, withHostOverride)
		dialErrCfgB := dialErrCfgA.Clone()
		dialErrCfgB.DLP.Patterns = append(dialErrCfgB.DLP.Patterns, config.DLPPattern{Name: "OtherMarker", Regex: "OTHER_MARKER_VALUE", Severity: config.SeverityMedium})
		dialErrSCB := scanner.MustNew(dialErrCfgB)
		pFetchDialErr.client.Transport = roundTripperFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("dial tcp: connection refused")
		})
		runDialErr, _ := attachHTTPTestRun(t, pFetchDialErr, dialErrCfgB, dialErrSCB, 10, false)
		wDialErr := httptest.NewRecorder()
		reqDialErr := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/fetch?url="+url.QueryEscape("https://"+httpTestHost+"/clean"), nil)
		pFetchDialErr.handleFetch(wDialErr, reqDialErr)
		if wDialErr.Code == http.StatusOK {
			t.Fatalf("expected non-200 on pre-write dial error, got %d", wDialErr.Code)
		}
		if runDialErr.Interrupted() {
			t.Fatal("pre-write transport failure interrupted mismatched best-effort run")
		}

		// Once httptrace signals GotConn, the mismatched run must be interrupted
		// immediately while RoundTrip is still in flight, and remain interrupted
		// even if the transport subsequently returns an error.
		pFetchPostWriteErr, postWriteCfgA, _ := httpEvidenceProxyWith(t, config.ActionBlock, false, withHostOverride)
		postWriteCfgB := postWriteCfgA.Clone()
		postWriteCfgB.DLP.Patterns = append(postWriteCfgB.DLP.Patterns, config.DLPPattern{Name: "OtherMarker", Regex: "OTHER_MARKER_VALUE", Severity: config.SeverityMedium})
		postWriteSCB := scanner.MustNew(postWriteCfgB)
		runPostWriteErr, _ := attachHTTPTestRun(t, pFetchPostWriteErr, postWriteCfgB, postWriteSCB, 10, false)
		var sawTrace atomic.Bool
		var interruptedInFlight atomic.Bool
		pFetchPostWriteErr.client.Transport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			trace := httptrace.ContextClientTrace(r.Context())
			if trace != nil && trace.GotConn != nil {
				sawTrace.Store(true)
				trace.GotConn(httptrace.GotConnInfo{})
				interruptedInFlight.Store(runPostWriteErr.Interrupted())
			}
			return nil, errors.New("upstream reset after write")
		})
		wPostWriteErr := httptest.NewRecorder()
		reqPostWriteErr := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/fetch?url="+url.QueryEscape("https://"+httpTestHost+"/clean"), nil)
		pFetchPostWriteErr.handleFetch(wPostWriteErr, reqPostWriteErr)
		if wPostWriteErr.Code == http.StatusOK {
			t.Fatalf("expected non-200 on post-write transport error, got %d", wPostWriteErr.Code)
		}
		if !sawTrace.Load() {
			t.Fatal("expected httptrace GotConn callback on mismatched RoundTrip")
		}
		if !interruptedInFlight.Load() {
			t.Fatal("mismatched best-effort run was not interrupted while request was in flight after GotConn")
		}

		// Direct CONNECT finishForwarded path interrupts only when wrote=true.
		runConnectUnwritten, _ := attachHTTPTestRun(t, p, cfgB, scB, 10, false)
		trConnectUnwritten := p.newHTTPEgress(t.Context(), cfgA, scA, u, egressevidence.TransportConnect)
		trConnectUnwritten.checkURL(metrics.EgressClean)
		trConnectUnwritten.finishForwarded(t.Context(), false)
		trConnectUnwritten.close()
		if runConnectUnwritten.Interrupted() {
			t.Fatal("unwritten CONNECT finishForwarded interrupted mismatched live run")
		}

		runConnect, _ := attachHTTPTestRun(t, p, cfgB, scB, 10, false)
		trConnect := p.newHTTPEgress(t.Context(), cfgA, scA, u, egressevidence.TransportConnect)
		if trConnect == nil {
			t.Fatal("expected deferred-mismatch CONNECT tracker")
		}
		trConnect.checkURL(metrics.EgressClean)
		trConnect.finishForwarded(t.Context(), true)
		trConnect.close()
		if !runConnect.Interrupted() {
			t.Fatal("forwarded mismatched best-effort CONNECT did not interrupt live run")
		}

		// Required request hitting capacity where rotation yields a best-effort
		// replacement must refuse without interrupting the replacement run.
		pReq, reqCfg, reqSC := httpEvidenceProxy(t, config.ActionWarn, true)
		_, _ = attachHTTPTestRun(t, pReq, reqCfg, reqSC, 1, false)
		bestReplacementCfg := reqCfg.Clone()
		bestReplacementCfg.FlightRecorder.RequireReceipts = false
		bestReplacementSC := scanner.MustNew(bestReplacementCfg)
		bestRun, _ := attachHTTPTestRun(t, &Proxy{}, bestReplacementCfg, bestReplacementSC, 10, false)
		pReq.SetHTTPEgressEvidenceRotate(func(*egresswriter.Run) (*egresswriter.Run, func(), error) {
			rel, _ := bestRun.BeginUse()
			return bestRun, rel, nil
		})
		trReq := pReq.newHTTPEgress(t.Context(), reqCfg, reqSC, u, egressevidence.TransportForward)
		if trReq == nil || trReq.failed {
			t.Fatalf("expected active required tracker, got %+v", trReq)
		}
		trReq.finding(httpHeaders, egressevidence.PatternConfigured, "BenignMarker", false, egressevidence.ByteFormOriginal)
		trReq.finding(httpBodyOriginal, egressevidence.PatternConfigured, "BenignMarker", false, egressevidence.ByteFormOriginal)
		trReq.close()
		if !trReq.failed {
			t.Fatal("expected required request to fail when rotation returned best-effort run")
		}
		if bestRun.Interrupted() {
			t.Fatal("refused required request interrupted best-effort replacement run")
		}
	})

	t.Run("sigv4_structural_exemption_recorded_as_exempt_finding", func(t *testing.T) {
		p, cfg, sc := httpEvidenceProxy(t, config.ActionBlock, true)
		run, dir := attachHTTPTestRun(t, p, cfg, sc, 10, false)
		keyID := "AKIA" + "IOSFODNN7EXAMPLE"
		sig := strings.Repeat("a", 64)
		sigV4Raw := "https://bucket.s3.us-east-1.amazonaws.com/object.txt?" +
			"X-Amz-Algorithm=AWS4-HMAC-SHA256&" +
			"X-Amz-Credential=" + keyID + "%2F20261216%2Fus-east-1%2Fs3%2Faws4_request&" +
			"X-Amz-Date=20261216T120000Z&" +
			"X-Amz-Expires=300&" +
			"X-Amz-SignedHeaders=host&" +
			"X-Amz-Signature=" + sig
		parsed, err := url.Parse(sigV4Raw)
		if err != nil {
			t.Fatal(err)
		}
		res := sc.Scan(t.Context(), sigV4Raw)
		if !res.Allowed || !res.IsStructuralExemption() {
			t.Fatalf("expected allowed SigV4 structural exemption, got allowed=%v class=%v scanner=%q reason=%q", res.Allowed, res.Class, res.Scanner, res.Reason)
		}
		tr := p.newHTTPEgress(t.Context(), cfg, sc, parsed, egressevidence.TransportFetch)
		if tr == nil || tr.failed {
			t.Fatalf("expected active tracker, got %+v", tr)
		}
		tr.urlResult(httpTarget, res, false)
		tr.finishForwarded(t.Context(), true)
		tr.close()
		if tr.failed || run.Interrupted() {
			t.Fatalf("unexpected failure recording SigV4 exemption: failed=%v interrupted=%v", tr.failed, run.Interrupted())
		}
		ds := httpDecisions(t, run, dir, 1)
		got := ds[0]
		if got.FindingDisposition != egressevidence.FindingExempt ||
			got.PatternClass != egressevidence.PatternCoreFloor ||
			got.RuleID != egressRuleID("exemption.sigv4") ||
			got.Authorization.Kind != egressevidence.AuthorizationExemption ||
			got.Authorization.Origin != egressevidence.PolicyOriginBuiltin ||
			got.Authorization.Ref != "exemption.sigv4" ||
			got.PlannedByteForm != egressevidence.ByteFormOriginal ||
			got.Outcome == nil || got.Outcome.Release != egressevidence.ReleaseComplete {
			t.Fatalf("unexpected SigV4 exemption decision: %+v", got)
		}

		// Authorizer rejects FindingExempt on non-URL sites or unknown refs.
		reg, err := HTTPProxyEgressRegistry()
		if err != nil {
			t.Fatal(err)
		}
		auth := AuthorizeHTTPProxyEgressDecision(reg, cfg, sc)
		badSite := got
		badSite.Phase = egressevidence.PhaseIntent
		badSite.Outcome = nil
		badSite.SiteID = httpHeaders.site(egressevidence.TransportFetch).ID
		badSite.Location = egressevidence.LocationHeader
		if auth(badSite) {
			t.Fatal("authorizer accepted FindingExempt on header site")
		}
		badRef := got
		badRef.Phase = egressevidence.PhaseIntent
		badRef.Outcome = nil
		badRef.Authorization.Ref = "exemption.other"
		if auth(badRef) {
			t.Fatal("authorizer accepted FindingExempt with unknown ref")
		}

		// Actions results SAS structural exemption already emits FindingAuthorize
		// and must not duplicate a SigV4 FindingExempt record.
		runSAS, dirSAS := attachHTTPTestRun(t, p, cfg, sc, 10, false)
		sasURL := &url.URL{Scheme: schemeHTTPS, Host: "productionresultssa0.blob.core.windows.net", Path: "/job"}
		trSAS := p.newHTTPEgress(t.Context(), cfg, sc, sasURL, egressevidence.TransportFetch)
		trSAS.urlResult(httpTarget, scanner.Result{
			Allowed: true,
			Class:   scanner.ClassStructuralExemption,
			CredentialAudienceAllows: []scanner.CredentialAudienceAllow{{
				PatternName:   "Azure SAS Token",
				Destination:   "productionresultssa0.blob.core.windows.net",
				QualifiedRule: scanner.AudienceRuleGitHubActionsResultsSAS,
			}},
		}, false)
		trSAS.finishForwarded(t.Context(), true)
		trSAS.close()
		dsSAS := httpDecisions(t, runSAS, dirSAS, 1)
		if dsSAS[0].FindingDisposition != egressevidence.FindingAuthorize {
			t.Fatalf("actions results SAS disposition = %s, want authorize", dsSAS[0].FindingDisposition)
		}
	})

	t.Run("mixed_configured_and_core_matches_pair_core_class_with_core_rule", func(t *testing.T) {
		p, cfg, sc := httpEvidenceProxy(t, config.ActionWarn, true)
		run, dir := attachHTTPTestRun(t, p, cfg, sc, 10, false)
		u := &url.URL{Scheme: schemeHTTPS, Host: httpTestHost, Path: "/upload"}
		tr := p.newHTTPEgress(t.Context(), cfg, sc, u, egressevidence.TransportForward)
		if tr == nil || tr.failed {
			t.Fatalf("expected active tracker, got %+v", tr)
		}
		coreName := config.CoreDLPPatterns()[0].Name
		tr.body(BodyScanResult{
			DLPMatches: []scanner.TextDLPMatch{
				{PatternName: "BenignMarker"},
				{PatternName: coreName, Encoded: "base64"},
			},
		}, false)
		tr.finishForwarded(t.Context(), true)
		tr.close()
		if tr.failed || run.Interrupted() {
			t.Fatalf("unexpected failure: failed=%v interrupted=%v", tr.failed, run.Interrupted())
		}
		ds := httpDecisions(t, run, dir, 1)
		if ds[0].SiteID != httpBodyNormalized.site(egressevidence.TransportForward).ID {
			t.Fatalf("site = %s, want %s", ds[0].SiteID, httpBodyNormalized.site(egressevidence.TransportForward).ID)
		}
		if ds[0].PatternClass != egressevidence.PatternCoreFloor || ds[0].RuleID != egressRuleID(coreName) {
			t.Fatalf("paired (class=%s, rule=%s), want (core_floor, %s)", ds[0].PatternClass, ds[0].RuleID, egressRuleID(coreName))
		}

		// A2A DLPFindings: configured match followed by core match pairs core_floor with core rule.
		runA2A, dirA2A := attachHTTPTestRun(t, p, cfg, sc, 10, false)
		trA2A := p.newHTTPEgress(t.Context(), cfg, sc, u, egressevidence.TransportForward)
		trA2A.a2a(httpA2ABody, mcp.A2AScanResult{
			Clean:  false,
			Action: config.ActionWarn,
			DLPFindings: []scanner.TextDLPMatch{
				{PatternName: "BenignMarker"},
				{PatternName: coreName},
			},
		}, cfg)
		trA2A.finishForwarded(t.Context(), true)
		trA2A.close()
		dsA2A := httpDecisions(t, runA2A, dirA2A, 1)
		if dsA2A[0].PatternClass != egressevidence.PatternCoreFloor || dsA2A[0].RuleID != egressRuleID(coreName) {
			t.Fatalf("a2a dlp paired (class=%s, rule=%s), want (core_floor, %s)", dsA2A[0].PatternClass, dsA2A[0].RuleID, egressRuleID(coreName))
		}

		// A2A URLFindings: configured DLPFinding plus core-critical URLFinding pairs core_floor with core URL scanner.
		runA2AURL, dirA2AURL := attachHTTPTestRun(t, p, cfg, sc, 10, false)
		trA2AURL := p.newHTTPEgress(t.Context(), cfg, sc, u, egressevidence.TransportForward)
		trA2AURL.a2a(httpA2ABody, mcp.A2AScanResult{
			Clean:  false,
			Action: config.ActionWarn,
			DLPFindings: []scanner.TextDLPMatch{
				{PatternName: "BenignMarker"},
			},
			URLFindings: []scanner.Result{
				{Allowed: false, Scanner: scanner.ScannerCoreDLP},
			},
		}, cfg)
		trA2AURL.finishForwarded(t.Context(), true)
		trA2AURL.close()
		dsA2AURL := httpDecisions(t, runA2AURL, dirA2AURL, 1)
		if dsA2AURL[0].PatternClass != egressevidence.PatternCoreFloor || dsA2AURL[0].RuleID != egressRuleID(scanner.ScannerCoreDLP) {
			t.Fatalf("a2a url paired (class=%s, rule=%s), want (core_floor, %s)", dsA2AURL[0].PatternClass, dsA2AURL[0].RuleID, egressRuleID(scanner.ScannerCoreDLP))
		}

		// Warn-only core-named match stays configured (matching containsCoreFloorMatch).
		runWarnCore, dirWarnCore := attachHTTPTestRun(t, p, cfg, sc, 10, false)
		trWarnCore := p.newHTTPEgress(t.Context(), cfg, sc, u, egressevidence.TransportForward)
		trWarnCore.body(BodyScanResult{
			DLPMatches: []scanner.TextDLPMatch{
				{PatternName: "BenignMarker"},
				{PatternName: coreName, Warn: true},
			},
		}, false)
		trWarnCore.finishForwarded(t.Context(), true)
		trWarnCore.close()
		dsWarnCore := httpDecisions(t, runWarnCore, dirWarnCore, 1)
		if dsWarnCore[0].PatternClass != egressevidence.PatternConfigured || dsWarnCore[0].RuleID != egressRuleID("BenignMarker") {
			t.Fatalf("warn-only core match paired (class=%s, rule=%s), want (configured, %s)", dsWarnCore[0].PatternClass, dsWarnCore[0].RuleID, egressRuleID("BenignMarker"))
		}
	})

	t.Run("redaction_credits_redaction_report_not_surviving_dlp_match", func(t *testing.T) {
		p, cfg, sc := httpEvidenceProxy(t, config.ActionWarn, true)
		cfg = cfg.Clone()
		cfg.Redaction.Enabled = true
		run, dir := attachHTTPTestRun(t, p, cfg, sc, 10, false)
		u := &url.URL{Scheme: schemeHTTPS, Host: httpTestHost, Path: "/upload"}
		tr := p.newHTTPEgress(t.Context(), cfg, sc, u, egressevidence.TransportForward)
		tr.body(BodyScanResult{
			DLPMatches: []scanner.TextDLPMatch{{PatternName: "BenignMarker"}},
			RedactionReport: &redact.Report{
				Applied:         true,
				TotalRedactions: 1,
				ByClass:         map[redact.Class]int{redact.ClassIPv4: 1},
			},
		}, false)
		tr.finishForwarded(t.Context(), true)
		tr.close()
		ds := httpDecisions(t, run, dir, 2)
		if ds[0].FindingDisposition != egressevidence.FindingRedact || ds[0].RuleID != egressRuleID("redaction.ipv4") {
			t.Fatalf("redact decision = (disp=%s rule=%s), want (redact, %s)", ds[0].FindingDisposition, ds[0].RuleID, egressRuleID("redaction.ipv4"))
		}
		if ds[1].FindingDisposition != egressevidence.FindingObserve || ds[1].RuleID != egressRuleID("BenignMarker") {
			t.Fatalf("residual observe decision = (disp=%s rule=%s), want (observe, %s)", ds[1].FindingDisposition, ds[1].RuleID, egressRuleID("BenignMarker"))
		}

		// RedactedDLPOnly preserves the single FindingRedact decision with its DLP rule.
		runOnly, dirOnly := attachHTTPTestRun(t, p, cfg, sc, 10, false)
		trOnly := p.newHTTPEgress(t.Context(), cfg, sc, u, egressevidence.TransportForward)
		trOnly.body(BodyScanResult{
			DLPMatches:      []scanner.TextDLPMatch{{PatternName: "BenignMarker"}},
			RedactedDLPOnly: true,
			RedactionReport: &redact.Report{Applied: true, TotalRedactions: 1},
		}, false)
		trOnly.finishForwarded(t.Context(), true)
		trOnly.close()
		dsOnly := httpDecisions(t, runOnly, dirOnly, 1)
		if dsOnly[0].FindingDisposition != egressevidence.FindingRedact || dsOnly[0].RuleID != egressRuleID("BenignMarker") {
			t.Fatalf("redacted-only decision = (disp=%s rule=%s), want (redact, %s)", dsOnly[0].FindingDisposition, dsOnly[0].RuleID, egressRuleID("BenignMarker"))
		}
	})
}

func TestHTTPProxyEgressProfileTunnelStaleServerPolicy(t *testing.T) {
	p, cfg, sc := httpEvidenceProxy(t, config.ActionWarn, true)
	run, _ := attachHTTPTestRun(t, p, cfg, sc, 10, false)
	prior := cfg.Clone()
	prior.RequestBodyScanning.Action = config.ActionBlock
	// The profile can still match the new server hash. The CONNECT
	// snapshot must win over both the profile and the live configuration.
	tunnel := context.WithValue(t.Context(), httpEgressPolicyKey{}, httpEgressPolicy{hash: prior.CanonicalPolicyHash()})
	ctx := context.WithValue(t.Context(), ctxKeyInterceptTunnel, tunnel)
	tr := p.newHTTPEgress(ctx, cfg, sc, &url.URL{Scheme: schemeHTTPS, Host: httpTestHost}, egressevidence.TransportIntercept)
	defer tr.close()
	if tr == nil || !tr.failed || !tr.policyStale || run.Interrupted() {
		t.Fatal("stale tunnel must be refused without interrupting the current run")
	}
}

// A named profile scans with its own patterns while its records land in the
// server-policy run, so a permit for a profile-only audience pattern must be
// signable. A permit no configured policy declares stays refused.
func TestAuthorizeHTTPProxyEgressDecisionProfileAudiencePermit(t *testing.T) {
	pat := audienceReceiptTestPattern(httpTestHost)
	pat.Name = "ProfileOnlyAudience"
	newAccept := func(withProfile bool) func(egressevidence.Decision) bool {
		cfg := config.Defaults()
		cfg.DLP.ScanEnv = false
		cfg.RequestBodyScanning.Enabled = true
		cfg.RequestBodyScanning.ScanHeaders = true
		if withProfile {
			cfg.Agents = map[string]config.AgentProfile{"client": {DLP: &config.AgentDLP{Patterns: []config.DLPPattern{pat}}}}
		}
		sc := scanner.MustNew(cfg)
		t.Cleanup(sc.Close)
		reg, err := HTTPProxyEgressRegistry()
		if err != nil {
			t.Fatal(err)
		}
		return AuthorizeHTTPProxyEgressDecision(reg, cfg, sc)
	}
	site := httpHeaders.site(egressevidence.TransportForward)
	d := httpTestDecision(site)
	d.FindingDisposition = egressevidence.FindingAuthorize
	d.PlannedByteForm = egressevidence.ByteFormOriginal
	d.Authorization = egressevidence.Authorization{Kind: egressevidence.AuthorizationPermit, Origin: egressevidence.PolicyOriginOperator, Ref: egressRuleID("audience." + pat.Name)}
	if !newAccept(true)(d) {
		t.Fatal("profile-declared audience permit refused")
	}
	if newAccept(false)(d) {
		t.Fatal("audience permit accepted with no configured pattern declaring it")
	}
	d.Authorization.Origin = egressevidence.PolicyOriginBuiltin
	if newAccept(true)(d) {
		t.Fatal("profile operator permit accepted with builtin provenance")
	}
}

// A named-profile request is classified by its own scanner, but its record
// lands in the server-policy run. A destination either policy treats as
// sensitive must be withheld so production and signing agree.
func TestHTTPProxyEgressProfileDestinationUsesServerClassification(t *testing.T) {
	p, cfg, profileSc := httpEvidenceProxy(t, config.ActionWarn, false)
	attachHTTPTestRun(t, p, cfg, profileSc, 10, false)
	serverCfg := cfg.Clone()
	serverCfg.DLP.Patterns = append(serverCfg.DLP.Patterns, config.DLPPattern{Name: "HostMarker", Regex: `vendor`, Severity: config.SeverityMedium})
	serverSc := scanner.MustNew(serverCfg)
	t.Cleanup(serverSc.Close)
	u := &url.URL{Scheme: schemeHTTPS, Host: httpTestHost}
	site := httpHeaders.site(egressevidence.TransportForward)
	build := func(ctx context.Context) egressevidence.Decision {
		t.Helper()
		tr := p.newHTTPEgress(ctx, cfg, profileSc, u, egressevidence.TransportForward)
		if tr == nil || tr.failed {
			t.Fatal("tracker unavailable")
		}
		defer tr.close()
		d, ok := tr.buildDecision(site.ID, egressevidence.PatternConfigured, "dlp.test", egressevidence.FindingBlock, egressevidence.ByteFormNone, egressevidence.Authorization{Kind: egressevidence.AuthorizationNone})
		if !ok {
			t.Fatal("decision not built")
		}
		return d
	}
	if d := build(t.Context()); d.DestinationRef != httpTestHost || d.DestinationRedaction != nil {
		t.Fatalf("server request destination = %q/%v, want clear host", d.DestinationRef, d.DestinationRedaction)
	}
	// The pinned server scanner is the live one until a reload replaces it.
	live := p.scannerPtr.Load()
	p.scannerPtr.Store(serverSc)
	t.Cleanup(func() { p.scannerPtr.Store(live) })
	ctx := context.WithValue(t.Context(), httpEgressPolicyKey{}, httpEgressPolicy{hash: cfg.CanonicalPolicyHash(), scanner: serverSc})
	if d := build(ctx); d.DestinationRef != "" || d.DestinationRedaction == nil {
		t.Fatalf("profile request destination = %q/%v, want withheld by server classification", d.DestinationRef, d.DestinationRedaction)
	}
	// A replaced server scanner means a reload published a newer policy, even
	// when the global hash is unchanged (a profile-only edit).
	replaced := scanner.MustNew(serverCfg)
	t.Cleanup(replaced.Close)
	stale := context.WithValue(t.Context(), httpEgressPolicyKey{}, httpEgressPolicy{hash: cfg.CanonicalPolicyHash(), scanner: replaced})
	tr := p.newHTTPEgress(stale, cfg, profileSc, u, egressevidence.TransportForward)
	if tr == nil || tr.failed || tr.mismatchRun == nil || tr.run != nil {
		t.Fatal("best-effort stale profile request must defer interrupting the run instead of signing into it")
	}
	tr.close()
}

// Required mode refuses a profile request whose server scanner was replaced,
// releases its run pin, and leaves the healthy run uninterrupted.
func TestHTTPProxyEgressProfileReplacedScannerRefusesRequired(t *testing.T) {
	p, cfg, profileSc := httpEvidenceProxy(t, config.ActionWarn, true)
	run, _ := attachHTTPTestRun(t, p, cfg, profileSc, 10, false)
	replaced := scanner.MustNew(cfg)
	t.Cleanup(replaced.Close)
	stale := context.WithValue(t.Context(), httpEgressPolicyKey{}, httpEgressPolicy{hash: cfg.CanonicalPolicyHash(), scanner: replaced})
	tr := p.newHTTPEgress(stale, cfg, profileSc, &url.URL{Scheme: schemeHTTPS, Host: httpTestHost}, egressevidence.TransportForward)
	if tr == nil || !tr.failed || !tr.policyStale {
		t.Fatal("required stale profile request was not refused as stale")
	}
	w := httptest.NewRecorder()
	if !tr.refuse(w, audit.NewNop(), audit.NewRequestLogContext("req"), "req-test") || w.Header().Get("Connection") != "close" {
		t.Fatal("stale refusal did not ask the client to reconnect")
	}
	tr.close()
	if run.Interrupted() {
		t.Fatal("stale profile refusal interrupted the healthy run")
	}
	retire, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if !run.BeginRetire(retire) {
		t.Fatal("stale refusal kept its run pin")
	}
}

// A proxy-only header record settles its outcome immediately. If that outcome
// can't be written, a required request must be refused before it leaves.
func TestHTTPProxyEgressProxyOnlyHeaderOutcomeFailureRefusesRequired(t *testing.T) {
	p, cfg, sc := httpEvidenceProxy(t, config.ActionWarn, true)
	// Admit the intent, then refuse to sign its outcome.
	attachHTTPTestRunWithAuthorize(t, p, cfg, sc, 10, func(d egressevidence.Decision) bool { return d.Phase != egressevidence.PhaseOutcome })
	tr := p.newHTTPEgress(t.Context(), cfg, sc, &url.URL{Scheme: schemeHTTPS, Host: httpTestHost}, egressevidence.TransportFetch)
	if tr == nil || tr.failed {
		t.Fatal("tracker unavailable")
	}
	defer tr.close()
	tr.record(httpHeaders, egressevidence.PatternConfigured, "dlp.test", egressevidence.FindingObserve, egressevidence.ByteFormOriginal, egressevidence.Authorization{Kind: egressevidence.AuthorizationNone})
	if !tr.failed {
		t.Fatal("required tracker forwarded after its outcome record failed to write")
	}
}

// An intercepted CONNECT opens no upstream connection at the tunnel, so its
// pending decision closes as unreleased; a passthrough tunnel settles when the
// relay starts. Neither depends on the client acknowledgment.
func TestHTTPProxyEgressConnectSettlesAtUpstreamBoundary(t *testing.T) {
	for _, tc := range []struct {
		name string
		want egressevidence.Release
	}{{"intercept", egressevidence.ReleaseNone}, {"passthrough", egressevidence.ReleaseComplete}} {
		t.Run(tc.name, func(t *testing.T) {
			p, cfg, sc := httpEvidenceProxy(t, config.ActionWarn, false)
			run, dir := attachHTTPTestRun(t, p, cfg, sc, 10, false)
			tr := p.newHTTPEgress(t.Context(), cfg, sc, &url.URL{Scheme: schemeHTTPS, Host: httpTestHost}, egressevidence.TransportConnect)
			if tr == nil || tr.failed {
				t.Fatal("tracker unavailable")
			}
			tr.record(httpTarget, egressevidence.PatternConfigured, "dlp.test", egressevidence.FindingObserve, egressevidence.ByteFormOriginal, egressevidence.Authorization{Kind: egressevidence.AuthorizationNone})
			if tc.name == "intercept" {
				tr.settleUnreleasedTunnel()
			} else {
				tr.finishForwarded(t.Context(), true)
				tr.close()
			}
			if run.Interrupted() {
				t.Fatal("clean tunnel settlement interrupted the run")
			}
			if d := httpDecisions(t, run, dir, 1)[0]; d.Outcome.Release != tc.want {
				t.Fatalf("outcome release = %s, want %s", d.Outcome.Release, tc.want)
			}
		})
	}
}

// End to end: an intercepted CONNECT with a warn-only finding on its target
// signs the tunnel decision as unreleased; the inner request signs its own
// upstream release.
func TestHTTPProxyEgressInterceptedConnectDoesNotClaimTunnelRelease(t *testing.T) {
	e := newDelegationEnv(t, func(c *config.Config) {
		c.ForwardProxy.Enabled = true
		c.APIAllowlist = nil
		c.DNS.HostOverrides = map[string][]string{delegationSourceHost: {"127.0.0.1"}}
		c.FetchProxy.Monitoring.IssuedRedirectDelegations = nil
		c.DLP.Patterns = append(c.DLP.Patterns, config.DLPPattern{Name: "WarnHost", Regex: `vendor`, Severity: config.SeverityLow, Action: config.ActionWarn})
	})
	e.status.Store(http.StatusOK)
	const wantBody = "intercepted response"
	e.sourcePayload.Store(&struct{ contentType, body string }{"text/plain", wantBody})
	e.p.certCachePtr.Store(e.cache)
	e.p.tlsTransport = e.rt.(*http.Transport)
	run, dir := attachHTTPTestRun(t, e.p, e.cfg, e.sc, 10, false)
	srv := httptest.NewServer(e.p.buildHandler(http.NewServeMux()))
	defer srv.Close()
	started := time.Now()
	defer func() {
		if t.Failed() {
			t.Logf("exchange elapsed=%s upstream hits=%d interrupted=%t", time.Since(started), e.sourceHit.Load(), run.Interrupted())
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), testwait.Deadline(10*time.Second))
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer func() { _ = conn.Close() }()
	deadline, ok := ctx.Deadline()
	if !ok {
		t.Fatal("missing CONNECT deadline")
	}
	if err := conn.SetDeadline(deadline); err != nil {
		t.Fatalf("set CONNECT deadline: %v", err)
	}
	target := delegationSourceHost + ":443"
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status %d", resp.StatusCode)
	}
	tunnel := tls.Client(readerConn{Reader: reader, Conn: conn}, &tls.Config{RootCAs: e.pool, ServerName: delegationSourceHost, MinVersion: tls.VersionTLS12})
	if err := tunnel.HandshakeContext(ctx); err != nil {
		t.Fatalf("TLS handshake: %v", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, delegationSourceURL(), nil)
	if err != nil {
		t.Fatalf("create inner GET: %v", err)
	}
	req.Close = true
	if err := req.Write(tunnel); err != nil {
		t.Fatalf("write inner GET: %v", err)
	}
	inner, err := http.ReadResponse(bufio.NewReader(tunnel), req)
	if err != nil {
		t.Fatalf("read inner headers: %v", err)
	}
	body, readErr := io.ReadAll(inner.Body)
	_ = inner.Body.Close()
	_ = tunnel.Close()
	if readErr != nil {
		t.Fatalf("read inner body: %v", readErr)
	}
	if inner.StatusCode != http.StatusOK {
		t.Fatalf("inner GET status %d", inner.StatusCode)
	}
	if string(body) != wantBody {
		t.Fatalf("inner GET body = %q, want %q", body, wantBody)
	}
	retire, stop := context.WithTimeout(t.Context(), testwait.Deadline(5*time.Second))
	defer stop()
	if !run.BeginRetire(retire) {
		t.Fatal("tunnel retained the writer")
	}
	var sawConnect, sawInner bool
	for _, d := range httpDecisions(t, run, dir, 2) {
		switch d.Transport {
		case egressevidence.TransportConnect:
			sawConnect = true
			if d.Outcome.Release != egressevidence.ReleaseNone {
				t.Fatalf("intercepted CONNECT claimed tunnel release %s", d.Outcome.Release)
			}
		case egressevidence.TransportIntercept:
			sawInner = true
			if d.Outcome.Release != egressevidence.ReleaseComplete {
				t.Fatalf("inner request release = %s, want complete", d.Outcome.Release)
			}
		}
	}
	if !sawConnect || !sawInner {
		t.Fatalf("decisions connect=%v inner=%v", sawConnect, sawInner)
	}
}

// A reload that leaves the server policy and every agent profile unchanged
// replaces the scanner instance but not the classification, so an existing
// profile tunnel keeps recording under the live scanner. A profile change
// still makes it stale.
func TestHTTPProxyEgressProfileSurvivesUnchangedReload(t *testing.T) {
	p, cfg, profileSc := httpEvidenceProxy(t, config.ActionWarn, true)
	run, _ := attachHTTPTestRun(t, p, cfg, profileSc, 10, false)
	captured := scanner.MustNew(cfg)
	captured.Close() // retired by the reload that replaced it
	u := &url.URL{Scheme: schemeHTTPS, Host: httpTestHost}
	policy := httpEgressPolicy{hash: cfg.CanonicalPolicyHash(), scanner: captured, cfg: cfg.Clone()}
	tr := p.newHTTPEgress(context.WithValue(t.Context(), httpEgressPolicyKey{}, policy), cfg, profileSc, u, egressevidence.TransportForward)
	if tr == nil || tr.failed || tr.policySc != p.scannerPtr.Load() {
		t.Fatal("unchanged reload made the profile tunnel stale")
	}
	tr.close()
	changed := cfg.Clone()
	changed.Agents = map[string]config.AgentProfile{"client": {Mode: config.ModeStrict}}
	policy.cfg = changed
	tr = p.newHTTPEgress(context.WithValue(t.Context(), httpEgressPolicyKey{}, policy), cfg, profileSc, u, egressevidence.TransportForward)
	if tr == nil || !tr.failed || !tr.policyStale {
		t.Fatal("profile change did not make the tunnel stale")
	}
	tr.close()
	if run.Interrupted() {
		t.Fatal("stale refusal interrupted the healthy run")
	}
}

// End to end: a passthrough CONNECT decision is released only once the relay
// sends client bytes upstream. A tunnel refused before relaying (here by
// sni_require_tls on a non-TLS payload) records no release.
func TestHTTPProxyEgressPassthroughConnectSettlesAtRelay(t *testing.T) {
	const payload = "plain payload, not a TLS ClientHello\n"
	for _, tc := range []struct {
		name       string
		requireTLS bool
		send       bool
		want       egressevidence.Release
	}{
		{"refused_before_relay", true, true, egressevidence.ReleaseNone},
		{"closed_without_payload", false, false, egressevidence.ReleaseNone},
		{"relayed", false, true, egressevidence.ReleaseComplete},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = upstream.Close() }()
			received := make(chan string, 1)
			go func() {
				c, err := upstream.Accept()
				if err != nil {
					received <- ""
					return
				}
				defer func() { _ = c.Close() }()
				_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
				b := make([]byte, len(payload))
				n, _ := io.ReadFull(c, b)
				received <- string(b[:n])
			}()
			p, cfg, sc := httpEvidenceProxyWith(t, config.ActionWarn, false, func(c *config.Config) {
				c.DNS.HostOverrides = map[string][]string{httpTestHost: {"127.0.0.1"}}
				c.DLP.Patterns = append(c.DLP.Patterns, config.DLPPattern{Name: "WarnHost", Regex: `vendor`, Severity: config.SeverityLow, Action: config.ActionWarn})
				verify := tc.requireTLS
				c.ForwardProxy.IdleTimeoutSeconds = 1
				c.ForwardProxy.SNIVerification = &verify
				c.ForwardProxy.SNIRequireTLS = &verify
			})
			run, dir := attachHTTPTestRun(t, p, cfg, sc, 10, false)
			srv := httptest.NewServer(http.HandlerFunc(p.handleConnect))
			defer srv.Close()
			conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", srv.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			_, port, _ := net.SplitHostPort(upstream.Addr().String())
			target := net.JoinHostPort(httpTestHost, port)
			if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("CONNECT status %d", resp.StatusCode)
			}
			if tc.send {
				if _, err := io.WriteString(conn, payload); err != nil {
					t.Fatalf("client write: %v", err)
				}
			}
			_ = conn.Close()
			select {
			case got := <-received:
				if (got == payload) != (tc.want == egressevidence.ReleaseComplete) {
					t.Fatalf("upstream received %q for %s", got, tc.name)
				}
			case <-time.After(testwait.Deadline(10 * time.Second)):
				t.Fatal("upstream never finished")
			}
			retire, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			if !run.BeginRetire(retire) {
				t.Fatal("tunnel retained the writer")
			}
			var found bool
			for _, d := range httpDecisions(t, run, dir, 1) {
				if d.Transport == egressevidence.TransportConnect && d.Location == egressevidence.LocationURL {
					found = true
					if d.Outcome.Release != tc.want {
						t.Fatalf("passthrough CONNECT release = %s, want %s", d.Outcome.Release, tc.want)
					}
				}
			}
			if !found {
				t.Fatal("no CONNECT target decision recorded")
			}
		})
	}
}

// A best-effort request admitted against one run can reach upstream after a
// reload publishes the next one. The unrecorded forward must mark the run
// that is live at that moment, not only the run it captured.
func TestHTTPProxyEgressUnrecordedForwardMarksLiveRun(t *testing.T) {
	p, cfg, profileSc := httpEvidenceProxy(t, config.ActionWarn, false)
	captured, _ := attachHTTPTestRun(t, p, cfg, profileSc, 10, false)
	replaced := scanner.MustNew(cfg)
	t.Cleanup(replaced.Close)
	stale := context.WithValue(t.Context(), httpEgressPolicyKey{}, httpEgressPolicy{hash: cfg.CanonicalPolicyHash(), scanner: replaced})
	tr := p.newHTTPEgress(stale, cfg, profileSc, &url.URL{Scheme: schemeHTTPS, Host: httpTestHost}, egressevidence.TransportForward)
	if tr == nil || tr.mismatchRun != captured {
		t.Fatal("stale best-effort request did not capture its run")
	}
	// Publish the successor through the same pointer a reload swaps.
	successor, _ := attachHTTPTestRun(t, &Proxy{}, cfg, profileSc, 10, false)
	p.httpEgressRun.Store(successor)
	if captured.Interrupted() || successor.Interrupted() {
		t.Fatal("runs interrupted before the request forwarded")
	}
	tr.finishForwarded(t.Context(), true)
	tr.close()
	if !captured.Interrupted() || !successor.Interrupted() {
		t.Fatalf("unrecorded forward marked captured=%v live=%v, want both", captured.Interrupted(), successor.Interrupted())
	}
}

// A passthrough tracker with no pending decision is released at the 200, so
// an incomplete check must be recorded on its run before the pin goes.
func TestHTTPProxyEgressIdleTunnelRecordsIncompleteBeforeRelease(t *testing.T) {
	p, cfg, sc := httpEvidenceProxy(t, config.ActionWarn, false)
	run, _ := attachHTTPTestRun(t, p, cfg, sc, 10, false)
	tr := p.newHTTPEgress(t.Context(), cfg, sc, &url.URL{Scheme: schemeHTTPS, Host: httpTestHost}, egressevidence.TransportConnect)
	if tr == nil || tr.failed || tr.hasPending() {
		t.Fatal("tracker unavailable")
	}
	tr.checkURL(metrics.EgressUnverified)
	tr.closeIdleTunnel()
	if !run.Interrupted() {
		t.Fatal("incomplete tunnel check was not recorded before the run pin was released")
	}
	retire, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if !run.BeginRetire(retire) {
		t.Fatal("idle tunnel kept its run pin")
	}
}

// The connection callback marks the run live when the unrecorded request was
// sent. A reload that lands before the response returns must not mark the
// successor a second time.
func TestHTTPProxyEgressUnrecordedForwardMarksOnce(t *testing.T) {
	p, cfg, profileSc := httpEvidenceProxy(t, config.ActionWarn, false)
	captured, _ := attachHTTPTestRun(t, p, cfg, profileSc, 10, false)
	replaced := scanner.MustNew(cfg)
	t.Cleanup(replaced.Close)
	stale := context.WithValue(t.Context(), httpEgressPolicyKey{}, httpEgressPolicy{hash: cfg.CanonicalPolicyHash(), scanner: replaced})
	tr := p.newHTTPEgress(stale, cfg, profileSc, &url.URL{Scheme: schemeHTTPS, Host: httpTestHost}, egressevidence.TransportForward)
	if tr == nil || tr.mismatchRun != captured {
		t.Fatal("stale best-effort request did not capture its run")
	}
	defer tr.close()
	later, _ := attachHTTPTestRun(t, &Proxy{}, cfg, profileSc, 10, false)
	base := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if trace := httptrace.ContextClientTrace(r.Context()); trace != nil && trace.GotConn != nil {
			trace.GotConn(httptrace.GotConnInfo{})
		}
		// A reload publishes the next run while the response is in flight.
		p.httpEgressRun.Store(later)
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: r}, nil
	})
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+httpTestHost+"/", nil)
	resp, err := httpEgressTransport{base: base, tracker: tr}.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if !captured.Interrupted() {
		t.Fatal("captured run not marked")
	}
	if later.Interrupted() {
		t.Fatal("a run published after the send was marked by the delayed response")
	}
}

// A passthrough CONNECT whose best-effort request had no usable run marks the
// runs its bytes cross on the first upstream write. A tunnel that sends
// nothing leaves them unmarked.
func TestHTTPProxyEgressMismatchTunnelMarksOnFirstWrite(t *testing.T) {
	for _, send := range []bool{true, false} {
		t.Run(fmt.Sprintf("send=%v", send), func(t *testing.T) {
			p, cfg, profileSc := httpEvidenceProxy(t, config.ActionWarn, false)
			captured, _ := attachHTTPTestRun(t, p, cfg, profileSc, 10, false)
			replaced := scanner.MustNew(cfg)
			t.Cleanup(replaced.Close)
			stale := context.WithValue(t.Context(), httpEgressPolicyKey{}, httpEgressPolicy{hash: cfg.CanonicalPolicyHash(), scanner: replaced})
			tr := p.newHTTPEgress(stale, cfg, profileSc, &url.URL{Scheme: schemeHTTPS, Host: httpTestHost}, egressevidence.TransportConnect)
			if tr == nil || tr.mismatchRun != captured || tr.hasPending() {
				t.Fatal("stale best-effort CONNECT did not capture its run without a pending decision")
			}
			defer tr.close()
			if !tr.awaitsRelease() {
				t.Fatal("mismatch-only tunnel would skip release observation")
			}
			client, upstream := net.Pipe()
			defer func() { _ = client.Close() }()
			defer func() { _ = upstream.Close() }()
			observed := tr.observeTunnelRelease(t.Context(), client)
			if send {
				go func() { _, _ = io.Copy(io.Discard, upstream) }()
				if _, err := observed.Write([]byte("x")); err != nil {
					t.Fatal(err)
				}
			}
			if captured.Interrupted() != send {
				t.Fatalf("captured run interrupted=%v after send=%v", captured.Interrupted(), send)
			}
		})
	}
}

// The release observer must keep the relay's half-close path: a client EOF
// reaches the upstream as a FIN instead of waiting for the idle timeout.
func TestHTTPProxyEgressReleaseObserverForwardsCloseWrite(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accepted <- c
	}()
	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	peer := <-accepted
	if peer == nil {
		t.Fatal("accept failed")
	}
	defer func() { _ = peer.Close() }()
	var wrapped net.Conn = &upstreamWriteObserver{Conn: conn, onFirst: func() {}}
	cw, ok := wrapped.(closeWriter)
	if !ok {
		t.Fatal("release observer hides CloseWrite from the relay")
	}
	if err := cw.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = peer.SetReadDeadline(time.Now().Add(testwait.Deadline(5 * time.Second)))
	if n, err := peer.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("upstream read after half-close = %d, %v; want EOF", n, err)
	}
}

// A transport retry acquires a second connection. When a reload published a
// new run between attempts, the retry marks that run too.
func TestHTTPProxyEgressUnrecordedForwardMarksEachAttempt(t *testing.T) {
	p, cfg, profileSc := httpEvidenceProxy(t, config.ActionWarn, false)
	captured, _ := attachHTTPTestRun(t, p, cfg, profileSc, 10, false)
	replaced := scanner.MustNew(cfg)
	t.Cleanup(replaced.Close)
	stale := context.WithValue(t.Context(), httpEgressPolicyKey{}, httpEgressPolicy{hash: cfg.CanonicalPolicyHash(), scanner: replaced})
	tr := p.newHTTPEgress(stale, cfg, profileSc, &url.URL{Scheme: schemeHTTPS, Host: httpTestHost}, egressevidence.TransportForward)
	if tr == nil || tr.mismatchRun != captured {
		t.Fatal("stale best-effort request did not capture its run")
	}
	defer tr.close()
	retried, _ := attachHTTPTestRun(t, &Proxy{}, cfg, profileSc, 10, false)
	base := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		trace := httptrace.ContextClientTrace(r.Context())
		if trace == nil || trace.GotConn == nil {
			t.Fatal("no connection trace")
		}
		trace.GotConn(httptrace.GotConnInfo{Reused: true})
		// The reused connection failed before writing; a reload lands, and
		// the transport retries on a fresh connection.
		p.httpEgressRun.Store(retried)
		trace.GotConn(httptrace.GotConnInfo{})
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: r}, nil
	})
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+httpTestHost+"/", nil)
	resp, err := httpEgressTransport{base: base, tracker: tr}.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if !captured.Interrupted() || !retried.Interrupted() {
		t.Fatalf("captured interrupted=%v, retry run interrupted=%v; want both", captured.Interrupted(), retried.Interrupted())
	}
}

// A reload can publish a run after the connection is acquired but before the
// request is written. The run live when the write finishes is marked too.
func TestHTTPProxyEgressUnrecordedForwardMarksRunLiveAtWrite(t *testing.T) {
	p, cfg, profileSc := httpEvidenceProxy(t, config.ActionWarn, false)
	captured, _ := attachHTTPTestRun(t, p, cfg, profileSc, 10, false)
	replaced := scanner.MustNew(cfg)
	t.Cleanup(replaced.Close)
	stale := context.WithValue(t.Context(), httpEgressPolicyKey{}, httpEgressPolicy{hash: cfg.CanonicalPolicyHash(), scanner: replaced})
	tr := p.newHTTPEgress(stale, cfg, profileSc, &url.URL{Scheme: schemeHTTPS, Host: httpTestHost}, egressevidence.TransportForward)
	if tr == nil || tr.mismatchRun != captured {
		t.Fatal("stale best-effort request did not capture its run")
	}
	defer tr.close()
	duringSend, _ := attachHTTPTestRun(t, &Proxy{}, cfg, profileSc, 10, false)
	base := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		trace := httptrace.ContextClientTrace(r.Context())
		if trace == nil || trace.GotConn == nil || trace.WroteRequest == nil {
			t.Fatal("no connection and write trace")
		}
		trace.GotConn(httptrace.GotConnInfo{})
		p.httpEgressRun.Store(duringSend)
		trace.WroteRequest(httptrace.WroteRequestInfo{})
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: r}, nil
	})
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+httpTestHost+"/", nil)
	resp, err := httpEgressTransport{base: base, tracker: tr}.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if !captured.Interrupted() || !duringSend.Interrupted() {
		t.Fatalf("captured interrupted=%v, run published during the send interrupted=%v; want both", captured.Interrupted(), duringSend.Interrupted())
	}
}

// A refused capacity handoff returns no successor. The best-effort request
// then forwards without a ticket and must still mark the run live at send.
func TestHTTPProxyEgressRefusedRotationKeepsLossMarker(t *testing.T) {
	p, cfg, sc := httpEvidenceProxy(t, config.ActionWarn, false)
	run, _ := attachHTTPTestRun(t, p, cfg, sc, 1, false)
	p.SetHTTPEgressEvidenceRotate(func(*egresswriter.Run) (*egresswriter.Run, func(), error) {
		return nil, nil, egresswriter.ErrWriterUnavailable
	})
	tr := p.newHTTPEgress(t.Context(), cfg, sc, &url.URL{Host: httpTestHost, Scheme: schemeHTTPS}, egressevidence.TransportForward)
	defer tr.close()
	tr.urlResult(httpTarget, scanner.Result{Scanner: scanner.ScannerDLP}, true)
	tr.matches(httpHeaders, []scanner.TextDLPMatch{{PatternName: "warn"}}, false, egressevidence.ByteFormOriginal)
	if tr.failed || !run.Interrupted() || tr.mismatchRun != run {
		t.Fatalf("refused rotation state = (failed=%t oldInterrupted=%t marker=%v)", tr.failed, run.Interrupted(), tr.mismatchRun != nil)
	}
	successor, _ := attachHTTPTestRun(t, &Proxy{}, cfg, sc, 10, false)
	p.httpEgressRun.Store(successor)
	base := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if trace := httptrace.ContextClientTrace(r.Context()); trace != nil && trace.GotConn != nil {
			trace.GotConn(httptrace.GotConnInfo{})
		}
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: r}, nil
	})
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+httpTestHost+"/", nil)
	resp, err := httpEgressTransport{base: base, tracker: tr}.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if !successor.Interrupted() {
		t.Fatal("unrecorded send after a refused handoff left the live run clean")
	}
}

// A best-effort decision can lose its record on the admitted run with no
// rotation or policy mismatch. The request still forwards, so the send must
// mark the run live then.
func TestHTTPProxyEgressLostRecordMarksLiveRunAtSend(t *testing.T) {
	p, cfg, sc := httpEvidenceProxy(t, config.ActionWarn, false)
	run, _ := attachHTTPTestRun(t, p, cfg, sc, 1, false)
	tr := p.newHTTPEgress(t.Context(), cfg, sc, &url.URL{Host: httpTestHost, Scheme: schemeHTTPS}, egressevidence.TransportForward)
	defer tr.close()
	tr.urlResult(httpTarget, scanner.Result{Scanner: scanner.ScannerDLP}, true)
	tr.matches(httpHeaders, []scanner.TextDLPMatch{{PatternName: "warn"}}, false, egressevidence.ByteFormOriginal)
	if tr.failed || !run.Interrupted() || tr.mismatchRun != run {
		t.Fatalf("lost record state = (failed=%t runInterrupted=%t marker=%v)", tr.failed, run.Interrupted(), tr.mismatchRun != nil)
	}
	successor, _ := attachHTTPTestRun(t, &Proxy{}, cfg, sc, 10, false)
	p.httpEgressRun.Store(successor)
	base := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if trace := httptrace.ContextClientTrace(r.Context()); trace != nil && trace.GotConn != nil {
			trace.GotConn(httptrace.GotConnInfo{})
		}
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: r}, nil
	})
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+httpTestHost+"/", nil)
	resp, err := httpEgressTransport{base: base, tracker: tr}.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if !successor.Interrupted() {
		t.Fatal("send after a lost record left the live run clean")
	}
}
