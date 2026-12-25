// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/contract/egresswriter"
	"github.com/luckyPipewrench/pipelock/internal/destination"
	ev "github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/egressobserve"
	"github.com/luckyPipewrench/pipelock/internal/mcp"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/redact"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

type httpEgressSite struct {
	location ev.Location
	view     ev.View
	mode     string
}

var (
	httpTarget          = httpEgressSite{ev.LocationURL, ev.ViewOriginal, "target"}
	httpHeaders         = httpEgressSite{ev.LocationHeader, ev.ViewOriginal, "headers"}
	httpSession         = httpEgressSite{ev.LocationEnvelope, ev.ViewReassembled, "session"}
	httpRedirectURL     = httpEgressSite{ev.LocationURL, ev.ViewOriginal, "redirect"}
	httpRedirectHeaders = httpEgressSite{ev.LocationHeader, ev.ViewOriginal, "redirect"}
	httpA2AHeaders      = httpEgressSite{ev.LocationHeader, ev.ViewOriginal, "a2a"}
	httpA2ABody         = httpEgressSite{ev.LocationBody, ev.ViewOriginal, "a2a"}
	httpBodyOriginal    = httpEgressSite{ev.LocationBody, ev.ViewOriginal, "content"}
	httpBodyNormalized  = httpEgressSite{ev.LocationBody, ev.ViewNormalized, "content"}
	httpBodyTransformed = httpEgressSite{ev.LocationBody, ev.ViewPostTransform, "content"}
	httpIssuer          = httpEgressSite{ev.LocationHeader, ev.ViewAuthorization, "issuer"}
)

const (
	issuerCookieRef   = "issuer.cookie"
	sigV4ExemptionRef = "exemption.sigv4_route"

	// HTTPProxyEgressScope labels operator reports emitted by the fetch,
	// forward, CONNECT, and TLS-intercept wiring.
	HTTPProxyEgressScope = "http_proxy"
)

var httpProxyEgressRegistryOnce = sync.OnceValues(HTTPProxyEgressRegistry)

// HTTPProxyEgressSiteEnabled reports whether cfg turns on the scanning stage
// behind siteID. Coverage for a site whose stage is off must be recorded as
// collection-disabled, never complete, so each case mirrors the gate in front
// of the matching recording call.
func HTTPProxyEgressSiteEnabled(cfg *config.Config, siteID ev.SiteID) bool {
	if cfg == nil {
		return false
	}
	if reg, err := httpProxyEgressRegistryOnce(); err != nil {
		return false
	} else if _, ok := reg.Lookup(siteID); !ok {
		return false
	}
	headers := cfg.RequestBodyScanning.Enabled && cfg.RequestBodyScanning.ScanHeaders
	session := cfg.CrossRequestDetection.Enabled && cfg.CrossRequestDetection.FragmentReassembly.Enabled
	for _, tr := range []ev.Transport{ev.TransportFetch, ev.TransportConnect, ev.TransportForward, ev.TransportIntercept} {
		var transportOn bool
		switch tr {
		case ev.TransportFetch:
			transportOn = true
		case ev.TransportConnect, ev.TransportForward:
			transportOn = cfg.ForwardProxy.Enabled
		case ev.TransportIntercept:
			transportOn = cfg.ForwardProxy.Enabled && cfg.TLSInterception.Enabled
		}
		gates := []struct {
			kind httpEgressSite
			on   bool
		}{
			{httpTarget, true},
			{httpHeaders, headers},
			{httpSession, session},
			{httpRedirectURL, true},
			{httpRedirectHeaders, headers},
			{httpA2AHeaders, cfg.A2AScanning.Enabled},
			{httpA2ABody, cfg.A2AScanning.Enabled},
			{httpBodyOriginal, cfg.RequestBodyScanning.Enabled},
			{httpBodyNormalized, cfg.RequestBodyScanning.Enabled},
			{httpBodyTransformed, cfg.RequestBodyScanning.Enabled},
			{httpIssuer, issuerCookieEnabled(cfg)},
		}
		for _, g := range gates {
			if g.kind.site(tr).ID == siteID {
				return transportOn && g.on
			}
		}
	}
	return false
}

func (s httpEgressSite) site(tr ev.Transport) ev.Site {
	boundary := ev.BoundaryUpstreamRequest
	if tr == ev.TransportConnect {
		boundary = ev.BoundaryTunnel
	}
	id := strings.Join([]string{string(tr), string(boundary), string(s.location), string(s.view), s.mode}, ".")
	return ev.Site{ID: ev.SiteID(id), Plane: ev.PlaneProxy, Transport: tr, Boundary: boundary, Location: s.location, View: s.view}
}

// HTTPProxyEgressRegistry lists the instrumented HTTP request and tunnel boundaries.
func HTTPProxyEgressRegistry() (*ev.Registry, error) {
	var sites []ev.Site
	for _, tr := range []ev.Transport{ev.TransportFetch, ev.TransportConnect, ev.TransportForward, ev.TransportIntercept} {
		add := func(kinds ...httpEgressSite) {
			for _, kind := range kinds {
				sites = append(sites, kind.site(tr))
			}
		}
		add(httpTarget, httpHeaders)
		if tr != ev.TransportConnect {
			add(httpSession)
		}
		switch tr {
		case ev.TransportFetch:
			add(httpRedirectURL, httpRedirectHeaders)
		case ev.TransportForward, ev.TransportIntercept:
			add(httpA2AHeaders, httpA2ABody, httpBodyOriginal, httpBodyNormalized, httpBodyTransformed)
		}
		if tr == ev.TransportIntercept {
			add(httpIssuer)
		}
	}
	return ev.NewRegistry(sites)
}

// AuthorizeHTTPProxyEgressDecision restricts signing to the HTTP sites and
// permissions in this writer's policy snapshot, even for a shared registry.
func AuthorizeHTTPProxyEgressDecision(reg *ev.Registry, cfg *config.Config, sc *scanner.Scanner) func(ev.Decision) bool {
	if reg == nil || cfg == nil || sc == nil {
		return func(ev.Decision) bool { return false }
	}
	wired, err := HTTPProxyEgressRegistry()
	persistence := ev.PersistenceBestEffort
	if cfg.FlightRecorder.RequireReceipts {
		persistence = ev.PersistenceRequired
	}
	redact := reverseRedactionAllowed(cfg)
	permitViews := httpAudiencePermitViews(cfg)
	return func(d ev.Decision) bool {
		if err != nil || d.ValidateAt(reg) != nil || d.ValidateAt(wired) != nil || d.DestinationKind != ev.DestinationNetwork || d.PersistencePolicy != persistence {
			return false
		}
		host := d.DestinationRef
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		// The contract carries a host only. The producer checks the scheme on
		// the actual request (including each redirect) before proposing a permit.
		u := &url.URL{Host: host}
		if d.DestinationRedaction == nil {
			ref, redaction := reverseEgressDestination(context.Background(), sc, u)
			if redaction != nil || ref != d.DestinationRef {
				return false
			}
		}
		proxyOnlyHeader := isProxyOnlyHTTPHeaderSite(d.Transport, d.SiteID)
		switch d.FindingDisposition {
		case ev.FindingBlock:
			return d.Authorization.Kind == ev.AuthorizationNone && d.PlannedByteForm == ev.ByteFormNone
		case ev.FindingRedact:
			return redact && d.Authorization.Kind == ev.AuthorizationNone && d.PlannedByteForm == ev.ByteFormTransformed && d.View == ev.ViewPostTransform
		case ev.FindingObserve:
			if proxyOnlyHeader {
				return d.Authorization.Kind == ev.AuthorizationNone && d.PlannedByteForm == ev.ByteFormNone
			}
			content := d.Location == ev.LocationBody && d.SiteID != httpA2ABody.site(d.Transport).ID
			return d.Authorization.Kind == ev.AuthorizationNone && (d.PlannedByteForm == ev.ByteFormOriginal || (redact && content && d.PlannedByteForm == ev.ByteFormTransformed))
		case ev.FindingExempt:
			if d.Location == ev.LocationURL &&
				d.PlannedByteForm == ev.ByteFormOriginal &&
				d.PatternClass == ev.PatternCoreFloor &&
				d.RuleID == egressRuleID("AWS Access ID") &&
				d.Authorization.Kind == ev.AuthorizationExemption &&
				d.Authorization.Origin == ev.PolicyOriginBuiltin &&
				d.Authorization.Ref == sigV4ExemptionRef && httpSigV4URLRoute(sc, d.DestinationRef) {
				return true
			}
			return httpConfiguredExemption(cfg, d, sc)
		case ev.FindingAuthorize:
			wantForm := ev.ByteFormOriginal
			if proxyOnlyHeader {
				wantForm = ev.ByteFormNone
			}
			if d.DestinationRedaction != nil || d.Authorization.Kind != ev.AuthorizationPermit || d.PlannedByteForm != wantForm {
				return false
			}
			if d.View == ev.ViewAuthorization {
				return issuerCookieEnabled(cfg) && d.Authorization.Origin == ev.PolicyOriginBuiltin && d.Authorization.Ref == issuerCookieRef
			}
			u.Scheme = schemeHTTPS
			for _, view := range permitViews {
				if httpAudiencePermitted(view, u, d) {
					return true
				}
			}
		}
		return false
	}
}

func httpExemptionRef(kind, pattern string) string {
	prefix := "exemption." + kind + "."
	slug := strings.TrimPrefix(egressRuleID(pattern), "dlp.")
	limit := 128 - len(prefix)
	if len(slug) > limit {
		digest := sha256.Sum256([]byte(pattern))
		suffix := "-" + hex.EncodeToString(digest[:4])
		slug = slug[:limit-len(suffix)] + suffix
	}
	return prefix + slug
}

func httpConfiguredExemption(cfg *config.Config, d ev.Decision, sc *scanner.Scanner) bool {
	if cfg == nil || d.Authorization.Kind != ev.AuthorizationExemption || d.DestinationRedaction != nil || d.DestinationRef == "" ||
		(d.PlannedByteForm != ev.ByteFormOriginal && d.PlannedByteForm != ev.ByteFormTransformed) ||
		!httpExemptionSiteMatches(d) {
		return false
	}
	if d.PatternClass == ev.PatternCoreFloor {
		return httpSigV4CoreExemption(cfg, d, sc)
	}
	if d.PatternClass != ev.PatternConfigured {
		return false
	}
	patterns := make([]config.DLPPattern, 0, len(cfg.DLP.Patterns))
	patterns = append(patterns, cfg.DLP.Patterns...)
	for _, profile := range cfg.Agents {
		if profile.DLP != nil {
			patterns = append(patterns, profile.DLP.Patterns...)
		}
	}
	for _, pattern := range patterns {
		if pattern.Name == "" || config.IsCoreDLPPatternName(pattern.Name) || egressRuleID(pattern.Name) != d.RuleID {
			continue
		}
		kind := strings.TrimPrefix(d.Authorization.Ref, "exemption.")
		kind, _, _ = strings.Cut(kind, ".")
		if d.Authorization.Ref != httpExemptionRef(kind, pattern.Name) {
			continue
		}
		origin := ev.PolicyOriginOperator
		if kind == "exempt_domains" && pattern.Compiled {
			origin = ev.PolicyOriginBuiltin
		}
		if d.Authorization.Origin != origin {
			continue
		}
		switch kind {
		case "exempt_domains":
			if d.Location == ev.LocationURL && len(pattern.ExemptDomains) > 0 && destination.MatchesDomainList(d.DestinationRef, pattern.ExemptDomains) {
				return true
			}
		case "disabled":
			if d.Location == ev.LocationBody || d.Location == ev.LocationHeader {
				if d.Location == ev.LocationBody && cfg.RequestBodyScanning.Enabled && containsExact(cfg.RequestBodyScanning.DisablePatterns, pattern.Name) {
					return true
				}
				if d.Location == ev.LocationHeader && cfg.RequestBodyScanning.Enabled && cfg.RequestBodyScanning.ScanHeaders && containsExact(cfg.RequestBodyScanning.DisablePatterns, pattern.Name) {
					return true
				}
			}
			if d.Location == ev.LocationFrame && d.Transport == ev.TransportWebSocket && containsExact(cfg.RequestBodyScanning.DisablePatterns, pattern.Name) {
				return true
			}
		case "suppress":
			if d.Location == ev.LocationBody && cfg.RequestBodyScanning.Enabled && configuredSuppressesHost(pattern.Name, d.DestinationRef, cfg.Suppress) {
				return true
			}
			if d.Location == ev.LocationHeader && cfg.RequestBodyScanning.Enabled && cfg.RequestBodyScanning.ScanHeaders && configuredSuppressesHost(pattern.Name, d.DestinationRef, cfg.Suppress) {
				return true
			}
			if d.Location == ev.LocationFrame && d.Transport == ev.TransportWebSocket && configuredSuppressesHost(pattern.Name, d.DestinationRef, cfg.Suppress) {
				return true
			}
		}
	}
	return false
}

func httpExemptionSiteMatches(d ev.Decision) bool {
	switch d.Location {
	case ev.LocationURL:
		return d.SiteID == httpTarget.site(d.Transport).ID || d.SiteID == httpRedirectURL.site(d.Transport).ID ||
			d.Transport == ev.TransportReverse && d.SiteID == SiteReverseURLTarget ||
			d.Transport == ev.TransportWebSocket && d.SiteID == SiteWSURLTarget
	case ev.LocationBody:
		return d.SiteID == httpBodyOriginal.site(d.Transport).ID ||
			d.Transport == ev.TransportReverse && d.SiteID == SiteReverseBodyOriginal ||
			d.Transport == ev.TransportWebSocket && d.SiteID == SiteWSContentOriginal
	case ev.LocationHeader:
		return d.SiteID == httpHeaders.site(d.Transport).ID ||
			d.Transport == ev.TransportReverse && d.SiteID == SiteReverseHeader ||
			d.Transport == ev.TransportWebSocket && d.SiteID == SiteWSHeader
	case ev.LocationFrame:
		return d.Transport == ev.TransportWebSocket && d.SiteID == SiteWSContentOriginal
	default:
		return false
	}
}

func httpSigV4CoreExemption(cfg *config.Config, d ev.Decision, sc *scanner.Scanner) bool {
	if cfg == nil || d.Authorization.Kind != ev.AuthorizationExemption || d.Authorization.Origin != ev.PolicyOriginBuiltin ||
		d.Authorization.Ref != sigV4ExemptionRef || d.DestinationRedaction != nil || d.DestinationRef == "" || d.PlannedByteForm != ev.ByteFormOriginal ||
		!httpExemptionSiteMatches(d) {
		return false
	}
	if d.Location == ev.LocationURL {
		return d.RuleID == egressRuleID("AWS Access ID") && httpSigV4URLRoute(sc, d.DestinationRef)
	}
	if d.RuleID != egressRuleID("AWS Access ID") {
		return false
	}
	switch d.Location {
	case ev.LocationHeader:
		headerSiteMatches := d.SiteID == httpHeaders.site(d.Transport).ID || d.Transport == ev.TransportWebSocket && d.SiteID == SiteWSHeader
		if !headerSiteMatches {
			return false
		}
		sampleCredential := strings.Join([]string{"AKIA", "IOSFOD", "NN7EXAMPLE", "/20261225/us-east-1/s3/aws4_request"}, "")
		sample := "AWS4-HMAC-SHA256 Credential=" + sampleCredential + ", SignedHeaders=host, Signature=" + strings.Repeat("a", 64)
		return scanner.ScrubSigV4AuthorizationForTarget(sample, "https://"+d.DestinationRef) != sample
	case ev.LocationBody:
		bodySiteMatches := d.SiteID == httpBodyOriginal.site(d.Transport).ID ||
			d.Transport == ev.TransportReverse && d.SiteID == SiteReverseBodyOriginal ||
			d.Transport == ev.TransportWebSocket && d.SiteID == SiteWSContentOriginal
		if !bodySiteMatches || !cfg.RequestBodyScanning.Enabled {
			return false
		}
		today := time.Now().UTC().Format("2006-01-02")
		for _, route := range cfg.RequestBodyScanning.SigV4CredentialRoutes {
			if route.Host == d.DestinationRef && route.Expires >= today {
				return true
			}
		}
	}
	return false
}

func httpSigV4URLRoute(sc *scanner.Scanner, host string) bool {
	if sc == nil || host == "" {
		return false
	}
	date := time.Now().UTC().Format("20060102")
	query := url.Values{
		"X-Amz-Algorithm":     {"AWS4-HMAC-SHA256"},
		"X-Amz-Credential":    {"AKIAIOSFODNN7EXAMPLE/" + date + "/us-east-1/s3/aws4_request"},
		"X-Amz-Date":          {date + "T120000Z"},
		"X-Amz-Expires":       {"300"},
		"X-Amz-SignedHeaders": {"host"},
		"X-Amz-Signature":     {strings.Repeat("a", 64)},
	}
	u := (&url.URL{Scheme: schemeHTTPS, Host: host, Path: "/object", RawQuery: query.Encode()}).String()
	result := sc.Scan(context.Background(), u)
	return result.Allowed && result.IsStructuralExemption()
}

func configuredSuppressesHost(pattern, host string, entries []config.SuppressEntry) bool {
	for _, entry := range entries {
		if !strings.EqualFold(entry.Rule, pattern) || strings.TrimSpace(entry.Path) == "" {
			continue
		}
		parsed, err := url.Parse(entry.Path)
		if err == nil && parsed.Hostname() != "" {
			if destination.MatchesDomainList(host, []string{parsed.Hostname()}) {
				return true
			}
			continue
		}
		// Path-scoped suppression is evaluated against the full request URL by
		// the producer. The signed schema intentionally carries only the host.
		return true
	}
	return false
}

func containsExact(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}

// httpAudiencePermitViews lists the pattern sets whose audience permits the
// shared HTTP run may sign: the server policy, then each named profile's own
// patterns. Profile requests are scanned with the profile's patterns but
// recorded in the server-policy run, so a permit is eligible when any
// configured policy declares it for the destination.
func httpAudiencePermitViews(cfg *config.Config) []*config.Config {
	views := []*config.Config{cfg}
	names := make([]string, 0, len(cfg.Agents))
	for name := range cfg.Agents {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		profile := cfg.Agents[name]
		if profile.DLP == nil || len(profile.DLP.Patterns) == 0 {
			continue
		}
		views = append(views, &config.Config{DLP: config.DLP{
			Patterns:              config.CloneDLPPatterns(profile.DLP.Patterns),
			GitHubEnterpriseHosts: cfg.DLP.GitHubEnterpriseHosts,
			GitLabHosts:           cfg.DLP.GitLabHosts,
		}})
	}
	return views
}

func httpAudiencePermitted(view *config.Config, u *url.URL, d ev.Decision) bool {
	// This helper copies the core and configured patterns into fresh storage.
	builtin, operator, authOnly, urlOnly, headerOnly := reverseAudiencePermitSets(view, u)
	ref := d.Authorization.Ref
	if _, ok := authOnly[ref]; ok && d.Location != ev.LocationHeader {
		return false
	}
	switch d.Authorization.Origin {
	case ev.PolicyOriginOperator:
		_, ok := operator[ref]
		return ok
	case ev.PolicyOriginBuiltin:
		_, ordinary := builtin[ref]
		_, qualifiedURL := urlOnly[ref]
		_, qualifiedHeader := headerOnly[ref]
		return ordinary || qualifiedURL && d.Location == ev.LocationURL || qualifiedHeader && d.Location == ev.LocationHeader
	}
	return false
}

// SetHTTPEgressEvidenceRun attaches the live writer pointer before serving.
// A nil pointer leaves HTTP evidence collection disabled.
func (p *Proxy) SetHTTPEgressEvidenceRun(ptr *atomic.Pointer[egresswriter.Run]) {
	if p != nil {
		p.httpEgressRun = ptr
	}
}

// SetHTTPEgressEvidenceRotate installs the capacity rotation callback before serving.
func (p *Proxy) SetHTTPEgressEvidenceRotate(fn func(*egresswriter.Run) (*egresswriter.Run, func(), error)) {
	if p != nil {
		p.httpEgressRotate = fn
	}
}

type httpEgressPolicyKey struct{}

// httpEgressPolicy is the server policy a named-profile request is recorded
// under, captured under the reload lock with the profile it resolved.
type httpEgressPolicy struct {
	hash    string
	scanner *scanner.Scanner
	cfg     *config.Config
}

// profileServerScanner returns the live server-policy scanner a named-profile
// request may classify destinations with, or nil when the policy it was
// admitted under is no longer current. A reload that leaves the server policy
// and every agent profile unchanged replaces the scanner instance without
// changing classification, so the live scanner is used instead.
func (p *Proxy) profileServerScanner(policy httpEgressPolicy) *scanner.Scanner {
	live := p.scannerPtr.Load()
	if live == nil || policy.scanner == live {
		return live
	}
	cfg := p.CurrentConfig()
	if cfg == nil || policy.cfg == nil || p.scannerPtr.Load() != live {
		return nil
	}
	if cfg.CanonicalPolicyHash() != policy.hash || !reflect.DeepEqual(cfg.Agents, policy.cfg.Agents) {
		return nil
	}
	return live
}

type httpEgressTracker struct {
	reverseEgressTracker
	cfg           *config.Config
	policyRelease func()
	transport     ev.Transport
	mismatchRun   *egresswriter.Run
	liveRun       func() *egresswriter.Run
	failed        bool
	policyStale   bool
	unverified    bool
	unverifiedURL bool
}

func (p *Proxy) newHTTPEgress(ctx context.Context, cfg *config.Config, sc *scanner.Scanner, u *url.URL, tr ev.Transport) *httpEgressTracker {
	if p == nil || p.httpEgressRun == nil || cfg == nil {
		return nil
	}
	return p.newHTTPEgressFrom(ctx, cfg, sc, u, tr, p.httpEgressRun.Load)
}

func (p *Proxy) newHTTPEgressFrom(ctx context.Context, cfg *config.Config, sc *scanner.Scanner, u *url.URL, tr ev.Transport, loadRun func() *egresswriter.Run) *httpEgressTracker {
	cfgRequired := cfg.FlightRecorder.RequireReceipts
	liveCfg := p.CurrentConfig()
	baseRequired := cfgRequired || (liveCfg != nil && liveCfg.FlightRecorder.RequireReceipts)
	// Intercepted requests inherit the CONNECT policy through the tunnel,
	// even if a reload has since published a different generation.
	policyCtx := ctx
	if tunnel, ok := ctx.Value(ctxKeyInterceptTunnel).(context.Context); ok {
		policyCtx = tunnel
	}
	policy, _ := policyCtx.Value(httpEgressPolicyKey{}).(httpEgressPolicy)
	hash := policy.hash
	if hash == "" {
		hash = cfg.CanonicalPolicyHash()
	}
	for {
		run := loadRun()
		effectiveRequired := baseRequired || run.RequiresReceipts()
		release, ok := run.BeginUse()
		if !ok && run != loadRun() {
			continue
		}
		if !ok || !run.MatchesPolicy(hash, cfgRequired) || effectiveRequired != cfgRequired {
			curCfg := p.CurrentConfig()
			stale := curCfg != nil && curCfg.CanonicalPolicyHash() != hash
			release()
			if !effectiveRequired {
				if run == nil {
					return nil
				}
				// Defer interrupting the mismatched best-effort run until this
				// request actually forwards upstream so scanner-blocked requests
				// do not mark a healthy run as lost.
				return &httpEgressTracker{
					transport:   tr,
					mismatchRun: run,
					liveRun:     loadRun,
					reverseEgressTracker: reverseEgressTracker{
						ctx:      ctx,
						sc:       sc,
						upstream: u,
					},
				}
			}
			return &httpEgressTracker{failed: true, policyStale: stale, transport: tr, reverseEgressTracker: reverseEgressTracker{ctx: ctx, required: true, sc: sc, upstream: u}}
		}
		t := &httpEgressTracker{
			cfg:       cfg,
			transport: tr,
			liveRun:   loadRun,
			reverseEgressTracker: reverseEgressTracker{
				ctx: ctx, required: cfgRequired, sc: sc, upstream: u, run: run,
				actionID: receiptcontent.NewGeneratedID().String(),
				runPins:  map[*egresswriter.Run]func(){run: release},
			},
		}
		if policy.scanner != nil && policy.scanner != sc {
			// The server-policy scanner also classifies the destination, so a
			// host either policy treats as sensitive is withheld. The request is
			// stale when a reload changed the server policy or any agent
			// profile, which the global hash alone doesn't cover.
			var policyRelease func()
			pinned := false
			classifier := p.profileServerScanner(policy)
			if classifier != nil {
				policyRelease, pinned = classifier.BeginUse()
			}
			if !pinned {
				t.close()
				if !cfgRequired {
					// Interrupt the run only if this request goes on to forward.
					return &httpEgressTracker{transport: tr, mismatchRun: run, liveRun: loadRun, reverseEgressTracker: reverseEgressTracker{ctx: ctx, sc: sc, upstream: u}}
				}
				return &httpEgressTracker{failed: true, policyStale: true, transport: tr, reverseEgressTracker: reverseEgressTracker{ctx: ctx, required: true, sc: sc, upstream: u}}
			}
			t.policySc = classifier
			t.policyRelease = policyRelease
		}
		if rotate := p.httpEgressRotate; rotate != nil {
			t.rotateOnCapacity = func(old *egresswriter.Run) (*egresswriter.Run, func(), error) {
				next, rel, err := rotate(old)
				if err != nil || next == old || !next.MatchesPolicy(hash, cfgRequired) {
					if rel != nil {
						rel()
					}
					// Required requests refuse before forwarding and never use next.
					// A best-effort request then forwards without a ticket, so it
					// keeps a loss marker whether or not a successor came back:
					// the send interrupts the marker run and the run live then.
					if !cfgRequired {
						t.mismatchRun = old
						if next != nil && !next.RequiresReceipts() {
							t.mismatchRun = next
						}
						t.liveRun = loadRun
					}
					return nil, nil, egresswriter.ErrWriterUnavailable
				}
				if rel == nil {
					var pinned bool
					rel, pinned = next.BeginUse()
					if !pinned {
						return nil, nil, egresswriter.ErrWriterUnavailable
					}
				}
				return next, rel, nil
			}
		}
		return t
	}
}

func (t *httpEgressTracker) exemption(site httpEgressSite, pattern, kind string, origin ev.PolicyOrigin, form ev.ByteForm) {
	if t == nil || config.IsCoreDLPPatternName(pattern) {
		return
	}
	t.record(site, ev.PatternConfigured, pattern, ev.FindingExempt, form, ev.Authorization{
		Kind: ev.AuthorizationExemption, Origin: origin, Ref: httpExemptionRef(kind, pattern),
	})
}

func recordDroppedHTTPExemptions(t *httpEgressTracker, site httpEgressSite, dropped []droppedBodyDLPMatch, result *BodyScanResult, form ev.ByteForm) {
	for _, drop := range dropped {
		if result != nil && result.dlpDropWasTransformed(drop) {
			form = ev.ByteFormTransformed
		} else if result != nil {
			form = ev.ByteFormOriginal
		}
		switch drop.reason {
		case "suppressed":
			t.exemption(site, drop.match.PatternName, "suppress", ev.PolicyOriginOperator, form)
		case "disabled":
			t.exemption(site, drop.match.PatternName, "disabled", ev.PolicyOriginOperator, form)
		case "sigv4_route":
			if t != nil {
				t.record(site, ev.PatternCoreFloor, "AWS Access ID", ev.FindingExempt, form, ev.Authorization{
					Kind: ev.AuthorizationExemption, Origin: ev.PolicyOriginBuiltin, Ref: sigV4ExemptionRef,
				})
			}
			continue
		default:
			continue
		}
	}
}

func (t *httpEgressTracker) close() {
	if t != nil {
		t.reverseEgressTracker.close(t.ctx)
		if t.policyRelease != nil {
			t.policyRelease()
			t.policyRelease = nil
		}
	}
}

func (t *httpEgressTracker) refuse(w http.ResponseWriter, requestID string) bool {
	if t == nil || !t.failed {
		return false
	}
	err := newReceiptEmissionBlockedRequest(egresswriter.ErrWriterUnavailable)
	reason := err.reason
	if t.policyStale {
		// Close stale keep-alive connections (such as long-lived intercepted
		// tunnels) so clients reconnect under the reloaded policy.
		w.Header().Set("Connection", "close")
		reason = "egress policy reloaded; reconnect required"
	}
	writeBlockedError(w, blockInfoFor(blockreason.ReceiptEmissionFailed, err.layer).WithRequestID(requestID), reason, http.StatusForbidden)
	return true
}

func (t *httpEgressTracker) incomplete() {
	if t != nil {
		t.recordIncompleteInspection()
	}
}

func (t *httpEgressTracker) checkURL(status metrics.EgressResult) {
	if t == nil {
		return
	}
	if t.ctx != nil && t.ctx.Err() != nil {
		t.recordIncompleteInspection()
		return
	}
	// Track the latest URL-stage status without interrupting immediately so
	// non-DLP refusals that release zero bytes never poison the shared run,
	// and a clean relief rescan supersedes an initial unverified result.
	t.unverifiedURL = status == metrics.EgressUnverified || status == metrics.EgressFindingIncomplete
}

func (t *httpEgressTracker) check(status metrics.EgressResult) {
	if t == nil {
		return
	}
	if t.ctx != nil && t.ctx.Err() != nil {
		t.recordIncompleteInspection()
		return
	}
	if status == metrics.EgressUnverified || status == metrics.EgressFindingIncomplete {
		t.unverified = true
	}
}

// finishForwarded escalates deferred unverified checks on the CONNECT hijack
// path (forward.go). Forward, fetch, and intercept use trackForward, whose
// closure binds to embedded reverseEgressTracker.finishForwarded and therefore
// escalates inside httpEgressTransport.RoundTrip instead.
func (t *httpEgressTracker) finishForwarded(ctx context.Context, wrote bool) {
	if t == nil {
		return
	}
	if wrote {
		t.markUnrecordedForward()
	}
	if t.unverified || t.unverifiedURL {
		t.recordIncompleteInspection()
	}
	t.reverseEgressTracker.finishForwarded(ctx, wrote)
}

// hasPending reports whether any decision still awaits its release outcome.
func (t *httpEgressTracker) hasPending() bool {
	return t != nil && len(t.pending) > 0
}

// awaitsRelease reports whether the first upstream write must be observed:
// a decision awaits its release outcome, or a best-effort request without a
// usable run must mark the runs its unrecorded bytes cross.
func (t *httpEgressTracker) awaitsRelease() bool {
	return t.hasPending() || (t != nil && t.mismatchRun != nil)
}

// observeTunnelRelease wraps a passthrough tunnel's upstream connection so the
// first client bytes written upstream settle pending decisions as released,
// or mark an unrecorded forward. The outcome is written after those bytes
// leave, so a failed write leaves the run unverified rather than stopping
// traffic already sent. With nothing to observe the connection is returned
// unchanged.
func (t *httpEgressTracker) observeTunnelRelease(ctx context.Context, target net.Conn) net.Conn {
	if !t.awaitsRelease() || target == nil {
		return target
	}
	return &upstreamWriteObserver{Conn: target, onFirst: func() {
		t.finishForwarded(ctx, true)
		t.close()
	}}
}

type upstreamWriteObserver struct {
	net.Conn
	once    sync.Once
	onFirst func()
}

func (c *upstreamWriteObserver) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if n > 0 {
		c.once.Do(c.onFirst)
	}
	return n, err
}

// CloseWrite forwards a client half-close so the relay's EOF still reaches
// the upstream through the wrapper.
func (c *upstreamWriteObserver) CloseWrite() error {
	if conn, ok := c.Conn.(closeWriter); ok {
		return conn.CloseWrite()
	}
	return nil
}

// closeIdleTunnel releases a passthrough tracker that has nothing awaiting a
// release outcome. An incomplete check is recorded while the run is still
// pinned, so a reload during the SNI wait can't retire the run with a clean
// report first.
func (t *httpEgressTracker) closeIdleTunnel() {
	if t == nil {
		return
	}
	if t.unverified || t.unverifiedURL {
		t.recordIncompleteInspection()
	}
	t.close()
}

// settleUnreleasedTunnel closes an intercepted CONNECT decision without
// claiming release: inner requests open the upstream connection and record
// their own release. An incomplete check at the tunnel still leaves the run
// unverified.
func (t *httpEgressTracker) settleUnreleasedTunnel() {
	if t == nil {
		return
	}
	if t.unverified || t.unverifiedURL {
		t.recordIncompleteInspection()
	}
	t.close()
}

// markUnrecordedForward records that a best-effort request without a usable
// run reached upstream. Both the run captured at admission and the run live
// now lose their clean status, so a reload published in between can't leave
// the interval the traffic actually crossed reporting complete coverage.
func (t *httpEgressTracker) markUnrecordedForward() {
	if t != nil {
		markUnrecordedForward(t.mismatchRun, t.liveRun)
	}
}

func markUnrecordedForward(captured *egresswriter.Run, live func() *egresswriter.Run) {
	if captured == nil {
		return
	}
	captured.Interrupt()
	if live != nil {
		live().Interrupt()
	}
}

func (t *httpEgressTracker) reject() {
	t.recordIncompleteInspection()
	t.failed = t.required
}

func isProxyOnlyHTTPHeaderSite(tr ev.Transport, siteID ev.SiteID) bool {
	return (tr == ev.TransportFetch || tr == ev.TransportConnect) && siteID == httpHeaders.site(tr).ID
}

func (t *httpEgressTracker) record(site httpEgressSite, class ev.PatternClass, rule string, disposition ev.FindingDisposition, form ev.ByteForm, auth ev.Authorization) {
	if t == nil || t.run == nil {
		return
	}
	id := site.site(t.transport).ID
	if _, ok := t.run.Registry().Lookup(id); !ok {
		t.reject()
		return
	}
	if disposition == ev.FindingBlock {
		t.recordBlocked(outcomeWriteContext(t.ctx), id, class, rule)
		return
	}
	if disposition == ev.FindingAuthorize && (t.upstream == nil || !strings.EqualFold(t.upstream.Scheme, schemeHTTPS)) {
		t.reject()
		return
	}
	// Inbound /fetch headers and CONNECT proxy-handshake headers are never
	// forwarded upstream, so settle them immediately with ReleaseNone instead
	// of claiming upstream release when the outgoing request/tunnel succeeds.
	if isProxyOnlyHTTPHeaderSite(t.transport, id) {
		d, ok := t.buildDecision(id, class, rule, disposition, ev.ByteFormNone, auth)
		if !ok {
			t.reject()
			return
		}
		_, ticket, err := t.admitIntent(t.ctx, d)
		if err != nil {
			t.reject()
			return
		}
		if ticket == nil {
			t.noteUnrecorded()
		}
		if ticket != nil {
			// A lost outcome is lost evidence: under require_receipts the
			// request must not leave without it.
			if err := ticket.Finish(outcomeWriteContext(t.ctx), ev.Outcome{
				Release:  ev.ReleaseNone,
				ByteForm: ev.ByteFormNone,
			}); err != nil {
				t.reject()
			}
		}
		return
	}
	before := len(t.pending)
	if err := t.recordForward(t.ctx, id, class, rule, disposition, form, auth); err != nil {
		t.reject()
	} else if len(t.pending) == before {
		t.noteUnrecorded()
	}
}

// noteUnrecorded keeps a loss marker when a best-effort decision was admitted
// without a ticket. The writer has recorded the loss on its run, but the
// request still forwards, so the send must also mark the run live then.
func (t *httpEgressTracker) noteUnrecorded() {
	if t == nil || t.required || t.run == nil || t.mismatchRun != nil {
		return
	}
	t.mismatchRun = t.run
}

func (t *httpEgressTracker) finding(site httpEgressSite, class ev.PatternClass, rule string, blocked bool, form ev.ByteForm) {
	disposition := ev.FindingObserve
	if blocked {
		disposition = ev.FindingBlock
		form = ev.ByteFormNone
	}
	t.record(site, class, rule, disposition, form, ev.Authorization{Kind: ev.AuthorizationNone})
}

func httpPatternClass(name string) ev.PatternClass {
	if config.IsCoreDLPPatternName(name) {
		return ev.PatternCoreFloor
	}
	return ev.PatternConfigured
}

func (t *httpEgressTracker) audience(site httpEgressSite, allows []scanner.CredentialAudienceAllow) {
	if t == nil || len(allows) == 0 {
		return
	}
	upstreamHost := ""
	if t.upstream != nil {
		upstreamHost = destination.NormalizeHost(t.upstream.Hostname())
	}
	for _, a := range uniqueCredentialAudienceAllows(allows) {
		if upstreamHost == "" || !strings.EqualFold(a.Destination, upstreamHost) {
			t.reject()
			continue
		}
		origin := ev.PolicyOriginOperator
		name := "audience." + a.PatternName
		switch {
		case a.QualifiedRule == scanner.AudienceRuleGitHubAttestationBundleSAS || a.QualifiedRule == scanner.AudienceRuleGitHubActionsResultsSAS || a.QualifiedRule == scanner.AudienceRuleSignInBearer:
			origin = ev.PolicyOriginBuiltin
			name += "." + a.QualifiedRule
		case a.QualifiedRule != "":
			t.reject()
			continue
		case destination.MatchesDomainList(a.Destination, config.BuiltInCredentialAudienceHosts(a.PatternName)):
			origin = ev.PolicyOriginBuiltin
		}
		t.record(site, httpPatternClass(a.PatternName), a.PatternName, ev.FindingAuthorize, ev.ByteFormOriginal, ev.Authorization{Kind: ev.AuthorizationPermit, Origin: origin, Ref: egressRuleID(name)})
	}
}

func hasActionsResultsGrant(allows []scanner.CredentialAudienceAllow) bool {
	for _, a := range allows {
		if a.QualifiedRule == scanner.AudienceRuleGitHubActionsResultsSAS {
			return true
		}
	}
	return false
}

func representativeDLPClassAndRule(matches []scanner.TextDLPMatch) (ev.PatternClass, string) {
	for _, m := range matches {
		if !m.IsInspectionLimit() && !m.Warn && scanner.IsCoreCriticalMatch(m) && strings.TrimSpace(m.PatternName) != "" {
			return ev.PatternCoreFloor, m.PatternName
		}
	}
	return ev.PatternConfigured, firstDLPPatternName(matches)
}

func (t *httpEgressTracker) urlResult(site httpEgressSite, result scanner.Result, blocked bool) {
	if t == nil {
		return
	}
	if scanner.IsURLInspectionLimitResult(result) {
		t.incomplete()
	}
	t.audience(site, result.CredentialAudienceAllows)
	for _, exemption := range result.Exemptions {
		origin := ev.PolicyOriginOperator
		if exemption.BuiltIn {
			origin = ev.PolicyOriginBuiltin
		}
		t.exemption(site, exemption.PatternName, exemption.Kind, origin, ev.ByteFormOriginal)
	}
	if result.Allowed && result.IsStructuralExemption() && !hasActionsResultsGrant(result.CredentialAudienceAllows) {
		t.record(site, ev.PatternCoreFloor, "AWS Access ID", ev.FindingExempt, ev.ByteFormOriginal, ev.Authorization{
			Kind:   ev.AuthorizationExemption,
			Origin: ev.PolicyOriginBuiltin,
			Ref:    sigV4ExemptionRef,
		})
	}
	if !result.Allowed && !scanner.IsURLInspectionLimitResult(result) && (result.Scanner == scanner.ScannerDLP || result.Scanner == scanner.ScannerCoreDLP) {
		class := ev.PatternConfigured
		if result.Scanner == scanner.ScannerCoreDLP {
			class = ev.PatternCoreFloor
		}
		t.finding(site, class, result.Scanner, blocked, ev.ByteFormOriginal)
	}
	for _, m := range result.WarnMatches {
		t.finding(site, httpPatternClass(m.PatternName), m.PatternName, false, ev.ByteFormOriginal)
	}
}

func (t *httpEgressTracker) matches(site httpEgressSite, matches []scanner.TextDLPMatch, blocked bool, form ev.ByteForm) {
	if t == nil {
		return
	}
	found, limited := egressobserve.Matches(matches)
	if limited {
		t.incomplete()
	}
	if found {
		class, rule := representativeDLPClassAndRule(matches)
		t.finding(site, class, rule, blocked, form)
	}
}

func redactionRuleName(report *redact.Report) string {
	if report != nil {
		var best redact.Class
		for cls, n := range report.ByClass {
			if n > 0 && (best == "" || cls < best) {
				best = cls
			}
		}
		if best != "" {
			return "redaction." + string(best)
		}
	}
	return "redaction"
}

func (t *httpEgressTracker) body(r BodyScanResult, blocked bool) {
	if t == nil {
		return
	}
	if r.ScanError != "" || r.FileInspectionIncomplete != "" || r.FileInspectionBlock || r.UnscannedEncoding || r.RedactionBlockReason != "" || r.CredentialAudienceReceiptErr != nil {
		t.incomplete()
	}
	form := ev.ByteFormOriginal
	if !blocked && (redactionRewriteCount(r.RedactionReport) > 0 || r.RedactedDLPOnly) {
		form = ev.ByteFormTransformed
		if r.RedactedDLPOnly {
			class, rule := representativeDLPClassAndRule(r.DLPMatches)
			t.record(httpBodyTransformed, class, rule, ev.FindingRedact, form, ev.Authorization{Kind: ev.AuthorizationNone})
			return
		}
		// Residual r.DLPMatches survived redaction; attribute the rewrite to
		// the redaction report instead of a surviving match.
		t.record(httpBodyTransformed, ev.PatternConfigured, redactionRuleName(r.RedactionReport), ev.FindingRedact, form, ev.Authorization{Kind: ev.AuthorizationNone})
	}
	site := httpBodyOriginal
	for _, m := range r.DLPMatches {
		if m.Encoded != "" || r.ContentCoding != "" || r.InspectedBody != nil {
			site = httpBodyNormalized
			break
		}
	}
	t.matches(site, r.DLPMatches, blocked, form)
}

func (t *httpEgressTracker) a2a(site httpEgressSite, r mcp.A2AScanResult, cfg *config.Config) {
	if t == nil {
		return
	}
	if r.InspectionIncomplete {
		t.incomplete()
	}
	status := r.EgressObservation()
	t.check(status)
	if status != metrics.EgressFinding && status != metrics.EgressFindingIncomplete {
		return
	}
	action := r.Action
	if action == "" {
		action = cfg.A2AScanning.Action
	}
	blocked := !r.Clean && (action == config.ActionAsk || a2aResultBlocks(cfg, action, r))
	class, rule := representativeDLPClassAndRule(r.DLPFindings)
	if class != ev.PatternCoreFloor && a2aCoreFloor(r) {
		class = ev.PatternCoreFloor
		for _, uf := range r.URLFindings {
			if scanner.IsCoreCriticalResult(uf) && uf.Scanner != "" {
				rule = uf.Scanner
				break
			}
		}
	}
	t.finding(site, class, rule, blocked, ev.ByteFormOriginal)
}

func (t *httpEgressTracker) session(admission ceeAdmission, partitionReason string) {
	if t == nil {
		return
	}
	// CEE resolves live policy independently under the reload lock.
	if !t.run.MatchesPolicy(admission.PolicyHash, t.required) {
		t.reject()
		return
	}
	r := admission.Result
	if t.ctx != nil && t.ctx.Err() != nil || partitionReason == ceeJSONPartitionReasonIncomplete {
		t.incomplete()
	}
	if (scanner.DLPMatch{PatternName: r.BlockKind}).IsInspectionLimit() {
		t.incomplete()
		return
	}
	switch r.BlockKind {
	case ceeBlockKindInspectionDepth, ceeBlockKindSessionCapacity, ceeBlockKindOwnerMismatch:
		t.incomplete()
		return
	}
	if r.FragmentHit {
		name := r.BlockKind
		if name == "" || name == ceeBlockKindEntropyBudget {
			name = "fragment"
		}
		t.finding(httpSession, httpPatternClass(name), name, r.Blocked, ev.ByteFormOriginal)
	}
}

type httpEgressKeyForFetch struct{}

// Each RoundTrip owns its trace. Installing it on the initial client request
// would also propagate its callbacks to later redirects.
type httpEgressTransport struct {
	base    http.RoundTripper
	tracker *httpEgressTracker
}

func (e httpEgressTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	// Capture the runs before the transport can call back on its own goroutine.
	// Each connection attempt marks the run live when it acquires a connection
	// and again when it finishes writing, so a reload during the send or
	// before a retry marks the run that carried it. The completion fallback only covers
	// transports that never report a connection, so a delayed response can't
	// mark a run published after the send.
	var mismatchRun *egresswriter.Run
	var liveRun func() *egresswriter.Run
	var connReported atomic.Bool
	markAttempt := func() {
		connReported.Store(true)
		markUnrecordedForward(mismatchRun, liveRun)
	}
	if e.tracker != nil {
		if e.tracker.unverified || e.tracker.unverifiedURL {
			e.tracker.recordIncompleteInspection()
		}
		mismatchRun, liveRun = e.tracker.mismatchRun, e.tracker.liveRun
		if mismatchRun != nil {
			r = r.WithContext(httptrace.WithClientTrace(r.Context(), &httptrace.ClientTrace{
				GotConn: func(httptrace.GotConnInfo) { markAttempt() },
				// The send ends after acquisition; a run published in between
				// also carries the unrecorded request.
				WroteRequest: func(httptrace.WroteRequestInfo) { markAttempt() },
			}))
		}
	}
	req, finish := e.tracker.trackForward(r)
	defer finish()
	resp, err := e.base.RoundTrip(req)
	if err == nil && mismatchRun != nil && !connReported.Load() {
		markUnrecordedForward(mismatchRun, liveRun)
	}
	return resp, err
}

func (t *httpEgressTracker) do(client *http.Client, r *http.Request) (*http.Response, error) {
	if t == nil {
		return client.Do(r)
	}
	c := *client
	base := c.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	c.Transport = httpEgressTransport{base, t}
	if t.transport == ev.TransportFetch {
		r = r.WithContext(context.WithValue(r.Context(), httpEgressKeyForFetch{}, t))
	}
	return c.Do(r)
}

func (t *httpEgressTracker) issuer(allows []issuerCookieAllowance) {
	if t == nil {
		return
	}
	var seenConfigured, seenCoreFloor bool
	for _, a := range allows {
		if a.incomplete {
			t.incomplete()
		}
		if len(a.Patterns) == 0 {
			continue
		}
		class := ev.PatternConfigured
		for _, pattern := range a.Patterns {
			if config.IsCoreDLPPatternName(pattern) {
				class = ev.PatternCoreFloor
				break
			}
		}
		if class == ev.PatternCoreFloor {
			if seenCoreFloor {
				continue
			}
			seenCoreFloor = true
		} else {
			if seenConfigured {
				continue
			}
			seenConfigured = true
		}
		t.record(httpIssuer, class, issuerCookieRef, ev.FindingAuthorize, ev.ByteFormOriginal, ev.Authorization{Kind: ev.AuthorizationPermit, Ref: issuerCookieRef, Origin: ev.PolicyOriginBuiltin})
	}
}
