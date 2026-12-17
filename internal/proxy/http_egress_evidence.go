// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"net/http"
	"net/url"
	"strings"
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

const issuerCookieRef = "issuer.cookie"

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
		switch d.FindingDisposition {
		case ev.FindingBlock:
			return d.Authorization.Kind == ev.AuthorizationNone && d.PlannedByteForm == ev.ByteFormNone
		case ev.FindingRedact:
			return redact && d.Authorization.Kind == ev.AuthorizationNone && d.PlannedByteForm == ev.ByteFormTransformed && d.View == ev.ViewPostTransform
		case ev.FindingObserve:
			content := d.Location == ev.LocationBody && d.SiteID != httpA2ABody.site(d.Transport).ID
			return d.Authorization.Kind == ev.AuthorizationNone && (d.PlannedByteForm == ev.ByteFormOriginal || (redact && content && d.PlannedByteForm == ev.ByteFormTransformed))
		case ev.FindingAuthorize:
			if d.DestinationRedaction != nil || d.Authorization.Kind != ev.AuthorizationPermit || d.PlannedByteForm != ev.ByteFormOriginal {
				return false
			}
			if d.View == ev.ViewAuthorization {
				return issuerCookieEnabled(cfg) && d.Authorization.Origin == ev.PolicyOriginBuiltin && d.Authorization.Ref == issuerCookieRef
			}
			u.Scheme = schemeHTTPS
			// This helper copies the core and configured patterns into fresh storage.
			builtin, operator, authOnly, urlOnly, headerOnly := reverseAudiencePermitSets(cfg, u)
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
		}
		return false
	}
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

type httpEgressTracker struct {
	reverseEgressTracker
	transport ev.Transport
	failed    bool
}

func (p *Proxy) newHTTPEgress(ctx context.Context, cfg *config.Config, sc *scanner.Scanner, u *url.URL, tr ev.Transport) *httpEgressTracker {
	if p == nil || p.httpEgressRun == nil || cfg == nil {
		return nil
	}
	required := cfg.FlightRecorder.RequireReceipts
	hash := cfg.CanonicalPolicyHash()
	for {
		run := p.httpEgressRun.Load()
		release, ok := run.BeginUse()
		if !ok && run != p.httpEgressRun.Load() {
			continue
		}
		if !ok || !run.MatchesPolicy(hash, required) {
			release()
			run.Interrupt()
			if !required {
				return nil
			}
			return &httpEgressTracker{failed: true, transport: tr, reverseEgressTracker: reverseEgressTracker{ctx: ctx, required: true, sc: sc, upstream: u}}
		}
		t := &httpEgressTracker{
			transport: tr,
			reverseEgressTracker: reverseEgressTracker{
				ctx: ctx, required: required, sc: sc, upstream: u, run: run,
				actionID: receiptcontent.NewGeneratedID().String(),
				runPins:  map[*egresswriter.Run]func(){run: release},
			},
		}
		if rotate := p.httpEgressRotate; rotate != nil {
			t.rotateOnCapacity = func(old *egresswriter.Run) (*egresswriter.Run, func(), error) {
				next, rel, err := rotate(old)
				if err != nil || next == old || !next.MatchesPolicy(hash, required) {
					if rel != nil {
						rel()
					}
					next.Interrupt()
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

func (t *httpEgressTracker) close() {
	if t != nil {
		t.reverseEgressTracker.close(t.ctx)
	}
}

func (t *httpEgressTracker) refuse(w http.ResponseWriter, requestID string) bool {
	if t == nil || !t.failed {
		return false
	}
	err := newReceiptEmissionBlockedRequest(egresswriter.ErrWriterUnavailable)
	writeBlockedError(w, blockInfoFor(blockreason.ReceiptEmissionFailed, err.layer).WithRequestID(requestID), err.reason, http.StatusForbidden)
	return true
}

func (t *httpEgressTracker) incomplete() {
	if t != nil {
		t.recordIncompleteInspection()
	}
}

func (t *httpEgressTracker) check(status metrics.EgressResult) {
	if t != nil && (status == metrics.EgressUnverified || status == metrics.EgressFindingIncomplete || t.ctx.Err() != nil) {
		t.recordIncompleteInspection()
	}
}

func (t *httpEgressTracker) reject() {
	t.recordIncompleteInspection()
	t.failed = t.required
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
	if err := t.recordForward(t.ctx, id, class, rule, disposition, form, auth); err != nil {
		t.reject()
	}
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
	for _, a := range uniqueCredentialAudienceAllows(allows) {
		if t.upstream == nil || !strings.EqualFold(a.Destination, t.upstream.Hostname()) {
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

func (t *httpEgressTracker) urlResult(site httpEgressSite, result scanner.Result, blocked bool) {
	if t == nil {
		return
	}
	t.audience(site, result.CredentialAudienceAllows)
	if !result.Allowed && !scanner.IsURLInspectionLimitResult(result) && (result.Scanner == scanner.ScannerDLP || result.Scanner == scanner.ScannerCoreDLP) {
		class := ev.PatternConfigured
		if result.Scanner == scanner.ScannerCoreDLP {
			class = ev.PatternCoreFloor
		}
		t.finding(site, class, result.Scanner, blocked, ev.ByteFormOriginal)
	}
	for _, m := range result.WarnMatches {
		t.finding(site, httpPatternClass(m.PatternName), m.PatternName, blocked, ev.ByteFormOriginal)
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
		t.finding(site, reversePatternClass(matches), firstDLPPatternName(matches), blocked, form)
	}
}

func (t *httpEgressTracker) body(r BodyScanResult, blocked bool) {
	if t == nil {
		return
	}
	class := reversePatternClass(r.DLPMatches)
	form := ev.ByteFormOriginal
	if !blocked && (redactionRewriteCount(r.RedactionReport) > 0 || r.RedactedDLPOnly) {
		form = ev.ByteFormTransformed
		t.record(httpBodyTransformed, class, firstDLPPatternName(r.DLPMatches), ev.FindingRedact, form, ev.Authorization{Kind: ev.AuthorizationNone})
		if r.RedactedDLPOnly {
			return
		}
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
	status := r.EgressObservation()
	t.check(status)
	if status != metrics.EgressFinding && status != metrics.EgressFindingIncomplete {
		return
	}
	action := r.Action
	if action == "" {
		action = cfg.A2AScanning.Action
	}
	blocked := !r.Clean && (a2aResultBlocks(cfg, action, r) || action == config.ActionAsk && (site == httpA2ABody || t.transport == ev.TransportIntercept))
	class := reversePatternClass(r.DLPFindings)
	if a2aCoreFloor(r) {
		class = ev.PatternCoreFloor
	}
	t.finding(site, class, firstDLPPatternName(r.DLPFindings), blocked, ev.ByteFormOriginal)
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
	if t.ctx.Err() != nil || partitionReason == ceeJSONPartitionReasonIncomplete {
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

// Keep the same single header scan and policy as evalHeaderDLP, retaining
// matches and audience permits before they are reduced to booleans.
func (p *Proxy) evalHTTPHeaderDLP(t *httpEgressTracker, ctx context.Context, e headerDLPParams) (blocked bool, hadFinding bool, reason string, receiptErr error) {
	if t == nil {
		return p.evalHeaderDLP(ctx, e)
	}
	if !e.cfg.RequestBodyScanning.Enabled || !e.cfg.RequestBodyScanning.ScanHeaders {
		return false, false, "", nil
	}
	metricAgent := e.metricAgent
	if metricAgent == "" {
		metricAgent = e.actx.Agent()
	}
	var headerObservation httpEgressObservation
	headerCheck := p.metrics.BeginEgressCheck()
	headerResult := scanRequestHeadersWithAudience(headerObservation.withContext(ctx), e.headers, e.cfg, e.sc, e.target, e.cfg.Suppress, func(match scanner.TextDLPMatch, reason string) {
		if e.logger != nil {
			e.logger.LogDLPDropped(e.actx, match.PatternName, match.Severity, "header", reason)
		}
		p.metrics.RecordDLPDroppedMatch(match.PatternName, "header", reason)
	}, func(allows []scanner.CredentialAudienceAllow) error {
		t.audience(httpHeaders, allows)
		selected := receiptShardFromContext(ctx)
		if e.forwardHeaders {
			selected = withReceiptCredentialContext(selected, ctx)
		}
		return p.recordCredentialAudienceAllows(e.cfg, e.actx, allows, TransportForward, e.actx.Method(), e.target, e.actx.RequestID(), e.actx.Agent(), selected)
	})
	status := headerObservation.header(headerResult)
	headerCheck.Finish(status)
	t.check(status)
	if headerResult == nil {
		return false, false, "", nil
	}
	if headerResult.ScanError != "" && !bodyResultHasFinding(*headerResult) {
		return false, false, "", scanner.ErrTextDLPIncomplete
	}
	if headerResult.CredentialAudienceReceiptErr != nil {
		return false, false, "", headerResult.CredentialAudienceReceiptErr
	}
	if headerResult.Clean {
		return false, false, "", nil
	}
	action, headerHardBlock := headerDLPDecision(headerResult, e.cfg)
	patternNames := dlpMatchNames(headerResult.DLPMatches)
	bundleRules := dlpBundleRules(headerResult.DLPMatches)

	e.logger.LogHeaderDLP(e.actx, headerResult.HeaderName, action, patternNames, bundleRules, headerResult.CredentialAudienceMismatches...)
	recordHeaderDLPObservation(p.metrics, action, metricAgent, headerResult.DLPMatches)

	reason = e.reasonPrefix
	if reason == "" {
		reason = "request header contains secret"
	}
	reason = headerResult.withAudienceExplanation(reason)
	// An unfinished header scan is not forwarded, including when a finding
	// was already recorded above and the configured action would only warn.
	blocked = headerDLPStopsRequest(headerResult.ScanError, headerHardBlock, action, e.cfg.EnforceEnabled())
	t.matches(httpHeaders, headerResult.DLPMatches, blocked, ev.ByteFormOriginal)
	if blocked {
		p.metrics.RecordBlocked(e.hostname, "header_dlp", time.Since(e.start), metricAgent)
		return true, true, reason, nil
	}
	return false, true, reason, nil
}

type httpEgressKeyForFetch struct{}

// Each RoundTrip owns its trace. Installing it on the initial client request
// would also propagate its callbacks to later redirects.
type httpEgressTransport struct {
	base    http.RoundTripper
	tracker *httpEgressTracker
}

func (e httpEgressTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	req, finish := e.tracker.trackForward(r)
	defer finish()
	return e.base.RoundTrip(req)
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
	for _, a := range allows {
		if a.incomplete {
			t.incomplete()
		}
		class := ev.PatternConfigured
		for _, pattern := range a.Patterns {
			if config.IsCoreDLPPatternName(pattern) {
				class = ev.PatternCoreFloor
			}
		}
		t.record(httpIssuer, class, issuerCookieRef, ev.FindingAuthorize, ev.ByteFormOriginal, ev.Authorization{Kind: ev.AuthorizationPermit, Ref: issuerCookieRef, Origin: ev.PolicyOriginBuiltin})
	}
}
