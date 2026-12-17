// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/contract/egresswriter"
	contractruntime "github.com/luckyPipewrench/pipelock/internal/contract/runtime"
	"github.com/luckyPipewrench/pipelock/internal/destination"
	ee "github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/egressobserve"
	"github.com/luckyPipewrench/pipelock/internal/identitykey"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

const (
	argumentsSite  = ".tool_dispatch.tool_arguments.normalized.arguments"
	rawSite        = ".tool_dispatch.envelope.original.raw"
	resourceSite   = ".tool_dispatch.url.original.resource"
	splitSite      = ".tool_dispatch.tool_arguments.reassembled.split"
	sessionSite    = ".tool_dispatch.envelope.reassembled.session"
	a2aSite        = ".tool_dispatch.envelope.original.a2a"
	upstreamSite   = ".upstream_request.url.original.upstream"
	headersSite    = ".upstream_request.header.original.headers"
	a2aHeadersSite = ".upstream_request.header.original.a2a"
)

// MCPEgressRegistry binds each mode to its own dispatch and network boundaries.
func MCPEgressRegistry(mode ee.Transport) (*ee.Registry, error) {
	var sites []ee.Site
	add := func(suffix string, loc ee.Location, view ee.View, boundary ee.Boundary) {
		sites = append(sites, ee.Site{ID: ee.SiteID(string(mode) + suffix), Plane: ee.PlaneProxy, Transport: mode, Location: loc, View: view, Boundary: boundary})
	}
	add(argumentsSite, ee.LocationToolArguments, ee.ViewNormalized, ee.BoundaryToolDispatch)
	add(rawSite, ee.LocationEnvelope, ee.ViewOriginal, ee.BoundaryToolDispatch)
	add(resourceSite, ee.LocationURL, ee.ViewOriginal, ee.BoundaryToolDispatch)
	add(splitSite, ee.LocationToolArguments, ee.ViewReassembled, ee.BoundaryToolDispatch)
	add(sessionSite, ee.LocationEnvelope, ee.ViewReassembled, ee.BoundaryToolDispatch)
	add(a2aSite, ee.LocationEnvelope, ee.ViewOriginal, ee.BoundaryToolDispatch)
	switch mode {
	case ee.TransportMCPStdio:
	case ee.TransportMCPHTTPListener, ee.TransportMCPWS, ee.TransportMCPHTTPUpstream:
		add(upstreamSite, ee.LocationURL, ee.ViewOriginal, ee.BoundaryUpstreamRequest)
		if mode == ee.TransportMCPHTTPListener {
			add(headersSite, ee.LocationHeader, ee.ViewOriginal, ee.BoundaryUpstreamRequest)
			add(a2aHeadersSite, ee.LocationHeader, ee.ViewOriginal, ee.BoundaryUpstreamRequest)
		}
	default:
		return nil, errors.New("unknown MCP evidence transport")
	}
	return ee.NewRegistry(sites)
}

// MCPEgressSiteEnabled reports the configured inspection obligations independently of traffic.
func MCPEgressSiteEnabled(cfg *config.Config, site ee.Site) bool {
	switch strings.TrimPrefix(string(site.ID), string(site.Transport)) {
	case argumentsSite, rawSite, resourceSite, splitSite:
		return cfg.MCPInputScanning.Enabled
	case sessionSite:
		return cfg.CrossRequestDetection.Enabled && cfg.CrossRequestDetection.FragmentReassembly.Enabled
	case a2aSite, a2aHeadersSite:
		return cfg.A2AScanning.Enabled
	case upstreamSite:
		return true
	case headersSite:
		return cfg.RequestBodyScanning.Enabled && cfg.RequestBodyScanning.ScanHeaders
	}
	return false
}

func destinationKind(mode ee.Transport) ee.DestinationKind {
	if mode == ee.TransportMCPStdio {
		return ee.DestinationLocalProcess
	}
	return ee.DestinationNetwork
}

// AuthorizeMCPEgressDecision checks eligibility for signing only. It never
// grants permission to forward a message or relaxes the scanner verdict.
func AuthorizeMCPEgressDecision(
	reg *ee.Registry, cfg *config.Config, sc *scanner.Scanner,
	mode ee.Transport, ref string, redaction *ee.DestinationRedaction, upstream *url.URL,
) func(ee.Decision) bool {
	deny := func(ee.Decision) bool { return false }
	if cfg == nil || reg == nil || sc == nil {
		return deny
	}
	expected, err := MCPEgressRegistry(mode)
	if err != nil {
		return deny
	}
	if mode == ee.TransportMCPStdio && redaction == nil {
		result := sc.ScanTextForDLPQuiet(context.Background(), ref)
		if !result.Clean || result.Incomplete || len(result.InformationalMatches) > 0 {
			return deny
		}
	}
	if mode != ee.TransportMCPStdio {
		if upstream == nil || upstream.Hostname() == "" {
			return deny
		}
		host, hidden := MCPEgressDestination(sc, upstream)
		if redaction == nil && (hidden != nil || ref != host) {
			return deny
		}
	}
	if redaction != nil && redaction.Reason != ee.DestinationClassifiedSensitive {
		return deny
	}
	hidden := redaction != nil
	policy := ee.PersistenceBestEffort
	if cfg.FlightRecorder.RequireReceipts {
		policy = ee.PersistenceRequired
	}
	redact := cfg.Redaction.Enabled || cfg.MCPInputScanning.Action == config.ActionRedact
	permits := mcpHeaderPermits(cfg, upstream)
	return func(d ee.Decision) bool {
		if site, ok := expected.Lookup(d.SiteID); !ok || site.Transport != d.Transport || site.Location != d.Location || site.View != d.View || site.Boundary != d.Boundary {
			return false
		}
		if d.ValidateAt(reg) != nil || d.Transport != mode || d.PersistencePolicy != policy ||
			d.DestinationKind != destinationKind(mode) || d.DestinationRef != ref || (d.DestinationRedaction != nil) != hidden {
			return false
		}
		switch d.FindingDisposition {
		case ee.FindingBlock:
			return d.Authorization.Kind == ee.AuthorizationNone && d.PlannedByteForm == ee.ByteFormNone
		case ee.FindingRedact:
			return redact && d.Authorization.Kind == ee.AuthorizationNone && d.PlannedByteForm == ee.ByteFormTransformed
		case ee.FindingObserve:
			return d.Authorization.Kind == ee.AuthorizationNone && (d.PlannedByteForm == ee.ByteFormOriginal || redact && d.PlannedByteForm == ee.ByteFormTransformed)
		case ee.FindingAuthorize:
			// Only the general header scanner can verify an Authorization carrier.
			return mode == ee.TransportMCPHTTPListener && d.SiteID == ee.SiteID(string(mode)+headersSite) && d.PlannedByteForm == ee.ByteFormOriginal &&
				d.Authorization.Kind == ee.AuthorizationPermit && permits[d.Authorization.Ref] == d.Authorization.Origin
		}
		return false
	}
}

func mcpHeaderPermits(cfg *config.Config, u *url.URL) map[string]ee.PolicyOrigin {
	refs := make(map[string]ee.PolicyOrigin)
	if u == nil || (!strings.EqualFold(u.Scheme, "https") && !strings.EqualFold(u.Scheme, "wss")) {
		return refs
	}
	host := strings.ToLower(u.Hostname())
	for _, p := range append(config.CoreDLPPatterns(), cfg.DLP.Patterns...) {
		ref := mcpRuleID("audience." + p.Name)
		if p.CredentialAudienceCarrierMask&config.CredentialAudienceCarrierSignInBearer != 0 && scanner.BuiltInQualifiedAudienceHostMatches(scanner.AudienceRuleSignInBearer, host) {
			refs[mcpRuleID("audience."+p.Name+"."+scanner.AudienceRuleSignInBearer)] = ee.PolicyOriginBuiltin
		}
		if destination.MatchesDomainList(host, config.BuiltInCredentialAudienceHosts(p.Name)) {
			refs[ref] = ee.PolicyOriginBuiltin
			continue
		}
		declared := config.AppendDeclaredCredentialAudienceHosts(p.Name, p.CredentialAudienceHosts, cfg.DLP.GitHubEnterpriseHosts, cfg.DLP.GitLabHosts)
		gitHosts := config.AppendDeclaredCredentialAudienceHosts(p.Name, p.CredentialAudienceGitHosts, cfg.DLP.GitHubEnterpriseHosts, cfg.DLP.GitLabHosts)
		if refs[ref] != ee.PolicyOriginBuiltin && (destination.MatchesDomainList(host, declared) ||
			destination.MatchesDomainList(host, gitHosts) ||
			destination.MatchesDomainList(host, p.CredentialAudienceRegistryHosts)) {
			refs[ref] = ee.PolicyOriginOperator
		}
	}
	return refs
}

// mcpRuleID turns a rule/pattern label into a bounded symbolic identifier
// accepted by ee.Decision without carrying raw payload content.
func mcpRuleID(name string) string {
	name = strings.TrimSpace(strings.ToLower(name))
	if name == "" {
		return "dlp.rule"
	}
	var b strings.Builder
	b.Grow(len(name) + 4)
	if !strings.HasPrefix(name, "dlp.") && !strings.HasPrefix(name, "audience.") {
		b.WriteString("dlp.")
	}
	lastUnderscore := false
	for _, r := range name {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' || r == ':':
			b.WriteRune(r)
			lastUnderscore = false
		default:
			if !lastUnderscore && b.Len() > 0 {
				b.WriteByte('_')
				lastUnderscore = true
			}
		}
		if b.Len() >= 120 {
			break
		}
	}
	out := strings.TrimRight(b.String(), "_")
	if out == "" || out == "dlp." || out == "audience." {
		return "dlp.rule"
	}
	return out
}

// MCPEgressDestination keeps paths, user information and sensitive hosts out of receipts.
func MCPEgressDestination(sc *scanner.Scanner, u *url.URL) (string, *ee.DestinationRedaction) {
	ctx := context.Background()
	redacted := &ee.DestinationRedaction{Reason: ee.DestinationClassifiedSensitive}
	if u == nil || sc == nil {
		return "", redacted
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" || len(host) > 253 {
		return "", redacted
	}
	// Check original casing as well as the exact normalized reference.
	for _, candidate := range []string{u.Hostname(), host} {
		result := sc.ScanTextForDLPQuiet(ctx, candidate)
		if !result.Clean || result.Incomplete || len(result.InformationalMatches) != 0 {
			return "", redacted
		}
		if u.Hostname() == host {
			break
		}
	}
	if ip := destination.ParseIPLiteral(host); ip != nil {
		norm := destination.NormalizeIP(ip).String()
		if norm != "" {
			return norm, nil
		}
		return "", redacted
	}
	// Validate DNS label syntax before emitting a raw host reference.
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", redacted
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return "", redacted
			}
		}
	}
	return host, nil
}

type mcpFinding struct {
	suffix, pattern string
	auth            ee.Authorization
}

type mcpPending struct {
	ticket *egresswriter.Pending
	form   ee.ByteForm
}

// A tracker belongs to one message or to its deferred release callback.
type mcpEgressTracker struct {
	mode                                                ee.Transport
	ref                                                 string
	hidden                                              *ee.DestinationRedaction
	required                                            bool
	rotate                                              func(*egresswriter.Run) (*egresswriter.Run, func(), error)
	run                                                 *egresswriter.Run
	pins                                                map[*egresswriter.Run]func()
	findings                                            []mcpFinding
	pending                                             []mcpPending
	incomplete, transformed, redacted, admitted, closed bool
}

type mcpEgressKey struct{}

func (t *mcpEgressTracker) withContext(ctx context.Context) context.Context {
	if t == nil {
		return ctx
	}
	return context.WithValue(ctx, mcpEgressKey{}, t)
}

func egressTracker(ctx context.Context) *mcpEgressTracker {
	if ctx == nil {
		return nil
	}
	t, _ := ctx.Value(mcpEgressKey{}).(*mcpEgressTracker)
	return t
}

func (o MCPProxyOpts) beginEgress() *mcpEgressTracker {
	if o.EgressEvidenceRun == nil {
		return nil
	}
	t := &mcpEgressTracker{
		mode:     o.EgressEvidenceTransport,
		ref:      o.EgressEvidenceDestRef,
		hidden:   o.EgressEvidenceDestRedaction,
		required: o.requireReceipts(),
		rotate:   o.EgressEvidenceRotate,
		pins:     make(map[*egresswriter.Run]func()),
	}
	for range 4 {
		r := o.EgressEvidenceRun.Load()
		if r == nil {
			break
		}
		release, ok := r.BeginUse()
		if !ok {
			continue
		}
		if hash := o.receiptPolicyHash(); hash != "" && !r.MatchesPolicy(hash, t.required) {
			r.Interrupt()
			release()
			break
		}
		t.run = r
		t.pins[r] = release
		return t
	}
	o.EgressEvidenceRun.Load().Interrupt()
	return t
}

// scanInputSplit preserves the producing view before the raw fallback can
// merge more matches. The final verdict also carries inspection-limit flags.
func scanInputSplit(ctx context.Context, raw []byte, joined string, sc *scanner.Scanner, initial scanner.TextDLPResult, method string) (scanner.TextDLPResult, bool, string) {
	result, partial := scanSplitSecret(ctx, raw, joined, sc, initial)
	view := rawSite
	if len(result.Matches)+len(result.InformationalMatches) > len(initial.Matches)+len(initial.InformationalMatches) {
		view = splitSite
	} else if method == methodToolsCall {
		view = argumentsSite
	}
	return result, partial, view
}

func (t *mcpEgressTracker) observeInput(view *string, final *InputVerdict) {
	if t != nil {
		t.observe(*view, mcpInputObservation(*final, true), final.Matches)
	}
}

func (t *mcpEgressTracker) observe(suffix string, status metrics.EgressResult, matches []scanner.TextDLPMatch) {
	if t == nil {
		return
	}
	if status == metrics.EgressUnverified || status == metrics.EgressFindingIncomplete {
		t.incomplete = true
	}
	if status != metrics.EgressFinding && status != metrics.EgressFindingIncomplete {
		return
	}
	pattern := "dlp." + strings.TrimPrefix(suffix, ".")
	for _, m := range matches {
		if found, _ := mcpEgressMatches([]scanner.TextDLPMatch{m}); found {
			pattern = m.PatternName
			if config.IsCoreDLPPatternName(pattern) {
				break
			}
		}
	}
	t.add(mcpFinding{suffix: suffix, pattern: pattern, auth: ee.Authorization{Kind: ee.AuthorizationNone}})
}

func (t *mcpEgressTracker) add(f mcpFinding) {
	for _, prev := range t.findings {
		if prev == f {
			return
		}
	}
	t.findings = append(t.findings, f)
}

func (t *mcpEgressTracker) audience(allows []scanner.CredentialAudienceAllow) {
	if t == nil {
		return
	}
	for _, a := range allows {
		origin := ee.PolicyOriginOperator
		ref := "audience." + a.PatternName
		if a.QualifiedRule == scanner.AudienceRuleSignInBearer {
			origin = ee.PolicyOriginBuiltin
			ref += "." + a.QualifiedRule
		} else if destination.MatchesDomainList(a.Destination, config.BuiltInCredentialAudienceHosts(a.PatternName)) {
			origin = ee.PolicyOriginBuiltin
		}
		t.add(mcpFinding{suffix: headersSite, pattern: a.PatternName, auth: ee.Authorization{Kind: ee.AuthorizationPermit, Origin: origin, Ref: mcpRuleID(ref)}})
	}
}

func (t *mcpEgressTracker) decision(f mcpFinding, action string, forward bool) ee.Decision {
	site, _ := t.run.Registry().Lookup(ee.SiteID(string(t.mode) + f.suffix))
	d := ee.Decision{
		Version:              ee.ContractVersion,
		ActionID:             action,
		DecisionID:           receiptcontent.NewGeneratedID().String(),
		SiteID:               site.ID,
		Plane:                site.Plane,
		Transport:            site.Transport,
		Location:             site.Location,
		View:                 site.View,
		Boundary:             site.Boundary,
		Phase:                ee.PhaseIntent,
		DestinationKind:      destinationKind(t.mode),
		DestinationRef:       t.ref,
		DestinationRedaction: t.hidden,
		RuleID:               mcpRuleID(f.pattern),
		PatternClass:         ee.PatternConfigured,
		Authorization:        f.auth,
	}
	if config.IsCoreDLPPatternName(f.pattern) {
		d.PatternClass = ee.PatternCoreFloor
	}
	switch {
	case !forward:
		d.FindingDisposition = ee.FindingBlock
		d.PlannedByteForm = ee.ByteFormNone
		d.Authorization = ee.Authorization{Kind: ee.AuthorizationNone}
	case f.auth.Kind == ee.AuthorizationPermit:
		d.FindingDisposition = ee.FindingAuthorize
		d.PlannedByteForm = ee.ByteFormOriginal
	case t.redacted && (f.suffix == argumentsSite || f.suffix == splitSite || f.suffix == rawSite):
		d.FindingDisposition = ee.FindingRedact
		d.PlannedByteForm = ee.ByteFormTransformed
	default:
		d.FindingDisposition = ee.FindingObserve
		d.PlannedByteForm = ee.ByteFormOriginal
		if t.transformed && d.Boundary == ee.BoundaryToolDispatch {
			d.PlannedByteForm = ee.ByteFormTransformed
		}
	}
	return d
}

func (t *mcpEgressTracker) before(ctx context.Context, d ee.Decision) bool {
	for attempt := 0; ; attempt++ {
		ticket, err := t.run.BeforeRotatable(ctx, d)
		if ticket != nil && err == nil {
			t.pending = append(t.pending, mcpPending{ticket, d.PlannedByteForm})
			return true
		}
		if !errors.Is(err, egresswriter.ErrWriterCapacity) || t.rotate == nil || attempt >= 4 || ctx.Err() != nil {
			break
		}
		next, release, err := t.rotate(t.run)
		if err != nil || release == nil || !t.run.SamePolicy(next) || t.pins[next] != nil {
			if release != nil {
				release()
			}
			break
		}
		t.run = next
		t.pins[next] = release
	}
	t.run.Interrupt()
	return false
}

// Collect observations during scanning. Admit only once the policy has
// selected the actual outgoing bytes, before the first possible write.
func (t *mcpEgressTracker) admit(ctx context.Context, forward bool) bool {
	if t == nil {
		return true
	}
	if t.closed || t.admitted {
		return false
	}
	t.admitted = true
	if t.run == nil {
		return !t.required
	}
	if err := t.run.HealthError(); err != nil && !errors.Is(err, egresswriter.ErrWriterCapacity) {
		t.run.Interrupt()
		if t.required {
			return false
		}
	}
	if len(t.findings) == 0 {
		return true
	}
	action := receiptcontent.NewGeneratedID().String()
	for _, f := range t.findings {
		if !t.before(ctx, t.decision(f, action, forward)) && t.required {
			return false
		}
	}
	return true
}

func (t *mcpEgressTracker) close() {
	if t == nil || t.closed {
		return
	}
	if !t.admitted {
		t.admit(context.Background(), false)
	}
	t.finish(false, false)
}

func (t *mcpEgressTracker) finish(attempted, written bool) {
	if t == nil || t.closed {
		return
	}
	t.closed = true
	if attempted && (!written || t.incomplete) {
		for r := range t.pins {
			r.Interrupt()
		}
	}
	for _, p := range t.pending {
		out := ee.Outcome{Release: ee.ReleaseNone, ByteForm: ee.ByteFormNone}
		if written {
			out.Release = ee.ReleaseComplete
			out.ByteForm = p.form
		} else if attempted {
			out.Release = ee.ReleaseUnknown
			out.ByteForm = ee.ByteFormUnknown
		}
		_ = p.ticket.Finish(context.Background(), out)
	}
	for _, release := range t.pins {
		release()
	}
}

func (t *mcpEgressTracker) httpContext(ctx context.Context) (context.Context, func() bool) {
	if t == nil {
		return ctx, nil
	}
	return observeMCPHTTPWrite(ctx)
}

func (t *mcpEgressTracker) do(client *http.Client, r *http.Request) (*http.Response, error) {
	if t == nil {
		return client.Do(r)
	}
	ctx, wrote := observeMCPHTTPWrite(r.Context())
	resp, err := client.Do(r.WithContext(ctx))
	t.finish(true, wrote())
	return resp, err
}

// session records the exact atomic fragment batch. Reading the buffer after
// ceeRecordMCP would race later requests and lose warn-only matches. Keep
// entropy accounting in the original gate and pin both to the same snapshot.
func (t *mcpEgressTracker) session(opts ceeRecordMCPOptions) string {
	if t == nil || opts.cee == nil {
		return ceeRecordMCP(opts)
	}
	tracker, buffer, m, ceeCfg, release := opts.cee.snapshot()
	defer release()
	opts.cee = &CEEDeps{Tracker: tracker, Metrics: m, Config: &ceeCfg}
	if buffer == nil || !ceeCfg.FragmentReassembly.Enabled {
		return ceeRecordMCP(opts)
	}
	fragmentPayloads := opts.fragmentPayloads
	inspectionMode, partitionFallbackReason := "raw", ""
	if fragmentPayloads == nil {
		fragmentPayloads, partitionFallbackReason = mcpCEEFragmentPayloads(opts.frame)
		if partitionFallbackReason == "" && opts.frame.IsToolsCall() {
			inspectionMode = "partitioned"
		}
		if partitionFallbackReason != "" {
			t.incomplete = true
			if m != nil {
				m.RecordCrossRequestJSONPartitionFallback(partitionFallbackReason)
			}
		}
	}
	opts.fragmentPayloads = fragmentPayloads
	if reason := ceeRecordMCP(opts); reason != "" {
		if opts.fallbackReason != nil {
			*opts.fallbackReason = partitionFallbackReason
		}
		return reason
	}
	identity := identitykey.NewMCPCEEIdentity(opts.sessionKey)

	if opts.inspectionMode != nil {
		*opts.inspectionMode = inspectionMode
	}
	if opts.fallbackReason != nil {
		*opts.fallbackReason = partitionFallbackReason
	}
	seenSingletonFindings := make(map[string]struct{})
	seenArgumentFindings := make(map[string]struct{})
	var paths []string
	var appends []scanner.FragmentAppend
	for _, path := range mcpCEEFragmentPayloadPaths(fragmentPayloads) {
		payload := fragmentPayloads[path]
		if len(payload) == 0 {
			continue
		}
		fragmentKey := mcpCEEFragmentSessionKey(opts.sessionKey, path)
		// Every stream this frame opens belongs to one logical identity and
		// shares that identity's single ledger slot. Charging the ledger per
		// stream made an ordinary one-argument call cost two slots, so a
		// small max_sessions denied a first call outright, and let one
		// client's streams crowd out unrelated clients.
		// Capacity exhaustion always blocks, regardless of the configured
		// cross-request action, because the request is no longer inspectable.
		// Argument streams are the class whose cardinality the frame
		// chooses, so they share one byte budget. The raw-frame fallback
		// stream keeps its own cap: a session accumulates both over time,
		// and a large raw frame sharing the budget would evict the small
		// argument evidence a split secret is reassembled from.
		budgetGroup := fragmentKey
		if path != "" {
			budgetGroup = opts.sessionKey + mcpCEEArgumentStreamSuffix
		}
		paths = append(paths, path)
		appends = append(appends, scanner.FragmentAppend{
			Group:           identity.Stream(strings.TrimPrefix(budgetGroup, opts.sessionKey)),
			Stream:          identity.Stream(strings.TrimPrefix(fragmentKey, opts.sessionKey)),
			Payload:         payload,
			SourceRequestID: captureRPCID(opts.frame.ID),
		})
	}
	var fragmentCheck metrics.EgressCheck
	if len(appends) > 0 {
		fragmentCheck = m.BeginEgressCheck()
	}
	appendResult, streamMatches := buffer.AppendAndScanOwnedBatch(context.Background(), identity, appends, opts.sc)
	status := egressobserve.Fragments(appendResult, streamMatches, len(appends), opts.sc == nil)
	fragmentCheck.Finish(status)
	if len(appends) > 0 {
		var matches []scanner.TextDLPMatch
		for _, stream := range streamMatches {
			for _, hit := range stream {
				if !hit.IsInspectionLimit() {
					matches = append(matches, scanner.TextDLPMatch{PatternName: hit.PatternName})
				}
			}
		}
		t.observe(sessionSite, status, matches)
	}
	for i, path := range paths {
		payload := fragmentPayloads[path]
		if appendResult.OwnerMismatch {
			if m != nil {
				m.RecordCrossRequestFragmentOwnerMismatch()
			}
			// Names no tunable: no configuration permits joining two
			// identities' fragments.
			reason := "cross-request fragment stream belongs to another identity; request cannot be safely inspected"
			_, _ = fmt.Fprintf(opts.logW, "pipelock: CEE: %s (session=%s)\n", reason, opts.sessionKey)
			if opts.denialAudit != nil {
				*opts.denialAudit = mcpCeeOwnerDenialAudit()
			}
			if opts.blockKind != nil {
				*opts.blockKind = ceeBlockKindOwnerMismatch
			}
			return ceeOwnerMismatchClientReason
		}
		if appendResult.CapacityExceeded {
			if m != nil {
				m.RecordCrossRequestFragmentCapacityExceeded()
			}
			reason := "cross-request fragment session capacity exhausted; request cannot be safely inspected; increase cross_request_detection.fragment_reassembly.max_sessions or reduce active sessions"
			_, _ = fmt.Fprintf(opts.logW, "pipelock: CEE: %s (session=%s)\n", reason, opts.sessionKey)
			if opts.denialAudit != nil {
				*opts.denialAudit = mcpCeeCapacityDenialAudit()
			}
			if opts.blockKind != nil {
				*opts.blockKind = ceeBlockKindSessionCapacity
			}
			return ceeCapacityBlockClientReason
		}
		matches := streamMatches[i]
		if len(matches) > 0 {
			primary := matches[0]
			inspectionLimit := scanner.HasFragmentInspectionLimit(matches)
			if inspectionLimit {
				for _, match := range matches {
					if match.IsInspectionLimit() {
						primary = match
						break
					}
				}
			}
			// A core credential in this window is the finding the receipt
			// and operator log name, unless an inspection limit already
			// forced the refusal.
			coreFragment := scanner.HasCoreFragmentMatch(matches)
			if !inspectionLimit && coreFragment {
				for _, match := range matches {
					if config.IsCoreDLPPatternName(match.PatternName) {
						primary = match
						break
					}
				}
			}
			findingKey, kind := mcpCEEFragmentFindingKey(path, payload, primary.PatternName)
			// An earlier non-core copy in this frame must not hide a core
			// credential that completed in the same window.
			if !inspectionLimit && !coreFragment && mcpCEEFragmentFindingAlreadyRecorded(kind, findingKey, seenSingletonFindings, seenArgumentFindings) {
				continue
			}
			if m != nil {
				m.RecordCrossRequestDLPMatch()
			}
			operatorReason := fmt.Sprintf("cross-request fragment DLP match: %s; remove the secret from tool arguments, or lower cross_request_detection.fragment_reassembly.max_buffer_bytes for a narrower window (reduces protection against long chunk sequences)", primary.PatternName)
			switch {
			case inspectionLimit && primary.PatternName == scanner.UninspectableEncodedContentPattern:
				operatorReason = scanner.DecodeFragmentLimitOperatorReason
			case inspectionLimit:
				operatorReason = fmt.Sprintf("cross-request fragment refused: %s; reduce nesting or number size in the JSON tool arguments at their source (typed JSON number and depth limits are fixed)", primary.PatternName)
			case coreFragment:
				operatorReason = fmt.Sprintf("cross-request fragment DLP match: %s; core pattern cannot be downgraded", primary.PatternName)
			}
			_, _ = fmt.Fprintf(opts.logW, "pipelock: CEE: %s (session=%s)\n", operatorReason, opts.sessionKey)
			// Audit mode observes an ordinary configured block. A
			// reassembled core credential stays refused in every mode.
			blockFragment := inspectionLimit || coreFragment ||
				(ceeCfg.Action == config.ActionBlock && !opts.audit)
			if blockFragment {
				if opts.matchedPattern != nil {
					*opts.matchedPattern = primary.PatternName
				}
				if opts.contributors != nil {
					*opts.contributors = captureCEEContributors(primary.Contributors)
				}
				if opts.denialAudit != nil {
					*opts.denialAudit = mcpCEEFragmentDenialAudit(operatorReason)
					switch {
					case inspectionLimit && primary.PatternName == scanner.UninspectableEncodedContentPattern:
						*opts.denialAudit = mcpCeeFragmentDecodeLimitDenialAudit()
					case inspectionLimit:
						*opts.denialAudit = mcpCeeFragmentLimitDenialAudit()
					}
				}
				return ceeFragmentBlockClientReason
			}
			// Warn mode: emit structured anomaly event for audit trail.
			if opts.logger != nil {
				opts.logger.LogAnomaly(mustMCPAuditContext(opts.logger, "CEE", "mcp-input"), "cross_request_fragment", operatorReason, 0)
			}
		}
	}
	return ""
}

// upstreamGate retains the URL trace for the signed path. Evaluate the live
// contract only after the existing metadata floor and no-contract fallback.
// A second scan would debit the URL rate limit twice.
func (t *mcpEgressTracker) upstreamGate(ctx context.Context, raw, method string, opts MCPProxyOpts) (mcpContractGateOutput, error) {
	if t == nil {
		return evaluateMCPUpstreamGateForMethod(ctx, raw, method, opts)
	}
	loader := opts.contractLoader()
	sc := opts.scanner()
	if sc == nil {
		t.incomplete = true
		return evaluateMCPUpstreamGateForMethod(ctx, raw, method, opts)
	}
	target := mcpUpstreamGateURL(raw)
	check := opts.Metrics.BeginEgressCheck()
	result := sc.Scan(ctx, target)
	status := egressobserve.URL(result)
	check.Finish(status)
	t.observe(upstreamSite, status, nil)
	matched := !result.Allowed
	if (!matched || result.Scanner != scanner.ScannerSSRFMetadata) && (loader == nil || loader.Current() == nil) {
		return mcpContractGateOutput{
			Verdict:       config.ActionAllow,
			LiveVerdict:   config.ActionAllow,
			PolicySources: []string{contractruntime.PolicySourceScanner},
			WinningSource: contractruntime.WinningSourceScanner,
		}, nil
	}
	verdict := config.ActionAllow
	if matched {
		verdict = config.ActionBlock
	}
	out, err := evaluateMCPHTTPGate(mcpHTTPGateInput{
		opts:             opts,
		targetURL:        target,
		method:           method,
		effectiveAction:  mcpContractURLAction,
		scannerVerdict:   verdict,
		scannerMatched:   matched,
		killSwitchActive: opts.KillSwitch != nil && opts.KillSwitch.IsActive(),
	})
	if err == nil && out.Verdict == config.ActionBlock && out.WinningSource == contractruntime.WinningSourceScanner && matched {
		out.upstreamDenial = mcpInputBlockAudit(InputVerdict{URLFindings: []scanner.Result{result}})
	}
	return out, err
}

// HTTP startup checks cannot release bytes. Only a refusal is terminal;
// accepted URLs are checked again on each request.
func mcpStartupGate(ctx context.Context, raw string, opts MCPProxyOpts) (mcpContractGateOutput, error) {
	t := opts.beginEgress()
	defer t.close()
	out, err := t.upstreamGate(ctx, raw, http.MethodPost, opts)
	if err == nil && out.Verdict != config.ActionBlock {
		t.finish(false, false)
	}
	return out, err
}

// Inspect the actual outgoing headers, including operator-pinned values.
// An audience match here cannot override an earlier listener refusal.
func (t *mcpEgressTracker) outgoingHeaders(r *http.Request, sc *scanner.Scanner) bool {
	if t == nil {
		return true
	}
	for name, values := range r.Header {
		for _, value := range values {
			result := sc.ScanTextForDLPQuiet(r.Context(), value)
			remaining, allows := sc.FilterHTTPHeaderDLPMatches(result.Matches, r.URL.String(), name, value, r.Method)
			t.audience(allows)
			result.Matches = remaining
			if len(allows) > 0 {
				result.Clean = len(remaining) == 0 && result.Err() == nil
			}
			t.observe(headersSite, egressobserve.Text(result), result.Findings())
		}
	}
	return t.admit(r.Context(), true)
}
