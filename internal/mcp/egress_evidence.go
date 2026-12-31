// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/contract/egresswriter"
	"github.com/luckyPipewrench/pipelock/internal/destination"
	ee "github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/egressobserve"
	"github.com/luckyPipewrench/pipelock/internal/extract"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

const (
	// A cancelled caller and an unavailable evidence writer both stop a
	// send before it starts. Keep those reasons distinct across transports.
	mcpEvidenceCanceledReason = "egress_evidence_canceled"
	mcpEvidenceRefusedReason  = "egress_evidence_refused"

	mcpSigV4ExemptionRef = "exemption.sigv4"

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
	inputAction := cfg.MCPInputScanning.Action
	redact := cfg.Redaction.Enabled || inputAction == config.ActionRedact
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
			suffix := strings.TrimPrefix(string(d.SiteID), string(mode))
			return redact && (suffix == argumentsSite || suffix == splitSite || suffix == rawSite) &&
				d.Authorization.Kind == ee.AuthorizationNone && d.PlannedByteForm == ee.ByteFormTransformed
		case ee.FindingObserve:
			if d.Authorization.Kind != ee.AuthorizationNone {
				return false
			}
			if d.PlannedByteForm == ee.ByteFormOriginal {
				return true
			}
			return redact && d.Boundary == ee.BoundaryToolDispatch && d.PlannedByteForm == ee.ByteFormTransformed
		case ee.FindingAuthorize:
			// Only the general header scanner can verify an Authorization carrier.
			return !hidden && d.DestinationRedaction == nil &&
				mode == ee.TransportMCPHTTPListener && d.SiteID == ee.SiteID(string(mode)+headersSite) && d.PlannedByteForm == ee.ByteFormOriginal &&
				d.Authorization.Kind == ee.AuthorizationPermit && permits[d.Authorization.Ref] == d.Authorization.Origin
		case ee.FindingExempt:
			// The real upstream is checked even when the record withholds its name.
			return mode == ee.TransportMCPHTTPListener &&
				d.SiteID == ee.SiteID(string(mode)+headersSite) && d.Location == ee.LocationHeader &&
				d.PatternClass == ee.PatternCoreFloor && d.RuleID == mcpRuleID(mcpSigV4ExemptionRef) &&
				d.Authorization.Kind == ee.AuthorizationExemption && d.Authorization.Origin == ee.PolicyOriginBuiltin &&
				d.Authorization.Ref == mcpSigV4ExemptionRef && d.PlannedByteForm == ee.ByteFormOriginal &&
				upstream != nil && strings.EqualFold(upstream.Scheme, "https") && scanner.IsAWSEndpointHost(upstream.Hostname())
		}
		return false
	}
}

func mcpHeaderPermits(cfg *config.Config, u *url.URL) map[string]ee.PolicyOrigin {
	refs := make(map[string]ee.PolicyOrigin)
	if u == nil || !strings.EqualFold(u.Scheme, "https") {
		return refs
	}
	host := strings.ToLower(u.Hostname())
	patterns := make([]config.DLPPattern, 0, len(config.CoreDLPPatterns())+len(cfg.DLP.Patterns))
	patterns = append(patterns, config.CoreDLPPatterns()...)
	patterns = append(patterns, cfg.DLP.Patterns...)
	for _, p := range patterns {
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
	run    *egresswriter.Run
}

type intentResult struct {
	ticket *egresswriter.Pending
	err    error
}

// A tracker belongs to one message or to its deferred release callback.
type mcpEgressTracker struct {
	mode                                                ee.Transport
	ref                                                 string
	hidden                                              *ee.DestinationRedaction
	required                                            bool
	rotate                                              func(context.Context, *egresswriter.Run) (*egresswriter.Run, func(), error)
	active                                              *atomic.Pointer[egresswriter.Run]
	run                                                 *egresswriter.Run
	pins                                                map[*egresswriter.Run]func()
	findings                                            []mcpFinding
	pending                                             []mcpPending
	incomplete, transformed, redacted, admitted, closed bool
	// A cancelled send may still have one intent settling on the writer's
	// budget. Keep its run pinned until any late ticket is closed unsent.
	late      <-chan intentResult
	cancelled bool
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
		active:   o.EgressEvidenceRun,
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

// mcpToolsCallArgFlags walks a decoded JSON-RPC envelope in the exact
// sorted-key order used by extract.AllStringsFromJSONResult and
// jsonrpc.ExtractStringsWithVersion, returning positional flags marking which
// extracted entries originate structurally inside root params.arguments.
func mcpToolsCallArgFlags(raw json.RawMessage) (allInArgs, valInArgs []bool) {
	if !json.Valid(raw) {
		return nil, nil
	}
	var parsed any
	if err := extract.DecodeJSON(raw, &parsed); err != nil {
		return nil, nil
	}
	var visit func(v any, depth int, inParams, inArgs bool)
	visit = func(v any, depth int, inParams, inArgs bool) {
		if depth > extract.MaxExtractDepth {
			return
		}
		switch val := v.(type) {
		case string:
			allInArgs = append(allInArgs, inArgs)
			valInArgs = append(valInArgs, inArgs)
		case json.Number, bool:
			allInArgs = append(allInArgs, inArgs)
		case []any:
			for _, item := range val {
				visit(item, depth+1, false, inArgs)
			}
		case map[string]any:
			keys := make([]string, 0, len(val))
			for k := range val {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				allInArgs = append(allInArgs, inArgs)
				childInParams := depth == 0 && k == "params"
				childInArgs := inArgs || (inParams && k == "arguments")
				visit(val[k], depth+1, childInParams, childInArgs)
			}
		}
	}
	visit(parsed, 0, false, false)
	return allInArgs, valInArgs
}

// mcpJoinedFindingsInArguments reports whether every non-limit finding in
// initial maps strictly to positional tokens structurally inside
// params.arguments (excluding method, request ID, and envelope fields outside
// params.arguments).
func mcpJoinedFindingsInArguments(strs []string, baseCount int, allInArgs []bool, res scanner.TextDLPResult) bool {
	if len(allInArgs) != baseCount || baseCount == 0 {
		return false
	}
	findings := res.Findings()
	if len(findings) == 0 {
		return false
	}
	// Compute byte offsets of each strs[i] inside normalize.ForDLP(joinStrings(strs)).
	// ForDLP removes C0 control characters including '\n', so normalized tokens
	// concatenate directly.
	type tokenRange struct {
		start, end int
		idx        int
	}
	ranges := make([]tokenRange, 0, len(strs))
	pos := 0
	for i, s := range strs {
		end := pos + len(normalize.ForDLP(s))
		ranges = append(ranges, tokenRange{start: pos, end: end, idx: i})
		pos = end
	}
	matchedAny := false
	for _, m := range findings {
		if m.IsInspectionLimit() {
			continue
		}
		span := m.Span()
		if span.ViewLabel != scanner.ViewDLPNormalized {
			continue
		}
		matchedAny = true
		if span.ByteStart < 0 || span.ByteEnd <= span.ByteStart || span.ByteEnd > pos {
			return false
		}
		overlapped := false
		for _, r := range ranges {
			if r.end <= span.ByteStart || r.start >= span.ByteEnd {
				continue
			}
			overlapped = true
			if r.idx >= baseCount || !allInArgs[r.idx] {
				return false
			}
		}
		if !overlapped {
			return false
		}
	}
	return matchedAny
}

func mcpIndicesAllInArguments(indices []int, valInArgs []bool, valCount int) bool {
	if len(indices) == 0 || len(valInArgs) != valCount {
		return false
	}
	for _, idx := range indices {
		if idx < 0 || idx >= len(valInArgs) || !valInArgs[idx] {
			return false
		}
	}
	return true
}

// inputSplitViews keeps the original source-ordered atoms from the same
// extraction as the joined scan. Appended method and ID copies belong only
// to the joined view. The split pass still extracts sorted string values
// separately to preserve its indices and protocol version handling.
type inputSplitViews struct {
	raw       []byte
	joined    string
	atoms     []extract.DLPAtom
	method    string
	strs      []string
	baseCount int
}

// scanInputSplit preserves the producing view before the raw fallback can
// merge more matches. The final verdict also carries inspection-limit flags.
func scanInputSplit(ctx context.Context, sc *scanner.Scanner, initial scanner.TextDLPResult, v inputSplitViews) (scanner.TextDLPResult, bool, string, []bool, bool) {
	var allInArgs, valInArgs []bool
	if v.method == methodToolsCall {
		allInArgs, valInArgs = mcpToolsCallArgFlags(v.raw)
	}
	result, partial, splitInArgs, splitCoreDLP := scanSplitSecretWithProvenance(ctx, v.raw, v.joined, v.atoms, sc, initial, valInArgs)
	view := rawSite
	initialCount := len(initial.Matches) + len(initial.InformationalMatches)
	initialInArgs := initialCount == 0 || mcpJoinedFindingsInArguments(v.strs, v.baseCount, allInArgs, initial)
	if len(result.Matches)+len(result.InformationalMatches) > initialCount {
		if v.method == methodToolsCall && splitInArgs && initialInArgs {
			view = splitSite
		}
	} else if v.method == methodToolsCall && initialCount > 0 && initialInArgs {
		view = argumentsSite
	}
	return result, partial, view, allInArgs, splitCoreDLP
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

// sigV4Header records the built-in allowance for an AWS signature sent to AWS.
// The listener scan and the outgoing scan both see the header; it counts once.
func (t *mcpEgressTracker) sigV4Header() {
	if t != nil {
		t.add(mcpFinding{suffix: headersSite, pattern: mcpSigV4ExemptionRef, auth: ee.Authorization{Kind: ee.AuthorizationExemption, Origin: ee.PolicyOriginBuiltin, Ref: mcpSigV4ExemptionRef}})
	}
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
	decisionID := receiptcontent.NewGeneratedID().String()
	if decisionID == action {
		decisionID = receiptcontent.NewGeneratedID().String()
	}
	d := ee.Decision{
		Version:              ee.ContractVersion,
		ActionID:             action,
		DecisionID:           decisionID,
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
	if f.pattern == mcpSigV4ExemptionRef || config.IsCoreDLPPatternName(f.pattern) {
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
	case f.auth.Kind == ee.AuthorizationExemption:
		d.FindingDisposition = ee.FindingExempt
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

// before records one intent. When cancelSafe is true (gating an outgoing
// message before any bytes leave), a request cancelled before any durable
// append begins is refused without marking any run's evidence as lost: the
// message is never sent, and the interrupt is sticky, so it would otherwise
// fail every later request on that run.
func (t *mcpEgressTracker) before(ctx context.Context, d ee.Decision, cancelSafe bool) (recorded, cancelled bool) {
	for attempt := 0; ; attempt++ {
		if cancelSafe && ctx != nil && ctx.Err() != nil {
			return false, true
		}
		var (
			ticket *egresswriter.Pending
			err    error
		)
		if cancelSafe {
			if ctx == nil || ctx.Done() == nil {
				ticket, err = t.run.BeforeRotatableCancelable(ctx, d)
			} else {
				run := t.run
				done := make(chan intentResult, 1)
				go func() {
					p, e := run.BeforeRotatableCancelable(ctx, d)
					done <- intentResult{p, e}
				}()
				select {
				case res := <-done:
					ticket, err = res.ticket, res.err
				case <-ctx.Done():
					t.late = done
					return false, true
				}
			}
		} else {
			ticket, err = t.run.BeforeRotatable(ctx, d)
		}
		if ticket != nil && err == nil {
			t.pending = append(t.pending, mcpPending{ticket, d.PlannedByteForm, t.run})
			if cancelSafe && ctx != nil && ctx.Err() != nil {
				return false, true
			}
			return true, false
		}
		if cancelSafe && err != nil && ctx != nil && ctx.Err() != nil && errors.Is(err, ctx.Err()) {
			return false, true
		}
		if !errors.Is(err, egresswriter.ErrWriterCapacity) || t.rotate == nil || attempt >= 4 {
			break
		}
		next, release, err := t.rotate(ctx, t.run)
		if err != nil || release == nil || !t.run.SamePolicy(next) || t.pins[next] != nil {
			if release != nil {
				release()
			}
			if cancelSafe && err != nil && ctx != nil && ctx.Err() != nil && errors.Is(err, ctx.Err()) {
				return false, true
			}
			break
		}
		t.run = next
		t.pins[next] = release
	}
	t.run.Interrupt()
	return false, false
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
	if err := t.run.HealthError(); err != nil && retiredRunError(err, t.run) && !t.repinActive() {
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
		recorded, cancelled := t.before(ctx, t.decision(f, action, forward), forward)
		if cancelled {
			t.cancelled = true
			return false
		}
		if !recorded && t.required {
			return false
		}
	}
	return true
}

// retiredRunError reports whether a run's health error leaves it unusable. A
// full run is still usable because rotation can continue it, unless it was also
// interrupted: the writer reports capacity before the interruption, so an
// interrupted full run would otherwise look healthy.
func retiredRunError(err error, run *egresswriter.Run) bool {
	return !errors.Is(err, egresswriter.ErrWriterCapacity) || run.Interrupted()
}

// repinActive moves a tracker whose pinned run was retired onto the published
// run when both share one policy and the published run is healthy. A held
// approval can outlive its run: capacity rotation retires the run, and the
// drain budget interrupts it while the call waits. The approved call keeps its
// scan-time findings and is recorded on the replacement; with no compatible
// healthy run the caller still refuses.
func (t *mcpEgressTracker) repinActive() bool {
	if t.active == nil {
		return false
	}
	cur := t.active.Load()
	if cur == nil || cur == t.run || !t.run.SamePolicy(cur) {
		return false
	}
	if err := cur.HealthError(); err != nil && retiredRunError(err, cur) {
		return false
	}
	if t.pins[cur] == nil {
		release, ok := cur.BeginUse()
		if !ok {
			return false
		}
		t.pins[cur] = release
	}
	t.run = cur
	return true
}

func (t *mcpEgressTracker) close() {
	t.closeWithin(nil)
}

// closeWithin settles an unsent message without waiting past wait for the
// outcome appends. A bounded caller, such as discovery with its acquisition
// deadline, must not stay blocked behind a stalled evidence store. The pins stay
// held until the appends settle.
func (t *mcpEgressTracker) closeWithin(wait <-chan struct{}) {
	if t == nil || t.closed {
		return
	}
	if !t.admitted {
		t.admit(context.Background(), false)
	}
	t.finishWithin(wait, false, false)
}

func (t *mcpEgressTracker) finish(attempted, written bool) {
	t.finishWithin(nil, attempted, written)
}

// finishWithin settles every pending intent and releases the run pins. When
// wait is non-nil the caller stops waiting for the outcome appends once wait
// closes. The appends keep their own writer timeout and the pins stay held
// until they settle, so the run reports the interval as unconfirmed until
// then; a failed append still interrupts the run.
func (t *mcpEgressTracker) finishWithin(wait <-chan struct{}, attempted, written bool) {
	if t == nil || t.closed {
		return
	}
	t.closed = true
	if t.incomplete {
		for r := range t.pins {
			r.Interrupt()
		}
	}
	pending, late := t.pending, t.late
	pins, lateRun := maps.Clone(t.pins), t.run
	finalize := func() {
		// Intents settle oldest run first, and each run is released once its
		// own are settled. A replacement can't hold back the run it replaced.
		left := make(map[*egresswriter.Run]int, len(pins))
		for _, p := range pending {
			left[p.run]++
		}
		if late != nil {
			left[lateRun]++
		}
		settled := func(run *egresswriter.Run) {
			left[run]--
			if release := pins[run]; release != nil && left[run] <= 0 {
				delete(pins, run)
				release()
			}
		}
		for run := range pins {
			if left[run] == 0 {
				settled(run)
			}
		}
		for _, p := range pending {
			out := ee.Outcome{Release: ee.ReleaseNone, ByteForm: ee.ByteFormNone}
			if written {
				out.Release = ee.ReleaseComplete
				out.ByteForm = p.form
			} else if attempted {
				out.Release = ee.ReleaseUnknown
				out.ByteForm = ee.ByteFormUnknown
			}
			_ = p.ticket.Finish(context.Background(), out)
			settled(p.run)
		}
		if late == nil {
			return
		}
		if res := <-late; res.ticket != nil {
			_ = res.ticket.Finish(context.Background(), ee.Outcome{Release: ee.ReleaseNone, ByteForm: ee.ByteFormNone})
		}
		settled(lateRun)
	}
	if late != nil || t.cancelled {
		// The caller is gone and nothing was sent. Settle in the background;
		// the run stays pinned until every outcome is written.
		go finalize()
		return
	}
	if wait == nil || len(pending) == 0 {
		finalize()
		return
	}
	finalized := make(chan struct{})
	go func() {
		defer close(finalized)
		finalize()
	}()
	select {
	case <-finalized:
	case <-wait:
	}
}

func (t *mcpEgressTracker) httpContext(ctx context.Context) (context.Context, func() bool) {
	if t == nil {
		return ctx, nil
	}
	return observeMCPHTTPWrite(ctx)
}

func (t *mcpEgressTracker) do(client *http.Client, r *http.Request) (*http.Response, error) {
	return t.doWithin(nil, client, r)
}

// doWithin sends r and records its outcome without waiting past wait. A
// bounded caller, such as discovery with its acquisition deadline, must not
// stay blocked behind a stalled evidence store.
func (t *mcpEgressTracker) doWithin(wait <-chan struct{}, client *http.Client, r *http.Request) (*http.Response, error) {
	if t == nil {
		return client.Do(r)
	}
	ctx, wrote := observeMCPHTTPWrite(r.Context())
	resp, err := client.Do(r.WithContext(ctx))
	t.finishWithin(wait, true, err == nil && wrote())
	return resp, err
}

func (t *mcpEgressTracker) markIncomplete() {
	if t != nil {
		t.incomplete = true
	}
}

func (t *mcpEgressTracker) observeFragments(status metrics.EgressResult, streamMatches [][]scanner.DLPMatch) {
	if t == nil {
		return
	}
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

func (t *mcpEgressTracker) snapshotFindings() ([]mcpFinding, bool) {
	if t == nil {
		return nil, false
	}
	if len(t.findings) == 0 {
		return nil, t.incomplete
	}
	cp := make([]mcpFinding, len(t.findings))
	copy(cp, t.findings)
	return cp, t.incomplete
}

func (t *mcpEgressTracker) restoreFindings(findings []mcpFinding, incomplete bool) {
	if t == nil {
		return
	}
	if incomplete {
		t.incomplete = true
	}
	for _, f := range findings {
		t.add(f)
	}
}

// HTTP startup checks cannot release bytes. Only a refusal is terminal;
// accepted URLs are checked again on each request.
func mcpStartupGate(ctx context.Context, raw string, opts MCPProxyOpts) (mcpContractGateOutput, error) {
	t := opts.beginEgress()
	defer t.close()
	opts.egress = t
	out, err := evaluateMCPUpstreamGateForMethod(ctx, raw, http.MethodPost, opts)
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
	if sc == nil {
		t.incomplete = true
		return t.admit(r.Context(), true)
	}
	// The listener recorded the client's header. An operator-pinned value can
	// replace it, so only the outgoing one counts here.
	t.findings = slices.DeleteFunc(t.findings, func(f mcpFinding) bool { return f.pattern == mcpSigV4ExemptionRef })
	target := ""
	httpsTarget := false
	if r.URL != nil {
		target = r.URL.String()
		httpsTarget = strings.EqualFold(r.URL.Scheme, "https")
	}
	for name, values := range r.Header {
		for _, value := range values {
			scanVal := value
			if http.CanonicalHeaderKey(name) == listenerAuthorization && len(values) == 1 {
				scanVal = scanner.ScrubSigV4AuthorizationForTarget(value, target)
				if scanVal != value {
					t.sigV4Header()
				}
			}
			result := sc.ScanTextForDLPQuiet(r.Context(), scanVal)
			remaining, allows := sc.FilterHTTPHeaderDLPMatches(result.Matches, target, name, scanVal, r.Method)
			if t.hidden == nil && httpsTarget {
				t.audience(allows)
			}
			result.Matches = remaining
			if len(allows) > 0 {
				result.Clean = len(remaining) == 0 && result.Err() == nil
			}
			t.observe(headersSite, egressobserve.Text(result), result.Findings())
		}
	}
	return t.admit(r.Context(), true)
}
