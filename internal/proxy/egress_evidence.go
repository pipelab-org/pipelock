// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync/atomic"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/contract/egresswriter"
	"github.com/luckyPipewrench/pipelock/internal/destination"
	"github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

const (
	// Wired reverse-proxy classification site IDs. This registry covers only
	// the boundaries instrumented on ReverseProxyHandler; it never claims
	// whole-proxy or multi-transport completeness.
	SiteReverseURLTarget         egressevidence.SiteID = "reverse.upstream_request.url.original.target"
	SiteReverseURLPath           egressevidence.SiteID = "reverse.upstream_request.url.original.path"
	SiteReverseHeader            egressevidence.SiteID = "reverse.upstream_request.header.original.headers"
	SiteReverseBodyOriginal      egressevidence.SiteID = "reverse.upstream_request.body.original.content"
	SiteReverseBodyPostTransform egressevidence.SiteID = "reverse.upstream_request.body.post_transform.content"

	// ReverseProxyEgressScope labels operator reports emitted by this wiring.
	ReverseProxyEgressScope = "reverse_proxy"
)

var reverseProxyWiredSites = []egressevidence.Site{
	{
		ID:        SiteReverseURLTarget,
		Plane:     egressevidence.PlaneProxy,
		Transport: egressevidence.TransportReverse,
		Location:  egressevidence.LocationURL,
		View:      egressevidence.ViewOriginal,
		Boundary:  egressevidence.BoundaryUpstreamRequest,
	},
	{
		ID:        SiteReverseURLPath,
		Plane:     egressevidence.PlaneProxy,
		Transport: egressevidence.TransportReverse,
		Location:  egressevidence.LocationURL,
		View:      egressevidence.ViewOriginal,
		Boundary:  egressevidence.BoundaryUpstreamRequest,
	},
	{
		ID:        SiteReverseHeader,
		Plane:     egressevidence.PlaneProxy,
		Transport: egressevidence.TransportReverse,
		Location:  egressevidence.LocationHeader,
		View:      egressevidence.ViewOriginal,
		Boundary:  egressevidence.BoundaryUpstreamRequest,
	},
	{
		ID:        SiteReverseBodyOriginal,
		Plane:     egressevidence.PlaneProxy,
		Transport: egressevidence.TransportReverse,
		Location:  egressevidence.LocationBody,
		View:      egressevidence.ViewOriginal,
		Boundary:  egressevidence.BoundaryUpstreamRequest,
	},
	{
		ID:        SiteReverseBodyPostTransform,
		Plane:     egressevidence.PlaneProxy,
		Transport: egressevidence.TransportReverse,
		Location:  egressevidence.LocationBody,
		View:      egressevidence.ViewPostTransform,
		Boundary:  egressevidence.BoundaryUpstreamRequest,
	},
}

// ReverseProxyEgressRegistry returns a fresh immutable registry of all wired
// reverse-proxy classification boundaries.
func ReverseProxyEgressRegistry() (*egressevidence.Registry, error) {
	return egressevidence.NewRegistry(reverseProxyWiredSites)
}

// ReverseProxyEgressRegistryForProfile returns a fresh immutable registry
// scoped to the reverse-proxy profile. In the generic profile, full URL-target
// scanning is not executed on the request path, so SiteReverseURLTarget is
// omitted instead of falsely claimed as covered.
func ReverseProxyEgressRegistryForProfile(profile string) (*egressevidence.Registry, error) {
	if profile == config.ReverseProxyProfileSubmit {
		return egressevidence.NewRegistry(reverseProxyWiredSites)
	}
	sites := make([]egressevidence.Site, 0, len(reverseProxyWiredSites)-1)
	for _, s := range reverseProxyWiredSites {
		if s.ID == SiteReverseURLTarget {
			continue
		}
		sites = append(sites, s)
	}
	return egressevidence.NewRegistry(sites)
}

// AuthorizeReverseEgressDecision builds the WriterConfig.Authorize callback
// bound to one immutable reverse-proxy configuration, scanner, and upstream
// snapshot. It resolves persistence policy, destination privacy, and named
// credential-audience permits against that exact snapshot before signing.
func AuthorizeReverseEgressDecision(
	reg *egressevidence.Registry,
	cfg *config.Config,
	sc *scanner.Scanner,
	upstream *url.URL,
) func(egressevidence.Decision) bool {
	if reg == nil || cfg == nil || sc == nil || upstream == nil {
		return func(egressevidence.Decision) bool { return false }
	}
	wantPersistence := egressevidence.PersistenceBestEffort
	if cfg.FlightRecorder.RequireReceipts {
		wantPersistence = egressevidence.PersistenceRequired
	}
	wantDestRef, wantDestRedaction := reverseEgressDestination(context.Background(), sc, upstream)
	allowRedact := reverseRedactionAllowed(cfg)
	builtinPermits, operatorPermits, authOnlyRefs, urlOnlyBuiltinRefs, headerOnlyBuiltinRefs := reverseAudiencePermitSets(cfg, upstream)

	return func(d egressevidence.Decision) bool {
		if d.ValidateAt(reg) != nil {
			return false
		}
		if d.Transport != egressevidence.TransportReverse || d.DestinationKind != egressevidence.DestinationNetwork {
			return false
		}
		if d.PersistencePolicy != wantPersistence {
			return false
		}
		if !reverseDestinationMatches(d.DestinationRef, d.DestinationRedaction, wantDestRef, wantDestRedaction) {
			return false
		}
		switch d.FindingDisposition {
		case egressevidence.FindingAuthorize:
			if d.Authorization.Kind != egressevidence.AuthorizationPermit || d.PlannedByteForm != egressevidence.ByteFormOriginal {
				return false
			}
			if _, authOnly := authOnlyRefs[d.Authorization.Ref]; authOnly && d.SiteID != SiteReverseHeader {
				return false
			}
			switch d.Authorization.Origin {
			case egressevidence.PolicyOriginBuiltin:
				if _, ok := builtinPermits[d.Authorization.Ref]; ok {
					return true
				}
				if d.SiteID == SiteReverseURLTarget {
					_, ok := urlOnlyBuiltinRefs[d.Authorization.Ref]
					return ok
				}
				if d.SiteID == SiteReverseHeader {
					_, ok := headerOnlyBuiltinRefs[d.Authorization.Ref]
					return ok
				}
				return false
			case egressevidence.PolicyOriginOperator:
				_, ok := operatorPermits[d.Authorization.Ref]
				return ok
			default:
				return false
			}
		case egressevidence.FindingBlock:
			return d.Authorization.Kind == egressevidence.AuthorizationNone && d.PlannedByteForm == egressevidence.ByteFormNone
		case egressevidence.FindingRedact:
			return allowRedact && d.Authorization.Kind == egressevidence.AuthorizationNone && d.PlannedByteForm == egressevidence.ByteFormTransformed
		case egressevidence.FindingObserve:
			if d.Authorization.Kind != egressevidence.AuthorizationNone {
				return false
			}
			if d.PlannedByteForm == egressevidence.ByteFormOriginal {
				return true
			}
			return allowRedact && d.SiteID == SiteReverseBodyOriginal && d.PlannedByteForm == egressevidence.ByteFormTransformed
		case egressevidence.FindingExempt:
			if d.PatternClass == egressevidence.PatternCoreFloor {
				return httpSigV4CoreExemption(cfg, d, sc)
			}
			return httpConfiguredExemption(cfg, d, sc)
		default:
			return false
		}
	}
}

func reverseDestinationMatches(gotRef string, gotRedaction *egressevidence.DestinationRedaction, wantRef string, wantRedaction *egressevidence.DestinationRedaction) bool {
	if gotRef != wantRef {
		return false
	}
	if wantRedaction == nil {
		return gotRedaction == nil
	}
	return gotRedaction != nil && *gotRedaction == *wantRedaction
}

func reverseRedactionAllowed(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	if cfg.Redaction.Enabled || cfg.RequestBodyScanning.Action == config.ActionRedact {
		return true
	}
	for _, action := range cfg.RequestBodyScanning.PatternActions {
		if action == config.ActionRedact {
			return true
		}
	}
	return false
}

func reverseAudiencePermitSets(cfg *config.Config, upstream *url.URL) (builtinRefs, operatorRefs, authOnlyRefs, urlOnlyBuiltinRefs, headerOnlyBuiltinRefs map[string]struct{}) {
	builtinRefs = make(map[string]struct{})
	operatorRefs = make(map[string]struct{})
	authOnlyRefs = make(map[string]struct{})
	urlOnlyBuiltinRefs = make(map[string]struct{})
	headerOnlyBuiltinRefs = make(map[string]struct{})
	if cfg == nil || upstream == nil {
		return builtinRefs, operatorRefs, authOnlyRefs, urlOnlyBuiltinRefs, headerOnlyBuiltinRefs
	}
	host := strings.ToLower(strings.TrimSpace(upstream.Hostname()))
	if host == "" {
		return builtinRefs, operatorRefs, authOnlyRefs, urlOnlyBuiltinRefs, headerOnlyBuiltinRefs
	}
	isHTTPS := strings.EqualFold(upstream.Scheme, "https")
	patterns := make([]config.DLPPattern, 0, len(cfg.DLP.Patterns)+len(config.CoreDLPPatterns()))
	patterns = append(patterns, config.CoreDLPPatterns()...)
	patterns = append(patterns, cfg.DLP.Patterns...)
	for _, pat := range patterns {
		ref := egressRuleID("audience." + pat.Name)
		if pat.CredentialAudienceAuthorizationOnly {
			authOnlyRefs[ref] = struct{}{}
		}
		if isHTTPS && pat.CredentialAudienceCarrierMask&config.CredentialAudienceCarrierReleaseGrantSAS != 0 {
			for _, rule := range []string{
				scanner.AudienceRuleGitHubAttestationBundleSAS,
				scanner.AudienceRuleGitHubActionsResultsSAS,
			} {
				if scanner.BuiltInQualifiedAudienceHostMatches(rule, host) {
					urlOnlyBuiltinRefs[egressRuleID("audience."+pat.Name+"."+rule)] = struct{}{}
				}
			}
		}
		if isHTTPS && pat.CredentialAudienceCarrierMask&config.CredentialAudienceCarrierSignInBearer != 0 &&
			scanner.BuiltInQualifiedAudienceHostMatches(scanner.AudienceRuleSignInBearer, host) {
			headerOnlyBuiltinRefs[egressRuleID("audience."+pat.Name+"."+scanner.AudienceRuleSignInBearer)] = struct{}{}
		}
		if destination.MatchesDomainList(host, config.BuiltInCredentialAudienceHosts(pat.Name)) {
			builtinRefs[ref] = struct{}{}
			continue
		}
		declared := config.AppendDeclaredCredentialAudienceHosts(
			pat.Name, pat.CredentialAudienceHosts,
			cfg.DLP.GitHubEnterpriseHosts, cfg.DLP.GitLabHosts,
		)
		gitHosts := config.AppendDeclaredCredentialAudienceHosts(
			pat.Name, pat.CredentialAudienceGitHosts,
			cfg.DLP.GitHubEnterpriseHosts, cfg.DLP.GitLabHosts,
		)
		if destination.MatchesDomainList(host, declared) ||
			destination.MatchesDomainList(host, gitHosts) ||
			destination.MatchesDomainList(host, pat.CredentialAudienceRegistryHosts) {
			operatorRefs[ref] = struct{}{}
		}
	}
	return builtinRefs, operatorRefs, authOnlyRefs, urlOnlyBuiltinRefs, headerOnlyBuiltinRefs
}

// SetEgressEvidenceRun attaches the atomic pointer to the active signed
// egress-evidence run for this reverse-proxy handler. When unset, no
// secret_egress_decision_v1 receipts are emitted and existing behavior is
// unchanged.
func (rp *ReverseProxyHandler) SetEgressEvidenceRun(ptr *atomic.Pointer[egresswriter.Run]) {
	if rp == nil {
		return
	}
	rp.egressRunPtr = ptr
}

// SetEgressEvidenceRotate attaches the capacity-rotation callback invoked when
// an active run reaches its decision capacity so a fresh run can admit new
// decisions without losing pending outcomes on the retiring run.
func (rp *ReverseProxyHandler) SetEgressEvidenceRotate(fn func(*egresswriter.Run) (*egresswriter.Run, func(), error)) {
	if rp == nil {
		return
	}
	rp.egressRotateFn = fn
}

type pendingReverseDecision struct {
	run         *egresswriter.Run
	ticket      *egresswriter.Pending
	plannedForm egressevidence.ByteForm
}

type reverseEgressTracker struct {
	required             bool
	cfg                  *config.Config
	ctx                  context.Context
	sc                   *scanner.Scanner
	policySc             *scanner.Scanner // server-policy scanner when sc is a named profile's
	run                  *egresswriter.Run
	rotateOnCapacity     func(*egresswriter.Run) (*egresswriter.Run, func(), error)
	runPins              map[*egresswriter.Run]func()
	upstream             *url.URL
	actionID             string
	activeSite           egressevidence.SiteID
	incompleteInspection bool
	pending              []pendingReverseDecision
}

type reverseEgressTrackerKey struct{}

func (t *reverseEgressTracker) withContext(ctx context.Context) context.Context {
	if t == nil {
		return ctx
	}
	return context.WithValue(ctx, reverseEgressTrackerKey{}, t)
}

func reverseEgressTrackerFromContext(ctx context.Context) *reverseEgressTracker {
	if ctx == nil {
		return nil
	}
	t, _ := ctx.Value(reverseEgressTrackerKey{}).(*reverseEgressTracker)
	return t
}

func (rp *ReverseProxyHandler) newReverseEgressTracker(ctx context.Context, snap reverseRuntimeSnapshot) *reverseEgressTracker {
	if rp == nil || rp.egressRunPtr == nil || snap.cfg == nil {
		return nil
	}
	required := snap.cfg.FlightRecorder.RequireReceipts
	run := snap.egressRun
	// The runtime publishes the proxy config before rotating its writer.
	// Never sign under the previous policy in that interval.
	if run != nil && !run.MatchesPolicy(snap.cfg.CanonicalPolicyHash(), required) {
		run.Interrupt()
		run = nil
	}
	if run == nil && !required {
		return nil
	}
	var pins map[*egresswriter.Run]func()
	if run != nil && snap.releaseEgressRun != nil {
		pins = map[*egresswriter.Run]func(){run: snap.releaseEgressRun}
	}
	return &reverseEgressTracker{
		run: run, required: required, ctx: ctx, sc: snap.sc, cfg: snap.cfg,
		rotateOnCapacity: rp.egressRotateFn,
		runPins:          pins,
		upstream:         rp.upstream,
		actionID:         receiptcontent.NewGeneratedID().String(),
	}
}

func (t *reverseEgressTracker) buildDecision(
	siteID egressevidence.SiteID,
	patternClass egressevidence.PatternClass,
	ruleID string,
	disposition egressevidence.FindingDisposition,
	plannedForm egressevidence.ByteForm,
	auth egressevidence.Authorization,
) (egressevidence.Decision, bool) {
	if t == nil || t.run == nil {
		return egressevidence.Decision{}, false
	}
	reg := t.run.Registry()
	if reg == nil {
		return egressevidence.Decision{}, false
	}
	site, ok := reg.Lookup(siteID)
	if !ok {
		return egressevidence.Decision{}, false
	}
	destRef, destRedaction := reverseEgressDestination(t.ctx, t.sc, t.upstream)
	if destRedaction == nil && t.policySc != nil {
		// Withhold the destination when either the request's or the server's
		// policy classifies it as sensitive.
		if _, serverRedaction := reverseEgressDestination(t.ctx, t.policySc, t.upstream); serverRedaction != nil {
			destRef, destRedaction = "", serverRedaction
		}
	}
	decisionID := receiptcontent.NewGeneratedID().String()
	if decisionID == t.actionID {
		decisionID = receiptcontent.NewGeneratedID().String()
	}
	return egressevidence.Decision{
		Version:              egressevidence.ContractVersion,
		ActionID:             t.actionID,
		DecisionID:           decisionID,
		SiteID:               site.ID,
		Plane:                site.Plane,
		Transport:            site.Transport,
		Location:             site.Location,
		View:                 site.View,
		Boundary:             site.Boundary,
		Phase:                egressevidence.PhaseIntent,
		DestinationKind:      egressevidence.DestinationNetwork,
		DestinationRef:       destRef,
		DestinationRedaction: destRedaction,
		PatternClass:         patternClass,
		RuleID:               egressRuleID(ruleID),
		FindingDisposition:   disposition,
		PlannedByteForm:      plannedForm,
		Authorization:        auth,
	}, true
}

func (t *reverseEgressTracker) admitIntent(ctx context.Context, d egressevidence.Decision) (*egresswriter.Run, *egresswriter.Pending, error) {
	if t == nil || t.run == nil {
		if t != nil && t.required {
			return nil, nil, egresswriter.ErrWriterUnavailable
		}
		return nil, nil, nil
	}
	if t.rotateOnCapacity == nil {
		ticket, err := t.run.Before(ctx, d)
		return t.run, ticket, err
	}
	const maxCapacityRotations = 4
	for attempt := 0; ; attempt++ {
		run := t.run
		ticket, err := run.BeforeRotatable(ctx, d)
		if !errors.Is(err, egresswriter.ErrWriterCapacity) {
			return run, ticket, err
		}
		if attempt >= maxCapacityRotations || ctx.Err() != nil {
			run.Interrupt()
			if t.required {
				return run, nil, egresswriter.ErrWriterUnavailable
			}
			return run, nil, nil
		}
		nextRun, release, rotErr := t.rotateOnCapacity(run)
		if rotErr != nil || nextRun == nil || nextRun == run {
			run.Interrupt()
			if t.required {
				return run, nil, egresswriter.ErrWriterUnavailable
			}
			return run, nil, nil
		}
		if release != nil {
			if t.runPins == nil {
				t.runPins = make(map[*egresswriter.Run]func())
			}
			if prev := t.runPins[nextRun]; prev != nil {
				// Keep one pin per distinct run; release any duplicate handle.
				release()
			} else {
				t.runPins[nextRun] = release
			}
		}
		t.run = nextRun
		if t.incompleteInspection {
			nextRun.Interrupt()
		}
		if !t.hasPendingFor(run) {
			t.releaseRunPin(run)
		}
	}
}

func (t *reverseEgressTracker) hasPendingFor(run *egresswriter.Run) bool {
	for _, p := range t.pending {
		if p.run == run {
			return true
		}
	}
	return false
}

func (t *reverseEgressTracker) releaseRunPin(run *egresswriter.Run) {
	if t == nil || run == nil || t.runPins == nil {
		return
	}
	if rel := t.runPins[run]; rel != nil {
		delete(t.runPins, run)
		rel()
	}
}

// recordBlocked emits a signed intent + unreleased outcome for a blocked DLP
// finding. Any writer error still leaves the request blocked and interrupts
// the run so its report stays unverified.
func (t *reverseEgressTracker) recordBlocked(
	ctx context.Context,
	siteID egressevidence.SiteID,
	patternClass egressevidence.PatternClass,
	ruleID string,
) {
	d, ok := t.buildDecision(
		siteID, patternClass, ruleID,
		egressevidence.FindingBlock, egressevidence.ByteFormNone,
		egressevidence.Authorization{Kind: egressevidence.AuthorizationNone},
	)
	if !ok {
		return
	}
	_, ticket, err := t.admitIntent(ctx, d)
	if err != nil || ticket == nil {
		return
	}
	_ = ticket.Finish(ctx, egressevidence.Outcome{
		Release:  egressevidence.ReleaseNone,
		ByteForm: egressevidence.ByteFormNone,
	})
}

// recordForward emits a signed intent before forwarding bytes on a finding
// decision (observe, redact, or credential-audience authorization). Under
// flight_recorder.require_receipts, a non-nil error must block the request
// before any upstream bytes are sent.
func (t *reverseEgressTracker) recordForward(
	ctx context.Context,
	siteID egressevidence.SiteID,
	patternClass egressevidence.PatternClass,
	ruleID string,
	disposition egressevidence.FindingDisposition,
	plannedForm egressevidence.ByteForm,
	auth egressevidence.Authorization,
) error {
	d, ok := t.buildDecision(siteID, patternClass, ruleID, disposition, plannedForm, auth)
	if !ok {
		if t != nil && t.required {
			return egresswriter.ErrWriterUnavailable
		}
		return nil
	}
	run, ticket, err := t.admitIntent(ctx, d)
	if err != nil {
		return err
	}
	if ticket != nil {
		t.pending = append(t.pending, pendingReverseDecision{run: run, ticket: ticket, plannedForm: plannedForm})
	}
	return nil
}

// recordAudienceAllows records signed intents for credential-audience
// permits before forwarding.
func (t *reverseEgressTracker) recordAudienceAllows(
	ctx context.Context,
	siteID egressevidence.SiteID,
	allows []scanner.CredentialAudienceAllow,
) error {
	if t == nil || len(allows) == 0 {
		return nil
	}
	allows = uniqueCredentialAudienceAllows(allows)
	for _, allow := range allows {
		cls := egressevidence.PatternConfigured
		if config.IsCoreDLPPatternName(allow.PatternName) {
			cls = egressevidence.PatternCoreFloor
		}
		origin := egressevidence.PolicyOriginOperator
		ref := egressRuleID("audience." + allow.PatternName)
		switch {
		case allow.QualifiedRule != "" && siteID == SiteReverseURLTarget &&
			(allow.QualifiedRule == scanner.AudienceRuleGitHubAttestationBundleSAS || allow.QualifiedRule == scanner.AudienceRuleGitHubActionsResultsSAS):
			origin = egressevidence.PolicyOriginBuiltin
			ref = egressRuleID("audience." + allow.PatternName + "." + allow.QualifiedRule)
		case allow.QualifiedRule == scanner.AudienceRuleSignInBearer && siteID == SiteReverseHeader:
			origin = egressevidence.PolicyOriginBuiltin
			ref = egressRuleID("audience." + allow.PatternName + "." + allow.QualifiedRule)
		case destination.MatchesDomainList(allow.Destination, config.BuiltInCredentialAudienceHosts(allow.PatternName)):
			origin = egressevidence.PolicyOriginBuiltin
		}
		err := t.recordForward(
			ctx, siteID, cls, allow.PatternName,
			egressevidence.FindingAuthorize, egressevidence.ByteFormOriginal,
			egressevidence.Authorization{
				Kind:   egressevidence.AuthorizationPermit,
				Ref:    ref,
				Origin: origin,
			},
		)
		if err != nil {
			return err
		}
	}
	return nil
}

func (t *reverseEgressTracker) setActiveSite(siteID egressevidence.SiteID) {
	if t == nil {
		return
	}
	t.activeSite = siteID
}

// recordIncompleteInspection interrupts the active egress run, any runs owning
// pending decisions for this request, and any future replacement run after
// capacity rotation so a partially inspected request never leaves a verified
// report regardless of which run owns the ticket.
func (t *reverseEgressTracker) recordIncompleteInspection() {
	if t == nil {
		return
	}
	t.incompleteInspection = true
	if t.run != nil {
		t.run.Interrupt()
	}
	for _, p := range t.pending {
		p.run.Interrupt()
	}
}

func containsInspectionLimitMatch(matches []scanner.TextDLPMatch) bool {
	for _, m := range matches {
		if m.IsInspectionLimit() {
			return true
		}
	}
	return false
}

func (t *reverseEgressTracker) recordActiveAudienceAllows(ctx context.Context, allows []scanner.CredentialAudienceAllow) error {
	if t == nil || t.activeSite == "" {
		return nil
	}
	return t.recordAudienceAllows(ctx, t.activeSite, allows)
}

func recordReverseDroppedExemptions(t *reverseEgressTracker, siteID egressevidence.SiteID, dropped []droppedBodyDLPMatch, result *BodyScanResult, form egressevidence.ByteForm) error {
	if t == nil {
		return nil
	}
	for _, drop := range dropped {
		if result != nil && result.dlpDropWasTransformed(drop) {
			form = egressevidence.ByteFormTransformed
		} else if result != nil {
			form = egressevidence.ByteFormOriginal
		}
		switch drop.reason {
		case "suppressed":
			if err := t.recordForward(outcomeWriteContext(t.ctx), siteID, egressevidence.PatternConfigured, drop.match.PatternName,
				egressevidence.FindingExempt, form, egressevidence.Authorization{
					Kind:   egressevidence.AuthorizationExemption,
					Origin: egressevidence.PolicyOriginOperator, Ref: httpExemptionRef("suppress", drop.match.PatternName),
				}); err != nil {
				return err
			}
		case "disabled":
			if err := t.recordForward(outcomeWriteContext(t.ctx), siteID, egressevidence.PatternConfigured, drop.match.PatternName,
				egressevidence.FindingExempt, form, egressevidence.Authorization{
					Kind:   egressevidence.AuthorizationExemption,
					Origin: egressevidence.PolicyOriginOperator, Ref: httpExemptionRef("disabled", drop.match.PatternName),
				}); err != nil {
				return err
			}
		case "sigv4_route":
			if err := t.recordForward(outcomeWriteContext(t.ctx), siteID, egressevidence.PatternCoreFloor, "AWS Access ID",
				egressevidence.FindingExempt, form, egressevidence.Authorization{
					Kind:   egressevidence.AuthorizationExemption,
					Origin: egressevidence.PolicyOriginBuiltin, Ref: sigV4ExemptionRef,
				}); err != nil {
				return err
			}
			continue
		default:
			continue
		}
	}
	return nil
}

func recordReverseURLExemptions(t *reverseEgressTracker, siteID egressevidence.SiteID, result scanner.Result) error {
	for _, exemption := range result.Exemptions {
		origin := egressevidence.PolicyOriginOperator
		if exemption.BuiltIn {
			origin = egressevidence.PolicyOriginBuiltin
		}
		if err := t.recordForward(outcomeWriteContext(t.ctx), siteID, egressevidence.PatternConfigured, exemption.PatternName,
			egressevidence.FindingExempt, egressevidence.ByteFormOriginal, egressevidence.Authorization{
				Kind:   egressevidence.AuthorizationExemption,
				Origin: origin, Ref: httpExemptionRef(exemption.Kind, exemption.PatternName),
			}); err != nil {
			return err
		}
	}
	if result.Allowed && result.IsStructuralExemption() {
		if err := t.recordForward(outcomeWriteContext(t.ctx), siteID, egressevidence.PatternCoreFloor, "AWS Access ID",
			egressevidence.FindingExempt, egressevidence.ByteFormOriginal, egressevidence.Authorization{
				Kind:   egressevidence.AuthorizationExemption,
				Origin: egressevidence.PolicyOriginBuiltin, Ref: sigV4ExemptionRef,
			}); err != nil {
			return err
		}
	}
	return nil
}

func outcomeWriteContext(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return context.WithoutCancel(ctx)
}

// finishUnreleased closes any open forward-intent tickets as ReleaseNone when
// a later stage blocks the request before upstream delivery.
func (t *reverseEgressTracker) finishUnreleased(ctx context.Context) {
	if t == nil || len(t.pending) == 0 {
		return
	}
	writeCtx := outcomeWriteContext(ctx)
	out := egressevidence.Outcome{
		Release:  egressevidence.ReleaseNone,
		ByteForm: egressevidence.ByteFormNone,
	}
	for _, p := range t.pending {
		_ = p.ticket.Finish(writeCtx, out)
	}
	t.pending = nil
}

// trackForward observes the upstream request write. A downstream response
// status alone cannot establish that the transport wrote the request.
func (t *reverseEgressTracker) trackForward(r *http.Request) (*http.Request, func()) {
	if t == nil || len(t.pending) == 0 {
		return r, func() {}
	}
	var written atomic.Bool
	trace := &httptrace.ClientTrace{WroteRequest: func(info httptrace.WroteRequestInfo) {
		if info.Err == nil {
			written.Store(true)
		}
	}}
	return r.WithContext(httptrace.WithClientTrace(r.Context(), trace)), func() {
		if len(t.pending) == 0 {
			return // A refusal before the send already settled them as unreleased.
		}
		t.finishForwarded(r.Context(), written.Load())
	}
}

// close finishes any unreleased tickets and releases any pinned runs.
func (t *reverseEgressTracker) close(ctx context.Context) {
	if t == nil {
		return
	}
	t.finishUnreleased(ctx)
	for run, release := range t.runPins {
		delete(t.runPins, run)
		if release != nil {
			release()
		}
	}
}

func (t *reverseEgressTracker) finishForwarded(ctx context.Context, written bool) {
	if !written || t.incompleteInspection {
		t.run.Interrupt()
		for _, p := range t.pending {
			p.run.Interrupt()
		}
	}
	writeCtx := outcomeWriteContext(ctx)
	for _, p := range t.pending {
		out := egressevidence.Outcome{
			Release:  egressevidence.ReleaseUnknown,
			ByteForm: egressevidence.ByteFormUnknown,
		}
		if written {
			out = egressevidence.Outcome{
				Release:  egressevidence.ReleaseComplete,
				ByteForm: p.plannedForm,
			}
		}
		_ = p.ticket.Finish(writeCtx, out)
	}
	t.pending = nil
}

func reversePatternClass(matches []scanner.TextDLPMatch) egressevidence.PatternClass {
	if containsCoreFloorMatch(matches) {
		return egressevidence.PatternCoreFloor
	}
	return egressevidence.PatternConfigured
}

func firstDLPPatternName(matches []scanner.TextDLPMatch) string {
	for _, m := range matches {
		if !m.IsInspectionLimit() && strings.TrimSpace(m.PatternName) != "" {
			return m.PatternName
		}
	}
	return "dlp"
}

// egressRuleID turns a rule/pattern label into a bounded symbolic identifier
// accepted by egressevidence.Decision without carrying raw payload content.
func egressRuleID(name string) string {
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

func reverseEgressDestination(ctx context.Context, sc *scanner.Scanner, u *url.URL) (string, *egressevidence.DestinationRedaction) {
	redacted := &egressevidence.DestinationRedaction{Reason: egressevidence.DestinationClassifiedSensitive}
	if u == nil || sc == nil {
		return "", redacted
	}
	rawHost := u.Hostname()
	host := destination.NormalizeHost(rawHost)
	if host == "" || len(host) > 253 {
		return "", redacted
	}
	// Check original casing/spelling as well as the exact normalized reference.
	for _, candidate := range []string{rawHost, host} {
		result := sc.ScanTextForDLPQuiet(ctx, candidate)
		if !result.Clean || result.Incomplete || len(result.InformationalMatches) != 0 {
			return "", redacted
		}
		if rawHost == host {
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
