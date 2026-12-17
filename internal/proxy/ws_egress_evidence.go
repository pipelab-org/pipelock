// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strings"
	"sync/atomic"

	"github.com/gobwas/ws"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/contract/egresswriter"
	"github.com/luckyPipewrench/pipelock/internal/destination"
	"github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/egressobserve"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

const (
	SiteWSURLTarget            egressevidence.SiteID = "websocket.upstream_request.url.original.target"
	SiteWSHeader               egressevidence.SiteID = "websocket.upstream_request.header.original.headers"
	SiteWSHandshakeSession     egressevidence.SiteID = "websocket.upstream_request.envelope.reassembled.session"
	SiteWSContentOriginal      egressevidence.SiteID = "websocket.upstream_frame.frame.original.content"
	SiteWSContentNormalized    egressevidence.SiteID = "websocket.upstream_frame.frame.normalized.content"
	SiteWSContentPostTransform egressevidence.SiteID = "websocket.upstream_frame.frame.post_transform.content"
	SiteWSControl              egressevidence.SiteID = "websocket.upstream_frame.frame.original.control"
	SiteWSText                 egressevidence.SiteID = "websocket.upstream_frame.frame.original.text"
	SiteWSMessages             egressevidence.SiteID = "websocket.upstream_frame.frame.reassembled.messages"
	SiteWSFrameSession         egressevidence.SiteID = "websocket.upstream_frame.frame.reassembled.session"

	// WebSocketEgressScope labels operator reports emitted by WebSocket wiring.
	WebSocketEgressScope = "websocket"
)

// WebSocketEgressRegistry covers the outbound upgrade and client messages only.
func WebSocketEgressRegistry() (*egressevidence.Registry, error) {
	return webSocketEgressRegistry(true)
}

// WebSocketEgressRegistryForConfig scopes the registry to the configured
// WebSocket boundary set. Cross-request session sites are omitted when
// cross_request_detection is disabled so reports never claim unchecked sites.
func WebSocketEgressRegistryForConfig(cfg *config.Config) (*egressevidence.Registry, error) {
	return webSocketEgressRegistry(cfg != nil && cfg.CrossRequestDetection.Enabled)
}

func webSocketEgressRegistry(includeSession bool) (*egressevidence.Registry, error) {
	request := func(id egressevidence.SiteID, loc egressevidence.Location, view egressevidence.View) egressevidence.Site {
		return egressevidence.Site{ID: id, Plane: egressevidence.PlaneProxy, Transport: egressevidence.TransportWebSocket, Location: loc, View: view, Boundary: egressevidence.BoundaryUpstreamRequest}
	}
	frame := func(id egressevidence.SiteID, view egressevidence.View) egressevidence.Site {
		return egressevidence.Site{ID: id, Plane: egressevidence.PlaneProxy, Transport: egressevidence.TransportWebSocket, Location: egressevidence.LocationFrame, View: view, Boundary: egressevidence.BoundaryUpstreamFrame}
	}
	sites := []egressevidence.Site{
		request(SiteWSURLTarget, egressevidence.LocationURL, egressevidence.ViewOriginal),
		request(SiteWSHeader, egressevidence.LocationHeader, egressevidence.ViewOriginal),
		frame(SiteWSContentOriginal, egressevidence.ViewOriginal),
		frame(SiteWSContentNormalized, egressevidence.ViewNormalized),
		frame(SiteWSContentPostTransform, egressevidence.ViewPostTransform),
		frame(SiteWSControl, egressevidence.ViewOriginal),
		frame(SiteWSText, egressevidence.ViewOriginal),
		frame(SiteWSMessages, egressevidence.ViewReassembled),
	}
	if includeSession {
		sites = append(sites,
			request(SiteWSHandshakeSession, egressevidence.LocationEnvelope, egressevidence.ViewReassembled),
			frame(SiteWSFrameSession, egressevidence.ViewReassembled),
		)
	}
	return egressevidence.NewRegistry(sites)
}

// AuthorizeWebSocketEgressDecision checks each connection's destination against
// the writer's policy snapshot. Only the producer sees the actual URL scheme.
func AuthorizeWebSocketEgressDecision(reg *egressevidence.Registry, cfg *config.Config, sc *scanner.Scanner) func(egressevidence.Decision) bool {
	if reg == nil || cfg == nil || sc == nil {
		return func(egressevidence.Decision) bool { return false }
	}
	policy := egressevidence.PersistenceBestEffort
	if cfg.FlightRecorder.RequireReceipts {
		policy = egressevidence.PersistenceRequired
	}
	redact := reverseRedactionAllowed(cfg)
	// Git and registry grants require HTTPS-specific carriers. Only ordinary
	// credential audiences apply to a WebSocket destination.
	type audience struct {
		builtin, operator []string
		authOnly          bool
	}
	permits := make(map[string]audience)
	patterns := make([]config.DLPPattern, 0, len(config.CoreDLPPatterns())+len(cfg.DLP.Patterns))
	patterns = append(patterns, config.CoreDLPPatterns()...)
	patterns = append(patterns, cfg.DLP.Patterns...)
	for _, pat := range patterns {
		ref := egressRuleID("audience." + pat.Name)
		permits[ref] = audience{
			builtin:  config.BuiltInCredentialAudienceHosts(pat.Name),
			operator: config.AppendDeclaredCredentialAudienceHosts(pat.Name, pat.CredentialAudienceHosts, cfg.DLP.GitHubEnterpriseHosts, cfg.DLP.GitLabHosts),
			authOnly: pat.CredentialAudienceAuthorizationOnly,
		}
	}
	return func(d egressevidence.Decision) bool {
		if d.ValidateAt(reg) != nil || d.Transport != egressevidence.TransportWebSocket || d.DestinationKind != egressevidence.DestinationNetwork || d.PersistencePolicy != policy {
			return false
		}
		if d.DestinationRedaction == nil {
			host := d.DestinationRef
			if strings.Contains(host, ":") {
				host = "[" + host + "]"
			}
			if _, private := reverseEgressDestination(context.Background(), sc, &url.URL{Host: host}); private != nil {
				return false
			}
		}
		switch d.FindingDisposition {
		case egressevidence.FindingBlock:
			return d.Authorization.Kind == egressevidence.AuthorizationNone && d.PlannedByteForm == egressevidence.ByteFormNone
		case egressevidence.FindingRedact:
			return redact && d.SiteID == SiteWSContentPostTransform && d.Authorization.Kind == egressevidence.AuthorizationNone && d.PlannedByteForm == egressevidence.ByteFormTransformed
		case egressevidence.FindingObserve:
			if d.Authorization.Kind != egressevidence.AuthorizationNone {
				return false
			}
			if d.PlannedByteForm == egressevidence.ByteFormOriginal {
				return true
			}
			return redact && d.PlannedByteForm == egressevidence.ByteFormTransformed &&
				(d.SiteID == SiteWSContentOriginal || d.SiteID == SiteWSContentNormalized || d.SiteID == SiteWSContentPostTransform)
		case egressevidence.FindingAuthorize:
			if d.DestinationRedaction != nil || d.Authorization.Kind != egressevidence.AuthorizationPermit || d.PlannedByteForm != egressevidence.ByteFormOriginal {
				return false
			}
			permit, ok := permits[d.Authorization.Ref]
			if !ok || permit.authOnly && d.SiteID != SiteWSHeader {
				return false
			}
			if destination.MatchesDomainList(d.DestinationRef, permit.builtin) {
				return d.Authorization.Origin == egressevidence.PolicyOriginBuiltin
			}
			return d.Authorization.Origin == egressevidence.PolicyOriginOperator && destination.MatchesDomainList(d.DestinationRef, permit.operator)
		default:
			return false
		}
	}
}

// SetWSEgressEvidenceRun attaches the live run pointer before serving requests.
// A nil pointer leaves WebSocket evidence disabled.
func (p *Proxy) SetWSEgressEvidenceRun(ptr *atomic.Pointer[egresswriter.Run]) { p.wsEgressRunPtr = ptr }

// SetWSEgressEvidenceRotate installs the callback that returns a pinned replacement run.
func (p *Proxy) SetWSEgressEvidenceRotate(fn func(*egresswriter.Run) (*egresswriter.Run, func(), error)) {
	p.wsEgressRotateFn = fn
}

// Reuse the transport-independent admission, rotation, and outcome handling.
// Only the client relay goroutine owns the current message's tracker.
type wsEgressTracker struct {
	reverseEgressTracker
	failed        bool
	headerMatches []scanner.TextDLPMatch
	textSite      egressevidence.SiteID
}

func (p *Proxy) newWSEgressTracker(ctx context.Context, cfg *config.Config, sc *scanner.Scanner, target *url.URL) *wsEgressTracker {
	if p == nil || p.wsEgressRunPtr == nil {
		return nil
	}
	cfgRequired := cfg.FlightRecorder.RequireReceipts
	liveCfg := p.CurrentConfig()
	liveRequired := cfgRequired || (liveCfg != nil && liveCfg.FlightRecorder.RequireReceipts)
	t := &wsEgressTracker{reverseEgressTracker: reverseEgressTracker{
		ctx:      ctx,
		required: liveRequired,
		sc:       sc,
		upstream: target,
		actionID: receiptcontent.NewGeneratedID().String(),
	}, textSite: SiteWSText}
	for range 4 {
		run := p.wsEgressRunPtr.Load()
		if run.RequiresReceipts() {
			t.required = true
		}
		release, ok := run.BeginUse()
		if !ok {
			if p.wsEgressRunPtr.Load() != run {
				continue
			}
			break
		}
		health := run.HealthError()
		if !run.MatchesPolicy(cfg.CanonicalPolicyHash(), cfgRequired) || t.required != cfgRequired {
			// A stale socket pinned to a pre-reload policy must never poison a
			// healthy replacement run when required mode will refuse this frame,
			// including during the reload publication interval before cfgPtr swaps.
			// Under best-effort, interrupt the run because the frame may forward
			// without a signed ticket.
			if !t.required {
				run.Interrupt()
			}
			release()
			break
		}
		if health != nil && !errors.Is(health, egresswriter.ErrWriterCapacity) {
			run.Interrupt()
			release()
			break
		}
		t.run = run
		t.runPins = map[*egresswriter.Run]func(){run: release}
		if rotate := p.wsEgressRotateFn; rotate != nil {
			t.rotateOnCapacity = func(old *egresswriter.Run) (*egresswriter.Run, func(), error) {
				next, unpin, err := rotate(old)
				if err != nil || next == old || !old.SamePolicy(next) || unpin == nil {
					if unpin != nil {
						unpin()
					}
					return nil, nil, egresswriter.ErrWriterUnavailable
				}
				return next, unpin, nil
			}
		}
		return t
	}
	t.failed = true
	return t
}

func (t *wsEgressTracker) refused() bool { return t != nil && t.required && t.failed }

func (t *wsEgressTracker) recordIncompleteInspection() {
	if t != nil {
		t.reverseEgressTracker.recordIncompleteInspection()
	}
}

func (t *wsEgressTracker) close() {
	if t != nil {
		t.reverseEgressTracker.close(t.ctx)
		// A request context can live until the socket closes. Drop references
		// to retired runs as soon as the upgrade has settled.
		t.run = nil
		t.headerMatches = nil
	}
}

func (t *wsEgressTracker) finish(written bool) {
	if t == nil {
		return
	}
	if t.run != nil {
		t.finishForwarded(t.ctx, written)
	}
	t.close()
}

func (t *wsEgressTracker) record(site egressevidence.SiteID, cls egressevidence.PatternClass, name string, disposition egressevidence.FindingDisposition, form egressevidence.ByteForm, auth egressevidence.Authorization) {
	if t == nil || t.failed || t.run == nil {
		return
	}
	if _, ok := t.run.Registry().Lookup(site); !ok {
		t.recordIncompleteInspection()
		t.failed = true
		return
	}
	ctx := t.ctx
	// Policy close frames can cancel the relay before the block is logged.
	// The writer still bounds the append time after client cancellation.
	if disposition == egressevidence.FindingBlock {
		ctx = outcomeWriteContext(ctx)
		t.ctx = ctx
	}
	if err := t.recordForward(ctx, site, cls, name, disposition, form, auth); err != nil {
		t.failed = true
		t.recordIncompleteInspection()
	}
}

func (t *wsEgressTracker) finding(site egressevidence.SiteID, cls egressevidence.PatternClass, name string, blocked bool) {
	if t == nil {
		return
	}
	disposition, form := egressevidence.FindingObserve, egressevidence.ByteFormOriginal
	if blocked {
		disposition, form = egressevidence.FindingBlock, egressevidence.ByteFormNone
	}
	t.record(site, cls, name, disposition, form, egressevidence.Authorization{Kind: egressevidence.AuthorizationNone})
}

func (t *wsEgressTracker) matches(site egressevidence.SiteID, matches []scanner.TextDLPMatch, blocked bool) {
	t.matchesWithForm(site, matches, blocked, false)
}

func (t *wsEgressTracker) matchesWithForm(site egressevidence.SiteID, matches []scanner.TextDLPMatch, blocked, transformed bool) {
	if t == nil {
		return
	}
	if containsInspectionLimitMatch(matches) {
		t.recordIncompleteInspection()
	}
	cls := reversePatternClass(matches)
	for _, m := range matches {
		if m.IsInspectionLimit() {
			continue
		}
		matchSite := site
		if matchSite == SiteWSContentOriginal && (m.Encoded != "" || strings.Contains(m.Span().ViewLabel, ":")) {
			matchSite = SiteWSContentNormalized
		}
		disposition, form := egressevidence.FindingObserve, egressevidence.ByteFormOriginal
		if blocked {
			disposition, form = egressevidence.FindingBlock, egressevidence.ByteFormNone
		} else if transformed {
			form = egressevidence.ByteFormTransformed
		}
		t.record(matchSite, cls, m.PatternName, disposition, form, egressevidence.Authorization{Kind: egressevidence.AuthorizationNone})
		return
	}
}

func (t *wsEgressTracker) allows(site egressevidence.SiteID, allows []scanner.CredentialAudienceAllow) {
	if t == nil || len(allows) == 0 {
		return
	}
	ref, redacted := reverseEgressDestination(t.ctx, t.sc, t.upstream)
	for _, a := range uniqueCredentialAudienceAllows(allows) {
		if redacted != nil || !strings.EqualFold(t.upstream.Scheme, "wss") || ref != a.Destination || a.QualifiedRule != "" {
			t.recordIncompleteInspection()
			t.failed = true
			return
		}
		origin := egressevidence.PolicyOriginOperator
		if destination.MatchesDomainList(ref, config.BuiltInCredentialAudienceHosts(a.PatternName)) {
			origin = egressevidence.PolicyOriginBuiltin
		}
		cls := egressevidence.PatternConfigured
		if config.IsCoreDLPPatternName(a.PatternName) {
			cls = egressevidence.PatternCoreFloor
		}
		t.record(site, cls, a.PatternName, egressevidence.FindingAuthorize, egressevidence.ByteFormOriginal, egressevidence.Authorization{
			Kind: egressevidence.AuthorizationPermit, Origin: origin, Ref: egressRuleID("audience." + a.PatternName),
		})
	}
}

func (t *wsEgressTracker) urlResult(result scanner.Result, blocked bool) {
	if t == nil {
		return
	}
	status := egressobserve.URL(result)
	if status == metrics.EgressUnverified || status == metrics.EgressFindingIncomplete {
		t.recordIncompleteInspection()
	}
	if scanner.IsURLInspectionLimitResult(result) {
		t.recordIncompleteInspection()
		return
	}
	if !result.Allowed && (result.Scanner == scanner.ScannerDLP || result.Scanner == scanner.ScannerCoreDLP) {
		cls := egressevidence.PatternConfigured
		if result.Scanner == scanner.ScannerCoreDLP {
			cls = egressevidence.PatternCoreFloor
		}
		t.finding(SiteWSURLTarget, cls, result.Scanner, blocked)
	}
	for _, m := range result.WarnMatches {
		t.finding(SiteWSURLTarget, egressevidence.PatternConfigured, m.PatternName, false)
	}
}

func (t *wsEgressTracker) session(site egressevidence.SiteID, res ceeResult) {
	if t == nil || !res.FragmentHit {
		return
	}
	switch res.BlockKind {
	case ceeBlockKindInspectionDepth, ceeBlockKindSessionCapacity, ceeBlockKindOwnerMismatch, scanner.UninspectableJSONNumberPattern, scanner.UninspectableEncodedContentPattern:
		t.recordIncompleteInspection()
		return
	}
	cls := egressevidence.PatternConfigured
	if config.IsCoreDLPPatternName(res.BlockKind) {
		cls = egressevidence.PatternCoreFloor
	}
	name := res.BlockKind
	if name == "" {
		name = "session_fragment"
	}
	t.finding(site, cls, name, res.Blocked)
}

func (t *wsEgressTracker) body(result BodyScanResult, blocked bool) {
	if t == nil {
		return
	}
	status := egressBodyResult(result)
	if status == metrics.EgressFindingIncomplete || status == metrics.EgressUnverified {
		t.recordIncompleteInspection()
	}
	redacted := redactionRewriteCount(result.RedactionReport) > 0 || result.RedactedDLPOnly
	if !blocked && redacted {
		t.record(SiteWSContentPostTransform, reversePatternClass(result.DLPMatches), firstDLPPatternName(result.DLPMatches), egressevidence.FindingRedact, egressevidence.ByteFormTransformed, egressevidence.Authorization{Kind: egressevidence.AuthorizationNone})
		if !result.RedactedDLPOnly && len(result.DLPMatches) > 0 {
			t.matchesWithForm(SiteWSContentOriginal, result.DLPMatches, false, true)
		}
		return
	}
	t.matches(SiteWSContentOriginal, result.DLPMatches, blocked)
}

func (t *wsEgressTracker) text(result scanner.TextDLPResult) {
	if t == nil {
		return
	}
	status := egressobserve.Text(result)
	if status == metrics.EgressFindingIncomplete || status == metrics.EgressUnverified {
		t.recordIncompleteInspection()
	}
}

type wsEgressKey struct{}

func wsEgressFromContext(ctx context.Context) *wsEgressTracker {
	t, _ := ctx.Value(wsEgressKey{}).(*wsEgressTracker)
	return t
}

// The dialer reads the HTTP response only after flushing the upgrade request.
// A failed write leaves the release uncertain even if no response arrived.
type wsUpgradeWrite struct {
	net.Conn
	attempted, flushed bool
}

func (c *wsUpgradeWrite) Write(b []byte) (int, error) {
	c.attempted = true
	return c.Conn.Write(b)
}

func (c *wsUpgradeWrite) Read(b []byte) (int, error) {
	c.flushed = true
	return c.Conn.Read(b)
}

func (r *wsRelay) refuseWSEgress() bool {
	if !r.egress.refused() {
		return false
	}
	r.writeClientClose(ws.StatusPolicyViolation, "WebSocket evidence unavailable")
	r.writeUpstreamClose(ws.StatusPolicyViolation, "WebSocket evidence unavailable")
	return true
}
