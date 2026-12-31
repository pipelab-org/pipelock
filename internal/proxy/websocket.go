// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"

	"github.com/luckyPipewrench/pipelock/internal/addressprotect"
	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/authority"
	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/capture"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/contract/egresswriter"
	"github.com/luckyPipewrench/pipelock/internal/decide"
	"github.com/luckyPipewrench/pipelock/internal/edition"
	"github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/egressobserve"
	"github.com/luckyPipewrench/pipelock/internal/envelope"
	"github.com/luckyPipewrench/pipelock/internal/extract"
	"github.com/luckyPipewrench/pipelock/internal/httpstream"
	"github.com/luckyPipewrench/pipelock/internal/jsonnumber"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/redact"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
	plwsutil "github.com/luckyPipewrench/pipelock/internal/wsutil"
)

const responseScanLayer = "response_scan"

// wsSemaphore limits concurrent WebSocket proxy connections.
// Capacity is fixed on first use (sync.Once). Config reload changes to
// max_concurrent_connections require a restart to take effect.
var (
	wsSem     *tunnelSemaphore
	wsSemOnce sync.Once
)

func getWSSemaphore(capacity int) *tunnelSemaphore {
	wsSemOnce.Do(func() {
		wsSem = newTunnelSemaphore(capacity)
	})
	return wsSem
}

// wsRelay holds per-connection state for a proxied WebSocket connection.
type wsRelay struct {
	egress                 *wsEgressTracker // owned by the client relay goroutine
	egressTarget           *url.URL
	serverPolicyHash       string
	clientConn             net.Conn
	upstreamConn           net.Conn
	scanner                *scanner.Scanner
	proxy                  *Proxy
	receiptShard           receipt.EmitOpts
	clientFrameAdmission   receipt.EmitOpts // client relay only
	clientReceiptCfg       *config.Config   // client relay only: decision-time config for live wording refusals
	upstreamFrameAdmission receipt.EmitOpts // upstream relay only
	requestActionID        string
	cfg                    *config.Config
	redaction              *redactionRuntime
	agent                  string
	metricAgent            string
	actorAuth              envelope.ActorAuth  // provenance of agent identity; gates CEE session-key namespacing
	attribution            edition.Attribution // local audit snapshot for this relay
	correlation            audit.CorrelationID // vetted emit.correlation_header tag from the upgrade request
	clientIP               string
	requestID              string
	targetURL              string
	hostname               string
	path                   string
	maxMsg                 int
	scanText               bool
	allowBinary            bool

	upstreamIncomplete   bool // written only by upstreamToClient, read after it returns
	tailBudgetOnce       sync.Once
	tailBudget           *normalize.StreamTailBudget
	clientTailBudgetOnce sync.Once
	clientTailBudget     *normalize.StreamTailBudget
	// upstreamCancelled records that the upstream direction ended because the
	// relay or a local close stopped it, not because the upstream finished or
	// broke off. Written only by upstreamToClient, read after it returns.
	upstreamCancelled   bool
	panicked            atomic.Bool               // either pump can panic; read after both return
	evidenceBlockLogged atomic.Bool               // see logEvidenceBlockOnce
	clientClosing       atomic.Bool               // client sent Close; only the upstream Close reply may follow
	upstreamControlMu   sync.Mutex                // serializes relay-originated Close and Pong frames to upstream
	clientCloseDeadline atomic.Pointer[time.Time] // one grace deadline, never renewed by discarded frames
	// reqPolicyHeaders and reqPolicyPath are the handshake route inputs reused
	// for per-frame request_policy evaluation, so a frame is judged against the
	// same escaped path and method-override headers as the handshake gate.
	reqPolicyHeaders http.Header
	reqPolicyPath    string
	redactionLog     *redact.Report
	rec              session.Recorder // live escalation level for UpgradeAction; nil when profiling disabled
	taintSessionKey  string           // rotation-safe key re-resolved for every response observation
	terminalOnce     sync.Once        // ensures only one terminal receipt (kill_switch/session_deny) is emitted across concurrent relay goroutines
	audienceMu       sync.Mutex
	audienceAllows   map[string]struct{} // reset for each client frame to suppress body/direct duplicate telemetry
	droppedDLPMu     sync.Mutex
	droppedDLP       map[string]struct{} // reset for each client frame to suppress body/direct duplicate telemetry
	// clientDataBytes is the size of the client message being checked, and zero
	// for control frames. clientIncomplete is the reason already recorded when
	// audit mode sends it without a finished scan. Client relay only.
	clientDataBytes           int
	clientIncomplete          string
	clientIncompleteRedaction *redact.Report

	// lastActivity is the shared idle clock, updated by BOTH relay directions
	// on every frame read as monotonic nanoseconds since clockStart. Idle is
	// measured across the whole connection, not per-direction: a server
	// pushing frames while the client is silent (or vice versa) keeps the
	// connection alive. Measuring idle per-direction would reap the silent side
	// at idle_timeout and tear down an actively streaming socket.
	clockStart   time.Time
	lastActivity atomic.Int64
}

// touch records frame activity on the shared idle clock. Called by both relay
// directions so either side's traffic (including ping/pong keepalives) keeps
// the connection alive.
func (r *wsRelay) touch() {
	r.lastActivity.Store(time.Since(r.clockStart).Nanoseconds())
}

// idleDeadline returns the next read deadline based on the shared activity
// clock. A read that wakes at this deadline re-checks idleExpired before
// tearing down, so activity on the OTHER direction (which advanced
// lastActivity) re-arms instead of reaping.
func (r *wsRelay) idleDeadline(idleTimeout time.Duration) time.Time {
	return r.clockStart.Add(time.Duration(r.lastActivity.Load()) + idleTimeout)
}

// idleExpired reports whether the whole connection has been idle (no frame in
// either direction) for at least idleTimeout.
func (r *wsRelay) idleExpired(idleTimeout time.Duration) bool {
	return time.Since(r.clockStart)-time.Duration(r.lastActivity.Load()) >= idleTimeout
}

// escalationLevel returns the live escalation level from the session recorder.
// Returns 0 (normal) when the recorder is nil (profiling disabled).
func (r *wsRelay) escalationLevel() int {
	if sess, ok := r.rec.(*SessionState); ok && sess != nil {
		return sess.EffectiveEscalationLevel(adaptiveScopeForHost(r.hostname))
	}
	if r.rec == nil {
		return 0
	}
	return r.rec.EscalationLevel()
}

// A frame can emit supporting scan, policy and delivery decisions.
const nativeWSMessageRecords = 15 + receipt.DLPWarningSlots

func (r *wsRelay) frameReceiptConfig(boundary string) *config.Config {
	if boundary == boundaryUpstreamSend && r.clientReceiptCfg != nil {
		return r.clientReceiptCfg
	}
	return r.cfg
}

func (r *wsRelay) emitFrameReceipt(boundary string, admission, opts receipt.EmitOpts) error {
	r.refuseFrameEffect(opts, boundary)
	return r.proxy.emitReceipt(withReceiptConfig(withReceiptShard(opts, firstReceiptShard(admission, r.receiptShard)), r.frameReceiptConfig(boundary)))
}

func (r *wsRelay) emitReceipt(boundary string, opts receipt.EmitOpts) error {
	r.refuseFrameEffect(opts, boundary)
	return r.proxy.emitReceipt(withReceiptConfig(withReceiptShard(opts, r.receiptShard), r.cfg))
}

func wsFrameEffectBoundary(direction string) string {
	if direction == audit.DirectionServerToClient {
		return boundaryDownstreamDelivery
	}
	return boundaryUpstreamSend
}

func (r *wsRelay) refuseFrameEffect(opts receipt.EmitOpts, boundary string) {
	opts.ActionID, opts.ParentActionID = "", r.requestActionID
	r.proxy.refuseEffect(receiptEffectContext(opts), r.frameReceiptConfig(boundary), opts, boundary)
}

func (r *wsRelay) resetCredentialAudienceAllows() {
	r.audienceMu.Lock()
	r.audienceAllows = make(map[string]struct{})
	r.audienceMu.Unlock()
}

func (r *wsRelay) egressMetrics() *metrics.Metrics {
	if r.proxy == nil {
		return nil
	}
	return r.proxy.metrics
}

func (r *wsRelay) resetDroppedDLP() {
	r.droppedDLPMu.Lock()
	r.droppedDLP = make(map[string]struct{})
	r.droppedDLPMu.Unlock()
}

func (r *wsRelay) recordCredentialAudienceAllows(allows []scanner.CredentialAudienceAllow) error {
	if r.proxy == nil || len(allows) == 0 {
		return nil
	}
	allows = uniqueCredentialAudienceAllows(allows)
	keyFor := func(allow scanner.CredentialAudienceAllow) string {
		return allow.PatternName + "\x00" + allow.Surface + "\x00" + allow.Destination
	}
	r.audienceMu.Lock()
	defer r.audienceMu.Unlock()
	pending := allows[:0]
	for _, allow := range allows {
		if _, exists := r.audienceAllows[keyFor(allow)]; !exists {
			pending = append(pending, allow)
		}
	}
	actx := newHTTPAuditContext(r.auditProvenanceCtx(), r.proxy.logger, httpAuditEvent{Method: "WS", TargetURL: r.targetURL, ClientIP: r.clientIP, RequestID: r.requestID, Agent: r.agent})
	admission := firstReceiptShard(r.clientFrameAdmission, r.receiptShard)
	return confirmCredentialAudienceAllows(admission, pending, func(opts receipt.EmitOpts, err error) (receipt.EmitOpts, error) {
		return r.proxy.resolveNativeAdmission(r.cfg, opts, err)
	}, func(allow scanner.CredentialAudienceAllow, reserved receipt.EmitOpts) error {
		if err := r.proxy.recordCredentialAudienceAllow(r.cfg, actx, allow, TransportWS, "WS", r.targetURL, r.requestID, r.agent, reserved); err != nil {
			return err
		}
		if r.audienceAllows == nil {
			r.audienceAllows = make(map[string]struct{})
		}
		r.audienceAllows[keyFor(allow)] = struct{}{}
		return nil
	})
}

// blockOnCredentialAudienceReceiptFailure closes the WebSocket relay in both
// directions when flight_recorder.require_receipts is on and a credential
// audience allow receipt could not be durably confirmed before the frame
// carrying it would have been forwarded. It mirrors the redaction/DLP close
// path used elsewhere in this file. Every client-frame scan reaches it before
// forwarding: scanClientText and scanClientCrossMessageText call it directly,
// and scanClientMessageBody surfaces CredentialAudienceReceiptErr, which
// handleClientMessageBodyResult checks first.
func (r *wsRelay) blockOnCredentialAudienceReceiptFailure(log *audit.Logger, err error) bool {
	if isNativeCapacityStop(err) {
		return false
	}
	blockedErr := newCredentialAudienceReceiptBlockedRequest(err)
	log.LogBlocked(newHTTPAuditContext(r.auditProvenanceCtx(), log, httpAuditEvent{Method: "WS", TargetURL: r.targetURL, ClientIP: r.clientIP, RequestID: r.requestID, Agent: r.agent}), blockedErr.layer, blockedErr.detail)
	r.proxy.metrics.RecordWSScanHit(blockedErr.layer)
	_ = r.emitFrameReceipt(boundaryUpstreamSend, r.clientFrameAdmission, receipt.EmitOpts{
		ActionID:  receipt.NewActionID(),
		Verdict:   config.ActionBlock,
		Layer:     blockedErr.layer,
		Pattern:   blockedErr.decisivePattern(),
		Transport: TransportWS,
		Method:    "WS",
		Target:    r.targetURL,
		RequestID: r.requestID,
		Agent:     r.agent,
	})
	closePayload := blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(r.requestID).CloseFramePayload()
	r.writeClientClose(ws.StatusPolicyViolation, closePayload)
	r.writeUpstreamClose(ws.StatusPolicyViolation, closePayload)
	return true
}

// recordSignal records an adaptive enforcement signal on the relay's session
// recorder. No-op when the recorder is nil or adaptive enforcement is disabled.
func (r *wsRelay) recordSignal(sig session.SignalType, log *audit.Logger) {
	r.recordFinding(sig, log, "", "")
}

func (r *wsRelay) recordFinding(sig session.SignalType, log *audit.Logger, scannerName, reason string) {
	if r.rec == nil || !r.cfg.AdaptiveEnforcement.Enabled {
		return
	}
	sessionKey := sessionKeyFor(r.cfg, r.agent, r.clientIP, r.actorAuth)
	policyHash := ""
	if r.cfg != nil {
		policyHash = r.cfg.CanonicalPolicyHash()
	}
	recordAdaptiveSignalForScope(r.rec, adaptiveScopeForHost(r.hostname), sig, &r.cfg.AdaptiveEnforcement, &r.cfg.Airlock, decide.EscalationParams{
		Threshold:     r.cfg.AdaptiveEnforcement.EscalationThreshold,
		Logger:        log,
		Metrics:       r.proxy.metrics,
		Session:       sessionKey,
		ClientIP:      r.clientIP,
		RequestID:     r.requestID,
		DenialScanner: scannerName,
		DenialReason:  reason,
		PolicyHash:    policyHash,
	})
}

// wsRelayStats collects per-connection counters for audit logging.
type wsRelayStats struct {
	clientToServer int64
	serverToClient int64
	textFrames     int64
	binaryFrames   int64
	blocked        bool // true if relay terminated due to a policy/DLP/injection block
	panicked       bool // unexpected internal failure, distinct from policy denial
	incomplete     bool // upstream ended without completing its WebSocket stream
	cancelled      bool // the relay or a local close ended the upstream direction
}

func (s wsRelayStats) closeOutcome() (ws.StatusCode, string) {
	switch {
	case s.panicked:
		return ws.StatusInternalServerError, "relay_panic"
	case s.blocked:
		return ws.StatusPolicyViolation, "policy_blocked"
	case s.incomplete:
		return ws.StatusAbnormalClosure, receiptReasonIncomplete
	case s.cancelled:
		return ws.StatusGoingAway, httpstream.Cancelled
	default:
		return ws.StatusNormalClosure, "complete"
	}
}

// recordWSRelayCompletion counts policy blocks separately from internal
// failures and entitlement teardown. Neither is a normal completion.
func (p *Proxy) recordWSRelayCompletion(stats wsRelayStats, revoked bool) {
	if stats.panicked || revoked {
		return
	}
	if stats.blocked {
		p.metrics.RecordWSBlocked()
	} else {
		p.metrics.RecordWSCompleted()
	}
}

// handleWebSocket handles /ws WebSocket proxy requests.
func (p *Proxy) handleWebSocket(w http.ResponseWriter, r *http.Request) {
	activity := beginDecision(r.Context(), TransportWS)
	defer activity.finishResponse(w.Header())
	r = p.withReceiptEvidence(r)
	start := time.Now()
	selectedReceiptShard, admissionErr := p.reserveReceiptAdmission()
	if admissionErr != nil {
		refuseReceiptAdmission(w, admissionErr, activity)
		return
	}
	defer selectedReceiptShard.ReleaseNativeAdmission()
	warnCtx, finishWarnings := p.receiptWarningContext(r.Context(), selectedReceiptShard)
	defer finishWarnings()
	r = r.WithContext(warnCtx)
	r = r.WithContext(context.WithValue(r.Context(), ctxKeyReceiptShard, selectedReceiptShard))

	clientIP, requestID := requestMeta(r)

	// Resolve per-agent config and scanner from a single registry snapshot.
	// This prevents TOCTOU races during hot-reload where knownProfiles()
	// and resolveAgent() could read different registries. The contract
	// loader is captured for the handshake gate; per-frame scanning stays
	// independent and unchanged.
	resolved, id, envEmitter, snapshotContractLoader, r, releaseLicense, serverPolicyHash := p.resolveWebSocketAgentRuntime(r)
	defer releaseLicense()
	cfg := resolved.Config
	agent := id.Name
	if agent == "" {
		agent = agentAnonymous
	}
	refusalOpts := adaptiveRefusalOptions{config: cfg, agent: agent, clientIP: clientIP, auth: id.Auth, host: func() string { return refusalTargetHost(r) }, transport: TransportWS}
	w = p.withAdaptiveRefusal(w, refusalOpts)
	// Carry the provenance grade from the moment identity resolves, so every
	// audit context built from r.Context() below reports the real grade.
	r = r.WithContext(withResolvedAgent(r.Context(), id, resolved))
	var v3AdmissionID string
	var upstreamAdmitted bool
	emitWebSocketReceipt := func(opts receipt.EmitOpts) string {
		activity.observeRefusal(opts.Verdict)
		if p.v3ReceiptsEnabled() && opts.Verdict == config.ActionBlock {
			if upstreamAdmitted {
				opts.ActionID = ""
			}
			id := p.refuseEffect(r.Context(), cfg, opts, boundaryUpstreamSend)
			blockreason.SetRecordedReceipt(w.Header(), id)
			return id
		}
		opts = withReceiptShard(opts, selectedReceiptShard)
		if opts.Layer == nativeStreamCloseLayer {
			opts = opts.NativeTerminal()
		}
		opts = withReceiptConfig(opts, cfg)
		if e := p.receiptEmitterPtr.Load(); e != nil && p.emitReceiptWithEmitter(opts, e) == nil {
			blockreason.SetRecordedReceipt(w.Header(), opts.ActionID)
			return opts.ActionID
		}
		return ""
	}
	if err := p.verifyInboundEnvelope(r, cfg); err != nil {
		p.logger.LogError(audit.NewMethodLogContext(r.Method), fmt.Errorf("inbound envelope verify rejected WebSocket: %w", err))
		pattern := inboundEnvelopeFailurePattern(err)
		p.recordDecision(config.ActionBlock, blockLayerMediationEnvelope, pattern, TransportWS, requestID)
		logEarlyRefusal(r.Context(), p.logger, earlyRefusal{layer: blockLayerMediationEnvelope, reason: pattern, clientIP: clientIP, requestID: requestID, agent: agent})
		emitWebSocketReceipt(receipt.EmitOpts{
			ActionID:  receipt.NewActionID(),
			Verdict:   config.ActionBlock,
			Layer:     blockLayerMediationEnvelope,
			Pattern:   pattern,
			Transport: TransportWS,
			Method:    r.Method,
			Target:    r.URL.String(),
			RequestID: requestID,
			Agent:     agent,
		})
		writeBlockedError(w,
			blockInfoFor(blockreason.EnvelopeVerifyFailed, blockLayerMediationEnvelope).WithRequestID(requestID),
			"inbound mediation envelope verification failed", http.StatusForbidden)
		return
	}
	// Strip inbound mediation envelope headers after optional trust
	// verification so forged mediation metadata cannot survive to upstreams.
	envelope.StripInbound(r.Header)
	authorityRef, authorityCarrierErr := consumeAuthorityHeader(r)
	sc, releaseScanner, scOK := p.pinResolvedScanner(resolved)
	defer releaseScanner()
	r, correlation := attachRequestCorrelation(r, cfg, sc)
	if !scOK {
		p.recordDecision(config.ActionBlock, scannerLabelUnavailable, scannerPatternUnavailable, TransportWS, requestID)
		logEarlyRefusal(r.Context(), p.logger, earlyRefusal{layer: scannerLabelUnavailable, reason: scannerPatternUnavailable, detail: audit.BlockDetail{Class: audit.BlockClassInfrastructureError}, clientIP: clientIP, requestID: requestID, agent: agent})
		emitWebSocketReceipt(receipt.EmitOpts{
			ActionID:  receipt.NewActionID(),
			Verdict:   config.ActionBlock,
			Layer:     scannerLabelUnavailable,
			Pattern:   scannerPatternUnavailable,
			Transport: TransportWS,
			Method:    r.Method,
			Target:    r.URL.String(),
			RequestID: requestID,
			Agent:     agent,
		})
		writeBlockedError(w,
			blockInfoFor(blockreason.PatternUnavailable, scannerLabelUnavailable).WithRequestID(requestID),
			scannerPatternUnavailable, http.StatusServiceUnavailable)
		return
	}

	if !cfg.WebSocketProxy.Enabled {
		writeBlockedError(w,
			blockInfoFor(blockreason.NotEnabled, "").WithRequestID(requestID),
			"WebSocket proxy not enabled", http.StatusNotFound)
		return
	}

	attribution := AttributionFromContext(r.Context())
	log := p.logger.With("agent", agent).WithCorrelation(correlation).WithAttribution(attribution)

	// Extract and validate target URL. Uses the same extraction logic as /fetch
	// to handle unencoded '&' in target URLs without silent truncation.
	targetURL := extractTargetURL(r)
	if targetURL == "" {
		writeBlockedError(w,
			blockInfoFor(blockreason.BadRequest, "").WithRequestID(requestID),
			"missing 'url' query parameter", http.StatusBadRequest)
		return
	}

	targetURL = stripFetchControlChars(targetURL)

	parsed, err := url.Parse(targetURL)
	if err != nil || (parsed.Scheme != "ws" && parsed.Scheme != "wss") {
		writeBlockedError(w,
			blockInfoFor(blockreason.SchemeBlocked, scanner.ScannerScheme).WithRequestID(requestID),
			"invalid URL: must be ws or wss", http.StatusBadRequest)
		return
	}

	// Map ws->http, wss->https for the scanner pipeline (scanner expects HTTP schemes).
	scanScheme := schemeHTTP
	if parsed.Scheme == "wss" {
		scanScheme = schemeHTTPS
	}
	scanTarget := *parsed
	scanTarget.Scheme = scanScheme
	if scanTarget.Path == "" {
		scanTarget.Path = "/"
	}
	scanURL := scanTarget.String()

	actx := newHTTPAuditContext(r.Context(), log, httpAuditEvent{Method: "WS", TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent})

	// Run through all 9 scanner layers.
	wsScanCtx := scanner.WithDLPWarnContext(r.Context(), scanner.DLPWarnContext{
		Method: "WS", URL: scanURL, ClientIP: clientIP,
		RequestID: requestID, Agent: agent, Transport: TransportWS, PolicyHash: cfg.CanonicalPolicyHash(),
	})
	evidence := p.newWSEgressTrackerForPolicy(wsScanCtx, cfg, serverPolicyHash, sc, parsed)
	defer evidence.close()
	if evidence != nil {
		wsScanCtx = context.WithValue(wsScanCtx, wsEgressKey{}, evidence)
	}
	r = r.WithContext(wsScanCtx)
	resultCheck := p.metrics.BeginEgressCheck()
	result := sc.ScanWebSocket(wsScanCtx, targetURL)
	resultCheck.Finish(egressobserve.URL(result))
	p.metrics.RecordURLDecisions(TransportWS, result.Decisions)
	urlBlocked := urlResultBlocks(cfg, sc, scanURL, result)
	sentResult := evidence.sentURL(sc, targetURL, result, urlBlocked)
	evidence.allows(SiteWSURLTarget, sentResult.CredentialAudienceAllows)
	if err := p.recordCredentialAudienceAllows(cfg, actx, result.CredentialAudienceAllows, TransportWS, "WS", targetURL, requestID, agent, withReceiptCredentialContext(selectedReceiptShard, r.Context())); err != nil {
		if refuseReceiptCapacity(w, err, activity) {
			return
		}
		blockedErr := newCredentialAudienceReceiptBlockedRequest(err)
		log.LogBlocked(actx, blockedErr.layer, blockedErr.detail)
		writeBlockedError(w,
			blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(requestID),
			"blocked: "+blockedErr.reason, http.StatusForbidden)
		return
	}
	r = r.WithContext(withAllowedSSRFDialScanSnapshot(r.Context(), sc, parsed.Hostname(), effectiveURLPort(parsed), result))

	// Capture observer: record WebSocket URL verdict for policy replay.
	{
		findings := urlResultToFindings(result)
		action := config.ActionAllow
		if !result.Allowed {
			action = config.ActionBlock
		}
		p.captureObs.ObserveURLVerdict(r.Context(), &capture.URLVerdictRecord{
			Subsurface:        "ws_url",
			Transport:         TransportWS,
			SessionID:         captureSessionKey(agent, clientIP),
			SessionIDOriginal: captureSessionKeyOriginal(agent, clientIP),
			RequestID:         requestID,
			ConfigHash:        cfg.CanonicalPolicyHash(),
			Agent:             agent,
			Profile:           id.Profile,
			// WebSocket captures here describe the HTTP upgrade handshake,
			// not later frame semantics.
			ActionClass:       captureHTTPActionClass(r.Method),
			Request:           capture.CaptureRequest{Method: r.Method, URL: targetURL},
			RawFindings:       findings,
			EffectiveFindings: findings,
			EffectiveAction:   action,
			Outcome:           captureOutcome(action, result.Allowed),
		})
	}

	// Session profiling: record BEFORE the enforce-mode early return so adaptive
	// signals (SignalBlock) fire even for blocked requests. Pass deferClean=true
	// so header DLP findings on the same handshake don't get offset by early decay.
	sr := p.recordSessionActivityWithUserAgent(sessionActivityOptions{
		ClientIP:    clientIP,
		Agent:       agent,
		Hostname:    parsed.Hostname(),
		RequestID:   requestID,
		UserAgent:   r.UserAgent(),
		ActorAuth:   id.Auth,
		Result:      result,
		ObserveOnly: !result.Allowed && !urlBlocked,
		Config:      cfg,
		Logger:      log,
		DeferClean:  true,
	})
	// wsHasFinding excludes IsAdaptiveNeutral (protective + infrastructure errors)
	// so DNS resolver failures don't taint downstream "finding" behavior. Fail-closed
	// enforcement still fires via !result.Allowed.
	wsHasFinding := !result.Allowed && (!result.IsAdaptiveNeutral() || result.IsEntropyOnly())
	var wsGate ContractGateOutput

	if !result.Allowed {
		status := http.StatusForbidden
		if result.Scanner == scanner.ScannerRateLimit {
			status = http.StatusTooManyRequests
		}
		if urlBlocked {
			evidence.urlResult(result, true)
			p.metrics.RecordWSBlocked()
			recordedID := emitWebSocketReceipt(receipt.EmitOpts{
				ActionID:  receipt.NewActionID(),
				Verdict:   config.ActionBlock,
				Layer:     result.Scanner,
				Pattern:   result.Reason,
				Transport: TransportWS,
				Method:    "WS",
				Target:    targetURL,
				RequestID: requestID,
				Agent:     agent,
			})
			log.LogBlockedDetail(actx.WithDecisionEvidence(recordedID, cfg.CanonicalPolicyHash()), result.Scanner, result.Reason, auditDetailFromResult(result))
			if cfg.ExplainBlocksEnabled() && result.Hint != "" {
				w.Header().Set("X-Pipelock-Hint", result.Hint)
			}
			writeBlockedError(w, blockInfoForResult(result).WithRequestID(requestID),
				"WebSocket blocked: "+result.Reason, status)
			return
		}
		// Audit mode: base action is "warn". Adaptive escalation may upgrade to block.
		baseAction := config.ActionWarn
		effectiveAction := baseAction
		if !result.IsEntropyOnly() {
			effectiveAction = decide.UpgradeAction(baseAction, sr.Level, &cfg.AdaptiveEnforcement)
		}
		if effectiveAction == config.ActionBlock {
			evidence.urlResult(result, true)
			sessionKey := sessionKeyFor(cfg, agent, clientIP, id.Auth)
			recordAdaptiveUpgrade(log, p.metrics, adaptiveUpgrade{SessionKey: sessionKey, Level: session.EscalationLabel(sr.Level), FromAction: baseAction, ToAction: effectiveAction, Scanner: result.Scanner, ClientIP: clientIP, RequestID: requestID})
			p.metrics.RecordWSBlocked()
			recordedID := emitWebSocketReceipt(receipt.EmitOpts{
				ActionID:  receipt.NewActionID(),
				Verdict:   config.ActionBlock,
				Layer:     result.Scanner,
				Pattern:   result.Reason + " (escalated)",
				Transport: TransportWS,
				Method:    "WS",
				Target:    targetURL,
				RequestID: requestID,
				Agent:     agent,
			})
			log.LogBlockedDetail(actx.WithDecisionEvidence(recordedID, cfg.CanonicalPolicyHash()), result.Scanner, result.Reason+" (escalated)", auditDetailFromResult(result))
			writeBlockedError(w, blockInfoForResult(result).WithRequestID(requestID),
				adaptiveBlockDetail(adaptiveAudit{log, clientIP, requestID}, sr.recorder, cfg, adaptiveScopeForHost(parsed.Hostname()), result.Scanner), status)
			return
		}
		log.LogAnomaly(actx, result.Scanner,
			result.Reason, result.Score)
	}

	evidence.urlResult(sentResult, false)
	if sr.Blocked {
		info, status := sr.blockResponse()
		if sr.capacityDenied {
			log.LogBlocked(actx, sessionCapacityLayer, sr.Detail)
			p.metrics.RecordWSBlocked()
		} else {
			logSessionProfilingRefusal(r.Context(), p.logger, earlyRefusal{reason: sr.Detail, clientIP: clientIP, requestID: requestID, agent: agent})
		}
		emitWebSocketReceipt(receipt.EmitOpts{
			ActionID:  receipt.NewActionID(),
			Verdict:   config.ActionBlock,
			Layer:     info.Layer,
			Pattern:   sr.Detail,
			Transport: TransportWS,
			Method:    "WS",
			Target:    targetURL,
			RequestID: requestID,
			Agent:     agent,
		})
		writeBlockedError(w,
			info.WithRequestID(requestID), sr.Detail, status)
		return
	}

	// block_all enforcement: deny ALL traffic (including clean) when the
	// session is at an escalation level with block_all=true.
	if sr.Level > 0 && decide.UpgradeAction("", sr.Level, &cfg.AdaptiveEnforcement) == config.ActionBlock {
		sessionKey := sessionKeyFor(cfg, agent, clientIP, id.Auth)
		recordAdaptiveUpgrade(log, p.metrics, adaptiveUpgrade{SessionKey: sessionKey, Level: session.EscalationLabel(sr.Level), FromAction: "", ToAction: config.ActionBlock, Scanner: adaptiveSessionDeny, ClientIP: clientIP, RequestID: requestID})
		p.metrics.RecordWSBlocked()
		emitWebSocketReceipt(receipt.EmitOpts{
			ActionID:  receipt.NewActionID(),
			Verdict:   config.ActionBlock,
			Layer:     adaptiveSessionDeny,
			Pattern:   "session escalation level " + session.EscalationLabel(sr.Level),
			Transport: TransportWS,
			Method:    "WS",
			Target:    targetURL,
			RequestID: requestID,
			Agent:     agent,
		})
		writeBlockedError(w,
			blockInfoFor(blockreason.EscalationLevel, "").WithRequestID(requestID),
			adaptiveBlockDetail(adaptiveAudit{log, clientIP, requestID}, sr.recorder, cfg, adaptiveScopeForHost(parsed.Hostname()), adaptiveSessionDeny),
			http.StatusForbidden)
		return
	}

	var headerSR SessionResult
	// Budget admission check: enforce request count and domain limits.
	if err := resolved.Budget.CheckAdmission(strings.ToLower(parsed.Hostname())); err != nil {
		reason := err.Error()
		log.LogBlocked(actx, "budget", reason)
		p.metrics.RecordWSBlocked()
		emitWebSocketReceipt(receipt.EmitOpts{
			ActionID:  receipt.NewActionID(),
			Verdict:   config.ActionBlock,
			Layer:     "budget",
			Pattern:   reason,
			Transport: TransportWS,
			Method:    "WS",
			Target:    targetURL,
			RequestID: requestID,
			Agent:     agent,
		})
		writeBlockedError(w,
			blockInfoFor(blockreason.RateLimit, scanner.ScannerRateLimit).WithRequestID(requestID),
			"WebSocket blocked: "+reason, http.StatusTooManyRequests)
		return
	}

	// Check connection semaphore.
	sem := getWSSemaphore(cfg.WebSocketProxy.MaxConcurrentConnections)
	if !sem.TryAcquire() {
		logEarlyRefusal(r.Context(), p.logger, earlyRefusal{layer: scanner.ScannerRateLimit, reason: scanner.WebSocketCapacityReason, detail: audit.BlockDetail{Class: audit.BlockClassProtective}, clientIP: clientIP, requestID: requestID, agent: agent})
		writeBlockedError(w,
			blockInfoFor(blockreason.RateLimit, scanner.ScannerRateLimit).WithRequestID(requestID),
			scanner.WebSocketCapacityReason, http.StatusServiceUnavailable)
		return
	}
	defer sem.Release()

	// Build headers for upstream handshake.
	fwdHeaders := p.buildWSForwardHeaders(r, parsed, cfg, sc)

	// DLP-scan forwarded header values regardless of destination.
	// A finished finding in audit mode is logged and the handshake continues.
	// An unfinished scan is not forwarded: a finding already in hand is a
	// refusal, and a stop with no finding is classified by the caller.
	wsHeaderBlockedResult, wsHeaderHardBlock, wsHeaderAction, wsHeaderReason, wsHeaderPattern, wsHeaderReceiptErr := p.dlpScanWSHeaders(r.Context(), fwdHeaders, sc, cfg, targetURL, actx)
	if refuseTextDLPScanErrorForContext(r.Context(), w, log, actx, requestID, wsHeaderReceiptErr) {
		return
	}
	if wsHeaderReceiptErr != nil {
		if refuseReceiptCapacity(w, wsHeaderReceiptErr, activity) {
			return
		}
		blockedErr := newCredentialAudienceReceiptBlockedRequest(wsHeaderReceiptErr)
		log.LogBlocked(actx, blockedErr.layer, blockedErr.detail)
		writeBlockedError(w,
			blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(requestID),
			"blocked: "+blockedErr.reason, http.StatusForbidden)
		return
	}
	if blocked, hardBlock, action, reason := wsHeaderBlockedResult, wsHeaderHardBlock, wsHeaderAction, wsHeaderReason; blocked {
		receiptPattern := wsHeaderPattern
		captureHeaderDLP := func(effectiveAction, skipReason string) {
			p.captureObs.ObserveDLPVerdict(r.Context(), &capture.DLPVerdictRecord{
				Subsurface:        "dlp_ws_header",
				Transport:         TransportWS,
				SessionID:         captureSessionKey(agent, clientIP),
				SessionIDOriginal: captureSessionKeyOriginal(agent, clientIP),
				RequestID:         requestID,
				ConfigHash:        cfg.CanonicalPolicyHash(),
				Agent:             agent,
				Profile:           id.Profile,
				// Header DLP captures describe the HTTP upgrade handshake, not
				// later bidirectional frame semantics.
				ActionClass:     captureHTTPActionClass(r.Method),
				Request:         capture.CaptureRequest{Method: r.Method, URL: targetURL},
				TransformKind:   capture.TransformHeaderValue,
				EffectiveAction: effectiveAction,
				Outcome:         captureOutcome(effectiveAction, false),
				SkipReason:      skipReason,
			})
		}
		if action == "" {
			action = cfg.RequestBodyScanning.Action
		}
		// An unfinished scan's finding is returned as a hard block, so warn
		// and audit mode cannot forward a credential the scan already matched.
		wsHeaderBlocked := headerDLPStopsRequest("", hardBlock, action, cfg.EnforceEnabled())
		if wsHeaderBlocked {
			action = config.ActionBlock
		} else {
			action = config.ActionWarn
		}
		wsHasFinding = true
		// Record session activity so adaptive enforcement sees header-DLP hits.
		headerSR = p.recordSessionActivityWithUserAgent(sessionActivityOptions{
			ClientIP:   clientIP,
			Agent:      agent,
			Hostname:   parsed.Hostname(),
			RequestID:  requestID,
			UserAgent:  r.UserAgent(),
			ActorAuth:  id.Auth,
			Result:     scanner.Result{Allowed: !wsHeaderBlocked, Score: 0.9},
			Config:     cfg,
			Logger:     log,
			DeferClean: false,
		})
		if !wsHeaderBlocked && cfg.AdaptiveEnforcement.Enabled && headerSR.Level > 0 {
			effectiveAction := decide.UpgradeAction(action, headerSR.Level, &cfg.AdaptiveEnforcement)
			if effectiveAction == config.ActionBlock {
				setAdaptiveBlockDetail(w, adaptiveAudit{log, clientIP, requestID}, headerSR.recorder, cfg, adaptiveScopeForHost(parsed.Hostname()), scanner.ScannerDLP)
				sessionKey := sessionKeyFor(cfg, agent, clientIP, id.Auth)
				recordAdaptiveUpgrade(log, p.metrics, adaptiveUpgrade{SessionKey: sessionKey, Level: session.EscalationLabel(headerSR.Level), FromAction: action, ToAction: effectiveAction, Scanner: audit.ScannerDLP, ClientIP: clientIP, RequestID: requestID})
				action = effectiveAction
				reason += " (escalated)"
				receiptPattern += " (escalated)"
				wsHeaderBlocked = true
			}
		}
		if evidence != nil {
			evidence.matches(SiteWSHeader, evidence.headerMatches, wsHeaderBlocked)
		}
		captureHeaderDLP(action, reason)
		if !wsHeaderBlocked && headerSR.Blocked {
			info, status := headerSR.blockResponse()
			if headerSR.capacityDenied {
				log.LogBlocked(actx, sessionCapacityLayer, headerSR.Detail)
			} else {
				logSessionProfilingRefusal(r.Context(), p.logger, earlyRefusal{reason: headerSR.Detail, clientIP: clientIP, requestID: requestID, agent: agent})
			}
			p.metrics.RecordWSBlocked()
			emitWebSocketReceipt(receipt.EmitOpts{
				ActionID:  receipt.NewActionID(),
				Verdict:   config.ActionBlock,
				Layer:     info.Layer,
				Pattern:   headerSR.Detail,
				Transport: TransportWS,
				Method:    "WS",
				Target:    targetURL,
				RequestID: requestID,
				Agent:     agent,
			})
			writeBlockedError(w, info.WithRequestID(requestID), headerSR.Detail, status)
			return
		}
		if wsHeaderBlocked {
			log.LogWSBlocked(audit.WSBlockedEvent{
				Target: targetURL, Direction: audit.DirectionClientToServer, Scanner: audit.ScannerDLP,
				Reason: reason, ClientIP: clientIP, RequestID: requestID,
				Agent: agent, AgentAuth: string(id.Auth),
			})
			p.metrics.RecordWSBlocked()
			emitWebSocketReceipt(receipt.EmitOpts{
				ActionID:  receipt.NewActionID(),
				Verdict:   config.ActionBlock,
				Layer:     "dlp_header",
				Pattern:   receiptPattern,
				Transport: TransportWS,
				Method:    "WS",
				Target:    targetURL,
				RequestID: requestID,
				Agent:     agent,
			})
			writeBlockedError(w,
				blockInfoFor(blockreason.DLPMatch, "dlp_header").WithRequestID(requestID),
				"WebSocket blocked: "+reason, http.StatusForbidden)
			return
		}
		log.LogAnomaly(actx, audit.ScannerDLP, reason, 0)
		// Independent enforced evidence can arrive during header scanning.
		// Read the live destination state rather than the earlier snapshot.
		_, headerLevel := adaptiveBlockState(headerSR.recorder, adaptiveScopeForHost(parsed.Hostname()))
		if cfg.AdaptiveEnforcement.Enabled && headerLevel > 0 &&
			decide.UpgradeAction("", headerLevel, &cfg.AdaptiveEnforcement) == config.ActionBlock {
			sessionKey := sessionKeyFor(cfg, agent, clientIP, id.Auth)
			recordAdaptiveUpgrade(log, p.metrics, adaptiveUpgrade{SessionKey: sessionKey, Level: session.EscalationLabel(headerLevel), FromAction: "", ToAction: config.ActionBlock, Scanner: adaptiveSessionDeny, ClientIP: clientIP, RequestID: requestID})
			p.metrics.RecordWSBlocked()
			emitWebSocketReceipt(receipt.EmitOpts{
				ActionID:  receipt.NewActionID(),
				Verdict:   config.ActionBlock,
				Layer:     adaptiveSessionDeny,
				Pattern:   "session escalation level " + session.EscalationLabel(headerLevel),
				Transport: TransportWS,
				Method:    "WS",
				Target:    targetURL,
				RequestID: requestID,
				Agent:     agent,
			})
			writeBlockedError(w,
				blockInfoFor(blockreason.EscalationLevel, "").WithRequestID(requestID),
				adaptiveBlockDetail(adaptiveAudit{log, clientIP, requestID}, headerSR.recorder, cfg, adaptiveScopeForHost(parsed.Hostname()), adaptiveSessionDeny),
				http.StatusForbidden)
			return
		}
	}

	// CEE handshake admission: the WebSocket target path is outbound data just
	// like a fetch or forward-proxy path. Frames are handled below after the
	// upgrade; this pre-upgrade check catches a secret split across two target
	// URLs before the second upstream handshake is dialed.
	ceeAdmission := p.admitCurrentCEE(r.Context(), ceeAdmitRequest{
		ActorAuth: id.Auth, PathPayload: pathSegments(parsed),
		TargetURL: targetURL, Agent: agent, ClientIP: clientIP, RequestID: requestID, IncludeFragments: true,
	})
	if ceeAdmission.Active {
		ceeRes := ceeAdmission.Result
		evidence.session(SiteWSHandshakeSession, ceeRes)
		ceeKey := ceeSessionKey(cfg, agent, clientIP, id.Auth)
		ceeRec, ceeBlockAll := ceeRecordSignalsAndBlockAll(ceeSignalParams{
			Result: ceeRes, Sessions: ceeAdmission.Sessions, SessionKey: ceeKey,
			AdaptiveCfg: &ceeAdmission.AdaptiveConfig, Logger: log, Metrics: p.metrics,
			Scope:    adaptiveScopeForHost(parsed.Hostname()),
			ClientIP: clientIP, RequestID: requestID,
		})

		if ceeRes.Blocked {
			log.LogWSBlocked(audit.WSBlockedEvent{
				Target: targetURL, Direction: audit.DirectionClientToServer, Scanner: "cross_request",
				Reason: ceeRes.Reason, ClientIP: clientIP, RequestID: requestID,
				Agent: agent, AgentAuth: string(id.Auth),
			})
			p.metrics.RecordWSBlocked()
			emitWebSocketReceipt(receipt.EmitOpts{
				ActionID:   receipt.NewActionID(),
				Verdict:    config.ActionBlock,
				Layer:      "cross_request",
				PolicyHash: ceeAdmission.PolicyHash,
				Pattern:    ceeReceiptPattern(ceeRes),
				Transport:  TransportWS,
				Method:     "WS",
				Target:     targetURL,
				RequestID:  requestID,
				Agent:      agent,
			})
			writeBlockedError(w,
				blockInfoFor(blockreason.CrossRequestDeny, "cross_request").WithRequestID(requestID),
				"WebSocket blocked: "+ceeRes.Reason, http.StatusForbidden)
			return
		}

		if ceeBlockAll {
			if ceeRec == nil {
				log.LogWSBlocked(audit.WSBlockedEvent{
					Target: targetURL, Direction: audit.DirectionClientToServer, Scanner: sessionCapacityLayer,
					Reason: session.ErrCapacity.Error(), ClientIP: clientIP, RequestID: requestID,
					Agent: agent, AgentAuth: string(id.Auth),
				})
				emitWebSocketReceipt(receipt.EmitOpts{
					ActionID: receipt.NewActionID(), Verdict: config.ActionBlock, Layer: sessionCapacityLayer,
					Pattern: session.ErrCapacity.Error(), Transport: TransportWS,
					Method: http.MethodGet, Target: targetURL, RequestID: requestID, Agent: agent,
				})
				p.metrics.RecordWSBlocked()
				writeBlockedError(w, blockInfoFor(blockreason.DataBudget, sessionCapacityLayer).WithRequestID(requestID), session.ErrCapacity.Error(), http.StatusServiceUnavailable)
				return
			}
			_, level := adaptiveBlockState(ceeRec, adaptiveScopeForHost(parsed.Hostname()))
			recordAdaptiveUpgrade(log, p.metrics, adaptiveUpgrade{SessionKey: ceeKey, Level: session.EscalationLabel(level), FromAction: "", ToAction: config.ActionBlock, Scanner: adaptiveSessionDeny, ClientIP: clientIP, RequestID: requestID})
			p.metrics.RecordWSBlocked()
			emitWebSocketReceipt(receipt.EmitOpts{
				ActionID:   receipt.NewActionID(),
				Verdict:    config.ActionBlock,
				Layer:      adaptiveSessionDeny,
				PolicyHash: ceeAdmission.PolicyHash,
				Pattern:    "session escalation level " + session.EscalationLabel(level),
				Transport:  TransportWS,
				Method:     "WS",
				Target:     targetURL,
				RequestID:  requestID,
				Agent:      agent,
			})
			writeBlockedError(w,
				blockInfoFor(blockreason.EscalationLevel, adaptiveSessionDeny).WithRequestID(requestID),
				adaptiveBlockDetail(adaptiveAudit{log, clientIP, requestID}, ceeRec, cfg, adaptiveScopeForHost(parsed.Hostname()), adaptiveSessionDeny), http.StatusForbidden)
			return
		}
	}

	if evidence.refused() {
		// This local refusal uses a plain 503 without a policy reason header.
		log.LogBlocked(actx, blockLayerReceiptEmission, wsEvidenceUnavailable)
		activity.finish(config.ActionBlock)
		writeHTTPError(w, wsEvidenceUnavailable, http.StatusServiceUnavailable)
		return
	}

	// request_policy runs before the contract gate so a contract allow can
	// never suppress an operation-policy block. The upgrade carries no
	// operation body, so body-predicate (GraphQL / discriminator) rules defer
	// to per-frame evaluation in the relay; only route-only rules gate the
	// handshake here.
	rpRes := p.applyRequestPolicy(requestPolicyInput{
		Host:        parsed.Hostname(),
		Method:      http.MethodGet,
		Config:      cfg,
		Path:        parsed.EscapedPath(),
		ContentType: r.Header.Get(headerContentType),
		Headers:     r.Header,
		BodyRead:    true,
		Transport:   TransportWS,
		Target:      targetURL,
		RequestID:   requestID,
		Agent:       agent,
		AuditCtx:    actx,
		Emit: func(opts receipt.EmitOpts) error {
			return p.emitRequestPolicyReceipt(withReceiptConfig(withReceiptShard(opts, selectedReceiptShard), cfg))
		},
		DeferBodyPredicate: true,
	})
	if rpRes.Block {
		p.metrics.RecordWSBlocked()
		writeBlockedError(w, rpRes.Info.WithRequestID(requestID), "WebSocket blocked by request policy: "+rpRes.Reason, http.StatusForbidden)
		return
	}

	killSwitchActive := false
	if p.ks != nil {
		killSwitchActive = p.ks.IsActiveHTTP(r).Active
	}
	gate, gateErr := EvaluateGate(ContractGateInput{
		Loader:           snapshotContractLoader,
		Agent:            policyAgent(r.Context(), agent),
		URL:              scanURL,
		Method:           http.MethodGet,
		EffectiveAction:  scannerVerdictForGate(wsHasFinding),
		ScannerVerdict:   scannerVerdictForGate(wsHasFinding),
		ScannerMatched:   wsHasFinding,
		KillSwitchActive: killSwitchActive,
		Transport:        TransportWS,
	})
	if gateErr != nil {
		gate = contractEvaluationFailedGate()
	}
	wsGate = gate
	if gate.Verdict == config.ActionBlock {
		reason := gateBlockReason(gate)
		log.LogBlocked(actx, blockLayerContract, reason)
		p.metrics.RecordWSBlocked()
		emitWebSocketReceipt(withContractReceipt(gate, receipt.EmitOpts{
			ActionID:  receipt.NewActionID(),
			Verdict:   config.ActionBlock,
			Layer:     blockLayerContract,
			Pattern:   reason,
			Transport: TransportWS,
			Method:    "WS",
			Target:    targetURL,
			RequestID: requestID,
			Agent:     agent,
		}))
		writeGateBlockedError(w, gate, "WebSocket blocked: "+reason, requestID)
		return
	}

	actionID := receipt.NewActionID()
	admissionReceipt := withReceiptShard(receipt.EmitOpts{
		ActionID:  actionID,
		Verdict:   config.ActionAllow,
		Transport: TransportWS,
		Method:    "WS",
		Target:    targetURL,
		RequestID: requestID,
		Agent:     agent,
	}, selectedReceiptShard)
	if wsGate.HasContractContext() {
		admissionReceipt = withContractReceipt(wsGate, admissionReceipt)
	}

	var clientConn net.Conn
	// A client that offers subprotocols must be told which one the upstream
	// selected, so its upgrade waits for the upstream handshake. Validate the
	// client handshake first so a malformed request never reaches the upstream.
	negotiateProtocol := len(r.Header.Values(headerNameWSProtocol)) > 0
	selectedProtocol := ""
	if negotiateProtocol {
		if err := validateWSClientHandshake(r); err != nil {
			log.LogError(actx, fmt.Errorf("client upgrade: %w", err))
			writeBlockedError(w, blockInfoFor(blockreason.BadRequest, "websocket").WithRequestID(requestID),
				"invalid WebSocket handshake", http.StatusBadRequest)
			return
		}
	}
	upgradeClient := func(receiptFailure blockreason.Reason) bool {
		delivery := deliveryEffectOptions(admissionReceipt)
		token, err := p.admitEffect(r.Context(), cfg, delivery, boundaryDownstreamDelivery)
		if err != nil {
			logReceiptAdmissionBlock(r.Context(), log, actx, err, blockLayerReceiptEmission)
			writeReceiptEffectRefusal(w, requestID, receiptFailure)
			return false
		}
		defer p.settleEffect(r.Context(), delivery, token)
		// Upgrade writes directly to the hijacked connection, so its explicit
		// reply headers must carry the confirmed receipt ID. Copy no other fields.
		replyHeaders := make(http.Header)
		blockreason.SetRecordedReceipt(replyHeaders, w.Header().Get(blockreason.HeaderRecordedReceipt))
		blockreason.SetRecordedReceipt(replyHeaders, v3AdmissionID)
		upgrader := ws.HTTPUpgrader{
			Timeout:  10 * time.Second,
			Header:   replyHeaders,
			Protocol: func(offer string) bool { return selectedProtocol != "" && offer == selectedProtocol },
		}
		var upgradeErr error
		clientConn, _, _, upgradeErr = upgrader.Upgrade(r, w)
		if upgradeErr != nil {
			log.LogError(actx, fmt.Errorf("client upgrade: %w", upgradeErr))
			// If Upgrade fails, it already wrote the HTTP error response. The
			// connection is hijacked by then, so nothing else closes it. It
			// stays set so the outcome path does not flush a hijacked writer.
			safeClose(clientConn, "ws.clientConn", log)
			return false
		}
		p.confirmObservedEffect(r.Context(), delivery, token, true)
		clientConn = p.withAdaptiveClose(clientConn, refusalOpts)
		return true
	}
	if !cfg.FlightRecorder.RequireReceipts && !p.receiptEffects.enabled && !negotiateProtocol {
		if !upgradeClient(blockreason.ReceiptEmissionFailed) {
			return
		}
		defer safeClose(clientConn, "ws.clientConn", log)
	}

	// Obtain a live session recorder for the relay. This provides live
	// escalation level lookups instead of a stale snapshot, so that
	// escalation changes during long-lived WS connections take effect.
	wsRec := p.taintRecorder
	if sm := p.sessionMgrPtr.Load(); wsRec == nil && sm != nil {
		sessionKey := responseTaintSessionKey(cfg, agent, clientIP, id.Auth)
		sess := sm.GetOrCreate(sessionKey)
		if sess == nil {
			info := blockInfoFor(blockreason.DataBudget, sessionCapacityLayer)
			log.LogBlocked(actx, sessionCapacityLayer, session.ErrCapacity.Error())
			p.metrics.RecordWSBlocked()
			emitWebSocketReceipt(receipt.EmitOpts{
				ActionID: receipt.NewActionID(), Verdict: config.ActionBlock,
				Layer: sessionCapacityLayer, Pattern: session.ErrCapacity.Error(),
				Transport: TransportWS, Method: http.MethodGet, Target: targetURL,
				RequestID: requestID, Agent: agent,
			})
			if clientConn != nil {
				plwsutil.WriteCloseFrame(clientConn, ws.StatusPolicyViolation, info.WithRequestID(requestID).CloseFramePayload())
			} else {
				writeBlockedError(w, info.WithRequestID(requestID), session.ErrCapacity.Error(), http.StatusServiceUnavailable)
			}
			return
		}
		wsRec = sess
	}
	wsScope := adaptiveScopeForHost(parsed.Hostname())

	// Airlock admission check: deny new WebSocket connections to sessions
	// already in hard/drain tier. Existing connections are torn down via
	// RegisterCancel; this blocks new ones from being established.
	wsAirlockSessions := retainAirlockSessions(nil, sr.recorder, headerSR.recorder, wsRec, p.airlockSessionForIdentity(cfg, agent, clientIP, id.Auth))
	for _, wsSess := range wsAirlockSessions {
		tier := airlockTierForScope(wsSess, wsScope)
		if tier == config.AirlockTierHard || tier == config.AirlockTierDrain {
			log.LogAirlockDeny(wsSess.key, tier, TransportWS, http.MethodGet, clientIP, requestID)
			p.metrics.RecordAirlockDenial(tier, TransportWS, http.MethodGet)
			p.metrics.RecordWSBlocked()
			emitWebSocketReceipt(receipt.EmitOpts{
				ActionID:  receipt.NewActionID(),
				Verdict:   config.ActionBlock,
				Layer:     "airlock",
				Pattern:   "airlock: WebSocket blocked during quarantine",
				Transport: TransportWS,
				Method:    "WS",
				Target:    targetURL,
				RequestID: requestID,
				Agent:     agent,
			})
			if clientConn != nil {
				_ = airlockBlockDetail(adaptiveAudit{log, clientIP, requestID}, wsSess, cfg, wsScope, tier)
				plwsutil.WriteCloseFrame(clientConn, ws.StatusPolicyViolation,
					blockInfoFor(blockreason.AirlockActive, "").WithRequestID(requestID).CloseFramePayload())
			} else {
				writeBlockedError(w,
					blockInfoFor(blockreason.AirlockActive, "").WithRequestID(requestID),
					"WebSocket blocked: airlock: WebSocket blocked during quarantine; "+airlockBlockDetail(adaptiveAudit{log, clientIP, requestID}, wsSess, cfg, wsScope, tier), http.StatusForbidden)
			}
			return
		}
	}
	if err := p.authorizeForward(r.Context(), authorityRef, authorityCarrierErr, authority.Request{
		Actor:       agent,
		Action:      string(receipt.ActionDelegate),
		Destination: targetURL,
	}, actx, TransportWS); err != nil {
		emitWebSocketReceipt(receipt.EmitOpts{
			ActionID:  actionID,
			Verdict:   config.ActionBlock,
			Layer:     blockLayerAuthority,
			Pattern:   "authority verification failed",
			Transport: TransportWS,
			Method:    "WS",
			Target:    targetURL,
			RequestID: requestID,
			Agent:     agent,
		})
		p.metrics.RecordWSBlocked()
		if clientConn != nil {
			plwsutil.WriteCloseFrame(clientConn, ws.StatusPolicyViolation,
				blockInfoFor(blockreason.AuthorityMismatch, blockLayerAuthority).WithRequestID(requestID).CloseFramePayload())
		} else {
			writeBlockedError(w,
				blockInfoFor(blockreason.AuthorityMismatch, blockLayerAuthority).WithRequestID(requestID),
				"WebSocket blocked: authority verification failed", http.StatusForbidden)
		}
		return
	}

	// Inject mediation envelope after all admission checks but before the
	// upstream handshake so the forwarded headers carry the final verdict.
	// WebSocket handshakes are body-less GETs, so content-digest is always
	// dropped from the declared component list;
	// signing covers @method, @target-uri, and pipelock-mediation.
	//
	// gobwas/ws does not expose the *http.Request it synthesizes before
	// dialing, so we build a request value here that mirrors what the
	// dialer will send: method=GET, URL=parsed(targetURL), Header=fwdHeaders,
	// Host=parsed.Host. The signer mutates req.Header (i.e. fwdHeaders)
	// in place, so Signature / Signature-Input land on the handshake
	// headers the dialer hands to the upstream server. @target-uri in
	// the signature base therefore matches the URL being dialed, even
	// though the actual dial happens a few lines later in wsDialUpstream.
	//
	// Defense-in-depth note: targetURL was already parsed successfully
	// at the top of this handler (the first url.Parse call), so the
	// second Parse below cannot fail today. The check is intentional
	// future-proofing - a later refactor that threads a different
	// targetURL through this path must still fail closed on malformed
	// input. A deliberately unreachable branch is cheaper than a
	// silent unsigned envelope on a future regression.
	if envEmitter != nil {
		parsedTarget, parseErr := url.Parse(targetURL)
		if parseErr != nil {
			blockedErr := newEnvelopeBlockedRequest(parseErr)
			log.LogBlocked(actx, blockedErr.layer, blockedErr.detail)
			p.metrics.RecordWSBlocked()
			// Emit a block receipt so handshake-time envelope denials
			// land in the audit chain. The CONNECT path already does
			// this; WebSocket parity matters because operators lose
			// visibility into sign failures otherwise.
			emitWebSocketReceipt(receipt.EmitOpts{
				ActionID:  actionID,
				Verdict:   config.ActionBlock,
				Layer:     blockedErr.layer,
				Pattern:   blockedErr.decisivePattern(),
				Transport: TransportWS,
				Method:    "WS",
				Target:    targetURL,
				RequestID: requestID,
				Agent:     agent,
			})
			if clientConn != nil {
				plwsutil.WriteCloseFrame(clientConn, ws.StatusPolicyViolation,
					blockInfoFor(blockreason.OutboundEnvelopeFailed, blockedErr.layer).WithRequestID(requestID).CloseFramePayload())
			} else {
				writeBlockedError(w,
					blockInfoFor(blockreason.OutboundEnvelopeFailed, blockedErr.layer).WithRequestID(requestID),
					"WebSocket blocked: "+blockedErr.reason, http.StatusForbidden)
			}
			return
		}
		synthReq := &http.Request{
			Method: http.MethodGet,
			URL:    parsedTarget,
			Header: fwdHeaders,
			Host:   parsedTarget.Host,
		}
		if envErr := envEmitter.InjectAndSign(synthReq, nil, envelope.BuildOpts{
			ActionID:   actionID,
			Action:     string(receipt.ActionDelegate),
			Verdict:    config.ActionAllow,
			SideEffect: string(receipt.SideEffectExternalWrite),
			Actor:      agent,
			ActorAuth:  id.Auth,
			PolicyHash: envelope.PolicyHashFromHex(cfg.CanonicalPolicyHash()),
		}); envErr != nil {
			blockedErr := newEnvelopeBlockedRequest(envErr)
			log.LogBlocked(actx, blockedErr.layer, blockedErr.detail)
			p.metrics.RecordWSBlocked()
			emitWebSocketReceipt(receipt.EmitOpts{
				ActionID:  actionID,
				Verdict:   config.ActionBlock,
				Layer:     blockedErr.layer,
				Pattern:   blockedErr.decisivePattern(),
				Transport: TransportWS,
				Method:    "WS",
				Target:    targetURL,
				RequestID: requestID,
				Agent:     agent,
			})
			if clientConn != nil {
				plwsutil.WriteCloseFrame(clientConn, ws.StatusPolicyViolation,
					blockInfoFor(blockreason.OutboundEnvelopeFailed, blockedErr.layer).WithRequestID(requestID).CloseFramePayload())
			} else {
				writeBlockedError(w,
					blockInfoFor(blockreason.OutboundEnvelopeFailed, blockedErr.layer).WithRequestID(requestID),
					"WebSocket blocked: "+blockedErr.reason, http.StatusForbidden)
			}
			return
		}
	}

	if p.legacyReceiptsRequired(cfg) {
		if err := p.emitRequiredReceipt(withReceiptConfig(admissionReceipt, cfg)); err != nil {
			blockedErr := newReceiptEmissionBlockedRequest(err)
			log.LogBlocked(actx, blockedErr.layer, blockedErr.detail)
			p.metrics.RecordWSBlocked()
			writeBlockedError(w,
				blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(requestID),
				"WebSocket blocked: "+blockedErr.reason, http.StatusForbidden)
			return
		}
		blockreason.SetRecordedReceipt(w.Header(), admissionReceipt.ActionID)
	}

	outcomeStatus := "unknown"
	outcomeBytes := int64(-1)
	outcomeReason := "incomplete"
	outcomeEmitted := false
	if p.legacyReceiptsRequired(cfg) {
		defer func() {
			aborted := recover()
			var flushErr error
			if !outcomeEmitted {
				if clientConn == nil && aborted == nil {
					flushErr = flushResponseBeforeOutcome(w, r, cfg)
					if flushErr != nil && outcomeReasonClaimsDelivery(outcomeReason, config.ActionAllow) {
						outcomeReason, outcomeBytes = flushFailureReason(outcomeReason), -1
					}
				}
				httpstream.BeginReceiptTail(r.Context())
				p.emitOutcomeReceipt(cfg, admissionReceipt, outcomeStatus, outcomeBytes, outcomeReason)
			}
			if aborted != nil {
				panic(aborted)
			}
			_ = httpstream.Abort(r.Context(), flushErr)
		}()
	}

	upstreamEffect, effectErr := p.admitEffect(r.Context(), cfg, admissionReceipt, boundaryUpstreamSend)
	if effectErr != nil {
		logReceiptAdmissionBlock(r.Context(), log, actx, effectErr, blockLayerReceiptEmission)
		writeReceiptEffectRefusal(w, admissionReceipt.RequestID, blockreason.ReceiptEmissionFailed)
		return
	}
	upstreamAdmitted = upstreamEffect != nil
	v3AdmissionID = p.v3AdmissionReceiptID(upstreamEffect, admissionReceipt.ActionID)
	defer func() { p.settleEffect(r.Context(), admissionReceipt, upstreamEffect) }()
	if cfg.FlightRecorder.RequireReceipts || p.receiptEffects.enabled {
		// Upgrade the client connection only after the required intent receipt is
		// durable. A 101 response is client egress; under require_receipts it must
		// not be written before fsync succeeds. With a subprotocol offer the
		// upgrade waits further, until the upstream has made its selection.
		if !negotiateProtocol {
			if !upgradeClient(blockreason.ReceiptEmissionFailed) {
				p.refuseAdmittedEffect(r.Context(), admissionReceipt, upstreamEffect)
				return
			}
			defer safeClose(clientConn, "ws.clientConn", log)
		}
	}
	if clientConn == nil && !negotiateProtocol {
		log.LogError(actx, fmt.Errorf("websocket client connection unavailable after admission"))
		return
	}

	// Dial upstream via SSRF-safe dialer.
	// Frames are not recorded token by token. Preserve uncertainty for this
	// trusted caller before sending the handshake. Requests refused by the
	// admission checks above cannot taint even that caller's evidence.
	p.taintIssuerSessionForStream(cfg, agent, clientIP, id.Auth, parsed)
	upstreamConn, upstreamProtocol, dialErr := p.wsDialUpstream(r.Context(), targetURL, fwdHeaders, cfg)
	var upstreamStatus ws.StatusError
	p.confirmObservedEffect(r.Context(), admissionReceipt, upstreamEffect, upstreamConn != nil || errors.As(dialErr, &upstreamStatus))
	if dialErr != nil {
		var ssrfErr *ssrfDialBlockError
		if errors.As(dialErr, &ssrfErr) {
			log.LogBlocked(actx, scanner.ScannerSSRF, ssrfErr.logDetail())
			p.metrics.RecordWSBlocked()
			emitWebSocketReceipt(receipt.EmitOpts{
				ActionID:  actionID,
				Verdict:   config.ActionBlock,
				Layer:     scanner.ScannerSSRF,
				Pattern:   string(ssrfErr.reason),
				Transport: TransportWS,
				Method:    "WS",
				Target:    targetURL,
				RequestID: requestID,
				Agent:     agent,
			})
			if clientConn == nil {
				// The client is not upgraded yet, so the refusal is an HTTP response.
				writeBlockedError(w, ssrfErr.blockInfo().WithRequestID(requestID), "WebSocket upstream destination refused", http.StatusForbidden)
				outcomeStatus = strconv.Itoa(http.StatusForbidden)
			} else {
				plwsutil.WriteCloseFrame(clientConn, ws.StatusPolicyViolation, ssrfErr.blockInfo().WithRequestID(requestID).CloseFramePayload())
				outcomeStatus = strconv.Itoa(int(ws.StatusPolicyViolation))
			}
			outcomeBytes = 0
			outcomeReason = string(ssrfErr.reason)
			return
		}
		log.LogError(actx, fmt.Errorf("upstream dial: %w", dialErr))
		if clientConn == nil {
			writeHTTPError(w, egressDialErrorMessage(dialErr, "WebSocket upstream handshake failed"), http.StatusBadGateway)
			outcomeStatus = strconv.Itoa(http.StatusBadGateway)
		} else {
			plwsutil.WriteCloseFrame(clientConn, ws.StatusInternalServerError, "upstream dial failed")
			outcomeStatus = strconv.Itoa(int(ws.StatusInternalServerError))
		}
		outcomeBytes = 0
		outcomeReason = "upstream_dial_failed"
		return
	}
	defer safeClose(upstreamConn, "ws.upstreamConn", log)
	if negotiateProtocol {
		selectedProtocol = upstreamProtocol
		if !upgradeClient(blockreason.ResponseReceiptFailed) {
			return
		}
		defer safeClose(clientConn, "ws.clientConn", log)
	}
	upstreamConn = p.withAdaptiveClose(upstreamConn, refusalOpts)
	wsAirlockSessions = retainAirlockSessions(wsAirlockSessions, p.airlockSessionForIdentity(cfg, agent, clientIP, id.Auth))
	for _, wsSess := range wsAirlockSessions {
		// Register airlock cancel for WebSocket connections. When the session
		// escalates to hard/drain, closing both ends terminates the relay.
		unregister := wsSess.registerAirlockCancel(wsScope, func() {
			safeClose(clientConn, "airlock.ws.clientConn", log)
			safeClose(upstreamConn, "airlock.ws.upstreamConn", log)
		})
		defer unregister()
	}

	p.metrics.IncrActiveWS()
	activity.finish(config.ActionAllow)
	log.LogWSOpen(targetURL, clientIP, requestID, agent)

	scanTextFrames := cfg.WebSocketProxy.ScanTextFrames == nil || *cfg.WebSocketProxy.ScanTextFrames

	// Deferred clean decay: only apply if the entire handshake was clean
	// (no URL scan hit, no header DLP hit). This prevents same-handshake
	// raise+decay when a header carries a secret but the URL is clean.
	if wsRec != nil && cfg.AdaptiveEnforcement.Enabled && !wsHasFinding && !rpRes.Observed {
		recordCleanForAdaptiveScope(wsRec, wsScope, &cfg.AdaptiveEnforcement, false, adaptiveRecoveryContext{})
	}

	relay := &wsRelay{
		egressTarget:     parsed,
		serverPolicyHash: serverPolicyHash,
		clientConn:       clientConn,
		upstreamConn:     upstreamConn,
		scanner:          sc,
		proxy:            p,
		receiptShard:     selectedReceiptShard,
		requestActionID:  actionID,
		cfg:              cfg,
		redaction:        p.currentRedactionRuntimeFor(cfg),
		agent:            agent,
		metricAgent:      id.Profile,
		actorAuth:        id.Auth,
		attribution:      attribution,
		correlation:      correlation,
		clientIP:         clientIP,
		requestID:        requestID,
		targetURL:        targetURL,
		hostname:         strings.ToLower(parsed.Hostname()),
		path:             parsed.Path,
		maxMsg:           cfg.WebSocketProxy.MaxMessageBytes,
		scanText:         scanTextFrames,
		allowBinary:      cfg.WebSocketProxy.AllowBinaryFrames,
		rec:              wsRec,
		taintSessionKey:  responseTaintSessionKey(cfg, agent, clientIP, id.Auth),
	}
	// Per-frame request_policy reuses the handshake route inputs: the escaped
	// path the handshake gate matched on and a clone of the upgrade headers (for
	// method-override parity). The frame gate is re-checked against the live
	// matcher each frame, so a hot-reloaded rule applies to open sockets.
	relay.reqPolicyHeaders = r.Header.Clone()
	relay.reqPolicyPath = parsed.EscapedPath()

	if scanTextFrames && sc.ResponseScanningEnabled() && isResponseScanExempt(relay.hostname, cfg.ResponseScanning.ExemptDomains) {
		log.LogResponseScanExempt(actx, relay.hostname)
	}

	stats := relay.run(r.Context())
	capacityStopped := selectedReceiptShard.NativeLease.Stopping()
	licenseRevoked := errors.Is(context.Cause(r.Context()), errAgentLicenseRevoked)
	if licenseRevoked {
		stats.blocked = true
	}

	p.metrics.DecrActiveWS()
	duration := time.Since(start)
	p.recordWSRelayCompletion(stats, licenseRevoked)
	p.metrics.RecordWSStats(duration, stats.clientToServer, stats.serverToClient)
	log.LogWSClose(audit.WSCloseEvent{
		Target:    targetURL,
		ClientIP:  clientIP,
		RequestID: requestID,
		Agent:     agent, AgentAuth: string(id.Auth),
		ClientToServer: stats.clientToServer,
		ServerToClient: stats.serverToClient,
		TextFrames:     stats.textFrames,
		BinaryFrames:   stats.binaryFrames,
		Duration:       duration,
	})
	outcomeCloseCode, closeReason := stats.closeOutcome()
	outcomeReason = closeReason
	if capacityStopped {
		outcomeCloseCode = ws.StatusGoingAway
		outcomeReason = nativeCapacityStopReason
	}
	if licenseRevoked && !stats.panicked {
		outcomeReason = "license_revoked"
	}
	httpstream.BeginReceiptTail(r.Context())
	p.emitOutcomeReceipt(cfg, admissionReceipt, strconv.Itoa(int(outcomeCloseCode)), stats.clientToServer+stats.serverToClient, outcomeReason)
	outcomeEmitted = true

	closeVerdict := config.ActionAllow
	if stats.blocked {
		closeVerdict = config.ActionBlock
	}
	closeReceipt := receipt.EmitOpts{
		ActionID:         actionID,
		Verdict:          closeVerdict,
		Layer:            nativeStreamCloseLayer,
		Transport:        TransportWS,
		Method:           "WS",
		Target:           targetURL,
		RequestID:        requestID,
		Agent:            agent,
		RedactionProfile: cfg.Redaction.DefaultProfile,
		RedactionReport:  relay.redactionLog,
	}
	if stats.panicked {
		closeReceipt.Pattern = "relay_panic"
	} else if licenseRevoked {
		closeReceipt.Pattern = "license_revoked"
	} else if capacityStopped {
		closeReceipt.Pattern = nativeCapacityStopReason
		if !p.legacyReceiptsRequired(cfg) {
			closeReceipt = nativeStreamCloseReceipt(closeReceipt)
			closeReceipt.ParentActionID = actionID
		}
	}
	if wsGate.HasContractContext() {
		closeReceipt = withContractReceipt(wsGate, closeReceipt)
	}
	if !p.legacyReceiptsRequired(cfg) || stats.blocked || relay.redactionLog != nil {
		emitWebSocketReceipt(closeReceipt)
	}

	sc.RecordRequest(relay.hostname, int(stats.clientToServer+stats.serverToClient))

	// Record WebSocket bytes for per-agent budget tracking. WebSocket
	// connections are streaming: bytes are tracked after close and enforced
	// on the next admission check, not mid-stream.
	_ = resolved.Budget.RecordBytes(stats.clientToServer + stats.serverToClient)
}

// buildWSForwardHeaders builds the HTTP headers to forward during upstream WS handshake.
// Follows the allowlist approach: forward known-safe headers, strip everything else.
func (p *Proxy) buildWSForwardHeaders(r *http.Request, parsed *url.URL, cfg *config.Config, _ *scanner.Scanner) http.Header {
	fwd := make(http.Header)

	// Authorization (required by most authenticated WS APIs).
	if v := r.Header.Get("Authorization"); v != "" {
		fwd.Set("Authorization", v)
	}

	// Provider-specific auth headers.
	for _, key := range []string{"X-Api-Key", "X-Goog-Api-Key"} {
		if v := r.Header.Get(key); v != "" {
			fwd.Set(key, v)
		}
	}

	// Preserve each original offer line for DLP; the dialer normalizes the
	// offers into one header after scanning.
	for _, line := range r.Header.Values(headerNameWSProtocol) {
		fwd.Add(headerNameWSProtocol, line)
	}

	// Origin policy.
	switch cfg.WebSocketProxy.OriginPolicy {
	case config.OriginPolicyForward:
		if v := r.Header.Get("Origin"); v != "" {
			fwd.Set("Origin", v)
		}
	case "strip":
		// Do not forward Origin.
	default: // "rewrite"
		scheme := schemeHTTPS
		if parsed.Scheme == "ws" {
			scheme = schemeHTTP
		}
		fwd.Set("Origin", scheme+"://"+parsed.Host)
	}

	// Cookies (opt-in only).
	if cfg.WebSocketProxy.ForwardCookies {
		if v := r.Header.Get("Cookie"); v != "" {
			fwd.Set("Cookie", v)
		}
	}

	// User-Agent with pipelock suffix.
	ua := r.Header.Get("User-Agent")
	if ua == "" {
		ua = cfg.FetchProxy.UserAgent
	}
	fwd.Set("User-Agent", ua+" pipelock/"+Version)

	return fwd
}

// dlpScanWSHeaders runs DLP scanning on all forwarded header values before the
// upstream handshake. Headers are scanned regardless of destination (no
// allowlist skip) because agents can exfiltrate secrets in any header value.
func (p *Proxy) dlpScanWSHeaders(ctx context.Context, headers http.Header, sc *scanner.Scanner, cfg *config.Config, targetURL string, actx audit.LogContext) (blocked bool, hardBlock bool, action string, reason string, receiptPattern string, receiptErr error) {
	disabled := bodyDLPDisabledSet(cfg.RequestBodyScanning.DisablePatterns)
	// Scan all headers that buildWSForwardHeaders may forward. This covers
	// auth headers, cookies, origin, subprotocol, and user-agent. An agent
	// can exfiltrate data in any of these values.
	var allMatches []scanner.TextDLPMatch
	var audienceAllows []scanner.CredentialAudienceAllow
	matchedHeaders := make([]string, 0, 2)
	var scanIncomplete, hasWarning bool
	var headerObservation httpEgressObservation
	defer func() {
		// Record audience allows only when the whole header scan finished
		// with nothing to block. An unfinished scan did not clear the rest.
		if len(allMatches) > 0 || ctx.Err() != nil || scanIncomplete {
			return
		}
		wsEgressFromContext(ctx).allows(SiteWSHeader, audienceAllows)
		receiptErr = p.recordCredentialAudienceAllows(cfg, actx, audienceAllows, TransportWS, "WS", targetURL, actx.RequestID(), actx.Agent(), withReceiptCredentialContext(receiptShardFromContext(ctx), ctx))
	}()
scanHeaders:
	for _, key := range []string{
		headerNameAuthorization, "X-Api-Key", "X-Goog-Api-Key", "Cookie",
		"Origin", headerNameWSProtocol, "User-Agent",
	} {
		values := headers.Values(key)
		if key == headerNameWSProtocol {
			// Scan each original line, each offer on its own, and the
			// normalized list that goes on the wire.
			offers := wsProtocolOffers(headers)
			values = append(append([]string(nil), values...), offers...)
			values = append(values, strings.Join(offers, ", "))
		}
		for _, val := range values {
			if val == "" {
				continue
			}
			scanVal := val
			if key == headerNameAuthorization {
				scanVal = scanner.ScrubSigV4AuthorizationForTarget(val, targetURL)
				headerObservation.sigV4 = headerObservation.sigV4 || scanVal != val
			}
			resultCheck := p.metrics.BeginEgressCheck()
			result := sc.ScanTextForDLP(ctx, scanVal)
			resultCheck.Finish(egressobserve.Header(result, scanVal != val, false))
			wsEgressFromContext(ctx).text(result)
			if result.Err() != nil {
				scanIncomplete = true
			}
			if policyMatches := requestPolicyDLPMatches(result, cfg.RequestBodyScanning.PatternActions); len(policyMatches) > 0 {
				matches, allows := sc.FilterHeaderDLPMatches(policyMatches, targetURL, key, scanVal)
				audienceAllows = append(audienceAllows, allows...)
				matches = filterBodyDLPMatches(matches, targetURL, cfg.Suppress, disabled, func(match scanner.TextDLPMatch, dropReason string) {
					headerObservation.drops = append(headerObservation.drops, droppedBodyDLPMatch{match: match, reason: dropReason})
					if p.logger != nil {
						p.logger.LogDLPDropped(actx, match.PatternName, match.Severity, "header", dropReason)
					}
					p.metrics.RecordDLPDroppedMatch(match.PatternName, "header", dropReason)
				})
				if len(matches) > 0 {
					allMatches = append(allMatches, matches...)
					matchedHeaders = append(matchedHeaders, key)
				}
			}
			if len(result.InformationalMatches) > 0 {
				if infoMatches := filterBodyDLPMatches(result.InformationalMatches, targetURL, cfg.Suppress, disabled, func(match scanner.TextDLPMatch, dropReason string) {
					headerObservation.drops = append(headerObservation.drops, droppedBodyDLPMatch{match: match, reason: dropReason})
				}); len(infoMatches) > 0 {
					hasWarning = hasWarning || slices.ContainsFunc(infoMatches, scanner.TextDLPMatch.IsAuditFinding)
					wsEgressFromContext(ctx).matches(SiteWSHeader, infoMatches, false)
				}
			}
			if scanIncomplete {
				// The handshake is refused or canceled either way. Scanning
				// the remaining headers on a stopped context is work a
				// disconnecting client should not be able to buy. A finding
				// already collected, including from this value, is kept.
				break scanHeaders
			}
		}
	}
	allMatches = uniqueBodyDLPMatches(allMatches)
	wsEgressFromContext(ctx).exemptions(SiteWSHeader, headerObservation.headerExemptions())
	if evidence := wsEgressFromContext(ctx); evidence != nil {
		evidence.headerMatches = allMatches
	}
	unfinished := scanIncomplete || ctx.Err() != nil
	if unfinished {
		wsEgressFromContext(ctx).recordIncompleteInspection()
	}
	if len(allMatches) == 0 {
		if unfinished {
			if hasWarning {
				return false, false, "", "", "", errIncompleteHeaderWithWarning
			}
			return false, false, "", "", "", scanner.ErrTextDLPIncomplete
		}
		return false, false, "", "", "", nil
	}
	names := make([]string, len(allMatches))
	for i, m := range allMatches {
		names[i] = m.PatternName
	}
	result := applyUnfinishedHeaderScan(unfinished, &BodyScanResult{
		Action:                       requestBodyDLPAction(allMatches, cfg.RequestBodyScanning.Action, cfg.RequestBodyScanning.PatternActions),
		DLPMatches:                   allMatches,
		HeaderName:                   wsHeaderDLPSource(matchedHeaders),
		CredentialAudienceMismatches: scanner.TextDLPCredentialAudienceMismatches(allMatches, targetURL, "header"),
	})
	action, hardBlock = headerDLPDecision(result, cfg)
	if result.ScanError != "" {
		// An unfinished scan always stops the request, so its finding is
		// returned as a hard block whatever the configured action is.
		hardBlock = true
	}
	receiptPattern = fmt.Sprintf("DLP match in %s header: %s", result.HeaderName, strings.Join(names, ", "))
	return true, hardBlock, action, result.withAudienceExplanation(receiptPattern), receiptPattern, nil
}

func wsHeaderDLPSource(headers []string) string {
	if len(headers) > 1 {
		unique := make(map[string]struct{}, len(headers))
		for _, header := range headers {
			unique[header] = struct{}{}
		}
		if len(unique) == 1 {
			return headers[0]
		}
	}
	switch len(headers) {
	case 0:
		return ""
	case 1:
		return headers[0]
	}
	return "multiple"
}

// isHostAllowlisted checks if a hostname matches any pattern in the allowlist.
// Supports leading wildcard patterns (e.g., "*.openai.com").
func isHostAllowlisted(hostname string, allowlist []string) bool {
	hostname = strings.ToLower(hostname)
	for _, pattern := range allowlist {
		pattern = strings.ToLower(pattern)
		if pattern == hostname {
			return true
		}
		if strings.HasPrefix(pattern, "*.") {
			suffix := pattern[1:] // ".openai.com"
			if strings.HasSuffix(hostname, suffix) {
				return true
			}
		}
	}
	return false
}

const headerNameWSProtocol = "Sec-WebSocket-Protocol"

// wsProtocolOffers returns the subprotocols offered in h, in order, across
// every Sec-WebSocket-Protocol header line.
func wsProtocolOffers(h http.Header) []string {
	var offers []string
	for _, line := range h.Values(headerNameWSProtocol) {
		for _, offer := range strings.Split(line, ",") {
			if offer = strings.TrimSpace(offer); offer != "" {
				offers = append(offers, offer)
			}
		}
	}
	return offers
}

var errWSHandshakeValidated = errors.New("WebSocket handshake validated")

// validateWSClientHandshake runs the RFC 6455 request checks on r without
// upgrading it. OnBeforeUpgrade stops the parser once the request has passed,
// so nothing is written to the client.
//
// The later client upgrade is ws.HTTPUpgrader, which reads the original
// request. Two fields must be checked here, on that request, because
// Request.Write cannot represent them: it always emits HTTP/1.1, and it
// fills an empty Host from the URL.
func validateWSClientHandshake(r *http.Request) error {
	if r.ProtoMajor < 1 || (r.ProtoMajor == 1 && r.ProtoMinor < 1) {
		return ws.ErrHandshakeBadProtocol
	}
	if r.Host == "" {
		return ws.ErrHandshakeBadHost
	}
	candidate := r.Clone(r.Context())
	candidate.Body, candidate.GetBody = nil, nil
	candidate.ContentLength = 0
	candidate.TransferEncoding, candidate.Trailer = nil, nil
	// The client upgrade reads only the first Connection and Upgrade line.
	// Keep only that line so the re-parse checks what the upgrade will.
	for _, name := range []string{"Connection", "Upgrade"} {
		if lines := candidate.Header.Values(name); len(lines) > 1 {
			candidate.Header[name] = lines[:1]
		}
	}
	var wire bytes.Buffer
	if err := candidate.Write(&wire); err != nil {
		return err
	}
	upgrader := ws.Upgrader{
		Protocol:        func([]byte) bool { return false },
		OnBeforeUpgrade: func() (ws.HandshakeHeader, error) { return nil, errWSHandshakeValidated },
	}
	_, err := upgrader.Upgrade(struct {
		io.Reader
		io.Writer
	}{bytes.NewReader(wire.Bytes()), io.Discard})
	if errors.Is(err, errWSHandshakeValidated) {
		return nil
	}
	return err
}

// wsDialUpstream dials the upstream WebSocket server using the SSRF-safe
// dialer and returns the subprotocol the upstream selected, if any. The
// offers in fwdHeaders go through the dialer's own protocol list so it
// accepts a selection only when that protocol was offered.
func (p *Proxy) wsDialUpstream(ctx context.Context, targetURL string, fwdHeaders http.Header, cfg *config.Config) (net.Conn, string, error) {
	timeout := time.Duration(cfg.WebSocketProxy.MaxConnectionSeconds) * time.Second
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	headers := fwdHeaders.Clone()
	protocols := wsProtocolOffers(headers)
	headers.Del(headerNameWSProtocol)
	dialer := ws.Dialer{
		NetDial:    p.ssrfSafeDialContext,
		TLSConfig:  p.wsTLSConfig,
		Header:     ws.HandshakeHeaderHTTP(headers),
		Protocols:  protocols,
		Timeout:    30 * time.Second,
		Extensions: nil, // disable permessage-deflate; relay does not handle compressed frames
	}

	evidence := wsEgressFromContext(ctx)
	var upgrade *wsUpgradeWrite
	if evidence != nil {
		dialer.WrapConn = func(c net.Conn) net.Conn {
			upgrade = &wsUpgradeWrite{Conn: c}
			return upgrade
		}
	}
	conn, reader, handshake, err := dialer.Dial(dialCtx, targetURL)
	if upgrade != nil && upgrade.attempted {
		evidence.finish(upgrade.flushed)
		if err == nil {
			conn = upgrade.Conn
		}
	}
	if err != nil {
		return nil, "", err
	}
	if reader != nil {
		buffered := reader.Buffered()
		if buffered > 0 {
			prefix, peekErr := reader.Peek(buffered)
			if peekErr != nil {
				ws.PutReader(reader)
				_ = conn.Close()
				return nil, "", fmt.Errorf("preserve post-handshake WebSocket bytes: %w", peekErr)
			}
			preserved := bytes.Clone(prefix)
			ws.PutReader(reader)
			return &wsDialPrefixedConn{Conn: conn, prefix: bytes.NewReader(preserved)}, handshake.Protocol, nil
		}
		ws.PutReader(reader)
	}
	return conn, handshake.Protocol, nil
}

// wsDialPrefixedConn drains bytes received alongside the upstream HTTP upgrade
// response before reading the socket. Copying the prefix lets wsDialUpstream
// return gobwas's pooled reader while it still has exclusive ownership.
type wsDialPrefixedConn struct {
	net.Conn
	prefix *bytes.Reader
}

func (c *wsDialPrefixedConn) Read(p []byte) (int, error) {
	if c.prefix.Len() > 0 {
		return c.prefix.Read(p)
	}
	return c.Conn.Read(p)
}

// relayCloseGrace is how long the other direction may keep reading and
// writing once one direction has ended. It lets a peer answer a forwarded
// Close frame, so a normal close handshake completes (RFC 6455 section
// 5.5.1), while a peer that went away holds the relay for this long instead
// of the whole idle timeout.
const relayCloseGrace = time.Second

// wakeRelayConn bounds a read or write blocked on conn to relayCloseGrace
// when the relay ends, so a peer that stopped reading or went silent cannot
// hold the relay open. A final close frame still goes out: the close-frame
// writers set their own write deadline first.
func wakeRelayConn(conn net.Conn) {
	wakeRelayConnUntil(conn, time.Now().Add(relayCloseGrace))
}

func wakeRelayConnUntil(conn net.Conn, deadline time.Time) {
	_ = conn.SetReadDeadline(deadline)
	_ = conn.SetWriteDeadline(deadline)
}

// armReadDeadline re-arms conn's idle read deadline for the next read. When
// the relay is already ending it caps the read at relayCloseGrace instead, so
// the read ends soon and the loop exits on its next check. The order matters:
// a cancel that lands after the ctx check fires its own wake after this write,
// and one that landed before it is caught by the check.
func (r *wsRelay) armReadDeadline(ctx context.Context, conn net.Conn, idleTimeout time.Duration) {
	_ = conn.SetReadDeadline(r.idleDeadline(idleTimeout))
	if r.clientClosing.Load() {
		_ = conn.SetReadDeadline(r.closeGraceDeadline())
	} else if ctx.Err() != nil {
		_ = conn.SetReadDeadline(time.Now().Add(relayCloseGrace))
	}
}

func (r *wsRelay) closeGraceDeadline() time.Time {
	if r.clientCloseDeadline.Load() == nil {
		deadline := time.Now().Add(relayCloseGrace)
		r.clientCloseDeadline.CompareAndSwap(nil, &deadline)
	}
	return *r.clientCloseDeadline.Load()
}

// recoverRelayPanic contains unexpected scanner or relay failures to this
// connection. Never include the panic value: it may contain request content.
func (r *wsRelay) recoverRelayPanic(cancel context.CancelFunc, blocked *bool) {
	if recover() == nil {
		return
	}
	*blocked = true
	if r.panicked.Swap(true) {
		cancel()
		return
	}
	cancel()
	closePanickedRelayConn(r.clientConn, true)
	closePanickedRelayConn(r.upstreamConn, false)
	if r.proxy != nil && r.proxy.logger != nil {
		r.proxy.logger.LogError(audit.NewMethodLogContext("WS"), errors.New("WebSocket relay panic; connection closed"))
	}
}

// Recovery must also contain a connection implementation that panics while
// writing or closing. The client gets a best-effort internal-error Close first.
func closePanickedRelayConn(conn net.Conn, notifyClient bool) {
	if conn == nil {
		return
	}
	defer func() { _ = recover() }()
	defer func() { _ = conn.Close() }()
	if notifyClient {
		plwsutil.WriteCloseFrame(conn, ws.StatusInternalServerError, "relay panic")
	}
}

// run starts bidirectional frame relay. Returns stats when both directions complete.
func (r *wsRelay) run(ctx context.Context) wsRelayStats {
	idleTimeout := time.Duration(r.cfg.WebSocketProxy.IdleTimeoutSeconds) * time.Second
	r.clockStart = time.Now()
	r.lastActivity.Store(0)

	// Parent cancellation ends the session, including listener shutdown. Close
	// both sockets now; the child cancellation below retains the normal peer
	// close-handshake grace when just one relay direction finishes. License
	// revocation keeps its own close path, which ends the session without a
	// reset.
	session := ctx
	stopSessionClose := context.AfterFunc(session, func() {
		if errors.Is(context.Cause(session), errAgentLicenseRevoked) {
			return
		}
		_ = r.clientConn.Close()
		_ = r.upstreamConn.Close()
	})
	defer stopSessionClose()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Each direction cancels ctx when it ends. Wake the other direction's
	// blocked read at once: it re-checks ctx on the next loop and returns.
	// Without this, a client that disconnected left the upstream reader
	// waiting out the full idle timeout, holding the upstream socket and the
	// scanner for that long.
	stopUpstreamWake := context.AfterFunc(ctx, func() {
		if r.clientClosing.Load() {
			_ = r.upstreamConn.SetReadDeadline(r.closeGraceDeadline())
			return
		}
		wakeRelayConn(r.upstreamConn)
	})
	defer stopUpstreamWake()
	stopClientWake := context.AfterFunc(ctx, func() { wakeRelayConn(r.clientConn) })
	defer stopClientWake()

	// Use separate per-direction counters to avoid data races. The goroutine
	// writes c2s*, the main goroutine writes s2c*, and we sum after wg.Wait().
	var c2sBytes, c2sText, c2sBinary int64
	var c2sBlocked bool
	var wg sync.WaitGroup

	stopCapacityWake := r.receiptShard.NativeLease.OnStop(func() {
		// A read has no message reservation yet. Wake it so an idle
		// connection can close as soon as the admitted writes finish.
		now := time.Now()
		_ = r.clientConn.SetReadDeadline(now)
		_ = r.upstreamConn.SetReadDeadline(now)
	})
	defer stopCapacityWake()
	stopCapacityWrite := r.receiptShard.NativeLease.OnStopAfter(r.proxy.shutdownGraceOrDefault(), func() {
		now := time.Now()
		_ = r.clientConn.SetWriteDeadline(now)
		_ = r.upstreamConn.SetWriteDeadline(now)
	})
	defer stopCapacityWrite()

	wg.Add(1)
	go func() {
		defer wg.Done()
		c2sBytes, c2sText, c2sBinary, c2sBlocked = r.clientToUpstream(ctx, cancel, idleTimeout)
	}()

	s2cBytes, s2cText, s2cBinary, s2cBlocked := r.upstreamToClient(ctx, cancel, idleTimeout)

	wg.Wait()
	if r.receiptShard.NativeLease.Stopping() {
		r.writeClientClose(ws.StatusGoingAway, nativeCapacityStopReason)
		r.writeUpstreamClose(ws.StatusGoingAway, nativeCapacityStopReason)
	}
	return wsRelayStats{
		clientToServer: c2sBytes,
		serverToClient: s2cBytes,
		textFrames:     c2sText + s2cText,
		binaryFrames:   c2sBinary + s2cBinary,
		blocked:        c2sBlocked || s2cBlocked,
		panicked:       r.panicked.Load(),
		incomplete:     r.upstreamIncomplete,
		cancelled:      r.upstreamCancelled,
	}
}

// applyFrameRequestPolicy evaluates request_policy body predicates against a
// complete client text frame, treating the frame payload as a JSON operation
// body over the handshake route (the upgrade is a GET, so the effective method
// is GET). The body-predicate gate is checked against the live matcher each
// frame - not cached at upgrade - so a hot-reloaded rule applies to open
// sockets; benign routes still pay no JSON-parse cost. The route inputs
// (escaped path, handshake headers) match the handshake gate. On an enforced
// block it closes both ends with a policy-violation close frame and reports
// blocked=true; the receipt, metric, and audit event are emitted by
// applyRequestPolicy's shared finalizer. Only complete, UTF-8-validated text
// frames reach here - the fragment-reassembly boundary (and binary frames,
// which are not operation text) is a documented limit.
// auditProvenanceCtx carries the relay's recorded agent provenance to an audit
// context. A long-lived relay outlives the originating request, so the grade is
// kept on the relay itself rather than read back off a request that may already
// be done.
func (r *wsRelay) auditProvenanceCtx() context.Context {
	return withCorrelation(withAgentProvenance(context.Background(), r.actorAuth, r.attribution), r.correlation)
}

// logEvidenceBlockOnce writes one blocked line when missing evidence ends the
// connection. Both directions can hit the same failure.
func (r *wsRelay) logEvidenceBlockOnce(layer, reason string) {
	if r.proxy == nil || r.proxy.logger == nil || !r.evidenceBlockLogged.CompareAndSwap(false, true) {
		return
	}
	r.proxy.logger.LogBlocked(newHTTPAuditContext(r.auditProvenanceCtx(), r.proxy.logger, httpAuditEvent{Method: "WS", TargetURL: r.targetURL, ClientIP: r.clientIP, RequestID: r.requestID, Agent: r.agent}), layer, reason)
}

func (r *wsRelay) applyFrameRequestPolicy(log *audit.Logger, msg []byte) bool {
	in := requestPolicyInput{
		Host:        r.hostname,
		Method:      http.MethodGet,
		Config:      r.cfg,
		Path:        r.reqPolicyPath,
		ContentType: contentTypeJSON,
		Headers:     r.reqPolicyHeaders,
	}
	if !r.proxy.requestPolicyNeedsBodyPredicate(in) {
		return false
	}
	in.Body = msg
	in.BodyRead = true
	in.Transport = TransportWSFrame
	in.Target = r.targetURL
	in.RequestID = r.requestID
	in.Agent = r.agent
	in.AuditCtx = newHTTPAuditContext(r.auditProvenanceCtx(), log, httpAuditEvent{Method: "WS", TargetURL: r.targetURL, ClientIP: r.clientIP, RequestID: r.requestID, Agent: r.agent})
	in.Emit = func(opts receipt.EmitOpts) error {
		r.refuseFrameEffect(opts, boundaryUpstreamSend)
		return r.proxy.emitRequestPolicyReceipt(withReceiptConfig(withReceiptShard(opts, firstReceiptShard(r.clientFrameAdmission, r.receiptShard)), r.cfg))
	}
	res := r.proxy.applyRequestPolicy(in)
	if !res.Block {
		return false
	}
	payload := res.Info.WithRequestID(r.requestID).CloseFramePayload()
	r.writeClientClose(ws.StatusPolicyViolation, payload)
	r.writeUpstreamClose(ws.StatusPolicyViolation, payload)
	return true
}

func (r *wsRelay) scanClientMessageBody(ctx context.Context, msg []byte) ([]byte, BodyScanResult) {
	return r.scanClientMessageBodyWithSurface(ctx, msg, "websocket_frame")
}

func (r *wsRelay) scanClientMessageBodyWithSurface(ctx context.Context, msg []byte, surface string) ([]byte, BodyScanResult) {
	maxBytes := r.maxMsg
	if cfgMax := r.cfg.RequestBodyScanning.MaxBodyBytes; cfgMax > 0 && cfgMax < maxBytes {
		maxBytes = cfgMax
	}

	contentType := ""
	if json.Valid(msg) {
		contentType = contentTypeJSON
	}

	var dropped []droppedBodyDLPMatch
	bodyReq := BodyScanRequest{
		policy:           r.cfg,
		AuditMode:        !r.cfg.EnforceEnabled(),
		RefuseIncomplete: r.currentConfig().EnforceEnabled(),
		Body:             bytes.NewReader(msg),
		Method:           http.MethodGet,
		ContentType:      contentType,
		MaxBytes:         maxBytes,
		Scanner:          r.scanner,
		AgentID:          policyAgent(ctx, r.agent),
		Host:             r.hostname,
		Path:             r.path,
		Target:           r.targetURL,
		Suppress:         r.cfg.Suppress,
		Action:           r.cfg.RequestBodyScanning.Action,
		DisablePatterns:  r.cfg.RequestBodyScanning.DisablePatterns,
		PatternActions:   r.cfg.RequestBodyScanning.PatternActions,
		AudienceSurface:  surface,
		OnDroppedDLP: func(match scanner.TextDLPMatch, reason string) {
			dropped = append(dropped, droppedBodyDLPMatch{match: match, reason: reason})
			r.recordClientFrameDroppedDLP(match, reason)
		},
		OnCredentialAudienceAllows: func(allows []scanner.CredentialAudienceAllow) error {
			collectReceiptCredentialEvidence(ctx, allows)
			r.egress.allows(SiteWSContentOriginal, allows)
			return r.recordCredentialAudienceAllows(allows)
		},
	}
	applyWebSocketContentEntropyConfig(&bodyReq, r.cfg)
	applyBodyScanRedaction(&bodyReq, r.redaction)
	bodyCheck := r.egressMetrics().BeginEgressCheck()
	buf, result := scanRequestBody(requestFieldContext(ctx, r.agent, r.clientIP, r.actorAuth, bodyReq.Host, r.reqPolicyHeaders), bodyReq)
	bodyCheck.Finish(egressBodyResult(result))
	r.egress.exemptions(SiteWSContentOriginal, result.exemptions(dropped))
	return buf, result
}

func applyWebSocketContentEntropyConfig(req *BodyScanRequest, cfg *config.Config) {
	applyContentEntropyConfig(req, cfg, config.ActiveEntropyExclusionHosts(cfg.WebSocketProxy.ContentEntropyExclusions, time.Now()))
	// HTTP route exceptions must never become WebSocket frame exceptions if a
	// future caller starts supplying a ws/wss or normalized HTTPS scheme. A
	// frame has no request method or declared content type for an exact route
	// to match, so the SigV4 presigned-URL routes stay off here too and the DLP
	// floor keeps blocking the embedded access-key ID.
	req.ContentEntropyWarnRoutes = nil
	req.SigV4CredentialRoutes = nil
}

// Only the write callback can establish that upstream delivery was attempted.
// A refusal from the existing receipt gate leaves all intents unreleased.
func (r *wsRelay) writeClientEgressFrame(ctx context.Context, op ws.OpCode, payload []byte) error {
	if r.refuseWSEgress() {
		return egresswriter.ErrWriterUnavailable
	}
	if r.proxy != nil && !r.proxy.v3ReceiptsEnabled() && r.clientIncomplete != "" {
		_ = r.proxy.emitReceipt(withReceiptConfig(withReceiptShard(receipt.EmitOpts{
			ActionID:        receipt.NewActionID(),
			Verdict:         config.ActionWarn,
			Layer:           scanner.ScannerContext,
			Pattern:         r.clientIncomplete,
			Transport:       TransportWS,
			Method:          "WS",
			Target:          r.targetURL,
			RequestID:       r.requestID,
			Agent:           r.agent,
			RedactionReport: r.clientIncompleteRedaction,
		}, firstReceiptShard(r.clientFrameAdmission, r.receiptShard)), r.frameReceiptConfig(boundaryUpstreamSend)))
	}
	return r.writeReceiptFrame(ctx, boundaryUpstreamSend, func() error {
		if r.egress != nil && len(payload) > 0 && (!r.scanText || op == ws.OpBinary && !r.cfg.RequestBodyScanning.Enabled) {
			r.egress.recordIncompleteInspection()
		}
		err := wsutil.WriteClientMessage(r.upstreamConn, op, payload)
		r.egress.finish(err == nil)
		return err
	})
}

// enforceClientControlPayload scans Ping and Pong application data without
// transforming it. Control payloads are opaque keepalive bytes with a strict
// 125-byte limit, so redaction or stripping would break protocol semantics.
func (r *wsRelay) enforceClientControlPayload(ctx context.Context, log *audit.Logger, payload []byte, controlTail *[]byte) bool {
	halt, _ := r.decideClientControlPayload(ctx, log, payload, controlTail)
	return halt
}

func (r *wsRelay) clientUploadCompressionContext(ctx context.Context) (context.Context, func() string) {
	maxBytes := r.maxMsg
	if cfgMax := r.cfg.RequestBodyScanning.MaxBodyBytes; cfgMax > 0 && (maxBytes <= 0 || cfgMax < maxBytes) {
		maxBytes = cfgMax
	}
	if maxBytes <= 0 {
		// No message or body limit is set; the scanner caps the budget at
		// its own total decode allowance.
		maxBytes = math.MaxInt
	}
	return scanner.WithHTTPUploadCompression(ctx, maxBytes)
}

func (r *wsRelay) handleClientUnreadCompression(log *audit.Logger, msg []byte, unreadReason string) bool {
	if unreadReason == "" {
		return false
	}
	reason := unreadReason + "; " + scanner.IncompleteFileGovernedSuffix
	action := r.cfg.RequestBodyScanning.Action
	auditMode := !r.cfg.EnforceEnabled()
	fileAction := action
	if fileAction == "" || auditMode {
		fileAction = config.ActionWarn
	}
	return r.handleClientMessageBodyResult(log, msg, BodyScanResult{
		Clean:                    false,
		Action:                   fileAction,
		Reason:                   reason,
		FileInspectionIncomplete: reason,
		FileInspectionBlock:      action == config.ActionBlock && !auditMode,
	})
}

func (r *wsRelay) decideClientControlPayload(ctx context.Context, log *audit.Logger, payload []byte, controlTail *[]byte) (halt, blocked bool) {
	if len(payload) == 0 || !r.scanText {
		return false, false
	}
	resetReceiptCredentialEvidence(ctx)
	r.resetCredentialAudienceAllows()
	r.resetDroppedDLP()

	prevTail := *controlTail
	scanInput := payload
	if len(prevTail) > 0 {
		scanInput = make([]byte, 0, len(prevTail)+len(payload))
		scanInput = append(scanInput, prevTail...)
		scanInput = append(scanInput, payload...)
	}
	*controlTail = updateWSCrossMessageTail(prevTail, payload)

	back := wsLookback{tail: string(prevTail), tailCards: string(prevTail), message: string(payload), messageCards: string(payload)}
	scanCtx, unreadReason := r.clientUploadCompressionContext(ctx)
	scanInputCheck := r.egressMetrics().BeginEgressCheck()
	scanInputResult := r.scanner.ScanTextForDLP(scanCtx, string(scanInput))
	scanInputCheck.Finish(egressobserve.Text(scanInputResult))
	if halt, blocked := r.handleClientTextResult(scanCtx, log, scanInput, scanInputResult, wsClientTextOptions{crossMessage: true, lookback: back}); halt {
		return true, blocked
	}
	if joined, ok := joinLabeledWSCrossMessageSuffixes(prevTail, payload); ok {
		joinedCheck := r.egressMetrics().BeginEgressCheck()
		joinedResult := r.scanner.ScanTextForDLP(scanCtx, string(joined))
		joinedCheck.Finish(egressobserve.Text(joinedResult))
		if halt, blocked := r.handleClientTextResult(scanCtx, log, joined, joinedResult, wsClientTextOptions{crossMessage: true, lookback: labeledWSLookback(prevTail, payload)}); halt {
			return true, blocked
		}
	}
	if r.handleClientUnreadCompression(log, payload, unreadReason()) {
		return true, true
	}
	return false, false
}

func (r *wsRelay) enforceClientCEE(ctx context.Context, log *audit.Logger, msg []byte, includeFragments bool) bool {
	fragmentLeaves, fragmentPayloads, partitionReason := r.clientCEEFragmentLeaves(msg, includeFragments)
	ceeAdmission := r.proxy.admitCurrentCEE(ctx, ceeAdmitRequest{
		ActorAuth: r.actorAuth, Outbound: msg,
		BodyFragmentPayloads: fragmentPayloads, BodyFragmentLeaves: fragmentLeaves, PartitionReason: partitionReason,
		TargetURL: r.targetURL, Agent: r.agent, ClientIP: r.clientIP, RequestID: r.requestID,
		IncludeFragments: includeFragments,
	})
	if !ceeAdmission.Active {
		return false
	}

	ceeRes := ceeAdmission.Result
	r.egress.session(SiteWSFrameSession, ceeRes)
	sessionKey := ceeSessionKey(r.cfg, r.agent, r.clientIP, r.actorAuth)
	var ceeRec session.Recorder
	var ceeBlockAll bool
	if sm := ceeAdmission.Sessions; sm != nil {
		ceeRec, ceeBlockAll = ceeRecordSignalsAndBlockAll(ceeSignalParams{
			Result: ceeRes, Sessions: sm, SessionKey: sessionKey,
			AdaptiveCfg: &ceeAdmission.AdaptiveConfig, Logger: r.proxy.logger.WithCorrelation(r.correlation), Metrics: r.proxy.metrics,
			Scope:    adaptiveScopeForHost(r.hostname),
			ClientIP: r.clientIP, RequestID: r.requestID,
		})
	}

	if ceeRes.Blocked {
		log.LogWSBlocked(audit.WSBlockedEvent{
			Target: r.targetURL, Direction: audit.DirectionClientToServer, Scanner: "cross_request",
			Reason: ceeRes.Reason, ClientIP: r.clientIP, RequestID: r.requestID,
			Agent: r.agent, AgentAuth: string(r.actorAuth),
		})
		r.proxy.metrics.RecordWSScanHit("cross_request")
		_ = r.emitFrameReceipt(boundaryUpstreamSend, r.clientFrameAdmission, receipt.EmitOpts{
			ActionID: receipt.NewActionID(), Verdict: config.ActionBlock, Layer: "cross_request",
			PolicyHash: ceeAdmission.PolicyHash, Pattern: ceeReceiptPattern(ceeRes), Transport: TransportWS,
			Method: "WS", Target: r.targetURL, RequestID: r.requestID, Agent: r.agent,
		})
		r.writeClientClose(ws.StatusPolicyViolation,
			blockInfoFor(blockreason.CrossRequestDeny, "cross_request").WithRequestID(r.requestID).CloseFramePayload())
		r.writeUpstreamClose(ws.StatusPolicyViolation, "cross-request exfiltration detected")
		return true
	}

	if ceeBlockAll {
		if ceeRec == nil {
			r.denySessionCapacity(audit.DirectionClientToServer)
			return true
		}
		_, level := adaptiveBlockState(ceeRec, adaptiveScopeForHost(r.hostname))
		recordAdaptiveUpgrade(log, r.proxy.metrics, adaptiveUpgrade{SessionKey: sessionKey, Level: session.EscalationLabel(level), FromAction: "", ToAction: config.ActionBlock, Scanner: adaptiveSessionDeny, ClientIP: r.clientIP, RequestID: r.requestID})
		r.terminalOnce.Do(func() {
			_ = r.emitFrameReceipt(boundaryUpstreamSend, r.clientFrameAdmission, receipt.EmitOpts{
				ActionID: receipt.NewActionID(), Verdict: config.ActionBlock, Layer: adaptiveSessionDeny,
				Pattern: "session escalation", Transport: TransportWS, Method: "WS", Target: r.targetURL,
				RequestID: r.requestID, Agent: r.agent, PolicyHash: ceeAdmission.PolicyHash,
			})
		})
		r.writeClientClose(ws.StatusPolicyViolation,
			adaptiveWSClosePayload(adaptiveAudit{log, r.clientIP, r.requestID}, ceeRec, r.cfg, adaptiveScopeForHost(r.hostname), blockInfoFor(blockreason.EscalationLevel, adaptiveSessionDeny).WithRequestID(r.requestID)))
		r.writeUpstreamClose(ws.StatusPolicyViolation, adaptiveBlockedReason)
		return true
	}
	return false
}

// clientCEEFragmentLeaves partitions a JSON text message into the same keyed
// per-field leaves cross-request detection uses for JSON request bodies, so a
// value split across messages (or connections) is reassembled per field
// instead of across the JSON envelope. Non-JSON messages keep only the raw
// outbound stream, exactly as before.
func (r *wsRelay) clientCEEFragmentLeaves(msg []byte, text bool) (map[string][]ceeJSONLeaf, map[string][]byte, string) {
	if !text || r.proxy == nil || !wsMessageLooksLikeJSON(msg) || !ceeJSONBodyPartitioningEnabled(r.proxy.cfgPtr.Load()) {
		return nil, nil, ""
	}
	var partitionKey []byte
	if fb := r.proxy.fragmentBufferPtr.Load(); fb != nil {
		partitionKey = fb.PartitionKey()
	}
	sessionKey := ceeSessionKey(r.cfg, r.agent, r.clientIP, r.actorAuth)
	leaves, reason := jsonBodyFragmentLeaves(contentTypeJSON, msg, sessionKey, partitionKey)
	return leaves, concatCEEJSONLeaves(leaves), reason
}

// wsMessageLooksLikeJSON reports whether msg starts like a JSON object or
// array. Plain-text messages are not partitioned and must not be counted as
// malformed JSON.
func wsMessageLooksLikeJSON(msg []byte) bool {
	trimmed := bytes.TrimLeft(msg, " \t\r\n")
	return len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[')
}

func updateWSCrossMessageTail(tail []byte, msg []byte) []byte {
	if len(msg) >= crossMsgOverlap {
		next := make([]byte, crossMsgOverlap)
		copy(next, msg[len(msg)-crossMsgOverlap:])
		return next
	}

	next := append(tail, msg...)
	if len(next) > crossMsgOverlap {
		next = next[len(next)-crossMsgOverlap:]
	}
	return next
}

func (r *wsRelay) scanClientText(ctx context.Context, log *audit.Logger, scanInput []byte) (blocked bool) {
	return r.scanClientTextWithCardView(ctx, log, scanInput, scanInput)
}

func (r *wsRelay) scanClientTextWithCardView(ctx context.Context, log *audit.Logger, scanInput, cardInput []byte) (blocked bool) {
	surface, _, invalid := r.scanner.WebSocketCredentialAudienceSurface(ctx, scanInput, r.targetURL)
	if invalid {
		r.egressMetrics().BeginEgressCheck().Finish(metrics.EgressUnverified)
		r.egress.recordIncompleteInspection()
		return r.handleClientMessageBodyResult(log, nil, BodyScanResult{Action: config.ActionBlock, Reason: "uninspectable Discord Gateway JSON frame"})
	}
	scanCtx, unreadReason := r.clientUploadCompressionContext(ctx)
	dlpResultCheck := r.egressMetrics().BeginEgressCheck()
	dlpResult := r.scanner.ScanTextForDLPWithCardView(scanCtx, string(scanInput), string(cardInput))
	dlpResultCheck.Finish(egressobserve.Text(dlpResult))
	halt, _ := r.handleClientTextResult(scanCtx, log, scanInput, dlpResult, wsClientTextOptions{surface: surface})
	if halt {
		return true
	}
	return r.handleClientUnreadCompression(log, scanInput, unreadReason())
}

func (r *wsRelay) scanClientNumberText(ctx context.Context, log *audit.Logger, text, cards []byte) bool {
	halt, _ := r.decideClientNumberText(ctx, log, text, cards, wsLookback{})
	return halt
}

func (r *wsRelay) decideClientNumberText(ctx context.Context, log *audit.Logger, text, cards []byte, back wsLookback) (halt, blocked bool) {
	resultCheck := r.egressMetrics().BeginEgressCheck()
	result := r.scanner.ScanTextForDLPWithTypedCardView(ctx, string(text), string(cards))
	resultCheck.Finish(egressobserve.Text(result))
	return r.handleClientTextResult(ctx, log, text, result, wsClientTextOptions{crossMessage: true, lookback: back})
}

type wsClientTextOptions struct {
	surface      string
	crossMessage bool
	lookback     wsLookback
}

// wsLookback holds the two parts of a scan that joined the retained end of
// earlier messages with the current one.
type wsLookback struct {
	tail, tailCards, message, messageCards string
	typedCards                             bool
}

// exemptMatches returns the matches an operator setting lets through.
func (r *wsRelay) exemptMatches(matches []scanner.TextDLPMatch) []droppedBodyDLPMatch {
	var dropped []droppedBodyDLPMatch
	// The filter reuses its input's storage, and the caller still needs it.
	filterBodyDLPMatches(slices.Clone(matches), r.targetURL, r.cfg.Suppress, bodyDLPDisabledSet(r.cfg.RequestBodyScanning.DisablePatterns), func(match scanner.TextDLPMatch, reason string) {
		dropped = append(dropped, droppedBodyDLPMatch{match: match, reason: reason})
	})
	return dropped
}

func (r *wsRelay) scanExempt(ctx context.Context, text, cards string, typed bool) ([]droppedBodyDLPMatch, error) {
	scan := r.scanner.ScanTextForDLPQuietWithCardView
	if typed {
		scan = r.scanner.ScanTextForDLPQuietWithTypedCardView
	}
	result := scan(ctx, text, cards)
	matches, _ := r.scanner.FilterTextDLPMatchesForDestination(result.Findings(), r.targetURL, "websocket_frame")
	return r.exemptMatches(matches), result.Err()
}

// recordExemptSends records the exempt matches the current message sends. It
// never affects what is blocked. A scan is cut short only when the context
// ends, which also stops the frame, so the run is marked incomplete instead.
func (r *wsRelay) recordExemptSends(ctx context.Context, site egressevidence.SiteID, matches []scanner.TextDLPMatch, back wsLookback) {
	if r.egress == nil {
		return
	}
	dropped := r.exemptMatches(matches)
	if len(dropped) == 0 {
		return
	}
	sent, err := r.sentNow(ctx, dropped, back)
	if err != nil {
		r.egress.recordIncompleteInspection()
		return
	}
	r.egress.exemptions(site, droppedExemptions(sent))
}

// wsSeamWindow bounds how much retained text is searched for a repeated value.
const wsSeamWindow = 16 * crossMsgOverlap

// wsExemptRule is the rule and setting behind an exempt match.
type wsExemptRule struct{ name, bundle, version, reason string }

func exemptRule(drop droppedBodyDLPMatch) wsExemptRule {
	return wsExemptRule{drop.match.PatternName, drop.match.Bundle, drop.match.BundleVersion, drop.reason}
}

// sentNow keeps the exempt matches in the current message and those it
// completes. A match wholly in the retained tail left with an earlier message
// and was recorded then. A scan names one value per rule, so repeats are looked
// for by rule, and only for rules the enforcing scan reported.
func (r *wsRelay) sentNow(ctx context.Context, dropped []droppedBodyDLPMatch, back wsLookback) ([]droppedBodyDLPMatch, error) {
	if back.tail == "" {
		return dropped, nil
	}
	inTail, err := r.scanExempt(ctx, back.tail, back.tailCards, back.typedCards)
	if err != nil {
		return nil, err
	}
	if len(inTail) == 0 {
		return dropped, nil
	}
	earlier := make(map[string]struct{}, len(inTail))
	for _, drop := range inTail {
		earlier[bodyDLPDropIdentityKey(drop)] = struct{}{}
	}
	matchOf := func(matches []droppedBodyDLPMatch, rule wsExemptRule) int {
		return slices.IndexFunc(matches, func(m droppedBodyDLPMatch) bool { return exemptRule(m) == rule })
	}
	inMessage, err := r.scanExempt(ctx, back.message, back.messageCards, back.typedCards)
	if err != nil {
		return nil, err
	}
	var sent, repeats []droppedBodyDLPMatch
	for _, drop := range dropped {
		if _, ok := earlier[bodyDLPDropIdentityKey(drop)]; !ok {
			sent = append(sent, drop)
		} else if i := matchOf(inMessage, exemptRule(drop)); i >= 0 {
			sent = append(sent, inMessage[i])
		} else if r.scanner.TextRuleMatchesPast(drop.match, back.tail, back.message) {
			sent = append(sent, drop)
		} else if matchOf(repeats, exemptRule(drop)) < 0 {
			repeats = append(repeats, drop)
		}
	}
	if len(repeats) == 0 {
		return sent, nil
	}
	// The message can also complete a second copy inside encoded text, which has
	// no position to compare. Drop the start of the tail until the rule no longer
	// matches there, then join.
	from := max(0, len(back.tail)-wsSeamWindow)
	tail, cards, messageCards := back.tail[from:], "", ""
	if len(back.tailCards) == len(back.tail) {
		cards, messageCards = back.tailCards[from:], back.messageCards
	} else {
		// Typed card views mark every message boundary, so no card spans one.
		// Only the text can.
		back.typedCards = true
	}
	cardsFrom := func(i int) string {
		if cards == "" {
			return ""
		}
		return cards[i:]
	}
	tails := map[int][]droppedBodyDLPMatch{}
	for _, drop := range repeats {
		rule := exemptRule(drop)
		cut := sort.Search(len(tail), func(i int) bool {
			if _, ok := tails[i]; !ok {
				found, scanErr := r.scanExempt(ctx, tail[i:], cardsFrom(i), back.typedCards)
				if scanErr != nil {
					err = scanErr
				}
				tails[i] = found
			}
			return matchOf(tails[i], rule) < 0
		})
		if err != nil {
			return nil, err
		}
		if cut == len(tail) {
			continue
		}
		joined, err := r.scanExempt(ctx, tail[cut:]+back.message, cardsFrom(cut)+messageCards, back.typedCards)
		if err != nil {
			return nil, err
		}
		if i := matchOf(joined, rule); i >= 0 {
			sent = append(sent, joined[i])
		}
	}
	return sent, nil
}

// handleClientTextResult reports whether the frame must not be forwarded and
// whether that stop is a policy block. Findings already collected are applied
// even when the context ended during the scan, so cancellation cannot relabel
// a credential match as a clean teardown. Cooperative cancellation with no
// policy decision stops the frame and is not a block. A deadline is a block,
// matching the relay loop's context.DeadlineExceeded path.
func (r *wsRelay) handleClientTextResult(ctx context.Context, log *audit.Logger, scanInput []byte, dlpResult scanner.TextDLPResult, opts wsClientTextOptions) (halt, blocked bool) {
	r.egress.text(dlpResult)
	surface := opts.surface
	if surface == "" || opts.crossMessage {
		surface = "websocket_frame"
	}
	filteredMatches, audienceAllows := r.scanner.FilterTextDLPMatchesForDestination(dlpResult.Findings(), r.targetURL, surface)
	if r.egress != nil {
		r.egress.allows(r.egress.textSite, audienceAllows)
	}
	collectReceiptCredentialEvidence(ctx, audienceAllows)
	if err := r.recordCredentialAudienceAllows(audienceAllows); err != nil {
		return true, r.blockOnCredentialAudienceReceiptFailure(log, err)
	}
	if opts.crossMessage && r.blockCrossMessageRedaction(log, filteredMatches) {
		if r.egress != nil {
			r.egress.matches(r.egress.textSite, filteredMatches, true)
		}
		return true, true
	}
	r.recordExemptSends(ctx, r.egress.textSiteID(), filteredMatches, opts.lookback)
	filteredMatches = r.filterClientFrameDLPMatches(filteredMatches)
	var addrFindings []addressprotect.Finding
	if checker := r.scanner.AddressChecker(); checker != nil {
		addrFindings = checker.CheckText(string(scanInput), policyAgent(ctx, r.agent)).Findings
	}
	denied := r.handleClientTextFindings(log, filteredMatches, addrFindings)
	if r.egress != nil {
		r.egress.matches(r.egress.textSite, filteredMatches, denied)
	}
	if denied {
		return true, true
	}
	if dlpResult.Incomplete || ctx.Err() != nil {
		return true, errors.Is(ctx.Err(), context.DeadlineExceeded)
	}
	return false, false
}

func (r *wsRelay) scanClientCrossMessageText(ctx context.Context, log *audit.Logger, tail []byte, msg []byte) (blocked bool) {
	halt, _ := r.decideClientCrossMessageTextViews(ctx, log, tail, msg, tail, msg)
	return halt
}

func (r *wsRelay) scanClientCrossMessageTextViews(ctx context.Context, log *audit.Logger, tail, msg, cardTail, cardMsg []byte) (blocked bool) {
	halt, _ := r.decideClientCrossMessageTextViews(ctx, log, tail, msg, cardTail, cardMsg)
	return halt
}

func (r *wsRelay) decideClientCrossMessageTextViews(ctx context.Context, log *audit.Logger, tail, msg, cardTail, cardMsg []byte) (halt, blocked bool) {
	return r.decideClientCrossMessageTextViewsSlot(ctx, log, "", tail, msg, cardTail, cardMsg)
}

func (r *wsRelay) decideClientCrossMessageTextViewsSlot(ctx context.Context, log *audit.Logger, slot string, tail, msg, cardTail, cardMsg []byte) (halt, blocked bool) {
	if len(tail) == 0 {
		return false, false
	}

	combined := make([]byte, 0, len(tail)+len(msg))
	combined = append(combined, tail...)
	combined = append(combined, msg...)

	// A seam may complete one JSON document. Project its numeric types once,
	// then retain the exact byte-length split when comparing the separate views.
	// Otherwise an incomplete tail's fraction can shadow the same PAN in a
	// completed string value spanning the seam.
	combinedStr := string(combined)
	tailStr := string(tail)
	combinedCards := jsonnumber.StructuredCardView(string(cardTail)+string(cardMsg), extract.MaxExtractDepth)
	prevCards := combinedCards[:len(cardTail)]
	if slot != "" {
		scanner.SyncAppendedStreamWindow(ctx, r.scanner, slot, combinedStr, len(tail))
		scanner.RegisterStreamSubWindow(ctx, r.scanner, slot, tailStr)
		if combinedCards != combinedStr {
			scanner.SyncAppendedStreamWindow(ctx, r.scanner, slot+":card", combinedCards, len(cardTail))
			scanner.RegisterStreamSubWindow(ctx, r.scanner, slot+":card", prevCards)
		}
	}
	combinedDLPCheck := r.egressMetrics().BeginEgressCheck()
	combinedDLP := r.scanner.ScanTextForDLPQuietWithCardView(ctx, combinedStr, combinedCards)
	combinedDLPCheck.Finish(egressobserve.Text(combinedDLP))
	prevDLPCheck := r.egressMetrics().BeginEgressCheck()
	prevDLP := r.scanner.ScanTextForDLPQuietWithCardView(ctx, tailStr, prevCards)
	prevDLPCheck.Finish(egressobserve.Text(prevDLP))
	currDLPCheck := r.egressMetrics().BeginEgressCheck()
	currDLP := r.scanner.ScanTextForDLPQuietWithCardView(ctx, string(msg), combinedCards[len(cardTail):])
	currDLPCheck.Finish(egressobserve.Text(currDLP))

	// An interrupted scan still carries matches collected before it stopped.
	// Those decide a policy block; the error only stops forwarding when they do not.
	unverified := combinedDLP.Err() != nil || prevDLP.Err() != nil || currDLP.Err() != nil
	var joinedFindings []scanner.TextDLPMatch
	crossDLP, crossWarns := wsCrossMessageDLPMatches(combinedDLP, prevDLP, currDLP)
	if joined, ok := joinLabeledWSCrossMessageSuffixes(tail, msg); ok {
		joinedDLPCheck := r.egressMetrics().BeginEgressCheck()
		joinedDLP := r.scanner.ScanTextForDLPQuiet(ctx, string(joined))
		joinedDLPCheck.Finish(egressobserve.Text(joinedDLP))
		if joinedDLP.Err() != nil {
			unverified = true
		}
		joinedFindings = joinedDLP.Findings()
		crossDLP = append(crossDLP, joinedDLP.Matches...)
		crossWarns = append(crossWarns, joinedDLP.InformationalMatches...)
	}
	// A public identifier the operator set to block is a finding, not a warning.
	crossWarns = slices.DeleteFunc(crossWarns, func(m scanner.TextDLPMatch) bool {
		block := policyBlocksInformational(m, r.cfg.RequestBodyScanning.PatternActions)
		if block {
			crossDLP = append(crossDLP, m)
		}
		return block
	})
	if len(crossWarns) > 0 {
		r.scanner.EmitTextDLPWarnMatches(ctx, crossWarns)
		crossWarns = r.filterClientFrameDLPMatches(crossWarns)
		if len(crossWarns) > 0 {
			r.egress.matches(SiteWSMessages, crossWarns, false)
		}
	}
	crossDLP, audienceAllows := r.scanner.FilterTextDLPMatchesForDestination(crossDLP, r.targetURL, "websocket_frame")
	r.egress.allows(SiteWSMessages, audienceAllows)
	if r.egress != nil && unverified {
		r.egress.recordIncompleteInspection()
	}
	collectReceiptCredentialEvidence(ctx, audienceAllows)
	if err := r.recordCredentialAudienceAllows(audienceAllows); err != nil {
		return true, r.blockOnCredentialAudienceReceiptFailure(log, err)
	}

	var crossAddr []addressprotect.Finding
	if checker := r.scanner.AddressChecker(); checker != nil {
		agent := policyAgent(ctx, r.agent)
		combinedAddr := checker.CheckText(string(combined), agent)
		if len(combinedAddr.Findings) > 0 {
			prevAddr := checker.CheckText(string(tail), agent)
			currAddr := checker.CheckText(string(msg), agent)
			crossAddr = wsCrossMessageAddressFindings(combinedAddr.Findings, prevAddr.Findings, currAddr.Findings)
		}
	}
	if r.blockCrossMessageRedaction(log, crossDLP) {
		r.egress.matches(SiteWSMessages, crossDLP, true)
		return true, true
	}

	combinedFindings, _ := r.scanner.FilterTextDLPMatchesForDestination(combinedDLP.Findings(), r.targetURL, "websocket_frame")
	r.recordExemptSends(ctx, SiteWSMessages, combinedFindings, wsLookback{tail: tailStr, tailCards: prevCards, message: string(msg), messageCards: combinedCards[len(cardTail):]})
	joinedFindings, _ = r.scanner.FilterTextDLPMatchesForDestination(joinedFindings, r.targetURL, "websocket_frame")
	r.recordExemptSends(ctx, SiteWSMessages, joinedFindings, labeledWSLookback(tail, msg))
	crossDLP = r.filterClientFrameDLPMatches(crossDLP)
	denied := r.handleClientTextFindings(log, crossDLP, crossAddr, crossWarns...)
	r.egress.matches(SiteWSMessages, crossDLP, denied)
	if denied {
		return true, true
	}
	if unverified || ctx.Err() != nil {
		return true, errors.Is(ctx.Err(), context.DeadlineExceeded)
	}
	return false, false
}

func (r *wsRelay) blockCrossMessageRedaction(log *audit.Logger, matches []scanner.TextDLPMatch) bool {
	if r.redaction != nil && r.redaction.required && len(matches) > 0 && !scanner.OnlyInformational(matches) {
		reason := "redaction blocked request: websocket cross-message secret cannot be redacted"
		r.recordFinding(session.SignalBlock, log, scannerLabelRedaction, reason)
		log.LogWSBlocked(audit.WSBlockedEvent{
			Target: r.targetURL, Direction: audit.DirectionClientToServer, Scanner: scannerLabelRedaction,
			Reason: reason, ClientIP: r.clientIP, RequestID: r.requestID,
			Agent: r.agent, AgentAuth: string(r.actorAuth),
		})
		r.proxy.metrics.RecordWSScanHit(scannerLabelRedaction)
		_ = r.emitFrameReceipt(boundaryUpstreamSend, r.clientFrameAdmission, receipt.EmitOpts{
			ActionID:         receipt.NewActionID(),
			Verdict:          config.ActionBlock,
			Layer:            scannerLabelRedaction,
			Pattern:          reason,
			Transport:        TransportWS,
			Method:           "WS",
			Target:           r.targetURL,
			RequestID:        r.requestID,
			Agent:            r.agent,
			RedactionProfile: r.cfg.Redaction.DefaultProfile,
		})
		r.writeClientClose(ws.StatusPolicyViolation,
			blockInfoFor(blockreason.RedactionFailure, scannerLabelRedaction).WithRequestID(r.requestID).CloseFramePayload())
		r.writeUpstreamClose(ws.StatusPolicyViolation, "cross-message secret cannot be redacted")
		return true
	}

	return false
}

func (r *wsRelay) filterClientFrameDLPMatches(matches []scanner.TextDLPMatch) []scanner.TextDLPMatch {
	return filterBodyDLPMatches(matches, r.targetURL, r.cfg.Suppress,
		bodyDLPDisabledSet(r.cfg.RequestBodyScanning.DisablePatterns), r.recordClientFrameDroppedDLP)
}

func (r *wsRelay) recordClientFrameDroppedDLP(match scanner.TextDLPMatch, reason string) {
	if r.proxy == nil {
		return
	}
	key := wsDLPMatchKey(match) + "\x00" + reason
	r.droppedDLPMu.Lock()
	if r.droppedDLP == nil {
		r.droppedDLP = make(map[string]struct{})
	}
	if _, exists := r.droppedDLP[key]; exists {
		r.droppedDLPMu.Unlock()
		return
	}
	r.droppedDLP[key] = struct{}{}
	r.droppedDLPMu.Unlock()
	if r.proxy.logger != nil {
		actx := newHTTPAuditContext(r.auditProvenanceCtx(), r.proxy.logger, httpAuditEvent{Method: "WS", TargetURL: r.targetURL, ClientIP: r.clientIP, RequestID: r.requestID, Agent: r.agent})
		r.proxy.logger.LogDLPDropped(actx, match.PatternName, match.Severity, "body", reason)
	}
	r.proxy.metrics.RecordDLPDroppedMatch(match.PatternName, "body", reason)
}

// labeledWSLookback splits a labelled join the way joinLabeledWSCrossMessageSuffixes
// builds it, so a value wholly in the earlier part can be told apart.
func labeledWSLookback(prev, current []byte) wsLookback {
	prevSuffix, _ := labeledWSSuffix(prev)
	currSuffix, _ := labeledWSSuffix(current)
	return wsLookback{tail: string(prevSuffix), tailCards: string(prevSuffix), message: string(currSuffix), messageCards: string(currSuffix)}
}

func joinLabeledWSCrossMessageSuffixes(prev, current []byte) ([]byte, bool) {
	prevSuffix, okPrev := labeledWSSuffix(prev)
	currSuffix, okCurr := labeledWSSuffix(current)
	if !okPrev || !okCurr {
		return nil, false
	}
	joined := make([]byte, 0, len(prevSuffix)+len(currSuffix))
	joined = append(joined, prevSuffix...)
	joined = append(joined, currSuffix...)
	return joined, true
}

func labeledWSSuffix(msg []byte) ([]byte, bool) {
	text := strings.TrimSpace(string(msg))
	idx := strings.IndexByte(text, ':')
	if idx <= 0 || idx+1 >= len(text) {
		return nil, false
	}
	label := strings.ToLower(strings.TrimSpace(text[:idx]))
	if len(label) > 32 || !isFragmentLabel(label) {
		return nil, false
	}
	suffix := strings.TrimSpace(text[idx+1:])
	if len(suffix) < 6 {
		return nil, false
	}
	return []byte(suffix), true
}

func isFragmentLabel(label string) bool {
	hasFragmentWord := strings.Contains(label, "part") ||
		strings.Contains(label, "chunk") ||
		strings.Contains(label, "fragment") ||
		strings.Contains(label, "segment") ||
		strings.Contains(label, "piece")
	if !hasFragmentWord {
		return false
	}
	for _, r := range label {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == ' ' {
			continue
		}
		return false
	}
	return true
}

// wsTextBlockDetail keeps the original receipt pattern separate from the
// audit reason when text scanning stops without a content finding.
func wsTextBlockDetail(result BodyScanResult, pattern string) (string, string) {
	class := bodyBlockDetail(result).Class
	if class == audit.BlockClassInfrastructureError {
		detail := scanner.RequestBodyInspectionLimitPrefix + strings.Join(dlpMatchNames(result.DLPMatches), ", ")
		return scanner.WithCompressionInspectionDetail(detail, result.DLPMatches), class
	}
	return result.withAudienceExplanation(pattern), class
}

func (r *wsRelay) handleClientTextFindings(log *audit.Logger, dlpMatches []scanner.TextDLPMatch, addrFindings []addressprotect.Finding, auditWarnings ...scanner.TextDLPMatch) (blocked bool) {
	dlpMatches = r.deliverIncompleteText(log, dlpMatches)
	if len(dlpMatches) > 0 {
		names := make([]string, len(dlpMatches))
		for i, m := range dlpMatches {
			names[i] = m.PatternName
		}
		wsBundleRules := dlpBundleRules(dlpMatches)
		// Cross-message warnings contribute evidence only. Keep enforcement and receipt patterns unchanged.
		diagnostic := BodyScanResult{
			DLPMatches:                   scanner.TextDLPResult{Matches: dlpMatches, InformationalMatches: auditWarnings}.Findings(),
			AddressFindings:              addrFindings,
			CredentialAudienceMismatches: scanner.TextDLPCredentialAudienceMismatches(dlpMatches, r.targetURL, "websocket_frame"),
		}
		// An explicit block refuses only while enforcing. In audit mode the
		// match stays informational and can't escalate.
		explicitBlock := r.cfg.EnforceEnabled() && slices.ContainsFunc(dlpMatches, func(m scanner.TextDLPMatch) bool {
			return policyBlocksInformational(m, r.cfg.RequestBodyScanning.PatternActions)
		})
		hardBlock := explicitBlock || shouldHardBlockCriticalDLP(dlpMatches, r.cfg.EnforceEnabled())
		numberOnly := scanner.OnlyInformational(dlpMatches)
		if hardBlock || (r.cfg.EnforceEnabled() && !numberOnly) {
			receiptPattern := fmt.Sprintf("DLP match: %s", strings.Join(names, ", "))
			reason, class := wsTextBlockDetail(diagnostic, receiptPattern)
			r.recordFinding(session.SignalBlock, log, scanner.ScannerDLP, receiptPattern)
			log.LogWSBlocked(audit.WSBlockedEvent{
				Target: r.targetURL, Direction: audit.DirectionClientToServer, Scanner: audit.ScannerDLP,
				Reason: reason, Class: class, ClientIP: r.clientIP, RequestID: r.requestID,
				Agent: r.agent, AgentAuth: string(r.actorAuth),
			})
			r.proxy.metrics.RecordWSScanHit(audit.ScannerDLP)
			_ = r.emitFrameReceipt(boundaryUpstreamSend, r.clientFrameAdmission, receipt.EmitOpts{
				ActionID:  receipt.NewActionID(),
				Verdict:   config.ActionBlock,
				Layer:     audit.ScannerDLP,
				Pattern:   receiptPattern,
				Transport: TransportWS,
				Method:    "WS",
				Target:    r.targetURL,
				RequestID: r.requestID,
				Agent:     r.agent,
			})
			r.writeClientClose(ws.StatusPolicyViolation,
				blockInfoFor(blockreason.DLPMatch, scanner.ScannerDLP).WithRequestID(r.requestID).CloseFramePayload())
			r.writeUpstreamClose(ws.StatusPolicyViolation, "DLP violation")
			return true
		}

		baseAction := config.ActionWarn
		effectiveAction := baseAction
		if !numberOnly {
			effectiveAction = decide.UpgradeAction(baseAction, r.escalationLevel(), &r.cfg.AdaptiveEnforcement)
		}
		if effectiveAction == config.ActionBlock {
			receiptPattern := fmt.Sprintf("DLP match: %s (escalated)", strings.Join(names, ", "))
			reason, class := wsTextBlockDetail(diagnostic, receiptPattern)
			r.recordFinding(decide.UpgradedWarningSignal(baseAction, session.SignalZeroPointEnforcement), log, scanner.ScannerDLP, receiptPattern)
			sessionKey := sessionKeyFor(r.cfg, r.agent, r.clientIP, r.actorAuth)
			recordAdaptiveUpgrade(log, r.proxy.metrics, adaptiveUpgrade{SessionKey: sessionKey, Level: session.EscalationLabel(r.escalationLevel()), FromAction: baseAction, ToAction: effectiveAction, Scanner: audit.ScannerDLP, ClientIP: r.clientIP, RequestID: r.requestID})
			log.LogWSBlocked(audit.WSBlockedEvent{
				Target: r.targetURL, Direction: audit.DirectionClientToServer, Scanner: audit.ScannerDLP,
				Reason: reason, Class: class, ClientIP: r.clientIP, RequestID: r.requestID,
				Agent: r.agent, AgentAuth: string(r.actorAuth),
			})
			r.proxy.metrics.RecordWSScanHit(audit.ScannerDLP)
			_ = r.emitFrameReceipt(boundaryUpstreamSend, r.clientFrameAdmission, receipt.EmitOpts{
				ActionID:  receipt.NewActionID(),
				Verdict:   config.ActionBlock,
				Layer:     audit.ScannerDLP,
				Pattern:   receiptPattern,
				Transport: TransportWS,
				Method:    "WS",
				Target:    r.targetURL,
				RequestID: r.requestID,
				Agent:     r.agent,
			})
			r.writeClientClose(ws.StatusPolicyViolation,
				adaptiveWSClosePayload(adaptiveAudit{log, r.clientIP, r.requestID}, r.rec, r.cfg, adaptiveScopeForHost(r.hostname), blockInfoFor(blockreason.DLPMatch, scanner.ScannerDLP).WithRequestID(r.requestID)))
			r.writeUpstreamClose(ws.StatusPolicyViolation, "DLP violation")
			return true
		}

		if !numberOnly {
			r.recordFinding(session.SignalWarning, log, scanner.ScannerDLP, fmt.Sprintf("DLP match: %s", strings.Join(names, ", ")))
		}
		log.LogWSScan(audit.WSScanEvent{
			Target:    r.targetURL,
			Direction: audit.DirectionClientToServer,
			ClientIP:  r.clientIP,
			RequestID: r.requestID,
			Agent:     r.agent, AgentAuth: string(r.actorAuth),
			Action:       "audit",
			MatchCount:   len(dlpMatches),
			PatternNames: names,
			BundleRules:  wsBundleRules,
		})
	}

	if len(addrFindings) > 0 {
		addrAction := addressprotect.StrictestAction(addrFindings)
		names := make([]string, len(addrFindings))
		for i, f := range addrFindings {
			names[i] = f.Explanation
		}
		for _, f := range addrFindings {
			verdictLabel := "unknown"
			if f.Verdict == addressprotect.VerdictLookalike {
				verdictLabel = "lookalike"
			}
			r.proxy.metrics.RecordAddressFinding(f.Chain, verdictLabel)
		}

		originalAddrAction := addrAction
		addrAction = decide.UpgradeAction(addrAction, r.escalationLevel(), &r.cfg.AdaptiveEnforcement)
		if addrAction != originalAddrAction {
			sessionKey := sessionKeyFor(r.cfg, r.agent, r.clientIP, r.actorAuth)
			recordAdaptiveUpgrade(log, r.proxy.metrics, adaptiveUpgrade{SessionKey: sessionKey, Level: session.EscalationLabel(r.escalationLevel()), FromAction: originalAddrAction, ToAction: addrAction, Scanner: scannerLabelAddressProtection, ClientIP: r.clientIP, RequestID: r.requestID})
		}
		if r.cfg.EnforceEnabled() && addrAction == config.ActionBlock {
			r.recordFinding(decide.UpgradedWarningSignal(originalAddrAction, session.SignalBlock), log, scannerLabelAddressProtection, fmt.Sprintf("address poisoning: %s", strings.Join(names, ", ")))
			var blockExplanation string
			for _, f := range addrFindings {
				if f.Action == config.ActionBlock {
					blockExplanation = f.Explanation
					break
				}
			}
			reason := fmt.Sprintf("address poisoning: %s", blockExplanation)
			log.LogWSBlocked(audit.WSBlockedEvent{
				Target: r.targetURL, Direction: audit.DirectionClientToServer, Scanner: scannerLabelAddressProtection,
				Reason: reason, ClientIP: r.clientIP, RequestID: r.requestID,
				Agent: r.agent, AgentAuth: string(r.actorAuth),
			})
			_ = r.emitFrameReceipt(boundaryUpstreamSend, r.clientFrameAdmission, receipt.EmitOpts{
				ActionID:  receipt.NewActionID(),
				Verdict:   config.ActionBlock,
				Layer:     "address_protection",
				Pattern:   reason,
				Transport: TransportWS,
				Method:    "WS",
				Target:    r.targetURL,
				RequestID: r.requestID,
				Agent:     r.agent,
			})
			closePayload := blockInfoFor(blockreason.DLPMatch, scannerLabelAddressProtection).WithRequestID(r.requestID).CloseFramePayload()
			if addrAction != originalAddrAction {
				closePayload = adaptiveWSClosePayload(adaptiveAudit{log, r.clientIP, r.requestID}, r.rec, r.cfg, adaptiveScopeForHost(r.hostname), blockInfoFor(blockreason.DLPMatch, scannerLabelAddressProtection).WithRequestID(r.requestID))
			}
			r.writeClientClose(ws.StatusPolicyViolation, closePayload)
			r.writeUpstreamClose(ws.StatusPolicyViolation, "address poisoning detected")
			return true
		}
		if !r.cfg.EnforceEnabled() && addrAction == config.ActionBlock && addrAction != originalAddrAction {
			r.recordFinding(decide.UpgradedWarningSignal(originalAddrAction, session.SignalBlock), log, scannerLabelAddressProtection, fmt.Sprintf("address poisoning: %s (escalated)", names[0]))
			reason := fmt.Sprintf("address poisoning: %s (escalated)", names[0])
			log.LogWSBlocked(audit.WSBlockedEvent{
				Target: r.targetURL, Direction: audit.DirectionClientToServer, Scanner: scannerLabelAddressProtection,
				Reason: reason, ClientIP: r.clientIP, RequestID: r.requestID,
				Agent: r.agent, AgentAuth: string(r.actorAuth),
			})
			_ = r.emitFrameReceipt(boundaryUpstreamSend, r.clientFrameAdmission, receipt.EmitOpts{
				ActionID:  receipt.NewActionID(),
				Verdict:   config.ActionBlock,
				Layer:     "address_protection",
				Pattern:   reason,
				Transport: TransportWS,
				Method:    "WS",
				Target:    r.targetURL,
				RequestID: r.requestID,
				Agent:     r.agent,
			})
			closePayload := blockInfoFor(blockreason.DLPMatch, scannerLabelAddressProtection).WithRequestID(r.requestID).CloseFramePayload()
			if addrAction != originalAddrAction {
				closePayload = adaptiveWSClosePayload(adaptiveAudit{log, r.clientIP, r.requestID}, r.rec, r.cfg, adaptiveScopeForHost(r.hostname), blockInfoFor(blockreason.DLPMatch, scannerLabelAddressProtection).WithRequestID(r.requestID))
			}
			r.writeClientClose(ws.StatusPolicyViolation, closePayload)
			r.writeUpstreamClose(ws.StatusPolicyViolation, "address poisoning detected")
			return true
		}

		r.recordFinding(session.SignalWarning, log, scannerLabelAddressProtection, fmt.Sprintf("address poisoning: %s", strings.Join(names, ", ")))
		log.LogWSScan(audit.WSScanEvent{
			Target:    r.targetURL,
			Direction: audit.DirectionClientToServer,
			ClientIP:  r.clientIP,
			RequestID: r.requestID,
			Agent:     r.agent, AgentAuth: string(r.actorAuth),
			Action:       config.ActionWarn,
			Scanner:      scannerLabelAddressProtection,
			MatchCount:   len(addrFindings),
			PatternNames: names,
		})
	}

	return false
}

func wsCrossMessageDLPMatches(
	combined scanner.TextDLPResult,
	prev scanner.TextDLPResult,
	current scanner.TextDLPResult,
) ([]scanner.TextDLPMatch, []scanner.TextDLPMatch) {
	singleMessageMatches := make(map[string]struct{},
		len(prev.Matches)+len(current.Matches)+len(prev.InformationalMatches)+len(current.InformationalMatches))
	wsAddDLPMatchKeys(singleMessageMatches, prev.Matches)
	wsAddDLPMatchKeys(singleMessageMatches, current.Matches)
	wsAddDLPMatchKeys(singleMessageMatches, prev.InformationalMatches)
	wsAddDLPMatchKeys(singleMessageMatches, current.InformationalMatches)

	return wsFilterUniqueDLPMatches(combined.Matches, singleMessageMatches),
		wsFilterUniqueDLPMatches(combined.InformationalMatches, singleMessageMatches)
}

func wsCrossMessageAddressFindings(
	combined []addressprotect.Finding,
	prev []addressprotect.Finding,
	current []addressprotect.Finding,
) []addressprotect.Finding {
	singleMessageFindings := make(map[string]struct{}, len(prev)+len(current))
	wsAddAddressFindingKeys(singleMessageFindings, prev)
	wsAddAddressFindingKeys(singleMessageFindings, current)

	filtered := make([]addressprotect.Finding, 0, len(combined))
	seen := make(map[string]struct{}, len(combined))
	for _, finding := range combined {
		key := wsAddressFindingKey(finding)
		if _, ok := singleMessageFindings[key]; ok {
			continue
		}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		filtered = append(filtered, finding)
	}
	return filtered
}

func wsAddDLPMatchKeys(seen map[string]struct{}, matches []scanner.TextDLPMatch) {
	for _, match := range matches {
		seen[wsDLPMatchKey(match)] = struct{}{}
	}
}

func wsFilterUniqueDLPMatches(matches []scanner.TextDLPMatch, excluded map[string]struct{}) []scanner.TextDLPMatch {
	filtered := make([]scanner.TextDLPMatch, 0, len(matches))
	seen := make(map[string]struct{}, len(matches))
	for _, match := range matches {
		key := wsDLPMatchKey(match)
		if _, ok := excluded[key]; ok {
			continue
		}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		filtered = append(filtered, match)
	}
	return filtered
}

func wsDLPMatchKey(match scanner.TextDLPMatch) string {
	return match.PatternName + "\x00" + match.Encoded + "\x00" + strconv.FormatBool(match.IsInformational())
}

func wsAddAddressFindingKeys(seen map[string]struct{}, findings []addressprotect.Finding) {
	for _, finding := range findings {
		seen[wsAddressFindingKey(finding)] = struct{}{}
	}
}

func wsAddressFindingKey(finding addressprotect.Finding) string {
	return fmt.Sprintf("%s\x00%s\x00%d\x00%s\x00%s", finding.Chain, finding.Normalized, finding.Verdict, finding.Action, finding.MatchedAddr)
}

func wsMergeRedactionReport(dst **redact.Report, src *redact.Report) {
	if src == nil || !src.Applied || src.TotalRedactions == 0 {
		return
	}
	if *dst == nil {
		byClass := make(map[redact.Class]int, len(src.ByClass))
		for class, count := range src.ByClass {
			byClass[class] = count
		}
		*dst = &redact.Report{
			Applied:         true,
			TotalRedactions: src.TotalRedactions,
			ByClass:         byClass,
		}
		return
	}
	(*dst).Applied = true
	(*dst).TotalRedactions += src.TotalRedactions
	if len(src.ByClass) == 0 {
		return
	}
	if (*dst).ByClass == nil {
		(*dst).ByClass = make(map[redact.Class]int, len(src.ByClass))
	}
	for class, count := range src.ByClass {
		(*dst).ByClass[class] += count
	}
}

func (r *wsRelay) currentConfig() *config.Config {
	if r.proxy != nil {
		if ed := r.proxy.editionPtr.Load(); ed != nil {
			profile := r.metricAgent
			if profile == agentAnonymous {
				profile = ""
			}
			if resolved, _ := ed.LookupProfile(profile); resolved != nil && resolved.Config != nil {
				return resolved.Config
			}
		}
		if r.cfg == nil {
			if liveCfg := r.proxy.CurrentConfig(); liveCfg != nil {
				return liveCfg
			}
		}
	}
	return r.cfg
}

// reportIncompleteMessage records a client message audit mode sends without a
// finished scan. The same message is checked as a body, as text and joined with
// earlier messages, so it is recorded once.
func (r *wsRelay) reportIncompleteMessage(log *audit.Logger, result BodyScanResult) {
	if r.clientIncomplete != "" {
		return
	}
	r.clientIncomplete = result.Reason
	r.clientIncompleteRedaction = result.RedactionReport
	recordIncompleteFileObservation(r.egressMetrics(), log, newHTTPAuditContext(r.auditProvenanceCtx(), log, httpAuditEvent{Method: "WS", TargetURL: r.targetURL, ClientIP: r.clientIP, RequestID: r.requestID, Agent: r.agent}), config.ActionWarn, r.metricAgent, result)
}

// deliverIncompleteText reports a client message whose text check reached the
// decoding limit, and returns the completed findings. Outside audit mode, for a
// control frame, or beside a finding that blocks, the limit stays a finding and
// the message is refused.
func (r *wsRelay) deliverIncompleteText(log *audit.Logger, matches []scanner.TextDLPMatch) []scanner.TextDLPMatch {
	if r.clientDataBytes == 0 || !slices.ContainsFunc(matches, isEncodedContentLimit) ||
		r.cfg.EnforceEnabled() || r.currentConfig().EnforceEnabled() {
		return matches
	}
	result := BodyScanResult{DLPMatches: matches, BodyBytes: r.clientDataBytes}
	completed := result.withoutEncodedContentLimit().DLPMatches
	if shouldHardBlockCriticalDLP(completed, false) {
		return matches
	}
	r.reportIncompleteMessage(log, deliverIncompleteBody(result, BodyScanRequest{AuditMode: true, Action: config.ActionWarn}, false))
	return completed
}

func (r *wsRelay) recordBodyPromptInjectionWarning(log *audit.Logger, result BodyScanResult) {
	if len(result.InjectionMatches) == 0 {
		return
	}
	if r.proxy != nil {
		r.proxy.metrics.RecordBodyPromptInjection(config.ActionWarn, r.metricAgent)
	}
	names := make([]string, len(result.InjectionMatches))
	for i, m := range result.InjectionMatches {
		names[i] = m.PatternName
	}
	log.LogWSScan(audit.WSScanEvent{
		Target:       r.targetURL,
		Direction:    audit.DirectionClientToServer,
		ClientIP:     r.clientIP,
		RequestID:    r.requestID,
		Agent:        r.agent,
		AgentAuth:    string(r.actorAuth),
		Action:       config.ActionWarn,
		Scanner:      scannerLabelBodyPromptInjection,
		MatchCount:   len(result.InjectionMatches),
		PatternNames: names,
		BundleRules:  responseBundleRules(result.InjectionMatches),
	})
}

func (r *wsRelay) handleClientMessageBodyResult(log *audit.Logger, bodyBytes []byte, result BodyScanResult) (blocked bool) {
	if result.CredentialAudienceReceiptErr != nil {
		return r.blockOnCredentialAudienceReceiptFailure(log, result.CredentialAudienceReceiptErr)
	}
	if result.Clean {
		return false
	}
	cfg := r.currentConfig()

	scannerLabel := scannerLabelBodyDLP
	receiptLayer := audit.ScannerDLP
	closeReason := "DLP violation"
	closeBlockReason := blockreason.DLPMatch
	if len(result.AddressFindings) > 0 && len(result.DLPMatches) == 0 {
		scannerLabel = scannerLabelAddressProtection
		receiptLayer = scannerLabelAddressProtection
		closeReason = "address poisoning detected"
	}
	if len(result.InjectionMatches) > 0 && len(result.DLPMatches) == 0 && len(result.AddressFindings) == 0 {
		scannerLabel = scannerLabelBodyPromptInjection
		receiptLayer = scannerLabelBodyPromptInjection
		closeReason = "prompt injection detected"
		closeBlockReason = blockreason.PromptInjection
	}
	if result.EntropyFinding != nil && len(result.DLPMatches) == 0 && len(result.InjectionMatches) == 0 && len(result.AddressFindings) == 0 {
		scannerLabel = scannerLabelBodyEntropy
		receiptLayer = scannerLabelBodyEntropy
		closeReason = "high entropy content detected"
		closeBlockReason = blockreason.BodyEntropy
	}
	if result.RedactionBlockReason != "" {
		scannerLabel = scannerLabelRedaction
		receiptLayer = scannerLabelRedaction
		closeReason = string(result.RedactionBlockReason)
		closeBlockReason = blockreason.RedactionFailure
	}

	promptInjectionHardBlock := shouldHardBlockBodyPromptInjection(result, r.hostname, cfg)
	blockCause := blockingBodyFinding(result, r.hostname, r.cfg)
	if promptInjectionHardBlock {
		blockCause = bodyBlockCauseInjection
	} else if blockCause == bodyBlockCauseInjection {
		noInj := result
		noInj.InjectionMatches = nil
		blockCause = blockingBodyFinding(noInj, r.hostname, r.cfg)
	}
	if result.RedactionBlockReason == "" {
		switch blockCause {
		case bodyBlockCauseInjection:
			scannerLabel, receiptLayer = scannerLabelBodyPromptInjection, scannerLabelBodyPromptInjection
			closeReason, closeBlockReason = "prompt injection detected", blockreason.PromptInjection
		case bodyBlockCauseDLP:
			scannerLabel, receiptLayer = scannerLabelBodyDLP, audit.ScannerDLP
			closeReason, closeBlockReason = "DLP violation", blockreason.DLPMatch
		case bodyBlockCauseEntropy:
			scannerLabel, receiptLayer = scannerLabelBodyEntropy, scannerLabelBodyEntropy
			closeReason, closeBlockReason = "high entropy content detected", blockreason.BodyEntropy
		}
	}
	if failureLayer := bodyFailureLayer(result, bodyBytes); failureLayer != "" {
		scannerLabel = failureLayer
		receiptLayer = failureLayer
		closeBlockReason = blockreason.ParseError
		closeReason = "body could not be inspected"
	}

	reason := result.Reason
	switch {
	case reason != "":
	case blockCause == bodyBlockCauseInjection:
		reason = fmt.Sprintf("request body contains prompt injection: %s", strings.Join(responseMatchNames(result.InjectionMatches), ", "))
	case blockCause == bodyBlockCauseEntropy:
		reason = contentEntropyReason(result.EntropyFinding)
	}
	if reason == "" {
		patternNames := dlpMatchNames(result.DLPMatches)
		if len(patternNames) > 0 {
			reason = fmt.Sprintf("request body contains secret: %s", strings.Join(patternNames, ", "))
		}
	}
	if reason == "" && len(result.AddressFindings) > 0 {
		reason = fmt.Sprintf("address poisoning: %s", result.AddressFindings[0].Explanation)
	}
	if reason == "" && len(result.InjectionMatches) > 0 {
		reason = fmt.Sprintf("request body contains prompt injection: %s", strings.Join(responseMatchNames(result.InjectionMatches), ", "))
	}
	if reason == "" && result.EntropyFinding != nil {
		reason = contentEntropyReason(result.EntropyFinding)
	}
	if reason == "" && result.RedactionBlockReason != "" {
		reason = "redaction blocked request: " + string(result.RedactionBlockReason)
	}
	if reason == "" {
		reason = "request body contains secret patterns"
	}

	receiptPattern := reason
	// Keep the signed pattern stable. A limit alone is not a secret finding.
	if detail, _ := bodyInspectionLimitDetail(result, blockCause); detail != "" {
		reason = detail
	}
	// DLP always follows the connection's opening config; promptInjectionHardBlock
	// records when a live reload turned on prompt-injection blocking.
	reason = result.refusalTextWithPromptBlock(reason, r.hostname, r.cfg, promptInjectionHardBlock)
	defer func() { r.clientReceiptCfg = nil }()
	if promptInjectionHardBlock || isFailClosedBodyResult(result, bodyBytes) {
		if promptInjectionHardBlock {
			r.clientReceiptCfg = cfg
		} else {
			r.clientReceiptCfg = r.cfg
		}
		r.recordFinding(bodyRefusalSignal(result, session.SignalBlock), log, scannerLabel, receiptPattern)
		log.LogWSBlocked(audit.WSBlockedEvent{
			Target: r.targetURL, Direction: audit.DirectionClientToServer, Scanner: scannerLabel,
			Reason: reason, ClientIP: r.clientIP, RequestID: r.requestID,
			Agent: r.agent, AgentAuth: string(r.actorAuth), BodyBytes: result.BodyBytes,
			Class: bodyBlockDetail(result).Class,
		})
		r.proxy.metrics.RecordWSScanHit(scannerLabel)
		_ = r.emitFrameReceipt(boundaryUpstreamSend, r.clientFrameAdmission, receipt.EmitOpts{
			ActionID:         receipt.NewActionID(),
			Verdict:          config.ActionBlock,
			Layer:            receiptLayer,
			Pattern:          receiptPattern,
			Transport:        TransportWS,
			Method:           "WS",
			Target:           r.targetURL,
			RequestID:        r.requestID,
			Agent:            r.agent,
			RedactionProfile: r.cfg.Redaction.DefaultProfile,
			RedactionReport:  result.RedactionReport,
		})
		closePayload := blockInfoFor(closeBlockReason, receiptLayer).WithRequestID(r.requestID).CloseFramePayload()
		_ = closeReason // free-text closeReason kept for receipt logging above
		status := ws.StatusPolicyViolation
		if result.ScanError == errRequestScanTimeout.Error() {
			status = ws.StatusInternalServerError
		}
		r.writeClientClose(status, closePayload)
		r.writeUpstreamClose(status, closePayload)
		return true
	}

	action := result.Action
	if action == "" {
		action = cfg.RequestBodyScanning.Action
	}
	if action == "" {
		if cfg.EnforceEnabled() {
			action = config.ActionBlock
		} else {
			action = config.ActionWarn
		}
	}
	hardBlock := shouldHardBlockBodyCriticalDLP(result, r.hostname, cfg) || promptInjectionHardBlock
	if hardBlock {
		action = config.ActionBlock
	}

	originalAction := action
	if !result.IsEntropyOnly() && !result.IsInformationalCardRuns() && !result.IsIncompleteFileWarningOnly() && !result.IsIncompleteScanOnly() {
		action = decide.UpgradeAction(action, r.escalationLevel(), &cfg.AdaptiveEnforcement)
	}
	if action != originalAction {
		sessionKey := sessionKeyFor(cfg, r.agent, r.clientIP, r.actorAuth)
		recordAdaptiveUpgrade(log, r.proxy.metrics, adaptiveUpgrade{SessionKey: sessionKey, Level: session.EscalationLabel(r.escalationLevel()), FromAction: originalAction, ToAction: action, Scanner: scannerLabel, ClientIP: r.clientIP, RequestID: r.requestID})
	}

	defer func() {
		if !blocked && result.InspectionIncomplete != "" {
			r.reportIncompleteMessage(log, result)
		}
	}()
	switch action {
	case config.ActionBlock:
		if !hardBlock && !cfg.EnforceEnabled() && action == originalAction && len(result.AddressFindings) > 0 {
			r.recordFinding(session.SignalWarning, log, scannerLabelAddressProtection, receiptPattern)
			names := make([]string, len(result.AddressFindings))
			for i, f := range result.AddressFindings {
				names[i] = f.Explanation
			}
			log.LogWSScan(audit.WSScanEvent{
				Target:    r.targetURL,
				Direction: audit.DirectionClientToServer,
				ClientIP:  r.clientIP,
				RequestID: r.requestID,
				Agent:     r.agent, AgentAuth: string(r.actorAuth),
				Action:       config.ActionWarn,
				Scanner:      scannerLabelAddressProtection,
				MatchCount:   len(result.AddressFindings),
				PatternNames: names,
			})
			r.recordBodyPromptInjectionWarning(log, result)
			return false
		}
		if !result.IsEntropyOnly() && !result.IsInformationalCardRuns() && !result.IsIncompleteFileWarningOnly() && !result.IsIncompleteScanOnly() {
			r.recordFinding(bodyRefusalSignal(result, decide.UpgradedWarningSignal(originalAction, session.SignalBlock)), log, scannerLabel, receiptPattern)
		}
		blockReason := reason
		blockPattern := receiptPattern
		if !cfg.EnforceEnabled() && action != originalAction {
			blockReason += " (escalated)"
			blockPattern += " (escalated)"
		}
		log.LogWSBlocked(audit.WSBlockedEvent{
			Target: r.targetURL, Direction: audit.DirectionClientToServer, Scanner: scannerLabel,
			Reason: blockReason, ClientIP: r.clientIP, RequestID: r.requestID,
			Agent: r.agent, AgentAuth: string(r.actorAuth), BodyBytes: result.BodyBytes,
			Class: bodyBlockDetail(result).Class,
		})
		r.proxy.metrics.RecordWSScanHit(scannerLabel)
		if result.Action == "" || hardBlock || action != originalAction {
			r.clientReceiptCfg = cfg
		} else {
			r.clientReceiptCfg = r.cfg
		}
		_ = r.emitFrameReceipt(boundaryUpstreamSend, r.clientFrameAdmission, receipt.EmitOpts{
			ActionID:         receipt.NewActionID(),
			Verdict:          config.ActionBlock,
			Layer:            receiptLayer,
			Pattern:          blockPattern,
			Transport:        TransportWS,
			Method:           "WS",
			Target:           r.targetURL,
			RequestID:        r.requestID,
			Agent:            r.agent,
			RedactionProfile: r.cfg.Redaction.DefaultProfile,
			RedactionReport:  result.RedactionReport,
		})
		closePayload := blockInfoFor(closeBlockReason, receiptLayer).WithRequestID(r.requestID).CloseFramePayload()
		if action != originalAction {
			closePayload = adaptiveWSClosePayload(adaptiveAudit{log, r.clientIP, r.requestID}, r.rec, cfg, adaptiveScopeForHost(r.hostname), blockInfoFor(closeBlockReason, receiptLayer).WithRequestID(r.requestID))
		}
		_ = closeReason // free-text closeReason kept for receipt logging above
		r.writeClientClose(ws.StatusPolicyViolation, closePayload)
		r.writeUpstreamClose(ws.StatusPolicyViolation, closePayload)
		return true
	case config.ActionWarn:
		var observeMetrics *metrics.Metrics
		if r.proxy != nil {
			observeMetrics = r.proxy.metrics
		}
		if result.InspectionIncomplete == "" {
			recordIncompleteFileObservation(observeMetrics, log, newHTTPAuditContext(r.auditProvenanceCtx(), log, httpAuditEvent{Method: "WS", TargetURL: r.targetURL, ClientIP: r.clientIP, RequestID: r.requestID, Agent: r.agent}), action, r.metricAgent, result)
		}
		if !result.IsEntropyOnly() && !result.IsInformationalCardRuns() && !result.IsIncompleteFileWarningOnly() && !result.IsIncompleteScanOnly() {
			r.recordFinding(session.SignalWarning, log, scannerLabel, receiptPattern)
		}
		if len(result.DLPMatches) > 0 {
			log.LogWSScan(audit.WSScanEvent{
				Target:    r.targetURL,
				Direction: audit.DirectionClientToServer,
				ClientIP:  r.clientIP,
				RequestID: r.requestID,
				Agent:     r.agent, AgentAuth: string(r.actorAuth),
				Action:       "audit",
				MatchCount:   len(result.DLPMatches),
				PatternNames: dlpMatchNames(result.DLPMatches),
				BundleRules:  dlpBundleRules(result.DLPMatches),
			})
		}
		if len(result.AddressFindings) > 0 {
			names := make([]string, len(result.AddressFindings))
			for i, f := range result.AddressFindings {
				names[i] = f.Explanation
			}
			log.LogWSScan(audit.WSScanEvent{
				Target:    r.targetURL,
				Direction: audit.DirectionClientToServer,
				ClientIP:  r.clientIP,
				RequestID: r.requestID,
				Agent:     r.agent, AgentAuth: string(r.actorAuth),
				Action:       config.ActionWarn,
				Scanner:      scannerLabelAddressProtection,
				MatchCount:   len(result.AddressFindings),
				PatternNames: names,
			})
		}
		r.recordBodyPromptInjectionWarning(log, result)
		if result.EntropyFinding != nil {
			r.proxy.metrics.RecordBodyEntropy(config.ActionWarn, r.metricAgent)
			log.LogWSScan(audit.WSScanEvent{
				Target:    r.targetURL,
				Direction: audit.DirectionClientToServer,
				ClientIP:  r.clientIP,
				RequestID: r.requestID,
				Agent:     r.agent, AgentAuth: string(r.actorAuth),
				Action:       config.ActionWarn,
				Scanner:      scannerLabelBodyEntropy,
				MatchCount:   1,
				PatternNames: []string{contentEntropyReason(result.EntropyFinding)},
			})
		}
	}

	return false
}

func (r *wsRelay) blockIdentityReload(direction string) bool {
	if r.proxy.stateIdentityConfigCurrent(r.cfg, r.actorAuth) {
		return false
	}
	r.terminalOnce.Do(func() {
		r.proxy.logger.WithAttribution(r.attribution).LogWSBlocked(audit.WSBlockedEvent{Target: r.targetURL, Scanner: "identity_reload", Reason: stateIdentityReloadReason, ClientIP: r.clientIP, RequestID: r.requestID, Agent: r.agent, AgentAuth: string(r.actorAuth)})
		_ = r.emitReceipt(wsFrameEffectBoundary(direction), receipt.EmitOpts{ActionID: receipt.NewActionID(), Verdict: config.ActionBlock, Layer: "identity_reload", Pattern: stateIdentityReloadReason, Transport: TransportWS, Method: "WS", Target: r.targetURL, RequestID: r.requestID, Agent: r.agent})
		r.writeClientClose(ws.StatusPolicyViolation,
			blockInfoFor(blockreason.AuthorityMismatch, "identity_reload").WithRequestID(r.requestID).CloseFramePayload())
		r.writeUpstreamClose(ws.StatusPolicyViolation, stateIdentityReloadReason)
	})
	return true
}

// clientToUpstream reads frames from client, DLP-scans text, writes to upstream.
func (r *wsRelay) clientToUpstream(ctx context.Context, cancel context.CancelFunc, idleTimeout time.Duration) (bytesTransferred, textFrames, binaryFrames int64, blocked bool) {
	if r.proxy != nil && r.proxy.receiptEffects.enabled {
		ctx = withReceiptEvidenceContext(ctx)
	}
	defer func() {
		if r.clientClosing.Load() {
			// Keep the context live for the close reply, bounded by the close
			// grace. Revocation still cancels the parent and stops both pumps.
			_ = r.upstreamConn.SetReadDeadline(r.closeGraceDeadline())
		} else if !r.receiptShard.NativeLease.Stopping() {
			cancel()
		}
	}()
	defer r.recoverRelayPanic(cancel, &blocked)
	frag := &plwsutil.FragmentState{MaxBytes: r.maxMsg}
	var crossMsgTail []byte // rolling tail for text-message DLP scanning
	tailBudget := r.clientCrossMessageTailBudget()
	extendedMessage := normalize.NewStreamTail(tailBudget)
	extendedControl := normalize.NewStreamTail(tailBudget)
	// The card view is padded by the same bytes as the message it mirrors.
	extendedCard := normalize.NewStreamTail(tailBudget)
	defer extendedMessage.Reset()
	defer extendedCard.Reset()
	defer extendedControl.Reset()
	var tailLost bool
	var crossMsgCardTail []byte
	var crossMsgNumberTail []byte
	var crossMsgNumberCardTail []byte
	var controlMsgTail []byte // separate tail for Ping/Pong payload DLP scanning
	// JSON-framed messages are reassembled per field by the upstream, so a
	// value split across messages is joined per field here as well; the raw
	// tail cannot see across the JSON envelope between the halves.
	fieldTail := extract.NewFieldTailsWithLimit("", r.crossMessageFieldLimit())
	fieldTail.UseBudget(tailBudget)
	log := r.proxy.logger.With("agent", r.agent).WithCorrelation(r.correlation).WithAttribution(r.attribution)
	redactionEnabled := r.redaction != nil && r.redaction.required

	baseCtx, nextStreamEvent, releaseStream := scanner.WithStreamSharedDecodes(ctx)
	defer releaseStream()
	defer func() { r.egress.close() }()
	finishWarnings := func() {}
	defer func() {
		finishWarnings()
		r.clientFrameAdmission.NativeLease.Release()
	}()
	for {
		finishWarnings()
		r.egress.close()
		r.egress = nil
		nextStreamEvent()
		ctx = baseCtx
		r.clientFrameAdmission.NativeLease.Release()
		r.clientFrameAdmission = receipt.EmitOpts{}
		if r.receiptShard.NativeLease.Stopping() {
			return
		}
		if r.blockIdentityReload(audit.DirectionClientToServer) {
			blocked = true
			return
		}
		select {
		case <-ctx.Done():
			// ctx is canceled when the sibling relay goroutine returns, an
			// airlock cancel fires, or the parent request is canceled. Idle
			// timeouts happen through per-read deadlines below; do not turn a
			// cooperative cancel into a blocked metric.
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				r.writeClientClose(ws.StatusGoingAway, "connection timeout")
				blocked = true
			}
			return
		default:
		}

		// Kill switch: terminate WebSocket relay when activated mid-stream.
		if r.proxy.ks != nil && r.proxy.ks.IsActive() {
			r.terminalOnce.Do(func() {
				_ = r.emitReceipt(boundaryUpstreamSend, receipt.EmitOpts{
					ActionID:  receipt.NewActionID(),
					Verdict:   config.ActionBlock,
					Layer:     "kill_switch",
					Pattern:   "kill switch active",
					Transport: TransportWS,
					Method:    "WS",
					Target:    r.targetURL,
					RequestID: r.requestID,
					Agent:     r.agent,
				})
			})
			r.writeKillSwitchClose()
			blocked = true
			return
		}

		// On-entry de-escalation for long-lived WebSocket connections.
		_, _, _ = trySessionRecovery(r.rec, &r.cfg.AdaptiveEnforcement, adaptiveRecoveryContext{
			sessionKey: sessionKeyFor(r.cfg, r.agent, r.clientIP, r.actorAuth),
			reason:     adaptiveRecoveryTimer,
			clientIP:   r.clientIP,
			requestID:  r.requestID,
			logger:     log,
			metrics:    r.proxy.metrics,
		})

		// block_all check: if the session has escalated to a level with
		// block_all=true, close the WebSocket immediately. This prevents
		// clean frames from flowing after escalation during long-lived connections.
		if decide.UpgradeAction("", r.escalationLevel(), &r.cfg.AdaptiveEnforcement) == config.ActionBlock {
			sessionKey := sessionKeyFor(r.cfg, r.agent, r.clientIP, r.actorAuth)
			recordAdaptiveUpgrade(log, r.proxy.metrics, adaptiveUpgrade{SessionKey: sessionKey, Level: session.EscalationLabel(r.escalationLevel()), FromAction: "", ToAction: config.ActionBlock, Scanner: adaptiveSessionDeny, ClientIP: r.clientIP, RequestID: r.requestID})
			r.terminalOnce.Do(func() {
				_ = r.emitReceipt(boundaryUpstreamSend, receipt.EmitOpts{
					ActionID:  receipt.NewActionID(),
					Verdict:   config.ActionBlock,
					Layer:     adaptiveSessionDeny,
					Pattern:   "session escalation",
					Transport: TransportWS,
					Method:    "WS",
					Target:    r.targetURL,
					RequestID: r.requestID,
					Agent:     r.agent,
				})
			})
			r.writeClientClose(ws.StatusPolicyViolation,
				adaptiveWSClosePayload(adaptiveAudit{log, r.clientIP, r.requestID}, r.rec, r.cfg, adaptiveScopeForHost(r.hostname), blockInfoFor(blockreason.EscalationLevel, adaptiveSessionDeny).WithRequestID(r.requestID)))
			r.writeUpstreamClose(ws.StatusPolicyViolation, adaptiveBlockedReason)
			blocked = true
			return
		}

		r.armReadDeadline(ctx, r.clientConn, idleTimeout)
		if r.receiptShard.NativeLease.Stopping() {
			return
		}

		hdr, err := ws.ReadHeader(r.clientConn)
		if err != nil {
			if r.receiptShard.NativeLease.Stopping() {
				return
			}
			// A read-deadline wake is only a real idle timeout when the WHOLE
			// connection has been idle. If the upstream->client direction was
			// active (it advanced the shared clock), re-arm instead of tearing
			// down an actively streaming socket.
			var nerr net.Error
			if errors.As(err, &nerr) && nerr.Timeout() && !r.idleExpired(idleTimeout) {
				continue
			}
			if !plwsutil.IsExpectedCloseErr(err) {
				r.writeUpstreamClose(ws.StatusGoingAway, "client disconnected")
			}
			return
		}
		r.touch()

		// Guard against OOM: reject frames exceeding limits before allocating.
		if hdr.OpCode.IsControl() && hdr.Length > plwsutil.MaxControlPayload {
			r.writeClientClose(ws.StatusProtocolError, "control frame too large")
			blocked = true
			return
		}
		if !hdr.OpCode.IsControl() && hdr.Length > int64(r.maxMsg) {
			r.writeClientClose(ws.StatusMessageTooBig, plwsutil.ReasonMessageTooLarge)
			r.writeUpstreamClose(ws.StatusMessageTooBig, plwsutil.ReasonMessageTooLarge)
			blocked = true
			return
		}

		// Reject compressed frames (RSV1 = permessage-deflate indicator).
		// Compressed bytes bypass DLP pattern matching entirely.
		if hdr.Rsv1() {
			r.writeClientClose(ws.StatusProtocolError, "compressed frames not supported")
			r.writeUpstreamClose(ws.StatusProtocolError, "compressed frames not supported")
			blocked = true
			return
		}

		// Read payload. Hard guard mirrors the size checks above; if this fires
		// it means a code change broke the earlier validation.
		if hdr.Length < 0 || hdr.Length > int64(r.maxMsg) {
			return
		}
		payload := make([]byte, hdr.Length)
		if hdr.Length > 0 {
			if _, err := io.ReadFull(r.clientConn, payload); err != nil {
				return
			}
		}
		if ctx.Err() != nil {
			return
		}

		// Non-final data fragments are buffered. A complete message or a
		// control frame can be forwarded, so reserve before either proceeds.
		if hdr.Fin || hdr.OpCode.IsControl() {
			messageAdmission, admissionErr := r.receiptShard.ReserveNativeChild(nativeWSMessageRecords)
			messageAdmission, admissionErr = r.proxy.resolveNativeAdmission(r.frameReceiptConfig(boundaryUpstreamSend), messageAdmission, admissionErr)
			if admissionErr != nil {
				return
			}
			r.clientFrameAdmission = messageAdmission
			ctx, finishWarnings = r.proxy.receiptWarningContext(baseCtx, messageAdmission)
		}
		if r.blockIdentityReload(audit.DirectionClientToServer) {
			blocked = true
			return
		}

		// Unmask client frames (clients must mask per RFC 6455).
		if hdr.Masked {
			ws.Cipher(payload, hdr.Mask, 0)
		}

		r.proxy.metrics.RecordWSFrame(opCodeLabel(hdr.OpCode))

		// Control frames.
		if hdr.OpCode.IsControl() {
			if hdr.OpCode == ws.OpClose {
				// Forward close frame to upstream, then exit.
				r.startUpstreamCloseGrace()
				return
			}
			if ctx.Err() != nil {
				return
			}
			r.clientDataBytes, r.clientIncomplete, r.clientIncompleteRedaction = 0, "", nil
			r.egress = r.proxy.newWSEgressTrackerForPolicy(ctx, r.cfg, r.serverPolicyHash, r.scanner, r.egressTarget)
			if r.egress != nil {
				r.egress.textSite = SiteWSControl
			}
			if tailLost && r.scanText && len(payload) > 0 {
				r.egress.recordIncompleteInspection()
				r.closeCrossMessageIncomplete(log, audit.DirectionClientToServer, crossMessageTailBudgetReason)
				blocked = true
				return
			}
			if halt, policy := r.decideClientControlPayload(ctx, log, payload, &controlMsgTail); halt {
				blocked = policy
				return
			}
			if r.scanText && len(payload) > 0 {
				if previous := extendedControl.String(); len(previous) > crossMsgOverlap {
					joined := previous + string(payload)
					controlCtx, unreadReason := r.clientUploadCompressionContext(ctx)
					scanner.SyncStreamWindow(controlCtx, r.scanner, "ws:control:ext", joined, "")
					extCheck := r.egressMetrics().BeginEgressCheck()
					result := r.scanner.ScanTextForDLP(controlCtx, joined)
					extCheck.Finish(egressobserve.Text(result))
					if halt, policy := r.handleClientTextResult(controlCtx, log, []byte(joined), result, wsClientTextOptions{crossMessage: true, lookback: wsLookback{
						tail: previous, tailCards: previous, message: string(payload), messageCards: string(payload),
					}}); halt {
						blocked = policy
						return
					}
					if r.handleClientUnreadCompression(log, payload, unreadReason()) {
						blocked = true
						return
					}
				}
				tailLost = extendedControl.Retain(string(payload), "", crossMsgOverlap) != nil
			}
			if ctx.Err() != nil {
				return
			}
			// Ping/Pong: forward to upstream (proxy is CLIENT to upstream).
			if err = r.writeClientEgressFrame(ctx, hdr.OpCode, payload); err != nil {
				blocked = r.egress.refused()
				return
			}
			bytesTransferred += int64(len(payload))
			continue
		}

		// Binary frames.
		if hdr.OpCode == ws.OpBinary || (hdr.OpCode == ws.OpContinuation && frag.Active && frag.Opcode == ws.OpBinary) {
			binaryFrames++
			if !r.allowBinary {
				log.LogWSBlocked(audit.WSBlockedEvent{
					Target: r.targetURL, Direction: audit.DirectionClientToServer, Scanner: "ws_protocol",
					Reason: "binary frames not allowed", ClientIP: r.clientIP, RequestID: r.requestID,
					Agent: r.agent, AgentAuth: string(r.actorAuth),
				})
				r.proxy.metrics.RecordWSScanHit("ws_protocol")
				_ = r.emitFrameReceipt(boundaryUpstreamSend, r.clientFrameAdmission, receipt.EmitOpts{
					ActionID:  receipt.NewActionID(),
					Verdict:   config.ActionBlock,
					Layer:     "ws_protocol",
					Pattern:   "binary frames not allowed",
					Transport: TransportWS,
					Method:    "WS",
					Target:    r.targetURL,
					RequestID: r.requestID,
					Agent:     r.agent,
				})
				r.writeClientClose(ws.StatusPolicyViolation,
					blockInfo("ws_protocol").WithRequestID(r.requestID).CloseFramePayload())
				r.writeUpstreamClose(ws.StatusPolicyViolation, "binary frames not allowed")
				blocked = true
				return
			}
		}

		if redactionEnabled && !hdr.OpCode.IsControl() && (!hdr.Fin || hdr.OpCode == ws.OpContinuation) {
			reason := string(redact.ReasonWebSocketFragmented)
			log.LogWSBlocked(audit.WSBlockedEvent{
				Target: r.targetURL, Direction: audit.DirectionClientToServer, Scanner: scannerLabelRedaction,
				Reason: reason, ClientIP: r.clientIP, RequestID: r.requestID,
				Agent: r.agent, AgentAuth: string(r.actorAuth),
			})
			r.proxy.metrics.RecordWSScanHit(scannerLabelRedaction)
			_ = r.emitFrameReceipt(boundaryUpstreamSend, r.clientFrameAdmission, receipt.EmitOpts{
				ActionID:  receipt.NewActionID(),
				Verdict:   config.ActionBlock,
				Layer:     scannerLabelRedaction,
				Pattern:   reason,
				Transport: TransportWS,
				Method:    "WS",
				Target:    r.targetURL,
				RequestID: r.requestID,
				Agent:     r.agent,
			})
			r.writeClientClose(ws.StatusPolicyViolation,
				blockInfo(scannerLabelRedaction).WithRequestID(r.requestID).CloseFramePayload())
			r.writeUpstreamClose(ws.StatusPolicyViolation, reason)
			blocked = true
			return
		}

		// Fragment reassembly for text frames.
		complete, msg, closeCode, closeReason := frag.Process(hdr, payload)
		if closeCode != 0 {
			log.LogWSBlocked(audit.WSBlockedEvent{
				Target: r.targetURL, Direction: audit.DirectionClientToServer, Scanner: "ws_protocol",
				Reason: closeReason, ClientIP: r.clientIP, RequestID: r.requestID,
				Agent: r.agent, AgentAuth: string(r.actorAuth),
			})
			_ = r.emitFrameReceipt(boundaryUpstreamSend, r.clientFrameAdmission, receipt.EmitOpts{
				ActionID:  receipt.NewActionID(),
				Verdict:   config.ActionBlock,
				Layer:     "ws_protocol",
				Pattern:   closeReason,
				Transport: TransportWS,
				Method:    "WS",
				Target:    r.targetURL,
				RequestID: r.requestID,
				Agent:     r.agent,
			})
			r.writeClientClose(closeCode,
				blockInfo("ws_protocol").WithRequestID(r.requestID).CloseFramePayload())
			r.writeUpstreamClose(closeCode, closeReason)
			blocked = true
			return
		}

		if !complete {
			// Fragment accumulated, not yet complete. Buffer until the full
			// message is available for scanning before forwarding.
			continue
		}
		r.egress = r.proxy.newWSEgressTrackerForPolicy(ctx, r.cfg, r.serverPolicyHash, r.scanner, r.egressTarget)
		resetReceiptCredentialEvidence(ctx)
		r.resetCredentialAudienceAllows()
		r.resetDroppedDLP()

		r.clientDataBytes, r.clientIncomplete, r.clientIncompleteRedaction = len(msg), "", nil

		// Complete message available. Count and scan.
		isTextMessage := frag.Opcode == ws.OpText || hdr.OpCode == ws.OpText
		if isTextMessage {
			textFrames++

			// UTF-8 validation per RFC 6455.
			if !utf8.Valid(msg) {
				r.writeClientClose(ws.StatusInvalidFramePayloadData, "invalid UTF-8")
				r.writeUpstreamClose(ws.StatusInvalidFramePayloadData, "invalid UTF-8")
				blocked = true
				return
			}

			// request_policy per-frame operation evaluation: the frame payload
			// is the operation body. Runs before content scanning, mirroring the
			// HTTP order where request_policy precedes the contract gate.
			if r.applyFrameRequestPolicy(log, msg) {
				blocked = true
				return
			}
		}

		bodyUnreadReported := false
		if r.cfg.RequestBodyScanning.Enabled && r.scanText {
			surface := "websocket_binary"
			if isTextMessage {
				surface = "websocket_frame"
			}
			buf, bodyResult := r.scanClientMessageBodyWithSurface(ctx, msg, surface)
			if ctx.Err() != nil {
				r.egress.recordIncompleteInspection()
				return
			}
			bodyUnreadReported = bodyResult.FileInspectionIncomplete != ""
			wsMergeRedactionReport(&r.redactionLog, bodyResult.RedactionReport)
			if r.proxy != nil {
				recordBodyRedactionMetrics(r.proxy.metrics, TransportWS, r.metricAgent, bodyResult.RedactionReport)
			}
			if isNativeCapacityStop(bodyResult.CredentialAudienceReceiptErr) {
				return
			}
			denied := r.handleClientMessageBodyResult(log, buf, bodyResult)
			r.egress.body(bodyResult, denied)
			if denied {
				blocked = true
				return
			}
			msg = buf
		}

		if isTextMessage && r.scanText {
			if tailLost {
				r.egress.recordIncompleteInspection()
				r.closeCrossMessageIncomplete(log, audit.DirectionClientToServer, crossMessageTailBudgetReason)
				blocked = true
				return
			}
			surface, scanMessage, invalid := r.scanner.WebSocketCredentialAudienceSurface(ctx, msg, r.targetURL)
			if invalid {
				r.egressMetrics().BeginEgressCheck().Finish(metrics.EgressUnverified)
				r.egress.recordIncompleteInspection()
				r.handleClientMessageBodyResult(log, nil, BodyScanResult{Action: config.ActionBlock, Reason: "uninspectable Discord Gateway JSON frame"})
				blocked = true
				return
			}
			textCtx, textUnreadReason := r.clientUploadCompressionContext(ctx)
			if !redactionEnabled && scanMessage != nil {
				msgCheck := r.egressMetrics().BeginEgressCheck()
				msgResult := r.scanner.ScanTextForDLP(textCtx, string(msg))
				msgCheck.Finish(egressobserve.Text(msgResult))
				if halt, policy := r.handleClientTextResult(textCtx, log, msg, msgResult, wsClientTextOptions{surface: surface}); halt {
					blocked = policy
					return
				}
			}
			if scanMessage == nil {
				scanMessage = msg
			}
			prevTail := crossMsgTail
			if r.egress != nil && len(prevTail) > 0 {
				r.egress.textSite = SiteWSMessages
			}
			prevCardTail := crossMsgCardTail
			numberText, numberCard := extract.JSONNumberStreamViews(scanMessage)
			if len(crossMsgNumberTail) > 0 && numberText != "" {
				numbers := wsLookback{
					tail: string(crossMsgNumberTail), tailCards: string(crossMsgNumberCardTail),
					message: numberText, messageCards: jsonnumber.NumberBoundary + numberCard, typedCards: true,
				}
				if halt, policy := r.decideClientNumberText(textCtx, log, []byte(numbers.tail+numbers.message), []byte(numbers.tailCards+numbers.messageCards), numbers); halt {
					blocked = policy
					return
				}
			}
			if numberText == "" {
				crossMsgNumberTail, crossMsgNumberCardTail = nil, nil
			} else {
				crossMsgNumberTail = updateWSCrossMessageTail(crossMsgNumberTail, []byte(numberText))
				crossMsgNumberCardTail = updateWSCrossMessageTail(crossMsgNumberCardTail, []byte(jsonnumber.NumberBoundary+numberCard))
			}
			// Only a complete frame earns a carrier. Its scan-only copy removes
			// the authenticated value so later frames cannot reblock it or use
			// its pattern name to hide another cross-message credential.
			cardMsg := []byte(jsonnumber.StructuredCardView(string(scanMessage), extract.MaxExtractDepth))
			var scanInput []byte
			var cardInput []byte
			if !redactionEnabled {
				if len(prevTail) > 0 {
					scanInput = append(prevTail, scanMessage...)
					cardInput = append(prevCardTail, cardMsg...)
				} else {
					scanInput = scanMessage
					cardInput = cardMsg
				}
			}
			crossMsgTail = updateWSCrossMessageTail(prevTail, scanMessage)
			crossMsgCardTail = updateWSCrossMessageTail(prevCardTail, cardMsg)
			if !redactionEnabled {
				scanStr := string(scanInput)
				cardStr := string(cardInput)
				if len(scanStr) > 0 {
					scanner.SyncAppendedStreamWindow(textCtx, r.scanner, "ws:fixed", scanStr, len(scanStr)-len(scanMessage))
					if cardStr != scanStr {
						scanner.SyncAppendedStreamWindow(textCtx, r.scanner, "ws:fixed:card", cardStr, len(cardStr)-len(cardMsg))
					}
				}
				back := wsLookback{tail: string(prevTail), tailCards: string(prevCardTail), message: string(scanMessage), messageCards: string(cardMsg)}
				resultCheck := r.egressMetrics().BeginEgressCheck()
				result := r.scanner.ScanTextForDLPWithCardView(textCtx, scanStr, cardStr)
				resultCheck.Finish(egressobserve.Text(result))
				if len(scanInput) > 0 {
					if halt, policy := r.handleClientTextResult(textCtx, log, scanInput, result, wsClientTextOptions{crossMessage: true, lookback: back}); halt {
						blocked = policy
						return
					}
				}
				if joined, ok := joinLabeledWSCrossMessageSuffixes(prevTail, scanMessage); ok {
					joinedCheck := r.egressMetrics().BeginEgressCheck()
					joinedResult := r.scanner.ScanTextForDLP(textCtx, string(joined))
					joinedCheck.Finish(egressobserve.Text(joinedResult))
					if halt, policy := r.handleClientTextResult(textCtx, log, joined, joinedResult, wsClientTextOptions{crossMessage: true, lookback: labeledWSLookback(prevTail, scanMessage)}); halt {
						blocked = policy
						return
					}
				}
			} else if len(prevTail) > 0 {
				if halt, policy := r.decideClientCrossMessageTextViewsSlot(textCtx, log, "ws:fixed", prevTail, scanMessage, prevCardTail, cardMsg); halt {
					blocked = policy
					return
				}
			}
			if previous := extendedMessage.String(); len(previous) > crossMsgOverlap || extendedCard.Len() > crossMsgOverlap {
				if halt, policy := r.decideClientCrossMessageTextViewsSlot(textCtx, log, "ws:ext", []byte(previous), scanMessage, []byte(extendedCard.String()), cardMsg); halt {
					blocked = policy
					return
				}
			}
			tailLost = extendedMessage.Retain(string(scanMessage), "", crossMsgOverlap) != nil
			tailLost = extendedCard.Retain(string(cardMsg), "", crossMsgOverlap) != nil || tailLost
			frame := fieldTail.ParseFrame(scanMessage)
			for _, view := range fieldTail.Views(frame) {
				slot := ""
				if view.Key != "" {
					slot = "ws:field:" + view.Key
				}
				if halt, policy := r.decideClientCrossMessageTextViewsSlot(textCtx, log, slot, []byte(view.Tail), []byte(view.Value), []byte(view.Tail), []byte(view.Value)); halt {
					blocked = policy
					return
				}
			}
			if fieldTail.Incomplete(frame) {
				r.egress.recordIncompleteInspection()
				r.blockCrossMessageIncomplete(log, audit.DirectionClientToServer)
				blocked = true
				return
			}
			fieldTail.Advance(frame, false)
			tailLost = tailLost || fieldTail.TailLost() != nil
			if !bodyUnreadReported && r.handleClientUnreadCompression(log, msg, textUnreadReason()) {
				blocked = true
				return
			}
		}

		if ctx.Err() != nil {
			return
		}
		// CEE: record outbound frame for cross-request exfiltration detection.
		// Entropy tracking applies to all frame types (text + binary) since
		// binary frames can carry high-entropy exfiltrated data. Fragment
		// buffering only applies to text frames (DLP patterns match text).
		if r.enforceClientCEE(ctx, log, msg, frag.Opcode == ws.OpText || hdr.OpCode == ws.OpText) {
			blocked = true
			return
		}

		// Forward complete message to upstream (proxy is CLIENT, so masked).
		opCode := hdr.OpCode
		if frag.Opcode != 0 {
			opCode = frag.Opcode
		}
		if err = r.writeClientEgressFrame(ctx, opCode, msg); err != nil {
			blocked = r.egress.refused()
			return
		}
		bytesTransferred += int64(len(msg))
		frag.Reset()
	}
}

// enforceUpstreamTextPayload applies response injection policy to any textual
// WebSocket payload, including Ping and Pong application data.
func (r *wsRelay) enforceUpstreamTextPayload(ctx context.Context, log *audit.Logger, msg []byte, allowTransform bool) ([]byte, bool) {
	if len(msg) == 0 {
		return msg, false
	}
	if !r.scanText || !r.scanner.ResponseScanningEnabled() {
		return msg, !r.observeUpstreamResponseFindings(nil)
	}

	// Exempt domains are still scanned for visibility but findings are pinned
	// to warn with no adaptive scoring or action upgrade.
	wc := scanner.DLPWarnContextFromCtx(ctx)
	wc.Method = "WS"
	if r.targetURL != "" {
		wc.URL = r.targetURL
	}
	if r.clientIP != "" {
		wc.ClientIP = r.clientIP
	}
	if r.requestID != "" {
		wc.RequestID = r.requestID
	}
	if r.agent != "" {
		wc.Agent = r.agent
	}
	wc.Transport = TransportWS
	ctx = scanner.WithDLPWarnContext(ctx, wc)
	wsRespExempt := isResponseScanExempt(r.hostname, r.cfg.ResponseScanning.ExemptDomains)
	scanResult := r.scanner.ScanResponseWithSuppress(ctx, string(msg), r.targetURL, r.cfg.Suppress)
	if ctx.Err() != nil {
		return nil, false
	}
	if !r.observeUpstreamResponseFindings(upstreamResponseFindingKinds(scanResult)) {
		return nil, true
	}
	recordSuppressedResponseScanExempts(r.proxy.metrics, scanResult.SuppressedMatches, TransportWS)
	actx := newHTTPAuditContext(r.auditProvenanceCtx(), r.proxy.logger, httpAuditEvent{Method: "WS", TargetURL: r.targetURL, ClientIP: r.clientIP, RequestID: r.requestID, Agent: r.agent})
	recordDroppedResponseScanMatches(r.proxy.metrics, r.proxy.logger, actx, scanResult.SuppressedMatches, TransportWS)
	recordObservedCoreResponseMatches(r.proxy.metrics, r.proxy.logger, actx, scanResult.ObservedCoreMatches, TransportWS)
	if scanResult.Clean {
		return msg, false
	}
	if scanResult.Failed() {
		reason := "response scan failed: " + scanResult.ScanError
		logResponseScanError(log, newHTTPAuditContext(r.auditProvenanceCtx(), log, httpAuditEvent{Method: "WS", TargetURL: r.targetURL, ClientIP: r.clientIP, RequestID: r.requestID, Agent: r.agent}), reason)
		_ = r.emitFrameReceipt(boundaryDownstreamDelivery, r.upstreamFrameAdmission, receipt.EmitOpts{
			ActionID: receipt.NewActionID(), Verdict: config.ActionBlock, Layer: "response_scan_error", Pattern: reason,
			Transport: TransportWS, Method: "WS", Target: r.targetURL, RequestID: r.requestID, Agent: r.agent,
		})
		r.writeClientClose(ws.StatusPolicyViolation,
			blockInfoFor(blockreason.ParseError, "response_scan_error").WithRequestID(r.requestID).CloseFramePayload())
		r.writeUpstreamClose(ws.StatusPolicyViolation, "response scan incomplete")
		return nil, true
	}
	if wsRespExempt {
		r.proxy.metrics.RecordResponseScanExempt(ExemptReasonDomain, TransportWS)
	}
	patternNames := make([]string, len(scanResult.Matches))
	for i, match := range scanResult.Matches {
		patternNames[i] = match.PatternName
	}
	respBundleRules := responseBundleRules(scanResult.Matches)
	r.proxy.metrics.RecordWSScanHit("injection")

	wsAction := r.scanner.ResponseAction()
	if wsRespExempt {
		wsAction = config.ActionWarn
	}
	originalWSAction := wsAction
	if !wsRespExempt {
		wsAction = decide.UpgradeAction(wsAction, r.escalationLevel(), &r.cfg.AdaptiveEnforcement)
	}
	if wsAction != originalWSAction {
		sessionKey := sessionKeyFor(r.cfg, r.agent, r.clientIP, r.actorAuth)
		recordAdaptiveUpgrade(log, r.proxy.metrics, adaptiveUpgrade{SessionKey: sessionKey, Level: session.EscalationLabel(r.escalationLevel()), FromAction: originalWSAction, ToAction: wsAction, Scanner: responseScanLayer, ClientIP: r.clientIP, RequestID: r.requestID})
	}

	switch wsAction {
	case config.ActionBlock:
		reason := fmt.Sprintf("injection detected: %s", strings.Join(patternNames, ", "))
		log.LogWSBlocked(audit.WSBlockedEvent{
			Target: r.targetURL, Direction: audit.DirectionServerToClient, Scanner: responseScanLayer,
			Reason: reason, ClientIP: r.clientIP, RequestID: r.requestID,
			Agent: r.agent, AgentAuth: string(r.actorAuth),
		})
		_ = r.emitFrameReceipt(boundaryDownstreamDelivery, r.upstreamFrameAdmission, receipt.EmitOpts{
			ActionID: receipt.NewActionID(), Verdict: config.ActionBlock, Layer: responseScanLayer, Pattern: reason,
			Transport: TransportWS, Method: "WS", Target: r.targetURL, RequestID: r.requestID, Agent: r.agent,
		})
		closePayload := blockInfoFor(blockreason.PromptInjection, responseScanLayer).WithRequestID(r.requestID).CloseFramePayload()
		if wsAction != originalWSAction {
			closePayload = adaptiveWSClosePayload(adaptiveAudit{log, r.clientIP, r.requestID}, r.rec, r.cfg, adaptiveScopeForHost(r.hostname), blockInfoFor(blockreason.PromptInjection, responseScanLayer).WithRequestID(r.requestID))
		}
		r.writeClientClose(ws.StatusPolicyViolation, closePayload)
		r.writeUpstreamClose(ws.StatusPolicyViolation, "injection detected")
		return nil, true
	case config.ActionStrip:
		// The strip attempt records the zero-point wording observation whether
		// or not the rewrite succeeds; upstream wording adds no score.
		if !wsRespExempt {
			r.recordFinding(upstreamWordingSignal(), log, responseScanLayer, fmt.Sprintf("injection detected: %s", strings.Join(patternNames, ", ")))
		}
		if !allowTransform || scanResult.TransformedContent == "" {
			reason := fmt.Sprintf("injection detected (strip failed): %s", strings.Join(patternNames, ", "))
			log.LogWSBlocked(audit.WSBlockedEvent{
				Target: r.targetURL, Direction: audit.DirectionServerToClient, Scanner: responseScanLayer,
				Reason: reason, ClientIP: r.clientIP, RequestID: r.requestID,
				Agent: r.agent, AgentAuth: string(r.actorAuth),
			})
			_ = r.emitFrameReceipt(boundaryDownstreamDelivery, r.upstreamFrameAdmission, receipt.EmitOpts{
				ActionID: receipt.NewActionID(), Verdict: config.ActionBlock, Layer: responseScanLayer, Pattern: reason,
				Transport: TransportWS, Method: "WS", Target: r.targetURL, RequestID: r.requestID, Agent: r.agent,
			})
			r.writeClientClose(ws.StatusPolicyViolation,
				blockInfoFor(blockreason.PromptInjection, responseScanLayer).WithRequestID(r.requestID).CloseFramePayload())
			r.writeUpstreamClose(ws.StatusPolicyViolation, "injection detected")
			return nil, true
		}
		msg = []byte(scanResult.TransformedContent)
		log.LogWSScan(audit.WSScanEvent{Target: r.targetURL, Direction: audit.DirectionServerToClient, ClientIP: r.clientIP, RequestID: r.requestID, Agent: r.agent, AgentAuth: string(r.actorAuth), Action: config.ActionStrip, MatchCount: len(scanResult.Matches), PatternNames: patternNames, BundleRules: respBundleRules})
	case config.ActionWarn:
		log.LogWSScan(audit.WSScanEvent{Target: r.targetURL, Direction: audit.DirectionServerToClient, ClientIP: r.clientIP, RequestID: r.requestID, Agent: r.agent, AgentAuth: string(r.actorAuth), Action: config.ActionWarn, MatchCount: len(scanResult.Matches), PatternNames: patternNames, BundleRules: respBundleRules})
	case config.ActionAsk:
		reason := fmt.Sprintf("injection detected (ask not supported for WS): %s", strings.Join(patternNames, ", "))
		log.LogWSBlocked(audit.WSBlockedEvent{
			Target: r.targetURL, Direction: audit.DirectionServerToClient, Scanner: responseScanLayer,
			Reason: reason, ClientIP: r.clientIP, RequestID: r.requestID,
			Agent: r.agent, AgentAuth: string(r.actorAuth),
		})
		_ = r.emitFrameReceipt(boundaryDownstreamDelivery, r.upstreamFrameAdmission, receipt.EmitOpts{
			ActionID: receipt.NewActionID(), Verdict: config.ActionBlock, Layer: responseScanLayer, Pattern: reason,
			Transport: TransportWS, Method: "WS", Target: r.targetURL, RequestID: r.requestID, Agent: r.agent,
		})
		r.writeClientClose(ws.StatusPolicyViolation,
			blockInfoFor(blockreason.PromptInjection, responseScanLayer).WithRequestID(r.requestID).CloseFramePayload())
		r.writeUpstreamClose(ws.StatusPolicyViolation, "injection detected")
		return nil, true
	default:
		log.LogWSScan(audit.WSScanEvent{Target: r.targetURL, Direction: audit.DirectionServerToClient, ClientIP: r.clientIP, RequestID: r.requestID, Agent: r.agent, AgentAuth: string(r.actorAuth), Action: wsAction, MatchCount: len(scanResult.Matches), PatternNames: patternNames, BundleRules: respBundleRules})
	}
	// A warning or successful strip permits this response to leave an already
	// established socket. Its handshake receipt cannot confirm this later
	// decision, and a clean-stream summary does not describe the finding.
	decisionReceipt := withReceiptShard(receipt.EmitOpts{
		ActionID: receipt.NewActionID(), ParentActionID: r.requestActionID, Verdict: wsAction, Layer: responseScanLayer,
		Pattern: strings.Join(patternNames, ", "), Transport: TransportWS,
		Method: "WS", Target: r.targetURL, RequestID: r.requestID, Agent: r.agent,
	}, firstReceiptShard(r.upstreamFrameAdmission, r.receiptShard))
	if !r.cfg.FlightRecorder.RequireReceipts {
		collectReceiptResponseEvidence(decisionReceipt, []context.Context{ctx})
	} else {
		err := r.proxy.confirmResponseDecision(r.cfg, decisionReceipt, ctx)
		if err != nil {
			r.proxy.logResponseReceiptBlock(log, actx, err, TransportWS)
			log.LogError(actx, fmt.Errorf("confirm WebSocket response receipt: %w", err))
			payload := blockInfoFor(blockreason.ResponseReceiptFailed, receiptEmissionFailedLayer).WithRequestID(r.requestID).CloseFramePayload()
			r.writeClientClose(ws.StatusPolicyViolation, payload)
			r.writeUpstreamClose(ws.StatusPolicyViolation, payload)
			return nil, true
		}
	}
	return msg, false
}

func (r *wsRelay) denySessionCapacity(direction string) {
	r.terminalOnce.Do(func() {
		r.proxy.logger.WithCorrelation(r.correlation).WithAttribution(r.attribution).LogWSBlocked(audit.WSBlockedEvent{
			Target: r.targetURL, Direction: direction, Scanner: sessionCapacityLayer,
			Reason: session.ErrCapacity.Error(), ClientIP: r.clientIP, RequestID: r.requestID,
			Agent: r.agent, AgentAuth: string(r.actorAuth),
		})
		_ = r.emitReceipt(wsFrameEffectBoundary(direction), receipt.EmitOpts{
			ActionID: receipt.NewActionID(), Verdict: config.ActionBlock,
			Layer: sessionCapacityLayer, Pattern: session.ErrCapacity.Error(),
			Transport: TransportWS, Method: http.MethodGet, Target: r.targetURL,
			RequestID: r.requestID, Agent: r.agent,
		})
	})
	r.proxy.metrics.RecordWSBlocked()
	r.writeClientClose(ws.StatusPolicyViolation,
		blockInfoFor(blockreason.DataBudget, sessionCapacityLayer).WithRequestID(r.requestID).CloseFramePayload())
}

func (r *wsRelay) observeUpstreamResponseTaint(promptHit bool) {
	var kinds []session.HostileFindingKind
	if promptHit {
		kinds = []session.HostileFindingKind{session.FindingUnattributed}
	}
	r.observeUpstreamResponseFindings(kinds)
}

func (r *wsRelay) observeUpstreamResponseFindings(kinds []session.HostileFindingKind) bool {
	if r.cfg == nil || !r.cfg.Taint.Enabled {
		return true
	}
	var rec *SessionState
	if r.proxy != nil && r.proxy.taintRecorder != nil {
		shared, ok := r.proxy.taintRecorder.(*SessionState)
		if !ok || shared == nil {
			observeHTTPResponseFindings(r.proxy.taintRecorder, r.cfg, r.targetURL, "application/websocket", "websocket_response", kinds)
			return true
		}
		rec = shared
	} else {
		sm := r.proxy.sessionMgrPtr.Load()
		if sm == nil || r.taintSessionKey == "" {
			return true
		}
		rec = sm.GetOrCreate(r.taintSessionKey)
		if rec == nil {
			r.denySessionCapacity(audit.DirectionServerToClient)
			return false
		}
	}
	risk, taskID := rec.responseRiskSnapshot()
	for _, source := range risk.Sources {
		if source.URL != r.targetURL || source.Kind != "websocket_response" {
			continue
		}
		if session.OnlyWordingFindings(kinds) && session.OnlyWordingFindings(source.FindingKinds) {
			return true
		}
		if len(kinds) == 0 || source.Level >= session.TaintExternalHostile || source.MatchReason == "prompt_injection_pattern" {
			if len(kinds) > 0 {
				rec.recordRetainedFindingKinds(taskID, kinds)
			}
			return true
		}
	}
	observeHTTPResponseFindings(rec, r.cfg, r.targetURL, "application/websocket", "websocket_response", kinds)
	return true
}

// upstreamToClient reads frames from upstream, injection-scans text, writes to client.
func (r *wsRelay) upstreamToClient(ctx context.Context, cancel context.CancelFunc, idleTimeout time.Duration) (bytesTransferred, textFrames, binaryFrames int64, blocked bool) {
	if r.proxy != nil && r.proxy.receiptEffects.enabled {
		ctx = withReceiptEvidenceContext(ctx)
	}
	defer func() {
		if !r.receiptShard.NativeLease.Stopping() {
			cancel()
		}
	}()
	defer r.recoverRelayPanic(cancel, &blocked)
	frag := &plwsutil.FragmentState{MaxBytes: r.maxMsg}
	log := r.proxy.logger.With("agent", r.agent).WithCorrelation(r.correlation).WithAttribution(r.attribution)
	crossMessage := newUpstreamCrossMessage(r.crossMessageFieldLimit())

	baseCtx := ctx
	finishWarnings := func() {}
	defer func() {
		finishWarnings()
		r.upstreamFrameAdmission.NativeLease.Release()
	}()
	for {
		finishWarnings()
		ctx = baseCtx
		r.upstreamFrameAdmission.NativeLease.Release()
		r.upstreamFrameAdmission = receipt.EmitOpts{}
		if r.receiptShard.NativeLease.Stopping() {
			return
		}
		if r.clientClosing.Load() && !time.Now().Before(r.closeGraceDeadline()) {
			r.upstreamCancelled = true
			return
		}
		if r.blockIdentityReload(audit.DirectionServerToClient) {
			blocked = true
			return
		}
		select {
		case <-ctx.Done():
			// See clientToUpstream: cooperative cancellation is not a
			// WebSocket policy block. Idle timeouts are enforced by read
			// deadlines in the relay loops.
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				r.writeUpstreamClose(ws.StatusGoingAway, "connection timeout")
				blocked = true
			} else {
				r.upstreamCancelled = true
			}
			return
		default:
		}

		// Kill switch: terminate WebSocket relay when activated mid-stream.
		if r.proxy.ks != nil && r.proxy.ks.IsActive() {
			r.terminalOnce.Do(func() {
				_ = r.emitReceipt(boundaryDownstreamDelivery, receipt.EmitOpts{
					ActionID:  receipt.NewActionID(),
					Verdict:   config.ActionBlock,
					Layer:     "kill_switch",
					Pattern:   "kill switch active",
					Transport: TransportWS,
					Method:    "WS",
					Target:    r.targetURL,
					RequestID: r.requestID,
					Agent:     r.agent,
				})
			})
			r.writeKillSwitchClose()
			blocked = true
			return
		}

		// On-entry de-escalation for long-lived WebSocket connections.
		_, _, _ = trySessionRecovery(r.rec, &r.cfg.AdaptiveEnforcement, adaptiveRecoveryContext{
			sessionKey: sessionKeyFor(r.cfg, r.agent, r.clientIP, r.actorAuth),
			reason:     adaptiveRecoveryTimer,
			clientIP:   r.clientIP,
			requestID:  r.requestID,
			logger:     log,
			metrics:    r.proxy.metrics,
		})

		// block_all check: if the session has escalated to a level with
		// block_all=true, close the WebSocket immediately.
		if decide.UpgradeAction("", r.escalationLevel(), &r.cfg.AdaptiveEnforcement) == config.ActionBlock {
			sessionKey := sessionKeyFor(r.cfg, r.agent, r.clientIP, r.actorAuth)
			recordAdaptiveUpgrade(log, r.proxy.metrics, adaptiveUpgrade{SessionKey: sessionKey, Level: session.EscalationLabel(r.escalationLevel()), FromAction: "", ToAction: config.ActionBlock, Scanner: adaptiveSessionDeny, ClientIP: r.clientIP, RequestID: r.requestID})
			r.terminalOnce.Do(func() {
				_ = r.emitReceipt(boundaryDownstreamDelivery, receipt.EmitOpts{
					ActionID:  receipt.NewActionID(),
					Verdict:   config.ActionBlock,
					Layer:     adaptiveSessionDeny,
					Pattern:   "session escalation",
					Transport: TransportWS,
					Method:    "WS",
					Target:    r.targetURL,
					RequestID: r.requestID,
					Agent:     r.agent,
				})
			})
			r.writeClientClose(ws.StatusPolicyViolation,
				adaptiveWSClosePayload(adaptiveAudit{log, r.clientIP, r.requestID}, r.rec, r.cfg, adaptiveScopeForHost(r.hostname), blockInfoFor(blockreason.EscalationLevel, adaptiveSessionDeny).WithRequestID(r.requestID)))
			r.writeUpstreamClose(ws.StatusPolicyViolation, adaptiveBlockedReason)
			blocked = true
			return
		}

		r.armReadDeadline(ctx, r.upstreamConn, idleTimeout)
		if r.receiptShard.NativeLease.Stopping() {
			return
		}

		hdr, err := ws.ReadHeader(r.upstreamConn)
		if err != nil {
			if r.receiptShard.NativeLease.Stopping() {
				return
			}
			// A read-deadline wake is only a real idle timeout when the WHOLE
			// connection has been idle. If the client->upstream direction was
			// active (it advanced the shared clock), re-arm instead of tearing
			// down an actively streaming socket.
			var nerr net.Error
			if errors.As(err, &nerr) && nerr.Timeout() && !r.idleExpired(idleTimeout) && !r.clientClosing.Load() {
				continue
			}
			// An idle or relay-ending deadline is the proxy closing an idle
			// connection, not an upstream that broke off mid-stream.
			if errors.As(err, &nerr) && nerr.Timeout() {
				r.upstreamCancelled = true
				r.writeClientClose(ws.StatusGoingAway, "upstream disconnected")
				return
			}
			// A read that fails after the relay ended, or after Pipelock closed
			// the upstream connection itself (airlock), is a local stop.
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				r.upstreamCancelled = true
				return
			}
			r.upstreamIncomplete = true
			actx := newHTTPAuditContext(r.auditProvenanceCtx(), log, httpAuditEvent{Method: "WS", TargetURL: r.targetURL, ClientIP: r.clientIP, RequestID: r.requestID, Agent: r.agent})
			log.LogError(actx, fmt.Errorf("response stream incomplete: %w", err))
			_ = r.clientConn.Close()
			return
		}
		r.touch()

		// Guard against OOM: reject frames exceeding limits before allocating.
		if hdr.OpCode.IsControl() && hdr.Length > plwsutil.MaxControlPayload {
			r.writeUpstreamClose(ws.StatusProtocolError, "control frame too large")
			blocked = true
			return
		}
		if !hdr.OpCode.IsControl() && hdr.Length > int64(r.maxMsg) {
			r.writeClientClose(ws.StatusMessageTooBig, plwsutil.ReasonMessageTooLarge)
			r.writeUpstreamClose(ws.StatusMessageTooBig, plwsutil.ReasonMessageTooLarge)
			blocked = true
			return
		}

		// Reject compressed frames (RSV1 = permessage-deflate indicator).
		// Compressed bytes bypass DLP pattern matching entirely.
		if hdr.Rsv1() {
			r.writeClientClose(ws.StatusProtocolError, "compressed frames not supported")
			r.writeUpstreamClose(ws.StatusProtocolError, "compressed frames not supported")
			blocked = true
			return
		}

		// Read payload. Hard guard mirrors the size checks above; if this fires
		// it means a code change broke the earlier validation.
		if hdr.Length < 0 || hdr.Length > int64(r.maxMsg) {
			return
		}
		payload := make([]byte, hdr.Length)
		if hdr.Length > 0 {
			if _, err := io.ReadFull(r.upstreamConn, payload); err != nil {
				if r.receiptShard.NativeLease.Stopping() {
					return
				}
				if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
					r.upstreamCancelled = true
					return
				}
				r.upstreamIncomplete = true
				actx := newHTTPAuditContext(r.auditProvenanceCtx(), log, httpAuditEvent{Method: "WS", TargetURL: r.targetURL, ClientIP: r.clientIP, RequestID: r.requestID, Agent: r.agent})
				log.LogError(actx, fmt.Errorf("response stream incomplete: %w", err))
				_ = r.clientConn.Close()
				return
			}
		}

		if ctx.Err() != nil {
			r.upstreamCancelled = true
			return
		}
		if r.clientClosing.Load() && hdr.OpCode != ws.OpClose {
			// These bounded frames may have been in flight before our Close.
			// Discard them without scanning or forwarding, then await the reply
			// under the original grace deadline.
			if !time.Now().Before(r.closeGraceDeadline()) {
				r.upstreamCancelled = true
				return
			}
			if hdr.OpCode == ws.OpPing && hdr.Masked {
				ws.Cipher(payload, hdr.Mask, 0)
			}
			if !r.answerPingDuringClientClose(ctx, hdr.OpCode, payload) {
				return
			}
			continue
		}

		// Non-final data fragments are buffered. A complete message or a
		// control frame can be forwarded, so reserve before either proceeds.
		if hdr.Fin || hdr.OpCode.IsControl() {
			messageAdmission, admissionErr := r.receiptShard.ReserveNativeChild(nativeWSMessageRecords)
			messageAdmission, admissionErr = r.proxy.resolveNativeAdmission(r.frameReceiptConfig(boundaryDownstreamDelivery), messageAdmission, admissionErr)
			if admissionErr != nil {
				return
			}
			r.upstreamFrameAdmission = messageAdmission
			ctx, finishWarnings = r.proxy.receiptWarningContext(baseCtx, messageAdmission)
		}
		if r.blockIdentityReload(audit.DirectionServerToClient) {
			blocked = true
			return
		}

		// Server frames should not be masked, but unmask if they are.
		if hdr.Masked {
			ws.Cipher(payload, hdr.Mask, 0)
		}

		r.proxy.metrics.RecordWSFrame(opCodeLabel(hdr.OpCode))

		// Control frames.
		if hdr.OpCode.IsControl() {
			if hdr.OpCode == ws.OpClose {
				r.writeClientClose(ws.StatusNormalClosure, "upstream closed")
				return
			}
			// A Ping can pass the closing check above and then cross the
			// client's Close while it is scanned. Answer it with the payload as
			// received, not a value the scan may have rewritten.
			var receivedPing []byte
			if hdr.OpCode == ws.OpPing {
				receivedPing = append([]byte(nil), payload...)
			}
			payload, responseBlocked := r.enforceUpstreamTextPayload(ctx, log, payload, false)
			if responseBlocked {
				blocked = true
				return
			}
			if ctx.Err() != nil {
				r.upstreamCancelled = true
				return
			}
			if r.clientClosing.Load() {
				if !r.answerPingDuringClientClose(ctx, hdr.OpCode, receivedPing) {
					return
				}
				continue
			}
			// Forward Ping/Pong to client (proxy is SERVER to client, no masking).
			err = r.writeReceiptFrame(ctx, boundaryDownstreamDelivery, func() error {
				return wsutil.WriteServerMessage(r.clientConn, hdr.OpCode, payload)
			})
			if err != nil {
				// The client went away; the upstream did not break off.
				r.upstreamCancelled = true
				return
			}
			bytesTransferred += int64(len(payload))
			continue
		}

		// Binary frames.
		if hdr.OpCode == ws.OpBinary || (hdr.OpCode == ws.OpContinuation && frag.Active && frag.Opcode == ws.OpBinary) {
			binaryFrames++
			if !r.allowBinary {
				log.LogWSBlocked(audit.WSBlockedEvent{
					Target: r.targetURL, Direction: audit.DirectionServerToClient, Scanner: "ws_protocol",
					Reason: "binary frames not allowed", ClientIP: r.clientIP, RequestID: r.requestID,
					Agent: r.agent, AgentAuth: string(r.actorAuth),
				})
				r.proxy.metrics.RecordWSScanHit("ws_protocol")
				_ = r.emitFrameReceipt(boundaryDownstreamDelivery, r.upstreamFrameAdmission, receipt.EmitOpts{
					ActionID:  receipt.NewActionID(),
					Verdict:   config.ActionBlock,
					Layer:     "ws_protocol",
					Pattern:   "binary frames not allowed",
					Transport: TransportWS,
					Method:    "WS",
					Target:    r.targetURL,
					RequestID: r.requestID,
					Agent:     r.agent,
				})
				r.writeClientClose(ws.StatusPolicyViolation,
					blockInfo("ws_protocol").WithRequestID(r.requestID).CloseFramePayload())
				r.writeUpstreamClose(ws.StatusPolicyViolation, "binary frames not allowed")
				blocked = true
				return
			}
		}

		// Fragment reassembly.
		complete, msg, closeCode, closeReason := frag.Process(hdr, payload)
		if closeCode != 0 {
			log.LogWSBlocked(audit.WSBlockedEvent{
				Target: r.targetURL, Direction: audit.DirectionServerToClient, Scanner: "ws_protocol",
				Reason: closeReason, ClientIP: r.clientIP, RequestID: r.requestID,
				Agent: r.agent, AgentAuth: string(r.actorAuth),
			})
			_ = r.emitFrameReceipt(boundaryDownstreamDelivery, r.upstreamFrameAdmission, receipt.EmitOpts{
				ActionID:  receipt.NewActionID(),
				Verdict:   config.ActionBlock,
				Layer:     "ws_protocol",
				Pattern:   closeReason,
				Transport: TransportWS,
				Method:    "WS",
				Target:    r.targetURL,
				RequestID: r.requestID,
				Agent:     r.agent,
			})
			r.writeClientClose(closeCode,
				blockInfo("ws_protocol").WithRequestID(r.requestID).CloseFramePayload())
			r.writeUpstreamClose(closeCode, closeReason)
			blocked = true
			return
		}

		if !complete {
			// Fragment accumulated, not yet complete. Buffer until the full
			// message is available for scanning before forwarding.
			continue
		}

		opCode := hdr.OpCode
		if frag.Opcode != 0 {
			opCode = frag.Opcode
		}

		// Complete message. Count and scan.
		if opCode == ws.OpBinary {
			if !r.observeUpstreamResponseFindings(nil) {
				return bytesTransferred, textFrames, binaryFrames, true
			}
			actx := newHTTPAuditContext(r.auditProvenanceCtx(), log, httpAuditEvent{Method: "WS", TargetURL: r.targetURL, ClientIP: r.clientIP, RequestID: r.requestID, Agent: r.agent})
			mediaVerdict := applyMediaPolicy(r.cfg, "", msg, mediaPolicyOptions{host: r.hostname})
			logMediaExposureIfPresent(log, actx, mediaVerdict, TransportWS)
			if mediaVerdict.Blocked {
				log.LogWSBlocked(audit.WSBlockedEvent{
					Target: r.targetURL, Direction: audit.DirectionServerToClient, Scanner: "media_policy",
					Reason: mediaVerdict.BlockReason, ClientIP: r.clientIP, RequestID: r.requestID,
					Agent: r.agent, AgentAuth: string(r.actorAuth),
				})
				r.proxy.metrics.RecordWSScanHit("media_policy")
				_ = r.emitFrameReceipt(boundaryDownstreamDelivery, r.upstreamFrameAdmission, receipt.EmitOpts{
					ActionID:  receipt.NewActionID(),
					Verdict:   config.ActionBlock,
					Layer:     "media_policy",
					Pattern:   mediaVerdict.BlockReason,
					Transport: TransportWS,
					Method:    "WS",
					Target:    r.targetURL,
					RequestID: r.requestID,
					Agent:     r.agent,
				})
				r.writeClientClose(ws.StatusPolicyViolation,
					blockInfoFor(blockreason.MediaPolicy, "media_policy").WithRequestID(r.requestID).CloseFramePayload())
				r.writeUpstreamClose(ws.StatusPolicyViolation, "media blocked")
				blocked = true
				return
			}
			if mediaVerdict.StripResult != nil && mediaVerdict.StripResult.Changed() {
				evidence := mediaRewriteReceipt(withReceiptShard(receipt.EmitOpts{ParentActionID: r.requestActionID, Transport: TransportWS, Method: "WS", Target: r.targetURL, RequestID: r.requestID, Agent: r.agent}, firstReceiptShard(r.upstreamFrameAdmission, r.receiptShard)))
				if r.cfg.FlightRecorder.RequireReceipts {
					if err := r.proxy.confirmResponseDecision(r.cfg, evidence, ctx); err != nil {
						r.proxy.logResponseReceiptBlock(log, newHTTPAuditContext(r.auditProvenanceCtx(), log, httpAuditEvent{Method: "WS", TargetURL: r.targetURL, ClientIP: r.clientIP, RequestID: r.requestID, Agent: r.agent}), err, TransportWS)
						payload := blockInfoFor(blockreason.ResponseReceiptFailed, receiptEmissionFailedLayer).WithRequestID(r.requestID).CloseFramePayload()
						r.writeClientClose(ws.StatusPolicyViolation, payload)
						r.writeUpstreamClose(ws.StatusPolicyViolation, payload)
						blocked = true
						return
					}
				} else {
					collectReceiptResponseEvidence(evidence, []context.Context{ctx})
				}
				msg = mediaVerdict.Body
			}
		}

		if opCode == ws.OpText {
			textFrames++

			// UTF-8 validation.
			if !utf8.Valid(msg) {
				r.writeClientClose(ws.StatusInvalidFramePayloadData, "invalid UTF-8")
				r.writeUpstreamClose(ws.StatusInvalidFramePayloadData, "invalid UTF-8")
				blocked = true
				return
			}

			var responseBlocked bool
			msg, responseBlocked = r.enforceUpstreamTextPayload(ctx, log, msg, true)
			if responseBlocked {
				blocked = true
				return
			}
			if crossMessage.enforce(ctx, r, log, msg) {
				blocked = true
				return
			}
		}

		if ctx.Err() != nil {
			r.upstreamCancelled = true
			return
		}
		if r.clientClosing.Load() {
			continue
		}
		// Forward complete message to client (proxy is SERVER, no masking).
		err = r.writeReceiptFrame(ctx, boundaryDownstreamDelivery, func() error {
			return wsutil.WriteServerMessage(r.clientConn, opCode, msg)
		})
		if err != nil {
			r.upstreamCancelled = true
			return
		}
		bytesTransferred += int64(len(msg))
		frag.Reset()
	}
}

const (
	// crossMsgOverlap is how many bytes of the previous text message to retain
	// for cross-message DLP scanning. Secrets split across separate WebSocket
	// messages (each FIN=1) would evade per-message scanning without this overlap.
	// 4096 bytes prevents attackers from padding >512 bytes after the first half
	// of a secret to push it out of the overlap window.
	crossMsgOverlap = 4096
)

// opCodeLabel returns a human-readable label for metrics.
func opCodeLabel(op ws.OpCode) string {
	switch op {
	case ws.OpText:
		return "text"
	case ws.OpBinary:
		return "binary"
	default:
		return "control"
	}
}
