// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/addressprotect"
	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/authority"
	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/capture"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/decide"
	"github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/egressobserve"
	"github.com/luckyPipewrench/pipelock/internal/envelope"
	"github.com/luckyPipewrench/pipelock/internal/httpstream"
	"github.com/luckyPipewrench/pipelock/internal/mcp"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/redact"
	"github.com/luckyPipewrench/pipelock/internal/responseencoding"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

const maxConcurrentTunnels = 1024

// tunnelSemaphore limits concurrent CONNECT tunnels.
type tunnelSemaphore struct {
	ch chan struct{}
}

func newTunnelSemaphore(capacity int) *tunnelSemaphore {
	return &tunnelSemaphore{ch: make(chan struct{}, capacity)}
}

func (s *tunnelSemaphore) TryAcquire() bool {
	select {
	case s.ch <- struct{}{}:
		return true
	default:
		return false
	}
}

func (s *tunnelSemaphore) Release() {
	<-s.ch
}

// tunnelSem is the global semaphore for concurrent CONNECT tunnels.
// Initialized lazily on first use to avoid allocation when forward proxy is disabled.
var (
	tunnelSem     *tunnelSemaphore
	tunnelSemOnce sync.Once
)

func getTunnelSemaphore() *tunnelSemaphore {
	tunnelSemOnce.Do(func() {
		tunnelSem = newTunnelSemaphore(maxConcurrentTunnels)
	})
	return tunnelSem
}

// normalizeConnectTarget applies CONNECT's sole default and produces the
// host-and-port target used by both scanning and dialing. It reports whether
// the authority was well formed.
//
// net.SplitHostPort accepts two shapes that must not reach the rest of this
// path. ":443" and "" parse with an EMPTY HOST, which would produce a scan URL
// with no host to match policy against. "host:" parses with an EMPTY PORT,
// which is worse: the dial snapshot guard only compares ports when it has one,
// so an empty port would silently disable the port binding for that request.
// Both are rejected here rather than normalized to a guess, because inventing a
// host or a port for a malformed authority decides policy on an address the
// client never asked for.
func normalizeConnectTarget(target string) (normalized, host, port, scanURL string, ok bool) {
	if _, _, err := net.SplitHostPort(target); err != nil {
		bare := strings.TrimPrefix(strings.TrimSuffix(target, "]"), "[")
		target = net.JoinHostPort(bare, "443")
	}

	host, port, err := net.SplitHostPort(target)
	if err != nil || host == "" || port == "" {
		return "", "", "", "", false
	}
	// CONNECT authorities carry a numeric TCP port. Accepting a service name or
	// arbitrary text here would let policy and the dial disagree about what the
	// port even is, and the dial resolver is not the right place to discover a
	// malformed authority.
	// ParseUint rather than Atoi: Atoi accepts a leading sign, so "+443" would be
	// preserved verbatim in the authority while the dial read it as 443, leaving
	// policy and the dial looking at different text for the same destination.
	if n, convErr := strconv.ParseUint(port, 10, 16); convErr != nil || n == 0 {
		return "", "", "", "", false
	}
	return target, host, port, "https://" + net.JoinHostPort(host, port) + "/", true
}

// handleConnect handles HTTP CONNECT tunnel requests. It scans the target
// hostname through the full scanner pipeline, establishes a TCP connection
// via the SSRF-safe dialer, and relays data bidirectionally.
func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	r = p.withReceiptEvidence(r)
	start := time.Now()

	clientIP, requestID := requestMeta(r)

	// Resolve per-agent config and scanner from a single registry snapshot.
	// This prevents TOCTOU races during hot-reload where knownProfiles()
	// and resolveAgent() could read different registries. CONNECT only
	// exposes host:port; the contract gate evaluates a synthetic URL with
	// path "/", so root-path rules can match and non-root path rules fall
	// through to enforce-default-deny.
	resolved, id, envEmitter, snapshotContractLoader, r, releaseLicense := p.resolveAgentRuntimeFromRequest(r)
	defer releaseLicense()
	cfg := resolved.Config
	agent := id.Name
	if agent == "" {
		agent = agentAnonymous
	}
	w = p.withAdaptiveRefusal(w, adaptiveRefusalOptions{config: cfg, agent: agent, clientIP: clientIP, auth: id.Auth, host: func() string { return refusalConnectHost(r.Host) }, transport: TransportConnect})
	// Carry the provenance grade from the moment identity resolves, so every
	// audit context built from r.Context() below reports the real grade.
	r = r.WithContext(context.WithValue(r.Context(), ctxKeyAgentAuth, string(id.Auth)))
	// Pre-generate a single ActionID for correlation between envelope and receipt.
	actionID := receipt.NewActionID()
	selectedReceiptShard, admissionErr := p.reserveReceiptAdmission()
	if admissionErr != nil {
		refuseReceiptAdmission(w, admissionErr)
		return
	}
	defer selectedReceiptShard.ReleaseNativeAdmission()
	warnCtx, finishWarnings := p.receiptWarningContext(r.Context(), selectedReceiptShard)
	defer finishWarnings()
	r = r.WithContext(warnCtx)
	r = r.WithContext(context.WithValue(r.Context(), ctxKeyReceiptShard, selectedReceiptShard))
	emitConnectReceipt := func(opts receipt.EmitOpts) {
		if p.v3ReceiptsEnabled() && opts.Verdict == config.ActionBlock {
			blockreason.SetRecordedReceipt(w.Header(), p.refuseEffect(r.Context(), cfg, opts, boundaryTunnelOpen))
			return
		}
		opts = withReceiptShard(opts, selectedReceiptShard)
		opts = withReceiptConfig(opts, cfg)
		if e := p.receiptEmitterPtr.Load(); e != nil && p.emitReceiptWithEmitter(opts, e) == nil {
			blockreason.SetRecordedReceipt(w.Header(), opts.ActionID)
		}
	}

	if err := p.verifyInboundEnvelope(r, cfg); err != nil {
		p.logger.LogError(audit.NewMethodLogContext(r.Method), fmt.Errorf("inbound envelope verify rejected CONNECT: %w", err))
		pattern := inboundEnvelopeFailurePattern(err)
		p.recordDecision(config.ActionBlock, blockLayerMediationEnvelope, pattern, TransportConnect, requestID)
		emitConnectReceipt(receipt.EmitOpts{
			ActionID:  actionID,
			Verdict:   config.ActionBlock,
			Layer:     blockLayerMediationEnvelope,
			Pattern:   pattern,
			Transport: TransportConnect,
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

	agentLabel := id.Profile // bounded cardinality for Prometheus labels
	sc, releaseScanner, scOK := p.pinResolvedScanner(resolved)
	defer releaseScanner()
	r, correlation := attachRequestCorrelation(r, cfg, sc)
	if !scOK {
		// Reload thrash beat the request to scanner acquisition. Fail
		// closed AND attest the deny so an operator reconstructing the
		// enforcement timeline from receipts sees the request resolved
		// to a verdict rather than vanishing.
		p.recordDecision(config.ActionBlock, scannerLabelUnavailable, scannerPatternUnavailable, TransportConnect, requestID)
		emitConnectReceipt(receipt.EmitOpts{
			ActionID:  receipt.NewActionID(),
			Verdict:   config.ActionBlock,
			Layer:     scannerLabelUnavailable,
			Pattern:   scannerPatternUnavailable,
			Transport: TransportConnect,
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

	target := r.Host
	if target == "" {
		writeBlockedError(w,
			blockInfoFor(blockreason.BadRequest, "").WithRequestID(requestID),
			"missing target host", http.StatusBadRequest)
		return
	}

	target, host, targetPort, syntheticURL, targetOK := normalizeConnectTarget(target)
	if !targetOK {
		writeBlockedError(w,
			blockInfoFor(blockreason.BadRequest, "").WithRequestID(requestID),
			"malformed target authority", http.StatusBadRequest)
		return
	}
	// Contract evaluation for a RAW CONNECT tunnel deliberately keeps the legacy
	// hostname-only projection while the rest of this path uses the exact
	// authority. This divergence is intentional and temporary, not an oversight.
	//
	// Contract rules cannot express a port: selectors have no port field and
	// inference drops it, so feeding the real port to the gate would make
	// usesDefaultHTTPPort refuse every non-443 tunnel with no way for an
	// operator to authorize the service they actually run. It would also apply
	// HTTPS default-port semantics to what is an opaque TCP authority, so a
	// legitimate CONNECT to :80 would be refused for being "non-default https".
	//
	// Whether raw CONNECT contract enforcement should become port-aware is a
	// design decision that belongs with a CONNECT-authority rule shape, not with
	// this change. Intercepted CONNECT already reconstructs inner requests with
	// their real port and is unaffected by this projection.
	// host is unbracketed here, so an IPv6 literal must be re-bracketed or the
	// resulting URL does not parse and the gate would see a different authority.
	contractURL := "https://" + hostForURL(host) + "/"
	connectReceiptTarget := syntheticURL
	emitConnectSessionDenyReceipt := func() {
		emitConnectReceipt(receipt.EmitOpts{
			ActionID:  actionID,
			Verdict:   config.ActionBlock,
			Layer:     adaptiveSessionDeny,
			Pattern:   adaptiveBlockedReason,
			Transport: TransportConnect,
			Method:    http.MethodConnect,
			Target:    connectReceiptTarget,
			RequestID: requestID,
			Agent:     agent,
		})
	}
	targetCtx := newConnectAuditContext(r.Context(), p.logger, target, clientIP, requestID, agent)
	headerCtx := targetCtx
	// connect_ports runs before scanning, DNS and dial so an unlisted port
	// never reaches the upstream, and it reports its own reason even for a
	// host another layer would also refuse. Like sni_require_tls it is a
	// structural floor and applies in audit mode too.
	if port, _ := strconv.ParseUint(targetPort, 10, 16); !cfg.ForwardProxy.ConnectPortAllowed(uint16(port)) {
		detail := "CONNECT port " + strconv.FormatUint(port, 10) + " is not in forward_proxy.connect_ports"
		p.logger.LogBlocked(targetCtx, blockLayerConnectPort, detail)
		p.recordDecision(config.ActionBlock, blockLayerConnectPort, blockPatternConnectPort, TransportConnect, requestID)
		p.metrics.RecordBlocked(host, blockLayerConnectPort, time.Since(start), agentLabel)
		p.metrics.RecordTunnelBlocked(agentLabel)
		emitConnectReceipt(receipt.EmitOpts{
			ActionID:  actionID,
			Verdict:   config.ActionBlock,
			Layer:     blockLayerConnectPort,
			Pattern:   blockPatternConnectPort,
			Transport: TransportConnect,
			Method:    http.MethodConnect,
			Target:    connectReceiptTarget,
			RequestID: requestID,
			Agent:     agent,
		})
		if cfg.ExplainBlocksEnabled() {
			w.Header().Set("X-Pipelock-Hint", connectPortHint)
		}
		writeBlockedError(w,
			blockInfoFor(blockreason.ConnectPortNotAllowed, "").WithRequestID(requestID),
			"blocked: "+detail, http.StatusForbidden)
		return
	}
	denyConnectAs := func(kind forwardDenialKind) {
		p.emitForwardDenial(forwardDenial{
			Kind:        kind,
			Context:     targetCtx,
			Writer:      w,
			RequestID:   requestID,
			Agent:       agent,
			MetricAgent: agentLabel,
			Started:     start,
			ActionID:    actionID,
			Emit:        emitConnectReceipt,
			Method:      http.MethodConnect,
			Target:      connectReceiptTarget,
			Transport:   TransportConnect,
		})
	}
	denyConnectCapacity := func() { denyConnectAs(forwardDenialConnectSessionCapacity) }
	// After the hijack the client already has its 200, so this refusal writes
	// no HTTP response and its receipt is a child of the request action.
	denyInterceptCapacity := func() { denyConnectAs(forwardDenialConnectInterceptSessionCapacity) }

	// Scan through all layers (URL pipeline).
	connectScanCtx := scanner.WithDLPWarnContext(r.Context(), scanner.DLPWarnContext{
		Method: http.MethodConnect, URL: syntheticURL, Target: target,
		ClientIP: clientIP, RequestID: requestID, Agent: agent, Transport: "connect", PolicyHash: cfg.CanonicalPolicyHash(),
	})
	r = r.WithContext(connectScanCtx)
	evidence := p.newHTTPEgress(r.Context(), cfg, sc, &url.URL{Scheme: schemeHTTPS, Host: target}, egressevidence.TransportConnect)
	defer evidence.close()
	urlCheck := p.metrics.BeginEgressCheck()
	result, connectRateReservation := sc.ScanConnect(connectScanCtx, syntheticURL)
	urlCheckStatus := egressobserve.URL(result)
	urlCheck.Finish(urlCheckStatus)
	evidence.checkURL(urlCheckStatus)
	// A tunnel to a host a delegated source issued is relieved of the heuristic
	// subdomain finding only when it will be intercepted: the inner request must
	// then match the whole issued URL, or the same finding blocks it there.
	issuedHostRelief := false
	if entropyFinding(result) && result.Scanner == scanner.ScannerSubdomainEntropy {
		if allowCtx, used, ok := p.connectIssuedHostContext(connectScanCtx, cfg, host, targetPort, agent, clientIP, id.Auth); ok {
			rescanCheck := p.metrics.BeginEgressCheck()
			rescanned, reservation := sc.ScanConnect(allowCtx, syntheticURL)
			rescanCheckStatus := egressobserve.URL(rescanned)
			rescanCheck.Finish(rescanCheckStatus)
			evidence.checkURL(rescanCheckStatus)
			if used.Load() {
				result, connectRateReservation, issuedHostRelief = rescanned, reservation, true
			}
		}
	}
	if evidence != nil {
		evidence.urlResult(httpTarget, result, urlResultBlocks(cfg, sc, syntheticURL, result))
	}
	p.metrics.RecordURLDecisions(TransportConnect, result.Decisions)
	if issuedHostRelief && result.Allowed {
		issuedShard := selectedReceiptShard
		issuedShard.Transport = TransportConnect
		if err := p.recordIssuerQueryAllow(cfg, targetCtx, syntheticURL, requestID, agent, r.Method, issuerQueryIssuedRedirect, withReceiptCredentialContext(issuedShard, r.Context())); err != nil {
			blockedErr := newIssuerAllowReceiptBlockedRequest(err)
			p.logger.LogBlocked(targetCtx, blockedErr.layer, blockedErr.detail)
			p.metrics.RecordBlocked(host, blockedErr.layer, time.Since(start), agentLabel)
			writeBlockedError(w,
				blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(requestID),
				"blocked: "+blockedErr.reason, http.StatusForbidden)
			return
		}
	}
	if err := p.recordCredentialAudienceAllows(cfg, targetCtx, result.CredentialAudienceAllows, TransportConnect, http.MethodConnect, syntheticURL, requestID, agent, withReceiptCredentialContext(selectedReceiptShard, r.Context())); err != nil {
		if refuseReceiptCapacity(w, err) {
			return
		}
		blockedErr := newCredentialAudienceReceiptBlockedRequest(err)
		p.logger.LogBlocked(targetCtx, blockedErr.layer, blockedErr.detail)
		p.metrics.RecordBlocked(host, blockedErr.layer, time.Since(start), agentLabel)
		writeBlockedError(w,
			blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(requestID),
			"blocked: "+blockedErr.reason, http.StatusForbidden)
		return
	}
	r = r.WithContext(withAllowedSSRFDialScanSnapshot(r.Context(), sc, host, targetPort, result))

	// A context refusal is not a block. Skip the replay record here; header
	// DLP below still runs, and a finding there is recorded on its own path.
	// The cancellation return is after that scan so a header secret is not
	// dropped, and before session scoring so the refusal does not raise it.
	recordConnectCapture := !clientCanceledContextRefusal(r.Context(), result)
	if recordConnectCapture {
		findings := urlResultToFindings(result)
		action := config.ActionAllow
		if !result.Allowed {
			action = config.ActionBlock
		}
		p.captureObs.ObserveURLVerdict(r.Context(), &capture.URLVerdictRecord{
			Subsurface:        "connect_url",
			Transport:         "connect",
			SessionID:         captureSessionKey(agent, clientIP),
			SessionIDOriginal: captureSessionKeyOriginal(agent, clientIP),
			RequestID:         requestID,
			ConfigHash:        cfg.CanonicalPolicyHash(),
			Agent:             agent,
			Profile:           id.Profile,
			ActionClass:       captureHTTPActionClass(http.MethodConnect),
			Request:           capture.CaptureRequest{Method: http.MethodConnect, URL: syntheticURL},
			RawFindings:       findings,
			EffectiveFindings: findings,
			EffectiveAction:   action,
			Outcome:           captureOutcome(action, result.Allowed),
		})
	}

	connectSessionKey := ceeSessionKey(cfg, agent, clientIP, id.Auth)
	var connectRec session.Recorder
	if sm := p.sessionMgrPtr.Load(); sm != nil {
		sess := sm.GetOrCreate(connectSessionKey)
		if sess == nil {
			denyConnectCapacity()
			return
		}
		connectRec = sess
	}

	// Scan CONNECT request headers for DLP patterns. The CONNECT handshake
	// can carry Proxy-Authorization, Authorization, or custom headers that
	// may contain secrets. Tunneled HTTP headers are only visible with TLS
	// interception; this covers the handshake itself.
	connectHeaderBlocked, connectHeaderHadFinding, connectHeaderReason, connectHeaderReceiptErr := p.evalHeaderDLP(r.Context(), headerDLPParams{
		headers: r.Header, cfg: cfg, sc: sc, logger: p.logger, actx: headerCtx,
		hostname: host, target: syntheticURL, metricAgent: agentLabel, start: start,
		reasonPrefix: "CONNECT blocked: header DLP match", egress: evidence,
	})
	if refuseTextDLPScanErrorForContext(r.Context(), w, p.logger, headerCtx, requestID, connectHeaderReceiptErr) {
		return
	}
	if connectHeaderReceiptErr != nil {
		if refuseReceiptCapacity(w, connectHeaderReceiptErr) {
			return
		}
		blockedErr := newCredentialAudienceReceiptBlockedRequest(connectHeaderReceiptErr)
		p.logger.LogBlocked(headerCtx, blockedErr.layer, blockedErr.detail)
		p.metrics.RecordBlocked(host, blockedErr.layer, time.Since(start), agentLabel)
		writeBlockedError(w,
			blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(requestID),
			"blocked: "+blockedErr.reason, http.StatusForbidden)
		return
	}
	if connectHeaderHadFinding && !connectHeaderBlocked && cfg.AdaptiveEnforcement.Enabled {
		// Audit/warn mode: header DLP found something but did not block.
		// Record a zero-point warning. Blocked findings go through
		// recordSessionActivity(allowed=false) which fires SignalBlock.
		// Skip signal recording for adaptive-exempt destinations - auth
		// headers to trusted services are expected and should not feed
		// escalation. Uses exempt_domains (trust), not api_allowlist (reachability).
		if !isAdaptiveExempt(host, cfg.AdaptiveEnforcement.ExemptDomains) {
			recordAdaptiveSignalForScope(connectRec, adaptiveScopeForHost(host), session.SignalWarning, &cfg.AdaptiveEnforcement, &cfg.Airlock, decide.EscalationParams{
				Threshold: cfg.AdaptiveEnforcement.EscalationThreshold,
				Logger:    p.logger,
				Metrics:   p.metrics,
				Session:   connectSessionKey,
				ClientIP:  clientIP,
				RequestID: requestID,
			})
		}
	}
	if connectHeaderBlocked {
		// Record session activity so adaptive enforcement sees header-DLP blocks.
		// For adaptive-exempt destinations, record as allowed with deferClean=true
		// so session profiling tracks the domain but neither escalation signals nor
		// clean-decay fire. Blocked exempt traffic is score-neutral.
		if isAdaptiveExempt(host, cfg.AdaptiveEnforcement.ExemptDomains) {
			p.recordSessionActivityWithUserAgent(sessionActivityOptions{
				ClientIP:   clientIP,
				Agent:      agent,
				Hostname:   host,
				RequestID:  requestID,
				UserAgent:  r.UserAgent(),
				ActorAuth:  id.Auth,
				Result:     scanner.Result{Allowed: true},
				Config:     cfg,
				Logger:     p.logger,
				DeferClean: true,
			})
		} else {
			p.recordSessionActivityWithUserAgent(sessionActivityOptions{
				ClientIP:   clientIP,
				Agent:      agent,
				Hostname:   host,
				RequestID:  requestID,
				UserAgent:  r.UserAgent(),
				ActorAuth:  id.Auth,
				Result:     scanner.Result{Allowed: false, Scanner: scanner.ScannerDLP, Reason: "CONNECT blocked: header DLP match", Score: 0.9},
				Config:     cfg,
				Logger:     p.logger,
				DeferClean: false,
			})
		}
		p.metrics.RecordTunnelBlocked(agentLabel)
		writeBlockedError(w,
			blockInfoFor(blockreason.DLPMatch, scanner.ScannerDLP).WithRequestID(requestID),
			connectHeaderReason, http.StatusForbidden)
		return
	}
	if refuseClientCanceledScan(r.Context(), w, p.logger, targetCtx, result) {
		return
	}

	// Session profiling: record BEFORE the enforce-mode early return so adaptive
	// signals (SignalBlock) fire even for blocked requests. Pass deferClean=true
	// so a warn-only header or CEE finding on the same CONNECT request does not
	// get offset by a clean decay from the URL stage.
	urlBlocked := urlResultBlocks(cfg, sc, syntheticURL, result)
	sr := p.recordSessionActivityWithUserAgent(sessionActivityOptions{
		ClientIP:    clientIP,
		Agent:       agent,
		Hostname:    host,
		RequestID:   requestID,
		UserAgent:   r.UserAgent(),
		ActorAuth:   id.Auth,
		Result:      result,
		ObserveOnly: !result.Allowed && !urlBlocked,
		Config:      cfg,
		Logger:      p.logger,
		DeferClean:  true,
	})
	// hasFinding excludes IsAdaptiveNeutral (protective enforcement + infrastructure
	// errors) so resolver wobble doesn't taint downstream "finding" behavior like
	// clean-decay suppression or CEE signal recording. Fail-closed enforcement
	// still fires below via !result.Allowed.
	hasFinding := (!result.Allowed && (!result.IsAdaptiveNeutral() || result.IsEntropyOnly())) || connectHeaderHadFinding
	var connectGate ContractGateOutput

	if !result.Allowed {
		status := http.StatusForbidden
		if result.Scanner == scanner.ScannerRateLimit {
			status = http.StatusTooManyRequests
		}
		if urlBlocked {
			p.logger.LogBlockedDetail(targetCtx, result.Scanner, result.Reason, auditDetailFromResult(result))
			emitConnectReceipt(receipt.EmitOpts{
				ActionID:  actionID,
				Verdict:   config.ActionBlock,
				Layer:     result.Scanner,
				Pattern:   result.Reason,
				Transport: "connect",
				Method:    http.MethodConnect,
				Target:    connectReceiptTarget,
				RequestID: requestID,
				Agent:     agent,
			})
			p.metrics.RecordTunnelBlocked(agentLabel)
			if cfg.ExplainBlocksEnabled() && result.Hint != "" {
				w.Header().Set("X-Pipelock-Hint", result.Hint)
			}
			writeBlockedError(w, blockInfoForResult(result).WithRequestID(requestID),
				"CONNECT blocked: "+result.Reason, status)
			return
		}
		// Audit mode: base action is "warn". Adaptive escalation may upgrade to block.
		baseAction := config.ActionWarn
		effectiveAction := baseAction
		if !result.IsEntropyOnly() {
			effectiveAction = decide.UpgradeAction(baseAction, sr.Level, &cfg.AdaptiveEnforcement)
		}
		if effectiveAction == config.ActionBlock {
			sessionKey := sessionKeyFor(cfg, agent, clientIP, id.Auth)
			recordAdaptiveUpgrade(p.logger, p.metrics, adaptiveUpgrade{SessionKey: sessionKey, Level: session.EscalationLabel(sr.Level), FromAction: baseAction, ToAction: effectiveAction, Scanner: result.Scanner, ClientIP: clientIP, RequestID: requestID})
			p.logger.LogBlockedDetail(targetCtx, result.Scanner, result.Reason+" (escalated)", auditDetailFromResult(result))
			emitConnectSessionDenyReceipt()
			p.metrics.RecordTunnelBlocked(agentLabel)
			writeBlockedError(w, blockInfoForResult(result).WithRequestID(requestID),
				adaptiveBlockDetail(adaptiveAudit{p.logger, clientIP, requestID}, connectRec, cfg, adaptiveScopeForHost(host), result.Scanner), status)
			return
		}
		p.logger.LogAnomaly(targetCtx, result.Scanner,
			result.Reason, result.Score)
	}

	if sr.Blocked {
		if sr.capacityDenied {
			denyConnectCapacity()
			return
		}
		info, status := sr.blockResponse()
		writeBlockedError(w,
			info.WithRequestID(requestID), sr.Detail, status)
		return
	}

	// block_all enforcement: deny ALL traffic (including clean) when the
	// session is at an escalation level with block_all=true.
	if sr.Level > 0 && decide.UpgradeAction("", sr.Level, &cfg.AdaptiveEnforcement) == config.ActionBlock {
		sessionKey := sessionKeyFor(cfg, agent, clientIP, id.Auth)
		recordAdaptiveUpgrade(p.logger, p.metrics, adaptiveUpgrade{SessionKey: sessionKey, Level: session.EscalationLabel(sr.Level), FromAction: "", ToAction: config.ActionBlock, Scanner: adaptiveSessionDeny, ClientIP: clientIP, RequestID: requestID})
		emitConnectSessionDenyReceipt()
		p.metrics.RecordTunnelBlocked(agentLabel)
		writeBlockedError(w,
			blockInfoFor(blockreason.EscalationLevel, adaptiveSessionDeny).WithRequestID(requestID),
			adaptiveBlockDetail(adaptiveAudit{p.logger, clientIP, requestID}, connectRec, cfg, adaptiveScopeForHost(host), adaptiveSessionDeny),
			http.StatusForbidden)
		return
	}

	// Budget admission check: enforce request count and domain limits.
	if err := resolved.Budget.CheckAdmission(strings.ToLower(host)); err != nil {
		reason := err.Error()
		p.logger.LogBlocked(targetCtx, "budget", reason)
		p.metrics.RecordTunnelBlocked(agentLabel)
		writeBlockedError(w,
			blockInfoFor(blockreason.DataBudget, scanner.ScannerDataBudget).WithRequestID(requestID),
			"CONNECT blocked: "+reason, http.StatusTooManyRequests)
		return
	}

	// CEE for opaque CONNECT tunnels. Fragment buffering is not useful
	// without body data. Hostname entropy tracking is DISABLED for CONNECT
	// because the hostname is the destination, not exfiltration data.
	// Repeated polling to the same host (e.g. Telegram bot getUpdates)
	// was exhausting the entropy budget and triggering adaptive escalation
	// to block_all, permanently locking out legitimate agents.
	// DLP, SSRF, and per-request entropy checks still run on the hostname.
	ceeEntropy := p.currentCEEEntropy(newCEEIdentity(cfg, agent, clientIP, id.Auth))
	if p.connectCEEReady != nil {
		p.connectCEEReady()
	}
	if ceeEntropy.Active && ceeEntropy.Sessions != nil && ceeEntropy.Recorder == nil {
		denyConnectCapacity()
		return
	}
	postCEERec, postCEEAdaptive := connectPostCEEAdaptiveState(ceeEntropy, connectRec, cfg.AdaptiveEnforcement)
	if ceeEntropy.Active {
		sessionKey := ceeSessionKey(cfg, agent, clientIP, id.Auth)
		if ceeEntropy.Exceeded {
			// Skip: CONNECT hostname is NOT recorded to entropy budget.
			// Only query values, request bodies, and MCP args contribute.
			hasFinding = true
			p.metrics.RecordCrossRequestEntropyExceeded()
			detail := fmt.Sprintf("entropy budget exceeded: %.0f/%.0f bits", ceeEntropy.Usage, ceeEntropy.Budget)
			if sm := ceeEntropy.Sessions; sm != nil && ceeEntropy.AdaptiveConfig.Enabled {
				recorded := ceeRecordSignals(ceeResult{EntropyHit: true}, sm, sessionKey,
					ceeEntropy.AdaptiveConfig.EscalationThreshold, p.logger, p.metrics, clientIP, requestID)
				if recorded == nil {
					denyConnectCapacity()
					return
				}
				postCEERec = recorded
			}
			ceeAction := ceeEntropy.Config.EntropyBudget.Action
			if ceeAction == config.ActionBlock {
				p.logger.LogBlocked(targetCtx, "cross_request_entropy", detail)
				p.metrics.RecordTunnelBlocked(agentLabel)
				writeBlockedError(w,
					blockInfoFor(blockreason.CrossRequestDeny, "cross_request_entropy").WithRequestID(requestID),
					"CONNECT blocked: cross-request entropy budget exceeded", http.StatusForbidden)
				return
			}
			p.logger.LogAnomaly(targetCtx, "cross_request_entropy", detail, 0)
		}
	}

	// Re-check block_all after CONNECT CEE may have escalated the session. The
	// CEE step above can select a folded identity distinct from the admitted
	// request. Read that live recorder while retaining destination scoping;
	// warning-only CEE findings cannot raise its level.
	if postCEEAdaptive.Enabled {
		if postCEERec != nil {
			_, level := adaptiveBlockState(postCEERec, adaptiveScopeForHost(host))
			if decide.UpgradeAction("", level, &postCEEAdaptive) == config.ActionBlock {
				recordAdaptiveUpgrade(p.logger, p.metrics, adaptiveUpgrade{SessionKey: connectSessionKey, Level: session.EscalationLabel(level), FromAction: "", ToAction: config.ActionBlock, Scanner: adaptiveSessionDeny, ClientIP: clientIP, RequestID: requestID})
				emitConnectSessionDenyReceipt()
				p.metrics.RecordTunnelBlocked(agentLabel)
				writeBlockedError(w,
					blockInfoFor(blockreason.EscalationLevel, adaptiveSessionDeny).WithRequestID(requestID),
					adaptiveBlockDetail(adaptiveAudit{p.logger, clientIP, requestID}, postCEERec, cfg, adaptiveScopeForHost(host), adaptiveSessionDeny), http.StatusForbidden)
				return
			}
		}
	}

	// request_policy runs before the contract gate so a contract allow can
	// never suppress an operation-policy block.
	connectRPInput := requestPolicyInput{
		Host:        host,
		Method:      http.MethodConnect,
		Config:      cfg,
		Path:        "/",
		ContentType: "",
		Headers:     r.Header,
		BodyRead:    true,
		Transport:   TransportConnect,
		Target:      connectReceiptTarget,
		RequestID:   requestID,
		Agent:       agent,
		AuditCtx:    targetCtx,
		Emit: func(opts receipt.EmitOpts) error {
			return p.emitRequestPolicyReceipt(withReceiptConfig(withReceiptShard(opts, selectedReceiptShard), cfg))
		},
	}
	rp := p.applyRequestPolicy(connectRPInput)
	if rp.Block {
		p.metrics.RecordTunnelBlocked(agentLabel)
		writeBlockedError(w, rp.Info.WithRequestID(requestID), "CONNECT blocked by request policy: "+rp.Reason, http.StatusForbidden)
		return
	}

	killSwitchActive := false
	if p.ks != nil {
		killSwitchActive = p.forwardKillSwitchDecision(r).Active
	}
	gate, gateErr := EvaluateGate(ContractGateInput{
		Loader:           snapshotContractLoader,
		Agent:            agent,
		URL:              contractURL,
		Method:           http.MethodConnect,
		EffectiveAction:  scannerVerdictForGate(hasFinding),
		ScannerVerdict:   scannerVerdictForGate(hasFinding),
		ScannerMatched:   hasFinding,
		KillSwitchActive: killSwitchActive,
		Transport:        TransportConnect,
	})
	if gateErr != nil {
		gate = contractEvaluationFailedGate()
	}
	connectGate = gate
	if gate.Verdict == config.ActionBlock {
		reason := gateBlockReason(gate)
		p.logger.LogBlocked(targetCtx, blockLayerContract, reason)
		emitConnectReceipt(withContractReceipt(gate, receipt.EmitOpts{
			ActionID:  actionID,
			Verdict:   config.ActionBlock,
			Layer:     blockLayerContract,
			Pattern:   reason,
			Transport: TransportConnect,
			Method:    http.MethodConnect,
			Target:    connectReceiptTarget,
			RequestID: requestID,
			Agent:     agent,
		}))
		p.metrics.RecordTunnelBlocked(agentLabel)
		writeGateBlockedError(w, gate, "CONNECT blocked: "+reason, requestID)
		return
	}

	if connectRec != nil && cfg.AdaptiveEnforcement.Enabled && !hasFinding && !rp.Observed {
		recordCleanForAdaptiveScope(connectRec, adaptiveScopeForHost(host), &cfg.AdaptiveEnforcement, false, adaptiveRecoveryContext{})
	}

	// WebSocket redirect hint: if the target host matches the redirect list
	// and WebSocket proxy is enabled, suggest using /ws instead of CONNECT.
	// Checked BEFORE dial to avoid wasting a TCP connection.
	if cfg.WebSocketProxy.Enabled && len(cfg.ForwardProxy.RedirectWebSocketHosts) > 0 {
		if isHostAllowlisted(host, cfg.ForwardProxy.RedirectWebSocketHosts) {
			p.metrics.RecordWSRedirectHint()
			p.logger.LogAnomaly(targetCtx, "",
				fmt.Sprintf("hint: %s supports WebSocket; consider using /ws endpoint for frame-level scanning", host),
				0.2)
		}
	}

	// Check tunnel capacity
	sem := getTunnelSemaphore()
	if !sem.TryAcquire() {
		writeBlockedError(w,
			blockInfoFor(blockreason.RateLimit, "tunnel_capacity").WithRequestID(requestID),
			"too many active tunnels", http.StatusServiceUnavailable)
		return
	}
	defer sem.Release()

	// Early airlock check for opaque CONNECT: reject before dialing/hijacking
	// so the client gets a proper HTTP 403 (not a torn-down connection).
	// TLS-intercepted tunnels handle airlock per inner request instead.
	// Admission reads the same trust-graded session as the adaptive writer.
	// Request-controlled names fold to the source IP, so rotating a name cannot
	// select a fresh airlock lane.
	shouldIntercept := cfg.TLSInterception.Enabled && !isPassthrough(host, cfg.TLSInterception.PassthroughDomains)
	connectAirlockSessions := retainAirlockSessions(nil, connectRec, sr.recorder, postCEERec, p.airlockSessionForIdentity(cfg, agent, clientIP, id.Auth))
	if !shouldIntercept {
		for _, connectSess := range connectAirlockSessions {
			tier := airlockTierForScope(connectSess, adaptiveScopeForHost(host))
			if tier == config.AirlockTierHard || tier == config.AirlockTierDrain {
				p.logger.LogAirlockDeny(connectSess.key, tier, TransportConnect, http.MethodConnect, clientIP, requestID)
				p.metrics.RecordAirlockDenial(tier, TransportConnect, http.MethodConnect)
				p.metrics.RecordTunnelBlocked(agentLabel)
				writeBlockedError(w,
					blockInfoFor(blockreason.AirlockActive, "").WithRequestID(requestID),
					"airlock: CONNECT blocked during quarantine; "+airlockBlockDetail(adaptiveAudit{p.logger, clientIP, requestID}, connectSess, cfg, adaptiveScopeForHost(host), tier), http.StatusForbidden)
				return
			}
		}
	}
	if err := p.authorizeForward(r.Context(), authorityRef, authorityCarrierErr, authority.Request{
		Actor:       agent,
		Action:      string(receipt.ActionRead),
		Destination: target,
	}, targetCtx, TransportConnect); err != nil {
		emitConnectReceipt(receipt.EmitOpts{
			ActionID:  actionID,
			Verdict:   config.ActionBlock,
			Layer:     blockLayerAuthority,
			Pattern:   "authority verification failed",
			Transport: TransportConnect,
			Method:    http.MethodConnect,
			Target:    connectReceiptTarget,
			RequestID: requestID,
			Agent:     agent,
		})
		p.metrics.RecordTunnelBlocked(agentLabel)
		writeBlockedError(w,
			blockInfoFor(blockreason.AuthorityMismatch, blockLayerAuthority).WithRequestID(requestID),
			"CONNECT blocked: authority verification failed", http.StatusForbidden)
		return
	}

	if evidence.refuse(w, requestID) {
		return
	}
	allowReceipt := withReceiptShard(receipt.EmitOpts{
		ActionID:  actionID,
		Verdict:   config.ActionAllow,
		Transport: "connect",
		Method:    http.MethodConnect,
		Target:    connectReceiptTarget,
		RequestID: requestID,
		Agent:     agent,
	}, selectedReceiptShard)
	if connectGate.HasContractContext() {
		allowReceipt = withContractReceipt(connectGate, allowReceipt)
	}
	if p.legacyReceiptsRequired(cfg) {
		if err := p.emitRequiredReceipt(withReceiptConfig(allowReceipt, cfg)); err != nil {
			blockedErr := newReceiptEmissionBlockedRequest(err)
			p.logger.LogBlocked(targetCtx, blockedErr.layer, blockedErr.detail)
			p.metrics.RecordTunnelBlocked(agentLabel)
			writeBlockedError(w,
				blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(requestID),
				"CONNECT blocked: "+blockedErr.reason, http.StatusForbidden)
			return
		}
		blockreason.SetRecordedReceipt(w.Header(), allowReceipt.ActionID)
	}
	if !shouldIntercept {
		// This tunnel can send bytes we cannot record, even when a later
		// enabled reload starts intercepting the same host again.
		p.taintIssuerSessionForStream(cfg, agent, clientIP, id.Auth, &url.URL{Scheme: schemeHTTPS, Host: target})
	}
	outcomeStatus := "unknown"
	outcomeBytes := int64(-1)
	outcomeReason := "incomplete"
	clientHijacked := false
	defer func() {
		aborted := recover()
		var flushErr error
		if p.legacyReceiptsRequired(cfg) && !clientHijacked && aborted == nil {
			flushErr = flushResponseBeforeOutcome(w, r, cfg)
			if flushErr != nil && outcomeReasonClaimsDelivery(outcomeReason, config.ActionAllow) {
				outcomeReason, outcomeBytes = flushFailureReason(outcomeReason), -1
			}
		}
		if clientHijacked && selectedReceiptShard.NativeLease.Stopping() {
			outcomeReason = nativeCapacityStopReason
		}
		if errors.Is(context.Cause(r.Context()), errAgentLicenseRevoked) {
			outcomeReason = "license_revoked"
		}
		if outcomeReason == nativeCapacityStopReason && !p.legacyReceiptsRequired(cfg) {
			_ = p.emitReceipt(nativeStreamCloseReceipt(allowReceipt).NativeTerminal())
		} else {
			httpstream.BeginReceiptTail(r.Context())
			p.emitOutcomeReceipt(cfg, allowReceipt, outcomeStatus, outcomeBytes, outcomeReason)
		}
		if aborted != nil {
			panic(aborted)
		}
		_ = httpstream.Abort(r.Context(), flushErr)
	}()

	// Bound the outbound dial, then let the established tunnel live until it
	// goes idle. Long-poll, SSE, and WebSocket control-plane streams must not
	// be cut by a fixed wall-clock lifetime while bytes are still flowing.
	maxDuration := time.Duration(cfg.ForwardProxy.MaxTunnelSeconds) * time.Second
	dialCtx, dialCancel := context.WithTimeout(r.Context(), maxDuration)
	defer dialCancel()

	tunnelEffect, effectErr := p.admitEffect(r.Context(), cfg, allowReceipt, boundaryTunnelOpen)
	if effectErr != nil {
		writeReceiptEffectRefusal(w, allowReceipt.RequestID)
		return
	}
	defer func() { p.settleEffect(r.Context(), allowReceipt, tunnelEffect) }()
	var targetConn net.Conn
	var err error
	if shouldIntercept {
		// Validate now, but let the intercept transport open and revalidate
		// the upstream only when an inner request actually needs it. Browser
		// preconnects need no speculative upstream TCP connection.
		_, err = p.resolveAndValidateDialTarget(dialCtx, target)
	} else {
		targetConn, err = p.ssrfSafeDialContext(dialCtx, "tcp", target)
		p.confirmObservedEffect(r.Context(), allowReceipt, tunnelEffect, targetConn != nil && err == nil)
	}
	if err != nil {
		var ssrfErr *ssrfDialBlockError
		if errors.As(err, &ssrfErr) {
			p.logger.LogBlocked(targetCtx, scanner.ScannerSSRF, ssrfErr.logDetail())
			p.metrics.RecordTunnelBlocked(agentLabel)
			refusalID := actionID
			if p.v3ReceiptsEnabled() {
				refusalID = receipt.NewActionID()
			}
			if p.emitRecordedReceipt(withReceiptShard(receipt.EmitOpts{
				ActionID:  refusalID,
				Verdict:   config.ActionBlock,
				Layer:     scanner.ScannerSSRF,
				Pattern:   string(ssrfErr.reason),
				Transport: TransportConnect,
				Method:    http.MethodConnect,
				Target:    connectReceiptTarget,
				RequestID: requestID,
				Agent:     agent,
			}, selectedReceiptShard)) {
				blockreason.SetRecordedReceipt(w.Header(), refusalID)
			}
			writeBlockedError(w, ssrfErr.blockInfo().WithRequestID(requestID), "CONNECT blocked: "+ssrfErr.detail, http.StatusForbidden)
			outcomeStatus = strconv.Itoa(http.StatusForbidden)
			outcomeReason = string(ssrfErr.reason)
			return
		}
		p.logger.LogError(targetCtx, err)
		writeHTTPError(w, egressDialErrorMessage(err, "tunnel dial failed"), http.StatusBadGateway)
		outcomeStatus = strconv.Itoa(http.StatusBadGateway)
		outcomeReason = "dial_failed"
		return
	}
	defer func() {
		if targetConn != nil {
			safeClose(targetConn, "targetConn", p.logger)
		}
	}()

	deliveryReceipt := deliveryEffectOptions(allowReceipt)
	deliveryEffect, effectErr := p.admitEffect(r.Context(), cfg, deliveryReceipt, boundaryDownstreamDelivery)
	if effectErr != nil {
		writeReceiptEffectRefusal(w, requestID)
		return
	}
	defer p.settleEffect(r.Context(), deliveryReceipt, deliveryEffect)
	// Hijack the client connection
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		_ = deliveryEffect.Refuse(r.Context())
		p.logger.LogError(targetCtx,
			fmt.Errorf("response writer does not support hijacking"))
		writeHTTPError(w, "hijack not supported", http.StatusInternalServerError)
		outcomeStatus = strconv.Itoa(http.StatusInternalServerError)
		outcomeReason = "hijack_unsupported"
		return
	}

	clientConn, buf, err := hijacker.Hijack()
	if err != nil {
		_ = deliveryEffect.Refuse(r.Context())
		p.logger.LogError(targetCtx, err)
		outcomeStatus = strconv.Itoa(http.StatusInternalServerError)
		outcomeReason = "hijack_failed"
		return
	}
	defer safeClose(clientConn, "clientConn", p.logger)
	clientHijacked = true
	// Hijacked tunnels no longer participate in net/http cancellation. Close
	// both sockets on revocation, including while waiting for a TLS ClientHello.
	// Interception has no upstream socket until an inner request needs one.
	revocationTarget := targetConn
	stopLicenseClose := context.AfterFunc(r.Context(), func() {
		if errors.Is(context.Cause(r.Context()), errAgentLicenseRevoked) {
			_ = clientConn.Close()
			if revocationTarget != nil {
				_ = revocationTarget.Close()
			}
		}
	})
	defer stopLicenseClose()

	tunnelCtx := r.Context()
	stopKillWatch := func() {}
	if p.ks != nil && (p.childForwardIdentity != nil || p.egressProxy.addr != "") {
		watchedCtx, cancelTunnel := context.WithCancelCause(tunnelCtx)
		tunnelCtx = watchedCtx
		defer cancelTunnel(nil)
		stopKillWatch = watchEgressKillSwitch(tunnelCtx, p.ks, clientIP, !shouldIntercept || p.childForwardIdentity != nil, func() {
			cancelTunnel(errConnectKillSwitch)
			_ = clientConn.Close()
			if revocationTarget != nil {
				_ = revocationTarget.Close()
			}
		})
		defer stopKillWatch()
	}

	// Send 200 Connection Established. A hijacked connection bypasses net/http's
	// normal header serialization, so carry the already-validated recorded
	// receipt explicitly when required-receipt admission completed.
	blockreason.SetRecordedReceipt(w.Header(), p.v3AdmissionReceiptID(tunnelEffect, allowReceipt.ActionID))
	var handshakeErr error
	if recordedReceipt := w.Header().Get(blockreason.HeaderRecordedReceipt); recordedReceipt != "" {
		_, handshakeErr = fmt.Fprintf(clientConn, "HTTP/1.1 200 Connection Established\r\n%s: %s\r\n\r\n", blockreason.HeaderRecordedReceipt, recordedReceipt)
	} else {
		_, handshakeErr = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")
	}

	// An intercepted tunnel opens no upstream connection here; each inner
	// request records its own release, so the tunnel decision closes as
	// unreleased. A passthrough decision settles when client bytes are first
	// written upstream; a tunnel that ends without sending any closes it as
	// unreleased. Its pre-release record is the intent admitted above.
	if shouldIntercept {
		evidence.settleUnreleasedTunnel()
	} else if !evidence.awaitsRelease() {
		evidence.closeIdleTunnel()
	}
	if p.receiptEffects.enabled && handshakeErr != nil {
		p.logger.LogError(targetCtx, handshakeErr)
		return
	}
	p.confirmObservedEffect(r.Context(), deliveryReceipt, deliveryEffect, handshakeErr == nil)
	if shouldIntercept {
		p.confirmObservedEffect(r.Context(), allowReceipt, tunnelEffect, handshakeErr == nil)
	}
	if handshakeErr != nil && errors.Is(context.Cause(tunnelCtx), errConnectKillSwitch) {
		// The watcher closed the client before the 200 reached it, so the
		// status stays unknown; only the kill-switch reason is established.
		outcomeBytes = 0
		outcomeReason = killSwitchActiveReason
		return
	}

	// SNI verification: read ClientHello via Peek, check SNI matches CONNECT
	// target. Peek() leaves bytes in the buffer for the relay to forward.
	// verifySNI may return a resized reader if the TLS record exceeds the
	// default 4KB bufio buffer (common with large extension sets).
	clientReader := buf.Reader
	sniBaseReader := clientReader
	if cfg.ForwardProxy.SNIVerificationEnabled() {
		resized, sniHost, category, sniErr := verifySNI(clientReader, clientConn, host, sniReadTimeoutDefault)
		clientReader = resized
		if errors.Is(context.Cause(tunnelCtx), errConnectKillSwitch) {
			outcomeStatus = strconv.Itoa(http.StatusOK)
			outcomeBytes = 0
			outcomeReason = killSwitchActiveReason
			return
		}
		if sniErr == nil && cfg.ForwardProxy.SNIRequireTLSEnabled() &&
			(category == sniCategoryNotTLS || category == sniCategoryNoExtension) {
			// sni_require_tls: refuse to splice an opaque, unscanned tunnel. A
			// non-TLS payload or a ClientHello with no SNI extension would bypass
			// DLP entirely, giving the agent a one-tunnel exfiltration channel.
			// Fail closed: audit and tear down both connections.
			sniErr = fmt.Errorf(
				"sni_require_tls: opaque CONNECT tunnel refused (category=%q); TLS with SNI required", category)
		}
		p.metrics.RecordSNI(category, agentLabel)
		if sniErr != nil {
			p.logger.WithCorrelation(correlation).LogSNIMismatch(host, sniHost, clientIP, requestID, agent, category)
			p.metrics.RecordTunnelBlocked(agentLabel)
			outcomeStatus = strconv.Itoa(http.StatusOK)
			outcomeBytes = 0
			outcomeReason = "sni_" + category
			return // close both connections via deferred Close()
		}
	}

	// Airlock cancel hooks (intercepted and raw tunnels below) attach to the
	// same trust-graded session the adaptive writer transitions.
	connectAirlockSessions = retainAirlockSessions(connectAirlockSessions, p.airlockSessionForIdentity(cfg, agent, clientIP, id.Auth))

	// TLS interception: decrypt tunnel and scan body/headers/responses.
	// Branch here after SNI verification but before raw splice. If interception
	// is enabled and the host is not on the passthrough list, interceptTunnel
	// takes over the client connection and handles the full request lifecycle.
	_, port, _ := net.SplitHostPort(target)
	if shouldIntercept {
		certCache := p.certCachePtr.Load()
		if certCache == nil {
			// Fail-closed: TLS interception is enabled but cert cache is missing.
			// Connection is already hijacked, so close both sides (deferred).
			p.logger.LogError(targetCtx, fmt.Errorf("TLS interception enabled but cert cache unavailable"))
			p.metrics.RecordTLSIntercept("failed")
			outcomeStatus = strconv.Itoa(http.StatusOK)
			outcomeBytes = 0
			outcomeReason = "tls_intercept_cert_cache_unavailable"
			return
		}
		p.metrics.RecordTLSIntercept("intercepted")
		p.logger.LogAnomaly(targetCtx, "tls_intercept", "TLS MITM interception active", 0) // 0: informational, not anomalous
		// Wrap clientConn with buffered reader so any bytes peeked during
		// SNI verification (ClientHello) are available to the TLS server.
		interceptConn := wrapBufferedReaders(clientConn, clientReader, sniBaseReader)
		interceptCtx, interceptCancelCause := context.WithCancelCause(tunnelCtx)
		defer interceptCancelCause(nil)
		// An airlock cancellation carries its own cause so a request it
		// interrupts is not recorded as a client disconnect.
		interceptCancel := func() { interceptCancelCause(errAirlockTerminated) }
		// Register airlock cancel for intercepted tunnels so escalation to
		// hard/drain terminates the inner-request http.Server via context.
		for _, connectAirlockSess := range connectAirlockSessions {
			connectAirlockSess.AirlockForScope(adaptiveScopeForHost(host)).RegisterCancel(interceptCancel)
		}
		// Obtain a live session recorder for the tunnel. This provides live
		// escalation level lookups instead of a stale snapshot from sr.Level.
		interceptRec := p.taintRecorder
		if sm := p.sessionMgrPtr.Load(); interceptRec == nil && sm != nil {
			sess := sm.GetOrCreate(responseTaintSessionKey(cfg, agent, clientIP, id.Auth))
			if sess == nil {
				denyInterceptCapacity()
				outcomeStatus = strconv.Itoa(http.StatusOK)
				outcomeBytes = 0
				outcomeReason = sessionCapacityLayer
				_ = clientConn.Close()
				return
			}
			interceptRec = sess
		}
		issuerRuntime, _ := r.Context().Value(ctxKeyIssuerRuntime).(*issuerCookieRuntime)
		interceptErr := interceptTunnel(interceptCtx, interceptConn, &InterceptContext{
			TargetHost:         host,
			TargetPort:         port,
			Config:             cfg,
			Scanner:            sc,
			RateReservation:    connectRateReservation,
			CertCache:          certCache,
			Logger:             p.logger,
			Metrics:            p.metrics,
			ClientIP:           clientIP,
			RequestID:          requestID,
			Agent:              agent,
			Profile:            id.Profile,
			ActorAuth:          id.Auth,
			Correlation:        correlation,
			IssuerRuntime:      issuerRuntime,
			UpstreamRT:         p.tlsTransport,
			SafeDial:           p.ssrfSafeDialContext,
			EntropyTracker:     p.entropyTrackerPtr.Load(),
			FragmentBuffer:     p.fragmentBufferPtr.Load(),
			SessionMgr:         p.sessionMgrPtr.Load(),
			Redaction:          p.currentRedactionRuntimeFor(cfg),
			Proxy:              p,
			EnvelopeEmitter:    envEmitter,
			EnvelopeEmitterSet: true,
			Recorder:           interceptRec,
			KillSwitch:         p.ks,
			strictKillSwitch:   p.childForwardIdentity != nil,
			tunnelAdmission:    selectedReceiptShard,
		})
		switch {
		case errors.Is(context.Cause(tunnelCtx), errConnectKillSwitch):
			outcomeReason = killSwitchActiveReason
		case interceptErr != nil:
			p.logger.LogError(targetCtx, interceptErr)
			outcomeReason = "intercept_error"
		default:
			outcomeReason = "intercept_complete"
		}
		outcomeStatus = strconv.Itoa(http.StatusOK)
		return
	}

	// Register airlock cancel for raw CONNECT tunnels. When the session
	// escalates to hard/drain, closing both ends terminates the relay.
	stopCapacityClose := selectedReceiptShard.NativeLease.OnStop(func() {
		_ = clientConn.Close()
		_ = targetConn.Close()
	})
	defer stopCapacityClose()
	var airlockCancelled atomic.Bool
	for _, connectAirlockSess := range connectAirlockSessions {
		connectAirlockSess.AirlockForScope(adaptiveScopeForHost(host)).RegisterCancel(func() {
			airlockCancelled.Store(true)
			safeClose(clientConn, "airlock.clientConn", p.logger)
			safeClose(targetConn, "airlock.targetConn", p.logger)
		})
	}

	// Attach cancellation before flushing pipelined bytes. Registration closes
	// the connections immediately if quarantine began after the admission check.
	if airlockCancelled.Load() {
		outcomeStatus = strconv.Itoa(http.StatusOK)
		outcomeBytes = 0
		outcomeReason = "airlock"
		return
	}
	if errors.Is(context.Cause(tunnelCtx), errConnectKillSwitch) ||
		((p.egressProxy.addr != "" || p.childForwardIdentity != nil) && p.ks != nil && p.ks.IsActive()) {
		outcomeStatus = strconv.Itoa(http.StatusOK)
		outcomeBytes = 0
		outcomeReason = killSwitchActiveReason
		return
	}
	upstreamConn := evidence.observeTunnelRelease(r.Context(), targetConn)
	if clientReader.Buffered() > 0 {
		buffered := make([]byte, clientReader.Buffered())
		_, _ = clientReader.Read(buffered)
		_, _ = upstreamConn.Write(buffered)
	}
	if errors.Is(context.Cause(tunnelCtx), errConnectKillSwitch) {
		outcomeStatus = strconv.Itoa(http.StatusOK)
		outcomeBytes = 0
		outcomeReason = killSwitchActiveReason
		return
	}
	clientRelayConn := wrapBufferedReaders(clientConn, clientReader, sniBaseReader)

	p.metrics.IncrActiveTunnels()
	p.logger.LogTunnelOpen(targetCtx)

	// Bidirectional relay with idle timeout
	idleTimeout := time.Duration(cfg.ForwardProxy.IdleTimeoutSeconds) * time.Second
	stopKillWatch() // the relay below checks the same switch
	totalBytes, relayErr := bidirectionalCopyWithError(clientRelayConn, upstreamConn, idleTimeout, time.Time{}, p.ks)
	// Both copy directions have finished; nothing sent means nothing released.
	evidence.close()
	outcomeStatus = strconv.Itoa(http.StatusOK)
	outcomeBytes = totalBytes
	outcomeReason = "complete"
	if relayErr != nil {
		outcomeReason = recordStreamError(r.Context(), p.logger, targetCtx, relayErr)
	}

	p.metrics.DecrActiveTunnels()
	duration := time.Since(start)
	p.metrics.RecordTunnel(duration, totalBytes, agentLabel)
	// Count successful tunnels in request totals so /stats reflects CONNECT traffic.
	p.metrics.RecordAllowed(duration, agentLabel)
	if !p.legacyReceiptsRequired(cfg) {
		emitConnectReceipt(allowReceipt)
	}
	p.logger.LogTunnelClose(targetCtx, totalBytes, duration)

	// Record data budget for the target domain
	sc.RecordRequest(strings.ToLower(host), int(totalBytes))

	// Record tunnel bytes for per-agent budget tracking. CONNECT tunnels
	// are streaming: bytes are tracked after close and enforced on the next
	// admission check, not mid-stream (can't un-send tunnel data).
	_ = resolved.Budget.RecordBytes(totalBytes)
}

func connectPostCEEAdaptiveState(snapshot ceeEntropySnapshot, fallback session.Recorder, fallbackCfg config.AdaptiveEnforcement) (session.Recorder, config.AdaptiveEnforcement) {
	if snapshot.Active {
		return snapshot.Recorder, snapshot.AdaptiveConfig
	}
	return fallback, fallbackCfg
}

// handleForwardHTTP handles forward proxy requests with absolute URIs
// (e.g., GET http://example.com/path). Scans the URL, forwards the
// request, and streams the raw response back to the client.
func (p *Proxy) handleForwardHTTP(w http.ResponseWriter, r *http.Request) {
	taintIngress := captureHTTPTaintIngress(r)
	r = p.withReceiptEvidence(r)
	// Registered first so it runs last; see responseExposureHolds.
	exposureHolds := &responseExposureHolds{}
	defer exposureHolds.finish()
	start := time.Now()

	clientIP, requestID := requestMeta(r)

	// Pre-generate a single ActionID for correlation between envelope and receipt.
	actionID := receipt.NewActionID()
	selectedReceiptShard, admissionErr := p.reserveReceiptAdmission()
	if admissionErr != nil {
		refuseReceiptAdmission(w, admissionErr)
		return
	}
	defer selectedReceiptShard.ReleaseNativeAdmission()
	requestCtx, stopNativeRequest := p.nativeRequestContext(r.Context(), w, selectedReceiptShard)
	defer stopNativeRequest()
	warnCtx, finishWarnings := p.receiptWarningContext(requestCtx, selectedReceiptShard)
	defer finishWarnings()
	r = r.WithContext(warnCtx)
	r = r.WithContext(context.WithValue(r.Context(), ctxKeyReceiptShard, selectedReceiptShard))

	// Resolve per-agent config and scanner from a single registry snapshot.
	// This prevents TOCTOU races during hot-reload where knownProfiles()
	// and resolveAgent() could read different registries. The contract
	// loader is captured here too so the request scans, taint-evaluates,
	// and gates under one policy revision; a reload between scan and gate
	// would otherwise let a poisoned policy slip through.
	resolved, id, envEmitter, snapshotContractLoader, r, releaseLicense := p.resolveAgentRuntimeFromRequest(r)
	defer releaseLicense()
	cfg := resolved.Config
	agent := id.Name
	if agent == "" {
		agent = agentAnonymous
	}
	w = p.withAdaptiveRefusal(w, adaptiveRefusalOptions{config: cfg, agent: agent, clientIP: clientIP, auth: id.Auth, host: func() string { return r.URL.Hostname() }, transport: TransportForward})
	// Carry the provenance grade from the moment identity resolves, so every
	// audit context built from r.Context() below reports the real grade.
	r = r.WithContext(context.WithValue(r.Context(), ctxKeyAgentAuth, string(id.Auth)))
	refusalBoundary := boundaryUpstreamSend
	var upstreamAdmitted bool
	emitForwardReceipt := func(opts receipt.EmitOpts) {
		if p.v3ReceiptsEnabled() && opts.Verdict == config.ActionBlock {
			if upstreamAdmitted {
				opts.ActionID = ""
			}
			blockreason.SetRecordedReceipt(w.Header(), p.refuseEffect(r.Context(), cfg, opts, refusalBoundary))
			return
		}
		opts = withReceiptShard(opts, selectedReceiptShard)
		opts = withReceiptConfig(opts, cfg)
		if opts.Layer == nativeStreamCloseLayer {
			opts = opts.NativeTerminal()
		}
		if e := p.receiptEmitterPtr.Load(); e != nil && p.emitReceiptWithEmitter(opts, e) == nil {
			if opts.Verdict == config.ActionBlock {
				blockreason.SetRecordedReceipt(w.Header(), opts.ActionID)
			}
		}
	}
	if err := p.verifyInboundEnvelope(r, cfg); err != nil {
		p.logger.LogError(audit.NewMethodLogContext(r.Method), fmt.Errorf("inbound envelope verify rejected forward: %w", err))
		pattern := inboundEnvelopeFailurePattern(err)
		p.recordDecision(config.ActionBlock, blockLayerMediationEnvelope, pattern, TransportForward, requestID)
		emitForwardReceipt(receipt.EmitOpts{
			ActionID:  actionID,
			Verdict:   config.ActionBlock,
			Layer:     blockLayerMediationEnvelope,
			Pattern:   pattern,
			Transport: TransportForward,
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
	agentLabel := id.Profile // bounded cardinality for Prometheus labels
	sc, releaseScanner, scOK := p.pinResolvedScanner(resolved)
	defer releaseScanner()
	r, _ = attachRequestCorrelation(r, cfg, sc)
	if !scOK {
		p.recordDecision(config.ActionBlock, scannerLabelUnavailable, scannerPatternUnavailable, TransportForward, requestID)
		emitForwardReceipt(receipt.EmitOpts{
			ActionID:  receipt.NewActionID(),
			Verdict:   config.ActionBlock,
			Layer:     scannerLabelUnavailable,
			Pattern:   scannerPatternUnavailable,
			Transport: TransportForward,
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
	var forwardRedactionReport *redact.Report
	var forwardGate ContractGateOutput
	forwardReceiptVerdict := config.ActionAllow
	forwardReceiptLayer := ""
	forwardReceiptPattern := ""
	withForwardRedaction := func(opts receipt.EmitOpts) receipt.EmitOpts {
		opts.RedactionProfile = cfg.Redaction.DefaultProfile
		opts.RedactionReport = forwardRedactionReport
		if forwardGate.HasContractContext() {
			opts = withContractReceipt(forwardGate, opts)
		}
		return opts
	}

	targetURL := r.URL.String()
	emitSessionDenyReceipt := func() {
		emitForwardReceipt(withForwardRedaction(receipt.EmitOpts{
			ActionID:  actionID,
			Verdict:   config.ActionBlock,
			Layer:     adaptiveSessionDeny,
			Pattern:   adaptiveBlockedReason,
			Transport: TransportForward,
			Method:    r.Method,
			Target:    targetURL,
			RequestID: requestID,
			Agent:     agent,
		}))
	}
	actx := newHTTPAuditContext(r.Context(), p.logger, httpAuditEvent{Method: r.Method, TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent})
	denyForwardCapacity := func() {
		p.emitForwardDenial(forwardDenial{
			Kind:        forwardDenialForwardSessionCapacity,
			Context:     actx,
			Writer:      w,
			RequestID:   requestID,
			Agent:       agent,
			MetricAgent: agentLabel,
			Hostname:    r.URL.Hostname(),
			Started:     start,
			ActionID:    actionID,
			Emit:        emitForwardReceipt,
			Method:      r.Method,
			Target:      targetURL,
			Transport:   TransportForward,
		})
	}

	// Scan through all layers (URL pipeline)
	fwdScanCtx := scanner.WithDLPWarnContext(r.Context(), scanner.DLPWarnContext{
		Method: r.Method, URL: targetURL, ClientIP: clientIP,
		RequestID: requestID, Agent: agent, Transport: "forward", PolicyHash: cfg.CanonicalPolicyHash(),
	})
	fwdScanCtx = scanner.WithOAuthAuthorizationMethod(fwdScanCtx, r.Method)
	r = r.WithContext(fwdScanCtx)
	snapshot, _ := r.Context().Value(ctxKeyIssuerRuntime).(*issuerCookieRuntime)
	replay := p.issuerReplayScope(snapshot, cfg, agent, clientIP, id.Auth)
	var replayUsed bool
	evidence := p.newHTTPEgress(r.Context(), cfg, sc, r.URL, egressevidence.TransportForward)
	defer evidence.close()
	urlCheck := p.metrics.BeginEgressCheck()
	result := sc.Scan(replay.scanContext(fwdScanCtx, r.URL, &replayUsed), targetURL)
	urlCheckStatus := egressobserve.URL(result)
	urlCheck.Finish(urlCheckStatus)
	evidence.checkURL(urlCheckStatus)
	if evidence != nil {
		evidence.urlResult(httpTarget, result, urlResultBlocks(cfg, sc, targetURL, result))
	}
	p.metrics.RecordURLDecisions(TransportForward, result.Decisions)
	if replayUsed && result.Allowed {
		shard := selectedReceiptShard
		shard.Transport = TransportForward
		if err := p.recordIssuerQueryAllow(cfg, actx, targetURL, requestID, agent, r.Method, issuerQueryReplay, withReceiptCredentialContext(shard, r.Context())); err != nil {
			if refuseReceiptCapacity(w, err) {
				return
			}
			blockedErr := newIssuerAllowReceiptBlockedRequest(err)
			p.logger.LogBlocked(actx, blockedErr.layer, blockedErr.detail)
			p.metrics.RecordBlocked(r.URL.Hostname(), blockedErr.layer, time.Since(start), agentLabel)
			writeBlockedError(w,
				blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(requestID),
				"blocked: "+blockedErr.reason, http.StatusForbidden)
			return
		}
	}
	if err := p.recordCredentialAudienceAllows(cfg, actx, result.CredentialAudienceAllows, TransportForward, r.Method, targetURL, requestID, agent, withReceiptCredentialContext(selectedReceiptShard, r.Context())); err != nil {
		if refuseReceiptCapacity(w, err) {
			return
		}
		blockedErr := newCredentialAudienceReceiptBlockedRequest(err)
		p.logger.LogBlocked(actx, blockedErr.layer, blockedErr.detail)
		p.metrics.RecordBlocked(r.URL.Hostname(), blockedErr.layer, time.Since(start), agentLabel)
		writeBlockedError(w,
			blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(requestID),
			"blocked: "+blockedErr.reason, http.StatusForbidden)
		return
	}

	// A2A protocol detection: check path and Content-Type before deeper scanning.
	isA2A := cfg.A2AScanning.Enabled && mcp.IsA2ARequest(r.URL.Path, r.Header.Get("Content-Type"))

	// A2A header scanning: scan A2A-Extensions header for blocked URIs.
	if isA2A {
		a2aCheck := mcp.BeginA2AHeaderCheck(p.metrics, r.Header)
		hdrResult := mcp.ScanA2AHeaders(r.Context(), r.Header, sc, &cfg.A2AScanning)
		a2aCheck.Finish(hdrResult.EgressObservation())
		evidence.a2a(httpA2AHeaders, hdrResult, cfg)
		if !hdrResult.Clean {
			action := hdrResult.Action
			if action == "" {
				action = cfg.A2AScanning.Action
			}
			reason := hdrResult.Reason
			if reason == "" {
				reason = "a2a: header finding"
			}
			p.logger.LogAnomaly(actx, "a2a_header", reason, 0)
			if a2aResultBlocks(cfg, action, hdrResult) {
				p.metrics.RecordBlocked(r.URL.Hostname(), "a2a_header", time.Since(start), agentLabel)
				// Taint fields omitted: forwardTaint is computed after A2A header scanning.
				emitForwardReceipt(receipt.EmitOpts{
					ActionID:  actionID,
					Verdict:   config.ActionBlock,
					Layer:     "a2a_header",
					Pattern:   reason,
					Transport: "forward",
					Method:    r.Method,
					Target:    targetURL,
					RequestID: requestID,
					Agent:     agent,
				})
				writeBlockedError(w,
					blockInfoFor(blockreason.DLPMatch, "a2a_header").WithRequestID(requestID),
					"blocked: "+reason, http.StatusForbidden)
				return
			}
		}
	}

	// Return before replay capture and session scoring. A canceled URL
	// admission is not a block, and scoring it would raise the threat
	// score for a request that is never forwarded. A2A header findings
	// above already returned on their own block path.
	if refuseClientCanceledScan(r.Context(), w, p.logger, actx, result) {
		return
	}

	// Capture observer: record forward URL verdict for policy replay.
	{
		findings := urlResultToFindings(result)
		action := config.ActionAllow
		if !result.Allowed {
			action = config.ActionBlock
		}
		p.captureObs.ObserveURLVerdict(r.Context(), &capture.URLVerdictRecord{
			Subsurface:        "forward_url",
			Transport:         "forward",
			SessionID:         captureSessionKey(agent, clientIP),
			SessionIDOriginal: captureSessionKeyOriginal(agent, clientIP),
			RequestID:         requestID,
			ConfigHash:        cfg.CanonicalPolicyHash(),
			Agent:             agent,
			Profile:           id.Profile,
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
	// so later request/response findings on the same round trip do not get
	// offset by an early clean decay from the URL stage.
	urlBlocked := urlResultBlocks(cfg, sc, targetURL, result)
	sr := p.recordSessionActivityWithUserAgent(sessionActivityOptions{
		ClientIP:    clientIP,
		Agent:       agent,
		Hostname:    r.URL.Hostname(),
		RequestID:   requestID,
		UserAgent:   r.UserAgent(),
		ActorAuth:   id.Auth,
		Result:      result,
		ObserveOnly: !result.Allowed && !urlBlocked,
		Config:      cfg,
		Logger:      p.logger,
		DeferClean:  true,
	})

	forwardSessionKey := responseTaintSessionKey(cfg, agent, clientIP, id.Auth)
	forwardRec := p.taintRecorder
	if sm := p.sessionMgrPtr.Load(); forwardRec == nil && sm != nil {
		sess := sm.GetOrCreate(forwardSessionKey)
		if sess == nil {
			denyForwardCapacity()
			return
		}
		forwardRec = sess
	}
	var forwardTask forwardTaskAction
	if id.Auth == envelope.ActorAuthBound && p.taintRecorder == nil {
		forwardTask.subject = "forward:" + agent
		session.BindTaskSubject(forwardRec, forwardTask.subject)
	} else if p.taintRecorder != nil {
		forwardTask.subject = sharedTaskSubject(p.taintRecorder)
	}
	// Settle an empty unknown-length HTTP/2 body before taint classifies it.
	r = settleUnknownLengthBody(r, unknownLengthBodyWait)
	forwardTaint := evaluateHTTPTaskTaint(cfg, forwardRec, r.Method, r.URL, requestHasBody(r), &forwardTask)
	forwardTaintDeferred := shouldBufferBodyForMCPHTTPTaint(cfg, r)
	forwardRequiresReauth := false

	// Airlock action classification for forward proxy. Admission reads the same
	// CEE-safe session the writer raised; that key is carried into redirect
	// context so every hop admits against the same state.
	forwardAirlockSess, _ := forwardRec.(*SessionState)
	denyForwardAirlock := func() bool {
		// Preserve this request's findings and also honor current quarantine
		// if capacity eviction or a manager replacement changed the lookup.
		for _, forwardSess := range [3]*SessionState{sr.recorder, forwardAirlockSess, p.airlockSessionForIdentity(cfg, agent, clientIP, id.Auth)} {
			if forwardSess == nil {
				continue
			}
			tier := airlockTierForScope(forwardSess, adaptiveScopeForHost(r.URL.Hostname()))
			allowed, reason := ClassifyRequestAction(tier, r, TransportForward, false)
			if !allowed {
				p.logger.LogAirlockDeny(forwardSess.key, tier, TransportForward, r.Method, clientIP, requestID)
				p.metrics.RecordAirlockDenial(tier, TransportForward, r.Method)
				writeBlockedError(w,
					blockInfoFor(blockreason.AirlockActive, "").WithRequestID(requestID),
					"airlock: "+reason+"; "+airlockBlockDetail(adaptiveAudit{p.logger, clientIP, requestID}, forwardSess, cfg, adaptiveScopeForHost(r.URL.Hostname()), tier), http.StatusForbidden)
				return true
			}
		}
		return false
	}
	if denyForwardAirlock() {
		return
	}

	hasFinding := !result.Allowed && (!result.IsAdaptiveNeutral() || result.IsEntropyOnly())

	if !result.Allowed {
		status := http.StatusForbidden
		if result.Scanner == scanner.ScannerRateLimit {
			status = http.StatusTooManyRequests
		}
		if urlBlocked {
			p.logger.LogBlockedDetail(actx, result.Scanner, result.Reason, auditDetailFromResult(result))
			emitForwardReceipt(receipt.EmitOpts{
				ActionID:  actionID,
				Verdict:   config.ActionBlock,
				Layer:     result.Scanner,
				Pattern:   result.Reason,
				Transport: "forward",
				Method:    r.Method,
				Target:    targetURL,
				RequestID: requestID,
				Agent:     agent,
			})
			p.metrics.RecordBlocked(r.URL.Hostname(), result.Scanner, time.Since(start), agentLabel)
			if cfg.ExplainBlocksEnabled() && result.Hint != "" {
				w.Header().Set("X-Pipelock-Hint", result.Hint)
			}
			writeBlockedError(w,
				blockInfoForResult(result).WithRequestID(requestID),
				"blocked: "+result.Reason, status)
			return
		}
		// Audit mode: base action is "warn". Adaptive escalation may upgrade to block.
		baseAction := config.ActionWarn
		effectiveAction := baseAction
		if !result.IsEntropyOnly() {
			effectiveAction = decide.UpgradeAction(baseAction, sr.Level, &cfg.AdaptiveEnforcement)
		}
		if effectiveAction == config.ActionBlock {
			sessionKey := sessionKeyFor(cfg, agent, clientIP, id.Auth)
			recordAdaptiveUpgrade(p.logger, p.metrics, adaptiveUpgrade{SessionKey: sessionKey, Level: session.EscalationLabel(sr.Level), FromAction: baseAction, ToAction: effectiveAction, Scanner: result.Scanner, ClientIP: clientIP, RequestID: requestID})
			p.logger.LogBlockedDetail(actx, result.Scanner, result.Reason+" (escalated)", auditDetailFromResult(result))
			p.metrics.RecordBlocked(r.URL.Hostname(), result.Scanner, time.Since(start), agentLabel)
			writeBlockedError(w,
				blockInfoForResult(result).WithRequestID(requestID),
				adaptiveBlockDetail(adaptiveAudit{p.logger, clientIP, requestID}, forwardRec, cfg, adaptiveScopeForHost(r.URL.Hostname()), result.Scanner), status)
			return
		}
		p.logger.LogAnomaly(actx, result.Scanner,
			result.Reason, result.Score)
	}

	if sr.Blocked {
		// A capacity miss here is the same refusal as the one above: its
		// detail is the capacity text and its response is the catalog's.
		// The two cases share one exit so neither can fall into the other's
		// response write.
		if sr.capacityDenied {
			denyForwardCapacity()
		} else {
			info, status := sr.blockResponse()
			writeBlockedError(w,
				info.WithRequestID(requestID), sr.Detail, status)
		}
		return
	}

	// block_all enforcement: deny ALL traffic (including clean) when the
	// session is at an escalation level with block_all=true.
	if sr.Level > 0 && decide.UpgradeAction("", sr.Level, &cfg.AdaptiveEnforcement) == config.ActionBlock {
		sessionKey := sessionKeyFor(cfg, agent, clientIP, id.Auth)
		recordAdaptiveUpgrade(p.logger, p.metrics, adaptiveUpgrade{SessionKey: sessionKey, Level: session.EscalationLabel(sr.Level), FromAction: "", ToAction: config.ActionBlock, Scanner: adaptiveSessionDeny, ClientIP: clientIP, RequestID: requestID})
		emitSessionDenyReceipt()
		p.metrics.RecordBlocked(r.URL.Hostname(), adaptiveSessionDeny, time.Since(start), agentLabel)
		writeBlockedError(w,
			blockInfoFor(blockreason.EscalationLevel, adaptiveSessionDeny).WithRequestID(requestID),
			adaptiveBlockDetail(adaptiveAudit{p.logger, clientIP, requestID}, forwardRec, cfg, adaptiveScopeForHost(r.URL.Hostname()), adaptiveSessionDeny), http.StatusForbidden)
		return
	}

	gitPushObserved := false
	if gitPush := evaluateGitPushAllowlist(cfg.GitProtection, r.Method, r.URL); gitPush.Block {
		block, observed := p.refuseGitPushAllowlist(cfg, p.logger, actx, gitPush, gitPush.Reason)
		if block {
			emitForwardReceipt(receipt.EmitOpts{
				ActionID:  actionID,
				Verdict:   config.ActionBlock,
				Layer:     scanner.AuditGitProtection,
				Pattern:   gitPush.Reason,
				Transport: "forward",
				Method:    r.Method,
				Target:    targetURL,
				RequestID: requestID,
				Agent:     agent,
			})
			p.metrics.RecordBlocked(r.URL.Hostname(), scanner.AuditGitProtection, time.Since(start), agentLabel)
			writeBlockedError(w,
				blockInfoFor(blockreason.RequestPolicyDeny, scanner.AuditGitProtection).WithRequestID(requestID),
				"blocked: "+gitPush.Reason, http.StatusForbidden)
			return
		}
		gitPushObserved = observed
	}

	forwardDeferredBodyOverride := forwardTaint.Result.Decision == session.PolicyAsk &&
		forwardTaint.Result.Reason != session.TaskPermissionRequired &&
		hasCandidateBodyTrustOverride(cfg.Taint.TrustOverrides, forwardTaint.Risk, forwardTaint.ActionRef, forwardTaint.LegacyActionRef)
	if !forwardTaintDeferred && forwardTaint.Result.Reason != session.TaskPermissionRequired && !forwardDeferredBodyOverride &&
		(forwardTaint.Result.Decision == session.PolicyAsk || forwardTaint.Result.Decision == session.PolicyBlock) {
		p.logger.LogTaintDecision(
			actx,
			audit.TaintDecision{
				TaintLevel:  forwardTaint.Risk.Level.String(),
				ActionClass: forwardTaint.ActionClass.String(),
				Sensitivity: forwardTaint.Sensitivity.String(),
				Authority:   forwardTaint.Authority.String(),
				Decision:    forwardTaint.Result.Decision.String(),
				Reason:      forwardTaint.Result.Reason,
				SourceURL:   forwardTaint.Risk.SecurityOriginURL(),
				SourceKind:  forwardTaint.Risk.SecurityOriginKind(),
			},
		)
	}
	if !forwardTaintDeferred {
		switch forwardTaint.Result.Decision {
		case session.PolicyBlock:
			emitForwardReceipt(receipt.EmitOpts{
				ActionID:            actionID,
				Verdict:             config.ActionBlock,
				Layer:               "taint_policy",
				Pattern:             forwardTaint.Result.Reason,
				Transport:           "forward",
				Method:              r.Method,
				Target:              targetURL,
				RequestID:           requestID,
				Agent:               agent,
				SessionTaintLevel:   forwardTaint.Risk.Level.String(),
				SessionContaminated: forwardTaint.Risk.Contaminated,
				RecentTaintSources:  forwardTaint.Risk.Sources,
				SessionTaskID:       forwardTaint.Task.CurrentTaskID,
				SessionTaskLabel:    forwardTaint.Task.CurrentTaskLabel,
				AuthorityKind:       forwardTaint.Authority.String(),
				TaintDecision:       forwardTaint.Result.Decision.String(),
				TaintDecisionReason: forwardTaint.Result.Reason,
				TaskOverrideApplied: forwardTaint.TaskOverrideApplied,
			})
			p.metrics.RecordBlocked(r.URL.Hostname(), "taint_policy", time.Since(start), agentLabel)
			writeBlockedError(w,
				blockInfoFor(blockreason.AuthorityMismatch, "taint_policy").WithRequestID(requestID),
				"blocked: "+forwardTaint.Result.Reason, http.StatusForbidden)
			return
		case session.PolicyAsk:
			if forwardTaint.Result.Reason == session.TaskPermissionRequired || forwardDeferredBodyOverride {
				break // Match or ask once the complete outbound request is available.
			}
			forwardRequiresReauth = true
			approved, blockReason := p.resolveTaintAsk(agent, targetURL, r.Method, forwardTaint.Result.Reason)
			if !approved {
				emitForwardReceipt(receipt.EmitOpts{
					ActionID:            actionID,
					Verdict:             config.ActionBlock,
					Layer:               "taint_policy",
					Pattern:             blockReason,
					Transport:           "forward",
					Method:              r.Method,
					Target:              targetURL,
					RequestID:           requestID,
					Agent:               agent,
					SessionTaintLevel:   forwardTaint.Risk.Level.String(),
					SessionContaminated: forwardTaint.Risk.Contaminated,
					RecentTaintSources:  forwardTaint.Risk.Sources,
					SessionTaskID:       forwardTaint.Task.CurrentTaskID,
					SessionTaskLabel:    forwardTaint.Task.CurrentTaskLabel,
					AuthorityKind:       forwardTaint.Authority.String(),
					TaintDecision:       forwardTaint.Result.Decision.String(),
					TaintDecisionReason: forwardTaint.Result.Reason,
					TaskOverrideApplied: forwardTaint.TaskOverrideApplied,
				})
				p.metrics.RecordBlocked(r.URL.Hostname(), "taint_policy", time.Since(start), agentLabel)
				hint := setTaintUnavailableHintFor(w, blockReason, forwardTaint.ActionClass, p.nonTaskTaintRefusalRemedy())
				writeBlockedError(w,
					blockInfoFor(blockreason.AuthorityMismatch, "taint_policy").WithRequestID(requestID),
					withTaintHint("blocked: "+blockReason, hint), http.StatusForbidden)
				return
			}
			forwardTaint.Authority = session.AuthorityOperatorOverride
		}
	}

	// Budget admission check: enforce request count and domain limits.
	if err := resolved.Budget.CheckAdmission(strings.ToLower(r.URL.Hostname())); err != nil {
		reason := err.Error()
		p.logger.LogBlocked(actx, "budget", reason)
		p.metrics.RecordBlocked(r.URL.Hostname(), "budget", time.Since(start), agentLabel)
		writeBlockedError(w,
			blockInfoFor(blockreason.DataBudget, "budget").WithRequestID(requestID),
			"blocked: "+reason, http.StatusTooManyRequests)
		return
	}

	// Request body DLP scanning: read and scan body before Clone so the
	// cloned request gets the re-wrapped buffered bytes. The scanned
	// bytes are also hoisted out of the scanner block so the envelope
	// signer below can pass them as content-digest input - otherwise
	// the signer would have to re-drain req.Body itself and the caller
	// would lose deterministic bookkeeping about byte counts.
	var forwardBodyBytes []byte
	var forwardInspected []byte
	forwardDecoded := false
	var forwardEntropyWarnRoute *BodyEntropyWarnRouteMatch
	scanA2AForwardBody := func(buf []byte) bool {
		a2aCheck := p.metrics.BeginEgressCheck()
		a2aBodyResult := mcp.ScanA2ARequestBody(r.Context(), buf, sc, &cfg.A2AScanning, a2aContentEntropyOptions(r.URL.Hostname(), cfg))
		a2aCheck.Finish(a2aBodyResult.EgressObservation())
		evidence.a2a(httpA2ABody, a2aBodyResult, cfg)
		if a2aBodyResult.Clean {
			return false
		}
		if !a2aBodyResult.IsInfrastructureError() {
			hasFinding = true
		}
		action := a2aBodyResult.Action
		if action == "" {
			action = cfg.A2AScanning.Action
		}
		reason := a2aBodyResult.Reason
		if reason == "" {
			reason = "a2a: request body finding"
		}
		recordA2AContentEntropyTelemetry(p.logger, p.metrics, agentLabel, actx, action, a2aBodyResult)
		if action == config.ActionAsk || a2aResultBlocks(cfg, action, a2aBodyResult) {
			p.logger.LogBlocked(actx, scannerLabelA2A, reason)
			blockReason := a2aBodyBlockReason(a2aBodyResult)
			emitForwardReceipt(withForwardRedaction(receipt.EmitOpts{
				ActionID:            actionID,
				Verdict:             config.ActionBlock,
				Layer:               scannerLabelA2A,
				Pattern:             reason,
				Transport:           "forward",
				Method:              r.Method,
				Target:              targetURL,
				RequestID:           requestID,
				Agent:               agent,
				SessionTaintLevel:   forwardTaint.Risk.Level.String(),
				SessionContaminated: forwardTaint.Risk.Contaminated,
				RecentTaintSources:  forwardTaint.Risk.Sources,
				SessionTaskID:       forwardTaint.Task.CurrentTaskID,
				SessionTaskLabel:    forwardTaint.Task.CurrentTaskLabel,
				AuthorityKind:       forwardTaint.Authority.String(),
				TaintDecision:       forwardTaint.Result.Decision.String(),
				TaintDecisionReason: forwardTaint.Result.Reason,
				TaskOverrideApplied: forwardTaint.TaskOverrideApplied,
			}))
			p.metrics.RecordBlocked(r.URL.Hostname(), scannerLabelA2A, time.Since(start), agentLabel)
			writeBlockedError(w,
				blockInfoFor(blockReason, scannerLabelA2A).WithRequestID(requestID),
				"blocked: "+reason, http.StatusForbidden)
			return true
		}
		p.logger.LogAnomaly(actx, scannerLabelA2A, reason, 0.8)
		return false
	}
	if !cfg.RequestBodyScanning.Enabled && isA2A && cfg.A2AScanning.Enabled && r.Body != nil && r.Body != http.NoBody {
		wire, inspected, decoded, err := readForwardBodyForProtocolScan(r.Body, strings.Join(r.Header.Values("Content-Encoding"), ","), cfg.RequestBodyScanning.MaxBodyBytes, r.Trailer)
		if err != nil {
			evidence.incomplete()
			reason := "a2a: " + err.Error()
			p.logger.LogBlocked(actx, scannerLabelA2A, reason)
			emitForwardReceipt(withForwardRedaction(receipt.EmitOpts{
				ActionID:            actionID,
				Verdict:             config.ActionBlock,
				Layer:               scannerLabelA2A,
				Pattern:             reason,
				Transport:           "forward",
				Method:              r.Method,
				Target:              targetURL,
				RequestID:           requestID,
				Agent:               agent,
				SessionTaintLevel:   forwardTaint.Risk.Level.String(),
				SessionContaminated: forwardTaint.Risk.Contaminated,
				RecentTaintSources:  forwardTaint.Risk.Sources,
				SessionTaskID:       forwardTaint.Task.CurrentTaskID,
				SessionTaskLabel:    forwardTaint.Task.CurrentTaskLabel,
				AuthorityKind:       forwardTaint.Authority.String(),
				TaintDecision:       forwardTaint.Result.Decision.String(),
				TaintDecisionReason: forwardTaint.Result.Reason,
				TaskOverrideApplied: forwardTaint.TaskOverrideApplied,
			}))
			p.metrics.RecordBlocked(r.URL.Hostname(), scannerLabelA2A, time.Since(start), agentLabel)
			writeBlockedError(w,
				blockInfoFor(blockreason.ParseError, scannerLabelA2A).WithRequestID(requestID),
				"blocked: "+reason, http.StatusForbidden)
			return
		}
		if scanA2AForwardBody(inspected) {
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(wire))
		r.ContentLength = int64(len(wire))
		wireCopy := wire
		r.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(wireCopy)), nil
		}
		forwardBodyBytes = wire
		forwardInspected = inspected
		forwardDecoded = decoded
	}
	// A declared trailer is request content even when the body is empty;
	// scan it so the trailer refusal applies, as on the reverse path.
	if cfg.RequestBodyScanning.Enabled && r.Body != nil && (r.Body != http.NoBody || len(r.Trailer) > 0) {
		bodyReq := BodyScanRequest{
			AuditMode:        !cfg.EnforceEnabled(),
			Body:             r.Body,
			Trailer:          r.Trailer,
			Scheme:           r.URL.Scheme,
			Method:           r.Method,
			ContentType:      r.Header.Get("Content-Type"),
			ContentEncoding:  strings.Join(r.Header.Values("Content-Encoding"), ","),
			MaxBytes:         cfg.RequestBodyScanning.MaxBodyBytes,
			Scanner:          sc,
			AgentID:          agent,
			Host:             r.URL.Hostname(),
			Path:             r.URL.Path,
			EntropyRoutePath: r.URL.EscapedPath(),
			Target:           targetURL,
			Suppress:         cfg.Suppress,
			Action:           cfg.RequestBodyScanning.Action,
			DisablePatterns:  cfg.RequestBodyScanning.DisablePatterns,
			PatternActions:   cfg.RequestBodyScanning.PatternActions,
			AudienceSurface:  "body",
			OnDroppedDLP: func(match scanner.TextDLPMatch, reason string) {
				if p.logger != nil {
					p.logger.LogDLPDropped(actx, match.PatternName, match.Severity, "body", reason)
				}
				p.metrics.RecordDLPDroppedMatch(match.PatternName, "body", reason)
			},
			OnCredentialAudienceAllows: func(allows []scanner.CredentialAudienceAllow) error {
				evidence.audience(httpBodyOriginal, allows)
				return p.recordCredentialAudienceAllows(cfg, actx, allows, TransportForward, r.Method, targetURL, requestID, agent, withReceiptCredentialContext(selectedReceiptShard, r.Context()))
			},
		}
		applyContentEntropyConfig(&bodyReq, cfg)
		applySigV4CredentialRouteConfig(&bodyReq, cfg)
		if isA2A {
			bodyReq.ContentEntropyEnabled = false
		}
		applyBodyScanRedaction(&bodyReq, p.currentRedactionRuntimeFor(cfg))
		bodyCheck := p.metrics.BeginEgressCheck()
		buf, bodyResult := scanRequestBody(requestFieldContext(r.Context(), agent, clientIP, id.Auth), bodyReq)
		bodyCheckStatus := egressBodyResult(bodyResult)
		bodyCheck.Finish(bodyCheckStatus)
		evidence.check(bodyCheckStatus)
		if clientCanceledIncompleteBody(r.Context(), bodyResult) {
			evidence.body(bodyResult, true)
			logRequestCanceled(p.logger, actx, bodyResult.Reason)
			writeClientCanceled(w)
			return
		}
		inspected := inspectedBodyBytes(buf, bodyResult)
		if bodyResult.CredentialAudienceReceiptErr != nil {
			if refuseReceiptCapacity(w, bodyResult.CredentialAudienceReceiptErr) {
				return
			}
			blockedErr := newCredentialAudienceReceiptBlockedRequest(bodyResult.CredentialAudienceReceiptErr)
			p.logger.LogBlocked(actx, blockedErr.layer, blockedErr.detail)
			p.metrics.RecordBlocked(r.URL.Hostname(), blockedErr.layer, time.Since(start), agentLabel)
			writeBlockedError(w,
				blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(requestID),
				"blocked: "+blockedErr.reason, http.StatusForbidden)
			return
		}
		forwardEntropyWarnRoute = bodyResult.EntropyWarnRoute

		// Capture observer: record forward body DLP verdict for policy replay.
		{
			bodyAction := config.ActionAllow
			if !bodyResult.Clean {
				bodyAction = bodyResult.Action
				if bodyAction == "" {
					bodyAction = cfg.RequestBodyScanning.Action
				}
				if shouldHardBlockBodyCriticalDLP(bodyResult, r.URL.Hostname(), cfg) ||
					shouldHardBlockBodyPromptInjection(bodyResult, r.URL.Hostname(), cfg) {
					bodyAction = config.ActionBlock
				}
			}
			p.captureObs.ObserveDLPVerdict(r.Context(), &capture.DLPVerdictRecord{
				Subsurface:               "dlp_body_forward",
				Transport:                "forward",
				SessionID:                captureSessionKey(agent, clientIP),
				SessionIDOriginal:        captureSessionKeyOriginal(agent, clientIP),
				RequestID:                requestID,
				ConfigHash:               cfg.CanonicalPolicyHash(),
				Agent:                    agent,
				Profile:                  id.Profile,
				ActionClass:              captureHTTPActionClass(r.Method),
				Request:                  capture.CaptureRequest{Method: r.Method, URL: targetURL},
				TransformKind:            capture.TransformJoinedFields,
				RedactionRewritesApplied: redactionRewriteCount(bodyResult.RedactionReport),
				RawFindings:              bodyScanToFindings(bodyResult),
				EffectiveAction:          bodyAction,
				Outcome:                  captureOutcome(bodyAction, bodyResult.Clean),
			})
		}
		forwardRedactionReport = bodyResult.RedactionReport
		recordBodyRedactionMetrics(p.metrics, "forward", agentLabel, bodyResult.RedactionReport)

		if !bodyResult.Clean {
			// An authorized entropy warning remains a finding for receipts and
			// does not count as a clean adaptive-recovery event. Its exemption
			// below prevents score signals and action re-promotion only.
			hasFinding = true
			action := bodyResult.Action
			if action == "" {
				action = cfg.RequestBodyScanning.Action
			}

			// Determine scanner label: address_protection / prompt injection / body_dlp.
			scannerLabel := scannerLabelBodyDLP
			if len(bodyResult.AddressFindings) > 0 && len(bodyResult.DLPMatches) == 0 {
				scannerLabel = scannerLabelAddressProtection
			}
			if len(bodyResult.InjectionMatches) > 0 && len(bodyResult.DLPMatches) == 0 && len(bodyResult.AddressFindings) == 0 {
				scannerLabel = scannerLabelBodyPromptInjection
			}
			if bodyResult.EntropyFinding != nil && len(bodyResult.DLPMatches) == 0 && len(bodyResult.InjectionMatches) == 0 && len(bodyResult.AddressFindings) == 0 {
				scannerLabel = scannerLabelBodyEntropy
			}
			if bodyResult.RedactionBlockReason != "" {
				scannerLabel = scannerLabelRedaction
			}

			patternNames := dlpMatchNames(bodyResult.DLPMatches)
			bundleRules := dlpBundleRules(bodyResult.DLPMatches)
			injectionNames := responseMatchNames(bodyResult.InjectionMatches)
			blockCause := blockingBodyFinding(bodyResult, r.URL.Hostname(), cfg)
			reason := bodyResult.Reason
			if reason == "" {
				switch {
				case blockCause == bodyBlockCauseEntropy:
					reason = bodyEntropyReason(bodyResult)
				case blockCause == bodyBlockCauseDLP:
					reason = fmt.Sprintf("request body contains secret: %s", strings.Join(patternNames, ", "))
				case len(injectionNames) > 0:
					reason = fmt.Sprintf("request body contains prompt injection: %s", strings.Join(injectionNames, ", "))
				case len(patternNames) > 0:
					reason = fmt.Sprintf("request body contains secret: %s", strings.Join(patternNames, ", "))
				case bodyResult.EntropyFinding != nil:
					reason = bodyEntropyReason(bodyResult)
				}
			}
			limitDetail, limitOnly := bodyInspectionLimitDetail(bodyResult, blockCause)
			if limitDetail != "" {
				reason = limitDetail
			}
			receiptPattern := reason
			reason = bodyResult.withAudienceExplanation(reason)
			promptInjectionHardBlock := shouldHardBlockBodyPromptInjection(bodyResult, r.URL.Hostname(), cfg)
			bodyAdaptiveExempt := isBodyAdaptiveExempt(scannerLabel, bodyResult, r.URL.Hostname(), cfg)
			// Classify the block by its cause after the exemption decision,
			// which keeps its own label rules.
			if bodyResult.RedactionBlockReason == "" {
				scannerLabel = bodyBlockCauseLabel(blockCause, scannerLabel)
			}
			if failureLayer := bodyFailureLayer(bodyResult, buf); failureLayer != "" {
				scannerLabel = failureLayer
			}
			dlpHardBlock := shouldHardBlockBodyCriticalDLP(bodyResult, r.URL.Hostname(), cfg)
			if promptInjectionHardBlock || dlpHardBlock {
				action = config.ActionBlock
			}

			// Emit telemetry for both finding types independently.
			// A request can trigger both DLP and address findings simultaneously.
			if len(bodyResult.DLPMatches) > 0 {
				recordBodyDLPObservation(p.metrics, action, agentLabel, bodyResult.DLPMatches)
				p.logger.LogBodyDLP(actx, action, len(bodyResult.DLPMatches), patternNames, bundleRules, bodyResult.CredentialAudienceMismatches...)
			}
			if len(bodyResult.AddressFindings) > 0 {
				for _, f := range bodyResult.AddressFindings {
					verdictLabel := "unknown"
					if f.Verdict == addressprotect.VerdictLookalike {
						verdictLabel = "lookalike"
					}
					p.metrics.RecordAddressFinding(f.Chain, verdictLabel)
				}
				addrNames := make([]string, len(bodyResult.AddressFindings))
				for i, f := range bodyResult.AddressFindings {
					addrNames[i] = f.Explanation
				}
				p.logger.LogBodyScan(actx, audit.EventAddressProtection, action, len(bodyResult.AddressFindings), addrNames)
			}
			if len(bodyResult.InjectionMatches) > 0 {
				p.metrics.RecordBodyPromptInjection(action, agentLabel)
				p.logger.LogBodyScan(actx, audit.EventBodyPromptInjection, action, len(bodyResult.InjectionMatches), injectionNames)
			}
			if bodyResult.EntropyFinding != nil {
				p.metrics.RecordBodyEntropy(action, agentLabel)
				p.logger.LogBodyScan(actx, scanner.AuditBodyEntropy, action, 1, []string{bodyEntropyReason(bodyResult)})
			}

			// Fail-closed: if the body cannot be replayed or redaction explicitly
			// failed closed, never forward the partially-consumed request.
			if promptInjectionHardBlock || dlpHardBlock || isFailClosedBodyResult(bodyResult, buf) {
				evidence.body(bodyResult, true)
				p.logger.LogBlocked(actx, scannerLabel, reason)
				emitForwardReceipt(withForwardRedaction(receipt.EmitOpts{
					ActionID:            actionID,
					Verdict:             config.ActionBlock,
					Layer:               scannerLabel,
					Pattern:             receiptPattern,
					Transport:           "forward",
					Method:              r.Method,
					Target:              targetURL,
					RequestID:           requestID,
					Agent:               agent,
					SessionTaintLevel:   forwardTaint.Risk.Level.String(),
					SessionContaminated: forwardTaint.Risk.Contaminated,
					RecentTaintSources:  forwardTaint.Risk.Sources,
					SessionTaskID:       forwardTaint.Task.CurrentTaskID,
					SessionTaskLabel:    forwardTaint.Task.CurrentTaskLabel,
					AuthorityKind:       forwardTaint.Authority.String(),
					TaintDecision:       forwardTaint.Result.Decision.String(),
					TaintDecisionReason: forwardTaint.Result.Reason,
					TaskOverrideApplied: forwardTaint.TaskOverrideApplied,
				}))
				p.metrics.RecordBlocked(r.URL.Hostname(), scannerLabel, time.Since(start), agentLabel)
				setBodyResultHint(w, scannerLabel, reason)
				writeBlockedError(w,
					requestBodyBlockInfo(scannerLabel, limitOnly).WithRequestID(requestID),
					"blocked: "+reason, http.StatusForbidden)
				return
			}

			// Adaptive enforcement: upgrade the body action except for the
			// existing DLP destination exemption and an exact entropy warning
			// route. Address, injection, and fail-closed errors remain eligible.
			originalBodyAction := action
			if !bodyAdaptiveExempt {
				action = decide.UpgradeAction(action, sr.Level, &cfg.AdaptiveEnforcement)
			}
			if action != originalBodyAction {
				setAdaptiveBlockDetail(w, adaptiveAudit{p.logger, clientIP, requestID}, forwardRec, cfg, adaptiveScopeForHost(r.URL.Hostname()), scannerLabel)
				sessionKey := sessionKeyFor(cfg, agent, clientIP, id.Auth)
				recordAdaptiveUpgrade(p.logger, p.metrics, adaptiveUpgrade{SessionKey: sessionKey, Level: session.EscalationLabel(sr.Level), FromAction: originalBodyAction, ToAction: action, Scanner: scannerLabel, ClientIP: clientIP, RequestID: requestID})
			}

			evidence.body(bodyResult, action == config.ActionBlock)
			if action == config.ActionBlock && cfg.EnforceEnabled() {
				emitForwardReceipt(withForwardRedaction(receipt.EmitOpts{
					ActionID:            actionID,
					Verdict:             config.ActionBlock,
					Layer:               scannerLabel,
					Pattern:             receiptPattern,
					Transport:           "forward",
					Method:              r.Method,
					Target:              targetURL,
					RequestID:           requestID,
					Agent:               agent,
					SessionTaintLevel:   forwardTaint.Risk.Level.String(),
					SessionContaminated: forwardTaint.Risk.Contaminated,
					RecentTaintSources:  forwardTaint.Risk.Sources,
					SessionTaskID:       forwardTaint.Task.CurrentTaskID,
					SessionTaskLabel:    forwardTaint.Task.CurrentTaskLabel,
					AuthorityKind:       forwardTaint.Authority.String(),
					TaintDecision:       forwardTaint.Result.Decision.String(),
					TaintDecisionReason: forwardTaint.Result.Reason,
					TaskOverrideApplied: forwardTaint.TaskOverrideApplied,
				}))
				p.metrics.RecordBlocked(r.URL.Hostname(), scannerLabel, time.Since(start), agentLabel)
				setBodyResultHint(w, scannerLabel, reason)
				writeBlockedError(w,
					blockInfo(scannerLabel).WithRequestID(requestID),
					"blocked: "+reason, http.StatusForbidden)
				return
			}
			// Escalation can upgrade to block even in audit mode.
			if action == config.ActionBlock && !cfg.EnforceEnabled() {
				emitForwardReceipt(withForwardRedaction(receipt.EmitOpts{
					ActionID:            actionID,
					Verdict:             config.ActionBlock,
					Layer:               scannerLabel,
					Pattern:             receiptPattern + " (escalated)",
					Transport:           "forward",
					Method:              r.Method,
					Target:              targetURL,
					RequestID:           requestID,
					Agent:               agent,
					SessionTaintLevel:   forwardTaint.Risk.Level.String(),
					SessionContaminated: forwardTaint.Risk.Contaminated,
					RecentTaintSources:  forwardTaint.Risk.Sources,
					SessionTaskID:       forwardTaint.Task.CurrentTaskID,
					SessionTaskLabel:    forwardTaint.Task.CurrentTaskLabel,
					AuthorityKind:       forwardTaint.Authority.String(),
					TaintDecision:       forwardTaint.Result.Decision.String(),
					TaintDecisionReason: forwardTaint.Result.Reason,
					TaskOverrideApplied: forwardTaint.TaskOverrideApplied,
				}))
				p.metrics.RecordBlocked(r.URL.Hostname(), scannerLabel, time.Since(start), agentLabel)
				setBodyResultHint(w, scannerLabel, reason)
				writeBlockedError(w,
					blockInfo(scannerLabel).WithRequestID(requestID),
					"blocked: "+reason+" (escalated)", http.StatusForbidden)
				return
			}
			if action == config.ActionWarn {
				recordIncompleteFileObservation(p.metrics, p.logger, actx, action, agentLabel, bodyResult)
				forwardReceiptVerdict = config.ActionWarn
				forwardReceiptLayer = scannerLabel
				forwardReceiptPattern = receiptPattern
			}
		}

		if bodyResult.Clean {
			evidence.body(bodyResult, false)
		}
		// A2A request body scanning: field-aware classification of JSON leaves.
		// Generic body DLP sees opaque text, but A2A file/url fields need the
		// protocol-aware URL scanner so non-text FilePart URIs cannot bypass
		// SSRF protections on the plain forward-proxy path.
		if isA2A && cfg.A2AScanning.Enabled && buf != nil && scanA2AForwardBody(inspected) {
			return
		}

		// Re-wrap body so the forwarded request gets the buffered bytes.
		// GetBody lets stdlib construct 307/308 redirect preflight requests
		// so body-replay authority checks run before client-owned delivery.
		r.Body = io.NopCloser(bytes.NewReader(buf))
		r.ContentLength = int64(len(buf))
		bufCopy := buf
		r.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(bufCopy)), nil
		}
		forwardBodyBytes = buf
		forwardInspected = inspected
		forwardDecoded = bodyResult.ContentCoding != ""
	}

	// Request header DLP scanning.
	// hadFinding is true even in audit/warn mode so near-miss signals are recorded.
	forwardHeaderBlocked, forwardHeaderHadFinding, forwardHeaderReason, forwardHeaderReceiptErr := p.evalHeaderDLP(context.WithValue(r.Context(), headerDLPMethodKey{}, r.Method), headerDLPParams{
		forwardHeaders: true, egress: evidence,
		headers: r.Header, cfg: cfg, sc: sc, logger: p.logger, actx: actx,
		hostname: r.URL.Hostname(), target: targetURL, metricAgent: agentLabel, start: start,
	})
	if refuseTextDLPScanErrorForContext(r.Context(), w, p.logger, actx, requestID, forwardHeaderReceiptErr) {
		return
	}
	if forwardHeaderReceiptErr != nil {
		if refuseReceiptCapacity(w, forwardHeaderReceiptErr) {
			return
		}
		blockedErr := newCredentialAudienceReceiptBlockedRequest(forwardHeaderReceiptErr)
		p.logger.LogBlocked(actx, blockedErr.layer, blockedErr.detail)
		p.metrics.RecordBlocked(r.URL.Hostname(), blockedErr.layer, time.Since(start), agentLabel)
		writeBlockedError(w,
			blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(requestID),
			"blocked: "+blockedErr.reason, http.StatusForbidden)
		return
	}

	// Capture observer: record forward header DLP verdict for policy replay.
	{
		hdrAction := config.ActionAllow
		if forwardHeaderBlocked {
			hdrAction = config.ActionBlock
		} else if forwardHeaderHadFinding {
			hdrAction = config.ActionWarn
		}
		p.captureObs.ObserveDLPVerdict(r.Context(), &capture.DLPVerdictRecord{
			Subsurface:        "dlp_header_forward",
			Transport:         "forward",
			SessionID:         captureSessionKey(agent, clientIP),
			SessionIDOriginal: captureSessionKeyOriginal(agent, clientIP),
			RequestID:         requestID,
			ConfigHash:        cfg.CanonicalPolicyHash(),
			Agent:             agent,
			Profile:           id.Profile,
			ActionClass:       captureHTTPActionClass(r.Method),
			Request:           capture.CaptureRequest{Method: r.Method, URL: targetURL},
			TransformKind:     capture.TransformHeaderValue,
			EffectiveAction:   hdrAction,
			Outcome:           captureOutcome(hdrAction, !forwardHeaderHadFinding),
		})
	}

	if forwardHeaderHadFinding {
		hasFinding = true
		if !forwardHeaderBlocked {
			forwardReceiptVerdict = config.ActionWarn
			forwardReceiptLayer = "dlp_header"
			forwardReceiptPattern = "request_header_secret"
		}
	}
	if forwardHeaderHadFinding && cfg.AdaptiveEnforcement.Enabled && !isAdaptiveExempt(r.URL.Hostname(), cfg.AdaptiveEnforcement.ExemptDomains) {
		// Record adaptive signal for header DLP findings.
		// Blocked → SignalBlock (high confidence); warn-mode → SignalWarning.
		// Skip for adaptive-exempt destinations - auth headers to trusted
		// services are expected and should not feed escalation.
		headerSignal := session.SignalWarning
		if forwardHeaderBlocked {
			headerSignal = session.SignalBlock
		}
		recordAdaptiveSignalForScope(forwardRec, adaptiveScopeForHost(r.URL.Hostname()), headerSignal, &cfg.AdaptiveEnforcement, &cfg.Airlock, decide.EscalationParams{
			Threshold: cfg.AdaptiveEnforcement.EscalationThreshold,
			Logger:    p.logger,
			Metrics:   p.metrics,
			Session:   forwardSessionKey,
			ClientIP:  clientIP,
			RequestID: requestID,
		})
	}
	if forwardHeaderBlocked {
		emitForwardReceipt(withForwardRedaction(receipt.EmitOpts{
			ActionID:  actionID,
			Verdict:   config.ActionBlock,
			Layer:     "dlp_header",
			Pattern:   "request_header_secret",
			Transport: TransportForward,
			Method:    r.Method,
			Target:    targetURL,
			RequestID: requestID,
			Agent:     agent,
		}))
		writeBlockedError(w,
			blockInfoFor(blockreason.DLPMatch, "header_dlp").WithRequestID(requestID),
			"blocked: "+forwardHeaderReason, http.StatusForbidden)
		return
	}

	// A continuing header finding can activate airlock after initial admission.
	// Reuse the same admission decision before allowing that request to egress.
	if forwardHeaderHadFinding && denyForwardAirlock() {
		return
	}

	// Re-check block_all after header DLP near-miss may have escalated the session.
	if forwardHeaderHadFinding && cfg.AdaptiveEnforcement.Enabled {
		if forwardRec != nil {
			level := forwardRec.EscalationLevel()
			if forwardSess, ok := forwardRec.(*SessionState); ok && forwardSess != nil {
				level = forwardSess.EffectiveEscalationLevel(adaptiveScopeForHost(r.URL.Hostname()))
			}
			if decide.UpgradeAction("", level, &cfg.AdaptiveEnforcement) == config.ActionBlock {
				recordAdaptiveUpgrade(p.logger, p.metrics, adaptiveUpgrade{SessionKey: forwardSessionKey, Level: session.EscalationLabel(level), FromAction: "", ToAction: config.ActionBlock, Scanner: adaptiveSessionDeny, ClientIP: clientIP, RequestID: requestID})
				emitSessionDenyReceipt()
				writeBlockedError(w,
					blockInfoFor(blockreason.EscalationLevel, adaptiveSessionDeny).WithRequestID(requestID),
					adaptiveBlockDetail(adaptiveAudit{p.logger, clientIP, requestID}, forwardRec, cfg, adaptiveScopeForHost(r.URL.Hostname()), adaptiveSessionDeny), http.StatusForbidden)
				return
			}
		}
	}

	// CEE pre-forward admission: check cross-request entropy and fragment
	// reassembly before the outbound request leaves. Forward proxy has
	// URL path, query params, and request body as outbound data.
	ceeSession := ceeSessionKey(cfg, agent, clientIP, id.Auth)
	var ceePartitionKey []byte
	if fb := p.fragmentBufferPtr.Load(); fb != nil {
		ceePartitionKey = fb.PartitionKey()
	}
	var ceePayloads ceeOutboundPayloads
	if forwardDecoded {
		callWithInspectedBody(r, forwardInspected, func() {
			ceePayloads = extractOutboundPayloads(r, ceeJSONBodyPartitioningEnabled(p.cfgPtr.Load()), ceeSession, ceePartitionKey)
		})
		ceePayloads.addValidatedCodingStamp(r.Header, forwardBodyBytes)
	} else {
		ceePayloads = extractOutboundPayloads(r, ceeJSONBodyPartitioningEnabled(p.cfgPtr.Load()), ceeSession, ceePartitionKey)
	}
	ceeAdmission := p.admitCurrentCEE(r.Context(), ceeAdmitRequest{
		ActorAuth: id.Auth, Outbound: ceePayloads.outbound, BodyFragmentPayloads: ceePayloads.bodyFragmentPayloads, BodyFragmentLeaves: ceePayloads.bodyFragmentLeaves,
		PartitionReason: ceePayloads.partitionReason,
		KeyPayload:      queryParamKeys(r.URL), PathPayload: pathSegments(r.URL), TargetURL: targetURL, Agent: agent, ClientIP: clientIP,
		RequestID: requestID, IncludeFragments: true,
	})
	if ceeAdmission.Active {
		ceeRes := ceeAdmission.Result
		evidence.session(ceeAdmission, ceePayloads.partitionReason)
		sessionKey := ceeSessionKey(cfg, agent, clientIP, id.Auth)

		// Capture observer: record forward CEE verdict for policy replay.
		ceeFindings := ceeResultToFindings(ceeRes)
		ceeAction := config.ActionAllow
		if ceeRes.Blocked {
			ceeAction = config.ActionBlock
		} else if ceeRes.EntropyHit || ceeRes.FragmentHit {
			ceeAction = config.ActionWarn
		}
		p.captureObs.ObserveCEEVerdict(r.Context(), &capture.CEERecord{
			Subsurface:        "cee_forward",
			Transport:         "forward",
			SessionID:         captureSessionKey(agent, clientIP),
			SessionIDOriginal: captureSessionKeyOriginal(agent, clientIP),
			RequestID:         requestID,
			ConfigHash:        ceeAdmission.PolicyHash,
			Agent:             agent,
			Profile:           id.Profile,
			ActionClass:       captureHTTPActionClass(r.Method),
			Request:           capture.CaptureRequest{Method: r.Method, URL: targetURL},
			TransformKind:     capture.TransformCEEWindow,
			RawFindings:       ceeFindings,
			EffectiveFindings: ceeFindings,
			EffectiveAction:   ceeAction,
			Outcome:           captureOutcome(ceeAction, !ceeRes.Blocked && !ceeRes.EntropyHit && !ceeRes.FragmentHit),
			InspectionMode:    ceePayloads.inspectionMode(),
			FallbackReason:    ceePayloads.partitionReason,
		})

		if ceeRes.EntropyHit || ceeRes.FragmentHit || ceeRes.Blocked {
			hasFinding = true
		}

		var ceeRec session.Recorder
		var ceeBlockAll bool
		if sm := ceeAdmission.Sessions; sm != nil {
			ceeRec, ceeBlockAll = ceeRecordSignalsAndBlockAll(ceeSignalParams{
				Result: ceeRes, Sessions: sm, SessionKey: sessionKey,
				AdaptiveCfg: &ceeAdmission.AdaptiveConfig, Logger: p.logger, Metrics: p.metrics,
				Scope:    adaptiveScopeForHost(r.URL.Hostname()),
				ClientIP: clientIP, RequestID: requestID,
			})
		}

		if ceeRes.Blocked {
			p.metrics.RecordBlocked(r.URL.Hostname(), "cross_request", time.Since(start), agentLabel)
			emitForwardReceipt(withForwardRedaction(receipt.EmitOpts{
				ActionID:   actionID,
				Verdict:    config.ActionBlock,
				Layer:      "cross_request",
				Pattern:    ceeReceiptPattern(ceeRes),
				Transport:  TransportForward,
				Method:     r.Method,
				Target:     targetURL,
				RequestID:  requestID,
				Agent:      agent,
				PolicyHash: ceeAdmission.PolicyHash,
			}))
			writeBlockedError(w,
				blockInfoFor(blockreason.CrossRequestDeny, "cross_request").WithRequestID(requestID),
				"blocked: "+ceeRes.Reason, http.StatusForbidden)
			return
		}

		if ceeBlockAll {
			if ceeRec == nil {
				denyForwardCapacity()
				return
			}
			_, level := adaptiveBlockState(ceeRec, adaptiveScopeForHost(r.URL.Hostname()))
			recordAdaptiveUpgrade(p.logger, p.metrics, adaptiveUpgrade{SessionKey: sessionKey, Level: session.EscalationLabel(level), FromAction: "", ToAction: config.ActionBlock, Scanner: adaptiveSessionDeny, ClientIP: clientIP, RequestID: requestID})
			emitSessionDenyReceipt()
			p.metrics.RecordBlocked(r.URL.Hostname(), adaptiveSessionDeny, time.Since(start), agentLabel)
			writeBlockedError(w,
				blockInfoFor(blockreason.EscalationLevel, adaptiveSessionDeny).WithRequestID(requestID),
				adaptiveBlockDetail(adaptiveAudit{p.logger, clientIP, requestID}, ceeRec, cfg, adaptiveScopeForHost(r.URL.Hostname()), adaptiveSessionDeny), http.StatusForbidden)
			return
		}
	}

	// request_policy runs before the contract gate so a contract allow can
	// never suppress an operation-policy block.
	rpInput := requestPolicyInput{
		Host:        r.URL.Hostname(),
		Method:      r.Method,
		Config:      cfg,
		Path:        r.URL.EscapedPath(),
		Query:       r.URL.RawQuery,
		ContentType: r.Header.Get(headerContentType),
		Headers:     r.Header,
		Body:        requestPolicyBodyView(forwardBodyBytes, forwardInspected, forwardDecoded),
		BodyRead:    forwardBodyBytes != nil || r.Body == nil || r.Body == http.NoBody,
		Transport:   TransportForward,
		Target:      targetURL,
		RequestID:   requestID,
		Agent:       agent,
		AuditCtx:    actx,
		Emit: func(opts receipt.EmitOpts) error {
			return p.emitRequestPolicyReceipt(withReceiptConfig(withReceiptShard(opts, selectedReceiptShard), cfg))
		},
	}
	policyObserved := new(atomic.Bool)
	if gitPushObserved {
		policyObserved.Store(true)
	}
	if rp := p.prepareRequestPolicyBody(r, &rpInput); rp.Block {
		p.metrics.RecordBlocked(r.URL.Hostname(), blockLayerRequestPolicy, time.Since(start), agentLabel)
		writeBlockedError(w, rp.Info.WithRequestID(requestID), "blocked by request policy: "+rp.Reason, http.StatusForbidden)
		return
	}
	if rp := p.applyRequestPolicy(rpInput); rp.Block {
		p.metrics.RecordBlocked(r.URL.Hostname(), blockLayerRequestPolicy, time.Since(start), agentLabel)
		writeBlockedError(w, rp.Info.WithRequestID(requestID), "blocked by request policy: "+rp.Reason, http.StatusForbidden)
		return
	} else if rp.Observed {
		policyObserved.Store(true)
	}

	killSwitchActive := false
	if p.ks != nil {
		killSwitchActive = p.forwardKillSwitchDecision(r).Active
	}
	gate, gateErr := EvaluateGate(ContractGateInput{
		Loader:           snapshotContractLoader,
		Agent:            agent,
		URL:              targetURL,
		Method:           r.Method,
		EffectiveAction:  scannerVerdictForGate(hasFinding),
		ScannerVerdict:   scannerVerdictForGate(hasFinding),
		ScannerMatched:   hasFinding,
		KillSwitchActive: killSwitchActive,
		Transport:        TransportForward,
	})
	if gateErr != nil {
		p.logger.LogBlocked(actx, blockLayerContract, gateErr.Error())
		// Emit a block receipt so the contract eval failure shows up
		// in the evidence chain. Without this, a fail-closed contract
		// runtime error is the one terminal deny in this handler that
		// disappears from the audit trail.
		emitForwardReceipt(withForwardRedaction(forwardBlockReceiptOpts(ForwardBlockReceiptInput{
			ActionID:  actionID,
			RequestID: requestID,
			Agent:     agent,
			Method:    r.Method,
			Target:    targetURL,
			Layer:     blockLayerContract,
			Pattern:   "contract evaluation failed",
			Taint:     forwardTaint,
		})))
		p.metrics.RecordBlocked(r.URL.Hostname(), blockLayerContract, time.Since(start), agentLabel)
		writeBlockedError(w,
			blockInfoFor(blockreason.ParseError, blockLayerContract).WithRequestID(requestID),
			"blocked: contract evaluation failed", http.StatusForbidden)
		return
	}
	forwardGate = gate
	if gate.Verdict == config.ActionBlock {
		reason := gate.Reason
		if reason == "" {
			reason = gate.WinningSource
		}
		p.logger.LogBlocked(actx, blockLayerContract, reason)
		emitForwardReceipt(withForwardRedaction(forwardBlockReceiptOpts(ForwardBlockReceiptInput{
			ActionID:  actionID,
			RequestID: requestID,
			Agent:     agent,
			Method:    r.Method,
			Target:    targetURL,
			Layer:     blockLayerContract,
			Pattern:   reason,
			Taint:     forwardTaint,
		})))
		p.metrics.RecordBlocked(r.URL.Hostname(), blockLayerContract, time.Since(start), agentLabel)
		writeGateBlockedError(w, gate, "blocked: "+reason, requestID)
		return
	}
	if err := p.authorizeForward(r.Context(), authorityRef, authorityCarrierErr, authority.Request{
		Actor:       agent,
		Action:      string(receipt.ClassifyHTTP(r.Method)),
		Destination: targetURL,
	}, actx, TransportForward); err != nil {
		emitForwardReceipt(withForwardRedaction(forwardBlockReceiptOpts(ForwardBlockReceiptInput{
			ActionID:  actionID,
			RequestID: requestID,
			Agent:     agent,
			Method:    r.Method,
			Target:    targetURL,
			Layer:     blockLayerAuthority,
			Pattern:   "authority verification failed",
			Taint:     forwardTaint,
		})))
		p.metrics.RecordBlocked(r.URL.Hostname(), blockLayerAuthority, time.Since(start), agentLabel)
		writeBlockedError(w,
			blockInfoFor(blockreason.AuthorityMismatch, blockLayerAuthority).WithRequestID(requestID),
			"blocked: authority verification failed", http.StatusForbidden)
		return
	}

	// Clone request with context keys so CheckRedirect uses the per-agent
	// config/scanner for redirect enforcement, not the global default.
	ctx := context.WithValue(r.Context(), ctxKeyClientIP, clientIP)
	ctx = context.WithValue(ctx, ctxKeyRequestID, requestID)
	ctx = context.WithValue(ctx, ctxKeyAgent, agent)
	ctx = context.WithValue(ctx, ctxKeyAgentConfig, cfg)
	ctx = context.WithValue(ctx, ctxKeyAgentScanner, sc)
	ctx = context.WithValue(ctx, ctxKeyAgentContractLoader, snapshotContractLoader)
	ctx = context.WithValue(ctx, ctxKeyRedirectTransport, TransportForward)
	if replay.runtime != nil {
		ctx = context.WithValue(ctx, issuerQueryReplayScopeKey{}, replay)
	}
	redirectExempt := new(atomic.Bool)
	ctx = context.WithValue(ctx, ctxKeyRedirectNoCleanCredit, redirectExempt)
	ctx = context.WithValue(ctx, ctxKeyRequestPolicyObserved, policyObserved)
	ctx = context.WithValue(ctx, ctxKeyReceiptShard, selectedReceiptShard)
	ctx = context.WithValue(ctx, ctxKeyRedirectSessionRecorder, forwardRec)
	if forwardAirlockSess != nil {
		ctx = context.WithValue(ctx, ctxKeyRedirectAirlockSession, forwardAirlockSess.key)
	}
	if forwardEntropyWarnRoute != nil {
		ctx = context.WithValue(ctx, ctxKeyEntropyWarnRoute, forwardEntropyWarnRoute)
	}
	ctx = withAllowedSSRFDialScanSnapshot(ctx, sc, r.URL.Hostname(), effectiveURLPort(r.URL), result)
	// Record the request before forwarding so a value it carries cannot later
	// mint as a server-issued ID. Deferred taint admission records at release.
	if !forwardDeferredBodyOverride && !forwardTaintDeferred {
		p.recordIssuerForwardSent(cfg, agent, clientIP, id.Auth, r, forwardBodyBytes)
	}
	outReq := r.Clone(ctx)
	outReq.RequestURI = "" // required for http.Client
	// The URL authority is the value policy admitted. Never propagate a
	// client-controlled Host override to the upstream request.
	outReq.Host = outReq.URL.Host
	outReq = outReq.WithContext(context.WithValue(outReq.Context(), ctxKeyEnvelopeEmitter, envelopeEmitterSnapshot{emitter: envEmitter}))
	// Strip the internal identity header AND the ?agent= query param before
	// the request leaves pipelock. Either vector could otherwise bleed an
	// attacker-supplied identity hint to the destination service.
	if unsupportedInspectionRange(outReq) {
		p.logger.LogBlocked(actx, "browser_cache", unsupportedRangeMessage)
		p.metrics.RecordBlocked(r.URL.Hostname(), "browser_cache", time.Since(start), agentLabel)
		emitForwardReceipt(withForwardRedaction(forwardBlockReceiptOpts(ForwardBlockReceiptInput{
			ActionID: actionID, RequestID: requestID, Agent: agent, Method: r.Method, Target: targetURL,
			Layer: "browser_cache", Pattern: string(blockreason.ResponseIncomplete), Taint: forwardTaint,
		})))
		writeUnsupportedRange(w, requestID)
		return
	}
	stripInternalIdentity(outReq)
	removeHopByHopHeaders(outReq.Header)
	applyFullResponsePolicy(outReq.Header, nil)
	responseencoding.RequestIdentity(outReq.Header)

	// Even with request-body scanning disabled, an exact permission must
	// account for every byte. Reuse the configured request body bound; a
	// failed or oversized read leaves the body unbound and refused, while
	// the bytes still forwarded on an allowed path stay complete and ordered.
	bufferBodyForTaskAction := func() {
		if forwardBodyBytes != nil {
			return
		}
		if body, ok := bufferBoundedRequestBody(outReq, cfg.RequestBodyScanning.MaxBodyBytes); ok {
			forwardBodyBytes = body
		}
	}
	if forwardTaint.Result.Reason == session.TaskPermissionRequired || shouldBufferBodyForMCPHTTPTaint(cfg, outReq) {
		bufferBodyForTaskAction()
	}
	writeTaskDenialResponse := func(reason, detail string) {
		p.logger.LogBlocked(actx, scanner.AuditTaintPolicy, reason)
		p.metrics.RecordBlocked(r.URL.Hostname(), "taint_policy", time.Since(start), agentLabel)
		writeBlockedError(w, blockInfoFor(blockreason.AuthorityMismatch, "taint_policy").WithRequestID(requestID),
			"blocked: "+reason+" ("+detail+")", http.StatusForbidden)
	}
	writeTaskDenial := func(reason, detail string) {
		hint := w.Header().Get("X-Pipelock-Hint")
		if hint == "" {
			hint = setTaintUnavailableHintFor(w, reason, forwardTaint.ActionClass, p.taintRefusalRemedy(forwardTask))
		}
		if hint != "" {
			detail += "; " + hint
		}
		forwardTaint.Result = session.PolicyDecisionResult{Decision: session.PolicyBlock, Reason: reason}
		emitForwardReceipt(withForwardRedaction(forwardBlockReceiptOpts(ForwardBlockReceiptInput{
			ActionID: actionID, RequestID: requestID, Agent: agent, Method: r.Method, Target: targetURL,
			Layer: "taint_policy", Pattern: reason, Taint: forwardTaint,
		})))
		writeTaskDenialResponse(reason, detail)
	}
	forwardTaintBodyCtx := buildHTTPTaintBodyContextWithIngress(cfg, outReq, taintIngress, forwardBodyBytes)
	taskTaint := evaluateHTTPTaskTaintWithBody(cfg, forwardRec, outReq.Method, outReq.URL, requestHasBody(outReq), &forwardTask, forwardTaintBodyCtx)
	if forwardTaint.Result.Reason == session.TaskPermissionRequired && forwardTaint.Task.CurrentTaskID != taskTaint.Task.CurrentTaskID {
		writeTaskDenial(session.TaskApprovalStale, "the task changed before this action could be evaluated")
		return
	}
	if bodyOverrideMayDecide(taskTaint) &&
		(forwardTaintBodyCtx == nil || !forwardTaintBodyCtx.bodyPresent) &&
		hasCandidateBodyTrustOverride(cfg.Taint.TrustOverrides, taskTaint.Risk, taskTaint.ActionRef, taskTaint.LegacyActionRef) {
		bufferRequestBodyForTaint(outReq, &forwardBodyBytes, taintBodyLimit(cfg))
		forwardTaintBodyCtx = buildHTTPTaintBodyContextWithIngress(cfg, outReq, taintIngress, forwardBodyBytes)
		taskTaint = evaluateHTTPTaskTaintWithBody(cfg, forwardRec, outReq.Method, outReq.URL, requestHasBody(outReq), &forwardTask, forwardTaintBodyCtx)
	}
	if taskTaint.Result.Reason == session.TaskPermissionRequired {
		// Exposure recorded after admission can make the live decision the
		// first to require permission; bind on the full body then too.
		bufferBodyForTaskAction()
		forwardTask.action = forwardRequestTaskAction(outReq, forwardBodyBytes)
		forwardTaintBodyCtx = buildHTTPTaintBodyContextWithIngress(cfg, outReq, taintIngress, forwardBodyBytes)
		matchedTask := evaluateHTTPTaskTaintWithBody(cfg, forwardRec, outReq.Method, outReq.URL, requestHasBody(outReq), &forwardTask, forwardTaintBodyCtx)
		if matchedTask.Task.CurrentTaskID != taskTaint.Task.CurrentTaskID {
			writeTaskDenial(session.TaskApprovalStale, "the task changed before this action could be evaluated")
			return
		}
		taskTaint = matchedTask
	}
	if forwardTaintDeferred && taskTaint.Result.Reason != session.TaskPermissionRequired &&
		(taskTaint.Result.Decision == session.PolicyAsk || taskTaint.Result.Decision == session.PolicyBlock) {
		p.logger.LogTaintDecision(actx, taskTaint.auditDecision())
	}
	switch taskTaint.Result.Reason {
	case session.TaskPermissionGranted, session.TaintTrustOverrideAfterHostile:
		forwardTaint = taskTaint
	case session.TaskPermissionRequired:
		forwardTaint = taskTaint
		forwardRequiresReauth = true
		if reason, detail := p.resolveForwardTaskApproval(forwardRec, forwardTask, &forwardTaint, agent); reason != "" {
			writeTaskDenial(reason, detail)
			return
		}
	default:
		// The session can become more exposed while this request is being
		// scanned (a concurrent response or shared MCP recorder). Enforce a
		// stricter pre-send result instead of keeping the earlier decision.
		switch taskTaint.Result.Decision {
		case session.PolicyAllow, session.PolicyWarn:
			if forwardTaintDeferred || forwardDeferredBodyOverride || taskTaint.Result.Reason == "taint_trust_override" ||
				taskTaint.Result.Reason == session.TaintHTTPEffectUnknownReason {
				forwardTaint = taskTaint
			}
		case session.PolicyBlock:
			forwardTaint = taskTaint
			writeTaskDenial(taskTaint.Result.Reason, "session exposure changed before this request was sent")
			return
		case session.PolicyAsk:
			if forwardTaintDeferred || forwardDeferredBodyOverride || forwardTaint.Result.Decision != session.PolicyAsk {
				forwardTaint = taskTaint
				forwardRequiresReauth = true
				if forwardDeferredBodyOverride {
					p.logger.LogTaintDecision(
						actx,
						audit.TaintDecision{
							TaintLevel:  forwardTaint.Risk.Level.String(),
							ActionClass: forwardTaint.ActionClass.String(),
							Sensitivity: forwardTaint.Sensitivity.String(),
							Authority:   forwardTaint.Authority.String(),
							Decision:    forwardTaint.Result.Decision.String(),
							Reason:      forwardTaint.Result.Reason,
							SourceURL:   forwardTaint.Risk.SecurityOriginURL(),
							SourceKind:  forwardTaint.Risk.SecurityOriginKind(),
						},
					)
				}
				if approved, blockReason := p.resolveTaintAsk(agent, targetURL, r.Method, taskTaint.Result.Reason); !approved {
					if forwardDeferredBodyOverride {
						forwardTaint.Result = session.PolicyDecisionResult{Decision: session.PolicyBlock, Reason: blockReason}
						emitForwardReceipt(withForwardRedaction(forwardBlockReceiptOpts(ForwardBlockReceiptInput{
							ActionID: actionID, RequestID: requestID, Agent: agent, Method: r.Method, Target: targetURL,
							Layer: "taint_policy", Pattern: blockReason, Taint: forwardTaint,
						})))
						p.metrics.RecordBlocked(r.URL.Hostname(), "taint_policy", time.Since(start), agentLabel)
						hint := setTaintUnavailableHintFor(w, blockReason, taskTaint.ActionClass, p.nonTaskTaintRefusalRemedy())
						writeBlockedError(w,
							blockInfoFor(blockreason.AuthorityMismatch, "taint_policy").WithRequestID(requestID),
							withTaintHint("blocked: "+blockReason, hint), http.StatusForbidden)
						return
					}
					setTaintUnavailableHintFor(w, blockReason, taskTaint.ActionClass, p.nonTaskTaintRefusalRemedy())
					writeTaskDenial(blockReason, "session exposure changed before this request was sent")
					return
				}
				// Exposure may change again while the operator decides. Only a
				// result no stricter than the approved ask may proceed.
				if after := evaluateHTTPTaskTaintWithBody(cfg, forwardRec, outReq.Method, outReq.URL, requestHasBody(outReq), &forwardTask, forwardTaintBodyCtx); after.Result.Decision == session.PolicyBlock ||
					after.Result.Reason == session.TaskPermissionRequired || after.Task.CurrentTaskID != taskTaint.Task.CurrentTaskID {
					reason := after.Result.Reason
					if after.Result.Decision != session.PolicyBlock {
						reason = session.TaskApprovalStale
					}
					writeTaskDenial(reason, "session exposure changed while approval was pending")
					return
				}
				forwardTaint.Authority = session.AuthorityOperatorOverride
			}
		}
	}

	// Inject mediation envelope (and attach RFC 9421 signature when the
	// envelope emitter has a signer) before forwarding on the allow
	// path. forwardBodyBytes is the buffered request body when body
	// scanning is enabled; when body scanning is disabled but signing
	// is enabled, InjectAndSign drains outReq.Body itself, bounded by
	// mediation_envelope.max_body_bytes, and restores it with a fresh
	// reader + GetBody for redirect replay.
	if envEmitter != nil {
		forwardTask.snapshotPreSendHeader(outReq)
		policyHash := envelope.PolicyHashFromHex(cfg.CanonicalPolicyHash())
		if envErr := envEmitter.InjectAndSign(outReq, forwardBodyBytes, envelope.BuildOpts{
			ActionID:       actionID,
			Action:         string(receipt.ClassifyHTTP(r.Method)),
			Verdict:        config.ActionAllow,
			SideEffect:     string(receipt.SideEffectFromMethod(r.Method)),
			Actor:          agent,
			ActorAuth:      id.Auth,
			SessionTaint:   forwardTaint.Risk.Level.String(),
			TaskID:         forwardTaint.Task.CurrentTaskID,
			AuthorityKind:  forwardTaint.Authority.String(),
			AuthorityRef:   forwardTaint.ActionRef,
			RequiresReauth: forwardRequiresReauth,
			PolicyHash:     policyHash,
		}); envErr != nil {
			blockedErr := newEnvelopeBlockedRequest(envErr)
			p.logger.LogBlocked(actx, blockedErr.layer, blockedErr.detail)
			emitForwardReceipt(withForwardRedaction(receipt.EmitOpts{
				ActionID:            actionID,
				Verdict:             config.ActionBlock,
				Layer:               blockedErr.layer,
				Pattern:             blockedErr.decisivePattern(),
				Transport:           "forward",
				Method:              r.Method,
				Target:              targetURL,
				RequestID:           requestID,
				Agent:               agent,
				SessionTaintLevel:   forwardTaint.Risk.Level.String(),
				SessionContaminated: forwardTaint.Risk.Contaminated,
				RecentTaintSources:  forwardTaint.Risk.Sources,
				SessionTaskID:       forwardTaint.Task.CurrentTaskID,
				SessionTaskLabel:    forwardTaint.Task.CurrentTaskLabel,
				AuthorityKind:       forwardTaint.Authority.String(),
				TaintDecision:       forwardTaint.Result.Decision.String(),
				TaintDecisionReason: forwardTaint.Result.Reason,
				TaskOverrideApplied: forwardTaint.TaskOverrideApplied,
			}))
			p.metrics.RecordBlocked(r.URL.Hostname(), blockedErr.layer, time.Since(start), agentLabel)
			writeBlockedError(w,
				blockInfoFor(blockreason.OutboundEnvelopeFailed, blockedErr.layer).WithRequestID(requestID),
				"blocked: "+blockedErr.reason, http.StatusForbidden)
			return
		}
	}

	const staleTaskDetail = "the task changed or its permission expired before release"
	taskAdmissionCurrent := func() bool {
		switch forwardTaint.Result.Reason {
		case session.TaskPermissionGranted, session.TaskApprovalGranted:
			return forwardTaskAdmissionCurrent(forwardRec, forwardTask, forwardTaint)
		default:
			return true
		}
	}
	if !taskAdmissionCurrent() {
		writeTaskDenial(session.TaskApprovalStale, staleTaskDetail)
		return
	}
	if evidence.refuse(w, requestID) {
		return
	}
	forwardAllowReceipt := withReceiptShard(withForwardRedaction(receipt.EmitOpts{
		ActionID:            actionID,
		Verdict:             forwardReceiptVerdict,
		Layer:               forwardReceiptLayer,
		Pattern:             forwardReceiptPattern,
		Transport:           "forward",
		Method:              r.Method,
		Target:              targetURL,
		RequestID:           requestID,
		Agent:               agent,
		SessionTaintLevel:   forwardTaint.Risk.Level.String(),
		SessionContaminated: forwardTaint.Risk.Contaminated,
		RecentTaintSources:  forwardTaint.Risk.Sources,
		SessionTaskID:       forwardTaint.Task.CurrentTaskID,
		SessionTaskLabel:    forwardTaint.Task.CurrentTaskLabel,
		AuthorityKind:       forwardTaint.Authority.String(),
		TaintDecision:       forwardTaint.Result.Decision.String(),
		TaintDecisionReason: forwardTaint.Result.Reason,
		TaskOverrideApplied: forwardTaint.TaskOverrideApplied,
	}), selectedReceiptShard)
	if forwardGate.HasContractContext() {
		forwardAllowReceipt = withContractReceipt(forwardGate, forwardAllowReceipt)
	}
	if p.legacyReceiptsRequired(cfg) {
		intent := withReceiptConfig(forwardAllowReceipt, cfg)
		intent.ContentScanContext = r.Context()
		if err := p.emitRequiredReceipt(intent); err != nil {
			// A client that went away gets the ordinary cancellation answer.
			// A cancellation Pipelock made itself, such as a revoked license,
			// stays a block below so the caller never sees an empty success.
			if receipt.IsContentScanCanceled(err) && requestClientCanceled(r.Context()) {
				logRequestCanceled(p.logger, actx, "")
				writeClientCanceled(w)
				return
			}
			blockedErr := newReceiptEmissionBlockedRequest(err)
			p.logger.LogBlocked(actx, blockedErr.layer, blockedErr.detail)
			p.metrics.RecordBlocked(r.URL.Hostname(), blockedErr.layer, time.Since(start), agentLabel)
			writeBlockedError(w,
				blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(requestID),
				"blocked: "+blockedErr.reason, http.StatusForbidden)
			return
		}
		blockreason.SetRecordedReceipt(w.Header(), forwardAllowReceipt.ActionID)
	}
	outcomeStatus := "unknown"
	outcomeBytes := int64(-1)
	outcomeReason := "incomplete"
	outcomeReceipt := forwardAllowReceipt
	outcomeReceipt.Verdict = config.ActionAllow
	finishDownloadError := func(err error) string {
		if isNativeCapacityStop(context.Cause(r.Context())) {
			if !p.legacyReceiptsRequired(cfg) {
				emitForwardReceipt(nativeStreamCloseReceipt(forwardAllowReceipt))
			}
			return nativeCapacityStopReason
		}
		return recordStreamError(r.Context(), p.logger, actx, err)
	}
	// A scanned SSE stream records "complete" on success. Its failed final
	// flush keeps the SSE cancellation reason a mid-stream departure records.
	sseDelivered := false
	defer func() {
		aborted := recover()
		var flushErr error
		if p.legacyReceiptsRequired(cfg) && aborted == nil {
			flushErr = flushResponseBeforeOutcome(w, r, cfg)
			if flushErr != nil && outcomeReasonClaimsDelivery(outcomeReason, config.ActionAllow) {
				outcomeReason, outcomeBytes = flushFailureReason(outcomeReason), -1
				if sseDelivered {
					outcomeReason = receiptReasonSSEStreamCancelled
				}
			}
			// The response is flushed, so only receipt work is left.
			httpstream.BeginReceiptTail(r.Context())
		}
		if errors.Is(context.Cause(r.Context()), errAgentLicenseRevoked) {
			outcomeReason = "license_revoked"
		}
		p.emitOutcomeReceiptWithPattern(cfg, outcomeReceipt, receiptOutcomePattern(outcomeStatus, outcomeBytes, outcomeReason))
		if aborted != nil {
			panic(aborted)
		}
		_ = httpstream.Abort(r.Context(), flushErr)
	}()
	emitForwardAllowReceipt := func() {
		if !p.legacyReceiptsRequired(cfg) {
			emitForwardReceipt(forwardAllowReceipt)
		}
	}
	responseBudgetTruncated := false

	upstreamEffect, effectErr := p.admitEffect(r.Context(), cfg, forwardAllowReceipt, boundaryUpstreamSend)
	if effectErr != nil {
		writeReceiptEffectRefusal(w, forwardAllowReceipt.RequestID)
		return
	}
	upstreamAdmitted = upstreamEffect != nil
	defer func() { p.settleEffect(r.Context(), forwardAllowReceipt, upstreamEffect) }()
	// Required receipt scanning and durability, effect admission, and
	// envelope signing that buffers an unread body can outlast task
	// admission. Look again before every send, as the intercept path does.
	{
		admissionCurrent := taskAdmissionCurrent()
		// Read the live decision either way so a refusal records the current
		// task and exposure, not the admission-time state.
		recheckCfg := cfg
		recheckProfile := id.Profile
		if recheckProfile == "" {
			recheckProfile = resolved.Name
		}
		if live := p.liveAgentConfig(recheckProfile); live != nil && live != cfg &&
			(hasHTTPBodyTrustOverrides(cfg) || hasHTTPBodyTrustOverrides(live) || hasMCPHTTPEndpoints(cfg) || hasMCPHTTPEndpoints(live)) {
			// Keep the request's scanned body bound and use the agent's current
			// taint policy so a reload can revoke an override or MCP endpoint
			// before release without substituting the global policy for a named agent.
			recheckCfg = &config.Config{Taint: live.Taint, RequestBodyScanning: cfg.RequestBodyScanning}
			recheckCfg.RequestBodyScanning.MaxBodyBytes = min(taintBodyLimit(cfg), taintBodyLimit(live))
		}
		after, reason := forwardPreSendTaintRecheck(recheckCfg, forwardRec, outReq, forwardBodyBytes, &forwardTask, taintAdmission{
			decision:           forwardTaint,
			reauthorized:       forwardRequiresReauth,
			ingress:            taintIngress,
			ingressHasTrailers: hasRequestTrailers(r),
		})
		detail := "session exposure changed after the request was admitted"
		if !admissionCurrent {
			reason, detail = session.TaskApprovalStale, staleTaskDetail
		}
		if !p.afterHostileOverrideCurrent(after) {
			reason, detail = session.TaskApprovalStale, "the after_hostile override expired or was removed before release"
		}
		if reason != "" {
			blockreason.SetRecordedReceipt(w.Header(), p.refuseAdmittedEffect(r.Context(), forwardAllowReceipt, upstreamEffect))
		}
		if reason != "" && !p.legacyReceiptsRequired(cfg) && !p.receiptEffects.enabled {
			// No intent receipt was recorded, so the refusal is the only
			// receipt for this action; it carries the live state.
			forwardTaint = after
			writeTaskDenial(reason, detail)
			return
		}
		if reason != "" {
			outcomeStatus, outcomeBytes, outcomeReason = strconv.Itoa(http.StatusForbidden), 0, reason
			outcomeReceipt.Verdict = config.ActionBlock
			// Record the live state that caused the refusal, not the
			// admission-time state the allow receipt carried.
			refused := after
			refused.Result = session.PolicyDecisionResult{Decision: session.PolicyBlock, Reason: reason}
			applyTaintEvidence(&outcomeReceipt, refused)
			writeTaskDenialResponse(reason, detail)
			return
		}
		// The send is released. Its terminal evidence carries the live
		// exposure and, when an exact grant matched after late exposure,
		// that grant. A required intent receipt already written stays as is.
		forwardTaint = releaseTaintDecision(forwardTaint, after)
		applyTaintEvidence(&outcomeReceipt, forwardTaint)
		if !p.legacyReceiptsRequired(cfg) {
			applyTaintEvidence(&forwardAllowReceipt, forwardTaint)
		}
	}
	// A reload while the body was read or admission waited can revoke the
	// replay evidence that relieved the URL. Refuse rather than send on it.
	if replayUsed && !replay.current() {
		blockreason.SetRecordedReceipt(w.Header(), p.refuseAdmittedEffect(r.Context(), forwardAllowReceipt, upstreamEffect))
		p.logger.LogBlocked(actx, issuerQueryReplayStaleLayer, "replay evidence revoked before send")
		p.metrics.RecordBlocked(r.URL.Hostname(), issuerQueryReplayStaleLayer, time.Since(start), agentLabel)
		outcomeStatus, outcomeBytes, outcomeReason = strconv.Itoa(http.StatusForbidden), 0, issuerQueryReplayStaleLayer
		outcomeReceipt.Verdict = config.ActionBlock
		writeBlockedError(w,
			blockInfoFor(blockreason.QueryEntropy, issuerQueryReplayStaleLayer).WithRequestID(requestID),
			"blocked: query replay evidence revoked before send", http.StatusForbidden)
		return
	}
	if forwardDeferredBodyOverride || forwardTaintDeferred {
		issuerBody := forwardBodyBytes
		if issuerBody == nil {
			issuerBody = retainedRequestBody(outReq, taintBodyLimit(cfg))
		}
		p.recordIssuerForwardSent(cfg, agent, clientIP, id.Auth, outReq, issuerBody)
	}
	if forwardTaint.Result.Reason == session.TaintTrustOverrideAfterHostile {
		p.logger.LogTaintDecision(actx, forwardTaint.auditDecision())
	}
	resp, err := evidence.do(replay.forwardClient(p.client), outReq)
	p.confirmObservedEffect(r.Context(), forwardAllowReceipt, upstreamEffect, resp != nil)
	if resp != nil {
		refusalBoundary = boundaryDownstreamDelivery
	}
	if err != nil {
		if refuseReceiptCapacity(w, err) {
			outcomeStatus = strconv.Itoa(http.StatusServiceUnavailable)
			outcomeReason = nativeCapacityStopReason
			return
		}
		var ssrfErr *ssrfDialBlockError
		if errors.As(err, &ssrfErr) {
			p.logger.LogBlocked(actx, scanner.ScannerSSRF, ssrfErr.logDetail())
			emitForwardReceipt(withForwardRedaction(receipt.EmitOpts{
				ActionID:            actionID,
				Verdict:             config.ActionBlock,
				Layer:               scanner.ScannerSSRF,
				Pattern:             string(ssrfErr.reason),
				Transport:           "forward",
				Method:              r.Method,
				Target:              targetURL,
				RequestID:           requestID,
				Agent:               agent,
				SessionTaintLevel:   forwardTaint.Risk.Level.String(),
				SessionContaminated: forwardTaint.Risk.Contaminated,
				RecentTaintSources:  forwardTaint.Risk.Sources,
				SessionTaskID:       forwardTaint.Task.CurrentTaskID,
				SessionTaskLabel:    forwardTaint.Task.CurrentTaskLabel,
				AuthorityKind:       forwardTaint.Authority.String(),
				TaintDecision:       forwardTaint.Result.Decision.String(),
				TaintDecisionReason: forwardTaint.Result.Reason,
				TaskOverrideApplied: forwardTaint.TaskOverrideApplied,
			}))
			p.metrics.RecordBlocked(r.URL.Hostname(), scanner.ScannerSSRF, time.Since(start), agentLabel)
			writeBlockedError(w, ssrfErr.blockInfo().WithRequestID(requestID), "blocked: "+ssrfErr.detail, http.StatusForbidden)
			outcomeStatus = strconv.Itoa(http.StatusForbidden)
			outcomeReason = string(ssrfErr.reason)
			return
		}
		if blockedErr, ok := blockedRequestErrorFrom(err); ok {
			p.logger.LogBlocked(actx, blockedErr.layer, blockedErr.detail)
			// A redirect-time taint denial supersedes the admission decision.
			// Preserve whether the matrix blocked outright or requested HITL;
			// the receipt verdict already records the terminal block outcome.
			redirectTaint := forwardTaint
			if blockedErr.taint != nil {
				redirectTaint = *blockedErr.taint
			}
			emitForwardReceipt(withForwardRedaction(receipt.EmitOpts{
				ActionID:            actionID,
				Verdict:             config.ActionBlock,
				Layer:               blockedErr.layer,
				Pattern:             blockedErr.decisivePattern(),
				Transport:           "forward",
				Method:              r.Method,
				Target:              redirectReceiptTarget(blockedErr, targetURL),
				RequestID:           requestID,
				Agent:               agent,
				SessionTaintLevel:   redirectTaint.Risk.Level.String(),
				SessionContaminated: redirectTaint.Risk.Contaminated,
				RecentTaintSources:  redirectTaint.Risk.Sources,
				SessionTaskID:       redirectTaint.Task.CurrentTaskID,
				SessionTaskLabel:    redirectTaint.Task.CurrentTaskLabel,
				AuthorityKind:       redirectTaint.Authority.String(),
				TaintDecision:       redirectTaint.Result.Decision.String(),
				TaintDecisionReason: redirectTaint.Result.Reason,
				TaskOverrideApplied: redirectTaint.TaskOverrideApplied,
			}))
			p.metrics.RecordBlocked(r.URL.Hostname(), blockedErr.layer, time.Since(start), agentLabel)
			// Open-redirect hint fires on any fail-closed redirect
			// block regardless of scanner layer. Match on the reason
			// prefix rather than the layer label because the layer
			// now carries the scanner provenance (ssrf / dlp / …).
			if strings.HasPrefix(blockedErr.reason, "redirect blocked:") && cfg.ExplainBlocksEnabled() {
				w.Header().Set("X-Pipelock-Hint", "Request was redirected to a different origin. Cross-origin redirects are blocked to prevent open redirect attacks.")
			}
			if blockedErr.hint != "" {
				w.Header().Set("X-Pipelock-Hint", blockedErr.hint)
			}
			writeBlockedError(w,
				redirectBlockedInfo(blockedErr).WithRequestID(requestID),
				withTaintHint("blocked: "+blockedErr.reason, blockedErr.hint), http.StatusForbidden)
			outcomeStatus = strconv.Itoa(http.StatusForbidden)
			outcomeReason = blockedErr.layer
			return
		}
		logRequestFailure(r.Context(), p.logger, actx, err)
		if requestClientCanceled(r.Context()) {
			if !p.v3ReceiptsEnabled() {
				emitForwardAllowReceipt()
			}
			writeClientCanceled(w)
			outcomeStatus = strconv.Itoa(http.StatusServiceUnavailable)
			outcomeReason = httpstream.Cancelled
			return
		}
		writeHTTPError(w, egressDialErrorMessage(err, "forward proxy fetch failed"), http.StatusBadGateway)
		outcomeStatus = strconv.Itoa(http.StatusBadGateway)
		outcomeReason = "fetch_failed"
		return
	}
	w, finishReceiptDelivery := p.startReceiptDelivery(w, r, cfg, forwardAllowReceipt)
	defer finishReceiptDelivery()
	if delivery, ok := w.(*v3DeliveryWriter); ok {
		delivery.admissionID = p.v3AdmissionReceiptID(upstreamEffect, forwardAllowReceipt.ActionID)
	}
	defer func() { safeClose(resp.Body, "resp.Body", p.logger) }()
	stripUpstreamPipelockNamespace(resp)
	if !applyFullResponsePolicy(nil, resp) {
		reason := fullResponseRefusal(resp)
		pattern := string(blockreason.ResponseIncomplete)
		p.logger.LogBlocked(actx, "browser_cache", reason)
		p.metrics.RecordBlocked(r.URL.Hostname(), "browser_cache", time.Since(start), agentLabel)
		emitForwardReceipt(withForwardRedaction(forwardBlockReceiptOpts(ForwardBlockReceiptInput{
			ActionID: actionID, RequestID: requestID, Agent: agent,
			Method: r.Method, Target: targetURL, Layer: "browser_cache",
			Pattern: pattern, Taint: forwardTaint,
		})))
		writeFullResponseBlock(w, requestID)
		outcomeStatus = strconv.Itoa(http.StatusForbidden)
		outcomeReason = pattern
		return
	}
	// net/http preflights only the first Location value and skips the
	// callback entirely for a missing first value or non-replayable body.
	// Do not release an alternate or parser-ambiguous browser destination.
	if ambiguousForwardRedirectLocation(resp) {
		const reason = "ambiguous redirect location"
		p.logger.LogBlocked(actx, responseScanLayer, reason)
		p.metrics.RecordBlocked(r.URL.Hostname(), responseScanLayer, time.Since(start), agentLabel)
		emitForwardReceipt(withForwardRedaction(forwardBlockReceiptOpts(ForwardBlockReceiptInput{
			ActionID: actionID, RequestID: requestID, Agent: agent,
			Method: r.Method, Target: targetURL, Layer: responseScanLayer,
			Pattern: reason, Taint: forwardTaint,
		})))
		writeBlockedError(w, blockInfoFor(blockreason.ParseError, responseScanLayer).WithRequestID(requestID), "blocked: "+reason, http.StatusForbidden)
		outcomeStatus = strconv.Itoa(http.StatusForbidden)
		outcomeReason = "ambiguous_redirect_location"
		return
	}
	// An authenticated artifact is not a destination exemption. The proxy
	// buffers and verifies this exact response before allowing only injection
	// matching to be skipped; all other response controls remain below.
	fwdAuthenticatedArtifact := false
	signatureTransport := p.authenticatedArtifactTransport(p.client.Transport, cfg, forwardAllowReceipt)
	if artifact, artifactErr := verifyAuthenticatedArtifact(outReq.Context(), outReq, resp, signatureTransport, time.Duration(cfg.FetchProxy.TimeoutSeconds)*time.Second, cfg.ResponseScanning.AuthenticatedArtifacts); artifactErr != nil {
		if blockedErr, ok := blockedRequestErrorFrom(artifactErr); ok && blockedErr.layer == "kill_switch" {
			p.logger.LogBlocked(actx, blockedErr.layer, blockedErr.detail)
			p.metrics.RecordBlocked(r.URL.Hostname(), blockedErr.layer, time.Since(start), agentLabel)
			emitForwardReceipt(withForwardRedaction(forwardBlockReceiptOpts(ForwardBlockReceiptInput{
				ActionID: actionID, RequestID: requestID, Agent: agent, Method: r.Method,
				Target: redirectReceiptTarget(blockedErr, targetURL), Layer: blockedErr.layer,
				Pattern: blockedErr.decisivePattern(), Taint: forwardTaint,
			})))
			writeBlockedError(w, redirectBlockedInfo(blockedErr).WithRequestID(requestID),
				"blocked: "+blockedErr.reason, http.StatusForbidden)
			outcomeStatus, outcomeReason = strconv.Itoa(http.StatusForbidden), blockedErr.layer
			return
		}
		p.logger.LogBlocked(actx, "authenticated_artifact", artifactErr.Error())
		p.metrics.RecordBlocked(r.URL.Hostname(), "authenticated_artifact", time.Since(start), agentLabel)
		emitForwardReceipt(withForwardRedaction(receipt.EmitOpts{ActionID: actionID, Verdict: config.ActionBlock, Layer: "authenticated_artifact", Pattern: artifactErr.Error(), Transport: "forward", Method: r.Method, Target: targetURL, RequestID: requestID, Agent: agent}))
		writeBlockedError(w, blockInfoFor(blockreason.EnvelopeVerifyFailed, "authenticated_artifact").WithRequestID(requestID), "blocked: authenticated artifact verification failed", http.StatusForbidden)
		outcomeStatus, outcomeReason = strconv.Itoa(http.StatusForbidden), "authenticated_artifact"
		return
	} else if artifact != nil {
		fwdAuthenticatedArtifact = true
		p.logger.LogAnomaly(actx, "authenticated_artifact", "official signed artifact verified before response release", 0)
		if err := p.confirmResponseDecision(cfg, withReceiptShard(withForwardRedaction(receipt.EmitOpts{ActionID: receipt.NewActionID(), ParentActionID: actionID, Verdict: config.ActionAllow, Layer: "authenticated_artifact", Pattern: "official signed artifact verified before response release", Transport: "forward", Method: r.Method, Target: targetURL, RequestID: requestID, Agent: agent}), selectedReceiptShard), r.Context()); err != nil {
			p.recordRequiredReceiptBlock(err, TransportForward)
			writeBlockedError(w, blockInfoFor(blockreason.ReceiptEmissionFailed, receiptEmissionFailedLayer).WithRequestID(requestID), receiptEmissionBlockReason, http.StatusForbidden)
			outcomeStatus, outcomeBytes, outcomeReason = strconv.Itoa(http.StatusForbidden), 0, receiptEmissionFailedLayer
			return
		}
	}

	var responseFindingKinds []session.HostileFindingKind
	responseTaintType := responseTaintContentType(resp.Header)
	responseTaintURL := resp.Request.URL.String()
	observeResponseFindings, releaseResponseExposure := httpResponseFindingObserver(forwardRec, cfg, responseTaintURL, responseTaintType, "forward_response")
	observeResponseFindings(nil)
	exposureHolds.add(releaseResponseExposure)
	defer func() { observeResponseFindings(responseFindingKinds) }()

	// Size limit: tighter of max_response_mb and remaining byte budget.
	// configMaxBytes and budgetLimited are kept distinct so the buffered scan
	// path can tell the two reasons apart. Exceeding the SCAN cap means we
	// could not fully inspect the response - fail closed (block) like the TLS
	// intercept and reverse proxy paths. Exceeding the data BUDGET is a
	// deliberate, separately-logged truncation policy and must not turn into a
	// 403. See the buffered-scan over-limit handling below.
	configMaxBytes := p.responseScanBodyLimit(cfg)
	maxBytes := configMaxBytes
	budgetRemaining := resolved.Budget.RemainingBytes()
	budgetLimited := false
	if budgetRemaining >= 0 && budgetRemaining < maxBytes {
		maxBytes = budgetRemaining
		budgetLimited = true
	}

	fwdRespHost := resp.Request.URL.Hostname()
	admittedScanLimit := cfg.ResponseScanning.SizeExemptScanLimitForHost(fwdRespHost, responseScanNow())
	fwdRespExempt := isResponseScanExempt(fwdRespHost, cfg.ResponseScanning.ExemptDomains)
	fwdRespSizeExempt := isResponseSizeExempt(fwdRespHost, cfg.ResponseScanning.SizeExemptDomains)

	// SSE streaming: activate on Content-Type alone. The dispatcher's
	// passthrough branches honor each child Enabled flag and keep
	// chunk-by-chunk flushing when scanning is opted out, so streaming UX
	// is preserved instead of being silently downgraded to a buffered read
	// by the MediaPolicy/BrowserShield arms of the OR gate below.
	// MediaPolicy.IsEnabled() defaults true, so parent-disabled response
	// scanning still reached the buffered path before this branch became
	// Content-Type-driven.
	//
	// Block-mode detection still terminates the stream. The compressed-SSE
	// fail-closed below still applies regardless of scanning state, because
	// pipelock must never forward inspection-resistant bytes through a
	// security boundary.
	fwdRespIsSSE := HasSingleSSEContentType(resp.Header)
	if fwdRespIsSSE && !fwdAuthenticatedArtifact {
		if sc.ResponseScanningEnabled() && fwdRespExempt {
			p.logger.LogResponseScanExempt(actx, fwdRespHost)
			p.metrics.RecordResponseScanExempt(ExemptReasonDomain, TransportForward)
		}
		sseOpts := SSEDispatchOptions{
			nativeAdmission: selectedReceiptShard,
			IsA2A:           isA2A,
			A2A:             &cfg.A2AScanning,
			GenericSSE:      &cfg.ResponseScanning.SSEStreaming,
			// A task can rotate while the stream stays open. Re-record the
			// stream for events delivered under the new task.
			OnDelivery: func() { observeResponseFindings(nil) },
			Generic: mcp.GenericSSEScanOptions{
				Target:             targetURL,
				Suppress:           cfg.Suppress,
				ResponseScanExempt: fwdRespExempt,
				ConfirmFinding:     p.legacySSEFindingConfirmer(cfg, withReceiptShard(receipt.EmitOpts{ParentActionID: actionID, Transport: TransportForward, Method: r.Method, Target: targetURL, RequestID: requestID, Agent: agent}, selectedReceiptShard), p.emitAllowPathReceipt),
				DeliverFinding:     p.sseFindingDelivery(r.Context(), cfg, withReceiptShard(receipt.EmitOpts{ParentActionID: actionID, Transport: TransportForward, Method: r.Method, Target: targetURL, RequestID: requestID, Agent: agent}, selectedReceiptShard)),
				OnObservedCoreResponse: func(observed scanner.ObservedCoreMatch) {
					recordObservedCoreResponseMatches(p.metrics, p.logger, actx, []scanner.ObservedCoreMatch{observed}, TransportForward)
				},
				OnFinding: func(err error) {
					// Track BOTH responseFindingKinds (for taint context)
					// AND hasFinding (for adaptive-decay protection). The
					// success branch below decays the adaptive score when
					// hasFinding is false; warn-mode generic SSE findings
					// are forwarded inline by GenericSSEScanOptions and
					// the dispatcher returns nil, so without setting
					// hasFinding here a flood of warn-only findings would
					// dilute the session escalation signal.
					responseFindingKinds = session.MergeFindingKinds(responseFindingKinds, observedSSEFindingKinds(err))
					observeResponseFindings(responseFindingKinds)
					hasFinding = true
					p.logger.LogAnomaly(actx, LayerSSEStream, err.Error(), 0)
				},
				OnDroppedDLP: func(match scanner.TextDLPMatch, reason string) {
					if p.logger != nil {
						p.logger.LogDLPDropped(actx, match.PatternName, match.Severity, "mcp_sse", reason)
					}
					p.metrics.RecordDLPDroppedMatch(match.PatternName, "mcp_sse", reason)
				},
			},
		}
		sseLayer := SSEStreamLayer(sseOpts)
		sseAction := cfg.ResponseScanning.SSEStreaming.Action
		if isA2A {
			sseAction = cfg.A2AScanning.Action
			if cfg.ResponseScanning.Enabled {
				sseAction = config.StricterAction(cfg.ResponseScanning.Action, sseAction)
			}
			if cfg.ResponseScanning.SSEStreaming.Enabled {
				sseAction = config.StricterAction(cfg.ResponseScanning.SSEStreaming.Action, sseAction)
			}
		}

		// Fail-closed: compressed SSE streams cannot be scanned.
		if IsSSECompressed(resp.Header) {
			msg := "compressed " + sseLayer + " response cannot be scanned"
			p.logger.LogBlocked(actx, sseLayer, msg)
			p.metrics.RecordBlocked(r.URL.Hostname(), sseLayer, time.Since(start), agentLabel)
			emitForwardReceipt(withForwardRedaction(receipt.EmitOpts{
				ActionID:            actionID,
				Verdict:             config.ActionBlock,
				Layer:               sseLayer,
				Pattern:             msg,
				Transport:           "forward",
				Method:              r.Method,
				Target:              targetURL,
				RequestID:           requestID,
				Agent:               agent,
				SessionTaintLevel:   forwardTaint.Risk.Level.String(),
				SessionContaminated: forwardTaint.Risk.Contaminated,
				RecentTaintSources:  forwardTaint.Risk.Sources,
				SessionTaskID:       forwardTaint.Task.CurrentTaskID,
				SessionTaskLabel:    forwardTaint.Task.CurrentTaskLabel,
				AuthorityKind:       forwardTaint.Authority.String(),
				TaintDecision:       forwardTaint.Result.Decision.String(),
				TaintDecisionReason: forwardTaint.Result.Reason,
				TaskOverrideApplied: forwardTaint.TaskOverrideApplied,
			}))
			writeBlockedError(w,
				blockInfoFor(blockreason.CompressedResponse, sseLayer).WithRequestID(requestID),
				"blocked: "+msg, http.StatusForbidden)
			outcomeStatus = strconv.Itoa(http.StatusForbidden)
			outcomeReason = "compressed_sse"
			return
		}
		observeResponseFindings(nil)
		copyResponseHeaders(w.Header(), resp.Header)
		w.WriteHeader(resp.StatusCode)
		flusher, _ := w.(http.Flusher)
		if err := DispatchSSEScan(r.Context(), resp.Body, httpstream.Writer{Writer: w}, flusher, sc, sseOpts); err != nil {
			responseFindingKinds = session.MergeFindingKinds(responseFindingKinds, sseTaintFindingKinds(err))
			observeResponseFindings(responseFindingKinds)
			if errors.Is(err, mcp.ErrReceiptRequired) {
				p.recordRequiredReceiptBlock(err, TransportForward)
				outcomeStatus = strconv.Itoa(resp.StatusCode)
				outcomeReason = receiptEmissionFailedLayer
				_ = httpstream.Abort(r.Context(), err)
				return
			}
			if isNativeCapacityStop(err) {
				outcomeStatus = strconv.Itoa(resp.StatusCode)
				outcomeReason = nativeCapacityStopReason
				if !p.legacyReceiptsRequired(cfg) {
					emitForwardReceipt(nativeStreamCloseReceipt(forwardAllowReceipt))
				}
				_ = httpstream.Abort(r.Context(), err)
				return
			}
			// Findings and incomplete scans keep their evidence below, even
			// when the client also went away.
			if !IsSSEStreamFinding(err) && !IsSSEStreamScanError(err) {
				outcomeStatus = strconv.Itoa(resp.StatusCode)
				outcomeReason = sseStreamReason(recordStreamError(r.Context(), p.logger, actx, err))
				emitForwardAllowReceipt()
				_ = httpstream.Abort(r.Context(), err)
				return
			}
			if IsSSEStreamFinding(err) {
				// Same adaptive-decay protection as the OnFinding path
				// above. A2A warn-mode findings reach this branch (the
				// A2A scanner returns ErrA2AStreamFinding on detection),
				// and without hasFinding the success-path decay would
				// otherwise treat a real finding as a clean response.
				hasFinding = true
			}
			// Distinguish scanning findings from internal/IO errors. In warn
			// mode, A2A findings are logged without an additional receipt.
			// Generic SSE warn-mode findings are handled inline by
			// GenericSSEScanOptions.OnFinding and return nil.
			if IsSSEStreamScanError(err) {
				reason := "response scan failed: " + err.Error()
				p.logger.LogError(actx, fmt.Errorf("%s", reason))
				p.metrics.RecordBlocked(r.URL.Hostname(), "response_scan_error", time.Since(start), agentLabel)
				emitForwardReceipt(withForwardRedaction(receipt.EmitOpts{
					ActionID:            actionID,
					Verdict:             config.ActionBlock,
					Layer:               "response_scan_error",
					Pattern:             reason,
					Transport:           "forward",
					Method:              r.Method,
					Target:              targetURL,
					RequestID:           requestID,
					Agent:               agent,
					SessionTaintLevel:   forwardTaint.Risk.Level.String(),
					SessionContaminated: forwardTaint.Risk.Contaminated,
					RecentTaintSources:  forwardTaint.Risk.Sources,
					SessionTaskID:       forwardTaint.Task.CurrentTaskID,
					SessionTaskLabel:    forwardTaint.Task.CurrentTaskLabel,
					AuthorityKind:       forwardTaint.Authority.String(),
					TaintDecision:       forwardTaint.Result.Decision.String(),
					TaintDecisionReason: forwardTaint.Result.Reason,
					TaskOverrideApplied: forwardTaint.TaskOverrideApplied,
				}))
				// Streaming headers are already committed. Preserve the
				// client-visible upstream status and record the incomplete scan
				// in the outcome reason.
				outcomeStatus = strconv.Itoa(resp.StatusCode)
				outcomeReason = "response_scan_error"
			} else if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				p.logger.LogError(actx, err)
				outcomeStatus = strconv.Itoa(resp.StatusCode)
				outcomeReason = "sse_stream_cancelled"
			} else if IsSSEStreamFinding(err) && sseAction == config.ActionWarn {
				p.logger.LogAnomaly(actx, sseLayer, err.Error(), 0)
				outcomeStatus = strconv.Itoa(resp.StatusCode)
				outcomeReason = sseLayer
			} else {
				p.logger.LogBlocked(actx, sseLayer, err.Error())
				p.metrics.RecordBlocked(r.URL.Hostname(), sseLayer, time.Since(start), agentLabel)
				emitForwardReceipt(withForwardRedaction(receipt.EmitOpts{
					ActionID:            actionID,
					Verdict:             config.ActionBlock,
					Layer:               sseLayer,
					Pattern:             err.Error(),
					Transport:           "forward",
					Method:              r.Method,
					Target:              targetURL,
					RequestID:           requestID,
					Agent:               agent,
					SessionTaintLevel:   forwardTaint.Risk.Level.String(),
					SessionContaminated: forwardTaint.Risk.Contaminated,
					RecentTaintSources:  forwardTaint.Risk.Sources,
					SessionTaskID:       forwardTaint.Task.CurrentTaskID,
					SessionTaskLabel:    forwardTaint.Task.CurrentTaskLabel,
					AuthorityKind:       forwardTaint.Authority.String(),
					TaintDecision:       forwardTaint.Result.Decision.String(),
					TaintDecisionReason: forwardTaint.Result.Reason,
					TaskOverrideApplied: forwardTaint.TaskOverrideApplied,
				}))
				outcomeStatus = strconv.Itoa(resp.StatusCode)
				outcomeReason = sseLayer
			}
		} else {
			duration := time.Since(start)
			p.metrics.RecordAllowed(duration, agentLabel)
			emitForwardAllowReceipt()
			p.logger.LogForwardHTTP(actx, resp.StatusCode, 0, duration)
			outcomeStatus = strconv.Itoa(resp.StatusCode)
			outcomeBytes = 0
			outcomeReason = "complete"
			sseDelivered = true
			if forwardRec != nil && cfg.AdaptiveEnforcement.Enabled && !hasFinding && !fwdAuthenticatedArtifact && !result.IsStructuralExemption() && !redirectExempt.Load() && !policyObserved.Load() {
				forwardScope := adaptiveScopeForHost(fwdRespHost)
				recordCleanForAdaptiveScope(forwardRec, forwardScope, &cfg.AdaptiveEnforcement, !fwdRespExempt && !fwdAuthenticatedArtifact, adaptiveRecoveryContext{
					sessionKey: sessionKeyFor(cfg, agent, clientIP, id.Auth),
					scope:      forwardScope,
					reason:     adaptiveRecoveryClean,
					clientIP:   clientIP,
					requestID:  requestID,
					logger:     p.logger,
					metrics:    p.metrics,
				})
			}
		}
		return
	}

	// Response-scan-exempt destinations stream through untouched (parity with
	// the TLS-interception path): the operator trusts this host, so no
	// media-policy metadata strip, no browser shield, no response-size block,
	// and no injection scan. This keeps large or binary file-transfer
	// downloads byte-intact and avoids buffering an arbitrarily large trusted
	// response in memory. Request-side scanning already ran. Reaching here
	// means the response is not SSE (the streaming branch above returned).
	//
	// Gated on the cfg.ResponseScanning.Enabled flag (not the scanner's
	// ResponseScanningEnabled(), which is also true when only core response
	// patterns are present) so exempt_domains stays dormant when the operator
	// has turned response scanning off: with it off the request falls through
	// to the buffered path below, which still runs media policy and browser
	// shield. This preserves the "media policy runs even when response scanning
	// is disabled" invariant and matches the validator warning that
	// exempt_domains only takes effect when response scanning is enabled.
	// Declared SVG stays on the buffered Shield path even for a trusted host:
	// it is active content, and the SVG floor never admits unvalidated bytes.
	if fwdRespExempt && cfg.ResponseScanning.Enabled && !responseHeadersDeclareSVG(resp.Header) {
		p.logger.LogResponseScanExemptFullTrust(actx, fwdRespHost)
		p.metrics.RecordResponseScanExempt(ExemptReasonDomain, TransportForward)
		copyResponseHeaders(w.Header(), resp.Header)
		w.WriteHeader(resp.StatusCode)
		written, copyErr := httpstream.Copy(w, resp.Body)
		outcomeStatus = strconv.Itoa(resp.StatusCode)
		outcomeBytes = written
		recordResponseScanExemptOverCapUnscanned(p.metrics, p.logger, actx, fwdRespHost, TransportForward, written, configMaxBytes)
		if copyErr != nil {
			outcomeReason = finishDownloadError(copyErr)
			sc.RecordRequest(strings.ToLower(r.URL.Hostname()), int(written))
			_ = resolved.Budget.RecordBytes(written)
			emitForwardAllowReceipt()
			_ = httpstream.Abort(r.Context(), copyErr)
			return
		}
		// Account streamed bytes against both budgets so a trusted download
		// still decrements the per-domain data budget and the per-agent byte
		// budget. No scan-size cap is applied (the host is trusted to carry
		// large files), but cumulative budget enforcement still blocks future
		// requests once the budget is exhausted.
		sc.RecordRequest(strings.ToLower(r.URL.Hostname()), int(written))
		_ = resolved.Budget.RecordBytes(written)
		duration := time.Since(start)
		p.metrics.RecordAllowed(duration, agentLabel)
		// Record the allow verdict on the capture surface so exempt downloads
		// stay visible to policy replay. No scan ran, so findings are empty.
		p.captureObs.ObserveResponseVerdict(r.Context(), &capture.ResponseVerdictRecord{
			Subsurface:        "response_forward",
			Transport:         "forward",
			SessionID:         captureSessionKey(agent, clientIP),
			SessionIDOriginal: captureSessionKeyOriginal(agent, clientIP),
			RequestID:         requestID,
			ConfigHash:        cfg.CanonicalPolicyHash(),
			Agent:             agent,
			Profile:           id.Profile,
			ActionClass:       captureHTTPActionClass(r.Method),
			Request:           capture.CaptureRequest{Method: r.Method, URL: targetURL},
			TransformKind:     capture.TransformRaw,
			EffectiveAction:   config.ActionAllow,
			Outcome:           captureOutcome(config.ActionAllow, true),
		})
		if !p.legacyReceiptsRequired(cfg) {
			emitForwardReceipt(forwardAllowReceipt)
		}
		p.logger.LogForwardHTTP(actx, resp.StatusCode, int(written), duration)
		outcomeStatus = strconv.Itoa(resp.StatusCode)
		outcomeBytes = written
		outcomeReason = streamCloseReason(copyErr, written, configMaxBytes, "complete")
		if forwardRec != nil && cfg.AdaptiveEnforcement.Enabled && !hasFinding && !fwdAuthenticatedArtifact && !policyObserved.Load() {
			recordCleanForAdaptiveScope(forwardRec, adaptiveScopeForHost(fwdRespHost), &cfg.AdaptiveEnforcement, false, adaptiveRecoveryContext{})
		}
		return
	}

	// Response injection scanning: buffer-then-scan-then-send when enabled.
	// Headers are copied AFTER the scan decision so blocked responses don't
	// leak upstream headers (Set-Cookie, Content-Encoding, etc.) to the client.
	// Skip for response-exempt domains. Use the final response origin after
	// redirects - an exempt host that 302s to a non-exempt host must be scanned.
	// Buffer the response when ANY of response scanning, browser shield, or
	// media policy is enabled. Media policy cannot be gated behind the
	// scanning flag - an operator who disables response scanning for
	// performance would otherwise stream raw media past the policy and
	// lose image metadata stripping, audio/video blocks, and exposure
	// events.
	//
	// Ordinary SSE responses are excluded: the streaming branch above is the
	// authoritative path for text/event-stream. A verified artifact is already
	// buffered, so it stays on this path for response-size and encoding controls;
	// only its injection matching is skipped below.
	if (!fwdRespIsSSE || fwdAuthenticatedArtifact) &&
		(sc.ResponseScanningEnabled() || cfg.BrowserShield.Enabled || cfg.MediaPolicy.IsEnabled() || responseHeadersDeclareSVG(resp.Header)) {
		// Some origins ignore Accept-Encoding: identity. Decode supported single-layer
		// encodings before applying the existing decoded-body cap and scanners.
		structuredEncodingBlocked := responseencoding.HasNonIdentityContentEncoding(resp.Header)
		if err := responseencoding.DecodeResponse(resp); err != nil {
			p.logger.LogBlocked(actx, responseScanLayer, "compressed response cannot be scanned")
			p.metrics.RecordBlocked(r.URL.Hostname(), responseScanLayer, time.Since(start), agentLabel)
			writeBlockedError(w,
				blockInfoFor(blockreason.CompressedResponse, responseScanLayer).WithRequestID(requestID),
				"blocked: compressed response cannot be scanned", http.StatusForbidden)
			outcomeStatus = strconv.Itoa(http.StatusForbidden)
			outcomeReason = "compressed_response"
			return
		}

		// Read one byte past the cap so an overrun is detectable with a single
		// length comparison (same +1 sentinel the TLS intercept and reverse
		// proxy paths use). A body that exceeds the cap is NOT silently
		// truncated-then-forwarded: that would emit an apparently-successful,
		// scanned response that is not the upstream response (corrupted JSON /
		// HTML / model output), which violates fail-closed in spirit.
		respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
		bufferedBudgetTruncated := false
		if readErr != nil {
			logRequestFailure(r.Context(), p.logger, actx, readErr)
			if requestClientCanceled(r.Context()) {
				if !p.v3ReceiptsEnabled() {
					emitForwardAllowReceipt()
				}
				writeClientCanceled(w)
				outcomeStatus = strconv.Itoa(resp.StatusCode)
				outcomeReason = httpstream.Cancelled
				return
			}
			writeBlockedError(w,
				blockInfoFor(blockreason.ParseError, responseScanLayer).WithRequestID(requestID),
				"blocked: response read error", http.StatusForbidden)
			outcomeStatus = strconv.Itoa(http.StatusForbidden)
			outcomeReason = "response_read_error"
			return
		}
		var structured *structuredResponseInspection
		if int64(len(respBody)) > maxBytes && !budgetLimited && !structuredEncodingBlocked && !fwdRespSizeExempt {
			full, inspection, release := p.sizeExemptScanBudget.readStructuredResponse(r.Context(), respBody, resp.Body, cfg, maxBytes)
			if inspection == nil && requestClientCanceled(r.Context()) {
				logRequestFailure(r.Context(), p.logger, actx, r.Context().Err())
				if !p.v3ReceiptsEnabled() {
					emitForwardAllowReceipt()
				}
				writeClientCanceled(w)
				outcomeStatus = strconv.Itoa(resp.StatusCode)
				outcomeBytes = -1
				outcomeReason = httpstream.Cancelled
				return
			}
			if inspection != nil && (budgetRemaining < 0 || int64(len(full)) <= budgetRemaining) {
				respBody, structured = full, inspection
				defer release()
			} else {
				release()
			}
		}
		if int64(len(respBody)) > maxBytes && structured == nil {
			if budgetLimited {
				if resp.StatusCode == http.StatusPartialContent {
					reason := "byte budget cannot truncate a partial response"
					p.logger.LogBlocked(actx, "budget", reason)
					p.metrics.RecordBlocked(r.URL.Hostname(), "budget", time.Since(start), agentLabel)
					emitForwardReceipt(withForwardRedaction(forwardBlockReceiptOpts(ForwardBlockReceiptInput{
						ActionID: actionID, RequestID: requestID, Agent: agent, Method: r.Method,
						Target: targetURL, Layer: "budget", Pattern: reason, Taint: forwardTaint,
					})))
					writeBlockedError(w, blockInfoFor(blockreason.DataBudget, "budget").WithRequestID(requestID), "blocked: "+reason, http.StatusTooManyRequests)
					outcomeStatus = strconv.Itoa(http.StatusTooManyRequests)
					outcomeReason = "budget"
					return
				}
				// Data-budget exhaustion, not a scan-cap overrun: preserve the
				// existing truncation policy. Trim back to the budget and let
				// the post-write budget_truncated anomaly log fire as before.
				respBody = respBody[:maxBytes]
				bufferedBudgetTruncated = true
			} else {
				// Could not fully inspect the response within the configured
				// scan cap - block fail-closed, matching intercept/reverse.
				if fwdRespSizeExempt {
					if match, ok := matchUnscannablePassthrough(unscannablePassthroughRequest{
						Host:              fwdRespHost,
						Path:              resp.Request.URL.EscapedPath(),
						ContentType:       responseContentType(resp.Header),
						Header:            resp.Header,
						ContentLength:     resp.ContentLength,
						SizeExemptDomains: cfg.ResponseScanning.SizeExemptDomains,
						Now:               responseScanNow(),
					}, cfg.ResponseScanning.UnscannablePassthrough); ok {
						reason := unscannablePassthroughReason(fwdRespHost, resp.Request.URL.EscapedPath(), match.ContentType, match.Entry.Reason)
						p.logger.LogAnomaly(actx, "unscannable_passthrough", reason, 0)
						passthroughReceipt := withForwardRedaction(receipt.EmitOpts{
							ActionID:            receipt.NewActionID(),
							ParentActionID:      actionID,
							Verdict:             config.ActionAllow,
							Layer:               "unscannable_passthrough",
							Pattern:             reason,
							Transport:           "forward",
							Method:              r.Method,
							Target:              targetURL,
							RequestID:           requestID,
							Agent:               agent,
							SessionTaintLevel:   forwardTaint.Risk.Level.String(),
							SessionContaminated: forwardTaint.Risk.Contaminated,
							RecentTaintSources:  forwardTaint.Risk.Sources,
							SessionTaskID:       forwardTaint.Task.CurrentTaskID,
							SessionTaskLabel:    forwardTaint.Task.CurrentTaskLabel,
							AuthorityKind:       forwardTaint.Authority.String(),
							TaintDecision:       forwardTaint.Result.Decision.String(),
							TaintDecisionReason: forwardTaint.Result.Reason,
							TaskOverrideApplied: forwardTaint.TaskOverrideApplied,
						})
						if err := p.confirmResponseDecision(cfg, withReceiptShard(passthroughReceipt, selectedReceiptShard), r.Context()); err != nil {
							p.recordRequiredReceiptBlock(err, TransportForward)
							writeBlockedError(w, blockInfoFor(blockreason.ReceiptEmissionFailed, receiptEmissionFailedLayer).WithRequestID(requestID), receiptEmissionBlockReason, http.StatusForbidden)
							outcomeStatus, outcomeBytes, outcomeReason = strconv.Itoa(http.StatusForbidden), 0, receiptEmissionFailedLayer
							return
						}
						copyResponseHeaders(w.Header(), resp.Header)
						w.WriteHeader(resp.StatusCode)
						written, copyErr := httpstream.Copy(w, io.MultiReader(bytes.NewReader(respBody), resp.Body))
						outcomeStatus = strconv.Itoa(resp.StatusCode)
						outcomeBytes = written
						if copyErr != nil {
							outcomeReason = finishDownloadError(copyErr)
							sc.RecordRequest(strings.ToLower(r.URL.Hostname()), int(written))
							_ = resolved.Budget.RecordBytes(written)
							_ = httpstream.Abort(r.Context(), copyErr)
							return
						}
						sc.RecordRequest(strings.ToLower(r.URL.Hostname()), int(written))
						_ = resolved.Budget.RecordBytes(written)
						duration := time.Since(start)
						p.captureObs.ObserveResponseVerdict(r.Context(), &capture.ResponseVerdictRecord{
							Subsurface:        "response_forward",
							Transport:         "forward",
							SessionID:         captureSessionKey(agent, clientIP),
							SessionIDOriginal: captureSessionKeyOriginal(agent, clientIP),
							RequestID:         requestID,
							ConfigHash:        cfg.CanonicalPolicyHash(),
							Agent:             agent,
							Profile:           id.Profile,
							ActionClass:       captureHTTPActionClass(r.Method),
							Request:           capture.CaptureRequest{Method: r.Method, URL: targetURL},
							TransformKind:     capture.TransformRaw,
							EffectiveAction:   config.ActionAllow,
							Outcome:           captureOutcome(config.ActionAllow, true),
						})
						p.metrics.RecordAllowed(duration, agentLabel)
						p.logger.LogForwardHTTP(actx, resp.StatusCode, int(written), duration)
						outcomeStatus = strconv.Itoa(resp.StatusCode)
						outcomeBytes = written
						outcomeReason = "unscannable_passthrough"
						if forwardRec != nil && cfg.AdaptiveEnforcement.Enabled && !hasFinding && !policyObserved.Load() {
							recordCleanForAdaptiveScope(forwardRec, adaptiveScopeForHost(fwdRespHost), &cfg.AdaptiveEnforcement, false, adaptiveRecoveryContext{})
						}
						return
					}
					var scanFailure *sizeExemptResponseReadError
					var releaseSizeExemptScan sizeExemptScanRelease
					respBody, releaseSizeExemptScan, scanFailure = p.sizeExemptScanBudget.readBoundedSizeExemptResponse(fwdRespHost, respBody, resp.Body, admittedScanLimit, cfg.ResponseScanning.SizeExemptScanMaxInflightBytes, responseStreamingSizeRemedies(cfg, resp.Header, false))
					if scanFailure != nil {
						if scanFailure.Err != nil && requestClientCanceled(r.Context()) {
							logRequestFailure(r.Context(), p.logger, actx, scanFailure.Err)
							if !p.v3ReceiptsEnabled() {
								emitForwardAllowReceipt()
							}
							writeClientCanceled(w)
							outcomeStatus = strconv.Itoa(resp.StatusCode)
							outcomeBytes = -1
							outcomeReason = httpstream.Cancelled
							return
						}
						if scanFailure.Err != nil {
							p.logger.LogError(actx, scanFailure.Err)
						}
						p.logger.LogBlocked(actx, responseScanLayer, scanFailure.Reason)
						emitForwardReceipt(withForwardRedaction(forwardBlockReceiptOpts(ForwardBlockReceiptInput{
							ActionID:  actionID,
							RequestID: requestID,
							Agent:     agent,
							Method:    r.Method,
							Target:    targetURL,
							Layer:     responseScanLayer,
							Pattern:   scanFailure.Reason,
							Taint:     forwardTaint,
						})))
						p.metrics.RecordBlocked(fwdRespHost, responseScanLayer, time.Since(start), agentLabel)
						info := blockInfoFor(blockreason.ResponseSize, responseScanLayer)
						if scanFailure.Kind == sizeExemptReadFailureReadError {
							info = blockInfoFor(blockreason.ParseError, responseScanLayer)
						}
						writeBlockedError(w, info.WithRequestID(requestID), "blocked: "+scanFailure.Reason, http.StatusForbidden)
						outcomeStatus = strconv.Itoa(http.StatusForbidden)
						outcomeBytes = int64(len(respBody))
						outcomeReason = string(scanFailure.Kind)
						return
					}
					defer releaseSizeExemptScan()
				} else {
					rem := responseStreamingSizeRemedies(cfg, resp.Header, false)
					rem.SizeExempt = true
					reason := responseSizeRemedyBlockReason(fwdRespHost, int64(len(respBody)), maxBytes, "fetch_proxy.max_response_mb", false, rem)
					p.logger.LogBlocked(actx, responseScanLayer, reason)
					emitForwardReceipt(withForwardRedaction(forwardBlockReceiptOpts(ForwardBlockReceiptInput{
						ActionID:  actionID,
						RequestID: requestID,
						Agent:     agent,
						Method:    r.Method,
						Target:    targetURL,
						Layer:     responseScanLayer,
						Pattern:   reason,
						Taint:     forwardTaint,
					})))
					p.metrics.RecordBlocked(fwdRespHost, responseScanLayer, time.Since(start), agentLabel)
					writeBlockedError(w,
						blockInfoFor(blockreason.ResponseSize, responseScanLayer).WithRequestID(requestID),
						"blocked: "+reason, http.StatusForbidden)
					outcomeStatus = strconv.Itoa(http.StatusForbidden)
					outcomeBytes = int64(len(respBody))
					outcomeReason = "oversized"
					return
				}
			}
		}

		// Browser Shield on forward proxy responses. Use post-redirect host
		// so exempt_domains checks match the actual response origin.
		var preShieldScan *scanner.ResponseScanResult
		scanOriginal := func(original []byte, headers http.Header) *scanner.ResponseScanResult {
			if !fwdAuthenticatedArtifact {
				preShieldScan = scanBeforeShield(r.Context(), sc, cfg, original, headers, resp.Request.URL.String(), TransportForward)
			}
			return preShieldScan
		}
		shieldBodyBytes := int64(len(respBody))
		var shieldBlocked *shieldBlockResult
		var shieldSummary *receipt.ShieldSummary
		var svgShielded bool
		shieldBlocked = p.blockShieldPartialResponse(resp, respBody, fwdRespHost, cfg, actx)
		if shieldBlocked == nil {
			respBody, shieldSummary, svgShielded, shieldBlocked = p.applyShieldResponse(respBody, responseContentType(resp.Header), resp.Header, cfg, shieldResponseContext{requestContext: r.Context(), admittedScanLimit: admittedScanLimit, scanOriginal: scanOriginal, hostname: fwdRespHost, actx: actx, clientIP: clientIP, requestID: requestID, transport: TransportForward, parentActionID: actionID, shard: selectedReceiptShard})
		}
		if shieldBlocked != nil {
			p.metrics.RecordBlocked(fwdRespHost, shieldBlocked.info.Layer, time.Since(start), agentLabel)
			emitForwardReceipt(receipt.EmitOpts{
				ActionID: actionID, Verdict: config.ActionBlock, Layer: shieldBlocked.info.Layer,
				Pattern: shieldBlocked.reason, Transport: TransportForward, Method: r.Method,
				Target: targetURL, RequestID: requestID, Agent: agent,
			})
			writeBlockedError(w,
				shieldBlocked.info.WithRequestID(requestID), "blocked: "+shieldBlocked.reason, shieldBlocked.status)
			outcomeStatus = strconv.Itoa(shieldBlocked.status)
			outcomeBytes = shieldBodyBytes
			outcomeReason = shieldBlocked.info.Layer
			return
		}
		if shieldSummary != nil {
			setShieldRewriteHeader(resp.Header, shieldSummary)
			setReceiptDeliveryShield(w, shieldSummary)
			if !responseHasTrailers(resp) {
				resp.Header.Set("Content-Length", fmt.Sprintf("%d", len(respBody)))
			}
			resp.Header.Del("ETag")
			resp.Header.Del("Digest")
			resp.Header.Del("Content-MD5")
		}

		// Media policy: strip metadata from allowed images, block unused
		// media types (audio/video by default, oversized images, disallowed
		// types). Runs after Browser Shield so HTML responses flow through
		// unchanged and image responses are handled transport-agnostically.
		mediaVerdict := applyMediaPolicy(cfg, responseContentType(resp.Header), respBody, mediaPolicyOptions{svgShielded: svgShielded, headers: resp.Header, host: fwdRespHost})
		mediaVerdict = refusePartialMediaRewrite(resp.StatusCode, mediaVerdict)
		logMediaExposureIfPresent(p.logger, actx, mediaVerdict, "forward")
		if mediaVerdict.Blocked {
			p.logger.LogBlocked(actx, "media_policy", mediaVerdict.BlockReason)
			p.metrics.RecordBlocked(fwdRespHost, "media_policy", time.Since(start), agentLabel)
			writeBlockedError(w,
				blockInfoFor(blockreason.MediaPolicy, "media_policy").WithRequestID(requestID),
				"blocked: "+mediaVerdict.BlockReason, http.StatusForbidden)
			outcomeStatus = strconv.Itoa(http.StatusForbidden)
			outcomeBytes = int64(len(respBody))
			outcomeReason = "media_policy"
			return
		}
		if mediaVerdict.Relabeled != "" || (mediaVerdict.StripResult != nil && mediaVerdict.StripResult.Changed()) {
			evidence := mediaRewriteReceipt(withReceiptShard(receipt.EmitOpts{ParentActionID: actionID, Transport: TransportForward, Method: r.Method, Target: targetURL, RequestID: requestID, Agent: agent}, selectedReceiptShard))
			if cfg.FlightRecorder.RequireReceipts {
				if err := p.confirmResponseDecision(cfg, evidence, r.Context()); err != nil {
					p.recordRequiredReceiptBlock(err, TransportForward)
					writeBlockedError(w, blockInfoFor(blockreason.ReceiptEmissionFailed, receiptEmissionFailedLayer).WithRequestID(requestID), receiptEmissionBlockReason, http.StatusForbidden)
					outcomeStatus, outcomeBytes, outcomeReason = strconv.Itoa(http.StatusForbidden), 0, receiptEmissionFailedLayer
					return
				}
			} else {
				collectReceiptResponseEvidence(evidence, []context.Context{r.Context()})
			}
		}
		applyRelabeledContentType(resp.Header, mediaVerdict)
		if mediaVerdict.StripResult != nil && mediaVerdict.StripResult.Changed() {
			respBody = mediaVerdict.Body
			if !responseHasTrailers(resp) {
				resp.Header.Set("Content-Length", fmt.Sprintf("%d", len(respBody)))
			}
			// Clear body-derived validators. Content-MD5 describes a
			// hash of the upstream bytes - stale after metadata
			// stripping, and a validating client or intermediary
			// will reject the response.
			resp.Header.Del("ETag")
			resp.Header.Del("Digest")
			resp.Header.Del("Content-MD5")
		}

		// A2A response body scanning: field-aware walk for Agent Card drift
		// detection and structured A2A message scanning. Runs before the
		// generic response injection scanner so A2A-specific findings
		// (card drift, field-level DLP) are reported with precise context.
		if isA2A && len(respBody) > 0 {
			var a2aResult mcp.A2AScanResult
			if mcp.IsAgentCardPath(r.URL.Path) {
				cardKey := mcp.CardCacheKeyFromRequest(targetURL, r.Header.Get("Authorization"))
				var cardReceiptErr error
				cardOpts := mcp.A2AResponseOpts{Cfg: &cfg.A2AScanning, Baseline: p.a2aCardBaseline, CardKey: cardKey}
				if cfg.FlightRecorder.RequireReceipts || p.v3ReceiptsEnabled() {
					cardOpts.ConfirmCardAcceptance = func(candidate mcp.AgentCardScanResult) error {
						if p.v3ReceiptsEnabled() {
							w.(*v3DeliveryWriter).card, cardReceiptErr = p.admitV3CardAcceptance(r.Context(), cfg, receipt.EmitOpts{ParentActionID: actionID, Verdict: config.ActionAllow, Transport: TransportForward, Method: r.Method, Target: targetURL, RequestID: requestID, Agent: agent}, candidate)
							return cardReceiptErr
						}
						if !candidate.FirstSeen && !candidate.DriftAdopted {
							return nil
						}
						cardReceiptErr = p.confirmResponseDecision(cfg, withReceiptShard(receipt.EmitOpts{ActionID: receipt.NewActionID(), ParentActionID: actionID, Verdict: config.ActionAllow, Layer: scannerLabelA2ACardDrift, Pattern: "Agent Card baseline accepted", Transport: TransportForward, Method: r.Method, Target: targetURL, RequestID: requestID, Agent: agent}, selectedReceiptShard), r.Context())
						return cardReceiptErr
					}
				}
				cardResult := mcp.ScanAgentCardWithOptions(r.Context(), respBody, sc, cardOpts)
				if delivery, ok := w.(*v3DeliveryWriter); ok && (cardResult.FirstSeen || cardResult.DriftAdopted) {
					delivery.completeCardAcceptance(r.Context())
				}
				if cardReceiptErr != nil {
					p.recordRequiredReceiptBlock(cardReceiptErr, TransportForward)
					writeBlockedError(w, blockInfoFor(blockreason.ReceiptEmissionFailed, receiptEmissionFailedLayer).WithRequestID(requestID), receiptEmissionBlockReason, http.StatusForbidden)
					outcomeStatus, outcomeBytes, outcomeReason = strconv.Itoa(http.StatusForbidden), 0, receiptEmissionFailedLayer
					return
				}
				a2aResult = cardResult.Findings
				a2aResult.Clean = cardResult.Clean
				// Promote card-level findings to the result.
				if !cardResult.Clean {
					if a2aResult.Action == "" {
						a2aResult.Action = cardResult.Action
					}
					if a2aResult.Reason == "" {
						a2aResult.Reason = cardResult.Reason
					}
				}
				if cardResult.DriftAdopted {
					p.logger.LogAnomaly(actx, scannerLabelA2ACardDrift, "a2a: Agent Card descriptive drift adopted", 0)
				}
				// Positive attestation: emit an allow receipt when the card's
				// signature verified against a trusted, origin-scoped key.
				if cardResult.SignatureVerified {
					pattern := "verified key_id=" + cardResult.SignatureKeyID
					p.logger.LogAnomaly(actx, scannerLabelA2ACardSignature, pattern, 0)
					if !p.v3ReceiptsEnabled() {
						signatureReceipt := withReceiptShard(withForwardRedaction(receipt.EmitOpts{
							ActionID:       receipt.NewActionID(),
							ParentActionID: actionID,
							Verdict:        config.ActionAllow,
							Layer:          scannerLabelA2ACardSignature,
							Pattern:        pattern,
							Transport:      "forward",
							Method:         r.Method,
							Target:         targetURL,
							RequestID:      requestID,
							Agent:          agent,
						}), selectedReceiptShard)
						if a2aResponseDecisionBlocks(cfg, a2aResult, false) {
							emitForwardReceipt(signatureReceipt)
						} else if err := p.confirmResponseDecision(cfg, signatureReceipt, r.Context()); err != nil {
							p.recordRequiredReceiptBlock(err, TransportForward)
							writeBlockedError(w, blockInfoFor(blockreason.ReceiptEmissionFailed, receiptEmissionFailedLayer).WithRequestID(requestID), receiptEmissionBlockReason, http.StatusForbidden)
							outcomeStatus, outcomeBytes, outcomeReason = strconv.Itoa(http.StatusForbidden), 0, receiptEmissionFailedLayer
							return
						}
					}
				}
			} else {
				a2aResult = mcp.ScanA2AResponseBody(r.Context(), respBody, sc, &cfg.A2AScanning)
			}
			if a2aResult.ScanError != "" {
				reason := "response scan failed: " + a2aResult.ScanError
				p.logger.LogError(actx, fmt.Errorf("%s", reason))
				emitForwardReceipt(withForwardRedaction(forwardBlockReceiptOpts(ForwardBlockReceiptInput{
					ActionID: actionID, RequestID: requestID, Agent: agent, Method: r.Method, Target: targetURL,
					Layer: "response_scan_error", Pattern: reason, Taint: forwardTaint,
				})))
				p.metrics.RecordBlocked(r.URL.Hostname(), "response_scan_error", time.Since(start), agentLabel)
				writeBlockedError(w,
					blockInfoFor(blockreason.ParseError, "response_scan_error").WithRequestID(requestID),
					"blocked: response scan incomplete", http.StatusServiceUnavailable)
				outcomeStatus = strconv.Itoa(http.StatusServiceUnavailable)
				outcomeBytes = int64(len(respBody))
				outcomeReason = "response_scan_error"
				return
			}
			if !a2aResult.Clean {
				responseFindingKinds = session.MergeFindingKinds(responseFindingKinds, mcp.A2ATaintFindingKinds(a2aResult))
				observeResponseFindings(responseFindingKinds)
				hasFinding = true
				a2aAction := a2aResult.Action
				if a2aAction == "" {
					a2aAction = cfg.A2AScanning.Action
				}
				if cfg.ResponseScanning.Enabled {
					a2aAction = config.StricterAction(cfg.ResponseScanning.Action, a2aAction)
				}
				a2aReason := a2aResult.Reason
				if a2aReason == "" {
					a2aReason = "a2a: response finding"
				}
				p.logger.LogAnomaly(actx, "a2a_response", a2aReason, 0)
				if a2aResultBlocks(cfg, a2aAction, a2aResult) {
					p.metrics.RecordBlocked(r.URL.Hostname(), "a2a_response", time.Since(start), agentLabel)
					emitForwardReceipt(withForwardRedaction(receipt.EmitOpts{
						ActionID:            actionID,
						Verdict:             config.ActionBlock,
						Layer:               "a2a_response",
						Pattern:             a2aReason,
						Transport:           "forward",
						Method:              r.Method,
						Target:              targetURL,
						RequestID:           requestID,
						Agent:               agent,
						SessionTaintLevel:   forwardTaint.Risk.Level.String(),
						SessionContaminated: forwardTaint.Risk.Contaminated,
						RecentTaintSources:  forwardTaint.Risk.Sources,
						SessionTaskID:       forwardTaint.Task.CurrentTaskID,
						SessionTaskLabel:    forwardTaint.Task.CurrentTaskLabel,
						AuthorityKind:       forwardTaint.Authority.String(),
						TaintDecision:       forwardTaint.Result.Decision.String(),
						TaintDecisionReason: forwardTaint.Result.Reason,
						TaskOverrideApplied: forwardTaint.TaskOverrideApplied,
					}))
					writeBlockedError(w,
						blockInfoFor(blockreason.PromptInjection, "a2a_response").WithRequestID(requestID),
						"blocked: "+a2aReason, http.StatusForbidden)
					outcomeStatus = strconv.Itoa(http.StatusForbidden)
					outcomeBytes = int64(len(respBody))
					outcomeReason = "a2a_response"
					return
				}
				evidence := withReceiptShard(receipt.EmitOpts{ActionID: receipt.NewActionID(), ParentActionID: actionID, Verdict: a2aAction, Layer: "a2a_response", Pattern: a2aReason, Transport: TransportForward, Method: r.Method, Target: targetURL, RequestID: requestID, Agent: agent}, selectedReceiptShard)
				if cfg.FlightRecorder.RequireReceipts {
					if err := p.confirmResponseDecision(cfg, evidence, r.Context()); err != nil {
						p.recordRequiredReceiptBlock(err, TransportForward)
						writeBlockedError(w, blockInfoFor(blockreason.ReceiptEmissionFailed, receiptEmissionFailedLayer).WithRequestID(requestID), receiptEmissionBlockReason, http.StatusForbidden)
						outcomeStatus, outcomeBytes, outcomeReason = strconv.Itoa(http.StatusForbidden), 0, receiptEmissionFailedLayer
						return
					}
				} else {
					collectReceiptResponseEvidence(evidence, []context.Context{r.Context()})
				}

			}
		}

		// Response injection scanning: only runs when the scanner feature
		// is enabled. Media policy above always runs when MediaPolicy
		// is enabled, even if response scanning is off.
		var recoveryAssessment scanner.InjectionAssessment
		if sc.ResponseScanningEnabled() && (!fwdAuthenticatedArtifact || structured != nil) {
			scanResult := scanStructuredResponse(r.Context(), sc, cfg, respBody, resp.Request.URL.String(), structured)
			scanResult = retainStructuredShieldScan(preShieldScan, scanResult, respBody, structured)
			recoveryAssessment = scanResult.RecoveryAssessment()
			if structured != nil {
				p.logger.LogAnomaly(actx, structuredResponseLayer, structuredResponseEvidence, 0)
				evidence := withReceiptShard(receipt.EmitOpts{ActionID: receipt.NewActionID(), ParentActionID: actionID, Verdict: config.ActionWarn, Layer: structuredResponseLayer, Pattern: structuredResponseEvidence, Transport: TransportForward, Method: r.Method, Target: targetURL, RequestID: requestID, Agent: agent}, selectedReceiptShard)
				if err := p.confirmResponseDecision(cfg, evidence, r.Context()); err != nil {
					p.recordRequiredReceiptBlock(err, TransportForward)
					writeBlockedError(w, blockInfoFor(blockreason.ReceiptEmissionFailed, receiptEmissionFailedLayer).WithRequestID(requestID), receiptEmissionBlockReason, http.StatusForbidden)
					outcomeStatus, outcomeBytes, outcomeReason = strconv.Itoa(http.StatusForbidden), 0, receiptEmissionFailedLayer
					return
				}
			}

			recordSuppressedResponseScanExempts(p.metrics, scanResult.SuppressedMatches, TransportForward)
			recordDroppedResponseScanMatches(p.metrics, p.logger, actx, scanResult.SuppressedMatches, TransportForward)
			recordObservedCoreResponseMatches(p.metrics, p.logger, actx, scanResult.ObservedCoreMatches, TransportForward)
			if !scanResult.Clean && !scanResult.Failed() {
				responseFindingKinds = session.MergeFindingKinds(responseFindingKinds, responseScanFindingKinds(scanResult))
				observeResponseFindings(responseFindingKinds)
			}

			// Capture observer: record forward response scan verdict for
			// policy replay. Runs AFTER suppression so the recorded
			// finding set matches the post-suppression runtime action.
			{
				fwdRespAction := sc.ResponseAction()
				if fwdRespExempt {
					fwdRespAction = config.ActionWarn
				}
				if scanResult.Clean {
					fwdRespAction = config.ActionAllow
				} else if scanResult.Failed() || (fwdRespAction == config.ActionStrip && (scanResult.TransformedContent == "" || resp.StatusCode == http.StatusPartialContent)) {
					fwdRespAction = config.ActionBlock
				}
				fwdRespAction = responseCaptureAction(scanResult, fwdRespAction)
				p.captureObs.ObserveResponseVerdict(r.Context(), &capture.ResponseVerdictRecord{
					Subsurface:        "response_forward",
					Transport:         "forward",
					SessionID:         captureSessionKey(agent, clientIP),
					SessionIDOriginal: captureSessionKeyOriginal(agent, clientIP),
					RequestID:         requestID,
					ConfigHash:        cfg.CanonicalPolicyHash(),
					Agent:             agent,
					Profile:           id.Profile,
					ActionClass:       captureHTTPActionClass(r.Method),
					Request:           capture.CaptureRequest{Method: r.Method, URL: targetURL},
					TransformKind:     capture.TransformRaw,
					RawFindings:       responseCaptureFindings(scanResult, fwdRespAction),
					EffectiveFindings: responseCaptureFindings(scanResult, fwdRespAction),
					EffectiveAction:   fwdRespAction,
					Outcome:           captureOutcome(fwdRespAction, scanResult.Clean && len(scanResult.WarnedMatches) == 0),
				})
			}
			if scanResult.Failed() {
				reason := "response scan failed: " + scanResult.ScanError
				p.logger.LogError(actx, fmt.Errorf("%s", reason))
				emitForwardReceipt(withForwardRedaction(forwardBlockReceiptOpts(ForwardBlockReceiptInput{
					ActionID: actionID, RequestID: requestID, Agent: agent, Method: r.Method, Target: targetURL,
					Layer: "response_scan_error", Pattern: reason, Taint: forwardTaint,
				})))
				p.metrics.RecordBlocked(r.URL.Hostname(), "response_scan_error", time.Since(start), agentLabel)
				writeBlockedError(w,
					blockInfoFor(blockreason.ParseError, "response_scan_error").WithRequestID(requestID),
					"blocked: response scan incomplete", http.StatusServiceUnavailable)
				outcomeStatus = strconv.Itoa(http.StatusServiceUnavailable)
				outcomeBytes = int64(len(respBody))
				outcomeReason = "response_scan_error"
				return
			}
			if !scanResult.Clean {
				hasFinding = true
				action := sc.ResponseAction()
				// Exempt domains: pin to warn, skip adaptive scoring/upgrade.
				if fwdRespExempt {
					action = config.ActionWarn
				}
				patternNames := make([]string, len(scanResult.Matches))
				for i, match := range scanResult.Matches {
					patternNames[i] = match.PatternName
				}
				bundleRules := responseBundleRules(scanResult.Matches)
				reason := fmt.Sprintf("response injection: %s", strings.Join(patternNames, ", "))

				// Adaptive enforcement: upgrade the response action before the switch.
				// Exempt domains skip upgrade - operator's trust decision overrides escalation.
				originalAction := action
				if forwardRec != nil && !fwdRespExempt {
					_, responseLevel := adaptiveBlockState(forwardRec, adaptiveScopeForHost(r.URL.Hostname()))
					action = decide.UpgradeAction(action, responseLevel, &cfg.AdaptiveEnforcement)
					if action != originalAction {
						setAdaptiveBlockDetail(w, adaptiveAudit{p.logger, clientIP, requestID}, forwardRec, cfg, adaptiveScopeForHost(r.URL.Hostname()), responseScanLayer)
						sessionKey := sessionKeyFor(cfg, agent, clientIP, id.Auth)
						recordAdaptiveUpgrade(p.logger, p.metrics, adaptiveUpgrade{SessionKey: sessionKey, Level: session.EscalationLabel(responseLevel), FromAction: originalAction, ToAction: action, Scanner: responseScanLayer, ClientIP: clientIP, RequestID: requestID})
					}
				}

				if action == config.ActionStrip {
					// Record the zero-point wording observation whether or not the
					// rewrite succeeds: wording in upstream text adds no score.
					// Exempt domains skip it - findings are logged but don't escalate.
					if !fwdRespExempt && forwardRec != nil && cfg.AdaptiveEnforcement.Enabled {
						sessionKey := sessionKeyFor(cfg, agent, clientIP, id.Auth)
						recordAdaptiveSignalForScope(forwardRec, adaptiveScopeForHost(fwdRespHost), upstreamWordingSignal(), &cfg.AdaptiveEnforcement, &cfg.Airlock, decide.EscalationParams{
							Threshold: cfg.AdaptiveEnforcement.EscalationThreshold,
							Logger:    p.logger,
							Metrics:   p.metrics,
							Session:   sessionKey,
							ClientIP:  clientIP,
							RequestID: requestID,
						})
					}
					if scanResult.TransformedContent == "" || resp.StatusCode == http.StatusPartialContent {
						action = config.ActionBlock
					}
				}

				switch action {
				case config.ActionBlock, config.ActionAsk:
					p.logger.LogBlocked(actx, responseScanLayer, reason)
					emitForwardReceipt(withForwardRedaction(forwardBlockReceiptOpts(ForwardBlockReceiptInput{
						ActionID:  actionID,
						RequestID: requestID,
						Agent:     agent,
						Method:    r.Method,
						Target:    targetURL,
						Layer:     responseScanLayer,
						Pattern:   reason,
						Taint:     forwardTaint,
					})))
					p.metrics.RecordBlocked(r.URL.Hostname(), responseScanLayer, time.Since(start), agentLabel)
					writeBlockedError(w,
						blockInfoFor(blockreason.PromptInjection, responseScanLayer).WithRequestID(requestID),
						"blocked: response contains injection", http.StatusForbidden)
					outcomeStatus = strconv.Itoa(http.StatusForbidden)
					outcomeBytes = int64(len(respBody))
					outcomeReason = responseScanLayer
					return
				case config.ActionStrip:
					respBody = []byte(scanResult.TransformedContent)
					// Remove body-derived validators that no longer match the stripped content.
					resp.Header.Del("Etag")
					resp.Header.Del("Content-Md5")
					resp.Header.Del("Digest")
					p.logger.LogResponseScan(actx, config.ActionStrip, len(scanResult.Matches), patternNames, bundleRules)
				default:
					p.logger.LogResponseScan(actx, action, len(scanResult.Matches), patternNames, bundleRules)
				}
				decisionReceipt := withReceiptShard(receipt.EmitOpts{
					ActionID: receipt.NewActionID(), ParentActionID: actionID, Verdict: action,
					Layer: responseScanLayer, Pattern: reason, Transport: TransportForward,
					Method: r.Method, Target: targetURL, RequestID: requestID, Agent: agent,
				}, selectedReceiptShard)
				if !cfg.FlightRecorder.RequireReceipts {
					collectReceiptResponseEvidence(decisionReceipt, []context.Context{r.Context()})
				} else {
					err := p.confirmResponseDecision(cfg, decisionReceipt, r.Context())
					if err != nil {
						p.recordRequiredReceiptBlock(err, TransportForward)
						writeBlockedError(w, blockInfoFor(blockreason.ReceiptEmissionFailed, receiptEmissionFailedLayer).WithRequestID(requestID), receiptEmissionBlockReason, http.StatusForbidden)
						outcomeStatus, outcomeBytes, outcomeReason = strconv.Itoa(http.StatusForbidden), 0, receiptEmissionFailedLayer
						return
					}
				}
			}
		} // end ResponseScanningEnabled

		// Scan passed - now copy upstream headers and write response.
		copyResponseHeaders(w.Header(), resp.Header)
		// The final buffered representation has a known length (including any
		// stripping or redaction). Explicit framing lets the client finish the
		// body before the deferred outcome write. Preserve framing for no-body
		// responses, upstream trailers, and budget-truncated delivery.
		if (cfg.FlightRecorder.RequireReceipts || p.v3ReceiptsEnabled()) && r.Method != http.MethodHead && resp.StatusCode >= http.StatusOK &&
			resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotModified &&
			!responseHasTrailers(resp) &&
			!bufferedBudgetTruncated && (budgetRemaining < 0 || int64(len(respBody)) <= budgetRemaining) {
			w.Header().Del("Transfer-Encoding")
			w.Header().Set("Content-Length", strconv.Itoa(len(respBody)))
		}
		w.WriteHeader(resp.StatusCode)
		n, _ := w.Write(respBody)
		written := int64(n)

		sc.RecordRequest(strings.ToLower(r.URL.Hostname()), int(written))
		_ = resolved.Budget.RecordBytes(written)

		if budgetRemaining >= 0 && written >= budgetRemaining {
			reason := fmt.Sprintf("response truncated at byte budget: %d bytes written", written)
			p.logger.LogAnomaly(actx, "budget_truncated", reason, 0)
			responseBudgetTruncated = true
		}

		duration := time.Since(start)
		p.metrics.RecordAllowed(duration, agentLabel)
		emitForwardAllowReceipt()
		p.logger.LogForwardHTTP(actx, resp.StatusCode, int(written), duration)
		outcomeStatus = strconv.Itoa(resp.StatusCode)
		outcomeBytes = written
		outcomeReason = "complete"
		if responseBudgetTruncated {
			outcomeReason = "budget_truncated"
		}
		// Neutral URL results earn no clean credit from a benign response.
		if structured == nil && forwardRec != nil && cfg.AdaptiveEnforcement.Enabled && !hasFinding && !fwdAuthenticatedArtifact && !result.IsAdaptiveNeutral() && !redirectExempt.Load() && !policyObserved.Load() {
			forwardScope := adaptiveScopeForHost(fwdRespHost)
			recordCleanForAdaptiveScope(forwardRec, forwardScope, &cfg.AdaptiveEnforcement, sc.ResponseScanningEnabled() && !responseBudgetTruncated && !fwdRespExempt && !fwdAuthenticatedArtifact, adaptiveRecoveryContext{
				assessment: recoveryAssessment,
				sessionKey: sessionKeyFor(cfg, agent, clientIP, id.Auth),
				scope:      forwardScope,
				reason:     adaptiveRecoveryClean,
				clientIP:   clientIP,
				requestID:  requestID,
				logger:     p.logger,
				metrics:    p.metrics,
			})
		}
		return
	}

	// No response scanning: copy headers and stream directly for lower latency.
	// This branch runs only when response scanning, Browser Shield, and media
	// policy are ALL disabled, so there is no scan to fail closed on - maxBytes
	// here acts purely as a streaming data-budget cap, and an over-cap body is
	// truncated and reported via the budget_truncated anomaly below. (Whether
	// max_response_mb should remain a silent streaming cap on this no-scan path
	// is a separate backward-compat decision, intentionally left unchanged.)
	copyResponseHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	written, copyErr := httpstream.Copy(w, io.LimitReader(resp.Body, maxBytes))

	// Record data budget for the target domain
	sc.RecordRequest(strings.ToLower(r.URL.Hostname()), int(written))

	// Record bytes for per-agent budget tracking.
	_ = resolved.Budget.RecordBytes(written)
	outcomeStatus = strconv.Itoa(resp.StatusCode)
	outcomeBytes = written
	if copyErr != nil {
		outcomeReason = finishDownloadError(copyErr)
		emitForwardAllowReceipt()
		_ = httpstream.Abort(r.Context(), copyErr)
		return
	}

	// Detect truncated response due to budget exhaustion.
	if budgetRemaining >= 0 && written >= budgetRemaining {
		reason := fmt.Sprintf("response truncated at byte budget: %d bytes written", written)
		p.logger.LogAnomaly(actx, "budget_truncated", reason, 0)
		responseBudgetTruncated = true
	}

	duration := time.Since(start)
	p.metrics.RecordAllowed(duration, agentLabel)
	emitForwardAllowReceipt()
	p.logger.LogForwardHTTP(actx, resp.StatusCode, int(written), duration)
	outcomeStatus = strconv.Itoa(resp.StatusCode)
	outcomeBytes = written
	outcomeReason = "complete"
	if responseBudgetTruncated {
		outcomeReason = "budget_truncated"
	}
	if forwardRec != nil && cfg.AdaptiveEnforcement.Enabled && !hasFinding && !fwdAuthenticatedArtifact && !policyObserved.Load() {
		recordCleanForAdaptiveScope(forwardRec, adaptiveScopeForHost(fwdRespHost), &cfg.AdaptiveEnforcement, false, adaptiveRecoveryContext{})
	}
}

func a2aBodyBlockReason(result mcp.A2AScanResult) blockreason.Reason {
	if len(result.URLFindings) > 0 {
		return reasonFromResult(result.URLFindings[0])
	}
	if len(result.InjectFindings) > 0 {
		return blockreason.PromptInjection
	}
	if len(result.DLPFindings) > 0 {
		return blockreason.DLPMatch
	}
	if result.EntropyFinding != nil {
		return blockreason.BodyEntropy
	}
	return blockreason.ParseError
}

func a2aContentEntropyOptions(host string, cfg *config.Config) mcp.A2AContentEntropyOptions {
	if cfg == nil {
		return mcp.A2AContentEntropyOptions{}
	}
	return mcp.A2AContentEntropyOptions{
		Enabled:    cfg.RequestBodyScanning.ContentEntropyEnabled,
		Action:     cfg.RequestBodyScanning.ContentEntropyAction,
		Threshold:  cfg.RequestBodyScanning.ContentEntropyThreshold,
		MinLength:  cfg.RequestBodyScanning.ContentEntropyMinLength,
		Host:       host,
		Trusted:    cfg.TrustedDomains,
		Exclusions: config.ActiveEntropyExclusionHosts(cfg.RequestBodyScanning.ContentEntropyExclusions, time.Now()),
		Separator:  bodyDLPJoinSeparator,
	}
}

func recordA2AContentEntropyTelemetry(logger *audit.Logger, m *metrics.Metrics, agent string, actx audit.LogContext, action string, result mcp.A2AScanResult) {
	if m != nil && result.EntropyFinding != nil {
		m.RecordBodyEntropy(action, agent)
	}
	if logger == nil || result.EntropyFinding == nil {
		return
	}
	logger.LogBodyScan(actx, scanner.AuditBodyEntropy, action, 1, []string{contentEntropyReason(result.EntropyFinding)})
}

func readForwardBodyForProtocolScan(body io.Reader, contentEncoding string, maxBytes int, trailer http.Header) (wire, inspected []byte, decoded bool, err error) {
	coding, codingErr := responseencoding.ParseRequestCoding([]string{contentEncoding})
	if codingErr != nil {
		return nil, nil, false, fmt.Errorf("request body uses Content-Encoding %q; compressed bodies cannot be scanned", contentEncoding)
	}

	raw, err := io.ReadAll(io.LimitReader(body, int64(maxBytes)+1))
	if err != nil {
		return nil, nil, false, fmt.Errorf("error reading request body: %w", err)
	}
	if len(raw) > maxBytes {
		return nil, nil, false, fmt.Errorf("request body exceeds max_body_bytes (%d)", maxBytes)
	}
	if len(trailer) != 0 {
		return nil, nil, false, fmt.Errorf("request trailers cannot be scanned for secrets")
	}
	if coding == "" {
		return raw, raw, false, nil
	}
	decodedBody, decErr := responseencoding.ReadDecoded(coding, raw, maxBytes)
	if decErr != nil {
		return nil, nil, false, fmt.Errorf("request body uses Content-Encoding %q; compressed bodies cannot be scanned", contentEncoding)
	}
	if len(decodedBody) > maxBytes {
		return nil, nil, false, fmt.Errorf("request body exceeds max_body_bytes (%d)", maxBytes)
	}
	return raw, decodedBody, true, nil
}

// requestPolicyBodyView is the body request policy inspects. A decoded
// content coding supplies the decoded bytes. The forwarded body stays separate.
func requestPolicyBodyView(wire, inspected []byte, decoded bool) []byte {
	if decoded {
		if inspected == nil {
			return []byte{}
		}
		return inspected
	}
	return wire
}

// copyResponseHeaders copies upstream response headers to the client response,
// stripping hop-by-hop headers and Content-Length (which may be stale after
// body truncation or stripping).
func copyResponseHeaders(dst, src http.Header) {
	// X-Pipelock-Receipt is proxy-owned evidence metadata. Preserve only an
	// already-validated proxy value while deleting a value supplied upstream.
	// This function is used immediately before every forward response write.
	recordedReceipt := dst.Get(blockreason.HeaderRecordedReceipt)
	blockreason.StripRecordedReceipt(dst)
	for k, vv := range src {
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
	blockreason.StripRecordedReceipt(dst)
	blockreason.SetRecordedReceipt(dst, recordedReceipt)
	removeHopByHopHeaders(dst)
	dst.Del("Content-Length")
}

// ambiguousForwardRedirectLocation rejects response shapes for which a
// browser could choose a different target from net/http's redirect preflight.
// Empty/absent Location is non-followable and keeps its existing semantics.
func ambiguousForwardRedirectLocation(resp *http.Response) bool {
	switch resp.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
	default:
		return false
	}
	return ambiguousLocationValues(resp.Header.Values("Location"))
}

// ambiguousLocationValues reports whether a response's Location values could
// name different targets to different clients: more than one value, or a value
// with a control, space or backslash character. Absent Location is not
// ambiguous. Issuance of delegated redirect evidence shares this rule.
func ambiguousLocationValues(locations []string) bool {
	if len(locations) > 1 {
		return true
	}
	if len(locations) == 0 {
		return false
	}
	for _, c := range locations[0] {
		if c <= ' ' || c == '\x7f' || c == '\\' {
			return true
		}
	}
	return false
}

// dlpMatchNames extracts pattern names from a slice of DLP matches.
func dlpMatchNames(matches []scanner.TextDLPMatch) []string {
	names := make([]string, 0, len(matches))
	seen := make(map[string]struct{}, len(matches))
	for _, m := range matches {
		if _, ok := seen[m.PatternName]; ok {
			continue
		}
		seen[m.PatternName] = struct{}{}
		names = append(names, m.PatternName)
	}
	return names
}

// responseMatchNames extracts pattern names from a slice of response scanner matches.
func responseMatchNames(matches []scanner.ResponseMatch) []string {
	names := make([]string, len(matches))
	for i, m := range matches {
		names[i] = m.PatternName
	}
	return names
}

// dlpBundleRules extracts bundle provenance from DLP matches.
// Returns nil when no matches originate from a community bundle,
// so the audit logger omits the field for built-in patterns.
func dlpBundleRules(matches []scanner.TextDLPMatch) []audit.BundleRuleHit {
	var hits []audit.BundleRuleHit
	for _, m := range matches {
		if m.Bundle != "" {
			hits = append(hits, audit.BundleRuleHit{
				RuleID:        m.PatternName,
				Bundle:        m.Bundle,
				BundleVersion: m.BundleVersion,
			})
		}
	}
	return hits
}

// responseBundleRules extracts bundle provenance from response scan matches.
// Returns nil when no matches originate from a community bundle.
func responseBundleRules(matches []scanner.ResponseMatch) []audit.BundleRuleHit {
	var hits []audit.BundleRuleHit
	for _, m := range matches {
		if m.Bundle != "" {
			hits = append(hits, audit.BundleRuleHit{
				RuleID:        m.PatternName,
				Bundle:        m.Bundle,
				BundleVersion: m.BundleVersion,
			})
		}
	}
	return hits
}

// hostForURL re-brackets an IPv6 literal so it can be placed in a URL authority.
// net.SplitHostPort strips the brackets, and an unbracketed IPv6 host produces a
// URL that does not parse back to the same authority.
func hostForURL(host string) string {
	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}
