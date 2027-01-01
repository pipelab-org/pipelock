// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/capture"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/edition"
	"github.com/luckyPipewrench/pipelock/internal/httpstream"
	"github.com/luckyPipewrench/pipelock/internal/mcp"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

// forwardResponseDelivery is one forward-proxy request at the moment its
// upstream response arrives. Every request-side decision is final by then:
// URL, body and header scanning, policy, taint, effect admission, redirect
// checks, and authenticated-artifact verification. What remains is how the
// response reaches the client, and handleForwardHTTP picks exactly one path:
//
//   - deliverSSE: a text/event-stream response, scanned event by event.
//   - deliverExempt: a response_scanning.exempt_domains host, streamed
//     untouched.
//   - buffered scanning: still inline in handleForwardHTTP.
//   - deliverStream: response scanning, Browser Shield, and media policy are
//     all off, so the body streams under the byte budget.
//
// Each path ends the request. The outcome fields point at variables the
// handler owns: its deferred outcome receipt and response-finding observer
// read them after delivery returns, including when delivery panics, so
// delivery writes through the pointers rather than returning values.
type forwardResponseDelivery struct {
	activity *handlerDecision
	p        *Proxy
	w        http.ResponseWriter
	r        *http.Request
	resp     *http.Response
	cfg      *config.Config
	sc       *scanner.Scanner
	actx     audit.LogContext
	start    time.Time
	id       edition.AgentIdentity
	// budget is the agent's byte budget; delivery records streamed bytes.
	budget edition.BudgetChecker

	actionID     string
	requestID    string
	agent        string
	agentLabel   string
	clientIP     string
	targetURL    string
	receiptShard receipt.EmitOpts
	isA2A        bool

	// Receipt construction shared with the request side. emitForwardReceipt
	// reads the handler's current writer and admission state when called.
	forwardTaint            taintDecision
	forwardAllowReceipt     receipt.EmitOpts
	emitForwardReceipt      func(receipt.EmitOpts)
	withForwardRedaction    func(receipt.EmitOpts) receipt.EmitOpts
	emitForwardAllowReceipt func()
	finishDownloadError     func(error) string

	// Adaptive-enforcement and taint inputs. hasFinding is the request-side
	// value; delivery may set its own copy, which nothing reads afterwards.
	forwardRec              session.Recorder
	observeResponseFindings func([]session.HostileFindingKind)
	hasFinding              bool
	structuralExemption     bool
	redirectExempt          *atomic.Bool
	policyObserved          *atomic.Bool
	authenticatedArtifact   bool

	respHost        string
	respExempt      bool
	configMaxBytes  int64
	maxBytes        int64
	budgetRemaining int64

	outcomeStatus        *string
	outcomeBytes         *int64
	outcomeReason        *string
	sseDelivered         *bool
	responseFindingKinds *[]session.HostileFindingKind
}

// Either writer can replace the origin response. The adaptive writer is
// closer to the client and can also replace a receipt admission refusal.
func (d *forwardResponseDelivery) downstreamResponse() (int, *responseDeliveryWriter) {
	var refusal *responseDeliveryWriter
	w := d.w
	if v3, ok := w.(*v3DeliveryWriter); ok {
		w, refusal = v3.ResponseWriter, v3.forwardRefusal
	}
	if a, ok := w.(*adaptiveRefusalWriter); ok && a.forwardRefusal != nil {
		refusal = a.forwardRefusal
	}
	if refusal != nil {
		return http.StatusForbidden, refusal
	}
	return d.resp.StatusCode, nil
}

// recordProgress keeps the committed status on failure. There is no
// delivery count for a replacement until the response completes.
func (d *forwardResponseDelivery) recordProgress(written int64) {
	status, refusal := d.downstreamResponse()
	if refusal != nil {
		written = -1
	}
	*d.outcomeStatus = strconv.Itoa(status)
	*d.outcomeBytes = written
}

// recordDelivery reports what the downstream writer accepted. It does
// not change the byte counts passed to the budget trackers.
func (d *forwardResponseDelivery) recordDelivery(written int64, duration time.Duration, reason string) {
	status, refusal := d.downstreamResponse()
	if refusal != nil {
		written = refusal.bytes
		if d.r.Method == http.MethodHead {
			// net/http accepts a HEAD response body and discards it.
			written = 0
		}
	}
	d.p.logger.LogForwardHTTP(d.actx, status, written, duration)
	if refusal != nil && refusal.err != nil {
		// The audit counts the partial write. The outcome cannot claim
		// that those bytes left the HTTP buffer.
		written, reason = -1, httpstream.Cancelled
		if d.sseDelivered != nil && *d.sseDelivered {
			reason = receiptReasonSSEStreamCancelled
		}
	}
	*d.outcomeStatus = strconv.Itoa(status)
	*d.outcomeBytes = written
	*d.outcomeReason = reason
}

// deliverSSE streams a text/event-stream response through the SSE scan
// dispatcher. A compressed stream is refused before any byte is released.
func (d *forwardResponseDelivery) deliverSSE() {
	p, w, r, resp, cfg, sc, actx, start := d.p, d.w, d.r, d.resp, d.cfg, d.sc, d.actx, d.start
	id, clientIP, agent, agentLabel := d.id, d.clientIP, d.agent, d.agentLabel
	actionID, requestID, targetURL := d.actionID, d.requestID, d.targetURL
	selectedReceiptShard, isA2A := d.receiptShard, d.isA2A
	forwardTaint, forwardAllowReceipt := d.forwardTaint, d.forwardAllowReceipt
	emitForwardReceipt, withForwardRedaction, emitForwardAllowReceipt := d.emitForwardReceipt, d.withForwardRedaction, d.emitForwardAllowReceipt
	forwardRec, observeResponseFindings, hasFinding := d.forwardRec, d.observeResponseFindings, d.hasFinding
	structuralExemption, redirectExempt, policyObserved := d.structuralExemption, d.redirectExempt, d.policyObserved
	fwdAuthenticatedArtifact, fwdRespHost, fwdRespExempt := d.authenticatedArtifact, d.respHost, d.respExempt
	outcomeStatus, outcomeReason := d.outcomeStatus, d.outcomeReason
	sseDelivered, responseFindingKinds := d.sseDelivered, d.responseFindingKinds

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
				*responseFindingKinds = session.MergeFindingKinds(*responseFindingKinds, observedSSEFindingKinds(err))
				observeResponseFindings(*responseFindingKinds)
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
	sseAction := effectiveSSEAction(cfg, isA2A)
	sseOpts.A2AHoldback = isA2A && sseAction != config.ActionWarn

	// Fail-closed: compressed SSE streams cannot be scanned.
	if IsSSECompressed(resp.Header) {
		msg := "compressed " + sseLayer + " response cannot be scanned"
		p.logger.LogBlocked(actx, sseLayer, msg)
		p.metrics.RecordBlocked(r.URL.Hostname(), sseLayer, time.Since(start), agentLabel)
		emitForwardReceipt(withForwardRedaction(forwardBlockReceiptOpts(ForwardBlockReceiptInput{
			ActionID: actionID, RequestID: requestID, Agent: agent,
			Method: r.Method, Target: targetURL, Layer: sseLayer,
			Pattern: msg, Taint: forwardTaint,
		})))
		writeBlockedError(w,
			blockInfoFor(blockreason.CompressedResponse, sseLayer).WithRequestID(requestID),
			"blocked: "+msg, http.StatusForbidden)
		*outcomeStatus = strconv.Itoa(http.StatusForbidden)
		*outcomeReason = "compressed_sse"
		return
	}
	observeResponseFindings(nil)
	copyResponseHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	flusher, _ := w.(http.Flusher)
	// Count only writes released by the scanner. Keep the original flusher
	// so delivery errors still reach the stream and outcome handlers.
	delivery := &sseTransferWriter{writer: w, flusher: flusher, remaining: d.budgetRemaining}
	defer func() {
		sc.RecordRequest(strings.ToLower(r.URL.Hostname()), int(delivery.written))
		_ = d.budget.RecordBytes(delivery.written)
	}()
	streamErr := DispatchSSEScan(r.Context(), resp.Body, delivery, delivery, sc, sseOpts)
	if err := delivery.finish(r.Context(), streamErr); err != nil {
		d.recordProgress(-1)
		*responseFindingKinds = finishedSSEFindingKinds(r.Context(), *responseFindingKinds, err)
		observeResponseFindings(*responseFindingKinds)
		if errors.Is(err, errSSETransferBudget) {
			duration := time.Since(start)
			d.activity.finish(config.ActionAllow)
			p.metrics.RecordAllowed(duration, agentLabel)
			p.logger.LogAnomaly(actx, scanner.AuditBudgetTruncated, fmt.Sprintf("response truncated at byte budget: %d bytes written", delivery.written), 0)
			d.recordDelivery(delivery.written, duration, scanner.AuditBudgetTruncated)
			emitForwardAllowReceipt()
			abortSSEStream(r.Context(), flusher, err)
			return
		}
		if errors.Is(err, mcp.ErrReceiptRequired) {
			d.activity.finish(config.ActionBlock)
			p.recordRequiredReceiptBlock(err, TransportForward)
			v3Delivery(w).logStreamReceiptBlock(r.Context(), p.logger, actx, err)
			*outcomeReason = receiptEmissionFailedLayer
			_ = httpstream.Abort(r.Context(), err)
			return
		}
		if isNativeCapacityStop(err) {
			d.activity.finish(config.ActionAllow)
			*outcomeReason = nativeCapacityStopReason
			if !p.legacyReceiptsRequired(cfg) {
				emitForwardReceipt(nativeStreamCloseReceipt(forwardAllowReceipt))
			}
			_ = httpstream.Abort(r.Context(), err)
			return
		}
		// Findings and incomplete scans keep their evidence below, even
		// when the client also went away.
		if !IsSSEStreamFinding(err) && !IsSSEStreamScanError(err) {
			// The stream was allowed and released, however it ended.
			d.activity.finish(config.ActionAllow)
			*outcomeReason = sseStreamReason(recordStreamError(r.Context(), p.logger, actx, err))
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
		// GenericSSEScanOptions.OnFinding and return nil. A finding
		// error means the scanner already stopped, so the body must
		// not end as a finished stream.
		if IsSSEStreamScanError(err) {
			reason := "response scan failed: " + err.Error()
			v3Delivery(w).logStreamScanError(p.logger, actx, reason)
			p.metrics.RecordBlocked(r.URL.Hostname(), "response_scan_error", time.Since(start), agentLabel)
			emitForwardReceipt(withForwardRedaction(forwardBlockReceiptOpts(ForwardBlockReceiptInput{
				ActionID: actionID, RequestID: requestID, Agent: agent,
				Method: r.Method, Target: targetURL, Layer: "response_scan_error",
				Pattern: reason, Taint: forwardTaint,
			})))
			// Streaming headers are already committed. Preserve the
			// client-visible status and record the incomplete scan
			// in the outcome reason.
			*outcomeReason = "response_scan_error"
			abortSSEStream(r.Context(), flusher, err)
		} else if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			p.logger.LogError(actx, err)
			*outcomeReason = "sse_stream_cancelled"
		} else if IsSSEStreamFinding(err) && sseAction == config.ActionWarn {
			d.activity.finish(config.ActionAllow)
			p.logger.LogAnomaly(actx, sseLayer, err.Error(), 0)
			*outcomeReason = sseLayer
			abortSSEStream(r.Context(), flusher, err)
		} else {
			p.logger.LogBlocked(actx, sseLayer, err.Error())
			p.metrics.RecordBlocked(r.URL.Hostname(), sseLayer, time.Since(start), agentLabel)
			emitForwardReceipt(withForwardRedaction(forwardBlockReceiptOpts(ForwardBlockReceiptInput{
				ActionID: actionID, RequestID: requestID, Agent: agent,
				Method: r.Method, Target: targetURL, Layer: sseLayer,
				Pattern: err.Error(), Taint: forwardTaint,
			})))
			*outcomeReason = sseLayer
			abortSSEStream(r.Context(), flusher, err)
		}
	} else {
		duration := time.Since(start)
		d.activity.finish(config.ActionAllow)
		p.metrics.RecordAllowed(duration, agentLabel)
		emitForwardAllowReceipt()
		*sseDelivered = true
		d.recordDelivery(delivery.written, duration, "complete")
		if forwardRec != nil && cfg.AdaptiveEnforcement.Enabled && !hasFinding && !fwdAuthenticatedArtifact && !structuralExemption && !redirectExempt.Load() && !policyObserved.Load() {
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
}

// deliverExempt streams a response from a response-scan-exempt host
// byte-for-byte, recording the allow verdict and the bytes against both
// budgets.
func (d *forwardResponseDelivery) deliverExempt() {
	p, w, r, resp, cfg, sc, actx, start := d.p, d.w, d.r, d.resp, d.cfg, d.sc, d.actx, d.start
	id, clientIP, agent, agentLabel := d.id, d.clientIP, d.agent, d.agentLabel
	requestID, targetURL, resolvedBudget := d.requestID, d.targetURL, d.budget
	forwardAllowReceipt, emitForwardReceipt, emitForwardAllowReceipt := d.forwardAllowReceipt, d.emitForwardReceipt, d.emitForwardAllowReceipt
	finishDownloadError, forwardRec, hasFinding := d.finishDownloadError, d.forwardRec, d.hasFinding
	fwdAuthenticatedArtifact, policyObserved := d.authenticatedArtifact, d.policyObserved
	fwdRespHost, configMaxBytes := d.respHost, d.configMaxBytes

	p.logger.LogResponseScanExemptFullTrust(actx, fwdRespHost)
	p.metrics.RecordResponseScanExempt(ExemptReasonDomain, TransportForward)
	copyResponseHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	written, copyErr := httpstream.Copy(w, resp.Body)
	d.recordProgress(written)
	recordResponseScanExemptOverCapUnscanned(p.metrics, p.logger, actx, fwdRespHost, TransportForward, written, configMaxBytes)
	if copyErr != nil {
		*d.outcomeReason = finishDownloadError(copyErr)
		sc.RecordRequest(strings.ToLower(r.URL.Hostname()), int(written))
		_ = resolvedBudget.RecordBytes(written)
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
	_ = resolvedBudget.RecordBytes(written)
	duration := time.Since(start)
	d.activity.finish(config.ActionAllow)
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
	d.recordDelivery(written, duration, streamCloseReason(copyErr, written, configMaxBytes, "complete"))
	if forwardRec != nil && cfg.AdaptiveEnforcement.Enabled && !hasFinding && !fwdAuthenticatedArtifact && !policyObserved.Load() {
		recordCleanForAdaptiveScope(forwardRec, adaptiveScopeForHost(fwdRespHost), &cfg.AdaptiveEnforcement, false, adaptiveRecoveryContext{})
	}
}

// deliverStream streams the response with no scan, capped by the remaining
// byte budget. It runs only when response scanning, Browser Shield, and media
// policy are all disabled.
func (d *forwardResponseDelivery) deliverStream() {
	p, w, r, resp, cfg, sc, actx, start := d.p, d.w, d.r, d.resp, d.cfg, d.sc, d.actx, d.start
	agentLabel, resolvedBudget := d.agentLabel, d.budget
	emitForwardAllowReceipt, finishDownloadError := d.emitForwardAllowReceipt, d.finishDownloadError
	forwardRec, hasFinding, policyObserved := d.forwardRec, d.hasFinding, d.policyObserved
	fwdAuthenticatedArtifact, fwdRespHost := d.authenticatedArtifact, d.respHost
	maxBytes, budgetRemaining := d.maxBytes, d.budgetRemaining
	responseBudgetTruncated := false

	copyResponseHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	written, copyErr := httpstream.Copy(w, io.LimitReader(resp.Body, maxBytes))

	// Record data budget for the target domain
	sc.RecordRequest(strings.ToLower(r.URL.Hostname()), int(written))

	// Record bytes for per-agent budget tracking.
	_ = resolvedBudget.RecordBytes(written)
	d.recordProgress(written)
	if copyErr != nil {
		*d.outcomeReason = finishDownloadError(copyErr)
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
	d.activity.finish(config.ActionAllow)
	p.metrics.RecordAllowed(duration, agentLabel)
	emitForwardAllowReceipt()
	reason := "complete"
	if responseBudgetTruncated {
		reason = "budget_truncated"
	}
	d.recordDelivery(written, duration, reason)
	if forwardRec != nil && cfg.AdaptiveEnforcement.Enabled && !hasFinding && !fwdAuthenticatedArtifact && !policyObserved.Load() {
		recordCleanForAdaptiveScope(forwardRec, adaptiveScopeForHost(fwdRespHost), &cfg.AdaptiveEnforcement, false, adaptiveRecoveryContext{})
	}
}
