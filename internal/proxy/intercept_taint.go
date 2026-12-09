// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"net/http"
	"sync"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/envelope"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

const interceptTaintPolicyLayer = "taint_policy"

func initInterceptTaint(ic *InterceptContext, r *http.Request) {
	ic.refreshInterceptTaintConfig()
	ic.taintRecorder = ic.Recorder
	if ic.Proxy != nil && ic.Proxy.taintRecorder != nil {
		ic.taintRecorder = ic.Proxy.taintRecorder
	}
	if ic.ActorAuth == envelope.ActorAuthBound && (ic.Proxy == nil || ic.Proxy.taintRecorder == nil) {
		ic.taintTask.subject = "forward:" + ic.Agent
		session.BindTaskSubject(ic.taintRecorder, ic.taintTask.subject)
	} else if ic.Proxy != nil && ic.Proxy.taintRecorder != nil {
		ic.taintTask.subject = sharedTaskSubject(ic.Proxy.taintRecorder)
	}
	ic.taint = ic.evaluateInterceptRequestTaint(r)
}

func (ic *InterceptContext) taintProfileName() string {
	if ic.Profile != "" {
		return ic.Profile
	}
	if ic.Agent != "" && ic.Agent != agentAnonymous {
		return ic.Agent
	}
	return ""
}

// Tunnels pin their scanner and recorder, while taint policy is loaded for
// each request and again before send so an intervening reload can revoke it.
func (ic *InterceptContext) refreshInterceptTaintConfig() {
	if ic.Config == nil {
		return
	}
	ic.taintConfig = ic.Config
	if ic.Proxy == nil {
		return
	}
	if live := ic.Proxy.liveAgentConfig(ic.taintProfileName()); live != nil && live != ic.Config {
		if ic.taintConfigCache == nil {
			ic.taintConfigCache = &interceptTaintConfigCache{}
		}
		ic.taintConfig = ic.taintConfigCache.get(ic.Config, live)
	}
}

func withInterceptTaint(ic *InterceptContext, opts receipt.EmitOpts) receipt.EmitOpts {
	if ic.taintConfig == nil {
		return opts
	}
	applyTaintEvidence(&opts, ic.taint)
	return opts
}

// interceptTaintConfigCache retains only the latest immutable admission/live pair
// for this tunnel. The hybrid is for taint evaluation and observation only;
// receipts and envelopes continue to identify the admission snapshot.
type interceptTaintConfigCache struct {
	mu                         sync.Mutex
	admission, live, effective *config.Config
}

func (c *interceptTaintConfigCache) get(admission, live *config.Config) *config.Config {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.admission != admission || c.live != live {
		c.effective = admission.Clone()
		c.effective.Taint = live.Taint
		if hasHTTPBodyTrustOverrides(admission) || hasHTTPBodyTrustOverrides(live) ||
			hasMCPHTTPEndpoints(admission) || hasMCPHTTPEndpoints(live) {
			c.effective.RequestBodyScanning.MaxBodyBytes = min(taintBodyLimit(admission), taintBodyLimit(live))
		}
		c.admission, c.live = admission, live
	}
	return c.effective
}

type interceptTaintAdmissionOptions struct {
	request     *http.Request
	logContext  audit.LogContext
	actionID    string
	wrapReceipt func(receipt.EmitOpts) receipt.EmitOpts
}

func bufferInterceptRequestBody(ic *InterceptContext, r *http.Request, body *[]byte) []byte {
	var bodyBytes []byte
	if body != nil {
		bodyBytes = *body
	}
	if bodyBytes != nil || ic.taintConfig == nil {
		return bodyBytes
	}
	// Even with request-body scanning disabled, an exact permission or
	// configured MCP HTTP endpoint classification must account for every byte.
	// Reuse the configured request body bound; an oversized body stays unbound
	// and is still forwarded complete if policy allows it.
	if buffered, ok := bufferBoundedRequestBody(r, ic.taintConfig.RequestBodyScanning.MaxBodyBytes); ok {
		bodyBytes = buffered
		if body != nil {
			*body = buffered
		}
	}
	return bodyBytes
}

// admitInterceptTaint evaluates the effective outbound request after scanning
// and internal-header removal, before signatures, receipts, or upstream writes.
func admitInterceptTaint(ic *InterceptContext, w http.ResponseWriter, body *[]byte, opts interceptTaintAdmissionOptions) bool {
	r, actx := opts.request, opts.logContext
	var bodyBytes []byte
	if body != nil {
		bodyBytes = *body
	}
	if shouldBufferBodyForMCPHTTPTaint(ic.taintConfig, r) {
		bodyBytes = bufferInterceptRequestBody(ic, r, body)
	}
	bodyCtx := buildHTTPTaintBodyContextWithIngress(ic.taintConfig, r, ic.taintIngress, bodyBytes)
	decision := ic.evaluateInterceptRequestTaintWithBody(r, bodyCtx)
	if ic.taint.Result.Reason == session.TaskPermissionRequired && ic.taint.Task.CurrentTaskID != decision.Task.CurrentTaskID {
		decision.Result = session.PolicyDecisionResult{Decision: session.PolicyBlock, Reason: session.TaskApprovalStale}
	}
	if decision.Result.Decision == session.PolicyAsk && decision.Result.Reason != session.TaskPermissionRequired &&
		ic.taintConfig != nil && (bodyCtx == nil || !bodyCtx.bodyPresent) &&
		hasCandidateBodyTrustOverride(ic.taintConfig.Taint.TrustOverrides, decision.Risk, decision.ActionRef, decision.LegacyActionRef) {
		bodyBytes = bufferRequestBodyForTaint(r, body, taintBodyLimit(ic.taintConfig))
		bodyCtx = buildHTTPTaintBodyContextWithIngress(ic.taintConfig, r, ic.taintIngress, bodyBytes)
		decision = ic.evaluateInterceptRequestTaintWithBody(r, bodyCtx)
	}
	if decision.Result.Reason == session.TaskPermissionRequired {
		bodyBytes = bufferInterceptRequestBody(ic, r, body)
		ic.taintTask.action = forwardRequestTaskAction(r, bodyBytes)
		bodyCtx = buildHTTPTaintBodyContextWithIngress(ic.taintConfig, r, ic.taintIngress, bodyBytes)
		matched := ic.evaluateInterceptRequestTaintWithBody(r, bodyCtx)
		if matched.Task.CurrentTaskID != decision.Task.CurrentTaskID {
			matched.Result = session.PolicyDecisionResult{Decision: session.PolicyBlock, Reason: session.TaskApprovalStale}
		}
		decision = matched
	}
	ic.taint = decision
	if decision.Result.Decision == session.PolicyAllow {
		return true
	}
	ic.Logger.LogTaintDecision(actx, audit.TaintDecision{
		TaintLevel: decision.Risk.Level.String(), ActionClass: decision.ActionClass.String(),
		Sensitivity: decision.Sensitivity.String(), Authority: decision.Authority.String(),
		Decision: decision.Result.Decision.String(), Reason: decision.Result.Reason,
		SourceURL: decision.Risk.SecurityOriginURL(), SourceKind: decision.Risk.SecurityOriginKind(),
	})
	p := ic.Proxy
	if p == nil {
		p = &Proxy{}
	}
	reason := decision.Result.Reason
	if decision.Result.Decision == session.PolicyAsk {
		ic.taintRequiresReauth = true
		if reason == session.TaskPermissionRequired {
			var detail string
			reason, detail = p.resolveForwardTaskApproval(ic.taintRecorder, ic.taintTask, &ic.taint, ic.Agent)
			if reason == "" {
				return true
			}
			ic.taint.Result = session.PolicyDecisionResult{Decision: session.PolicyBlock, Reason: reason}
			reason += " (" + detail + ")"
		} else {
			var approved bool
			approved, reason = p.resolveTaintAsk(ic.Agent, r.URL.String(), r.Method, reason)
			if approved {
				// Exposure may change while the operator decides. Only a result
				// no stricter than the approved ask may proceed.
				after := ic.evaluateInterceptRequestTaintWithBody(r, bodyCtx)
				switch {
				case after.Result.Decision == session.PolicyBlock:
					reason = after.Result.Reason
				case after.Result.Reason == session.TaskPermissionRequired || after.Task.CurrentTaskID != decision.Task.CurrentTaskID:
					reason = session.TaskApprovalStale
				default:
					ic.taint.Authority = session.AuthorityOperatorOverride
					return true
				}
				ic.taint.Result = session.PolicyDecisionResult{Decision: session.PolicyBlock, Reason: reason}
			}
		}
	}
	remedy := p.nonTaskTaintRefusalRemedy()
	if decision.Result.Reason == session.TaskPermissionRequired {
		remedy = p.taintRefusalRemedy(ic.taintTask)
	}
	setTaintUnavailableHintFor(w, ic.taint.Result.Reason, decision.ActionClass, remedy)
	setTaintUnavailableHintFor(w, reason, decision.ActionClass, remedy)
	refuseInterceptTaint(ic, w, reason, opts)
	return false
}

func writeInterceptTaintRefusal(ic *InterceptContext, w http.ResponseWriter, actx audit.LogContext, reason string) {
	ic.Logger.LogBlocked(actx, interceptTaintPolicyLayer, reason)
	ic.Metrics.RecordTLSRequestBlocked(interceptTaintPolicyLayer)
	writeBlockedError(w, blockInfoFor(blockreason.AuthorityMismatch, interceptTaintPolicyLayer).WithRequestID(ic.RequestID), withTaintHint("blocked: "+reason, w.Header().Get("X-Pipelock-Hint")), http.StatusForbidden)
}

func refuseInterceptTaint(ic *InterceptContext, w http.ResponseWriter, reason string, admission interceptTaintAdmissionOptions) {
	r := admission.request
	opts := receipt.EmitOpts{
		ActionID: admission.actionID, Verdict: config.ActionBlock, Layer: interceptTaintPolicyLayer, Pattern: reason,
		Transport: "intercept", Method: r.Method, Target: r.URL.String(), RequestID: ic.RequestID, Agent: ic.Agent,
	}
	if admission.wrapReceipt != nil {
		opts = admission.wrapReceipt(opts)
	}
	_ = interceptEmitReceipt(ic, opts)
	writeInterceptTaintRefusal(ic, w, admission.logContext, reason)
}

func interceptTaskAdmissionCurrent(ic *InterceptContext) bool {
	switch ic.taint.Result.Reason {
	case session.TaskPermissionGranted, session.TaskApprovalGranted:
		return forwardTaskAdmissionCurrent(ic.taintRecorder, ic.taintTask, ic.taint)
	default:
		return true
	}
}

// recheckInterceptTaint refuses stricter decisions after signing and durable
// intent storage, and otherwise records the decision the request is released
// under. Approval cannot be requested here: retry through admission.
func recheckInterceptTaint(ic *InterceptContext, r *http.Request, body []byte) string {
	if hasHTTPBodyTrustOverrides(ic.taintConfig) || hasMCPHTTPEndpoints(ic.taintConfig) ||
		(ic.Proxy != nil && (hasHTTPBodyTrustOverrides(ic.Proxy.liveAgentConfig(ic.taintProfileName())) || hasMCPHTTPEndpoints(ic.Proxy.liveAgentConfig(ic.taintProfileName())))) {
		ic.refreshInterceptTaintConfig()
	}
	bodyCtx := buildHTTPTaintBodyContextWithIngress(ic.taintConfig, r, ic.taintIngress, body)
	after := ic.evaluateInterceptRequestTaintWithBody(r, bodyCtx)
	if after.Result.Reason == session.TaskPermissionRequired && !ic.taintTask.action.Valid() {
		// Exposure arrived after a clean admission, so the exact action was
		// never bound. Bind it now so an existing exact grant can still match;
		// an unbuffered body yields no action and stays refused.
		ic.taintTask.action = ic.taintTask.lateRequestTaskAction(r, body, taskActionBodyLimit(ic.taintConfig))
		after = ic.evaluateInterceptRequestTaintWithBody(r, bodyCtx)
	}
	// Only admissions bound to a task (an approved ask or an exact grant) go
	// stale on rotation; a fresh allow stands on the new task's own state. A
	// stored grant must still match now, as on the forward path.
	reason := taskTaintRecheckReason(ic.taint, after, ic.taintRequiresReauth)
	if !ic.Proxy.afterHostileOverrideCurrentForProfile(ic.taintProfileName(), after, bodyCtx) ||
		(after.Result.Decision != session.PolicyBlock && !interceptTaskAdmissionCurrent(ic)) {
		reason = session.TaskApprovalStale
	}
	if reason != "" {
		ic.taint = after
		ic.taint.Result = session.PolicyDecisionResult{Decision: session.PolicyBlock, Reason: reason}
		return reason
	}
	// Released: later receipts carry the live exposure and, when an exact
	// grant matched after late exposure, that grant. A required intent
	// receipt already written keeps the admission snapshot.
	ic.taint = releaseTaintDecision(ic.taint, after)
	return ""
}
