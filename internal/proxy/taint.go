// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/edition"
	"github.com/luckyPipewrench/pipelock/internal/envelope"
	"github.com/luckyPipewrench/pipelock/internal/hitl"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

const (
	taintScopeAction = "action"
	taintScopeSource = "source"
	taintScopeTask   = "task"
)

// WithTaintRecorder binds forward, fetch, intercepted HTTP, and WebSocket
// traffic to one invocation-owned recorder. The caller owns its lifetime and
// must not share this proxy between independent invocations.
func WithTaintRecorder(rec session.Recorder) Option {
	if isNilSessionRecorder(rec) {
		rec = nil
	}
	return func(p *Proxy) { p.taintRecorder = rec }
}

// sharedTaskSubject reads the subject an invocation already bound to a shared
// recorder. It never binds one: that subject belongs to the invocation owner.
func sharedTaskSubject(rec session.Recorder) string {
	if state, ok := rec.(interface{ TaskSubject() string }); ok {
		return state.TaskSubject()
	}
	return ""
}

func isNilSessionRecorder(rec session.Recorder) bool {
	if rec == nil {
		return true
	}
	v := reflect.ValueOf(rec)
	switch v.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan, reflect.Interface:
		return v.IsNil()
	default:
		return false
	}
}

type taintDecision struct {
	Risk                 session.SessionRisk
	Task                 session.TaskContext
	ActionClass          session.ActionClass
	Sensitivity          session.ActionSensitivity
	Authority            session.AuthorityKind
	Result               session.PolicyDecisionResult
	ActionRef            string
	LegacyActionRef      string
	AfterHostileRef      string
	AfterHostileOverride bool
	TaskOverrideApplied  bool
}

func responseTaintSessionKey(cfg *config.Config, agent, clientIP string, auth envelope.ActorAuth) string {
	return ceeSessionKey(cfg, agent, clientIP, auth)
}

func (p *Proxy) resolveTaintAsk(agent, target, method, reason string) (bool, string) {
	switch {
	case p.approver == nil:
		return false, reason + " (no HITL approver)"
	case !p.approver.IsTerminal():
		return false, reason + " (HITL stdin is not a terminal)"
	}
	outcome := p.approver.AskOutcome(&hitl.Request{
		Agent:   agent,
		URL:     target,
		Reason:  reason,
		Preview: fmt.Sprintf("%s %s", method, target),
	})
	if outcome == hitl.OutcomeUnavailable {
		return false, reason + " (no HITL approver)"
	}
	return outcome == hitl.OutcomeAllow, reason
}

func observeHTTPResponseTaint(rec session.Recorder, cfg *config.Config, rawURL, contentType, kind string, promptHit bool) {
	var kinds []session.HostileFindingKind
	if promptHit {
		kinds = []session.HostileFindingKind{session.FindingUnattributed}
	}
	observeHTTPResponseFindings(rec, cfg, rawURL, contentType, kind, kinds)
}

func observeHTTPResponseFindings(rec session.Recorder, cfg *config.Config, rawURL, contentType, kind string, kinds []session.HostileFindingKind) {
	observation, ok := httpResponseObservation(rec, cfg, rawURL, contentType, kind, kinds)
	if !ok {
		return
	}
	rec.(session.RiskState).ObserveRisk(observation)
}

func httpResponseObservation(rec session.Recorder, cfg *config.Config, rawURL, contentType, kind string, kinds []session.HostileFindingKind) (session.RiskObservation, bool) {
	if _, ok := rec.(session.RiskState); !ok || cfg == nil || !cfg.Taint.Enabled {
		return session.RiskObservation{}, false
	}
	observation := session.ClassifyHTTPResponseFindings(rawURL, contentType, cfg.Taint.AllowlistedDomains, kinds)
	if cfg.Taint.BalancedTaintPolicy() {
		observation = observation.WithContentFindingsAsWarnings()
	}
	observation.Source.Kind = kind
	observation.MaxSources = cfg.Taint.RecentSources
	return observation, true
}

// responseExposureHolder is implemented by recorders whose task rotation
// carries the exposure of responses still being delivered. Hold records the
// observation and keeps it until release, atomically with respect to rotation.
type responseExposureHolder interface {
	holdResponseExposure(id uint64, observation session.RiskObservation)
	releaseResponseExposure(id uint64)
}

var responseExposureIDs atomic.Uint64

// responseExposureHolds ends a handler's response exposure holds after all of
// the handler's own delivery work. The handler registers its finish as its
// first deferred call, so it runs last: after outcome flushes, receipt
// delivery confirmation and body closes. With receipts off, net/http still
// writes a small buffered tail right after the handler returns; flushing it
// here would change the response framing, so that hand-off is the end of the
// hold. A panicking handler also releases.
type responseExposureHolds struct {
	mu      sync.Mutex
	release []func()
}

func (h *responseExposureHolds) add(release func()) {
	h.mu.Lock()
	h.release = append(h.release, release)
	h.mu.Unlock()
}

func (h *responseExposureHolds) finish() {
	h.mu.Lock()
	release := h.release
	h.release = nil
	h.mu.Unlock()
	for _, fn := range release {
		fn()
	}
}

// A response's source exposure is recorded in the session recorder when the
// response is received, before any response byte is delivered to the client, on
// every path; finding kinds from a buffered scan are recorded before the scanned
// body is delivered; streaming findings are recorded before the affected event
// is released. Exposure remains recorded if a later check blocks delivery.
//
// While the response is being delivered, from its first observation until
// release, a session recorder holds its exposure: a task rotation re-applies
// it under the same lock that clears risk, so no policy decision sees the new
// task without the exposure of a response that is still reaching the client.
// Streams also observe around every client write and flush (OnDelivery) so
// findings and recorders without that hold stay current.
//
// httpResponseFindingObserver shares duplicate suppression across these calls
// and the final observation, so EOF and repeated findings do not fill the bounded
// source history with duplicates. It is safe for concurrent use: the reverse
// path calls it from the scanner goroutine and from the client writer. Call
// release once delivery has ended; later observations record without holding.
func httpResponseFindingObserver(rec session.Recorder, cfg *config.Config, rawURL, contentType, kind string) (observe func([]session.HostileFindingKind), release func()) {
	var mu sync.Mutex
	var observed, released, holding bool
	var observedTask string
	var previous []session.HostileFindingKind
	holder, canHold := rec.(responseExposureHolder)
	id := responseExposureIDs.Add(1)
	observe = func(kinds []session.HostileFindingKind) {
		mu.Lock()
		defer mu.Unlock()
		merged := session.MergeFindingKinds(previous, kinds)
		hold := canHold && !released
		var currentTask string
		if state, ok := rec.(session.TaskContextProvider); ok && !hold {
			currentTask = state.TaskSnapshot().CurrentTaskID
		}
		// A held observation is carried across rotation by the recorder, so
		// only new findings need recording again.
		if observed && currentTask == observedTask && slices.Equal(previous, merged) {
			return
		}
		observation, ok := httpResponseObservation(rec, cfg, rawURL, contentType, kind, merged)
		if !ok {
			return
		}
		if hold {
			holder.holdResponseExposure(id, observation)
			holding = true
		} else {
			rec.(session.RiskState).ObserveRisk(observation)
		}
		observed, previous, observedTask = true, merged, currentTask
	}
	release = func() {
		mu.Lock()
		defer mu.Unlock()
		if released {
			return
		}
		released = true
		if holding {
			holder.releaseResponseExposure(id)
		}
		// Recorders that cannot hold fall back to task comparison after release.
		observedTask = ""
		if state, ok := rec.(session.TaskContextProvider); ok && observed {
			observedTask = state.TaskSnapshot().CurrentTaskID
		}
	}
	return observe, release
}

func evaluateHTTPTaint(cfg *config.Config, rec session.Recorder, method string, parsedURL *url.URL, body bool) taintDecision {
	return evaluateHTTPTaskTaint(cfg, rec, method, parsedURL, body, nil)
}

// requestHasBody reports whether r carries, or may carry, a request body or
// request trailers. Unknown length (chunked or unset) counts as a body so the
// read-method exception cannot be reached by omitting Content-Length.
func requestHasBody(r *http.Request) bool {
	if r == nil {
		return false
	}
	if len(r.TransferEncoding) > 0 || len(r.Trailer) > 0 || r.ContentLength > 0 {
		return true
	}
	return r.ContentLength < 0 && r.Body != nil && r.Body != http.NoBody
}

// unknownLengthBodyWait bounds how long a read-shaped HTTP/2 request waits for
// its first body byte or end of stream before taint classifies it. A client
// that ends the stream with an empty DATA frame sends it right after HEADERS.
const unknownLengthBodyWait = 500 * time.Millisecond

// settleUnknownLengthBody resolves a read-shaped HTTP/2 request or a pinned
// transport handshake POST whose length is unknown. A client may send HEADERS
// without END_STREAM and then end the stream with an empty DATA frame, so the
// server reports an unknown length for a request that carries no body, and
// requestHasBody counts it as one. This waits up to wait for the first body
// byte or end of stream. A stream that ends empty is returned as a bodyless
// request. Data, a read error, or no answer within wait keeps the body, and
// with it the publish classification; any byte already read is replayed to
// later readers.
//
// HTTP/1.1 chunked requests are left alone: they keep counting as bodied.
// Only methods whose class depends on body presence (and pinned transport
// handshake POST routes) are settled.
func settleUnknownLengthBody(r *http.Request, wait time.Duration) *http.Request {
	return settleUnknownLengthHandshakeBody(r, wait, false)
}

func settleUnknownLengthHandshakeBody(r *http.Request, wait time.Duration, confirmedSlackQuery bool) *http.Request {
	if r == nil || r.ProtoMajor < 2 || r.ContentLength >= 0 || len(r.TransferEncoding) > 0 || len(r.Trailer) > 0 ||
		r.Body == nil || r.Body == http.NoBody {
		return r
	}
	switch strings.ToUpper(r.Method) {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
	case http.MethodPost:
		if r.URL == nil || r.URL.User != nil ||
			!confirmedSlackQuery && !session.MatchesTransportHandshakeRoute(r.Method, r.URL.Scheme, transportHandshakeHost(r.URL), r.URL.EscapedPath(), r.URL.RawQuery) {
			return r
		}
	default:
		return r
	}
	body := peekRequestBody(r.Body)
	settled := *r
	if body.await(wait) && len(body.peeked) == 0 && errors.Is(body.err, io.EOF) {
		settled.Body = http.NoBody
		settled.ContentLength = 0
		return &settled
	}
	settled.Body = body
	return &settled
}

type peekResult struct {
	data []byte
	err  error
}

// peekedRequestBody reads one byte of a request body on a separate goroutine
// so the wait for it can be bounded, and replays that read to later readers.
// Reads after a timed-out wait take the pending result first, so the
// underlying body never has two readers.
type peekedRequestBody struct {
	body   io.ReadCloser
	result chan peekResult
	done   bool
	peeked []byte
	err    error
}

func peekRequestBody(body io.ReadCloser) *peekedRequestBody {
	p := &peekedRequestBody{body: body, result: make(chan peekResult, 1)}
	go func() {
		buf := make([]byte, 1)
		n, err := body.Read(buf)
		p.result <- peekResult{data: buf[:n], err: err}
	}()
	return p
}

// await reports whether the peek finished within wait.
func (p *peekedRequestBody) await(wait time.Duration) bool {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case res := <-p.result:
		p.done, p.peeked, p.err = true, res.data, res.err
		return true
	case <-timer.C:
		return false
	}
}

func (p *peekedRequestBody) Read(b []byte) (int, error) {
	if !p.done {
		res := <-p.result
		p.done, p.peeked, p.err = true, res.data, res.err
	}
	if len(p.peeked) > 0 {
		n := copy(b, p.peeked)
		p.peeked = p.peeked[n:]
		return n, nil
	}
	if p.err != nil {
		return 0, p.err
	}
	return p.body.Read(b)
}

func (p *peekedRequestBody) Close() error { return p.body.Close() }

type forwardTaskAction struct {
	subject string
	action  session.TaskAction
	// preSendHeader snapshots the outbound headers before mediation envelope
	// injection adds its own, so an action bound after injection hashes the
	// same headers admission would have bound.
	preSendHeader http.Header
}

// snapshotPreSendHeader records the headers an exact action binds before
// envelope injection changes them. It is a no-op once the action is bound.
func (t *forwardTaskAction) snapshotPreSendHeader(req *http.Request) {
	if t == nil || req == nil || t.action.Valid() {
		return
	}
	t.preSendHeader = req.Header.Clone()
}

// lateRequestTaskAction binds the exact action for a request whose exposure
// arrived after admission, on the same header basis admission uses. When no
// scanner buffer exists, it reads the complete body envelope signing retained,
// bounded by limit; an incomplete or over-limit body yields no action.
func (t *forwardTaskAction) lateRequestTaskAction(req *http.Request, body []byte, limit int) session.TaskAction {
	if body == nil {
		body = retainedRequestBody(req, limit)
	}
	if t.preSendHeader == nil {
		return forwardRequestTaskAction(req, body)
	}
	basis := *req
	basis.Header = t.preSendHeader
	return forwardRequestTaskAction(&basis, body)
}

// retainedRequestBody returns the complete request body a buffering stage
// kept for replay through GetBody, such as envelope signing with request body
// scanning off. It returns nil when no complete copy within limit exists, so
// the action binder keeps refusing that body.
func retainedRequestBody(req *http.Request, limit int) []byte {
	if req == nil || req.GetBody == nil || req.Body == nil || req.Body == http.NoBody || limit <= 0 {
		return nil
	}
	rc, err := req.GetBody()
	if err != nil {
		return nil
	}
	defer func() { _ = rc.Close() }()
	data, err := io.ReadAll(io.LimitReader(rc, int64(limit)+1))
	if err != nil || len(data) > limit {
		return nil
	}
	if req.ContentLength >= 0 && int64(len(data)) != req.ContentLength {
		return nil
	}
	return data
}

// transportHandshakeHost returns the bare hostname only for the pinned default
// HTTPS port (omitted or 443). Non-default ports preserve host:port so
// MatchesTransportHandshakeRoute rejects them fail-closed.
func transportHandshakeHost(u *url.URL) string {
	if u == nil {
		return ""
	}
	if port := u.Port(); port != "" && port != "443" {
		return u.Host
	}
	return u.Hostname()
}

type httpTaintEvalOptions struct {
	automaticRedirect   bool
	confirmedSlackQuery bool
	bodyCtx             *httpTaintBodyContext
}

func evaluateHTTPTaskTaint(cfg *config.Config, rec session.Recorder, method string, parsedURL *url.URL, body bool, task *forwardTaskAction) taintDecision {
	return evaluateHTTPActionTaint(cfg, rec, method, parsedURL, body, task, false)
}

func evaluateHTTPActionTaint(cfg *config.Config, rec session.Recorder, method string, parsedURL *url.URL, body bool, task *forwardTaskAction, automaticRedirect bool) taintDecision {
	return classifyHTTPActionTaint(cfg, rec, method, parsedURL, body, task, httpTaintEvalOptions{
		automaticRedirect: automaticRedirect,
	})
}

func evaluateHTTPRequestTaint(cfg *config.Config, rec session.Recorder, req *http.Request, body []byte, task *forwardTaskAction, automaticRedirect bool) taintDecision {
	if req == nil {
		return classifyHTTPActionTaint(cfg, rec, "", nil, false, task, httpTaintEvalOptions{automaticRedirect: automaticRedirect})
	}
	bodyCtx := buildHTTPTaintBodyContext(cfg, req, body)
	if bodyCtx != nil && body != nil {
		bodyCtx.rawBody = body
		bodyCtx.bodyPresent = true
	}
	return classifyHTTPActionTaint(cfg, rec, req.Method, req.URL, requestHasBody(req) || len(body) > 0, task, httpTaintEvalOptions{
		automaticRedirect: automaticRedirect,
		bodyCtx:           bodyCtx,
	})
}

func evaluateHTTPTaskTaintWithBody(cfg *config.Config, rec session.Recorder, method string, parsedURL *url.URL, body bool, task *forwardTaskAction, bodyCtx *httpTaintBodyContext) taintDecision {
	return classifyHTTPActionTaint(cfg, rec, method, parsedURL, body, task, httpTaintEvalOptions{
		bodyCtx: bodyCtx,
	})
}

func classifyHTTPTaskTaintWithBody(cfg *config.Config, rec session.Recorder, method string, parsedURL *url.URL, body bool, task *forwardTaskAction, confirmedSlackQuery bool, bodyCtx *httpTaintBodyContext) taintDecision {
	return classifyHTTPActionTaint(cfg, rec, method, parsedURL, body, task, httpTaintEvalOptions{
		confirmedSlackQuery: confirmedSlackQuery,
		bodyCtx:             bodyCtx,
	})
}

func classifyHTTPActionTaint(cfg *config.Config, rec session.Recorder, method string, parsedURL *url.URL, body bool, task *forwardTaskAction, opts httpTaintEvalOptions) taintDecision {
	decision := taintDecision{
		ActionClass: session.ActionClassRead,
		Sensitivity: session.SensitivityNormal,
		Authority:   session.AuthorityUserBroad,
		Result:      session.PolicyDecisionResult{Decision: session.PolicyAllow, Reason: "taint_disabled"},
	}
	if cfg == nil || !cfg.Taint.Enabled || parsedURL == nil {
		return decision
	}

	// Read risk first as the HTTP evaluator always has; a task snapshot then
	// replaces it, so MCP classification and policy see one consistent state.
	if rs, ok := rec.(session.RiskState); ok {
		decision.Risk = rs.RiskSnapshot()
	}
	var matched bool
	if state, ok := rec.(session.TaskPermissionState); ok && task != nil {
		decision.Risk, decision.Task, matched = state.TaskPolicySnapshot(task.subject, task.action)
	} else if tp, ok := rec.(session.TaskContextProvider); ok {
		decision.Task = tp.TaskSnapshot()
	}

	var (
		classifiedConfident bool
		mcpClassified       bool
		mcpClass            mcpHTTPClassification
		legacyRef           string
	)
	if opts.bodyCtx != nil && opts.bodyCtx.req != nil && !opts.bodyCtx.hasTrailer && opts.bodyCtx.bodyPresent {
		mcpClass, mcpClassified = classifyMCPHTTPRequest(cfg, opts.bodyCtx.req, opts.bodyCtx.rawBody, decision.Risk, opts.automaticRedirect)
	}
	if mcpClassified {
		decision.ActionClass = mcpClass.Class
		decision.Sensitivity = mcpClass.Sensitivity
		decision.ActionRef = mcpClass.ActionRef
		legacyRef = mcpClass.ActionRef
		decision.LegacyActionRef = legacyRef
		classifiedConfident = mcpClass.Confident
	} else {
		classificationQuery := parsedURL.RawQuery
		if opts.confirmedSlackQuery {
			classificationQuery = ""
		}
		classified := session.ClassifyHTTPActionWithOptions(method, parsedURL.Path, cfg.Taint.ProtectedPaths, cfg.Taint.ElevatedPaths, session.ClassificationOptions{
			FailSafe:    cfg.Taint.FailSafeClassification,
			RequestBody: body,
			Scheme:      parsedURL.Scheme,
			Host:        transportHandshakeHost(parsedURL),
			EscapedPath: parsedURL.EscapedPath(),
			RawQuery:    classificationQuery,
			HasUserinfo: parsedURL.User != nil,
		})
		decision.ActionClass = classified.Class
		if cfg.Taint.MatchesMCPHTTPEndpoint(parsedURL) {
			decision.ActionClass = session.ActionClassPublish
		}
		decision.Sensitivity = classified.Sensitivity
		decision.ActionRef = httpActionRef(decision.ActionClass, method, parsedURL)
		legacyRef = decision.ActionRef
		if host := strings.ToLower(parsedURL.Host); host != canonicalActionRefHost(strings.ToLower(parsedURL.Scheme), parsedURL) {
			legacyRef = formatHTTPActionRef(decision.ActionClass, method, parsedURL, host)
		}
		decision.LegacyActionRef = legacyRef
		classifiedConfident = classified.Confident
	}
	decision.Result = session.PolicyMatrix{Profile: cfg.Taint.Policy}.EvaluateWithOptions(
		decision.Risk.Level, decision.ActionClass, decision.Sensitivity, decision.Authority,
		session.PolicyEvaluateOptions{
			FailSafeClassification:  cfg.Taint.FailSafeClassification,
			ClassificationConfident: classifiedConfident,
			CheckTaskPermission:     task != nil,
			TaskPermissionMatched:   matched,
		},
	)
	afterHostileEligible := !opts.automaticRedirect && parsedURL.User == nil
	afterHostileRef := httpAfterHostileActionRef(decision.ActionClass, method, parsedURL)
	if mcpClassified {
		afterHostileRef = mcpClass.ExactAfterHostileRef
	}
	matchAfterHostile := func(now time.Time) bool {
		if !afterHostileEligible {
			return false
		}
		if mcpClassified {
			return afterHostileRef != "" && cfg.Taint.AllowsActionAfterHostile(afterHostileRef, now)
		}
		return matchAfterHostileHTTPAction(cfg, afterHostileRef, legacyRef, now)
	}
	switch decision.Result.Reason {
	case session.TaskPermissionRequired:
		if matchAfterHostile(time.Now()) {
			decision.Result = session.PolicyDecisionResult{Decision: session.PolicyAllow, Reason: session.TaintTrustOverrideAfterHostile}
			decision.AfterHostileOverride = true
			decision.AfterHostileRef = afterHostileRef
		}
		return decision
	case session.TaskPermissionGranted:
		return decision
	}
	if tp, ok := rec.(session.TaskContextProvider); ok {
		overrides := tp.RuntimeTrustOverrides()
		var runtimeMatched bool
		if mcpClassified {
			runtimeMatched = runtimeTrustOverrideAppliesAll(overrides, decision.Task, decision.Risk, mcpClass.OverrideRefs)
		} else {
			runtimeMatched = runtimeTrustOverrideApplies(overrides, decision.Task, decision.Risk, decision.ActionRef) ||
				(legacyRef != decision.ActionRef && runtimeTrustOverrideApplies(overrides, decision.Task, decision.Risk, legacyRef))
		}
		if runtimeMatched {
			decision.Result = session.PolicyDecisionResult{Decision: session.PolicyAllow, Reason: "taint_runtime_task_override"}
			decision.TaskOverrideApplied = true
			return decision
		}
	}
	var configOverrideMatched bool
	if mcpClassified {
		configOverrideMatched = trustOverrideAppliesAll(cfg.Taint.TrustOverrides, decision.Risk, mcpClass.OverrideRefs)
	} else {
		configOverrideMatched = trustOverrideAppliesWithBody(cfg.Taint.TrustOverrides, decision.Risk, decision.ActionRef, legacyRef, opts.bodyCtx)
	}
	if configOverrideMatched {
		decision.Result = session.PolicyDecisionResult{Decision: session.PolicyAllow, Reason: "taint_trust_override"}
	} else if afterHostileEligible &&
		decision.Risk.Level < session.TaintExternalHostile &&
		decision.Result.Decision != session.PolicyAllow &&
		decision.Result.Decision != session.PolicyWarn &&
		matchAfterHostile(time.Now()) {
		decision.Result = session.PolicyDecisionResult{Decision: session.PolicyAllow, Reason: "taint_trust_override"}
		decision.AfterHostileOverride = true
		decision.AfterHostileRef = afterHostileRef
	}
	if httpEffectUnknownAfterUntrusted(cfg, method, body, mcpClassified, parsedURL, opts, decision) {
		// The request carries bytes to the provider; what the provider does with
		// them is not something Pipelock can see. Keep the publish-derived
		// references so explicit overrides and the hostile task check match as
		// before, and report the effect as unknown.
		decision.ActionClass = session.ActionClassUnknown
		decision.Result = session.PolicyDecisionResult{Decision: session.PolicyAllow, Reason: session.TaintHTTPEffectUnknownReason}
	}
	return decision
}

// httpEffectUnknownAfterUntrusted reports whether a balanced-profile publish
// hold rests only on request shape. RFC 9110 leaves a POST's effect to the
// target resource and defines GET, HEAD, OPTIONS and TRACE as safe; the IETF
// QUERY method draft (draft-ietf-httpbis-safe-method-w-body) defines QUERY as
// safe. A body on those methods does not establish a write. PUT, PATCH and DELETE keep
// their defined state-changing meaning and stay held, as do configured
// protected or elevated paths, MCP endpoints and classified MCP calls,
// automatic redirects, and every decision other than the ordinary
// untrusted-exposure publish hold. Hostile exposure is governed separately.
func httpEffectUnknownAfterUntrusted(cfg *config.Config, method string, body, mcpClassified bool, parsedURL *url.URL, opts httpTaintEvalOptions, decision taintDecision) bool {
	if !body || mcpClassified || opts.automaticRedirect || !cfg.Taint.BalancedTaintPolicy() ||
		cfg.Taint.MatchesMCPHTTPEndpoint(parsedURL) ||
		decision.ActionClass != session.ActionClassPublish ||
		decision.Sensitivity != session.SensitivityNormal ||
		decision.Risk.Level != session.TaintExternalUntrusted ||
		decision.Result.Reason != session.TaintExternalPublishAfterUntrustedReason {
		return false
	}
	switch strings.ToUpper(method) {
	case http.MethodPost, http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace, session.HTTPMethodQuery:
		return true
	default:
		return false
	}
}

// bodyOverrideMayDecide reports whether a body-constrained trust override
// could still change this decision once the body is read: an ordinary ask, or
// a balanced effect-unknown allow that a matching operator override should
// decide and record instead.
func bodyOverrideMayDecide(decision taintDecision) bool {
	return (decision.Result.Decision == session.PolicyAsk && decision.Result.Reason != session.TaskPermissionRequired) ||
		decision.Result.Reason == session.TaintHTTPEffectUnknownReason
}

// forwardRequestTaskAction binds the emitted URL, end-to-end headers, and
// body. Unbuffered bodies and trailers cannot satisfy an exact permission.
func forwardRequestTaskAction(req *http.Request, body []byte) session.TaskAction {
	if len(req.Trailer) > 0 || (req.Body != nil && req.Body != http.NoBody && body == nil) {
		return session.TaskAction{}
	}
	h := sha256.New()
	if err := req.Header.Write(h); err != nil {
		return session.TaskAction{}
	}
	_, _ = h.Write([]byte("\r\n"))
	_, _ = h.Write(body)
	return session.TaskAction{Method: req.Method, Destination: req.URL.String(), Digest: hex.EncodeToString(h.Sum(nil))}
}

func (p *Proxy) resolveForwardTaskApproval(rec session.Recorder, task forwardTaskAction, decision *taintDecision, agent string) (string, string) {
	outcome := hitl.OutcomeUnavailable
	if !task.action.Valid() {
		return "task_action_unavailable", "the complete outbound request could not be bound for approval"
	}
	if p.approver != nil {
		outcome = p.approver.AskOutcome(&hitl.Request{
			Agent:        agent,
			URL:          task.action.Destination,
			Reason:       session.TaskPermissionRequired + " (SHA-256 " + task.action.Digest + ")",
			Preview:      task.action.Method + " " + task.action.Destination,
			Confirmation: session.TaskApprovalConfirmation(),
		})
	}
	if outcome != hitl.OutcomeAllow {
		reason, detail := session.TaskApprovalRefusal(outcome)
		// Name the task POST only when that route can actually install a grant.
		// A token alone still returns 503 while session profiling is off.
		if p.taintRefusalRemedy(task) == session.TaintRemedyOperatorGrant {
			detail += "; an operator can grant this action using POST /api/v1/sessions/{key}/task; digest " + task.action.Digest
		}
		return reason, detail
	}
	if tp, ok := rec.(session.TaskContextProvider); ok && tp.TaskSnapshot().CurrentTaskID != decision.Task.CurrentTaskID {
		return session.TaskApprovalStale, "the task changed while approval was pending"
	}
	decision.Authority = session.AuthorityOperatorOverride
	decision.Result = session.PolicyDecisionResult{Decision: session.PolicyAllow, Reason: session.TaskApprovalGranted}
	return "", ""
}

func forwardTaskAdmissionCurrent(rec session.Recorder, task forwardTaskAction, decision taintDecision) bool {
	state, ok := rec.(session.TaskPermissionState)
	if !ok {
		return decision.Result.Reason != session.TaskPermissionGranted
	}
	_, current, matched := state.TaskPolicySnapshot(task.subject, task.action)
	return current.CurrentTaskID == decision.Task.CurrentTaskID && (decision.Result.Reason != session.TaskPermissionGranted || matched)
}

func matchAfterHostileHTTPAction(cfg *config.Config, canonicalRef, rawRef string, now time.Time) bool {
	if cfg.Taint.AllowsActionAfterHostile(canonicalRef, now) {
		return true
	}
	return rawRef != "" && rawRef != canonicalRef && cfg.Taint.AllowsActionAfterHostile(rawRef, now)
}

func httpAfterHostileActionRef(action session.ActionClass, method string, parsedURL *url.URL) string {
	if parsedURL == nil {
		return httpActionRef(action, method, nil)
	}
	scheme := strings.ToLower(parsedURL.Scheme)
	host := strings.ToLower(parsedURL.Host)
	if port := parsedURL.Port(); (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		hostname := strings.ToLower(parsedURL.Hostname())
		if strings.Contains(hostname, ":") {
			host = "[" + hostname + "]"
		} else {
			host = hostname
		}
	}
	requestURI := parsedURL.RequestURI()
	if requestURI == "" {
		requestURI = "/"
	}
	return fmt.Sprintf(
		"%s:%s:%s://%s%s",
		strings.ToLower(action.String()),
		strings.ToLower(method),
		scheme,
		host,
		requestURI,
	)
}

func httpActionRef(action session.ActionClass, method string, parsedURL *url.URL) string {
	if parsedURL == nil {
		return fmt.Sprintf("%s:%s", strings.ToLower(action.String()), strings.ToLower(method))
	}
	return formatHTTPActionRef(action, method, parsedURL, canonicalActionRefHost(strings.ToLower(parsedURL.Scheme), parsedURL))
}

func formatHTTPActionRef(action session.ActionClass, method string, parsedURL *url.URL, host string) string {
	requestURI := parsedURL.RequestURI()
	if requestURI == "" {
		requestURI = "/"
	}
	return fmt.Sprintf(
		"%s:%s:%s://%s%s",
		strings.ToLower(action.String()),
		strings.ToLower(method),
		strings.ToLower(parsedURL.Scheme),
		host,
		requestURI,
	)
}

// canonicalActionRefHost strips the redundant default port (:443 for https,
// :80 for http) so TLS-intercepted URLs (which carry :443 from CONNECT) match
// the same action_match expressions as forward-proxy URLs. Non-default ports
// are preserved verbatim.
func canonicalActionRefHost(scheme string, u *url.URL) string {
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		hostname := strings.ToLower(u.Hostname())
		if strings.Contains(hostname, ":") {
			return "[" + hostname + "]"
		}
		return hostname
	}
	return strings.ToLower(u.Host)
}

// liveAgentConfig returns the live config for profile from the active edition
// so named-agent reloads and release rechecks never substitute the global
// config's taint policy for an agent's own policy. When no edition is installed
// (or a unit test swaps cfgPtr directly on a profile-less edition without
// Reload), it falls back to CurrentConfig().
func (p *Proxy) liveAgentConfig(profile string) *config.Config {
	if p == nil {
		return nil
	}
	if profile == "" || profile == agentAnonymous {
		profile = edition.ProfileDefault
	}
	if snap := p.editionPtr.Load(); snap != nil && snap.Edition != nil {
		if resolved, found := snap.LookupProfile(profile); resolved != nil && resolved.Config != nil {
			if len(snap.KnownProfiles()) > 0 || (found && profile != edition.ProfileDefault) {
				return resolved.Config
			}
		}
	}
	return p.CurrentConfig()
}

// splitHTTPActionRef splits an HTTP actionRef or action_match pattern around
// the scheme ("https://" or "http://") at the URL boundary (before any path,
// query, or fragment) into prefix, lowercased scheme, authority (host[:port]),
// and remaining path/query/fragment.
func splitHTTPActionRef(s string) (prefix, scheme, authority, rest string, ok bool) {
	lower := strings.ToLower(s)
	bestIdx := -1
	bestScheme := ""
	bestLen := 0
	for _, candidate := range []struct {
		name   string
		marker string
	}{
		{name: "https", marker: "https://"},
		{name: "http", marker: "http://"},
	} {
		idx := strings.Index(lower, candidate.marker)
		if idx >= 0 && (bestIdx < 0 || idx < bestIdx) {
			bestIdx = idx
			bestScheme = candidate.name
			bestLen = len(candidate.marker)
		}
	}
	if bestIdx < 0 || strings.ContainsAny(s[:bestIdx], "/?#") {
		return "", "", "", "", false
	}
	authStart := bestIdx + bestLen
	tail := s[authStart:]
	authEnd := strings.IndexAny(tail, "/?#")
	if authEnd < 0 {
		authEnd = len(tail)
	}
	return s[:bestIdx], bestScheme, tail[:authEnd], tail[authEnd:], true
}

// splitAuthorityHostPort splits a host[:port] authority while keeping brackets
// on IPv6 literals intact.
func splitAuthorityHostPort(authority string) (host, port string) {
	if strings.HasPrefix(authority, "[") {
		if end := strings.IndexByte(authority, ']'); end >= 0 {
			if end+1 < len(authority) && authority[end+1] == ':' {
				return authority[:end+1], authority[end+2:]
			}
			return authority, ""
		}
		return authority, ""
	}
	if colon := strings.LastIndexByte(authority, ':'); colon >= 0 {
		return authority[:colon], authority[colon+1:]
	}
	return authority, ""
}

// actionRefMatchesPattern matches an actionRef against an action_match wildcard
// pattern while keeping explicit default-port constraints (:443 for https, :80
// for http) separate from host wildcards. A pattern such as
// "publish:post:https://*:443/api/graphql" matches requests on the omitted or
// explicit default port 443 and rejects explicit non-default ports such as
// ":8443".
func actionRefMatchesPattern(actionRef, pattern string) bool {
	patPrefix, patScheme, patAuthority, patRest, patOK := splitHTTPActionRef(pattern)
	if patOK {
		defaultPort := ":80"
		defaultPortNum := "80"
		if patScheme == "https" {
			defaultPort = ":443"
			defaultPortNum = "443"
		}
		if len(patAuthority) > len(defaultPort) && strings.HasSuffix(patAuthority, defaultPort) {
			hostPattern := patAuthority[:len(patAuthority)-len(defaultPort)]
			refPrefix, refScheme, refAuthority, refRest, refOK := splitHTTPActionRef(actionRef)
			if !refOK || refScheme != patScheme {
				return false
			}
			refHost, refPort := splitAuthorityHostPort(refAuthority)
			if refHost == "" || (refPort != "" && refPort != defaultPortNum) {
				return false
			}
			return wildcardMatch(refPrefix, patPrefix) &&
				wildcardMatch(refHost, hostPattern) &&
				wildcardMatch(refRest, patRest)
		}
	}
	return wildcardMatch(actionRef, pattern)
}

func overrideMatchesAnyRef(override config.TaintTrustOverride, risk session.SessionRisk, actionRef, legacyRef string) bool {
	if overrideMatches(override, risk, actionRef) {
		return true
	}
	return legacyRef != "" && legacyRef != actionRef && overrideMatches(override, risk, legacyRef)
}

func trustOverrideApplies(overrides []config.TaintTrustOverride, risk session.SessionRisk, actionRef string) bool {
	return trustOverrideAppliesWithBody(overrides, risk, actionRef, actionRef, nil)
}

func trustOverrideAppliesWithBody(overrides []config.TaintTrustOverride, risk session.SessionRisk, actionRef, legacyRef string, bodyCtx *httpTaintBodyContext) bool {
	now := time.Now().UTC()
	for _, override := range overrides {
		if override.AfterHostile {
			continue
		}
		if !override.ExpiresAt.IsZero() && override.ExpiresAt.Before(now) {
			continue
		}
		if !overrideMatchesAnyRef(override, risk, actionRef, legacyRef) {
			continue
		}
		if !taintOverrideBodyMatches(override, bodyCtx) {
			continue
		}
		return true
	}
	return false
}

func hasCandidateBodyTrustOverride(overrides []config.TaintTrustOverride, risk session.SessionRisk, actionRef, legacyRef string) bool {
	now := time.Now().UTC()
	for _, override := range overrides {
		if override.AfterHostile || !override.HasHTTPBodyConstraints() {
			continue
		}
		if !override.ExpiresAt.IsZero() && override.ExpiresAt.Before(now) {
			continue
		}
		if overrideMatchesAnyRef(override, risk, actionRef, legacyRef) {
			return true
		}
	}
	return false
}

func overrideMatches(override config.TaintTrustOverride, risk session.SessionRisk, actionRef string) bool {
	switch override.Scope {
	case taintScopeAction:
		if override.ActionMatch == "" || !actionRefMatchesPattern(actionRef, override.ActionMatch) {
			return false
		}
		if override.SourceMatch != "" && !riskSourceMatches(risk, override.SourceMatch) {
			return false
		}
		return true
	case taintScopeSource:
		if override.SourceMatch == "" || !riskSourceMatches(risk, override.SourceMatch) {
			return false
		}
		if override.ActionMatch != "" && !actionRefMatchesPattern(actionRef, override.ActionMatch) {
			return false
		}
		return true
	default:
		return false
	}
}

func runtimeTrustOverrideApplies(overrides []session.TrustOverride, task session.TaskContext, risk session.SessionRisk, actionRef string) bool {
	now := time.Now().UTC()
	for _, override := range overrides {
		if override.Scope != taintScopeTask {
			continue
		}
		if override.TaskID == "" || override.TaskID != task.CurrentTaskID {
			continue
		}
		if !override.ExpiresAt.IsZero() && override.ExpiresAt.Before(now) {
			continue
		}
		if override.ActionMatch != "" && !actionRefMatchesPattern(actionRef, override.ActionMatch) {
			continue
		}
		if override.SourceMatch != "" && !riskSourceMatches(risk, override.SourceMatch) {
			continue
		}
		return true
	}
	return false
}

func riskSourceMatches(risk session.SessionRisk, pattern string) bool {
	return wildcardMatch(risk.SecurityOriginURL(), pattern)
}

func wildcardMatch(value, pattern string) bool {
	if value == "" || pattern == "" {
		return false
	}
	if matched, err := path.Match(pattern, value); err == nil && matched {
		return true
	}
	if !strings.Contains(pattern, "*") {
		return value == pattern
	}
	parts := strings.Split(pattern, "*")
	pos := 0
	for i, part := range parts {
		if part == "" {
			continue
		}
		idx := strings.Index(value[pos:], part)
		if idx < 0 {
			return false
		}
		if i == 0 && !strings.HasPrefix(pattern, "*") && idx != 0 {
			return false
		}
		pos += idx + len(part)
	}
	if !strings.HasSuffix(pattern, "*") && parts[len(parts)-1] != "" && !strings.HasSuffix(value, parts[len(parts)-1]) {
		return false
	}
	return true
}

// taintAdmission is the decision a request was admitted under and whether
// that admission relied on operator reauthorization.
type taintAdmission struct {
	decision           taintDecision
	reauthorized       bool
	ingress            httpTaintIngress
	ingressHasTrailers bool
}

// forwardPreSendTaintRecheck re-evaluates taint for a forward request whose
// admission was decided before a required receipt wait. It returns the live
// decision and a refusal reason when that decision is stricter than the
// admitted one: a block; a new ask on a request admitted without approval; a
// task-permission requirement no current exact grant satisfies (a one-time
// approval of this exact action still covers it); or a task change for an
// admission bound to its task. Approval cannot be requested at this point.
func forwardPreSendTaintRecheck(cfg *config.Config, rec session.Recorder, outReq *http.Request, body []byte, task *forwardTaskAction, admission taintAdmission) (taintDecision, string) {
	bodyCtx := buildHTTPTaintBodyContextWithIngress(cfg, outReq, admission.ingress, body)
	if bodyCtx != nil && admission.ingressHasTrailers {
		bodyCtx.hasTrailer = true
	}
	after := evaluateHTTPTaskTaintWithBody(cfg, rec, outReq.Method, outReq.URL, requestHasBody(outReq), task, bodyCtx)
	if after.Result.Reason == session.TaskPermissionRequired && !task.action.Valid() {
		// Exposure arrived after admission, so the exact action was never
		// bound. Bind it now so an existing exact grant can still match; an
		// unbuffered body yields no action and stays refused.
		task.action = task.lateRequestTaskAction(outReq, body, taskActionBodyLimit(cfg))
		after = evaluateHTTPTaskTaintWithBody(cfg, rec, outReq.Method, outReq.URL, requestHasBody(outReq), task, bodyCtx)
	}
	return after, taskTaintRecheckReason(admission.decision, after, admission.reauthorized)
}

// taskActionBodyLimit is the largest body an exact task action binds, the
// same bound admission uses when it buffers a body for binding.
func taskActionBodyLimit(cfg *config.Config) int {
	if cfg == nil {
		return 0
	}
	return cfg.RequestBodyScanning.MaxBodyBytes
}

// releaseTaintDecision is the taint evidence for a request a pre-send recheck
// let through. Exposure and task always come from the live decision. The
// decision itself comes from the live result when that result allows the
// send, for example an exact grant that matched after late exposure, unless
// a one-time approval of this exact action is what authorizes the release.
func releaseTaintDecision(admitted, after taintDecision) taintDecision {
	released := admitted
	released.Risk = after.Risk
	released.Task = after.Task
	if after.Result.Decision == session.PolicyAllow && admitted.Result.Reason != session.TaskApprovalGranted {
		released.Result = after.Result
		released.Authority = after.Authority
		released.ActionClass = after.ActionClass
		released.Sensitivity = after.Sensitivity
		released.ActionRef = after.ActionRef
		released.LegacyActionRef = after.LegacyActionRef
		released.AfterHostileRef = after.AfterHostileRef
		released.AfterHostileOverride = after.AfterHostileOverride
		released.TaskOverrideApplied = after.TaskOverrideApplied
	}
	return released
}

func (p *Proxy) afterHostileOverrideCurrent(d taintDecision) bool {
	if (!d.AfterHostileOverride && d.Result.Reason != session.TaintTrustOverrideAfterHostile) || p == nil {
		return true
	}
	cfg := p.CurrentConfig()
	if cfg == nil || !cfg.Taint.Enabled {
		return false
	}
	canonicalRef := d.AfterHostileRef
	if canonicalRef == "" {
		canonicalRef = d.ActionRef
	}
	now := time.Now()
	if strings.HasPrefix(canonicalRef, "mcp:") {
		return cfg.Taint.AllowsActionAfterHostile(canonicalRef, now)
	}
	rawRef := d.LegacyActionRef
	if rawRef == "" {
		rawRef = d.ActionRef
	}
	return matchAfterHostileHTTPAction(cfg, canonicalRef, rawRef, now)
}

func (d taintDecision) auditDecision() audit.TaintDecision {
	return audit.TaintDecision{
		TaintLevel: d.Risk.Level.String(), ActionClass: d.ActionClass.String(),
		Sensitivity: d.Sensitivity.String(), Authority: d.Authority.String(),
		Decision: d.Result.Decision.String(), Reason: d.Result.Reason,
		SourceURL: d.Risk.SecurityOriginURL(), SourceKind: d.Risk.SecurityOriginKind(),
	}
}

// applyTaintEvidence copies a taint decision's session evidence into a receipt.
func applyTaintEvidence(opts *receipt.EmitOpts, d taintDecision) {
	opts.SessionTaintLevel = d.Risk.Level.String()
	opts.SessionContaminated = d.Risk.Contaminated
	opts.RecentTaintSources = d.Risk.Sources
	opts.SessionTaskID = d.Task.CurrentTaskID
	opts.SessionTaskLabel = d.Task.CurrentTaskLabel
	opts.AuthorityKind = d.Authority.String()
	opts.TaintDecision = d.Result.Decision.String()
	opts.TaintDecisionReason = d.Result.Reason
	opts.TaskOverrideApplied = d.TaskOverrideApplied
}

// taskTaintRecheckReason compares a live taint decision with the admitted one
// and returns a refusal reason when the live result is stricter.
func taskTaintRecheckReason(admitted, after taintDecision, reauthorized bool) string {
	taskBound := reauthorized || admitted.Result.Reason == session.TaskPermissionGranted || admitted.Result.Reason == session.TaskApprovalGranted
	switch {
	case after.Result.Decision == session.PolicyBlock:
		return after.Result.Reason
	case taskBound && after.Task.CurrentTaskID != admitted.Task.CurrentTaskID:
		return session.TaskApprovalStale
	case after.Result.Reason == session.TaskPermissionRequired && admitted.Result.Reason != session.TaskApprovalGranted:
		// A stored grant must still match now; an earlier broad approval or
		// an expired grant does not cover a new permission requirement.
		return session.TaskApprovalStale
	case after.Result.Decision == session.PolicyAsk && admitted.Result.Decision == session.PolicyAllow && !reauthorized:
		return after.Result.Reason
	}
	return ""
}

func (p *Proxy) sessionAPIReady() bool {
	if p == nil || p.sessionAPI == nil || p.sessionAPI.currentAPIToken() == "" || p.sessionMgrPtr.Load() == nil {
		return false
	}
	cfg := p.cfgPtr.Load()
	return cfg != nil && cfg.SessionProfiling.Enabled
}

func (p *Proxy) taintRefusalRemedy(task forwardTaskAction) session.TaintRefusalRemedy {
	if task.subject == "" {
		return session.TaintRemedyUnsupportedSurface
	}
	if p.sessionAPIReady() {
		return session.TaintRemedyOperatorGrant
	}
	return session.TaintRemedyConfigScope
}

// nonTaskTaintRefusalRemedy classifies non-hostile untrusted asks, which
// consult runtime /api/v1/sessions/{key}/trust overrides on any HTTP identity
// session when the operator session API is ready, and otherwise rely on static
// taint.trust_overrides config scope.
func (p *Proxy) nonTaskTaintRefusalRemedy() session.TaintRefusalRemedy {
	if p.sessionAPIReady() {
		return session.TaintRemedyOperatorGrant
	}
	return session.TaintRemedyConfigScope
}

func taintUnavailableHintFor(reason string, class session.ActionClass, remedy session.TaintRefusalRemedy) string {
	if strings.HasSuffix(reason, " (no HITL approver)") || strings.HasSuffix(reason, " (HITL stdin is not a terminal)") || reason == "task_approval_unavailable" {
		return session.TaintApprovalUnavailableHintFor(class, remedy)
	}
	return ""
}

func setTaintUnavailableHint(w http.ResponseWriter, reason string, class session.ActionClass) string {
	return setTaintUnavailableHintFor(w, reason, class, session.TaintRemedyConfigScope)
}

func setTaintUnavailableHintFor(w http.ResponseWriter, reason string, class session.ActionClass, remedy session.TaintRefusalRemedy) string {
	hint := taintUnavailableHintFor(reason, class, remedy)
	if hint != "" {
		w.Header().Set("X-Pipelock-Hint", hint)
	}
	return hint
}

func withTaintHint(reason, hint string) string {
	if hint == "" {
		return reason
	}
	return reason + " " + hint
}
