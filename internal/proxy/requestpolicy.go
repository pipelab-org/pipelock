// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/jsonscan"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/reqpolicy"
	"github.com/luckyPipewrench/pipelock/internal/responseencoding"
)

// blockLayerRequestPolicy labels request_policy decisions on receipts and audit
// events. It is the audit/receipt layer dimension only - distinct from the
// X-Pipelock-Block-Reason-Layer HTTP header, which request_policy deliberately
// leaves UNSET (request_policy is not a scanner.Scanner* pipeline layer, so the
// reason code conveys the layer; see requestPolicyBlockInfo).
const blockLayerRequestPolicy = "request_policy"

// requestPolicyAuditAction is the decision-counter label for a configured
// block that audit mode observes instead of refusing.
const requestPolicyAuditAction = "audit_block"

// requestPolicyWouldBlockSuffix marks an anomaly whose enforce-mode action
// would have been block.
const requestPolicyWouldBlockSuffix = " would_block=true"

// headerContentType is the request Content-Type header, used to populate
// RequestMeta.ContentType for content_type-scoped rules.
const headerContentType = "Content-Type"

// setupRequestPolicy compiles the request_policy ruleset at startup and stores
// the matcher. NewMatcher always returns a usable (possibly disabled) matcher,
// so a nil pointer never reaches the request path. An error here means a
// path_pattern failed to compile; config validation already compiles the same
// patterns, so this is defense in depth and fails startup closed.
func (p *Proxy) setupRequestPolicy(cfg *config.Config) error {
	m, err := reqpolicy.NewMatcher(&cfg.RequestPolicy)
	if err != nil {
		return fmt.Errorf("request_policy matcher build: %w", err)
	}
	p.reqPolicyPtr.Store(m)
	return nil
}

const defaultRequestPolicyMaxBodyBytes = config.DefaultRequestBodyBytes

// requestPolicyInput is the per-request data a transport hands to
// applyRequestPolicy. BodyRead reports whether Body is a complete copy of the
// request body after any in-path redaction. When BodyRead is false and a
// route-matched operation predicate needs a body, applyRequestPolicy treats the
// operation as opaque and applies request_policy.on_opaque_operation.
type requestPolicyInput struct {
	Host        string
	Method      string // base HTTP method as seen on the wire
	AuditMethod string // optional replacement for receipt output
	Path        string
	Query       string // URL raw query, for GraphQL-over-GET operation extraction
	ContentType string
	Headers     http.Header // resolved for method-override detection
	Body        []byte
	BodyRead    bool
	// Config is the configuration the request was admitted under. When set,
	// the body limit comes from it, so a reload between admission and the body
	// read cannot change the limit this request is held to.
	Config *config.Config
	// WireBody is the original compressed body when Body is the decoded view.
	// WireBodySet distinguishes that original, including an empty one, from
	// an identity body that was not decoded.
	WireBody    []byte
	WireBodySet bool
	// UndecodableEncodingSettled is set after the body was fully read and its
	// Content-Encoding could not be decoded. Body predicates and batch parsing
	// must not run on those wire bytes. on_undecodable_encoding already decided
	// them, separately from on_parse_error.
	UndecodableEncodingSettled bool

	Transport string
	Target    string // full URL or host:port, for receipt/audit correlation
	RequestID string
	Agent     string
	AuditCtx  audit.LogContext
	// Emit must return an error when no receipt is recorded; optional emitters
	// that treat an unavailable recorder as a successful no-op are invalid here.
	Emit func(receipt.EmitOpts) error

	// DeferBodyPredicate evaluates route-only rules and skips body-predicate
	// (GraphQL / discriminator) evaluation for this call. The WebSocket
	// handshake sets it: the upgrade carries no operation body, so a body
	// predicate must not fail-close the handshake on the empty body - the
	// operations arrive in frames and are evaluated per frame instead.
	DeferBodyPredicate bool
}

// requestPolicyResult tells the calling transport what to do. Block is true
// only for an enforced (non-shadow) block; warn and shadow matches return
// Block=false after being logged and counted, so the request forwards.
type requestPolicyResult struct {
	Block bool
	// Observed is true when audit mode forwarded a configured rule block.
	// The request continues, and it does not earn clean adaptive credit.
	Observed bool
	Info     blockreason.Info
	Reason   string // operator-facing reason from the matched rule, safe to surface
}

// evaluateRequestPolicy evaluates the active ruleset against a request. It
// resolves method-override headers and evaluates against BOTH the base and the
// overridden method, returning the stricter result, so a request cannot dodge
// a method-scoped rule by tunnelling the real method through an override header
// the upstream may ignore (per reqpolicy.EffectiveMethod's documented caveat).
func (p *Proxy) requestPolicyMatcher() *reqpolicy.Matcher {
	m := p.reqPolicyPtr.Load()
	if m == nil {
		return nil
	}
	return m
}

// requestPolicyBody carries the per-request body-predicate inputs the matcher
// needs: extracted GraphQL operations and the body parsed as a generic JSON
// value for discriminator-field predicates. A zero value (route-only pass)
// matches no body predicate, so route-only rules fire while body predicates
// wait for the body to be read and inspected.
type requestPolicyBody struct {
	ops         []reqpolicy.RequestOperation
	jsonDoc     any
	jsonDupKeys map[string]struct{}
	jsonParsed  bool
	exactURL    string
	bodySHA256  string
	// jsonAmbiguous is true when the body repeats an object key at any depth.
	jsonAmbiguous bool
}

func requestPolicyMeta(host, method, path, contentType string, body requestPolicyBody) reqpolicy.RequestMeta {
	return reqpolicy.RequestMeta{
		Host: host, Method: method, Path: path, ContentType: contentType,
		Operations: body.ops, JSONBody: body.jsonDoc, JSONBodyParsed: body.jsonParsed,
		JSONDupKeys: body.jsonDupKeys,
		ExactURL:    body.exactURL, JSONBodySHA256: body.bodySHA256,
		JSONAmbiguous: body.jsonAmbiguous,
	}
}

func (p *Proxy) evaluateRequestPolicy(host, baseMethod string, headers http.Header, path, contentType string, body requestPolicyBody) reqpolicy.Decision {
	m := p.requestPolicyMatcher()
	if m == nil {
		return reqpolicy.Decision{}
	}
	eff := reqpolicy.EffectiveMethod(baseMethod, headers)
	if reqpolicy.HasMethodOverride(headers) {
		body.exactURL, body.bodySHA256 = "", ""
	}
	d := m.Evaluate(requestPolicyMeta(host, eff, path, contentType, body))
	base := strings.ToUpper(strings.TrimSpace(baseMethod))
	if eff != base {
		alt := m.Evaluate(requestPolicyMeta(host, base, path, contentType, body))
		d = reqpolicy.Stricter(d, alt)
	}
	return d
}

func (p *Proxy) requestPolicyNeedsBodyPredicate(in requestPolicyInput) bool {
	m := p.requestPolicyMatcher()
	if m == nil {
		return false
	}
	eff := reqpolicy.EffectiveMethod(in.Method, in.Headers)
	if m.NeedsBodyPredicate(requestPolicyMeta(in.Host, eff, in.Path, in.ContentType, requestPolicyBody{})) {
		return true
	}
	base := strings.ToUpper(strings.TrimSpace(in.Method))
	return eff != base && m.NeedsBodyPredicate(requestPolicyMeta(in.Host, base, in.Path, in.ContentType, requestPolicyBody{}))
}

func (p *Proxy) evaluateRequestPolicyUninspectable(in requestPolicyInput, action string, kind reqpolicy.BodyPredicateKind) reqpolicy.Decision {
	m := p.requestPolicyMatcher()
	if m == nil {
		return reqpolicy.Decision{}
	}
	eff := reqpolicy.EffectiveMethod(in.Method, in.Headers)
	d := m.EvaluateUninspectable(requestPolicyMeta(in.Host, eff, in.Path, in.ContentType, requestPolicyBody{}), action, kind)
	base := strings.ToUpper(strings.TrimSpace(in.Method))
	if eff != base {
		alt := m.EvaluateUninspectable(requestPolicyMeta(in.Host, base, in.Path, in.ContentType, requestPolicyBody{}), action, kind)
		d = reqpolicy.Stricter(d, alt)
	}
	return d
}

// requestPolicyMatchesBatch reports whether the request route-matches a
// configured batch endpoint, under either the base or the overridden method.
func (p *Proxy) requestPolicyMatchesBatch(in requestPolicyInput) bool {
	m := p.requestPolicyMatcher()
	if m == nil {
		return false
	}
	eff := reqpolicy.EffectiveMethod(in.Method, in.Headers)
	if m.MatchesBatch(requestPolicyMeta(in.Host, eff, in.Path, in.ContentType, requestPolicyBody{})) {
		return true
	}
	base := strings.ToUpper(strings.TrimSpace(in.Method))
	return eff != base && m.MatchesBatch(requestPolicyMeta(in.Host, base, in.Path, in.ContentType, requestPolicyBody{}))
}

// evaluateRequestPolicyBatch parses the request body as a batch envelope and
// evaluates each sub-request against the rule set, under both the base and
// overridden method. parseOK is false when a matched batch envelope cannot be
// parsed or is over-cap (the caller then applies on_parse_error).
func (p *Proxy) evaluateRequestPolicyBatch(in requestPolicyInput) (reqpolicy.Decision, bool) {
	m := p.requestPolicyMatcher()
	if m == nil {
		return reqpolicy.Decision{}, true
	}
	eff := reqpolicy.EffectiveMethod(in.Method, in.Headers)
	d, parseOK := m.EvaluateBatch(requestPolicyMeta(in.Host, eff, in.Path, in.ContentType, requestPolicyBody{}), in.Body)
	base := strings.ToUpper(strings.TrimSpace(in.Method))
	if eff != base {
		bd, ok := m.EvaluateBatch(requestPolicyMeta(in.Host, base, in.Path, in.ContentType, requestPolicyBody{}), in.Body)
		d = reqpolicy.Stricter(d, bd)
		parseOK = parseOK && ok
	}
	return d, parseOK
}

// evaluateRequestPolicyUninspectableBatch applies a fail-closed action to a
// batch endpoint whose body could not be inspected, under both the base and
// overridden method. Unlike evaluateRequestPolicyUninspectable (graphql rules
// only), this covers a batch endpoint that has no graphql operation rule.
func (p *Proxy) evaluateRequestPolicyUninspectableBatch(in requestPolicyInput, action string) reqpolicy.Decision {
	m := p.requestPolicyMatcher()
	if m == nil {
		return reqpolicy.Decision{}
	}
	eff := reqpolicy.EffectiveMethod(in.Method, in.Headers)
	d := m.UninspectableBatch(requestPolicyMeta(in.Host, eff, in.Path, in.ContentType, requestPolicyBody{}), action)
	base := strings.ToUpper(strings.TrimSpace(in.Method))
	if eff != base {
		d = reqpolicy.Stricter(d, m.UninspectableBatch(requestPolicyMeta(in.Host, base, in.Path, in.ContentType, requestPolicyBody{}), action))
	}
	return d
}

func (p *Proxy) requestPolicyBodyLimit(admitted *config.Config) int {
	cfg := admitted
	if cfg == nil {
		cfg = p.cfgPtr.Load()
	}
	if cfg != nil && cfg.RequestBodyScanning.MaxBodyBytes > 0 {
		return cfg.RequestBodyScanning.MaxBodyBytes
	}
	return defaultRequestPolicyMaxBodyBytes
}

// prepareRequestPolicyBody reads and re-wraps a request body only when a
// route-matched operation predicate needs it and no earlier scanner already
// buffered it. This keeps request_policy independent of
// request_body_scanning.enabled without draining bodies for route-only rules.
func (p *Proxy) prepareRequestPolicyBody(r *http.Request, in *requestPolicyInput) requestPolicyResult {
	if in.BodyRead || (!p.requestPolicyNeedsBodyPredicate(*in) && !p.requestPolicyMatchesBatch(*in)) {
		return requestPolicyResult{}
	}
	if r.Body == nil || r.Body == http.NoBody {
		in.BodyRead = true
		return requestPolicyResult{}
	}
	limit := p.requestPolicyBodyLimit(in.Config)
	raw, err := io.ReadAll(io.LimitReader(r.Body, int64(limit)+1))
	if err != nil {
		return p.requestPolicyReadBlocked(*in, requestBodyReadFailureReason(err))
	}
	if len(raw) > limit {
		return p.requestPolicyReadBlocked(*in, fmt.Sprintf("request body exceeds max_body_bytes (%d)", limit))
	}
	// A single gzip, x-gzip, or deflate body that finishes is matched on its
	// decoded text and forwarded as sent. A decoded size over the limit is
	// refused like any oversized body. A coding this path does not decode, or
	// a body that does not decode completely, is not inspected: the original
	// bytes stay forwardable and on_undecodable_encoding decides them. That
	// action is separate from on_parse_error. The decision is unmarked, so
	// an enforced block stays refused when enforce is false.
	inspected := raw
	wire := raw
	undecodable := false
	coding, codingErr := responseencoding.ParseRequestCoding(r.Header.Values("Content-Encoding"))
	switch {
	case len(raw) == 0:
		// A body that was read and holds no bytes, such as an empty chunked
		// request, has nothing a rule could miss. Its declared coding does
		// not make it undecodable; ordinary empty-body evaluation follows.
	case codingErr != nil:
		undecodable = true
	case coding != "":
		decoded, decErr := responseencoding.ReadDecoded(coding, raw, limit)
		if decErr != nil {
			undecodable = true
			break
		}
		if len(decoded) > limit {
			return p.requestPolicyReadBlocked(*in, fmt.Sprintf("request body exceeds max_body_bytes (%d)", limit))
		}
		inspected = decoded
		in.WireBody = append([]byte(nil), wire...)
		in.WireBodySet = true
	}
	r.Body = io.NopCloser(bytes.NewReader(wire))
	r.ContentLength = int64(len(wire))
	wireCopy := wire
	r.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(wireCopy)), nil
	}
	in.Body = inspected
	in.BodyRead = true
	if !undecodable {
		return requestPolicyResult{}
	}
	in.UndecodableEncodingSettled = true
	d := p.requestPolicyUndecodableDecision(*in)
	// warn and allow stay forwardable. The caller still runs apply so a
	// stricter route-only rule is metered once, through the same finalizer.
	// An enforced block stops here: the body stream is intact, but the
	// decision is already final.
	if d.Enforced() && d.Action == config.ActionBlock {
		return p.finalizeRequestPolicyDecision(*in, d)
	}
	return requestPolicyResult{}
}

// requestPolicyUndecodableReason is the reason recorded when a body rule or
// batch endpoint is decided by on_undecodable_encoding.
const requestPolicyUndecodableReason = "undecodable_content_encoding"

// requestPolicyUndecodableDecision applies on_undecodable_encoding to every
// route-matched body predicate and batch endpoint. except rules stay block
// inside EvaluateUninspectable even when the configured action is warn or
// allow. The wire bytes are not parsed, so on_parse_error and GraphQL key
// checks do not run on a coding this path did not decode.
func (p *Proxy) requestPolicyUndecodableDecision(in requestPolicyInput) reqpolicy.Decision {
	action := p.requestPolicyMatcher().OnUndecodableEncoding()
	d := p.evaluateRequestPolicyUninspectable(in, action, reqpolicy.PredAnyBody)
	d = reqpolicy.Stricter(d, p.evaluateRequestPolicyUninspectableBatch(in, action))
	if d.Matched() {
		// Name the cause. The rule's own reason describes the operation it
		// guards, which is not why this request was decided.
		d.Reason = requestPolicyUndecodableReason
	}
	return d
}

// requestPolicyReadBlocked handles a request body that cannot be read or
// exceeds the size limit. The bounded read has already consumed - and thus
// destroyed - the body stream, so the request can no longer be forwarded
// intact. It is therefore always blocked, never downgraded by a configured
// on_parse_error: warn/allow (those apply only to a fully-read body that
// fails to parse, which is still forwardable). The block is routed through the
// shared finalizer so it is metered, audited, and receipted like any other
// match. reason is logged as bounded audit context for the failure cause.
func (p *Proxy) requestPolicyReadBlocked(in requestPolicyInput, reason string) requestPolicyResult {
	p.logger.LogAnomaly(in.AuditCtx, blockLayerRequestPolicy, reason, 0)
	d := p.evaluateRequestPolicyUninspectable(in, config.ActionBlock, reqpolicy.PredAnyBody)
	d = reqpolicy.Stricter(d, p.evaluateRequestPolicyUninspectableBatch(in, config.ActionBlock))
	// A reload can remove the matching rule during the read. A shadow rule
	// also cannot make a partially consumed stream safe to forward.
	if !d.Enforced() || d.Action != config.ActionBlock {
		d = reqpolicy.Decision{Action: config.ActionBlock, RuleName: "body_uninspectable", Reason: "request body could not be inspected"}
	}
	return p.finalizeRequestPolicyDecision(in, d)
}

// applyRequestPolicy evaluates request_policy for a request and acts on the
// outcome. On a matched rule it records the decision metric and an audit event;
// on an enforced block it also emits a receipt (when an emitter is configured)
// and returns Block=true with the block-reason Info for the transport to write.
// Warn and shadow matches return Block=false so the request forwards.
//
// Transports MUST call this BEFORE EvaluateGate so a contract allow can never
// suppress a request_policy block.
func (p *Proxy) applyRequestPolicy(in requestPolicyInput) requestPolicyResult {
	d := p.evaluateRequestPolicy(in.Host, in.Method, in.Headers, in.Path, in.ContentType, requestPolicyBody{})
	if in.UndecodableEncodingSettled {
		// Route-only rules still apply. Body predicates and the batch envelope
		// are not evaluated on bytes this path did not decode.
		d = reqpolicy.Stricter(d, p.requestPolicyUndecodableDecision(in))
		return p.finalizeRequestPolicyDecision(in, d)
	}
	if !in.DeferBodyPredicate {
		d = reqpolicy.Stricter(d, p.evaluateRequestPolicyBodyPredicates(in))
	}
	if p.requestPolicyMatchesBatch(in) {
		m := p.requestPolicyMatcher()
		if !in.BodyRead {
			// Body unavailable for a batch endpoint: cannot inspect the
			// sub-requests, so fail closed via on_opaque_operation.
			d = reqpolicy.Stricter(d, p.evaluateRequestPolicyUninspectableBatch(in, m.OnOpaqueOperation()))
		} else {
			bd, parseOK := p.evaluateRequestPolicyBatch(in)
			d = reqpolicy.Stricter(d, bd)
			if !parseOK {
				// Unparseable or over-cap envelope: fail closed via on_parse_error.
				d = reqpolicy.Stricter(d, p.evaluateRequestPolicyUninspectableBatch(in, m.OnParseError()))
			}
		}
	}
	return p.finalizeRequestPolicyDecision(in, d)
}

// evaluateRequestPolicyBodyPredicates runs the GraphQL + discriminator
// body-predicate evaluation for in and returns the strictest decision, or a
// zero Decision when no body predicate route-matches. GraphQL and discriminator
// extraction are independent surfaces over the same body: a body can be valid
// JSON for a discriminator yet fail GraphQL parsing (e.g. a malformed inline
// query), and vice versa. Each surface's parse/opaque fail-closed therefore
// applies only to that surface's predicates, while a successful extraction for
// either feeds the matcher in one pass.
func (p *Proxy) evaluateRequestPolicyBodyPredicates(in requestPolicyInput) reqpolicy.Decision {
	if !p.requestPolicyNeedsBodyPredicate(in) {
		return reqpolicy.Decision{}
	}
	m := p.requestPolicyMatcher()
	if !in.BodyRead {
		// The body cannot be inspected at all: every body predicate (GraphQL
		// and discriminator) is uninspectable.
		return p.evaluateRequestPolicyUninspectable(in, m.OnOpaqueOperation(), reqpolicy.PredAnyBody)
	}
	var keyDecision reqpolicy.Decision
	if requestPolicyGraphQLKeyError(in) != nil {
		keyDecision = p.evaluateRequestPolicyUninspectable(in, config.ActionBlock, reqpolicy.PredGraphQL)
		if keyDecision.Matched() {
			keyDecision.Reason = "invalid_graphql_json_keys"
		}
	}
	ops, gqlParseOK, gqlOpaque := extractRequestPolicyOperations(in)
	jsonDoc, jsonDupKeys, jsonParsed := parseRequestPolicyJSONBody(in)
	body := requestPolicyBody{ops: ops, jsonDoc: jsonDoc, jsonDupKeys: jsonDupKeys, jsonParsed: jsonParsed}
	meta := requestPolicyMeta(in.Host, in.Method, in.Path, in.ContentType, body)
	if jsonParsed && m.NeedsExactRequest(meta) && jsonscan.RejectDuplicateKeys(in.Body) != nil {
		body.jsonAmbiguous = true
	}
	if jsonParsed && m.NeedsExactRequest(meta) && !body.jsonAmbiguous {
		u, urlErr := url.Parse(in.Target)
		canonical, canonOK := config.CanonicalExactRequestURL(in.Target)
		mediaType, _, typeErr := mime.ParseMediaType(in.ContentType)
		if urlErr == nil && canonOK && typeErr == nil && mediaType == "application/json" &&
			u.Hostname() == in.Host && u.EscapedPath() == in.Path && u.RawQuery == in.Query {
			digest := sha256.Sum256(in.Body)
			body.exactURL, body.bodySHA256 = canonical, hex.EncodeToString(digest[:])
		}
	}
	d := p.evaluateRequestPolicy(in.Host, in.Method, in.Headers, in.Path, in.ContentType,
		body)
	switch {
	case !gqlParseOK:
		d = reqpolicy.Stricter(d, p.evaluateRequestPolicyUninspectable(in, m.OnParseError(), reqpolicy.PredGraphQL))
	case gqlOpaque:
		d = reqpolicy.Stricter(d, p.evaluateRequestPolicyUninspectable(in, m.OnOpaqueOperation(), reqpolicy.PredGraphQL))
	}
	if !jsonParsed {
		d = reqpolicy.Stricter(d, p.evaluateRequestPolicyUninspectable(in, m.OnParseError(), reqpolicy.PredDiscriminator))
	}
	return reqpolicy.Stricter(d, keyDecision)
}

// finalizeRequestPolicyDecision records the decision metric and audit event for
// a matched rule and, for an enforced block, emits a correlated receipt and
// returns the block Info. A no-match, warn, or shadow decision returns
// Block=false so the request forwards. Both the route/operation path and the
// body-inspection-failure path funnel through here so every matched decision is
// metered, audited, and receipted identically.
func (p *Proxy) finalizeRequestPolicyDecision(in requestPolicyInput, d reqpolicy.Decision) requestPolicyResult {
	if !d.Matched() {
		return requestPolicyResult{}
	}
	if p.requestPolicyAuditLift(in, d) {
		// A configured rule block on inspected content is observed. Nil config
		// and every unmarked block stay on the refusal path below.
		p.metrics.RecordRequestPolicyDecision(d.RuleName, requestPolicyAuditAction)
		detail := fmt.Sprintf("rule=%s action=%s shadow=%t%s", d.RuleName, d.Action, d.Shadow, requestPolicyWouldBlockSuffix)
		p.logger.LogAnomaly(in.AuditCtx, blockLayerRequestPolicy, detail, 0)
		return requestPolicyResult{Observed: true}
	}
	p.metrics.RecordRequestPolicyDecision(d.RuleName, d.Action)

	if !d.Enforced() || d.Action != config.ActionBlock {
		// Warn or shadow: log the would-be action and forward. Detail carries
		// only bounded, operator-defined labels - never body or matched content.
		detail := fmt.Sprintf("rule=%s action=%s shadow=%t", d.RuleName, d.Action, d.Shadow)
		if d.Reason == requestPolicyUndecodableReason {
			detail += " cause=" + requestPolicyUndecodableReason
		}
		p.logger.LogAnomaly(in.AuditCtx, blockLayerRequestPolicy, detail, 0)
		return requestPolicyResult{}
	}

	// Enforced block. Receipt recording is best effort: an emission failure
	// never weakens the policy decision, but it must not leave a response header
	// pointing at a receipt that was not recorded.
	blockDetail := d.RuleName
	if d.Reason == requestPolicyUndecodableReason {
		// The rule name alone does not say the body was not decoded. The
		// receipt pattern and the metric label stay the bare rule name.
		blockDetail += ": " + requestPolicyUndecodableReason
	}
	p.logger.LogBlockedDetail(in.AuditCtx, blockLayerRequestPolicy, blockDetail, audit.BlockDetail{Class: forwardDenialClass(forwardDenialRequestPolicy)})
	actionID := ""
	if in.Emit != nil {
		candidateActionID := receipt.NewActionID()
		method := in.AuditMethod
		if method == "" {
			method = in.Method
		}
		if err := in.Emit(receipt.EmitOpts{
			ActionID:  candidateActionID,
			Verdict:   config.ActionBlock,
			Layer:     blockLayerRequestPolicy,
			Pattern:   d.RuleName,
			Transport: in.Transport,
			Method:    method,
			Target:    in.Target,
			RequestID: in.RequestID,
			Agent:     in.Agent,
		}); err == nil {
			actionID = candidateActionID
		}
	}
	reason := d.Reason
	if reason == "" {
		reason = d.RuleName
	}
	return requestPolicyResult{Block: true, Info: p.requestPolicyBlockInfo(actionID), Reason: reason}
}

// requestPolicyAuditLift reports whether this block is a configured rule
// match that audit mode observes. The rules are read live on every call, so
// the enforce flag is too: the admitted config and the live config must both
// have enforcement off. A tunnel or socket admitted in audit mode therefore
// refuses once a reload turns enforcement on, and one admitted under
// enforcement keeps refusing after a reload turns it off. A nil config on
// either side refuses.
func (p *Proxy) requestPolicyAuditLift(in requestPolicyInput, d reqpolicy.Decision) bool {
	if !p.auditEnforcementOff(in.Config) {
		return false
	}
	return d.Enforced() && d.Action == config.ActionBlock && d.RuleMatch
}

// requestPolicyBlockInfo builds the X-Pipelock-Block-Reason metadata for a
// request_policy_deny block - the operation safety rail's enforced-block path.
//
// The request_policy layer is not a scanner.Scanner* pipeline constant, so the
// X-Pipelock-Block-Reason-Layer header is intentionally left unset: per
// docs/specs/block-reason-header.md non-scanner enforcement layers omit the
// layer header and let the reason code convey the layer (the same convention
// the MCP and contract layers follow).
//
// actionID is populated only after the transport receipt callback reports a
// successful record. It MUST be the real receipt action_id (receipt.NewActionID)
// recorded for this same block; a decorrelated identifier would make the header
// lie. When receipt emission is unavailable or fails, actionID stays empty and
// the receipt slot stays unset while the block still emits its required headers.
// Receipt correlation is optional metadata, so dropping it never weakens the
// block itself.
func (p *Proxy) requestPolicyBlockInfo(actionID string) blockreason.Info {
	info := blockInfoFor(blockreason.RequestPolicyDeny, "")
	if actionID == "" {
		return info
	}
	withReceipt, err := info.WithReceipt(actionID)
	if err != nil {
		// Malformed action_id: keep the block, drop the optional receipt.
		return info
	}
	return withReceipt
}
