// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package proxy implements the Pipelock fetch proxy HTTP server.
// The fetch proxy should run with only the access its configured functions need; leak detection can retain sensitive values in memory.
// It receives URL requests from the agent, scans them, fetches content,
// and returns extracted text.
package proxy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/html"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/authority"
	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/capture"
	"github.com/luckyPipewrench/pipelock/internal/certgen"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/contract/egresswriter"
	"github.com/luckyPipewrench/pipelock/internal/contract/proxydecision"
	contractruntime "github.com/luckyPipewrench/pipelock/internal/contract/runtime"
	"github.com/luckyPipewrench/pipelock/internal/decide"
	"github.com/luckyPipewrench/pipelock/internal/dialfallback"
	"github.com/luckyPipewrench/pipelock/internal/edition"
	"github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/egressobserve"
	"github.com/luckyPipewrench/pipelock/internal/envelope"
	"github.com/luckyPipewrench/pipelock/internal/health"
	"github.com/luckyPipewrench/pipelock/internal/httpstream"
	"github.com/luckyPipewrench/pipelock/internal/identitykey"
	"github.com/luckyPipewrench/pipelock/internal/killswitch"
	"github.com/luckyPipewrench/pipelock/internal/mcp"
	"github.com/luckyPipewrench/pipelock/internal/media"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/posturebinding"
	"github.com/luckyPipewrench/pipelock/internal/proxyhealth"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/redact"
	"github.com/luckyPipewrench/pipelock/internal/reqpolicy"
	"github.com/luckyPipewrench/pipelock/internal/responseencoding"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
	"github.com/luckyPipewrench/pipelock/internal/shield"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

// contextKey is used for storing per-request values in context.
type contextKey int

const adaptiveSessionDeny = "session_deny"

const (
	ctxKeyClientIP contextKey = iota
	ctxKeyRequestID
	ctxKeyAgent
	ctxKeyPolicyAgent  // see policyAgent
	ctxKeyAgentAuth    // provenance grade for ctxKeyAgent (envelope.ActorAuth)
	ctxKeyAgentConfig  // per-agent resolved config for redirect scanning
	ctxKeyAgentScanner // per-agent resolved scanner for redirect scanning
	ctxKeyAgentContractLoader
	ctxKeyIssuerRuntime
	ctxKeyCorrelation // vetted emit.correlation_header tag (audit.CorrelationID)

	// ctxKeyReverseEnvelopeOpts stores the envelope.BuildOpts that the
	// reverse proxy pre-computes in ServeHTTP so the signing
	// RoundTripper (wrapping proxy.Transport) can attach a signature
	// AFTER httputil.ReverseProxy's Director has rewritten the URL to
	// the upstream target. Without this flow, signing at ServeHTTP
	// time would sign the inbound-relative @target-uri instead of the
	// upstream-absolute one, and any verifier checking @target-uri
	// would reject the signature.
	ctxKeyReverseEnvelopeOpts
	// ctxKeyReverseEnvelopeBody carries the scanner-buffered request
	// body (or nil when body scanning was disabled) across the same
	// boundary so the signer can compute content-digest without a
	// second drain pass.
	ctxKeyReverseEnvelopeBody
	// ctxKeyReverseEnvelopeCfg carries the per-request *Config used by
	// reverse proxy dispatch and response scanning so both use the same
	// snapshot ServeHTTP loaded rather than re-loading the atomic pointer
	// mid-request.
	ctxKeyReverseEnvelopeCfg
	// ctxKeyReverseScanner carries the same per-request scanner snapshot
	// for reverse-proxy response scanning.
	ctxKeyReverseScanner
	// ctxKeyReverseEnvelopeEmitter snapshots the *envelope.Emitter at
	// admission time so RoundTrip uses the same signing state that
	// ServeHTTP used to decide "signing is on." Without this, a
	// reload between ServeHTTP and RoundTrip could flip signing on/off
	// mid-request - a TOCTOU race flagged by CodeRabbit on PR #403.
	ctxKeyReverseEnvelopeEmitter
	// ctxKeyReverseActionID carries the reverse-proxy admission action_id
	// into ModifyResponse so required response passthrough allow receipts can
	// reuse the same action identity before client egress.
	ctxKeyReverseActionID
	// ctxKeyReverseCancelReceipt carries the best-effort admission for cancellation.
	ctxKeyReverseCancelReceipt
	// ctxKeyReverseOutcome carries the per-request reverse-proxy outcome
	// tracker. httputil.ReverseProxy completes through callbacks, so ServeHTTP
	// owns final emission while callbacks only record status/bytes/reason.
	ctxKeyReverseOutcome
	// ctxKeyReverseResponseReceipt carries the response header state across
	// httputil.ReverseProxy's ModifyResponse boundary. Buffered response blocks
	// replace the upstream response after an admission receipt was exposed.
	ctxKeyReverseResponseReceipt
	// ctxKeyReverseIssuerSend carries the admitted caller identity and the
	// exact buffered body so the reverse transport records the actual
	// upstream request into issuer ID history after Director and signing.
	ctxKeyReverseIssuerSend

	// ctxKeyEnvelopeEmitter snapshots the fetch/forward envelope emitter
	// decision, including an explicit nil when signing was off at
	// admission. refreshEnvelopeForRedirect reads this instead of the
	// global atomic so a reload mid-redirect-chain cannot flip signing
	// state for an in-flight request.
	ctxKeyEnvelopeEmitter

	// ctxKeyRedirectTransport is the transport label ("fetch" or
	// "forward") attached by the fetch and forward handlers before
	// handing the request to p.client. The shared CheckRedirect
	// closure reads it so redirect audit events are labelled with
	// the transport that originated the request rather than the
	// hardcoded default. See Info 2 on the envelope-signing review.
	ctxKeyRedirectTransport
	// ctxKeyRedirectSessionRecorder carries the exact admission-time session
	// recorder into CheckRedirect so policy is re-evaluated against the same
	// identity and state on every hop.
	ctxKeyRedirectSessionRecorder
	// ctxKeyRedirectNoCleanCredit carries a *atomic.Bool that
	// CheckRedirect sets when a hop is denied or adaptive-neutral. Deferred
	// clean credit skips the exchange even when the initial URL was clean.
	ctxKeyRedirectNoCleanCredit
	// ctxKeyRequestPolicyObserved carries a *atomic.Bool set when the admitted
	// request, or a redirect hop, observed a configured request-policy block
	// or a configured git-push allowlist mismatch. Clean adaptive credit skips
	// that request.
	ctxKeyRequestPolicyObserved
	// ctxKeyRedirectAirlockSession carries the adaptive session key into
	// CheckRedirect so every hop admits airlock against the same state the
	// writer raised. Request-controlled identities use the folded CEE-safe key;
	// trusted identities retain their agent namespace.
	ctxKeyRedirectAirlockSession
	// ctxKeyEntropyWarnRoute binds a request-body entropy warning exception to
	// its exact admitted HTTPS destination. CheckRedirect refuses a replay to
	// any other route because 307/308 preserve the already-scanned body.
	ctxKeyEntropyWarnRoute
	// ctxKeyReceiptShard carries one admission-time choice through reverse
	// response and error callbacks, which run outside the request handler.
	ctxKeyReceiptShard

	// ctxKeySSRFDialScanSnapshot carries the DNS answers from an allowed
	// scanner SSRF pass into the later dial-time re-resolution. The safe
	// dialer uses it only to label public-to-internal changes as DNS
	// rebinding; blocking itself does not depend on the snapshot.
	ctxKeySSRFDialScanSnapshot

	// ctxKeySSRFDialPort carries the exact destination port of an in-progress
	// dial so the rebind label only applies when the scan-time snapshot was
	// taken for the same host:port. The safe dialer sets it from the split
	// dial address.
	ctxKeySSRFDialPort
)

type envelopeEmitterSnapshot struct {
	emitter *envelope.Emitter
}

const (
	schemeHTTP  = "http"
	schemeHTTPS = "https"

	browserShieldLayer             = "browser_shield"
	browserShieldPattern           = "browser_shield_rewrite"
	browserShieldSeverity          = config.SeverityInfo
	browserShieldAdaptiveSignalCap = 1
	shieldReceiptRedacted          = "__redacted__"
)

var (
	shieldReceiptTokenPathSegmentRe = regexp.MustCompile(`(?i)^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){1,}$`)
	shieldReceiptOpaquePathTokenRe  = regexp.MustCompile(`(?i)^[A-F0-9]{32,}$|^[A-Za-z0-9_-]{40,}$`)
)

// requestCounter numbers request IDs when a proven ID cannot be minted.
var requestCounter atomic.Uint64

const (
	blockLayerMediationEnvelope  = "mediation_envelope"
	mediationEnvelopeBlockReason = "mediation envelope signing failed"
	blockLayerReceiptEmission    = "receipt_emission"
	receiptEmissionBlockReason   = "receipt emission failed"
	// blockLayerConnectPort and blockPatternConnectPort label a CONNECT
	// refused by forward_proxy.connect_ports in audit, metrics and receipts.
	blockLayerConnectPort   = "connect_port"
	blockPatternConnectPort = "connect_port_not_allowed"
	connectPortHint         = "This port is not allowed for CONNECT tunnels. Use an allowed port, or ask the operator to add it to forward_proxy.connect_ports."
)

// blockedRequestError signals a fail-closed block in a request path that still
// travels through net/http error plumbing (redirect checks, reverse proxy
// transports, and similar). reason is safe to return to the client; detail is
// the fuller operator-facing log message.
type blockedRequestError struct {
	layer  string
	reason string
	detail string
	target string
	taint  *taintDecision
	hint   string
	// receiptPattern retains the decisive pattern when reason includes diagnostics.
	receiptPattern string
	// auditClass qualifies the audit record only; the layer, the response
	// and the receipt do not change with it.
	auditClass string
	// code identifies a fetch or redirect receipt refusal, or a reverse request
	// refused after admission. The reverse path can also supply its receipt ID.
	code      blockreason.Reason
	receiptID string
}

// logAudit writes the block record with the class the refusal carries.
func (e *blockedRequestError) logAudit(logger *audit.Logger, ctx audit.LogContext) {
	logger.LogBlockedDetail(ctx, e.layer, e.detail, redirectBlockDetail(e.auditClass, e.detail))
}

// redirectBlockDetail replaces the layer's tuning hint when the check did not
// finish: suppressing a pattern cannot complete a scan that stopped.
func redirectBlockDetail(class, reason string) audit.BlockDetail {
	detail := audit.BlockDetail{Class: class}
	if class == audit.BlockClassInfrastructureError {
		detail.RemediationHint = scanner.OperatorHintForResult(scanner.ScannerContext, reason)
	}
	return detail
}

func (e *blockedRequestError) decisivePattern() string {
	if e.receiptPattern != "" {
		return e.receiptPattern
	}
	return e.reason
}

func (e *blockedRequestError) Error() string {
	if e == nil {
		return ""
	}
	return e.reason
}

func newBlockedRequestError(layer, reason, detail string) *blockedRequestError {
	if detail == "" {
		detail = reason
	}
	return &blockedRequestError{
		layer:  layer,
		reason: reason,
		detail: detail,
	}
}

func blockedRequestErrorFrom(err error) (*blockedRequestError, bool) {
	var blockedErr *blockedRequestError
	if !errors.As(err, &blockedErr) {
		return nil, false
	}
	return blockedErr, true
}

// newRedirectBlockedRequest builds a typed block error for a redirect
// that was denied by a scanner pass. originLayer is the scanner label
// from the block source (SSRF, DLP, blocklist, …) so downstream metrics
// and receipts can attribute the decision to the scanner that actually
// made it, rather than collapsing every redirect denial into a generic
// "redirect" bucket. An empty originLayer falls back to "redirect" so
// call sites that genuinely do not know the scanner keep working.
func newRedirectBlockedRequest(originLayer, reason string) *blockedRequestError {
	fullReason := "redirect blocked: " + reason
	layer := originLayer
	if layer == "" {
		layer = "redirect"
	}
	return newBlockedRequestError(layer, fullReason, fullReason)
}

// redirectBlockHint explains a refused redirect by the check that refused it.
// A redirect may stay on the same site, so the hint must not claim otherwise.
func redirectBlockHint(blockedErr *blockedRequestError) string {
	if !strings.HasPrefix(blockedErr.reason, "redirect blocked:") {
		return ""
	}
	if hint := scanner.HintForScanner(blockedErr.layer); hint != "" {
		return hint
	}
	return "The request was redirected, and the redirect target was refused."
}

func newRedirectTaintBlockedRequest(decision taintDecision, reason string) *blockedRequestError {
	blockedErr := newRedirectBlockedRequest("taint_policy", reason)
	blockedErr.taint = &decision
	blockedErr.hint = taintUnavailableHintFor(reason, decision.ActionClass, session.TaintRemedyUnsupportedSurface)
	return blockedErr
}

func newEnvelopeBlockedRequest(err error) *blockedRequestError {
	return newBlockedRequestError(
		blockLayerMediationEnvelope,
		mediationEnvelopeBlockReason,
		mediationEnvelopeBlockReason+": "+err.Error(),
	)
}

func newRedirectEnvelopeBlockedRequest(err error) *blockedRequestError {
	reason := "redirect blocked: " + mediationEnvelopeBlockReason
	return newBlockedRequestError(
		blockLayerMediationEnvelope,
		reason,
		reason+": "+err.Error(),
	)
}

func newReceiptEmissionBlockedRequest(err error) *blockedRequestError {
	return newBlockedRequestError(
		blockLayerReceiptEmission,
		receiptEmissionBlockReason,
		receiptEmissionBlockReason+": failure="+receiptFailureClass(err),
	)
}

func fetchReceiptBlockedRequest(req *http.Request, err error) *blockedRequestError {
	blocked := newReceiptEmissionBlockedRequest(err)
	blocked.code = blockreason.ReceiptEmissionFailed
	// net/http supplies the previous response on a redirect. The first
	// service has already received the request, even if the next hop has not.
	if req.Response != nil {
		blocked.code = blockreason.ResponseReceiptFailed
	}
	return blocked
}

func redirectBlockedInfo(blockedErr *blockedRequestError) blockreason.Info {
	if blockedErr != nil && blockedErr.code != "" {
		return blockInfoFor(blockedErr.code, blockedErr.layer)
	}
	if blockedErr != nil && blockedErr.layer == "kill_switch" {
		return blockInfoFor(blockreason.KillSwitchActive, "kill_switch")
	}
	if blockedErr != nil && blockedErr.layer == blockLayerContract {
		reason := strings.TrimPrefix(blockedErr.reason, "redirect blocked: ")
		if info, ok := contractBlockInfo(reason); ok {
			return info
		}
	}
	// A request_policy block on a redirect hop must surface its own reason
	// code (and policy retry hint), not the generic redirect_scan_denied - the
	// layer header alone would otherwise misreport the enforcing layer.
	if blockedErr != nil && blockedErr.layer == blockLayerRequestPolicy {
		return blockInfoFor(blockreason.RequestPolicyDeny, "")
	}
	// Airlock admission is an operator quarantine decision, not a scanner
	// denial. Preserve its reason code across redirect handling so callers can
	// distinguish quarantine from an unrelated redirect scan failure.
	if blockedErr != nil && blockedErr.layer == "airlock" {
		return blockInfoFor(blockreason.AirlockActive, "")
	}
	layer := ""
	if blockedErr != nil {
		layer = blockedErr.layer
	}
	return blockInfoFor(blockreason.RedirectScanDenied, layer)
}

// redirectReceiptTarget keeps redirect-denial receipts tied to the URL that
// was actually refused. The admitted request remains available through the
// request ID and prior audit events; recording it as the blocked target would
// make a redirected denial look like a denial of the original destination.
// The fallback preserves a useful target for legacy typed errors that did not
// originate in CheckRedirect.
func redirectReceiptTarget(blockedErr *blockedRequestError, fallback string) string {
	if blockedErr != nil && blockedErr.target != "" {
		return blockedErr.target
	}
	return fallback
}

// The hidden-content surface: text an HTML page can keep away from a human
// reader while still aiming it at a model. Comments, style and noscript
// bodies, non-executable data script bodies, and elements the page renders
// invisible all qualify. Only those fragments reach the injection scanner,
// never the whole markup, so ordinary tags and attributes do not trip it.
//
// Executable JavaScript bodies are deliberately off this surface.
// Fetch hands the agent readability text, so a minified JS bundle reaches
// neither the rendered page nor the agent, and scanning it blocked clean
// responses (~858KB of HTML behind ~6.6KB of rendered text). Injection living
// only in executable JS is still covered when readability yields nothing: the
// follow-up scan then runs against the raw HTML body.
//
// The surface is computed from a real parse tree, never from regexes or
// hand-rolled tag scanning over the source. That is a security property
// rather than a tidiness one. This code decides what NOT to scan, so every
// construct it models differently from a browser is a fail-open, and in
// hand-rolled scanning that set has no bound: script-data escape states,
// foreign-content namespaces, HTML integration points, self-closing rules and
// attribute quoting each hid a payload during review of this change.
// html.Parse resolves all of them the way a browser does. It also retires the
// decoy class by construction, because markup written inside a JavaScript
// string is a text node in the tree and can never re-enter the surface as a
// comment, a style body or a hidden element.

// isExecutableJavaScriptMIME reports whether a <script type="..."> value is
// executable JavaScript. Empty/default and the exact HTML special "module"
// (ASCII case-insensitive, before any MIME parameters) are executable.
// Parameterized values such as "module;charset=utf-8" are data blocks per
// WHATWG HTML. MIME aliases join media.IsJavaScriptMediaType (RFC 9239 §6)
// so historical aliases are not under-covered. Unknown types are treated as
// data carriers, which fails closed because their bodies stay scanned.
func isExecutableJavaScriptMIME(typeAttr string) bool {
	t := strings.ToLower(strings.TrimSpace(typeAttr))
	if t == "" {
		return true
	}
	// Exact "module" token only — check before stripping ;params.
	if t == "module" {
		return true
	}
	if i := strings.IndexByte(t, ';'); i >= 0 {
		t = strings.TrimSpace(t[:i])
	}
	return media.IsJavaScriptMediaType(t)
}

// nodeAttr returns the value of the first attribute named key (the one the
// parser resolved as authoritative) and whether it was present at all.
// Presence matters on its own for boolean attributes such as hidden.
func nodeAttr(n *html.Node, key string) (string, bool) {
	for _, a := range n.Attr {
		if a.Key == key {
			return a.Val, true
		}
	}
	return "", false
}

// isExecutableScriptNode reports whether n is a <script> element whose body
// the browser executes rather than exposes as data. Namespace is irrelevant:
// an SVG script executes by the same rule an HTML one does.
func isExecutableScriptNode(n *html.Node) bool {
	if n.Data != "script" {
		return false
	}
	typ, _ := nodeAttr(n, "type")
	return isExecutableJavaScriptMIME(typ)
}

// elementConcealsText reports whether n keeps its text out of the rendered
// page: a raw-text carrier readability strips (style, noscript, and the data
// scripts that reach here), or an element the page hides.
//
// Hiding is read from parsed attributes, so only the boolean hidden attribute
// counts and a value cannot change that (HTML defines hidden="false" as
// hidden). An unrelated attribute that merely ends in the word, such as
// aria-hidden, is not a match, matching the behavior this replaced.
func elementConcealsText(n *html.Node) bool {
	switch n.Data {
	case "script", "style", "noscript":
		return true
	}
	if _, ok := nodeAttr(n, "hidden"); ok {
		return true
	}
	style, ok := nodeAttr(n, "style")
	if !ok {
		return false
	}
	// Collapse whitespace so "display : none" reads the same as "display:none".
	var sb strings.Builder
	for i := 0; i < len(style); i++ {
		if c := style[i]; !isASCIISpace(c) {
			sb.WriteByte(c)
		}
	}
	flat := strings.ToLower(sb.String())
	return strings.Contains(flat, "display:none") ||
		strings.Contains(flat, "visibility:hidden")
}

// isASCIISpace reports whether b is ASCII whitespace.
func isASCIISpace(b byte) bool {
	switch b {
	case ' ', '\t', '\n', '\v', '\f', '\r':
		return true
	default:
		return false
	}
}

// collectHiddenContent walks the parse tree appending every fragment on the
// hidden surface. concealed carries down from an ancestor that hides its
// subtree, so text nested inside a display:none container is collected too.
//
// Comments are always collected wherever they sit. A comment inside an
// executable script is impossible by construction: the tokenizer makes that
// region raw text, so the walk never reaches it as a comment node.
func collectHiddenContent(b *strings.Builder, n *html.Node, concealed bool) {
	switch n.Type {
	case html.CommentNode:
		writeHiddenFragment(b, n.Data)
		return
	case html.TextNode:
		if concealed {
			writeHiddenFragment(b, n.Data)
		}
		return
	case html.ElementNode:
		if isExecutableScriptNode(n) {
			// The executed body itself leaves the surface, so stop concealing
			// and let the text children fall through unwritten. Children are
			// still walked: in SVG and MathML a script body is parsed as
			// markup, so a nested <script type="application/json"> is a real
			// element whose data the browser never executes. Returning here
			// instead would drop that data block from the scan.
			concealed = false
		} else if !concealed && elementConcealsText(n) {
			concealed = true
		}
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		collectHiddenContent(b, c, concealed)
	}
}

// writeHiddenFragment appends one fragment and the newline that keeps
// adjacent fragments from fusing into a match that exists in neither.
func writeHiddenFragment(b *strings.Builder, s string) {
	if s == "" {
		return
	}
	b.WriteString(s)
	b.WriteByte('\n')
}

// extractHiddenContent returns the concatenated hidden surface of an HTML
// document for injection scanning.
//
// The error branch fails closed by handing the scanner the whole document. It
// is unreachable as called: html.Parse reports only reader errors and a
// strings.Reader has none, and the HTML parsing algorithm is defined to
// recover from any byte sequence rather than reject one. It stays because the
// failure direction has to be right if this ever reads from a network body.
func extractHiddenContent(doc string) string {
	root, err := html.Parse(strings.NewReader(doc))
	if err != nil {
		return doc
	}
	var b strings.Builder
	collectHiddenContent(&b, root, false)
	return b.String()
}

// requestMeta extracts the client IP (port stripped) and a unique request ID
// from the incoming request. Used by all proxy handler paths.
func requestMeta(r *http.Request) (clientIP, requestID string) {
	clientIP = r.RemoteAddr
	if host, _, err := net.SplitHostPort(clientIP); err == nil {
		clientIP = host
	}
	// A minted ID carries this process's origin proof, so receipt content
	// scanning knows it is Pipelock's own and skips it. If minting fails the
	// counter ID is used, which receipts scan as ordinary content.
	if requestID = receiptcontent.NewRequestID(); requestID == "" {
		requestID = fmt.Sprintf("%s%d", receiptcontent.RequestIDPrefix, requestCounter.Add(1))
	}
	return
}

// httpAuditEvent carries the descriptive fields of an HTTP-shaped audit event.
//
// These are grouped so newHTTPAuditContext stays inside the project's
// six-parameter limit. The request context deliberately stays a separate
// positional parameter rather than joining the struct: it is what carries the
// agent label's provenance grade, and a struct field is easy to leave unset,
// which is exactly the failure that shipped an ungraded first version of this
// change.
type httpAuditEvent struct {
	Method    string
	TargetURL string
	ClientIP  string
	RequestID string
	Agent     string
}

// newHTTPAuditContext builds an audit context for an HTTP-shaped event.
//
// reqCtx is REQUIRED and carries the agent label's provenance grade. It is a
// mandatory parameter rather than an optional With-style call because an
// optional carrier is a carrier that gets forgotten: the first version of this
// change added a request-aware helper beside this one and wired zero call
// sites, so every event reported its grade as unknown and the SIEM identity
// fields were withheld even from infrastructure-bound deployments. Pass the
// request context where one exists; pass context.Background() only where none
// genuinely does, which yields the fail-closed unknown grade explicitly.
func newHTTPAuditContext(reqCtx context.Context, logger *audit.Logger, ev httpAuditEvent) audit.LogContext {
	ctx, err := audit.NewHTTPLogContext(ev.Method, ev.TargetURL, ev.ClientIP, ev.RequestID, ev.Agent)
	if err != nil {
		// Build the fallback once and grade it before logging. Logging an
		// ungraded fallback and returning a graded one would make the error
		// event itself the only record claiming unknown provenance.
		fallback := withRequestAuditFields(reqCtx, audit.NewMethodLogContext(ev.Method))
		if logger != nil {
			logger.LogError(fallback, err)
		}
		return fallback
	}
	return withRequestAuditFields(reqCtx, ctx)
}

type attributionKey struct{}

// withResolvedAgent records the resolver result once, before any transport
// can lose the distinction between a label and the policy it runs under.
func withResolvedAgent(ctx context.Context, id edition.AgentIdentity, resolved *edition.ResolvedAgent) context.Context {
	a := id.AttributionFor(resolved)
	if verified, _ := ctx.Value(verifiedChildCredentialKey{}).(bool); verified {
		a = a.WithChildProxyCredential()
	}
	return withAgentProvenance(withPolicyAgent(ctx, id), id.Auth, a)
}

func withAgentProvenance(ctx context.Context, auth envelope.ActorAuth, a edition.Attribution) context.Context {
	ctx = context.WithValue(ctx, ctxKeyAgentAuth, string(auth))
	return context.WithValue(ctx, attributionKey{}, a)
}

// AttributionFromContext returns the unsigned routing snapshot for local
// audit hooks. A context without a resolved request carries no attribution.
func AttributionFromContext(ctx context.Context) edition.Attribution {
	a, _ := ctx.Value(attributionKey{}).(edition.Attribution)
	return a
}

func withRequestAuditFields(reqCtx context.Context, ctx audit.LogContext) audit.LogContext {
	return ctx.WithActorAuth(agentAuthFromContext(reqCtx)).
		WithAttribution(AttributionFromContext(reqCtx)).
		WithCorrelation(correlationFromContext(reqCtx))
}

// agentAuthFromContext returns the provenance grade recorded alongside the
// agent name. A request that never carried a grade yields ActorAuthUnknown,
// which every downstream identity surface treats as untrusted.
func agentAuthFromContext(ctx context.Context) string {
	if auth, ok := ctx.Value(ctxKeyAgentAuth).(string); ok && auth != "" {
		return auth
	}
	return string(envelope.ActorAuthUnknown)
}

// newConnectAuditContext builds an audit context for a CONNECT event.
//
// reqCtx is REQUIRED for the same reason it is on newHTTPAuditContext: the
// grade has to ride the context or every CONNECT event silently reports
// unknown provenance.
func newConnectAuditContext(reqCtx context.Context, logger *audit.Logger, target, clientIP, requestID, agent string) audit.LogContext {
	ctx, err := audit.NewConnectLogContext(target, clientIP, requestID, agent)
	if err != nil {
		fallback := withRequestAuditFields(reqCtx, audit.NewMethodLogContext(http.MethodConnect))
		if logger != nil {
			logger.LogError(fallback, err)
		}
		return fallback
	}
	return withRequestAuditFields(reqCtx, ctx)
}

const defaultVersion = "0.0.0-dev.unknown"

// Version is set at build time via ldflags. Source builds use cliutil's
// build-info fallback so direct proxy users report the same version as the CLI.
var Version = defaultVersion

// init propagates the CLI's resolved version whenever this package was not
// stamped itself. The secondary build targets in the Makefile and release
// config stamp only cliutil.Version, so removing this would return those
// binaries to reporting the dev placeholder in startup logs and /health.
func init() {
	Version = resolvedVersion(Version, cliutil.Version)
}

func resolvedVersion(version, cliVersion string) string {
	if version != defaultVersion {
		return version
	}
	return cliVersion
}

// editionSnapshot wraps an Edition for atomic pointer storage.
type editionSnapshot struct{ edition.Edition }

type contextDialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

// Proxy is the Pipelock fetch proxy server.
type Proxy struct {
	httpEgressRun    *atomic.Pointer[egresswriter.Run]
	httpEgressRotate func(*egresswriter.Run) (*egresswriter.Run, func(), error)

	receiptEffects       proxyReceiptEffects
	cfgPtr               atomic.Pointer[config.Config]
	issuerCookieRuntime  atomic.Pointer[issuerCookieRuntime]
	scannerPtr           atomic.Pointer[scanner.Scanner]
	editionPtr           atomic.Pointer[editionSnapshot]
	sessionMgrPtr        atomic.Pointer[SessionManager] // nil when taint and profiling are both disabled
	taintRecorder        session.Recorder               // optional invocation-owned state shared with an MCP sandbox
	tlsCRLMu             sync.Mutex
	tlsCRLAddr           string
	tlsCRLWarnOnce       sync.Once
	certCachePtr         atomic.Pointer[certgen.CertCache]      // nil when TLS interception disabled
	entropyTrackerPtr    atomic.Pointer[scanner.EntropyTracker] // nil when entropy budget disabled
	fragmentBufferPtr    atomic.Pointer[scanner.FragmentBuffer] // nil when fragment reassembly disabled
	redactionRuntimePtr  atomic.Pointer[redactionRuntime]       // nil when redaction disabled
	redactMatcherPtr     atomic.Pointer[redact.Matcher]         // nil when redaction disabled
	reqPolicyPtr         atomic.Pointer[reqpolicy.Matcher]      // nil when request_policy disabled
	contractLoaderPtr    atomic.Pointer[contractruntime.Loader] // nil when learn_lock is disabled
	contractWatch        contractWatchState                     // active-manifest watcher for the published loader
	authorityVerifier    authority.Verifier                     // nil preserves pre-authority forwarding behavior
	logger               *audit.Logger
	omitEventLookupHints bool
	// eventLookupHintsSet records an explicit WithEventLookupHints choice.
	// Without one, refusals offer the explain command only when the audit
	// logger appends blocked events to a JSON file explain event can open.
	eventLookupHintsSet  bool
	metrics              *metrics.Metrics
	ks                   *killswitch.Controller
	ksAPI                *killswitch.APIHandler
	sessionAPI           *SessionAPIHandler
	dialer               contextDialer
	egressProxy          egressProxyRoute
	childForwardIdentity *edition.AgentIdentity // set only on an invocation-owned child helper
	childForwardAgent    edition.ResolvedAgent
	wsTLSConfig          *tls.Config
	wsEgressRunPtr       *atomic.Pointer[egresswriter.Run]
	wsEgressRotateFn     func(*egresswriter.Run) (*egresswriter.Run, func(), error)
	client               *http.Client
	tlsTransport         *http.Transport // shared Transport for TLS interception upstream connections
	server               *http.Server
	agentServers         []httpstream.GatedServer // per-agent listeners (managed by CLI)
	shutdownGrace        time.Duration            // graceful shutdown bound; zero means defaultShutdownGrace
	startTime            time.Time
	reloadSerialMu       sync.Mutex        // serializes staging by concurrent Reload calls
	reloadMu             sync.RWMutex      // serializes publication and coherent request-time runtime snapshots
	ceeAdmissionLocked   func()            // test hook: called while a CEE admission owns reloadMu.RLock
	connectCEEReady      func()            // test hook: between CONNECT's CEE snapshot and signal recording
	reloadLocked         func()            // test hook: called after Reload owns reloadMu.Lock
	a2aCardBaseline      *mcp.CardBaseline // Agent Card drift detection across requests
	captureObs           capture.CaptureObserver
	sizeExemptScanBudget sizeExemptScanBudget
	recorder             *recorder.Recorder                    // flight recorder for tamper-evident evidence (nil = disabled)
	session              string                                // recorder session this process records under; "proxy" when unset (see WithSession)
	recoveredSession     atomic.Pointer[string]                // fresh run session adopted after torn-tail recovery; overrides session
	reloadTailCheck      receipt.TailCheckCache                // evidence shards reload already validated; each reload re-checks only changed bytes
	receiptEmitterPtr    atomic.Pointer[receipt.Emitter]       // v1 action receipt emitter (nil = disabled)
	v2EmitterPtr         atomic.Pointer[proxydecision.Emitter] // v2 proxy_decision emitter, dual-emitted with v1 (nil = disabled)
	v2EmitFailLog        receipt.FailureLog                    // rate-limits the repeated error line from a latched v2 emitter; reset on reload
	receiptGroupPtr      atomic.Pointer[receiptGroupRuntime]   // paired per-shard emitters; nil uses the legacy single chain
	receiptKeyPath       string                                // active signing key path, for reload comparison
	receiptKeysMu        sync.Mutex                            // guards receiptKeysHeld
	receiptKeysHeld      []string                              // hex public keys this process has loaded to sign receipts
	envelopeEmitterPtr   atomic.Pointer[envelope.Emitter]      // mediation envelope emitter (nil = disabled)
	envelopeVerifierPtr  atomic.Pointer[envelope.Verifier]     // inbound mediation envelope verifier (nil = disabled)
	envelopeReplayState  *envelope.Verifier                    // last enabled verifier; guarded by reloadSerialMu
	shieldEngine         *shield.Engine                        // browser shield HTML/JS rewriter (nil = not initialized)
	frozenTools          *FrozenToolRegistry                   // frozen tool inventories for airlock hard tier
	wd                   *health.Watchdog                      // wedge-detection watchdog (nil = disabled)
	probeInflight        atomic.Bool                           // singleflight guard for scannerProbe (prevents goroutine leak when scanner wedges)
	metricsTargetPtr     atomic.Pointer[metricsDialTarget]     // resolved metrics listener; rebuilt when MetricsListen changes
	lookupMetricsHost    func(context.Context, string) ([]string, error)
	// responseBodyLimit is an internal test seam. Production leaves it zero
	// and uses fetch_proxy.max_response_mb.
	responseBodyLimit int64
}

func (p *Proxy) responseScanBodyLimit(cfg *config.Config) int64 {
	if p != nil && p.responseBodyLimit > 0 {
		return p.responseBodyLimit
	}
	return int64(cfg.FetchProxy.MaxResponseMB) * 1024 * 1024
}

// Option configures optional Proxy behavior.
type Option func(*Proxy)

// WithEventLookupHints overrides whether refusals offer the explain command.
// By default New offers it only when the logger appends blocked events to a JSON file.
func WithEventLookupHints(enabled bool) Option {
	return func(p *Proxy) {
		p.omitEventLookupHints = !enabled
		p.eventLookupHintsSet = true
	}
}

// WithKillSwitch sets the emergency deny-all kill switch controller.
func WithKillSwitch(ks *killswitch.Controller) Option {
	return func(p *Proxy) { p.ks = ks }
}

// WithChildForwardIdentity binds the helper to an already resolved MCP policy.
// Requests to this dedicated Proxy must be served by ChildForwardHandler.
func WithChildForwardIdentity(identity edition.AgentIdentity, agent *edition.ResolvedAgent) Option {
	return func(p *Proxy) {
		p.childForwardIdentity = &identity
		p.childForwardAgent = edition.ResolvedAgent{Name: identity.Profile, Budget: edition.NoopBudget}
		if agent != nil {
			p.childForwardAgent.Budget = agent.Budget
			p.childForwardAgent.LicenseRevoked = agent.LicenseRevoked
			p.childForwardAgent.LicenseExpiresAt = agent.LicenseExpiresAt
		}
	}
}

// WithKillSwitchAPI sets the kill switch API handler for registering routes.
func WithKillSwitchAPI(api *killswitch.APIHandler) Option {
	return func(p *Proxy) { p.ksAPI = api }
}

// WithCaptureObserver sets the policy capture observer for recording verdicts
// at each proxy scanning stage. Pass nil to disable capture (NopObserver is
// used by default).
func WithCaptureObserver(obs capture.CaptureObserver) Option {
	return func(p *Proxy) { p.captureObs = obs }
}

// WithRecorder sets the flight recorder for tamper-evident evidence logging.
// When non-nil, the proxy records enforcement decisions to the hash-chained
// evidence log. Pass nil to disable (default).
func WithRecorder(rec *recorder.Recorder) Option {
	return func(p *Proxy) { p.recorder = rec }
}

// WithSession sets the recorder session this process records its own
// decision entries under. Callers set this to the SAME run session ID
// returned by recorder.AcquireRunSession for the recorder passed to
// WithRecorder, so this proxy's own decision entries land in the same
// chain as the receipt and proxy_decision emitters built from that
// recorder. Leaving it unset keeps the historical literal "proxy".
// recordingSession is the session this proxy records under: a run adopted by
// torn-tail recovery, else the configured session, else the default base.
func (p *Proxy) recordingSession() string {
	if s := p.recoveredSession.Load(); s != nil && *s != "" {
		return *s
	}
	if p.session != "" {
		return p.session
	}
	return recorder.DefaultSessionBase
}

func WithSession(session string) Option {
	return func(p *Proxy) { p.session = session }
}

// WithReceiptEmitter sets the action receipt emitter. When non-nil, the proxy
// emits signed action receipts for every enforcement decision to the flight
// recorder. Pass nil to disable (default).
func WithReceiptEmitter(e *receipt.Emitter) Option {
	return func(p *Proxy) {
		p.receiptEmitterPtr.Store(e)
		p.noteReceiptSignerKey(e.SignerKeyHex())
	}
}

// noteReceiptSignerKey records a key this process loaded to sign receipts.
// A reload may resume a session tail signed by any recorded key: each one is
// a key this process held, whereas a key found only in the evidence
// directory proves nothing about who wrote it.
func (p *Proxy) noteReceiptSignerKey(key string) {
	if key == "" {
		return
	}
	p.receiptKeysMu.Lock()
	defer p.receiptKeysMu.Unlock()
	if !slices.Contains(p.receiptKeysHeld, key) {
		p.receiptKeysHeld = append(p.receiptKeysHeld, key)
	}
}

// receiptSignerKeysHeld returns a copy of the keys recorded by
// noteReceiptSignerKey.
func (p *Proxy) receiptSignerKeysHeld() []string {
	p.receiptKeysMu.Lock()
	defer p.receiptKeysMu.Unlock()
	return slices.Clone(p.receiptKeysHeld)
}

// WithV2ReceiptEmitter sets the v2 proxy_decision emitter. When non-nil, the
// proxy dual-emits a signed EvidenceReceipt v2 proxy_decision alongside every v1
// action receipt the proxy emit path produces (fetch, forward, CONNECT,
// intercept, WebSocket, reverse, and MCP-over-HTTP that transits the proxy).
// Standalone MCP transports use internal/mcp EmitMCPDecision with the same v2
// emitter threaded through MCPProxyOpts. Pass nil to disable (default). v2
// emission is gated on the same receipt intent as v1 (flight recorder + signing
// key); no separate config flag.
func WithV2ReceiptEmitter(e *proxydecision.Emitter) Option {
	return func(p *Proxy) { p.v2EmitterPtr.Store(e) }
}

// WithReceiptKeyPath sets the initial signing key path for reload comparison.
// Must match the key used to construct the emitter passed to WithReceiptEmitter
// so that reload can detect key rotation.
func WithReceiptKeyPath(path string) Option {
	return func(p *Proxy) { p.receiptKeyPath = path }
}

// WithContractLoader sets the lock-runtime loader. Tests use this to install
// a real loader without routing through YAML config.
func WithContractLoader(loader *contractruntime.Loader) Option {
	return func(p *Proxy) { p.contractLoaderPtr.Store(loader) }
}

// WithAuthorityVerifier installs the external-grant verifier used by every
// forwarding surface. A nil verifier preserves existing behavior while still
// consuming the reserved carrier so grants never leak upstream.
func WithAuthorityVerifier(verifier authority.Verifier) Option {
	return func(p *Proxy) { p.authorityVerifier = verifier }
}

// WithEnvelopeEmitter sets the mediation envelope emitter. When non-nil, the
// proxy injects signed mediation envelopes into proxied requests. Pass nil to
// disable (default).
func WithEnvelopeEmitter(e *envelope.Emitter) Option {
	return func(p *Proxy) { p.envelopeEmitterPtr.Store(e) }
}

// WithHealthWatchdog overrides the wedge-detection watchdog the proxy would
// otherwise build from cfg.HealthWatchdog. Used by tests to inject a watchdog
// with a controllable probe (e.g. one that hangs to simulate scanner
// deadlock). Setting this implicitly opts in to watchdog wiring even if
// cfg.HealthWatchdog.Enabled is false.
func WithHealthWatchdog(wd *health.Watchdog) Option {
	return func(p *Proxy) { p.wd = wd }
}

// FetchResponse is the JSON response returned by the /fetch endpoint.
type FetchResponse struct {
	URL         string `json:"url"`
	Agent       string `json:"agent,omitempty"`
	StatusCode  int    `json:"status_code,omitempty"`
	ContentType string `json:"content_type,omitempty"`
	Title       string `json:"title,omitempty"`
	Content     string `json:"content,omitempty"`
	Error       string `json:"error,omitempty"`
	Blocked     bool   `json:"blocked"`
	BlockReason string `json:"block_reason,omitempty"`
	Hint        string `json:"hint,omitempty"`
	Layer       string `json:"layer,omitempty"`
	// ShieldRewrite is the client-visible summary for a Browser Shield body rewrite.
	ShieldRewrite string `json:"shield_rewrite,omitempty"`
	// RequestID is the ID recorded for a blocked fetch, matching the
	// X-Pipelock-Request-ID header. The uniform block_all refusal omits it.
	RequestID string `json:"request_id,omitempty"`
}

const shieldRewriteHeader = "X-Pipelock-Shield-Rewrite"

const (
	adaptiveEnforcementLayer        = "adaptive_enforcement"
	adaptiveRecoverHint             = "wait for auto-recovery or run pipelock session reset <key>"
	invocationAdaptiveRecoverHint   = "wait for auto-recovery (invocation sessions cannot be reset via the admin API; signed --adaptive-reset-file applies only to local subprocess MCP servers)"
	adaptiveBlockedReason           = "blocked by adaptive enforcement"
	adaptiveRecoveryResidualExpired = "residual_score_expired"
	adaptiveRecoveryTimer           = "time_based_recovery"
	adaptiveRecoveryClean           = "clean_request_recovery"
)

// New creates a new fetch proxy from config.
func New(cfg *config.Config, logger *audit.Logger, sc *scanner.Scanner, m *metrics.Metrics, opts ...Option) (*Proxy, error) {
	parentAddr, parentErr := cfg.EgressProxy.DialAddress()
	if parentErr != nil {
		return nil, parentErr
	}
	if err := refuseLiteralEgressProxyTarget(parentAddr); err != nil {
		return nil, err
	}
	p := &Proxy{
		sizeExemptScanBudget: sizeExemptScanBudget{responses: processResponses.Load()},
		logger:               logger,
		metrics:              m,
		startTime:            time.Now(),
		a2aCardBaseline:      mcp.NewCardBaseline(1000), // 1000-entry LRU for Agent Card drift detection
	}
	p.egressProxy.addr = parentAddr
	for _, opt := range opts {
		opt(p)
	}
	if p.captureObs == nil {
		p.captureObs = capture.NopObserver{}
	}
	p.cfgPtr.Store(cfg)
	issuerStore := newIssuerBoundCookieStore()
	if issuerCookieEnabled(cfg) {
		issuerStore = newPersistentIssuerCookieStore(logger)
	} else if path, pathErr := issuerCookieStatePath(); pathErr == nil {
		// Do not leave evidence available to a later enabled startup.
		if removeErr := os.Remove(path); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) && logger != nil {
			logger.LogError(audit.NewMethodLogContext("ISSUER_COOKIE"), fmt.Errorf("issuer cookie state reset failed: %w", removeErr))
		}
	}
	p.issuerCookieRuntime.Store(&issuerCookieRuntime{
		cfg: cfg, store: issuerStore, query: p.newObservedIssuerQueryStore(),
		replay: nextIssuerQueryReplayStore(nil, cfg, 0),
	})
	p.scannerPtr.Store(sc)
	p.refreshMetricsDialTarget(cfg.MetricsListen)

	if p.currentContractLoader() == nil {
		loader, loaderErr := buildContractLoader(cfg)
		if loaderErr != nil {
			return nil, loaderErr
		}
		p.contractLoaderPtr.Store(loader)
	}

	// Wedge-detection watchdog. Constructed when health_watchdog.enabled is
	// true (the documented default), unless WithHealthWatchdog already
	// installed a test override. The probe scans a synthetic fail-fast
	// scheme through the live scanner with an Interval/2 budget; any
	// non-nil error (including timeout) is treated as a wedge. Heartbeats
	// from Scan() come via Scanner.SetHeartbeat below.
	if cfg.HealthWatchdog.Enabled || p.wd != nil {
		if p.wd == nil {
			wd, wdErr := health.New(health.Config{
				Interval: cfg.HealthWatchdog.IntervalDuration(),
				Probe:    p.scannerProbe,
			})
			if wdErr != nil {
				return nil, fmt.Errorf("health watchdog init: %w", wdErr)
			}
			p.wd = wd
		}
		p.installScannerHeartbeat(sc)
	}

	// Startup envelope wiring mirrors the reload lane: ensure an
	// enabled envelope always has the canonical policy hash installed,
	// and when sign:true is configured, replace any header-only
	// startup emitter with a signer-backed instance before the first
	// request is served. This closes the cold-start gap where the
	// runtime passed WithEnvelopeEmitter(header-only) and the signer
	// would not appear until the first reload.
	if cfg.MediationEnvelope.Enabled {
		if em := p.envelopeEmitterPtr.Load(); em == nil || (cfg.MediationEnvelope.Sign && !em.HasSigner()) {
			stage, err := p.buildEnvelopeEmitter(cfg)
			if err != nil {
				return nil, fmt.Errorf("envelope emitter init: %w", err)
			}
			if stage.enabled {
				p.envelopeEmitterPtr.Store(stage.emitter)
			}
		} else {
			em.UpdateConfigHash(cfg.CanonicalPolicyHash())
		}
	}
	verifier, err := buildInboundEnvelopeVerifier(cfg)
	if err != nil {
		return nil, fmt.Errorf("inbound envelope verifier init: %w", err)
	}
	p.envelopeVerifierPtr.Store(verifier)
	p.envelopeReplayState = verifier

	// Build edition (agent registry in enterprise, noop in OSS).
	ed, edErr := edition.NewEditionFunc(cfg, sc)
	if edErr != nil {
		return nil, fmt.Errorf("edition init: %w", edErr)
	}
	p.editionPtr.Store(&editionSnapshot{ed})

	if sessionManagerEnabled(cfg) {
		adaptiveCfg, airlockCfg := sessionProfilingConfigs(cfg)
		smOpts := SessionManagerOptions{Logger: logger, AirlockCfg: airlockCfg}
		sm := NewSessionManager(&cfg.SessionProfiling, adaptiveCfg, m, smOpts)
		if cfg.SessionProfiling.Enabled && cfg.BehavioralBaseline.Enabled {
			// Fail closed: a configured-enabled behavioral baseline that cannot
			// initialize must not be silently swallowed (that leaves enforcement
			// off while the operator believes deviations are blocked).
			if err := sm.EnableBaseline(&cfg.BehavioralBaseline); err != nil {
				// Fail closed AND clean up: sm is not yet stored in
				// sessionMgrPtr, so nothing else would ever close its
				// background goroutines (mirrors the Reload staging path).
				sm.Close()
				return nil, fmt.Errorf("behavioral baseline init: %w", err)
			}
			sm.WarnUnproducibleBaselineProfiles(baselineConfiguredIdentityNames(cfg))
		}
		p.sessionMgrPtr.Store(sm)
	}

	// Initialize shield engine and frozen tool registry.
	p.shieldEngine = shield.NewEngine(cfg.BrowserShield.TrackingDomains)
	p.frozenTools = NewFrozenToolRegistry()

	p.setupCEE(&cfg.CrossRequestDetection)

	if err := p.setupRedaction(cfg, sc); err != nil {
		return nil, err
	}

	if err := p.setupRequestPolicy(cfg); err != nil {
		return nil, err
	}

	// Create session admin API handler when the resolved runtime config has an
	// API token. ResolveRuntime applies env-over-YAML precedence before this
	// point, so this path does not repeat token resolution.
	apiToken := cfg.EffectiveKillSwitchAPIToken()
	if apiToken != "" {
		p.sessionAPI = NewSessionAPIHandler(SessionAPIOptions{
			SessionMgrPtr: &p.sessionMgrPtr,
			EntropyPtr:    &p.entropyTrackerPtr,
			FragmentPtr:   &p.fragmentBufferPtr,
			Metrics:       m,
			Logger:        logger,
			APIToken:      apiToken,
			// Reuse the exact resolver every proxy transport uses so
			// /api/v1/adaptive/whoami sees the same context override
			// (per-agent listener binding) and, in enterprise editions,
			// source-CIDR binding that real traffic on this request would.
			ResolveAgentIdentity: func(r *http.Request) edition.AgentIdentity {
				p.reloadMu.RLock()
				defer p.reloadMu.RUnlock()
				_, id := p.resolveAgentFromRequest(r)
				return id
			},
			Config: p.cfgPtr.Load,
		})
	}

	p.dialer = &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	transport := &http.Transport{
		DialContext:           p.ssrfSafeDialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: time.Duration(cfg.FetchProxy.TimeoutSeconds) * time.Second,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		// Force identity encoding so compressed-response guards in
		// forward.go and the compressed-SSE guards in sse.go see the
		// original upstream Content-Encoding header. Without this, Go's
		// default transport auto-sends Accept-Encoding: gzip and
		// transparently decompresses the response, stripping the header
		// before pipelock's scanner sees it. That let gzip'd SSE
		// streams slip past fail-closed while br/zstd correctly blocked
		// (external review finding #3). Matches the pattern at
		// newTLSInterceptTransport and intercept.go.
		DisableCompression: true,
	}

	p.client = &http.Client{
		Transport: killSwitchEgressTransport{next: transport, ks: p.ks, strict: p.childForwardIdentity != nil, onDeny: p.recordEgressKillSwitchDeny},
		Timeout:   time.Duration(cfg.FetchProxy.TimeoutSeconds) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) (retErr error) {
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects (max 5)")
			}
			originalURL := via[0].URL.String()
			redirectURL := req.URL.String()
			evidence, _ := req.Context().Value(httpEgressKeyForFetch{}).(*httpEgressTracker)
			if evidence != nil {
				evidence.upstream = req.URL
			}
			defer func() {
				if blockedErr, ok := blockedRequestErrorFrom(retErr); ok && blockedErr.target == "" {
					blockedErr.target = redirectURL
				}
			}()
			clientIP, _ := req.Context().Value(ctxKeyClientIP).(string)
			requestID, _ := req.Context().Value(ctxKeyRequestID).(string)
			agentName, _ := req.Context().Value(ctxKeyAgent).(string)
			logger.WithCorrelation(correlationFromContext(req.Context())).WithAttribution(AttributionFromContext(req.Context())).
				LogRedirect(originalURL, redirectURL, clientIP, requestID, agentName, len(via))
			// Scan redirect URL with the per-agent scanner when available.
			// Handlers attach the resolved agent config/scanner to the
			// request context so redirect enforcement matches the agent
			// profile, not the global default. Falls back to the global
			// config/scanner for backward compatibility (pre-agent paths).
			currentCfg, _ := req.Context().Value(ctxKeyAgentConfig).(*config.Config)
			if currentCfg == nil {
				currentCfg = p.cfgPtr.Load()
			}
			currentScanner, _ := req.Context().Value(ctxKeyAgentScanner).(*scanner.Scanner)
			if currentScanner == nil {
				currentScanner = p.scannerPtr.Load()
			}
			if redirectReplaysBodyToNewAuthority(req, via) {
				return newRedirectBlockedRequest(scannerLabelBodyDLP, "redirect replay changes destination authority")
			}
			if admitted, ok := req.Context().Value(ctxKeyEntropyWarnRoute).(*BodyEntropyWarnRouteMatch); ok && admitted != nil {
				matched := matchBodyEntropyWarnRoute(BodyScanRequest{
					Scheme: req.URL.Scheme, Method: req.Method, ContentType: req.Header.Get(headerContentType),
					Host: req.URL.Hostname(), EntropyRoutePath: req.URL.EscapedPath(), ContentEntropyAction: config.ActionBlock,
					ContentEntropyWarnRoutes: currentCfg.RequestBodyScanning.ContentEntropyWarnRoutes,
				}, time.Now().UTC())
				if matched == nil || *matched != *admitted {
					return newRedirectBlockedRequest(scannerLabelBodyEntropy, "redirect replay left the admitted entropy warning route")
				}
			}
			redirectWarnCtx := scanner.DLPWarnContextFromCtx(req.Context())
			redirectWarnCtx.Method = recordedRequestMethod(req)
			redirectWarnCtx.URL = redirectURL
			redirectWarnCtx.ClientIP = clientIP
			redirectWarnCtx.RequestID = requestID
			redirectWarnCtx.Agent = agentName
			redirectWarnCtx.PolicyHash = currentCfg.CanonicalPolicyHash()
			// Derive transport from the original request context so
			// forward-proxy redirects log and audit as "forward" and
			// fetch-proxy redirects log as "fetch". Hard-coding
			// TransportFetch here mislabels every forward-proxy
			// redirect - both paths share p.client and therefore
			// share this CheckRedirect closure.
			redirectTransport := TransportFetch
			if t, ok := req.Context().Value(ctxKeyRedirectTransport).(string); ok && t != "" {
				redirectTransport = t
				redirectWarnCtx.Transport = t
			} else {
				redirectWarnCtx.Transport = TransportFetch
			}
			redirectScanCtx := scanner.WithDLPWarnContext(req.Context(), redirectWarnCtx)
			redirectScanCtx = scanner.WithOAuthAuthorizationMethod(redirectScanCtx, req.Method)
			// Forward redirects are returned to the client, so this admission
			// must not spend a slot for an unissued request. The client's next
			// request calls Scan and atomically consumes its own slot. Fetch
			// redirects dispatch here and keep consuming in this callback.
			var result scanner.Result
			urlCheck := p.metrics.BeginEgressCheck()
			if redirectTransport == TransportForward {
				// This hop is only a proposed Location. The client must
				// submit it separately and obtain its own allow receipt.
				var replayUsed bool
				replay, _ := req.Context().Value(issuerQueryReplayScopeKey{}).(issuerQueryReplayScope)
				result = currentScanner.ScanPreflight(replay.scanContext(redirectScanCtx, req.URL, &replayUsed), redirectURL)
			} else {
				result = currentScanner.Scan(redirectScanCtx, redirectURL)
			}
			urlCheckStatus := egressobserve.URL(result)
			urlCheck.Finish(urlCheckStatus)
			evidence.checkURL(urlCheckStatus)
			// Fetch follows its own redirects, so the response that produced this
			// hop is first-hand proof of what the source issued. A delegated
			// source route lets that exact Location past the entropy heuristic
			// only; forward redirects return to the client and mint at delivery.
			issuedRelief := false
			if redirectTransport != TransportForward && entropyFinding(result) {
				if allowCtx, used, ok := p.fetchIssuedRedirectContext(redirectScanCtx, currentCfg, req); ok {
					rescanCheck := p.metrics.BeginEgressCheck()
					rescanned := currentScanner.Scan(allowCtx, redirectURL)
					rescanCheckStatus := egressobserve.URL(rescanned)
					rescanCheck.Finish(rescanCheckStatus)
					evidence.checkURL(rescanCheckStatus)
					if used.Load() {
						result, issuedRelief = rescanned, true
					}
				}
			}
			if evidence != nil {
				evidence.sentURLResult(httpRedirectURL, currentScanner, redirectURL, withoutFragment(redirectURL), result, urlResultBlocks(currentCfg, currentScanner, redirectURL, result))
			}
			p.metrics.RecordURLDecisions(redirectTransport, result.Decisions)
			redirectAuditCtx := newHTTPAuditContext(req.Context(), logger, httpAuditEvent{Method: recordedRequestMethod(req), TargetURL: redirectURL, ClientIP: clientIP, RequestID: requestID, Agent: agentName})
			if issuedRelief && result.Allowed {
				shard := receiptShardFromContext(req.Context())
				shard.Transport = redirectTransport
				if err := p.recordIssuerQueryAllow(currentCfg, redirectAuditCtx, redirectURL, requestID, agentName, recordedRequestMethod(req), issuerQueryIssuedRedirect, withReceiptCredentialContext(shard, req.Context())); err != nil {
					if isNativeCapacityStop(err) {
						return err
					}
					blockedErr := newIssuerAllowReceiptBlockedRequest(err)
					blockedErr.code = blockreason.ResponseReceiptFailed
					logger.LogBlocked(redirectAuditCtx, blockedErr.layer, blockedErr.detail)
					return blockedErr
				}
			}
			if err := p.recordCredentialAudienceAllows(currentCfg, redirectAuditCtx, result.CredentialAudienceAllows, redirectTransport, recordedRequestMethod(req), redirectURL, requestID, agentName, withReceiptCredentialContext(receiptShardFromContext(req.Context()), req.Context())); err != nil {
				if isNativeCapacityStop(err) {
					return err
				}
				blockedErr := newCredentialAudienceReceiptBlockedRequest(err)
				blockedErr.code = blockreason.ResponseReceiptFailed
				logger.LogBlocked(redirectAuditCtx, blockedErr.layer, blockedErr.detail)
				return blockedErr
			}
			*req = *req.WithContext(withAllowedSSRFDialScanSnapshot(redirectScanCtx, currentScanner, req.URL.Hostname(), effectiveURLPort(req.URL), result))
			if !result.Allowed {
				actx := redirectAuditCtx
				if urlResultBlocks(currentCfg, currentScanner, redirectURL, result) {
					// Preserve the originating scanner label (SSRF,
					// DLP, blocklist, …) in the typed block error so
					// receipts, metrics, and /fetch hints can tell
					// operators *which* scanner made the decision
					// instead of reporting every denial as a generic
					// "redirect" block.
					logger.LogBlockedDetail(actx, result.Scanner, fmt.Sprintf("redirect from %s blocked: %s", originalURL, result.Reason), auditDetailFromResult(result))
					return newRedirectBlockedRequest(result.Scanner, result.Reason)
				}
				logger.LogAnomaly(actx, result.Scanner, fmt.Sprintf("redirect from %s: %s", originalURL, result.Reason), result.Score)
			}
			if !result.Allowed || result.IsAdaptiveNeutral() {
				if hop, ok := req.Context().Value(ctxKeyRedirectNoCleanCredit).(*atomic.Bool); ok {
					hop.Store(true)
				}
			}
			scannerMatched := !result.Allowed
			// net/http copies custom headers to redirected requests. Recheck
			// destination-bound credentials against this hop before dispatch.
			if currentCfg.RequestBodyScanning.Enabled && currentCfg.RequestBodyScanning.ScanHeaders {
				var headerObservation httpEgressObservation
				headerCheck := p.metrics.BeginEgressCheck()
				var onAllow func([]scanner.CredentialAudienceAllow) error
				if evidence != nil {
					onAllow = func(allows []scanner.CredentialAudienceAllow) error {
						evidence.audience(httpRedirectHeaders, allows)
						return nil
					}
				}
				headerResult := scanRequestHeadersForTargetWithAudience(context.WithValue(headerObservation.withContext(req.Context()), headerDLPMethodKey{}, req.Method), req.Header, currentCfg, currentScanner, redirectURL, nil, onAllow)
				evidence.exemptions(httpRedirectHeaders, headerObservation.headerExemptions())
				headerCheckStatus := headerObservation.header(headerResult)
				headerCheck.Finish(headerCheckStatus)
				evidence.check(headerCheckStatus)
				if headerResult != nil && (headerResult.ScanError != "" || headerResult.CredentialAudienceReceiptErr != nil) {
					evidence.incomplete()
				}
				if len(headerObservation.informational) > 0 {
					evidence.matches(httpRedirectHeaders, headerObservation.informational, false, egressevidence.ByteFormOriginal)
				}
				if headerResult != nil {
					action, hardBlock := headerDLPDecision(headerResult, currentCfg)
					blocked := hardBlock || (action == config.ActionBlock && currentCfg.EnforceEnabled())
					evidence.matches(httpRedirectHeaders, headerResult.DLPMatches, blocked, egressevidence.ByteFormOriginal)
					if blocked {
						redirectReason := headerResult.withAudienceExplanation("redirect headers are not allowed at destination")
						blockedErr := newRedirectBlockedRequest("header_dlp", redirectReason)
						blockedErr.receiptPattern = "redirect blocked: redirect headers are not allowed at destination"
						// A scan that stopped with no finding refuses the hop
						// but is not evidence of a credential in the headers.
						// Configured warnings are retained separately from enforcing matches.
						if headerResult.ScanError != "" && !bodyResultHasFinding(*headerResult) &&
							!slices.ContainsFunc(headerObservation.headerWarnings(redirectURL, currentCfg), scanner.TextDLPMatch.IsAuditFinding) {
							blockedErr.auditClass = audit.BlockClassInfrastructureError
							redirectReason = "request header scan did not finish: " + headerResult.ScanError
							blockedErr.detail = "redirect blocked: " + redirectReason
						}
						logger.LogBlockedDetail(redirectAuditCtx, "header_dlp", redirectReason, redirectBlockDetail(blockedErr.auditClass, redirectReason))
						return blockedErr
					}
				}
			}

			// A 307/308 redirect preserves the original method and body. A
			// git-receive-pack POST therefore remains a push on the redirected
			// target, which must satisfy the same repository allowlist as the
			// admitted request.
			if gitPush := evaluateGitPushAllowlist(currentCfg.GitProtection, req.Method, req.URL); gitPush.Block {
				actx := newHTTPAuditContext(req.Context(), logger, httpAuditEvent{Method: recordedRequestMethod(req), TargetURL: redirectURL, ClientIP: clientIP, RequestID: requestID, Agent: agentName})
				blockedDetail := "redirect from " + originalURL + " blocked: " + gitPush.Reason
				block, observed := p.refuseGitPushAllowlist(currentCfg, logger, actx, gitPush, blockedDetail)
				if block {
					return newRedirectBlockedRequest(scanner.AuditGitProtection, gitPush.Reason)
				}
				if observed {
					if flag, ok := req.Context().Value(ctxKeyRequestPolicyObserved).(*atomic.Bool); ok && flag != nil {
						flag.Store(true)
					}
				}
			}
			redirectRec, _ := req.Context().Value(ctxKeyRedirectSessionRecorder).(session.Recorder)
			var redirectTask *forwardTaskAction
			if redirectTransport == TransportForward {
				// An automatic redirect has no exact task grant. Treat the
				// new destination as a separate action.
				redirectTask = &forwardTaskAction{}
			}
			redirectTaint := evaluateHTTPActionTaint(currentCfg, redirectRec, req.Method, req.URL, requestHasBody(req), redirectTask, true)
			if redirectTaint.Result.Reason == session.TaskPermissionRequired {
				redirectTaint.Result.Decision = session.PolicyBlock
			}
			if redirectTaint.Result.Decision == session.PolicyAsk || redirectTaint.Result.Decision == session.PolicyBlock {
				actx := newHTTPAuditContext(req.Context(), logger, httpAuditEvent{Method: recordedRequestMethod(req), TargetURL: redirectURL, ClientIP: clientIP, RequestID: requestID, Agent: agentName})
				logger.LogTaintDecision(actx, audit.TaintDecision{
					TaintLevel: redirectTaint.Risk.Level.String(), ActionClass: redirectTaint.ActionClass.String(),
					Sensitivity: redirectTaint.Sensitivity.String(), Authority: redirectTaint.Authority.String(),
					Decision: redirectTaint.Result.Decision.String(), Reason: redirectTaint.Result.Reason,
					SourceURL: redirectTaint.Risk.SecurityOriginURL(), SourceKind: redirectTaint.Risk.SecurityOriginKind(),
				})
			}
			switch redirectTaint.Result.Decision {
			case session.PolicyBlock:
				if redirectTaint.Result.Reason == session.TaskPermissionRequired {
					return newRedirectTaintBlockedRequest(redirectTaint, "task_permission_required (submit the redirected operation directly for a separate task decision)")
				}
				return newRedirectTaintBlockedRequest(redirectTaint, redirectTaint.Result.Reason)
			case session.PolicyAsk:
				return newRedirectTaintBlockedRequest(redirectTaint, taintAskRefusalReason(redirectTaint.Result.Reason))
			}
			// Airlock admission on a redirect hop reads the RAW adaptive
			// session (the airlock writer's key), NOT redirectRec above:
			// redirectRec is the CEE-safe taint recorder, whose key folds a
			// named agent to the client IP and would miss a tier the adaptive
			// path set. The originating fetch/forward handler stages the stable
			// session key, then every hop resolves it through the current manager.
			// This avoids retaining a stale SessionState across a hot reload.
			var redirectAirlockSess *SessionState
			redirectAirlockKey, _ := req.Context().Value(ctxKeyRedirectAirlockSession).(string)
			if sm := p.sessionMgrPtr.Load(); sm != nil && redirectAirlockKey != "" {
				redirectAirlockSess = sm.SessionByKey(redirectAirlockKey)
			}
			if redirectAirlockSess == nil {
				redirectAirlockSess = p.airlockSessionForIdentity(currentCfg, agentName, clientIP, envelope.ActorAuth(agentAuthFromContext(req.Context())))
			}
			if redirectSess := redirectAirlockSess; redirectSess != nil {
				tier := airlockTierForScope(redirectSess, adaptiveScopeForHost(req.URL.Hostname()))
				if allowed, reason := ClassifyRequestAction(tier, req, redirectTransport, false); !allowed {
					logger.LogAirlockDeny(redirectSess.key, tier, redirectTransport, recordedRequestMethod(req), clientIP, requestID)
					p.metrics.RecordAirlockDenial(tier, redirectTransport, recordedRequestMethod(req))
					return newRedirectBlockedRequest("airlock", reason+"; "+airlockBlockDetail(adaptiveAudit{logger, clientIP, requestID}, redirectSess, currentCfg, adaptiveScopeForHost(req.URL.Hostname()), tier))
				}
			}

			// request_policy runs before the contract gate so a contract
			// allow can never suppress an operation-policy block.
			if rpRes := p.applyRequestPolicy(requestPolicyInput{
				Host:        req.URL.Hostname(),
				Method:      req.Method,
				AuditMethod: recordedRequestMethod(req),
				Config:      currentCfg,
				Path:        req.URL.EscapedPath(),
				Query:       req.URL.RawQuery,
				ContentType: req.Header.Get(headerContentType),
				Headers:     req.Header,
				BodyRead:    req.Body == nil || req.Body == http.NoBody,
				Transport:   redirectTransport,
				Target:      redirectURL,
				RequestID:   requestID,
				Agent:       agentName,
				AuditCtx:    newHTTPAuditContext(req.Context(), logger, httpAuditEvent{Method: recordedRequestMethod(req), TargetURL: redirectURL, ClientIP: clientIP, RequestID: requestID, Agent: agentName}),
				Emit: func(opts receipt.EmitOpts) error {
					// The outer handler also records the final block on this shard.
					return p.emitRequestPolicyReceipt(withReceiptConfig(withReceiptShard(opts, receiptShardFromContext(req.Context())), currentCfg))
				},
			}); rpRes.Block {
				return newRedirectBlockedRequest(blockLayerRequestPolicy, rpRes.Reason)
			} else if rpRes.Observed {
				if flag, ok := req.Context().Value(ctxKeyRequestPolicyObserved).(*atomic.Bool); ok && flag != nil {
					flag.Store(true)
				}
			}

			contractLoader, _ := req.Context().Value(ctxKeyAgentContractLoader).(*contractruntime.Loader)
			if contractLoader == nil {
				contractLoader = p.currentContractLoader()
			}
			gate, gateErr := EvaluateGate(ContractGateInput{
				Loader:          contractLoader,
				Agent:           policyAgent(req.Context(), agentName),
				URL:             redirectURL,
				Method:          req.Method,
				EffectiveAction: scannerVerdictForGate(scannerMatched),
				ScannerVerdict:  scannerVerdictForGate(scannerMatched),
				ScannerMatched:  scannerMatched,
				Transport:       redirectTransport,
			})
			if gateErr != nil {
				actx := newHTTPAuditContext(req.Context(), logger, httpAuditEvent{Method: recordedRequestMethod(req), TargetURL: redirectURL, ClientIP: clientIP, RequestID: requestID, Agent: agentName})
				logger.LogBlocked(actx, blockLayerContract, "redirect from "+originalURL+" blocked: "+gateErr.Error())
				return newRedirectBlockedRequest(blockLayerContract, "contract evaluation failed")
			}
			if gate.Verdict == config.ActionBlock {
				reason := gate.Reason
				if reason == "" {
					reason = gate.WinningSource
				}
				actx := newHTTPAuditContext(req.Context(), logger, httpAuditEvent{Method: recordedRequestMethod(req), TargetURL: redirectURL, ClientIP: clientIP, RequestID: requestID, Agent: agentName})
				logger.LogBlocked(actx, blockLayerContract, "redirect from "+originalURL+" blocked: "+reason)
				return newRedirectBlockedRequest(blockLayerContract, reason)
			}
			// A forward proxy must deliver this origin's redirect to its
			// client so Location and Set-Cookie retain their browser origin
			// and navigation semantics. Admission above refuses unsafe targets
			// when net/http constructs a redirect request; non-replayable
			// 307/308 responses skip this callback. The original 3xx body/headers
			// still pass through the normal response scanner.
			// Any client-followed request is admitted and signed separately;
			// do not sign an unissued hop or share cookie state in p.client.
			// Fetch mode alone follows internally and refreshes its envelope.
			if redirectTransport == TransportForward {
				// net/http has already opened GetBody for a 307/308. Its
				// ErrUseLastResponse path leaves that unissued body open.
				// Close it here, not req.Response.Body, which is scanned next.
				if req.Body != nil {
					safeClose(req.Body, "unissued redirect body", p.logger)
				}
				return http.ErrUseLastResponse
			}
			if evidence != nil && evidence.failed {
				return fetchReceiptBlockedRequest(req, egresswriter.ErrWriterUnavailable)
			}
			// Mediation envelope refresh: on every allowed redirect,
			// rebuild the envelope on req so ph, hop, and @target-uri
			// reflect the redirected leg rather than the original.
			// The stdlib has already copied headers from via[0] to
			// req; we replace the Pipelock-Mediation slot and re-sign
			// (if signing is active). Any refresh/signing error aborts
			// the redirect so a sign:true deployment never silently
			// degrades to an unsigned or stale-signature hop.
			if err := p.refreshEnvelopeForRedirect(req, via, currentCfg); err != nil {
				return err
			}
			// Fetch follows this hop internally. Record its actual destination
			// and outgoing headers before dispatch, just like the initial send.
			if state, ok := req.Context().Value(fetchReceiptEffectKey{}).(*fetchReceiptEffect); ok {
				state.redirect(req, currentCfg, gate)
			}
			p.recordIssuerForwardSent(currentCfg, agentName, clientIP, envelope.ActorAuth(agentAuthFromContext(req.Context())), req, nil)
			return nil
		},
	}

	if p.receiptEffects.enabled {
		p.client.Transport = fetchReceiptTransport{base: p.client.Transport}
	}
	p.tlsTransport = newTLSInterceptTransport(p.ssrfSafeDialContext, m.RecordTLSHandshake, nil)

	return p, nil
}

// redirectReplaysBodyToNewAuthority reports whether net/http is about to
// replay a request body (the 307/308 path) to a different authority. Body DLP
// suppressions are destination-scoped, so retaining the first-hop decision on
// a changed authority would fail open. Re-evaluation can replace this guard
// when redirect-time body scanning is implemented.
func redirectReplaysBodyToNewAuthority(req *http.Request, via []*http.Request) bool {
	if req == nil || req.URL == nil || req.GetBody == nil || len(via) == 0 {
		return false
	}
	previous := via[len(via)-1]
	if previous == nil || previous.URL == nil {
		return false
	}
	return !strings.EqualFold(req.URL.Host, previous.URL.Host)
}

// refreshEnvelopeForRedirect rebuilds the Pipelock-Mediation header
// on a redirected request so ph, hop, and (if signing is active)
// @target-uri reflect the redirected leg rather than the original.
//
// stdlib's redirect machinery copies headers from via[0] to the new
// req before calling CheckRedirect. That copy includes the original
// Pipelock-Mediation header verbatim - its @target-uri / action /
// timestamp are now stale, and any pipelock1 signature on the
// headers signs a base string for the pre-redirect URL. Without
// this refresh a downstream verifier would reject the redirected
// leg on @target-uri mismatch.
//
// Steps:
//  1. Parse the inbound Pipelock-Mediation header to recover the
//     original envelope fields we want to preserve (Actor, ActorAuth,
//     ReceiptID, SessionTaint, TaskID, RequiresReauth, Verdict).
//  2. Increment Hop.
//  3. Derive fresh body bytes via req.GetBody when the redirect
//     preserves method + body (307/308). On method-switching
//     redirects (303 POST→GET) the stdlib nil's out req.Body and
//     GetBody, so body bytes are nil and content-digest drops.
//  4. Strip any stale Content-Digest the copy propagated from via[0]
//     - the signer will set a fresh one if body bytes are present.
//  5. Call emitter.InjectAndSign on req with the rebuilt BuildOpts.
//
// Any failure to refresh or re-sign the redirected request aborts the
// redirect. sign:true is a hard integrity contract: a redirected hop
// must not continue with a stale or missing pipelock signature.
func (p *Proxy) refreshEnvelopeForRedirect(req *http.Request, via []*http.Request, cfg *config.Config) error {
	// Prefer the request-scoped snapshot so a reload mid-chain cannot flip
	// signing state for this request. A present snapshot with a nil emitter
	// means signing was off at admission and must remain off for redirects.
	snap, ok := req.Context().Value(ctxKeyEnvelopeEmitter).(envelopeEmitterSnapshot)
	var em *envelope.Emitter
	if ok {
		em = snap.emitter
	} else {
		// Fall back to the global atomic only for backwards-compat with
		// callers that don't set the context key (e.g. tests calling this
		// helper directly).
		em = p.currentEnvelopeEmitter()
	}
	if em == nil {
		return nil
	}

	clientIP, _ := req.Context().Value(ctxKeyClientIP).(string)
	requestID, _ := req.Context().Value(ctxKeyRequestID).(string)
	agentName, _ := req.Context().Value(ctxKeyAgent).(string)
	actx := newHTTPAuditContext(req.Context(), p.logger, httpAuditEvent{Method: recordedRequestMethod(req), TargetURL: req.URL.String(), ClientIP: clientIP, RequestID: requestID, Agent: agentName})

	// 1. Parse the ORIGINAL envelope. Identity fields (Actor,
	//    ActorAuth, ReceiptID, Taint, TaskID, RequiresReauth)
	//    are immutable across a redirect chain, so we always read
	//    them from the first request in the chain. In the live
	//    CheckRedirect path via[] is always non-empty and via[0] is
	//    the original request; we intentionally do NOT read from
	//    req.Header in that case because Go's net/http redirect
	//    machinery copies headers from via[0] onto each new req,
	//    overwriting any mutations a previous CheckRedirect hop made.
	//    Reading from req.Header would therefore always observe
	//    hop=0 and cap the counter at 1 regardless of chain depth.
	//    Tests that call this helper directly pass via=nil to
	//    exercise the refresh logic on a single request; fall back
	//    to req.Header in that case so the test path still works.
	var (
		prev    envelope.Envelope
		rawPrev string
	)
	// Read every value, not just the first. Header.Get returns only the
	// first, so a sequence like ["", "not a dictionary ((("] would read as
	// empty and take the no-prior-envelope path, silently reclassifying a
	// malformed mediation header as an absent one and skipping the block
	// below. A genuinely absent header is still the legitimate first-hop
	// case; a header that is PRESENT but empty or repeated is ambiguous
	// about which envelope governs this chain, so it fails closed.
	priorHeader := envelope.HeaderName
	var priorValues []string
	if len(via) > 0 {
		priorValues = via[0].Header.Values(priorHeader)
	} else {
		priorValues = req.Header.Values(priorHeader)
	}
	if len(priorValues) > 1 {
		return newRedirectEnvelopeBlockedRequest(
			fmt.Errorf("prior envelope header repeated %d times", len(priorValues)),
		)
	}
	if len(priorValues) == 1 {
		rawPrev = priorValues[0]
		if strings.TrimSpace(rawPrev) == "" {
			return newRedirectEnvelopeBlockedRequest(
				errors.New("prior envelope header present but empty"),
			)
		}
	}
	if rawPrev != "" {
		parsed, parseErr := envelope.Parse(rawPrev)
		if parseErr != nil {
			p.logger.LogAnomaly(actx, "",
				fmt.Sprintf("envelope refresh: parsing prior envelope failed: %v", parseErr), 0.1)
			return newRedirectEnvelopeBlockedRequest(
				fmt.Errorf("parsing prior envelope: %w", parseErr),
			)
		} else {
			prev = parsed
		}
	}

	// 2. Authoritative hop counter. Use len(via) when available
	//    (live CheckRedirect path): it is the number of requests
	//    already dispatched in this redirect chain, and stdlib
	//    calls CheckRedirect once per hop, so len(via) equals the
	//    number of hops the refreshed request has traversed. Falls
	//    back to prev.Hop+1 for direct test invocations where via
	//    is nil, which mirrors "one refresh from the previous
	//    observed value."
	if len(via) > 0 {
		prev.Hop = len(via)
	} else {
		prev.Hop++
	}

	// 3. Fresh body bytes via GetBody when available. Cap the read to
	//    max_body_bytes so a redirect to a large-body endpoint cannot
	//    spike memory past the signer's intended ceiling. Over-cap
	//    bodies are signed without content-digest, matching the
	//    first-hop InjectAndSign behavior.
	var body []byte
	if req.GetBody != nil {
		if rc, err := req.GetBody(); err == nil && rc != nil {
			maxBody := int64(cfg.MediationEnvelope.MaxBodyBytes)
			var (
				buffered []byte
				readErr  error
			)
			if maxBody > 0 {
				buffered, readErr = io.ReadAll(io.LimitReader(rc, maxBody+1))
			} else {
				buffered, readErr = io.ReadAll(rc)
			}
			_ = rc.Close()
			if readErr != nil {
				return newRedirectEnvelopeBlockedRequest(
					fmt.Errorf("draining redirect GetBody: %w", readErr),
				)
			}
			if maxBody > 0 && int64(len(buffered)) > maxBody {
				body = nil
			} else {
				body = buffered
			}
		} else if err != nil {
			return newRedirectEnvelopeBlockedRequest(
				fmt.Errorf("opening redirect GetBody: %w", err),
			)
		}
	}

	// 4. Strip stale Content-Digest. The signer will repopulate it
	//    if body is non-nil AND content-digest is in the signer's
	//    declared component list; otherwise its absence is correct.
	req.Header.Del("Content-Digest")

	// 5. Rebuild BuildOpts from prev + redirect context. Preserve
	//    Actor / ActorAuth / ReceiptID / SessionTaint / TaskID from
	//    the original envelope so the redirect chain threads through
	//    as one logical action. Do not carry authority: it grants
	//    permission for the original action and destination, neither
	//    of which describes this redirected hop. Recompute Action
	//    from the new method because the redirect could have
	//    downgraded a POST to a GET (303).
	actionID := prev.ReceiptID
	if actionID == "" {
		// No prior envelope to preserve ReceiptID from - mint a
		// fresh one. This is unusual but survives a nil-prev hop.
		actionID = receipt.NewActionID()
	}
	opts := envelope.BuildOpts{
		ActionID:       actionID,
		Action:         string(receipt.ClassifyHTTP(req.Method)),
		Verdict:        prev.Verdict,
		SideEffect:     string(receipt.SideEffectFromMethod(req.Method)),
		Actor:          prev.Actor,
		ActorAuth:      prev.ActorAuth,
		SessionTaint:   prev.SessionTaint,
		TaskID:         prev.TaskID,
		RequiresReauth: prev.RequiresReauth,
		PolicyHash:     envelope.PolicyHashFromHex(cfg.CanonicalPolicyHash()),
	}
	if opts.Verdict == "" {
		opts.Verdict = config.ActionAllow
	}

	// The envelope emitter cannot accept a Hop override via
	// BuildOpts (the Hop field lives on the output envelope, not the
	// build opts), so we build the envelope first and then
	// overwrite its Hop before serializing. We do this by calling
	// Emitter.Build directly and serializing by hand rather than
	// going through InjectAndSign, which would reset Hop to zero.
	env, err := em.Build(opts)
	if err != nil {
		return newRedirectEnvelopeBlockedRequest(err)
	}
	env.Hop = prev.Hop
	if err := envelope.InjectHTTP(req.Header, env); err != nil {
		return newRedirectEnvelopeBlockedRequest(
			fmt.Errorf("injecting refreshed envelope: %w", err),
		)
	}

	// Sign the refreshed envelope over the redirected request if
	// a signer is installed. Content-Digest was cleared above, so
	// the signer computes it fresh from the new body (if any) and
	// the Signature-Input declared list reflects the per-request
	// effective components.
	if signer := em.Signer(); signer != nil {
		if err := signer.SignRequest(req, body); err != nil {
			return newRedirectEnvelopeBlockedRequest(
				fmt.Errorf("re-signing redirect request: %w", err),
			)
		}
	}

	// Preserve the hop/ph/sig across any future redirects in the
	// same chain by leaving req as-is. stdlib will copy this header
	// to the next req when CheckRedirect fires again.
	_ = via // reserved for future per-hop logging
	return nil
}

// earlyRefusal is a request refused before its full audit context is safe to log.
type earlyRefusal struct {
	layer, reason       string
	detail              audit.BlockDetail
	clientIP, requestID string
	agent               string // logged only if the operator configured the name
	checkedURL          string // set only if the URL scan passed or the operator configured it; only its host is logged
}

// logEarlyRefusal writes the refusal to the audit log. The caller has the
// request ID, and "pipelock explain event" looks it up there. Every such
// refusal goes through here, so they all leave out what the caller sent and
// keep what an export selects or joins on.
func logEarlyRefusal(ctx context.Context, logger *audit.Logger, f earlyRefusal) {
	actx := audit.NewClientRequestLogContext("", f.clientIP, f.requestID)
	if f.checkedURL != "" {
		if withURL, err := audit.NewHTTPLogContext("", audit.RedactContentBearingURL(f.checkedURL), f.clientIP, f.requestID, ""); err == nil {
			actx = withURL
		}
	}
	// A name from the operator's configuration is not caller text.
	switch envelope.ActorAuth(agentAuthFromContext(ctx)) {
	case envelope.ActorAuthBound, envelope.ActorAuthMatched, envelope.ActorAuthConfigDefault:
		actx = actx.WithAgent(f.agent)
	}
	// The rest is safe to add: a grade, fixed routing terms, and the correlation
	// tag, which reaches the context only after it has been vetted.
	logger.LogBlockedDetail(withRequestAuditFields(ctx, actx), f.layer, f.reason, f.detail)
}

// recordDecision writes an enforcement verdict to the flight recorder if enabled.
// Uses Record (not RecordDecision) so entries are hash-chained without requiring
// an Ed25519 signing key. Checkpoints are still signed when sign_checkpoints is
// enabled. Errors are logged but never block the proxy hot path.
func (p *Proxy) recordDecision(verdict, layer, pattern, transport, requestID string) {
	if p.recorder == nil {
		return
	}

	summary := verdict + ": " + layer
	if pattern != "" {
		summary += " (" + pattern + ")"
	}

	session := p.recordingSession()

	// The comment above this method already promised these errors are
	// "logged but never block the proxy hot path". They were discarded
	// instead (`_ =`), which meant a recorder write failure here - most
	// notably a session_id mismatch when this entry's session and the
	// recorder's acquired session disagree - was invisible. Actually log
	// it, at audit-error severity like every other post-decision recorder
	// failure in this file, rather than silently dropping tamper-evident
	// coverage of a real enforcement verdict.
	if err := p.recorder.Record(recorder.Entry{
		SessionID: session,
		Type:      "decision",
		Transport: transport,
		Summary:   summary,
		Detail: map[string]string{
			"verdict":    verdict,
			"layer":      layer,
			"pattern":    pattern,
			"request_id": requestID,
		},
	}); err != nil && p.logger != nil {
		p.logger.LogError(audit.NewRequestLogContext(requestID),
			fmt.Errorf("recording decision entry (verdict=%s layer=%s transport=%s): %w", verdict, layer, transport, err))
	}
}

// emitReceipt creates and records a signed action receipt for a proxy decision.
// Safe to call when the emitter is nil (no-op). The call is synchronous
// through the recorder mutex - same cost as recordDecision. Errors are logged
// but not propagated.
//
// On emit failure the wrapped error carries every receipt field so an
// operator reconstructing the enforcement decision after a missing-receipt
// incident can correlate the audit log entry to the action that was
// supposed to be attested.
// emitRecordedReceipt reports whether a receipt for opts was actually
// recorded. A nil emitter is a legitimate no-op for enforcement, but it never
// counts as recorded: a caller-facing X-Pipelock-Receipt set from an
// allocated-but-unrecorded id would be false evidence, so block writers use
// this and fail toward silence.
func (p *Proxy) emitRecordedReceipt(opts receipt.EmitOpts) bool {
	if p.v3ReceiptsEnabled() {
		return p.refuseEffect(receiptEffectContext(opts), p.cfgPtr.Load(), opts, boundaryForProxyDecision(opts.Transport)) != ""
	}
	if cfg := p.cfgPtr.Load(); cfg != nil {
		opts = withReceiptConfig(opts, cfg)
	}
	e := p.receiptEmitterPtr.Load()
	return e != nil && p.emitReceiptWithEmitter(opts, e) == nil
}

func (p *Proxy) emitReceipt(opts receipt.EmitOpts) error {
	if cfg := p.cfgPtr.Load(); cfg != nil {
		opts = withReceiptConfig(opts, cfg)
	}
	return p.emitReceiptWithEmitter(opts, p.receiptEmitterPtr.Load())
}

// emitRequestPolicyReceipt records one request_policy receipt through exactly
// the emitter loaded for this call. Unlike emitReceipt's optional no-op
// behavior, an unavailable emitter is an error here so request_policy can omit
// its optional receipt-reference header rather than advertising an action ID
// that was never recorded. The enforced block remains independent of this
// error.
func (p *Proxy) emitRequestPolicyReceipt(opts receipt.EmitOpts) error {
	if p.v3ReceiptsEnabled() {
		return p.recordEffectRefusal(receiptEffectContext(opts), p.cfgPtr.Load(), opts, boundaryUpstreamSend)
	}
	e := p.receiptEmitterPtr.Load()
	if e == nil && requestPolicyReceiptsConfigured(p.cfgPtr.Load()) {
		return p.recordReceiptEmitterUnavailable(opts)
	}
	return emitRequestPolicyReceiptWithEmitter(
		opts,
		e,
		p.emitReceiptWithEmitter,
	)
}

func requestPolicyReceiptsConfigured(cfg *config.Config) bool {
	return cfg != nil && cfg.FlightRecorder.Enabled &&
		strings.TrimSpace(cfg.FlightRecorder.Dir) != "" &&
		strings.TrimSpace(cfg.FlightRecorder.SigningKeyPath) != ""
}

var errReceiptEmitterUnavailable = errors.New("receipt emitter unavailable")

func emitRequestPolicyReceiptWithEmitter(
	opts receipt.EmitOpts,
	e *receipt.Emitter,
	emit func(receipt.EmitOpts, *receipt.Emitter) error,
) error {
	if e == nil {
		return errReceiptEmitterUnavailable
	}
	return emit(opts, e)
}

func requiredReceiptBlockMetricReason(err error) string {
	if errors.Is(err, errReceiptEmitterUnavailable) {
		return receipt.FailReasonUnavailable
	}
	if errors.Is(err, recorder.ErrDurability) {
		return "durability"
	}
	// Kept apart from "durability" so the durability blocks counted against
	// gated fsync failures stay one per storage failure.
	if errors.Is(err, recorder.ErrDurabilityInherited) {
		return receipt.FailReasonDurabilityInherited
	}
	return "emit_error"
}

func (p *Proxy) emitRequiredReceipt(opts receipt.EmitOpts) error {
	if cfg := p.cfgPtr.Load(); cfg != nil {
		opts = withReceiptConfig(opts, cfg)
	}
	e := p.receiptEmitterPtr.Load()
	if e == nil {
		err := p.recordReceiptEmitterUnavailable(opts)
		p.recordRequiredReceiptBlock(err, opts.Transport)
		return err
	}
	if err := p.emitRequiredReceiptWithEmitter(opts, e); err != nil {
		if !receipt.IsContentScanCanceled(err) {
			p.recordRequiredReceiptBlock(err, opts.Transport)
		}
		return err
	}
	return nil
}

func (p *Proxy) emitRequiredReceiptWithEmitter(opts receipt.EmitOpts, e *receipt.Emitter) error {
	if e == nil {
		return nil
	}
	opts.DecisionPhase = receipt.DecisionPhaseIntent
	opts.RequireStorage = true
	var err error
	if group := p.receiptGroupPtr.Load(); group != nil {
		err = group.shards.EmitDurable(opts)
	} else {
		err = e.EmitDurable(opts)
	}
	if err != nil {
		if receipt.IsContentScanCanceled(err) {
			return err
		}
		p.logReceiptChannelBroken(opts, err)
		if group := p.receiptGroupPtr.Load(); group != nil {
			selected, selectErr := group.shards.SelectedEmitter(opts)
			if errors.Is(err, receipt.ErrReceiptPostAdvance) || selectErr == nil && selected.HealthError() != nil {
				group.failRequired(err)
			}
		}
		// v1 stays authoritative: skip v2 when v1 failed to record, so a
		// proxy_decision never outlives its action_receipt sibling.
		return err
	}
	opts.ContentScanContext = nil
	// Dual-emit the v2 proxy_decision receipt (expand phase; v1 stays live).
	if err := p.emitRequiredV2Receipt(opts); err != nil {
		markerErr := p.emitReceiptFailureMarker(e, opts, "proxydecision receipt emission failed", config.ActionBlock)
		failRequiredReceiptGroup(p.receiptGroupPtr.Load(), opts, errors.Join(err, markerErr))
		return errors.Join(err, markerErr)
	}
	return nil
}

const (
	receiptOutcomeLayer        = "outcome"
	receiptEmissionFailedLayer = scanner.AuditResponseReceiptFailed
)

// receiptOutcomePattern formats the status, byte count, and close reason signed by an outcome receipt.
func receiptOutcomePattern(status string, bytesTransferred int64, reason string) string {
	if status == "" {
		status = "unknown"
	}
	if reason == "" {
		reason = "complete"
	}
	bytesValue := "unknown"
	if bytesTransferred >= 0 {
		bytesValue = strconv.FormatInt(bytesTransferred, 10)
	}
	return fmt.Sprintf("status=%s bytes=%s reason=%s", status, bytesValue, reason)
}

// flushResponseBeforeOutcome releases buffered response bytes before synchronous
// outcome recording. The caller records any delivery failure before aborting.
func flushResponseBeforeOutcome(w http.ResponseWriter, r *http.Request, cfg *config.Config) error {
	return flushOutcomeResponse(w, r, cfg, false)
}

// clientIdleTimeout is how long a client may stop reading a response.
func clientIdleTimeout(cfg *config.Config) time.Duration {
	seconds := cfg.ForwardProxy.IdleTimeoutSeconds
	if seconds <= 0 {
		seconds = config.Defaults().ForwardProxy.IdleTimeoutSeconds
	}
	return time.Duration(seconds) * time.Second
}

func flushOutcomeResponse(w http.ResponseWriter, r *http.Request, cfg *config.Config, requireFlush bool) error {
	controller := http.NewResponseController(w)
	server, _ := r.Context().Value(http.ServerContextKey).(*http.Server)
	// A positive server WriteTimeout already bounds this write. Leave its
	// deadline untouched: resetting it here could extend an earlier deadline.
	bounded := server == nil || server.WriteTimeout <= 0
	if bounded {
		// forward_proxy.idle_timeout_seconds bounds inactivity on established
		// tunnels. Reuse it for a client that stops reading the final response,
		// including the inner HTTP writer of an intercepted CONNECT tunnel.
		if err := controller.SetWriteDeadline(time.Now().Add(clientIdleTimeout(cfg))); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return err
		}
	}
	err := controller.Flush()
	if !requireFlush && errors.Is(err, http.ErrNotSupported) {
		err = nil
	}
	if bounded && (err == nil || errors.Is(err, http.ErrNotSupported)) {
		// Successful callers may continue writing (or reuse the connection).
		// These servers had no write deadline before this flush.
		if resetErr := controller.SetWriteDeadline(time.Time{}); resetErr != nil && !errors.Is(resetErr, http.ErrNotSupported) {
			return resetErr
		}
	}
	return err
}

func (p *Proxy) emitOutcomeReceipt(cfg *config.Config, opts receipt.EmitOpts, status string, bytesTransferred int64, reason string) {
	opts.Verdict = config.ActionAllow
	p.emitOutcomeReceiptWithPattern(cfg, opts, receiptOutcomePattern(status, bytesTransferred, reason))
}

func (p *Proxy) emitOutcomeReceiptWithPattern(cfg *config.Config, opts receipt.EmitOpts, pattern string) {
	if !p.legacyReceiptsRequired(cfg) {
		return
	}
	opts = opts.NativeTerminal()
	opts.DecisionPhase = receipt.DecisionPhaseOutcome
	opts.RequireStorage = true
	opts.Layer = receiptOutcomeLayer
	opts.Pattern = pattern
	opts = withReceiptConfig(opts, cfg)
	e := p.receiptEmitterPtr.Load()
	if e == nil {
		return
	}
	var err error
	if group := p.receiptGroupPtr.Load(); group != nil {
		err = group.shards.Emit(opts)
	} else {
		err = e.Emit(opts)
	}
	if err != nil {
		p.logReceiptChannelBroken(opts, err)
		if group := p.receiptGroupPtr.Load(); group != nil {
			selected, selectErr := group.shards.SelectedEmitter(opts)
			if errors.Is(err, receipt.ErrReceiptPostAdvance) || selectErr == nil && selected.HealthError() != nil {
				group.failRequired(err)
			}
		}
		return
	}
	if err := p.emitV2Receipt(opts); err != nil {
		markerErr := p.emitReceiptFailureMarker(e, opts, "outcome receipt emission failed", config.ActionAllow)
		failRequiredReceiptGroup(p.receiptGroupPtr.Load(), opts, errors.Join(err, markerErr))
	}
}

func (p *Proxy) emitReceiptWithEmitter(opts receipt.EmitOpts, e *receipt.Emitter) error {
	if e == nil {
		return nil
	}
	var err error
	if group := p.receiptGroupPtr.Load(); group != nil {
		err = group.shards.Emit(opts)
	} else {
		err = e.Emit(opts)
	}
	if err != nil {
		p.logReceiptEmissionFailure(opts, err)
		// v1 stays authoritative: skip v2 when v1 failed to record, so a
		// proxy_decision never outlives its action_receipt sibling.
		return err
	}
	// Dual-emit the v2 proxy_decision receipt best-effort. Optional v2 outages
	// are logged/metriced by emitV2Receipt but do not affect traffic.
	_ = p.emitV2Receipt(opts)
	return nil
}

func receiptEmissionFailureMarkerOpts(opts receipt.EmitOpts, pattern, verdict string) receipt.EmitOpts {
	marker := opts
	marker.ActionID = receipt.NewActionID()
	marker.ParentActionID = opts.ActionID
	if opts.RequireStorage && opts.DecisionPhase == receipt.DecisionPhaseIntent && verdict == config.ActionBlock {
		// v2 refused before egress. No outcome will use the v1 hold.
		marker.SettleResultFor = opts.ActionID
	}
	marker.Verdict = verdict
	marker.Layer = receiptEmissionFailedLayer
	marker.Pattern = pattern
	marker.Severity = config.SeverityHigh
	marker.DecisionPhase = ""
	marker.DeferID = ""
	marker.ResolutionPolicy = ""
	marker.ResolutionSource = ""
	marker.SessionControl = nil
	return marker
}

func emitReceiptFailureMarkerWithLogger(e *receipt.Emitter, opts receipt.EmitOpts, pattern, verdict string, logErr func(receipt.EmitOpts, error)) error {
	if e == nil {
		return nil
	}
	marker := receiptEmissionFailureMarkerOpts(opts, pattern, verdict)
	if err := e.EmitDurable(marker); err != nil {
		if logErr != nil {
			logErr(marker, err)
		}
		return err
	}
	return nil
}

func (p *Proxy) emitReceiptFailureMarker(e *receipt.Emitter, opts receipt.EmitOpts, pattern, verdict string) error {
	if group := p.receiptGroupPtr.Load(); group != nil {
		marker := receiptEmissionFailureMarkerOpts(opts, pattern, verdict)
		if err := group.shards.EmitDurable(marker); err != nil {
			p.logReceiptEmissionFailure(marker, err)
			return err
		}
		return nil
	}
	return emitReceiptFailureMarkerWithLogger(e, opts, pattern, verdict, p.logReceiptEmissionFailure)
}

func (p *Proxy) recordReceiptEmitterUnavailable(opts receipt.EmitOpts) error {
	if p != nil && p.metrics != nil {
		p.metrics.RecordEmitFailure(receipt.FailReasonUnavailable)
	}
	if p != nil {
		p.logReceiptEmissionFailure(opts, errReceiptEmitterUnavailable)
	}
	return errReceiptEmitterUnavailable
}

func (p *Proxy) recordRequiredReceiptBlock(err error, transport string) {
	if p == nil || p.metrics == nil {
		return
	}
	p.metrics.RecordRequiredReceiptBlock(requiredReceiptBlockMetricReason(err), transport)
}

// logResponseReceiptBlock records a response withheld because its required
// receipt could not be written. "pipelock explain event" needs the blocked line.
func (p *Proxy) logResponseReceiptBlock(logger *audit.Logger, actx audit.LogContext, err error, transport string) {
	p.recordRequiredReceiptBlock(err, transport)
	if logger != nil {
		logger.LogBlocked(actx, receiptEmissionFailedLayer, receiptEmissionBlockReason)
	}
}

// responseReadErrorReason is logged when an upstream response ends early.
const responseReadErrorReason = "response scan failed: response read error"

// logResponseScanError records a response withheld because its scan did not
// finish. The error line is kept for alerts that already select it.
func logResponseScanError(logger *audit.Logger, actx audit.LogContext, reason string) {
	logger.LogError(actx, errors.New(reason))
	logger.LogBlocked(actx, scanner.AuditResponseScanError, reason)
}

func (p *Proxy) logReceiptEmissionFailure(opts receipt.EmitOpts, err error) {
	if p == nil || p.logger == nil || err == nil {
		return
	}
	p.logger.LogError(audit.NewRequestLogContext(opts.RequestID), receiptEmissionError(opts, err))
}

// logReceiptChannelBrokenTo records the out-of-band receipt-channel-broken audit
// marker. Shared by the forward Proxy and the ReverseProxyHandler so the
// security-significant marker format cannot drift between them.
func logReceiptChannelBrokenTo(logger *audit.Logger, opts receipt.EmitOpts, err error) {
	if logger == nil || err == nil {
		return
	}
	logger.LogError(audit.NewRequestLogContext(opts.RequestID), receiptChannelBrokenError(opts, err))
}

func (p *Proxy) logReceiptChannelBroken(opts receipt.EmitOpts, err error) {
	if p == nil {
		return
	}
	logReceiptChannelBrokenTo(p.logger, opts, err)
}

// Receipt failure diagnostics name only bounded labels. The receipt options
// and the emitter's error can carry request text (method, target, pattern) or
// the content that caused the refusal, so neither is written to the log.
func receiptEmissionError(opts receipt.EmitOpts, err error) error {
	return fmt.Errorf("emit receipt verdict=%s phase=%s layer=%s failure=%s",
		receiptVerdictLabel(opts.Verdict), receiptPhaseLabel(opts.DecisionPhase), receiptLayerLabel(opts.Layer), receiptFailureClass(err))
}

func receiptChannelBrokenError(opts receipt.EmitOpts, err error) error {
	return fmt.Errorf("event=receipt_channel_broken audit_gap=true verdict=%s phase=%s layer=%s failure=%s",
		receiptVerdictLabel(opts.Verdict), receiptPhaseLabel(opts.DecisionPhase), receiptLayerLabel(opts.Layer), receiptFailureClass(err))
}

const receiptLabelOther = "other"

const (
	receiptFailureAppendLockTimeout = "append_lock_timeout"
	receiptFailureContentRejected   = "content_rejected"
	receiptFailureContentChanged    = "content_changed"
	receiptFailureScanIncomplete    = "scan_incomplete"
	// receiptFailureEmitterUnhealthy is a v2 refusal because an earlier failure
	// latched the emitter. The latched cause is classified when it has its own
	// label, so this one names only a latch whose cause has no other label.
	receiptFailureEmitterUnhealthy = "emitter_unhealthy"
)

// receiptFailureClass reduces a receipt emission failure to a fixed label.
// An uncertain write outranks a pre-write refusal: a joined error that holds
// both reports the write that may have reached the disk. A durability
// failure is also post-advance, so it is checked first.
func receiptFailureClass(err error) string {
	switch {
	case err == nil:
		return "none"
	case errors.Is(err, recorder.ErrDurability):
		return "durability"
	case errors.Is(err, recorder.ErrDurabilityInherited):
		// Checked before post-advance, which the deferred path also wraps:
		// it matches the durability_inherited block metric reason.
		return "durability_inherited"
	case errors.Is(err, receipt.ErrReceiptPostAdvance):
		return "post_advance"
	case errors.Is(err, errReceiptEmitterUnavailable):
		return "emitter_unavailable"
	case errors.Is(err, recorder.ErrSerializedEntryTooLarge):
		return "entry_too_large"
	case errors.Is(err, receipt.ErrChainSealed):
		return "chain_sealed"
	// The specific causes come before v2_emit, which wraps any v2 receipt
	// failure: a v2 lock timeout must still report append_lock_timeout.
	case errors.Is(err, recorder.ErrAppendLockTimeout):
		return receiptFailureAppendLockTimeout
	case errors.Is(err, receiptcontent.ErrRejected):
		return receiptFailureContentRejected
	case errors.Is(err, recorder.ErrContentChanged):
		return receiptFailureContentChanged
	case errors.Is(err, scanner.ErrTextDLPIncomplete):
		return receiptFailureScanIncomplete
	case errors.Is(err, proxydecision.ErrEmitterUnhealthy):
		return receiptFailureEmitterUnhealthy
	case errors.Is(err, errV2ReceiptEmit):
		return "v2_emit"
	default:
		return receiptLabelOther
	}
}

func receiptVerdictLabel(verdict string) string {
	switch verdict {
	case config.ActionAllow, config.ActionBlock, config.ActionWarn, config.ActionAsk,
		config.ActionStrip, config.ActionForward, config.ActionRedirect, config.ActionDefer:
		return verdict
	default:
		return receiptLabelOther
	}
}

// receiptLayerLabel names only the receipt layers this package owns; any
// other layer text is reported as "other".
func receiptLayerLabel(layer string) string {
	switch layer {
	case "":
		return "none"
	case receiptOutcomeLayer, receiptEmissionFailedLayer:
		return layer
	default:
		return receiptLabelOther
	}
}

func receiptPhaseLabel(phase string) string {
	switch phase {
	case "":
		return "none"
	case receipt.DecisionPhaseIntent, receipt.DecisionPhaseOutcome, receipt.DecisionPhaseDefer, receipt.DecisionPhaseResolution:
		return phase
	default:
		return receiptLabelOther
	}
}

// receiptEmitterStage is the staged result of a receipt-emitter reload.
// Reload stages both the envelope and receipt emitters before publishing
// either, so a failure in the second stage cannot leave the first already
// stored under p.envelopeEmitterPtr while the config is still the old one.
type receiptEmitterStage struct {
	// tornRecovery means the old run remains damaged and must not be closed
	// by appending a terminal record. The replacement owns a fresh run.
	tornRecovery bool
	// emitter is the new *receipt.Emitter to install. A nil value means
	// "receipts are intentionally disabled for this cfg" - either no
	// signing key path is set or the recorder is nil. The caller should
	// Store(nil) on publish in that case and also reset receiptKeyPath
	// to "" via the keyPath field.
	emitter *receipt.Emitter
	// v2 is the new v2 proxy_decision emitter, built from the same signing
	// key as emitter and dual-emitted with it. nil when receipts are
	// disabled. Published to p.v2EmitterPtr alongside emitter.
	v2 *proxydecision.Emitter
	// reuseExisting is true when the staged v1 emitter is the already-live
	// emitter for the same signing key. Publish must update its config hash but
	// must not emit a second session_open.
	reuseExisting bool
	// keyPath is the signing key path that was actually loaded, or ""
	// when receipts are disabled. The caller assigns this to
	// p.receiptKeyPath at publish time.
	keyPath string
}

// buildReceiptEmitter stages the receipt emitter lifecycle transition for
// cfg WITHOUT publishing anything to p.receiptEmitterPtr or
// p.receiptKeyPath. Reload serializes staging, durably opens a new emitter's
// evidence window, then publishes it under reloadMu after every fallible
// precondition has succeeded. A crash between the open and publication leaves
// an empty, valid evidence window; no action can be attributed to an emitter
// before its open is durable.
//
// Return value semantics:
//
//   - (stage, nil) - staging succeeded. Publish via Store/assignment.
//   - (_, non-nil) - staging failed. Caller MUST abort the config swap.
//     Signed receipts are part of the evidence contract; swapping cfg
//     while keeping an old receipt emitter would attest the wrong policy
//     hash for future actions.
func (p *Proxy) buildReceiptEmitter(cfg *config.Config) (receiptEmitterStage, error) {
	if p.receiptEffects.enabled {
		return receiptEmitterStage{}, nil
	}
	keyPath := cfg.FlightRecorder.SigningKeyPath

	if keyPath == "" {
		// No signing key configured - receipts are disabled for this
		// cfg. Stage a nil emitter; Reload will clear both pointers.
		return receiptEmitterStage{}, nil
	}

	if p.recorder == nil {
		// No recorder means receipts have nowhere to land regardless
		// of config. Treat this as "receipts disabled" from a staging
		// perspective - the caller won't touch receipt state.
		return receiptEmitterStage{keyPath: p.receiptKeyPath}, nil
	}

	// Always reload the key file to detect both path changes and
	// in-place content changes (key rotation at the same path).
	privKey, err := signing.LoadPrivateKeyFile(filepath.Clean(keyPath))
	if err != nil {
		return receiptEmitterStage{}, fmt.Errorf("loading receipt signing key %q: %w", keyPath, err)
	}
	activeSession := p.recordingSession()
	keys := append(p.receiptSignerKeysHeld(), p.receiptEmitterPtr.Load().SignerKeyHex(), fmt.Sprintf("%x", privKey.Public().(ed25519.PublicKey)))
	tornRecovery := p.receiptEmitterPtr.Load() != nil && p.receiptEmitterPtr.Load().SessionID() != activeSession
	tailErr := receipt.CheckSessionTailCached(p.recorder, activeSession, keys, &p.reloadTailCheck)
	if tailErr == nil && p.recorder.DurabilityFailed() {
		// The current run's sync failed. Its bytes may read back intact while
		// earlier pages were lost, so it is recovered like a torn run: kept
		// as is, and a fresh run takes over.
		tailErr = fmt.Errorf("%w: %w", recorder.ErrTornTail, recorder.ErrDurabilityInherited)
	}
	if tailErr != nil {
		if !errors.Is(tailErr, recorder.ErrTornTail) {
			p.receiptEmitterPtr.Load().MarkUnhealthy(tailErr)
			return receiptEmitterStage{}, fmt.Errorf("resuming receipt chain: %w", tailErr)
		}
		var torn *recorder.TornTailError
		if errors.As(tailErr, &torn) {
			p.metrics.RecordEvidenceTornTail(torn.Path, torn.Offset)
		}
		base := activeSession
		if runBase, ok := receipt.RunSessionBase(activeSession); ok {
			base = runBase
		}
		// Mark the old emitter before moving the recorder. Any concurrent
		// admission still holding it must fail rather than attest lost bytes.
		p.receiptEmitterPtr.Load().MarkUnhealthy(tailErr)
		activeSession, err = p.recorder.RecoverTornRunSession(base)
		if err != nil {
			return receiptEmitterStage{}, fmt.Errorf("fresh receipt run unavailable; inspect flight_recorder.dir storage (flight_recorder.require_receipts remains enforced): %w", err)
		}
		// The recorder now writes only the fresh run. Adopt it so decision
		// entries follow it, while a configured session that merely disagrees
		// with the recorder still surfaces as a logged mismatch.
		recovered := activeSession
		p.recoveredSession.Store(&recovered)
		tornRecovery = true
		p.logger.LogError(audit.NewMethodLogContext("RELOAD"),
			fmt.Errorf("receipt evidence tail damaged; preserving shard and starting fresh run %s: %w", activeSession, tailErr))
	}

	// Carry the v2 chain head forward across reload so the v2 proxy_decision
	// chain stays continuous within the process when the emitter is rebuilt
	// (e.g. key rotation). Cross-restart the chain restarts at genesis; the
	// recorder's outer hash chain provides tamper-evidence across restarts.
	resumeSeq, resumePrev := p.v2EmitterPtr.Load().ChainState()
	if tornRecovery {
		resumeSeq, resumePrev = 0, recorder.GenesisHash
	}
	if healthErr := p.v2EmitterPtr.Load().HealthError(); healthErr != nil && !tornRecovery {
		return receiptEmitterStage{}, fmt.Errorf("resume proxy_decision chain: %w", healthErr)
	}
	currentKeyHex := fmt.Sprintf("%x", privKey.Public().(ed25519.PublicKey))
	if current := p.receiptEmitterPtr.Load(); !tornRecovery && current != nil && current.InitError() == nil && current.HealthError() == nil && current.SignerKeyHex() == currentKeyHex {
		// The reused emitter will stamp the new policy hash on every receipt.
		// Validate it with the emitter's retained content before publication,
		// so a refusal keeps the old generation instead of refusing receipts.
		if err := current.ValidateConfigHash(cfg.Hash()); err != nil {
			return receiptEmitterStage{}, err
		}
		v2 := p.v2EmitterPtr.Load()
		if v2 == nil {
			v2 = proxydecision.NewEmitter(proxydecision.EmitterConfig{
				Recorder:       p.recorder,
				Signer:         proxydecision.NewKeyedSigner(privKey),
				Sanitize:       proxydecision.SanitizeFromRedactor(p.recorder.ReceiptRedactor()),
				Principal:      "local",
				Actor:          "pipelock",
				ResumeSeq:      resumeSeq,
				ResumePrevHash: resumePrev,
				Session:        activeSession,
			})
		}
		return receiptEmitterStage{
			emitter:       current,
			v2:            v2,
			reuseExisting: true,
			keyPath:       keyPath,
		}, nil
	}

	postureResult, bindErr := posturebinding.LoadRuntimeForReceipts(posturebinding.RuntimeReceiptOptions{
		ReceiptSigningEnabled:      keyPath != "",
		RequireContainmentEvidence: cfg.FlightRecorder.RequireContainmentEvidence,
		PinnedPostureSignerKey:     cfg.FlightRecorder.PostureSignerPublicKey,
		PinnedPostureMLDSAKey:      cfg.FlightRecorder.PostureSignerMLDSAKey,
		Stderr:                     os.Stderr,
	})
	if bindErr != nil {
		return receiptEmitterStage{}, fmt.Errorf("loading posture binding: %w", bindErr)
	}
	emitter := receipt.NewEmitter(receipt.EmitterConfig{
		NativeCapacity:      p.receiptEmitterPtr.Load().NativeCapacity(),
		Recorder:            p.recorder,
		PrivKey:             privKey,
		ConfigHash:          cfg.Hash(),
		Principal:           "local",
		Actor:               "pipelock",
		Metrics:             p.metrics,
		PostureBinding:      postureResult.Binding,
		PostureAvailability: string(postureResult.Availability),
		HeartbeatSeconds:    cfg.FlightRecorder.HeartbeatIntervalSecondsForReceipt(),
		Session:             activeSession,
		// A tail under a different key is resumed only when this process
		// itself loaded that key. The published emitter's key is not enough
		// on its own: a reload whose session_open was written but not
		// confirmed leaves its key on the tail while the old emitter stays.
		PriorSignerKeys: append(p.receiptSignerKeysHeld(), p.receiptEmitterPtr.Load().SignerKeyHex()),
	})
	if emitter != nil {
		if initErr := emitter.InitError(); errors.Is(initErr, receipt.ErrRetainedContent) {
			return receiptEmitterStage{}, fmt.Errorf("flight_recorder: %w", initErr)
		} else if initErr != nil {
			return receiptEmitterStage{}, fmt.Errorf("resuming receipt chain: %w", initErr)
		}
	}
	// Recorded only once the emitter initialized, so a key whose emitter was
	// refused never becomes a prior key. It is recorded before publication,
	// so a session_open written by a reload that then fails still counts.
	p.noteReceiptSignerKey(emitter.SignerKeyHex())

	return receiptEmitterStage{
		tornRecovery: tornRecovery,
		emitter:      emitter,
		v2: proxydecision.NewEmitter(proxydecision.EmitterConfig{
			Recorder:       p.recorder,
			Signer:         proxydecision.NewKeyedSigner(privKey),
			Sanitize:       proxydecision.SanitizeFromRedactor(p.recorder.ReceiptRedactor()),
			Principal:      "local",
			Actor:          "pipelock",
			ResumeSeq:      resumeSeq,
			ResumePrevHash: resumePrev,
			Session:        activeSession,
		}),
		keyPath: keyPath,
	}, nil
}

// envelopeEmitterStage is the staged result of an envelope-emitter reload.
// Like receiptEmitterStage, it lets Reload build the new emitter without
// publishing it so both emitters can be swapped atomically after every
// staging step has succeeded.
type envelopeEmitterStage struct {
	// enabled reports whether the cfg wants envelope emission at all.
	// When false, the publish step should Store(nil) regardless of
	// what emitter holds - the field mirrors the disable-path that
	// used to live in reloadEnvelopeEmitter.
	enabled bool
	// emitter is the freshly constructed *envelope.Emitter to install
	// when enabled is true. nil when enabled is false.
	emitter *envelope.Emitter
}

// buildEnvelopeEmitter stages the envelope emitter lifecycle transition
// for cfg WITHOUT publishing anything to p.envelopeEmitterPtr. Must be
// called under reloadMu from Reload, which publishes the returned stage
// atomically after all other reload preconditions succeed. New() also
// calls this helper at startup to install the first signer-backed
// emitter before serving the first request.
//
// Return value semantics:
//
//   - (stage, nil) - staging succeeded. Publish via Store on publish.
//   - (_, non-nil) - staging failed. Caller MUST abort the config swap.
//     The previous emitter is left in place so in-flight traffic keeps
//     its signing invariant until operator intervention. This is the
//     fail-closed resolution for the "reload with unreadable signing
//     key" case: never silent-downgrade to unsigned.
//
// The fallback hash is the GLOBAL config's CanonicalPolicyHash - what
// a request without a resolved per-agent config sees. Transports that
// have a per-agent effective *Config MUST pass envelope.PolicyHashFromHex
// of that resolved config's canonical hash via BuildOpts.PolicyHash so
// the envelope ph field reflects the agent's actual policy rather than
// the global default. See the BuildOpts.PolicyHash doc comment.
func (p *Proxy) buildEnvelopeEmitter(cfg *config.Config) (envelopeEmitterStage, error) {
	if !cfg.MediationEnvelope.Enabled {
		return envelopeEmitterStage{enabled: false}, nil
	}

	emCfg := envelope.EmitterConfig{
		ConfigHash:  cfg.CanonicalPolicyHash(),
		ActorFormat: cfg.MediationEnvelope.ActorFormat,
		TrustDomain: cfg.MediationEnvelope.TrustDomain,
	}

	// Load the signing key fresh on every reload so the file rotation
	// story works without a process restart. If sign is disabled the
	// resulting emitter has no signer attached and acts as a header-
	// only envelope producer.
	if cfg.MediationEnvelope.Sign {
		privKey, err := signing.LoadPrivateKeyFile(filepath.Clean(cfg.MediationEnvelope.SigningKeyPath))
		if err != nil {
			return envelopeEmitterStage{}, fmt.Errorf("loading envelope signing key %q: %w",
				cfg.MediationEnvelope.SigningKeyPath, err)
		}
		var expires time.Duration
		if raw := strings.TrimSpace(cfg.MediationEnvelope.SignatureExpires); raw != "" {
			d, perr := time.ParseDuration(raw)
			if perr != nil {
				return envelopeEmitterStage{}, fmt.Errorf("parse mediation_envelope.signature_expires: %w", perr)
			}
			expires = d
		} else if raw := strings.TrimSpace(cfg.MediationEnvelope.VerifyInbound.ReplayCache.Window); raw != "" {
			d, perr := time.ParseDuration(raw)
			if perr != nil {
				expires = envelope.DefaultSignerExpires
			} else {
				expires = d
			}
		}
		signer, err := envelope.NewSigner(envelope.SignerConfig{
			PrivKey:          privKey,
			KeyID:            cfg.MediationEnvelope.KeyID,
			SignedComponents: cfg.MediationEnvelope.SignedComponents,
			MaxBodyBytes:     cfg.MediationEnvelope.MaxBodyBytes,
			Expires:          expires,
		})
		if err != nil {
			return envelopeEmitterStage{}, fmt.Errorf("constructing envelope signer: %w", err)
		}
		emCfg.Signer = signer
	}

	return envelopeEmitterStage{
		enabled: true,
		emitter: envelope.NewEmitter(emCfg),
	}, nil
}

func buildInboundEnvelopeVerifier(cfg *config.Config) (*envelope.Verifier, error) {
	if cfg == nil || !cfg.MediationEnvelope.VerifyInbound.Enabled {
		return nil, nil
	}

	verify := cfg.MediationEnvelope.VerifyInbound
	keys := make([]envelope.TrustedKey, 0, len(verify.TrustList))
	for _, trusted := range verify.TrustList {
		pub, err := signing.ParsePublicKey(trusted.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("parse trusted key %q: %w", trusted.KeyID, err)
		}
		keys = append(keys, envelope.TrustedKey{
			KeyID:        trusted.KeyID,
			PublicKey:    pub,
			TrustDomains: append([]string(nil), trusted.TrustDomains...),
		})
	}

	window, err := time.ParseDuration(verify.ReplayCache.Window)
	if err != nil {
		return nil, fmt.Errorf("parse inbound envelope replay window: %w", err)
	}
	skew := time.Duration(cfg.MediationEnvelope.CreatedSkewSeconds) * time.Second
	// Limit declared lifetime to bound replay-cache occupancy. Nonces remain
	// retained through the actual signed expiry plus clock skew.
	return envelope.NewVerifier(envelope.VerifierConfig{
		TrustedKeys:          keys,
		ReplayCache:          envelope.NewReplayCache(window, verify.ReplayCache.MaxEntries),
		Skew:                 skew,
		ActorFormat:          cfg.MediationEnvelope.ActorFormat,
		MaxSignatureLifetime: window + skew,
	})
}

// CurrentConfig returns the currently active config. Used for reload comparison.
func (p *Proxy) CurrentConfig() *config.Config {
	return p.cfgPtr.Load()
}

// ReloadLock exposes the proxy reload lock for long-lived handlers that need
// coherent config/scanner/emitter snapshots with Reload publication.
func (p *Proxy) ReloadLock() *sync.RWMutex {
	return &p.reloadMu
}

// ConfigPtr returns the atomic config pointer. Used by the reverse proxy
// handler to share the same config and receive hot-reload updates.
func (p *Proxy) ConfigPtr() *atomic.Pointer[config.Config] {
	return &p.cfgPtr
}

// ScannerPtr returns the atomic scanner pointer. Used by the reverse proxy
// handler to share the same scanner and receive hot-reload updates.
func (p *Proxy) ScannerPtr() *atomic.Pointer[scanner.Scanner] {
	return &p.scannerPtr
}

// BindReverseProxyIdentity makes a reverse-proxy handler resolve identities
// from the same edition snapshot as the main proxy, including enterprise
// source CIDR bindings across reloads.
func (p *Proxy) BindReverseProxyIdentity(handler *ReverseProxyHandler) {
	if handler != nil {
		handler.setEditionPtr(&p.editionPtr)
	}
}

// SessionMgrPtr returns the atomic pointer to the session manager.
// Used by run.go to construct the session API handler for the dedicated port.
func (p *Proxy) SessionMgrPtr() *atomic.Pointer[SessionManager] {
	return &p.sessionMgrPtr
}

// EntropyTrackerPtr returns the atomic pointer to the entropy tracker.
// Used by run.go to construct the session API handler for the dedicated port.
func (p *Proxy) EntropyTrackerPtr() *atomic.Pointer[scanner.EntropyTracker] {
	return &p.entropyTrackerPtr
}

// FragmentBufferPtr returns the atomic pointer to the fragment buffer.
// Used by run.go to construct the session API handler for the dedicated port.
func (p *Proxy) FragmentBufferPtr() *atomic.Pointer[scanner.FragmentBuffer] {
	return &p.fragmentBufferPtr
}

// SessionAPI returns the proxy's admin session API handler, or nil when
// no api_token is configured. run.go mounts this on the dedicated
// kill-switch API port (when kill_switch.api_listen is set) instead of
// building a second handler, so Reload's hot-reload token rotation
// covers both the main and dedicated mounts with one SetAPIToken call.
func (p *Proxy) SessionAPI() *SessionAPIHandler {
	return p.sessionAPI
}

// EnvelopeEmitterPtr returns the atomic pointer to the envelope emitter.
// Used by the reverse proxy handler to share the emitter and receive
// hot-reload updates.
func (p *Proxy) EnvelopeEmitterPtr() *atomic.Pointer[envelope.Emitter] {
	return &p.envelopeEmitterPtr
}

// EnvelopeVerifierPtr returns the atomic pointer to the inbound envelope
// verifier. Used by the reverse proxy handler to share hot-reload updates.
func (p *Proxy) EnvelopeVerifierPtr() *atomic.Pointer[envelope.Verifier] {
	return &p.envelopeVerifierPtr
}

// ReceiptEmitterPtr returns the atomic pointer to the receipt emitter.
// Long-lived runtimes use this to pick up hot-reload receipt config changes.
func (p *Proxy) ReceiptEmitterPtr() *atomic.Pointer[receipt.Emitter] {
	return &p.receiptEmitterPtr
}

// V2EmitterPtr returns the atomic pointer to the v2 proxy_decision emitter.
// The reverse proxy uses this to dual-emit v2 receipts and pick up hot-reload
// changes in parity with ReceiptEmitterPtr.
func (p *Proxy) V2EmitterPtr() *atomic.Pointer[proxydecision.Emitter] {
	return &p.v2EmitterPtr
}

// ContractLoaderPtr returns the atomic pointer to the learn-lock loader.
// Long-lived runtimes use this to pick up hot-reload contract state changes.
func (p *Proxy) ContractLoaderPtr() *atomic.Pointer[contractruntime.Loader] {
	return &p.contractLoaderPtr
}

// RedactMatcherPtr returns the atomic pointer to the compiled redaction
// matcher. Long-lived helpers outside package proxy (notably MCP startup
// wiring) use this when they only need the matcher itself. Request paths use
// RedactionRuntimePtr/currentRedactionRuntime instead so matcher, limits, and
// allowlist publish as one coherent snapshot.
func (p *Proxy) RedactMatcherPtr() *atomic.Pointer[redact.Matcher] {
	return &p.redactMatcherPtr
}

// ApplyRequestPolicy exposes the request_policy evaluation for use by
// independently constructed handlers (e.g. ReverseProxyHandler) that
// cannot call the unexported method directly.
func (p *Proxy) ApplyRequestPolicy(in requestPolicyInput) requestPolicyResult {
	return p.applyRequestPolicy(in)
}

// PrepareRequestPolicyBody reads and re-wraps a request body when an
// operation predicate needs it and no earlier scanner buffered it.
func (p *Proxy) PrepareRequestPolicyBody(r *http.Request, in *requestPolicyInput) requestPolicyResult {
	return p.prepareRequestPolicyBody(r, in)
}

// Reload atomically swaps the config and scanner for hot-reload support.
// The old scanner is closed to release its rate limiter goroutine.
// Session state stays live while taint or session profiling is enabled.
// The returned bool reports whether the staged runtime was fully published;
// false means the previous runtime stayed live.
//
// Note: HTTP client timeouts, transport settings, and server listen address
// are set at construction in New()/Start() and are NOT updated by Reload.
// Only config values read per-request (mode, enforce, user-agent, blocklists,
// DLP patterns, response scanning, etc.) take effect immediately.
// ReloadWithPublish runs Reload while invoking onPublish inside p.reloadMu
// right before pointer publication so runtime-managed egress runs activate
// atomically with the new policy. If onPublish returns false, publication
// aborts before mutating live policy pointers and ReloadWithPublish returns false.
func (p *Proxy) ReloadWithPublish(cfg *config.Config, sc *scanner.Scanner, onPublish func() bool) bool {
	return p.reload(cfg, sc, onPublish)
}

func (p *Proxy) Reload(cfg *config.Config, sc *scanner.Scanner) bool {
	return p.reload(cfg, sc, nil)
}

func (p *Proxy) reload(cfg *config.Config, sc *scanner.Scanner, onPublish func() bool) bool {
	p.reloadSerialMu.Lock()
	defer p.reloadSerialMu.Unlock()

	oldCfg := p.cfgPtr.Load()
	if oldCfg.EgressProxy != cfg.EgressProxy {
		p.logger.LogError(audit.NewMethodLogContext("RELOAD"), fmt.Errorf("egress_proxy changes require restart, keeping old config"))
		sc.Close()
		return false
	}
	// A disabled door block is inert here, so edits to it must not hold back
	// unrelated reloads; enabling, disabling or changing a live door needs a restart.
	if (oldCfg.MCPDoor.Enabled || cfg.MCPDoor.Enabled) && !oldCfg.MCPDoor.Equal(cfg.MCPDoor) {
		p.logger.LogError(audit.NewMethodLogContext("RELOAD"), fmt.Errorf("mcp_door changes require restart, keeping old config"))
		sc.Close()
		return false
	}

	// A running dual-roster loader keeps its startup trust and generation.
	// Reopening the roster on an unrelated reload could restore older signed
	// roster entries that did not yet require partner proofs.
	dualLock := oldCfg.LearnLock.Enabled && oldCfg.LearnLock.PinnedRootMLDSAPublicKey != ""
	nextDualLock := cfg.LearnLock.Enabled && cfg.LearnLock.PinnedRootMLDSAPublicKey != ""
	if (dualLock || nextDualLock) && oldCfg.LearnLock != cfg.LearnLock {
		p.logger.LogError(audit.NewMethodLogContext("RELOAD"), fmt.Errorf("learn_lock ML-DSA trust changes require restart, keeping old config"))
		sc.Close()
		return false
	}

	// Build new edition BEFORE swapping config/scanner.
	// If this fails, keep all existing state unchanged (fail-safe).
	oldSnap := p.editionPtr.Load()
	newEd, edErr := oldSnap.Reload(cfg, sc)
	if edErr != nil {
		p.logger.LogError(audit.NewMethodLogContext("RELOAD"), fmt.Errorf("edition rebuild failed, keeping old config: %w", edErr))
		sc.Close() // caller-allocated scanner must be closed since we're not using it
		return false
	}

	// Envelope and receipt emitters are staged BEFORE either is
	// published, so a failure in the second stage cannot leave the
	// first already stored under p.envelopeEmitterPtr while the rest
	// of the config is still the old one. Both stages are fail-closed:
	// any error aborts the whole reload and leaves in-flight traffic
	// signing / attesting under the last good config.
	//
	// Without this staging, a narrow race window exists on the receipt
	// reload failure path: reloadEnvelopeEmitter used to Store() into
	// p.envelopeEmitterPtr directly, so a subsequent receipt-emitter
	// failure would leave the new envelope signer already published
	// while cfg stayed at the old value. Evidence chains produced in
	// that window would attest the wrong policy hash.
	envelopeStage, envErr := p.buildEnvelopeEmitter(cfg)
	if envErr != nil {
		p.logger.LogError(audit.NewMethodLogContext("RELOAD"),
			fmt.Errorf("envelope emitter reload failed, keeping old config: %w", envErr))
		sc.Close()
		if newEd != nil {
			newEd.Close()
		}
		return false
	}
	envelopeVerifier, envVerifyErr := buildInboundEnvelopeVerifier(cfg)
	if envVerifyErr == nil {
		envelopeVerifier.PreserveReplayState(p.envelopeReplayState)
	}

	if envVerifyErr != nil {
		p.logger.LogError(audit.NewMethodLogContext("RELOAD"),
			fmt.Errorf("inbound envelope verifier reload failed, keeping old config: %w", envVerifyErr))
		sc.Close()
		if newEd != nil {
			newEd.Close()
		}
		return false
	}
	receiptHeadBeforeStage, _ := p.receiptEmitterPtr.Load().HealthSnapshot()
	receiptStage, rcptErr := p.buildReceiptEmitter(cfg)
	if rcptErr != nil {
		p.logger.LogError(audit.NewMethodLogContext("RELOAD"),
			fmt.Errorf("receipt emitter reload failed, keeping old config: %w", rcptErr))
		sc.Close()
		if newEd != nil {
			newEd.Close()
		}
		return false
	}
	receiptStagePublished := receiptStage.reuseExisting || receiptStage.emitter == nil
	defer func() {
		if receiptStagePublished {
			return
		}
		if err := receiptStage.emitter.AbortNativeAEL(); err != nil {
			p.logger.LogError(audit.NewMethodLogContext("RELOAD"), fmt.Errorf("close unpublished native AEL emitter: %w", err))
		}
	}()
	contractLoader := p.currentContractLoader()
	var contractErr error
	if !dualLock || contractLoader == nil {
		contractLoader, contractErr = buildContractLoader(cfg)
	}
	if contractErr != nil {
		p.logger.LogError(audit.NewMethodLogContext("RELOAD"),
			fmt.Errorf("contract loader reload failed, keeping old config: %w", contractErr))
		sc.Close()
		if newEd != nil {
			newEd.Close()
		}
		return false
	}
	// Stage the full redaction runtime BEFORE publication so a failed
	// matcher build aborts the whole reload instead of mixing matcher,
	// limits, and allowlist from different policy revisions.
	newRedactionRuntime, redactErr := p.buildRedactionRuntimeWithScanner(cfg, sc)
	if redactErr != nil {
		p.logger.LogError(audit.NewMethodLogContext("RELOAD"),
			fmt.Errorf("redaction runtime reload failed, keeping old config: %w", redactErr))
		sc.Close()
		if newEd != nil {
			newEd.Close()
		}
		return false
	}
	// Stage the request_policy matcher before publication. Config validation
	// already compiled these patterns, so an error here is defense in depth;
	// fail closed by aborting the reload and keeping the old matcher.
	newReqPolicy, reqPolicyErr := reqpolicy.NewMatcher(&cfg.RequestPolicy)
	if reqPolicyErr != nil {
		p.logger.LogError(audit.NewMethodLogContext("RELOAD"),
			fmt.Errorf("request_policy matcher reload failed, keeping old config: %w", reqPolicyErr))
		sc.Close()
		if newEd != nil {
			newEd.Close()
		}
		return false
	}

	adaptiveCfg, airlockCfg := sessionProfilingConfigs(cfg)
	currentSessionMgr := p.sessionMgrPtr.Load()
	needsSessionMgr := sessionManagerEnabled(cfg)
	nextSessionMgr := currentSessionMgr
	var applyBaseline func()
	if needsSessionMgr {
		if nextSessionMgr == nil {
			smOpts := SessionManagerOptions{Logger: p.logger, AirlockCfg: airlockCfg}
			staged := NewSessionManager(&cfg.SessionProfiling, adaptiveCfg, p.metrics, smOpts)
			defer func() {
				if p.sessionMgrPtr.Load() != staged {
					staged.Close()
				}
			}()
			nextSessionMgr = staged
		}
		var baselineCfg *config.BehavioralBaseline
		if cfg.SessionProfiling.Enabled {
			baselineCfg = &cfg.BehavioralBaseline
		}
		apply, err := nextSessionMgr.PrepareBaselineReconfigure(baselineCfg)
		if err != nil {
			p.logger.LogError(audit.NewMethodLogContext("RELOAD"),
				fmt.Errorf("baseline reload failed, keeping old config: %w", err))
			sc.Close()
			if newEd != nil {
				newEd.Close()
			}
			return false
		}
		applyBaseline = func() {
			apply()
			nextSessionMgr.WarnUnproducibleBaselineProfiles(baselineConfiguredIdentityNames(cfg))
		}
	}
	// Staging above may load keys and build evidence components. Keep that I/O
	// off the request snapshot lock; only publication and in-place state changes
	// need to exclude CEE admissions.
	p.reloadMu.Lock()
	defer p.reloadMu.Unlock()
	if p.reloadLocked != nil {
		p.reloadLocked()
	}

	// A signer rotation gives native AEL a new key-scoped run. Close the old
	// run while admissions are excluded and before publishing any new runtime
	// state, so every replaced emitter has an explicit terminal record. The
	// replacement open is persisted only after this close succeeds, so aborting
	// here cannot leave the current receipt chain behind a staged record.
	currentReceiptEmitter := p.receiptEmitterPtr.Load()
	if current := currentReceiptEmitter; current != nil && !receiptStage.tornRecovery && !receiptStage.reuseExisting && current != receiptStage.emitter {
		if err := current.RetireNativeAEL(receiptHeadBeforeStage); err != nil {
			p.logger.LogError(audit.NewMethodLogContext("RELOAD"),
				fmt.Errorf("native AEL rotation close failed, keeping old config: %w", err))
			sc.Close()
			if newEd != nil {
				newEd.Close()
			}
			return false
		}
	}
	if cfg.FlightRecorder.SigningKeyPath != "" && p.recorder != nil && !receiptStage.reuseExisting && receiptStage.emitter != nil {
		if err := receiptStage.emitter.EmitSessionOpen(); err != nil {
			if receiptStage.tornRecovery {
				err = fmt.Errorf("fresh receipt run could not open; inspect flight_recorder.dir storage and flight_recorder.signing_key_path (flight_recorder.require_receipts remains enforced): %w", err)
			}
			// The old AEL run is already terminal. If the replacement receipt was
			// written before its paired AEL open failed, the old emitter's chain
			// head is stale. Brick it explicitly so no later request can fork the
			// signed receipt chain while the reload remains uncommitted.
			if currentReceiptEmitter != nil {
				currentReceiptEmitter.MarkUnhealthy(err)
			}
			p.logger.LogError(audit.NewMethodLogContext("RELOAD"),
				fmt.Errorf("session_open receipt emit failed, keeping old config fail-closed: %w", err))
			sc.Close()
			if newEd != nil {
				newEd.Close()
			}
			return false
		}
	}
	// Requests emit v2 receipts without reloadMu, so the chain head staged
	// above can be stale by now. Retire the live emitter as the last fallible
	// step and resume its replacement from the head it actually reached; a
	// request still holding the old pointer then fails instead of forking.
	if receiptStage.tornRecovery {
		// The old run cannot receive another receipt; its v2 state is not
		// adopted by the fresh run. Stop stale pointers without appending.
		_, _, _ = p.v2EmitterPtr.Load().Retire()
	}
	if oldV2 := p.v2EmitterPtr.Load(); cfg.FlightRecorder.SigningKeyPath != "" && p.recorder != nil &&
		oldV2 != nil && receiptStage.v2 != nil && receiptStage.v2 != oldV2 && !receiptStage.tornRecovery {
		seq, prev, err := oldV2.Retire()
		if err != nil {
			p.logger.LogError(audit.NewMethodLogContext("RELOAD"),
				fmt.Errorf("proxy_decision chain hand-off failed, keeping old config: %w", err))
			sc.Close()
			if newEd != nil {
				newEd.Close()
			}
			return false
		}
		receiptStage.v2.ResumeAt(seq, prev)
	}
	if onPublish != nil && !onPublish() {
		sc.Close()
		if newEd != nil {
			newEd.Close()
		}
		return false
	}
	// A local observation window spanning policy generations is unverified.
	defer p.metrics.BeginEgressTransition()()
	// Apply only after receipt emission and chain hand-off succeed. Preparation
	// completed validation and I/O before either receipt was written.
	if applyBaseline != nil {
		applyBaseline()
	}

	// Publish both emitters now that staging has fully succeeded. The
	// atomic.Pointer swaps are individually atomic; between them, a
	// request can observe "new envelope + old receipt" for a few
	// nanoseconds, but that is the same race class the envelope and
	// receipt emitters had before Reload was fail-closed, and neither
	// emitter attests the other's policy hash.
	if envelopeStage.enabled {
		p.envelopeEmitterPtr.Store(envelopeStage.emitter)
	} else {
		p.envelopeEmitterPtr.Store(nil)
	}
	p.envelopeVerifierPtr.Store(envelopeVerifier)
	if envelopeVerifier != nil {
		p.envelopeReplayState = envelopeVerifier
	}
	// Receipt publish: Store the staged emitter (may be nil) and
	// mirror the receiptKeyPath field. When the recorder is missing
	// we leave p.receiptKeyPath untouched so the startup-time invariant
	// (receipts silently off when no recorder) is preserved.
	if cfg.FlightRecorder.SigningKeyPath == "" {
		p.receiptEmitterPtr.Store(nil)
		p.v2EmitterPtr.Store(nil)
		p.receiptKeyPath = ""
	} else if p.recorder != nil {
		// A rebuilt emitter has a fresh run_nonce and may represent a signer
		// rotation segment. Emit the signed open synchronously before publishing
		// the pointer so no request can be attested under the new emitter before
		// its run window is recorded.
		if receiptStage.reuseExisting {
			receiptStage.emitter.UpdateConfigHash(cfg.Hash())
		}
		p.receiptEmitterPtr.Store(receiptStage.emitter)
		p.v2EmitterPtr.Store(receiptStage.v2)
		p.receiptKeyPath = receiptStage.keyPath
		receiptStagePublished = true
	}
	// The emitter may be a different one now: its first failure must be logged
	// with its cause, not counted against the previous emitter's latch.
	p.v2EmitFailLog.Reset()

	// Apply enabled CEE components before publishing their config. A stricter
	// budget therefore cannot briefly run with the old, more permissive limit.
	// Components being disabled stay live until after config publication below,
	// so an old config can never observe a nil tracker and bypass its policy.
	p.prepareCEE(&cfg.CrossRequestDetection)

	// Publish required session state before the config that enables it.
	// Reuse live state so reloads keep taint history and update store limits.
	if needsSessionMgr {
		if currentSessionMgr == nil {
			p.sessionMgrPtr.Store(nextSessionMgr)
		} else {
			currentSessionMgr.UpdateConfig(&cfg.SessionProfiling, adaptiveCfg, airlockCfg)
		}
	} else if currentSessionMgr != nil {
		currentSessionMgr.airlockCfgPtr.Store(nil)
	}

	// When redaction is being disabled, publish the config before clearing the
	// legacy matcher mirror. Enabling keeps the opposite order: runtime first,
	// then cfg, so a cfg that requires redaction never appears before its
	// matcher snapshot is available.
	publishCfgBeforeRedaction := newRedactionRuntime == nil && oldCfg != nil && oldCfg.Redaction.Enabled && !cfg.Redaction.Enabled
	if publishCfgBeforeRedaction {
		p.cfgPtr.Store(cfg)
		p.contractLoaderPtr.Store(contractLoader)
	}

	// Publish the staged redaction runtime as one snapshot so body-scan
	// request paths cannot observe a new matcher with old limits/allowlist
	// or vice versa. When redaction is disabled, leave the old runtime
	// pointer in place: new requests pass a disabled cfg and therefore ignore
	// it, while in-flight requests that already captured the old enabled cfg
	// can still complete with the matching matcher instead of failing closed
	// during the disable reload.
	if newRedactionRuntime != nil {
		p.redactionRuntimePtr.Store(newRedactionRuntime)
		p.redactMatcherPtr.Store(newRedactionRuntime.matcher)
	} else {
		p.redactMatcherPtr.Store(nil)
	}
	// Publish the staged request_policy matcher (always non-nil; a disabled
	// section yields an allow-everything matcher).
	p.reqPolicyPtr.Store(newReqPolicy)

	if !publishCfgBeforeRedaction {
		p.cfgPtr.Store(cfg)
		p.contractLoaderPtr.Store(contractLoader)
	}
	// Admission enforces a stored airlock tier without reading the airlock
	// flag. Release only after the config that turns airlock off is visible,
	// so a request cannot be allowed while published policy still quarantines.
	// Keeping the manager for taint used to leave hard and drain in force,
	// with no timer recovery and an idle-expiry exemption, until restart.
	if mgr := p.sessionMgrPtr.Load(); mgr != nil {
		mgr.releaseUnenforcedAirlock()
	}
	// Move the active-manifest watcher onto the loader just published and
	// stop the replaced loader's watcher.
	p.syncContractWatcher()
	oldIssuer := p.issuerCookieRuntime.Load()
	issuerStore := newIssuerBoundCookieStore()
	if issuerCookieEnabled(cfg) && oldIssuer != nil && issuerCookieEnabled(oldIssuer.cfg) {
		issuerStore = oldIssuer.store
	} else if oldIssuer != nil && oldIssuer.store.hasPath() {
		// A disabled prerequisite closes the evidence window, including its
		// durable copy. Re-enabling this process starts with an empty store.
		issuerStore.setPath(oldIssuer.store.retire())
		issuerStore.logError = oldIssuer.store.logError
		issuerStore.flush(time.Now(), true)
		issuerStore.retire()
	} else if issuerCookieEnabled(cfg) {
		// The previous runtime was disabled; old on-disk evidence is not
		// admissible even when this is the first enabled reload.
		if path, pathErr := issuerCookieStatePath(); pathErr == nil {
			issuerStore.setPath(path)
			issuerStore.logError = func(err error) {
				if p.logger != nil {
					p.logger.LogError(audit.NewMethodLogContext("ISSUER_COOKIE"), err)
				}
			}
			issuerStore.flush(time.Now(), true)
		}
	}
	// Positive issuer evidence follows the same window as the cookie store.
	// The negative ID ledger it embeds outlives every reload, including
	// enabled-to-disabled-to-enabled, so toggling cannot forget what a caller
	// sent or which destinations froze. Only a restart starts a new ledger.
	var queryStore *issuerQueryStore
	switch {
	case oldIssuer == nil || oldIssuer.query == nil:
		queryStore = p.newObservedIssuerQueryStore()
	case issuerCookieEnabled(cfg) && issuerCookieEnabled(oldIssuer.cfg):
		queryStore = oldIssuer.query
	default:
		queryStore = oldIssuer.query.nextGeneration()
	}
	var identityGeneration uint64
	if oldIssuer != nil {
		identityGeneration = oldIssuer.identityGeneration
		if issuerIdentitySettingsChanged(oldIssuer.cfg, cfg) {
			identityGeneration++
		}
	}
	p.issuerCookieRuntime.Store(&issuerCookieRuntime{
		cfg: cfg, store: issuerStore, query: queryStore, identityGeneration: identityGeneration,
		replay: nextIssuerQueryReplayStore(oldIssuer, cfg, identityGeneration),
	})
	p.refreshMetricsDialTarget(cfg.MetricsListen)
	p.disableCEE(&cfg.CrossRequestDetection)
	if p.wd != nil {
		p.wd.BeatConfig()
		p.installScannerHeartbeat(sc)
	}

	// Hot-reload the admin API bearer token so operators can rotate
	// kill_switch.api_token (or the env override) without restarting.
	if p.sessionAPI != nil {
		p.sessionAPI.SetAPIToken(cfg.EffectiveKillSwitchAPIToken())
	}

	old := p.scannerPtr.Swap(sc)

	if old != nil {
		// Close drains in-flight scans before tearing down resources. Run
		// in a goroutine so reload returns promptly: new traffic already
		// uses sc, only stragglers from before the Swap are pinned to old.
		go old.Close()
	}

	if prevEdSnap := p.editionPtr.Swap(&editionSnapshot{newEd}); prevEdSnap != nil {
		if !config.SameLicenseInputs(oldCfg, cfg) {
			if receiver, ok := prevEdSnap.Edition.(edition.LicenseRevocationReceiver); ok {
				receiver.SetLicenseRevoked(true)
			}
		}
		prevEdSnap.Close()
	}

	// Retire the manager after publishing the config that disables both consumers.
	if !needsSessionMgr && currentSessionMgr != nil {
		p.sessionMgrPtr.Store(nil)
		currentSessionMgr.Close()
	}

	p.updateCEEStats()

	// Receipt emitter hash is updated by the receipt emitter publish above.
	// Same-key reloads reuse the live v1/v2 emitters to avoid stale-pointer
	// chain forks; signer rotations still create a new segment.
	return true
}

// prepareCEE updates enabled components in place, preserving their session
// history across a reload. It is called before config publication.
func (p *Proxy) prepareCEE(ceeCfg *config.CrossRequestDetection) {
	if ceeCfg.Enabled && ceeCfg.EntropyBudget.Enabled {
		if et := p.entropyTrackerPtr.Load(); et != nil {
			et.UpdateConfig(ceeCfg.EntropyBudget.BitsPerWindow, ceeCfg.EntropyBudget.WindowMinutes*60)
		} else {
			p.entropyTrackerPtr.Store(scanner.NewEntropyTracker(
				ceeCfg.EntropyBudget.BitsPerWindow,
				ceeCfg.EntropyBudget.WindowMinutes*60,
			))
		}
	}

	if ceeCfg.Enabled && ceeCfg.FragmentReassembly.Enabled {
		if fb := p.fragmentBufferPtr.Load(); fb != nil {
			fb.UpdateConfig(ceeCfg.FragmentReassembly.MaxBufferBytes, ceeCfg.FragmentReassembly.ResolvedMaxSessions(), ceeCfg.FragmentReassembly.WindowMinutes*60)
		} else {
			p.fragmentBufferPtr.Store(scanner.NewFragmentBuffer(
				ceeCfg.FragmentReassembly.MaxBufferBytes,
				ceeCfg.FragmentReassembly.ResolvedMaxSessions(),
				ceeCfg.FragmentReassembly.WindowMinutes*60,
			))
		}
	}
}

// disableCEE removes components only after their disabled config is live.
func (p *Proxy) disableCEE(ceeCfg *config.CrossRequestDetection) {
	if !ceeCfg.Enabled || !ceeCfg.EntropyBudget.Enabled {
		if old := p.entropyTrackerPtr.Swap(nil); old != nil {
			old.Close()
		}
	}
	if !ceeCfg.Enabled || !ceeCfg.FragmentReassembly.Enabled {
		if old := p.fragmentBufferPtr.Swap(nil); old != nil {
			old.Close()
		}
	}
}

type ceeAdmission struct {
	Result         ceeResult
	Config         config.CrossRequestDetection
	AdaptiveConfig config.AdaptiveEnforcement
	Sessions       *SessionManager
	PolicyHash     string
	Resolved       bool
	Active         bool
}

type ceeEntropySnapshot struct {
	Exceeded       bool
	Usage          float64
	Budget         float64
	Config         config.CrossRequestDetection
	AdaptiveConfig config.AdaptiveEnforcement
	Sessions       *SessionManager
	Recorder       session.Recorder
	Active         bool
}

type ceeAdmitRequest struct {
	ActorAuth            envelope.ActorAuth
	Outbound             []byte
	BodyFragmentPayloads map[string][]byte
	BodyFragmentLeaves   map[string][]ceeJSONLeaf
	PartitionReason      string
	KeyPayload           []byte
	PathPayload          *ceePathPayload
	TargetURL            string
	Agent                string
	ClientIP             string
	RequestID            string
	IncludeFragments     bool
}

// admitCurrentCEE keeps the CEE policy snapshot and its mutable tracking
// state under the reload lock. A request that started before a reload uses the
// old pair; one that enters this gate afterward uses the new pair. In
// particular, an old action can never observe a newly relaxed budget/window,
// scanner, adaptive policy, session manager, or evidence policy hash.
func (p *Proxy) admitCurrentCEE(ctx context.Context, req ceeAdmitRequest) ceeAdmission {
	p.reloadMu.RLock()
	defer p.reloadMu.RUnlock()
	if p.ceeAdmissionLocked != nil {
		p.ceeAdmissionLocked()
	}

	cfg := p.cfgPtr.Load()
	if cfg == nil {
		return ceeAdmission{}
	}
	ceeCfg := ceeEffectiveConfig(cfg.CrossRequestDetection, cfg.EnforceEnabled())
	if !ceeCfg.Enabled {
		return ceeAdmission{Config: ceeCfg, Resolved: true}
	}
	fb := p.fragmentBufferPtr.Load()
	if !req.IncludeFragments {
		fb = nil
	}
	return ceeAdmission{
		Result: ceeAdmit(ctx, ceeAdmitOptions{
			IdentityConfig: cfg,
			ActorAuth:      req.ActorAuth, Outbound: req.Outbound, BodyFragmentPayloads: req.BodyFragmentPayloads, BodyFragmentLeaves: req.BodyFragmentLeaves, PartitionReason: req.PartitionReason, KeyPayload: req.KeyPayload,
			PathPayload: req.PathPayload, TargetURL: req.TargetURL, Agent: req.Agent,
			ClientIP: req.ClientIP, RequestID: req.RequestID, Config: ceeCfg,
			Entropy: p.entropyTrackerPtr.Load(), Fragments: fb, Scanner: p.scannerPtr.Load(),
			Logger: p.logger, Metrics: p.metrics,
		}),
		Config:         ceeCfg,
		AdaptiveConfig: cfg.AdaptiveEnforcement,
		Sessions:       p.sessionMgrPtr.Load(),
		PolicyHash:     cfg.CanonicalPolicyHash(),
		Resolved:       true,
		Active:         true,
	}
}

// currentCEEEntropy snapshots an existing entropy result with the policy that
// governed it. CONNECT does not add hostname data to CEE, but it must still
// enforce a prior session's accumulated budget without mixing reload versions.
func (p *Proxy) currentCEEEntropy(identity identitykey.CEEIdentity) ceeEntropySnapshot {
	p.reloadMu.RLock()
	defer p.reloadMu.RUnlock()
	cfg := p.cfgPtr.Load()
	if cfg == nil {
		return ceeEntropySnapshot{}
	}
	ceeCfg := ceeEffectiveConfig(cfg.CrossRequestDetection, cfg.EnforceEnabled())
	et := p.entropyTrackerPtr.Load()
	if !ceeCfg.Enabled || !ceeCfg.EntropyBudget.Enabled || et == nil {
		return ceeEntropySnapshot{Config: ceeCfg}
	}
	usage, budget := et.CurrentUsage(identity), et.Budget()
	sessions := p.sessionMgrPtr.Load()
	var recorder session.Recorder
	if sessions != nil {
		if sess := sessions.GetOrCreate(identity.Key()); sess != nil {
			recorder = sess
		}
	}
	return ceeEntropySnapshot{
		Exceeded:       usage >= budget,
		Usage:          usage,
		Budget:         budget,
		Config:         ceeCfg,
		AdaptiveConfig: cfg.AdaptiveEnforcement,
		Sessions:       sessions,
		Recorder:       recorder,
		Active:         true,
	}
}

func (p *Proxy) installScannerHeartbeat(sc *scanner.Scanner) {
	if p.wd == nil || sc == nil {
		return
	}
	sc.SetHeartbeat(p.wd.BeatScanner)
}

// LoadCertCache creates or replaces the cert cache based on current config.
// Called at startup and on hot-reload when TLS interception config changes.
func (p *Proxy) LoadCertCache(cfg *config.Config) error {
	p.tlsCRLMu.Lock()
	defer p.tlsCRLMu.Unlock()
	if !cfg.TLSInterception.Enabled {
		p.certCachePtr.Store(nil)
		return nil
	}
	certPath, keyPath, resolveErr := cfg.ResolveCAPath()
	if resolveErr != nil {
		return fmt.Errorf("load TLS CA: %w", resolveErr)
	}
	ca, caKey, err := certgen.LoadCA(certPath, keyPath)
	if err != nil {
		return fmt.Errorf("load TLS CA: %w (run 'pipelock tls init' to generate)", err)
	}
	ttl, _ := time.ParseDuration(cfg.TLSInterception.CertTTL) // already validated
	cache := p.certCachePtr.Load()
	if cache == nil || !cache.Matches(ca, ttl, cfg.TLSInterception.CertCacheSize) {
		cache, err = certgen.NewCertCache(ca, caKey, ttl, cfg.TLSInterception.CertCacheSize)
	}
	if err != nil {
		return fmt.Errorf("create TLS cert cache: %w", err)
	}
	p.configureTLSCRLLocked(cache, cfg)
	p.certCachePtr.Store(cache)
	return nil
}

// Close releases resources owned by the proxy (session manager goroutine,
// agent registry scanners). Safe to call multiple times. Does not stop the
// HTTP server - use context cancellation in Start() for that.
// RegisterAgentServer adds an externally-managed agent server to the
// proxy's shutdown list. Called by the CLI layer after binding agent
// listeners, so Start()'s shutdown goroutine can gracefully stop them.
// It wraps the server's handler so shutdown can tell running handlers from
// connections that never delivered a request; call it before Serve.
func (p *Proxy) RegisterAgentServer(srv *http.Server) {
	gate := &httpstream.Gate{}
	srv.Handler = gate.Wrap(srv.Handler)
	p.agentServers = append(p.agentServers, httpstream.GatedServer{Server: srv, Gate: gate})
}

// SetLicenseRevoked publishes a runtime license check serialized with reload.
// A failure remains applicable across unrelated reloads of the same license
// verification inputs. Recovery must use the current snapshot so an old check
// cannot clear a newer revocation.
func (p *Proxy) SetLicenseRevoked(cfg *config.Config, revoked bool) bool {
	p.reloadSerialMu.Lock()
	defer p.reloadSerialMu.Unlock()
	current := p.cfgPtr.Load()
	if current != cfg && (!revoked || !config.SameLicenseInputs(current, cfg)) {
		return false
	}
	if receiver, ok := p.Edition().(edition.LicenseRevocationReceiver); ok {
		receiver.SetLicenseRevoked(revoked)
	}
	return true
}

// ShutdownAgentServers gracefully shuts down all registered agent servers.
// It returns ErrShutdownIncomplete and the cause if any listener fails to drain.
// Used by the license expiry watchdog to unbind per-agent listeners when
// the enterprise license expires at runtime.
func (p *Proxy) ShutdownAgentServers() error {
	ctx, cancel := httpstream.DrainContext(p.shutdownGraceOrDefault(), p.receiptEmitterPtr.Load().NativeCapacity().Stopped())
	defer cancel()
	for _, gs := range p.agentServers {
		gs.Gate.StopHijacks()
	}
	shutdownErr := errors.Join(httpstream.DrainServers(ctx, p.agentServers)...)
	if shutdownErr != nil {
		return errors.Join(ErrShutdownIncomplete, shutdownErr)
	}
	return nil
}

// buildCEE creates entropy tracker and fragment buffer based on the config.
// Returns nil for disabled components. Called from setupCEE during startup.
func (p *Proxy) buildCEE(ceeCfg *config.CrossRequestDetection) (*scanner.EntropyTracker, *scanner.FragmentBuffer) {
	var et *scanner.EntropyTracker
	var fb *scanner.FragmentBuffer
	if ceeCfg.Enabled {
		if ceeCfg.EntropyBudget.Enabled {
			et = scanner.NewEntropyTracker(
				ceeCfg.EntropyBudget.BitsPerWindow,
				ceeCfg.EntropyBudget.WindowMinutes*60, // minutes to seconds
			)
		}
		if ceeCfg.FragmentReassembly.Enabled {
			fb = scanner.NewFragmentBuffer(
				ceeCfg.FragmentReassembly.MaxBufferBytes,
				ceeCfg.FragmentReassembly.ResolvedMaxSessions(),
				ceeCfg.FragmentReassembly.WindowMinutes*60, // minutes to seconds
			)
		}
	}
	return et, fb
}

// setupCEE creates and stores entropy tracker and fragment buffer based on
// the cross-request detection config. Called from New() at startup.
func (p *Proxy) setupCEE(ceeCfg *config.CrossRequestDetection) {
	et, fb := p.buildCEE(ceeCfg)
	p.entropyTrackerPtr.Store(et)
	p.fragmentBufferPtr.Store(fb)
	p.updateCEEStats()
}

// buildRedactMatcher compiles the active redaction profile into a Matcher.
// setupRedaction/buildRedactionRuntime wrap this in the per-request snapshot
// that body-scan callers consume. Returns nil (no matcher) when redaction is
// disabled or unresolved. A compile error is returned so callers can surface
// it at startup/reload time rather than silently degrading.
func (p *Proxy) buildRedactMatcherWithScanner(cfg *config.Config, sc *scanner.Scanner) (*redact.Matcher, error) {
	if !cfg.Redaction.Enabled {
		return nil, nil
	}
	matcher, err := cfg.Redaction.BuildMatcher(cfg.Redaction.DefaultProfile)
	if err != nil {
		return nil, err
	}
	if err := addKnownSecretRedactionDictionaries(matcher, sc); err != nil {
		return nil, err
	}
	return matcher, nil
}

const (
	knownSecretRedactionPriority = 140
	knownSecretDictMaxEntries    = 128
	knownSecretDictMaxBytes      = 64 * 1024
)

func addKnownSecretRedactionDictionaries(matcher *redact.Matcher, sc *scanner.Scanner) error {
	if matcher == nil || sc == nil {
		return nil
	}
	values := sc.RedactionSecretValues()
	if err := addRedactionDictionaryChunks(matcher, redact.ClassEnvSecret, values.Env); err != nil {
		return fmt.Errorf("add env secret redaction dictionary: %w", err)
	}
	if err := addRedactionDictionaryChunks(matcher, redact.ClassKnownSecret, values.File); err != nil {
		return fmt.Errorf("add known secret redaction dictionary: %w", err)
	}
	return nil
}

func addRedactionDictionaryChunks(matcher *redact.Matcher, class redact.Class, entries []string) error {
	if len(entries) == 0 {
		return nil
	}
	var chunk []string
	var chunkBytes int
	flush := func() error {
		if len(chunk) == 0 {
			return nil
		}
		err := matcher.AddDictionary(redact.Dictionary{
			Class:    class,
			Entries:  chunk,
			Priority: knownSecretRedactionPriority,
		})
		chunk = nil
		chunkBytes = 0
		return err
	}
	for _, entry := range entries {
		if entry == "" {
			continue
		}
		if len(entry) > knownSecretDictMaxBytes {
			return fmt.Errorf("entry length %d exceeds max dictionary chunk size %d", len(entry), knownSecretDictMaxBytes)
		}
		if len(chunk) > 0 && (len(chunk) >= knownSecretDictMaxEntries || chunkBytes+len(entry) > knownSecretDictMaxBytes) {
			if err := flush(); err != nil {
				return err
			}
		}
		chunk = append(chunk, entry)
		chunkBytes += len(entry)
	}
	return flush()
}

// setupRedaction stores the compiled redaction runtime at startup. When
// redaction is disabled, the pointers are cleared so request handlers fall
// through without running the redaction step.
func (p *Proxy) setupRedaction(cfg *config.Config, sc *scanner.Scanner) error {
	rt, err := p.buildRedactionRuntimeWithScanner(cfg, sc)
	if err != nil {
		return fmt.Errorf("redaction runtime build: %w", err)
	}
	p.redactionRuntimePtr.Store(rt)
	if rt != nil {
		p.redactMatcherPtr.Store(rt.matcher)
	} else {
		p.redactMatcherPtr.Store(nil)
	}
	return nil
}

// updateCEEStats registers a callback so CEE state is available through the
// /stats endpoint. The callback reads atomic pointers, so it captures the
// proxy reference once and queries current state on each /stats request.
func (p *Proxy) updateCEEStats() {
	p.metrics.SetCEEStatsFunc(func() metrics.CEEStats {
		var stats metrics.CEEStats
		if et := p.entropyTrackerPtr.Load(); et != nil {
			stats.EntropyTrackerActive = true
		}
		if fb := p.fragmentBufferPtr.Load(); fb != nil {
			stats.FragmentBufferActive = true
			stats.FragmentBufferBytes = fb.TotalBufferBytes()
		}
		return stats
	})
}

func (p *Proxy) Close() {
	p.stopContractWatcher()
	if runtime := p.issuerCookieRuntime.Load(); runtime != nil {
		runtime.store.flush(time.Now(), true)
	}
	if p.wd != nil {
		p.wd.Stop()
	}
	if sm := p.sessionMgrPtr.Load(); sm != nil {
		sm.Close()
	}
	if sc := p.scannerPtr.Load(); sc != nil {
		sc.Close()
	}
	if snap := p.editionPtr.Load(); snap != nil {
		snap.Close()
	}
	if et := p.entropyTrackerPtr.Load(); et != nil {
		et.Close()
	}
	if fb := p.fragmentBufferPtr.Load(); fb != nil {
		fb.Close()
	}
	if p.tlsTransport != nil {
		p.tlsTransport.CloseIdleConnections()
	}
}

// scannerProbe is the synthetic scanner check the watchdog runs when the
// scanner heartbeat is stale. It uses a fail-fast scheme that the scanner
// rejects without DNS resolution. Returns a non-nil error if the scan
// did not complete within ctx's deadline (i.e. scanner is wedged) or if
// scanner / config pointers are unavailable.
//
// Singleflight: at most one probe goroutine exists at any time. The
// scanner has internal regex-matching paths that do not yield to context,
// so a wedge inside Scan cannot be cancelled and the goroutine outlives
// the probe call. /health is unauthenticated and commonly polled by
// external supervisors, so without this guard a stuck scanner would let
// every poll spawn a fresh leaked goroutine and turn the health endpoint
// into a denial-of-service amplifier exactly when the proxy is already
// degraded. Concurrent callers while a probe is in flight return an
// immediate error so the watchdog still reports the wedge without
// queueing more work behind it.
func (p *Proxy) scannerProbe(ctx context.Context) error {
	if !p.probeInflight.CompareAndSwap(false, true) {
		return errors.New("scanner probe already in flight (wedge suspected)")
	}
	sc := p.scannerPtr.Load()
	if sc == nil {
		p.probeInflight.Store(false)
		return errors.New("scanner unavailable")
	}
	if cfg := p.cfgPtr.Load(); cfg == nil {
		p.probeInflight.Store(false)
		return errors.New("config unavailable")
	}
	done := make(chan struct{})
	go func() {
		// Clear the inflight flag only when Scan actually returns. If the
		// scanner is wedged this goroutine outlives the caller; future
		// /health calls will short-circuit on CompareAndSwap above and
		// return the wedge error without spawning more goroutines.
		defer p.probeInflight.Store(false)
		defer close(done)
		_ = sc.Scan(ctx, "ftp://wedge-probe.invalid/")
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func sessionManagerEnabled(cfg *config.Config) bool {
	return cfg.Taint.Enabled || cfg.SessionProfiling.Enabled
}

func sessionProfilingConfigs(cfg *config.Config) (*config.AdaptiveEnforcement, *config.Airlock) {
	var adaptiveCfg *config.AdaptiveEnforcement
	var airlockCfg *config.Airlock
	if cfg.SessionProfiling.Enabled {
		if cfg.AdaptiveEnforcement.Enabled {
			adaptiveCfg = &cfg.AdaptiveEnforcement
		}
		if cfg.Airlock.Enabled {
			airlockCfg = &cfg.Airlock
		}
	}
	return adaptiveCfg, airlockCfg
}

// SessionStore returns a live store handle for long-lived MCP transports.
func (p *Proxy) SessionStore() session.Store {
	return storeAdapter{live: &p.sessionMgrPtr}
}

// SessionBaselineChecker returns the proxy's behavioral-baseline checker for
// sharing with MCP transports. Returns nil when session profiling is disabled.
func (p *Proxy) SessionBaselineChecker() session.BaselineChecker {
	if cfg := p.cfgPtr.Load(); cfg == nil || !cfg.SessionProfiling.Enabled {
		return nil
	}
	if sm := p.sessionMgrPtr.Load(); sm != nil {
		return sm
	}
	return nil
}

// resolveAgent returns the ResolvedAgent for the given profile name.
// Delegates to the current Edition's LookupProfile.
func (p *Proxy) resolveAgent(profile string) *edition.ResolvedAgent {
	resolved, _ := p.editionPtr.Load().LookupProfile(profile)
	return resolved
}

// knownProfiles returns a set of profile names from the current edition.
// Used by proxy-local agent resolution for bounded-cardinality metrics.
func (p *Proxy) knownProfiles() map[string]bool {
	return p.editionPtr.Load().KnownProfiles()
}

// resolveAgentFromRequest delegates to the Edition's ResolveAgent.
// The Edition handles context override, CIDR, header/query, and fallback.
func (p *Proxy) resolveAgentFromRequest(r *http.Request) (*edition.ResolvedAgent, edition.AgentIdentity) {
	if p.childForwardIdentity != nil {
		resolved := p.childForwardAgent
		resolved.Config = p.cfgPtr.Load()
		resolved.Scanner = p.scannerPtr.Load()
		return &resolved, *p.childForwardIdentity
	}
	resolved, id := p.editionPtr.Load().ResolveAgent(r.Context(), r)
	return resolved, withoutSecretName(r, id, p.scannerPtr.Load(), profileScanner(resolved))
}

// resolveAgentRuntimeFromRequest snapshots the request's resolved agent state
// and envelope emitter under the reload lock. The request then keeps that
// emitter for its forwarding and redirect path so a reload cannot pair the
// old config with a newly disabled or rotated emitter. Every consumer receives
// the entitlement-bound request context and releases it when handling ends.
func (p *Proxy) resolveAgentRuntimeFromRequest(r *http.Request) (*edition.ResolvedAgent, edition.AgentIdentity, *envelope.Emitter, *contractruntime.Loader, *http.Request, context.CancelFunc) {
	p.reloadMu.RLock()
	defer p.reloadMu.RUnlock()
	resolved, id := p.resolveAgentFromRequest(r)
	ctx, release := agentLicenseContext(r.Context(), resolved)
	// Like WebSocket, pin the server policy under the same reload lock as
	// the profile. The shared run uses the server hash, while the scanner
	// and ordinary receipts keep the resolved profile.
	if server := p.cfgPtr.Load(); p.httpEgressRun != nil && server != nil && server != resolved.Config {
		ctx = context.WithValue(ctx, httpEgressPolicyKey{}, httpEgressPolicy{hash: server.CanonicalPolicyHash(), scanner: p.scannerPtr.Load(), cfg: server})
	}
	if r.Method == http.MethodConnect || (r.URL != nil && r.URL.Scheme == schemeHTTP) {
		ctx = context.WithValue(ctx, ctxKeyIssuerRuntime, p.issuerCookieRuntime.Load())
	}
	return resolved, id, p.envelopeEmitterPtr.Load(), p.contractLoaderPtr.Load(), r.WithContext(ctx), release
}

// pinResolvedScanner registers in-flight scanner use on a resolved-agent
// snapshot, returning the pinned scanner, a release func, and ok=true
// when acquisition succeeded. Mirrors ReverseProxyHandler.snapshotAndAcquire
// for the fetch / forward / intercept / WebSocket handlers, which would
// otherwise hold an unpinned reference to resolved.Scanner across a hot
// reload and race the async drain in Proxy.Reload.
//
// On a reload race (BeginUse returns ok=false because Close has flipped
// the closed flag) the helper falls through to p.scannerPtr.Load to
// acquire the freshly published successor and retries up to twice more.
// After three failures it returns ok=false and a no-op release; the
// caller MUST fail the request closed in that branch rather than scan
// against an unpinned closed instance. Three back-to-back acquisition
// failures only happen under reload thrash that publishes a successor
// faster than a request can register against it, which would itself be a
// structural problem worth surfacing as a 503 rather than silently
// scanning on torn-down state.
//
// A nil resolved or nil resolved.Scanner returns (nil, no-op, false)
// so callers can defer release unconditionally and inspect ok.
func (p *Proxy) pinResolvedScanner(resolved *edition.ResolvedAgent) (*scanner.Scanner, func(), bool) {
	if resolved == nil || resolved.Scanner == nil {
		return nil, func() {}, false
	}
	sc := resolved.Scanner
	for range 3 {
		if release, ok := sc.BeginUse(); ok {
			return sc, release, true
		}
		if next := p.scannerPtr.Load(); next != nil {
			sc = next
		}
	}
	return nil, func() {}, false
}

func (p *Proxy) currentEnvelopeEmitter() *envelope.Emitter {
	return p.envelopeEmitterPtr.Load()
}

func (p *Proxy) verifyInboundEnvelope(r *http.Request, cfg *config.Config) error {
	err := verifyInboundEnvelope(r, cfg, p.envelopeVerifierPtr.Load())
	recordInboundEnvelopeVerify(p.metrics, cfg, err)
	return err
}

func recordInboundEnvelopeVerify(m *metrics.Metrics, cfg *config.Config, err error) {
	// Errors must be classified before the disabled fast-path: a nil cfg or a
	// nil verifier still produces an error from verifyInboundEnvelope, and
	// folding those into "disabled" hides fail-closed verifier failures in
	// telemetry. Operators correlate the failed counter with the audit log
	// to spot misconfigured deployments; the disabled label is for genuinely
	// non-enabled verifiers only.
	if err != nil {
		if code, ok := envelope.VerificationFailureCodeOf(err); ok && code == envelope.VerificationFailureMissing {
			m.RecordEnvelopeVerify(metrics.EnvelopeVerifyMissing)
			return
		}
		m.RecordEnvelopeVerify(metrics.EnvelopeVerifyFailed)
		return
	}
	if cfg == nil || !cfg.MediationEnvelope.VerifyInbound.Enabled {
		m.RecordEnvelopeVerify(metrics.EnvelopeVerifyDisabled)
		return
	}
	m.RecordEnvelopeVerify(metrics.EnvelopeVerifyVerified)
}

func inboundEnvelopeFailurePattern(err error) string {
	if err == nil {
		return "inbound_verify"
	}
	if code, ok := envelope.VerificationFailureCodeOf(err); ok {
		switch code {
		case envelope.VerificationFailureReplay:
			return "inbound_verify_replay"
		case envelope.VerificationFailureReplayCapacity:
			return "inbound_verify_replay_capacity"
		case envelope.VerificationFailureReplayState:
			return "inbound_verify_replay_state"
		case envelope.VerificationFailureExpired:
			return "inbound_verify_expired"
		case envelope.VerificationFailureNotTrusted:
			return "inbound_verify_not_trusted"
		case envelope.VerificationFailureMissing:
			return "inbound_verify_missing"
		case envelope.VerificationFailureDigest:
			return "inbound_verify_digest"
		case envelope.VerificationFailureSignature:
			return "inbound_verify_signature"
		case envelope.VerificationFailureParse:
			return "inbound_verify_parse"
		}
		return "inbound_verify_failed"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "replay"):
		return "inbound_verify_replay"
	case strings.Contains(msg, "expired"), strings.Contains(msg, "created in the future"), strings.Contains(msg, "expires before created"), strings.Contains(msg, "lifetime exceeds"):
		return "inbound_verify_expired"
	case strings.Contains(msg, "untrusted"), strings.Contains(msg, "trusted key"), strings.Contains(msg, "trust domain"):
		return "inbound_verify_not_trusted"
	case strings.Contains(msg, "missing"):
		return "inbound_verify_missing"
	case strings.Contains(msg, "content-digest"), strings.Contains(msg, "body"):
		return "inbound_verify_digest"
	case strings.Contains(msg, "signature verification"):
		return "inbound_verify_signature"
	case strings.Contains(msg, "parse"):
		return "inbound_verify_parse"
	default:
		return "inbound_verify_failed"
	}
}

func verifyInboundEnvelope(r *http.Request, cfg *config.Config, verifier *envelope.Verifier) error {
	// nil cfg is a programming error in callers - there is no path
	// where verify-inbound is honored against an absent config. Fail
	// closed instead of silently skipping verification.
	if cfg == nil {
		return fmt.Errorf("inbound envelope verify called with nil config")
	}
	if !cfg.MediationEnvelope.VerifyInbound.Enabled {
		return nil
	}
	if verifier == nil {
		return fmt.Errorf("inbound envelope verifier is not available")
	}
	// Cheap header check before draining the body. Without this, every
	// inbound body-bearing request - including ones with no envelope
	// header that would be rejected on the first line of VerifyRequest
	// - gets fully buffered up to max_body_bytes. That is a free
	// amplification surface for unauthenticated callers.
	if r != nil && r.Header.Get(envelope.HeaderName) == "" {
		return &envelope.VerificationError{
			Code: envelope.VerificationFailureMissing,
			Err:  fmt.Errorf("missing %s header", envelope.HeaderName),
		}
	}
	body, err := bufferInboundEnvelopeBody(r, cfg.MediationEnvelope.MaxBodyBytes)
	if err != nil {
		return err
	}
	if _, err := verifier.VerifyRequest(r, body); err != nil {
		return err
	}
	return nil
}

func bufferInboundEnvelopeBody(req *http.Request, maxBytes int) ([]byte, error) {
	if req == nil || req.Body == nil || req.Body == http.NoBody {
		return nil, nil
	}
	if req.ContentLength == 0 {
		return nil, nil
	}
	if maxBytes > 0 && req.ContentLength > int64(maxBytes) {
		_ = req.Body.Close()
		return nil, fmt.Errorf("inbound envelope body exceeds mediation_envelope.max_body_bytes")
	}

	origBody := req.Body
	limit := int64(maxBytes) + 1
	if maxBytes <= 0 {
		limit = 0
	}
	var (
		body []byte
		err  error
	)
	if limit > 0 {
		body, err = io.ReadAll(io.LimitReader(origBody, limit))
	} else {
		body, err = io.ReadAll(origBody)
	}
	if err != nil {
		return nil, fmt.Errorf("reading inbound envelope body: %w", err)
	}
	if maxBytes > 0 && len(body) > maxBytes {
		// Body exceeded the cap. The caller (verifyInboundEnvelope)
		// returns this error and the request is rejected with 403; no
		// upstream will read the body. Closing the original body
		// releases the connection rather than leaving it pinned to a
		// reader that will never be drained.
		_ = origBody.Close()
		return nil, fmt.Errorf("inbound envelope body exceeds mediation_envelope.max_body_bytes")
	}
	_ = origBody.Close()
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(body)), nil
	}
	req.ContentLength = int64(len(body))
	return body, nil
}

// Edition returns the current active Edition.
func (p *Proxy) Edition() edition.Edition {
	return p.editionPtr.Load().Edition
}

// Ports returns the per-agent listener port mappings from the current edition.
func (p *Proxy) Ports() map[string]string {
	return p.editionPtr.Load().Ports()
}

// newTLSInterceptTransport creates a shared http.Transport for TLS interception
// upstream connections. Pools TCP+TLS connections across CONNECT tunnels to the
// same host, avoiding per-tunnel connection setup overhead. Pass nil rootCAs to
// use the system default trust store.
func newTLSInterceptTransport(
	ssrfDial func(ctx context.Context, network, addr string) (net.Conn, error),
	recordHandshake func(stage string, d time.Duration),
	rootCAs *x509.CertPool,
) *http.Transport {
	return &http.Transport{
		DialTLSContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
			// Use SSRF-safe dialer for the TCP connection to prevent
			// DNS rebinding TOCTOU between the scanner check and dial.
			rawConn, dialErr := ssrfDial(dialCtx, network, addr)
			if dialErr != nil {
				return nil, dialErr
			}
			host, _, _ := net.SplitHostPort(addr)
			// Layer TLS on top of the SSRF-validated TCP connection.
			tlsCfg := &tls.Config{
				ServerName: host,
				RootCAs:    rootCAs,
				NextProtos: []string{"h2", "http/1.1"},
				MinVersion: tls.VersionTLS12,
			}
			start := time.Now()
			tlsUpstream := tls.Client(rawConn, tlsCfg)
			if err := tlsUpstream.HandshakeContext(dialCtx); err != nil {
				_ = rawConn.Close()
				return nil, err
			}
			recordHandshake("upstream", time.Since(start))
			return tlsUpstream, nil
		},
		ForceAttemptHTTP2:  true, // required with custom DialTLSContext for h2
		DisableCompression: true, // force identity encoding for scanning
		MaxIdleConns:       100,  // pool up to 100 idle connections across all hosts
		IdleConnTimeout:    90 * time.Second,
	}
}

// recordSessionActivity handles session profiling, adaptive signals, and anomaly
// detection for any proxy handler. The agent parameter enables per-agent session
// isolation (key becomes "agent|clientIP"); pass "" when agent is unavailable.
// When deferClean is true, the RecordClean call is skipped even for a clean URL
// scan result; the caller is responsible for calling it after all scanning is
// complete (fetch uses this to avoid decaying score before header DLP, CEE, and
// response scanning have run).
// recordSessionActivity is a backward-compat wrapper for callers (currently
// only tests) that don't carry a User-Agent. Production handlers should call
// recordSessionActivityWithUserAgent directly so cooperative-tool burst
// downweighting can fire. The wrapper drops the SessionResult return because
// no existing caller captures it; if a future caller needs the result, switch
// to the full function rather than widening this wrapper.
func (p *Proxy) recordSessionActivity(clientIP, agent, hostname, requestID string, result scanner.Result, cfg *config.Config, log *audit.Logger, deferClean bool) {
	p.recordSessionActivityWithUserAgent(sessionActivityOptions{
		ClientIP:   clientIP,
		Agent:      agent,
		Hostname:   hostname,
		RequestID:  requestID,
		Result:     result,
		Config:     cfg,
		Logger:     log,
		DeferClean: deferClean,
	})
}

type sessionActivityOptions struct {
	ClientIP    string
	Agent       string
	Hostname    string
	Scope       string
	RequestID   string
	UserAgent   string
	ActorAuth   envelope.ActorAuth
	Result      scanner.Result
	Config      *config.Config
	Logger      *audit.Logger
	DeferClean  bool
	ObserveOnly bool // caller forwards this configured finding rather than enforcing it
	// WordingRefusal marks a refusal caused only by prompt-injection wording.
	// Activity, burst, baseline and event accounting run as for any refusal;
	// the adaptive signal adds no points and leaves recovery alone (DR-489,
	// DR-490; Josh 2026-12-13).
	WordingRefusal bool
}

// Returns a SessionResult with Blocked set when the request should be rejected
// due to a session anomaly in block mode, and Level set to the current
// escalation level for downstream use by UpgradeAction().
func (p *Proxy) recordSessionActivityWithUserAgent(opts sessionActivityOptions) SessionResult {
	clientIP := opts.ClientIP
	agent := opts.Agent
	hostname := opts.Hostname
	scope := normalizeAdaptiveScope(opts.Scope)
	if scope == "" {
		scope = adaptiveScopeForHost(hostname)
	}
	requestID := opts.RequestID
	userAgent := opts.UserAgent
	result := opts.Result
	cfg := opts.Config
	log := opts.Logger
	deferClean := opts.DeferClean

	sm := p.sessionMgrPtr.Load()
	if sm == nil || !cfg.SessionProfiling.Enabled {
		return SessionResult{}
	}

	key := sessionKeyFor(cfg, agent, clientIP, opts.ActorAuth)
	sess := sm.GetOrCreate(key)
	if sess == nil {
		return SessionResult{capacityDenied: true, Blocked: true, Detail: session.ErrCapacity.Error()}
	}

	// On-entry de-escalation: recover sessions stuck at block_all.
	_, _, _ = trySessionRecovery(sess, &cfg.AdaptiveEnforcement, adaptiveRecoveryContext{
		sessionKey: key,
		reason:     adaptiveRecoveryTimer,
		clientIP:   clientIP,
		requestID:  requestID,
		logger:     log,
		metrics:    p.metrics,
	})

	anomalies := sess.RecordRequest(hostname, &cfg.SessionProfiling)

	// IP-level domain tracking exists to catch header rotation of a
	// request-controlled agent name. Bound and config-default identities
	// are not request-controlled, so writing them into the shared IP
	// bucket only poisons co-located sessions on the same address.
	if !opts.ActorAuth.TrustedForIdentity() {
		ipAnomalies := sm.RecordIPDomain(clientIP, hostname, &cfg.SessionProfiling)
		anomalies = append(anomalies, ipAnomalies...)
	}

	if baselineResult := sm.CheckBaselineFailClosed(baselineAgentKeyForSessionKey(key), sess); baselineResult != nil {
		detail := baselineDecisionDetail(baselineResult)
		level := sess.EffectiveEscalationLevel(scope)
		autoRecoverAt := sess.ScopedAdaptiveAutoRecoverAt(scope, adaptiveLevelDuration(&cfg.AdaptiveEnforcement))
		recoverHint := ""
		if level > 0 {
			recoverHint = adaptiveRecoverHint
		}
		if log != nil {
			log.LogSessionAnomaly(key, "baseline_deviation", detail, clientIP, requestID, 3.0)
		}
		if p.metrics != nil {
			p.metrics.RecordSessionAnomaly("baseline_deviation")
		}
		sess.RecordEvent(SessionEvent{
			Kind:     "anomaly",
			Type:     "baseline_deviation",
			Target:   hostname,
			Detail:   detail,
			Severity: "warn",
			Score:    3.0,
		})
		switch baselineResult.Action {
		case config.ActionWarn:
			// Observe and allow.
		default:
			// ActionBlock, legacy ActionAsk (retired interactive approval), and
			// any unrecognized action deterministically fail closed.
			return SessionResult{recorder: sess, Blocked: true, Detail: detail, Level: level, AutoRecoverAt: autoRecoverAt, RecoverHint: recoverHint}
		}
	}

	// Record adaptive signals (only when adaptive enforcement is enabled).
	// escalatedTo records the last escalation edge this request crossed, using
	// the transition returned under the state lock rather than a later reread.
	// The current request must actually cross an
	// adaptive escalation threshold. Downstream airlock triggering is
	// edge-bound on this transition so a session that merely sits at a trigger
	// level (plateau) does not repeatedly re-arm airlock on every request.
	// Plateau triggering produced a drain -> hard -> drain deadlock under
	// retrying clients: timer-based de-escalation would recover to hard,
	// the next allowed request would observe the still-elevated level,
	// slam SetTier(drain) again, and the loop never broke. See
	// TestAirlockEdgeTrigger_NoPlateauReentry.
	escalatedTo := ""
	var adaptiveCfg config.AdaptiveEnforcement
	var ep decide.EscalationParams
	if cfg.AdaptiveEnforcement.Enabled {
		adaptiveCfg = cfg.AdaptiveEnforcement
		ep = decide.EscalationParams{
			Threshold: adaptiveCfg.EscalationThreshold,
			Logger:    log,
			Metrics:   p.metrics,
			Session:   key,
			ClientIP:  clientIP,
			RequestID: requestID,
		}
		if result.IsAdaptiveNeutral() {
			// Score-neutral: no escalation signal, no clean decay.
			// Covers protective enforcement (rate limiting, data budget)
			// AND infrastructure errors (DNS resolver timeouts / unreachable
			// resolver). Neither proves anything about threat posture, and
			// treating resolver instability as a threat cascade can push
			// otherwise benign sessions into airlock lockdown.
		} else if opts.ObserveOnly {
			// A warning the current level will upgrade to a block is a refusal:
			// record the zero-point enforcement signal so it still resets the
			// clean-request streak. A delivered warning stays neutral.
			sig := session.SignalWarning
			if !result.IsEntropyOnly() && decide.UpgradeAction(config.ActionWarn, sess.EffectiveEscalationLevel(scope), &adaptiveCfg) == config.ActionBlock {
				sig = session.SignalZeroPointEnforcement
			}
			_ = recordScopedAdaptiveSignal(sess, scope, sig, ep)
		} else if result.IsConfigMismatch() {
			// Bounded signal: config-mismatch blocks (SSRF on an
			// allowlisted domain) are not real attacks, but repeated
			// probing should still accumulate a weak signal so the
			// session isn't completely invisible to adaptive scoring.
			// Retries of the same mismatch still must not pump the score.
			deniedEP := classifiedDenialParams(ep, result.Scanner, result.Reason, cfg.CanonicalPolicyHash())
			if to := recordScopedAdaptiveSignal(sess, scope, session.SignalNearMiss, deniedEP); to != "" {
				escalatedTo = to
				sess.SetScopedBlockAll(scope, decide.UpgradeAction("", sess.EffectiveEscalationLevel(scope), &adaptiveCfg) == config.ActionBlock)
			}
		} else if !result.Allowed && opts.WordingRefusal {
			_ = recordScopedAdaptiveSignal(sess, scope, session.WordingRefusalSignal(), ep)
		} else if !result.Allowed {
			// The request stays denied either way. Only the first classified
			// occurrence of this destination+finding contributes threat score;
			// retries of the same already-enforced denial must not pump it.
			deniedEP := classifiedDenialParams(ep, result.Scanner, result.Reason, cfg.CanonicalPolicyHash())
			if to := recordScopedAdaptiveSignal(sess, scope, adaptiveBlockSignal(result, &adaptiveCfg), deniedEP); to != "" {
				escalatedTo = to
				// Update block_all flag so RecordRequest stops refreshing lastActivity.
				sess.SetScopedBlockAll(scope, decide.UpgradeAction("", sess.EffectiveEscalationLevel(scope), &adaptiveCfg) == config.ActionBlock)
			}
		} else if result.Score > 0 {
			if to := recordScopedAdaptiveSignal(sess, scope, session.SignalWarning, ep); to != "" {
				escalatedTo = to
				sess.SetScopedBlockAll(scope, decide.UpgradeAction("", sess.EffectiveEscalationLevel(scope), &adaptiveCfg) == config.ActionBlock)
			}
		} else if !deferClean {
			// Skip RecordClean when the caller defers it to the end of the
			// request lifecycle (fetch), so that later scanning stages (header
			// DLP, CEE, response) can still raise a finding before decay fires.
			recordCleanForAdaptiveScope(sess, scope, &adaptiveCfg, false, adaptiveRecoveryContext{})
		}
	}

	if cfg.AdaptiveEnforcement.Enabled && (!result.IsAdaptiveNeutral() || result.IsEntropyOnly()) && !isAdaptiveExempt(hostname, cfg.AdaptiveEnforcement.ExemptDomains) {
		cooperativeBurst := (cfg.AdaptiveEnforcement.CooperativeToolDownweight && isCooperativeToolBurstUserAgent(userAgent)) ||
			opts.ActorAuth.TrustedForIdentity()
		for _, a := range anomalies {
			sig, ok := signalForSessionAnomaly(a.Type, cooperativeBurst)
			if !ok || a.Score <= 0 {
				continue
			}
			if cfg.SessionProfiling.AnomalyAction != config.ActionBlock || !cfg.EnforceEnabled() {
				sig = session.SignalWarning
			}
			if to := recordScopedAdaptiveSignal(sess, scope, sig, ep); to != "" {
				escalatedTo = to
				sess.SetScopedBlockAll(scope, decide.UpgradeAction("", sess.EffectiveEscalationLevel(scope), &adaptiveCfg) == config.ActionBlock)
			}
		}
	}

	level := sess.EffectiveEscalationLevel(scope)
	autoRecoverAt := sess.ScopedAdaptiveAutoRecoverAt(scope, adaptiveLevelDuration(&cfg.AdaptiveEnforcement))
	recoverHint := ""
	if level > 0 {
		recoverHint = adaptiveRecoverHint
	}

	// Airlock auto-triggers fire on adaptive escalation EDGES only, not on
	// every request that happens to observe a session at a trigger level.
	// See the long comment at the `escalatedTo` declaration above.
	if escalatedTo != "" {
		triggerScopedAirlockOnEscalation(sess, scope, escalatedTo, &cfg.Airlock, ep)
	}

	for _, a := range anomalies {
		log.LogSessionAnomaly(key, a.Type, a.Detail, clientIP, requestID, a.Score)
		p.metrics.RecordSessionAnomaly(a.Type)

		sess.RecordEvent(SessionEvent{
			Kind:     "anomaly",
			Type:     a.Type,
			Target:   hostname,
			Detail:   a.Detail,
			Severity: "warn",
			Score:    a.Score,
		})

		if cfg.SessionProfiling.AnomalyAction == config.ActionBlock && cfg.EnforceEnabled() {
			return SessionResult{recorder: sess, Blocked: true, Detail: fmt.Sprintf("session anomaly: %s", a.Detail), Level: level, AutoRecoverAt: autoRecoverAt, RecoverHint: recoverHint}
		}
	}

	// Preserve scanner findings for inspect/explain, distinguishing enforced
	// denials from observations that the caller forwards. An observed finding
	// is still refused when this level upgrades it (upgrade_warn, or block_all
	// for entropy-only findings, which callers never upgrade), using the same
	// level the caller receives as SessionResult.Level.
	if !result.Allowed {
		observed := opts.ObserveOnly
		if observed {
			callerAction := config.ActionWarn
			if result.IsEntropyOnly() {
				callerAction = ""
			}
			observed = decide.UpgradeAction(callerAction, level, &cfg.AdaptiveEnforcement) != config.ActionBlock
		}
		kind, severity := config.ActionBlock, config.SeverityCritical
		if observed {
			kind, severity = "anomaly", config.SeverityWarn
		}
		sess.RecordEvent(SessionEvent{
			Kind:     kind,
			Target:   hostname,
			Detail:   result.Reason,
			Severity: severity,
			Score:    result.Score,
		})
	}

	return SessionResult{recorder: sess, Level: level, AutoRecoverAt: autoRecoverAt, RecoverHint: recoverHint}
}

func baselineAgentKeyForSessionKey(key string) string {
	return identitykey.BaselineKeyForSessionKey(key)
}

func baselineConfiguredIdentityNames(cfg *config.Config) map[string]struct{} {
	names := make(map[string]struct{}, len(cfg.Agents)+1)
	for name := range cfg.Agents {
		names[name] = struct{}{}
	}
	if cfg.DefaultAgentIdentity != "" {
		names[cfg.DefaultAgentIdentity] = struct{}{}
	}
	return names
}

func classifiedDenialParams(ep decide.EscalationParams, scannerName, reason, policyHash string) decide.EscalationParams {
	ep.DenialScanner = scannerName
	ep.DenialReason = reason
	ep.PolicyHash = policyHash
	return ep
}

func shouldScoreClassifiedDenial(rec session.Recorder, scope string, ep decide.EscalationParams) bool {
	if ep.DenialScanner == "" && ep.DenialReason == "" {
		return true
	}
	return session.NoteClassifiedDenial(rec, scope, ep.DenialScanner, ep.DenialReason, ep.PolicyHash)
}

// recordScopedAdaptiveSignal returns the committed escalation label, or an
// empty string when no edge occurred. Observability may call external writers,
// so consumers must not reconstruct that edge from mutable session state.
func recordScopedAdaptiveSignal(sess *SessionState, scope string, sig session.SignalType, ep decide.EscalationParams) string {
	if sess == nil {
		return ""
	}
	scope = normalizeAdaptiveScope(scope)
	if session.ClassifiedDenialSignal(sig) && !shouldScoreClassifiedDenial(sess, scope, ep) {
		return ""
	}
	// RecordScopedSignal also owns the empty-scope global fallback and returns
	// its from/to pair under the same lock as the score change.
	escalated, from, to := sess.RecordScopedSignal(scope, sig, ep.Threshold)
	if !escalated {
		return ""
	}
	score := sess.ScopedThreatScore(scope)
	logKey, scopeNote := ep.Session, ""
	if scope != "" {
		logKey += " " + scope
		scopeNote = "scope=" + scope + " "
	}
	if ep.ConsoleWriter != nil {
		_, _ = fmt.Fprintf(ep.ConsoleWriter, "pipelock: session escalated %s -> %s (%sscore=%.1f)\n", from, to, scopeNote, score)
	}
	if ep.Logger != nil {
		ep.Logger.LogAdaptiveEscalation(logKey, from, to, ep.ClientIP, ep.RequestID, score)
	}
	if ep.Metrics != nil {
		ep.Metrics.RecordSessionEscalation(from, to)
		if from != session.EscalationLabel(0) {
			ep.Metrics.SetAdaptiveSessionLevel(from, -1)
		}
		ep.Metrics.SetAdaptiveSessionLevel(to, 1)
	}
	return to
}

func recordAdaptiveSignalForScope(rec session.Recorder, scope string, sig session.SignalType, adaptiveCfg *config.AdaptiveEnforcement, airlockCfg *config.Airlock, ep decide.EscalationParams) {
	if sess, ok := rec.(*SessionState); ok {
		if sess == nil {
			return
		}
		scope = normalizeAdaptiveScope(scope)
		escalatedTo := recordScopedAdaptiveSignal(sess, scope, sig, ep)
		if escalatedTo != "" && adaptiveCfg != nil {
			level := sess.EffectiveEscalationLevel(scope)
			sess.SetScopedBlockAll(scope, decide.UpgradeAction("", level, adaptiveCfg) == config.ActionBlock)
		}
		if escalatedTo != "" {
			triggerScopedAirlockOnEscalation(sess, scope, escalatedTo, airlockCfg, ep)
		}
		return
	}
	if session.ClassifiedDenialSignal(sig) && !shouldScoreClassifiedDenial(rec, normalizeAdaptiveScope(scope), ep) {
		return
	}
	decide.RecordSignal(rec, sig, ep)
}

// triggerScopedAirlockOnEscalation applies the configured airlock tier only
// when a scoped adaptive signal crosses an escalation edge. Signal writers
// share this helper so every transport preserves the same scoped identity,
// provenance, audit event, and recovery behavior.
func triggerScopedAirlockOnEscalation(sess *SessionState, scope, escalatedTo string, airlockCfg *config.Airlock, ep decide.EscalationParams) {
	if sess == nil || airlockCfg == nil || !airlockCfg.Enabled {
		return
	}

	scope = normalizeAdaptiveScope(scope)
	targetTier := ""
	trigger := ""
	switch escalatedTo {
	case "elevated":
		targetTier = airlockCfg.Triggers.OnElevated
		trigger = airlockTriggerOnElevated
	case "high":
		targetTier = airlockCfg.Triggers.OnHigh
		trigger = airlockTriggerOnHigh
	case "critical":
		targetTier = airlockCfg.Triggers.OnCritical
		trigger = airlockTriggerOnCritical
	}
	if targetTier == "" || targetTier == config.AirlockTierNone {
		return
	}

	if changed, from, to := sess.escalateAirlockForScope(scope, targetTier, trigger); changed {
		sess.RecordEvent(SessionEvent{
			Kind:     "airlock_enter",
			Target:   scope,
			Detail:   from + "->" + to,
			Severity: "warn",
			Score:    sess.ScopedThreatScore(scope),
		})
		if ep.Logger != nil {
			ep.Logger.LogAirlockEnterForScope(ep.Session, scope, to, "adaptive_"+escalatedTo, ep.ClientIP, ep.RequestID)
		}
		if ep.Metrics != nil {
			ep.Metrics.RecordAirlockTransition(from, to, "adaptive")
		}
	}
}

func adaptiveBlockSignal(result scanner.Result, adaptiveCfg *config.AdaptiveEnforcement) session.SignalType {
	if adaptiveCfg == nil || !adaptiveCfg.SeverityWeightedSignals {
		return session.SignalBlock
	}
	switch result.Scanner {
	case scanner.ScannerEntropy, scanner.ScannerSubdomainEntropy:
		return session.SignalBlockLowSeverity
	default:
		return session.SignalBlock
	}
}

type adaptiveRecoveryContext struct {
	assessment scanner.InjectionAssessment
	sessionKey string
	scope      string
	reason     string
	clientIP   string
	requestID  string
	logger     *audit.Logger
	metrics    *metrics.Metrics
}

// recordCleanForAdaptiveScope grants clean-traffic credit only for a response
// that was eligible (fully scanned, not exempt, not truncated) and assessed
// benign. A benign assessment of a truncated or exempt response describes only
// part of what the agent received, so it earns no score reduction either.
func recordCleanForAdaptiveScope(rec session.Recorder, scope string, adaptiveCfg *config.AdaptiveEnforcement, eligibleForCleanRecovery bool, ctx adaptiveRecoveryContext) {
	if rec == nil || adaptiveCfg == nil || !adaptiveCfg.Enabled || !eligibleForCleanRecovery || !ctx.assessment.InspectionCompleted() {
		return
	}
	scope = normalizeAdaptiveScope(scope)
	blockAllCheck := adaptiveBlockAllCheck(adaptiveCfg)
	if sess, ok := rec.(*SessionState); ok {
		changed, from, to := sess.RecordScopedCleanWithRecovery(scope, adaptiveCfg.DecayPerCleanRequest, adaptiveCfg.CleanRequestsToDeescalate, blockAllCheck)
		if changed {
			ctx.scope = firstNonEmptyString(ctx.scope, scope)
			emitAdaptiveRecovery(sess, from, to, ctx)
		}
		return
	}
	if r, ok := rec.(session.CleanRecoverer); ok {
		changed, from, to := r.RecordCleanWithRecovery(adaptiveCfg.DecayPerCleanRequest, adaptiveCfg.CleanRequestsToDeescalate, blockAllCheck)
		if changed {
			emitAdaptiveRecovery(nil, from, to, ctx)
		}
		return
	}
	rec.RecordClean(adaptiveCfg.DecayPerCleanRequest)
}

func emitAdaptiveRecovery(sess *SessionState, from, to int, ctx adaptiveRecoveryContext) {
	fromLabel := session.EscalationLabel(from)
	toLabel := session.EscalationLabel(to)
	reason := firstNonEmptyString(ctx.reason, adaptiveRecoveryTimer)
	if ctx.metrics != nil {
		ctx.metrics.RecordSessionAutoDeescalation(fromLabel, toLabel)
		if from > 0 {
			ctx.metrics.SetAdaptiveSessionLevel(fromLabel, -1)
		}
		if to > 0 {
			ctx.metrics.SetAdaptiveSessionLevel(toLabel, 1)
		}
	}
	if ctx.logger != nil {
		ctx.logger.LogAdaptiveRecovery(audit.LogAdaptiveRecoveryOptions{
			SessionKey: ctx.sessionKey,
			Scope:      ctx.scope,
			From:       fromLabel,
			To:         toLabel,
			Reason:     reason,
			ClientIP:   ctx.clientIP,
			RequestID:  ctx.requestID,
		})
	}
	if sess != nil {
		sess.RecordEvent(SessionEvent{
			Kind:     "adaptive_deescalate",
			Target:   ctx.scope,
			Type:     reason,
			Detail:   fromLabel + "->" + toLabel,
			Severity: "info",
		})
	}
}

// emitAdaptiveResidualExpiries reports captured score changes after unlocking.
// A residual expiry is not a level transition and does not update level gauges.
func emitAdaptiveResidualExpiries(sess *SessionState, expired []adaptiveResidualExpiry, ctx adaptiveRecoveryContext) {
	for _, expiry := range expired {
		ctx.sessionKey = firstNonEmptyString(ctx.sessionKey, sess.key)
		logger, m := ctx.logger, ctx.metrics
		if logger == nil {
			logger = sess.residualRecovery.logger
		}
		if m == nil {
			m = sess.residualRecovery.metrics
		}
		m.RecordAdaptiveResidualExpiration()
		if logger != nil {
			logger.LogAdaptiveRecovery(audit.LogAdaptiveRecoveryOptions{
				SessionKey: ctx.sessionKey, Scope: expiry.scope,
				From: session.EscalationLabel(0), To: session.EscalationLabel(0),
				Reason: adaptiveRecoveryResidualExpired, PreviousScore: expiry.previousScore,
				ClientIP: ctx.clientIP, RequestID: ctx.requestID,
			})
		}
		sess.RecordEvent(SessionEvent{
			Kind: "adaptive_deescalate", Type: adaptiveRecoveryResidualExpired,
			Target: expiry.scope, Score: expiry.previousScore,
			Detail: fmt.Sprintf("residual score %g->0", expiry.previousScore), Severity: "info",
		})
	}
}

// responseDenialReason is the adaptive denial fingerprint for a blocked
// response. It names each matched pattern once, sorted, so a page that repeats
// a pattern, or lists the same patterns in another order, keeps the same
// fingerprint and a retry of the same finding scores once. Logs and approval
// prompts keep the full ordered match list.
func responseDenialReason(patternNames []string) string {
	names := slices.Clone(patternNames)
	slices.Sort(names)
	return "response injection: " + strings.Join(slices.Compact(names), ", ")
}

func firstNonEmptyString(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func airlockTierForScope(sess *SessionState, scope string) string {
	if sess == nil {
		return config.AirlockTierNone
	}
	tier := sess.airlockTierForScope(scope)
	if tier == "" {
		return config.AirlockTierNone
	}
	return tier
}

// airlockSessionForIdentity returns the trust-graded adaptive SessionState the
// writer uses. Bound identities retain per-agent isolation; request-controlled
// identities fold to the source IP so rotating a name cannot escape airlock.
// Admission is lookup-only: a request cannot materialize session state merely
// by presenting high-cardinality names or destinations.
func (p *Proxy) airlockSessionForIdentity(cfg *config.Config, agent, clientIP string, auth envelope.ActorAuth) *SessionState {
	sm := p.sessionMgrPtr.Load()
	if sm == nil {
		return nil
	}
	return sm.SessionByKey(responseTaintSessionKey(cfg, agent, clientIP, auth))
}

// shieldBlockResult carries the actual refusal through each response transport.
// Capacity failures must not be presented as an oversized-body policy denial.
type shieldBlockResult struct {
	info   blockreason.Info
	status int
	reason string
}

func shieldCapacityBlock() *shieldBlockResult {
	return &shieldBlockResult{
		info:   blockInfoFor(blockreason.DataBudget, sessionCapacityLayer),
		status: http.StatusServiceUnavailable, reason: session.ErrCapacity.Error(),
	}
}

func shieldUninspectableBlock(reason string) *shieldBlockResult {
	return &shieldBlockResult{
		info:   blockInfoFor(blockreason.BrowserShieldUninspectable, shieldUninspectableLayer),
		status: http.StatusForbidden,
		reason: reason,
	}
}

// blockShieldPartialResponse refuses shieldable ranges before any rewrite can
// make their upstream Content-Range metadata misleading.
func (p *Proxy) blockShieldPartialResponse(resp *http.Response, body []byte, hostname string, cfg *config.Config, actx audit.LogContext) *shieldBlockResult {
	active := p.shieldEngine != nil && cfg.BrowserShield.Enabled && !isShieldExempt(hostname, cfg.BrowserShield.ExemptDomains)
	if !shieldPartialResponseNeedsBlock(resp.StatusCode, resp.Header, body, active) {
		return nil
	}
	p.logger.LogBlocked(actx, shieldUninspectableLayer, shieldPartialResponseBlockReason)
	return shieldUninspectableBlock(shieldPartialResponseBlockReason)
}

type shieldResponseContext struct {
	status                                         int
	requestContext                                 context.Context
	admittedScanLimit                              int
	scanOriginal                                   func([]byte, http.Header) *scanner.ResponseScanResult
	retainedScan                                   *scanner.ResponseScanResult
	hostname                                       string
	actx                                           audit.LogContext
	clientIP, requestID, transport, parentActionID string
	shard                                          receipt.EmitOpts
}

// applyShieldResponse runs Browser Shield rewriting on a response body when
// enabled and the hostname is not exempt. Otherwise it changes nothing and only
// checks a declared SVG. The bool reports a validated SVG. A nonnil block result prevents
// delivery and supplies the transport's status, reason, and receipt
// classification.
func (p *Proxy) applyShieldResponse(body []byte, contentType string, respHeaders http.Header, cfg *config.Config, response shieldResponseContext) ([]byte, *receipt.ShieldSummary, bool, *shieldBlockResult) {
	hostname, actx := response.hostname, response.actx
	clientIP, requestID, transport := response.clientIP, response.requestID, response.transport

	active := p.shieldEngine != nil && cfg.BrowserShield.Enabled
	if active && isShieldExempt(hostname, cfg.BrowserShield.ExemptDomains) {
		// Exempt domains: skip shield rewriting entirely.
		p.metrics.RecordShieldSkipped("exempt_domain")
		active = false
	}
	if !active {
		limit := shieldMaxBytesForResponse(cfg, hostname, transport)
		if response.admittedScanLimit > 0 {
			limit = shieldMaxBytesForAdmittedResponse(cfg, hostname, transport, response.admittedScanLimit)
		}
		validated, refusal := checkedSVG(cfg, response.status, respHeaders, contentType, body, limit)
		if refusal != "" {
			p.logger.LogBlocked(actx, "media_policy", refusal)
			return nil, nil, false, svgValidationBlock(refusal)
		}
		return body, nil, validated, nil
	}
	// The hidden-trap pass matches instruction words, so it follows the one
	// prompt-injection wording switch; structural passes do not.
	engine := shieldEngineForWording(p.shieldEngine, cfg)

	// Content-type gate: skip shield entirely for non-shieldable media
	// (image/*, audio/*, video/*, application/pdf, arbitrary octet-stream
	// that does not sniff as HTML/JS/SVG, etc.). This MUST run before the
	// max_shield_bytes ceiling so a large binary payload from a legitimate
	// media API is not blocked as "oversize" when the shield would return
	// PipelineNone anyway. runShieldPipeline performs the same detection
	// on the rewrite path; we short-circuit here for binary bodies so the
	// oversize ceiling only applies to content the shield would actually
	// rewrite (HTML, JS, SVG).
	pipeline := detectShieldPipelineForResponse(contentType, body, respHeaders)
	if shieldLeavesBodyUnchanged(pipeline) {
		p.metrics.RecordShieldSkipped("non_shieldable_content")
		return body, nil, false, nil
	}
	var originalHeaders http.Header
	if response.scanOriginal != nil {
		originalHeaders = respHeaders.Clone()
	}
	// Max shield bytes: enforce oversize action. A size-exempt response already
	// admitted to the bounded whole-buffer path can reuse that path's larger
	// ceiling. Over-cap bodies retain the inflight reservation until this work
	// finishes; under-cap bodies remain bounded by the normal scan ceiling.
	var shieldMaxBytes int
	if response.admittedScanLimit > 0 {
		shieldMaxBytes = shieldMaxBytesForAdmittedResponse(cfg, hostname, transport, response.admittedScanLimit)
	} else {
		shieldMaxBytes = shieldMaxBytesForResponse(cfg, hostname, transport)
	}
	if pipeline == shield.PipelineSVG && shieldMaxBytes > 0 && len(body) > shieldMaxBytes {
		p.logger.LogBlocked(actx, "media_policy", svgIncompleteValidationReason)
		return nil, nil, false, svgValidationBlock(svgIncompleteValidationReason)
	}
	if shieldMaxBytes > 0 && len(body) > shieldMaxBytes {
		p.metrics.RecordShieldSkipped("oversize")
		switch cfg.BrowserShield.OversizeAction {
		case config.ShieldOversizeScanHead:
			if isShieldUTF16Response(body, contentType) {
				p.logger.LogBlocked(actx, shieldUninspectableLayer, shieldUTF16ScanHeadBlockReason)
				return nil, nil, false, shieldUninspectableBlock(shieldUTF16ScanHeadBlockReason)
			}
			p.metrics.RecordShieldOversizeScanHead(transport)
			// Rewrite only the head; append the unshielded tail so the full
			// response body is returned intact.
			head, summary, trapObserved := p.runShieldPipelineResult(engine, body[:shieldMaxBytes], contentType, respHeaders, &cfg.BrowserShield, p.metrics, actx, clientIP, requestID, transport)
			reportShieldTrapObserved(response.requestContext, p.scannerPtr.Load(), trapObserved)
			if summary == nil {
				summary = partialShieldSummary(nil, body[:shieldMaxBytes], contentType, len(body), shieldMaxBytes)
			}
			if summary != nil {
				if response.scanOriginal != nil && !bytes.Equal(body[:shieldMaxBytes], head) {
					response.retainedScan = response.scanOriginal(body, originalHeaders)
				}
				summary.BodyBytes = len(body)
				summary.ScannedBytes = shieldMaxBytes
				summary.Partial = true
				if blocked := p.confirmShieldIntervention(summary, cfg, response); blocked != nil {
					return nil, summary, false, blocked
				}
			}
			return append(head, body[shieldMaxBytes:]...), summary, false, nil
		case config.ShieldOversizeWarn:
			reason := shieldOversizeBlockReason(hostname, len(body), shieldMaxBytes)
			if err := p.confirmResponseDecision(cfg, withReceiptShard(receipt.EmitOpts{ActionID: receipt.NewActionID(), ParentActionID: response.parentActionID, Verdict: config.ActionAllow, Layer: "shield_oversize", Pattern: reason, Shield: partialShieldSummary(nil, body, contentType, len(body), 0), Transport: transport, Method: actx.Method(), Target: shieldReceiptTarget(firstNonEmptyString(actx.URL(), actx.Target(), hostname)), RequestID: requestID, Agent: actx.Agent()}, response.shard), response.requestContext); err != nil {
				return nil, nil, false, p.shieldReceiptBlock(actx, err, transport)
			}
			p.logger.LogAnomaly(actx, "shield_oversize", fmt.Sprintf("response body %d bytes exceeds shield ceiling %d", len(body), shieldMaxBytes), 0)
			return body, nil, false, nil
		default: // block: fail-closed, return 403
			p.logger.LogBlocked(actx, "shield_oversize", shieldOversizeBlockReason(hostname, len(body), shieldMaxBytes))
			return nil, nil, false, &shieldBlockResult{
				info:   blockInfoFor(blockreason.BrowserShieldOversize, "shield_oversize"),
				status: http.StatusForbidden, reason: shieldOversizeBlockReason(hostname, len(body), shieldMaxBytes),
			}
		}
	}

	shieldStart := time.Now()
	result := runShieldPipelineWithEncoding(engine, body, contentType, respHeaders, &cfg.BrowserShield, p.metrics, transport)
	p.metrics.RecordShieldLatency(transport, time.Since(shieldStart))
	reportShieldTrapObserved(response.requestContext, p.scannerPtr.Load(), result.trapObserved)
	if result.uninspectableReason != "" {
		p.logger.LogBlocked(actx, shieldUninspectableLayer, result.uninspectableReason)
		return nil, nil, false, shieldUninspectableBlock(result.uninspectableReason)
	}
	if result.svgRefusal != "" {
		// Name the construct that failed. The validator's reasons are compiled
		// strings describing SVG structure, never response content, so they
		// are safe to surface and make a false positive diagnosable.
		p.logger.LogBlocked(actx, "media_policy", result.svgRefusal)
		return nil, nil, false, svgValidationBlock(result.svgRefusal)
	}
	p.logShieldRewriteSummary(result.summary, actx, clientIP, requestID, transport)
	rewritten, summary := result.body, result.summary
	if response.scanOriginal != nil && !bytes.Equal(body, rewritten) {
		response.retainedScan = response.scanOriginal(body, originalHeaders)
	}
	if summary != nil {
		summary.BodyBytes = len(body)
		summary.ScannedBytes = len(body)
		if blocked := p.confirmShieldIntervention(summary, cfg, response); blocked != nil {
			return nil, summary, false, blocked
		}
	}
	return rewritten, summary, result.svgValidated, nil
}

// runShieldPipelineResult applies Browser Shield and returns an optional
// summary for receipts and adaptive scoring when the response changed.
func (p *Proxy) runShieldPipelineResult(engine *shield.Engine, body []byte, contentType string, respHeaders http.Header, cfg *config.BrowserShield, m *metrics.Metrics, actx audit.LogContext, clientIP, requestID, transport string) ([]byte, *receipt.ShieldSummary, int) {
	shieldStart := time.Now()
	result := runShieldPipelineWithEncoding(engine, body, contentType, respHeaders, cfg, m, transport)
	p.logShieldRewriteSummary(result.summary, actx, clientIP, requestID, transport)
	m.RecordShieldLatency(transport, time.Since(shieldStart))
	return result.body, result.summary, result.trapObserved
}

func (p *Proxy) logShieldRewriteSummary(summary *receipt.ShieldSummary, actx audit.LogContext, clientIP, requestID, transport string) {
	if summary == nil {
		return
	}
	if summary.ExtensionProbes > 0 {
		p.logger.WithCorrelation(actx.Correlation()).LogShieldRewrite("extension", summary.ExtensionProbes, transport, actx.URL(), clientIP, requestID)
	}
	if summary.TrackingBeacons > 0 {
		p.logger.WithCorrelation(actx.Correlation()).LogShieldRewrite("tracking", summary.TrackingBeacons, transport, actx.URL(), clientIP, requestID)
	}
	if summary.AgentTraps > 0 {
		p.logger.WithCorrelation(actx.Correlation()).LogShieldRewrite("trap", summary.AgentTraps, transport, actx.URL(), clientIP, requestID)
	}
}

func runShieldPipelineSharedResult(engine *shield.Engine, body []byte, contentType string, respHeaders http.Header, cfg *config.BrowserShield, m *metrics.Metrics, transport string) ([]byte, *receipt.ShieldSummary, int) {
	result := runShieldPipelineWithEncoding(engine, body, contentType, respHeaders, cfg, m, transport)
	return result.body, result.summary, result.trapObserved
}

func shieldSummaryFromResult(result shield.Result) *receipt.ShieldSummary {
	if !result.Rewritten {
		return nil
	}
	total := result.ExtensionHits +
		result.TrackingHits +
		result.TrapHits +
		result.SVGForeignObjectHits +
		result.SVGScriptHits +
		result.SVGEventHandlerHits +
		result.SVGXlinkExternalHits +
		result.SVGHiddenTextHits +
		result.SVGAnimationInjectionHits
	if result.ShimInjected {
		total++
	}
	return &receipt.ShieldSummary{
		Pipeline:      shieldPipelineLabel(result.PipelineUsed),
		TotalRewrites: total,
		// Hidden-trap rewrites match instruction words and add no score.
		WordingRewrites:         result.TrapHits,
		ExtensionProbes:         result.ExtensionHits,
		TrackingBeacons:         result.TrackingHits,
		AgentTraps:              result.TrapHits + result.SVGScriptHits,
		FingerprintShimInjected: result.ShimInjected,
		SVGForeignObjects:       result.SVGForeignObjectHits,
		SVGEventHandlers:        result.SVGEventHandlerHits,
		SVGExternalReferences:   result.SVGXlinkExternalHits,
		SVGHiddenText:           result.SVGHiddenTextHits,
		SVGAnimationInjections:  result.SVGAnimationInjectionHits,
	}
}

// shieldRewriteHeaderValue renders the bounded, client-visible summary for a
// rewritten Browser Shield response. Extension counts stripped extension URLs
// plus the opt-in fingerprint shim when injected; trap includes SVG active-content removals, which are the
// shield's SVG-specific trap class.
func shieldRewriteHeaderValue(summary *receipt.ShieldSummary) string {
	if summary == nil {
		return ""
	}
	extension := summary.ExtensionProbes
	if summary.FingerprintShimInjected {
		extension++
	}
	trap := summary.AgentTraps + summary.SVGForeignObjects + summary.SVGEventHandlers + summary.SVGExternalReferences + summary.SVGHiddenText + summary.SVGAnimationInjections
	parts := make([]string, 0, 3)
	if extension > 0 {
		parts = append(parts, "extension="+strconv.Itoa(extension))
	}
	if summary.TrackingBeacons > 0 {
		parts = append(parts, "tracking="+strconv.Itoa(summary.TrackingBeacons))
	}
	if trap > 0 {
		parts = append(parts, "trap="+strconv.Itoa(trap))
	}
	return strings.Join(parts, ",")
}

// setShieldRewriteHeader makes the marker authoritative: a transport boundary
// first removes any upstream value, then restores only a locally computed
// Browser Shield summary. It is deliberately nil-safe because an upstream
// response may have no header map.
// stripUpstreamShieldRewriteMarker removes every upstream-supplied copy of the
// marker from a response before any local value is applied: the header, the
// trailer map, and the marker's name in the announced Trailer list. The reverse
// proxy relays upstream trailers after the body, so a forged marker there would
// otherwise survive the header strip.
func stripUpstreamShieldRewriteMarker(resp *http.Response) {
	stripUpstreamResponseNames(resp, func(name string) bool {
		return strings.EqualFold(name, shieldRewriteHeader)
	})
}

// pipelockHeaderPrefix is the namespace Pipelock reserves for its own response
// headers: the block-reason set, the recorded-receipt handle, hints and the
// shield marker. An upstream has no business writing into it.
const pipelockHeaderPrefix = "x-pipelock-"

func isPipelockNamespaceName(name string) bool {
	return len(name) >= len(pipelockHeaderPrefix) &&
		strings.EqualFold(name[:len(pipelockHeaderPrefix)], pipelockHeaderPrefix)
}

// stripUpstreamPipelockNamespace removes every upstream-supplied X-Pipelock-*
// name from a response: headers, trailer keys, and the names in the announced
// Trailer list, including trailers that only appear once the body is read.
// Only Pipelock's own values, applied after this runs, may carry the namespace.
func stripUpstreamPipelockNamespace(resp *http.Response) {
	stripUpstreamResponseNames(resp, isPipelockNamespaceName)
}

func stripUpstreamResponseNames(resp *http.Response, match func(name string) bool) {
	if resp == nil {
		return
	}
	if resp.Header != nil {
		for name := range resp.Header {
			if match(name) {
				delete(resp.Header, name)
			}
		}
		if announced := resp.Header.Values("Trailer"); len(announced) > 0 {
			kept := make([]string, 0, len(announced))
			for _, value := range announced {
				var names []string
				for _, name := range strings.Split(value, ",") {
					name = strings.TrimSpace(name)
					if name == "" || match(name) {
						continue
					}
					names = append(names, name)
				}
				if len(names) > 0 {
					kept = append(kept, strings.Join(names, ", "))
				}
			}
			resp.Header.Del("Trailer")
			for _, value := range kept {
				resp.Header.Add("Trailer", value)
			}
		}
	}
	deleteMatchingTrailers(resp, match)
	// The transport fills resp.Trailer only once the body reaches EOF, and the
	// reverse proxy copies trailers after the body, so the delete above runs
	// too early for a real trailer. Wrap the body to delete again at EOF.
	if resp.Body != nil {
		resp.Body = &trailerStrippingBody{ReadCloser: resp.Body, resp: resp, match: match}
	}
}

func deleteMatchingTrailers(resp *http.Response, match func(name string) bool) {
	for name := range resp.Trailer {
		if match(name) {
			delete(resp.Trailer, name)
		}
	}
}

// trailerStrippingBody removes matching names from the response trailer map
// the moment the body is exhausted, before any relay reads the trailers.
type trailerStrippingBody struct {
	io.ReadCloser
	resp  *http.Response
	match func(name string) bool
}

func (b *trailerStrippingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && b.resp.Trailer != nil {
		deleteMatchingTrailers(b.resp, b.match)
	}
	return n, err
}

func setShieldRewriteHeader(headers http.Header, summary *receipt.ShieldSummary) {
	if headers == nil {
		return
	}
	headers.Del(shieldRewriteHeader)
	if value := shieldRewriteHeaderValue(summary); value != "" {
		headers.Set(shieldRewriteHeader, value)
	}
}

// shieldLeavesBodyUnchanged reports whether the shield would return this body
// byte for byte, so no size ceiling needs to apply to it.
//
// PipelineNone is content the shield does not handle at all. PipelineJS is
// JavaScript, which the shield identifies for reporting and never edits: the
// response scanner owns that content. Enforcing the oversize ceiling on either
// one buys no protection and costs availability, and on JavaScript the cost is
// severe, because a browser application's bundle is routinely larger than
// max_shield_bytes and oversize_action: block would return 403 for it. Response
// scanning still runs on both; only the shield's own ceiling is skipped.
func shieldLeavesBodyUnchanged(pipeline shield.PipelineType) bool {
	return pipeline == shield.PipelineNone || pipeline == shield.PipelineJS
}

func shieldPipelineLabel(pipeline shield.PipelineType) string {
	switch pipeline {
	case shield.PipelineHTML, shield.PipelineXHTML:
		return "html"
	case shield.PipelineJS:
		return "javascript"
	case shield.PipelineSVG:
		return "svg"
	default:
		return "none"
	}
}

// recordShieldIntervention refuses delivery when enabled adaptive recording
// cannot obtain a session. A disabled or absent store does not require one.
func (p *Proxy) recordShieldIntervention(summary *receipt.ShieldSummary, cfg *config.Config, hostname string, actx audit.LogContext, clientIP, requestID, transport, parentActionID string) bool {
	return p.confirmShieldIntervention(summary, cfg, shieldResponseContext{hostname: hostname, actx: actx, clientIP: clientIP, requestID: requestID, transport: transport, parentActionID: parentActionID}) == nil
}

func (p *Proxy) shieldReceiptBlock(actx audit.LogContext, err error, transport string) *shieldBlockResult {
	p.logResponseReceiptBlock(p.logger, actx, err, transport)
	return &shieldBlockResult{info: blockInfoFor(blockreason.ResponseReceiptFailed, receiptEmissionFailedLayer), status: http.StatusForbidden, reason: receiptEmissionBlockReason}
}

func (p *Proxy) confirmShieldIntervention(summary *receipt.ShieldSummary, cfg *config.Config, response shieldResponseContext) *shieldBlockResult {
	hostname, actx := response.hostname, response.actx
	clientIP, requestID, transport, parentActionID := response.clientIP, response.requestID, response.transport, response.parentActionID

	if summary == nil {
		return nil
	}
	signals := 0
	if cfg != nil && cfg.AdaptiveEnforcement.Enabled && !isAdaptiveExempt(hostname, cfg.AdaptiveEnforcement.ExemptDomains) {
		signals = summary.TotalRewrites - summary.WordingRewrites
		if signals > browserShieldAdaptiveSignalCap {
			signals = browserShieldAdaptiveSignalCap
		}
		if signals < 0 {
			signals = 0
		}
	}
	var sess *SessionState
	sessionKey := sessionKeyFor(cfg, actx.Agent(), clientIP, envelope.NormalizeActorAuth(actx.AgentAuth()))
	if signals > 0 {
		if sm := p.sessionMgrPtr.Load(); sm != nil {
			sess = sm.GetOrCreate(sessionKey)
			if sess == nil {
				summary.AdaptiveSignalsRecorded = 0
				summary.AdaptiveSignalMaxPerBody = browserShieldAdaptiveSignalCap
				p.logger.LogBlocked(actx, sessionCapacityLayer, session.ErrCapacity.Error())
				return shieldCapacityBlock()
			}
		}
		if sess == nil {
			signals = 0
		}
	}
	summary.AdaptiveSignalsRecorded = signals
	summary.AdaptiveSignalMaxPerBody = browserShieldAdaptiveSignalCap

	target := actx.URL()
	if target == "" {
		target = actx.Target()
	}
	if target == "" {
		target = hostname
	}
	target = shieldReceiptTarget(target)
	err := p.confirmResponseDecision(cfg, withReceiptShard(receipt.EmitOpts{
		ActionID:       receipt.NewActionID(),
		ParentActionID: parentActionID,
		Verdict:        config.ActionAllow,
		Layer:          browserShieldLayer,
		Pattern:        shieldReceiptPattern(response.retainedScan),
		Severity:       browserShieldSeverity,
		Shield:         summary,
		Transport:      transport,
		Method:         actx.Method(),
		Target:         target,
		RequestID:      requestID,
		Agent:          actx.Agent(),
	}, response.shard), response.requestContext)
	if err != nil {
		return p.shieldReceiptBlock(actx, err, transport)
	}

	if signals == 0 {
		return nil
	}
	for i := 0; i < signals; i++ {
		recordAdaptiveSignalForScope(sess, adaptiveScopeForHost(hostname), session.SignalShieldRewrite, &cfg.AdaptiveEnforcement, &cfg.Airlock, decide.EscalationParams{
			Threshold: cfg.AdaptiveEnforcement.EscalationThreshold,
			Logger:    p.logger,
			Metrics:   p.metrics,
			Session:   sessionKey,
			ClientIP:  clientIP,
			RequestID: requestID,
		})
	}
	return nil
}

func shieldReceiptTarget(target string) string {
	if target == "" {
		return target
	}
	if !strings.ContainsAny(target, "/?#") {
		host, port, err := net.SplitHostPort(target)
		if err == nil && host != "" {
			if strings.Contains(host, "@") {
				return shieldReceiptRedacted
			}
			return net.JoinHostPort(host, port)
		}
	}
	u, err := url.Parse(target)
	if err == nil && u.Host != "" {
		return shieldReceiptURL(u)
	}
	if err == nil && u.Scheme == "" {
		if strings.Contains(u.Path, "@") {
			return shieldReceiptRedacted
		}
		path := shieldReceiptPath(u.Path)
		if path == "" {
			return shieldReceiptRedacted
		}
		return path
	}

	return shieldReceiptRedacted
}

func shieldReceiptURL(u *url.URL) string {
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	u.Path = shieldReceiptPath(u.Path)
	u.RawPath = ""
	return u.String()
}

func shieldReceiptPath(path string) string {
	if path == "" || path == "/" {
		return path
	}
	segments := strings.Split(path, "/")
	for i, segment := range segments {
		segments[i] = shieldReceiptPathSegment(segment)
	}
	return strings.Join(segments, "/")
}

func shieldReceiptPathSegment(segment string) string {
	if segment == "" {
		return segment
	}

	base, params, hasParams := strings.Cut(segment, ";")
	if shieldReceiptLooksLikeToken(base) {
		base = "__redacted_token__"
	}
	if !hasParams {
		return base
	}

	parts := strings.Split(params, ";")
	for i, part := range parts {
		key, value, hasValue := strings.Cut(part, "=")
		keyLower := strings.ToLower(key)
		if shieldReceiptPathParamKeySensitive(keyLower) {
			if hasValue {
				parts[i] = key + "=__redacted__"
			} else {
				parts[i] = key
			}
			continue
		}
		if hasValue && shieldReceiptLooksLikeToken(value) {
			parts[i] = key + "=__redacted_token__"
		}
	}
	return base + ";" + strings.Join(parts, ";")
}

func shieldReceiptPathParamKeySensitive(key string) bool {
	switch key {
	case "access_token", "id_token", "refresh_token", "token", "jwt",
		"session", "sessionid", "jsessionid", "sid",
		"api_key", "apikey", "authorization", "auth":
		return true
	default:
		return false
	}
}

func shieldReceiptLooksLikeToken(value string) bool {
	if len(value) < 12 {
		return false
	}
	if strings.HasPrefix(value, "eyJ") {
		return true
	}
	if shieldReceiptTokenPathSegmentRe.MatchString(value) {
		return true
	}
	return shieldReceiptOpaquePathTokenRe.MatchString(value)
}

// ShieldEngine returns the proxy's browser shield engine for sharing with
// other handlers (e.g., reverse proxy). Returns nil when shield is not initialized.
// FrozenTools returns the frozen tool registry for MCP airlock enforcement.
func (p *Proxy) FrozenTools() *FrozenToolRegistry {
	return p.frozenTools
}

func (p *Proxy) ShieldEngine() *shield.Engine {
	return p.shieldEngine
}

// SafeDialer exposes the SSRF-safe DialContext function used by the fetch
// and forward proxies (resolves DNS, validates every resolved IP against
// internal CIDR blocks before dialing). Returned function has the standard
// http.Transport.DialContext signature so callers can plug it into a
// *http.Transport.DialContext field.
//
// Used by the reverse proxy's submit profile to swap its cloned default
// dialer for the same hardened dial path the agent-facing transports use.
// Generic reverse-proxy mode (Profile == "") continues to dial via the
// default transport because the operator is presumed to have already
// chosen the upstream - the trust model differs.
func (p *Proxy) SafeDialer() func(ctx context.Context, network, addr string) (net.Conn, error) {
	return p.ssrfSafeDialContext
}

// MetadataSafeDialer exposes a narrower dial-time guard for operator-selected
// upstreams that may legitimately live on loopback or private networks but must
// still never reach cloud instance-metadata endpoints. Generic reverse-proxy
// mode (Profile == "") uses this so an operator-chosen private/loopback
// upstream stays reachable while the un-exemptable metadata floor still applies
// at connection time, closing the DNS-rebinding gap the cloned default dialer
// left open.
func (p *Proxy) MetadataSafeDialer() func(ctx context.Context, network, addr string) (net.Conn, error) {
	inner := mcp.NewMetadataSafeDialContext(func() *scanner.Scanner {
		return p.scannerPtr.Load()
	})
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		// Bind the rebind snapshot to this dial's port so a snapshot taken
		// for a different port cannot label this block as a rebind.
		if _, port, splitErr := net.SplitHostPort(addr); splitErr == nil {
			ctx = withSSRFDialPort(ctx, port)
		}
		conn, err := inner(ctx, network, addr)
		if err != nil {
			// Translate the MCP dialer's typed metadata refusal into the proxy's
			// own ssrfDialBlockError so the reverse errorHandler surfaces
			// ssrf_metadata in the block-reason header and receipt, identical to
			// the submit-profile dial path, instead of a generic 502.
			var mdErr *mcp.MetadataDialBlockError
			if errors.As(err, &mdErr) {
				if len(mdErr.IP) == 0 {
					// Refused by name, before any lookup.
					return nil, &ssrfDialBlockError{
						reason: blockreason.SSRFMetadata,
						detail: fmt.Sprintf("SSRF blocked: %s is a cloud metadata endpoint", mdErr.Host),
					}
				}
				return nil, newSSRFDialBlockError(ctx, mdErr.Host, mdErr.IP, ssrfDialBlockDetail(mdErr.Host, mdErr.IP))
			}
		}
		return conn, err
	}
}

// isShieldExempt checks whether a hostname is in the browser shield exempt list.
// Uses scanner.MatchDomain so wildcard patterns ("*.example.com") work the same
// way they do for the SSRF trusted-domain list, the response-scan exempt list,
// the body-scan exempt list, and the adaptive-enforcement exempt list. Before
// this, an operator who configured "*.cloudflare.com" silently got zero
// matches because shield used exact-match while everything else used
// MatchDomain - a parity gap, not a hardening gain.
func isShieldExempt(hostname string, exempts []string) bool {
	for _, pattern := range exempts {
		if scanner.MatchDomain(hostname, pattern) {
			return true
		}
	}
	return false
}

// ssrfSafeDialContext resolves DNS and validates all IPs against internal
// CIDRs before connecting. Prevents DNS rebinding SSRF where an attacker
// returns a safe IP during scanning but a private IP at connection time.
// Used by both the HTTP client transport and CONNECT tunnel dialing.
// Trusted domains (from config.trusted_domains) bypass the internal-IP check.
// blockIfNonOverridableSSRFTarget returns a dial-block error when ip falls in a
// class that can never be exempted (cloud metadata, link-local, multicast,
// unspecified), regardless of trusted_domains or ssrf.ip_allowlist. Shared by
// the IP-literal and DNS-resolved dial branches so the security-critical floor
// check cannot diverge between them.
func blockIfNonOverridableSSRFTarget(ctx context.Context, host string, ip net.IP) error {
	if scanner.IsNonOverridableSSRFTarget(ip) {
		return newSSRFDialBlockError(ctx, host, ip, ssrfDialBlockDetail(host, ip))
	}
	return nil
}

// metricsHostnameLookupTimeout bounds the one lookup used to resolve a
// hostname MetricsListen value. The result is cached for that listen
// string so the hot dial path never blocks on DNS.
const metricsHostnameLookupTimeout = time.Second

var errMetricsHostnameNoIPs = errors.New("hostname resolved to no IP addresses")

// errMetricsTargetUnpublished marks a dial reaching the guard before the
// resolved metrics target was published, or after the published one stopped
// matching the configured listener. The dial path does not resolve, so this
// state is reported as unverifiable rather than treated as permission.
var errMetricsTargetUnpublished = errors.New("metrics listener target not published for the configured listen address")

// metricsDialTarget is the resolved metrics listener compared against each
// dial. It is published at config load, at reload, and when the listener
// reports the address it actually bound; it is never built on the dial path.
// There is no TTL: the metrics socket is bound once for a given listen string,
// and re-resolving on a timer would stop blocking the bound address if DNS
// later moved.
//
// bound records that this snapshot came from a real listener bind rather than
// from parsing the configured string. That distinction is load-bearing when the
// configured port is 0, because the configured form carries no port at all and
// rebuilding from it would discard the only value that can match a dial.
type metricsDialTarget struct {
	listen      string
	port        uint16
	unspecified bool
	ips         []net.IP
	resolveErr  error
	bound       bool
}

func configuredMetricsBlockDetail(host, port string) string {
	return fmt.Sprintf("SSRF blocked: %s:%s is the configured metrics listener", host, port)
}

func unverifiedMetricsBlockDetail(host, port, kind string, err error) string {
	return fmt.Sprintf("SSRF blocked: cannot verify whether %s:%s reaches the %s metrics listener: %v", host, port, kind, err)
}

func (p *Proxy) metricsHostLookup() func(context.Context, string) ([]string, error) {
	if p != nil && p.lookupMetricsHost != nil {
		return p.lookupMetricsHost
	}
	return net.DefaultResolver.LookupHost
}

func (p *Proxy) refreshMetricsDialTarget(listen string) {
	if p == nil {
		return
	}
	if listen == "" {
		p.metricsTargetPtr.Store(nil)
		return
	}
	// A reload that leaves metrics_listen unchanged must not replace a target
	// that came from a real bind. With a configured port of 0 the rebuilt
	// target carries port 0, the dial guard treats port 0 as nothing to match,
	// and an unrelated reload would silently reopen the metrics listener to
	// every mediated transport. The listener is only rebound when the address
	// changes, and that path publishes its own target.
	if cached := p.metricsTargetPtr.Load(); cached != nil && cached.bound && cached.listen == listen {
		return
	}
	p.metricsTargetPtr.Store(p.buildMetricsDialTarget(listen))
}

// UpdateMetricsDialTargetFromBoundAddr replaces a hostname-derived metrics
// target with the numeric address the metrics listener actually bound. The
// listener resolves a hostname independently from config load, so retaining
// the earlier lookup could leave the dial guard comparing against a stale IP.
func (p *Proxy) UpdateMetricsDialTargetFromBoundAddr(addr string) {
	if p == nil {
		return
	}
	cfg := p.CurrentConfig()
	if cfg == nil || cfg.MetricsListen == "" {
		p.metricsTargetPtr.Store(nil)
		return
	}
	target := p.buildMetricsDialTarget(addr)
	if target == nil {
		_, configuredPort, configuredErr := net.SplitHostPort(cfg.MetricsListen)
		port, portErr := strconv.Atoi(configuredPort)
		if configuredErr == nil && portErr == nil && port > 0 && port <= 65535 {
			p.metricsTargetPtr.Store(&metricsDialTarget{
				listen:     cfg.MetricsListen,
				port:       uint16(port),
				resolveErr: fmt.Errorf("parse bound metrics listener %q", addr),
				bound:      true,
			})
			return
		}
		p.metricsTargetPtr.Store(nil)
		return
	}
	target.listen = cfg.MetricsListen
	target.bound = true
	p.metricsTargetPtr.Store(target)
}

// cachedMetricsDialTarget returns the published snapshot for listen. It never
// builds one, because building resolves a hostname and this runs on the dial
// path for every mediated request: doing that work here would block the request
// for up to the lookup timeout, and concurrent misses would each repeat it,
// which is a denial-of-service shape rather than a guard. A snapshot that is
// missing or belongs to a different listen string means the published state is
// stale, so the target reports itself unverifiable and the guard blocks, which
// matches how an unresolvable hostname is already handled.
func (p *Proxy) cachedMetricsDialTarget(listen string) *metricsDialTarget {
	if cached := p.metricsTargetPtr.Load(); cached != nil && cached.listen == listen {
		return cached
	}
	_, configuredPort, splitErr := net.SplitHostPort(listen)
	if splitErr != nil {
		return nil
	}
	port, portErr := strconv.Atoi(configuredPort)
	if portErr != nil || port < 1 || port > 65535 {
		return nil
	}
	return &metricsDialTarget{
		listen:     listen,
		port:       uint16(port),
		resolveErr: errMetricsTargetUnpublished,
	}
}

func (p *Proxy) buildMetricsDialTarget(listen string) *metricsDialTarget {
	metricsHost, metricsPort, err := net.SplitHostPort(listen)
	if err != nil {
		return nil
	}
	wantPort, wantErr := strconv.Atoi(metricsPort)
	target := &metricsDialTarget{listen: listen}
	if wantErr != nil || wantPort < 1 || wantPort > 65535 {
		return target
	}
	target.port = uint16(wantPort)
	metricsIP := net.ParseIP(metricsHost)
	if strings.TrimSpace(metricsHost) == "" || (metricsIP != nil && metricsIP.IsUnspecified()) {
		target.unspecified = true
		return target
	}
	if metricsIP != nil {
		if v4 := metricsIP.To4(); v4 != nil {
			metricsIP = v4
		}
		target.ips = []net.IP{metricsIP}
		return target
	}
	lookupCtx, cancel := context.WithTimeout(context.Background(), metricsHostnameLookupTimeout)
	defer cancel()
	addrs, lookupErr := p.metricsHostLookup()(lookupCtx, metricsHost)
	if lookupErr != nil {
		target.resolveErr = lookupErr
		return target
	}
	for _, addr := range addrs {
		ip := net.ParseIP(addr)
		if ip == nil {
			continue
		}
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
		target.ips = append(target.ips, ip)
	}
	if len(target.ips) == 0 {
		target.resolveErr = errMetricsHostnameNoIPs
	}
	return target
}

// blockIfConfiguredMetricsTarget keeps the contained agent from using a broad
// SSRF exception to query the proxy's own metrics listener. This check belongs
// in the dial path, before trusted-domain, IP-allowlist, and grant exceptions,
// because every mediated transport that can reach an address converges here.
func (p *Proxy) blockIfConfiguredMetricsTarget(ctx context.Context, host, port string, ip net.IP) error {
	cfg := p.CurrentConfig()
	if cfg == nil || cfg.MetricsListen == "" {
		return nil
	}
	target := p.cachedMetricsDialTarget(cfg.MetricsListen)
	if target == nil {
		return nil
	}
	gotPort, gotErr := strconv.ParseUint(port, 10, 16)
	if gotErr != nil || target.port == 0 || target.port != uint16(gotPort) || ip == nil {
		return nil
	}
	if target.unspecified {
		local, localErr := isLocalInterfaceIP(ip)
		if localErr != nil {
			return newSSRFDialBlockError(ctx, host, ip, unverifiedMetricsBlockDetail(host, port, "wildcard", localErr))
		}
		if !local {
			return nil
		}
		return newSSRFDialBlockError(ctx, host, ip, configuredMetricsBlockDetail(host, port))
	}
	if target.resolveErr != nil {
		return newSSRFDialBlockError(ctx, host, ip, unverifiedMetricsBlockDetail(host, port, "hostname", target.resolveErr))
	}
	for _, metricsIP := range target.ips {
		if metricsIP.Equal(ip) {
			return newSSRFDialBlockError(ctx, host, ip, configuredMetricsBlockDetail(host, port))
		}
	}
	return nil
}

func isLocalInterfaceIP(ip net.IP) (bool, error) {
	if ip.IsLoopback() {
		return true, nil
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false, fmt.Errorf("list local interface addresses: %w", err)
	}
	for _, addr := range addrs {
		var localIP net.IP
		switch value := addr.(type) {
		case *net.IPNet:
			localIP = value.IP
		case *net.IPAddr:
			localIP = value.IP
		}
		if localIP != nil && localIP.Equal(ip) {
			return true, nil
		}
	}
	return false, nil
}

type ssrfDialTarget struct {
	host, port string
	addrs      []string
}

// resolveAndValidateDialTarget performs every dial-time destination check
// without opening a socket. Intercepted CONNECT admission uses this before
// accepting the client, then the actual upstream dial repeats the checks.
func (p *Proxy) resolveAndValidateDialTarget(ctx context.Context, addr string) (ssrfDialTarget, error) {
	currentSc, _ := ctx.Value(ctxKeyAgentScanner).(*scanner.Scanner)
	if currentSc == nil {
		currentSc = p.scannerPtr.Load()
	}

	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return ssrfDialTarget{}, fmt.Errorf("ssrfSafeDialContext: split addr %q: %w", addr, err)
	}
	// Bind the rebind snapshot to this dial's port: a scan-time snapshot only
	// vouches for the exact host:port it was taken for.
	ctx = withSSRFDialPort(ctx, port)
	guardGranted := scannerDestinationGranted(currentSc, host, port)

	// If the host is already an IP, check it and dial directly.
	// IsTrustedDomain rejects IP literals, so raw IPs are always
	// subject to SSRF blocking regardless of trusted_domains config.
	if ip := net.ParseIP(host); ip != nil {
		// Normalize IPv4-mapped IPv6 (::ffff:x.x.x.x) to 4-byte form,
		// consistent with the DNS resolution path below.
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
		if err := p.blockIfConfiguredMetricsTarget(ctx, host, port, ip); err != nil {
			return ssrfDialTarget{}, err
		}
		if err := blockIfNonOverridableSSRFTarget(ctx, host, ip); err != nil {
			return ssrfDialTarget{}, err
		}
		if currentSc.IsInternalIP(ip) && !currentSc.IsIPAllowlisted(ip) && !guardGranted {
			return ssrfDialTarget{}, newSSRFDialBlockError(ctx, host, ip, ssrfDialBlockDetail(host, ip))
		}
		if err := ctx.Err(); err != nil {
			return ssrfDialTarget{}, err
		}
		return ssrfDialTarget{host: host, port: port, addrs: []string{addr}}, nil
	}

	// Resolve DNS and validate every IP before connecting. Use the scanner's
	// resolver so dns.host_overrides applies uniformly to both the SSRF
	// scanner check and this dial-time check, preventing TOCTOU drift.
	ips, err := currentSc.HostResolver().LookupHost(ctx, host)
	if err != nil {
		return ssrfDialTarget{}, fmt.Errorf("ssrfSafeDialContext: DNS lookup %q: %w", host, err)
	}

	if len(ips) == 0 {
		return ssrfDialTarget{}, fmt.Errorf("SSRF blocked: DNS returned no addresses for %s", host)
	}

	isTrusted := currentSc.IsTrustedDomain(host)
	for _, ipStr := range ips {
		ip := net.ParseIP(ipStr)
		if ip == nil {
			return ssrfDialTarget{}, fmt.Errorf("SSRF blocked: unparseable IP %q from DNS for %s", ipStr, host)
		}
		// Normalize IPv4-mapped IPv6 (::ffff:x.x.x.x) to 4-byte form.
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
		if err := p.blockIfConfiguredMetricsTarget(ctx, host, port, ip); err != nil {
			return ssrfDialTarget{}, err
		}
		if err := blockIfNonOverridableSSRFTarget(ctx, host, ip); err != nil {
			return ssrfDialTarget{}, err
		}
		if currentSc.IsInternalIP(ip) {
			if isTrusted || currentSc.IsIPAllowlisted(ip) {
				// Trusted domain or IP-allowlisted address - allow.
				// The scanner-level checkSSRF handles the authoritative
				// allow/deny decision and logging.
				continue
			}
			if guardGranted && ssrfDialSnapshotContains(ctx, host, ip) {
				continue
			}
			return ssrfDialTarget{}, newSSRFDialBlockError(ctx, host, ip, ssrfDialBlockDetail(host, ip))
		}
	}

	if err := ctx.Err(); err != nil {
		return ssrfDialTarget{}, err
	}
	addrs := make([]string, len(ips))
	for i, ipStr := range ips {
		addrs[i] = net.JoinHostPort(ipStr, port)
	}
	return ssrfDialTarget{host: host, port: port, addrs: addrs}, nil
}

func (p *Proxy) ssrfSafeDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	target, err := p.resolveAndValidateDialTarget(ctx, addr)
	if err != nil {
		return nil, err
	}
	if p.egressProxy.addr != "" {
		conn, err := p.dialEgressProxy(ctx, network, target.addrs)
		if err != nil {
			return nil, &egressProxyError{err}
		}
		return conn, nil
	}
	ctx = withSSRFDialPort(ctx, target.port)
	if net.ParseIP(target.host) != nil {
		return p.dialer.DialContext(ctx, network, addr)
	}
	// Every address passed validation in this call. Try them in resolver
	// order for at most MaxAttempts, without re-resolving or exceeding the
	// context deadline or the dialer's own Timeout.
	conn, err := dialfallback.Dial(ctx, target.addrs, func(ctx context.Context, dialAddr string) (net.Conn, error) {
		return p.dialer.DialContext(ctx, network, dialAddr)
	})
	if err != nil {
		return nil, fmt.Errorf("ssrfSafeDialContext: dial %s: %w", target.host, err)
	}
	return conn, nil
}

// buildHandler wraps a ServeMux to intercept CONNECT and absolute-URI forward
// proxy requests before falling through to the mux. Used by Start() and tests.
func (p *Proxy) buildHandler(mux http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w = p.eventLookupWriter(w)
		// Only a proxied page load gets the block card. The handler's own
		// endpoints, such as /fetch and /ws, keep their formats.
		if r.URL.IsAbs() && r.URL.Host != "" {
			w = withBlockCard(w, r)
		}
		// Kill switch: deny all requests when active (except exempt endpoints/IPs).
		if p.ks != nil {
			if d := p.forwardKillSwitchDecision(r); d.Active {
				recordFrontDoorBlock(r)
				clientIP, requestID := requestMeta(r)
				forwarded := r.URL.IsAbs() && r.URL.Host != ""
				endpoint := killSwitchIngressEndpoint(mux, r, forwarded)
				p.logger.LogKillSwitchDeny(schemeHTTP, endpoint, d.Source, d.Message, clientIP, requestID)
				p.metrics.RecordKillSwitchDenial(schemeHTTP, endpoint)
				if forwarded {
					// Absolute-URI forward proxy requests bypass
					// handleForwardHTTP entirely under kill switch,
					// so emit a forward receipt here to keep the
					// audit chain unbroken.
					actionID := receipt.NewActionID()
					if p.emitRecordedReceipt(forwardKillSwitchReceiptOpts(
						actionID,
						requestID,
						withholdRequestMethod(r).Method,
						r.URL.String(),
					)) {
						blockreason.SetRecordedReceipt(w.Header(), actionID)
					}
					writeBlockedError(w,
						blockInfoFor(blockreason.KillSwitchActive, "kill_switch").WithRequestID(requestID),
						"blocked: kill_switch_active", http.StatusForbidden)
					return
				}
				blockInfoFor(blockreason.KillSwitchActive, "kill_switch").WithRequestID(requestID).SetHeaders(w.Header())
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusServiceUnavailable)
				_ = json.NewEncoder(w).Encode(map[string]string{
					"error":   "kill_switch_active",
					"message": d.Message,
				})
				return
			}
		}

		if r.Method == http.MethodConnect {
			if !p.cfgPtr.Load().ForwardProxy.Enabled {
				recordFrontDoorBlock(r)
				http.Error(w, "CONNECT not supported", http.StatusMethodNotAllowed)
				return
			}
			p.handleConnect(w, r)
			return
		}
		if r.URL.IsAbs() && r.URL.Host != "" {
			if p.childForwardIdentity == nil && p.isSelfCRLRequest(r) {
				p.handleTLSCRL(w, withholdRequestMethod(r))
				return
			}
			if !p.cfgPtr.Load().ForwardProxy.Enabled {
				recordFrontDoorBlock(r)
				http.Error(w, "forward proxy not enabled", http.StatusMethodNotAllowed)
				return
			}
			p.handleForwardHTTP(w, r)
			return
		}
		mux.ServeHTTP(w, withholdRequestMethod(r))
	})
}

// sessionAPIRouter dispatches /api/v1/sessions/{key}/* requests to the
// appropriate session API handler based on the trailing path segment.
// The four-segment fallback (/api/v1/sessions/{key}) routes to HandleInspect.
func (p *Proxy) sessionAPIRouter(w http.ResponseWriter, r *http.Request) {
	path := r.URL.EscapedPath()
	switch {
	case killswitch.IsSessionActionPath(path, "airlock"):
		p.sessionAPI.HandleAirlock(w, r)
	case killswitch.IsSessionActionPath(path, "task"):
		p.sessionAPI.HandleTask(w, r)
	case killswitch.IsSessionActionPath(path, "trust"):
		p.sessionAPI.HandleTrust(w, r)
	case killswitch.IsSessionActionPath(path, "reset"):
		p.sessionAPI.HandleReset(w, r)
	case killswitch.IsSessionActionPath(path, "explain"):
		p.sessionAPI.HandleExplain(w, r)
	case killswitch.IsSessionActionPath(path, "terminate"):
		p.sessionAPI.HandleTerminate(w, r)
	case killswitch.IsSessionKeyPath(path):
		p.sessionAPI.HandleInspect(w, r)
	default:
		http.NotFound(w, r)
	}
}

// buildMux constructs the route multiplexer for the proxy. Used by both
// Start() and Handler() to ensure route registration is not duplicated.
func (p *Proxy) buildMux() *http.ServeMux {
	cfg := p.cfgPtr.Load()

	mux := http.NewServeMux()
	mux.HandleFunc("/fetch", p.handleFetch)
	mux.HandleFunc("/ws", p.handleWebSocket)
	mux.HandleFunc("/health", p.handleHealth)
	mux.HandleFunc(tlsCRLPath, p.handleTLSCRL)
	mux.HandleFunc(envelope.WellKnownPath, p.handleEnvelopeDirectory)
	// Metrics and stats belong exclusively to an explicitly configured dedicated
	// listener. The agent-facing listener never publishes enforcement counters.
	// Register kill switch API routes only when the API is NOT running on a
	// separate port.
	if p.ksAPI != nil && cfg.KillSwitch.APIListen == "" {
		mux.HandleFunc("/api/v1/killswitch", p.ksAPI.HandleToggle)
		mux.HandleFunc("/api/v1/killswitch/status", p.ksAPI.HandleStatus)
	}
	// Register session admin API routes only when NOT on a separate port.
	if p.sessionAPI != nil && cfg.KillSwitch.APIListen == "" {
		mux.HandleFunc("/api/v1/config/status", p.sessionAPI.HandleConfigStatus)
		mux.HandleFunc("/api/v1/config/reload", p.sessionAPI.HandleConfigReload)
		mux.HandleFunc("/api/v1/adaptive/status", p.sessionAPI.HandleAdaptiveStatus)
		mux.HandleFunc("/api/v1/adaptive/flush", p.sessionAPI.HandleAdaptiveFlush)
		mux.HandleFunc("/api/v1/adaptive/whoami", p.sessionAPI.HandleAdaptiveWhoami)
		mux.HandleFunc("/api/v1/sessions", p.sessionAPI.HandleList)
		mux.HandleFunc("/api/v1/sessions/", p.sessionAPIRouter)
	}
	return mux
}

func (p *Proxy) handleEnvelopeDirectory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	p.logger.LogAnomaly(audit.NewResourceLogContext(r.Method, envelope.WellKnownPath),
		"mediation_envelope_directory", "well-known signature directory requested", 0)
	em := p.currentEnvelopeEmitter()
	if em == nil || !em.HasSigner() {
		http.NotFound(w, r)
		return
	}
	dir := em.Directory()
	if len(dir.Keys) == 0 {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	if err := json.NewEncoder(w).Encode(dir); err != nil {
		p.logger.LogError(audit.NewMethodLogContext(http.MethodGet), err)
	}
}

// Handler returns the composed HTTP handler for the proxy, including
// CONNECT interception and kill switch checks. Useful for testing with
// httptest.NewServer and for embedding the proxy in other servers.
func (p *Proxy) Handler() http.Handler {
	return p.buildHandler(p.buildMux())
}

// ErrShutdownIncomplete means a listener failed to drain before shutdown ended.
// Callers must not seal receipt chains as complete after this error.
var ErrShutdownIncomplete = httpstream.ErrShutdownIncomplete

// Start starts the fetch proxy HTTP server. It blocks until the context
// is cancelled or the server encounters a fatal error.
func (p *Proxy) Start(ctx context.Context) error {
	return p.start(ctx, nil)
}

// StartWithListener runs the proxy on an already-bound listener instead of
// binding cfg.FetchProxy.Listen itself. It lets the runtime pre-bind the fetch
// listener so a bind failure surfaces before serving and the OS-chosen address
// (when the configured port is ephemeral, e.g. ":0") can be read back and
// reported at startup. The listener is owned by the proxy once passed:
// http.Server.Serve closes it when it returns. A nil listener is equivalent to
// Start (the proxy binds cfg.FetchProxy.Listen itself).
func (p *Proxy) StartWithListener(ctx context.Context, ln net.Listener) error {
	return p.start(ctx, ln)
}

func (p *Proxy) start(ctx context.Context, ln net.Listener) error {
	cfg := p.cfgPtr.Load()

	if p.wd != nil {
		p.wd.Start(ctx)
	}

	p.startContractWatcher(ctx)
	handler := p.buildHandler(p.buildMux())

	// CONNECT tunnels and WebSocket connections need to live beyond any single
	// write timeout. When forward proxy or WebSocket proxy is enabled,
	// WriteTimeout is set to 0 (unlimited) because http.Server enforces it
	// per-connection, not per-handler. Long-lived connections would be killed
	// prematurely. This also affects /fetch, /health, /metrics, and /stats on
	// the same listener. Those endpoints remain protected by: the
	// http.Client.Timeout on outbound fetches, the ReadHeaderTimeout
	// (slowloris), and the response size cap (MaxResponseMB). Per-connection
	// liveness is enforced by CONNECT/WebSocket idle timeouts; CONNECT
	// max_tunnel_seconds only bounds setup before the tunnel is established.
	writeTimeout := time.Duration(cfg.FetchProxy.TimeoutSeconds+10) * time.Second
	if cfg.ForwardProxy.Enabled || cfg.WebSocketProxy.Enabled {
		writeTimeout = 0
	}

	if ln == nil {
		var err error
		var lc net.ListenConfig
		ln, err = lc.Listen(ctx, "tcp", cfg.FetchProxy.Listen)
		if err != nil {
			return err
		}
	}
	defer func() { _ = ln.Close() }()
	listenAddr := ln.Addr().String()
	ln = p.RegisterEgressProxyListener(ln)
	p.SetTLSCRLBoundAddress(listenAddr)

	mainGate := &httpstream.Gate{}
	p.server = &http.Server{
		Addr:    listenAddr,
		Handler: mainGate.Wrap(handler),
		BaseContext: func(_ net.Listener) context.Context {
			return ctx
		},
		ReadTimeout:       10 * time.Second,
		ReadHeaderTimeout: 5 * time.Second, // Slowloris protection
		WriteTimeout:      writeTimeout,
		IdleTimeout:       120 * time.Second,
	}

	// Agent listeners are managed by the CLI layer (run.go) which
	// pre-binds ports for fail-fast error reporting. proxy.Start()
	// only manages the main server lifecycle.

	p.logger.LogStartup(listenAddr, cfg.Mode, Version, cfg.Hash())

	err := serveUntilShutdown(ctx, func() error {
		return p.server.Serve(ln)
	}, func() error {
		shutdownCtx, cancel := httpstream.DrainContext(p.shutdownGraceOrDefault(), p.receiptEmitterPtr.Load().NativeCapacity().Stopped())
		defer cancel()
		mainGate.StopHijacks()
		for _, gs := range p.agentServers {
			gs.Gate.StopHijacks()
		}
		servers := append(slices.Clone(p.agentServers), httpstream.GatedServer{Server: p.server, Gate: mainGate})
		var shutdownErr error
		for i, shutErr := range httpstream.DrainServers(shutdownCtx, servers) {
			if shutErr == nil {
				continue
			}
			addr := servers[i].Server.Addr
			if i == len(servers)-1 {
				addr = listenAddr
			}
			p.logger.LogError(audit.NewResourceLogContext("SHUTDOWN", addr), shutErr)
			shutdownErr = errors.Join(shutdownErr, shutErr)
		}
		p.Close()
		return shutdownErr
	})
	if errors.Is(err, http.ErrServerClosed) && !errors.Is(err, ErrShutdownIncomplete) {
		return nil
	}
	return err
}

// serveUntilShutdown runs serve and calls shutdown once ctx is cancelled or
// serve returns. It returns serve's error only after shutdown has finished.
// Shutdown failures also return ErrShutdownIncomplete and their cause, so
// an expired grace period cannot be mistaken for a completed drain.
//
// Serve returns ErrServerClosed as soon as Shutdown begins, before in-flight
// handlers finish, so returning on serve alone would report the server stopped
// while handlers still run. The runtime seals the transcript root and closes the
// receipt recorder once start returns, and an early return loses the outcome
// receipt of every request still being served. A listener error also stops
// Serve without draining handlers, so the done channel triggers the same drain
// when serve returns without ctx being cancelled.
func serveUntilShutdown(ctx context.Context, serve func() error, shutdown func() error) error {
	return httpstream.ServeUntilShutdown(ctx, serve, shutdown)
}

// handleFetch processes URL fetch requests.
func (p *Proxy) handleFetch(w http.ResponseWriter, r *http.Request) {
	activity := beginDecision(r.Context(), TransportFetch)
	defer activity.finishResponse(w.Header())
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
		refuseReceiptAdmission(w, admissionErr, activity)
		return
	}
	defer selectedReceiptShard.ReleaseNativeAdmission()
	requestCtx, stopNativeRequest := p.nativeRequestContext(r.Context(), w, selectedReceiptShard)
	defer stopNativeRequest()
	warnCtx, finishWarnings := p.receiptWarningContext(requestCtx, selectedReceiptShard)
	defer finishWarnings()
	r = r.WithContext(context.WithValue(warnCtx, ctxKeyReceiptShard, selectedReceiptShard))

	// Resolve per-agent config and scanner from a single registry snapshot.
	// This prevents TOCTOU races during hot-reload where knownProfiles()
	// and resolveAgent() could read different registries. The contract
	// loader is captured here too so the URL scan and contract gate use
	// one coherent policy revision.
	resolved, id, envEmitter, snapshotContractLoader, r, releaseLicense := p.resolveAgentRuntimeFromRequest(r)
	defer releaseLicense()
	cfg := resolved.Config
	agent := id.Name
	if agent == "" {
		agent = agentAnonymous
	}
	// Count the representation sent by the refusal projection, including
	// partial writes, rather than the detector body it may discard.
	delivery := &responseDeliveryWriter{ResponseWriter: w}
	w = p.withAdaptiveRefusal(delivery, adaptiveRefusalOptions{config: cfg, agent: agent, clientIP: clientIP, auth: id.Auth, host: func() string { return refusalTargetHost(r) }, transport: TransportFetch, activity: activity})
	// Carry the provenance grade on the request from the moment identity is
	// resolved. Every audit context below derives from r.Context(), so setting
	// it only at fetch time would report "unknown" for each event on the way.
	r = r.WithContext(withResolvedAgent(r.Context(), id, resolved))
	refusalBoundary := boundaryUpstreamSend
	var fetchAttempted bool
	emitFetchReceipt := func(opts receipt.EmitOpts) string {
		activity.observeRefusal(opts.Verdict)
		if p.v3ReceiptsEnabled() && opts.Verdict == config.ActionBlock {
			if fetchAttempted {
				opts.ActionID = ""
			}
			id := p.refuseEffect(r.Context(), cfg, opts, refusalBoundary)
			if opts.Layer != blockLayerReceiptEmission {
				blockreason.SetRecordedReceipt(w.Header(), id)
			}
			return id
		}
		opts = withReceiptShard(opts, selectedReceiptShard)
		opts = withReceiptConfig(opts, cfg)
		if e := p.receiptEmitterPtr.Load(); e != nil && p.emitReceiptWithEmitter(opts, e) == nil {
			if opts.Verdict == config.ActionBlock {
				blockreason.SetRecordedReceipt(w.Header(), opts.ActionID)
			}
			return opts.ActionID
		}
		return ""
	}
	if err := p.verifyInboundEnvelope(r, cfg); err != nil {
		pattern := inboundEnvelopeFailurePattern(err)
		p.recordDecision(config.ActionBlock, blockLayerMediationEnvelope, pattern, TransportFetch, requestID)
		logEarlyRefusal(r.Context(), p.logger, earlyRefusal{layer: blockLayerMediationEnvelope, reason: pattern, clientIP: clientIP, requestID: requestID, agent: agent})
		emitFetchReceipt(receipt.EmitOpts{
			ActionID:  actionID,
			Verdict:   config.ActionBlock,
			Layer:     blockLayerMediationEnvelope,
			Pattern:   pattern,
			Transport: TransportFetch,
			Method:    r.Method,
			Target:    r.URL.String(),
			RequestID: requestID,
			Agent:     agent,
		})
		// Log the verifier-side detail server-side; never include it
		// in the response. err.Error() can carry "untrusted key_id
		// %q", "signature expired", "trusted key not authorized for
		// actor trust domain", etc., which would let an unauthenticated
		// caller probe the trust list. Match the generic message used
		// by the CONNECT, WebSocket, and reverse-proxy paths.
		p.logger.LogError(audit.NewMethodLogContext(r.Method),
			fmt.Errorf("inbound envelope verify rejected fetch: %w", err))
		writeBlockedJSON(w,
			blockInfoFor(blockreason.EnvelopeVerifyFailed, blockLayerMediationEnvelope).WithRequestID(requestID),
			http.StatusForbidden, FetchResponse{
				Blocked:    true,
				Error:      "inbound mediation envelope verification failed",
				StatusCode: http.StatusForbidden,
			})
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
		p.recordDecision(config.ActionBlock, scannerLabelUnavailable, scannerPatternUnavailable, TransportFetch, requestID)
		logEarlyRefusal(r.Context(), p.logger, earlyRefusal{layer: scannerLabelUnavailable, reason: scannerPatternUnavailable, detail: audit.BlockDetail{Class: audit.BlockClassInfrastructureError}, clientIP: clientIP, requestID: requestID, agent: agent})
		emitFetchReceipt(receipt.EmitOpts{
			ActionID:  receipt.NewActionID(),
			Verdict:   config.ActionBlock,
			Layer:     scannerLabelUnavailable,
			Pattern:   scannerPatternUnavailable,
			Transport: TransportFetch,
			Method:    r.Method,
			Target:    r.URL.String(),
			RequestID: requestID,
			Agent:     agent,
		})
		writeBlockedJSON(w,
			blockInfoFor(blockreason.PatternUnavailable, scannerLabelUnavailable).WithRequestID(requestID),
			http.StatusServiceUnavailable, FetchResponse{
				Blocked:    true,
				Error:      scannerPatternUnavailable,
				StatusCode: http.StatusServiceUnavailable,
			})
		return
	}

	// Create a per-request sub-logger tagged with the agent name
	log := p.logger.With("agent", agent).WithCorrelation(correlation)

	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, FetchResponse{
			Error:   "only GET allowed",
			Blocked: false,
		})
		return
	}

	targetURL := extractTargetURL(r)
	if targetURL == "" {
		writeJSON(w, http.StatusBadRequest, FetchResponse{
			Error:   "missing 'url' query parameter",
			Blocked: false,
		})
		return
	}

	// Strip control characters before URL parsing. Go's url.Parse rejects
	// URLs with control chars (returns "invalid control character" error),
	// which means a null byte in "sk-ant-%00key..." would be rejected as a
	// parse error instead of being detected by the DLP scanner. Stripping
	// first ensures the cleaned URL flows through the full scanner pipeline.
	targetURL = stripFetchControlChars(targetURL)

	// Parse and validate URL scheme
	parsed, err := url.Parse(targetURL)
	if err != nil || (parsed.Scheme != schemeHTTP && parsed.Scheme != schemeHTTPS) {
		writeJSON(w, http.StatusBadRequest, FetchResponse{
			URL:     targetURL,
			Error:   "invalid URL: must be http or https",
			Blocked: false,
		})
		return
	}

	// /fetch reaches the origin outside TLS interception, so record its URL
	// as sent: a value it carries must never later mint as a server-issued ID.
	p.recordIssuerFetchSent(cfg, agent, clientIP, id.Auth, parsed)

	// Fully decode the URL for display in responses and logs. The scanner
	// internally decodes for matching, but targetURL retains partial decoding
	// from Go's query parsing. Operators should see the final resolved URL.
	displayURL := scanner.IterativeDecode(targetURL)
	actx := newHTTPAuditContext(r.Context(), p.logger, httpAuditEvent{Method: http.MethodGet, TargetURL: displayURL, ClientIP: clientIP, RequestID: requestID, Agent: agent})

	// Scan URL through all scanners
	scanCtx := scanner.WithDLPWarnContext(r.Context(), scanner.DLPWarnContext{
		Method: http.MethodGet, URL: targetURL, ClientIP: clientIP,
		RequestID: requestID, Agent: agent, Transport: "fetch", PolicyHash: cfg.CanonicalPolicyHash(),
	})
	scanCtx = scanner.WithOAuthAuthorizationMethod(scanCtx, http.MethodGet)
	r = r.WithContext(scanCtx)
	evidence := p.newHTTPEgress(r.Context(), cfg, sc, parsed, egressevidence.TransportFetch)
	defer evidence.close()
	urlCheck := p.metrics.BeginEgressCheck()
	result := sc.Scan(scanCtx, targetURL)
	urlCheckStatus := egressobserve.URL(result)
	urlCheck.Finish(urlCheckStatus)
	evidence.checkURL(urlCheckStatus)
	if evidence != nil {
		evidence.sentURLResult(httpTarget, sc, targetURL, withoutFragment(targetURL), result, urlResultBlocks(cfg, sc, targetURL, result))
	}
	p.metrics.RecordURLDecisions(TransportFetch, result.Decisions)
	if err := p.recordCredentialAudienceAllows(cfg, actx, result.CredentialAudienceAllows, TransportFetch, http.MethodGet, targetURL, requestID, agent, withReceiptCredentialContext(selectedReceiptShard, r.Context())); err != nil {
		if refuseReceiptCapacity(w, err, activity) {
			return
		}
		blockedErr := newCredentialAudienceReceiptBlockedRequest(err)
		p.logger.LogBlocked(actx, blockedErr.layer, blockedErr.detail)
		p.metrics.RecordBlocked(parsed.Hostname(), blockedErr.layer, time.Since(start), agentLabel)
		writeBlockedJSON(w,
			blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(requestID),
			http.StatusForbidden, FetchResponse{
				URL:         displayURL,
				Agent:       agent,
				Blocked:     true,
				BlockReason: blockedErr.reason,
			})
		return
	}
	// Return before replay capture and session scoring. A canceled URL
	// admission is not a block, and scoring it would raise the threat
	// score for a request that is never forwarded.
	if clientCanceledContextRefusal(r.Context(), result) {
		logRequestCanceled(log, actx, result.Reason)
		writeClientCanceledFetch(w, displayURL, agent)
		return
	}

	// Capture observer: record URL verdict for policy replay.
	urlFindings := urlResultToFindings(result)
	urlOutcome := captureOutcome(config.ActionBlock, result.Allowed)
	urlAction := config.ActionAllow
	if !result.Allowed {
		urlAction = config.ActionBlock
	}
	p.captureObs.ObserveURLVerdict(r.Context(), &capture.URLVerdictRecord{
		Subsurface:        "fetch_url",
		Transport:         "fetch",
		SessionID:         captureSessionKey(agent, clientIP),
		SessionIDOriginal: captureSessionKeyOriginal(agent, clientIP),
		RequestID:         requestID,
		ConfigHash:        cfg.CanonicalPolicyHash(),
		Agent:             agent,
		Profile:           id.Profile,
		ActionClass:       captureHTTPActionClass(http.MethodGet),
		Request:           capture.CaptureRequest{Method: r.Method, URL: displayURL},
		RawFindings:       urlFindings,
		EffectiveFindings: urlFindings,
		EffectiveAction:   urlAction,
		Outcome:           urlOutcome,
	})

	// Session profiling: record BEFORE the enforce-mode early return so adaptive
	// signals (SignalBlock) fire even for blocked requests. Pass deferClean=true
	// so RecordClean is NOT applied inside recordSessionActivity: header DLP,
	// CEE, and response scanning may still find something after this point, and
	// a clean decay before those stages would incorrectly counteract a later signal.
	urlBlocked := urlResultBlocks(cfg, sc, targetURL, result)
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

	// Look up the live session recorder for Fix 4+5: use EscalationLevel() at
	// each enforcement point (not the snapshot in sr.Level) so mid-request CEE
	// or response-scan escalations are reflected immediately. Also used to call
	// RecordClean at the end when no finding was detected.
	fetchRec := p.taintRecorder
	if sm := p.sessionMgrPtr.Load(); fetchRec == nil && sm != nil {
		sess := sm.GetOrCreate(responseTaintSessionKey(cfg, agent, clientIP, id.Auth))
		if sess == nil {
			log.LogBlocked(actx, sessionCapacityLayer, session.ErrCapacity.Error())
			p.metrics.RecordBlocked(parsed.Hostname(), sessionCapacityLayer, time.Since(start), agentLabel)
			emitFetchReceipt(receipt.EmitOpts{
				ActionID: receipt.NewActionID(), Verdict: config.ActionBlock, Layer: sessionCapacityLayer,
				Pattern: session.ErrCapacity.Error(), Transport: TransportFetch,
				Method: http.MethodGet, Target: displayURL, RequestID: requestID, Agent: agent,
			})
			writeBlockedJSON(w, blockInfoFor(blockreason.DataBudget, sessionCapacityLayer).WithRequestID(requestID), http.StatusServiceUnavailable,
				FetchResponse{URL: displayURL, Agent: agent, Blocked: true, BlockReason: session.ErrCapacity.Error()})
			return
		}
		fetchRec = sess
	}
	fetchTaint := evaluateHTTPTaint(cfg, fetchRec, http.MethodGet, parsed, false)

	// Airlock check: drain tier blocks all traffic including fetch. Admission
	// reads the same CEE-safe session the writer raised, and carries that key
	// into redirect context so every hop admits against the same state.
	fetchAirlockSess, _ := fetchRec.(*SessionState)
	denyFetchAirlock := func() bool {
		// A finding belongs to its recorder even after replacement, while
		// another request may have quarantined the current session meanwhile.
		for _, fetchSess := range [3]*SessionState{sr.recorder, fetchAirlockSess, p.airlockSessionForIdentity(cfg, agent, clientIP, id.Auth)} {
			if fetchSess == nil {
				continue
			}
			tier := airlockTierForScope(fetchSess, adaptiveScopeForHost(parsed.Hostname()))
			if tier == config.AirlockTierDrain {
				p.logger.LogAirlockDeny(fetchSess.key, tier, TransportFetch, r.Method, clientIP, requestID)
				p.metrics.RecordAirlockDenial(tier, TransportFetch, "read")
				writeBlockedJSON(w,
					blockInfoFor(blockreason.AirlockActive, "").WithRequestID(requestID),
					http.StatusForbidden, FetchResponse{
						URL: displayURL, Agent: agent, Blocked: true,
						BlockReason: "session in airlock drain; " + airlockBlockDetail(adaptiveAudit{log, clientIP, requestID}, fetchSess, cfg, adaptiveScopeForHost(parsed.Hostname()), tier),
					})
				return true
			}
		}
		return false
	}
	if denyFetchAirlock() {
		return
	}

	// hasFinding tracks whether any scanning stage (header DLP, CEE, response)
	// detected something for this request. RecordClean is only applied at the
	// end when no finding was detected. A near-miss (scored but allowed) counts
	// as a finding to prevent inadvertent score decay. IsAdaptiveNeutral excludes
	// both protective enforcement (rate limiting) AND infrastructure errors (DNS
	// resolver timeouts) from the finding classification - neither is evidence
	// of threat.
	hasFinding := (!result.Allowed && (!result.IsAdaptiveNeutral() || result.IsEntropyOnly())) || (result.Score > 0 && result.Allowed)
	fetchReceiptVerdict := config.ActionAllow
	fetchReceiptLayer := ""
	fetchReceiptPattern := ""
	var fetchGate ContractGateOutput

	if !result.Allowed {
		if urlBlocked {
			p.recordDecision(config.ActionBlock, result.Scanner, result.Reason, "fetch", requestID)
			recordedID := emitFetchReceipt(receipt.EmitOpts{
				ActionID:            actionID,
				Verdict:             config.ActionBlock,
				Layer:               result.Scanner,
				Pattern:             result.Reason,
				Transport:           "fetch",
				Method:              http.MethodGet,
				Target:              displayURL,
				RequestID:           requestID,
				Agent:               agent,
				SessionTaintLevel:   fetchTaint.Risk.Level.String(),
				SessionContaminated: fetchTaint.Risk.Contaminated,
				RecentTaintSources:  fetchTaint.Risk.Sources,
				SessionTaskID:       fetchTaint.Task.CurrentTaskID,
				SessionTaskLabel:    fetchTaint.Task.CurrentTaskLabel,
				AuthorityKind:       fetchTaint.Authority.String(),
				TaintDecision:       fetchTaint.Result.Decision.String(),
				TaintDecisionReason: fetchTaint.Result.Reason,
				TaskOverrideApplied: fetchTaint.TaskOverrideApplied,
			})
			log.LogBlockedDetail(actx.WithDecisionEvidence(recordedID, cfg.CanonicalPolicyHash()), result.Scanner, result.Reason, auditDetailFromResult(result))
			p.metrics.RecordBlocked(parsed.Hostname(), result.Scanner, time.Since(start), agentLabel)
			status := http.StatusForbidden
			if result.Scanner == scanner.ScannerRateLimit {
				status = http.StatusTooManyRequests
			}
			// Redact the echoed URL when the block came from a
			// content-matching scanner (DLP, seed-phrase, address
			// protection, etc.) - the URL itself likely carries the
			// secret-shaped bytes that fired the match. Without this,
			// the 403 response body leaks the credential back to the
			// caller (round-5 of the pre-tag gate finding: structured log redaction
			// was in place but client response still echoed).
			echoURL := displayURL
			if audit.IsContentScanner(result.Scanner) {
				echoURL = audit.RedactContentBearingURL(displayURL)
			}
			resp := FetchResponse{
				URL:         echoURL,
				Agent:       agent,
				Blocked:     true,
				BlockReason: result.Reason,
			}
			if cfg.ExplainBlocksEnabled() {
				resp.Hint = result.Hint
			}
			writeBlockedJSON(w, blockInfoForResult(result).WithRequestID(requestID), status, resp)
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
			recordAdaptiveUpgrade(log, p.metrics, adaptiveUpgrade{SessionKey: sessionKey, Level: session.EscalationLabel(sr.Level), FromAction: baseAction, ToAction: effectiveAction, Scanner: result.Scanner, ClientIP: clientIP, RequestID: requestID})
			adaptiveDetail := fmt.Sprintf("%s (escalated by %s level=%s auto_recover_at=%s hint=%s)", result.Reason, adaptiveEnforcementLayer, session.EscalationLabel(sr.Level), sr.AutoRecoverAt.Format(time.RFC3339), adaptiveRecoverHint)
			responseDetail := decide.AdaptiveBlockMessage(result.Scanner)
			p.metrics.RecordBlocked(parsed.Hostname(), result.Scanner, time.Since(start), agentLabel)
			recordedID := emitFetchReceipt(receipt.EmitOpts{
				ActionID:            receipt.NewActionID(),
				Verdict:             config.ActionBlock,
				Layer:               adaptiveEnforcementLayer,
				Pattern:             adaptiveDetail,
				Transport:           "fetch",
				Method:              http.MethodGet,
				Target:              displayURL,
				RequestID:           requestID,
				Agent:               agent,
				SessionTaintLevel:   fetchTaint.Risk.Level.String(),
				SessionContaminated: fetchTaint.Risk.Contaminated,
				RecentTaintSources:  fetchTaint.Risk.Sources,
				SessionTaskID:       fetchTaint.Task.CurrentTaskID,
				SessionTaskLabel:    fetchTaint.Task.CurrentTaskLabel,
				AuthorityKind:       fetchTaint.Authority.String(),
				TaintDecision:       fetchTaint.Result.Decision.String(),
				TaintDecisionReason: fetchTaint.Result.Reason,
				TaskOverrideApplied: fetchTaint.TaskOverrideApplied,
			})
			log.LogBlockedDetail(actx.WithDecisionEvidence(recordedID, cfg.CanonicalPolicyHash()), adaptiveEnforcementLayer, adaptiveDetail+"; "+adaptiveAuditDetail(sr.recorder, cfg, adaptiveScopeForHost(parsed.Hostname()), result.Scanner), auditDetailFromResult(result))
			escalatedStatus := http.StatusForbidden
			if result.Scanner == scanner.ScannerRateLimit {
				escalatedStatus = http.StatusTooManyRequests
			}
			escalatedEchoURL := displayURL
			if audit.IsContentScanner(result.Scanner) {
				escalatedEchoURL = audit.RedactContentBearingURL(displayURL)
			}
			writeBlockedJSON(w,
				blockInfoFor(blockreason.EscalationLevel, adaptiveEnforcementLayer).WithRequestID(requestID),
				escalatedStatus, FetchResponse{
					URL:         escalatedEchoURL,
					Agent:       agent,
					Blocked:     true,
					BlockReason: responseDetail,
					Layer:       adaptiveEnforcementLayer,
				})
			return
		}
		log.LogAnomaly(actx, result.Scanner, result.Reason, result.Score)
	}

	if sr.Blocked {
		info, status := sr.blockResponse()
		if sr.capacityDenied {
			log.LogBlocked(actx, sessionCapacityLayer, sr.Detail)
			p.metrics.RecordBlocked(parsed.Hostname(), sessionCapacityLayer, time.Since(start), agentLabel)
		} else {
			logSessionProfilingRefusal(r.Context(), p.logger, earlyRefusal{reason: sr.Detail, clientIP: clientIP, requestID: requestID, agent: agent})
		}
		emitFetchReceipt(receipt.EmitOpts{
			ActionID:            receipt.NewActionID(),
			Verdict:             config.ActionBlock,
			Layer:               info.Layer,
			Pattern:             sr.Detail,
			Transport:           "fetch",
			Method:              http.MethodGet,
			Target:              displayURL,
			RequestID:           requestID,
			Agent:               agent,
			SessionTaintLevel:   fetchTaint.Risk.Level.String(),
			SessionContaminated: fetchTaint.Risk.Contaminated,
			RecentTaintSources:  fetchTaint.Risk.Sources,
			SessionTaskID:       fetchTaint.Task.CurrentTaskID,
			SessionTaskLabel:    fetchTaint.Task.CurrentTaskLabel,
			AuthorityKind:       fetchTaint.Authority.String(),
			TaintDecision:       fetchTaint.Result.Decision.String(),
			TaintDecisionReason: fetchTaint.Result.Reason,
			TaskOverrideApplied: fetchTaint.TaskOverrideApplied,
		})
		writeBlockedJSON(w,
			info.WithRequestID(requestID), status, FetchResponse{
				URL:         displayURL,
				Agent:       agent,
				Blocked:     true,
				BlockReason: sr.Detail,
			})
		return
	}

	// block_all enforcement: deny ALL traffic (including clean) when the
	// session is at an escalation level with block_all=true. UpgradeAction
	// with an empty base action returns "block" only when block_all is set.
	if sr.Level > 0 && decide.UpgradeAction("", sr.Level, &cfg.AdaptiveEnforcement) == config.ActionBlock {
		sessionKey := sessionKeyFor(cfg, agent, clientIP, id.Auth)
		recordAdaptiveUpgrade(log, p.metrics, adaptiveUpgrade{SessionKey: sessionKey, Level: session.EscalationLabel(sr.Level), FromAction: "", ToAction: config.ActionBlock, Scanner: adaptiveSessionDeny, ClientIP: clientIP, RequestID: requestID})
		adaptiveDetail := fmt.Sprintf("session escalation level %s; auto_recover_at=%s; hint=%s", session.EscalationLabel(sr.Level), sr.AutoRecoverAt.Format(time.RFC3339), adaptiveRecoverHint)
		responseDetail := decide.AdaptiveBlockMessage(adaptiveEnforcementLayer)
		log.LogBlocked(actx, adaptiveEnforcementLayer, adaptiveDetail+"; "+adaptiveAuditDetail(sr.recorder, cfg, adaptiveScopeForHost(parsed.Hostname()), adaptiveEnforcementLayer))
		emitFetchReceipt(receipt.EmitOpts{
			ActionID:            receipt.NewActionID(),
			Verdict:             config.ActionBlock,
			Layer:               adaptiveEnforcementLayer,
			Pattern:             adaptiveDetail,
			Transport:           "fetch",
			Method:              http.MethodGet,
			Target:              displayURL,
			RequestID:           requestID,
			Agent:               agent,
			SessionTaintLevel:   fetchTaint.Risk.Level.String(),
			SessionContaminated: fetchTaint.Risk.Contaminated,
			RecentTaintSources:  fetchTaint.Risk.Sources,
			SessionTaskID:       fetchTaint.Task.CurrentTaskID,
			SessionTaskLabel:    fetchTaint.Task.CurrentTaskLabel,
			AuthorityKind:       fetchTaint.Authority.String(),
			TaintDecision:       fetchTaint.Result.Decision.String(),
			TaintDecisionReason: fetchTaint.Result.Reason,
			TaskOverrideApplied: fetchTaint.TaskOverrideApplied,
		})
		writeBlockedJSON(w,
			blockInfoFor(blockreason.EscalationLevel, adaptiveEnforcementLayer).WithRequestID(requestID),
			http.StatusForbidden, FetchResponse{
				URL:         displayURL,
				Agent:       agent,
				Blocked:     true,
				BlockReason: responseDetail,
				Layer:       adaptiveEnforcementLayer,
			})
		return
	}

	// Request header DLP scanning (fetch is GET-only, no body to scan).
	// hadFinding is true even in audit/warn mode so RecordClean is not applied
	// when a header DLP match was detected.
	headerBlocked, headerHadFinding, headerReason, headerReceiptErr := p.evalHeaderDLP(r.Context(), headerDLPParams{
		headers: r.Header, cfg: cfg, sc: sc, logger: log, actx: actx,
		hostname: parsed.Hostname(), target: displayURL, metricAgent: agentLabel, start: start,
		egress: evidence,
	})
	if errors.Is(headerReceiptErr, scanner.ErrTextDLPIncomplete) {
		if requestClientCanceled(r.Context()) {
			logRequestCanceled(log, actx, headerReceiptErr.Error())
			writeClientCanceledFetch(w, displayURL, agent)
			return
		}
		reason := "request scan failed: " + headerReceiptErr.Error()
		log.LogBlockedDetail(actx, scanner.ScannerContext, headerReceiptErr.Error(), headerScanErrorDetail(headerReceiptErr))
		p.metrics.RecordBlocked(parsed.Hostname(), scanner.ScannerContext, time.Since(start), agentLabel)
		emitFetchReceipt(receipt.EmitOpts{
			ActionID: receipt.NewActionID(), Verdict: config.ActionBlock,
			Layer: scanner.ScannerContext, Pattern: reason, Transport: TransportFetch,
			Method: http.MethodGet, Target: displayURL, RequestID: requestID, Agent: agent,
		})
		writeBlockedJSON(w,
			blockInfoFor(blockreason.ParseError, scanner.ScannerContext).WithRequestID(requestID),
			http.StatusServiceUnavailable, FetchResponse{
				URL: displayURL, Agent: agent, Blocked: true, BlockReason: reason,
			})
		return
	}
	if headerReceiptErr != nil {
		if refuseReceiptCapacity(w, headerReceiptErr, activity) {
			return
		}
		blockedErr := newCredentialAudienceReceiptBlockedRequest(headerReceiptErr)
		log.LogBlocked(actx, blockedErr.layer, blockedErr.detail)
		p.metrics.RecordBlocked(parsed.Hostname(), blockedErr.layer, time.Since(start), agentLabel)
		writeBlockedJSON(w,
			blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(requestID),
			http.StatusForbidden, FetchResponse{
				URL:         displayURL,
				Agent:       agent,
				Blocked:     true,
				BlockReason: blockedErr.reason,
			})
		return
	}

	// Capture observer: record header DLP verdict for policy replay.
	{
		hdrAction := config.ActionAllow
		if headerBlocked {
			hdrAction = config.ActionBlock
		} else if headerHadFinding {
			hdrAction = config.ActionWarn
		}
		p.captureObs.ObserveDLPVerdict(r.Context(), &capture.DLPVerdictRecord{
			Subsurface:        "dlp_fetch_header",
			Transport:         "fetch",
			SessionID:         captureSessionKey(agent, clientIP),
			SessionIDOriginal: captureSessionKeyOriginal(agent, clientIP),
			RequestID:         requestID,
			ConfigHash:        cfg.CanonicalPolicyHash(),
			Agent:             agent,
			Profile:           id.Profile,
			ActionClass:       captureHTTPActionClass(http.MethodGet),
			Request:           capture.CaptureRequest{Method: r.Method, URL: displayURL},
			TransformKind:     capture.TransformHeaderValue,
			EffectiveAction:   hdrAction,
			Outcome:           captureOutcome(hdrAction, !headerHadFinding),
		})
	}

	if headerHadFinding {
		hasFinding = true
		if !headerBlocked {
			fetchReceiptVerdict = config.ActionWarn
			fetchReceiptLayer = "dlp_header"
			fetchReceiptPattern = "request_header_secret"
		}
		if fetchRec != nil && cfg.AdaptiveEnforcement.Enabled {
			// Blocked header DLP → SignalBlock (high confidence); warn-mode → SignalWarning.
			headerSignal := session.SignalWarning
			if headerBlocked {
				headerSignal = session.SignalBlock
			}
			recordAdaptiveSignalForScope(fetchRec, adaptiveScopeForHost(parsed.Hostname()), headerSignal, &cfg.AdaptiveEnforcement, &cfg.Airlock, decide.EscalationParams{
				Threshold: cfg.AdaptiveEnforcement.EscalationThreshold,
				Logger:    log,
				Metrics:   p.metrics,
				// Log the key of the adaptive session this signal escalates.
				// That derivation is actor-aware rather than always folded: a
				// request-controlled identity folds to the client key, while a
				// bound or config-default one keeps its agent namespace. Either
				// way an operator who copies this into `pipelock session reset`
				// reaches the session that was escalated.
				Session:       sessionKeyFor(cfg, agent, clientIP, id.Auth),
				ClientIP:      clientIP,
				RequestID:     requestID,
				DenialScanner: scanner.ScannerDLP,
				DenialReason:  "request header contains secret",
				PolicyHash:    cfg.CanonicalPolicyHash(),
			})
		}
	}
	if headerBlocked {
		emitFetchReceipt(receipt.EmitOpts{
			ActionID:            receipt.NewActionID(),
			Verdict:             config.ActionBlock,
			Layer:               "dlp_header",
			Pattern:             "request header contains secret",
			Transport:           "fetch",
			Method:              http.MethodGet,
			Target:              displayURL,
			RequestID:           requestID,
			Agent:               agent,
			SessionTaintLevel:   fetchTaint.Risk.Level.String(),
			SessionContaminated: fetchTaint.Risk.Contaminated,
			RecentTaintSources:  fetchTaint.Risk.Sources,
			SessionTaskID:       fetchTaint.Task.CurrentTaskID,
			SessionTaskLabel:    fetchTaint.Task.CurrentTaskLabel,
			AuthorityKind:       fetchTaint.Authority.String(),
			TaintDecision:       fetchTaint.Result.Decision.String(),
			TaintDecisionReason: fetchTaint.Result.Reason,
			TaskOverrideApplied: fetchTaint.TaskOverrideApplied,
		})
		writeBlockedJSON(w,
			blockInfoFor(blockreason.DLPMatch, scanner.ScannerDLP).WithRequestID(requestID),
			http.StatusForbidden, FetchResponse{
				URL:         displayURL,
				Agent:       agent,
				Blocked:     true,
				BlockReason: headerReason,
			})
		return
	}
	// Header scanning may activate drain after the earlier admission check.
	if headerHadFinding && denyFetchAirlock() {
		return
	}
	// Re-check block_all after header DLP near-miss may have escalated the session.
	fetchLevel := recEscalationLevel(fetchRec)
	if fetchSess, ok := fetchRec.(*SessionState); ok && fetchSess != nil {
		fetchLevel = fetchSess.EffectiveEscalationLevel(adaptiveScopeForHost(parsed.Hostname()))
	}
	if fetchRec != nil && cfg.AdaptiveEnforcement.Enabled &&
		decide.UpgradeAction("", fetchLevel, &cfg.AdaptiveEnforcement) == config.ActionBlock {
		headerSessionKey := sessionKeyFor(cfg, agent, clientIP, id.Auth)
		recordAdaptiveUpgrade(log, p.metrics, adaptiveUpgrade{SessionKey: headerSessionKey, Level: session.EscalationLabel(fetchLevel), FromAction: "", ToAction: config.ActionBlock, Scanner: adaptiveSessionDeny, ClientIP: clientIP, RequestID: requestID})
		emitFetchReceipt(receipt.EmitOpts{
			ActionID:            receipt.NewActionID(),
			Verdict:             config.ActionBlock,
			Layer:               adaptiveSessionDeny,
			Pattern:             "session escalation level " + session.EscalationLabel(fetchLevel),
			Transport:           "fetch",
			Method:              http.MethodGet,
			Target:              displayURL,
			RequestID:           requestID,
			Agent:               agent,
			SessionTaintLevel:   fetchTaint.Risk.Level.String(),
			SessionContaminated: fetchTaint.Risk.Contaminated,
			RecentTaintSources:  fetchTaint.Risk.Sources,
			SessionTaskID:       fetchTaint.Task.CurrentTaskID,
			SessionTaskLabel:    fetchTaint.Task.CurrentTaskLabel,
			AuthorityKind:       fetchTaint.Authority.String(),
			TaintDecision:       fetchTaint.Result.Decision.String(),
			TaintDecisionReason: fetchTaint.Result.Reason,
			TaskOverrideApplied: fetchTaint.TaskOverrideApplied,
		})
		writeBlockedJSON(w,
			blockInfoFor(blockreason.EscalationLevel, adaptiveEnforcementLayer).WithRequestID(requestID),
			http.StatusForbidden, FetchResponse{
				URL:         displayURL,
				Agent:       agent,
				Blocked:     true,
				BlockReason: adaptiveBlockDetail(adaptiveAudit{log, clientIP, requestID}, fetchRec, cfg, adaptiveScopeForHost(parsed.Hostname()), adaptiveEnforcementLayer),
				Layer:       adaptiveEnforcementLayer,
			})
		return
	}

	// Budget admission check: enforce request count and domain limits before
	// making the outbound request. Byte budget is checked after the response.
	if err := resolved.Budget.CheckAdmission(strings.ToLower(parsed.Hostname())); err != nil {
		reason := err.Error()
		log.LogBlocked(actx, "budget", reason)
		p.metrics.RecordBlocked(parsed.Hostname(), "budget", time.Since(start), agentLabel)
		emitFetchReceipt(receipt.EmitOpts{
			ActionID:            receipt.NewActionID(),
			Verdict:             config.ActionBlock,
			Layer:               "budget",
			Pattern:             reason,
			Transport:           "fetch",
			Method:              http.MethodGet,
			Target:              displayURL,
			RequestID:           requestID,
			Agent:               agent,
			SessionTaintLevel:   fetchTaint.Risk.Level.String(),
			SessionContaminated: fetchTaint.Risk.Contaminated,
			RecentTaintSources:  fetchTaint.Risk.Sources,
			SessionTaskID:       fetchTaint.Task.CurrentTaskID,
			SessionTaskLabel:    fetchTaint.Task.CurrentTaskLabel,
			AuthorityKind:       fetchTaint.Authority.String(),
			TaintDecision:       fetchTaint.Result.Decision.String(),
			TaintDecisionReason: fetchTaint.Result.Reason,
			TaskOverrideApplied: fetchTaint.TaskOverrideApplied,
		})
		writeBlockedJSON(w,
			blockInfoFor(blockreason.DataBudget, "budget").WithRequestID(requestID),
			http.StatusTooManyRequests, FetchResponse{
				URL:         displayURL,
				Agent:       agent,
				Blocked:     true,
				BlockReason: reason,
			})
		return
	}

	// CEE pre-forward admission: check cross-request entropy and fragment
	// reassembly before the outbound request leaves the proxy. Fetch is
	// GET-only so the outbound data is the target URL path and query values.
	admission := p.admitCurrentCEE(r.Context(), ceeAdmitRequest{
		ActorAuth: id.Auth, Outbound: urlPayload(parsed),
		KeyPayload: queryParamKeys(parsed), PathPayload: pathSegments(parsed), TargetURL: displayURL, Agent: agent, ClientIP: clientIP,
		RequestID: requestID, IncludeFragments: true,
	})
	if admission.Active {
		ceeRes := admission.Result
		evidence.session(admission, "")
		sessionKey := ceeSessionKey(cfg, agent, clientIP, id.Auth)

		// Capture observer: record CEE verdict for policy replay.
		ceeFindings := ceeResultToFindings(ceeRes)
		ceeAction := config.ActionAllow
		if ceeRes.Blocked {
			ceeAction = config.ActionBlock
		} else if ceeRes.EntropyHit || ceeRes.FragmentHit {
			ceeAction = config.ActionWarn
		}
		p.captureObs.ObserveCEEVerdict(r.Context(), &capture.CEERecord{
			Subsurface:        "cee_fetch",
			Transport:         "fetch",
			SessionID:         captureSessionKey(agent, clientIP),
			SessionIDOriginal: captureSessionKeyOriginal(agent, clientIP),
			RequestID:         requestID,
			ConfigHash:        admission.PolicyHash,
			Agent:             agent,
			Profile:           id.Profile,
			ActionClass:       captureHTTPActionClass(http.MethodGet),
			Request:           capture.CaptureRequest{Method: r.Method, URL: displayURL},
			TransformKind:     capture.TransformCEEWindow,
			RawFindings:       ceeFindings,
			EffectiveFindings: ceeFindings,
			EffectiveAction:   ceeAction,
			Outcome:           captureOutcome(ceeAction, !ceeRes.Blocked && !ceeRes.EntropyHit && !ceeRes.FragmentHit),
			// A literal rather than a computed mode, and no fallback reason:
			// fetch is GET-only, so its CEE payload is the URL and this call
			// site passes no body fragments and no partition reason. Keyed
			// partitioning is never attempted here, so there is no fallback to
			// report, which is different from attempting it and falling back.
			InspectionMode: "raw",
		})

		var ceeRec session.Recorder
		var ceeBlockAll bool
		if sm := admission.Sessions; sm != nil {
			ceeRec, ceeBlockAll = ceeRecordSignalsAndBlockAll(ceeSignalParams{
				Result: ceeRes, Sessions: sm, SessionKey: sessionKey,
				AdaptiveCfg: &admission.AdaptiveConfig, Logger: log, Metrics: p.metrics,
				Scope:    adaptiveScopeForHost(parsed.Hostname()),
				ClientIP: clientIP, RequestID: requestID,
			})
		}

		if ceeRes.EntropyHit || ceeRes.FragmentHit || ceeRes.Blocked {
			hasFinding = true
		}

		if ceeRes.Blocked {
			p.metrics.RecordBlocked(parsed.Hostname(), "cross_request", time.Since(start), agentLabel)
			emitFetchReceipt(receipt.EmitOpts{
				ActionID:            receipt.NewActionID(),
				Verdict:             config.ActionBlock,
				Layer:               "cross_request",
				PolicyHash:          admission.PolicyHash,
				Pattern:             ceeReceiptPattern(ceeRes),
				Transport:           "fetch",
				Method:              http.MethodGet,
				Target:              displayURL,
				RequestID:           requestID,
				Agent:               agent,
				SessionTaintLevel:   fetchTaint.Risk.Level.String(),
				SessionContaminated: fetchTaint.Risk.Contaminated,
				RecentTaintSources:  fetchTaint.Risk.Sources,
				SessionTaskID:       fetchTaint.Task.CurrentTaskID,
				SessionTaskLabel:    fetchTaint.Task.CurrentTaskLabel,
				AuthorityKind:       fetchTaint.Authority.String(),
				TaintDecision:       fetchTaint.Result.Decision.String(),
				TaintDecisionReason: fetchTaint.Result.Reason,
				TaskOverrideApplied: fetchTaint.TaskOverrideApplied,
			})
			writeBlockedJSON(w,
				blockInfoFor(blockreason.CrossRequestDeny, "cross_request").WithRequestID(requestID),
				http.StatusForbidden, FetchResponse{
					URL:         displayURL,
					Agent:       agent,
					Blocked:     true,
					BlockReason: ceeRes.Reason,
				})
			return
		}

		// Re-check block_all after CEE may have escalated the folded CEE
		// session. Use the CEE recorder, not the raw per-agent recorder, so
		// rotated self-declared agent names cannot dodge adaptive session deny.
		if ceeBlockAll {
			if ceeRec == nil {
				log.LogBlocked(actx, sessionCapacityLayer, session.ErrCapacity.Error())
				p.metrics.RecordBlocked(parsed.Hostname(), sessionCapacityLayer, time.Since(start), agentLabel)
				emitFetchReceipt(receipt.EmitOpts{
					ActionID: receipt.NewActionID(), Verdict: config.ActionBlock, Layer: sessionCapacityLayer,
					Pattern: session.ErrCapacity.Error(), Transport: TransportFetch,
					Method: http.MethodGet, Target: displayURL, RequestID: requestID, Agent: agent,
				})
				writeBlockedJSON(w, blockInfoFor(blockreason.DataBudget, sessionCapacityLayer).WithRequestID(requestID), http.StatusServiceUnavailable,
					FetchResponse{URL: displayURL, Agent: agent, Blocked: true, BlockReason: session.ErrCapacity.Error(), Layer: sessionCapacityLayer})
				return
			}
			_, level := adaptiveBlockState(ceeRec, adaptiveScopeForHost(parsed.Hostname()))
			recordAdaptiveUpgrade(log, p.metrics, adaptiveUpgrade{SessionKey: sessionKey, Level: session.EscalationLabel(level), FromAction: "", ToAction: config.ActionBlock, Scanner: adaptiveSessionDeny, ClientIP: clientIP, RequestID: requestID})
			emitFetchReceipt(receipt.EmitOpts{
				ActionID:            receipt.NewActionID(),
				Verdict:             config.ActionBlock,
				Layer:               adaptiveSessionDeny,
				Pattern:             "session escalation level " + session.EscalationLabel(level),
				Transport:           "fetch",
				Method:              http.MethodGet,
				Target:              displayURL,
				RequestID:           requestID,
				Agent:               agent,
				SessionTaintLevel:   fetchTaint.Risk.Level.String(),
				SessionContaminated: fetchTaint.Risk.Contaminated,
				RecentTaintSources:  fetchTaint.Risk.Sources,
				SessionTaskID:       fetchTaint.Task.CurrentTaskID,
				SessionTaskLabel:    fetchTaint.Task.CurrentTaskLabel,
				AuthorityKind:       fetchTaint.Authority.String(),
				TaintDecision:       fetchTaint.Result.Decision.String(),
				TaintDecisionReason: fetchTaint.Result.Reason,
				TaskOverrideApplied: fetchTaint.TaskOverrideApplied,
			})
			writeBlockedJSON(w,
				blockInfoFor(blockreason.EscalationLevel, adaptiveEnforcementLayer).WithRequestID(requestID),
				http.StatusForbidden, FetchResponse{
					URL:         displayURL,
					Agent:       agent,
					Blocked:     true,
					BlockReason: adaptiveBlockDetail(adaptiveAudit{log, clientIP, requestID}, ceeRec, cfg, adaptiveScopeForHost(parsed.Hostname()), adaptiveEnforcementLayer),
					Layer:       adaptiveEnforcementLayer,
				})
			return
		}
	}

	// request_policy runs before the contract gate so a contract allow can
	// never suppress an operation-policy block.
	// The outbound fetch is always a fixed plain GET with pipelock's own
	// headers; the agent's inbound /fetch control-plane headers (Content-Type,
	// X-HTTP-Method-Override) never reach the upstream, so they must not drive
	// request_policy matching. Leave Headers/ContentType unset.
	policyObserved := new(atomic.Bool)
	if rpRes := p.applyRequestPolicy(requestPolicyInput{
		Host:      parsed.Hostname(),
		Method:    http.MethodGet,
		Config:    cfg,
		Path:      parsed.EscapedPath(),
		Query:     parsed.RawQuery,
		BodyRead:  true,
		Transport: TransportFetch,
		Target:    displayURL,
		RequestID: requestID,
		Agent:     agent,
		AuditCtx:  actx,
		Emit: func(opts receipt.EmitOpts) error {
			return p.emitRequestPolicyReceipt(withReceiptConfig(withReceiptShard(opts, selectedReceiptShard), cfg))
		},
	}); rpRes.Block {
		p.metrics.RecordBlocked(parsed.Hostname(), blockLayerRequestPolicy, time.Since(start), agentLabel)
		writeBlockedJSON(w, rpRes.Info.WithRequestID(requestID), http.StatusForbidden, FetchResponse{
			URL:         displayURL,
			Agent:       agent,
			Blocked:     true,
			BlockReason: "blocked by request policy: " + rpRes.Reason,
		})
		return
	} else if rpRes.Observed {
		policyObserved.Store(true)
	}

	killSwitchActive := false
	if p.ks != nil {
		killSwitchActive = p.ks.IsActiveHTTP(r).Active
	}
	gate, gateErr := EvaluateGate(ContractGateInput{
		Loader:           snapshotContractLoader,
		Agent:            policyAgent(r.Context(), agent),
		URL:              targetURL,
		Method:           http.MethodGet,
		EffectiveAction:  scannerVerdictForGate(hasFinding),
		ScannerVerdict:   scannerVerdictForGate(hasFinding),
		ScannerMatched:   hasFinding,
		KillSwitchActive: killSwitchActive,
		Transport:        TransportFetch,
	})
	if gateErr != nil {
		gate = contractEvaluationFailedGate()
	}
	fetchGate = gate
	if gate.Verdict == config.ActionBlock {
		reason := gateBlockReason(gate)
		log.LogBlocked(actx, blockLayerContract, reason)
		p.recordDecision(config.ActionBlock, blockLayerContract, reason, TransportFetch, requestID)
		emitFetchReceipt(withContractReceipt(gate, receipt.EmitOpts{
			ActionID:            actionID,
			Verdict:             config.ActionBlock,
			Layer:               blockLayerContract,
			Pattern:             reason,
			Transport:           TransportFetch,
			Method:              http.MethodGet,
			Target:              displayURL,
			RequestID:           requestID,
			Agent:               agent,
			SessionTaintLevel:   fetchTaint.Risk.Level.String(),
			SessionContaminated: fetchTaint.Risk.Contaminated,
			RecentTaintSources:  fetchTaint.Risk.Sources,
			SessionTaskID:       fetchTaint.Task.CurrentTaskID,
			SessionTaskLabel:    fetchTaint.Task.CurrentTaskLabel,
			AuthorityKind:       fetchTaint.Authority.String(),
			TaintDecision:       fetchTaint.Result.Decision.String(),
			TaintDecisionReason: fetchTaint.Result.Reason,
			TaskOverrideApplied: fetchTaint.TaskOverrideApplied,
		}))
		p.metrics.RecordBlocked(parsed.Hostname(), blockLayerContract, time.Since(start), agentLabel)
		writeGateBlockedJSON(w, gate, http.StatusForbidden, FetchResponse{
			URL:         displayURL,
			Agent:       agent,
			Blocked:     true,
			BlockReason: reason,
		}, requestID)
		return
	}
	if err := p.authorizeForward(r.Context(), authorityRef, authorityCarrierErr, authority.Request{
		Actor:       agent,
		Action:      string(receipt.ActionRead),
		Destination: targetURL,
	}, actx, TransportFetch); err != nil {
		const reason = "authority verification failed"
		p.recordDecision(config.ActionBlock, blockLayerAuthority, reason, TransportFetch, requestID)
		emitFetchReceipt(receipt.EmitOpts{
			ActionID:            actionID,
			Verdict:             config.ActionBlock,
			Layer:               blockLayerAuthority,
			Pattern:             reason,
			Transport:           TransportFetch,
			Method:              http.MethodGet,
			Target:              displayURL,
			RequestID:           requestID,
			Agent:               agent,
			SessionTaintLevel:   fetchTaint.Risk.Level.String(),
			SessionContaminated: fetchTaint.Risk.Contaminated,
			RecentTaintSources:  fetchTaint.Risk.Sources,
			SessionTaskID:       fetchTaint.Task.CurrentTaskID,
			SessionTaskLabel:    fetchTaint.Task.CurrentTaskLabel,
			AuthorityKind:       fetchTaint.Authority.String(),
			TaintDecision:       fetchTaint.Result.Decision.String(),
			TaintDecisionReason: fetchTaint.Result.Reason,
			TaskOverrideApplied: fetchTaint.TaskOverrideApplied,
		})
		p.metrics.RecordBlocked(parsed.Hostname(), blockLayerAuthority, time.Since(start), agentLabel)
		writeBlockedJSON(w,
			blockInfoFor(blockreason.AuthorityMismatch, blockLayerAuthority).WithRequestID(requestID),
			http.StatusForbidden, FetchResponse{
				URL:         displayURL,
				Agent:       agent,
				Blocked:     true,
				BlockReason: "authority verification failed",
			})
		return
	}

	// Fetch the URL - attach clientIP/requestID/agent and resolved agent
	// config/scanner to context for redirect logging and per-agent redirect enforcement.
	ctx := context.WithValue(r.Context(), ctxKeyClientIP, clientIP)
	ctx = context.WithValue(ctx, ctxKeyRequestID, requestID)
	ctx = context.WithValue(ctx, ctxKeyAgent, agent)
	ctx = context.WithValue(ctx, ctxKeyAgentConfig, cfg)
	ctx = context.WithValue(ctx, ctxKeyAgentScanner, sc)
	ctx = context.WithValue(ctx, ctxKeyAgentContractLoader, snapshotContractLoader)
	ctx = context.WithValue(ctx, ctxKeyRedirectTransport, TransportFetch)
	redirectExempt := new(atomic.Bool)
	ctx = context.WithValue(ctx, ctxKeyRedirectNoCleanCredit, redirectExempt)
	ctx = context.WithValue(ctx, ctxKeyRequestPolicyObserved, policyObserved)
	ctx = context.WithValue(ctx, ctxKeyReceiptShard, selectedReceiptShard)
	ctx = context.WithValue(ctx, ctxKeyRedirectSessionRecorder, fetchRec)
	if fetchAirlockSess != nil {
		ctx = context.WithValue(ctx, ctxKeyRedirectAirlockSession, fetchAirlockSess.key)
	}
	ctx = withAllowedSSRFDialScanSnapshot(ctx, sc, parsed.Hostname(), effectiveURLPort(parsed), result)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		log.LogError(actx, err)
		writeJSON(w, http.StatusInternalServerError, FetchResponse{
			URL:   displayURL,
			Agent: agent,
			Error: fmt.Sprintf("creating request: %v", err),
		})
		return
	}
	req = req.WithContext(context.WithValue(req.Context(), ctxKeyEnvelopeEmitter, envelopeEmitterSnapshot{emitter: envEmitter}))

	req.Header.Set("User-Agent", cfg.FetchProxy.UserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,text/plain,*/*;q=0.8")

	// Inject mediation envelope (and attach RFC 9421 signature when
	// the envelope emitter has a signer) before forwarding on the
	// allow path. The fetch handler only builds GET requests
	// internally - there is no request body to sign over, so
	// InjectAndSign is called with body=nil and the signer drops
	// content-digest from the declared component list.
	if envEmitter != nil {
		policyHash := envelope.PolicyHashFromHex(cfg.CanonicalPolicyHash())
		if envErr := envEmitter.InjectAndSign(req, nil, envelope.BuildOpts{
			ActionID:      actionID,
			Action:        string(receipt.ActionRead),
			Verdict:       config.ActionAllow,
			SideEffect:    string(receipt.SideEffectExternalRead),
			Actor:         agent,
			ActorAuth:     id.Auth,
			SessionTaint:  fetchTaint.Risk.Level.String(),
			TaskID:        fetchTaint.Task.CurrentTaskID,
			AuthorityKind: fetchTaint.Authority.String(),
			PolicyHash:    policyHash,
		}); envErr != nil {
			blockedErr := newEnvelopeBlockedRequest(envErr)
			log.LogBlocked(actx, blockedErr.layer, blockedErr.detail)
			p.recordDecision(config.ActionBlock, blockedErr.layer, blockedErr.reason, "fetch", requestID)
			emitFetchReceipt(receipt.EmitOpts{
				ActionID:            actionID,
				Verdict:             config.ActionBlock,
				Layer:               blockedErr.layer,
				Pattern:             blockedErr.decisivePattern(),
				Transport:           "fetch",
				Method:              http.MethodGet,
				Target:              displayURL,
				RequestID:           requestID,
				Agent:               agent,
				SessionTaintLevel:   fetchTaint.Risk.Level.String(),
				SessionContaminated: fetchTaint.Risk.Contaminated,
				RecentTaintSources:  fetchTaint.Risk.Sources,
				SessionTaskID:       fetchTaint.Task.CurrentTaskID,
				SessionTaskLabel:    fetchTaint.Task.CurrentTaskLabel,
				AuthorityKind:       fetchTaint.Authority.String(),
				TaintDecision:       fetchTaint.Result.Decision.String(),
				TaintDecisionReason: fetchTaint.Result.Reason,
				TaskOverrideApplied: fetchTaint.TaskOverrideApplied,
			})
			p.metrics.RecordBlocked(parsed.Hostname(), blockedErr.layer, time.Since(start), agentLabel)
			writeBlockedJSON(w,
				blockInfoFor(blockreason.OutboundEnvelopeFailed, blockedErr.layer).WithRequestID(requestID),
				http.StatusForbidden, FetchResponse{
					URL:         displayURL,
					Agent:       agent,
					Blocked:     true,
					BlockReason: blockedErr.reason,
				})
			return
		}
	}

	// Build the allow receipt once, before egress, so require_receipts can
	// fail closed BEFORE the fetch leaves the proxy (parity with forward /
	// CONNECT / WebSocket / MCP). Every field here is request-side, so the
	// pre-egress receipt is identical to the terminal one below; the terminal
	// emit is skipped when require_receipts is on to avoid a duplicate.
	if evidence != nil && evidence.failed {
		log.LogBlocked(actx, blockLayerReceiptEmission, receiptEmissionBlockReason)
		p.metrics.RecordBlocked(parsed.Hostname(), blockLayerReceiptEmission, time.Since(start), agentLabel)
		writeBlockedJSON(w, blockInfoFor(blockreason.ReceiptEmissionFailed, blockLayerReceiptEmission).WithRequestID(requestID), http.StatusForbidden, FetchResponse{URL: displayURL, Agent: agent, Blocked: true, BlockReason: receiptEmissionBlockReason})
		return
	}
	fetchAllowReceipt := withReceiptShard(receipt.EmitOpts{
		ActionID:            actionID,
		Verdict:             fetchReceiptVerdict,
		Layer:               fetchReceiptLayer,
		Pattern:             fetchReceiptPattern,
		Transport:           "fetch",
		Method:              http.MethodGet,
		Target:              displayURL,
		RequestID:           requestID,
		Agent:               agent,
		SessionTaintLevel:   fetchTaint.Risk.Level.String(),
		SessionContaminated: fetchTaint.Risk.Contaminated,
		RecentTaintSources:  fetchTaint.Risk.Sources,
		SessionTaskID:       fetchTaint.Task.CurrentTaskID,
		SessionTaskLabel:    fetchTaint.Task.CurrentTaskLabel,
		AuthorityKind:       fetchTaint.Authority.String(),
		TaintDecision:       fetchTaint.Result.Decision.String(),
		TaintDecisionReason: fetchTaint.Result.Reason,
		TaskOverrideApplied: fetchTaint.TaskOverrideApplied,
	}, selectedReceiptShard)
	if fetchGate.HasContractContext() {
		fetchAllowReceipt = withContractReceipt(fetchGate, fetchAllowReceipt)
	}
	if p.legacyReceiptsRequired(cfg) {
		if rcptErr := p.emitRequiredReceipt(withReceiptConfig(fetchAllowReceipt, cfg)); rcptErr != nil {
			blockedErr := newReceiptEmissionBlockedRequest(rcptErr)
			log.LogBlocked(actx, blockedErr.layer, blockedErr.detail)
			p.metrics.RecordBlocked(parsed.Hostname(), blockedErr.layer, time.Since(start), agentLabel)
			writeBlockedJSON(w,
				blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(requestID),
				http.StatusForbidden, FetchResponse{
					URL:         displayURL,
					Agent:       agent,
					Blocked:     true,
					BlockReason: blockedErr.reason,
				})
			return
		}
		blockreason.SetRecordedReceipt(w.Header(), fetchAllowReceipt.ActionID)
	}
	outcomeStatus := "unknown"
	outcomeReason := "incomplete"
	// Count decoded source bytes before shield rewriting or text extraction.
	// -1 signs bytes=unknown on paths that end before the body is read.
	capturedBytes := int64(-1)
	defer func() {
		aborted := recover()
		// A policy denial describes withheld upstream content, even if its
		// diagnostic response could not be delivered. Other failures are
		// observations, not claims of retrospective prevention.
		verdict := config.ActionAllow
		if delivery.Header().Get(blockreason.HeaderReason) != "" {
			verdict = config.ActionBlock
		} else if outcomeReason != "complete" && outcomeReason != httpstream.Cancelled {
			verdict = config.ActionWarn
		}
		var flushErr error
		if aborted == nil && (p.legacyReceiptsRequired(cfg) || selectedReceiptShard.NativeLease != nil) {
			flushErr = flushResponseBeforeOutcome(w, r, cfg)
			if flushErr != nil && outcomeReasonClaimsDelivery(outcomeReason, verdict) {
				delivery.err = flushErr
			}
			// The response is flushed, so only receipt work is left.
			httpstream.BeginReceiptTail(r.Context())
		}
		if delivery.err != nil && outcomeReasonClaimsDelivery(outcomeReason, verdict) {
			verdict = config.ActionWarn
			outcomeReason = "delivery_error"
		}
		opts := fetchAllowReceipt
		opts.Verdict = verdict
		// bytes= keeps its existing meaning, the upstream body size. The size
		// written to the client is a separate key so receipt consumers that
		// read bytes= see the same unit before and after this field existed.
		pattern := receiptOutcomePattern(outcomeStatus, capturedBytes, outcomeReason) + " delivered_bytes=" + strconv.FormatInt(delivery.bytes, 10)
		p.emitOutcomeReceiptWithPattern(cfg, opts, pattern)
		if aborted != nil {
			panic(aborted)
		}
		_ = httpstream.Abort(r.Context(), flushErr)
	}()

	responseencoding.RequestIdentity(req.Header)
	fetchAttempted = true
	req, fetchReceipt := p.startFetchReceiptEffects(req, cfg, fetchAllowReceipt)
	resp, err := evidence.do(p.client, req)
	deliveredFrom := fetchAllowReceipt
	if fetchReceipt != nil {
		deliveredFrom = fetchReceipt.opts
	}
	if err != nil {
		if refuseReceiptCapacity(w, err, activity) {
			outcomeStatus = strconv.Itoa(http.StatusServiceUnavailable)
			outcomeReason = nativeCapacityStopReason
			return
		}
		var ssrfErr *ssrfDialBlockError
		if errors.As(err, &ssrfErr) {
			log.LogBlocked(actx, scanner.ScannerSSRF, ssrfErr.logDetail())
			p.metrics.RecordBlocked(parsed.Hostname(), scanner.ScannerSSRF, time.Since(start), agentLabel)
			emitFetchReceipt(receipt.EmitOpts{
				ActionID:            actionID,
				Verdict:             config.ActionBlock,
				Layer:               scanner.ScannerSSRF,
				Pattern:             string(ssrfErr.reason),
				Transport:           "fetch",
				Method:              http.MethodGet,
				Target:              displayURL,
				RequestID:           requestID,
				Agent:               agent,
				SessionTaintLevel:   fetchTaint.Risk.Level.String(),
				SessionContaminated: fetchTaint.Risk.Contaminated,
				RecentTaintSources:  fetchTaint.Risk.Sources,
				SessionTaskID:       fetchTaint.Task.CurrentTaskID,
				SessionTaskLabel:    fetchTaint.Task.CurrentTaskLabel,
				AuthorityKind:       fetchTaint.Authority.String(),
				TaintDecision:       fetchTaint.Result.Decision.String(),
				TaintDecisionReason: fetchTaint.Result.Reason,
				TaskOverrideApplied: fetchTaint.TaskOverrideApplied,
			})
			writeBlockedJSON(w,
				ssrfErr.blockInfo().WithRequestID(requestID),
				http.StatusForbidden, FetchResponse{
					URL:         displayURL,
					Agent:       agent,
					Blocked:     true,
					BlockReason: string(ssrfErr.reason),
				})
			outcomeStatus = strconv.Itoa(http.StatusForbidden)
			outcomeReason = string(ssrfErr.reason)
			return
		}
		// Detect fail-closed blocks from CheckRedirect and report them as blocked.
		if blockedErr, ok := blockedRequestErrorFrom(err); ok {
			blockedErr.logAudit(log, actx)
			p.metrics.RecordBlocked(parsed.Hostname(), blockedErr.layer, time.Since(start), agentLabel)
			redirectTaint := fetchTaint
			if blockedErr.taint != nil {
				redirectTaint = *blockedErr.taint
			}
			resp := FetchResponse{
				URL:         displayURL,
				Agent:       agent,
				Blocked:     true,
				BlockReason: blockedErr.reason,
			}
			if cfg.ExplainBlocksEnabled() {
				resp.Hint = redirectBlockHint(blockedErr)
			}
			if blockedErr.hint != "" {
				w.Header().Set("X-Pipelock-Hint", blockedErr.hint)
				resp.BlockReason += "; " + blockedErr.hint
				resp.Hint = blockedErr.hint
			}
			emitFetchReceipt(receipt.EmitOpts{
				ActionID:            actionID,
				Verdict:             config.ActionBlock,
				Layer:               blockedErr.layer,
				Pattern:             blockedErr.decisivePattern(),
				Transport:           "fetch",
				Method:              http.MethodGet,
				Target:              redirectReceiptTarget(blockedErr, displayURL),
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
			})
			writeBlockedJSON(w,
				redirectBlockedInfo(blockedErr).WithRequestID(requestID),
				http.StatusForbidden, resp)
			outcomeStatus = strconv.Itoa(http.StatusForbidden)
			outcomeReason = blockedErr.layer
			return
		}
		logRequestFailure(r.Context(), log, actx, err)
		if requestClientCanceled(r.Context()) {
			if !p.legacyReceiptsRequired(cfg) && !p.v3ReceiptsEnabled() {
				emitFetchReceipt(fetchAllowReceipt)
			}
			writeClientCanceledFetch(w, displayURL, agent)
			outcomeStatus = strconv.Itoa(http.StatusServiceUnavailable)
			outcomeReason = httpstream.Cancelled
			return
		}
		if fetchReceipt != nil && fetchReceipt.admissionID != "" {
			blockreason.SetRecordedReceipt(w.Header(), fetchReceipt.admissionID)
		}
		writeJSON(w, http.StatusBadGateway, FetchResponse{
			URL:   displayURL,
			Agent: agent,
			Error: egressDialErrorMessage(err, fmt.Sprintf("fetch failed: %v", err)),
		})
		outcomeStatus = strconv.Itoa(http.StatusBadGateway)
		outcomeReason = "fetch_failed"
		return
	}
	refusalBoundary = boundaryDownstreamDelivery
	defer func() { safeClose(resp.Body, "resp.Body", p.logger) }()

	// Decode supported single-layer encodings before the existing decoded-body
	// size limit and scanners. Unsupported, stacked, and malformed encodings
	// remain fail-closed instead of reaching readability as opaque bytes.
	if err := responseencoding.DecodeResponse(resp); err != nil {
		log.LogBlocked(actx, responseScanLayer, "compressed response cannot be scanned")
		p.metrics.RecordBlocked(parsed.Hostname(), responseScanLayer, time.Since(start), agentLabel)
		emitFetchReceipt(receipt.EmitOpts{
			ActionID:  actionID,
			Verdict:   config.ActionBlock,
			Layer:     responseScanLayer,
			Pattern:   "compressed_response",
			Transport: "fetch",
			Method:    http.MethodGet,
			Target:    displayURL,
			RequestID: requestID,
			Agent:     agent,
		})
		writeBlockedJSON(w,
			blockInfoFor(blockreason.CompressedResponse, responseScanLayer).WithRequestID(requestID),
			http.StatusForbidden, FetchResponse{
				URL:         displayURL,
				Agent:       agent,
				Blocked:     true,
				BlockReason: "compressed response cannot be scanned",
			})
		outcomeStatus = strconv.Itoa(http.StatusForbidden)
		outcomeReason = "compressed_response"
		return
	}

	var responseFindingKinds []session.HostileFindingKind
	responseTaintType := responseTaintContentType(resp.Header)
	observeResponseFindings, releaseResponseExposure := httpResponseFindingObserver(fetchRec, cfg, resp.Request.URL.String(), responseTaintType, "fetch_response")
	observeResponseFindings(nil)
	exposureHolds.add(releaseResponseExposure)
	defer func() { observeResponseFindings(responseFindingKinds) }()

	// Limit response body size: use the tighter of max_response_mb and the
	// remaining per-agent byte budget, so oversized responses are blocked
	// at read time rather than after the full body has been consumed.
	configMaxBytes := p.responseScanBodyLimit(cfg)
	maxBytes := configMaxBytes
	remaining := resolved.Budget.RemainingBytes()
	if remaining >= 0 && remaining < maxBytes {
		maxBytes = remaining
	}
	var memory responseLease
	defer memory.release()
	body, err := p.sizeExemptScanBudget.readResponse(r.Context(), resp, maxBytes, cfg, &memory)
	if errors.Is(err, errResponseMemory) {
		log.LogBlocked(actx, responseMemoryLayer, responseMemoryReason)
		p.metrics.RecordBlocked(parsed.Hostname(), responseMemoryLayer, time.Since(start), agentLabel)
		emitFetchReceipt(receipt.EmitOpts{ActionID: actionID, Verdict: config.ActionBlock, Layer: responseMemoryLayer, Pattern: responseMemoryReason, Transport: "fetch", Method: r.Method, Target: displayURL, RequestID: requestID, Agent: agent})
		info := responseMemoryInfo(r.Method).WithRequestID(requestID)
		writeBlockedJSON(w, info, http.StatusServiceUnavailable, FetchResponse{URL: displayURL, Agent: agent, Blocked: true, BlockReason: responseMemoryReason})
		outcomeStatus = strconv.Itoa(http.StatusServiceUnavailable)
		outcomeReason = responseMemoryLayer
		return
	}
	capturedBytes = int64(len(body))
	if err != nil {
		logRequestFailure(r.Context(), log, actx, err)
		if requestClientCanceled(r.Context()) {
			if !p.legacyReceiptsRequired(cfg) && !p.v3ReceiptsEnabled() {
				emitFetchReceipt(fetchAllowReceipt)
			}
			writeClientCanceledFetch(w, displayURL, agent)
			outcomeStatus = strconv.Itoa(resp.StatusCode)
			capturedBytes = -1
			outcomeReason = httpstream.Cancelled
			return
		}
		if fetchReceipt != nil && fetchReceipt.admissionID != "" {
			blockreason.SetRecordedReceipt(w.Header(), fetchReceipt.admissionID)
		}
		writeJSON(w, http.StatusBadGateway, FetchResponse{
			URL:   displayURL,
			Agent: agent,
			Error: fmt.Sprintf("reading response: %v", err),
		})
		outcomeStatus = strconv.Itoa(http.StatusBadGateway)
		outcomeReason = "response_read_error"
		return
	}
	if int64(len(body)) > maxBytes {
		// Determine which limit was the actual constraint.
		if remaining < 0 || configMaxBytes <= remaining {
			// Config max_response_mb was the limiter, not budget.
			// Return 502 (response too large) without recording against budget.
			reason := responseSizeObservedBlockReason(parsed.Hostname(), int64(len(body)), configMaxBytes, "fetch_proxy.max_response_mb", false, false)
			log.LogBlocked(actx, "response_size", reason)
			p.metrics.RecordBlocked(parsed.Hostname(), "response_size", time.Since(start), agentLabel)
			emitFetchReceipt(receipt.EmitOpts{
				ActionID:  actionID,
				Verdict:   config.ActionBlock,
				Layer:     "response_size",
				Pattern:   reason,
				Transport: "fetch",
				Method:    http.MethodGet,
				Target:    displayURL,
				RequestID: requestID,
				Agent:     agent,
			})
			writeBlockedJSON(w,
				blockInfoFor(blockreason.ResponseSize, "response_size").WithRequestID(requestID),
				http.StatusBadGateway, FetchResponse{
					URL:         displayURL,
					Agent:       agent,
					Blocked:     true,
					BlockReason: reason,
				})
			outcomeStatus = strconv.Itoa(http.StatusBadGateway)
			outcomeReason = "response_size"
			return
		}
		// Budget was the limiter: return 429.
		reason := fmt.Sprintf("response size %d exceeds byte budget %d", len(body), maxBytes)
		log.LogBlocked(actx, "budget", reason)
		p.metrics.RecordBlocked(parsed.Hostname(), "budget", time.Since(start), agentLabel)
		_ = resolved.Budget.RecordBytes(int64(len(body)))
		emitFetchReceipt(receipt.EmitOpts{
			ActionID:  actionID,
			Verdict:   config.ActionBlock,
			Layer:     "budget",
			Pattern:   reason,
			Transport: "fetch",
			Method:    http.MethodGet,
			Target:    displayURL,
			RequestID: requestID,
			Agent:     agent,
		})
		writeBlockedJSON(w,
			blockInfoFor(blockreason.DataBudget, "budget").WithRequestID(requestID),
			http.StatusTooManyRequests, FetchResponse{
				URL:         displayURL,
				Agent:       agent,
				Blocked:     true,
				BlockReason: reason,
			})
		outcomeStatus = strconv.Itoa(http.StatusTooManyRequests)

		outcomeReason = "budget"
		return
	}

	contentType := responseContentType(resp.Header)
	var preShieldScan *fetchResponseScan
	scanOriginal := func(original []byte, headers http.Header) *scanner.ResponseScanResult {
		if !sc.ResponseScanningEnabled() {
			return nil
		}
		scanned := scanFetchBeforeShield(r.Context(), sc, cfg, original, headers, resp.Request.URL)
		preShieldScan = &scanned
		return &scanned.result
	}

	// Browser Shield: strip fingerprinting, extension probing, and agent traps
	// before the content reaches readability extraction and response scanning.
	// Use the final response origin (after redirects), not the original request
	// URL. An exempt origin that 302s to a non-exempt host must still be shielded.
	shieldHost := resp.Request.URL.Hostname()
	shieldBlocked := p.blockShieldPartialResponse(resp, body, shieldHost, cfg, actx)
	var shieldSummary *receipt.ShieldSummary
	svgShielded := false
	if shieldBlocked == nil {
		body, shieldSummary, svgShielded, shieldBlocked = p.applyShieldResponse(body, contentType, resp.Header, cfg, shieldResponseContext{status: resp.StatusCode, requestContext: r.Context(), scanOriginal: scanOriginal, hostname: shieldHost, actx: actx, clientIP: clientIP, requestID: requestID, transport: TransportFetch, parentActionID: actionID, shard: selectedReceiptShard})
	}
	if shieldBlocked != nil {
		reason := shieldBlocked.reason
		p.metrics.RecordBlocked(shieldHost, shieldBlocked.info.Layer, time.Since(start), agentLabel)
		emitFetchReceipt(receipt.EmitOpts{
			ActionID:  actionID,
			Verdict:   config.ActionBlock,
			Layer:     shieldBlocked.info.Layer,
			Pattern:   reason,
			Transport: "fetch",
			Method:    http.MethodGet,
			Target:    displayURL,
			RequestID: requestID,
			Agent:     agent,
		})
		writeBlockedJSON(w,
			shieldBlocked.info.WithRequestID(requestID),
			shieldBlocked.status, FetchResponse{
				URL: displayURL, Agent: agent, Blocked: true,
				BlockReason: reason,
			})
		outcomeStatus = strconv.Itoa(shieldBlocked.status)

		outcomeReason = shieldBlocked.info.Layer
		return
	}
	contentType = responseContentType(resp.Header)

	// Media policy on fetched responses. Runs after shield so HTML passes
	// through unchanged and image/audio/video responses get transport-
	// agnostic enforcement. Blocks yield a structured FetchResponse so the
	// client sees the policy reason, not a generic 403.
	mediaVerdict := applyMediaPolicy(cfg, contentType, body, mediaPolicyOptions{svgShielded: svgShielded, headers: resp.Header, host: shieldHost})
	mediaVerdict = refusePartialMediaRewrite(resp.StatusCode, mediaVerdict)
	logMediaExposureIfPresent(log, actx, mediaVerdict, "fetch")
	if mediaVerdict.Blocked {
		log.LogBlocked(actx, "media_policy", mediaVerdict.BlockReason)
		p.metrics.RecordBlocked(parsed.Hostname(), "media_policy", time.Since(start), agentLabel)
		// Terminal block receipt. Reuse the request's actionID so this
		// receipt correlates with the allow envelope that was injected
		// on the outbound request. Without this emit, a response-side
		// media deny would leave the envelope/receipt pair half-closed
		// and break downstream causality reconstruction.
		emitFetchReceipt(receipt.EmitOpts{
			ActionID:  actionID,
			Verdict:   config.ActionBlock,
			Layer:     "media_policy",
			Pattern:   mediaVerdict.BlockReason,
			Transport: "fetch",
			Method:    http.MethodGet,
			Target:    displayURL,
			RequestID: requestID,
			Agent:     agent,
		})
		writeBlockedJSON(w,
			blockInfoFor(blockreason.MediaPolicy, "").WithRequestID(requestID),
			http.StatusForbidden, FetchResponse{
				URL: displayURL, Agent: agent, Blocked: true,
				BlockReason: mediaVerdict.BlockReason,
			})
		outcomeStatus = strconv.Itoa(http.StatusForbidden)

		outcomeReason = "media_policy"
		return
	}
	if mediaVerdict.Relabeled != "" || (mediaVerdict.StripResult != nil && mediaVerdict.StripResult.Changed()) {
		evidence := mediaRewriteReceipt(withReceiptShard(receipt.EmitOpts{ParentActionID: actionID, Transport: TransportFetch, Method: http.MethodGet, Target: displayURL, RequestID: requestID, Agent: agent}, selectedReceiptShard))
		if cfg.FlightRecorder.RequireReceipts {
			if err := p.confirmResponseDecision(cfg, evidence, r.Context()); err != nil {
				p.logResponseReceiptBlock(log, actx, err, TransportFetch)
				writeBlockedJSON(w, blockInfoFor(blockreason.ResponseReceiptFailed, receiptEmissionFailedLayer).WithRequestID(requestID), http.StatusForbidden, FetchResponse{URL: displayURL, Agent: agent, Blocked: true, BlockReason: receiptEmissionBlockReason})
				outcomeStatus, outcomeReason = strconv.Itoa(http.StatusForbidden), receiptEmissionFailedLayer
				return
			}
		} else {
			collectReceiptResponseEvidence(evidence, []context.Context{r.Context()})
		}
	}
	applyRelabeledContentType(resp.Header, mediaVerdict)
	if mediaVerdict.Relabeled != "" && !mediaVerdict.Blocked {
		// The fetch contract publishes contentType in its JSON, not the header.
		contentType = mediaVerdict.Relabeled
	}
	if mediaVerdict.StripResult != nil && mediaVerdict.StripResult.Changed() {
		body = mediaVerdict.Body
	}
	surface := deriveFetchResponse(r.Context(), body, contentType, resp.Request.URL)
	content, title := surface.content, surface.title
	if surface.extractionErr != nil {
		log.LogAnomaly(actx, "", fmt.Sprintf("readability extraction failed: %v", surface.extractionErr), 0.3)
	}
	finalHost := resp.Request.URL.Hostname()
	finalResponseURL := resp.Request.URL.String()
	_, responseLevel := adaptiveBlockState(fetchRec, adaptiveScopeForHost(finalHost))
	responseScanExempt := isResponseScanExempt(finalHost, cfg.ResponseScanning.ExemptDomains)
	if sc.ResponseScanningEnabled() && responseScanExempt {
		log.LogResponseScanExempt(actx, finalHost)
		p.metrics.RecordResponseScanExempt(ExemptReasonDomain, TransportFetch)
	}
	scanned := fetchResponseScan{}
	if sc.ResponseScanningEnabled() {
		scanned = scanFetchResponse(r.Context(), sc, cfg, surface, finalResponseURL)
		if preShieldScan != nil {
			scanned.result = retainShieldScan(&preShieldScan.result, scanned.result, []byte(content))
			hidden := scanner.ResponseScanResult{Clean: true}
			if scanned.hidden != nil {
				hidden = *scanned.hidden
			}
			hidden = retainShieldScan(preShieldScan.hidden, hidden, nil)
			scanned.hidden = &hidden
		}
	}
	hiddenScanResult := scanned.hidden
	hiddenInjectionFound := hiddenScanResult != nil && !hiddenScanResult.Clean && !hiddenScanResult.Failed()

	// Fail-closed: if hidden injection was detected in comments/data-scripts/
	// style/hidden elements but readability failed to strip them, block rather
	// than delivering raw HTML with embedded injection. The pre-scan's
	// TransformedContent cannot map back to the full HTML (it operates on
	// concatenated fragments), so strip cannot function here.
	if hiddenInjectionFound && !surface.readabilityOK {
		responseFindingKinds = session.MergeFindingKinds(responseFindingKinds, responseScanFindingKinds(*hiddenScanResult))
		observeResponseFindings(responseFindingKinds)
		// Preserve scoring and named audit/receipt evidence when readability
		// cannot produce a deliverable representation. Discard strip output:
		// hidden-fragment offsets do not address the full HTML.
		recordSuppressedResponseScanExempts(p.metrics, hiddenScanResult.SuppressedMatches, TransportFetch)
		recordDroppedResponseScanMatches(p.metrics, log, actx, hiddenScanResult.SuppressedMatches, TransportFetch)
		recordObservedCoreResponseMatches(p.metrics, log, actx, hiddenScanResult.ObservedCoreMatches, TransportFetch)
		p.filterAndActOnResponseScan(responseScanContext{
			requestContext: r.Context(),
			shard:          selectedReceiptShard,
			writer:         w,
			result:         *hiddenScanResult,
			content:        content,
			displayURL:     displayURL,
			responseURL:    finalResponseURL,
			agent:          agent,
			actorAuth:      id.Auth,
			clientIP:       clientIP,
			requestID:      requestID,
			actionID:       actionID,
			scanner:        sc,
			config:         cfg,
			logger:         log,
			sessionLevel:   responseLevel,
			exempt:         responseScanExempt,
			refusing:       true,
		})
		patternNames := make([]string, len(hiddenScanResult.Matches))
		for i, match := range hiddenScanResult.Matches {
			patternNames[i] = match.PatternName
		}
		reason := "hidden injection detected and readability extraction failed (fail-closed): " + strings.Join(patternNames, ", ")
		log.LogBlocked(actx, responseScanLayer, reason)
		p.metrics.RecordBlocked(parsed.Hostname(), responseScanLayer, time.Since(start), agentLabel)
		emitFetchReceipt(receipt.EmitOpts{
			ActionID:  actionID,
			Verdict:   config.ActionBlock,
			Layer:     responseScanLayer,
			Pattern:   reason,
			Transport: "fetch",
			Method:    http.MethodGet,
			Target:    displayURL,
			RequestID: requestID,
			Agent:     agent,
		})
		writeBlockedJSON(w,
			blockInfoFor(blockreason.PromptInjection, "").WithRequestID(requestID),
			http.StatusForbidden,
			FetchResponse{URL: displayURL, Agent: agent, Blocked: true, BlockReason: reason})
		outcomeStatus = strconv.Itoa(http.StatusForbidden)

		outcomeReason = responseScanLayer
		return
	}

	// Response scanning: check extracted content for prompt injection.
	// Exempt domains are still scanned for visibility (findings logged as warn)
	// but adaptive scoring is skipped and actions are not upgraded.
	if sc.ResponseScanningEnabled() {
		scanResult := scanned.result
		recordSuppressedResponseScanExempts(p.metrics, scanResult.SuppressedMatches, TransportFetch)
		recordDroppedResponseScanMatches(p.metrics, log, actx, scanResult.SuppressedMatches, TransportFetch)
		recordObservedCoreResponseMatches(p.metrics, log, actx, scanResult.ObservedCoreMatches, TransportFetch)
		if !scanResult.Clean && !scanResult.Failed() {
			responseFindingKinds = session.MergeFindingKinds(responseFindingKinds, responseScanFindingKinds(scanResult))
			observeResponseFindings(responseFindingKinds)
		}

		// Capture observer: record response scan verdict for policy replay.
		respAction := sc.ResponseAction()
		if responseScanExempt {
			respAction = config.ActionWarn
		}
		if scanResult.Clean {
			respAction = config.ActionAllow
		} else if scanResult.Failed() || (respAction == config.ActionStrip && scanResult.TransformedContent == "") {
			// An incomplete scan is a fail-closed runtime error, not a
			// response-scanning match. Keep replay/capture from presenting it
			// as a warn/allow verdict.
			respAction = config.ActionBlock
		}
		respAction = responseCaptureAction(scanResult, respAction)
		p.captureObs.ObserveResponseVerdict(r.Context(), &capture.ResponseVerdictRecord{
			Subsurface:        "response_fetch",
			Transport:         "fetch",
			SessionID:         captureSessionKey(agent, clientIP),
			SessionIDOriginal: captureSessionKeyOriginal(agent, clientIP),
			RequestID:         requestID,
			ConfigHash:        cfg.CanonicalPolicyHash(),
			Agent:             agent,
			Profile:           id.Profile,
			ActionClass:       captureHTTPActionClass(http.MethodGet),
			Request:           capture.CaptureRequest{Method: r.Method, URL: displayURL},
			TransformKind:     capture.TransformReadability,
			RawFindings:       responseCaptureFindings(scanResult, respAction),
			EffectiveFindings: responseCaptureFindings(scanResult, respAction),
			EffectiveAction:   respAction,
			Outcome:           captureOutcome(respAction, scanResult.Clean && len(scanResult.WarnedMatches) == 0),
		})

		// Use live escalation level so mid-request CEE escalations are reflected.
		// Exempt domains: scan for visibility but pin to warn, no adaptive scoring.
		_, responseLevel = adaptiveBlockState(fetchRec, adaptiveScopeForHost(finalHost))
		blocked, newContent, found, scanFailureLayer := p.filterAndActOnResponseScan(responseScanContext{
			requestContext: r.Context(),
			shard:          selectedReceiptShard,
			writer:         w,
			result:         scanResult,
			content:        content,
			displayURL:     displayURL,
			responseURL:    finalResponseURL,
			agent:          agent,
			actorAuth:      id.Auth,
			clientIP:       clientIP,
			requestID:      requestID,
			actionID:       actionID,
			scanner:        sc,
			config:         cfg,
			logger:         log,
			sessionLevel:   responseLevel,
			exempt:         responseScanExempt,
		})
		if found {
			hasFinding = true
		}
		if blocked {
			outcomeLayer := responseScanLayer
			outcomeCode := http.StatusForbidden
			if scanFailureLayer != "" {
				outcomeLayer = scanFailureLayer
				if scanFailureLayer == "response_scan_error" {
					outcomeCode = http.StatusServiceUnavailable
				}
			}
			p.metrics.RecordBlocked(parsed.Hostname(), outcomeLayer, time.Since(start), agentLabel)
			outcomeStatus = strconv.Itoa(outcomeCode)

			outcomeReason = outcomeLayer
			return
		}
		content = newContent
	}

	// Deferred RecordClean: apply score decay only when no finding was detected
	// during the entire fetch lifecycle (URL, header DLP, CEE, response scan).
	// This ensures warn/near-miss findings do not inadvertently decay score.
	// Neutral URL results (including capacity and infrastructure warnings) neither
	// raise the score nor earn clean credit, even when the response is benign.
	if fetchRec != nil && cfg.AdaptiveEnforcement.Enabled && !hasFinding && !result.IsAdaptiveNeutral() && !redirectExempt.Load() && !policyObserved.Load() {
		fetchScope := adaptiveScopeForHost(finalHost)
		recordCleanForAdaptiveScope(fetchRec, fetchScope, &cfg.AdaptiveEnforcement, sc.ResponseScanningEnabled() && !responseScanExempt, adaptiveRecoveryContext{
			assessment: scanned.result.RecoveryAssessment(),
			sessionKey: sessionKeyFor(cfg, agent, clientIP, id.Auth),
			scope:      fetchScope,
			reason:     adaptiveRecoveryClean,
			clientIP:   clientIP,
			requestID:  requestID,
			logger:     log,
			metrics:    p.metrics,
		})
	}

	// Record response size for per-domain data budget tracking
	sc.RecordRequest(strings.ToLower(parsed.Hostname()), len(body))

	// Record response bytes against the per-agent byte budget. Oversize
	// responses are already blocked during the read phase above, so this
	// records the actual bytes consumed for successful responses.
	_ = resolved.Budget.RecordBytes(int64(len(body)))

	duration := time.Since(start)
	p.metrics.RecordAllowed(duration, agentLabel)
	// fetchAllowReceipt was built (and, under require_receipts, already
	// emitted before egress) above. Emit it here only in the best-effort
	// path; require_receipts mode has the pre-egress emit as its single
	// authoritative allow receipt.
	if !p.legacyReceiptsRequired(cfg) {
		emitFetchReceipt(fetchAllowReceipt)
	}
	log.LogAllowed(actx, resp.StatusCode, len(body), duration)

	shieldRewrite := shieldRewriteHeaderValue(shieldSummary)
	setShieldRewriteHeader(w.Header(), shieldSummary)
	deliveredFrom.Shield = shieldSummary
	w, finishReceiptDelivery := p.startReceiptDelivery(w, r, cfg, deliveredFrom)
	defer finishReceiptDelivery()
	if delivery, ok := w.(*v3DeliveryWriter); ok {
		delivery.activity = activity
		delivery.auditContext = actx
		delivery.auditLogger = log
		if fetchReceipt != nil {
			delivery.admissionID = fetchReceipt.admissionID
		}
	}
	writeErr := encodeJSON(memory.deliver(w, r, cfg), http.StatusOK, FetchResponse{
		URL:           displayURL,
		Agent:         agent,
		StatusCode:    resp.StatusCode,
		ContentType:   contentType,
		Title:         title,
		Content:       content,
		Blocked:       false,
		ShieldRewrite: shieldRewrite,
	})
	// Delivery can still be refused, so the allow is counted after it.
	activity.finish(config.ActionAllow)
	outcomeStatus = strconv.Itoa(resp.StatusCode)

	outcomeReason = "complete"
	if writeErr != nil {
		log.LogError(actx, writeErr)
		delivery.err = writeErr
	}
}

func recordSuppressedResponseScanExempts(m *metrics.Metrics, matches []scanner.ResponseMatch, transport string) {
	for range matches {
		m.RecordResponseScanExempt(ExemptReasonSuppress, transport)
	}
}

// recordDroppedResponseScanMatches records only pattern metadata for findings
// deliberately suppressed by policy. It is observational: nil dependencies are
// accepted and the response verdict has already been decided by the caller.
func recordDroppedResponseScanMatches(m *metrics.Metrics, log *audit.Logger, actx audit.LogContext, matches []scanner.ResponseMatch, surface string) {
	for _, match := range matches {
		if log != nil {
			log.LogResponseScanSuppressed(actx, match.PatternName, surface, "suppressed")
		}
		m.RecordResponseSuppressedMatch(match.PatternName, surface, "suppressed")
	}
}

// ExemptReasonCoreObserved labels evidence for a core-floor finding that an
// operator's declared exception downgraded from block to observe. It is
// deliberately NOT ExemptReasonSuppress: ordinary suppression cannot reach the
// immutable floor at all, so an auditor must be able to separate the two
// without reading config.
const ExemptReasonCoreObserved = "core_observed"

// recordObservedCoreResponseMatches emits evidence for every core-floor finding
// withheld from blocking by a declared exception. The scan ran and matched;
// this is the record that it did, and that an operator accepted it. Like its
// suppression sibling it is observational and tolerates nil dependencies.
func recordObservedCoreResponseMatches(m *metrics.Metrics, log *audit.Logger, actx audit.LogContext, observed []scanner.ObservedCoreMatch, surface string) {
	for _, entry := range observed {
		if log != nil {
			log.LogCoreResponseObserved(actx, entry.Match.PatternName, surface, audit.CoreObserveAuthorization{
				Host:    entry.Host,
				Reason:  entry.Reason,
				Owner:   entry.Owner,
				Expires: entry.Expires,
			})
		}
		m.RecordResponseScanExempt(ExemptReasonCoreObserved, surface)
		m.RecordResponseSuppressedMatch(entry.Match.PatternName, surface, ExemptReasonCoreObserved)
	}
}

// responseScanContext groups the fetch response state used to enforce a scan result.
// Keep both keyed literals complete: omitted fields compile as zero values, and some
// zero values are valid runtime state.
type responseScanContext struct {
	shard          receipt.EmitOpts
	requestContext context.Context
	writer         http.ResponseWriter
	result         scanner.ResponseScanResult
	content        string
	displayURL     string
	responseURL    string
	agent          string
	actorAuth      envelope.ActorAuth
	clientIP       string
	requestID      string
	actionID       string
	scanner        *scanner.Scanner
	config         *config.Config
	logger         *audit.Logger
	sessionLevel   int
	exempt         bool
	// refusing marks a caller that refuses delivery whatever the action
	// decides. The helper records the hard-block signal and leaves the
	// single refusal receipt and response to that caller.
	refusing bool
}

// filterAndActOnResponseScan applies suppression filtering and the configured
// response scanning action to a scan result. Returns blocked=true if the
// request was blocked (HTTP response already written), the output content
// (possibly stripped), and found=true if unsuppressed findings remain.
// failureLayer distinguishes incomplete scanning from required receipt failure.
// sessionLevel is the current adaptive escalation level from recordSessionActivity.
// exempt indicates the domain was in exempt_domains: findings are logged as
// warn but adaptive scoring is skipped and UpgradeAction is not applied.
// This preserves operator visibility without triggering escalation death spirals.
func (p *Proxy) filterAndActOnResponseScan(in responseScanContext) (blocked bool, out string, found bool, failureLayer string) {
	reqCtx := in.requestContext
	w := in.writer
	result := in.result
	content := in.content
	displayURL := in.displayURL
	agent := in.agent
	actorAuth := in.actorAuth
	clientIP := in.clientIP
	requestID := in.requestID
	actionID := in.actionID
	sc := in.scanner
	cfg := in.config
	log := in.logger
	sessionLevel := in.sessionLevel
	exempt := in.exempt

	out = content
	emitResponseReceipt := func(opts receipt.EmitOpts) {
		if p.v3ReceiptsEnabled() && opts.Verdict == config.ActionBlock {
			opts.ActionID = ""
			blockreason.SetRecordedReceipt(w.Header(), p.refuseEffect(reqCtx, cfg, opts, boundaryDownstreamDelivery))
			return
		}
		if e := p.receiptEmitterPtr.Load(); e != nil && p.emitReceiptWithEmitter(withReceiptConfig(opts, cfg), e) == nil {
			blockreason.SetRecordedReceipt(w.Header(), opts.ActionID)
		}
	}

	if result.Clean {
		return false, out, false, ""
	}
	if result.Failed() {
		reason := "response scan failed: " + result.ScanError
		logResponseScanError(log, newHTTPAuditContext(reqCtx, log, httpAuditEvent{Method: http.MethodGet, TargetURL: displayURL, ClientIP: clientIP, RequestID: requestID, Agent: agent}), reason)
		emitResponseReceipt(receipt.EmitOpts{
			ActionID: actionID, Verdict: config.ActionBlock, Layer: "response_scan_error", Pattern: reason,
			Transport: "fetch", Method: http.MethodGet, Target: displayURL, RequestID: requestID, Agent: agent,
		})
		writeBlockedJSON(w,
			blockInfoFor(blockreason.ParseError, "response_scan_error").WithRequestID(requestID),
			http.StatusServiceUnavailable,
			FetchResponse{URL: displayURL, Agent: agent, Blocked: true, BlockReason: reason})
		return true, "", false, "response_scan_error"
	}

	patternNames := make([]string, len(result.Matches))
	for i, m := range result.Matches {
		patternNames[i] = m.PatternName
	}
	bundleRules := responseBundleRules(result.Matches)

	// Adaptive enforcement: upgrade the response action before the switch.
	// Exempt domains are pinned to warn - the operator's trust decision
	// overrides adaptive escalation. This prevents death spirals where LLM
	// responses naturally contain instruction-like text.
	action := sc.ResponseAction()
	originalAction := action
	if !in.refusing {
		if exempt {
			action = config.ActionWarn
		}
		originalAction = action
		if !exempt {
			action = decide.UpgradeAction(action, sessionLevel, &cfg.AdaptiveEnforcement)
		}
		if action != originalAction {
			if sm := p.sessionMgrPtr.Load(); sm != nil {
				if parsedResponseURL, err := url.Parse(firstNonEmptyString(in.responseURL, displayURL)); err == nil {
					setAdaptiveBlockDetail(w, adaptiveAudit{log, clientIP, requestID}, sm.GetOrCreate(sessionKeyFor(cfg, agent, clientIP, actorAuth)), cfg, adaptiveScopeForHost(parsedResponseURL.Hostname()), responseScanLayer)
				}
			}
			sessionKey := sessionKeyFor(cfg, agent, clientIP, actorAuth)
			recordAdaptiveUpgrade(log, p.metrics, adaptiveUpgrade{SessionKey: sessionKey, Level: session.EscalationLabel(sessionLevel), FromAction: originalAction, ToAction: action, Scanner: responseScanLayer, ClientIP: clientIP, RequestID: requestID})
		}
		if action == config.ActionStrip && result.TransformedContent == "" {
			action = config.ActionBlock
		}
	}

	// recordResponseSignal records an adaptive enforcement signal for the
	// response scan result. Exempt domains skip scoring - their findings
	// are logged but don't contribute to session escalation.
	responseScope := ""
	if parsedResponseURL, err := url.Parse(firstNonEmptyString(in.responseURL, displayURL)); err == nil {
		responseScope = adaptiveScopeForHost(parsedResponseURL.Hostname())
	}
	// Wording adds no points and, refused or not, leaves clean-request
	// recovery alone, including when adaptive enforcement upgraded a warning
	// to a refusal.
	recordResponseSignal := func(_ session.SignalType) {
		sig := upstreamWordingSignal()
		if exempt {
			return
		}
		if sm := p.sessionMgrPtr.Load(); sm != nil && cfg.AdaptiveEnforcement.Enabled {
			sessionKey := sessionKeyFor(cfg, agent, clientIP, actorAuth)
			sess := sm.GetOrCreate(sessionKey)
			recordAdaptiveSignalForScope(sess, responseScope, sig, &cfg.AdaptiveEnforcement, &cfg.Airlock, decide.EscalationParams{
				Threshold:     cfg.AdaptiveEnforcement.EscalationThreshold,
				Logger:        log,
				Metrics:       p.metrics,
				Session:       sessionKey,
				ClientIP:      clientIP,
				RequestID:     requestID,
				DenialScanner: responseScanLayer,
				DenialReason:  responseDenialReason(patternNames),
				PolicyHash:    cfg.CanonicalPolicyHash(),
			})
		}
	}
	if in.refusing {
		// Warn, strip, and an exempt warn pin describe deliveries this
		// caller does not make, so none of those verdicts is signed.
		recordResponseSignal(session.SignalBlock)
		return false, "", true, ""
	}

	switch action {
	case config.ActionBlock:
		recordResponseSignal(decide.UpgradedWarningSignal(originalAction, session.SignalBlock))
		reason := fmt.Sprintf("response contains prompt injection: %s", strings.Join(patternNames, ", "))
		log.LogBlocked(newHTTPAuditContext(reqCtx, p.logger, httpAuditEvent{Method: http.MethodGet, TargetURL: displayURL, ClientIP: clientIP, RequestID: requestID, Agent: agent}), responseScanLayer, reason)
		emitResponseReceipt(receipt.EmitOpts{
			ActionID:  actionID,
			Verdict:   config.ActionBlock,
			Layer:     responseScanLayer,
			Pattern:   reason,
			Transport: "fetch",
			Method:    http.MethodGet,
			Target:    displayURL,
			RequestID: requestID,
			Agent:     agent,
		})
		writeBlockedJSON(w,
			blockInfoFor(blockreason.PromptInjection, responseScanLayer).WithRequestID(requestID),
			http.StatusForbidden,
			FetchResponse{URL: displayURL, Agent: agent, Blocked: true, BlockReason: reason})
		return true, "", true, ""
	case config.ActionAsk:
		recordResponseSignal(session.SignalBlock)
		reason := fmt.Sprintf("response contains prompt injection: %s (legacy ask action retired; blocked)", strings.Join(patternNames, ", "))
		log.LogBlocked(newHTTPAuditContext(reqCtx, p.logger, httpAuditEvent{Method: http.MethodGet, TargetURL: displayURL, ClientIP: clientIP, RequestID: requestID, Agent: agent}), responseScanLayer, reason)
		emitResponseReceipt(receipt.EmitOpts{
			ActionID:  actionID,
			Verdict:   config.ActionBlock,
			Layer:     responseScanLayer,
			Pattern:   reason,
			Transport: "fetch",
			Method:    http.MethodGet,
			Target:    displayURL,
			RequestID: requestID,
			Agent:     agent,
		})
		writeBlockedJSON(w,
			blockInfoFor(blockreason.PromptInjection, responseScanLayer).WithRequestID(requestID),
			http.StatusForbidden,
			FetchResponse{URL: displayURL, Agent: agent, Blocked: true, BlockReason: reason})
		return true, "", true, ""
	case config.ActionStrip:
		recordResponseSignal(session.SignalStrip)
		out = result.TransformedContent
		log.LogResponseScan(newHTTPAuditContext(reqCtx, log, httpAuditEvent{Method: http.MethodGet, TargetURL: displayURL, ClientIP: clientIP, RequestID: requestID, Agent: agent}), config.ActionStrip, len(result.Matches), patternNames, bundleRules)
	case config.ActionWarn:
		recordResponseSignal(session.SignalWarning)
		log.LogResponseScan(newHTTPAuditContext(reqCtx, log, httpAuditEvent{Method: http.MethodGet, TargetURL: displayURL, ClientIP: clientIP, RequestID: requestID, Agent: agent}), config.ActionWarn, len(result.Matches), patternNames, bundleRules)
	default:
		recordResponseSignal(session.SignalWarning)
		log.LogResponseScan(newHTTPAuditContext(reqCtx, log, httpAuditEvent{Method: http.MethodGet, TargetURL: displayURL, ClientIP: clientIP, RequestID: requestID, Agent: agent}), action, len(result.Matches), patternNames, bundleRules)
	}
	evidence := withReceiptShard(receipt.EmitOpts{
		ActionID: receipt.NewActionID(), ParentActionID: actionID, Verdict: action,
		Layer: responseScanLayer, Pattern: strings.Join(patternNames, ", "),
		Transport: TransportFetch, Method: http.MethodGet, Target: displayURL,
		RequestID: requestID, Agent: agent,
	}, firstReceiptShard(in.shard, receiptShardFromContext(reqCtx)))
	if cfg.FlightRecorder.RequireReceipts {
		err := p.confirmResponseDecision(cfg, evidence, reqCtx)
		if err != nil {
			p.logResponseReceiptBlock(log, newHTTPAuditContext(reqCtx, log, httpAuditEvent{Method: http.MethodGet, TargetURL: displayURL, ClientIP: clientIP, RequestID: requestID, Agent: agent}), err, TransportFetch)
			writeBlockedJSON(w, blockInfoFor(blockreason.ResponseReceiptFailed, receiptEmissionFailedLayer).WithRequestID(requestID), http.StatusForbidden,
				FetchResponse{URL: displayURL, Agent: agent, Blocked: true, BlockReason: receiptEmissionBlockReason})
			return true, "", true, receiptEmissionFailedLayer
		}
	} else {
		collectReceiptResponseEvidence(evidence, []context.Context{reqCtx})
	}
	return false, out, true, ""
}

// stripFetchControlChars removes C0 control characters (0x00-0x1F) and DEL
// (0x7F) from a URL string. These characters break url.Parse (Go rejects them
// as "invalid control character") and can be used to evade DLP scanning by
// splitting regex matches (e.g., "sk-ant-%00key..." parsed as invalid instead
// of being caught as a DLP match). Preserves all printable characters.
func stripFetchControlChars(s string) string {
	return strings.Map(func(r rune) rune {
		if r <= 0x1F || r == 0x7F {
			return -1
		}
		return r
	}, s)
}

// extractTargetURL extracts the full target URL from the request query string.
// Standard url.Values parsing splits on '&', which silently truncates unencoded
// target URLs: /fetch?url=https://example.com/?a=b&secret=key is parsed as two
// separate params (url=…a=b, secret=key) - the secret escapes all scanners.
//
// This function detects truncation by checking for unrecognized query params
// (the /fetch endpoint only uses "url" and "agent") and falls back to raw
// query string extraction when truncation is detected.
func extractTargetURL(r *http.Request) string {
	query := r.URL.Query()
	targetURL := query.Get("url")
	if targetURL == "" {
		return ""
	}

	// If only recognized params exist, standard parsing was correct.
	for key := range query {
		if key != "url" && key != "agent" {
			// Unknown param - target URL contains unencoded '&' and was truncated.
			return extractRawURLParam(r.URL.RawQuery)
		}
	}
	return targetURL
}

// extractRawURLParam extracts the url= value from a raw query string without
// splitting on '&'. This preserves the full target URL including any unencoded
// ampersands. The value is URL-decoded to handle percent-encoded characters.
func extractRawURLParam(rawQuery string) string {
	const prefix = "url="
	var start int
	if strings.HasPrefix(rawQuery, prefix) {
		start = len(prefix)
	} else if i := strings.Index(rawQuery, "&"+prefix); i >= 0 {
		start = i + 1 + len(prefix)
	} else {
		return ""
	}

	value := rawQuery[start:]

	if decoded, err := url.QueryUnescape(value); err == nil {
		return decoded
	}
	return value
}

// healthResponse is the JSON response returned by the /health endpoint.
//
// Status is "healthy" (HTTP 200) or "unhealthy" (HTTP 503). When the wedge
// detection watchdog is enabled, Subsystems carries a per-subsystem boolean
// map; when disabled, Subsystems is omitted and Status is always "healthy"
// (preserving the legacy shape).
type healthResponse struct {
	Status                 string                `json:"status"`
	Version                string                `json:"version"`
	Mode                   string                `json:"mode"`
	UptimeSeconds          float64               `json:"uptime_seconds"`
	DLPPatterns            int                   `json:"dlp_patterns"`
	ResponseScanEnabled    bool                  `json:"response_scan_enabled"`
	GitProtectionEnabled   bool                  `json:"git_protection_enabled"`
	RateLimitEnabled       bool                  `json:"rate_limit_enabled"`
	ForwardProxyEnabled    bool                  `json:"forward_proxy_enabled"`
	WebSocketProxyEnabled  bool                  `json:"websocket_proxy_enabled"`
	RequestBodyScanEnabled bool                  `json:"request_body_scan_enabled"`
	TLSInterceptionEnabled bool                  `json:"tls_interception_enabled"`
	KillSwitchActive       bool                  `json:"kill_switch_active"`
	Subsystems             map[string]bool       `json:"subsystems,omitempty"`
	Identity               *proxyhealth.Identity `json:"identity,omitempty"`
}

const (
	healthStatusHealthy   = "healthy"
	healthStatusUnhealthy = "unhealthy"
)

// handleHealth returns proxy health status including uptime, feature flags,
// and (when the watchdog is enabled) a per-subsystem liveness map. Returns
// HTTP 503 Service Unavailable when any subsystem is unhealthy so external
// supervisors (k8s readiness probes, external controllers, etc.) get a clean
// signal even if the HTTP handler itself is fine.
func (p *Proxy) handleHealth(w http.ResponseWriter, r *http.Request) {
	cfg := p.cfgPtr.Load()
	var identity *proxyhealth.Identity
	if _, requested := r.URL.Query()["identity"]; requested {
		query, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(query["identity"]) != 1 || query.Get("identity") != "1" {
			http.Error(w, "invalid identity diagnostic query", http.StatusBadRequest)
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		identity = p.requestIdentityStatus(r)
		w.Header().Set("Cache-Control", "no-store")
	}
	resp := healthResponse{
		Identity:      identity,
		Status:        healthStatusHealthy,
		Version:       Version,
		UptimeSeconds: time.Since(p.startTime).Seconds(),
	}
	if cfg != nil {
		resp.Mode = cfg.Mode
		resp.DLPPatterns = len(cfg.DLP.Patterns)
		resp.ResponseScanEnabled = cfg.ResponseScanning.Enabled
		resp.GitProtectionEnabled = cfg.GitProtection.Enabled
		resp.RateLimitEnabled = cfg.FetchProxy.Monitoring.MaxReqPerMinute.Limited()
		resp.ForwardProxyEnabled = cfg.ForwardProxy.Enabled
		resp.WebSocketProxyEnabled = cfg.WebSocketProxy.Enabled
		resp.RequestBodyScanEnabled = cfg.RequestBodyScanning.Enabled
		resp.TLSInterceptionEnabled = cfg.TLSInterception.Enabled
	}
	if p.ks != nil && p.ks.IsActive() {
		// Read-only kill switch status, with no auth. This matches enforcement,
		// including a reload candidate that is already blocking traffic, rather
		// than the current config sources alone.
		resp.KillSwitchActive = true
	}

	status := http.StatusOK
	if p.wd != nil {
		var sessionEnabled, killSwitchEnabled bool
		if cfg != nil {
			sessionEnabled = sessionManagerEnabled(cfg)
			killSwitchEnabled = cfg.KillSwitch.Enabled
		}
		snap := p.wd.Snapshot(r.Context(), health.SnapshotInput{
			ScannerPtrAlive:   p.scannerPtr.Load() != nil,
			ConfigPtrAlive:    cfg != nil,
			SessionEnabled:    sessionEnabled,
			SessionPtrAlive:   p.sessionMgrPtr.Load() != nil,
			KillSwitchEnabled: killSwitchEnabled,
			KillSwitchPresent: p.ks != nil,
		})
		// Always honor the overall liveness signal (status code + status
		// string) so external supervisors get a clean 503 when any
		// subsystem is unhealthy. Only attach the per-subsystem map when
		// the operator has explicitly opted in via expose_subsystems; the
		// breakdown is recon material for an unauthenticated caller and
		// defaults off.
		if cfg != nil && cfg.HealthWatchdog.ExposeSubsystems {
			resp.Subsystems = snap.Subsystems
		}
		if !snap.Healthy {
			resp.Status = healthStatusUnhealthy
			status = http.StatusServiceUnavailable
		}
	}
	writeJSON(w, status, resp)
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	if err := encodeJSON(w, status, data); err != nil {
		// Best effort: header already sent, log to stderr
		fmt.Fprintf(os.Stderr, "pipelock: writeJSON encode error: %v\n", err)
	}
}
