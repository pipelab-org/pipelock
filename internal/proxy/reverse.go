// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/capture"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/contract/egresswriter"
	"github.com/luckyPipewrench/pipelock/internal/contract/proxydecision"
	contractruntime "github.com/luckyPipewrench/pipelock/internal/contract/runtime"
	"github.com/luckyPipewrench/pipelock/internal/decide"
	"github.com/luckyPipewrench/pipelock/internal/edition"
	"github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/egressobserve"
	"github.com/luckyPipewrench/pipelock/internal/envelope"
	"github.com/luckyPipewrench/pipelock/internal/httpstream"
	"github.com/luckyPipewrench/pipelock/internal/killswitch"
	"github.com/luckyPipewrench/pipelock/internal/mcp"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/responseencoding"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
	"github.com/luckyPipewrench/pipelock/internal/shield"
)

const (
	// reverseProxyMaxBodyBytes is the default max body size for reverse proxy
	// request/response scanning (1 MB). Both request and response bodies that
	// exceed this limit are blocked fail-closed to prevent scanning bypass.
	reverseProxyMaxBodyBytes = 1024 * 1024

	// scanDirectionRequest labels a DLP finding on the request body.
	scanDirectionRequest = "request"

	// scanDirectionResponse labels an injection finding on the response body.
	scanDirectionResponse = "response"

	mediaUnscannedOutcome                 = "media_passthrough_unscanned"
	reverseRequestScanInflightBudgetLabel = scanner.AuditRequestScanCapacity
)

// ReverseProxyBlockResponse is the JSON error body returned when the reverse
// proxy blocks a request or response due to scanning findings.
type ReverseProxyBlockResponse struct {
	Error       string `json:"error"`
	Blocked     bool   `json:"blocked"`
	BlockReason string `json:"block_reason"`
	Direction   string `json:"direction"` // "request" or "response"
	// RequestID is the ID recorded for the block, matching the
	// X-Pipelock-Request-ID header. The uniform block_all refusal omits it.
	RequestID string `json:"request_id,omitempty"`
}

// ReverseProxyHandler is a scanning reverse proxy that forwards all requests
// to a configured upstream URL. Request bodies are scanned for DLP patterns
// (secret exfiltration) and response bodies are checked by any wording rules that are on.
type ReverseProxyHandler struct {
	upstream            *url.URL
	proxy               *httputil.ReverseProxy
	cfgPtr              *atomic.Pointer[config.Config]
	scPtr               *atomic.Pointer[scanner.Scanner]
	redactionRuntimePtr *atomic.Pointer[redactionRuntime]
	logger              *audit.Logger
	metrics             *metrics.Metrics
	// owner is the parent Proxy that holds the session manager, entropy
	// tracker, and fragment buffer. It is wired after construction via
	// SetOwnerProxy so the reverse path can call the same per-session control
	// helpers (session profiling, cross-request entropy, taint) the fetch,
	// forward, and WebSocket transports use. A nil owner means those controls
	// are simply absent for this handler; it never bypasses an existing block.
	owner                *Proxy
	ks                   *killswitch.Controller
	captureObs           capture.CaptureObserver
	shieldEngine         *shield.Engine
	envelopeEmitterPtr   *atomic.Pointer[envelope.Emitter]
	envelopeVerifierPtr  *atomic.Pointer[envelope.Verifier]
	receiptEmitterPtr    *atomic.Pointer[receipt.Emitter]
	v2EmitterPtr         *atomic.Pointer[proxydecision.Emitter]
	egressRunPtr         *atomic.Pointer[egresswriter.Run]
	egressRotateFn       func(*egresswriter.Run) (*egresswriter.Run, func(), error)
	contractLoaderPtr    *atomic.Pointer[contractruntime.Loader]
	editionPtr           *atomic.Pointer[editionSnapshot]
	agentResolver        func(*http.Request) edition.AgentIdentity
	reqPolicyFn          func(requestPolicyInput) requestPolicyResult                 // nil = disabled
	reqPolicyPrepareFn   func(*http.Request, *requestPolicyInput) requestPolicyResult // nil = no body pre-read
	sizeExemptScanBudget sizeExemptScanBudget
	requestScanBudget    reverseRequestScanBudget
	reloadMu             *sync.RWMutex
	// responseBodyLimit is an internal test seam. Production construction leaves
	// it zero, which responseScanBodyLimit maps to the fixed 1 MiB safety limit.
	responseBodyLimit int
}

// v2EmitFailLog returns the owning Proxy's v2 emit-failure limiter. Without an
// owner it is nil, which logs every failure.
func (rp *ReverseProxyHandler) v2EmitFailLog() *receipt.FailureLog {
	if rp == nil || rp.owner == nil {
		return nil
	}
	return &rp.owner.v2EmitFailLog
}

func (rp *ReverseProxyHandler) responseScanBodyLimit() int {
	if rp != nil && rp.responseBodyLimit > 0 {
		return rp.responseBodyLimit
	}
	return reverseProxyMaxBodyBytes
}

// reverseRequestScanBudget bounds the configured body-scan reservations held
// by one reverse-proxy instance. Reservations deliberately span the complete
// request exchange: the buffered body can stay reachable through r.Body and
// mediation-envelope state until forwarding completes.
type reverseRequestScanBudget struct {
	inflightBytes atomic.Int64
}

func (b *reverseRequestScanBudget) reserve(bytesToReserve, limit int64) (func(), bool) {
	if bytesToReserve <= 0 || limit < bytesToReserve {
		return nil, false
	}
	for {
		current := b.inflightBytes.Load()
		if current > limit-bytesToReserve {
			return nil, false
		}
		if b.inflightBytes.CompareAndSwap(current, current+bytesToReserve) {
			var once sync.Once
			return func() {
				once.Do(func() {
					b.inflightBytes.Add(-bytesToReserve)
				})
			}, true
		}
	}
}

// NewReverseProxy creates a reverse proxy handler that scans request and
// response bodies. The upstream URL is fixed at creation time (listener
// cannot rebind on hot-reload). Config and scanner are read via atomic
// pointers so scanning behavior updates on hot-reload.
func NewReverseProxy(
	upstream *url.URL,
	cfgPtr *atomic.Pointer[config.Config],
	scPtr *atomic.Pointer[scanner.Scanner],
	logger *audit.Logger,
	m *metrics.Metrics,
	ks *killswitch.Controller,
	captureObs capture.CaptureObserver,
	shieldEngine *shield.Engine,
) *ReverseProxyHandler {
	if captureObs == nil {
		captureObs = capture.NopObserver{}
	}
	rp := &ReverseProxyHandler{
		sizeExemptScanBudget: sizeExemptScanBudget{responses: processResponses.Load()},
		upstream:             upstream,
		cfgPtr:               cfgPtr,
		scPtr:                scPtr,
		logger:               logger,
		metrics:              m,
		ks:                   ks,
		captureObs:           captureObs,
		shieldEngine:         shieldEngine,
	}
	// redactionRuntimePtr is attached via SetRedactionRuntimePtr after
	// construction so NewReverseProxy stays under the 6-parameter rule.

	proxy := httputil.NewSingleHostReverseProxy(upstream)

	// Director rewrites the request to target the upstream.
	originalDirector := proxy.Director
	proxy.Director = func(req *http.Request) {
		originalDirector(req)
		req.URL.Path = cleanReversePath(req.URL.Path)
		req.URL.RawPath = ""
		req.Host = upstream.Host
		req.Method = outboundRequestMethod(req)
		responseencoding.RequestIdentity(req.Header)
	}

	// ModifyResponse scans response bodies for injection.
	proxy.ModifyResponse = rp.modifyResponse

	// ErrorHandler returns a JSON error on upstream failures.
	proxy.ErrorHandler = rp.errorHandler

	proxy.Transport = newReverseProxyTransport(rp, nil)

	rp.proxy = proxy
	return rp
}

// SetSafeDialer swaps the reverse-proxy transport's dial path for the
// supplied SSRF-safe DialContext (typically Proxy.SafeDialer()). It must be
// called before serving requests; it is not safe to call concurrently with
// ServeHTTP because it replaces proxy.Transport.
//
// The submit profile uses this with the full SSRF-safe dialer so outbound
// dials resolve DNS and validate every resolved IP against internal CIDR
// blocks before connecting, closing the DNS-rebinding / TOCTOU gap the cloned
// default dialer leaves open. Generic reverse-proxy mode uses a metadata-only
// dialer so operator-selected private/loopback upstreams remain reachable.
// The rebuilt base preserves DisableCompression (so the compressed-response
// fail-closed guard in modifyResponse keeps working) and re-wraps in the
// signing round tripper so RFC 9421 @target-uri signing is unaffected.
//
// A nil dialer is a no-op: the handler keeps its default transport. Runtime
// startup passes a metadata-only dialer for generic reverse-proxy mode and the
// full SSRF-safe dialer for constrained submit-profile mode.
func (rp *ReverseProxyHandler) SetSafeDialer(dial func(ctx context.Context, network, addr string) (net.Conn, error)) {
	if dial == nil {
		return
	}
	rp.proxy.Transport = newReverseProxyTransport(rp, dial)
}

// reverseUpstreamHeaderTimeout bounds how long the reverse proxy waits for an
// upstream to start responding. It replaces the cut-off the listener's
// server-wide write timeout used to provide before the first byte.
const reverseUpstreamHeaderTimeout = 120 * time.Second

// newReverseProxyTransport builds the signing transport that sits between
// httputil.ReverseProxy and the base HTTP transport. The base always disables
// transparent decompression so modifyResponse can fail closed on compressed
// upstream responses instead of seeing Go's auto-decompressed body with the
// Content-Encoding header stripped.
func newReverseProxyTransport(rp *ReverseProxyHandler, dial func(ctx context.Context, network, addr string) (net.Conn, error)) http.RoundTripper {
	base := http.DefaultTransport.(*http.Transport).Clone()
	base.DisableCompression = true
	// Clone() inherits Proxy: http.ProxyFromEnvironment from
	// http.DefaultTransport, which would let an ambient HTTP_PROXY /
	// HTTPS_PROXY silently redirect pipelock's own upstream egress. Every
	// other egress transport (fetch proxy.go, intercept.go,
	// newTLSInterceptTransport) builds a fresh http.Transport with a nil
	// Proxy and dials the configured upstream directly. Match that parity
	// here so reverse-proxy egress is not env-steerable and always traverses
	// the SSRF-safe dialer below.
	base.Proxy = nil
	// The listener no longer has a server-wide write timeout, so bound a silent
	// upstream here: the wait for response headers below, and a body that stops
	// delivering bytes in upstreamBodyStallTransport. The buffered scan itself
	// is not counted.
	base.ResponseHeaderTimeout = reverseUpstreamHeaderTimeout
	if dial != nil {
		base.DialContext = dial
	}
	return &reverseSigningRoundTripper{
		base: &upstreamBodyStallTransport{base: base, stall: reverseUpstreamHeaderTimeout},
		rp:   rp,
	}
}

// SetEnvelopeEmitter sets the atomic pointer to the envelope emitter.
// Must be called before serving requests if mediation envelopes are enabled.
func (rp *ReverseProxyHandler) SetEnvelopeEmitter(ptr *atomic.Pointer[envelope.Emitter]) {
	rp.envelopeEmitterPtr = ptr
}

// SetEnvelopeVerifier sets the atomic pointer to the inbound envelope verifier.
func (rp *ReverseProxyHandler) SetEnvelopeVerifier(ptr *atomic.Pointer[envelope.Verifier]) {
	rp.envelopeVerifierPtr = ptr
}

// lookupResponseWriter drops the explain command unless blocked events are
// appended to a JSON file. An owner proxy applies its explicit hint override.
func (rp *ReverseProxyHandler) lookupResponseWriter(w http.ResponseWriter) http.ResponseWriter {
	if rp != nil && rp.owner != nil {
		return rp.owner.eventLookupWriter(w)
	}
	if rp == nil || rp.logger.RecordsBlockedJSON() {
		return w
	}
	return newLookupHintStripper(w)
}

// SetOwnerProxy wires the parent Proxy so the reverse path can invoke the same
// per-session control helpers (session profiling, cross-request entropy, taint)
// the fetch, forward, and WebSocket transports use, keyed on the same
// transport-independent session keys. When unset, those controls are absent for
// this handler and every existing block path is unaffected.
func (rp *ReverseProxyHandler) SetOwnerProxy(p *Proxy) {
	rp.owner = p
}

// SetReceiptEmitter sets the atomic pointer to the action-receipt emitter.
// When unset (or pointing at nil), emitReceipt is a no-op so deployments
// without flight-recorder signing keep their existing behavior. Wiring
// the pointer is what gives reverse-proxy block paths receipt parity with
// forward / intercept.
func (rp *ReverseProxyHandler) SetReceiptEmitter(ptr *atomic.Pointer[receipt.Emitter]) {
	rp.receiptEmitterPtr = ptr
}

// SetV2ReceiptEmitter sets the atomic pointer to the v2 proxy_decision emitter
// so reverse-proxy decisions dual-emit v2 receipts in parity with forward /
// intercept. When unset (or pointing at nil), v2 emission is a no-op.
func (rp *ReverseProxyHandler) SetV2ReceiptEmitter(ptr *atomic.Pointer[proxydecision.Emitter]) {
	rp.v2EmitterPtr = ptr
}

// SetContractLoader sets the atomic pointer to the learn-lock loader.
func (rp *ReverseProxyHandler) SetContractLoader(ptr *atomic.Pointer[contractruntime.Loader]) {
	rp.contractLoaderPtr = ptr
}

// setAgentResolver is a test seam for the OSS fallback resolution path.
func (rp *ReverseProxyHandler) setAgentResolver(resolver func(*http.Request) edition.AgentIdentity) {
	rp.agentResolver = resolver
}

func (rp *ReverseProxyHandler) setEditionPtr(ptr *atomic.Pointer[editionSnapshot]) {
	rp.editionPtr = ptr
}

func (rp *ReverseProxyHandler) resolveAgentIdentity(r *http.Request, cfg *config.Config, ed edition.Edition, base *scanner.Scanner) edition.AgentIdentity {
	if ed != nil {
		resolved, identity := ed.ResolveAgent(r.Context(), r)
		return withoutSecretName(r, identity, base, profileScanner(resolved))
	}
	var identity edition.AgentIdentity
	switch {
	case rp.agentResolver != nil:
		identity = rp.agentResolver(r)
	case cfg == nil:
		identity = edition.ResolveAgentIdentity(r, nil, "", false)
	default:
		identity = edition.ResolveAgentIdentity(r, nil, cfg.DefaultAgentIdentity, cfg.BindDefaultAgentIdentity)
	}
	return withoutSecretName(r, identity, base, nil)
}

// SetRequestPolicyFn wires the request_policy evaluation into the
// reverse-proxy handler. The function is typically Proxy.applyRequestPolicy
// (a method value). When nil, request_policy is a no-op and the handler
// proceeds directly to the contract gate.
func (rp *ReverseProxyHandler) SetRequestPolicyFn(fn func(requestPolicyInput) requestPolicyResult) {
	rp.reqPolicyFn = fn
}

// SetRequestPolicyPrepareFn wires the optional request_policy body pre-reader.
// It is needed only when request_body_scanning did not already buffer a body
// and an operation predicate requires body inspection.
func (rp *ReverseProxyHandler) SetRequestPolicyPrepareFn(fn func(*http.Request, *requestPolicyInput) requestPolicyResult) {
	rp.reqPolicyPrepareFn = fn
}

// emitReceipt records a signed action receipt for a reverse-proxy
// decision. Mirrors Proxy.emitReceipt: nil emitter is a no-op; emitter errors
// are logged and returned to the caller. Current reverse-proxy hot paths ignore
// the return value, preserving optional-receipt behavior, while tests and future
// require_receipts gates can assert the failure directly. Reverse-proxy receipts
// use Transport="reverse"; the caller supplies Layer/Pattern/ActionID/RequestID/
// Agent/Method/Target.
//
// On emit failure the wrapped error carries every receipt field so an
// operator reconstructing an enforcement decision after a missing-receipt
// incident can correlate the audit log entry to the action that was
// supposed to be attested. Plain RequestID alone is too thin for that.
// emitRecordedReceipt reports whether a receipt for opts was actually
// recorded. See Proxy.emitRecordedReceipt: a nil emitter never counts as
// recorded, so a block response carries X-Pipelock-Receipt only when the
// evidence exists.
func (rp *ReverseProxyHandler) emitRecordedReceipt(opts receipt.EmitOpts) bool {
	if rp.owner.v3ReceiptsEnabled() {
		return rp.owner.refuseEffect(receiptEffectContext(opts), rp.cfgPtr.Load(), opts, boundaryUpstreamSend) != ""
	}
	return rp.emitLegacyRecordedReceipt(opts)
}

func (rp *ReverseProxyHandler) emitLegacyRecordedReceipt(opts receipt.EmitOpts) bool {
	e := rp.receiptEmitter()
	return e != nil && rp.emitReceiptWithEmitter(opts, e) == nil
}

func (rp *ReverseProxyHandler) emitReceipt(opts receipt.EmitOpts) error {
	e := rp.receiptEmitter()
	if e == nil {
		return nil
	}
	return rp.emitReceiptWithEmitter(opts, e)
}

// emitRequestPolicyReceipt records one request_policy receipt through exactly
// the emitter loaded for this call. An unavailable emitter is reported so the
// shared request-policy finalizer does not surface a receipt reference without
// evidence; ordinary optional receipt emission remains a no-op when disabled.
func (rp *ReverseProxyHandler) emitRequestPolicyReceipt(opts receipt.EmitOpts) error {
	if rp.owner.v3ReceiptsEnabled() {
		return rp.owner.recordEffectRefusal(receiptEffectContext(opts), rp.owner.cfgPtr.Load(), opts, boundaryUpstreamSend)
	}
	e := rp.receiptEmitter()
	if e == nil && rp != nil && rp.cfgPtr != nil && requestPolicyReceiptsConfigured(rp.cfgPtr.Load()) {
		return rp.recordReceiptEmitterUnavailable(opts)
	}
	return emitRequestPolicyReceiptWithEmitter(
		opts,
		e,
		rp.emitReceiptWithEmitter,
	)
}

func (rp *ReverseProxyHandler) emitRequiredReceipt(opts receipt.EmitOpts) error {
	e := rp.receiptEmitter()
	if e == nil {
		err := rp.recordReceiptEmitterUnavailable(opts)
		rp.recordRequiredReceiptBlock(err, opts.Transport)
		return err
	}
	if err := rp.emitRequiredReceiptWithEmitter(opts, e); err != nil {
		rp.recordRequiredReceiptBlock(err, opts.Transport)
		return err
	}
	return nil
}

func (rp *ReverseProxyHandler) receiptEmitter() *receipt.Emitter {
	if rp == nil || rp.receiptEmitterPtr == nil {
		return nil
	}
	return rp.receiptEmitterPtr.Load()
}

func (rp *ReverseProxyHandler) receiptGroup() *receiptGroupRuntime {
	if rp == nil || rp.owner == nil {
		return nil
	}
	return rp.owner.receiptGroupPtr.Load()
}

func (rp *ReverseProxyHandler) emitRequiredReceiptWithEmitter(opts receipt.EmitOpts, e *receipt.Emitter) error {
	if e == nil {
		return nil
	}
	if rp.cfgPtr != nil {
		if cfg := rp.cfgPtr.Load(); cfg != nil {
			opts = withReceiptConfig(opts, cfg)
		}
	}
	opts.DecisionPhase = receipt.DecisionPhaseIntent
	opts.RequireStorage = true
	var err error
	if group := rp.receiptGroup(); group != nil {
		err = group.shards.EmitDurable(opts)
	} else {
		err = e.EmitDurable(opts)
	}
	if err != nil {
		rp.logReceiptChannelBroken(opts, err)
		if group := rp.receiptGroup(); group != nil {
			selected, selectErr := group.shards.SelectedEmitter(opts)
			if errors.Is(err, receipt.ErrReceiptPostAdvance) || selectErr == nil && selected.HealthError() != nil {
				group.failRequired(err)
			}
		}
		// v1 stays authoritative: skip v2 when v1 failed to record.
		return err
	}
	var v2Err error
	if group := rp.receiptGroup(); group != nil {
		v2Err = rp.owner.emitGroupV2Receipt(group, opts, true)
	} else {
		v2Err = emitRequiredV2(rp.v2EmitterPtr, opts, func(err error) {
			recordV2ReceiptEmitFailure(rp.metrics)
			logV2EmitFailure(rp.logger, rp.v2EmitFailLog(), opts, err)
		})
	}
	if v2Err != nil {
		markerErr := rp.emitReceiptFailureMarker(e, opts, "proxydecision receipt emission failed", config.ActionBlock)
		failRequiredReceiptGroup(rp.receiptGroup(), opts, errors.Join(v2Err, markerErr))
		return errors.Join(v2Err, markerErr)
	}
	return nil
}

func (rp *ReverseProxyHandler) emitOutcomeReceipt(cfg *config.Config, opts receipt.EmitOpts, status string, bytesTransferred int64, reason string) {
	rp.emitOutcomeReceiptWithPattern(cfg, opts, receiptOutcomePattern(status, bytesTransferred, reason))
}

func (rp *ReverseProxyHandler) emitObservedOutcomeReceipt(cfg *config.Config, opts receipt.EmitOpts, status string, bytesTransferred int64, reason string, exact bool) {
	pattern := receiptObservedOutcomePattern(status, bytesTransferred, reason, exact)
	rp.emitOutcomeReceiptWithPattern(cfg, opts, pattern)
}

func receiptObservedOutcomePattern(status string, bytesTransferred int64, reason string, exact bool) string {
	return receiptOutcomePattern(status, bytesTransferred, reason) + " bytes_exact=" + strconv.FormatBool(exact)
}

func (rp *ReverseProxyHandler) emitOutcomeReceiptWithPattern(cfg *config.Config, opts receipt.EmitOpts, pattern string) {
	if !rp.legacyReceiptsRequired(cfg) {
		return
	}
	opts = opts.NativeTerminal()
	opts.DecisionPhase = receipt.DecisionPhaseOutcome
	opts.RequireStorage = true
	opts.Verdict = config.ActionAllow
	opts.Layer = receiptOutcomeLayer
	opts.Pattern = pattern
	opts = withReceiptConfig(opts, cfg)
	e := rp.receiptEmitter()
	if e == nil {
		return
	}
	var err error
	if group := rp.receiptGroup(); group != nil {
		err = group.shards.Emit(opts)
	} else {
		err = e.Emit(opts)
	}
	if err != nil {
		rp.logReceiptChannelBroken(opts, err)
		if group := rp.receiptGroup(); group != nil {
			selected, selectErr := group.shards.SelectedEmitter(opts)
			if errors.Is(err, receipt.ErrReceiptPostAdvance) || selectErr == nil && selected.HealthError() != nil {
				group.failRequired(err)
			}
		}
		return
	}
	var v2Err error
	if group := rp.receiptGroup(); group != nil {
		v2Err = rp.owner.emitGroupV2Receipt(group, opts, false)
	} else {
		v2Err = emitV2(rp.v2EmitterPtr, opts, func(err error) {
			recordV2ReceiptEmitFailure(rp.metrics)
			logV2EmitFailure(rp.logger, rp.v2EmitFailLog(), opts, err)
		})
	}
	if v2Err != nil {
		markerErr := rp.emitReceiptFailureMarker(e, opts, "outcome receipt emission failed", config.ActionAllow)
		failRequiredReceiptGroup(rp.receiptGroup(), opts, errors.Join(v2Err, markerErr))
	}
}

func (rp *ReverseProxyHandler) emitReceiptWithEmitter(opts receipt.EmitOpts, e *receipt.Emitter) error {
	if e == nil {
		return nil
	}
	if rp.cfgPtr != nil {
		if cfg := rp.cfgPtr.Load(); cfg != nil {
			opts = withReceiptConfig(opts, cfg)
		}
	}
	var err error
	if group := rp.receiptGroup(); group != nil {
		err = group.shards.Emit(opts)
	} else {
		err = e.Emit(opts)
	}
	if err != nil {
		rp.logReceiptEmissionFailure(opts, err)
		// v1 stays authoritative: skip v2 when v1 failed to record.
		return err
	}
	if group := rp.receiptGroup(); group != nil {
		_ = rp.owner.emitGroupV2Receipt(group, opts, false)
		return nil
	}
	_ = emitV2(rp.v2EmitterPtr, opts, func(err error) {
		recordV2ReceiptEmitFailure(rp.metrics)
		logV2EmitFailure(rp.logger, rp.v2EmitFailLog(), opts, err)
	})
	return nil
}

func (rp *ReverseProxyHandler) emitReceiptFailureMarker(e *receipt.Emitter, opts receipt.EmitOpts, pattern, verdict string) error {
	if group := rp.receiptGroup(); group != nil {
		marker := receiptEmissionFailureMarkerOpts(opts, pattern, verdict)
		if err := group.shards.EmitDurable(marker); err != nil {
			rp.logReceiptEmissionFailure(marker, err)
			return err
		}
		return nil
	}
	return emitReceiptFailureMarkerWithLogger(e, opts, pattern, verdict, rp.logReceiptEmissionFailure)
}

func (rp *ReverseProxyHandler) recordReceiptEmitterUnavailable(opts receipt.EmitOpts) error {
	if rp != nil && rp.metrics != nil {
		rp.metrics.RecordEmitFailure(receipt.FailReasonUnavailable)
	}
	if rp != nil {
		rp.logReceiptEmissionFailure(opts, errReceiptEmitterUnavailable)
	}
	return errReceiptEmitterUnavailable
}

func (rp *ReverseProxyHandler) logResponseReceiptBlock(actx audit.LogContext, err error) {
	rp.recordRequiredReceiptBlock(err, TransportReverse)
	if rp != nil && rp.logger != nil {
		rp.logger.LogBlocked(actx, receiptEmissionFailedLayer, receiptEmissionBlockReason)
	}
}

func (rp *ReverseProxyHandler) recordRequiredReceiptBlock(err error, transport string) {
	if rp == nil || rp.metrics == nil {
		return
	}
	rp.metrics.RecordRequiredReceiptBlock(requiredReceiptBlockMetricReason(err), transport)
}

func (rp *ReverseProxyHandler) logReceiptEmissionFailure(opts receipt.EmitOpts, err error) {
	if rp == nil || rp.logger == nil || err == nil {
		return
	}
	rp.logger.LogError(audit.NewRequestLogContext(opts.RequestID), receiptEmissionError(opts, err))
}

func (rp *ReverseProxyHandler) logReceiptChannelBroken(opts receipt.EmitOpts, err error) {
	if rp == nil {
		return
	}
	logReceiptChannelBrokenTo(rp.logger, opts, err)
}

func reverseTargetURL(upstream *url.URL, r *http.Request) string {
	if upstream == nil || r == nil || r.URL == nil {
		return ""
	}
	target := *upstream
	target.Path = joinReversePaths(upstream.Path, r.URL.Path)
	target.RawPath = ""
	target.ForceQuery = upstream.ForceQuery || r.URL.ForceQuery
	switch {
	case upstream.RawQuery == "":
		target.RawQuery = r.URL.RawQuery
	case r.URL.RawQuery == "":
		target.RawQuery = upstream.RawQuery
	default:
		target.RawQuery = upstream.RawQuery + "&" + r.URL.RawQuery
	}
	return target.String()
}

func joinReversePaths(basePath, reqPath string) string {
	baseSlash := strings.HasSuffix(basePath, "/")
	reqSlash := strings.HasPrefix(reqPath, "/")
	var joined string
	switch {
	case baseSlash && reqSlash:
		joined = basePath + reqPath[1:]
	case !baseSlash && !reqSlash:
		joined = basePath + "/" + reqPath
	default:
		joined = basePath + reqPath
	}
	return cleanReversePath(joined)
}

func cleanReversePath(joined string) string {
	cleaned := path.Clean(joined)
	if strings.HasSuffix(joined, "/") && cleaned != "/" {
		return cleaned + "/"
	}
	return cleaned
}

// SetReloadLock lets ServeHTTP snapshot cfg/scanner/emitter state coherently
// with Proxy.Reload publication.
func (rp *ReverseProxyHandler) SetReloadLock(mu *sync.RWMutex) {
	rp.reloadMu = mu
}

// SetRedactionRuntimePtr attaches the atomic pointer to the request-body
// redaction runtime snapshot. The pointer dereferences to nil when redaction
// is disabled, so scanRequestBody will skip the redaction step gracefully.
// Must be called before serving requests if redaction is enabled.
func (rp *ReverseProxyHandler) SetRedactionRuntimePtr(ptr *atomic.Pointer[redactionRuntime]) {
	rp.redactionRuntimePtr = ptr
}

type reverseRuntimeSnapshot struct {
	egressRun        *egresswriter.Run
	releaseEgressRun func()
	cfg              *config.Config
	sc               *scanner.Scanner
	edition          edition.Edition
	identity         edition.AgentIdentity
	admissionEmitter *envelope.Emitter
	inboundVerifier  *envelope.Verifier
	contractLoader   *contractruntime.Loader
}

// snapshotRuntime also names the agent of r, unless r is nil or carries a name
// already. Checking that name needs the scanners of this snapshot, and a reload can
// close them once the lock is released.
func (rp *ReverseProxyHandler) snapshotRuntime(r *http.Request) reverseRuntimeSnapshot {
	if rp.reloadMu != nil {
		rp.reloadMu.RLock()
		defer rp.reloadMu.RUnlock()
	}
	snap := reverseRuntimeSnapshot{
		cfg: rp.cfgPtr.Load(),
		sc:  rp.scPtr.Load(),
	}
	if rp.egressRunPtr != nil {
		snap.egressRun = rp.egressRunPtr.Load()
	}
	if rp.editionPtr != nil {
		if editionSnap := rp.editionPtr.Load(); editionSnap != nil {
			snap.edition = editionSnap.Edition
		}
	}
	if rp.envelopeEmitterPtr != nil {
		snap.admissionEmitter = rp.envelopeEmitterPtr.Load()
	}
	if rp.envelopeVerifierPtr != nil {
		snap.inboundVerifier = rp.envelopeVerifierPtr.Load()
	}
	if rp.contractLoaderPtr != nil {
		snap.contractLoader = rp.contractLoaderPtr.Load()
	}
	if r != nil {
		if agent, _ := r.Context().Value(ctxKeyAgent).(string); agent == "" {
			snap.identity = rp.resolveAgentIdentity(r, snap.cfg, snap.edition, snap.sc)
		}
	}
	return snap
}

// snapshotAndAcquire reads the current runtime snapshot and registers the
// loaded scanner for in-flight protection. Returns the snapshot, a
// release func (a no-op release is always safe to invoke), and ok=true
// when acquisition succeeded. Callers defer release unconditionally; on
// ok=false they MUST fail the request closed rather than scan against
// an unpinned closed instance. Three back-to-back acquisition failures
// only happen under reload thrash that publishes a successor faster
// than a request can register; surfacing that as a 503 is preferable to
// silently scanning on torn-down state.
func (rp *ReverseProxyHandler) snapshotAndAcquire(r *http.Request) (reverseRuntimeSnapshot, func(), bool) {
	for range 5 {
		snap := rp.snapshotRuntime(r)
		if snap.sc == nil {
			return snap, func() {}, false
		}
		releaseSc, ok := snap.sc.BeginUse()
		if !ok {
			continue
		}
		if snap.egressRun == nil {
			return snap, releaseSc, true
		}
		if releaseRun, runOK := snap.egressRun.BeginUse(); runOK {
			snap.releaseEgressRun = releaseRun
			return snap, func() {
				releaseRun()
				releaseSc()
			}, true
		}
		// If a replacement run has already been published, retry so the
		// request pins the replacement instead of touching a retiring run.
		if rp.egressRunPtr != nil && rp.egressRunPtr.Load() != snap.egressRun {
			releaseSc()
			continue
		}
		return snap, releaseSc, true
	}
	return rp.snapshotRuntime(r), func() {}, false
}

// recordRequestBlockSignal feeds an adaptive SignalBlock for an enforce-mode
// request-scan block that returns BEFORE the end-of-handler session-activity
// recording. The forward proxy records session activity ahead of its
// enforce-mode block return (forward.go handleForwardHTTP, "record BEFORE the
// enforce-mode early return"), so a blocked forward request still contributes a
// SignalBlock to its adaptive scope. Reverse's URL- and header-DLP enforce
// blocks return earlier, so without this a run of blocked reverse DLP requests
// leaves the scoped adaptive score at zero and a caller probing URL- or
// header-embedded secrets never escalates. It reuses the same helper, session
// key (sessionKeyFor(cfg, agent, clientIP, actorAuth)) and upstream-host scope the end-of-handler
// recording uses, so a blocked request records exactly once: it returns before
// that later recording, never reaching it. A nil owner has no session manager
// (matching the guard on the end-of-handler recording), and
// recordSessionActivityWithUserAgent is inert when session profiling is disabled,
// so this can only ADD a denial signal, never remove one.
//
// A DLP block to an adaptive-exempt upstream is score-neutral, mirroring the
// forward proxy's CONNECT header-DLP block (forward.go handleConnect, "record as
// allowed with deferClean=true so session profiling tracks the domain but neither
// escalation signals nor clean-decay fire. Blocked exempt traffic is
// score-neutral"). Auth headers and tokens to a trusted destination are expected
// and must not feed escalation, so the exempt case records the activity as
// ALLOWED (with DeferClean so the allow does not fire a clean decay either) while
// the caller still returns the DLP 403. The 403 is unconditional; only the
// adaptive scoring differs by exemption.
//
// scannerName and reason carry the actual finding so the classified-denial dedup
// fingerprints (scope + scanner + reason + policy) the same way the forward,
// fetch and intercept paths do: identical retries score once, a different
// finding on the same upstream scores in its own right.
func (rp *ReverseProxyHandler) recordRequestBlockSignal(r *http.Request, agent, clientIP, requestID string, actorAuth envelope.ActorAuth, cfg *config.Config, scannerName, reason string) {
	rp.recordRequestRefusal(r, agent, clientIP, requestID, actorAuth, cfg, scannerName, reason, false)
}

// recordRequestRefusal records a refused request's session activity. A
// refusal caused only by wording keeps the activity, burst and baseline
// accounting but adds no adaptive points.
func (rp *ReverseProxyHandler) recordRequestRefusal(r *http.Request, agent, clientIP, requestID string, actorAuth envelope.ActorAuth, cfg *config.Config, scannerName, reason string, wordingOnly bool) {
	if rp.owner == nil {
		return
	}
	// Uses exempt_domains (adaptive trust), not api_allowlist (reachability),
	// scoped to the upstream host the SignalBlock would be recorded against.
	result := scanner.Result{Allowed: false, Scanner: scannerName, Reason: reason, Score: 0.9}
	if isAdaptiveExempt(rp.upstream.Hostname(), cfg.AdaptiveEnforcement.ExemptDomains) {
		result = scanner.Result{Allowed: true}
	}
	rp.owner.recordSessionActivityWithUserAgent(sessionActivityOptions{
		ClientIP:       clientIP,
		Agent:          agent,
		Hostname:       rp.upstream.Hostname(),
		RequestID:      requestID,
		UserAgent:      r.UserAgent(),
		ActorAuth:      actorAuth,
		Result:         result,
		Config:         cfg,
		Logger:         rp.logger,
		DeferClean:     true,
		WordingRefusal: wordingOnly,
	})
}

// recordBodyBlockSignal scores a body-scan block the way the URL and header
// blocks are scored. Only a concrete DLP or injection finding counts: entropy
// alone does not raise the adaptive score, and a fail-closed transport or
// receipt failure is an operational refusal, not evidence about the caller.
// Without this a caller whose every request is refused on its body never
// escalates, while the same secret in a URL or /fetch does. A memory stop with
// only informational DLP matches and no injection finding is skipped too: the
// proxy ran out of memory, and those matches are not a secret.
func (rp *ReverseProxyHandler) recordBodyBlockSignal(r *http.Request, cfg *config.Config, result BodyScanResult, in reverseBlockReceiptInput, clientIP, requestID, layer, reason string) {
	if result.IsMemoryStopOnly() || (len(result.DLPMatches) == 0 && len(result.InjectionMatches) == 0) {
		return
	}
	rp.recordRequestRefusal(r, in.Agent, clientIP, requestID, in.ActorAuth, cfg, layer, reason, result.IsWordingOnly())
}

// recordRequestWarningSignal records the same zero-point observation used
// by forward request-header DLP when a reverse URL or header DLP
// finding is observed without an enforce-mode block. The ordinary session
// activity recorded later tracks the request but deliberately defers clean
// decay, so it cannot stand in for this finding signal.
func (rp *ReverseProxyHandler) recordRequestWarningSignal(agent, clientIP, requestID string, actorAuth envelope.ActorAuth, cfg *config.Config) *SessionState {
	if rp.owner == nil || !cfg.AdaptiveEnforcement.Enabled || isAdaptiveExempt(rp.upstream.Hostname(), cfg.AdaptiveEnforcement.ExemptDomains) {
		return nil
	}
	sm := rp.owner.sessionMgrPtr.Load()
	if sm == nil {
		return nil
	}
	key := sessionKeyFor(cfg, agent, clientIP, actorAuth)
	rec := sm.GetOrCreate(key)
	recordAdaptiveSignalForScope(rec, adaptiveScopeForHost(rp.upstream.Hostname()), session.SignalWarning, &cfg.AdaptiveEnforcement, &cfg.Airlock, decide.EscalationParams{
		Threshold: cfg.AdaptiveEnforcement.EscalationThreshold,
		Logger:    rp.logger,
		Metrics:   rp.metrics,
		Session:   key,
		ClientIP:  clientIP,
		RequestID: requestID,
	})
	return rec
}

// ServeHTTP handles incoming requests: scan the request body for DLP,
// then forward to upstream via the reverse proxy.
func (rp *ReverseProxyHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w = withBlockCard(rp.lookupResponseWriter(w), r)
	// A response block replaces the upstream response before any writer sees
	// it, so the style also travels on the outbound request's context.
	r = r.WithContext(context.WithValue(r.Context(), refusalStyleKey{}, refusalStyleOf(w)))
	r = withholdRequestMethod(rp.owner.withReceiptEvidence(r))
	// Registered first so it runs last: the exposure holds armed for this
	// response end after the outcome flush and receipt delivery confirmation.
	// See responseExposureHolds for the receipts-off hand-off.
	delivery := &reverseDeliveryObserver{}
	var forwardWriter *reverseInformationalGuardWriter
	defer delivery.finish()
	var selectedReceiptShard receipt.EmitOpts
	var admissionErr error
	if rp.owner != nil {
		selectedReceiptShard, admissionErr = rp.owner.reserveReceiptAdmission()
	} else {
		selectedReceiptShard, admissionErr = rp.receiptEmitter().AdmitNative(receipt.EmitOpts{}, nativeRequestRecords)
		selectedReceiptShard, admissionErr = rp.resolveNativeAdmission(rp.cfgPtr.Load(), selectedReceiptShard, admissionErr)
		if admissionErr == nil {
			selectedReceiptShard, admissionErr = selectedReceiptShard.ReserveNativeTerminal()
		}
	}
	if admissionErr != nil {
		refuseReceiptAdmission(w, admissionErr, nil)
		return
	}
	defer selectedReceiptShard.ReleaseNativeAdmission()
	requestCtx, stopNativeRequest := rp.owner.nativeRequestContext(r.Context(), w, selectedReceiptShard)
	defer stopNativeRequest()
	warnCtx, finishWarnings := receipt.WithDLPWarningBudget(requestCtx, rp.receiptEmitter(), selectedReceiptShard)
	if rp.owner != nil {
		warnCtx, finishWarnings = rp.owner.receiptWarningContext(requestCtx, selectedReceiptShard)
	}
	defer finishWarnings()
	r = r.WithContext(warnCtx)
	r = r.WithContext(context.WithValue(r.Context(), ctxKeyReceiptShard, selectedReceiptShard))
	snap, releaseScanner, scOK := rp.snapshotAndAcquire(r)
	defer releaseScanner()
	cfg := snap.cfg
	clientIP, requestID := requestMeta(r)
	agent, _ := r.Context().Value(ctxKeyAgent).(string)
	agentAuth := agentAuthFromContext(r.Context())
	resolvedIdentity := edition.AgentIdentity{Name: agent, Auth: envelope.ActorAuth(agentAuth)}
	if agent == "" {
		resolvedIdentity = snap.identity
		agent = resolvedIdentity.Name
		agentAuth = string(resolvedIdentity.Auth)
	}
	w = rp.owner.withAdaptiveRefusal(w, adaptiveRefusalOptions{config: cfg, agent: agent, clientIP: clientIP, auth: resolvedIdentity.Auth, host: func() string { return rp.upstream.Hostname() }, transport: TransportReverse})
	emitReverseReceipt := func(opts receipt.EmitOpts) {
		opts = withReceiptShard(opts, selectedReceiptShard)
		if snap.cfg != nil {
			opts = withReceiptConfig(opts, snap.cfg)
		}
		if rp.emitRecordedReceipt(opts) {
			blockreason.SetRecordedReceipt(w.Header(), opts.ActionID)
		}
	}
	// logRefusal keeps the answer findable: the caller gets this request's ID, and
	// "pipelock explain event" looks it up in the audit log.
	logRefusal := func(layer, reason, class string) {
		actx := newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: reverseTargetURL(rp.upstream, r), ClientIP: clientIP, RequestID: requestID, Agent: agent})
		rp.logger.LogBlockedDetail(actx, layer, reason, audit.BlockDetail{Class: class})
	}
	// Early gates refuse before reverse request inspection, so name only the
	// configured upstream and nothing the caller sent.
	refuseEarly := func(layer, reason string, detail audit.BlockDetail) {
		f := earlyRefusal{layer: layer, reason: reason, detail: detail, clientIP: clientIP, requestID: requestID, agent: agent}
		if rp.upstream != nil {
			f.checkedURL = rp.upstream.String()
		}
		// The first gates run before the request context carries the identity.
		ctx := withAgentProvenance(r.Context(), resolvedIdentity.Auth, resolvedIdentity.ReverseAttribution())
		logEarlyRefusal(ctx, rp.logger, f)
	}
	// Only enforcing matches affect cancellation. Audit also keeps warning
	// matches observed before the path or header scan stopped.
	refuseRequestScanError := func(err error, scanResult scanner.TextDLPResult) bool {
		if !errors.Is(err, scanner.ErrTextDLPIncomplete) {
			return false
		}
		targetURL := reverseTargetURL(rp.upstream, r)
		actx := newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent})
		if len(scanResult.Matches) == 0 && requestClientCanceled(r.Context()) {
			logRequestCanceled(rp.logger, actx, err.Error())
			writeClientCanceled(w)
			return true
		}
		reason := "request scan failed: " + err.Error()
		detail := bodyBlockDetail(BodyScanResult{ScanError: err.Error(), DLPMatches: scanResult.Findings()})
		rp.logger.LogBlockedDetail(actx, scanner.ScannerContext, err.Error(), detail)
		rp.metrics.RecordReverseProxyRequest(r.Method, "503")
		rp.metrics.RecordReverseProxyScanBlocked(scanDirectionRequest, "scan_error")
		emitReverseReceipt(receipt.EmitOpts{
			ActionID: receipt.NewActionID(), Verdict: config.ActionBlock,
			Layer: scanner.ScannerContext, Pattern: reason, Transport: TransportReverse,
			Method: r.Method, Target: targetURL, RequestID: requestID, Agent: agent,
		})
		writeReverseProxyBlock(w, http.StatusServiceUnavailable,
			blockInfoFor(blockreason.ParseError, scanner.ScannerContext).WithRequestID(requestID), reason)
		return true
	}
	if !scOK {
		// Reload thrash or no live scanner. Fail closed at the request
		// level rather than scan on an unpinned, possibly-closed scanner.
		// Attest the deny so an operator reconstructing the enforcement
		// timeline from receipts sees the request resolved to a verdict.
		refuseEarly(scannerLabelUnavailable, scannerPatternUnavailable, audit.BlockDetail{Class: audit.BlockClassInfrastructureError})
		rp.metrics.RecordReverseProxyRequest(r.Method, "503")
		emitReverseReceipt(receipt.EmitOpts{
			ActionID:  receipt.NewActionID(),
			Verdict:   config.ActionBlock,
			Layer:     scannerLabelUnavailable,
			Pattern:   scannerPatternUnavailable,
			Transport: "reverse",
			Method:    r.Method,
			Target:    r.URL.String(),
			RequestID: requestID,
			Agent:     agent,
		})
		writeReverseProxyBlock(w, http.StatusServiceUnavailable,
			blockInfoFor(blockreason.PatternUnavailable, scannerLabelUnavailable).WithRequestID(requestID),
			scannerPatternUnavailable)
		return
	}
	sc := snap.sc
	admissionEmitter := snap.admissionEmitter
	correlation := requestCorrelation(r, cfg, sc)
	// Put the grade on the request as soon as identity resolves. The collision
	// audit below builds its context from r.Context(), and the reverse handler
	// otherwise attaches the grade much further down, so the one event that
	// reports a suspicious identity was reporting unknown provenance even for a
	// bound agent.
	// The resolver supplies attribution here. The reverse route applies its
	// own configuration even if that resolver recognized a named profile.
	provenance := withAgentProvenance(withPolicyAgent(r.Context(), resolvedIdentity), resolvedIdentity.Auth, resolvedIdentity.ReverseAttribution())
	r = r.WithContext(withCorrelation(provenance, correlation))
	targetURL := reverseTargetURL(rp.upstream, r)
	r, methodFinding := admitRequestMethod(r, cfg, sc, scanner.DLPWarnContext{
		URL: targetURL, ClientIP: clientIP, RequestID: requestID,
		Agent: agent, Transport: TransportReverse, PolicyHash: cfg.CanonicalPolicyHash(),
	}, rp.metrics)
	if unsupportedInspectionRange(r) {
		rp.logger.LogBlocked(newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent}), "browser_cache", unsupportedRangeMessage)
		rp.metrics.RecordReverseProxyScanBlocked(scanDirectionRequest, "browser_cache")
		rp.metrics.RecordReverseProxyRequest(r.Method, "403")
		emitReverseReceipt(receipt.EmitOpts{
			ActionID: receipt.NewActionID(), Verdict: config.ActionBlock, Layer: "browser_cache", Pattern: string(blockreason.ResponseIncomplete),
			Transport: TransportReverse, Method: r.Method, Target: targetURL, RequestID: requestID, Agent: agent,
		})
		// Reverse clients decode denials as ReverseProxyBlockResponse JSON.
		writeReverseProxyBlock(w, http.StatusForbidden,
			blockInfoFor(blockreason.ResponseIncomplete, "browser_cache").WithRequestID(requestID),
			unsupportedRangeMessage)
		return
	}

	// Bound identities ignore request labels, as bound defaults do. Only
	// rejected self-declared identities produce a reserved-name collision.
	if envelope.NormalizeActorAuth(agentAuth) != envelope.ActorAuthBound {
		reservedAgent, ok := edition.RejectedSelfDeclaredReservedControlActor(r, cfg.DefaultAgentIdentity, cfg.BindDefaultAgentIdentity)
		if ok {
			auditAgent := agent
			if auditAgent == "" {
				auditAgent = agentAnonymous
			}
			rp.logger.LogAgentIdentityCollision(
				newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: audit.RedactContentBearingURL(targetURL), ClientIP: clientIP, RequestID: requestID, Agent: auditAgent}),
				reservedAgent,
			)
		}
	}
	var reverseGate ContractGateOutput
	withReverseContractReceipt := func(opts receipt.EmitOpts) receipt.EmitOpts {
		if reverseGate.HasContractContext() {
			opts = withContractReceipt(reverseGate, opts)
		}
		return opts
	}
	ctx := scanner.WithDLPWarnContext(r.Context(), scanner.DLPWarnContext{
		Method: r.Method, URL: targetURL, ClientIP: clientIP,
		RequestID: requestID, Agent: agent, Transport: "reverse", PolicyHash: cfg.CanonicalPolicyHash(),
	})
	ctx = context.WithValue(ctx, ctxKeyClientIP, clientIP)
	ctx = context.WithValue(ctx, ctxKeyRequestID, requestID)
	ctx = context.WithValue(ctx, ctxKeyAgent, agent)
	// WithDLPWarnContext derives from r.Context(), preserving provenance
	// and correlation for the response path.
	ctx = context.WithValue(ctx, ctxKeyReverseEnvelopeCfg, cfg)
	ctx = context.WithValue(ctx, ctxKeyReverseScanner, sc)
	responseReceiptState := &reverseResponseReceiptState{client: w, header: w.Header()}
	defer responseReceiptState.memory.release()
	ctx = context.WithValue(ctx, ctxKeyReverseResponseReceipt, responseReceiptState)
	r = r.WithContext(ctx)
	if cfg.ReverseProxy.Profile == config.ReverseProxyProfileSubmit && cfg.ReverseProxy.RequestTimeoutSeconds > 0 {
		timeoutCtx, cancel := context.WithTimeout(r.Context(), time.Duration(cfg.ReverseProxy.RequestTimeoutSeconds)*time.Second)
		defer cancel()
		r = r.WithContext(timeoutCtx)
	}

	if !methodFinding.refused() {
		if err := withOutboundRequestMethod(r, func() error { return verifyInboundEnvelope(r, cfg, snap.inboundVerifier) }); err != nil {
			rp.logger.LogError(audit.NewMethodLogContext(r.Method), fmt.Errorf("inbound envelope verify rejected reverse: %w", err))
			recordInboundEnvelopeVerify(rp.metrics, cfg, err)
			pattern := inboundEnvelopeFailurePattern(err)
			refuseEarly(blockLayerMediationEnvelope, pattern, audit.BlockDetail{})
			rp.metrics.RecordReverseProxyRequest(r.Method, "403")
			rp.metrics.RecordReverseProxyScanBlocked(scanDirectionRequest, blockLayerMediationEnvelope)
			emitReverseReceipt(receipt.EmitOpts{
				ActionID:  receipt.NewActionID(),
				Verdict:   config.ActionBlock,
				Layer:     blockLayerMediationEnvelope,
				Pattern:   pattern,
				Transport: "reverse",
				Method:    r.Method,
				Target:    r.URL.String(),
				RequestID: requestID,
				Agent:     agent,
			})
			writeReverseProxyBlock(w, http.StatusForbidden,
				blockInfoFor(blockreason.EnvelopeVerifyFailed, blockLayerMediationEnvelope).WithRequestID(requestID),
				"inbound mediation envelope verification failed")
			return
		}
		recordInboundEnvelopeVerify(rp.metrics, cfg, nil)
	}
	// Strip inbound mediation envelope headers after optional trust
	// verification so forged mediation metadata cannot survive to upstreams.
	envelope.StripInbound(r.Header)

	// Kill switch: deny all traffic when active.
	if rp.ks != nil && rp.ks.IsActive() {
		gate, gateErr := EvaluateGate(ContractGateInput{
			Loader:           snap.contractLoader,
			Agent:            policyAgent(r.Context(), agent),
			URL:              targetURL,
			Method:           r.Method,
			EffectiveAction:  config.ActionAllow,
			ScannerVerdict:   config.ActionAllow,
			KillSwitchActive: true,
			Transport:        TransportReverse,
		})
		if gateErr == nil && gate.Verdict == config.ActionBlock {
			reverseGate = gate
			reason := gate.Reason
			if reason == "" {
				reason = gate.WinningSource
			}
			rp.logger.LogBlocked(newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent}), blockLayerContract, reason)
			rp.metrics.RecordReverseProxyRequest(r.Method, "403")
			rp.metrics.RecordReverseProxyScanBlocked(scanDirectionRequest, blockLayerContract)
			rp.metrics.RecordKillSwitchDenial("reverse_proxy", killSwitchEgressEndpoint)
			emitReverseReceipt(withReverseContractReceipt(receipt.EmitOpts{
				ActionID:  receipt.NewActionID(),
				Verdict:   config.ActionBlock,
				Layer:     blockLayerContract,
				Pattern:   reason,
				Transport: TransportReverse,
				Method:    r.Method,
				Target:    targetURL,
				RequestID: requestID,
				Agent:     agent,
			}))
			writeReverseProxyBlock(w, http.StatusForbidden,
				blockInfoFor(blockreason.KillSwitchActive, "kill_switch").WithRequestID(requestID),
				reason)
			return
		}
		// One audit event per refusal: the 403 branch above records the
		// contract decision; this 503 records the kill switch, so its request
		// ID resolves to an event whether or not the contract gate errored.
		rp.logger.LogBlocked(newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent}), "kill_switch", killSwitchActiveReason)
		rp.metrics.RecordReverseProxyRequest(r.Method, "503")
		rp.metrics.RecordKillSwitchDenial("reverse_proxy", killSwitchEgressEndpoint)
		writeReverseProxyBlock(w, http.StatusServiceUnavailable,
			blockInfoFor(blockreason.KillSwitchActive, "").WithRequestID(requestID),
			"kill switch active")
		return
	}

	// Submit-profile gate (no-op when cfg.ReverseProxy.Profile == "").
	// Runs BEFORE URL DLP and body scanning so denied requests do not
	// consume scanner cycles and so the operator's tighter rules (method
	// allowlist, exact-path match, raw-path canonicality, body cap) are
	// applied before generic checks.
	if gate := evaluateSubmitProfileGate(cfg, r); !gate.Allowed {
		refuseEarly(scannerLabelSubmitProfile, gate.auditReason(), audit.BlockDetail{})
		rp.metrics.RecordReverseProxyRequest(r.Method, strconv.Itoa(gate.Status))
		rp.metrics.RecordReverseProxyScanBlocked(scanDirectionRequest, scannerLabelSubmitProfile)
		writeReverseProxyBlock(w, gate.Status, gate.Block.WithRequestID(requestID), gate.Reason)
		return
	}

	// Submit-profile upstream-URL scan (no-op when profile is empty).
	// The generic reverse proxy skips the full URL pipeline because the
	// upstream is operator-configured; submit profile tightens this so
	// the scanner still flags blocklist hits, rate-limit-blown
	// destinations, or pattern-matching anomalies on the upstream URL
	// before we forward. The target is the full upstream URL the
	// request will actually reach, not the path-only r.URL the proxy
	// sees from the client.
	egressTracker := rp.newReverseEgressTracker(r.Context(), snap)
	r = r.WithContext(egressTracker.withContext(r.Context()))
	defer egressTracker.close(r.Context())
	if cfg.ReverseProxy.Profile == config.ReverseProxyProfileSubmit {
		urlCheck := rp.metrics.BeginEgressCheck()
		urlResult := sc.Scan(r.Context(), targetURL)
		urlCheck.Finish(egressobserve.URL(urlResult))
		rp.metrics.RecordURLDecisions(TransportReverse, urlResult.Decisions)
		if err := rp.recordCredentialAudienceAllows(cfg, newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent}), urlResult.CredentialAudienceAllows, r.Method, targetURL, requestID, agent, withReceiptCredentialContext(receiptShardFromContext(r.Context()), r.Context())); err != nil {
			if refuseReceiptCapacity(w, err, nil) {
				return
			}
			blockedErr := newCredentialAudienceReceiptBlockedRequest(err)
			rp.logger.LogBlocked(newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent}), blockedErr.layer, blockedErr.detail)
			rp.metrics.RecordReverseProxyRequest(r.Method, "403")
			writeReverseProxyBlock(w, http.StatusForbidden,
				blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(requestID),
				blockedErr.reason)
			return
		}
		if err := egressTracker.recordAudienceAllows(r.Context(), SiteReverseURLTarget, urlResult.CredentialAudienceAllows); err != nil {
			blockedErr := newReceiptEmissionBlockedRequest(err)
			rp.logger.LogBlocked(newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent}), blockedErr.layer, blockedErr.detail)
			rp.metrics.RecordReverseProxyRequest(r.Method, "403")
			writeReverseProxyBlock(w, http.StatusForbidden,
				blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(requestID),
				blockedErr.reason)
			return
		}
		if err := egressTracker.recordExemptions(SiteReverseURLTarget, urlExemptions(urlResult)); err != nil {
			blockedErr := newReceiptEmissionBlockedRequest(err)
			rp.logger.LogBlocked(newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent}), blockedErr.layer, blockedErr.detail)
			rp.metrics.RecordReverseProxyRequest(r.Method, "403")
			writeReverseProxyBlock(w, http.StatusForbidden,
				blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(requestID), blockedErr.reason)
			return
		}
		if !urlResult.Allowed {
			if clientCanceledContextRefusal(r.Context(), urlResult) {
				logRequestCanceled(rp.logger, newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent}), urlResult.Reason)
				writeClientCanceled(w)
				return
			}
			if urlResult.Scanner == scanner.ScannerDLP || urlResult.Scanner == scanner.ScannerCoreDLP {
				cls := egressevidence.PatternConfigured
				if urlResult.Scanner == scanner.ScannerCoreDLP {
					cls = egressevidence.PatternCoreFloor
				}
				egressTracker.recordBlocked(r.Context(), SiteReverseURLTarget, cls, urlResult.Scanner)
			}
			rp.metrics.RecordReverseProxyRequest(r.Method, "403")
			rp.metrics.RecordReverseProxyScanBlocked(scanDirectionRequest, scannerLabelSubmitProfile)
			reason := urlResult.Reason
			if reason == "" {
				reason = "submit profile: upstream URL scan denied"
			}
			detail := auditDetailFromResult(urlResult)
			auditReason := reason
			if queryReason, ok := scanner.URLAuditQueryReason(reason); ok {
				auditReason = queryReason
				detail.RemediationHint = scanner.OperatorHintForResult(urlResult.Scanner, reason)
			}
			refuseEarly(urlResult.Scanner, auditReason, detail)
			writeReverseProxyBlock(w, http.StatusForbidden,
				blockInfoForResult(urlResult).WithRequestID(requestID),
				reason)
			return
		}
	}

	if methodFinding.refused() {
		if methodFinding.err != nil {
			defer egressTracker.recordIncompleteInspection()
		}
		if len(methodFinding.matches) == 0 {
			refuseRequestScanError(methodFinding.err, scanner.TextDLPResult{InformationalMatches: methodFinding.informational})
			return
		}
		reason := methodFinding.reason()
		rp.logger.LogBlocked(newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent}), scanner.ScannerDLP, reason)
		rp.recordRequestBlockSignal(r, agent, clientIP, requestID, resolvedIdentity.Auth, cfg, scanner.ScannerDLP, reason)
		rp.metrics.RecordReverseProxyRequest(r.Method, "403")
		rp.metrics.RecordReverseProxyScanBlocked(scanDirectionRequest, "method_dlp")
		emitReverseReceipt(receipt.EmitOpts{
			ActionID: receipt.NewActionID(), Verdict: config.ActionBlock, Layer: scanner.ScannerDLP, Pattern: reason,
			Transport: TransportReverse, Method: r.Method, Target: targetURL, RequestID: requestID, Agent: agent,
		})
		egressTracker.recordBlocked(r.Context(), SiteReverseMethod, reversePatternClass(methodFinding.matches), firstDLPPatternName(methodFinding.matches))
		writeReverseProxyBlock(w, http.StatusForbidden,
			blockInfoFor(blockreason.DLPMatch, scanner.ScannerDLP).WithRequestID(requestID), reason)
		return
	}

	if methodFinding.observed() {
		rp.logger.LogAnomaly(newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent}), scanner.ScannerDLP, methodFinding.reason(), 1)
	}
	if methodFinding != nil {
		matches := methodFinding.matches
		if len(matches) == 0 {
			matches = methodFinding.informational
		}
		if err := egressTracker.recordForward(
			r.Context(), SiteReverseMethod, reversePatternClass(matches), firstDLPPatternName(matches),
			egressevidence.FindingObserve, egressevidence.ByteFormOriginal,
			egressevidence.Authorization{Kind: egressevidence.AuthorizationNone},
		); err != nil {
			blockedErr := newReceiptEmissionBlockedRequest(err)
			rp.logger.LogBlocked(newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent}), blockedErr.layer, blockedErr.detail)
			rp.metrics.RecordReverseProxyRequest(r.Method, "403")
			writeReverseProxyBlock(w, http.StatusForbidden,
				blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(requestID),
				blockedErr.reason)
			return
		}
	}

	// Scan request path and query for DLP patterns. Secrets embedded in
	// the URL path or query string would bypass body/header DLP without
	// this check. Intentionally not gated by RequestBodyScanning.Enabled:
	// URL-based exfiltration must always be caught even when body scanning
	// is disabled. Only the path+query are agent-controlled; the upstream
	// host is operator-configured so we skip the full URL pipeline (SSRF,
	// blocklist, rate limit) which only applies to agent-chosen destinations.
	hasFinding := methodFinding.observed()
	var requestSignalRecorders [2]*SessionState
	requestEffectiveAction := scannerVerdictForGate(hasFinding)
	requestScannerVerdict := requestEffectiveAction
	if pathQuery := r.URL.RequestURI(); pathQuery != "" {
		pathCheck := rp.metrics.BeginEgressCheck()
		pathDLP := sc.ScanTextForDLP(r.Context(), pathQuery)
		pathCheck.Finish(egressobserve.Text(pathDLP))
		if refuseRequestScanError(pathDLP.Err(), pathDLP) {
			return
		}
		filteredMatches, audienceAllows := sc.FilterTextDLPMatchesForDestination(pathDLP.Matches, targetURL, "url")
		pathDLP.Matches = filteredMatches
		if err := rp.recordCredentialAudienceAllows(cfg, newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent}), audienceAllows, r.Method, targetURL, requestID, agent, withReceiptCredentialContext(receiptShardFromContext(r.Context()), r.Context())); err != nil {
			if refuseReceiptCapacity(w, err, nil) {
				return
			}
			blockedErr := newCredentialAudienceReceiptBlockedRequest(err)
			rp.logger.LogBlocked(newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent}), blockedErr.layer, blockedErr.detail)
			rp.metrics.RecordReverseProxyRequest(r.Method, "403")
			writeReverseProxyBlock(w, http.StatusForbidden,
				blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(requestID),
				blockedErr.reason)
			return
		}
		if err := egressTracker.recordAudienceAllows(r.Context(), SiteReverseURLPath, audienceAllows); err != nil {
			blockedErr := newReceiptEmissionBlockedRequest(err)
			rp.logger.LogBlocked(newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent}), blockedErr.layer, blockedErr.detail)
			rp.metrics.RecordReverseProxyRequest(r.Method, "403")
			writeReverseProxyBlock(w, http.StatusForbidden,
				blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(requestID),
				blockedErr.reason)
			return
		}
		if len(pathDLP.Matches) == 0 {
			pathDLP.Clean = true
		}
		if pathDLP.Incomplete {
			egressTracker.recordIncompleteInspection()
		}

		// Capture observer: record reverse proxy URL DLP verdict for policy replay.
		{
			urlDLPAction := config.ActionAllow
			if !pathDLP.Clean {
				urlDLPAction = cfg.RequestBodyScanning.Action
				if urlDLPAction == "" {
					urlDLPAction = config.ActionBlock
				}
				// The record must carry the verdict the live path enforces,
				// including the critical-credential hard block below.
				if shouldHardBlockRequestDLP(pathDLP.Matches, cfg) {
					urlDLPAction = config.ActionBlock
				}
			}
			captureAgent := reverseCaptureAgent(r)
			rp.captureObs.ObserveDLPVerdict(r.Context(), &capture.DLPVerdictRecord{
				Subsurface:        "dlp_reverse_url",
				Transport:         "reverse",
				SessionID:         captureSessionKey(captureAgent, reverseClientIP(r)),
				SessionIDOriginal: captureSessionKeyOriginal(captureAgent, reverseClientIP(r)),
				ConfigHash:        cfg.CanonicalPolicyHash(),
				Agent:             captureAgent,
				Profile:           edition.ProfileDefault,
				ActionClass:       captureHTTPActionClass(r.Method),
				Request:           capture.CaptureRequest{Method: r.Method, URL: r.URL.String()},
				TransformKind:     capture.TransformRaw,
				RawFindings:       dlpMatchesToFindings(pathDLP.Matches),
				EffectiveAction:   urlDLPAction,
				Outcome:           captureOutcome(urlDLPAction, pathDLP.Clean),
			})
		}

		if !pathDLP.Clean {
			hasFinding = true
			action := cfg.RequestBodyScanning.Action
			if action == "" {
				action = config.ActionBlock
			}
			// A critical credential in the URL is a hard block in enforce
			// mode whatever request_body_scanning.action says, the same floor
			// the body, header, /fetch and forward paths apply. Without it the
			// shipped warn-mode presets forwarded a key that /fetch refuses.
			if shouldHardBlockRequestDLP(pathDLP.Matches, cfg) {
				action = config.ActionBlock
			}
			requestEffectiveAction = strongestRequestAction(requestEffectiveAction, action)
			requestScannerVerdict = scannerVerdictForContinuingAction(requestEffectiveAction, cfg.EnforceEnabled())
			patternNames := dlpMatchNames(pathDLP.Matches)
			mismatches := scanner.TextDLPCredentialAudienceMismatches(pathDLP.Matches, targetURL, "url")
			rp.logger.LogReverseURLDLP(newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: r.URL.String(), ClientIP: clientIP, RequestID: requestID, Agent: ""}),
				action,
				len(patternNames), patternNames, nil, mismatches...)

			if enforcedBlock(cfg, action, containsCoreFloorMatch(pathDLP.Matches)) {
				reason := fmt.Sprintf("URL DLP: %s", strings.Join(patternNames, ", "))
				receiptPattern := reason
				if explanation := scanner.CredentialAudienceMismatchExplanation(mismatches); explanation != "" {
					reason += "; " + explanation
				}
				rp.recordRequestBlockSignal(r, agent, clientIP, requestID, resolvedIdentity.Auth, cfg, scanner.ScannerDLP, receiptPattern)
				rp.metrics.RecordReverseProxyRequest(r.Method, "403")
				rp.metrics.RecordReverseProxyScanBlocked(scanDirectionRequest, "url_dlp")
				// Sign the denial so every reverse DLP block leaves a receipt,
				// matching the intercept URL-scan block (intercept.go, Layer:
				// urlResult.Scanner) and the reverse data-budget/inflight blocks
				// just below. Without it a URL-DLP 403 returns unattested and an
				// auditor reconstructing the enforcement timeline from receipts
				// cannot see that this request was refused.
				emitReverseReceipt(receipt.EmitOpts{
					ActionID:  receipt.NewActionID(),
					Verdict:   config.ActionBlock,
					Layer:     scanner.ScannerDLP,
					Pattern:   receiptPattern,
					Transport: TransportReverse,
					Method:    r.Method,
					Target:    targetURL,
					RequestID: requestID,
					Agent:     agent,
				})
				egressTracker.recordBlocked(r.Context(), SiteReverseURLPath, reversePatternClass(pathDLP.Matches), firstDLPPatternName(pathDLP.Matches))
				writeReverseProxyBlock(w, http.StatusForbidden,
					blockInfoFor(blockreason.DLPMatch, scanner.ScannerDLP).WithRequestID(requestID),
					reason)
				return
			}
			if containsInspectionLimitMatch(pathDLP.Matches) {
				egressTracker.recordIncompleteInspection()
			}
			if err := egressTracker.recordForward(
				r.Context(), SiteReverseURLPath, reversePatternClass(pathDLP.Matches), firstDLPPatternName(pathDLP.Matches),
				egressevidence.FindingObserve, egressevidence.ByteFormOriginal,
				egressevidence.Authorization{Kind: egressevidence.AuthorizationNone},
			); err != nil {
				blockedErr := newReceiptEmissionBlockedRequest(err)
				rp.logger.LogBlocked(newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent}), blockedErr.layer, blockedErr.detail)
				rp.metrics.RecordReverseProxyRequest(r.Method, "403")
				writeReverseProxyBlock(w, http.StatusForbidden,
					blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(requestID),
					blockedErr.reason)
				return
			}
			requestSignalRecorders[0] = rp.recordRequestWarningSignal(agent, clientIP, requestID, resolvedIdentity.Auth, cfg)
		}
	}

	// Scan request headers for DLP patterns (secret exfiltration via headers).
	if cfg.RequestBodyScanning.Enabled && cfg.RequestBodyScanning.ScanHeaders {
		// Use the same complete upstream destination as body DLP, including
		// configured and incoming query parameters.
		var headerObservation httpEgressObservation
		egressTracker.setActiveSite(SiteReverseHeader)
		headerCheck := rp.metrics.BeginEgressCheck()
		headerResult := scanRequestHeadersForTargetWithAudience(context.WithValue(headerObservation.withContext(r.Context()), headerDLPReverseKey{}, r.Method), r.Header, cfg, sc, targetURL, func(match scanner.TextDLPMatch, reason string) {
			if rp.logger != nil {
				rp.logger.LogDLPDropped(newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: r.URL.String(), ClientIP: clientIP, RequestID: requestID, Agent: agent}), match.PatternName, match.Severity, "header", reason)
			}
			rp.metrics.RecordDLPDroppedMatch(match.PatternName, "header", reason)
		}, func(allows []scanner.CredentialAudienceAllow) error {
			return rp.recordCredentialAudienceAllows(cfg, newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: r.URL.String(), ClientIP: clientIP, RequestID: requestID, Agent: agent}), allows, r.Method, targetURL, requestID, agent, withReceiptCredentialContext(receiptShardFromContext(r.Context()), r.Context()))
		})
		headerCheck.Finish(headerObservation.header(headerResult))
		if err := egressTracker.recordExemptions(SiteReverseHeader, headerObservation.headerExemptions()); err != nil {
			blockedErr := newReceiptEmissionBlockedRequest(err)
			rp.logger.LogBlocked(newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: r.URL.String(), ClientIP: clientIP, RequestID: requestID, Agent: agent}), blockedErr.layer, blockedErr.detail)
			rp.metrics.RecordReverseProxyRequest(r.Method, "403")
			writeReverseProxyBlock(w, http.StatusForbidden,
				blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(requestID), blockedErr.reason)
			return
		}
		if headerResult != nil && headerResult.ScanError != "" && !bodyResultHasFinding(*headerResult) {
			warnings := headerObservation.headerWarnings(targetURL, cfg)
			if refuseRequestScanError(scanner.ErrTextDLPIncomplete, scanner.TextDLPResult{InformationalMatches: warnings}) {
				return
			}
		}
		if headerResult != nil && headerResult.CredentialAudienceReceiptErr != nil {
			if refuseReceiptCapacity(w, headerResult.CredentialAudienceReceiptErr, nil) {
				return
			}
			blockedErr := newCredentialAudienceReceiptBlockedRequest(headerResult.CredentialAudienceReceiptErr)
			rp.logger.LogBlocked(newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: r.URL.String(), ClientIP: clientIP, RequestID: requestID, Agent: agent}), blockedErr.layer, blockedErr.detail)
			rp.metrics.RecordReverseProxyRequest(r.Method, "403")
			writeReverseProxyBlock(w, http.StatusForbidden,
				blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(requestID),
				blockedErr.reason)
			return
		}
		if headerResult != nil {
			hasFinding = true
			action, headerHardBlock := headerDLPDecision(headerResult, cfg)
			if action == "" {
				action = config.ActionBlock
			}
			requestEffectiveAction = strongestRequestAction(requestEffectiveAction, action)
			requestScannerVerdict = scannerVerdictForContinuingAction(requestEffectiveAction, cfg.EnforceEnabled())
			patternNames := dlpMatchNames(headerResult.DLPMatches)
			rp.logger.LogHeaderDLPMatches(newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: r.URL.String(), ClientIP: clientIP, RequestID: requestID, Agent: ""}), headerResult.HeaderName,
				action, headerResult.DLPMatches, nil, headerResult.CredentialAudienceMismatches...)

			if headerResult.ScanError != "" || headerHardBlock || (action == config.ActionBlock && cfg.EnforceEnabled()) {
				receiptPattern := fmt.Sprintf("header DLP: %s", strings.Join(patternNames, ", "))
				reason := headerResult.withAudienceExplanation(receiptPattern)
				rp.recordRequestBlockSignal(r, agent, clientIP, requestID, resolvedIdentity.Auth, cfg, scanner.ScannerDLP, receiptPattern)
				rp.metrics.RecordReverseProxyRequest(r.Method, "403")
				rp.metrics.RecordReverseProxyScanBlocked(scanDirectionRequest, "header_dlp")
				// Sign the denial under the cross-transport header-DLP layer
				// (forward.go and the fetch path both emit Layer "dlp_header"),
				// so a reverse header-DLP 403 is attested the same way. Previously
				// this path returned without a receipt.
				emitReverseReceipt(receipt.EmitOpts{
					ActionID:  receipt.NewActionID(),
					Verdict:   config.ActionBlock,
					Layer:     "dlp_header",
					Pattern:   receiptPattern,
					Transport: TransportReverse,
					Method:    r.Method,
					Target:    targetURL,
					RequestID: requestID,
					Agent:     agent,
				})
				egressTracker.recordBlocked(r.Context(), SiteReverseHeader, reversePatternClass(headerResult.DLPMatches), firstDLPPatternName(headerResult.DLPMatches))
				writeReverseProxyBlock(w, http.StatusForbidden,
					blockInfoFor(blockreason.DLPMatch, scanner.ScannerDLP).WithRequestID(requestID),
					reason)
				return
			}
			if containsInspectionLimitMatch(headerResult.DLPMatches) {
				egressTracker.recordIncompleteInspection()
			}
			if err := egressTracker.recordForward(
				r.Context(), SiteReverseHeader, reversePatternClass(headerResult.DLPMatches), firstDLPPatternName(headerResult.DLPMatches),
				egressevidence.FindingObserve, egressevidence.ByteFormOriginal,
				egressevidence.Authorization{Kind: egressevidence.AuthorizationNone},
			); err != nil {
				blockedErr := newReceiptEmissionBlockedRequest(err)
				rp.logger.LogBlocked(newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent}), blockedErr.layer, blockedErr.detail)
				rp.metrics.RecordReverseProxyRequest(r.Method, "403")
				writeReverseProxyBlock(w, http.StatusForbidden,
					blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(requestID),
					blockedErr.reason)
				return
			}
			requestSignalRecorders[1] = rp.recordRequestWarningSignal(agent, clientIP, requestID, resolvedIdentity.Auth, cfg)
		}
	}

	// Settle an empty unknown-length HTTP/2 body before taint classifies it.
	r = settleUnknownLengthBody(r, unknownLengthBodyWait)
	// Scan request body for DLP patterns (secret exfiltration).
	forwardedVerdict := config.ActionAllow
	reverseIncomplete := "" // set when audit mode sends a body without a finished scan
	var reverseBodyBytes []byte
	var reverseInspected []byte
	reverseDecoded := false
	if r.Body != nil && (r.ContentLength != 0 || len(r.Trailer) > 0) && cfg.RequestBodyScanning.Enabled {
		maxBytes := reverseRequestScanMaxBytes(cfg)
		if r.ContentLength > int64(maxBytes) {
			reason := fmt.Sprintf(scanner.RequestBodyTooLargePrefix+"%d exceeds max_body_bytes (%d)", r.ContentLength, maxBytes)
			refuseEarly(scanner.ScannerDataBudget, reason, audit.BlockDetail{Class: audit.BlockClassProtective})
			rp.metrics.RecordReverseProxyRequest(r.Method, strconv.Itoa(http.StatusRequestEntityTooLarge))
			rp.metrics.RecordReverseProxyScanBlocked(scanDirectionRequest, scanner.ScannerDataBudget)
			emitReverseReceipt(receipt.EmitOpts{
				ActionID:  receipt.NewActionID(),
				Verdict:   config.ActionBlock,
				Layer:     scanner.ScannerDataBudget,
				Pattern:   reason,
				Transport: TransportReverse,
				Method:    r.Method,
				Target:    targetURL,
				RequestID: requestID,
				Agent:     agent,
			})
			writeReverseProxyBlock(w, http.StatusRequestEntityTooLarge,
				blockInfoFor(blockreason.DataBudget, scanner.ScannerDataBudget).WithRequestID(requestID), reason)
			return
		}

		inflightLimit := reverseRequestScanInflightLimit(cfg)
		scanReserve := reverseRequestScanReserve(r.Header, maxBytes)
		releaseRequestScan, reserved := rp.requestScanBudget.reserve(scanReserve, int64(inflightLimit))
		if !reserved {
			reason := fmt.Sprintf("request body scan would reserve %d bytes and exceed this reverse proxy instance's max_inflight_scan_bytes %d bytes", scanReserve, inflightLimit)
			refuseEarly(reverseRequestScanInflightBudgetLabel, reason, audit.BlockDetail{Class: audit.BlockClassProtective})
			rp.metrics.RecordReverseProxyRequest(r.Method, strconv.Itoa(http.StatusServiceUnavailable))
			rp.metrics.RecordReverseProxyScanBlocked(scanDirectionRequest, reverseRequestScanInflightBudgetLabel)
			emitReverseReceipt(receipt.EmitOpts{
				ActionID:  receipt.NewActionID(),
				Verdict:   config.ActionBlock,
				Layer:     reverseRequestScanInflightBudgetLabel,
				Pattern:   reason,
				Transport: TransportReverse,
				Method:    r.Method,
				Target:    targetURL,
				RequestID: requestID,
				Agent:     agent,
			})
			writeReverseProxyBlock(w, http.StatusServiceUnavailable,
				blockInfoFor(blockreason.DataBudget, reverseRequestScanInflightBudgetLabel).WithRequestID(requestID), reason)
			return
		}
		defer releaseRequestScan()

		redaction := currentRedactionRuntimeForConfig(cfg, rp.redactionRuntimePtr, sc)
		blocked, verdict, bodyBytes, bodyFinding, inspectedBody := rp.scanRequest(w, r, cfg, sc, redaction, reverseBlockReceiptInput{
			RequestID:  requestID,
			Agent:      agent,
			Target:     targetURL,
			ActorAuth:  resolvedIdentity.Auth,
			Incomplete: &reverseIncomplete,
		})
		if blocked {
			return
		}
		if bodyFinding {
			hasFinding = true
		}
		if verdict != "" {
			forwardedVerdict = verdict
		}
		if bodyFinding && verdict != "" {
			requestEffectiveAction = strongestRequestAction(requestEffectiveAction, verdict)
			requestScannerVerdict = scannerVerdictForContinuingAction(requestEffectiveAction, cfg.EnforceEnabled())
		}
		reverseBodyBytes = bodyBytes
		reverseInspected = inspectedBody
		reverseDecoded = inspectedBody != nil
	}

	// Per-session controls: session profiling / adaptive signals, taint, and
	// cross-request entropy. These run on the SAME transport-independent session
	// keys the fetch/forward/WebSocket paths use, so a reverse caller accumulates
	// cross-request entropy with its other traffic, trips session-profiling
	// anomalies, and isolates taint by bound identity. The owner Proxy holds the
	// session manager, entropy tracker, and fragment buffer; a nil owner means
	// these controls are absent for this handler and never a bypass of an
	// existing block. Placed after request scanning and before the upstream call,
	// matching the fetch/forward equivalent points. Hostname uses the resolved
	// upstream host (operator-fixed on this listener) the way forward uses the
	// request host: the value is cross-transport accumulation, not per-request
	// domain diversity.
	var retainedAirlockSessions []*SessionState
	reverseAirlockRefusal := func() (*SessionState, string, string) {
		if rp.owner == nil {
			return nil, "", ""
		}
		retainedAirlockSessions = retainAirlockSessions(retainedAirlockSessions,
			requestSignalRecorders[0], requestSignalRecorders[1],
			rp.owner.airlockSessionForIdentity(cfg, agent, clientIP, resolvedIdentity.Auth))
		for _, airlockSess := range retainedAirlockSessions {
			tier := airlockTierForScope(airlockSess, adaptiveScopeForHost(rp.upstream.Hostname()))
			if allowed, reason := ClassifyRequestAction(tier, r, TransportReverse, false); !allowed {
				rp.logger.LogAirlockDeny(airlockSess.key, tier, TransportReverse, r.Method, clientIP, requestID)
				rp.metrics.RecordAirlockDenial(tier, TransportReverse, r.Method)
				return airlockSess, tier, reason
			}
		}
		return nil, "", ""
	}
	reverseAirlockDetail := func(sess *SessionState, tier, reason string) string {
		return reason + "; " + airlockBlockDetail(adaptiveAudit{rp.logger, clientIP, requestID}, sess, cfg, adaptiveScopeForHost(rp.upstream.Hostname()), tier)
	}
	emitReverseAirlockReceipt := func(reason string) {
		emitReverseReceipt(receipt.EmitOpts{
			ActionID: receipt.NewActionID(), Verdict: config.ActionBlock,
			Layer: "airlock", Pattern: reason, Transport: TransportReverse,
			Method: r.Method, Target: targetURL, RequestID: requestID, Agent: agent,
		})
	}
	denyReverseAirlock := func() bool {
		airlockSess, tier, reason := reverseAirlockRefusal()
		if airlockSess == nil {
			return false
		}
		rp.metrics.RecordReverseProxyRequest(r.Method, "403")
		rp.metrics.RecordReverseProxyScanBlocked(scanDirectionRequest, "airlock")
		emitReverseAirlockReceipt(reason)
		writeReverseProxyBlock(w, http.StatusForbidden,
			blockInfoFor(blockreason.AirlockActive, "").WithRequestID(requestID), reverseAirlockDetail(airlockSess, tier, reason))
		return true
	}
	var (
		reverseTaint         taintDecision
		evaluateReverseTaint func()
		// emitReverseTaintReceipt records a refusal under the latest evaluation.
		emitReverseTaintReceipt func(reason string)
		denyReverseTaint        func() bool
	)
	if rp.owner != nil {
		actorAuth := resolvedIdentity.Auth
		upstreamHost := rp.upstream.Hostname()

		// (1) Session profiling + adaptive signals. Record even when a warn-mode
		// finding was raised (DeferClean=true so a clean decay does not offset a
		// later CEE/response signal on the same round trip). A block verdict is a
		// block; a disabled profiler returns an empty result and the guards below
		// are skipped, so this can only add a denial, never remove one.
		sessionResult := rp.owner.recordSessionActivityWithUserAgent(sessionActivityOptions{
			ClientIP:   clientIP,
			Agent:      agent,
			Hostname:   upstreamHost,
			RequestID:  requestID,
			UserAgent:  r.UserAgent(),
			ActorAuth:  actorAuth,
			Result:     scanner.Result{Allowed: !cfg.EnforceEnabled() || requestEffectiveAction != config.ActionBlock},
			Config:     cfg,
			Logger:     rp.logger,
			DeferClean: true,
		})
		if sessionResult.Blocked {
			info, status := sessionResult.blockResponse()
			if sessionResult.capacityDenied {
				rp.logger.LogBlocked(newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent}), sessionCapacityLayer, sessionResult.Detail)
			} else {
				logSessionProfilingRefusal(r.Context(), rp.logger, earlyRefusal{reason: sessionResult.Detail, clientIP: clientIP, requestID: requestID, agent: agent})
			}
			rp.metrics.RecordReverseProxyRequest(r.Method, strconv.Itoa(status))
			rp.metrics.RecordReverseProxyScanBlocked(scanDirectionRequest, info.Layer)
			emitReverseReceipt(receipt.EmitOpts{
				ActionID:  receipt.NewActionID(),
				Verdict:   config.ActionBlock,
				Layer:     info.Layer,
				Pattern:   sessionResult.Detail,
				Transport: TransportReverse,
				Method:    r.Method,
				Target:    targetURL,
				RequestID: requestID,
				Agent:     agent,
			})
			writeReverseProxyBlock(w, status, info.WithRequestID(requestID), sessionResult.Detail)
			return
		}
		// Admission reads the same scoped state that request findings and
		// profiling just updated. A configured quarantine must apply to this
		// request before request policy, receipts, and upstream forwarding.
		retainedAirlockSessions = retainAirlockSessions(retainedAirlockSessions, sessionResult.recorder)
		if denyReverseAirlock() {
			return
		}
		// block_all: deny ALL traffic (including clean) when the session sits at
		// an escalation level whose adaptive action resolves to block.
		if sessionResult.Level > 0 && decide.UpgradeAction("", sessionResult.Level, &cfg.AdaptiveEnforcement) == config.ActionBlock {
			sessionKey := sessionKeyFor(cfg, agent, clientIP, actorAuth)
			recordAdaptiveUpgrade(rp.logger, rp.metrics, adaptiveUpgrade{SessionKey: sessionKey, Level: session.EscalationLabel(sessionResult.Level), FromAction: "", ToAction: config.ActionBlock, Scanner: adaptiveSessionDeny, ClientIP: clientIP, RequestID: requestID})
			rp.metrics.RecordReverseProxyRequest(r.Method, "403")
			rp.metrics.RecordReverseProxyScanBlocked(scanDirectionRequest, adaptiveSessionDeny)
			emitReverseReceipt(receipt.EmitOpts{
				ActionID:  receipt.NewActionID(),
				Verdict:   config.ActionBlock,
				Layer:     adaptiveSessionDeny,
				Pattern:   "session escalation level " + session.EscalationLabel(sessionResult.Level),
				Transport: TransportReverse,
				Method:    r.Method,
				Target:    targetURL,
				RequestID: requestID,
				Agent:     agent,
			})
			writeReverseProxyBlock(w, http.StatusForbidden,
				blockInfoFor(blockreason.EscalationLevel, adaptiveSessionDeny).WithRequestID(requestID),
				adaptiveBlockDetail(adaptiveAudit{rp.logger, clientIP, requestID}, sessionResult.recorder, cfg, adaptiveScopeForHost(rp.upstream.Hostname()), adaptiveSessionDeny))
			return
		}

		// (2) Taint: evaluate the accumulated session risk against this outbound
		// request. Reverse carries writes, so it mirrors the forward proxy's
		// ask/block enforcement rather than the read-only fetch path. The taint
		// recorder key is the folded, transport-independent key, so taint
		// introduced by a prior response on ANY transport is visible here.
		var reverseTaintRec session.Recorder
		if sm := rp.owner.SessionMgrPtr().Load(); sm != nil {
			sess := sm.GetOrCreate(responseTaintSessionKey(cfg, agent, clientIP, actorAuth))
			if sess == nil {
				rp.logger.LogBlocked(newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent}), sessionCapacityLayer, session.ErrCapacity.Error())
				emitReverseReceipt(receipt.EmitOpts{
					ActionID: receipt.NewActionID(), Verdict: config.ActionBlock,
					Layer: sessionCapacityLayer, Pattern: session.ErrCapacity.Error(),
					Transport: TransportReverse, Method: r.Method, Target: targetURL,
					RequestID: requestID, Agent: agent,
				})
				rp.metrics.RecordReverseProxyRequest(r.Method, "503")
				rp.metrics.RecordReverseProxyScanBlocked(scanDirectionRequest, sessionCapacityLayer)
				writeReverseProxyBlock(w, http.StatusServiceUnavailable,
					blockInfoFor(blockreason.DataBudget, sessionCapacityLayer).WithRequestID(requestID), session.ErrCapacity.Error())
				return
			}
			reverseTaintRec = sess
			retainedAirlockSessions = retainAirlockSessions(retainedAirlockSessions, sess)
		}
		reverseTaintBody := requestHasBody(r)
		evaluateReverseTaint = func() {
			parsedTarget, perr := url.Parse(targetURL)
			if perr != nil {
				return
			}
			reverseTaint = evaluateHTTPTaint(cfg, reverseTaintRec, outboundRequestMethod(r), parsedTarget, reverseTaintBody)
			if reverseTaint.Result.Decision == session.PolicyAsk || reverseTaint.Result.Decision == session.PolicyBlock {
				rp.logger.LogTaintDecision(
					newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent}),
					audit.TaintDecision{
						TaintLevel:  reverseTaint.Risk.Level.String(),
						ActionClass: reverseTaint.ActionClass.String(),
						Sensitivity: reverseTaint.Sensitivity.String(),
						Authority:   reverseTaint.Authority.String(),
						Decision:    reverseTaint.Result.Decision.String(),
						Reason:      reverseTaint.Result.Reason,
						SourceURL:   reverseTaint.Risk.SecurityOriginURL(),
						SourceKind:  reverseTaint.Risk.SecurityOriginKind(),
					},
				)
			}
		}
		emitReverseTaintReceipt = func(reason string) {
			emitReverseReceipt(receipt.EmitOpts{
				ActionID:            receipt.NewActionID(),
				Verdict:             config.ActionBlock,
				Layer:               "taint_policy",
				Pattern:             reason,
				Transport:           TransportReverse,
				Method:              r.Method,
				Target:              targetURL,
				RequestID:           requestID,
				Agent:               agent,
				SessionTaintLevel:   reverseTaint.Risk.Level.String(),
				SessionContaminated: reverseTaint.Risk.Contaminated,
				RecentTaintSources:  reverseTaint.Risk.Sources,
				SessionTaskID:       reverseTaint.Task.CurrentTaskID,
				SessionTaskLabel:    reverseTaint.Task.CurrentTaskLabel,
				AuthorityKind:       reverseTaint.Authority.String(),
				TaintDecision:       reverseTaint.Result.Decision.String(),
				TaintDecisionReason: reverseTaint.Result.Reason,
				TaskOverrideApplied: reverseTaint.TaskOverrideApplied,
			})
		}
		denyReverseTaint = func() bool {
			evaluateReverseTaint()
			emitReverseTaintBlock := func(reason string) {
				rp.metrics.RecordReverseProxyRequest(r.Method, "403")
				rp.metrics.RecordReverseProxyScanBlocked(scanDirectionRequest, "taint_policy")
				emitReverseTaintReceipt(reason)
				writeReverseProxyBlock(w, http.StatusForbidden,
					blockInfoFor(blockreason.AuthorityMismatch, "taint_policy").WithRequestID(requestID),
					reason)
			}
			switch reverseTaint.Result.Decision {
			case session.PolicyBlock:
				emitReverseTaintBlock(reverseTaint.Result.Reason)
				return true
			case session.PolicyAsk:
				blockReason := taintAskRefusalReason(reverseTaint.Result.Reason)
				// The taint_decision line records only that approval was needed.
				logRefusal(scanner.AuditTaintPolicy, blockReason, "")
				setTaintUnavailableHintFor(w, blockReason, reverseTaint.ActionClass, session.TaintRemedyUnsupportedSurface)
				emitReverseTaintBlock(blockReason)
				return true
			}
			return false
		}
		if denyReverseTaint() {
			return
		}

		// (3) Cross-request entropy: feed this request's outbound payloads and
		// enforce the verdict, the way the forward proxy does for a body-carrying
		// transport. admitCurrentCEE records the payloads AND returns the verdict,
		// which subsumes the CONNECT-only currentCEEEntropy read (CONNECT cannot
		// feed body data; reverse can, so the forward HTTP path is the analog).
		// extractOutboundPayloads re-wraps r.Body so the forwarded request still
		// carries it to the upstream.
		ceeSession := responseTaintSessionKey(cfg, agent, clientIP, actorAuth)
		var ceePartitionKey []byte
		if fb := rp.owner.FragmentBufferPtr().Load(); fb != nil {
			ceePartitionKey = fb.PartitionKey()
		}
		var ceePayloads ceeOutboundPayloads
		if reverseDecoded {
			callWithInspectedBody(r, reverseInspected, func() {
				ceePayloads = extractOutboundPayloads(r, ceeJSONBodyPartitioningEnabled(cfg), ceeSession, ceePartitionKey)
			})
			ceePayloads.addValidatedCodingStamp(r.Header, reverseBodyBytes)
		} else {
			ceePayloads = extractOutboundPayloads(r, ceeJSONBodyPartitioningEnabled(cfg), ceeSession, ceePartitionKey)
		}
		ceeAdmission := rp.owner.admitCurrentCEE(r.Context(), ceeAdmitRequest{
			ActorAuth: actorAuth, Outbound: ceePayloads.outbound, BodyFragmentPayloads: ceePayloads.bodyFragmentPayloads, BodyFragmentLeaves: ceePayloads.bodyFragmentLeaves,
			PartitionReason: ceePayloads.partitionReason,
			KeyPayload:      queryParamKeys(r.URL), PathPayload: pathSegments(r.URL), TargetURL: targetURL, Agent: agent, ClientIP: clientIP,
			RequestID: requestID, IncludeFragments: true,
		})
		if ceeAdmission.Active {
			ceeRes := ceeAdmission.Result
			var ceeRec session.Recorder
			var ceeBlockAll bool
			if sm := ceeAdmission.Sessions; sm != nil {
				ceeRec, ceeBlockAll = ceeRecordSignalsAndBlockAll(ceeSignalParams{
					Result: ceeRes, Sessions: sm, SessionKey: ceeSession,
					AdaptiveCfg: &ceeAdmission.AdaptiveConfig, Logger: rp.logger, Metrics: rp.metrics,
					Scope:    adaptiveScopeForHost(rp.upstream.Hostname()),
					ClientIP: clientIP, RequestID: requestID,
				})
			}
			retainedAirlockSessions = retainAirlockSessions(retainedAirlockSessions, ceeRec)
			if ceeRes.Blocked {
				rp.metrics.RecordReverseProxyRequest(r.Method, "403")
				rp.metrics.RecordReverseProxyScanBlocked(scanDirectionRequest, "cross_request")
				emitReverseReceipt(receipt.EmitOpts{
					ActionID:   receipt.NewActionID(),
					Verdict:    config.ActionBlock,
					Layer:      "cross_request",
					PolicyHash: ceeAdmission.PolicyHash,
					Pattern:    ceeReceiptPattern(ceeRes),
					Transport:  TransportReverse,
					Method:     r.Method,
					Target:     targetURL,
					RequestID:  requestID,
					Agent:      agent,
				})
				writeReverseProxyBlock(w, http.StatusForbidden,
					blockInfoFor(blockreason.CrossRequestDeny, "cross_request").WithRequestID(requestID),
					ceeRes.Reason)
				return
			}
			if ceeBlockAll {
				if ceeRec == nil {
					rp.logger.LogBlocked(newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent}), sessionCapacityLayer, session.ErrCapacity.Error())
					emitReverseReceipt(receipt.EmitOpts{
						ActionID: receipt.NewActionID(), Verdict: config.ActionBlock, Layer: sessionCapacityLayer,
						Pattern: session.ErrCapacity.Error(), Transport: TransportReverse,
						Method: r.Method, Target: targetURL, RequestID: requestID, Agent: agent,
					})
					rp.metrics.RecordReverseProxyRequest(r.Method, "503")
					rp.metrics.RecordReverseProxyScanBlocked(scanDirectionRequest, sessionCapacityLayer)
					writeReverseProxyBlock(w, http.StatusServiceUnavailable,
						blockInfoFor(blockreason.DataBudget, sessionCapacityLayer).WithRequestID(requestID), session.ErrCapacity.Error())
					return
				}
				_, level := adaptiveBlockState(ceeRec, adaptiveScopeForHost(rp.upstream.Hostname()))
				recordAdaptiveUpgrade(rp.logger, rp.metrics, adaptiveUpgrade{SessionKey: ceeSession, Level: session.EscalationLabel(level), FromAction: "", ToAction: config.ActionBlock, Scanner: adaptiveSessionDeny, ClientIP: clientIP, RequestID: requestID})
				rp.metrics.RecordReverseProxyRequest(r.Method, "403")
				rp.metrics.RecordReverseProxyScanBlocked(scanDirectionRequest, adaptiveSessionDeny)
				emitReverseReceipt(receipt.EmitOpts{
					ActionID:  receipt.NewActionID(),
					Verdict:   config.ActionBlock,
					Layer:     adaptiveSessionDeny,
					Pattern:   "session escalation level " + session.EscalationLabel(level),
					Transport: TransportReverse,
					Method:    r.Method,
					Target:    targetURL,
					RequestID: requestID,
					Agent:     agent,
				})
				writeReverseProxyBlock(w, http.StatusForbidden,
					blockInfoFor(blockreason.EscalationLevel, adaptiveSessionDeny).WithRequestID(requestID),
					adaptiveBlockDetail(adaptiveAudit{rp.logger, clientIP, requestID}, ceeRec, cfg, adaptiveScopeForHost(rp.upstream.Hostname()), adaptiveSessionDeny))
				return
			}
		}
	}

	// request_policy runs before the contract gate so a contract allow can
	// never suppress an operation-policy block.
	if rp.reqPolicyFn != nil {
		// Evaluate against the rewritten upstream route, not the inbound URL:
		// on the reverse path r.URL carries no host and omits the upstream
		// base-path prefix, so host- and path-scoped rules would miss the
		// actual egress destination. targetURL is the canonical egress URL.
		rpHost := rp.upstream.Hostname()
		rpPath := r.URL.EscapedPath()
		rpQuery := r.URL.RawQuery
		if u, err := url.Parse(targetURL); err == nil {
			rpHost = u.Hostname()
			rpPath = u.EscapedPath()
			rpQuery = u.RawQuery
		}
		rpInput := requestPolicyInput{
			Host:        rpHost,
			Method:      outboundRequestMethod(r),
			AuditMethod: r.Method,
			Config:      snap.cfg,
			Path:        rpPath,
			Query:       rpQuery,
			ContentType: r.Header.Get(headerContentType),
			Headers:     r.Header,
			Body:        requestPolicyBodyView(reverseBodyBytes, reverseInspected, reverseDecoded),
			BodyRead:    reverseBodyBytes != nil || r.Body == nil || r.Body == http.NoBody,
			Transport:   TransportReverse,
			Target:      targetURL,
			RequestID:   requestID,
			Agent:       agent,
			AuditCtx:    newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent}),
			Emit: func(opts receipt.EmitOpts) error {
				opts = withReceiptShard(opts, selectedReceiptShard)
				if snap.cfg != nil {
					opts = withReceiptConfig(opts, snap.cfg)
				}
				return rp.emitRequestPolicyReceipt(opts)
			},
		}
		if rp.reqPolicyPrepareFn != nil {
			bodyReadBefore := rpInput.BodyRead
			if rpRes := rp.reqPolicyPrepareFn(r, &rpInput); rpRes.Block {
				rp.metrics.RecordReverseProxyRequest(r.Method, "403")
				rp.metrics.RecordReverseProxyScanBlocked(scanDirectionRequest, blockLayerRequestPolicy)
				writeReverseProxyBlock(w, http.StatusForbidden, rpRes.Info.WithRequestID(requestID), "blocked by request policy: "+rpRes.Reason)
				return
			}
			// A prepare that reads the body for the first time is the only
			// point that may replace the forwarded bytes. When the body was
			// already scanned, Body is the inspected view and must not replace
			// the compressed bytes recorded for the content digest.
			if !bodyReadBefore {
				if rpInput.WireBodySet {
					reverseBodyBytes = rpInput.WireBody
				} else {
					reverseBodyBytes = rpInput.Body
				}
			}
		}
		if rpRes := rp.reqPolicyFn(rpInput); rpRes.Block {
			rp.metrics.RecordReverseProxyRequest(r.Method, "403")
			rp.metrics.RecordReverseProxyScanBlocked(scanDirectionRequest, blockLayerRequestPolicy)
			writeReverseProxyBlock(w, http.StatusForbidden, rpRes.Info.WithRequestID(requestID), "blocked by request policy: "+rpRes.Reason)
			return
		}
	}

	gate, gateErr := EvaluateGate(ContractGateInput{
		Loader:          snap.contractLoader,
		Agent:           policyAgent(r.Context(), agent),
		URL:             targetURL,
		Method:          outboundRequestMethod(r),
		EffectiveAction: requestEffectiveAction,
		ScannerVerdict:  requestScannerVerdict,
		ScannerMatched:  hasFinding,
		Transport:       TransportReverse,
	})
	if gateErr != nil {
		rp.logger.LogBlocked(newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent}), blockLayerContract, gateErr.Error())
		rp.metrics.RecordReverseProxyRequest(r.Method, "403")
		rp.metrics.RecordReverseProxyScanBlocked(scanDirectionRequest, blockLayerContract)
		emitReverseReceipt(withReverseContractReceipt(receipt.EmitOpts{
			ActionID:  receipt.NewActionID(),
			Verdict:   config.ActionBlock,
			Layer:     blockLayerContract,
			Pattern:   "contract evaluation failed",
			Transport: TransportReverse,
			Method:    r.Method,
			Target:    targetURL,
			RequestID: requestID,
			Agent:     agent,
		}))
		writeReverseProxyBlock(w, http.StatusForbidden,
			blockInfoFor(blockreason.ContractDefaultDeny, blockLayerContract).WithRequestID(requestID),
			"contract evaluation failed")
		return
	}
	reverseGate = gate
	if gate.Verdict == config.ActionBlock {
		reason := gate.Reason
		if reason == "" {
			reason = gate.WinningSource
		}
		info, ok := contractBlockInfo(reason)
		if !ok {
			info = blockInfoFor(blockreason.ContractDefaultDeny, blockLayerContract)
		}
		rp.logger.LogBlocked(newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent}), blockLayerContract, reason)
		rp.metrics.RecordReverseProxyRequest(r.Method, "403")
		rp.metrics.RecordReverseProxyScanBlocked(scanDirectionRequest, blockLayerContract)
		emitReverseReceipt(withReverseContractReceipt(receipt.EmitOpts{
			ActionID:  receipt.NewActionID(),
			Verdict:   config.ActionBlock,
			Layer:     blockLayerContract,
			Pattern:   reason,
			Transport: TransportReverse,
			Method:    r.Method,
			Target:    targetURL,
			RequestID: requestID,
			Agent:     agent,
		}))
		writeReverseProxyBlock(w, http.StatusForbidden, info.WithRequestID(requestID), reason)
		return
	}

	// Policy evaluation, CEE and concurrent responses may change security state
	// after the initial check. Reuse admission immediately before authorizing
	// upstream delivery.
	if denyReverseAirlock() || (denyReverseTaint != nil && denyReverseTaint()) {
		return
	}
	reverseActionID := receipt.NewActionID()
	reverseAllowOpts := receipt.EmitOpts{
		ActionID:  reverseActionID,
		Verdict:   config.ActionAllow,
		Transport: TransportReverse,
		Method:    r.Method,
		Target:    targetURL,
		RequestID: requestID,
		Agent:     agent,
	}
	if reverseIncomplete != "" {
		reverseAllowOpts.Verdict = config.ActionWarn
		reverseAllowOpts.Layer = scanner.ScannerContext
		reverseAllowOpts.Pattern = reverseIncomplete
	}
	if denyReverseTaint != nil {
		reverseAllowOpts.SessionTaintLevel = reverseTaint.Risk.Level.String()
		reverseAllowOpts.SessionContaminated = reverseTaint.Risk.Contaminated
		reverseAllowOpts.RecentTaintSources = reverseTaint.Risk.Sources
		reverseAllowOpts.SessionTaskID = reverseTaint.Task.CurrentTaskID
		reverseAllowOpts.SessionTaskLabel = reverseTaint.Task.CurrentTaskLabel
		reverseAllowOpts.AuthorityKind = reverseTaint.Authority.String()
		reverseAllowOpts.TaintDecision = reverseTaint.Result.Decision.String()
		reverseAllowOpts.TaintDecisionReason = reverseTaint.Result.Reason
		reverseAllowOpts.TaskOverrideApplied = reverseTaint.TaskOverrideApplied
	}
	reverseAllowReceipt := withReceiptShard(withReverseContractReceipt(reverseAllowOpts), selectedReceiptShard)
	if rp.legacyReceiptsRequired(cfg) {
		// Pin the v2 proxy_decision policy hash to the admission snapshot
		// (cfg == snap.cfg), not a possibly-reloaded rp.cfgPtr. The v2
		// receipt consumes opts.PolicyHash; withReceiptPolicyHash is
		// first-write-wins, so emitRequiredReceipt's internal load becomes a
		// no-op. Mirrors the forward/fetch/websocket required-allow call
		// sites, which pre-apply the snapshot hash so a hot reload between
		// admission and emit cannot bind the allow to a successor policy.
		if err := rp.emitRequiredReceipt(withReceiptConfig(reverseAllowReceipt, cfg)); err != nil {
			blockedErr := newReceiptEmissionBlockedRequest(err)
			rp.logger.LogBlocked(newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent}), blockedErr.layer, blockedErr.detail)
			rp.metrics.RecordReverseProxyRequest(r.Method, "403")
			rp.metrics.RecordReverseProxyScanBlocked(scanDirectionRequest, blockedErr.layer)
			writeReverseProxyBlock(w, http.StatusForbidden,
				blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(requestID),
				blockedErr.reason)
			return
		}
		blockreason.SetRecordedReceipt(w.Header(), reverseAllowReceipt.ActionID)
		responseReceiptState.admissionReceiptID = reverseAllowReceipt.ActionID
	}
	var outcomeTracker *reverseOutcomeTracker
	if rp.legacyReceiptsRequired(cfg) {
		outcomeTracker = newReverseOutcomeTracker(cfg, withReceiptConfig(reverseAllowReceipt, cfg))
		defer func() {
			aborted := recover()
			var flushErr error
			if (forwardWriter == nil || !forwardWriter.hijacked) && aborted == nil {
				flushErr = flushResponseBeforeOutcome(w, r, cfg)
				if flushErr != nil {
					outcomeTracker.RecordFlushError()
				}
			}
			if aborted != nil {
				outcomeTracker.RecordFlushError()
			}
			httpstream.BeginReceiptTail(r.Context())
			outcomeTracker.EmitOnce(rp)
			if aborted != nil {
				panic(aborted)
			}
			_ = httpstream.Abort(r.Context(), flushErr)
		}()
	}
	ctx = context.WithValue(r.Context(), ctxKeyReverseActionID, reverseActionID)
	if !rp.legacyReceiptsRequired(cfg) && !rp.owner.v3ReceiptsEnabled() {
		if reverseIncomplete != "" {
			// Legacy best-effort mode emits no receipt for an ordinary send, so an
			// unfinished scan records its warning here once every policy check passes.
			_ = rp.emitReceipt(withReceiptConfig(reverseAllowReceipt, cfg))
		} else {
			ctx = context.WithValue(ctx, ctxKeyReverseCancelReceipt, withReceiptConfig(reverseAllowReceipt, cfg))
		}
	}
	if outcomeTracker != nil {
		ctx = context.WithValue(ctx, ctxKeyReverseOutcome, outcomeTracker)
	}
	r = r.WithContext(ctx)

	// Stash envelope build metadata on the request context so the
	// signing RoundTripper (installed on rp.proxy.Transport) can
	// attach a Pipelock-Mediation header and an RFC 9421 signature
	// AFTER httputil.ReverseProxy's Director has rewritten the URL to
	// the upstream target. Signing before Director would sign the
	// inbound-relative @target-uri and any verifier checking the
	// signature against the upstream host would reject it.
	// Snapshot the emitter at admission time so RoundTrip uses the
	// same signing decision that ServeHTTP made. Without this, a reload
	// between here and RoundTrip could flip signing on/off mid-request.
	if admissionEmitter != nil {
		actor := resolvedIdentity.Name
		if actor == "" {
			actor = "anonymous"
		}
		envelopeActionID := reverseActionID
		if rp.owner == nil || !rp.owner.receiptEffects.enabled {
			envelopeActionID = receipt.NewActionID()
		}
		opts := envelope.BuildOpts{
			ActionID:   envelopeActionID,
			Action:     string(receipt.ClassifyHTTP(r.Method)),
			Verdict:    forwardedVerdict,
			SideEffect: string(receipt.SideEffectFromMethod(r.Method)),
			Actor:      actor,
			ActorAuth:  resolvedIdentity.Auth,
			PolicyHash: envelope.PolicyHashFromHex(cfg.CanonicalPolicyHash()),
		}
		ctx := context.WithValue(r.Context(), ctxKeyReverseEnvelopeOpts, opts)
		ctx = context.WithValue(ctx, ctxKeyReverseEnvelopeBody, reverseBodyBytes)
		ctx = context.WithValue(ctx, ctxKeyReverseEnvelopeEmitter, admissionEmitter)
		r = r.WithContext(ctx)
	}

	// The transport records the rewritten request into issuer ID history
	// under the same resolved identity every other session control used.
	// reverseBodyBytes is nil exactly when the body was not buffered.
	if rp.owner != nil {
		r = r.WithContext(context.WithValue(r.Context(), ctxKeyReverseIssuerSend, reverseIssuerSend{
			cfg: cfg, agent: agent, clientIP: clientIP, actorAuth: resolvedIdentity.Auth, body: reverseBodyBytes,
		}))
	}

	// Forward to upstream. Response scanning happens in modifyResponse.
	// Envelope signing happens in the signing RoundTripper wrapping
	// rp.proxy.Transport so @target-uri reflects the post-Director URL.
	w, finishReceiptDelivery := rp.owner.startReceiptDelivery(w, r, cfg, reverseAllowReceipt)
	defer finishReceiptDelivery()
	if delivery, ok := w.(*v3DeliveryWriter); ok {
		ctx, cancel := context.WithCancelCause(r.Context())
		delivery.cancel = cancel
		delivery.auditLogger = rp.logger
		delivery.auditContext = newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent})
		r = r.WithContext(ctx)
		defer cancel(nil)
	}
	r = r.WithContext(context.WithValue(r.Context(), reverseDeliveryObserverKey{}, delivery))
	forwardWriter = &reverseInformationalGuardWriter{
		ResponseWriter: w,
		delivery:       delivery,
		onWriteError: func(status int, written int64, err error) {
			outcomeTracker.Record(status, written, httpstream.Reason(r.Context(), err))
		},
	}
	if rp.owner != nil {
		// With v3 effects the refusal settles the admitted action; otherwise it
		// needs its own receipt.
		ownReceipt := !rp.owner.receiptEffects.enabled
		// Nothing has been written upstream when the check refuses, and the allow
		// receipt already named in the response isn't the refusal's receipt.
		settleUnsent := func() {
			egressTracker.finishUnreleased(r.Context())
			blockreason.StripRecordedReceipt(w.Header())
		}
		r = r.WithContext(context.WithValue(r.Context(), reverseSendRecheckKey{}, func() *blockedRequestError {
			if airlockSess, tier, reason := reverseAirlockRefusal(); airlockSess != nil {
				settleUnsent()
				if ownReceipt {
					emitReverseAirlockReceipt(reason)
				}
				return &blockedRequestError{layer: "airlock", reason: reverseAirlockDetail(airlockSess, tier, reason), detail: reason, code: blockreason.AirlockActive}
			}
			evaluateReverseTaint()
			reason := reverseTaint.Result.Reason
			switch reverseTaint.Result.Decision {
			case session.PolicyAsk:
				reason = taintAskRefusalReason(reason)
			case session.PolicyBlock:
			default:
				return nil
			}
			settleUnsent()
			if ownReceipt {
				emitReverseTaintReceipt(reason)
			}
			refused := reverseTaint
			return &blockedRequestError{layer: "taint_policy", reason: reason, detail: reason, taint: &refused, code: blockreason.AuthorityMismatch}
		}))
	}
	if rp.owner != nil && rp.owner.receiptEffects.enabled {
		delivery, _ := w.(*v3DeliveryWriter)
		r = r.WithContext(context.WithValue(r.Context(), reverseReceiptEffectKey{}, reverseReceiptEffect{
			owner: rp.owner, cfg: cfg, options: reverseAllowReceipt, delivery: delivery,
		}))
	}
	r, finishForward := egressTracker.trackForward(r)
	defer finishForward()
	rp.proxy.ServeHTTP(forwardWriter, r)
}

// reverseInformationalGuardWriter keeps an upstream's 1xx informational
// responses (103 Early Hints and the like) from carrying Pipelock-namespace
// headers. httputil.ReverseProxy copies those headers to the client writer and
// sends them before modifyResponse runs, so the final-response strip cannot see
// them and a forged X-Pipelock-Block-Reason would reach the client first.
type reverseInformationalGuardWriter struct {
	http.ResponseWriter
	delivery     *reverseDeliveryObserver
	onWriteError func(int, int64, error)
	status       int
	written      int64
	hijacked     bool
}

// reverseDeliveryObserverKey carries the request's reverseDeliveryObserver from
// ServeHTTP to modifyResponse through the outbound request context.
type reverseDeliveryObserverKey struct{}

// reverseDeliveryObserver lets the response path observe each write to the
// client. The SSE path arms it so a task that rotates while a stream is open
// records the events delivered under it. httputil.ReverseProxy copies the
// scanner's pipe to the client after the pipe write returns, so observing only
// at the pipe would miss a rotation during the client write itself.
type reverseDeliveryObserver struct {
	mu       sync.Mutex
	observe  func()
	release  []func()
	finished bool
}

// reverseDeliveryFrom returns the request's delivery observer, or nil when the
// response did not come through ServeHTTP.
func reverseDeliveryFrom(ctx context.Context) *reverseDeliveryObserver {
	delivery, _ := ctx.Value(reverseDeliveryObserverKey{}).(*reverseDeliveryObserver)
	return delivery
}

// arm installs the per-write observer (when non-nil) and a release to run once
// ServeHTTP has finished delivering the response. Without an observer, or once
// delivery has already finished, release runs immediately.
func (d *reverseDeliveryObserver) arm(observe, release func()) {
	if d == nil {
		if release != nil {
			release()
		}
		return
	}
	d.mu.Lock()
	if d.finished {
		d.mu.Unlock()
		if release != nil {
			release()
		}
		return
	}
	if observe != nil {
		d.observe = observe
	}
	if release != nil {
		d.release = append(d.release, release)
	}
	d.mu.Unlock()
}

func (d *reverseDeliveryObserver) call() {
	if d == nil {
		return
	}
	d.mu.Lock()
	observe := d.observe
	d.mu.Unlock()
	if observe != nil {
		observe()
	}
}

// finish runs as ServeHTTP's last deferred call, after the response has been
// delivered or abandoned, and releases held exposure.
func (d *reverseDeliveryObserver) finish() {
	d.mu.Lock()
	d.finished = true
	d.observe = nil
	release := d.release
	d.release = nil
	d.mu.Unlock()
	for _, fn := range release {
		fn()
	}
}

func (w *reverseInformationalGuardWriter) Write(p []byte) (int, error) {
	w.delivery.call()
	defer w.delivery.call()
	n, err := (httpstream.Writer{Writer: w.ResponseWriter}).Write(p)
	w.written += int64(n)
	if err != nil && w.onWriteError != nil {
		w.onWriteError(w.status, w.written, err)
	}
	return n, err
}

func (w *reverseInformationalGuardWriter) WriteHeader(code int) {
	if code >= http.StatusOK {
		w.status = code
	}
	if code >= http.StatusContinue && code < http.StatusOK && code != http.StatusSwitchingProtocols {
		h := w.Header()
		for name := range h {
			if isPipelockNamespaceName(name) {
				delete(h, name)
			}
		}
	}
	w.ResponseWriter.WriteHeader(code)
}

// Unwrap lets http.ResponseController reach the real writer for flush and
// hijack, which the reverse proxy needs for streaming and upgrades.
func (w *reverseInformationalGuardWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// FlushError checks delivery on both sides of the flush that releases buffered
// bytes to the client.
func (w *reverseInformationalGuardWriter) FlushError() error {
	w.delivery.call()
	err := http.NewResponseController(w.ResponseWriter).Flush()
	w.delivery.call()
	return err
}

// Hijack delegates the upgrade and records when HTTP response flushing no longer applies.
func (w *reverseInformationalGuardWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err == nil {
		w.hijacked = true
	}
	return conn, rw, err
}

// reverseSigningRoundTripper wraps the base transport used by
// httputil.ReverseProxy so envelope signing runs AFTER Director has
// rewritten the request URL to the upstream target. It reads the
// pre-computed envelope.BuildOpts and buffered request body from the
// request context (populated by ServeHTTP) and hands them to
// (*envelope.Emitter).InjectAndSign along with the final outbound
// *http.Request. A nil emitter or missing build opts skips signing -
// the transport is also used by reverse proxies configured without
// mediation envelopes, and must not fail in that case. Any actual
// signing failure returns a fail-closed block so sign:true never
// degrades to unsigned upstream traffic.
type reverseSigningRoundTripper struct {
	base http.RoundTripper
	rp   *ReverseProxyHandler
}

type reverseBlockReceiptInput struct {
	RequestID string
	Agent     string
	Target    string
	// ActorAuth is the authentication grade of the resolved caller identity.
	// It keys the adaptive session a body-scan block is scored against; the
	// zero value is the unknown grade, which is what direct test callers get.
	ActorAuth envelope.ActorAuth
	// Incomplete receives the reason when audit mode sends a body without a
	// finished scan, for the receipt that covers the send.
	Incomplete *string
}

type reverseOutcomeTracker struct {
	mu               sync.Mutex
	cfg              *config.Config
	opts             receipt.EmitOpts
	status           string
	bytesTransferred int64
	reason           string
	bytesExact       *bool
	emitted          bool
	sse              bool
}

type reverseShieldOversizeDecision struct {
	body          []byte
	summary       *receipt.ShieldSummary
	shieldable    bool
	blocked       bool
	outcomeReason string
}

func newReverseOutcomeTracker(cfg *config.Config, opts receipt.EmitOpts) *reverseOutcomeTracker {
	return &reverseOutcomeTracker{
		cfg:              cfg,
		opts:             opts,
		status:           "unknown",
		bytesTransferred: -1,
		reason:           "incomplete",
	}
}

func reverseOutcomeFromContext(ctx context.Context) *reverseOutcomeTracker {
	tracker, _ := ctx.Value(ctxKeyReverseOutcome).(*reverseOutcomeTracker)
	return tracker
}

func (t *reverseOutcomeTracker) Record(status int, bytesTransferred int64, reason string) {
	if t == nil {
		return
	}
	statusText := "unknown"
	if status > 0 {
		statusText = strconv.Itoa(status)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.emitted {
		return
	}
	if t.sse {
		reason = sseStreamReason(reason)
	}
	t.status = statusText
	t.bytesTransferred = bytesTransferred
	t.reason = reason
	t.bytesExact = nil
}

// markSSE keeps the established SSE cancellation reason for this response,
// whichever stream layer observes the cancellation first.
func (t *reverseOutcomeTracker) markSSE() {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.sse = true
	t.mu.Unlock()
}

func (t *reverseOutcomeTracker) RecordObserved(status int, bytesTransferred int64, reason string, exact bool) {
	if t == nil {
		return
	}
	statusText := "unknown"
	if status > 0 {
		statusText = strconv.Itoa(status)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.emitted {
		return
	}
	t.status = statusText
	t.bytesTransferred = bytesTransferred
	t.reason = reason
	t.bytesExact = &exact
}

// RecordFlushError retains the response status but cannot attest an exact
// downstream byte count after a buffered write failed.
func (t *reverseOutcomeTracker) RecordFlushError() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.emitted && outcomeReasonClaimsDelivery(t.reason, config.ActionAllow) {
		t.reason, t.bytesTransferred = flushFailureReason(t.reason), -1
		exact := false
		t.bytesExact = &exact
	}
}

func (t *reverseOutcomeTracker) EmitOnce(rp *ReverseProxyHandler) {
	if t == nil {
		return
	}
	t.mu.Lock()
	if t.emitted {
		t.mu.Unlock()
		return
	}
	t.emitted = true
	cfg := t.cfg
	opts := t.opts
	status := t.status
	bytesTransferred := t.bytesTransferred
	reason := t.reason
	bytesExact := t.bytesExact
	t.mu.Unlock()
	if bytesExact != nil {
		rp.emitObservedOutcomeReceipt(cfg, opts, status, bytesTransferred, reason, *bytesExact)
		return
	}
	rp.emitOutcomeReceipt(cfg, opts, status, bytesTransferred, reason)
}

// recordIssuerSend joins the outgoing request to the owner's issuer ID
// history. A transport without an owner proxy has no history to record.
func (t *reverseSigningRoundTripper) recordIssuerSend(req *http.Request) {
	if t.rp != nil {
		t.rp.owner.recordIssuerReverseSent(req)
	}
}

// RoundTrip implements http.RoundTripper. It runs envelope injection
// and signing before handing the request off to the base transport.
// Errors from InjectAndSign fail closed and block the outbound request.
func (t *reverseSigningRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	applyFullResponsePolicy(req, nil)
	// Use the emitter snapshot from admission time, not the current
	// global atomic. A reload between ServeHTTP and RoundTrip must
	// not flip the signing decision for an in-flight request.
	em, _ := req.Context().Value(ctxKeyReverseEnvelopeEmitter).(*envelope.Emitter)
	if em == nil {
		// No emitter was live at admission time - signing was off
		// for this request. Forward unsigned.
		return roundTripReceiptEffect(issuerSendTransport{t}, req)
	}
	opts, ok := req.Context().Value(ctxKeyReverseEnvelopeOpts).(envelope.BuildOpts)
	if !ok {
		return nil, newEnvelopeBlockedRequest(
			fmt.Errorf("reverse proxy envelope: missing build opts on context"),
		)
	}
	body, _ := req.Context().Value(ctxKeyReverseEnvelopeBody).([]byte)

	if err := em.InjectAndSign(req, body, opts); err != nil {
		return nil, newEnvelopeBlockedRequest(err)
	}
	return roundTripReceiptEffect(issuerSendTransport{t}, req)
}

// issuerSendTransport records issuer history immediately before the send, so a
// request refused during receipt admission or its recheck leaves none.
type issuerSendTransport struct{ t *reverseSigningRoundTripper }

func (s issuerSendTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	s.t.recordIssuerSend(req)
	return s.t.base.RoundTrip(req)
}

// scanRequest reads and scans the request body for DLP patterns.
// Returns (blocked, verdict, bodyBytes). When blocked is true the HTTP
// response has already been written and the caller must return. When
// blocked is false, bodyBytes is the buffered body (or nil if the
// request had no scannable body) and the caller may hand it to the
// envelope signer via ctxKeyReverseEnvelopeBody so the signing
// RoundTripper can compute content-digest without a second drain.
func (rp *ReverseProxyHandler) scanRequest(w http.ResponseWriter, r *http.Request, cfg *config.Config, sc *scanner.Scanner, redaction *redactionRuntime, receiptInput reverseBlockReceiptInput) (blocked bool, verdict string, body []byte, finding bool, inspected []byte) {
	emitReverseReceipt := func(opts receipt.EmitOpts) {
		opts = withReceiptShard(opts, receiptShardFromContext(r.Context()))
		if cfg != nil {
			opts = withReceiptConfig(opts, cfg)
		}
		if rp.emitRecordedReceipt(opts) {
			blockreason.SetRecordedReceipt(w.Header(), opts.ActionID)
		}
	}

	// Media declarations and signatures are not a request-side DLP exemption.
	// A real image can carry a plaintext credential after its valid bytes; body
	// scanning has the same limit and deny behavior for every content type.
	maxBytes := reverseRequestScanMaxBytes(cfg)

	var droppedBody []droppedBodyDLPMatch
	bodyReq := BodyScanRequest{
		responseWriter:  w,
		http1Body:       r.ProtoMajor == 1,
		policy:          cfg,
		AuditMode:       !cfg.EnforceEnabled(),
		Body:            r.Body,
		Trailer:         r.Trailer,
		Scheme:          rp.upstream.Scheme,
		Method:          outboundRequestMethod(r),
		ContentType:     r.Header.Get("Content-Type"),
		ContentEncoding: strings.Join(r.Header.Values("Content-Encoding"), ","),
		MaxBytes:        maxBytes,
		Scanner:         sc,
		Host:            rp.upstream.Hostname(),
		Path:            r.URL.Path,
		// Route exceptions (SigV4 credential routes, entropy warn routes) name
		// the request as it leaves toward the upstream, so they match the
		// joined upstream path, not the inbound one: an upstream with a base
		// path must not let a route for the bare inbound path exempt a request
		// that actually reaches the base-prefixed path.
		EntropyRoutePath: joinReversePaths(rp.upstream.EscapedPath(), r.URL.EscapedPath()),
		Target:           receiptInput.Target,
		Suppress:         cfg.Suppress,
		Action:           cfg.RequestBodyScanning.Action,
		DisablePatterns:  cfg.RequestBodyScanning.DisablePatterns,
		PatternActions:   cfg.RequestBodyScanning.PatternActions,
		AudienceSurface:  "body",
		OnDroppedDLP: func(match scanner.TextDLPMatch, reason string) {
			droppedBody = append(droppedBody, droppedBodyDLPMatch{match: match, reason: reason})
			if rp.logger != nil {
				rp.logger.LogDLPDropped(newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: r.URL.String(), ClientIP: reverseClientIP(r), RequestID: receiptInput.RequestID, Agent: receiptInput.Agent}), match.PatternName, match.Severity, "body", reason)
			}
			rp.metrics.RecordDLPDroppedMatch(match.PatternName, "body", reason)
		},
		OnCredentialAudienceAllows: func(allows []scanner.CredentialAudienceAllow) error {
			return rp.recordCredentialAudienceAllows(cfg, newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: receiptInput.Target, ClientIP: reverseClientIP(r), RequestID: receiptInput.RequestID, Agent: receiptInput.Agent}), allows, r.Method, receiptInput.Target, receiptInput.RequestID, receiptInput.Agent, withReceiptCredentialContext(receiptShardFromContext(r.Context()), r.Context()))
		},
	}
	reverseEgressTrackerFromContext(r.Context()).setActiveSite(SiteReverseBodyOriginal)
	applyContentEntropyConfig(&bodyReq, cfg)
	applySigV4CredentialRouteConfig(&bodyReq, cfg)
	applyBodyScanRedaction(&bodyReq, redaction)
	bodyCheck := rp.metrics.BeginEgressCheck()
	bodyBytes, result := scanRequestBody(requestFieldContext(r.Context(), receiptInput.Agent, reverseClientIP(r), receiptInput.ActorAuth, bodyReq.Host, r.Header), bodyReq)
	bodyCheck.Finish(egressBodyResult(result))
	if err := reverseEgressTrackerFromContext(r.Context()).recordExemptions(SiteReverseBodyOriginal, result.exemptions(droppedBody)); err != nil {
		blockedErr := newReceiptEmissionBlockedRequest(err)
		rp.logger.LogBlocked(newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: receiptInput.Target, ClientIP: reverseClientIP(r), RequestID: receiptInput.RequestID, Agent: receiptInput.Agent}), blockedErr.layer, blockedErr.detail)
		rp.metrics.RecordReverseProxyRequest(r.Method, "403")
		writeReverseProxyBlock(w, http.StatusForbidden,
			blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(receiptInput.RequestID), blockedErr.reason)
		return true, config.ActionBlock, nil, true, nil
	}
	if requestBodyClientCanceled(r.Context(), result) {
		logRequestCanceled(rp.logger, newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: receiptInput.Target, ClientIP: reverseClientIP(r), RequestID: receiptInput.RequestID, Agent: receiptInput.Agent}), result.Reason)
		writeClientCanceled(w)
		return true, "", nil, false, nil
	}
	if result.CredentialAudienceReceiptErr != nil {
		if refuseReceiptCapacity(w, result.CredentialAudienceReceiptErr, nil) {
			return true, config.ActionBlock, nil, true, nil
		}
		blockedErr := newCredentialAudienceReceiptBlockedRequest(result.CredentialAudienceReceiptErr)
		rp.logger.LogBlocked(newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: receiptInput.Target, ClientIP: reverseClientIP(r), RequestID: receiptInput.RequestID, Agent: receiptInput.Agent}), blockedErr.layer, blockedErr.detail)
		rp.metrics.RecordReverseProxyRequest(r.Method, "403")
		writeReverseProxyBlock(w, http.StatusForbidden,
			blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(receiptInput.RequestID),
			blockedErr.reason)
		return true, config.ActionBlock, nil, true, nil
	}

	// Capture observer: record reverse proxy request DLP verdict for policy replay.
	{
		bodyAction := config.ActionAllow
		if !result.Clean {
			bodyAction = result.Action
			if bodyAction == "" {
				bodyAction = cfg.RequestBodyScanning.Action
			}
			if bodyAction == "" {
				bodyAction = config.ActionBlock
			}
			// Mirror the hard blocks enforced below so the record matches the
			// 403 the client receives.
			if shouldHardBlockBodyCriticalDLP(result, rp.upstream.Hostname(), cfg) ||
				shouldHardBlockBodyPromptInjection(result, rp.upstream.Hostname(), cfg) {
				bodyAction = config.ActionBlock
			}
		}
		captureAgent := reverseCaptureAgent(r)
		rp.captureObs.ObserveDLPVerdict(r.Context(), &capture.DLPVerdictRecord{
			Subsurface:               "dlp_reverse_request",
			Transport:                "reverse",
			SessionID:                captureSessionKey(captureAgent, reverseClientIP(r)),
			SessionIDOriginal:        captureSessionKeyOriginal(captureAgent, reverseClientIP(r)),
			ConfigHash:               cfg.CanonicalPolicyHash(),
			Agent:                    captureAgent,
			Profile:                  edition.ProfileDefault,
			ActionClass:              captureHTTPActionClass(r.Method),
			Request:                  capture.CaptureRequest{Method: r.Method, URL: r.URL.String()},
			TransformKind:            capture.TransformJoinedFields,
			RedactionRewritesApplied: redactionRewriteCount(result.RedactionReport),
			RawFindings:              bodyScanToFindings(result),
			EffectiveAction:          bodyAction,
			Outcome:                  captureOutcome(bodyAction, result.Clean),
		})
	}

	if result.Clean {
		recordBodyRedactionMetrics(rp.metrics, "reverse", "", result.RedactionReport)
		if result.FileInspectionIncomplete != "" || result.UnscannedEncoding || containsInspectionLimitMatch(result.DLPMatches) {
			reverseEgressTrackerFromContext(r.Context()).recordIncompleteInspection()
		}
		if result.RedactedDLPOnly || (result.RedactionReport != nil && result.RedactionReport.TotalRedactions > 0) {
			if err := reverseEgressTrackerFromContext(r.Context()).recordForward(
				r.Context(), SiteReverseBodyPostTransform, egressevidence.PatternConfigured, "body_redaction",
				egressevidence.FindingRedact, egressevidence.ByteFormTransformed,
				egressevidence.Authorization{Kind: egressevidence.AuthorizationNone},
			); err != nil {
				blockedErr := newReceiptEmissionBlockedRequest(err)
				rp.logger.LogBlocked(newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: receiptInput.Target, ClientIP: reverseClientIP(r), RequestID: receiptInput.RequestID, Agent: receiptInput.Agent}), blockedErr.layer, blockedErr.detail)
				rp.metrics.RecordReverseProxyRequest(r.Method, "403")
				writeReverseProxyBlock(w, http.StatusForbidden,
					blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(receiptInput.RequestID),
					blockedErr.reason)
				return true, config.ActionBlock, nil, true, nil
			}
		}
		// Re-wrap the buffered body so the reverse proxy can forward
		// it. GetBody lets stdlib replay on redirect hops even though
		// the reverse proxy's upstream client does not follow redirects
		// by default - setting it is cheap and future-proofs the path
		// against a future Transport override that does.
		r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		r.ContentLength = int64(len(bodyBytes))
		bodyBytesCopy := bodyBytes
		r.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(bodyBytesCopy)), nil
		}
		return false, config.ActionAllow, bodyBytes, false, inspectedBodyForCaller(bodyBytes, result)
	}

	action := result.Action
	if action == "" {
		action = cfg.RequestBodyScanning.Action
	}
	if action == "" {
		action = config.ActionBlock
	}
	promptInjectionHardBlock := shouldHardBlockBodyPromptInjection(result, rp.upstream.Hostname(), cfg)
	dlpHardBlock := shouldHardBlockBodyCriticalDLP(result, rp.upstream.Hostname(), cfg)
	if promptInjectionHardBlock || dlpHardBlock {
		action = config.ActionBlock
	}

	// Log the DLP finding.
	patternNames := dlpMatchNames(result.DLPMatches)
	injectionNames := responseMatchNames(result.InjectionMatches)
	blockCause := blockingBodyFinding(result, rp.upstream.Hostname(), cfg)
	reason := result.Reason
	if reason == "" && blockCause == bodyBlockCauseEntropy {
		reason = bodyEntropyReason(result)
	}
	if reason == "" && blockCause == bodyBlockCauseDLP {
		reason = fmt.Sprintf("DLP: %s", strings.Join(patternNames, ", "))
	}
	if reason == "" && len(injectionNames) > 0 {
		reason = fmt.Sprintf("prompt injection: %s", strings.Join(injectionNames, ", "))
	}
	if reason == "" && len(patternNames) > 0 {
		reason = fmt.Sprintf("DLP: %s", strings.Join(patternNames, ", "))
	}
	if reason == "" && result.EntropyFinding != nil {
		reason = bodyEntropyReason(result)
	}
	if reason == "" {
		reason = "request body contains secret patterns"
	}
	limitDetail, limitOnly := bodyInspectionLimitDetail(result, blockCause)
	if limitDetail != "" {
		reason = limitDetail
	}
	receiptPattern := reason
	reason = result.refusalText(reason, rp.upstream.Hostname(), cfg)
	clientIP, _ := r.Context().Value(ctxKeyClientIP).(string)
	requestID, _ := r.Context().Value(ctxKeyRequestID).(string)
	actx := newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: r.URL.String(), ClientIP: clientIP, RequestID: requestID, Agent: ""})
	if len(injectionNames) > 0 {
		rp.logger.LogBodyScan(actx, audit.EventBodyPromptInjection, action, len(injectionNames), injectionNames)
	}
	recordBodyRedactionMetrics(rp.metrics, "reverse", "", result.RedactionReport)
	if len(patternNames) > 0 {
		result.logBodyDLPObservation(rp.logger, actx, action, len(patternNames), patternNames, nil)
	}
	if result.EntropyFinding != nil {
		rp.metrics.RecordBodyEntropy(action, "")
		rp.logger.LogBodyScan(actx, scanner.AuditBodyEntropy, action, 1, []string{bodyEntropyReason(result)})
	}

	// Fail-closed transport errors (consumed-but-unreplayable body) and
	// redaction gate failures must block regardless of enforce mode.
	layer := "dlp"
	if result.RedactionBlockReason != "" {
		layer = scannerLabelRedaction
	} else if len(result.InjectionMatches) > 0 && len(result.DLPMatches) == 0 {
		layer = scannerLabelBodyPromptInjection
	} else if result.EntropyFinding != nil && len(result.DLPMatches) == 0 && len(result.InjectionMatches) == 0 {
		layer = scannerLabelBodyEntropy
	}
	bodyBlockReason := blockreason.DLPMatch
	if result.RedactionBlockReason != "" {
		bodyBlockReason = blockreason.RedactionFailure
	} else if len(result.InjectionMatches) > 0 && len(result.DLPMatches) == 0 {
		bodyBlockReason = blockreason.PromptInjection
	} else if result.EntropyFinding != nil && len(result.DLPMatches) == 0 && len(result.InjectionMatches) == 0 {
		bodyBlockReason = blockreason.BodyEntropy
	}
	var signalScanner string
	if result.RedactionBlockReason == "" {
		switch blockCause {
		case bodyBlockCauseInjection:
			layer, bodyBlockReason = scannerLabelBodyPromptInjection, blockreason.PromptInjection
		case bodyBlockCauseDLP:
			layer, bodyBlockReason = "dlp", blockreason.DLPMatch
			// The receipt and metric layer stays "dlp"; the adaptive signal
			// uses the shared body-DLP scanner identity so the classified-denial
			// fingerprint matches the forward and intercept body paths.
			signalScanner = scannerLabelBodyDLP
		case bodyBlockCauseEntropy:
			layer, bodyBlockReason = scannerLabelBodyEntropy, blockreason.BodyEntropy
		}
	}
	if signalScanner == "" {
		signalScanner = layer
	}
	if failureLayer := bodyFailureLayer(result, bodyBytes); failureLayer != "" {
		layer = failureLayer
		bodyBlockReason = blockreason.ParseError
		signalScanner = failureLayer
	}
	if limitOnly {
		bodyBlockReason = blockreason.RequestBodyInspectionLimit
	}
	if promptInjectionHardBlock || dlpHardBlock || isFailClosedBodyResult(result, bodyBytes) {
		// A fail-closed result can refuse the request without a finding.
		// Record the refusal alongside any finding events already logged.
		if isFailClosedBodyResult(result, bodyBytes) {
			blockCtx := newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: receiptInput.Target, ClientIP: reverseClientIP(r), RequestID: receiptInput.RequestID, Agent: receiptInput.Agent})
			rp.logger.LogBlockedDetail(blockCtx, layer, reason, bodyBlockDetail(result))
		}
		rp.metrics.RecordReverseProxyRequest(r.Method, fmt.Sprint(requestBodyRefusalStatus(result)))
		rp.metrics.RecordReverseProxyScanBlocked(scanDirectionRequest, layer)
		emitReverseReceipt(receipt.EmitOpts{
			ActionID:  receipt.NewActionID(),
			Verdict:   config.ActionBlock,
			Layer:     layer,
			Pattern:   receiptPattern,
			Transport: TransportReverse,
			Method:    r.Method,
			Target:    receiptInput.Target,
			RequestID: receiptInput.RequestID,
			Agent:     receiptInput.Agent,
		})
		rp.recordBodyBlockSignal(r, cfg, result, receiptInput, clientIP, requestID, signalScanner, receiptPattern)
		if len(result.DLPMatches) > 0 || result.RedactionBlockReason != "" {
			reverseEgressTrackerFromContext(r.Context()).recordBlocked(r.Context(), SiteReverseBodyOriginal, reversePatternClass(result.DLPMatches), firstDLPPatternName(result.DLPMatches))
		}
		setBodyResultHint(w, layer, reason)
		writeReverseProxyBlock(w, requestBodyRefusalStatus(result),
			blockInfoFor(bodyBlockReason, layer).WithRequestID(requestID),
			reason)
		return true, config.ActionBlock, nil, true, nil
	}

	if action == config.ActionBlock && cfg.EnforceEnabled() {
		rp.metrics.RecordReverseProxyRequest(r.Method, "403")
		rp.metrics.RecordReverseProxyScanBlocked(scanDirectionRequest, layer)
		emitReverseReceipt(receipt.EmitOpts{
			ActionID:  receipt.NewActionID(),
			Verdict:   config.ActionBlock,
			Layer:     layer,
			Pattern:   receiptPattern,
			Transport: TransportReverse,
			Method:    r.Method,
			Target:    receiptInput.Target,
			RequestID: receiptInput.RequestID,
			Agent:     receiptInput.Agent,
		})
		rp.recordBodyBlockSignal(r, cfg, result, receiptInput, clientIP, requestID, signalScanner, receiptPattern)
		if len(result.DLPMatches) > 0 || result.RedactionBlockReason != "" {
			reverseEgressTrackerFromContext(r.Context()).recordBlocked(r.Context(), SiteReverseBodyOriginal, reversePatternClass(result.DLPMatches), firstDLPPatternName(result.DLPMatches))
		}
		setBodyResultHint(w, layer, reason)
		writeReverseProxyBlock(w, http.StatusForbidden,
			blockInfoFor(bodyBlockReason, layer).WithRequestID(requestID),
			reason)
		return true, config.ActionBlock, nil, true, nil
	}

	// Warn mode: re-wrap body and continue. The observation uses the same
	// body-DLP event and counter as an inspection-limit warning.
	if len(result.DLPMatches) > 0 {
		plannedForm := egressevidence.ByteFormOriginal
		if result.RedactedDLPOnly || (result.RedactionReport != nil && result.RedactionReport.TotalRedactions > 0) {
			plannedForm = egressevidence.ByteFormTransformed
		}
		if err := reverseEgressTrackerFromContext(r.Context()).recordForward(
			r.Context(), SiteReverseBodyOriginal, reversePatternClass(result.DLPMatches), firstDLPPatternName(result.DLPMatches),
			egressevidence.FindingObserve, plannedForm,
			egressevidence.Authorization{Kind: egressevidence.AuthorizationNone},
		); err != nil {
			blockedErr := newReceiptEmissionBlockedRequest(err)
			rp.logger.LogBlocked(newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: receiptInput.Target, ClientIP: reverseClientIP(r), RequestID: receiptInput.RequestID, Agent: receiptInput.Agent}), blockedErr.layer, blockedErr.detail)
			rp.metrics.RecordReverseProxyRequest(r.Method, "403")
			writeReverseProxyBlock(w, http.StatusForbidden,
				blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(receiptInput.RequestID),
				blockedErr.reason)
			return true, config.ActionBlock, nil, true, nil
		}
	}
	if result.InspectionIncomplete != "" || result.FileInspectionIncomplete != "" || result.UnscannedEncoding || containsInspectionLimitMatch(result.DLPMatches) {
		reverseEgressTrackerFromContext(r.Context()).recordIncompleteInspection()
	}
	if result.InspectionIncomplete != "" {
		if receiptInput.Incomplete != nil {
			*receiptInput.Incomplete = receiptPattern
		}
		actx = newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: receiptInput.Target, ClientIP: reverseClientIP(r), RequestID: receiptInput.RequestID, Agent: receiptInput.Agent})
	}
	recordIncompleteFileObservation(rp.metrics, rp.logger, actx, action, "", result)
	r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
	r.ContentLength = int64(len(bodyBytes))
	bodyBytesCopy := bodyBytes
	r.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(bodyBytesCopy)), nil
	}
	return false, action, bodyBytes, true, inspectedBodyForCaller(bodyBytes, result)
}

// modifyResponse inspects the upstream response body.
// Called by httputil.ReverseProxy after receiving the upstream response.
// reverseRequestContext returns the originating request's context for a
// response-side audit event, or a background context when the response carries
// no request. The provenance grade rides on that context, so losing it yields
// the fail-closed unknown grade rather than a silently trusted label.
func reverseRequestContext(resp *http.Response) context.Context {
	if resp != nil && resp.Request != nil {
		return resp.Request.Context()
	}
	return context.Background()
}

// reverseResponseReceiptState bridges the response replacement boundary in
// httputil.ReverseProxy. A required admission receipt may already be present
// on the writer when ModifyResponse turns an upstream response into a block.
// The buffered block receipt must replace it, or no receipt header may remain.
type reverseResponseReceiptState struct {
	memory responseLease
	client http.ResponseWriter
	header http.Header
	// admissionReceiptID is the handle ServeHTTP put on the writer for the
	// required admission receipt. httputil.ReverseProxy clears the writer's
	// header map after relaying an upstream 1xx, so modifyResponse puts the
	// handle back for a forwarded response.
	admissionReceiptID     string
	recordedBlockReceiptID string
	responseBlocked        bool
}

func reverseResponseReceiptStateFrom(resp *http.Response) *reverseResponseReceiptState {
	if resp == nil || resp.Request == nil {
		return nil
	}
	state, _ := resp.Request.Context().Value(ctxKeyReverseResponseReceipt).(*reverseResponseReceiptState)
	return state
}

// modifyResponse scans and transforms an upstream response before the reverse proxy forwards it.
func (rp *ReverseProxyHandler) modifyResponse(resp *http.Response) error {
	// ReverseProxy already aborts on body-copy errors under net/http. Observe
	// the final body handed to it, including raw media, oversize tails and SSE
	// pipes, so an admission-time success reason cannot survive a failed copy.
	defer func() {
		if resp.Body != nil && resp.StatusCode != http.StatusSwitchingProtocols {
			resp.Body = &reverseStreamBody{ReadCloser: resp.Body, resp: resp, rp: rp}
		}
	}()
	// httputil.ReverseProxy copies response headers after this hook. Reserve the
	// recorded-receipt namespace before any response branch can reach the
	// caller.
	blockreason.StripRecordedReceipt(resp.Header)
	// The records below read the outbound request, which carries the original.
	resp.Request = withRecordedRequestMethod(resp.Request)
	responseBodyLimit := rp.responseScanBodyLimit()
	stripUpstreamPipelockNamespace(resp)
	cfg, _ := resp.Request.Context().Value(ctxKeyReverseEnvelopeCfg).(*config.Config)
	sc, _ := resp.Request.Context().Value(ctxKeyReverseScanner).(*scanner.Scanner)
	if cfg == nil || sc == nil {
		snap := rp.snapshotRuntime(nil)
		if cfg == nil {
			cfg = snap.cfg
		}
		if sc == nil {
			sc = snap.sc
		}
	}
	responseReceiptState := reverseResponseReceiptStateFrom(resp)
	defer func() {
		if responseReceiptState == nil {
			return
		}
		if !responseReceiptState.responseBlocked {
			if resp.StatusCode == http.StatusSwitchingProtocols {
				if effect, ok := resp.Request.Context().Value(reverseReceiptEffectKey{}).(reverseReceiptEffect); ok && effect.delivery != nil {
					blockreason.SetRecordedReceipt(resp.Header, effect.delivery.admissionID)
				}
			}
			if id := responseReceiptState.admissionReceiptID; id != "" && responseReceiptState.header.Get(blockreason.HeaderRecordedReceipt) == "" {
				blockreason.SetRecordedReceipt(responseReceiptState.header, id)
			}
			return
		}
		if responseReceiptState.recordedBlockReceiptID == "" {
			blockreason.StripRecordedReceipt(responseReceiptState.header)
			return
		}
		if !rp.owner.v3ReceiptsEnabled() {
			blockreason.SetRecordedReceipt(resp.Header, responseReceiptState.recordedBlockReceiptID)
		}
		blockreason.SetRecordedReceipt(responseReceiptState.header, responseReceiptState.recordedBlockReceiptID)
	}()
	prepareResponseReceipt := func(opts receipt.EmitOpts) receipt.EmitOpts {
		opts = withReceiptConfig(withReceiptShard(opts, receiptShardFromContext(resp.Request.Context())), cfg)
		return opts
	}
	emitReverseReceipt := func(opts receipt.EmitOpts) {
		opts = prepareResponseReceipt(opts)
		if rp.owner.v3ReceiptsEnabled() && opts.Verdict == config.ActionBlock {
			opts.ActionID = ""
			id := rp.owner.refuseEffect(resp.Request.Context(), cfg, opts, boundaryDownstreamDelivery)
			if responseReceiptState != nil {
				responseReceiptState.recordedBlockReceiptID = id
			}
			return
		}
		if opts.Verdict == config.ActionBlock && rp.emitLegacyRecordedReceipt(opts) {
			if responseReceiptState != nil {
				responseReceiptState.recordedBlockReceiptID = opts.ActionID
			}
			return
		}
		_ = rp.emitReceipt(opts)
	}
	emitReverseStreamReceipt := func(opts receipt.EmitOpts) {
		if rp.owner == nil || !rp.owner.receiptEffects.enabled {
			emitReverseReceipt(opts)
			return
		}
		// Asynchronous stream findings cannot change v3 response header state.
		opts = prepareResponseReceipt(opts)
		opts.ActionID = ""
		rp.owner.refuseEffect(resp.Request.Context(), cfg, opts, boundaryDownstreamDelivery)
	}

	clientIP, _ := resp.Request.Context().Value(ctxKeyClientIP).(string)
	requestID, _ := resp.Request.Context().Value(ctxKeyRequestID).(string)
	agent, _ := resp.Request.Context().Value(ctxKeyAgent).(string)
	// One actionID per response covers every receipt this path may
	// emit (compressed-body, oversize-body, read-error, SSE-stream-
	// finding blocks). Only one block path is reachable per response,
	// but the ID is also referenced from the SSE onComplete closure
	// which runs asynchronously.
	actionID := receipt.NewActionID()
	requestActionID, _ := resp.Request.Context().Value(ctxKeyReverseActionID).(string)
	if requestActionID == "" {
		requestActionID = actionID
	}
	targetURL := resp.Request.URL.String()
	if !applyFullResponsePolicy(nil, resp) {
		pattern := string(blockreason.ResponseIncomplete)
		if responseReceiptState != nil {
			responseReceiptState.responseBlocked = true
		}
		rp.logger.LogBlocked(newHTTPAuditContext(reverseRequestContext(resp), rp.logger, httpAuditEvent{Method: resp.Request.Method, TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent}), "browser_cache", pattern)
		rp.metrics.RecordReverseProxyScanBlocked(scanDirectionResponse, "browser_cache")
		emitReverseReceipt(receipt.EmitOpts{
			ActionID: actionID, Verdict: config.ActionBlock, Layer: "browser_cache", Pattern: pattern,
			Transport: TransportReverse, Method: resp.Request.Method, Target: targetURL, RequestID: requestID, Agent: agent,
		})
		replaceWithBlockReason(resp, string(blockreason.ResponseIncomplete), blockInfoFor(blockreason.ResponseIncomplete, "browser_cache"))
		reverseOutcomeFromContext(resp.Request.Context()).Record(http.StatusForbidden, -1, pattern)
		return nil
	}
	// Response taint: observe this response against the SAME transport-independent
	// taint key the request path evaluated, so a prompt-injection hit or an
	// untrusted-origin response introduces taint that a later request on any
	// transport sees. The defer runs on every exit path (buffered scan, media
	// stream, oversize, shield); responseFindingKinds is populated when the buffered
	// injection scan below finds a hit. taint_disabled and a nil owner/session
	// manager make observeHTTPResponseFindings inert, so this changes nothing when
	// the feature is off.
	var responseFindingKinds []session.HostileFindingKind
	var responseTaintRec session.Recorder
	// sseHandlesResponseTaint is set true only on the SSE scanning path, which
	// scans asynchronously after this function (and this defer) returns. That
	// path records its own observations per event through a shared observer,
	// so the defer below skips it to avoid double-counting. Every non-SSE exit
	// (buffered scan, oversize, shield, read-error, compressed) completes before
	// the defer, so responseFindingKinds is already final for those.
	sseHandlesResponseTaint := false
	responseTaintType := responseTaintContentType(resp.Header)
	if rp.owner != nil {
		if sm := rp.owner.SessionMgrPtr().Load(); sm != nil {
			agentAuth := agentAuthFromContext(resp.Request.Context())
			if sess := sm.GetOrCreate(responseTaintSessionKey(cfg, agent, clientIP, envelope.ActorAuth(agentAuth))); sess != nil {
				responseTaintRec = sess
			} else if cfg.Taint.Enabled {
				return session.ErrCapacity
			}
			defer func() {
				if sseHandlesResponseTaint {
					return
				}
				// httputil.ReverseProxy copies the body after this returns, so
				// the session holds the exposure until ServeHTTP finishes.
				observe, release := httpResponseFindingObserver(responseTaintRec, cfg, targetURL, responseTaintType, "reverse_response")
				observe(responseFindingKinds)
				reverseDeliveryFrom(resp.Request.Context()).arm(nil, release)
			}()
		}
	}
	outcomeTracker := reverseOutcomeFromContext(resp.Request.Context())
	recordReverseOutcome := func(status int, bytesTransferred int64, reason string) {
		outcomeTracker.Record(status, bytesTransferred, reason)
	}
	recordReverseObservedOutcome := func(status int, bytesTransferred int64, reason string, exact bool) {
		outcomeTracker.RecordObserved(status, bytesTransferred, reason, exact)
	}

	// Record the final client-visible status at each exit point, not here.
	// The upstream status may be rewritten to 403 by scanning decisions.

	// Scan all responses when enabled. Exempt domains are still scanned for
	// visibility but findings are pinned to warn with no adaptive scoring.
	revHost := resp.Request.URL.Hostname()
	admittedScanLimit := cfg.ResponseScanning.SizeExemptScanLimitForHost(revHost, responseScanNow())
	revRespExempt := isResponseScanExempt(revHost, cfg.ResponseScanning.ExemptDomains)
	revRespSizeExempt := isResponseSizeExempt(revHost, cfg.ResponseScanning.SizeExemptDomains)
	isSVGResponse := isSVGContentType(responseContentType(resp.Header)) || responseHeadersDeclareSVG(resp.Header)
	shieldActiveForHost := rp.shieldEngine != nil && cfg.BrowserShield.Enabled &&
		!isShieldExempt(revHost, cfg.BrowserShield.ExemptDomains)
	blockShieldPartial := func(body []byte, complete bool) bool {
		if !shieldPartialResponseNeedsBlock(resp.StatusCode, resp.Header, body, shieldActiveForHost) {
			return false
		}
		bodyBytes, bodyBytesExact := reverseObservedBodyBytes(resp.ContentLength, len(body), complete)
		actx := newHTTPAuditContext(reverseRequestContext(resp), rp.logger, httpAuditEvent{Method: resp.Request.Method, TargetURL: resp.Request.URL.String(), ClientIP: clientIP, RequestID: requestID, Agent: ""})
		_ = resp.Body.Close()
		rp.logger.LogBlocked(actx, shieldUninspectableLayer, shieldPartialResponseBlockReason)
		rp.metrics.RecordBlocked(revHost, shieldUninspectableLayer, 0, agent)
		rp.metrics.RecordReverseProxyRequest(resp.Request.Method, "403")
		rp.metrics.RecordReverseProxyScanBlocked(scanDirectionResponse, shieldUninspectableLayer)
		emitReverseReceipt(receipt.EmitOpts{
			ActionID: actionID, Verdict: config.ActionBlock, Layer: shieldUninspectableLayer,
			Pattern: shieldPartialResponseBlockReason, Transport: TransportReverse,
			Method: resp.Request.Method, Target: targetURL, RequestID: requestID, Agent: agent,
		})
		replaceWithBlockReason(resp, shieldPartialResponseBlockReason, blockInfoFor(blockreason.BrowserShieldUninspectable, shieldUninspectableLayer))
		recordReverseObservedOutcome(http.StatusForbidden, int64(bodyBytes), shieldUninspectableLayer, bodyBytesExact)
		return true
	}
	confirmReverseDecision := func(opts receipt.EmitOpts) bool {
		if err := rp.confirmResponseDecision(cfg, withReceiptShard(opts, receiptShardFromContext(resp.Request.Context())), resp.Request.Context()); err != nil {
			actx := newHTTPAuditContext(reverseRequestContext(resp), rp.logger, httpAuditEvent{Method: resp.Request.Method, TargetURL: resp.Request.URL.String(), ClientIP: clientIP, RequestID: requestID, Agent: ""})
			rp.logResponseReceiptBlock(actx, err)
			replaceWithBlockReason(resp, receiptEmissionBlockReason, blockInfoFor(blockreason.ResponseReceiptFailed, receiptEmissionFailedLayer))
			recordReverseOutcome(http.StatusForbidden, 0, receiptEmissionFailedLayer)
			return false
		}
		return true
	}

	var preShieldScan *scanner.ResponseScanResult
	applyShieldOversize := func(body []byte, complete bool, shieldMaxBytes int) reverseShieldOversizeDecision {
		if blockShieldPartial(body, complete) {
			return reverseShieldOversizeDecision{shieldable: true, blocked: true, outcomeReason: shieldUninspectableLayer}
		}
		oversizePipeline := detectShieldPipelineForResponse(responseContentType(resp.Header), body, resp.Header)
		if shieldLeavesBodyUnchanged(oversizePipeline) && !isSVGResponse {
			rp.metrics.RecordShieldSkipped("non_shieldable_content")
			return reverseShieldOversizeDecision{body: body}
		}
		if oversizePipeline == shield.PipelineSVG || isSVGResponse {
			// SVG is delivered only after a complete validation pass. Every
			// oversize action (scan_head, warn, and the streamed-tail path)
			// would forward bytes that were never validated, so an oversized
			// SVG is refused regardless of oversize_action.
			bodyBytes, bodyBytesExact := reverseObservedBodyBytes(resp.ContentLength, len(body), complete)
			actx := newHTTPAuditContext(reverseRequestContext(resp), rp.logger, httpAuditEvent{Method: resp.Request.Method, TargetURL: resp.Request.URL.String(), ClientIP: clientIP, RequestID: requestID, Agent: ""})
			_ = resp.Body.Close()
			rp.logger.LogBlocked(actx, "media_policy", svgIncompleteValidationReason)
			rp.metrics.RecordBlocked(revHost, "media_policy", 0, agent)
			rp.metrics.RecordReverseProxyRequest(resp.Request.Method, "403")
			rp.metrics.RecordReverseProxyScanBlocked(scanDirectionResponse, "media_policy")
			emitReverseReceipt(receipt.EmitOpts{
				ActionID: actionID, Verdict: config.ActionBlock, Layer: LayerReverseResponseBlocked,
				Pattern: svgIncompleteValidationReason, Transport: TransportReverse,
				Method: resp.Request.Method, Target: targetURL, RequestID: requestID, Agent: agent,
			})
			replaceWithMediaBlockResponse(resp, svgIncompleteValidationReason, blockInfoFor(blockreason.MediaPolicy, "media_policy"))
			recordReverseObservedOutcome(http.StatusForbidden, int64(bodyBytes), "media_policy", bodyBytesExact)
			return reverseShieldOversizeDecision{shieldable: true, blocked: true, outcomeReason: "media_policy"}
		}

		bodyBytes, bodyBytesExact := reverseObservedBodyBytes(resp.ContentLength, len(body), complete)
		reason := shieldOversizeObservedReason(revHost, max(bodyBytes, len(body)), shieldMaxBytes, bodyBytesExact)
		actx := newHTTPAuditContext(reverseRequestContext(resp), rp.logger, httpAuditEvent{Method: resp.Request.Method, TargetURL: resp.Request.URL.String(), ClientIP: clientIP, RequestID: requestID, Agent: ""})
		rp.metrics.RecordShieldSkipped("oversize")
		blockUninspectable := func(reason string) reverseShieldOversizeDecision {
			_ = resp.Body.Close()
			rp.logger.LogBlocked(actx, shieldUninspectableLayer, reason)
			rp.metrics.RecordBlocked(revHost, shieldUninspectableLayer, 0, agent)
			rp.metrics.RecordReverseProxyRequest(resp.Request.Method, "403")
			rp.metrics.RecordReverseProxyScanBlocked(scanDirectionResponse, shieldUninspectableLayer)
			emitReverseReceipt(receipt.EmitOpts{
				ActionID: actionID, Verdict: config.ActionBlock, Layer: shieldUninspectableLayer,
				Pattern: reason, Transport: TransportReverse, Method: resp.Request.Method,
				Target: targetURL, RequestID: requestID, Agent: agent,
			})
			replaceWithBlockReason(resp, reason, blockInfoFor(blockreason.BrowserShieldUninspectable, shieldUninspectableLayer))
			recordReverseObservedOutcome(http.StatusForbidden, int64(bodyBytes), shieldUninspectableLayer, bodyBytesExact)
			return reverseShieldOversizeDecision{shieldable: true, blocked: true, outcomeReason: shieldUninspectableLayer}
		}
		switch cfg.BrowserShield.OversizeAction {
		case config.ShieldOversizeScanHead:
			if isShieldUTF16Response(body, responseContentType(resp.Header)) {
				return blockUninspectable(shieldUTF16ScanHeadBlockReason)
			}
			rp.metrics.RecordShieldOversizeScanHead(TransportReverse)
			rp.logger.LogAnomaly(actx, "shield_oversize_scan_head", reason, 0)
			scanned := body[:shieldMaxBytes]
			originalHeaders := resp.Header.Clone()
			head, summary, trapObserved := runShieldPipelineSharedResult(shieldEngineForWording(rp.shieldEngine, cfg), scanned, responseContentType(resp.Header), resp.Header, &cfg.BrowserShield, rp.metrics, TransportReverse)
			reportShieldTrapObserved(resp.Request.Context(), sc, trapObserved)
			if !bytes.Equal(scanned, head) {
				preShieldScan = scanBeforeShield(resp.Request.Context(), sc, cfg, body, originalHeaders, resp.Request.URL.String(), TransportReverse)
			}
			summary = partialShieldSummary(summary, scanned, responseContentType(resp.Header), bodyBytes, shieldMaxBytes)
			if !confirmReverseDecision(receipt.EmitOpts{
				ActionID:       receipt.NewActionID(),
				ParentActionID: requestActionID,
				Verdict:        config.ActionAllow,
				Layer:          browserShieldLayer,
				Pattern:        shieldReceiptPattern(preShieldScan),
				Severity:       browserShieldSeverity,
				Shield:         summary,
				Transport:      TransportReverse,
				Method:         resp.Request.Method,
				Target:         shieldReceiptTarget(resp.Request.URL.String()),
				RequestID:      requestID,
				Agent:          agent,
			}) {
				return reverseShieldOversizeDecision{shieldable: true, blocked: true, outcomeReason: receiptEmissionFailedLayer}
			}
			return reverseShieldOversizeDecision{
				body:          append(head, body[shieldMaxBytes:]...),
				summary:       summary,
				shieldable:    true,
				outcomeReason: "shield_oversize_scan_head",
			}
		case config.ShieldOversizeWarn:
			rp.logger.LogAnomaly(actx, "shield_oversize", reason, 0)
			summary := partialShieldSummary(nil, body, responseContentType(resp.Header), bodyBytes, 0)
			if !confirmReverseDecision(receipt.EmitOpts{
				ActionID:       receipt.NewActionID(),
				ParentActionID: requestActionID,
				Verdict:        config.ActionAllow,
				Layer:          "shield_oversize",
				Pattern:        reason,
				Severity:       browserShieldSeverity,
				Shield:         summary,
				Transport:      TransportReverse,
				Method:         resp.Request.Method,
				Target:         shieldReceiptTarget(resp.Request.URL.String()),
				RequestID:      requestID,
				Agent:          agent,
			}) {
				return reverseShieldOversizeDecision{shieldable: true, blocked: true, outcomeReason: receiptEmissionFailedLayer}
			}
			return reverseShieldOversizeDecision{
				body:          body,
				summary:       summary,
				shieldable:    true,
				outcomeReason: "shield_oversize_warn",
			}
		default:
			_ = resp.Body.Close()
			rp.logger.LogBlocked(actx, "shield_oversize", reason)
			rp.metrics.RecordBlocked(revHost, "shield_oversize", 0, agent)
			rp.metrics.RecordReverseProxyRequest(resp.Request.Method, "403")
			rp.metrics.RecordReverseProxyScanBlocked(scanDirectionResponse, "shield_oversize")
			emitReverseReceipt(receipt.EmitOpts{
				ActionID:  actionID,
				Verdict:   config.ActionBlock,
				Layer:     "shield_oversize",
				Pattern:   reason,
				Transport: TransportReverse,
				Method:    resp.Request.Method,
				Target:    targetURL,
				RequestID: requestID,
				Agent:     agent,
			})
			replaceWithBlockReason(resp, reason, blockInfoFor(blockreason.BrowserShieldOversize, "shield_oversize"))
			recordReverseObservedOutcome(http.StatusForbidden, int64(bodyBytes), "shield_oversize", bodyBytesExact)
			return reverseShieldOversizeDecision{shieldable: true, blocked: true, outcomeReason: "shield_oversize"}
		}
	}
	emitUnscannablePassthrough := func(reason string) bool {
		passthroughReceipt := receipt.EmitOpts{
			ActionID:       receipt.NewActionID(),
			ParentActionID: requestActionID,
			Verdict:        config.ActionAllow,
			Layer:          "unscannable_passthrough",
			Pattern:        reason,
			Transport:      TransportReverse,
			Method:         resp.Request.Method,
			Target:         targetURL,
			RequestID:      requestID,
			Agent:          agent,
		}
		return confirmReverseDecision(passthroughReceipt)
	}
	compressedResponseErr := error(nil)
	structuredEncodingBlocked := responseencoding.HasNonIdentityContentEncoding(resp.Header)
	if responseencoding.HasNonIdentityContentEncoding(resp.Header) {
		switch {
		case HasSingleSSEContentType(resp.Header):
			compressedResponseErr = errors.New("compressed streaming response cannot be scanned")
		case sc.ResponseScanningEnabled() || cfg.MediaPolicy.IsEnabled() || shieldActiveForHost:
			compressedResponseErr = responseencoding.DecodeResponse(resp)
		}
	}
	if compressedResponseErr != nil {
		_ = resp.Body.Close()
		rp.metrics.RecordReverseProxyRequest(resp.Request.Method, "403")
		rp.metrics.RecordReverseProxyScanBlocked(scanDirectionResponse, "compressed")
		actx := newHTTPAuditContext(reverseRequestContext(resp), rp.logger, httpAuditEvent{Method: resp.Request.Method, TargetURL: resp.Request.URL.String(), ClientIP: clientIP, RequestID: requestID, Agent: ""})
		rp.logger.LogResponseScan(actx, config.ActionBlock, 0, []string{"compressed_response"}, nil)
		emitReverseReceipt(receipt.EmitOpts{
			ActionID:  actionID,
			Verdict:   config.ActionBlock,
			Layer:     LayerReverseResponseBlocked,
			Pattern:   "compressed response cannot be scanned",
			Transport: TransportReverse,
			Method:    resp.Request.Method,
			Target:    targetURL,
			RequestID: requestID,
			Agent:     agent,
		})
		replaceWithBlockResponse(resp, []string{"compressed response cannot be scanned"}, blockInfoFor(blockreason.CompressedResponse, responseScanLayer))
		recordReverseOutcome(http.StatusForbidden, -1, "compressed_response")
		return nil
	}

	memory := &responseLease{}
	if responseReceiptState != nil {
		memory = &responseReceiptState.memory
	} else {
		defer memory.release()
	}
	defer func() {
		memory.finishScan()
		if responseReceiptState != nil {
			if paced, ok := memory.deliver(responseReceiptState.client, resp.Request, cfg).(*pacedWriter); ok {
				resp.Body = &pacedBody{ReadCloser: resp.Body, before: paced.before, after: paced.after}
			}
		}
	}()
	refuseResponseMemory := func() {
		rp.metrics.RecordReverseProxyRequest(resp.Request.Method, "503")
		rp.metrics.RecordReverseProxyScanBlocked(scanDirectionResponse, responseMemoryLayer)
		actx := newHTTPAuditContext(reverseRequestContext(resp), rp.logger, httpAuditEvent{Method: resp.Request.Method, TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID})
		rp.logger.LogBlocked(actx, responseMemoryLayer, responseMemoryReason)
		emitReverseReceipt(receipt.EmitOpts{ActionID: actionID, Verdict: config.ActionBlock, Layer: responseMemoryLayer, Pattern: responseMemoryReason, Transport: "reverse", Method: resp.Request.Method, Target: targetURL, RequestID: requestID, Agent: agent})
		replaceWithBlockReason(resp, responseMemoryReason, responseMemoryInfo(resp.Request.Method))
		resp.StatusCode = http.StatusServiceUnavailable
		resp.Status = "503 Service Unavailable"
		recordReverseOutcome(resp.StatusCode, -1, responseMemoryLayer)
	}
	readBuffered := func(limit int64, scanned bool) ([]byte, error) {
		read := rp.sizeExemptScanBudget.readUnscanned
		if scanned {
			read = rp.sizeExemptScanBudget.readResponse
		}
		body, err := read(resp.Request.Context(), resp, limit, cfg, memory)
		if errors.Is(err, errResponseMemory) {
			refuseResponseMemory()
		}
		return body, err
	}
	closeResponseAfterReadError := func() error {
		_ = resp.Body.Close()
		if cause := context.Cause(resp.Request.Context()); isNativeCapacityStop(cause) {
			return cause
		}
		return nil
	}
	clientCanceledResponseRead := func() error {
		recordReverseOutcome(resp.StatusCode, -1, httpstream.Cancelled)
		return resp.Request.Context().Err()
	}

	// Media policy runs regardless of response-scanning state so an
	// operator who disables response scanning for performance cannot
	// silently bypass image metadata stripping, audio/video blocks, size
	// caps, or exposure events. Must execute BEFORE the
	// ResponseScanning.Enabled short-circuit below.
	// Enter the media branch for declared media types AND generic/missing
	// Content-Types where the body might actually be an image. Without the
	// generic-type arm, an attacker who serves a JPEG as
	// application/octet-stream bypasses the entire media branch because
	// isBinaryMIME only matches image/audio/video prefixes. The content-
	// sniffing fallback inside applyMediaPolicy handles the rest, but only
	// if we enter the branch in the first place.
	mediaCT := responseContentType(resp.Header)
	mediaTypesAgree := responseMIMEEssencesAgree(resp.Header)
	mediaCTCanon := canonicalContentType(mediaCT)
	mediaCTForPolicy := mediaCT
	detectedMedia := false
	scanImage := false
	imageBytes := 0 // what the media branch buffered for scanImage
	mediaPolicyEnabled := cfg.MediaPolicy.IsEnabled()
	// The scanner, not the raw flag: with wording rules on, the core rules still
	// run when the optional response layer is off.
	responseWordingActive := sc.ResponseScanningEnabled() && cfg.PromptInjectionMode() != config.ActionAllow
	imageWordingActive := strings.HasPrefix(mediaCTCanon, "image/") && responseWordingActive
	if mediaPolicyEnabled && !isBinaryMIME(mediaCT) && !contentTypeIsGeneric(mediaCTCanon) && !HasSingleSSEContentType(resp.Header) {
		const mediaSignatureBytes = 16
		peeked := bufio.NewReaderSize(resp.Body, mediaSignatureBytes)
		head, err := peeked.Peek(mediaSignatureBytes)
		if err != nil && !errors.Is(err, io.EOF) {
			if err := closeResponseAfterReadError(); err != nil {
				return err
			}
			if requestClientCanceled(resp.Request.Context()) {
				return clientCanceledResponseRead()
			}
			actx := newHTTPAuditContext(reverseRequestContext(resp), rp.logger, httpAuditEvent{Method: resp.Request.Method, TargetURL: resp.Request.URL.String(), ClientIP: clientIP, RequestID: requestID, Agent: ""})
			rp.logger.LogBlocked(actx, "media_policy", "media response read error")
			rp.metrics.RecordReverseProxyRequest(resp.Request.Method, "403")
			rp.metrics.RecordReverseProxyScanBlocked(scanDirectionResponse, "media_policy")
			emitReverseReceipt(receipt.EmitOpts{
				ActionID:  actionID,
				Verdict:   config.ActionBlock,
				Layer:     LayerReverseResponseBlocked,
				Pattern:   "media response read error",
				Transport: TransportReverse,
				Method:    resp.Request.Method,
				Target:    targetURL,
				RequestID: requestID,
				Agent:     agent,
			})
			replaceWithMediaBlockResponse(resp, "media response read error", blockInfoFor(blockreason.ParseError, responseScanLayer))
			recordReverseOutcome(http.StatusForbidden, -1, "media_policy")
			return nil
		}
		resp.Body = readCloserWithClose{Reader: peeked, Closer: resp.Body}
		if effective := effectiveMediaType(mediaCTCanon, head); isMediaType(effective) {
			mediaCTForPolicy = effective
			mediaCTCanon = effective
			detectedMedia = true
			resp.Header.Set("Content-Type", effective)
			resp.Header.Set("X-Content-Type-Options", "nosniff")
		}
	}
	// SVG is the one active image format. Defer it to the complete Browser
	// Shield pass below; all other media retains the early streaming path.
	if ((isBinaryMIME(mediaCT) || contentTypeIsGeneric(mediaCTCanon) || detectedMedia) && mediaPolicyEnabled || imageWordingActive) && !isSVGResponse {
		actx := newHTTPAuditContext(reverseRequestContext(resp), rp.logger, httpAuditEvent{Method: resp.Request.Method, TargetURL: resp.Request.URL.String(), ClientIP: clientIP, RequestID: requestID, Agent: ""})
		canonCT := mediaCTCanon
		isImage := strings.HasPrefix(canonCT, "image/")
		isDeclaredAudioVideo := !isImage && isBinaryMIME(mediaCT)

		// Declared audio/video: no body read required. The policy
		// decides based on content type alone, so we avoid the image-
		// sized buffer. When the verdict is Allow, the flow falls
		// through to the binary-skip short-circuit below so the
		// original streamed body passes through unmodified.
		if isDeclaredAudioVideo {
			// Close the original body before replacing it so the
			// upstream connection is released. Without this close,
			// replaceWithMediaBlockResponse overwrites resp.Body
			// while the original stream is still open, leaking the
			// upstream TCP connection.
			verdict := applyMediaPolicy(cfg, mediaCTForPolicy, nil, mediaPolicyOptions{host: resp.Request.URL.Hostname()})
			logMediaExposureIfPresent(rp.logger, actx, verdict, "reverse")
			if verdict.Blocked {
				_ = resp.Body.Close()
				rp.logger.LogBlocked(actx, "media_policy", verdict.BlockReason)
				rp.metrics.RecordReverseProxyRequest(resp.Request.Method, "403")
				rp.metrics.RecordReverseProxyScanBlocked(scanDirectionResponse, "media_policy")
				replaceWithMediaBlockResponse(resp, verdict.BlockReason, blockInfoFor(blockreason.MediaPolicy, "media_policy"))
				recordReverseOutcome(http.StatusForbidden, -1, "media_policy")
				return nil
			}
			// Fall through to the isBinaryMIME skip below so the
			// original resp.Body streams to the client untouched.
		} else {
			// Image OR generic Content-Type: buffer the body so
			// applyMediaPolicy can either strip image metadata or
			// run the content-sniffing fallback for generic types
			// (application/octet-stream, empty, etc.) that might
			// actually be images.
			outcomeReason := mediaUnscannedOutcome
			maxRead := cfg.MediaPolicy.EffectiveMaxImageBytes()
			if maxRead <= 0 {
				maxRead = config.DefaultMaxImageBytes
			}
			if !mediaPolicyEnabled {
				// Wording rules are independent of media admission. A disabled
				// media policy contributes no image-size ceiling to this read.
				maxRead = int64(responseBodyLimit)
			}
			// +1 so we can detect overrun via a single comparison
			// instead of counting bytes during the read. Only metadata
			// stripping processes the bytes here, and it takes the scan
			// charge itself. A body that turns out to be text takes its
			// charge when it is read below.
			body, err := readBuffered(maxRead, false)
			var verdict MediaPolicyVerdict
			if err == nil {
				verdict = applyMediaPolicy(cfg, mediaCTForPolicy, body, mediaPolicyOptions{
					host: resp.Request.URL.Hostname(),
					beforeStrip: func() error {
						if err = memory.scan(resp.Request.Context(), int64(len(body))); errors.Is(err, errResponseMemory) {
							refuseResponseMemory()
						}
						return err
					},
				})
			}
			if errors.Is(err, errResponseMemory) {
				return nil
			}
			if err != nil {
				if err := closeResponseAfterReadError(); err != nil {
					return err
				}
				if requestClientCanceled(resp.Request.Context()) {
					return clientCanceledResponseRead()
				}
				// Mirror the block-event surface of every other
				// media-policy deny path: structured audit log,
				// reverse-proxy-specific scan-blocked metric, and
				// the 403 request counter. Otherwise read failures
				// would disappear from SIEM and the media-policy
				// metric cardinality.
				rp.logger.LogBlocked(actx, "media_policy", "media response read error")
				rp.metrics.RecordReverseProxyRequest(resp.Request.Method, "403")
				rp.metrics.RecordReverseProxyScanBlocked(scanDirectionResponse, "media_policy")
				emitReverseReceipt(receipt.EmitOpts{
					ActionID:  actionID,
					Verdict:   config.ActionBlock,
					Layer:     LayerReverseResponseBlocked,
					Pattern:   "media response read error",
					Transport: TransportReverse,
					Method:    resp.Request.Method,
					Target:    targetURL,
					RequestID: requestID,
					Agent:     agent,
				})
				replaceWithMediaBlockResponse(resp, "media response read error", blockInfoFor(blockreason.ParseError, responseScanLayer))
				recordReverseOutcome(http.StatusForbidden, -1, "media_policy")
				return nil
			}
			oversize := int64(len(body)) > maxRead
			if oversize && !mediaPolicyEnabled {
				// The wording scan cannot cover this image. Retain the unread
				// tail and the existing binary passthrough evidence below.
				resp.Body = keepBody(body, resp.Body)
				goto responseScanning
			}
			verdict = refusePartialMediaRewrite(resp.StatusCode, verdict)
			// If oversized, synthesize a block verdict with an
			// explicit exposure payload so the exposure event still
			// fires for oversize images.
			if oversize && isMediaType(verdict.MediaType) {
				verdict = MediaPolicyVerdict{
					Blocked:     true,
					BlockReason: fmt.Sprintf("media_policy: image size %d exceeds limit %d", len(body), maxRead),
					MediaType:   verdict.MediaType,
					Exposure: &MediaExposureFields{
						ContentType: verdict.MediaType,
						SizeBytes:   len(body),
						Blocked:     true,
						BlockReason: fmt.Sprintf("media_policy: image size %d exceeds limit %d", len(body), maxRead),
					},
				}
			}
			logMediaExposureIfPresent(rp.logger, actx, verdict, "reverse")
			if verdict.Blocked {
				_ = resp.Body.Close()
				rp.logger.LogBlocked(actx, "media_policy", verdict.BlockReason)
				rp.metrics.RecordReverseProxyRequest(resp.Request.Method, "403")
				rp.metrics.RecordReverseProxyScanBlocked(scanDirectionResponse, "media_policy")
				replaceWithMediaBlockResponse(resp, verdict.BlockReason, blockInfoFor(blockreason.MediaPolicy, "media_policy"))
				recordReverseOutcome(http.StatusForbidden, int64(len(body)), "media_policy")
				return nil
			}
			if verdict.Relabeled != "" || (verdict.StripResult != nil && verdict.StripResult.Changed()) {
				evidence := mediaRewriteReceipt(withReceiptShard(receipt.EmitOpts{ParentActionID: requestActionID, Transport: TransportReverse, Method: resp.Request.Method, Target: targetURL, RequestID: requestID, Agent: agent}, receiptShardFromContext(resp.Request.Context())))
				if cfg.FlightRecorder.RequireReceipts {
					if err := rp.confirmResponseDecision(cfg, evidence, resp.Request.Context()); err != nil {
						rp.logResponseReceiptBlock(actx, err)
						replaceWithBlockReason(resp, receiptEmissionBlockReason, blockInfoFor(blockreason.ResponseReceiptFailed, receiptEmissionFailedLayer))
						recordReverseOutcome(http.StatusForbidden, 0, receiptEmissionFailedLayer)
						return nil
					}
				} else {
					collectReceiptResponseEvidence(evidence, []context.Context{resp.Request.Context()})
				}
			}
			applyRelabeledContentType(resp.Header, verdict)
			if verdict.StripResult != nil && verdict.StripResult.Changed() {
				body = verdict.Body
				if !responseHasTrailers(resp) {
					resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
				}
				// Clear body-derived validators. Content-MD5
				// describes a hash of the upstream bytes - stale
				// after metadata stripping, and a validating client
				// or intermediary will reject the response.
				resp.Header.Del("ETag")
				resp.Header.Del("Digest")
				resp.Header.Del("Content-MD5")
			}
			// An image keeps its metadata unless the operator turned removal
			// on, so when wording rules run, read its text like the other
			// transports do. Media policy already bounded it, and it is all
			// buffered, so the smaller ceiling for text responses doesn't apply:
			// padding an image past that must not skip the scan. Only an exact
			// unscannable_passthrough entry leaves a larger one unread.
			var passthrough unscannablePassthroughMatch
			passthroughMatched := false
			if revRespSizeExempt && len(body) > responseBodyLimit {
				passthrough, passthroughMatched = matchUnscannablePassthrough(unscannablePassthroughRequest{
					Host:              revHost,
					Path:              resp.Request.URL.EscapedPath(),
					ContentType:       responseContentType(resp.Header),
					Header:            resp.Header,
					ContentLength:     resp.ContentLength,
					SizeExemptDomains: cfg.ResponseScanning.SizeExemptDomains,
					Now:               responseScanNow(),
				}, cfg.ResponseScanning.UnscannablePassthrough)
			}
			scanImage = strings.HasPrefix(verdict.MediaType, "image/") && !oversize && !passthroughMatched && responseWordingActive
			imageBytes = len(body)
			if !isMediaType(verdict.MediaType) || isSVGResponse || !mediaTypesAgree || scanImage {
				// Generic declarations may sniff as text, and SVG is shieldable
				// even though its MIME type begins with image/. Preserve the
				// buffered bytes and continue into response scanning and Shield.
				// Returning here would forward instruction-bearing text without
				// applying the operator's response policy.
				if oversize {
					resp.Body = keepBody(body, resp.Body)
				} else {
					_ = resp.Body.Close()
					setBufferedReverseResponseBody(resp, body, cfg)
					resp.Body = keepBody(body, nil)
				}
				// sc.ResponseScanningEnabled(), not the raw flag: generic MIME
				// that sniffed as non-media is still text the core floor must
				// inspect. The media branch already buffered these bytes, so
				// scanning them does not add a new streaming tradeoff.
				if !sc.ResponseScanningEnabled() && !shieldActiveForHost {
					// Nothing downstream reads these bytes: with the floor
					// and the optional layer both off, the fall-through
					// path would label the outcome "complete". Record the
					// boundary-limited label here instead, so a body no
					// scanner ever read is never reported as complete
					// coverage.
					rp.metrics.RecordReverseProxyRequest(resp.Request.Method,
						strconv.Itoa(resp.StatusCode))
					recordReverseOutcome(resp.StatusCode, resp.ContentLength, outcomeReason)
					return nil
				}
				goto responseScanning
			}
			_ = resp.Body.Close()

			if cfg.FlightRecorder.RequireReceipts && cfg.ResponseScanning.Enabled && passthroughMatched {
				reason := unscannablePassthroughReason(revHost, resp.Request.URL.EscapedPath(), passthrough.ContentType, passthrough.Entry.Reason)
				rp.logger.LogAnomaly(actx, "unscannable_passthrough", reason, 0)
				if !emitUnscannablePassthrough(reason) {
					return nil
				}
				outcomeReason = "unscannable_passthrough"
			}
			// Nothing below reads this media - rewrap the body and return.
			setBufferedReverseResponseBody(resp, body, cfg)
			rp.metrics.RecordReverseProxyRequest(resp.Request.Method,
				strconv.Itoa(resp.StatusCode))
			recordReverseOutcome(resp.StatusCode, int64(len(body)), outcomeReason)
			return nil
		}
	}

responseScanning:
	// Stream declared non-SVG media (image/audio/video) without text-injection
	// scanning. isBinaryMIME matches only image/audio/video, so every response
	// reaching here is media: declared audio/video that passed media policy
	// above, or any declared media type when media policy is disabled. An image
	// the media branch handed over for scanning (scanImage) continues past here. The body
	// is NOT scanned for injection, so the outcome is recorded with the honest
	// boundary-limited label media_passthrough_unscanned - never
	// scanned/clean/complete coverage. An upstream can serve instruction-bearing
	// text under an audio/* or video/* Content-Type, and this label makes clear
	// Pipelock did not inspect the streamed bytes.
	// SVG is excluded here for the same reason it is excluded from the media
	// branch above: it is the one active image format, so it must reach the
	// complete Browser Shield pass and the post-shield media check that can
	// observe the shield proof. Streaming it here would deliver unsanitised
	// active content, because isBinaryMIME treats every image/* as opaque.
	if isBinaryMIME(mediaCT) && !isSVGResponse && mediaTypesAgree && !scanImage {
		binaryOutcomeReason := mediaUnscannedOutcome
		if cfg.FlightRecorder.RequireReceipts && cfg.ResponseScanning.Enabled && revRespSizeExempt {
			body, err := readBuffered(int64(responseBodyLimit), false)
			if errors.Is(err, errResponseMemory) {
				return nil
			}
			if err != nil {
				if err := closeResponseAfterReadError(); err != nil {
					return err
				}
				if requestClientCanceled(resp.Request.Context()) {
					return clientCanceledResponseRead()
				}
				rp.metrics.RecordReverseProxyRequest(resp.Request.Method, "403")
				rp.metrics.RecordReverseProxyScanBlocked(scanDirectionResponse, "read_error")
				actx := newHTTPAuditContext(reverseRequestContext(resp), rp.logger, httpAuditEvent{Method: resp.Request.Method, TargetURL: resp.Request.URL.String(), ClientIP: clientIP, RequestID: requestID, Agent: ""})
				rp.logger.LogResponseScan(actx, config.ActionBlock, 0, []string{"response_read_error"}, nil)
				emitReverseReceipt(receipt.EmitOpts{
					ActionID:  actionID,
					Verdict:   config.ActionBlock,
					Layer:     LayerReverseResponseBlocked,
					Pattern:   "response read error",
					Transport: TransportReverse,
					Method:    resp.Request.Method,
					Target:    targetURL,
					RequestID: requestID,
					Agent:     agent,
				})
				replaceWithBlockResponse(resp, []string{"response read error"}, blockInfoFor(blockreason.ParseError, responseScanLayer))
				recordReverseOutcome(http.StatusForbidden, -1, "response_read_error")
				return nil
			}
			if len(body) > responseBodyLimit {
				if match, ok := matchUnscannablePassthrough(unscannablePassthroughRequest{
					Host:              revHost,
					Path:              resp.Request.URL.EscapedPath(),
					ContentType:       responseContentType(resp.Header),
					Header:            resp.Header,
					ContentLength:     resp.ContentLength,
					SizeExemptDomains: cfg.ResponseScanning.SizeExemptDomains,
					Now:               responseScanNow(),
				}, cfg.ResponseScanning.UnscannablePassthrough); ok {
					actx := newHTTPAuditContext(reverseRequestContext(resp), rp.logger, httpAuditEvent{Method: resp.Request.Method, TargetURL: resp.Request.URL.String(), ClientIP: clientIP, RequestID: requestID, Agent: ""})
					reason := unscannablePassthroughReason(revHost, resp.Request.URL.EscapedPath(), match.ContentType, match.Entry.Reason)
					rp.logger.LogAnomaly(actx, "unscannable_passthrough", reason, 0)
					if !emitUnscannablePassthrough(reason) {
						return nil
					}
					binaryOutcomeReason = "unscannable_passthrough"
				}
				resp.Body = readCloserWithClose{
					Reader: memory.passthrough(body, resp.Body),
					Closer: resp.Body,
				}
			} else {
				_ = resp.Body.Close()
				setBufferedReverseResponseBody(resp, body, cfg)
			}
		}
		rp.metrics.RecordReverseProxyRequest(resp.Request.Method,
			strconv.Itoa(resp.StatusCode))
		recordReverseOutcome(resp.StatusCode, resp.ContentLength, binaryOutcomeReason)
		return nil
	}

	// Buffer shieldable responses when either response scanning or Browser
	// Shield needs the body. These controls are independent: disabling
	// injection scanning must not silently bypass an explicitly enabled shield.
	// The buffered path below already enforces the normal and size-exempt memory
	// ceilings used by forward and CONNECT.
	if cfg.ResponseScanning.Enabled && revRespExempt {
		actx := newHTTPAuditContext(reverseRequestContext(resp), rp.logger, httpAuditEvent{Method: resp.Request.Method, TargetURL: resp.Request.URL.String(), ClientIP: clientIP, RequestID: requestID, Agent: ""})
		rp.logger.LogResponseScanExempt(actx, revHost)
		rp.metrics.RecordResponseScanExempt(ExemptReasonDomain, TransportReverse)
	}

	// sc.ResponseScanningEnabled(), not the raw flag: core response patterns are
	// the immutable floor and stay live when the operator disables the optional
	// layer. Forward and intercept already gate on the scanner for this reason.
	if !sc.ResponseScanningEnabled() && !shieldActiveForHost && !isSVGResponse {
		rp.metrics.RecordReverseProxyRequest(resp.Request.Method,
			strconv.Itoa(resp.StatusCode))
		recordReverseOutcome(resp.StatusCode, resp.ContentLength, "complete")
		return nil
	}

	// SSE streaming: hijack the response body so per-event scanning runs
	// inline. Without this the buffered path below caps SSE at the proxy
	// max-body limit and breaks per-event flushing, killing token-by-token
	// UX for any LLM SSE response (OpenAI, Anthropic, OpenAI-compatible gateways).
	// httputil.ReverseProxy auto-flushes text/event-stream per write, so
	// the pipe writer's per-event Write reaches the client immediately. In
	// block mode the scanner holds recent events before it writes them.
	if HasSingleSSEContentType(resp.Header) {
		// Browser Shield has no SSE pipeline. Preserve streaming when response
		// scanning is disabled instead of buffering an open-ended response that
		// neither enabled control would inspect.
		if !sc.ResponseScanningEnabled() {
			rp.metrics.RecordReverseProxyRequest(resp.Request.Method, strconv.Itoa(resp.StatusCode))
			recordReverseOutcome(resp.StatusCode, resp.ContentLength, "sse_stream_unscanned")
			return nil
		}
		// This scanning SSE path owns the response-taint observation, so the
		// modifyResponse-level defer stands down. sseResponseFindingKinds is
		// populated by OnFinding (warn mode, forwarded inline) and by an
		// IsSSEStreamFinding onComplete error (block mode). When there is no
		// session recorder (nil owner or session manager), the defer already
		// records nothing, so leave it in charge.
		var sseResponseFindingKinds []session.HostileFindingKind
		// The stream releases events while the scan runs, so exposure must be
		// recorded as it happens, as on the forward and intercept SSE paths:
		// the source when the stream starts, each finding before its event is
		// released, and the final state once the scan completes. The observer
		// suppresses duplicates. Its first call happens before the scanner
		// goroutine starts; later calls come from that goroutine and from the
		// client writer, so the observer serializes them.
		observeSSEFindings := func([]session.HostileFindingKind) {}
		if responseTaintRec != nil {
			sseHandlesResponseTaint = true
			var releaseSSEExposure func()
			observeSSEFindings, releaseSSEExposure = httpResponseFindingObserver(responseTaintRec, cfg, targetURL, responseTaintType, "reverse_response")
			observeSSEFindings(nil)
			// A task can rotate while the stream stays open. The session holds
			// the stream's exposure until ServeHTTP has finished copying it to
			// the client, and each client write and flush is bracketed so new
			// findings are current. The scanner's pipe write is not observed:
			// the pipe hands bytes to httputil.ReverseProxy before they reach
			// the client, and every client byte passes this writer.
			observe := observeSSEFindings
			reverseDeliveryFrom(resp.Request.Context()).arm(func() { observe(nil) }, releaseSSEExposure)
		}
		actx := newHTTPAuditContext(reverseRequestContext(resp), rp.logger, httpAuditEvent{Method: resp.Request.Method, TargetURL: resp.Request.URL.String(), ClientIP: clientIP, RequestID: requestID, Agent: ""})
		sseLayer := LayerSSEStream
		sseOpts := SSEDispatchOptions{
			nativeAdmission: receiptShardFromContext(resp.Request.Context()),
			IsA2A:           false,
			A2A:             &cfg.A2AScanning,
			GenericSSE:      &cfg.ResponseScanning.SSEStreaming,
			Generic: mcp.GenericSSEScanOptions{
				Target:             resp.Request.URL.String(),
				Suppress:           cfg.Suppress,
				ResponseScanExempt: revRespExempt,
				ConfirmFinding:     rp.owner.legacySSEFindingConfirmer(cfg, withReceiptShard(receipt.EmitOpts{ParentActionID: requestActionID, Transport: TransportReverse, Method: resp.Request.Method, Target: targetURL, RequestID: requestID, Agent: agent}, receiptShardFromContext(resp.Request.Context())), rp.emitAllowPathReceipt),
				DeliverFinding:     rp.owner.sseFindingDelivery(resp.Request.Context(), cfg, withReceiptShard(receipt.EmitOpts{ParentActionID: requestActionID, Transport: TransportReverse, Method: resp.Request.Method, Target: targetURL, RequestID: requestID, Agent: agent}, receiptShardFromContext(resp.Request.Context()))),
				OnObservedCoreResponse: func(observed scanner.ObservedCoreMatch) {
					recordObservedCoreResponseMatches(rp.metrics, rp.logger, actx, []scanner.ObservedCoreMatch{observed}, TransportReverse)
				},
				OnFinding: func(err error) {
					sseResponseFindingKinds = session.MergeFindingKinds(sseResponseFindingKinds, observedSSEFindingKinds(err))
					observeSSEFindings(sseResponseFindingKinds)
					rp.logger.LogResponseScanFinding(actx, config.ActionWarn, 0, sseStreamFindingIsWording(err), []string{sseLayer + ": " + err.Error()}, nil)
				},
				OnDroppedDLP: func(match scanner.TextDLPMatch, reason string) {
					if rp.logger != nil {
						rp.logger.LogDLPDropped(actx, match.PatternName, match.Severity, "mcp_sse", reason)
					}
					rp.metrics.RecordDLPDroppedMatch(match.PatternName, "mcp_sse", reason)
				},
			},
		}
		var delivery *v3DeliveryWriter
		if effect, ok := resp.Request.Context().Value(reverseReceiptEffectKey{}).(reverseReceiptEffect); ok {
			delivery = effect.delivery
		}
		onComplete := func(err error) {
			// Record the final finding state once the scan is done. An
			// IsSSEStreamFinding error (block mode) adds its kinds here; inline
			// findings were already recorded by OnFinding. This runs on every
			// completion path (clean EOF, finding, scan error, cancel) in the
			// streaming goroutine, after DispatchSSEScan and every OnFinding.
			observeSSEFindings(finishedSSEFindingKinds(resp.Request.Context(), sseResponseFindingKinds, err))
			if err == nil {
				return
			}
			if errors.Is(err, mcp.ErrReceiptRequired) {
				rp.recordRequiredReceiptBlock(err, TransportReverse)
				delivery.logStreamReceiptBlock(resp.Request.Context(), rp.logger, actx, err)
				recordReverseOutcome(resp.StatusCode, -1, receiptEmissionFailedLayer)
				return
			}
			if isNativeCapacityStop(err) {
				recordReverseOutcome(resp.StatusCode, -1, nativeCapacityStopReason)
				if !rp.legacyReceiptsRequired(cfg) {
					_ = rp.emitReceipt(nativeStreamCloseReceipt(receipt.EmitOpts{Transport: TransportReverse, Method: resp.Request.Method, Target: targetURL, RequestID: requestID, Agent: agent}).InheritAdmission(sseOpts.nativeAdmission).NativeTerminal())
				}
				return
			}
			// Findings and incomplete scans keep their evidence below, even
			// when the client also went away.
			if httpstream.Reason(resp.Request.Context(), err) == httpstream.Cancelled && !IsSSEStreamFinding(err) && !IsSSEStreamScanError(err) {
				recordReverseOutcome(resp.StatusCode, -1, httpstream.Cancelled)
				return
			}
			if IsSSEStreamScanError(err) {
				reason := "response scan failed: " + err.Error()
				delivery.logStreamScanError(rp.logger, actx, reason)
				rp.metrics.RecordReverseProxyScanBlocked(scanDirectionResponse, "scan_error")
				emitReverseStreamReceipt(receipt.EmitOpts{
					ActionID:  actionID,
					Verdict:   config.ActionBlock,
					Layer:     "response_scan_error",
					Pattern:   reason,
					Transport: "reverse",
					Method:    resp.Request.Method,
					Target:    targetURL,
					RequestID: requestID,
					Agent:     agent,
				})
				recordReverseOutcome(resp.StatusCode, -1, "response_scan_error")
				return
			}
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				rp.logger.LogError(actx, err)
				recordReverseOutcome(resp.StatusCode, -1, "sse_stream_cancelled")
				return
			}
			// Only an actual scan finding (DLP / injection / oversize /
			// invalid-UTF-8) counts as an sse_stream block in audit. The
			// fixes that landed earlier in this PR - writeSSEEvent now
			// returns errors and the ctx-cancel watcher closes the
			// upstream body - surface client disconnects and broken-pipe
			// errors here too. Misclassifying those as sse_stream blocks
			// would inflate the block metric and write misleading audit
			// lines for what are normal stream-end conditions.
			if !IsSSEStreamFinding(err) {
				rp.logger.LogError(actx, err)
				return
			}
			// Signed receipt for SSE stream findings. Mirrors
			// forward.go (L1366) and intercept.go (L1158) for parity
			// across transports - one decision receipt per finding,
			// reusing the actionID generated at modifyResponse entry so
			// downstream chain analysis sees a coherent decision graph.
			rp.logger.LogResponseScanFinding(actx, config.ActionBlock, 0, sseStreamFindingIsWording(err), []string{sseLayer + ": " + err.Error()}, nil)
			rp.metrics.RecordReverseProxyScanBlocked(scanDirectionResponse, sseLayer)
			emitReverseStreamReceipt(receipt.EmitOpts{
				ActionID:  actionID,
				Verdict:   config.ActionBlock,
				Layer:     sseLayer,
				Pattern:   err.Error(),
				Transport: "reverse",
				Method:    resp.Request.Method,
				Target:    targetURL,
				RequestID: requestID,
				Agent:     agent,
			})
		}
		// Initialize before the scanner goroutine can publish its terminal result.
		recordReverseOutcome(resp.StatusCode, -1, "sse_stream")
		outcomeTracker.markSSE()
		// SSE is open-ended; the upstream Content-Length (if any) becomes
		// meaningless once we strip events through the pipe. -1 instructs
		// httputil.ReverseProxy to chunk the response. Both writes must land
		// before HijackResponseForSSE starts the goroutine that can close the
		// upstream body: Go 1.27's transport reads ContentLength when that body
		// closes to decide whether to drain it, and a drain would read the
		// stream the scanner is reading.
		resp.ContentLength = -1
		resp.Header.Del("Content-Length")
		resp.Body = HijackResponseForSSE(resp.Request.Context(), resp, sc, sseOpts, onComplete)
		rp.metrics.RecordReverseProxyRequest(resp.Request.Method, strconv.Itoa(resp.StatusCode))
		return nil
	}

	// Read response body with size limit. Use a separate limited reader
	// so the original body remains open for oversized passthrough.
	maxBytes := responseBodyLimit
	if scanImage {
		maxBytes = max(maxBytes, imageBytes)
	}
	// Browser Shield may use its smaller read budget only when no response
	// scanner is active. ResponseScanningEnabled includes the immutable core
	// floor even when the optional response_scanning layer is disabled; otherwise
	// a shield-capped response could forward an uninspected tail.
	shieldOnly := !sc.ResponseScanningEnabled() && shieldActiveForHost
	if shieldOnly && cfg.BrowserShield.MaxShieldBytes > 0 {
		// Browser Shield is independent of response injection scanning. When it
		// is the only body consumer, read to its own ceiling instead of applying
		// the response scanner's smaller compile-time ceiling.
		maxBytes = cfg.BrowserShield.MaxShieldBytes
	}
	body, err := readBuffered(int64(maxBytes), true)
	if errors.Is(err, errResponseMemory) {
		return nil
	}
	if err != nil {
		if err := closeResponseAfterReadError(); err != nil {
			return err
		}
		if requestClientCanceled(resp.Request.Context()) {
			return clientCanceledResponseRead()
		}
		// Fail-closed: can't read body, can't scan it.
		reason := responseReadErrorReason
		rp.metrics.RecordReverseProxyRequest(resp.Request.Method, "403")
		rp.metrics.RecordReverseProxyScanBlocked(scanDirectionResponse, "scan_error")
		actx := newHTTPAuditContext(reverseRequestContext(resp), rp.logger, httpAuditEvent{Method: resp.Request.Method, TargetURL: resp.Request.URL.String(), ClientIP: clientIP, RequestID: requestID, Agent: ""})
		logResponseScanError(rp.logger, actx, reason)
		emitReverseReceipt(receipt.EmitOpts{
			ActionID:  actionID,
			Verdict:   config.ActionBlock,
			Layer:     "response_scan_error",
			Pattern:   reason,
			Transport: "reverse",
			Method:    resp.Request.Method,
			Target:    targetURL,
			RequestID: requestID,
			Agent:     agent,
		})
		replaceWithBlockResponse(resp, []string{"response scan incomplete"}, blockInfoFor(blockreason.ParseError, "response_scan_error"))
		recordReverseOutcome(http.StatusForbidden, -1, "response_scan_error")
		return nil
	}

	// Oversized body: fail-closed block. An attacker controlling the upstream
	// can pad the first maxBytes and place injection text after the scanning
	// window. This matches request-side behavior (bodyscan.go blocks oversized
	// requests) and ensures response scanning cannot be bypassed by size.
	var structured *structuredResponseInspection
	if len(body) > maxBytes && !shieldOnly && !structuredEncodingBlocked && !revRespSizeExempt {
		full, inspection, release, admissionErr := rp.sizeExemptScanBudget.readStructuredAdmitted(resp.Request.Context(), body, resp.Body, cfg, int64(maxBytes), memory)
		if errors.Is(admissionErr, errResponseMemory) {
			refuseResponseMemory()
			return nil
		}
		if inspection == nil && requestClientCanceled(resp.Request.Context()) {
			if err := closeResponseAfterReadError(); err != nil {
				return err
			}
			return clientCanceledResponseRead()
		}
		if inspection != nil {
			body, structured = full, inspection
			// The buffered body outlives ModifyResponse until delivery ends.
			defer holdReservationUntilBodyClose(resp, release)
		}
	}
	if structured == nil && len(body) > maxBytes && shieldOnly && revRespSizeExempt {
		var scanFailure *sizeExemptResponseReadError
		var releaseSizeExemptScan sizeExemptScanRelease
		body, releaseSizeExemptScan, scanFailure = rp.sizeExemptScanBudget.readSizeExemptAdmitted(resp.Request.Context(), revHost, body, resp.Body, admittedScanLimit, cfg.ResponseScanning.SizeExemptScanMaxInflightBytes, sizeRemedies{}, memory)
		if scanFailure != nil {
			if errors.Is(scanFailure.Err, errResponseMemory) {
				refuseResponseMemory()
				return nil
			}
			if err := closeResponseAfterReadError(); err != nil {
				return err
			}
			if scanFailure.Err != nil && requestClientCanceled(resp.Request.Context()) {
				return clientCanceledResponseRead()
			}
			rp.metrics.RecordReverseProxyRequest(resp.Request.Method, "403")
			rp.metrics.RecordReverseProxyScanBlocked(scanDirectionResponse, string(scanFailure.Kind))
			actx := newHTTPAuditContext(reverseRequestContext(resp), rp.logger, httpAuditEvent{Method: resp.Request.Method, TargetURL: resp.Request.URL.String(), ClientIP: clientIP, RequestID: requestID, Agent: ""})
			if scanFailure.Err != nil {
				rp.logger.LogError(actx, scanFailure.Err)
			}
			rp.logger.LogResponseScan(actx, config.ActionBlock, 0, []string{scanFailure.Reason}, nil)
			emitReverseReceipt(receipt.EmitOpts{
				ActionID:  actionID,
				Verdict:   config.ActionBlock,
				Layer:     LayerReverseResponseBlocked,
				Pattern:   scanFailure.Reason,
				Transport: "reverse",
				Method:    resp.Request.Method,
				Target:    targetURL,
				RequestID: requestID,
				Agent:     agent,
			})
			replaceWithBlockResponse(resp, []string{scanFailure.Reason}, reverseSizeExemptFailureInfo(scanFailure.Kind))
			recordReverseOutcome(http.StatusForbidden, -1, string(scanFailure.Kind))
			return nil
		}
		defer holdReservationUntilBodyClose(resp, releaseSizeExemptScan)
	} else if structured == nil && len(body) > maxBytes {
		if shieldOnly && cfg.BrowserShield.MaxShieldBytes > 0 {
			// No response scanner, including the core floor, is active on this
			// path, so Browser Shield alone owns its documented oversize action.
			if err := memory.scan(resp.Request.Context(), int64(len(body))); err != nil {
				if requestClientCanceled(resp.Request.Context()) {
					return clientCanceledResponseRead()
				}
				refuseResponseMemory()
				return nil
			}
			decision := applyShieldOversize(body, false, cfg.BrowserShield.MaxShieldBytes)
			if !decision.shieldable {
				resp.Body = readCloserWithClose{
					Reader: memory.passthrough(body, resp.Body),
					Closer: resp.Body,
				}
				rp.metrics.RecordReverseProxyRequest(resp.Request.Method, strconv.Itoa(resp.StatusCode))
				recordReverseOutcome(resp.StatusCode, resp.ContentLength, "non_shieldable_passthrough")
				return nil
			}
			if decision.blocked {
				return nil
			}
			if cfg.BrowserShield.OversizeAction == config.ShieldOversizeScanHead {
				resp.Body = readCloserWithClose{
					Reader: memory.passthrough(decision.body, resp.Body),
					Closer: resp.Body,
				}
				delta := len(decision.body) - len(body)
				if delta != 0 {
					if resp.ContentLength >= 0 {
						resp.ContentLength += int64(delta)
						resp.Header.Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
					} else {
						resp.Header.Del("Content-Length")
					}
				}
				if decision.summary.TotalRewrites > 0 {
					setShieldRewriteHeader(resp.Header, decision.summary)
					resp.Header.Del("ETag")
					resp.Header.Del("Content-MD5")
					resp.Header.Del("Digest")
				}
			} else {
				resp.Body = readCloserWithClose{
					Reader: memory.passthrough(decision.body, resp.Body),
					Closer: resp.Body,
				}
			}
			rp.metrics.RecordReverseProxyRequest(resp.Request.Method, strconv.Itoa(resp.StatusCode))
			recordReverseOutcome(resp.StatusCode, resp.ContentLength, decision.outcomeReason)
			return nil
		}
		if revRespSizeExempt {
			if match, ok := matchUnscannablePassthrough(unscannablePassthroughRequest{
				Host:              revHost,
				Path:              resp.Request.URL.EscapedPath(),
				ContentType:       responseContentType(resp.Header),
				Header:            resp.Header,
				ContentLength:     resp.ContentLength,
				SizeExemptDomains: cfg.ResponseScanning.SizeExemptDomains,
				Now:               responseScanNow(),
			}, cfg.ResponseScanning.UnscannablePassthrough); ok {
				actx := newHTTPAuditContext(reverseRequestContext(resp), rp.logger, httpAuditEvent{Method: resp.Request.Method, TargetURL: resp.Request.URL.String(), ClientIP: clientIP, RequestID: requestID, Agent: ""})
				reason := unscannablePassthroughReason(revHost, resp.Request.URL.EscapedPath(), match.ContentType, match.Entry.Reason)
				rp.logger.LogAnomaly(actx, "unscannable_passthrough", reason, 0)
				if !emitUnscannablePassthrough(reason) {
					return nil
				}
				resp.Body = readCloserWithClose{
					Reader: memory.passthrough(body, resp.Body),
					Closer: resp.Body,
				}
				captureAgent := reverseCaptureAgent(resp.Request)
				rp.captureObs.ObserveResponseVerdict(resp.Request.Context(), &capture.ResponseVerdictRecord{
					Subsurface:        "response_reverse",
					Transport:         "reverse",
					SessionID:         captureSessionKey(captureAgent, reverseClientIP(resp.Request)),
					SessionIDOriginal: captureSessionKeyOriginal(captureAgent, reverseClientIP(resp.Request)),
					ConfigHash:        cfg.CanonicalPolicyHash(),
					Agent:             captureAgent,
					Profile:           edition.ProfileDefault,
					ActionClass:       captureHTTPActionClass(resp.Request.Method),
					Request:           capture.CaptureRequest{Method: resp.Request.Method, URL: resp.Request.URL.String()},
					TransformKind:     capture.TransformRaw,
					EffectiveAction:   config.ActionAllow,
					Outcome:           capture.OutcomeSkipped,
				})
				rp.metrics.RecordReverseProxyRequest(resp.Request.Method, strconv.Itoa(resp.StatusCode))
				recordReverseOutcome(resp.StatusCode, resp.ContentLength, "unscannable_passthrough")
				return nil
			}
			var scanFailure *sizeExemptResponseReadError
			var releaseSizeExemptScan sizeExemptScanRelease
			body, releaseSizeExemptScan, scanFailure = rp.sizeExemptScanBudget.readSizeExemptAdmitted(resp.Request.Context(), revHost, body, resp.Body, admittedScanLimit, cfg.ResponseScanning.SizeExemptScanMaxInflightBytes, sizeRemedies{}, memory)
			if scanFailure != nil {
				if errors.Is(scanFailure.Err, errResponseMemory) {
					refuseResponseMemory()
					return nil
				}
				if err := closeResponseAfterReadError(); err != nil {
					return err
				}
				if scanFailure.Err != nil && requestClientCanceled(resp.Request.Context()) {
					return clientCanceledResponseRead()
				}
				rp.metrics.RecordReverseProxyRequest(resp.Request.Method, "403")
				rp.metrics.RecordReverseProxyScanBlocked(scanDirectionResponse, string(scanFailure.Kind))
				actx := newHTTPAuditContext(reverseRequestContext(resp), rp.logger, httpAuditEvent{Method: resp.Request.Method, TargetURL: resp.Request.URL.String(), ClientIP: clientIP, RequestID: requestID, Agent: ""})
				if scanFailure.Err != nil {
					rp.logger.LogError(actx, scanFailure.Err)
				}
				rp.logger.LogResponseScan(actx, config.ActionBlock, 0, []string{scanFailure.Reason}, nil)
				emitReverseReceipt(receipt.EmitOpts{
					ActionID:  actionID,
					Verdict:   config.ActionBlock,
					Layer:     LayerReverseResponseBlocked,
					Pattern:   scanFailure.Reason,
					Transport: "reverse",
					Method:    resp.Request.Method,
					Target:    targetURL,
					RequestID: requestID,
					Agent:     agent,
				})
				replaceWithBlockResponse(resp, []string{scanFailure.Reason}, reverseSizeExemptFailureInfo(scanFailure.Kind))
				recordReverseOutcome(http.StatusForbidden, -1, string(scanFailure.Kind))
				return nil
			}
			defer holdReservationUntilBodyClose(resp, releaseSizeExemptScan)
		} else {
			// The reverse ceiling is a compile-time constant, so the only
			// remedy is the per-host size exemption. Name the size, the
			// limit and that remedy rather than the bare "exceeds scanning
			// limit", which told the operator nothing they could act on.
			observedSize, sizeExact := reverseObservedBodyBytes(resp.ContentLength, len(body), false)
			reasonSize := int64(len(body))
			if sizeExact {
				reasonSize = int64(observedSize)
			}
			oversizedReason := responseSizeObservedBlockReason(revHost, reasonSize, int64(maxBytes), "", true, sizeExact)
			_ = resp.Body.Close()
			rp.metrics.RecordReverseProxyRequest(resp.Request.Method, "403")
			rp.metrics.RecordReverseProxyScanBlocked(scanDirectionResponse, "oversized")
			actx := newHTTPAuditContext(reverseRequestContext(resp), rp.logger, httpAuditEvent{Method: resp.Request.Method, TargetURL: resp.Request.URL.String(), ClientIP: clientIP, RequestID: requestID, Agent: ""})
			rp.logger.LogResponseScan(actx, config.ActionBlock, 0, []string{oversizedReason}, nil)
			emitReverseReceipt(receipt.EmitOpts{
				ActionID:  actionID,
				Verdict:   config.ActionBlock,
				Layer:     LayerReverseResponseBlocked,
				Pattern:   oversizedReason,
				Transport: "reverse",
				Method:    resp.Request.Method,
				Target:    targetURL,
				RequestID: requestID,
				Agent:     agent,
			})
			replaceWithBlockReason(resp, oversizedReason, blockInfoFor(blockreason.ResponseSize, responseScanLayer))
			recordReverseObservedOutcome(http.StatusForbidden, int64(observedSize), "oversized", sizeExact)
			return nil
		}
	}

	// Body fully read - close the original.
	_ = resp.Body.Close()

	// Empty body: nothing to scan.
	if len(body) == 0 && !isSVGResponse {
		setBufferedReverseResponseBody(resp, body, cfg)
		rp.metrics.RecordReverseProxyRequest(resp.Request.Method,
			strconv.Itoa(resp.StatusCode))
		recordReverseOutcome(resp.StatusCode, 0, "complete")
		return nil
	}
	if blockShieldPartial(body, true) {
		return nil
	}

	// Browser Shield on reverse proxy responses - uses shared pipeline.
	shieldChanged := false
	svgShielded := false
	svgRefusal := ""
	var shieldSummary *receipt.ShieldSummary
	shieldOutcomeReason := "complete"
	if shieldActiveForHost {
		// Oversize handling has to match the other transports. This path
		// used to simply skip the shield above the cap, so a response
		// larger than max_shield_bytes reached the client with no trap,
		// tracking-pixel or extension-probe scrubbing, no block, and
		// nothing in the audit log. That is a fail-open the operator
		// cannot see, and it is reachable: a size_exempt_domains host is
		// read up to size_exempt_scan_max_bytes (64 MiB by default), well
		// past the 5 MiB shield cap, so precisely the hosts trusted enough
		// to scan whole were the ones losing the scrub.
		shieldMaxBytes := shieldMaxBytesForAdmittedResponse(cfg, revHost, TransportReverse, admittedScanLimit)
		oversize := shieldMaxBytes > 0 && len(body) > shieldMaxBytes
		if oversize {
			decision := applyShieldOversize(body, true, shieldMaxBytes)
			if decision.blocked {
				return nil
			}
			if decision.shieldable {
				body = decision.body
				shieldSummary = decision.summary
				shieldChanged = decision.summary.TotalRewrites > 0
				shieldOutcomeReason = decision.outcomeReason
			}
		} else {
			originalBodyBytes := len(body)
			originalBody, originalHeaders := body, resp.Header.Clone()
			shieldResult := runShieldPipelineWithEncoding(shieldEngineForWording(rp.shieldEngine, cfg), body, responseContentType(resp.Header), resp.Header, &cfg.BrowserShield, rp.metrics, TransportReverse)
			reportShieldTrapObserved(resp.Request.Context(), sc, shieldResult.trapObserved)
			if shieldResult.uninspectableReason != "" {
				rp.logger.LogBlocked(newHTTPAuditContext(reverseRequestContext(resp), rp.logger, httpAuditEvent{Method: resp.Request.Method, TargetURL: resp.Request.URL.String(), ClientIP: clientIP, RequestID: requestID, Agent: ""}), shieldUninspectableLayer, shieldResult.uninspectableReason)
				rp.metrics.RecordBlocked(revHost, shieldUninspectableLayer, 0, agent)
				rp.metrics.RecordReverseProxyRequest(resp.Request.Method, "403")
				rp.metrics.RecordReverseProxyScanBlocked(scanDirectionResponse, shieldUninspectableLayer)
				emitReverseReceipt(receipt.EmitOpts{ActionID: actionID, Verdict: config.ActionBlock, Layer: shieldUninspectableLayer, Pattern: shieldResult.uninspectableReason, Transport: TransportReverse, Method: resp.Request.Method, Target: targetURL, RequestID: requestID, Agent: agent})
				replaceWithBlockReason(resp, shieldResult.uninspectableReason, blockInfoFor(blockreason.BrowserShieldUninspectable, shieldUninspectableLayer))
				recordReverseOutcome(http.StatusForbidden, int64(originalBodyBytes), shieldUninspectableLayer)
				return nil
			}
			svgShielded, svgRefusal = shieldResult.svgValidated, shieldResult.svgRefusal
			body, shieldSummary = shieldResult.body, shieldResult.summary
			if !bytes.Equal(originalBody, body) {
				preShieldScan = scanBeforeShield(resp.Request.Context(), sc, cfg, originalBody, originalHeaders, resp.Request.URL.String(), TransportReverse)
			}
			if shieldSummary != nil {
				shieldChanged = true
				shieldSummary.BodyBytes = originalBodyBytes
				shieldSummary.ScannedBytes = originalBodyBytes
				// Reverse proxy currently has no session manager
				// context, so it reports the configured cap but
				// records zero adaptive signals.
				shieldSummary.AdaptiveSignalsRecorded = 0
				shieldSummary.AdaptiveSignalMaxPerBody = browserShieldAdaptiveSignalCap
				if !confirmReverseDecision(receipt.EmitOpts{
					ActionID:       receipt.NewActionID(),
					ParentActionID: requestActionID,
					Verdict:        config.ActionAllow,
					Layer:          browserShieldLayer,
					Pattern:        shieldReceiptPattern(preShieldScan),
					Severity:       browserShieldSeverity,
					Shield:         shieldSummary,
					Transport:      "reverse",
					Method:         resp.Request.Method,
					Target:         shieldReceiptTarget(resp.Request.URL.String()),
					RequestID:      requestID,
					Agent:          agent,
				}) {
					return nil
				}
			}
		}
	}
	if isSVGResponse && !shieldActiveForHost {
		svgShielded, svgRefusal = checkedSVG(cfg, resp.StatusCode, resp.Header, responseContentType(resp.Header), body, shieldMaxBytesForAdmittedResponse(cfg, revHost, TransportReverse, admittedScanLimit))
	}
	if isSVGResponse {
		actx := newHTTPAuditContext(reverseRequestContext(resp), rp.logger, httpAuditEvent{Method: resp.Request.Method, TargetURL: resp.Request.URL.String(), ClientIP: clientIP, RequestID: requestID, Agent: agent})
		verdict := applyMediaPolicy(cfg, responseContentType(resp.Header), body, mediaPolicyOptions{svgShielded: svgShielded, headers: resp.Header, host: resp.Request.URL.Hostname()})
		if verdict.Blocked && svgRefusal != "" {
			verdict.BlockReason = svgRefusal
		}
		logMediaExposureIfPresent(rp.logger, actx, verdict, "reverse")
		if verdict.Blocked {
			rp.logger.LogBlocked(actx, "media_policy", verdict.BlockReason)
			rp.metrics.RecordReverseProxyRequest(resp.Request.Method, "403")
			rp.metrics.RecordReverseProxyScanBlocked(scanDirectionResponse, "media_policy")
			emitReverseReceipt(receipt.EmitOpts{ActionID: actionID, Verdict: config.ActionBlock, Layer: LayerReverseResponseBlocked, Pattern: verdict.BlockReason, Transport: TransportReverse, Method: resp.Request.Method, Target: targetURL, RequestID: requestID, Agent: agent})
			replaceWithMediaBlockResponse(resp, verdict.BlockReason, blockInfoFor(blockreason.MediaPolicy, "media_policy"))
			recordReverseOutcome(http.StatusForbidden, int64(len(body)), "media_policy")
			return nil
		}
	}
	if shieldChanged {
		setShieldRewriteHeader(resp.Header, shieldSummary)
		if effect, ok := resp.Request.Context().Value(reverseReceiptEffectKey{}).(reverseReceiptEffect); ok && effect.delivery != nil {
			effect.delivery.options.Shield = shieldSummary
		}
		if !responseHasTrailers(resp) {
			resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
		}
		resp.Header.Del("ETag")
		resp.Header.Del("Content-MD5")
		resp.Header.Del("Digest")
	}
	if !sc.ResponseScanningEnabled() {
		setBufferedReverseResponseBody(resp, body, cfg)
		rp.metrics.RecordReverseProxyRequest(resp.Request.Method, strconv.Itoa(resp.StatusCode))
		recordReverseOutcome(resp.StatusCode, int64(len(body)), shieldOutcomeReason)
		return nil
	}

	// Scan the response text for injection patterns.
	result := scanStructuredResponse(resp.Request.Context(), sc, cfg, body, resp.Request.URL.String(), structured)
	result = retainStructuredShieldScan(preShieldScan, result, body, structured)
	if structured != nil {
		actx := newHTTPAuditContext(reverseRequestContext(resp), rp.logger, httpAuditEvent{Method: resp.Request.Method, TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent})
		rp.logger.LogAnomaly(actx, structuredResponseLayer, structuredResponseEvidence, 0)
		evidence := receipt.EmitOpts{ActionID: receipt.NewActionID(), ParentActionID: requestActionID, Verdict: config.ActionWarn, Layer: structuredResponseLayer, Pattern: structuredResponseEvidence, Transport: TransportReverse, Method: resp.Request.Method, Target: targetURL, RequestID: requestID, Agent: agent}
		if !confirmReverseDecision(evidence) {
			return nil
		}
	}

	recordSuppressedResponseScanExempts(rp.metrics, result.SuppressedMatches, TransportReverse)
	// A response injection match is a taint source; the deferred taint
	// observation above reads this flag when the response completes.
	responseFindingKinds = responseScanFindingKinds(result)
	actx := newHTTPAuditContext(reverseRequestContext(resp), rp.logger, httpAuditEvent{Method: resp.Request.Method, TargetURL: resp.Request.URL.String(), ClientIP: clientIP, RequestID: requestID, Agent: ""})
	recordDroppedResponseScanMatches(rp.metrics, rp.logger, actx, result.SuppressedMatches, TransportReverse)
	recordObservedCoreResponseMatches(rp.metrics, rp.logger, actx, result.ObservedCoreMatches, TransportReverse)

	// Capture observer: record reverse proxy response scan verdict for policy replay.
	// Runs after suppression so the recorded action matches runtime.
	{
		// ResponseAction() equals the configured action whenever the optional
		// layer is on, and resolves to block when only the floor is live.
		revAction := sc.ResponseAction()
		if revRespExempt {
			revAction = config.ActionWarn
		}
		if result.Clean {
			revAction = config.ActionAllow
		} else if result.Failed() || (revAction == config.ActionStrip && (result.TransformedContent == "" || resp.StatusCode == http.StatusPartialContent)) {
			revAction = config.ActionBlock
		}
		captureAgent := reverseCaptureAgent(resp.Request)
		revAction = responseCaptureAction(result, revAction)
		rp.captureObs.ObserveResponseVerdict(resp.Request.Context(), &capture.ResponseVerdictRecord{
			Subsurface:        "response_reverse",
			Transport:         "reverse",
			SessionID:         captureSessionKey(captureAgent, reverseClientIP(resp.Request)),
			SessionIDOriginal: captureSessionKeyOriginal(captureAgent, reverseClientIP(resp.Request)),
			ConfigHash:        cfg.CanonicalPolicyHash(),
			Agent:             captureAgent,
			Profile:           edition.ProfileDefault,
			ActionClass:       captureHTTPActionClass(resp.Request.Method),
			Request:           capture.CaptureRequest{Method: resp.Request.Method, URL: resp.Request.URL.String()},
			TransformKind:     capture.TransformRaw,
			RawFindings:       responseCaptureFindings(result, revAction),
			EffectiveFindings: responseCaptureFindings(result, revAction),
			EffectiveAction:   revAction,
			Outcome:           captureOutcome(revAction, result.Clean && len(result.WarnedMatches) == 0),
		})
	}

	if result.Clean {
		setBufferedReverseResponseBody(resp, body, cfg)
		rp.metrics.RecordReverseProxyRequest(resp.Request.Method,
			strconv.Itoa(resp.StatusCode))
		recordReverseOutcome(resp.StatusCode, int64(len(body)), shieldOutcomeReason)
		return nil
	}
	if result.Failed() {
		reason := "response scan failed: " + result.ScanError
		logResponseScanError(rp.logger, actx, reason)
		emitReverseReceipt(receipt.EmitOpts{
			ActionID: actionID, Verdict: config.ActionBlock, Layer: "response_scan_error", Pattern: reason,
			Transport: "reverse", Method: resp.Request.Method, Target: targetURL, RequestID: requestID, Agent: agent,
		})
		rp.metrics.RecordReverseProxyRequest(resp.Request.Method, "403")
		rp.metrics.RecordReverseProxyScanBlocked(scanDirectionResponse, "scan_error")
		replaceWithBlockReason(resp, reason, blockInfoFor(blockreason.ParseError, "response_scan_error"))
		recordReverseOutcome(http.StatusForbidden, int64(len(body)), "response_scan_error")
		return nil
	}

	action := sc.ResponseAction()
	// Exempt domains: pin to warn for visibility without blocking.
	if revRespExempt {
		action = config.ActionWarn
	}

	if action == config.ActionStrip && (result.TransformedContent == "" || resp.StatusCode == http.StatusPartialContent) {
		action = config.ActionBlock
	}

	var patternNames []string
	for _, m := range result.Matches {
		patternNames = append(patternNames, m.PatternName)
	}
	rp.logger.LogResponseScan(actx, action, len(patternNames), patternNames, nil)

	// block and ask: unconditional block regardless of enforce mode.
	// ask has no approver on the reverse proxy (no terminal), so it
	// fails closed to block. This matches forward/fetch behavior where
	// block and ask are in the same switch case (forward.go:835-840).
	if action == config.ActionBlock || action == config.ActionAsk {
		reason := fmt.Sprintf("response injection: %s", strings.Join(patternNames, ", "))
		emitReverseReceipt(receipt.EmitOpts{
			ActionID:  actionID,
			Verdict:   config.ActionBlock,
			Layer:     LayerReverseResponseBlocked,
			Pattern:   reason,
			Transport: "reverse",
			Method:    resp.Request.Method,
			Target:    targetURL,
			RequestID: requestID,
			Agent:     agent,
		})
		rp.metrics.RecordReverseProxyRequest(resp.Request.Method, "403")
		rp.metrics.RecordReverseProxyScanBlocked(scanDirectionResponse, "injection")
		replaceWithBlockResponse(resp, patternNames, blockInfoFor(blockreason.PromptInjection, responseScanLayer))
		recordReverseOutcome(http.StatusForbidden, int64(len(body)), "response_scan")
		return nil
	}

	decisionReceipt := withReceiptShard(receipt.EmitOpts{
		ActionID: receipt.NewActionID(), ParentActionID: requestActionID, Verdict: action,
		Layer: responseScanLayer, Pattern: strings.Join(patternNames, ", "),
		Transport: TransportReverse, Method: resp.Request.Method, Target: targetURL,
		RequestID: requestID, Agent: agent,
	}, receiptShardFromContext(resp.Request.Context()))
	if !cfg.FlightRecorder.RequireReceipts {
		collectReceiptResponseEvidence(decisionReceipt, []context.Context{resp.Request.Context()})
	} else {
		err := rp.confirmResponseDecision(cfg, decisionReceipt, resp.Request.Context())
		if err != nil {
			rp.logResponseReceiptBlock(actx, err)
			replaceWithBlockReason(resp, receiptEmissionBlockReason, blockInfoFor(blockreason.ResponseReceiptFailed, receiptEmissionFailedLayer))
			recordReverseOutcome(http.StatusForbidden, 0, receiptEmissionFailedLayer)
			return nil
		}
	}
	if action == config.ActionStrip {
		if result.TransformedContent != "" && resp.StatusCode != http.StatusPartialContent {
			// Replace body with redacted content. Remove body-derived
			// validators that no longer match the stripped content
			// (matches forward.go:860-863).
			stripped := []byte(result.TransformedContent)
			setBufferedReverseResponseBody(resp, stripped, cfg)
			if !responseHasTrailers(resp) {
				resp.Header.Set("Content-Length", strconv.Itoa(len(stripped)))
			}
			resp.Header.Del("Etag")
			resp.Header.Del("Content-Md5")
			resp.Header.Del("Digest")
			rp.metrics.RecordReverseProxyRequest(resp.Request.Method,
				strconv.Itoa(resp.StatusCode))
			recordReverseOutcome(resp.StatusCode, int64(len(stripped)), "strip")
			return nil
		}
		// Strip failed: detection came from a transformed pass (vowel-fold,
		// leetspeak, etc.) where the scanner can't produce a redacted version.
		// Unconditional block regardless of enforce - forwarding injected
		// content is a security bypass. Matches forward.go:865-869.
		reason := fmt.Sprintf("response injection: %s (strip failed)", strings.Join(patternNames, ", "))
		if resp.StatusCode == http.StatusPartialContent && result.TransformedContent != "" {
			reason = fmt.Sprintf("response injection: %s (partial response cannot be rewritten)", strings.Join(patternNames, ", "))
		}
		emitReverseReceipt(receipt.EmitOpts{
			ActionID:  actionID,
			Verdict:   config.ActionBlock,
			Layer:     LayerReverseResponseBlocked,
			Pattern:   reason,
			Transport: "reverse",
			Method:    resp.Request.Method,
			Target:    targetURL,
			RequestID: requestID,
			Agent:     agent,
		})
		rp.metrics.RecordReverseProxyRequest(resp.Request.Method, "403")
		rp.metrics.RecordReverseProxyScanBlocked(scanDirectionResponse, "injection")
		replaceWithBlockResponse(resp, patternNames, blockInfoFor(blockreason.PromptInjection, responseScanLayer))
		recordReverseOutcome(http.StatusForbidden, int64(len(body)), "response_scan")
		return nil
	}

	// Warn mode: pass through unchanged.
	setBufferedReverseResponseBody(resp, body, cfg)
	rp.metrics.RecordReverseProxyRequest(resp.Request.Method,
		strconv.Itoa(resp.StatusCode))
	recordReverseOutcome(resp.StatusCode, int64(len(body)), shieldOutcomeReason)
	return nil
}

// setBufferedReverseResponseBody installs a complete representation and its exact
// framing so required outcome storage cannot delay an HTTP/1 client's EOF.
// Upstream trailers retain their framing because HTTP/1 trailers need chunking.
func setBufferedReverseResponseBody(resp *http.Response, body []byte, cfg *config.Config) {
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	if cfg.FlightRecorder.RequireReceipts && resp.Request.Method != http.MethodHead &&
		resp.StatusCode >= http.StatusOK && resp.StatusCode != http.StatusNoContent &&
		resp.StatusCode != http.StatusNotModified &&
		!responseHasTrailers(resp) {
		resp.Header.Del("Transfer-Encoding")
		resp.TransferEncoding = nil
		resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	}
}

// errorHandler writes a JSON error when the upstream is unreachable.
// The concrete error is logged server-side but not exposed to the client
// to avoid leaking internal topology (dial addresses, TLS state, DNS).
func (rp *ReverseProxyHandler) errorHandler(w http.ResponseWriter, r *http.Request, err error) {
	r = withRecordedRequestMethod(r)
	if guard, ok := w.(*reverseInformationalGuardWriter); ok {
		if delivery, ok := guard.ResponseWriter.(*v3DeliveryWriter); ok {
			if delivery.denied != nil || delivery.hijacked {
				return
			}
			guard.ResponseWriter = delivery.ResponseWriter
		}
	}
	clientIP, _ := r.Context().Value(ctxKeyClientIP).(string)
	requestID, _ := r.Context().Value(ctxKeyRequestID).(string)
	outcomeTracker := reverseOutcomeFromContext(r.Context())
	recordErrorOutcome := func(status int, bytesTransferred int64, reason string) {
		outcomeTracker.Record(status, bytesTransferred, reason)
	}
	actx := newHTTPAuditContext(r.Context(), rp.logger, httpAuditEvent{Method: r.Method, TargetURL: r.URL.String(), ClientIP: clientIP, RequestID: requestID, Agent: ""})
	if blockedErr, ok := blockedRequestErrorFrom(err); ok {
		rp.metrics.RecordReverseProxyRequest(r.Method, "403")
		rp.metrics.RecordReverseProxyScanBlocked(scanDirectionRequest, blockedErr.layer)
		rp.logger.LogBlocked(actx, blockedErr.layer, blockedErr.detail)
		reason := blockreason.EnvelopeVerifyFailed
		if rp.owner != nil && rp.owner.receiptEffects.enabled && blockedErr.layer == blockLayerReceiptEmission {
			reason = blockreason.ReceiptEmissionFailed
		}
		if blockedErr.code != "" {
			reason = blockedErr.code
			if blockedErr.taint != nil {
				setTaintUnavailableHintFor(w, blockedErr.reason, blockedErr.taint.ActionClass, session.TaintRemedyUnsupportedSurface)
			}
			if blockedErr.receiptID != "" {
				blockreason.SetRecordedReceipt(w.Header(), blockedErr.receiptID)
			}
		}
		written := writeReverseProxyBlock(w, http.StatusForbidden,
			blockInfoFor(reason, blockedErr.layer).WithRequestID(requestID),
			blockedErr.reason)
		recordErrorOutcome(http.StatusForbidden, written, blockedErr.layer)
		return
	}
	var ssrfErr *ssrfDialBlockError
	if errors.As(err, &ssrfErr) {
		rp.metrics.RecordReverseProxyRequest(r.Method, "403")
		rp.metrics.RecordReverseProxyScanBlocked(scanDirectionRequest, scanner.ScannerSSRF)
		rp.logger.LogBlocked(actx, scanner.ScannerSSRF, ssrfErr.logDetail())
		actionID, _ := r.Context().Value(ctxKeyReverseActionID).(string)
		if actionID == "" || rp.owner.v3ReceiptsEnabled() {
			actionID = receipt.NewActionID()
		}
		agent, _ := r.Context().Value(ctxKeyAgent).(string)
		opts := receipt.EmitOpts{
			ActionID:  actionID,
			Verdict:   config.ActionBlock,
			Layer:     scanner.ScannerSSRF,
			Pattern:   string(ssrfErr.reason),
			Transport: TransportReverse,
			Method:    r.Method,
			Target:    r.URL.String(),
			RequestID: requestID,
			Agent:     agent,
		}
		if cfg, _ := r.Context().Value(ctxKeyReverseEnvelopeCfg).(*config.Config); cfg != nil {
			opts = withReceiptConfig(opts, cfg)
		}
		if rp.emitRecordedReceipt(withReceiptShard(opts, receiptShardFromContext(r.Context()))) {
			blockreason.SetRecordedReceipt(w.Header(), opts.ActionID)
		}
		written := writeReverseProxyBlock(w, http.StatusForbidden, ssrfErr.blockInfo().WithRequestID(requestID), string(ssrfErr.reason))
		recordErrorOutcome(http.StatusForbidden, written, string(ssrfErr.reason))
		return
	}

	logRequestFailure(r.Context(), rp.logger, actx, err)
	if requestClientCanceled(r.Context()) {
		if opts, ok := r.Context().Value(ctxKeyReverseCancelReceipt).(receipt.EmitOpts); ok {
			_ = rp.emitReceipt(opts)
		}
		rp.metrics.RecordReverseProxyRequest(r.Method, "503")
		writeClientCanceled(w)
		if outcomeTracker != nil {
			outcomeTracker.mu.Lock()
			alreadyRecorded := outcomeTracker.reason == httpstream.Cancelled
			outcomeTracker.mu.Unlock()
			if !alreadyRecorded {
				recordErrorOutcome(http.StatusServiceUnavailable, -1, httpstream.Cancelled)
			}
		}
		return
	}
	rp.metrics.RecordReverseProxyRequest(r.Method, "502")
	w.Header().Set("Content-Type", "application/json")
	resp := ReverseProxyBlockResponse{
		Error:   egressDialErrorMessage(err, "upstream unavailable"),
		Blocked: false,
	}
	body, _ := json.Marshal(resp)
	body = append(body, '\n')
	written, _ := writeSyntheticResponse(w, http.StatusBadGateway, body)
	reason := "upstream_error"
	if isNativeCapacityStop(err) {
		reason = nativeCapacityStopReason
	}
	recordErrorOutcome(http.StatusBadGateway, int64(written), reason)
}

// writeReverseProxyBlock writes a JSON block response for request-side blocks
// (DLP, kill switch, fail-closed). Response-side blocks use replaceWithBlockResponse.
//
// Sets the X-Pipelock-Block-Reason header set from info BEFORE WriteHeader so
// agents can react intelligently. Every caller MUST supply a non-zero info.
func writeReverseProxyBlock(w http.ResponseWriter, status int, info blockreason.Info, reason string) int64 {
	resp := ReverseProxyBlockResponse{
		Error:       "blocked by pipelock",
		Blocked:     true,
		BlockReason: reason,
		Direction:   scanDirectionRequest,
	}
	if hint := w.Header().Get("X-Pipelock-Hint"); hint != "" {
		resp.BlockReason += "; " + hint
	}
	body := append(reverseBlockBody(w.Header(), refusalStyleOf(w), info, resp), '\n')
	written, _ := writeSyntheticResponse(w, status, body)
	return int64(written)
}

// refusalStyleKey carries a reverse request's refusalStyle to modifyResponse.
type refusalStyleKey struct{}

// reverseBlockBody sets the block headers on h and returns the matching body:
// the block card for a page load, otherwise JSON. Every reverse block goes
// through here, so header and body always carry the same request ID.
func reverseBlockBody(h http.Header, style refusalStyle, info blockreason.Info, resp ReverseProxyBlockResponse) []byte {
	info.SetHeaders(h)
	if style.htmlCard {
		setBlockCardHeaders(h)
		return renderBlockCard(info, style)
	}
	h.Set("Content-Type", "application/json")
	if receiptcontent.ValidRequestID(info.RequestID) {
		resp.RequestID = info.RequestID
	}
	body, _ := json.Marshal(resp)
	return body
}

func writeReverseProxyResponseReceiptRefusal(w http.ResponseWriter, requestID string) {
	info := blockInfoFor(blockreason.ResponseReceiptFailed, receiptEmissionFailedLayer).WithRequestID(requestID)
	body := reverseBlockBody(w.Header(), refusalStyleOf(w), info, ReverseProxyBlockResponse{
		Error: "response blocked by pipelock", Blocked: true,
		BlockReason: receiptEmissionBlockReason, Direction: scanDirectionResponse,
	})
	_, _ = writeSyntheticResponse(w, http.StatusForbidden, body)
}

// replaceWithBlockResponse replaces the upstream response with a 403 JSON
// block body. Used for block, ask (fail-closed), and strip-failed paths.
// Scrubs ALL upstream headers to prevent leaking Set-Cookie, Content-Encoding,
// Etag, and other upstream headers through a synthetic block response. The
// forward proxy avoids this by never copying headers on block; since
// httputil.ReverseProxy copies them after ModifyResponse, we clear them first.
// replaceWithMediaBlockResponse replaces the upstream response with a 403
// JSON body tagged as a media-policy block. Separate from
// replaceWithBlockResponse because that builder hardcodes the
// "injection: ..." block reason prefix - media-policy blocks are not
// injection findings, and reporting them that way would mislead the
// client about what the proxy rejected.
func replaceWithMediaBlockResponse(resp *http.Response, reason string, info blockreason.Info) {
	if state := reverseResponseReceiptStateFrom(resp); state != nil {
		state.responseBlocked = true
	}
	blockResp := ReverseProxyBlockResponse{
		Error:       "response blocked by pipelock",
		Blocked:     true,
		BlockReason: reason,
		Direction:   scanDirectionResponse,
	}
	replaceWithReverseBlock(resp, blockResp, info)
}

// replaceWithReverseBlock turns resp into a synthetic block. Nothing from
// upstream survives: no header, and no trailer is announced or relayed.
func replaceWithReverseBlock(resp *http.Response, blockResp ReverseProxyBlockResponse, info blockreason.Info) {
	var style refusalStyle
	if resp.Request != nil {
		requestID, _ := resp.Request.Context().Value(ctxKeyRequestID).(string)
		info = info.WithRequestID(requestID)
		style, _ = resp.Request.Context().Value(refusalStyleKey{}).(refusalStyle)
	}
	resp.Trailer = nil
	for k := range resp.Header {
		delete(resp.Header, k)
	}
	// The block-reason header set is part of the block contract on every
	// transport. It is applied after the upstream headers are cleared so an
	// upstream cannot pre-empt or forge it, and so no response block on this
	// path can ship without it: the info argument is required by signature.
	blockBody := reverseBlockBody(resp.Header, style, info, blockResp)
	resp.Header.Set("Content-Length", strconv.Itoa(len(blockBody)))
	resp.Body = io.NopCloser(bytes.NewReader(blockBody))
	resp.ContentLength = int64(len(blockBody))
	resp.StatusCode = http.StatusForbidden
	resp.Status = http.StatusText(http.StatusForbidden)
}

// reverseSizeExemptFailureInfo maps a bounded size-exempt read failure to its
// block-reason info, matching the forward proxy and TLS interception: a read
// error is a parse failure, every other kind is a size refusal.
func reverseSizeExemptFailureInfo(kind sizeExemptResponseReadErrorKind) blockreason.Info {
	if kind == sizeExemptReadFailureReadError {
		return blockInfoFor(blockreason.ParseError, responseScanLayer)
	}
	return blockInfoFor(blockreason.ResponseSize, responseScanLayer)
}

func replaceWithBlockResponse(resp *http.Response, patternNames []string, info blockreason.Info) {
	replaceWithBlockReason(resp, fmt.Sprintf("injection: %s", strings.Join(patternNames, ", ")), info)
}

// replaceWithBlockReason writes the synthetic blocked response with an explicit
// reason. Not every reverse-proxy block is an injection match: an oversize
// Browser Shield block names the cap and its remedies instead, and stuffing that
// text after an "injection:" prefix would misreport why the response was refused.
func replaceWithBlockReason(resp *http.Response, reason string, info blockreason.Info) {
	if state := reverseResponseReceiptStateFrom(resp); state != nil {
		state.responseBlocked = true
	}
	// Close the upstream body before dropping the reference to it. Several
	// block paths refuse a response whose body was only partly read - a scan
	// failure, a bounded size-exempt read, a compressed body - and overwriting
	// resp.Body there leaves the upstream connection open until it times out,
	// because the transport only reclaims a connection whose body reached EOF
	// or was closed. Doing it here covers every block path at once instead of
	// relying on each one to remember. Paths that already closed pass a body
	// that is closed or a NopCloser, and a second Close on either is harmless.
	if resp.Body != nil {
		_ = resp.Body.Close()
	}
	blockResp := ReverseProxyBlockResponse{
		Error:       "response blocked by pipelock",
		Blocked:     true,
		BlockReason: reason,
		Direction:   scanDirectionResponse,
	}
	replaceWithReverseBlock(resp, blockResp, info)
}

// isBinaryMIME returns true for content types that are clearly binary
// (images, audio, video) and should not be scanned for text patterns.
func isBinaryMIME(ct string) bool {
	if ct == "" {
		return false
	}
	mediaType, _, _ := mime.ParseMediaType(ct)
	return strings.HasPrefix(mediaType, "image/") ||
		strings.HasPrefix(mediaType, "audio/") ||
		strings.HasPrefix(mediaType, "video/")
}

func reverseRequestScanMaxBytes(cfg *config.Config) int {
	maxBytes := cfg.RequestBodyScanning.MaxBodyBytes
	if maxBytes <= 0 {
		return reverseProxyMaxBodyBytes
	}
	return maxBytes
}

// partialShieldSummary records partial Browser Shield coverage even when the
// scanned head needed no rewrite. A zero-rewrite summary is still evidence
// that the tail was deliberately left unscanned.
func partialShieldSummary(summary *receipt.ShieldSummary, scanned []byte, contentType string, bodyBytes, scannedBytes int) *receipt.ShieldSummary {
	if summary == nil {
		summary = &receipt.ShieldSummary{
			Pipeline: shieldPipelineLabel(detectShieldPipeline(contentType, scanned)),
		}
	}
	summary.BodyBytes = bodyBytes
	summary.ScannedBytes = scannedBytes
	summary.Partial = true
	summary.AdaptiveSignalsRecorded = 0
	summary.AdaptiveSignalMaxPerBody = browserShieldAdaptiveSignalCap
	return summary
}

// reverseObservedBodyBytes returns an exact response size when the entire body
// was buffered or Content-Length proves it. Unknown-length limited reads retain
// the observed lower bound and mark it inexact.
func reverseObservedBodyBytes(contentLength int64, observed int, complete bool) (int, bool) {
	if complete {
		return observed, true
	}
	if contentLength >= int64(observed) && contentLength <= int64(^uint(0)>>1) {
		return int(contentLength), true
	}
	return observed, false
}

// reverseCodedScanBuffers is how many body-sized buffers a scan of a
// compressed request holds at once: the bytes as sent, the decoded body that
// is scanned, and the decoded copy kept to detect a rewrite.
const reverseCodedScanBuffers = 3

// reverseRequestScanReserve is the in-flight budget one request scan
// reserves. An identity body is buffered once. A body with a content coding
// this proxy decodes can expand to maxBytes again for each decoded buffer, so
// it reserves for all of them.
func reverseRequestScanReserve(header http.Header, maxBytes int) int64 {
	if coding, err := responseencoding.ParseRequestCoding(header.Values("Content-Encoding")); err == nil && coding != "" {
		return int64(maxBytes) * reverseCodedScanBuffers
	}
	return int64(maxBytes)
}

func reverseRequestScanInflightLimit(cfg *config.Config) int {
	if cfg.ReverseProxy.MaxInflightScanBytes <= 0 {
		return config.DefaultReverseProxyMaxInflightScanBytes
	}
	return cfg.ReverseProxy.MaxInflightScanBytes
}

// reverseClientIP extracts a client IP for capture session keying. Falls
// back to RemoteAddr when SplitHostPort fails (e.g., raw IP without port
// from a unix socket or test fixture).
func reverseClientIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

func reverseCaptureAgent(r *http.Request) string {
	agent, _ := r.Context().Value(ctxKeyAgent).(string)
	if agent == "" {
		return agentAnonymous
	}
	return agent
}

func strongestRequestAction(current, next string) string {
	if requestActionRank(next) > requestActionRank(current) {
		return next
	}
	return current
}

func requestActionRank(action string) int {
	switch action {
	case config.ActionBlock:
		return 3
	case config.ActionAsk:
		return 2
	case config.ActionWarn:
		return 1
	default:
		return 0
	}
}
