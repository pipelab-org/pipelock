// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/ael"
	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/authlimit"
	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/decide"
	"github.com/luckyPipewrench/pipelock/internal/deferred"
	"github.com/luckyPipewrench/pipelock/internal/httpstream"
	"github.com/luckyPipewrench/pipelock/internal/killswitch"
	"github.com/luckyPipewrench/pipelock/internal/mcp/door"
	"github.com/luckyPipewrench/pipelock/internal/mcp/jsonrpc"
	"github.com/luckyPipewrench/pipelock/internal/mcp/tools"
	"github.com/luckyPipewrench/pipelock/internal/mcp/transport"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/responseencoding"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	session "github.com/luckyPipewrench/pipelock/internal/session"
)

const listenerProxyAuthorization = "Proxy-Authorization"

const listenerUnboundStateDegradationReason = "MCP HTTP listener request has no valid Pipelock-issued session state; stateful controls are unavailable"

const (
	listenerAuthorization   = "Authorization"
	listenerLastEventID     = "Last-Event-ID"
	listenerProtocolVersion = "Mcp-Protocol-Version"
	// Required on Streamable HTTP POST from protocol revision 2026-07-28
	// (SEP-2243). An upstream that enforces them answers a stripped request
	// with HeaderMismatch (-32020), which drives a fallback-capable client
	// back onto the deprecated session transport.
	listenerMCPMethod = "Mcp-Method"
	listenerMCPName   = "Mcp-Name"
	currentMCPVersion = "2026-07-28"
	// HeaderMismatch, allocated by protocol revision 2026-07-28 for a routing
	// header that disagrees with the request body's method.
	mcpHeaderMismatchCode = -32020
	// upstreamResponseHeaderTimeout bounds how long an upstream may take to send
	// response headers. It intentionally does not bound the body: see
	// newReverseUpstreamTransport.
	upstreamResponseHeaderTimeout = 30 * time.Second
	// upstreamIdleReadTimeout bounds the GAP between upstream body reads. A
	// healthy stream resets it on every event; a stalled upstream trips it. It
	// deliberately does not bound total body lifetime: see
	// newReverseUpstreamTransport.
	upstreamIdleReadTimeout = 120 * time.Second
	// listenerDownstreamWriteTimeout bounds each downstream response write, not
	// the lifetime of an SSE stream. The deadline is refreshed per event so a
	// client that stops reading cannot hold token revocation indefinitely.
	listenerDownstreamWriteTimeout = 30 * time.Second
	// Mcp-Method and Mcp-Name are required from revision 2026-07-28; the
	// preflight is refused outright when a requested header is absent here, so
	// omitting them blocks browser MCP clients rather than degrading them.
	// Mcp-Session-Id and Last-Event-ID belong to revisions the 2026-07-28
	// deprecation window still covers, so they stay: dropping them would break
	// older browser clients, and a mixed-revision fleet is the normal state.
	listenerCORSAllowedHeaders = "Authorization, Content-Type, Mcp-Session-Id, Mcp-Protocol-Version, Mcp-Method, Mcp-Name, Pipelock-Session-Token, A2A-Extensions, A2A-Version, Last-Event-ID"
	maxAuditSessionKeyLen      = 128
)

type mcpListenerBlockDecision struct {
	reason            blockreason.Reason
	headerSeverity    blockreason.Severity
	retry             blockreason.Retry
	layer             string
	pattern           string
	target            string
	receiptSeverity   string
	mutateReceipt     func(receipt.EmitOpts) receipt.EmitOpts
	skipLegacyReceipt bool
	// intent, when it has an action ID, is the allowed intent already written
	// for this call. The refusal is then recorded as that intent's blocked
	// outcome under the same action ID, so the chain ties the block to the call
	// instead of holding an allow intent next to an unrelated block.
	intent TrackedRequestOutcome
	// outcomeReason is the reason recorded in that blocked outcome; empty uses
	// pattern. Free-text detail belongs in the receipt's other fields.
	outcomeReason string
}

// newReverseUpstreamTransport builds the HTTP transport the MCP HTTP listener
// uses to reach its configured upstream. It clones http.DefaultTransport for
// sane pool/timeout defaults, then sets two invariants:
//
//   - DisableCompression: true so the upstream's Content-Encoding survives
//     transparent-decompression stripping. The listener forwards bodies to the
//     scanner, and a gzip'd upstream response would otherwise reach the
//     scanner's compressed-content guard with the encoding header already
//     removed (same root cause as the forward and reverse transport fixes).
//   - Proxy: nil so an ambient HTTP_PROXY/HTTPS_PROXY cannot silently redirect
//     egress to the configured upstream and route around the redirect-disabled
//     SSRF posture at the call site. Matches the parity of the forward,
//     reverse, and TLS-intercept transports, which all dial the configured
//     upstream directly with a nil Proxy.

// errCompressedUpstreamStream marks a compressed SSE upstream response. A
// stream is consumed incrementally, so there is no buffered body to decode
// before the scanners see it, and it stays fail-closed.
var errCompressedUpstreamStream = errors.New("compressed streaming response cannot be scanned")

func newReverseUpstreamTransport(dialContext func(ctx context.Context, network, addr string) (net.Conn, error)) *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DisableCompression = true
	t.Proxy = nil
	// Bound the wait for response HEADERS rather than the whole exchange. From
	// protocol revision 2026-07-28 a subscriptions/listen response is a single
	// long-lived POST body, so a total timeout would sever a healthy stream on a
	// fixed schedule. Once headers arrive the body streams unbounded, which is
	// what a notification stream requires.
	t.ResponseHeaderTimeout = upstreamResponseHeaderTimeout
	if dialContext != nil {
		t.DialContext = dialContext
	}
	return t
}

// newReverseUpstreamClient builds the shared client used for upstream MCP
// requests. Redirect-following is disabled to prevent SSRF via a crafted
// Location header from the upstream.
//
// Envelope-refresh implication: because redirects never follow, the mediation
// envelope signing refresh path that lives at internal/proxy/proxy.go:348
// (CheckRedirect) is moot for the MCP HTTP transport - there is no second hop
// to rebuild an envelope over. If a future change enables redirect following
// here (for example, to support upstream servers that relocate endpoints) the
// refresh helper must be wired into the new CheckRedirect closure so signed
// envelopes do not flow with stale @target-uri / ph / hop values. The same
// applies to internal/mcp/transport/httpclient.go:45.
//
// No total Client.Timeout: see newReverseUpstreamTransport.
func newReverseUpstreamClient(dialContext func(ctx context.Context, network, addr string) (net.Conn, error)) *http.Client {
	return &http.Client{
		Transport: newReverseUpstreamTransport(dialContext),
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// RunHTTPListenerProxy starts an HTTP server that reverse-proxies MCP requests
// to an upstream server with bidirectional scanning. Each inbound POST is
// independently scanned and forwarded. Mcp-Session-Id and Authorization headers
// pass through transparently; the upstream owns session lifecycle.
//
// The caller is responsible for creating the net.Listener (via net.Listen or
// net.ListenConfig). This separates the bind step from serving, so callers
// detect port conflicts synchronously instead of losing them inside a goroutine.
//
// Stateful listener controls use a Pipelock-issued opaque session token. An
// allowed initialize response issues the token; later stateful requests must
// present it. Mcp-Session-Id remains upstream protocol routing data and never
// selects listener state.
//
// DoW enforcement is stricter: when DoWEnforceSubjectTrust is true, a tool or
// A2A call is refused unless its subject is identified at or above
// DoWMinSubjectTrust. Grades run network < agent < principal; see
// dowSubjectTrustFor. An agent identity Pipelock did not bind or configure
// stays at network grade, so a request-supplied name cannot buy a stronger
// grade or a fresh budget bucket.
//
// Endpoints:
//   - POST / : scan and forward JSON-RPC requests to upstream
//   - GET /health : returns 200 OK for liveness probes
func RunHTTPListenerProxy(
	ctx context.Context,
	ln net.Listener,
	upstreamURL string,
	logW io.Writer,
	opts MCPProxyOpts,
) error {
	// Capture before listener validation and upstream preflight to narrow the
	// startup race. A launcher can still exit before this first syscall; closing
	// that earlier window needs a harness-owned lifetime primitive.
	startupParentWatch := parentWatchOpts{startPPID: os.Getppid()}
	safeLogW := &syncWriter{w: logW, receiptMetrics: opts.Metrics}
	defer safeLogW.flushReceiptFailures()
	ctx, stopSession, _ := newSessionBoundContext(ctx, startupParentWatch, nil, safeLogW, opts.sessionExitForTest)
	defer stopSession()
	if opts.ListenerDoor != nil {
		if opts.ListenerBearerToken != "" || opts.ListenerBearerTokenFn != nil || opts.ListenerAllowUnauthenticated || opts.ListenerPrincipalResolver != nil {
			return fmt.Errorf("MCP door cannot be combined with static, anonymous or alternate principal authentication")
		}
	}
	opts.UpstreamHeaders = canonicalizeListenerUpstreamHeaders(opts.UpstreamHeaders)
	if err := validateListenerBearerToken(opts.ListenerBearerToken); err != nil {
		return err
	}
	if err := validateListenerUpstreamHeaders(opts.UpstreamHeaders); err != nil {
		return err
	}
	allowedOrigins, err := normalizeListenerOrigins(opts.ListenerAllowedOrigins)
	if err != nil {
		return err
	}
	opts.ListenerAllowedOrigins = allowedOrigins
	if !listenerIsLoopback(ln) && opts.ListenerBearerToken == "" && !opts.ListenerAllowUnauthenticated && opts.ListenerDoor == nil {
		return fmt.Errorf("non-loopback MCP listener requires bearer authentication or explicit unauthenticated acknowledgement")
	}
	if opts.ContractServer == "" {
		opts.ContractServer = mcpContractServerFromUpstream(upstreamURL)
	}
	if opts.AuthorityDestination == "" {
		opts.AuthorityDestination = upstreamURL
	}
	if opts.A2ACardURL == "" {
		opts.A2ACardURL = upstreamURL
	}
	startupAuditOpts := opts
	startupAuditOpts.Transport = "mcp_http_listener"
	if gate, gateErr := mcpStartupGate(ctx, upstreamURL, opts); gateErr != nil {
		dropMCPDenial(startupAuditOpts, mcpStartupDenialAudit(mcpListenerContractEvalDenialAudit()), "startup")
		return fmt.Errorf("contract upstream evaluation: %w", gateErr)
	} else if gate.Verdict == config.ActionBlock {
		dropMCPDenial(startupAuditOpts, mcpStartupDenialAudit(mcpUpstreamGateDenialAudit(gate)), "startup")
		return fmt.Errorf("contract upstream denied: %s", mcpContractBlockReason(gate))
	}

	logListenerCapacityNote(safeLogW, opts)

	listenerClients := newMCPListenerClientStates(opts.Store)
	listenerClients.resetAuthorityToolCfgFn = opts.toolCfg
	// Bounds presented-but-invalid listener bearer tokens per client address
	// for the lifetime of this listener.
	listenerAuthFailures := authlimit.NewDefault()
	if toolCfg := opts.toolCfg(); toolCfg != nil && toolCfg.ListenerDriftResetFile != "" {
		if authority, authorityErr := listenerClients.authorityForToolDriftReset(toolCfg); authorityErr != nil {
			_, _ = fmt.Fprintf(safeLogW, "pipelock: tool drift reset authority unavailable: %v\n", authorityErr)
		} else {
			_, _ = fmt.Fprintf(safeLogW, "pipelock: MCP reset authority target=%q instance=%q epoch=%d\n",
				authority.Target(), authority.InstanceID(), listenerClients.upstreamDriftEpoch())
		}
	}

	// Base opts shared across requests. Per-request fields (Rec) are
	// overridden on a copy inside each request handler. The static
	// Redact{Matcher,Limits,Profile} fields are fallbacks for direct
	// callers that bypass RedactionCfgFn; resolve the current snapshot
	// once here so we do not re-run opts.redactionConfig() three times.
	baseRedactionCfg := opts.redactionConfig()
	baseOpts := MCPProxyOpts{
		EgressEvidenceRun:           opts.EgressEvidenceRun,
		EgressEvidenceRotate:        opts.EgressEvidenceRotate,
		EgressEvidenceTransport:     opts.EgressEvidenceTransport,
		EgressEvidenceDestRef:       opts.EgressEvidenceDestRef,
		EgressEvidenceDestRedaction: opts.EgressEvidenceDestRedaction,

		receiptEffects:            opts.receiptEffects,
		TaskOperatorAPI:           opts.TaskOperatorAPI,
		TaskOperatorAPIFn:         opts.TaskOperatorAPIFn,
		Scanner:                   opts.scanner(),
		ScannerFn:                 opts.ScannerFn,
		AuditMode:                 opts.AuditMode,
		AuditModeFn:               opts.AuditModeFn,
		ReloadMu:                  opts.ReloadMu,
		InputCfg:                  opts.inputCfg(),
		InputCfgFn:                opts.InputCfgFn,
		ToolCfg:                   nil,
		ToolCfgFn:                 nil,
		PolicyCfg:                 opts.policyCfg(),
		PolicyCfgFn:               opts.PolicyCfgFn,
		ListenerDoor:              opts.ListenerDoor,
		KillSwitch:                opts.KillSwitch,
		ChainMatcher:              opts.chainMatcher(),
		ChainMatcherFn:            opts.ChainMatcherFn,
		Store:                     opts.Store,
		AirlockCfg:                opts.airlockCfg(),
		AirlockCfgFn:              opts.AirlockCfgFn,
		Baseline:                  opts.Baseline,
		BaselineFn:                opts.BaselineFn,
		AuditLogger:               opts.AuditLogger,
		AuthorityVerifier:         opts.AuthorityVerifier,
		AuthorityActor:            opts.AuthorityActor,
		AuthorityDestination:      opts.AuthorityDestination,
		CEE:                       opts.cee(),
		CEEFn:                     opts.CEEFn,
		Metrics:                   opts.Metrics,
		RedirectRT:                opts.redirectRT(),
		RedirectRTFn:              opts.RedirectRTFn,
		Transport:                 "mcp_http_listener",
		ReceiptEmitter:            opts.receiptEmitter(),
		ReceiptEmitterFn:          opts.ReceiptEmitterFn,
		RequireReceipts:           opts.requireReceipts(),
		RequireReceiptsFn:         opts.RequireReceiptsFn,
		V2ReceiptEmitter:          opts.v2ReceiptEmitter(),
		V2ReceiptEmitterFn:        opts.V2ReceiptEmitterFn,
		ReceiptGroup:              opts.ReceiptGroup,
		PolicyHash:                opts.receiptPolicyHash(),
		PolicyHashFn:              opts.PolicyHashFn,
		ContractLoader:            opts.ContractLoader,
		ContractLoaderPtr:         opts.ContractLoaderPtr,
		ContractLoaderFn:          opts.ContractLoaderFn,
		ContractAgent:             opts.ContractAgent,
		ContractServer:            opts.ContractServer,
		CaptureObs:                opts.captureObserver(),
		ConfigHash:                opts.captureConfigHash(),
		ConfigHashFn:              opts.ConfigHashFn,
		AddressProtectionAgent:    opts.addressProtectionAgent(),
		AddressProtectionAgentFn:  opts.AddressProtectionAgentFn,
		Profile:                   opts.captureProfile(),
		ProfileFn:                 opts.ProfileFn,
		ProvenanceCfg:             opts.provenanceCfg(),
		ProvenanceCfgFn:           opts.ProvenanceCfgFn,
		RedactMatcher:             baseRedactionCfg.Matcher,
		RedactLimits:              baseRedactionCfg.Limits,
		RedactProfile:             baseRedactionCfg.Profile,
		RedactionCfgFn:            opts.RedactionCfgFn,
		DoWCheck:                  opts.DoWCheck,
		DoWEnabledFn:              opts.DoWEnabledFn,
		DoWSubjectAgent:           opts.DoWSubjectAgent,
		DoWSubjectAgentAuth:       opts.DoWSubjectAgentAuth,
		DoWAuthenticatedPrincipal: opts.DoWAuthenticatedPrincipal,
		DoWEnforceSubjectTrust:    opts.DoWEnforceSubjectTrust,
		DoWSessionKnown:           opts.DoWSessionKnown,
		DoWRegisterSession:        opts.DoWRegisterSession,
		DoWForgetSession:          opts.DoWForgetSession,
		A2ACfg:                    opts.a2aCfg(),
		A2ACfgFn:                  opts.A2ACfgFn,
		CardBaseline:              opts.CardBaseline,
		A2ACardURL:                opts.A2ACardURL,
		A2ACardAuthFingerprint:    opts.A2ACardAuthFingerprint,
		MediaPolicy:               opts.mediaPolicy(),
		MediaPolicyFn:             opts.MediaPolicyFn,
		ServerName:                opts.ServerName,
		PolicyServerName:          opts.PolicyServerName,
		ServerBinding:             opts.ServerBinding,
		ServerBindingMode:         opts.ServerBindingMode,
		ServerRevision:            opts.ServerRevision,
		ServerIdentityFn:          opts.ServerIdentityFn,
		ServerIdentityHeadersFn:   opts.ServerIdentityHeadersFn,
		Suppress:                  opts.Suppress,
		SuppressFn:                opts.SuppressFn,
		ResponseTrustClass:        opts.ResponseTrustClass,
		ResponseTrustClassFn:      opts.ResponseTrustClassFn,
		ResponseActionOverride:    opts.ResponseActionOverride,
		ResponseActionOverrideFn:  opts.ResponseActionOverrideFn,
		TaintCfg:                  opts.taintCfg(),
		TaintCfgFn:                opts.TaintCfgFn,
		TaintExternalSource:       true,
		TaintTrustedSource:        opts.TaintTrustedSource,
		TaintTrustedSourceFn:      opts.TaintTrustedSourceFn,
		EnvelopeEmitter:           opts.envelopeEmitter(),
		EnvelopeEmitterFn:         opts.EnvelopeEmitterFn,
		DialContext:               opts.DialContext,
	}

	upstreamClient := newReverseUpstreamClient(opts.DialContext)
	upstreamStreamTransport := newReverseUpstreamTransport(opts.DialContext)
	upstreamStreamTransport.ResponseHeaderTimeout = 30 * time.Second
	upstreamStreamClient := &http.Client{
		Timeout:       0,
		Transport:     upstreamStreamTransport,
		CheckRedirect: upstreamClient.CheckRedirect,
	}

	loopbackListener := listenerIsLoopback(ln)
	mux := http.NewServeMux()

	mux.HandleFunc("/health", func(rawWriter http.ResponseWriter, r *http.Request) {
		var denialAudit mcpDenialAudit
		w := newListenerDenialWriter(rawWriter, opts, &denialAudit)
		if loopbackListener && opts.ListenerBearerToken == "" && opts.ListenerBearerTokenFn == nil &&
			!listenerLoopbackHostAllowed(r.Host, ln.Addr()) {
			denialAudit = mcpListenerAdmissionDenialAudit()
			http.Error(w, "host not allowed", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"status":"ok"}`)
	})

	mux.HandleFunc("/", func(rawWriter http.ResponseWriter, r *http.Request) {
		var denialAudit mcpDenialAudit
		w := newListenerDenialWriter(rawWriter, opts, &denialAudit)
		if r.Method == http.MethodPost {
			defer w.explainInputRefusal(safeLogW)
		}
		// MCP responses are never storable by an intermediary. Protocol revision
		// 2026-07-28 lets a server mark list and read results cacheScope "public",
		// and a retained tools/list is the tool-poisoning surface: a poisoned or
		// since-revoked tool definition served from a cache outlives the
		// revocation. Set before any branch so error and preflight paths inherit
		// it; the SSE path overrides Content-Type but not this.
		w.Header().Set("Cache-Control", "no-store")
		if !listenerOriginAllowed(r.Header.Values("Origin"), opts.ListenerAllowedOrigins) {
			denialAudit = mcpListenerAdmissionDenialAudit()
			http.Error(w, "origin not allowed", http.StatusForbidden)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" {
			setListenerCORSHeaders(w.Header(), origin)
			if r.Method == http.MethodOptions {
				if !listenerCORSPreflightAllowed(r) {
					denialAudit = mcpListenerAdmissionDenialAudit()
					http.Error(w, "CORS preflight not allowed", http.StatusForbidden)
					return
				}
				allowMCPParamCORSHeaders(w.Header(), r.Header.Get("Access-Control-Request-Headers"))
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		// Protected-resource metadata is public, but follows the same origin
		// policy so an allowed browser client can read it.
		if opts.ListenerDoor != nil && r.URL.Path == opts.ListenerDoor.MetadataPath() && r.Method == http.MethodGet {
			opts.ListenerDoor.WriteMetadata(w)
			return
		}
		// Bearer guessing bound. Runs BEFORE the bearer compare so a spent
		// budget yields no oracle and a parallel burst cannot outrun the count.
		// Only a request that presents a credential to a token-protected
		// listener reserves a slot: tokenless listeners never count, and a
		// bare 407 challenge round trip is free. A resolver-backed principal
		// (mTLS, OAuth) is still admitted when the address's bearer budget is
		// spent, so a co-located guesser cannot lock out a verified client.
		authClientKey := authlimit.ClientKey(r)
		listenerClients.authMu.Lock()
		configuredListenerToken, cfgTokenErr := listenerBearerTokenForRequest(opts)
		listenerClients.authMu.Unlock()
		if cfgTokenErr != nil {
			_, _ = fmt.Fprintf(safeLogW, "pipelock: listener authentication unavailable\n")
			denialAudit = mcpListenerAdmissionDenialAudit()
			http.Error(w, "listener authentication unavailable", http.StatusServiceUnavailable)
			return
		}
		credentialPresented := len(r.Header.Values(listenerProxyAuthorization)) > 0 || len(r.Header.Values(listenerAuthorization)) > 0
		// reservedSlot records whether THIS request holds a budget slot, so a
		// later release returns only what this request took and never a slot
		// that a real guess from the same address is holding.
		var reservation authlimit.Reservation
		reservedSlot := false
		if configuredListenerToken != "" && credentialPresented {
			var allowed bool
			var retry time.Duration
			reservation, allowed, retry = listenerAuthFailures.Reserve(authClientKey)
			reservedSlot = allowed
			if !allowed {
				principal, principalErr := listenerPrincipalForRequest(r, opts, listenerClients)
				if principalErr != nil || principal.key == "" {
					denialAudit = mcpListenerAdmissionDenialAudit()
					authlimit.Refuse(w, retry)
					return
				}
			}
		}
		listenerToken, consumedAuthHeader, authorized, listenerPrincipal, tokenErr := listenerAuthenticationForRequest(r, opts, listenerClients)
		if tokenErr != nil {
			// The credential was never compared, so this was not a guess: give
			// the slot back, or ten resolver or token-refresh outages would lock
			// the address out of a working listener.
			if reservedSlot {
				listenerAuthFailures.Release(reservation)
			}
			denialAudit = mcpListenerAdmissionDenialAudit()
			if opts.ListenerDoor != nil {
				_, _ = fmt.Fprintf(safeLogW, "%s\n", door.FailureLogMessage(tokenErr))
				opts.ListenerDoor.WriteFailure(w, tokenErr)
			} else {
				_, _ = fmt.Fprintf(safeLogW, "pipelock: listener authentication unavailable\n")
				http.Error(w, "listener authentication unavailable", http.StatusServiceUnavailable)
			}
			return
		}
		// A loopback bind is not an authentication boundary when a browser can
		// reach it through a DNS-rebound hostname. Tokenless loopback listeners
		// accept only literal loopback authorities or localhost on the actual
		// bound port. Authenticated listeners may use deployment-specific names.
		if loopbackListener && listenerToken == "" && opts.ListenerDoor == nil && !listenerLoopbackHostAllowed(r.Host, ln.Addr()) {
			denialAudit = mcpListenerAdmissionDenialAudit()
			http.Error(w, "host not allowed", http.StatusForbidden)
			return
		}
		if listenerToken != "" && !authorized && listenerPrincipal.key == "" {
			w.Header().Set("Proxy-Authenticate", `Bearer realm="pipelock-mcp"`)
			denialAudit = mcpListenerAdmissionDenialAudit()
			http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
			return
		}
		if listenerToken != "" && authorized {
			listenerAuthFailures.Reset(authClientKey)
		} else if reservedSlot && listenerPrincipal.key != "" {
			// A resolver verified this request (mTLS, OAuth) and the bearer value
			// it carried was for something else, so the evaluation it reserved
			// was not a guess. Return exactly that slot; earlier real failures
			// from the address still count.
			listenerAuthFailures.Release(reservation)
		}
		// The listener credential is an access-control secret, not agent data
		// destined for the upstream. Remove it before header DLP and forwarding:
		// otherwise credential-shaped listener tokens block their own valid
		// requests, and Authorization-based browser auth could leak upstream.
		//
		// Deleting only the header that happened to authenticate is not enough. A
		// client may present the listener token in BOTH headers; the consumed one
		// is dropped and the other is forwarded upstream, leaking the credential.
		// Proxy-Authorization is hop-by-hop (RFC 7235 s4.4) and must never be
		// forwarded regardless of the auth outcome, so drop it unconditionally,
		// and scrub Authorization whenever it also carries the listener token.
		r.Header.Del(listenerProxyAuthorization)
		if opts.ListenerDoor != nil {
			r.Header.Del(listenerAuthorization)
		}
		if consumedAuthHeader != "" {
			r.Header.Del(consumedAuthHeader)
		}
		if listenerToken != "" && listenerBearerAnyValueMatches(r.Header.Values(listenerAuthorization), listenerToken) {
			r.Header.Del(listenerAuthorization)
		}
		// Normalize policy-bearing service headers to the operator-pinned values
		// before validation and A2A scanning. Otherwise an ignored client override
		// can still trigger a rejection or be scanned while a different value is
		// forwarded, making the security log describe bytes the upstream never saw.
		applyOperatorPinnedServiceHeaders(r.Header, opts.UpstreamHeaders)
		methodNotAllowed := func() {
			// RFC 9110 requires a 405 to advertise the methods the listener accepts.
			w.Header().Set("Allow", strings.Join([]string{
				http.MethodPost,
				http.MethodGet,
				http.MethodDelete,
				http.MethodOptions,
			}, ", "))
			info := blockreason.MustNew(blockreason.BadRequest, blockreason.SeverityInfo, blockreason.RetryNone)
			info.SetHeaders(w.Header())
			denialAudit = mcpListenerAdmissionDenialAudit()
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
		if !validMCPSessionID(r.Header.Values("Mcp-Session-Id")) {
			w.Header().Set("Content-Type", "application/json")
			denialAudit = mcpListenerProtocolDenialAudit()
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write(upstreamErrorResponse(nil, fmt.Errorf("invalid Mcp-Session-Id header")))
			return
		}
		if !validMCPListenerSessionToken(r.Header.Values(listenerSessionTokenHeader)) {
			w.Header().Set("Content-Type", "application/json")
			denialAudit = mcpListenerProtocolDenialAudit()
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write(upstreamErrorResponse(nil, fmt.Errorf("invalid %s header", listenerSessionTokenHeader)))
			return
		}
		if !validMCPProtocolVersion(r.Header.Values(listenerProtocolVersion)) {
			w.Header().Set("Content-Type", "application/json")
			denialAudit = mcpListenerProtocolDenialAudit()
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write(upstreamErrorResponse(nil, fmt.Errorf("invalid Mcp-Protocol-Version header")))
			return
		}
		if !validMCPRoutingHeader(r.Header.Values(listenerMCPMethod)) ||
			!validMCPRoutingHeader(r.Header.Values(listenerMCPName)) {
			w.Header().Set("Content-Type", "application/json")
			denialAudit = mcpListenerProtocolDenialAudit()
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write(upstreamErrorResponse(nil, fmt.Errorf("invalid MCP routing header")))
			return
		}
		if !validA2AVersion(r.Header.Values("A2A-Version")) ||
			!validA2AExtensions(r.Header.Values("A2A-Extensions")) {
			w.Header().Set("Content-Type", "application/json")
			denialAudit = mcpListenerProtocolDenialAudit()
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write(upstreamErrorResponse(nil, fmt.Errorf("invalid or duplicate A2A service header")))
			return
		}

		// Resolve adaptive config per-request so hot-reloads take effect
		// without restarting the long-lived listener.
		adaptiveCfg := opts.adaptiveCfg()
		requestBaseOpts := baseOpts.snapshotScanPolicy()
		requestBaseOpts.requestID = w.opts.requestID
		if listenerPrincipal.doorIdentity != nil {
			requestBaseOpts.v3DoorIdentity = listenerPrincipal.doorIdentity
			requestBaseOpts.AuthorityActor = listenerPrincipal.actor
		}
		admission, admissionErr := requestBaseOpts.admitNativeRequest(safeLogW)
		if admissionErr != nil {
			denialAudit = mcpOperationalBlockAudit(scanner.AuditReceiptEmission, "mcp_input", mcpReceiptEmissionReason)
			http.Error(w, receipt.NativeAdmissionRefusalText(admissionErr), http.StatusServiceUnavailable)
			return
		}
		requestBaseOpts.nativeAdmission = admission
		defer admission.ReleaseNativeAdmission()
		requestCtx, stopCapacity := httpstream.WithCapacityGrace(r.Context(), w, admission.NativeLease, opts.shutdownGrace())
		defer stopCapacity()
		admissionCtx, finishWarnings := requestBaseOpts.nativeWarningContext(requestCtx, admission)
		defer finishWarnings()
		if requestBaseOpts.receiptEffects.enabled {
			w.localReply = &mcpListenerLocalReply{
				ctx: admissionCtx, writer: w, opts: requestBaseOpts, log: safeLogW,
				evidence: receipt.EmitOpts{Method: r.Method, Transport: deferred.SurfaceMCPHTTPListener},
			}
			defer w.localReply.finish()
		}
		r = r.WithContext(admissionCtx)
		requestBaseOpts.WarnContext = admissionCtx
		reqScanner := requestBaseOpts.scanner()
		evidence := requestBaseOpts.beginEgress()
		defer evidence.close()
		requestBaseOpts.egress = evidence
		r = r.WithContext(evidence.withContext(r.Context()))
		if reqScanner == nil {
			_, _ = fmt.Fprintf(safeLogW, "pipelock: scanner unavailable\n")
			denialAudit = mcpOperationalBlockAudit(scanner.AuditScannerUnavailable, "mcp_input", "MCP scanner unavailable")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			resp, _ := json.Marshal(rpcError{
				JSONRPC: jsonrpc.Version,
				Error:   rpcErrorDetail{Code: -32003, Message: "pipelock: scanner unavailable"},
			})
			_, _ = w.Write(resp)
			return
		}
		// Per-request audit logger carrying the vetted correlation tag, so
		// every event this HTTP request emits can be matched to the client's
		// tag. The JSON-RPC id is client-chosen and not unique, so it cannot
		// key this; the logger copy is scoped to this request instead. Vet it
		// as soon as the scanner is ready so later refusals, including a
		// server identity refusal, carry it.
		requestBaseOpts.AuditLogger = baseOpts.AuditLogger.WithCorrelation(
			audit.CorrelationIDFromHeader(r.Context(), r.Header, opts.CorrelationHeader, reqScanner))
		w.opts.AuditLogger = requestBaseOpts.AuditLogger
		if opts.ServerIdentityHeadersFn != nil {
			// Use the same header merger as the actual upstream request. Bind only
			// operator/client-selected headers, not transport-generated framing.
			upReq := &http.Request{Header: opts.UpstreamHeaders.Clone()}
			if upReq.Header == nil {
				upReq.Header = make(http.Header)
			}
			forwardListenerUpstreamHeaders(upReq, r, r.Method == http.MethodGet)
			requestBaseOpts.ServerIdentityFn = func() ServerIdentity {
				return opts.ServerIdentityHeadersFn(upReq.Header)
			}
		}
		if requestBaseOpts.ServerIdentityFn != nil {
			identity := requestBaseOpts.ServerIdentityFn()
			if identity.Refusal != "" {
				_, _ = fmt.Fprintf(safeLogW, "pipelock: %s\n", identity.Refusal)
				w.Header().Set("Content-Type", "application/json")
				if denialAudit.kind == "" {
					denialAudit = mcpInputGateBlockAudit(scanner.AuditAgentIdentity, "MCP server identity is no longer authorized", audit.BlockClassProtective)
				}
				w.WriteHeader(http.StatusServiceUnavailable)
				resp, _ := json.Marshal(rpcError{
					JSONRPC: jsonrpc.Version,
					Error:   rpcErrorDetail{Code: -32003, Message: "pipelock: " + identity.Refusal},
				})
				_, _ = w.Write(resp)
				return
			}
			requestBaseOpts = requestBaseOpts.withServerIdentity(identity)
		}
		fullRequestBaseOpts := requestBaseOpts
		reset := listenerClients.resetUpstreamToolDriftStateIfRequested(opts.toolCfg(), io.Discard)
		reportReset := reset.Result == ResetAuthorityAccepted
		resetCount := uint64(1)
		if reset.Result != ResetAuthorityAbsent && !reportReset {
			resetCount, reportReset = listenerClients.resetDecisionReporter.observe()
		}
		if reportReset {
			detail := resetAuthorityDecisionSummary(reset)
			if resetCount > 1 {
				detail = fmt.Sprintf("%s (decisions_since_last_report=%d)", detail, resetCount)
			}
			_, _ = fmt.Fprintf(safeLogW, "pipelock: %s\n", detail)
			if requestBaseOpts.AuditLogger != nil {
				requestBaseOpts.AuditLogger.LogAnomaly(
					mustMCPAuditContext(requestBaseOpts.AuditLogger, "MCP", "http-listener"),
					"mcp_reset_authority",
					detail,
					0,
				)
			}
		}
		recordResetAuthorityCapacity(opts.Metrics, reset)
		if reset.Result == ResetAuthorityAccepted {
			resetReason := "operator re-baselined the HTTP listener tool inventory with a signed mcp-reset-authority delegation"
			_, _ = fmt.Fprintf(safeLogW, "pipelock: %s\n", resetReason)
			if requestBaseOpts.AuditLogger != nil {
				requestBaseOpts.AuditLogger.LogAnomaly(
					mustMCPAuditContext(requestBaseOpts.AuditLogger, "MCP", "http-listener"),
					"tool_drift",
					resetReason,
					0,
				)
			}
		}
		var upstreamDriftEpoch uint64
		requireStateToken := listenerRequiresStateToken(opts)
		statefulControls := listenerHasStatefulControls(opts) || requireStateToken
		principalControls := listenerHasPrincipalScopedControls(opts)
		listenerSessionToken := r.Header.Get(listenerSessionTokenHeader)
		clientState := newMCPListenerTransientState()
		clientStateKey := clientState.key
		setupState := false
		stateBound := false
		principalBound := false
		var sessionCapacityErr error
		var clientRecorder session.Recorder
		// The HTTP adapter projects refusals from the recorder that scores this
		// request. Every state the request binds, unbound ones included, sets it.
		bindRefusalRecorder := func(rec session.Recorder) {
			clientRecorder = rec
			w.opts.Rec = rec
			w.opts.AdaptiveCfg = adaptiveCfg
			w.opts.AdaptiveCfgFn = nil
		}
		setClientState := func(state *mcpListenerClientState, recorder session.Recorder) {
			clientState = state
			clientStateKey = state.key
			bindRefusalRecorder(recorder)
			listenerToolCfgFn := func() *tools.ToolScanConfig {
				return listenerClients.toolConfigAtDriftEpoch(clientState, opts.toolCfg(), upstreamDriftEpoch)
			}
			requestBaseOpts.ToolCfg = listenerToolCfgFn()
			requestBaseOpts.ToolCfgFn = listenerToolCfgFn
		}
		bindClientState := func(state *mcpListenerClientState) {
			var recorder session.Recorder
			recorder, sessionCapacityErr = listenerClients.recorderForRequest(state)
			setClientState(state, recorder)
		}
		// Bind this request to the shared drift baseline after any pending signed
		// reset above and before the request reaches the upstream.
		upstreamDriftEpoch = listenerClients.upstreamDriftEpoch()
		setClientState(clientState, nil)
		if statefulControls && listenerPrincipal.key != "" {
			if state, ok := listenerClients.stateForPrincipal(listenerPrincipal); ok {
				bindClientState(state)
				stateBound = true
				principalBound = true
				requestBaseOpts.taskSubject = listenerPrincipal.key
				session.BindTaskSubject(clientRecorder, listenerPrincipal.key)
			}
		}
		// The legacy session-header partition is only safe for a client that
		// presented no authenticated principal. An authenticated principal whose
		// state the registry could not admit must never fall back to a partition
		// keyed by client-controlled routing data; it goes to the unbound
		// stateless path below instead.
		if statefulControls && !requireStateToken && !stateBound && listenerPrincipal.key == "" {
			if legacyID := r.Header.Get("Mcp-Session-Id"); legacyID == "" {
				stateBound = true // Keep the request-local state without allocating a store entry.
			} else if state, err := listenerClients.stateForLegacySessionWithCapacity(legacyID); state != nil {
				bindClientState(state)
				stateBound = true
			} else {
				// A nil state always refuses, even if a future path omits the error.
				sessionCapacityErr = cmp.Or(err, session.ErrCapacity)
			}
		}
		if requireStateToken && !stateBound && listenerPrincipal.key == "" && listenerSessionToken != "" {
			if state, ok := listenerClients.stateForToken(listenerSessionToken); ok {
				bindClientState(state)
				stateBound = true
			}
		}
		if !stateBound && (requireStateToken || listenerPrincipal.key != "") {
			// An unbound client receives stateless content and tool-poison scanning,
			// plus its resulting evidence. It never enters a state partition
			// selected by client-controlled routing data. A verified principal that
			// cannot obtain a required state partition is rejected below instead of
			// forwarding without its baseline, chain matcher, taint, CEE, and tool
			// freezer controls.
			if state := listenerClients.newUnboundState(); state != nil {
				clientState = state
				clientStateKey = state.key
				bindRefusalRecorder(state.recorder)
				defer listenerClients.discardUnboundState(state)
			} else {
				sessionCapacityErr = session.ErrCapacity
			}
			requestBaseOpts = listenerStatelessRequestOpts(requestBaseOpts)
		}
		principalStateAdmissionDenied := statefulControls && listenerPrincipal.key != "" && !stateBound
		listenerStateAuditKey := func() string {
			if requireStateToken || principalBound {
				return listenerAuditSessionKey("", clientStateKey)
			}
			return listenerAuditSessionKey(r.Header.Get("Mcp-Session-Id"), clientStateKey)
		}
		reqA2ACfg := requestBaseOpts.a2aCfg()
		emitListenerBlockDecision := func(dec mcpListenerBlockDecision) {
			if denialAudit.kind == "" {
				denialAudit = mcpListenerBlockAudit(dec)
			}
			actionID := receipt.NewActionID()
			receiptOpts := requestBaseOpts.withReceiptPolicyHash(receipt.EmitOpts{
				ActionID:  actionID,
				Verdict:   config.ActionBlock,
				Layer:     dec.layer,
				Pattern:   dec.pattern,
				Severity:  dec.receiptSeverity,
				Transport: requestBaseOpts.Transport,
				Target:    dec.target,
			})
			if dec.intent.Receipt.ActionID != "" {
				actionID = dec.intent.Receipt.ActionID
				receiptOpts = mcpOutcomeReceiptOpts(dec.intent.Receipt, mcpOutcomeStatusBlocked, -1, firstNonEmpty(dec.outcomeReason, dec.pattern))
				receiptOpts.Verdict = config.ActionBlock
				receiptOpts.Layer = dec.layer
			}
			if dec.mutateReceipt != nil {
				receiptOpts = dec.mutateReceipt(receiptOpts)
			}
			if local := w.localReply; local != nil {
				evidence := receiptOpts
				evidence.ActionID, evidence.ParentActionID = "", ""
				evidence.Method, evidence.RequestID = local.evidence.Method, local.evidence.RequestID
				local.evidence = evidence
			}
			receiptEmitted := false
			emitter := requestBaseOpts.receiptEmitter()
			v2Emitter := requestBaseOpts.v2ReceiptEmitter()
			if dec.intent.handle != nil {
				if dec.intent.handle.settled.CompareAndSwap(false, true) {
					receiptEmitted = dec.intent.handle.emit(safeLogW, receiptOpts, true) == nil
				}
			} else if !dec.skipLegacyReceipt && (emitter != nil || v2Emitter != nil || requestBaseOpts.ReceiptGroup != nil || requestBaseOpts.legacyReceiptsRequired()) {
				if _, emitErr := requestBaseOpts.emitReceiptDecision(MCPDecision{
					Receipt:        receiptOpts,
					RequireReceipt: requestBaseOpts.legacyReceiptsRequired(),
					// A blocked outcome closes an intent written durably under
					// required recording; sync it the same way.
					Durable: requestBaseOpts.legacyReceiptsRequired() && dec.intent.Receipt.ActionID != "",
				}); emitErr != nil {
					logReceiptEmitFailure(safeLogW, emitErr, requestBaseOpts.legacyReceiptsRequired(), config.ActionBlock)
				} else if emitter != nil || v2Emitter != nil || requestBaseOpts.ReceiptGroup != nil {
					receiptEmitted = true
				}
			}

			info := blockreason.MustNew(dec.reason, dec.headerSeverity, dec.retry)
			if dec.layer != "" {
				if withLayer, layerErr := info.WithLayer(dec.layer); layerErr == nil {
					info = withLayer
				}
			}
			if receiptEmitted {
				if withReceipt, receiptErr := info.WithReceipt(actionID); receiptErr == nil {
					info = withReceipt
				}
				blockreason.SetRecordedReceipt(w.Header(), actionID)
			}
			info.SetHeaders(w.Header())
		}
		if sessionCapacityErr != nil {
			emitListenerBlockDecision(mcpListenerBlockDecision{
				reason: blockreason.DataBudget, headerSeverity: blockreason.SeverityCritical,
				retry: blockreason.RetryTransient, layer: "session_capacity",
				pattern: sessionCapacityErr.Error(), target: "mcp:listener-session",
				receiptSeverity: config.SeverityHigh,
			})
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write(upstreamErrorResponse(nil, sessionCapacityErr))
			return
		}
		rejectMissingListenerState := func(id json.RawMessage, intent TrackedRequestOutcome) {
			emitListenerBlockDecision(mcpListenerBlockDecision{
				reason:          blockreason.SessionBinding,
				headerSeverity:  blockreason.SeverityCritical,
				retry:           blockreason.RetryPolicy,
				layer:           "mcp_listener_session",
				pattern:         listenerSessionRequiredPattern,
				target:          "mcp:listener-session",
				receiptSeverity: config.SeverityHigh,
				intent:          intent,
			})
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write(upstreamErrorResponse(id, fmt.Errorf("stateful MCP listener request requires an authenticated principal or a legacy Pipelock session token")))
		}
		rejectPrincipalStateCapacity := func(id json.RawMessage) {
			const pattern = "listener_principal_state_capacity"
			_, _ = fmt.Fprintf(safeLogW, "pipelock: verified principal state admission denied at listener capacity\n")
			if opts.Metrics != nil {
				opts.Metrics.RecordBlocked("mcp", pattern, 0, "")
			}
			emitListenerBlockDecision(mcpListenerBlockDecision{
				reason:          blockreason.SessionBinding,
				headerSeverity:  blockreason.SeverityCritical,
				retry:           blockreason.RetryTransient,
				layer:           "mcp_listener_session",
				pattern:         pattern,
				target:          "mcp:listener-principal-state",
				receiptSeverity: config.SeverityHigh,
			})
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write(upstreamErrorResponse(id, fmt.Errorf("verified principal state capacity exhausted; retry after an existing principal state expires")))
		}
		rejectLegacyTokenForCurrentProtocol := func(id json.RawMessage) {
			emitListenerBlockDecision(mcpListenerBlockDecision{
				reason:          blockreason.SessionBinding,
				headerSeverity:  blockreason.SeverityCritical,
				retry:           blockreason.RetryPolicy,
				layer:           "mcp_listener_session",
				pattern:         "legacy_listener_token_on_current_protocol",
				target:          "mcp:listener-session",
				receiptSeverity: config.SeverityHigh,
			})
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write(upstreamErrorResponse(id, fmt.Errorf("legacy Pipelock session token cannot select current-protocol listener state")))
		}
		// The cancel func belongs to the HANDLER's lifetime, not this closure's.
		// Deferring it inside the closure cancelled the context as soon as the
		// closure returned, so every state-bound request was forwarded with an
		// already-dead context and failed upstream. DELETE still cancels in-flight
		// work through the state's own context; this only fixes when we release it.
		var cancelStateRequest context.CancelFunc
		defer func() {
			if cancelStateRequest != nil {
				cancelStateRequest()
			}
		}()
		bindStateRequestContext := func() {
			if !stateBound {
				return
			}
			var stateCtx context.Context
			stateCtx, cancelStateRequest = clientState.requestContext(r.Context())
			r = r.WithContext(stateCtx)
		}
		// handleMetadataDialError recognizes a dial-time metadata refusal
		// (MetadataDialBlockError from the metadata-safe dialer) and renders it
		// through the shared block-decision path so it emits a receipt and stamps
		// the ssrf_metadata block-reason header (403), matching every other
		// listener block instead of a bare 502. Returns true when it handled the
		// error, so every listener method (POST, SSE, DELETE) shares identical
		// metadata-block behavior. Non-metadata dial errors return false and fall
		// through to the caller's generic handling.
		handleMetadataDialError := func(dialErr error, id json.RawMessage) bool {
			var mdErr *MetadataDialBlockError
			if !errors.As(dialErr, &mdErr) {
				return false
			}
			emitListenerBlockDecision(mcpListenerBlockDecision{
				reason:          blockreason.SSRFMetadata,
				headerSeverity:  blockreason.SeverityCritical,
				retry:           blockreason.RetryNone,
				layer:           scanner.ScannerSSRF,
				pattern:         scanner.ScannerSSRFMetadata,
				target:          upstreamURL,
				receiptSeverity: config.SeverityHigh,
			})
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write(upstreamErrorResponse(id, fmt.Errorf("upstream resolves to a cloud metadata endpoint")))
			return true
		}
		// intent is the call's allowed intent when the input scan wrote one; it
		// is zero for GET and DELETE, which have none.
		// intent is read only on refusal so a held best-effort receipt becomes an
		// intent only for a call that is actually refused.
		// It returns the reason the contract refused the request, or "".
		var (
			upstreamGateRefused     bool
			cachedUpstreamGate      mcpContractGateOutput
			cachedUpstreamGateErr   error
			upstreamRateReservation *scanner.RateReservation
		)
		evalUpstreamGate := func(gateOpts MCPProxyOpts, mintReservation bool) (mcpContractGateOutput, error) {
			if upstreamGateRefused {
				return cachedUpstreamGate, cachedUpstreamGateErr
			}
			gateOpts.egress = evidence
			res := upstreamRateReservation
			upstreamRateReservation = nil
			gate, minted, gateErr := evaluateMCPUpstreamGateWithRate(r.Context(), upstreamURL, r.Method, gateOpts, mcpUpstreamRateCheck{
				reservation:     res,
				mintReservation: mintReservation,
			})
			if gateErr != nil || gate.Verdict == config.ActionBlock {
				upstreamGateRefused = true
				cachedUpstreamGate = gate
				cachedUpstreamGateErr = gateErr
				return gate, gateErr
			}
			upstreamRateReservation = minted
			return gate, nil
		}
		upstreamContractRefusal := func(rpcID json.RawMessage, gateOpts MCPProxyOpts, intent func() TrackedRequestOutcome) string {
			if gate, gateErr := evalUpstreamGate(gateOpts, false); gateErr != nil {
				denialAudit = mcpListenerContractEvalDenialAudit()
				_, _ = fmt.Fprintf(safeLogW, "pipelock: contract upstream evaluation failed: %v\n", gateErr)
				emitListenerBlockDecision(mcpListenerBlockDecision{
					reason:          blockreason.ParseError,
					headerSeverity:  blockreason.SeverityCritical,
					retry:           blockreason.RetryNone,
					layer:           mcpContractReceiptLayer,
					pattern:         mcpContractEvaluationFailedReason,
					target:          "mcp:contract:upstream",
					receiptSeverity: config.SeverityHigh,
					intent:          intent(),
				})
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write(blockRequestResponse(mcpContractBlockRequest(rpcID, mcpContractGateOutput{}, "pipelock: contract upstream evaluation failed")))
				return mcpContractEvaluationFailedReason
			} else if gate.Verdict == config.ActionBlock {
				denialAudit = mcpUpstreamGateDenialAudit(gate)
				_, _ = fmt.Fprintf(safeLogW, "pipelock: contract upstream denied: %s\n", gate.Reason)
				reason := mcpContractBlockReason(gate)
				emitListenerBlockDecision(mcpListenerBlockDecision{
					reason:          reason,
					headerSeverity:  blockreason.SeverityCritical,
					retry:           blockreason.RetryFor(reason),
					layer:           mcpContractReceiptLayer,
					pattern:         firstNonEmpty(gate.Reason, mcpContractDeniedReason),
					target:          "mcp:contract:upstream",
					receiptSeverity: config.SeverityHigh,
					mutateReceipt: func(opts receipt.EmitOpts) receipt.EmitOpts {
						return mcpWithContractReceipt(opts, gate)
					},
					intent:        intent(),
					outcomeReason: mcpContractDeniedReason,
				})
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write(blockRequestResponse(mcpContractBlockRequest(rpcID, gate, "pipelock: upstream URL blocked by live-lock contract")))
				return mcpContractDeniedReason
			}
			return ""
		}

		// GET and DELETE forward client Authorization / A2A headers to the
		// upstream, so the configured sensitive-header DLP scan that the POST
		// path runs must also run here. Otherwise an agent could leak a
		// credential-shaped header to the upstream by choosing GET or DELETE
		// over POST to dodge header DLP.
		// recordListenerAdaptiveSignal records one adaptive-enforcement signal
		// with the listener's shared escalation parameters. Centralizing the
		// EscalationParams construction keeps the enforcement contract identical
		// across the POST, GET, and DELETE header-block paths, so adding a
		// parameter or changing the threshold source cannot be missed on one
		// path. It is a no-op when adaptive enforcement is disabled.
		recordListenerFinding := func(reqRec session.Recorder, sig session.SignalType, auditSessionKey, scannerName, reason string) {
			if adaptiveCfg == nil || !adaptiveCfg.Enabled {
				return
			}
			recordMCPAdaptiveSignal(requestBaseOpts, reqRec, sig, decide.EscalationParams{
				Threshold:     adaptiveCfg.EscalationThreshold,
				Logger:        requestBaseOpts.AuditLogger,
				Metrics:       opts.Metrics,
				ConsoleWriter: safeLogW,
				Session:       auditSessionKey,
				DenialScanner: scannerName,
				DenialReason:  reason,
				PolicyHash:    requestBaseOpts.receiptPolicyHash(),
			})
		}
		effect := mcpV3NetworkExchange{ctx: r.Context(), opts: requestBaseOpts, log: safeLogW}
		if w.localReply != nil {
			w.localReply.exchange = &effect
			effect.beforeDeniedWrite = w.recordV3RefusalID
		}
		var endDeletedSession func()
		defer func() {
			effect.finish()
			if endDeletedSession != nil {
				endDeletedSession()
			}
		}()
		clearReplySession := func() {
			w.Header().Del("Mcp-Session-Id")
			w.Header().Del(listenerSessionTokenHeader)
		}
		refuseReceipt := func(err error) {
			logMCPV3Error(safeLogW, err)
			clearReplySession()
			if w.localReply != nil {
				w.localReply.receiptFailure = true
			}
			http.Error(w, "pipelock: receipt admission failed", http.StatusServiceUnavailable)
		}
		refuseSend := func(frame MCPFrame, err error) {
			logMCPV3Error(safeLogW, err)
			clearReplySession()
			effect.opts.WarnContext = effect.ctx
			if deliveryErr := effect.opts.writeV3SendDenial(safeLogW, w, frame, effect.refusedSend, err); deliveryErr != nil {
				_ = httpstream.Abort(r.Context(), deliveryErr)
				return
			}
			if frame.Method != "" && isRPCNotification(frame.ID) {
				if w.localReply != nil {
					w.localReply.receiptFailure = true
				}
				w.WriteHeader(http.StatusAccepted)
			}
		}
		admitReply := func() bool {
			if err := effect.admitReply(); err != nil {
				refuseReceipt(err)
				return false
			}
			return effect.send == nil || effect.ctx.Err() == nil
		}

		writeEffectStatus := func(status int) {
			if !w.claimEffectReply() {
				return
			}
			effect.wrote = true
			if effect.send != nil && status != http.StatusNoContent && status != http.StatusNotModified {
				w.Header().Set("Content-Length", "0")
			}
			w.WriteHeader(status)
			if effect.send != nil {
				effect.framed = http.NewResponseController(w.ResponseWriter).Flush() == nil
			}
		}

		// relayUpstreamClientError answers the client with the upstream's own
		// 4xx: its status, the headers a client acts on (the OAuth challenge in
		// WWW-Authenticate above all) and its body, once the response scanner
		// has passed them. Collapsing a refusal into 502 told clients the
		// gateway had failed, so they could not reauthenticate, see the 405
		// that means "no GET stream", or read a JSON-RPC error. Anything the
		// scanner flags or cannot read gets the sanitized 502 instead. It
		// returns false for any other status so the caller carries on.
		relayUpstreamClientError := func(upResp *http.Response, rpcID json.RawMessage, reqRec session.Recorder, auditSessionKey string, intent TrackedRequestOutcome) bool {
			if !transport.IsClientError(upResp.StatusCode) {
				return false
			}
			effect.observed = true
			outcomeReason := "upstream_http_client_error"
			defer func() {
				intent.settle(safeLogW, requestBaseOpts, "error", -1, outcomeReason)
			}()
			withhold := func(reason string, callerDetail ...string) {
				w.setResponseDenial(reason)
				outcomeReason = reason
				_, _ = fmt.Fprintf(safeLogW, "pipelock: upstream HTTP %d reply withheld: %s\n", upResp.StatusCode, reason)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadGateway)
				message := "upstream HTTP request failed"
				if len(callerDetail) > 0 {
					message = callerDetail[0]
				}
				_, _ = w.Write(upstreamErrorResponse(rpcID, fmt.Errorf("%s", message)))
			}
			// 407 is the listener's own credential challenge. An upstream 407
			// relayed as-is would read as Pipelock refusing the client's
			// listener credential, so it is withheld like any other reply
			// that cannot be relayed faithfully, and the intent still closes.
			if upResp.StatusCode == http.StatusProxyAuthRequired {
				withhold("upstream 407 is not relayed")
				return true
			}
			// A session escalated to block every response gets no upstream
			// content, refusals included, matching ForwardScanned.
			if reqRec != nil && decide.UpgradeAction("", reqRec.EscalationLevel(), adaptiveCfg) == config.ActionBlock {
				detail := mcpAdaptiveBlockMessage(reqRec, adaptiveCfg, "mcp_response_scan", safeLogW)
				withhold("session escalation blocks responses", detail)
				return true
			}
			reply, err := readUpstreamClientError(upResp)
			if err != nil {
				withhold("reply cannot be read for scanning")
				return true
			}
			if problem := reply.framingProblem(rpcID); problem != "" {
				if problem == refusalFramingDisguised {
					recordListenerFinding(reqRec, session.SignalZeroPointEnforcement, auditSessionKey, mcpReceiptLayerResponse, problem)
				}
				withhold(problem)
				return true
			}
			if ok, finding, wordingOnly := reply.scanClassified(requestBaseOpts); !ok {
				denialAudit = mcpListenerReplyBlockAudit(finding)
				// The clean-only error relay refuses independently of adaptive
				// upgrades and the tool-result response action. Withholding
				// upstream content interrupts recovery without adding points,
				// except a refusal caused only by wording, which leaves it alone.
				replySig := session.SignalZeroPointEnforcement
				if wordingOnly {
					replySig = session.WordingRefusalSignal()
				}
				recordListenerFinding(reqRec, replySig, auditSessionKey, mcpReceiptLayerResponse, finding)
				withhold(finding)
				return true
			}
			if !admitReply() {
				return true
			}
			relayOpts := requestBaseOpts
			relayOpts.Rec = reqRec
			relayOpts.AdaptiveCfg = adaptiveCfg
			relayOpts.AdaptiveCfgFn = nil
			if ok, framed, reason, detail := reply.writeIfActive(w, clientState, relayOpts); !ok {
				if detail != "" {
					withhold(reason, detail)
				} else {
					withhold(reason)
				}
			} else {
				effect.wrote, effect.framed = true, framed
			}
			return true
		}
		blockedByAdaptiveLockdown := func() bool {
			reqOpts := requestBaseOpts
			reqOpts.Rec = clientRecorder
			reqOpts.AdaptiveCfg = adaptiveCfg
			reqOpts.AdaptiveCfgFn = nil
			tryRecoverSession(reqOpts.Rec, adaptiveCfg, adaptiveRecoveryContext{sessionKey: listenerStateAuditKey(), logger: reqOpts.AuditLogger, metrics: opts.Metrics})
			message, blocked := adaptiveRefusalMessage(reqOpts)
			if !blocked {
				return false
			}
			emitListenerBlockDecision(mcpListenerBlockDecision{
				reason: blockreason.EscalationLevel, headerSeverity: blockreason.SeverityCritical,
				retry: blockreason.RetryTransient, layer: "session_deny", pattern: "session escalation", target: "mcp:listener-session",
			})
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(blockSessionDenyResponse(nil, message))
			return true
		}
		blockedByForwardedHeaderDLP := func() bool {
			headerResult := scanMCPListenerHeadersForTarget(withEgressMetrics(r.Context(), opts.Metrics), r.Header, reqScanner, opts.requestBodyCfg(), upstreamURL)
			if headerResult == nil {
				return false
			}
			reason, pattern := listenerHeaderBlockClassification(headerResult)
			_, _ = fmt.Fprintf(safeLogW, "pipelock: %s in %s header: %s\n", reason, headerResult.header, pattern)
			denialAudit = mcpListenerHeaderBlockAudit(headerResult)
			emitListenerBlockDecision(mcpListenerBlockDecision{
				reason:          reason,
				headerSeverity:  blockreason.SeverityCritical,
				retry:           blockreason.RetryNone,
				layer:           mcpReceiptLayerInput,
				pattern:         pattern,
				target:          "mcp:listener-header:" + http.CanonicalHeaderKey(headerResult.header),
				receiptSeverity: config.SeverityHigh,
			})
			recordListenerFinding(clientRecorder, session.SignalBlock, listenerStateAuditKey(), mcpReceiptLayerInput, pattern)
			w.Header().Set("Content-Type", "application/json")
			resp, _ := json.Marshal(rpcError{
				JSONRPC: jsonrpc.Version,
				Error:   rpcErrorDetail{Code: -32001, Message: "pipelock: request blocked by MCP input scanning"},
			})
			_, _ = w.Write(resp)
			return true
		}
		blockedByA2AHeaders := func() bool {
			if reqA2ACfg == nil || !reqA2ACfg.Enabled {
				return false
			}
			headerCheck := BeginA2AHeaderCheck(opts.Metrics, r.Header)
			headerResult := ScanA2AHeaders(r.Context(), r.Header, reqScanner, reqA2ACfg)
			headerCheck.Finish(headerResult.EgressObservation())
			evidence.observe(a2aHeadersSite, headerResult.EgressObservation(), headerResult.DLPFindings)
			if headerResult.Clean {
				return false
			}
			if headerResult.IsInfrastructureError() {
				_, _ = fmt.Fprintf(safeLogW, "pipelock: a2a header scan infrastructure error: %s\n", headerResult.Reason)
			} else {
				_, _ = fmt.Fprintf(safeLogW, "pipelock: a2a header blocked: %s\n", headerResult.Reason)
			}
			denialAudit = mcpA2AHeaderDenialAudit(headerResult)
			reason := a2aHeaderBlockReason(headerResult)
			emitListenerBlockDecision(mcpListenerBlockDecision{
				reason:          reason,
				headerSeverity:  blockreason.SeverityCritical,
				retry:           blockreason.RetryFor(reason),
				layer:           mcpReceiptLayerA2A,
				pattern:         firstNonEmpty(headerResult.Reason, mcpReceiptA2AHeaderPattern),
				target:          mcpReceiptA2AHeaderTarget,
				receiptSeverity: config.SeverityHigh,
			})
			switch {
			case headerResult.IsAdaptiveNeutral():
				// Score-neutral: infrastructure errors in A2A headers
				// (e.g., DNS timeout resolving an Extensions URL) are
				// not evidence of agent misbehavior.
			case headerResult.IsConfigMismatch():
				recordListenerFinding(clientRecorder, session.SignalNearMiss, listenerStateAuditKey(), "a2a", headerResult.Reason)
			default:
				recordListenerFinding(clientRecorder, session.SignalBlock, listenerStateAuditKey(), "a2a", headerResult.Reason)
			}
			w.Header().Set("Content-Type", "application/json")
			resp, _ := json.Marshal(rpcError{
				JSONRPC: jsonrpc.Version,
				Error:   rpcErrorDetail{Code: -32001, Message: "pipelock: request blocked by A2A header scanning"},
			})
			_, _ = w.Write(resp)
			return true
		}
		if r.Method != http.MethodPost {
			if version := r.Header.Get(listenerProtocolVersion); version >= currentMCPVersion {
				// The current protocol is POST-only. Treat GET/DELETE carrying a
				// current version as current traffic instead of silently routing it
				// through the legacy session compatibility path.
				methodNotAllowed()
				return
			}
			if hasMCPPOSTOnlyHeaders(r.Header) {
				w.Header().Set("Content-Type", "application/json")
				denialAudit = mcpListenerProtocolDenialAudit()
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write(upstreamErrorResponse(nil, fmt.Errorf("MCP routing headers require POST body validation")))
				return
			}
		}

		// A legacy transport or notification can already have a durable
		// admission. Record why it did not leave, and give a paired POST
		// its own terminal status for the existing deferred settlement.
		refuseOutgoingHeaders := func(o MCPProxyOpts, admission receipt.EmitOpts) (string, string) {
			status, reason := mcpOutcomeStatusBlocked, mcpEvidenceRefusedReason
			if evidence.cancelled {
				status, reason = "cancelled", mcpEvidenceCanceledReason
				recordTransportAdmissionResult(safeLogW, o, admission, status, reason)
			} else {
				warnTransportAdmission(safeLogW, o, admission, reason)
			}
			denialAudit = mcpReceiptMcpInputDenialAudit()
			http.Error(w, "required egress evidence unavailable", http.StatusServiceUnavailable)
			return status, reason
		}

		admitLegacyMethod := func() (receipt.EmitOpts, bool) {
			admission, err := admitDurableTransport(requestBaseOpts, r.Method, upstreamURL)
			if err != nil {
				logReceiptEmitFailure(safeLogW, err, true, config.ActionForward)
				denialAudit = mcpOperationalBlockAudit(scanner.AuditReceiptEmission, "mcp_input", mcpReceiptEmissionReason)
				emitListenerBlockDecision(mcpListenerBlockDecision{
					reason: blockreason.ReceiptEmissionFailed, headerSeverity: blockreason.SeverityCritical,
					retry: blockreason.RetryTransient, layer: "receipt_emission_failed",
					pattern: "legacy MCP transport admission", target: upstreamURL,
					receiptSeverity: config.SeverityHigh,
				})
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write(upstreamErrorResponse(nil, fmt.Errorf("receipt emission failed")))
				return receipt.EmitOpts{}, false
			}
			if admission.ActionID != "" {
				blockreason.SetRecordedReceipt(w.Header(), admission.ActionID)
			}
			return admission, true
		}

		if r.Method == http.MethodGet {
			if !acceptAllowsSSE(r.Header.Values("Accept")) {
				methodNotAllowed()
				return
			}
			if !validLastEventIDHeader(r.Header.Values(listenerLastEventID), 256) {
				info := blockreason.MustNew(blockreason.BadRequest, blockreason.SeverityInfo, blockreason.RetryNone)
				info.SetHeaders(w.Header())
				w.Header().Set("Content-Type", "application/json")
				denialAudit = mcpListenerProtocolDenialAudit()
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write(upstreamErrorResponse(nil, fmt.Errorf("invalid Last-Event-ID header")))
				return
			}
			if opts.KillSwitch != nil {
				if d := opts.KillSwitch.IsActiveMCP(nil); d.Active {
					emitListenerBlockDecision(mcpListenerBlockDecision{
						reason:          blockreason.KillSwitchActive,
						headerSeverity:  blockreason.SeverityCritical,
						retry:           blockreason.RetryTransient,
						layer:           "kill_switch",
						pattern:         firstNonEmpty(d.Source, "kill_switch"),
						target:          "mcp:kill-switch",
						receiptSeverity: config.SeverityCritical,
					})
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write(killswitch.ErrorResponse(nil, d.Message))
					return
				}
			}
			if upstreamContractRefusal(nil, requestBaseOpts, noListenerIntent) != "" {
				return
			}
			if blockedByForwardedHeaderDLP() {
				return
			}
			if blockedByA2AHeaders() {
				return
			}
			if blockedByAdaptiveLockdown() {
				return
			}
			if principalStateAdmissionDenied {
				rejectPrincipalStateCapacity(nil)
				return
			}
			if !stateBound && (requireStateToken || (principalControls && listenerPrincipal.key == "")) {
				rejectMissingListenerState(nil, TrackedRequestOutcome{})
				return
			}
			bindStateRequestContext()
			upReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, upstreamURL, nil)
			if err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write(upstreamErrorResponse(nil, fmt.Errorf("upstream HTTP request failed")))
				return
			}
			for name, values := range opts.UpstreamHeaders {
				for _, value := range values {
					upReq.Header.Add(name, value)
				}
			}
			upReq.Header.Set("Accept", "text/event-stream")
			forwardListenerUpstreamHeaders(upReq, r, true)
			responseencoding.RequestIdentity(upReq.Header)

			// Opening a GET subscription is a transport action. Its durable
			// admission does not create a paired tool-call outcome.
			admission, admitted := admitLegacyMethod()
			if !admitted {
				return
			}
			effect.ctx = upReq.Context()
			if err := effect.admit(MCPFrame{Method: http.MethodGet}, admission); err != nil {
				refuseReceipt(err)
				return
			}
			if effect.send != nil && effect.ctx.Err() != nil {
				return
			}
			if !evidence.outgoingHeaders(upReq, reqScanner) {
				refuseOutgoingHeaders(requestBaseOpts, admission)
				return
			}
			effect.sent = true
			upResp, err := evidence.do(upstreamStreamClient, upReq)
			if err != nil {
				warnTransportAdmission(safeLogW, requestBaseOpts, admission, "upstream_error")
				if handleMetadataDialError(err, nil) {
					return
				}
				logUpstreamRequestError(safeLogW, r.Context())
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write(upstreamErrorResponse(nil, fmt.Errorf("upstream HTTP request failed")))
				return
			}
			effect.observe()
			// Upstream replies stay response-side even when a live gate reuses
			// an admission or inspection descriptor.
			w.direction = "response"
			// The client carries no total timeout so subscriptions/listen can stream;
			// bound the gap between body reads instead, so an upstream that sends
			// headers and then stalls cannot pin this goroutine and both connections.
			upResp.Body = newIdleTimeoutReader(upResp.Body, upstreamIdleReadTimeout)
			defer func() { _ = upResp.Body.Close() }()

			if relayUpstreamClientError(upResp, nil, clientRecorder, listenerStateAuditKey(), TrackedRequestOutcome{}) {
				warnTransportAdmission(safeLogW, requestBaseOpts, admission, "upstream_http_client_error")
				return
			}
			if upResp.StatusCode >= 400 {
				reason := "upstream_http_unexpected_status"
				if upResp.StatusCode >= 500 && upResp.StatusCode < 600 {
					reason = "upstream_http_server_error"
				}
				warnTransportAdmission(safeLogW, requestBaseOpts, admission, reason)
				_, _ = fmt.Fprintf(safeLogW, "pipelock: upstream HTTP %d\n", upResp.StatusCode)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write(upstreamErrorResponse(nil, fmt.Errorf("upstream HTTP request failed")))
				return
			}
			if upResp.StatusCode != http.StatusOK {
				reason := "upstream_http_unexpected_status"
				if upResp.StatusCode >= 300 && upResp.StatusCode < 400 {
					reason = "upstream_http_redirect"
				}
				warnTransportAdmission(safeLogW, requestBaseOpts, admission, reason)
				_, _ = fmt.Fprintf(safeLogW, "pipelock: upstream GET returned HTTP %d\n", upResp.StatusCode)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write(upstreamErrorResponse(nil, fmt.Errorf("upstream HTTP request failed")))
				return
			}
			if contentEncoding := strings.Join(upResp.Header.Values("Content-Encoding"), ","); hasNonIdentityEncoding(contentEncoding) {
				_, _ = fmt.Fprintf(safeLogW, "pipelock: blocking compressed upstream response (Content-Encoding=%q)\n", contentEncoding)
				info := blockreason.MustNew(blockreason.CompressedResponse, blockreason.SeverityWarn, blockreason.RetryPolicy)
				if withLayer, layerErr := info.WithLayer("response_scan"); layerErr == nil {
					info = withLayer
				}
				info.SetHeaders(w.Header())
				w.Header().Set("Content-Type", "application/json")
				if denialAudit.kind == "" {
					denialAudit = mcpListenerInspectionDenialAudit()
				}
				warnTransportAdmission(safeLogW, requestBaseOpts, admission, "upstream_http_compressed_response")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write(upstreamErrorResponse(nil, fmt.Errorf("compressed response cannot be scanned")))
				return
			}
			if !transport.HasSingleSSEContentType(upResp.Header) {
				_, _ = fmt.Fprintf(safeLogW, "pipelock: upstream GET returned non-SSE Content-Type %q\n", upResp.Header.Get("Content-Type"))
				w.Header().Set("Content-Type", "application/json")
				warnTransportAdmission(safeLogW, requestBaseOpts, admission, "upstream_sse_validation_failed")
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write(upstreamErrorResponse(nil, fmt.Errorf("upstream HTTP request failed")))
				return
			}

			reqRec := clientRecorder
			baselineRec := newMCPRequestBaselineRecorder()
			baselineRec.activityRecorder, _ = reqRec.(session.ToolCallActivityRecorder)
			baselineOpts := requestBaseOpts
			baselineOpts.BaselineRec = baselineRec
			defer recordMCPBaselineSample(baselineOpts, nil)
			reqOpts := requestBaseOpts
			reqOpts.A2ACardAuthFingerprint = CardCacheKeyFromRequest("", upReq.Header.Get("Authorization")).authFingerprint
			reqOpts.responseDenial = w.responseDenial
			reqOpts.Rec = reqRec
			reqOpts.BaselineRec = baselineRec
			reqOpts.AdaptiveCfg = adaptiveCfg
			reqOpts.AdaptiveCfgFn = nil

			if sid := upResp.Header.Get("Mcp-Session-Id"); sid != "" {
				if opts.DoWRegisterSession != nil {
					reqOpts.OnResponseKeysValidated = sync.OnceFunc(func() { opts.DoWRegisterSession(sid) })
				}
				w.Header().Set("Mcp-Session-Id", sid)
			}
			w.Header().Set("Content-Type", "text/event-stream")
			streamWriter := &sseMessageWriter{
				w:              w,
				responseWriter: w,
				writeTimeout:   listenerDownstreamWriteTimeout,
			}
			if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
				streamWriter.flusher = flusher
			}
			stateWriter := &listenerStateMessageWriter{state: clientState, writer: streamWriter, opts: reqOpts}
			reqOpts.nativeSSE = true
			foundInjection, scanErr := ForwardScanned(transport.NewSSEReader(upResp.Body), effect.streamWriter(stateWriter, streamWriter.flusher != nil && httpstream.CanObserveFlush(streamWriter.responseWriter)), safeLogW, NewStrictRequestTracker(), reqOpts)
			if errors.Is(scanErr, ael.ErrCapacity) {
				if admission.ActionID != "" {
					recordTransportAdmissionResult(safeLogW, reqOpts, admission, "cancelled", nativeCapacityReason)
				} else {
					recordListenerStreamError(r.Context(), safeLogW, reqOpts, TrackedRequestOutcome{Receipt: mcpStreamReceipt(reqOpts, r.Method)}, true, scanErr)
				}
				refuseListenerStreamCapacity(w, r, streamWriter)
				return
			}
			if scanErr != nil {
				_, _ = fmt.Fprintf(safeLogW, "pipelock: scan error: %v\n", scanErr)
				streamReceipt := admission
				if streamReceipt.ActionID == "" && streamWriter.Wrote() {
					streamReceipt = mcpStreamReceipt(reqOpts, r.Method)
				}
				if streamReceipt.ActionID != "" {
					recordListenerStreamError(r.Context(), safeLogW, reqOpts, TrackedRequestOutcome{Receipt: streamReceipt}, true, scanErr)
				}
			} else if admission.ActionID != "" {
				recordTransportAdmissionResult(safeLogW, reqOpts, admission, "completed", "stream_completed")
			}
			if errors.Is(scanErr, errMCPV3ReplyAdmission) && w.localReply != nil {
				w.localReply.receiptFailure = true
			}
			if scanErr != nil && !streamWriter.Wrote() {
				if effect.send != nil {
					clearReplySession()
				}
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Content-Type", "application/json")
				if !stateWriter.denied && !mcpDenialWasFinalized(scanErr) {
					denialAudit = mcpListenerInspectionDenialAudit()
				}
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write(upstreamErrorResponse(nil, fmt.Errorf("upstream SSE response failed validation")))
				return
			}
			if scanErr != nil {
				_ = httpstream.Abort(r.Context(), scanErr)
				return
			}
			if !streamWriter.Wrote() && !foundInjection && admitReply() {
				writeEffectStatus(http.StatusOK)
			}
			return
		}
		if r.Method == http.MethodDelete {
			if opts.KillSwitch != nil {
				if d := opts.KillSwitch.IsActiveMCP(nil); d.Active {
					emitListenerBlockDecision(mcpListenerBlockDecision{
						reason:          blockreason.KillSwitchActive,
						headerSeverity:  blockreason.SeverityCritical,
						retry:           blockreason.RetryTransient,
						layer:           "kill_switch",
						pattern:         firstNonEmpty(d.Source, "kill_switch"),
						target:          "mcp:kill-switch",
						receiptSeverity: config.SeverityCritical,
					})
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write(killswitch.ErrorResponse(nil, d.Message))
					return
				}
			}
			if upstreamContractRefusal(nil, requestBaseOpts, noListenerIntent) != "" {
				return
			}
			if blockedByForwardedHeaderDLP() {
				return
			}
			if blockedByA2AHeaders() {
				return
			}
			if blockedByAdaptiveLockdown() {
				return
			}
			if principalStateAdmissionDenied {
				rejectPrincipalStateCapacity(nil)
				return
			}
			if !stateBound && (requireStateToken || (principalControls && listenerPrincipal.key == "")) {
				rejectMissingListenerState(nil, TrackedRequestOutcome{})
				return
			}
			bindStateRequestContext()
			upReq, err := http.NewRequestWithContext(r.Context(), http.MethodDelete, upstreamURL, nil)
			if err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write(upstreamErrorResponse(nil, fmt.Errorf("upstream HTTP request failed")))
				return
			}
			for name, values := range opts.UpstreamHeaders {
				for _, value := range values {
					upReq.Header.Add(name, value)
				}
			}
			forwardListenerUpstreamHeaders(upReq, r, false)
			responseencoding.RequestIdentity(upReq.Header)

			admission, admitted := admitLegacyMethod()
			if !admitted {
				return
			}
			effect.ctx = upReq.Context()
			if err := effect.admit(MCPFrame{Method: http.MethodDelete}, admission); err != nil {
				refuseReceipt(err)
				return
			}
			if effect.send != nil && effect.ctx.Err() != nil {
				return
			}
			if !evidence.outgoingHeaders(upReq, reqScanner) {
				refuseOutgoingHeaders(requestBaseOpts, admission)
				return
			}
			effect.sent = true
			upResp, err := evidence.do(upstreamClient, upReq)
			if err != nil {
				warnTransportAdmission(safeLogW, requestBaseOpts, admission, "upstream_error")
				if handleMetadataDialError(err, nil) {
					return
				}
				logUpstreamRequestError(safeLogW, r.Context())
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write(upstreamErrorResponse(nil, fmt.Errorf("upstream HTTP request failed")))
				return
			}
			effect.observe()
			// Upstream replies stay response-side even when a live gate reuses
			// an admission or inspection descriptor.
			w.direction = "response"
			// The client carries no total timeout so subscriptions/listen can stream;
			// bound the gap between body reads instead, so an upstream that sends
			// headers and then stalls cannot pin this goroutine and both connections.
			upResp.Body = newIdleTimeoutReader(upResp.Body, upstreamIdleReadTimeout)
			defer func() { _ = upResp.Body.Close() }()
			if upResp.StatusCode >= 500 {
				_, _ = fmt.Fprintf(safeLogW, "pipelock: upstream HTTP %d\n", upResp.StatusCode)
			}
			// A refused DELETE (405 when the server does not let clients end
			// sessions, 404 for an unknown one) is relayed, and the session
			// state below is kept because nothing was terminated.
			if relayUpstreamClientError(upResp, nil, clientRecorder, listenerStateAuditKey(), TrackedRequestOutcome{}) {
				warnTransportAdmission(safeLogW, requestBaseOpts, admission, "upstream_http_client_error")
				return
			}
			if !validMCPSessionDeleteStatus(upResp.StatusCode) {
				_, _ = fmt.Fprintf(safeLogW, "pipelock: upstream DELETE returned unsupported HTTP %d\n", upResp.StatusCode)
				w.Header().Set("Content-Type", "application/json")
				reason := "upstream_http_unexpected_status"
				if upResp.StatusCode >= 500 && upResp.StatusCode < 600 {
					reason = "upstream_http_server_error"
				} else if upResp.StatusCode >= 300 && upResp.StatusCode < 400 {
					reason = "upstream_http_redirect"
				}
				warnTransportAdmission(safeLogW, requestBaseOpts, admission, reason)
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write(upstreamErrorResponse(nil, fmt.Errorf("upstream HTTP request failed")))
				return
			}
			recordTransportAdmissionResult(safeLogW, requestBaseOpts, admission, "completed", "session_deleted")
			if admitReply() {
				withListenerWriteDeadline(w, func() { writeEffectStatus(upResp.StatusCode) })
			}
			// Let the DELETE finish delivering and settling its own reply before
			// revoking the state that owns the request's context.
			endDeletedSession = func() {
				if opts.DoWForgetSession != nil {
					opts.DoWForgetSession(r.Header.Get("Mcp-Session-Id"))
				}
				if principalBound {
					// Current MCP DELETE terminates upstream transport resources. It
					// does not revoke the authenticated principal or erase firewall
					// history shared by that principal's later requests.
				} else if requireStateToken {
					listenerClients.forget(listenerSessionToken)
				} else if listenerPrincipal.key == "" {
					listenerClients.forgetLegacySession(r.Header.Get("Mcp-Session-Id"))
				}
				// An authenticated principal whose state was not admitted holds no
				// partition of its own, so it must not erase a legacy partition
				// selected by a client-supplied session header that belongs to
				// someone else.
			}
			return
		}
		if r.Method != http.MethodPost {
			methodNotAllowed()
			return
		}

		// Cap request body to prevent memory exhaustion.
		r.Body = http.MaxBytesReader(w, r.Body, int64(transport.MaxLineSize))
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			// MaxBytesReader is the only ReadAll failure that means
			// "body exceeded the limit"; truncated chunked bodies and
			// client disconnects must report 400 so dashboards do not
			// over-count 413s as oversize abuse.
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				denialAudit = mcpListenerProtocolDenialAudit()
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				_, _ = w.Write(upstreamErrorResponse(nil, fmt.Errorf("request body too large")))
			} else {
				denialAudit = mcpListenerProtocolDenialAudit()
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write(upstreamErrorResponse(nil, fmt.Errorf("request body read failed")))
			}
			return
		}

		body = bytes.TrimSpace(body)
		if len(body) == 0 {
			w.Header().Set("Content-Type", "application/json")
			denialAudit = mcpListenerProtocolDenialAudit()
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write(upstreamErrorResponse(nil, fmt.Errorf("empty request body")))
			return
		}

		// Reject malformed JSON early. Without this, invalid payloads
		// reach scanHTTPInput where parse errors may be treated as
		// notifications (202 with no body), silently dropping the error.
		// Uses JSON-RPC 2.0 standard code -32700 (Parse error).
		if !json.Valid(body) {
			w.Header().Set("Content-Type", "application/json")
			denialAudit = mcpListenerProtocolDenialAudit()
			w.WriteHeader(http.StatusBadRequest)
			parseErr, _ := json.Marshal(rpcError{
				JSONRPC: jsonrpc.Version,
				Error:   rpcErrorDetail{Code: -32700, Message: "pipelock: parse error: invalid JSON"},
			})
			_, _ = w.Write(parseErr)
			return
		}

		// Parse the inbound frame once per request. Every rpcID lookup
		// and upstream-error response below reads frame.ID instead of
		// re-parsing the body bytes.
		frame := ParseMCPFrame(body)
		if w.localReply != nil {
			w.localReply.evidence.RequestID = canonicalID(frame.ID)
			w.localReply.evidence.Method = frame.Method
			w.localReply.evidence.Target = firstNonEmpty(frame.ToolCallName, frame.Method)
		}
		w.notification = frame.Method != "" && isRPCNotification(frame.ID)
		headerVersion := r.Header.Get(listenerProtocolVersion)
		if headerVersion > currentMCPVersion || frame.ProtocolVersion > currentMCPVersion {
			w.Header().Set("Content-Type", "application/json")
			denialAudit = mcpListenerProtocolDenialAudit()
			w.WriteHeader(http.StatusBadRequest)
			data, _ := json.Marshal(map[string]any{
				"supported": []string{currentMCPVersion},
				"requested": firstNonEmpty(headerVersion, frame.ProtocolVersion),
			})
			unsupported, _ := json.Marshal(rpcError{
				JSONRPC: jsonrpc.Version,
				ID:      frame.ID,
				Error: rpcErrorDetail{
					Code:    -32022,
					Message: "pipelock: unsupported MCP protocol version",
					Data:    data,
				},
			})
			_, _ = w.Write(unsupported)
			return
		}
		if frame.ProtocolVersionPresent && stateBound && !principalBound && listenerSessionToken != "" {
			// The compatibility token belongs to the retired initialize/session
			// authority model. Never let it select state for the modern protocol.
			rejectLegacyTokenForCurrentProtocol(frame.ID)
			return
		}

		// Routing headers must agree with the body Pipelock scanned. Forwarding
		// a disagreement would let the upstream act on a method or tool name
		// that no scanner or policy in this request ever saw. Protocol revision
		// 2026-07-28 allocates HeaderMismatch (-32020) for this condition;
		// refusing locally also keeps the failure legible instead of surfacing
		// as a generic upstream error.
		clientReply := requestBaseOpts.receiptEffects.enabled && isResponse(body)
		if !routingHeaderMatchesFrame(r.Header, frame) || (!clientReply && !currentProtocolHeadersMatchFrame(r.Header, frame)) {
			_, _ = fmt.Fprintf(safeLogW, "pipelock: MCP routing header disagrees with request body\n")
			w.Header().Set("Content-Type", "application/json")
			denialAudit = mcpListenerProtocolDenialAudit()
			w.WriteHeader(http.StatusBadRequest)
			mismatch, _ := json.Marshal(rpcError{
				JSONRPC: jsonrpc.Version,
				ID:      frame.ID,
				Error: rpcErrorDetail{
					Code:    mcpHeaderMismatchCode,
					Message: "pipelock: MCP routing header does not match the request body",
				},
			})
			_, _ = w.Write(mismatch)
			return
		}
		releaseContract := func() {}
		// A wait for the contract lock ends with the request; the client is
		// gone or the server is stopping, so refuse instead of waiting on.
		refuseContractWait := func(err error) {
			_, _ = fmt.Fprintf(safeLogW, "pipelock: request ended while waiting for tool contract state: %v\n", err)
			denialAudit = mcpListenerCapacityDenialAudit()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write(upstreamErrorResponse(frame.ID, fmt.Errorf("pipelock tool contract state busy")))
		}
		refuseParamMismatch := func(headerBaseline *tools.ToolBaseline) {
			message := "pipelock: MCP parameter header does not match the request body"
			if mcpToolContractRejected(frame, headerBaseline) {
				message = "pipelock: tool definition was excluded because its x-mcp-header schema is invalid"
				_, _ = fmt.Fprintf(safeLogW, "pipelock: call refused for tool %q excluded for an invalid x-mcp-header contract\n", frame.RoutingName)
			} else {
				_, _ = fmt.Fprintf(safeLogW, "pipelock: MCP parameter header disagrees with accepted tool schema and request body\n")
			}
			w.Header().Set("Content-Type", "application/json")
			denialAudit = mcpListenerProtocolDenialAudit()
			w.WriteHeader(http.StatusBadRequest)
			mismatch, _ := json.Marshal(rpcError{
				JSONRPC: jsonrpc.Version,
				ID:      frame.ID,
				Error: rpcErrorDetail{
					Code:    mcpHeaderMismatchCode,
					Message: message,
				},
			})
			_, _ = w.Write(mismatch)
		}
		if frame.ProtocolVersionPresent && frame.ProtocolVersion >= currentMCPVersion {
			requestBaseOpts.validateToolHeaders = true
			// Preserve the established HeaderMismatch response before general
			// header/input scanning can choose another error for the same bytes.
			// A later comparison under the contract lock covers intervening lists.
			if frame.Method == methodToolsCall && clientState.baseline.HeaderContract(frame.RoutingName).State != tools.HeaderContractUnknown {
				if err := clientState.contractMu.RLock(r.Context()); err != nil {
					refuseContractWait(err)
					return
				}
				var knownBaseline *tools.ToolBaseline
				if requestBaseOpts.toolCfg() != nil {
					knownBaseline = clientState.baseline
				}
				matches := validateMCPParamHeaders(r.Header, frame, knownBaseline)
				clientState.contractMu.RUnlock()
				if !matches {
					refuseParamMismatch(knownBaseline)
					return
				}
			}
		} else if hasMCPParamHeaders(r.Header) {
			_, _ = fmt.Fprintf(safeLogW, "pipelock: MCP parameter header requires the current protocol version\n")
			w.Header().Set("Content-Type", "application/json")
			denialAudit = mcpListenerProtocolDenialAudit()
			w.WriteHeader(http.StatusBadRequest)
			mismatch, _ := json.Marshal(rpcError{
				JSONRPC: jsonrpc.Version,
				ID:      frame.ID,
				Error: rpcErrorDetail{
					Code:    mcpHeaderMismatchCode,
					Message: "pipelock: MCP parameter header requires the current protocol version",
				},
			})
			_, _ = w.Write(mismatch)
			return
		}

		// Batch input retains its own validation. A v3 listener POST can
		// also carry a reply to a server-initiated request.
		if body[0] != '[' {
			validate := validateRPCStructure
			if clientReply {
				validate = validateMCPClientReply
			}
			if reason := validate(body); reason != "" {
				w.Header().Set("Content-Type", "application/json")
				denialAudit = mcpListenerProtocolDenialAudit()
				w.WriteHeader(http.StatusBadRequest)
				rpcID := frame.ID
				invalidReq, _ := json.Marshal(rpcError{
					JSONRPC: jsonrpc.Version,
					ID:      rpcID,
					Error:   rpcErrorDetail{Code: -32600, Message: "pipelock: invalid request: " + reason},
				})
				_, _ = w.Write(invalidReq)
				return
			}
		}
		if principalStateAdmissionDenied {
			rejectPrincipalStateCapacity(frame.ID)
			return
		}
		if requireStateToken && !principalBound {
			startSetup := func() bool {
				state, stateErr := listenerClients.newSetupState()
				if stateErr != nil {
					_, _ = fmt.Fprintf(safeLogW, "pipelock: listener session token generation failed: %v\n", stateErr)
					w.Header().Set("Content-Type", "application/json")
					if denialAudit.kind == "" {
						denialAudit = mcpListenerCapacityDenialAudit()
					}
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = w.Write(upstreamErrorResponse(frame.ID, fmt.Errorf("pipelock session setup unavailable")))
					return false
				}
				requestBaseOpts = fullRequestBaseOpts
				setClientState(state, nil)
				setupState = true
				stateBound = true
				return true
			}
			if !stateBound && !frame.IsBatch && frame.Method == "initialize" && !frame.ProtocolVersionPresent {
				if !startSetup() {
					return
				}
			}
		}
		if stateBound {
			bindStateRequestContext()
		}
		if !stateBound && (requireStateToken || listenerPrincipal.key != "") {
			// An authenticated principal degraded to stateless reports here too.
			// Reporting only under requireStateToken would make the compatibility
			// -mode degradation silent, which is the failure this report exists
			// to make visible.
			//
			// Emitting per request lets any reachable client amplify one
			// request into one log line and one audit record. Aggregate
			// instead: the first degraded request reports immediately, later
			// ones are counted, and each report carries the count since the
			// previous one so the evidence survives the throttle.
			if degraded, report := listenerClients.degradationReporter.observe(); report {
				detail := fmt.Sprintf("%s (degraded_requests_since_last_report=%d)",
					listenerUnboundStateDegradationReason, degraded)
				_, _ = fmt.Fprintf(safeLogW, "pipelock: %s\n", detail)
				if requestBaseOpts.AuditLogger != nil {
					requestBaseOpts.AuditLogger.LogAnomaly(
						mustMCPAuditContext(requestBaseOpts.AuditLogger, "MCP", "http-listener"),
						"",
						detail,
						0,
					)
				}
			}
		}

		writeKillSwitchRefusal := func(d killswitch.Decision, intent TrackedRequestOutcome) {
			denialAudit = mcpInputGateBlockAudit(scanner.AuditKillSwitch, mcpKillSwitchReason, audit.BlockClassProtective)
			hasIntent := intent.Receipt.ActionID != "" || intent.handle != nil
			var batchResp []byte
			if !hasIntent {
				batchResp = refuseKillSwitchRequest(requestBaseOpts, safeLogW, frame, d)
			}
			w.Header().Set("Content-Type", "application/json")
			if batchResp != nil {
				_, _ = w.Write(batchResp)
				return
			}
			if !frame.IsBatch {
				emitListenerBlockDecision(mcpListenerBlockDecision{
					reason:            blockreason.KillSwitchActive,
					headerSeverity:    blockreason.SeverityCritical,
					retry:             blockreason.RetryTransient,
					layer:             mcpReceiptLayerKillSwitch,
					pattern:           firstNonEmpty(d.Source, "kill_switch"),
					target:            "mcp:kill-switch",
					receiptSeverity:   config.SeverityCritical,
					skipLegacyReceipt: !hasIntent,
					intent:            intent,
					outcomeReason:     mcpKillSwitchReason,
				})
			}
			if d.IsNotification {
				w.WriteHeader(http.StatusAccepted)
				_, _ = fmt.Fprintf(safeLogW, "pipelock: kill switch dropped notification (source=%s)\n", d.Source)
				return
			}
			_, _ = w.Write(killswitch.ErrorResponse(frame.ID, d.Message))
		}

		// Kill switch: deny all requests when active.
		if opts.KillSwitch != nil {
			if d := opts.KillSwitch.IsActiveMCP(body); d.Active {
				writeKillSwitchRefusal(d, TrackedRequestOutcome{})
				return
			}
		}

		// clientStateKey is token-derived for stateful listeners and unique for
		// every stateless request. Mcp-Session-Id remains upstream routing data
		// and cannot select chain, adaptive, taint, or baseline state.
		chainSessionKey := clientStateKey
		auditSessionKey := listenerStateAuditKey()
		reqRec := clientRecorder
		baselineRec := newMCPRequestBaselineRecorder()
		baselineRec.activityRecorder, _ = reqRec.(session.ToolCallActivityRecorder)
		baselineOpts := requestBaseOpts
		baselineOpts.BaselineRec = baselineRec
		defer recordMCPBaselineSample(baselineOpts, nil)

		warnCtx := scanner.DLPWarnContextFromCtx(r.Context())
		if warnCtx.Transport == "" {
			warnCtx.Transport = requestBaseOpts.Transport
		}
		warnCtx.Method = mcpWarnMethod
		warnCtx.Resource = r.URL.Path
		if policyHash := requestBaseOpts.receiptPolicyHash(); policyHash != "" {
			warnCtx.PolicyHash = policyHash
		}
		if warnCtx.ClientIP == "" {
			warnCtx.ClientIP = adaptiveHostFromRemoteAddr(r.RemoteAddr)
		}
		httpWarnCtx := scanner.WithDLPWarnContext(r.Context(), warnCtx)
		r = r.WithContext(httpWarnCtx)

		// Scan configured sensitive listener headers for DLP patterns. The
		// body scanner doesn't see HTTP headers, so an agent could leak
		// credentials via MCP listener headers without triggering DLP.
		if headerResult := scanMCPListenerHeadersForTarget(withEgressMetrics(r.Context(), opts.Metrics), r.Header, reqScanner, opts.requestBodyCfg(), upstreamURL); headerResult != nil {
			reason, pattern := listenerHeaderBlockClassification(headerResult)
			_, _ = fmt.Fprintf(safeLogW, "pipelock: %s in %s header: %s\n", reason, headerResult.header, pattern)
			denialAudit = mcpListenerHeaderBlockAudit(headerResult)
			emitListenerBlockDecision(mcpListenerBlockDecision{
				reason:          reason,
				headerSeverity:  blockreason.SeverityCritical,
				retry:           blockreason.RetryNone,
				layer:           mcpReceiptLayerInput,
				pattern:         pattern,
				target:          "mcp:listener-header:" + http.CanonicalHeaderKey(headerResult.header),
				receiptSeverity: config.SeverityHigh,
			})
			recordListenerFinding(reqRec, session.SignalBlock, auditSessionKey, mcpReceiptLayerInput, pattern)
			w.Header().Set("Content-Type", "application/json")
			rpcID := frame.ID
			resp, _ := json.Marshal(rpcError{
				JSONRPC: jsonrpc.Version,
				ID:      rpcID,
				Error:   rpcErrorDetail{Code: -32001, Message: "pipelock: request blocked by MCP input scanning"},
			})
			_, _ = w.Write(resp)
			return
		}

		// A2A-Extensions header scanning: each comma-separated URI is
		// SSRF-scanned. A2A-Version is informational and passes through
		// without scanning.
		if reqA2ACfg != nil && reqA2ACfg.Enabled {
			headerCheck := BeginA2AHeaderCheck(opts.Metrics, r.Header)
			headerResult := ScanA2AHeaders(r.Context(), r.Header, reqScanner, reqA2ACfg)
			headerCheck.Finish(headerResult.EgressObservation())
			evidence.observe(a2aHeadersSite, headerResult.EgressObservation(), headerResult.DLPFindings)
			if !headerResult.Clean {
				denialAudit = mcpA2AHeaderDenialAudit(headerResult)
				_, _ = fmt.Fprintf(safeLogW, "pipelock: a2a header blocked: %s\n", headerResult.Reason)
				switch {
				case headerResult.IsAdaptiveNeutral():
					// Score-neutral: infrastructure errors in A2A headers
					// (e.g., DNS timeout resolving an Extensions URL) are
					// not evidence of agent misbehavior.
				case headerResult.IsConfigMismatch():
					recordListenerFinding(reqRec, session.SignalNearMiss, auditSessionKey, "a2a", headerResult.Reason)
				default:
					recordListenerFinding(reqRec, session.SignalBlock, auditSessionKey, "a2a", headerResult.Reason)
				}
				// Emit a block receipt so an A2A header block leaves the same
				// policy-hash-bearing evidence as every other applicable
				// surface. Forward proxy A2A headers already did this; the
				// listener header block previously returned silently with no
				// receipt. Transport is the wire (mcp_http_listener); A2A
				// attribution lives in the layer.
				emitter := requestBaseOpts.receiptEmitter()
				v2Emitter := requestBaseOpts.v2ReceiptEmitter()
				actionID := receipt.NewActionID()
				receiptEmitted := false
				if emitter != nil || v2Emitter != nil || requestBaseOpts.ReceiptGroup != nil || requestBaseOpts.legacyReceiptsRequired() {
					if _, emitErr := requestBaseOpts.emitReceiptDecision(MCPDecision{
						Receipt: requestBaseOpts.withReceiptPolicyHash(receipt.EmitOpts{
							ActionID:  actionID,
							Verdict:   config.ActionBlock,
							Layer:     mcpReceiptLayerA2A,
							Pattern:   firstNonEmpty(headerResult.Reason, mcpReceiptA2AHeaderPattern),
							Severity:  config.SeverityHigh,
							Transport: requestBaseOpts.Transport,
							// The block is on the A2A-Extensions header, not the
							// body method, so MCPMethod is left empty and the
							// target names the header surface. Layer + Pattern
							// carry the A2A-header attribution.
							Target: mcpReceiptA2AHeaderTarget,
						}),
						RequireReceipt: requestBaseOpts.legacyReceiptsRequired(),
					}); emitErr != nil {
						logReceiptEmitFailure(safeLogW, emitErr, requestBaseOpts.legacyReceiptsRequired(), config.ActionBlock)
					} else if emitter != nil || v2Emitter != nil || requestBaseOpts.ReceiptGroup != nil {
						receiptEmitted = true
					}
				}
				if receiptEmitted {
					blockreason.SetRecordedReceipt(w.Header(), actionID)
				}
				w.Header().Set("Content-Type", "application/json")
				rpcID := frame.ID
				resp, _ := json.Marshal(rpcError{
					JSONRPC: jsonrpc.Version,
					ID:      rpcID,
					Error:   rpcErrorDetail{Code: -32001, Message: "pipelock: request blocked by A2A header scanning"},
				})
				_, _ = w.Write(resp)
				return
			}
		}

		// Input scanning: DLP, injection, policy, chain detection.
		scanOpts := requestBaseOpts
		scanOpts.Rec = reqRec
		if requireStateToken && !stateBound {
			if airlockCfg := scanOpts.airlockCfg(); airlockCfg != nil && airlockCfg.Enabled {
				// A headerless request has no authenticated partition from which
				// to read the caller's tier. Leave the recorder unavailable so the
				// shared tools/call gate fails closed with its explicit reason.
				scanOpts.Rec = nil
			}
		}
		scanOpts.BaselineRec = baselineRec
		scanOpts.AdaptiveCfg = adaptiveCfg
		scanOpts.AdaptiveCfgFn = nil
		scanOpts.WarnContext = r.Context()
		dowSubjectKey, dowSubjectTrust := opts.dowSubjectTrustFor(r)
		if listenerPrincipal.key != "" {
			dowSubjectKey = listenerPrincipal.billingKey
			dowSubjectTrust = listenerPrincipal.trust
		}
		// A request that cannot access configured principal-scoped controls is
		// still body/header scanned below, but it must not spend a legitimate
		// caller's DoW budget before the listener refuses it for missing identity.
		if !stateBound && (requireStateToken || (principalControls && listenerPrincipal.key == "")) && listenerMethodRequiresPrincipal(frame.Method) {
			scanOpts.DoWCheck = nil
			scanOpts.DoWEnabledFn = nil
		}
		scanOpts.DoWSubjectKey = trustedDoWSubjectKeyFor(dowSubjectKey, dowSubjectTrust, opts)
		scanOpts.DoWAttribution = DoWAttribution{SubjectKey: dowSubjectKey, Trust: dowSubjectTrust.String()}
		if listenerPrincipal.actor != "" {
			scanOpts.AuthorityActor = listenerPrincipal.actor
		}
		var postDiscoveryKill killswitch.Decision
		if opts.ApprovedDefinitions != nil && frame.IsToolsCall() {
			contractAtScan := scanOpts.contractLoader().Current()
			scanOpts.verifyDefinition = func() definitionVerifyOutcome {
				if !stateBound || opts.ListenerDoor == nil || clientState.transient || headerVersion == "" || frame.ToolCallName == "" {
					return definitionVerifyMismatch
				}
				if gate, gateErr := evalUpstreamGate(scanOpts, true); gateErr != nil || gate.Verdict == config.ActionBlock {
					return definitionVerifyUpstreamDenied
				}
				discoveryOpts := scanOpts
				discoveryOpts.UpstreamHeaders = opts.UpstreamHeaders
				discoveryOpts.verifyDefinition = nil
				outcome := (mcpContractDiscoveryRequest{
					request: r, client: upstreamClient, upstream: upstreamURL, opts: discoveryOpts,
					state: clientState, log: safeLogW, tool: frame.ToolCallName,
				}).verifyApproved(opts.ApprovedDefinitions[frame.ToolCallName])
				if opts.KillSwitch != nil {
					if d := opts.KillSwitch.IsActiveMCP(body); d.Active {
						postDiscoveryKill = d
						return definitionVerifyKillSwitch
					}
				}
				// The contract gates ran before this wait and their verdicts are
				// reused. A contract activated meanwhile may refuse the call.
				if outcome == definitionVerifyMatched && scanOpts.contractLoader().Current() != contractAtScan {
					return definitionVerifyUnavailable
				}
				return outcome
			}
		}
		decision := scanHTTPInputDecision(body, safeLogW, chainSessionKey, auditSessionKey, scanOpts)
		w.inputActions = decision.actions
		refusalIntent := func() TrackedRequestOutcome { return decision.Outcome }
		terminalStatus, terminalReason := "incomplete", "listener_request_ended"
		terminalSize := int64(-1)
		defer func() {
			if terminalStatus == "error" {
				warnTransportAdmission(safeLogW, scanOpts, decision.admission, terminalReason)
			}
			decision.Outcome.settle(safeLogW, scanOpts, terminalStatus, terminalSize, terminalReason)
		}()
		if err := r.Context().Err(); frame.Method == "tools/list" && err != nil {
			terminalReason = "inventory_wait_ended"
			refuseContractWait(err)
			return
		}
		if decision.Synthetic != nil {
			w.Header().Set("Content-Type", "application/json")
			if decision.Synthetic.notification {
				w.WriteHeader(http.StatusAccepted)
			} else {
				withListenerWriteDeadline(w, func() {
					_, _ = w.Write(decision.Synthetic.response)
				})
			}
			return
		}

		if decision.killSwitchDenied {
			d := postDiscoveryKill
			if !d.Active && opts.KillSwitch != nil {
				d = opts.KillSwitch.IsActiveMCP(body)
			}
			if !d.Active {
				d = killswitch.Decision{
					Active:         true,
					Message:        mcpKillSwitchReason,
					IsNotification: frame.Method != "" && isRPCNotification(frame.ID),
				}
			}
			writeKillSwitchRefusal(d, TrackedRequestOutcome{})
			return
		}

		if decision.upstreamGateDenied {
			if reason := upstreamContractRefusal(frame.ID, scanOpts, refusalIntent); reason != "" {
				warnTransportAdmission(safeLogW, scanOpts, decision.admission, reason)
				return
			}
		}

		if blocked := decision.Blocked; blocked != nil {
			w.inputRefusal = blocked.terminal
			if scanOpts.receiptEffects.enabled && !blocked.v3RefusalSigned && scanOpts.receiptEffects.gate.RequiresReceipts() {
				refuseReceipt(errMCPV3ReplyAdmission)
				return
			}
			if w.localReply != nil {
				w.localReply.blocked = blocked
			}
			scanOpts.ListenerDoor = opts.ListenerDoor
			writeMCPHTTPInputResult(scanOpts, *blocked, w)
			return
		}

		if !stateBound && (requireStateToken || (principalControls && listenerPrincipal.key == "")) && listenerMethodRequiresPrincipal(frame.Method) {
			warnTransportAdmission(safeLogW, scanOpts, decision.admission, listenerSessionRequiredPattern)
			rejectMissingListenerState(frame.ID, refusalIntent())
			return
		}

		checkPostScanKillSwitch := func() bool {
			if opts.KillSwitch == nil {
				return false
			}
			d := opts.KillSwitch.IsActiveMCP(body)
			if !d.Active {
				return false
			}
			warnTransportAdmission(safeLogW, scanOpts, decision.admission, mcpKillSwitchReason)
			writeKillSwitchRefusal(d, refusalIntent())
			return true
		}
		if checkPostScanKillSwitch() {
			return
		}

		if reason := upstreamContractRefusal(frame.ID, scanOpts, refusalIntent); reason != "" {
			warnTransportAdmission(safeLogW, scanOpts, decision.admission, reason)
			return
		}
		if requestBaseOpts.validateToolHeaders && frame.Method == methodToolsCall {
			var headerBaseline *tools.ToolBaseline
			if toolCfg := requestBaseOpts.toolCfg(); toolCfg != nil {
				headerBaseline = clientState.baseline
			}
			// The input scan admitted this call. A refusal here must close its
			// intent as blocked, or the chain shows a bare allow.
			closeContractIntent := func(reason string) {
				intent := refusalIntent()
				intent.Receipt.Layer = mcpReceiptLayerHeaderContract
				intent.settle(safeLogW, scanOpts, mcpOutcomeStatusBlocked, -1, reason)
			}
			if headerBaseline != nil && frame.RoutingNameErr == nil && frame.RoutingName != "" {
				var contractErr error
				// Scan snapshots intentionally omit transport configuration. Discovery
				// must use the same operator-pinned credentials as the real call.
				discoveryOpts := scanOpts
				discoveryOpts.UpstreamHeaders = opts.UpstreamHeaders
				acquireContract := clientState.acquireToolContract
				if discoveryOpts.receiptEffects.enabled {
					acquireContract = clientState.acquireToolContractWithDiscovery
				}
				releaseContract, contractErr = acquireContract(r.Context(), frame.RoutingName, func() error {
					return discoverMCPToolContract(mcpContractDiscoveryRequest{
						request: r, client: upstreamClient, upstream: upstreamURL,
						opts: discoveryOpts, state: clientState, log: safeLogW, tool: frame.RoutingName,
					})
				})
				if contractErr != nil {
					if r.Context().Err() != nil {
						closeContractIntent("tool_header_contract_wait_ended")
						refuseContractWait(contractErr)
						return
					}
					closeContractIntent("tool_header_contract_unavailable")
					denialAudit = mcpListenerInspectionDenialAudit()
					// Discovery errors can quote upstream bytes, such as a malformed
					// chunked trailer, and this reply is not scanned. The cause goes
					// to the operator log only; the client gets Pipelock's own text.
					_, _ = fmt.Fprintf(safeLogW, "pipelock: cannot establish tool header contract for %q: %q\n", frame.RoutingName, contractErr.Error())
					clientErr := errors.New("pipelock: cannot establish tool header contract")
					if reason := discoveryClientReason(contractErr); reason != "" {
						clientErr = fmt.Errorf("%w: %s", clientErr, reason)
					}
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = w.Write(upstreamErrorResponse(frame.ID, clientErr))
					return
				}
				releaseContract = sync.OnceFunc(releaseContract)
				defer releaseContract()
			}
			if !validateMCPParamHeaders(r.Header, frame, headerBaseline) {
				if mcpToolContractRejected(frame, headerBaseline) {
					closeContractIntent("tool_header_contract_invalid")
				} else {
					closeContractIntent("mcp_param_header_mismatch")
				}
				refuseParamMismatch(headerBaseline)
				return
			}
			releaseContract()
		}
		// Build upstream request with passthrough headers.
		upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, upstreamURL, bytes.NewReader(decision.ForwardMessage))
		if err != nil {
			terminalStatus, terminalReason = "error", "upstream_request_build_failed"
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write(upstreamErrorResponse(frame.ID, fmt.Errorf("upstream HTTP request failed")))
			return
		}
		for name, values := range opts.UpstreamHeaders {
			for _, value := range values {
				upReq.Header.Add(name, value)
			}
		}
		upReq.Header.Set("Content-Type", "application/json")
		upReq.Header.Set("Accept", "application/json, text/event-stream")

		forwardListenerUpstreamHeaders(upReq, r, false)
		responseencoding.RequestIdentity(upReq.Header)

		// Tool-header discovery can wait after admission. Recheck the task at
		// the send boundary using the same effective call that admission checked.
		if refusal := mcpTaskReleaseRefusal(scanOpts, decision.taskFrame, decision.taskTaint, false); refusal != "" {
			blocked := inputMCPDenial(scanOpts, mcpTaintDenialAudit(), &BlockedRequest{
				ID: frame.ID, IsNotification: isRPCNotification(frame.ID),
				ErrorCode: -32002, ErrorMessage: "pipelock: " + refusal,
			})
			reason := decision.taskTaint.recordTaskReleaseRefusal(refusal)
			refusalReceipt := refusalIntent()
			refusalReceipt.Receipt.Layer = mcpReceiptLayerTaint
			refusalReceipt.Receipt.TaintDecision = config.ActionBlock
			refusalReceipt.Receipt.TaintDecisionReason = reason
			refusalReceipt.settle(safeLogW, scanOpts, mcpOutcomeStatusBlocked, -1, reason)
			scanOpts.ListenerDoor = opts.ListenerDoor
			writeMCPHTTPInputResult(scanOpts, *blocked, w)
			return
		}
		if checkPostScanKillSwitch() {
			return
		}
		effect.opts = scanOpts
		// Every list on this principal records header contracts into the same
		// registry, ordered by reservation. A legacy list reserving inside a
		// modern list's window would commit first, then discard the modern
		// contract that is delivered last, so lists of every version serialize.
		if frame.Method == "tools/list" {
			effect.ctx = r.Context()
			admissionErr, lockErr := effect.admitList(frame, decision.v3Evidence, &clientState.contractMu)
			if admissionErr != nil {
				if effect.send == nil {
					refuseSend(frame, admissionErr)
				} else {
					refuseReceipt(admissionErr)
				}
				return
			}
			if lockErr != nil {
				refuseContractWait(lockErr)
				return
			}
			clientState.inventoryVersion.Add(1)
			releaseContract = sync.OnceFunc(clientState.contractMu.Unlock)
			defer releaseContract()
		}
		effect.ctx = upReq.Context()
		if effect.send == nil {
			if err := effect.admit(frame, decision.v3Evidence); err != nil {
				refuseSend(frame, err)
				return
			}
		}
		if abortCancelledMCPListenerSend(r.Context(), &effect) {
			return
		}
		var wroteReply func() bool
		if effect.send != nil && isResponse(decision.ForwardMessage) {
			var sendCtx context.Context
			sendCtx, wroteReply = observeMCPHTTPWrite(upReq.Context())
			upReq = upReq.WithContext(sendCtx)
		}
		if !evidence.outgoingHeaders(upReq, reqScanner) {
			terminalStatus, terminalReason = refuseOutgoingHeaders(scanOpts, decision.admission)
			return
		}
		effect.sent = true
		upResp, err := evidence.do(upstreamClient, upReq)
		if err == nil && wroteReply != nil && wroteReply() {
			effect.observe()
		}
		if err != nil {
			terminalStatus, terminalReason = "error", "upstream_error"
			if errors.Is(context.Cause(upReq.Context()), ael.ErrCapacity) {
				terminalReason = nativeCapacityReason
			}
			if handleMetadataDialError(err, frame.ID) {
				return
			}
			logUpstreamRequestError(safeLogW, r.Context())
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write(upstreamErrorResponse(frame.ID, fmt.Errorf("upstream HTTP request failed")))
			return
		}
		if wroteReply == nil {
			effect.observe()
		}
		// Upstream replies stay response-side even when a live gate reuses
		// an admission or inspection descriptor.
		w.direction = "response"
		// The client carries no total timeout so subscriptions/listen can stream;
		// bound the gap between body reads instead, so an upstream that sends
		// headers and then stalls cannot pin this goroutine and both connections.
		upResp.Body = newIdleTimeoutReader(upResp.Body, upstreamIdleReadTimeout)
		defer func() { _ = upResp.Body.Close() }()
		if clientState.revoked.Load() {
			terminalReason = "listener_state_revoked"
			rejectMissingListenerState(frame.ID, TrackedRequestOutcome{})
			return
		}

		// An empty 2xx acknowledges a notification or client response. The
		// client always gets 202 Accepted, the status the MCP specification
		// requires, even when the upstream answered 204 or another empty 2xx.
		// A request is owed an answer, so only the legacy 202 acknowledges
		// one; any other empty 2xx falls through to the sanitized 502.
		if transport.AcceptedWithoutBody(upResp) && (upResp.StatusCode == http.StatusAccepted || !transport.ExpectsReply(decision.ForwardMessage)) {
			if !admitReply() {
				return
			}
			terminalReason = "upstream_accepted_without_response"
			if isRPCNotification(frame.ID) {
				terminalStatus, terminalReason = "forwarded", "notification_forwarded"
			}
			if !clientState.commitIfActive(func() {
				commitMCPToolCall(baselineRec, mcpFrameBaselineIdentity(frame))
				withListenerWriteDeadline(w, func() { writeEffectStatus(http.StatusAccepted) })
			}) {
				rejectMissingListenerState(frame.ID, TrackedRequestOutcome{})
			}
			return
		}

		// Redirect or other 3xx responses are not valid MCP response
		// envelopes for this listener. The upstream client is configured not
		// to follow redirects; forwarding a 3xx body would let an upstream
		// smuggle arbitrary response content around the normal status contract.
		if upResp.StatusCode >= 300 && upResp.StatusCode < 400 {
			terminalStatus, terminalReason = "error", "upstream_http_redirect"
			_, _ = fmt.Fprintf(safeLogW, "pipelock: upstream POST returned HTTP %d redirect\n", upResp.StatusCode)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write(upstreamErrorResponse(frame.ID, fmt.Errorf("upstream HTTP request failed")))
			return
		}

		// A 4xx is relayed once scanned; see relayUpstreamClientError.
		if relayUpstreamClientError(upResp, frame.ID, reqRec, auditSessionKey, decision.Outcome) {
			terminalStatus, terminalReason = "error", "upstream_http_client_error"
			return
		}

		// Upstream failure (5xx): sanitize before forwarding (don't leak body
		// content that could contain injection payloads).
		if upResp.StatusCode >= 500 && upResp.StatusCode < 600 {
			terminalStatus, terminalReason = "error", "upstream_http_server_error"
			_, _ = fmt.Fprintf(safeLogW, "pipelock: upstream HTTP %d\n", upResp.StatusCode)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write(upstreamErrorResponse(frame.ID, fmt.Errorf("upstream HTTP request failed")))
			return
		}
		if upResp.StatusCode != http.StatusOK {
			terminalStatus, terminalReason = "error", "upstream_http_unexpected_status"
			_, _ = fmt.Fprintf(safeLogW, "pipelock: upstream POST returned unexpected HTTP %d\n", upResp.StatusCode)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write(upstreamErrorResponse(frame.ID, fmt.Errorf("upstream HTTP request failed")))
			return
		}

		// errCompressedUpstreamStream marks the one encoding case that cannot
		// be resolved by decoding: a stream is consumed incrementally, so
		// there is no buffered body to decode before scanning it.
		//
		// Fail closed on compressed upstream bodies before wrapping in
		// SingleMessageReader. ForwardScanned only ever sees the reader,
		// so a gzip/br/zstd response would be fed to the body scanners as
		// opaque bytes and silently bypass detection. DisableCompression on
		// upstreamTransport leaves the encoding header in place, so this
		// guard is authoritative; the same fail-closed pattern lives in
		// internal/proxy/forward.go and reverse.go, completing transport
		// parity for compressed responses on the MCP HTTP listener.
		//
		// A buffered JSON response is DECODED rather than refused. The spec
		// permits a compressed JSON-RPC response, the MCP HTTP client in
		// internal/mcp/transport already decodes one, and refusing it here
		// meant the same upstream worked through one path and returned 403
		// through the other. Only what cannot be decoded is refused: a
		// compressed SSE stream, an unsupported encoding, and a malformed one.
		if responseencoding.HasNonIdentityContentEncoding(upResp.Header) {
			var compressedErr error
			if transport.HasSingleSSEContentType(upResp.Header) {
				compressedErr = errCompressedUpstreamStream
			} else {
				compressedErr = responseencoding.DecodeResponse(upResp)
			}
			if compressedErr != nil {
				terminalStatus, terminalReason = "error", "upstream_http_compressed_response"
				contentEncoding := strings.Join(upResp.Header.Values("Content-Encoding"), ",")
				_, _ = fmt.Fprintf(safeLogW, "pipelock: blocking compressed upstream response (Content-Encoding=%q)\n", contentEncoding)
				info := blockreason.MustNew(blockreason.CompressedResponse, blockreason.SeverityWarn, blockreason.RetryPolicy)
				if withLayer, layerErr := info.WithLayer("response_scan"); layerErr == nil {
					info = withLayer
				}
				info.SetHeaders(w.Header())
				w.Header().Set("Content-Type", "application/json")
				if denialAudit.kind == "" {
					denialAudit = mcpListenerInspectionDenialAudit()
				}
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write(upstreamErrorResponse(frame.ID, fmt.Errorf("compressed response cannot be scanned")))
				return
			}
		}

		// Route the upstream body reader by Content-Type. The MCP Streamable
		// HTTP spec lets servers respond with either application/json (single
		// JSON-RPC message in body) or text/event-stream (one or more
		// JSON-RPC messages framed as SSE data: events). Without the SSE
		// branch, ForwardScanned feeds raw `data: ...\n\n` bytes to the
		// JSON-RPC parser and emits "upstream response is not parseable
		// JSON-RPC" on every SSE upstream. The stdio-to-HTTP path
		// (transport.HTTPClient.SendMessage) already does this routing at
		// internal/mcp/transport/httpclient.go; this listener has its own
		// hand-rolled HTTP request loop and so has to do it inline.
		//
		// HTTP attachment alone does not correlate the JSON-RPC envelope. A
		// hostile upstream can answer request 1 with result 999, or inject a
		// concurrent request's ID, so validate the exact client request ID.
		responseTracker := NewStrictRequestTracker()
		outcome := decision.Outcome
		if outcome.Method == "" {
			outcome.Method = frame.Method
		}
		// The response can settle against the request admission even if its
		// SSE envelope arrives after capacity stopped admitting new events.
		outcome.firstToolListPage = frame.isFirstToolListPage()
		outcome.Receipt = outcome.Receipt.InheritAdmission(admission)
		responseTracker.TrackOutcome(frame.ID, outcome)
		upstreamIsSSE := transport.HasSingleSSEContentType(upResp.Header)
		if setupState && upstreamIsSSE {
			terminalStatus, terminalReason = "error", "upstream_sse_session_setup"
			w.Header().Set("Content-Type", "application/json")
			denialAudit = mcpListenerInspectionDenialAudit()
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write(upstreamErrorResponse(frame.ID, fmt.Errorf("MCP session setup response must be application/json")))
			return
		}
		var reader transport.MessageReader
		if upstreamIsSSE {
			reader = transport.NewSSEReader(upResp.Body)
		} else {
			reader = &transport.SingleMessageReader{Body: upResp.Body}
		}
		var buf bytes.Buffer
		bufWriter := &syncWriter{w: &buf}
		reqOpts := requestBaseOpts
		reqOpts.A2ACardAuthFingerprint = CardCacheKeyFromRequest("", upReq.Header.Get("Authorization")).authFingerprint
		reqOpts.responseDenial = w.responseDenial
		reqOpts.listenerOwnsResponseOutcome = true
		reqOpts.Rec = reqRec
		reqOpts.BaselineRec = baselineRec
		reqOpts.AdaptiveCfg = adaptiveCfg
		reqOpts.AdaptiveCfgFn = nil

		// Pass Mcp-Session-Id from upstream back to client.
		if sid := upResp.Header.Get("Mcp-Session-Id"); sid != "" {
			if opts.DoWRegisterSession != nil {
				reqOpts.OnResponseKeysValidated = sync.OnceFunc(func() { opts.DoWRegisterSession(sid) })
			}
			w.Header().Set("Mcp-Session-Id", sid)
		}

		// Re-frame the response to match the upstream wire format. When the
		// upstream emitted SSE, write each scanned message as an SSE data event
		// immediately so streaming notifications reach the agent without
		// waiting for upstream EOF. When the upstream emitted application/json
		// the buffer holds a single message and is forwarded verbatim below.
		if upstreamIsSSE {
			w.Header().Set("Content-Type", "text/event-stream")
			streamWriter := &sseMessageWriter{
				w:              w,
				responseWriter: w.ResponseWriter,
				writeTimeout:   listenerDownstreamWriteTimeout,
			}
			if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
				streamWriter.flusher = flusher
			}
			reqOpts.toolInventoryDelivery = func(commit, release func()) {
				if !clientState.commitIfActive(commit) {
					release()
				}
				// A completed tools/list must not hold up calls while an SSE stream
				// remains open for subsequent notifications.
				releaseContract()
			}
			revocableWriter := &listenerStateMessageWriter{state: clientState, writer: streamWriter, opts: reqOpts}
			streamReader := &requestDoneReader{MessageReader: reader, tracker: responseTracker, release: releaseContract}
			reqOpts.nativeSSE = true
			reqOpts.nativeSSEPending = responseTracker.HasPending
			foundInjection, scanErr := ForwardScanned(streamReader, effect.streamWriter(revocableWriter, streamWriter.flusher != nil && httpstream.CanObserveFlush(streamWriter.responseWriter)), safeLogW, responseTracker, reqOpts)
			if errors.Is(scanErr, ael.ErrCapacity) {
				streamOutcome := decision.Outcome
				standalone := streamOutcome.Receipt.ActionID == "" || streamOutcome.handle != nil && streamOutcome.handle.settled.Load()
				if standalone {
					streamOutcome = TrackedRequestOutcome{Receipt: mcpStreamReceipt(reqOpts, r.Method)}
				}
				recordListenerStreamError(r.Context(), safeLogW, reqOpts, streamOutcome, standalone, scanErr)
				refuseListenerStreamCapacity(w, r, streamWriter)
				return
			}
			if scanErr != nil {
				_, _ = fmt.Fprintf(safeLogW, "pipelock: scan error: %v\n", scanErr)
			}
			// Fail closed when the SSE pipeline errored before the first
			// event was written. Returning 202 here would let an oversized
			// or malformed upstream stream look like a successful
			// notification ack to the client. Headers are still mutable
			// because sseMessageWriter never wrote, so override the SSE
			// content-type set above with the standard application/json
			// upstream-error envelope.
			if errors.Is(scanErr, errMCPV3ReplyAdmission) && w.localReply != nil {
				w.localReply.receiptFailure = true
			}
			if scanErr != nil && !streamWriter.Wrote() {
				if effect.send != nil {
					clearReplySession()
				}
				terminalStatus, terminalReason = "error", "upstream_sse_validation_failed"
				// The SSE reader also wraps scanner line-limit errors as incomplete.
				if errors.Is(scanErr, transport.ErrIncompleteResponse) && !errors.Is(scanErr, bufio.ErrTooLong) {
					terminalStatus, terminalReason = "incomplete", httpstream.Incomplete
				}
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Content-Type", "application/json")
				if !revocableWriter.denied && !mcpDenialWasFinalized(scanErr) {
					denialAudit = mcpListenerInspectionDenialAudit()
				}
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write(upstreamErrorResponse(frame.ID, fmt.Errorf("upstream SSE response failed validation")))
				return
			}
			if scanErr != nil {
				streamOutcome := decision.Outcome
				// Correlation can consume the ID before a write fails. Use the
				// receipt handle to tell whether the intent still needs settling.
				standalone := streamOutcome.handle == nil || streamOutcome.handle.settled.Load()
				if standalone {
					streamOutcome = TrackedRequestOutcome{Receipt: mcpStreamReceipt(reqOpts, r.Method)}
				}
				recordListenerStreamError(r.Context(), safeLogW, reqOpts, streamOutcome, standalone, scanErr)
				_ = httpstream.Abort(r.Context(), scanErr)
				return
			}
			if scanErr == nil && !foundInjection {
				_ = clientState.commitIfActive(func() {
					commitMCPToolCall(baselineRec, mcpFrameBaselineIdentity(frame))
				})
			}
			if !streamWriter.Wrote() && admitReply() {
				writeEffectStatus(http.StatusAccepted)
			}
			return
		}
		var cardDeliveries []*mcpV3EffectToken
		var cardAttempted bool
		reqOpts.bufferedCardDelivery = func(token *mcpV3EffectToken) {
			cardDeliveries = append(cardDeliveries, token)
		}
		defer func() {
			for _, token := range cardDeliveries {
				if cardAttempted {
					logMCPV3Error(safeLogW, confirmMCPV3Effect(effect.ctx, token, effect.framed))
				} else {
					logMCPV3Error(safeLogW, token.Refuse(effect.ctx))
				}
			}
		}()
		responseBlocked := false
		responseDropped := false
		reqOpts.responseDropped = func() { responseDropped = true }
		reqOpts.responseDenial = func(terminal *mcpTerminalDecision) {
			responseBlocked = true
			w.responseDenial(terminal)
		}
		if effect.send != nil {
			reqOpts.signResponseDenial = effect.signDenial
		}
		var responseTerminal mcpDeferredTerminal
		var responseStatus, responseReason string
		var responseSize int64
		reqOpts.bufferedResponseOutcome = func(status, reason string, size int64) {
			responseStatus, responseReason, responseSize = status, reason, size
		}
		reqOpts.denialTerminal = &responseTerminal
		w.opts.denialTerminal = &responseTerminal
		var inventoryCommits []func()
		var inventoryReleases []func()
		var confirmDefinitions func()
		reqOpts.bufferedDefinitionRecovery = func(confirm func()) { confirmDefinitions = confirm }
		reqOpts.toolInventoryDelivery = func(commit, release func()) {
			inventoryCommits = append(inventoryCommits, commit)
			inventoryReleases = append(inventoryReleases, release)
		}
		// Current-protocol calls wait on the contract lock, so their lists can
		// commit after delivery and a failed write never seeds client-seen state.
		// Legacy calls take no lock: their lists commit once the response is
		// admitted, just before the write, or a call sent as soon as the client
		// reads the list would be refused for a missing baseline.
		commitBeforeWrite := !reqOpts.validateToolHeaders
		defer func() {
			for _, release := range inventoryReleases {
				release()
			}
		}()
		writeOutput := func(output []byte) {
			withListenerWriteDeadline(w, func() {
				w.Header().Set("Content-Type", "application/json")
				if len(output) == 0 {
					writeEffectStatus(http.StatusAccepted)
					return
				}
				if commitBeforeWrite {
					for _, commit := range inventoryCommits {
						commit()
					}
				}
				if responseStatus != "" {
					terminalReason = "response_not_delivered"
				}
				if !w.claimEffectReply() {
					return
				}
				effect.wrote = true
				cardAttempted = len(cardDeliveries) != 0 && !responseBlocked
				if confirmDefinitions != nil && !responseBlocked {
					confirmDefinitions()
				}
				n, err := w.writeBuffered(output)
				if err != nil || n != len(output) {
					return
				}
				if responseStatus != "" || !commitBeforeWrite || effect.send != nil || cardAttempted || confirmDefinitions != nil {
					// The known-length body needs no terminal chunk after
					// this checked flush.
					if err := http.NewResponseController(w.ResponseWriter).Flush(); err != nil {
						return
					}
				}
				effect.framed = httpstream.CanObserveFlush(w.ResponseWriter)
				if responseStatus != "" {
					terminalStatus, terminalReason, terminalSize = responseStatus, responseReason, responseSize
				}
				if !commitBeforeWrite {
					for _, commit := range inventoryCommits {
						commit()
					}
				}
			})
		}
		foundInjection, scanErr := ForwardScanned(reader, bufWriter, safeLogW, responseTracker, reqOpts)
		if scanErr == nil {
			scanErr = reqOpts.checkServerIdentity()
			if scanErr != nil {
				denialAudit = mcpInputGateBlockAudit(scanner.AuditAgentIdentity, "MCP server identity is no longer authorized", audit.BlockClassProtective)
			}
		}
		if scanErr != nil {
			terminalStatus, terminalReason = "error", "upstream_response_validation_failed"
			if errors.Is(scanErr, transport.ErrIncompleteResponse) {
				terminalStatus, terminalReason = "incomplete", httpstream.Incomplete
			}
			_, _ = fmt.Fprintf(safeLogW, "pipelock: scan error: %v\n", scanErr)
			w.Header().Set("Content-Type", "application/json")
			if denialAudit.kind == "" && !mcpDenialWasFinalized(scanErr) {
				denialAudit = mcpListenerInspectionDenialAudit()
			}
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write(upstreamErrorResponse(frame.ID, fmt.Errorf("upstream response failed validation")))
			return
		}
		if effect.send != nil && !responseBlocked && responseDropped && buf.Len() == 0 {
			releaseContract()
			clearReplySession()
			err := effect.opts.refuseV3Reply(effect.ctx, effect.replyEvidence)
			id := ""
			if err == nil {
				id = effect.replyEvidence.ActionID
			}
			w.recordV3RefusalID(id)
			logMCPV3Error(safeLogW, err)
			if err != nil && effect.opts.receiptEffects.gate.RequiresReceipts() {
				_ = httpstream.Abort(r.Context(), err)
				return
			}
			if !clientState.commitIfActive(func() {
				if w.claimEffectReply() {
					w.WriteHeader(http.StatusAccepted)
				}
			}) {
				_ = httpstream.Abort(r.Context(), context.Canceled)
			}
			return
		}
		if responseBlocked && effect.send != nil {
			releaseContract()
			clearReplySession()
			output := bytes.TrimSpace(buf.Bytes())
			revocableWriter := &listenerStateMessageWriter{state: clientState, writer: w, opts: reqOpts}
			var deliveryErr error
			withListenerWriteDeadline(w, func() {
				deliveryErr = effect.deliverDeniedReply(revocableWriter, output)
			})
			logMCPV3Error(safeLogW, deliveryErr)
			_ = httpstream.Abort(r.Context(), deliveryErr)
			return
		}
		if !admitReply() {
			return
		}
		if foundInjection {
			output := bytes.TrimSpace(buf.Bytes())
			if !clientState.commitIfActive(func() {
				writeOutput(output)
			}) {
				rejectMissingListenerState(frame.ID, TrackedRequestOutcome{})
			}
			return
		}
		if setupState {
			if !listenerClients.admitSetup(clientState) {
				w.Header().Set("Content-Type", "application/json")
				if denialAudit.kind == "" {
					denialAudit = mcpListenerCapacityDenialAudit()
				}
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write(upstreamErrorResponse(frame.ID, fmt.Errorf("pipelock session setup unavailable")))
				return
			}
			w.Header().Set(listenerSessionTokenHeader, clientState.token)
		}
		output := bytes.TrimSpace(buf.Bytes())
		commitResponse := func() {
			commitMCPToolCall(baselineRec, mcpFrameBaselineIdentity(frame))
			writeOutput(output)
		}
		if setupState {
			commitResponse()
			return
		}
		if !clientState.commitIfActive(commitResponse) {
			rejectMissingListenerState(frame.ID, TrackedRequestOutcome{})
		}
	})

	gate := &httpstream.Gate{}
	srv := &http.Server{
		Handler:           gate.Wrap(mux),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	_, _ = fmt.Fprintf(safeLogW, "pipelock: MCP reverse proxy listening on %s\n", ln.Addr())
	serveErr := httpstream.ServeUntilShutdown(ctx, func() error { return srv.Serve(ln) }, func() error { //nolint:gosec // G118: fresh context preserves the shutdown grace period after cancellation
		shutdownCtx, shutdownCancel := httpstream.DrainContext(opts.shutdownGrace(), opts.nativeCapacity().Stopped())
		defer shutdownCancel()
		return httpstream.DrainServer(shutdownCtx, httpstream.GatedServer{Server: srv, Gate: gate})
	})
	if serveErr != nil && (!errors.Is(serveErr, http.ErrServerClosed) || errors.Is(serveErr, httpstream.ErrShutdownIncomplete)) {
		return fmt.Errorf("MCP HTTP listener: %w", serveErr)
	}
	return nil
}

// A cancelled send must not leave net/http to synthesize an empty success.
func abortCancelledMCPListenerSend(ctx context.Context, effect *mcpV3NetworkExchange) bool {
	if effect.send == nil {
		return false
	}
	err := effect.ctx.Err()
	if err == nil {
		return false
	}
	_ = httpstream.Abort(ctx, err)
	return true
}

func withListenerWriteDeadline(w http.ResponseWriter, write func()) {
	controller := http.NewResponseController(w)
	if err := controller.SetWriteDeadline(time.Now().Add(listenerDownstreamWriteTimeout)); err == nil {
		defer func() { _ = controller.SetWriteDeadline(time.Time{}) }()
	}
	write()
}

func listenerIsLoopback(ln net.Listener) bool {
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	return ok && tcpAddr.IP.IsLoopback()
}

func listenerOriginAllowed(values []string, allowed []string) bool {
	if len(values) == 0 {
		return true
	}
	if len(values) != 1 {
		return false
	}
	origin := values[0]
	normalized, err := normalizeListenerOrigin(origin)
	if err != nil {
		return false
	}
	for _, candidate := range allowed {
		if subtle.ConstantTimeCompare([]byte(normalized), []byte(candidate)) == 1 {
			return true
		}
	}
	return false
}

func normalizeListenerOrigins(origins []string) ([]string, error) {
	normalized := make([]string, 0, len(origins))
	for _, origin := range origins {
		value, err := normalizeListenerOrigin(origin)
		if err != nil {
			return nil, fmt.Errorf("invalid MCP listener allowed origin %q: %w", origin, err)
		}
		normalized = append(normalized, value)
	}
	return normalized, nil
}

func normalizeListenerOrigin(origin string) (string, error) {
	if strings.TrimSpace(origin) != origin || origin == "" || origin == "null" {
		return "", fmt.Errorf("must be a serialized origin")
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("must contain only scheme and host")
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host), nil
}

func validateListenerBearerToken(token string) error {
	if token == "" {
		return nil
	}
	if len(token) > 8192 {
		return fmt.Errorf("MCP listener bearer token exceeds 8192 bytes")
	}
	for i := range len(token) {
		if token[i] < 0x21 || token[i] > 0x7e {
			return fmt.Errorf("MCP listener bearer token must contain visible ASCII without spaces")
		}
	}
	return nil
}

func listenerHeaderBlockClassification(result *mcpListenerHeaderDLPResult) (blockreason.Reason, string) {
	reason := result.reason
	if reason == "" {
		reason = blockreason.DLPMatch
	}
	switch {
	case len(result.matches) > 0:
		return reason, result.matches[0].PatternName
	case reason == blockreason.PromptInjection:
		return reason, "MCP parameter header prompt injection"
	case reason == blockreason.BadRequest:
		return reason, "malformed MCP parameter header encoding"
	default:
		return reason, patternUnknown
	}
}

// forwardIfOperatorUnset copies a client header to the upstream request only
// when the operator has not already pinned it through --header/--header-file.
// Operator-configured values are policy; a client must never override them.
func forwardIfOperatorUnset(upReq, r *http.Request, name string) {
	if v := r.Header.Get(name); v != "" && upReq.Header.Get(name) == "" {
		upReq.Header.Set(name, v)
	}
}

func forwardListenerUpstreamHeaders(upReq, r *http.Request, includeLastEventID bool) {
	// Client-supplied values fill in only where the operator did not pin the
	// header via --header/--header-file. A bare Set here would let any client
	// clobber operator-pinned service headers.
	forwardIfOperatorUnset(upReq, r, "Authorization")
	if sid := r.Header.Get("Mcp-Session-Id"); sid != "" {
		upReq.Header.Set("Mcp-Session-Id", sid)
	}
	forwardIfOperatorUnset(upReq, r, listenerProtocolVersion)
	if r.Method == http.MethodPost {
		forwardIfOperatorUnset(upReq, r, listenerMCPMethod)
		forwardIfOperatorUnset(upReq, r, listenerMCPName)
		for name, values := range r.Header {
			if !strings.HasPrefix(strings.ToLower(name), mcpParamHeaderPrefix) || upReq.Header.Values(name) != nil {
				continue
			}
			for _, value := range values {
				upReq.Header.Add(name, value)
			}
		}
	}
	forwardIfOperatorUnset(upReq, r, "A2A-Extensions")
	forwardIfOperatorUnset(upReq, r, "A2A-Version")
	if includeLastEventID {
		forwardIfOperatorUnset(upReq, r, listenerLastEventID)
	}
	// This listener-owned bearer capability is consumed locally. Remove it at
	// the final egress boundary even if a client or operator header attempted
	// to add it.
	upReq.Header.Del(listenerSessionTokenHeader)
}

func hasMCPPOSTOnlyHeaders(headers http.Header) bool {
	if headers.Get(listenerMCPMethod) != "" || headers.Get(listenerMCPName) != "" {
		return true
	}
	return hasMCPParamHeaders(headers)
}

func hasMCPParamHeaders(headers http.Header) bool {
	for name := range headers {
		if strings.HasPrefix(strings.ToLower(name), mcpParamHeaderPrefix) {
			return true
		}
	}
	return false
}

func adaptiveHostFromRemoteAddr(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}

func acceptAllowsSSE(values []string) bool {
	for _, value := range values {
		for part := range strings.SplitSeq(value, ",") {
			mediaType, params, err := mime.ParseMediaType(strings.TrimSpace(part))
			if err != nil {
				continue
			}
			if !strings.EqualFold(mediaType, "text/event-stream") {
				continue
			}
			q := strings.TrimSpace(params["q"])
			if q != "" {
				weight, err := strconv.ParseFloat(q, 64)
				if err != nil || math.IsNaN(weight) || math.IsInf(weight, 0) || weight <= 0 || weight > 1 {
					continue
				}
			}
			return true
		}
	}
	return false
}

func applyOperatorPinnedServiceHeaders(request, operator http.Header) {
	// Mcp-Method and Mcp-Name are deliberately absent: they describe the
	// individual call, are rejected as operator pins, and must reach the
	// agreement check as the client sent them.
	for _, name := range []string{listenerProtocolVersion, "A2A-Extensions", "A2A-Version"} {
		values := operator.Values(name)
		if len(values) == 0 {
			continue
		}
		request.Del(name)
		for _, value := range values {
			request.Add(name, value)
		}
	}
}

func listenerBearerAuthorized(values []string, token string) bool {
	if len(values) != 1 {
		return false
	}
	scheme, presented, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || presented == "" || strings.TrimSpace(presented) != presented {
		return false
	}
	want := sha256.Sum256([]byte(token))
	got := sha256.Sum256([]byte(presented))
	return subtle.ConstantTimeCompare(got[:], want[:]) == 1
}

func listenerBearerAnyValueMatches(values []string, token string) bool {
	for _, value := range values {
		if listenerBearerAuthorized([]string{value}, token) {
			return true
		}
	}
	return false
}

func listenerBearerAuthHeader(headers http.Header, token string) (string, bool) {
	if token == "" {
		return "", true
	}
	if proxyValues := headers.Values(listenerProxyAuthorization); len(proxyValues) > 0 {
		return listenerProxyAuthorization, listenerBearerAuthorized(proxyValues, token)
	}
	return listenerAuthorization, listenerBearerAuthorized(headers.Values(listenerAuthorization), token)
}

func listenerBearerTokenForRequest(opts MCPProxyOpts) (string, error) {
	if opts.ListenerBearerTokenFn == nil {
		return opts.ListenerBearerToken, nil
	}
	token, err := opts.ListenerBearerTokenFn()
	if err != nil {
		return "", err
	}
	if err := validateListenerBearerToken(token); err != nil {
		return "", err
	}
	if token == "" {
		return "", fmt.Errorf("refreshed MCP listener bearer token is empty")
	}
	return token, nil
}

func listenerAuthenticationForRequest(r *http.Request, opts MCPProxyOpts, states *mcpListenerClientStates) (string, string, bool, mcpListenerPrincipal, error) {
	states.authMu.Lock()
	token, err := listenerBearerTokenForRequest(opts)
	states.authMu.Unlock()
	if err != nil {
		return "", "", false, mcpListenerPrincipal{}, err
	}
	consumed, authorized := listenerBearerAuthHeader(r.Header, token)
	principalRequest := r
	if consumed != "" || token != "" {
		principalRequest = r.Clone(r.Context())
		principalRequest.Header.Del(listenerProxyAuthorization)
		if listenerBearerAnyValueMatches(principalRequest.Header.Values(listenerAuthorization), token) {
			principalRequest.Header.Del(listenerAuthorization)
		}
	}
	principal, err := listenerPrincipalForRequest(principalRequest, opts, states)
	if err != nil {
		return token, consumed, authorized, principal, err
	}

	// A resolver may perform network I/O, so it must run outside authMu. Refresh
	// the bearer afterward for both resolver and bearer principals: rotation
	// cannot admit a retired credential epoch or leave either generation in an
	// Authorization header forwarded to the upstream.
	states.authMu.Lock()
	defer states.authMu.Unlock()
	refreshedToken, err := listenerBearerTokenForRequest(opts)
	if err != nil {
		return "", "", false, mcpListenerPrincipal{}, err
	}
	refreshedConsumed, refreshedAuthorized := listenerBearerAuthHeader(r.Header, refreshedToken)
	// The handler removes Proxy-Authorization unconditionally. Scrub matching
	// Authorization values here as well, while both the pre-resolver and
	// refreshed token generations are still known.
	if listenerBearerAnyValueMatches(r.Header.Values(listenerAuthorization), token) ||
		listenerBearerAnyValueMatches(r.Header.Values(listenerAuthorization), refreshedToken) {
		r.Header.Del(listenerAuthorization)
	}
	if principal.key != "" {
		return refreshedToken, refreshedConsumed, refreshedAuthorized, principal, nil
	}
	if refreshedToken == "" || !refreshedAuthorized {
		return refreshedToken, refreshedConsumed, refreshedAuthorized, mcpListenerPrincipal{}, nil
	}
	principal, err = states.bearerPrincipal(refreshedToken)
	return refreshedToken, refreshedConsumed, refreshedAuthorized, principal, err
}

func listenerPrincipalForRequest(r *http.Request, opts MCPProxyOpts, states *mcpListenerClientStates) (mcpListenerPrincipal, error) {
	if opts.ListenerDoor != nil {
		identity, err := opts.ListenerDoor.Verify(r)
		if err != nil {
			return mcpListenerPrincipal{}, err
		}
		provider, subject := identity.Partition()
		principal, err := states.principal("verified-principal-v1:"+provider, subject, 1)
		if err != nil {
			return mcpListenerPrincipal{}, err
		}
		principal.doorIdentity = &identity
		return principal, nil
	}
	if opts.ListenerPrincipalResolver != nil {
		principal, err := opts.ListenerPrincipalResolver(r)
		if err != nil {
			return mcpListenerPrincipal{}, err
		}
		principal.Provider = strings.TrimSpace(principal.Provider)
		principal.Subject = strings.TrimSpace(principal.Subject)
		if (principal.Provider == "") != (principal.Subject == "") {
			return mcpListenerPrincipal{}, fmt.Errorf("listener principal provider and subject must both be set")
		}
		if principal.Provider != "" {
			return states.principal("verified-principal-v1:"+principal.Provider,
				principal.Subject, principal.Epoch)
		}
	}
	return mcpListenerPrincipal{}, nil
}

func setListenerCORSHeaders(headers http.Header, origin string) {
	headers.Set("Access-Control-Allow-Origin", origin)
	headers.Set("Access-Control-Allow-Methods", strings.Join([]string{http.MethodPost, http.MethodGet, http.MethodDelete}, ", "))
	headers.Set("Access-Control-Allow-Headers", listenerCORSAllowedHeaders)
	headers.Set("Access-Control-Expose-Headers", strings.Join([]string{"Mcp-Session-Id", "Pipelock-Session-Token", blockreason.HeaderRecordedReceipt, blockreason.HeaderRequestID, blockreason.HeaderOperator, "WWW-Authenticate", blockreason.HeaderReason, blockreason.HeaderVersion, blockreason.HeaderSeverity, blockreason.HeaderRetry, blockreason.HeaderLayer}, ", "))
	headers.Add("Vary", "Origin")
	headers.Add("Vary", "Access-Control-Request-Method")
	headers.Add("Vary", "Access-Control-Request-Headers")
}

// isListenerCORSHeader reports whether setListenerCORSHeaders writes key.
// Relayed upstream error headers never include these names.
func isListenerCORSHeader(key string) bool {
	return key == "Vary" || strings.HasPrefix(http.CanonicalHeaderKey(key), "Access-Control-")
}

func listenerCORSPreflightAllowed(r *http.Request) bool {
	switch r.Header.Get("Access-Control-Request-Method") {
	case http.MethodPost, http.MethodGet, http.MethodDelete:
	default:
		return false
	}
	allowed := map[string]struct{}{}
	for name := range strings.SplitSeq(listenerCORSAllowedHeaders, ",") {
		allowed[strings.ToLower(strings.TrimSpace(name))] = struct{}{}
	}
	for value := range strings.SplitSeq(r.Header.Get("Access-Control-Request-Headers"), ",") {
		name := strings.ToLower(strings.TrimSpace(value))
		if name == "" {
			continue
		}
		if strings.HasPrefix(name, mcpParamHeaderPrefix) {
			if !validMCPParamHeaderName(name) {
				return false
			}
			continue
		}
		if _, ok := allowed[name]; !ok {
			return false
		}
	}
	return true
}

func allowMCPParamCORSHeaders(headers http.Header, requested string) {
	allowed := headers.Get("Access-Control-Allow-Headers")
	seen := make(map[string]struct{})
	for value := range strings.SplitSeq(requested, ",") {
		name := strings.TrimSpace(value)
		folded := strings.ToLower(name)
		if validMCPParamHeaderName(folded) {
			if _, duplicate := seen[folded]; duplicate {
				continue
			}
			seen[folded] = struct{}{}
			allowed += ", " + name
		}
	}
	headers.Set("Access-Control-Allow-Headers", allowed)
}

func validMCPParamHeaderName(name string) bool {
	const prefix = mcpParamHeaderPrefix
	if !strings.HasPrefix(strings.ToLower(name), prefix) || len(name) <= len(prefix) || len(name) > 256 {
		return false
	}
	for i := len(prefix); i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c)) {
			continue
		}
		return false
	}
	return true
}

func validMCPSessionID(values []string) bool {
	if len(values) == 0 {
		return true
	}
	if len(values) != 1 {
		return false
	}
	sessionID := values[0]
	if len(sessionID) == 0 || len(sessionID) > 256 {
		return false
	}
	for i := range len(sessionID) {
		if sessionID[i] < 0x21 || sessionID[i] > 0x7e {
			return false
		}
	}
	return true
}

func validMCPListenerSessionToken(values []string) bool {
	if len(values) == 0 {
		return true
	}
	if len(values) != 1 {
		return false
	}
	token := values[0]
	if len(token) != 43 {
		return false
	}
	for i := range len(token) {
		if (token[i] < 'A' || token[i] > 'Z') &&
			(token[i] < 'a' || token[i] > 'z') &&
			(token[i] < '0' || token[i] > '9') &&
			token[i] != '-' && token[i] != '_' {
			return false
		}
	}
	return true
}

func listenerHasStatefulControls(opts MCPProxyOpts) bool {
	if toolCfg := opts.toolCfg(); toolCfg != nil {
		if toolCfg.Action != "" ||
			toolCfg.BindingUnknownAction != "" ||
			toolCfg.BindingNoBaselineAction != "" ||
			toolCfg.DetectDrift {
			return true
		}
	}
	return listenerHasSessionScopedControls(opts)
}

func listenerMethodRequiresPrincipal(method string) bool {
	switch method {
	case "initialize", "ping", "server/discover", "tools/list", "resources/list", "resources/templates/list", "prompts/list":
		return false
	default:
		return true
	}
}

func listenerHasPrincipalScopedControls(opts MCPProxyOpts) bool {
	if toolCfg := opts.toolCfg(); toolCfg != nil &&
		(toolCfg.BindingUnknownAction != "" || toolCfg.BindingNoBaselineAction != "") {
		return true
	}
	return listenerHasSessionScopedControls(opts)
}

// listenerHasSessionScopedControls reports stateful controls whose state is
// keyed by a client partition. Both stateful predicates use it so new controls
// cannot be accounted for by one and missed by the other.
func listenerHasSessionScopedControls(opts MCPProxyOpts) bool {
	if opts.chainMatcher() != nil || opts.cee() != nil {
		return true
	}
	if listenerStoreSnapshot(opts.Store) == nil {
		return false
	}
	if airlockCfg := opts.airlockCfg(); airlockCfg != nil && airlockCfg.Enabled {
		return true
	}
	if adaptiveCfg := opts.adaptiveCfg(); adaptiveCfg != nil && adaptiveCfg.Enabled {
		return true
	}
	if taintCfg := opts.taintCfg(); taintCfg != nil && taintCfg.Enabled {
		return true
	}
	return false
}

func listenerRequiresStateToken(opts MCPProxyOpts) bool {
	required := opts.listenerStateTokenRequired
	if opts.ListenerStateTokenRequiredFn != nil {
		required = opts.ListenerStateTokenRequiredFn()
	}
	if required == nil {
		return false
	}
	return *required
}

// listenerStatelessRequestOpts strips every control whose decision depends on
// a retained client state partition. It is used only while a listener request
// lacks a valid Pipelock-issued token. Stateless scanner, tool-poison, A2A,
// policy, redaction, contract, receipt, and subject-keyed denial-of-wallet
// checks remain active. Tool drift uses the listener's upstream-owned baseline,
// never a client baseline. DoW derives identity from the authenticated principal
// or transport peer, so it does not depend on this client state partition.
func listenerStatelessRequestOpts(opts MCPProxyOpts) MCPProxyOpts {
	if toolCfg := opts.toolCfg(); toolCfg != nil {
		// Preserve response-only tool-poison matching and the explicit
		// no-baseline binding decision without supplying a baseline that a
		// tokenless request could mutate or reuse.
		opts.ToolCfg = &tools.ToolScanConfig{
			DriftBaseline:           toolCfg.DriftBaseline,
			ExpectedDriftEpoch:      toolCfg.ExpectedDriftEpoch,
			DriftRemediation:        toolCfg.DriftRemediation,
			Action:                  toolCfg.Action,
			DetectDrift:             toolCfg.DetectDrift,
			NewToolAdmission:        toolCfg.NewToolAdmission,
			BindingUnknownAction:    toolCfg.BindingUnknownAction,
			BindingNoBaselineAction: toolCfg.BindingNoBaselineAction,
			ExtraPoison:             toolCfg.ExtraPoison,
			CredentialAcks:          toolCfg.CredentialAcks,
			Now:                     toolCfg.Now,
		}
	} else {
		opts.ToolCfg = nil
	}
	opts.ToolCfgFn = nil
	opts.Baseline = nil
	opts.BaselineFn = nil
	opts.ChainMatcher = nil
	opts.ChainMatcherFn = nil
	opts.TaintCfg = nil
	opts.TaintCfgFn = nil
	opts.CEE = nil
	opts.CEEFn = nil
	opts.ToolFreezer = nil
	opts.FrozenToolStableKey = ""
	return opts
}

// trustedDoWSubjectKey returns the denial-of-wallet subject key when the request
// identifies its subject at or above the operator's declared minimum grade, and
// an empty key otherwise. The shared gate treats an empty key as a refusal.
//
// This replaces an earlier check that required a server-minted Mcp-Session-Id
// previously observed in an upstream response. Protocol revision 2026-07-28
// removes sessions, so that check could never again be satisfied by a
// conforming client and refused every 2026-07-28 tool call where a budget was
// configured. It was also a guard that decided trust by reading an artifact
// Pipelock itself had produced, which is not an authenticated identity proof.
func trustedDoWSubjectKey(r *http.Request, opts MCPProxyOpts) string {
	key, trust := opts.dowSubjectTrustFor(r)
	return trustedDoWSubjectKeyFor(key, trust, opts)
}

func trustedDoWSubjectKeyFor(key string, trust config.DoWSubjectTrust, opts MCPProxyOpts) string {
	if !opts.dowEnabled() {
		return key
	}
	// Only blank the subject when the gate will actually refuse on it. The gate
	// fail-closes on an empty key only under DoWEnforceSubjectTrust; returning
	// empty with enforcement off would instead bill the request to the manager's
	// shared bucket, which is the very outcome an empty key exists to prevent.
	if opts.DoWEnforceSubjectTrust && !trust.Meets(opts.minSubjectTrust()) {
		return ""
	}
	return key
}

func logUpstreamRequestError(logW io.Writer, ctx context.Context) {
	if ctxErr := ctx.Err(); ctxErr != nil {
		_, _ = fmt.Fprintf(logW, "pipelock: upstream error: %v\n", ctxErr)
		return
	}
	_, _ = fmt.Fprintf(logW, "pipelock: upstream error: %v\n", transport.ErrUpstreamRequestFailed)
}

func sanitizeAuditSessionKey(raw string) string {
	if raw == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(raw), maxAuditSessionKeyLen))
	for i := range len(raw) {
		c := raw[i]
		if c < 0x20 || c == 0x7f {
			continue
		}
		if b.Len() == maxAuditSessionKeyLen {
			break
		}
		b.WriteByte(c)
	}
	return b.String()
}

func validMCPSessionDeleteStatus(status int) bool {
	switch status {
	case http.StatusOK, http.StatusAccepted, http.StatusNoContent:
		return true
	default:
		return false
	}
}

// validMCPRoutingHeader accepts an absent Mcp-Method / Mcp-Name header, since
// revisions before 2026-07-28 never send one and a mixed-revision fleet is the
// normal state for the deprecation window. A present value must be a single
// visible-ASCII token: these route the request at the upstream, so a duplicate
// or control-character value is an ambiguity the upstream may resolve
// differently than Pipelock did.
func validMCPRoutingHeader(values []string) bool {
	if len(values) == 0 {
		return true
	}
	// Resource URIs are not limited to tool-name length. Keep one explicit
	// per-field bound for memory safety without imposing the legacy session-ID
	// cap on current routing data.
	return validVisibleSingletonHeader(values, 8192)
}

// MatchesHTTPRoutingHeaders checks whether present routing headers have valid
// syntax and agree with the parsed JSON-RPC method and routing name.
func (frame MCPFrame) MatchesHTTPRoutingHeaders(headers http.Header) bool {
	return validMCPRoutingHeader(headers.Values(listenerMCPMethod)) &&
		validMCPRoutingHeader(headers.Values(listenerMCPName)) &&
		routingHeaderMatchesFrame(headers, frame)
}

// routingHeaderMatchesFrame reports whether the client's routing headers agree
// with the JSON-RPC body Pipelock scanned. Disagreement means Pipelock applies
// policy to one call while the upstream routes another, so it is refused rather
// than forwarded.
//
// An ABSENT header agrees by definition: revisions before 2026-07-28 never send
// one. A PRESENT header must find a body value to agree with. A missing
// comparable value is NOT agreement — it is the worst case, because Pipelock
// has nothing to scan or apply policy to while the upstream still routes on the
// header. Treating it as agreement was a fail-open.
func routingHeaderMatchesFrame(headers http.Header, frame MCPFrame) bool {
	method := headers.Get(listenerMCPMethod)
	name := headers.Get(listenerMCPName)
	if method == "" && name == "" {
		return true
	}
	// A single routing header cannot describe several calls, and an unparseable
	// body offers nothing to compare. Both are refused rather than exempted, so
	// the invariant does not quietly reopen if batch handling changes.
	if frame.ParseErr != nil || frame.IsBatch {
		return false
	}
	if method != "" && method != frame.Method {
		return false
	}
	// Mcp-Name is accepted only when the body contains a recognized routing name
	// that Pipelock can compare. Otherwise the upstream could route a request on
	// data Pipelock never inspected, so it is refused rather than forwarded.
	if name != "" {
		if frame.RoutingNameErr != nil || !frame.RoutingNamePresent || frame.RoutingName == "" {
			return false
		}
		decoded, ok := decodeMCPRoutingName(name)
		if !ok || decoded != frame.RoutingName {
			return false
		}
	}
	return true
}

func currentProtocolHeadersMatchFrame(headers http.Header, frame MCPFrame) bool {
	headerVersion := headers.Get(listenerProtocolVersion)
	modern := headerVersion == currentMCPVersion || (frame.ProtocolVersionPresent && frame.ProtocolVersion == currentMCPVersion)
	if !modern {
		return true
	}
	if frame.ParseErr != nil || frame.IsBatch || headerVersion == "" || headerVersion != frame.ProtocolVersion ||
		!frame.ClientCapabilitiesPresent || headers.Get(listenerMCPMethod) != frame.Method {
		return false
	}
	if routingFieldForMethod(frame.Method) != "" {
		name := headers.Get(listenerMCPName)
		decoded, ok := decodeMCPRoutingName(name)
		return ok && frame.RoutingNameErr == nil && frame.RoutingNamePresent && frame.RoutingName != "" && decoded == frame.RoutingName
	}
	return true
}

func decodeMCPRoutingName(value string) (string, bool) {
	decoded, ok := decodeMCPWireValue(value)
	if !ok || decoded == "" {
		return "", false
	}
	return decoded, true
}

// decodeMCPWireValue decodes the encoded-value form shared by MCP routing and
// parameter headers. Callers retain their own plaintext character policies.
func decodeMCPWireValue(value string) (string, bool) {
	const (
		prefix = "=?base64?"
		suffix = "?="
	)
	hasPrefix := strings.HasPrefix(value, prefix)
	hasSuffix := strings.HasSuffix(value, suffix)
	if !hasPrefix && !hasSuffix {
		return value, true
	}
	if !hasPrefix || !hasSuffix {
		return "", false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(strings.TrimPrefix(value, prefix), suffix))
	if err != nil || !utf8.Valid(raw) {
		return "", false
	}
	return string(raw), true
}

func validMCPProtocolVersion(values []string) bool {
	if len(values) == 0 {
		return true
	}
	if len(values) != 1 || len(values[0]) != len("2006-01-02") {
		return false
	}
	parsed, err := time.Parse("2006-01-02", values[0])
	return err == nil && parsed.Format("2006-01-02") == values[0]
}

func validVisibleSingletonHeader(values []string, maxBytes int) bool {
	if len(values) == 0 {
		return true
	}
	if len(values) != 1 || len(values[0]) == 0 || len(values[0]) > maxBytes {
		return false
	}
	for i := range len(values[0]) {
		if values[0][i] < 0x20 || values[0][i] > 0x7e {
			return false
		}
	}
	return true
}

func validLastEventIDHeader(values []string, maxBytes int) bool {
	if len(values) == 0 {
		return true
	}
	if len(values) != 1 || len(values[0]) == 0 || len(values[0]) > maxBytes || !utf8.ValidString(values[0]) {
		return false
	}
	return !strings.ContainsAny(values[0], "\x00\r\n")
}

func validA2AVersion(values []string) bool {
	if len(values) == 0 {
		return true
	}
	if !validVisibleSingletonHeader(values, 64) {
		return false
	}
	major, minor, ok := strings.Cut(values[0], ".")
	if !ok || major == "" || minor == "" || strings.Contains(minor, ".") {
		return false
	}
	for _, component := range []string{major, minor} {
		for i := range len(component) {
			if component[i] < '0' || component[i] > '9' {
				return false
			}
		}
	}
	return true
}

func validA2AExtensions(values []string) bool {
	if len(values) == 0 {
		return true
	}
	if !validVisibleSingletonHeader(values, 8192) {
		return false
	}
	for extension := range strings.SplitSeq(values[0], ",") {
		extension = strings.TrimSpace(extension)
		if extension == "" {
			return false
		}
		u, err := url.Parse(extension)
		if err != nil || !u.IsAbs() || u.Scheme == "" {
			return false
		}
	}
	return true
}

func a2aHeaderBlockReason(result A2AScanResult) blockreason.Reason {
	if len(result.DLPFindings) > 0 {
		return blockreason.DLPMatch
	}
	if len(result.InjectFindings) > 0 {
		return blockreason.PromptInjection
	}
	if len(result.URLFindings) > 0 {
		if result.URLFindings[0].IsInfrastructureError() {
			if result.URLFindings[0].DNSErrorKind == scanner.DNSErrorTimeout {
				return blockreason.Timeout
			}
			return blockreason.PatternUnavailable
		}
		return decide.URLBlockReason(result.URLFindings[0])
	}
	return blockreason.ParseError
}

func validateListenerUpstreamHeaders(headers http.Header) error {
	for _, name := range []string{
		listenerAuthorization, listenerProtocolVersion,
		"A2A-Extensions", "A2A-Version",
	} {
		if len(headers.Values(name)) > 1 {
			return fmt.Errorf("operator upstream header %s must appear at most once", name)
		}
	}
	if !validMCPProtocolVersion(headers.Values(listenerProtocolVersion)) {
		return fmt.Errorf("operator upstream %s must be a valid YYYY-MM-DD protocol version", listenerProtocolVersion)
	}
	// Routing headers are rejected as operator pins entirely (see
	// reservedTransportHeaders), so there is no pinned value to shape-check
	// here. Guard the invariant rather than trusting the caller.
	for _, name := range []string{listenerMCPMethod, listenerMCPName} {
		if len(headers.Values(name)) > 0 {
			return fmt.Errorf("operator upstream %s cannot be pinned: it describes an individual call, so a fixed value would refuse every other method", name)
		}
	}
	for name := range headers {
		if strings.HasPrefix(strings.ToLower(name), mcpParamHeaderPrefix) {
			return fmt.Errorf("operator upstream %s cannot be pinned: it must mirror an individual tools/call body", name)
		}
	}
	if values := headers.Values(listenerAuthorization); len(values) > 0 && !validVisibleSingletonHeader(values, 8192) {
		return fmt.Errorf("operator upstream %s must be a non-empty visible ASCII value of at most 8192 bytes", listenerAuthorization)
	}
	if !validA2AVersion(headers.Values("A2A-Version")) {
		return fmt.Errorf("operator upstream A2A-Version must use Major.Minor format")
	}
	if !validA2AExtensions(headers.Values("A2A-Extensions")) {
		return fmt.Errorf("operator upstream A2A-Extensions must be a comma-separated absolute URI list")
	}
	return nil
}

func canonicalizeListenerUpstreamHeaders(headers http.Header) http.Header {
	canonical := make(http.Header, len(headers))
	for name, values := range headers {
		for _, value := range values {
			canonical.Add(name, value)
		}
	}
	return canonical
}

func listenerLoopbackHostAllowed(authority string, addr net.Addr) bool {
	tcpAddr, ok := addr.(*net.TCPAddr)
	if !ok || authority == "" {
		return false
	}
	host, port, err := net.SplitHostPort(authority)
	if err != nil {
		// A Host without a port is only accurate for a listener on the default
		// HTTP port. Non-default browser URLs always serialize the port.
		if tcpAddr.Port != 80 || strings.Contains(authority, ":") {
			return false
		}
		host = authority
	} else if port != fmt.Sprintf("%d", tcpAddr.Port) {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// noListenerIntent marks a listener refusal with no admitted call to close.
func noListenerIntent() TrackedRequestOutcome { return TrackedRequestOutcome{} }
