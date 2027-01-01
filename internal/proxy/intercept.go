// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/capture"
	"github.com/luckyPipewrench/pipelock/internal/certgen"
	"github.com/luckyPipewrench/pipelock/internal/config"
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
	"github.com/luckyPipewrench/pipelock/internal/redact"
	"github.com/luckyPipewrench/pipelock/internal/responseencoding"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

// recEscalationLevel returns the live escalation level from a session recorder.
// Returns 0 (normal) when rec is nil (profiling disabled).
func recEscalationLevel(rec session.Recorder) int {
	if rec != nil {
		return rec.EscalationLevel()
	}
	return 0
}

func interceptAdaptiveScope(ic *InterceptContext) string {
	if ic == nil {
		return ""
	}
	return adaptiveScopeForHost(ic.TargetHost)
}

// interceptEnforcement returns the tunnel destination with the higher threat
// level, and that level. Findings are still recorded under interceptAdaptiveScope.
func interceptEnforcement(ic *InterceptContext) (string, int) {
	scope := interceptAdaptiveScope(ic)
	if ic == nil || ic.Recorder == nil {
		return scope, 0
	}
	sess, ok := ic.Recorder.(*SessionState)
	if !ok || sess == nil {
		return scope, ic.Recorder.EscalationLevel()
	}
	return strongerScope(sess, scope, sess.EffectiveEscalationLevel(scope), ic.RequestedAddress)
}

func interceptEnforcementScope(ic *InterceptContext) string {
	scope, _ := interceptEnforcement(ic)
	return scope
}

func interceptEscalationLevel(ic *InterceptContext) int {
	_, level := interceptEnforcement(ic)
	return level
}

func interceptContractLoader(ic *InterceptContext) *contractruntime.Loader {
	if ic == nil || ic.Proxy == nil {
		return nil
	}
	return ic.Proxy.currentContractLoader()
}

func interceptSizeExemptScanBudget(ic *InterceptContext) *sizeExemptScanBudget {
	if ic != nil && ic.Proxy != nil {
		return &ic.Proxy.sizeExemptScanBudget
	}
	if ic == nil {
		return &sizeExemptScanBudget{}
	}
	if ic.sizeExemptScanBudget == nil {
		ic.sizeExemptScanBudget = &sizeExemptScanBudget{}
	}
	return ic.sizeExemptScanBudget
}

// InterceptContext carries shared state for TLS-intercepted tunnel processing.
// Groups parameters that flow through interceptTunnel → newInterceptHandler → interceptRecordSignal.
type InterceptContext struct {
	TargetHost string
	TargetPort string
	// RequestedAddress is the address the client asked for when it named
	// TargetHost only in its ClientHello. Response bytes count against both.
	RequestedAddress string

	Budget          edition.BudgetChecker
	Config          *config.Config
	Scanner         *scanner.Scanner
	RateReservation *scanner.RateReservation
	CertCache       *certgen.CertCache
	Logger          *audit.Logger
	Metrics         *metrics.Metrics

	ClientIP  string
	RequestID string
	Agent     string
	// policyAgent is what policy matches on; see the function of that name.
	policyAgent string
	Profile     string
	ActorAuth   envelope.ActorAuth
	attribution edition.Attribution
	// Correlation is the vetted emit.correlation_header tag from the CONNECT
	// request. Tunnel-level events carry it; each inner request uses its own
	// header value when present and falls back to this one otherwise.
	Correlation   audit.CorrelationID
	IssuerRuntime *issuerCookieRuntime

	UpstreamRT http.RoundTripper
	SafeDial   dialFunc

	EntropyTracker *scanner.EntropyTracker
	FragmentBuffer *scanner.FragmentBuffer
	SessionMgr     *SessionManager
	Redaction      *redactionRuntime
	Proxy          *Proxy
	// receiptShard is selected once for each decrypted inner HTTP request.
	receiptShard     receipt.EmitOpts
	receiptHeader    http.Header
	activity         *handlerDecision
	upstreamAdmitted bool
	tunnelAdmission  receipt.EmitOpts
	EnvelopeEmitter  *envelope.Emitter
	// EnvelopeEmitterSet distinguishes an explicit nil admission snapshot
	// from tests that omitted the snapshot entirely.
	EnvelopeEmitterSet   bool
	Recorder             session.Recorder
	taintRecorder        session.Recorder
	taintConfig          *config.Config
	taintConfigCache     *interceptTaintConfigCache
	taintIngress         httpTaintIngress
	taint                taintDecision
	taintTask            forwardTaskAction
	slackStartup         slackIdentityStartup
	KillSwitch           *killswitch.Controller
	strictKillSwitch     bool
	sizeExemptScanBudget *sizeExemptScanBudget
}

// recordDomainBytes charges response bytes to the destination's data budget.
func (ic *InterceptContext) recordDomainBytes(n int) {
	ic.Scanner.RecordRequest(strings.ToLower(ic.TargetHost), n)
	if ic.RequestedAddress != "" {
		ic.Scanner.RecordRequest(ic.RequestedAddress, n)
	}
}

// Validate checks that required fields are set. Returns an error if any
// enforcement-critical field is nil/empty, preventing panic-on-dereference
// in the intercept pipeline. Called at entry to interceptTunnel.
func (ic *InterceptContext) Validate() error {
	if ic == nil {
		return errors.New("InterceptContext: nil receiver")
	}
	switch {
	case ic.TargetHost == "":
		return errors.New("InterceptContext: TargetHost is required")
	case ic.TargetPort == "":
		return errors.New("InterceptContext: TargetPort is required")
	case ic.Config == nil:
		return errors.New("InterceptContext: Config is required")
	case ic.Scanner == nil:
		return errors.New("InterceptContext: Scanner is required")
	case ic.CertCache == nil:
		return errors.New("InterceptContext: CertCache is required")
	case ic.Logger == nil:
		return errors.New("InterceptContext: Logger is required")
	case ic.Metrics == nil:
		return errors.New("InterceptContext: Metrics is required")
	}
	return nil
}

// interceptRecordSignal records an adaptive threat signal on the session recorder
// for the intercepted request. Handles nil rec (via decide.RecordSignal),
// disabled adaptive config, and escalation transitions (log, audit, metrics
// gauge updates). Used by newInterceptHandler to feed signals back to the
// adaptive system.
func interceptRecordSignal(ic *InterceptContext, sig session.SignalType) {
	interceptRecordFinding(ic, sig, "", "")
}

func interceptRecordFinding(ic *InterceptContext, sig session.SignalType, scannerName, reason string) {
	if !ic.Config.AdaptiveEnforcement.Enabled {
		return
	}
	sessionKey := sessionKeyFor(ic.Config, ic.Agent, ic.ClientIP, ic.ActorAuth)
	var m *metrics.Metrics
	if ic.Proxy != nil {
		m = ic.Proxy.metrics
	}
	rec := ic.Recorder
	if rec == nil {
		sm := ic.SessionMgr
		if ic.Proxy != nil {
			sm = ic.Proxy.sessionMgrPtr.Load()
		}
		if sm != nil {
			rec = sm.GetOrCreate(sessionKey)
		}
	}
	policyHash := ""
	if ic.Config != nil {
		policyHash = ic.Config.CanonicalPolicyHash()
	}
	recordAdaptiveSignalForScope(rec, interceptAdaptiveScope(ic), sig, &ic.Config.AdaptiveEnforcement, &ic.Config.Airlock, decide.EscalationParams{
		Threshold:     ic.Config.AdaptiveEnforcement.EscalationThreshold,
		Logger:        ic.Logger,
		Metrics:       m,
		Session:       sessionKey,
		ClientIP:      ic.ClientIP,
		RequestID:     ic.RequestID,
		DenialScanner: scannerName,
		DenialReason:  reason,
		PolicyHash:    policyHash,
	})
}

// interceptEmitReceipt emits a signed action receipt for a TLS-intercepted request.
// Loads the emitter from ic.Proxy at call time so long-lived tunnels always use
// the current emitter (including after key rotation on reload).
func interceptEmitReceipt(ic *InterceptContext, opts receipt.EmitOpts) error {
	return interceptEmitBoundaryReceipt(ic, opts, boundaryUpstreamSend)
}

func interceptEmitResponseReceipt(ic *InterceptContext, opts receipt.EmitOpts) error {
	return interceptEmitBoundaryReceipt(ic, opts, boundaryDownstreamDelivery)
}

func interceptEmitBoundaryReceipt(ic *InterceptContext, opts receipt.EmitOpts, boundary string) error {
	ic.activity.observeRefusal(opts.Verdict)
	opts = withInterceptTaint(ic, opts)
	if ic.Proxy == nil {
		if ic.Config != nil && ic.Config.FlightRecorder.RequireReceipts {
			if ic.Logger != nil {
				ic.Logger.LogError(audit.NewRequestLogContext(opts.RequestID), receiptEmissionError(opts, errReceiptEmitterUnavailable))
			}
			return errReceiptEmitterUnavailable
		}
		return nil
	}
	if ic.Config != nil {
		opts = withReceiptConfig(opts, ic.Config)
	}
	if ic.Proxy.v3ReceiptsEnabled() && opts.Verdict == config.ActionBlock {
		v3Opts := opts
		if ic.upstreamAdmitted || boundary == boundaryDownstreamDelivery {
			v3Opts.ActionID = ""
		}
		id := ic.Proxy.refuseEffect(receiptEffectContext(v3Opts), ic.Config, v3Opts, boundary)
		if ic.receiptHeader != nil {
			blockreason.SetRecordedReceipt(ic.receiptHeader, id)
		}
		if ic.Proxy.receiptEmitterPtr.Load() == nil && ic.Proxy.receiptGroupPtr.Load() == nil {
			return nil
		}
	}
	opts = withReceiptShard(opts, ic.receiptShard)
	if opts.Layer == nativeStreamCloseLayer {
		opts = opts.NativeTerminal()
	}
	if ic.Proxy.receiptGroupPtr.Load() != nil {
		e := ic.Proxy.receiptEmitterPtr.Load()
		if e == nil {
			return ic.Proxy.recordReceiptEmitterUnavailable(opts)
		}
		return ic.Proxy.emitReceiptWithEmitter(opts, e)
	}
	ic.Proxy.reloadMu.RLock()
	e := ic.Proxy.receiptEmitterPtr.Load()
	ic.Proxy.reloadMu.RUnlock()
	if e == nil {
		return errReceiptEmitterUnavailable
	}
	if err := e.Emit(opts); err != nil {
		ic.Proxy.logReceiptEmissionFailure(opts, err)
		// v1 stays authoritative: skip v2 when v1 failed to record.
		return err
	}
	// Dual-emit the v2 proxy_decision receipt best-effort. The atomic load is
	// current at call time so long-lived tunnels pick up the post-reload emitter.
	_ = emitV2(&ic.Proxy.v2EmitterPtr, opts, func(err error) {
		recordV2ReceiptEmitFailure(ic.Proxy.metrics)
		logV2EmitFailure(ic.Logger, &ic.Proxy.v2EmitFailLog, opts, err)
	})
	return nil
}

// interceptConfirmResponseOrBlock preserves the selected tunnel shard and
// distinguishes recorder outages from response policy findings.
func interceptConfirmResponseOrBlock(ic *InterceptContext, w http.ResponseWriter, opts receipt.EmitOpts, request ...context.Context) bool {
	opts = withInterceptTaint(ic, opts)
	collectReceiptResponseEvidence(opts, request)
	if ic.Config == nil || !ic.Config.FlightRecorder.RequireReceipts {
		return false
	}
	err := ic.Proxy.confirmResponseDecision(ic.Config, withReceiptShard(opts, ic.receiptShard))
	if err == nil {
		return false
	}
	if ic.Proxy != nil {
		ctx := context.Background()
		if len(request) > 0 && request[0] != nil {
			ctx = request[0]
		}
		actx := newHTTPAuditContext(ctx, ic.Logger, httpAuditEvent{Method: opts.Method, TargetURL: opts.Target, ClientIP: ic.ClientIP, RequestID: opts.RequestID, Agent: ic.Agent})
		ic.Proxy.logResponseReceiptBlock(ic.Logger, actx, err, TransportConnect)
	}
	writeBlockedError(w, blockInfoFor(blockreason.ResponseReceiptFailed, receiptEmissionFailedLayer).WithRequestID(opts.RequestID), receiptEmissionBlockReason, http.StatusForbidden)
	return true
}

func interceptEmitReceiptOrBlock(ic *InterceptContext, w http.ResponseWriter, actx audit.LogContext, opts receipt.EmitOpts) bool {
	if ic.Proxy.v3ReceiptsEnabled() {
		return false
	}
	var err error
	if ic.legacyReceiptsRequired() {
		err = interceptEmitRequiredReceipt(ic, opts)
	} else {
		err = interceptEmitReceipt(ic, opts)
	}
	if err != nil && ic.legacyReceiptsRequired() {
		if m := interceptReceiptMetrics(ic); m != nil {
			if errors.Is(err, errReceiptEmitterUnavailable) {
				m.RecordEmitFailure(receipt.FailReasonUnavailable)
			}
			m.RecordRequiredReceiptBlock(requiredReceiptBlockMetricReason(err), opts.Transport)
		}
		blockedErr := newReceiptEmissionBlockedRequest(err)
		ic.Logger.LogBlocked(actx, blockedErr.layer, blockedErr.detail)
		writeBlockedError(w,
			blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(opts.RequestID),
			receiptEmissionBlockReason, http.StatusForbidden)
		return true
	}
	return false
}

func interceptEmitRequiredReceipt(ic *InterceptContext, opts receipt.EmitOpts) error {
	opts = withInterceptTaint(ic, opts)
	if ic.Proxy == nil {
		if ic.Logger != nil {
			ic.Logger.LogError(audit.NewRequestLogContext(opts.RequestID), receiptEmissionError(opts, errReceiptEmitterUnavailable))
		}
		return errReceiptEmitterUnavailable
	}
	if ic.Config != nil {
		opts = withReceiptConfig(opts, ic.Config)
	}
	opts = withReceiptShard(opts, ic.receiptShard)
	if ic.Proxy.receiptGroupPtr.Load() != nil {
		e := ic.Proxy.receiptEmitterPtr.Load()
		if e == nil {
			return ic.Proxy.recordReceiptEmitterUnavailable(opts)
		}
		return ic.Proxy.emitRequiredReceiptWithEmitter(opts, e)
	}
	ic.Proxy.reloadMu.RLock()
	e := ic.Proxy.receiptEmitterPtr.Load()
	ic.Proxy.reloadMu.RUnlock()
	if e == nil {
		return errReceiptEmitterUnavailable
	}
	opts.DecisionPhase = receipt.DecisionPhaseIntent
	opts.RequireStorage = true
	if err := e.EmitDurable(opts); err != nil {
		ic.Proxy.logReceiptChannelBroken(opts, err)
		// v1 stays authoritative: skip v2 when v1 failed to record.
		return err
	}
	if err := emitRequiredV2(&ic.Proxy.v2EmitterPtr, opts, func(err error) {
		recordV2ReceiptEmitFailure(ic.Proxy.metrics)
		logV2EmitFailure(ic.Logger, &ic.Proxy.v2EmitFailLog, opts, err)
	}); err != nil {
		if markerErr := ic.Proxy.emitReceiptFailureMarker(e, opts, "proxydecision receipt emission failed", config.ActionBlock); markerErr != nil {
			return errors.Join(err, markerErr)
		}
		return err
	}
	return nil
}

func interceptEmitOutcomeReceipt(ic *InterceptContext, opts receipt.EmitOpts, verdict string, status int, bytesTransferred int64, reason string) {
	if ic == nil || !ic.legacyReceiptsRequired() {
		return
	}
	opts = withInterceptTaint(ic, opts)
	opts.DecisionPhase = receipt.DecisionPhaseOutcome
	opts.RequireStorage = true
	opts.Verdict = verdict
	opts.Layer = receiptOutcomeLayer
	opts.Pattern = receiptOutcomePattern(strconv.Itoa(status), bytesTransferred, reason)
	if ic.Proxy == nil {
		return
	}
	if ic.Config != nil {
		opts = withReceiptConfig(opts, ic.Config)
	}
	opts = withReceiptShard(opts, ic.receiptShard).NativeTerminal()
	if group := ic.Proxy.receiptGroupPtr.Load(); group != nil {
		if err := group.shards.Emit(opts); err != nil {
			ic.Proxy.logReceiptChannelBroken(opts, err)
			selected, selectErr := group.shards.SelectedEmitter(opts)
			if errors.Is(err, receipt.ErrReceiptPostAdvance) || selectErr == nil && selected.HealthError() != nil {
				group.failRequired(err)
			}
			return
		}
		if err := ic.Proxy.emitGroupV2Receipt(group, opts, false); err != nil {
			markerErr := ic.Proxy.emitReceiptFailureMarker(ic.Proxy.receiptEmitterPtr.Load(), opts, "outcome receipt emission failed", config.ActionAllow)
			failRequiredReceiptGroup(group, opts, errors.Join(err, markerErr))
		}
		return
	}
	ic.Proxy.reloadMu.RLock()
	e := ic.Proxy.receiptEmitterPtr.Load()
	ic.Proxy.reloadMu.RUnlock()
	if e == nil {
		return
	}
	if err := e.Emit(opts); err != nil {
		ic.Proxy.logReceiptChannelBroken(opts, err)
		return
	}
	if err := emitV2(&ic.Proxy.v2EmitterPtr, opts, func(err error) {
		recordV2ReceiptEmitFailure(ic.Proxy.metrics)
		logV2EmitFailure(ic.Logger, &ic.Proxy.v2EmitFailLog, opts, err)
	}); err != nil {
		_ = ic.Proxy.emitReceiptFailureMarker(e, opts, "outcome receipt emission failed", config.ActionAllow)
	}
}

func interceptReceiptMetrics(ic *InterceptContext) *metrics.Metrics {
	if ic == nil {
		return nil
	}
	if ic.Proxy != nil && ic.Proxy.metrics != nil {
		return ic.Proxy.metrics
	}
	return ic.Metrics
}

// interceptReadHeaderTimeout is the maximum time to read request headers on an
// intercepted TLS connection. 30 seconds is generous for local proxy traffic.
const interceptReadHeaderTimeout = 30 * time.Second

// scannerLabelA2A is the scanner label for A2A protocol findings in logs and
// metrics. Distinguishes A2A-specific scanning from generic body_dlp or
// response_scan findings.
const scannerLabelA2A = "a2a_scan"

// scannerLabelA2ACardSignature is the receipt/log layer for Agent Card
// signature attestation outcomes (positive verification and verification
// failures distinct from generic A2A content findings).
const scannerLabelA2ACardSignature = "a2a_card_signature"

// scannerLabelA2ACardDrift identifies Agent Card drift audit events. Benign
// descriptive drift keeps the response clean but must remain operator-visible.
const scannerLabelA2ACardDrift = "a2a_card_drift"

// interceptHandshakeTimeout is the maximum time for the client-side TLS
// handshake during interception. Prevents goroutine/semaphore exhaustion
// from malicious clients that stall during the handshake.
const interceptHandshakeTimeout = 30 * time.Second

// interceptDefaultMaxResp is the fallback maximum response size for scanning.
// Should not be reached since Validate() enforces max_response_bytes > 0,
// but provides a fail-safe for direct callers that bypass validation.
const interceptDefaultMaxResp = 5 * 1024 * 1024 // 5MB

// bufferedConn wraps a net.Conn with a bufio.Reader so that any bytes
// already buffered (e.g. from SNI peeking) are read before falling through
// to the underlying connection. This prevents data loss when passing a
// connection from verifySNI to interceptTunnel.
type bufferedConn struct {
	net.Conn
	readers   []*bufio.Reader
	remaining []int
	readerIdx int
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	for c.readerIdx < len(c.readers) {
		if c.remaining[c.readerIdx] == 0 {
			c.readerIdx++
			continue
		}
		if len(p) > c.remaining[c.readerIdx] {
			p = p[:c.remaining[c.readerIdx]]
		}
		n, err := c.readers[c.readerIdx].Read(p)
		c.remaining[c.readerIdx] -= n
		return n, err
	}
	return c.Conn.Read(p)
}

// CloseWrite preserves directional shutdown when the connection supports it.
func (c *bufferedConn) CloseWrite() error {
	if conn, ok := c.Conn.(closeWriter); ok {
		return conn.CloseWrite()
	}
	return nil
}

// wrapBuffered returns a net.Conn that reads from the bufio.Reader first
// (draining any buffered bytes from SNI peeking), then falls through to
// the underlying connection. If nothing is buffered, returns conn as-is.
func wrapBuffered(conn net.Conn, r *bufio.Reader) net.Conn {
	return wrapBufferedReaders(conn, r)
}

func wrapBufferedReaders(conn net.Conn, readers ...*bufio.Reader) net.Conn {
	bufferedReaders := make([]*bufio.Reader, 0, len(readers))
	remaining := make([]int, 0, len(readers))
	for _, reader := range readers {
		if reader == nil || len(bufferedReaders) > 0 && bufferedReaders[len(bufferedReaders)-1] == reader {
			continue
		}
		if buffered := reader.Buffered(); buffered > 0 {
			bufferedReaders = append(bufferedReaders, reader)
			remaining = append(remaining, buffered)
		}
	}
	if len(bufferedReaders) > 0 {
		return &bufferedConn{Conn: conn, readers: bufferedReaders, remaining: remaining}
	}
	return conn
}

// dialFunc is a function signature for dialing TCP connections.
// The proxy passes its SSRF-safe dialer to prevent DNS rebinding TOCTOU.
type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// interceptTunnel performs TLS MITM on a hijacked CONNECT tunnel.
// It terminates TLS with the client using a forged cert, creates an
// http.Server to read inner requests, scans them, and forwards to
// upstream via the provided RoundTripper (or a new http.Transport).
// The ctx controls the overall tunnel lifetime including the TLS handshake.
// The safeDial parameter provides SSRF-safe TCP dialing for the upstream
// connection, preventing DNS rebinding between the scanner check and dial.
func interceptTunnel(
	ctx context.Context,
	clientConn net.Conn,
	ic *InterceptContext,
) error {
	if err := ic.Validate(); err != nil {
		return fmt.Errorf("intercept setup: %w", err)
	}

	// Client-side TLS config with forged cert from cache.
	tlsCfg := &tls.Config{
		GetCertificate: func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
			cert, err := ic.CertCache.Get(ic.TargetHost)
			if err == nil {
				ic.Metrics.SetTLSCertCacheSize(float64(ic.CertCache.Size()))
			}
			return cert, err
		},
		NextProtos: []string{"h2", "http/1.1"},
		MinVersion: tls.VersionTLS12,
	}

	// TLS handshake with client. Set a deadline to prevent goroutine
	// accumulation from clients that stall during the handshake.
	handshakeDeadline := time.Now().Add(interceptHandshakeTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(handshakeDeadline) {
		handshakeDeadline = ctxDeadline
	}
	if err := clientConn.SetDeadline(handshakeDeadline); err != nil {
		ic.Metrics.RecordTLSIntercept("deadline_error")
		return fmt.Errorf("set handshake deadline: %w", err)
	}

	ictx := newConnectAuditContext(ic.actorAuthContext(), ic.Logger, net.JoinHostPort(ic.TargetHost, ic.TargetPort), ic.ClientIP, ic.RequestID, ic.Agent)

	tlsConn := tls.Server(clientConn, tlsCfg)
	handshakeStart := time.Now()
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		ic.Metrics.RecordTLSIntercept("handshake_error")
		if requestClientCanceled(ctx) {
			logRequestCanceled(ic.Logger, ictx, err.Error())
		} else {
			ic.Logger.LogBlocked(ictx, "tls_handshake_error", err.Error())
		}
		return fmt.Errorf("client TLS handshake: %w", err)
	}
	ic.Metrics.RecordTLSHandshake("client", time.Since(handshakeStart))

	// Clear the handshake deadline so it doesn't affect request serving.
	_ = clientConn.SetDeadline(time.Time{})
	defer tlsConn.Close() //nolint:errcheck // best effort

	// Create upstream transport if not provided (tests inject mock).
	upstreamRT := ic.UpstreamRT
	if upstreamRT == nil {
		upstream := &http.Transport{
			DialTLSContext: func(dialCtx context.Context, network, _ string) (net.Conn, error) {
				addr := net.JoinHostPort(ic.TargetHost, ic.TargetPort)
				// Use SSRF-safe dialer for the TCP connection to prevent
				// DNS rebinding TOCTOU between the scanner check and dial.
				var rawConn net.Conn
				var dialErr error
				if ic.SafeDial != nil {
					rawConn, dialErr = ic.SafeDial(dialCtx, network, addr)
				} else {
					// Fallback for tests that don't provide a dialer.
					rawConn, dialErr = (&net.Dialer{}).DialContext(dialCtx, network, addr)
				}
				if dialErr != nil {
					return nil, dialErr
				}
				// Layer TLS on top of the SSRF-validated TCP connection.
				tlsCfg := &tls.Config{
					ServerName: ic.TargetHost,
					NextProtos: []string{"h2", "http/1.1"},
					MinVersion: tls.VersionTLS12,
				}
				start := time.Now()
				tlsUpstream := tls.Client(rawConn, tlsCfg)
				if err := tlsUpstream.HandshakeContext(dialCtx); err != nil {
					_ = rawConn.Close()
					return nil, err
				}
				ic.Metrics.RecordTLSHandshake("upstream", time.Since(start))
				return tlsUpstream, nil
			},
			ForceAttemptHTTP2:  true, // required with custom DialTLSContext for h2
			DisableCompression: true, // force identity encoding for scanning
		}
		defer upstream.CloseIdleConnections()
		upstreamRT = upstream
	}

	// Serve via http.Server on single-connection listener.
	// http.Server handles HTTP/2 when negotiated via ALPN.
	ln := newSingleConnListener(tlsConn)
	handler := newInterceptHandler(ic, upstreamRT)
	var activeRequests sync.WaitGroup
	var requestMu sync.Mutex
	acceptRequests := true
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requestMu.Lock()
			if !acceptRequests {
				requestMu.Unlock()
				panic(http.ErrAbortHandler)
			}
			activeRequests.Add(1)
			requestMu.Unlock()
			defer activeRequests.Done()
			handler.ServeHTTP(w, r)
		}),
		ReadHeaderTimeout: interceptReadHeaderTimeout,
		// Every request served inside the tunnel inherits the grade that says
		// how this connection's agent label was established. Without this the
		// inner requests start from a bare context, so the envelope-failure,
		// authority-mismatch, and primary audit events below all reported
		// unknown provenance even though the tunnel knew the real grade.
		BaseContext: ic.tunnelBaseContext(ctx),
		ConnState: func(_ net.Conn, state http.ConnState) {
			// Close the listener when the connection finishes so Serve()
			// exits promptly instead of blocking on Accept() forever.
			if state == http.StateClosed {
				_ = ln.Close()
			}
		},
	}

	// Shut down the server when the context expires (tunnel deadline) to
	// prevent goroutine leaks from srv.Serve blocking on Accept forever.
	// The done channel stops this goroutine when Serve returns normally,
	// preventing accumulation under high CONNECT throughput.
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = srv.Close()
		case <-done:
		}
	}()

	// Serve blocks until the connection closes or the server is shut down.
	// Normal termination returns http.ErrServerClosed (from srv.Close above)
	// or net.ErrClosed (from listener). Both are expected.
	stopCapacityClose := ic.tunnelAdmission.NativeLease.OnStop(func() {
		// Shutdown closes idle connections and lets admitted requests finish.
		_ = srv.Shutdown(context.WithoutCancel(ctx))
	})
	defer stopCapacityClose()
	err := srv.Serve(ln)
	close(done)
	// HTTP/2 connection shutdown can outlive Serve: wait for the active
	// request handlers to finish body cleanup and outcome emission. Fence
	// admission under the same lock as Add so no late handler races Wait.
	requestMu.Lock()
	acceptRequests = false
	requestMu.Unlock()
	activeRequests.Wait()
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// newInterceptHandler returns an http.Handler that scans and forwards
// intercepted requests. It enforces authority matching, body/header DLP,
// and response injection scanning.
func newInterceptHandler(
	ic *InterceptContext,
	upstream http.RoundTripper,
) http.Handler {
	target := net.JoinHostPort(ic.TargetHost, ic.TargetPort)
	// Initialize the shared budget before taking request-local context copies.
	_ = interceptSizeExemptScanBudget(ic)
	taintCache := &interceptTaintConfigCache{}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w = withBlockCard(ic.Proxy.eventLookupWriter(w), r)
		taintIngress := captureHTTPTaintIngress(r)
		r = withholdRequestMethod(ic.Proxy.withReceiptEvidence(r))
		// Registered first so it runs last; see responseExposureHolds.
		exposureHolds := &responseExposureHolds{}
		defer exposureHolds.finish()
		requestContext := *ic
		ic := &requestContext
		ic.activity = beginDecision(r.Context(), transportInterceptReceipt)
		defer ic.activity.finishResponse(w.Header())
		ic.taintConfigCache = taintCache
		ic.taintIngress = taintIngress
		ic.receiptHeader = w.Header()
		w = ic.Proxy.withAdaptiveRefusal(w, adaptiveRefusalOptions{config: ic.Config, agent: ic.Agent, clientIP: ic.ClientIP, auth: ic.ActorAuth, host: func() string { return ic.TargetHost }, transport: "intercept", activity: ic.activity, level: func() int { return interceptEscalationLevel(ic) }})
		if ic.Proxy != nil {
			var admissionErr error
			ic.receiptShard, admissionErr = ic.Proxy.reserveReceiptAdmission()
			if admissionErr != nil {
				refuseReceiptAdmission(w, admissionErr, ic.activity)
				return
			}
			defer ic.receiptShard.ReleaseNativeAdmission()
			requestCtx, stopNativeRequest := ic.Proxy.nativeRequestContext(r.Context(), w, ic.receiptShard)
			defer stopNativeRequest()
			warnCtx, finishWarnings := ic.Proxy.receiptWarningContext(requestCtx, ic.receiptShard)
			defer finishWarnings()
			r = r.WithContext(context.WithValue(warnCtx, ctxKeyReceiptShard, ic.receiptShard))
		}
		if !ic.Proxy.stateIdentityConfigCurrent(ic.Config, ic.ActorAuth) {
			ic.Logger.LogBlocked(newHTTPAuditContext(r.Context(), ic.Logger, httpAuditEvent{Method: r.Method, TargetURL: r.URL.String(), ClientIP: ic.ClientIP, RequestID: ic.RequestID, Agent: ic.Agent}), "identity_reload", stateIdentityReloadReason)
			ic.Metrics.RecordTLSRequestBlocked("identity_reload")
			_ = interceptEmitReceipt(ic, receipt.EmitOpts{ActionID: receipt.NewActionID(), Verdict: config.ActionBlock, Layer: "identity_reload", Pattern: stateIdentityReloadReason, Transport: "intercept", Method: r.Method, Target: target, RequestID: ic.RequestID, Agent: ic.Agent})
			writeBlockedError(w, blockInfoFor(blockreason.CrossRequestDeny, "identity_reload").WithRequestID(ic.RequestID), stateIdentityReloadReason, http.StatusForbidden)
			return
		}
		reqStart := time.Now()
		// Inner request headers are visible here after TLS termination, so
		// the inner request's own tag wins over the CONNECT request's. The
		// per-request Logger copy carries it into every event this request
		// emits, including events not built from an audit context.
		if inner := requestCorrelation(r, ic.Config, ic.Scanner); !inner.IsZero() {
			ic.Correlation = inner
		}
		ic.Logger = ic.Logger.WithCorrelation(ic.Correlation)
		r = r.WithContext(withCorrelation(r.Context(), ic.Correlation))

		// One timing line per intercepted request, on every exit path, so an
		// operator can split Pipelock's own time from the destination's wait.
		// The wrapper adds no optional interfaces; code that needs one asks
		// the server's own writer, so no capability is advertised falsely.
		timing := &interceptTimingWriter{ResponseWriter: w}
		w = timing
		var upstreamWait time.Duration
		var requestBodyElapsed *time.Duration
		var requestBodyCanceledRead bool
		// Set only when the transport reports the request fully written, so a
		// DNS, dial, TLS or dial-guard failure records no upstream wait.
		var reachedUpstream atomic.Bool
		defer func() {
			// Destination only. A blocked request's path or query can carry
			// the very secret its block event redacts, so this line never
			// records either.
			canceled := r.Context().Err() != nil && !requestBodyCanceledRead
			timingCtx := newHTTPAuditContext(r.Context(), ic.Logger, httpAuditEvent{Method: r.Method, TargetURL: "https://" + target, ClientIP: ic.ClientIP, RequestID: ic.RequestID, Agent: ic.Agent})
			ic.Logger.LogInterceptHTTP(timingCtx, audit.InterceptTiming{
				StatusCode:      timing.finalStatus(canceled),
				SizeBytes:       timing.bytes,
				Duration:        time.Since(reqStart),
				Upstream:        upstreamWait,
				RequestBody:     requestBodyElapsed,
				ReachedUpstream: reachedUpstream.Load(),
				RequestCanceled: canceled,
			})
		}()

		// Pre-generate a single ActionID for correlation between envelope and receipt.
		actionID := receipt.NewActionID()
		if ic.Recorder == nil && ic.Proxy != nil && ic.Proxy.taintRecorder != nil {
			ic.Recorder = ic.Proxy.taintRecorder
		}
		if ic.Recorder == nil {
			sm := ic.SessionMgr
			if ic.Proxy != nil {
				sm = ic.Proxy.sessionMgrPtr.Load()
			}
			if sm != nil {
				sess := sm.GetOrCreate(sessionKeyFor(ic.Config, ic.Agent, ic.ClientIP, ic.ActorAuth))
				if sess == nil {
					capacityCtx := newHTTPAuditContext(r.Context(), ic.Logger, httpAuditEvent{
						Method: r.Method, TargetURL: target, ClientIP: ic.ClientIP, RequestID: ic.RequestID, Agent: ic.Agent,
					})
					ic.Logger.LogBlocked(capacityCtx, sessionCapacityLayer, session.ErrCapacity.Error())
					ic.Metrics.RecordTLSRequestBlocked(sessionCapacityLayer)
					_ = interceptEmitReceipt(ic, receipt.EmitOpts{
						ActionID: actionID, Verdict: config.ActionBlock,
						Layer: sessionCapacityLayer, Pattern: session.ErrCapacity.Error(),
						Transport: "intercept", Method: r.Method, Target: target,
						RequestID: ic.RequestID, Agent: ic.Agent,
					})
					writeBlockedError(w, blockInfoFor(blockreason.DataBudget, sessionCapacityLayer).WithRequestID(ic.RequestID), session.ErrCapacity.Error(), http.StatusServiceUnavailable)
					return
				}
				ic.Recorder = sess
			}
		}

		// URL reconstruction: origin-form to absolute. Do this before
		// inbound envelope verification so signatures that cover
		// @target-uri are checked against the same absolute URI that the
		// upstream transport will see.
		r.URL.Scheme = schemeHTTPS
		r.URL.Host = target
		r.RequestURI = "" // required for http.Transport

		// Inbound envelope verification happens BEFORE strip so that
		// federated peers' signed envelopes are accepted rather than
		// silently dropped. Every other transport (CONNECT, fetch,
		// WebSocket, reverse proxy) verifies-then-strips; the TLS-MITM
		// inner request path is the only one that previously stripped
		// without verifying - leaving forged or replayed inner-request
		// envelopes unchecked when verify_inbound is enabled.
		r, methodFinding := admitRequestMethod(r, ic.Config, ic.Scanner, scanner.DLPWarnContext{
			URL: r.URL.String(), Target: target, ClientIP: ic.ClientIP, RequestID: ic.RequestID,
			Agent: ic.Agent, Transport: "intercept", PolicyHash: ic.Config.CanonicalPolicyHash(),
		}, ic.Metrics)
		if ic.Proxy != nil && !methodFinding.refused() {
			if err := withOutboundRequestMethod(r, func() error { return ic.Proxy.verifyInboundEnvelope(r, ic.Config) }); err != nil {
				pattern := inboundEnvelopeFailurePattern(err)
				ic.Logger.LogBlocked(newHTTPAuditContext(r.Context(), ic.Logger, httpAuditEvent{Method: r.Method, TargetURL: r.URL.String(), ClientIP: ic.ClientIP, RequestID: ic.RequestID, Agent: ic.Agent}),
					blockLayerMediationEnvelope, pattern)
				ic.Metrics.RecordTLSRequestBlocked(blockLayerMediationEnvelope)
				_ = interceptEmitReceipt(ic, receipt.EmitOpts{
					ActionID:  actionID,
					Verdict:   config.ActionBlock,
					Layer:     blockLayerMediationEnvelope,
					Pattern:   pattern,
					Transport: "intercept",
					Method:    r.Method,
					Target:    schemeHTTPS + "://" + r.Host + r.URL.RequestURI(),
					RequestID: ic.RequestID,
					Agent:     ic.Agent,
				})
				writeBlockedError(w,
					blockInfoFor(blockreason.EnvelopeVerifyFailed, blockLayerMediationEnvelope).WithRequestID(ic.RequestID),
					"inbound mediation envelope verification failed", http.StatusForbidden)
				return
			}
		}
		// Strip inbound mediation envelope headers to prevent forgery.
		// Runs after verification so verified envelopes from trusted
		// peers do not survive to upstreams either - strip is
		// unconditional; the verifier decides whether the envelope was
		// trusted before we drop it.
		envelope.StripInbound(r.Header)

		// Authority check: Host must match CONNECT target (host:port).
		// Prevents domain fronting where the agent CONNECTs to allowed.com
		// but sends Host: evil.com inside the encrypted tunnel. Also prevents
		// port mismatch (e.g. Host: example.com:8443 inside tunnel to :443).
		reqHost, reqPort, splitErr := net.SplitHostPort(r.Host)
		if splitErr != nil {
			// No port in Host header: treat as default HTTPS port.
			reqHost = r.Host
			reqPort = "443"
		}
		if !strings.EqualFold(reqHost, ic.TargetHost) || reqPort != ic.TargetPort {
			mismatch := r.Host + " vs " + target
			mismatchURL := schemeHTTPS + "://" + net.JoinHostPort(reqHost, reqPort) + r.URL.RequestURI()
			ic.Logger.LogBlocked(newHTTPAuditContext(r.Context(), ic.Logger, httpAuditEvent{Method: r.Method, TargetURL: mismatchURL, ClientIP: ic.ClientIP, RequestID: ic.RequestID, Agent: ic.Agent}), "tls_authority_mismatch", "authority mismatch: "+mismatch)
			ic.Metrics.RecordTLSRequestBlocked("authority_mismatch")
			_ = interceptEmitReceipt(ic, receipt.EmitOpts{
				ActionID:  actionID,
				Verdict:   config.ActionBlock,
				Layer:     "tls_authority_mismatch",
				Pattern:   "authority mismatch: " + mismatch,
				Transport: "intercept",
				Method:    r.Method,
				Target:    schemeHTTPS + "://" + r.Host + r.URL.RequestURI(),
				RequestID: ic.RequestID,
				Agent:     ic.Agent,
			})
			writeBlockedError(w,
				blockInfoFor(blockreason.AuthorityMismatch, "").WithRequestID(ic.RequestID),
				"authority mismatch: blocked", http.StatusForbidden)
			return
		}

		// Build shared audit context AFTER URL reconstruction so actx.URL
		// contains the full intercepted URL, not just the origin-form path.
		actx := newHTTPAuditContext(r.Context(), ic.Logger, httpAuditEvent{Method: r.Method, TargetURL: r.URL.String(), ClientIP: ic.ClientIP, RequestID: ic.RequestID, Agent: ic.Agent})

		// Track whether any finding occurred (URL, body DLP, or response scan).
		// RecordClean is only applied when the request was fully clean so that
		// warn/strip findings do not contribute to score decay.
		hasFinding := false
		interceptHeaderWarningPattern := ""
		var interceptRedactionReport *redact.Report
		var interceptGate ContractGateOutput
		withInterceptRedaction := func(opts receipt.EmitOpts) receipt.EmitOpts {
			opts.RedactionProfile = ic.Config.Redaction.DefaultProfile
			opts.RedactionReport = interceptRedactionReport
			if interceptGate.HasContractContext() {
				opts = withContractReceipt(interceptGate, opts)
			}
			return withInterceptTaint(ic, opts)
		}

		// Scan the full URL through the DLP pipeline. The CONNECT handler only
		// scans the synthetic host URL; inside the intercepted tunnel we have
		// the real path and query, which may contain exfiltrated secrets.
		targetURL := r.URL.String()
		emitKillSwitchBlock := func() {
			ic.Logger.LogBlocked(actx, "kill_switch", killSwitchActiveReason)
			ic.Metrics.RecordKillSwitchDenial("intercept", killSwitchEgressEndpoint)
			_ = interceptEmitReceipt(ic, receipt.EmitOpts{
				ActionID:  actionID,
				Verdict:   config.ActionBlock,
				Layer:     "kill_switch",
				Pattern:   killSwitchActiveReason,
				Transport: "intercept",
				Method:    r.Method,
				Target:    targetURL,
				RequestID: ic.RequestID,
				Agent:     ic.Agent,
			})
			writeBlockedError(w,
				blockInfoFor(blockreason.KillSwitchActive, "").WithRequestID(ic.RequestID),
				"kill switch active", http.StatusServiceUnavailable)
		}

		// Kill switch re-check for intercepted CONNECT tunnels.
		// Raw relay (relay.go) polls this per copy iteration. Intercepted
		// tunnels must check per inner request. Use IsActiveForIP (not
		// IsActiveHTTP) because inner request paths belong to the upstream
		// origin - /health and /metrics exemptions must not apply here.
		if ic.KillSwitch != nil {
			d := egressKillSwitchDecision(ic.KillSwitch, ic.ClientIP, ic.strictKillSwitch)
			if d.Active {
				// Keep the taint evidence on the denial without reading the body.
				initInterceptTaint(ic, r)
				// Evaluate the contract gate purely so the kill-switch
				// receipt carries any active-contract context (policy
				// sources, contract hash, generation). The runtime
				// guarantees that KillSwitchActive=true returns
				// Verdict=Block with WinningSource=KillSwitch, so we
				// never branch on the verdict - kill switch always wins.
				if gate, gateErr := EvaluateGate(ContractGateInput{
					Loader:           interceptContractLoader(ic),
					Agent:            cmp.Or(ic.policyAgent, ic.Agent),
					URL:              targetURL,
					Method:           outboundRequestMethod(r),
					EffectiveAction:  config.ActionAllow,
					ScannerVerdict:   config.ActionAllow,
					KillSwitchActive: true,
					Transport:        "intercept",
				}); gateErr == nil {
					interceptGate = gate
				}
				emitKillSwitchBlock()
				return
			}
		}
		// Settle an empty unknown-length HTTP/2 body before taint classifies it.
		r = settleUnknownLengthHandshakeBody(r, unknownLengthBodyWait, ic.confirmedSlackQuery(r))

		// Classify the inner request with the same destination airlock lookup
		// as the outer CONNECT. A scoped quarantine can coexist with a
		// normal session-wide tier.
		if interceptSess, ok := ic.Recorder.(*SessionState); ok && interceptSess != nil {
			for _, scope := range tunnelAdaptiveScopes(ic.TargetHost, ic.RequestedAddress) {
				tier := airlockTierForScope(interceptSess, scope)
				if tier != config.AirlockTierNone {
					allowed, reason := ClassifyRequestAction(tier, r, TransportConnect, true)
					if !allowed {
						ic.Logger.LogAirlockDeny(interceptSess.key, tier, TransportConnect, r.Method, ic.ClientIP, ic.RequestID)
						ic.Metrics.RecordAirlockDenial(tier, TransportConnect, r.Method)
						ic.Metrics.RecordTLSRequestBlocked("airlock")
						writeBlockedError(w,
							blockInfoFor(blockreason.AirlockActive, "").WithRequestID(ic.RequestID),
							"airlock: "+reason+"; "+airlockBlockDetail(adaptiveAudit{ic.Logger, ic.ClientIP, ic.RequestID}, interceptSess, ic.Config, scope, tier), http.StatusForbidden)
						return
					}
				}
			}
		}

		initInterceptTaint(ic, r)
		ic.slackStartup = ic.beginSlackIdentityStartup(r)

		interceptScanCtx := scanner.WithDLPWarnContext(r.Context(), scanner.DLPWarnContext{
			Method: r.Method, URL: targetURL, Target: target,
			ClientIP: ic.ClientIP, RequestID: ic.RequestID,
			Agent: ic.Agent, Transport: "intercept", PolicyHash: ic.Config.CanonicalPolicyHash(),
		})
		interceptScanCtx = scanner.WithOAuthAuthorizationMethod(interceptScanCtx, r.Method)
		if ic.Proxy != nil {
			interceptScanCtx = scanner.WithOAuthAuthorizationPolicy(interceptScanCtx, ic.Proxy.CurrentConfig())
		}
		r = r.WithContext(interceptScanCtx)
		issuerProof := issuerDeliveryProof{}
		replay := ic.issuerReplayScope()
		// replayRelieved marks a URL allowed only through replay evidence; the
		// evidence must still be current when the request is sent.
		replayRelieved := false
		// numericReliefSets holds each value set that earned numeric card-join
		// relief; every set must still be issued when the request is sent.
		var numericReliefSets [][]string
		numericReliefSession := ""
		numericRelieved := false
		evidence := ic.Proxy.newHTTPEgress(r.Context(), ic.Config, ic.Scanner, r.URL, egressevidence.TransportIntercept)
		defer evidence.close()
		if methodFinding.refused() {
			if methodFinding.err != nil {
				defer evidence.incomplete()
			}
			if len(methodFinding.matches) == 0 {
				refuseTextDLPScanErrorForContext(r.Context(), w, ic.Logger, actx, ic.RequestID, methodFinding.err)
				return
			}
			result := methodFinding.result()
			evidence.matches(httpMethod, methodFinding.matches, true, egressevidence.ByteFormOriginal)
			interceptRecordFinding(ic, session.SignalBlock, result.Scanner, result.Reason)
			ic.Logger.LogBlocked(actx, result.Scanner, result.Reason)
			ic.Metrics.RecordTLSRequestBlocked("method_dlp")
			_ = interceptEmitReceipt(ic, receipt.EmitOpts{
				ActionID: actionID, Verdict: config.ActionBlock, Layer: result.Scanner, Pattern: result.Reason,
				Transport: "intercept", Method: r.Method, Target: targetURL, RequestID: ic.RequestID, Agent: ic.Agent,
			})
			writeBlockedError(w, blockInfoFor(blockreason.DLPMatch, result.Scanner).WithRequestID(ic.RequestID),
				"blocked: "+result.Reason, http.StatusForbidden)
			return
		}
		if methodFinding != nil {
			evidence.matches(httpMethod, methodFinding.matches, false, egressevidence.ByteFormOriginal)
			evidence.matches(httpMethod, methodFinding.informational, false, egressevidence.ByteFormOriginal)
		}
		if methodFinding.observed() {
			hasFinding = true
			interceptRecordFinding(ic, session.SignalWarning, scanner.ScannerDLP, methodFinding.reason())
			ic.Logger.LogAnomaly(actx, scanner.ScannerDLP, methodFinding.reason(), 1)
		}
		urlCheck := ic.Metrics.BeginEgressCheck()
		urlResult := ic.Scanner.ScanWithReservation(interceptScanCtx, targetURL, ic.RateReservation)
		urlCheckStatus := egressobserve.URL(urlResult)
		urlCheck.Finish(urlCheckStatus)
		evidence.checkURL(urlCheckStatus)
		// Count the selected scan once, as soon as the issuer rescan below has
		// settled it. A streamed response keeps this handler open until the
		// stream ends, so waiting for return would hide the count meanwhile.
		// The defer covers the returns before that point.
		urlDecisionsRecorded := false
		recordURLDecisions := func() {
			if !urlDecisionsRecorded {
				urlDecisionsRecorded = true
				ic.Metrics.RecordURLDecisions("intercept", urlResult.Decisions)
			}
		}
		defer recordURLDecisions()
		// A host label is relieved only for a URL a delegated source issued, so
		// a blocked subdomain finding enters the rescan only with that evidence.
		issuedHostFinding := entropyFinding(urlResult) && urlResult.Scanner == scanner.ScannerSubdomainEntropy
		// A DLP finding enters the rescan only when the request carries a
		// query: the one relief it can receive is for views that join query
		// values the destination itself issued.
		joinedDLPFinding := !urlResult.Allowed && urlResult.Scanner == scanner.ScannerDLP && r.URL.RawQuery != ""
		if (!urlResult.Allowed && urlResult.Scanner == scanner.ScannerEntropy &&
			(strings.HasPrefix(urlResult.Reason, "high entropy query param ") ||
				strings.HasPrefix(urlResult.Reason, "high entropy path segment "))) || issuedHostFinding || joinedDLPFinding {
			store, idStore := ic.issuerQueryStore(), ic.issuerServerIDStore()
			session := sessionKeyFor(ic.Config, ic.Agent, ic.ClientIP, ic.ActorAuth)
			// Evidence that the delegated source issued exactly this URL. It is
			// checked only on a blocked result, so ordinary traffic pays nothing.
			issuedURL := ic.issuedLocationAllowedContext(r.Context(), store, session, r.URL)
			if (store != nil || idStore != nil) && (!issuedHostFinding || issuedURL) {
				allowed := false
				// The receipt names the widest rule that admitted a value:
				// a delegated redirect outranks a cross-host OAuth callback,
				// which outranks a same-host issue.
				allowKind := issuerQueryObserved
				issuedUsed := false
				resourceUsed := false
				allowCtx := scanner.WithIssuerPathAllowance(interceptScanCtx, func(escapedPath string) bool {
					if issuedURL && escapedPath == r.URL.EscapedPath() {
						issuedUsed = true
						allowed = true
						return true
					}
					if store == nil || escapedPath != r.URL.EscapedPath() {
						return false
					}
					// Whole path, same origin: a link the origin itself served.
					if store.pathIssued(session, r.URL) {
						allowed = true
						return true
					}
					// Whole path, declared resource: a file an allowed and
					// delivered page or stylesheet declared. Only a bodyless
					// GET or HEAD qualifies, judged from the parsed request.
					// Path entropy is the only check this skips.
					if !store.resourcePathIssuedContext(r.Context(), session, r.URL) || !resourceRequestShape(r) {
						return false
					}
					// An HTTP/2 stream can delay its EOF while a reload or
					// eviction removes the evidence. Recheck after that wait.
					if ic.issuerQueryStore() != store || !store.resourcePathIssued(session, r.URL) {
						return false
					}
					resourceUsed = true
					// Keep the provenance with the decision that consumed the
					// permission. Eviction during the rest of the rescan or its
					// receipt must not promote this request to a fresh root. A
					// file only its own origin declared is a root already.
					issuerProof.derived = !store.ownFileOnly(session, r.URL)
					allowed = true
					return true
				})
				allowCtx = scanner.WithIssuerSegmentAllowance(allowCtx, func(segment string) bool {
					// One whole segment, same origin: an object ID the origin
					// introduced in a response, never one the session sent.
					if !idStore.serverIDIssued(session, r.URL, segment) {
						return false
					}
					if allowKind == issuerQueryObserved {
						allowKind = issuerQueryServerID
					}
					allowed = true
					return true
				})
				if issuedURL {
					allowCtx = scanner.WithIssuerHostAllowance(allowCtx, func(hostname string) bool {
						if canonicalRedirectHost(hostname) != canonicalRedirectHost(r.URL.Hostname()) {
							return false
						}
						issuedUsed = true
						allowed = true
						return true
					})
				}
				allowCtx = scanner.WithIssuerQueryAllowance(allowCtx, func(key, value string) bool {
					if store == nil {
						return false
					}
					// Only this request's own query values: the whole URL matched
					// evidence above, so nothing carried by another URL qualifies.
					if issuedURL && slices.Contains(r.URL.Query()[key], value) {
						issuedUsed = true
						allowed = true
						return true
					}
					// r.URL is absolute here: the handler rebuilt it from
					// origin form (scheme and host) before any scan ran.
					kind, ok := store.match(session, r.URL, key, value)
					if !ok {
						// A value that is only this request's own Referer or
						// Origin origin adds nothing the destination lacks, but
						// only for an origin that served this session a document:
						// those headers are written by the agent.
						if origin, echoed := pageOriginEchoed(r.Header, value); echoed && store.documentServed(session, origin) {
							if allowKind == issuerQueryObserved {
								allowKind = issuerQueryPageOrigin
							}
							allowed = true
							return true
						}
						return false
					}
					if kind == issuerQueryOAuthRedirect {
						// The store survives an enabled reload, so a value
						// recorded before the operator turned on body entropy
						// blocking is checked against the current policy too.
						if !ic.oauthCrossHostPermitted() {
							return false
						}
						allowKind = kind
					}
					allowed = true
					return true
				})
				joinedUsed := false
				numericCardJoinUsed := false
				if joinedDLPFinding {
					allowCtx = scanner.WithIssuerJoinedViewAllowance(allowCtx, func(escapedPath string, _ url.Values) (bool, bool) {
						// The current generation must still vouch for the exact URL.
						// The delegated redirect check above can wait for delivery
						// while identity policy changes or the store is replaced.
						if escapedPath != r.URL.EscapedPath() || !ic.issuerQueryStore().urlIssued(session, r.URL) {
							return false, false
						}
						joinedUsed = true
						return true, true
					})
					allowCtx = scanner.WithIssuerNumericCardJoinAllowance(allowCtx, func(values []string) bool {
						// Require TrustedForIdentity grade and the live evidence
						// generation, matching issuerServerIDStore.
						if !ic.issuerServerIDStore().numericIDsIssued(session, r.URL, values) {
							return false
						}
						numericCardJoinUsed = true
						numericReliefSets = append(numericReliefSets, append([]string(nil), values...))
						numericReliefSession = session
						return true
					})
				}
				var replayUsed bool
				if issuerReplayAuthorityMatches(r) {
					allowCtx = replay.scanContext(allowCtx, r.URL, &replayUsed)
				}
				rescanCheck := ic.Metrics.BeginEgressCheck()
				rescanned := ic.Scanner.ScanWithReservation(allowCtx, targetURL, ic.RateReservation)
				rescanCheckStatus := egressobserve.URL(rescanned)
				rescanCheck.Finish(rescanCheckStatus)
				evidence.checkURL(rescanCheckStatus)
				if resourceUsed && allowKind == issuerQueryObserved {
					allowKind = issuerQueryResourcePath
				}
				if issuedUsed {
					allowKind = issuerQueryIssuedRedirect
				}
				if allowed || joinedUsed || replayUsed || numericCardJoinUsed {
					urlResult = rescanned
					if rescanned.Allowed {
						var kinds []issuerQueryKind
						if joinedUsed {
							kinds = append(kinds, issuerQueryJoinedView)
						}
						if numericCardJoinUsed {
							kinds = append(kinds, issuerQueryNumericCardJoin)
							numericRelieved = true
						}
						if allowed {
							kinds = append(kinds, allowKind)
						}
						if replayUsed {
							kinds = append(kinds, issuerQueryReplay)
							replayRelieved = true
						}
						if err := ic.recordIssuerQueryAllows(actx, r, targetURL, kinds); err != nil {
							if refuseReceiptCapacity(w, err, ic.activity) {
								return
							}
							blockedErr := newIssuerAllowReceiptBlockedRequest(err)
							ic.Logger.LogBlocked(actx, blockedErr.layer, blockedErr.detail)
							writeBlockedError(w,
								blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(ic.RequestID),
								"blocked: "+blockedErr.reason, http.StatusForbidden)
							return
						}
					}
				}
			}
		}
		// An open tunnel is held to the address's budget too, not only a new one.
		if urlResult.Allowed && ic.RequestedAddress != "" {
			if spent := ic.Scanner.CheckDataBudget(ic.RequestedAddress); !spent.Allowed {
				// Only the verdict changes. What the scan recorded about the URL
				// still has to reach evidence if audit mode lets it through.
				urlResult.Allowed, urlResult.Reason, urlResult.Scanner = false, spent.Reason, spent.Scanner
				urlResult.Hint, urlResult.Score, urlResult.Class = spent.Hint, spent.Score, spent.Class
			}
		}
		if evidence != nil {
			evidence.sentURLResult(httpTarget, ic.Scanner, targetURL, withoutAgentHint(r.URL), urlResult, urlResultBlocks(ic.Config, ic.Scanner, targetURL, urlResult))
		}
		recordURLDecisions()
		// Provenance is judged now, before the response exists, so evidence that
		// is evicted while the request is in flight cannot turn a derived
		// request into a root. The cleanliness proof stays false until the
		// buffered response is delivered below.
		issuerProof.derived = issuerProof.derived || ic.resourceDerived(r.URL)
		if ic.Proxy != nil {
			if err := ic.Proxy.recordCredentialAudienceAllows(ic.Config, actx, urlResult.CredentialAudienceAllows, TransportConnect, r.Method, targetURL, ic.RequestID, ic.Agent, withReceiptCredentialContext(ic.receiptShard, r.Context())); err != nil {
				if refuseReceiptCapacity(w, err, ic.activity) {
					return
				}
				blockedErr := newCredentialAudienceReceiptBlockedRequest(err)
				ic.Logger.LogBlocked(actx, blockedErr.layer, blockedErr.detail)
				writeBlockedError(w,
					blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(ic.RequestID),
					"blocked: "+blockedErr.reason, http.StatusForbidden)
				return
			}
		} else if ic.Config != nil && ic.Config.FlightRecorder.RequireReceipts && len(urlResult.CredentialAudienceAllows) > 0 {
			// No Proxy is attached, so there is no receipt emitter to confirm
			// through. require_receipts still requires durable confirmation
			// before forwarding; without an emitter that can never happen, so
			// fail closed rather than silently downgrading to best-effort.
			for _, allow := range uniqueCredentialAudienceAllows(urlResult.CredentialAudienceAllows) {
				recordCredentialAudienceAllow(ic.Logger, ic.Metrics, actx, allow)
			}
			blockedErr := newCredentialAudienceReceiptBlockedRequest(errCredentialAudienceReceiptEmitterUnavailable)
			ic.Logger.LogBlocked(actx, blockedErr.layer, blockedErr.detail)
			writeBlockedError(w,
				blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(ic.RequestID),
				"blocked: "+blockedErr.reason, http.StatusForbidden)
			return
		} else {
			for _, allow := range uniqueCredentialAudienceAllows(urlResult.CredentialAudienceAllows) {
				recordCredentialAudienceAllow(ic.Logger, ic.Metrics, actx, allow)
			}
		}
		r = r.WithContext(withAllowedSSRFDialScanSnapshot(r.Context(), ic.Scanner, r.URL.Hostname(), effectiveURLPort(r.URL), urlResult))

		// Return before replay capture and session scoring. A canceled URL
		// admission is not a block.
		if refuseClientCanceledScan(r.Context(), w, ic.Logger, actx, urlResult) {
			return
		}

		// Capture observer: record intercept URL verdict for policy replay.
		if ic.Proxy != nil {
			findings := urlResultToFindings(urlResult)
			action := config.ActionAllow
			if !urlResult.Allowed {
				action = config.ActionBlock
			}
			ic.Proxy.captureObs.ObserveURLVerdict(r.Context(), &capture.URLVerdictRecord{
				Subsurface:        "intercept_url",
				Transport:         "connect",
				SessionID:         captureSessionKey(ic.Agent, ic.ClientIP),
				SessionIDOriginal: captureSessionKeyOriginal(ic.Agent, ic.ClientIP),
				RequestID:         ic.RequestID,
				ConfigHash:        ic.Config.CanonicalPolicyHash(),
				Agent:             ic.Agent,
				Profile:           ic.Profile,
				ActionClass:       captureHTTPActionClass(r.Method),
				Request:           capture.CaptureRequest{Method: r.Method, URL: targetURL},
				RawFindings:       findings,
				EffectiveFindings: findings,
				EffectiveAction:   action,
				Outcome:           captureOutcome(action, urlResult.Allowed),
			})
		}

		// Score-neutral results still enforce the URL policy. In particular,
		// a rate limit must not become an allow merely because it isn't a
		// threat detection. Keep neutral scoring separate from enforcement.
		if !urlResult.Allowed {
			// Infrastructure errors (e.g. DNS resolver timeout) must not
			// taint the finding flag - they are score-neutral and are not
			// evidence of agent misbehavior. Fail-closed block still fires
			// below; this only guards downstream "finding" logic such as
			// clean-decay suppression.
			if !urlResult.IsInfrastructureError() && !urlResult.IsProtective() {
				hasFinding = true
			}
			status := http.StatusForbidden
			if urlResult.Scanner == scanner.ScannerRateLimit {
				status = http.StatusTooManyRequests
			}
			if urlResultBlocks(ic.Config, ic.Scanner, targetURL, urlResult) {
				// Score neutrality tiers:
				//   - Infrastructure error: no signal (resolver wobble).
				//   - Config mismatch: bounded NearMiss (prevents death spiral
				//     while keeping misconfig probes visible to scoring).
				//   - Everything else: full SignalBlock.
				switch {
				case urlResult.IsInfrastructureError(), urlResult.IsProtective():
					// Score-neutral: fail-closed block is still enforced below.
				case urlResult.IsEntropyOnly():
					// Heuristic evidence is visible but score-neutral.
				case urlResult.IsConfigMismatch():
					interceptRecordFinding(ic, session.SignalNearMiss, urlResult.Scanner, urlResult.Reason)
				default:
					interceptRecordFinding(ic, session.SignalBlock, urlResult.Scanner, urlResult.Reason)
				}
				detail := auditDetailFromResult(urlResult)
				if urlResult.Scanner == scanner.ScannerEntropy && strings.HasPrefix(urlResult.Reason, "high entropy path segment ") {
					detail.IssuerIDEvidence = ic.issuerIDBlockReason(r.URL)
				}
				ic.Logger.LogBlockedDetail(actx, urlResult.Scanner, urlResult.Reason, detail)
				ic.Metrics.RecordTLSRequestBlocked("url_scan")
				_ = interceptEmitReceipt(ic, receipt.EmitOpts{
					ActionID:  actionID,
					Verdict:   config.ActionBlock,
					Layer:     urlResult.Scanner,
					Pattern:   urlResult.Reason,
					Transport: "intercept",
					Method:    r.Method,
					Target:    targetURL,
					RequestID: ic.RequestID,
					Agent:     ic.Agent,
				})
				if ic.Config.ExplainBlocksEnabled() && urlResult.Hint != "" {
					w.Header().Set("X-Pipelock-Hint", urlResult.Hint)
				}
				writeBlockedError(w, blockInfoForResult(urlResult).WithRequestID(ic.RequestID),
					"blocked: "+urlResult.Reason, status)
				return
			}
			// Audit mode: base action is "warn". Adaptive escalation may upgrade to block.
			baseAction := config.ActionWarn
			level := interceptEscalationLevel(ic)
			effectiveAction := baseAction
			if !urlResult.IsEntropyOnly() {
				effectiveAction = decide.UpgradeAction(baseAction, level, &ic.Config.AdaptiveEnforcement)
			}
			if effectiveAction == config.ActionBlock {
				setAdaptiveBlockDetail(w, adaptiveAudit{ic.Logger, ic.ClientIP, ic.RequestID}, ic.Recorder, ic.Config, interceptEnforcementScope(ic), urlResult.Scanner)
				sessionKey := sessionKeyFor(ic.Config, ic.Agent, ic.ClientIP, ic.ActorAuth)
				var m *metrics.Metrics
				if ic.Proxy != nil {
					m = ic.Proxy.metrics
				}
				recordAdaptiveUpgrade(ic.Logger, m, adaptiveUpgrade{SessionKey: sessionKey, Level: session.EscalationLabel(level), FromAction: baseAction, ToAction: effectiveAction, Scanner: urlResult.Scanner, ClientIP: ic.ClientIP, RequestID: ic.RequestID})
				if !urlResult.IsAdaptiveNeutral() {
					interceptRecordFinding(ic, session.SignalZeroPointEnforcement, urlResult.Scanner, urlResult.Reason)
				}
				ic.Logger.LogBlockedDetail(actx, urlResult.Scanner, urlResult.Reason+" (escalated)", auditDetailFromResult(urlResult))
				ic.Metrics.RecordTLSRequestBlocked("url_scan")
				_ = interceptEmitReceipt(ic, receipt.EmitOpts{
					ActionID:  actionID,
					Verdict:   config.ActionBlock,
					Layer:     urlResult.Scanner,
					Pattern:   urlResult.Reason + " (escalated)",
					Transport: "intercept",
					Method:    r.Method,
					Target:    targetURL,
					RequestID: ic.RequestID,
					Agent:     ic.Agent,
				})
				writeBlockedError(w, blockInfoForResult(urlResult).WithRequestID(ic.RequestID),
					"blocked: "+urlResult.Reason+" (escalated)", status)
				return
			}
			// Audit mode near-miss: URL was flagged but allowed. Infrastructure
			// errors are score-neutral even here - resolver failures are not
			// evidence of misbehavior and must not feed adaptive scoring via
			// the audit path either.
			if !urlResult.IsAdaptiveNeutral() {
				interceptRecordFinding(ic, session.SignalWarning, urlResult.Scanner, urlResult.Reason)
			}
			ic.Logger.LogAnomaly(actx, urlResult.Scanner, urlResult.Reason, urlResult.Score)
		}

		gitPushObserved := false
		if gitPush := evaluateGitPushAllowlist(ic.Config.GitProtection, r.Method, r.URL); gitPush.Block {
			block, observed := ic.Proxy.refuseGitPushAllowlist(ic.Config, ic.Logger, actx, gitPush, gitPush.Reason)
			if block {
				ic.Metrics.RecordTLSRequestBlocked(scanner.AuditGitProtection)
				_ = interceptEmitReceipt(ic, receipt.EmitOpts{
					ActionID:  actionID,
					Verdict:   config.ActionBlock,
					Layer:     scanner.AuditGitProtection,
					Pattern:   gitPush.Reason,
					Transport: "intercept",
					Method:    r.Method,
					Target:    targetURL,
					RequestID: ic.RequestID,
					Agent:     ic.Agent,
				})
				writeBlockedError(w,
					blockInfoFor(blockreason.RequestPolicyDeny, scanner.AuditGitProtection).WithRequestID(ic.RequestID),
					"blocked: "+gitPush.Reason, http.StatusForbidden)
				return
			}
			gitPushObserved = observed
		}

		// A2A protocol detection: check path and Content-Type for A2A traffic.
		// When detected, field-aware scanning replaces generic body DLP with
		// protocol-specific classification (URL/text/secret/opaque per leaf).
		isA2A := ic.Config.A2AScanning.Enabled && mcp.IsA2ARequest(r.URL.Path, r.Header.Get("Content-Type"))

		// A2A header scanning: scan A2A-Extensions URIs through SSRF pipeline.
		// Runs before body scan so header exfiltration is caught early.
		if isA2A {
			a2aCheck := mcp.BeginA2AHeaderCheck(ic.Metrics, r.Header)
			a2aHdrResult := mcp.ScanA2AHeaders(r.Context(), r.Header, ic.Scanner, &ic.Config.A2AScanning)
			a2aCheck.Finish(a2aHdrResult.EgressObservation())
			evidence.a2a(httpA2AHeaders, a2aHdrResult, ic.Config)
			if !a2aHdrResult.Clean {
				// Infrastructure errors (DNS resolver failures on A2A-Extensions
				// URIs) block the request but must not taint the finding flag -
				// resolver wobble is not evidence of misbehavior, same rationale
				// as the URL-scan path above.
				if !a2aHdrResult.IsInfrastructureError() {
					hasFinding = true
				}
				action := a2aHdrResult.Action
				if action == "" {
					action = ic.Config.A2AScanning.Action
				}
				// ActionAsk: no HITL terminal in intercepted tunnels, fail closed.
				if action == config.ActionAsk || a2aResultBlocks(ic.Config, action, a2aHdrResult) {
					switch {
					case a2aHdrResult.IsAdaptiveNeutral():
						// Infrastructure errors (DNS timeout on embedded URLs)
						// are score-neutral even when they cause a block.
					case a2aHdrResult.IsConfigMismatch():
						interceptRecordFinding(ic, session.SignalNearMiss, scannerLabelA2A, a2aHdrResult.Reason)
					default:
						interceptRecordFinding(ic, session.SignalBlock, scannerLabelA2A, a2aHdrResult.Reason)
					}
					ic.Logger.LogBlocked(actx, scannerLabelA2A, a2aHdrResult.Reason)
					ic.Metrics.RecordTLSRequestBlocked(scannerLabelA2A)
					_ = interceptEmitReceipt(ic, receipt.EmitOpts{
						ActionID:  actionID,
						Verdict:   config.ActionBlock,
						Layer:     scannerLabelA2A,
						Pattern:   a2aHdrResult.Reason,
						Transport: "intercept",
						Method:    r.Method,
						Target:    targetURL,
						RequestID: ic.RequestID,
						Agent:     ic.Agent,
					})
					writeBlockedError(w,
						blockInfoFor(blockreason.DLPMatch, scannerLabelA2A).WithRequestID(ic.RequestID),
						"blocked: "+a2aHdrResult.Reason, http.StatusForbidden)
					return
				}
				// Audit/warn mode: log finding but continue.
				ic.Logger.LogAnomaly(actx, scannerLabelA2A, a2aHdrResult.Reason, 0.8)
			}
		}

		// Prefer identity upstream. Some origins ignore this request; the
		// response path decodes supported encodings before scanning.
		responseencoding.RequestIdentity(r.Header)

		// Request body DLP scanning. interceptBodyBytes is hoisted out
		// of the scanner block so the envelope inject site below can
		// hand the already-buffered bytes to InjectAndSign for
		// content-digest computation without a second drain pass.
		var interceptBodyBytes []byte
		var interceptInspected []byte
		interceptDecoded := false
		var interceptEntropyWarningPattern, interceptIncompletePattern string
		if !ic.Config.RequestBodyScanning.Enabled && isA2A && ic.Config.A2AScanning.Enabled && r.Body != nil && r.Body != http.NoBody {
			wire, inspected, decoded, err := readForwardBodyForProtocolScan(r.Body, strings.Join(r.Header.Values("Content-Encoding"), ","), ic.Config.RequestBodyScanning.MaxBodyBytes, r.Trailer)
			if err != nil {
				evidence.incomplete()
				reason := "a2a: " + err.Error()
				ic.Logger.LogBlocked(actx, scannerLabelA2A, reason)
				ic.Metrics.RecordTLSRequestBlocked(scannerLabelA2A)
				_ = interceptEmitReceipt(ic, withInterceptRedaction(receipt.EmitOpts{
					ActionID:  actionID,
					Verdict:   config.ActionBlock,
					Layer:     scannerLabelA2A,
					Pattern:   reason,
					Transport: "intercept",
					Method:    r.Method,
					Target:    targetURL,
					RequestID: ic.RequestID,
					Agent:     ic.Agent,
				}))
				writeBlockedError(w,
					blockInfoFor(blockreason.ParseError, scannerLabelA2A).WithRequestID(ic.RequestID),
					"blocked: "+reason, http.StatusForbidden)
				return
			}
			if observation := decide.ObserveCrossAgentContamination(ic.taintRecorder, &ic.taintConfig.Taint, session.CrossAgentBoundaryA2ARequest); observation.ShouldEscalate {
				interceptRecordSignal(ic, observation.AdaptiveSignal(false))
			}
			a2aCheck := ic.Metrics.BeginEgressCheck()
			a2aBodyResult := mcp.ScanA2ARequestBody(r.Context(), inspected, ic.Scanner, &ic.Config.A2AScanning, a2aContentEntropyOptions(r.URL.Hostname(), ic.Config))
			a2aCheck.Finish(a2aBodyResult.EgressObservation())
			evidence.a2a(httpA2ABody, a2aBodyResult, ic.Config)
			if !a2aBodyResult.Clean {
				if !a2aBodyResult.IsInfrastructureError() {
					hasFinding = true
				}
				action := a2aBodyResult.Action
				if action == "" {
					action = ic.Config.A2AScanning.Action
				}
				reason := a2aBodyResult.Reason
				if reason == "" {
					reason = "a2a: request body finding"
				}
				recordA2AContentEntropyTelemetry(ic.Logger, ic.Metrics, ic.Profile, actx, action, a2aBodyResult)
				if action == config.ActionAsk || a2aResultBlocks(ic.Config, action, a2aBodyResult) {
					switch {
					case a2aBodyResult.IsAdaptiveNeutral():
					case a2aBodyResult.IsWordingOnly():
						interceptRecordFinding(ic, session.WordingRefusalSignal(), scannerLabelA2A, a2aBodyResult.Reason)
					case a2aBodyResult.IsConfigMismatch():
						interceptRecordFinding(ic, session.SignalNearMiss, scannerLabelA2A, a2aBodyResult.Reason)
					default:
						interceptRecordFinding(ic, session.SignalBlock, scannerLabelA2A, a2aBodyResult.Reason)
					}
					ic.Logger.LogBlocked(actx, scannerLabelA2A, reason)
					ic.Metrics.RecordTLSRequestBlocked(scannerLabelA2A)
					_ = interceptEmitReceipt(ic, withInterceptRedaction(receipt.EmitOpts{
						ActionID:  actionID,
						Verdict:   config.ActionBlock,
						Layer:     scannerLabelA2A,
						Pattern:   reason,
						Transport: "intercept",
						Method:    r.Method,
						Target:    targetURL,
						RequestID: ic.RequestID,
						Agent:     ic.Agent,
					}))
					writeBlockedError(w,
						blockInfoFor(a2aBodyBlockReason(a2aBodyResult), scannerLabelA2A).WithRequestID(ic.RequestID),
						"blocked: "+reason, http.StatusForbidden)
					return
				}
				ic.Logger.LogAnomaly(actx, scannerLabelA2A, reason, 0.8)
			}
			r.Body = io.NopCloser(bytes.NewReader(wire))
			r.ContentLength = int64(len(wire))
			wireCopy := wire
			r.GetBody = func() (io.ReadCloser, error) {
				return io.NopCloser(bytes.NewReader(wireCopy)), nil
			}
			interceptBodyBytes = wire
			interceptInspected = inspected
			interceptDecoded = decoded
		}
		// A declared trailer is request content even when the body is empty;
		// scan it so the trailer refusal applies, as on the reverse path.
		if ic.Config.RequestBodyScanning.Enabled && r.Body != nil && (r.Body != http.NoBody || len(r.Trailer) > 0) {
			redaction := ic.Redaction
			if redaction == nil {
				if ic.Proxy != nil {
					redaction = ic.Proxy.currentRedactionRuntimeFor(ic.Config)
				} else {
					redaction = currentRedactionRuntimeForConfig(ic.Config, nil)
				}
			}
			var droppedBody []droppedBodyDLPMatch
			bodyReq := BodyScanRequest{
				responseWriter:   w,
				http1Body:        r.ProtoMajor == 1,
				policy:           ic.Config,
				AuditMode:        !ic.Config.EnforceEnabled(),
				RefuseIncomplete: !ic.Proxy.stillAudits(ic.Profile),
				Body:             r.Body,
				Trailer:          r.Trailer,
				Scheme:           "https",
				Method:           outboundRequestMethod(r),
				ContentType:      r.Header.Get("Content-Type"),
				ContentEncoding:  strings.Join(r.Header.Values("Content-Encoding"), ","),
				MaxBytes:         ic.Config.RequestBodyScanning.MaxBodyBytes,
				Scanner:          ic.Scanner,
				AgentID:          cmp.Or(ic.policyAgent, ic.Agent),
				Host:             r.URL.Hostname(),
				Path:             r.URL.Path,
				EntropyRoutePath: r.URL.EscapedPath(),
				Target:           targetURL,
				Suppress:         ic.Config.Suppress,
				Action:           ic.Config.RequestBodyScanning.Action,
				DisablePatterns:  ic.Config.RequestBodyScanning.DisablePatterns,
				PatternActions:   ic.Config.RequestBodyScanning.PatternActions,
				AudienceSurface:  "body",
				OnDroppedDLP: func(match scanner.TextDLPMatch, reason string) {
					droppedBody = append(droppedBody, droppedBodyDLPMatch{match: match, reason: reason})
					if ic.Logger != nil {
						ic.Logger.LogDLPDropped(actx, match.PatternName, match.Severity, "body", reason)
					}
					ic.Metrics.RecordDLPDroppedMatch(match.PatternName, "body", reason)
				},
				OnCredentialAudienceAllows: func(allows []scanner.CredentialAudienceAllow) error {
					evidence.audience(httpBodyOriginal, allows)
					if ic.Proxy != nil {
						return ic.Proxy.recordCredentialAudienceAllows(ic.Config, actx, allows, TransportConnect, r.Method, targetURL, ic.RequestID, ic.Agent, withReceiptCredentialContext(ic.receiptShard, r.Context()))
					}
					for _, allow := range allows {
						recordCredentialAudienceAllow(ic.Logger, ic.Metrics, actx, allow)
					}
					if ic.Config != nil && ic.Config.FlightRecorder.RequireReceipts {
						return errCredentialAudienceReceiptEmitterUnavailable
					}
					return nil
				},
			}
			applyContentEntropyConfig(&bodyReq, ic.Config)
			applySigV4CredentialRouteConfig(&bodyReq, ic.Config)
			if isA2A {
				bodyReq.ContentEntropyEnabled = false
			}
			applyBodyScanRedaction(&bodyReq, redaction)
			bodyStart := time.Now()
			bodyCheck := ic.Metrics.BeginEgressCheck()
			bodyBytes, result := scanRequestBody(requestFieldContext(r.Context(), ic.Agent, ic.ClientIP, ic.ActorAuth, bodyReq.Host, r.Header), bodyReq)
			if result.interruptedRequest() {
				requestBodyCanceledRead = true
			}
			evidence.exemptions(httpBodyOriginal, result.exemptions(droppedBody))
			bodyCheckStatus := egressBodyResult(result)
			bodyCheck.Finish(bodyCheckStatus)
			evidence.checkBody(bodyCheckStatus, result.bodyCleanupCanceled)
			bodyElapsed := time.Since(bodyStart)
			requestBodyElapsed = &bodyElapsed
			if requestBodyClientCanceled(r.Context(), result) {
				evidence.body(result, true)
				logRequestCanceled(ic.Logger, actx, result.Reason)
				ic.activity.cancelBeforeDecision(w)
				return
			}
			inspected := inspectedBodyBytes(bodyBytes, result)
			if result.CredentialAudienceReceiptErr != nil {
				if refuseReceiptCapacity(w, result.CredentialAudienceReceiptErr, ic.activity) {
					return
				}
				blockedErr := newCredentialAudienceReceiptBlockedRequest(result.CredentialAudienceReceiptErr)
				ic.Logger.LogBlocked(actx, blockedErr.layer, blockedErr.detail)
				writeBlockedError(w,
					blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(ic.RequestID),
					"blocked: "+blockedErr.reason, http.StatusForbidden)
				return
			}

			// Cross-agent contamination: a contaminated session emitting an A2A
			// request to a peer agent propagates taint across the boundary.
			// Recorded BEFORE the generic body-DLP block below so the cross_agent
			// source (evidence) and hostile escalation are captured even when the
			// request is blocked for another reason (e.g. a secret in the body).
			if isA2A && bodyBytes != nil {
				if observation := decide.ObserveCrossAgentContamination(ic.taintRecorder, &ic.taintConfig.Taint, session.CrossAgentBoundaryA2ARequest); observation.ShouldEscalate {
					interceptRecordSignal(ic, observation.AdaptiveSignal(false))
				}
			}

			// Capture observer: record intercept body DLP verdict for policy replay.
			if ic.Proxy != nil {
				bodyAction := config.ActionAllow
				if !result.Clean {
					bodyAction = result.Action
					if bodyAction == "" {
						bodyAction = ic.Config.RequestBodyScanning.Action
					}
					if shouldHardBlockBodyCriticalDLP(result, r.URL.Hostname(), ic.Config) ||
						shouldHardBlockBodyPromptInjection(result, r.URL.Hostname(), ic.Config) {
						bodyAction = config.ActionBlock
					}
				}
				ic.Proxy.captureObs.ObserveDLPVerdict(r.Context(), &capture.DLPVerdictRecord{
					Subsurface:               "dlp_body_intercept",
					Transport:                "connect",
					SessionID:                captureSessionKey(ic.Agent, ic.ClientIP),
					SessionIDOriginal:        captureSessionKeyOriginal(ic.Agent, ic.ClientIP),
					RequestID:                ic.RequestID,
					ConfigHash:               ic.Config.CanonicalPolicyHash(),
					Agent:                    ic.Agent,
					Profile:                  ic.Profile,
					ActionClass:              captureHTTPActionClass(r.Method),
					Request:                  capture.CaptureRequest{Method: r.Method, URL: targetURL},
					TransformKind:            capture.TransformJoinedFields,
					RedactionRewritesApplied: redactionRewriteCount(result.RedactionReport),
					RawFindings:              bodyScanToFindings(result),
					EffectiveAction:          bodyAction,
					Outcome:                  captureOutcome(bodyAction, result.Clean),
				})
			}
			interceptRedactionReport = result.RedactionReport
			if ic.Proxy != nil {
				recordBodyRedactionMetrics(ic.Proxy.metrics, "connect", ic.Profile, result.RedactionReport)
			}

			if !result.Clean {
				// An authorized entropy warning remains a finding for receipts and
				// does not count as a clean adaptive-recovery event. Its exemption
				// below prevents score signals and action re-promotion only.
				hasFinding = true
				action := result.Action
				if action == "" {
					action = ic.Config.RequestBodyScanning.Action
				}

				// Determine scanner label: address_protection / prompt injection / body_dlp.
				scannerLabel := scannerLabelBodyDLP
				if result.RedactionBlockReason != "" {
					scannerLabel = scannerLabelRedaction
				} else if len(result.AddressFindings) > 0 && len(result.DLPMatches) == 0 {
					scannerLabel = scannerLabelAddressProtection
				} else if len(result.InjectionMatches) > 0 && len(result.DLPMatches) == 0 {
					scannerLabel = scannerLabelBodyPromptInjection
				} else if result.EntropyFinding != nil && len(result.DLPMatches) == 0 && len(result.InjectionMatches) == 0 && len(result.AddressFindings) == 0 {
					scannerLabel = scannerLabelBodyEntropy
				}

				blockCause := blockingBodyFinding(result, r.URL.Hostname(), ic.Config)
				reason := result.Reason
				if reason == "" {
					// Name the finding that actually blocked; a finding that only
					// warns can ride along with it. Without a single blocking
					// finding, keep the injection, secret, entropy order.
					injectionNames := responseMatchNames(result.InjectionMatches)
					patternNames := dlpMatchNames(result.DLPMatches)
					switch {
					case blockCause == bodyBlockCauseEntropy:
						reason = bodyEntropyReason(result)
					case blockCause == bodyBlockCauseDLP:
						reason = fmt.Sprintf("request body contains secret: %s", strings.Join(patternNames, ", "))
					case len(injectionNames) > 0:
						reason = fmt.Sprintf("request body contains prompt injection: %s", strings.Join(injectionNames, ", "))
					case len(patternNames) > 0:
						reason = fmt.Sprintf("request body contains secret: %s", strings.Join(patternNames, ", "))
					case result.EntropyFinding != nil:
						reason = bodyEntropyReason(result)
					default:
						reason = fmt.Sprintf("request body contains secret: %s", strings.Join(patternNames, ", "))
					}
				}

				limitDetail, limitOnly := bodyInspectionLimitDetail(result, blockCause)
				if limitDetail != "" {
					reason = limitDetail
				}
				receiptPattern := reason
				reason = result.refusalText(reason, r.URL.Hostname(), ic.Config)

				// DLP-only exemption: DLP pattern findings on adaptive-exempt
				// destinations should not feed escalation scoring or get action
				// upgrades. Separate from api_allowlist (reachability) to avoid
				// weakening scoring on general allowlisted hosts like github.com.
				// Address protection findings and fail-closed body errors are NOT
				// exempted - only DLP pattern matches.
				bodyAdaptiveExempt := isBodyAdaptiveExempt(scannerLabel, result, r.URL.Hostname(), ic.Config)
				// Classify the block by its cause after the exemption decision,
				// which keeps its own label rules.
				if result.RedactionBlockReason == "" {
					scannerLabel = bodyBlockCauseLabel(blockCause, scannerLabel)
				}
				if failureLayer := bodyFailureLayer(result, bodyBytes); failureLayer != "" {
					scannerLabel = failureLayer
				}
				promptInjectionHardBlock := shouldHardBlockBodyPromptInjection(result, r.URL.Hostname(), ic.Config)
				dlpHardBlock := shouldHardBlockBodyCriticalDLP(result, r.URL.Hostname(), ic.Config)
				if promptInjectionHardBlock || dlpHardBlock {
					action = config.ActionBlock
				}

				// Adaptive enforcement: upgrade the body action.
				// Skip upgrade for DLP-exempt destinations - prevents
				// legitimate LLM traffic from cascading into session blocks.
				originalBodyAction := action
				level := interceptEscalationLevel(ic)
				if !bodyAdaptiveExempt {
					action = decide.UpgradeAction(action, level, &ic.Config.AdaptiveEnforcement)
				}
				if action != originalBodyAction {
					setAdaptiveBlockDetail(w, adaptiveAudit{ic.Logger, ic.ClientIP, ic.RequestID}, ic.Recorder, ic.Config, interceptEnforcementScope(ic), scannerLabel)
					sessionKey := sessionKeyFor(ic.Config, ic.Agent, ic.ClientIP, ic.ActorAuth)
					var m *metrics.Metrics
					if ic.Proxy != nil {
						m = ic.Proxy.metrics
					}
					recordAdaptiveUpgrade(ic.Logger, m, adaptiveUpgrade{SessionKey: sessionKey, Level: session.EscalationLabel(level), FromAction: originalBodyAction, ToAction: action, Scanner: scannerLabel, ClientIP: ic.ClientIP, RequestID: ic.RequestID})
				}
				if result.EntropyFinding != nil {
					ic.Metrics.RecordBodyEntropy(action, ic.Profile)
				}

				// Fail-closed transport errors (consumed-but-unreplayable body)
				// and redaction gate failures must block regardless of enforce
				// mode. ActionAsk also has no HITL terminal in intercepted
				// tunnels, so it fails closed here.
				if promptInjectionHardBlock || dlpHardBlock || isFailClosedBodyResult(result, bodyBytes) || action == config.ActionAsk || (action == config.ActionBlock && ic.Config.EnforceEnabled()) {
					evidence.body(result, true)
					if !bodyAdaptiveExempt {
						sig := bodyRefusalSignal(result, session.SignalBlock)
						if !isFailClosedBodyResult(result, bodyBytes) {
							sig = bodyRefusalSignal(result, decide.UpgradedWarningSignal(originalBodyAction, session.SignalBlock))
							// The generic scan does not read A2A URL fields, and this
							// refusal returns before the A2A scan below runs. A body
							// it found only wording in keeps its score when the A2A
							// scan finds anything beyond wording.
							if isA2A && bodyBytes != nil && result.IsWordingOnly() {
								a2aCheck := ic.Metrics.BeginEgressCheck()
								a2aResult := mcp.ScanA2ARequestBody(r.Context(), inspected, ic.Scanner, &ic.Config.A2AScanning, a2aContentEntropyOptions(r.URL.Hostname(), ic.Config))
								a2aCheck.Finish(a2aResult.EgressObservation())
								evidence.a2a(httpA2ABody, a2aResult, ic.Config)
								a2aAction := a2aResult.Action
								if a2aAction == "" {
									a2aAction = ic.Config.A2AScanning.Action
								}
								// Score the A2A finding the way the A2A path below
								// would have, and only when it would have refused.
								if !a2aResult.Clean && (a2aAction == config.ActionAsk || a2aResultBlocks(ic.Config, a2aAction, a2aResult)) {
									sig = a2aRescanSignal(a2aResult, sig)
								}
							}
						}
						interceptRecordFinding(ic, sig, scannerLabel, receiptPattern)
					}
					ic.Logger.LogBlockedDetail(actx, scannerLabel, reason, bodyBlockDetail(result))
					ic.Metrics.RecordTLSRequestBlocked(scannerLabel)
					_ = interceptEmitReceipt(ic, withInterceptRedaction(receipt.EmitOpts{
						ActionID:  actionID,
						Verdict:   config.ActionBlock,
						Layer:     scannerLabel,
						Pattern:   receiptPattern,
						Transport: "intercept",
						Method:    r.Method,
						Target:    targetURL,
						RequestID: ic.RequestID,
						Agent:     ic.Agent,
					}))
					setBodyResultHint(w, scannerLabel, reason)
					writeBlockedError(w, requestBodyBlockInfo(scannerLabel, limitOnly).WithRequestID(ic.RequestID),
						"blocked: "+reason, requestBodyRefusalStatus(result))
					return
				}
				// Escalation can upgrade to block even in audit mode, but only
				// when the upgrade actually changed the action (i.e. it wasn't
				// already block from the scanner config). Without this guard,
				// a base action that was already "block" would fire here even
				// without any escalation, which is not the intent.
				if action == config.ActionBlock && action != originalBodyAction && !ic.Config.EnforceEnabled() {
					evidence.body(result, true)
					if !bodyAdaptiveExempt {
						interceptRecordFinding(ic, auditUpgradedWordingBodySignal(auditUpgradedBody{
							Ctx: r.Context(), Config: ic.Config, Scanner: ic.Scanner, Result: result,
							OriginalAction: originalBodyAction, Hostname: r.URL.Hostname(),
							A2A: isA2A, Body: bodyBytes, Inspected: inspected,
						}), scannerLabel, receiptPattern)
					}
					ic.Logger.LogBlockedDetail(actx, scannerLabel, reason+" (escalated)", bodyBlockDetail(result))
					ic.Metrics.RecordTLSRequestBlocked(scannerLabel)
					_ = interceptEmitReceipt(ic, withInterceptRedaction(receipt.EmitOpts{
						ActionID:  actionID,
						Verdict:   config.ActionBlock,
						Layer:     scannerLabel,
						Pattern:   receiptPattern + " (escalated)",
						Transport: "intercept",
						Method:    r.Method,
						Target:    targetURL,
						RequestID: ic.RequestID,
						Agent:     ic.Agent,
					}))
					setBodyResultHint(w, scannerLabel, reason)
					writeBlockedError(w, blockInfo(scannerLabel).WithRequestID(ic.RequestID),
						"blocked: "+reason+" (escalated)", http.StatusForbidden)
					return
				}
				if action == config.ActionWarn && result.EntropyWarnRoute != nil {
					interceptEntropyWarningPattern = bodyEntropyReason(result)
				}
				if result.InspectionIncomplete != "" {
					interceptIncompletePattern = receiptPattern
				}
				observeMetrics := ic.Metrics
				if observeMetrics == nil && ic.Proxy != nil {
					observeMetrics = ic.Proxy.metrics
				}
				recordIncompleteFileObservation(observeMetrics, ic.Logger, actx, action, ic.Profile, result)
				// Audit/warn mode: log finding but forward the request.
				ic.Logger.LogAnomaly(actx, scannerLabel, reason, 0.8)
			}

			evidence.body(result, false)
			// A2A request body scanning: field-aware classification of JSON
			// leaves. Runs after generic DLP so both scanners see the body.
			// (Cross-agent contamination for this emit was already observed
			// right after the body was buffered, before the generic DLP block.)
			if isA2A && bodyBytes != nil {
				a2aCheck := ic.Metrics.BeginEgressCheck()
				a2aBodyResult := mcp.ScanA2ARequestBody(r.Context(), inspected, ic.Scanner, &ic.Config.A2AScanning, a2aContentEntropyOptions(r.URL.Hostname(), ic.Config))
				a2aCheck.Finish(a2aBodyResult.EgressObservation())
				evidence.a2a(httpA2ABody, a2aBodyResult, ic.Config)
				if !a2aBodyResult.Clean {
					// Consistency with URL-scan path: infrastructure errors are
					// score-neutral and must not set the finding flag.
					if !a2aBodyResult.IsInfrastructureError() {
						hasFinding = true
					}
					action := a2aBodyResult.Action
					if action == "" {
						action = ic.Config.A2AScanning.Action
					}
					reason := a2aBodyResult.Reason
					if reason == "" {
						reason = "a2a: request body finding"
					}
					recordA2AContentEntropyTelemetry(ic.Logger, ic.Metrics, ic.Profile, actx, action, a2aBodyResult)
					// ActionAsk: no HITL terminal in intercepted tunnels, fail closed.
					if action == config.ActionAsk || a2aResultBlocks(ic.Config, action, a2aBodyResult) {
						switch {
						case a2aBodyResult.IsAdaptiveNeutral():
							// Score-neutral: see header-scan path above.
						case a2aBodyResult.IsWordingOnly():
							interceptRecordFinding(ic, session.WordingRefusalSignal(), scannerLabelA2A, reason)
						case a2aBodyResult.IsConfigMismatch():
							interceptRecordFinding(ic, session.SignalNearMiss, scannerLabelA2A, reason)
						default:
							interceptRecordFinding(ic, session.SignalBlock, scannerLabelA2A, reason)
						}
						ic.Logger.LogBlocked(actx, scannerLabelA2A, reason)
						ic.Metrics.RecordTLSRequestBlocked(scannerLabelA2A)
						_ = interceptEmitReceipt(ic, withInterceptRedaction(receipt.EmitOpts{
							ActionID:  actionID,
							Verdict:   config.ActionBlock,
							Layer:     scannerLabelA2A,
							Pattern:   reason,
							Transport: "intercept",
							Method:    r.Method,
							Target:    targetURL,
							RequestID: ic.RequestID,
							Agent:     ic.Agent,
						}))
						writeBlockedError(w,
							blockInfoFor(a2aBodyBlockReason(a2aBodyResult), scannerLabelA2A).WithRequestID(ic.RequestID),
							"blocked: "+reason, http.StatusForbidden)
						return
					}
					// Audit/warn mode: log finding but forward the request.
					ic.Logger.LogAnomaly(actx, scannerLabelA2A, reason, 0.8)
				}
			}

			// Re-wrap body so the forwarded request gets the buffered bytes.
			// Always re-wrap after scanning since the original body was
			// consumed. GetBody lets stdlib replay on a method-preserving
			// redirect (307/308); without it, the replayed leg would ship
			// an empty body and the envelope Content-Digest would be
			// either absent or stale depending on the signer's component
			// list.
			if bodyBytes != nil {
				r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
				r.ContentLength = int64(len(bodyBytes))
				bodyBytesCopy := bodyBytes
				r.GetBody = func() (io.ReadCloser, error) {
					return io.NopCloser(bytes.NewReader(bodyBytesCopy)), nil
				}
			}
			interceptBodyBytes = bodyBytes
			interceptInspected = inspected
			interceptDecoded = result.ContentCoding != ""
		}

		// Request header DLP scanning.
		if ic.Config.RequestBodyScanning.Enabled && ic.Config.RequestBodyScanning.ScanHeaders {
			scanHeaders := r.Header
			if issuerStore := ic.issuerCookieStore(); issuerStore != nil {
				var allowances []issuerCookieAllowance
				scanHeaders, allowances = issuerCookieScanHeaders(context.WithValue(r.Context(), issuerObservationKey{}, ic.Metrics), r.Header, ic.Scanner, issuerStore,
					sessionKeyFor(ic.Config, ic.Agent, ic.ClientIP, ic.ActorAuth), r.URL, time.Now())
				// Under require_receipts every allow must be durably recorded
				// before forwarding; nothing has been written to w yet.
				evidence.issuer(allowances)
				issuerAllowErr := ic.recordIssuerCookieAllows(actx, r, targetURL, allowances)
				if issuerAllowErr != nil {
					if refuseReceiptCapacity(w, issuerAllowErr, ic.activity) {
						return
					}
					blockedErr := newIssuerAllowReceiptBlockedRequest(issuerAllowErr)
					ic.Logger.LogBlocked(actx, blockedErr.layer, blockedErr.detail)
					writeBlockedError(w,
						blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(ic.RequestID),
						"blocked: "+blockedErr.reason, http.StatusForbidden)
					return
				}
			}
			var headerObservation httpEgressObservation
			headerCheck := ic.Metrics.BeginEgressCheck()
			headerResult := scanRequestHeadersForTargetWithAudience(context.WithValue(headerObservation.withContext(r.Context()), headerDLPMethodKey{}, outboundRequestMethod(r)), scanHeaders, ic.Config, ic.Scanner, targetURL, func(match scanner.TextDLPMatch, reason string) {
				if ic.Logger != nil {
					ic.Logger.LogDLPDropped(actx, match.PatternName, match.Severity, "header", reason)
				}
				ic.Metrics.RecordDLPDroppedMatch(match.PatternName, "header", reason)
			}, func(allows []scanner.CredentialAudienceAllow) error {
				evidence.audience(httpHeaders, allows)
				if ic.Proxy != nil {
					return ic.Proxy.recordCredentialAudienceAllows(ic.Config, actx, allows, TransportConnect, r.Method, targetURL, ic.RequestID, ic.Agent, withReceiptCredentialContext(ic.receiptShard, r.Context()))
				}
				for _, allow := range allows {
					recordCredentialAudienceAllow(ic.Logger, ic.Metrics, actx, allow)
				}
				if ic.Config != nil && ic.Config.FlightRecorder.RequireReceipts {
					return errCredentialAudienceReceiptEmitterUnavailable
				}
				return nil
			})
			evidence.exemptions(httpHeaders, headerObservation.headerExemptions())
			headerCheckStatus := headerObservation.header(headerResult)
			headerCheck.Finish(headerCheckStatus)
			evidence.check(headerCheckStatus)
			if headerResult != nil && (headerResult.ScanError != "" || headerResult.CredentialAudienceReceiptErr != nil) {
				evidence.incomplete()
			}
			if len(headerObservation.informational) > 0 {
				evidence.matches(httpHeaders, headerObservation.informational, false, egressevidence.ByteFormOriginal)
			}
			if headerResult != nil && headerResult.ScanError != "" && !bodyResultHasFinding(*headerResult) {
				scanErr := headerObservation.incompleteHeaderError(targetURL, ic.Config)
				if refuseTextDLPScanErrorForContext(r.Context(), w, ic.Logger, actx, ic.RequestID, scanErr) {
					return
				}
			}
			if headerResult != nil && headerResult.CredentialAudienceReceiptErr != nil {
				if refuseReceiptCapacity(w, headerResult.CredentialAudienceReceiptErr, ic.activity) {
					return
				}
				blockedErr := newCredentialAudienceReceiptBlockedRequest(headerResult.CredentialAudienceReceiptErr)
				ic.Logger.LogBlocked(actx, blockedErr.layer, blockedErr.detail)
				writeBlockedError(w,
					blockInfoFor(blockreason.ReceiptEmissionFailed, blockedErr.layer).WithRequestID(ic.RequestID),
					"blocked: "+blockedErr.reason, http.StatusForbidden)
				return
			}

			// Capture observer: record intercept header DLP verdict for policy replay.
			if ic.Proxy != nil {
				hdrHasFinding := headerResult != nil && !headerResult.Clean
				hdrAction := config.ActionAllow
				if hdrHasFinding {
					hdrAction, _ = headerDLPDecision(headerResult, ic.Config)
					hdrAction = decide.UpgradeAction(hdrAction, interceptEscalationLevel(ic), &ic.Config.AdaptiveEnforcement)
				}
				ic.Proxy.captureObs.ObserveDLPVerdict(r.Context(), &capture.DLPVerdictRecord{
					Subsurface:        "dlp_header_intercept",
					Transport:         "connect",
					SessionID:         captureSessionKey(ic.Agent, ic.ClientIP),
					SessionIDOriginal: captureSessionKeyOriginal(ic.Agent, ic.ClientIP),
					RequestID:         ic.RequestID,
					ConfigHash:        ic.Config.CanonicalPolicyHash(),
					Agent:             ic.Agent,
					Profile:           ic.Profile,
					ActionClass:       captureHTTPActionClass(r.Method),
					Request:           capture.CaptureRequest{Method: r.Method, URL: targetURL},
					TransformKind:     capture.TransformHeaderValue,
					EffectiveAction:   hdrAction,
					Outcome:           captureOutcome(hdrAction, !hdrHasFinding),
				})
			}

			if headerResult != nil && !headerResult.Clean {
				hasFinding = true
				action, headerHardBlock := headerDLPDecision(headerResult, ic.Config)
				originalAction := action
				level := interceptEscalationLevel(ic)
				action = decide.UpgradeAction(action, level, &ic.Config.AdaptiveEnforcement)
				escalatedBlock := action == config.ActionBlock && originalAction != config.ActionBlock
				if action != originalAction {
					setAdaptiveBlockDetail(w, adaptiveAudit{ic.Logger, ic.ClientIP, ic.RequestID}, ic.Recorder, ic.Config, interceptEnforcementScope(ic), scanner.ScannerDLP)
					sessionKey := sessionKeyFor(ic.Config, ic.Agent, ic.ClientIP, ic.ActorAuth)
					var metricSet *metrics.Metrics
					if ic.Proxy != nil {
						metricSet = ic.Proxy.metrics
					}
					recordAdaptiveUpgrade(ic.Logger, metricSet, adaptiveUpgrade{
						SessionKey: sessionKey,
						Level:      session.EscalationLabel(level),
						FromAction: originalAction,
						ToAction:   action,
						Scanner:    scanner.ScannerDLP,
						ClientIP:   ic.ClientIP,
						RequestID:  ic.RequestID,
					})
				}
				ic.Logger.LogHeaderDLPMatches(actx, headerResult.HeaderName, action, headerResult.DLPMatches, dlpBundleRules(headerResult.DLPMatches), headerResult.CredentialAudienceMismatches...)
				receiptPattern := "request header contains secret"
				if escalatedBlock && !ic.Config.EnforceEnabled() {
					receiptPattern += " (escalated)"
				}
				reason := headerResult.withAudienceExplanation(receiptPattern)
				// ActionAsk: no HITL terminal in intercepted tunnels, fail closed.
				headerBlocked := headerResult.ScanError != "" || headerHardBlock || action == config.ActionAsk || (action == config.ActionBlock && (ic.Config.EnforceEnabled() || escalatedBlock))
				evidence.matches(httpHeaders, headerResult.DLPMatches, headerBlocked, egressevidence.ByteFormOriginal)
				if headerBlocked {
					interceptRecordFinding(ic, decide.UpgradedWarningSignal(originalAction, session.SignalBlock), scanner.ScannerDLP, receiptPattern)
					ic.Logger.LogBlockedDetail(actx, "header_dlp", reason, audit.BlockDetail{
						Header: headerResult.HeaderName, Patterns: dlpMatchNames(headerResult.DLPMatches),
						Cookies: cookieNamesWithDLPMatch(r.Context(), scanHeaders, ic.Scanner),
					})
					ic.Metrics.RecordTLSRequestBlocked("header_dlp")
					_ = interceptEmitReceipt(ic, withInterceptRedaction(receipt.EmitOpts{
						ActionID:  actionID,
						Verdict:   config.ActionBlock,
						Layer:     "header_dlp",
						Pattern:   receiptPattern,
						Transport: "intercept",
						Method:    r.Method,
						Target:    targetURL,
						RequestID: ic.RequestID,
						Agent:     ic.Agent,
					}))
					writeBlockedError(w,
						blockInfoFor(blockreason.DLPMatch, "header_dlp").WithRequestID(ic.RequestID),
						"blocked: "+reason, http.StatusForbidden)
					return
				}
				// Audit mode: log but forward.
				ic.Logger.LogAnomaly(actx, "header_dlp", reason, 0.8) // 0.8: high confidence DLP match
				interceptHeaderWarningPattern = strings.Join(dlpMatchNames(headerResult.DLPMatches), ", ")
			}
		}

		// CEE pre-forward admission for intercepted requests. The intercepted
		// request has full body, headers, and URL available for entropy and
		// fragment analysis. When p is non-nil, resolve CEE objects per-request
		// so hot-reloads during long-lived CONNECT tunnels use fresh state.
		sessionKey := ceeSessionKey(ic.Config, ic.Agent, ic.ClientIP, ic.ActorAuth)
		partitionJSON := ceeJSONBodyPartitioningEnabled(ic.Config)
		var partitionKey []byte
		if ic.Proxy != nil {
			partitionJSON = ceeJSONBodyPartitioningEnabled(ic.Proxy.ConfigPtr().Load())
			if fb := ic.Proxy.fragmentBufferPtr.Load(); fb != nil {
				partitionKey = fb.PartitionKey()
			}
		}
		var outboundPayloads ceeOutboundPayloads
		if interceptDecoded {
			callWithInspectedBody(r, interceptInspected, func() {
				outboundPayloads = extractOutboundPayloads(r, partitionJSON, sessionKey, partitionKey)
			})
			outboundPayloads.addValidatedCodingStamp(r.Header, interceptBodyBytes)
		} else {
			outboundPayloads = extractOutboundPayloads(r, partitionJSON, sessionKey, partitionKey)
		}
		outbound := outboundPayloads.outbound
		keys := queryParamKeys(r.URL)
		paths := pathSegments(r.URL)
		var admission ceeAdmission
		if ic.Proxy != nil {
			admission = ic.Proxy.admitCurrentCEE(r.Context(), ceeAdmitRequest{
				ActorAuth: ic.ActorAuth, Outbound: outbound, BodyFragmentPayloads: outboundPayloads.bodyFragmentPayloads, BodyFragmentLeaves: outboundPayloads.bodyFragmentLeaves, PartitionReason: outboundPayloads.partitionReason, KeyPayload: keys, PathPayload: paths, TargetURL: r.URL.String(),
				Agent: ic.Agent, ClientIP: ic.ClientIP, RequestID: ic.RequestID, IncludeFragments: true,
			})
			// A missing live snapshot is security-relevant only when this
			// tunnel's last coherent config required CEE. Lightweight proxy
			// contexts used by callers with CEE disabled have no CEE runtime
			// to resolve and should retain the disabled behavior.
			staleCEE := ceeEffectiveConfig(ic.Config.CrossRequestDetection, ic.Config.EnforceEnabled())
			if !admission.Resolved && staleCEE.Enabled {
				evidence.incomplete()
				ic.Logger.LogBlocked(actx, scanner.AuditScannerUnavailable, "live cross-request policy unavailable")
				writeBlockedError(w,
					blockInfoFor(blockreason.CrossRequestDeny, "cross_request").WithRequestID(ic.RequestID),
					"blocked: live cross-request policy unavailable", http.StatusForbidden)
				return
			}
		} else {
			ceeCfg := ceeEffectiveConfig(ic.Config.CrossRequestDetection, ic.Config.EnforceEnabled())
			if ceeCfg.Enabled {
				admission = ceeAdmission{
					Result: ceeAdmit(r.Context(), ceeAdmitOptions{
						IdentityConfig: ic.Config,
						ActorAuth:      ic.ActorAuth, Outbound: outbound, BodyFragmentPayloads: outboundPayloads.bodyFragmentPayloads, BodyFragmentLeaves: outboundPayloads.bodyFragmentLeaves, KeyPayload: keys,
						PathPayload: paths, TargetURL: r.URL.String(), Agent: ic.Agent,
						ClientIP: ic.ClientIP, RequestID: ic.RequestID, Config: ceeCfg,
						Entropy: ic.EntropyTracker, Fragments: ic.FragmentBuffer,
						Scanner: ic.Scanner, Logger: ic.Logger, Metrics: ic.Metrics,
					}),
					Config:         ceeCfg,
					AdaptiveConfig: ic.Config.AdaptiveEnforcement,
					Sessions:       ic.SessionMgr,
					PolicyHash:     ic.Config.CanonicalPolicyHash(),
					Active:         true,
				}
			}
		}

		if admission.Active {
			ceeRes := admission.Result
			evidence.session(admission, outboundPayloads.partitionReason)

			// Capture observer: record intercept CEE verdict for policy replay.
			if ic.Proxy != nil {
				ceeFindings := ceeResultToFindings(ceeRes)
				ceeAction := config.ActionAllow
				if ceeRes.Blocked {
					ceeAction = config.ActionBlock
				} else if ceeRes.EntropyHit || ceeRes.FragmentHit {
					ceeAction = config.ActionWarn
				}
				ic.Proxy.captureObs.ObserveCEEVerdict(r.Context(), &capture.CEERecord{
					Subsurface:        "cee_intercept",
					Transport:         "connect",
					SessionID:         captureSessionKey(ic.Agent, ic.ClientIP),
					SessionIDOriginal: captureSessionKeyOriginal(ic.Agent, ic.ClientIP),
					RequestID:         ic.RequestID,
					ConfigHash:        admission.PolicyHash,
					Agent:             ic.Agent,
					Profile:           ic.Profile,
					ActionClass:       captureHTTPActionClass(r.Method),
					Request:           capture.CaptureRequest{Method: r.Method, URL: r.URL.String()},
					TransformKind:     capture.TransformCEEWindow,
					RawFindings:       ceeFindings,
					EffectiveFindings: ceeFindings,
					EffectiveAction:   ceeAction,
					Outcome:           captureOutcome(ceeAction, !ceeRes.Blocked && !ceeRes.EntropyHit && !ceeRes.FragmentHit),
					InspectionMode:    outboundPayloads.inspectionMode(),
					FallbackReason:    outboundPayloads.partitionReason,
				})
			}

			// A cross-request warning is a finding for this exchange, as on the
			// forward and fetch paths, so the clean response earns no credit.
			if ceeRes.EntropyHit || ceeRes.FragmentHit || ceeRes.Blocked {
				hasFinding = true
			}

			ceeRec, ceeBlockAll := ceeRecordSignalsAndBlockAll(ceeSignalParams{
				Result: ceeRes, Sessions: admission.Sessions, SessionKey: sessionKey,
				AdaptiveCfg: &admission.AdaptiveConfig, Logger: ic.Logger, Metrics: ic.Metrics,
				Scope:    interceptAdaptiveScope(ic),
				ClientIP: ic.ClientIP, RequestID: ic.RequestID,
			})

			if ceeRes.Blocked {
				ic.Metrics.RecordTLSRequestBlocked("cross_request")
				_ = interceptEmitReceipt(ic, withInterceptRedaction(receipt.EmitOpts{
					ActionID:   actionID,
					Verdict:    config.ActionBlock,
					Layer:      "cross_request",
					Pattern:    ceeReceiptPattern(ceeRes),
					Transport:  "intercept",
					Method:     r.Method,
					Target:     targetURL,
					RequestID:  ic.RequestID,
					Agent:      ic.Agent,
					PolicyHash: admission.PolicyHash,
				}))
				writeBlockedError(w,
					blockInfoFor(blockreason.CrossRequestDeny, "cross_request").WithRequestID(ic.RequestID),
					"blocked: "+ceeRes.Reason, http.StatusForbidden)
				return
			}

			// Re-check block_all after CEE may have escalated the folded CEE
			// session. ic.Recorder is the raw per-agent recorder and does not
			// necessarily receive CEE signals for self-declared agent names.
			if ceeBlockAll {
				if ceeRec == nil {
					ic.Logger.LogBlocked(actx, sessionCapacityLayer, session.ErrCapacity.Error())
					ic.Metrics.RecordTLSRequestBlocked(sessionCapacityLayer)
					_ = interceptEmitReceipt(ic, receipt.EmitOpts{
						ActionID: actionID, Verdict: config.ActionBlock, Layer: sessionCapacityLayer,
						Pattern: session.ErrCapacity.Error(), Transport: "intercept",
						Method: r.Method, Target: targetURL, RequestID: ic.RequestID, Agent: ic.Agent,
					})
					writeBlockedError(w, blockInfoFor(blockreason.DataBudget, sessionCapacityLayer).WithRequestID(ic.RequestID), session.ErrCapacity.Error(), http.StatusServiceUnavailable)
					return
				}
				_, level := adaptiveBlockState(ceeRec, interceptAdaptiveScope(ic))
				recordAdaptiveUpgrade(ic.Logger, ic.Metrics, adaptiveUpgrade{SessionKey: sessionKey, Level: session.EscalationLabel(level), FromAction: "", ToAction: config.ActionBlock, Scanner: adaptiveSessionDeny, ClientIP: ic.ClientIP, RequestID: ic.RequestID})
				ic.Metrics.RecordTLSRequestBlocked(adaptiveSessionDeny)
				_ = interceptEmitReceipt(ic, withInterceptRedaction(receipt.EmitOpts{
					ActionID:   actionID,
					Verdict:    config.ActionBlock,
					Layer:      adaptiveSessionDeny,
					Pattern:    "session escalation level " + session.EscalationLabel(level),
					Transport:  "intercept",
					Method:     r.Method,
					Target:     targetURL,
					RequestID:  ic.RequestID,
					Agent:      ic.Agent,
					PolicyHash: admission.PolicyHash,
				}))
				writeBlockedError(w,
					blockInfoFor(blockreason.EscalationLevel, adaptiveSessionDeny).WithRequestID(ic.RequestID),
					adaptiveBlockDetail(adaptiveAudit{ic.Logger, ic.ClientIP, ic.RequestID}, ceeRec, ic.Config, interceptAdaptiveScope(ic), adaptiveSessionDeny), http.StatusForbidden)
				return
			}
		}

		// On-entry de-escalation for intercepted CONNECT requests.
		var interceptMetrics *metrics.Metrics
		if ic.Proxy != nil {
			interceptMetrics = ic.Proxy.metrics
		}
		_, _, _ = trySessionRecovery(ic.Recorder, &ic.Config.AdaptiveEnforcement, adaptiveRecoveryContext{
			sessionKey: sessionKeyFor(ic.Config, ic.Agent, ic.ClientIP, ic.ActorAuth),
			reason:     adaptiveRecoveryTimer,
			clientIP:   ic.ClientIP,
			requestID:  ic.RequestID,
			logger:     ic.Logger,
			metrics:    interceptMetrics,
		})

		// block_all enforcement: deny ALL traffic (including clean) when the
		// session is at an escalation level with block_all=true.
		level := interceptEscalationLevel(ic)
		if ic.Recorder != nil && decide.UpgradeAction("", level, &ic.Config.AdaptiveEnforcement) == config.ActionBlock {
			sessionKey := sessionKeyFor(ic.Config, ic.Agent, ic.ClientIP, ic.ActorAuth)
			var m *metrics.Metrics
			if ic.Proxy != nil {
				m = ic.Proxy.metrics
			}
			recordAdaptiveUpgrade(ic.Logger, m, adaptiveUpgrade{SessionKey: sessionKey, Level: session.EscalationLabel(level), FromAction: "", ToAction: config.ActionBlock, Scanner: adaptiveSessionDeny, ClientIP: ic.ClientIP, RequestID: ic.RequestID})
			ic.Metrics.RecordTLSRequestBlocked(adaptiveSessionDeny)
			_ = interceptEmitReceipt(ic, withInterceptRedaction(receipt.EmitOpts{
				ActionID:  actionID,
				Verdict:   config.ActionBlock,
				Layer:     adaptiveSessionDeny,
				Pattern:   "session escalation level " + session.EscalationLabel(level),
				Transport: "intercept",
				Method:    r.Method,
				Target:    targetURL,
				RequestID: ic.RequestID,
				Agent:     ic.Agent,
			}))
			writeBlockedError(w,
				blockInfoFor(blockreason.EscalationLevel, adaptiveSessionDeny).WithRequestID(ic.RequestID),
				adaptiveBlockDetail(adaptiveAudit{ic.Logger, ic.ClientIP, ic.RequestID}, ic.Recorder, ic.Config, interceptEnforcementScope(ic), adaptiveSessionDeny),
				http.StatusForbidden)
			return
		}

		// request_policy runs before the contract gate so a contract allow can
		// never suppress an operation-policy block.
		interceptPolicyObserved := gitPushObserved
		if ic.Proxy != nil {
			rpInput := requestPolicyInput{
				Host:        r.URL.Hostname(),
				Method:      outboundRequestMethod(r),
				AuditMethod: r.Method,
				Config:      ic.Config,
				Path:        r.URL.EscapedPath(),
				Query:       r.URL.RawQuery,
				ContentType: r.Header.Get(headerContentType),
				Headers:     r.Header,
				Body:        requestPolicyBodyView(interceptBodyBytes, interceptInspected, interceptDecoded),
				BodyRead:    interceptBodyBytes != nil || r.Body == nil || r.Body == http.NoBody,
				Transport:   "intercept",
				Target:      targetURL,
				RequestID:   ic.RequestID,
				Agent:       ic.Agent,
				AuditCtx:    actx,
				Emit: func(o receipt.EmitOpts) error {
					return ic.Proxy.emitRequestPolicyReceipt(
						withReceiptConfig(withReceiptShard(o, ic.receiptShard), ic.Config),
					)
				},
			}
			if rp := ic.Proxy.prepareRequestPolicyBody(r, &rpInput); rp.Block {
				ic.Metrics.RecordTLSRequestBlocked(blockLayerRequestPolicy)
				writeBlockedError(w, rp.Info.WithRequestID(ic.RequestID), "blocked by request policy: "+rp.Reason, http.StatusForbidden)
				return
			}
			if rp := ic.Proxy.applyRequestPolicy(rpInput); rp.Block {
				ic.Metrics.RecordTLSRequestBlocked(blockLayerRequestPolicy)
				writeBlockedError(w, rp.Info.WithRequestID(ic.RequestID), "blocked by request policy: "+rp.Reason, http.StatusForbidden)
				return
			} else if rp.Observed {
				interceptPolicyObserved = true
			}
		}

		gate, gateErr := EvaluateGate(ContractGateInput{
			Loader:          interceptContractLoader(ic),
			Agent:           cmp.Or(ic.policyAgent, ic.Agent),
			URL:             targetURL,
			Method:          outboundRequestMethod(r),
			EffectiveAction: scannerVerdictForGate(hasFinding),
			ScannerVerdict:  scannerVerdictForGate(hasFinding),
			ScannerMatched:  hasFinding,
			Transport:       "intercept",
		})
		if gateErr != nil {
			ic.Logger.LogBlocked(actx, "contract", gateErr.Error())
			ic.Metrics.RecordTLSRequestBlocked("contract")
			writeBlockedError(w,
				blockInfoFor(blockreason.ParseError, "contract").WithRequestID(ic.RequestID),
				"blocked: contract evaluation failed", http.StatusForbidden)
			return
		}
		interceptGate = gate
		if gate.Verdict == config.ActionBlock {
			// The runtime always populates Reason on contract-block paths
			// (kill-switch, scanner-missing, contractBlockDecision); empty
			// is impossible per the EvaluateHTTP contract.
			reason := gate.Reason
			ic.Logger.LogBlocked(actx, "contract", reason)
			ic.Metrics.RecordTLSRequestBlocked("contract")
			_ = interceptEmitReceipt(ic, withInterceptRedaction(receipt.EmitOpts{
				ActionID:  actionID,
				Verdict:   config.ActionBlock,
				Layer:     "contract",
				Pattern:   reason,
				Transport: "intercept",
				Method:    r.Method,
				Target:    targetURL,
				RequestID: ic.RequestID,
				Agent:     ic.Agent,
			}))
			writeGateBlockedError(w, gate, "blocked: "+reason, ic.RequestID)
			return
		}

		// Remove hop-by-hop headers AND the internal identity channel
		// (X-Pipelock-Agent header + ?agent= query param) before
		// forwarding. Without the identity strip, an attacker-supplied
		// value bleeds to the destination even though pipelock's own
		// policy decision already bound the actor.
		if unsupportedInspectionRange(r) {
			ic.Logger.LogBlocked(actx, "browser_cache", unsupportedRangeMessage)
			ic.Metrics.RecordTLSRequestBlocked("browser_cache")
			_ = interceptEmitReceipt(ic, withInterceptRedaction(receipt.EmitOpts{
				ActionID: actionID, Verdict: config.ActionBlock, Layer: "browser_cache", Pattern: string(blockreason.ResponseIncomplete),
				Transport: "intercept", Method: r.Method, Target: targetURL, RequestID: ic.RequestID, Agent: ic.Agent,
			}))
			writeUnsupportedRange(w, ic.RequestID)
			return
		}
		removeHopByHopHeaders(r.Header)
		stripInternalIdentity(r)
		applyFullResponsePolicy(r, nil)
		if !admitInterceptTaint(ic, w, &interceptBodyBytes, interceptTaintAdmissionOptions{request: r, logContext: actx, actionID: actionID, wrapReceipt: withInterceptRedaction}) {
			return
		}

		// Inject mediation envelope (and attach RFC 9421 signature when
		// the envelope emitter has a signer) before forwarding on the
		// allow path. interceptBodyBytes is the scanner-buffered body
		// when body scanning is enabled; when body scanning is
		// disabled but signing is enabled, InjectAndSign drains
		// r.Body itself, bounded by mediation_envelope.max_body_bytes.
		envEmitter := ic.EnvelopeEmitter
		if !ic.EnvelopeEmitterSet && envEmitter == nil && ic.Proxy != nil {
			// Direct unit tests build InterceptContext without the CONNECT
			// admission snapshot. Production paths set EnvelopeEmitterSet.
			envEmitter = ic.Proxy.currentEnvelopeEmitter()
		}
		if envEmitter != nil {
			ic.taintTask.snapshotPreSendHeader(r)
			policyHash := envelope.PolicyHashFromHex(ic.Config.CanonicalPolicyHash())
			signOpts := envelope.BuildOpts{
				ActionID:      actionID,
				Action:        string(receipt.ClassifyHTTP(r.Method)),
				Verdict:       config.ActionAllow,
				SideEffect:    string(receipt.SideEffectFromMethod(r.Method)),
				Actor:         ic.Agent,
				ActorAuth:     ic.ActorAuth,
				PolicyHash:    policyHash,
				SessionTaint:  ic.taint.Risk.Level.String(),
				TaskID:        ic.taint.Task.CurrentTaskID,
				AuthorityKind: ic.taint.Authority.String(),
				AuthorityRef:  recordedHTTPAuthorityRef(r, ic.taint),
			}
			if envErr := withOutboundRequestMethod(r, func() error { return envEmitter.InjectAndSign(r, interceptBodyBytes, signOpts) }); envErr != nil {
				blockedErr := newEnvelopeBlockedRequest(envErr)
				ic.Logger.LogBlocked(actx, blockedErr.layer, blockedErr.detail)
				ic.Metrics.RecordTLSRequestBlocked(blockedErr.layer)
				_ = interceptEmitReceipt(ic, withInterceptRedaction(receipt.EmitOpts{
					ActionID:  actionID,
					Verdict:   config.ActionBlock,
					Layer:     blockedErr.layer,
					Pattern:   blockedErr.decisivePattern(),
					Transport: "intercept",
					Method:    r.Method,
					Target:    targetURL,
					RequestID: ic.RequestID,
					Agent:     ic.Agent,
				}))
				writeBlockedError(w,
					blockInfoFor(blockreason.OutboundEnvelopeFailed, blockedErr.layer).WithRequestID(ic.RequestID),
					"blocked: "+blockedErr.reason, http.StatusForbidden)
				return
			}
		}

		// Build the allow receipt once, before egress, so require_receipts can
		// fail closed BEFORE the inner request leaves the intercepted tunnel.
		// Every field here is request-side, so response allow paths reuse this
		// action and skip duplicate required intents after the durable gate.
		receiptVerdict := config.ActionAllow
		receiptLayer := ""
		receiptPattern := ""
		if interceptIncompletePattern != "" {
			receiptVerdict = config.ActionWarn
			receiptLayer = scanner.ScannerContext
			receiptPattern = interceptIncompletePattern
		} else if interceptEntropyWarningPattern != "" {
			receiptVerdict = config.ActionWarn
			receiptLayer = scannerLabelBodyEntropy
			receiptPattern = interceptEntropyWarningPattern
		} else if interceptHeaderWarningPattern != "" {
			receiptVerdict = config.ActionWarn
			receiptLayer = "dlp_header"
			receiptPattern = interceptHeaderWarningPattern
		}
		if evidence.refuse(w, ic.Logger, actx, ic.RequestID) {
			return
		}
		allowReceipt := withInterceptRedaction(receipt.EmitOpts{
			ActionID:  actionID,
			Verdict:   receiptVerdict,
			Layer:     receiptLayer,
			Pattern:   receiptPattern,
			Transport: "intercept",
			Method:    r.Method,
			Target:    targetURL,
			RequestID: ic.RequestID,
			Agent:     ic.Agent,
		})
		// Outcomes run on the inner HTTP writer, before any stream abort.
		// Release buffered bytes before synchronous required receipt storage.
		emitOutcome := func(opts receipt.EmitOpts, verdict string, status int, transferred int64, reason string) {
			// Streaming responses can leave through this path without reaching
			// the buffered response counters. Only use the explicit verdict.
			ic.activity.finish(verdict)
			var flushErr error
			if ic.legacyReceiptsRequired() {
				flushErr = flushResponseBeforeOutcome(w, r, ic.Config)
				if flushErr != nil && outcomeReasonClaimsDelivery(reason, verdict) {
					reason, transferred = flushFailureReason(reason), -1
				}
			}
			interceptEmitOutcomeReceipt(ic, opts, verdict, status, transferred, reason)
			_ = httpstream.Abort(r.Context(), flushErr)
		}
		finishDownloadError := func(opts receipt.EmitOpts, status int, transferred int64, err error) {
			// The response was allowed and released before its delivery failed.
			ic.activity.finish(config.ActionAllow)
			if isNativeCapacityStop(context.Cause(r.Context())) {
				if ic.legacyReceiptsRequired() {
					emitOutcome(opts, config.ActionAllow, status, transferred, nativeCapacityStopReason)
				} else {
					_ = interceptEmitReceipt(ic, nativeStreamCloseReceipt(opts))
				}
				return
			}
			emitOutcome(opts, config.ActionAllow, status, transferred, recordStreamError(r.Context(), ic.Logger, actx, err))
		}
		if !interceptTaskAdmissionCurrent(ic) {
			ic.taint.Result = session.PolicyDecisionResult{Decision: session.PolicyBlock, Reason: session.TaskApprovalStale}
			refuseInterceptTaint(ic, w, session.TaskApprovalStale, interceptTaintAdmissionOptions{request: r, logContext: actx, actionID: actionID, wrapReceipt: withInterceptRedaction})
			return
		}
		requiredIntentEmitted := false
		if ic.legacyReceiptsRequired() {
			if interceptEmitReceiptOrBlock(ic, w, actx, allowReceipt) {
				return
			}
			requiredIntentEmitted = true
		}
		emitBlockedPostRoundTripOutcome := func(status int, reason string) {
			if requiredIntentEmitted {
				emitOutcome(allowReceipt, config.ActionBlock, status, -1, reason)
			}
		}

		// A recheck refusal closes a written intent with a blocked outcome;
		// with no intent, the ordinary taint denial is the action's receipt.
		refuseInterceptRecheck := func(reason string) {
			if requiredIntentEmitted {
				writeInterceptTaintRefusal(ic, w, actx, reason)
				emitBlockedPostRoundTripOutcome(http.StatusForbidden, reason)
				return
			}
			refuseInterceptTaint(ic, w, reason, interceptTaintAdmissionOptions{request: r, logContext: actx, actionID: actionID, wrapReceipt: withInterceptRedaction})
		}
		if reason := recheckInterceptTaint(ic, r, interceptBodyBytes); reason != "" {
			refuseInterceptRecheck(reason)
			return
		}
		// Record what this request sends before it leaves, so no response
		// can mint a value the session itself supplied.
		recordIssuerRequestSent(ic, r, interceptBodyBytes)

		// Forward to upstream.
		// The wait starts when the request is fully written, so dialing,
		// TLS setup and the request write are not counted as upstream wait.
		// Offsets from base keep the monotonic clock, so a wall-clock
		// adjustment during the request cannot distort the wait.
		base := time.Now()
		var wroteAt, connAt atomic.Int64
		// Match net/http/httputil.ReverseProxy (Go issue 16036): a known
		// zero-length body is absent. Do this after scanning and signing,
		// which can restore a non-nil empty reader. Otherwise HTTP/2 sends
		// an empty DATA frame instead of ending the stream on HEADERS.
		if r.ContentLength == 0 {
			if r.Body != nil {
				_ = r.Body.Close()
			}
			r.Body = nil
			r.GetBody = nil
		}
		// Reuse the reverse path's no-progress bound. A total-call deadline
		// would newly sever progressing TLS downloads; SSE and upgrades retain
		// the existing wrapper's long-lived transport semantics.
		interceptUpstream := upstream
		if seconds := ic.Config.FetchProxy.TimeoutSeconds; seconds > 0 {
			interceptUpstream = &upstreamBodyStallTransport{base: upstream, stall: time.Duration(seconds) * time.Second}
		}
		upstreamEffect, effectErr := ic.Proxy.admitEffect(r.Context(), ic.Config, allowReceipt, boundaryUpstreamSend)
		ic.upstreamAdmitted = upstreamEffect != nil
		if effectErr != nil {
			logReceiptAdmissionBlock(r.Context(), ic.Logger, actx, effectErr, blockLayerReceiptEmission)
			writeReceiptEffectRefusal(w, allowReceipt.RequestID, blockreason.ReceiptEmissionFailed)
			return
		}
		defer func() { ic.Proxy.settleEffect(r.Context(), allowReceipt, upstreamEffect) }()
		if ic.Proxy != nil && ic.Proxy.receiptEffects.enabled {
			if reason := recheckInterceptTaint(ic, r, interceptBodyBytes); reason != "" {
				ic.Proxy.refuseAdmittedEffect(r.Context(), allowReceipt, upstreamEffect)
				refuseInterceptRecheck(reason)
				return
			}
		}
		// A reload while the body was read or admission waited can revoke the
		// replay evidence that relieved the URL. Refuse rather than send on it.
		if replayRelieved && !replay.current() {
			blockreason.SetRecordedReceipt(w.Header(), ic.Proxy.refuseAdmittedEffect(r.Context(), allowReceipt, upstreamEffect))
			ic.Logger.LogBlocked(actx, issuerQueryReplayStaleLayer, "replay evidence revoked before send")
			writeBlockedError(w,
				blockInfoFor(blockreason.QueryEntropy, issuerQueryReplayStaleLayer).WithRequestID(ic.RequestID),
				"blocked: query replay evidence revoked before send", http.StatusForbidden)
			emitBlockedPostRoundTripOutcome(http.StatusForbidden, issuerQueryReplayStaleLayer)
			return
		}
		// The same holds for numeric card-join evidence: a reload or identity
		// downgrade can retire the server-first store after the rescan.
		if numericRelieved && !numericReliefCurrent(ic.issuerServerIDStore(), numericReliefSession, r.URL, numericReliefSets) {
			blockreason.SetRecordedReceipt(w.Header(), ic.Proxy.refuseAdmittedEffect(r.Context(), allowReceipt, upstreamEffect))
			ic.Logger.LogBlocked(actx, issuerNumericCardJoinStaleLayer, "numeric card-join evidence revoked before send")
			writeBlockedError(w,
				blockInfoFor(blockreason.DLPMatch, issuerNumericCardJoinStaleLayer).WithRequestID(ic.RequestID),
				"blocked: numeric card-join evidence revoked before send", http.StatusForbidden)
			emitBlockedPostRoundTripOutcome(http.StatusForbidden, issuerNumericCardJoinStaleLayer)
			return
		}
		if ic.taint.Result.Reason == session.TaintTrustOverrideAfterHostile {
			ic.Logger.LogTaintDecision(actx, ic.taint.auditDecision())
		}
		if evidence != nil {
			interceptUpstream = httpEgressTransport{interceptUpstream, evidence}
		}
		upstreamReq := r.WithContext(httptrace.WithClientTrace(r.Context(), &httptrace.ClientTrace{
			GotConn: func(httptrace.GotConnInfo) {
				connAt.CompareAndSwap(0, int64(time.Since(base))+1)
			},
			WroteRequest: func(info httptrace.WroteRequestInfo) {
				if info.Err == nil {
					// A retried request reports a write per attempt; the
					// wait runs from the first one.
					wroteAt.CompareAndSwap(0, int64(time.Since(base))+1)
					reachedUpstream.Store(true)
				}
			},
		}))
		upstreamReq.Method = outboundRequestMethod(r)
		resp, err := interceptUpstream.RoundTrip(upstreamReq)
		ic.Proxy.confirmObservedEffect(r.Context(), allowReceipt, upstreamEffect, resp != nil || reachedUpstream.Load())
		// The transport reports the write on its own goroutine and can
		// return a response before that callback runs. A response is proof
		// the request was sent; the wait then starts at connection ready.
		start := wroteAt.Load()
		if err == nil {
			reachedUpstream.Store(true)
			if start == 0 {
				start = connAt.Load()
			}
		}
		if start != 0 && reachedUpstream.Load() {
			upstreamWait = time.Since(base) - time.Duration(start-1)
		}
		if err != nil {
			var ssrfErr *ssrfDialBlockError
			if errors.As(err, &ssrfErr) {
				ic.Logger.LogBlocked(actx, scanner.ScannerSSRF, ssrfErr.logDetail())
				ic.Metrics.RecordTLSRequestBlocked("url_scan")
				_ = interceptEmitReceipt(ic, withInterceptRedaction(receipt.EmitOpts{
					ActionID:  actionID,
					Verdict:   config.ActionBlock,
					Layer:     scanner.ScannerSSRF,
					Pattern:   string(ssrfErr.reason),
					Transport: "intercept",
					Method:    r.Method,
					Target:    targetURL,
					RequestID: ic.RequestID,
					Agent:     ic.Agent,
				}))
				writeBlockedError(w, ssrfErr.blockInfo().WithRequestID(ic.RequestID), "blocked: "+ssrfErr.detail, http.StatusForbidden)
				emitBlockedPostRoundTripOutcome(http.StatusForbidden, string(ssrfErr.reason))
				return
			}
			logRequestFailure(r.Context(), ic.Logger, actx, err)
			if requestClientCanceled(r.Context()) {
				ic.activity.cancelBeforeDecision(w)
				if requiredIntentEmitted {
					emitOutcome(allowReceipt, config.ActionAllow, http.StatusServiceUnavailable, -1, httpstream.Cancelled)
				} else if !ic.Proxy.v3ReceiptsEnabled() {
					_ = interceptEmitReceipt(ic, allowReceipt)
				}
				return
			}
			writeHTTPError(w, egressDialErrorMessage(err, "upstream error"), http.StatusBadGateway)
			// Give the adaptive writer first chance to record a refusal.
			// Otherwise the outage is inconclusive, even when a required
			// receipt closes the upstream intent with a blocked outcome.
			ic.activity.finish("")
			emitBlockedPostRoundTripOutcome(http.StatusBadGateway, "upstream_error")
			return
		}
		w, finishReceiptDelivery := ic.Proxy.startReceiptDelivery(w, r, ic.Config, allowReceipt)
		defer finishReceiptDelivery()
		if delivery, ok := w.(*v3DeliveryWriter); ok {
			delivery.activity = ic.activity
			delivery.auditContext = actx
			delivery.auditLogger = ic.Logger
			delivery.admissionID = ic.Proxy.v3AdmissionReceiptID(upstreamEffect, allowReceipt.ActionID)
		}
		defer resp.Body.Close() //nolint:errcheck // response body
		replay.recordResponse(r, resp)

		// Redirect evidence depends on delivered headers, not body completion.
		// Keep a failed flush on the existing incomplete-stream outcome path.
		var resourceDelivery resourceDeliveryNotification
		defer resourceDelivery.complete()
		flushIssuedRedirect := func() bool {
			// A declared resource cannot turn an operator's root-route
			// delegation into onward authority for another origin.
			if issuerProof.derived {
				// Streaming paths can issue a same-origin Location only after
				// completion. Notify follow-ups before those headers are visible.
				resourceDelivery.begin(ic, resp, nil, &issuerProof)
				w.WriteHeader(resp.StatusCode)
				return false
			}
			if err := ic.flushIssuedRedirectHeaders(w, resp); err != nil {
				reason := recordStreamError(r.Context(), ic.Logger, actx, err)
				emitOutcome(allowReceipt, config.ActionAllow, resp.StatusCode, 0, reason)
				_ = httpstream.Abort(r.Context(), err)
				return true
			}
			return false
		}
		var responseFindingKinds []session.HostileFindingKind
		responseTaintType := responseTaintContentType(resp.Header)
		responseTaintURL := r.URL.String()
		observeResponseFindings, releaseResponseExposure := httpResponseFindingObserver(ic.taintRecorder, ic.taintConfig, responseTaintURL, responseTaintType, "forward_response")
		observeResponseFindings(nil)
		exposureHolds.add(releaseResponseExposure)
		defer func() { observeResponseFindings(responseFindingKinds) }()
		stripUpstreamPipelockNamespace(resp)
		if !applyFullResponsePolicy(nil, resp) {
			reason := fullResponseRefusal(resp)
			pattern := string(blockreason.ResponseIncomplete)
			ic.Logger.LogBlocked(actx, "browser_cache", reason)
			ic.Metrics.RecordTLSResponseBlocked("browser_cache")
			_ = interceptEmitResponseReceipt(ic, withInterceptRedaction(receipt.EmitOpts{
				ActionID: actionID, Verdict: config.ActionBlock, Layer: "browser_cache", Pattern: pattern,
				Transport: "intercept", Method: r.Method, Target: targetURL, RequestID: ic.RequestID, Agent: ic.Agent,
			}))
			writeFullResponseBlock(w, ic.RequestID)
			emitBlockedPostRoundTripOutcome(http.StatusForbidden, pattern)
			return
		}
		// The authenticated-artifact exception is verified at the proxy before
		// bytes reach the client; it is not a route-level response exemption.
		interceptAuthenticatedArtifact := false
		signatureTransport := ic.Proxy.authenticatedArtifactTransport(upstream, ic.Config, allowReceipt)
		if artifact, artifactErr := verifyAuthenticatedArtifact(r.Context(), r, resp, signatureTransport, time.Duration(ic.Config.FetchProxy.TimeoutSeconds)*time.Second, ic.Config.ResponseScanning.AuthenticatedArtifacts); artifactErr != nil {
			ic.Logger.LogBlocked(actx, "authenticated_artifact", artifactErr.Error())
			ic.Metrics.RecordTLSResponseBlocked("authenticated_artifact")
			_ = interceptEmitResponseReceipt(ic, withInterceptRedaction(receipt.EmitOpts{ActionID: actionID, Verdict: config.ActionBlock, Layer: "authenticated_artifact", Pattern: artifactErr.Error(), Transport: "intercept", Method: r.Method, Target: targetURL, RequestID: ic.RequestID, Agent: ic.Agent}))
			writeBlockedError(w, blockInfoFor(blockreason.EnvelopeVerifyFailed, "authenticated_artifact").WithRequestID(ic.RequestID), "blocked: authenticated artifact verification failed", http.StatusForbidden)
			emitBlockedPostRoundTripOutcome(http.StatusForbidden, "authenticated_artifact")
			return
		} else if artifact != nil {
			interceptAuthenticatedArtifact = true
			ic.Logger.LogAnomaly(actx, "authenticated_artifact", "official signed artifact verified before response release", 0)
			artifactReceipt := withInterceptRedaction(receipt.EmitOpts{ActionID: receipt.NewActionID(), ParentActionID: actionID, Verdict: config.ActionAllow, Layer: "authenticated_artifact", Pattern: "official signed artifact verified before response release", Transport: "intercept", Method: r.Method, Target: targetURL, RequestID: ic.RequestID, Agent: ic.Agent})
			if interceptConfirmResponseOrBlock(ic, w, artifactReceipt, r.Context()) {
				emitBlockedPostRoundTripOutcome(http.StatusForbidden, receiptEmissionFailedLayer)
				return
			}
			if !ic.Config.FlightRecorder.RequireReceipts {
				_ = interceptEmitResponseReceipt(ic, artifactReceipt)
			}
		}

		// Decoding happens at the buffered path below, NOT here. A response
		// that never enters a body scanner must keep its bytes: an exempt
		// destination streams through untouched, and DecodeResponse drops
		// Content-Encoding along with the ETag, Digest and Content-MD5
		// validators that describe the encoded form. Decoding before that
		// decision handed a trusted download a body its own validators no
		// longer matched. The compressed-SSE refusal lives in the SSE branch
		// below, where the stream layer is known and can be named.

		// SSE streaming: activate on Content-Type alone. The dispatcher's
		// passthrough branches honor each child Enabled flag and keep
		// chunk-by-chunk flushing when scanning is opted out, so streaming
		// UX is preserved instead of being downgraded to the buffered
		// io.ReadAll below. Mirrors the forward proxy fix for transport
		// parity.
		//
		// Block-mode detection still terminates the stream. The
		// compressed-SSE fail-closed below still applies regardless of
		// scanning state, because pipelock must never forward
		// inspection-resistant bytes through a security boundary.
		interceptRespExempt := isResponseScanExempt(r.URL.Hostname(), ic.Config.ResponseScanning.ExemptDomains)
		if HasSingleSSEContentType(resp.Header) && !interceptAuthenticatedArtifact {
			if ic.Scanner.ResponseScanningEnabled() && interceptRespExempt {
				ic.Logger.LogResponseScanExempt(actx, r.URL.Hostname())
				ic.Metrics.RecordResponseScanExempt(ExemptReasonDomain, TransportConnect)
			}
			sseOpts := SSEDispatchOptions{
				nativeAdmission: ic.receiptShard,
				IsA2A:           isA2A,
				A2A:             &ic.Config.A2AScanning,
				GenericSSE:      &ic.Config.ResponseScanning.SSEStreaming,
				// A task can rotate while the stream stays open. Re-record the
				// stream for events delivered under the new task.
				OnDelivery: func() { observeResponseFindings(nil) },
				Generic: mcp.GenericSSEScanOptions{
					Target:             targetURL,
					Suppress:           ic.Config.Suppress,
					ResponseScanExempt: interceptRespExempt,
					ConfirmFinding: ic.Proxy.legacySSEFindingConfirmer(ic.Config, withReceiptShard(receipt.EmitOpts{ParentActionID: actionID, Transport: "intercept", Method: r.Method, Target: targetURL, RequestID: ic.RequestID, Agent: ic.Agent}, ic.receiptShard), func(_ *config.Config, opts receipt.EmitOpts) error {
						if ic.Proxy == nil {
							return errReceiptEmitterUnavailable
						}
						return ic.Proxy.emitAllowPathReceipt(ic.Config, withInterceptTaint(ic, opts))
					}),
					DeliverFinding: ic.Proxy.sseFindingDelivery(r.Context(), ic.Config, withInterceptTaint(ic, withReceiptShard(receipt.EmitOpts{ParentActionID: actionID, Transport: "intercept", Method: r.Method, Target: targetURL, RequestID: ic.RequestID, Agent: ic.Agent}, ic.receiptShard))),
					OnObservedCoreResponse: func(observed scanner.ObservedCoreMatch) {
						recordObservedCoreResponseMatches(ic.Metrics, ic.Logger, actx, []scanner.ObservedCoreMatch{observed}, TransportConnect)
					},
					OnFinding: func(err error) {
						responseFindingKinds = session.MergeFindingKinds(responseFindingKinds, observedSSEFindingKinds(err))
						observeResponseFindings(responseFindingKinds)
						ic.Logger.LogAnomaly(actx, LayerSSEStream, err.Error(), 0)
					},
					OnDroppedDLP: func(match scanner.TextDLPMatch, reason string) {
						if ic.Logger != nil {
							ic.Logger.LogDLPDropped(actx, match.PatternName, match.Severity, "mcp_sse", reason)
						}
						ic.Metrics.RecordDLPDroppedMatch(match.PatternName, "mcp_sse", reason)
					},
				},
			}
			// Intercept retains the historical scannerLabelA2A label
			// ("a2a_scan") for A2A SSE so existing dashboards and alerts
			// continue to fire on the same key. Generic SSE uses the new
			// "sse_stream" label so it can be tracked independently.
			sseLayer := scannerLabelA2A
			if !isA2A {
				sseLayer = LayerSSEStream
			}
			sseAction := effectiveSSEAction(ic.Config, isA2A)
			sseOpts.A2AHoldback = isA2A && sseAction != config.ActionWarn

			if IsSSECompressed(resp.Header) {
				msg := "compressed " + sseLayer + " response cannot be scanned"
				ic.Logger.LogBlocked(actx, sseLayer, msg)
				ic.Metrics.RecordTLSResponseBlocked(sseLayer)
				_ = interceptEmitResponseReceipt(ic, withInterceptRedaction(receipt.EmitOpts{
					ActionID:  actionID,
					Verdict:   config.ActionBlock,
					Layer:     sseLayer,
					Pattern:   msg,
					Transport: "intercept",
					Method:    r.Method,
					Target:    targetURL,
					RequestID: ic.RequestID,
					Agent:     ic.Agent,
				}))
				writeBlockedError(w,
					blockInfoFor(blockreason.CompressedResponse, sseLayer).WithRequestID(ic.RequestID),
					"blocked: "+msg, http.StatusForbidden)
				emitBlockedPostRoundTripOutcome(http.StatusForbidden, "compressed_"+sseLayer)
				return
			}

			sseAllowReceipt := allowReceipt
			if !requiredIntentEmitted && interceptEmitReceiptOrBlock(ic, w, actx, sseAllowReceipt) {
				return
			}

			observeResponseFindings(nil)

			// Copy response headers to client before streaming.
			for k, vv := range resp.Header {
				for _, v := range vv {
					w.Header().Add(k, v)
				}
			}
			removeHopByHopHeaders(w.Header())
			// The scanner drops comment lines, so the upstream length no longer
			// matches what the client receives. An HTTP/1.0 client keeps it: a
			// short body is the only way it can tell a blocked stream from a
			// finished one.
			if r.ProtoAtLeast(1, 1) {
				w.Header().Del("Content-Length")
			}
			if flushIssuedRedirect() {
				return
			}

			// Under v3 the delivery writer flushes and records the result. The
			// timing wrapper advertises no flusher, so otherwise use the
			// server's own writer.
			flusher, ok := w.(http.Flusher)
			if !ok {
				flusher, _ = timing.ResponseWriter.(http.Flusher)
			}
			budget := ic.Budget
			if budget == nil {
				budget = edition.NoopBudget
			}
			delivery := &sseTransferWriter{writer: w, flusher: flusher, remaining: budget.RemainingBytes()}
			defer func() {
				ic.recordDomainBytes(int(delivery.written))
				_ = budget.RecordBytes(delivery.written)
			}()
			streamErr := DispatchSSEScan(r.Context(), resp.Body, delivery, delivery, ic.Scanner, sseOpts)
			streamErr = delivery.finish(r.Context(), streamErr)
			responseFindingKinds = finishedSSEFindingKinds(r.Context(), responseFindingKinds, streamErr)
			observeResponseFindings(responseFindingKinds)
			if errors.Is(streamErr, errSSETransferBudget) {
				ic.activity.finish(config.ActionAllow)
				ic.Logger.LogAnomaly(actx, scanner.AuditBudgetTruncated, fmt.Sprintf("response truncated at byte budget: %d bytes written", delivery.written), 0)
				emitOutcome(sseAllowReceipt, config.ActionAllow, resp.StatusCode, delivery.written, scanner.AuditBudgetTruncated)
				abortSSEStream(r.Context(), flusher, streamErr)
				return
			}
			if errors.Is(streamErr, mcp.ErrReceiptRequired) {
				if ic.Proxy != nil {
					ic.Proxy.recordRequiredReceiptBlock(streamErr, TransportConnect)
				}
				v3Delivery(w).logStreamReceiptBlock(r.Context(), ic.Logger, actx, streamErr)
				ic.Logger.LogError(actx, streamErr)
				ic.Metrics.RecordTLSResponseBlocked(receiptEmissionFailedLayer)
				emitOutcome(sseAllowReceipt, config.ActionBlock, resp.StatusCode, -1, receiptEmissionFailedLayer)
				_ = httpstream.Abort(r.Context(), streamErr)
				return
			}
			if isNativeCapacityStop(streamErr) {
				ic.activity.finish(config.ActionAllow)
				if ic.Config.FlightRecorder.RequireReceipts {
					emitOutcome(sseAllowReceipt, config.ActionAllow, resp.StatusCode, -1, nativeCapacityStopReason)
				} else {
					_ = interceptEmitResponseReceipt(ic, nativeStreamCloseReceipt(sseAllowReceipt))
				}
				_ = httpstream.Abort(r.Context(), streamErr)
				return
			}
			// Findings and incomplete scans keep their evidence below, even
			// when the client also went away.
			if streamErr != nil && !IsSSEStreamFinding(streamErr) && !IsSSEStreamScanError(streamErr) {
				reason := sseStreamReason(recordStreamError(r.Context(), ic.Logger, actx, streamErr))
				emitOutcome(sseAllowReceipt, config.ActionAllow, resp.StatusCode, -1, reason)
				_ = httpstream.Abort(r.Context(), streamErr)
				return
			}
			if streamErr == nil {
				recordDeliveredIssuerCookies(ic, r, resp, true)
				recordDeliveredIssuerQueryProof(ic, resp, nil, true, issuerProof)
			}
			if streamErr != nil {
				// Distinguish scanning findings from internal/IO errors. In
				// warn mode, A2A findings are logged as anomalies and keep
				// the allow outcome. A finding error means the scanner
				// already stopped, so the body must not end as a finished
				// stream. Generic SSE warn-mode findings are handled inline
				// by GenericSSEScanOptions.OnFinding and return nil.
				if IsSSEStreamScanError(streamErr) {
					reason := "response scan failed: " + streamErr.Error()
					v3Delivery(w).logStreamScanError(ic.Logger, actx, reason)
					ic.Metrics.RecordTLSResponseBlocked("response_scan_error")
					_ = interceptEmitResponseReceipt(ic, withInterceptRedaction(receipt.EmitOpts{
						ActionID:  actionID,
						Verdict:   config.ActionBlock,
						Layer:     "response_scan_error",
						Pattern:   reason,
						Transport: "intercept",
						Method:    r.Method,
						Target:    targetURL,
						RequestID: ic.RequestID,
						Agent:     ic.Agent,
					}))
				} else if errors.Is(streamErr, context.Canceled) || errors.Is(streamErr, context.DeadlineExceeded) {
					ic.Logger.LogError(actx, streamErr)
				} else if IsSSEStreamFinding(streamErr) && sseAction == config.ActionWarn {
					ic.Logger.LogAnomaly(actx, sseLayer, streamErr.Error(), 0)
				} else {
					ic.Logger.LogBlocked(actx, sseLayer, streamErr.Error())
					ic.Metrics.RecordTLSResponseBlocked(sseLayer)
					_ = interceptEmitResponseReceipt(ic, withInterceptRedaction(receipt.EmitOpts{
						ActionID:  actionID,
						Verdict:   config.ActionBlock,
						Layer:     sseLayer,
						Pattern:   streamErr.Error(),
						Transport: "intercept",
						Method:    r.Method,
						Target:    targetURL,
						RequestID: ic.RequestID,
						Agent:     ic.Agent,
					}))
				}
			}
			if streamErr == nil {
				emitOutcome(sseAllowReceipt, config.ActionAllow, resp.StatusCode, -1, "sse_stream")
			} else if IsSSEStreamFinding(streamErr) && sseAction == config.ActionWarn {
				emitOutcome(sseAllowReceipt, config.ActionAllow, resp.StatusCode, -1, receiptReasonIncomplete)
				abortSSEStream(r.Context(), flusher, streamErr)
			} else if IsSSEStreamScanError(streamErr) {
				emitOutcome(sseAllowReceipt, config.ActionBlock, resp.StatusCode, -1, "response_scan_error")
				abortSSEStream(r.Context(), flusher, streamErr)
			} else if errors.Is(streamErr, context.Canceled) || errors.Is(streamErr, context.DeadlineExceeded) {
				emitOutcome(sseAllowReceipt, config.ActionAllow, resp.StatusCode, -1, "sse_stream_cancelled")
			} else {
				emitOutcome(sseAllowReceipt, config.ActionBlock, resp.StatusCode, -1, sseLayer)
				abortSSEStream(r.Context(), flusher, streamErr)
			}
			return
		}

		// Response-scan-exempt destinations stream through untouched. The
		// operator has explicitly trusted this host, so its response body is
		// forwarded without buffering: no media-policy metadata strip, no
		// browser shield, no response-size block, and no injection scan
		// (already skipped for exempt hosts). This keeps large or binary
		// payloads such as signed file-transfer downloads byte-intact, and
		// streaming avoids buffering an arbitrarily large trusted response in
		// memory. Request-side DLP, redaction, SSRF, and authority checks
		// already ran above. SSE is handled by the streaming branch above.
		//
		// Gated on the ic.Config.ResponseScanning.Enabled flag (not the
		// scanner's ResponseScanningEnabled(), which is also true when only
		// core response patterns are present) so exempt_domains stays dormant
		// when the operator has turned response scanning off: with it off this
		// falls through to the buffered path below, which still runs media
		// policy. Preserves the "media policy runs even when response scanning
		// is disabled" invariant and matches the exempt_domains validator warning.
		admittedScanLimit := ic.Config.ResponseScanning.SizeExemptScanLimitForHost(ic.TargetHost, responseScanNow())
		maxResp := ic.Config.TLSInterception.MaxResponseBytes
		if maxResp <= 0 {
			maxResp = interceptDefaultMaxResp
		}
		// Declared SVG stays on the buffered Shield path even for a trusted
		// host: it is active content, and the SVG floor never admits
		// unvalidated bytes.
		if interceptRespExempt && ic.Config.ResponseScanning.Enabled && !responseHeadersDeclareSVG(resp.Header) {
			ic.Logger.LogResponseScanExemptFullTrust(actx, r.URL.Hostname())
			ic.Metrics.RecordResponseScanExempt(ExemptReasonDomain, TransportConnect)
			if !requiredIntentEmitted && interceptEmitReceiptOrBlock(ic, w, actx, allowReceipt) {
				return
			}
			for k, vv := range resp.Header {
				for _, v := range vv {
					w.Header().Add(k, v)
				}
			}
			removeHopByHopHeaders(w.Header())
			if flushIssuedRedirect() {
				return
			}
			written, copyErr := httpstream.Copy(w, resp.Body)
			// Account before outcome emission, which may abort on a failed flush.
			ic.recordDomainBytes(int(written))
			recordResponseScanExemptOverCapUnscanned(ic.Metrics, ic.Logger, actx, r.URL.Hostname(), TransportConnect, written, maxResp)
			if copyErr != nil {
				finishDownloadError(allowReceipt, resp.StatusCode, written, copyErr)
				_ = httpstream.Abort(r.Context(), copyErr)
				return
			}
			recordDeliveredIssuerCookies(ic, r, resp, copyErr == nil)
			recordDeliveredIssuerQueryProof(ic, resp, nil, true, issuerProof)
			// The outcome receipt is the durable record that an exempt host
			// streamed a body past the scan ceiling unscanned, or that the
			// stream broke before the body was delivered.
			exemptCloseReason := streamCloseReason(copyErr, written, maxResp, "complete")
			// Funnel through the same success bookkeeping as the scanned allow
			// path: capture verdict (no scan ran, findings empty) and the allowed
			// metric. Unassessed delivery does not earn adaptive recovery.
			if ic.Proxy != nil {
				ic.Proxy.captureObs.ObserveResponseVerdict(r.Context(), &capture.ResponseVerdictRecord{
					Subsurface:        "response_intercept",
					Transport:         "connect",
					SessionID:         captureSessionKey(ic.Agent, ic.ClientIP),
					SessionIDOriginal: captureSessionKeyOriginal(ic.Agent, ic.ClientIP),
					RequestID:         ic.RequestID,
					ConfigHash:        ic.Config.CanonicalPolicyHash(),
					Agent:             ic.Agent,
					Profile:           ic.Profile,
					ActionClass:       captureHTTPActionClass(r.Method),
					Request:           capture.CaptureRequest{Method: r.Method, URL: targetURL},
					TransformKind:     capture.TransformRaw,
					EffectiveAction:   config.ActionAllow,
					Outcome:           captureOutcome(config.ActionAllow, true),
				})
			}
			ic.activity.finish(config.ActionAllow)
			ic.Metrics.RecordAllowed(time.Since(reqStart), agentAnonymous)
			emitOutcome(allowReceipt, config.ActionAllow, resp.StatusCode, written, exemptCloseReason)
			return
		}

		// Origins sometimes ignore the explicit identity request. This response
		// is entering the body scanners, so decode the bounded, buffered
		// formats now; an unsupported encoding stays fail-closed because it
		// cannot be inspected as opaque bytes. Everything that returns above
		// keeps its original bytes.
		structuredEncodingBlocked := responseencoding.HasNonIdentityContentEncoding(resp.Header)
		if responseencoding.HasNonIdentityContentEncoding(resp.Header) {
			if decodeErr := responseencoding.DecodeResponse(resp); decodeErr != nil {
				ic.Logger.LogBlocked(actx, "tls_response_blocked", "compressed response cannot be scanned")
				ic.Metrics.RecordTLSResponseBlocked("compressed")
				_ = interceptEmitResponseReceipt(ic, withInterceptRedaction(receipt.EmitOpts{
					ActionID:  actionID,
					Verdict:   config.ActionBlock,
					Layer:     "tls_response_blocked",
					Pattern:   "compressed response cannot be scanned",
					Transport: "intercept",
					Method:    r.Method,
					Target:    targetURL,
					RequestID: ic.RequestID,
					Agent:     ic.Agent,
				}))
				writeBlockedError(w,
					blockInfoFor(blockreason.CompressedResponse, "tls_response_blocked").WithRequestID(ic.RequestID),
					"blocked: compressed response cannot be scanned", http.StatusForbidden)
				emitBlockedPostRoundTripOutcome(http.StatusForbidden, "compressed_response")
				return
			}
		}

		// Buffer response for scanning (scan-then-send, fail-closed).
		var memory responseLease
		defer memory.release()
		refuseResponseMemory := func() {
			ic.Logger.LogBlocked(actx, responseMemoryLayer, responseMemoryReason)
			ic.Metrics.RecordTLSResponseBlocked(responseMemoryLayer)
			_ = interceptEmitResponseReceipt(ic, withInterceptRedaction(receipt.EmitOpts{ActionID: actionID, Verdict: config.ActionBlock, Layer: responseMemoryLayer, Pattern: responseMemoryReason, Transport: "intercept", Method: r.Method, Target: targetURL, RequestID: ic.RequestID, Agent: ic.Agent}))
			info := responseMemoryInfo(r.Method).WithRequestID(ic.RequestID)
			writeBlockedError(w, info, responseMemoryReason, http.StatusServiceUnavailable)
			emitBlockedPostRoundTripOutcome(http.StatusServiceUnavailable, responseMemoryLayer)
		}
		respBody, readErr := interceptSizeExemptScanBudget(ic).readResponse(r.Context(), resp, maxResp, ic.Config, &memory)
		if errors.Is(readErr, errResponseMemory) {
			refuseResponseMemory()
			return
		}
		if readErr != nil {
			logRequestFailure(r.Context(), ic.Logger, actx, readErr)
			if requestClientCanceled(r.Context()) {
				ic.activity.cancelBeforeDecision(w)
				if requiredIntentEmitted {
					emitOutcome(allowReceipt, config.ActionAllow, resp.StatusCode, -1, httpstream.Cancelled)
				} else if !ic.Proxy.v3ReceiptsEnabled() {
					_ = interceptEmitReceipt(ic, allowReceipt)
				}
				return
			}
			ic.Logger.LogBlocked(actx, scanner.AuditResponseScanError, responseReadErrorReason)
			ic.Metrics.RecordTLSResponseBlocked("read_error")
			_ = interceptEmitResponseReceipt(ic, withInterceptRedaction(receipt.EmitOpts{
				ActionID:  actionID,
				Verdict:   config.ActionBlock,
				Layer:     "tls_response_blocked",
				Pattern:   "response read error",
				Transport: "intercept",
				Method:    r.Method,
				Target:    targetURL,
				RequestID: ic.RequestID,
				Agent:     ic.Agent,
			}))
			writeBlockedError(w,
				blockInfoFor(blockreason.ParseError, "tls_response_blocked").WithRequestID(ic.RequestID),
				"blocked: response read error", http.StatusForbidden)
			emitBlockedPostRoundTripOutcome(http.StatusForbidden, "response_read_error")
			return
		}
		var structured *structuredResponseInspection
		if int64(len(respBody)) > maxResp && !structuredEncodingBlocked && !isResponseSizeExempt(ic.TargetHost, ic.Config.ResponseScanning.SizeExemptDomains) {
			full, inspection, release, admissionErr := interceptSizeExemptScanBudget(ic).readStructuredAdmitted(r.Context(), respBody, resp.Body, ic.Config, maxResp, &memory)
			if errors.Is(admissionErr, errResponseMemory) {
				refuseResponseMemory()
				return
			}
			if inspection == nil && requestClientCanceled(r.Context()) {
				logRequestFailure(r.Context(), ic.Logger, actx, r.Context().Err())
				ic.activity.cancelBeforeDecision(w)
				if requiredIntentEmitted {
					emitOutcome(allowReceipt, config.ActionAllow, resp.StatusCode, -1, httpstream.Cancelled)
				} else if !ic.Proxy.v3ReceiptsEnabled() {
					_ = interceptEmitReceipt(ic, allowReceipt)
				}
				return
			}
			if inspection != nil {
				respBody, structured = full, inspection
				defer release()
			}
		}
		if int64(len(respBody)) > maxResp && structured == nil {
			if isResponseSizeExempt(ic.TargetHost, ic.Config.ResponseScanning.SizeExemptDomains) {
				if match, ok := matchUnscannablePassthrough(unscannablePassthroughRequest{
					Host:              ic.TargetHost,
					Path:              r.URL.EscapedPath(),
					ContentType:       responseContentType(resp.Header),
					Header:            resp.Header,
					ContentLength:     resp.ContentLength,
					SizeExemptDomains: ic.Config.ResponseScanning.SizeExemptDomains,
					Now:               responseScanNow(),
				}, ic.Config.ResponseScanning.UnscannablePassthrough); ok {
					reason := unscannablePassthroughReason(ic.TargetHost, r.URL.EscapedPath(), match.ContentType, match.Entry.Reason)
					ic.Logger.LogAnomaly(actx, "unscannable_passthrough", reason, 0)
					passthroughReceipt := withInterceptRedaction(receipt.EmitOpts{
						ActionID:       receipt.NewActionID(),
						ParentActionID: actionID,
						Verdict:        config.ActionAllow,
						Layer:          "unscannable_passthrough",
						Pattern:        reason,
						Transport:      "intercept",
						Method:         r.Method,
						Target:         targetURL,
						RequestID:      ic.RequestID,
						Agent:          ic.Agent,
					})
					if interceptConfirmResponseOrBlock(ic, w, passthroughReceipt, r.Context()) {
						emitBlockedPostRoundTripOutcome(http.StatusForbidden, receiptEmissionFailedLayer)
						return
					}
					if !ic.Config.FlightRecorder.RequireReceipts {
						_ = interceptEmitResponseReceipt(ic, passthroughReceipt)
					}
					// The outcome closes the request's intent, so it carries the
					// request action ID, not the passthrough decision's child ID.
					passthroughOutcome := passthroughReceipt
					passthroughOutcome.ActionID, passthroughOutcome.ParentActionID = actionID, ""
					for k, vv := range resp.Header {
						for _, v := range vv {
							w.Header().Add(k, v)
						}
					}
					removeHopByHopHeaders(w.Header())
					delivery := memory.deliver(w, r, ic.Config)
					if flushIssuedRedirect() {
						return
					}
					written, copyErr := httpstream.Copy(delivery, memory.passthrough(respBody, resp.Body))
					// Account before outcome emission on both copy success and failure.
					ic.recordDomainBytes(int(written))
					if copyErr != nil {
						finishDownloadError(passthroughOutcome, resp.StatusCode, written, copyErr)
						_ = httpstream.Abort(r.Context(), copyErr)
						return
					}
					recordDeliveredIssuerCookies(ic, r, resp, copyErr == nil)
					recordDeliveredIssuerQueryProof(ic, resp, nil, true, issuerProof)
					if ic.Proxy != nil {
						ic.Proxy.captureObs.ObserveResponseVerdict(r.Context(), &capture.ResponseVerdictRecord{
							Subsurface:        "response_intercept",
							Transport:         "connect",
							SessionID:         captureSessionKey(ic.Agent, ic.ClientIP),
							SessionIDOriginal: captureSessionKeyOriginal(ic.Agent, ic.ClientIP),
							RequestID:         ic.RequestID,
							ConfigHash:        ic.Config.CanonicalPolicyHash(),
							Agent:             ic.Agent,
							Profile:           ic.Profile,
							ActionClass:       captureHTTPActionClass(r.Method),
							Request:           capture.CaptureRequest{Method: r.Method, URL: targetURL},
							TransformKind:     capture.TransformRaw,
							EffectiveAction:   config.ActionAllow,
							Outcome:           captureOutcome(config.ActionAllow, true),
						})
					}
					ic.activity.finish(config.ActionAllow)
					ic.Metrics.RecordAllowed(time.Since(reqStart), agentAnonymous)
					emitOutcome(passthroughOutcome, config.ActionAllow, resp.StatusCode, written, streamCloseReason(copyErr, written, 0, "unscannable_passthrough"))
					return
				}
				var scanFailure *sizeExemptResponseReadError
				var releaseSizeExemptScan sizeExemptScanRelease
				respBody, releaseSizeExemptScan, scanFailure = interceptSizeExemptScanBudget(ic).readSizeExemptAdmitted(r.Context(), ic.TargetHost, respBody, resp.Body, admittedScanLimit, ic.Config.ResponseScanning.SizeExemptScanMaxInflightBytes, responseStreamingSizeRemedies(ic.Config, resp.Header, true), &memory)
				if scanFailure != nil {
					if errors.Is(scanFailure.Err, errResponseMemory) {
						refuseResponseMemory()
						return
					}
					if scanFailure.Err != nil && requestClientCanceled(r.Context()) {
						logRequestFailure(r.Context(), ic.Logger, actx, scanFailure.Err)
						ic.activity.cancelBeforeDecision(w)
						if requiredIntentEmitted {
							emitOutcome(allowReceipt, config.ActionAllow, resp.StatusCode, -1, httpstream.Cancelled)
						} else if !ic.Proxy.v3ReceiptsEnabled() {
							_ = interceptEmitReceipt(ic, allowReceipt)
						}
						return
					}
					if scanFailure.Err != nil {
						ic.Logger.LogError(actx, scanFailure.Err)
					}
					ic.Logger.LogBlocked(actx, "tls_response_blocked", scanFailure.Reason)
					ic.Metrics.RecordTLSResponseBlocked(string(scanFailure.Kind))
					_ = interceptEmitResponseReceipt(ic, withInterceptRedaction(receipt.EmitOpts{
						ActionID:  actionID,
						Verdict:   config.ActionBlock,
						Layer:     "tls_response_blocked",
						Pattern:   scanFailure.Reason,
						Transport: "intercept",
						Method:    r.Method,
						Target:    targetURL,
						RequestID: ic.RequestID,
						Agent:     ic.Agent,
					}))
					info := blockInfoFor(blockreason.ResponseSize, "tls_response_blocked")
					if scanFailure.Kind == sizeExemptReadFailureReadError {
						info = blockInfoFor(blockreason.ParseError, "tls_response_blocked")
					}
					writeBlockedError(w, info.WithRequestID(ic.RequestID), "blocked: "+scanFailure.Reason, http.StatusForbidden)
					emitBlockedPostRoundTripOutcome(http.StatusForbidden, string(scanFailure.Kind))
					return
				}
				defer releaseSizeExemptScan()
			} else {
				rem := responseStreamingSizeRemedies(ic.Config, resp.Header, true)
				rem.SizeExempt = true
				reason := responseSizeRemedyBlockReason(ic.TargetHost, int64(len(respBody)), maxResp, "tls_interception.max_response_bytes", false, rem)
				ic.Logger.LogBlocked(actx, "tls_response_blocked", reason)
				ic.Metrics.RecordTLSResponseBlocked("oversized")
				_ = interceptEmitResponseReceipt(ic, withInterceptRedaction(receipt.EmitOpts{
					ActionID:  actionID,
					Verdict:   config.ActionBlock,
					Layer:     "tls_response_blocked",
					Pattern:   reason,
					Transport: "intercept",
					Method:    r.Method,
					Target:    targetURL,
					RequestID: ic.RequestID,
					Agent:     ic.Agent,
				}))
				writeBlockedError(w,
					blockInfoFor(blockreason.ResponseSize, "tls_response_blocked").WithRequestID(ic.RequestID),
					"blocked: "+reason, http.StatusForbidden)
				emitBlockedPostRoundTripOutcome(http.StatusForbidden, "response_size")
				return
			}
		}

		// Browser Shield on intercepted response body.
		var preShieldScan *scanner.ResponseScanResult
		scanOriginal := func(original []byte, headers http.Header) *scanner.ResponseScanResult {
			if !interceptAuthenticatedArtifact {
				preShieldScan = scanBeforeShield(r.Context(), ic.Scanner, ic.Config, original, headers, r.URL.String(), TransportConnect)
			}
			return preShieldScan
		}
		svgShielded := false
		if ic.Proxy != nil {
			var shieldBlocked *shieldBlockResult
			var shieldSummary *receipt.ShieldSummary
			shieldBlocked = ic.Proxy.blockShieldPartialResponse(resp, respBody, ic.TargetHost, ic.Config, actx)
			if shieldBlocked == nil {
				respBody, shieldSummary, svgShielded, shieldBlocked = ic.Proxy.applyShieldResponse(respBody, responseContentType(resp.Header), resp.Header, ic.Config, shieldResponseContext{status: resp.StatusCode, requestContext: r.Context(), admittedScanLimit: admittedScanLimit, scanOriginal: scanOriginal, hostname: ic.TargetHost, actx: actx, clientIP: ic.ClientIP, requestID: ic.RequestID, transport: TransportConnect, parentActionID: actionID, shard: ic.receiptShard})
			}
			if shieldBlocked != nil {
				ic.Metrics.RecordTLSResponseBlocked(shieldBlocked.info.Layer)
				_ = interceptEmitResponseReceipt(ic, receipt.EmitOpts{
					ActionID: actionID, Verdict: config.ActionBlock, Layer: shieldBlocked.info.Layer,
					Pattern: shieldBlocked.reason, Transport: "intercept", Method: r.Method,
					Target: targetURL, RequestID: ic.RequestID, Agent: ic.Agent,
				})
				writeBlockedError(w,
					shieldBlocked.info.WithRequestID(ic.RequestID), "blocked: "+shieldBlocked.reason, shieldBlocked.status)
				emitBlockedPostRoundTripOutcome(shieldBlocked.status, shieldBlocked.info.Layer)
				return
			}
			// If shield modified the body, update Content-Length to prevent
			// browser/client mismatch. Remove body-derived validators since
			// the body is no longer the original.
			if shieldSummary != nil {
				setShieldRewriteHeader(resp.Header, shieldSummary)
				setReceiptDeliveryShield(w, shieldSummary)
				if !responseHasTrailers(resp) {
					resp.Header.Set("Content-Length", strconv.Itoa(len(respBody)))
				}
				resp.Header.Del("ETag")
				resp.Header.Del("Last-Modified")
				resp.Header.Del("Digest")
				resp.Header.Del("Content-MD5")
			}
		}

		// Media policy on intercepted TLS responses. Runs after shield so
		// HTML/JS rewriting happens on the original body and image/audio/
		// video responses get transport-agnostic enforcement.
		mediaVerdict := applyMediaPolicy(ic.Config, responseContentType(resp.Header), respBody, mediaPolicyOptions{svgShielded: svgShielded, headers: resp.Header, host: ic.TargetHost})
		mediaVerdict = refusePartialMediaRewrite(resp.StatusCode, mediaVerdict)
		logMediaExposureIfPresent(ic.Logger, actx, mediaVerdict, "connect")
		if mediaVerdict.Blocked {
			interceptRecordFinding(ic, session.SignalBlock, "media_policy", mediaVerdict.BlockReason)
			ic.Logger.LogBlocked(actx, "media_policy", mediaVerdict.BlockReason)
			ic.Metrics.RecordTLSResponseBlocked("media_policy")
			// Reuse the envelope/request actionID so the block receipt
			// correlates with the allow envelope already injected on
			// this request. A fresh ID here would orphan the evidence
			// pair and break downstream causality reconstruction.
			_ = interceptEmitResponseReceipt(ic, withInterceptRedaction(receipt.EmitOpts{
				ActionID:  actionID,
				Verdict:   config.ActionBlock,
				Layer:     "media_policy",
				Pattern:   mediaVerdict.BlockReason,
				Transport: "intercept",
				Method:    r.Method,
				Target:    targetURL,
				RequestID: ic.RequestID,
				Agent:     ic.Agent,
			}))
			writeBlockedError(w,
				blockInfoFor(blockreason.MediaPolicy, "media_policy").WithRequestID(ic.RequestID),
				"blocked: "+mediaVerdict.BlockReason, http.StatusForbidden)
			emitBlockedPostRoundTripOutcome(http.StatusForbidden, "media_policy")
			return
		}
		if mediaVerdict.Relabeled != "" || (mediaVerdict.StripResult != nil && mediaVerdict.StripResult.Changed()) {
			if interceptConfirmResponseOrBlock(ic, w, mediaRewriteReceipt(receipt.EmitOpts{ParentActionID: actionID, Transport: "intercept", Method: r.Method, Target: targetURL, RequestID: ic.RequestID, Agent: ic.Agent}), r.Context()) {
				emitBlockedPostRoundTripOutcome(http.StatusForbidden, receiptEmissionFailedLayer)
				return
			}
		}
		applyRelabeledContentType(resp.Header, mediaVerdict)
		if mediaVerdict.StripResult != nil && mediaVerdict.StripResult.Changed() {
			respBody = mediaVerdict.Body
			if !responseHasTrailers(resp) {
				resp.Header.Set("Content-Length", strconv.Itoa(len(respBody)))
			}
			// Delete body-derived validators. Content-MD5 is often
			// set alongside ETag and describes a hash of the upstream
			// bytes - stale after metadata stripping, and a client or
			// intermediary that validates it will reject the response.
			resp.Header.Del("ETag")
			resp.Header.Del("Last-Modified")
			resp.Header.Del("Digest")
			resp.Header.Del("Content-MD5")
		}

		// A2A response body scanning: field-aware classification replaces
		// generic response scanning for A2A traffic. Agent Card paths route
		// through drift detection; all other A2A responses use the walker.
		if isA2A {
			var a2aRespResult mcp.A2AScanResult
			var a2aCardIntegrityFinding bool
			if mcp.IsAgentCardPath(r.URL.Path) {
				cardKey := mcp.CardCacheKeyFromRequest(r.URL.String(), r.Header.Get("Authorization"))
				var baseline *mcp.CardBaseline
				if ic.Proxy != nil {
					baseline = ic.Proxy.a2aCardBaseline
				}
				var cardReceiptFailed bool
				cardOpts := mcp.A2AResponseOpts{Cfg: &ic.Config.A2AScanning, Baseline: baseline, CardKey: cardKey}
				if ic.Config.FlightRecorder.RequireReceipts || ic.Proxy.v3ReceiptsEnabled() {
					cardOpts.ConfirmCardAcceptance = func(candidate mcp.AgentCardScanResult) error {
						if ic.Proxy.v3ReceiptsEnabled() {
							token, err := ic.Proxy.admitV3CardAcceptance(r.Context(), ic.Config, withInterceptTaint(ic, receipt.EmitOpts{ParentActionID: actionID, Verdict: config.ActionAllow, Transport: "intercept", Method: r.Method, Target: targetURL, RequestID: ic.RequestID, Agent: ic.Agent}), candidate)
							w.(*v3DeliveryWriter).card = token
							if err != nil {
								cardReceiptFailed = true
								ic.Proxy.logResponseReceiptBlock(ic.Logger, actx, err, TransportConnect)
								writeReceiptEffectRefusal(w, ic.RequestID, blockreason.ResponseReceiptFailed)
							}
							return err
						}
						if !candidate.FirstSeen && !candidate.DriftAdopted {
							return nil
						}
						cardReceiptFailed = interceptConfirmResponseOrBlock(ic, w, receipt.EmitOpts{ActionID: receipt.NewActionID(), ParentActionID: actionID, Verdict: config.ActionAllow, Layer: scannerLabelA2ACardDrift, Pattern: "Agent Card baseline accepted", Transport: "intercept", Method: r.Method, Target: targetURL, RequestID: ic.RequestID, Agent: ic.Agent}, r.Context())
						if cardReceiptFailed {
							return mcp.ErrReceiptRequired
						}
						return nil
					}
				}
				cardResult := mcp.ScanAgentCardWithOptions(r.Context(), respBody, ic.Scanner, cardOpts)
				if delivery, ok := w.(*v3DeliveryWriter); ok && (cardResult.FirstSeen || cardResult.DriftAdopted) {
					delivery.completeCardAcceptance(r.Context())
				}
				if cardReceiptFailed {
					emitBlockedPostRoundTripOutcome(http.StatusForbidden, receiptEmissionFailedLayer)
					return
				}
				a2aRespResult = cardResult.Findings
				a2aRespResult.Clean = cardResult.Clean
				a2aCardIntegrityFinding = cardResult.HasCardIntegrityFinding()
				// Promote card-level findings to the result.
				if !cardResult.Clean {
					if a2aRespResult.Action == "" {
						a2aRespResult.Action = cardResult.Action
					}
					if a2aRespResult.Reason == "" {
						a2aRespResult.Reason = cardResult.Reason
					}
				}
				if cardResult.DriftAdopted {
					ic.Logger.LogAnomaly(actx, scannerLabelA2ACardDrift, "a2a: Agent Card descriptive drift adopted", 0)
				}
				// Positive attestation: emit an allow receipt when the card's
				// signature verified against a trusted, origin-scoped key.
				if cardResult.SignatureVerified {
					pattern := "verified key_id=" + cardResult.SignatureKeyID
					ic.Logger.LogAnomaly(actx, scannerLabelA2ACardSignature, pattern, 0)
					if !ic.Proxy.v3ReceiptsEnabled() {
						signatureReceipt := withInterceptRedaction(receipt.EmitOpts{
							ActionID:       receipt.NewActionID(),
							ParentActionID: actionID,
							Verdict:        config.ActionAllow,
							Layer:          scannerLabelA2ACardSignature,
							Pattern:        pattern,
							Transport:      "intercept",
							Method:         r.Method,
							Target:         targetURL,
							RequestID:      ic.RequestID,
							Agent:          ic.Agent,
						})
						_, a2aRespBlocks := a2aResponseDecisionBlocks(ic.Config, a2aRespResult)
						if !a2aRespBlocks && interceptConfirmResponseOrBlock(ic, w, signatureReceipt, r.Context()) {
							emitBlockedPostRoundTripOutcome(http.StatusForbidden, receiptEmissionFailedLayer)
							return
						}
						if !ic.Config.FlightRecorder.RequireReceipts || a2aRespBlocks {
							_ = interceptEmitResponseReceipt(ic, signatureReceipt)
						}
					}
				}
			} else {
				a2aRespResult = mcp.ScanA2AResponseBody(r.Context(), respBody, ic.Scanner, &ic.Config.A2AScanning)
			}
			responseFindingKinds = session.MergeFindingKinds(responseFindingKinds, mcp.A2ATaintFindingKinds(a2aRespResult))
			observeResponseFindings(responseFindingKinds)
			if a2aRespResult.ScanError != "" {
				reason := "response scan failed: " + a2aRespResult.ScanError
				logResponseScanError(ic.Logger, actx, reason)
				ic.Metrics.RecordTLSResponseBlocked("response_scan_error")
				_ = interceptEmitResponseReceipt(ic, withInterceptRedaction(receipt.EmitOpts{
					ActionID: actionID, Verdict: config.ActionBlock, Layer: "response_scan_error", Pattern: reason,
					Transport: "intercept", Method: r.Method, Target: targetURL, RequestID: ic.RequestID, Agent: ic.Agent,
				}))
				writeBlockedError(w,
					blockInfoFor(blockreason.ParseError, "response_scan_error").WithRequestID(ic.RequestID),
					"blocked: response scan incomplete", http.StatusServiceUnavailable)
				emitBlockedPostRoundTripOutcome(http.StatusServiceUnavailable, "response_scan_error")
				return
			}
			if !a2aRespResult.Clean {
				// Consistency with URL-scan path: infrastructure errors are
				// score-neutral and must not set the finding flag.
				if !a2aRespResult.IsInfrastructureError() {
					hasFinding = true
				}
				action, a2aBlocked := a2aResponseDecisionBlocks(ic.Config, a2aRespResult)
				reason := a2aRespResult.Reason
				if reason == "" {
					reason = "a2a: response body finding"
				}
				if a2aBlocked {
					switch {
					case a2aRespResult.IsAdaptiveNeutral():
						// Score-neutral: see header-scan path above.
					case a2aRespResult.IsConfigMismatch():
						interceptRecordFinding(ic, session.SignalNearMiss, scannerLabelA2A, a2aRespResult.Reason)
					case !a2aCardIntegrityFinding && a2aResponseIsWordingOnly(a2aRespResult):
						// Upstream wording only: block, but add no score.
						interceptRecordFinding(ic, upstreamWordingSignal(), scannerLabelA2A, a2aRespResult.Reason)
					default:
						interceptRecordFinding(ic, session.SignalBlock, scannerLabelA2A, a2aRespResult.Reason)
					}
					ic.Logger.LogBlocked(actx, scannerLabelA2A, reason)
					ic.Metrics.RecordTLSResponseBlocked(scannerLabelA2A)
					_ = interceptEmitResponseReceipt(ic, withInterceptRedaction(receipt.EmitOpts{
						ActionID:  actionID,
						Verdict:   config.ActionBlock,
						Layer:     scannerLabelA2A,
						Pattern:   reason,
						Transport: "intercept",
						Method:    r.Method,
						Target:    targetURL,
						RequestID: ic.RequestID,
						Agent:     ic.Agent,
					}))
					writeBlockedError(w,
						blockInfoFor(blockreason.PromptInjection, scannerLabelA2A).WithRequestID(ic.RequestID),
						"blocked: "+reason, http.StatusForbidden)
					emitBlockedPostRoundTripOutcome(http.StatusForbidden, scannerLabelA2A)
					return
				}
				if interceptConfirmResponseOrBlock(ic, w, receipt.EmitOpts{ActionID: receipt.NewActionID(), ParentActionID: actionID, Verdict: action, Layer: scannerLabelA2A, Pattern: reason, Transport: "intercept", Method: r.Method, Target: targetURL, RequestID: ic.RequestID, Agent: ic.Agent}, r.Context()) {
					emitBlockedPostRoundTripOutcome(http.StatusForbidden, receiptEmissionFailedLayer)
					return
				}
				// Audit/warn mode: log finding but forward response.
				ic.Logger.LogAnomaly(actx, scannerLabelA2A, reason, 0.8)
			}
		}

		// Response injection scanning.
		// Skip for response-exempt domains (e.g. trusted LLM providers).
		if ic.Scanner.ResponseScanningEnabled() && interceptRespExempt {
			ic.Logger.LogResponseScanExempt(actx, r.URL.Hostname())
			ic.Metrics.RecordResponseScanExempt(ExemptReasonDomain, TransportConnect)
		}
		var responseWarned bool
		var recoveryAssessment scanner.InjectionAssessment
		if ic.Scanner.ResponseScanningEnabled() && (!interceptAuthenticatedArtifact || structured != nil) {
			scanResult := scanStructuredResponse(r.Context(), ic.Scanner, ic.Config, respBody, r.URL.String(), structured)
			scanResult = retainStructuredShieldScan(preShieldScan, scanResult, respBody, structured)
			responseFindingKinds = session.MergeFindingKinds(responseFindingKinds, responseScanFindingKinds(scanResult))
			observeResponseFindings(responseFindingKinds)
			responseWarned = len(scanResult.WarnedMatches) != 0
			recoveryAssessment = scanResult.RecoveryAssessment()
			if structured != nil {
				ic.Logger.LogAnomaly(actx, structuredResponseLayer, structuredResponseEvidence, 0)
				evidence := withInterceptRedaction(receipt.EmitOpts{ActionID: receipt.NewActionID(), ParentActionID: actionID, Verdict: config.ActionWarn, Layer: structuredResponseLayer, Pattern: structuredResponseEvidence, Transport: "intercept", Method: r.Method, Target: targetURL, RequestID: ic.RequestID, Agent: ic.Agent})
				if interceptConfirmResponseOrBlock(ic, w, evidence, r.Context()) {
					emitBlockedPostRoundTripOutcome(http.StatusForbidden, receiptEmissionFailedLayer)
					return
				}
				if !ic.Config.FlightRecorder.RequireReceipts {
					_ = interceptEmitResponseReceipt(ic, evidence)
				}
			}

			recordSuppressedResponseScanExempts(ic.Metrics, scanResult.SuppressedMatches, TransportConnect)
			recordDroppedResponseScanMatches(ic.Metrics, ic.Logger, actx, scanResult.SuppressedMatches, TransportConnect)
			recordObservedCoreResponseMatches(ic.Metrics, ic.Logger, actx, scanResult.ObservedCoreMatches, TransportConnect)

			// Capture observer: record intercept response scan verdict for policy replay.
			// Runs after suppression so the recorded action matches runtime.
			if ic.Proxy != nil {
				iRespAction := ic.Scanner.ResponseAction()
				if interceptRespExempt {
					iRespAction = config.ActionWarn
				}
				if scanResult.Clean {
					iRespAction = config.ActionAllow
				} else if scanResult.Failed() || (iRespAction == config.ActionStrip && (scanResult.TransformedContent == "" || resp.StatusCode == http.StatusPartialContent)) {
					iRespAction = config.ActionBlock
				}
				iRespAction = responseCaptureAction(scanResult, iRespAction)
				ic.Proxy.captureObs.ObserveResponseVerdict(r.Context(), &capture.ResponseVerdictRecord{
					Subsurface:        "response_intercept",
					Transport:         "connect",
					SessionID:         captureSessionKey(ic.Agent, ic.ClientIP),
					SessionIDOriginal: captureSessionKeyOriginal(ic.Agent, ic.ClientIP),
					RequestID:         ic.RequestID,
					ConfigHash:        ic.Config.CanonicalPolicyHash(),
					Agent:             ic.Agent,
					Profile:           ic.Profile,
					ActionClass:       captureHTTPActionClass(r.Method),
					Request:           capture.CaptureRequest{Method: r.Method, URL: targetURL},
					TransformKind:     capture.TransformRaw,
					RawFindings:       responseCaptureFindings(scanResult, iRespAction),
					EffectiveFindings: responseCaptureFindings(scanResult, iRespAction),
					EffectiveAction:   iRespAction,
					Outcome:           captureOutcome(iRespAction, scanResult.Clean && len(scanResult.WarnedMatches) == 0),
				})
			}
			if scanResult.Failed() {
				reason := "response scan failed: " + scanResult.ScanError
				logResponseScanError(ic.Logger, actx, reason)
				ic.Metrics.RecordTLSResponseBlocked("response_scan_error")
				_ = interceptEmitResponseReceipt(ic, withInterceptRedaction(receipt.EmitOpts{
					ActionID: actionID, Verdict: config.ActionBlock, Layer: "response_scan_error", Pattern: reason,
					Transport: "intercept", Method: r.Method, Target: targetURL, RequestID: ic.RequestID, Agent: ic.Agent,
				}))
				writeBlockedError(w,
					blockInfoFor(blockreason.ParseError, "response_scan_error").WithRequestID(ic.RequestID),
					"blocked: response scan incomplete", http.StatusServiceUnavailable)
				emitBlockedPostRoundTripOutcome(http.StatusServiceUnavailable, "response_scan_error")
				return
			}
			if !scanResult.Clean {
				hasFinding = true
				action := ic.Scanner.ResponseAction()
				// Exempt domains: pin to warn, skip adaptive scoring/upgrade.
				if interceptRespExempt {
					action = config.ActionWarn
				}
				// Adaptive enforcement: upgrade the response action before the switch.
				// Exempt domains skip upgrade - operator's trust decision overrides escalation.
				originalAction := action
				level := interceptEscalationLevel(ic)
				if !interceptRespExempt {
					action = decide.UpgradeAction(action, level, &ic.Config.AdaptiveEnforcement)
				}
				if action != originalAction {
					setAdaptiveBlockDetail(w, adaptiveAudit{ic.Logger, ic.ClientIP, ic.RequestID}, ic.Recorder, ic.Config, interceptEnforcementScope(ic), responseScanLayer)
					sessionKey := sessionKeyFor(ic.Config, ic.Agent, ic.ClientIP, ic.ActorAuth)
					var m *metrics.Metrics
					if ic.Proxy != nil {
						m = ic.Proxy.metrics
					}
					recordAdaptiveUpgrade(ic.Logger, m, adaptiveUpgrade{SessionKey: sessionKey, Level: session.EscalationLabel(level), FromAction: originalAction, ToAction: action, Scanner: responseScanLayer, ClientIP: ic.ClientIP, RequestID: ic.RequestID})
				}
				patternNames := make([]string, len(scanResult.Matches))
				for i, match := range scanResult.Matches {
					patternNames[i] = match.PatternName
				}
				bundleRules := responseBundleRules(scanResult.Matches)
				reason := fmt.Sprintf("response injection: %s", strings.Join(patternNames, ", "))
				if action == config.ActionStrip && scanResult.TransformedContent == "" {
					action = config.ActionBlock
					reason += " (strip failed)"
				}
				if action == config.ActionStrip && resp.StatusCode == http.StatusPartialContent {
					action = config.ActionBlock
					reason += " (partial response cannot be rewritten)"
				}

				switch action {
				case config.ActionBlock, config.ActionAsk:
					// ActionAsk: no HITL terminal available inside intercepted tunnels,
					// so fail-closed to block (consistent with HITL non-terminal default).
					if !interceptRespExempt {
						interceptRecordFinding(ic, upstreamWordingSignal(), responseScanLayer, reason)
					}
					ic.Logger.LogBlocked(actx, responseScanLayer, reason)
					ic.Metrics.RecordTLSResponseBlocked("injection")
					_ = interceptEmitResponseReceipt(ic, withInterceptRedaction(receipt.EmitOpts{
						ActionID:  actionID,
						Verdict:   config.ActionBlock,
						Layer:     responseScanLayer,
						Pattern:   reason,
						Transport: "intercept",
						Method:    r.Method,
						Target:    targetURL,
						RequestID: ic.RequestID,
						Agent:     ic.Agent,
					}))
					writeBlockedError(w,
						blockInfoFor(blockreason.PromptInjection, responseScanLayer).WithRequestID(ic.RequestID),
						"blocked: response contains injection", http.StatusForbidden)
					emitBlockedPostRoundTripOutcome(http.StatusForbidden, responseScanLayer)
					return
				case config.ActionStrip:
					// Wording in upstream text records the zero-point observation.
					// Exempt domains skip it - findings are logged but don't escalate.
					if !interceptRespExempt {
						interceptRecordFinding(ic, upstreamWordingSignal(), responseScanLayer, reason)
					}
					respBody = []byte(scanResult.TransformedContent)
					// Update Content-Length to match stripped body; prevents HTTP/1.1
					// framing errors from a stale upstream Content-Length header.
					if !responseHasTrailers(resp) {
						resp.Header.Set("Content-Length", strconv.Itoa(len(respBody)))
					}
					resp.Header.Del("ETag")
					resp.Header.Del("Last-Modified")
					resp.Header.Del("Digest")
					resp.Header.Del("Content-MD5")
					ic.Logger.LogResponseScan(actx, config.ActionStrip, len(scanResult.Matches), patternNames, bundleRules)
				default:
					// warn/forward: log and forward unmodified.
					ic.Logger.LogResponseScan(actx, action, len(scanResult.Matches), patternNames, bundleRules)
				}
				if interceptConfirmResponseOrBlock(ic, w, receipt.EmitOpts{
					ActionID: receipt.NewActionID(), ParentActionID: actionID, Verdict: action,
					Layer: responseScanLayer, Pattern: reason, Transport: "intercept",
					Method: r.Method, Target: targetURL, RequestID: ic.RequestID, Agent: ic.Agent,
				}, r.Context()) {
					emitBlockedPostRoundTripOutcome(http.StatusForbidden, receiptEmissionFailedLayer)
					return
				}
			}
		}

		// Record clean request for adaptive score decay. Only apply decay when no
		// finding was detected; warn/strip paths indicate suspicious traffic and
		// must not contribute to score decay. Responses from scan-exempt hosts
		// earn no credit, matching the forward and fetch paths. Adaptive-neutral
		// URL results earn none either, including rate findings in audit mode.
		if structured == nil && ic.Recorder != nil && ic.Config.AdaptiveEnforcement.Enabled && !hasFinding && !interceptAuthenticatedArtifact && !interceptRespExempt && recoveryAssessment.InspectionCompleted() && !urlResult.IsAdaptiveNeutral() && !interceptPolicyObserved {
			recordCleanForAdaptiveScope(ic.Recorder, interceptAdaptiveScope(ic), &ic.Config.AdaptiveEnforcement, true, adaptiveRecoveryContext{
				assessment: recoveryAssessment,
				sessionKey: sessionKeyFor(ic.Config, ic.Agent, ic.ClientIP, ic.ActorAuth),
				scope:      interceptAdaptiveScope(ic), reason: adaptiveRecoveryClean,
				clientIP: ic.ClientIP, requestID: ic.RequestID, logger: ic.Logger, metrics: ic.Metrics,
			})
		}

		// Record response size for per-domain data budget tracking.
		ic.recordDomainBytes(len(respBody))

		// Count intercepted request in stats so /stats reflects CONNECT traffic.
		// Use agentAnonymous (bounded cardinality) since intercept handler
		// doesn't resolve agent profiles - avoids Prometheus label explosion.
		// Delivery can still be refused, so emitOutcome settles ic.activity.
		ic.Metrics.RecordAllowed(time.Since(reqStart), agentAnonymous)
		if !requiredIntentEmitted && interceptEmitReceiptOrBlock(ic, w, actx, allowReceipt) {
			return
		}

		// Forward response to client.
		for k, vv := range resp.Header {
			for _, v := range vv {
				w.Header().Add(k, v)
			}
		}
		removeHopByHopHeaders(w.Header())
		// The final scanned representation has a known length. Explicit
		// framing lets the client finish before outcome storage completes.
		// Preserve upstream trailer framing. Intercept does not truncate
		// buffered bodies to a byte budget.
		if (ic.Config.FlightRecorder.RequireReceipts || ic.Proxy.v3ReceiptsEnabled()) && r.Method != http.MethodHead && resp.StatusCode >= http.StatusOK &&
			resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotModified &&
			!responseHasTrailers(resp) {
			w.Header().Del("Transfer-Encoding")
			w.Header().Set("Content-Length", strconv.Itoa(len(respBody)))
		}
		// A resource on another origin is declared only by a response that was
		// scanned, allowed and fully delivered after an exchange that policy
		// enforced without any audit or warn downgrade.
		issuerProof.cleanEnforced = issuerExchangeEnforcedClean(ic, interceptCleanFacts{
			urlResult:             urlResult,
			receiptVerdict:        receiptVerdict,
			hasFinding:            hasFinding,
			responseWarned:        responseWarned,
			policyObserved:        interceptPolicyObserved,
			responseScanExempt:    interceptRespExempt,
			authenticatedArtifact: interceptAuthenticatedArtifact,
		})
		delivery := memory.deliver(w, r, ic.Config)
		resourceDelivery.begin(ic, resp, respBody, &issuerProof)
		// Follow-ups can start when Location headers become visible, before
		// body completion. Register notification before either is delivered.
		if flushIssuedRedirect() {
			return
		}
		written, writeErr := delivery.Write(respBody)
		// The client may half-close its request direction and still receive
		// the complete response. Judge delivery by the write, not read-side EOF.
		delivered := writeErr == nil && written == len(respBody)
		if delivered && issuerProof.cleanEnforced && structured == nil && recoveryAssessment.InspectionCompleted() {
			ic.rememberSlackIdentity(r, resp, respBody)
		}
		recordDeliveredIssuerCookies(ic, r, resp, delivered)
		recordDeliveredIssuerQueryProof(ic, resp, respBody, delivered, issuerProof)
		resourceDelivery.complete()
		closeReason := "complete"
		if !delivered {
			closeReason = receiptReasonIncomplete
		}
		emitOutcome(allowReceipt, config.ActionAllow, resp.StatusCode, int64(written), closeReason)
	})
}

// isPassthrough checks if a hostname matches the passthrough domain list.
// Supports exact match and wildcard prefix (*.example.com matches any subdomain depth).
func isPassthrough(host string, domains []string) bool {
	host = strings.ToLower(host)
	for _, pattern := range domains {
		pattern = strings.ToLower(pattern)
		if pattern == host {
			return true
		}
		// Wildcard: *.example.com matches sub.example.com and deep.sub.example.com.
		if strings.HasPrefix(pattern, "*.") {
			suffix := pattern[1:] // .example.com
			if strings.HasSuffix(host, suffix) {
				return true
			}
		}
	}
	return false
}

// singleConnListener yields one connection then blocks until closed.
// Used to serve a single hijacked TLS connection via http.Server.
// The channel is NOT closed in the constructor because http.Server.Serve
// must not exit until the handler goroutine completes. Instead, call
// Close() (typically via srv.Close/Shutdown) to unblock the accept loop.
type singleConnListener struct {
	ch        chan net.Conn
	addr      net.Addr
	closeOnce sync.Once
}

func newSingleConnListener(conn net.Conn) net.Listener {
	ln := &singleConnListener{
		ch:   make(chan net.Conn, 1),
		addr: conn.LocalAddr(),
	}
	ln.ch <- conn
	return ln
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	conn, ok := <-l.ch
	if !ok {
		return nil, net.ErrClosed
	}
	return conn, nil
}

func (l *singleConnListener) Close() error {
	l.closeOnce.Do(func() { close(l.ch) })
	return nil
}

func (l *singleConnListener) Addr() net.Addr {
	return l.addr
}

// actorAuthContext returns a context carrying this interception's agent-label
// provenance grade, so audit contexts built here report it instead of unknown.
func (ic *InterceptContext) actorAuthContext() context.Context {
	return withCorrelation(withAgentProvenance(context.Background(), ic.ActorAuth, ic.attribution), ic.Correlation)
}

// baseContext returns the http.Server BaseContext hook for the tunnel's inner
// server, so every request served inside the tunnel starts from a context
// carrying this interception's agent-label provenance grade.
//
// It is a named method rather than an inline closure so a test can call the
// exact function the server is wired with, instead of asserting that some
// field is non-nil.
func (ic *InterceptContext) baseContext() func(net.Listener) context.Context {
	return func(net.Listener) context.Context {
		return ic.actorAuthContext()
	}
}

// tunnelBaseContext is baseContext with the tunnel's own context attached, so
// a request served inside the tunnel can tell why the tunnel ended.
func (ic *InterceptContext) tunnelBaseContext(tunnel context.Context) func(net.Listener) context.Context {
	base := ic.baseContext()
	return func(ln net.Listener) context.Context {
		ctx := context.WithValue(base(ln), ctxKeyInterceptTunnel, tunnel)
		if a, ok := tunnel.Value(listenerActivityKey{}).(*ListenerActivity); ok {
			return a.WithContext(ctx)
		}
		return ctx
	}
}

// interceptTimingWriter records the status and body bytes an intercepted
// request returned to the client, for the per-request timing line.
type interceptTimingWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (t *interceptTimingWriter) WriteHeader(code int) {
	// 1xx responses are interim and a final status follows, except 101,
	// which ends the HTTP exchange.
	if t.status == 0 && (code >= http.StatusOK || code == http.StatusSwitchingProtocols) {
		t.status = code
	}
	t.ResponseWriter.WriteHeader(code)
}

func (t *interceptTimingWriter) Write(b []byte) (int, error) {
	if t.status == 0 {
		t.status = http.StatusOK
	}
	n, err := t.ResponseWriter.Write(b)
	t.bytes += int64(n)
	return n, err
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (t *interceptTimingWriter) Unwrap() http.ResponseWriter {
	return t.ResponseWriter
}

// finalStatus is the status the client received. A handler that returns
// without writing gets net/http's implicit 200, unless the client had
// already gone, in which case nothing was delivered and it stays 0.
func (t *interceptTimingWriter) finalStatus(clientGone bool) int {
	if t.status == 0 && !clientGone {
		return http.StatusOK
	}
	return t.status
}
