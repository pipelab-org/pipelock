// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"

	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/decide"
	"github.com/luckyPipewrench/pipelock/internal/envelope"
	plwsutil "github.com/luckyPipewrench/pipelock/internal/wsutil"
)

// adaptiveRefusalWriter changes only the delivered refusal. Scanners and their
// audit, metrics and receipt producers run in their existing order. Checking at
// WriteHeader also covers a finding that starts lockdown during this request.
type adaptiveRefusalWriter struct {
	http.ResponseWriter
	level       func() int
	cfg         *config.AdaptiveEnforcement
	transport   string
	activity    *handlerDecision
	wroteHeader bool
	refused     bool
	// Forward delivery reports the refusal in place of the discarded origin body.
	forwardRefusal *responseDeliveryWriter
}

type adaptiveRefusalOptions struct {
	config          *config.Config
	agent, clientIP string
	auth            envelope.ActorAuth
	host            func() string
	transport       string
	// activity is the listener decision a refusal settles, where one exists.
	activity *handlerDecision
	// level overrides the session lookup when the handler decides from a
	// recorder it already holds. An intercepted tunnel keeps its admission
	// recorder after the manager evicts or replaces that session, so the
	// lookup could disagree with the handler's own session_deny.
	level func() int
}

func (p *Proxy) withAdaptiveRefusal(w http.ResponseWriter, opts adaptiveRefusalOptions) http.ResponseWriter {
	cfg := opts.config
	if p == nil || cfg == nil || !cfg.AdaptiveEnforcement.Enabled {
		return w
	}
	return &adaptiveRefusalWriter{ResponseWriter: w, cfg: &cfg.AdaptiveEnforcement, transport: opts.transport, activity: opts.activity, level: func() int {
		return p.adaptiveRefusalLevel(opts)
	}}
}

func (p *Proxy) adaptiveRefusalLevel(opts adaptiveRefusalOptions) int {
	if opts.level != nil {
		return opts.level()
	}
	sm := p.sessionMgrPtr.Load()
	if sm == nil {
		return 0
	}
	// Do not admit a session, refresh activity, or consume capacity.
	sm.mu.RLock()
	sess := sm.sessions[sessionKeyFor(opts.config, opts.agent, opts.clientIP, opts.auth)]
	sm.mu.RUnlock()
	if sess == nil {
		return 0
	}
	return sess.EffectiveEscalationLevel(adaptiveScopeForHost(opts.host()))
}

type adaptiveCloseConn struct {
	net.Conn
	level func() int
	cfg   *config.AdaptiveEnforcement
}

func (c *adaptiveCloseConn) ProjectCloseFrame(code ws.StatusCode, reason string) (ws.StatusCode, string) {
	if info, _, blocked := decide.AdaptiveRefusal(c.level(), c.cfg); blocked {
		return ws.StatusPolicyViolation, info.CloseFramePayload()
	}
	return code, reason
}

func (p *Proxy) withAdaptiveClose(conn net.Conn, opts adaptiveRefusalOptions) net.Conn {
	if conn == nil || opts.config == nil || !opts.config.AdaptiveEnforcement.Enabled {
		return conn
	}
	return &adaptiveCloseConn{Conn: conn, cfg: &opts.config.AdaptiveEnforcement, level: func() int { return p.adaptiveRefusalLevel(opts) }}
}

// refusalTargetHost derives the /fetch and /ws destination exactly as those
// handlers do before scoring it. A different parse lets a target the handler
// accepts, such as one carrying a stripped control character, select no scope
// here and bypass the projection.
func refusalTargetHost(r *http.Request) string {
	return refusalURLHost(stripFetchControlChars(extractTargetURL(r)))
}

// refusalConnectHost uses the CONNECT handler's authority normalization.
func refusalConnectHost(authority string) string {
	_, host, _, _, ok := normalizeConnectTarget(authority)
	if !ok {
		return ""
	}
	return host
}

func refusalURLHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func (w *adaptiveRefusalWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// WriteHeader applies an adaptive refusal before committing response headers.
func (w *adaptiveRefusalWriter) WriteHeader(status int) {
	if w.wroteHeader {
		return
	}
	// Informational responses do not commit the final response.
	if status < http.StatusOK {
		w.ResponseWriter.WriteHeader(status)
		return
	}
	w.wroteHeader = true
	// Successful responses skip the session lookup and its lock.
	if status < http.StatusBadRequest || keepsOwnRefusal(w.Header()) {
		w.ResponseWriter.WriteHeader(status)
		return
	}
	if !w.refuse() {
		w.ResponseWriter.WriteHeader(status)
	}
}

func (w *adaptiveRefusalWriter) refuse() bool {
	info, message, blocked := decide.AdaptiveRefusal(w.level(), w.cfg)
	if !blocked {
		return false
	}
	w.wroteHeader = true
	w.refused = true
	w.activity.finish(config.ActionBlock)
	// Remove detector hints, correlation/receipt identifiers and any upstream
	// metadata. Their presence must not reveal which refusal path was taken.
	clear(w.Header())
	info.SetHeaders(w.Header())
	switch w.transport {
	case TransportForward:
		w.forwardRefusal = &responseDeliveryWriter{ResponseWriter: w.ResponseWriter}
		writeHTTPError(w.forwardRefusal, message, http.StatusForbidden)
	case TransportFetch:
		writeJSON(w.ResponseWriter, http.StatusForbidden, FetchResponse{Blocked: true, BlockReason: message})
	case TransportReverse:
		writeJSON(w.ResponseWriter, http.StatusForbidden, ReverseProxyBlockResponse{Error: "blocked by pipelock", Blocked: true, BlockReason: message, Direction: scanDirectionRequest})
	default:
		writeHTTPError(w.ResponseWriter, message, http.StatusForbidden)
	}
	return true
}

// keepsOwnRefusal reports a refusal that block_all must not project. The kill
// switch runs before every detector on each path and carries the operator's
// message, so its own refusal reveals nothing about a detector.
func keepsOwnRefusal(header http.Header) bool {
	return header.Get(blockreason.HeaderReason) == string(blockreason.KillSwitchActive)
}

func (w *adaptiveRefusalWriter) Write(body []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.refused {
		return len(body), nil
	}
	return w.ResponseWriter.Write(body)
}

func (w *adaptiveRefusalWriter) Flush() {
	_ = w.FlushError()
}

// FlushError preserves transport errors for callers that require delivery proof.
func (w *adaptiveRefusalWriter) FlushError() error {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *adaptiveRefusalWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return http.NewResponseController(w.ResponseWriter).Hijack()
}

// Both relay directions use the same refusal, including a close sent to an
// upstream controlled by the caller. Normal closes outside lockdown are intact.
func (r *wsRelay) refusalClose(code ws.StatusCode, reason string) (ws.StatusCode, string) {
	if r.cfg == nil {
		return code, reason
	}
	if info, _, blocked := decide.AdaptiveRefusal(r.escalationLevel(), &r.cfg.AdaptiveEnforcement); blocked {
		return ws.StatusPolicyViolation, info.CloseFramePayload()
	}
	return code, reason
}

// writeKillSwitchClose sends the kill switch's own close in both directions,
// past the block_all projection; see keepsOwnRefusal.
func (r *wsRelay) writeKillSwitchClose() {
	plwsutil.WriteCloseFrame(unprojectedConn(r.clientConn), ws.StatusPolicyViolation,
		blockInfoFor(blockreason.KillSwitchActive, "kill_switch").WithRequestID(r.requestID).CloseFramePayload())
	r.writeUpstreamCloseFrame(unprojectedConn(r.upstreamConn), ws.StatusPolicyViolation, "kill switch active")
}

func unprojectedConn(conn net.Conn) net.Conn {
	if projected, ok := conn.(*adaptiveCloseConn); ok {
		return projected.Conn
	}
	return conn
}

func (r *wsRelay) writeClientClose(code ws.StatusCode, reason string) {
	code, reason = r.refusalClose(code, reason)
	plwsutil.WriteCloseFrame(r.clientConn, code, reason)
}

func (r *wsRelay) writeUpstreamClose(code ws.StatusCode, reason string) {
	code, reason = r.refusalClose(code, reason)
	r.writeUpstreamCloseFrame(r.upstreamConn, code, reason)
}

func (r *wsRelay) writeUpstreamCloseFrame(conn net.Conn, code ws.StatusCode, reason string) {
	r.upstreamControlMu.Lock()
	defer r.upstreamControlMu.Unlock()
	if r.clientClosing.Load() {
		plwsutil.WriteClientCloseFrameUntil(conn, code, reason, r.closeGraceDeadline())
		return
	}
	plwsutil.WriteClientCloseFrame(conn, code, reason)
}

// Publish closing while holding the writer lock so any Pong uses the Close
// write's deadline, including when upstream sent its Ping before seeing Close.
func (r *wsRelay) startUpstreamCloseGrace() {
	code, reason := r.refusalClose(ws.StatusNormalClosure, "client closed")
	r.upstreamControlMu.Lock()
	defer r.upstreamControlMu.Unlock()
	deadline := r.closeGraceDeadline()
	r.clientClosing.Store(true)
	plwsutil.WriteClientCloseFrameUntil(r.upstreamConn, code, reason, deadline)
}

// answerPingDuringClientClose handles an upstream frame that arrives while
// the client's Close is pending. RFC 6455 section 5.5.2: an endpoint answers a
// Ping until it has received a Close, and having sent one does not exempt it.
// The Pong echoes the Ping payload as received and is never forwarded to the
// client; every other frame is discarded. It reports false when the relay must
// stop because the Pong could not be written.
func (r *wsRelay) answerPingDuringClientClose(ctx context.Context, op ws.OpCode, payload []byte) bool {
	if op != ws.OpPing {
		return true
	}
	if err := r.writeUpstreamClosingPong(ctx, payload); err != nil {
		r.upstreamCancelled = true
		return false
	}
	return true
}

func (r *wsRelay) writeUpstreamClosingPong(ctx context.Context, payload []byte) error {
	r.upstreamControlMu.Lock()
	defer r.upstreamControlMu.Unlock()
	// The stop can arrive while reading the Ping or waiting for the Close
	// write. Let the relay loop handle terminal state and keep its audit path.
	if ctx.Err() != nil || r.receiptShard.NativeLease.Stopping() ||
		(r.proxy.ks != nil && r.proxy.ks.IsActive()) || !time.Now().Before(r.closeGraceDeadline()) {
		return nil
	}
	return wsutil.WriteClientMessage(r.upstreamConn, ws.OpPong, payload)
}
