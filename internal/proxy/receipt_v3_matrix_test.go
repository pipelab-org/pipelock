// Copyright 2026 Pipelab
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/testport"

	"github.com/gobwas/ws"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
	contractruntime "github.com/luckyPipewrench/pipelock/internal/contract/runtime"
	"github.com/luckyPipewrench/pipelock/internal/contract/runtime/contractruntimetest"
	"github.com/luckyPipewrench/pipelock/internal/edition"
	"github.com/luckyPipewrench/pipelock/internal/envelope"
	"github.com/luckyPipewrench/pipelock/internal/mcp"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/receipt/v3"
	"github.com/luckyPipewrench/pipelock/internal/responseencoding"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
	"github.com/luckyPipewrench/pipelock/internal/signing"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

type v3AppendFaultFile struct {
	*os.File
	writes, syncs      int
	failWrite          bool
	failAt             int
	beforeWriteFailure func()
}

func (f *v3AppendFaultFile) Write(data []byte) (int, error) {
	f.writes++
	if f.failWrite && f.writes == f.failAt {
		if f.beforeWriteFailure != nil {
			f.beforeWriteFailure()
		}
		return 0, errors.New("append failed")
	}
	return f.File.Write(data)
}

func (f *v3AppendFaultFile) Sync() error {
	f.syncs++
	if !f.failWrite && f.syncs == f.failAt {
		return errors.New("flush failed")
	}
	return f.File.Sync()
}

// The opening record succeeds. One append to that file fails, and the writer
// can publish a successor using the normal filesystem.
func v3FirstAppendFault(failWrite bool) func(string, string) (v3.StreamFile, error) {
	return v3AppendFault(2, failWrite)
}

func v3AppendFault(failAt int, failWrite bool) func(string, string) (v3.StreamFile, error) {
	first := true
	return func(dir, pattern string) (v3.StreamFile, error) {
		file, err := os.CreateTemp(dir, pattern)
		if err != nil || !first {
			return file, err
		}
		first = false
		return &v3AppendFaultFile{File: file, failWrite: failWrite, failAt: failAt}, nil
	}
}

func newTestV3HTTPProxy(t *testing.T, surface string, required bool, createTemp func(string, string) (v3.StreamFile, error), configure ...func(*config.Config)) (*Proxy, *v3.StreamWriter, string, []ed25519.PublicKey) {
	t.Helper()
	dir := t.TempDir()
	keySeed := sha256.Sum256([]byte("receipt transport fixture"))
	key := ed25519.NewKeyFromSeed(keySeed[:])
	keys := []ed25519.PublicKey{key.Public().(ed25519.PublicKey)}
	cfg := testScannerConfig()
	cfg.Internal = nil
	cfg.ForwardProxy.Enabled = true
	cfg.ForwardProxy.MaxTunnelSeconds = 10
	cfg.ForwardProxy.IdleTimeoutSeconds = 2
	cfg.WebSocketProxy.Enabled = true
	cfg.WebSocketProxy.MaxConnectionSeconds = 10
	cfg.WebSocketProxy.IdleTimeoutSeconds = 2
	cfg.ResponseScanning.Enabled = false
	for _, apply := range configure {
		apply(cfg)
	}
	writerOpts := v3.StreamWriterOptions{
		Dir: dir, SigningKey: key, PolicyHash: v3.Digest(nil), CreateTempFile: createTemp,
		Identity: v3.Writer{Instance: "example", Product: "Pipelock", Version: "3"},
		Coverage: v3.Coverage{
			ReceiptsRequired: required, Surfaces: []string{surface},
			RedactionRuleset: v3.Ruleset{ID: "example", Version: "1", Hash: v3.Digest(nil)},
		},
	}
	writer, err := v3.OpenStreamWriter(t.Context(), writerOpts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = writer.Close(ctx, nil)
	})
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	p, err := New(cfg, audit.NewNop(), sc, metrics.New(), WithV3ReceiptWriter(writer))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p, writer, dir, keys
}

func TestV3RecordedRefusalID(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		mint, admitted, fail bool
	}{
		{name: "caller supplied ID"},
		{name: "minted ID", mint: true},
		{name: "direct refusal write failure", fail: true},
		{name: "admitted refusal", admitted: true},
		{name: "admitted refusal write failure", admitted: true, fail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var fault func(string, string) (v3.StreamFile, error)
			if tc.fail {
				failAt := 2
				if tc.admitted {
					failAt = 3
				}
				fault = v3AppendFault(failAt, true)
			}
			p, writer, dir, keys := newTestV3HTTPProxy(t, TransportForward, true, fault)
			opts := receipt.EmitOpts{
				Transport: TransportForward, Method: http.MethodGet, Target: "http://api.vendor.example",
				ActionID: receipt.NewActionID(), Verdict: config.ActionBlock,
			}
			var recordedID string
			if tc.admitted {
				opts.Verdict = config.ActionAllow
				token, err := p.admitEffect(t.Context(), p.CurrentConfig(), opts, boundaryUpstreamSend)
				if err != nil {
					t.Fatal(err)
				}
				recordedID = p.refuseAdmittedEffect(t.Context(), opts, token)
			} else {
				if tc.mint {
					opts.ActionID = ""
				}
				recordedID = p.refuseEffect(t.Context(), p.CurrentConfig(), opts, boundaryUpstreamSend)
			}
			if err := writer.Close(t.Context(), nil); err != nil {
				t.Fatal(err)
			}
			if tc.fail {
				if recordedID != "" {
					t.Fatalf("failed refusal returned %q", recordedID)
				}
				return
			}
			if recordedID == "" || (!tc.mint && recordedID != opts.ActionID) {
				t.Fatalf("refusal returned %q for caller ID %q", recordedID, opts.ActionID)
			}
			matched := false
			result, err := v3.VerifyPathsWithActions(t.Context(), []string{dir}, v3.Options{Directory: true, Keys: keys}, func(action v3.Action) error {
				matched = matched || action.ActionID == recordedID && action.Verdict == config.ActionBlock
				return nil
			})
			if err != nil || result.Verdict != "VALID" || !matched {
				t.Fatalf("refusal %q did not verify: %s %v", recordedID, result.Verdict, err)
			}
		})
	}
}

func TestV3HTTPTransportParity(t *testing.T) {
	for _, surface := range []string{TransportFetch, TransportForward, TransportConnect, transportInterceptReceipt, TransportReverse, TransportWS} {
		for _, required := range []bool{false, true} {
			for _, tc := range []struct {
				name     string
				fault    func(string, string) (v3.StreamFile, error)
				released bool
				closed   bool
				disabled bool
				blocked  bool
			}{
				{name: "ok", released: true},
				{name: "intent write failure", fault: v3FirstAppendFault(true)},
				{name: "intent flush failure", fault: v3FirstAppendFault(false)},
				{name: "writer unavailable", closed: true, released: !required},
				{name: "policy block", blocked: true},
				{name: "policy block with closed writer", blocked: true, closed: true},
				{name: "receipts disabled allow", released: true, disabled: true},
				{name: "receipts disabled block", blocked: true, disabled: true},
			} {
				t.Run(fmt.Sprintf("%s/required=%t/%s", surface, required, tc.name), func(t *testing.T) {
					if required && tc.disabled {
						t.Skip("disabled receipts use best-effort enforcement")
					}
					noWriter := tc.closed || tc.disabled
					p, writer, dir, keys := newTestV3HTTPProxy(t, surface, required, tc.fault, func(cfg *config.Config) {
						cfg.FlightRecorder.RequireReceipts = required
						if tc.blocked && surface != TransportReverse {
							cfg.FetchProxy.Monitoring.Blocklist = []string{testLoopbackIP}
						}
					})
					if tc.closed {
						if err := writer.Close(t.Context(), nil); err != nil {
							t.Fatal(err)
						}
					}
					if tc.disabled {
						p.receiptEffects = proxyReceiptEffects{}
					}
					var reached, intentVisible atomic.Int64
					type intentObservation struct {
						visible bool
						err     error
					}
					priorIntent := make(chan intentObservation, 1)
					checkIntent := func(boundary string) {
						actions, err := loadV3TransportActions(dir)
						visible := slices.ContainsFunc(actions, func(action v3.Action) bool {
							return action.Phase == "intent" && action.EffectBoundary == boundary
						})
						select {
						case priorIntent <- intentObservation{visible: visible, err: err}:
						default:
						}
					}
					if surface == TransportConnect && !noWriter {
						p.dialer = v3ObservedDialer{contextDialer: p.dialer, beforeDial: func() {
							checkIntent(boundaryTunnelOpen)
						}}
					}
					observe := func() {
						reached.Add(1)
						if surface == TransportWS {
							if !noWriter {
								checkIntent(boundaryUpstreamSend)
							}
							return
						}
						result, err := v3.VerifyPaths(t.Context(), []string{dir}, v3.Options{Directory: true, Keys: keys})
						if err != nil || result.Integrity != "ok" {
							return
						}
						if (result.Counts.EffectsUnknown != nil && *result.Counts.EffectsUnknown > 0) ||
							(result.Counts.EffectsCompleted != nil && *result.Counts.EffectsCompleted > 0) {
							intentVisible.Add(1)
						}
					}
					var headers http.Header
					status, _ := exerciseV3Transport(t, p, surface, v3TransportExercise{policyBlock: tc.blocked, headers: &headers}, observe)
					select {
					case prior := <-priorIntent:
						if prior.err != nil {
							t.Fatalf("read receipts before %s effect: %v", surface, prior.err)
						}
						if !prior.visible {
							t.Fatalf("missing intent before %s effect", surface)
						}
						if surface == TransportWS {
							intentVisible.Add(1)
						}
					default:
						if tc.released && !noWriter && (surface == TransportWS || surface == TransportConnect) {
							t.Fatal("missing pre-effect observation")
						}
					}
					if tc.released {
						want := http.StatusOK
						if surface == TransportWS {
							want = http.StatusSwitchingProtocols
						}
						expectedPrior := int64(1)
						if noWriter {
							expectedPrior = 0
						}
						if status != want || reached.Load() != 1 || intentVisible.Load() != expectedPrior {
							t.Fatalf("status=%d upstream hits=%d with prior intent=%d, want %d/1/%d", status, reached.Load(), intentVisible.Load(), want, expectedPrior)
						}
					} else if status != http.StatusForbidden || reached.Load() != 0 {
						t.Fatalf("failed intent released an effect: status=%d upstream hits=%d", status, reached.Load())
					}
					if err := writer.Close(t.Context(), nil); err != nil {
						t.Fatal(err)
					}
					var actions []v3.Action
					result, err := v3.VerifyPathsWithActions(t.Context(), []string{dir}, v3.Options{Directory: true, Keys: keys}, func(action v3.Action) error {
						actions = append(actions, action)
						return nil
					})
					if err != nil || result.Integrity != "ok" {
						t.Fatalf("receipt verification: %+v (%v)", result, err)
					}
					if (tc.released || tc.closed || tc.blocked) && result.Verdict != "VALID" {
						t.Fatalf("verdict=%s findings=%v", result.Verdict, result.Findings)
					}
					id := headers.Get(blockreason.HeaderRecordedReceipt)
					if !noWriter && (tc.blocked || required && tc.released) {
						phase, verdict, boundary := "intent", config.ActionAllow, boundaryUpstreamSend
						if surface == TransportConnect {
							boundary = boundaryTunnelOpen
						}
						if tc.blocked {
							phase, verdict = "decision", config.ActionBlock
						}
						if id == "" || !slices.ContainsFunc(actions, func(action v3.Action) bool {
							return action.ActionID == id && action.Transport == surface && action.Phase == phase &&
								action.Verdict == verdict && action.EffectBoundary == boundary
						}) {
							t.Errorf("response receipt %q does not identify a verified %s %s record", id, surface, verdict)
						}
					} else if id != "" {
						t.Errorf("unexpected response receipt %q", id)
					}
					if tc.blocked && !noWriter && (result.Counts.Decisions == nil ||
						!slices.Contains(*result.Counts.Decisions, v3.StateCount{State: "blocked", Count: 1})) {
						t.Fatalf("expected one policy refusal: %+v", result)
					}
					if tc.fault != nil {
						checkReceiptRefusal(t, status, headers, "receipt_emission_failed", "transient")
						if result.Counts.Decisions == nil || !slices.Contains(*result.Counts.Decisions, v3.StateCount{State: "not_released", Count: 1}) ||
							result.Counts.EffectsCompleted == nil || *result.Counts.EffectsCompleted != 0 {
							t.Fatalf("expected one repaired refusal and zero completed effects: %+v", result)
						}
					}
					if tc.released && !noWriter {
						assertV3TransportEffects(t, dir, surface)
					}
				})
			}
		}
	}
	t.Run("upstream_error", runV3MatrixUpstreamError)
	t.Run("cancellation", runV3MatrixCancellation)
	t.Run("delivery_uncertainty", runV3MatrixDeliveryUncertainty)
	t.Run("redirect", runV3MatrixRedirect)
	t.Run("adaptive_refusal", runV3MatrixAdaptiveRefusal)
}

// The client upgrade can precede or follow the upstream handshake. A
// passthrough CONNECT also dials earlier than an intercepted CONNECT.
func TestV3ResponseReceiptRetry(t *testing.T) {
	for _, tc := range []struct {
		name, surface                            string
		failAt                                   int
		intercept, offerProtocol, redirect, sent bool
	}{
		{name: "fetch", surface: TransportFetch, failAt: 4, sent: true},
		{name: "fetch redirect", surface: TransportFetch, failAt: 4, redirect: true, sent: true},
		{name: "inspected request", surface: transportInterceptReceipt, failAt: 4, sent: true},
		{name: "passthrough CONNECT", surface: TransportConnect, failAt: 4, sent: true},
		{name: "intercepted CONNECT", surface: TransportConnect, failAt: 3, intercept: true},
		{name: "client first", surface: TransportWS, failAt: 3},
		{name: "upstream first", surface: TransportWS, failAt: 4, offerProtocol: true, sent: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _, _, _ := newTestV3HTTPProxy(t, tc.surface, true, v3AppendFault(tc.failAt, true), func(cfg *config.Config) {
				cfg.FlightRecorder.RequireReceipts = true
				cfg.TLSInterception.Enabled = tc.intercept
			})
			var calls atomic.Int32
			observe := func() { calls.Add(1) }
			if tc.surface == TransportConnect {
				// A refusal can close the listener before Accept returns.
				p.dialer = v3ObservedDialer{contextDialer: p.dialer, beforeDial: observe}
				observe = func() {}
			}
			var headers http.Header
			status, _ := exerciseV3Transport(t, p, tc.surface, v3TransportExercise{
				headers: &headers, offerProtocol: tc.offerProtocol, redirect: tc.redirect,
			}, observe)
			if tc.sent {
				if calls.Load() != 1 {
					t.Fatalf("upstream calls=%d, want 1", calls.Load())
				}
				checkReceiptRefusal(t, status, headers, "response_receipt_failed", "none")
			} else {
				if calls.Load() != 0 {
					t.Fatalf("upstream calls=%d, want 0", calls.Load())
				}
				checkReceiptRefusal(t, status, headers, "receipt_emission_failed", "transient")
			}
		})
	}
}

type v3ObservedDialer struct {
	contextDialer
	beforeDial func()
}

func (d v3ObservedDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.beforeDial()
	return d.contextDialer.DialContext(ctx, network, addr)
}

const fixtureUpstreamReceiptID = "0190a3c4-1234-7abc-89ab-0123456789ab"

type v3TransportExercise struct {
	headers       *http.Header
	ctx           context.Context
	policyBlock   bool
	upstreamError bool
	flushError    bool
	offerProtocol bool
	http2         bool
	redirect      bool
	responseBody  string
	contentType   string
	// upstreamStatus overrides the origin's 200.
	upstreamStatus int
}

func exerciseV3Transport(t *testing.T, p *Proxy, surface string, exercise v3TransportExercise, observe func()) (int, string) {
	t.Helper()
	ctx := exercise.ctx
	if ctx == nil {
		ctx = t.Context()
	}
	if surface == TransportConnect {
		return exerciseV3Connect(t, p, exercise, observe), ""
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		observe()
		w.Header().Set(blockreason.HeaderRecordedReceipt, fixtureUpstreamReceiptID)
		if exercise.redirect && r.URL.Path != "/final" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		if exercise.upstreamError {
			if surface == TransportWS {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			panic(http.ErrAbortHandler)
		}
		if surface == TransportWS {
			conn, _, _, err := ws.UpgradeHTTP(r, w)
			if err == nil {
				_ = conn.Close()
			}
			return
		}
		w.Header().Set(headerContentType, firstNonEmptyString(exercise.contentType, "text/plain"))
		if exercise.upstreamStatus != 0 {
			w.WriteHeader(exercise.upstreamStatus)
		}
		_, _ = io.WriteString(w, firstNonEmptyString(exercise.responseBody, "example"))
	}))
	t.Cleanup(upstream.Close)
	response := httptest.NewRecorder()
	var downstream http.ResponseWriter = &v3SSEFlushFaultRecorder{ResponseRecorder: response}
	if exercise.flushError {
		downstream = &v3DeliveryObserver{
			ResponseRecorder: response, beforeHeader: func() {},
			flush: func() error { return errors.New("downstream flush failed") },
		}
	}
	request := func(target string) *http.Request {
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if exercise.contentType == "application/a2a+json" {
			req.Header.Set(headerContentType, exercise.contentType)
		}
		if exercise.http2 {
			req.Proto, req.ProtoMajor, req.ProtoMinor = "HTTP/2.0", 2, 0
		}
		return req
	}
	switch surface {
	case TransportFetch:
		p.handleFetch(downstream, request("/fetch?url="+upstream.URL))
	case TransportForward:
		p.handleForwardHTTP(downstream, request(upstream.URL))
	case TransportReverse:
		target, err := url.Parse(upstream.URL)
		if err != nil {
			t.Fatal(err)
		}
		reverse := NewReverseProxy(target, p.ConfigPtr(), p.ScannerPtr(), audit.NewNop(), metrics.New(), nil, nil, nil)
		reverse.SetOwnerProxy(p)
		path := "/"
		// Generic reverse proxying scans the client-controlled path and query.
		// Its operator-configured destination is outside the URL blocklist.
		if exercise.policyBlock {
			path = "/?value=" + fakeAPIKey()
		}
		reverse.ServeHTTP(downstream, request(path))
	case TransportWS:
		done := make(chan struct{})
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer close(done)
			p.handleWebSocket(w, r.WithContext(ctx))
		}))
		t.Cleanup(server.Close)
		var offer http.Header
		if exercise.offerProtocol {
			offer = http.Header{headerNameWSProtocol: {"chat"}}
		}
		reply := requestWSHandshake(t, strings.TrimPrefix(server.URL, "http://"), strings.TrimPrefix(upstream.URL, "http://"), offer)
		_ = reply.Body.Close()
		waitForV3Transport(t, done)
		if exercise.headers != nil {
			*exercise.headers = reply.Header
		}
		return reply.StatusCode, ""
	case transportInterceptReceipt:
		cache, pool, cfg, _, logger, m := testInterceptSetup(t)
		cfg.FetchProxy.Monitoring.Blocklist = p.CurrentConfig().FetchProxy.Monitoring.Blocklist
		cfg.ResponseScanning = p.CurrentConfig().ResponseScanning
		cfg.FlightRecorder.RequireReceipts = p.CurrentConfig().FlightRecorder.RequireReceipts
		sc := scanner.MustNew(cfg)
		t.Cleanup(sc.Close)
		rt := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			out := req.Clone(req.Context())
			target, err := url.Parse(upstream.URL)
			if err != nil {
				return nil, err
			}
			out.URL.Scheme, out.URL.Host = target.Scheme, target.Host
			return upstream.Client().Transport.RoundTrip(out)
		})
		ic := &InterceptContext{
			Proxy: p, TargetHost: testLoopbackIP, TargetPort: "443", RequestID: "test-rt",
			Config: cfg, Scanner: sc, CertCache: cache, Logger: logger, Metrics: m, UpstreamRT: rt,
		}
		if adaptive := p.CurrentConfig().AdaptiveEnforcement; adaptive.Enabled {
			ic.Config.AdaptiveEnforcement = adaptive
			ic.Config.SessionProfiling = p.CurrentConfig().SessionProfiling
			ic.ClientIP = adaptiveSessionKeyHTTPTest
			ic.SessionMgr = p.sessionMgrPtr.Load()
			ic.Recorder = ic.SessionMgr.GetOrCreate(adaptiveSessionKeyHTTPTest)
		}
		if exercise.ctx != nil || exercise.flushError || exercise.http2 {
			// An inner HTTP cancellation can be injected without closing the
			// TLS connection and hiding the refusal from the observer.
			req := request("https://" + testLoopbackIP + "/example")
			newInterceptHandler(ic, rt).ServeHTTP(downstream, req)
			return v3ObservedResponse(exercise, response.Result(), response.Body.String())
		}
		clientConn, proxyConn := net.Pipe()
		t.Cleanup(func() { _ = clientConn.Close() })
		tlsConn := tls.Client(clientConn, &tls.Config{RootCAs: pool, ServerName: testLoopbackIP})
		if err := tlsConn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = interceptTunnel(t.Context(), proxyConn, ic)
		}()
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "https://"+testLoopbackIP+"/example", nil)
		req.Close = true
		if err := req.Write(tlsConn); err != nil {
			t.Fatal(err)
		}
		reply, err := http.ReadResponse(bufio.NewReader(tlsConn), req)
		if err != nil {
			t.Fatal(err)
		}
		waitForInterceptReceipts(t, reply, clientConn, done)
		defer func() { _ = reply.Body.Close() }()
		body, err := io.ReadAll(reply.Body)
		if err != nil {
			t.Fatal(err)
		}
		return v3ObservedResponse(exercise, reply, string(body))
	default:
		t.Fatalf("unknown surface %q", surface)
	}
	return v3ObservedResponse(exercise, response.Result(), response.Body.String())
}

func v3ObservedResponse(exercise v3TransportExercise, reply *http.Response, body string) (int, string) {
	if exercise.headers != nil {
		*exercise.headers = reply.Header
	}
	return reply.StatusCode, body
}

func exerciseV3Connect(t *testing.T, p *Proxy, exercise v3TransportExercise, observe func()) int {
	t.Helper()
	target := testport.ListenOn(t, "127.0.0.1") // the policy-block cases name this host
	if exercise.upstreamError {
		if err := target.Close(); err != nil {
			t.Fatal(err)
		}
	}
	accepted := make(chan struct{})
	go func() {
		defer close(accepted)
		conn, err := target.Accept()
		if err == nil {
			defer func() { _ = conn.Close() }()
			observe()
		}
	}()
	t.Cleanup(func() {
		_ = target.Close()
		waitForV3Transport(t, accepted)
	})
	done := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(done)
		if exercise.ctx != nil {
			r = r.WithContext(exercise.ctx)
		}
		p.handleConnect(w, r)
	}))
	t.Cleanup(server.Close)
	conn := dialProxy(t, strings.TrimPrefix(server.URL, "http://"))
	addr := target.Addr().String()
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", addr, addr); err != nil {
		t.Fatal(err)
	}
	reply, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	_ = reply.Body.Close()
	waitForV3Transport(t, done)
	if reply.StatusCode != http.StatusOK {
		_ = target.Close()
	}
	waitForV3Transport(t, accepted)
	status, _ := v3ObservedResponse(exercise, reply, "")
	return status
}

func waitForV3Transport(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("transport did not settle")
	}
}

func assertV3TransportEffects(t *testing.T, dir, surface string) {
	t.Helper()
	intents := make(map[string]v3.Action)
	outcomes := make(map[string]v3.Action)
	for _, action := range readV3TransportActions(t, dir) {
		switch action.Phase {
		case "intent":
			if _, exists := intents[action.ActionID]; exists {
				t.Fatalf("duplicate intent for %s", action.ActionID)
			}
			intents[action.ActionID] = action
		case "outcome":
			intent, exists := intents[action.ActionID]
			if !exists || intent.EffectBoundary != action.EffectBoundary {
				t.Fatalf("outcome lacks a prior intent at the same boundary: %+v", action)
			}
			if _, exists := outcomes[action.ActionID]; exists {
				t.Fatalf("duplicate terminal outcome for %s", action.ActionID)
			}
			outcomes[action.ActionID] = action
		}
	}
	if len(intents) != 2 || len(outcomes) != 2 {
		t.Fatalf("expected two settled effects, got %d intents and %d outcomes", len(intents), len(outcomes))
	}
	upstreamBoundary := boundaryUpstreamSend
	if surface == TransportConnect {
		upstreamBoundary = boundaryTunnelOpen
	}
	deliveries := 0
	for _, intent := range intents {
		outcome := outcomes[intent.ActionID]
		if intent.EffectBoundary == boundaryDownstreamDelivery {
			deliveries++
			if intents[intent.ParentActionID].EffectBoundary != upstreamBoundary {
				t.Fatalf("delivery intent does not link to an upstream intent: %+v", intent)
			}
			if !slices.Contains([]string{"completed", "attempt_unknown"}, outcome.OutcomeClass) {
				t.Fatalf("unexpected delivery outcome: %+v", outcome)
			}
		} else if intent.EffectBoundary != upstreamBoundary || outcome.OutcomeClass != "completed" {
			t.Fatalf("expected completed upstream outcome: %+v", outcome)
		}
	}
	if deliveries != 1 {
		t.Fatalf("delivery intents = %d, want 1", deliveries)
	}
}

func readV3TransportActions(t *testing.T, dir string) []v3.Action {
	t.Helper()
	actions, err := loadV3TransportActions(dir)
	if err != nil {
		t.Fatal(err)
	}
	return actions
}

func loadV3TransportActions(dir string) ([]v3.Action, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.receipt-v3.jsonl"))
	if err != nil {
		return nil, fmt.Errorf("find signed stream: %w", err)
	}
	if len(paths) != 1 {
		return nil, fmt.Errorf("expected one signed stream, found %d", len(paths))
	}
	return loadV3TransportFile(paths[0])
}

func readV3TransportFile(t *testing.T, path string) []v3.Action {
	t.Helper()
	actions, err := loadV3TransportFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return actions
}

func loadV3TransportFile(path string) ([]v3.Action, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	var actions []v3.Action
	for line := range bytes.SplitAfterSeq(data, []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		envelope, code := v3.ExportDSSE(line)
		if code != "" {
			return nil, fmt.Errorf("export receipt: %s", code)
		}
		var decoded struct{ Payload []byte }
		if err := json.Unmarshal(envelope, &decoded); err != nil {
			return nil, err
		}
		var payload struct {
			Kind string
			Body v3.Action
		}
		if err := json.Unmarshal(decoded.Payload, &payload); err != nil {
			return nil, err
		}
		if payload.Kind == "action" {
			actions = append(actions, payload.Body)
		}
	}
	return actions, nil
}

type v3DeliveryObserver struct {
	*httptest.ResponseRecorder
	beforeHeader func()
	flush        func() error
}

func (w *v3DeliveryObserver) WriteHeader(status int) {
	w.beforeHeader()
	w.ResponseRecorder.WriteHeader(status)
}

func (w *v3DeliveryObserver) FlushError() error {
	return w.flush()
}

func TestV3HTTPDeliveryObservations(t *testing.T) {
	flushError := errors.New("downstream flush failed")
	for _, required := range []bool{false, true} {
		for _, tc := range []struct {
			name     string
			http2    bool
			trailers bool
			flushErr error
			want     string
		}{
			{name: "framed", want: "completed"},
			{name: "flush error", flushErr: flushError, want: "attempt_unknown"},
			{name: "http2", http2: true, want: "attempt_unknown"},
			{name: "trailers", trailers: true, want: "attempt_unknown"},
		} {
			t.Run(fmt.Sprintf("required=%t/%s", required, tc.name), func(t *testing.T) {
				p, writer, dir, keys := newTestV3HTTPProxy(t, TransportForward, required, nil)
				req := httptest.NewRequestWithContext(withReceiptEvidenceContext(t.Context()), http.MethodGet, "http://api.vendor.example/example", nil)
				if tc.http2 {
					req.ProtoMajor = 2
				}
				opts := receipt.EmitOpts{
					ActionID: receipt.NewActionID(), Verdict: "allow", Transport: TransportForward,
					Method: req.Method, Target: req.URL.String(),
				}
				upstream, err := p.admitEffect(req.Context(), p.CurrentConfig(), opts, boundaryUpstreamSend)
				if err != nil {
					t.Fatal(err)
				}
				p.confirmObservedEffect(req.Context(), opts, upstream, true)
				if err := p.confirmResponseDecision(p.CurrentConfig(), receipt.EmitOpts{
					Verdict: config.ActionStrip, Layer: "media_policy", Pattern: "example rewrite",
				}, req.Context()); err != nil {
					t.Fatal(err)
				}
				checkPending := func() {
					t.Helper()
					actions := readV3TransportActions(t, dir)
					if len(actions) != 4 || actions[2].Phase != "intent" || actions[3].Phase != "intent" ||
						actions[2].EffectBoundary != boundaryDownstreamDelivery || actions[2].ParentActionID != opts.ActionID ||
						actions[3].ParentActionID != actions[2].ActionID || actions[3].Layer != "media_policy" {
						t.Fatalf("expected an unsettled delivery intent before downstream action, got %+v", actions)
					}
				}
				flushes := 0
				observer := &v3DeliveryObserver{
					ResponseRecorder: httptest.NewRecorder(),
					beforeHeader:     checkPending,
					flush: func() error {
						checkPending()
						flushes++
						return tc.flushErr
					},
				}
				w, finish := p.startReceiptDelivery(observer, req, p.CurrentConfig(), opts)
				w.Header().Set("Content-Length", "7")
				setReceiptDeliveryShield(w, &receipt.ShieldSummary{Pipeline: "html", TotalRewrites: 1})
				if tc.trailers {
					w.Header().Set("Trailer", "X-Example")
				}
				w.WriteHeader(http.StatusOK)
				if _, err := io.WriteString(w, "example"); err != nil {
					t.Fatal(err)
				}
				finish()
				if flushes != 1 || observer.Body.String() != "example" {
					t.Fatalf("downstream observed %d flushes and body %q", flushes, observer.Body)
				}
				if err := writer.Close(t.Context(), nil); err != nil {
					t.Fatal(err)
				}
				result, err := v3.VerifyPaths(t.Context(), []string{dir}, v3.Options{Directory: true, Keys: keys})
				if err != nil || result.Verdict != "VALID" {
					t.Fatalf("verification: %+v (%v)", result, err)
				}
				actions := readV3TransportActions(t, dir)
				if len(actions) != 6 || actions[0].EffectBoundary != boundaryUpstreamSend ||
					actions[1].EffectBoundary != boundaryUpstreamSend || actions[1].ActionID != actions[0].ActionID ||
					actions[1].OutcomeClass != "completed" || actions[4].EffectBoundary != boundaryDownstreamDelivery ||
					actions[4].ActionID != actions[2].ActionID || actions[4].OutcomeClass != tc.want ||
					actions[5].ActionID != actions[3].ActionID || actions[5].OutcomeClass != tc.want ||
					actions[2].Shield == nil || actions[2].Shield.TotalRewrites == nil || *actions[2].Shield.TotalRewrites != 1 {
					t.Fatalf("want one delivery outcome %q, got %+v", tc.want, actions)
				}
			})
		}
	}
}

type v3ObserverDialer struct {
	addr string
}

func (d v3ObserverDialer) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, d.addr)
}

func TestV3FetchRedirectEvidence(t *testing.T) {
	for _, required := range []bool{false, true} {
		t.Run(fmt.Sprintf("required=%t", required), func(t *testing.T) {
			p, writer, dir, keys := newTestV3HTTPProxy(t, TransportFetch, required, nil)
			var hits atomic.Int64
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hit := hits.Add(1)
				result, err := v3.VerifyPaths(r.Context(), []string{dir}, v3.Options{Directory: true, Keys: keys})
				if err != nil || result.Counts.EffectsUnknown == nil || *result.Counts.EffectsUnknown != 1 ||
					result.Counts.EffectsCompleted == nil || *result.Counts.EffectsCompleted != hit-1 {
					t.Errorf("hop %d had no independent prior receipt: %+v (%v)", hit, result, err)
				}
				if r.URL.Path == "/start" {
					http.Redirect(w, r, "/final", http.StatusFound)
					return
				}
				_, _ = io.WriteString(w, "example")
			}))
			t.Cleanup(server.Close)
			const host = "127.0.0.1"
			const origin = "http://" + host
			p.dialer = v3ObserverDialer{addr: server.Listener.Addr().String()}
			p.ContractLoaderPtr().Store(testContractLoader(t, contractruntime.ModeLive,
				contractruntimetest.HTTPEnforceRule("initial-hop", host, "/start", http.MethodGet),
				contractruntimetest.HTTPEnforceRule("redirect-hop", host, "/final", http.MethodGet),
			))
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/fetch?url="+origin+"/start&agent=agent-a", nil)
			observer := &v3SSEFlushFaultRecorder{ResponseRecorder: httptest.NewRecorder()}
			p.handleFetch(observer, req)
			if observer.Code != http.StatusOK || hits.Load() != 2 {
				t.Fatalf("redirect status=%d requests=%d body=%q", observer.Code, hits.Load(), observer.Body)
			}
			if err := writer.Close(t.Context(), nil); err != nil {
				t.Fatal(err)
			}
			result, err := v3.VerifyPaths(t.Context(), []string{dir}, v3.Options{Directory: true, Keys: keys})
			if err != nil || result.Verdict != "VALID" {
				t.Fatalf("verification: %+v (%v)", result, err)
			}
			actions := readV3TransportActions(t, dir)
			if len(actions) != 6 || actions[2].ParentActionID != actions[0].ActionID ||
				actions[4].ParentActionID != actions[2].ActionID ||
				actions[0].Contract == nil || actions[0].Contract.RuleID != "initial-hop" ||
				actions[2].Contract == nil || actions[2].Contract.RuleID != "redirect-hop" || actions[2].Target != receipt.SanitizeSignedTarget(origin+"/final", nil) {
				t.Fatalf("wrong redirect or delivery attribution: %+v", actions)
			}
			for i, boundary := range []string{boundaryUpstreamSend, boundaryUpstreamSend, boundaryDownstreamDelivery} {
				intent, outcome := actions[2*i], actions[2*i+1]
				if intent.Phase != "intent" || outcome.Phase != "outcome" ||
					intent.EffectBoundary != boundary || outcome.EffectBoundary != boundary ||
					intent.ActionID != outcome.ActionID || outcome.OutcomeClass != "completed" {
					t.Fatalf("unexpected receipt pair for effect %d: %+v / %+v", i, intent, outcome)
				}
			}
		})
	}
}

// A recorder keeps writes that net/http discards when a stream handler aborts.
// Exercise the refusal over a real connection and verify both effect boundaries.
func TestV3ForwardStreamAdaptiveRefusal(t *testing.T) {
	for _, required := range []bool{false, true} {
		t.Run(fmt.Sprintf("required=%t", required), func(t *testing.T) {
			p, writer, dir, keys := newTestV3HTTPProxy(t, TransportForward, required, nil, func(cfg *config.Config) {
				settings := adaptiveConfigBlockAll()
				cfg.SessionProfiling = settings.SessionProfiling
				cfg.AdaptiveEnforcement = settings.AdaptiveEnforcement
				cfg.FlightRecorder.RequireReceipts = required
				cfg.ResponseScanning.Enabled = true
				cfg.ResponseScanning.SSEStreaming.Enabled = true
				cfg.ResponseScanning.SSEStreaming.Action = config.ActionBlock
			})
			origin := newIPv4Server(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				escalateRec(p.sessionMgrPtr.Load().GetOrCreate(adaptiveSessionKeyHTTPTest), 1)
				w.Header().Set(headerContentType, "text/event-stream")
				w.Header().Set("X-Origin-Note", "private to origin")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, "data: ordinary event\n\n")
			}))
			defer origin.Close()
			front := newIPv4Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				r.RemoteAddr = net.JoinHostPort(adaptiveSessionKeyHTTPTest, "1234")
				p.handleForwardHTTP(w, r)
			}))
			t.Cleanup(front.Close)
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, origin.URL, http.NoBody)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := proxyClient(front.Listener.Addr().String()).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			body, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != http.StatusForbidden || resp.Header.Get(blockreason.HeaderReason) != string(blockreason.EscalationLevel) ||
				resp.Header.Get(blockreason.HeaderRetry) != "transient" ||
				resp.Header.Get("X-Origin-Note") != "" || resp.Header.Get(blockreason.HeaderRecordedReceipt) != "" ||
				len(body) == 0 || bytes.Contains(body, []byte("ordinary event")) {
				t.Fatalf("want only the adaptive refusal, got %d, retry=%q, %d bytes, err=%v", resp.StatusCode, resp.Header.Get(blockreason.HeaderRetry), len(body), err)
			}
			front.Close()
			if err := writer.Close(t.Context(), nil); err != nil {
				t.Fatal(err)
			}
			result, err := v3.VerifyPaths(t.Context(), []string{dir}, v3.Options{Directory: true, Keys: keys})
			if err != nil || result.Verdict != "VALID" {
				t.Fatalf("verification: %+v (%v)", result, err)
			}
			actions := readV3TransportActions(t, dir)
			assertV3BoundaryPair(t, actions, boundaryUpstreamSend, "", "completed")
			if len(actions) != 3 || actions[2].Phase != "decision" || actions[2].Verdict != config.ActionBlock ||
				actions[2].EffectBoundary != boundaryDownstreamDelivery || actions[2].ParentActionID != actions[0].ActionID {
				t.Fatalf("want one send and one delivery refusal, got %+v", actions)
			}
		})
	}
}

// The origin already acted when the required delivery record fails. The client
// needs the refusal even on stream abort. A buffered audit must agree with it.
func TestV3ReceiptRefusalReachesClient(t *testing.T) {
	for _, tc := range []struct {
		name, surface, contentType, method string
		exempt, checkAudit, warnEvent      bool
	}{
		{"forward event stream", TransportForward, "text/event-stream", http.MethodPost, false, false, false},
		{"forward warned first event", TransportForward, "text/event-stream", http.MethodPost, false, false, true},
		{"forward exempt", TransportForward, "application/octet-stream", http.MethodPost, true, false, false},
		{"reverse event stream", TransportReverse, "text/event-stream", http.MethodPost, false, false, false},
		{"forward buffered", TransportForward, "text/plain", http.MethodPost, false, true, false},
		{"forward buffered HEAD", TransportForward, "text/plain", http.MethodHead, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The fourth append is the delivery decision, after the upstream send.
			p, _, _, _ := newTestV3HTTPProxy(t, tc.surface, true, v3AppendFault(4, true), func(cfg *config.Config) {
				cfg.FlightRecorder.RequireReceipts = true
				cfg.ResponseScanning.Enabled = true
				cfg.ResponseScanning.SSEStreaming.Enabled = true
				cfg.ResponseScanning.SSEStreaming.Action = config.ActionBlock
				if tc.warnEvent {
					cfg.ResponseScanning.SSEStreaming.Action = config.ActionWarn
					cfg.ResponseScanning.Patterns = []config.ResponseScanPattern{{Name: "response marker", Regex: "POLICY_MARKER"}}
				}
				if tc.exempt {
					cfg.ResponseScanning.ExemptDomains = []string{testLoopbackIP}
				}
			})
			logger, logs, _ := identityAuditLogger(t)
			if tc.surface != TransportReverse {
				p.logger = logger
			}
			var arrivals atomic.Int32
			origin := newIPv4Server(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				arrivals.Add(1)
				w.Header().Set(headerContentType, tc.contentType)
				if tc.warnEvent {
					_, _ = io.WriteString(w, "data: {\"text\":\"POLICY_MARKER\"}\n\n")
					return
				}
				_, _ = io.WriteString(w, "data: ordinary event\n\n")
			}))
			defer origin.Close()
			var handler http.Handler = http.HandlerFunc(p.handleForwardHTTP)
			if tc.surface == TransportReverse {
				target, err := url.Parse(origin.URL)
				if err != nil {
					t.Fatal(err)
				}
				reverse := NewReverseProxy(target, p.ConfigPtr(), p.ScannerPtr(), logger, metrics.New(), nil, nil, nil)
				reverse.SetOwnerProxy(p)
				handler = reverse
			}
			front := newIPv4Server(t, handler)
			defer front.Close()
			client, target := proxyClient(front.Listener.Addr().String()), origin.URL
			if tc.surface == TransportReverse {
				client, target = front.Client(), front.URL
			}
			req, err := http.NewRequestWithContext(t.Context(), tc.method, target, http.NoBody)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			body, err := io.ReadAll(resp.Body)
			checkResponseReceiptRefusal(t, resp)
			if err != nil || (len(body) == 0) != (tc.method == http.MethodHead) || bytes.Contains(body, []byte("ordinary event")) || bytes.Contains(body, []byte("POLICY_MARKER")) {
				t.Fatalf("want only the receipt refusal, got %d %q, err=%v", resp.StatusCode, body, err)
			}
			front.Close() // wait for the HTTP handler to finish logging
			entry := requireOneBlockedLine(t, logs.String(), scanner.AuditResponseReceiptFailed)
			if want := resp.Header.Get(blockreason.HeaderRequestID); want == "" || entry["request_id"] != want {
				t.Fatalf("blocked line request ID = %v, want response ID %q", entry["request_id"], want)
			}
			if entry["client_ip"] != testLoopbackIP {
				t.Fatalf("blocked line client_ip = %v, want %q", entry["client_ip"], testLoopbackIP)
			}
			if gotURL, _ := entry["url"].(string); !strings.HasSuffix(gotURL, "/[redacted]") {
				t.Fatalf("blocked line url = %q, want redacted URL", gotURL)
			}
			if tc.checkAudit {
				checkForwardAuditDelivery(t, logs, resp.StatusCode, int64(len(body)))
			}
			if got := arrivals.Load(); got != 1 {
				t.Errorf("origin arrivals = %d, want 1", got)
			}
		})
	}
}

func TestV3AdaptiveDeliveryRefusal(t *testing.T) {
	for _, required := range []bool{false, true} {
		t.Run(fmt.Sprintf("required=%t", required), func(t *testing.T) {
			p, writer, dir, keys := newTestV3HTTPProxy(t, TransportForward, required, nil)
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://api.vendor.example/example", nil)
			opts := receipt.EmitOpts{
				ActionID: receipt.NewActionID(), Verdict: config.ActionAllow, Transport: TransportForward,
				Method: req.Method, Target: req.URL.String(),
			}
			upstream, err := p.admitEffect(req.Context(), p.CurrentConfig(), opts, boundaryUpstreamSend)
			if err != nil {
				t.Fatal(err)
			}
			p.confirmObservedEffect(req.Context(), opts, upstream, true)
			cfg := adaptiveConfigBlockAll()
			observer := httptest.NewRecorder()
			adaptive := &adaptiveRefusalWriter{
				ResponseWriter: observer, cfg: &cfg.AdaptiveEnforcement, transport: TransportForward,
				level: func() int { return 1 },
			}
			w, finish := p.startReceiptDelivery(adaptive, req, cfg, opts)
			_, err = writeSyntheticResponse(w, http.StatusBadRequest, []byte("example content"))
			finish()
			if !errors.Is(err, errReceiptAdaptiveRefusal) || observer.Code != http.StatusForbidden ||
				observer.Header().Get(blockreason.HeaderReason) != string(blockreason.EscalationLevel) ||
				strings.Contains(observer.Body.String(), "example content") {
				t.Fatalf("adaptive response status=%d body=%q err=%v", observer.Code, observer.Body, err)
			}
			if id := observer.Result().Header.Get(blockreason.HeaderRecordedReceipt); id != "" {
				t.Errorf("uniform adaptive refusal exposed receipt %q", id)
			}
			for _, status := range []int{http.StatusOK, http.StatusEarlyHints} {
				observer := httptest.NewRecorder()
				adaptive := &adaptiveRefusalWriter{
					ResponseWriter: observer, cfg: &cfg.AdaptiveEnforcement, transport: TransportForward,
					level: func() int { return 1 },
				}
				w, finish := p.startReceiptDelivery(adaptive, req, cfg, opts)
				w.Header().Set("Content-Length", "0")
				w.WriteHeader(status)
				finish()
				if observer.Code != status || observer.Header().Get(blockreason.HeaderReason) != "" {
					t.Errorf("status=%d, want %d, headers=%v", observer.Code, status, observer.Header())
				}
			}
			hijackObserver := &v3DeliveryFaultObserver{ResponseRecorder: httptest.NewRecorder(), conn: discardConn{}}
			hijackWriter, finishHijack := p.startReceiptDelivery(&adaptiveRefusalWriter{
				ResponseWriter: hijackObserver, cfg: &cfg.AdaptiveEnforcement, transport: TransportForward,
				level: func() int { return 1 },
			}, req, cfg, opts)
			if conn, _, err := http.NewResponseController(hijackWriter).Hijack(); err != nil || conn != hijackObserver.conn {
				t.Errorf("allowed hijack returned %v, %v", conn, err)
			}
			finishHijack()
			if err := writer.Close(t.Context(), nil); err != nil {
				t.Fatal(err)
			}
			result, err := v3.VerifyPaths(t.Context(), []string{dir}, v3.Options{Directory: true, Keys: keys})
			if err != nil || result.Verdict != "VALID" {
				t.Fatalf("verification: %+v (%v)", result, err)
			}
			actions := readV3TransportActions(t, dir)
			if len(actions) != 9 || actions[2].Phase != "decision" || actions[2].Verdict != config.ActionBlock ||
				actions[2].EffectBoundary != boundaryDownstreamDelivery || actions[2].ParentActionID != opts.ActionID {
				t.Fatalf("missing linked adaptive refusal: %+v", actions)
			}
		})
	}
}

func TestV3ReverseEarlyHints(t *testing.T) {
	for _, required := range []bool{false, true} {
		t.Run(fmt.Sprintf("required=%t", required), func(t *testing.T) {
			p, writer, dir, keys := newTestV3HTTPProxy(t, TransportReverse, required, nil)
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Link", "</style.css>; rel=preload; as=style")
				w.WriteHeader(http.StatusEarlyHints)
				w.Header().Del("Link")
				_, _ = io.WriteString(w, "example")
			}))
			t.Cleanup(backend.Close)
			target, err := url.Parse(backend.URL)
			if err != nil {
				t.Fatal(err)
			}
			reverse := NewReverseProxy(target, p.ConfigPtr(), p.ScannerPtr(), audit.NewNop(), metrics.New(), nil, nil, nil)
			reverse.SetOwnerProxy(p)
			done := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(done)
				reverse.ServeHTTP(w, r)
			}))
			t.Cleanup(server.Close)
			hints := 0
			ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
				Got1xxResponse: func(code int, header textproto.MIMEHeader) error {
					if code == http.StatusEarlyHints && header.Get("Link") != "" {
						hints++
					}
					return nil
				},
			})
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := server.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			body, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != http.StatusOK || string(body) != "example" || hints != 1 {
				t.Fatalf("status=%d hints=%d body=%q read error=%v", resp.StatusCode, hints, body, err)
			}
			waitForV3Transport(t, done)
			if err := writer.Close(t.Context(), nil); err != nil {
				t.Fatal(err)
			}
			result, err := v3.VerifyPaths(t.Context(), []string{dir}, v3.Options{Directory: true, Keys: keys})
			if err != nil || result.Verdict != "VALID" {
				t.Fatalf("verification: %+v (%v)", result, err)
			}
			actions := readV3TransportActions(t, dir)
			if len(actions) != 6 || actions[1].EffectBoundary != boundaryDownstreamDelivery ||
				actions[1].Phase != "intent" || actions[2].ActionID != actions[1].ActionID ||
				actions[2].OutcomeClass != "attempt_unknown" || actions[4].ActionID == actions[1].ActionID {
				t.Fatalf("missing separate early hints outcome: %+v", actions)
			}
		})
	}
}

func TestV3ReverseEarlyHintsReceiptRefusal(t *testing.T) {
	for _, required := range []bool{false, true} {
		t.Run(fmt.Sprintf("required=%t", required), func(t *testing.T) {
			p, writer, dir, keys := newTestV3HTTPProxy(t, TransportReverse, required, v3AppendFault(3, false))
			cancelled := make(chan bool, 1)
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Link", "</style.css>; rel=preload; as=style")
				w.WriteHeader(http.StatusEarlyHints)
				select {
				case <-r.Context().Done():
					cancelled <- true
				case <-time.After(3 * time.Second):
					cancelled <- false
				}
				panic(http.ErrAbortHandler)
			}))
			t.Cleanup(backend.Close)
			target, err := url.Parse(backend.URL)
			if err != nil {
				t.Fatal(err)
			}
			reverse := NewReverseProxy(target, p.ConfigPtr(), p.ScannerPtr(), audit.NewNop(), metrics.New(), nil, nil, nil)
			reverse.SetOwnerProxy(p)
			done := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(done)
				reverse.ServeHTTP(w, r)
			}))
			t.Cleanup(server.Close)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			hints := 0
			ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
				Got1xxResponse: func(_ int, _ textproto.MIMEHeader) error {
					hints++
					return nil
				},
			})
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := server.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			var body ReverseProxyBlockResponse
			if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			checkResponseReceiptRefusal(t, resp)
			if hints != 0 || body.Direction != scanDirectionResponse || body.BlockReason != receiptEmissionBlockReason {
				t.Fatalf("status=%d hints=%d body=%+v", resp.StatusCode, hints, body)
			}
			select {
			case stopped := <-cancelled:
				if !stopped {
					t.Fatal("upstream did not observe cancellation")
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			waitForV3Transport(t, done)
			if err := writer.Close(t.Context(), nil); err != nil {
				t.Fatal(err)
			}
			result, err := v3.VerifyPaths(t.Context(), []string{dir}, v3.Options{Directory: true, Keys: keys})
			if err != nil || result.Integrity != "ok" || result.Completeness != "end_unproven" {
				t.Fatalf("verification: %+v (%v)", result, err)
			}
			paths, err := filepath.Glob(filepath.Join(dir, "*.receipt-v3.jsonl"))
			if err != nil || len(paths) != 2 {
				t.Fatalf("expected two streams after writer recovery: %v (%v)", paths, err)
			}
			actions := append(readV3TransportFile(t, paths[0]), readV3TransportFile(t, paths[1])...)
			assertV3BoundaryPair(t, actions, boundaryUpstreamSend, "", "attempt_unknown")
			assertV3BoundaryPair(t, actions, boundaryDownstreamDelivery, "", "not_released")
		})
	}
}

func TestV3CredentialEffectBatch(t *testing.T) {
	for _, required := range []bool{false, true} {
		t.Run(fmt.Sprintf("required=%t", required), func(t *testing.T) {
			p, writer, dir, keys := newTestV3HTTPProxy(t, TransportWS, required, nil)
			ctx := withReceiptEvidenceContext(t.Context())
			allow := scanner.CredentialAudienceAllow{
				PatternName: "example audience", Surface: "websocket_frame", Destination: "api.vendor.example",
			}
			collectReceiptCredentialEvidence(ctx, []scanner.CredentialAudienceAllow{allow, allow})
			policyHash := v3.Digest([]byte("producer decision snapshot"))
			opts := receipt.EmitOpts{
				ActionID: receipt.NewActionID(), Verdict: config.ActionAllow, Transport: TransportWS, Method: "WS",
				Target: "wss://api.vendor.example", PolicyHash: policyHash,
			}
			token, err := p.admitEffect(ctx, p.CurrentConfig(), opts, boundaryUpstreamSend)
			if err != nil {
				t.Fatal(err)
			}
			if err := token.ConfirmDelivery(ctx, func() (bool, error) {
				actions := readV3TransportActions(t, dir)
				if len(actions) != 2 || actions[0].Phase != "intent" || actions[1].Phase != "intent" ||
					actions[1].ParentActionID != actions[0].ActionID || actions[1].Pattern != allow.PatternName ||
					actions[0].Policy.Hash != policyHash || actions[1].Policy.Hash != policyHash {
					t.Fatalf("frame lacked a primary or supporting intent before send: %+v", actions)
				}
				return true, nil
			}); err != nil {
				t.Fatal(err)
			}
			p.settleEffect(ctx, opts, token)
			if err := writer.Close(t.Context(), nil); err != nil {
				t.Fatal(err)
			}
			result, err := v3.VerifyPaths(t.Context(), []string{dir}, v3.Options{Directory: true, Keys: keys})
			if err != nil || result.Verdict != "VALID" || result.Counts.EffectsCompleted == nil || *result.Counts.EffectsCompleted != 2 {
				t.Fatalf("verification: %+v (%v)", result, err)
			}
			actions := readV3TransportActions(t, dir)
			if len(actions) != 4 || actions[2].ActionID != actions[0].ActionID || actions[3].ActionID != actions[1].ActionID ||
				actions[2].OutcomeClass != "completed" || actions[3].OutcomeClass != "completed" {
				t.Fatalf("supporting intent did not settle with the effect: %+v", actions)
			}
		})
	}
}

func TestV3InterceptIssuerQueryBatch(t *testing.T) {
	const targetHost = "elsewhere.vendor.example"
	e := newDelegationEnv(t, func(c *config.Config) {
		c.FetchProxy.Monitoring.IssuedRedirectDelegations[0].TargetOrigins = []string{"https://" + targetHost}
		c.FlightRecorder.RequireReceipts = true
	})
	_, writer, dir, keys := newTestV3HTTPProxy(t, transportInterceptReceipt, true, nil)
	WithV3ReceiptWriter(writer)(e.p)
	rph := newReceiptProxyHelperWithMetrics(t, e.m)
	e.p.receiptEmitterPtr.Store(rph.emitter)
	exerciseJoinedViewAndDelegatedEntropy(t, e, targetHost)
	if err := writer.Close(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	result, err := v3.VerifyPaths(t.Context(), []string{dir}, v3.Options{Directory: true, Keys: keys})
	if err != nil || result.Verdict != "VALID" {
		t.Fatalf("verification: %+v (%v)", result, err)
	}

	actions := readV3TransportActions(t, dir)
	for i, send := range actions {
		if send.Phase != "intent" || send.EffectBoundary != boundaryUpstreamSend ||
			i+1 >= len(actions) || actions[i+1].ParentActionID != send.ActionID {
			continue
		}
		if i+6 > len(actions) {
			t.Fatal("intercept send batch is incomplete")
		}
		for offset, pattern := range []string{issuerJoinedViewReceiptKey, issuerQueryReceiptExtensionKey} {
			support := actions[i+1+offset]
			if support.Phase != "intent" || support.Pattern != pattern || support.ParentActionID != send.ActionID {
				t.Fatalf("issuer allowance did not support the intercept send: %+v", support)
			}
		}
		for offset, intent := range actions[i : i+3] {
			outcome := actions[i+3+offset]
			if outcome.ActionID != intent.ActionID || outcome.OutcomeClass != "completed" {
				t.Fatalf("intercept send batch did not settle: %+v", outcome)
			}
		}
		return
	}
	t.Fatal("intercept send lacked supporting issuer allowances")
}

type v3DeliveryOutcomeObserveFile struct {
	*os.File
	onDeliveryOutcome func()
}

func (f *v3DeliveryOutcomeObserveFile) Write(data []byte) (int, error) {
	n, err := f.File.Write(data)
	if err == nil && bytes.Contains(data, []byte(`"effect_boundary":"downstream_delivery"`)) &&
		bytes.Contains(data, []byte(`"phase":"outcome"`)) && f.onDeliveryOutcome != nil {
		f.onDeliveryOutcome()
	}
	return n, err
}

func TestInterceptAndRequestWithRecorderWaitsForV3ReceiptSettlement(t *testing.T) {
	const targetHost = "elsewhere.vendor.example"
	for _, required := range []bool{false, true} {
		t.Run(fmt.Sprintf("required=%t", required), func(t *testing.T) {
			e := newDelegationEnv(t, func(c *config.Config) {
				c.FetchProxy.Monitoring.IssuedRedirectDelegations[0].TargetOrigins = []string{"https://" + targetHost}
				c.FlightRecorder.RequireReceipts = required
			})
			var deliveryOutcomes atomic.Int32
			observeCreateTemp := func(dir, pattern string) (v3.StreamFile, error) {
				file, err := os.CreateTemp(dir, pattern)
				if err != nil {
					return nil, err
				}
				return &v3DeliveryOutcomeObserveFile{
					File: file,
					onDeliveryOutcome: func() {
						deliveryOutcomes.Add(1)
					},
				}, nil
			}
			_, writer, dir, keys := newTestV3HTTPProxy(t, transportInterceptReceipt, required, observeCreateTemp)
			WithV3ReceiptWriter(writer)(e.p)
			rph := newReceiptProxyHelperWithMetrics(t, e.m)
			e.p.receiptEmitterPtr.Store(rph.emitter)

			first, second := joinedCardHalves()
			target := joinedDetailURL(targetHost, "wo="+first+"&site="+second+"&"+delegationTicketQuery())
			e.issue(http.StatusFound, target)
			if got := e.do("agent-one", http.MethodGet, delegationSourceURL()); got != http.StatusFound {
				t.Fatalf("source redirect status = %d, want 302", got)
			}
			if got := deliveryOutcomes.Load(); got != 1 {
				t.Fatalf("downstream_delivery outcomes after request 1 = %d, want 1 before e.do returns", got)
			}
			targetURL, err := url.Parse(target)
			if err != nil {
				t.Fatal(err)
			}
			e.servePage(targetURL.RequestURI())
			if got := e.do("agent-one", http.MethodGet, "https://"+targetHost+"/records/list"); got != http.StatusOK {
				t.Fatalf("destination page status = %d, want 200", got)
			}
			if got := deliveryOutcomes.Load(); got != 2 {
				t.Fatalf("downstream_delivery outcomes after request 2 = %d, want 2 before e.do returns", got)
			}
			if got := e.do("agent-one", http.MethodGet, target); got != http.StatusOK {
				t.Fatalf("issued URL status = %d, want 200", got)
			}
			if got := deliveryOutcomes.Load(); got != 3 {
				t.Fatalf("downstream_delivery outcomes after request 3 = %d, want 3 before e.do returns", got)
			}
			if err := writer.Close(t.Context(), nil); err != nil {
				t.Fatal(err)
			}
			result, err := v3.VerifyPaths(t.Context(), []string{dir}, v3.Options{Directory: true, Keys: keys})
			if err != nil || result.Verdict != "VALID" {
				t.Fatalf("verification: %+v (%v)", result, err)
			}
		})
	}
}

func runV3MatrixUpstreamError(t *testing.T) {
	for _, surface := range []string{TransportFetch, TransportForward, TransportConnect, transportInterceptReceipt, TransportReverse, TransportWS} {
		for _, required := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/required=%t", surface, required), func(t *testing.T) {
				p, writer, dir, keys := newTestV3HTTPProxy(t, surface, required, nil)
				var reached atomic.Int64
				status, _ := exerciseV3Transport(t, p, surface, v3TransportExercise{upstreamError: true}, func() {
					reached.Add(1)
				})
				wantStatus, wantHits := http.StatusBadGateway, int64(1)
				if surface == TransportConnect {
					wantHits = 0
				}
				if surface == TransportWS {
					// Without subprotocol negotiation the client upgrade has
					// finished before the upstream handshake is attempted.
					wantStatus = http.StatusSwitchingProtocols
				}
				if status != wantStatus || reached.Load() != wantHits {
					t.Fatalf("status=%d hits=%d, want %d/%d", status, reached.Load(), wantStatus, wantHits)
				}
				if err := writer.Close(t.Context(), nil); err != nil {
					t.Fatal(err)
				}
				result, err := v3.VerifyPaths(t.Context(), []string{dir}, v3.Options{Directory: true, Keys: keys})
				if err != nil || result.Verdict != "VALID" {
					t.Fatalf("verification: %+v (%v)", result, err)
				}
				boundary, class := boundaryUpstreamSend, "attempt_unknown"
				switch surface {
				case TransportConnect:
					boundary = boundaryTunnelOpen
				case TransportWS:
					// An HTTP rejection confirms the handshake reached the peer.
					class = "completed"
				case transportInterceptReceipt:
					// The request-write trace is proof of sending even if
					// the upstream closes before sending response headers.
					class = "completed"
				}
				assertHandshakeOutcome(t, dir, boundary, class)
			})
		}
	}
}

type v3IntentCancelFile struct {
	*os.File
	cancel context.CancelFunc
	syncs  int
}

func (f *v3IntentCancelFile) Sync() error {
	if err := f.File.Sync(); err != nil {
		return err
	}
	f.syncs++
	if f.syncs == 2 {
		f.cancel()
	}
	return nil
}

func runV3MatrixCancellation(t *testing.T) {
	for _, surface := range []string{TransportFetch, TransportForward, TransportConnect, transportInterceptReceipt, TransportReverse, TransportWS} {
		for _, required := range []bool{false, true} {
			for _, afterIntent := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/required=%t/after_intent=%t", surface, required, afterIntent), func(t *testing.T) {
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					var createTemp func(string, string) (v3.StreamFile, error)
					if afterIntent {
						createTemp = func(dir, pattern string) (v3.StreamFile, error) {
							f, err := os.CreateTemp(dir, pattern)
							if err != nil {
								return nil, err
							}
							return &v3IntentCancelFile{File: f, cancel: cancel}, nil
						}
					} else {
						cancel()
					}
					p, writer, dir, keys := newTestV3HTTPProxy(t, surface, required, createTemp)
					var reached atomic.Int64
					status, _ := exerciseV3Transport(t, p, surface, v3TransportExercise{ctx: ctx}, func() {
						reached.Add(1)
					})
					if reached.Load() != 0 || status < http.StatusBadRequest || ctx.Err() == nil {
						t.Fatalf("cancelled request status=%d hits=%d context=%v", status, reached.Load(), ctx.Err())
					}
					if err := writer.Close(t.Context(), nil); err != nil {
						t.Fatal(err)
					}
					result, err := v3.VerifyPaths(t.Context(), []string{dir}, v3.Options{Directory: true, Keys: keys})
					if err != nil || result.Verdict != "VALID" || result.Counts.EffectsCompleted == nil || *result.Counts.EffectsCompleted != 0 ||
						result.Counts.EffectsUnknown == nil || *result.Counts.EffectsUnknown != 0 {
						t.Fatalf("verification: %+v (%v)", result, err)
					}
					recorded := result.Counts.Decisions != nil && slices.Contains(*result.Counts.Decisions, v3.StateCount{
						State: "not_released", Count: 1,
					})
					if recorded != afterIntent {
						t.Fatalf("not_released decision present=%t, want %t", recorded, afterIntent)
					}
				})
			}
		}
	}
}

func runV3MatrixDeliveryUncertainty(t *testing.T) {
	for _, surface := range []string{TransportFetch, TransportForward, TransportConnect, transportInterceptReceipt, TransportReverse, TransportWS} {
		for _, required := range []bool{false, true} {
			for _, tc := range []struct {
				name     string
				exercise v3TransportExercise
			}{
				{name: "flush error", exercise: v3TransportExercise{flushError: true}},
				{name: "http2", exercise: v3TransportExercise{http2: true}},
			} {
				t.Run(fmt.Sprintf("%s/required=%t/%s", surface, required, tc.name), func(t *testing.T) {
					if surface == TransportConnect || surface == TransportWS {
						t.Skip("raw handshake delivery has no HTTP body flush or HTTP/2 end-of-stream framing")
					}
					p, writer, dir, keys := newTestV3HTTPProxy(t, surface, required, nil)
					var reached atomic.Int64
					status, _ := exerciseV3Transport(t, p, surface, tc.exercise, func() {
						reached.Add(1)
					})
					if reached.Load() != 1 || status != http.StatusOK {
						t.Fatalf("delivery status=%d upstream hits=%d", status, reached.Load())
					}
					if err := writer.Close(t.Context(), nil); err != nil {
						t.Fatal(err)
					}
					result, err := v3.VerifyPaths(t.Context(), []string{dir}, v3.Options{Directory: true, Keys: keys})
					if err != nil || result.Verdict != "VALID" {
						t.Fatalf("verification: %+v (%v)", result, err)
					}
					assertHandshakeOutcome(t, dir, boundaryDownstreamDelivery, "attempt_unknown")
				})
			}
		}
	}
}

func TestV3ResponseBatchUnavailable(t *testing.T) {
	for _, required := range []bool{false, true} {
		t.Run(fmt.Sprintf("required=%t", required), func(t *testing.T) {
			p, writer, dir, keys := newTestV3HTTPProxy(t, TransportForward, required, nil)
			ctx := withReceiptEvidenceContext(t.Context())
			req := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://api.vendor.example", nil)
			opts := receipt.EmitOpts{
				ActionID: receipt.NewActionID(), Verdict: config.ActionAllow, Transport: TransportForward,
				Method: req.Method, Target: req.URL.String(),
			}
			token, err := p.admitEffect(ctx, p.CurrentConfig(), opts, boundaryUpstreamSend)
			if err != nil {
				t.Fatal(err)
			}
			p.confirmObservedEffect(ctx, opts, token, true)
			if err := p.confirmResponseDecision(p.CurrentConfig(), receipt.EmitOpts{
				Verdict: config.ActionStrip, Layer: "media_policy", Pattern: "example rewrite",
			}, ctx); err != nil {
				t.Fatal(err)
			}
			if err := writer.Close(t.Context(), nil); err != nil {
				t.Fatal(err)
			}
			downstream := httptest.NewRecorder()
			w, finish := p.startReceiptDelivery(downstream, req, p.CurrentConfig(), opts)
			_, err = writeSyntheticResponse(w, http.StatusOK, []byte("example payload"))
			finish()
			if required {
				if err == nil || downstream.Code != http.StatusForbidden || strings.Contains(downstream.Body.String(), "example payload") {
					t.Fatalf("required delivery released after receipt failure: status=%d err=%v", downstream.Code, err)
				}
			} else if err != nil || downstream.Code != http.StatusOK || downstream.Body.String() != "example payload" {
				t.Fatalf("optional delivery was withheld: status=%d err=%v", downstream.Code, err)
			}
			result, err := v3.VerifyPaths(t.Context(), []string{dir}, v3.Options{Directory: true, Keys: keys})
			if err != nil || result.Verdict != "VALID" {
				t.Fatalf("verification: %+v (%v)", result, err)
			}
			actions := readV3TransportActions(t, dir)
			if len(actions) != 2 || actions[1].EffectBoundary != boundaryUpstreamSend || actions[1].OutcomeClass != "completed" {
				t.Fatalf("failed delivery batch recorded a partial decision: %+v", actions)
			}
		})
	}
}

func TestV3ReverseSSERefusal(t *testing.T) {
	for _, required := range []bool{false, true} {
		t.Run(fmt.Sprintf("required=%t", required), func(t *testing.T) {
			p, writer, dir, keys := newTestV3HTTPProxy(t, TransportReverse, required, nil, func(cfg *config.Config) {
				cfg.ResponseScanning.Enabled = true
				cfg.ResponseScanning.SSEStreaming.Enabled = true
				cfg.ResponseScanning.SSEStreaming.Action = config.ActionBlock
			})
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set(headerContentType, "text/event-stream")
				_, _ = io.WriteString(w, fieldLimitSSEBody())
			}))
			t.Cleanup(backend.Close)
			target, err := url.Parse(backend.URL)
			if err != nil {
				t.Fatal(err)
			}
			reverse := NewReverseProxy(target, p.ConfigPtr(), p.ScannerPtr(), audit.NewNop(), metrics.New(), nil, nil, nil)
			reverse.SetOwnerProxy(p)
			done := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				defer close(done)
				reverse.ServeHTTP(w, req)
			}))
			t.Cleanup(server.Close)
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := server.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			waitForV3Transport(t, done)
			gotHeader := resp.Header.Get(blockreason.HeaderRecordedReceipt)
			if !bytes.Contains(body, []byte("first-event")) || bytes.Contains(body, []byte(withheldFieldEvent)) {
				t.Fatalf("unexpected SSE delivery: status=%d body=%q", resp.StatusCode, body)
			}
			if !required && gotHeader != "" {
				t.Fatalf("unexpected best-effort SSE receipt header: %q", gotHeader)
			}
			if err := writer.Close(t.Context(), nil); err != nil {
				t.Fatal(err)
			}
			result, err := v3.VerifyPaths(t.Context(), []string{dir}, v3.Options{Directory: true, Keys: keys})
			if err != nil || result.Verdict != "VALID" {
				t.Fatalf("verification: %+v (%v)", result, err)
			}
			actions := readV3TransportActions(t, dir)
			var admissionID, refusalID string
			refusals := 0
			for _, action := range actions {
				if action.Phase == "intent" && action.EffectBoundary == boundaryUpstreamSend {
					admissionID = action.ActionID
				}
				if action.Phase == "decision" && action.Verdict == config.ActionBlock && action.EffectBoundary == boundaryDownstreamDelivery {
					refusals++
					refusalID = action.ActionID
				}
			}
			if refusals != 1 {
				t.Fatalf("downstream refusals=%d, want 1", refusals)
			}
			if required {
				if admissionID == "" || gotHeader != admissionID || gotHeader == refusalID {
					t.Fatalf("required SSE %s = %q, want upstream admission %q (refusal %q)", blockreason.HeaderRecordedReceipt, gotHeader, admissionID, refusalID)
				}
			}
		})
	}
}

func runV3MatrixRedirect(t *testing.T) {
	for _, surface := range []string{TransportFetch, TransportForward, TransportConnect, transportInterceptReceipt, TransportReverse, TransportWS} {
		for _, required := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/required=%t", surface, required), func(t *testing.T) {
				if surface == TransportConnect || surface == TransportWS {
					t.Skip("tunnel dial and WebSocket upgrade do not deliver ordinary HTTP redirects")
				}
				p, writer, dir, keys := newTestV3HTTPProxy(t, surface, required, nil)
				var reached atomic.Int64
				status, _ := exerciseV3Transport(t, p, surface, v3TransportExercise{redirect: true}, func() {
					reached.Add(1)
				})
				wantStatus, wantHits := http.StatusFound, int64(1)
				if surface == TransportFetch {
					wantStatus, wantHits = http.StatusOK, 2
				}
				if status != wantStatus || reached.Load() != wantHits {
					t.Fatalf("redirect status=%d upstream hits=%d, want %d/%d", status, reached.Load(), wantStatus, wantHits)
				}
				if err := writer.Close(t.Context(), nil); err != nil {
					t.Fatal(err)
				}
				result, err := v3.VerifyPaths(t.Context(), []string{dir}, v3.Options{Directory: true, Keys: keys})
				if err != nil || result.Verdict != "VALID" {
					t.Fatalf("verification: %+v (%v)", result, err)
				}
				sends, outcomes := int64(0), int64(0)
				for _, action := range readV3TransportActions(t, dir) {
					if action.EffectBoundary == boundaryUpstreamSend && action.Phase == "intent" {
						sends++
					}
					if action.EffectBoundary == boundaryUpstreamSend && action.OutcomeClass == "completed" {
						outcomes++
					}
				}
				if sends != wantHits || outcomes != sends {
					t.Fatalf("redirect send intents=%d completed=%d, want %d", sends, outcomes, wantHits)
				}
			})
		}
	}
}

func runV3MatrixAdaptiveRefusal(t *testing.T) {
	for _, surface := range []string{TransportFetch, TransportForward, TransportConnect, transportInterceptReceipt, TransportReverse, TransportWS} {
		for _, required := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/required=%t", surface, required), func(t *testing.T) {
				settings := adaptiveConfigBlockAll()
				p, writer, dir, keys := newTestV3HTTPProxy(t, surface, required, nil, func(cfg *config.Config) {
					cfg.SessionProfiling = settings.SessionProfiling
					cfg.AdaptiveEnforcement = settings.AdaptiveEnforcement
				})
				for _, key := range []string{adaptiveSessionKeyHTTPTest, testLoopbackIP} {
					escalateRec(p.sessionMgrPtr.Load().GetOrCreate(key), 1)
				}
				var reached atomic.Int64
				status, _ := exerciseV3Transport(t, p, surface, v3TransportExercise{}, func() { reached.Add(1) })
				if status != http.StatusForbidden || reached.Load() != 0 {
					t.Fatalf("adaptive refusal status=%d upstream hits=%d", status, reached.Load())
				}
				if err := writer.Close(t.Context(), nil); err != nil {
					t.Fatal(err)
				}
				result, err := v3.VerifyPaths(t.Context(), []string{dir}, v3.Options{Directory: true, Keys: keys})
				if err != nil || result.Verdict != "VALID" || result.Counts.Decisions == nil ||
					!slices.Contains(*result.Counts.Decisions, v3.StateCount{State: "blocked", Count: 1}) {
					t.Fatalf("expected one adaptive refusal: %+v (%v)", result, err)
				}
			})
		}
	}
}

func TestV3ReverseEnvelopeMatchesSend(t *testing.T) {
	for _, required := range []bool{false, true} {
		t.Run(fmt.Sprintf("required=%t", required), func(t *testing.T) {
			p, writer, dir, _ := newTestV3HTTPProxy(t, TransportReverse, required, nil)
			headers := make(chan string, 1)
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				headers <- req.Header.Get(envelope.HeaderName)
				_, _ = io.WriteString(w, "example")
			}))
			t.Cleanup(backend.Close)
			target, err := url.Parse(backend.URL)
			if err != nil {
				t.Fatal(err)
			}
			reverse := NewReverseProxy(target, p.ConfigPtr(), p.ScannerPtr(), audit.NewNop(), metrics.New(), nil, nil, nil)
			reverse.SetOwnerProxy(p)
			var emitter atomic.Pointer[envelope.Emitter]
			emitter.Store(envelope.NewEmitter(envelope.EmitterConfig{ConfigHash: testEnvelopeConfigHash}))
			reverse.SetEnvelopeEmitter(&emitter)
			downstream := httptest.NewRecorder()
			reverse.ServeHTTP(downstream, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))
			if downstream.Code != http.StatusOK {
				t.Fatalf("reverse status=%d", downstream.Code)
			}
			var header string
			select {
			case header = <-headers:
			default:
				t.Fatal("upstream was never reached")
			}
			wire, err := envelope.Parse(header)
			if err != nil {
				t.Fatal(err)
			}
			if err := writer.Close(t.Context(), nil); err != nil {
				t.Fatal(err)
			}
			actions := readV3TransportActions(t, dir)
			if len(actions) != 4 || actions[0].EffectBoundary != boundaryUpstreamSend || actions[0].ActionID != wire.ReceiptID {
				t.Fatalf("envelope action=%q does not identify the upstream intent", wire.ReceiptID)
			}
		})
	}
}

func TestV3FetchInboundCredentialIsNotSendEvidence(t *testing.T) {
	for _, required := range []bool{false, true} {
		t.Run(fmt.Sprintf("required=%t", required), func(t *testing.T) {
			p, writer, dir, keys := newTestV3HTTPProxy(t, TransportFetch, required, nil)
			audience := credentialAudienceCarrierCases()[0]
			hits := 0
			p.client.Transport = fetchReceiptTransport{base: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
				hits++
				if req.Header.Get("Authorization") != "" {
					t.Error("fetch sent an inbound-only Authorization header")
				}
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: http.NoBody, Request: req}, nil
			})}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/fetch?url="+url.QueryEscape(audience.target), nil)
			req.Header.Set("Authorization", "Bearer "+audience.credential)
			response := httptest.NewRecorder()
			p.handleFetch(response, req)
			if response.Code != http.StatusOK || hits != 1 {
				t.Fatalf("fetch status=%d upstream hits=%d", response.Code, hits)
			}
			if err := writer.Close(t.Context(), nil); err != nil {
				t.Fatal(err)
			}
			result, err := v3.VerifyPaths(t.Context(), []string{dir}, v3.Options{Directory: true, Keys: keys})
			if err != nil || result.Verdict != "VALID" {
				t.Fatalf("verification: %+v (%v)", result, err)
			}
			for _, action := range readV3TransportActions(t, dir) {
				if action.Layer == credentialAudienceReceiptExtensionKey {
					t.Fatalf("inbound-only credential was represented as a send: %+v", action)
				}
			}
		})
	}
}

type v3DeliveryFaultObserver struct {
	*httptest.ResponseRecorder
	conn     net.Conn
	flushErr error
	flushes  int
}

func (*v3DeliveryFaultObserver) Write([]byte) (int, error) { return 0, nil }
func (w *v3DeliveryFaultObserver) FlushError() error {
	w.flushes++
	return w.flushErr
}

func (w *v3DeliveryFaultObserver) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return w.conn, nil, nil
}

func TestV3DeliveryWriterTransportOutcomes(t *testing.T) {
	emptyResponse := func(_ *testing.T, w *v3DeliveryWriter) {
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusOK)
	}
	for _, tc := range []struct {
		name, outcome string
		method        string
		exercise      func(*testing.T, *v3DeliveryWriter)
	}{
		{"short write", "attempt_unknown", http.MethodGet, func(t *testing.T, w *v3DeliveryWriter) {
			if _, err := w.Write([]byte("example")); !errors.Is(err, io.ErrShortWrite) {
				t.Fatalf("short write error = %v", err)
			}
		}},
		{"flush error", "attempt_unknown", http.MethodGet, func(t *testing.T, w *v3DeliveryWriter) {
			w.Flush()
			if !errors.Is(w.writeErr, io.ErrClosedPipe) {
				t.Fatalf("flush error = %v", w.writeErr)
			}
		}},
		{"hijack", "attempt_unknown", http.MethodGet, func(t *testing.T, w *v3DeliveryWriter) {
			conn, _, err := w.Hijack()
			if err != nil || conn == nil {
				t.Fatalf("hijack returned %v, %v", conn, err)
			}
			if _, _, err := w.Hijack(); !errors.Is(err, http.ErrNotSupported) {
				t.Fatalf("second hijack error = %v", err)
			}
		}},
		{"head", "attempt_unknown", http.MethodHead, func(_ *testing.T, w *v3DeliveryWriter) {
			w.WriteHeader(http.StatusOK)
		}},
		{"finish flush success", "completed", http.MethodGet, emptyResponse},
		{"finish flush error", "attempt_unknown", http.MethodGet, emptyResponse},
		{"trailer prefix", "attempt_unknown", http.MethodGet, func(_ *testing.T, w *v3DeliveryWriter) {
			w.Header().Set("Content-Length", "0")
			w.Header().Set(http.TrailerPrefix+"Example", "value")
			w.WriteHeader(http.StatusOK)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, writer, dir, _ := newTestV3HTTPProxy(t, TransportForward, true, nil)
			req := httptest.NewRequestWithContext(t.Context(), tc.method, "http://api.vendor.example", http.NoBody)
			opts := receipt.EmitOpts{Verdict: config.ActionAllow, Transport: TransportForward, Method: req.Method, Target: req.URL.String()}
			conn, peer := net.Pipe()
			t.Cleanup(func() { _ = conn.Close(); _ = peer.Close() })
			observer := &v3DeliveryFaultObserver{ResponseRecorder: httptest.NewRecorder(), conn: conn}
			if tc.name == "flush error" || tc.name == "head" || tc.name == "finish flush error" {
				observer.flushErr = io.ErrClosedPipe
			}
			w, finish := p.startReceiptDelivery(observer, req, p.CurrentConfig(), opts)
			delivery := w.(*v3DeliveryWriter)
			if delivery.Unwrap() != observer {
				t.Fatal("receipt writer did not preserve its underlying writer")
			}
			tc.exercise(t, delivery)
			finishFlush := strings.HasPrefix(tc.name, "finish flush")
			if finishFlush && observer.flushes != 0 {
				t.Fatal("response flushed before finish")
			}
			finish()
			if finishFlush && observer.flushes != 1 {
				t.Fatalf("finish flushed %d times, want 1", observer.flushes)
			}
			if err := writer.Close(t.Context(), nil); err != nil {
				t.Fatal(err)
			}
			assertHandshakeOutcome(t, dir, boundaryDownstreamDelivery, tc.outcome)
		})
	}
}

func TestV3DeliveryAdaptiveRefusalAfterIntent(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusBadRequest} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			p, writer, dir, keys := newTestV3HTTPProxy(t, TransportForward, true, nil)
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			req := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://api.vendor.example", http.NoBody)
			opts := receipt.EmitOpts{Verdict: config.ActionAllow, Transport: TransportForward, Method: req.Method, Target: req.URL.String()}
			cfg := adaptiveConfigBlockAll()
			observer := &v3SSEFlushFaultRecorder{ResponseRecorder: httptest.NewRecorder()}
			checks := 0
			adaptive := &adaptiveRefusalWriter{
				ResponseWriter: observer, cfg: &cfg.AdaptiveEnforcement, transport: TransportForward,
				level: func() int {
					checks++
					return checks - 1
				},
			}
			w, finish := p.startReceiptDelivery(adaptive, req, cfg, opts)
			delivery := w.(*v3DeliveryWriter)
			delivery.cancel = cancel
			delivery.Header().Set("Content-Length", "0")
			delivery.WriteHeader(status)
			wantStatus, wantOutcome := status, "completed"
			var wantErr error
			if status >= http.StatusBadRequest {
				wantStatus, wantOutcome = http.StatusForbidden, "not_released"
				wantErr = errReceiptAdaptiveRefusal
				// Even a failed refusal flush must leave the delivery blocked.
				observer.flushErr = io.ErrClosedPipe
			}
			if err := delivery.FlushError(); !errors.Is(err, wantErr) {
				t.Errorf("flush returned %v, want %v", err, wantErr)
			}
			if conn, _, err := delivery.Hijack(); conn != nil || !errors.Is(err, http.ErrNotSupported) {
				t.Fatalf("second hijack returned %v, %v", conn, err)
			}
			finish()
			if wantErr != nil && observer.flushes != 1 {
				t.Errorf("refusal flush attempts = %d, want 1", observer.flushes)
			}
			if observer.Code != wantStatus || !errors.Is(context.Cause(ctx), wantErr) {
				t.Errorf("status=%d, want %d, cancellation=%v", observer.Code, wantStatus, context.Cause(ctx))
			}
			if err := writer.Close(t.Context(), nil); err != nil {
				t.Fatal(err)
			}
			result, err := v3.VerifyPaths(t.Context(), []string{dir}, v3.Options{Directory: true, Keys: keys})
			if err != nil || result.Verdict != "VALID" {
				t.Fatalf("verification: %+v (%v)", result, err)
			}
			assertV3BoundaryPair(t, readV3TransportActions(t, dir), boundaryDownstreamDelivery, "", wantOutcome)
		})
	}
}

func TestV3FetchAdmissionClosesRequestBody(t *testing.T) {
	p, writer, dir, keys := newTestV3HTTPProxy(t, TransportFetch, true, v3FirstAppendFault(true))
	body := &closeTrackingReadCloser{Reader: strings.NewReader("example")}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://api.vendor.example", body)
	opts := receipt.EmitOpts{
		ActionID: receipt.NewActionID(), Verdict: config.ActionAllow, Transport: TransportFetch,
		Method: req.Method, Target: req.URL.String(),
	}
	req, _ = p.startFetchReceiptEffects(req, p.CurrentConfig(), opts)
	transport := fetchReceiptTransport{base: roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("admission refusal called the upstream transport")
		return nil, nil
	})}
	resp, err := transport.RoundTrip(req)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if resp != nil || err == nil || !body.closed {
		t.Fatalf("admission refusal returned %v, %v, closed=%t", resp, err, body.closed)
	}
	if err := writer.Close(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	result, err := v3.VerifyPaths(t.Context(), []string{dir}, v3.Options{Directory: true, Keys: keys})
	if err != nil || result.Verdict != "VALID PREFIX, END UNPROVEN" {
		t.Fatalf("verification: %+v (%v)", result, err)
	}
}

func TestV3DeliveryPreservesKillSwitchRefusal(t *testing.T) {
	p, _, _, _ := newTestV3HTTPProxy(t, TransportForward, true, nil)
	cfg := adaptiveConfigBlockAll()
	recorder := httptest.NewRecorder()
	adaptive := &adaptiveRefusalWriter{
		ResponseWriter: recorder, cfg: &cfg.AdaptiveEnforcement, transport: TransportForward,
		level: func() int { return 1 },
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://api.vendor.example", nil)
	w, finish := p.startReceiptDelivery(adaptive, req, cfg, receipt.EmitOpts{Transport: TransportForward})
	defer finish()
	w.Header().Set(blockreason.HeaderReason, string(blockreason.KillSwitchActive))
	w.WriteHeader(http.StatusServiceUnavailable)
	if recorder.Code != http.StatusServiceUnavailable || recorder.Header().Get(blockreason.HeaderReason) != string(blockreason.KillSwitchActive) {
		t.Fatalf("kill-switch refusal replaced: status=%d headers=%v", recorder.Code, recorder.Header())
	}
}

func TestV3BufferedResponseEvidence(t *testing.T) {
	for _, tc := range []struct{ surface, action string }{
		{TransportForward, config.ActionWarn},
		{TransportForward, config.ActionBlock},
		{TransportFetch, config.ActionWarn},
		{TransportFetch, config.ActionBlock},
		{TransportReverse, config.ActionWarn},
		{TransportReverse, config.ActionBlock},
		{transportInterceptReceipt, config.ActionWarn},
		{transportInterceptReceipt, config.ActionBlock},
	} {
		t.Run(tc.surface+"/"+tc.action, func(t *testing.T) {
			const marker = "POLICY_MARKER"
			p, writer, dir, _ := newTestV3HTTPProxy(t, tc.surface, true, nil, func(cfg *config.Config) {
				cfg.FlightRecorder.RequireReceipts = true
				cfg.ResponseScanning.Enabled = true
				cfg.ResponseScanning.Action = tc.action
				cfg.ResponseScanning.Patterns = []config.ResponseScanPattern{{Name: "response marker", Regex: marker}}
			})
			var headers http.Header
			status, body := exerciseV3Transport(t, p, tc.surface, v3TransportExercise{ctx: t.Context(), responseBody: marker, headers: &headers}, func() {})
			wantStatus := http.StatusOK
			if tc.action == config.ActionBlock {
				wantStatus = http.StatusForbidden
			}
			if status != wantStatus {
				t.Fatalf("status = %d, want %d", status, wantStatus)
			}
			if present := strings.Contains(body, marker); present != (tc.action == config.ActionWarn) {
				t.Fatalf("response marker present = %t for %s", present, tc.action)
			}
			if err := writer.Close(t.Context(), nil); err != nil {
				t.Fatal(err)
			}
			actions := readV3TransportActions(t, dir)
			for _, action := range actions {
				if action.Verdict != tc.action || action.EffectBoundary != boundaryDownstreamDelivery {
					continue
				}
				if tc.action == config.ActionBlock && action.Phase == "decision" {
					if ids := headers.Values(blockreason.HeaderRecordedReceipt); !slices.Equal(ids, []string{action.ActionID}) {
						t.Errorf("response receipt %q does not reference block %q exactly once", ids, action.ActionID)
					}
					return
				}
				if tc.action == config.ActionWarn && action.Phase == "intent" {
					for _, candidate := range actions {
						if candidate.ActionID == action.ActionID && candidate.Phase == "outcome" {
							return
						}
					}
				}
			}
			t.Fatalf("missing %s delivery evidence: %+v", tc.action, actions)
		})
	}
}

func v3IntentFault(recoverable bool, beforeFailure func()) func(string, string) (v3.StreamFile, error) {
	opened := false
	return func(dir, pattern string) (v3.StreamFile, error) {
		if opened {
			if !recoverable {
				return nil, errors.New("receipt stream recovery unavailable")
			}
			return os.CreateTemp(dir, pattern)
		}
		opened = true
		file, err := os.CreateTemp(dir, pattern)
		if err != nil {
			return nil, err
		}
		return &v3AppendFaultFile{File: file, failWrite: true, failAt: 2, beforeWriteFailure: func() {
			beforeFailure()
		}}, nil
	}
}

func TestV3OptionalForwardWithholdsAfterReceiptWriteStarts(t *testing.T) {
	for _, recoverable := range []bool{false, true} {
		name := "unavailable"
		if recoverable {
			name = "recovered"
		}
		t.Run(name, func(t *testing.T) {
			const actor = "bound-worker"
			var rotate func()
			var attempted bool
			p, writer, _, _ := newTestV3HTTPProxy(t, TransportForward, false, v3IntentFault(recoverable, func() {
				attempted = true
				if !recoverable {
					rotate()
				}
			}), func(cfg *config.Config) {
				cfg.SessionProfiling.Enabled = true
				cfg.Agents = map[string]config.AgentProfile{actor: {}}
			})
			var upstreamCalls int
			p.client.Transport = roundTripperFunc(func(req *http.Request) (*http.Response, error) {
				upstreamCalls++
				return &http.Response{StatusCode: http.StatusNoContent, Header: make(http.Header), Body: http.NoBody, Request: req}, nil
			})
			req := httptest.NewRequestWithContext(edition.WithAgentOverride(t.Context(), actor), http.MethodPost, "http://peer.vendor.example/update", nil)
			_, id := p.resolveAgentFromRequest(req)
			clientIP, _ := requestMeta(req)
			cfg := p.CurrentConfig()
			rec := p.sessionMgrPtr.Load().GetOrCreate(responseTaintSessionKey(cfg, id.Name, clientIP, id.Auth))
			observeHTTPResponseFindings(rec, cfg, "http://status.vendor.example/source", "text/plain", "forward_response", []session.HostileFindingKind{session.FindingInspectionIncomplete})
			subject := "forward:" + actor
			rec.BindTaskSubject(subject)
			responseencoding.RequestIdentity(req.Header)
			action := forwardRequestTaskAction(req, nil)
			if err := rec.installTaskPermission(rec.TaskSnapshot().CurrentTaskID, session.TaskPermission{
				Action: action, ExpiresAt: time.Now().Add(time.Hour),
			}); err != nil {
				t.Fatal(err)
			}
			rotate = func() { rec.BeginNewTask("next task") }
			w := httptest.NewRecorder()
			logger, logs, _ := identityAuditLogger(t)
			p.logger = logger
			p.handleForwardHTTP(w, req)
			requireOneBlockedLine(t, logs.String(), scanner.AuditReceiptEmission)
			if !attempted || w.Code != http.StatusForbidden || upstreamCalls != 0 || !strings.Contains(w.Body.String(), "receipt admission failed") {
				t.Fatalf("write attempted=%t status=%d upstream calls=%d body=%q", attempted, w.Code, upstreamCalls, w.Body)
			}
			if recoverable {
				if _, _, approved := rec.TaskPolicySnapshot(subject, action); !approved {
					t.Fatal("task approval was no longer valid after the receipt write failed")
				}
				if err := writer.WriteHeartbeat(t.Context()); err != nil {
					t.Fatalf("receipt writer did not recover: %v", err)
				}
			}
		})
	}
}

func TestV3ResponseCollectors(t *testing.T) {
	for _, surface := range []string{"shield_oversize", browserShieldLayer, TransportWS} {
		t.Run(surface, func(t *testing.T) {
			const marker = "POLICY_MARKER"
			p, _, _, _ := newTestV3HTTPProxy(t, surface, false, nil, func(cfg *config.Config) {
				cfg.BrowserShield.Enabled = true
				if surface == "shield_oversize" {
					cfg.BrowserShield.MaxShieldBytes = 1
				}
				cfg.BrowserShield.OversizeAction = config.ShieldOversizeWarn
				cfg.ResponseScanning.Enabled = true
				cfg.ResponseScanning.Action = config.ActionWarn
				cfg.ResponseScanning.Patterns = []config.ResponseScanPattern{{Name: "response marker", Regex: marker}}
			})
			ctx := withReceiptEvidenceContext(t.Context())
			cfg := p.CurrentConfig()
			layer := responseScanLayer
			if surface == TransportWS {
				relay := &wsRelay{proxy: p, scanner: p.ScannerPtr().Load(), cfg: cfg, scanText: true, targetURL: "ws://api.vendor.example", hostname: "api.vendor.example"}
				if _, blocked := relay.enforceUpstreamTextPayload(ctx, p.logger, []byte(marker), true); blocked {
					t.Fatal("scanner blocked warning")
				}
			} else {
				layer = surface
				body := "<html>example</html>"
				if surface == browserShieldLayer {
					body = `<a href="chrome-extension://abcdefghijklmnopqrstuvwxyzabcdef/page.html">extension</a>`
				}
				_, _, _, blocked := p.applyShieldResponse([]byte(body), "text/html", make(http.Header), cfg, shieldResponseContext{
					requestContext: ctx, transport: TransportForward, hostname: "api.vendor.example", actx: audit.NewRequestLogContext("example"),
				})
				if blocked != nil {
					t.Fatalf("shield blocked warning: %+v", blocked)
				}
			}
			actions := receiptActionBatch(ctx, cfg, receipt.EmitOpts{Transport: surface, Method: http.MethodGet}, boundaryDownstreamDelivery)
			if len(actions) != 1 || actions[0].Layer != layer {
				t.Fatalf("delivery evidence = %+v, want %s", actions, layer)
			}
		})
	}
}

func TestV3OptionalInterceptWithholdsAfterReceiptWriteStarts(t *testing.T) {
	p, _, _, target, ic := newTaintInterceptFixture(t, nil)
	shared := &SessionState{}
	shared.BeginNewTask("invocation")
	shared.BindTaskSubject("invocation")
	WithTaintRecorder(shared)(p)
	observeHTTPResponseFindings(shared, ic.Config, target, "text/plain", "forward_response", []session.HostileFindingKind{session.FindingInspectionIncomplete})
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, target, nil)
	responseencoding.RequestIdentity(req.Header)
	applyFullResponsePolicy(req, nil)
	if err := shared.installTaskPermission(shared.TaskSnapshot().CurrentTaskID, session.TaskPermission{
		Action: forwardRequestTaskAction(req, nil), ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	attempted := false
	_, writer, _, _ := newTestV3HTTPProxy(t, transportInterceptReceipt, false, v3IntentFault(false, func() {
		attempted = true
		shared.BeginNewTask("next task")
	}))
	WithV3ReceiptWriter(writer)(p)
	var upstreamCalls int
	handler := newInterceptHandler(ic, roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		upstreamCalls++
		return &http.Response{StatusCode: http.StatusNoContent, Header: make(http.Header), Body: http.NoBody, Request: r}, nil
	}))
	w := interceptTaintRequest(t, handler, http.MethodPost, target)
	if !attempted || w.Code != http.StatusForbidden || upstreamCalls != 0 || !strings.Contains(w.Body.String(), "receipt admission failed") {
		t.Fatalf("write attempted=%t status=%d upstream calls=%d body=%q", attempted, w.Code, upstreamCalls, w.Body)
	}
}

func TestV3AdaptiveRefusalPrecedesReceiptFailure(t *testing.T) {
	for _, status := range []int{http.StatusEarlyHints, http.StatusBadRequest} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			level, checks := 0, 0
			fault := v3FirstAppendFault(true)
			p, writer, dir, keys := newTestV3HTTPProxy(t, TransportForward, true, func(dir, pattern string) (v3.StreamFile, error) {
				file, err := fault(dir, pattern)
				if first, ok := file.(*v3AppendFaultFile); ok {
					first.beforeWriteFailure = func() { level = 1 }
				}
				return file, err
			})
			cfg := adaptiveConfigBlockAll()
			recorder := httptest.NewRecorder()
			adaptive := &adaptiveRefusalWriter{
				ResponseWriter: recorder, cfg: &cfg.AdaptiveEnforcement, transport: TransportForward,
				level: func() int { checks++; return level },
			}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://api.vendor.example", nil)
			w, finish := p.startReceiptDelivery(adaptive, req, cfg, receipt.EmitOpts{
				Verdict: config.ActionAllow, Transport: TransportForward, Method: req.Method, Target: req.URL.String(),
			})
			defer finish()
			w.WriteHeader(status)
			denied := w.(*v3DeliveryWriter).denied
			if !errors.Is(denied, errReceiptAdaptiveRefusal) || recorder.Code != http.StatusForbidden || recorder.Header().Get(blockreason.HeaderReason) != string(blockreason.EscalationLevel) {
				t.Fatalf("adaptive refusal replaced: status=%d headers=%v cause=%v", recorder.Code, recorder.Header(), denied)
			}
			if status == http.StatusEarlyHints && checks != 1 {
				t.Errorf("adaptive checks=%d, want one after admission fails", checks)
			}
			if err := writer.Close(t.Context(), nil); err != nil {
				t.Fatal(err)
			}
			result, err := v3.VerifyPaths(t.Context(), []string{dir}, v3.Options{Directory: true, Keys: keys})
			if err != nil || result.Verdict != "VALID PREFIX, END UNPROVEN" {
				t.Fatalf("verification: %+v (%v)", result, err)
			}
		})
	}
}

func TestV3WSFrameReceiptFailureIsFindable(t *testing.T) {
	for _, boundary := range []string{boundaryUpstreamSend, boundaryDownstreamDelivery} {
		t.Run(boundary, func(t *testing.T) {
			p, _, _, _ := newTestV3HTTPProxy(t, TransportWS, true, v3FirstAppendFault(true))
			logger, logs, _ := identityAuditLogger(t)
			p.logger = logger
			relay := &wsRelay{
				proxy: p, cfg: p.CurrentConfig(), requestID: "req-ws-frame",
				targetURL: "ws://api.vendor.example/chat?room=private", clientIP: testLoopbackIP,
			}
			err := relay.writeReceiptFrame(t.Context(), boundary, func() error {
				t.Fatal("frame was written despite the receipt failure")
				return nil
			})
			if err == nil {
				t.Fatal("expected a receipt failure")
			}
			layer := blockLayerReceiptEmission
			if boundary == boundaryDownstreamDelivery {
				layer = receiptEmissionFailedLayer
			}
			entry := requireOneBlockedLine(t, logs.String(), layer)
			if entry["request_id"] != relay.requestID || entry["client_ip"] != testLoopbackIP || entry["url"] != "ws://api.vendor.example/[redacted]" {
				t.Fatalf("blocked entry = %+v", entry)
			}
		})
	}
	t.Run("both directions log once", func(t *testing.T) {
		p, writer, _, _ := newTestV3HTTPProxy(t, TransportWS, true, nil)
		if err := writer.Close(t.Context(), nil); err != nil {
			t.Fatal(err)
		}
		logger, logs, _ := identityAuditLogger(t)
		p.logger = logger
		relay := &wsRelay{
			proxy: p, cfg: p.CurrentConfig(), requestID: "req-ws-both",
			targetURL: "ws://api.vendor.example/chat", clientIP: testLoopbackIP,
		}
		if err := relay.writeReceiptFrame(t.Context(), boundaryUpstreamSend, func() error { return nil }); err == nil {
			t.Fatal("expected upstream frame receipt failure")
		}
		if err := relay.writeReceiptFrame(t.Context(), boundaryDownstreamDelivery, func() error { return nil }); err == nil {
			t.Fatal("expected downstream frame receipt failure")
		}
		requireOneBlockedLine(t, logs.String(), blockLayerReceiptEmission)
	})
}

func TestV3SSEWarnPersistentReceiptFailureLogsOnce(t *testing.T) {
	for _, surface := range []string{TransportForward, TransportReverse} {
		t.Run(surface, func(t *testing.T) {
			var writes atomic.Int32
			fault := func(dir, pattern string) (v3.StreamFile, error) {
				file, err := os.CreateTemp(dir, pattern)
				if err != nil {
					return nil, err
				}
				return &v3PersistentAppendFaultFile{File: file, writes: &writes, failFrom: 4}, nil
			}
			p, _, _, _ := newTestV3HTTPProxy(t, surface, true, fault, func(cfg *config.Config) {
				cfg.FlightRecorder.RequireReceipts = true
				cfg.ResponseScanning.Enabled = true
				cfg.ResponseScanning.SSEStreaming.Enabled = true
				cfg.ResponseScanning.SSEStreaming.Action = config.ActionWarn
				cfg.ResponseScanning.Patterns = []config.ResponseScanPattern{{Name: "response marker", Regex: "POLICY_MARKER"}}
			})
			logger, logs, _ := identityAuditLogger(t)
			if surface != TransportReverse {
				p.logger = logger
			}
			origin := newIPv4Server(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set(headerContentType, "text/event-stream")
				_, _ = io.WriteString(w, "data: {\"text\":\"POLICY_MARKER\"}\n\n")
			}))
			defer origin.Close()
			var handler http.Handler = http.HandlerFunc(p.handleForwardHTTP)
			if surface == TransportReverse {
				target, err := url.Parse(origin.URL)
				if err != nil {
					t.Fatal(err)
				}
				reverse := NewReverseProxy(target, p.ConfigPtr(), p.ScannerPtr(), logger, metrics.New(), nil, nil, nil)
				reverse.SetOwnerProxy(p)
				handler = reverse
			}
			front := newIPv4Server(t, handler)
			defer front.Close()
			client, target := proxyClient(front.Listener.Addr().String()), origin.URL
			if surface == TransportReverse {
				client, target = front.Client(), front.URL
			}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, target, http.NoBody)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			checkResponseReceiptRefusal(t, resp)
			front.Close()
			entry := requireOneBlockedLine(t, logs.String(), scanner.AuditResponseReceiptFailed)
			if want := resp.Header.Get(blockreason.HeaderRequestID); want == "" || entry["request_id"] != want {
				t.Fatalf("blocked entry = %+v, want request_id %q", entry, want)
			}
		})
	}
}

type v3PersistentAppendFaultFile struct {
	*os.File
	writes   *atomic.Int32
	failFrom int32
}

func (f *v3PersistentAppendFaultFile) Write(data []byte) (int, error) {
	if f.writes.Add(1) >= f.failFrom {
		return 0, errors.New("persistent append failed")
	}
	return f.File.Write(data)
}

func TestV3ReceiptAdmissionJoinedWriterErrorStillLoggedOnCancel(t *testing.T) {
	logger, logs, _ := identityAuditLogger(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	actx := newHTTPAuditContext(ctx, logger, httpAuditEvent{
		Method: http.MethodGet, TargetURL: "https://api.vendor.example/x", ClientIP: testLoopbackIP, RequestID: "req-joined",
	})
	logReceiptAdmissionBlock(ctx, logger, actx, errors.Join(context.Canceled, v3.ErrActionPersistStarted, v3.ErrEffectNotReleased), receiptEmissionFailedLayer)
	if strings.Contains(logs.String(), `"event":"blocked"`) {
		t.Fatalf("clean client cancel logged as receipt block: %s", logs)
	}
	logReceiptAdmissionBlock(ctx, logger, actx, errors.Join(context.Canceled, v3.ErrWriterUnavailable), receiptEmissionFailedLayer)
	entry := requireOneBlockedLine(t, logs.String(), receiptEmissionFailedLayer)
	if entry["request_id"] != "req-joined" {
		t.Fatalf("blocked entry = %+v", entry)
	}
}

func TestV3ReceiptAdmissionRecoverableWriterErrorStillLoggedOnCancel(t *testing.T) {
	p, _, _, _ := newTestV3HTTPProxy(t, TransportForward, true, v3AppendFault(3, true))
	logger, logs, _ := identityAuditLogger(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	opts := receipt.EmitOpts{
		ActionID: receipt.NewActionID(), Verdict: config.ActionAllow, Transport: TransportForward,
		Method: http.MethodGet, Target: "https://api.vendor.example/x", RequestID: "req-recoverable",
	}
	token, err := p.admitEffect(ctx, p.CurrentConfig(), opts, boundaryUpstreamSend)
	if err != nil || token == nil {
		t.Fatalf("admit effect: token=%v err=%v", token, err)
	}
	cancel()
	refuseErr := token.Refuse(ctx)
	if !errors.Is(refuseErr, v3.ErrActionPersistStarted) || errors.Is(refuseErr, v3.ErrWriterUnavailable) {
		t.Fatalf("refuse error = %v, want a recoverable persistence failure", refuseErr)
	}
	actx := newHTTPAuditContext(ctx, logger, httpAuditEvent{
		Method: opts.Method, TargetURL: opts.Target, ClientIP: testLoopbackIP, RequestID: opts.RequestID,
	})
	// The effect gate joins the client's cancellation with refusal settlement.
	logReceiptAdmissionBlock(ctx, logger, actx, errors.Join(ctx.Err(), refuseErr), blockLayerReceiptEmission)
	entry := requireOneBlockedLine(t, logs.String(), blockLayerReceiptEmission)
	if entry["request_id"] != opts.RequestID {
		t.Fatalf("blocked entry = %+v", entry)
	}
}

// The client got no tunnel and no response data, so the lookup must not describe
// a response that stopped partway.
func TestV3UnopenedTunnelIsLoggedAsRefusedRequest(t *testing.T) {
	t.Run("connect post-dial", func(t *testing.T) {
		// Append 1: open, 2: tunnel_open intent, 3: tunnel_open confirmed, 4: downstream_delivery intent (fail).
		p, _, _, _ := newTestV3HTTPProxy(t, TransportConnect, true, v3AppendFault(4, true), func(cfg *config.Config) {
			cfg.ForwardProxy.ConnectPorts = []int{}
		})
		logger, logs, _ := identityAuditLogger(t)
		p.logger = logger
		ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", testLoopbackIP+":0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		go func() {
			if c, err := ln.Accept(); err == nil {
				_ = c.Close()
			}
		}()
		_, portStr, _ := net.SplitHostPort(ln.Addr().String())
		port, _ := strconv.Atoi(portStr)
		p.CurrentConfig().ForwardProxy.ConnectPorts = []int{port}
		front := newIPv4Server(t, http.HandlerFunc(p.handleConnect))
		defer front.Close()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodConnect, "http://"+front.Listener.Addr().String(), http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = ln.Addr().String()
		req.URL.Host = ln.Addr().String()
		req.RemoteAddr = testLoopbackIP + ":12345"
		w := httptest.NewRecorder()
		p.handleConnect(w, req)
		if w.Code != http.StatusForbidden || w.Header().Get(blockreason.HeaderReason) != string(blockreason.ResponseReceiptFailed) {
			t.Fatalf("status=%d reason=%q", w.Code, w.Header().Get(blockreason.HeaderReason))
		}
		entry := requireOneBlockedLine(t, logs.String(), scanner.AuditReceiptEmission)
		if entry["request_id"] != w.Header().Get(blockreason.HeaderRequestID) || entry["client_ip"] != testLoopbackIP {
			t.Fatalf("blocked entry = %+v, want request_id %q", entry, w.Header().Get(blockreason.HeaderRequestID))
		}
	})
	t.Run("ws post-handshake protocol negotiation", func(t *testing.T) {
		// Append 1: open, 2: upstream_send intent, 3: upstream_send confirmed, 4: downstream_delivery intent (fail).
		p, _, _, _ := newTestV3HTTPProxy(t, TransportWS, true, v3AppendFault(4, true))
		logger, logs, _ := identityAuditLogger(t)
		p.logger = logger
		upstream := newIPv4Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			up := ws.HTTPUpgrader{Protocol: func(offer string) bool { return offer == "chat" }}
			conn, _, _, err := up.Upgrade(r, w)
			if err == nil {
				_ = conn.Close()
			}
		}))
		defer upstream.Close()
		wsTarget := "ws://" + strings.TrimPrefix(upstream.URL, "http://") + "/stream"
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/ws?url="+url.QueryEscape(wsTarget), http.NoBody)
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Sec-WebSocket-Version", "13")
		req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
		req.Header.Set("Sec-WebSocket-Protocol", "chat")
		w := httptest.NewRecorder()
		p.handleWebSocket(w, req)
		if w.Code != http.StatusForbidden || w.Header().Get(blockreason.HeaderReason) != string(blockreason.ResponseReceiptFailed) {
			t.Fatalf("status=%d reason=%q body=%q", w.Code, w.Header().Get(blockreason.HeaderReason), w.Body.String())
		}
		entry := requireOneBlockedLine(t, logs.String(), scanner.AuditReceiptEmission)
		if entry["request_id"] != w.Header().Get(blockreason.HeaderRequestID) {
			t.Fatalf("blocked entry = %+v, want request_id %q", entry, w.Header().Get(blockreason.HeaderRequestID))
		}
	})
}

func TestV3CanceledDeliveryIsNotLoggedAsReceiptBlock(t *testing.T) {
	p, _, _, _ := newTestV3HTTPProxy(t, TransportForward, true, nil)
	logger, logs, _ := identityAuditLogger(t)
	p.logger = logger
	ctx, cancel := context.WithCancel(t.Context())
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://api.vendor.example", http.NoBody)
	w, finish := p.startReceiptDelivery(httptest.NewRecorder(), req, p.CurrentConfig(), receipt.EmitOpts{
		Verdict: config.ActionAllow, Transport: TransportForward, Method: req.Method, Target: req.URL.String(), RequestID: "req-disconnected",
	})
	defer finish()
	cancel()
	w.WriteHeader(http.StatusOK)
	if err := w.(*v3DeliveryWriter).denied; !errors.Is(err, context.Canceled) {
		t.Fatalf("delivery error = %v, want context.Canceled", err)
	}
	if strings.Contains(logs.String(), `"event":"blocked"`) {
		t.Fatalf("client disconnect logged as a receipt block: %s", logs)
	}
}

func TestV3WSFrameRefusals(t *testing.T) {
	p, writer, dir, _ := newTestV3HTTPProxy(t, TransportWS, false, nil, func(cfg *config.Config) {
		cfg.ResponseScanning.Enabled = true
		cfg.ResponseScanning.Action = config.ActionBlock
		cfg.ResponseScanning.Patterns = []config.ResponseScanPattern{{Name: "response marker", Regex: "POLICY_MARKER"}}
	})
	relay := &wsRelay{
		proxy: p, scanner: p.ScannerPtr().Load(), cfg: p.CurrentConfig(), scanText: true,
		targetURL: "ws://api.vendor.example", hostname: "api.vendor.example",
		clientConn: discardConn{}, upstreamConn: discardConn{},
	}
	var tail []byte
	if _, blocked := relay.decideClientControlPayload(t.Context(), p.logger, []byte(fakeAPIKey()), &tail); !blocked {
		t.Fatal("client frame was allowed")
	}
	if _, blocked := relay.enforceUpstreamTextPayload(t.Context(), p.logger, []byte("POLICY_MARKER"), true); !blocked {
		t.Fatal("upstream frame was allowed")
	}
	if err := writer.Close(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	actions := readV3TransportActions(t, dir)
	if len(actions) != 2 ||
		actions[0].Phase != "decision" || actions[0].Verdict != config.ActionBlock || actions[0].EffectBoundary != boundaryUpstreamSend ||
		actions[1].Phase != "decision" || actions[1].Verdict != config.ActionBlock || actions[1].EffectBoundary != boundaryDownstreamDelivery {
		t.Fatalf("frame refusals = %+v", actions)
	}
}

func TestV3OptionalResponsePolicyEvidence(t *testing.T) {
	for _, tc := range []struct{ surface, layer string }{
		{TransportFetch, "media_policy"},
		{TransportForward, "media_policy"},
		{TransportReverse, "media_policy"},
		{TransportWS, "media_policy"},
		{TransportForward, "a2a_response"},
	} {
		t.Run(tc.surface+"/"+tc.layer, func(t *testing.T) {
			p, writer, dir, _ := newTestV3HTTPProxy(t, tc.surface, false, nil, func(cfg *config.Config) {
				cfg.MediaPolicy.StripImageMetadata = ptrBool(tc.layer == "media_policy")
				cfg.A2AScanning.Enabled = tc.layer == "a2a_response"
				cfg.A2AScanning.Action = config.ActionWarn
				cfg.FetchProxy.Monitoring.Blocklist = []string{"blocked.vendor.example"}
			})
			payload := buildValidPNG([]byte("Description\x00metadata-marker"))
			if tc.surface == TransportWS {
				var frames bytes.Buffer
				if err := ws.WriteFrame(&frames, ws.NewBinaryFrame(payload)); err != nil {
					t.Fatal(err)
				}
				relay := &wsRelay{
					proxy: p, scanner: p.ScannerPtr().Load(), cfg: p.CurrentConfig(), allowBinary: true,
					targetURL: "ws://api.vendor.example", hostname: "api.vendor.example",
					clientConn: discardConn{}, upstreamConn: &receiptFrameConn{input: bytes.NewReader(frames.Bytes())},
					maxMsg: 1 << 20, clockStart: time.Now(),
				}
				delivered, _, _, blocked := relay.upstreamToClient(t.Context(), func() {}, time.Second)
				if delivered == 0 || blocked {
					t.Fatalf("frame delivered bytes=%d, blocked=%t", delivered, blocked)
				}
			} else {
				exercise := v3TransportExercise{responseBody: string(payload), contentType: "image/png"}
				if tc.layer == "a2a_response" {
					exercise.responseBody = `{"url":"https://blocked.vendor.example/content","text":"example"}`
					exercise.contentType = "application/a2a+json"
				}
				if status, _ := exerciseV3Transport(t, p, tc.surface, exercise, func() {}); status != http.StatusOK {
					t.Fatalf("status=%d", status)
				}
			}
			if err := writer.Close(t.Context(), nil); err != nil {
				t.Fatal(err)
			}
			actions := readV3TransportActions(t, dir)
			for _, action := range actions {
				if action.Phase == "intent" && action.Layer == tc.layer && action.EffectBoundary == boundaryDownstreamDelivery {
					if tc.layer == "a2a_response" {
						assertV3SupportingDeliveryOutcome(t, actions, action)
					}
					return
				}
			}
			t.Fatalf("missing %s delivery evidence: %+v", tc.layer, actions)
		})
	}
}

func assertV3SupportingDeliveryOutcome(t *testing.T, actions []v3.Action, intent v3.Action) {
	t.Helper()
	var supporting, delivery string
	for _, action := range actions {
		if action.Phase != "outcome" || action.EffectBoundary != boundaryDownstreamDelivery {
			continue
		}
		switch action.ActionID {
		case intent.ActionID:
			supporting = action.OutcomeClass
		case intent.ParentActionID:
			delivery = action.OutcomeClass
		}
	}
	if (delivery != "completed" && delivery != "attempt_unknown") || supporting != delivery {
		t.Fatalf("%s outcome = %q, main delivery outcome = %q", intent.Layer, supporting, delivery)
	}
}

func TestV3AuthenticatedArtifactSignatureAdmission(t *testing.T) {
	for _, surface := range []string{TransportForward, transportInterceptReceipt} {
		for _, fail := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/fail=%t", surface, fail), func(t *testing.T) {
				target := "https://api.vendor.example/content"
				if surface == transportInterceptReceipt {
					target = "https://api.vendor.example:443/content"
				}
				var fault func(string, string) (v3.StreamFile, error)
				if fail {
					fault = v3AppendFault(4, true)
				}
				p, writer, dir, _ := newTestV3HTTPProxy(t, surface, true, fault, func(cfg *config.Config) {
					cfg.ResponseScanning.AuthenticatedArtifacts = []config.AuthenticatedArtifactEntry{{
						Host: "api.vendor.example", Path: "/content", BundleName: "pipelock-community",
					}}
				})
				var calls []string
				rt := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
					calls = append(calls, req.URL.String())
					return &http.Response{
						StatusCode: http.StatusOK, Header: make(http.Header), Request: req,
						Body: io.NopCloser(strings.NewReader("example")),
					}, nil
				})
				handler := http.HandlerFunc(p.handleForwardHTTP)
				if surface == transportInterceptReceipt {
					handler = newInterceptHandler(&InterceptContext{
						TargetHost: "api.vendor.example", TargetPort: "443",
						Config: p.CurrentConfig(), Scanner: p.ScannerPtr().Load(), Logger: p.logger, Metrics: p.metrics, Proxy: p,
					}, rt).ServeHTTP
				} else {
					p.client.Transport = fetchReceiptTransport{base: rt}
				}
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, nil))
				want := []string{target}
				if !fail {
					want = append(want, target+".sig")
				}
				if w.Code != http.StatusForbidden || !slices.Equal(calls, want) {
					t.Fatalf("status=%d upstream calls=%v, want %v, body=%q", w.Code, calls, want, w.Body)
				}
				if err := writer.Close(t.Context(), nil); err != nil {
					t.Fatal(err)
				}
				if !fail {
					actions := readV3TransportActions(t, dir)
					if len(actions) < 4 || actions[2].EffectBoundary != boundaryUpstreamSend ||
						actions[2].Phase != "intent" || actions[2].ParentActionID != actions[0].ActionID ||
						actions[3].Phase != "outcome" || actions[3].ActionID != actions[2].ActionID {
						t.Fatalf("missing signature request evidence: %+v", actions)
					}
				}
			})
		}
	}
}

func TestV3ForwardBlockedRedirectDelivery(t *testing.T) {
	p, writer, dir, _ := newTestV3HTTPProxy(t, TransportForward, false, nil, func(cfg *config.Config) {
		cfg.FetchProxy.Monitoring.Blocklist = []string{"blocked.vendor.example"}
	})
	p.client.Transport = roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusFound, Body: http.NoBody, Request: req,
			Header: http.Header{"Location": []string{"https://blocked.vendor.example/content"}},
		}, nil
	})
	w := httptest.NewRecorder()
	p.handleForwardHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://api.vendor.example/content", nil))
	if w.Code != http.StatusForbidden {
		t.Fatalf("status=%d body=%q", w.Code, w.Body)
	}
	if err := writer.Close(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	actions := readV3TransportActions(t, dir)
	if len(actions) != 3 || actions[2].Phase != "decision" || actions[2].Verdict != config.ActionBlock ||
		actions[2].EffectBoundary != boundaryDownstreamDelivery {
		t.Fatalf("redirect refusals: %+v", actions)
	}
}

func TestV3SSERequiredFindingAdmission(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprintf("write_failure=%t", fail), func(t *testing.T) {
			var fault func(string, string) (v3.StreamFile, error)
			if fail {
				fault = v3AppendFault(3, true)
			}
			p, writer, dir, _ := newTestV3HTTPProxy(t, TransportForward, true, fault, func(cfg *config.Config) {
				cfg.FlightRecorder.RequireReceipts = true
				cfg.ResponseScanning.Enabled = true
				cfg.ResponseScanning.Patterns = []config.ResponseScanPattern{{Name: "response marker", Regex: "POLICY_MARKER"}}
				cfg.ResponseScanning.SSEStreaming.Enabled = true
				cfg.ResponseScanning.SSEStreaming.Action = config.ActionWarn
			})
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://api.vendor.example", http.NoBody)
			cfg := p.CurrentConfig()
			opts := receipt.EmitOpts{ActionID: receipt.NewActionID(), Verdict: config.ActionAllow, Transport: TransportForward, Method: req.Method, Target: req.URL.String()}
			out := &v3SSEFlushFaultRecorder{ResponseRecorder: httptest.NewRecorder()}
			w, finish := p.startReceiptDelivery(out, req, cfg, opts)
			defer finish()
			w.WriteHeader(http.StatusOK)
			opts.ParentActionID = opts.ActionID
			clean := "data: {\"text\":\"hello\"}\n\n"
			warned := "data: {\"text\":\"POLICY_MARKER\"}\n\n"
			err := DispatchSSEScan(req.Context(), strings.NewReader(clean+warned), w, w.(http.Flusher), p.ScannerPtr().Load(), SSEDispatchOptions{
				GenericSSE: &cfg.ResponseScanning.SSEStreaming,
				Generic:    mcp.GenericSSEScanOptions{DeliverFinding: p.sseFindingDelivery(req.Context(), cfg, opts)},
			})
			if fail {
				if !errors.Is(err, mcp.ErrReceiptRequired) || out.Body.String() != clean {
					t.Fatalf("required receipt failure: err=%v body=%q", err, out.Body.String())
				}
				return
			}
			if err != nil || out.Body.String() != clean+warned {
				t.Fatalf("delivery: err=%v body=%q", err, out.Body.String())
			}
			finish()
			if err := writer.Close(t.Context(), nil); err != nil {
				t.Fatal(err)
			}
			actions := readV3TransportActions(t, dir)
			if !slices.ContainsFunc(actions, func(a v3.Action) bool {
				return a.Layer == LayerSSEStream && a.Verdict == config.ActionWarn && a.Phase == "outcome" && a.OutcomeClass == "completed"
			}) {
				t.Fatalf("missing completed finding receipt: %+v", actions)
			}
		})
	}
}

func TestV3RequiredAgentCardAcceptance(t *testing.T) {
	const card = `{"name":"Document helper","description":"Reads documents","skills":[{"id":"read","name":"Read documents","description":"Read a document"}]}`
	for _, surface := range []string{TransportForward, transportInterceptReceipt} {
		t.Run(surface, func(t *testing.T) {
			p, writer, dir, _ := newTestV3HTTPProxy(t, surface, true, v3AppendFault(4, true), func(cfg *config.Config) {
				cfg.FlightRecorder.RequireReceipts = true
				cfg.A2AScanning.Enabled = true
				cfg.A2AScanning.DetectCardDrift = true
			})
			rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
					ContentLength: int64(len(card)), Body: io.NopCloser(strings.NewReader(card)), Request: req,
				}, nil
			})
			p.client = &http.Client{Transport: rt}
			target := "https://api.vendor.example" + agentCardPath
			var handler http.Handler = http.HandlerFunc(p.handleForwardHTTP)
			if surface == transportInterceptReceipt {
				target = "https://api.vendor.example:443" + agentCardPath
				handler = newInterceptHandler(&InterceptContext{
					TargetHost: "api.vendor.example", TargetPort: "443", Config: p.CurrentConfig(),
					Scanner: p.ScannerPtr().Load(), Logger: p.logger, Metrics: p.metrics, Proxy: p,
				}, rt)
			}
			for _, want := range []int{http.StatusForbidden, http.StatusOK} {
				out := &v3SSEFlushFaultRecorder{ResponseRecorder: httptest.NewRecorder()}
				handler.ServeHTTP(out, httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, http.NoBody))
				if out.Code != want {
					t.Fatalf("status=%d want=%d body=%q", out.Code, want, out.Body.String())
				}
				if want == http.StatusForbidden {
					resp := out.Result()
					checkResponseReceiptRefusal(t, resp)
					_ = resp.Body.Close()
				}
			}
			if err := writer.Close(t.Context(), nil); err != nil {
				t.Fatal(err)
			}
			paths, err := filepath.Glob(filepath.Join(dir, "*.receipt-v3.jsonl"))
			if err != nil || len(paths) != 2 {
				t.Fatalf("expected original and recovery stream: %v, %v", paths, err)
			}
			var actions []v3.Action
			for _, path := range paths {
				actions = append(actions, readV3TransportFile(t, path)...)
			}
			if !slices.ContainsFunc(actions, func(a v3.Action) bool {
				return a.Layer == scannerLabelA2ACardDrift && a.Phase == "outcome" && a.OutcomeClass == "completed"
			}) {
				t.Fatal("second request did not confirm first-seen baseline adoption")
			}
		})
	}
}

func TestV3RequiredBufferedResponseFraming(t *testing.T) {
	for _, surface := range []string{TransportForward, transportInterceptReceipt, TransportReverse} {
		t.Run(surface, func(t *testing.T) {
			p, writer, dir, _ := newTestV3HTTPProxy(t, surface, true, nil, func(cfg *config.Config) {
				cfg.FlightRecorder.RequireReceipts = true
				cfg.ResponseScanning.Enabled = true
			})
			status, body := exerciseV3Transport(t, p, surface, v3TransportExercise{responseBody: "ordinary content"}, func() {})
			if status != http.StatusOK || body != "ordinary content" {
				t.Fatalf("response = %d %q", status, body)
			}
			if err := writer.Close(t.Context(), nil); err != nil {
				t.Fatal(err)
			}
			assertHandshakeOutcome(t, dir, boundaryDownstreamDelivery, "completed")
		})
	}
}

func TestV3RequestPolicyReceiptRecordsRefusal(t *testing.T) {
	for _, surface := range []string{TransportForward, TransportReverse} {
		t.Run(surface, func(t *testing.T) {
			p, writer, dir, _ := newTestV3HTTPProxy(t, surface, true, nil)
			emit := p.emitRequestPolicyReceipt
			if surface == TransportReverse {
				rp := &ReverseProxyHandler{owner: p, cfgPtr: p.ConfigPtr()}
				emit = rp.emitRequestPolicyReceipt
			}
			opts := receipt.EmitOpts{
				ActionID: receipt.NewActionID(), Verdict: config.ActionBlock, Layer: blockLayerRequestPolicy,
				Transport: surface, Method: http.MethodPost, Target: "https://api.vendor.example",
			}
			if err := emit(opts); err != nil {
				t.Fatal(err)
			}
			if err := writer.Close(t.Context(), nil); err != nil {
				t.Fatal(err)
			}
			if !slices.ContainsFunc(readV3TransportActions(t, dir), func(a v3.Action) bool {
				return a.ActionID == opts.ActionID && a.EffectBoundary == boundaryUpstreamSend &&
					a.Phase == "decision" && a.Verdict == config.ActionBlock
			}) {
				t.Fatal("missing request policy refusal for the returned action ID")
			}
			opts.ActionID = receipt.NewActionID()
			if err := emit(opts); err == nil || errors.Is(err, errReceiptEmitterUnavailable) {
				t.Fatalf("closed writer returned %v, want v3 write failure", err)
			}
		})
	}
}

type v3SSEFlushFaultRecorder struct {
	*httptest.ResponseRecorder
	flushErr error
	flushes  int
}

func (w *v3SSEFlushFaultRecorder) FlushError() error {
	w.flushes++
	return w.flushErr
}

func TestV3SSEFindingFailedFlushRemainsUnconfirmed(t *testing.T) {
	p, writer, dir, _ := newTestV3HTTPProxy(t, TransportForward, true, nil, func(cfg *config.Config) {
		cfg.FlightRecorder.RequireReceipts = true
		cfg.ResponseScanning.Enabled = true
		cfg.ResponseScanning.Patterns = []config.ResponseScanPattern{{Name: "response marker", Regex: "POLICY_MARKER"}}
		cfg.ResponseScanning.SSEStreaming.Enabled = true
		cfg.ResponseScanning.SSEStreaming.Action = config.ActionWarn
	})
	cfg := p.CurrentConfig()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://api.vendor.example", http.NoBody)
	opts := receipt.EmitOpts{ActionID: receipt.NewActionID(), Verdict: config.ActionAllow, Transport: TransportForward, Method: req.Method, Target: req.URL.String()}
	flushErr := errors.New("downstream connection closed")
	out := &v3SSEFlushFaultRecorder{ResponseRecorder: httptest.NewRecorder(), flushErr: flushErr}
	w, finish := p.startReceiptDelivery(out, req, cfg, opts)
	defer finish()
	w.WriteHeader(http.StatusOK)
	opts.ParentActionID = opts.ActionID
	observations := 0
	err := DispatchSSEScan(req.Context(), strings.NewReader("data: {\"text\":\"POLICY_MARKER\"}\n\n"), w, w.(http.Flusher), p.ScannerPtr().Load(), SSEDispatchOptions{
		GenericSSE: &cfg.ResponseScanning.SSEStreaming,
		Generic:    mcp.GenericSSEScanOptions{DeliverFinding: p.sseFindingDelivery(req.Context(), cfg, opts)},
		OnDelivery: func() { observations++ },
	})
	if !errors.Is(err, flushErr) || out.flushes != 1 || observations < 2 {
		t.Fatalf("stream error = %v, flushes = %d, observations = %d", err, out.flushes, observations)
	}
	pair := []session.HostileFindingKind{session.FindingWording, session.FindingDLPInformational}
	if slices.Contains(finishedSSEFindingKinds(req.Context(), pair, err), session.FindingInspectionIncomplete) {
		t.Fatalf("a client lost during a flush counted as unread: %v", err)
	}
	finish()
	if err := writer.Close(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	actions := readV3TransportActions(t, dir)
	if !slices.ContainsFunc(actions, func(action v3.Action) bool {
		return action.Layer == LayerSSEStream && action.Verdict == config.ActionWarn &&
			action.Phase == "outcome" && action.OutcomeClass == "attempt_unknown"
	}) {
		t.Fatalf("missing unconfirmed SSE warning outcome: %+v", actions)
	}
}

func TestV3ConfirmedAgentCardSignatureReceipt(t *testing.T) {
	for _, tc := range []struct {
		name  string
		fault func(string, string) (v3.StreamFile, error)
	}{
		{name: "confirmed"},
		{name: "unavailable", fault: v3FirstAppendFault(true)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, writer, dir, _ := newTestV3HTTPProxy(t, TransportForward, true, tc.fault)
			cfg := p.CurrentConfig()
			opts := receipt.EmitOpts{
				ActionID: receipt.NewActionID(), Verdict: config.ActionAllow, Transport: TransportForward,
				Method: http.MethodGet, Target: "https://api.vendor.example" + agentCardPath,
			}
			const signerID = "example-signer"
			token, err := p.admitV3CardAcceptance(t.Context(), cfg, opts, mcp.AgentCardScanResult{
				SignatureVerified: true, SignatureKeyID: signerID,
			})
			if tc.fault != nil {
				if err == nil {
					t.Fatal("accepted an Agent Card signature without its required receipt")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := token.Refuse(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := writer.Close(t.Context(), nil); err != nil {
				t.Fatal(err)
			}
			actions := readV3TransportActions(t, dir)
			if len(actions) != 2 || actions[1].Layer != scannerLabelA2ACardSignature ||
				actions[1].Phase != "outcome" || actions[1].OutcomeClass != "not_released" {
				t.Fatalf("expected only the signature receipt pair, got %+v", actions)
			}
		})
	}
}

func TestV3SSEPlainFlusherLeavesDeliveryUnknown(t *testing.T) {
	p, writer, dir, _ := newTestV3HTTPProxy(t, TransportForward, true, nil, func(cfg *config.Config) {
		cfg.ResponseScanning.Enabled = true
		cfg.ResponseScanning.Patterns = []config.ResponseScanPattern{{Name: "response marker", Regex: "POLICY_MARKER"}}
		cfg.ResponseScanning.SSEStreaming.Enabled = true
		cfg.ResponseScanning.SSEStreaming.Action = config.ActionWarn
	})
	cfg := p.CurrentConfig()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://api.vendor.example", http.NoBody)
	opts := receipt.EmitOpts{ActionID: receipt.NewActionID(), Verdict: config.ActionAllow, Transport: TransportForward, Method: req.Method, Target: req.URL.String()}
	out := httptest.NewRecorder()
	const body = "data: {\"text\":\"POLICY_MARKER\"}\n\n"
	out.Header().Set("Content-Length", strconv.Itoa(len(body)))
	out.Header().Set("Content-Type", "text/event-stream")
	w, finish := p.startReceiptDelivery(out, req, cfg, opts)
	err := DispatchSSEScan(req.Context(), strings.NewReader(body), w, w.(http.Flusher), p.ScannerPtr().Load(), SSEDispatchOptions{
		GenericSSE: &cfg.ResponseScanning.SSEStreaming,
		Generic:    mcp.GenericSSEScanOptions{DeliverFinding: p.sseFindingDelivery(req.Context(), cfg, opts)},
		OnDelivery: func() {},
	})
	if err != nil || !out.Flushed {
		t.Fatalf("SSE delivery: flushed=%v err=%v", out.Flushed, err)
	}
	finish()
	if err := writer.Close(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	warnings := 0
	for _, action := range readV3TransportActions(t, dir) {
		if action.Phase != "outcome" || action.EffectBoundary != boundaryDownstreamDelivery {
			continue
		}
		if action.Layer == LayerSSEStream {
			warnings++
		}
		if action.OutcomeClass != "attempt_unknown" {
			t.Errorf("unobservable delivery recorded as %q at %q", action.OutcomeClass, action.Layer)
		}
	}
	if warnings != 1 {
		t.Fatalf("warning delivery outcomes = %d, want 1", warnings)
	}
}

func TestV3PlainFlusherNonSSELeavesDeliveryUnknown(t *testing.T) {
	p, writer, dir, _ := newTestV3HTTPProxy(t, TransportForward, true, nil)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://api.vendor.example", http.NoBody)
	opts := receipt.EmitOpts{ActionID: receipt.NewActionID(), Verdict: config.ActionAllow, Transport: TransportForward, Method: req.Method, Target: req.URL.String()}
	out := httptest.NewRecorder()
	out.Header().Set("Content-Type", "application/json")
	out.Header().Set("Content-Length", "2")
	w, finish := p.startReceiptDelivery(out, req, p.CurrentConfig(), opts)
	if _, err := io.WriteString(w, "{}"); err != nil {
		t.Fatal(err)
	}
	finish()
	if !out.Flushed {
		t.Fatal("expected a flush")
	}
	if err := writer.Close(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	assertHandshakeOutcome(t, dir, boundaryDownstreamDelivery, "attempt_unknown")
}

func TestV3SignedCardAcceptanceIndependentOfDelivery(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	card := e2eSignedCard(t, priv, false)
	for _, surface := range []string{TransportForward, transportInterceptReceipt} {
		for _, tc := range []struct {
			name            string
			required, block bool
			status          int
		}{
			{"required", true, false, http.StatusOK},
			{"optional", false, false, http.StatusOK},
			{"post-card block", true, true, http.StatusOK},
			{"upstream 404", true, false, http.StatusNotFound},
		} {
			t.Run(surface+"/"+tc.name, func(t *testing.T) {
				p, writer, dir, _ := newTestV3HTTPProxy(t, surface, tc.required, nil, func(cfg *config.Config) {
					cfg.FlightRecorder.RequireReceipts = tc.required
					cfg.A2AScanning.Enabled = true
					cfg.A2AScanning.DetectCardDrift = true
					cfg.A2AScanning.ScanAgentCards = false
					cfg.A2AScanning.TrustedAgentCardKeys = []config.A2ATrustedCardKey{{KeyID: "k1", PublicKey: signing.EncodePublicKey(pub), AllowedOrigins: []string{"https://api.vendor.example"}}}
					if tc.block {
						cfg.ResponseScanning.Enabled = true
						cfg.ResponseScanning.Action = config.ActionBlock
						cfg.ResponseScanning.Patterns = []config.ResponseScanPattern{{Name: "card marker", Regex: "Vendor Agent"}}
					}
				})
				rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: tc.status, Header: http.Header{"Content-Type": {"application/json"}, "Content-Length": {strconv.Itoa(len(card))}}, ContentLength: int64(len(card)), Body: io.NopCloser(bytes.NewReader(card)), Request: req}, nil
				})
				p.client = &http.Client{Transport: rt}
				handler := http.Handler(http.HandlerFunc(p.handleForwardHTTP))
				if surface == transportInterceptReceipt {
					handler = newInterceptHandler(&InterceptContext{TargetHost: "api.vendor.example", TargetPort: "443", Config: p.CurrentConfig(), Scanner: p.ScannerPtr().Load(), Logger: p.logger, Metrics: p.metrics, Proxy: p}, rt)
				}
				out := &v3SSEFlushFaultRecorder{ResponseRecorder: httptest.NewRecorder()}
				handler.ServeHTTP(out, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://api.vendor.example"+agentCardPath, http.NoBody))
				wantStatus := tc.status
				if tc.block {
					wantStatus = http.StatusForbidden
				}
				if out.Code != wantStatus {
					t.Fatalf("status = %d, want %d (%s)", out.Code, wantStatus, out.Body.String())
				}
				if !tc.block && !bytes.Equal(out.Body.Bytes(), card) {
					t.Fatalf("delivered body = %q, want signed card", out.Body.Bytes())
				}
				if err := writer.Close(t.Context(), nil); err != nil {
					t.Fatal(err)
				}
				counts := make(map[string]int)
				primaryCompleted, deliveryRefused := false, false
				for _, action := range readV3TransportActions(t, dir) {
					if action.Phase == "decision" && action.EffectBoundary == boundaryDownstreamDelivery && action.Layer == responseScanLayer && action.Verdict == config.ActionBlock && action.EffectRelation == "not_attempted" {
						deliveryRefused = true
					}
					if action.Phase == "outcome" && action.EffectBoundary == boundaryDownstreamDelivery && action.Layer == "" {
						primaryCompleted = action.OutcomeClass == "completed"
					}
					if action.Phase == "outcome" && (action.Layer == scannerLabelA2ACardSignature || action.Layer == scannerLabelA2ACardDrift) {
						counts[action.Layer]++
						if action.OutcomeClass != "completed" {
							t.Errorf("%s outcome = %q, want completed", action.Layer, action.OutcomeClass)
						}
					}
				}
				if tc.block && !deliveryRefused {
					t.Error("missing downstream delivery refusal")
				}
				if !tc.block && !primaryCompleted {
					t.Error("missing completed primary delivery")
				}
				if counts[scannerLabelA2ACardSignature] != 1 || counts[scannerLabelA2ACardDrift] != 1 {
					t.Fatalf("card outcomes = %v, want one for each check", counts)
				}
			})
		}
	}
}

func TestV3InterceptCleanSSEFlushFailureLeavesDeliveryUnknown(t *testing.T) {
	p, writer, dir, _ := newTestV3HTTPProxy(t, transportInterceptReceipt, true, nil, func(cfg *config.Config) {
		cfg.FlightRecorder.RequireReceipts = true
		cfg.ResponseScanning.Enabled = true
		cfg.ResponseScanning.SSEStreaming.Enabled = true
	})
	const event = "data: {\"text\":\"hello\"}\n\n"
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode:    http.StatusOK,
			Header:        http.Header{"Content-Type": {"text/event-stream"}, "Content-Length": {strconv.Itoa(len(event))}},
			ContentLength: int64(len(event)), Body: io.NopCloser(strings.NewReader(event)), Request: req,
		}, nil
	})
	handler := newInterceptHandler(&InterceptContext{TargetHost: "api.vendor.example", TargetPort: "443", Config: p.CurrentConfig(), Scanner: p.ScannerPtr().Load(), Logger: p.logger, Metrics: p.metrics, Proxy: p}, rt)
	out := &v3FirstSSEFlushFault{ResponseRecorder: httptest.NewRecorder()}
	handler.ServeHTTP(out, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://api.vendor.example/sse", http.NoBody))
	if out.flushes == 0 || out.Body.String() != event {
		t.Fatalf("expected an attempted event flush, got %d flushes and %q", out.flushes, out.Body.String())
	}
	if err := writer.Close(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	assertHandshakeOutcome(t, dir, boundaryDownstreamDelivery, "attempt_unknown")
}

type v3FirstSSEFlushFault struct {
	*httptest.ResponseRecorder
	flushes int
}

func (w *v3FirstSSEFlushFault) Flush() { _ = w.FlushError() }

func (w *v3FirstSSEFlushFault) FlushError() error {
	w.flushes++
	if w.flushes == 1 {
		return io.ErrClosedPipe
	}
	return nil
}

func TestV3FetchUpstreamErrorReceiptHeader(t *testing.T) {
	for _, tc := range []struct {
		name      string
		required  bool
		bodyError bool
	}{
		{name: "required/body_read_error", required: true, bodyError: true},
		{name: "required/roundtrip_error", required: true, bodyError: false},
		{name: "best_effort/body_read_error", required: false, bodyError: true},
		{name: "best_effort/roundtrip_error", required: false, bodyError: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, writer, dir, keys := newTestV3HTTPProxy(t, TransportFetch, tc.required, nil)
			p.client.Transport = fetchReceiptTransport{
				base: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
					if !tc.bodyError {
						return nil, errors.New("upstream dial failed")
					}
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": {"text/plain"}},
						Body:       io.NopCloser(v3BodyErrReader{err: errors.New("upstream body read failed")}),
						Request:    req,
					}, nil
				}),
			}
			rec := httptest.NewRecorder()
			p.handleFetch(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/fetch?url=https://api.vendor.example/content", http.NoBody))
			if rec.Code != http.StatusBadGateway {
				t.Fatalf("status = %d, want %d, body = %q", rec.Code, http.StatusBadGateway, rec.Body.String())
			}
			resp := rec.Result()
			defer func() { _ = resp.Body.Close() }()
			gotHeader := resp.Header.Get(blockreason.HeaderRecordedReceipt)
			if err := writer.Close(t.Context(), nil); err != nil {
				t.Fatal(err)
			}
			result, err := v3.VerifyPaths(t.Context(), []string{dir}, v3.Options{Directory: true, Keys: keys})
			if err != nil || result.Verdict != "VALID" {
				t.Fatalf("verification: %+v (%v)", result, err)
			}
			if !tc.required {
				if gotHeader != "" {
					t.Fatalf("best-effort 502 %s = %q, want empty", blockreason.HeaderRecordedReceipt, gotHeader)
				}
				return
			}
			var admissionID string
			for _, action := range readV3TransportActions(t, dir) {
				if action.Phase == "intent" && action.EffectBoundary == boundaryUpstreamSend {
					admissionID = action.ActionID
				}
			}
			if admissionID == "" || gotHeader != admissionID {
				t.Fatalf("required 502 %s = %q, want upstream admission %q", blockreason.HeaderRecordedReceipt, gotHeader, admissionID)
			}
		})
	}
}

type v3BodyErrReader struct{ err error }

func (r v3BodyErrReader) Read([]byte) (int, error) { return 0, r.err }
