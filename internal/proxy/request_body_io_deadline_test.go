// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func TestScanRequestBodyBlockingDeadline(t *testing.T) {
	t.Run("blocked read is interrupted", func(t *testing.T) {
		reader, peer := net.Pipe()
		defer func() { _ = reader.Close(); _ = peer.Close() }()
		done := make(chan BodyScanResult, 1)
		go func() {
			body, result := scanRequestBodyWithin(t.Context(), BodyScanRequest{Body: reader, MaxBytes: 1024}, 50*time.Millisecond)
			if body != nil {
				t.Error("refusal returned replay")
			}
			done <- result
		}()
		select {
		case result := <-done:
			if result.ScanError != errRequestScanTimeout.Error() || !result.observed.incomplete {
				t.Fatalf("unexpected result: %+v", result)
			}
		case <-time.After(testwait.Deadline(500 * time.Millisecond)):
			_ = peer.Close()
			<-done
			t.Fatal("inspection deadline did not interrupt blocked body read")
		}
	})
}

const bodyIOTimeout = 200 * time.Millisecond

// One accepted socket is one intercepted tunnel: reconnecting cannot make the
// keep-alive and sibling-stream controls pass accidentally.
func bodyDeadlineTunnel(t *testing.T, protocol string, controlGate <-chan struct{}, controlEntered chan<- struct{}) (*tls.Conn, *atomic.Int32, <-chan struct{}, *auditLogBuffer) {
	t.Helper()
	cache, roots, cfg, _, _, metrics := testInterceptSetup(t)
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.MaxBodyBytes = 1024
	// This fixture tests transport deadlines, not opt-in language rules.
	cfg.PromptInjectionDetection.Enabled = new(false)
	cfg.ResponseScanning.Patterns = nil
	cfg.DLP.ScanEnv = false
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	logs := &auditLogBuffer{}
	logger, err := audit.NewWithStream("json", "stdout", "", true, true, logs)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(logger.Close)
	var calls atomic.Int32
	rt := forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
		call := calls.Add(1)
		if controlEntered != nil && call == 1 {
			close(controlEntered)
		}
		if controlGate != nil && r.URL.Path == "/control" {
			select {
			case <-controlGate:
			case <-r.Context().Done():
				return nil, r.Context().Err()
			}
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/plain"}}, Body: io.NopCloser(strings.NewReader("ordinary response")), Request: r}, nil
	})
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	oldTimeout := requestBodyScanDuration
	requestBodyScanDuration = bodyIOTimeout
	t.Cleanup(func() { requestBodyScanDuration = oldTimeout })
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = interceptTunnel(ctx, conn, &InterceptContext{TargetHost: "api.vendor.example", TargetPort: "443", ClientIP: "192.0.2.1", RequestID: "body-io-deadline", Config: cfg, Scanner: sc, CertCache: cache, Logger: logger, Metrics: metrics, UpstreamRT: rt})
	}()
	raw, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		cancel()
		_ = ln.Close()
		t.Fatal(err)
	}
	client := tls.Client(raw, &tls.Config{RootCAs: roots, ServerName: "api.vendor.example", NextProtos: []string{protocol}, MinVersion: tls.VersionTLS12})
	t.Cleanup(func() {
		_ = raw.Close()
		cancel()
		_ = ln.Close()
		select {
		case <-done:
		case <-time.After(testwait.Deadline(2 * time.Second)):
			t.Error("intercept tunnel or handler did not exit")
		}
	})
	if err := client.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := client.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	if client.ConnectionState().NegotiatedProtocol != protocol {
		t.Fatal("wrong ALPN")
	}
	return client, &calls, done, logs
}

func checkBodyDeadlineResponse(t *testing.T, resp *http.Response, status int) {
	t.Helper()
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || resp.StatusCode != status {
		t.Fatalf("status=%d body=%q err=%v", resp.StatusCode, body, err)
	}
	if status == http.StatusServiceUnavailable && !strings.Contains(string(body), errRequestScanTimeout.Error()) {
		t.Fatalf("timeout reason missing: %s", body)
	}
}

func TestInterceptBodyDeadlineSocket(t *testing.T) {
	for _, protocol := range []string{"http/1.1", "h2"} {
		t.Run(protocol, func(t *testing.T) {
			gate := make(chan struct{})
			defer func() {
				select {
				case <-gate:
				default:
					close(gate)
				}
			}()
			entered := make(chan struct{})
			conn, calls, done, _ := bodyDeadlineTunnel(t, protocol, gate, entered)
			started := time.Now()
			if protocol == "http/1.1" {
				_, err := io.WriteString(conn, "POST /ordinary HTTP/1.1\r\nHost: api.vendor.example\r\nContent-Type: text/plain\r\nContent-Length: 1024\r\n\r\nabc")
				if err != nil {
					t.Fatal(err)
				}
				resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
				if err != nil {
					t.Fatal(err)
				}
				checkBodyDeadlineResponse(t, resp, http.StatusServiceUnavailable)
				if elapsed := time.Since(started); elapsed >= time.Second {
					t.Fatalf("refusal took %s", elapsed)
				}
				select {
				case <-done:
				case <-time.After(testwait.Deadline(time.Second)):
					t.Fatal("HTTP/1.1 timeout left tunnel running")
				}
			} else {
				cc := bodyDeadlineHTTP2Transport(conn)
				defer cc.CloseIdleConnections()
				// A concurrent stream must survive the stalled stream's read deadline.
				normal, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://api.vendor.example/control", strings.NewReader("ordinary body"))
				if err != nil {
					t.Fatal(err)
				}
				normal.Header.Set("Content-Type", "text/plain")
				controlDone := make(chan error, 1)
				go func() {
					resp, requestErr := cc.RoundTrip(normal)
					if requestErr == nil {
						checkBodyDeadlineResponse(t, resp, http.StatusOK)
					}
					controlDone <- requestErr
				}()
				select {
				case <-entered:
				case <-time.After(testwait.Deadline(time.Second)):
					t.Fatal("control stream did not reach upstream")
				}
				started = time.Now()
				reader, writer := io.Pipe()
				defer func() { _ = reader.Close(); _ = writer.Close() }()
				req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://api.vendor.example/ordinary", reader)
				if err != nil {
					t.Fatal(err)
				}
				req.ContentLength = 1024
				req.Header.Set("Content-Type", "text/plain")
				sent := make(chan struct{})
				go func() { _, _ = io.WriteString(writer, "abc"); close(sent) }()
				result := make(chan struct{}, 1)
				failures := make(chan error, 1)
				go func() {
					resp, requestErr := cc.RoundTrip(req)
					if requestErr != nil {
						failures <- requestErr
					} else {
						checkBodyDeadlineResponse(t, resp, http.StatusServiceUnavailable)
						result <- struct{}{}
					}
				}()
				select {
				case <-sent:
				case <-time.After(testwait.Deadline(time.Second)):
					t.Fatal("partial body never sent")
				}
				select {
				case <-result:
				case err := <-failures:
					t.Fatal(err)
				case <-time.After(testwait.Deadline(time.Second)):
					t.Fatal("HTTP/2 body read remained blocked")
				}
				if elapsed := time.Since(started); elapsed >= time.Second {
					t.Fatalf("refusal took %s", elapsed)
				}
				if calls.Load() != 1 {
					t.Fatalf("upstream calls=%d, want active control only", calls.Load())
				}
				close(gate)
				select {
				case err := <-controlDone:
					if err != nil {
						t.Fatal(err)
					}
				case <-time.After(testwait.Deadline(time.Second)):
					t.Fatal("sibling HTTP/2 stream did not finish")
				}
				if calls.Load() != 1 {
					t.Fatalf("upstream calls=%d, want control only", calls.Load())
				}
				// Also prove the connection remains usable after the timeout.
				again, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://api.vendor.example/control", strings.NewReader("ordinary body"))
				if err != nil {
					t.Fatal(err)
				}
				again.Header.Set("Content-Type", "text/plain")
				resp, err := cc.RoundTrip(again)
				if err != nil {
					t.Fatal(err)
				}
				checkBodyDeadlineResponse(t, resp, http.StatusOK)
			}
			expected := int32(0)
			if protocol == "h2" {
				expected = 2
			}
			if calls.Load() != expected {
				t.Fatalf("upstream calls=%d want=%d", calls.Load(), expected)
			}
		})
	}
}

func TestInterceptBodyDeadlineKeepAlive(t *testing.T) {
	for _, protocol := range []string{"http/1.1", "h2"} {
		t.Run(protocol, func(t *testing.T) {
			conn, calls, _, _ := bodyDeadlineTunnel(t, protocol, nil, nil)
			var cc *http.Transport
			if protocol == "h2" {
				cc = bodyDeadlineHTTP2Transport(conn)
				defer cc.CloseIdleConnections()
			}
			buffered := bufio.NewReader(conn)
			for i := 0; i < 2; i++ {
				if i != 0 {
					timer := time.NewTimer(2 * bodyIOTimeout)
					<-timer.C
				}
				req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://api.vendor.example/control", strings.NewReader("ordinary body"))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Content-Type", "text/plain")
				var resp *http.Response
				if cc != nil {
					resp, err = cc.RoundTrip(req)
					if err == nil {
						defer func() { _ = resp.Body.Close() }()
					}
				} else {
					err = req.Write(conn)
					if err == nil {
						resp, err = http.ReadResponse(buffered, req)
						if err == nil {
							defer func() { _ = resp.Body.Close() }()
						}
					}
				}
				if err != nil {
					t.Fatal(err)
				}
				checkBodyDeadlineResponse(t, resp, http.StatusOK)
			}
			if calls.Load() != 2 {
				t.Fatalf("upstream calls=%d", calls.Load())
			}
		})
	}
}

func TestInterceptBodyDeadlineClientCancel(t *testing.T) {
	t.Run("disconnect before inspection timeout", func(t *testing.T) {
		conn, calls, done, logs := bodyDeadlineTunnel(t, "http/1.1", nil, nil)
		_, err := io.WriteString(conn, "POST /ordinary HTTP/1.1\r\nHost: api.vendor.example\r\nContent-Type: text/plain\r\nContent-Length: 1024\r\n\r\nabc")
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.Close()
		select {
		case <-done:
		case <-time.After(testwait.Deadline(time.Second)):
			t.Fatal("client cancellation did not stop handler")
		}
		if calls.Load() != 0 || strings.Contains(logs.String(), errRequestScanTimeout.Error()) || !strings.Contains(logs.String(), "request_canceled") {
			t.Fatalf("calls=%d logs=%s", calls.Load(), logs.String())
		}
	})
}

func TestRequestDeadlineSocketParity(t *testing.T) {
	for _, kind := range []string{"forward", "reverse"} {
		t.Run(kind, func(t *testing.T) {
			oldTimeout := requestBodyScanDuration
			requestBodyScanDuration = bodyIOTimeout
			t.Cleanup(func() { requestBodyScanDuration = oldTimeout })
			cfg := testScannerConfig()
			cfg.DLP.ScanEnv = false
			cfg.DNS.HostOverrides = map[string][]string{"api.vendor.example": {"93.184.216.34"}}
			logger, _ := newCancelAuditLogger(t)
			var calls atomic.Int32
			var handler http.Handler
			if kind == "reverse" {
				rp, _, _ := newReverseParityHarnessWithLogger(t, cfg, logger, func(http.ResponseWriter, *http.Request) { calls.Add(1) })
				handler = rp
			} else {
				p := newTestProxyWithConfig(t, cfg)
				p.client = &http.Client{Transport: forwardBoundaryRoundTripper(func(*http.Request) (*http.Response, error) { calls.Add(1); return nil, io.ErrUnexpectedEOF })}
				handler = http.HandlerFunc(p.handleForwardHTTP)
			}
			exited := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(exited)
				handler.ServeHTTP(w, r)
			}))
			defer server.Close()
			conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", server.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			_, err = io.WriteString(conn, "POST http://api.vendor.example/ordinary HTTP/1.1\r\nHost: api.vendor.example\r\nContent-Type: text/plain\r\nContent-Length: 1024\r\n\r\nabc")
			if err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			checkBodyDeadlineResponse(t, resp, http.StatusServiceUnavailable)
			select {
			case <-exited:
			case <-time.After(testwait.Deadline(time.Second)):
				t.Fatal("handler did not exit")
			}
			if calls.Load() != 0 {
				t.Fatalf("upstream calls=%d", calls.Load())
			}
		})
	}
}

type bodyDeadlineWriter struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
	failures  []error
}

func (w *bodyDeadlineWriter) SetReadDeadline(deadline time.Time) error {
	w.deadlines = append(w.deadlines, deadline)
	if len(w.failures) < len(w.deadlines) {
		return nil
	}
	return w.failures[len(w.deadlines)-1]
}

type bodyDeadlineErrorReader struct{ err error }

func (r bodyDeadlineErrorReader) Read([]byte) (int, error) { return 0, r.err }

func TestRequestDeadlineReadBoundary(t *testing.T) {
	sentinel := errors.New("deadline hook failed")
	for _, tc := range []struct {
		name     string
		reader   io.Reader
		failures []error
		cause    error
		want     error
		calls    int
	}{
		{name: "success clears deadline", reader: strings.NewReader("ordinary"), calls: 1},
		{name: "size limit retains deadline", reader: strings.NewReader(strings.Repeat("a", 1026)), calls: 0},
		{name: "unsupported recorder", reader: strings.NewReader("ordinary"), failures: []error{http.ErrNotSupported}, calls: 1},
		{name: "cannot clear", reader: strings.NewReader("ordinary"), failures: []error{sentinel}, want: sentinel, calls: 1},
		{name: "inspection expired", reader: bodyDeadlineErrorReader{os.ErrDeadlineExceeded}, cause: errRequestScanTimeout, want: errRequestScanTimeout, calls: 1},
		{name: "caller deadline expired", reader: bodyDeadlineErrorReader{os.ErrDeadlineExceeded}, cause: context.DeadlineExceeded, want: context.DeadlineExceeded, calls: 1},
		{name: "server deadline expired", reader: bodyDeadlineErrorReader{os.ErrDeadlineExceeded}, want: os.ErrDeadlineExceeded, calls: 0},
		{name: "ordinary read failure", reader: bodyDeadlineErrorReader{io.ErrUnexpectedEOF}, want: io.ErrUnexpectedEOF, calls: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writer := &bodyDeadlineWriter{ResponseRecorder: httptest.NewRecorder(), failures: tc.failures}
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			if tc.cause != nil {
				cancel(tc.cause)
			}
			_, _, err := readRequestBody(ctx, BodyScanRequest{Body: tc.reader, MaxBytes: 1024, responseWriter: writer, http1Body: true})
			if !errors.Is(err, tc.want) || len(writer.deadlines) != tc.calls {
				t.Fatalf("err=%v deadlines=%v", err, writer.deadlines)
			}
			if tc.calls == 1 && writer.deadlines[0].IsZero() != (tc.cause == nil) {
				t.Fatalf("unexpected deadline %v", writer.deadlines[0])
			}
		})
	}
}

func bodyDeadlineHTTP2Transport(conn *tls.Conn) *http.Transport {
	var dialed atomic.Bool
	return &http.Transport{
		ForceAttemptHTTP2: true,
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			if dialed.Swap(true) {
				return nil, errors.New("test must reuse the same tunnel")
			}
			return conn, nil
		},
	}
}

func TestInterceptBodyDeadlineUnreadCleanup(t *testing.T) {
	for _, tc := range []struct{ name, headers, body string }{
		{"size refusal", "Content-Length: 1026\r\n", strings.Repeat("a", 1025)},
		{"encoding refusal", "Content-Length: 1024\r\nContent-Encoding: br\r\n", "abc"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, calls, done, _ := bodyDeadlineTunnel(t, "http/1.1", nil, nil)
			if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			_, err := io.WriteString(conn, "POST /ordinary HTTP/1.1\r\nHost: api.vendor.example\r\nContent-Type: text/plain\r\n"+tc.headers+"\r\n"+tc.body)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			checkBodyDeadlineResponse(t, resp, http.StatusForbidden)
			select {
			case <-done:
			case <-time.After(testwait.Deadline(time.Second)):
				t.Fatal("unread body left tunnel running")
			}
			if calls.Load() != 0 {
				t.Fatalf("upstream calls=%d", calls.Load())
			}
		})
	}
}

func TestRequestDeadlinePreservesServerTimeout(t *testing.T) {
	t.Run("unread refusal retains native deadline", func(t *testing.T) {
		for _, encoding := range []string{"", "br"} {
			t.Run("encoding="+encoding, func(t *testing.T) {
				observed := make(chan struct{}, 1)
				server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					conn := r.Context().Value(bodyDeadlineConnKey{}).(*bodyDeadlineRecordingConn)
					before := conn.readDeadline()
					conn.watching.Store(true)
					body, got := scanRequestBodyWithin(r.Context(), BodyScanRequest{Body: r.Body, ContentEncoding: r.Header.Get("Content-Encoding"), MaxBytes: 1024, responseWriter: w, http1Body: true}, time.Second)
					if before.IsZero() || conn.extended.Load() {
						t.Errorf("native deadline extended: before=%v after=%v", before, conn.readDeadline())
					}
					observed <- struct{}{}
					if body != nil || got.Clean {
						t.Error("unread refusal returned replay or clean result")
					}
					w.WriteHeader(requestBodyRefusalStatus(got))
				}))
				server.Config.ReadTimeout = 50 * time.Millisecond
				server.Config.ConnContext = func(ctx context.Context, conn net.Conn) context.Context {
					return context.WithValue(ctx, bodyDeadlineConnKey{}, conn)
				}
				server.Listener = bodyDeadlineRecordingListener{server.Listener}
				server.Start()
				defer server.Close()
				conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", server.Listener.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = conn.Close() }()
				if err := conn.SetDeadline(time.Now().Add(testwait.Deadline(2 * time.Second))); err != nil {
					t.Fatal(err)
				}
				if _, err := fmt.Fprintf(conn, "POST / HTTP/1.1\r\nHost: api.vendor.example\r\nContent-Length: 65536\r\nContent-Encoding: %s\r\n\r\n%s", encoding, strings.Repeat("a", 2048)); err != nil {
					t.Fatal(err)
				}
				resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
				if err != nil {
					t.Fatal(err)
				}
				checkBodyDeadlineResponse(t, resp, http.StatusForbidden)
				<-observed
			})
		}
	})
	t.Run("native read deadline is earlier", func(t *testing.T) {
		result := make(chan BodyScanResult, 1)
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, got := scanRequestBodyWithin(r.Context(), BodyScanRequest{Body: r.Body, MaxBytes: 1024, responseWriter: w, http1Body: true}, 500*time.Millisecond)
			result <- got
			w.WriteHeader(requestBodyRefusalStatus(got))
		}))
		server.Config.ReadTimeout = 50 * time.Millisecond
		server.Start()
		defer server.Close()
		conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", server.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		_, err = io.WriteString(conn, "POST / HTTP/1.1\r\nHost: api.vendor.example\r\nContent-Length: 1024\r\n\r\nabc")
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		got := <-result
		if elapsed := time.Since(started); elapsed >= 250*time.Millisecond || got.ScanError == errRequestScanTimeout.Error() {
			t.Fatalf("native deadline extended: elapsed=%s result=%+v", elapsed, got)
		}
	})
}

type bodyDeadlineConnKey struct{}

type bodyDeadlineRecordingListener struct{ net.Listener }

func (l bodyDeadlineRecordingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &bodyDeadlineRecordingConn{Conn: conn}, nil
}

type bodyDeadlineRecordingConn struct {
	net.Conn
	mu       sync.Mutex
	deadline time.Time
	extended atomic.Bool
	watching atomic.Bool
}

func (c *bodyDeadlineRecordingConn) SetReadDeadline(deadline time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.watching.Load() && !c.deadline.IsZero() && deadline.After(c.deadline) && deadline.After(time.Now()) {
		c.extended.Store(true)
	}
	c.deadline = deadline
	return c.Conn.SetReadDeadline(deadline)
}

func (c *bodyDeadlineRecordingConn) readDeadline() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.deadline
}

type bodyDeadlineJoinConn struct {
	net.Conn
	started  chan struct{}
	returned chan struct{}
	release  <-chan struct{}
}

func (c *bodyDeadlineJoinConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	close(c.returned)
	return n, err
}

func (c *bodyDeadlineJoinConn) SetReadDeadline(deadline time.Time) error {
	err := c.Conn.SetReadDeadline(deadline)
	if !deadline.IsZero() {
		close(c.started)
		<-c.release
	}
	return err
}

func TestRequestDeadlineJoinsInterrupt(t *testing.T) {
	t.Run("reader returns before interrupt callback", func(t *testing.T) {
		reader, peer := net.Pipe()
		release := make(chan struct{})
		body := &bodyDeadlineJoinConn{Conn: reader, started: make(chan struct{}), returned: make(chan struct{}), release: release}
		done := make(chan struct{})
		var result BodyScanResult
		go func() {
			_, result = scanRequestBodyWithin(t.Context(), BodyScanRequest{Body: body, MaxBytes: 1024}, 50*time.Millisecond)
			close(done)
		}()
		t.Cleanup(func() {
			select {
			case <-release:
			default:
				close(release)
			}
			_ = reader.Close()
			_ = peer.Close()
			select {
			case <-done:
			case <-time.After(testwait.Deadline(time.Second)):
				t.Error("scan did not exit")
			}
		})
		for _, event := range []<-chan struct{}{body.started, body.returned} {
			select {
			case <-event:
			case <-time.After(testwait.Deadline(time.Second)):
				t.Fatal("interrupt did not unblock reader")
			}
		}
		select {
		case <-done:
			t.Fatal("scan returned with interrupt callback still running")
		case <-time.After(20 * time.Millisecond):
		}
		close(release)
		select {
		case <-done:
		case <-time.After(testwait.Deadline(time.Second)):
			t.Fatal("scan did not join interrupt")
		}
		if result.ScanError != errRequestScanTimeout.Error() {
			t.Fatalf("unexpected result: %+v", result)
		}
	})
}

// A body one byte over the limit is finished as well as refused. net/http then
// watches the socket for a disconnect, so the refusal must not expire that read
// and make a connected client look canceled.
func TestRequestDeadlineFinishedOversizeBody(t *testing.T) {
	for _, tc := range []struct {
		name   string
		size   int
		reused bool
	}{
		{"finished at the limit check", 1025, true},
		{"unread remainder", 1026, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			canceled := make(chan bool, 2)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, got := scanRequestBodyWithin(r.Context(), BodyScanRequest{Body: r.Body, MaxBytes: 1024, responseWriter: w, http1Body: true}, 10*time.Second)
				select {
				case <-r.Context().Done():
					canceled <- true
				case <-time.After(100 * time.Millisecond):
					canceled <- false
				}
				w.WriteHeader(requestBodyRefusalStatus(got))
			}))
			defer server.Close()
			conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", server.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			if err := conn.SetDeadline(time.Now().Add(testwait.Deadline(2 * time.Second))); err != nil {
				t.Fatal(err)
			}
			reader := bufio.NewReader(conn)
			for range 2 {
				if _, err := fmt.Fprintf(conn, "POST / HTTP/1.1\r\nHost: api.vendor.example\r\nContent-Length: %d\r\n\r\n%s", tc.size, strings.Repeat("a", tc.size)); err != nil {
					t.Fatal(err)
				}
				resp, err := http.ReadResponse(reader, nil)
				if err != nil {
					t.Fatal(err)
				}
				_ = resp.Body.Close()
				if <-canceled {
					t.Fatal("refusal canceled a connected client's request")
				}
				if resp.StatusCode != http.StatusForbidden || resp.Close == tc.reused {
					t.Fatalf("status=%d close=%t", resp.StatusCode, resp.Close)
				}
				if !tc.reused {
					return
				}
			}
		})
	}
}

// The submit profile's total request timeout can end the read before the
// inspection deadline. The refusal must name that limit, as it does when the
// same timeout expires during the scan.
func TestRequestDeadlineNamesSubmitTimeout(t *testing.T) {
	var calls atomic.Int32
	upstream := newIPv4Server(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	defer upstream.Close()
	cfg, upstreamURL := submitProfileTestConfig(upstream.URL)
	cfg.ReverseProxy.RequestTimeoutSeconds = 1
	server := submitProfileReverseProxy(t, cfg, upstreamURL)
	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(testwait.Deadline(3 * time.Second))); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, "POST /v1/batch HTTP/1.1\r\nHost: api.vendor.example\r\nContent-Type: application/json\r\nContent-Length: 1024\r\n\r\n{"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), context.DeadlineExceeded.Error()) || strings.Contains(string(body), errRequestScanTimeout.Error()) {
		t.Fatalf("status=%d body=%s err=%v", resp.StatusCode, body, err)
	}
	if calls.Load() != 0 {
		t.Fatalf("upstream calls=%d", calls.Load())
	}
}

func TestInterceptHTTP1BodyTimeoutLogsNotCanceled(t *testing.T) {
	for _, tc := range []struct {
		name, headers, body string
		status              int
	}{
		{"inspection timeout", "Content-Length: 1024\r\n", "abc", http.StatusServiceUnavailable},
		{"oversize cleanup timeout", "Content-Length: 65536\r\n", strings.Repeat("a", 2048), http.StatusForbidden},
		{"encoding cleanup timeout", "Content-Length: 65536\r\nContent-Encoding: br\r\n", "abc", http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, calls, done, logs := bodyDeadlineTunnel(t, "http/1.1", nil, nil)
			if _, err := io.WriteString(client, "POST /stalled HTTP/1.1\r\nHost: api.vendor.example\r\nContent-Type: text/plain\r\n"+tc.headers+"\r\n"+tc.body); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(client), nil)
			if err != nil {
				t.Fatal(err)
			}
			checkBodyDeadlineResponse(t, resp, tc.status)
			_ = client.Close()
			select {
			case <-done:
			case <-time.After(testwait.Deadline(2 * time.Second)):
				t.Fatal("intercept tunnel did not finish after timeout refusal")
			}
			if calls.Load() != 0 {
				t.Fatalf("upstream calls=%d, want 0", calls.Load())
			}

			foundTiming := false
			for line := range strings.SplitSeq(strings.TrimSpace(logs.String()), "\n") {
				if line == "" {
					continue
				}
				var entry struct {
					Event           string `json:"event"`
					StatusCode      int    `json:"status_code"`
					RequestCanceled bool   `json:"request_canceled"`
				}
				if err := json.Unmarshal([]byte(line), &entry); err != nil {
					continue
				}
				if entry.Event == string(audit.EventInterceptHTTP) {
					foundTiming = true
					if entry.StatusCode != tc.status || entry.RequestCanceled {
						t.Fatalf("intercept_http entry=%+v, want status_code=%d request_canceled=false", entry, tc.status)
					}
				}
			}
			if !foundTiming {
				t.Fatalf("missing intercept_http audit event in logs:\n%s", logs.String())
			}
		})
	}
}

func TestRequestDeadlineOversizeRemainderDeliversRefusal(t *testing.T) {
	for _, tc := range []struct {
		name            string
		contentEncoding string
	}{
		{name: "oversize_100KiB"},
		{name: "unsupported_encoding_100KiB", contentEncoding: "br"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, got := scanRequestBodyWithin(r.Context(), BodyScanRequest{
					Body:            r.Body,
					ContentEncoding: r.Header.Get("Content-Encoding"),
					MaxBytes:        1024,
					responseWriter:  w,
					http1Body:       true,
				}, 10*time.Second)
				if r.Context().Err() != nil {
					t.Error("buffered unread-body refusal canceled a connected client")
				}
				w.WriteHeader(requestBodyRefusalStatus(got))
				_, _ = io.WriteString(w, "refused: "+got.Reason)
			}))
			defer server.Close()

			payload := strings.Repeat("a", 100*1024)
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+"/upload", strings.NewReader(payload))
			if err != nil {
				t.Fatal(err)
			}
			if tc.contentEncoding != "" {
				req.Header.Set("Content-Encoding", tc.contentEncoding)
			}
			client := &http.Client{Transport: &http.Transport{DisableKeepAlives: false}}
			defer client.CloseIdleConnections()
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("client.Do failed (possible TCP RST): %v", err)
			}
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil || resp.StatusCode != http.StatusForbidden || !strings.HasPrefix(string(body), "refused: ") {
				t.Fatalf("status=%d body=%q err=%v", resp.StatusCode, body, err)
			}
		})
	}

	t.Run("stalled_oversize_remainder_bounded", func(t *testing.T) {
		finished := make(chan struct{})
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer close(finished)
			_, got := scanRequestBodyWithin(r.Context(), BodyScanRequest{
				Body:           r.Body,
				MaxBytes:       1024,
				responseWriter: w,
				http1Body:      true,
			}, 10*time.Second)
			w.WriteHeader(requestBodyRefusalStatus(got))
			_, _ = io.WriteString(w, "refused")
		}))
		defer server.Close()

		conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", server.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		if err := conn.SetDeadline(time.Now().Add(testwait.Deadline(2 * time.Second))); err != nil {
			t.Fatal(err)
		}
		if _, err := fmt.Fprintf(conn, "POST /upload HTTP/1.1\r\nHost: api.vendor.example\r\nContent-Length: 65536\r\n\r\n%s", strings.Repeat("a", 2048)); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusForbidden || string(body) != "refused" {
			t.Fatalf("status=%d body=%q err=%v", resp.StatusCode, body, err)
		}
		select {
		case <-finished:
		case <-time.After(testwait.Deadline(time.Second)):
			t.Fatal("handler did not finish within bounded drain window")
		}
	})
}

func TestRequestDeadlineStalledOversizePreservesEgressRun(t *testing.T) {
	t.Run("forward_http1", func(t *testing.T) {
		p, cfg, sc := httpEvidenceProxyWith(t, config.ActionBlock, false, func(cfg *config.Config) {
			cfg.RequestBodyScanning.MaxBodyBytes = 1024
		})
		run, _ := attachHTTPTestRun(t, p, cfg, sc, 10, false)
		var hits atomic.Int32
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer upstream.Close()
		upURL, err := url.Parse(upstream.URL)
		if err != nil {
			t.Fatal(err)
		}
		finished := make(chan struct{})
		proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer close(finished)
			p.handleForwardHTTP(w, r)
		}))
		defer proxySrv.Close()

		conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", proxySrv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		if err := conn.SetDeadline(time.Now().Add(testwait.Deadline(2 * time.Second))); err != nil {
			t.Fatal(err)
		}
		if _, err := fmt.Fprintf(conn, "POST %s/upload HTTP/1.1\r\nHost: %s\r\nContent-Type: text/plain\r\nContent-Length: 65536\r\n\r\n%s", upstream.URL, upURL.Host, strings.Repeat("a", 2048)); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		checkBodyDeadlineResponse(t, resp, http.StatusForbidden)
		select {
		case <-finished:
		case <-time.After(testwait.Deadline(2 * time.Second)):
			t.Fatal("forward handler did not finish")
		}
		if hits.Load() != 0 {
			t.Fatalf("upstream hits=%d, want 0", hits.Load())
		}
		if run.Interrupted() {
			t.Fatalf("stalled oversized forward HTTP/1.1 refusal interrupted shared egress run: %+v", run.Report())
		}
	})

	t.Run("intercept_http1", func(t *testing.T) {
		p, cfg, sc := httpEvidenceProxyWith(t, config.ActionBlock, false, func(cfg *config.Config) {
			cfg.TLSInterception.Enabled = true
			cfg.TLSInterception.MaxResponseBytes = 1024 * 1024
			cfg.RequestBodyScanning.MaxBodyBytes = 1024
			cfg.TrustedDomains = []string{"api.vendor.example"}
			cfg.DNS.HostOverrides = map[string][]string{"api.vendor.example": {"127.0.0.1"}}
		})
		run, _ := attachHTTPTestRun(t, p, cfg, sc, 10, false)
		cache, roots, _, _, _, m := testInterceptSetup(t)
		oldTimeout := requestBodyScanDuration
		requestBodyScanDuration = bodyIOTimeout
		t.Cleanup(func() { requestBodyScanDuration = oldTimeout })
		var calls atomic.Int32
		rt := forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
			calls.Add(1)
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
		})
		ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			_ = interceptTunnel(ctx, conn, &InterceptContext{
				TargetHost: "api.vendor.example",
				TargetPort: "443",
				ClientIP:   "192.0.2.1",
				RequestID:  "oversize-egress-run",
				Config:     cfg,
				Scanner:    sc,
				CertCache:  cache,
				Logger:     audit.NewNop(),
				Metrics:    m,
				Proxy:      p,
				UpstreamRT: rt,
			})
		}()
		raw, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ln.Addr().String())
		if err != nil {
			cancel()
			_ = ln.Close()
			t.Fatal(err)
		}
		client := tls.Client(raw, &tls.Config{
			ServerName: "api.vendor.example",
			RootCAs:    roots,
			NextProtos: []string{"http/1.1"},
		})
		t.Cleanup(func() {
			cancel()
			_ = client.Close()
			_ = ln.Close()
		})
		if err := client.SetDeadline(time.Now().Add(testwait.Deadline(2 * time.Second))); err != nil {
			t.Fatal(err)
		}
		if err := client.HandshakeContext(t.Context()); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(client, "POST /upload HTTP/1.1\r\nHost: api.vendor.example\r\nContent-Type: text/plain\r\nContent-Length: 65536\r\n\r\n"+strings.Repeat("a", 2048)); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(client), nil)
		if err != nil {
			t.Fatal(err)
		}
		checkBodyDeadlineResponse(t, resp, http.StatusForbidden)
		_ = client.Close()
		select {
		case <-done:
		case <-time.After(testwait.Deadline(2 * time.Second)):
			t.Fatal("intercept tunnel did not finish")
		}
		if calls.Load() != 0 {
			t.Fatalf("upstream calls=%d, want 0", calls.Load())
		}
		if run.Interrupted() {
			t.Fatalf("stalled oversized intercept HTTP/1.1 refusal interrupted shared egress run: %+v", run.Report())
		}
	})

	t.Run("real_client_cancel_still_interrupts", func(t *testing.T) {
		p, cfg, sc := httpEvidenceProxy(t, config.ActionBlock, false)
		run, _ := attachHTTPTestRun(t, p, cfg, sc, 10, false)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		tr := p.newHTTPEgress(ctx, cfg, sc, &url.URL{Scheme: "https", Host: httpTestHost}, egressevidence.TransportForward)
		defer tr.close()
		tr.checkBody(metrics.EgressClean, false)
		if !run.Interrupted() {
			t.Fatal("real client cancellation failed to interrupt shared egress run")
		}
	})

	t.Run("cleanup_cancel_retains_unverified_status", func(t *testing.T) {
		p, cfg, sc := httpEvidenceProxy(t, config.ActionBlock, false)
		run, _ := attachHTTPTestRun(t, p, cfg, sc, 10, false)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		tr := p.newHTTPEgress(ctx, cfg, sc, &url.URL{Scheme: "https", Host: httpTestHost}, egressevidence.TransportForward)
		defer tr.close()
		tr.checkBody(metrics.EgressUnverified, true)
		if run.Interrupted() {
			t.Fatal("body cleanup cancellation interrupted shared egress run")
		}
		if !tr.unverified {
			t.Fatal("body cleanup cancellation dropped unverified status")
		}
	})
}
