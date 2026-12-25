// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"

	"github.com/luckyPipewrench/pipelock/internal/ael"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func TestNativeWriterOutageTunnelAdmission(t *testing.T) {
	for _, required := range []bool{false, true} {
		t.Run(fmt.Sprintf("required=%t", required), func(t *testing.T) {
			p, emitter, _ := newNativeCapacityProxy(t, nativeRequestRecords+nativeWSMessageRecords+10, func(cfg *config.Config) {
				cfg.FlightRecorder.RequireReceipts = required
			})
			if err := emitter.AbortNativeAEL(); err != nil {
				t.Fatal(err)
			}
			const payload = "ordinary reply"
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/ordinary" {
					_, _ = io.WriteString(w, payload)
					return
				}
				conn, _, _, err := ws.UpgradeHTTP(r, w)
				if err != nil {
					t.Error(err)
					return
				}
				defer func() { _ = conn.Close() }()
				if _, _, err := wsutil.ReadClientData(conn); err != nil {
					t.Error(err)
					return
				}
				if err := wsutil.WriteServerMessage(conn, ws.OpText, []byte(payload)); err != nil {
					t.Error(err)
				}
				_, _, _ = wsutil.ReadClientData(conn)
			}))
			t.Cleanup(upstream.Close)
			ctx, cancel := context.WithTimeout(t.Context(), testwait.Deadline(4*time.Second))
			defer cancel()
			_, port, err := net.SplitHostPort(upstream.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			target := net.JoinHostPort("api.vendor.example", port)
			wsPath := "/ws?url=" + url.QueryEscape("ws://"+target+"/")
			if required {
				for _, request := range []*http.Request{
					httptest.NewRequestWithContext(ctx, http.MethodConnect, target, nil),
					httptest.NewRequestWithContext(ctx, http.MethodGet, wsPath, nil),
				} {
					res := httptest.NewRecorder()
					if request.Method == http.MethodConnect {
						p.handleConnect(res, request)
					} else {
						p.handleWebSocket(res, request)
					}
					if res.Code != http.StatusServiceUnavailable || res.Body.String() != "pipelock: receipt emission failed\n" {
						t.Errorf("%s refusal = %d %s", request.Method, res.Code, res.Body)
					}
				}
				return
			}
			server := httptest.NewServer(p.Handler())
			t.Cleanup(server.Close)
			delay, _ := ctx.Deadline()
			tunnel, err := (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tunnel.Close() }()
			if err := tunnel.SetDeadline(delay); err != nil {
				t.Fatal(err)
			}
			if _, err := fmt.Fprintf(tunnel, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
				t.Fatal(err)
			}
			reader := bufio.NewReader(tunnel)
			res, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = res.Body.Close() }()
			if res.StatusCode != http.StatusOK {
				t.Fatalf("optional CONNECT admission = %d", res.StatusCode)
			}
			if _, err := fmt.Fprintf(tunnel, "GET /ordinary HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target); err != nil {
				t.Fatal(err)
			}
			replyHTTP, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = replyHTTP.Body.Close() }()
			tunneledBody, err := io.ReadAll(replyHTTP.Body)
			if err != nil || string(tunneledBody) != payload {
				t.Fatalf("optional CONNECT reply = %q, %v", tunneledBody, err)
			}
			conn, _, _, err := (ws.Dialer{}).Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http")+wsPath)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			deadline, _ := ctx.Deadline()
			if err := conn.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			if err := wsutil.WriteClientMessage(conn, ws.OpText, []byte("ordinary request")); err != nil {
				t.Fatal(err)
			}
			reply, _, err := wsutil.ReadServerData(conn)
			if err != nil || string(reply) != payload {
				t.Fatalf("optional WebSocket reply = %q, %v", reply, err)
			}
			sibling, _, _ := newNativeCapacityTestWriter(t, emitter.NativeCapacity())
			if _, err := sibling.ReserveNativeRecords(4 * nativeRequestRecords); !errors.Is(err, ael.ErrCapacity) {
				t.Fatalf("sibling reservation = %v, want capacity stop", err)
			}
			_, _, err = wsutil.ReadServerData(conn)
			var closed wsutil.ClosedError
			if !errors.As(err, &closed) || closed.Code != ws.StatusGoingAway || closed.Reason != nativeCapacityStopReason {
				t.Fatalf("WebSocket terminal frame = %v", err)
			}
			waitCapacityDrain(t, ctx, emitter)
		})
	}
}

func TestNativeWriterOutageClosesConnectAtCapacity(t *testing.T) {
	for _, intercept := range []bool{false, true} {
		t.Run(fmt.Sprintf("intercept=%t", intercept), func(t *testing.T) {
			const host = "api.vendor.example"
			p, emitter, _ := newNativeCapacityProxy(t, 2*nativeRequestRecords, func(cfg *config.Config) {
				cfg.FlightRecorder.RequireReceipts = false
				cfg.TLSInterception.Enabled = intercept
			})
			tlsConfig := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
			if intercept {
				cache, roots, _, _, _, _ := testInterceptSetup(t)
				p.certCachePtr.Store(cache)
				tlsConfig.RootCAs = roots
			}
			sibling, _, _ := newNativeCapacityTestWriter(t, emitter.NativeCapacity())
			if err := emitter.AbortNativeAEL(); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), testwait.Deadline(3*time.Second))
			defer cancel()
			upstream, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = upstream.Close() }()
			upstreamResult := make(chan error, 1)
			go func() {
				conn, err := upstream.Accept()
				if err == nil {
					defer func() { _ = conn.Close() }()
					_, err = io.Copy(conn, conn)
				}
				upstreamResult <- err
			}()
			server := httptest.NewServer(p.Handler())
			defer server.Close()
			raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = raw.Close() }()
			deadline, _ := ctx.Deadline()
			if err := raw.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			target := net.JoinHostPort(host, strconv.Itoa(upstream.Addr().(*net.TCPAddr).Port))
			if _, err := fmt.Fprintf(raw, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
				t.Fatal(err)
			}
			reader := bufio.NewReader(raw)
			res, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
			if err != nil || res.StatusCode != http.StatusOK {
				t.Fatalf("CONNECT admission: %v, %v", res, err)
			}
			defer func() { _ = res.Body.Close() }()
			conn := raw
			if intercept {
				client := tls.Client(raw, tlsConfig)
				if err := client.HandshakeContext(ctx); err != nil {
					t.Fatal(err)
				}
				conn = client
				// Complete a request so the TLS tunnel is idle rather than
				// still classified by net/http as a new connection.
				if _, err := fmt.Fprintf(conn, "OPTIONS * HTTP/1.1\r\nHost: %s\r\n\r\n", target); err != nil {
					t.Fatal(err)
				}
				response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodOptions})
				if err != nil {
					t.Fatal(err)
				}
				_ = response.Body.Close()
				if response.StatusCode != http.StatusOK {
					t.Fatalf("intercepted HTTP request = %d", response.StatusCode)
				}
			} else {
				const request = "tunnel echo"
				if _, err := io.WriteString(conn, request); err != nil {
					t.Fatal(err)
				}
				echo := make([]byte, len(request))
				if _, err := io.ReadFull(reader, echo); err != nil || string(echo) != request {
					t.Fatalf("CONNECT echo = %q, %v", echo, err)
				}
			}
			if _, err := sibling.ReserveNativeRecords(3 * nativeRequestRecords); !errors.Is(err, ael.ErrCapacity) {
				t.Fatalf("sibling reservation = %v, want capacity stop", err)
			}
			var b [1]byte
			if _, err := conn.Read(b[:]); !errors.Is(err, io.EOF) {
				t.Fatalf("CONNECT did not close on capacity stop: %v", err)
			}
			waitCapacityDrain(t, ctx, emitter)
			if !intercept {
				select {
				case err := <-upstreamResult:
					if err != nil {
						t.Fatal(err)
					}
				case <-ctx.Done():
					t.Fatal("upstream tunnel did not close")
				}
			}
		})
	}
}

func TestNativeWriterOutageWebSocketFrame(t *testing.T) {
	for _, required := range []bool{false, true} {
		t.Run(fmt.Sprintf("required=%t", required), func(t *testing.T) {
			p, emitter, _ := newNativeCapacityProxy(t, nativeRequestRecords+nativeWSMessageRecords+10, func(cfg *config.Config) {
				cfg.FlightRecorder.RequireReceipts = required
			})
			admission, err := p.reserveReceiptAdmission()
			if err != nil {
				t.Fatal(err)
			}
			defer admission.ReleaseNativeAdmission()
			if err := emitter.AbortNativeAEL(); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), testwait.Deadline(3*time.Second))
			defer cancel()
			client, clientPeer := net.Pipe()
			upstream, upstreamPeer := net.Pipe()
			deadline, _ := ctx.Deadline()
			for _, conn := range []net.Conn{client, clientPeer, upstream, upstreamPeer} {
				t.Cleanup(func() { _ = conn.Close() })
				if err := conn.SetDeadline(deadline); err != nil {
					t.Fatal(err)
				}
			}
			relay := &wsRelay{
				clientConn: client, upstreamConn: upstream, scanner: p.ScannerPtr().Load(), proxy: p,
				cfg: p.CurrentConfig(), receiptShard: admission, scanText: true,
				hostname: "api.vendor.example", path: "/", targetURL: "wss://api.vendor.example/", maxMsg: 4096,
			}
			done := make(chan wsRelayStats, 1)
			go func() {
				stats := relay.run(ctx)
				_ = client.Close()
				_ = upstream.Close()
				done <- stats
			}()
			defer func() {
				cancel()
				_ = clientPeer.Close()
				_ = upstreamPeer.Close()
				<-done
			}()
			const payload = "ordinary response"
			if err := wsutil.WriteServerMessage(upstreamPeer, ws.OpText, []byte(payload)); err != nil {
				t.Fatal(err)
			}
			reply, err := ws.ReadFrame(clientPeer)
			if required {
				if !errors.Is(err, io.EOF) {
					t.Errorf("required outage did not close without delivering the frame: %s, %v", reply.Payload, err)
				}
			} else if err != nil || reply.Header.OpCode != ws.OpText || string(reply.Payload) != payload {
				t.Errorf("optional outage lost allowed frame: opcode=%v payload=%q err=%v", reply.Header.OpCode, reply.Payload, err)
			}
		})
	}
}

func TestNativeCapacityStopsWebSocketAtFrameBoundaries(t *testing.T) {
	const host = "api.vendor.example"
	for _, tc := range []string{"partial upstream payload", "refused binary frame"} {
		t.Run(tc, func(t *testing.T) {
			p, e, dir := newNativeCapacityProxy(t, nativeRequestRecords+nativeWSMessageRecords+4, func(cfg *config.Config) {
				cfg.RequestBodyScanning.Enabled = true
				cfg.RequestBodyScanning.Action = config.ActionBlock
				for i := range 16 {
					pattern := audienceReceiptTestPattern(host)
					pattern.Name = fmt.Sprintf("Fixture audience %02d", i)
					cfg.DLP.Patterns = append(cfg.DLP.Patterns, pattern)
				}
			})
			p.shutdownGrace = 250 * time.Millisecond
			admission, err := p.reserveReceiptAdmission()
			if err != nil {
				t.Fatal(err)
			}
			defer admission.ReleaseNativeAdmission()
			client, clientPeer := net.Pipe()
			upstream, upstreamPeer := net.Pipe()
			for _, conn := range []net.Conn{client, clientPeer, upstream, upstreamPeer} {
				t.Cleanup(func() {
					if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
						t.Error(err)
					}
				})
			}
			ctx, cancel := context.WithTimeout(t.Context(), testwait.Deadline(2*time.Second))
			defer cancel()
			deadline, _ := ctx.Deadline()
			for _, conn := range []net.Conn{clientPeer, upstreamPeer} {
				if err := conn.SetDeadline(deadline); err != nil {
					t.Fatal(err)
				}
			}
			relay := &wsRelay{
				clientConn: client, upstreamConn: upstream, scanner: p.ScannerPtr().Load(), proxy: p,
				cfg: p.CurrentConfig(), receiptShard: admission, scanText: true, allowBinary: true,
				hostname: host, path: "/", targetURL: "wss://" + host + "/", maxMsg: 4096,
			}
			done := make(chan wsRelayStats, 1)
			go func() { done <- relay.run(ctx) }()

			if tc == "partial upstream payload" {
				if err := ws.WriteHeader(upstreamPeer, ws.Header{Fin: true, OpCode: ws.OpText, Length: 4}); err != nil {
					t.Fatal(err)
				}
				if _, err := io.WriteString(upstreamPeer, "a"); err != nil {
					t.Fatal(err)
				}
				if _, err := e.ReserveNativeRecords(2 * nativeRequestRecords); !errors.Is(err, ael.ErrCapacity) {
					t.Fatalf("stop = %v, want %v", err, ael.ErrCapacity)
				}
			} else {
				payload := []byte(`{"value":"` + audienceReceiptTestCredential + `"}`)
				if err := wsutil.WriteClientMessage(clientPeer, ws.OpBinary, payload); err != nil {
					t.Fatal(err)
				}
				earlyFrame := make(chan error, 1)
				go func() {
					frame, err := ws.ReadFrame(upstreamPeer)
					if err == nil && frame.Header.OpCode != ws.OpClose {
						err = fmt.Errorf("upstream received opcode %v instead of close", frame.Header.OpCode)
					}
					earlyFrame <- err
				}()
				defer func() {
					select {
					case err := <-earlyFrame:
						if err != nil {
							t.Error(err)
						}
					case <-ctx.Done():
						t.Error("upstream did not receive its close frame")
					}
				}()
			}

			frame, err := ws.ReadFrame(clientPeer)
			code, reason := ws.ParseCloseFrameData(frame.Payload)
			if err != nil || frame.Header.OpCode != ws.OpClose || code != ws.StatusGoingAway || reason != nativeCapacityStopReason {
				t.Errorf("client terminal frame = opcode %v, code %v, reason %q, error %v", frame.Header.OpCode, code, reason, err)
			}
			if tc == "partial upstream payload" {
				frame, err := ws.ReadFrame(upstreamPeer)
				if err != nil || frame.Header.OpCode != ws.OpClose {
					t.Errorf("upstream terminal frame = %v, %v", frame.Header.OpCode, err)
				}
			}
			select {
			case stats := <-done:
				if stats.incomplete || stats.clientToServer != 0 || stats.serverToClient != 0 {
					t.Errorf("relay ended with %+v", stats)
				}
			case <-ctx.Done():
				t.Fatal("relay did not stop")
			}
			admission.ReleaseNativeAdmission()
			verifyNativeCapacityClose(t, e, dir)
		})
	}
}
