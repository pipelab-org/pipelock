// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/killswitch"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/receipt/v3"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

type connectHandshakeObserver struct {
	http.ResponseWriter
	afterWrite  func()
	afterClose  func()
	beforeWrite func(net.Conn)
}

func (w connectHandshakeObserver) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	return &observedConnectConn{Conn: conn, afterWrite: w.afterWrite, afterClose: w.afterClose, beforeWrite: w.beforeWrite}, rw, nil
}

type observedConnectConn struct {
	net.Conn
	afterWrite  func()
	afterClose  func()
	beforeWrite func(net.Conn)
}

func (c *observedConnectConn) Write(data []byte) (int, error) {
	if c.beforeWrite != nil {
		c.beforeWrite(c.Conn)
	}
	n, err := c.Conn.Write(data)
	c.afterWrite()
	return n, err
}

func (c *observedConnectConn) Close() error {
	err := c.Conn.Close()
	c.afterClose()
	return err
}

func requireTunnelDecision(t *testing.T, activity *ListenerActivity, want DecisionCounts, verdict string) {
	t.Helper()
	got := activity.Snapshot()
	if got.Tunnels != want || got.LastDecision == nil || got.LastDecision.Transport != TransportConnect || got.LastDecision.Verdict != verdict {
		t.Fatalf("CONNECT counts=%+v last=%+v, want %+v and %s", got.Tunnels, got.LastDecision, want, verdict)
	}
}

func TestEgressProxyKillSwitchBeforeRelay(t *testing.T) {
	for _, verify := range []bool{true, false} {
		name := "raw"
		if verify {
			name = "sni"
		}
		t.Run(name, func(t *testing.T) {
			parent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(parent.Close)
			cfg := config.Defaults()
			cfg.Internal = nil
			cfg.EgressProxy.URL = parent.URL
			cfg.ForwardProxy.Enabled = true
			cfg.ForwardProxy.SNIVerification = &verify
			cfg.FlightRecorder.RequireReceipts = true
			ks := killswitch.New(cfg)
			var logs bytes.Buffer
			logger, err := audit.NewWithStream("json", "stdout", "", true, true, &logs)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(logger.Close)
			sc := scanner.MustNew(cfg)
			t.Cleanup(sc.Close)
			p, err := New(cfg, logger, sc, metrics.New(), WithKillSwitch(ks))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(p.Close)
			rph := newReceiptProxyHelperWithMetrics(t, p.metrics)
			p.receiptEmitterPtr.Store(rph.emitter)

			closed, done := make(chan struct{}), make(chan struct{})
			afterWrite := sync.OnceFunc(func() {
				ks.SetAPI(true)
				select {
				case <-closed:
					if !verify {
						// The raw pre-relay gate must honor the stored cause
						// even after the switch has been cleared.
						ks.SetAPI(false)
					}
				case <-time.After(testwait.Deadline(3 * time.Second)):
					t.Error("watcher did not close CONNECT")
				}
			})
			afterClose := sync.OnceFunc(func() { close(closed) })
			var activity ListenerActivity
			activity.Start()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(done)
				observed := connectHandshakeObserver{ResponseWriter: w, afterWrite: afterWrite, afterClose: afterClose}
				p.Handler().ServeHTTP(observed, r.WithContext(activity.WithContext(r.Context())))
			}))
			t.Cleanup(server.Close)
			conn := dialProxy(t, strings.TrimPrefix(server.URL, "http://"))
			t.Cleanup(func() { _ = conn.Close() })
			readEgressTestConnect(t, conn, "192.0.2.1:443")
			select {
			case <-done:
			case <-time.After(testwait.Deadline(5 * time.Second)):
				t.Fatal("CONNECT handler did not finish")
			}

			if strings.Contains(logs.String(), "tunnel opened") || strings.Contains(logs.String(), "SNI verification failed") {
				t.Fatalf("unexpected audit events: %s", &logs)
			}
			assertMetricsNotContain(t, p.metrics, "pipelock_sni_total{")
			assertMetricsNotContain(t, p.metrics, `result="blocked"`)
			stats := httptest.NewRecorder()
			p.metrics.StatsHandler().ServeHTTP(stats, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/stats", nil))
			if !strings.Contains(stats.Body.String(), `"allowed":0`) {
				t.Fatalf("killed tunnel was counted as allowed: %s", stats.Body)
			}
			requireEgressConnectOutcome(t, rph.findReceipts(t), killSwitchActiveReason)
			requireTunnelDecision(t, &activity, DecisionCounts{Blocked: 1}, config.ActionBlock)
		})
	}
}

func TestEgressProxyInterceptOutcome(t *testing.T) {
	for _, kill := range []bool{true, false} {
		name, reason := "disconnect", "intercept_complete"
		if kill {
			name, reason = "kill switch", killSwitchActiveReason
		}
		t.Run(name, func(t *testing.T) {
			const host = "origin.vendor.example"
			parent := httptest.NewServer(http.NotFoundHandler())
			t.Cleanup(parent.Close)
			done := make(chan struct{})
			var ks *killswitch.Controller
			var receipts func() []receipt.Receipt
			var activity ListenerActivity
			activity.Start()
			addr, roots, closeProxy := setupForwardProxyWithTLSLoggerInstance(t, nil, func(cfg *config.Config) {
				cfg.EgressProxy.URL = parent.URL
				cfg.DNS.HostOverrides = map[string][]string{host: {"192.0.2.1"}}
				cfg.FlightRecorder.RequireReceipts = true
				ks = killswitch.New(cfg)
			}, nil, func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					defer close(done)
					next.ServeHTTP(w, r.WithContext(activity.WithContext(r.Context())))
				})
			}, func(p *Proxy) {
				p.ks = ks
				rph := newReceiptProxyHelperWithMetrics(t, p.metrics)
				p.receiptEmitterPtr.Store(rph.emitter)
				receipts = func() []receipt.Receipt { return rph.findReceipts(t) }
			})
			t.Cleanup(closeProxy)
			conn := dialProxy(t, addr)
			t.Cleanup(func() { _ = conn.Close() })
			readEgressTestConnect(t, conn, host+":443")
			tlsConn := tls.Client(conn, &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS12})
			if err := tlsConn.HandshakeContext(t.Context()); err != nil {
				t.Fatal(err)
			}
			if kill {
				ks.SetAPI(true)
				// Do not disconnect from the client until we observe the
				// server's watcher closing the established tunnel.
				if _, err := tlsConn.Read(make([]byte, 1)); err == nil {
					t.Fatal("intercepted tunnel remained open")
				} else if errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("intercepted tunnel did not close: %v", err)
				}
			} else {
				_ = tlsConn.Close()
			}
			select {
			case <-done:
			case <-time.After(testwait.Deadline(5 * time.Second)):
				t.Fatal("CONNECT handler did not finish")
			}
			requireEgressConnectOutcome(t, receipts(), reason)
			// Closing a tunnel after admission cannot change the decision to open it.
			requireTunnelDecision(t, &activity, DecisionCounts{Allowed: 1}, config.ActionAllow)
		})
	}
}

func readEgressTestConnect(t *testing.T, conn net.Conn, target string) {
	t.Helper()
	if err := conn.SetDeadline(time.Now().Add(testwait.Deadline(5 * time.Second))); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("CONNECT returned %d: %s", resp.StatusCode, body)
	}
}

func TestListenerActivityInterceptAdmission(t *testing.T) {
	const host = "origin.vendor.example"
	var receipts *receiptProxyHelper
	var activity ListenerActivity
	activity.Start()
	done := make(chan struct{})
	addr, roots, cleanup := setupForwardProxyWithTLSLoggerInstance(t, nil, func(cfg *config.Config) {
		airlockDrainProxyConfig(cfg)
		cfg.FlightRecorder.RequireReceipts = true
		cfg.DNS.HostOverrides = map[string][]string{host: {"192.0.2.1"}}
	}, nil, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer close(done)
			next.ServeHTTP(w, r.WithContext(activity.WithContext(r.Context())))
		})
	}, func(p *Proxy) {
		receipts = newReceiptProxyHelperWithMetrics(t, p.metrics)
		p.receiptEmitterPtr.Store(receipts.emitter)
		setupForcedScopedDrain(t, p, agentAnonymous, airlockSessionKeyClientIP, host)
	})
	t.Cleanup(cleanup)
	conn := dialProxy(t, addr)
	t.Cleanup(func() { _ = conn.Close() })
	readEgressTestConnect(t, conn, host+":443")
	// The scoped drain takes effect at registration, after the CONNECT 200
	// but before interception can start. The handshake must not succeed.
	client := tls.Client(conn, &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS12})
	if err := client.HandshakeContext(t.Context()); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected immediate refusal, got %v", err)
	}
	select {
	case <-done:
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("CONNECT handler did not finish")
	}
	requireTunnelDecision(t, &activity, DecisionCounts{Blocked: 1}, config.ActionBlock)
	requireEgressConnectOutcome(t, receipts.findReceipts(t), "airlock")
}

// TestEgressProxyKillSwitchFailedHandshakeStatus covers the watcher closing
// the client before the CONNECT 200 is written: the outcome keeps the
// kill-switch reason and must not claim a 200 that never reached the client.
func TestEgressProxyKillSwitchFailedHandshakeStatus(t *testing.T) {
	// Legacy receipts and v3 receipt effects take different early returns
	// after a failed CONNECT 200 write; both must keep the kill-switch reason.
	for _, tc := range []struct {
		name    string
		effects bool
		kill    bool
		verify  bool
	}{
		{"legacy", false, true, false},
		{"effects", true, true, false},
		{"legacy write failure without SNI", false, false, false},
		{"effects write failure without SNI", true, false, false},
		{"legacy write failure before SNI", false, false, true},
		{"effects write failure before SNI", true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(parent.Close)
			cfg := config.Defaults()
			cfg.Internal = nil
			cfg.EgressProxy.URL = parent.URL
			cfg.ForwardProxy.Enabled = true
			cfg.ForwardProxy.SNIVerification = &tc.verify
			cfg.FlightRecorder.RequireReceipts = true
			ks := killswitch.New(cfg)
			logger, err := audit.NewWithStream("json", "stdout", "", true, true, io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(logger.Close)
			sc := scanner.MustNew(cfg)
			t.Cleanup(sc.Close)
			opts := []Option{WithKillSwitch(ks)}
			v3Dir := t.TempDir()
			if tc.effects {
				opts = append(opts, WithV3ReceiptWriter(newKillSwitchV3Writer(t, v3Dir)))
			}
			p, err := New(cfg, logger, sc, metrics.New(), opts...)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(p.Close)
			rph := newReceiptProxyHelperWithMetrics(t, p.metrics)
			p.receiptEmitterPtr.Store(rph.emitter)

			closed, done := make(chan struct{}), make(chan struct{})
			kill := sync.OnceFunc(func() {
				ks.SetAPI(true)
				select {
				case <-closed:
				case <-time.After(testwait.Deadline(3 * time.Second)):
					t.Error("watcher did not close CONNECT before the handshake write")
				}
			})
			beforeWrite := func(conn net.Conn) {
				if tc.kill {
					kill()
				} else {
					_ = conn.Close()
				}
			}
			afterClose := sync.OnceFunc(func() { close(closed) })
			var activity ListenerActivity
			activity.Start()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(done)
				observed := connectHandshakeObserver{ResponseWriter: w, afterWrite: func() {}, afterClose: afterClose, beforeWrite: beforeWrite}
				p.Handler().ServeHTTP(observed, r.WithContext(activity.WithContext(r.Context())))
			}))
			t.Cleanup(server.Close)
			conn := dialProxy(t, strings.TrimPrefix(server.URL, "http://"))
			t.Cleanup(func() { _ = conn.Close() })
			_, _ = fmt.Fprintf(conn, "CONNECT 192.0.2.1:443 HTTP/1.1\r\nHost: 192.0.2.1:443\r\n\r\n")
			select {
			case <-done:
			case <-time.After(testwait.Deadline(5 * time.Second)):
				t.Fatal("CONNECT handler did not finish")
			}
			if tc.kill {
				requireTunnelDecision(t, &activity, DecisionCounts{Blocked: 1}, config.ActionBlock)
			} else if got := activity.Snapshot(); got.Tunnels != (DecisionCounts{Unknown: 1}) || got.LastDecision != nil {
				t.Errorf("write failure without a decision: %+v last=%+v", got.Tunnels, got.LastDecision)
			}
			if tc.effects {
				closeTestReceiptRecorder(t, rph.rec)
				// v3 mode writes no legacy outcome; the signed stream must not
				// claim the CONNECT 200 reached the client.
				var delivery string
				for _, a := range readV3TransportActions(t, v3Dir) {
					if a.Phase == "outcome" && a.EffectBoundary == "downstream_delivery" {
						delivery = a.OutcomeClass
					}
				}
				if delivery != "attempt_unknown" {
					t.Fatalf("v3 downstream_delivery outcome = %q, want attempt_unknown", delivery)
				}
				return
			}
			for _, got := range rph.findReceipts(t) {
				if got.ActionRecord.DecisionPhase != receipt.DecisionPhaseOutcome {
					continue
				}
				if !tc.kill {
					if got.ActionRecord.Pattern != "status=unknown bytes=unknown reason=incomplete" {
						t.Fatalf("failed write outcome = %q, want unknown status and bytes", got.ActionRecord.Pattern)
					}
					return
				}
				if !strings.Contains(got.ActionRecord.Pattern, "reason="+killSwitchActiveReason) || strings.Contains(got.ActionRecord.Pattern, "status=200") {
					t.Fatalf("CONNECT outcome = %q, want kill-switch reason without status=200", got.ActionRecord.Pattern)
				}
				return
			}
			t.Fatal("CONNECT outcome receipt missing")
		})
	}
}

func newKillSwitchV3Writer(t *testing.T, dir string) *v3.StreamWriter {
	t.Helper()
	seed := sha256.Sum256([]byte("kill switch receipt fixture"))
	key := ed25519.NewKeyFromSeed(seed[:])
	writer, err := v3.OpenStreamWriter(t.Context(), v3.StreamWriterOptions{
		Dir: dir, SigningKey: key, PolicyHash: v3.Digest(nil),
		Identity: v3.Writer{Instance: "example", Product: "Pipelock", Version: "3"},
		Coverage: v3.Coverage{
			ReceiptsRequired: true, Surfaces: []string{TransportConnect},
			RedactionRuleset: v3.Ruleset{ID: "example", Version: "1", Hash: v3.Digest(nil)},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), testwait.Deadline(5*time.Second))
		defer cancel()
		_ = writer.Close(ctx, nil)
	})
	return writer
}

func requireEgressConnectOutcome(t *testing.T, receipts []receipt.Receipt, want string) {
	t.Helper()
	for _, got := range receipts {
		if got.ActionRecord.DecisionPhase == receipt.DecisionPhaseOutcome {
			if !strings.Contains(got.ActionRecord.Pattern, "reason="+want) {
				t.Fatalf("CONNECT outcome = %q, want %q", got.ActionRecord.Pattern, want)
			}
			return
		}
	}
	t.Fatal("CONNECT outcome receipt missing")
}
