// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build !mcp_hardening_test

package runtime

import (
	"bufio"
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/certgen"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/edition"
	"github.com/luckyPipewrench/pipelock/internal/envelope"
	"github.com/luckyPipewrench/pipelock/internal/httpstream"
	"github.com/luckyPipewrench/pipelock/internal/killswitch"
	"github.com/luckyPipewrench/pipelock/internal/mcp"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/proxy"
	"github.com/luckyPipewrench/pipelock/internal/sandbox"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func TestMCPSandboxBridgeRequiredGroupNeedsCancellation(t *testing.T) {
	group := &mcp.MCPReceiptGroup{}
	_, err := bridgeRequiredReceiptFailure(group, true, nil)
	if err == nil || !strings.Contains(err.Error(), "no cancellation callback") {
		t.Fatalf("required receipt group without cancellation = %v", err)
	}
	called := false
	callback, err := bridgeRequiredReceiptFailure(group, true, func() { called = true })
	if err != nil || callback == nil {
		t.Fatalf("required receipt group callback present = %t, error = %v", callback != nil, err)
	}
	callback(errors.New("receipt persistence failed"))
	if !called {
		t.Fatal("required receipt failure did not cancel the bridge parent")
	}
	callback, err = bridgeRequiredReceiptFailure(group, false, nil)
	if err != nil || callback != nil {
		t.Fatalf("best-effort receipt group callback present = %t, error = %v", callback != nil, err)
	}
}

func TestSetupMCPSandboxBridge_LinuxStartsBridge(t *testing.T) {
	t.Parallel()

	cfg := config.Defaults()
	ks := killswitch.New(cfg)
	var stderr bytes.Buffer
	launchCfg := sandbox.LaunchConfig{}
	started := false

	closeBridge, err := setupMCPSandboxBridge(
		mcpSandboxBridgeSetupOptions{
			Context:          context.Background(),
			GOOS:             "linux",
			Config:           cfg,
			KillSwitch:       ks,
			MetricsBoundAddr: "127.0.0.2:9091",
			AuditLogger:      audit.NewNop(),
			Stderr:           &stderr,
			LaunchConfig:     &launchCfg,
			StartBridge: func(opts mcpSandboxBridgeStartOptions) (*mcpSandboxBridge, error) {
				if opts.Config != cfg || opts.KillSwitch != ks || opts.MetricsBoundAddr != "127.0.0.2:9091" {
					t.Fatal("bridge start options did not preserve config and kill switch")
				}
				started = true
				return &mcpSandboxBridge{socketPath: "/tmp/pl-mcp-test/proxy.sock"}, nil
			},
		},
	)
	if err != nil {
		t.Fatalf("setupMCPSandboxBridge: %v", err)
	}
	if !started {
		t.Fatal("bridge starter was not called")
	}
	if launchCfg.BridgeSocketPath != "/tmp/pl-mcp-test/proxy.sock" {
		t.Fatalf("BridgeSocketPath = %q", launchCfg.BridgeSocketPath)
	}
	if got := stderr.String(); !strings.Contains(got, "MCP sandbox egress bridge enabled") {
		t.Fatalf("stderr = %q, want bridge enabled message", got)
	}
	_ = closeBridge()
}

func TestSetupMCPSandboxBridge_StartError(t *testing.T) {
	t.Parallel()
	t.Run("sandbox setup", testSetupMCPSandboxBridgeStartError)
	t.Run("child preparation", testMCPChildProxyPreparationCleanup)
}

func testSetupMCPSandboxBridgeStartError(t *testing.T) {
	t.Helper()
	cfg := config.Defaults()
	wantErr := errors.New("bridge unavailable")
	launchCfg := sandbox.LaunchConfig{}

	closeBridge, err := setupMCPSandboxBridge(
		mcpSandboxBridgeSetupOptions{
			Context:      context.Background(),
			GOOS:         "linux",
			Config:       cfg,
			KillSwitch:   killswitch.New(cfg),
			AuditLogger:  audit.NewNop(),
			Stderr:       io.Discard,
			LaunchConfig: &launchCfg,
			StartBridge: func(mcpSandboxBridgeStartOptions) (*mcpSandboxBridge, error) {
				return nil, wantErr
			},
		},
	)
	if !errors.Is(err, wantErr) {
		t.Fatalf("error = %v, want %v", err, wantErr)
	}
	if closeBridge != nil {
		t.Fatal("closeBridge should be nil on start error")
	}
	if launchCfg.BridgeSocketPath != "" {
		t.Fatalf("BridgeSocketPath = %q, want empty", launchCfg.BridgeSocketPath)
	}
}

func testMCPChildProxyPreparationCleanup(t *testing.T) {
	t.Helper()
	cfg := config.Defaults()
	cfg.TLSInterception.Enabled = true
	certDir := t.TempDir()
	cfg.TLSInterception.CACertPath = filepath.Join(certDir, "ca.pem")
	cfg.TLSInterception.CAKeyPath = filepath.Join(certDir, "ca-key.pem")
	cert, key, _, err := certgen.GenerateCA("Child proxy startup test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := certgen.SaveCA(cfg.TLSInterception.CACertPath, cfg.TLSInterception.CAKeyPath, cert, key); err != nil {
		t.Fatal(err)
	}
	roots := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	rootFailure := errors.New("system root fixture unavailable")
	for _, tc := range []struct{ name, want string }{
		{"system roots", "MCP child proxy system roots"},
		{"bundle write", "create CA cache directory"},
		{"success", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var listener net.Listener
			var dir string
			dialer := net.Dialer{Timeout: time.Second}
			bridge, err := startMCPSandboxBridge(mcpSandboxBridgeStartOptions{
				Context: t.Context(), Config: cfg, AuditLogger: audit.NewNop(), Rec: &proxy.SessionState{},
				ChildIdentity: &edition.AgentIdentity{Name: "fixture", Auth: envelope.ActorAuthBound},
				childSystemRoots: func(b *mcpSandboxBridge) ([]byte, error) {
					t.Cleanup(func() { _ = b.Close() })
					listener, dir = b.listener, b.dir
					conn, err := dialer.DialContext(t.Context(), "tcp4", listener.Addr().String())
					if err != nil {
						t.Fatalf("TCP listener was not bound during preparation: %v", err)
					}
					_ = conn.Close()
					if _, err := os.Stat(dir); err != nil {
						t.Fatalf("bundle directory unavailable during preparation: %v", err)
					}
					switch tc.name {
					case "system roots":
						return nil, rootFailure
					case "bundle write":
						// A file at the cache directory path prevents bundle creation,
						// including when the test runs with elevated privileges.
						if err := os.WriteFile(filepath.Join(dir, "pipelock"), nil, 0o600); err != nil {
							t.Fatal(err)
						}
					}
					return roots, nil
				},
			})
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				if closeErr := bridge.Close(); closeErr != nil {
					t.Fatal(closeErr)
				}
			} else {
				if bridge != nil || err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("startup error = %v, want %s", err, tc.want)
				}
				if tc.name == "system roots" && !errors.Is(err, rootFailure) {
					t.Fatalf("startup error = %v, want wrapped root failure", err)
				}
			}
			if listener == nil || dir == "" {
				t.Fatal("startup did not reach child proxy preparation")
			}
			// A parallel test can reuse the port. Check the original listener.
			if err := listener.Close(); !errors.Is(err, net.ErrClosed) {
				t.Errorf("listener close after cleanup = %v, want net.ErrClosed", err)
			}
			if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("bundle directory stat after cleanup = %v, want not exist", err)
			}
		})
	}
}

func TestSetupMCPSandboxBridge_NonLinuxWarns(t *testing.T) {
	t.Parallel()

	cfg := config.Defaults()
	var stderr bytes.Buffer
	launchCfg := sandbox.LaunchConfig{}
	started := false

	closeBridge, err := setupMCPSandboxBridge(
		mcpSandboxBridgeSetupOptions{
			Context:      context.Background(),
			GOOS:         "darwin",
			Config:       cfg,
			KillSwitch:   killswitch.New(cfg),
			AuditLogger:  audit.NewNop(),
			Stderr:       &stderr,
			LaunchConfig: &launchCfg,
			StartBridge: func(mcpSandboxBridgeStartOptions) (*mcpSandboxBridge, error) {
				started = true
				return nil, nil
			},
		},
	)
	if err != nil {
		t.Fatalf("setupMCPSandboxBridge: %v", err)
	}
	if started {
		t.Fatal("bridge starter should not run on non-Linux")
	}
	if launchCfg.BridgeSocketPath != "" {
		t.Fatalf("BridgeSocketPath = %q, want empty", launchCfg.BridgeSocketPath)
	}
	got := stderr.String()
	if !strings.Contains(got, "Linux-only") || !strings.Contains(got, "--child-proxy") {
		t.Fatalf("stderr = %q, want actionable non-Linux warning", got)
	}
	_ = closeBridge()
}

func TestMCPSandboxBridgeHelpers_Nil(t *testing.T) {
	t.Parallel()

	var nilBridge *mcpSandboxBridge
	if nilBridge.SocketPath() != "" {
		t.Fatal("nil bridge SocketPath should be empty")
	}
	_ = nilBridge.Close()
}

func TestStartMCPSandboxBridge_ForcesForwardProxyIntoScanner(t *testing.T) {
	t.Parallel()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "bridge-ok")
	}))
	t.Cleanup(upstream.Close)

	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.ForwardProxy.Enabled = false

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	bridge, err := startMCPSandboxBridge(mcpSandboxBridgeStartOptions{
		Rec:         &proxy.SessionState{},
		Context:     ctx,
		Config:      cfg,
		KillSwitch:  killswitch.New(cfg),
		AuditLogger: audit.NewNop(),
	})
	if err != nil {
		t.Fatalf("startMCPSandboxBridge: %v", err)
	}
	t.Cleanup(func() { _ = bridge.Close() })

	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", bridge.SocketPath())
	if err != nil {
		t.Fatalf("dial bridge socket: %v", err)
	}
	defer func() { _ = conn.Close() }()

	_, _ = fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: ignored.invalid\r\nConnection: close\r\n\r\n", upstream.URL)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want scanner block 403; body=%q", resp.StatusCode, string(body))
	}
	if got := string(body); !strings.Contains(got, "SSRF") {
		t.Fatalf("body = %q, want scanner SSRF block", got)
	}
	if cfg.ForwardProxy.Enabled {
		t.Fatal("startMCPSandboxBridge mutated caller config")
	}
}

func TestStartMCPSandboxBridge_CONNECTThroughScanner(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	targetLn, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target: %v", err)
	}
	t.Cleanup(func() { _ = targetLn.Close() })

	go func() {
		conn, acceptErr := targetLn.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 4)
		if _, readErr := io.ReadFull(conn, buf); readErr != nil {
			return
		}
		_, _ = conn.Write([]byte("pong"))
	}()

	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8"}
	cfg.ForwardProxy.Enabled = false
	parent, calls := newMCPTestParent(t, targetLn.Addr().String())
	cfg.EgressProxy.URL = parent.URL

	bridge, err := startMCPSandboxBridge(mcpSandboxBridgeStartOptions{
		Rec:         &proxy.SessionState{},
		Context:     ctx,
		Config:      cfg,
		KillSwitch:  killswitch.New(cfg),
		AuditLogger: audit.NewNop(),
	})
	if err != nil {
		t.Fatalf("startMCPSandboxBridge: %v", err)
	}
	t.Cleanup(func() { _ = bridge.Close() })

	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", bridge.SocketPath())
	if err != nil {
		t.Fatalf("dial bridge socket: %v", err)
	}
	defer func() { _ = conn.Close() }()

	target := targetLn.Addr().String()
	_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("CONNECT status = %d, want 200; body=%q", resp.StatusCode, string(body))
	}

	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write tunnel payload: %v", err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatalf("read tunnel payload: %v", err)
	}
	if string(got) != "pong" {
		t.Fatalf("tunnel echo = %q, want pong", string(got))
	}
	if calls.Load() != 1 {
		t.Fatalf("sandbox tunnel reached parent %d times", calls.Load())
	}
}

func TestStartMCPSandboxBridge_ContextCancelClosesTunnel(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	targetLn, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target: %v", err)
	}
	t.Cleanup(func() { _ = targetLn.Close() })

	targetSeen := make(chan struct{})
	go func() {
		conn, acceptErr := targetLn.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 4)
		if _, readErr := io.ReadFull(conn, buf); readErr == nil {
			close(targetSeen)
		}
		_, _ = io.Copy(io.Discard, conn)
	}()

	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8"}
	cfg.ForwardProxy.Enabled = false

	bridge, err := startMCPSandboxBridge(mcpSandboxBridgeStartOptions{
		Rec:         &proxy.SessionState{},
		Context:     ctx,
		Config:      cfg,
		KillSwitch:  killswitch.New(cfg),
		AuditLogger: audit.NewNop(),
	})
	if err != nil {
		t.Fatalf("startMCPSandboxBridge: %v", err)
	}
	t.Cleanup(func() { _ = bridge.Close() })

	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", bridge.SocketPath())
	if err != nil {
		t.Fatalf("dial bridge socket: %v", err)
	}
	defer func() { _ = conn.Close() }()

	target := targetLn.Addr().String()
	_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("CONNECT status = %d, want 200; body=%q", resp.StatusCode, string(body))
	}

	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write tunnel payload: %v", err)
	}
	select {
	case <-targetSeen:
	case <-time.After(testwait.Deadline(2 * time.Second)):
		t.Fatal("target did not receive tunnel payload before cancel")
	}

	cancel()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	if n, err := br.Read(buf); err == nil {
		t.Fatalf("read after cancel succeeded with %d byte(s), want closed tunnel", n)
	}
}

func TestStartMCPSandboxBridge_KillSwitchBlocks(t *testing.T) {
	t.Parallel()

	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.KillSwitch.Enabled = true
	cfg.KillSwitch.Message = "bridge denied"
	cfg.ForwardProxy.Enabled = false

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	bridge, err := startMCPSandboxBridge(mcpSandboxBridgeStartOptions{
		Rec:         &proxy.SessionState{},
		Context:     ctx,
		Config:      cfg,
		KillSwitch:  killswitch.New(cfg),
		AuditLogger: audit.NewNop(),
	})
	if err != nil {
		t.Fatalf("startMCPSandboxBridge: %v", err)
	}
	t.Cleanup(func() { _ = bridge.Close() })

	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", bridge.SocketPath())
	if err != nil {
		t.Fatalf("dial bridge socket: %v", err)
	}
	defer func() { _ = conn.Close() }()

	_, _ = fmt.Fprint(conn, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body=%q", resp.StatusCode, string(body))
	}
	if got := string(body); !strings.Contains(got, "kill_switch_active") {
		t.Fatalf("body = %q, want kill_switch_active", got)
	}
}

func TestMCPSandboxBridgeNeverServesMetrics(t *testing.T) {
	for _, address := range []string{"", "127.0.0.1:9091"} {
		for _, active := range []bool{false, true} {
			t.Run(fmt.Sprintf("address=%s/kill=%t", address, active), func(t *testing.T) {
				cfg := config.Defaults()
				cfg.Internal = nil
				cfg.MetricsListen = address
				cfg.KillSwitch.Enabled = active
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				bridge, err := startMCPSandboxBridge(mcpSandboxBridgeStartOptions{
					Rec:     &proxy.SessionState{},
					Context: ctx, Config: cfg, KillSwitch: killswitch.New(cfg), AuditLogger: audit.NewNop(),
				})
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = bridge.Close() }()
				for _, route := range []string{"/health", "/metrics", "/stats"} {
					conn, err := (&net.Dialer{}).DialContext(ctx, "unix", bridge.SocketPath())
					if err != nil {
						t.Fatal(err)
					}
					if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
						t.Fatal(err)
					}
					if _, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: proxy.example\r\nConnection: close\r\n\r\n", route); err != nil {
						t.Fatal(err)
					}
					resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
					if err != nil {
						_ = conn.Close()
						t.Fatal(err)
					}
					_ = resp.Body.Close()
					_ = conn.Close()
					want := http.StatusNotFound
					if route == "/health" {
						want = http.StatusOK
					}
					if route == "/stats" && active {
						want = http.StatusServiceUnavailable
					}
					if resp.StatusCode != want {
						t.Fatalf("bridge %s = %d, want %d", route, resp.StatusCode, want)
					}
				}
			})
		}
	}
}

func TestMCPSandboxBridgeMetricsUsesBoundAddress(t *testing.T) {
	if goruntime.GOOS == "darwin" {
		t.Skip("127.0.0.2 is not a configured loopback alias by default on macOS")
	}
	// The configured target represents an earlier resolution. The listener's
	// numeric address must win even when that snapshot names another local IP.
	var output bytes.Buffer
	stop, boundAddr, err := startDedicatedMetricsServer(t.Context(), "127.0.0.2:0", metrics.New(), &output)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	_, port, err := net.SplitHostPort(boundAddr)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8"}
	cfg.MetricsListen = net.JoinHostPort("127.0.0.1", port)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	bridge, err := startMCPSandboxBridge(mcpSandboxBridgeStartOptions{
		Rec:     &proxy.SessionState{},
		Context: ctx, Config: cfg, KillSwitch: killswitch.New(cfg), AuditLogger: audit.NewNop(), MetricsBoundAddr: boundAddr,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = bridge.Close() }()
	transport := &http.Transport{Proxy: nil, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", bridge.SocketPath())
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	for _, route := range []string{"/metrics", "/stats"} {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, "http://bridge/fetch?url=http://"+boundAddr+route, nil)
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		resp, doErr := client.Do(req)
		if doErr != nil {
			t.Fatal(doErr)
		}
		data, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil || resp.StatusCode != http.StatusForbidden || !bytes.Contains(data, []byte("ssrf_private_ip")) {
			t.Fatalf("agent metrics dial %s = %d, %v, %s", route, resp.StatusCode, readErr, data)
		}
	}
}

func TestMCPSandboxBridgeCloseWaitsForHijackedHandler(t *testing.T) {
	t.Run("drained", func(t *testing.T) { checkMCPSandboxBridgeClose(t, false) })
	t.Run("timed out", func(t *testing.T) { checkMCPSandboxBridgeClose(t, true) })
}

func checkMCPSandboxBridgeClose(t *testing.T, timeout bool) {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	bridge := &mcpSandboxBridge{listener: listener}
	release := make(chan struct{})
	handlerReturned := make(chan struct{})
	hijacked := make(chan error, 1)
	bridge.serve(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		defer close(handlerReturned)
		conn, _, err := http.NewResponseController(w).Hijack()
		hijacked <- err
		if err == nil {
			defer func() { _ = conn.Close() }()
			<-release
		}
	}))
	defer func() { _ = bridge.Close() }()
	defer close(release) // Also let the handler exit on a failed assertion.

	client, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	if err := client.SetDeadline(time.Now().Add(testwait.Deadline(2 * time.Second))); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(client, "GET / HTTP/1.1\r\nHost: proxy.example\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-hijacked:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(testwait.Deadline(2 * time.Second)):
		t.Fatal("handler did not hijack the connection")
	}

	closed := make(chan error, 1)
	go func() { closed <- bridge.Close() }()
	if _, err := client.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("read after shutdown = %v, want EOF", err)
	}
	if timeout {
		select {
		case err := <-closed:
			if !errors.Is(err, httpstream.ErrShutdownIncomplete) || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("bridge close = %v, want incomplete drain timeout", err)
			}
		case <-time.After(testwait.Deadline(serverShutdownTimeout + 2*time.Second)):
			t.Fatal("bridge did not report the drain timeout")
		}
		if err := bridge.Close(); !errors.Is(err, httpstream.ErrShutdownIncomplete) {
			t.Fatalf("repeat bridge close = %v, want incomplete drain", err)
		}
		return
	}
	select {
	case err := <-closed:
		t.Fatalf("bridge closed while handler was still running: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	release <- struct{}{}
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
		select {
		case <-handlerReturned:
		default:
			t.Fatal("bridge closed before the handler returned")
		}
	case <-time.After(testwait.Deadline(2 * time.Second)):
		t.Fatal("bridge did not close after the handler returned")
	}
}
