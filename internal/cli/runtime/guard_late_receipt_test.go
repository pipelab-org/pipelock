// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	guardfs "github.com/luckyPipewrench/pipelock/internal/guard"
	"github.com/luckyPipewrench/pipelock/internal/httpstream"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/proxy"
	"github.com/luckyPipewrench/pipelock/internal/sandbox"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/signing"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func TestLaunchGuard_IncompleteDrainDoesNotSeal(t *testing.T) {
	for _, chains := range []int{1, 2} {
		t.Run(strconv.Itoa(chains), func(t *testing.T) {
			workspace := t.TempDir()
			dir := filepath.Join(t.TempDir(), "evidence")
			keyPath := filepath.Join(t.TempDir(), "receipt.key")
			_, key, err := signing.GenerateKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			if err := signing.SavePrivateKey(key, keyPath); err != nil {
				t.Fatal(err)
			}
			cfg := config.Defaults()
			cfg.FlightRecorder.Enabled = true
			cfg.FlightRecorder.Dir = dir
			cfg.FlightRecorder.SigningKeyPath = keyPath
			cfg.FlightRecorder.SignCheckpoints = true
			cfg.FlightRecorder.RequireReceipts = true
			cfg.FlightRecorder.ReceiptChains = chains
			err = launchGuard(GuardLaunchOptions{
				Context: t.Context(), Config: cfg, Workspace: workspace,
				Command: []string{"/usr/bin/true"}, Stderr: io.Discard,
			}, func(launch sandbox.StandaloneLaunchConfig) error {
				proof := guardfs.NewExecutionProof(
					guardfs.EnforcementRecord{State: guardfs.EnforcementEnforced, Mechanism: "landlock", Coverage: guardfs.CoverageFull},
					guardfs.ExecControlOptions{PolicyHash: launch.GuardPolicyHash, Workspace: workspace, TempDir: workspace, Binary: "/usr/bin/true"},
					[]string{"/usr/bin/true"},
				)
				encoded, marshalErr := json.Marshal(proof)
				if marshalErr != nil {
					return marshalErr
				}
				if err := launch.GuardAppliedPreExec(workspace, encoded); err != nil {
					return err
				}
				return httpstream.ErrShutdownIncomplete
			})
			if !errors.Is(err, httpstream.ErrShutdownIncomplete) {
				t.Fatalf("launchGuard = %v, want incomplete shutdown", err)
			}
			var evidence strings.Builder
			evidenceFS := os.DirFS(dir)
			err = fs.WalkDir(evidenceFS, ".", func(path string, entry fs.DirEntry, walkErr error) error {
				if walkErr != nil || entry.IsDir() {
					return walkErr
				}
				data, readErr := fs.ReadFile(evidenceFS, path)
				if readErr != nil {
					return readErr
				}
				evidence.Write(data)
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(evidence.String(), "session_open") {
				t.Fatal("positive control: no session_open recorded")
			}
			for _, seal := range []string{"session_close", "transcript_root"} {
				if strings.Contains(evidence.String(), seal) {
					t.Errorf("incomplete drain produced %s", seal)
				}
			}
		})
	}
}

func TestSingleConnProxyHandlerWaitsForHijackedConnect(t *testing.T) {
	t.Parallel()

	entered := make(chan struct{})
	hijacked := make(chan struct{})
	release := make(chan struct{})

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		conn, _, err := hj.Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		close(hijacked)
		<-release
	})

	server, client := net.Pipe()
	defer func() { _ = client.Close() }()

	done := make(chan struct{})
	go func() {
		defer close(done)
		serveSingleProxyConn(server, handler)
	}()

	if _, err := io.WriteString(client, "CONNECT api.vendor.example:443 HTTP/1.1\r\nHost: api.vendor.example:443\r\n\r\n"); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	<-entered
	<-hijacked

	select {
	case <-done:
		close(release)
		t.Fatal("proxy handler returned while hijacked CONNECT handler was still active")
	case <-time.After(100 * time.Millisecond):
	}

	close(release)
	<-done
}

func TestSingleConnProxyHandlerHTTPPipelineAndPanic(t *testing.T) {
	for _, panics := range []bool{false, true} {
		t.Run(strconv.FormatBool(panics), func(t *testing.T) {
			server, client := net.Pipe()
			defer func() { _ = client.Close() }()
			done := make(chan struct{})
			go func() {
				defer close(done)
				serveSingleProxyConn(server, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					if panics {
						panic(http.ErrAbortHandler)
					}
					w.WriteHeader(http.StatusNoContent)
				}))
			}()
			writeDone := make(chan struct{})
			go func() {
				defer close(writeDone)
				_, _ = io.WriteString(client, "GET / HTTP/1.1\r\nHost: api.vendor.example\r\n\r\nGET / HTTP/1.1\r\nHost: api.vendor.example\r\nConnection: close\r\n\r\n")
			}()
			reader := bufio.NewReader(client)
			for range 2 {
				resp, err := http.ReadResponse(reader, nil)
				if panics {
					if err == nil {
						_ = resp.Body.Close()
						t.Fatal("panicking handler returned a response")
					}
					break
				}
				if err != nil {
					t.Fatal(err)
				}
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusNoContent {
					t.Fatalf("status = %d", resp.StatusCode)
				}
			}
			<-writeDone
			select {
			case <-done:
			case <-time.After(testwait.Deadline(5 * time.Second)):
				t.Fatal("connection lifecycle did not finish")
			}
		})
	}
}

func TestLaunchGuard_InFlightConnectDrainsBeforeSealAndLateConnectRefused(t *testing.T) {
	workspace := filepath.Join(t.TempDir(), "workspace")
	if err := os.Mkdir(workspace, 0o750); err != nil {
		t.Fatal(err)
	}
	evidenceDir := filepath.Join(t.TempDir(), "evidence")
	keyPath := filepath.Join(t.TempDir(), "receipt.key")
	_, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := signing.SavePrivateKey(priv, keyPath); err != nil {
		t.Fatal(err)
	}

	upstreamLn, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = upstreamLn.Close() }()
	upstreamAccepted := make(chan net.Conn, 1)
	go func() {
		for {
			c, acceptErr := upstreamLn.Accept()
			if acceptErr != nil {
				return
			}
			select {
			case upstreamAccepted <- c:
			default:
				_ = c.Close()
			}
		}
	}()
	upstreamAddr := upstreamLn.Addr().String()
	host, portStr, err := net.SplitHostPort(upstreamAddr)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		t.Fatal(err)
	}

	cfg := config.Defaults()
	cfg.FlightRecorder.Enabled = true
	cfg.FlightRecorder.Dir = evidenceDir
	cfg.FlightRecorder.SigningKeyPath = keyPath
	cfg.FlightRecorder.RequireReceipts = true
	cfg.FlightRecorder.SignCheckpoints = true
	cfg.Guard.Services = []config.GuardService{{
		Name:     "local-upstream",
		Protocol: "tcp",
		Host:     host,
		Port:     uint16(port),
	}}
	// Allow loopback CONNECT for this local test upstream.
	cfg.Internal = nil

	var capturedHandler func(net.Conn)
	launchErr := launchGuard(GuardLaunchOptions{
		Context:   t.Context(),
		Config:    cfg,
		Workspace: workspace,
		Command:   []string{"/usr/bin/true"},
		Stderr:    io.Discard,
	}, func(launch sandbox.StandaloneLaunchConfig) error {
		capturedHandler = launch.ProxyHandler
		proof := guardfs.NewExecutionProof(
			guardfs.EnforcementRecord{
				State:     guardfs.EnforcementEnforced,
				Mechanism: "landlock",
				Coverage:  guardfs.CoverageFull,
				Withheld:  []string{guardfs.ReferWithheldReason},
			},
			guardfs.ExecControlOptions{
				PolicyHash: launch.GuardPolicyHash,
				Workspace:  workspace,
				TempDir:    workspace,
				Binary:     "/usr/bin/true",
			},
			[]string{"/usr/bin/true"},
		)
		encoded, marshalErr := json.Marshal(proof)
		if marshalErr != nil {
			return marshalErr
		}
		if err := launch.GuardAppliedPreExec(workspace, encoded); err != nil {
			return err
		}

		serverConn, clientConn := net.Pipe()
		handlerDone := make(chan struct{})
		go func() {
			defer close(handlerDone)
			launch.ProxyHandler(serverConn)
		}()

		req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", upstreamAddr, upstreamAddr)
		if _, err := io.WriteString(clientConn, req); err != nil {
			return fmt.Errorf("write CONNECT: %w", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(clientConn), &http.Request{Method: http.MethodConnect})
		if err != nil {
			return fmt.Errorf("read CONNECT response: %w", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("CONNECT status = %d, want 200", resp.StatusCode)
		}
		upConn := <-upstreamAccepted

		// While the hijacked CONNECT tunnel is open, ProxyHandler must NOT
		// have returned yet.
		select {
		case <-handlerDone:
			_ = upConn.Close()
			_ = clientConn.Close()
			return fmt.Errorf("ProxyHandler returned while CONNECT tunnel was still open")
		default:
		}

		// Closing the client connection (as standaloneProxyServer.stopWithin does)
		// must drain the handler cleanly before launchStandalone returns.
		_ = clientConn.Close()
		_ = upConn.Close()
		<-handlerDone
		return nil
	})
	if launchErr != nil {
		t.Fatalf("launchGuard: %v", launchErr)
	}

	// Simulate a late CONNECT arriving after evidence.close() has sealed the
	// chain: with require_receipts enabled it must be refused (403), never
	// silently allowed without a receipt, and must not corrupt the chain.
	lateServer, lateClient := net.Pipe()
	lateDone := make(chan struct{})
	go func() {
		defer close(lateDone)
		capturedHandler(lateServer)
	}()
	// Note: launchGuard's ctx was canceled on return, so ProxyHandler may close
	// lateServer immediately or return 403; either way it must NOT return 200.
	go func() {
		_, _ = io.WriteString(lateClient, fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", upstreamAddr, upstreamAddr))
	}()
	resp, readErr := http.ReadResponse(bufio.NewReader(lateClient), &http.Request{Method: http.MethodConnect})
	if readErr == nil {
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Fatal("late CONNECT after seal was unexpectedly allowed with 200")
		}
	}
	_ = lateClient.Close()
	<-lateDone

	// Next launch with the same config and recorder directory must verify the
	// predecessor session cleanly.
	sc, err := scanner.New(cfg)
	if err != nil {
		t.Fatalf("scanner.New: %v", err)
	}
	t.Cleanup(sc.Close)
	nextEvidence, err := newGuardEvidence(t.Context(), cfg, sc, metrics.New(), io.Discard)
	if err != nil {
		t.Fatalf("next Guard launch predecessor verification failed: %v", err)
	}
	nextEvidence.close()
}

func TestGuardProxy_RefusesConnectAfterSessionCloseBeforeRoot(t *testing.T) {
	workspace := filepath.Join(t.TempDir(), "workspace")
	if err := os.Mkdir(workspace, 0o750); err != nil {
		t.Fatal(err)
	}
	evidenceDir := filepath.Join(t.TempDir(), "evidence")
	keyPath := filepath.Join(t.TempDir(), "receipt.key")
	_, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := signing.SavePrivateKey(priv, keyPath); err != nil {
		t.Fatal(err)
	}

	upstreamLn, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = upstreamLn.Close() }()
	upstreamDialed := make(chan struct{}, 1)
	go func() {
		c, acceptErr := upstreamLn.Accept()
		if acceptErr != nil {
			return
		}
		_ = c.Close()
		upstreamDialed <- struct{}{}
	}()
	upstreamAddr := upstreamLn.Addr().String()
	host, portStr, err := net.SplitHostPort(upstreamAddr)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		t.Fatal(err)
	}

	cfg := config.Defaults()
	cfg.ForwardProxy.Enabled = true
	cfg.FlightRecorder.Enabled = true
	cfg.FlightRecorder.Dir = evidenceDir
	cfg.FlightRecorder.SigningKeyPath = keyPath
	cfg.FlightRecorder.RequireReceipts = true
	cfg.FlightRecorder.SignCheckpoints = true
	cfg.Guard.Services = []config.GuardService{{
		Name:     "local-upstream",
		Protocol: "tcp",
		Host:     host,
		Port:     uint16(port),
	}}
	cfg.Internal = nil

	grants, err := guardDestinationGrants(cfg.Guard.Services)
	if err != nil {
		t.Fatal(err)
	}
	sc, err := scanner.NewWithOptions(cfg, scanner.Options{DestinationGrants: grants})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sc.Close)

	logger, err := audit.NewWithStream("json", "stderr", "", false, false, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(logger.Close)

	m := metrics.New()
	evidence, err := newGuardEvidence(t.Context(), cfg, sc, m, io.Discard)
	if err != nil {
		t.Fatalf("newGuardEvidence: %v", err)
	}
	evidence.onRequiredFailure = func(error) {}
	p, err := proxy.New(cfg, logger, sc, m, evidence.proxyOptions...)
	if err != nil {
		evidence.close()
		t.Fatalf("proxy.New: %v", err)
	}
	defer p.Close()

	proof := guardfs.NewExecutionProof(
		guardfs.EnforcementRecord{
			State:     guardfs.EnforcementEnforced,
			Mechanism: "landlock",
			Coverage:  guardfs.CoverageFull,
		},
		guardfs.ExecControlOptions{
			PolicyHash: cfg.CanonicalPolicyHash(),
			Workspace:  workspace,
			TempDir:    workspace,
			Binary:     "/usr/bin/true",
		},
		[]string{"/usr/bin/true"},
	)
	if err := evidence.activate(proof); err != nil {
		evidence.close()
		t.Fatalf("evidence.activate: %v", err)
	}

	// Emit session_close directly WITHOUT EmitTranscriptRoot yet to force the
	// exact window between session_close and transcript_root.
	if err := evidence.emitter.EmitSessionClose(sessionCloseReasonGracefulShutdown); err != nil {
		evidence.close()
		t.Fatalf("EmitSessionClose: %v", err)
	}

	serverConn, clientConn := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveSingleProxyConn(serverConn, p.Handler())
	}()

	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", upstreamAddr, upstreamAddr)
	if _, err := io.WriteString(clientConn, req); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(clientConn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("late CONNECT after session_close status = %d, want 403 or 503", resp.StatusCode)
	}
	_ = clientConn.Close()
	<-done

	select {
	case <-upstreamDialed:
		t.Fatal("upstream was dialed for a CONNECT whose required receipt was refused after session_close")
	default:
	}

	// Finish sealing and verify the next Guard launch accepts the predecessor.
	evidence.close()

	nextEvidence, err := newGuardEvidence(t.Context(), cfg, sc, metrics.New(), io.Discard)
	if err != nil {
		t.Fatalf("next Guard launch predecessor verification failed: %v", err)
	}
	nextEvidence.close()
}
