// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/proxy"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/signing"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func TestServer_ShutdownDeadlineDoesNotSealTranscriptRoot(t *testing.T) {
	t.Run("running", func(t *testing.T) { testServerShutdownDeadlineDoesNotSeal(t, false) })
	t.Run("startup_failure", func(t *testing.T) { testServerShutdownDeadlineDoesNotSeal(t, true) })
}

func testServerShutdownDeadlineDoesNotSeal(t *testing.T, bindFailure bool) {
	t.Helper()
	recorderDir := t.TempDir()
	keyPath := filepath.Join(t.TempDir(), "flight-recorder.key")
	_, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := signing.SavePrivateKey(priv, keyPath); err != nil {
		t.Fatal(err)
	}
	cfgPath := writeServerTestConfig(t, "mode: balanced\nflight_recorder:\n  enabled: true\n  dir: "+strconv.Quote(recorderDir)+"\n  signing_key_path: "+strconv.Quote(keyPath)+"\n")
	listen := serverTestEphemeralListen
	if bindFailure {
		reserved, listenErr := (&net.ListenConfig{}).Listen(t.Context(), "tcp", listen)
		if listenErr != nil {
			t.Fatal(listenErr)
		}
		t.Cleanup(func() { _ = reserved.Close() })
		listen = reserved.Addr().String()
	}
	s, buf := newTestServerForStart(t, func(o *ServerOpts) {
		o.ConfigFile = cfgPath
		o.Listen = listen
		o.ListenChanged = true
	})
	e := s.liveReceiptEmitter()
	if e == nil {
		t.Fatal("signed emitter missing")
	}
	if err := e.Emit(receipt.EmitOpts{
		ActionID: receipt.NewActionID(), Verdict: config.ActionAllow,
		Transport: "forward", Method: http.MethodGet, Target: "https://api.vendor.example/",
	}); err != nil {
		t.Fatal(err)
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	var released atomic.Bool
	releaseHandler := func() {
		if released.CompareAndSwap(false, true) {
			close(release)
		}
	}
	t.Cleanup(releaseHandler)
	srv := newHTTPServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "response sent")
		w.(http.Flusher).Flush()
		close(entered)
		<-release
	}))
	// The runtime calls ShutdownAgentServers again after proxy.Start returns.
	// Hold the handler through the first shutdown deadline, then release on
	// that second call so deferred cleanup can finish without a timing guess.
	var shutdowns atomic.Int32
	srv.RegisterOnShutdown(func() {
		if shutdowns.Add(1) == 2 {
			releaseHandler()
		}
	})
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", serverTestEphemeralListen)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	s.proxy.RegisterAgentServer(srv)
	go func() { _ = srv.Serve(ln) }()
	client := &http.Client{Timeout: 20 * time.Second}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+ln.Addr().String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	<-entered
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	returned := runJoined(t, ctx, s.Start, releaseHandler)
	if !bindFailure {
		waitForServerOutput(t, buf, "Pipelock")
		cancel()
	}
	select {
	case err := <-returned:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Start = %v, want shutdown deadline error", err)
		}
	case <-time.After(testwait.Deadline(20 * time.Second)):
		t.Fatal("Start did not finish after shutdown deadline")
	}
	for _, marker := range []string{"transcript_root", "session_close"} {
		if evidenceDirContains(t, recorderDir, marker) {
			t.Errorf("incomplete shutdown wrote %s", marker)
		}
	}
}

// evidenceDirContains reports whether any evidence file in dir contains the
// given substring. Used to assert a transcript_root entry was written without
// coupling the test to the recorder's on-disk entry schema.
func evidenceDirContains(t *testing.T, dir, substr string) bool {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read evidence dir: %v", err)
	}
	for _, de := range entries {
		if de.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Clean(filepath.Join(dir, de.Name())))
		if err != nil {
			t.Fatalf("read evidence file %s: %v", de.Name(), err)
		}
		if strings.Contains(string(data), substr) {
			return true
		}
	}
	return false
}

// TestServer_SealTranscriptRoot_NoRecorderIsNoOp proves the seal is a safe no-op
// when no recorder/emitter is wired (the on-by-default-but-inert case: enabled
// with no dir). Shutdown must not panic or error when there is nothing to seal.
func TestServer_SealTranscriptRoot_NoRecorderIsNoOp(t *testing.T) {
	// Default config has flight_recorder enabled but no dir, so no emitter is
	// built and liveReceiptEmitter() returns nil.
	s, _ := newTestServer(t, func(o *ServerOpts) {
		o.Listen = serverTestEphemeralListen
		o.ListenChanged = true
	})
	if e := s.liveReceiptEmitter(); e != nil {
		t.Fatalf("expected nil live emitter with no recorder dir, got %v", e)
	}
	// Must not panic.
	if err := s.sealTranscriptRoot(); err != nil {
		t.Fatalf("seal transcript root: %v", err)
	}
}

// TestServer_SealTranscriptRoot_SecondSealLogsError covers the error branch of
// sealTranscriptRoot: once the chain is sealed, a second seal returns
// ErrRootAlreadyEmitted, which must be logged (best-effort) rather than panic or
// propagate. Uses the live emitter directly (no full shutdown needed).
func TestServer_SealTranscriptRoot_SecondSealLogsError(t *testing.T) {
	recorderDir := t.TempDir()
	keyPath := filepath.Join(t.TempDir(), "flight-recorder.key")
	_, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	if err := signing.SavePrivateKey(priv, keyPath); err != nil {
		t.Fatalf("save signing key: %v", err)
	}
	cfgPath := writeServerTestConfig(t, strings.Join([]string{
		"mode: balanced",
		"flight_recorder:",
		"  enabled: true",
		"  dir: " + strconv.Quote(recorderDir),
		"  signing_key_path: " + strconv.Quote(keyPath),
		"",
	}, "\n"))

	s, _ := newTestServer(t, func(o *ServerOpts) {
		o.ConfigFile = cfgPath
		o.Listen = serverTestEphemeralListen
		o.ListenChanged = true
	})

	e := s.liveReceiptEmitter()
	if e == nil {
		t.Fatal("live receipt emitter is nil; recorder did not wire a signed emitter")
	}
	if err := e.Emit(receipt.EmitOpts{
		ActionID:  receipt.NewActionID(),
		Verdict:   config.ActionAllow,
		Transport: "forward",
		Method:    http.MethodGet,
		Target:    "https://example.com/",
	}); err != nil {
		t.Fatalf("seed Emit: %v", err)
	}

	if err := s.sealTranscriptRoot(); err != nil {
		t.Fatalf("seal transcript root: %v", err)
	}
	if err := s.sealTranscriptRoot(); err == nil {
		t.Fatal("second seal returned nil, want the already-sealed error")
	}

	if !evidenceDirContains(t, recorderDir, "transcript_root") {
		t.Fatal("first seal did not write a transcript_root")
	}
}

// TestServer_GracefulShutdownSealsTranscriptRoot proves F4: a clean shutdown
// wires EmitTranscriptRoot, sealing the receipt chain with a transcript_root
// (the completeness anchor). Without this, a chain truncated by a clean exit
// verifies as VALID with no signal that the tail is missing.
//
// Scope note (clean-exit-only): this covers the graceful path. A SIGKILL kills
// the process before any deferred seal runs, so the tail is truncated with no
// root - that case needs an external/periodic anchor and is intentionally not
// closed here (and is not testable in-process, since killing the test process
// would take the test with it).
func TestServer_GracefulShutdownSealsTranscriptRoot(t *testing.T) {
	recorderDir := t.TempDir()
	keyPath := filepath.Join(t.TempDir(), "flight-recorder.key")
	_, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	if err := signing.SavePrivateKey(priv, keyPath); err != nil {
		t.Fatalf("save signing key: %v", err)
	}

	cfgPath := writeServerTestConfig(t, strings.Join([]string{
		"mode: balanced",
		"flight_recorder:",
		"  enabled: true",
		"  dir: " + strconv.Quote(recorderDir),
		"  signing_key_path: " + strconv.Quote(keyPath),
		"",
	}, "\n"))

	s, buf := newTestServerForStart(t, func(o *ServerOpts) {
		o.ConfigFile = cfgPath
		o.Listen = serverTestEphemeralListen
		o.ListenChanged = true
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := runJoined(t, ctx, s.Start, nil)

	waitForServerCancel(t, s)
	waitForServerOutput(t, buf, "flight recorder enabled")

	// Seed at least one receipt so the transcript root is non-trivial
	// (EmitTranscriptRoot is a no-op on an empty chain). Use the LIVE emitter -
	// the same instance the proxy decision paths emit through.
	e := s.liveReceiptEmitter()
	if e == nil {
		t.Fatal("live receipt emitter is nil; recorder did not wire a signed emitter")
	}
	if err := e.Emit(receipt.EmitOpts{
		ActionID:  receipt.NewActionID(),
		Verdict:   config.ActionAllow,
		Transport: "forward",
		Method:    http.MethodGet,
		Target:    "https://example.com/",
	}); err != nil {
		t.Fatalf("seed Emit: %v", err)
	}

	// A rotation can retire the live signer before publishing its replacement.
	// Shutdown must exclude reloads before the first durable close write.
	waitForServerOutput(t, buf, "Listen:")
	var sawClose atomic.Bool
	s.recorder.SetSyncForTest(func(f *os.File) error {
		if !s.shuttingDown.Load() {
			t.Error("receipt seal started while a signer reload could still publish")
		}
		sawClose.Store(true)
		return f.Sync()
	})
	if err := s.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	select {
	case startErr := <-errCh:
		if startErr != nil {
			t.Fatalf("Start returned error after Shutdown: %v", startErr)
		}
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("Start did not return within 5s of Shutdown")
	}

	if !sawClose.Load() {
		t.Fatal("no durable receipt close observed")
	}
	if !evidenceDirContains(t, recorderDir, "transcript_root") {
		t.Fatalf("graceful shutdown did not seal a transcript_root in %s", recorderDir)
	}
}

// closeErrListener fails its Close, which http.Server.Shutdown reports as a
// drain failure without waiting out the grace period. accepting closes on the
// first Accept, after Serve has registered the listener with the server.
type closeErrListener struct {
	net.Listener
	err       error
	accepting chan struct{}
	once      *sync.Once
}

func (l closeErrListener) Accept() (net.Conn, error) {
	l.once.Do(func() { close(l.accepting) })
	return l.Listener.Accept()
}

func (l closeErrListener) Close() error {
	_ = l.Listener.Close()
	return l.err
}

// Agent listeners unbound earlier by a license path that did not drain leave
// the run unsealed, even though the final shutdown drains cleanly.
func TestServer_EarlierAgentDrainFailureLeavesRunUnsealed(t *testing.T) {
	recorderDir := t.TempDir()
	keyPath := filepath.Join(t.TempDir(), "flight-recorder.key")
	_, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	if err := signing.SavePrivateKey(priv, keyPath); err != nil {
		t.Fatalf("save signing key: %v", err)
	}
	cfgPath := writeServerTestConfig(t, strings.Join([]string{
		"mode: balanced",
		"flight_recorder:",
		"  enabled: true",
		"  dir: " + strconv.Quote(recorderDir),
		"  signing_key_path: " + strconv.Quote(keyPath),
		"",
	}, "\n"))
	s, buf := newTestServerForStart(t, func(o *ServerOpts) {
		o.ConfigFile = cfgPath
		o.Listen = serverTestEphemeralListen
		o.ListenChanged = true
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := runJoined(t, ctx, s.Start, nil)
	waitForServerCancel(t, s)
	waitForServerOutput(t, buf, "flight recorder enabled")

	e := s.liveReceiptEmitter()
	if e == nil {
		t.Fatal("live receipt emitter is nil; recorder did not wire a signed emitter")
	}
	if err := e.Emit(receipt.EmitOpts{
		ActionID:  receipt.NewActionID(),
		Verdict:   config.ActionAllow,
		Transport: "forward",
		Method:    http.MethodGet,
		Target:    "https://example.com/",
	}); err != nil {
		t.Fatalf("seed Emit: %v", err)
	}

	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	agentSrv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.NotFoundHandler()}
	s.proxy.RegisterAgentServer(agentSrv)
	agentLn := closeErrListener{Listener: ln, err: errors.New("agent listener close failed"), accepting: make(chan struct{}), once: &sync.Once{}}
	go func() { _ = agentSrv.Serve(agentLn) }()
	// Shutdown only reports the listener failure once Serve tracks the
	// listener, which it does before its first Accept.
	select {
	case <-agentLn.accepting:
	case <-time.After(testwait.Deadline(10 * time.Second)):
		t.Fatal("agent server never called Accept")
	}
	// Drive the real license-expiry entrypoint, not the helper, so the test
	// fails if that path stops recording an incomplete agent drain.
	s.expireLicensedRuntime()
	if !s.agentDrainIncomplete.Load() {
		t.Fatal("license expiry did not record the incomplete agent drain")
	}
	waitForServerOutput(t, buf, "agent listener drain incomplete")

	if err := s.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	select {
	case startErr := <-errCh:
		if !errors.Is(startErr, proxy.ErrShutdownIncomplete) {
			t.Fatalf("Start = %v, want ErrShutdownIncomplete", startErr)
		}
	case <-time.After(testwait.Deadline(10 * time.Second)):
		t.Fatal("Start did not return within 10s of Shutdown")
	}
	for _, marker := range []string{"transcript_root", "session_close"} {
		if evidenceDirContains(t, recorderDir, marker) {
			t.Errorf("run with an incomplete agent drain wrote %s", marker)
		}
	}
}
