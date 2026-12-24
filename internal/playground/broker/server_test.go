// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package broker

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/playground"
	"github.com/luckyPipewrench/pipelock/internal/playground/livechat"
	"github.com/luckyPipewrench/pipelock/internal/signing"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

const (
	brokerTestCode     = "outer-code"
	brokerTestImage    = "registry.example/playground:test"
	brokerTestState    = "contained"
	brokerTestCapacity = 4
)

type serverFakeProvider struct {
	mu          sync.Mutex
	targets     []string
	created     []MachineSpec
	destroyed   []string
	createErr   error
	waitErr     error
	destroyedCh chan string
}

type blockingBundleWriter struct {
	http.ResponseWriter
	entered chan struct{}
	release <-chan struct{}
}

func (w *blockingBundleWriter) Write(p []byte) (int, error) {
	select {
	case w.entered <- struct{}{}:
	default:
	}
	<-w.release
	return w.ResponseWriter.Write(p)
}

type serverFakeHumanVerifier struct {
	mu     sync.Mutex
	err    error
	tokens []string
	ips    []string
}

func (v *serverFakeHumanVerifier) Verify(_ context.Context, token, remoteIP string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.tokens = append(v.tokens, token)
	v.ips = append(v.ips, remoteIP)
	return v.err
}

func (v *serverFakeHumanVerifier) calls() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.tokens)
}

func (v *serverFakeHumanVerifier) setErr(err error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.err = err
}

func (p *serverFakeProvider) CreateMachine(_ context.Context, spec MachineSpec) (*Machine, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.createErr != nil {
		return nil, p.createErr
	}
	if len(p.targets) == 0 {
		return nil, errors.New("no fake VM target")
	}
	target := p.targets[0]
	p.targets = p.targets[1:]
	id := fmt.Sprintf("vm-%d", len(p.created)+1)
	p.created = append(p.created, spec)
	return &Machine{ID: id, State: "started", PrivateIP: target}, nil
}

func (p *serverFakeProvider) WaitReady(_ context.Context, _ string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.waitErr
}

func (p *serverFakeProvider) DestroyMachine(_ context.Context, id string) error {
	p.mu.Lock()
	p.destroyed = append(p.destroyed, id)
	ch := p.destroyedCh
	p.mu.Unlock()
	if ch != nil {
		select {
		case ch <- id:
		default:
		}
	}
	return nil
}

func (p *serverFakeProvider) ListManagedMachines(_ context.Context) ([]Machine, error) {
	return nil, nil
}

func (p *serverFakeProvider) createdCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.created)
}

func (p *serverFakeProvider) destroyedCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.destroyed)
}

func (p *serverFakeProvider) createdEnv(index int) map[string]string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.created[index].Env
}

type fakeVM struct {
	t               *testing.T
	token           string
	sessionID       string
	expiresAt       time.Time
	sessionCodes    chan string
	messages        chan string
	streamStarted   chan struct{}
	streamRelease   chan struct{}
	bundleStatus    int
	rawBundleStatus int
	rawFailOnce     atomic.Bool
	bundleHits      atomic.Int32
	// bundleHold, when non-nil, blocks a bundle response whose os matches
	// bundleHoldOS until the channel is closed; bundleHeld signals (once) that
	// such a request has reached the block. Used to drive concurrent-download
	// race tests deterministically.
	bundleHoldOS string
	bundleHold   chan struct{}
	bundleHeld   chan struct{}
	server       *httptest.Server
}

func newFakeVM(t *testing.T, token string) *fakeVM {
	t.Helper()
	vm := &fakeVM{
		t:             t,
		token:         token,
		sessionID:     "sid-" + token,
		expiresAt:     time.Now().Add(time.Minute).UTC(),
		sessionCodes:  make(chan string, 4),
		messages:      make(chan string, 4),
		streamStarted: make(chan struct{}),
		streamRelease: make(chan struct{}),
		bundleStatus:  http.StatusOK,
	}
	vm.server = httptest.NewServer(http.HandlerFunc(vm.handle))
	t.Cleanup(vm.server.Close)
	return vm
}

func (vm *fakeVM) targetHost(t *testing.T) string {
	t.Helper()
	u, err := url.Parse(vm.server.URL)
	if err != nil {
		t.Fatalf("parse fake VM URL: %v", err)
	}
	return u.Host
}

func (vm *fakeVM) handle(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case livechat.RouteSession:
		var req sessionRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeBrokerErr(w, http.StatusBadRequest, "bad session request")
			return
		}
		vm.sessionCodes <- req.Code
		writeBrokerJSON(w, http.StatusOK, vmSessionResponse{
			Token:     vm.token,
			SessionID: vm.sessionID,
			ExpiresAt: vm.expiresAt.Format(time.RFC3339Nano),
			State:     brokerTestState,
		})
	case livechat.RouteMessage:
		var req struct {
			Token   string `json:"token"`
			Message string `json:"message"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeBrokerErr(w, http.StatusBadRequest, "bad message")
			return
		}
		if req.Token != vm.token {
			writeBrokerErr(w, http.StatusForbidden, "wrong VM")
			return
		}
		vm.messages <- req.Message
		writeBrokerJSON(w, http.StatusAccepted, map[string]string{"status": "accepted"})
	case livechat.RouteStream:
		if r.URL.Query().Get("token") != vm.token {
			writeBrokerErr(w, http.StatusForbidden, "wrong VM")
			return
		}
		flusher, ok := w.(http.Flusher)
		if !ok {
			writeBrokerErr(w, http.StatusInternalServerError, "streaming unsupported")
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "data: {\"phase\":\"first\"}\n\n")
		flusher.Flush()
		close(vm.streamStarted)
		select {
		case <-vm.streamRelease:
		case <-r.Context().Done():
		}
		_, _ = fmt.Fprint(w, "event: done\ndata: {}\n\n")
		flusher.Flush()
	case livechat.RouteBundle:
		if r.URL.Query().Get("token") != vm.token {
			writeBrokerErr(w, http.StatusForbidden, "wrong VM")
			return
		}
		vm.bundleHits.Add(1)
		osParam := r.URL.Query().Get("os")
		if vm.bundleHold != nil && osParam == vm.bundleHoldOS {
			if vm.bundleHeld != nil {
				select {
				case vm.bundleHeld <- struct{}{}:
				default:
				}
			}
			<-vm.bundleHold
		}
		status := vm.bundleStatus
		if osParam == "" {
			if vm.rawFailOnce.Swap(false) {
				status = http.StatusServiceUnavailable
			} else if vm.rawBundleStatus != 0 {
				status = vm.rawBundleStatus
			}
		}
		if osParam != "" {
			w.Header().Set("Content-Type", "application/zip")
			w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", "kit-"+osParam+".zip"))
			w.WriteHeader(status)
			_, _ = w.Write([]byte("kit-" + osParam + "-" + vm.token))
		} else {
			w.Header().Set("Content-Type", "application/gzip")
			w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", "bundle.tar.gz"))
			w.WriteHeader(status)
			_, _ = w.Write([]byte("bundle-" + vm.token))
		}
	default:
		writeBrokerErr(w, http.StatusNotFound, "not found")
	}
}

func newBrokerTestServer(t *testing.T, provider *serverFakeProvider, cfg ServerConfig) (*Server, *httptest.Server) {
	t.Helper()
	gate, err := livechat.NewGate(livechat.GateConfig{
		Secret:   testBrokerSecret(),
		Codes:    []livechat.CodeSpec{{Code: brokerTestCode}},
		TokenTTL: time.Minute,
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	lm, err := NewLeaseManager(LeaseConfig{
		Provider:    provider,
		Concurrency: livechat.NewConcurrencyLimiter(brokerTestCapacity),
		Image:       brokerTestImage,
	})
	if err != nil {
		t.Fatalf("NewLeaseManager: %v", err)
	}
	cfg.Leases = lm
	cfg.Gate = gate
	if cfg.IPRate.Burst == 0 {
		cfg.IPRate = livechat.RateConfig{RefillPerSec: 1000, Burst: 1000}
	}
	if cfg.CodeRate.Burst == 0 {
		cfg.CodeRate = livechat.RateConfig{RefillPerSec: 1000, Burst: 1000}
	}
	if cfg.KitBuilder == nil {
		cfg.KitBuilder = func(_ context.Context, osName playground.VerifyKitOS, raw []byte) ([]byte, string, error) {
			return []byte("kit-" + string(osName) + "-" + strings.TrimPrefix(string(raw), "bundle-")), "kit.zip", nil
		}
	}
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		ts.Close()
		srv.Close()
	})
	return srv, ts
}

func testBrokerSecret() []byte {
	return []byte("0123456789abcdef0123456789abcdef")
}

func testBrokerGate(t *testing.T) *livechat.Gate {
	t.Helper()
	gate, err := livechat.NewGate(livechat.GateConfig{
		Secret:   testBrokerSecret(),
		Codes:    []livechat.CodeSpec{{Code: brokerTestCode}},
		TokenTTL: time.Minute,
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	return gate
}

func testLeaseManager(t *testing.T, provider MachineProvider) *LeaseManager {
	t.Helper()
	lm, err := NewLeaseManager(LeaseConfig{
		Provider:    provider,
		Concurrency: livechat.NewConcurrencyLimiter(brokerTestCapacity),
		Image:       brokerTestImage,
	})
	if err != nil {
		t.Fatalf("NewLeaseManager: %v", err)
	}
	return lm
}

func postBrokerSession(t *testing.T, ts *httptest.Server) (int, vmSessionResponse) {
	t.Helper()
	resp := postBrokerJSON(t, ts.URL+livechat.RouteSession, sessionRequest{Code: brokerTestCode})
	defer func() { _ = resp.Body.Close() }()
	var body vmSessionResponse
	if resp.StatusCode == http.StatusOK {
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatalf("decode session response: %v", err)
		}
	} else {
		_, _ = io.Copy(io.Discard, resp.Body)
	}
	return resp.StatusCode, body
}

func postBrokerMessage(t *testing.T, ts *httptest.Server, token, msg string) *http.Response {
	t.Helper()
	return postBrokerJSON(t, ts.URL+livechat.RouteMessage, map[string]string{"token": token, "message": msg})
}

func postBrokerJSON(t *testing.T, rawURL string, body any) *http.Response {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(b))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	return resp
}

func getBroker(t *testing.T, rawURL string) *http.Response {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	return resp
}

func expectDestroyed(t *testing.T, ch <-chan string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(testwait.Deadline(2 * time.Second)):
		t.Fatal("timed out waiting for fake VM destroy")
	}
}

func TestNewServerValidationDefaultsAndClose(t *testing.T) {
	provider := &serverFakeProvider{}
	lm := testLeaseManager(t, provider)
	gate := testBrokerGate(t)
	if _, err := NewServer(ServerConfig{Gate: gate}); err == nil {
		t.Fatal("missing lease manager should error")
	}
	if _, err := NewServer(ServerConfig{Leases: lm}); err == nil {
		t.Fatal("missing gate should error")
	}
	if _, err := NewServer(ServerConfig{Leases: lm, Gate: gate, DeadlineGrace: -1}); err == nil {
		t.Fatal("negative deadline grace should error")
	}
	if _, err := NewServer(ServerConfig{Leases: lm, Gate: gate, PerIPDailyBudget: -1}); err == nil {
		t.Fatal("negative daily budget should error")
	}
	if _, err := NewServer(ServerConfig{Leases: lm, Gate: gate, RequireDelegatedSigning: true}); err == nil {
		t.Fatal("required delegated signing without a root should error")
	}
	for _, name := range []string{
		"PLAYGROUND_ORCHESTRATOR_" + "KEY",
		"PLAYGROUND_ORCHESTRATOR_" + "ROOT",
	} {
		if _, err := NewServer(ServerConfig{
			Leases:     lm,
			Gate:       gate,
			SessionEnv: map[string]string{name: "durable-root"},
		}); err == nil {
			t.Fatalf("SessionEnv carrying %s should error", name)
		}
		leaseWithRoot, err := NewLeaseManager(LeaseConfig{
			Provider:    &serverFakeProvider{},
			Concurrency: livechat.NewConcurrencyLimiter(brokerTestCapacity),
			Image:       brokerTestImage,
			BaseEnv:     map[string]string{name: "durable-root"},
		})
		if err != nil {
			t.Fatalf("NewLeaseManager with durable base environment: %v", err)
		}
		if _, err := NewServer(ServerConfig{Leases: leaseWithRoot, Gate: gate}); err == nil {
			t.Fatalf("LeaseConfig.BaseEnv carrying %s should error", name)
		} else if !strings.Contains(err.Error(), "LeaseConfig.BaseEnv") || !strings.Contains(err.Error(), name) {
			t.Fatalf("error = %v, want the BaseEnv source and variable named", err)
		}
	}
	if _, err := NewServer(ServerConfig{
		Leases:           lm,
		Gate:             gate,
		OrchestratorRoot: ed25519.PrivateKey("short"),
	}); err == nil {
		t.Fatal("invalid OrchestratorRoot should error")
	}
	_, root, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	realDelegationVerifier(t, root)
	if _, err := NewServer(ServerConfig{Leases: lm, Gate: gate, OrchestratorRoot: root}); err == nil {
		t.Fatal("OrchestratorRoot without ImageDigest should error")
	}
	delegated, err := NewServer(ServerConfig{
		Leases:           lm,
		Gate:             gate,
		OrchestratorRoot: root,
		ImageDigest:      "sha256:" + strings.Repeat("ab", 32),
	})
	if err != nil {
		t.Fatalf("valid delegated root config rejected: %v", err)
	}
	originalRootByte := delegated.cfg.OrchestratorRoot[0]
	root[0] ^= 0xff
	if delegated.cfg.OrchestratorRoot[0] != originalRootByte {
		t.Fatal("Server retained the caller's mutable orchestrator root")
	}
	delegated.Close()

	customClient := &http.Client{}
	srv, err := NewServer(ServerConfig{Leases: lm, Gate: gate, HTTPClient: customClient})
	if err != nil {
		t.Fatalf("NewServer defaults: %v", err)
	}
	if srv.cfg.InternalPort != defaultInternalPort {
		t.Fatalf("InternalPort = %d, want default %d", srv.cfg.InternalPort, defaultInternalPort)
	}
	if srv.cfg.ReapInterval != defaultReapInterval {
		t.Fatalf("ReapInterval = %s, want %s", srv.cfg.ReapInterval, defaultReapInterval)
	}
	if srv.client != customClient {
		t.Fatal("custom HTTP client was not preserved")
	}
	if srv.vmReadyTimeout != defaultVMReadyTimeout {
		t.Fatalf("vmReadyTimeout = %s, want %s", srv.vmReadyTimeout, defaultVMReadyTimeout)
	}
	srv.Close()
	srv.Close()
}

func TestCheckDelegatedSigningFailsClosed(t *testing.T) {
	_, root, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	digest := "sha256:" + strings.Repeat("ab", 32)

	previous := verifySessionDelegation
	t.Cleanup(func() { verifySessionDelegation = previous })
	called := false
	verifySessionDelegation = func(sessionKey ed25519.PrivateKey, delegation playground.OrchestratorDelegation, nonce string) error {
		called = true
		if len(sessionKey) != ed25519.PrivateKeySize || delegation.ImageDigest != digest || nonce == "" {
			t.Fatal("self-check did not pass the minted delegation to the visitor verification path")
		}
		return errors.New("published root mismatch")
	}

	err = checkDelegatedSigning(root, digest, time.Hour)
	if err == nil || !strings.Contains(err.Error(), "published root mismatch") {
		t.Fatalf("self-check error = %v, want published-root refusal", err)
	}
	if !called {
		t.Fatal("self-check skipped the visitor verification path")
	}

	err = checkDelegatedSigning(root, digest, time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "self-check mint") {
		t.Fatalf("self-check mint error = %v", err)
	}
}

func TestNewServerRefusesFailedSigningSelfCheck(t *testing.T) {
	_, root, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	previous := verifySessionDelegation
	verifySessionDelegation = func(_ ed25519.PrivateKey, _ playground.OrchestratorDelegation, _ string) error {
		return errors.New("published root mismatch")
	}
	t.Cleanup(func() { verifySessionDelegation = previous })

	_, err = NewServer(ServerConfig{
		Leases:           testLeaseManager(t, &serverFakeProvider{}),
		Gate:             testBrokerGate(t),
		OrchestratorRoot: root,
		ImageDigest:      "sha256:" + strings.Repeat("ab", 32),
	})
	if err == nil || !strings.Contains(err.Error(), "published root mismatch") {
		t.Fatalf("NewServer signing self-check error = %v", err)
	}
}

// The two self-check tests above stub verifySessionDelegation, so they prove the
// plumbing rather than the refusal itself. This one runs the REAL shipped
// verification path with no seam. A freshly generated root is by construction
// not the published identity, which is exactly the production state that served
// visitors all day on 2026-09-03: the broker held a root the visitor VMs did not
// trust, every session ran to completion, and only the final seal failed.
func TestNewServer_RealVerifierRefusesUnpublishedRoot(t *testing.T) {
	_, root, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if playground.OrchestratorKeyMatchesPublished(root) {
		t.Fatal("a generated root must not be the published identity; this test would prove nothing")
	}

	_, err = NewServer(ServerConfig{
		Leases:           testLeaseManager(t, &serverFakeProvider{}),
		Gate:             testBrokerGate(t),
		OrchestratorRoot: root,
		ImageDigest:      "sha256:" + strings.Repeat("ab", 32),
	})
	if err == nil {
		t.Fatal("a root that is not the published identity must refuse startup through the real verifier")
	}
	if !strings.Contains(err.Error(), "signing self-check") {
		t.Fatalf("error = %v, want the startup self-check refusal", err)
	}
}

func TestServerHealthCORSKillAndResume(t *testing.T) {
	vm := newFakeVM(t, "health-token")
	destroyed := make(chan string, 1)
	provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}, destroyedCh: destroyed}
	srv, ts := newBrokerTestServer(t, provider, ServerConfig{
		AllowOrigin:        "https://playground.pipelab.org",
		TrustForwardedFor:  true,
		GlobalDailyBudget:  3,
		PerIPDailyBudget:   3,
		PerCodeDailyBudget: 3,
		DeadlineGrace:      time.Second,
		VMReadyTimeout:     time.Second,
	})

	req, err := http.NewRequestWithContext(context.Background(), http.MethodOptions, ts.URL+livechat.RouteHealth, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("health OPTIONS: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("health OPTIONS = %d, want 204", resp.StatusCode)
	}
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "https://playground.pipelab.org" {
		t.Fatalf("CORS origin = %q", got)
	}

	req, err = http.NewRequestWithContext(context.Background(), http.MethodPost, ts.URL+livechat.RouteHealth, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("health POST: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("health POST = %d, want 405", resp.StatusCode)
	}
	health := getBrokerHealth(t, ts)
	if got := health["session_starts_last_minute"]; got != float64(0) {
		t.Fatalf("session_starts_last_minute before session = %v, want 0", got)
	}

	status, session := postBrokerSession(t, ts)
	if status != http.StatusOK {
		t.Fatalf("session status = %d, want 200", status)
	}
	health = getBrokerHealth(t, ts)
	if got := health["session_starts_last_minute"]; got != float64(1) {
		t.Fatalf("session_starts_last_minute after session = %v, want 1", got)
	}
	if got := srv.clientIP(httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)); got == "" {
		t.Fatal("clientIP should fall back to RemoteAddr")
	}
	req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	req.Header.Set("X-Forwarded-For", "203.0.113.7, 198.51.100.4")
	if got := srv.clientIP(req); got != "203.0.113.7" {
		t.Fatalf("clientIP forwarded = %q", got)
	}

	srv.Kill()
	if !srv.Killed() {
		t.Fatal("Kill did not set killed state")
	}
	expectDestroyed(t, destroyed)
	resp = postBrokerMessage(t, ts, session.Token, "after kill")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable && resp.StatusCode != http.StatusNotFound {
		t.Fatalf("message after kill = %d, want fail-closed", resp.StatusCode)
	}
	status, _ = postBrokerSession(t, ts)
	if status != http.StatusServiceUnavailable {
		t.Fatalf("session while killed = %d, want 503", status)
	}
	srv.Resume()
	if srv.Killed() {
		t.Fatal("Resume did not clear killed state")
	}
}

func TestServerHealthReportsVerifiedSigningState(t *testing.T) {
	provider := &serverFakeProvider{}

	t.Run("development_without_root", func(t *testing.T) {
		_, ts := newBrokerTestServer(t, provider, ServerConfig{})
		health := getBrokerHealth(t, ts)
		if health["signing_ready"] != false {
			t.Fatalf("signing_ready = %v, want false", health["signing_ready"])
		}
		if health["published_signing_root"] != playground.PublishedOrchestratorPubKeyHex {
			t.Fatalf("published_signing_root = %v", health["published_signing_root"])
		}
	})

	t.Run("verified_root", func(t *testing.T) {
		_, root, err := signing.GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		realDelegationVerifier(t, root)
		_, ts := newBrokerTestServer(t, provider, ServerConfig{
			OrchestratorRoot: root,
			ImageDigest:      "sha256:" + strings.Repeat("ab", 32),
		})
		if health := getBrokerHealth(t, ts); health["signing_ready"] != true {
			t.Fatalf("signing_ready = %v, want true", health["signing_ready"])
		}
	})
}

func TestServerHealthProviderFieldsByState(t *testing.T) {
	base := time.Date(2026, 7, 26, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name        string
		mutate      func(*ProviderHealth)
		wantOK      bool
		wantState   string
		wantFails   float64
		wantErrAt   any
		wantOKAt    any
		wantBackoff any
	}{
		{
			name:        "first_boot_unknown",
			wantOK:      true,
			wantState:   string(ProviderStateUnknown),
			wantFails:   0,
			wantErrAt:   nil,
			wantOKAt:    nil,
			wantBackoff: nil,
		},
		{
			name: "reachable_ok",
			mutate: func(h *ProviderHealth) {
				h.RecordSuccess()
			},
			wantOK:      true,
			wantState:   string(ProviderStateOK),
			wantFails:   0,
			wantErrAt:   nil,
			wantOKAt:    base.Format(time.RFC3339),
			wantBackoff: nil,
		},
		{
			name: "intermittently_failing_degraded",
			mutate: func(h *ProviderHealth) {
				h.RecordFailure(errors.New("provider rejected credential"))
			},
			wantOK:      true,
			wantState:   string(ProviderStateDegraded),
			wantFails:   1,
			wantErrAt:   base.Format(time.RFC3339),
			wantOKAt:    nil,
			wantBackoff: base.Add(providerBackoffBase).Format(time.RFC3339),
		},
		{
			name: "persistently_rejecting_failing",
			mutate: func(h *ProviderHealth) {
				for range providerFailingThreshold {
					h.RecordFailure(errors.New("provider rejected credential"))
				}
			},
			wantOK:      false,
			wantState:   string(ProviderStateFailing),
			wantFails:   providerFailingThreshold,
			wantErrAt:   base.Format(time.RFC3339),
			wantOKAt:    nil,
			wantBackoff: base.Add(20 * time.Second).Format(time.RFC3339),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			health := NewProviderHealth(func() time.Time { return base }, nil)
			if tt.mutate != nil {
				tt.mutate(health)
			}
			_, ts := newBrokerTestServer(t, &serverFakeProvider{}, ServerConfig{ProviderHealth: health})

			body := getBrokerHealth(t, ts)
			if body["ok"] != true {
				t.Fatalf("ok = %v, want true; provider state must not change original ok meaning", body["ok"])
			}
			if body["provider_ok"] != tt.wantOK {
				t.Fatalf("provider_ok = %v, want %v", body["provider_ok"], tt.wantOK)
			}
			if body["provider_state"] != tt.wantState {
				t.Fatalf("provider_state = %v, want %s", body["provider_state"], tt.wantState)
			}
			if body["provider_failures"] != tt.wantFails {
				t.Fatalf("provider_failures = %v, want %v", body["provider_failures"], tt.wantFails)
			}
			if body["last_provider_error_at"] != tt.wantErrAt {
				t.Fatalf("last_provider_error_at = %#v, want %#v", body["last_provider_error_at"], tt.wantErrAt)
			}
			if body["last_provider_success_at"] != tt.wantOKAt {
				t.Fatalf("last_provider_success_at = %#v, want %#v", body["last_provider_success_at"], tt.wantOKAt)
			}
			if body["pool_backoff_until"] != tt.wantBackoff {
				t.Fatalf("pool_backoff_until = %#v, want %#v", body["pool_backoff_until"], tt.wantBackoff)
			}
		})
	}
}

func TestServerProviderBackoffDoesNotBlockColdLease(t *testing.T) {
	base := time.Date(2026, 7, 26, 12, 0, 0, 0, time.UTC)
	health := NewProviderHealth(func() time.Time { return base }, nil)
	for range providerFailingThreshold {
		health.RecordFailure(errors.New("previous background provider failure"))
	}
	if _, active := health.BackoffActive(); !active {
		t.Fatal("test setup: backoff should be active")
	}

	vm := newFakeVM(t, "cold-lease-token")
	provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}}
	_, ts := newBrokerTestServer(t, provider, ServerConfig{ProviderHealth: health})

	status, _ := postBrokerSession(t, ts)
	if status != http.StatusOK {
		t.Fatalf("cold lease status while provider backoff active = %d, want 200", status)
	}
	if got := provider.createdCount(); got != 1 {
		t.Fatalf("provider create calls = %d, want 1; cold path must not consult backoff", got)
	}
}

func getBrokerHealth(t *testing.T, ts *httptest.Server) map[string]any {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+livechat.RouteHealth, nil)
	if err != nil {
		t.Fatalf("new health request: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("health GET: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("health GET status = %d, want 200", resp.StatusCode)
	}
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode health: %v", err)
	}
	return body
}

// TestServer_DefaultCodeFallback proves the human-gated code-optional path:
// with a DefaultCode configured, a session request carrying NO invite code falls
// back to the default and succeeds (the human gate is the authorization), and
// health advertises code_required=false. Without a DefaultCode an empty code is
// still rejected.
func TestServer_DefaultCodeFallback(t *testing.T) {
	t.Run("empty code uses default when configured", func(t *testing.T) {
		vm := newFakeVM(t, "vm-default-token")
		provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}}
		_, ts := newBrokerTestServer(t, provider, ServerConfig{DefaultCode: brokerTestCode})

		resp := postBrokerJSON(t, ts.URL+livechat.RouteSession, sessionRequest{Code: ""})
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("empty code with DefaultCode = %d, want 200", resp.StatusCode)
		}
		if health := getBrokerHealth(t, ts); health["code_required"] != false {
			t.Fatalf("code_required = %v, want false when DefaultCode set", health["code_required"])
		}
	})
	t.Run("empty code rejected without default", func(t *testing.T) {
		provider := &serverFakeProvider{}
		_, ts := newBrokerTestServer(t, provider, ServerConfig{})
		resp := postBrokerJSON(t, ts.URL+livechat.RouteSession, sessionRequest{Code: ""})
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("empty code without DefaultCode = %d, want 401", resp.StatusCode)
		}
		if health := getBrokerHealth(t, ts); health["code_required"] != true {
			t.Fatalf("code_required = %v, want true", health["code_required"])
		}
	})
	t.Run("default code still requires human verifier before lease", func(t *testing.T) {
		vm := newFakeVM(t, "vm-default-human-token")
		provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}}
		verifier := &serverFakeHumanVerifier{err: errors.New("missing human proof")}
		_, ts := newBrokerTestServer(t, provider, ServerConfig{
			DefaultCode:       brokerTestCode,
			HumanVerifier:     verifier,
			GlobalDailyBudget: 1,
		})

		resp := postBrokerJSON(t, ts.URL+livechat.RouteSession, sessionRequest{Code: ""})
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("empty code without human proof = %d, want 403", resp.StatusCode)
		}
		if got := verifier.calls(); got != 1 {
			t.Fatalf("verifier calls = %d, want 1", got)
		}
		if got := provider.createdCount(); got != 0 {
			t.Fatalf("created machines = %d, want 0 before human proof", got)
		}

		verifier.setErr(nil)
		resp = postBrokerJSON(t, ts.URL+livechat.RouteSession, sessionRequest{
			Code:           "",
			TurnstileToken: "human-token",
		})
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("empty code with human proof after failed attempt = %d, want 200", resp.StatusCode)
		}
		if got := provider.createdCount(); got != 1 {
			t.Fatalf("created machines = %d, want 1 after human proof", got)
		}
	})
	t.Run("internal default bypasses public per-code budget", func(t *testing.T) {
		vm1 := newFakeVM(t, "vm-codeless-1")
		vm2 := newFakeVM(t, "vm-codeless-2")
		provider := &serverFakeProvider{targets: []string{vm1.targetHost(t), vm2.targetHost(t)}}
		_, ts := newBrokerTestServer(t, provider, ServerConfig{
			DefaultCode:        brokerTestCode,
			DisableCodeLimits:  true,
			CodeRate:           livechat.RateConfig{RefillPerSec: 0.0001, Burst: 1},
			PerCodeDailyBudget: 1,
			GlobalDailyBudget:  2,
		})
		for i := range 2 {
			resp := postBrokerJSON(t, ts.URL+livechat.RouteSession, sessionRequest{})
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("session %d status = %d, want 200", i+1, resp.StatusCode)
			}
		}
		resp := postBrokerJSON(t, ts.URL+livechat.RouteSession, sessionRequest{})
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("third session status = %d, want global-budget 503", resp.StatusCode)
		}
	})
	t.Run("codeless mode still enforces per-IP budget", func(t *testing.T) {
		vm := newFakeVM(t, "vm-codeless-ip")
		provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}}
		_, ts := newBrokerTestServer(t, provider, ServerConfig{
			DefaultCode:       brokerTestCode,
			DisableCodeLimits: true,
			PerIPDailyBudget:  1,
			GlobalDailyBudget: 2,
		})
		for i, want := range []int{http.StatusOK, http.StatusTooManyRequests} {
			resp := postBrokerJSON(t, ts.URL+livechat.RouteSession, sessionRequest{})
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != want {
				t.Fatalf("session %d status = %d, want %d", i+1, resp.StatusCode, want)
			}
		}
	})
}

func TestServer_EndToEndProxyAndRelease(t *testing.T) {
	vm := newFakeVM(t, "vm-token-a")
	destroyed := make(chan string, 4)
	provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}, destroyedCh: destroyed}
	srv, ts := newBrokerTestServer(t, provider, ServerConfig{
		SessionEnv: map[string]string{"PLAYGROUND_MODEL_" + "KEY": "model-test-key"},
	})

	status, session := postBrokerSession(t, ts)
	if status != http.StatusOK {
		t.Fatalf("session status = %d, want 200", status)
	}
	if session.Token != vm.token || session.SessionID != vm.sessionID {
		t.Fatalf("unexpected session response: %+v", session)
	}
	select {
	case code := <-vm.sessionCodes:
		if code == "" || code == brokerTestCode {
			t.Fatalf("VM code = %q, want fresh code distinct from public invite", code)
		}
	case <-time.After(testwait.Deadline(2 * time.Second)):
		t.Fatal("VM did not receive session create")
	}
	env := provider.createdEnv(0)
	if env[envVMInviteCode] == "" || env[envVMInviteCode] == brokerTestCode {
		t.Fatalf("lease env did not carry fresh VM invite: %q", env[envVMInviteCode])
	}
	if env["PLAYGROUND_MODEL_"+"KEY"] != "model-test-key" {
		t.Fatal("session model key env was not passed to the lease")
	}

	msgResp := postBrokerMessage(t, ts, session.Token, "hello")
	_ = msgResp.Body.Close()
	if msgResp.StatusCode != http.StatusAccepted {
		t.Fatalf("message status = %d, want 202", msgResp.StatusCode)
	}
	select {
	case got := <-vm.messages:
		if got != "hello" {
			t.Fatalf("VM message = %q, want hello", got)
		}
	case <-time.After(testwait.Deadline(2 * time.Second)):
		t.Fatal("VM did not receive message")
	}

	streamResp := getBroker(t, ts.URL+livechat.RouteStream+"?token="+url.QueryEscape(session.Token))
	defer func() { _ = streamResp.Body.Close() }()
	if streamResp.StatusCode != http.StatusOK {
		t.Fatalf("stream status = %d, want 200", streamResp.StatusCode)
	}
	lineCh := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(streamResp.Body).ReadString('\n')
		lineCh <- line
	}()
	select {
	case line := <-lineCh:
		if !strings.HasPrefix(line, "data: ") {
			t.Fatalf("first stream line = %q, want data event", line)
		}
	case <-time.After(testwait.Deadline(2 * time.Second)):
		t.Fatal("stream event was buffered until close")
	}
	select {
	case <-vm.streamStarted:
	case <-time.After(testwait.Deadline(2 * time.Second)):
		t.Fatal("VM stream did not start")
	}
	close(vm.streamRelease)

	bundleResp := getBroker(t, ts.URL+livechat.RouteBundle+"?token="+url.QueryEscape(session.Token))
	body, err := io.ReadAll(bundleResp.Body)
	_ = bundleResp.Body.Close()
	if err != nil {
		t.Fatalf("read bundle: %v", err)
	}
	if bundleResp.StatusCode != http.StatusOK || string(body) != "bundle-"+vm.token {
		t.Fatalf("bundle status/body = %d %q, want 200 bundle", bundleResp.StatusCode, body)
	}
	expectDestroyed(t, destroyed)
	if got := srv.cfg.Leases.ActiveLeases(); got != 0 {
		t.Fatalf("active leases = %d, want 0 after bundle", got)
	}

	unknown := postBrokerMessage(t, ts, "forged", "nope")
	_ = unknown.Body.Close()
	if unknown.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown token status = %d, want 404", unknown.StatusCode)
	}
}

func TestNewServerOwnsSessionEnv(t *testing.T) {
	vm := newFakeVM(t, "vm-owned-session-env")
	provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}}
	sessionEnv := map[string]string{"PLAYGROUND_MODEL_" + "KEY": "model-test-key"}
	_, ts := newBrokerTestServer(t, provider, ServerConfig{SessionEnv: sessionEnv})
	sessionEnv["PLAYGROUND_ORCHESTRATOR_"+"KEY"] = "durable-root"

	if status, _ := postBrokerSession(t, ts); status != http.StatusOK {
		t.Fatalf("session status = %d, want 200", status)
	}
	env := provider.createdEnv(0)
	if _, found := env["PLAYGROUND_ORCHESTRATOR_"+"KEY"]; found {
		t.Fatal("lease inherited a SessionEnv mutation made after server construction")
	}
}

func TestServerRouteRejectionsAndTokenHelpers(t *testing.T) {
	vm := newFakeVM(t, "route-token")
	provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}}
	srv, ts := newBrokerTestServer(t, provider, ServerConfig{})

	for _, path := range []string{livechat.RouteSession, livechat.RouteStream, livechat.RouteMessage, livechat.RouteBundle} {
		t.Run("options_"+path, func(t *testing.T) {
			req, err := http.NewRequestWithContext(context.Background(), http.MethodOptions, ts.URL+path, nil)
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("do request: %v", err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusNoContent {
				t.Fatalf("OPTIONS %s = %d, want 204", path, resp.StatusCode)
			}
		})
	}

	for _, tc := range []struct {
		method string
		path   string
	}{
		{method: http.MethodGet, path: livechat.RouteSession},
		{method: http.MethodPost, path: livechat.RouteStream},
		{method: http.MethodGet, path: livechat.RouteMessage},
		{method: http.MethodPost, path: livechat.RouteBundle},
	} {
		t.Run(tc.method+"_"+tc.path, func(t *testing.T) {
			req, err := http.NewRequestWithContext(context.Background(), tc.method, ts.URL+tc.path, nil)
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("do request: %v", err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusMethodNotAllowed {
				t.Fatalf("%s %s = %d, want 405", tc.method, tc.path, resp.StatusCode)
			}
		})
	}

	resp := postBrokerJSON(t, ts.URL+livechat.RouteSession, map[string]string{"code": brokerTestCode, "extra": "nope"})
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("session with unknown field = %d, want 400", resp.StatusCode)
	}
	resp = postBrokerJSON(t, ts.URL+livechat.RouteMessage, map[string]string{"token": "missing", "message": "x", "extra": "nope"})
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("message with unknown field = %d, want 400", resp.StatusCode)
	}
	missingTokenQuery := url.Values{}
	missingTokenQuery.Set("tok"+"en", "missing")
	resp = getBroker(t, ts.URL+livechat.RouteStream+"?"+missingTokenQuery.Encode())
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown stream token = %d, want 404", resp.StatusCode)
	}
	resp = getBroker(t, ts.URL+livechat.RouteBundle+"?"+missingTokenQuery.Encode())
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown bundle token = %d, want 404", resp.StatusCode)
	}

	status, session := postBrokerSession(t, ts)
	if status != http.StatusOK {
		t.Fatalf("session status = %d, want 200", status)
	}
	if !srv.registerToken("manual", &tokenLease{token: "manual", sessionKey: "manual-session", lease: &Lease{Machine: &Machine{ID: "m", PrivateIP: vm.targetHost(t)}}, deadline: time.Now().Add(time.Minute)}) {
		t.Fatal("manual token registration failed")
	}
	if srv.registerToken("manual", &tokenLease{}) {
		t.Fatal("duplicate token registration should fail")
	}
	srv.releaseToken(context.Background(), "does-not-exist")
	srv.Close()
	if srv.registerToken("after-close", &tokenLease{}) {
		t.Fatal("registerToken after Close should fail")
	}
	_ = session
}

func TestServer_FailClosedBadVMSessionResponses(t *testing.T) {
	for _, tc := range []struct {
		name string
		resp vmSessionResponse
	}{
		{
			name: "missing_token",
			resp: vmSessionResponse{SessionID: "sid", ExpiresAt: time.Now().Add(time.Minute).UTC().Format(time.RFC3339)},
		},
		{
			name: "already_expired",
			resp: vmSessionResponse{Token: "expired", SessionID: "sid", ExpiresAt: time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vmsrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != livechat.RouteSession {
					writeBrokerErr(w, http.StatusNotFound, "not found")
					return
				}
				writeBrokerJSON(w, http.StatusOK, tc.resp)
			}))
			t.Cleanup(vmsrv.Close)
			u, err := url.Parse(vmsrv.URL)
			if err != nil {
				t.Fatalf("parse vm url: %v", err)
			}
			destroyed := make(chan string, 1)
			provider := &serverFakeProvider{targets: []string{u.Host}, destroyedCh: destroyed}
			_, ts := newBrokerTestServer(t, provider, ServerConfig{})
			status, _ := postBrokerSession(t, ts)
			if status != http.StatusServiceUnavailable {
				t.Fatalf("session status = %d, want 503", status)
			}
			expectDestroyed(t, destroyed)
		})
	}
}

func TestServer_DuplicateVMTokenFailsClosed(t *testing.T) {
	const dupToken = "duplicate-token"
	var calls atomic.Int32
	vmsrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != livechat.RouteSession {
			writeBrokerErr(w, http.StatusNotFound, "not found")
			return
		}
		call := calls.Add(1)
		writeBrokerJSON(w, http.StatusOK, vmSessionResponse{
			Token:     dupToken,
			SessionID: fmt.Sprintf("sid-%d", call),
			ExpiresAt: time.Now().Add(time.Minute).UTC().Format(time.RFC3339),
		})
	}))
	t.Cleanup(vmsrv.Close)
	u, err := url.Parse(vmsrv.URL)
	if err != nil {
		t.Fatalf("parse vm url: %v", err)
	}
	destroyed := make(chan string, 2)
	provider := &serverFakeProvider{targets: []string{u.Host, u.Host}, destroyedCh: destroyed}
	_, ts := newBrokerTestServer(t, provider, ServerConfig{})

	status, first := postBrokerSession(t, ts)
	if status != http.StatusOK || first.Token != dupToken {
		t.Fatalf("first session = %d %+v, want duplicate token accepted once", status, first)
	}
	status, _ = postBrokerSession(t, ts)
	if status != http.StatusServiceUnavailable {
		t.Fatalf("second duplicate-token session = %d, want 503", status)
	}
	expectDestroyed(t, destroyed)
}

func TestServer_BundlePartialContentDoesNotReleaseLease(t *testing.T) {
	vm := newFakeVM(t, "vm-token-partial")
	vm.bundleStatus = http.StatusPartialContent
	provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}}
	srv, ts := newBrokerTestServer(t, provider, ServerConfig{})

	status, session := postBrokerSession(t, ts)
	if status != http.StatusOK {
		t.Fatalf("session status = %d, want 200", status)
	}
	resp := getBroker(t, ts.URL+livechat.RouteBundle+"?token="+url.QueryEscape(session.Token))
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusPartialContent {
		t.Fatalf("bundle status = %d, want 206", resp.StatusCode)
	}
	if got := srv.cfg.Leases.ActiveLeases(); got != 1 {
		t.Fatalf("active leases = %d, want lease retained after partial bundle", got)
	}
}

func TestServer_TokenIsolation(t *testing.T) {
	vmA := newFakeVM(t, "vm-token-a")
	vmB := newFakeVM(t, "vm-token-b")
	provider := &serverFakeProvider{targets: []string{vmA.targetHost(t), vmB.targetHost(t)}}
	_, ts := newBrokerTestServer(t, provider, ServerConfig{})

	_, sessionA := postBrokerSession(t, ts)
	_, sessionB := postBrokerSession(t, ts)
	if sessionA.Token == sessionB.Token {
		t.Fatal("fake VMs returned duplicate tokens")
	}

	resp := postBrokerMessage(t, ts, sessionA.Token, "for A only")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("message status = %d, want 202", resp.StatusCode)
	}
	select {
	case got := <-vmA.messages:
		if got != "for A only" {
			t.Fatalf("VM A got %q", got)
		}
	case <-time.After(testwait.Deadline(2 * time.Second)):
		t.Fatal("VM A did not receive its token-routed message")
	}
	select {
	case got := <-vmB.messages:
		t.Fatalf("VM B received another session's message: %q", got)
	default:
	}
}

func TestServer_FailClosedCapacityAndLeaseErrors(t *testing.T) {
	t.Run("at_capacity", func(t *testing.T) {
		vm := newFakeVM(t, "cap-token")
		provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}}
		gate, err := livechat.NewGate(livechat.GateConfig{
			Secret:   testBrokerSecret(),
			Codes:    []livechat.CodeSpec{{Code: brokerTestCode}},
			TokenTTL: time.Minute,
		})
		if err != nil {
			t.Fatalf("NewGate: %v", err)
		}
		lm, err := NewLeaseManager(LeaseConfig{
			Provider:    provider,
			Concurrency: livechat.NewConcurrencyLimiter(1),
			Image:       brokerTestImage,
		})
		if err != nil {
			t.Fatalf("NewLeaseManager: %v", err)
		}
		srv, err := NewServer(ServerConfig{
			Leases:   lm,
			Gate:     gate,
			IPRate:   livechat.RateConfig{RefillPerSec: 1000, Burst: 1000},
			CodeRate: livechat.RateConfig{RefillPerSec: 1000, Burst: 1000},
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		ts := httptest.NewServer(srv.Handler())
		t.Cleanup(func() {
			ts.Close()
			srv.Close()
		})
		status, _ := postBrokerSession(t, ts)
		if status != http.StatusOK {
			t.Fatalf("first session status = %d, want 200", status)
		}
		status, _ = postBrokerSession(t, ts)
		if status != http.StatusServiceUnavailable {
			t.Fatalf("second session status = %d, want 503 at capacity", status)
		}
	})

	t.Run("create_failure_refunds_gate_and_budgets", func(t *testing.T) {
		vm := newFakeVM(t, "after-failure")
		provider := &serverFakeProvider{
			targets:   []string{vm.targetHost(t)},
			createErr: errors.New("create failed"),
		}
		gate, err := livechat.NewGate(livechat.GateConfig{
			Secret:   testBrokerSecret(),
			Codes:    []livechat.CodeSpec{{Code: brokerTestCode, MaxSessions: 1}},
			TokenTTL: time.Minute,
		})
		if err != nil {
			t.Fatalf("NewGate: %v", err)
		}
		lm, err := NewLeaseManager(LeaseConfig{
			Provider:    provider,
			Concurrency: livechat.NewConcurrencyLimiter(1),
			Image:       brokerTestImage,
		})
		if err != nil {
			t.Fatalf("NewLeaseManager: %v", err)
		}
		srv, err := NewServer(ServerConfig{
			Leases:             lm,
			Gate:               gate,
			IPRate:             livechat.RateConfig{RefillPerSec: 1000, Burst: 1000},
			CodeRate:           livechat.RateConfig{RefillPerSec: 1000, Burst: 1000},
			PerIPDailyBudget:   1,
			PerCodeDailyBudget: 1,
			GlobalDailyBudget:  1,
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		ts := httptest.NewServer(srv.Handler())
		t.Cleanup(func() {
			ts.Close()
			srv.Close()
		})

		status, _ := postBrokerSession(t, ts)
		if status != http.StatusServiceUnavailable {
			t.Fatalf("create failure status = %d, want 503", status)
		}
		if got := lm.ActiveLeases(); got != 0 {
			t.Fatalf("active leases after create failure = %d, want 0", got)
		}
		if got := provider.createdCount(); got != 0 {
			t.Fatalf("created machines = %d, want 0 after create error", got)
		}

		provider.mu.Lock()
		provider.createErr = nil
		provider.mu.Unlock()
		status, _ = postBrokerSession(t, ts)
		if status != http.StatusOK {
			t.Fatalf("retry after refunded failure status = %d, want 200", status)
		}
	})

	t.Run("wait_failure_destroys_machine", func(t *testing.T) {
		vm := newFakeVM(t, "wait-fails")
		destroyed := make(chan string, 1)
		provider := &serverFakeProvider{
			targets:     []string{vm.targetHost(t)},
			waitErr:     errors.New("not ready"),
			destroyedCh: destroyed,
		}
		_, ts := newBrokerTestServer(t, provider, ServerConfig{})
		status, _ := postBrokerSession(t, ts)
		if status != http.StatusServiceUnavailable {
			t.Fatalf("wait failure status = %d, want 503", status)
		}
		expectDestroyed(t, destroyed)
		if got := provider.destroyedCount(); got != 1 {
			t.Fatalf("destroyed count = %d, want 1", got)
		}
	})
}

func TestServer_AbuseControlsReject(t *testing.T) {
	t.Run("per_ip_rate", func(t *testing.T) {
		vm := newFakeVM(t, "ip-rate-a")
		provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}}
		_, ts := newBrokerTestServer(t, provider, ServerConfig{
			IPRate: livechat.RateConfig{RefillPerSec: 1, Burst: 1},
		})
		status, _ := postBrokerSession(t, ts)
		if status != http.StatusOK {
			t.Fatalf("first status = %d, want 200", status)
		}
		status, _ = postBrokerSession(t, ts)
		if status != http.StatusTooManyRequests {
			t.Fatalf("second status = %d, want 429", status)
		}
	})

	t.Run("per_code_rate", func(t *testing.T) {
		vm := newFakeVM(t, "code-rate-a")
		provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}}
		_, ts := newBrokerTestServer(t, provider, ServerConfig{
			CodeRate: livechat.RateConfig{RefillPerSec: 1, Burst: 1},
		})
		status, _ := postBrokerSession(t, ts)
		if status != http.StatusOK {
			t.Fatalf("first status = %d, want 200", status)
		}
		status, _ = postBrokerSession(t, ts)
		if status != http.StatusTooManyRequests {
			t.Fatalf("second status = %d, want 429", status)
		}
	})

	t.Run("empty_code_does_not_consume_code_rate", func(t *testing.T) {
		vm := newFakeVM(t, "empty-code-rate")
		provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}}
		_, ts := newBrokerTestServer(t, provider, ServerConfig{
			CodeRate: livechat.RateConfig{RefillPerSec: 1, Burst: 1},
		})
		resp := postBrokerJSON(t, ts.URL+livechat.RouteSession, sessionRequest{Code: ""})
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("empty-code status = %d, want 401", resp.StatusCode)
		}
		status, _ := postBrokerSession(t, ts)
		if status != http.StatusOK {
			t.Fatalf("valid code after empty-code rejection = %d, want 200", status)
		}
	})

	t.Run("unknown_code_spray_does_not_fill_code_rate_keys", func(t *testing.T) {
		vm := newFakeVM(t, "unknown-code-rate")
		provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}}
		_, ts := newBrokerTestServer(t, provider, ServerConfig{
			DefaultCode: brokerTestCode,
			CodeRate:    livechat.RateConfig{RefillPerSec: 1000, Burst: 1000, MaxKeys: 1},
		})
		resp := postBrokerJSON(t, ts.URL+livechat.RouteSession, sessionRequest{Code: "attacker-random-code"})
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unknown-code status = %d, want 401", resp.StatusCode)
		}
		resp = postBrokerJSON(t, ts.URL+livechat.RouteSession, sessionRequest{Code: ""})
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("default code after unknown-code spray = %d, want 200", resp.StatusCode)
		}
		if got := provider.createdCount(); got != 1 {
			t.Fatalf("created machines = %d, want only the default-code session", got)
		}
	})

	tests := []struct {
		name       string
		cfg        ServerConfig
		wantStatus int
	}{
		{name: "per_ip_budget", cfg: ServerConfig{PerIPDailyBudget: 1}, wantStatus: http.StatusTooManyRequests},
		{name: "per_code_budget", cfg: ServerConfig{PerCodeDailyBudget: 1}, wantStatus: http.StatusTooManyRequests},
		{name: "global_budget", cfg: ServerConfig{GlobalDailyBudget: 1}, wantStatus: http.StatusServiceUnavailable},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			vmA := newFakeVM(t, tc.name+"-a")
			vmB := newFakeVM(t, tc.name+"-b")
			provider := &serverFakeProvider{targets: []string{vmA.targetHost(t), vmB.targetHost(t)}}
			_, ts := newBrokerTestServer(t, provider, tc.cfg)
			status, _ := postBrokerSession(t, ts)
			if status != http.StatusOK {
				t.Fatalf("first status = %d, want 200", status)
			}
			status, _ = postBrokerSession(t, ts)
			if status != tc.wantStatus {
				t.Fatalf("second status = %d, want %d", status, tc.wantStatus)
			}
			if got := provider.createdCount(); got != 1 {
				t.Fatalf("budget rejection created %d machines, want only the first", got)
			}
		})
	}
}

func TestServer_RejectsURLShapedMachinePrivateIP(t *testing.T) {
	destroyed := make(chan string, 1)
	provider := &serverFakeProvider{
		targets:     []string{"http://169.254.169.254"},
		destroyedCh: destroyed,
	}
	_, ts := newBrokerTestServer(t, provider, ServerConfig{})
	status, _ := postBrokerSession(t, ts)
	if status != http.StatusServiceUnavailable {
		t.Fatalf("session status = %d, want 503", status)
	}
	expectDestroyed(t, destroyed)
	if got := provider.createdCount(); got != 1 {
		t.Fatalf("created machines = %d, want 1 failed lease", got)
	}
}

func TestServer_ReaperReleasesExpiredLease(t *testing.T) {
	vm := newFakeVM(t, "reap-token")
	destroyed := make(chan string, 1)
	provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}, destroyedCh: destroyed}
	srv, ts := newBrokerTestServer(t, provider, ServerConfig{ReapInterval: 10 * time.Millisecond})
	status, session := postBrokerSession(t, ts)
	if status != http.StatusOK {
		t.Fatalf("session status = %d, want 200", status)
	}

	// Expire the registered lease after session startup has finished.
	srv.mu.Lock()
	binding := srv.tokens[session.Token]
	if binding != nil {
		binding.deadline = time.Time{}
	}
	srv.mu.Unlock()
	if binding == nil {
		t.Fatal("started session has no registered lease")
	}

	expectDestroyed(t, destroyed)
	if got := srv.cfg.Leases.ActiveLeases(); got != 0 {
		t.Fatalf("active leases after reaper = %d, want 0", got)
	}
}

func TestServerDirectHelpers(t *testing.T) {
	host, err := targetHost("fdaa:0:1::3", 9090)
	if err != nil {
		t.Fatalf("targetHost IPv6: %v", err)
	}
	if host != "[fdaa:0:1::3]:9090" {
		t.Fatalf("targetHost IPv6 = %q", host)
	}
	if host, err := targetHost("10.0.0.2:8081", 0); err != nil || host != "10.0.0.2:8081" {
		t.Fatalf("targetHost hostport = %q err=%v", host, err)
	}
	if _, err := targetHost("", 8080); err == nil {
		t.Fatal("empty private IP should error")
	}
	if got := gateStatus(livechat.ErrGateClosed); got != http.StatusServiceUnavailable {
		t.Fatalf("gateStatus closed = %d", got)
	}
	if got := gateStatus(errors.New("bad code")); got != http.StatusUnauthorized {
		t.Fatalf("gateStatus other = %d", got)
	}
	if got := codeKey("same"); got != codeKey("same") || got == codeKey("different") {
		t.Fatalf("codeKey should be stable and code-specific")
	}
	if key, err := newBrokerSessionKey(); err != nil || len(key) != 32 {
		t.Fatalf("newBrokerSessionKey = %q err=%v", key, err)
	}

	rec := &statusRecorder{ResponseWriter: httptest.NewRecorder()}
	if _, err := rec.Write([]byte("hello")); err != nil {
		t.Fatalf("statusRecorder Write: %v", err)
	}
	if rec.status != http.StatusOK {
		t.Fatalf("statusRecorder status = %d, want 200", rec.status)
	}
	rec.Flush()
	if rec.Unwrap() == nil {
		t.Fatal("statusRecorder unwrap is nil")
	}
}

// flakyRoundTripper fails the first failFirst round trips with a pre-response
// transport error (modelling a VM that has booted but is not yet accepting
// connections while it completes its fail-closed containment proof), then
// delegates to base. It exercises the broker's VM session-create readiness
// retry.
type flakyRoundTripper struct {
	base      http.RoundTripper
	failFirst int

	mu    sync.Mutex
	calls int
}

func (f *flakyRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	f.mu.Lock()
	f.calls++
	failNow := f.calls <= f.failFirst
	f.mu.Unlock()
	if failNow {
		return nil, errors.New("dial tcp: connect: connection refused")
	}
	return f.base.RoundTrip(req)
}

func (f *flakyRoundTripper) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// TestServer_CreateVMSession_RetriesWhileVMBooting proves the broker retries the
// VM session-create across the boot window — a leased VM reports "started"
// before its server listens, because the fail-closed boot gate proves
// containment first. Without the retry every session 503s.
func TestServer_CreateVMSession_RetriesWhileVMBooting(t *testing.T) {
	vm := newFakeVM(t, "boot-token")
	provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}}
	rt := &flakyRoundTripper{base: http.DefaultTransport, failFirst: 2}
	_, ts := newBrokerTestServer(t, provider, ServerConfig{
		HTTPClient:     &http.Client{Transport: rt},
		VMReadyTimeout: 10 * time.Second,
	})

	status, session := postBrokerSession(t, ts)
	if status != http.StatusOK {
		t.Fatalf("session status = %d, want 200 (broker must retry across the VM boot window)", status)
	}
	if session.Token != vm.token {
		t.Fatalf("session token = %q, want %q", session.Token, vm.token)
	}
	if got := rt.callCount(); got < 3 {
		t.Fatalf("round trips = %d, want >= 3 (2 connection-refused + 1 success)", got)
	}
	if got := provider.createdCount(); got != 1 {
		t.Fatalf("machines created = %d, want 1", got)
	}
	if got := provider.destroyedCount(); got != 0 {
		t.Fatalf("machines destroyed = %d, want 0 (the session is live)", got)
	}
}

// TestServer_CreateVMSession_HTTPErrorNotRetried proves the broker does NOT
// retry once the VM server returns an HTTP response, even an error status. The
// VM invite code is single-use, so retrying a request the server already
// processed could double-spend it or mask a real rejection.
func TestServer_CreateVMSession_HTTPErrorNotRetried(t *testing.T) {
	var calls atomic.Int32
	vmsrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == livechat.RouteSession {
			calls.Add(1)
			writeBrokerErr(w, http.StatusInternalServerError, "boom")
			return
		}
		writeBrokerErr(w, http.StatusNotFound, "not found")
	}))
	t.Cleanup(vmsrv.Close)
	u, err := url.Parse(vmsrv.URL)
	if err != nil {
		t.Fatalf("parse vm url: %v", err)
	}
	destroyed := make(chan string, 1)
	provider := &serverFakeProvider{targets: []string{u.Host}, destroyedCh: destroyed}
	_, ts := newBrokerTestServer(t, provider, ServerConfig{VMReadyTimeout: 5 * time.Second})

	status, _ := postBrokerSession(t, ts)
	if status != http.StatusServiceUnavailable {
		t.Fatalf("session status = %d, want 503", status)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("VM session-create calls = %d, want 1 (an HTTP error must not be retried)", got)
	}
	select {
	case <-destroyed:
	case <-time.After(testwait.Deadline(2 * time.Second)):
		t.Fatal("VM was not destroyed after a failed session create (must fail closed)")
	}
}

// TestServer_CreateVMSession_ReadyTimeoutFailsClosed proves a VM that never
// starts listening is bounded by VMReadyTimeout and torn down: the broker gives
// up, returns 503, and destroys the leased machine rather than leaking it.
func TestServer_CreateVMSession_ReadyTimeoutFailsClosed(t *testing.T) {
	vm := newFakeVM(t, "never-ready")
	rt := &flakyRoundTripper{base: http.DefaultTransport, failFirst: 1 << 30}
	destroyed := make(chan string, 1)
	provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}, destroyedCh: destroyed}
	_, ts := newBrokerTestServer(t, provider, ServerConfig{
		HTTPClient:     &http.Client{Transport: rt},
		VMReadyTimeout: 700 * time.Millisecond,
	})

	start := time.Now()
	status, _ := postBrokerSession(t, ts)
	elapsed := time.Since(start)
	if status != http.StatusServiceUnavailable {
		t.Fatalf("session status = %d, want 503", status)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("session create took %s, want bounded by VMReadyTimeout", elapsed)
	}
	select {
	case <-destroyed:
	case <-time.After(testwait.Deadline(2 * time.Second)):
		t.Fatal("VM was not destroyed after readiness timeout (must fail closed)")
	}
}

func TestServer_AttemptVMSessionResponseErrors(t *testing.T) {
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
	}{
		{
			name: "bad_json",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`not-json`))
			},
		},
		{
			name: "bad_expiry",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				writeBrokerJSON(w, http.StatusOK, vmSessionResponse{Token: "t", SessionID: "s", ExpiresAt: "tomorrow"})
			},
		},
		{
			name: "duplicate_token",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				expires := time.Now().Add(time.Minute).UTC().Format(time.RFC3339)
				_, _ = fmt.Fprintf(w, `{"token":"first","token":"second","session_id":"s","expires_at":%q}`, expires)
			},
		},
		{
			name: "oversized_valid_prefix",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				expires := time.Now().Add(time.Minute).UTC().Format(time.RFC3339)
				_, _ = fmt.Fprintf(w, `{"token":"t","session_id":"s","expires_at":%q}`, expires)
				_, _ = io.WriteString(w, strings.Repeat(" ", maxBrokerBodyBytes)+`X`)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vmsrv := httptest.NewServer(tc.handler)
			t.Cleanup(vmsrv.Close)
			srv, err := NewServer(ServerConfig{Leases: testLeaseManager(t, &serverFakeProvider{}), Gate: testBrokerGate(t)})
			if err != nil {
				t.Fatalf("NewServer: %v", err)
			}
			t.Cleanup(srv.Close)
			_, _, retryable, err := srv.attemptVMSession(context.Background(), vmsrv.URL, []byte(`{"code":"x"}`))
			if err == nil {
				t.Fatal("attemptVMSession should error")
			}
			if retryable {
				t.Fatal("HTTP response errors must not be retryable")
			}
		})
	}
}

func TestServer_HumanVerifierBeforeLease(t *testing.T) {
	t.Parallel()
	vm := newFakeVM(t, "turnstile-ok")
	provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}}
	verifier := &serverFakeHumanVerifier{}
	_, ts := newBrokerTestServer(t, provider, ServerConfig{HumanVerifier: verifier})

	resp := postBrokerJSON(t, ts.URL+livechat.RouteSession, sessionRequest{
		Code:           brokerTestCode,
		TurnstileToken: "human-token",
	})
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("session status = %d, want 200", resp.StatusCode)
	}
	if got := verifier.calls(); got != 1 {
		t.Fatalf("verifier calls = %d, want 1", got)
	}
	if got := provider.createdCount(); got != 1 {
		t.Fatalf("created machines = %d, want 1", got)
	}
}

func TestServer_HumanVerifierRejectsBeforeLease(t *testing.T) {
	t.Parallel()
	vm := newFakeVM(t, "turnstile-reject")
	provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}}
	verifier := &serverFakeHumanVerifier{err: errors.New("not human")}
	_, ts := newBrokerTestServer(t, provider, ServerConfig{HumanVerifier: verifier})

	resp := postBrokerJSON(t, ts.URL+livechat.RouteSession, sessionRequest{
		Code:           brokerTestCode,
		TurnstileToken: "bad-token",
	})
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("session status = %d, want 403", resp.StatusCode)
	}
	if got := provider.createdCount(); got != 0 {
		t.Fatalf("created machines = %d, want 0", got)
	}
}

func TestServer_GlobalBudgetClosedBeforeHumanVerifier(t *testing.T) {
	t.Parallel()
	vm := newFakeVM(t, "global-before-human-a")
	provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}}
	verifier := &serverFakeHumanVerifier{}
	_, ts := newBrokerTestServer(t, provider, ServerConfig{
		HumanVerifier:     verifier,
		GlobalDailyBudget: 1,
	})

	status, _ := postBrokerSession(t, ts)
	if status != http.StatusOK {
		t.Fatalf("first status = %d, want 200", status)
	}
	if got := verifier.calls(); got != 1 {
		t.Fatalf("human verifier calls after first session = %d, want 1", got)
	}

	resp := postBrokerJSON(t, ts.URL+livechat.RouteSession, sessionRequest{
		Code:           brokerTestCode,
		TurnstileToken: "second-token",
	})
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("second status = %d, want 503", resp.StatusCode)
	}
	if got := verifier.calls(); got != 1 {
		t.Fatalf("human verifier calls after exhausted global budget = %d, want 1", got)
	}
	if got := provider.createdCount(); got != 1 {
		t.Fatalf("created machines = %d, want 1", got)
	}
}

func TestServer_RegisterTokenRefusedAfterKill(t *testing.T) {
	t.Parallel()
	provider := &serverFakeProvider{}
	srv, _ := newBrokerTestServer(t, provider, ServerConfig{})

	// A session-create that registers its token AFTER a pause must be refused, or
	// its VM survives the kill switch (fail-open emergency stop).
	srv.Kill()
	if srv.registerToken("late-token", &tokenLease{token: "late-token", sessionKey: "sk"}) {
		t.Fatal("registerToken succeeded after Kill: in-flight session would survive the pause")
	}

	// Resume must restore normal registration.
	srv.Resume()
	if !srv.registerToken("ok-token", &tokenLease{token: "ok-token", sessionKey: "sk2"}) {
		t.Fatal("registerToken refused after Resume")
	}
}

func TestServer_OversizeMessageReturns413(t *testing.T) {
	t.Parallel()
	vm := newFakeVM(t, "oversize-token")
	provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}}
	_, ts := newBrokerTestServer(t, provider, ServerConfig{})

	status, session := postBrokerSession(t, ts)
	if status != http.StatusOK {
		t.Fatalf("session status = %d, want 200", status)
	}

	// Send a message body larger than maxBrokerBodyBytes (64 KiB).
	oversizePayload := `{"token":"` + session.Token + `","message":"` + strings.Repeat("x", maxBrokerBodyBytes+1) + `"}`
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+livechat.RouteMessage, strings.NewReader(oversizePayload))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize message status = %d, want 413", resp.StatusCode)
	}
}

func TestServer_HealthDoesNotOverclaimContainment(t *testing.T) {
	t.Parallel()
	provider := &serverFakeProvider{}
	_, ts := newBrokerTestServer(t, provider, ServerConfig{})

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+livechat.RouteHealth, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("health request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode health: %v", err)
	}
	if _, present := body["contained"]; present {
		t.Fatal("health must not report a constant 'contained' field the broker cannot prove")
	}
}

// --- Artifact cache tests ---

func TestArtifactCache_GetPutEvictTTL(t *testing.T) {
	t.Parallel()
	c := newArtifactCache(50 * time.Millisecond)

	key := artifactCacheKey{token: "t1", os: ""}
	if got := c.get(key); got != nil {
		t.Fatal("get on empty cache should return nil")
	}

	entry := &artifactCacheEntry{
		body:               []byte("hello"),
		contentType:        "application/gzip",
		contentDisposition: "attachment",
		insertedAt:         time.Now(),
	}
	c.put(key, entry)
	if got := c.get(key); got == nil || string(got.body) != "hello" {
		t.Fatalf("get after put = %v, want hello", got)
	}

	// Wait for TTL to expire, then verify eviction on read.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if c.get(key) == nil {
			return // evicted as expected
		}
	}
	t.Fatal("entry did not expire after TTL")
}

func TestArtifactCache_CapEvictsOldest(t *testing.T) {
	t.Parallel()
	c := newArtifactCache(time.Minute)

	// Fill to capacity.
	for i := range maxArtifactCacheEntries {
		k := artifactCacheKey{token: fmt.Sprintf("t%d", i), os: ""}
		c.put(k, &artifactCacheEntry{
			body:       []byte(fmt.Sprintf("body%d", i)),
			insertedAt: time.Now(),
		})
	}
	if c.len() != maxArtifactCacheEntries {
		t.Fatalf("cache len = %d, want %d", c.len(), maxArtifactCacheEntries)
	}

	// One more should evict the oldest (t0).
	c.put(artifactCacheKey{token: "overflow", os: ""}, &artifactCacheEntry{
		body:       []byte("new"),
		insertedAt: time.Now(),
	})
	if c.len() != maxArtifactCacheEntries {
		t.Fatalf("cache len after overflow = %d, want %d", c.len(), maxArtifactCacheEntries)
	}
	// The oldest entry should be gone.
	if got := c.get(artifactCacheKey{token: "t0", os: ""}); got != nil {
		t.Fatal("oldest entry should have been evicted")
	}
}

// TestServer_BundleRedownloadAfterVMTeardown proves the core durability fix:
// after the first successful bundle download releases the VM, a second download
// (browser retry, double-click) succeeds from the broker's artifact cache.
func TestServer_BundleRedownloadAfterVMTeardown(t *testing.T) {
	t.Parallel()
	vm := newFakeVM(t, "redownload-token")
	destroyed := make(chan string, 4)
	provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}, destroyedCh: destroyed}
	srv, ts := newBrokerTestServer(t, provider, ServerConfig{})

	status, session := postBrokerSession(t, ts)
	if status != http.StatusOK {
		t.Fatalf("session status = %d, want 200", status)
	}

	// First download: fetches from VM, caches, releases VM.
	bundleURL := ts.URL + livechat.RouteBundle + "?token=" + url.QueryEscape(session.Token)
	resp1 := getBroker(t, bundleURL)
	body1, err := io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	if err != nil {
		t.Fatalf("read first bundle: %v", err)
	}
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("first bundle status = %d, want 200", resp1.StatusCode)
	}
	if got := resp1.Header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("first bundle Cache-Control = %q, want no-store", got)
	}
	if string(body1) != "bundle-"+vm.token {
		t.Fatalf("first bundle body = %q, want %q", body1, "bundle-"+vm.token)
	}

	// VM should be destroyed after first download.
	expectDestroyed(t, destroyed)
	if got := srv.cfg.Leases.ActiveLeases(); got != 0 {
		t.Fatalf("active leases after first download = %d, want 0", got)
	}

	// Second download: VM is gone, but the cache serves it.
	resp2 := getBroker(t, bundleURL)
	body2, err := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if err != nil {
		t.Fatalf("read second bundle: %v", err)
	}
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("second bundle status = %d, want 200 (cache hit after VM teardown)", resp2.StatusCode)
	}
	if got := resp2.Header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("cached bundle Cache-Control = %q, want no-store", got)
	}
	if string(body2) != string(body1) {
		t.Fatalf("second bundle body differs from first: %q vs %q", body2, body1)
	}

	// The second download reads the cached raw bundle.
	if got := vm.bundleHits.Load(); got != 1 {
		t.Fatalf("VM bundle hits = %d, want 1 (second download should be a cache hit)", got)
	}
}

// TestServer_BundleKitThenRawBothSucceed proves that downloading a verify kit
// also caches the raw bundle for use after VM teardown.
func TestServer_BundleKitThenRawBothSucceed(t *testing.T) {
	t.Parallel()
	vm := newFakeVM(t, "kit-raw-token")
	destroyed := make(chan string, 4)
	provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}, destroyedCh: destroyed}
	srv, ts := newBrokerTestServer(t, provider, ServerConfig{})

	status, session := postBrokerSession(t, ts)
	if status != http.StatusOK {
		t.Fatalf("session status = %d, want 200", status)
	}

	// Download the verify kit (os=linux).
	kitURL := ts.URL + livechat.RouteBundle + "?token=" + url.QueryEscape(session.Token) + "&os=linux"
	kitResp := getBroker(t, kitURL)
	kitBody, err := io.ReadAll(kitResp.Body)
	_ = kitResp.Body.Close()
	if err != nil {
		t.Fatalf("read kit: %v", err)
	}
	if kitResp.StatusCode != http.StatusOK {
		t.Fatalf("kit status = %d, want 200", kitResp.StatusCode)
	}
	if got := kitResp.Header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("kit Cache-Control = %q, want no-store", got)
	}
	if !strings.HasPrefix(string(kitBody), "kit-linux-") {
		t.Fatalf("kit body = %q, want kit-linux-* prefix", kitBody)
	}

	// VM should be destroyed.
	expectDestroyed(t, destroyed)

	// Now download the raw bundle. VM is gone, but prefetch should have cached it.
	rawURL := ts.URL + livechat.RouteBundle + "?token=" + url.QueryEscape(session.Token)
	rawResp := getBroker(t, rawURL)
	rawBody, err := io.ReadAll(rawResp.Body)
	_ = rawResp.Body.Close()
	if err != nil {
		t.Fatalf("read raw: %v", err)
	}
	if rawResp.StatusCode != http.StatusOK {
		t.Fatalf("raw bundle status = %d, want 200 (prefetched into cache)", rawResp.StatusCode)
	}
	if string(rawBody) != "bundle-"+vm.token {
		t.Fatalf("raw bundle body = %q, want %q", rawBody, "bundle-"+vm.token)
	}

	// The kit and raw bundle were fetched once each before VM release.
	if got := vm.bundleHits.Load(); got != 2 {
		t.Fatalf("VM bundle hits = %d, want 2 (kit and raw)", got)
	}

	srv.mu.Lock()
	fetchMuLen := len(srv.fetchMu)
	srv.mu.Unlock()
	if fetchMuLen != 0 {
		t.Fatalf("fetch mutex entries after bundle downloads = %d, want 0", fetchMuLen)
	}
}

func TestServer_BundleBrowserVerifyThenKits(t *testing.T) {
	t.Parallel()
	vm := newFakeVM(t, "raw-windows-token")
	destroyed := make(chan string, 4)
	provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}, destroyedCh: destroyed}
	_, ts := newBrokerTestServer(t, provider, ServerConfig{})

	status, session := postBrokerSession(t, ts)
	if status != http.StatusOK {
		t.Fatalf("session status = %d, want 200", status)
	}
	bundleURL := ts.URL + livechat.RouteBundle + "?token=" + url.QueryEscape(session.Token)
	rawResp := getBroker(t, bundleURL+"&format=raw")
	_, _ = io.Copy(io.Discard, rawResp.Body)
	_ = rawResp.Body.Close()
	if rawResp.StatusCode != http.StatusOK {
		t.Fatalf("browser verification bundle status = %d, want 200", rawResp.StatusCode)
	}
	expectDestroyed(t, destroyed)

	for _, osName := range []string{"windows", "linux", "macos"} {
		kitResp := getBroker(t, bundleURL+"&os="+osName)
		kitBody, err := io.ReadAll(kitResp.Body)
		_ = kitResp.Body.Close()
		if err != nil {
			t.Fatalf("read %s kit: %v", osName, err)
		}
		if kitResp.StatusCode != http.StatusOK || !strings.HasPrefix(string(kitBody), "kit-"+osName+"-") {
			t.Fatalf("%s kit after browser verification: status=%d body=%q", osName, kitResp.StatusCode, kitBody)
		}
	}
}

func TestServer_BundleSlowDownloadDoesNotHoldKitBuildSlot(t *testing.T) {
	t.Parallel()
	vm := newFakeVM(t, "slow-kit-download-token")
	provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}}
	srv, ts := newBrokerTestServer(t, provider, ServerConfig{})
	status, session := postBrokerSession(t, ts)
	if status != http.StatusOK {
		t.Fatalf("session status = %d, want 200", status)
	}
	bundleURL := ts.URL + livechat.RouteBundle + "?token=" + url.QueryEscape(session.Token)
	rawResp := getBroker(t, bundleURL)
	_, _ = io.Copy(io.Discard, rawResp.Body)
	_ = rawResp.Body.Close()
	if rawResp.StatusCode != http.StatusOK {
		t.Fatalf("raw status = %d, want 200", rawResp.StatusCode)
	}

	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	firstDone := make(chan struct{})
	defer func() {
		close(release)
		<-firstDone
	}()
	go func() {
		defer close(firstDone)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, bundleURL+"&os=windows", nil)
		writer := &blockingBundleWriter{ResponseWriter: httptest.NewRecorder(), entered: entered, release: release}
		srv.Handler().ServeHTTP(writer, req)
	}()
	select {
	case <-entered:
	case <-time.After(testwait.Deadline(3 * time.Second)):
		t.Fatal("first kit did not reach its blocked response write")
	}

	secondDone := make(chan int, 1)
	go func() {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, bundleURL+"&os=linux", nil)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		secondDone <- rec.Code
	}()
	select {
	case got := <-secondDone:
		if got != http.StatusOK {
			t.Fatalf("second kit status = %d, want 200", got)
		}
	case <-time.After(testwait.Deadline(3 * time.Second)):
		t.Fatal("second kit build waited for first client's blocked response write")
	}
}

func TestServer_BundleKitBuildQueueIsBounded(t *testing.T) {
	t.Parallel()
	vm := newFakeVM(t, "bounded-kit-token")
	provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}}
	started := make(chan struct{})
	release := make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	var calls atomic.Int32
	srv, ts := newBrokerTestServer(t, provider, ServerConfig{
		KitBuilder: func(_ context.Context, _ playground.VerifyKitOS, _ []byte) ([]byte, string, error) {
			if calls.Add(1) == 1 {
				close(started)
				<-release
			}
			return []byte("kit"), "kit.zip", nil
		},
	})
	status, session := postBrokerSession(t, ts)
	if status != http.StatusOK {
		t.Fatalf("session status = %d, want 200", status)
	}
	bundleURL := ts.URL + livechat.RouteBundle + "?token=" + url.QueryEscape(session.Token)
	rawResp := getBroker(t, bundleURL)
	_, _ = io.Copy(io.Discard, rawResp.Body)
	_ = rawResp.Body.Close()
	if rawResp.StatusCode != http.StatusOK {
		t.Fatalf("raw status = %d, want 200", rawResp.StatusCode)
	}

	request := func() int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, bundleURL+"&os=windows", nil)
		srv.Handler().ServeHTTP(rec, req)
		return rec.Code
	}
	firstDone := make(chan int, 1)
	go func() { firstDone <- request() }()
	select {
	case <-started:
	case <-time.After(testwait.Deadline(3 * time.Second)):
		t.Fatal("first kit build did not start")
	}
	secondDone := make(chan int, 1)
	go func() { secondDone <- request() }()
	deadline := time.After(testwait.Deadline(3 * time.Second))
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for len(srv.kitBuildQueue) != 2 {
		select {
		case <-ticker.C:
		case <-deadline:
			t.Fatal("second kit request did not enter bounded queue")
		}
	}
	if got := request(); got != http.StatusServiceUnavailable {
		t.Fatalf("third kit status = %d, want 503", got)
	}
	close(release)
	if got := <-firstDone; got != http.StatusOK {
		t.Fatalf("first kit status = %d, want 200", got)
	}
	if got := <-secondDone; got != http.StatusOK {
		t.Fatalf("second kit status = %d, want 200", got)
	}
}

func TestServer_BundleCanceledBuildReleasesSlot(t *testing.T) {
	t.Parallel()
	vm := newFakeVM(t, "canceled-kit-build-token")
	provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}}
	started := make(chan struct{})
	var calls atomic.Int32
	srv, ts := newBrokerTestServer(t, provider, ServerConfig{
		KitBuilder: func(ctx context.Context, _ playground.VerifyKitOS, _ []byte) ([]byte, string, error) {
			if calls.Add(1) == 1 {
				close(started)
				<-ctx.Done()
				return nil, "", ctx.Err()
			}
			return []byte("kit"), "kit.zip", nil
		},
	})
	status, session := postBrokerSession(t, ts)
	if status != http.StatusOK {
		t.Fatalf("session status = %d, want 200", status)
	}
	bundleURL := ts.URL + livechat.RouteBundle + "?token=" + url.QueryEscape(session.Token)
	rawResp := getBroker(t, bundleURL)
	_, _ = io.Copy(io.Discard, rawResp.Body)
	_ = rawResp.Body.Close()
	if rawResp.StatusCode != http.StatusOK {
		t.Fatalf("raw status = %d, want 200", rawResp.StatusCode)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	firstDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, bundleURL+"&os=windows", nil)
		rec := httptest.NewRecorder()
		rec.Code = 0
		srv.Handler().ServeHTTP(rec, req)
		firstDone <- rec
	}()
	select {
	case <-started:
	case <-time.After(testwait.Deadline(3 * time.Second)):
		t.Fatal("first kit build did not start")
	}
	cancel()
	select {
	case rec := <-firstDone:
		if rec.Code != 0 || rec.Body.Len() != 0 {
			t.Fatalf("canceled kit build wrote response: status=%d body=%q", rec.Code, rec.Body.String())
		}
	case <-time.After(testwait.Deadline(3 * time.Second)):
		t.Fatal("canceled kit build did not finish")
	}
	if len(srv.kitBuildSlots) != 0 || len(srv.kitBuildQueue) != 0 {
		t.Fatal("canceled kit build retained a build permit")
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, bundleURL+"&os=linux", nil)
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("next kit status = %d, want 200", rec.Code)
	}
}

func TestServer_BundleCanceledWaitReleasesQueuePermit(t *testing.T) {
	t.Parallel()
	vm := newFakeVM(t, "canceled-kit-wait-token")
	provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}}
	srv, ts := newBrokerTestServer(t, provider, ServerConfig{})
	status, session := postBrokerSession(t, ts)
	if status != http.StatusOK {
		t.Fatalf("session status = %d, want 200", status)
	}
	bundleURL := ts.URL + livechat.RouteBundle + "?token=" + url.QueryEscape(session.Token)
	rawResp := getBroker(t, bundleURL)
	_, _ = io.Copy(io.Discard, rawResp.Body)
	_ = rawResp.Body.Close()
	if rawResp.StatusCode != http.StatusOK {
		t.Fatalf("raw status = %d, want 200", rawResp.StatusCode)
	}
	srv.kitBuildSlots <- struct{}{}
	defer func() { <-srv.kitBuildSlots }()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, bundleURL+"&os=windows", nil)
		rec := httptest.NewRecorder()
		rec.Code = 0
		srv.Handler().ServeHTTP(rec, req)
		done <- rec
	}()
	deadline := time.After(testwait.Deadline(3 * time.Second))
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for len(srv.kitBuildQueue) != 1 {
		select {
		case <-tick.C:
		case <-deadline:
			t.Fatal("kit request did not wait for occupied build slot")
		}
	}
	cancel()
	select {
	case rec := <-done:
		if rec.Code != 0 || rec.Body.Len() != 0 {
			t.Fatalf("canceled kit waiter wrote response: status=%d body=%q", rec.Code, rec.Body.String())
		}
	case <-time.After(testwait.Deadline(3 * time.Second)):
		t.Fatal("canceled kit waiter did not finish")
	}
	if len(srv.kitBuildQueue) != 0 {
		t.Fatal("canceled kit waiter retained a queue permit")
	}
}

func TestServer_BundleKitBuildFailureKeepsRawForRetry(t *testing.T) {
	t.Parallel()
	vm := newFakeVM(t, "kit-retry-token")
	var failBuild atomic.Bool
	failBuild.Store(true)
	destroyed := make(chan string, 4)
	provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}, destroyedCh: destroyed}
	_, ts := newBrokerTestServer(t, provider, ServerConfig{
		KitBuilder: func(_ context.Context, _ playground.VerifyKitOS, _ []byte) ([]byte, string, error) {
			if failBuild.Load() {
				return nil, "", errors.New("test kit build failure")
			}
			return []byte("kit-ready"), "kit.zip", nil
		},
	})

	status, session := postBrokerSession(t, ts)
	if status != http.StatusOK {
		t.Fatalf("session status = %d, want 200", status)
	}
	bundleURL := ts.URL + livechat.RouteBundle + "?token=" + url.QueryEscape(session.Token)
	rawResp := getBroker(t, bundleURL)
	_, _ = io.Copy(io.Discard, rawResp.Body)
	_ = rawResp.Body.Close()
	if rawResp.StatusCode != http.StatusOK {
		t.Fatalf("raw status = %d, want 200", rawResp.StatusCode)
	}
	expectDestroyed(t, destroyed)

	kitResp := getBroker(t, bundleURL+"&os=windows")
	badBody, _ := io.ReadAll(kitResp.Body)
	_ = kitResp.Body.Close()
	if kitResp.StatusCode != http.StatusServiceUnavailable || strings.Contains(string(badBody), "test kit build failure") {
		t.Fatalf("failed kit status/body = %d %q", kitResp.StatusCode, badBody)
	}

	failBuild.Store(false)
	kitResp = getBroker(t, bundleURL+"&os=windows")
	goodBody, _ := io.ReadAll(kitResp.Body)
	_ = kitResp.Body.Close()
	if kitResp.StatusCode != http.StatusOK || string(goodBody) != "kit-ready" {
		t.Fatalf("Windows kit retry status/body = %d %q", kitResp.StatusCode, goodBody)
	}
}

func TestServer_BundleKitUnavailableAfterRaw(t *testing.T) {
	t.Parallel()
	vm := newFakeVM(t, "kit-unavailable-token")
	provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}}
	srv, ts := newBrokerTestServer(t, provider, ServerConfig{})
	status, session := postBrokerSession(t, ts)
	if status != http.StatusOK {
		t.Fatalf("session status = %d, want 200", status)
	}
	bundleURL := ts.URL + livechat.RouteBundle + "?token=" + url.QueryEscape(session.Token)
	rawResp := getBroker(t, bundleURL)
	_, _ = io.Copy(io.Discard, rawResp.Body)
	_ = rawResp.Body.Close()
	if rawResp.StatusCode != http.StatusOK {
		t.Fatalf("raw bundle status = %d, want 200", rawResp.StatusCode)
	}

	srv.cfg.KitBuilder = nil
	kitResp := getBroker(t, bundleURL+"&os=windows")
	_ = kitResp.Body.Close()
	if kitResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("missing builder status = %d, want 503", kitResp.StatusCode)
	}

	srv.cfg.KitBuilder = func(_ context.Context, _ playground.VerifyKitOS, _ []byte) ([]byte, string, error) {
		t.Fatal("canceled request must not enter kit builder")
		return nil, "", nil
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, bundleURL+"&os=windows", nil)
	rec := httptest.NewRecorder()
	rec.Code = 0
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != 0 || rec.Body.Len() != 0 {
		t.Fatalf("canceled request wrote response: status=%d body=%q", rec.Code, rec.Body.String())
	}
}

func TestServer_BundleKitRawPrefetchFailureRetainsVM(t *testing.T) {
	t.Parallel()
	vm := newFakeVM(t, "raw-prefetch-fail-token")
	vm.rawBundleStatus = http.StatusServiceUnavailable
	destroyed := make(chan string, 4)
	provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}, destroyedCh: destroyed}
	srv, ts := newBrokerTestServer(t, provider, ServerConfig{})

	status, session := postBrokerSession(t, ts)
	if status != http.StatusOK {
		t.Fatalf("session status = %d, want 200", status)
	}

	kitURL := ts.URL + livechat.RouteBundle + "?token=" + url.QueryEscape(session.Token) + "&os=linux"
	kitResp := getBroker(t, kitURL)
	_, _ = io.ReadAll(kitResp.Body)
	_ = kitResp.Body.Close()
	if kitResp.StatusCode != http.StatusOK {
		t.Fatalf("kit status = %d, want 200", kitResp.StatusCode)
	}

	select {
	case id := <-destroyed:
		t.Fatalf("VM %s was destroyed even though raw prefetch failed", id)
	default:
	}
	if got := srv.cfg.Leases.ActiveLeases(); got != 1 {
		t.Fatalf("active leases after raw prefetch failure = %d, want 1", got)
	}

	// Retrying the same kit must retry raw retention instead of taking a kit
	// cache hit that leaves the VM leased indefinitely.
	vm.rawBundleStatus = 0
	kitResp = getBroker(t, kitURL)
	_, _ = io.Copy(io.Discard, kitResp.Body)
	_ = kitResp.Body.Close()
	if kitResp.StatusCode != http.StatusOK {
		t.Fatalf("kit status after retry = %d, want 200", kitResp.StatusCode)
	}
	expectDestroyed(t, destroyed)
	if got := vm.bundleHits.Load(); got != 4 {
		t.Fatalf("VM bundle hits after kit retry = %d, want 4", got)
	}
	rawURL := ts.URL + livechat.RouteBundle + "?token=" + url.QueryEscape(session.Token)
	rawResp := getBroker(t, rawURL)
	_, _ = io.Copy(io.Discard, rawResp.Body)
	_ = rawResp.Body.Close()
	if rawResp.StatusCode != http.StatusOK {
		t.Fatalf("raw bundle status after kit retry = %d, want 200", rawResp.StatusCode)
	}
}

func TestServer_BundleConcurrentRawRetryReleasesVM(t *testing.T) {
	t.Parallel()
	vm := newFakeVM(t, "concurrent-raw-retry-token")
	vm.rawFailOnce.Store(true)
	vm.bundleHoldOS = "linux"
	vm.bundleHold = make(chan struct{})
	vm.bundleHeld = make(chan struct{}, 1)
	var releaseOnce sync.Once
	releaseHold := func() { releaseOnce.Do(func() { close(vm.bundleHold) }) }
	t.Cleanup(releaseHold)
	destroyed := make(chan string, 4)
	provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}, destroyedCh: destroyed}
	srv, ts := newBrokerTestServer(t, provider, ServerConfig{})
	status, session := postBrokerSession(t, ts)
	if status != http.StatusOK {
		t.Fatalf("session status = %d, want 200", status)
	}
	bundleURL := ts.URL + livechat.RouteBundle + "?token=" + url.QueryEscape(session.Token)
	type requestResult struct {
		status int
		err    error
	}
	request := func(rawURL string) requestResult {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, rawURL, nil)
		if err != nil {
			return requestResult{err: err}
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return requestResult{err: err}
		}
		_, copyErr := io.Copy(io.Discard, resp.Body)
		closeErr := resp.Body.Close()
		return requestResult{status: resp.StatusCode, err: errors.Join(copyErr, closeErr)}
	}
	kitDone := make(chan requestResult, 1)
	go func() {
		kitDone <- request(bundleURL + "&os=linux")
	}()
	select {
	case <-vm.bundleHeld:
	case <-time.After(testwait.Deadline(3 * time.Second)):
		t.Fatal("kit fetch did not reach VM")
	}
	rawDone := make(chan requestResult, 1)
	go func() {
		rawDone <- request(bundleURL)
	}()
	deadline := time.After(testwait.Deadline(3 * time.Second))
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		srv.mu.Lock()
		inflight := srv.bundleInflight[session.Token]
		srv.mu.Unlock()
		if inflight == 2 {
			break
		}
		select {
		case <-tick.C:
		case <-deadline:
			t.Fatal("raw request did not enter while kit fetch was held")
		}
	}
	releaseHold()
	for name, done := range map[string]<-chan requestResult{"kit": kitDone, "raw": rawDone} {
		select {
		case got := <-done:
			if got.err != nil {
				t.Fatalf("%s request: %v", name, got.err)
			}
			if got.status != http.StatusOK {
				t.Fatalf("%s status = %d, want 200", name, got.status)
			}
		case <-time.After(testwait.Deadline(3 * time.Second)):
			t.Fatalf("%s request did not finish", name)
		}
	}
	if got := vm.bundleHits.Load(); got != 3 {
		t.Fatalf("VM bundle hits = %d, want kit, failed raw, and successful raw", got)
	}
	expectDestroyed(t, destroyed)
}

func TestServer_BundleRejectsInvalidOSBeforeVMFetch(t *testing.T) {
	t.Parallel()
	vm := newFakeVM(t, "bad-os-token")
	provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}}
	srv, ts := newBrokerTestServer(t, provider, ServerConfig{})

	status, session := postBrokerSession(t, ts)
	if status != http.StatusOK {
		t.Fatalf("session status = %d, want 200", status)
	}

	badURL := ts.URL + livechat.RouteBundle + "?token=" + url.QueryEscape(session.Token) + "&os=plan9"
	resp := getBroker(t, badURL)
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad os bundle status = %d, want 400", resp.StatusCode)
	}
	if got := vm.bundleHits.Load(); got != 0 {
		t.Fatalf("VM bundle hits after bad os = %d, want 0", got)
	}

	srv.mu.Lock()
	fetchMuLen := len(srv.fetchMu)
	srv.mu.Unlock()
	if fetchMuLen != 0 {
		t.Fatalf("fetch mutex entries after bad os = %d, want 0", fetchMuLen)
	}
	if got := srv.cfg.Leases.ActiveLeases(); got != 1 {
		t.Fatalf("active leases after bad os = %d, want 1", got)
	}
}

// TestServer_BundleConcurrentVariantsHoldVMUntilAllDone proves that simultaneous
// raw and kit requests fill one artifact family before releasing the VM.
func TestServer_BundleConcurrentVariantsHoldVMUntilAllDone(t *testing.T) {
	t.Parallel()
	vm := newFakeVM(t, "concurrent-token")
	vm.bundleHoldOS = "linux"
	vm.bundleHold = make(chan struct{})
	vm.bundleHeld = make(chan struct{}, 1)
	var releaseOnce sync.Once
	releaseHold := func() { releaseOnce.Do(func() { close(vm.bundleHold) }) }
	// Always release the held VM handler, even if the test fails early, so
	// httptest.Server.Close() (which waits for outstanding requests) cannot hang.
	t.Cleanup(releaseHold)
	destroyed := make(chan string, 4)
	provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}, destroyedCh: destroyed}
	srv, ts := newBrokerTestServer(t, provider, ServerConfig{})

	status, session := postBrokerSession(t, ts)
	if status != http.StatusOK {
		t.Fatalf("session status = %d, want 200", status)
	}

	kitURL := ts.URL + livechat.RouteBundle + "?token=" + url.QueryEscape(session.Token) + "&os=linux"
	rawURL := ts.URL + livechat.RouteBundle + "?token=" + url.QueryEscape(session.Token)

	// Start the slow kit download; it blocks inside the VM fetch. Read+close the
	// body inside the goroutine so the response is consumed (and bodyclose-clean).
	type kitResult struct {
		status int
		body   string
	}
	kitDone := make(chan kitResult, 1)
	go func() {
		resp := getBroker(t, kitURL)
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		kitDone <- kitResult{status: resp.StatusCode, body: string(b)}
	}()

	// Wait until the kit fetch has actually reached the VM (in-flight).
	select {
	case <-vm.bundleHeld:
	case <-time.After(testwait.Deadline(2 * time.Second)):
		t.Fatal("kit fetch never reached the VM")
	}

	// The raw request waits for the kit leader's family fill. Neither request
	// may release the VM while the first variant is still in flight.
	rawDone := make(chan kitResult, 1)
	go func() {
		resp := getBroker(t, rawURL)
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		rawDone <- kitResult{status: resp.StatusCode, body: string(b)}
	}()
	if got := srv.cfg.Leases.ActiveLeases(); got != 1 {
		t.Fatalf("active leases while kit in-flight = %d, want 1 (VM must be held)", got)
	}

	// Release the kit fetch; both requests must succeed from one family fill.
	releaseHold()
	kit := <-kitDone
	raw := <-rawDone
	if kit.status != http.StatusOK {
		t.Fatalf("kit status = %d, want 200", kit.status)
	}
	if !strings.HasPrefix(kit.body, "kit-linux-") {
		t.Fatalf("kit body = %q, want kit-linux-* prefix", kit.body)
	}
	if raw.status != http.StatusOK || raw.body != "bundle-"+vm.token {
		t.Fatalf("raw status/body = %d %q", raw.status, raw.body)
	}

	// Now the VM is released exactly once, after both downloads finished.
	expectDestroyed(t, destroyed)
	if got := srv.cfg.Leases.ActiveLeases(); got != 0 {
		t.Fatalf("active leases after both downloads = %d, want 0", got)
	}
}

func TestServer_BundleFailedConcurrentWaveRetainsVMForRetry(t *testing.T) {
	t.Parallel()
	srv := &Server{}
	const token = "retry-token"

	srv.bundleEnter(token)
	srv.bundleEnter(token)
	srv.bundleSeal(token)
	srv.bundleMarkFailed(token)

	if srv.bundleLeave(token) {
		t.Fatal("first leave released VM while another artifact fetch was in-flight")
	}
	if srv.bundleLeave(token) {
		t.Fatal("failed concurrent artifact wave released VM; want retained for retry")
	}

	srv.bundleEnter(token)
	srv.bundleSeal(token)
	if !srv.bundleLeave(token) {
		t.Fatal("successful retry after failed wave did not release VM")
	}
}

// TestServer_BundleConcurrentIdenticalCoalesced proves the per-(token, os) fetch
// lock: two concurrent identical kit downloads result in exactly ONE VM fetch of
// that variant (the follower reads the cache the leader populated), so N
// concurrent identical downloads cannot each pull a full kit into memory.
func TestServer_BundleConcurrentIdenticalCoalesced(t *testing.T) {
	t.Parallel()
	vm := newFakeVM(t, "coalesce-token")
	vm.bundleHoldOS = "linux"
	vm.bundleHold = make(chan struct{})
	vm.bundleHeld = make(chan struct{}, 1)
	var releaseOnce sync.Once
	releaseHold := func() { releaseOnce.Do(func() { close(vm.bundleHold) }) }
	t.Cleanup(releaseHold)
	provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}}
	_, ts := newBrokerTestServer(t, provider, ServerConfig{})

	status, session := postBrokerSession(t, ts)
	if status != http.StatusOK {
		t.Fatalf("session status = %d, want 200", status)
	}
	kitURL := ts.URL + livechat.RouteBundle + "?token=" + url.QueryEscape(session.Token) + "&os=linux"

	type res struct {
		status int
		body   string
	}
	run := func() res {
		resp := getBroker(t, kitURL)
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return res{resp.StatusCode, string(b)}
	}
	r1 := make(chan res, 1)
	r2 := make(chan res, 1)
	go func() { r1 <- run() }() // leader: blocks at the VM, holding the fetch lock
	select {
	case <-vm.bundleHeld:
	case <-time.After(testwait.Deadline(2 * time.Second)):
		t.Fatal("first kit fetch never reached the VM")
	}
	go func() { r2 <- run() }() // follower: blocks on the per-variant fetch lock
	releaseHold()
	for _, rr := range []res{<-r1, <-r2} {
		if rr.status != http.StatusOK {
			t.Fatalf("kit status = %d, want 200", rr.status)
		}
		if !strings.HasPrefix(rr.body, "kit-linux-") {
			t.Fatalf("kit body = %q, want kit-linux-* prefix", rr.body)
		}
	}
	// The kit and raw bundle were fetched once each. The follower read cache.
	if got := vm.bundleHits.Load(); got != 2 {
		t.Fatalf("VM bundle hits = %d, want 2 (coalesced)", got)
	}
}

// checkBundleResponse requires the exact body of a successful download, so an
// error appended after the bundle fails. Error bodies only need to contain want.
func checkBundleResponse(t *testing.T, rec *httptest.ResponseRecorder, status int, want string) {
	t.Helper()
	got := rec.Body.String()
	matched := got == want
	if status != http.StatusOK {
		matched = strings.Contains(got, want)
	}
	if rec.Code != status || !matched {
		t.Fatalf("status = %d body = %q, want %d and %q", rec.Code, got, status, want)
	}
}

// A download can miss the cache, then find the session gone because a concurrent
// download cached the artifact and released the session in between. It must get
// the cached artifact, not "session not found".
func TestServer_BundleServedWhenConcurrentDownloadReleasesSession(t *testing.T) {
	const raw = "raw-bundle"
	for _, tc := range []struct {
		name, query, want string
		cache             bool
		status            int
	}{
		{"same artifact", "", raw, true, http.StatusOK},
		{"kit built from the cached bundle", "&os=linux", "kit-linux-" + raw, true, http.StatusOK},
		{"nothing cached", "", "session not found", false, http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vm := newFakeVM(t, "race-token")
			srv, ts := newBrokerTestServer(t, &serverFakeProvider{targets: []string{vm.targetHost(t)}}, ServerConfig{})
			status, session := postBrokerSession(t, ts)
			if status != http.StatusOK {
				t.Fatalf("session status = %d, want 200", status)
			}
			target := livechat.RouteBundle + "?token=" + url.QueryEscape(session.Token) + tc.query
			rec := httptest.NewRecorder()
			done := make(chan struct{})

			// Hold the session lock so the request stops at its session lookup,
			// after the cache miss. Then do what the other download does.
			srv.mu.Lock()
			unlock := sync.OnceFunc(srv.mu.Unlock)
			defer unlock()
			go func() {
				defer close(done)
				srv.handleBundle(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, target, nil))
			}()
			stack := make([]byte, 1<<20)
			blocked := func() bool {
				return strings.Contains(string(stack[:runtime.Stack(stack, true)]), "(*Server).lookupToken(")
			}
			testwait.For(t, 5*time.Second, blocked, "the request to reach its session lookup")
			if tc.cache {
				srv.bundleCache.put(artifactCacheKey{token: session.Token}, &artifactCacheEntry{body: []byte(raw), insertedAt: time.Now()})
			}
			binding := srv.tokens[session.Token]
			delete(srv.tokens, session.Token)
			unlock()
			<-done
			srv.cfg.Leases.Release(context.Background(), binding.sessionKey)

			checkBundleResponse(t, rec, tc.status, tc.want)
		})
	}
}

// A kit download can find its session, then lose the VM to a raw download that
// cached the bundle and released it. The kit must come from the cached bundle.
func TestServer_BundleKitServedWhenVMReleasedAfterLookup(t *testing.T) {
	for _, tc := range []struct {
		name, want     string
		cache, release bool
		status         int
	}{
		{"released with raw bundle cached", "kit-linux-raw-bundle", true, true, http.StatusOK},
		{"released with nothing cached", "session proxy unavailable", false, true, http.StatusBadGateway},
		{"live lease with raw bundle cached", "session proxy unavailable", true, false, http.StatusBadGateway},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vm := newFakeVM(t, "late-release-token")
			srv, ts := newBrokerTestServer(t, &serverFakeProvider{targets: []string{vm.targetHost(t)}}, ServerConfig{})
			status, session := postBrokerSession(t, ts)
			if status != http.StatusOK {
				t.Fatalf("session status = %d, want 200", status)
			}
			target := livechat.RouteBundle + "?token=" + url.QueryEscape(session.Token) + "&os=linux"
			rec := httptest.NewRecorder()
			done := make(chan struct{})

			// Hold the fetch lock so the request stops after its session lookup.
			key := artifactCacheKey{token: session.Token}
			fm := srv.bundleFetchLock(key)
			unlock := sync.OnceFunc(func() { srv.bundleFetchUnlock(key, fm) })
			defer unlock()
			go func() {
				defer close(done)
				srv.handleBundle(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, target, nil))
			}()
			entered := func() bool {
				srv.mu.Lock()
				defer srv.mu.Unlock()
				return srv.bundleInflight[session.Token] == 1
			}
			testwait.For(t, 5*time.Second, entered, "the request to pass its session lookup")
			if tc.cache {
				srv.bundleCache.put(key, &artifactCacheEntry{body: []byte("raw-bundle"), insertedAt: time.Now()})
			}
			if tc.release {
				// Leave the endpoint reachable to detect any stale fetch.
				srv.releaseToken(t.Context(), session.Token)
			} else {
				// A sibling sealed the raw artifact while this request was in flight.
				srv.bundleSeal(session.Token)
				vm.server.Close()
			}
			unlock()
			select {
			case <-done:
			case <-time.After(testwait.Deadline(5 * time.Second)):
				t.Fatal("bundle handler did not finish")
			}
			if tc.release && vm.bundleHits.Load() != 0 {
				t.Error("contacted the VM after session release")
			}
			if !tc.release && srv.cfg.Leases.ActiveLeases() != 1 {
				t.Error("failed fetch did not retain the live lease for retry")
			}

			checkBundleResponse(t, rec, tc.status, tc.want)
		})
	}
}

func TestServer_BundleKitReleasedDuringFetch(t *testing.T) {
	const token = "release-during-fetch"
	for _, tc := range []struct {
		name, want         string
		interrupted, cache bool
		status             int
	}{
		{"fetch interrupted with raw bundle cached", "kit-linux-raw-bundle", true, true, http.StatusOK},
		{"fetch interrupted with nothing cached", "session proxy unavailable", true, false, http.StatusBadGateway},
		{"fetch finished with nothing cached", "kit-linux-" + token, false, false, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vm := newFakeVM(t, token)
			// A fresh connection prevents the transport from retrying the interrupted
			// GET on a second connection after reusing the session creation socket.
			vm.server.Config.SetKeepAlivesEnabled(false)
			vm.bundleHoldOS = "linux"
			vm.bundleHold = make(chan struct{})
			vm.bundleHeld = make(chan struct{}, 1)
			finishFetch := sync.OnceFunc(func() { close(vm.bundleHold) })
			srv, ts := newBrokerTestServer(t, &serverFakeProvider{targets: []string{vm.targetHost(t)}}, ServerConfig{})
			status, session := postBrokerSession(t, ts)
			if status != http.StatusOK {
				t.Fatalf("session status = %d, want 200", status)
			}
			defer finishFetch()
			target := livechat.RouteBundle + "?token=" + url.QueryEscape(session.Token) + "&os=linux"
			rec := httptest.NewRecorder()
			done := make(chan struct{})
			go func() {
				defer close(done)
				srv.handleBundle(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, target, nil))
			}()
			select {
			case <-vm.bundleHeld:
			case <-time.After(testwait.Deadline(5 * time.Second)):
				t.Fatal("kit fetch did not start")
			}
			if tc.cache {
				srv.bundleCache.put(artifactCacheKey{token: session.Token}, &artifactCacheEntry{body: []byte("raw-bundle"), insertedAt: time.Now()})
			}
			srv.releaseToken(t.Context(), session.Token)
			if tc.interrupted {
				vm.server.CloseClientConnections()
			} else {
				finishFetch()
			}
			select {
			case <-done:
			case <-time.After(testwait.Deadline(5 * time.Second)):
				t.Fatal("kit download did not finish")
			}
			checkBundleResponse(t, rec, tc.status, tc.want)
			// The VM stays reachable, so a raw request after release would count.
			if got := vm.bundleHits.Load(); got != 1 {
				t.Fatalf("VM bundle requests = %d, want only the kit fetch", got)
			}
			srv.mu.Lock()
			locks, inflight := len(srv.fetchMu), len(srv.bundleInflight)
			srv.mu.Unlock()
			if locks != 0 || inflight != 0 {
				t.Fatalf("after the download: fetch locks = %d, in-flight entries = %d, want none", locks, inflight)
			}
		})
	}
}

// TestArtifactCache_ByteAccounting proves the cache tracks total bytes across
// put/overwrite/expire so the byte budget can bound worst-case memory.
func TestArtifactCache_ByteAccounting(t *testing.T) {
	t.Parallel()
	c := newArtifactCache(time.Minute)
	k1 := artifactCacheKey{token: "t", os: "linux"}
	k2 := artifactCacheKey{token: "t", os: ""}
	c.put(k1, &artifactCacheEntry{body: make([]byte, 100), insertedAt: time.Now()})
	c.put(k2, &artifactCacheEntry{body: make([]byte, 50), insertedAt: time.Now()})
	if got := c.bytesLen(); got != 150 {
		t.Fatalf("curBytes = %d, want 150", got)
	}
	// Overwriting a key adjusts the byte total, not double-counts.
	c.put(k1, &artifactCacheEntry{body: make([]byte, 300), insertedAt: time.Now()})
	if got := c.bytesLen(); got != 350 {
		t.Fatalf("curBytes after overwrite = %d, want 350", got)
	}
	// Evicting an expired entry on get decrements the total.
	exp := newArtifactCache(time.Nanosecond)
	exp.put(k1, &artifactCacheEntry{body: make([]byte, 200), insertedAt: time.Now().Add(-time.Hour)})
	if exp.get(k1) != nil {
		t.Fatal("expired entry should be evicted on get")
	}
	if got := exp.bytesLen(); got != 0 {
		t.Fatalf("curBytes after expired-get = %d, want 0", got)
	}
}

// TestServer_BundleVM503DoesNotReleaseVM proves that a 503 from the VM (seal
// failure) is propagated to the client and the VM is NOT released, so the
// client can retry while the VM still lives.
func TestServer_BundleVM503DoesNotReleaseVM(t *testing.T) {
	t.Parallel()
	vm := newFakeVM(t, "vm-503-token")
	vm.bundleStatus = http.StatusServiceUnavailable
	provider := &serverFakeProvider{targets: []string{vm.targetHost(t)}}
	srv, ts := newBrokerTestServer(t, provider, ServerConfig{})

	status, session := postBrokerSession(t, ts)
	if status != http.StatusOK {
		t.Fatalf("session status = %d, want 200", status)
	}

	bundleURL := ts.URL + livechat.RouteBundle + "?token=" + url.QueryEscape(session.Token)
	resp := getBroker(t, bundleURL)
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	// The non-200 should be propagated and the lease should be retained.
	if got := srv.cfg.Leases.ActiveLeases(); got != 1 {
		t.Fatalf("active leases after VM 503 = %d, want 1 (VM not released)", got)
	}
	if got := srv.bundleCache.len(); got != 0 {
		t.Fatalf("cache len after VM 503 = %d, want 0 (failed fetch must not cache)", got)
	}
}

// TestServer_BundleOversizedDoesNotCache proves that an oversized artifact
// body does not poison the cache and does not release the VM.
func TestServer_BundleOversizedDoesNotCache(t *testing.T) {
	t.Parallel()
	// Create a VM that returns a body exceeding maxArtifactBytes.
	oversizeBody := strings.Repeat("x", maxArtifactBytes+1)
	vmsrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case livechat.RouteSession:
			writeBrokerJSON(w, http.StatusOK, vmSessionResponse{
				Token:     "oversize-tok",
				SessionID: "sid-oversize",
				ExpiresAt: time.Now().Add(time.Minute).UTC().Format(time.RFC3339),
			})
		case livechat.RouteBundle:
			w.Header().Set("Content-Type", "application/gzip")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, oversizeBody)
		default:
			writeBrokerErr(w, http.StatusNotFound, "not found")
		}
	}))
	t.Cleanup(vmsrv.Close)
	u, err := url.Parse(vmsrv.URL)
	if err != nil {
		t.Fatalf("parse vm url: %v", err)
	}
	provider := &serverFakeProvider{targets: []string{u.Host}}
	srv, ts := newBrokerTestServer(t, provider, ServerConfig{})

	status, _ := postBrokerSession(t, ts)
	if status != http.StatusOK {
		t.Fatalf("session status = %d, want 200", status)
	}

	resp := getBroker(t, ts.URL+livechat.RouteBundle+"?token="+url.QueryEscape("oversize-tok"))
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	// The oversize body should result in a 502 error (fetch failure).
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("oversize bundle status = %d, want 502", resp.StatusCode)
	}
	if got := srv.bundleCache.len(); got != 0 {
		t.Fatalf("cache len after oversize = %d, want 0", got)
	}
	if got := srv.cfg.Leases.ActiveLeases(); got != 1 {
		t.Fatalf("active leases after oversize = %d, want 1 (VM not released on fetch error)", got)
	}
}

// realDelegationVerifier installs a delegation hook that actually verifies,
// rather than returning nil. A success-path test that stubs verification away
// asserts only that the startup self-check RAN; it would stay green through a
// signature or session-key binding regression, which is the exact class of
// vacuous coverage this package exists to prevent.
func realDelegationVerifier(t *testing.T, root ed25519.PrivateKey) {
	t.Helper()
	previous := verifySessionDelegation
	verifySessionDelegation = func(sessionKey ed25519.PrivateKey, delegation playground.OrchestratorDelegation, nonce string) error {
		pub, ok := root.Public().(ed25519.PublicKey)
		if !ok {
			return errors.New("test root has no ed25519 public half")
		}
		if err := playground.VerifyOrchestratorDelegation(pub, delegation, playground.DelegationExpectations{RunNonce: nonce}); err != nil {
			return err
		}
		sessionPub, ok := sessionKey.Public().(ed25519.PublicKey)
		if !ok {
			return errors.New("session key has no ed25519 public half")
		}
		if hex.EncodeToString(sessionPub) != delegation.SessionPublicKey {
			return errors.New("delegation does not authorize this session signing key")
		}
		return nil
	}
	t.Cleanup(func() { verifySessionDelegation = previous })
}
