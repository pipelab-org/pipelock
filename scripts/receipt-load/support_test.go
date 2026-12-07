// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const fakePrefix = "fake-pipelock-"

var testLockFile = flag.String("lock-file", "", "advisory lock held while the tests run")

// TestMain lets the test binary double as a fake pipelock. A copy of the test
// binary named fake-pipelock-<behavior> answers the pipelock subcommands the
// harness calls, so failure paths (a proxy that fails or hangs at shutdown, a
// failing verifier) are exercised without the real proxy.
func TestMain(m *testing.M) {
	if base := filepath.Base(os.Args[0]); strings.HasPrefix(base, fakePrefix) {
		os.Exit(fakeMain(strings.TrimPrefix(base, fakePrefix), os.Args[1:]))
	}
	// A machine that serializes benchmark runs can pass its lock file here so
	// the tests that start a real proxy wait their turn too:
	//   go test ./scripts/receipt-load -args -lock-file=PATH
	flag.Parse()
	release := func() {}
	if path := *testLockFile; path != "" {
		var err error
		if release, err = holdLock(path); err != nil {
			fmt.Fprintln(os.Stderr, "lock:", err)
			os.Exit(2)
		}
	}
	wrapUniqueTestPorts()
	code := m.Run()
	release()
	os.Exit(code)
}

// newFakePipelock links the test binary under a name that selects a fake
// behavior and returns its path.
func newFakePipelock(t *testing.T, behavior string) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), fakePrefix+behavior)
	if err := os.Symlink(self, path); err != nil {
		t.Fatal(err)
	}
	return path
}

func flagValue(args []string, name string) string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == name {
			return args[i+1]
		}
	}
	return ""
}

const fakeConfig = `fetch_proxy:
  monitoring:
    max_requests_per_minute: 1
forward_proxy:
  enabled: false
ssrf:
  ip_allowlist: []
flight_recorder:
  enabled: false
  require_receipts: false
  receipt_chains: 1
mcp_tool_policy:
  quarantine_dir: /tmp/pipelock-quarantine
`

func fakeMain(behavior string, args []string) int {
	if behavior == "harness" {
		return realMain(args)
	}
	if len(args) == 0 {
		return 2
	}
	switch args[0] {
	case "init":
		out := flagValue(args, "--output")
		keys := filepath.Join(filepath.Dir(out), "keys")
		if behavior == "initfail" {
			fmt.Fprintln(os.Stderr, "fake init failure")
			return 1
		}
		if os.MkdirAll(keys, 0o750) != nil || os.WriteFile(out, []byte(fakeConfig), 0o600) != nil {
			return 1
		}
		fmt.Println("{}")
		return 0
	case "check":
		if behavior == "verifyfail" {
			dir := filepath.Join(filepath.Dir(flagValue(args, "--config")), "recorder")
			if err := os.MkdirAll(dir, 0o750); err != nil {
				return 1
			}
		}
		fmt.Println("Config validation: OK")
		return 0
	case "version":
		fmt.Println("pipelock version fake")
		return 0
	case "verify-receipt":
		if behavior == "verifyslow" {
			timer := time.NewTimer(2 * time.Second)
			<-timer.C
		}
		if behavior == "verifyfail" {
			fmt.Println("CHAIN_BROKEN")
			return 1
		}
		fmt.Println("GROUP_VALID")
		return 0
	case "run":
		if behavior == "restartfail" || behavior == "auditgap-restartfail" {
			marker := flagValue(args, "--config") + ".started"
			file, err := os.OpenFile(filepath.Clean(marker), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if err != nil {
				return 9
			}
			_ = file.Close()
		}
		if behavior == "noready" {
			signals := make(chan os.Signal, 1)
			signal.Notify(signals, syscall.SIGTERM)
			defer signal.Stop(signals)
			<-signals
			return 0
		}
		if behavior == "exitfast" {
			return 9
		}
		return fakeRun(behavior, flagValue(args, "--listen"))
	}
	return 2
}

// fakeRun is a minimal forward proxy: it blocks the synthetic credential and
// relays everything else, so the harness sees realistic responses.
func fakeRun(behavior, listen string) int {
	if behavior == "bundle-malformed" {
		fmt.Fprintln(os.Stderr, "pipelock: DEGRADED — 1 rule bundle(s) unavailable: community")
		fmt.Println(`{"level":"error","event":`)
	}
	if behavior == "auditgap" || behavior == "auditgap-restartfail" {
		fmt.Println(`{"level":"error","component":"pipelock","event":"error","error":"event=receipt_channel_broken audit_gap=true verdict=allow phase=outcome layer=outcome failure=other"}`)
	}
	transport := &http.Transport{Proxy: nil}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.RawQuery, "token=") {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, "blocked: core DLP match: GitHub Token (critical)\n")
			return
		}
		out := r.Clone(r.Context())
		out.RequestURI = ""
		resp, err := transport.RoundTrip(out)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		if behavior == "badbody" || (behavior == "warmbadbody" && strings.Contains(r.URL.Query().Get(workloadKeyParam), "-w")) {
			// The origin was reached, but the client's body read fails.
			conn, buf, hijackErr := w.(http.Hijacker).Hijack()
			if hijackErr == nil {
				_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nab")
				_ = buf.Flush()
				_ = conn.Close()
			}
			return
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	})
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", listen)
	if err != nil {
		return 1
	}
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(l) }()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM)
	for s := range sig {
		_ = s
		switch behavior {
		case "hang":
			continue
		case "shutdownfail":
			return 7
		}
		return 0
	}
	return 0
}

var (
	realOnce     sync.Once
	realPath     string
	errRealBuild error
)

var realProxySlots = make(chan struct{}, max(1, min(runtime.GOMAXPROCS(0), 4)))

func limitRealProxy(t *testing.T) {
	t.Helper()
	realProxySlots <- struct{}{}
	t.Cleanup(func() { <-realProxySlots })
}

// wrapUniqueTestPorts ensures parallel tests within this test binary never
// receive the same ephemeral loopback port. Tests that restart a proxy and
// rebind proxyAddr remain serial so no concurrent freePort call can briefly
// occupy a restarting proxy's port.
func wrapUniqueTestPorts() {
	listenTCP = uniquePortListener(listenTCP)
}

func uniquePortListener(baseListen func(context.Context) (net.Listener, error)) func(context.Context) (net.Listener, error) {
	var mu sync.Mutex
	used := make(map[int]struct{})
	return func(ctx context.Context) (net.Listener, error) {
		var held []net.Listener
		defer func() {
			for _, l := range held {
				_ = l.Close()
			}
		}()
		for range 64 {
			l, err := baseListen(ctx)
			if err != nil {
				return nil, err
			}
			tcp, ok := l.Addr().(*net.TCPAddr)
			if !ok {
				return l, nil
			}
			mu.Lock()
			_, seen := used[tcp.Port]
			if !seen {
				used[tcp.Port] = struct{}{}
				mu.Unlock()
				return l, nil
			}
			mu.Unlock()
			held = append(held, l)
		}
		return nil, fmt.Errorf("could not allocate a unique test port after 64 attempts")
	}
}

type fakeTCPListener struct {
	port   int
	closed bool
}

func (f *fakeTCPListener) Accept() (net.Conn, error) { return nil, errors.New("unused") }
func (f *fakeTCPListener) Close() error              { f.closed = true; return nil }
func (f *fakeTCPListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: f.port}
}

func TestUniquePortListenerRetryAndExhaustion(t *testing.T) {
	t.Run("retries duplicate and closes rejected listener", func(t *testing.T) {
		l1 := &fakeTCPListener{port: 10001}
		lDup := &fakeTCPListener{port: 10001}
		l2 := &fakeTCPListener{port: 10002}
		seq := []*fakeTCPListener{l1, lDup, l2}
		i := 0
		alloc := uniquePortListener(func(context.Context) (net.Listener, error) {
			l := seq[i]
			i++
			return l, nil
		})

		got1, err := alloc(context.Background())
		if err != nil || got1 != l1 {
			t.Fatalf("first alloc = (%v, %v), want l1", got1, err)
		}
		got2, err := alloc(context.Background())
		if err != nil || got2 != l2 {
			t.Fatalf("second alloc = (%v, %v), want l2", got2, err)
		}
		if !lDup.closed {
			t.Fatal("duplicate listener was not closed")
		}
		if l1.closed || l2.closed {
			t.Fatal("accepted listener was closed")
		}
	})

	t.Run("closes rejected listener when baseListen errors", func(t *testing.T) {
		l1 := &fakeTCPListener{port: 10001}
		lDup := &fakeTCPListener{port: 10001}
		wantErr := errors.New("listen failed")
		step := 0
		alloc := uniquePortListener(func(context.Context) (net.Listener, error) {
			step++
			switch step {
			case 1:
				return l1, nil
			case 2:
				return lDup, nil
			default:
				return nil, wantErr
			}
		})

		if _, err := alloc(context.Background()); err != nil {
			t.Fatalf("first alloc: %v", err)
		}
		if _, err := alloc(context.Background()); !errors.Is(err, wantErr) {
			t.Fatalf("second alloc err = %v, want %v", err, wantErr)
		}
		if !lDup.closed {
			t.Fatal("rejected listener was not closed on base error")
		}
	})

	t.Run("exhausts after 64 duplicates and closes all rejected listeners", func(t *testing.T) {
		first := &fakeTCPListener{port: 10001}
		var rejected []*fakeTCPListener
		calls := 0
		alloc := uniquePortListener(func(context.Context) (net.Listener, error) {
			calls++
			if calls == 1 {
				return first, nil
			}
			l := &fakeTCPListener{port: 10001}
			rejected = append(rejected, l)
			return l, nil
		})

		if _, err := alloc(context.Background()); err != nil {
			t.Fatalf("first alloc: %v", err)
		}
		if _, err := alloc(context.Background()); err == nil {
			t.Fatal("expected exhaustion error")
		}
		if len(rejected) != 64 {
			t.Fatalf("rejected count = %d, want 64", len(rejected))
		}
		for idx, l := range rejected {
			if !l.closed {
				t.Fatalf("rejected listener %d was not closed on exhaustion", idx)
			}
		}
	})
}

func TestConcurrentFreePortsAreUnique(t *testing.T) {
	const count = 128
	ports := make(chan int, count)
	errs := make(chan error, count)
	var wg sync.WaitGroup
	for range count {
		wg.Go(func() {
			port, err := freePort(context.Background())
			if err != nil {
				errs <- err
				return
			}
			ports <- port
		})
	}
	wg.Wait()
	close(ports)
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	seen := make(map[int]bool)
	for port := range ports {
		if seen[port] {
			t.Errorf("duplicate port %d", port)
		}
		seen[port] = true
	}
}

// realPipelock builds the production binary once per test run. Tests that need
// it are skipped under -short.
func realPipelock(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("builds and runs the real proxy")
	}
	realOnce.Do(func() {
		dir, err := os.MkdirTemp("", "receipt-load-bin-")
		if err != nil {
			errRealBuild = err
			return
		}
		realPath = filepath.Join(dir, "pipelock")
		cmd := exec.CommandContext(context.Background(), "go", "build")
		if realBuildTags != "" {
			cmd.Args = append(cmd.Args, "-tags", realBuildTags)
		}
		cmd.Args = append(cmd.Args, "-o", realPath, "./cmd/pipelock")
		cmd.Dir = filepath.Join("..", "..")
		if out, err := cmd.CombinedOutput(); err != nil {
			errRealBuild = fmt.Errorf("go build: %w: %s", err, out)
		}
	})
	if errRealBuild != nil {
		t.Fatal(errRealBuild)
	}
	return realPath
}

// TestRealChildMatchesTestEdition proves the real child is built with this test
// binary's edition. The conductor subcommand ships only in enterprise builds.
func TestRealChildMatchesTestEdition(t *testing.T) {
	out, err := localCommand(context.Background(), realPipelock(t), t.TempDir(), []string{"HOME=" + t.TempDir()}, "--help").CombinedOutput()
	if err != nil {
		t.Fatalf("pipelock --help: %v: %s", err, out)
	}
	wantEnterprise := realBuildTags == "enterprise"
	if hasConductor := strings.Contains(string(out), "conductor"); hasConductor != wantEnterprise {
		t.Fatalf("real child conductor subcommand present=%v, want %v for build tags %q", hasConductor, wantEnterprise, realBuildTags)
	}
}

// synthetic recorder -------------------------------------------------------

type synthReceipt struct {
	kind     receiptKind
	slot     int
	actionID string
	target   string // overrides the derived target when set
}

func actionIDFor(slot int) string { return fmt.Sprintf("action-%04d", slot) }

// perfectReceipts is exactly the receipt set the mode requires for a plan.
func perfectReceipts(plan workload, mode string) []synthReceipt {
	var out []synthReceipt
	for slot := range plan.total() {
		want := expectedFor(mode, plan.blocked(slot))
		for kind := range kindCount {
			for range want[kind] {
				out = append(out, synthReceipt{kind: kind, slot: slot, actionID: actionIDFor(slot)})
			}
		}
	}
	return out
}

func sinkTarget(sinkAddr, rawQuery string) string { return "http://" + sinkAddr + "/ok?" + rawQuery }

func (r synthReceipt) targetFor(plan workload, sinkAddr string) string {
	if r.target != "" {
		return r.target
	}
	query := workloadKeyParam + "=" + plan.key(r.slot)
	if plan.blocked(r.slot) {
		query += "&token=[redacted-value]"
	}
	return sinkTarget(sinkAddr, query)
}

func v1Line(kind receiptKind, actionID, target string) string {
	record := map[string]any{"run_nonce": "run0", "action_id": actionID, "target": target, "verdict": verdictAllow, "method": http.MethodGet, "transport": "forward", "action_type": "read"}
	switch kind {
	case kindV1Intent:
		record["decision_phase"] = "intent"
	case kindV1Outcome:
		record["decision_phase"] = "outcome"
	case kindV1Block:
		record["verdict"] = verdictBlock
	}
	return envelope(recordTypeAction, map[string]any{"action_record": record})
}

var syntheticEventCounter atomic.Uint64

func v2Line(target string) string {
	verdict := verdictAllow
	if strings.Contains(target, "&token=") {
		verdict = verdictBlock
	}
	return envelope(recordTypeEvidence, map[string]any{"event_id": fmt.Sprintf("event-%d", syntheticEventCounter.Add(1)), "payload_kind": "proxy_decision", "payload": map[string]any{"target": target, "transport": "forward", "action_type": "http_request", "verdict": verdict}})
}

func envelope(typ string, detail map[string]any) string {
	raw, _ := json.Marshal(map[string]any{"session_id": "proxy.run.x", "v": 2, "type": typ, "ts": time.Now().UTC().Format(time.RFC3339Nano), "detail": detail})
	return string(raw)
}

func aelRecord(typ, id string) string {
	payload, _ := json.Marshal(map[string]any{"run": "run0", "type": typ, "event": map[string]any{"id": id, "class": "read", "dir": "in"}})
	return base64.RawURLEncoding.EncodeToString(payload) + ".c2ln"
}

// writeSynthRecorder lays receipts out like the real recorder: evidence-*.jsonl
// for v1 and v2, and ael/<run>/recorders/pipelock.jsonl for native activity.
// Session-control receipts are included so control handling is exercised.
func writeSynthRecorder(t *testing.T, dir string, plan workload, sinkAddr string, receipts []synthReceipt) {
	t.Helper()
	aelDir := filepath.Join(dir, "ael", "run0", "recorders")
	if err := os.MkdirAll(aelDir, 0o750); err != nil {
		t.Fatal(err)
	}
	evidence := []string{v1Line(kindV1Allow, "control-open", "pipelock://session/open")}
	ael := []string{aelRecord("open", ""), aelRecord("activity", "control-open")}
	for _, r := range receipts {
		target := r.targetFor(plan, sinkAddr)
		switch r.kind {
		case kindV2:
			evidence = append(evidence, v2Line(target))
		case kindAEL:
			ael = append(ael, aelRecord("activity", r.actionID))
		default:
			evidence = append(evidence, v1Line(r.kind, r.actionID, target))
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "evidence-proxy.run.x-0.jsonl"), []byte(strings.Join(evidence, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(aelDir, "pipelock.jsonl"), []byte(strings.Join(ael, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

const synthSink = "127.0.0.1:9"

// evaluateSynth writes receipts, scans them, and evaluates integrity for a
// plan whose clients all saw the expected responses and whose sink saw exactly
// the allowed requests.
func evaluateSynth(t *testing.T, mode string, receipts []synthReceipt) integrityReport {
	t.Helper()
	plan := newWorkload(1, 2, 40)
	dir := t.TempDir()
	if mode != modeOff || len(receipts) > 0 {
		writeSynthRecorder(t, dir, plan, synthSink, receipts)
	}
	obs, err := scanRecorder(dir, plan, synthSink)
	if err != nil {
		t.Fatal(err)
	}
	outcomes := make([]requestOutcome, plan.total())
	hits := make([]int, plan.total())
	for slot := range outcomes {
		blocked := plan.blocked(slot)
		out := requestOutcome{ran: true, status: http.StatusOK}
		if blocked {
			out.status = http.StatusForbidden
		} else {
			hits[slot] = 1
		}
		if expectsReceiptHeader(mode, blocked) {
			out.receiptHeader = actionIDFor(slot)
		}
		outcomes[slot] = out
	}
	return evaluateIntegrity(integrityInput{mode: mode, plan: plan, obs: obs, outcomes: outcomes, sinkHits: hits})
}
