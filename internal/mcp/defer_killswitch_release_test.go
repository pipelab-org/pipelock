// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/config/configtest"
	"github.com/luckyPipewrench/pipelock/internal/contract"
	contractruntime "github.com/luckyPipewrench/pipelock/internal/contract/runtime"
	"github.com/luckyPipewrench/pipelock/internal/contract/runtime/contractruntimetest"
	"github.com/luckyPipewrench/pipelock/internal/deferred"
	"github.com/luckyPipewrench/pipelock/internal/killswitch"
	"github.com/luckyPipewrench/pipelock/internal/mcp/transport"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

const (
	deferKillTestMessage = "test deny-all active"
	deferKillTestCall    = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send_tool","arguments":{}}}` + "\n"
)

// resolutionReceipts collects resolution-phase receipts after they are
// durably recorded.
type resolutionReceipts struct {
	mu   sync.Mutex
	recs []receipt.ActionRecord
}

func (r *resolutionReceipts) observe(rc *receipt.Receipt) {
	if rc == nil || rc.ActionRecord.DecisionPhase != receipt.DecisionPhaseResolution {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.recs = append(r.recs, rc.ActionRecord)
}

func (r *resolutionReceipts) snapshot() []receipt.ActionRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]receipt.ActionRecord(nil), r.recs...)
}

func assertSingleKillSwitchResolution(t *testing.T, recs []receipt.ActionRecord) {
	t.Helper()
	if len(recs) != 1 {
		t.Fatalf("resolution receipts = %d, want exactly one kill-switch block", len(recs))
	}
	rec := recs[0]
	if rec.Verdict != config.ActionBlock {
		t.Fatalf("verdict = %q, want %q", rec.Verdict, config.ActionBlock)
	}
	if rec.ResolutionSource != deferred.SourceKillSwitch {
		t.Fatalf("resolution_source = %q, want %q", rec.ResolutionSource, deferred.SourceKillSwitch)
	}
	if rec.Layer != mcpReceiptLayerKillSwitch {
		t.Fatalf("layer = %q, want %q", rec.Layer, mcpReceiptLayerKillSwitch)
	}
	if rec.Pattern != deferredKillSwitchReason {
		t.Fatalf("pattern = %q, want %q", rec.Pattern, deferredKillSwitchReason)
	}
}

func assertSingleAllowResolution(t *testing.T, recs []receipt.ActionRecord) {
	t.Helper()
	if len(recs) != 1 || recs[0].Verdict != config.ActionAllow {
		t.Fatalf("resolution receipts = %+v, want exactly one allow", recs)
	}
}

func deferKillTestController() *killswitch.Controller {
	cfg := configtest.Defaults()
	cfg.KillSwitch.Message = deferKillTestMessage
	return killswitch.New(cfg)
}

// deferKillScenario drives one ordering of kill activation against approval.
// arm runs after the hold exists and before approval; sink runs inside the
// release path after Manager.Resolve claimed the hold and immediately before
// the release-boundary kill-switch claim.
type deferKillScenario struct {
	name        string
	arm         func(ks *killswitch.Controller, m *deferred.Manager)
	sink        func(t *testing.T, ks *killswitch.Controller, m *deferred.Manager)
	wantResolve error
	wantBlocked bool
}

func activateAndResolveAll(ks *killswitch.Controller, m *deferred.Manager) {
	ks.SetAPI(true)
	m.ResolveAll(config.ActionBlock, deferred.SourceKillSwitch)
}

func deferKillScenarios() []deferKillScenario {
	return []deferKillScenario{
		{
			name:        "kill_before_approval",
			arm:         func(ks *killswitch.Controller, _ *deferred.Manager) { ks.SetAPI(true) },
			wantBlocked: true,
		},
		{
			name:        "kill_after_manager_claim",
			sink:        func(_ *testing.T, ks *killswitch.Controller, _ *deferred.Manager) { ks.SetAPI(true) },
			wantBlocked: true,
		},
		{
			name: "resolve_all_in_claimed_window",
			sink: func(t *testing.T, ks *killswitch.Controller, m *deferred.Manager) {
				if n := len(m.Snapshot()); n != 0 {
					t.Errorf("claimed hold still visible to ResolveAll: %d", n)
				}
				activateAndResolveAll(ks, m)
			},
			wantBlocked: true,
		},
		{
			name:        "resolve_all_before_approval",
			arm:         activateAndResolveAll,
			wantResolve: deferred.ErrNotFound,
			wantBlocked: true,
		},
		{
			name: "kill_off_forwards",
		},
	}
}

func newDeferKillManager(t *testing.T) *deferred.Manager {
	t.Helper()
	return deferred.NewManager(deferred.Config{
		Enabled: true, Timeout: time.Minute, MaxPending: 4, MaxPendingPerSession: 4, MaxPendingBytes: 4096,
		JournalPath: filepath.Join(t.TempDir(), "defer-journal.jsonl"),
	})
}

// assertTerminalJournal checks the manager journal records the outcome that
// actually happened, not the allow the resolver asked for.
func assertTerminalJournal(t *testing.T, m *deferred.Manager, deferID, wantState, wantSource string) {
	t.Helper()
	assertTerminalJournalSequence(t, m, deferID, wantState+"/"+wantSource)
}

// assertTerminalJournalSequence checks the terminal journal entries for one
// hold, in order, as state/source pairs. More than one entry is legitimate only
// when an accepted allow was then closed because its required receipt could not
// be written: the journal keeps both the allow it accepted and the block that
// followed.
func assertTerminalJournalSequence(t *testing.T, m *deferred.Manager, deferID string, want ...string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Clean(m.JournalPath()))
	if err != nil {
		t.Fatalf("read journal: %v", err)
	}
	var terminal []string
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var entry struct {
			DeferID string `json:"defer_id"`
			State   string `json:"state"`
			Source  string `json:"source"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("parse journal line %q: %v", line, err)
		}
		if entry.DeferID != deferID {
			continue
		}
		switch entry.State {
		case deferred.StateResolvedAllow, deferred.StateResolvedBlock, deferred.StateResolvedStepUp:
			terminal = append(terminal, entry.State+"/"+entry.Source)
		}
	}
	if strings.Join(terminal, " ") != strings.Join(want, " ") {
		t.Fatalf("journal terminal entries = %v, want exactly %v", terminal, want)
	}
}

type blockedDeferredWrite struct {
	started chan struct{}
	closed  chan struct{}
}

func (w blockedDeferredWrite) WriteMessage([]byte) error {
	close(w.started)
	<-w.closed
	return io.ErrClosedPipe
}

func TestDeferredStdioEOFInterruptsClaimedWrite(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testwait.Deadline(5*time.Second))
	defer cancel()
	input, feed := io.Pipe()
	defer func() { _ = feed.Close() }()
	writer := blockedDeferredWrite{started: make(chan struct{}), closed: make(chan struct{})}
	closeUpstream := sync.OnceFunc(func() { close(writer.closed) })
	defer closeUpstream()
	manager := newDeferKillManager(t)
	policy := deferApprovalPolicy(config.DeferResolverProfile{})
	policy.Rules[0].ResolutionPolicy.ResolverProfile = ""
	emitter, _, _, _ := newReceiptTestHarness(t)
	opts := MCPProxyOpts{
		Scanner: testInputScanner(t), DeferManager: manager, PolicyCfg: policy, ReceiptEmitter: emitter,
		Transport: deferred.SurfaceMCPStdio, WarnContext: ctx, closeStdioInput: closeUpstream,
	}
	blocked := make(chan BlockedRequest, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { _ = input.Close() }()
		ForwardScannedInput(transport.NewStdioReader(input), writer, io.Discard,
			config.ActionWarn, config.ActionBlock, blocked, nil, NewRequestTracker(), opts)
	}()
	if _, err := io.WriteString(feed, deferKillTestCall); err != nil {
		t.Fatal(err)
	}
	testwait.ForContext(t, ctx, func() bool { return manager.HeldCount() == 1 }, "deferred stdio action")
	hold := manager.Snapshot()[0]
	applied := make(chan string, 1)
	go func() {
		decision, err := manager.ResolveApprovalResult(hold.DeferID, config.ActionAllow, deferred.SourceApproval)
		if err != nil {
			t.Errorf("approve held action: %v", err)
		}
		applied <- decision
	}()
	select {
	case <-writer.started:
	case <-ctx.Done():
		t.Fatal("approval did not reach upstream write")
	}
	if err := feed.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("stdin EOF did not interrupt the claimed write")
	}
	select {
	case decision := <-applied:
		if decision != config.ActionBlock {
			t.Errorf("approval applied %q after the upstream write failed", decision)
		}
	case <-ctx.Done():
		t.Fatal("approval callback did not finish")
	}
	denial, ok := <-blocked
	if !ok || denial.ErrorCode != -32603 {
		t.Fatalf("expected upstream write error before channel closed, got %+v", denial)
	}
	assertTerminalJournalSequence(t, manager, hold.DeferID,
		deferred.StateResolvedAllow+"/"+deferred.SourceApproval, deferred.StateResolvedBlock+"/"+deferred.SourceCancel)
}

func TestDeferredStdioReleaseKillSwitchOrdering(t *testing.T) {
	for _, tc := range deferKillScenarios() {
		t.Run(tc.name, func(t *testing.T) {
			sc := testInputScanner(t)
			manager := newDeferKillManager(t)
			receipts := &resolutionReceipts{}
			emitter, _, _, _ := newReceiptTestHarnessWithObserver(t, receipts.observe)
			policyCfg := deferApprovalPolicy(config.DeferResolverProfile{})
			policyCfg.Rules[0].ResolutionPolicy.ResolverProfile = ""
			ks := deferKillTestController()
			var sinkHook func()
			if tc.sink != nil {
				sinkHook = func() { tc.sink(t, ks, manager) }
			}
			inputR, inputW := io.Pipe()
			var upstream, logBuf syncBuffer
			blocked := make(chan BlockedRequest, 4)
			done := make(chan struct{})
			go func() {
				defer close(done)
				ForwardScannedInput(transport.NewStdioReader(inputR), transport.NewStdioWriter(&upstream), &logBuf,
					config.ActionWarn, config.ActionBlock, blocked, nil, nil, MCPProxyOpts{
						Scanner: sc, PolicyCfg: policyCfg, DeferManager: manager, ReceiptEmitter: emitter,
						Transport: deferred.SurfaceMCPStdio, KillSwitch: ks,
						beforeDeferredSinkClaim: sinkHook,
					})
			}()
			if _, err := inputW.Write([]byte(deferKillTestCall)); err != nil {
				t.Fatalf("write input: %v", err)
			}
			testwait.For(t, 5*time.Second, func() bool { return len(manager.Snapshot()) == 1 }, "deferred stdio hold")
			held := manager.Snapshot()[0]
			if tc.arm != nil {
				tc.arm(ks, manager)
			}
			// Resolve invokes the release callback synchronously, so every
			// side effect below has happened when it returns.
			if err := manager.Resolve(held.DeferID, config.ActionAllow, deferred.SourceApproval); !errors.Is(err, tc.wantResolve) {
				t.Fatalf("resolve err = %v, want %v", err, tc.wantResolve)
			}
			if tc.wantBlocked {
				if got := upstream.String(); got != "" {
					t.Fatalf("cancelled call reached stdio upstream: %s", got)
				}
				select {
				case rec := <-blocked:
					if rec.ErrorCode != -32004 || rec.ErrorMessage != deferKillTestMessage {
						t.Fatalf("blocked record = %d %q, want -32004 %q", rec.ErrorCode, rec.ErrorMessage, deferKillTestMessage)
					}
				default:
					t.Fatal("cancelled call produced no blocked record")
				}
				if n := len(blocked); n != 0 {
					t.Fatalf("extra blocked records: %d", n)
				}
				assertSingleKillSwitchResolution(t, receipts.snapshot())
				assertTerminalJournal(t, manager, held.DeferID, deferred.StateResolvedBlock, deferred.SourceKillSwitch)
			} else {
				if got := upstream.String(); !strings.Contains(got, "send_tool") {
					t.Fatalf("approved call did not reach stdio upstream: %q", got)
				}
				if n := len(blocked); n != 0 {
					t.Fatalf("approved call was blocked: %d records", n)
				}
				assertSingleAllowResolution(t, receipts.snapshot())
				assertTerminalJournal(t, manager, held.DeferID, deferred.StateResolvedAllow, deferred.SourceApproval)
			}
			if err := inputW.Close(); err != nil {
				t.Fatalf("close input: %v", err)
			}
			<-done
		})
	}
}

// countingUpstream is an MCP HTTP upstream bound through net.ListenConfig on
// an ephemeral port that counts every request the proxy can send it: a POST,
// a session DELETE, or the GET that opens the server-event stream. Other local
// processes may probe loopback ports; their requests are refused without being counted.
func countingUpstream(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var calls atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isMCPUpstreamRequest(r) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	_ = srv.Listener.Close()
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)
	return srv, &calls
}

// isMCPUpstreamRequest reports whether r has the shape of a request the MCP
// HTTP client sends to an upstream.
func isMCPUpstreamRequest(r *http.Request) bool {
	switch r.Method {
	case http.MethodPost, http.MethodDelete:
		return true
	case http.MethodGet:
		return strings.Contains(r.Header.Get("Accept"), "text/event-stream")
	default:
		return false
	}
}

func TestCountingUpstreamIgnoresUnrelatedHTTPProbe(t *testing.T) {
	srv, calls := countingUpstream(t)
	send := func(method, accept string, body io.Reader) int {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, srv.URL, body)
		if err != nil {
			t.Fatal(err)
		}
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	// A loopback port scanner's plain GET is not traffic from the proxy.
	if status := send(http.MethodGet, "*/*", nil); status != http.StatusNotFound || calls.Load() != 0 {
		t.Fatalf("probe: status=%d calls=%d, want 404 and 0", status, calls.Load())
	}
	for _, method := range []string{http.MethodHead, http.MethodOptions} {
		if status := send(method, "text/event-stream", nil); status != http.StatusNotFound || calls.Load() != 0 {
			t.Fatalf("%s probe: status=%d calls=%d, want 404 and 0", method, status, calls.Load())
		}
	}
	if status := send(http.MethodPost, "application/json, text/event-stream", strings.NewReader(deferKillTestCall)); status != http.StatusOK || calls.Load() != 1 {
		t.Fatalf("MCP POST after probe: status=%d calls=%d, want 200 and 1", status, calls.Load())
	}
	if status := send(http.MethodGet, "text/event-stream", nil); status != http.StatusOK || calls.Load() != 2 {
		t.Fatalf("MCP event-stream GET: status=%d calls=%d, want 200 and 2", status, calls.Load())
	}
	// Use the listener's real forwarding path: session teardown is upstream
	// traffic too, including when a denial test expects no upstream requests.
	base, _ := startListenerProxyWithOpts(t, srv.URL, MCPProxyOpts{Scanner: testScannerForHTTP(t)})
	req, err := http.NewRequestWithContext(t.Context(), http.MethodDelete, base, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || calls.Load() != 3 {
		t.Fatalf("MCP session DELETE: status=%d calls=%d, want 200 and 3", resp.StatusCode, calls.Load())
	}
}

type httpDeferRun struct {
	manager  *deferred.Manager
	receipts *resolutionReceipts
	stdout   *syncBuffer
	calls    *atomic.Int32
	inputW   *io.PipeWriter
	cancel   context.CancelFunc
	done     chan error
}

func startHTTPDeferRun(t *testing.T, ks *killswitch.Controller, mutate func(*MCPProxyOpts)) *httpDeferRun {
	t.Helper()
	srv, calls := countingUpstream(t)
	run := &httpDeferRun{
		manager:  newDeferKillManager(t),
		receipts: &resolutionReceipts{},
		stdout:   &syncBuffer{},
		calls:    calls,
		done:     make(chan error, 1),
	}
	emitter, _, _, _ := newReceiptTestHarnessWithObserver(t, run.receipts.observe)
	policyCfg := deferApprovalPolicy(config.DeferResolverProfile{})
	policyCfg.Rules[0].ResolutionPolicy.ResolverProfile = ""
	opts := MCPProxyOpts{
		Scanner: testInputScanner(t), PolicyCfg: policyCfg, DeferManager: run.manager,
		ReceiptEmitter: emitter, KillSwitch: ks,
	}
	if mutate != nil {
		mutate(&opts)
	}
	ctx, cancel := context.WithCancel(context.Background())
	run.cancel = cancel
	inputR, inputW := io.Pipe()
	run.inputW = inputW
	var stderr syncBuffer
	go func() {
		run.done <- RunHTTPProxy(ctx, inputR, run.stdout, &stderr, srv.URL, nil, opts)
	}()
	if _, err := inputW.Write([]byte(deferKillTestCall)); err != nil {
		t.Fatalf("write input: %v", err)
	}
	testwait.For(t, 5*time.Second, func() bool { return len(run.manager.Snapshot()) == 1 }, "deferred HTTP hold")
	return run
}

func (r *httpDeferRun) stop(t *testing.T) {
	t.Helper()
	if err := r.inputW.Close(); err != nil {
		t.Fatalf("close input: %v", err)
	}
	r.cancel()
	if err := <-r.done; err != nil && !strings.Contains(err.Error(), "context canceled") {
		t.Fatalf("RunHTTPProxy: %v", err)
	}
}

func TestDeferredHTTPReleaseKillSwitchOrdering(t *testing.T) {
	for _, tc := range deferKillScenarios() {
		t.Run(tc.name, func(t *testing.T) {
			ks := deferKillTestController()
			var managerRef atomic.Pointer[deferred.Manager]
			run := startHTTPDeferRun(t, ks, func(o *MCPProxyOpts) {
				if tc.sink != nil {
					o.beforeDeferredSinkClaim = func() { tc.sink(t, ks, managerRef.Load()) }
				}
			})
			managerRef.Store(run.manager)
			held := run.manager.Snapshot()[0]
			if tc.arm != nil {
				tc.arm(ks, run.manager)
			}
			if err := run.manager.Resolve(held.DeferID, config.ActionAllow, deferred.SourceApproval); !errors.Is(err, tc.wantResolve) {
				t.Fatalf("resolve err = %v, want %v", err, tc.wantResolve)
			}
			if tc.wantBlocked {
				if got := run.calls.Load(); got != 0 {
					t.Fatalf("upstream requests = %d, want 0", got)
				}
				out := run.stdout.String()
				if !strings.Contains(out, `"code":-32004`) || !strings.Contains(out, deferKillTestMessage) {
					t.Fatalf("missing kill-switch denial: %s", out)
				}
				assertSingleKillSwitchResolution(t, run.receipts.snapshot())
				assertTerminalJournal(t, run.manager, held.DeferID, deferred.StateResolvedBlock, deferred.SourceKillSwitch)
			} else {
				if got := run.calls.Load(); got != 1 {
					t.Fatalf("upstream requests = %d, want 1", got)
				}
				assertSingleAllowResolution(t, run.receipts.snapshot())
				assertTerminalJournal(t, run.manager, held.DeferID, deferred.StateResolvedAllow, deferred.SourceApproval)
			}
			run.stop(t)
		})
	}
}

// TestDeferredHTTPReleaseRerunsUpstreamGate locks the upstream while the call
// is held; the release must apply the same live gate as the ordinary path.
func TestDeferredHTTPReleaseRerunsUpstreamGate(t *testing.T) {
	rule := contractruntimetest.HTTPEnforceRule("r-other", "api.example.com", "/", http.MethodPost)
	denied := mcpLiveLockLoader(t, contractruntime.ModeLive, rule)
	var locked atomic.Bool
	run := startHTTPDeferRun(t, deferKillTestController(), func(o *MCPProxyOpts) {
		o.ContractLoaderFn = func() *contractruntime.Loader {
			if locked.Load() {
				return denied
			}
			return nil
		}
		o.ContractAgent = mcpLiveLockAgent
		o.ContractServer = mcpLiveLockServer
	})
	held := run.manager.Snapshot()[0]
	locked.Store(true)
	if err := run.manager.Resolve(held.DeferID, config.ActionAllow, deferred.SourceApproval); err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if got := run.calls.Load(); got != 0 {
		t.Fatalf("upstream requests = %d, want 0", got)
	}
	data := decodeRPCError(t, run.stdout.String())
	if got := data[mcpBlockReasonKey]; got != string(blockreason.ContractDefaultDeny) {
		t.Fatalf("%s = %v, want %s", mcpBlockReasonKey, got, blockreason.ContractDefaultDeny)
	}
	recs := run.receipts.snapshot()
	if len(recs) != 1 || recs[0].Verdict != config.ActionBlock || recs[0].ResolutionSource != deferred.SourceUpstreamContract {
		t.Fatalf("resolution receipts = %+v, want one upstream_contract block", recs)
	}
	assertTerminalJournal(t, run.manager, held.DeferID, deferred.StateResolvedBlock, deferred.SourceUpstreamContract)
	run.stop(t)
}

// TestDeferredHTTPReleaseSeesPromotionThatDeniesUpstream holds a call with no
// contract active, then promotes a manifest that denies the upstream while the
// call is held. The live watcher applies the promotion, so the release-time
// recheck resolves the call with upstream_contract and nothing reaches the
// upstream. No restart and no manual Reload is involved.
func TestDeferredHTTPReleaseSeesPromotionThatDeniesUpstream(t *testing.T) {
	fixture := contractruntimetest.NewFixture(t)
	storeDir := t.TempDir()
	env := contractruntimetest.Env()
	loader, err := contractruntime.NewLoader(contractruntime.LoaderOptions{
		StoreDir:              storeDir,
		RosterPath:            fixture.RosterPath(),
		PinnedRootFingerprint: fixture.RootFingerprint(),
		Environment:           env,
		MinSignatures:         1,
		Mode:                  contractruntime.ModeLive,
	}, nil)
	if err != nil {
		t.Fatalf("NewLoader: %v", err)
	}
	if loader.Current() != nil {
		t.Fatal("expected no active contract before promotion")
	}
	stopWatch, err := loader.StartWatch(context.Background(), nil)
	if err != nil {
		t.Fatalf("StartWatch: %v", err)
	}
	t.Cleanup(stopWatch)

	run := startHTTPDeferRun(t, deferKillTestController(), func(o *MCPProxyOpts) {
		o.ContractLoader = loader
		o.ContractAgent = mcpLiveLockAgent
		o.ContractServer = mcpLiveLockServer
	})
	held := run.manager.Snapshot()[0]

	contractruntimetest.WriteSignedActiveStore(t, fixture, storeDir, contractruntimetest.ActiveStoreOptions{
		Agent:       mcpLiveLockAgent,
		Rules:       []contract.Rule{contractruntimetest.HTTPEnforceRule("r-other", "api.example.com", "/", http.MethodPost)},
		Generation:  1,
		PriorHash:   "sha256:genesis",
		Environment: env,
	})
	testwait.For(t, 10*time.Second, func() bool { return loader.Current() != nil }, "promotion to apply live")

	if err := run.manager.Resolve(held.DeferID, config.ActionAllow, deferred.SourceApproval); err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if got := run.calls.Load(); got != 0 {
		t.Fatalf("upstream requests = %d, want 0", got)
	}
	recs := run.receipts.snapshot()
	if len(recs) != 1 || recs[0].Verdict != config.ActionBlock || recs[0].ResolutionSource != deferred.SourceUpstreamContract {
		t.Fatalf("resolution receipts = %+v, want one upstream_contract block", recs)
	}
	assertTerminalJournal(t, run.manager, held.DeferID, deferred.StateResolvedBlock, deferred.SourceUpstreamContract)
	run.stop(t)
}

// A call that waited for approval gets the same explanation as any other when
// the upstream then refuses the sign-in, and so does the log.
func TestDeferredHTTPReleaseExplainsRefusedSignIn(t *testing.T) {
	const marker = "upstream-fixture-text"
	for _, contentType := range []string{"text/plain", "application/json"} {
		t.Run(contentType, func(t *testing.T) {
			upstream := newUpstreamStatusServer(t, upstreamStatusReply{
				status: http.StatusUnauthorized, header: http.Header{"Content-Type": {contentType}}, body: []byte(`{"error":"` + marker + `"}`),
			})
			manager := newDeferKillManager(t)
			emitter, _, _, _ := newReceiptTestHarness(t)
			policyCfg := deferApprovalPolicy(config.DeferResolverProfile{})
			policyCfg.Rules[0].ResolutionPolicy.ResolverProfile = ""
			input, feed := io.Pipe()
			var stdout, stderr syncBuffer
			done := make(chan error, 1)
			go func() {
				done <- RunHTTPProxy(t.Context(), input, &stdout, &stderr, upstream.URL, nil, MCPProxyOpts{
					Scanner: testInputScanner(t), PolicyCfg: policyCfg, DeferManager: manager,
					ReceiptEmitter: emitter, KillSwitch: deferKillTestController(),
				})
			}()
			if _, err := io.WriteString(feed, deferKillTestCall); err != nil {
				t.Fatal(err)
			}
			testwait.For(t, 5*time.Second, func() bool { return len(manager.Snapshot()) == 1 }, "deferred HTTP hold")
			if err := manager.Resolve(manager.Snapshot()[0].DeferID, config.ActionAllow, deferred.SourceApproval); err != nil {
				t.Fatal(err)
			}
			if err := feed.Close(); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			var reply struct {
				ID    int `json:"id"`
				Error struct {
					Code    int
					Message string
				} `json:"error"`
			}
			if err := json.Unmarshal([]byte(stdout.String()), &reply); err != nil || reply.ID != 1 || reply.Error.Code != -32003 || !strings.Contains(reply.Error.Message, "--header-file") {
				t.Errorf("client reply = %s: %v", stdout.String(), err)
			}
			if n := strings.Count(stderr.String(), "--header-file"); n != 1 {
				t.Errorf("refusal logged %d times: %s", n, stderr.String())
			}
			if strings.Contains(stdout.String()+stderr.String(), marker) {
				t.Errorf("upstream text reached the client or the log: %s%s", stdout.String(), stderr.String())
			}
		})
	}
}
