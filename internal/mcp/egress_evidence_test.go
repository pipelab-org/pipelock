// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gobwas/ws"
	gobwasutil "github.com/gobwas/ws/wsutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/contract"
	"github.com/luckyPipewrench/pipelock/internal/contract/egresswriter"
	"github.com/luckyPipewrench/pipelock/internal/contract/proxydecision"
	contractreceipt "github.com/luckyPipewrench/pipelock/internal/contract/receipt"
	contractruntime "github.com/luckyPipewrench/pipelock/internal/contract/runtime"
	"github.com/luckyPipewrench/pipelock/internal/contract/runtime/contractruntimetest"
	"github.com/luckyPipewrench/pipelock/internal/deferred"
	"github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/mcp/transport"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	v3 "github.com/luckyPipewrench/pipelock/internal/receipt/v3"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/redact"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

var mcpEvidenceModes = map[egressevidence.Transport]int{
	egressevidence.TransportMCPStdio: 6, egressevidence.TransportMCPHTTPUpstream: 7, egressevidence.TransportMCPWS: 7, egressevidence.TransportMCPHTTPListener: 9,
}

func TestMCPEgressEvidenceInventory(t *testing.T) {
	for mode, n := range mcpEvidenceModes {
		reg, err := MCPEgressRegistry(mode)
		if err != nil || len(reg.All()) != n {
			t.Fatalf("%s inventory: %v", mode, err)
		}
	}
	if _, err := MCPEgressRegistry(egressevidence.TransportReverse); err == nil {
		t.Fatal("accepted non-MCP mode")
	}
}

const mcpMarker = "BENIGN_EGRESS_MARKER"

type evidenceFixture struct {
	opts   MCPProxyOpts
	cfg    *config.Config
	run    *egresswriter.Run
	rec    *recorder.Recorder
	target *url.URL
}

func newEvidenceFixture(t *testing.T, mode egressevidence.Transport, required bool, capacity int, targetOverride ...string) *evidenceFixture {
	t.Helper()
	return newGatedEvidenceFixture(t, mode, required, capacity, nil, targetOverride...)
}

// newGatedEvidenceFixture calls gate, when set, for every decision before the
// writer authorizes it, so a test can hold an append at the storage boundary.
func newGatedEvidenceFixture(t *testing.T, mode egressevidence.Transport, required bool, capacity int, gate func(egressevidence.Decision), targetOverride ...string) *evidenceFixture {
	t.Helper()
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = []config.DLPPattern{{Name: "ExampleMarker", Regex: mcpMarker, Severity: config.SeverityMedium}}
	cfg.FlightRecorder.Dir = t.TempDir()
	cfg.FlightRecorder.RequireReceipts = required
	cfg.Redaction.Enabled = true
	cfg.MCPInputScanning.Enabled = true
	cfg.CrossRequestDetection.Enabled = true
	cfg.CrossRequestDetection.FragmentReassembly.Enabled = true
	cfg.A2AScanning.Enabled = true
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.ScanHeaders = true
	cfg.ApplyDefaults()
	cfg.Internal = nil
	cfg.DLP.GitHubEnterpriseHosts = []string{"api.vendor.example"}
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	targetRaw := "https://api.vendor.example"
	if len(targetOverride) > 0 {
		targetRaw = targetOverride[0]
	}
	target, err := url.Parse(targetRaw)
	if err != nil {
		t.Fatal(err)
	}
	ref, hidden := MCPEgressDestination(sc, target)
	if mode == egressevidence.TransportMCPStdio {
		target, hidden = nil, nil
		ref = "local_process"
	}
	reg, err := MCPEgressRegistry(mode)
	if err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := recorder.NewWithScanner(recorder.Config{Enabled: true, Dir: cfg.FlightRecorder.Dir}, sc, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close() })
	hash := "sha256:" + strings.Repeat("a", 64)
	authorize := AuthorizeMCPEgressDecision(reg, cfg, sc, mode, ref, hidden, target)
	run, err := egresswriter.NewRun(egresswriter.WriterConfig{
		Registry:     reg,
		Recorder:     rec,
		Session:      "egress",
		Actor:        "pipelock",
		Principal:    "local",
		PolicyHash:   hash,
		Signer:       proxydecision.NewKeyedSigner(key),
		PublicKey:    pub,
		Timeout:      5 * time.Second,
		MaxDecisions: capacity,
		Authorize: func(d egressevidence.Decision) bool {
			if gate != nil {
				gate(d)
			}
			return authorize(d)
		},
	}, egressevidence.HealthScope{Generation: 1, AgentID: "local", SessionID: string(mode), DestinationID: cmp.Or(ref, "withheld")}, required)
	if err != nil {
		t.Fatal(err)
	}
	opts := MCPProxyOpts{
		Scanner:                     sc,
		Transport:                   string(mode),
		InputCfg:                    &InputScanConfig{Enabled: true, Action: config.ActionWarn, OnParseError: config.ActionBlock},
		PolicyHash:                  hash,
		RequireReceipts:             required,
		EgressEvidenceTransport:     mode,
		EgressEvidenceRun:           new(atomic.Pointer[egresswriter.Run]),
		EgressEvidenceDestRef:       ref,
		EgressEvidenceDestRedaction: hidden,
	}
	opts.EgressEvidenceRun.Store(run)
	return &evidenceFixture{opts, cfg, run, rec, target}
}

func (f *evidenceFixture) report(t *testing.T, health bool, status string, count int) []egressevidence.Decision {
	t.Helper()
	// Like the runtime, let a cancelled call finish in the background first.
	drain, stop := context.WithTimeout(t.Context(), testwait.Deadline(5*time.Second))
	f.run.BeginRetire(drain)
	stop()
	start, end := f.run.Seal()
	if health {
		cfgCopy := *f.cfg
		if f.opts.InputCfg != nil {
			cfgCopy.MCPInputScanning.Enabled = f.opts.InputCfg.Enabled
		}
		for _, site := range f.run.Registry().All() {
			seg := egressevidence.CoverageSegment{SiteID: site.ID, Start: start, End: end, State: egressevidence.CoverageComplete}
			if !MCPEgressSiteEnabled(&cfgCopy, site) {
				seg.State = egressevidence.CoverageUnavailable
				seg.Reason = egressevidence.CoverageReasonCollectionDisabled
			}
			if err := f.run.Observe(f.run.Scope(), seg); err != nil {
				t.Fatal(err)
			}
		}
	}
	got := f.run.Report()
	if got.Status != status || got.Observed.Decisions != count || got.Observed.Paired != count || got.Observed.Contradictions != 0 {
		t.Fatalf("report %+v, want %s with %d pairs", got, status, count)
	}
	var out []egressevidence.Decision
	err := recorder.WalkSessionHistory(f.cfg.FlightRecorder.Dir, f.run.Session(), func(e recorder.Entry) error {
		if e.Type != contractreceipt.EvidenceEntryType {
			return nil
		}
		if bytes.Contains(e.RawDetail, []byte(mcpMarker)) {
			t.Error("marker persisted")
		}
		r, err := contractreceipt.ParseEvidenceReceipt(e.RawDetail)
		if err != nil {
			return err
		}
		var payload contractreceipt.PayloadSecretEgressDecisionV1Struct
		if err := json.Unmarshal(r.Payload, &payload); err != nil {
			return err
		}
		if payload.Decision.Outcome != nil {
			out = append(out, payload.Decision)
		}
		return nil
	})
	if err != nil || len(out) != count {
		t.Fatalf("readback %d: %v", len(out), err)
	}
	return out
}

func dispatchEvidenceMessage(t *testing.T, opts MCPProxyOpts, msg string) bool {
	t.Helper()
	input := strings.NewReader(msg + "\n")
	route := func(srv *httptest.Server) string {
		opts.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		}
		return "http://api.vendor.example"
	}
	switch opts.EgressEvidenceTransport {
	case egressevidence.TransportMCPStdio:
		var output bytes.Buffer
		opts.stdioInputScanDisabled = !opts.InputCfg.Enabled
		ForwardScannedInput(transport.NewStdioReader(input), transport.NewStdioWriter(&output), io.Discard, opts.InputCfg.Action, config.ActionBlock, make(chan BlockedRequest, 2), nil, NewRequestTracker(), opts)
		if opts.RedactMatcher != nil && strings.Contains(output.String(), mcpMarker) {
			t.Fatal("original marker forwarded")
		}
		return output.Len() != 0
	case egressevidence.TransportMCPWS:
		srv, n, closed := wsDrainServerObserved(t)
		defer srv.Close()
		if err := RunWSProxy(t.Context(), input, io.Discard, io.Discard, "ws"+strings.TrimPrefix(route(srv), "http"), opts); err != nil {
			t.Fatal(err)
		}
		waitForSignal(t, closed, "WebSocket drain")
		return n.Load() != 0
	default:
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			calls.Add(1)
			raw, _ := io.ReadAll(r.Body)
			if opts.RedactMatcher != nil && bytes.Contains(raw, []byte(mcpMarker)) {
				t.Error("marker forwarded")
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`)
		}))
		defer srv.Close()
		if opts.EgressEvidenceTransport == egressevidence.TransportMCPHTTPListener {
			base, _ := startListenerProxyWithOpts(t, route(srv), opts)
			_ = listenerPost(t, base, "", msg)
		} else if err := RunHTTPProxy(t.Context(), input, io.Discard, io.Discard, route(srv), nil, opts); err != nil {
			t.Fatal(err)
		}
		return calls.Load() != 0
	}
}

func TestMCPEgressEvidenceTransports(t *testing.T) {
	for mode := range mcpEvidenceModes {
		for _, scenario := range []string{"clean", "missing", "block", "warn", "redact", "failure", "incomplete"} {
			t.Run(string(mode)+"/"+scenario, func(t *testing.T) {
				f := newEvidenceFixture(t, mode, false, 8)
				value := mcpMarker
				count, status := 1, "findings"
				form, disposition, release := egressevidence.ByteFormOriginal, egressevidence.FindingObserve, egressevidence.ReleaseComplete
				switch scenario {
				case "clean", "missing":
					value = "hello"
					count = 0
					status = "checked_no_findings"
					if scenario == "missing" {
						status = "unverified"
					}
				case "block":
					f.opts.InputCfg.Action = config.ActionBlock
					form, disposition, release = egressevidence.ByteFormNone, egressevidence.FindingBlock, egressevidence.ReleaseNone
				case "redact":
					f.opts.RedactMatcher = testRedactionMatcher()
					if err := f.opts.RedactMatcher.AddDictionary(redact.Dictionary{Class: "marker", Entries: []string{mcpMarker}}); err != nil {
						t.Fatal(err)
					}
					f.opts.RedactLimits = redact.DefaultLimits().ToLimits()
					form, disposition = egressevidence.ByteFormTransformed, egressevidence.FindingRedact
				case "incomplete":
					f.opts.InputCfg.Enabled = false
					value, status, count = "hello", "unverified", 0
				case "failure":
					f.opts.EgressEvidenceDestRef = "wrong.example"
					status = "unverified"
					count = 0
				}
				msg := makeRequest(1, methodToolsCall, map[string]any{"name": "echo", "arguments": map[string]string{"text": value}})
				sent := dispatchEvidenceMessage(t, f.opts, msg)
				if sent != (scenario != "block") {
					t.Fatalf("forwarded=%t", sent)
				}
				decisions := f.report(t, scenario != "missing", status, count)
				if count > 0 {
					d := decisions[0]
					if d.Outcome.Release != release || d.Outcome.ByteForm != form || d.FindingDisposition != disposition || d.SiteID != egressevidence.SiteID(string(mode)+argumentsSite) {
						t.Fatalf("decision %+v, outcome %+v", d, d.Outcome)
					}
				}
			})
		}
	}
}

func TestMCPEgressEvidenceRotation(t *testing.T) {
	for mode := range mcpEvidenceModes {
		t.Run(string(mode), func(t *testing.T) {
			f := newEvidenceFixture(t, mode, true, 1)
			next := newEvidenceFixture(t, mode, true, 1)
			f.opts.EgressEvidenceRotate = func(_ context.Context, old *egresswriter.Run) (*egresswriter.Run, func(), error) {
				if old != f.run {
					t.Fatal("unexpected rotation")
				}
				rel, _ := next.run.BeginUse()
				return next.run, rel, nil
			}
			tr := f.opts.beginEgress()
			tr.observe(argumentsSite, metrics.EgressFinding, nil)
			tr.observe(rawSite, metrics.EgressFinding, nil)
			if !tr.admit(t.Context(), true) {
				t.Fatal("rotation blocked")
			}
			tr.finish(true, true)
			tr.close()
			f.report(t, true, "findings", 1)
			next.report(t, true, "findings", 1)
		})
	}
}

func TestMCPEgressEvidenceFailurePolicy(t *testing.T) {
	for mode := range mcpEvidenceModes {
		for _, scenario := range []string{"missing", "rejected", "partial", "unknown"} {
			t.Run(string(mode)+"/"+scenario, func(t *testing.T) {
				required := scenario == "missing" || scenario == "rejected"
				f := newEvidenceFixture(t, mode, required, 4)
				if scenario == "missing" {
					f.opts.EgressEvidenceRun.Store(nil)
				}
				if scenario == "rejected" {
					f.opts.EgressEvidenceDestRef = "wrong.example"
				}
				tr := f.opts.beginEgress()
				tr.observe(argumentsSite, metrics.EgressFinding, nil)
				if scenario == "partial" {
					tr.observe(a2aSite, metrics.EgressUnverified, nil)
				}
				if tr.admit(t.Context(), true) == required {
					t.Fatal("wrong release decision")
				}
				if !required {
					tr.finish(true, scenario != "unknown")
				}
				tr.close()
				if scenario != "missing" {
					count := 1
					if required {
						count = 0
					}
					f.report(t, true, "unverified", count)
				}
			})
		}
	}
}

func TestAuthorizeMCPEgressDecision(t *testing.T) {
	for mode := range mcpEvidenceModes {
		f := newEvidenceFixture(t, mode, false, 4)
		tr := f.opts.beginEgress()
		defer tr.close()
		auth := AuthorizeMCPEgressDecision(f.run.Registry(), f.cfg, f.opts.Scanner, mode, tr.ref, nil, f.target)
		d := tr.decision(mcpFinding{suffix: argumentsSite, pattern: "ExampleMarker", auth: egressevidence.Authorization{Kind: egressevidence.AuthorizationNone}}, receiptcontent.NewGeneratedID().String(), true)
		d.PersistencePolicy = egressevidence.PersistenceBestEffort
		if !auth(d) {
			t.Fatal("valid observe denied")
		}
		bad := d
		bad.DestinationRef = "wrong.example"
		if auth(bad) {
			t.Fatal("wrong destination accepted")
		}
		bad = d
		bad.Transport = egressevidence.TransportReverse
		if auth(bad) {
			t.Fatal("wrong transport accepted")
		}
		permit := egressevidence.Authorization{Kind: egressevidence.AuthorizationPermit, Origin: egressevidence.PolicyOriginOperator, Ref: "audience.github_token"}
		d.FindingDisposition = egressevidence.FindingAuthorize
		d.Authorization = permit
		if auth(d) {
			t.Fatal("audience on dispatch")
		}
		if mode != egressevidence.TransportMCPHTTPListener {
			continue
		}
		d = tr.decision(mcpFinding{suffix: headersSite, pattern: "GitHub Token", auth: permit}, receiptcontent.NewGeneratedID().String(), true)
		d.PersistencePolicy = egressevidence.PersistenceBestEffort
		if !auth(d) {
			t.Fatal("operator header denied")
		}
		insecure := *f.target
		insecure.Scheme = "http"
		if AuthorizeMCPEgressDecision(f.run.Registry(), f.cfg, f.opts.Scanner, mode, tr.ref, nil, &insecure)(d) {
			t.Fatal("cleartext permit")
		}
		wsScheme := *f.target
		wsScheme.Scheme = "wss"
		if AuthorizeMCPEgressDecision(f.run.Registry(), f.cfg, f.opts.Scanner, mode, tr.ref, nil, &wsScheme)(d) {
			t.Fatal("wss scheme accepted on HTTP listener permit")
		}
		d.Authorization.Origin = egressevidence.PolicyOriginBuiltin
		if auth(d) {
			t.Fatal("operator permit as built-in")
		}
	}
}

func TestAuthorizeMCPSigV4HeaderExemption(t *testing.T) {
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	target, err := url.Parse("https://bucket.s3.us-east-1.amazonaws.com")
	if err != nil {
		t.Fatal(err)
	}
	mode := egressevidence.TransportMCPHTTPListener
	reg, err := MCPEgressRegistry(mode)
	if err != nil {
		t.Fatal(err)
	}
	site, ok := reg.Lookup(egressevidence.SiteID(string(mode) + headersSite))
	if !ok {
		t.Fatal("MCP HTTP listener header site missing")
	}
	authorize := AuthorizeMCPEgressDecision(reg, cfg, sc, mode, target.Hostname(), nil, target)
	d := egressevidence.Decision{
		Version: egressevidence.ContractVersion, ActionID: receiptcontent.NewGeneratedID().String(), DecisionID: receiptcontent.NewGeneratedID().String(),
		SiteID: site.ID, Plane: site.Plane, Transport: site.Transport, Location: site.Location, View: site.View, Boundary: site.Boundary,
		Phase: egressevidence.PhaseIntent, DestinationKind: destinationKind(mode), DestinationRef: target.Hostname(),
		PatternClass: egressevidence.PatternCoreFloor, RuleID: mcpRuleID("exemption.sigv4"),
		FindingDisposition: egressevidence.FindingExempt, PlannedByteForm: egressevidence.ByteFormOriginal,
		PersistencePolicy: egressevidence.PersistenceBestEffort,
		Authorization:     egressevidence.Authorization{Kind: egressevidence.AuthorizationExemption, Origin: egressevidence.PolicyOriginBuiltin, Ref: "exemption.sigv4"},
	}
	if !authorize(d) {
		t.Fatal("configured HTTPS SigV4 header route exemption denied")
	}
	forged := d
	forged.Authorization.Ref = "exemption.other"
	if authorize(forged) {
		t.Fatal("forged MCP SigV4 exemption accepted")
	}
	operatorCore := d
	operatorCore.Authorization.Origin = egressevidence.PolicyOriginOperator
	if authorize(operatorCore) {
		t.Fatal("operator exemption for MCP core pattern accepted")
	}
}

func TestMCPEgressEvidenceRequiredTransport(t *testing.T) {
	for mode := range mcpEvidenceModes {
		t.Run(string(mode), func(t *testing.T) {
			msg := makeRequest(1, methodToolsCall, map[string]any{"name": "echo", "arguments": map[string]string{"text": mcpMarker}})

			// Non-vacuous control: the exact same required-mode fixture must
			// forward when the signed evidence writer accepts the decision.
			healthy := newEvidenceFixture(t, mode, true, 4)
			healthy.opts.ReceiptEmitter, _, _ = newTestReceiptEmitter(t)
			if !dispatchEvidenceMessage(t, healthy.opts, msg) {
				t.Fatal("healthy required-mode control failed to forward")
			}
			healthy.report(t, true, "findings", 1)

			// Rejection path: mismatching destination ref causes writer
			// rejection and must refuse before upstream release.
			f := newEvidenceFixture(t, mode, true, 4)
			f.opts.ReceiptEmitter, _, _ = newTestReceiptEmitter(t)
			f.opts.EgressEvidenceDestRef = "wrong.example"
			if dispatchEvidenceMessage(t, f.opts, msg) {
				t.Fatal("rejected evidence forwarded")
			}
			if !f.run.Interrupted() {
				t.Fatal("writer rejection did not interrupt run")
			}
			f.report(t, true, "unverified", 0)
		})
	}

	// Held-call approval rejection + healthy approval control on stdio and HTTP upstream.
	for _, mode := range []egressevidence.Transport{egressevidence.TransportMCPStdio, egressevidence.TransportMCPHTTPUpstream} {
		for _, reject := range []bool{false, true} {
			name := string(mode) + "/held_approve_healthy"
			if reject {
				name = string(mode) + "/held_approve_rejected"
			}
			t.Run(name, func(t *testing.T) {
				f := newEvidenceFixture(t, mode, true, 4)
				f.opts.ReceiptEmitter, _, _ = newTestReceiptEmitter(t)
				manager := deferred.NewManager(deferred.Config{
					Enabled:              true,
					Timeout:              time.Minute,
					MaxPending:           4,
					MaxPendingPerSession: 4,
					MaxPendingBytes:      4096,
					JournalPath:          filepath.Join(t.TempDir(), "journal.jsonl"),
				})
				f.opts.DeferManager = manager
				f.opts.PolicyCfg = baselineDeferPolicy()
				if reject {
					f.opts.EgressEvidenceDestRef = "wrong.example"
				}
				msg := makeRequest(1, methodToolsCall, map[string]any{"name": "send_tool", "arguments": map[string]string{"text": mcpMarker}})
				var delivered atomic.Int32
				var logBuf syncBuffer
				var inputW *io.PipeWriter
				var done <-chan error
				if mode == egressevidence.TransportMCPStdio {
					f.opts.Transport = deferred.SurfaceMCPStdio
					var serverIn syncBuffer
					inputW, done = startPipedRunner(t, func(in io.Reader) error {
						ForwardScannedInput(
							transport.NewStdioReader(in),
							transport.NewStdioWriter(&serverIn),
							&logBuf,
							config.ActionWarn,
							config.ActionBlock,
							make(chan BlockedRequest, 1),
							nil,
							NewRequestTracker(),
							f.opts,
						)
						if strings.Contains(serverIn.String(), "send_tool") {
							delivered.Add(1)
						}
						return nil
					})
				} else {
					f.opts.Transport = deferred.SurfaceMCPHTTPUpstream
					srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.Method != http.MethodPost {
							w.WriteHeader(http.StatusMethodNotAllowed)
							return
						}
						delivered.Add(1)
						w.Header().Set("Content-Type", "application/json")
						_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`)
					}))
					defer srv.Close()
					f.opts.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
						return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
					}
					inputW, done = startPipedRunner(t, func(in io.Reader) error {
						return RunHTTPProxy(t.Context(), in, io.Discard, &logBuf, "http://api.vendor.example", nil, f.opts)
					})
				}
				if _, err := inputW.Write([]byte(msg + "\n")); err != nil {
					t.Fatalf("write held input: %v", err)
				}
				testwait.For(t, 2*time.Second, func() bool {
					return len(manager.Snapshot()) == 1
				}, "held action created; log=%s", &logBuf)
				held := manager.Snapshot()
				if err := manager.Resolve(held[0].DeferID, config.ActionAllow, deferred.SourceApproval); err != nil {
					t.Fatalf("Resolve allow: %v", err)
				}
				testwait.For(t, 2*time.Second, func() bool {
					return len(manager.Snapshot()) == 0
				}, "held action drained after resolution; log=%s", &logBuf)
				_ = inputW.Close()
				awaitPipedRunner(t, done)
				if reject {
					if delivered.Load() != 0 {
						t.Fatalf("rejected held approval forwarded upstream: delivered=%d", delivered.Load())
					}
					if !f.run.Interrupted() {
						t.Fatal("rejected held approval did not interrupt required run")
					}
				} else {
					if delivered.Load() == 0 {
						t.Fatalf("healthy held approval did not forward upstream; log=%s", &logBuf)
					}
					d := f.report(t, true, "findings", 1)[0]
					if d.Outcome.Release != egressevidence.ReleaseComplete {
						t.Fatalf("healthy held approval release = %s, want %s", d.Outcome.Release, egressevidence.ReleaseComplete)
					}
				}
			})
		}
	}
}

func TestMCPEgressEvidenceSession(t *testing.T) {
	for _, action := range []string{config.ActionWarn, config.ActionBlock} {
		t.Run(action, func(t *testing.T) {
			f := newEvidenceFixture(t, egressevidence.TransportMCPStdio, false, 4)
			cfg := ceeWindowMCPConfig(t, action, 128)
			f.opts.CEE = NewCEEDeps(cfg.CrossRequestDetection, metrics.New())
			defer f.opts.CEE.Close()
			for i, piece := range []string{"BENIGN_EGRESS_", "MARKER"} {
				msg := string(mcpChunkedCEERequest(i+1, piece))
				sent := dispatchEvidenceMessage(t, f.opts, msg)
				if sent != (i == 0 || action == config.ActionWarn) {
					t.Fatalf("piece %d: forwarded=%t", i, sent)
				}
			}
			d := f.report(t, true, "findings", 1)[0]
			if !strings.HasSuffix(string(d.SiteID), sessionSite) || (d.Outcome.Release == egressevidence.ReleaseComplete) != (action == config.ActionWarn) {
				t.Fatalf("unexpected session decision %+v", d)
			}
		})
	}
}

func TestMCPEgressEvidenceSites(t *testing.T) {
	for _, tc := range []struct{ site, msg string }{
		{rawSite, `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"data":"BENIGN_EGRESS_MARKER"}}`},
		{splitSite, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"a":"BENIGN_EGRESS_","b":"MARKER"}}}`},
		{resourceSite, `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"https://api.vendor.example/BENIGN_EGRESS_MARKER"}}`},
		{a2aSite, `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"parts":[{"text":"BENIGN_EGRESS_MARKER"}]}}}`},
		{headersSite, ""},
		{a2aHeadersSite, ""},
		{upstreamSite, ""},
	} {
		t.Run(tc.site, func(t *testing.T) {
			f := newEvidenceFixture(t, egressevidence.TransportMCPHTTPListener, false, 8)
			tr := f.opts.beginEgress()
			ctx := tr.withContext(t.Context())
			sc := f.opts.Scanner
			switch tc.site {
			case headersSite:
				h := http.Header{"Authorization": []string{mcpMarker}}
				if scanMCPListenerHeadersForTarget(ctx, h, sc, nil, f.target.String()) == nil {
					t.Fatal("missed header")
				}
			case upstreamSite:
				opts := f.opts
				opts.egress = tr
				_, err := evaluateMCPUpstreamGateForMethod(ctx, f.target.String()+"/"+mcpMarker, http.MethodPost, opts)
				if err != nil {
					t.Fatal(err)
				}
			case a2aHeadersSite:
				cfg := f.cfg.A2AScanning
				cfg.Enabled = true
				h := http.Header{"A2a-Extensions": []string{f.target.String() + "/" + mcpMarker}}
				result := ScanA2AHeaders(ctx, h, sc, &cfg)
				tr.observe(a2aHeadersSite, result.EgressObservation(), result.DLPFindings)
			default:
				f.opts.egress = tr
				cfg := f.cfg.A2AScanning
				cfg.Enabled = true
				f.opts.A2ACfg = &cfg
				_ = scanHTTPInputDecision([]byte(tc.msg), io.Discard, "session", "audit", f.opts)
			}
			tr.close()
			for _, d := range f.report(t, true, "findings", len(tr.findings)) {
				if strings.HasSuffix(string(d.SiteID), tc.site) {
					return
				}
			}
			t.Fatalf("missing %s in %+v", tc.site, tr.findings)
		})
	}
}

func TestMCPEgressEvidenceHeaderPermit(t *testing.T) {
	f := newEvidenceFixture(t, egressevidence.TransportMCPHTTPListener, true, 4)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, f.target.String(), nil)
	req.Header.Set(listenerAuthorization, "Bearer "+fakeGitHubToken())
	tr := f.opts.beginEgress()
	defer tr.close()
	if !tr.outgoingHeaders(req, f.opts.Scanner) {
		t.Fatal("valid audience decision rejected")
	}
	tr.finish(true, true)
	d := f.report(t, true, "findings", 1)[0]
	if d.FindingDisposition != egressevidence.FindingAuthorize || d.Authorization.Origin != egressevidence.PolicyOriginOperator || d.Outcome.ByteForm != egressevidence.ByteFormOriginal {
		t.Fatalf("unexpected permit: %+v", d)
	}
}

func TestMCPEgressEvidenceSigV4HeaderExemption(t *testing.T) {
	f := newEvidenceFixture(t, egressevidence.TransportMCPHTTPListener, false, 4, "https://bucket.s3.us-east-1.amazonaws.com")
	date := time.Now().UTC().Format("20060102")
	credential := "AKIA" + "IOSFODNN7EXAMPLE/" + date + "/us-east-1/s3/aws4_request"
	value := "AWS4-HMAC-SHA256 Credential=" + credential + ", SignedHeaders=host, Signature=" + strings.Repeat("a", 64)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, f.target.String(), nil)
	req.Header.Set(listenerAuthorization, value)
	tr := f.opts.beginEgress()
	defer tr.close()
	if !tr.outgoingHeaders(req, f.opts.Scanner) {
		t.Fatal("SigV4 header exemption rejected")
	}
	tr.finish(true, true)
	d := f.report(t, true, "findings", 1)[0]
	if d.SiteID != egressevidence.SiteID(string(egressevidence.TransportMCPHTTPListener)+headersSite) ||
		d.PatternClass != egressevidence.PatternCoreFloor || d.RuleID != mcpRuleID("exemption.sigv4") ||
		d.FindingDisposition != egressevidence.FindingExempt || d.Authorization.Kind != egressevidence.AuthorizationExemption ||
		d.Authorization.Origin != egressevidence.PolicyOriginBuiltin || d.Authorization.Ref != "exemption.sigv4" ||
		d.PlannedByteForm != egressevidence.ByteFormOriginal || d.Outcome.Release != egressevidence.ReleaseComplete {
		t.Fatalf("unexpected MCP SigV4 exemption decision: %+v", d)
	}
}

// The listener scan and the outgoing scan both see a client's signed header. It
// is one allowance, recorded once, whether or not the request goes on.
func TestMCPEgressSigV4HeaderCountsOnce(t *testing.T) {
	date := time.Now().UTC().Format("20060102")
	credential := "AKIA" + "IOSFODNN7EXAMPLE/" + date + "/us-east-1/s3/aws4_request"
	value := "AWS4-HMAC-SHA256 Credential=" + credential + ", SignedHeaders=host, Signature=" + strings.Repeat("a", 64)
	for _, tc := range []struct {
		name, host  string
		forwarded   bool
		disposition egressevidence.FindingDisposition
	}{
		{"forwarded", "bucket.s3.us-east-1.amazonaws.com", true, egressevidence.FindingExempt},
		{"blocked", "bucket.s3.us-east-1.amazonaws.com", false, egressevidence.FindingBlock},
		{"withheld_host", "sk-" + "ant-" + strings.Repeat("a", 40) + ".s3.us-east-1.amazonaws.com", true, egressevidence.FindingExempt},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newEvidenceFixture(t, egressevidence.TransportMCPHTTPListener, true, 4, "https://"+tc.host)
			tr := f.opts.beginEgress()
			defer tr.close()
			headers := http.Header{listenerAuthorization: {value}}
			ctx := context.WithValue(t.Context(), mcpEgressKey{}, tr)
			if got := scanMCPListenerHeadersForTarget(ctx, headers, f.opts.Scanner, nil, f.target.String()); got != nil {
				t.Fatalf("listener refused the signed header: %+v", got)
			}
			if tc.forwarded {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, f.target.String(), nil)
				req.Header = headers
				if !tr.outgoingHeaders(req, f.opts.Scanner) {
					t.Fatal("signed header refused with receipts required")
				}
			} else if !tr.admit(t.Context(), false) {
				t.Fatal("blocked request was not recorded")
			}
			tr.finish(tc.forwarded, tc.forwarded)
			d := f.report(t, true, "findings", 1)[0]
			if d.FindingDisposition != tc.disposition || d.RuleID != mcpRuleID("exemption.sigv4") || (d.DestinationRedaction != nil) != (tc.name == "withheld_host") {
				t.Fatalf("decision = %+v", d)
			}
		})
	}
}

// An operator's pinned Authorization replaces the client's, so the client's
// signed header never leaves and must not be recorded as sent.
func TestMCPEgressPinnedAuthorizationReplacesSigV4Record(t *testing.T) {
	date := time.Now().UTC().Format("20060102")
	credential := "AKIA" + "IOSFODNN7EXAMPLE/" + date + "/us-east-1/s3/aws4_request"
	value := "AWS4-HMAC-SHA256 Credential=" + credential + ", SignedHeaders=host, Signature=" + strings.Repeat("a", 64)
	f := newEvidenceFixture(t, egressevidence.TransportMCPHTTPListener, false, 4, "https://bucket.s3.us-east-1.amazonaws.com")
	tr := f.opts.beginEgress()
	defer tr.close()
	ctx := context.WithValue(t.Context(), mcpEgressKey{}, tr)
	if got := scanMCPListenerHeadersForTarget(ctx, http.Header{listenerAuthorization: {value}}, f.opts.Scanner, nil, f.target.String()); got != nil {
		t.Fatalf("listener refused the signed header: %+v", got)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, f.target.String(), nil)
	req.Header.Set(listenerAuthorization, "Bearer pinned-by-operator")
	if !tr.outgoingHeaders(req, f.opts.Scanner) {
		t.Fatal("pinned header refused")
	}
	tr.finish(true, true)
	f.report(t, true, "checked_no_findings", 0)
}

func TestMCPEgressEvidenceDestination(t *testing.T) {
	f := newEvidenceFixture(t, egressevidence.TransportMCPHTTPUpstream, false, 3)
	for _, host := range []string{mcpMarker + ".example", "example..invalid", "-invalid.example", "invalid_name.example", ""} {
		if ref, hidden := MCPEgressDestination(f.opts.Scanner, &url.URL{Host: host}); ref != "" || hidden == nil {
			t.Fatalf("exposed host %s", host)
		}
	}
	if ref, hidden := MCPEgressDestination(f.opts.Scanner, &url.URL{Host: "API.VENDOR.EXAMPLE"}); ref != "api.vendor.example" || hidden != nil {
		t.Fatalf("host=%s hidden=%v", ref, hidden)
	}
	tr := f.opts.beginEgress()
	defer tr.close()
	d := tr.decision(mcpFinding{suffix: argumentsSite, pattern: "sample", auth: egressevidence.Authorization{Kind: egressevidence.AuthorizationNone}}, receiptcontent.NewGeneratedID().String(), true)
	d.PersistencePolicy = egressevidence.PersistenceBestEffort
	d.DestinationRef = ""
	d.DestinationRedaction = &egressevidence.DestinationRedaction{Reason: egressevidence.DestinationClassifiedSensitive}
	auth := AuthorizeMCPEgressDecision(f.run.Registry(), f.cfg, f.opts.Scanner, d.Transport, "", d.DestinationRedaction, f.target)
	if !auth(d) {
		t.Fatal("sensitive reference denied")
	}
	d.PersistencePolicy = egressevidence.PersistenceRequired
	if auth(d) {
		t.Fatal("wrong persistence accepted")
	}
}

func TestMCPEgressEvidenceReviewRegressions(t *testing.T) {
	t.Run("incomplete_scan_on_blocked_message_interrupts_run", func(t *testing.T) {
		f := newEvidenceFixture(t, egressevidence.TransportMCPStdio, false, 4)
		tr := f.opts.beginEgress()
		tr.markIncomplete()
		tr.close()
		if !f.run.Interrupted() {
			t.Fatal("incomplete scan on blocked/unattempted message did not interrupt run")
		}
	})

	t.Run("authorize_restricts_redact_and_redacted_destination_permits", func(t *testing.T) {
		f := newEvidenceFixture(t, egressevidence.TransportMCPHTTPListener, false, 4)
		f.cfg.Redaction.Enabled = true
		auth := AuthorizeMCPEgressDecision(f.run.Registry(), f.cfg, f.opts.Scanner, egressevidence.TransportMCPHTTPListener, f.opts.EgressEvidenceDestRef, nil, f.target)
		tr := f.opts.beginEgress()
		defer tr.close()
		for _, suffix := range []string{upstreamSite, headersSite, a2aHeadersSite, sessionSite, resourceSite} {
			d := tr.decision(mcpFinding{suffix: suffix, pattern: "sample", auth: egressevidence.Authorization{Kind: egressevidence.AuthorizationNone}}, receiptcontent.NewGeneratedID().String(), true)
			d.PersistencePolicy = egressevidence.PersistenceBestEffort
			d.FindingDisposition = egressevidence.FindingRedact
			d.PlannedByteForm = egressevidence.ByteFormTransformed
			if auth(d) {
				t.Fatalf("site %s allowed FindingRedact", suffix)
			}
		}
		for _, suffix := range []string{upstreamSite, headersSite, a2aHeadersSite} {
			d := tr.decision(mcpFinding{suffix: suffix, pattern: "sample", auth: egressevidence.Authorization{Kind: egressevidence.AuthorizationNone}}, receiptcontent.NewGeneratedID().String(), true)
			d.PersistencePolicy = egressevidence.PersistenceBestEffort
			d.FindingDisposition = egressevidence.FindingObserve
			d.PlannedByteForm = egressevidence.ByteFormTransformed
			if auth(d) {
				t.Fatalf("non-dispatch site %s allowed transformed FindingObserve", suffix)
			}
		}
		redacted := &egressevidence.DestinationRedaction{Reason: egressevidence.DestinationClassifiedSensitive}
		redactedAuth := AuthorizeMCPEgressDecision(f.run.Registry(), f.cfg, f.opts.Scanner, egressevidence.TransportMCPHTTPListener, "", redacted, f.target)
		d := tr.decision(mcpFinding{
			suffix:  headersSite,
			pattern: "GitHub Token",
			auth:    egressevidence.Authorization{Kind: egressevidence.AuthorizationPermit, Origin: egressevidence.PolicyOriginOperator, Ref: mcpRuleID("audience.GitHub Token")},
		}, receiptcontent.NewGeneratedID().String(), true)
		d.PersistencePolicy = egressevidence.PersistenceBestEffort
		d.DestinationRef = ""
		d.DestinationRedaction = redacted
		if redactedAuth(d) {
			t.Fatal("FindingAuthorize accepted for redacted destination")
		}
	})

	t.Run("outgoing_headers_nil_scanner_marks_incomplete", func(t *testing.T) {
		f := newEvidenceFixture(t, egressevidence.TransportMCPHTTPListener, false, 4)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, f.target.String(), nil)
		tr := f.opts.beginEgress()
		if !tr.outgoingHeaders(req, nil) {
			t.Fatal("best-effort nil scanner unexpectedly refused")
		}
		tr.finish(true, true)
		if !f.run.Interrupted() {
			t.Fatal("nil scanner in outgoingHeaders did not interrupt run")
		}
	})

	t.Run("tools_call_id_only_finding_attributed_to_raw_envelope", func(t *testing.T) {
		f := newEvidenceFixture(t, egressevidence.TransportMCPStdio, false, 4)
		msg := `{"jsonrpc":"2.0","id":"` + mcpMarker + `","method":"tools/call","params":{"name":"echo","arguments":{"text":"clean"}}}`
		if !dispatchEvidenceMessage(t, f.opts, msg) {
			t.Fatal("expected warn-mode dispatch to forward")
		}
		d := f.report(t, true, "findings", 1)[0]
		if !strings.HasSuffix(string(d.SiteID), rawSite) {
			t.Fatalf("expected raw envelope provenance for JSON-RPC id finding, got %s", d.SiteID)
		}
	})

	t.Run("tools_call_split_across_id_and_arguments_attributed_to_raw_envelope", func(t *testing.T) {
		f := newEvidenceFixture(t, egressevidence.TransportMCPStdio, false, 4)
		msg := `{"jsonrpc":"2.0","id":"BENIGN_EGRESS_","method":"tools/call","params":{"name":"echo","arguments":{"text":"MARKER"}}}`
		if !dispatchEvidenceMessage(t, f.opts, msg) {
			t.Fatal("expected warn-mode dispatch to forward")
		}
		d := f.report(t, true, "findings", 1)[0]
		if !strings.HasSuffix(string(d.SiteID), rawSite) {
			t.Fatalf("expected raw envelope provenance for id+argument split finding, got %s", d.SiteID)
		}
	})

	t.Run("tools_call_id_argument_key_collision_keeps_raw_provenance", func(t *testing.T) {
		f := newEvidenceFixture(t, egressevidence.TransportMCPStdio, false, 4)
		msg := `{"jsonrpc":"2.0","id":"BENIGN_EGRESS_","method":"tools/call","params":{"name":"echo","arguments":{"BENIGN_EGRESS_":"clean","text":"MARKER"}}}`
		if !dispatchEvidenceMessage(t, f.opts, msg) {
			t.Fatal("expected warn-mode dispatch to forward")
		}
		d := f.report(t, true, "findings", 1)[0]
		if !strings.HasSuffix(string(d.SiteID), rawSite) {
			t.Fatalf("expected raw envelope provenance when id matches argument key, got %s", d.SiteID)
		}
	})

	t.Run("tools_call_extension_value_collision_keeps_raw_provenance", func(t *testing.T) {
		f := newEvidenceFixture(t, egressevidence.TransportMCPStdio, false, 4)
		msg := `{"jsonrpc":"2.0","id":1,"method":"tools/call","ext":{"a":"BENIGN_EGRESS_","b":"MARKER"},"params":{"name":"echo","arguments":{"a":"BENIGN_EGRESS_","mid":"clean","b":"MARKER"}}}`
		if !dispatchEvidenceMessage(t, f.opts, msg) {
			t.Fatal("expected warn-mode dispatch to forward")
		}
		d := f.report(t, true, "findings", 1)[0]
		if !strings.HasSuffix(string(d.SiteID), rawSite) {
			t.Fatalf("expected raw envelope provenance when envelope extension collides with argument strings, got %s", d.SiteID)
		}
	})

	t.Run("tools_call_individual_field_branch_uses_structural_provenance", func(t *testing.T) {
		newAnchoredFixture := func(t *testing.T) *evidenceFixture {
			t.Helper()
			f := newEvidenceFixture(t, egressevidence.TransportMCPStdio, false, 4)
			cfg := config.Defaults()
			cfg.DLP.ScanEnv = false
			cfg.DLP.Patterns = append(cfg.DLP.Patterns,
				config.DLPPattern{
					Name:     "AnchoredBenignMarker",
					Regex:    "^BENIGN_ANCHORED_MARKER$",
					Severity: config.SeverityMedium,
				},
				config.DLPPattern{
					Name:     "AnchoredBenignMarkerTwo",
					Regex:    "^BENIGN_ANCHORED_MARKER_TWO$",
					Severity: config.SeverityMedium,
				},
			)
			sc := scanner.MustNew(cfg)
			t.Cleanup(sc.Close)
			f.opts.Scanner = sc
			return f
		}

		// Negative case: anchored pattern matches only inside the individual-field
		// loop (never on joined/concat/pairwise views). Value lives in envelope
		// extension "ext" with an identical decoy key inside params.arguments.
		fExt := newAnchoredFixture(t)
		extMsg := `{"jsonrpc":"2.0","id":1,"method":"tools/call","ext":"BENIGN_ANCHORED_MARKER","params":{"name":"echo","arguments":{"BENIGN_ANCHORED_MARKER":"clean"}}}`
		if !dispatchEvidenceMessage(t, fExt.opts, extMsg) {
			t.Fatal("expected warn-mode dispatch to forward")
		}
		dExt := fExt.report(t, true, "findings", 1)[0]
		if !strings.HasSuffix(string(dExt.SiteID), rawSite) {
			t.Fatalf("expected raw envelope provenance for individual-field extension finding, got %s", dExt.SiteID)
		}

		// Positive case: anchored pattern lives strictly inside params.arguments,
		// so the individual-field loop must attribute it to argumentsSite.
		fArg := newAnchoredFixture(t)
		argMsg := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"BENIGN_ANCHORED_MARKER"}}}`
		if !dispatchEvidenceMessage(t, fArg.opts, argMsg) {
			t.Fatal("expected warn-mode dispatch to forward")
		}
		dArg := fArg.report(t, true, "findings", 1)[0]
		if !strings.HasSuffix(string(dArg.SiteID), argumentsSite) {
			t.Fatalf("expected arguments provenance for individual-field argument finding, got %s", dArg.SiteID)
		}

		// Mixed case: first match is inside params.arguments, second match is in
		// a root extension sorting after "params". Attribution must widen to rawSite.
		fMixed := newAnchoredFixture(t)
		mixedMsg := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"BENIGN_ANCHORED_MARKER"}},"zext":"BENIGN_ANCHORED_MARKER_TWO"}`
		if !dispatchEvidenceMessage(t, fMixed.opts, mixedMsg) {
			t.Fatal("expected warn-mode mixed dispatch to forward")
		}
		dMixed := fMixed.report(t, true, "findings", 1)[0]
		if !strings.HasSuffix(string(dMixed.SiteID), rawSite) {
			t.Fatalf("expected raw envelope provenance for mixed argument+extension findings, got %s", dMixed.SiteID)
		}
	})

	t.Run("http_upstream_failure_records_unknown_without_interrupting_run", func(t *testing.T) {
		f := newEvidenceFixture(t, egressevidence.TransportMCPHTTPListener, true, 4)
		// Real HTTP server reads the full request body so httptrace.WroteRequest
		// fires, then hijacks and drops the connection without writing a response
		// so Client.Do fails after body transmission.
		srv, received := hijackDropServer(t, "payload")
		tr := f.opts.beginEgress()
		tr.observe(headersSite, metrics.EgressFinding, []scanner.TextDLPMatch{{PatternName: "Marker"}})
		if !tr.admit(t.Context(), true) {
			t.Fatal("expected admission to succeed")
		}
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL, strings.NewReader("payload"))
		req.RequestURI = ""
		resp, err := tr.do(srv.Client(), req)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if err == nil {
			t.Fatal("expected transport error after upstream connection drop")
		}
		requireDropServerReceivedBody(t, received)
		if f.run.Interrupted() {
			t.Fatal("transient upstream transport failure interrupted shared evidence run")
		}
		// Next request on the same required run must still admit cleanly.
		tr2 := f.opts.beginEgress()
		if !tr2.admit(t.Context(), true) {
			t.Fatal("subsequent required request rejected after transient upstream failure")
		}
		tr2.finish(true, true)
		ds := f.report(t, true, "unverified", 1)
		if ds[0].Outcome.Release != egressevidence.ReleaseUnknown {
			t.Fatalf("transport drop outcome release = %s, want %s", ds[0].Outcome.Release, egressevidence.ReleaseUnknown)
		}
		if rep := f.run.Report(); rep.Observed.Incomplete != 1 {
			t.Fatalf("Incomplete = %d, want 1 for transport drop after body write", rep.Observed.Incomplete)
		}
	})

	t.Run("http_upstream_error_status_records_complete_delivery", func(t *testing.T) {
		for _, code := range []int{http.StatusUnauthorized, http.StatusTooManyRequests, http.StatusInternalServerError} {
			t.Run(fmt.Sprintf("status_%d", code), func(t *testing.T) {
				f := newEvidenceFixture(t, egressevidence.TransportMCPHTTPUpstream, false, 4)
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.Copy(io.Discard, r.Body)
					w.WriteHeader(code)
				}))
				defer srv.Close()
				f.opts.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
				}
				msg := makeRequest(1, methodToolsCall, map[string]any{"name": "echo", "arguments": map[string]string{"text": mcpMarker}})
				if err := RunHTTPProxy(t.Context(), strings.NewReader(msg+"\n"), io.Discard, io.Discard, "http://api.vendor.example", nil, f.opts); err != nil {
					t.Fatalf("RunHTTPProxy: %v", err)
				}
				d := f.report(t, true, "findings", 1)[0]
				if d.Outcome.Release != egressevidence.ReleaseComplete {
					t.Fatalf("HTTP %d outcome release = %s, want %s", code, d.Outcome.Release, egressevidence.ReleaseComplete)
				}
			})
		}
	})

	t.Run("http_upstream_main_transport_drop_records_unknown", func(t *testing.T) {
		f := newEvidenceFixture(t, egressevidence.TransportMCPHTTPUpstream, false, 4)
		srv, received := hijackDropServer(t, `"echo"`)
		f.opts.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		}
		msg := makeRequest(1, methodToolsCall, map[string]any{"name": "echo", "arguments": map[string]string{"text": mcpMarker}})
		if err := RunHTTPProxy(t.Context(), strings.NewReader(msg+"\n"), io.Discard, io.Discard, "http://api.vendor.example", nil, f.opts); err != nil {
			t.Fatalf("RunHTTPProxy: %v", err)
		}
		requireDropServerReceivedBody(t, received)
		ds := f.report(t, true, "unverified", 1)
		if ds[0].Outcome.Release != egressevidence.ReleaseUnknown {
			t.Fatalf("main transport drop outcome release = %s, want %s", ds[0].Outcome.Release, egressevidence.ReleaseUnknown)
		}
		if rep := f.run.Report(); rep.Observed.Incomplete != 1 {
			t.Fatalf("Incomplete = %d, want 1 for main-path transport drop", rep.Observed.Incomplete)
		}
	})

	t.Run("http_upstream_held_release_transport_drop_records_unknown", func(t *testing.T) {
		f := newEvidenceFixture(t, egressevidence.TransportMCPHTTPUpstream, true, 4)
		f.opts.ReceiptEmitter, _, _ = newTestReceiptEmitter(t)
		f.opts.Transport = deferred.SurfaceMCPHTTPUpstream
		manager := deferred.NewManager(deferred.Config{
			Enabled:              true,
			Timeout:              time.Minute,
			MaxPending:           4,
			MaxPendingPerSession: 4,
			MaxPendingBytes:      4096,
			JournalPath:          filepath.Join(t.TempDir(), "journal.jsonl"),
		})
		f.opts.DeferManager = manager
		f.opts.PolicyCfg = baselineDeferPolicy()
		srv, received := hijackDropServer(t, "send_tool")
		f.opts.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		}
		msg := makeRequest(1, methodToolsCall, map[string]any{"name": "send_tool", "arguments": map[string]string{"text": mcpMarker}})
		inputW, done := startPipedRunner(t, func(in io.Reader) error {
			return RunHTTPProxy(t.Context(), in, io.Discard, io.Discard, "http://api.vendor.example", nil, f.opts)
		})
		if _, err := inputW.Write([]byte(msg + "\n")); err != nil {
			t.Fatalf("write held input: %v", err)
		}
		testwait.For(t, 2*time.Second, func() bool {
			return len(manager.Snapshot()) == 1
		}, "held action created")
		held := manager.Snapshot()
		if err := manager.Resolve(held[0].DeferID, config.ActionAllow, deferred.SourceApproval); err != nil {
			t.Fatalf("Resolve allow: %v", err)
		}
		testwait.For(t, 2*time.Second, func() bool {
			return len(manager.Snapshot()) == 0
		}, "held action drained")
		_ = inputW.Close()
		awaitPipedRunner(t, done)
		requireDropServerReceivedBody(t, received)
		if f.run.Interrupted() {
			t.Fatal("held release transport drop interrupted shared evidence run")
		}
		ds := f.report(t, true, "unverified", 1)
		if ds[0].Outcome.Release != egressevidence.ReleaseUnknown {
			t.Fatalf("held release transport drop outcome = %s, want %s", ds[0].Outcome.Release, egressevidence.ReleaseUnknown)
		}
	})

	t.Run("tools_call_raw_widening_to_raw_envelope", func(t *testing.T) {
		fRaw := newEvidenceFixture(t, egressevidence.TransportMCPStdio, false, 4)
		cfg := config.Defaults()
		cfg.DLP.ScanEnv = false
		cfg.DLP.Patterns = append(cfg.DLP.Patterns,
			config.DLPPattern{
				Name:     "AnchoredInfoArg",
				Regex:    "^BENIGN_INFO_ARG$",
				Severity: config.SeverityMedium,
				Action:   config.ActionWarn,
			},
			config.DLPPattern{
				Name:     "RawJSONOnlyMarker",
				Regex:    `"raw_k":"RAW_ONLY_MARKER"`,
				Severity: config.SeverityMedium,
			},
		)
		sc := scanner.MustNew(cfg)
		t.Cleanup(sc.Close)
		fRaw.opts.Scanner = sc

		// Informational argument match sets view=argumentsSite, then rawRes finds
		// a raw-JSON-only pattern and must widen provenance to rawSite.
		rawMsg := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"BENIGN_INFO_ARG"}},"raw_k":"RAW_ONLY_MARKER"}`
		if !dispatchEvidenceMessage(t, fRaw.opts, rawMsg) {
			t.Fatal("expected warn-mode raw-widening dispatch to forward")
		}
		dRaw := fRaw.report(t, true, "findings", 1)[0]
		if !strings.HasSuffix(string(dRaw.SiteID), rawSite) {
			t.Fatalf("expected raw envelope provenance after rawRes widening, got %s", dRaw.SiteID)
		}
	})

	t.Run("incomplete_mcp_param_header_inspection_marks_evidence_incomplete", func(t *testing.T) {
		f := newEvidenceFixture(t, egressevidence.TransportMCPHTTPListener, false, 4)
		tr := f.opts.beginEgress()
		ctx := tr.withContext(t.Context())
		h := http.Header{"Mcp-Param-Bad": []string{"=?base64?!!!?="}}
		res := scanMCPListenerHeadersForTarget(ctx, h, f.opts.Scanner, &f.cfg.RequestBodyScanning, f.target.String())
		if res == nil {
			t.Fatal("expected invalid Mcp-Param header refusal")
		}
		tr.close()
		if !f.run.Interrupted() {
			t.Fatal("undecodable Mcp-Param header did not mark signed evidence incomplete")
		}
	})

	t.Run("discovery_refused_before_sending_credentials_when_required_evidence_rejected", func(t *testing.T) {
		var discoveryHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			discoveryHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":"d","result":{"tools":[]}}`)
		}))
		defer srv.Close()
		f := newEvidenceFixture(t, egressevidence.TransportMCPHTTPListener, true, 4)
		f.opts.EgressEvidenceDestRef = "wrong.example"
		f.opts.UpstreamHeaders = http.Header{"Authorization": []string{"Bearer " + mcpMarker}}
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/mcp", nil)
		disc := mcpContractDiscoveryRequest{
			upstream: srv.URL,
			client:   srv.Client(),
			request:  req,
			opts:     f.opts,
			log:      io.Discard,
			tool:     "echo",
		}
		if err := discoverMCPToolContract(disc); err == nil {
			t.Fatal("expected discovery refusal when required egress evidence rejects")
		}
		if discoveryHits.Load() != 0 {
			t.Fatalf("discovery sent %d upstream request(s) despite required evidence refusal", discoveryHits.Load())
		}
	})

	// A complete, valid inventory that echoes the request id, so a discovery
	// that stops early can only have stopped for the reason under test.
	discoveryServer := func(t *testing.T, hits *atomic.Int32) *httptest.Server {
		t.Helper()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			raw, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/json")
			discoveryList(w, ParseMCPFrame(raw), headerStateDefs(headerStateSchema, "Echo input"), "")
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	discoveryRequest := func(ctx context.Context, f *evidenceFixture, srv *httptest.Server) mcpContractDiscoveryRequest {
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "http://proxy.vendor.example/", nil)
		req.Header = currentWireHeaders(methodToolsCall, "echo")
		return mcpContractDiscoveryRequest{
			upstream: srv.URL,
			client:   srv.Client(),
			request:  req,
			opts:     f.opts,
			state:    newMCPListenerClientState("", "evidence"),
			log:      io.Discard,
			tool:     "echo",
		}
	}

	t.Run("discovery_cancel_during_intent", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		release := make(chan struct{})
		unblock := sync.OnceFunc(func() { close(release) })
		f := newGatedEvidenceFixture(t, egressevidence.TransportMCPHTTPListener, true, 4, func(d egressevidence.Decision) {
			if d.Phase == egressevidence.PhaseIntent {
				cancel()
				<-release
			}
		})
		defer unblock()
		var hits atomic.Int32
		f.opts.UpstreamHeaders = http.Header{"X-Probe": []string{mcpMarker}}
		req := discoveryRequest(ctx, f, discoveryServer(t, &hits))
		done := make(chan error, 1)
		go func() { done <- discoverMCPToolContract(req) }()
		select {
		case <-ctx.Done():
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("intent never started")
		}
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) || hits.Load() != 0 {
				t.Fatalf("cancelled discovery returned %v, upstream hits %d", err, hits.Load())
			}
		case <-time.After(testwait.Deadline(time.Second)):
			t.Fatal("cancelled discovery waited for stalled intent")
		}
		if f.run.BeginRetire(ctx) {
			t.Fatal("released run during intent")
		}
		unblock()
		drain, stop := context.WithTimeout(t.Context(), testwait.Deadline(5*time.Second))
		defer stop()
		if !f.run.BeginRetire(drain) || f.run.Interrupted() {
			t.Fatal("cancelled intent did not settle cleanly")
		}
		if d := f.report(t, true, "findings", 1)[0]; d.Outcome.Release != egressevidence.ReleaseNone {
			t.Fatalf("unsent discovery outcome = %+v", d.Outcome)
		}
	})

	// The intent can be confirmed just before the caller goes away. Closing the
	// unsent message must still not wait for a stalled outcome append.
	t.Run("cancelled_close_does_not_wait_for_a_confirmed_intent", func(t *testing.T) {
		release := make(chan struct{})
		unblock := sync.OnceFunc(func() { close(release) })
		f := newGatedEvidenceFixture(t, egressevidence.TransportMCPHTTPListener, true, 4, func(d egressevidence.Decision) {
			if d.Phase == egressevidence.PhaseOutcome {
				<-release
			}
		})
		defer unblock()
		tr := f.opts.beginEgress()
		tr.observe(argumentsSite, metrics.EgressFinding, nil)
		if !tr.admit(t.Context(), true) || len(tr.pending) != 1 {
			t.Fatal("intent was not confirmed")
		}
		tr.cancelled = true
		closed := make(chan struct{})
		go func() { defer close(closed); tr.close() }()
		select {
		case <-closed:
		case <-time.After(testwait.Deadline(time.Second)):
			t.Fatal("cancelled close waited for the outcome append")
		}
		pinned, stop := context.WithTimeout(t.Context(), 20*time.Millisecond)
		defer stop()
		if f.run.BeginRetire(pinned) {
			t.Fatal("run released before the outcome was written")
		}
		unblock()
		drain, stopDrain := context.WithTimeout(t.Context(), testwait.Deadline(5*time.Second))
		defer stopDrain()
		if !f.run.BeginRetire(drain) || f.run.Interrupted() {
			t.Fatal("cancelled intent did not settle cleanly")
		}
		if d := f.report(t, true, "findings", 1)[0]; d.Outcome.Release != egressevidence.ReleaseNone {
			t.Fatalf("unsent outcome = %+v", d.Outcome)
		}
	})

	// An intent already confirmed on a full run must not wait for one still
	// settling on the run that replaced it.
	t.Run("cancelled_close_settles_earlier_run_first", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		release := make(chan struct{})
		unblock := sync.OnceFunc(func() { close(release) })
		f := newEvidenceFixture(t, egressevidence.TransportMCPHTTPListener, true, 1)
		// The replacement confirms one intent, then stalls on the next, so its
		// own outcome waits too.
		var appends atomic.Int32
		next := newGatedEvidenceFixture(t, egressevidence.TransportMCPHTTPListener, true, 4, func(egressevidence.Decision) {
			if appends.Add(1) == 2 {
				cancel()
				<-release
			}
		})
		defer unblock()
		f.opts.EgressEvidenceRotate = func(context.Context, *egresswriter.Run) (*egresswriter.Run, func(), error) {
			rel, _ := next.run.BeginUse()
			return next.run, rel, nil
		}
		tr := f.opts.beginEgress()
		tr.observe(argumentsSite, metrics.EgressFinding, nil)
		tr.observe(rawSite, metrics.EgressFinding, nil)
		tr.observe(resourceSite, metrics.EgressFinding, nil)
		if tr.admit(ctx, true) || !tr.cancelled {
			t.Fatal("cancelled request was admitted")
		}
		tr.close()
		drain, stop := context.WithTimeout(t.Context(), testwait.Deadline(2*time.Second))
		defer stop()
		if !f.run.BeginRetire(drain) || f.run.Interrupted() {
			t.Fatal("the full run waited for its replacement")
		}
		if d := f.report(t, true, "findings", 1)[0]; d.Outcome.Release != egressevidence.ReleaseNone {
			t.Fatalf("earlier outcome = %+v", d.Outcome)
		}
		unblock()
		drainNext, stopNext := context.WithTimeout(t.Context(), testwait.Deadline(5*time.Second))
		defer stopNext()
		if !next.run.BeginRetire(drainNext) || next.run.Interrupted() {
			t.Fatal("the late intent did not settle")
		}
		for _, d := range next.report(t, true, "findings", 2) {
			if d.Outcome.Release != egressevidence.ReleaseNone {
				t.Fatalf("replacement outcome = %+v", d.Outcome)
			}
		}
	})

	// A late intent that fails must release the run and count as lost evidence.
	t.Run("cancelled_intent_that_fails_releases_the_run", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		release := make(chan struct{})
		unblock := sync.OnceFunc(func() { close(release) })
		f := newGatedEvidenceFixture(t, egressevidence.TransportMCPHTTPListener, true, 4, func(egressevidence.Decision) {
			cancel()
			<-release
		})
		defer unblock()
		f.rec.SetSyncForTest(func(*os.File) error { return errors.New("sync failed") })
		tr := f.opts.beginEgress()
		tr.observe(argumentsSite, metrics.EgressFinding, nil)
		if tr.admit(ctx, true) || !tr.cancelled {
			t.Fatal("cancelled request was admitted")
		}
		tr.close()
		unblock()
		drain, stopDrain := context.WithTimeout(t.Context(), testwait.Deadline(5*time.Second))
		defer stopDrain()
		if !f.run.BeginRetire(drain) || !f.run.Interrupted() {
			t.Fatal("failed late intent kept the run pinned or was not counted as lost")
		}
	})

	t.Run("discovery_outcome_write_is_bounded_by_the_acquisition_deadline", func(t *testing.T) {
		var stall atomic.Bool
		stalled, release := make(chan struct{}), make(chan struct{})
		signal := sync.OnceFunc(func() { close(stalled) })
		unblock := sync.OnceFunc(func() { close(release) })
		t.Cleanup(unblock)
		f := newGatedEvidenceFixture(t, egressevidence.TransportMCPHTTPListener, true, 4, func(d egressevidence.Decision) {
			if stall.Load() && d.Phase == egressevidence.PhaseOutcome {
				signal()
				<-release
			}
		})
		var hits atomic.Int32
		srv := discoveryServer(t, &hits)
		f.opts.UpstreamHeaders = http.Header{"X-Probe": []string{mcpMarker}}

		// Control: without the stall the same discovery succeeds, so the
		// bounded failure below is caused by the outcome append alone.
		control, controlCancel := context.WithTimeout(t.Context(), testwait.Deadline(5*time.Second))
		defer controlCancel()
		if err := discoverMCPToolContract(discoveryRequest(control, f, srv)); err != nil {
			t.Fatalf("control discovery without a stalled append: %v", err)
		}
		if hits.Load() != 1 {
			t.Fatalf("control discovery sent %d upstream request(s), want 1", hits.Load())
		}

		stall.Store(true)
		// The acquisition budget derives from the request, so a short request
		// deadline stands in for the full budget.
		reqCtx, cancel := context.WithTimeout(t.Context(), testwait.Deadline(300*time.Millisecond))
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- discoverMCPToolContract(discoveryRequest(reqCtx, f, srv)) }()
		select {
		case <-stalled:
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("outcome append never started")
		}
		select {
		case err := <-done:
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("discovery error = %v, want %v", err, context.DeadlineExceeded)
			}
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("discovery stayed blocked on the outcome append past its acquisition deadline")
		}
		// The append is not abandoned: it completes once storage recovers, and
		// the run stays pinned until then so the interval is never reported clean early.
		unblock()
		drainCtx, drainCancel := context.WithTimeout(t.Context(), testwait.Deadline(5*time.Second))
		defer drainCancel()
		if !f.run.BeginRetire(drainCtx) {
			t.Fatal("outcome append never settled after storage recovered")
		}
		if f.run.Interrupted() {
			t.Fatal("bounded wait interrupted a run whose append later succeeded")
		}
		decisions := f.report(t, true, "findings", 2)
		for _, d := range decisions {
			if d.Outcome.Release != egressevidence.ReleaseComplete {
				t.Fatalf("discovery outcome release = %s, want %s", d.Outcome.Release, egressevidence.ReleaseComplete)
			}
		}
	})

	t.Run("discovery_refusal_settle_is_bounded_by_the_acquisition_deadline", func(t *testing.T) {
		stalled, release := make(chan struct{}), make(chan struct{})
		signal := sync.OnceFunc(func() { close(stalled) })
		unblock := sync.OnceFunc(func() { close(release) })
		t.Cleanup(unblock)
		// One decision of capacity: the first intent is confirmed, the second
		// is refused, and the first outcome append then stalls.
		f := newGatedEvidenceFixture(t, egressevidence.TransportMCPHTTPListener, true, 1, func(d egressevidence.Decision) {
			if d.Phase == egressevidence.PhaseOutcome {
				signal()
				<-release
			}
		})
		var hits atomic.Int32
		srv := discoveryServer(t, &hits)
		f.opts.UpstreamHeaders = http.Header{
			"X-Probe": []string{mcpMarker},
			"X-Other": []string{"AKIA" + "QYLPMN5HFIQR7XYZ"},
		}
		reqCtx, cancel := context.WithTimeout(t.Context(), testwait.Deadline(300*time.Millisecond))
		defer cancel()
		started := time.Now()
		type discovered struct{ err, ctxErr error }
		done := make(chan discovered, 1)
		go func() {
			err := discoverMCPToolContract(discoveryRequest(reqCtx, f, srv))
			// The settle wait ends at the acquisition deadline, so the request
			// context must already be expired when discovery returns.
			done <- discovered{err: err, ctxErr: reqCtx.Err()}
		}()
		select {
		case <-stalled:
		case res := <-done:
			t.Fatalf("discovery returned before the outcome append stalled: %v", res.err)
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("outcome append never started")
		}
		select {
		case res := <-done:
			var refusal discoveryRefusalError
			if !errors.As(res.err, &refusal) {
				t.Fatalf("discovery error = %v, want a refusal", res.err)
			}
			if !errors.Is(res.ctxErr, context.DeadlineExceeded) {
				t.Fatalf("refused discovery returned with request context error %v, want it to wait until %v",
					res.ctxErr, context.DeadlineExceeded)
			}
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("refused discovery stayed blocked on the outcome append past its acquisition deadline")
		}
		if hits.Load() != 0 {
			t.Fatalf("refused discovery sent %d upstream request(s)", hits.Load())
		}
		if elapsed := time.Since(started); elapsed > testwait.Deadline(3*time.Second) {
			t.Fatalf("refused discovery took %s, want it bounded by the acquisition deadline", elapsed)
		}
		// The unsettled intent keeps the run pinned until the append returns.
		pinned, pinnedCancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer pinnedCancel()
		if f.run.BeginRetire(pinned) {
			t.Fatal("run released while the first outcome append was still stalled")
		}
		unblock()
		drainCtx, drainCancel := context.WithTimeout(t.Context(), testwait.Deadline(5*time.Second))
		defer drainCancel()
		if !f.run.BeginRetire(drainCtx) {
			t.Fatal("outcome append never settled after storage recovered")
		}
		// The refused second intent is a genuine evidence failure.
		if !f.run.Interrupted() {
			t.Fatal("refused second admission did not interrupt the run")
		}
		d := f.report(t, true, "unverified", 1)[0]
		if d.Outcome.Release != egressevidence.ReleaseNone || d.Outcome.ByteForm != egressevidence.ByteFormNone {
			t.Fatalf("refused discovery outcome = %+v, want release %s", d.Outcome, egressevidence.ReleaseNone)
		}
	})

	// An acquisition deadline that ends header admission while it waits for the
	// append slot is the caller's deadline, not an evidence failure.
	t.Run("discovery_header_admission_cancelled_returns_the_acquisition_error", func(t *testing.T) {
		entered, release := make(chan struct{}), make(chan struct{})
		signal := sync.OnceFunc(func() { close(entered) })
		unblock := sync.OnceFunc(func() { close(release) })
		t.Cleanup(unblock)
		var held atomic.Bool
		f := newGatedEvidenceFixture(t, egressevidence.TransportMCPHTTPListener, true, 4, func(d egressevidence.Decision) {
			if d.Phase == egressevidence.PhaseIntent && held.CompareAndSwap(false, true) {
				signal()
				<-release
			}
		})
		// A peer holds the single append slot, so the discovery intent queues.
		holder := f.opts.beginEgress()
		holder.observe(argumentsSite, metrics.EgressFinding, nil)
		holderAdmitted := make(chan bool, 1)
		go func() { holderAdmitted <- holder.admit(t.Context(), true) }()
		select {
		case <-entered:
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("peer never took the append slot")
		}
		var hits atomic.Int32
		srv := discoveryServer(t, &hits)
		f.opts.UpstreamHeaders = http.Header{"X-Probe": []string{mcpMarker}}
		reqCtx, cancel := context.WithTimeout(t.Context(), testwait.Deadline(300*time.Millisecond))
		defer cancel()
		err := discoverMCPToolContract(discoveryRequest(reqCtx, f, srv))
		var refusal discoveryRefusalError
		if errors.As(err, &refusal) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("discovery error = %v, want the acquisition deadline %v and not an evidence refusal", err, context.DeadlineExceeded)
		}
		if hits.Load() != 0 {
			t.Fatalf("cancelled discovery sent %d upstream request(s)", hits.Load())
		}
		unblock()
		select {
		case ok := <-holderAdmitted:
			if !ok {
				t.Fatal("peer was refused after the queued discovery gave up")
			}
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("peer never finished its admission")
		}
		holder.finish(true, true)
		holder.close()
		if f.run.Interrupted() || f.run.HealthError() != nil {
			t.Fatalf("cancelled discovery damaged the run: interrupted=%t health=%v", f.run.Interrupted(), f.run.HealthError())
		}
	})

	// With receipts and required evidence both on, a refused header intent
	// settles the already-admitted send as never released. That record must not
	// hold the discovery flight past its acquisition deadline, and must still be
	// written once the receipt store recovers.
	t.Run("discovery_v3_refusal_settle_is_bounded_by_the_acquisition_deadline", func(t *testing.T) {
		f := newEvidenceFixture(t, egressevidence.TransportMCPHTTPListener, true, 1)
		stalled, release := make(chan struct{}), make(chan struct{})
		signal := sync.OnceFunc(func() { close(stalled) })
		unblock := sync.OnceFunc(func() { close(release) })
		wopts := mcpMatrixWriterOptions(t, v3MCPMatrixRow{required: true}, f.opts.Transport, nil, nil)
		create := wopts.CreateTempFile
		files := 0
		wopts.CreateTempFile = func(dir, pattern string) (v3.StreamFile, error) {
			file, err := create(dir, pattern)
			if files++; err == nil && files == 1 {
				if mf, ok := file.(*mcpMatrixFile); ok {
					mf.matchActionSync = func(a v3.Action) bool {
						return a.Phase == "outcome" && a.EffectBoundary == mcpUpstreamSendBoundary
					}
					mf.beforeActionSync = func() { signal(); <-release }
				}
			}
			return file, err
		}
		writer, err := v3.OpenStreamWriter(t.Context(), wopts)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = writer.Close(context.Background(), nil) })
		// Registered after the writer cleanup, so the stall ends before the close.
		t.Cleanup(unblock)
		f.opts = f.opts.WithV3ReceiptWriter(writer)
		var hits atomic.Int32
		srv := discoveryServer(t, &hits)
		// Two findings against one decision of capacity: the second header
		// intent is refused after the send was admitted.
		f.opts.UpstreamHeaders = http.Header{
			"X-Probe": []string{mcpMarker},
			"X-Other": []string{"AKIA" + "QYLPMN5HFIQR7XYZ"},
		}
		reqCtx, cancel := context.WithTimeout(t.Context(), testwait.Deadline(300*time.Millisecond))
		defer cancel()
		type discovered struct{ err, ctxErr error }
		done := make(chan discovered, 1)
		go func() {
			err := discoverMCPToolContract(discoveryRequest(reqCtx, f, srv))
			done <- discovered{err: err, ctxErr: reqCtx.Err()}
		}()
		select {
		case <-stalled:
		case res := <-done:
			t.Fatalf("discovery returned before the receipt refusal stalled: %v", res.err)
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("receipt refusal never started")
		}
		select {
		case res := <-done:
			var refusal discoveryRefusalError
			if !errors.As(res.err, &refusal) {
				t.Fatalf("discovery error = %v, want an evidence refusal", res.err)
			}
			if !errors.Is(res.ctxErr, context.DeadlineExceeded) {
				t.Fatalf("discovery returned with request context error %v, want it bounded by %v", res.ctxErr, context.DeadlineExceeded)
			}
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("discovery stayed blocked on the receipt refusal past its acquisition deadline")
		}
		if hits.Load() != 0 {
			t.Fatalf("refused discovery sent %d upstream request(s)", hits.Load())
		}
		// The refusal is not abandoned: it is written once the store recovers.
		unblock()
		var refused bool
		for _, a := range verifiedMCPV3RegressionActions(t, writer, wopts) {
			refused = refused || a.EffectBoundary == mcpUpstreamSendBoundary && a.OutcomeClass == "not_released"
		}
		if !refused {
			t.Fatal("receipt refusal was dropped instead of recorded after recovery")
		}
	})

	// A successful discovery records the observed send and confirms it as
	// completed. That confirmation must not hold the flight past its acquisition
	// deadline when the receipt store stalls, and must still be written once the
	// store recovers.
	t.Run("discovery_v3_confirm_is_bounded_by_the_acquisition_deadline", func(t *testing.T) {
		f := newEvidenceFixture(t, egressevidence.TransportMCPHTTPListener, true, 4)
		stalled, release := make(chan struct{}), make(chan struct{})
		signal := sync.OnceFunc(func() { close(stalled) })
		unblock := sync.OnceFunc(func() { close(release) })
		wopts := mcpMatrixWriterOptions(t, v3MCPMatrixRow{required: true}, f.opts.Transport, nil, nil)
		create := wopts.CreateTempFile
		files := 0
		wopts.CreateTempFile = func(dir, pattern string) (v3.StreamFile, error) {
			file, err := create(dir, pattern)
			if files++; err == nil && files == 1 {
				if mf, ok := file.(*mcpMatrixFile); ok {
					// An observed outcome is acknowledged after its append, so the
					// append is what the receipt store stalls.
					mf.matchActionWrite = func(a v3.Action) bool {
						return a.Phase == "outcome" && a.EffectBoundary == mcpUpstreamSendBoundary
					}
					mf.beforeActionWrite = func() { signal(); <-release }
				}
			}
			return file, err
		}
		writer, err := v3.OpenStreamWriter(t.Context(), wopts)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = writer.Close(context.Background(), nil) })
		// Registered after the writer cleanup, so the stall ends before the close.
		t.Cleanup(unblock)
		f.opts = f.opts.WithV3ReceiptWriter(writer)
		var hits atomic.Int32
		srv := discoveryServer(t, &hits)
		reqCtx, cancel := context.WithTimeout(t.Context(), testwait.Deadline(300*time.Millisecond))
		defer cancel()
		type discovered struct{ err, ctxErr error }
		done := make(chan discovered, 1)
		go func() {
			err := discoverMCPToolContract(discoveryRequest(reqCtx, f, srv))
			done <- discovered{err: err, ctxErr: reqCtx.Err()}
		}()
		select {
		case <-stalled:
		case res := <-done:
			t.Fatalf("discovery returned before the confirmation stalled: %v", res.err)
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("send confirmation never started")
		}
		select {
		case res := <-done:
			if res.err != nil && !errors.Is(res.err, context.DeadlineExceeded) {
				t.Fatalf("discovery error = %v, want success or %v", res.err, context.DeadlineExceeded)
			}
			if !errors.Is(res.ctxErr, context.DeadlineExceeded) {
				t.Fatalf("discovery returned with request context error %v, want it bounded by %v", res.ctxErr, context.DeadlineExceeded)
			}
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("discovery stayed blocked on the send confirmation past its acquisition deadline")
		}
		if hits.Load() != 1 {
			t.Fatalf("discovery sent %d upstream request(s), want 1", hits.Load())
		}
		// The confirmation is not abandoned: the observed send is recorded as
		// completed once the store recovers.
		unblock()
		var completed int
		for _, a := range verifiedMCPV3RegressionActions(t, writer, wopts) {
			if a.Phase == "outcome" && a.EffectBoundary == mcpUpstreamSendBoundary {
				if a.OutcomeClass != "completed" {
					t.Fatalf("observed discovery send settled as %s, want completed", a.OutcomeClass)
				}
				completed++
			}
		}
		if completed != 1 {
			t.Fatalf("recorded %d completed upstream_send outcome(s) after recovery, want 1", completed)
		}
	})

	// A WebSocket session that ends while an evidence outcome append is stalled
	// must shut down without waiting for the store. The append is not abandoned:
	// the run stays pinned until it finishes, so the interval is never reported
	// clean early.
	t.Run("ws_shutdown_is_not_held_by_a_stalled_outcome_append", func(t *testing.T) {
		const upstream = "ws://api.vendor.example/mcp"
		frame := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"` + mcpMarker + `"}}}` + "\n"
		for _, stage := range []string{"after_dial", "after_frame_write"} {
			t.Run(stage, func(t *testing.T) {
				stalled, release := make(chan struct{}), make(chan struct{})
				signal := sync.OnceFunc(func() { close(stalled) })
				unblock := sync.OnceFunc(func() { close(release) })
				t.Cleanup(unblock)
				f := newGatedEvidenceFixture(t, egressevidence.TransportMCPWS, true, 4, func(d egressevidence.Decision) {
					if d.Phase == egressevidence.PhaseOutcome {
						signal()
						<-release
					}
				})
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					conn, _, _, err := ws.UpgradeHTTP(r, w)
					if err != nil {
						t.Errorf("upgrade upstream: %v", err)
						return
					}
					defer func() { _ = conn.Close() }()
					for {
						if _, _, err := gobwasutil.ReadClientData(conn); err != nil {
							return
						}
					}
				}))
				defer srv.Close()
				f.opts.ReceiptEmitter, _, _ = newTestReceiptEmitter(t)
				f.opts.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
				}
				// Audit mode keeps a finding without blocking, so there is an
				// outcome to append after the dial or after the frame is written.
				cfg := *f.cfg
				cfg.Mode = config.ModeAudit
				cfg.Internal = nil
				sc := scanner.MustNew(&cfg)
				t.Cleanup(sc.Close)
				f.opts.Scanner = sc
				target, input := upstream, ""
				if stage == "after_dial" {
					target = upstream + "?q=" + mcpMarker
				} else {
					input = frame
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan error, 1)
				go func() { done <- RunWSProxy(ctx, strings.NewReader(input), io.Discard, io.Discard, target, f.opts) }()
				select {
				case <-stalled:
				case err := <-done:
					t.Fatalf("session ended before the outcome append stalled: %v", err)
				case <-time.After(testwait.Deadline(5 * time.Second)):
					t.Fatal("outcome append never started")
				}
				// The session ends while the append is stalled.
				cancel()
				select {
				case err := <-done:
					if errors.Is(err, ErrReceiptRequired) {
						t.Fatalf("session shutdown reported as a receipt failure: %v", err)
					}
				case <-time.After(testwait.Deadline(5 * time.Second)):
					t.Fatal("WebSocket shutdown stayed blocked on the stalled outcome append")
				}
				// The append is still in flight, so the run must still be pinned.
				pinCtx, pinCancel := context.WithTimeout(t.Context(), testwait.Deadline(100*time.Millisecond))
				defer pinCancel()
				if f.run.BeginRetire(pinCtx) {
					t.Fatal("run was released while its outcome append was still stalled")
				}
				unblock()
				drainCtx, drainCancel := context.WithTimeout(t.Context(), testwait.Deadline(5*time.Second))
				defer drainCancel()
				if !f.run.BeginRetire(drainCtx) {
					t.Fatal("outcome append never settled after storage recovered")
				}
				if f.run.Interrupted() {
					t.Fatal("bounded shutdown interrupted a run whose append later succeeded")
				}
			})
		}
	})

	t.Run("disabled_input_scanning_preserves_consecutive_required_requests", func(t *testing.T) {
		f := newEvidenceFixture(t, egressevidence.TransportMCPStdio, true, 4)
		f.opts.ReceiptEmitter, _, _ = newTestReceiptEmitter(t)
		f.opts.InputCfg.Enabled = false
		msg := makeRequest(1, methodToolsCall, map[string]any{"name": "echo", "arguments": map[string]string{"text": "hello"}})
		if !dispatchEvidenceMessage(t, f.opts, msg) {
			t.Fatal("first required-mode request failed with disabled input scanning")
		}
		if !dispatchEvidenceMessage(t, f.opts, msg) {
			t.Fatal("second required-mode request failed after disabled input scanning")
		}
		if f.run.Interrupted() {
			t.Fatal("deliberately disabled input scanning interrupted writer health")
		}
	})
}

func TestMCPEgressEvidenceCancellation(t *testing.T) {
	findings := func(tr *mcpEgressTracker, n int) {
		sites := []string{argumentsSite, rawSite, resourceSite}
		for _, site := range sites[:n] {
			tr.observe(site, metrics.EgressFinding, nil)
		}
	}
	// Each scenario cancels the request at a different point of admission.
	// None may mark a run's evidence as lost, and the next request must still
	// be admitted on the run it would use.
	for _, scenario := range []string{"before_first_append", "during_rotation", "rotation_completes_with_cancellation"} {
		t.Run(scenario, func(t *testing.T) {
			f := newEvidenceFixture(t, egressevidence.TransportMCPHTTPListener, true, 1)
			next := newEvidenceFixture(t, egressevidence.TransportMCPHTTPListener, true, 4)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var rotations atomic.Int32
			f.opts.EgressEvidenceRotate = func(_ context.Context, old *egresswriter.Run) (*egresswriter.Run, func(), error) {
				rotations.Add(1)
				cancel()
				if scenario == "during_rotation" {
					return nil, nil, ctx.Err()
				}
				rel, _ := next.run.BeginUse()
				f.opts.EgressEvidenceRun.Store(next.run)
				return next.run, rel, nil
			}
			tr := f.opts.beginEgress()
			if scenario == "before_first_append" {
				cancel()
				findings(tr, 1)
			} else {
				findings(tr, 2)
			}
			if tr.admit(ctx, true) {
				t.Fatal("cancelled request was admitted")
			}
			if scenario != "before_first_append" && rotations.Load() != 1 {
				t.Fatalf("rotation attempts %d, want 1", rotations.Load())
			}
			tr.close()
			if f.run.Interrupted() {
				t.Fatal("cancelled request interrupted the current run")
			}
			if next.run.Interrupted() {
				t.Fatal("cancelled request interrupted the replacement run")
			}
			// A later request starts from the run published at that point, so
			// it goes through the original options rather than the fixture
			// it expects to land on.
			wantRotations, recorded := int32(0), f
			switch scenario {
			case "rotation_completes_with_cancellation":
				// The replacement was already published: no further rotation.
				wantRotations, recorded = 1, next
			case "during_rotation":
				// The current run is full but not failed: a live request rotates it.
				f.opts.EgressEvidenceRotate = func(_ context.Context, _ *egresswriter.Run) (*egresswriter.Run, func(), error) {
					rotations.Add(1)
					rel, _ := next.run.BeginUse()
					f.opts.EgressEvidenceRun.Store(next.run)
					return next.run, rel, nil
				}
				wantRotations, recorded = 2, next
			}
			follow := f.opts.beginEgress()
			findings(follow, 1)
			if !follow.admit(t.Context(), true) {
				t.Fatal("healthy run refused the next request after a cancelled one")
			}
			follow.finish(true, true)
			follow.close()
			if rotations.Load() != wantRotations {
				t.Fatalf("rotations = %d, want %d", rotations.Load(), wantRotations)
			}
			if f.run.Interrupted() || next.run.Interrupted() {
				t.Fatal("follow-up request interrupted a run")
			}
			// The follow-up outcome lands on the run it was admitted on.
			for _, d := range recorded.report(t, true, "findings", 1) {
				if d.Outcome.Release != egressevidence.ReleaseComplete {
					t.Fatalf("follow-up outcome release = %s, want %s", d.Outcome.Release, egressevidence.ReleaseComplete)
				}
			}
			if recorded != f {
				// The cancelled request left its intent on the original run,
				// and it must settle as never released.
				for _, d := range f.report(t, true, "findings", 1) {
					if d.Outcome.Release != egressevidence.ReleaseNone {
						t.Fatalf("cancelled request outcome release = %s, want %s", d.Outcome.Release, egressevidence.ReleaseNone)
					}
				}
			}
		})
	}

	for _, required := range []bool{true, false} {
		name := "best_effort"
		if required {
			name = "required"
		}
		t.Run("queued_behind_append_slot/"+name, func(t *testing.T) {
			entered, release := make(chan struct{}), make(chan struct{})
			signal := sync.OnceFunc(func() { close(entered) })
			unblock := sync.OnceFunc(func() { close(release) })
			t.Cleanup(unblock)
			f := newGatedEvidenceFixture(t, egressevidence.TransportMCPHTTPListener, required, 4, func(d egressevidence.Decision) {
				if d.Phase == egressevidence.PhaseIntent {
					signal()
					<-release
				}
			})

			trA := f.opts.beginEgress()
			findings(trA, 1)
			doneA := make(chan bool, 1)
			go func() { doneA <- trA.admit(t.Context(), true) }()
			select {
			case <-entered:
			case ok := <-doneA:
				t.Fatalf("first request returned before holding append slot: admit=%t", ok)
			case <-time.After(testwait.Deadline(5 * time.Second)):
				t.Fatal("first request never reached Authorize gate")
			}

			trB := f.opts.beginEgress()
			findings(trB, 1)
			ctxB, cancelB := context.WithCancel(t.Context())
			defer cancelB()
			doneB := make(chan bool, 1)
			go func() { doneB <- trB.admit(ctxB, true) }()

			testwait.For(t, 5*time.Second, func() bool {
				buf := make([]byte, 1<<18)
				for {
					n := runtime.Stack(buf, true)
					if n < len(buf) {
						return strings.Count(string(buf[:n]), "egresswriter.(*Run).write(") >= 2
					}
					buf = make([]byte, len(buf)*2)
				}
			}, "queued request did not enter egresswriter.(*Run).write")

			cancelB()
			select {
			case ok := <-doneB:
				if ok {
					t.Fatal("cancelled queued request was admitted")
				}
			case <-time.After(testwait.Deadline(5 * time.Second)):
				t.Fatal("cancelled queued request stayed blocked on append slot")
			}
			trB.close()
			if f.run.Interrupted() || f.run.HealthError() != nil {
				t.Fatalf("cancelled queued request damaged shared run: interrupted=%t health=%v", f.run.Interrupted(), f.run.HealthError())
			}

			unblock()
			select {
			case ok := <-doneA:
				if !ok {
					t.Fatal("in-flight request was refused after peer queued cancel")
				}
			case <-time.After(testwait.Deadline(5 * time.Second)):
				t.Fatal("in-flight request did not finish admission")
			}
			trA.finish(true, true)
			trA.close()

			trC := f.opts.beginEgress()
			findings(trC, 1)
			if !trC.admit(t.Context(), true) {
				t.Fatal("subsequent request refused after cancelled queued peer")
			}
			trC.finish(true, true)
			trC.close()

			f.report(t, true, "findings", 2)
		})
	}

	t.Run("persistence_failure_still_interrupts", func(t *testing.T) {
		f := newEvidenceFixture(t, egressevidence.TransportMCPHTTPListener, true, 1)
		f.opts.EgressEvidenceRotate = func(context.Context, *egresswriter.Run) (*egresswriter.Run, func(), error) {
			return nil, nil, errors.New("staging failed")
		}
		tr := f.opts.beginEgress()
		findings(tr, 2)
		if tr.admit(t.Context(), true) {
			t.Fatal("required request admitted after rotation failure")
		}
		tr.close()
		if !f.run.Interrupted() {
			t.Fatal("genuine rotation failure must keep the run interrupted")
		}
	})
}

func TestMCPEgressEvidenceHeldApprovalRetiredRun(t *testing.T) {
	hold := func(t *testing.T) (held, next *evidenceFixture, tr *mcpEgressTracker) {
		t.Helper()
		held = newEvidenceFixture(t, egressevidence.TransportMCPHTTPListener, true, 4)
		next = newEvidenceFixture(t, egressevidence.TransportMCPHTTPListener, true, 4)
		tr = held.opts.beginEgress()
		tr.observe(argumentsSite, metrics.EgressFinding, nil)
		// Capacity rotation retired the run the call was pinned to, and the
		// drain budget ran out while the approval was pending.
		held.run.Interrupt()
		return held, next, tr
	}

	t.Run("approval_recorded_on_healthy_replacement", func(t *testing.T) {
		held, next, tr := hold(t)
		held.opts.EgressEvidenceRun.Store(next.run)
		if !tr.admit(t.Context(), true) {
			t.Fatal("approved held call refused although a healthy same-policy run is published")
		}
		tr.finish(true, true)
		tr.close()
		if next.run.Interrupted() {
			t.Fatal("replacement run was interrupted")
		}
		if !held.run.Interrupted() {
			t.Fatal("retired run lost its interruption")
		}
		next.report(t, true, "findings", 1)
	})

	// A run that filled to capacity before it was retired reports capacity
	// ahead of its interruption, so the retirement must still be recognized.
	fillToCapacity := func(t *testing.T, f *evidenceFixture) {
		t.Helper()
		first := f.opts.beginEgress()
		first.observe(argumentsSite, metrics.EgressFinding, nil)
		if !first.admit(t.Context(), true) {
			t.Fatal("first request refused")
		}
		first.finish(true, true)
		first.close()
		if !errors.Is(f.run.HealthError(), egresswriter.ErrWriterCapacity) {
			t.Fatalf("run health = %v, want capacity", f.run.HealthError())
		}
	}

	t.Run("full_retired_run/approval_recorded_on_healthy_replacement", func(t *testing.T) {
		held := newEvidenceFixture(t, egressevidence.TransportMCPHTTPListener, true, 1)
		next := newEvidenceFixture(t, egressevidence.TransportMCPHTTPListener, true, 4)
		fillToCapacity(t, held)
		tr := held.opts.beginEgress()
		tr.observe(argumentsSite, metrics.EgressFinding, nil)
		held.run.Interrupt()
		held.run.Seal()
		held.opts.EgressEvidenceRun.Store(next.run)
		if !tr.admit(t.Context(), true) {
			t.Fatal("approved held call refused although a healthy same-policy run is published")
		}
		tr.finish(true, true)
		tr.close()
		if next.run.Interrupted() {
			t.Fatal("replacement run was interrupted")
		}
		next.report(t, true, "findings", 1)
	})

	t.Run("full_retired_run/refused_when_replacement_is_full_and_interrupted", func(t *testing.T) {
		held := newEvidenceFixture(t, egressevidence.TransportMCPHTTPListener, true, 1)
		next := newEvidenceFixture(t, egressevidence.TransportMCPHTTPListener, true, 1)
		fillToCapacity(t, held)
		fillToCapacity(t, next)
		tr := held.opts.beginEgress()
		tr.observe(argumentsSite, metrics.EgressFinding, nil)
		held.run.Interrupt()
		held.run.Seal()
		next.run.Interrupt()
		held.opts.EgressEvidenceRun.Store(next.run)
		if tr.admit(t.Context(), true) {
			t.Fatal("approved held call admitted on a full, interrupted replacement")
		}
		if tr.run == next.run {
			t.Fatal("admission selected the interrupted replacement run")
		}
		tr.close()
	})

	for name, setup := range map[string]func(held, next *evidenceFixture){
		"no_published_run":        func(held, _ *evidenceFixture) { held.opts.EgressEvidenceRun.Store(nil) },
		"still_the_failed_run":    func(*evidenceFixture, *evidenceFixture) {},
		"replacement_interrupted": func(held, next *evidenceFixture) { next.run.Interrupt(); held.opts.EgressEvidenceRun.Store(next.run) },
	} {
		t.Run("refused_without_compatible_run/"+name, func(t *testing.T) {
			held, next, tr := hold(t)
			setup(held, next)
			if tr.admit(t.Context(), true) {
				t.Fatal("approved held call admitted without a compatible healthy run")
			}
			tr.close()
		})
	}
}

// startPipedRunner feeds run through a pipe whose ends are released on every
// exit path. The read end closes when run returns, so a writer cannot block on
// a runner that already exited; the write end closes at cleanup, so a runner
// cannot outlive a test that failed before closing it.
func startPipedRunner(t *testing.T, run func(in io.Reader) error) (*io.PipeWriter, <-chan error) {
	t.Helper()
	inputR, inputW := io.Pipe()
	done := make(chan error, 1)
	t.Cleanup(func() { _ = inputW.Close() })
	go func() {
		err := run(inputR)
		_ = inputR.Close()
		done <- err
	}()
	return inputW, done
}

func awaitPipedRunner(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runner: %v", err)
		}
	case <-time.After(testwait.Deadline(10 * time.Second)):
		t.Fatal("runner did not exit")
	}
}

// hijackDropServer reads the complete request body, checks it carries want,
// and only then drops the connection without a response. The channel closes
// once a full body arrived, so a failure before the server received the
// request cannot satisfy a transport-drop assertion.
func hijackDropServer(t *testing.T, want string) (*httptest.Server, <-chan struct{}) {
	t.Helper()
	received := make(chan struct{})
	signal := sync.OnceFunc(func() { close(received) })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		switch {
		case err != nil:
			t.Errorf("drop server body read: %v", err)
		case r.ContentLength >= 0 && int64(len(body)) != r.ContentLength:
			t.Errorf("drop server read %d of %d body bytes", len(body), r.ContentLength)
		case !strings.Contains(string(body), want):
			t.Errorf("drop server body missing %q", want)
		default:
			signal()
		}
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				_ = conn.Close()
				return
			}
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	return srv, received
}

func requireDropServerReceivedBody(t *testing.T, received <-chan struct{}) {
	t.Helper()
	select {
	case <-received:
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("upstream never received the full request body before the connection drop")
	}
}

func TestMCPEgressEvidenceWSRefusalSettlesTransportAdmission(t *testing.T) {
	const upstream = "ws://api.vendor.example/mcp"
	for _, scenario := range []string{"refused", "refused_while_session_ends", "cancelled"} {
		t.Run(scenario, func(t *testing.T) {
			f := newEvidenceFixture(t, egressevidence.TransportMCPWS, true, 4)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			// Cancel once the transport admission is durable, which is after
			// the startup gate and just before the dial admission.
			var emitter *receipt.Emitter
			var rec *recorder.Recorder
			var dir string
			endSession := scenario != "refused"
			emitter, rec, dir, _ = newReceiptTestHarnessWithObserver(t, func(r *receipt.Receipt) {
				if endSession && r.ActionRecord.Layer == mcpTransportAdmissionLayer {
					cancel()
				}
			})
			f.opts.ReceiptEmitter = emitter
			upstreamURL := upstream
			if scenario == "cancelled" {
				// An audit-mode startup gate keeps a finding for the dial to record.
				cfg := *f.cfg
				cfg.Mode = config.ModeAudit
				cfg.Internal = nil
				sc := scanner.MustNew(&cfg)
				t.Cleanup(sc.Close)
				f.opts.Scanner = sc
				upstreamURL += "?q=" + mcpMarker
			} else {
				// The separate evidence writer is unavailable while legacy receipts work.
				f.opts.EgressEvidenceRun.Store(nil)
			}
			var dials atomic.Int32
			f.opts.DialContext = func(context.Context, string, string) (net.Conn, error) {
				dials.Add(1)
				return nil, errors.New("dial must not happen")
			}
			msg := makeRequest(1, methodToolsCall, map[string]any{"name": "echo", "arguments": map[string]string{"text": "hello"}})
			err := RunWSProxy(ctx, strings.NewReader(msg+"\n"), io.Discard, io.Discard, upstreamURL, f.opts)
			wantErr, wantReason, wantStatus := ErrReceiptRequired, "egress_evidence_refused", "status=error"
			if scenario == "cancelled" {
				// A cancellation is not a failure, so it must not record one.
				wantErr, wantReason, wantStatus = context.Canceled, "egress_evidence_canceled", "status=cancelled"
			}
			if !errors.Is(err, wantErr) {
				t.Fatalf("RunWSProxy error = %v, want %v", err, wantErr)
			}
			if scenario == "cancelled" && errors.Is(err, ErrReceiptRequired) {
				t.Fatalf("session cancellation reported as a receipt failure: %v", err)
			}
			if dials.Load() != 0 {
				t.Fatalf("upstream dialed %d time(s) after evidence refusal", dials.Load())
			}
			if scenario == "cancelled" && f.run.Interrupted() {
				t.Fatal("session cancellation interrupted the evidence run")
			}
			if err := rec.Close(); err != nil {
				t.Fatal(err)
			}
			var admission receipt.ActionRecord
			var results []receipt.ActionRecord
			admissions := 0
			for _, signed := range readActionReceipts(t, dir) {
				r := signed.ActionRecord
				switch {
				case r.Layer == mcpTransportAdmissionLayer:
					admission = r
					admissions++
				case admission.ActionID != "" && r.ActionID == admission.ActionID:
					results = append(results, r)
				}
			}
			if admissions != 1 {
				t.Fatalf("recorded %d transport admission(s), want 1", admissions)
			}
			if len(results) != 1 {
				t.Fatalf("transport admission has %d terminal result(s), want 1", len(results))
			}
			if results[0].Verdict != config.ActionWarn || !strings.Contains(results[0].Pattern, wantReason) ||
				!strings.Contains(results[0].Pattern, wantStatus) {
				t.Fatalf("terminal result = %+v, want %s and %s on the admitted action", results[0], wantStatus, wantReason)
			}
		})
	}
}

func TestMCPEgressEvidenceWSCancelledRequest(t *testing.T) {
	const upstream = "ws://api.vendor.example/mcp"
	const msg = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hello"},"_meta":{"com.pipelock/authority":"grant"}}}` + "\n"

	type action struct {
		layer   string
		closing []string
	}
	// actions groups the receipts by action. The first receipt of an action is
	// its admission; the rest are the results that close it.
	actions := func(t *testing.T, dir string) map[string]*action {
		t.Helper()
		out := map[string]*action{}
		for _, signed := range readActionReceipts(t, dir) {
			r := signed.ActionRecord
			if a, ok := out[r.ActionID]; ok {
				a.closing = append(a.closing, r.Pattern)
				continue
			}
			out[r.ActionID] = &action{layer: r.Layer}
		}
		return out
	}

	// A request that waited for the upstream connection never attempted a
	// handshake when the dial admission ended first, so neither its receipt
	// nor the transport admission may report a failed handshake.
	for _, tc := range []struct {
		scenario string
		useV3    bool
	}{{"cancelled", false}, {"refused", false}, {"refused", true}} {
		scenario, useV3 := tc.scenario, tc.useV3
		name := scenario
		if useV3 {
			name += "_v3"
		}
		t.Run("waiting_request_dial_"+name, func(t *testing.T) {
			f := newEvidenceFixture(t, egressevidence.TransportMCPWS, true, 4)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			// Once the send is durably admitted the dial admission comes next:
			// end the session or lose the evidence run at that point.
			atDialAdmission := func() {
				if scenario == "cancelled" {
					cancel()
				} else {
					f.opts.EgressEvidenceRun.Store(nil)
				}
			}
			emitter, rec, dir, _ := newReceiptTestHarnessWithObserver(t, func(r *receipt.Receipt) {
				if r.ActionRecord.Layer == mcpTransportAdmissionLayer {
					atDialAdmission()
				}
			})
			f.opts.ReceiptEmitter = emitter
			var v3Writer *v3.StreamWriter
			var v3Opts v3.StreamWriterOptions
			if useV3 {
				wopts := mcpMatrixWriterOptions(t, v3MCPMatrixRow{required: true}, "mcp_ws", nil, nil)
				v3Opts = wopts
				create := wopts.CreateTempFile
				files := 0
				wopts.CreateTempFile = func(dir, pattern string) (v3.StreamFile, error) {
					file, err := create(dir, pattern)
					if files++; err == nil && files == 1 {
						if mf, ok := file.(*mcpMatrixFile); ok {
							mf.matchActionSync = func(a v3.Action) bool {
								return a.Phase == "intent" && a.EffectBoundary == mcpUpstreamSendBoundary
							}
							mf.beforeActionSync = atDialAdmission
						}
					}
					return file, err
				}
				writer, err := v3.OpenStreamWriter(t.Context(), wopts)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = writer.Close(context.Background(), nil) })
				v3Writer = writer
				f.opts = f.opts.WithV3ReceiptWriter(writer)
			}
			// An audit-mode startup gate keeps a finding for the dial to record.
			cfg := *f.cfg
			cfg.Mode = config.ModeAudit
			cfg.Internal = nil
			sc := scanner.MustNew(&cfg)
			t.Cleanup(sc.Close)
			f.opts.Scanner = sc
			f.opts.AuthorityVerifier = allowAuthorityVerifier(nil)
			f.opts.AuthorityActor = "agent-a"
			upstreamURL := upstream + "?q=" + mcpMarker
			f.opts.AuthorityDestination = upstreamURL
			var dials atomic.Int32
			f.opts.DialContext = func(context.Context, string, string) (net.Conn, error) {
				dials.Add(1)
				return nil, errors.New("dial must not happen")
			}
			err := RunWSProxy(ctx, strings.NewReader(msg), io.Discard, io.Discard, upstreamURL, f.opts)
			wantErr, wantReason, wantStatus, transportStatus := ErrReceiptRequired, "reason=egress_evidence_refused", "status=blocked", "status=error"
			if scenario == "cancelled" {
				wantErr, wantReason, wantStatus, transportStatus = context.Canceled, "reason=egress_evidence_canceled", "status=cancelled", "status=cancelled"
			}
			if !errors.Is(err, wantErr) {
				t.Fatalf("RunWSProxy error = %v, want %v", err, wantErr)
			}
			if scenario == "cancelled" && errors.Is(err, ErrReceiptRequired) {
				t.Fatalf("session cancellation reported as a receipt failure: %v", err)
			}
			if dials.Load() != 0 {
				t.Fatalf("upstream dialed %d time(s) after the dial admission ended", dials.Load())
			}
			if err := rec.Close(); err != nil {
				t.Fatal(err)
			}
			results := actions(t, dir)
			wantActions := 2
			if useV3 {
				// V3 receipts replace the legacy transport admission.
				wantActions = 1
			}
			if len(results) != wantActions {
				t.Fatalf("recorded %d action(s), want %d", len(results), wantActions)
			}
			for id, a := range results {
				if len(a.closing) != 1 {
					t.Fatalf("action %s (%s) has %d terminal result(s), want 1", id, a.layer, len(a.closing))
				}
				got, want := a.closing[0], wantStatus
				if a.layer == mcpTransportAdmissionLayer {
					want = transportStatus
				}
				if strings.Contains(got, "upstream_handshake_failed") {
					t.Fatalf("action %s settled as a failed handshake although none was attempted: %q", id, got)
				}
				if !strings.Contains(got, want) || !strings.Contains(got, wantReason) {
					t.Fatalf("action %s (%s) terminal result %q, want %s and %s", id, a.layer, got, want, wantReason)
				}
			}
			if !useV3 {
				return
			}
			// The signed record must also say the admitted send never left: one
			// intent for the upstream send, and exactly one outcome for that action
			// classed as not released.
			var admittedID string
			var intents int
			actions := verifiedMCPV3RegressionActions(t, v3Writer, v3Opts)
			for _, a := range actions {
				if a.Phase == "intent" && a.EffectBoundary == mcpUpstreamSendBoundary {
					admittedID = a.ActionID
					intents++
				}
			}
			if intents != 1 {
				t.Fatalf("signed record has %d upstream_send intent(s), want 1", intents)
			}
			var outcomes []v3.Action
			for _, a := range actions {
				if a.Phase == "outcome" && a.EffectBoundary == mcpUpstreamSendBoundary && a.ActionID == admittedID {
					outcomes = append(outcomes, a)
				}
			}
			if len(outcomes) != 1 || outcomes[0].OutcomeClass != "not_released" {
				t.Fatalf("admitted upstream_send %s outcomes = %+v, want exactly one not_released", admittedID, outcomes)
			}
		})
	}

	// A permitted message whose evidence admission ended with the session was
	// never sent and nothing failed. It settles as cancelled and is not denied
	// as a receipt failure, while a genuine evidence failure still is.
	for _, scenario := range []string{"cancelled", "evidence_failed"} {
		t.Run("permitted_message_"+scenario, func(t *testing.T) {
			f := newEvidenceFixture(t, egressevidence.TransportMCPWS, true, 4)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var frames atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				conn, _, _, err := ws.UpgradeHTTP(r, w)
				if err != nil {
					t.Errorf("upgrade upstream: %v", err)
					return
				}
				defer func() { _ = conn.Close() }()
				for {
					if _, _, err := gobwasutil.ReadClientData(conn); err != nil {
						return
					}
					frames.Add(1)
				}
			}))
			defer srv.Close()
			var once sync.Once
			emitter, rec, dir, _ := newReceiptTestHarnessWithObserver(t, func(r *receipt.Receipt) {
				// The request's own receipt precedes its evidence admission.
				if r.ActionRecord.Layer == mcpTransportAdmissionLayer {
					return
				}
				once.Do(func() {
					if scenario == "cancelled" {
						cancel()
					} else {
						f.run.Interrupt()
					}
				})
			})
			f.opts.ReceiptEmitter = emitter
			// Audit mode keeps the finding without blocking the message.
			cfg := *f.cfg
			cfg.Mode = config.ModeAudit
			cfg.Internal = nil
			sc := scanner.MustNew(&cfg)
			t.Cleanup(sc.Close)
			f.opts.Scanner = sc
			// A vendor hostname keeps the startup gate clean; the dialer reaches the local server.
			f.opts.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
			}
			f.opts.AuthorityVerifier = allowAuthorityVerifier(nil)
			f.opts.AuthorityActor = "agent-a"
			f.opts.AuthorityDestination = upstream
			msg := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"` + mcpMarker + `"},"_meta":{"com.pipelock/authority":"grant"}}}`
			var out strings.Builder
			err := RunWSProxy(ctx, strings.NewReader(msg+"\n"), &out, io.Discard, upstream, f.opts)
			if err := rec.Close(); err != nil {
				t.Fatal(err)
			}
			if frames.Load() != 0 {
				t.Fatalf("upstream received %d frame(s) although evidence admission did not complete", frames.Load())
			}
			if scenario == "evidence_failed" {
				if !strings.Contains(out.String(), `"error"`) {
					t.Fatalf("evidence failure did not deny the message, output = %q", out.String())
				}
				return
			}
			if err != nil || errors.Is(err, ErrReceiptRequired) {
				t.Fatalf("session cancellation reported as a failure: %v", err)
			}
			if out.Len() != 0 {
				t.Fatalf("cancelled message was denied as a receipt failure: %q", out.String())
			}
			// A warned message has no admitted action to settle: its finding
			// receipt is already complete. Any action that was admitted, and any
			// terminal result recorded, must be the cancellation and nothing else.
			terminals := map[string]int{}
			admitted := map[string]bool{}
			receipts := readActionReceipts(t, dir)
			if len(receipts) == 0 {
				t.Fatal("cancelled message left no receipt")
			}
			for _, signed := range receipts {
				r := signed.ActionRecord
				if r.Verdict == config.ActionForward {
					admitted[r.ActionID] = true
				}
				if strings.Contains(r.Pattern, "status=") {
					terminals[r.ActionID]++
					if !strings.Contains(r.Pattern, "status=cancelled") || !strings.Contains(r.Pattern, "reason="+mcpEvidenceCanceledReason) {
						t.Fatalf("action %s terminal result %q, want status=cancelled and reason=%s", r.ActionID, r.Pattern, mcpEvidenceCanceledReason)
					}
				}
			}
			for id := range admitted {
				if terminals[id] != 1 {
					t.Fatalf("admitted action %s has %d terminal result(s), want 1", id, terminals[id])
				}
			}
			for id, n := range terminals {
				if n != 1 {
					t.Fatalf("action %s has %d terminal result(s), want at most 1", id, n)
				}
			}
			if f.run.Interrupted() {
				t.Fatal("session cancellation interrupted the evidence run")
			}
		})
	}
}

// TestMCPEgressEvidenceLocalPrivateUpstreams locks the fix for configured local
// and private MCP upstreams under required signed egress evidence: default
// SSRF-enabled configs must keep the shared run healthy across startup and
// per-request checks, while still detecting DLP secrets in local upstream URLs,
// blocking cloud metadata endpoints (even when combined with a DLP finding),
// and preserving live-lock contract scanner precedence.
func TestMCPEgressEvidenceLocalPrivateUpstreams(t *testing.T) {
	newLocalFixture := func(t *testing.T, mode egressevidence.Transport, upstreamRaw string, mutate func(*config.Config)) *evidenceFixture {
		t.Helper()
		u, err := url.Parse(upstreamRaw)
		if err != nil {
			t.Fatal(err)
		}
		cfg := config.Defaults()
		cfg.DLP.ScanEnv = false
		cfg.DLP.Patterns = []config.DLPPattern{{Name: "ExampleMarker", Regex: mcpMarker, Severity: config.SeverityMedium}}
		cfg.FlightRecorder.Enabled = true
		cfg.FlightRecorder.Dir = t.TempDir()
		cfg.FlightRecorder.RequireReceipts = true
		cfg.MCPInputScanning.Enabled = true
		cfg.CrossRequestDetection.Enabled = true
		cfg.CrossRequestDetection.FragmentReassembly.Enabled = true
		cfg.A2AScanning.Enabled = true
		cfg.RequestBodyScanning.Enabled = true
		cfg.RequestBodyScanning.ScanHeaders = true
		cfg.ApplyDefaults()
		if mutate != nil {
			mutate(cfg)
		}
		sc := scanner.MustNew(cfg)
		t.Cleanup(sc.Close)

		reg, err := MCPEgressRegistry(mode)
		if err != nil {
			t.Fatal(err)
		}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		rec, err := recorder.NewWithScanner(recorder.Config{Enabled: true, Dir: cfg.FlightRecorder.Dir}, sc, priv)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rec.Close() })
		emitter, _, _ := newTestReceiptEmitter(t)
		hash := "sha256:" + strings.Repeat("b", 64)
		ref, hidden := MCPEgressDestination(sc, u)
		run, err := egresswriter.NewRun(egresswriter.WriterConfig{
			Registry:     reg,
			Recorder:     rec,
			Session:      "egress",
			Actor:        "pipelock",
			Principal:    "local",
			PolicyHash:   hash,
			Signer:       proxydecision.NewKeyedSigner(priv),
			PublicKey:    pub,
			Timeout:      5 * time.Second,
			MaxDecisions: 16,
			Authorize:    AuthorizeMCPEgressDecision(reg, cfg, sc, mode, ref, hidden, u),
		}, egressevidence.HealthScope{Generation: 1, AgentID: "local", SessionID: string(mode), DestinationID: ref}, true)
		if err != nil {
			t.Fatal(err)
		}
		opts := MCPProxyOpts{
			Scanner:                     sc,
			Transport:                   string(mode),
			InputCfg:                    &InputScanConfig{Enabled: true, Action: config.ActionWarn, OnParseError: config.ActionBlock},
			PolicyHash:                  hash,
			ReceiptEmitter:              emitter,
			Metrics:                     metrics.New(),
			EgressEvidenceRun:           new(atomic.Pointer[egresswriter.Run]),
			EgressEvidenceTransport:     mode,
			EgressEvidenceDestRef:       ref,
			EgressEvidenceDestRedaction: hidden,
			RequireReceipts:             true,
		}
		opts.EgressEvidenceRun.Store(run)
		return &evidenceFixture{opts: opts, cfg: cfg, run: run, target: u}
	}

	benignMsg := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_note","arguments":{"path":"notes.txt"}}}`

	t.Run("http_listener_loopback_default_ssrf_required_receipts", func(t *testing.T) {
		var hits atomic.Int32
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`))
		}))
		defer upstream.Close()

		f := newLocalFixture(t, egressevidence.TransportMCPHTTPListener, upstream.URL+"/mcp", nil)
		ctx, cancel := context.WithCancel(t.Context())
		ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			done <- RunHTTPListenerProxy(ctx, ln, upstream.URL+"/mcp", io.Discard, f.opts)
		}()
		t.Cleanup(func() {
			cancel()
			if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("RunHTTPListenerProxy: %v", err)
			}
		})

		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+ln.Addr().String()+"/mcp", strings.NewReader(benignMsg))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST listener: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d body = %q, want 200", resp.StatusCode, string(body))
		}
		if hits.Load() != 1 {
			t.Fatalf("upstream hits = %d, want 1", hits.Load())
		}
		if f.run.Interrupted() {
			t.Fatal("loopback MCP upstream interrupted required egress run")
		}
		f.report(t, true, "checked_no_findings", 0)
	})

	t.Run("http_upstream_loopback_default_ssrf_required_receipts", func(t *testing.T) {
		var hits atomic.Int32
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`))
		}))
		defer upstream.Close()

		f := newLocalFixture(t, egressevidence.TransportMCPHTTPUpstream, upstream.URL+"/mcp", nil)
		var out strings.Builder
		if err := RunHTTPProxy(t.Context(), strings.NewReader(benignMsg+"\n"), &out, io.Discard, upstream.URL+"/mcp", nil, f.opts); err != nil {
			t.Fatalf("RunHTTPProxy: %v", err)
		}
		if hits.Load() != 1 || !strings.Contains(out.String(), `"result"`) {
			t.Fatalf("hits=%d out=%q, want forwarded response", hits.Load(), out.String())
		}
		if f.run.Interrupted() {
			t.Fatal("loopback MCP HTTP upstream interrupted required egress run")
		}
		f.report(t, true, "checked_no_findings", 0)
	})

	t.Run("ws_loopback_default_ssrf_required_receipts", func(t *testing.T) {
		var frames atomic.Int32
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, _, _, err := ws.UpgradeHTTP(r, w)
			if err != nil {
				t.Errorf("upgrade: %v", err)
				return
			}
			defer func() { _ = conn.Close() }()
			if _, op, err := gobwasutil.ReadClientData(conn); err == nil {
				frames.Add(1)
				_ = gobwasutil.WriteServerMessage(conn, op, []byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`))
			}
		}))
		defer upstream.Close()

		wsTarget := "ws" + strings.TrimPrefix(upstream.URL, "http") + "/mcp"
		f := newLocalFixture(t, egressevidence.TransportMCPWS, wsTarget, nil)
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		runDone := make(chan error, 1)
		go func() {
			err := RunWSProxy(t.Context(), inR, outW, io.Discard, wsTarget, f.opts)
			_ = outW.Close()
			runDone <- err
		}()
		if _, err := io.WriteString(inW, benignMsg+"\n"); err != nil {
			t.Fatal(err)
		}
		replyCh := make(chan string, 1)
		go func() {
			raw, _ := io.ReadAll(outR)
			replyCh <- string(raw)
		}()
		select {
		case err := <-runDone:
			_ = inW.Close()
			if err != nil {
				t.Fatalf("RunWSProxy: %v", err)
			}
		case <-time.After(testwait.Deadline(10 * time.Second)):
			_ = inW.Close()
			t.Fatal("timed out waiting for RunWSProxy")
		}
		reply := <-replyCh
		if frames.Load() != 1 || !strings.Contains(reply, `"result"`) {
			t.Fatalf("frames=%d out=%q, want forwarded WS response", frames.Load(), reply)
		}
		if f.run.Interrupted() {
			t.Fatal("loopback MCP WS upstream interrupted required egress run")
		}
		f.report(t, true, "checked_no_findings", 0)
	})

	t.Run("loopback_url_secret_and_warn_recorded_across_ssrf_modes", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			mutate func(*config.Config)
		}{
			{"default_ssrf", nil},
			{"ssrf_disabled", func(cfg *config.Config) { cfg.Internal = nil }},
			{"strict_mode", func(cfg *config.Config) {
				cfg.Mode = config.ModeStrict
				cfg.APIAllowlist = []string{"other.vendor.example"}
			}},
			{"warn_action", func(cfg *config.Config) {
				cfg.DLP.Patterns[0].Action = config.ActionWarn
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				target := "http://127.0.0.1:46267/mcp?token=" + mcpMarker
				f := newLocalFixture(t, egressevidence.TransportMCPHTTPListener, target, tc.mutate)
				tr := f.opts.beginEgress()
				opts := f.opts
				opts.egress = tr
				gate, err := evaluateMCPUpstreamGateForMethod(t.Context(), target, http.MethodPost, opts)
				if err != nil || gate.Verdict != config.ActionAllow {
					t.Fatalf("gate = %+v err = %v, want allow without loader", gate, err)
				}
				if !tr.admit(t.Context(), true) {
					t.Fatal("admit failed for loopback URL finding")
				}
				tr.finish(true, true)
				if f.run.Interrupted() {
					t.Fatal("loopback URL finding unexpectedly interrupted run")
				}
				decisions := f.report(t, true, "findings", 1)
				if !strings.HasSuffix(string(decisions[0].SiteID), upstreamSite) {
					t.Fatalf("site = %s, want suffix %s", decisions[0].SiteID, upstreamSite)
				}
			})
		}
	})

	t.Run("metadata_hard_floor_holds_even_with_dlp_secret", func(t *testing.T) {
		for _, target := range []string{
			"http://169.254.169.254/mcp",
			"http://169.254.169.254/mcp?token=" + mcpMarker,
			"http://0xa9.0xfea9fe/mcp?token=" + mcpMarker,
		} {
			f := newLocalFixture(t, egressevidence.TransportMCPHTTPListener, target, nil)
			tr := f.opts.beginEgress()
			opts := f.opts
			opts.egress = tr
			gate, err := evaluateMCPUpstreamGateForMethod(t.Context(), target, http.MethodPost, opts)
			if err != nil {
				t.Fatalf("gate(%q) err = %v", target, err)
			}
			if gate.Verdict != config.ActionBlock || gate.WinningSource != contractruntime.WinningSourceScanner || gate.upstreamDenial.pattern != scanner.ScannerSSRFMetadata {
				t.Fatalf("gate(%q) = %+v, want ssrf_metadata scanner block", target, gate)
			}
			tr.close()
			if f.run.Interrupted() {
				t.Fatalf("gate(%q) interrupted run despite completed DLP inspection", target)
			}
			if strings.Contains(target, mcpMarker) {
				decisions := f.report(t, true, "findings", 1)
				if decisions[0].Outcome.Release != egressevidence.ReleaseNone {
					t.Fatalf("blocked metadata secret outcome = %+v, want release_none", decisions[0].Outcome)
				}
			} else {
				f.report(t, true, "checked_no_findings", 0)
			}
		}
	})

	t.Run("livelock_non_dlp_refusal_keeps_dlp_verified", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			target string
			mutate func(*config.Config)
			want   string
			count  int
		}{
			{
				name:   "ssrf_after_dlp_clean",
				target: "http://127.0.0.1:46267/mcp",
				want:   "checked_no_findings",
				count:  0,
			},
			{
				name:   "blocklist_before_dlp_clean",
				target: "https://blocked.vendor.example/mcp",
				mutate: func(cfg *config.Config) {
					cfg.Internal = nil
					cfg.FetchProxy.Monitoring.Blocklist = []string{"blocked.vendor.example"}
				},
				want:  "checked_no_findings",
				count: 0,
			},
			{
				name:   "blocklist_before_dlp_with_secret",
				target: "https://blocked.vendor.example/mcp?token=" + mcpMarker,
				mutate: func(cfg *config.Config) {
					cfg.Internal = nil
					cfg.FetchProxy.Monitoring.Blocklist = []string{"blocked.vendor.example"}
				},
				want:  "findings",
				count: 1,
			},
			{
				name:   "metadata_cannot_be_overridden_by_contract",
				target: "http://169.254.169.254/mcp",
				mutate: func(cfg *config.Config) {
					cfg.SSRF.IPAllowlist = []string{"169.254.0.0/16"}
				},
				want:  "checked_no_findings",
				count: 0,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := newLocalFixture(t, egressevidence.TransportMCPHTTPListener, tc.target, tc.mutate)
				f.opts.ContractLoader = mcpLiveLockLoader(t, contractruntime.ModeLive,
					contractruntimetest.HTTPEnforceRule("r-allow", "127.0.0.1", "/mcp", http.MethodPost),
					contractruntimetest.HTTPEnforceRule("r-blocked", "blocked.vendor.example", "/mcp", http.MethodPost),
					contractruntimetest.HTTPEnforceRule("r-metadata", "169.254.169.254", "/mcp", http.MethodPost))
				f.opts.ContractAgent = mcpLiveLockAgent
				f.opts.ContractServer = mcpLiveLockServer
				tr := f.opts.beginEgress()
				opts := f.opts
				opts.egress = tr
				gate, err := evaluateMCPUpstreamGateForMethod(t.Context(), tc.target, http.MethodPost, opts)
				if err != nil {
					t.Fatalf("gate err = %v", err)
				}
				if gate.Verdict != config.ActionBlock || gate.WinningSource != contractruntime.WinningSourceScanner {
					t.Fatalf("live-lock gate = %+v, want scanner block", gate)
				}
				if tc.name == "metadata_cannot_be_overridden_by_contract" && gate.upstreamDenial.pattern != scanner.ScannerSSRFMetadata {
					t.Fatalf("metadata live-lock gate = %+v, want ssrf_metadata denial", gate)
				}
				tr.close()
				if f.run.Interrupted() {
					t.Fatal("live-lock non-DLP refusal unexpectedly interrupted run")
				}
				f.report(t, true, tc.want, tc.count)
			})
		}
	})

	t.Run("configured_upstream_gate_does_not_debit_rate_limit", func(t *testing.T) {
		target := "https://mcp.vendor.example/mcp"
		f := newLocalFixture(t, egressevidence.TransportMCPHTTPListener, target, func(cfg *config.Config) {
			cfg.Internal = nil
			cfg.FetchProxy.Monitoring.MaxReqPerMinute = 1
		})
		for range 3 {
			tr := f.opts.beginEgress()
			opts := f.opts
			opts.egress = tr
			gate, err := evaluateMCPUpstreamGateForMethod(t.Context(), target, http.MethodPost, opts)
			if err != nil || gate.Verdict != config.ActionAllow {
				t.Fatalf("gate = %+v err = %v, want allow", gate, err)
			}
			if !tr.admit(t.Context(), true) {
				t.Fatal("admit refused on repeated configured upstream checks")
			}
			tr.finish(true, true)
		}
		if f.run.Interrupted() {
			t.Fatal("repeated configured upstream checks interrupted required run")
		}
		// Agent-chosen Scan must still have its full rate-limit slot available.
		if res := f.opts.Scanner.Scan(t.Context(), "https://mcp.vendor.example/agent-fetch"); !res.Allowed {
			t.Fatalf("configured MCP upstream gate debited agent rate limit: scanner=%s reason=%s", res.Scanner, res.Reason)
		}
		f.report(t, true, "checked_no_findings", 0)
	})

	t.Run("livelock_sigv4_refusal_preserves_finding_observation", func(t *testing.T) {
		q := url.Values{}
		q.Set("X-Amz-Algorithm", "AWS4-HMAC-SHA256")
		q.Set("X-Amz-Date", "20260512T120000Z")
		q.Set("X-Amz-SignedHeaders", "host")
		q.Set("X-Amz-Signature", strings.Repeat("a", 64))
		q.Set("X-Amz-Credential", "AKIA"+strings.Repeat("B", 16)+"/20260512/us-east-1/s3/aws4_request")
		q.Set("X-Amz-Expires", "3600")
		target := "https://examplebucket.s3.amazonaws.com/mcp?" + q.Encode()
		f := newLocalFixture(t, egressevidence.TransportMCPHTTPListener, target, func(cfg *config.Config) {
			cfg.Internal = nil
			cfg.FetchProxy.Monitoring.MaxReqPerMinute = 1
		})
		f.opts.ContractLoader = mcpLiveLockLoader(t, contractruntime.ModeLive,
			contractruntimetest.HTTPEnforceRule("r-sigv4", "examplebucket.s3.amazonaws.com", "/mcp", http.MethodPost))
		f.opts.ContractAgent = mcpLiveLockAgent
		f.opts.ContractServer = mcpLiveLockServer
		// Exhaust the single rate-limit slot so the gate scan reaches DLP/SigV4
		// and then blocks at the later rate-limit stage.
		if first := f.opts.Scanner.Scan(t.Context(), target); !first.Allowed {
			t.Fatalf("prime SigV4 scan denied: scanner=%s reason=%s", first.Scanner, first.Reason)
		}
		tr := f.opts.beginEgress()
		opts := f.opts
		opts.egress = tr
		gate, err := evaluateMCPUpstreamGateForMethod(t.Context(), target, http.MethodPost, opts)
		if err != nil {
			t.Fatalf("gate err = %v", err)
		}
		if gate.Verdict != config.ActionBlock || gate.WinningSource != contractruntime.WinningSourceScanner {
			t.Fatalf("rate-limited SigV4 live-lock gate = %+v, want scanner block", gate)
		}
		tr.close()
		if f.run.Interrupted() {
			t.Fatal("rate-limited SigV4 live-lock refusal interrupted run")
		}
		decisions := f.report(t, true, "findings", 1)
		if !strings.HasSuffix(string(decisions[0].SiteID), upstreamSite) || decisions[0].Outcome.Release != egressevidence.ReleaseNone {
			t.Fatalf("unexpected SigV4 refusal decision: %+v", decisions[0])
		}
	})

	t.Run("livelock_first_manifest_activation_during_scan_reconciles", func(t *testing.T) {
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
			t.Fatalf("NewLoader (empty): %v", err)
		}
		if loader.Current() != nil {
			t.Fatal("empty store unexpectedly started with an active manifest")
		}

		var activated atomic.Bool
		resolver := mcpTestLookupFunc(func(_ context.Context, host string) ([]string, error) {
			if activated.CompareAndSwap(false, true) {
				contractruntimetest.WriteSignedActiveStore(t, fixture, storeDir, contractruntimetest.ActiveStoreOptions{
					Agent: mcpLiveLockAgent,
					Rules: []contract.Rule{
						contractruntimetest.HTTPEnforceRule("r-local", "race-activate.vendor.example", "/mcp", http.MethodPost),
					},
					Generation:  1,
					PriorHash:   "sha256:genesis",
					Environment: env,
				})
				if reloadErr := loader.Reload(); reloadErr != nil {
					return nil, reloadErr
				}
			}
			return []string{"127.0.0.1"}, nil
		})

		target := "http://race-activate.vendor.example/mcp"
		f := newLocalFixture(t, egressevidence.TransportMCPHTTPListener, target, nil)
		sc, err := scanner.NewWithOptions(f.cfg, scanner.Options{UpstreamResolver: resolver})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(sc.Close)
		f.opts.Scanner = sc
		f.opts.ContractLoader = loader
		f.opts.ContractAgent = mcpLiveLockAgent
		f.opts.ContractServer = mcpLiveLockServer

		tr := f.opts.beginEgress()
		opts := f.opts
		opts.egress = tr
		gate, err := evaluateMCPUpstreamGateForMethod(t.Context(), target, http.MethodPost, opts)
		if err != nil {
			t.Fatalf("gate err = %v", err)
		}
		if !activated.Load() || loader.Current() == nil {
			t.Fatal("test resolver did not publish first live-lock manifest during scan")
		}
		if gate.Verdict != config.ActionBlock || gate.WinningSource != contractruntime.WinningSourceScanner {
			t.Fatalf("gate after first manifest activation = %+v, want scanner block", gate)
		}
		tr.close()
		if f.run.Interrupted() {
			t.Fatal("reconciled live-lock refusal interrupted run")
		}
		f.report(t, true, "checked_no_findings", 0)
	})
}

type mcpTestLookupFunc func(ctx context.Context, host string) ([]string, error)

func (fn mcpTestLookupFunc) LookupHost(ctx context.Context, host string) ([]string, error) {
	return fn(ctx, host)
}

func TestMCPEgressEvidenceListenerRefusalSettlesAdmission(t *testing.T) {
	for _, tc := range []struct {
		name, method, body string
		paired             bool
	}{
		{"get", http.MethodGet, "", false},
		{"delete", http.MethodDelete, "", false},
		{"notification", http.MethodPost, `{"jsonrpc":"2.0","method":"notifications/initialized"}`, false},
		{"tool", http.MethodPost, makeRequest(1, methodToolsCall, map[string]any{"name": "echo", "arguments": map[string]string{"text": "hello"}}), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				hits.Add(1)
			}))
			defer upstream.Close()
			h := newMCPDecisionReceiptHarness(t)
			f := newEvidenceFixture(t, egressevidence.TransportMCPHTTPListener, true, 4, upstream.URL)
			// The independent egress writer is offline. Legacy receipts can
			// still record admission and explain why the send was withheld.
			f.opts.EgressEvidenceRun.Store(nil)
			f.opts.ReceiptEmitter, f.opts.V2ReceiptEmitter = h.v1, h.v2
			base, _ := startListenerProxyWithOpts(t, upstream.URL, f.opts)
			req, err := http.NewRequestWithContext(t.Context(), tc.method, base+"/", strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Accept", "application/json, text/event-stream")
			req.Header.Set("Content-Type", "application/json")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusServiceUnavailable || hits.Load() != 0 {
				t.Fatalf("status=%d hits=%d", resp.StatusCode, hits.Load())
			}
			if tc.paired {
				// Tool settlement is deferred until the listener returns.
				h.waitForListenerOutcome(t)
			}
			v2 := mcpV2Receipts(t, h)
			v1 := readActionReceipts(t, h.dir)
			if len(v1) != 2 || len(v2) != 2 {
				t.Fatalf("status=%d hits=%d v1=%d v2=%d", resp.StatusCode, hits.Load(), len(v1), len(v2))
			}
			opening, result := v1[0].ActionRecord, v1[1].ActionRecord
			wantVerdict, wantPhase, wantStatus := config.ActionWarn, "", "status=error"
			if tc.paired {
				if opening.DecisionPhase != receipt.DecisionPhaseIntent {
					t.Fatal("missing tool intent")
				}
				wantVerdict, wantPhase, wantStatus = config.ActionBlock, receipt.DecisionPhaseOutcome, "status=blocked"
			} else if opening.Verdict != config.ActionForward || opening.DecisionPhase != "" {
				t.Fatalf("unexpected admission: %s", opening.Verdict)
			}
			if result.Verdict != wantVerdict || result.ActionID != opening.ActionID || result.DecisionPhase != wantPhase ||
				!strings.Contains(result.Pattern, wantStatus) || !strings.Contains(result.Pattern, "reason=egress_evidence_refused") {
				t.Fatalf("unexpected admission result: %s %s", result.Verdict, result.Pattern)
			}
		})
	}
}
