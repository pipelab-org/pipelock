// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/contract/egresswriter"
	"github.com/luckyPipewrench/pipelock/internal/contract/proxydecision"
	"github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/redact"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func wsTestIntent(site egressevidence.Site) egressevidence.Decision {
	return egressevidence.Decision{
		Version: egressevidence.ContractVersion, ActionID: receiptcontent.NewGeneratedID().String(), DecisionID: receiptcontent.NewGeneratedID().String(),
		SiteID: site.ID, Plane: site.Plane, Transport: site.Transport, Location: site.Location, View: site.View, Boundary: site.Boundary,
		DestinationKind: egressevidence.DestinationNetwork, DestinationRef: "api.vendor.example",
		Phase: egressevidence.PhaseIntent, PatternClass: egressevidence.PatternConfigured, RuleID: "dlp.marker",
		Authorization:      egressevidence.Authorization{Kind: egressevidence.AuthorizationNone},
		FindingDisposition: egressevidence.FindingBlock, PlannedByteForm: egressevidence.ByteFormNone,
		PersistencePolicy: egressevidence.PersistenceBestEffort,
	}
}

func TestWebSocketEgressEvidenceRegistry(t *testing.T) {
	reg, err := WebSocketEgressRegistry()
	if err != nil {
		t.Fatal(err)
	}
	if len(reg.All()) != 10 {
		t.Fatalf("sites = %v", reg.All())
	}
	for _, site := range reg.All() {
		if err := wsTestIntent(site).ValidateAt(reg); err != nil {
			t.Errorf("%s: %v", site.ID, err)
		}
	}
}

const wsMarker = "BENIGN_EGRESS_MARKER"

type wsEvidenceFixture struct {
	p                  *Proxy
	addr, backend, dir string
	ptr                atomic.Pointer[egresswriter.Run]
	cfg                egresswriter.WriterConfig
	stop               func()
}

func newWSEvidenceFixture(t *testing.T, configure func(*config.Config)) *wsEvidenceFixture {
	t.Helper()
	f := &wsEvidenceFixture{dir: t.TempDir()}
	var stopBackend func()
	f.backend, stopBackend = wsEchoServer(t)
	t.Cleanup(stopBackend)
	f.addr, f.p, f.stop = setupWSProxyDefaultWithProxy(t, func(cfg *config.Config) {
		// The helper's five-second idle timer can cut off a slow echo before
		// dial's ten-second deadline. Use the normal relay idle timeout.
		cfg.WebSocketProxy.IdleTimeoutSeconds = config.Defaults().WebSocketProxy.IdleTimeoutSeconds
		cfg.DLP.ScanEnv = false
		cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: "Marker", Regex: wsMarker, Severity: config.SeverityMedium}, audienceReceiptTestPattern("api.vendor.example"))
		cfg.RequestBodyScanning.Enabled = false
		cfg.RequestBodyScanning.Action = config.ActionBlock
		cfg.CrossRequestDetection.Enabled = false
		if configure != nil {
			configure(cfg)
		}
	})
	cfg := f.p.CurrentConfig()
	if cfg.FlightRecorder.RequireReceipts {
		f.p.receiptEmitterPtr.Store(newReceiptProxyHelper(t).emitter)
	}
	sc := f.p.ScannerPtr().Load()
	t.Cleanup(f.stop)
	reg, err := WebSocketEgressRegistry()
	if err != nil {
		t.Fatal(err)
	}
	f.cfg = egresswriter.WriterConfig{Registry: reg, Principal: "local", Actor: "pipelock", PolicyHash: cfg.CanonicalPolicyHash(), Timeout: time.Minute, MaxDecisions: 100, Authorize: AuthorizeWebSocketEgressDecision(reg, cfg, sc)}
	f.p.SetWSEgressEvidenceRun(&f.ptr)
	return f
}

func (f *wsEvidenceFixture) start(t *testing.T, id string) *egresswriter.Run {
	t.Helper()
	return f.startWithRequired(t, id, f.p.CurrentConfig().FlightRecorder.RequireReceipts)
}

func (f *wsEvidenceFixture) startWithRequired(t *testing.T, id string, required bool) *egresswriter.Run {
	t.Helper()
	sc := f.p.ScannerPtr().Load()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := recorder.NewWithScanner(recorder.Config{Enabled: true, Dir: f.dir, Redact: true, SignCheckpoints: true}, sc, priv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close() })
	f.cfg.Signer = proxydecision.NewKeyedSigner(priv)
	f.cfg.PublicKey = pub
	f.cfg.Recorder = rec
	f.cfg.Session = id
	run, err := egresswriter.NewRun(f.cfg, egressevidence.HealthScope{Generation: 1, AgentID: "local", SessionID: "websocket", DestinationID: "ws:test"}, required)
	if err != nil {
		t.Fatal(err)
	}
	f.ptr.Store(run)
	return run
}

func (f *wsEvidenceFixture) dial(t *testing.T) net.Conn {
	t.Helper()
	c := dialWS(t, f.addr, f.backend)
	t.Cleanup(func() { _ = c.Close() })
	if err := c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return c
}

func wsEvidenceEcho(t *testing.T, c net.Conn, body string) string {
	t.Helper()
	if err := wsutil.WriteClientMessage(c, ws.OpText, []byte(body)); err != nil {
		t.Fatal(err)
	}
	reply, _, err := wsutil.ReadServerData(c)
	if err != nil {
		t.Fatal(err)
	}
	return string(reply)
}

func wsEvidenceDrain(t *testing.T, run *egresswriter.Run) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if !run.BeginRetire(ctx) {
		t.Fatal("idle connection retained the writer")
	}
}

func (f *wsEvidenceFixture) pair(t *testing.T, run *egresswriter.Run, site egressevidence.SiteID, disposition egressevidence.FindingDisposition, form egressevidence.ByteForm) string {
	t.Helper()
	wsEvidenceDrain(t, run)
	start, end := run.Seal()
	observeAllReverseSites(t, run, start, end)
	report := run.Report()
	if report.Status != "findings" || report.Observed.Decisions != 1 || report.Observed.Paired != 1 || !report.Observed.PairedAll || report.Observed.Contradictions != 0 {
		t.Fatalf("report = %+v", report)
	}
	ds := readSignedReverseDecisions(t, f.dir, run.Session())
	if len(ds) != 2 {
		t.Fatalf("decisions = %+v", ds)
	}
	release := egressevidence.ReleaseComplete
	if form == egressevidence.ByteFormNone {
		release = egressevidence.ReleaseNone
	}
	if ds[1].ValidateOutcomeOf(ds[0]) != nil || ds[0].SiteID != site || ds[0].FindingDisposition != disposition || ds[0].PlannedByteForm != form || ds[1].Outcome.Release != release || ds[1].Outcome.ByteForm != form {
		t.Fatalf("unexpected pair %+v, outcome %+v", ds, ds[1].Outcome)
	}
	return ds[0].ActionID
}

func TestWebSocketEgressEvidenceIdleAndHealth(t *testing.T) {
	f := newWSEvidenceFixture(t, nil)
	run := f.start(t, "clean")
	c := f.dial(t)
	if wsEvidenceEcho(t, c, "hello") != "hello" {
		t.Fatal("echo changed")
	}
	wsEvidenceDrain(t, run)
	start, end := run.Seal()
	if got := run.Report(); got.Status != "unverified" {
		t.Fatalf("without health = %+v", got)
	}
	observeAllReverseSites(t, run, start, end)
	if got := run.Report(); got.Status != "checked_no_findings" || got.Observed.Decisions != 0 {
		t.Fatalf("with health = %+v", got)
	}
}

func TestWebSocketEgressEvidenceBlocked(t *testing.T) {
	for _, site := range []egressevidence.SiteID{SiteWSURLTarget, SiteWSHeader, SiteWSText, SiteWSControl, SiteWSMessages, SiteWSContentOriginal, SiteWSContentNormalized} {
		t.Run(string(site), func(t *testing.T) {
			f := newWSEvidenceFixture(t, func(cfg *config.Config) {
				cfg.RequestBodyScanning.Enabled = site == SiteWSContentOriginal || site == SiteWSContentNormalized
			})
			run := f.start(t, "blocked")
			switch site {
			case SiteWSURLTarget:
				assertWSHandshakeStatus(t, f.addr, f.backend+"/"+wsMarker, http.StatusForbidden)
			case SiteWSHeader:
				resp := requestWSHandshake(t, f.addr, f.backend, http.Header{"Authorization": []string{wsMarker}})
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusForbidden {
					t.Fatalf("status %d", resp.StatusCode)
				}
			default:
				c := f.dial(t)
				op := ws.OpText
				msg := wsMarker
				if site == SiteWSContentNormalized {
					msg = base64.StdEncoding.EncodeToString([]byte(wsMarker))
				}
				if site == SiteWSControl {
					op = ws.OpPing
				}
				if site == SiteWSMessages {
					if wsEvidenceEcho(t, c, wsMarker[:8]) != wsMarker[:8] {
						t.Fatal("first message refused")
					}
					msg = wsMarker[8:]
				}
				if err := wsutil.WriteClientMessage(c, op, []byte(msg)); err != nil {
					t.Fatal(err)
				}
				frame, err := ws.ReadFrame(c)
				if err != nil || frame.Header.OpCode != ws.OpClose {
					t.Fatalf("expected close, got %v, %v", frame.Header, err)
				}
			}
			f.stop()
			f.pair(t, run, site, egressevidence.FindingBlock, egressevidence.ByteFormNone)
		})
	}
}

func TestWebSocketEgressEvidenceWarnRotate(t *testing.T) {
	f := newWSEvidenceFixture(t, func(cfg *config.Config) { cfg.Enforce = ptrBool(false) })
	first, second := f.rotatingRuns(t)
	c := f.dial(t)
	for range 2 {
		if wsEvidenceEcho(t, c, wsMarker) != wsMarker {
			t.Fatal("warning changed payload")
		}
	}
	a := f.pair(t, first, SiteWSText, egressevidence.FindingObserve, egressevidence.ByteFormOriginal)
	b := f.pair(t, second, SiteWSMessages, egressevidence.FindingObserve, egressevidence.ByteFormOriginal)
	if a == b {
		t.Fatal("action ID reused across messages")
	}
}

func TestWebSocketEgressEvidenceRedacted(t *testing.T) {
	f := newWSEvidenceFixture(t, func(cfg *config.Config) {
		cfg.Enforce = ptrBool(false)
		cfg.RequestBodyScanning.Enabled = true
		cfg.RequestBodyScanning.Action = config.ActionWarn
		applyWSRedactionTestProfile(cfg)
	})
	run := f.start(t, "redacted")
	c := f.dial(t)
	secret := wsRedactionE2ESecret()
	reply := wsEvidenceEcho(t, c, `{"prompt":"use `+secret+` to deploy"}`)
	if strings.Contains(reply, secret) || !strings.Contains(reply, wsPlaceholderAnthropic) {
		t.Fatal("echo did not contain the redacted form")
	}
	f.pair(t, run, SiteWSContentPostTransform, egressevidence.FindingRedact, egressevidence.ByteFormTransformed)
}

func TestWebSocketEgressEvidenceRequiredHandshake(t *testing.T) {
	f := newWSEvidenceFixture(t, func(cfg *config.Config) { cfg.FlightRecorder.RequireReceipts = true })
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls.Add(1); w.WriteHeader(http.StatusBadRequest) }))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	assertWSHandshakeStatus(t, f.addr, addr, http.StatusServiceUnavailable)
	// This refusal carries no reason header. The listener still counts it.
	logger, logs, _ := identityAuditLogger(t)
	f.p.logger = logger
	var activity ListenerActivity
	activity.Start()
	w := httptest.NewRecorder()
	f.p.Handler().ServeHTTP(w, httptest.NewRequestWithContext(activity.WithContext(t.Context()), http.MethodGet, "/ws?url=ws://"+addr, nil))
	if got := activity.Snapshot(); w.Code != http.StatusServiceUnavailable || got.WebSockets != (DecisionCounts{Blocked: 1}) || got.LastDecision == nil {
		t.Fatalf("evidence refusal: status=%d counts=%+v last=%+v", w.Code, got.WebSockets, got.LastDecision)
	}
	requireOneBlockedLine(t, logs.String(), blockLayerReceiptEmission)
	run := f.start(t, "unavailable")
	// Trigger a terminal writer fault (closed recorder) rather than a
	// report-only interruption so required-mode handshakes fail closed with 503.
	if err := f.cfg.Recorder.Close(); err != nil {
		t.Fatal(err)
	}
	site, _ := run.Registry().Lookup(SiteWSURLTarget)
	_, _ = run.Before(t.Context(), wsTestIntent(site))
	if run.WriterHealthError() == nil {
		t.Fatal("expected terminal writer health error after closed recorder write")
	}
	assertWSHandshakeStatus(t, f.addr, addr, http.StatusServiceUnavailable)
	if calls.Load() != 0 {
		t.Fatal("upstream received a refused handshake")
	}
}

func TestWebSocketEgressEvidenceRejectedWriter(t *testing.T) {
	for _, required := range []bool{true, false} {
		name := "best_effort"
		if required {
			name = "required"
		}
		t.Run(name, func(t *testing.T) {
			f := newWSEvidenceFixture(t, func(cfg *config.Config) { cfg.Enforce = ptrBool(false); cfg.FlightRecorder.RequireReceipts = required })
			f.cfg.Authorize = func(egressevidence.Decision) bool { return false }
			run := f.start(t, name)
			if required {
				logger, logs, _ := identityAuditLogger(t)
				f.p.logger = logger
				backend, _, delivered, done := websocketBoundaryBackend(t)
				f.backend = backend
				c := f.dial(t)
				if err := wsutil.WriteClientMessage(c, ws.OpText, []byte(wsMarker)); err != nil {
					t.Fatal(err)
				}
				frame, err := ws.ReadFrame(c)
				if err != nil || frame.Header.OpCode != ws.OpClose {
					t.Fatalf("expected refusal, got %v, %v", frame.Header, err)
				}
				assertWebSocketBoundaryBackendReceivedNothing(t, delivered, done)
				requireOneBlockedLine(t, logs.String(), blockLayerReceiptEmission)
			} else if wsEvidenceEcho(t, f.dial(t), wsMarker) != wsMarker {
				t.Fatal("best effort interrupted delivery")
			}
			f.stop()
			start, end := run.Seal()
			observeAllReverseSites(t, run, start, end)
			if !run.Interrupted() || run.Report().Status != "unverified" {
				t.Fatal("rejection was not recorded")
			}
		})
	}
}

func TestAuthorizeWebSocketEgressDecision(t *testing.T) {
	cfg := config.Defaults()
	pat := audienceReceiptTestPattern("api.vendor.example")
	pat.CredentialAudienceAuthorizationOnly = true
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, pat)
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	reg, err := WebSocketEgressRegistry()
	if err != nil {
		t.Fatal(err)
	}
	authorize := AuthorizeWebSocketEgressDecision(reg, cfg, sc)
	makePermit := func(id egressevidence.SiteID) egressevidence.Decision {
		site, _ := reg.Lookup(id)
		d := wsTestIntent(site)
		d.Authorization = egressevidence.Authorization{Kind: egressevidence.AuthorizationPermit, Origin: egressevidence.PolicyOriginOperator, Ref: egressRuleID("audience." + pat.Name)}
		d.FindingDisposition = egressevidence.FindingAuthorize
		d.PlannedByteForm = egressevidence.ByteFormOriginal
		return d
	}
	d := makePermit(SiteWSHeader)
	if !authorize(d) || authorize(makePermit(SiteWSText)) {
		t.Fatal("unexpected header-only policy")
	}
	d.Authorization.Origin = egressevidence.PolicyOriginBuiltin
	if authorize(d) {
		t.Fatal("operator permit accepted as built-in")
	}
	d = makePermit(SiteWSHeader)
	d.DestinationRef = "other.vendor.example"
	if authorize(d) {
		t.Fatal("permit accepted for other host")
	}
	d.DestinationRef = ""
	d.DestinationRedaction = &egressevidence.DestinationRedaction{Reason: egressevidence.DestinationClassifiedSensitive}
	if authorize(d) {
		t.Fatal("permit accepted for redacted destination")
	}
}

func TestAuthorizeWebSocketConfiguredExemption(t *testing.T) {
	cfg := config.Defaults()
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.ScanHeaders = true
	cfg.RequestBodyScanning.DisablePatterns = []string{"BenignMarker"}
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: "BenignMarker", Regex: "BENIGN[_-]EGRESS[_-]MARKER", Severity: config.SeverityMedium})
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	reg, err := WebSocketEgressRegistry()
	if err != nil {
		t.Fatal(err)
	}
	authorize := AuthorizeWebSocketEgressDecision(reg, cfg, sc)
	site, ok := reg.Lookup(SiteWSHeader)
	if !ok {
		t.Fatal("WebSocket header site missing")
	}
	d := wsTestIntent(site)
	d.RuleID = egressRuleID("BenignMarker")
	d.FindingDisposition = egressevidence.FindingExempt
	d.PlannedByteForm = egressevidence.ByteFormOriginal
	d.Authorization = egressevidence.Authorization{Kind: egressevidence.AuthorizationExemption, Origin: egressevidence.PolicyOriginOperator, Ref: httpExemptionRef("disabled", "BenignMarker")}
	if !authorize(d) {
		t.Fatal("configured WebSocket header exemption rejected")
	}
	d.Authorization.Ref = httpExemptionRef("disabled", "OtherPattern")
	if authorize(d) {
		t.Fatal("unconfigured WebSocket exemption reference accepted")
	}
	d.Authorization.Ref = httpExemptionRef("disabled", "AWS Access ID")
	d.PatternClass = egressevidence.PatternCoreFloor
	d.RuleID = egressRuleID("AWS Access ID")
	if authorize(d) {
		t.Fatal("operator exemption for core pattern accepted")
	}
}

func TestWebSocketEgressEvidenceConfiguredExemption(t *testing.T) {
	f := newWSEvidenceFixture(t, func(cfg *config.Config) {
		cfg.RequestBodyScanning.Enabled = true
		cfg.Suppress = []config.SuppressEntry{{Rule: "Marker", Path: "*"}}
	})
	run := f.start(t, "exempt")
	c := f.dial(t)
	if got := wsEvidenceEcho(t, c, wsMarker); got != wsMarker {
		t.Fatalf("exempt frame changed: %q", got)
	}
	_ = c.Close()
	f.pair(t, run, SiteWSContentOriginal, egressevidence.FindingExempt, egressevidence.ByteFormOriginal)
	ds := readSignedReverseDecisions(t, f.dir, run.Session())
	if len(ds) != 2 || ds[0].RuleID != egressRuleID("Marker") ||
		ds[0].Authorization.Kind != egressevidence.AuthorizationExemption ||
		ds[0].Authorization.Origin != egressevidence.PolicyOriginOperator ||
		ds[0].Authorization.Ref != httpExemptionRef("suppress", "Marker") {
		t.Fatalf("unexpected WebSocket exemption decision: %+v", ds)
	}
}

func TestWebSocketEgressEvidenceCleartext(t *testing.T) {
	f := newWSEvidenceFixture(t, nil)
	run := f.start(t, "cleartext")
	target := &url.URL{Scheme: "ws", Host: "api.vendor.example"}
	tracker := f.p.newWSEgressTracker(t.Context(), f.p.CurrentConfig(), f.p.ScannerPtr().Load(), target)
	tracker.allows(SiteWSHeader, []scanner.CredentialAudienceAllow{{PatternName: audienceReceiptTestPattern(target.Host).Name, Destination: target.Host}})
	tracker.close()
	run.Seal()
	if !run.Interrupted() || run.Report().Observed.Decisions != 0 {
		t.Fatal("cleartext authorization signed")
	}
}

func TestWebSocketEgressEvidenceSession(t *testing.T) {
	for _, site := range []egressevidence.SiteID{SiteWSHandshakeSession, SiteWSFrameSession} {
		t.Run(string(site), func(t *testing.T) {
			f := newWSEvidenceFixture(t, enableJSONCrossRequestDetection)
			run := f.start(t, "session")
			if site == SiteWSHandshakeSession {
				first, second := pathSecretHalves()
				conn, err := dialWSConnToTarget(f.addr, "ws://"+f.backend+"/upload/"+first)
				if err != nil {
					t.Fatal(err)
				}
				_ = conn.Close()
				assertWSHandshakeStatus(t, f.addr, f.backend+"/upload/"+second, http.StatusForbidden)
			} else {
				first := f.dial(t)
				sendExpectEcho(t, first, wsMarker[:8])
				_ = first.Close()
				sendExpectClosed(t, f.dial(t), wsMarker[8:])
			}
			f.stop()
			f.pair(t, run, site, egressevidence.FindingBlock, egressevidence.ByteFormNone)
		})
	}
}

func TestWebSocketEgressEvidenceIncomplete(t *testing.T) {
	f := newWSEvidenceFixture(t, func(cfg *config.Config) {
		cfg.RequestBodyScanning.Enabled = true
		cfg.RequestBodyScanning.Action = config.ActionWarn
	})
	run := f.start(t, "partial")
	c := f.dial(t)
	const body = "Rar!\x1a\x07\x01\x00"
	if wsEvidenceEcho(t, c, body) != body {
		t.Fatal("partial inspection changed warn mode")
	}
	wsEvidenceDrain(t, run)
	start, end := run.Seal()
	observeAllReverseSites(t, run, start, end)
	if !run.Interrupted() || run.Report().Status != "unverified" {
		t.Fatal("partial inspection appeared complete")
	}
}

func TestWebSocketEgressEvidenceHandshakeWrite(t *testing.T) {
	f := newWSEvidenceFixture(t, func(cfg *config.Config) {
		cfg.Enforce = ptrBool(false)
		cfg.RequestBodyScanning.Action = config.ActionWarn
	})
	run := f.start(t, "upgrade")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadRequest) }))
	defer srv.Close()
	resp := requestWSHandshake(t, f.addr, strings.TrimPrefix(srv.URL, "http://"), http.Header{headerNameWSProtocol: []string{"test"}, "Authorization": []string{wsMarker}})
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("response = %d", resp.StatusCode)
	}
	f.stop()
	f.pair(t, run, SiteWSHeader, egressevidence.FindingObserve, egressevidence.ByteFormOriginal)
}

func TestWebSocketEgressEvidenceUnknownAndCanceled(t *testing.T) {
	f := newWSEvidenceFixture(t, nil)
	run := f.start(t, "unknown")
	ctx, cancel := context.WithCancel(t.Context())
	target := &url.URL{Scheme: "wss", Host: "api.vendor.example"}
	tracker := f.p.newWSEgressTracker(ctx, f.p.CurrentConfig(), f.p.ScannerPtr().Load(), target)
	tracker.allows(SiteWSHeader, []scanner.CredentialAudienceAllow{{PatternName: audienceReceiptTestPattern(target.Host).Name, Destination: target.Host}})
	cancel()
	tracker.finish(false)
	wsEvidenceDrain(t, run)
	run.Seal()
	ds := readSignedReverseDecisions(t, f.dir, run.Session())
	if !run.Interrupted() || len(ds) != 2 || ds[0].FindingDisposition != egressevidence.FindingAuthorize || ds[1].ValidateOutcomeOf(ds[0]) != nil || ds[1].Outcome.Release != egressevidence.ReleaseUnknown || ds[1].Outcome.ByteForm != egressevidence.ByteFormUnknown {
		t.Fatalf("uncertain delivery = %+v", ds)
	}
}

func TestWebSocketEgressEvidenceInboundOnly(t *testing.T) {
	f := newWSEvidenceFixture(t, nil)
	addr, stop := wsScriptedServer(t, []string{wsMarker})
	t.Cleanup(stop)
	f.backend = addr
	run := f.start(t, "inbound")
	if wsEvidenceEcho(t, f.dial(t), "hello") != wsMarker {
		t.Fatal("missing server message")
	}
	wsEvidenceDrain(t, run)
	start, end := run.Seal()
	observeAllReverseSites(t, run, start, end)
	if run.Report().Status != "checked_no_findings" {
		t.Fatal("server message counted as client egress")
	}
}

func TestWebSocketEgressEvidenceSkippedInspection(t *testing.T) {
	f := newWSEvidenceFixture(t, func(cfg *config.Config) { cfg.WebSocketProxy.ScanTextFrames = ptrBool(false) })
	run := f.start(t, "skipped")
	if wsEvidenceEcho(t, f.dial(t), wsMarker) != wsMarker {
		t.Fatal("disabled inspection changed forwarding")
	}
	wsEvidenceDrain(t, run)
	start, end := run.Seal()
	observeAllReverseSites(t, run, start, end)
	if run.Report().Status != "unverified" {
		t.Fatal("skipped inspection reported clean")
	}
}

func TestWebSocketEgressEvidencePartialRotation(t *testing.T) {
	f := newWSEvidenceFixture(t, nil)
	first, second := f.rotatingRuns(t)
	tracker := f.p.newWSEgressTracker(t.Context(), f.p.CurrentConfig(), f.p.ScannerPtr().Load(), &url.URL{Scheme: "wss", Host: "api.vendor.example"})
	tracker.finding(SiteWSContentOriginal, egressevidence.PatternConfigured, "marker", false)
	tracker.body(BodyScanResult{ScanError: "incomplete"}, false)
	tracker.finding(SiteWSText, egressevidence.PatternConfigured, "marker", false)
	tracker.finish(true)
	for _, run := range []*egresswriter.Run{first, second} {
		wsEvidenceDrain(t, run)
		start, end := run.Seal()
		observeAllReverseSites(t, run, start, end)
		if report := run.Report(); report.Status != "unverified" || report.Observed.Paired != 1 {
			t.Fatalf("partial rotation = %+v", report)
		}
	}
}

func (f *wsEvidenceFixture) rotatingRuns(t *testing.T) (*egresswriter.Run, *egresswriter.Run) {
	t.Helper()
	f.cfg.MaxDecisions = 1
	second := f.start(t, "second")
	first := f.start(t, "first")
	f.p.SetWSEgressEvidenceRotate(func(old *egresswriter.Run) (*egresswriter.Run, func(), error) {
		if old != first {
			return nil, nil, egresswriter.ErrWriterCapacity
		}
		release, ok := second.BeginUse()
		if !ok {
			return nil, nil, egresswriter.ErrWriterUnavailable
		}
		f.ptr.Store(second)
		return second, release, nil
	})
	return first, second
}

func TestAuthorizeWebSocketEgressDecisionPolicy(t *testing.T) {
	f := newWSEvidenceFixture(t, nil)
	site, _ := f.cfg.Registry.Lookup(SiteWSHeader)
	d := wsTestIntent(site)
	if AuthorizeWebSocketEgressDecision(nil, f.p.CurrentConfig(), f.p.ScannerPtr().Load())(d) {
		t.Fatal("nil registry allowed")
	}
	d.PersistencePolicy = egressevidence.PersistenceRequired
	if f.cfg.Authorize(d) {
		t.Fatal("mismatched persistence allowed")
	}
	d = wsTestIntent(site)
	d.DestinationRef = "2001:db8::1"
	if !f.cfg.Authorize(d) {
		t.Fatal("canonical IPv6 host rejected")
	}
	d.DestinationRef = "api.vendor.example"
	d.FindingDisposition = egressevidence.FindingRedact
	d.PlannedByteForm = egressevidence.ByteFormTransformed
	if f.cfg.Authorize(d) {
		t.Fatal("redaction approved while disabled")
	}
	d.FindingDisposition = egressevidence.FindingExempt
	d.Authorization = egressevidence.Authorization{Kind: egressevidence.AuthorizationExemption, Ref: "exception", Origin: egressevidence.PolicyOriginOperator}
	if f.cfg.Authorize(d) {
		t.Fatal("unresolved exemption approved")
	}
}

func TestWebSocketEgressEvidenceBuiltin(t *testing.T) {
	f := newWSEvidenceFixture(t, nil)
	run := f.start(t, "builtin")
	for _, pat := range config.CoreDLPPatterns() {
		hosts := config.BuiltInCredentialAudienceHosts(pat.Name)
		if len(hosts) == 0 || strings.Contains(hosts[0], "*") {
			continue
		}
		target := &url.URL{Scheme: "wss", Host: hosts[0]}
		tracker := f.p.newWSEgressTracker(t.Context(), f.p.CurrentConfig(), f.p.ScannerPtr().Load(), target)
		tracker.allows(SiteWSHeader, []scanner.CredentialAudienceAllow{{PatternName: pat.Name, Destination: target.Host}})
		tracker.finish(true)
		f.pair(t, run, SiteWSHeader, egressevidence.FindingAuthorize, egressevidence.ByteFormOriginal)
		d := readSignedReverseDecisions(t, f.dir, run.Session())[0]
		if d.Authorization.Origin != egressevidence.PolicyOriginBuiltin || d.PatternClass != egressevidence.PatternCoreFloor {
			t.Fatal("lost built-in provenance")
		}
		d.Authorization.Origin = egressevidence.PolicyOriginOperator
		if f.cfg.Authorize(d) {
			t.Fatal("built-in promoted to operator permit")
		}
		return
	}
	t.Fatal("missing built-in audience fixture")
}

func TestWebSocketEgressEvidenceUnavailableSite(t *testing.T) {
	f := newWSEvidenceFixture(t, func(cfg *config.Config) { cfg.FlightRecorder.RequireReceipts = true })
	reg, err := ReverseProxyEgressRegistry()
	if err != nil {
		t.Fatal(err)
	}
	f.cfg.Registry = reg
	run := f.start(t, "wrongregistry")
	tracker := f.p.newWSEgressTracker(t.Context(), f.p.CurrentConfig(), f.p.ScannerPtr().Load(), &url.URL{Scheme: "wss", Host: "api.vendor.example"})
	tracker.urlResult(scanner.Result{Scanner: scanner.ScannerCoreDLP, WarnMatches: []scanner.WarnMatch{{PatternName: "marker"}}}, true)
	tracker.close()
	if !tracker.refused() || !run.Interrupted() {
		t.Fatal("missing classification site did not fail closed")
	}
}

func TestWebSocketEgressEvidenceRefusedRotation(t *testing.T) {
	f := newWSEvidenceFixture(t, func(cfg *config.Config) { cfg.FlightRecorder.RequireReceipts = true })
	f.cfg.MaxDecisions = 1
	run := f.start(t, "rotate")
	f.p.SetWSEgressEvidenceRotate(func(old *egresswriter.Run) (*egresswriter.Run, func(), error) {
		release, _ := old.BeginUse()
		return old, release, nil
	})
	tracker := f.p.newWSEgressTracker(t.Context(), f.p.CurrentConfig(), f.p.ScannerPtr().Load(), &url.URL{Scheme: "wss", Host: "api.vendor.example"})
	tracker.session(SiteWSFrameSession, ceeResult{FragmentHit: true})
	tracker.finding(SiteWSText, egressevidence.PatternConfigured, "marker", false)
	tracker.close()
	wsEvidenceDrain(t, run)
	run.Seal()
	if !tracker.refused() || !run.Interrupted() {
		t.Fatal("failed rotation did not refuse required send")
	}
	ds := readSignedReverseDecisions(t, f.dir, run.Session())
	if len(ds) != 2 || ds[1].ValidateOutcomeOf(ds[0]) != nil || ds[1].Outcome.Release != egressevidence.ReleaseNone {
		t.Fatalf("pending intent left unsettled: %+v", ds)
	}
}

func TestWebSocketEgressEvidenceInspectionLimits(t *testing.T) {
	f := newWSEvidenceFixture(t, nil)
	for _, kind := range []string{"text", "matches", "session", "url"} {
		run := f.start(t, kind)
		tracker := f.p.newWSEgressTracker(t.Context(), f.p.CurrentConfig(), f.p.ScannerPtr().Load(), &url.URL{Scheme: "wss", Host: "api.vendor.example"})
		switch kind {
		case "text":
			tracker.text(scanner.TextDLPResult{Incomplete: true})
		case "matches":
			tracker.matches(SiteWSText, []scanner.TextDLPMatch{{PatternName: scanner.UninspectableEncodedContentPattern}}, false)
		case "session":
			tracker.session(SiteWSFrameSession, ceeResult{FragmentHit: true, BlockKind: ceeBlockKindInspectionDepth})
		case "url":
			tracker.urlResult(scanner.Result{Scanner: scanner.ScannerRateLimit}, false)
		}
		tracker.finish(true)
		run.Seal()
		if !run.Interrupted() || run.Report().Observed.Decisions != 0 {
			t.Fatalf("%s limit classified as a completed scan", kind)
		}
	}
}

func TestWebSocketEgressEvidenceReviewRegressions(t *testing.T) {
	t.Run("authorize_rejects_redaction_on_non_content_sites", func(t *testing.T) {
		f := newWSEvidenceFixture(t, func(cfg *config.Config) {
			cfg.RequestBodyScanning.Enabled = true
			cfg.RequestBodyScanning.Action = config.ActionRedact
		})
		for _, id := range []egressevidence.SiteID{SiteWSHeader, SiteWSControl, SiteWSURLTarget} {
			site, _ := f.cfg.Registry.Lookup(id)
			d := wsTestIntent(site)
			d.FindingDisposition = egressevidence.FindingRedact
			d.PlannedByteForm = egressevidence.ByteFormTransformed
			if f.cfg.Authorize(d) {
				t.Fatalf("site %s allowed FindingRedact", id)
			}
			d.FindingDisposition = egressevidence.FindingObserve
			if f.cfg.Authorize(d) {
				t.Fatalf("site %s allowed transformed FindingObserve", id)
			}
		}
		postSite, _ := f.cfg.Registry.Lookup(SiteWSContentPostTransform)
		d := wsTestIntent(postSite)
		d.FindingDisposition = egressevidence.FindingRedact
		d.PlannedByteForm = egressevidence.ByteFormTransformed
		if !f.cfg.Authorize(d) {
			t.Fatal("post-transform site rejected FindingRedact")
		}
	})

	t.Run("core_floor_preserved_when_configured_match_precedes_it", func(t *testing.T) {
		f := newWSEvidenceFixture(t, nil)
		run := f.start(t, "core-floor-order")
		tracker := f.p.newWSEgressTracker(t.Context(), f.p.CurrentConfig(), f.p.ScannerPtr().Load(), &url.URL{Scheme: "wss", Host: "api.vendor.example"})
		tracker.matches(SiteWSText, []scanner.TextDLPMatch{
			{PatternName: "Marker", Severity: config.SeverityMedium},
			{PatternName: "AWS Access ID", Severity: config.SeverityCritical},
		}, true)
		tracker.close()
		wsEvidenceDrain(t, run)
		run.Seal()
		ds := readSignedReverseDecisions(t, f.dir, run.Session())
		if len(ds) != 2 || ds[0].PatternClass != egressevidence.PatternCoreFloor {
			t.Fatalf("expected core_floor pattern class, got %+v", ds)
		}
	})

	t.Run("partial_redaction_warn_records_both_redact_and_residual_observe", func(t *testing.T) {
		f := newWSEvidenceFixture(t, func(cfg *config.Config) {
			cfg.RequestBodyScanning.Enabled = true
			cfg.RequestBodyScanning.Action = config.ActionRedact
		})
		run := f.start(t, "partial-redact-warn")
		tracker := f.p.newWSEgressTracker(t.Context(), f.p.CurrentConfig(), f.p.ScannerPtr().Load(), &url.URL{Scheme: "wss", Host: "api.vendor.example"})
		tracker.body(BodyScanResult{
			Clean:           false,
			RedactedDLPOnly: false,
			RedactionReport: &redact.Report{Applied: true, TotalRedactions: 1},
			DLPMatches:      []scanner.TextDLPMatch{{PatternName: "Marker", Severity: config.SeverityMedium}},
		}, false)
		tracker.finish(true)
		wsEvidenceDrain(t, run)
		start, end := run.Seal()
		observeAllReverseSites(t, run, start, end)
		ds := readSignedReverseDecisions(t, f.dir, run.Session())
		if len(ds) != 4 {
			t.Fatalf("expected redact + residual observe pairs (4 records), got %d: %+v", len(ds), ds)
		}
		if ds[0].SiteID != SiteWSContentPostTransform || ds[0].FindingDisposition != egressevidence.FindingRedact || ds[0].PlannedByteForm != egressevidence.ByteFormTransformed {
			t.Fatalf("unexpected redact intent: %+v", ds[0])
		}
		if ds[1].SiteID != SiteWSContentOriginal || ds[1].FindingDisposition != egressevidence.FindingObserve || ds[1].PlannedByteForm != egressevidence.ByteFormTransformed {
			t.Fatalf("unexpected residual observe intent: %+v", ds[1])
		}
	})

	t.Run("canceled_header_scan_marks_run_unverified", func(t *testing.T) {
		f := newWSEvidenceFixture(t, nil)
		run := f.start(t, "canceled-headers")
		ctx, cancel := context.WithCancel(t.Context())
		tracker := f.p.newWSEgressTracker(ctx, f.p.CurrentConfig(), f.p.ScannerPtr().Load(), &url.URL{Scheme: "wss", Host: "api.vendor.example"})
		ctx = context.WithValue(ctx, wsEgressKey{}, tracker)
		cancel()
		_, _, _, _, _, err := f.p.dlpScanWSHeaders(ctx, http.Header{}, f.p.ScannerPtr().Load(), f.p.CurrentConfig(), "wss://api.vendor.example/", audit.LogContext{})
		tracker.close()
		if err == nil {
			t.Fatal("expected incomplete error for canceled header scan")
		}
		wsEvidenceDrain(t, run)
		start, end := run.Seal()
		observeAllReverseSites(t, run, start, end)
		if !run.Interrupted() || run.Report().Status != "unverified" {
			t.Fatalf("canceled header scan left run verified: %+v", run.Report())
		}
	})

	t.Run("invalid_gateway_frame_marks_run_unverified", func(t *testing.T) {
		f := newWSEvidenceFixture(t, nil)
		run := f.start(t, "invalid-gateway")
		clientA, clientB := net.Pipe()
		upstreamA, upstreamB := net.Pipe()
		t.Cleanup(func() {
			_ = clientA.Close()
			_ = clientB.Close()
			_ = upstreamA.Close()
			_ = upstreamB.Close()
		})
		go func() { _, _ = ws.ReadFrame(clientB) }()
		go func() { _, _ = ws.ReadFrame(upstreamB) }()
		target, _ := url.Parse("wss://gateway.discord.gg/")
		relay := &wsRelay{
			proxy:        f.p,
			cfg:          f.p.CurrentConfig(),
			scanner:      f.p.ScannerPtr().Load(),
			clientConn:   clientA,
			upstreamConn: upstreamA,
			targetURL:    target.String(),
			egressTarget: target,
			egress:       f.p.newWSEgressTracker(t.Context(), f.p.CurrentConfig(), f.p.ScannerPtr().Load(), target),
		}
		blocked := relay.scanClientTextWithCardView(t.Context(), audit.NewNop(), []byte("{not-json"), []byte("{not-json"))
		relay.egress.close()
		if !blocked {
			t.Fatal("expected invalid gateway frame to block")
		}
		wsEvidenceDrain(t, run)
		start, end := run.Seal()
		observeAllReverseSites(t, run, start, end)
		if !run.Interrupted() || run.Report().Status != "unverified" {
			t.Fatalf("invalid gateway frame left run verified: %+v", run.Report())
		}
	})

	t.Run("nil_tracker_recordIncompleteInspection_does_not_panic", func(t *testing.T) {
		var nilTracker *wsEgressTracker
		nilTracker.recordIncompleteInspection()
	})

	t.Run("reload_to_required_refuses_stale_socket_without_interrupting_new_run", func(t *testing.T) {
		f := newWSEvidenceFixture(t, func(cfg *config.Config) {
			cfg.FlightRecorder.RequireReceipts = false
		})
		backend, delivered, done := wsEvidenceEchoCaptureBackend(t)
		f.backend = backend
		oldRun := f.start(t, "pre-reload")
		c := f.dial(t)
		if wsEvidenceEcho(t, c, "before-reload") != "before-reload" {
			t.Fatal("initial echo failed")
		}
		wsEvidenceDrain(t, oldRun)

		// Reload the proxy to require_receipts=true and swap in a fresh required run.
		newCfg := config.Defaults()
		newCfg.Internal = nil
		newCfg.DLP.ScanEnv = false
		newCfg.WebSocketProxy.Enabled = true
		newCfg.FlightRecorder.RequireReceipts = true
		newSc := scanner.MustNew(newCfg)
		t.Cleanup(newSc.Close)
		f.p.cfgPtr.Store(newCfg)
		f.p.scannerPtr.Store(newSc)

		reg, err := WebSocketEgressRegistry()
		if err != nil {
			t.Fatal(err)
		}
		f.cfg.PolicyHash = newCfg.CanonicalPolicyHash()
		f.cfg.Authorize = AuthorizeWebSocketEgressDecision(reg, newCfg, newSc)
		newRun := f.start(t, "post-reload-required")

		// The pre-reload open socket holds the old config; its next frame must
		// fail closed without forwarding and without poisoning newRun.
		if err := wsutil.WriteClientMessage(c, ws.OpText, []byte("after-reload")); err != nil {
			t.Fatal(err)
		}
		frame, err := ws.ReadFrame(c)
		if err != nil || frame.Header.OpCode != ws.OpClose {
			t.Fatalf("expected close on stale socket after required reload, got %v, %v", frame.Header, err)
		}
		assertWSEvidenceDeliveredExact(t, delivered, done, []string{"before-reload"})
		if newRun.Interrupted() {
			t.Fatal("stale pre-reload socket interrupted healthy post-reload required run")
		}
	})

	t.Run("reload_publication_in_progress_refuses_stale_socket_without_interrupting_new_run", func(t *testing.T) {
		f := newWSEvidenceFixture(t, func(cfg *config.Config) {
			cfg.FlightRecorder.RequireReceipts = false
		})
		backend, delivered, done := wsEvidenceEchoCaptureBackend(t)
		f.backend = backend
		oldRun := f.start(t, "pre-reload-pub")
		if oldRun.RequiresReceipts() {
			t.Fatal("expected best-effort pre-reload run")
		}
		var nilRun *egresswriter.Run
		if nilRun.RequiresReceipts() {
			t.Fatal("nil run must not report required receipts")
		}
		c := f.dial(t)
		if wsEvidenceEcho(t, c, "before-reload") != "before-reload" {
			t.Fatal("initial echo failed")
		}
		wsEvidenceDrain(t, oldRun)

		// Mirror production reload publication order: the replacement required
		// run is published before proxy.cfgPtr stores the new config.
		newCfg := config.Defaults()
		newCfg.Internal = nil
		newCfg.DLP.ScanEnv = false
		newCfg.WebSocketProxy.Enabled = true
		newCfg.FlightRecorder.RequireReceipts = true
		newSc := scanner.MustNew(newCfg)
		t.Cleanup(newSc.Close)

		reg, err := WebSocketEgressRegistry()
		if err != nil {
			t.Fatal(err)
		}
		f.cfg.PolicyHash = newCfg.CanonicalPolicyHash()
		f.cfg.Authorize = AuthorizeWebSocketEgressDecision(reg, newCfg, newSc)
		newRun := f.startWithRequired(t, "publishing-required", true)
		if !newRun.RequiresReceipts() {
			t.Fatal("expected required replacement run")
		}
		if f.p.CurrentConfig().FlightRecorder.RequireReceipts {
			t.Fatal("precondition: proxy cfgPtr must still hold pre-reload best-effort config")
		}

		// Stale socket attempts to send during the publication window; it must
		// fail closed without forwarding and leave newRun uninterrupted.
		if err := wsutil.WriteClientMessage(c, ws.OpText, []byte("during-publish")); err != nil {
			t.Fatal(err)
		}
		frame, err := ws.ReadFrame(c)
		if err != nil || frame.Header.OpCode != ws.OpClose {
			t.Fatalf("expected close on stale socket during required reload publication, got %v, %v", frame.Header, err)
		}
		assertWSEvidenceDeliveredExact(t, delivered, done, []string{"before-reload"})
		if newRun.Interrupted() {
			t.Fatal("stale socket interrupted required replacement run during reload publication")
		}
	})

	t.Run("skipped_text_inspection_marks_report_unverified_without_blocking_next_required_handshake", func(t *testing.T) {
		f := newWSEvidenceFixture(t, func(cfg *config.Config) {
			cfg.WebSocketProxy.ScanTextFrames = ptrBool(false)
			cfg.FlightRecorder.RequireReceipts = true
		})
		run := f.startWithRequired(t, "skip-text-required", true)
		c1 := f.dial(t)
		if wsEvidenceEcho(t, c1, "unscanned-frame") != "unscanned-frame" {
			t.Fatal("first frame failed with scan_text_frames=false")
		}
		_ = c1.Close()
		if !run.Interrupted() {
			t.Fatal("expected skipped text inspection to mark run interrupted")
		}
		// Storage/signing is healthy, so the next required handshake must still
		// succeed rather than failing with 503, while the report stays unverified.
		c2 := f.dial(t)
		if wsEvidenceEcho(t, c2, "next-handshake") != "next-handshake" {
			t.Fatal("subsequent required handshake failed after skipped text inspection")
		}
		_ = c2.Close()
		f.stop()
		start, end := run.Seal()
		observeAllReverseSites(t, run, start, end)
		if run.Report().Status != "unverified" {
			t.Fatalf("expected unverified report after skipped text inspection, got %+v", run.Report())
		}
	})

	t.Run("best_effort_stale_socket_preserves_signing_for_fresh_connections", func(t *testing.T) {
		f := newWSEvidenceFixture(t, func(cfg *config.Config) {
			cfg.Enforce = ptrBool(false)
			cfg.FlightRecorder.RequireReceipts = false
			cfg.RequestBodyScanning.Action = config.ActionWarn
		})
		oldRun := f.start(t, "best-effort-old")
		stale := f.dial(t)
		if wsEvidenceEcho(t, stale, "before-reload") != "before-reload" {
			t.Fatal("initial echo failed")
		}
		wsEvidenceDrain(t, oldRun)

		// Reload policy hash in best-effort mode.
		newCfg := f.p.CurrentConfig().Clone()
		newCfg.WebSocketProxy.MaxMessageBytes = 128 * 1024
		newSc := scanner.MustNew(newCfg)
		t.Cleanup(newSc.Close)
		f.p.cfgPtr.Store(newCfg)
		f.p.scannerPtr.Store(newSc)

		reg, err := WebSocketEgressRegistry()
		if err != nil {
			t.Fatal(err)
		}
		f.cfg.PolicyHash = newCfg.CanonicalPolicyHash()
		f.cfg.Authorize = AuthorizeWebSocketEgressDecision(reg, newCfg, newSc)
		newRun := f.start(t, "best-effort-new")

		// Stale socket sends under pre-reload policy: marks report unverified.
		if wsEvidenceEcho(t, stale, "stale-frame") != "stale-frame" {
			t.Fatal("stale best-effort socket stopped forwarding")
		}
		_ = stale.Close()
		if !newRun.Interrupted() {
			t.Fatal("expected stale best-effort socket to interrupt newRun report")
		}

		// Fresh socket under the current policy must still sign its decisions.
		fresh := f.dial(t)
		if wsEvidenceEcho(t, fresh, wsMarker) != wsMarker {
			t.Fatal("fresh best-effort socket failed")
		}
		_ = fresh.Close()
		wsEvidenceDrain(t, newRun)
		f.stop()
		start, end := newRun.Seal()
		observeAllReverseSites(t, newRun, start, end)
		rep := newRun.Report()
		if rep.Status != "unverified" {
			t.Fatalf("expected unverified report due to stale socket gap, got %+v", rep)
		}
		if rep.Observed.Decisions == 0 || !rep.Observed.PairedAll {
			t.Fatalf("expected fresh connection decisions to stay signed and paired on newRun, got %+v", rep.Observed)
		}
	})

	t.Run("agent_override_policy_hash_admitted_and_inflight_required_cutover_refused", func(t *testing.T) {
		f := newWSEvidenceFixture(t, func(cfg *config.Config) {
			cfg.FlightRecorder.RequireReceipts = true
		})
		run := f.startWithRequired(t, "agent-override-required", true)
		serverHash := f.p.CurrentConfig().CanonicalPolicyHash()

		// Simulate an agent profile overriding enforce:false, which alters the
		// resolved config's CanonicalPolicyHash while sharing the server run.
		agentCfg := f.p.CurrentConfig().Clone()
		agentCfg.Enforce = ptrBool(false)
		if agentCfg.CanonicalPolicyHash() == serverHash {
			t.Fatal("precondition: enforce override must alter canonical policy hash")
		}
		target := &url.URL{Scheme: "wss", Host: "api.vendor.example"}
		tracker := f.p.newWSEgressTrackerForPolicy(t.Context(), agentCfg, serverHash, f.p.ScannerPtr().Load(), target)
		if tracker.refused() || tracker.run != run {
			t.Fatalf("fresh agent-override upgrade was refused: refused=%v runMatch=%v", tracker.refused(), tracker.run == run)
		}
		tracker.close()

		// A pre-reload serverPolicyHash must still be rejected.
		staleTracker := f.p.newWSEgressTrackerForPolicy(t.Context(), agentCfg, "stale-pre-reload-hash", f.p.ScannerPtr().Load(), target)
		if !staleTracker.refused() || staleTracker.run != nil {
			t.Fatalf("stale pre-reload serverPolicyHash was not refused: refused=%v run=%v", staleTracker.refused(), staleTracker.run)
		}
		staleTracker.close()

		// End-to-end handleWebSocket handshake wiring: server run is keyed to
		// serverCfg (enforce:true) while edition resolves an agent config with
		// enforce:false (distinct canonical hash). A real upgrade + frame must
		// succeed instead of returning 503.
		fHandshake := newWSEvidenceFixture(t, func(cfg *config.Config) {
			cfg.Enforce = ptrBool(false)
			cfg.FlightRecorder.RequireReceipts = true
		})
		serverCfg := fHandshake.p.CurrentConfig().Clone()
		serverCfg.Enforce = ptrBool(true)
		if serverCfg.CanonicalPolicyHash() == fHandshake.p.CurrentConfig().CanonicalPolicyHash() {
			t.Fatal("precondition: serverCfg and resolved agent cfg must have distinct policy hashes")
		}
		fHandshake.p.cfgPtr.Store(serverCfg)
		fHandshake.cfg.PolicyHash = serverCfg.CanonicalPolicyHash()
		_ = fHandshake.startWithRequired(t, "agent-override-handshake", true)
		c := fHandshake.dial(t)
		if wsEvidenceEcho(t, c, "override-handshake") != "override-handshake" {
			t.Fatal("real WebSocket handshake with diverged agent/server policy hash failed")
		}
		_ = c.Close()

		// Release-time cutover: a tracker admitted under best-effort must be
		// refused once a required replacement run is published before write.
		f2 := newWSEvidenceFixture(t, func(cfg *config.Config) {
			cfg.FlightRecorder.RequireReceipts = false
		})
		_ = f2.start(t, "cutover-old")
		inflight := f2.p.newWSEgressTrackerForPolicy(t.Context(), f2.p.CurrentConfig(), f2.p.CurrentConfig().CanonicalPolicyHash(), f2.p.ScannerPtr().Load(), target)
		defer inflight.close()
		if inflight.refused() {
			t.Fatal("precondition: best-effort tracker should not be refused before reload")
		}
		_ = f2.startWithRequired(t, "cutover-new-required", true)
		if !inflight.refused() {
			t.Fatal("expected in-flight best-effort tracker to fail closed at release after required run publication")
		}
	})

	t.Run("informational_header_and_cross_message_findings_are_signed", func(t *testing.T) {
		f := newWSEvidenceFixture(t, func(cfg *config.Config) {
			cfg.Enforce = ptrBool(false)
			cfg.RequestBodyScanning.Action = config.ActionWarn
			cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
				Name:     "InfoMarker",
				Regex:    "INFO_ONLY_MARKER",
				Severity: config.SeverityLow,
				Action:   config.ActionWarn,
			})
		})
		run := f.start(t, "info-header")
		target := &url.URL{Scheme: "wss", Host: "api.vendor.example"}
		ctx := context.WithValue(t.Context(), wsEgressKey{}, f.p.newWSEgressTracker(t.Context(), f.p.CurrentConfig(), f.p.ScannerPtr().Load(), target))
		tracker := wsEgressFromContext(ctx)
		blocked, _, _, _, _, err := f.p.dlpScanWSHeaders(ctx, http.Header{"User-Agent": []string{"INFO_ONLY_MARKER"}}, f.p.ScannerPtr().Load(), f.p.CurrentConfig(), target.String()+"/", audit.LogContext{})
		if err != nil || blocked {
			t.Fatalf("unexpected header result blocked=%t err=%v", blocked, err)
		}
		tracker.finish(true)
		f.pair(t, run, SiteWSHeader, egressevidence.FindingObserve, egressevidence.ByteFormOriginal)

		// A disabled informational header pattern still sends its value, so it is
		// signed as exempt rather than observed,
		// and informational header matches must not feed credential-audience allow
		// receipts when egress evidence is absent.
		fDisabled := newWSEvidenceFixture(t, func(cfg *config.Config) {
			cfg.Enforce = ptrBool(false)
			cfg.RequestBodyScanning.Action = config.ActionWarn
			cfg.RequestBodyScanning.DisablePatterns = []string{"InfoMarker"}
			cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
				Name:     "InfoMarker",
				Regex:    "INFO_ONLY_MARKER",
				Severity: config.SeverityLow,
				Action:   config.ActionWarn,
			})
		})
		runDisabled := fDisabled.start(t, "info-header-disabled")
		ctxDisabled := context.WithValue(t.Context(), wsEgressKey{}, fDisabled.p.newWSEgressTracker(t.Context(), fDisabled.p.CurrentConfig(), fDisabled.p.ScannerPtr().Load(), target))
		blocked, _, _, _, _, err = fDisabled.p.dlpScanWSHeaders(ctxDisabled, http.Header{"User-Agent": []string{"INFO_ONLY_MARKER"}}, fDisabled.p.ScannerPtr().Load(), fDisabled.p.CurrentConfig(), target.String()+"/", audit.LogContext{})
		if err != nil || blocked {
			t.Fatalf("unexpected disabled info header result blocked=%t err=%v", blocked, err)
		}
		wsEgressFromContext(ctxDisabled).finish(true)
		startD, endD := runDisabled.Seal()
		for _, site := range runDisabled.Registry().All() {
			if err := runDisabled.Observe(runDisabled.Scope(), egressevidence.CoverageSegment{SiteID: site.ID, Start: startD, End: endD, State: egressevidence.CoverageComplete}); err != nil {
				t.Fatal(err)
			}
		}
		requireOneExempt := func(run *egresswriter.Run, site egressevidence.SiteID) {
			t.Helper()
			ds := readSignedReverseDecisions(t, fDisabled.dir, run.Session())
			if len(ds) != 2 {
				t.Fatalf("disabled informational pattern decisions = %+v, want one pair", ds)
			}
			requireExemptDecision(t, ds[0], site, "InfoMarker", httpExemptionRef("disabled", "InfoMarker"), egressevidence.ByteFormOriginal)
		}
		requireOneExempt(runDisabled, SiteWSHeader)

		// Disabled informational cross-message pattern is exempt too.
		runDisabledCross := fDisabled.start(t, "info-cross-disabled")
		relayDisabled := &wsRelay{
			proxy:        fDisabled.p,
			cfg:          fDisabled.p.CurrentConfig(),
			scanner:      fDisabled.p.ScannerPtr().Load(),
			targetURL:    target.String() + "/",
			egressTarget: target,
			egress:       fDisabled.p.newWSEgressTracker(t.Context(), fDisabled.p.CurrentConfig(), fDisabled.p.ScannerPtr().Load(), target),
		}
		haltDisabled, crossBlockedDisabled := relayDisabled.decideClientCrossMessageTextViewsSlot(t.Context(), audit.NewNop(), "", []byte("INFO_ONLY_"), []byte("MARKER"), []byte("INFO_ONLY_"), []byte("MARKER"))
		if haltDisabled || crossBlockedDisabled {
			t.Fatalf("unexpected disabled cross-message result halt=%t blocked=%t", haltDisabled, crossBlockedDisabled)
		}
		relayDisabled.egress.finish(true)
		startDC, endDC := runDisabledCross.Seal()
		for _, site := range runDisabledCross.Registry().All() {
			if err := runDisabledCross.Observe(runDisabledCross.Scope(), egressevidence.CoverageSegment{SiteID: site.ID, Start: startDC, End: endDC, State: egressevidence.CoverageComplete}); err != nil {
				t.Fatal(err)
			}
		}
		requireOneExempt(runDisabledCross, SiteWSMessages)

		// Cross-message informational warning must also produce a signed decision.
		run2 := f.start(t, "info-cross")
		relay := &wsRelay{
			proxy:        f.p,
			cfg:          f.p.CurrentConfig(),
			scanner:      f.p.ScannerPtr().Load(),
			targetURL:    target.String() + "/",
			egressTarget: target,
			egress:       f.p.newWSEgressTracker(t.Context(), f.p.CurrentConfig(), f.p.ScannerPtr().Load(), target),
		}
		halt, crossBlocked := relay.decideClientCrossMessageTextViewsSlot(t.Context(), audit.NewNop(), "", []byte("INFO_ONLY_"), []byte("MARKER"), []byte("INFO_ONLY_"), []byte("MARKER"))
		if halt || crossBlocked {
			t.Fatalf("unexpected cross-message warn result halt=%t blocked=%t", halt, crossBlocked)
		}
		relay.egress.finish(true)
		f.pair(t, run2, SiteWSMessages, egressevidence.FindingObserve, egressevidence.ByteFormOriginal)
	})
}

func wsEvidenceEchoCaptureBackend(t *testing.T) (string, func() []string, <-chan struct{}) {
	t.Helper()
	var (
		mu       sync.Mutex
		messages []string
		once     sync.Once
	)
	done := make(chan struct{})
	lc := net.ListenConfig{}
	ln, err := lc.Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, _, _, upgradeErr := ws.UpgradeHTTP(r, w)
			if upgradeErr != nil {
				return
			}
			defer func() {
				_ = conn.Close()
				once.Do(func() { close(done) })
			}()
			for {
				msg, op, readErr := wsutil.ReadClientData(conn)
				if readErr != nil {
					return
				}
				if op == ws.OpText || op == ws.OpBinary {
					mu.Lock()
					messages = append(messages, string(msg))
					mu.Unlock()
					if writeErr := wsutil.WriteServerMessage(conn, op, msg); writeErr != nil {
						return
					}
				}
			}
		}),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	snapshot := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(messages)
	}
	return ln.Addr().String(), snapshot, done
}

func assertWSEvidenceDeliveredExact(t *testing.T, snapshot func() []string, done <-chan struct{}, want []string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(testwait.Deadline(3 * time.Second)):
		t.Fatal("capture backend did not observe relay close")
	}
	got := snapshot()
	if !slices.Equal(got, want) {
		t.Fatalf("upstream backend delivered %v, want %v", got, want)
	}
}

// Named-profile frames share the server-policy run, so a permit for a
// profile-only audience pattern must be signable; an undeclared one isn't.
func TestAuthorizeWebSocketEgressDecisionProfileAudiencePermit(t *testing.T) {
	pat := audienceReceiptTestPattern("api.vendor.example")
	pat.Name = "ProfileOnlyAudience"
	newAccept := func(withProfile bool) func(egressevidence.Decision) bool {
		cfg := config.Defaults()
		if withProfile {
			cfg.Agents = map[string]config.AgentProfile{"client": {DLP: &config.AgentDLP{Patterns: []config.DLPPattern{pat}}}}
		}
		sc := scanner.MustNew(cfg)
		t.Cleanup(sc.Close)
		reg, err := WebSocketEgressRegistry()
		if err != nil {
			t.Fatal(err)
		}
		return AuthorizeWebSocketEgressDecision(reg, cfg, sc)
	}
	reg, err := WebSocketEgressRegistry()
	if err != nil {
		t.Fatal(err)
	}
	site, _ := reg.Lookup(SiteWSHeader)
	d := wsTestIntent(site)
	d.Authorization = egressevidence.Authorization{Kind: egressevidence.AuthorizationPermit, Origin: egressevidence.PolicyOriginOperator, Ref: egressRuleID("audience." + pat.Name)}
	d.FindingDisposition = egressevidence.FindingAuthorize
	d.PlannedByteForm = egressevidence.ByteFormOriginal
	if !newAccept(true)(d) {
		t.Fatal("profile-declared audience permit refused")
	}
	if newAccept(false)(d) {
		t.Fatal("audience permit accepted with no configured pattern declaring it")
	}
}

// Named-profile frames land in the server-policy run, so a destination the
// server policy treats as sensitive is withheld even when the profile's own
// scanner sees it as clear.
func TestWebSocketEgressProfileDestinationUsesServerClassification(t *testing.T) {
	f := newWSEvidenceFixture(t, nil)
	f.start(t, "ws-profile-destination")
	cfg := f.p.CurrentConfig()
	profileSc := f.p.ScannerPtr().Load()
	serverCfg := cfg.Clone()
	serverCfg.DLP.Patterns = append(serverCfg.DLP.Patterns, config.DLPPattern{Name: "HostMarker", Regex: `vendor`, Severity: config.SeverityMedium})
	serverSc := scanner.MustNew(serverCfg)
	t.Cleanup(serverSc.Close)
	target := &url.URL{Scheme: "wss", Host: "api.vendor.example"}
	build := func(ctx context.Context) egressevidence.Decision {
		t.Helper()
		tr := f.p.newWSEgressTrackerForPolicy(ctx, cfg, cfg.CanonicalPolicyHash(), profileSc, target)
		if tr == nil || tr.failed {
			t.Fatal("tracker unavailable")
		}
		defer tr.close()
		d, ok := tr.buildDecision(SiteWSHeader, egressevidence.PatternConfigured, "dlp.test", egressevidence.FindingBlock, egressevidence.ByteFormNone, egressevidence.Authorization{Kind: egressevidence.AuthorizationNone})
		if !ok {
			t.Fatal("decision not built")
		}
		return d
	}
	if d := build(t.Context()); d.DestinationRef != "api.vendor.example" || d.DestinationRedaction != nil {
		t.Fatalf("server frame destination = %q/%v, want clear host", d.DestinationRef, d.DestinationRedaction)
	}
	live := f.p.scannerPtr.Load()
	f.p.scannerPtr.Store(serverSc)
	t.Cleanup(func() { f.p.scannerPtr.Store(live) })
	ctx := context.WithValue(t.Context(), httpEgressPolicyKey{}, httpEgressPolicy{hash: cfg.CanonicalPolicyHash(), scanner: serverSc})
	if d := build(ctx); d.DestinationRef != "" || d.DestinationRedaction == nil {
		t.Fatalf("profile frame destination = %q/%v, want withheld by server classification", d.DestinationRef, d.DestinationRedaction)
	}
	replaced := scanner.MustNew(serverCfg)
	t.Cleanup(replaced.Close)
	stale := context.WithValue(t.Context(), httpEgressPolicyKey{}, httpEgressPolicy{hash: cfg.CanonicalPolicyHash(), scanner: replaced})
	tr := f.p.newWSEgressTrackerForPolicy(stale, cfg, cfg.CanonicalPolicyHash(), profileSc, target)
	if tr == nil || !tr.failed || tr.refused() {
		t.Fatal("best-effort tracker kept a replaced server scanner or refused the frame")
	}
	tr.close()
	if !f.ptr.Load().Interrupted() {
		t.Fatal("best-effort stale profile frame did not mark the run unverified")
	}
}

// Required mode refuses a profile frame whose server scanner was replaced
// without interrupting the healthy run.
func TestWebSocketEgressProfileReplacedScannerRefusesRequired(t *testing.T) {
	f := newWSEvidenceFixture(t, func(c *config.Config) { c.FlightRecorder.RequireReceipts = true })
	run := f.startWithRequired(t, "ws-profile-required", true)
	cfg := f.p.CurrentConfig()
	// The run matches this request's policy, so only the scanner check can refuse.
	if !run.MatchesPolicy(cfg.CanonicalPolicyHash(), true) {
		t.Fatal("fixture run does not match the required policy")
	}
	replaced := scanner.MustNew(cfg)
	t.Cleanup(replaced.Close)
	stale := context.WithValue(t.Context(), httpEgressPolicyKey{}, httpEgressPolicy{hash: cfg.CanonicalPolicyHash(), scanner: replaced})
	tr := f.p.newWSEgressTrackerForPolicy(stale, cfg, cfg.CanonicalPolicyHash(), f.p.ScannerPtr().Load(), &url.URL{Scheme: "wss", Host: "api.vendor.example"})
	if tr == nil || !tr.refused() {
		t.Fatal("required stale profile frame was not refused")
	}
	tr.close()
	if run.Interrupted() {
		t.Fatal("stale profile refusal interrupted the healthy run")
	}
}
