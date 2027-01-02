// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/contract/egress"
	"github.com/luckyPipewrench/pipelock/internal/contract/egresswriter"
	"github.com/luckyPipewrench/pipelock/internal/contract/proxydecision"
	"github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/proxy"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

const (
	egressEvidenceSubdir       = egresswriter.ReportDirName
	egressEvidenceReportFile   = egresswriter.ReportFileSuffix
	wsEgressEvidenceReportFile = egresswriter.ReportFileWebSocket
	httpEgressEvidenceReport   = egresswriter.ReportFileHTTPProxy
	egressEvidenceSession      = egresswriter.SessionReverseProxy
	wsEgressEvidenceSession    = egresswriter.SessionWebSocket
	httpEgressEvidenceSession  = egresswriter.SessionHTTPProxy
	egressWriteTimeout         = 30 * time.Second
	egressAppendLockWait       = 12 * time.Second // twice this fits egressWriteTimeout
	egressBestEffortLockWait   = 5 * time.Second
	egressDrainTimeout         = 5 * time.Second
	egressCloseTimeout         = 5 * time.Second
	egressMaxDecisions         = 10000
	egressMinHealthInterval    = 100 * time.Millisecond
)

type egressEvidenceScopeConfig struct {
	scope             string
	session           string
	reportFile        string
	destinationID     string
	activeRecorderDir string
	buildRegistry     func(*config.Config) (*egressevidence.Registry, error)
	buildAuthorize    func(*egressevidence.Registry, *config.Config, *scanner.Scanner) func(egressevidence.Decision) bool
	siteEnabled       func(*config.Config, egressevidence.SiteID) bool
}

var (
	errEgressManagerClosed  = errors.New("egress evidence manager is closed")
	errReportPublishAborted = errors.New("egress evidence report publication aborted")
)

// EgressEvidenceReportFile is written under
// <flight_recorder.dir>/egress-evidence/.
type EgressEvidenceReportFile = egresswriter.RunReport

// ReportFileMatchesStats verifies that a durable last-report.json matches the
// live /stats last_closed_run identity and status for the current process. When
// false (for example after a read-only storage fault), consumers must treat
// last-report.json as historical evidence rather than the latest close status.
func ReportFileMatchesStats(doc EgressEvidenceReportFile, stats metrics.EgressEvidenceStats) bool {
	if stats.LastClosedRun == nil || stats.ProcessID == "" {
		return false
	}
	return doc.Scope == stats.Scope &&
		doc.ProcessID == stats.ProcessID &&
		doc.Generation == stats.LastClosedRun.Generation &&
		doc.RunSession == stats.LastClosedRun.RunSession &&
		doc.Report.Status == stats.LastClosedRun.Status
}

type egressGeneration struct {
	scopeGen      uint64
	activationSeq uint64
	activated     bool
	reg           *egressevidence.Registry
	run           *egresswriter.Run
	rec           *recorder.Recorder
	cfg           *config.Config
	sc            *scanner.Scanner
	policyHash    string

	obsMu     sync.Mutex
	obsSealed bool
	cursor    time.Time

	pubTimedOut  atomic.Bool
	pubCommitted bool
}

// stagedEgressGeneration holds a newly opened replacement run prepared before
// policy publication so Proxy.ReloadWithPublish can swap policy and run
// atomically under reloadMu, or abort cleanly without touching the active run.
type stagedEgressGeneration struct {
	mgr       *egressEvidenceManager
	gen       *egressGeneration
	mu        sync.Mutex
	published bool
	aborted   bool
}

// Publish atomically installs the staged generation and returns the retiring
// generation for bounded drain and sealing off the reload lock. Returns ok=false
// if the manager is already closed or this staged generation was already used.
func (s *stagedEgressGeneration) Publish() (*egressGeneration, bool) {
	if s == nil || s.mgr == nil || s.gen == nil {
		return nil, false
	}
	s.mu.Lock()
	if s.published || s.aborted {
		s.mu.Unlock()
		return nil, false
	}
	s.published = true
	s.mu.Unlock()

	m := s.mgr
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		_ = m.closeRecorderBounded(s.gen.rec)
		return nil, false
	}
	m.activeSeq++
	s.gen.activationSeq = m.activeSeq
	s.gen.activated = m.listenerActive
	activated := s.gen.run.Activate(time.Now().UTC())
	s.gen.obsMu.Lock()
	s.gen.cursor = activated
	s.gen.obsMu.Unlock()
	retired := m.active
	m.active = s.gen
	m.activeRunPtr.Store(s.gen.run)
	m.mu.Unlock()
	return retired, true
}

// Abort closes an unpublished staged recorder without disturbing the active run.
func (s *stagedEgressGeneration) Abort() {
	if s == nil || s.mgr == nil || s.gen == nil {
		return
	}
	s.mu.Lock()
	if s.published || s.aborted {
		s.mu.Unlock()
		return
	}
	s.aborted = true
	s.mu.Unlock()
	_ = s.mgr.closeRecorderBounded(s.gen.rec)
}

type egressPublishOp struct {
	staged *stagedEgressGeneration
	detach *egressEvidenceManager
}

// publishEgressOps validates and applies one or more staged publications or
// detaches atomically across managers. If any participating manager is closed
// or any staged generation was already used, no manager is mutated and all
// callers' staged generations remain abortable.
func publishEgressOps(ops ...egressPublishOp) ([]*egressGeneration, bool) {
	retired := make([]*egressGeneration, len(ops))
	lockedStaged := make([]*stagedEgressGeneration, 0, len(ops))
	lockedMgrs := make([]*egressEvidenceManager, 0, len(ops))
	unlockAll := func() {
		for i := len(lockedMgrs) - 1; i >= 0; i-- {
			lockedMgrs[i].mu.Unlock()
		}
		for i := len(lockedStaged) - 1; i >= 0; i-- {
			lockedStaged[i].mu.Unlock()
		}
	}
	for _, op := range ops {
		switch {
		case op.staged != nil:
			if op.staged.mgr == nil || op.staged.gen == nil {
				unlockAll()
				return nil, false
			}
			op.staged.mu.Lock()
			lockedStaged = append(lockedStaged, op.staged)
			if op.staged.published || op.staged.aborted {
				unlockAll()
				return nil, false
			}
			op.staged.mgr.mu.Lock()
			lockedMgrs = append(lockedMgrs, op.staged.mgr)
			if op.staged.mgr.closed {
				unlockAll()
				return nil, false
			}
		case op.detach != nil:
			op.detach.mu.Lock()
			lockedMgrs = append(lockedMgrs, op.detach)
			if op.detach.closed {
				unlockAll()
				return nil, false
			}
		}
	}
	now := time.Now().UTC()
	for i, op := range ops {
		switch {
		case op.staged != nil:
			s := op.staged
			m := s.mgr
			s.published = true
			m.activeSeq++
			s.gen.activationSeq = m.activeSeq
			s.gen.activated = m.listenerActive
			activated := s.gen.run.Activate(now)
			s.gen.obsMu.Lock()
			s.gen.cursor = activated
			s.gen.obsMu.Unlock()
			retired[i] = m.active
			m.active = s.gen
			m.activeRunPtr.Store(s.gen.run)
		case op.detach != nil:
			m := op.detach
			retired[i] = m.active
			m.active = nil
			m.activeRunPtr.Store(nil)
		}
	}
	unlockAll()
	return retired, true
}

// egressEvidenceManager binds a dedicated egresswriter.Run and independent
// local health monitor to one reverse-proxy runtime lifecycle. Each policy
// generation gets its own immutable run; reloads and capacity rotations drain
// pinned requests, seal the prior run, surface its disk-verified Report, and
// open a fresh run for the new generation.
type egressEvidenceManager struct {
	scopeCfg              egressEvidenceScopeConfig
	processID             string
	recDir                string
	reportDir             string
	privKey               ed25519.PrivateKey
	pubKey                ed25519.PublicKey
	upstreamURL           *url.URL
	destinationID         string
	fileMode              os.FileMode
	redact                bool
	signCheckpoints       bool
	witnessKeyPath        string
	checkpointInterval    int
	maxEntries            int
	maxDecisions          int
	evidenceHealthEnabled bool
	healthInterval        time.Duration
	drainTimeout          time.Duration
	closeTimeout          time.Duration
	probeTimeout          time.Duration
	metrics               *metrics.Metrics
	faultW                io.Writer // set before serving; nil stays silent
	faultMu               sync.Mutex
	faultQueue            []func()      // stop notices not yet written, oldest first
	faultIdle             chan struct{} // closed when the writing goroutine ends
	healthCheckFn         func() bool
	closeRecFn            func(*recorder.Recorder) error
	writeReportFn         func(string, []byte, os.FileMode) error
	syncTempFn            func(*os.File) error
	renameReportFn        func(string, string) error
	syncDirFn             func(string) error
	probeSlotWaitFn       func()

	activeRunPtr atomic.Pointer[egresswriter.Run]
	nextScopeGen atomic.Uint64
	probeSlot    chan struct{}

	rotateMu  sync.Mutex
	publishMu sync.Mutex
	retireWG  sync.WaitGroup

	mu                sync.Mutex
	listenerActive    bool
	active            *egressGeneration
	activeSeq         uint64
	lastClosed        *egresswriter.Report
	lastClosedSeq     uint64
	lastClosedSession string
	closed            bool
}

func newEgressEvidenceManager(
	cfg *config.Config,
	recPrivKey ed25519.PrivateKey,
	sc *scanner.Scanner,
	m *metrics.Metrics,
	activeRecorderDir ...string,
) (*egressEvidenceManager, error) {
	if cfg == nil || !cfg.ReverseProxy.Enabled || strings.TrimSpace(cfg.ReverseProxy.Upstream) == "" {
		return nil, nil
	}
	if !cfg.FlightRecorder.Enabled || strings.TrimSpace(cfg.FlightRecorder.Dir) == "" || len(recPrivKey) != ed25519.PrivateKeySize {
		return nil, nil
	}
	upstreamURL, err := url.Parse(strings.TrimSpace(cfg.ReverseProxy.Upstream))
	if err != nil || upstreamURL.Hostname() == "" {
		return nil, errors.New("egress evidence: invalid reverse_proxy.upstream")
	}
	scopeCfg := egressEvidenceScopeConfig{
		scope:         proxy.ReverseProxyEgressScope,
		session:       egressEvidenceSession,
		reportFile:    egressEvidenceReportFile,
		destinationID: reverseDestinationScopeID(cfg.ReverseProxy.Upstream),
		buildRegistry: func(c *config.Config) (*egressevidence.Registry, error) {
			return proxy.ReverseProxyEgressRegistryForProfile(c.ReverseProxy.Profile)
		},
		buildAuthorize: func(reg *egressevidence.Registry, c *config.Config, s *scanner.Scanner) func(egressevidence.Decision) bool {
			return proxy.AuthorizeReverseEgressDecision(reg, c, s, upstreamURL)
		},
		siteEnabled: reverseProxySiteEnabled,
	}
	if len(activeRecorderDir) > 0 {
		scopeCfg.activeRecorderDir = strings.TrimSpace(activeRecorderDir[0])
	}
	return newScopedEgressEvidenceManager(cfg, recPrivKey, sc, m, upstreamURL, scopeCfg)
}

func newWebSocketEgressEvidenceManager(
	cfg *config.Config,
	recPrivKey ed25519.PrivateKey,
	sc *scanner.Scanner,
	m *metrics.Metrics,
	activeRecorderDir ...string,
) (*egressEvidenceManager, error) {
	if cfg == nil || !cfg.WebSocketProxy.Enabled {
		return nil, nil
	}
	if !cfg.FlightRecorder.Enabled || strings.TrimSpace(cfg.FlightRecorder.Dir) == "" || len(recPrivKey) != ed25519.PrivateKeySize {
		return nil, nil
	}
	scopeCfg := egressEvidenceScopeConfig{
		scope:          proxy.WebSocketEgressScope,
		session:        wsEgressEvidenceSession,
		reportFile:     wsEgressEvidenceReportFile,
		destinationID:  "ws:proxy",
		buildRegistry:  proxy.WebSocketEgressRegistryForConfig,
		buildAuthorize: proxy.AuthorizeWebSocketEgressDecision,
		siteEnabled:    webSocketSiteEnabled,
	}
	if len(activeRecorderDir) > 0 {
		scopeCfg.activeRecorderDir = strings.TrimSpace(activeRecorderDir[0])
	}
	return newScopedEgressEvidenceManager(cfg, recPrivKey, sc, m, nil, scopeCfg)
}

// newHTTPProxyEgressEvidenceManager wires the fetch, forward, CONNECT, and
// TLS-intercept boundaries. Fetch is always served, so the scope exists
// whenever the legacy flight recorder can sign; per-site coverage reports
// transports and stages the config leaves off as collection-disabled.
func newHTTPProxyEgressEvidenceManager(
	cfg *config.Config,
	recPrivKey ed25519.PrivateKey,
	sc *scanner.Scanner,
	m *metrics.Metrics,
	activeRecorderDir ...string,
) (*egressEvidenceManager, error) {
	if cfg == nil {
		return nil, nil
	}
	if !cfg.FlightRecorder.Enabled || strings.TrimSpace(cfg.FlightRecorder.Dir) == "" || len(recPrivKey) != ed25519.PrivateKeySize {
		return nil, nil
	}
	scopeCfg := egressEvidenceScopeConfig{
		scope:         proxy.HTTPProxyEgressScope,
		session:       httpEgressEvidenceSession,
		reportFile:    httpEgressEvidenceReport,
		destinationID: "http:proxy",
		buildRegistry: func(*config.Config) (*egressevidence.Registry, error) {
			return proxy.HTTPProxyEgressRegistry()
		},
		buildAuthorize: proxy.AuthorizeHTTPProxyEgressDecision,
		siteEnabled:    proxy.HTTPProxyEgressSiteEnabled,
	}
	if len(activeRecorderDir) > 0 {
		scopeCfg.activeRecorderDir = strings.TrimSpace(activeRecorderDir[0])
	}
	return newScopedEgressEvidenceManager(cfg, recPrivKey, sc, m, nil, scopeCfg)
}

func newScopedEgressEvidenceManager(
	cfg *config.Config,
	recPrivKey ed25519.PrivateKey,
	sc *scanner.Scanner,
	m *metrics.Metrics,
	upstreamURL *url.URL,
	scopeCfg egressEvidenceScopeConfig,
) (*egressEvidenceManager, error) {
	pub, ok := recPrivKey.Public().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("egress evidence: invalid signing public key")
	}
	baseDir := filepath.Clean(cfg.FlightRecorder.Dir)
	reportDir := filepath.Join(baseDir, egressEvidenceSubdir)
	if err := os.MkdirAll(reportDir, 0o750); err != nil {
		return nil, fmt.Errorf("egress evidence directory: %w", err)
	}
	recDir := baseDir
	if scopeCfg.activeRecorderDir != "" {
		recDir = filepath.Clean(scopeCfg.activeRecorderDir)
	} else if cfg.FlightRecorder.ReceiptChainCount() == 1 {
		activeDir, err := recorder.ResolveActiveEpochDir(baseDir, recorder.DefaultEpochMaxShards)
		if err != nil {
			return nil, fmt.Errorf("egress evidence active epoch: %w", err)
		}
		if activeDir != "" {
			recDir = activeDir
		}
	}
	interval := 30 * time.Second
	if raw := strings.TrimSpace(cfg.FlightRecorder.EvidenceHealth.SelfAuditInterval); raw != "" {
		if parsed, parseErr := time.ParseDuration(raw); parseErr == nil && parsed > 0 {
			interval = parsed
		}
	}
	if interval < egressMinHealthInterval {
		interval = egressMinHealthInterval
	}
	mgr := &egressEvidenceManager{
		scopeCfg:              scopeCfg,
		processID:             receiptcontent.NewGeneratedID().String(),
		recDir:                recDir,
		reportDir:             reportDir,
		privKey:               append(ed25519.PrivateKey(nil), recPrivKey...),
		pubKey:                append(ed25519.PublicKey(nil), pub...),
		upstreamURL:           upstreamURL,
		destinationID:         scopeCfg.destinationID,
		fileMode:              cfg.FlightRecorder.FileMode,
		redact:                cfg.FlightRecorder.Redact,
		signCheckpoints:       cfg.FlightRecorder.SignCheckpoints,
		witnessKeyPath:        cfg.FlightRecorder.WitnessKeyPath,
		checkpointInterval:    cfg.FlightRecorder.CheckpointInterval,
		maxEntries:            cfg.FlightRecorder.MaxEntriesPerFile,
		maxDecisions:          egressMaxDecisions,
		evidenceHealthEnabled: cfg.FlightRecorder.EvidenceHealthEnabled(),
		healthInterval:        interval,
		drainTimeout:          egressDrainTimeout,
		closeTimeout:          egressCloseTimeout,
		probeTimeout:          egressCloseTimeout,
		metrics:               m,
		probeSlot:             make(chan struct{}, 1),
	}
	mgr.healthCheckFn = mgr.defaultHealthCheck
	gen, err := mgr.buildGeneration(cfg, sc, mgr.nextScopeGen.Add(1))
	if err != nil {
		return nil, err
	}
	mgr.activeSeq = 1
	gen.activationSeq = 1
	gen.cursor = gen.run.Activate(time.Now().UTC())
	// Replace any previous process's last-report.json with an explicit
	// unverified marker so an ungraceful exit can never leave an older run's
	// clean verdict standing for this process.
	initial := egresswriter.Report{Start: gen.run.Start(), Status: egresswriter.StatusUnverified, Reasons: []string{egresswriter.ReasonRunOpen}}
	if err := mgr.writeReportFile(reportWriteRequest{
		gen:        gen.activationSeq,
		reg:        gen.reg,
		report:     initial,
		session:    gen.run.Session(),
		policyHash: gen.policyHash,
		hooks:      mgr.reportHooksSnapshot(),
	}); err != nil {
		_ = gen.rec.Close()
		return nil, fmt.Errorf("egress evidence startup report: %w", err)
	}
	if mgr.writeReportFn == nil {
		mgr.syncReportDirWith(mgr.syncDirFn)
	}
	mgr.active = gen
	mgr.activeRunPtr.Store(gen.run)
	return mgr, nil
}

// ActivateCurrent marks the reverse-proxy listener active and resets the
// active generation's opening timestamp and coverage cursor to bind time.
// Generations retired before ActivateCurrent never record complete coverage.
func (m *egressEvidenceManager) ActivateCurrent() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.listenerActive = true
	g := m.active
	if m.closed || g == nil || g.run == nil {
		m.mu.Unlock()
		return
	}
	g.activated = true
	activated := g.run.Activate(time.Now().UTC())
	g.obsMu.Lock()
	if !g.obsSealed {
		g.cursor = activated
	}
	g.obsMu.Unlock()
	m.mu.Unlock()
}

func reverseDestinationScopeID(rawUpstream string) string {
	canon := strings.ToLower(strings.TrimSpace(rawUpstream))
	if u, err := url.Parse(canon); err == nil && u.Host != "" {
		canon = strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
	}
	sum := sha256.Sum256([]byte(canon))
	return "rp:" + hex.EncodeToString(sum[:8])
}

func reverseProxySiteEnabled(cfg *config.Config, siteID egressevidence.SiteID) bool {
	if cfg == nil {
		return false
	}
	switch siteID {
	case proxy.SiteReverseURLTarget:
		return cfg.ReverseProxy.Profile == config.ReverseProxyProfileSubmit
	case proxy.SiteReverseHeader:
		return cfg.RequestBodyScanning.Enabled && cfg.RequestBodyScanning.ScanHeaders
	case proxy.SiteReverseBodyOriginal, proxy.SiteReverseBodyPostTransform:
		return cfg.RequestBodyScanning.Enabled
	default:
		return true
	}
}

func webSocketSiteEnabled(cfg *config.Config, siteID egressevidence.SiteID) bool {
	if cfg == nil || !cfg.WebSocketProxy.Enabled {
		return false
	}
	scanText := cfg.WebSocketProxy.ScanTextFrames == nil || *cfg.WebSocketProxy.ScanTextFrames
	switch siteID {
	case proxy.SiteWSURLTarget, proxy.SiteWSHeader:
		return true
	case proxy.SiteWSHandshakeSession, proxy.SiteWSFrameSession:
		return cfg.CrossRequestDetection.Enabled && cfg.CrossRequestDetection.FragmentReassembly.Enabled
	case proxy.SiteWSControl, proxy.SiteWSText, proxy.SiteWSMessages:
		return scanText
	case proxy.SiteWSContentOriginal, proxy.SiteWSContentNormalized, proxy.SiteWSContentPostTransform:
		return scanText && cfg.RequestBodyScanning.Enabled
	default:
		return false
	}
}

func (m *egressEvidenceManager) scopeName() string {
	if m != nil && m.scopeCfg.scope != "" {
		return m.scopeCfg.scope
	}
	return proxy.ReverseProxyEgressScope
}

func (m *egressEvidenceManager) sessionName() string {
	if m != nil && m.scopeCfg.session != "" {
		return m.scopeCfg.session
	}
	return egressEvidenceSession
}

func (m *egressEvidenceManager) reportFileName() string {
	if m != nil && m.scopeCfg.reportFile != "" {
		return m.scopeCfg.reportFile
	}
	return egressEvidenceReportFile
}

func (m *egressEvidenceManager) isSiteEnabled(cfg *config.Config, siteID egressevidence.SiteID) bool {
	if m != nil && m.scopeCfg.siteEnabled != nil {
		return m.scopeCfg.siteEnabled(cfg, siteID)
	}
	return reverseProxySiteEnabled(cfg, siteID)
}

func (m *egressEvidenceManager) reportWitnessError(err error) {
	m.metrics.RecordEvidenceWitnessFailure(config.ReceiptFormatLegacy)
	slog.Error("automatic egress evidence witness failed", "error", err)
}

func (m *egressEvidenceManager) buildGeneration(cfg *config.Config, sc *scanner.Scanner, scopeGen uint64) (*egressGeneration, error) {
	if cfg == nil || sc == nil {
		return nil, errors.New("egress evidence: missing config or scanner")
	}
	var (
		reg *egressevidence.Registry
		err error
	)
	if m.scopeCfg.buildRegistry != nil {
		reg, err = m.scopeCfg.buildRegistry(cfg)
	} else {
		reg, err = proxy.ReverseProxyEgressRegistryForProfile(cfg.ReverseProxy.Profile)
	}
	if err != nil {
		return nil, fmt.Errorf("egress evidence registry: %w", err)
	}
	recCfg := recorder.Config{
		Enabled:            true,
		Dir:                m.recDir,
		Redact:             m.redact,
		SignCheckpoints:    m.signCheckpoints,
		CheckpointInterval: m.checkpointInterval,
		WitnessKeyPath:     m.witnessKeyPath,
		OnWitnessError:     m.reportWitnessError,
		MaxEntriesPerFile:  m.maxEntries,
		FileMode:           m.fileMode,
		AppendLockWait:     egressLockWait(cfg.FlightRecorder.RequireReceipts),
	}
	rec, err := recorder.NewWithScanner(recCfg, sc, m.privKey)
	if err != nil {
		return nil, fmt.Errorf("egress evidence recorder: %w", err)
	}
	maxDec := m.maxDecisions
	if maxDec <= 0 {
		maxDec = egressMaxDecisions
	}
	scope := egressevidence.HealthScope{
		Generation:    scopeGen,
		AgentID:       "local",
		SessionID:     m.scopeName(),
		DestinationID: m.destinationID,
	}
	policyHash := cfg.CanonicalPolicyHash()
	var authorize func(egressevidence.Decision) bool
	if m.scopeCfg.buildAuthorize != nil {
		authorize = m.scopeCfg.buildAuthorize(reg, cfg, sc)
	} else {
		authorize = proxy.AuthorizeReverseEgressDecision(reg, cfg, sc, m.upstreamURL)
	}
	var run *egresswriter.Run
	run, err = egresswriter.NewRun(egresswriter.WriterConfig{
		Registry:     reg,
		Recorder:     rec,
		Session:      m.sessionName(),
		Principal:    "local",
		Actor:        "pipelock",
		PolicyHash:   policyHash,
		Signer:       proxydecision.NewKeyedSigner(m.privKey),
		PublicKey:    m.pubKey,
		Timeout:      egressWriteTimeout,
		MaxDecisions: maxDec,
		Authorize:    authorize,
		OnUnavailable: func(reason string) {
			m.reportFault(run, m.scopeName(), reason, cfg.FlightRecorder.RequireReceipts)
		},
	}, scope, cfg.FlightRecorder.RequireReceipts)
	if err != nil {
		_ = rec.Close()
		return nil, fmt.Errorf("egress evidence run: %w", err)
	}
	return &egressGeneration{
		scopeGen:   scopeGen,
		reg:        reg,
		run:        run,
		rec:        rec,
		cfg:        cfg,
		sc:         sc,
		policyHash: policyHash,
		cursor:     run.Start(),
	}, nil
}

// reportFault queues a stopped-run notice and returns at once: a stalled stderr
// must not hold the append slot or delay a refusal. Notices are written in
// order. A run stops only once, so the queue holds at most one per run.
func (m *egressEvidenceManager) reportFault(run *egresswriter.Run, scope, reason string, required bool) {
	if m.faultW == nil {
		return
	}
	m.faultMu.Lock()
	defer m.faultMu.Unlock()
	m.faultQueue = append(m.faultQueue, func() {
		// A request can still be finishing on a run that was already replaced.
		// Its failure doesn't stop the current run, so don't say it did.
		if m.activeRunPtr.Load() != run {
			_, _ = fmt.Fprintf(m.faultW, "CRITICAL: signed egress evidence for %s is incomplete for an earlier run (%s): %s; that run was already replaced or closed\n", scope, run.Session(), reason)
			return
		}
		reportEgressWriterFault(m.faultW, scope, run.Session(), reason, required)
	})
	if m.faultIdle != nil {
		return
	}
	idle := make(chan struct{})
	m.faultIdle = idle
	go func() {
		defer close(idle)
		for {
			m.faultMu.Lock()
			if len(m.faultQueue) == 0 {
				m.faultQueue, m.faultIdle = nil, nil
				m.faultMu.Unlock()
				return
			}
			next := m.faultQueue[0]
			m.faultQueue[0] = nil
			m.faultQueue = m.faultQueue[1:]
			m.faultMu.Unlock()
			next()
		}
	}()
}

// awaitFaultReport lets queued notices finish at shutdown. A stalled
// stderr stops the wait at the caller's deadline and isn't a cleanup failure.
func (m *egressEvidenceManager) awaitFaultReport(deadline <-chan time.Time) {
	m.faultMu.Lock()
	idle := m.faultIdle
	m.faultMu.Unlock()
	if idle == nil {
		return
	}
	select {
	case <-idle:
	case <-deadline:
	}
}

// egressLockWait is how long one write may wait while another writer holds the
// evidence directory's append lock. A lost record ends the run, so a stalled disk
// must not cost one after a second. A record that is due a checkpoint takes the
// lock twice, so both waits have to fit the write timeout. When receipts are
// optional the request waits less.
func egressLockWait(required bool) time.Duration {
	if required {
		return egressAppendLockWait
	}
	return egressBestEffortLockWait
}

// reportEgressWriterFault tells the operator that a run stopped accepting
// records. Without it the only sign is the refusals themselves.
func reportEgressWriterFault(w io.Writer, scope, session, reason string, required bool) {
	if w == nil {
		return
	}
	effect := "decisions in this scope are no longer recorded"
	if required {
		effect = "requests in this scope that need a signed record are refused"
	}
	recovery := "the configuration is reloaded or Pipelock restarts"
	if strings.HasPrefix(scope, "mcp_") {
		recovery = "Pipelock restarts"
	}
	_, _ = fmt.Fprintf(w, "CRITICAL: signed egress evidence stopped for %s (run %s): %s; %s until %s\n", scope, session, reason, effect, recovery)
}

// RunPtr returns the atomic pointer published to ReverseProxyHandler.
func (m *egressEvidenceManager) RunPtr() *atomic.Pointer[egresswriter.Run] {
	if m == nil {
		// A later reload may require receipts even if startup was best effort.
		return new(atomic.Pointer[egresswriter.Run])
	}
	return &m.activeRunPtr
}

// Start runs the independent periodic health sampler until ctx is cancelled.
// Each probe runs under a bounded deadline and returns promptly on ctx
// cancellation so shutdown joins never block indefinitely on stalled storage.
func (m *egressEvidenceManager) Start(ctx context.Context, wg *sync.WaitGroup) {
	if m == nil || !m.evidenceHealthEnabled {
		return
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(m.healthInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				m.observeIntervalBounded(ctx, now.UTC())
			}
		}
	}()
}

// ObserveInterval records one closed independent health segment [cursor, end)
// across all registered reverse-proxy sites. Never infers health from traffic,
// and performs all storage/metrics probing off m.mu so reloads and /stats never
// stall behind a slow filesystem.
func (m *egressEvidenceManager) ObserveInterval(end time.Time) {
	m.observeIntervalBounded(context.Background(), end)
}

func (m *egressEvidenceManager) observeIntervalBounded(ctx context.Context, end time.Time) {
	if m == nil || !m.evidenceHealthEnabled {
		return
	}
	m.mu.Lock()
	if m.closed || m.active == nil || !m.active.activated {
		m.mu.Unlock()
		return
	}
	g := m.active
	m.mu.Unlock()

	healthy, stalled := m.probeGenerationHealthyBounded(ctx, g)
	if stalled && ctx != nil && ctx.Err() != nil {
		g.run.Interrupt()
		return
	}
	// A probe that timed out proves nothing: a record may be waiting for the
	// append lock with the recorder held. Leave the interval unobserved, which
	// keeps the report unverified, and let the write limit decide the run.
	m.observeGenerationWithInterrupt(g, end.UTC(), healthy, false, !healthy && !stalled, egressevidence.CoverageReasonWriterUnavailable)
}

func (m *egressEvidenceManager) observeGeneration(
	g *egressGeneration,
	end time.Time,
	healthy bool,
	final bool,
	failReason egressevidence.CoverageReason,
) {
	m.observeGenerationWithInterrupt(g, end, healthy, final, !healthy, failReason)
}

func (m *egressEvidenceManager) observeGenerationWithInterrupt(
	g *egressGeneration,
	end time.Time,
	healthy bool,
	final bool,
	interrupt bool,
	failReason egressevidence.CoverageReason,
) {
	if !m.evidenceHealthEnabled || g == nil || g.run == nil {
		return
	}
	g.obsMu.Lock()
	defer g.obsMu.Unlock()
	if g.obsSealed {
		return
	}
	if final {
		g.obsSealed = true
	}
	if !end.After(g.cursor) {
		return
	}
	if interrupt {
		g.run.Interrupt()
	}
	scope := g.run.Scope()
	for _, site := range g.reg.All() {
		seg := egressevidence.CoverageSegment{
			SiteID: site.ID,
			Start:  g.cursor,
			End:    end,
			State:  egressevidence.CoverageComplete,
		}
		switch {
		case !m.isSiteEnabled(g.cfg, site.ID):
			seg.State = egressevidence.CoverageUnavailable
			seg.Reason = egressevidence.CoverageReasonCollectionDisabled
		case !healthy:
			seg.State = egressevidence.CoverageUnavailable
			seg.Reason = failReason
		}
		_ = g.run.Observe(scope, seg)
	}
	g.cursor = end
}

func (m *egressEvidenceManager) sealObservation(g *egressGeneration) {
	if g == nil {
		return
	}
	g.obsMu.Lock()
	g.obsSealed = true
	g.obsMu.Unlock()
}

// probeGenerationHealthyBounded runs probeGenerationHealthy in a single owned
// worker bounded by m.probeTimeout and ctx cancellation. Overlapping callers
// wait for m.probeSlot within the same deadline so healthy overlapping probes
// do not false-stall while stalled storage stays bounded to one worker.
func (m *egressEvidenceManager) probeGenerationHealthyBounded(ctx context.Context, g *egressGeneration) (healthy, stalled bool) {
	if g == nil || g.run == nil || g.rec == nil {
		return false, false
	}
	timeout := m.probeTimeout
	if timeout <= 0 {
		timeout = egressCloseTimeout
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	var ctxDone <-chan struct{}
	if ctx != nil {
		ctxDone = ctx.Done()
	}
	select {
	case m.probeSlot <- struct{}{}:
	default:
		if m.probeSlotWaitFn != nil {
			m.probeSlotWaitFn()
		}
		select {
		case m.probeSlot <- struct{}{}:
		case <-timer.C:
			return false, true
		case <-ctxDone:
			return false, true
		}
	}
	done := make(chan bool, 1)
	m.retireWG.Add(1)
	go func() {
		defer m.retireWG.Done()
		released := false
		defer func() {
			if !released {
				<-m.probeSlot
			}
		}()
		ok := m.probeGenerationHealthy(g)
		released = true
		<-m.probeSlot
		done <- ok
	}()
	select {
	case ok := <-done:
		return ok, false
	case <-timer.C:
		return false, true
	case <-ctxDone:
		return false, true
	}
}

func (m *egressEvidenceManager) probeGenerationHealthy(g *egressGeneration) bool {
	if g == nil || g.run == nil || g.rec == nil {
		return false
	}
	if g.run.Interrupted() || g.rec.DurabilityFailed() {
		return false
	}
	// Reaching decision capacity alone is an admission signal handled by
	// capacity rotation, not evidence loss on already-admitted decisions.
	if err := g.run.HealthError(); err != nil && !errors.Is(err, egresswriter.ErrWriterCapacity) {
		return false
	}
	if info, err := os.Stat(m.recDir); err != nil || !info.IsDir() {
		return false
	}
	if m.healthCheckFn != nil && !m.healthCheckFn() {
		return false
	}
	return true
}

func (m *egressEvidenceManager) defaultHealthCheck() bool {
	if m.metrics == nil || m.metrics.RecorderFaultObserved() {
		return false
	}
	ev, ok := m.metrics.EvidenceHealthStatsSnapshot()
	return ok && ev.LocalRecorderOperational &&
		ev.DurabilityInvariantOK &&
		!ev.TornTailPresent &&
		ev.SequenceGaps.Resume == 0 &&
		ev.SequenceGaps.SelfAudit == 0 &&
		ev.FsyncErrors.Gated == 0 &&
		ev.FsyncErrors.Ungated == 0 &&
		ev.DurabilityBlocks == 0 &&
		ev.SelfAudit.State != metrics.EvidenceSelfAuditFailed
}

// PrepareRotate constructs a replacement run for newCfg/sc before the proxy
// publishes the new policy, so a creation failure can abort reload cleanly.
func (m *egressEvidenceManager) PrepareRotate(newCfg *config.Config, sc *scanner.Scanner) (*stagedEgressGeneration, error) {
	if m == nil || newCfg == nil {
		return nil, nil
	}
	m.mu.Lock()
	closed := m.closed
	m.mu.Unlock()
	if closed {
		return nil, errEgressManagerClosed
	}
	gen, err := m.buildGeneration(newCfg, sc, m.nextScopeGen.Add(1))
	if err != nil {
		return nil, err
	}
	return &stagedEgressGeneration{mgr: m, gen: gen}, nil
}

// DetachActive atomically clears the active run without installing a
// replacement so a best-effort reload can apply policy changes even when
// replacement evidence-run creation fails.
func (m *egressEvidenceManager) DetachActive() (*egressGeneration, bool) {
	if m == nil {
		return nil, false
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, false
	}
	retired := m.active
	m.active = nil
	m.activeRunPtr.Store(nil)
	m.mu.Unlock()
	return retired, true
}

// Rotate prepares, publishes, drains, seals, and reports a replacement run.
func (m *egressEvidenceManager) Rotate(newCfg *config.Config, sc *scanner.Scanner) error {
	if m == nil || newCfg == nil {
		return nil
	}
	m.rotateMu.Lock()
	staged, err := m.PrepareRotate(newCfg, sc)
	if err != nil {
		m.rotateMu.Unlock()
		return err
	}
	if staged == nil {
		m.rotateMu.Unlock()
		return nil
	}
	retired, ok := staged.Publish()
	m.rotateMu.Unlock()
	if !ok {
		return nil
	}
	return m.FinalizeRetired(retired, false, egressevidence.CoverageReasonReloadGap)
}

// RotateOnCapacity opens a fresh run under the same immutable policy snapshot
// when fullRun reaches MaxDecisions, pins the replacement for the caller, and
// retires fullRun asynchronously so pending outcomes on fullRun can finish.
// Both staging and async retirement are registered on retireWG while holding
// m.mu (guarding m.closed) so FinishClose can never return before tracking them.
func (m *egressEvidenceManager) RotateOnCapacity(fullRun *egresswriter.Run) (*egresswriter.Run, func(), error) {
	if m == nil || fullRun == nil {
		return nil, nil, egresswriter.ErrWriterUnavailable
	}
	m.rotateMu.Lock()
	defer m.rotateMu.Unlock()

	m.mu.Lock()
	if m.closed || m.active == nil {
		m.mu.Unlock()
		return nil, nil, egresswriter.ErrWriterUnavailable
	}
	if m.active.run != fullRun {
		cur := m.active.run
		m.mu.Unlock()
		if cur != nil && cur.SamePolicy(fullRun) {
			if rel, ok := cur.BeginUse(); ok {
				return cur, rel, nil
			}
		}
		return nil, nil, egresswriter.ErrWriterUnavailable
	}
	cfg, sc := m.active.cfg, m.active.sc
	// Track in-progress staging on retireWG before unlocking m.mu so a
	// concurrent BeginClose/FinishClose waits for this recorder lifecycle.
	m.retireWG.Add(1)
	m.mu.Unlock()
	defer m.retireWG.Done()

	nextGen, err := m.buildGeneration(cfg, sc, m.nextScopeGen.Add(1))
	if err != nil {
		return nil, nil, err
	}

	m.mu.Lock()
	if m.closed || m.active == nil || m.active.run != fullRun {
		var cur *egresswriter.Run
		if !m.closed && m.active != nil {
			cur = m.active.run
		}
		m.mu.Unlock()
		_ = m.closeRecorderBounded(nextGen.rec)
		if cur != nil && cur.SamePolicy(fullRun) {
			if rel, ok := cur.BeginUse(); ok {
				return cur, rel, nil
			}
		}
		return nil, nil, egresswriter.ErrWriterUnavailable
	}
	m.activeSeq++
	nextGen.activationSeq = m.activeSeq
	nextGen.activated = m.listenerActive
	activated := nextGen.run.Activate(time.Now().UTC())
	nextGen.obsMu.Lock()
	nextGen.cursor = activated
	nextGen.obsMu.Unlock()
	retired := m.active
	m.active = nextGen
	m.activeRunPtr.Store(nextGen.run)
	rel, ok := nextGen.run.BeginUse()
	// Register async retirement on retireWG while still holding m.mu so
	// shutdown cannot observe zero workers after nextGen is exposed.
	m.retireWG.Add(1)
	m.mu.Unlock()

	go func() {
		defer m.retireWG.Done()
		_ = m.FinalizeRetired(retired, false, egressevidence.CoverageReasonWriterUnavailable)
	}()
	if !ok {
		return nil, nil, egresswriter.ErrWriterUnavailable
	}
	return nextGen.run, rel, nil
}

// FinalizeRetired drains pinned requests on retired off m.mu, seals it, probes
// final health within a bounded deadline, closes its dedicated recorder within
// a bounded deadline, and publishes its report within a bounded deadline.
func (m *egressEvidenceManager) FinalizeRetired(retired *egressGeneration, drainIncomplete bool, failReason egressevidence.CoverageReason) error {
	if m == nil || retired == nil || retired.run == nil {
		return nil
	}
	m.mu.Lock()
	wasActivated := retired.activated
	m.mu.Unlock()
	if !wasActivated {
		drainIncomplete = true
	}
	if drainIncomplete {
		retired.run.Interrupt()
	} else {
		timeout := m.drainTimeout
		if timeout <= 0 {
			timeout = egressDrainTimeout
		}
		drainCtx, cancel := context.WithTimeout(context.Background(), timeout)
		drained := retired.run.BeginRetire(drainCtx)
		cancel()
		if !drained {
			retired.run.Interrupt()
			drainIncomplete = true
		}
	}
	_, end := retired.run.Seal()
	var probeErr error
	if drainIncomplete {
		m.sealObservation(retired)
	} else if m.evidenceHealthEnabled {
		healthy, stalled := m.probeGenerationHealthyBounded(context.Background(), retired)
		if stalled {
			retired.run.Interrupt()
			m.sealObservation(retired)
			timeout := m.probeTimeout
			if timeout <= 0 {
				timeout = egressCloseTimeout
			}
			probeErr = fmt.Errorf("egress evidence final health probe timed out after %s", timeout)
		} else {
			m.observeGeneration(retired, end, healthy, true, failReason)
		}
	} else {
		m.sealObservation(retired)
	}
	var closeErr error
	if retired.rec != nil {
		if err := m.closeRecorderBounded(retired.rec); err != nil {
			retired.run.Interrupt()
			closeErr = err
		}
	}
	pubErr := m.publishRetiredBounded(retired, end)
	return errors.Join(probeErr, closeErr, pubErr)
}

func (m *egressEvidenceManager) closeRecorderBounded(rec *recorder.Recorder) error {
	if rec == nil {
		return nil
	}
	closeFn := m.closeRecFn
	if closeFn == nil {
		closeFn = (*recorder.Recorder).Close
	}
	timeout := m.closeTimeout
	if timeout <= 0 {
		timeout = egressCloseTimeout
	}
	done := make(chan error, 1)
	m.retireWG.Add(1)
	go func() {
		defer m.retireWG.Done()
		done <- closeFn(rec)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-timer.C:
		return fmt.Errorf("egress evidence recorder close timed out after %s", timeout)
	}
}

// BeginClose atomically transitions the manager into the closed state and
// detaches any active generation so callers (such as Server shutdown) can
// serialize closing with reloads without holding a server lock across I/O.
func (m *egressEvidenceManager) BeginClose() (*egressGeneration, bool) {
	if m == nil {
		return nil, false
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, false
	}
	m.closed = true
	retired := m.active
	m.active = nil
	m.activeRunPtr.Store(nil)
	m.mu.Unlock()
	return retired, true
}

// FinishClose seals the detached active generation, writes last-report.json,
// and waits within a bounded window for retired runs to finish cleanup.
func (m *egressEvidenceManager) FinishClose(retired *egressGeneration, drainIncomplete bool) error {
	if m == nil {
		return nil
	}
	err := m.FinalizeRetired(retired, drainIncomplete, egressevidence.CoverageReasonWriterUnavailable)

	waitDone := make(chan struct{})
	go func() {
		m.retireWG.Wait()
		close(waitDone)
	}()
	waitBudget := m.drainTimeout + m.closeTimeout
	if waitBudget <= 0 {
		waitBudget = egressDrainTimeout + egressCloseTimeout
	}
	timer := time.NewTimer(waitBudget)
	defer timer.Stop()
	select {
	case <-waitDone:
		m.awaitFaultReport(timer.C)
		return err
	case <-timer.C:
		return errors.Join(err, fmt.Errorf("egress evidence shutdown cleanup timed out after %s", waitBudget))
	}
}

// Close seals the active run on shutdown, computes its verified Report, writes
// last-report.json atomically, and waits within a bounded window for retired
// runs to finish cleanup.
func (m *egressEvidenceManager) Close(drainIncomplete bool) error {
	retired, ok := m.BeginClose()
	if !ok {
		return nil
	}
	return m.FinishClose(retired, drainIncomplete)
}

func (m *egressEvidenceManager) publishRetiredBounded(retired *egressGeneration, end time.Time) error {
	timeout := m.closeTimeout
	if timeout <= 0 {
		timeout = egressCloseTimeout
	}
	hooks := m.reportHooksSnapshot()
	done := make(chan error, 1)
	m.retireWG.Add(1)
	go func() {
		defer m.retireWG.Done()
		m.publishRetired(retired, hooks, done)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-timer.C:
		// Linearize timeout vs commit under m.mu without touching any disk-I/O
		// lock so a stalled rename or sync never blocks publication timeout.
		m.mu.Lock()
		if retired.pubCommitted {
			m.mu.Unlock()
			return <-done
		}
		retired.pubTimedOut.Store(true)
		if retired.activationSeq >= m.lastClosedSeq {
			unverified := egresswriter.Report{
				Start:   retired.run.Start(),
				End:     end,
				Status:  egresswriter.StatusUnverified,
				Reasons: []string{egresswriter.ReasonPublishFailed},
			}
			m.lastClosed = &unverified
			m.lastClosedSeq = retired.activationSeq
			m.lastClosedSession = retired.run.Session()
		}
		m.mu.Unlock()
		return fmt.Errorf("egress evidence report publication timed out after %s", timeout)
	}
}

type reportWriteHooks struct {
	writeFn    func(string, []byte, os.FileMode) error
	syncTempFn func(*os.File) error
	renameFn   func(string, string) error
	syncDirFn  func(string) error
}

type reportWriteRequest struct {
	gen         uint64
	reg         *egressevidence.Registry
	report      egresswriter.Report
	session     string
	policyHash  string
	shouldAbort func() bool
	hooks       reportWriteHooks
}

func (m *egressEvidenceManager) reportHooksSnapshot() reportWriteHooks {
	return reportWriteHooks{
		writeFn:    m.writeReportFn,
		syncTempFn: m.syncTempFn,
		renameFn:   m.renameReportFn,
		syncDirFn:  m.syncDirFn,
	}
}

func (m *egressEvidenceManager) publishRetired(retired *egressGeneration, hooks reportWriteHooks, done chan<- error) {
	m.publishMu.Lock()
	publishLocked := true
	unlockPublish := func() {
		if publishLocked {
			publishLocked = false
			m.publishMu.Unlock()
		}
	}
	defer unlockPublish()

	shouldAbort := func() bool {
		if retired.pubTimedOut.Load() {
			return true
		}
		m.mu.Lock()
		stale := retired.activationSeq < m.lastClosedSeq
		m.mu.Unlock()
		return stale
	}
	if shouldAbort() {
		done <- nil
		return
	}

	report := retired.run.Report()
	if shouldAbort() {
		done <- nil
		return
	}
	err := m.writeReportFile(reportWriteRequest{
		gen:         retired.activationSeq,
		reg:         retired.reg,
		report:      report,
		session:     retired.run.Session(),
		policyHash:  retired.policyHash,
		shouldAbort: shouldAbort,
		hooks:       hooks,
	})
	if errors.Is(err, errReportPublishAborted) {
		done <- nil
		return
	}
	wroteClean := err == nil && report.Status != egresswriter.StatusUnverified
	if err != nil {
		report.Status = egresswriter.StatusUnverified
		report.Reasons = append(report.Reasons, egresswriter.ReasonPublishFailed)
		err = fmt.Errorf("publishing %s egress report: %w", m.scopeName(), err)
	}
	m.mu.Lock()
	aborted := retired.pubTimedOut.Load() || retired.activationSeq < m.lastClosedSeq
	if !aborted {
		m.lastClosed = &report
		m.lastClosedSeq = retired.activationSeq
		m.lastClosedSession = retired.run.Session()
		retired.pubCommitted = true
	}
	m.mu.Unlock()
	if !aborted {
		// Deliver completion immediately once rename and live-state commit have
		// linearized, and release publishMu before best-effort directory sync
		// so a slow sync cannot revoke this run or block later generations.
		done <- err
		unlockPublish()
		if err == nil && hooks.writeFn == nil {
			m.syncReportDirWith(hooks.syncDirFn)
		}
		return
	}
	// If timeout or superseding happened while os.Rename was already in
	// flight, we still hold publishMu (blocking newer writers) and must
	// replace or remove the clean report just installed on disk before
	// releasing publishMu for any best-effort directory sync.
	needDirSync := false
	if wroteClean {
		unverified := report
		unverified.Status = egresswriter.StatusUnverified
		unverified.Reasons = []string{egresswriter.ReasonPublishFailed}
		needDirSync = m.writeReportFile(reportWriteRequest{
			gen:        retired.activationSeq,
			reg:        retired.reg,
			report:     unverified,
			session:    retired.run.Session(),
			policyHash: retired.policyHash,
			hooks:      hooks,
		}) == nil && hooks.writeFn == nil
	}
	unlockPublish()
	if needDirSync {
		m.syncReportDirWith(hooks.syncDirFn)
	}
	done <- nil
}

func (m *egressEvidenceManager) writeReportFile(req reportWriteRequest) error {
	regHash, err := egress.RegistryHash(req.reg)
	if err != nil {
		return err
	}
	doc := EgressEvidenceReportFile{
		Scope:        m.scopeName(),
		ProcessID:    m.processID,
		Generation:   req.gen,
		RunSession:   req.session,
		RegistryHash: regHash,
		PolicyHash:   req.policyHash,
		Report:       req.report,
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	dst := filepath.Clean(filepath.Join(m.reportDir, m.reportFileName()))
	if req.hooks.writeFn != nil {
		if err := req.hooks.writeFn(dst, raw, 0o600); err != nil {
			return m.removeStaleReportOnFailure(dst, err)
		}
		return nil
	}
	if err := m.prepareAndCommitReportFile(dst, raw, req.shouldAbort, req.hooks); err != nil {
		if errors.Is(err, errReportPublishAborted) {
			return err
		}
		return m.removeStaleReportOnFailure(dst, err)
	}
	return nil
}

// prepareAndCommitReportFile writes and fsyncs a temporary file in m.reportDir,
// then checks shouldAbort before renaming so a timed-out or superseded
// publisher discards its temp file instead of replacing dst.
func (m *egressEvidenceManager) prepareAndCommitReportFile(dst string, raw []byte, shouldAbort func() bool, hooks reportWriteHooks) error {
	dir := filepath.Clean(m.reportDir)
	tmp, err := os.CreateTemp(dir, ".last-report-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	syncFn := hooks.syncTempFn
	if syncFn == nil {
		syncFn = (*os.File).Sync
	}
	if err := syncFn(tmp); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	if shouldAbort != nil && shouldAbort() {
		return errReportPublishAborted
	}
	renameFn := hooks.renameFn
	if renameFn == nil {
		renameFn = os.Rename
	}
	if err := renameFn(tmpPath, dst); err != nil {
		return err
	}
	committed = true
	return nil
}

func (m *egressEvidenceManager) syncReportDirWith(syncDirFn func(string) error) {
	dir := filepath.Clean(m.reportDir)
	if syncDirFn != nil {
		_ = syncDirFn(dir)
		return
	}
	if df, err := os.Open(dir); err == nil { // #nosec G304 -- dir is manager-owned cleaned reportDir
		_ = df.Sync()
		_ = df.Close()
	}
}

func (m *egressEvidenceManager) removeStaleReportOnFailure(dst string, writeErr error) error {
	// Never leave an earlier clean report on disk when publishing a newer
	// closed run fails; remove a stale regular file if possible.
	if info, statErr := os.Lstat(dst); statErr == nil && info.Mode().IsRegular() {
		if rmErr := os.Remove(dst); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return errors.Join(writeErr, fmt.Errorf("remove stale %s: %w", m.reportFileName(), rmErr))
		}
	}
	return writeErr
}

// Stats returns the current /stats snapshot for the wired reverse-proxy scope.
func (m *egressEvidenceManager) Stats() (metrics.EgressEvidenceStats, bool) {
	if m == nil {
		return metrics.EgressEvidenceStats{}, false
	}
	m.mu.Lock()
	active := m.active
	closed := m.closed
	var activeGen uint64
	if active != nil {
		activeGen = active.activationSeq
	}
	var lastCopy *egresswriter.Report
	var lastGen uint64
	var lastSession string
	if m.lastClosed != nil {
		cp := *m.lastClosed
		lastCopy = &cp
		lastGen = m.lastClosedSeq
		lastSession = m.lastClosedSession
	}
	m.mu.Unlock()

	out := metrics.EgressEvidenceStats{
		Scope:     m.scopeName(),
		ProcessID: m.processID,
	}
	if active == nil && !closed {
		out.CurrentRun = unrecordedEgressRun(true)
	}
	if active != nil && active.run != nil {
		r := toMetricsEgressReport(activeGen, active.run.Session(), active.run.Report())
		out.CurrentRun = &r
	}
	if lastCopy != nil {
		r := toMetricsEgressReport(lastGen, lastSession, *lastCopy)
		out.LastClosedRun = &r
	}
	return out, true
}

// LastClosedReport returns a copy of the most recently sealed run's report.
func (m *egressEvidenceManager) LastClosedReport() (egresswriter.Report, bool) {
	if m == nil {
		return egresswriter.Report{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lastClosed == nil {
		return egresswriter.Report{}, false
	}
	return *m.lastClosed, true
}

// unrecordedEgressRun is the /stats entry for traffic with no evidence run:
// either the writer couldn't start, or nothing is configured to record it.
func unrecordedEgressRun(writerFailed bool) *metrics.EgressEvidenceRunReport {
	reason := egressevidence.CoverageReasonCollectionDisabled
	if writerFailed {
		reason = egressevidence.CoverageReasonWriterUnavailable
	}
	return &metrics.EgressEvidenceRunReport{Status: egresswriter.StatusUnverified, Reasons: []string{string(reason)}}
}

func toMetricsEgressReport(gen uint64, session string, r egresswriter.Report) metrics.EgressEvidenceRunReport {
	return metrics.EgressEvidenceRunReport{
		Generation: gen,
		RunSession: session,
		Start:      r.Start,
		End:        r.End,
		Status:     r.Status,
		Reasons:    r.Reasons,
		Observed: metrics.EgressEvidenceDecisionSummary{
			Decisions:      r.Observed.Decisions,
			Paired:         r.Observed.Paired,
			Incomplete:     r.Observed.Incomplete,
			Contradictions: r.Observed.Contradictions,
			PairedAll:      r.Observed.PairedAll,
		},
	}
}
