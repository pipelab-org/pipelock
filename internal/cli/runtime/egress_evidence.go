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
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/atomicfile"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/contract/egress"
	"github.com/luckyPipewrench/pipelock/internal/contract/egresswriter"
	"github.com/luckyPipewrench/pipelock/internal/contract/proxydecision"
	"github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/proxy"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

const (
	egressEvidenceSubdir     = "egress-evidence"
	egressEvidenceReportFile = "last-report.json"
	egressEvidenceSession    = "egress"
	egressWriteTimeout       = 30 * time.Second
	egressDrainTimeout       = 5 * time.Second
	egressCloseTimeout       = 5 * time.Second
	egressMaxDecisions       = 10000
	egressMinHealthInterval  = 100 * time.Millisecond
)

// EgressEvidenceReportFile is the durable JSON summary written on clean run
// seal (reload or graceful shutdown) under <flight_recorder.dir>/egress-evidence/.
type EgressEvidenceReportFile struct {
	Scope        string              `json:"scope"`
	Generation   uint64              `json:"generation"`
	RunSession   string              `json:"run_session"`
	RegistryHash string              `json:"registry_hash"`
	PolicyHash   string              `json:"policy_hash"`
	Report       egresswriter.Report `json:"report"`
}

type egressGeneration struct {
	gen             uint64
	run             *egresswriter.Run
	rec             *recorder.Recorder
	cfg             *config.Config
	sc              *scanner.Scanner
	policyHash      string
	cursor          time.Time
	capacityRotated bool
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
// generation for bounded drain and sealing off the reload lock.
func (s *stagedEgressGeneration) Publish() *egressGeneration {
	if s == nil || s.mgr == nil || s.gen == nil {
		return nil
	}
	s.mu.Lock()
	if s.published || s.aborted {
		s.mu.Unlock()
		return nil
	}
	s.published = true
	s.mu.Unlock()

	m := s.mgr
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		_ = m.closeRecorderBounded(s.gen.rec)
		return nil
	}
	retired := m.active
	m.active = s.gen
	m.activeRunPtr.Store(s.gen.run)
	m.mu.Unlock()
	return retired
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

// egressEvidenceManager binds a dedicated egresswriter.Run and independent
// local health monitor to one reverse-proxy runtime lifecycle. Each policy
// generation gets its own immutable run; reloads and capacity rotations drain
// pinned requests, seal the prior run, surface its disk-verified Report, and
// open a fresh run for the new generation.
type egressEvidenceManager struct {
	recDir                string
	reportDir             string
	privKey               ed25519.PrivateKey
	pubKey                ed25519.PublicKey
	reg                   *egressevidence.Registry
	upstreamURL           *url.URL
	destinationID         string
	fileMode              os.FileMode
	redact                bool
	signCheckpoints       bool
	maxEntries            int
	maxDecisions          int
	evidenceHealthEnabled bool
	healthInterval        time.Duration
	drainTimeout          time.Duration
	closeTimeout          time.Duration
	metrics               *metrics.Metrics
	healthCheckFn         func() bool
	closeRecFn            func(*recorder.Recorder) error
	writeReportFn         func(string, []byte, os.FileMode) error

	activeRunPtr atomic.Pointer[egresswriter.Run]
	nextGen      atomic.Uint64

	rotateMu  sync.Mutex
	publishMu sync.Mutex
	retireWG  sync.WaitGroup

	mu            sync.Mutex
	active        *egressGeneration
	lastClosed    *egresswriter.Report
	lastClosedGen uint64
	closed        bool
}

func newEgressEvidenceManager(
	cfg *config.Config,
	recPrivKey ed25519.PrivateKey,
	sc *scanner.Scanner,
	m *metrics.Metrics,
) (*egressEvidenceManager, error) {
	if cfg == nil || !cfg.ReverseProxy.Enabled || strings.TrimSpace(cfg.ReverseProxy.Upstream) == "" {
		return nil, nil
	}
	if !cfg.FlightRecorder.Enabled || strings.TrimSpace(cfg.FlightRecorder.Dir) == "" || len(recPrivKey) != ed25519.PrivateKeySize {
		return nil, nil
	}
	pub, ok := recPrivKey.Public().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("egress evidence: invalid signing public key")
	}
	upstreamURL, err := url.Parse(strings.TrimSpace(cfg.ReverseProxy.Upstream))
	if err != nil || upstreamURL.Hostname() == "" {
		return nil, errors.New("egress evidence: invalid reverse_proxy.upstream")
	}
	reg, err := proxy.ReverseProxyEgressRegistry()
	if err != nil {
		return nil, fmt.Errorf("egress evidence registry: %w", err)
	}
	recDir := filepath.Clean(cfg.FlightRecorder.Dir)
	reportDir := filepath.Join(recDir, egressEvidenceSubdir)
	if err := os.MkdirAll(reportDir, 0o750); err != nil {
		return nil, fmt.Errorf("egress evidence directory: %w", err)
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
		recDir:                recDir,
		reportDir:             reportDir,
		privKey:               append(ed25519.PrivateKey(nil), recPrivKey...),
		pubKey:                append(ed25519.PublicKey(nil), pub...),
		reg:                   reg,
		upstreamURL:           upstreamURL,
		destinationID:         reverseDestinationScopeID(cfg.ReverseProxy.Upstream),
		fileMode:              cfg.FlightRecorder.FileMode,
		redact:                cfg.FlightRecorder.Redact,
		signCheckpoints:       cfg.FlightRecorder.SignCheckpoints,
		maxEntries:            cfg.FlightRecorder.MaxEntriesPerFile,
		maxDecisions:          egressMaxDecisions,
		evidenceHealthEnabled: cfg.FlightRecorder.EvidenceHealthEnabled(),
		healthInterval:        interval,
		drainTimeout:          egressDrainTimeout,
		closeTimeout:          egressCloseTimeout,
		metrics:               m,
		writeReportFn:         atomicfile.Write,
	}
	mgr.healthCheckFn = mgr.defaultHealthCheck
	gen, err := mgr.buildGeneration(cfg, sc, mgr.nextGen.Add(1))
	if err != nil {
		return nil, err
	}
	mgr.active = gen
	mgr.activeRunPtr.Store(gen.run)
	return mgr, nil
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
	case proxy.SiteReverseHeader:
		return cfg.RequestBodyScanning.Enabled && cfg.RequestBodyScanning.ScanHeaders
	case proxy.SiteReverseBodyOriginal, proxy.SiteReverseBodyPostTransform:
		return cfg.RequestBodyScanning.Enabled
	default:
		return true
	}
}

func (m *egressEvidenceManager) buildGeneration(cfg *config.Config, sc *scanner.Scanner, gen uint64) (*egressGeneration, error) {
	if cfg == nil || sc == nil {
		return nil, errors.New("egress evidence: missing config or scanner")
	}
	recCfg := recorder.Config{
		Enabled:           true,
		Dir:               m.recDir,
		Redact:            m.redact,
		SignCheckpoints:   m.signCheckpoints,
		MaxEntriesPerFile: m.maxEntries,
		FileMode:          m.fileMode,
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
		Generation:    gen,
		AgentID:       "local",
		SessionID:     proxy.ReverseProxyEgressScope,
		DestinationID: m.destinationID,
	}
	policyHash := cfg.CanonicalPolicyHash()
	run, err := egresswriter.NewRun(egresswriter.WriterConfig{
		Registry:     m.reg,
		Recorder:     rec,
		Session:      egressEvidenceSession,
		Principal:    "local",
		Actor:        "pipelock",
		PolicyHash:   policyHash,
		Signer:       proxydecision.NewKeyedSigner(m.privKey),
		PublicKey:    m.pubKey,
		Timeout:      egressWriteTimeout,
		MaxDecisions: maxDec,
		Authorize:    proxy.AuthorizeReverseEgressDecision(m.reg, cfg, sc, m.upstreamURL),
	}, scope, cfg.FlightRecorder.RequireReceipts)
	if err != nil {
		_ = rec.Close()
		return nil, fmt.Errorf("egress evidence run: %w", err)
	}
	return &egressGeneration{
		gen:        gen,
		run:        run,
		rec:        rec,
		cfg:        cfg,
		sc:         sc,
		policyHash: policyHash,
		cursor:     run.Start(),
	}, nil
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
				m.ObserveInterval(now.UTC())
			}
		}
	}()
}

// ObserveInterval records one closed independent health segment [cursor, end)
// across all registered reverse-proxy sites. Never infers health from traffic.
func (m *egressEvidenceManager) ObserveInterval(end time.Time) {
	if m == nil || !m.evidenceHealthEnabled {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.active == nil {
		return
	}
	m.observeGeneration(m.active, end.UTC(), egressevidence.CoverageReasonWriterUnavailable)
}

func (m *egressEvidenceManager) observeGeneration(g *egressGeneration, end time.Time, failReason egressevidence.CoverageReason) {
	if !m.evidenceHealthEnabled || g == nil || g.run == nil {
		return
	}
	if !end.After(g.cursor) {
		return
	}
	healthy := m.probeGenerationHealthy(g)
	if !healthy {
		g.run.Interrupt()
	}
	scope := g.run.Scope()
	for _, site := range m.reg.All() {
		seg := egressevidence.CoverageSegment{
			SiteID: site.ID,
			Start:  g.cursor,
			End:    end,
			State:  egressevidence.CoverageComplete,
		}
		switch {
		case !reverseProxySiteEnabled(g.cfg, site.ID):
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

func (m *egressEvidenceManager) probeGenerationHealthy(g *egressGeneration) bool {
	if g == nil || g.run == nil || g.rec == nil {
		return false
	}
	if g.run.Interrupted() || g.rec.DurabilityFailed() {
		return false
	}
	if err := g.run.HealthError(); err != nil {
		if !g.capacityRotated || !errors.Is(err, egresswriter.ErrWriterCapacity) {
			return false
		}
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
		return nil, nil
	}
	gen, err := m.buildGeneration(newCfg, sc, m.nextGen.Add(1))
	if err != nil {
		return nil, err
	}
	return &stagedEgressGeneration{mgr: m, gen: gen}, nil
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
	retired := staged.Publish()
	m.rotateMu.Unlock()
	return m.FinalizeRetired(retired, false, egressevidence.CoverageReasonReloadGap)
}

// RotateOnCapacity opens a fresh run under the same immutable policy snapshot
// when fullRun reaches MaxDecisions, pins the replacement for the caller, and
// retires fullRun asynchronously so pending outcomes on fullRun can finish.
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
	m.mu.Unlock()

	nextGen, err := m.buildGeneration(cfg, sc, m.nextGen.Add(1))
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
	retired := m.active
	retired.capacityRotated = true
	m.active = nextGen
	m.activeRunPtr.Store(nextGen.run)
	rel, ok := nextGen.run.BeginUse()
	m.mu.Unlock()
	if !ok {
		return nil, nil, egresswriter.ErrWriterUnavailable
	}

	m.retireWG.Add(1)
	go func() {
		defer m.retireWG.Done()
		_ = m.FinalizeRetired(retired, false, egressevidence.CoverageReasonWriterUnavailable)
	}()
	return nextGen.run, rel, nil
}

// FinalizeRetired drains pinned requests on retired off m.mu, seals it, closes
// its dedicated recorder within a bounded deadline, and publishes its report.
func (m *egressEvidenceManager) FinalizeRetired(retired *egressGeneration, drainIncomplete bool, failReason egressevidence.CoverageReason) error {
	if m == nil || retired == nil || retired.run == nil {
		return nil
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
	if !drainIncomplete {
		m.observeGeneration(retired, end, failReason)
	}
	var closeErr error
	if retired.rec != nil {
		if err := m.closeRecorderBounded(retired.rec); err != nil {
			retired.run.Interrupt()
			closeErr = err
		}
	}
	pubErr := m.publishRetired(retired)
	return errors.Join(closeErr, pubErr)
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

// Close seals the active run on shutdown, computes its verified Report, writes
// last-report.json atomically, and waits within a bounded window for retired
// runs to finish cleanup.
func (m *egressEvidenceManager) Close(drainIncomplete bool) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	retired := m.active
	m.active = nil
	m.activeRunPtr.Store(nil)
	m.mu.Unlock()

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
	case <-timer.C:
	}
	return err
}

func (m *egressEvidenceManager) publishRetired(retired *egressGeneration) error {
	m.publishMu.Lock()
	defer m.publishMu.Unlock()

	m.mu.Lock()
	stale := retired.gen < m.lastClosedGen
	m.mu.Unlock()
	if stale {
		return nil
	}

	report := retired.run.Report()
	err := m.writeReportFile(retired.gen, report, retired.run.Session(), retired.policyHash)
	if err != nil {
		report.Status = "unverified"
		err = fmt.Errorf("publishing reverse-proxy egress report: %w", err)
	}
	m.mu.Lock()
	if retired.gen >= m.lastClosedGen {
		m.lastClosed = &report
		m.lastClosedGen = retired.gen
	}
	m.mu.Unlock()
	return err
}

func (m *egressEvidenceManager) writeReportFile(gen uint64, report egresswriter.Report, session, policyHash string) error {
	regHash, err := egress.RegistryHash(m.reg)
	if err != nil {
		return err
	}
	doc := EgressEvidenceReportFile{
		Scope:        proxy.ReverseProxyEgressScope,
		Generation:   gen,
		RunSession:   session,
		RegistryHash: regHash,
		PolicyHash:   policyHash,
		Report:       report,
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	dst := filepath.Clean(filepath.Join(m.reportDir, egressEvidenceReportFile))
	writeFn := m.writeReportFn
	if writeFn == nil {
		writeFn = atomicfile.Write
	}
	if err := writeFn(dst, raw, 0o600); err != nil {
		// Never leave an earlier clean report on disk when publishing a newer
		// closed run fails; remove a stale regular file if possible.
		if info, statErr := os.Lstat(dst); statErr == nil && info.Mode().IsRegular() {
			if rmErr := os.Remove(dst); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				return errors.Join(err, fmt.Errorf("remove stale %s: %w", egressEvidenceReportFile, rmErr))
			}
		}
		return err
	}
	return nil
}

// Stats returns the current /stats snapshot for the wired reverse-proxy scope.
func (m *egressEvidenceManager) Stats() (metrics.EgressEvidenceStats, bool) {
	if m == nil {
		return metrics.EgressEvidenceStats{}, false
	}
	m.mu.Lock()
	active := m.active
	closed := m.closed
	var lastCopy *egresswriter.Report
	if m.lastClosed != nil {
		cp := *m.lastClosed
		lastCopy = &cp
	}
	m.mu.Unlock()

	out := metrics.EgressEvidenceStats{Scope: proxy.ReverseProxyEgressScope}
	if active == nil && !closed {
		out.CurrentRun = &metrics.EgressEvidenceRunReport{Status: "unverified"}
	}
	if active != nil && active.run != nil {
		r := toMetricsEgressReport(active.run.Report())
		out.CurrentRun = &r
	}
	if lastCopy != nil {
		r := toMetricsEgressReport(*lastCopy)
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

func toMetricsEgressReport(r egresswriter.Report) metrics.EgressEvidenceRunReport {
	return metrics.EgressEvidenceRunReport{
		Start:  r.Start,
		End:    r.End,
		Status: r.Status,
		Observed: metrics.EgressEvidenceDecisionSummary{
			Decisions:      r.Observed.Decisions,
			Paired:         r.Observed.Paired,
			Incomplete:     r.Observed.Incomplete,
			Contradictions: r.Observed.Contradictions,
			PairedAll:      r.Observed.PairedAll,
		},
	}
}
