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

// egressEvidenceManager binds a dedicated egresswriter.Run and independent
// local health monitor to one reverse-proxy runtime lifecycle. Each policy
// generation gets its own immutable run; reloads seal the prior run, surface
// its disk-verified Report, and open a fresh run for the new generation.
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
	evidenceHealthEnabled bool
	healthInterval        time.Duration
	metrics               *metrics.Metrics
	healthCheckFn         func() bool

	activeRunPtr atomic.Pointer[egresswriter.Run]

	mu               sync.Mutex
	generation       uint64
	active           *egresswriter.Run
	activeRec        *recorder.Recorder
	activePolicyHash string
	cursor           time.Time
	lastClosed       *egresswriter.Report
	closed           bool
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
		evidenceHealthEnabled: cfg.FlightRecorder.EvidenceHealthEnabled(),
		healthInterval:        interval,
		metrics:               m,
	}
	mgr.healthCheckFn = mgr.defaultHealthCheck
	if err := mgr.openGenerationLocked(cfg, sc, 1); err != nil {
		return nil, err
	}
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

func (m *egressEvidenceManager) openGenerationLocked(cfg *config.Config, sc *scanner.Scanner, gen uint64) error {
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
		return fmt.Errorf("egress evidence recorder: %w", err)
	}
	scope := egressevidence.HealthScope{
		Generation:    gen,
		AgentID:       "local",
		SessionID:     proxy.ReverseProxyEgressScope,
		DestinationID: m.destinationID,
	}
	run, err := egresswriter.NewRun(egresswriter.WriterConfig{
		Registry:     m.reg,
		Recorder:     rec,
		Session:      egressEvidenceSession,
		Principal:    "local",
		Actor:        "pipelock",
		PolicyHash:   cfg.CanonicalPolicyHash(),
		Signer:       proxydecision.NewKeyedSigner(m.privKey),
		PublicKey:    m.pubKey,
		Timeout:      egressWriteTimeout,
		MaxDecisions: egressMaxDecisions,
		Authorize:    proxy.AuthorizeReverseEgressDecision(m.reg, cfg, sc, m.upstreamURL),
	}, scope, cfg.FlightRecorder.RequireReceipts)
	if err != nil {
		_ = rec.Close()
		return fmt.Errorf("egress evidence run: %w", err)
	}
	m.generation = gen
	m.active = run
	m.activeRec = rec
	m.activePolicyHash = cfg.CanonicalPolicyHash()
	m.cursor = run.Start()
	m.activeRunPtr.Store(run)
	return nil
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
	m.observeWindowLocked(end.UTC(), egressevidence.CoverageReasonWriterUnavailable)
}

func (m *egressEvidenceManager) observeWindowLocked(end time.Time, failReason egressevidence.CoverageReason) {
	if !m.evidenceHealthEnabled || m.active == nil {
		return
	}
	if !end.After(m.cursor) {
		return
	}
	healthy := m.probeHealthyLocked()
	if !healthy {
		m.active.Interrupt()
	}
	scope := m.active.Scope()
	for _, site := range m.reg.All() {
		seg := egressevidence.CoverageSegment{
			SiteID: site.ID,
			Start:  m.cursor,
			End:    end,
			State:  egressevidence.CoverageComplete,
		}
		if !healthy {
			seg.State = egressevidence.CoverageUnavailable
			seg.Reason = failReason
		}
		_ = m.active.Observe(scope, seg)
	}
	m.cursor = end
}

func (m *egressEvidenceManager) probeHealthyLocked() bool {
	if m.active == nil || m.activeRec == nil {
		return false
	}
	if m.active.HealthError() != nil || m.activeRec.DurabilityFailed() {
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
	if m.metrics == nil {
		return true
	}
	if m.metrics.RecorderFaultObserved() {
		return false
	}
	if ev, ok := m.metrics.EvidenceHealthStatsSnapshot(); ok {
		if !ev.LocalRecorderOperational ||
			!ev.DurabilityInvariantOK ||
			ev.TornTailPresent ||
			ev.SequenceGaps.Resume > 0 ||
			ev.SequenceGaps.SelfAudit > 0 ||
			ev.FsyncErrors.Gated > 0 ||
			ev.FsyncErrors.Ungated > 0 ||
			ev.DurabilityBlocks > 0 ||
			ev.SelfAudit.State == metrics.EvidenceSelfAuditFailed {
			return false
		}
	}
	return true
}

// Rotate seals the current generation's run, computes its verified report,
// persists last-report.json, and opens a fresh run for the reloaded config.
func (m *egressEvidenceManager) Rotate(newCfg *config.Config, sc *scanner.Scanner) error {
	if m == nil || newCfg == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil
	}
	nextGen := m.generation + 1
	sealErr := m.sealActiveLocked(false, egressevidence.CoverageReasonReloadGap)
	if err := m.openGenerationLocked(newCfg, sc, nextGen); err != nil {
		m.active = nil
		m.activeRec = nil
		m.activeRunPtr.Store(nil)
		return errors.Join(sealErr, err)
	}
	return sealErr
}

// Close seals the active run on shutdown, computes its verified Report, writes
// last-report.json atomically, and closes the dedicated recorder.
func (m *egressEvidenceManager) Close(drainIncomplete bool) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil
	}
	m.closed = true
	err := m.sealActiveLocked(drainIncomplete, egressevidence.CoverageReasonWriterUnavailable)
	m.active = nil
	m.activeRec = nil
	m.activeRunPtr.Store(nil)
	return err
}

func (m *egressEvidenceManager) sealActiveLocked(drainIncomplete bool, failReason egressevidence.CoverageReason) error {
	if m.active == nil {
		return nil
	}
	if drainIncomplete {
		m.active.Interrupt()
	}
	_, end := m.active.Seal()
	if !drainIncomplete {
		m.observeWindowLocked(end, failReason)
	}
	if m.activeRec != nil {
		if err := m.activeRec.Close(); err != nil {
			m.active.Interrupt()
			return errors.Join(err, m.publishLocked())
		}
	}
	return m.publishLocked()
}

func (m *egressEvidenceManager) publishLocked() error {
	report := m.active.Report()
	err := m.writeReportFileLocked(report, m.active.Session(), m.activePolicyHash)
	if err != nil {
		report.Status = "unverified"
		err = fmt.Errorf("publishing reverse-proxy egress report: %w", err)
	}
	m.lastClosed = &report
	return err
}

func (m *egressEvidenceManager) writeReportFileLocked(report egresswriter.Report, session, policyHash string) error {
	regHash, err := egress.RegistryHash(m.reg)
	if err != nil {
		return err
	}
	doc := EgressEvidenceReportFile{
		Scope:        proxy.ReverseProxyEgressScope,
		Generation:   m.generation,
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
	return atomicfile.Write(dst, raw, 0o600)
}

// Stats returns the current /stats snapshot for the wired reverse-proxy scope.
func (m *egressEvidenceManager) Stats() (metrics.EgressEvidenceStats, bool) {
	if m == nil {
		return metrics.EgressEvidenceStats{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := metrics.EgressEvidenceStats{Scope: proxy.ReverseProxyEgressScope}
	if m.active == nil && !m.closed {
		out.CurrentRun = &metrics.EgressEvidenceRunReport{Status: "unverified"}
	}
	if m.active != nil {
		r := toMetricsEgressReport(m.active.Report())
		out.CurrentRun = &r
	}
	if m.lastClosed != nil {
		r := toMetricsEgressReport(*m.lastClosed)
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
