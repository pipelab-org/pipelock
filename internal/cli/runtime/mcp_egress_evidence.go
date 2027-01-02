// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/contract/egress"
	"github.com/luckyPipewrench/pipelock/internal/contract/egresswriter"
	"github.com/luckyPipewrench/pipelock/internal/contract/proxydecision"
	"github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/mcp"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

type mcpRotateInFlight struct {
	fullRun *egresswriter.Run
	done    chan struct{}
	gen     *egressGeneration
	err     error
}

// The standalone proxy has one immutable mode. Reuse the recorder, health
// probe, generation state and atomic file operations of the server manager.
type mcpEgressEvidenceManager struct {
	*egressEvidenceManager
	mode            egressevidence.Transport
	ref             string
	hidden          *egressevidence.DestinationRedaction
	retireProbeSlot chan struct{}
	syncDirSlot     chan struct{}
	// publishSlot serializes report publication like a lock, but a retired
	// publisher can stop waiting for it. A stalled publisher therefore cannot
	// accumulate waiters that outlive their own publication deadline.
	publishSlot    chan struct{}
	rotateStateMu  sync.Mutex
	inFlightRotate *mcpRotateInFlight
	// beforeRotateRegisterFn runs between the fast-path generation check and
	// flight registration. Tests use it to hold a caller at that boundary.
	beforeRotateRegisterFn func()
	// publishWaitFn reports, per generation, that a publisher began waiting for
	// publishSlot (waiting=true) or gave up waiting after its publication
	// deadline (waiting=false). Tests use it to prove which publisher queued and
	// left while another still holds the slot.
	publishWaitFn func(gen uint64, waiting bool)
}

func validateMCPMetricsListen(metricsListen, listenAddr string, hasListen bool, killSwitchAPIListen string) error {
	addr := strings.TrimSpace(metricsListen)
	if addr == "" {
		return nil
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid metrics_listen %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid metrics_listen port %q: port must be between 1 and 65535", portStr)
	}
	if hasListen {
		if lHost, lPortStr, lErr := net.SplitHostPort(strings.TrimSpace(listenAddr)); lErr == nil {
			if lPort, pErr := strconv.Atoi(lPortStr); pErr == nil && lPort == port &&
				(host == lHost || host == "" || lHost == "" || host == "0.0.0.0" || lHost == "0.0.0.0" || host == "::" || lHost == "::") {
				return fmt.Errorf("metrics_listen %q conflicts with MCP --listen %q", addr, listenAddr)
			}
		}
	}
	if ksAddr := strings.TrimSpace(killSwitchAPIListen); ksAddr != "" {
		if _, ksPortStr, ksErr := net.SplitHostPort(ksAddr); ksErr == nil {
			if ksPort, pErr := strconv.Atoi(ksPortStr); pErr == nil && ksPort == port {
				return fmt.Errorf("metrics_listen port %d collides with kill_switch.api_listen port %d", port, ksPort)
			}
		}
	}
	return nil
}

func mcpEvidenceMode(raw string, listener, ws bool) egressevidence.Transport {
	switch {
	case listener:
		return egressevidence.TransportMCPHTTPListener
	case ws:
		return egressevidence.TransportMCPWS
	case raw != "":
		return egressevidence.TransportMCPHTTPUpstream
	default:
		return egressevidence.TransportMCPStdio
	}
}

func (m *mcpEgressEvidenceManager) attach(opts *mcp.MCPProxyOpts) {
	if m == nil {
		return
	}
	m.ActivateCurrent()
	opts.EgressEvidenceRun = m.RunPtr()
	opts.EgressEvidenceRotate = m.RotateOnCapacity
	opts.EgressEvidenceTransport = m.mode
	opts.EgressEvidenceDestRef = m.ref
	opts.EgressEvidenceDestRedaction = m.hidden
}

func (m *mcpEgressEvidenceManager) Stats() (metrics.EgressEvidenceStats, bool) {
	stats, ok := m.egressEvidenceManager.Stats()
	stats.Scope = string(m.mode)
	return stats, ok
}

func newMCPEgressEvidenceManager(cfg *config.Config, recPrivKey ed25519.PrivateKey, sc *scanner.Scanner, stats *metrics.Metrics, mode egressevidence.Transport, raw string, useV3 bool) (*mcpEgressEvidenceManager, error) {
	return newMCPEgressEvidenceManagerWithRecDir(cfg, recPrivKey, sc, stats, mode, raw, useV3, "")
}

func newMCPEgressEvidenceManagerWithRecDir(cfg *config.Config, recPrivKey ed25519.PrivateKey, sc *scanner.Scanner, stats *metrics.Metrics, mode egressevidence.Transport, raw string, useV3 bool, activeRecDir string) (*mcpEgressEvidenceManager, error) {
	if cfg == nil || !cfg.FlightRecorder.Enabled || len(recPrivKey) == 0 {
		return nil, nil
	}
	if len(recPrivKey) != ed25519.PrivateKeySize || cfg.FlightRecorder.Dir == "" || sc == nil || stats == nil {
		return nil, errors.New("invalid MCP egress evidence configuration")
	}
	var upstreamURL *url.URL
	var hidden *egressevidence.DestinationRedaction
	ref := "local_process"
	if mode != egressevidence.TransportMCPStdio {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			return nil, errors.New("invalid MCP egress upstream")
		}
		upstreamURL = u
		ref, hidden = mcp.MCPEgressDestination(sc, u)
	}
	pub := recPrivKey.Public().(ed25519.PublicKey)
	baseDir := filepath.Clean(cfg.FlightRecorder.Dir)
	reportDir := filepath.Join(baseDir, egressEvidenceSubdir)
	if err := os.MkdirAll(reportDir, 0o750); err != nil {
		return nil, fmt.Errorf("egress evidence directory: %w", err)
	}
	recDir := baseDir
	if useV3 {
		// In v3 mode the primary v3 stream holds an exclusive lock on
		// flight_recorder.dir. Isolate the signed egress evidence recorder in a
		// dedicated subdirectory so the two formats and locks never collide.
		recDir = filepath.Join(reportDir, egresswriter.RecorderDirName)
		if err := os.MkdirAll(recDir, 0o750); err != nil {
			return nil, fmt.Errorf("egress evidence recorder directory: %w", err)
		}
	} else if strings.TrimSpace(activeRecDir) != "" {
		recDir = filepath.Clean(activeRecDir)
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
	destID := "local_process"
	if mode != egressevidence.TransportMCPStdio {
		destID = string(mode) + ":" + strings.TrimPrefix(reverseDestinationScopeID(raw), "rp:")
	}
	base := &egressEvidenceManager{
		processID:             receiptcontent.NewGeneratedID().String(),
		recDir:                recDir,
		reportDir:             reportDir,
		privKey:               append(ed25519.PrivateKey(nil), recPrivKey...),
		pubKey:                append(ed25519.PublicKey(nil), pub...),
		upstreamURL:           upstreamURL,
		destinationID:         destID,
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
		metrics:               stats,
		probeSlot:             make(chan struct{}, 1),
	}
	mgr := &mcpEgressEvidenceManager{
		egressEvidenceManager: base,
		mode:                  mode,
		ref:                   ref,
		hidden:                hidden,
		retireProbeSlot:       make(chan struct{}, 1),
		syncDirSlot:           make(chan struct{}, 1),
		publishSlot:           make(chan struct{}, 1),
	}
	mgr.healthCheckFn = mgr.defaultHealthCheck
	gen, err := mgr.buildGeneration(cfg, sc, mgr.nextScopeGen.Add(1))
	if err != nil {
		return nil, err
	}
	mgr.activeSeq = 1
	gen.activationSeq = 1
	gen.cursor = gen.run.Activate(time.Now().UTC())
	// Replace any previous process's scoped report with an explicit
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
	stats.SetEgressEvidenceStatsFunc(mgr.Stats)
	return mgr, nil
}

func (m *mcpEgressEvidenceManager) buildGeneration(cfg *config.Config, sc *scanner.Scanner, scopeGen uint64) (*egressGeneration, error) {
	if cfg == nil || sc == nil {
		return nil, errors.New("egress evidence: missing config or scanner")
	}
	reg, err := mcp.MCPEgressRegistry(m.mode)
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
		SessionID:     string(m.mode),
		DestinationID: m.destinationID,
	}
	policyHash := cfg.CanonicalPolicyHash()
	var run *egresswriter.Run
	run, err = egresswriter.NewRun(egresswriter.WriterConfig{
		Registry:     reg,
		Recorder:     rec,
		Session:      egresswriter.SessionMCP(m.mode),
		Principal:    "local",
		Actor:        "pipelock",
		PolicyHash:   policyHash,
		Signer:       proxydecision.NewKeyedSigner(m.privKey),
		PublicKey:    m.pubKey,
		Timeout:      egressWriteTimeout,
		MaxDecisions: maxDec,
		Authorize:    mcp.AuthorizeMCPEgressDecision(reg, cfg, sc, m.mode, m.ref, m.hidden, m.upstreamURL),
		OnUnavailable: func(reason string) {
			m.reportFault(run, string(m.mode), reason, cfg.FlightRecorder.RequireReceipts)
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

// Start runs the independent periodic health sampler until ctx is cancelled.
// Each probe runs under a bounded deadline and returns promptly on ctx
// cancellation so shutdown joins never block indefinitely on stalled storage.
func (m *mcpEgressEvidenceManager) Start(ctx context.Context, wg *sync.WaitGroup) {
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
// across all registered MCP sites. Never infers health from traffic,
// and performs all storage/metrics probing off m.mu so reloads and /stats never
// stall behind a slow filesystem.
func (m *mcpEgressEvidenceManager) ObserveInterval(end time.Time) {
	m.observeIntervalBounded(context.Background(), end)
}

func (m *mcpEgressEvidenceManager) observeIntervalBounded(ctx context.Context, end time.Time) {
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

	healthy, stalled := m.probeGenerationHealthyOnSlot(ctx, g, m.probeSlot)
	if stalled {
		if ctx != nil && ctx.Err() != nil {
			return
		}
		// A probe timeout leaves this interval unobserved in the report
		// (keeping it unverified) without interrupting a healthy replacement
		// run's admission gate.
		m.observeGenerationWithInterrupt(g, end.UTC(), false, false, false, egressevidence.CoverageReasonWriterUnavailable)
		return
	}
	m.observeGeneration(g, end.UTC(), healthy, false, egressevidence.CoverageReasonWriterUnavailable)
}

func (m *mcpEgressEvidenceManager) probeGenerationHealthyOnSlot(ctx context.Context, g *egressGeneration, slot chan struct{}) (healthy, stalled bool) {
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
	case slot <- struct{}{}:
	default:
		if m.probeSlotWaitFn != nil {
			m.probeSlotWaitFn()
		}
		select {
		case slot <- struct{}{}:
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
				<-slot
			}
		}()
		ok := m.probeGenerationHealthy(g)
		released = true
		<-slot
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

func (m *mcpEgressEvidenceManager) observeGeneration(
	g *egressGeneration,
	end time.Time,
	healthy bool,
	final bool,
	failReason egressevidence.CoverageReason,
) {
	m.observeGenerationWithInterrupt(g, end, healthy, final, !healthy, failReason)
}

func (m *mcpEgressEvidenceManager) observeGenerationWithInterrupt(
	g *egressGeneration,
	end time.Time,
	healthy bool,
	final bool,
	interruptOnUnhealthy bool,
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
	if interruptOnUnhealthy {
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
		case !mcp.MCPEgressSiteEnabled(g.cfg, site):
			seg.State = egressevidence.CoverageUnavailable
			seg.Reason = egressevidence.CoverageReasonCollectionDisabled
		case !healthy:
			seg.State = egressevidence.CoverageUnavailable
			seg.Reason = failReason
		}
		if err := g.run.Observe(scope, seg); err != nil {
			g.run.Interrupt()
		}
	}
	g.cursor = end
}

func (m *mcpEgressEvidenceManager) RotateOnCapacity(ctx context.Context, fullRun *egresswriter.Run) (*egresswriter.Run, func(), error) {
	if m == nil || fullRun == nil {
		return nil, nil, egresswriter.ErrWriterUnavailable
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}

	// Fast path: already rotated past fullRun, or closed.
	m.mu.Lock()
	if m.closed || m.active == nil {
		m.mu.Unlock()
		return nil, nil, egresswriter.ErrWriterUnavailable
	}
	if m.active.run != fullRun {
		cur := m.active.run
		m.mu.Unlock()
		return samePolicyReplacement(cur, fullRun)
	}
	m.mu.Unlock()

	if m.beforeRotateRegisterFn != nil {
		m.beforeRotateRegisterFn()
	}

	// Share a single bounded staging attempt per fullRun so concurrent callers
	// never spawn unbounded recorders and each caller can abort on ctx.Done().
	// The active run and closed state are checked again in the same critical
	// section that registers the flight, so a caller holding a stale fullRun can
	// neither replace the flight of a newer generation nor start a build after
	// close.
	m.rotateStateMu.Lock()
	m.mu.Lock()
	if m.closed || m.active == nil {
		m.mu.Unlock()
		m.rotateStateMu.Unlock()
		return nil, nil, egresswriter.ErrWriterUnavailable
	}
	if m.active.run != fullRun {
		cur := m.active.run
		m.mu.Unlock()
		m.rotateStateMu.Unlock()
		return samePolicyReplacement(cur, fullRun)
	}
	cfg, sc := m.active.cfg, m.active.sc
	inflight := m.inFlightRotate
	if inflight == nil || inflight.fullRun != fullRun {
		inflight = &mcpRotateInFlight{
			fullRun: fullRun,
			done:    make(chan struct{}),
		}
		m.inFlightRotate = inflight
		m.retireWG.Add(1)
		go func(flight *mcpRotateInFlight) {
			defer m.retireWG.Done()
			nextGen, err := m.buildGeneration(cfg, sc, m.nextScopeGen.Add(1))
			if err != nil {
				flight.err = err
				m.rotateStateMu.Lock()
				if m.inFlightRotate == flight {
					m.inFlightRotate = nil
				}
				m.rotateStateMu.Unlock()
				close(flight.done)
				return
			}
			m.mu.Lock()
			if m.closed || m.active == nil || m.active.run != fullRun {
				m.mu.Unlock()
				_ = m.closeRecorderBounded(nextGen.rec)
				m.rotateStateMu.Lock()
				if m.inFlightRotate == flight {
					m.inFlightRotate = nil
				}
				m.rotateStateMu.Unlock()
				close(flight.done)
				return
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
			flight.gen = nextGen
			m.retireWG.Add(1)
			m.mu.Unlock()

			m.rotateStateMu.Lock()
			if m.inFlightRotate == flight {
				m.inFlightRotate = nil
			}
			m.rotateStateMu.Unlock()
			close(flight.done)

			go func() {
				defer m.retireWG.Done()
				_ = m.FinalizeRetired(retired, false, egressevidence.CoverageReasonWriterUnavailable)
			}()
		}(inflight)
	}
	m.mu.Unlock()
	m.rotateStateMu.Unlock()

	var ctxDone <-chan struct{}
	if ctx != nil {
		ctxDone = ctx.Done()
	}
	select {
	case <-inflight.done:
	case <-ctxDone:
		return nil, nil, ctx.Err()
	}
	if inflight.err != nil {
		return nil, nil, inflight.err
	}
	if inflight.gen != nil {
		if rel, ok := inflight.gen.run.BeginUse(); ok {
			return inflight.gen.run, rel, nil
		}
	}
	m.mu.Lock()
	var cur *egresswriter.Run
	if !m.closed && m.active != nil {
		cur = m.active.run
	}
	m.mu.Unlock()
	return samePolicyReplacement(cur, fullRun)
}

// samePolicyReplacement pins cur for one request when it carries the same
// policy as the run the caller outgrew.
func samePolicyReplacement(cur, fullRun *egresswriter.Run) (*egresswriter.Run, func(), error) {
	if cur != nil && cur.SamePolicy(fullRun) {
		if rel, ok := cur.BeginUse(); ok {
			return cur, rel, nil
		}
	}
	return nil, nil, egresswriter.ErrWriterUnavailable
}

// FinalizeRetired drains pinned requests on retired off m.mu, seals it, probes
// final health within a bounded deadline, closes its dedicated recorder within
// a bounded deadline, and publishes its report within a bounded deadline.
func (m *mcpEgressEvidenceManager) FinalizeRetired(retired *egressGeneration, drainIncomplete bool, failReason egressevidence.CoverageReason) error {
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
		healthy, stalled := m.probeGenerationHealthyOnSlot(context.Background(), retired, m.retireProbeSlot)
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

func (m *mcpEgressEvidenceManager) FinishClose(retired *egressGeneration, drainIncomplete bool) error {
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
// the scoped report atomically, and waits within a bounded window for retired
// runs to finish cleanup.
func (m *mcpEgressEvidenceManager) Close(drainIncomplete bool) error {
	retired, ok := m.BeginClose()
	if !ok {
		return nil
	}
	return m.FinishClose(retired, drainIncomplete)
}

func (m *mcpEgressEvidenceManager) publishRetiredBounded(retired *egressGeneration, end time.Time) error {
	timeout := m.closeTimeout
	if timeout <= 0 {
		timeout = egressCloseTimeout
	}
	hooks := m.reportHooksSnapshot()
	done := make(chan error, 1)
	// pubCtx ends the wait for the publication slot once this publication times
	// out. A publisher that already holds the slot finishes its own work.
	pubCtx, pubCancel := context.WithCancel(context.Background())
	defer pubCancel()
	m.retireWG.Add(1)
	go func() {
		defer m.retireWG.Done()
		m.publishRetired(pubCtx, retired, hooks, done)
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
		pubCancel()
		return fmt.Errorf("egress evidence report publication timed out after %s", timeout)
	}
}

func (m *mcpEgressEvidenceManager) publishRetired(ctx context.Context, retired *egressGeneration, hooks reportWriteHooks, done chan<- error) {
	select {
	case m.publishSlot <- struct{}{}:
	default:
		if m.publishWaitFn != nil {
			m.publishWaitFn(retired.activationSeq, true)
		}
		select {
		case m.publishSlot <- struct{}{}:
		case <-ctx.Done():
			// This publication already timed out and recorded its unverified
			// outcome. Leave the queue instead of waiting behind the stalled one.
			if m.publishWaitFn != nil {
				m.publishWaitFn(retired.activationSeq, false)
			}
			done <- nil
			return
		}
	}
	publishLocked := true
	unlockPublish := func() {
		if publishLocked {
			publishLocked = false
			<-m.publishSlot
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
		err = fmt.Errorf("publishing MCP egress report: %w", err)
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
		// linearized, and run best-effort directory sync outside retireWG so a
		// slow sync cannot revoke this run, block later generations, or fail
		// required-mode shutdown exit status.
		done <- err
		unlockPublish()
		if err == nil && hooks.writeFn == nil {
			m.syncReportDirAsync(hooks.syncDirFn)
		}
		return
	}
	// If timeout or superseding happened while os.Rename was already in
	// flight, we still hold publishSlot (blocking newer writers) and must
	// replace or remove the clean report just installed on disk before
	// releasing publishSlot for any best-effort directory sync.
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
		m.syncReportDirAsync(hooks.syncDirFn)
	}
	done <- nil
}

func (m *mcpEgressEvidenceManager) syncReportDirAsync(syncDirFn func(string) error) {
	select {
	case m.syncDirSlot <- struct{}{}:
		go func() {
			defer func() { <-m.syncDirSlot }()
			m.syncReportDirWith(syncDirFn)
		}()
	default:
	}
}

func (m *mcpEgressEvidenceManager) reportPath() string {
	return filepath.Clean(filepath.Join(m.reportDir, egresswriter.ReportFileMCP(m.mode, m.processID)))
}

func (m *mcpEgressEvidenceManager) writeReportFile(req reportWriteRequest) error {
	regHash, err := egress.RegistryHash(req.reg)
	if err != nil {
		return err
	}
	doc := EgressEvidenceReportFile{
		Scope:        string(m.mode),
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
	dst := m.reportPath()
	if req.hooks.writeFn != nil {
		if err := req.hooks.writeFn(dst, raw, 0o600); err != nil {
			return m.removeStaleReportOnFailure(dst, err)
		}
		return nil
	}
	// Stage into a non-authoritative candidate path first via hooks.renameFn so
	// a slow rename cannot expose a verified report at dst after publication
	// times out; promote candidate -> dst only if still uncommitted/unaborted.
	candidate := fmt.Sprintf("%s.candidate.%d", dst, req.gen)
	if err := m.prepareAndCommitReportFile(candidate, raw, req.shouldAbort, req.hooks); err != nil {
		_ = os.Remove(candidate)
		if errors.Is(err, errReportPublishAborted) {
			return err
		}
		return m.removeStaleReportOnFailure(dst, err)
	}
	if req.shouldAbort != nil && req.shouldAbort() {
		_ = os.Remove(candidate)
		return errReportPublishAborted
	}
	if err := os.Rename(candidate, dst); err != nil {
		_ = os.Remove(candidate)
		return m.removeStaleReportOnFailure(dst, err)
	}
	return nil
}
