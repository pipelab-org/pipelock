// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/decide"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

const (
	adaptiveScopePollHost = "poll.example"
	adaptiveScopeSendHost = "send.example"
)

func adaptiveScopedAirlockConfig() *config.Config {
	cfg := adaptiveConfigBlockAll()
	cfg.Airlock.Enabled = true
	cfg.Airlock.Triggers.OnElevated = config.AirlockTierHard
	cfg.Airlock.Triggers.OnHigh = config.AirlockTierHard
	cfg.Airlock.Triggers.OnCritical = config.AirlockTierDrain
	return cfg
}

func newAdaptiveScopeProxy(t *testing.T, cfg *config.Config) (*Proxy, *audit.Logger) {
	t.Helper()
	logger := audit.NewNop()
	sc := scanner.MustNew(cfg)
	t.Cleanup(func() { sc.Close() })
	p, err := New(cfg, logger, sc, metrics.New())
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	t.Cleanup(p.Close)
	return p, logger
}

func scopedSession(t *testing.T, p *Proxy) *SessionState {
	t.Helper()
	sm := p.sessionMgrPtr.Load()
	if sm == nil {
		t.Fatal("session manager not initialized")
	}
	return sm.GetOrCreate(adaptiveSessionKeyLoopback)
}

func recordPollThreat(p *Proxy, logger *audit.Logger, cfg *config.Config, reqID string) {
	result := threatResult()
	result.Reason = result.Reason + " " + reqID
	p.recordSessionActivity(
		adaptiveSessionKeyLoopback,
		agentAnonymous,
		adaptiveScopePollHost,
		reqID,
		result,
		cfg,
		logger,
		true,
	)
}

func TestAdaptiveScope_AirlockDoesNotBlackholeUnrelatedDestination(t *testing.T) {
	cfg := adaptiveScopedAirlockConfig()
	p, logger := newAdaptiveScopeProxy(t, cfg)
	sess := scopedSession(t, p)

	recordPollThreat(p, logger, cfg, "req-poll-1")
	recordPollThreat(p, logger, cfg, "req-poll-2")

	pollScope := adaptiveScopeForHost(adaptiveScopePollHost)
	sendScope := adaptiveScopeForHost(adaptiveScopeSendHost)
	if got := sess.AirlockForScope(pollScope).Tier(); got != config.AirlockTierHard {
		t.Fatalf("poll scope tier = %q, want hard", got)
	}
	if got := sess.AirlockForScope(sendScope).Tier(); got != config.AirlockTierNone {
		t.Fatalf("send scope tier = %q, want none", got)
	}

	allowed, reason := ClassifyAction(sess.AirlockForScope(sendScope).Tier(), "POST", TransportForward, false)
	if !allowed {
		t.Fatalf("unrelated send destination was blocked: %s", reason)
	}
}

func TestAdaptiveScope_InfrastructureRetryStormDoesNotEnterAirlock(t *testing.T) {
	cfg := adaptiveScopedAirlockConfig()
	p, logger := newAdaptiveScopeProxy(t, cfg)
	sess := scopedSession(t, p)

	for i := 0; i < 20; i++ {
		p.recordSessionActivity(
			adaptiveSessionKeyLoopback,
			agentAnonymous,
			adaptiveScopePollHost,
			"req-infra-storm",
			infraErrorResult(),
			cfg,
			logger,
			true,
		)
	}

	scope := adaptiveScopeForHost(adaptiveScopePollHost)
	if got := sess.ScopedEscalationLevel(scope); got != 0 {
		t.Fatalf("infra retry storm scoped level = %d, want 0", got)
	}
	if got := sess.AirlockForScope(scope).Tier(); got != config.AirlockTierNone {
		t.Fatalf("infra retry storm airlock tier = %q, want none", got)
	}
}

func TestAdaptiveScope_CleanRequestDoesNotEraseAttackEscalation(t *testing.T) {
	cfg := adaptiveScopedAirlockConfig()
	p, logger := newAdaptiveScopeProxy(t, cfg)
	sess := scopedSession(t, p)
	scope := adaptiveScopeForHost(adaptiveScopePollHost)

	recordPollThreat(p, logger, cfg, "req-threat-1")
	p.recordSessionActivity(
		adaptiveSessionKeyLoopback,
		agentAnonymous,
		adaptiveScopePollHost,
		"req-clean-1",
		scanner.Result{Allowed: true},
		cfg,
		logger,
		false,
	)
	recordPollThreat(p, logger, cfg, "req-threat-2")

	if got := sess.ScopedEscalationLevel(scope); got < 1 {
		t.Fatalf("alternating clean/threat scoped level = %d, want >= 1", got)
	}
	if got := sess.AirlockForScope(scope).Tier(); got != config.AirlockTierHard {
		t.Fatalf("alternating clean/threat airlock tier = %q, want hard", got)
	}
}

func TestAdaptiveScope_RecoveredLaneCanEscalateAgain(t *testing.T) {
	cfg := adaptiveScopedAirlockConfig()
	p, logger := newAdaptiveScopeProxy(t, cfg)
	sess := scopedSession(t, p)
	scope := adaptiveScopeForHost(adaptiveScopePollHost)

	recordPollThreat(p, logger, cfg, "req-threat-1")
	recordPollThreat(p, logger, cfg, "req-threat-2")
	if got := sess.ScopedEscalationLevel(scope); got != 1 {
		t.Fatalf("initial scoped level = %d, want 1", got)
	}

	sess.mu.Lock()
	sess.scopes[scope].lastEscalation = time.Now().Add(-defaultMaxLevelDuration - time.Second)
	sess.mu.Unlock()
	changes := sess.TryAutoRecoverScopes(defaultMaxLevelDuration, func(level int) bool {
		return level >= 1
	})
	if len(changes) != 1 {
		t.Fatalf("scoped recovery changes = %d, want 1", len(changes))
	}
	if got := sess.ScopedEscalationLevel(scope); got != 0 {
		t.Fatalf("recovered scoped level = %d, want 0", got)
	}

	recordPollThreat(p, logger, cfg, "req-threat-3")
	recordPollThreat(p, logger, cfg, "req-threat-4")
	if got := sess.ScopedEscalationLevel(scope); got < 1 {
		t.Fatalf("post-recovery scoped level = %d, want >= 1", got)
	}
}

func TestAdaptiveScope_CleanRequestDoesNotAllocateScope(t *testing.T) {
	cfg := adaptiveScopedAirlockConfig()
	p, _ := newAdaptiveScopeProxy(t, cfg)
	sess := scopedSession(t, p)

	// A clean request to a host that never raised a signal must not create a
	// scope lane, so broad benign browsing cannot grow the map unbounded.
	sess.RecordScopedClean(adaptiveScopeForHost("never-threatened.example"), 1.0)

	sess.mu.Lock()
	n := len(sess.scopes)
	sess.mu.Unlock()
	if n != 0 {
		t.Fatalf("clean request to a never-threatened host allocated %d scope lanes, want 0", n)
	}
}

func TestAdaptiveScope_SessionAPIFallbackBranches(t *testing.T) {
	cfg := adaptiveScopedAirlockConfig()
	p, _ := newAdaptiveScopeProxy(t, cfg)
	sess := scopedSession(t, p)

	if snaps := sess.ScopedSnapshots(); len(snaps) != 0 {
		t.Fatalf("empty scoped snapshots = %d, want 0", len(snaps))
	}
	if got := sess.ScopedEscalationLevel(""); got != 0 {
		t.Fatalf("empty scoped escalation level = %d, want global level 0", got)
	}
	if got := sess.ScopedThreatScore(""); got != 0 {
		t.Fatalf("empty scoped threat score = %.1f, want global score 0", got)
	}
	if got := sess.ScopedEscalationLevel(adaptiveScopeForHost("missing.example")); got != 0 {
		t.Fatalf("missing scoped escalation level = %d, want 0", got)
	}
	if got := sess.ScopedThreatScore(adaptiveScopeForHost("missing.example")); got != 0 {
		t.Fatalf("missing scoped threat score = %.1f, want 0", got)
	}

	sess.RecordSignal(session.SignalBlock, 100.0)
	sess.RecordScopedClean("", 1.0)
	if got := sess.ThreatScore(); got >= session.SignalPoints[session.SignalBlock] {
		t.Fatalf("empty-scope clean did not decay global score: %.1f", got)
	}

	sess.SetScopedBlockAll("", true)
	if !sess.BlockAll() {
		t.Fatal("empty-scope block_all did not update the global lane")
	}
	sess.SetScopedBlockAll("", false)
	if sess.BlockAll() {
		t.Fatal("empty-scope block_all clear did not update the global lane")
	}
}

func TestAdaptiveScope_ScopeCardinalityIsBounded(t *testing.T) {
	cfg := adaptiveScopedAirlockConfig()
	p, _ := newAdaptiveScopeProxy(t, cfg)
	sess := scopedSession(t, p)

	// High threshold so individual signals do not escalate; we only care that
	// the per-session scope map cannot grow past the cap.
	const highThreshold = 1_000_000.0
	for i := 0; i < maxAdaptiveScopes+50; i++ {
		sess.RecordScopedSignal(adaptiveScopeForHost(fmt.Sprintf("host-%d.example", i)), session.SignalNearMiss, highThreshold)
	}

	sess.mu.Lock()
	n := len(sess.scopes)
	authoritative := sess.globalSignalsAuthoritative
	sess.mu.Unlock()
	if n > maxAdaptiveScopes+1 {
		t.Fatalf("scope map grew to %d entries, want <= %d", n, maxAdaptiveScopes+1)
	}
	if authoritative {
		t.Fatal("over-cap server signals must not make the aggregate authoritative")
	}
}

func TestAdaptiveScope_OverCapEscalationLatchesOverflowBlockAll(t *testing.T) {
	cfg := adaptiveScopedAirlockConfig()
	p, logger := newAdaptiveScopeProxy(t, cfg)
	sess := scopedSession(t, p)

	const highThreshold = 1_000_000.0
	for i := 0; i < maxAdaptiveScopes; i++ {
		sess.RecordScopedSignal(adaptiveScopeForHost(fmt.Sprintf("host-%d.example", i)), session.SignalNearMiss, highThreshold)
	}

	sess.mu.Lock()
	sess.threatScore = 0
	sess.escalationLevel = 0
	sess.currentThreshold = 0
	sess.globalSignalsAuthoritative = false
	sess.mu.Unlock()

	ep := decide.EscalationParams{
		Threshold: 1.0,
		Logger:    logger,
		Session:   adaptiveSessionKeyLoopback,
		ClientIP:  adaptiveSessionKeyLoopback,
		RequestID: "req-over-cap",
	}
	recordAdaptiveSignalForScope(sess, adaptiveScopeForHost("over-cap.example"), session.SignalBlock, &cfg.AdaptiveEnforcement, &cfg.Airlock, ep)

	sess.mu.Lock()
	blocked := sess.scopes[adaptiveOverflowScope].atBlockAll
	sess.mu.Unlock()
	if !blocked || sess.BlockAll() {
		t.Fatal("over-cap escalation must latch overflow block_all only")
	}
}

func TestAdaptiveScope_OverCapAirlockUsesOverflow(t *testing.T) {
	cfg := adaptiveScopedAirlockConfig()
	p, _ := newAdaptiveScopeProxy(t, cfg)
	sess := scopedSession(t, p)

	for i := 0; i < maxAdaptiveScopes; i++ {
		_ = sess.AirlockForScope(adaptiveScopeForHost(fmt.Sprintf("airlock-%d.example", i)))
	}
	globalAirlock := sess.Airlock()
	overCapAirlock := sess.AirlockForScope(adaptiveScopeForHost("over-cap-airlock.example"))
	if globalAirlock == overCapAirlock {
		t.Fatal("over-cap scoped airlock must not use the global airlock")
	}
}

func TestRecordScopedSignal_MirrorsAggregateScoreWithoutGlobalBlockAll(t *testing.T) {
	cfg := adaptiveScopedAirlockConfig()
	p, logger := newAdaptiveScopeProxy(t, cfg)
	sess := scopedSession(t, p)

	recordPollThreat(p, logger, cfg, "req-threat-1")
	recordPollThreat(p, logger, cfg, "req-threat-2")

	if sess.EscalationLevel() == 0 {
		t.Fatal("aggregate session level did not record scoped threat signals")
	}
	if sess.BlockAll() {
		t.Fatal("aggregate block_all must not be latched by destination-scoped escalation")
	}
}

func TestRecordAdaptiveSignalForScope_LatchesOnlyScopedBlockAll(t *testing.T) {
	cfg := adaptiveScopedAirlockConfig()
	p, logger := newAdaptiveScopeProxy(t, cfg)
	sess := scopedSession(t, p)
	scope := adaptiveScopeForHost(adaptiveScopePollHost)

	ep := decide.EscalationParams{
		Threshold: cfg.AdaptiveEnforcement.EscalationThreshold,
		Logger:    logger,
		Session:   adaptiveSessionKeyLoopback,
		ClientIP:  adaptiveSessionKeyLoopback,
		RequestID: "req-scoped-helper",
	}
	recordAdaptiveSignalForScope(sess, scope, session.SignalBlock, &cfg.AdaptiveEnforcement, &cfg.Airlock, ep)
	recordAdaptiveSignalForScope(sess, scope, session.SignalBlock, &cfg.AdaptiveEnforcement, &cfg.Airlock, ep)

	if sess.BlockAll() {
		t.Fatal("scoped helper must not latch aggregate block_all")
	}

	sess.mu.Lock()
	st := sess.scopes[scope]
	scopedBlocked := st != nil && st.atBlockAll
	sess.mu.Unlock()
	if !scopedBlocked {
		t.Fatal("scoped helper did not latch block_all for the threatened destination")
	}
}

func TestRecordAdaptiveSignalForScope_TriggersConfiguredScopedAirlock(t *testing.T) {
	cfg := adaptiveScopedAirlockConfig()
	p, logger := newAdaptiveScopeProxy(t, cfg)
	sess := scopedSession(t, p)
	scope := adaptiveScopeForHost(adaptiveScopePollHost)

	for _, requestID := range []string{"req-scoped-airlock-1", "req-scoped-airlock-2"} {
		recordAdaptiveSignalForScope(sess, scope, session.SignalBlock, &cfg.AdaptiveEnforcement, &cfg.Airlock, decide.EscalationParams{
			Threshold: cfg.AdaptiveEnforcement.EscalationThreshold,
			Logger:    logger,
			Session:   adaptiveSessionKeyLoopback,
			ClientIP:  adaptiveSessionKeyLoopback,
			RequestID: requestID,
		})
	}

	if got := sess.AirlockForScope(scope).Tier(); got != config.AirlockTierHard {
		t.Fatalf("scoped helper airlock tier = %q, want hard", got)
	}
	if got := sess.AirlockForScope(adaptiveScopeForHost(adaptiveScopeSendHost)).Tier(); got != config.AirlockTierNone {
		t.Fatalf("unrelated scope airlock tier = %q, want none", got)
	}
	trigger, source := sess.AirlockForScope(scope).EntryProvenance()
	if trigger != airlockTriggerOnElevated || source != airlockSourceTriggers {
		t.Fatalf("scoped helper airlock provenance = %q/%q, want %q/%q", trigger, source, airlockTriggerOnElevated, airlockSourceTriggers)
	}
}

func TestTriggerScopedAirlockOnEscalation_SkipsInactiveConfiguration(t *testing.T) {
	scope := adaptiveScopeForHost(adaptiveScopePollHost)
	for _, tc := range []struct {
		name string
		cfg  *config.Airlock
	}{
		{name: "nil configuration"},
		{name: "disabled", cfg: &config.Airlock{}},
		{name: "none trigger", cfg: &config.Airlock{Enabled: true, Triggers: config.AirlockTriggers{OnElevated: config.AirlockTierNone}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sess := &SessionState{}
			_, _, _ = sess.RecordScopedSignal(scope, session.SignalBlock, 3)
			before := sess.AirlockForScope(scope).Tier()
			triggerScopedAirlockOnEscalation(sess, scope, session.EscalationLabel(1), tc.cfg, decide.EscalationParams{})
			got := sess.AirlockForScope(scope).Tier()
			if got != before {
				t.Fatalf("inactive trigger changed airlock tier %q -> %q, want unchanged", before, got)
			}
			if got == config.AirlockTierSoft || got == config.AirlockTierHard || got == config.AirlockTierDrain {
				t.Fatalf("inactive trigger entered active airlock tier %q", got)
			}
		})
	}
}

func TestRecordAdaptiveSignalForScope_GlobalFallbackRecorder(t *testing.T) {
	rec := &interceptMockRecorder{escalateOnNext: true}
	ep := decide.EscalationParams{Threshold: 1.0}

	recordAdaptiveSignalForScope(rec, adaptiveScopeForHost(adaptiveScopePollHost), session.SignalNearMiss, nil, nil, ep)

	if len(rec.signals) != 1 || rec.signals[0] != session.SignalNearMiss {
		t.Fatalf("global fallback recorder signals = %v, want [near_miss]", rec.signals)
	}
	if rec.level != 1 {
		t.Fatalf("global fallback recorder level = %d, want 1", rec.level)
	}
}

func TestAdaptiveScope_HelperFallbackBranches(t *testing.T) {
	cfg := adaptiveScopedAirlockConfig()
	p, logger := newAdaptiveScopeProxy(t, cfg)
	sess := scopedSession(t, p)
	scope := adaptiveScopeForHost(adaptiveScopePollHost)

	recordCleanForAdaptiveScope(nil, scope, &cfg.AdaptiveEnforcement, true, adaptiveRecoveryContext{assessment: benignRecoveryAssessment()})

	generic := &interceptMockRecorder{}
	recordCleanForAdaptiveScope(generic, scope, &cfg.AdaptiveEnforcement, true, adaptiveRecoveryContext{assessment: benignRecoveryAssessment()})
	if !generic.cleanCalled {
		t.Fatal("generic recorder clean fallback was not called")
	}

	if got := airlockTierForScope(nil, scope); got != config.AirlockTierNone {
		t.Fatalf("nil airlock tier = %q, want none", got)
	}
	if got := airlockTierForScope(sess, scope); got != config.AirlockTierNone {
		t.Fatalf("empty scoped airlock tier = %q, want none", got)
	}
	if changed, _, _ := sess.AirlockForScope(scope).ForceSetTier(config.AirlockTierHard); !changed {
		t.Fatal("ForceSetTier(hard) unexpectedly returned changed=false")
	}
	if got := airlockTierForScope(sess, scope); got != config.AirlockTierHard {
		t.Fatalf("scoped airlock tier = %q, want hard", got)
	}

	ep := decide.EscalationParams{
		Threshold: cfg.AdaptiveEnforcement.EscalationThreshold,
		Logger:    logger,
		Session:   adaptiveSessionKeyLoopback,
		ClientIP:  adaptiveSessionKeyLoopback,
		RequestID: "req-helper-branches",
	}
	recordAdaptiveSignalForScope(sess, "", session.SignalBlock, &cfg.AdaptiveEnforcement, &cfg.Airlock, ep)
	if sess.ThreatScore() == 0 {
		t.Fatal("empty-scope adaptive signal did not fall back to the global score")
	}
}

func TestInterceptRecordSignal_UsesDestinationScope(t *testing.T) {
	cfg := adaptiveScopedAirlockConfig()
	p, logger := newAdaptiveScopeProxy(t, cfg)
	sess := scopedSession(t, p)

	ic := &InterceptContext{
		TargetHost: adaptiveScopePollHost,
		Config:     cfg,
		Logger:     logger,
		Recorder:   sess,
		ClientIP:   adaptiveSessionKeyLoopback,
		RequestID:  "req-intercept-scope",
	}
	interceptRecordSignal(ic, session.SignalBlock)
	interceptRecordSignal(ic, session.SignalBlock)

	if got := interceptEscalationLevel(ic); got != 1 {
		t.Fatalf("poll intercept level = %d, want 1", got)
	}
	ic.TargetHost = adaptiveScopeSendHost
	if got := interceptEscalationLevel(ic); got != 0 {
		t.Fatalf("unrelated intercept level = %d, want 0", got)
	}

	sess.mu.Lock()
	authoritative := sess.globalSignalsAuthoritative
	sess.mu.Unlock()
	if authoritative {
		t.Fatal("intercept scoped signal should not make the aggregate lane authoritative")
	}
}

func TestAdaptiveScope_ScopedSnapshotsExposeAirlockState(t *testing.T) {
	cfg := adaptiveScopedAirlockConfig()
	p, logger := newAdaptiveScopeProxy(t, cfg)
	sess := scopedSession(t, p)

	recordPollThreat(p, logger, cfg, "req-threat-1")
	recordPollThreat(p, logger, cfg, "req-threat-2")

	snaps := sess.ScopedSnapshots()
	if len(snaps) != 1 {
		t.Fatalf("scoped snapshots = %d, want 1", len(snaps))
	}
	if snaps[0].Scope != adaptiveScopeForHost(adaptiveScopePollHost) {
		t.Fatalf("scope = %q, want %q", snaps[0].Scope, adaptiveScopeForHost(adaptiveScopePollHost))
	}
	if snaps[0].AirlockTier != config.AirlockTierHard {
		t.Fatalf("airlock tier = %q, want hard", snaps[0].AirlockTier)
	}
	if snaps[0].EscalationLevel != session.EscalationLabel(1) {
		t.Fatalf("escalation level = %q, want elevated", snaps[0].EscalationLevel)
	}
}

func TestAdaptiveScope_TryDeescalateScopedAirlocks(t *testing.T) {
	cfg := adaptiveScopedAirlockConfig()
	p, _ := newAdaptiveScopeProxy(t, cfg)
	sess := scopedSession(t, p)

	if changes := sess.TryDeescalateScopedAirlocks(&config.AirlockTimers{}); len(changes) != 0 {
		t.Fatalf("empty scoped airlock deescalation changes = %d, want 0", len(changes))
	}

	scope := adaptiveScopeForHost(adaptiveScopePollHost)
	if changed, _, _ := sess.AirlockForScope(scope).ForceSetTier(config.AirlockTierHard); !changed {
		t.Fatal("ForceSetTier(hard) unexpectedly returned changed=false")
	}
	sess.mu.Lock()
	sess.scopes[scope].airlock.enteredAt = time.Now().Add(-time.Hour)
	sess.mu.Unlock()

	changes := sess.TryDeescalateScopedAirlocks(&config.AirlockTimers{HardMinutes: 1})
	if len(changes) != 1 {
		t.Fatalf("scoped airlock deescalation changes = %d, want 1", len(changes))
	}
	if changes[0].scope != scope || changes[0].from != config.AirlockTierHard || changes[0].to != config.AirlockTierSoft {
		t.Fatalf("unexpected scoped airlock change: %+v", changes[0])
	}
}

func TestAdaptiveScope_CleanRecoveryDoesNotCoolDifferentScope(t *testing.T) {
	sess := &SessionState{}
	hotScope := adaptiveScopeForHost(adaptiveScopePollHost)
	cleanScope := adaptiveScopeForHost(adaptiveScopeSendHost)
	blockAllCheck := func(level int) bool { return level >= 3 }

	sess.RecordScopedSignal(hotScope, session.SignalBlock, 5)
	sess.RecordScopedSignal(hotScope, session.SignalBlock, 5)
	if got := sess.EffectiveEscalationLevel(hotScope); got != 1 {
		t.Fatalf("hot scope level = %d, want elevated", got)
	}

	for range 10 {
		if changed, _, _ := sess.RecordScopedCleanWithRecovery(cleanScope, 0, 1, blockAllCheck); changed {
			t.Fatal("clean traffic to an unrelated scope must not de-escalate the hot scope")
		}
	}
	if got := sess.EffectiveEscalationLevel(hotScope); got != 1 {
		t.Fatalf("hot scope level after unrelated clean traffic = %d, want elevated", got)
	}
}

func TestRecordCleanForAdaptiveScope_IneligibleCleanDoesNotRecover(t *testing.T) {
	scope := adaptiveScopeForHost(adaptiveScopePollHost)
	cfg := config.AdaptiveEnforcement{
		Enabled:                   true,
		DecayPerCleanRequest:      0.5,
		CleanRequestsToDeescalate: 1,
	}
	sess := &SessionState{}
	recordAdaptiveSignalForScope(sess, scope, session.SignalBlock, &cfg, nil, decide.EscalationParams{Threshold: 3})
	if got := sess.EffectiveEscalationLevel(scope); got != 1 {
		t.Fatalf("level after setup = %d, want elevated", got)
	}
	beforeScore := sess.ScopedThreatScore(scope)

	for _, reason := range []string{"unscannable_passthrough", "budget_truncated", "opaque_connect"} {
		t.Run(reason, func(t *testing.T) {
			recordCleanForAdaptiveScope(sess, scope, &cfg, false, adaptiveRecoveryContext{reason: reason})
			if got := sess.EffectiveEscalationLevel(scope); got != 1 {
				t.Fatalf("ineligible %s clean de-escalated to level %d, want elevated", reason, got)
			}
		})
	}
	if got := sess.ScopedThreatScore(scope); got != beforeScore {
		t.Fatalf("unassessed traffic must not decay score: before %.1f after %.1f", beforeScore, got)
	}

	recordCleanForAdaptiveScope(sess, scope, &cfg, true, adaptiveRecoveryContext{assessment: benignRecoveryAssessment(), reason: adaptiveRecoveryClean})
	if got := sess.EffectiveEscalationLevel(scope); got != 0 {
		t.Fatalf("eligible fully scanned clean level = %d, want normal", got)
	}
}

func TestRecordCleanForAdaptiveScope_CleanRecoveryObservable(t *testing.T) {
	scope := adaptiveScopeForHost(adaptiveScopePollHost)
	sessionKey := "agent|10.0.0.1"
	cfg := config.AdaptiveEnforcement{
		Enabled:                   true,
		DecayPerCleanRequest:      0.5,
		CleanRequestsToDeescalate: 1,
	}
	sess := &SessionState{key: sessionKey}
	m := metrics.New()
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	logger, err := audit.New("json", "file", logPath, true, true)
	if err != nil {
		t.Fatalf("audit logger: %v", err)
	}

	recordAdaptiveSignalForScope(sess, scope, session.SignalBlock, &cfg, nil, decide.EscalationParams{
		Threshold: 3,
		Metrics:   m,
		Session:   sessionKey,
	})

	recordCleanForAdaptiveScope(sess, scope, &cfg, true, adaptiveRecoveryContext{
		assessment: benignRecoveryAssessment(),
		sessionKey: sessionKey,
		scope:      scope,
		reason:     adaptiveRecoveryClean,
		clientIP:   "10.0.0.1",
		requestID:  "req-clean",
		logger:     logger,
		metrics:    m,
	})

	if got := sess.EffectiveEscalationLevel(scope); got != 0 {
		t.Fatalf("level after clean recovery = %d, want normal", got)
	}
	wantCounter := `pipelock_session_auto_deescalation_total{from="elevated",to="normal"} 1`
	if !scrapeMetric(t, m, wantCounter) {
		t.Fatalf("missing clean recovery metric %q", wantCounter)
	}
	events := sess.RecentEvents()
	if len(events) != 1 {
		t.Fatalf("recent events = %d, want 1", len(events))
	}
	if events[0].Kind != "adaptive_deescalate" || events[0].Type != adaptiveRecoveryClean || events[0].Target != scope || events[0].Detail != "elevated->normal" {
		t.Fatalf("unexpected recovery event: %+v", events[0])
	}
	logger.Close()
	data, err := os.ReadFile(filepath.Clean(logPath))
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	for _, want := range []string{`"event":"adaptive_recovery"`, `"reason":"clean_request_recovery"`, `"session":"` + sessionKey + `"`, `"scope":"` + scope + `"`} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("audit log missing %s: %s", want, data)
		}
	}
}

type cleanRecoveryRecorder struct {
	recordCleanCalls int
	recoverCalls     int
}

func (r *cleanRecoveryRecorder) RecordSignal(_ session.SignalType, _ float64) (bool, string, string) {
	return false, "", ""
}

func (r *cleanRecoveryRecorder) RecordClean(_ float64) {
	r.recordCleanCalls++
}

func (r *cleanRecoveryRecorder) EscalationLevel() int {
	return 1
}

func (r *cleanRecoveryRecorder) ThreatScore() float64 {
	return 1
}

func (r *cleanRecoveryRecorder) RecordCleanWithRecovery(_ float64, _ int, _ func(int) bool) (bool, int, int) {
	r.recoverCalls++
	return true, 1, 0
}

type plainCleanRecorder struct {
	recordCleanCalls int
}

func (r *plainCleanRecorder) RecordSignal(_ session.SignalType, _ float64) (bool, string, string) {
	return false, "", ""
}

func (r *plainCleanRecorder) RecordClean(_ float64) {
	r.recordCleanCalls++
}

func (r *plainCleanRecorder) EscalationLevel() int {
	return 0
}

func (r *plainCleanRecorder) ThreatScore() float64 {
	return 0
}

func TestRecordCleanForAdaptiveScope_NonSessionRecorderBranches(t *testing.T) {
	cfg := config.AdaptiveEnforcement{
		Enabled:                   true,
		DecayPerCleanRequest:      0.5,
		CleanRequestsToDeescalate: 1,
	}

	t.Run("unassessed_does_not_decay", func(t *testing.T) {
		rec := &cleanRecoveryRecorder{}
		recordCleanForAdaptiveScope(rec, "", &cfg, false, adaptiveRecoveryContext{})
		if rec.recordCleanCalls != 0 {
			t.Fatalf("RecordClean calls = %d, want 0", rec.recordCleanCalls)
		}
		if rec.recoverCalls != 0 {
			t.Fatalf("RecordCleanWithRecovery calls = %d, want 0", rec.recoverCalls)
		}
	})

	t.Run("ineligible_benign_does_not_decay", func(t *testing.T) {
		rec := &cleanRecoveryRecorder{}
		recordCleanForAdaptiveScope(rec, "", &cfg, false, adaptiveRecoveryContext{assessment: benignRecoveryAssessment()})
		if rec.recordCleanCalls != 0 || rec.recoverCalls != 0 {
			t.Fatalf("ineligible benign credit: RecordClean=%d RecordCleanWithRecovery=%d, want 0/0", rec.recordCleanCalls, rec.recoverCalls)
		}
	})

	t.Run("eligible_clean_recoverer_emits_metric", func(t *testing.T) {
		rec := &cleanRecoveryRecorder{}
		m := metrics.New()
		recordCleanForAdaptiveScope(rec, "", &cfg, true, adaptiveRecoveryContext{
			assessment: benignRecoveryAssessment(),
			reason:     adaptiveRecoveryClean,
			metrics:    m,
		})
		if rec.recoverCalls != 1 {
			t.Fatalf("RecordCleanWithRecovery calls = %d, want 1", rec.recoverCalls)
		}
		wantCounter := `pipelock_session_auto_deescalation_total{from="elevated",to="normal"} 1`
		if !scrapeMetric(t, m, wantCounter) {
			t.Fatalf("missing clean recovery metric %q", wantCounter)
		}
	})

	t.Run("eligible_plain_recorder_decays", func(t *testing.T) {
		rec := &plainCleanRecorder{}
		recordCleanForAdaptiveScope(rec, "", &cfg, true, adaptiveRecoveryContext{assessment: benignRecoveryAssessment()})
		if rec.recordCleanCalls != 1 {
			t.Fatalf("RecordClean calls = %d, want 1", rec.recordCleanCalls)
		}
	})
}

func TestAdaptiveBlockSignal_SeverityWeightingIsOptInAndFailClosed(t *testing.T) {
	for _, tt := range []struct {
		name string
		cfg  *config.AdaptiveEnforcement
		res  scanner.Result
		want session.SignalType
	}{
		{
			name: "disabled uses old hard block signal",
			cfg:  &config.AdaptiveEnforcement{SeverityWeightedSignals: false},
			res:  scanner.Result{Allowed: false, Scanner: scanner.ScannerEntropy},
			want: session.SignalBlock,
		},
		{
			name: "known noisy entropy can be downweighted when enabled",
			cfg:  &config.AdaptiveEnforcement{SeverityWeightedSignals: true},
			res:  scanner.Result{Allowed: false, Scanner: scanner.ScannerEntropy},
			want: session.SignalBlockLowSeverity,
		},
		{
			name: "unknown scanner fails closed to old hard block",
			cfg:  &config.AdaptiveEnforcement{SeverityWeightedSignals: true},
			res:  scanner.Result{Allowed: false, Scanner: "future_scanner"},
			want: session.SignalBlock,
		},
		{
			name: "critical dlp stays old hard block",
			cfg:  &config.AdaptiveEnforcement{SeverityWeightedSignals: true},
			res:  scanner.Result{Allowed: false, Scanner: scanner.ScannerDLP},
			want: session.SignalBlock,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := adaptiveBlockSignal(tt.res, tt.cfg); got != tt.want {
				t.Fatalf("adaptiveBlockSignal() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestAdaptiveScope_AggregateCriticalAcrossDestinationsDeniesNoDestination pins
// the documented destination-scoped model: block_all and airlock quarantine
// are decided per destination scope. Findings spread thinly over many
// destinations lift the session's aggregate score to critical without any one
// destination reaching it, so no destination (including a fresh one) is denied
// or quarantined. The same score concentrated on one destination does latch
// block_all and the hard airlock tier for that destination, and only that one.
func TestAdaptiveScope_AggregateCriticalAcrossDestinationsDeniesNoDestination(t *testing.T) {
	cfg := adaptiveConfig()
	cfg.Airlock.Enabled = true
	cfg.Airlock.Triggers.OnHigh = config.AirlockTierSoft
	cfg.Airlock.Triggers.OnCritical = config.AirlockTierHard
	p, logger := newAdaptiveScopeProxy(t, cfg)
	sess := scopedSession(t, p)

	ep := decide.EscalationParams{
		Threshold: cfg.AdaptiveEnforcement.EscalationThreshold,
		Logger:    logger,
		Session:   adaptiveSessionKeyLoopback,
		ClientIP:  adaptiveSessionKeyLoopback,
	}
	record := func(host string) {
		recordAdaptiveSignalForScope(sess, adaptiveScopeForHost(host), session.SignalBlock, &cfg.AdaptiveEnforcement, &cfg.Airlock, ep)
	}
	const criticalLevel = 3
	denied := func(host string) (bool, string) {
		scope := adaptiveScopeForHost(host)
		sess.mu.Lock()
		st := sess.scopes[scope]
		blockAll := st != nil && st.atBlockAll
		sess.mu.Unlock()
		return blockAll, sess.AirlockForScope(scope).Tier()
	}

	// One block (3 points) per destination stays below the 5-point threshold
	// of every scope, but eight of them put the aggregate past 4x threshold.
	hosts := make([]string, 0, 8)
	for i := 0; i < 8; i++ {
		host := fmt.Sprintf("spread-%d.example", i)
		hosts = append(hosts, host)
		record(host)
	}
	if got := sess.EscalationLevel(); got != criticalLevel {
		t.Fatalf("aggregate escalation level = %d, want critical (%d)", got, criticalLevel)
	}
	if sess.BlockAll() {
		t.Fatal("aggregate block_all must stay unlatched when no destination is critical")
	}
	for _, host := range append(hosts, "fresh.example") {
		scope := adaptiveScopeForHost(host)
		if got := sess.EffectiveEscalationLevel(scope); got != 0 {
			t.Fatalf("%s effective level = %d, want 0", host, got)
		}
		blockAll, tier := denied(host)
		if blockAll || tier != config.AirlockTierNone {
			t.Fatalf("%s block_all=%t airlock=%q, want neither", host, blockAll, tier)
		}
	}

	// Positive control: one destination carrying the same pressure itself.
	const hot = "hot.example"
	hotScope := adaptiveScopeForHost(hot)
	for i := 0; i < 8 && sess.EffectiveEscalationLevel(hotScope) < criticalLevel; i++ {
		record(hot)
	}
	if got := sess.EffectiveEscalationLevel(hotScope); got != criticalLevel {
		t.Fatalf("hot destination level = %d, want critical (%d)", got, criticalLevel)
	}
	blockAll, tier := denied(hot)
	if !blockAll || tier != config.AirlockTierHard {
		t.Fatalf("hot destination block_all=%t airlock=%q, want block_all and hard", blockAll, tier)
	}
	if blockAll, tier := denied("fresh.example"); blockAll || tier != config.AirlockTierNone {
		t.Fatalf("fresh destination block_all=%t airlock=%q after the hot one latched, want neither", blockAll, tier)
	}
}

func TestAdaptiveScope_CleanAdmissionPreservesLaneBudget(t *testing.T) {
	cfg := adaptiveScopedAirlockConfig()
	cfg.Airlock.Triggers.OnElevated = config.AirlockTierDrain
	cfg.Airlock.Triggers.OnHigh = config.AirlockTierDrain
	p, logger := newAdaptiveScopeProxy(t, cfg)
	sess := scopedSession(t, p)

	for i := range 2000 {
		scope := adaptiveScopeForHost(fmt.Sprintf("clean-%d.vendor.example", i))
		if got := airlockTierForScope(sess, scope); got != config.AirlockTierNone {
			t.Fatalf("clean admission %d tier = %q, want none", i, got)
		}
	}
	if got := len(sess.ScopedSnapshots()); got != 0 {
		t.Fatalf("2000 clean admissions consumed %d lanes, want 0", got)
	}

	recordPollThreat(p, logger, cfg, "req-poll-1")
	recordPollThreat(p, logger, cfg, "req-poll-2")
	for _, tc := range []struct {
		host string
		want string
	}{
		{adaptiveScopePollHost, config.AirlockTierDrain},
		{"clean-0.vendor.example", config.AirlockTierNone},
		{"fresh.vendor.example", config.AirlockTierNone},
	} {
		t.Run(tc.host, func(t *testing.T) {
			got := airlockTierForScope(sess, adaptiveScopeForHost(tc.host))
			if got != tc.want {
				t.Fatalf("tier = %q, want %q", got, tc.want)
			}
			allowed, reason := ClassifyAction(got, http.MethodGet, TransportForward, false)
			if allowed != (tc.want == config.AirlockTierNone) {
				t.Fatalf("GET allowed = %t (%s), tier %q", allowed, reason, got)
			}
		})
	}
	if lanes := sess.ScopedSnapshots(); len(lanes) != 1 || lanes[0].Scope != adaptiveScopeForHost(adaptiveScopePollHost) {
		t.Fatalf("scored destination did not get its own lane: %+v", lanes)
	}
}

func TestAdaptiveScope_ConnectionRegistration(t *testing.T) {
	const scope = "destination:active.vendor.example"
	const other = "destination:other.vendor.example"
	for _, tc := range []struct {
		name       string
		escalate   func(*SessionState)
		closeFirst bool
		wantCutoff bool
	}{
		{"destination", func(s *SessionState) {
			s.RecordScopedSignal(scope, session.SignalBlock, 1)
			s.escalateAirlockForScope(scope, config.AirlockTierDrain, "test")
		}, false, true},
		{"unrelated destination", func(s *SessionState) {
			s.escalateAirlockForScope(other, config.AirlockTierHard, "test")
		}, false, false},
		{"session", func(s *SessionState) {
			s.EscalateAirlock(config.AirlockTierDrain, "test")
		}, false, true},
		{"session with a scored destination", func(s *SessionState) {
			// The destination has its own lane, which still admits it.
			s.RecordScopedSignal(scope, session.SignalBlock, 1)
			s.EscalateAirlock(config.AirlockTierDrain, "test")
			if tier := airlockTierForScope(s, scope); tier != config.AirlockTierNone {
				t.Errorf("scored destination tier = %q, want none", tier)
			}
		}, false, false},
		{"operator", func(s *SessionState) {
			s.ForceSetAirlockTierAllScopes(config.AirlockTierDrain, "test", airlockSourceAdminAPI)
		}, false, true},
		{"connection closed", func(s *SessionState) {
			s.escalateAirlockForScope(scope, config.AirlockTierDrain, "test")
		}, true, false},
		{"reset", func(s *SessionState) { s.Reset(false) }, false, false},
		{"terminate", func(s *SessionState) { s.Reset(true) }, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &SessionState{airlock: *NewAirlockState()}
			airlockTierForScope(s, scope)
			cancelled := false
			unregister := s.registerAirlockCancel(" DESTINATION:ACTIVE.VENDOR.EXAMPLE ", func() { cancelled = true })
			defer unregister()
			if tc.closeFirst {
				unregister()
			}
			if got := len(s.ScopedSnapshots()); got != 0 {
				t.Fatalf("read and registration consumed %d lanes", got)
			}
			tc.escalate(s)
			if cancelled != tc.wantCutoff {
				t.Fatalf("cancelled = %t, want %t", cancelled, tc.wantCutoff)
			}
		})
	}

	t.Run("concurrent registration and escalation", func(t *testing.T) {
		s := &SessionState{airlock: *NewAirlockState()}
		cancelled := make(chan struct{})
		var unregister func()
		var workers sync.WaitGroup
		workers.Go(func() {
			unregister = s.registerAirlockCancel(scope, func() { close(cancelled) })
		})
		workers.Go(func() {
			s.escalateAirlockForScope(scope, config.AirlockTierDrain, "test")
		})
		workers.Wait()
		defer unregister()
		select {
		case <-cancelled:
		default:
			t.Fatal("registration escaped concurrent drain")
		}
	})

	// A connection that outlives a release or a reset is still cut by the next
	// quarantine of its destination.
	for name, recoverSession := range map[string]func(*SessionState){
		"operator release": func(s *SessionState) {
			s.ForceSetAirlockTierAllScopes(config.AirlockTierNone, "test", airlockSourceAdminAPI)
		},
		"airlock turned off": func(s *SessionState) { s.releaseAirlockLanes("test", airlockSourceAdminAPI) },
		"reset":              func(s *SessionState) { s.Reset(false) },
	} {
		t.Run("cut after recovery/"+name, func(t *testing.T) {
			s := &SessionState{airlock: *NewAirlockState()}
			cancelled := 0
			s.registerAirlockCancel(scope, func() { cancelled++ })
			s.escalateAirlockForScope(scope, config.AirlockTierSoft, "test")
			recoverSession(s)
			if cancelled != 0 {
				t.Fatal("recovery cut an open connection")
			}
			s.escalateAirlockForScope(scope, config.AirlockTierDrain, "test")
			if cancelled != 1 {
				t.Fatalf("connection cut %d times after a later quarantine, want 1", cancelled)
			}
		})
	}

	// Closing a connection can wait on its peer. The callback reads the session,
	// which would deadlock if it still ran under the session lock.
	for name, cut := range map[string]func(*SessionState){
		"escalation": func(s *SessionState) { s.escalateAirlockForScope(scope, config.AirlockTierDrain, "test") },
		"operator": func(s *SessionState) {
			s.ForceSetAirlockTierAllScopes(config.AirlockTierDrain, "test", airlockSourceAdminAPI)
		},
		"already drained": func(s *SessionState) {
			s.escalateAirlockForScope(scope, config.AirlockTierDrain, "test")
			s.registerAirlockCancel(scope, func() { airlockTierForScope(s, other) })
		},
	} {
		t.Run("teardown leaves the session usable/"+name, func(t *testing.T) {
			s := &SessionState{airlock: *NewAirlockState()}
			var during string
			s.registerAirlockCancel(scope, func() { during = airlockTierForScope(s, scope) })
			done := make(chan struct{})
			go func() { defer close(done); cut(s) }()
			select {
			case <-done:
			case <-time.After(testwait.Deadline(5 * time.Second)):
				t.Fatal("teardown ran under the session lock")
			}
			if during != config.AirlockTierDrain {
				t.Fatalf("tier during teardown = %q, want drain", during)
			}
		})
	}

	t.Run("many open connections stay open until the cutoff", func(t *testing.T) {
		const open = 3000
		s := &SessionState{airlock: *NewAirlockState()}
		cancelled := 0
		var unregister []func()
		for range open {
			unregister = append(unregister, s.registerAirlockCancel(scope, func() { cancelled++ }))
		}
		if cancelled != 0 {
			t.Fatalf("%d connections closed before any cutoff", cancelled)
		}
		for _, closed := range unregister[:open/2] {
			closed()
		}
		s.escalateAirlockForScope(scope, config.AirlockTierDrain, "test")
		if cancelled != open/2 || len(s.airlockConnections) != 0 {
			t.Fatalf("cancelled %d with %d still tracked, want %d and 0", cancelled, len(s.airlockConnections), open/2)
		}
	})
}

// These operations also hold the manager lock, which every other session needs
// for admission.
func TestSessionTerminate_ClosesConnectionsUnlocked(t *testing.T) {
	const key = "agent|10.0.0.1"
	for name, terminate := range map[string]func(*SessionManager) error{
		"one session": func(sm *SessionManager) error {
			_, found, err := sm.SnapshotAndResetIfResettable(key)
			if !found {
				return errors.New("session not found")
			}
			return err
		},
		"operator drain": func(sm *SessionManager) error {
			if _, changed, _, _ := sm.ForceSetAirlockTier(key, config.AirlockTierDrain); !changed {
				return errors.New("tier unchanged")
			}
			return nil
		},
		"reset helper": func(sm *SessionManager) error {
			if _, found := sm.ResetSession(key); !found {
				return errors.New("session not found")
			}
			return nil
		},
		"recorder reset": func(sm *SessionManager) error {
			sm.GetOrCreate(key).Reset(true)
			return nil
		},
		"all sessions": func(sm *SessionManager) error {
			if reset, _ := sm.ResetAllIdentitySessions(); reset != 1 {
				return fmt.Errorf("reset %d sessions, want 1", reset)
			}
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			sm := NewSessionManager(testSessionConfig(), nil, metrics.New(), SessionManagerOptions{AirlockCfg: &config.Airlock{Enabled: true}})
			defer sm.Close()
			sess := sm.GetOrCreate(key)
			closed := 0
			for range 2 {
				sess.registerAirlockCancel("destination:api.vendor.example", func() {
					sm.GetOrCreate("other|10.0.0.2").airlockTierForScope("")
					sess.airlockTierForScope("")
					closed++
				})
			}
			done := make(chan error, 1)
			go func() { done <- terminate(sm) }()
			select {
			case err := <-done:
				if err != nil || closed != 2 {
					t.Fatalf("closed %d of 2 connections, err = %v", closed, err)
				}
			case <-time.After(testwait.Deadline(5 * time.Second)):
				t.Fatal("connections were closed under a session or manager lock")
			}
		})
	}
}
