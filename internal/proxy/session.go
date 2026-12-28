// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/decide"
	"github.com/luckyPipewrench/pipelock/internal/envelope"
	"github.com/luckyPipewrench/pipelock/internal/identitykey"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/proxy/baseline"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

// SessionResult is the outcome of session profiling and adaptive signal recording.
type SessionResult struct {
	capacityDenied bool
	recorder       *SessionState // recorder actually updated, retained across manager replacement
	Blocked        bool          // session-level block (anomaly in block mode)
	Detail         string        // human-readable reason
	Level          int           // current escalation level for downstream UpgradeAction()
	AutoRecoverAt  time.Time     // estimated adaptive level recovery time, when available
	RecoverHint    string        // operator-facing recovery hint
}

func (r SessionResult) blockResponse() (blockreason.Info, int) {
	if r.capacityDenied {
		return blockInfoFor(blockreason.DataBudget, sessionCapacityLayer), http.StatusServiceUnavailable
	}
	return blockInfoFor(blockreason.SessionAnomaly, "session_profiling"), http.StatusForbidden
}

// logSessionProfilingRefusal records the terminal verdict. The same anomaly
// can be logged when the decision is only to warn.
func logSessionProfilingRefusal(log *audit.Logger, clientIP, requestID, reason string) {
	log.LogBlocked(audit.NewClientRequestLogContext("", clientIP, requestID), scanner.AuditSessionAnomaly, reason)
}

// Anomaly represents a behavioral anomaly detected in a session.
type Anomaly struct {
	Type   string  // domain_burst, ip_domain_burst
	Detail string  // human-readable description
	Score  float64 // anomaly score contribution
}

// maxRecentEvents caps the per-session event ring buffer. Operators viewing
// an airlocked session through `pipelock session inspect` see the last N
// notable events (blocks, anomalies, airlock transitions); older entries are
// discarded to bound memory growth on long-lived sessions.
const maxRecentEvents = 20

const adaptiveClassificationObserve = "observe"

const sessionCapacityLayer = "session_capacity"

var cooperativeToolUserAgentPattern = regexp.MustCompile(`(?i)^(?:yt-dlp|python-requests|pip|npm|pnpm|apt|dnf|curl|git)/`)

func isCooperativeToolBurstUserAgent(userAgent string) bool {
	return cooperativeToolUserAgentPattern.MatchString(strings.TrimSpace(userAgent))
}

func signalForSessionAnomaly(anomalyType string, cooperative bool) (session.SignalType, bool) {
	switch anomalyType {
	case "domain_burst":
		if cooperative {
			return session.SignalDomainAnomalyCooperative, true
		}
		return session.SignalDomainAnomaly, true
	case "ip_domain_burst":
		if cooperative {
			return session.SignalIPDomainAnomalyCooperative, true
		}
		return session.SignalIPDomainAnomaly, true
	default:
		return 0, false
	}
}

// SessionEvent is a structured record of a notable event on a session used
// by the operator admin API to explain airlock state and recent activity.
// Events are pushed into a bounded ring buffer on SessionState and read out
// in chronological order (oldest first).
type SessionEvent struct {
	At       time.Time `json:"at"`
	Kind     string    `json:"kind"`           // e.g. "block", "anomaly", "airlock_enter"
	Type     string    `json:"type,omitempty"` // subtype for anomaly/block events
	Target   string    `json:"target"`         // hostname, tool name, or transport where observed
	Detail   string    `json:"detail"`         // short human-readable description
	Severity string    `json:"severity"`       // info / warn / critical, mirrors audit severity
	Score    float64   `json:"score"`          // scanner score at time of event (0 when N/A)
}

// AdaptiveScopeSnapshot is an operator-facing view of one scoped adaptive
// lane. HTTP transports use destination scopes so an airlock on one upstream
// does not blackhole unrelated control-plane or send-path traffic.
type AdaptiveScopeSnapshot struct {
	Scope              string    `json:"scope"`
	ThreatScore        float64   `json:"threat_score"`
	EscalationLevel    string    `json:"escalation_level"`
	EscalationLevelInt int       `json:"escalation_level_int"`
	BlockAll           bool      `json:"block_all"`
	AutoRecoverAt      time.Time `json:"auto_recover_at,omitempty"`
	AirlockTier        string    `json:"airlock_tier"`
	AirlockEnteredAt   time.Time `json:"airlock_entered_at,omitempty"`
}

type adaptiveScopeState struct {
	threatScore      float64
	escalationLevel  int
	currentThreshold float64
	lastEscalation   time.Time
	lastSignal       time.Time
	cleanRequests    int
	atBlockAll       bool
	airlock          AirlockState
}

// sessionMutex behaves like sync.Mutex in production. Tests can install an
// onBlocked callback to observe that a caller actually contended on the lock.
type sessionMutex struct {
	sync.Mutex
	onBlocked func()
}

func (m *sessionMutex) Lock() {
	if m.onBlocked == nil {
		m.Mutex.Lock()
		return
	}
	if m.TryLock() {
		return
	}
	m.onBlocked()
	m.Mutex.Lock()
}

// SessionState tracks behavioral state for a single agent session.
type SessionState struct {
	slackIdentity           *slackIdentityProof // guarded by mu
	slackIdentityGeneration uint64              // guarded by mu
	mu                      sessionMutex
	key                     string
	kind                    string // "identity" or "invocation" - set at creation, not inferred from key
	created                 time.Time
	lastActivity            time.Time

	// Domain tracking (rolling window)
	domainWindows []domainEntry
	lastBurstAt   time.Time // cooldown: fire burst anomaly once per window

	// Adaptive enforcement
	threatScore      float64
	escalationLevel  int // 0=normal, 1=first escalation, etc.
	currentThreshold float64
	lastEscalation   time.Time // when the current level was reached
	lastSignal       time.Time // latest signal that added score
	// adaptiveCfg is the owning manager's live adaptive configuration, used to
	// expire residual scores before any writer adds points. Nil for sessions
	// built outside a manager; those rely on the recovery paths alone.
	adaptiveCfg                *atomic.Pointer[config.AdaptiveEnforcement]
	airlockCfg                 *atomic.Pointer[config.Airlock]
	residualRecovery           adaptiveRecoveryContext // immutable manager-owned reporting context
	cleanRequests              int
	atBlockAll                 bool // true when current level has block_all=true
	globalSignalsAuthoritative bool
	scopes                     map[string]*adaptiveScopeState
	airlockConnections         map[*airlockConnection]struct{}
	overflowMembers            map[string]struct{}
	overflowSaturated          bool
	// classifiedDenials remembers the first scored denial per destination
	// and finding fingerprint so retries of the same already-enforced
	// block do not keep adding SignalBlock. Bounded; unknown fingerprints
	// past the cap still score (fail closed).
	classifiedDenials map[string]struct{}

	// Behavioral baseline accumulation - collected per-session for
	// baseline learning and deviation checking.
	requestCount int
	bytesTotal   int64
	toolCalls    int
	uniqueTools  map[string]struct{}

	// Graduated quarantine state.
	airlock AirlockState

	// Sticky taint state used for exposure-based policy escalation.
	risk session.SessionRisk

	// Task-boundary state for taint overrides and evidence binding.
	task             session.TaskContext
	runtimeOverrides []session.TrustOverride
	taskSubject      string
	taskPermissions  []session.TaskPermission
	// heldExposure is the latest observation of each response still being
	// delivered. BeginNewTask re-applies it under the same lock that clears
	// risk, so no policy snapshot sees a new task without the exposure of a
	// response that is still reaching the client.
	heldExposure map[uint64]heldResponseExposure
	heldSeq      uint64

	// recentEvents is a bounded ring buffer of notable events (blocks,
	// anomalies, airlock transitions). Read by the operator admin API to
	// populate inspect/explain responses - written by recordSessionActivity
	// and the airlock trigger path.
	recentEvents []SessionEvent
}

// IsResettable returns whether this session can be reset via the admin API.
// Only identity sessions are resettable; invocation sessions (MCP transport)
// are ephemeral and not meaningful to reset.
func (s *SessionState) IsResettable() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.kind == sessionKindIdentity
}

// Airlock returns a pointer to the session's airlock state for tier checks
// and transitions. The returned pointer is stable for the session's lifetime.
func (s *SessionState) Airlock() *AirlockState {
	return &s.airlock
}

// AirlockTier exposes the live session-wide containment tier to transports
// through session.AirlockTierProvider without importing proxy internals.
func (s *SessionState) AirlockTier() string {
	return s.airlock.Tier()
}

// EscalateAirlock raises this session's containment tier from an adaptive
// transport signal while preserving the airlock transition provenance.
func (s *SessionState) EscalateAirlock(tier, trigger string) (changed bool, from, to string) {
	return s.escalateAirlockForScope("", tier, trigger)
}

func (s *SessionState) escalateAirlockForScope(scope, tier, trigger string) (changed bool, from, to string) {
	var cut []context.CancelFunc
	// Runs after the unlock below: closing a connection can wait on its peer,
	// and every other request of this session needs the lock meanwhile.
	defer func() { runCancels(cut) }()
	s.mu.Lock()
	defer s.mu.Unlock()
	// Serialize the live-config check and tier write with releaseAirlockLanes.
	// A response may still carry the airlock config that admitted it.
	if s.airlockCfg != nil {
		if cfg := s.airlockCfg.Load(); cfg == nil || !cfg.Enabled {
			return false, "", ""
		}
	}
	scope = normalizeAdaptiveScope(scope)
	lane := s.airlockForScopeLocked(scope)
	changed, from, to = lane.SetTierWithProvenance(tier, trigger, airlockSourceTriggers)
	if changed && airlockCutsConnections(to) {
		for conn := range s.airlockConnections {
			// The lane that admits a destination also ends its connections. A
			// session-wide change leaves a scored destination to its own lane.
			if s.admissionAirlockLocked(conn.scope) == lane {
				cut = append(cut, conn.cancel)
				delete(s.airlockConnections, conn)
			}
		}
	}
	return changed, from, to
}

// ForceSetAirlockTierAllScopes force-sets the session-wide airlock tier AND
// every destination-scoped airlock to the same tier. An operator override is
// session-wide intent, but adaptive escalation writes the tier per destination
// scope (AirlockForScope), so setting only the session-wide airlock would leave
// a scoped drain in place after an operator releases the session to none, and a
// scoped session unaffected when an operator forces drain. Applying to every
// scope makes both directions match operator expectation: release frees every
// destination, force-drain quarantines every destination the session has
// touched. Returns whether any tier changed and the strongest prior tier, so
// an operator release of a scoped drain is reported as a real drain-to-none
// transition even when the session-wide tier was already none. Lock order is
// s.mu > airlock.mu, matching AirlockForScope. Holding s.mu across the global
// and scoped writes makes the operator override one admission-visible change:
// a scoped reader cannot observe the new global tier with an old scoped tier.
func (s *SessionState) ForceSetAirlockTierAllScopes(tier, trigger, source string) (changed bool, from, to string) {
	changed, from, to, cut := s.forceAirlockTier(tier, trigger, source)
	runCancels(cut)
	return changed, from, to
}

// forceAirlockTier returns the connections to close, for a caller that holds
// the manager lock and has to release it first.
func (s *SessionState) forceAirlockTier(tier, trigger, source string) (changed bool, from, to string, cut []context.CancelFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.airlockAssignmentAllowedLocked(tier) {
		current := s.airlock.Tier()
		if current == "" {
			current = config.AirlockTierNone
		}
		return false, current, current, nil
	}
	changed, from, to = s.airlock.ForceSetTierWithProvenance(tier, trigger, source)
	for _, st := range s.scopes {
		scopeChanged, scopeFrom, _ := st.airlock.ForceSetTierWithProvenance(tier, trigger, source)
		if scopeChanged {
			changed = true
			if AirlockTierOrder[scopeFrom] > AirlockTierOrder[from] {
				from = scopeFrom
			}
		}
	}
	if changed && airlockCutsConnections(to) {
		for conn := range s.airlockConnections {
			cut = append(cut, conn.cancel)
		}
		s.airlockConnections = nil
	}
	return changed, from, to, cut
}

// airlockAssignmentAllowedLocked reports whether an operator assignment may
// write tier. A release to none stays available when airlock is off so a
// stored quarantine can still be cleared. Any other tier needs the live
// airlock consumer: admission enforces a stored tier without reading the
// flag, and timer recovery does not run while that consumer is absent.
// Caller holds s.mu. A session with no manager pointer is not gated.
func (s *SessionState) airlockAssignmentAllowedLocked(tier string) bool {
	if tier == config.AirlockTierNone || s.airlockCfg == nil {
		return true
	}
	cfg := s.airlockCfg.Load()
	return cfg != nil && cfg.Enabled
}

// maxAdaptiveScopes bounds the per-session destination-scope cardinality.
// Each scored scope holds its own adaptive lane and airlock, so findings
// across distinct destinations must not grow this map without limit. Past the cap, new destinations
// share an overflow lane. Once its bounded membership table fills,
// all untracked destinations share that lane to fail closed.
// Mirrors the 10,000-tool MCP baseline cap in spirit.
const maxAdaptiveScopes = 1024

const adaptiveOverflowScope = "overflow:*"

// maxClassifiedDenials bounds remembered denial fingerprints per session.
// Same cardinality as destination scopes: a client that fans out unique
// findings still scores each new one, and a retry storm against one
// finding stays a single score.
const maxClassifiedDenials = 1024

func (s *SessionState) getOrCreateScopeLocked(scope string) *adaptiveScopeState {
	scope = normalizeAdaptiveScope(scope)
	if scope == "" {
		return nil
	}
	if s.scopes == nil {
		s.scopes = make(map[string]*adaptiveScopeState)
	}
	st := s.scopeStateLocked(scope)
	if st == nil {
		if len(s.scopes) >= maxAdaptiveScopes {
			// At cap, the scoring caller admits the destination to the
			// shared overflow lane; other callers must not allocate it.
			return nil
		}
		// A session-wide operator override also governs destinations first seen
		// after the override. Inheriting the current global tier prevents a new
		// scope from weakening a forced hard/drain state back to none.
		st = &adaptiveScopeState{airlock: s.airlock.inheritedEntry()}
		s.scopes[scope] = st
	}
	return st
}

// scopeStateLocked resolves overflow members without allocating state.
// Saturation conservatively applies overflow enforcement to all unknown scopes.
func (s *SessionState) scopeStateLocked(scope string) *adaptiveScopeState {
	if st := s.scopes[scope]; st != nil {
		return st
	}
	if _, ok := s.overflowMembers[scope]; ok || s.overflowSaturated {
		return s.scopes[adaptiveOverflowScope]
	}
	return nil
}

func (s *SessionState) overflowScopeLocked(scope string) *adaptiveScopeState {
	if s.overflowMembers == nil {
		s.overflowMembers = make(map[string]struct{})
	}
	if len(s.overflowMembers) < maxAdaptiveScopes {
		s.overflowMembers[scope] = struct{}{}
	} else {
		s.overflowSaturated = true
	}
	return s.ensureOverflowLaneLocked()
}

func (s *SessionState) ensureOverflowLaneLocked() *adaptiveScopeState {
	st := s.scopes[adaptiveOverflowScope]
	if st == nil {
		st = &adaptiveScopeState{airlock: s.airlock.inheritedEntry()}
		s.scopes[adaptiveOverflowScope] = st
	}
	return st
}

func normalizeAdaptiveScope(scope string) string {
	return strings.ToLower(strings.TrimSpace(scope))
}

func adaptiveScopeForHost(host string) string {
	host = normalizeAdaptiveScope(host)
	if host == "" {
		return ""
	}
	return "destination:" + host
}

// admissionAirlockLocked resolves the existing enforcement lane without
// allocating a lane or enrolling the destination in overflow. At the lane
// limit, preserve admission against the existing shared overflow airlock.
func (s *SessionState) admissionAirlockLocked(scope string) *AirlockState {
	if scope != "" {
		if st := s.scopeStateLocked(scope); st != nil {
			return &st.airlock
		}
		if st := s.scopes[adaptiveOverflowScope]; len(s.scopes) >= maxAdaptiveScopes && st != nil {
			return &st.airlock
		}
	}
	return &s.airlock
}

func (s *SessionState) airlockTierForScope(scope string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.admissionAirlockLocked(normalizeAdaptiveScope(scope)).Tier()
}

type airlockConnection struct {
	scope  string
	cancel context.CancelFunc
}

// registerAirlockCancel tracks a long-lived connection until it closes, so the
// registry holds one entry per open connection and needs no limit of its own.
// Registrations keep the destination key, so they follow its lane when it
// starts scoring. Registration and tier transitions share the session lock.
func (s *SessionState) registerAirlockCancel(scope string, cancel context.CancelFunc) func() {
	scope = normalizeAdaptiveScope(scope)
	s.mu.Lock()
	if airlockCutsConnections(s.admissionAirlockLocked(scope).Tier()) {
		s.mu.Unlock()
		cancel()
		return func() {}
	}
	defer s.mu.Unlock()
	if s.airlockConnections == nil {
		s.airlockConnections = make(map[*airlockConnection]struct{})
	}
	conn := &airlockConnection{scope: scope, cancel: cancel}
	s.airlockConnections[conn] = struct{}{}
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.airlockConnections, conn)
	}
}

func runCancels(cancels []context.CancelFunc) {
	for _, cancel := range cancels {
		cancel()
	}
}

func airlockCutsConnections(tier string) bool {
	return tier == config.AirlockTierHard || tier == config.AirlockTierDrain
}

// AirlockForScope returns the scoped airlock state for scope, creating it when
// needed. An empty scope falls back to the legacy session-wide airlock.
func (s *SessionState) AirlockForScope(scope string) *AirlockState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.airlockForScopeLocked(normalizeAdaptiveScope(scope))
}

func (s *SessionState) airlockForScopeLocked(scope string) *AirlockState {
	if scope == "" {
		return &s.airlock
	}
	st := s.getOrCreateScopeLocked(scope)
	if st == nil {
		// Reserve the shared lane without adding this destination as a member.
		st = s.ensureOverflowLaneLocked()
	}
	return &st.airlock
}

// NoteClassifiedDenial records a denied finding fingerprint. It returns
// true when this is the first time this session has scored that
// fingerprint, so the caller should add an adaptive signal. Duplicate
// retries return false: the request stays denied, but it must not keep
// pumping threat score.
func (s *SessionState) NoteClassifiedDenial(scope, scannerName, reason, policyHash string) bool {
	key := classifiedDenialKey(scope, scannerName, reason, policyHash)
	s.mu.Lock()
	expired := s.expireResidualsBeforePointsLocked(normalizeAdaptiveScope(scope), time.Now())
	defer func() {
		s.mu.Unlock()
		emitAdaptiveResidualExpiries(s, expired, s.residualRecovery)
	}()
	if _, seen := s.classifiedDenials[key]; seen {
		return false
	}
	if s.classifiedDenials == nil {
		s.classifiedDenials = make(map[string]struct{})
	}
	if len(s.classifiedDenials) >= maxClassifiedDenials {
		// Unknown fingerprint at cap: still score. Forgetting a storm's
		// fingerprint would fail open on retries; scoring a new unique
		// finding is the fail-closed direction.
		return true
	}
	s.classifiedDenials[key] = struct{}{}
	return true
}

func classifiedDenialKey(scope, scannerName, reason, policyHash string) string {
	return strings.Join([]string{
		normalizeAdaptiveScope(scope),
		scannerName,
		reason,
		policyHash,
	}, "\x1f")
}

// clearClassifiedDenialsLocked forgets findings only in the recovered lane.
func (s *SessionState) clearClassifiedDenialsLocked(scope string) {
	for key := range s.classifiedDenials {
		keyScope, _, _ := strings.Cut(key, "\x1f")
		match := keyScope == scope
		if scope == adaptiveOverflowScope && keyScope != "" {
			_, member := s.overflowMembers[keyScope]
			match = member || (s.overflowSaturated && s.scopes[keyScope] == nil)
		}
		if match {
			delete(s.classifiedDenials, key)
		}
	}
}

type domainEntry struct {
	domain string
	at     time.Time
}

// RecordRequest records a request and returns any anomalies detected.
// The caller must pass the current config for threshold values.
// When the session is at block_all level, lastActivity is NOT refreshed
// so idle eviction can eventually clean up stuck sessions (prevents
// death spiral where blocked retries keep the session alive forever).
func (s *SessionState) RecordRequest(domain string, cfg *config.SessionProfiling) []Anomaly {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	// Don't refresh activity at block_all levels - let idle eviction work.
	// Without this, blocked retries keep the session alive forever.
	if !s.atBlockAll {
		s.lastActivity = now
	}

	// Accumulate baseline metrics.
	s.requestCount++

	var anomalies []Anomaly

	// Domain burst detection: count unique new domains in the rolling window.
	windowCutoff := now.Add(-time.Duration(cfg.WindowMinutes) * time.Minute)
	var (
		uniqueDomains int
		domainAdded   bool
	)
	s.domainWindows, uniqueDomains, domainAdded = pruneDomainWindow(s.domainWindows, domain, windowCutoff, now)
	if domainAdded && uniqueDomains >= cfg.DomainBurst {
		// Score only on first detection per window. Later new destinations
		// remain observable but score zero; requests to destinations already
		// in the window are clean and can drive adaptive decay.
		windowDur := time.Duration(cfg.WindowMinutes) * time.Minute
		score := 0.0
		if s.lastBurstAt.IsZero() || now.Sub(s.lastBurstAt) >= windowDur {
			s.lastBurstAt = now
			score = 2.0
		}
		anomalies = append(anomalies, Anomaly{
			Type:   "domain_burst",
			Detail: fmt.Sprintf("%d new domains in %dm window (threshold: %d)", uniqueDomains, cfg.WindowMinutes, cfg.DomainBurst),
			Score:  score,
		})
	}

	return anomalies
}

// countUniqueDomains counts distinct domain names in the slice.
func countUniqueDomains(entries []domainEntry) int {
	seen := make(map[string]struct{}, len(entries))
	for _, e := range entries {
		seen[e.domain] = struct{}{}
	}
	return len(seen)
}

// pruneDomainWindow removes expired entries, appends domain if not already
// present, and returns the updated slice, unique count, and whether the current
// request introduced a new domain.
// Shared by per-session RecordRequest and per-IP RecordIPDomain.
func pruneDomainWindow(entries []domainEntry, domain string, windowCutoff, now time.Time) ([]domainEntry, int, bool) {
	pruned := entries[:0]
	for _, de := range entries {
		if de.at.After(windowCutoff) {
			pruned = append(pruned, de)
		}
	}

	seen := false
	for _, de := range pruned {
		if de.domain == domain {
			seen = true
			break
		}
	}
	if !seen {
		pruned = append(pruned, domainEntry{domain: domain, at: now})
	}

	return pruned, countUniqueDomains(pruned), !seen
}

// defaultMaxLevelDuration is the maximum time a session stays at an escalation level
// before automatically de-escalating by one level. This prevents death spirals
// where false positives (e.g. entropy on CONNECT hostnames) permanently lock
// a session at critical. The session must accumulate new real signals to
// re-escalate.
const defaultMaxLevelDuration = 5 * time.Minute

// defaultDeescalationCheckInterval is how often the background sweep checks all
// sessions for time-based de-escalation. Runs independently of traffic so
// idle sessions recover even when no requests arrive.
const defaultDeescalationCheckInterval = 30 * time.Second

func adaptiveLevelDuration(cfg *config.AdaptiveEnforcement) time.Duration {
	if cfg == nil || cfg.LevelDurationSeconds <= 0 {
		return defaultMaxLevelDuration
	}
	return time.Duration(cfg.LevelDurationSeconds) * time.Second
}

func adaptiveDeescalationCheckInterval(cfg *config.AdaptiveEnforcement) time.Duration {
	if cfg == nil || cfg.DeescalationCheckSeconds <= 0 {
		return defaultDeescalationCheckInterval
	}
	return time.Duration(cfg.DeescalationCheckSeconds) * time.Second
}

func adaptiveBlockAllCheck(cfg *config.AdaptiveEnforcement) func(int) bool {
	return func(level int) bool {
		return decide.UpgradeAction("", level, cfg) == config.ActionBlock
	}
}

// RecordSignal adds a threat signal to the session's score.
// Returns (escalated, fromLevel, toLevel) if threshold was crossed.
// Time-based recovery is handled exclusively by TryAutoRecover, not here.
// Caller must hold no locks on SessionState.
func (s *SessionState) RecordSignal(sig session.SignalType, threshold float64) (bool, string, string) {
	if sig == session.SignalWarning {
		return false, "", ""
	}

	s.mu.Lock()
	var expired []adaptiveResidualExpiry
	defer func() {
		s.mu.Unlock()
		emitAdaptiveResidualExpiries(s, expired, s.residualRecovery)
	}()
	if session.SignalPoints[sig] > 0 {
		now := time.Now()
		expired = s.expireResidualsBeforePointsLocked("", now)
		s.lastSignal = now
	}
	if sig != session.SignalZeroPointEnforcement {
		s.globalSignalsAuthoritative = true
	}

	escalated, from, to := recordAdaptiveSignalFields(
		&s.threatScore,
		&s.escalationLevel,
		&s.currentThreshold,
		&s.lastEscalation,
		&s.cleanRequests,
		sig,
		threshold,
	)
	return escalated, from, to
}

// RecordScopedSignal adds a threat signal to one adaptive scope. It also
// mirrors the signal into the session-wide score without updating the
// session-wide block_all latch; HTTP enforcement uses the scoped return value
// for quarantine decisions while the aggregate score remains visible to
// operators and keeps cross-destination activity from disappearing.
func (s *SessionState) RecordScopedSignal(scope string, sig session.SignalType, threshold float64) (bool, string, string) {
	if sig == session.SignalWarning {
		return false, "", ""
	}

	scope = normalizeAdaptiveScope(scope)
	if scope == "" {
		return s.RecordSignal(sig, threshold)
	}

	s.mu.Lock()
	var expired []adaptiveResidualExpiry
	defer func() {
		s.mu.Unlock()
		emitAdaptiveResidualExpiries(s, expired, s.residualRecovery)
	}()

	if session.SignalPoints[sig] > 0 {
		now := time.Now()
		expired = s.expireResidualsBeforePointsLocked(scope, now)
		s.lastSignal = now
	}
	// Zero-point enforcement interrupts recovery in existing lanes. It
	// doesn't allocate a lane or consume space in the scope cap.
	if sig == session.SignalZeroPointEnforcement {
		s.cleanRequests = 0
		if st := s.scopeStateLocked(scope); st != nil {
			st.cleanRequests = 0
		}
		return false, "", ""
	}
	st := s.getOrCreateScopeLocked(scope)
	if st == nil {
		st = s.overflowScopeLocked(scope)
		// A newly admitted member did not resolve to the overflow lane
		// during the earlier residual expiry check.
		if session.SignalPoints[sig] > 0 {
			expired = append(expired, s.expireResidualsBeforePointsLocked(adaptiveOverflowScope, s.lastSignal)...)
		}
	}
	if session.SignalPoints[sig] > 0 {
		st.lastSignal = s.lastSignal
	}
	escalated, from, to := recordAdaptiveSignalFields(
		&st.threatScore,
		&st.escalationLevel,
		&st.currentThreshold,
		&st.lastEscalation,
		&st.cleanRequests,
		sig,
		threshold,
	)
	_, _, _ = recordAdaptiveSignalFields(
		&s.threatScore,
		&s.escalationLevel,
		&s.currentThreshold,
		&s.lastEscalation,
		&s.cleanRequests,
		sig,
		threshold,
	)
	return escalated, from, to
}

func recordAdaptiveSignalFields(score *float64, level *int, threshold *float64, lastEscalation *time.Time, cleanRequests *int, sig session.SignalType, initialThreshold float64) (bool, string, string) {
	*cleanRequests = 0
	if sig == session.SignalZeroPointEnforcement {
		return false, "", ""
	}
	*score += session.SignalPoints[sig]
	if *threshold == 0 && initialThreshold > 0 {
		*threshold = initialThreshold
	}
	if *threshold <= 0 || *score < *threshold {
		return false, "", ""
	}
	oldLevel := *level
	*level++
	*lastEscalation = time.Now()
	*threshold *= 2
	return true, session.EscalationLabel(oldLevel), session.EscalationLabel(*level)
}

// RecordClean decays the threat score for a clean request (no signals).
func (s *SessionState) RecordClean(decayRate float64) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.decayAdaptiveScoreLocked("", &s.threatScore, s.escalationLevel, decayRate)
}

// RecordCleanWithRecovery decays the global threat score and, when configured,
// de-escalates one level after a consecutive run of clean requests. Scored
// signals and zero-point enforcement reset the counter. Delivered warnings
// neither reset the counter nor earn credit.
func (s *SessionState) RecordCleanWithRecovery(decayRate float64, cleanToDrop int, blockAllCheck func(int) bool) (bool, int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.decayAdaptiveScoreLocked("", &s.threatScore, s.escalationLevel, decayRate)
	if cleanToDrop <= 0 || s.escalationLevel <= 0 {
		return false, 0, 0
	}
	s.cleanRequests++
	if s.cleanRequests < cleanToDrop {
		return false, 0, 0
	}
	changed, from, to := deescalateAdaptiveFields(&s.threatScore, &s.escalationLevel, &s.currentThreshold, &s.lastEscalation, &s.cleanRequests, &s.atBlockAll, blockAllCheck, time.Now())
	if changed && to == 0 {
		s.clearClassifiedDenialsLocked("")
	}
	return changed, from, to
}

// RecordScopedClean decays both the scoped and aggregate scores for a clean
// request in that destination lane.
func (s *SessionState) RecordScopedClean(scope string, decayRate float64) {
	scope = normalizeAdaptiveScope(scope)
	if scope == "" {
		s.RecordClean(decayRate)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// A clean request to a destination that never raised a signal has nothing
	// to decay; do not allocate a scope lane for it. This keeps the scope-map
	// budget spent on destinations that actually accrued threat, so ordinary
	// broad browsing cannot fill the cap with zero-score entries. Overflow
	// traffic earns no clean credit because its lane is shared.
	if st := s.scopes[scope]; st != nil {
		s.decayAdaptiveScoreLocked(scope, &st.threatScore, st.escalationLevel, decayRate)
	}
	s.decayAdaptiveScoreLocked("", &s.threatScore, s.escalationLevel, decayRate)
}

// RecordScopedCleanWithRecovery applies clean-request recovery to the same
// adaptive lane that accrued the threat. Clean traffic to a different
// destination must not reduce a hot destination lane.
func (s *SessionState) RecordScopedCleanWithRecovery(scope string, decayRate float64, cleanToDrop int, blockAllCheck func(int) bool) (bool, int, int) {
	scope = normalizeAdaptiveScope(scope)
	if scope == "" {
		return s.RecordCleanWithRecovery(decayRate, cleanToDrop, blockAllCheck)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if st := s.scopes[scope]; st != nil {
		s.decayAdaptiveScoreLocked(scope, &st.threatScore, st.escalationLevel, decayRate)
		if cleanToDrop > 0 && st.escalationLevel > 0 {
			st.cleanRequests++
			if st.cleanRequests >= cleanToDrop {
				changed, from, to := deescalateAdaptiveFields(&st.threatScore, &st.escalationLevel, &st.currentThreshold, &st.lastEscalation, &st.cleanRequests, &st.atBlockAll, blockAllCheck, time.Now())
				if changed && to == 0 {
					s.clearClassifiedDenialsLocked(scope)
				}
				return changed, from, to
			}
		}
	}
	s.decayAdaptiveScoreLocked("", &s.threatScore, s.escalationLevel, decayRate)
	return false, 0, 0
}

func (s *SessionState) decayAdaptiveScoreLocked(scope string, score *float64, level int, decayRate float64) {
	previous := *score
	decayAdaptiveScore(score, decayRate)
	if level == 0 && previous > 0 && *score == 0 {
		s.clearClassifiedDenialsLocked(scope)
	}
}

func decayAdaptiveScore(score *float64, decayRate float64) {
	*score -= decayRate
	if *score < 0 {
		*score = 0
	}
}

// SetBlockAll sets whether the session is at a block_all escalation level.
// Called by the proxy after escalation or de-escalation when it has access
// to the adaptive enforcement config. Controls whether RecordRequest
// refreshes lastActivity (block_all must NOT refresh to allow idle eviction).
func (s *SessionState) SetBlockAll(blocked bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.atBlockAll = blocked
}

// SetScopedBlockAll sets the block_all latch for one adaptive scope. Empty
// scope falls back to the legacy session-wide latch.
func (s *SessionState) SetScopedBlockAll(scope string, blocked bool) {
	scope = normalizeAdaptiveScope(scope)
	if scope == "" {
		s.SetBlockAll(blocked)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.getOrCreateScopeLocked(scope)
	if st == nil {
		// Scope cap reached: latch on the session-wide lane instead.
		s.atBlockAll = blocked
		return
	}
	st.atBlockAll = blocked
}

// BlockAll returns whether the session is at a block_all escalation level (thread-safe).
func (s *SessionState) BlockAll() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.atBlockAll
}

func (s *SessionState) ScopedEscalationLevel(scope string) int {
	scope = normalizeAdaptiveScope(scope)
	if scope == "" {
		return s.EscalationLevel()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if st := s.scopeStateLocked(scope); st != nil {
		return st.escalationLevel
	}
	return 0
}

// EffectiveEscalationLevel returns the escalation level that should apply to
// a request in scope. Destination-scoped HTTP signals do not make the aggregate
// session level globally authoritative; explicit global signals from non-HTTP
// paths still apply everywhere.
func (s *SessionState) EffectiveEscalationLevel(scope string) int {
	scope = normalizeAdaptiveScope(scope)
	s.mu.Lock()
	defer s.mu.Unlock()
	level := 0
	if st := s.scopeStateLocked(scope); st != nil {
		level = st.escalationLevel
	}
	if s.globalSignalsAuthoritative && s.escalationLevel > level {
		level = s.escalationLevel
	}
	return level
}

func (s *SessionState) ScopedThreatScore(scope string) float64 {
	scope = normalizeAdaptiveScope(scope)
	if scope == "" {
		return s.ThreatScore()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if st := s.scopeStateLocked(scope); st != nil {
		return st.threatScore
	}
	return 0
}

func (s *SessionState) ScopedSnapshots() []AdaptiveScopeSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return scopedSnapshotsLocked(s.scopes, defaultMaxLevelDuration)
}

// TryAutoRecover checks whether the session has been at its current
// escalation level for longer than levelDuration and drops one level
// if so. It takes a blockAllCheck callback that recomputes atBlockAll
// from live config so custom configs with block_all at lower escalation
// levels work correctly. At level zero, a positive residual expires after
// levelDuration since the later of the last scored signal and the last level change.
//
// Returns (changed, fromLevel, toLevel) for level changes only. Residual expiry
// emits its own reporting after unlocking, without a level transition.
// The caller is responsible for emitting level-change metrics/logs.
func (s *SessionState) TryAutoRecover(levelDuration time.Duration, blockAllCheck func(int) bool) (bool, int, int) {
	return s.tryAutoRecover(levelDuration, blockAllCheck, s.residualRecovery)
}

func (s *SessionState) tryAutoRecover(levelDuration time.Duration, blockAllCheck func(int) bool, ctx adaptiveRecoveryContext) (bool, int, int) {
	s.mu.Lock()
	var expired []adaptiveResidualExpiry
	defer func() {
		s.mu.Unlock()
		emitAdaptiveResidualExpiries(s, expired, ctx)
	}()

	if levelDuration <= 0 {
		levelDuration = defaultMaxLevelDuration
	}
	now := time.Now()
	if previous := expireAdaptiveResidual(&s.threatScore, s.escalationLevel, s.lastSignal, s.lastEscalation, levelDuration, now); previous > 0 {
		s.clearClassifiedDenialsLocked("")
		expired = append(expired, adaptiveResidualExpiry{previousScore: previous})
	}
	if s.escalationLevel <= 0 || s.lastEscalation.IsZero() {
		return false, 0, 0
	}
	if now.Sub(s.lastEscalation) <= levelDuration {
		return false, 0, 0
	}

	changed, from, to := deescalateAdaptiveFields(&s.threatScore, &s.escalationLevel, &s.currentThreshold, &s.lastEscalation, &s.cleanRequests, &s.atBlockAll, blockAllCheck, now)
	if changed && to == 0 {
		s.clearClassifiedDenialsLocked("")
	}
	return changed, from, to
}

// TryAutoRecoverScopes applies the same time-based recovery as TryAutoRecover
// to each scoped adaptive lane.
func (s *SessionState) TryAutoRecoverScopes(levelDuration time.Duration, blockAllCheck func(int) bool) []scopedLevelTransition {
	s.mu.Lock()
	var expired []adaptiveResidualExpiry
	defer func() {
		s.mu.Unlock()
		emitAdaptiveResidualExpiries(s, expired, s.residualRecovery)
	}()

	if levelDuration <= 0 {
		levelDuration = defaultMaxLevelDuration
	}
	if len(s.scopes) == 0 {
		return nil
	}
	changes := make([]scopedLevelTransition, 0)
	now := time.Now()
	for scope, st := range s.scopes {
		if previous := expireAdaptiveResidual(&st.threatScore, st.escalationLevel, st.lastSignal, st.lastEscalation, levelDuration, now); previous > 0 {
			s.clearClassifiedDenialsLocked(scope)
			expired = append(expired, adaptiveResidualExpiry{scope: scope, previousScore: previous})
		}
		if st.escalationLevel <= 0 || st.lastEscalation.IsZero() {
			continue
		}
		if now.Sub(st.lastEscalation) <= levelDuration {
			continue
		}
		changed, from, to := deescalateAdaptiveFields(&st.threatScore, &st.escalationLevel, &st.currentThreshold, &st.lastEscalation, &st.cleanRequests, &st.atBlockAll, blockAllCheck, now)
		if changed {
			if to == 0 {
				s.clearClassifiedDenialsLocked(scope)
			}
			changes = append(changes, scopedLevelTransition{scope: scope, from: from, to: to})
		}
	}
	return changes
}

type adaptiveResidualExpiry struct {
	scope         string
	previousScore float64
}

// expireResidualsBeforePointsLocked applies residual expiry to the aggregate
// score and, when scope is set, that destination's score before a writer adds
// points. Every point writer goes through RecordSignal or RecordScopedSignal,
// so an expired residual never counts toward a new signal on any transport,
// whether or not a recovery path ran first. Level changes stay on the existing
// recovery paths. Callers hold s.mu.
func (s *SessionState) expireResidualsBeforePointsLocked(scope string, now time.Time) []adaptiveResidualExpiry {
	if s.adaptiveCfg == nil {
		return nil
	}
	cfg := s.adaptiveCfg.Load()
	if cfg == nil || !cfg.Enabled {
		return nil
	}
	levelDuration := adaptiveLevelDuration(cfg)
	var expired []adaptiveResidualExpiry
	if previous := expireAdaptiveResidual(&s.threatScore, s.escalationLevel, s.lastSignal, s.lastEscalation, levelDuration, now); previous > 0 {
		s.clearClassifiedDenialsLocked("")
		expired = append(expired, adaptiveResidualExpiry{previousScore: previous})
	}
	st := s.scopeStateLocked(scope)
	if scope != "" && st == nil && len(s.scopes) >= maxAdaptiveScopes {
		// A new over-cap destination will join this lane when it scores.
		// Expire it before recording the new finding's fingerprint.
		st = s.scopes[adaptiveOverflowScope]
	}
	if scope != "" && st != nil {
		if previous := expireAdaptiveResidual(&st.threatScore, st.escalationLevel, st.lastSignal, st.lastEscalation, levelDuration, now); previous > 0 {
			lane := scope
			if st == s.scopes[adaptiveOverflowScope] {
				lane = adaptiveOverflowScope
			}
			s.clearClassifiedDenialsLocked(lane)
			expired = append(expired, adaptiveResidualExpiry{scope: lane, previousScore: previous})
		}
	}
	return expired
}

// expireAdaptiveResidual bounds level-zero score retention without granting
// traffic credit. A scored signal restarts the quiet period; a level change also
// starts a full period so the residual it leaves cannot expire immediately.
// Callers hold the session lock and supply the live configured duration.
func expireAdaptiveResidual(score *float64, level int, lastSignal, lastEscalation time.Time, levelDuration time.Duration, now time.Time) float64 {
	if level != 0 || *score <= 0 {
		return 0
	}
	anchor := lastSignal
	if lastEscalation.After(anchor) {
		anchor = lastEscalation
	}
	if !anchor.IsZero() && now.Sub(anchor) >= levelDuration {
		previous := *score
		*score = 0
		return previous
	}
	return 0
}

func deescalateAdaptiveFields(score *float64, level *int, threshold *float64, lastEscalation *time.Time, cleanRequests *int, atBlockAll *bool, blockAllCheck func(int) bool, now time.Time) (bool, int, int) {
	if *level <= 0 {
		return false, 0, 0
	}
	from := *level
	*level--
	*lastEscalation = now
	*cleanRequests = 0
	if *threshold > 0 {
		*threshold /= 2
	}
	*score = *threshold / 2
	if blockAllCheck != nil {
		*atBlockAll = blockAllCheck(*level)
	} else {
		*atBlockAll = false
	}
	return true, from, *level
}

// TryDeescalateScopedAirlocks applies airlock timers to scoped destination
// lanes. The session-wide airlock is handled separately in sweepDeescalation.
func (s *SessionState) TryDeescalateScopedAirlocks(timers *config.AirlockTimers) []scopedAirlockTransition {
	s.mu.Lock()
	defer s.mu.Unlock()

	changes := make([]scopedAirlockTransition, 0)
	for scope, st := range s.scopes {
		changed, from, to := st.airlock.TryDeescalate(timers)
		if changed {
			changes = append(changes, scopedAirlockTransition{scope: scope, from: from, to: to})
		}
	}
	return changes
}

// ThreatScore returns the current threat score (thread-safe).
func (s *SessionState) ThreatScore() float64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.threatScore
}

// IsEscalated returns whether this session has been escalated.
func (s *SessionState) IsEscalated() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.escalationLevel > 0
}

// EscalationLevel returns the current escalation level (thread-safe).
func (s *SessionState) EscalationLevel() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.escalationLevel
}

// AdaptiveAutoRecoverAt returns the next time-based recovery point for the
// session-wide adaptive lane. A zero time means there is no active level to
// recover.
func (s *SessionState) AdaptiveAutoRecoverAt(levelDuration time.Duration) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return adaptiveAutoRecoverAtLocked(s.escalationLevel, s.lastEscalation, levelDuration)
}

// ScopedAdaptiveAutoRecoverAt returns the next time-based recovery point for
// a scoped adaptive lane. Empty scope uses the session-wide lane.
func (s *SessionState) ScopedAdaptiveAutoRecoverAt(scope string, levelDuration time.Duration) time.Time {
	scope = normalizeAdaptiveScope(scope)
	if scope == "" {
		return s.AdaptiveAutoRecoverAt(levelDuration)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	globalETA := time.Time{}
	if s.globalSignalsAuthoritative {
		globalETA = adaptiveAutoRecoverAtLocked(s.escalationLevel, s.lastEscalation, levelDuration)
	}
	if st := s.scopeStateLocked(scope); st != nil {
		scopedETA := adaptiveAutoRecoverAtLocked(st.escalationLevel, st.lastEscalation, levelDuration)
		if s.globalSignalsAuthoritative && s.escalationLevel > st.escalationLevel {
			return globalETA
		}
		return scopedETA
	}
	return globalETA
}

func adaptiveAutoRecoverAtLocked(level int, lastEscalation time.Time, levelDuration time.Duration) time.Time {
	if levelDuration <= 0 {
		levelDuration = defaultMaxLevelDuration
	}
	if level <= 0 || lastEscalation.IsZero() {
		return time.Time{}
	}
	return lastEscalation.Add(levelDuration)
}

// RecordEvent appends evt to the session's recent-event ring buffer.
// Events older than maxRecentEvents are dropped in FIFO order so an
// attacker cannot grow SessionState memory by driving retries.
// evt.At is set to time.Now() when zero.
func (s *SessionState) RecordEvent(evt SessionEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if evt.At.IsZero() {
		evt.At = time.Now()
	}
	if len(s.recentEvents) >= maxRecentEvents {
		// Drop the oldest entry (index 0) by shifting the slice. In-place
		// shift reuses the underlying array so the allocation is bounded.
		copy(s.recentEvents, s.recentEvents[1:])
		s.recentEvents = s.recentEvents[:maxRecentEvents-1]
	}
	s.recentEvents = append(s.recentEvents, evt)
}

// RecordAdaptiveRecoveryEvent attaches an adaptive recovery transition to the
// session timeline for transport-neutral callers such as the MCP proxy.
func (s *SessionState) RecordAdaptiveRecoveryEvent(scope, reason string, from, to int) {
	s.RecordEvent(SessionEvent{
		Kind:     "adaptive_deescalate",
		Target:   scope,
		Type:     reason,
		Detail:   session.EscalationLabel(from) + "->" + session.EscalationLabel(to),
		Severity: "info",
	})
}

// RecentEvents returns a copy of the session's recent-event ring buffer
// in chronological order (oldest first). Returns an empty slice when no
// events have been recorded.
func (s *SessionState) RecentEvents() []SessionEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.recentEvents) == 0 {
		return []SessionEvent{}
	}
	out := make([]SessionEvent, len(s.recentEvents))
	copy(out, s.recentEvents)
	return out
}

// Reset zeros all enforcement fields in place and refreshes lastActivity.
// The session remains in the map so live Recorder pointers stay valid.
// Returns previous score and level for the API response.
// Reset clears enforcement state. cancelInFlight decides whether registered
// airlock cancel functions are FIRED before they are cleared, and the two are
// deliberately separable: firing them tears down live requests and tunnels,
// while clearing them is what stops a stale callback re-firing on a later
// hard/drain escalation. Only the clearing is a safety requirement.
//
// POST /api/v1/sessions/{key}/reset is documented as clearing enforcement
// state WITHOUT cutting connections, so HandleReset passes false. Terminate is
// the destructive operation and passes true. Before this split both paths
// fired, so the recovery command an operator reaches for when a destination
// scope has locked a session out also killed that session's in-flight work.
func (s *SessionState) Reset(cancelInFlight bool) (prevScore float64, prevLevel int) {
	prevScore, prevLevel, cut := s.reset(cancelInFlight)
	runCancels(cut)
	return prevScore, prevLevel
}

// reset returns the connections to close, for a caller that holds the manager
// lock and has to release it first.
func (s *SessionState) reset(cancelInFlight bool) (prevScore float64, prevLevel int, cut []context.CancelFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.airlock.mu.Lock()
	defer s.airlock.mu.Unlock()
	return s.resetWhileLocked(cancelInFlight)
}

// resetWhileLocked performs the in-place reset under the assumption
// that the caller already holds both s.mu and s.airlock.mu. Extracted
// so SnapshotAndResetIfResettable can take the snapshot and clear the
// session in a single critical section - without this helper,
// releasing the session/airlock locks between the snapshot copy and
// Reset would let concurrent mutation slip state into the audit row
// that never actually existed at the moment of terminate.
//
// Callers are responsible for holding s.mu AND s.airlock.mu. Lock
// order is sess.mu > sess.airlock.mu; acquire in that order. The caller
// runs the returned cancels after releasing every lock, because closing a
// connection can wait on its peer.
func (s *SessionState) resetWhileLocked(cancelInFlight bool) (prevScore float64, prevLevel int, cut []context.CancelFunc) {
	s.slackIdentity = nil
	s.slackIdentityGeneration++
	prevScore = s.threatScore
	prevLevel = s.escalationLevel

	s.threatScore = 0
	s.escalationLevel = 0
	s.currentThreshold = 0
	s.lastEscalation = time.Time{}
	s.lastSignal = time.Time{}
	s.atBlockAll = false
	s.globalSignalsAuthoritative = false
	for _, scoped := range s.scopes {
		scoped.airlock.mu.Lock()
		if cancelInFlight {
			cut = append(cut, scoped.airlock.cancelFuncs...)
		}
		// The scope is going away, so nothing may re-fire.
		scoped.airlock.cancelFuncs = nil
		scoped.airlock.mu.Unlock()
	}
	// Open connections stay registered across a reset that leaves them up, so a
	// later quarantine can still cut them. Closed ones have already left.
	if cancelInFlight {
		for conn := range s.airlockConnections {
			cut = append(cut, conn.cancel)
		}
		s.airlockConnections = nil
	}
	s.scopes = nil
	s.overflowMembers = nil
	s.overflowSaturated = false
	s.classifiedDenials = nil
	s.domainWindows = nil
	s.lastBurstAt = time.Time{}
	s.lastActivity = time.Now()
	s.requestCount = 0
	s.bytesTotal = 0
	s.toolCalls = 0
	s.uniqueTools = nil
	s.recentEvents = nil

	// Release airlock quarantine. Return pending cancel funcs so in-flight
	// long-lived connections tear down, and clear the slice so stale
	// callbacks cannot re-fire on a future hard/drain escalation. This
	// mirrors ForceSetTierWithProvenance(none), which explicitly clears
	// cancelFuncs on release. Without the nil assignment, Reset() +
	// RegisterCancel() + SetTier(hard) would re-fire every cancel from
	// before the reset.
	s.airlock.tier = config.AirlockTierNone
	s.airlock.enteredAt = time.Time{}
	s.airlock.trigger = ""
	s.airlock.source = ""
	if cancelInFlight {
		cut = append(cut, s.airlock.cancelFuncs...)
	}
	s.airlock.cancelFuncs = nil

	return prevScore, prevLevel, cut
}

// RiskSnapshot returns a copy of the session taint state.
func (s *SessionState) RiskSnapshot() session.SessionRisk {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.risk.Snapshot()
}

// TaskSnapshot returns a copy of the session's current task context.
func (s *SessionState) TaskSnapshot() session.TaskContext {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.task.CurrentTaskID == "" {
		s.task = newTaskContext("", time.Now())
	}
	return s.task
}

// BindTaskSubject pins the verified caller or launch identity for this
// recorder's lifetime. A recorder reused by another subject conveys no grant.
func (s *SessionState) BindTaskSubject(subject string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.taskSubject == "" {
		s.taskSubject = subject
	}
}

// TaskSubject returns the bound task subject without changing it. Traffic that
// shares an invocation's recorder uses it so exact grants for that invocation
// can match, while a permission bound to another subject still cannot.
func (s *SessionState) TaskSubject() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.taskSubject
}

func (s *SessionState) TaskPolicySnapshot(subject string, action session.TaskAction) (session.SessionRisk, session.TaskContext, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var matched bool
	if subject != "" && subject == s.taskSubject && action.Digest != "" {
		now := time.Now()
		for _, permission := range s.taskPermissions {
			if permission.Action == action && now.Before(permission.ExpiresAt) {
				matched = true
				break
			}
		}
	}
	return s.risk.Snapshot(), s.task, matched
}

const maxTaskPermissions = 32

var (
	errTaskPermissionSubject    = errors.New("session has no verified task subject")
	errTaskPermissionGeneration = errors.New("task generation does not match the current task")
	errTaskPermissionCount      = errors.New("task permission limit exceeded")
	errTaskPermissionAction     = errors.New("task permission requires an exact action and a future expiry")
)

func (s *SessionState) installTaskPermission(taskID string, permission session.TaskPermission) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.taskSubject == "" {
		return errTaskPermissionSubject
	}
	if taskID == "" || taskID != s.task.CurrentTaskID {
		return errTaskPermissionGeneration
	}
	now := time.Now()
	if !permission.Action.Valid() || !permission.ExpiresAt.After(now) {
		return errTaskPermissionAction
	}
	s.taskPermissions = slices.DeleteFunc(s.taskPermissions, func(p session.TaskPermission) bool {
		return !now.Before(p.ExpiresAt) || p.Action == permission.Action
	})
	if len(s.taskPermissions) >= maxTaskPermissions {
		return errTaskPermissionCount
	}
	s.taskPermissions = append(s.taskPermissions, permission)
	s.lastActivity = now
	return nil
}

// RuntimeTrustOverrides returns a copy of the session's runtime overrides.
func (s *SessionState) RuntimeTrustOverrides() []session.TrustOverride {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]session.TrustOverride(nil), s.runtimeOverrides...)
}

// recordRetainedFindingKinds enriches evidence for a deduplicated source without
// changing source history, timestamps, origin attribution or policy state.
// The task ID binds the metadata to the snapshot used for deduplication.
func (s *SessionState) recordRetainedFindingKinds(taskID string, kinds []session.HostileFindingKind) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.task.CurrentTaskID != taskID {
		return
	}
	s.risk.FindingKinds = session.MergeFindingKinds(s.risk.HostileFindingKinds(), kinds)
}

func (s *SessionState) responseRiskSnapshot() (session.SessionRisk, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.risk.Snapshot(), s.task.CurrentTaskID
}

// ObserveRisk folds a new taint observation into the session's sticky risk state.
func (s *SessionState) ObserveRisk(observation session.RiskObservation) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.risk.Observe(observation)
}

// heldResponseExposure is a delivering response's latest observation and the
// order in which the session recorded it.
type heldResponseExposure struct {
	seq         uint64
	observation session.RiskObservation
}

// holdResponseExposure records a response's observation and keeps it for
// the response's delivery lifetime, until releaseResponseExposure.
func (s *SessionState) holdResponseExposure(id uint64, observation session.RiskObservation) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.risk.Observe(observation)
	if s.heldExposure == nil {
		s.heldExposure = make(map[uint64]heldResponseExposure)
	}
	s.heldSeq++
	s.heldExposure[id] = heldResponseExposure{seq: s.heldSeq, observation: observation}
	s.lastActivity = time.Now()
}

// releaseResponseExposure ends a response's hold. Recorded risk stays.
func (s *SessionState) releaseResponseExposure(id uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.heldExposure, id)
	s.lastActivity = time.Now()
}

// BeginNewTask rotates the current task boundary and clears taint-only state.
// Exposure held by responses still being delivered carries into the new task.
// Adaptive enforcement state remains intact.
func (s *SessionState) BeginNewTask(label string) (prev, current session.TaskContext, clearedOverrides int) {
	prev, current, clearedOverrides, _ = s.beginNewTask(label)
	return prev, current, clearedOverrides
}

// beginNewTask is BeginNewTask that also reports, from the same locked step,
// whether exposure held by responses still being delivered was carried into
// the new task, in which case taint was not cleared.
func (s *SessionState) beginNewTask(label string) (prev, current session.TaskContext, clearedOverrides int, retained bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	if s.task.CurrentTaskID == "" {
		s.task = newTaskContext("", now)
	}
	prev = s.task
	s.task = newTaskContext(label, now)
	s.taskPermissions = nil
	s.risk = session.SessionRisk{}
	// Replay in recording order so the most recent source and the security
	// origin match what the session reported before the rotation.
	held := slices.SortedFunc(maps.Values(s.heldExposure), func(a, b heldResponseExposure) int {
		return cmp.Compare(a.seq, b.seq)
	})
	for _, h := range held {
		s.risk.Observe(h.observation)
	}
	retained = len(held) > 0

	if len(s.runtimeOverrides) > 0 {
		kept := s.runtimeOverrides[:0]
		for _, override := range s.runtimeOverrides {
			if override.TaskID != "" && override.TaskID == prev.CurrentTaskID {
				clearedOverrides++
				continue
			}
			kept = append(kept, override)
		}
		s.runtimeOverrides = kept
	}

	// Refresh activity so cleanup doesn't evict a session that just had
	// its task boundary rotated via the admin API.
	s.lastActivity = now

	return prev, s.task, clearedOverrides, retained
}

// AddRuntimeTrustOverride stores a session-scoped trust override. Task-scoped
// overrides are automatically bound to the current task ID.
func (s *SessionState) AddRuntimeTrustOverride(override session.TrustOverride) session.TrustOverride {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.task.CurrentTaskID == "" {
		s.task = newTaskContext("", time.Now())
	}
	if override.Scope == "task" && override.TaskID == "" {
		override.TaskID = s.task.CurrentTaskID
	}
	s.runtimeOverrides = append(s.runtimeOverrides, override)
	// Refresh activity so cleanup doesn't evict a session that just
	// received a trust override via the admin API.
	s.lastActivity = time.Now()
	return override
}

// RecordBytes adds to the session's cumulative byte count.
// Called by transport handlers after completing a request.
func (s *SessionState) RecordBytes(n int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bytesTotal += n
}

// RecordToolActivity refreshes activity for a committed MCP tool call. Listener
// baselines stay request-local; this only updates the shared session's idle clock.
func (s *SessionState) RecordToolActivity() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recordToolActivityLocked()
}

func (s *SessionState) recordToolActivityLocked() {
	// Match RecordRequest: blocked retries must not prevent idle recovery.
	if !s.atBlockAll {
		s.lastActivity = time.Now()
	}
}

// RecordToolCall increments the session's tool call counter and tracks
// unique tool names. Called by MCP proxy when a tool invocation completes.
func (s *SessionState) RecordToolCall(toolName string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recordToolActivityLocked()
	s.toolCalls++
	if s.uniqueTools == nil {
		s.uniqueTools = make(map[string]struct{})
	}
	s.uniqueTools[toolName] = struct{}{}
}

// BaselineMetrics returns a snapshot of the session's accumulated metrics
// suitable for passing to baseline.Manager.RecordSession or Check.
func (s *SessionState) BaselineMetrics() session.BaselineMetrics {
	s.mu.Lock()
	defer s.mu.Unlock()
	return session.BaselineMetrics{
		ToolCalls:      s.toolCalls,
		UniqueTools:    len(s.uniqueTools),
		ToolIdentities: sortedToolIdentities(s.uniqueTools),
		Domains:        countUniqueDomains(s.domainWindows),
		BytesTotal:     s.bytesTotal,
		DurationSec:    s.lastActivity.Sub(s.created).Seconds(),
		Requests:       s.requestCount,
	}
}

// ProvisionalToolCallMetrics returns metrics that include toolName as the
// current MCP attempt without committing it to the session.
func (s *SessionState) ProvisionalToolCallMetrics(toolName string) session.BaselineMetrics {
	s.mu.Lock()
	defer s.mu.Unlock()

	uniqueTools := len(s.uniqueTools)
	if _, ok := s.uniqueTools[toolName]; !ok {
		uniqueTools++
	}
	toolIdentities := sortedToolIdentities(s.uniqueTools)
	if toolName != "" && !stringSliceContains(toolIdentities, toolName) {
		toolIdentities = append(toolIdentities, toolName)
		sort.Strings(toolIdentities)
	}
	return session.BaselineMetrics{
		ToolCalls:      s.toolCalls + 1,
		UniqueTools:    uniqueTools,
		ToolIdentities: toolIdentities,
		Domains:        countUniqueDomains(s.domainWindows),
		BytesTotal:     s.bytesTotal,
		DurationSec:    s.lastActivity.Sub(s.created).Seconds(),
		Requests:       s.requestCount,
	}
}

func baselineSessionMetrics(metrics session.BaselineMetrics) baseline.SessionMetrics {
	return baseline.SessionMetrics{
		ToolCalls:      metrics.ToolCalls,
		UniqueTools:    metrics.UniqueTools,
		ToolIdentities: append([]string(nil), metrics.ToolIdentities...),
		Domains:        metrics.Domains,
		BytesTotal:     metrics.BytesTotal,
		DurationSec:    metrics.DurationSec,
		Requests:       metrics.Requests,
	}
}

func sortedToolIdentities(tools map[string]struct{}) []string {
	if len(tools) == 0 {
		return nil
	}
	identities := make([]string, 0, len(tools))
	for tool := range tools {
		identities = append(identities, tool)
	}
	sort.Strings(identities)
	return identities
}

func stringSliceContains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

// Session key classification constants.
const (
	sessionKindIdentity   = "identity"
	sessionKindInvocation = "invocation"
)

// invocationPrefixes lists MCP transport prefixes that identify invocation keys.
var invocationPrefixes = []string{"mcp-stdio-", "mcp-http-", "mcp-ws-"}

// SessionSnapshot is a read-only DTO for the admin API.
type SessionSnapshot struct {
	Key              string                       `json:"key"`
	Agent            string                       `json:"agent"`
	ClientIP         string                       `json:"client_ip"`
	Kind             string                       `json:"kind"`
	CurrentTaskID    string                       `json:"current_task_id,omitempty"`
	CurrentTaskLabel string                       `json:"current_task_label,omitempty"`
	ThreatScore      float64                      `json:"threat_score"`
	EscalationLevel  string                       `json:"escalation_level"`
	BlockAll         bool                         `json:"block_all"`
	AirlockTier      string                       `json:"airlock_tier"`
	TaintLevel       string                       `json:"taint_level"`
	FindingKinds     []session.HostileFindingKind `json:"finding_kinds,omitempty"`
	Contaminated     bool                         `json:"contaminated"`
	LastActivity     time.Time                    `json:"last_activity"`
}

type AdaptiveTopAnomaly struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type AdaptiveStatus struct {
	ActiveSessions     int                  `json:"active_sessions"`
	MaxEscalationLevel string               `json:"max_escalation_level"`
	MaxEscalationInt   int                  `json:"max_escalation_level_int"`
	SessionsByLevel    map[string]int       `json:"sessions_by_level"`
	AirlockTiers       map[string]int       `json:"airlock_tiers"`
	RecentSignalCounts map[string]int       `json:"recent_signal_counts"`
	TopAnomalies       []AdaptiveTopAnomaly `json:"top_anomalies"`
	LockdownTTLSeconds int64                `json:"lockdown_ttl_seconds"`
	Sessions           []SessionSnapshot    `json:"sessions,omitempty"`
}

type AdaptiveFlushResult struct {
	Flushed              bool `json:"flushed"`
	IdentitySessions     int  `json:"identity_sessions"`
	SkippedInvocations   int  `json:"skipped_invocations"`
	IPDomainStateCleared bool `json:"ip_domain_state_cleared"`
}

// SessionResetResult is the operator-facing body for POST /api/v1/sessions/{key}/reset.
type SessionResetResult struct {
	Key             string  `json:"key"`
	Reset           bool    `json:"reset"`
	PreviousLevel   string  `json:"previous_level"`
	PreviousScore   float64 `json:"previous_score"`
	IPStateCleared  bool    `json:"ip_state_cleared"`
	CEEStateCleared bool    `json:"cee_state_cleared"`
}

type scopedLevelTransition struct {
	scope string
	from  int
	to    int
}

type scopedAirlockTransition struct {
	scope string
	from  string
	to    string
}

type AdaptiveWhoami struct {
	ClientIP   string `json:"client_ip"`
	Agent      string `json:"agent,omitempty"`
	SessionKey string `json:"session_key"` //nolint:gosec // Operator-visible session identity, not a credential.
	// Provenance is the envelope.ActorAuth grade (bound/matched/
	// config-default/self-declared/unknown) the SAME resolver real proxied
	// traffic uses assigned to Agent for THIS request: a context override
	// from per-agent listener binding, or (in enterprise editions) a
	// source-CIDR match, grades Bound and cannot be forged by the caller;
	// anything else falls through to the header/query/default path, which
	// can only ever grade Matched/ConfigDefault/SelfDeclared/Unknown. A
	// forged header can never upgrade to Bound.
	Provenance         string  `json:"provenance"`
	Exists             bool    `json:"exists"`
	Classification     string  `json:"classification"`
	EscalationLevel    string  `json:"escalation_level"`
	EscalationLevelInt int     `json:"escalation_level_int"`
	ThreatScore        float64 `json:"threat_score"`
	BlockAll           bool    `json:"block_all"`
	AirlockTier        string  `json:"airlock_tier"`
	LockdownTTLSeconds int64   `json:"lockdown_ttl_seconds"`
}

// sessionAdminSnapshot is the internal operator-facing expansion of
// SessionSnapshot used by inspect/explain. It captures all fields in a
// single pass so handlers do not mix a map snapshot with a second live
// read from the session and return self-contradictory JSON under races.
type sessionAdminSnapshot struct {
	SessionSnapshot
	AirlockEnteredAt     time.Time
	InFlight             int64
	EscalationLevelInt   int
	AutoRecoverAt        time.Time
	AirlockTrigger       string
	AirlockTriggerSource string
	RecentEvents         []SessionEvent
	AdaptiveScopes       []AdaptiveScopeSnapshot
}

// classifySessionKey determines whether a key is an identity key or an
// MCP invocation key, and extracts agent/IP for identity keys.
func classifySessionKey(key string) (kind, agent, clientIP string) {
	for _, prefix := range invocationPrefixes {
		if strings.HasPrefix(key, prefix) {
			return sessionKindInvocation, "", ""
		}
	}
	if idx := strings.LastIndex(key, "|"); idx > 0 {
		return sessionKindIdentity, key[:idx], key[idx+1:]
	}
	return sessionKindIdentity, "", key
}

func newTaskContext(label string, now time.Time) session.TaskContext {
	return session.TaskContext{
		CurrentTaskID:    session.NextTaskID(),
		CurrentTaskLabel: label,
		StartedAt:        now.UTC(),
		LastBoundaryAt:   now.UTC(),
	}
}

// BaselineResult holds the outcome of a behavioral baseline deviation check.
type BaselineResult struct {
	Blocked    bool                 // true when DeviationAction is "block" and deviations found
	Deviations []baseline.Deviation // specific metrics that deviated
	Action     string               // the configured action: "warn", "ask", or "block"
	Err        error                // non-nil when the check failed and enforcement must fail closed
}

type baselineSnapshot struct {
	mgr    *baseline.Manager
	action string
}

// SessionManager manages per-client sessions with eviction and cleanup.
type SessionManager struct {
	mu       sync.RWMutex
	sessions map[string]*SessionState

	// ipDomains tracks domain diversity per source IP, independent of agent
	// header. This catches domain burst attacks where the attacker rotates
	// the X-Pipelock-Agent header per request to create fresh sessions.
	ipDomains       map[string][]domainEntry
	ipBurstCooldown map[string]time.Time // per-IP burst cooldown timestamps

	cfgPtr          atomic.Pointer[config.SessionProfiling]
	adaptiveCfgPtr  atomic.Pointer[config.AdaptiveEnforcement]
	airlockCfgPtr   atomic.Pointer[config.Airlock]
	metrics         *metrics.Metrics // nil-safe; used for gauge/counter updates
	unregisterGauge func()
	logger          *audit.Logger // nil-safe; used for airlock de-escalation logging
	done            chan struct{}
	closed          sync.Once
	maintenance     sync.Once

	// Behavioral baseline: profile-then-lock analysis.
	// nil when behavioral_baseline.enabled is false.
	baselinePtr atomic.Pointer[baselineSnapshot]

	// baselineWarningMu guards baselineUnproducibleWarned. A legacy profile is
	// actionable on the first startup or reload that observes it, but repeating
	// the same warning on every otherwise-successful reload trains operators to
	// ignore it. Removing a key that becomes producible lets a later regression
	// warn again.
	baselineWarningMu          sync.Mutex
	baselineUnproducibleWarned map[string]struct{}

	// beforeEvictRecheck lets tests change a candidate between selection and
	// the locked recheck. Nil in production.
	beforeEvictRecheck func(*SessionState)

	// beforeIdleRemoval lets tests observe idle cleanup between its
	// eligibility decision and the removal. Nil in production.
	beforeIdleRemoval func(*SessionState)
}

// SessionManagerOptions configures optional SessionManager behavior.
type SessionManagerOptions struct {
	AirlockCfg *config.Airlock
	Logger     *audit.Logger
}

// NewSessionManager creates a session manager. Periodic maintenance starts
// lazily when the manager first holds session or IP-domain state.
// The metrics parameter is optional (nil disables gauge/counter updates).
// The adaptiveCfg parameter is optional (nil when adaptive enforcement is disabled).
func NewSessionManager(cfg *config.SessionProfiling, adaptiveCfg *config.AdaptiveEnforcement, m *metrics.Metrics, opts ...SessionManagerOptions) *SessionManager {
	sm := &SessionManager{
		sessions:        make(map[string]*SessionState),
		ipDomains:       make(map[string][]domainEntry),
		ipBurstCooldown: make(map[string]time.Time),
		metrics:         m,
		done:            make(chan struct{}),
	}
	sm.cfgPtr.Store(cfg)
	sm.adaptiveCfgPtr.Store(adaptiveCfg)
	if len(opts) > 0 {
		if opts[0].AirlockCfg != nil {
			sm.airlockCfgPtr.Store(opts[0].AirlockCfg)
		}
		sm.logger = opts[0].Logger
	}
	if m != nil {
		sm.unregisterGauge = m.RegisterAdaptiveSessionState(sm.AdaptiveSessionLevelCounts)
	}

	return sm
}

// EnableBaseline initializes the behavioral baseline manager from config.
// Must be called after NewSessionManager. No-op if cfg is nil or not enabled.
// Returns an error if the baseline manager fails to initialize (e.g., bad
// profile directory).
func (sm *SessionManager) EnableBaseline(cfg *config.BehavioralBaseline) error {
	if cfg == nil || !cfg.Enabled {
		return nil
	}
	snap, err := newBaselineSnapshot(cfg)
	if err != nil {
		return err
	}
	sm.baselinePtr.Store(snap)
	return nil
}

// WarnUnproducibleBaselineProfiles emits one migration warning for each
// persisted pending or locked profile that no HTTP session shape can reach
// under the current configured identity names.
func (sm *SessionManager) WarnUnproducibleBaselineProfiles(configuredNames map[string]struct{}) {
	if sm.logger == nil {
		return
	}
	mgr := sm.BaselineManager()
	if mgr == nil {
		return
	}
	unproducible := make(map[string]struct{})
	for _, profile := range mgr.ListProfiles() {
		if profile.State != baseline.StateRatify && profile.State != baseline.StateLocked {
			continue
		}
		if identitykey.IsFoldedBaselineKey(profile.AgentKey) {
			continue
		}
		if _, ok := configuredNames[profile.AgentKey]; ok {
			continue
		}
		unproducible[profile.AgentKey] = struct{}{}
	}

	sm.baselineWarningMu.Lock()
	if sm.baselineUnproducibleWarned == nil {
		sm.baselineUnproducibleWarned = make(map[string]struct{}, len(unproducible))
	}
	for key := range sm.baselineUnproducibleWarned {
		if _, stillUnproducible := unproducible[key]; !stillUnproducible {
			delete(sm.baselineUnproducibleWarned, key)
		}
	}
	toWarn := make([]string, 0, len(unproducible))
	for key := range unproducible {
		if _, alreadyWarned := sm.baselineUnproducibleWarned[key]; alreadyWarned {
			continue
		}
		sm.baselineUnproducibleWarned[key] = struct{}{}
		toWarn = append(toWarn, key)
	}
	sm.baselineWarningMu.Unlock()

	for _, key := range toWarn {
		sm.logger.LogAnomaly(audit.NewMethodLogContext("BASELINE"), "", "persisted baseline profile "+key+" no longer matches a producible session shape", 0)
	}
}

func newBaselineSnapshot(cfg *config.BehavioralBaseline) (*baselineSnapshot, error) {
	mgr, err := baseline.NewManager(baseline.Config{
		Enabled:          cfg.Enabled,
		LearningWindow:   cfg.LearningWindow,
		DeviationAction:  cfg.DeviationAction,
		ProfileDir:       cfg.ProfileDir,
		AutoRatify:       cfg.AutoRatify,
		SensitivitySigma: cfg.SensitivitySigma,
		LockDimensions:   cfg.LockDimensions,
		PoisonResistance: cfg.PoisonResistance,
		SeasonalityMode:  cfg.SeasonalityMode,
	})
	if err != nil {
		return nil, fmt.Errorf("baseline init: %w", err)
	}
	return &baselineSnapshot{mgr: mgr, action: baselineActionOrDefault(cfg.DeviationAction)}, nil
}

func baselineActionOrDefault(action string) string {
	if action == "" {
		return config.ActionWarn
	}
	return action
}

// ReconfigureBaseline applies behavioral_baseline hot-reload changes without
// resetting learned or locked profiles.
func (sm *SessionManager) ReconfigureBaseline(cfg *config.BehavioralBaseline) error {
	apply, err := sm.PrepareBaselineReconfigure(cfg)
	if err != nil {
		return err
	}
	apply()
	return nil
}

// PrepareBaselineReconfigure performs all fallible baseline work without
// changing the live snapshot. The returned update cannot fail.
func (sm *SessionManager) PrepareBaselineReconfigure(cfg *config.BehavioralBaseline) (func(), error) {
	if cfg == nil || !cfg.Enabled {
		return func() { sm.baselinePtr.Store(nil) }, nil
	}
	if snap := sm.baselinePtr.Load(); snap != nil && snap.mgr != nil {
		apply, err := snap.mgr.PrepareReconfigure(baseline.Config{
			Enabled:          cfg.Enabled,
			LearningWindow:   cfg.LearningWindow,
			DeviationAction:  cfg.DeviationAction,
			ProfileDir:       cfg.ProfileDir,
			AutoRatify:       cfg.AutoRatify,
			SensitivitySigma: cfg.SensitivitySigma,
			LockDimensions:   cfg.LockDimensions,
			PoisonResistance: cfg.PoisonResistance,
			SeasonalityMode:  cfg.SeasonalityMode,
		})
		if err != nil {
			return nil, fmt.Errorf("baseline reconfigure: %w", err)
		}
		return func() {
			apply()
			sm.baselinePtr.Store(&baselineSnapshot{mgr: snap.mgr, action: baselineActionOrDefault(cfg.DeviationAction)})
		}, nil
	}
	snap, err := newBaselineSnapshot(cfg)
	if err != nil {
		return nil, err
	}
	return func() { sm.baselinePtr.Store(snap) }, nil
}

// BaselineManager returns the baseline manager, or nil if not enabled.
func (sm *SessionManager) BaselineManager() *baseline.Manager {
	snap := sm.baselinePtr.Load()
	if snap == nil {
		return nil
	}
	return snap.mgr
}

// CheckBaseline evaluates the current session metrics against the agent's
// locked behavioral profile. Returns nil result when baseline is disabled
// or the agent has no locked profile yet (still learning).
func (sm *SessionManager) CheckBaseline(agentKey string, sess *SessionState) *BaselineResult {
	snap := sm.baselinePtr.Load()
	if snap == nil || snap.mgr == nil {
		return nil
	}
	return sm.checkBaselineMetrics(snap, agentKey, sess.BaselineMetrics())
}

func (sm *SessionManager) checkBaselineMetrics(snap *baselineSnapshot, agentKey string, metrics session.BaselineMetrics) *BaselineResult {
	deviations, err := snap.mgr.CheckErr(agentKey, baselineSessionMetrics(metrics))
	if err != nil {
		return &BaselineResult{
			Blocked: true,
			Action:  config.ActionBlock,
			Err:     fmt.Errorf("baseline check failed: %w", err),
		}
	}
	if len(deviations) == 0 {
		return nil
	}
	return &BaselineResult{
		Blocked:    snap.action == config.ActionBlock,
		Deviations: deviations,
		Action:     snap.action,
	}
}

// CheckBaselineFailClosed wraps CheckBaseline with fail-closed panic handling
// for enforcement paths.
func (sm *SessionManager) CheckBaselineFailClosed(agentKey string, sess *SessionState) (res *BaselineResult) {
	defer func() {
		if r := recover(); r != nil {
			res = &BaselineResult{
				Blocked: true,
				Action:  config.ActionBlock,
				Err:     fmt.Errorf("baseline check failed: %v", r),
			}
		}
	}()
	return sm.CheckBaseline(agentKey, sess)
}

func (sm *SessionManager) checkBaselineMetricsFailClosed(agentKey string, metrics session.BaselineMetrics) (res *BaselineResult) {
	defer func() {
		if r := recover(); r != nil {
			res = &BaselineResult{
				Blocked: true,
				Action:  config.ActionBlock,
				Err:     fmt.Errorf("baseline check failed: %v", r),
			}
		}
	}()
	snap := sm.baselinePtr.Load()
	if snap == nil || snap.mgr == nil {
		return nil
	}
	return sm.checkBaselineMetrics(snap, agentKey, metrics)
}

// CheckBaselineForRecorder adapts the proxy baseline checker to the shared
// session.BaselineChecker interface used by MCP transports.
func (sm *SessionManager) CheckBaselineForRecorder(agentKey string, rec session.Recorder) session.BaselineDecision {
	sess, ok := rec.(*SessionState)
	if !ok || sess == nil || agentKey == "" {
		return session.BaselineDecision{}
	}
	result := sm.CheckBaselineFailClosed(agentKey, sess)
	if result == nil {
		return session.BaselineDecision{}
	}
	return session.BaselineDecision{
		Blocked:   result.Blocked,
		Action:    result.Action,
		Detail:    baselineDecisionDetail(result),
		Deviation: result.Err == nil,
	}
}

// CheckBaselineForMetrics evaluates explicit transport-neutral baseline
// metrics. MCP uses this for provisional tool-call checks that must not mutate
// the committed recorder.
func (sm *SessionManager) CheckBaselineForMetrics(agentKey string, metrics session.BaselineMetrics) session.BaselineDecision {
	if agentKey == "" {
		return session.BaselineDecision{}
	}
	result := sm.checkBaselineMetricsFailClosed(agentKey, metrics)
	if result == nil {
		return session.BaselineDecision{}
	}
	return session.BaselineDecision{
		Blocked:   result.Blocked,
		Action:    result.Action,
		Detail:    baselineDecisionDetail(result),
		Deviation: result.Err == nil,
	}
}

// RecordBaselineForRecorder records an invocation recorder under an explicit
// identity key for MCP transports.
func (sm *SessionManager) RecordBaselineForRecorder(agentKey string, rec session.Recorder) {
	sess, ok := rec.(*SessionState)
	if !ok || sess == nil {
		return
	}
	sm.RecordBaselineForAgent(agentKey, sess)
}

// RecordBaselineMetrics records an explicit transport-neutral sample under an
// identity key.
func (sm *SessionManager) RecordBaselineMetrics(agentKey string, metrics session.BaselineMetrics) {
	snap := sm.baselinePtr.Load()
	if snap == nil || snap.mgr == nil || agentKey == "" {
		return
	}
	if err := baseline.ValidateAgentKey(agentKey); err != nil {
		return
	}
	snap.mgr.RecordSession(agentKey, baselineSessionMetrics(metrics))
}

func baselineDecisionDetail(result *BaselineResult) string {
	if result == nil {
		return ""
	}
	if result.Err != nil {
		return result.Err.Error()
	}
	if len(result.Deviations) == 0 {
		return "baseline deviation"
	}
	parts := make([]string, 0, len(result.Deviations))
	for _, d := range result.Deviations {
		parts = append(parts, fmt.Sprintf("%s observed=%.2f baseline_mean=%.2f severity=%s", d.Metric, d.Observed, d.Baseline.Mean, d.Severity))
	}
	return "baseline deviation: " + strings.Join(parts, "; ")
}

// RecordBaselineForAgent records sess metrics into the behavioral baseline
// manager under an explicit identity key. MCP invocation sessions carry their
// identity out of band, so they intentionally bypass the identity-session key
// gate used by HTTP eviction.
func (sm *SessionManager) RecordBaselineForAgent(identityKey string, sess *SessionState) {
	snap := sm.baselinePtr.Load()
	if snap == nil || snap.mgr == nil || identityKey == "" || sess == nil {
		return
	}
	if err := baseline.ValidateAgentKey(identityKey); err != nil {
		return
	}
	snap.mgr.RecordSession(identityKey, baselineSessionMetrics(sess.BaselineMetrics()))
}

// recordSessionBaseline records the session's accumulated metrics into the
// baseline manager for learning. Called during session eviction/cleanup.
func (sm *SessionManager) recordSessionBaseline(sess *SessionState) {
	snap := sm.baselinePtr.Load()
	if snap == nil || snap.mgr == nil {
		return
	}
	// Extract agent key from session key. Only identity sessions produce
	// meaningful baselines; invocation sessions are ephemeral.
	sess.mu.Lock()
	kind := sess.kind
	key := sess.key
	sess.mu.Unlock()

	if kind != sessionKindIdentity {
		return
	}

	sm.RecordBaselineForAgent(baselineAgentKeyForSessionKey(key), sess)
}

// GetOrCreate returns the session for a key, creating if needed.
// It evicts the oldest eligible session at capacity. A nil result refuses
// admission: live enforcement state must not be evicted or exceed MaxSessions.
// Callers must deny new work rather than treating nil as disabled profiling.
func (sm *SessionManager) GetOrCreate(key string) *SessionState {
	sm.startMaintenance()

	// Fast path: read lock
	sm.mu.RLock()
	if sess, ok := sm.sessions[key]; ok {
		sm.mu.RUnlock()
		return sess
	}
	sm.mu.RUnlock()

	// Slow path: write lock
	sm.mu.Lock()

	// Double-check after acquiring write lock
	if sess, ok := sm.sessions[key]; ok {
		sm.mu.Unlock()
		return sess
	}

	// Evict if at capacity. Capture the evicted session for baseline
	// recording after the lock is released.
	var evicted *SessionState
	cfg := sm.cfgPtr.Load()
	if len(sm.sessions) >= cfg.MaxSessions {
		evicted = sm.evictOldest()
		if len(sm.sessions) >= cfg.MaxSessions {
			if sm.metrics != nil {
				sm.metrics.SetSessionsActive(float64(len(sm.sessions)))
			}
			sm.mu.Unlock()
			if evicted != nil {
				sm.recordSessionBaseline(evicted)
			}
			return nil
		}
	}

	// Determine session kind from key format at creation time.
	kind := sessionKindIdentity
	for _, prefix := range invocationPrefixes {
		if strings.HasPrefix(key, prefix) {
			kind = sessionKindInvocation
			break
		}
	}

	now := time.Now()
	sess := &SessionState{
		key:              key,
		kind:             kind,
		created:          now,
		lastActivity:     now,
		currentThreshold: 0, // set by adaptive enforcement when enabled
		airlock:          AirlockState{tier: config.AirlockTierNone},
		task:             newTaskContext("", now),
		adaptiveCfg:      &sm.adaptiveCfgPtr,
		airlockCfg:       &sm.airlockCfgPtr,
		residualRecovery: adaptiveRecoveryContext{sessionKey: key, logger: sm.logger, metrics: sm.metrics},
	}
	sm.sessions[key] = sess
	if sm.metrics != nil {
		sm.metrics.SetSessionsActive(float64(len(sm.sessions)))
	}
	sm.mu.Unlock()

	// Record evicted session's baseline after releasing the map lock.
	if evicted != nil {
		sm.recordSessionBaseline(evicted)
	}

	return sess
}

// Len returns the number of active sessions.
func (sm *SessionManager) Len() int {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return len(sm.sessions)
}

// RecordIPDomain checks domain diversity across all agent identities from the
// same source IP. This catches header rotation attacks where an attacker sends
// each request with a different X-Pipelock-Agent value to avoid per-session
// domain burst detection. Returns anomalies when the IP crosses the burst
// threshold regardless of which agent identity was used.
func (sm *SessionManager) RecordIPDomain(clientIP, domain string, cfg *config.SessionProfiling) []Anomaly {
	sm.startMaintenance()

	sm.mu.Lock()
	defer sm.mu.Unlock()

	now := time.Now()
	windowCutoff := now.Add(-time.Duration(cfg.WindowMinutes) * time.Minute)

	pruned, uniqueDomains, domainAdded := pruneDomainWindow(sm.ipDomains[clientIP], domain, windowCutoff, now)
	sm.ipDomains[clientIP] = pruned

	var anomalies []Anomaly
	if domainAdded && uniqueDomains >= cfg.DomainBurst {
		// Same cooldown pattern as per-session burst: score once per window,
		// while each later new destination remains observable.
		windowDur := time.Duration(cfg.WindowMinutes) * time.Minute
		lastBurst := sm.ipBurstCooldown[clientIP]
		score := 0.0
		if lastBurst.IsZero() || now.Sub(lastBurst) >= windowDur {
			sm.ipBurstCooldown[clientIP] = now
			score = 3.0
		}
		anomalies = append(anomalies, Anomaly{
			Type:   "ip_domain_burst",
			Detail: fmt.Sprintf("%d unique domains from IP in %dm window (threshold: %d)", uniqueDomains, cfg.WindowMinutes, cfg.DomainBurst),
			Score:  score,
		})
	}

	return anomalies
}

// UpdateConfig swaps the session manager's config pointer so that TTL,
// capacity, threshold, and cleanup interval changes take effect on the
// next operation. Pass nil for adaptiveCfg to clear adaptive enforcement
// (e.g., when it is disabled via hot reload).
//
// A nil or disabled airlock pointer does not release stored tiers here.
// Admission enforces the tier without reading the airlock flag, so clearing
// tiers before the proxy publishes the config that turns airlock off would
// allow traffic the still-published policy quarantines. Reload calls
// releaseUnenforcedAirlock after that publication.
func (sm *SessionManager) UpdateConfig(cfg *config.SessionProfiling, adaptiveCfg *config.AdaptiveEnforcement, airlockCfg *config.Airlock) {
	sm.cfgPtr.Store(cfg)
	sm.adaptiveCfgPtr.Store(adaptiveCfg)
	sm.airlockCfgPtr.Store(airlockCfg)

	// Recompute atBlockAll for all sessions from the new adaptive config.
	// This handles three cases:
	// - Adaptive disabled → clear all flags
	// - block_all matrix changed → recompute per session level
	// - No change → flags stay the same (recompute is idempotent)
	sm.mu.RLock()
	for _, sess := range sm.sessions {
		if adaptiveCfg == nil || !adaptiveCfg.Enabled {
			sess.SetBlockAll(false)
			sess.recomputeScopedBlockAll(nil)
		} else {
			level := sess.EscalationLevel()
			isBlockAll := decide.UpgradeAction("", level, adaptiveCfg) == config.ActionBlock
			sess.SetBlockAll(isBlockAll)
			sess.recomputeScopedBlockAll(adaptiveCfg)
		}
	}
	sm.mu.RUnlock()
}

// releaseUnenforcedAirlock drops every stored quarantine lane when airlock
// has no recovering consumer. Timer recovery does not run while the airlock
// pointer is nil or disabled, and idle expiry skips a quarantined session,
// so a tier left behind denies traffic and holds its capacity slot until
// process restart. Adaptive scores and escalation levels stay: disabling
// adaptive stops denial and block_all, and re-enabling resumes recovery from
// the stored clock. Taint and task state stay as well.
func (sm *SessionManager) releaseUnenforcedAirlock() {
	if sm == nil {
		return
	}
	airlockCfg := sm.airlockCfgPtr.Load()
	if airlockCfg != nil && airlockCfg.Enabled {
		return
	}

	type releasedAirlock struct {
		sess  *SessionState
		lanes []scopedAirlockTransition
	}
	var released []releasedAirlock
	sm.mu.RLock()
	for _, sess := range sm.sessions {
		lanes := sess.releaseAirlockLanes(airlockTriggerConfigDisabled, airlockSourceConfig)
		if len(lanes) > 0 {
			released = append(released, releasedAirlock{sess: sess, lanes: lanes})
		}
	}
	sm.mu.RUnlock()

	for _, rel := range released {
		for _, lane := range rel.lanes {
			target := lane.scope
			if target == "" {
				target = "session"
			}
			rel.sess.RecordEvent(SessionEvent{
				Kind:     "airlock_deescalate",
				Type:     airlockTriggerConfigDisabled,
				Target:   target,
				Detail:   lane.from + "->" + lane.to,
				Severity: "info",
			})
			if sm.metrics != nil {
				sm.metrics.RecordAirlockTransition(lane.from, lane.to, airlockTriggerConfigDisabled)
			}
			if sm.logger != nil {
				sm.logger.LogAirlockDeescalate(rel.sess.key, lane.from, lane.to, "", "")
			}
		}
	}
}

// releaseAirlockLanes force-sets every live quarantine lane to none. Cancel
// callbacks are dropped, not fired: the consumer that would recover the
// session is already gone, and tearing down a tunnel the operator just
// allowed is the wrong direction. Caller holds sm.mu; this takes s.mu.
func (s *SessionState) releaseAirlockLanes(trigger, source string) []scopedAirlockTransition {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []scopedAirlockTransition
	if changed, from, to := releaseAirlockLane(&s.airlock, trigger, source); changed {
		out = append(out, scopedAirlockTransition{from: from, to: to})
	}
	for scope, st := range s.scopes {
		if changed, from, to := releaseAirlockLane(&st.airlock, trigger, source); changed {
			out = append(out, scopedAirlockTransition{scope: scope, from: from, to: to})
		}
	}
	return out
}

func releaseAirlockLane(a *AirlockState, trigger, source string) (bool, string, string) {
	if tier := a.Tier(); tier == "" || tier == config.AirlockTierNone {
		return false, tier, tier
	}
	changed, from, to := a.ForceSetTierWithProvenance(config.AirlockTierNone, trigger, source)
	if !changed || from == "" || from == config.AirlockTierNone {
		return false, from, to
	}
	return true, from, to
}

func (s *SessionState) recomputeScopedBlockAll(adaptiveCfg *config.AdaptiveEnforcement) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, scoped := range s.scopes {
		scoped.atBlockAll = adaptiveCfg != nil &&
			adaptiveCfg.Enabled &&
			decide.UpgradeAction("", scoped.escalationLevel, adaptiveCfg) == config.ActionBlock
	}
}

// Close stops periodic session maintenance when it has been started.
func (sm *SessionManager) Close() {
	sm.closed.Do(func() {
		close(sm.done)
		if sm.unregisterGauge != nil {
			sm.unregisterGauge()
		}
	})
}

// AdaptiveSessionLevelCounts returns the current number of escalated adaptive
// sessions by effective enforcement level. It is the authoritative source for
// pipelock_adaptive_sessions_current: unlike transition accounting, this stays
// correct when a session survives a reload or is recovered after metrics state
// was lost. A session contributes once at its strongest live global-or-scoped
// enforcement level, which matches the metric's "sessions" contract even when
// several destination lanes are active concurrently.
func (sm *SessionManager) AdaptiveSessionLevelCounts() map[string]float64 {
	counts := make(map[string]float64)
	if sm == nil {
		return counts
	}

	// Snapshot session pointers under the manager lock, then release it before
	// taking individual session locks, keeping the scrape's manager lock hold
	// short. The lock order is listener registry, store, session, then airlock.
	// Removed sessions remain valid Go objects; a concurrent eviction
	// may make one scrape briefly stale, but the next scrape reconciles from the
	// current map and cannot go negative.
	sm.mu.RLock()
	sessions := make([]*SessionState, 0, len(sm.sessions))
	for _, sess := range sm.sessions {
		sessions = append(sessions, sess)
	}
	sm.mu.RUnlock()
	for _, sess := range sessions {
		sess.mu.Lock()
		level := 0
		if sess.globalSignalsAuthoritative {
			level = sess.escalationLevel
		}
		for _, scoped := range sess.scopes {
			if scoped.escalationLevel > level {
				level = scoped.escalationLevel
			}
		}
		if level > 0 {
			counts[session.EscalationLabel(level)]++
		}
		sess.mu.Unlock()
	}
	return counts
}

// Snapshot returns a sorted read-only snapshot of all sessions.
// Identity sessions sort first (by key), then invocation sessions (by key).
// Copies session pointers under RLock then releases it before reading each
// session's state, so the manager-level lock is held only briefly.
func (sm *SessionManager) Snapshot() []SessionSnapshot {
	sm.mu.RLock()
	keys := make([]string, 0, len(sm.sessions))
	sessions := make([]*SessionState, 0, len(sm.sessions))
	for k, s := range sm.sessions {
		keys = append(keys, k)
		sessions = append(sessions, s)
	}
	sm.mu.RUnlock()

	snaps := make([]SessionSnapshot, len(sessions))
	for i, s := range sessions {
		s.mu.Lock()
		kind, agent, ip := classifySessionKey(keys[i])
		snaps[i] = SessionSnapshot{
			Key:              keys[i],
			Agent:            agent,
			ClientIP:         ip,
			Kind:             kind,
			CurrentTaskID:    s.task.CurrentTaskID,
			CurrentTaskLabel: s.task.CurrentTaskLabel,
			ThreatScore:      s.threatScore,
			EscalationLevel:  session.EscalationLabel(s.escalationLevel),
			BlockAll:         s.atBlockAll,
			AirlockTier:      s.airlock.Tier(),
			TaintLevel:       s.risk.Level.String(),
			FindingKinds:     s.risk.HostileFindingKinds(),
			Contaminated:     s.risk.Contaminated,
			LastActivity:     s.lastActivity,
		}
		s.mu.Unlock()
	}

	sort.Slice(snaps, func(i, j int) bool {
		if snaps[i].Kind != snaps[j].Kind {
			return snaps[i].Kind < snaps[j].Kind // "identity" < "invocation"
		}
		return snaps[i].Key < snaps[j].Key
	})
	return snaps
}

// SessionExists returns whether the given key has an active session.
// Uses a read lock for minimal contention on the hot path.
func (sm *SessionManager) SessionExists(key string) bool {
	sm.mu.RLock()
	_, ok := sm.sessions[key]
	sm.mu.RUnlock()
	return ok
}

// ResetSession resets enforcement state for the given identity key.
// Also clears IP-level burst state for the client IP and decrements
// the adaptive gauge if the session was escalated.
// Does NOT check session kind - caller is responsible for ensuring the key
// belongs to a resettable session. Prefer ResetSessionIfResettable for the
// admin API, which atomically checks kind + resets under a single lock.
// Returns a snapshot of the previous state and whether the key was found.
func (sm *SessionManager) ResetSession(key string) (prev SessionSnapshot, found bool) {
	_, agent, ip := classifySessionKey(key)

	sm.mu.Lock()
	sess, ok := sm.sessions[key]
	if !ok {
		sm.mu.Unlock()
		return SessionSnapshot{}, false
	}

	// Clear IP-level state (shared across all identities on this IP).
	if ip != "" {
		delete(sm.ipDomains, ip)
		delete(sm.ipBurstCooldown, ip)
	}

	// Reset session in place while still holding sm.mu to prevent an
	// eviction race between lock release and Reset.
	// Destructive path: in-flight work is torn down.
	prevScore, prevLevel, cut := sess.reset(true)
	sm.mu.Unlock()
	runCancels(cut)

	// Decrement adaptive gauge if session was escalated (lock-free prometheus op).
	if prevLevel > 0 && sm.metrics != nil {
		sm.metrics.SetAdaptiveSessionLevel(session.EscalationLabel(prevLevel), -1)
	}

	riskSnapshot := sess.RiskSnapshot()
	prev = SessionSnapshot{
		Key:              key,
		Agent:            agent,
		ClientIP:         ip,
		Kind:             sessionKindIdentity,
		CurrentTaskID:    sess.TaskSnapshot().CurrentTaskID,
		CurrentTaskLabel: sess.TaskSnapshot().CurrentTaskLabel,
		ThreatScore:      prevScore,
		EscalationLevel:  session.EscalationLabel(prevLevel),
		BlockAll:         false,
		TaintLevel:       riskSnapshot.Level.String(),
		FindingKinds:     riskSnapshot.HostileFindingKinds(),
		Contaminated:     riskSnapshot.Contaminated,
		LastActivity:     time.Now(),
	}
	return prev, true
}

// ErrInvocationReset is returned when a caller attempts to reset an
// invocation (MCP transport) session, which is ephemeral and not meaningful
// to reset.
var ErrInvocationReset = errors.New("cannot reset invocation session")

// ErrTaskScopeOnly is returned when a runtime trust grant uses an unsupported scope.
var ErrTaskScopeOnly = errors.New("runtime trust grants only support task scope")

// ResetSessionIfResettable atomically looks up a session, verifies it is an
// identity session (not invocation), and resets it under a single sm.mu.Lock.
// This eliminates the TOCTOU race where a session could be evicted or replaced
// between a separate lookup and reset.
//
// Returns:
//   - found=false, err=nil: session does not exist
//   - found=true, err=ErrInvocationReset: session exists but is not resettable
//   - found=true, err=nil: reset succeeded, prev contains the previous state
func (sm *SessionManager) ResetSessionIfResettable(key string) (prev SessionSnapshot, found bool, err error) {
	_, agent, ip := classifySessionKey(key)

	sm.mu.Lock()
	sess, ok := sm.sessions[key]
	if !ok {
		sm.mu.Unlock()
		return SessionSnapshot{}, false, nil
	}

	// Check kind under sm.mu to prevent TOCTOU with eviction/replacement.
	sess.mu.Lock()
	kind := sess.kind
	sess.mu.Unlock()

	if kind != sessionKindIdentity {
		sm.mu.Unlock()
		return SessionSnapshot{Key: key, Kind: kind}, true, ErrInvocationReset
	}

	// Clear IP-level state (shared across all identities on this IP).
	if ip != "" {
		delete(sm.ipDomains, ip)
		delete(sm.ipBurstCooldown, ip)
	}

	// Reset session in place while still holding sm.mu to prevent an
	// eviction race between lock release and Reset.
	// Connections stay up: this is the non-destructive reset behind POST /reset.
	prevScore, prevLevel := sess.Reset(false)
	sm.mu.Unlock()

	// Decrement adaptive gauge if session was escalated (lock-free prometheus op).
	if prevLevel > 0 && sm.metrics != nil {
		sm.metrics.SetAdaptiveSessionLevel(session.EscalationLabel(prevLevel), -1)
	}

	riskSnapshot := sess.RiskSnapshot()
	prev = SessionSnapshot{
		Key:              key,
		Agent:            agent,
		ClientIP:         ip,
		Kind:             sessionKindIdentity,
		CurrentTaskID:    sess.TaskSnapshot().CurrentTaskID,
		CurrentTaskLabel: sess.TaskSnapshot().CurrentTaskLabel,
		ThreatScore:      prevScore,
		EscalationLevel:  session.EscalationLabel(prevLevel),
		BlockAll:         false,
		TaintLevel:       riskSnapshot.Level.String(),
		FindingKinds:     riskSnapshot.HostileFindingKinds(),
		Contaminated:     riskSnapshot.Contaminated,
		LastActivity:     time.Now(),
	}
	return prev, true, nil
}

// SnapshotAndResetIfResettable captures the pre-reset session state
// and then resets the session under a single critical section held
// across sm.mu > sess.mu > sess.airlock.mu, so HandleTerminate can
// report `previous_tier`/`previous_level`/`previous_score` values
// that describe one consistent point in time. Splitting snapshot and
// reset across separate locks would leave a mutation window where a
// concurrent request-path goroutine could touch sess.threatScore,
// sess.escalationLevel, or sess.airlock.tier between the capture and
// the reset - resetWhileLocked closes that window by running the
// reset with both session-level locks still held.
//
// Returns:
//   - found=false, err=nil: session does not exist
//   - found=true, err=ErrInvocationReset: session exists but is not resettable
//   - found=true, err=nil: preSnap holds the pre-reset state
func (sm *SessionManager) SnapshotAndResetIfResettable(key string) (preSnap sessionAdminSnapshot, found bool, err error) {
	_, agent, ip := classifySessionKey(key)

	var cut []context.CancelFunc
	defer func() { runCancels(cut) }() // after the unlocks below
	sm.mu.Lock()
	defer sm.mu.Unlock()

	sess, ok := sm.sessions[key]
	if !ok {
		return sessionAdminSnapshot{}, false, nil
	}

	sess.mu.Lock()
	defer sess.mu.Unlock()

	kind := sess.kind
	if kind != sessionKindIdentity {
		return sessionAdminSnapshot{SessionSnapshot: SessionSnapshot{Key: key, Kind: kind}}, true, ErrInvocationReset
	}

	sess.airlock.mu.Lock()
	defer sess.airlock.mu.Unlock()

	levelInt := sess.escalationLevel
	preSnap = sessionAdminSnapshot{
		SessionSnapshot: SessionSnapshot{
			Key:              key,
			Agent:            agent,
			ClientIP:         ip,
			Kind:             kind,
			CurrentTaskID:    sess.task.CurrentTaskID,
			CurrentTaskLabel: sess.task.CurrentTaskLabel,
			ThreatScore:      sess.threatScore,
			EscalationLevel:  session.EscalationLabel(levelInt),
			BlockAll:         sess.atBlockAll,
			AirlockTier:      sess.airlock.tier,
			TaintLevel:       sess.risk.Level.String(),
			FindingKinds:     sess.risk.HostileFindingKinds(),
			Contaminated:     sess.risk.Contaminated,
			LastActivity:     sess.lastActivity,
		},
		AirlockEnteredAt:     sess.airlock.enteredAt,
		InFlight:             sess.airlock.inFlightCount.Load(),
		EscalationLevelInt:   levelInt,
		AirlockTrigger:       sess.airlock.trigger,
		AirlockTriggerSource: sess.airlock.source,
	}
	preSnap.RecentEvents = make([]SessionEvent, len(sess.recentEvents))
	copy(preSnap.RecentEvents, sess.recentEvents)

	// Clear IP-level state (shared across all identities on this IP).
	// Safe under sm.mu.Lock.
	if ip != "" {
		delete(sm.ipDomains, ip)
		delete(sm.ipBurstCooldown, ip)
	}

	// Perform the reset while still holding sess.mu and sess.airlock.mu
	// so the snapshot fields above and the fields being cleared come
	// from the same critical section. No concurrent goroutine can
	// mutate sess or sess.airlock between the capture and the reset.
	_, _, cut = sess.resetWhileLocked(true)

	// Decrement adaptive gauge if session was escalated. Lock-free
	// prometheus op; safe to call under the session locks.
	if levelInt > 0 && sm.metrics != nil {
		sm.metrics.SetAdaptiveSessionLevel(session.EscalationLabel(levelInt), -1)
	}

	return preSnap, true, nil
}

// ResetAllIdentitySessions clears adaptive state for every identity session
// and drops IP-domain burst windows. Invocation sessions are left alone
// because they are ephemeral transport contexts.
func (sm *SessionManager) ResetAllIdentitySessions() (reset, skipped int) {
	var cut []context.CancelFunc
	defer func() { runCancels(cut) }() // after the unlocks below
	sm.mu.Lock()
	defer sm.mu.Unlock()

	for key, sess := range sm.sessions {
		kind, _, _ := classifySessionKey(key)
		if kind != sessionKindIdentity {
			skipped++
			continue
		}
		sess.mu.Lock()
		sess.airlock.mu.Lock()
		prevLevel := sess.escalationLevel
		_, _, sessionCut := sess.resetWhileLocked(true)
		cut = append(cut, sessionCut...)
		sess.airlock.mu.Unlock()
		sess.mu.Unlock()
		if prevLevel > 0 && sm.metrics != nil {
			sm.metrics.SetAdaptiveSessionLevel(session.EscalationLabel(prevLevel), -1)
		}
		reset++
	}
	sm.ipDomains = make(map[string][]domainEntry)
	sm.ipBurstCooldown = make(map[string]time.Time)
	return reset, skipped
}

func (sm *SessionManager) AdaptiveStatus() AdaptiveStatus {
	sm.mu.RLock()
	keys := make([]string, 0, len(sm.sessions))
	sessions := make([]*SessionState, 0, len(sm.sessions))
	for key, sess := range sm.sessions {
		keys = append(keys, key)
		sessions = append(sessions, sess)
	}
	sm.mu.RUnlock()

	status := AdaptiveStatus{
		SessionsByLevel:    make(map[string]int),
		AirlockTiers:       make(map[string]int),
		RecentSignalCounts: make(map[string]int),
		Sessions:           make([]SessionSnapshot, 0, len(sessions)),
	}
	anomalyCounts := make(map[string]int)
	airlockCfg := sm.AirlockConfig()

	for i, sess := range sessions {
		sess.mu.Lock()
		key := keys[i]
		kind, agent, ip := classifySessionKey(key)
		levelInt := sess.escalationLevel
		level := session.EscalationLabel(levelInt)
		tier := sess.airlock.Tier()
		enteredAt := sess.airlock.EnteredAt()
		if tier == "" {
			tier = config.AirlockTierNone
		}
		status.ActiveSessions++
		status.SessionsByLevel[level]++
		status.AirlockTiers[tier]++
		if levelInt > status.MaxEscalationInt {
			status.MaxEscalationInt = levelInt
			status.MaxEscalationLevel = level
		}
		for _, evt := range sess.recentEvents {
			if evt.Kind != "" {
				status.RecentSignalCounts[evt.Kind]++
			}
			if evt.Kind == "anomaly" && evt.Type != "" {
				anomalyCounts[evt.Type]++
			}
		}
		status.Sessions = append(status.Sessions, SessionSnapshot{
			Key:              key,
			Agent:            agent,
			ClientIP:         ip,
			Kind:             kind,
			CurrentTaskID:    sess.task.CurrentTaskID,
			CurrentTaskLabel: sess.task.CurrentTaskLabel,
			ThreatScore:      sess.threatScore,
			EscalationLevel:  level,
			BlockAll:         sess.atBlockAll,
			AirlockTier:      tier,
			TaintLevel:       sess.risk.Level.String(),
			FindingKinds:     sess.risk.HostileFindingKinds(),
			Contaminated:     sess.risk.Contaminated,
			LastActivity:     sess.lastActivity,
		})
		ttl := adaptiveLockdownTTLSeconds(tier, enteredAt, airlockCfg)
		if ttl > status.LockdownTTLSeconds {
			status.LockdownTTLSeconds = ttl
		}
		sess.mu.Unlock()
	}
	if status.MaxEscalationLevel == "" {
		status.MaxEscalationLevel = session.EscalationLabel(0)
	}
	sort.SliceStable(status.Sessions, func(i, j int) bool {
		if status.Sessions[i].Kind != status.Sessions[j].Kind {
			return status.Sessions[i].Kind < status.Sessions[j].Kind
		}
		return status.Sessions[i].Key < status.Sessions[j].Key
	})
	status.TopAnomalies = topAdaptiveAnomalies(anomalyCounts)
	return status
}

// AdaptiveWhoami reports the adaptive-enforcement state for clientIP/agent,
// keyed and graded EXACTLY as real proxied traffic would be: the caller
// (HandleAdaptiveWhoami) resolves agent/auth via the same resolver the proxy
// transports use (edition.Edition.ResolveAgent / edition.ResolveAgentIdentity),
// so a bound identity here reads the same folded session bucket a bound
// request would land in, and a self-declared or forged header folds the same
// way a self-declared request's traffic does - it can never read or be
// mistaken for a bound bucket.
func (sm *SessionManager) AdaptiveWhoami(cfg *config.Config, clientIP, agent string, auth envelope.ActorAuth) AdaptiveWhoami {
	key := sessionKeyFor(cfg, agent, clientIP, auth)
	out := AdaptiveWhoami{
		ClientIP:        clientIP,
		Agent:           agent,
		SessionKey:      key,
		Provenance:      string(auth),
		Classification:  config.ActionAllow,
		AirlockTier:     config.AirlockTierNone,
		EscalationLevel: session.EscalationLabel(0),
	}

	sm.mu.RLock()
	sess, ok := sm.sessions[key]
	if !ok {
		sm.mu.RUnlock()
		return out
	}
	sm.mu.RUnlock()

	sess.mu.Lock()
	defer sess.mu.Unlock()
	out.Exists = true
	out.EscalationLevelInt = sess.escalationLevel
	out.EscalationLevel = session.EscalationLabel(sess.escalationLevel)
	out.ThreatScore = sess.threatScore
	out.BlockAll = sess.atBlockAll
	tier := sess.airlock.Tier()
	enteredAt := sess.airlock.EnteredAt()
	if tier == "" {
		tier = config.AirlockTierNone
	}
	out.AirlockTier = tier
	if sess.atBlockAll || tier == config.AirlockTierHard || tier == config.AirlockTierDrain {
		out.Classification = config.ActionBlock
	} else if tier == config.AirlockTierSoft || sess.escalationLevel > 0 {
		out.Classification = adaptiveClassificationObserve
	}
	out.LockdownTTLSeconds = adaptiveLockdownTTLSeconds(tier, enteredAt, sm.AirlockConfig())
	return out
}

func adaptiveLockdownTTLSeconds(tier string, enteredAt time.Time, airlockCfg *config.Airlock) int64 {
	if tier == "" || tier == config.AirlockTierNone || enteredAt.IsZero() || airlockCfg == nil {
		return 0
	}
	d := deescalationDuration(tier, &airlockCfg.Timers)
	if d <= 0 {
		return 0
	}
	remaining := time.Until(enteredAt.Add(d))
	if remaining <= 0 {
		return 0
	}
	return int64(remaining.Seconds())
}

func topAdaptiveAnomalies(counts map[string]int) []AdaptiveTopAnomaly {
	entries := make([]AdaptiveTopAnomaly, 0, len(counts))
	for name, count := range counts {
		entries = append(entries, AdaptiveTopAnomaly{Name: name, Count: count})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Count == entries[j].Count {
			return entries[i].Name < entries[j].Name
		}
		return entries[i].Count > entries[j].Count
	})
	if len(entries) > 5 {
		entries = entries[:5]
	}
	return entries
}

// withMutableIdentitySession looks up a resettable identity session and runs
// mutate while still holding sm.mu.RLock. This blocks cleanup/eviction from
// removing the session between map lookup and the session-scoped mutation.
//
// Returns:
//   - found=false, err=nil: session does not exist
//   - found=true, err=ErrInvocationReset: session exists but is not resettable
//   - found=true, err=nil: mutate completed
func (sm *SessionManager) withMutableIdentitySession(key string, mutate func(*SessionState)) (found bool, err error) {
	sm.mu.RLock()
	defer sm.mu.RUnlock()

	sess, ok := sm.sessions[key]
	if !ok {
		return false, nil
	}
	// Hold RLock across the kind check and mutation so cleanup/eviction
	// can't remove the session between lookup and mutate. IsResettable and
	// the callback both acquire sess.mu internally (lock ordering: sm.mu > sess.mu).
	if !sess.IsResettable() {
		return true, ErrInvocationReset
	}
	mutate(sess)
	return true, nil
}

// BeginNewTask rotates the task boundary for an active session and clears
// taint-only state while preserving adaptive profiling state.
//
// Only identity sessions are valid targets. Invocation sessions (ephemeral
// per-request MCP session keys) cannot be mutated via the admin API - they
// represent the exact execution context the caller should NOT be allowed to
// alter, and mirror the guardrail established by ResetSessionIfResettable.
//
// Returns:
//   - found=false, err=nil: session does not exist
//   - found=true, err=ErrInvocationReset: session exists but is not resettable
//   - found=true, err=nil: rotation succeeded
func (sm *SessionManager) BeginNewTask(key, label string) (prev, current session.TaskContext, clearedOverrides int, found bool, err error) {
	prev, current, clearedOverrides, _, found, err = sm.beginNewTask(key, label)
	return prev, current, clearedOverrides, found, err
}

// beginNewTask is BeginNewTask that also reports whether exposure held by
// responses still being delivered was carried into the new task.
func (sm *SessionManager) beginNewTask(key, label string) (prev, current session.TaskContext, clearedOverrides int, retained, found bool, err error) {
	found, err = sm.withMutableIdentitySession(key, func(sess *SessionState) {
		prev, current, clearedOverrides, retained = sess.beginNewTask(label)
	})
	return prev, current, clearedOverrides, retained, found, err
}

// AddRuntimeTrustOverride binds and stores a task-scoped trust override on an
// active session. Same identity-session guardrail as BeginNewTask applies:
// invocation sessions cannot receive runtime trust overrides via the admin
// API.
//
// The returned “applied“ override carries the task ID that was bound under
// the session mutex. Callers must use “applied.TaskID“ for response bodies
// or logs - a second TaskSnapshot call outside the mutex would race against
// concurrent BeginNewTask rotations.
func (sm *SessionManager) AddRuntimeTrustOverride(key string, override session.TrustOverride) (applied session.TrustOverride, found bool, err error) {
	if override.Scope != "task" {
		return session.TrustOverride{}, false, ErrTaskScopeOnly
	}

	found, err = sm.withMutableIdentitySession(key, func(sess *SessionState) {
		applied = sess.AddRuntimeTrustOverride(override)
	})
	return applied, found, err
}

// SessionByKey returns a pointer to the session for the given key, or nil
// when no such session exists. Unlike GetOrCreate, this does NOT create a
// missing session - admin API lookups must not materialize phantom sessions.
// The returned pointer is valid for the lifetime of the session; callers
// must not hold it across operations that may trigger eviction.
func (sm *SessionManager) SessionByKey(key string) *SessionState {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return sm.sessions[key]
}

// SnapshotByKey returns a read-only snapshot of a single session and its
// recent-event buffer, matching the shape of the Snapshot() slice element
// with the event ring buffer attached. Returns (snap, events, true) when
// the session exists, (zero, nil, false) when it does not. Copies state
// under locks then releases them before returning.
func (sm *SessionManager) SnapshotByKey(key string) (SessionSnapshot, []SessionEvent, bool) {
	admin, ok := sm.AdminSnapshotByKey(key)
	if !ok {
		return SessionSnapshot{}, nil, false
	}
	return admin.SessionSnapshot, admin.RecentEvents, true
}

// AdminSnapshotByKey returns the operator-facing snapshot for a single
// session. Unlike SnapshotByKey, it includes airlock timing, in-flight
// count, numeric escalation, trigger provenance, and recent events
// captured from one session state read so inspect/explain stay
// internally consistent.
//
// The manager read lock is held across the session copy so cleanup()
// cannot evict and GetOrCreate() cannot recreate the same key mid-read
// - that race would let inspect/explain serialize stale state from a
// session the map no longer points at. Lock order is sm > sess.
func (sm *SessionManager) AdminSnapshotByKey(key string) (sessionAdminSnapshot, bool) {
	sm.mu.RLock()
	defer sm.mu.RUnlock()

	sess, ok := sm.sessions[key]
	if !ok {
		return sessionAdminSnapshot{}, false
	}

	sess.mu.Lock()
	defer sess.mu.Unlock()

	kind, agent, ip := classifySessionKey(key)
	sess.airlock.mu.Lock()
	airlockTier := sess.airlock.tier
	airlockEnteredAt := sess.airlock.enteredAt
	airlockTrigger := sess.airlock.trigger
	airlockTriggerSource := sess.airlock.source
	inFlight := sess.airlock.inFlightCount.Load()
	sess.airlock.mu.Unlock()

	levelInt := sess.escalationLevel
	levelDuration := adaptiveLevelDuration(sm.adaptiveCfgPtr.Load())
	snap := sessionAdminSnapshot{
		SessionSnapshot: SessionSnapshot{
			Key:              key,
			Agent:            agent,
			ClientIP:         ip,
			Kind:             kind,
			CurrentTaskID:    sess.task.CurrentTaskID,
			CurrentTaskLabel: sess.task.CurrentTaskLabel,
			ThreatScore:      sess.threatScore,
			EscalationLevel:  session.EscalationLabel(levelInt),
			BlockAll:         sess.atBlockAll,
			AirlockTier:      airlockTier,
			TaintLevel:       sess.risk.Level.String(),
			FindingKinds:     sess.risk.HostileFindingKinds(),
			Contaminated:     sess.risk.Contaminated,
			LastActivity:     sess.lastActivity,
		},
		AirlockEnteredAt:     airlockEnteredAt,
		InFlight:             inFlight,
		EscalationLevelInt:   levelInt,
		AutoRecoverAt:        adaptiveAutoRecoverAtLocked(levelInt, sess.lastEscalation, levelDuration),
		AirlockTrigger:       airlockTrigger,
		AirlockTriggerSource: airlockTriggerSource,
	}
	snap.RecentEvents = make([]SessionEvent, len(sess.recentEvents))
	copy(snap.RecentEvents, sess.recentEvents)
	snap.AdaptiveScopes = scopedSnapshotsLocked(sess.scopes, levelDuration)

	return snap, true
}

func scopedSnapshotsLocked(scopes map[string]*adaptiveScopeState, levelDuration time.Duration) []AdaptiveScopeSnapshot {
	if len(scopes) == 0 {
		return []AdaptiveScopeSnapshot{}
	}
	out := make([]AdaptiveScopeSnapshot, 0, len(scopes))
	for scope, st := range scopes {
		st.airlock.mu.Lock()
		tier := st.airlock.tier
		enteredAt := st.airlock.enteredAt
		st.airlock.mu.Unlock()
		if tier == "" {
			tier = config.AirlockTierNone
		}
		out = append(out, AdaptiveScopeSnapshot{
			Scope:              scope,
			ThreatScore:        st.threatScore,
			EscalationLevel:    session.EscalationLabel(st.escalationLevel),
			EscalationLevelInt: st.escalationLevel,
			BlockAll:           st.atBlockAll,
			AutoRecoverAt:      adaptiveAutoRecoverAtLocked(st.escalationLevel, st.lastEscalation, levelDuration),
			AirlockTier:        tier,
			AirlockEnteredAt:   enteredAt,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Scope < out[j].Scope })
	return out
}

// AirlockConfig returns the current airlock config pointer, or nil when
// airlock is not configured. Used by admin API handlers that need timer
// values and trigger mappings to explain session state.
func (sm *SessionManager) AirlockConfig() *config.Airlock {
	return sm.airlockCfgPtr.Load()
}

// ForceSetAirlockTier atomically looks up a session by key and sets the
// airlock tier under sm.mu.RLock. This eliminates the TOCTOU race where a
// session could be evicted between a separate lookup and ForceSetTier call.
// Returns (found, changed, from, to).
func (sm *SessionManager) ForceSetAirlockTier(key, tier string) (found, changed bool, from, to string) {
	sm.mu.RLock()
	sess, exists := sm.sessions[key]
	if !exists {
		sm.mu.RUnlock()
		return false, false, "", ""
	}
	// Hold RLock across the tier change so cleanup/eviction can't remove
	// the session between lookup and mutation. forceAirlockTier
	// acquires s.mu and airlock.mu internally (lock ordering: sm.mu > s.mu >
	// airlock.mu). Apply to every destination scope, not just the session-wide
	// airlock, so an operator release clears a scoped drain and an operator
	// drain quarantines every destination the session has touched.
	changed, from, to, cut := sess.forceAirlockTier(tier, airlockTriggerManual, airlockSourceAdminAPI)
	if changed {
		sess.RecordEvent(SessionEvent{
			Kind:     "airlock_override",
			Target:   to,
			Detail:   from + "->" + to,
			Severity: "warn",
		})
	}
	sm.mu.RUnlock()
	runCancels(cut)
	return true, changed, from, to
}

func (sm *SessionManager) startMaintenance() {
	sm.maintenance.Do(func() { go sm.maintenanceLoop() })
}

// maintenanceLoop owns both periodic jobs so an active session manager uses
// one goroutine rather than two. Both timers re-read live config between
// firings so hot reloads change recovery cadence without a restart.
func (sm *SessionManager) maintenanceLoop() {
	cleanupInterval := time.Duration(sm.cfgPtr.Load().CleanupIntervalSeconds) * time.Second
	cleanupTimer := time.NewTimer(cleanupInterval)
	deescalationInterval := adaptiveDeescalationCheckInterval(sm.adaptiveCfgPtr.Load())
	deescalationTimer := time.NewTimer(deescalationInterval)
	defer cleanupTimer.Stop()
	defer deescalationTimer.Stop()

	for {
		select {
		case <-sm.done:
			return
		case <-cleanupTimer.C:
			sm.cleanup()
			cleanupInterval = time.Duration(sm.cfgPtr.Load().CleanupIntervalSeconds) * time.Second
			cleanupTimer.Reset(cleanupInterval)
		case <-deescalationTimer.C:
			sm.sweepDeescalation()
			deescalationInterval = adaptiveDeescalationCheckInterval(sm.adaptiveCfgPtr.Load())
			deescalationTimer.Reset(deescalationInterval)
		}
	}
}

// hasActiveAirlockLocked reports whether any lane still owns quarantine.
// Caller holds s.mu, using the same session-to-airlock lock order as reset.
func (s *SessionState) hasActiveAirlockLocked() bool {
	if tier := s.airlock.Tier(); tier != "" && tier != config.AirlockTierNone {
		return true
	}
	for _, st := range s.scopes {
		if tier := st.airlock.Tier(); tier != "" && tier != config.AirlockTierNone {
			return true
		}
	}
	return false
}

// cleanup removes sessions idle beyond TTL and prunes stale IP domain entries.
// Evicted sessions are recorded in the behavioral baseline (if enabled) after
// the map lock is released to avoid holding sm.mu during baseline I/O.
func (sm *SessionManager) cleanup() {
	cfg := sm.cfgPtr.Load()
	ttl := time.Duration(cfg.SessionTTLMinutes) * time.Minute
	cutoff := time.Now().Add(-ttl)

	// Phase 1: identify and remove expired sessions under lock.
	var evictedSessions []*SessionState

	sm.mu.Lock()
	for key, sess := range sm.sessions {
		sess.mu.Lock()
		idle := sess.lastActivity.Before(cutoff)
		escLevel := sess.escalationLevel
		quarantined := sess.hasActiveAirlockLocked()
		delivering := len(sess.heldExposure) > 0
		// Keep the eligibility check and removal atomic with the first
		// exposure hold, as capacity eviction does. Quarantined sessions
		// are also exempt so idle expiry cannot discard enforcement, and so is
		// one with an open connection: a later airlock must still reach it.
		evict := idle && !quarantined && !delivering && len(sess.airlockConnections) == 0
		if evict {
			if sm.beforeIdleRemoval != nil {
				sm.beforeIdleRemoval(sess)
			}
			delete(sm.sessions, key)
		}
		sess.mu.Unlock()

		if evict {
			if escLevel > 0 {
				if sm.metrics != nil {
					sm.metrics.SetAdaptiveSessionLevel(session.EscalationLabel(escLevel), -1)
				}
			}
			evictedSessions = append(evictedSessions, sess)
		}
	}

	// Prune IP domain entries and burst cooldowns older than the rolling window.
	windowCutoff := time.Now().Add(-time.Duration(cfg.WindowMinutes) * time.Minute)
	for ip, entries := range sm.ipDomains {
		pruned := entries[:0]
		for _, de := range entries {
			if de.at.After(windowCutoff) {
				pruned = append(pruned, de)
			}
		}
		if len(pruned) == 0 {
			delete(sm.ipDomains, ip)
			delete(sm.ipBurstCooldown, ip)
		} else {
			sm.ipDomains[ip] = pruned
		}
	}

	evicted := len(evictedSessions)
	if sm.metrics != nil {
		for range evicted {
			sm.metrics.RecordSessionEvicted()
		}
		sm.metrics.SetSessionsActive(float64(len(sm.sessions)))
	}
	sm.mu.Unlock()

	// Phase 2: record evicted sessions in baseline (lock-free path).
	for _, sess := range evictedSessions {
		sm.recordSessionBaseline(sess)
	}
}

// sweepDeescalation checks all sessions for time-based de-escalation.
// This is the primary recovery mechanism for the deny-spiral bug: it runs
// independently of traffic so idle sessions recover even with no requests.
func (sm *SessionManager) sweepDeescalation() {
	adaptiveCfg := sm.adaptiveCfgPtr.Load()
	if adaptiveCfg == nil || !adaptiveCfg.Enabled {
		return
	}

	blockAllCheck := adaptiveBlockAllCheck(adaptiveCfg)
	levelDuration := adaptiveLevelDuration(adaptiveCfg)

	sm.mu.RLock()
	sessions := make([]*SessionState, 0, len(sm.sessions))
	for _, sess := range sm.sessions {
		sessions = append(sessions, sess)
	}
	sm.mu.RUnlock()

	for _, sess := range sessions {
		changed, from, to := sess.TryAutoRecover(levelDuration, blockAllCheck)
		if changed {
			sm.mu.RLock()
			_, stillLive := sm.sessions[sess.key]
			sm.mu.RUnlock()
			if stillLive {
				emitAdaptiveRecovery(sess, from, to, adaptiveRecoveryContext{
					sessionKey: sess.key,
					reason:     adaptiveRecoveryTimer,
					logger:     sm.logger,
					metrics:    sm.metrics,
				})
			}
		}
		for _, scoped := range sess.TryAutoRecoverScopes(levelDuration, blockAllCheck) {
			sm.mu.RLock()
			_, stillLive := sm.sessions[sess.key]
			sm.mu.RUnlock()
			if stillLive {
				emitAdaptiveRecovery(sess, scoped.from, scoped.to, adaptiveRecoveryContext{
					sessionKey: sess.key,
					scope:      scoped.scope,
					reason:     adaptiveRecoveryTimer,
					logger:     sm.logger,
					metrics:    sm.metrics,
				})
			}
		}

		// Airlock timer-based de-escalation.
		if airlockCfg := sm.airlockCfgPtr.Load(); airlockCfg != nil && airlockCfg.Enabled {
			airlockChanged, airlockFrom, airlockTo := sess.airlock.TryDeescalate(&airlockCfg.Timers)
			if airlockChanged {
				sess.RecordEvent(SessionEvent{
					Kind:     "airlock_deescalate",
					Target:   airlockTo,
					Detail:   airlockFrom + "->" + airlockTo,
					Severity: "info",
				})
				if sm.metrics != nil {
					sm.metrics.RecordAirlockTransition(airlockFrom, airlockTo, "timer")
				}
				if sm.logger != nil {
					sm.logger.LogAirlockDeescalate(sess.key, airlockFrom, airlockTo, "", "")
				}
			}
			for _, scoped := range sess.TryDeescalateScopedAirlocks(&airlockCfg.Timers) {
				sess.RecordEvent(SessionEvent{
					Kind:     "airlock_deescalate",
					Target:   scoped.scope,
					Detail:   scoped.from + "->" + scoped.to,
					Severity: "info",
				})
				if sm.metrics != nil {
					sm.metrics.RecordAirlockTransition(scoped.from, scoped.to, "timer")
				}
				if sm.logger != nil {
					sm.logger.LogAirlockDeescalate(sess.key, scoped.from, scoped.to, "", "")
				}
			}
		}
	}
}

// trySessionRecovery attempts time-based de-escalation on a session and emits
// metrics if recovery fires. Returns (changed, fromLabel, toLabel) for callers
// that need to log the transition. No-op when adaptive enforcement is disabled,
// the session is nil, or the session is not a *SessionState.
func trySessionRecovery(rec session.Recorder, adaptiveCfg *config.AdaptiveEnforcement, ctx adaptiveRecoveryContext) (bool, string, string) {
	if adaptiveCfg == nil || !adaptiveCfg.Enabled {
		return false, "", ""
	}
	ss, ok := rec.(*SessionState)
	if !ok || ss == nil {
		return false, "", ""
	}
	blockAllCheck := adaptiveBlockAllCheck(adaptiveCfg)
	changed, from, to := ss.tryAutoRecover(adaptiveLevelDuration(adaptiveCfg), blockAllCheck, ctx)
	if !changed {
		return false, "", ""
	}
	fromLabel := session.EscalationLabel(from)
	toLabel := session.EscalationLabel(to)
	ctx.reason = firstNonEmptyString(ctx.reason, adaptiveRecoveryTimer)
	emitAdaptiveRecovery(ss, from, to, ctx)
	return true, fromLabel, toLabel
}

// storeAdapter wraps SessionManager to implement session.Store.
// SessionState already satisfies session.Recorder via its RecordSignal,
// RecordClean, EscalationLevel, and ThreatScore methods.
type storeAdapter struct {
	sm   *SessionManager
	live *atomic.Pointer[SessionManager]
}

func (a storeAdapter) manager() *SessionManager {
	if a.live != nil {
		return a.live.Load()
	}
	return a.sm
}

// CurrentStore returns a comparable handle for the current manager, or nil
// when session storage is off. Long-lived listeners use it to recognize a
// replacement and stop reusing recorders admitted by the retired manager.
func (a storeAdapter) CurrentStore() session.Store {
	if sm := a.manager(); sm != nil {
		return storeAdapter{sm: sm}
	}
	return nil
}

func (a storeAdapter) GetOrCreate(key string) session.Recorder {
	if sm := a.manager(); sm != nil {
		if sess := sm.GetOrCreate(key); sess != nil {
			return sess
		}
	}
	return nil
}

func (a storeAdapter) Delete(key string) {
	if sm := a.manager(); sm != nil {
		sm.Delete(key)
	}
}

// EvictIfUnprotected uses the same enforcement predicate as shared capacity
// eviction. Listener state may retain a recorder after its clean store entry
// was evicted, so inspect that recorder even when the map no longer holds it.
func (a storeAdapter) EvictIfUnprotected(key string, recorder session.Recorder) bool {
	sm := a.manager()
	if sm == nil {
		return recorder == nil
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	current := sm.sessions[key]
	if recorder == nil {
		return current == nil
	}
	sess, ok := recorder.(*SessionState)
	if !ok || sess == nil || sess.key != key || sess.airlockCfg != &sm.airlockCfgPtr {
		return false
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if current != nil && current != sess {
		// Never remove a replacement created by another owner of this key.
		return false
	}
	adaptiveCfg := sm.adaptiveCfgPtr.Load()
	if sess.hasCapacityProtectionLocked(adaptiveCfg != nil && adaptiveCfg.Enabled) {
		return false
	}
	if current != nil {
		delete(sm.sessions, key)
		if sm.metrics != nil {
			sm.metrics.RecordSessionEvicted()
			sm.metrics.SetSessionsActive(float64(len(sm.sessions)))
		}
	}
	return true
}

// AsStore returns a session.Store interface for this SessionManager.
func (sm *SessionManager) AsStore() session.Store {
	return storeAdapter{sm: sm}
}

// Delete removes one transport-owned session. Callers use unique internal
// keys, so deleting a listener session cannot remove state owned by another
// transport. A deleted session is not recorded as a behavioral baseline: the
// caller intentionally invalidated it rather than ending it normally.
func (sm *SessionManager) Delete(key string) {
	if key == "" {
		return
	}
	sm.mu.Lock()
	if _, ok := sm.sessions[key]; ok {
		delete(sm.sessions, key)
		if sm.metrics != nil {
			sm.metrics.SetSessionsActive(float64(len(sm.sessions)))
		}
	}
	sm.mu.Unlock()
}

// hasCapacityProtectionLocked reports whether dropping this session would
// discard live enforcement. Idle expiry remains a separate session boundary.
// Adaptive levels count only while adaptive enforcement is enabled: every
// consumer ignores them otherwise, and the de-escalation sweep stops, so a
// residual level would hold capacity that nothing enforces. Caller holds s.mu.
func (s *SessionState) hasCapacityProtectionLocked(adaptiveEnabled bool) bool {
	if s.hasActiveAirlockLocked() || s.atBlockAll || s.risk.HasPolicyTaint() || len(s.heldExposure) > 0 {
		return true
	}
	if adaptiveEnabled && s.escalationLevel > 0 {
		return true
	}
	for _, st := range s.scopes {
		if st.atBlockAll || (adaptiveEnabled && st.escalationLevel > 0) {
			return true
		}
	}
	return false
}

// evictOldest removes the eligible session with the oldest lastActivity.
// Must be called with sm.mu held for writing. Returns the evicted
// session (if any) so the caller can record baseline metrics after
// releasing the lock.
func (sm *SessionManager) evictOldest() *SessionState {
	adaptiveCfg := sm.adaptiveCfgPtr.Load()
	adaptiveEnabled := adaptiveCfg != nil && adaptiveCfg.Enabled

	// A candidate that turns protected before removal is skipped and the next
	// oldest is tried, so one late signal cannot refuse admission while another
	// session is still safe to drop. Each pass removes a session or skips a new
	// key, so the loop ends within len(sm.sessions) passes.
	var skipped map[string]struct{}
	for {
		var oldestKey string
		var oldestTime time.Time
		var oldestSess *SessionState
		for key, sess := range sm.sessions {
			if _, ok := skipped[key]; ok {
				continue
			}
			sess.mu.Lock()
			la := sess.lastActivity
			protected := sess.hasCapacityProtectionLocked(adaptiveEnabled)
			sess.mu.Unlock()

			// Capacity pressure must not reset enforcement history.
			if protected {
				continue
			}

			if oldestKey == "" || la.Before(oldestTime) {
				oldestKey = key
				oldestTime = la
				oldestSess = sess
			}
		}
		if oldestKey == "" {
			return nil
		}
		if sm.beforeEvictRecheck != nil {
			sm.beforeEvictRecheck(oldestSess)
		}
		if sm.removeIfUnprotected(oldestKey, oldestSess, adaptiveEnabled) {
			return oldestSess
		}
		if skipped == nil {
			skipped = make(map[string]struct{})
		}
		skipped[oldestKey] = struct{}{}
	}
}

// removeIfUnprotected rechecks a capacity candidate under its session lock
// and holds that lock through removal, so a signal cannot land in between.
// Caller holds sm.mu for writing.
func (sm *SessionManager) removeIfUnprotected(key string, sess *SessionState, adaptiveEnabled bool) bool {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.hasCapacityProtectionLocked(adaptiveEnabled) {
		return false
	}
	delete(sm.sessions, key)
	if sm.metrics != nil {
		sm.metrics.RecordSessionEvicted()
	}
	return true
}
