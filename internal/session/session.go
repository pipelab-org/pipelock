// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package session provides shared session types for adaptive enforcement.
// Both internal/proxy and internal/mcp import this package; it must not import
// either to avoid circular dependencies.
package session

import (
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
)

// SignalType identifies a threat signal for adaptive enforcement.
type SignalType int

const (
	SignalBlock                      SignalType = iota // +3 - hard block from any scanner/transport
	SignalNearMiss                                     // +1 - bounded enforced config-mismatch finding
	SignalBlockLowSeverity                             // +1 - opt-in low/noisy hard block contribution
	SignalBlockMediumSeverity                          // +2 - opt-in medium hard block contribution
	SignalDomainAnomaly                                // +2 - domain burst detection
	SignalEntropyBudget                                // +2 - CEE entropy exceeded
	SignalFragmentDLP                                  // +3 - CEE fragment reassembly found secret
	SignalStrip                                        // +2 - active mitigation, repeated stripping = sustained attack
	SignalShieldRewrite                                // +0.25 - Browser Shield rewrote browser-side probes/traps
	SignalIPDomainAnomaly                              // +3 - IP-level domain burst across agent identities
	SignalDomainAnomalyCooperative                     // +0.4 - downweighted domain burst from cooperative tool UA
	SignalIPDomainAnomalyCooperative                   // +0.6 - downweighted IP burst from cooperative tool UA
	SignalCrossAgentContamination                      // +2 - contaminated session propagated taint across an agent boundary (A2A/MCP)
	SignalWarning                                      // +0 - delivered warning; no effect on recovery
	SignalZeroPointEnforcement                         // +0 - enforcement that interrupts the clean-request streak
)

// ClassifiedDenialSignal is true for scored hard-block signals. Identical
// retries of those findings score once. Other scored signals, such as strip,
// still add points each time.
func ClassifiedDenialSignal(sig SignalType) bool {
	switch sig {
	case SignalBlock, SignalBlockLowSeverity, SignalBlockMediumSeverity:
		return true
	default:
		return false
	}
}

// SignalPoints maps signal types to their score contribution.
// WordingRefusalSignal is the adaptive observation for a refusal caused only
// by prompt-injection wording, in either direction. A phrase match proves
// which words were present, not that the session is under attack, so the
// refusal adds no points, does not reset the clean-request recovery streak and
// earns no clean credit: the same treatment as a plain tool-policy refusal
// (DR-481, DR-489, DR-490; Josh 2026-12-13).
func WordingRefusalSignal() SignalType { return SignalWarning }

var SignalPoints = map[SignalType]float64{
	SignalBlock:                      3.0,
	SignalNearMiss:                   1.0,
	SignalWarning:                    0,
	SignalZeroPointEnforcement:       0,
	SignalBlockLowSeverity:           1.0,
	SignalBlockMediumSeverity:        2.0,
	SignalDomainAnomaly:              2.0,
	SignalEntropyBudget:              2.0,
	SignalFragmentDLP:                3.0,
	SignalStrip:                      2.0,
	SignalShieldRewrite:              0.25,
	SignalIPDomainAnomaly:            3.0,
	SignalDomainAnomalyCooperative:   0.4,
	SignalIPDomainAnomalyCooperative: 0.6,
	SignalCrossAgentContamination:    2.0,
}

// escalationLabels maps escalation levels to human-readable names.
// Level 3 and above all map to the last entry ("critical").
var escalationLabels = []string{"normal", "elevated", "high", "critical"}

// EscalationLabel returns the human-readable name for an escalation level.
// Negative levels return "normal". Levels beyond the defined range return
// "critical" (the last defined label).
func EscalationLabel(level int) string {
	if level < 0 {
		return escalationLabels[0] // "normal"
	}
	if level >= len(escalationLabels) {
		return escalationLabels[len(escalationLabels)-1] // "critical"
	}
	return escalationLabels[level]
}

// Recorder tracks adaptive enforcement signals for a session.
type Recorder interface {
	RecordSignal(sig SignalType, threshold float64) (escalated bool, from, to string)
	RecordClean(decayRate float64)
	EscalationLevel() int
	ThreatScore() float64
}

// AirlockTierProvider exposes the live containment tier for one session
// without coupling transport packages to the proxy implementation.
type AirlockTierProvider interface {
	AirlockTier() string
}

// AirlockEscalator raises the live containment tier for one session.
type AirlockEscalator interface {
	EscalateAirlock(tier, trigger string) (changed bool, from, to string)
}

// AirlockTier returns the live containment tier when the recorder owns
// airlock state. The boolean is false when the tier is unavailable.
func AirlockTier(rec Recorder) (string, bool) {
	if rec == nil {
		return "", false
	}
	provider, ok := rec.(AirlockTierProvider)
	if !ok {
		return "", false
	}
	return provider.AirlockTier(), true
}

// EscalateAirlock raises the recorder's live containment tier when supported.
func EscalateAirlock(rec Recorder, tier, trigger string) (changed bool, from, to string) {
	if rec == nil {
		return false, "", ""
	}
	provider, ok := rec.(AirlockEscalator)
	if !ok {
		return false, "", ""
	}
	return provider.EscalateAirlock(tier, trigger)
}

// ClassifiedDenialNoter is implemented by recorders that remember the first
// scored denial per destination and finding so retries of the same
// already-enforced block do not keep pumping threat score.
type ClassifiedDenialNoter interface {
	NoteClassifiedDenial(scope, scannerName, reason, policyHash string) bool
}

// NoteClassifiedDenial records a classified denial fingerprint when the
// recorder supports it. Recorders that do not implement the interface
// still score (fail closed): unknown recorders must not silently drop
// threat signals.
func NoteClassifiedDenial(rec Recorder, scope, scannerName, reason, policyHash string) bool {
	if rec == nil {
		return true
	}
	noter, ok := rec.(ClassifiedDenialNoter)
	if !ok {
		return true
	}
	return noter.NoteClassifiedDenial(scope, scannerName, reason, policyHash)
}

// Recoverer is an optional extension for recorders that can de-escalate
// autonomously after time has passed or expire a residual score at normal
// level. The return values describe level changes only, not score-only expiry.
type Recoverer interface {
	TryAutoRecover(levelDuration time.Duration, blockAllCheck func(int) bool) (bool, int, int)
}

// CleanRecoverer is an optional extension for recorders that can de-escalate
// after a configured run of clean requests.
type CleanRecoverer interface {
	RecordCleanWithRecovery(decayRate float64, cleanToDrop int, blockAllCheck func(int) bool) (bool, int, int)
}

// RecoveryEventRecorder is implemented by recorders that can attach recovery
// transitions to their operator-visible session event timeline.
type RecoveryEventRecorder interface {
	RecordAdaptiveRecoveryEvent(scope, reason string, from, to int)
}

// ErrCapacity indicates that admitting another session would discard active
// enforcement state or exceed the store's configured memory bound.
var ErrCapacity = errors.New("session capacity exhausted; wait for session recovery or increase max_sessions")

// Store manages session lifecycle. When a non-nil store returns a nil recorder,
// admission was refused and the caller must return ErrCapacity before new work.
type Store interface {
	GetOrCreate(key string) Recorder
	Delete(key string)
}

// CapacityEvictor optionally supports pressure eviction of a transport-owned
// recorder. EvictIfUnprotected checks enforcement and removes the matching store
// entry atomically. It must also check a retained recorder whose clean store
// entry was already evicted. A false result leaves both records untouched.
// Stores without this capability cannot safely pressure-evict listener state.
type CapacityEvictor interface {
	EvictIfUnprotected(key string, recorder Recorder) bool
}

// BaselineDecision is the transport-neutral behavioral baseline result.
type BaselineDecision struct {
	// Deviation is true only when a completed check produced this decision.
	// A check that failed leaves it false; its block is not a policy finding.
	Deviation bool
	Blocked   bool
	Action    string
	Detail    string
}

// BaselineMetrics is the transport-neutral behavioral baseline metric set.
// It intentionally mirrors proxy/baseline.SessionMetrics without importing the
// proxy package here.
type BaselineMetrics struct {
	ToolCalls      int
	UniqueTools    int
	ToolIdentities []string
	Domains        int
	Requests       int
	BytesTotal     int64
	DurationSec    float64
}

// ToolCallBaselineRecorder exposes committed and provisional MCP tool-call
// metrics. Provisional metrics include the current attempt without mutating
// the committed recorder state.
type ToolCallBaselineRecorder interface {
	BaselineMetrics() BaselineMetrics
	ProvisionalToolCallMetrics(toolName string) BaselineMetrics
	RecordToolCall(toolName string)
}

// ToolCallActivityRecorder refreshes idle activity for committed MCP calls
// without adding request-local baseline metrics to a shared session.
type ToolCallActivityRecorder interface {
	RecordToolActivity()
}

// BaselineChecker evaluates a live recorder against an identity-keyed
// behavioral baseline without coupling MCP callers to proxy internals.
type BaselineChecker interface {
	CheckBaselineForRecorder(agentKey string, rec Recorder) BaselineDecision
	RecordBaselineForRecorder(agentKey string, rec Recorder)
}

// BaselineMetricsChecker evaluates explicit metric snapshots against an
// identity-keyed behavioral baseline.
type BaselineMetricsChecker interface {
	CheckBaselineForMetrics(agentKey string, metrics BaselineMetrics) BaselineDecision
	RecordBaselineMetrics(agentKey string, metrics BaselineMetrics)
}

// TaskContext describes the current task boundary attached to a live session.
type TaskContext struct {
	CurrentTaskID    string
	CurrentTaskLabel string
	StartedAt        time.Time
	LastBoundaryAt   time.Time
}

// TaskContextProvider exposes task-boundary context and runtime trust
// overrides without coupling callers to the proxy package.
type TaskContextProvider interface {
	TaskSnapshot() TaskContext
	RuntimeTrustOverrides() []TrustOverride
}

// ToolFreezer checks whether a tool call is permitted under a frozen tool
// inventory. Used by MCP proxy paths to enforce airlock hard-tier restrictions
// without importing the proxy package (which would create a circular dep).
type ToolFreezer interface {
	IsFrozen(stableKey string) bool
	IsToolAllowed(stableKey, toolName string) bool
}

// invocationCounter provides unique per-invocation session keys for MCP
// transports. A single atomic counter avoids lock contention when many stdio
// subprocesses start concurrently.
var invocationCounter atomic.Uint64

// NextInvocationKey returns a unique session key with the given prefix.
// Format: "<prefix>-<n>" where n is a monotonically increasing integer.
// Safe for concurrent use.
func NextInvocationKey(prefix string) string {
	return fmt.Sprintf("%s-%d", prefix, invocationCounter.Add(1))
}

// NextTaskID returns a unique pipelock-owned task identifier.
//
// Task IDs are emitted in envelopes, MCP _meta, action receipts, and
// session snapshots. They are correlation identifiers, not auth
// tokens - but they leave the trust boundary, so using opaque
// high-entropy UUIDv7 values prevents downstream components from
// treating a monotonically-predictable "task-N" sequence as
// meaningful context. Matches the UUIDv7 pattern already used for
// action IDs in internal/receipt/action.go.
func NextTaskID() string {
	id := receiptcontent.NewGeneratedID().String()
	if id == "" {
		// UUIDv7 generation fails only when crypto/rand or the
		// clock is broken - neither happens in practice. Emit a
		// sentinel that is clearly non-colliding and easy to
		// grep for if it ever appears in a receipt.
		return "task-00000000-0000-7000-8000-000000000000"
	}
	return receiptcontent.TaskIDPrefix + id
}
