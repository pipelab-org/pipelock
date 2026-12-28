// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package deferred

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/directorysync"
)

const (
	StateHeld           = "deferred_held"
	StateResolving      = "resolving"
	StateResolvedAllow  = "resolved_allow"
	StateResolvedBlock  = "resolved_block"
	StateResolvedStepUp = "resolved_step_up"
	// StateAdmissionRejected records an action that was NEVER successfully
	// held (duplicate defer_id, capacity, cascade-limit). It is an audit-only
	// marker and must never be replayed as a hold-lifecycle transition: for a
	// duplicate defer_id it shares the id of a live hold, so treating it as a
	// resolution would delete that live hold from restart recovery.
	StateAdmissionRejected        = "admission_rejected"
	SourceContext                 = "context"
	SourceTimeout                 = "timeout"
	SourceCancel                  = "cancel"
	SourceRestartRecovery         = "restart_recovery"
	SourceKillSwitch              = "kill_switch"
	SourceCapacity                = "capacity"
	SourceCascade                 = "cascade"
	SourceCascadeLimit            = "cascade_limit"
	SourceDuplicateDeferID        = "duplicate_defer_id"
	SourcePolicyReload            = "policy_reload"
	SourceApproval                = "approval"
	SourceAuthority               = "authority"
	SourceOperator                = "operator"
	SourceToolInventory           = "tool_inventory"
	LinkageSessionPendingAncestor = "session_pending_ancestor"
	DefaultTimeoutSeconds         = 2
	DefaultMaxPending             = 64
	DefaultMaxPendingSession      = 8
	DefaultMaxPendingBytes        = 1024 * 1024
	DefaultMaxCascadeDepth        = DefaultMaxPendingSession
)

// SourceUpstreamContract records a deferred release that the live upstream
// contract gate denied at the irreversible send boundary.
const SourceUpstreamContract = "upstream_contract"

// ReasonReceiptNotWritten is the resolution reason for an allow that was closed
// because its required receipt could not be written.
const ReasonReceiptNotWritten = "required receipt could not be written"

// ReasonReleaseNotJournaled is the resolution reason for an allow that was
// closed because the journal could not record the release as final after the
// allow receipt was written. The call is not sent: restart recovery would close
// the still-pending release to block, so sending it would contradict that.
const ReasonReleaseNotJournaled = "release could not be journaled"

// Config controls held-action bounds and timers.
type Config struct {
	Enabled              bool
	Timeout              time.Duration
	MaxPending           int
	MaxPendingPerSession int
	MaxPendingBytes      int
	MaxCascadeDepth      int
	JournalPath          string
	JournalWriteGuard    func(func() error) error
	Warningf             func(format string, args ...any)
}

// ResolutionPolicy is persisted into the defer receipt.
type ResolutionPolicy struct {
	Timeout              time.Duration `json:"timeout"`
	MaxPending           int           `json:"max_pending"`
	MaxPendingPerSession int           `json:"max_pending_per_session"`
	MaxPendingBytes      int           `json:"max_pending_bytes"`
	MaxCascadeDepth      int           `json:"max_cascade_depth"`
}

func (p ResolutionPolicy) String() string {
	data, err := json.Marshal(p)
	if err != nil {
		return ""
	}
	return string(data)
}

type ReceiptCascade struct {
	ParentDeferID string `json:"parent_defer_id,omitempty"`
	CascadeDepth  int    `json:"cascade_depth"`
	Linkage       string `json:"linkage,omitempty"`
}

type ReceiptPolicy struct {
	Bounds   ResolutionPolicy     `json:"bounds"`
	AllowOn  config.DeferAllowOn  `json:"allow_on,omitempty"`
	StepUpOn config.DeferStepUpOn `json:"step_up_on,omitempty"`
	Cascade  *ReceiptCascade      `json:"cascade,omitempty"`
}

type ReceiptPolicyOptions struct {
	Bounds  ResolutionPolicy
	Rule    config.DeferResolutionPolicy
	Cascade *ReceiptCascade
}

func ReceiptPolicyString(bounds ResolutionPolicy, rule config.DeferResolutionPolicy) string {
	return ReceiptPolicyStringFor(ReceiptPolicyOptions{Bounds: bounds, Rule: rule})
}

func ReceiptPolicyStringFor(opts ReceiptPolicyOptions) string {
	data, err := json.Marshal(ReceiptPolicy{
		Bounds:   opts.Bounds,
		AllowOn:  opts.Rule.AllowOn,
		StepUpOn: opts.Rule.StepUpOn,
		Cascade:  opts.Cascade,
	})
	if err != nil {
		return ""
	}
	return string(data)
}

// AuthoritySnapshot preserves the original identity through async resolution.
type AuthoritySnapshot struct {
	Principal         string
	Actor             string
	SessionID         string
	SessionIDOriginal string
}

// HeldAction is the immutable action payload stored while awaiting resolution.
type HeldAction struct {
	DeferID        string
	ActionID       string
	ShardIndex     int
	ShardSelected  bool
	Target         string
	Reason         string
	Surface        string
	Method         string
	SizeBytes      int
	Policy         ResolutionPolicy
	RulePolicy     config.DeferResolutionPolicy
	Authority      AuthoritySnapshot
	ParentDeferID  string
	CascadeDepth   int
	Linkage        string
	Deadline       time.Time
	Payload        []byte
	ArgDigest      string
	Resolve        func(Resolution)
	Receipt        *ReceiptHold
	ResolveReceipt func(Resolution, Release)
	// ResolveWithReleaseRefusal is the synchronous Resolve variant for a
	// release path that can still refuse immediately before sending. It may
	// call refuse during the callback to close a journaled allow to block.
	ResolveWithReleaseRefusal func(res Resolution, refuse func(reason string) Resolution)
	BeforeAllow               func() (release func(), ok bool)
	// Prepare, when set, runs after BeforeAllow and before the terminal
	// journal entry. It may downgrade the resolution (for example when a
	// release-boundary check cancels an allow) so the journal records the
	// outcome that actually happens. The returned finish func runs, via
	// defer, after Resolve returns or panics.
	Prepare func(Resolution) (Resolution, func())
	// AfterJournal, when set, normally runs for an allow, after the journal has
	// recorded the release as pending and before it records the allow as final.
	// It is where evidence that must not exist for a call that is never sent
	// (the allow resolution receipt) belongs: Prepare runs ahead of the journal
	// write and cannot know it will succeed. Because the journal still shows
	// the release as pending while this runs, a process that dies here leaves a
	// hold that restart recovery closes to block with its own receipt. A
	// non-nil error closes the allow. Whenever a release closes to block, it
	// is called again with the block resolution before the terminal journal
	// entry, so that block's receipt is written first. Prepare's
	// finish func is still pending, so the release claim and sink lock cover
	// this call.
	AfterJournal       func(Resolution) error
	timer              *time.Timer
	cascadeBlocked     bool // protected by Manager.mu
	state              string
	createdAt          time.Time
	lineage            *holdLineage
	admissionBlock     string
	parkedApprovals    int
	decidingPolicyHash string // set when takeHold claims the resolution
}

// Resolution is delivered exactly once for a held action.
type Resolution struct {
	DeferID            string
	ParentActionID     string
	ShardIndex         int
	ShardSelected      bool
	FinalDecision      string
	ResolutionSource   string
	DecidingPolicyHash string
	Authority          AuthoritySnapshot
	ParentDeferID      string
	CascadeDepth       int
	Linkage            string
	Policy             ResolutionPolicy
	Target             string
	Method             string
	Reason             string
}

// Manager tracks per-action holds. It is safe for concurrent use.
type Manager struct {
	mu                  sync.Mutex
	journalMu           sync.Mutex
	journalFile         *os.File
	journalClosed       bool
	unconfirmedAllow    string // hold whose failed allow row still needs its correction
	cfg                 Config
	warningf            func(format string, args ...any)
	holds               map[string]*HeldAction
	sessionHolds        map[string][]string
	totalBytes          int
	reservations        int
	sessionReservations map[string]int
	lineage             map[string]*holdLineage
	confirmingSessions  map[string]chan struct{}
	changed             chan struct{}
	pendingJournal      map[string]journalEntry
	// fileSync replaces File.Sync for journal writes in tests; nil uses it.
	fileSync func(*os.File) error
	// dirSync replaces directorysync.Sync in tests; nil uses it.
	dirSync func(string) error
	// journalDirSynced records that this manager has synced the journal's
	// directory since it started. It is set only after a sync succeeds, so a
	// failed attempt is retried on the next write, and it starts false so a
	// file created by an earlier process that died before its directory sync
	// is covered too. Guarded by journalMu.
	journalDirSynced bool
}

var (
	ErrDisabled     = errors.New("defer manager disabled")
	ErrCapacity     = errors.New("defer capacity exceeded")
	ErrNotFound     = errors.New("defer hold not found")
	ErrCascadeLimit = errors.New("defer cascade depth exceeded")

	errUnconfirmedAllow = errors.New("deferred action journal ends in an unconfirmed allow; stop the proxy and preserve the journal and its signed receipts")
)

type CascadeLimitError struct {
	Depth         int
	Limit         int
	ParentDeferID string
}

func (e *CascadeLimitError) Error() string {
	return fmt.Sprintf("%s: depth %d exceeds limit %d", ErrCascadeLimit, e.Depth, e.Limit)
}

func (e *CascadeLimitError) Unwrap() error {
	return ErrCascadeLimit
}

func HoldFailureSource(err error) string {
	switch {
	case errors.Is(err, ErrCascadeLimit):
		return SourceCascadeLimit
	case errors.Is(err, context.DeadlineExceeded):
		return SourceTimeout
	case errors.Is(err, context.Canceled):
		return SourceCancel
	default:
		return SourceCapacity
	}
}

// NewManager constructs a bounded held-action manager.
func NewManager(cfg Config) *Manager {
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeoutSeconds * time.Second
	}
	if cfg.MaxPending <= 0 {
		cfg.MaxPending = DefaultMaxPending
	}
	if cfg.MaxPendingPerSession <= 0 {
		cfg.MaxPendingPerSession = DefaultMaxPendingSession
	}
	if cfg.MaxPendingBytes <= 0 {
		cfg.MaxPendingBytes = DefaultMaxPendingBytes
	}
	if cfg.MaxCascadeDepth <= 0 {
		cfg.MaxCascadeDepth = DefaultMaxCascadeDepth
	}
	return &Manager{
		cfg:                 cfg,
		warningf:            cfg.Warningf,
		holds:               make(map[string]*HeldAction),
		sessionHolds:        make(map[string][]string),
		sessionReservations: make(map[string]int),
		lineage:             make(map[string]*holdLineage),
		confirmingSessions:  make(map[string]chan struct{}),
		changed:             make(chan struct{}),
		pendingJournal:      make(map[string]journalEntry),
	}
}

func (m *Manager) warnf(format string, args ...any) {
	if m != nil && m.warningf != nil {
		m.warningf(format, args...)
	}
}

func (m *Manager) Enabled() bool {
	return m != nil && m.cfg.Enabled
}

func (m *Manager) Policy() ResolutionPolicy {
	if m == nil {
		return ResolutionPolicy{}
	}
	return ResolutionPolicy{
		Timeout:              m.cfg.Timeout,
		MaxPending:           m.cfg.MaxPending,
		MaxPendingPerSession: m.cfg.MaxPendingPerSession,
		MaxPendingBytes:      m.cfg.MaxPendingBytes,
		MaxCascadeDepth:      m.cfg.MaxCascadeDepth,
	}
}

func (m *Manager) JournalPath() string {
	if m == nil {
		return ""
	}
	return m.cfg.JournalPath
}

// Hold stores an action and starts its hard timeout. Capacity rejects the new
// action; existing held actions are never evicted open.
func (m *Manager) Hold(action HeldAction) error {
	return m.HoldContext(context.Background(), action)
}

func (m *Manager) HoldContext(ctx context.Context, action HeldAction) error {
	if !m.Enabled() {
		return ErrDisabled
	}
	if action.DeferID == "" {
		return errors.New("defer_id is required")
	}
	if err := m.validateHoldCallbacks(action); err != nil {
		return err
	}
	action.SizeBytes = max(0, action.SizeBytes)
	action.createdAt = time.Now().UTC()
	action.Policy = m.Policy()
	action.Deadline = action.createdAt.Add(m.cfg.Timeout)
	action.state = StateHeld

	m.mu.Lock()
	if m.holds[action.DeferID] != nil || m.lineage[action.DeferID] != nil {
		m.mu.Unlock()
		m.journalRejectedHold(action, SourceDuplicateDeferID)
		return fmt.Errorf("defer hold %q already exists", action.DeferID)
	}
	sessionID := action.Authority.SessionID
	if m.reservations >= m.cfg.MaxPending ||
		m.sessionReservations[sessionID] >= m.cfg.MaxPendingPerSession ||
		action.SizeBytes > m.cfg.MaxPendingBytes ||
		m.totalBytes > m.cfg.MaxPendingBytes-action.SizeBytes {
		m.mu.Unlock()
		m.journalRejectedHold(action, SourceCapacity)
		return ErrCapacity
	}
	if action.Receipt != nil {
		confirmation := *action.Receipt
		action.Receipt = &confirmation
		return m.admitReceiptHoldLocked(ctx, &action)
	}
	if err := m.linkHoldLocked(&action); err != nil {
		m.mu.Unlock()
		m.journalRejectedHold(action, SourceCascadeLimit)
		return err
	}
	// Commit before publishing to preserve the journal order of related IDs.
	if err := m.appendJournal(journalEntryFromHeld(action, StateHeld, "")); err != nil {
		m.mu.Unlock()
		return fmt.Errorf("journal defer hold: %w", err)
	}
	m.reserveHoldLocked(&action)
	m.publishHoldLocked(&action)
	m.mu.Unlock()
	return nil
}

func (m *Manager) linkHoldLocked(action *HeldAction) error {
	action.Linkage = LinkageSessionPendingAncestor
	action.ParentDeferID = ""
	action.CascadeDepth = 1
	// The empty session bucket bounds capacity but cannot identify an ancestor.
	if sessionID := action.Authority.SessionID; sessionID != "" {
		if ids := m.sessionHolds[sessionID]; len(ids) > 0 {
			parentID := ids[len(ids)-1]
			action.ParentDeferID = parentID
			if parent := m.lineage[parentID]; parent != nil {
				action.CascadeDepth = parent.depth + 1
				action.cascadeBlocked = parent.blocked
			} else {
				parent := m.holds[parentID]
				action.CascadeDepth = parent.CascadeDepth + 1
				action.cascadeBlocked = parent.cascadeBlocked
			}
		}
	}
	if action.CascadeDepth > m.cfg.MaxCascadeDepth {
		return &CascadeLimitError{
			Depth: action.CascadeDepth, Limit: m.cfg.MaxCascadeDepth, ParentDeferID: action.ParentDeferID,
		}
	}
	return nil
}

func (m *Manager) reserveHoldLocked(action *HeldAction) {
	m.holds[action.DeferID] = action
	m.reservations++
	m.sessionReservations[action.Authority.SessionID]++
	m.totalBytes += action.SizeBytes
}

func (m *Manager) freeReservationLocked(action *HeldAction) {
	m.reservations--
	sessionID := action.Authority.SessionID
	m.sessionReservations[sessionID]--
	if m.sessionReservations[sessionID] == 0 {
		delete(m.sessionReservations, sessionID)
	}
	m.totalBytes -= action.SizeBytes
}

func (m *Manager) publishHoldLocked(action *HeldAction) {
	action.state = StateHeld
	sessionID := action.Authority.SessionID
	m.sessionHolds[sessionID] = append(m.sessionHolds[sessionID], action.DeferID)
	delay := time.Until(action.Deadline)
	source := SourceTimeout
	switch {
	case action.admissionBlock != "":
		if action.lineage != nil {
			action.lineage.blocked = true
		}
		delay, source = 0, action.admissionBlock
	case action.lineage != nil && action.lineage.blocked:
		delay, source = 0, SourceCascade
	}
	m.scheduleResolveLocked(action, delay, source)
}

func (m *Manager) scheduleResolveLocked(held *HeldAction, delay time.Duration, source string) {
	held.timer = time.AfterFunc(delay, func() {
		m.resolveHeld(held, config.ActionBlock, source)
	})
}

func (m *Manager) resolveHeld(held *HeldAction, decision, source string) {
	_, _ = m.resolveAppliedContext(context.Background(), held.DeferID, decision, source, holdResolveRequest{expected: held})
}

func (m *Manager) journalRejectedHold(action HeldAction, source string) {
	// Duplicate and capacity rejections happen before Hold derives lineage, so
	// the action still carries caller-supplied ParentDeferID/CascadeDepth/
	// Linkage. Never let a caller inject false ancestry into the audit journal;
	// only cascade-limit rejections have computed lineage worth preserving.
	if source != SourceCascadeLimit {
		action.ParentDeferID = ""
		action.CascadeDepth = 0
		action.Linkage = ""
	}
	if err := m.appendJournal(journalEntryFromHeld(action, StateAdmissionRejected, source)); err != nil {
		m.warnf("pipelock: warning event=deferred_journal_write_failed audit_gap=true source=%s defer_id=%s parent_defer_id=%s cascade_depth=%d: %v\n",
			source, action.DeferID, action.ParentDeferID, action.CascadeDepth, err)
	}
}

// Resolve atomically transitions a held action and invokes its callback once.
func (m *Manager) Resolve(deferID, finalDecision, source string) error {
	_, err := m.resolveApplied(deferID, finalDecision, source)
	return err
}

// resolveApplied is Resolve that also reports the terminal decision actually
// applied. The requested decision is only a request: the release-time
// kill-switch precheck, a Prepare hook (upstream contract gate, send claim) and
// a journal failure can each close an allow, and callers that surface the
// outcome to an operator must report that one, not the request.
func (m *Manager) resolveApplied(deferID, finalDecision, source string) (string, error) {
	return m.resolveAppliedContext(context.Background(), deferID, finalDecision, source, holdResolveRequest{mode: resolveWait})
}

func (m *Manager) resolveAppliedContext(ctx context.Context, deferID, finalDecision, source string, request holdResolveRequest) (string, error) {
	if m == nil {
		return "", ErrDisabled
	}
	if finalDecision == "" {
		finalDecision = "block"
	}
	if source == "" {
		source = SourceContext
	}

	held, finalDecision, source, err := m.takeHold(ctx, deferID, finalDecision, source, request)
	if err != nil || held == nil {
		return "", err
	}
	if held.Receipt != nil {
		defer m.finishReceiptHold(held)
	}

	if finalDecision == config.ActionAllow && held.BeforeAllow != nil {
		release, ok := held.BeforeAllow()
		if !ok || release == nil {
			finalDecision = config.ActionBlock
			source = SourceKillSwitch
		} else {
			defer release()
		}
	}

	res := resolutionFor(held, finalDecision, source)
	if held.Prepare != nil {
		prepared, finish := held.Prepare(res)
		if finish != nil {
			defer finish()
		}
		// Prepare may only keep or close the decision; it can never open one.
		if prepared.FinalDecision == config.ActionAllow && res.FinalDecision != config.ActionAllow {
			prepared.FinalDecision = config.ActionBlock
		}
		res = prepared
	}

	if held.Receipt != nil {
		return m.resolveReceiptHold(ctx, held, res)
	}

	if res.FinalDecision == config.ActionAllow {
		res = m.journalRelease(held, res)
	} else if err := m.appendJournal(journalEntryFromHeld(*held, resolvedState(res.FinalDecision), res.ResolutionSource)); err != nil {
		res.FinalDecision = config.ActionBlock
		res.ResolutionSource = SourceCancel
		_ = m.appendJournal(journalEntryFromHeld(*held, resolvedState(res.FinalDecision), res.ResolutionSource))
	}
	if res.FinalDecision != config.ActionAllow && res.ResolutionSource != SourceCascade {
		m.resolveCascadeBlocked(m.markCascadeBlocked([]string{held.DeferID}))
	}
	if held.ResolveWithReleaseRefusal != nil {
		var descendants []string
		held.ResolveWithReleaseRefusal(res, func(reason string) Resolution {
			if res.FinalDecision == config.ActionAllow {
				descendants = m.markCascadeBlocked([]string{held.DeferID})
				res = m.blockLateRelease(held, res, reason)
			}
			return res
		})
		m.resolveCascadeBlocked(descendants)
	} else {
		held.Resolve(res)
	}
	return res.FinalDecision, nil
}

func resolutionFor(held *HeldAction, finalDecision, source string) Resolution {
	return Resolution{
		DeferID:            held.DeferID,
		ParentActionID:     held.ActionID,
		ShardIndex:         held.ShardIndex,
		ShardSelected:      held.ShardSelected,
		FinalDecision:      finalDecision,
		ResolutionSource:   source,
		DecidingPolicyHash: held.decidingPolicyHash,
		Authority:          held.Authority,
		ParentDeferID:      held.ParentDeferID,
		CascadeDepth:       held.CascadeDepth,
		Linkage:            held.Linkage,
		Policy:             held.Policy,
		Target:             held.Target,
		Method:             held.Method,
		Reason:             held.Reason,
	}
}

// journalRelease records an allow in three durable steps so that no point in
// it can leave a hold without a resolution receipt:
//
//  1. a release-pending entry, which keeps the hold pending for recovery;
//  2. AfterJournal, which writes the allow resolution receipt;
//  3. the terminal resolved_allow entry.
//
// The call is sent only after step 3, from Resolve. A process that dies after
// step 1 leaves a pending hold that restart recovery closes to block with its
// own receipt, and the payload was never journaled, so it cannot be re-sent.
// Any step that fails closes the allow to block. The block's own receipt is
// written through AfterJournal before its terminal entry, so a process that
// dies in between leaves a pending hold, never a closed hold with no block
// receipt. If that corrective receipt fails, no terminal entry is written at
// all and the hold stays pending, so restart recovery closes it with its own
// receipt. A failed allow write can still have reached the file (a write whose
// sync reports failure), and a terminal entry without its receipt would leave
// a closed hold whose evidence nothing will revisit. A recorder that keeps
// failing therefore surfaces at the next start, when recovery cannot write its
// receipts, instead of as a hold closed with missing or contradicting evidence.
func (m *Manager) journalRelease(held *HeldAction, res Resolution) Resolution {
	if err := m.appendJournal(releasePendingEntry(*held, res.ResolutionSource)); err != nil {
		return m.blockRelease(held, res, res.Reason)
	}
	if held.AfterJournal != nil {
		if err := held.AfterJournal(res); err != nil {
			return m.blockRelease(held, res, ReasonReceiptNotWritten)
		}
	}
	if err := m.appendJournal(journalEntryFromHeld(*held, StateResolvedAllow, res.ResolutionSource)); err != nil {
		return m.blockLateRelease(held, res, ReasonReleaseNotJournaled)
	}
	return res
}

// blockLateRelease reopens a committed allow for recovery before attempting the
// corrective receipt. The payload is never replayed.
func (m *Manager) blockLateRelease(held *HeldAction, res Resolution, reason string) Resolution {
	pending := journalEntryFromHeld(*held, StateAdmissionRejected, SourceCancel)
	pending.RefusalPending = true
	if err := m.appendJournal(pending); err != nil {
		m.warnf("pipelock: warning event=deferred_journal_write_failed audit_gap=true source=%s defer_id=%s: %v\n",
			SourceCancel, held.DeferID, err)
	}
	return m.blockRelease(held, res, reason)
}

func (m *Manager) blockRelease(held *HeldAction, res Resolution, reason string) Resolution {
	res.FinalDecision = config.ActionBlock
	res.ResolutionSource = SourceCancel
	res.Reason = reason
	// Persist the corrective receipt before the terminal journal entry.
	if held.AfterJournal != nil {
		if err := held.AfterJournal(res); err != nil {
			m.warnf("pipelock: warning event=deferred_resolution_receipt_failed audit_gap=true source=%s defer_id=%s: %v\n",
				res.ResolutionSource, held.DeferID, err)
			return res
		}
	}
	if err := m.appendJournal(journalEntryFromHeld(*held, StateResolvedBlock, res.ResolutionSource)); err != nil {
		m.warnf("pipelock: warning event=deferred_journal_write_failed audit_gap=true source=%s defer_id=%s: %v\n",
			res.ResolutionSource, held.DeferID, err)
	}
	return res
}

// ResolveAll resolves every currently held action with the same final decision.
func (m *Manager) ResolveAll(finalDecision, source string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	holds := make([]*HeldAction, 0, len(m.holds))
	markedAdmitting := false
	for _, held := range m.holds {
		if held.state == stateAdmitting && finalDecision != config.ActionAllow {
			if held.admissionBlock == "" {
				held.admissionBlock = source
			}
			if held.lineage != nil {
				m.markLineageBlockedLocked(held.lineage)
				markedAdmitting = true
			}
		}
		if held.state == StateHeld {
			holds = append(holds, held)
		}
	}
	if markedAdmitting {
		m.notifyHoldChangeLocked()
	}
	m.mu.Unlock()
	for _, held := range holds {
		m.resolveHeld(held, finalDecision, source)
	}
}

func (m *Manager) RecordRestartRecovery(held HeldAction) error {
	if m == nil {
		return ErrDisabled
	}
	return m.appendJournal(journalEntryFromHeld(held, StateResolvedBlock, SourceRestartRecovery))
}

// RecordRestartRecoveryJournal closes a call through the locked append handle.
func RecordRestartRecoveryJournal(file *os.File, held HeldAction) error {
	m := &Manager{cfg: Config{JournalPath: file.Name()}, journalFile: file}
	return m.RecordRestartRecovery(held)
}

func (m *Manager) Snapshot() []HeldAction {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]HeldAction, 0, len(m.holds))
	for _, held := range m.holds {
		if held.state == StateHeld {
			out = append(out, heldSnapshot(held))
		}
	}
	return out
}

// HeldCount reports how many actions are currently held, without copying them.
func (m *Manager) HeldCount() int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	count := 0
	for _, held := range m.holds {
		if held.state == StateHeld {
			count++
		}
	}
	return count
}

func (m *Manager) Held(deferID string) (HeldAction, bool) {
	held, _, err := m.snapshotOne(deferID)
	if err != nil {
		return HeldAction{}, false
	}
	return held, true
}

func (m *Manager) ResolveToolInventory(sessionID, finalDecision string) {
	if m == nil {
		return
	}
	for _, held := range m.sweepSnapshot() {
		if held.Authority.SessionID != sessionID {
			continue
		}
		decision := finalDecision
		if !held.RulePolicy.AllowOn.ToolInventoryBaseline {
			decision = config.ActionDefer
		}
		m.resolveHeld(held, decision, SourceToolInventory)
	}
}

// ResolveApproval resolves a hold from an explicit approval decision. A
// misconfigured positive approval cannot open the action; it resolves closed.
// The resolution is labeled SourceApproval (the interactive HITL path); the
// operator admin surface uses ResolveApprovalResult with SourceOperator.
func (m *Manager) ResolveApproval(deferID, finalDecision string) error {
	_, err := m.ResolveApprovalResult(deferID, finalDecision, SourceApproval)
	return err
}

// ResolveApprovalResult resolves a hold from an explicit approval decision and
// reports the terminal decision that was actually applied. A positive approval
// that the held rule does not permit resolves CLOSED (block), and the returned
// decision reflects that outcome - so an operator surface can report the honest
// result instead of assuming "approved". source labels the resolution
// provenance in the receipt/journal (SourceApproval for the interactive HITL
// path, SourceOperator for the admin API).
//
// The returned error mirrors Resolve: ErrNotFound when the hold is unknown or
// was already resolved (by timeout, cascade, or another resolver) between the
// snapshot and the resolve. On a confirmation error the call is withheld
// and the returned decision is empty because receipt settlement is unresolved.
func (m *Manager) ResolveApprovalResult(deferID, finalDecision, source string) (string, error) {
	return m.ResolveApprovalResultContext(context.Background(), deferID, finalDecision, source)
}

// ResolveApprovalResultContext lets a parked approval withdraw without settling the hold.
func (m *Manager) ResolveApprovalResultContext(ctx context.Context, deferID, finalDecision, source string) (string, error) {
	held, expected, err := m.snapshotOne(deferID)
	if err != nil {
		return "", err
	}
	decision := approvalDecision(held.RulePolicy, finalDecision)
	// Report what was applied, not what was asked: a kill switch that activated
	// before release, or a release gate that refused, closes an approved hold.
	return m.resolveAppliedContext(ctx, deferID, decision, source, holdResolveRequest{expected: expected, mode: resolveWait})
}

// approvalDecision maps an approval input onto the terminal decision, enforcing
// the held rule's affirmative policy: a positive "allow" only opens the hold
// when the rule permits approval, and a step-up only escalates when the rule
// permits it; everything else - including a not-permitted allow - resolves
// closed with block. Single source of truth for the approval gate, shared by
// ResolveApproval and ResolveApprovalResult.
func approvalDecision(rp config.DeferResolutionPolicy, finalDecision string) string {
	switch finalDecision {
	case config.ActionAllow:
		if rp.AllowOn.Approval {
			return config.ActionAllow
		}
	case config.ActionAsk, config.ActionStepUp:
		if rp.StepUpOn.ApprovalRequestsHuman {
			return config.ActionAsk
		}
	}
	return config.ActionBlock
}

type ReloadEvaluator func(HeldAction) (string, error)

// ReloadDecision pairs a fresh policy verdict with its deciding revision.
// An empty PolicyHash means the evaluator could not retain that digest.
type ReloadDecision struct {
	Decision   string
	PolicyHash string
}

// ResolvePolicyReload re-evaluates held actions without policy attribution.
func (m *Manager) ResolvePolicyReload(evaluate ReloadEvaluator) {
	if evaluate == nil {
		return
	}
	m.ResolvePolicyReloadWithDecision(func(held HeldAction) (ReloadDecision, error) {
		decision, err := evaluate(held)
		return ReloadDecision{Decision: decision}, err
	})
}

// ResolvePolicyReloadWithDecision re-evaluates held actions against a fresh
// policy view. Only affirmative policy_permits may allow; block/error resolves
// closed; defer remains held until another resolver or the hard deadline.
func (m *Manager) ResolvePolicyReloadWithDecision(evaluate func(HeldAction) (ReloadDecision, error)) {
	if m == nil || evaluate == nil {
		return
	}
	for _, held := range m.sweepSnapshot() {
		snapshot, current, err := m.snapshotOne(held.DeferID)
		if err != nil || current != held {
			continue
		}
		result, err := evaluate(snapshot)
		switch {
		case err != nil:
			result.Decision = config.ActionBlock
		case result.Decision == config.ActionAllow:
			if !snapshot.RulePolicy.AllowOn.PolicyPermits {
				result.Decision = config.ActionDefer
			}
		case result.Decision != config.ActionDefer:
			result.Decision = config.ActionBlock
		}
		_, _ = m.resolveAppliedContext(context.Background(), held.DeferID, result.Decision, SourcePolicyReload,
			holdResolveRequest{expected: held, policyHash: result.PolicyHash})
	}
}

func (m *Manager) snapshotOne(deferID string) (HeldAction, *HeldAction, error) {
	if m == nil {
		return HeldAction{}, nil, ErrDisabled
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	held := m.holds[deferID]
	if held == nil || held.state != StateHeld {
		return HeldAction{}, nil, ErrNotFound
	}
	return heldSnapshot(held), held, nil
}

func heldSnapshot(held *HeldAction) HeldAction {
	cp := *held
	cp.timer = nil
	cp.Resolve = nil
	cp.ResolveWithReleaseRefusal = nil
	cp.Receipt = nil
	cp.ResolveReceipt = nil
	cp.lineage = nil
	cp.Payload = append([]byte(nil), held.Payload...)
	return cp
}

func (m *Manager) sweepSnapshot() []*HeldAction {
	m.mu.Lock()
	holds := make([]*HeldAction, 0, len(m.holds))
	for _, held := range m.holds {
		if held.state == StateHeld {
			holds = append(holds, held)
		}
	}
	m.mu.Unlock()
	slices.SortFunc(holds, func(a, b *HeldAction) int {
		if a.CascadeDepth != b.CascadeDepth {
			return a.CascadeDepth - b.CascadeDepth
		}
		return strings.Compare(a.DeferID, b.DeferID)
	})
	return holds
}

func (m *Manager) removeSessionHoldLocked(sessionID, deferID string) {
	ids := m.sessionHolds[sessionID]
	for i, id := range ids {
		if id == deferID {
			ids = append(ids[:i], ids[i+1:]...)
			break
		}
	}
	if len(ids) == 0 {
		delete(m.sessionHolds, sessionID)
		return
	}
	m.sessionHolds[sessionID] = ids
}

// markCascadeBlocked denies every still-held descendant before any of
// their callbacks run. A concurrent resolver sees the same forced block.
func (m *Manager) markCascadeBlocked(frontier []string) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var descendants []string
	for len(frontier) > 0 {
		var children []string
		for id, held := range m.holds {
			for _, parent := range frontier {
				if held.ParentDeferID == parent {
					held.cascadeBlocked = true
					children = append(children, id)
					break
				}
			}
		}
		descendants = append(descendants, children...)
		frontier = children
	}
	return descendants
}

func (m *Manager) resolveCascadeBlocked(descendants []string) {
	for len(descendants) != 0 {
		for _, id := range descendants {
			_ = m.Resolve(id, config.ActionBlock, SourceCascade)
		}
		descendants = m.markCascadeBlocked(descendants)
	}
}

func resolvedState(finalDecision string) string {
	switch finalDecision {
	case "allow":
		return StateResolvedAllow
	case "ask":
		return StateResolvedStepUp
	default:
		return StateResolvedBlock
	}
}

type journalEntry struct {
	DeferID       string `json:"defer_id"`
	ActionID      string `json:"action_id"`
	ShardIndex    int    `json:"shard_index,omitempty"`
	ShardSelected bool   `json:"shard_selected,omitempty"`
	State         string `json:"state"`
	// ReleasePending marks a deferred_held entry written when an allow began
	// releasing the hold. It is a flag on the held state rather than a state
	// of its own so that a binary that predates it, whose journal reader
	// rejects unknown states, still reads the hold as pending and recovers it
	// to block. Only deferred_held entries may carry it.
	ReleasePending bool `json:"release_pending,omitempty"`
	// RefusalPending uses the audit marker state so older readers can
	// still read the journal without resuming a committed release.
	RefusalPending bool                         `json:"refusal_pending,omitempty"`
	Source         string                       `json:"source,omitempty"`
	Target         string                       `json:"target,omitempty"`
	Surface        string                       `json:"surface,omitempty"`
	Method         string                       `json:"method,omitempty"`
	Reason         string                       `json:"reason,omitempty"`
	Authority      AuthoritySnapshot            `json:"authority"`
	Policy         ResolutionPolicy             `json:"policy"`
	RulePolicy     config.DeferResolutionPolicy `json:"rule_policy"`
	ParentDeferID  string                       `json:"parent_defer_id,omitempty"`
	CascadeDepth   int                          `json:"cascade_depth,omitempty"`
	Linkage        string                       `json:"linkage,omitempty"`
	Deadline       time.Time                    `json:"deadline,omitempty"`
	Timestamp      time.Time                    `json:"timestamp"`
	SizeBytes      int                          `json:"size_bytes,omitempty"`
}

func journalEntryFromHeld(held HeldAction, state, source string) journalEntry {
	return journalEntry{
		DeferID:       held.DeferID,
		ActionID:      held.ActionID,
		ShardIndex:    held.ShardIndex,
		ShardSelected: held.ShardSelected,
		State:         state,
		Source:        source,
		Target:        held.Target,
		Surface:       held.Surface,
		Method:        held.Method,
		Reason:        held.Reason,
		Authority:     held.Authority,
		Policy:        held.Policy,
		RulePolicy:    held.RulePolicy,
		ParentDeferID: held.ParentDeferID,
		CascadeDepth:  held.CascadeDepth,
		Linkage:       held.Linkage,
		Deadline:      held.Deadline,
		Timestamp:     time.Now().UTC(),
		SizeBytes:     held.SizeBytes,
	}
}

// releasePendingEntry is the journal entry for a hold whose allow has begun
// releasing but is not yet final. See journalEntry.ReleasePending.
func releasePendingEntry(held HeldAction, source string) journalEntry {
	entry := journalEntryFromHeld(held, StateHeld, source)
	entry.ReleasePending = true
	return entry
}

// UseLockedJournal binds the manager to the caller's locked append handle
// before it starts accepting holds. A second open can conflict with the
// owner's own lock on filesystems with mandatory locking.
func (m *Manager) UseLockedJournal(file *os.File) {
	m.journalMu.Lock()
	defer m.journalMu.Unlock()
	m.journalFile = file
}

// CloseJournal waits for any in-flight append and prevents late callbacks
// from modifying the journal after the proxy gives up its directory lock.
func (m *Manager) CloseJournal() {
	m.journalMu.Lock()
	defer m.journalMu.Unlock()
	m.journalClosed = true
}

// appendJournal writes one entry and returns only after it is on stable
// storage. Recovery trusts the journal's ordering against the receipt chain,
// whose own writes for these resolutions are fsync-confirmed, so an entry
// still in the page cache could be lost while a later receipt survives.
func (m *Manager) appendJournal(entry journalEntry) error {
	if m == nil || m.cfg.JournalPath == "" {
		return nil
	}
	m.journalMu.Lock()
	defer m.journalMu.Unlock()
	if m.journalClosed {
		return fmt.Errorf("deferred action journal: %w", os.ErrClosed)
	}
	if m.unconfirmedAllow != "" && !m.correctsUnconfirmedAllow(entry) {
		return errUnconfirmedAllow
	}

	write := func() error {
		path := filepath.Clean(m.cfg.JournalPath)
		dir := filepath.Dir(path)
		f := m.journalFile
		if f == nil {
			if err := os.MkdirAll(dir, 0o750); err != nil {
				return err
			}
			var err error
			f, err = os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
			if err != nil {
				return err
			}
			defer func() { _ = f.Close() }()
		}
		data, err := json.Marshal(entry)
		if err != nil {
			return err
		}
		data = append(data, '\n')
		if m.journalFile != nil {
			unterminated, err := lacksFinalNewline(f)
			if err != nil {
				return err
			}
			if unterminated {
				data = append([]byte{'\n'}, data...)
			}
		}
		if err := m.writeJournalRow(f, entry, data); err != nil {
			return err
		}
		if err := m.syncFile(f); err != nil {
			return fmt.Errorf("sync defer journal: %w", err)
		}
		if !m.journalDirSynced {
			if err := m.syncDir(dir); err != nil {
				return fmt.Errorf("sync defer journal directory: %w", err)
			}
			m.journalDirSynced = true
		}
		return nil
	}
	if m.cfg.JournalWriteGuard != nil {
		return m.cfg.JournalWriteGuard(write)
	}
	return write()
}

// A partial row must remain at the end of the journal for recovery. Never
// append a retry or a later hold after the fragment. On a locked journal a
// short write can also end just before or after a row delimiter. Neither
// leaves partial JSON, so a corrective block can still be recorded.
//
// An allow that lost only its newline was never confirmed, and its call was
// refused. Finishing that row for any other entry would make it read as a
// release, so only the refused call's correction may follow it.
// The caller holds journalMu.
func (m *Manager) writeJournalRow(w io.Writer, entry journalEntry, data []byte) error {
	n, err := w.Write(data)
	completeCorrection := n == len(data) || (m.journalFile != nil && n == len(data)-1)
	if completeCorrection && m.correctsUnconfirmedAllow(entry) {
		m.unconfirmedAllow = ""
	}
	if n == len(data)-1 && entry.State == StateResolvedAllow {
		m.unconfirmedAllow = entry.DeferID
	}
	if n != len(data) {
		atBoundary := m.journalFile != nil && (n == len(data)-1 || (n == 1 && data[0] == '\n'))
		if n > 0 && !atBoundary {
			m.journalClosed = true
		}
		if err == nil {
			err = io.ErrShortWrite
		}
	}
	return err
}

func (m *Manager) correctsUnconfirmedAllow(entry journalEntry) bool {
	return entry.DeferID == m.unconfirmedAllow &&
		(entry.RefusalPending || entry.State == StateResolvedBlock)
}

// lacksFinalNewline reports whether an interrupted write left the last row
// without its newline. Replay accepts any such row but an allow, but appending straight after it
// would join two rows and make every later start refuse the journal.
func lacksFinalNewline(f *os.File) (bool, error) {
	info, err := f.Stat()
	if err != nil {
		return false, fmt.Errorf("stat defer journal: %w", err)
	}
	if info.Size() == 0 {
		return false, nil
	}
	var last [1]byte
	if _, err := f.ReadAt(last[:], info.Size()-1); err != nil {
		return false, fmt.Errorf("read end of defer journal: %w", err)
	}
	return last[0] != '\n', nil
}

// syncDir makes the journal's directory entry durable.
func (m *Manager) syncDir(dir string) error {
	if m.dirSync != nil {
		return m.dirSync(dir)
	}
	return directorysync.Sync(dir)
}

// syncFile makes a journal write durable.
func (m *Manager) syncFile(f *os.File) error {
	if m.fileSync != nil {
		return m.fileSync(f)
	}
	return f.Sync()
}

// PendingJournal returns held actions from a prior process that lack a terminal
// journal entry. Callers should emit restart_recovery block receipts for each.
func PendingJournal(path string) ([]HeldAction, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return ReadPendingJournal(f)
}

// ReadPendingJournal reads the provided journal without reopening its path.
func ReadPendingJournal(f io.Reader) ([]HeldAction, error) {
	replay := newJournalReplay()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	delimited := false
	scanner.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		advance, token, err := bufio.ScanLines(data, atEOF)
		delimited = advance > 0 && data[advance-1] == '\n'
		return advance, token, err
	})
	for scanner.Scan() {
		var entry journalEntry
		if err := json.Unmarshal(scanner.Bytes(), &entry); err != nil {
			return nil, fmt.Errorf("parse defer journal: %w", err)
		}
		if err := replay.apply(entry, delimited); err != nil {
			return nil, err
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan defer journal: %w", err)
	}
	out := make([]HeldAction, 0, len(replay.pending))
	for _, entry := range replay.pending {
		out = append(out, HeldAction{
			DeferID:       entry.DeferID,
			ActionID:      entry.ActionID,
			ShardIndex:    entry.ShardIndex,
			ShardSelected: entry.ShardSelected,
			Target:        entry.Target,
			Reason:        entry.Reason,
			Surface:       entry.Surface,
			Method:        entry.Method,
			SizeBytes:     entry.SizeBytes,
			Policy:        entry.Policy,
			RulePolicy:    entry.RulePolicy,
			Authority:     entry.Authority,
			ParentDeferID: entry.ParentDeferID,
			CascadeDepth:  entry.CascadeDepth,
			Linkage:       entry.Linkage,
			Deadline:      entry.Deadline,
		})
	}
	return out, nil
}
