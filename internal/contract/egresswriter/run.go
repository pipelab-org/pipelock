// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package egresswriter

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/contract/egress"
	"github.com/luckyPipewrench/pipelock/internal/contract/receipt"
	"github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

// Run binds a dedicated writer and an independent health monitor to one
// immutable policy generation, agent, session and destination. Never share a
// run across scopes. A reload or restart needs a fresh run.
type Run struct {
	writer       *Writer
	appendSlot   chan struct{}
	sealed       chan struct{}
	health       *egressevidence.HealthTracker
	scope        egressevidence.HealthScope
	required     bool
	start        time.Time
	mu           sync.Mutex
	end          time.Time
	active       int
	users        int
	admitted     bool
	retiring     bool
	usersDrained chan struct{}
	interrupted  atomic.Bool
}

// NewRun takes the persistence posture from the effective recorder policy.
// The dedicated recorder supplies the fresh run ID. The caller must resolve
// scope and policy from trusted local state before admitting any evidence.
func NewRun(cfg WriterConfig, scope egressevidence.HealthScope, required bool) (*Run, error) {
	if scope.RunID != "" {
		return nil, ErrDecisionRejected
	}
	session, err := recorder.NewRunSessionID(cfg.Session)
	if err != nil {
		return nil, err
	}
	scope.RunID = session
	h, err := egressevidence.NewHealthTracker(cfg.Registry, scope)
	if err != nil {
		return nil, err
	}
	w, err := newWriter(cfg, session)
	if err != nil {
		return nil, err
	}
	return &Run{
		writer: w, health: h, scope: scope, required: required, start: time.Now().UTC(),
		appendSlot: make(chan struct{}, 1), sealed: make(chan struct{}),
	}, nil
}

func (r *Run) Scope() egressevidence.HealthScope {
	if r == nil {
		return egressevidence.HealthScope{}
	}
	return r.scope
}

// Start returns the run's UTC opening timestamp.
func (r *Run) Start() time.Time {
	if r == nil {
		return time.Time{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.start
}

// Activate sets the run's UTC opening timestamp when a pre-staged run becomes
// live. Once retirement, sealing, or any admission has started, Activate is a
// no-op and returns the existing opening timestamp.
func (r *Run) Activate(at time.Time) time.Time {
	if r == nil {
		return time.Time{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.retiring || !r.end.IsZero() || r.active > 0 || r.users > 0 || r.admitted {
		return r.start
	}
	if !at.IsZero() {
		r.start = at.UTC()
	}
	return r.start
}

// Session returns the dedicated recorder session ID bound to this run.
func (r *Run) Session() string {
	if r == nil || r.writer == nil {
		return ""
	}
	return r.writer.Session()
}

// MatchesPolicy checks the immutable admission policy during a runtime swap.
func (r *Run) MatchesPolicy(hash string, required bool) bool {
	return r != nil && r.writer != nil && r.writer.cfg.PolicyHash == receipt.NormalizePolicyHash(hash) && r.required == required
}

// RequiresReceipts reports whether this run enforces required-receipt persistence.
func (r *Run) RequiresReceipts() bool {
	return r != nil && r.required
}

// SamePolicy reports whether two runs share the exact same policy hash and
// persistence posture, so capacity rotation never crosses a policy boundary.
func (r *Run) SamePolicy(other *Run) bool {
	return r != nil && other != nil && r.writer != nil && other.writer != nil &&
		r.writer.cfg.PolicyHash == other.writer.cfg.PolicyHash && r.required == other.required
}

// Registry returns the immutable site registry pinned to this run.
func (r *Run) Registry() *egressevidence.Registry {
	if r == nil || r.writer == nil {
		return nil
	}
	return r.writer.cfg.Registry
}

// HealthError reports any terminal writer fault or sticky run interruption.
func (r *Run) HealthError() error {
	if err := r.WriterHealthError(); err != nil {
		return err
	}
	if r.interrupted.Load() {
		return ErrWriterUnavailable
	}
	return nil
}

// WriterHealthError reports any terminal writer fault without conflating it
// with the sticky report-only run interruption flag. Callers that must still
// sign future decisions while preserving an unverified report consult this
// instead of HealthError.
func (r *Run) WriterHealthError() error {
	if r == nil || r.writer == nil {
		return ErrWriterUnavailable
	}
	return r.writer.HealthError()
}

// Observe accepts closed segments only from the trusted local monitor.
// Producer events, including successful appends, never supply health segments.
func (r *Run) Observe(scope egressevidence.HealthScope, s egressevidence.CoverageSegment) error {
	if r == nil {
		return ErrWriterUnavailable
	}
	return r.health.Record(scope, s)
}

// Interrupt preserves lost evidence even if a later probe succeeds.
func (r *Run) Interrupt() {
	if r != nil {
		r.interrupted.Store(true)
	}
}

// Interrupted reports whether the sticky interruption flag has been set.
func (r *Run) Interrupted() bool {
	return r == nil || r.interrupted.Load()
}

// BeginUse pins this run for one in-flight request before any Before or Finish
// call. Returns ok=false once retirement or sealing has begun so callers can
// snapshot the replacement run instead of racing retirement.
func (r *Run) BeginUse() (release func(), ok bool) {
	if r == nil || r.writer == nil {
		return func() {}, false
	}
	r.mu.Lock()
	if r.retiring || !r.end.IsZero() {
		r.mu.Unlock()
		return func() {}, false
	}
	r.users++
	r.admitted = true
	r.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			r.mu.Lock()
			r.users--
			if r.retiring && r.users == 0 && r.usersDrained != nil {
				close(r.usersDrained)
				r.usersDrained = nil
			}
			r.mu.Unlock()
		})
	}, true
}

// BeginRetire stops new BeginUse acquisitions while keeping this run open for
// already-pinned requests to complete Before and Finish calls. It waits until
// all pinned users release or ctx expires, returning true when drained cleanly.
func (r *Run) BeginRetire(ctx context.Context) bool {
	if r == nil || r.writer == nil {
		return true
	}
	r.mu.Lock()
	r.retiring = true
	if r.users == 0 {
		r.mu.Unlock()
		return true
	}
	if r.usersDrained == nil {
		r.usersDrained = make(chan struct{})
	}
	ch := r.usersDrained
	r.mu.Unlock()
	if ctx == nil {
		<-ch
		return true
	}
	select {
	case <-ch:
		return true
	case <-ctx.Done():
		return false
	}
}

// Pending binds an observed release to its confirmed intent.
type Pending struct {
	run    *Run
	intent egressevidence.Decision
}

type beforeOptions struct {
	interruptOnCapacity bool
	interruptOnCancel   bool
}

type cancelledBeforeAppendError struct {
	err error
}

func (e cancelledBeforeAppendError) Error() string { return e.err.Error() }
func (e cancelledBeforeAppendError) Unwrap() error { return e.err }

// Before must precede the protected action. An error prevents that action.
// A nil ticket with nil error preserves an existing best-effort policy verdict
// after recording evidence loss. Neither result authorizes an action.
func (r *Run) Before(ctx context.Context, d egressevidence.Decision) (*Pending, error) {
	return r.before(ctx, d, beforeOptions{interruptOnCapacity: true, interruptOnCancel: true})
}

// BeforeRotatable behaves like Before except that hitting the run's decision
// capacity returns ErrWriterCapacity without interrupting the full run, so a
// supervising runtime can rotate to a fresh run while preserving pending
// outcomes on this one. Callers that cannot rotate must call Interrupt.
func (r *Run) BeforeRotatable(ctx context.Context, d egressevidence.Decision) (*Pending, error) {
	return r.before(ctx, d, beforeOptions{interruptOnCapacity: false, interruptOnCancel: true})
}

// BeforeRotatableCancelable behaves like BeforeRotatable and additionally
// returns the caller's context error without interrupting the run when ctx is
// cancelled before the writer's append execution starts, while the call still
// waits for admission. A writer queue timeout always interrupts the run, even
// when the caller cancels later. Once Writer.Write has started its background
// append (authorization, signing and storage), cancellation no longer applies:
// the call waits for the append, bounded by the writer's timeout, and returns a
// ticket when the record is confirmed. Callers must still refuse the protected
// action on any non-nil error, or call Interrupt if they proceed without a
// receipt.
func (r *Run) BeforeRotatableCancelable(ctx context.Context, d egressevidence.Decision) (*Pending, error) {
	return r.before(ctx, d, beforeOptions{interruptOnCapacity: false, interruptOnCancel: false})
}

func (r *Run) before(ctx context.Context, d egressevidence.Decision, opts beforeOptions) (*Pending, error) {
	if r == nil || r.writer == nil {
		return nil, ErrWriterUnavailable
	}
	r.mu.Lock()
	if !r.end.IsZero() {
		r.mu.Unlock()
		return r.failedIntent()
	}
	r.active++
	r.admitted = true
	r.mu.Unlock()
	defer r.leave()
	d.PersistencePolicy = egressevidence.PersistenceBestEffort
	if r.required {
		d.PersistencePolicy = egressevidence.PersistenceRequired
	}
	if d.Phase != egressevidence.PhaseIntent {
		return r.failedIntent()
	}
	if err := r.write(ctx, d); err != nil {
		if !opts.interruptOnCapacity && errors.Is(err, ErrWriterCapacity) {
			return nil, ErrWriterCapacity
		}
		var cancelled cancelledBeforeAppendError
		if !opts.interruptOnCancel && errors.As(err, &cancelled) {
			return nil, cancelled.err
		}
		return r.failedIntent()
	}
	// The run can be sealed while the record waits for storage. It then takes
	// no outcome, so the action would leave no account of what was released.
	r.mu.Lock()
	sealed := !r.end.IsZero()
	r.mu.Unlock()
	if sealed {
		return r.failedIntent()
	}
	return &Pending{run: r, intent: copyDecision(d)}, nil
}

// errWriterQueueTimeout marks the writer's own admission budget expiring, as
// opposed to the caller cancelling or reaching its own deadline.
var errWriterQueueTimeout = errors.New("egress writer queue timeout")

// ownBudgetExpired reports whether child, derived from parent with a timeout
// carrying cause, ended on that timeout rather than on the caller's
// cancellation or deadline. The writer's timeout wins even if the caller
// cancels before the waiting goroutine resumes.
func ownBudgetExpired(parent, child context.Context, cause error) bool {
	if errors.Is(context.Cause(child), cause) {
		return true
	}
	if child.Err() != nil || !expired(child) {
		return false
	}
	// The clock passed the deadline before its timer fired. The child's
	// deadline is its own budget unless the caller's deadline is as early.
	parentDeadline, ok := parent.Deadline()
	childDeadline, _ := child.Deadline()
	return !ok || childDeadline.Before(parentDeadline)
}

// queueExpiry classifies a queue wait that ended without admission.
func queueExpiry(ctx, wait context.Context) error {
	if ownBudgetExpired(ctx, wait, errWriterQueueTimeout) {
		return ErrWriterUnavailable
	}
	if err := ctx.Err(); err != nil {
		return cancelledBeforeAppendError{err: err}
	}
	return ErrWriterUnavailable
}

// Queue admission and durable confirmation each have a bounded wait.
// The caller's deadline still caps the queue wait, but not an append that has
// started. Writer.Write starts its own timer only after admission, so
// contention cannot consume its storage budget.
func (r *Run) write(ctx context.Context, d egressevidence.Decision) error {
	if ctx == nil {
		return ErrWriterUnavailable
	}
	if err := ctx.Err(); err != nil {
		return cancelledBeforeAppendError{err: err}
	}
	wait, cancel := context.WithTimeoutCause(ctx, r.writer.cfg.Timeout, errWriterQueueTimeout)
	defer cancel()
	select {
	case r.appendSlot <- struct{}{}:
		defer func() { <-r.appendSlot }()
	case <-wait.Done():
		return queueExpiry(ctx, wait)
	case <-r.sealed:
		return ErrWriterUnavailable
	}
	// Admission can race both the queue timeout and sealing.
	if expired(wait) {
		return queueExpiry(ctx, wait)
	}
	cancel()
	select {
	case <-r.sealed:
		return ErrWriterUnavailable
	default:
		if err := ctx.Err(); err != nil {
			return cancelledBeforeAppendError{err: err}
		}
		if err := r.writer.Write(ctx, d); err != nil {
			if errors.Is(err, ErrWriterUnavailable) && !errors.Is(err, errWriterWriteTimeout) &&
				ctx.Err() != nil && !errors.Is(r.writer.HealthError(), ErrWriterUnavailable) {
				return cancelledBeforeAppendError{err: ctx.Err()}
			}
			return err
		}
		return nil
	}
}

func (r *Run) failedIntent() (*Pending, error) {
	r.Interrupt()
	if r.required {
		return nil, ErrWriterUnavailable
	}
	return nil, nil
}

func (r *Run) leave() { r.mu.Lock(); r.active--; r.mu.Unlock() }

// Finish records what actually happened. A failure here cannot undo a send.
func (p *Pending) Finish(ctx context.Context, out egressevidence.Outcome) error {
	if p == nil || p.run == nil || p.run.writer == nil {
		return ErrWriterUnavailable
	}
	r := p.run
	r.mu.Lock()
	if !r.end.IsZero() {
		r.mu.Unlock()
		r.Interrupt()
		return ErrWriterUnavailable
	}
	r.active++
	r.admitted = true
	r.mu.Unlock()
	defer r.leave()
	d := p.intent
	d.Phase = egressevidence.PhaseOutcome
	d.Outcome = &out
	if err := r.write(ctx, d); err != nil {
		r.Interrupt()
		var cancelled cancelledBeforeAppendError
		if errors.As(err, &cancelled) {
			return ErrWriterUnavailable
		}
		return err
	}
	return nil
}

// Seal stops admission without waiting for storage. An in-flight write
// permanently invalidates the closed window.
func (r *Run) Seal() (time.Time, time.Time) {
	if r == nil || r.writer == nil {
		return time.Time{}, time.Time{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.end.IsZero() {
		r.end = time.Now().UTC()
		close(r.sealed)
		if r.active > 0 {
			r.Interrupt()
		}
	}
	return r.start, r.end
}

// Report is a label-free view of one closed run.
type Report struct {
	Start    time.Time              `json:"start"`
	End      time.Time              `json:"end"`
	Status   string                 `json:"status"`
	Observed egress.DecisionSummary `json:"observed"`
	// Reasons says why Status is unverified, as fixed codes without labels.
	Reasons []string `json:"reasons,omitempty"`
}

// Report verifies the stored records against the local confirmed head.
// It cannot authenticate an exported or reconstructed checkpoint.
func (r *Run) Report() Report {
	if r == nil || r.writer == nil {
		return Report{Status: StatusUnverified, Reasons: []string{ReasonRunOpen}}
	}
	r.mu.Lock()
	out := Report{Start: r.start, End: r.end, Status: StatusUnverified}
	busy := r.active != 0
	r.mu.Unlock()
	if busy && !out.End.IsZero() {
		// Seal interrupts a run that still has a record in progress.
		out.Reasons = []string{ReasonInterrupted}
		return out
	}
	if busy || !out.End.After(out.Start) {
		out.Reasons = []string{ReasonRunOpen}
		return out
	}
	observed, err := r.readback()
	if err != nil {
		out.Reasons = []string{ReasonRecordsUnreadable}
		return out
	}
	out.Observed = observed
	if observed.Incomplete > 0 {
		out.Reasons = append(out.Reasons, ReasonDecisionsIncomplete)
	}
	query := egressevidence.CoverageQuery{Start: out.Start, End: out.End}
	for _, s := range r.writer.cfg.Registry.All() {
		if s.Plane == egressevidence.PlaneProxy {
			query.Sites = append(query.Sites, s.ID)
		}
	}
	a, err := r.health.Assess(r.scope, query)
	if err != nil {
		out.Reasons = append(out.Reasons, ReasonCoverageUnavailable)
	}
	for _, gap := range a.Gaps {
		if !slices.Contains(out.Reasons, string(gap.Reason)) {
			out.Reasons = append(out.Reasons, string(gap.Reason))
		}
	}
	// Read the sticky interruption flag after the independent health snapshot.
	if r.interrupted.Load() {
		out.Reasons = append(out.Reasons, ReasonInterrupted)
	}
	if len(out.Reasons) > 0 {
		return out
	}
	if a.State != egressevidence.CoverageComplete {
		out.Reasons = []string{ReasonCoverageUnavailable}
		return out
	}
	out.Status = StatusCheckedNoFindings
	if observed.Decisions > 0 {
		out.Status = StatusFindings
	}
	return out
}

func (r *Run) readback() (egress.DecisionSummary, error) {
	w := r.writer
	w.mu.Lock()
	count, tip, failed := w.count, w.lastHash, w.quarantined || w.busy
	w.mu.Unlock()
	var zero egress.DecisionSummary
	if failed {
		return zero, ErrWriterUnavailable
	}
	var records [][]byte
	var chain recorder.ChainWalker
	err := recorder.WalkSessionHistory(w.cfg.Recorder.Dir(), w.Session(), func(e recorder.Entry) error {
		if err := chain.Add(e); err != nil {
			return err
		}
		if e.Type == "checkpoint" {
			return nil
		}
		if e.Type != receipt.EvidenceEntryType || uint64(len(records)) >= count {
			return ErrWriterUnavailable
		}
		records = append(records, e.RawDetail)
		return nil
	})
	if err != nil || uint64(len(records)) != count {
		return zero, ErrWriterUnavailable
	}
	if count == 0 {
		return zero, nil
	}
	return egress.ReadDecisions(egress.ReadScope{
		Registry: w.cfg.Registry, PublicKey: w.cfg.PublicKey, LastHash: tip,
		PolicyHash: w.cfg.PolicyHash, Principal: w.cfg.Principal, Actor: w.cfg.Actor,
	}, records)
}
