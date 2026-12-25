// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package egresswriter

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/testreceipt"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func sampleRun(t *testing.T, required bool) (*Run, egressevidence.Decision) {
	t.Helper()
	cfg, d := fixture(t, t.TempDir())
	run, err := NewRun(cfg, egressevidence.HealthScope{Generation: 1, SessionID: "sample", AgentID: "sample", DestinationID: "sample"}, required)
	if err != nil {
		t.Fatal(err)
	}
	return run, d
}

func TestRunReport(t *testing.T) {
	for _, state := range []string{"missing", "partial", "clean", "finding", "intent", "unknown", "wrong_scope", "interrupted"} {
		t.Run(state, func(t *testing.T) {
			r, d := sampleRun(t, true)
			if state == "finding" || state == "intent" || state == "unknown" {
				ticket, err := r.Before(t.Context(), d)
				if err != nil || ticket == nil {
					t.Fatal("expected confirmation")
				}
				if state != "intent" {
					o := egressevidence.Outcome{Release: egressevidence.ReleaseComplete, ByteForm: egressevidence.ByteFormOriginal}
					if state == "unknown" {
						o = egressevidence.Outcome{Release: egressevidence.ReleaseUnknown, ByteForm: egressevidence.ByteFormUnknown}
					}
					if err := ticket.Finish(t.Context(), o); err != nil {
						t.Fatal(err)
					}
				}
			}
			start, end := r.Seal()
			if state == "interrupted" {
				r.Interrupt()
			}
			scope := r.Scope()
			if state == "wrong_scope" {
				scope.Generation++
			}
			seg := egressevidence.CoverageSegment{SiteID: d.SiteID, Start: start, End: end, State: egressevidence.CoverageComplete}
			if state == "partial" {
				seg.Start = start.Add(time.Nanosecond)
			}
			if state != "missing" {
				if err := r.Observe(scope, seg); (err != nil) != (state == "wrong_scope") {
					t.Fatalf("health evidence: %v", err)
				}
			}
			got := r.Report()
			want := "unverified"
			if state == "clean" {
				want = "checked_no_findings"
			}
			if state == "finding" {
				want = "findings"
			}
			if got.Status != want {
				t.Fatalf("got %+v want %s", got, want)
			}
			wantReasons := map[string][]string{
				"missing": {string(egressevidence.CoverageReasonMissingInterval)}, "partial": {string(egressevidence.CoverageReasonMissingInterval)},
				"intent": {ReasonDecisionsIncomplete}, "unknown": {ReasonDecisionsIncomplete},
				"wrong_scope": {ReasonCoverageUnavailable}, "interrupted": {ReasonInterrupted},
			}[state]
			if !slices.Equal(got.Reasons, wantReasons) {
				t.Fatalf("reasons %v want %v", got.Reasons, wantReasons)
			}
			if (state == "finding" || state == "intent" || state == "unknown") && got.Observed.Decisions != 1 {
				t.Fatal("known finding lost")
			}
			if _, err := r.Before(t.Context(), d); err == nil {
				t.Fatal("admitted after seal")
			}
		})
	}
}

// A run sealed while a request is still being recorded has ended. It isn't open.
func TestReportSealedWhileBusyIsInterrupted(t *testing.T) {
	r, _ := sampleRun(t, true)
	if got := r.Report().Reasons; !slices.Equal(got, []string{ReasonRunOpen}) {
		t.Fatalf("open run: %v", got)
	}
	r.mu.Lock()
	r.active++
	r.mu.Unlock()
	defer r.leave()
	r.Seal()
	if got := r.Report(); got.Status != StatusUnverified || !slices.Equal(got.Reasons, []string{ReasonInterrupted}) {
		t.Fatalf("sealed while busy: %+v", got)
	}
}

func TestRunConfirmation(t *testing.T) {
	for _, required := range []bool{true, false} {
		r, d := sampleRun(t, required)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		ticket, err := r.Before(ctx, d)
		if ticket != nil || (err != nil) != required {
			t.Fatal("persistence policy ignored")
		}
		start, end := r.Seal()
		if err := r.Observe(r.Scope(), egressevidence.CoverageSegment{SiteID: d.SiteID, Start: start, End: end, State: egressevidence.CoverageComplete}); err != nil {
			t.Fatal(err)
		}
		if r.Report().Status != "unverified" {
			t.Fatal("lost confirmation hidden")
		}
	}
}

func TestRunInterruptedReadback(t *testing.T) {
	for _, state := range []string{"sealed", "cancelled", "removed", "interleaved"} {
		t.Run(state, func(t *testing.T) {
			r, d := sampleRun(t, true)
			if r.Report().Status != "unverified" {
				t.Fatal("open run verified")
			}
			p, err := r.Before(t.Context(), d)
			if err != nil {
				t.Fatal(err)
			}
			outcome := egressevidence.Outcome{Release: egressevidence.ReleaseNone, ByteForm: egressevidence.ByteFormNone}
			switch state {
			case "sealed":
				r.Seal()
				if p.Finish(t.Context(), outcome) == nil {
					t.Fatal("late finish")
				}
			case "cancelled":
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				if p.Finish(ctx, outcome) == nil {
					t.Fatal("cancelled finish")
				}
				if err := p.Finish(t.Context(), outcome); err != nil {
					t.Fatalf("retry outcome: %v", err)
				}
			case "removed", "interleaved":
				if err := p.Finish(t.Context(), outcome); err != nil {
					t.Fatal(err)
				}
				rec := r.writer.cfg.Recorder
				if state == "removed" {
					if err := rec.Close(); err != nil {
						t.Fatal(err)
					}
					if err := os.Rename(rec.Dir(), filepath.Join(t.TempDir(), "detached")); err != nil {
						t.Fatal(err)
					}
				} else if err := rec.RecordDurable(recorder.Entry{SessionID: r.Scope().RunID, Type: "request", Summary: "sample"}); err != nil {
					t.Fatal(err)
				}
			}
			start, end := r.Seal()
			if err := r.Observe(r.Scope(), egressevidence.CoverageSegment{SiteID: d.SiteID, Start: start, End: end, State: egressevidence.CoverageComplete}); err != nil {
				t.Fatal(err)
			}
			report := r.Report()
			if state == "removed" || state == "interleaved" {
				if !slices.Equal(report.Reasons, []string{ReasonRecordsUnreadable}) {
					t.Fatalf("%s reasons: %v", state, report.Reasons)
				}
			}
			if state == "cancelled" && (!report.Observed.PairedAll || report.Observed.Decisions != 1) {
				t.Fatalf("retry did not complete the pair: %+v", report.Observed)
			}
			if report.Status != "unverified" {
				t.Fatal("trusted damaged run")
			}
		})
	}
}

func TestRunPrerequisites(t *testing.T) {
	cfg, _ := fixture(t, t.TempDir())
	if _, err := NewRun(cfg, egressevidence.HealthScope{RunID: "existing"}, true); err == nil {
		t.Fatal("caller-supplied run")
	}
	scope := egressevidence.HealthScope{Generation: 1, SessionID: "sample", AgentID: "sample", DestinationID: "sample"}
	if _, err := NewRun(WriterConfig{}, scope, true); err == nil {
		t.Fatal("missing session")
	}
	missing := cfg
	missing.Recorder = nil
	if run, err := NewRun(missing, scope, true); run != nil || !errors.Is(err, ErrWriterUnavailable) {
		t.Fatalf("missing recorder: run present=%t, err=%v", run != nil, err)
	}
	if _, err := NewRun(cfg, egressevidence.HealthScope{}, true); err == nil {
		t.Fatal("missing scope")
	}
}

func TestRunSealDuringAppend(t *testing.T) {
	r, d := sampleRun(t, true)
	ticket, err := r.Before(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	r.writer.cfg.Recorder.SetSyncForTest(func(*os.File) error { close(entered); <-release; return nil })
	done := make(chan error, 1)
	go func() {
		done <- ticket.Finish(t.Context(), egressevidence.Outcome{Release: egressevidence.ReleaseComplete, ByteForm: egressevidence.ByteFormOriginal})
	}()
	select {
	case <-entered:
	case <-time.After(testwait.Deadline(5 * time.Second)):
		close(release)
		t.Fatal("no append")
	}
	start, end := r.Seal()
	close(release)
	if err := r.Observe(r.Scope(), egressevidence.CoverageSegment{SiteID: d.SiteID, Start: start, End: end, State: egressevidence.CoverageComplete}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if report := r.Report(); !report.Observed.PairedAll || report.Status != "unverified" {
		t.Fatal("in-flight append was ignored")
	}
}

// An intent confirmed after the run is sealed can't record its outcome, so a
// required run refuses the action and an optional one marks the loss.
func TestRunSealDuringIntentRefusesRelease(t *testing.T) {
	for _, required := range []bool{true, false} {
		r, d := sampleRun(t, required)
		entered, release := make(chan struct{}), make(chan struct{})
		r.writer.cfg.Recorder.SetSyncForTest(func(*os.File) error { close(entered); <-release; return nil })
		type result struct {
			ticket *Pending
			err    error
		}
		done := make(chan result, 1)
		go func() {
			ticket, err := r.Before(t.Context(), d)
			done <- result{ticket, err}
		}()
		select {
		case <-entered:
		case <-time.After(testwait.Deadline(5 * time.Second)):
			close(release)
			t.Fatal("no append")
		}
		r.Seal()
		close(release)
		got := <-done
		if got.ticket != nil || (got.err != nil) != required {
			t.Fatalf("required %v: ticket %v err %v after the run closed", required, got.ticket != nil, got.err)
		}
		if err := r.WriterHealthError(); err != nil || !r.Interrupted() {
			t.Fatalf("required %v: writer %v interrupted %v", required, err, r.Interrupted())
		}
	}
}

func TestRunUnavailable(t *testing.T) {
	for _, r := range []*Run{nil, {}} {
		if _, err := r.Before(t.Context(), egressevidence.Decision{}); err == nil {
			t.Fatal("absent run admitted")
		}
		r.Interrupt()
		if r.Observe(r.Scope(), egressevidence.CoverageSegment{}) == nil {
			t.Fatal("accepted observation")
		}
		if a, b := r.Seal(); !a.IsZero() || !b.IsZero() || r.Report().Status != "unverified" {
			t.Fatal("absent run trusted")
		}
	}
	for _, p := range []*Pending{nil, {}} {
		if p.Finish(t.Context(), egressevidence.Outcome{}) == nil {
			t.Fatal("absent ticket confirmed")
		}
	}
}

func TestRunScopeBeforeBinding(t *testing.T) {
	cfg, _ := fixture(t, t.TempDir())
	if _, err := NewRun(cfg, egressevidence.HealthScope{}, true); err == nil || cfg.Recorder.SessionID() != "" {
		t.Fatal("invalid scope consumed recorder")
	}
	scope := egressevidence.HealthScope{Generation: 1, SessionID: "sample", AgentID: "sample", DestinationID: "sample"}
	if _, err := NewRun(cfg, scope, true); err != nil {
		t.Fatal(err)
	}
}

func TestRunConcurrentWrites(t *testing.T) {
	for _, required := range []bool{false, true} {
		t.Run(map[bool]string{false: "best_effort", true: "required"}[required], func(t *testing.T) {
			r, d := sampleRun(t, required)
			other := d
			other.DecisionID = "01990000-0000-7000-8000-000000000009"
			var a, b *Pending
			overlap := func(first, second func() error) {
				t.Helper()
				entered, release := make(chan struct{}), make(chan struct{})
				unblock := sync.OnceFunc(func() { close(release) })
				defer unblock()
				var once sync.Once
				r.writer.cfg.Recorder.SetSyncForTest(func(*os.File) error { once.Do(func() { close(entered); <-release }); return nil })
				done := make(chan error, 2)
				go func() { done <- first() }()
				select {
				case <-entered:
				case err := <-done:
					t.Fatalf("first append returned before sync: %v", err)
				case <-time.After(testwait.Deadline(5 * time.Second)):
					t.Fatal("sync did not start")
				}
				go func() { done <- second() }()
				testwait.For(t, 5*time.Second, func() bool {
					r.mu.Lock()
					defer r.mu.Unlock()
					return r.active == 2 || len(done) > 0
				}, "second append did not start")
				unblock()
				for range 2 {
					if err := <-done; err != nil {
						t.Fatalf("overlap: %v", err)
					}
				}
			}
			overlap(func() error { var err error; a, err = r.Before(t.Context(), d); return err }, func() error { var err error; b, err = r.Before(t.Context(), other); return err })
			if a == nil || b == nil {
				t.Fatal("missing intent")
			}
			out := egressevidence.Outcome{Release: egressevidence.ReleaseComplete, ByteForm: egressevidence.ByteFormOriginal}
			overlap(func() error { return a.Finish(t.Context(), out) }, func() error { return b.Finish(t.Context(), out) })
			start, end := r.Seal()
			if err := r.Observe(r.Scope(), egressevidence.CoverageSegment{SiteID: d.SiteID, Start: start, End: end, State: egressevidence.CoverageComplete}); err != nil {
				t.Fatal(err)
			}
			if got := r.Report(); got.Status != "findings" || got.Observed.Decisions != 2 || !got.Observed.PairedAll {
				t.Fatalf("lost paired evidence: %+v", got)
			}
		})
	}
}

func TestRunWaitingAdmission(t *testing.T) {
	for _, mode := range []string{"seal", "cancel", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			r, d := sampleRun(t, true)
			r.appendSlot <- struct{}{}
			defer func() { <-r.appendSlot }()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if mode == "timeout" {
				r.writer.cfg.Timeout = time.Millisecond
			}
			done := make(chan error, 1)
			go func() { _, err := r.Before(ctx, d); done <- err }()
			testwait.For(t, 5*time.Second, func() bool {
				r.mu.Lock()
				defer r.mu.Unlock()
				return r.active == 1 || len(done) > 0
			}, "no admission")
			switch mode {
			case "seal":
				r.Seal()
			case "cancel":
				cancel()
			}
			select {
			case err := <-done:
				if !errors.Is(err, ErrWriterUnavailable) || !r.interrupted.Load() || r.writer.HealthError() != nil || r.writer.count != 0 {
					t.Fatalf("waiting failure: %v", err)
				}
			case <-time.After(testwait.Deadline(time.Second)):
				t.Fatal("waiting append did not stop")
			}
		})
	}
}

func TestRunReadbackRefusesV3(t *testing.T) {
	r, d := sampleRun(t, true)
	start, end := r.Seal()
	if err := r.Observe(r.Scope(), egressevidence.CoverageSegment{SiteID: d.SiteID, Start: start, End: end, State: egressevidence.CoverageComplete}); err != nil {
		t.Fatal(err)
	}
	if r.Report().Status != "checked_no_findings" {
		t.Fatal("expected healthy empty session")
	}
	path, _ := testreceipt.V3(t, t.TempDir(), false)
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(r.writer.cfg.Recorder.Dir(), "evidence-"+r.Scope().RunID+"-1.jsonl")
	if err := os.WriteFile(target, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if r.Report().Status != "unverified" {
		t.Fatal("treated v3 stream as empty decision history")
	}
}

func TestRunAdmissionKeepsWriteBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, d := sampleRun(t, true)
		r.writer.cfg.Timeout = time.Second
		r.appendSlot <- struct{}{}
		r.writer.cfg.Recorder.SetSyncForTest(func(*os.File) error {
			<-time.After(100 * time.Millisecond)
			return nil
		})
		done := make(chan error, 1)
		go func() { _, err := r.Before(t.Context(), d); done <- err }()
		synctest.Wait()
		<-time.After(950 * time.Millisecond)
		<-r.appendSlot
		if err := <-done; err != nil || r.writer.HealthError() != nil {
			t.Fatalf("queued confirmation: %v, health: %v", err, r.writer.HealthError())
		}
	})
}

func TestRunRetireDrainsPinnedUsersAndPreservesCapacityOutcomes(t *testing.T) {
	cfg, d := fixture(t, t.TempDir())
	cfg.MaxDecisions = 1
	r, err := NewRun(cfg, egressevidence.HealthScope{Generation: 1, SessionID: "sample", AgentID: "sample", DestinationID: "sample"}, true)
	if err != nil {
		t.Fatal(err)
	}
	release, ok := r.BeginUse()
	if !ok {
		t.Fatal("BeginUse failed on active run")
	}
	ticket, err := r.BeforeRotatable(t.Context(), d)
	if err != nil || ticket == nil {
		t.Fatalf("first BeforeRotatable = (%v, %v), want ticket", ticket, err)
	}
	d2 := d
	d2.DecisionID = "01990000-0000-7000-8000-000000000099"
	if _, capErr := r.BeforeRotatable(t.Context(), d2); !errors.Is(capErr, ErrWriterCapacity) {
		t.Fatalf("second BeforeRotatable err = %v, want ErrWriterCapacity", capErr)
	}
	if r.Interrupted() {
		t.Fatal("BeforeRotatable interrupted full run before caller could rotate")
	}

	retireDone := make(chan bool, 1)
	go func() { retireDone <- r.BeginRetire(t.Context()) }()
	testwait.For(t, 2*time.Second, func() bool {
		rel2, ok2 := r.BeginUse()
		if ok2 {
			rel2()
			return false
		}
		return true
	}, "BeginRetire stops new BeginUse")

	select {
	case <-retireDone:
		t.Fatal("BeginRetire returned while pinned user was still active")
	default:
	}

	if err := ticket.Finish(t.Context(), egressevidence.Outcome{
		Release:  egressevidence.ReleaseComplete,
		ByteForm: egressevidence.ByteFormOriginal,
	}); err != nil {
		t.Fatalf("Finish on retiring full run: %v", err)
	}
	release()

	select {
	case drained := <-retireDone:
		if !drained {
			t.Fatal("BeginRetire did not report clean drain")
		}
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("BeginRetire did not unblock after release")
	}
	start, end := r.Seal()
	if err := r.Observe(r.Scope(), egressevidence.CoverageSegment{SiteID: d.SiteID, Start: start, End: end, State: egressevidence.CoverageComplete}); err != nil {
		t.Fatal(err)
	}
	if got := r.Report(); got.Status != "findings" || !got.Observed.PairedAll || got.Observed.Decisions != 1 {
		t.Fatalf("report = %+v, want findings with 1 paired decision", got)
	}
}

func TestRunActivateSetsStartUntilUsedOrSealed(t *testing.T) {
	r, _ := sampleRun(t, true)
	origStart := r.Start()
	later := origStart.Add(2 * time.Second).UTC()
	if got := r.Activate(later); !got.Equal(later) || !r.Start().Equal(later) {
		t.Fatalf("Activate before use = (%v, start=%v), want %v", got, r.Start(), later)
	}
	release, ok := r.BeginUse()
	if !ok {
		t.Fatal("BeginUse failed")
	}
	evenLater := later.Add(5 * time.Second).UTC()
	if got := r.Activate(evenLater); !got.Equal(later) || !r.Start().Equal(later) {
		t.Fatalf("Activate while in use = (%v, start=%v), want unchanged %v", got, r.Start(), later)
	}
	release()
	if got := r.Activate(evenLater); !got.Equal(later) || !r.Start().Equal(later) {
		t.Fatalf("Activate after completed admission = (%v, start=%v), want unchanged %v", got, r.Start(), later)
	}
	_, _ = r.Seal()
	if got := r.Activate(evenLater); !got.Equal(later) || !r.Start().Equal(later) {
		t.Fatalf("Activate after Seal = (%v, start=%v), want unchanged %v", got, r.Start(), later)
	}
}

// lateCancelCtx reports the caller's cancellation only after its first Err
// check, as if the caller cancelled once the writer's queue timeout had fired
// but before the waiting goroutine resumed.
type lateCancelCtx struct {
	context.Context
	checks atomic.Int32
}

func (c *lateCancelCtx) Err() error {
	if c.checks.Add(1) > 1 {
		return context.Canceled
	}
	return c.Context.Err()
}

// flagCancelCtx reports the caller's cancellation through Err only once the
// flag is set. Done never closes, so the cancellation cannot reach a derived
// context's cause: it models a caller that cancels after the writer's own
// budget already expired, without racing the timer goroutine.
type flagCancelCtx struct {
	context.Context
	cancelled atomic.Bool
}

func (c *flagCancelCtx) Err() error {
	if c.cancelled.Load() {
		return context.Canceled
	}
	return c.Context.Err()
}

func TestRunBeforeRotatableCancelable(t *testing.T) {
	for _, required := range []bool{true, false} {
		name := "best_effort"
		if required {
			name = "required"
		}
		t.Run("queued_cancel_preserves_run/"+name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r, d := sampleRun(t, required)
				r.appendSlot <- struct{}{}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan error, 1)
				go func() {
					ticket, err := r.BeforeRotatableCancelable(ctx, d)
					if ticket != nil {
						done <- errors.New("unexpected ticket on cancelled admission")
						return
					}
					done <- err
				}()
				// Wait returns once the caller is durably blocked on the held
				// append slot, so the cancellation lands on a queued admission.
				synctest.Wait()
				if len(done) != 0 {
					t.Fatalf("caller returned before cancellation: %v", <-done)
				}
				cancel()
				if err := <-done; !errors.Is(err, context.Canceled) {
					t.Fatalf("queued cancel err = %v, want %v", err, context.Canceled)
				}
				<-r.appendSlot
				if r.Interrupted() || r.HealthError() != nil || r.writer.count != 0 {
					t.Fatalf("queued cancel damaged run: interrupted=%t health=%v count=%d", r.Interrupted(), r.HealthError(), r.writer.count)
				}
				ticket, err := r.BeforeRotatableCancelable(t.Context(), d)
				if err != nil || ticket == nil {
					t.Fatalf("follow-up admission = (%v, %v), want ticket", ticket, err)
				}
				if err := ticket.Finish(t.Context(), egressevidence.Outcome{
					Release:  egressevidence.ReleaseComplete,
					ByteForm: egressevidence.ByteFormOriginal,
				}); err != nil {
					t.Fatalf("follow-up Finish: %v", err)
				}
				// Fake time only moves when the bubble sleeps, and a closed run
				// needs a window with positive length.
				<-time.After(time.Millisecond)
				start, end := r.Seal()
				if err := r.Observe(r.Scope(), egressevidence.CoverageSegment{SiteID: d.SiteID, Start: start, End: end, State: egressevidence.CoverageComplete}); err != nil {
					t.Fatal(err)
				}
				if got := r.Report(); got.Status != "findings" || !got.Observed.PairedAll || got.Observed.Decisions != 1 {
					t.Fatalf("report = %+v, want findings with 1 paired decision", got)
				}
			})
		})
	}

	for _, mode := range []string{"timeout", "seal"} {
		t.Run("queued_"+mode+"_still_interrupts", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r, d := sampleRun(t, true)
				r.appendSlot <- struct{}{}
				defer func() { <-r.appendSlot }()
				if mode == "timeout" {
					r.writer.cfg.Timeout = time.Millisecond
				}
				done := make(chan error, 1)
				go func() {
					_, err := r.BeforeRotatableCancelable(t.Context(), d)
					done <- err
				}()
				// The caller is durably blocked on the held append slot before
				// the seal; the timeout case expires in fake time while blocked.
				synctest.Wait()
				if mode == "seal" {
					if len(done) != 0 {
						t.Fatalf("caller returned before seal: %v", <-done)
					}
					r.Seal()
				}
				if err := <-done; !errors.Is(err, ErrWriterUnavailable) || !r.Interrupted() {
					t.Fatalf("queued %s = (err=%v, interrupted=%t), want ErrWriterUnavailable + interrupted", mode, err, r.Interrupted())
				}
			})
		})
	}

	t.Run("queue_timeout_wins_over_late_cancel", func(t *testing.T) {
		r, d := sampleRun(t, true)
		r.appendSlot <- struct{}{}
		defer func() { <-r.appendSlot }()
		r.writer.cfg.Timeout = time.Millisecond
		// The caller's cancellation becomes visible only after the writer's
		// queue timeout has fired and the first context check has passed.
		ctx := &lateCancelCtx{Context: t.Context()}
		done := make(chan error, 1)
		go func() {
			ticket, err := r.BeforeRotatableCancelable(ctx, d)
			if ticket != nil {
				err = errors.New("unexpected ticket on timed-out admission")
			}
			done <- err
		}()
		select {
		case err := <-done:
			if !errors.Is(err, ErrWriterUnavailable) || errors.Is(err, context.Canceled) || !r.Interrupted() ||
				r.writer.HealthError() != nil || r.writer.count != 0 {
				t.Fatalf("queue timeout then cancel = (err=%v, interrupted=%t, writerHealth=%v), want unavailable + interrupted", err, r.Interrupted(), r.writer.HealthError())
			}
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("queue timeout did not return")
		}
	})

	// The writer's own budget can expire while its append is still waiting on
	// the writer lock. That is storage unavailability, not a caller
	// cancellation, even when the caller cancels before the write returns.
	t.Run("pre_append_write_timeout", func(t *testing.T) {
		// parkedWrite parks BeforeRotatableCancelable inside Writer.Write, behind
		// the held writer lock, and returns once it is parked there.
		parkedWrite := func(t *testing.T, ctx context.Context, timeout time.Duration) (r *Run, result <-chan error, unlock func()) {
			t.Helper()
			r, d := sampleRun(t, true)
			r.writer.cfg.Timeout = timeout
			r.writer.mu.Lock()
			unlock = sync.OnceFunc(r.writer.mu.Unlock)
			t.Cleanup(unlock)
			done := make(chan error, 1)
			go func() {
				ticket, err := r.BeforeRotatableCancelable(ctx, d)
				if ticket != nil {
					err = errors.New("unexpected ticket on an unavailable writer")
				}
				done <- err
			}()
			testwait.For(t, 5*time.Second, func() bool {
				buf := make([]byte, 1<<18)
				for {
					n := runtime.Stack(buf, true)
					if n < len(buf) {
						return strings.Contains(string(buf[:n]), "egresswriter.(*Writer).Write(")
					}
					buf = make([]byte, len(buf)*2)
				}
			}, "write did not reach the writer lock")
			return r, done, unlock
		}
		await := func(t *testing.T, result <-chan error) error {
			t.Helper()
			select {
			case err := <-result:
				return err
			case <-time.After(testwait.Deadline(5 * time.Second)):
				t.Fatal("write did not return after the writer lock was released")
				return nil
			}
		}

		t.Run("budget_expires_then_caller_cancels", func(t *testing.T) {
			timeout := 10 * time.Millisecond
			ctx := &flagCancelCtx{Context: t.Context()}
			r, result, unlock := parkedWrite(t, ctx, timeout)
			// The writer's budget started before the write parked, so waiting
			// out the whole budget again guarantees it has expired.
			<-time.After(testwait.Deadline(10 * timeout))
			ctx.cancelled.Store(true)
			unlock()
			err := await(t, result)
			if !errors.Is(err, ErrWriterUnavailable) || errors.Is(err, context.Canceled) {
				t.Fatalf("pre-append timeout then cancel err = %v, want unavailable and not a cancellation", err)
			}
			if !r.Interrupted() {
				t.Fatal("pre-append write timeout did not interrupt the run")
			}
			if r.writer.HealthError() != nil || r.writer.count != 0 {
				t.Fatalf("pre-append write timeout left writer health=%v count=%d, want a healthy empty writer", r.writer.HealthError(), r.writer.count)
			}
		})

		t.Run("caller_cancels_first", func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			r, result, unlock := parkedWrite(t, ctx, testwait.Deadline(time.Hour))
			cancel()
			unlock()
			if err := await(t, result); !errors.Is(err, context.Canceled) {
				t.Fatalf("caller cancel err = %v, want %v", err, context.Canceled)
			}
			if r.Interrupted() || r.writer.HealthError() != nil || r.writer.count != 0 {
				t.Fatalf("caller cancel damaged run: interrupted=%t health=%v count=%d", r.Interrupted(), r.writer.HealthError(), r.writer.count)
			}
		})
	})

	t.Run("own_budget_expiry_classification", func(t *testing.T) {
		cause := errors.New("own budget")
		t.Run("timeout_then_caller_cancel", func(t *testing.T) {
			parent, cancel := context.WithCancel(t.Context())
			child, stop := context.WithTimeoutCause(parent, time.Millisecond, cause)
			defer stop()
			<-child.Done()
			cancel()
			if !ownBudgetExpired(parent, child, cause) {
				t.Fatal("own timeout lost to a later caller cancellation")
			}
		})
		t.Run("caller_cancel_first", func(t *testing.T) {
			parent, cancel := context.WithCancel(t.Context())
			child, stop := context.WithTimeoutCause(parent, time.Hour, cause)
			defer stop()
			cancel()
			<-child.Done()
			if ownBudgetExpired(parent, child, cause) {
				t.Fatal("caller cancellation reported as own timeout")
			}
		})
		t.Run("caller_deadline_first", func(t *testing.T) {
			parent, cancel := context.WithTimeout(t.Context(), time.Millisecond)
			defer cancel()
			child, stop := context.WithTimeoutCause(parent, time.Hour, cause)
			defer stop()
			<-child.Done()
			if ownBudgetExpired(parent, child, cause) {
				t.Fatal("caller deadline reported as own timeout")
			}
		})
	})

	t.Run("cancel_during_sync_still_confirms", func(t *testing.T) {
		r, d := sampleRun(t, true)
		entered, release := make(chan struct{}), make(chan struct{})
		enter := sync.OnceFunc(func() { close(entered) })
		unblock := sync.OnceFunc(func() { close(release) })
		defer unblock()
		r.writer.cfg.Recorder.SetSyncForTest(func(f *os.File) error { enter(); <-release; return f.Sync() })
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		type admission struct {
			ticket *Pending
			err    error
		}
		done := make(chan admission, 1)
		go func() {
			ticket, err := r.BeforeRotatableCancelable(ctx, d)
			done <- admission{ticket, err}
		}()
		select {
		case <-entered:
		case got := <-done:
			t.Fatalf("returned before sync: %v", got.err)
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("sync did not start")
		}
		cancel()
		// The record isn't durable yet, so the caller must still be waiting.
		select {
		case got := <-done:
			t.Fatalf("returned before the record was durable: %v", got.err)
		case <-time.After(20 * time.Millisecond):
		}
		unblock()
		var got admission
		select {
		case got = <-done:
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("append did not settle")
		}
		if got.err != nil || got.ticket == nil || r.Interrupted() || r.HealthError() != nil {
			t.Fatalf("cancel during append = (%v, interrupted=%t, health=%v), want a ticket and a healthy run", got.err, r.Interrupted(), r.HealthError())
		}
		if err := got.ticket.Finish(context.WithoutCancel(ctx), egressevidence.Outcome{Release: egressevidence.ReleaseNone, ByteForm: egressevidence.ByteFormNone}); err != nil {
			t.Fatalf("outcome: %v", err)
		}
		d.DecisionID = "01990000-0000-7000-8000-000000000098"
		if ticket, err := r.BeforeRotatableCancelable(t.Context(), d); err != nil || ticket == nil {
			t.Fatalf("next caller = (%v, %v), want a ticket", ticket, err)
		}
	})

	t.Run("capacity_still_rotatable", func(t *testing.T) {
		cfg, d := fixture(t, t.TempDir())
		cfg.MaxDecisions = 1
		r, err := NewRun(cfg, egressevidence.HealthScope{Generation: 1, SessionID: "sample", AgentID: "sample", DestinationID: "sample"}, true)
		if err != nil {
			t.Fatal(err)
		}
		ticket, err := r.BeforeRotatableCancelable(t.Context(), d)
		if err != nil || ticket == nil {
			t.Fatalf("first BeforeRotatableCancelable = (%v, %v), want ticket", ticket, err)
		}
		d2 := d
		d2.DecisionID = "01990000-0000-7000-8000-000000000098"
		if _, capErr := r.BeforeRotatableCancelable(t.Context(), d2); !errors.Is(capErr, ErrWriterCapacity) || r.Interrupted() {
			t.Fatalf("capacity = (err=%v, interrupted=%t), want ErrWriterCapacity without interrupt", capErr, r.Interrupted())
		}
	})
}

func TestRunWriterHealthErrorSeparatesInterruptFromWriterFault(t *testing.T) {
	var nilRun *Run
	if !errors.Is(nilRun.WriterHealthError(), ErrWriterUnavailable) {
		t.Fatalf("nil WriterHealthError = %v, want ErrWriterUnavailable", nilRun.WriterHealthError())
	}
	r, _ := sampleRun(t, true)
	r.Interrupt()
	if !errors.Is(r.HealthError(), ErrWriterUnavailable) {
		t.Fatalf("HealthError after Interrupt = %v, want ErrWriterUnavailable", r.HealthError())
	}
	if err := r.WriterHealthError(); err != nil {
		t.Fatalf("WriterHealthError after report-only Interrupt = %v, want nil", err)
	}
}
