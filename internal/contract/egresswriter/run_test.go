// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package egresswriter

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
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
			if (state == "finding" || state == "intent" || state == "unknown") && got.Observed.Decisions != 1 {
				t.Fatal("known finding lost")
			}
			if _, err := r.Before(t.Context(), d); err == nil {
				t.Fatal("admitted after seal")
			}
		})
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
			if r.Report().Status != "unverified" {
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
	if _, err := NewRun(WriterConfig{}, egressevidence.HealthScope{}, true); err == nil {
		t.Fatal("absent writer")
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
