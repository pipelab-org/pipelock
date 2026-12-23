// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package egresswriter

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/contract/egress"
	"github.com/luckyPipewrench/pipelock/internal/contract/proxydecision"
	"github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func fixture(t *testing.T, dir string) (WriterConfig, egressevidence.Decision) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := recorder.New(recorder.Config{Enabled: true, Dir: dir}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close() })
	raw, err := os.ReadFile("../../egressevidence/testdata/decision-v1/redacted-network-intent.json")
	if err != nil {
		t.Fatal(err)
	}
	d, err := egressevidence.ParseDecision(raw)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := egressevidence.NewRegistry([]egressevidence.Site{{
		ID: d.SiteID, Plane: d.Plane, Transport: d.Transport, Location: d.Location, View: d.View, Boundary: d.Boundary,
	}})
	if err != nil {
		t.Fatal(err)
	}
	return WriterConfig{
		Registry: reg, Recorder: rec, Session: "sample", Principal: "operator", Actor: "sample",
		PolicyHash: "sha256:" + strings.Repeat("a", 64), Signer: proxydecision.NewKeyedSigner(priv), PublicKey: pub, Timeout: 5 * time.Second, MaxDecisions: 2,
		Authorize: func(r egressevidence.Decision) bool { return r.RuleID == d.RuleID && r.DestinationRedaction != nil },
	}, d
}

func openWriter(t *testing.T, cfg WriterConfig) *Writer {
	t.Helper()
	w, err := NewWriter(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func TestConfirmedChain(t *testing.T) {
	dir := t.TempDir()
	cfg, d := fixture(t, dir)
	w := openWriter(t, cfg)
	if _, _, _, err := w.Checkpoint(); err == nil {
		t.Fatal("empty stream returned checkpoint")
	}
	outcome := d
	outcome.Phase = egressevidence.PhaseOutcome
	outcome.Outcome = &egressevidence.Outcome{Release: egressevidence.ReleaseNone, ByteForm: egressevidence.ByteFormNone}
	if err := w.Write(t.Context(), outcome); !errors.Is(err, ErrDecisionRejected) {
		t.Fatalf("unpaired outcome: %v", err)
	}
	for _, item := range []egressevidence.Decision{d, d, outcome, outcome, d} {
		if err := w.Write(t.Context(), item); err != nil {
			t.Fatal(err)
		}
	}
	changed := d
	changed.ActionID = "01990000-0000-7000-8000-000000000009"
	if err := w.Write(t.Context(), changed); !errors.Is(err, ErrDecisionRejected) {
		t.Fatal("conflicting retry accepted")
	}
	outcome.Outcome = &egressevidence.Outcome{Release: egressevidence.ReleaseComplete, ByteForm: egressevidence.ByteFormOriginal}
	if err := w.Write(t.Context(), outcome); !errors.Is(err, ErrDecisionRejected) {
		t.Fatal("conflicting outcome accepted")
	}
	requirePairedDecision(t, cfg, w)
	if _, err := NewWriter(cfg); err == nil {
		t.Fatal("second chain on the same recorder")
	}
	if err := cfg.Recorder.Close(); err != nil {
		t.Fatal(err)
	}
	next, _ := fixture(t, dir)
	if openWriter(t, next).Session() == w.Session() {
		t.Fatal("reused session")
	}
}

func requirePairedDecision(t *testing.T, cfg WriterConfig, w *Writer) {
	t.Helper()
	session, n, tip, err := w.Checkpoint()
	if err != nil || session != w.Session() || n != 2 || w.HealthError() != nil {
		t.Fatalf("checkpoint: %d %v", n, err)
	}
	q, err := recorder.QuerySession(cfg.Recorder.Dir(), session, nil)
	if err != nil || q.Truncated || len(q.Entries) != 2 {
		t.Fatalf("readback: %v", err)
	}
	scope := egress.ReadScope{Registry: cfg.Registry, PublicKey: cfg.PublicKey, Principal: cfg.Principal, Actor: cfg.Actor, PolicyHash: cfg.PolicyHash, LastHash: tip}
	records := [][]byte{q.Entries[0].RawDetail, q.Entries[1].RawDetail}
	got, err := egress.ReadDecisions(scope, records)
	if err != nil || !got.PairedAll || got.Decisions != 1 || got.Paired != 1 {
		t.Fatalf("readback: %+v %v", got, err)
	}
	if _, err := egress.ReadDecisions(scope, records[:1]); err == nil {
		t.Fatal("missing tail accepted")
	}
}

func TestRejectedOutcomeAllowsCorrection(t *testing.T) {
	cfg, d := fixture(t, t.TempDir())
	rejected := false
	cfg.Authorize = func(candidate egressevidence.Decision) bool {
		if candidate.Outcome != nil && candidate.Outcome.Release == egressevidence.ReleaseUnknown {
			rejected = true
			return false
		}
		return true
	}
	w := openWriter(t, cfg)
	if err := w.Write(t.Context(), d); err != nil {
		t.Fatal(err)
	}
	session, count, tip, err := w.Checkpoint()
	if err != nil || count != 1 {
		t.Fatalf("intent checkpoint: %d %v", count, err)
	}
	d.Phase = egressevidence.PhaseOutcome
	d.Outcome = &egressevidence.Outcome{Release: egressevidence.ReleaseUnknown, ByteForm: egressevidence.ByteFormUnknown}
	if err := w.Write(t.Context(), d); !errors.Is(err, ErrDecisionRejected) || !rejected {
		t.Fatalf("expected authorizer rejection: %v", err)
	}
	if id, n, hash, err := w.Checkpoint(); err != nil || id != session || n != count || hash != tip {
		t.Fatal("rejection changed the confirmed checkpoint")
	}
	d.Outcome = &egressevidence.Outcome{Release: egressevidence.ReleaseNone, ByteForm: egressevidence.ByteFormNone}
	if err := w.Write(t.Context(), d); err != nil {
		t.Fatalf("corrected outcome: %v", err)
	}
	requirePairedDecision(t, cfg, w)
}

func TestLimits(t *testing.T) {
	cfg, d := fixture(t, t.TempDir())
	cfg.MaxDecisions = 1
	w := openWriter(t, cfg)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := w.Write(ctx, d); !errors.Is(err, ErrWriterUnavailable) {
		t.Fatal("canceled write admitted")
	}
	bad := d
	bad.SiteID = "other"
	if err := w.Write(t.Context(), bad); !errors.Is(err, ErrDecisionRejected) {
		t.Fatal("unregistered site admitted")
	}
	bad = d
	bad.RuleID = "another"
	if err := w.Write(t.Context(), bad); !errors.Is(err, ErrDecisionRejected) {
		t.Fatal("unresolved policy admitted")
	}
	if err := w.Write(t.Context(), d); err != nil {
		t.Fatal(err)
	}
	bad = d
	bad.DecisionID = "01990000-0000-7000-8000-000000000009"
	if err := w.Write(t.Context(), bad); !errors.Is(err, ErrWriterCapacity) || !errors.Is(w.HealthError(), ErrWriterCapacity) {
		t.Fatal("admitted beyond capacity")
	}
	if err := w.Write(t.Context(), d); err != nil {
		t.Fatal(err)
	}
	d.Phase = egressevidence.PhaseOutcome
	d.Outcome = &egressevidence.Outcome{Release: egressevidence.ReleaseNone, ByteForm: egressevidence.ByteFormNone}
	if err := w.Write(t.Context(), d); err != nil {
		t.Fatal(err)
	}
}

func TestHeldConfirmation(t *testing.T) {
	cfg, d := fixture(t, t.TempDir())
	entered, release := make(chan struct{}), make(chan struct{})
	enter := sync.OnceFunc(func() { close(entered) })
	unblock := sync.OnceFunc(func() { close(release) })
	cfg.Recorder.SetSyncForTest(func(f *os.File) error { enter(); <-release; return f.Sync() })
	defer unblock()
	w := openWriter(t, cfg)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- w.Write(ctx, d) }()
	select {
	case <-entered:
	case err := <-result:
		t.Fatalf("returned before sync: %v", err)
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("no sync")
	}
	if err := w.Write(t.Context(), d); !errors.Is(err, ErrWriterBusy) {
		t.Fatalf("concurrent: %v", err)
	}
	if _, _, _, err := w.Checkpoint(); err == nil {
		t.Fatal("unconfirmed checkpoint")
	}
	// The caller leaving doesn't settle the record: Write waits for storage,
	// then confirms it.
	cancel()
	select {
	case err := <-result:
		t.Fatalf("returned before the record was durable: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	unblock()
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("held write: %v", err)
		}
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("held write did not settle")
	}
	if _, n, _, err := w.Checkpoint(); err != nil || n != 1 || w.HealthError() != nil {
		t.Fatalf("checkpoint count %d: %v, health %v", n, err, w.HealthError())
	}
}

func TestWriterPrerequisites(t *testing.T) {
	cfg, _ := fixture(t, t.TempDir())
	nop, err := recorder.New(recorder.Config{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*WriterConfig){
		"missing recorder":     func(c *WriterConfig) { c.Recorder = nil },
		"disabled recorder":    func(c *WriterConfig) { c.Recorder = nop },
		"missing registry":     func(c *WriterConfig) { c.Registry = nil },
		"empty registry":       func(c *WriterConfig) { c.Registry = &egressevidence.Registry{} },
		"missing signer":       func(c *WriterConfig) { c.Signer = nil },
		"missing pinned key":   func(c *WriterConfig) { c.PublicKey = nil },
		"missing authorizer":   func(c *WriterConfig) { c.Authorize = nil },
		"no session":           func(c *WriterConfig) { c.Session = "" },
		"no actor":             func(c *WriterConfig) { c.Actor = "" },
		"no principal":         func(c *WriterConfig) { c.Principal = "" },
		"no timeout":           func(c *WriterConfig) { c.Timeout = 0 },
		"no decision capacity": func(c *WriterConfig) { c.MaxDecisions = 0 },
		"invalid policy":       func(c *WriterConfig) { c.PolicyHash = "invalid" },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := cfg
			change(&invalid)
			if _, err := NewWriter(invalid); !errors.Is(err, ErrWriterUnavailable) {
				t.Fatalf("admitted: %v", err)
			}
		})
	}
}

func TestUnconfirmedWriteQuarantinesSession(t *testing.T) {
	for name, change := range map[string]func(*WriterConfig){
		"wrong key": func(c *WriterConfig) { c.PublicKey = make(ed25519.PublicKey, ed25519.PublicKeySize) },
		"sign":      func(c *WriterConfig) { c.Signer = failedSigner{} },
		"sync": func(c *WriterConfig) {
			c.Recorder.SetSyncForTest(func(*os.File) error { return errors.New("private sync error") })
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, d := fixture(t, t.TempDir())
			change(&cfg)
			attempts := 0
			cfg.Authorize = func(egressevidence.Decision) bool { attempts++; return true }
			var reasons []string
			cfg.OnUnavailable = func(reason string) { reasons = append(reasons, reason) }
			w := openWriter(t, cfg)
			for range 2 {
				if err := w.Write(t.Context(), d); !errors.Is(err, ErrWriterUnavailable) || strings.Contains(err.Error(), "private") {
					t.Fatalf("bad failure result: %v", err)
				}
			}
			if !errors.Is(w.HealthError(), ErrWriterUnavailable) || attempts != 1 {
				t.Fatalf("quarantine missing: %d attempts", attempts)
			}
			if len(reasons) != 1 || reasons[0] != reasonAppendUnconfirmed {
				t.Fatalf("fault reports %q, want one fixed reason", reasons)
			}
			if _, _, _, err := w.Checkpoint(); err == nil {
				t.Fatal("issued checkpoint")
			}
		})
	}
}

func TestWriterDeadline(t *testing.T) {
	cfg, d := fixture(t, t.TempDir())
	release := make(chan struct{})
	defer close(release)
	cfg.Authorize = func(egressevidence.Decision) bool { <-release; return true }
	cfg.Timeout = 100 * time.Millisecond
	reported := make(chan string, 2)
	cfg.OnUnavailable = func(reason string) { reported <- reason }
	w := openWriter(t, cfg)
	result := make(chan error, 1)
	go func() { result <- w.Write(t.Context(), d) }()
	select {
	case err := <-result:
		if !errors.Is(err, ErrWriterUnavailable) || !errors.Is(w.HealthError(), ErrWriterUnavailable) {
			t.Fatal("unconfirmed writer not quarantined")
		}
		if len(reported) != 1 || <-reported != reasonAppendTimeout {
			t.Fatal("timed-out append was not reported once")
		}
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("writer hung past its deadline")
	}
}

// A caller that goes away after its append has started must not cost later
// callers the writer: the append still finishes and is confirmed.
func TestCallerCancelDuringAppendKeepsWriter(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*WriterConfig, func())
	}{
		"cancelled while authorizing": {change: func(c *WriterConfig, stop func()) {
			c.Authorize = func(egressevidence.Decision) bool { stop(); return true }
		}},
		"cancelled while syncing": {change: func(c *WriterConfig, stop func()) {
			c.Recorder.SetSyncForTest(func(f *os.File) error { stop(); return f.Sync() })
		}},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, d := fixture(t, t.TempDir())
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			cfg.Authorize = func(egressevidence.Decision) bool { return true }
			tc.change(&cfg, cancel)
			w := openWriter(t, cfg)
			if err := w.Write(ctx, d); err != nil {
				t.Fatalf("append that completed after cancellation: %v", err)
			}
			if ctx.Err() == nil {
				t.Fatal("caller was not cancelled during the append")
			}
			if err := w.HealthError(); err != nil {
				t.Fatalf("caller cancellation disabled the writer: %v", err)
			}
			d.Phase = egressevidence.PhaseOutcome
			d.Outcome = &egressevidence.Outcome{Release: egressevidence.ReleaseNone, ByteForm: egressevidence.ByteFormNone}
			if err := w.Write(t.Context(), d); err != nil {
				t.Fatalf("next append: %v", err)
			}
			if _, n, _, err := w.Checkpoint(); err != nil || n != 2 {
				t.Fatalf("checkpoint count %d: %v", n, err)
			}
		})
	}
}

// Cancellation must not hide a real storage fault, extend the writer's own
// time limit, or let a cancelled caller start an append.
func TestCallerCancelStillFailsClosed(t *testing.T) {
	t.Run("storage fault", func(t *testing.T) {
		cfg, d := fixture(t, t.TempDir())
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		cfg.Authorize = func(egressevidence.Decision) bool { cancel(); return true }
		cfg.Recorder.SetSyncForTest(func(*os.File) error { return errors.New("sync failed") })
		w := openWriter(t, cfg)
		if !errors.Is(w.Write(ctx, d), ErrWriterUnavailable) || !errors.Is(w.HealthError(), ErrWriterUnavailable) {
			t.Fatal("storage fault did not disable the writer")
		}
	})
	t.Run("stalled storage", func(t *testing.T) {
		cfg, d := fixture(t, t.TempDir())
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		release := make(chan struct{})
		defer close(release)
		cfg.Authorize = func(egressevidence.Decision) bool { cancel(); <-release; return true }
		cfg.Timeout = 100 * time.Millisecond
		w := openWriter(t, cfg)
		result := make(chan error, 1)
		go func() { result <- w.Write(ctx, d) }()
		select {
		case err := <-result:
			if !errors.Is(err, ErrWriterUnavailable) || !errors.Is(w.HealthError(), ErrWriterUnavailable) {
				t.Fatal("stalled append did not disable the writer")
			}
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("cancelled caller outlived the writer's time limit")
		}
	})
	t.Run("already cancelled", func(t *testing.T) {
		cfg, d := fixture(t, t.TempDir())
		cfg.Authorize = func(egressevidence.Decision) bool { t.Error("append started"); return true }
		w := openWriter(t, cfg)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if !errors.Is(w.Write(ctx, d), ErrWriterUnavailable) || w.HealthError() != nil {
			t.Fatal("cancelled caller was admitted or damaged the writer")
		}
	})
}

type failedSigner struct{}

func (failedSigner) KeyID() string               { return "sample" }
func (failedSigner) Sign([]byte) ([]byte, error) { return nil, errors.New("private signer error") }

func TestClosedRecorder(t *testing.T) {
	cfg, d := fixture(t, t.TempDir())
	w := openWriter(t, cfg)
	if err := cfg.Recorder.Close(); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(w.Write(t.Context(), d), ErrWriterUnavailable) || w.HealthError() == nil {
		t.Fatal("closed recorder confirmed write")
	}
}

func TestWriterAbsent(t *testing.T) {
	var w *Writer
	if !errors.Is(w.HealthError(), ErrWriterUnavailable) || !errors.Is(w.Write(t.Context(), egressevidence.Decision{}), ErrWriterUnavailable) {
		t.Fatal("missing writer reported success")
	}
	if _, _, _, err := w.Checkpoint(); !errors.Is(err, ErrWriterUnavailable) {
		t.Fatal("missing writer checkpoint")
	}
}

func TestCopyDecision(t *testing.T) {
	raw, err := os.ReadFile("../../egressevidence/testdata/decision-v1/raw-unrewritable-outcome.json")
	if err != nil {
		t.Fatal(err)
	}
	d, err := egressevidence.ParseDecision(raw)
	if err != nil {
		t.Fatal(err)
	}
	cloned := copyDecision(d)
	if cloned.RewriteFallback == d.RewriteFallback || *cloned.RewriteFallback != *d.RewriteFallback || cloned.Outcome == d.Outcome || *cloned.Outcome != *d.Outcome {
		t.Fatal("fallback or outcome aliases original")
	}
}

func TestContentRejectionAllowsNextDecision(t *testing.T) {
	cfg, d := fixture(t, t.TempDir())
	rules := config.Defaults()
	rules.Internal = nil
	rules.DLP.ScanEnv = false
	rules.DLP.Patterns = append(rules.DLP.Patterns, config.DLPPattern{Name: "sample", Regex: "exampleblockedmarker", Severity: config.SeverityHigh})
	sc := scanner.MustNew(rules)
	t.Cleanup(sc.Close)
	rec, err := recorder.NewWithScanner(recorder.Config{Enabled: true, Dir: t.TempDir(), Redact: true}, sc, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close() })
	cfg.Recorder = rec
	// Allow for the full scanner-backed reconstruction under race instrumentation.
	cfg.Timeout = time.Minute
	cfg.MaxDecisions = 3
	cfg.Authorize = func(egressevidence.Decision) bool { return true }
	w := openWriter(t, cfg)
	rejected := d
	rejected.RuleID = "exampleblockedmarker"
	if err := w.Write(t.Context(), rejected); !errors.Is(err, ErrDecisionRejected) {
		t.Fatalf("content rejection: %v", err)
	}
	if err := w.HealthError(); err != nil {
		t.Fatal(err)
	}
	if err := w.Write(t.Context(), d); err != nil {
		t.Fatalf("later clean write: %v", err)
	}
	d.Phase = egressevidence.PhaseOutcome
	d.Outcome = &egressevidence.Outcome{Release: egressevidence.ReleaseComplete, ByteForm: egressevidence.ByteFormOriginal}
	if err := w.Write(t.Context(), d); err != nil {
		t.Fatalf("later outcome: %v", err)
	}
	if err := w.HealthError(); err != nil {
		t.Fatal(err)
	}
	if _, n, _, err := w.Checkpoint(); err != nil || n != 2 {
		t.Fatalf("checkpoint count %d: %v", n, err)
	}
}

func TestRejectedBeforeAppend(t *testing.T) {
	for _, err := range []error{receiptcontent.ErrRejected, errors.Join(recorder.ErrEvidenceReadLimitExceeded, recorder.ErrSerializedEntryTooLarge)} {
		if !rejectedBeforeAppend(err) {
			t.Fatal("pre-append refusal classified as uncertain")
		}
	}
	for _, err := range []error{recorder.ErrDurability, recorder.ErrDurabilityInherited, recorder.ErrEvidenceReadLimitExceeded, context.DeadlineExceeded} {
		if rejectedBeforeAppend(err) {
			t.Fatal("uncertain append classified as a pre-append refusal")
		}
	}
}
