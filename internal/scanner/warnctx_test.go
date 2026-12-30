// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestWithDLPWarnContextNilUsesBackground(t *testing.T) {
	t.Parallel()

	wc := DLPWarnContext{
		Method:    http.MethodGet,
		URL:       "https://api.vendor.example/collect",
		Transport: "fetch",
		ClientIP:  "192.0.2.10",
	}
	var parent context.Context
	ctx := WithDLPWarnContext(parent, wc)
	if ctx == nil {
		t.Fatal("WithDLPWarnContext(nil parent) returned nil context")
	}
	got := DLPWarnContextFromCtx(ctx)
	if got != wc {
		t.Fatalf("round-trip from nil parent = %+v, want %+v", got, wc)
	}
}

func TestDLPWarnContextFromCtxNilAndUnset(t *testing.T) {
	t.Parallel()

	var unset context.Context
	if got := DLPWarnContextFromCtx(unset); got != (DLPWarnContext{}) {
		t.Fatalf("nil context = %+v, want zero value", got)
	}
	if got := DLPWarnContextFromCtx(context.Background()); got != (DLPWarnContext{}) {
		t.Fatalf("unset context = %+v, want zero value", got)
	}
}

func TestBufferDLPWarningsReplayAndNestedScan(t *testing.T) {
	sc := MustNew(config.Defaults())
	t.Cleanup(sc.Close)
	var calls atomic.Int64
	wc := DLPWarnContext{RequestID: "request-fixture", Transport: "intercept"}
	sc.SetDLPWarnHook(func(ctx context.Context, name, _ string) {
		calls.Add(1)
		if got := DLPWarnContextFromCtx(ctx); got.RequestID != wc.RequestID || got.Transport != wc.Transport {
			t.Errorf("warning attribution changed: %+v", got)
		}
		if name == "outer" {
			sc.emitDLPWarns(ctx, []WarnMatch{{PatternName: "nested", Severity: "info"}})
		}
	})
	ctx, replay := BufferDLPWarnings(WithDLPWarnContext(t.Context(), wc))
	var workers sync.WaitGroup
	for range 4 {
		workers.Go(func() { sc.emitDLPWarns(ctx, []WarnMatch{{PatternName: "outer", Severity: "info"}}) })
	}
	workers.Wait()
	if calls.Load() != 0 {
		t.Fatal("warning hook ran before request-thread replay")
	}
	replay()
	if calls.Load() != 8 {
		t.Fatalf("outer and nested warnings = %d, want 8", calls.Load())
	}
	replay()
	if calls.Load() != 8 {
		t.Fatal("replaying an empty buffer duplicated warnings")
	}
}

func TestBufferDLPWarningsNilContextAndCallbackPanic(t *testing.T) {
	sc := MustNew(config.Defaults())
	t.Cleanup(sc.Close)
	sc.SetDLPWarnHook(func(context.Context, string, string) { panic("callback fixture") })
	var unset context.Context
	ctx, replay := BufferDLPWarnings(unset)
	sc.emitDLPWarns(ctx, []WarnMatch{{PatternName: "fixture", Severity: "info"}})
	defer func() {
		if got := recover(); got != "callback fixture" {
			t.Fatalf("callback panic = %v", got)
		}
	}()
	replay()
}

func TestBufferInjectionWarningsDefersAndReplaysInOrder(t *testing.T) {
	t.Parallel()
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)

	var seen [][]string
	sc.SetInjectionWarnHook(func(_ context.Context, names []string) {
		seen = append(seen, slices.Clone(names))
	})

	ctxA, replayA := BufferInjectionWarnings(t.Context())
	ctxB, replayB := BufferInjectionWarnings(t.Context())

	sc.ReportInjectionWarnings(ctxB, []string{"pattern_b"})
	sc.ReportInjectionWarnings(ctxA, []string{"pattern_a"})
	if len(seen) != 0 {
		t.Fatalf("warnings fired before replay: %v", seen)
	}

	replayA()
	replayB()
	if len(seen) != 2 || !slices.Equal(seen[0], []string{"pattern_a"}) || !slices.Equal(seen[1], []string{"pattern_b"}) {
		t.Fatalf("replayed warnings = %v, want [[pattern_a] [pattern_b]]", seen)
	}

	// Second replay is a no-op.
	replayA()
	if len(seen) != 2 {
		t.Fatalf("second replay emitted duplicate warnings: %v", seen)
	}

	// Cancellation during replay stops remaining callbacks in the batch.
	cancelCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var cancelSeen int
	sc.SetInjectionWarnHook(func(_ context.Context, _ []string) {
		cancelSeen++
		cancel()
	})
	bufCtx, replayCancel := BufferInjectionWarnings(cancelCtx)
	sc.ReportInjectionWarnings(bufCtx, []string{"first"})
	sc.ReportInjectionWarnings(bufCtx, []string{"second"})
	replayCancel()
	if cancelSeen != 1 {
		t.Fatalf("canceled replay invoked hook %d times, want 1", cancelSeen)
	}
}

func TestBufferScanWarningsKeepsOrderAcrossKindsAndCancel(t *testing.T) {
	t.Parallel()
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)
	var seen []string
	sc.SetInjectionWarnHook(func(_ context.Context, names []string) { seen = append(seen, names...) })
	sc.SetDLPWarnHook(func(_ context.Context, name, _ string) { seen = append(seen, name) })

	parent, cancel := context.WithCancel(t.Context())
	ctx, replay := BufferScanWarnings(parent)
	sc.ReportInjectionWarnings(ctx, []string{"first"})
	sc.emitDLPWarns(ctx, []WarnMatch{{PatternName: "second"}})
	sc.ReportInjectionWarnings(ctx, []string{"third"})
	if len(seen) != 0 {
		t.Fatalf("warnings fired before replay: %v", seen)
	}
	cancel()
	replay()
	replay()
	if want := []string{"first", "second", "third"}; !slices.Equal(seen, want) {
		t.Fatalf("replayed %v, want %v", seen, want)
	}
}

func TestBufferScanWarningsContainsViewBuffers(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)
	var seen []string
	sc.SetDLPWarnHook(func(_ context.Context, name, _ string) { seen = append(seen, name) })
	sc.SetInjectionWarnHook(func(_ context.Context, names []string) { seen = append(seen, names...) })
	ctx, publish := BufferScanWarnings(t.Context())
	dlp, finishDLP := BufferDLPWarnings(ctx)
	injection, finishInjection := BufferInjectionWarnings(ctx)
	sc.ReportInjectionWarnings(injection, []string{"wording"})
	sc.emitDLPWarns(dlp, []WarnMatch{{PatternName: "credential"}})
	finishDLP()
	finishInjection()
	if len(seen) != 0 {
		t.Fatal("view buffer escaped its attempt")
	}
	publish()
	publish()
	if !slices.Equal(seen, []string{"credential", "wording"}) {
		t.Fatalf("warning order: %v", seen)
	}
}
