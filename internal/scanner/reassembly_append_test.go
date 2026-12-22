// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestAppendedStreamWindow(t *testing.T) {
	cfg := config.Defaults()
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
		Name: "status marker", Regex: "summer-weather", Severity: "high",
	})
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)
	ctx, advance, release := WithStreamSharedDecodes(t.Context())
	defer release()
	first := strings.Repeat("ordinary update ", 80) + "summer-"
	next := "weather " + strings.Repeat("ordinary update ", 180)
	tail := first[len(first)-256:]
	joined := tail + next
	arena := NewStreamPhaseArena(sc.reassemblyPlan)
	if _, _, ok := arena.SyncTail(first); !ok {
		t.Fatal("initial window unavailable")
	}
	left, right, ok := arena.syncTail(joined, len(tail))
	if !ok || left != len(first)-len(tail) || string(arena.slab[left:right]) != joined {
		t.Fatal("rolling index failed to retain the exact prefix")
	}

	check := func(ctx context.Context, text string) TextDLPResult {
		t.Helper()
		got := sc.ScanTextForDLPQuietWithCardView(ctx, text, text)
		want := sc.ScanTextForDLPQuietWithCardView(t.Context(), text, text)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("window and independent scan differ: got %+v, want %+v", got, want)
		}
		return got
	}
	advance()
	SyncAppendedStreamWindow(ctx, sc, "stream", first, 0)
	check(ctx, first)
	advance()
	SyncAppendedStreamWindow(ctx, sc, "stream", joined, len(tail))
	RegisterStreamSubWindow(ctx, sc, "stream", tail)
	if got := check(ctx, joined); got.Clean || len(got.Matches) == 0 {
		t.Fatal("joined view lost the marker across the boundary")
	}
	check(ctx, tail)
	check(ctx, next)

	// A similarly sized but different prefix must rebuild from its own bytes.
	other := strings.Repeat("x", len(tail)) + next
	advance()
	SyncAppendedStreamWindow(ctx, sc, "stream", other, len(tail))
	check(ctx, other)
	for _, invalid := range []int{-1, len(other) + 1} {
		advance()
		SyncAppendedStreamWindow(ctx, sc, "stream", other, invalid)
		check(ctx, other)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if got := sc.ScanTextForDLPQuietWithCardView(canceled, next, next); got.Err() == nil {
		t.Fatal("canceled constituent scan completed cleanly")
	}
}
