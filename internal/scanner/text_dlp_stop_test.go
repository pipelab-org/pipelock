// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// stopAfter is a context that is cancelled once Done has been asked for calls
// times, which is how a scan checks for a stop.
type stopAfter struct {
	context.Context
	stop  context.CancelFunc
	calls int
}

func (c *stopAfter) Done() <-chan struct{} {
	if c.calls--; c.calls < 0 {
		c.stop()
	}
	return c.Context.Done()
}

// A stopped scan is never clean, keeps what it already found, and doesn't go on
// to the seed phrase stage.
func TestScanTextForDLPStopsBetweenStages(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	s := MustNew(cfg)
	t.Cleanup(s.Close)
	key := "AKIA" + "IOSFODNN7" + "EXAMPLQ"
	seed := strings.Repeat("abandon ", 11) + "about"
	text := "deploy key " + key + " then " + seed

	names := func(r TextDLPResult) (hasKey, hasSeed bool) {
		return slices.ContainsFunc(r.Matches, func(m TextDLPMatch) bool { return m.PatternName == "AWS Access ID" }),
			slices.ContainsFunc(r.Matches, func(m TextDLPMatch) bool { return m.PatternName == "BIP-39 Seed Phrase" })
	}
	if hasKey, hasSeed := names(s.ScanTextForDLP(t.Context(), text)); !hasKey || !hasSeed {
		t.Fatalf("full scan found key %v, seed phrase %v", hasKey, hasSeed)
	}

	stoppedBefore := false
	for calls := 1; ; calls++ {
		inner, stop := context.WithCancel(t.Context())
		ctx := &stopAfter{Context: inner, stop: stop, calls: calls}
		r := s.ScanTextForDLP(ctx, text)
		stop()
		if ctx.calls >= 0 {
			break // the scan finished before the stop
		}
		if r.Clean {
			t.Fatalf("a scan stopped after %d checks was clean", calls)
		}
		hasKey, hasSeed := names(r)
		stoppedBefore = stoppedBefore || hasKey && !hasSeed
		if calls > 100000 {
			t.Fatal("the scan never finished")
		}
	}
	if !stoppedBefore {
		t.Error("no stop ended the scan between the key and the seed phrase")
	}
}

// stopOnErr is a context that is cancelled the first time Err is asked, which only
// the proof that a text is clean does this early.
type stopOnErr struct {
	context.Context
	stop context.CancelFunc
}

func (c stopOnErr) Err() error {
	c.stop()
	return c.Context.Err()
}

// A scan of a large text that is cancelled before it starts still reads everything.
// One stopped during the proof was not, and must not be taken for it.
func TestScanTextForDLPStopsDuringProof(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	s := MustNew(cfg)
	t.Cleanup(s.Close)
	key := "AKIA" + "IOSFODNN7" + "EXAMPLQ"
	text := strings.Repeat("ordinary words about the quarterly report. ", 1000) + "deploy key " + key
	inner, stop := context.WithCancel(t.Context())
	defer stop()
	if r := s.ScanTextForDLP(stopOnErr{inner, stop}, text); r.Clean || !r.Incomplete || len(r.Matches) != 0 {
		t.Errorf("stopped during the proof: clean %v, incomplete %v, %d matches", r.Clean, r.Incomplete, len(r.Matches))
	}
	if r := s.ScanTextForDLP(inner, text); r.Clean || len(r.Matches) == 0 {
		t.Errorf("cancelled before the scan: clean %v, %d matches", r.Clean, len(r.Matches))
	}
}

// The decoded copies of a large text wait as the step that makes them, not as text.
func TestLargeTextQueuesNoCopies(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	s := MustNew(cfg)
	t.Cleanup(s.Close)
	text := strings.Repeat("a%zzb %41 c&amp;d + ", 1000)
	lt := &largeText{c: s.inertSegmentsFor(""), caller: t.Context(), bound: 1 << 30}
	if !lt.addEscapes(text, bytePercent|bytePlus|byteAmpersand, largeRoot|largeSegments) {
		t.Fatal("the copies were not queued")
	}
	html, _ := decodeHTMLEntitiesChecked(text)
	want := []string{html, IterativeDecode(text), IterativeDecode(dropInvalidPercent(text, 0)), IterativeDecode(dropInvalidPercent(text, 2))}
	for i, view := range lt.views {
		if view.text != "" || view.remake == nil {
			t.Fatalf("copy %d waits with %d bytes of text", i, len(view.text))
		}
		made := view.remake()
		if largeKeyOf(made) != view.key {
			t.Errorf("copy %d was remade as another text", i)
		}
		want = slices.DeleteFunc(want, func(w string) bool { return w == made })
	}
	if len(want) != 0 {
		t.Errorf("%d copies were not queued", len(want))
	}

	stopped, stop := context.WithCancel(t.Context())
	stop()
	lt = &largeText{c: s.inertSegmentsFor(""), caller: stopped, bound: 1 << 30}
	if lt.addEscapes(text, bytePercent, largeRoot) || len(lt.views) != 0 {
		t.Errorf("a stopped proof queued %d copies", len(lt.views))
	}
}
