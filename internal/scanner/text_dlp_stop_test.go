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
