// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// WithoutTextProofs makes s scan every text in full. The scan reuses work between
// the events of a stream and the passes over a message. Texts that are proved clean
// first never get that far, so tests of the reuse turn the proofs off.
func WithoutTextProofs(s *Scanner) *Scanner {
	s.textProofsOff = true
	return s
}

func newWithoutTextProofs(cfg *config.Config) (*Scanner, error) {
	s, err := New(cfg)
	if err != nil {
		return nil, err
	}
	return WithoutTextProofs(s), nil
}

// indexStreamWindows does what the first full scan of an event does with the
// windows SyncStreamWindow announced.
func indexStreamWindows(ctx context.Context, t *testing.T) {
	t.Helper()
	shared := contextDecodes(ctx, false)
	if !shared.tryAcquireArena() {
		t.Fatal("the stream's index is not available")
	}
	shared.arenaMu.Unlock()
}
