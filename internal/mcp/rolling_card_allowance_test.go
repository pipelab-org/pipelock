// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// Each view fits on its own. The long scan must still account for both
// passes together, even when the fixed window was independently clean. The
// scans are slow under the race detector, so each path is its own test.
func newRollingCardFixture(t *testing.T) (ctx context.Context, sc *scanner.Scanner, tail, value, card string) {
	t.Helper()
	sc = scanner.MustNew(config.Defaults())
	t.Cleanup(sc.Close)
	card = strings.Repeat("12345678 ", 500_000)
	// A Unicode tag keeps the long text from being proved clean before its scan.
	return scanner.WithInboundDirection(t.Context()), sc, "a few more words\U000e0020 " + card[:rollingTailSize], card[rollingTailSize:], card
}

func hasPartialCardScan(result scanner.TextDLPResult) bool {
	for _, m := range result.InformationalMatches {
		if m.PatternName == scanner.PartialEncodedContentPattern {
			return result.Clean && !result.Incomplete
		}
	}
	return false
}

func TestRollingDLPCardPassSharedAllowance(t *testing.T) {
	ctx, sc, tail, value, card := newRollingCardFixture(t)
	if probe := sc.ScanTextForDLPQuietWithCardView(ctx, card, card); !probe.Clean || probe.Incomplete || len(probe.InformationalMatches) != 0 {
		t.Fatal("fixed window must be pristine on its own")
	}
	if full := sc.ScanTextForDLPWithCardView(ctx, tail+value, card); !hasPartialCardScan(full) {
		t.Fatal("full scan must reach the shared allowance")
	}
}

func TestRollingDLPCardPassSharedAllowanceSSE(t *testing.T) {
	ctx, sc, tail, value, card := newRollingCardFixture(t)
	once := newSSEScanOnce(ctx, sc, GenericSSEScanOptions{}, nil)
	if got, _ := once.rollingDLP(tail, value, card); !hasPartialCardScan(got) {
		t.Error("SSE lost the long scan's inspection limit")
	}
}

func TestRollingDLPCardPassSharedAllowanceA2A(t *testing.T) {
	ctx, sc, tail, value, card := newRollingCardFixture(t)
	if got := scanA2ARollingDLP(ctx, sc, tail, value, card); !hasPartialCardScan(got) {
		t.Error("A2A lost the long scan's inspection limit")
	}
}
