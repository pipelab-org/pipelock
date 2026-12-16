// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// Each view fits on its own. The long scan must still account for both
// passes together, even when the fixed window was independently clean.
func TestRollingDLPCardPassSharedAllowance(t *testing.T) {
	sc := scanner.MustNew(config.Defaults())
	defer sc.Close()
	ctx := scanner.WithInboundDirection(t.Context())
	hasPartial := func(result scanner.TextDLPResult) bool {
		for _, m := range result.InformationalMatches {
			if m.PatternName == scanner.PartialEncodedContentPattern {
				return result.Clean && !result.Incomplete
			}
		}
		return false
	}
	card := strings.Repeat("12345678 ", 500_000)
	tail := "a few more words " + card[:rollingTailSize]
	value := card[rollingTailSize:]
	if probe := sc.ScanTextForDLPQuietWithCardView(ctx, card, card); !probe.Clean || probe.Incomplete || len(probe.InformationalMatches) != 0 {
		t.Fatal("fixed window must be pristine on its own")
	}
	if full := sc.ScanTextForDLPWithCardView(ctx, tail+value, card); !hasPartial(full) {
		t.Fatal("full scan must reach the shared allowance")
	}
	once := newSSEScanOnce(ctx, sc, GenericSSEScanOptions{}, nil)
	if got, _ := once.rollingDLP(tail, value, card); !hasPartial(got) {
		t.Error("SSE lost the long scan's inspection limit")
	}
	if got := scanA2ARollingDLP(ctx, sc, tail, value, card); !hasPartial(got) {
		t.Error("A2A lost the long scan's inspection limit")
	}
}
