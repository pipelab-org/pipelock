// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"

	"github.com/luckyPipewrench/pipelock/internal/carddlp"
)

// Separate from the receipt codec and inert segment tags in this generation.
const (
	queryRawTag     = 0xf5
	queryDecodedTag = 0xf6
)

// queryProof covers only the ordinary single pass after the width check.
// The raw query determines both the values and their order. Only the proof
// outcome is kept, for this scan alone, never a verdict, grant or exemption. A
// decline always runs the original enumeration, including its keyword and limit accounting.
func (s *Scanner) queryProof(raw string, values []string, m *decodingMemo, coreOnly bool) bool {
	if m == nil || m.scanCtx == nil || m.scanCtx.Err() != nil || m.keywordMode || m.keywordURL != nil || httpUploadCompressionFrom(m.scanCtx) != nil || len(values) > SubsequenceMaxParts {
		return false
	}
	if m.inert == nil || m.inert.c.s != s {
		m.inert = s.newInertVerdicts(raw, false, m.shared)
	}
	if m.inert == nil || m.inert.c.plan.canaries != nil || len(raw) >= inertSegmentTextLimit {
		return false
	}
	c := m.inert.c
	// Core-only scans never need the binary codec walk. Even when that
	// walk declines, core can still use the independent raw proof.
	if !m.inert.remembered(m.scanCtx, queryRawTag, raw, func() bool { return c.proveQueryRaw(values) }) {
		return false
	}
	return coreOnly || m.inert.remembered(m.scanCtx, queryDecodedTag, raw, func() bool { return c.proveQueryDecodes(m.scanCtx, values) })
}

// These ASCII joins are unchanged by ForDLP and cannot contain a percent
// escape, the only trigger for core recursive decoding. The receipt graph
// includes every forward subsequence and screens both pattern sets. Bound
// total digits separately so even the more permissive URL card policy cannot
// match. Without a pattern match there is no example warning or audience
// decision. Known-value checks outside the combination loop still run.
func (c *inertSegments) proveQueryRaw(values []string) bool {
	positions := make([]int, len(values))
	var most [SubsequenceMaxSize]int // the largest digit counts, one per slot of a join
	for i, value := range values {
		positions[i] = i
		digits := 0
		if len(value) > inertViewMaxBytes/SubsequenceMaxSize {
			return false
		}
		for j := range len(value) {
			b := value[j]
			switch {
			case b >= '0' && b <= '9':
				digits++
			case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b == '-', b == '_':
			default:
				return false
			}
		}
		for slot, held := range most {
			if digits > held {
				most[slot], digits = digits, held
			}
		}
	}
	total := 0
	for _, digits := range most {
		total += digits
	}
	if total >= carddlp.MinDigits {
		return false
	}
	g, ok := buildReceiptProofGraph(ReceiptFragmentProofInput{Parts: values, MaxSize: SubsequenceMaxSize, PartPositions: positions, BridgePositions: []int{}})
	return ok && c.plan.proveRegexOnChunks(&g, g.chunks)
}

func (c *inertSegments) proveQueryDecodes(ctx context.Context, values []string) bool {
	// Configured DLP also decodes each whole join. The carrier screen
	// overapproximates those descendants, declining on possible wrappers,
	// unmodelled escapes or excessive work. Use the exact forward order here.
	screen, _ := c.screens.Get().(*inertViewScan)
	defer c.screens.Put(screen)
	for size := 2; size <= min(len(values), SubsequenceMaxSize); size++ {
		indices := make([]int, size)
		for i := range indices {
			indices[i] = i
		}
		for {
			if ctx.Err() != nil || !screen.provesCarrierViews(joinQuerySubsequence(values, indices, false), false) {
				return false
			}
			if !nextCombination(indices, len(values)) {
				break
			}
		}
	}
	return true
}
