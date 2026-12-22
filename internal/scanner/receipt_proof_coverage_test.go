// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"fmt"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/testrand"
)

// TestReceiptProofGraphCoversEveryUncoveredCombination compares the strings a
// proof graph spells with a brute-force list of the admitted combinations that
// neither coverage mask holds completely.
func TestReceiptProofGraphCoversEveryUncoveredCombination(t *testing.T) {
	rng := testrand.New(3, 9)
	mask := func(n int) []bool {
		if rng.IntN(5) == 0 {
			return nil
		}
		out := make([]bool, n)
		for i := range out {
			out[i] = rng.IntN(4) != 0
		}
		return out
	}
	skipped := 0
	for round := range 600 {
		in := ReceiptFragmentProofInput{MaxSize: 2 + rng.IntN(3), BridgeSize: 2 + rng.IntN(3)}
		for range 1 + rng.IntN(4) {
			in.Parts = append(in.Parts, fmt.Sprintf("p%d.", rng.IntN(4)))
		}
		for i := range rng.IntN(3) {
			in.Bridges = append(in.Bridges, fmt.Sprintf("b%d.", i))
		}
		in.CoveredParts, in.AltCoveredParts = mask(len(in.Parts)), mask(len(in.Parts))
		if len(in.Bridges) > 0 {
			in.CoveredBridges, in.AltCoveredBridges = mask(len(in.Bridges)), mask(len(in.Bridges))
		}
		g, ok := buildReceiptProofGraph(in)
		if !ok {
			t.Fatalf("round %d: graph declined %+v", round, in)
		}
		spelled := map[string]bool{}
		var walk func(node int, text string)
		walk = func(node int, text string) {
			if g.final[node] {
				spelled[text] = true
			}
			for _, e := range g.edges[node] {
				if int(e.to) <= node {
					t.Fatalf("round %d: edge %d to %d breaks topological order", round, node, e.to)
				}
				walk(int(e.to), text+g.chunks[e.chunk])
			}
		}
		if g.nodeCount > 0 {
			walk(0, "")
		}

		at := func(m []bool, i int) bool { return len(m) > 0 && m[i] }
		wanted := map[string]bool{}
		var combine func(text string, depth, bridges int, covered, alt bool)
		combine = func(text string, depth, bridges int, covered, alt bool) {
			limit := in.MaxSize
			if bridges > 0 {
				limit = in.BridgeSize
			}
			if depth >= 2 && depth <= limit {
				if covered || alt {
					skipped++
				} else {
					wanted[text] = true
				}
			}
			if depth == 4 {
				return
			}
			for i, p := range in.Parts {
				combine(text+p, depth+1, bridges, covered && at(in.CoveredParts, i), alt && at(in.AltCoveredParts, i))
			}
			if bridges == 0 {
				for i, b := range in.Bridges {
					combine(text+b, depth+1, 1, covered && at(in.CoveredBridges, i), alt && at(in.AltCoveredBridges, i))
				}
			}
		}
		combine("", 0, 0, true, true)
		if len(in.Parts) < 2 { // the plain search needs two parts
			for text := range wanted {
				if !containsBridge(text) {
					delete(wanted, text)
				}
			}
		}
		for text := range wanted {
			if !spelled[text] {
				t.Fatalf("round %d: graph misses %q for %+v", round, text, in)
			}
		}
		for text := range spelled {
			if !wanted[text] {
				t.Fatalf("round %d: graph spells %q, which is covered or not admitted, for %+v", round, text, in)
			}
		}
	}
	if skipped < 1000 {
		t.Fatalf("vacuous: only %d covered combinations", skipped)
	}
}

func containsBridge(text string) bool {
	for i := range len(text) {
		if text[i] == 'b' {
			return true
		}
	}
	return false
}

// TestReceiptProofOrderedPieces checks that pruning four-piece paths by
// position keeps every combination the search builds, and drops most others.
func TestReceiptProofOrderedPieces(t *testing.T) {
	rng := testrand.New(8, 1)
	kept, dropped := 0, 0
	for round := range 300 {
		in := ReceiptFragmentProofInput{MaxSize: 4, BridgeSize: 4, PartPositions: []int{}, BridgePositions: []int{}}
		type piece struct {
			text   string
			bridge bool
		}
		var pieces []piece // in projection order
		for i := range 4 + rng.IntN(4) {
			p := piece{text: fmt.Sprintf("p%d.", rng.IntN(5)), bridge: rng.IntN(3) == 0}
			if p.bridge {
				p.text = fmt.Sprintf("b%d.", i)
				in.Bridges, in.BridgePositions = append(in.Bridges, p.text), append(in.BridgePositions, i*3)
			} else {
				in.Parts, in.PartPositions = append(in.Parts, p.text), append(in.PartPositions, i*3)
			}
			pieces = append(pieces, p)
		}
		if len(in.Parts) < 2 {
			continue
		}
		g, ok := buildReceiptProofGraph(in)
		if !ok || g.positions == nil {
			t.Fatalf("round %d: no positioned graph for %+v", round, in)
		}
		visited := map[string]bool{}
		var walk func(node int, path []uint16, text string)
		walk = func(node int, path []uint16, text string) {
			if !g.searches(path) {
				dropped++
				return
			}
			if g.final[node] {
				visited[text] = true
			}
			for _, e := range g.edges[node] {
				walk(int(e.to), append(path[:len(path):len(path)], e.chunk), text+g.chunks[e.chunk])
			}
		}
		walk(0, nil, "")
		for a := range pieces {
			for b := a + 1; b < len(pieces); b++ {
				for c := b + 1; c < len(pieces); c++ {
					for d := c + 1; d < len(pieces); d++ {
						combo := []piece{pieces[a], pieces[b], pieces[c], pieces[d]}
						bridges := 0
						for _, p := range combo {
							if p.bridge {
								bridges++
							}
						}
						if bridges > 1 {
							continue
						}
						for _, text := range []string{
							combo[0].text + combo[1].text + combo[2].text + combo[3].text,
							combo[3].text + combo[2].text + combo[1].text + combo[0].text,
						} {
							kept++
							if !visited[text] {
								t.Fatalf("round %d: %q is searched but pruned for %+v", round, text, in)
							}
						}
					}
				}
			}
		}
	}
	if kept < 1000 || dropped < 3*kept {
		t.Fatalf("vacuous: kept=%d dropped=%d", kept, dropped)
	}
}
