// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package receiptcontent

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/testrand"
)

// enumeratingProver decides a proof input by scanning every combination that
// neither coverage mask holds completely, the way the real prover documents.
// It repeats pieces, as the proof graph does.
func enumeratingProver(det Detector, calls *int) FragmentCleanProver {
	return func(ctx context.Context, in scanner.ReceiptFragmentProofInput) bool {
		type piece struct {
			text             string
			bridge           bool
			covered, altered bool
		}
		at := func(mask []bool, i int) bool { return len(mask) > 0 && mask[i] }
		var pieces []piece
		for i, text := range in.Parts {
			pieces = append(pieces, piece{text, false, at(in.CoveredParts, i), at(in.AltCoveredParts, i)})
		}
		for i, text := range in.Bridges {
			pieces = append(pieces, piece{text, true, at(in.CoveredBridges, i), at(in.AltCoveredBridges, i)})
		}
		clean := true
		var walk func(text string, depth, bridges int, covered, altered bool)
		walk = func(text string, depth, bridges int, covered, altered bool) {
			limit := in.MaxSize
			if bridges > 0 {
				limit = in.BridgeSize
			}
			if depth >= 2 && depth <= limit && !covered && !altered {
				*calls++
				clean = clean && det(ctx, text).Clean
			}
			if depth >= max(in.MaxSize, in.BridgeSize) {
				return
			}
			for _, p := range pieces {
				if p.bridge && bridges > 0 {
					continue
				}
				n := bridges
				if p.bridge {
					n++
				}
				walk(text+p.text, depth+1, n, covered && p.covered, altered && p.altered)
			}
		}
		walk("", 0, 0, true, true)
		return clean
	}
}

// TestTuplePairCoverageKeepsEveryVerdict replays drifting projections through a
// warm cache and compares each report with an uncached scan. One planted
// combination is dirty; it may be covered by neither earlier proof even when the
// two together hold all of its pieces.
func TestTuplePairCoverageKeepsEveryVerdict(t *testing.T) {
	rng := testrand.New(7, 21)
	dirtyReports, pairHits := 0, 0
	for round := range 400 {
		pool := make([]string, 7)
		for i := range pool {
			pool[i] = fmt.Sprintf("<%c%d>", 'a'+i, round)
		}
		fixed := []string{"[x]", "[y]", "[z]"}
		var bad []string
		for range 2 + rng.IntN(2) {
			bad = append(bad, pool[rng.IntN(len(pool))])
		}
		if rng.IntN(2) == 0 {
			bad[rng.IntN(len(bad))] = fixed[rng.IntN(len(fixed))]
		}
		planted := strings.Join(bad, "")
		det := func(_ context.Context, text string) scanner.TextDLPResult {
			if text == planted {
				return scanner.TextDLPResult{Matches: []scanner.TextDLPMatch{{PatternName: "planted"}}}
			}
			return scanner.TextDLPResult{Clean: true}
		}
		cached, err := NewCachedDetector(det, DefaultCleanCacheEntries)
		if err != nil {
			t.Fatal(err)
		}
		if round%3 != 0 {
			var calls int
			prove := enumeratingProver(det, &calls)
			cached.SetFragmentCleanProver(func(ctx context.Context, in scanner.ReceiptFragmentProofInput) bool {
				if in.AltCoveredParts != nil || in.AltCoveredBridges != nil {
					pairHits++
				}
				return prove(ctx, in)
			})
		}
		wide := rng.IntN(2) == 0
		for step := range 10 {
			p := &Projection{kind: "test", structured: []byte("{}")}
			for range 2 + rng.IntN(4) {
				p.atoms = append(p.atoms, Atom{Text: pool[rng.IntN(len(pool))], Path: fmt.Sprintf("/p%d", len(p.atoms))})
			}
			for _, text := range fixed {
				if rng.IntN(3) != 0 {
					p.atoms = append(p.atoms, Atom{Text: text, Path: "/fixed", Fixed: true, BridgeOnly: true})
				}
			}
			rng.Shuffle(len(p.atoms), func(i, j int) { p.atoms[i], p.atoms[j] = p.atoms[j], p.atoms[i] })
			for wide && len(p.atoms) < scanner.SubsequenceMaxParts+4 { // selects the size-3 search
				p.atoms = append(p.atoms, Atom{Text: pool[0], Path: fmt.Sprintf("/w%d", len(p.atoms))})
			}
			got, gotErr := cached.Scan(t.Context(), p)
			want, wantErr := Scan(t.Context(), det, p)
			if (gotErr == nil) != (wantErr == nil) || got.Clean() != want.Clean() {
				t.Fatalf("round %d step %d planted %q: cached clean=%v err=%v, uncached clean=%v err=%v", round, step, planted, got.Clean(), gotErr, want.Clean(), wantErr)
			}
			if !want.Clean() {
				dirtyReports++
			}
		}
	}
	t.Logf("dirty reports=%d, proofs using a second tuple=%d", dirtyReports, pairHits)
	if dirtyReports < 100 || pairHits < 100 {
		t.Fatalf("vacuous: dirty reports=%d, proofs using a second tuple=%d", dirtyReports, pairHits)
	}
}

// TestTuplePairCoverageSkipsKnownWork pins the saving: a projection whose new
// combinations all hold one new source and one new label proves only those.
func TestTuplePairCoverageSkipsKnownWork(t *testing.T) {
	det := func(context.Context, string) scanner.TextDLPResult { return scanner.TextDLPResult{Clean: true} }
	cached, err := NewCachedDetector(det, DefaultCleanCacheEntries)
	if err != nil {
		t.Fatal(err)
	}
	var calls int
	cached.SetFragmentCleanProver(enumeratingProver(det, &calls))
	project := func(target, phase string) *Projection {
		p := &Projection{kind: "test", structured: []byte("{}")}
		for i := range scanner.SubsequenceMaxParts {
			p.atoms = append(p.atoms, Atom{Text: fmt.Sprintf("source-%d", i)})
		}
		p.atoms = append(p.atoms, Atom{Text: target}, Atom{Text: "allow", Fixed: true}, Atom{Text: phase, Fixed: true})
		return p
	}
	scan := func(target, phase string) int {
		calls = 0
		if rep, scanErr := cached.Scan(t.Context(), project(target, phase)); scanErr != nil || !rep.Clean() {
			t.Fatalf("scan %s %s: %+v %v", target, phase, rep, scanErr)
		}
		return calls
	}
	scan("target-1", "intent")
	scan("target-1", "outcome")
	scan("target-2", "intent")
	got := scan("target-2", "outcome")
	// Orders of {target-2, outcome} alone, and with each of the 21 parts.
	if limit := 2 + 6*(scanner.SubsequenceMaxParts+1); got == 0 || got > limit {
		t.Fatalf("second outcome proved %d combinations, want 1 to %d", got, limit)
	}
}
