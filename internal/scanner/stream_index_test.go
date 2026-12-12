// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"strings"
	"testing"
)

func TestStreamIndexLiteralParity(t *testing.T) {
	for _, text := range []string{strings.Repeat("Morning light over the green garden. ", 160), strings.Repeat("公園 朝日 川辺 木漏れ日 ", 210)} {
		var view responsePreFilterView
		var retained *responsePairIndex
		for round := range 2 {
			pairs := view.prepareLegacy(text)
			if view.index == nil || (round != 0 && view.index != retained) {
				t.Fatal("pair index was not reused")
			}
			retained = view.index
			if pairs.searches != 0 || pairs.distanceReady || pairs.distance != "" {
				t.Fatal("pass state leaked across calls")
			}
			pairs.searches = 2
			pairs.distanceReady = true
			pairs.distance = "prior pass"
			for _, word := range []string{"zinnia", "Morning", "morning", "green garden", "川辺", "tree", "公園"} {
				for _, fold := range []bool{false, true} {
					g := newResponseLiteralGate(word, fold)
					if g == nil {
						continue
					}
					before := len(view.literals)
					got := g.matchesWithPairs(text, view.folded, "", view.literals, &pairs)
					want := strings.Contains(text, word)
					if fold {
						want = strings.Contains(responseSimpleFold(text), responseSimpleFold(word))
					}
					if got != want {
						t.Fatalf("literal %q fold %v", word, fold)
					}
					if word == "zinnia" && len(view.literals) != before {
						t.Fatal("stored a second record for an absent pair")
					}
				}
			}
		}
	}
}
