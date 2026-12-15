// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package tools

import "testing"

func TestDeniedDefinitionScanWiring(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		blocking, finding, repeat bool
	}{
		{"blocked finding", true, true, true},
		{"clean sibling", true, false, false},
		{"warning", false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := NewToolBaseline()
			in := DefinitionEvaluation{Name: "example", BlockNewTools: true, EstablishedBeforeResponse: true}
			for i, hash := range []string{"first", "first", "second", "second"} {
				in.Hash = hash
				var match ToolScanMatch
				eval := match.evaluateDefinition(b, tc.blocking, tc.finding, in)
				want := tc.repeat && i%2 == 1
				if match.RepeatRejection != want || eval.Promoted || !eval.NewTool {
					t.Fatalf("step %d: repeat=%v, want %v, evaluation=%+v", i, match.RepeatRejection, want, eval)
				}
			}
		})
	}
}
