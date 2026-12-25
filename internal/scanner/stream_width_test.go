// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"regexp/syntax"
	"testing"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/config/configtest"
)

func TestStreamDynamicWidthParity(t *testing.T) {
	sc := MustNew(configtest.Defaults())
	t.Cleanup(sc.Close)
	prepared := 0
	for _, pf := range []*responsePreFilter{sc.core.responsePreFilter, sc.responsePreFilter, sc.responseOptSpacePreFilter, sc.responseVowelFoldPreFilter} {
		if pf == nil {
			continue
		}
		for re, plan := range pf.deltaWidths {
			if plan.program == nil {
				continue
			}
			tree, err := syntax.Parse(re.String(), syntax.Perl)
			if err != nil {
				t.Fatal(err)
			}
			prepared++
			for _, run := range []int{0, 1, 17, 256, responseWindowMaxWidth, responseWindowMaxWidth + 1} {
				measure := func(*syntax.Regexp) (responseWindowWidth, bool) { return responseWindowWidth{fixed: run}, true }
				want, ok := responseRegexpWidthWith(tree, utf8.UTFMax, measure)
				n, valid := plan.program.eval(func(responseDeltaRunAnchor, bool) (int, bool) { return run, true })
				got := responseWindowWidth{fixed: n}
				if ok != valid || want != got {
					t.Fatalf("run %d gave %+v %v, want %+v %v", run, got, valid, want, ok)
				}
			}
		}
	}
	if prepared == 0 {
		t.Fatal("no static parts of dynamic plans prepared")
	}
}

// Compare the compiled operations and the sequence of text-dependent
// probes with the recursive evaluator, including failures partway through.
func TestStreamWidthProgram(t *testing.T) {
	for _, expr := range []string{`reading (room|park)\s+\S+@\S+`, `trip ((day\s+|week\s*)[[:alpha:]]+){1,3}`, `(tea )?(morning|afternoon) [^,]+, [^;]+`} {
		tree, err := syntax.Parse(expr, syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		plan := responseDeltaWidth{anchors: responseDeltaRunAnchors(tree)}
		program := plan.compile(tree, responseFixedWidths(tree))
		if program == nil {
			t.Fatalf("no program for %s", expr)
		}
		for _, fail := range []int{-1, 0, 1, 2} {
			type probe struct {
				anchor   responseDeltaRunAnchor
				anchored bool
			}
			var calls []probe
			want, ok := responseRegexpWidthWith(tree, utf8.UTFMax, func(sub *syntax.Regexp) (responseWindowWidth, bool) {
				anchor, found := plan.anchors[sub]
				if !found {
					anchor.barriers = responseRepeatBarriers(sub)
				}
				calls = append(calls, probe{anchor, found})
				return responseWindowWidth{fixed: len(calls) * 13}, len(calls)-1 != fail
			})
			seen := 0
			got, valid := program.eval(func(a responseDeltaRunAnchor, anchored bool) (int, bool) {
				if seen >= len(calls) || calls[seen] != (probe{a, anchored}) {
					t.Fatalf("different probe %d for %s", seen, expr)
				}
				seen++
				return seen * 13, seen-1 != fail
			})
			if seen == 0 || seen != len(calls) || ok != valid || ok && want.fixed != got {
				t.Fatalf("different width or probes for %s at %d", expr, fail)
			}
		}
	}
}
