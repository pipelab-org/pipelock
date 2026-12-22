// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// legacyCoreQueryComponentTargets is the pre-collapse core floor loop.
// The production helper may drop a second copy only when the text and view
// label already appear. Anything else is a different floor.
func legacyCoreQueryComponentTargets(targets []dlpTarget, component, label string, decodes *decodingMemo) []dlpTarget {
	decoded := IterativeDecode(component)
	once := normalize.QueryUnescapePartial(component)
	view := dlpViewLabel(label)
	targets = append(targets, dlpTarget{once, view, ""})
	targets = append(targets, queryValueDecodedTargetsWithDecodes(once, decodes)...)
	if decoded != component {
		targets = append(targets, queryValueDecodedTargetsWithDecodes(component, decodes)...)
	}
	targets = append(targets, dlpTarget{decoded, view, ""})
	targets = append(targets, queryValueDecodedTargetsWithDecodes(decoded, decodes)...)
	if stripped := stripURLNoise(decoded); stripped != decoded {
		targets = append(targets, dlpTarget{stripped, dlpViewLabel("url_noise_stripped"), decoded})
	}
	return targets
}

func dlpTargetsSubsequence(part, whole []dlpTarget) bool {
	i := 0
	for _, target := range whole {
		if i < len(part) && part[i] == target {
			i++
		}
	}
	return i == len(part)
}

func dlpTargetIn(target dlpTarget, targets []dlpTarget) bool {
	for _, candidate := range targets {
		if candidate == target {
			return true
		}
	}
	return false
}

func dropIdenticalDLPTargets(targets []dlpTarget) []dlpTarget {
	if len(targets) == 0 {
		return targets
	}
	seen := make(map[dlpTarget]struct{}, len(targets))
	out := make([]dlpTarget, 0, len(targets))
	for _, target := range targets {
		if _, ok := seen[target]; ok {
			continue
		}
		seen[target] = struct{}{}
		out = append(out, target)
	}
	return out
}

func coreTargetMatch(s *Scanner, targets []dlpTarget, decodes *decodingMemo) Result {
	for _, target := range targets {
		if target.text == "" {
			continue
		}
		cleaned := decodes.normalize(target.text)
		for _, idx := range s.core.dlpPreFilter.patternsToCheck(cleaned) {
			pattern := s.core.dlpPatterns[idx]
			if start, end, ok := pattern.matchSpan(cleaned); ok {
				return Result{
					Allowed: false,
					Reason:  "core DLP match: " + pattern.name + " (" + pattern.severity + ")",
					Scanner: ScannerCoreDLP,
					Score:   1.0,
					spans:   []MatchSpan{newMatchSpan(start, end, target.viewLabel, pattern.name, "", "")},
				}
			}
		}
	}
	return Result{Allowed: true}
}

func TestCoreQueryComponentCollapseAgrees(t *testing.T) {
	s := MustNew(testConfig())
	t.Cleanup(s.Close)
	components := []string{
		"",
		"page",
		"3",
		"hello world",
		"hello+world",
		"a%2Fb%2Fc",
		"%252Fsecret",
		"%",
		"%ZZ",
		"%2",
		"sk-ant-api03-" + strings.Repeat("A", 20),
		"6ba7b810-9dad-11d1-80b4-00c04fd430c8",
		"lib-1.2.3.min.js",
		strings.Repeat("a", 9),
		strings.Repeat("a", 10),
		strings.Repeat("ab", 32),
		strings.Repeat("%41", 40),
		"bücher",
		"１２７",
		"cafe\u0301",
		"a\xffb",
		"value0-token",
		"0x7f000001",
		"2001:db8::1",
		"////",
		strings.Repeat(".", 64),
	}
	for _, component := range components {
		for _, label := range []string{"url_query_key", "url_query_value"} {
			legacyMemo := &decodingMemo{urlAccounting: true}
			collapsedMemo := &decodingMemo{urlAccounting: true}
			legacy := legacyCoreQueryComponentTargets(nil, component, label, legacyMemo)
			collapsed := appendCoreQueryComponentTargets(nil, component, label, collapsedMemo)
			if legacyMemo.inspectionIncomplete() != collapsedMemo.inspectionIncomplete() {
				t.Fatalf("component %q label %s incomplete legacy %v collapsed %v", component, label, legacyMemo.inspectionIncomplete(), collapsedMemo.inspectionIncomplete())
			}
			if !dlpTargetsSubsequence(collapsed, legacy) {
				t.Fatalf("component %q label %s: collapsed targets are not a subsequence of the legacy list\n collapsed %d\n legacy %d", component, label, len(collapsed), len(legacy))
			}
			kept := dropIdenticalDLPTargets(legacy)
			for _, target := range kept {
				if !dlpTargetIn(target, collapsed) {
					t.Fatalf("component %q label %s: collapsed list dropped a first-seen view %+v", component, label, target)
				}
			}
			legacyMatch := coreTargetMatch(s, legacy, legacyMemo)
			collapsedMatch := coreTargetMatch(s, collapsed, collapsedMemo)
			if legacyMatch.Allowed != collapsedMatch.Allowed || legacyMatch.Reason != collapsedMatch.Reason || legacyMatch.Scanner != collapsedMatch.Scanner || legacyMatch.Score != collapsedMatch.Score {
				t.Fatalf("component %q label %s match:\n collapsed %+v\n legacy %+v", component, label, collapsedMatch, legacyMatch)
			}
			if len(legacyMatch.spans) != len(collapsedMatch.spans) {
				t.Fatalf("component %q label %s spans differ", component, label)
			}
			for i := range legacyMatch.spans {
				if legacyMatch.spans[i] != collapsedMatch.spans[i] {
					t.Fatalf("component %q label %s span %d:\n got %+v\nwant %+v", component, label, i, collapsedMatch.spans[i], legacyMatch.spans[i])
				}
			}
		}
	}
}
