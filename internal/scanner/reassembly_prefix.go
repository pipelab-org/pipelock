// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
)

// Reuse the required-anchor and leading-prefix rules from prefilter.go at
// mandatory subexpressions too. A factored keyword such as api(key|_key)
// contributes complete starts instead of only its common three-byte fragment.
// This selects cues only; assembledRawAdmits still owns pattern-class policy.
func reassemblyCueAnchors(tree *syntax.Regexp) []string {
	out := reassemblyRequired(tree)
	switch tree.Op {
	case syntax.OpCapture, syntax.OpPlus:
		out = reassemblyCueAnchors(tree.Sub[0])
	case syntax.OpRepeat:
		if tree.Min > 0 {
			out = reassemblyCueAnchors(tree.Sub[0])
		}
	case syntax.OpConcat:
		for _, sub := range tree.Sub {
			if candidate := reassemblyCueAnchors(sub); betterAnchorSet(candidate, out) {
				out = candidate
			}
		}
	case syntax.OpAlternate:
		var combined []string
		for _, sub := range tree.Sub {
			candidate := reassemblyCueAnchors(sub)
			if len(candidate) == 0 {
				return nil
			}
			combined = append(combined, candidate...)
		}
		out = combined
	}
	if leading, _ := leadingLiteralAnchors(tree); betterAnchorSet(leading, out) {
		out = leading
	}
	return out
}

// reassemblyExtendedLeadingLiterals enumerates leading literals while continuing
// concatenation through complete branches of an alternation (e.g.
// (icd...|diagnosis...|dx)[\s:#=] extends "dx" to "dx ", "dx:", etc. without
// losing already-stopped longer branches like "icd" and "diagnosis").
// Used strictly as a lower-rate AC cue screen for already-admitted patterns;
// assembledRawAdmits retains sole ownership of decoderAllowed policy.
func reassemblyExtendedLeadingLiterals(re *syntax.Regexp) []string {
	done, active, ok := extendedLeadingLiteralParts(re)
	if !ok {
		return nil
	}
	combined := make([]string, 0, len(done)+len(active))
	combined = append(combined, done...)
	combined = append(combined, active...)
	return allNonEmptyStrings(combined)
}

func extendedLeadingLiteralParts(re *syntax.Regexp) (done, active []string, ok bool) {
	const maxExtendedLiterals = 64
	switch re.Op {
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine,
		syntax.OpBeginText, syntax.OpEndText, syntax.OpWordBoundary,
		syntax.OpNoWordBoundary:
		return nil, []string{""}, true
	case syntax.OpLiteral:
		if len(re.Rune) == 0 {
			return nil, []string{""}, true
		}
		return nil, []string{string(re.Rune)}, true
	case syntax.OpCharClass:
		parts, ok := smallCharClassAlternatives(re.Rune)
		if !ok {
			return nil, nil, false
		}
		return nil, parts, true
	case syntax.OpCapture:
		if len(re.Sub) != 1 {
			return nil, nil, false
		}
		return extendedLeadingLiteralParts(re.Sub[0])
	case syntax.OpConcat:
		active = []string{""}
		for _, sub := range re.Sub {
			if len(active) == 0 {
				break
			}
			// Keep already-long active prefixes fixed when further expansion
			// could blow up the literal set.
			var keep, expand []string
			for _, a := range active {
				if len(a) >= 3 {
					keep = append(keep, a)
				} else {
					expand = append(expand, a)
				}
			}
			if len(expand) == 0 {
				done = append(done, keep...)
				active = nil
				break
			}
			subDone, subActive, subOK := extendedLeadingLiteralParts(sub)
			if !subOK {
				// Cannot extend further: every active prefix must already be non-empty.
				for _, a := range expand {
					if a == "" {
						return nil, nil, false
					}
				}
				done = append(done, keep...)
				done = append(done, expand...)
				active = nil
				break
			}
			done = append(done, keep...)
			var nextDone, nextActive []string
			if len(subDone) > 0 {
				nextDone = combineLiteralAlternatives(expand, subDone)
				if len(nextDone) == 0 {
					return nil, nil, false
				}
			}
			if len(subActive) > 0 {
				nextActive = combineLiteralAlternatives(expand, subActive)
				if len(nextActive) == 0 {
					return nil, nil, false
				}
			}
			if len(done)+len(nextDone)+len(nextActive) > maxExtendedLiterals {
				return nil, nil, false
			}
			done = append(done, nextDone...)
			active = nextActive
		}
		if len(done)+len(active) == 0 {
			return nil, nil, false
		}
		return done, active, true
	case syntax.OpAlternate:
		for _, sub := range re.Sub {
			bDone, bActive, bOK := extendedLeadingLiteralParts(sub)
			if !bOK || (len(bDone) == 0 && len(bActive) == 0) {
				return nil, nil, false
			}
			if len(done)+len(active)+len(bDone)+len(bActive) > maxExtendedLiterals {
				return nil, nil, false
			}
			done = append(done, bDone...)
			active = append(active, bActive...)
		}
		return done, active, true
	case syntax.OpPlus:
		if len(re.Sub) != 1 {
			return nil, nil, false
		}
		parts, _ := leadingLiteralAnchors(re.Sub[0])
		parts = allNonEmptyStrings(parts)
		if len(parts) == 0 {
			return nil, nil, false
		}
		return parts, nil, true
	case syntax.OpRepeat:
		if re.Min == 0 || len(re.Sub) != 1 {
			return nil, nil, false
		}
		parts, complete := leadingLiteralAnchors(re.Sub[0])
		if len(parts) == 0 {
			return nil, nil, false
		}
		if re.Min != re.Max || !complete {
			parts = allNonEmptyStrings(parts)
			if len(parts) == 0 {
				return nil, nil, false
			}
			return parts, nil, true
		}
		result := []string{""}
		for range re.Min {
			result = combineLiteralAlternatives(result, parts)
			if len(result) == 0 {
				return nil, nil, false
			}
		}
		return nil, result, true
	default:
		return nil, nil, false
	}
}

// A required leading literal can verify a longer mandatory prefix before it
// admits a lane. The exposure and weight are the same admission arithmetic as
// assembledAdmittedTree; maxReassembledTokenLen bounds this local verification
// by the existing normalizer unit. Unsupported cases keep literal verification.
func assembledPrefixVerifier(tree *syntax.Regexp, literals []string) (*regexp.Regexp, int) {
	if !assembledLeadingCues(tree, literals) {
		return nil, 0
	}
	return assembledContinuationVerifier(tree)
}

// assembledCueVerifier applies the prefix verifier where the cue set starts
// a mandatory part of every match. anchors is the tree that produced the cue
// set; a case-folded tree can expand a leading class beyond literal anchors.
// Every top-level concatenation element is mandatory, so when its leading
// literals are the cue set, every match has a cue that starts that element and
// the remaining concatenation. Other shapes keep literal verification.
func assembledCueVerifier(tree, anchors *syntax.Regexp, literals []string) (*regexp.Regexp, int) {
	if assembledLeadingCues(anchors, literals) {
		if verify, size := assembledContinuationVerifier(tree); verify != nil {
			return verify, size
		}
	}
	body := tree
	for body.Op == syntax.OpCapture && len(body.Sub) == 1 {
		body = body.Sub[0]
	}
	if body.Op != syntax.OpConcat {
		return nil, 0
	}
	for i := 1; i < len(body.Sub); i++ {
		rest := &syntax.Regexp{Op: syntax.OpConcat, Flags: body.Flags, Sub: body.Sub[i:]}
		if !assembledLeadingCues(rest, literals) {
			continue
		}
		if verify, size := assembledContinuationVerifier(rest); verify != nil {
			return verify, size
		}
	}
	return nil, 0
}

// assembledLeadingCues reports whether every match of tree starts with one of
// literals, so each match has a cue at its first byte. A cue that starts no
// match only reaches a verifier that rejects it. leadingLiteralAnchors drops
// the empty start of a language that can match nothing; require a consuming
// match instead.
//
// A cue that is common in junk was extended into what follows it, so the plain
// start "dx" stands for the cues "dx:", "dx=" and so on. The extended starts of
// tree are compared then.
func assembledLeadingCues(tree *syntax.Regexp, literals []string) bool {
	if len(literals) == 0 || shapeMinLen(tree) == 0 {
		return false
	}
	covered := func(starts []string) bool {
		return len(starts) > 0 && !slices.ContainsFunc(starts, func(start string) bool {
			return !slices.ContainsFunc(literals, func(literal string) bool { return assembledFoldPrefix(start, literal) })
		})
	}
	leading, _ := leadingLiteralAnchors(tree)
	return covered(leading) || covered(reassemblyExtendedLeadingLiterals(tree))
}

func assembledFoldPrefix(value, prefix string) bool {
	runes, want := []rune(value), []rune(prefix)
	return len(want) > 0 && len(runes) >= len(want) && strings.EqualFold(string(runes[:len(want)]), prefix)
}

// assembledContinuationVerifier returns the verifier of tree's mandatory prefix.
// A prefix that uniform junk spells at least once in a full decode allowance
// admits a lane of almost any long text. Such a prefix is read on through bounded
// repetitions, so dx[ :]{1,4}[A-Z][0-9]{2} needs its digits and not only "dx:".
func assembledContinuationVerifier(tree *syntax.Regexp) (*regexp.Regexp, int) {
	prefix, _ := assembledMandatoryPrefix(tree, false)
	if maxDecodeTotalBytes*assembledJunkWeight(prefix) > 1 {
		longer, _ := assembledMandatoryPrefix(tree, true)
		if size := reassemblyMaxBytes(longer); size > 0 && size <= maxReassembledTokenLen && assembledJunkWeight(longer) < assembledJunkWeight(prefix) {
			prefix = longer
		}
	}
	size := reassemblyMaxBytes(prefix)
	if size <= 0 || size > maxReassembledTokenLen || assembledJunkExposure*assembledJunkWeight(prefix) > 1 {
		return nil, 0
	}
	return mustCompileScannerRegexp("^(?:" + prefix.String() + ")"), size
}

// The returned language contains a prefix of every match. complete means the
// entire consuming language is retained, so concatenation may continue. An
// unbounded repetition ends the fixed prefix at its minimum, as does an
// optional element whose own language is not complete; later elements have
// unknown positions. A complete optional element is present or absent. Assertions are omitted because this local
// view does not have the lane's true boundaries. Only full-lane matching checks
// assertions and accepts findings.
//
// With bounded, a repetition with an upper bound is retained whole, like an
// optional element. The result then keeps the operators of tree as they are,
// because expanding X{0,1000} nests deeper than the regexp parser accepts.
func assembledMandatoryPrefix(tree *syntax.Regexp, bounded bool) (*syntax.Regexp, bool) {
	empty := func() *syntax.Regexp { return &syntax.Regexp{Op: syntax.OpEmptyMatch} }
	switch tree.Op {
	case syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText,
		syntax.OpWordBoundary, syntax.OpNoWordBoundary, syntax.OpEmptyMatch:
		return empty(), true
	case syntax.OpCapture:
		return assembledMandatoryPrefix(tree.Sub[0], bounded)
	case syntax.OpConcat, syntax.OpAlternate:
		out := &syntax.Regexp{Op: tree.Op, Flags: tree.Flags}
		complete := true
		for _, sub := range tree.Sub {
			prefix, full := assembledMandatoryPrefix(sub, bounded)
			out.Sub = append(out.Sub, prefix)
			complete = complete && full
			if !full && tree.Op == syntax.OpConcat {
				break
			}
		}
		if bounded {
			return out, complete
		}
		return out.Simplify(), complete
	case syntax.OpQuest:
		// A bounded optional element is either wholly present or absent.
		prefix, full := assembledMandatoryPrefix(tree.Sub[0], bounded)
		if !full {
			return empty(), false
		}
		return &syntax.Regexp{Op: syntax.OpAlternate, Flags: tree.Flags, Sub: []*syntax.Regexp{prefix, empty()}}, true
	case syntax.OpStar:
		return empty(), false
	case syntax.OpPlus, syntax.OpRepeat:
		minimum := tree.Min
		if tree.Op == syntax.OpPlus {
			minimum = 1
		}
		whole := bounded && tree.Op == syntax.OpRepeat && tree.Max >= 0
		if minimum == 0 && !whole {
			return empty(), false
		}
		prefix, full := assembledMandatoryPrefix(tree.Sub[0], bounded)
		if !full && minimum == 0 {
			return empty(), false
		}
		if !full {
			return prefix, false
		}
		out := &syntax.Regexp{Op: syntax.OpRepeat, Flags: tree.Flags, Min: minimum, Max: minimum, Sub: []*syntax.Regexp{prefix}}
		if whole {
			out.Max = tree.Max
			return out, true
		}
		if bounded {
			return out, false
		}
		return out.Simplify(), tree.Op == syntax.OpRepeat && tree.Min == tree.Max
	default:
		return tree, true
	}
}
