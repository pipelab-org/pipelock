// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import "regexp/syntax"

// maxRequiredDigitRun caps the run a grammar can demand; a longer demand is
// treated as this many, which keeps the check a necessary condition.
const maxRequiredDigitRun = 64

// regexpTreeMinDigitRun returns a length every match of tree is guaranteed to
// contain as consecutive ASCII digits. It underestimates whenever it is unsure:
// zero-width assertions, optional parts and classes with any non-digit member
// end a run, so the result is only ever a necessary condition for a match.
func regexpTreeMinDigitRun(tree *syntax.Regexp) int {
	run, _ := digitRunBounds(tree)
	return min(run, maxRequiredDigitRun)
}

// digitRunBounds returns the guaranteed inner run and, when every byte the
// tree can match is an ASCII digit, the minimum length of that match (else -1).
func digitRunBounds(tree *syntax.Regexp) (run, digitsOnly int) {
	if tree == nil {
		return 0, -1
	}
	switch tree.Op {
	case syntax.OpLiteral:
		best, cur := 0, 0
		for _, r := range tree.Rune {
			if r >= '0' && r <= '9' {
				cur++
				best = max(best, cur)
			} else {
				cur = 0
			}
		}
		if best == len(tree.Rune) && best > 0 {
			return best, best
		}
		return best, -1
	case syntax.OpCharClass:
		if len(tree.Rune) == 0 || len(tree.Rune)%2 != 0 {
			return 0, -1
		}
		for i := 0; i < len(tree.Rune); i += 2 {
			if tree.Rune[i] < '0' || tree.Rune[i+1] > '9' || tree.Rune[i] > tree.Rune[i+1] {
				return 0, -1
			}
		}
		return 1, 1
	case syntax.OpCapture:
		if len(tree.Sub) == 1 {
			return digitRunBounds(tree.Sub[0])
		}
	case syntax.OpPlus:
		if len(tree.Sub) == 1 {
			return digitRunBounds(tree.Sub[0])
		}
	case syntax.OpRepeat:
		if tree.Min > 0 && (tree.Max < 0 || tree.Max >= tree.Min) && len(tree.Sub) == 1 {
			run, only := digitRunBounds(tree.Sub[0])
			if only > 0 {
				total := min(only*tree.Min, maxRequiredDigitRun)
				return total, total
			}
			return run, -1
		}
	case syntax.OpConcat:
		best, cur := 0, 0
		allDigits := len(tree.Sub) > 0
		for _, child := range tree.Sub {
			run, only := digitRunBounds(child)
			best = max(best, run)
			if only > 0 {
				cur = min(cur+only, maxRequiredDigitRun)
				best = max(best, cur)
				continue
			}
			allDigits = false
			cur = 0
		}
		if allDigits {
			return best, best
		}
		return best, -1
	case syntax.OpAlternate:
		if len(tree.Sub) == 0 {
			return 0, -1
		}
		run, only := maxRequiredDigitRun, maxRequiredDigitRun
		for _, child := range tree.Sub {
			r, o := digitRunBounds(child)
			run = min(run, r)
			if o < 0 {
				only = -1
			} else if only >= 0 {
				only = min(only, o)
			}
		}
		return run, only
	}
	return 0, -1
}

// hasASCIIDigitRun reports whether data holds at least n consecutive ASCII
// digits. n <= 1 is left to the existing digit-count screen.
func hasASCIIDigitRun(data []byte, n int) bool {
	if n <= 1 {
		return true
	}
	cur := 0
	for _, b := range data {
		if b >= '0' && b <= '9' {
			cur++
			if cur >= n {
				return true
			}
			continue
		}
		cur = 0
	}
	return false
}
