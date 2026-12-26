// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

// Package carddlp enumerates bounded, overlapping card candidates. Recognition
// depends only on each candidate's digits and internal presentation.
package carddlp

// Candidate is a validated card span in the supplied view. Offsets are bytes.
type Candidate struct {
	Start, End    int
	Digits        string
	PublicExample bool
}

// Visit calls yield for every issuer/Luhn-valid contiguous or grouped
// candidate. Space/dash groupings retain the legacy text contract; a single
// dot only joins canonical groups. Reconstructed URL views admit arbitrary
// groupings. A false return continues enumeration; true stops it. Each digit
// group starts independently, so rejected prefixes cannot swallow neighbors.
// At most 19 digit groups can precede any separator run, so both modes
// take O(len(text)) work. Text mode preserves pure tab/line joins as boundaries; mixed numeric
// presentations retain the legacy detection floor.
func Visit(text string, reconstructed bool, yield func(Candidate) bool) bool {
	return visit(text, candidateView{allGroups: reconstructed}, yield)
}

// VisitWindow conservatively admits partial decoder windows. Window edges and
// digit groups may be artificial, so they cannot reject a candidate. Findings
// must always be confirmed by Visit on the complete lane before enforcement.
func VisitWindow(text string, yield func(Candidate) bool) bool {
	return visit(text, candidateView{openEdges: true}, yield)
}

// VisitWrittenURL narrows Visit's reconstructed URL grammar to candidates one
// URL component presents as a single number: contiguous digits, groups divided
// only by spaces, dashes or dots, or a standard card grouping divided by any
// URL punctuation. Unrelated values in a list don't qualify.
func VisitWrittenURL(text string, yield func(Candidate) bool) bool {
	return visit(text, candidateView{allGroups: true, writtenURL: true}, yield)
}

type candidateView struct{ allGroups, openEdges, strictSeparators, writtenURL bool }

func visit(text string, view candidateView, yield func(Candidate) bool) bool {
	if !hasCandidateDigitRun(text, view.allGroups) {
		return false
	}
	for start := 0; start < len(text); {
		if !digit(text[start]) {
			start++
			continue
		}
		next := start + 1
		if !view.openEdges {
			for next < len(text) && digit(text[next]) {
				next++
			}
		}
		if ValidIssuerFirstDigit(text[start]) && (view.openEdges || leftBoundary(text, start)) {
			var digits [MaxDigits]byte
			var groups [MaxDigits]int
			n, count, at, dots := 0, 0, start, 0
			canonicalSeparators, legacySeparators, dottedSeparators := true, true, true
			controls, visible := false, false
			numberSeparators := true
			presentationAllowed := func(groupCount int) bool {
				if view.writtenURL && groupCount > 1 {
					return numberSeparators || canonical(groups[:groupCount])
				}
				if view.allGroups || view.strictSeparators || groupCount == 1 {
					return true
				}
				if controls {
					return view.openEdges || visible || numericPunctuationBefore(text, start) || numericPunctuationAfter(text, at)
				}
				return legacySeparators || dottedSeparators && dots > 0 && (groupCount != 2 || at-start != n+1 || numericDashTail(text, at)) || canonicalSeparators && canonical(groups[:groupCount])
			}
			for at < len(text) && digit(text[at]) {
				groupStart := at
				for at < len(text) && digit(text[at]) && n < MaxDigits {
					digits[n] = text[at] - '0'
					n++
					at++
					if view.openEdges && n >= MinDigits {
						groups[count] = at - groupStart
						if presentationAllowed(count + 1) {
							if validCardDigits(digits[:n]) && yield(candidateFromDigits(digits[:n], start, at)) {
								return true
							}
						}
					}
				}
				if at < len(text) && digit(text[at]) {
					break
				}
				groups[count] = at - groupStart
				count++
				if !view.openEdges && n >= MinDigits && rightBoundary(text, at) && presentationAllowed(count) {
					if validCardDigits(digits[:n]) && yield(candidateFromDigits(digits[:n], start, at)) {
						return true
					}
				}
				sepStart := at
				for at < len(text) && ((view.strictSeparators && (separator(text[at]) || controlSeparator(text[at]))) || (view.allGroups && (urlSeparator(text[at]) || controlSeparator(text[at]))) || (!view.allGroups && (separator(text[at]) || controlSeparator(text[at])) && (at-sepStart < 2 || text[at] == ' ' || text[at] == '-' || controls || controlSeparator(text[at])))) {
					controls = controls || controlSeparator(text[at])
					visible = visible || !controlSeparator(text[at])
					canonicalSeparators = canonicalSeparators && text[at] != ',' && !controlSeparator(text[at])
					legacySeparators = legacySeparators && (text[at] == ' ' || text[at] == '-')
					dottedSeparators = dottedSeparators && (text[at] == ' ' || text[at] == '-' || text[at] == '.')
					numberSeparators = numberSeparators && (text[at] == ' ' || text[at] == '-' || text[at] == '.')
					if text[at] == '.' {
						dots++
					}
					at++
				}
				if at == sepStart || at == len(text) || !digit(text[at]) || n == MaxDigits {
					break
				}
			}
		}
		start = next
	}
	return false
}

// Pure table/line joins remain boundaries. A mixed numeric presentation,
// including numeric punctuation beside a control-joined candidate, retains the
// legacy detection floor. These probes stop at the next digit group or text.
func numericPunctuationBefore(text string, at int) bool {
	punctuation := false
	for at--; at >= 0 && (separator(text[at]) || controlSeparator(text[at])); at-- {
		punctuation = punctuation || separator(text[at]) && text[at] != ' '
	}
	return punctuation && at >= 0 && digit(text[at])
}

func numericPunctuationAfter(text string, at int) bool {
	punctuation := false
	for at < len(text) && (separator(text[at]) || controlSeparator(text[at])) {
		punctuation = punctuation || separator(text[at]) && text[at] != ' '
		at++
	}
	return punctuation && at < len(text) && digit(text[at])
}

func controlSeparator(b byte) bool { return b == '\t' || b == '\r' || b == '\n' }

func canonical(g []int) bool {
	if len(g) == 3 {
		return g[0] == 4 && g[1] == 6 && (g[2] == 4 || g[2] == 5)
	}
	if len(g) != 4 && len(g) != 5 {
		return false
	}
	for _, size := range g[:3] {
		if size != 4 {
			return false
		}
	}
	if len(g) == 4 {
		return g[3] >= 2 && g[3] <= 4
	}
	return g[3] == 4 && g[4] >= 1 && g[4] <= 3
}

func digit(b byte) bool { return b >= '0' && b <= '9' }
func word(b byte) bool  { return digit(b) || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b == '_' }

// hasCandidateDigitRun reports whether text contains any run of at least
// MinDigits ASCII digits bridged solely by separators visit can cross.
func hasCandidateDigitRun(text string, allGroups bool) bool {
	run := 0
	for i := range len(text) {
		b := text[i]
		if digit(b) {
			run++
			if run >= MinDigits {
				return true
			}
			continue
		}
		if run == 0 {
			continue
		}
		if allGroups {
			if urlSeparator(b) || controlSeparator(b) {
				continue
			}
		} else if separator(b) || controlSeparator(b) {
			continue
		}
		run = 0
	}
	return false
}

func separator(b byte) bool {
	return b == ' ' || b == '-' || b == '.' || b == '/' || b == '_' || b == ','
}

func leftBoundary(s string, at int) bool {
	if at == 0 || !word(s[at-1]) {
		return true
	}
	if s[at-1] == '_' {
		if at == 1 || digit(s[at-2]) || !word(s[at-2]) {
			return true
		}
		if s[at-2] == '_' && (at == 2 || digit(s[at-3]) || !word(s[at-3])) {
			return true
		}
	}
	return !digit(s[at-1]) && (at == 1 || !word(s[at-2]))
}

func rightBoundary(s string, at int) bool {
	if at == len(s) || !word(s[at]) {
		return true
	}
	if s[at] != '_' {
		return false
	}
	if at+1 == len(s) || digit(s[at+1]) || !word(s[at+1]) {
		return true
	}
	return s[at+1] == '_' && (at+2 == len(s) || digit(s[at+2]) || !word(s[at+2]))
}

// URL punctuation is structure, not card data. Alphabetic components remain
// barriers; query-value concatenation is built by the URL parser separately.
func urlSeparator(b byte) bool {
	return b == ' ' || b >= '!' && b <= '/' || b >= ':' && b <= '@' || b >= '[' && b <= '`' || b >= '{' && b <= '~'
}

// A following dash and numeric group keeps a dotted prefix in a grouped
// number, including a Luhn-valid shorter prefix before an invalid suffix.
// This does not join an isolated decimal or cross a tab/line boundary.
func numericDashTail(text string, at int) bool {
	dash := false
	for at < len(text) && (text[at] == ' ' || text[at] == '-') {
		dash = dash || text[at] == '-'
		at++
	}
	return dash && at < len(text) && digit(text[at])
}

func candidateFromDigits(digits []byte, start, end int) Candidate {
	var ascii [MaxDigits]byte
	for i, d := range digits {
		ascii[i] = d + '0'
	}
	value := string(ascii[:len(digits)])
	return Candidate{Start: start, End: end, Digits: value, PublicExample: IsPublicTestPAN(value)}
}
