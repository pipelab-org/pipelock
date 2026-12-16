// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// Use the original full field walk, including resets for non-numeric fields.
func referenceStreamFields(s string) bool {
	if !hasMinimumASCIIDigits(s, minDecimalCodeRun) {
		return false
	}
	if len(uniformByteGlueRuns(s)) > 0 {
		return true
	}
	var counts [3]int
	for _, f := range strings.FieldsFunc(s, characterCodeSeparator) {
		_, a := parseDecimalCharacterCode(f)
		_, b := parsePrefixedCharacterCode(f, 'o', 8)
		_, c := parsePrefixedCharacterCode(f, 'b', 2)
		for k, ok := range []bool{a, b, c} {
			if !ok {
				counts[k] = 0
				continue
			}
			counts[k]++
			if counts[k] >= minDecimalCodeRun {
				return true
			}
		}
	}
	return false
}

func TestStreamFieldScan(t *testing.T) {
	for b := range 256 {
		first := byte(b)
		want := first >= '0' && first <= '9' || first == '+' || first == '-' || first == '.'
		if characterCodeFirst[first] != want {
			t.Fatalf("different start at %d", b)
		}
	}
	for _, sep := range []string{" ", ", ", "・", "\t", "　", "\r\n", ";", "/", "_", "é", "\u0301", "\xff"} {
		for _, word := range []string{"101", "100.0", "1e2", "0o145", "0b1100101", "day12", "77kg", "-2", ".5"} {
			for n := minDecimalCodeRun - 1; n <= minDecimalCodeRun+1; n++ {
				list := strings.Repeat(word+sep, n-1) + word
				for _, s := range []string{list, "午後の予定" + sep + list, "2026 11 01 12\tLibrary9 " + list + " / visit", list + " qty. 8"} {
					want := referenceStreamFields(s)
					if got := hasCharacterCodeRun(s); got != want || hasCharacterCodeRunPrepared(s, uniformByteGlueRuns(s), true) != want {
						t.Fatalf("field walk differs for %q", s)
					}
				}
			}
		}
	}
}

func TestStreamDecodedLength(t *testing.T) {
	for _, s := range []string{"", "summer", "日曜日", "cafe\u0301", "📚 books", "\xff", "☕\tmenu=20today"} {
		for n := -1; n <= len(s)+1; n++ {
			pf := dlpPreFilter{minimumRunes: n}
			if pf.admitsLength(s) != (utf8.RuneCountInString(s) >= n) {
				t.Fatalf("minimum %d for %q", n, s)
			}
		}
	}
	for _, recoverQP := range []bool{false, true} {
		for _, s := range []string{"café menu", "in stock", "午後の公園", "book=20list"} {
			views := textEncodingViewsMode(s, recoverQP)
			if strings.Contains(s, "=") {
				if len(views) != 1 || views[0].text != "book list" || views[0].encoding != encodingQuotedPrintable {
					t.Fatal("missing text view")
				}
			} else if len(views) != 0 {
				t.Fatal("unexpected text view")
			}
		}
	}
}
