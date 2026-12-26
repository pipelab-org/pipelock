// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package carddlp

import (
	"fmt"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/cardtest"
)

func TestCandidateEnumeration(t *testing.T) {
	pan := cardtest.Issuer("4019", 16)
	for _, tc := range []struct {
		value string
		count int
	}{
		{pan, 1},
		{"x" + pan, 1},
		{"order" + pan, 0},
		{"9" + pan, 0},
		{pan + "9", 0},
		{pan[:8] + " " + pan[8:], 1},
		{pan[:4] + "." + pan[4:], 0},
		{pan[:4] + "\t" + pan[4:], 0},
		{pan + " 12/28", 1},
		{"1234." + cardtest.Grouped(pan, "."), 1},
		{"1234__" + cardtest.Grouped(pan, "__"), 1},
		{cardtest.Grouped(pan, "__") + "__1234", 1},
		{strings.Repeat("4242", 4) + "__" + pan, 2},
		{"4242_4242_4242_4242__" + cardtest.Grouped(pan, "_"), 2},
		{"order__" + pan, 0},
		{pan + "__order", 0},
		{strings.Repeat("4242", 4) + "-" + cardtest.Grouped(pan, "-"), 2},
		{cardtest.Grouped(pan, "-") + "-" + cardtest.Grouped(pan, "-"), 2},
	} {
		t.Run(tc.value, func(t *testing.T) {
			count := 0
			Visit(tc.value, false, func(c Candidate) bool {
				count++
				if !ValidCardNumber(c.Digits) {
					t.Fatal("invalid candidate")
				}
				return false
			})
			if count != tc.count {
				t.Fatalf("count=%d want=%d", count, tc.count)
			}
		})
	}
	for _, sep := range []string{" ", "-", ".", "/", "_", "--", ".-"} {
		if !Visit(cardtest.Grouped(pan, sep), false, func(Candidate) bool { return true }) {
			t.Errorf("missing separator %q", sep)
		}
	}
	for _, text := range []string{pan[:8] + "," + pan[8:], pan[:4] + "." + pan[4:], pan[:4] + "///" + pan[4:], pan[:4] + "!!!" + pan[4:]} {
		if !Visit(text, true, func(Candidate) bool { return true }) {
			t.Errorf("missing reconstructed candidate %q", text)
		}
	}
}

func TestIssuerRangesAndGroupings(t *testing.T) {
	for _, tc := range []struct {
		prefix string
		length int
		groups []int
	}{
		{"4", 16, []int{4, 4, 4, 4}},
		{"4", 19, []int{4, 4, 4, 4, 3}},
		{"51", 16, []int{4, 4, 4, 4}},
		{"2221", 16, []int{4, 4, 4, 4}},
		{"2720", 16, []int{4, 4, 4, 4}},
		{"34", 15, []int{4, 6, 5}},
		{"37", 15, []int{4, 4, 4, 3}},
		{"300", 14, []int{4, 6, 4}},
		{"3095", 14, []int{4, 4, 4, 2}},
		{"36", 16, []int{4, 4, 4, 4}},
		{"38", 14, []int{4, 6, 4}},
		{"39", 14, []int{4, 6, 4}},
		{"6011", 19, []int{4, 4, 4, 4, 3}},
		{"644", 16, []int{4, 4, 4, 4}},
		{"65", 16, []int{4, 4, 4, 4}},
		{"3528", 17, []int{4, 4, 4, 4, 1}},
		{"3589", 18, []int{4, 4, 4, 4, 2}},
		{"62", 19, []int{4, 4, 4, 4, 3}},
		{"81", 16, []int{4, 4, 4, 4}},
		{"2200", 16, []int{4, 4, 4, 4}},
		{"2204", 16, []int{4, 4, 4, 4}},
		{"5018", 16, []int{4, 4, 4, 4}},
		{"5020", 17, []int{4, 4, 4, 4, 1}},
		{"5038", 18, []int{4, 4, 4, 4, 2}},
		{"5893", 19, []int{4, 4, 4, 4, 3}},
		{"6304", 16, []int{4, 4, 4, 4}},
		{"6759", 16, []int{4, 4, 4, 4}},
		{"6761", 16, []int{4, 4, 4, 4}},
		{"6762", 16, []int{4, 4, 4, 4}},
		{"6763", 16, []int{4, 4, 4, 4}},
	} {
		t.Run(fmt.Sprintf("%s/%d", tc.prefix, tc.length), func(t *testing.T) {
			pan := cardtest.Issuer(tc.prefix, tc.length)
			if !ValidCardNumber(pan) {
				t.Fatal("issuer rejected")
			}
			for _, sep := range []string{" ", "-", ".", "/", "_", "--", ".-"} {
				var groups []string
				at := 0
				for _, size := range tc.groups {
					groups = append(groups, pan[at:at+size])
					at += size
				}
				if !Visit(strings.Join(groups, sep), false, func(Candidate) bool { return true }) {
					t.Errorf("grouping rejected %v sep=%q", tc.groups, sep)
				}
			}
		})
	}
	for _, tc := range []struct {
		prefix string
		length int
	}{{"4", 13}, {"4", 20}, {"81", 19}, {"2205", 16}, {"50", 16}, {"56", 16}, {"6764", 16}, {"3094", 14}, {"35", 14}} {
		if ValidCardNumber(cardtest.Issuer(tc.prefix, tc.length)) {
			t.Errorf("unsupported issuer admitted %s/%d", tc.prefix, tc.length)
		}
	}
}

func TestPublicExamplesExact(t *testing.T) {
	for pan := range publicTestPANs {
		if !IsPublicTestPAN(pan) || !IsPublicTestPAN(cardtest.Grouped(pan, "/")) {
			t.Errorf("published example not recognized")
		}
		if IsPublicTestPAN(pan+"0") || IsPublicTestPAN("x"+pan) || IsPublicTestPAN(pan[:4]+"\t"+pan[4:]) {
			t.Fatal("non-exact example admitted")
		}
	}
	if IsPublicTestPAN(strings.Repeat("4", 20)) {
		t.Fatal("oversize example")
	}
}

func BenchmarkCandidateEnumeration(b *testing.B) {
	for _, size := range []int{1024, 16384, 262144} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			text := strings.Repeat("1234.", size/5)
			b.SetBytes(int64(len(text)))
			for b.Loop() {
				Visit(text, false, func(Candidate) bool { return false })
			}
		})
	}
}

func TestTextSpanProjection(t *testing.T) {
	pan := cardtest.Issuer("4019", 16)
	for _, value := range []string{pan, pan[:4] + "\u200b" + pan[4:], "４" + pan[1:], pan[:4] + "\x00" + pan[4:]} {
		input := "prefix: " + value + " suffix"
		found := VisitText(input, func(c Candidate) bool {
			if input[c.Start:c.End] != value || c.Digits != pan {
				t.Fatalf("raw span projection changed: %+v", c)
			}
			return true
		})
		if !found {
			t.Errorf("missing folded card %q", value)
		}
	}
	if VisitText("１２３４\t５６７８", func(Candidate) bool { return true }) {
		t.Fatal("joined a table boundary")
	}
}

func TestDecoderWindowAdmission(t *testing.T) {
	pan := cardtest.Issuer("4019", 16)
	text := "8" + pan + "9"
	if Visit(text, false, func(Candidate) bool { return true }) {
		t.Fatal("enforced a partial numeric window")
	}
	if !VisitWindow(text, func(c Candidate) bool { return c.Digits == pan }) {
		t.Fatal("artificial window boundary suppressed lane admission")
	}
}

func TestLegacySpaceDashPresentations(t *testing.T) {
	for _, size := range []int{15, 16} {
		prefix := "4019"
		if size == 15 {
			prefix = "3719"
		}
		pan := cardtest.Issuer(prefix, size)
		for a := 1; a < size; a++ {
			for b := a; b < size; b++ {
				groups := []string{pan[:a], pan[a:]}
				if b > a {
					groups = []string{pan[:a], pan[a:b], pan[b:]}
				}
				for _, sep := range []string{" ", "-", " - ", "  ", "   "} {
					text := strings.Join(groups, sep)
					if !Visit(text, false, func(c Candidate) bool { return c.Digits == pan }) {
						t.Errorf("lost size=%d grouping=%d,%d separator=%q", size, a, b, sep)
					}
				}
			}
		}
	}
}

func TestDottedPrefixBeforeNumericDashTail(t *testing.T) {
	pan := cardtest.Issuer("4019", 16)
	for _, tail := range []string{"-692", " - 692", "   -   692"} {
		text := pan[:6] + "." + pan[6:] + tail
		if !Visit(text, false, func(c Candidate) bool { return c.Digits == pan }) {
			t.Errorf("valid shorter prefix lost before %q", tail)
		}
	}
	for _, tail := range []string{"", "-word", "-", "  ", "	-692"} {
		text := pan[:6] + "." + pan[6:] + tail
		if Visit(text, false, func(c Candidate) bool { return c.Digits == pan }) {
			t.Errorf("decimal was joined before %q", tail)
		}
	}
}

func TestVisitURLPunctuationAndDigitRunGate(t *testing.T) {
	pan14 := cardtest.Issuer("3019", 14)
	for _, sep := range []string{"=", "&", "%"} {
		text := "a=" + pan14[:7] + sep + pan14[7:] + "&ok=1"
		if !Visit(text, true, func(c Candidate) bool { return c.Digits == pan14 }) {
			t.Fatalf("Visit(allGroups=true) missed 14-digit card with URL separator %q in %q", sep, text)
		}
		if VisitWindow(text, func(Candidate) bool { return true }) {
			t.Fatalf("VisitWindow unexpectedly bridged URL separator %q in %q", sep, text)
		}
	}
	if !VisitWindow("8"+pan14[:7]+"-"+pan14[7:]+"9", func(c Candidate) bool { return c.Digits == pan14 }) {
		t.Fatal("VisitWindow missed open-edge 14-digit card")
	}
	// Scattered digits totaling >= 14 with letter breaks cannot form a card run.
	scattered := "a1234b5678c9012d3456e"
	if Visit(scattered, false, func(Candidate) bool { return true }) || Visit(scattered, true, func(Candidate) bool { return true }) {
		t.Fatalf("scattered digits matched unexpectedly: %q", scattered)
	}
	if VisitStrictNormalized(scattered, func(Candidate) bool { return true }) {
		t.Fatalf("VisitStrictNormalized matched scattered digits: %q", scattered)
	}
	// Non-ASCII bytes inside a 14-digit strict run must still be visited.
	nbspPan := pan14[:4] + "\u00a0" + pan14[4:10] + "\u00a0" + pan14[10:]
	if !VisitStrictNormalized(nbspPan, func(c Candidate) bool { return c.Digits == pan14 }) {
		t.Fatalf("VisitStrictNormalized missed NBSP-bridged 14-digit card %q", nbspPan)
	}
}

func TestValidIssuerFirstDigitMatchesValidCardIssuer(t *testing.T) {
	var accepted [10]bool
	var digits [MaxDigits]byte
	for n := MinDigits; n <= MaxDigits; n++ {
		for p4 := range 10000 {
			digits[0] = byte(p4 / 1000)
			digits[1] = byte((p4 / 100) % 10)
			digits[2] = byte((p4 / 10) % 10)
			digits[3] = byte(p4 % 10)
			digits[4] = 0
			digits[5] = 0
			if ValidCardIssuer(digits[:n], n) {
				accepted[digits[0]] = true
			}
		}
		// Cover Discover 622126-622925 prefix6 range as well.
		for p6 := 622126; p6 <= 622925; p6++ {
			digits[0] = 6
			digits[1] = 2
			digits[2] = 2
			digits[3] = byte((p6 / 100) % 10)
			digits[4] = byte((p6 / 10) % 10)
			digits[5] = byte(p6 % 10)
			if ValidCardIssuer(digits[:n], n) {
				accepted[digits[0]] = true
			}
		}
	}
	for d := range byte(10) {
		got := ValidIssuerFirstDigit('0' + d)
		if got != accepted[d] {
			t.Errorf("ValidIssuerFirstDigit(%q) = %v, want %v", '0'+d, got, accepted[d])
		}
	}
	for _, nonDigit := range []byte{0, ' ', '/', ':', 'a', '9' + 1} {
		if ValidIssuerFirstDigit(nonDigit) {
			t.Errorf("ValidIssuerFirstDigit(%q) = true, want false", nonDigit)
		}
	}
}

func TestValidCardDigitsASCII(t *testing.T) {
	pan16 := cardtest.Issuer("4019", 16)
	pan14 := cardtest.Issuer("3019", 14)
	pan19 := cardtest.Issuer("6011", 19)
	for _, tc := range []struct {
		name string
		raw  string
		want bool
	}{
		{"valid-16", pan16, true},
		{"valid-14", pan14, true},
		{"valid-19", pan19, true},
		{"empty", "", false},
		{"too-short", pan14[:MinDigits-1], false},
		{"too-long", pan19 + "0", false},
		{"leading-zero", "0" + pan16[1:], false},
		{"leading-one", "1" + pan16[1:], false},
		{"separator-disallowed", pan16[:4] + " " + pan16[4:], false},
		{"non-digit-byte", pan16[:15] + "a", false},
		{"bad-luhn", pan16[:15] + string('0'+(pan16[15]-'0'+1)%10), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ValidCardDigitsASCII([]byte(tc.raw)); got != tc.want {
				t.Fatalf("ValidCardDigitsASCII(%q) = %v, want %v", tc.raw, got, tc.want)
			}
		})
	}
}
