// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package jsonnumber

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestCardRuns(t *testing.T) {
	card := "4111" + "1111" + "1111" + "1111"
	groups := "4111,1111" + ",1111,1111"
	for _, tt := range []struct {
		name, input string
		want        bool
	}{
		{"array siblings", `[` + groups + `]`, true},
		{"object siblings", `{"a":4111,"b":1111,"c":1111,"d":1111}`, true},
		{"nested values", `{"a":[4111,{"b":1111}],"c":[1111,1111]}`, true},
		{"mixed string and number", `{"a":"4111","b":1111,"c":1111,"d":1111}`, true},
		{"envelope prefix", `{"id":1,"params":{"ids":[` + groups + `]}}`, true},
		{"separate decimals", `[4111.21,1111.22,1111.23,1111.24]`, true},
		{"single decimal", `{"n":0.` + card + `}`, false},
		{"non-digit value breaks run", `{"a":4111,"b":"ordinary","c":1111,"d":1111,"e":1111}`, false},
		{"ordinary telemetry", `[1200.21,3400.22,5600.23,7800.24]`, false},
		{"malformed", `[` + groups, false},
		{"over depth", `[[` + groups + `]]`, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			depth := 64
			if tt.name == "over depth" {
				depth = 1
			}
			if got := slices.ContainsFunc(CardRuns(tt.input, depth), func(run CardRun) bool { return run.Digits == card }); got != tt.want {
				t.Fatalf("candidate found=%v want=%v", got, tt.want)
			}
		})
	}
}

func TestCardRunsOverLimit(t *testing.T) {
	for _, input := range []string{
		`{"n":` + strings.Repeat("9", maxNumberChars+1) + `}`,
		`[[1]]`,
	} {
		depth := 64
		if input == `[[1]]` {
			depth = 1
		}
		if _, limit := CardRunsWithLimit(input, depth); limit == CardRunWithinBudget {
			t.Fatal("valid JSON exceeded the typed inspection limit without reporting it")
		}
	}
}

func TestHasShippedCardCandidate(t *testing.T) {
	valid := "4111" + "1111" + "1111" + "1111"
	for _, tc := range []struct {
		text string
		want bool
	}{
		{valid, true},
		{"8" + valid + "9", true},
		{"4111-1111" + " 1111-1111", true},
		{valid + "-7", true},
		{valid[:15] + "2", false},
		{"4111  1111" + " 1111 1111", true},
	} {
		if got := HasShippedCardCandidate(tc.text, ValidCardNumber); got != tc.want {
			t.Errorf("HasShippedCardCandidate(%q) = %t, want %t", tc.text, got, tc.want)
		}
	}
}

func TestValidCardIssuerShortInput(t *testing.T) {
	// The exported helper must reject short input instead of reading the
	// issuer prefix out of bounds; a 4 or 5 prefix is otherwise accepted.
	for n := 0; n < cardRunMinDigits; n++ {
		digits := make([]byte, n)
		for i := range digits {
			digits[i] = 4
		}
		if ValidCardIssuer(digits, n) {
			t.Fatalf("issuer accepted %d digits", n)
		}
		if ValidCardIssuer(digits, cardRunMinDigits+1) {
			t.Fatalf("issuer accepted %d digits claimed as %d", n, cardRunMinDigits+1)
		}
	}
}

func TestBoundaryCardRuns(t *testing.T) {
	card := "4111" + "1111" + "1111" + "1111"
	view := "4111,," + NumberBoundary + "1111,," + NumberBoundary + "1111,," + NumberBoundary + "1111,,"
	if !slices.ContainsFunc(BoundaryCardRuns(view), func(run CardRun) bool { return run.Digits == card }) {
		t.Fatal("decimal scalar pieces were not joined")
	}
}

func TestIntegralView(t *testing.T) {
	for _, tt := range []struct{ input, want string }{
		{"42", "42"},
		{"-42.5", "-42,,"},
		{"42e-3", "42,,,"},
		{"0.125E+10", "0,,,,,,,,"},
		{"1e10000", "1,,,,,,"},
		{"01.5", "01.5"},
		{"1.", "1."},
		{"1e10001", "1e10001"},
		{strings.Repeat("9", 4097) + ".1", strings.Repeat("9", 4097) + ".1"},
	} {
		t.Run(tt.input[:min(len(tt.input), 20)], func(t *testing.T) {
			if got := IntegralView(json.Number(tt.input)); got != tt.want {
				t.Fatalf("got %q want %q", got, tt.want)
			}
		})
	}
}

func TestCardViewDocumentBoundaries(t *testing.T) {
	for _, tt := range []struct{ name, input, want string }{
		{"document", ` {"n":-42.5,"e":1E+2} `, ` {"n":-42,,,"e":1,,,} `},
		{"root scalar", "0.25", "0,,,"},
		{"array", "[1.5,true,null,2]", "[1,,,true,null,2]"},
		{"literal strings", `{"0.125":"{\"n\":0.125}","v":0.5}`, `{"0.125":"{\"n\":0.125}","v":0,,}`},
		{"escaped quote", `{"a":"\"1.5","n":1.5}`, `{"a":"\"1.5","n":1,,}`},
		{"duplicate occurrences", `{"n":1.5,"n":2.5}`, `{"n":1,,,"n":2,,}`},
		{"integer only", "[42]", "[42]"},
		{"strings only", `["1.5","example"]`, `["1.5","example"]`},
		{"empty", "", ""},
		{"malformed", `{"n":0.125`, `{"n":0.125`},
		{"two documents", "[0.5] [0.5]", "[0.5] [0.5]"},
		{"over depth", "[[[0.5]]]", "[[[0.5]]]"},
		{"over exponent budget", "[0.5,1e10001]", "[0.5,1e10001]"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := CardView(tt.input, 2); got != tt.want {
				t.Fatalf("got %q want %q", got, tt.want)
			}
		})
	}
}

func TestStructuredCardView(t *testing.T) {
	for _, tt := range []struct{ name, input, want string }{
		{"object", `{"n":0.5}`, `{"n":0,,}`},
		{"array", "[0.5,2]", "[0,,,2]"},
		{"padded array", "\n\t [1.5] ", "\n\t [1,,] "},
		{"root number", "0.25", "0.25"},
		{"padded root number", " 0.25 ", " 0.25 "},
		{"root string", `"0.25"`, `"0.25"`},
		{"plain text", "total 0.25", "total 0.25"},
		{"empty", "", ""},
		{"whitespace", " \n", " \n"},
		{"malformed array", "[0.5", "[0.5"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := StructuredCardView(tt.input, 2); got != tt.want {
				t.Fatalf("got %q want %q", got, tt.want)
			}
		})
	}
}

func BenchmarkCardView(b *testing.B) {
	body := `{"rows":[{"ctr":0.125,"position":4.25,"name":"ordinary report"}]}`
	for b.Loop() {
		_ = CardView(body, 64)
	}
}

func TestScalarIntegerCardRuns(t *testing.T) {
	card := "4111" + "1111" + "1111" + "1111"
	for _, number := range []string{card, card + "e10001", "-" + card + ".25", " " + card + "E+3 "} {
		runs := ScalarIntegerCardRuns(number)
		if len(runs) != 1 || runs[0].Digits != card || runs[0].NumberOnly {
			t.Fatalf("number %.24q runs=%+v", number, runs)
		}
	}
	for _, number := range []string{strings.Repeat("7", 4097), "0." + card, card[:15] + "e5", card + "1", "-", ""} {
		if runs := ScalarIntegerCardRuns(number); len(runs) != 0 {
			t.Fatalf("number %.24q produced runs %+v", number, runs)
		}
	}
}

func TestBoundaryCardRunsWithSpans_PreservesRepeatedOccurrences(t *testing.T) {
	p1, p2, p3, p4 := "4111", "1111", "1111", "1111"
	cardDigits := p1 + p2 + p3 + p4
	// Repeated WINDOW card value separated by benign tokens, plus a malformed ",\x1fx," separator.
	chunk := "note " + p1 + ",\x1fs," + p2 + ",\x1fs," + p3 + ",\x1fs," + p4 + " tail"
	view := "a,\x1fx,b,\x1f," + chunk + ",\x1f,mid0,\x1f,mid1,\x1f," + chunk + ",\x1f,end"

	runs, spans := BoundaryCardRunsWithSpans(view)
	if len(runs) != len(spans) {
		t.Fatalf("len(runs)=%d != len(spans)=%d", len(runs), len(spans))
	}
	var matchingSpans [][2]int
	for i, r := range runs {
		if r.Digits == cardDigits {
			matchingSpans = append(matchingSpans, spans[i])
		}
	}
	if len(matchingSpans) < 2 {
		t.Fatalf("expected >= 2 distinct spans for repeated card, got %v (runs=%+v)", matchingSpans, runs)
	}
	if matchingSpans[0][1] >= matchingSpans[len(matchingSpans)-1][0] {
		t.Fatalf("expected non-overlapping distinct occurrence spans, got %v", matchingSpans)
	}
	for _, sp := range matchingSpans {
		if sp[0] < 0 || sp[1] > len(view) || sp[0] >= sp[1] {
			t.Fatalf("invalid span %v for view len %d", sp, len(view))
		}
	}
	// Cold BoundaryCardRuns still deduplicates by CardRun value.
	cold := BoundaryCardRuns(view)
	if len(cold) != 1 || cold[0].Digits != cardDigits {
		t.Fatalf("cold BoundaryCardRuns=%+v, want 1 deduplicated run for %s", cold, cardDigits)
	}
}

func TestBoundaryCardRunsLeadingZerosAndFollowingCard(t *testing.T) {
	zeros := strings.Repeat("0,\x1f,", 64) + "0"
	if runs := BoundaryCardRuns(zeros); len(runs) != 0 {
		t.Fatalf("all-zero numeric view produced runs: %+v", runs)
	}
	p1, p2, p3, p4 := "4111", "1111", "1111", "1111"
	cardDigits := p1 + p2 + p3 + p4
	withCard := zeros + ",\x1f," + p1 + ",\x1f," + p2 + ",\x1f," + p3 + ",\x1f," + p4
	runs := BoundaryCardRuns(withCard)
	found := false
	for _, r := range runs {
		if r.Digits == cardDigits {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("missing card %s after leading zeros: %+v", cardDigits, runs)
	}
}
