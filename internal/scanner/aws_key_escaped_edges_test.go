// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// A JSON escape is decoded in place, in text whose line breaks and invisible
// characters are already deleted. Those characters are edges of a key ID all
// the same, as they are for a key written without an escape.
func TestAWSKeyBehindJSONEscapeKeepsDeletedEdges(t *testing.T) {
	s := MustNew(testConfig())
	t.Cleanup(s.Close)
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	escaped := key[:9] + `\u0037` + key[10:]
	for text, want := range map[string]bool{
		"PREV " + escaped + " NEXT":           true,
		"PREV\n" + escaped + "\nNEXT":         true,
		"PREV\t" + escaped + "\tNEXT":         true,
		"PREV\r\n" + escaped + "\r\nNEXT":     true,
		"PREV\u200b" + escaped + "\u200bNEXT": true,
		"PREV\n" + key + "\nNEXT \\u0041":     true,
		"PREV" + escaped + "NEXT":             false,
		"PREV\n" + escaped + "NEXT":           false,
	} {
		if got := hasAWSAccessIDMatch(s.ScanTextForDLP(t.Context(), text)); got != want {
			t.Errorf("scan of %q found = %v, want %v", text, got, want)
		}
		if got := len(s.ScanTextForCoreDLP(t.Context(), text).Matches) > 0; got != want {
			t.Errorf("core scan of %q found = %v, want %v", text, got, want)
		}
	}
}

// Separate values keep the place where they meet as an edge when a JSON escape
// completes the key, as they do for a percent or HTML escape.
func TestAWSKeyBehindJSONEscapeInJoinedValues(t *testing.T) {
	s := MustNew(testConfig())
	t.Cleanup(s.Close)
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	for name, tc := range map[string]struct {
		pieces []string
		want   bool
	}{
		"escape ends a value":    {[]string{"PREV7", key[:9] + `\u0037`, key[10:], "9NEXT"}, true},
		"escape starts a value":  {[]string{"PREV7", key[:9], `\u0037` + key[10:], "9NEXT"}, true},
		"whole in one value":     {[]string{"X", key[:9] + `\u0037` + key[10:], "Y"}, true},
		"three values":           {[]string{"X", key[:6], key[6:9] + `\u0037` + key[10:12], key[12:], "Y"}, true},
		"escape cut by a seam":   {[]string{"X", key[:9] + `\u00`, "37" + key[10:], "Y"}, true},
		"inside longer values":   {[]string{"PREV7" + key[:9] + `\u0037`, key[10:] + "9NEXT"}, false},
		"words with an escape":   {[]string{"ASIA", "PACIFIC", `NORTH\u0045AST`}, false},
		"ordinary escaped words": {[]string{"Asia", `Enterpris\u0065`, "Customers"}, false},
	} {
		text := strings.Join(tc.pieces, "")
		if got := hasAWSAccessIDMatch(s.ScanTextForDLP(WithJoinedText(t.Context(), tc.pieces...), text)); got != tc.want {
			t.Errorf("%s: found = %v, want %v", name, got, tc.want)
		}
	}
}

// A key that only decoding brings out of a URL is judged by its edges in the
// decoded text. A tab or an invisible character there is an edge, though it is
// gone from the text the pattern reads.
func TestAWSKeyDecodedInURLKeepsDeletedEdges(t *testing.T) {
	s := MustNew(testConfig())
	t.Cleanup(s.Close)
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	// The first half ends in an HTML escape for the digit that follows it.
	first, second := key[:9]+"%26%2355", key[10:]
	for query, blocked := range map[string]bool{
		"q=PREV%20" + first + "&r=" + second + "%20NEXT":             true,
		"q=PREV%09" + first + "&r=" + second + "%09NEXT":             true,
		"q=PREV%0D%0A" + first + "&r=" + second + "%0D%0ANEXT":       true,
		"q=PREV%E2%80%8B" + first + "&r=" + second + "%E2%80%8BNEXT": true,
		"q=PREV%09" + first + ";" + second + "%09NEXT":               true,
		"q=PREV%09" + first + "%3B" + second + "%09NEXT":             true,
		"q=PREV" + first + "&r=" + second + "NEXT":                   false,
		"q=PREV%09" + first + "&r=" + second + "NEXT":                false,
		"q=PREV" + first + "&r=" + second + "%09NEXT":                false,
	} {
		if got := !s.Scan(t.Context(), "https://api.vendor.example/p?"+query).Allowed; got != blocked {
			t.Errorf("query %q blocked = %v, want %v", query, got, blocked)
		}
	}
}

// A scanner that has seen enough text proves later texts clean without scanning
// them. That proof must not cover a text in which the scan finds a key.
func TestAWSKeyIsFoundByAWarmScanner(t *testing.T) {
	warm := MustNew(testConfig())
	t.Cleanup(warm.Close)
	ordinary := strings.Repeat("Ordinary text with nothing in it. ", 40)
	for warmed := 0; warmed < 4*largeTextPayoff; warmed += len(ordinary) {
		if r := warm.ScanTextForDLP(t.Context(), ordinary); !r.Clean {
			t.Fatalf("ordinary text: %+v", r.Matches)
		}
	}
	for _, id := range []string{"AKIA" + "Q9W8E7R6T5Y4U3I2", "ASIA" + "Q9W8E7R6T5Y4U3I2"} {
		for _, key := range []string{id, strings.ToLower(id)} {
			for _, escape := range []string{"%s", "%%%02X", "%%25%02X", "&#%d;", `\u%04x`} {
				for at := range key {
					written := key[at : at+1]
					if escape != "%s" {
						written = fmt.Sprintf(escape, key[at])
					}
					whole := key[:at] + written + key[at+1:]
					cut := len(key[:at]+written) + max(0, (len(key)-at-1)/2)
					split := []string{whole[:cut], whole[cut:]}
					for _, gap := range []string{" ", "\n", "\t", "\u200b"} {
						for _, pieces := range [][]string{{"note", whole, "next"}, {"note", split[0], split[1], "next"}} {
							text := strings.Join(pieces, gap)
							if !hasAWSAccessIDMatch(warm.ScanTextForDLP(t.Context(), text)) {
								t.Errorf("a warm scanner missed %q", text)
							}
							joined := strings.Join(pieces, "")
							if !hasAWSAccessIDMatch(warm.ScanTextForDLP(WithJoinedText(t.Context(), pieces...), joined)) {
								t.Errorf("a warm scanner missed the joined values %q", pieces)
							}
						}
					}
				}
			}
		}
	}
}

// A space, a line break, an invisible character or the place where two values meet may
// cut an escape in half. The key it completes keeps its edges.
func TestAWSKeyBehindCutEscape(t *testing.T) {
	s := MustNew(testConfig())
	t.Cleanup(s.Close)
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	for name, escape := range map[string]string{
		"percent": "%41", "double percent": "%2541", "JSON": `\u0041`, "HTML": "&#65;", "HTML hex": "&#x41;",
		"HTML without a semicolon": "&#65", "HTML around percent": "&#37;41", "HTML name around percent": "&percnt;41",
		"padded HTML": "&#" + strings.Repeat("0", 70) + "65;", "padded HTML hex": "&#x" + strings.Repeat("0", 70) + "41;", "padded without a semicolon": "&#" + strings.Repeat("0", 70) + "65",
	} {
		whole := escape + key[1:]
		for cut := 1; cut < len(escape); cut++ {
			for gapName, gap := range map[string]string{"line break": "\n", "tab": "\t", "invisible": "\u200b", "two": "\r\n", "space": " "} {
				text := "PREV\n" + whole[:cut] + gap + whole[cut:] + "\nNEXT"
				if !hasAWSAccessIDMatch(s.ScanTextForDLP(t.Context(), text)) {
					t.Errorf("%s cut at %d by %s: not found in text", name, cut, gapName)
				}
			}
			if got := SplitAWSAccessKeyIDs([]string{"PREV", whole[:cut], whole[cut : len(escape)+8], whole[len(escape)+8:], "NEXT"}); !slices.Contains(got, key) {
				t.Errorf("%s cut at %d: not found over values", name, cut)
			}
			if header, value := HeaderPairForDLP("X-"+whole[:cut], whole[cut:]); header+value != "x-"+strings.ToLower(key) {
				t.Errorf("%s cut at %d: header pair not read in one letter case", name, cut)
			}
		}
	}
	for name, escape := range map[string]string{"percent": "%32", "HTML": "&#50;", "HTML without a semicolon": "&#50", "HTML hex without a semicolon": "&#x32"} {
		for cut := 1; cut < len(escape); cut++ {
			for _, gap := range []string{"\n", " ", "\u200b"} {
				if !hasAWSAccessIDMatch(s.ScanTextForDLP(t.Context(), "PREV\n"+key[:19]+escape[:cut]+gap+escape[cut:])) {
					t.Errorf("%s cut at %d by %q: not found at the end of the text", name, cut, gap)
				}
			}
			if got := SplitAWSAccessKeyIDs([]string{"PREV", key[:19] + escape[:cut], escape[cut:]}); !slices.Contains(got, key) && escape[cut:] != ";" {
				t.Errorf("%s cut at %d: not found over the last values", name, cut)
			}
		}
	}
	for name, text := range map[string]string{
		"percent sign, then a number": "Up 50%\n41 offices in Asia\nPacific",
		"entity, then a digit":        "&#65\n7 items",
		"ampersands":                  "R&\nD & Sales; Asia\nPacific",
	} {
		if !s.ScanTextForDLP(t.Context(), text).Clean {
			t.Errorf("%s: refused", name)
		}
	}
	if got := joinCutEscapes("&#65\n7 %4\n1 %\nzz &am\np; R & D sales; \\u00\n4"); got != "&#65\n7 %41\n %\nzz &amp;\n R & D sales; \\u00\n4" {
		t.Errorf("joined = %q", got)
	}
}
