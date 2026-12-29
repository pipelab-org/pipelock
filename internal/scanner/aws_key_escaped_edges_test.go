// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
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
