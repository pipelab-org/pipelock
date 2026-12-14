// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"strings"
	"testing"
)

func TestStreamTokenSearchParity(t *testing.T) {
	const word = "CAFE"
	for _, prefix := range []string{"", "C", "COCOA ", strings.Repeat("公園 川辺 ", 200)} {
		views := []spanTextView{{text: "mountain", viewLabel: "first"}, {text: prefix + word, viewLabel: "next"}}
		check := func(start, end int, label string, ok bool) {
			t.Helper()
			if !ok || start != len(prefix) || end != len(prefix)+len(word) || label != "next" {
				t.Fatalf("prefix length %d: got (%d, %d, %q, %t)", len(prefix), start, end, label, ok)
			}
		}
		check(indexHexTokenView(word, views))
		for k := encodedTokenBase64Std; k <= encodedTokenBase32Hex; k++ {
			check(indexEncodedTokenView(word, views, k))
		}
	}
}
