// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package normalize

import (
	"math/rand"
	"strings"
	"testing"
	"unicode/utf8"
)

func spanProfile(t *testing.T, name string) SpanProfile {
	t.Helper()
	profile, ok := LookupSpanProfile(name)
	if !ok {
		t.Fatalf("profile %q is unknown", name)
	}
	return profile
}

// The profile new receipts name must rebuild exactly what live scanning read.
func TestLiveSpanProfileMatchesLiveNormalization(t *testing.T) {
	t.Parallel()
	live := spanProfile(t, LiveSpanProfile)
	check := func(s string) {
		t.Helper()
		if got, want := live.ForDLP(s), ForDLP(s); got != want {
			t.Fatalf("ForDLP(%+q) = %+q, live %+q", s, got, want)
		}
		if got, want := live.ForMatching(s), ForMatching(s); got != want {
			t.Fatalf("ForMatching(%+q) = %+q, live %+q", s, got, want)
		}
		if got, want := live.ForMatchingSpaced(s), ForMatchingSpaced(s); got != want {
			t.Fatalf("ForMatchingSpaced(%+q) = %+q, live %+q", s, got, want)
		}
	}
	for r := rune(0); r <= utf8.MaxRune; r++ {
		if utf8.ValidRune(r) {
			check(string(r))
		}
	}
	pieces := []string{"plain ", "\t", "\x00", "\xff", "\u200B", "\u034F", "\u061C", "\uFFA0", "\u00E9", "e\u0301", "\u0457", "\u0301", "\u1100", "\u1161", "\u3000", "\uFB03", "\U0001D173"}
	rnd := rand.New(rand.NewSource(7)) // #nosec G404 -- deterministic property corpus.
	for range 5000 {
		var b strings.Builder
		for range rnd.Intn(12) {
			b.WriteString(pieces[rnd.Intn(len(pieces))])
		}
		check(b.String())
	}
}

func TestSpanProfileV1KeepsPublishedOutput(t *testing.T) {
	t.Parallel()
	v1 := spanProfile(t, SpanProfileV1)
	for _, tc := range []struct {
		name  string
		view  func(string) string
		input string
		want  string
	}{
		{"look-alike base stays unmapped", v1.ForMatching, "a\u0457z", "a\u0456z"},
		{"dlp look-alike base stays unmapped", v1.ForDLP, "\u0401", "\u0415"},
		{"later invisible character stays", v1.ForMatching, "a\u061Cz", "a\u061Cz"},
		{"later invisible character stays spaced", v1.ForMatchingSpaced, "a\u061Cz", "a\u061Cz"},
		{"folded invisible character is stripped", v1.ForMatching, "a\uFFA0z", "az"},
		{"folded invisible character is spaced", v1.ForMatchingSpaced, "a\uFFA0z", "a z"},
		{"zero-width space", v1.ForDLP, "a\u200Bz", "az"},
		{"plain look-alike", v1.ForMatching, "\u0430bc", "abc"},
	} {
		if got := tc.view(tc.input); got != tc.want {
			t.Errorf("%s: %+q = %+q, want %+q", tc.name, tc.input, got, tc.want)
		}
	}
}

func TestLookupSpanProfileRefusesUnknownNames(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"", "pipelock-transform-v", "pipelock-transform-v0", "pipelock-transform-v3", "pipelock-transform-v02", "PIPELOCK-TRANSFORM-V1"} {
		if _, ok := LookupSpanProfile(name); ok {
			t.Errorf("%q was accepted", name)
		}
	}
}
