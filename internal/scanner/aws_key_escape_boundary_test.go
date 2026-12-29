// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"strings"
	"testing"
	"time"
)

func TestAWSKeyJoinedEscapeBoundaries(t *testing.T) {
	s := MustNew(testConfig())
	t.Cleanup(s.Close)
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	for _, pieces := range [][]string{
		{"HELLO7", "%2", "54", "1" + key[1:9], key[9:], "9WORLD"},
		{"HELLO7", "&#6", "5;" + key[1:9], key[9:], "9WORLD"},
		{"HELLO7", "&amp;#65;" + key[1:9], key[9:], "9WORLD"},
		{"HELLO7", "&am", "p;#65;" + key[1:9], key[9:], "9WORLD"},
	} {
		got := s.ScanTextForDLP(WithJoinedText(t.Context(), pieces...), strings.Join(pieces, ""))
		if !hasAWSAccessIDMatch(got) {
			t.Errorf("split escape missed: %q", pieces)
		}
	}
	for _, pieces := range [][]string{
		{"HELLO7%4", "1" + key[1:] + "9WORLD"},
		{"HELLO7&#6", "5;" + key[1:] + "9WORLD"},
		{"HELLO7&amp;#65;" + key[1:] + "9WORLD", "next"},
	} {
		got := s.ScanTextForDLP(WithJoinedText(t.Context(), pieces...), strings.Join(pieces, ""))
		if hasAWSAccessIDMatch(got) {
			t.Errorf("embedded key matched: %q", pieces)
		}
	}
}

func TestAWSKeyDecodedJoinMapping(t *testing.T) {
	for _, tc := range []struct {
		text, marked, decoded, encoding, want string
		ok                                    bool
	}{
		{"%41", "%4\n1", "A", encodingURL, "A\n", true},
		{"x%41y", "x\n%4\n1\ny", "xAy", encodingURL, "x\nA\ny", true},
		{"%2541", "%2\n54\n1", "A", encodingURL, "A\n", true},
		{"&#65;", "&#6\n5;", "A", encodingHTML, "A\n", true},
		{"abc", "a\nbc", "abc", encodingURL, "a\nbc", true},
		{"abc", "axbc", "abc", encodingURL, "", false},
		{"abc", "ab", "abc", encodingURL, "", false},
		{"abc", "abc", "xyz", encodingURL, "", false},
	} {
		got, ok := awsKeyDecodedJoin(tc.text, tc.marked, tc.decoded, tc.encoding)
		if got != tc.want || ok != tc.ok {
			t.Errorf("%q marked %q: got %q, %v; want %q, %v", tc.text, tc.marked, got, ok, tc.want, tc.ok)
		}
	}
}

func TestAWSKeySourceCandidateIndex(t *testing.T) {
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	for _, source := range []string{"", "X" + key + "Z%zz", strings.ToLower(key), key[:19], key + key, "ASIA" + key} {
		c := awsKeyContext{source: source}
		for _, id := range []string{key, strings.ToLower(key), "ASIA" + key[4:]} {
			if got, want := c.sourceHasKey(id), strings.Contains(source, id); got != want {
				t.Errorf("source %q candidate %q: got %v, want %v", source, id, got, want)
			}
			letters := awsKeyContext{alnum: source}
			if got, want := letters.alnumHasKey(id), strings.Contains(source, id); got != want {
				t.Errorf("letters and digits %q candidate %q: got %v, want %v", source, id, got, want)
			}
		}
	}
}

// Candidates that stand alone in a rebuilt view used to search the whole
// source each, which took minutes for a megabyte of them. Reading the source
// happens once, with the first candidate. The others together must not cost
// many times that, which holds on any machine and under any load that lasts.
func TestAWSKeyRebuiltStandaloneCandidatesAreCheckedInOnePass(t *testing.T) {
	view, source := awsKeyDottedCandidates(60000)
	c := awsKeyContext{source: source, view: awsKeyRebuilt}
	start := time.Now()
	if c.acceptsAWSKey(view, 0, awsKeyIDLen) {
		t.Fatal("scrambled split candidate accepted")
	}
	first := time.Since(start)
	start = time.Now()
	// One candidate at a time, as the matcher asks.
	for i := awsKeyIDLen + 1; i+awsKeyIDLen <= len(view); i += awsKeyIDLen + 1 {
		if c.acceptsAWSKey(view, i, i+awsKeyIDLen) {
			t.Fatalf("scrambled split candidate accepted at %d", i)
		}
	}
	if rest := time.Since(start); rest > 20*first+time.Second {
		t.Fatalf("reading the source took %v and the other candidates %v", first, rest)
	}
}
