// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"strings"
	"testing"
	"unicode"
)

func TestStreamTextPreparation(t *testing.T) {
	for _, unit := range []string{"", "bookstore", "夜の公園　午後", "caf\u00e9 and cafe\u0301", "town\tdate\r\nriver", "  ", "a\xffb", "a\xff b\xfe", "a � b"} {
		text := strings.Repeat(unit, 80)
		want := text
		if strings.ContainsFunc(text, unicode.IsSpace) {
			want = strings.Map(func(r rune) rune {
				if unicode.IsSpace(r) {
					return -1
				}
				return r
			}, text)
		}
		if got := compactTextDLPWhitespace(text); got != want {
			t.Fatal("compacted bytes differ")
		}
		shared := &sharedDecodes{}
		m := &decodingMemo{shared: shared}
		roots := newKnownSecretRoots(text)
		if m.knownRoots(text) != roots {
			t.Fatal("cold transforms differ")
		}
		shared.normalize(text)
		before := shared.store.retainedBytes
		for _, memo := range []*decodingMemo{nil, {}, m, {shared: shared, cardText: true}} {
			if memo.knownRoots(text) != roots || shared.store.retainedBytes != before {
				t.Fatal("root transforms or budget differ")
			}
		}
	}
}

func TestStreamLiteralSearch(t *testing.T) {
	for _, literals := range [][]string{nil, {""}, {"road"}, {"http://", "https://"}, {"a:b", ":"}, {"end:"}} {
		p := &compiledPattern{requiredLiteralsAny: literals}
		for _, s := range []string{"", "a", "a:B", "::", "on the ROAD", "café: 5:30", "end:", "book: HTTP://book.example", "news: https://news.example", "x:http:"} {
			want := len(literals) == 0
			for _, literal := range literals {
				for i := 0; i+len(literal) <= len(s); i++ {
					want = want || asciiEqualFold(s[i:i+len(literal)], literal)
				}
			}
			if responsePatternCanMatch(p, s) != want {
				t.Fatalf("candidate mismatch for %q", s)
			}
		}
	}
}
