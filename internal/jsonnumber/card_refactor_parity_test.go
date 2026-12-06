// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package jsonnumber

import (
	"encoding/json"
	"io"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"
)

// Verbatim origin/main copies (6530af1605) of the two entries this change
// gave early returns.
func oldBoundaryCardRuns(view string) []CardRun {
	boundaries := boundarySeparator.FindAllStringSubmatch(view, -1)
	if len(boundaries) == 0 {
		return nil
	}
	parts := boundarySeparator.Split(view, -1)
	var runs []CardRun
	var pieces []cardPiece
	var windows []cardPiece
	flush := func() {
		if len(pieces) > 1 || len(pieces) == 1 && pieces[0].derived {
			runs = appendCardSubruns(runs, pieces)
		}
		pieces = nil
	}
	for i, part := range parts {
		number := true
		if i > 0 && (boundaries[i-1][1] == "s" || boundaries[i-1][1] == "t") {
			number = false
		}
		if i < len(boundaries) && (boundaries[i][1] == "n" || boundaries[i][1] == "t") {
			number = false
		}
		untrusted := i > 0 && boundaries[i-1][1] == "u" || i < len(boundaries) && boundaries[i][1] == "u"
		// Only numeric atoms carry IntegralView's trailing comma mask. A string
		// prefix, suffix, sign or comma must not be cropped into a new piece.
		derived := number && !untrusted && strings.HasSuffix(part, ",")
		if number || untrusted {
			part = strings.TrimRight(part, ",")
		}
		windows = append(windows, cardPiece{spelling: part, number: number && !untrusted, derived: derived})
		piece := cardPiece{digits: part, derived: derived}
		if number && !untrusted {
			if !allDigits(part) {
				flush()
				continue
			}
		} else if grouped, ok := stringCardPiece(part); ok {
			piece = grouped
		} else {
			flush()
			continue
		}
		piece.number = number && !untrusted
		piece.untrusted = untrusted
		pieces = append(pieces, piece)
	}
	flush()
	return appendCardWindows(runs, windows)
}

func oldCardRunsWithLimit(text string, maxDepth int) ([]CardRun, CardRunLimit) {
	if !json.Valid([]byte(text)) {
		return nil, CardRunWithinBudget
	}
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	type frame struct {
		object    bool
		expectKey bool
	}
	var stack []frame
	var runs []CardRun
	var pieces []cardPiece
	var windows []cardPiece
	flush := func() {
		runs = appendCardSubruns(runs, pieces)
		pieces = nil
	}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			flush()
			return appendCardWindows(runs, windows), CardRunWithinBudget
		}
		if err != nil {
			return nil, CardRunNumberLimit
		}
		switch v := tok.(type) {
		case json.Delim:
			switch v {
			case '{', '[':
				stack = append(stack, frame{object: v == '{', expectKey: v == '{'})
				if len(stack) > maxDepth {
					return nil, CardRunDepthLimit
				}
			case '}', ']':
				stack = stack[:len(stack)-1]
			}
		case string:
			if len(stack) > 0 && stack[len(stack)-1].object && stack[len(stack)-1].expectKey {
				stack[len(stack)-1].expectKey = false
				continue
			}
			windows = append(windows, cardPiece{spelling: v})
			if piece, ok := stringCardPiece(v); ok {
				pieces = append(pieces, piece)
			} else {
				flush()
			}
		case json.Number:
			if _, ok := boundedComponents(v.String()); !ok {
				return nil, CardRunNumberLimit
			}
			integer, _, _ := strings.Cut(v.String(), ".")
			integer, _, _ = strings.Cut(integer, "e")
			integer, _, _ = strings.Cut(integer, "E")
			windows = append(windows, cardPiece{spelling: integer, number: true})
			if allDigits(integer) {
				pieces = append(pieces, cardPiece{digits: integer, number: true, derived: strings.ContainsAny(v.String(), ".eE")})
			} else {
				flush()
				// A minus sign ends adjacency, but does not exempt a single card.
				if unsigned, signed := strings.CutPrefix(integer, "-"); signed && allDigits(unsigned) {
					runs = appendCardSubruns(runs, []cardPiece{{digits: unsigned, number: true, derived: strings.ContainsAny(v.String(), ".eE")}})
				}
			}
		default:
			// Booleans and null must retain their place in the scalar sequence.
			barrier, _ := json.Marshal(v)
			windows = append(windows, cardPiece{spelling: string(barrier)})
			flush()
		}
		if len(stack) > 0 && stack[len(stack)-1].object && !stack[len(stack)-1].expectKey {
			stack[len(stack)-1].expectKey = true
		}
	}
}

func TestCanonCardEarlyReturnsMatchOrigin(t *testing.T) {
	rnd := rand.New(rand.NewPCG(15, 16)) // #nosec G404 -- reproducible synthetic test corpus
	atoms := []string{"4539", "1488", "0343", "6467", "0", "1", ",", "\x1f", ",\x1f,", ",\x1fs,", ",\x1fn,", ",\x1fu,", ",\x1ft,", " ", "\t", "\r", "\n", " ", "{", "}", "[", "]", "\"", ":", "-", "true", "false", "null", "1e2", ".5", "\\u0034", "x", "\xff"}
	for range 400000 {
		var b strings.Builder
		for range rnd.IntN(16) {
			b.WriteString(atoms[rnd.IntN(len(atoms))])
		}
		s := b.String()
		if got, want := BoundaryCardRuns(s), oldBoundaryCardRuns(s); !reflect.DeepEqual(got, want) {
			t.Fatalf("BoundaryCardRuns(%q) = %v, origin %v", s, got, want)
		}
		for _, depth := range []int{1, 4, 64} {
			gotRuns, gotLimit := CardRunsWithLimit(s, depth)
			wantRuns, wantLimit := oldCardRunsWithLimit(s, depth)
			if !reflect.DeepEqual(gotRuns, wantRuns) || gotLimit != wantLimit {
				t.Fatalf("CardRunsWithLimit(%q, %d) = %v %v, origin %v %v (valid=%v)", s, depth, gotRuns, gotLimit, wantRuns, wantLimit, json.Valid([]byte(s)))
			}
		}
	}
}
