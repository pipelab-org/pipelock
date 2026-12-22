// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package normalize

import (
	"testing"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/testrand"
)

func TestDLPInertSeparatesNeighbours(t *testing.T) {
	rng := testrand.New(5, 8)
	side := func() string {
		var b []byte
		for range rng.IntN(4) {
			switch rng.IntN(4) {
			case 0:
				b = append(b, "aeiouAE019 .-"[rng.IntN(13)])
			case 1:
				b = utf8.AppendRune(b, 0x300+rng.Int32N(0x70)) // combining marks
			case 2:
				b = utf8.AppendRune(b, 0x1100+rng.Int32N(0x100)) // jamo compose
			default:
				b = utf8.AppendRune(b, 0x80+rng.Int32N(0xff00-0x80)%0xd000)
			}
		}
		return string(b)
	}
	inert := 0
	for r := rune(0); r <= 0xffff; r++ {
		if !utf8.ValidRune(r) || !DLPInert(r) {
			continue
		}
		inert++
		if !DLPInert(r) {
			t.Fatalf("%U changed its answer", r)
		}
		a, b := side(), side()
		if got, want := ForDLP(a+string(r)+b), ForDLP(a)+string(r)+ForDLP(b); got != want {
			t.Fatalf("ForDLP(%q) = %q, want %q", a+string(r)+b, got, want)
		}
	}
	if inert < 20000 {
		t.Fatalf("only %d inert scalars", inert)
	}
	for _, r := range []rune{-1, 0x10000, utf8.MaxRune, 0x0410, 0x0301, 0x200b, 0xff21} {
		if DLPInert(r) {
			t.Fatalf("%U must not be inert", r)
		}
	}
}
