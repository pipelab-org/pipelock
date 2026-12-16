// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"slices"
	"strings"
	"testing"
)

func TestStreamDigitCountParity(t *testing.T) {
	check := func(text string) {
		digits := 0
		for i := 0; i < len(text); i++ {
			if text[i] >= '0' && text[i] <= '9' {
				digits++
			}
		}
		for _, minimum := range []int{0, 1, 2, 7, 8, 9, 254, 255, digits, digits + 1} {
			if minimum < 0 || minimum > 255 {
				continue
			}
			want := digits >= minimum
			if hasMinimumASCIIDigits(text, uint8(minimum)) != want || hasMinimumASCIIDigits([]byte(text), uint8(minimum)) != want {
				t.Fatalf("length %d, count %d, minimum %d", len(text), digits, minimum)
			}
		}
	}
	for lane := 0; lane < 8; lane++ {
		var block [8]byte
		for value := 0; value < 256; value++ {
			block[lane] = byte(value)
			check(string(block[:]))
		}
	}
	for n := 0; n <= 32; n++ {
		check(strings.Repeat("日3A0", n))
		check(strings.Repeat("9", n))
	}
	check(strings.Repeat("2026", 80))
}

func TestStreamFlatFieldOrder(t *testing.T) {
	for _, text := range []string{"", "morning weather 23 degrees", "旅行予定　東京 大阪", "12:30 / 12:45", "chapter#2, pages 3-4", strings.Repeat("blue sky and white clouds ", 512)} {
		want := strings.FieldsFunc(text, func(r rune) bool { return isTextDLPEncodingDelimiter(r) || isURLFragmentDelimiter(r) })
		if !slices.Equal(slices.Collect(textDLPFlatSegments(text)), want) {
			t.Fatal("field order differs")
		}
	}
}

func TestStreamPreparedByteSets(t *testing.T) {
	for _, text := range []string{"Autumn in the park", "秋の公園 Lake", "Café and tea"} {
		view := &matchingView{text: text}
		want := dlpLoweredBytes{}
		want.add(text)
		first := view.loweredSummary(text)
		if first != want || view.lowered == nil {
			t.Fatal("initial byte summary differs")
		}
		stored := view.lowered
		first.positions = view
		clear(first.pairs[:])
		other := text + " today"
		var changed dlpLoweredBytes
		changed.add(other)
		if view.loweredSummary(other) != changed || view.loweredSummary(text) != want || view.lowered != stored {
			t.Fatal("wrong source or shared matcher state")
		}
	}
}
