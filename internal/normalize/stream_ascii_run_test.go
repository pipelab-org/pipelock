// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package normalize

import "testing"

func TestStreamASCIIRun(t *testing.T) {
	tables := segmentTablesOnce()
	for _, tt := range []struct {
		table *segmentTable
		full  func(string) string
	}{{&tables.dlp, forDLPFull}, {&tables.matching[0], decomposedMatchingFull}, {&tables.matching[1], recomposedMatchingFull}} {
		calls := 0
		measured := func(s string) string { calls++; return tt.full(s) }
		for a := range 128 {
			for b := range 128 {
				text := "Sale" + string([]byte{byte(a), byte(b)}) + "item"
				if got := normalizeSegmented(text, tt.table, measured); got != tt.full(text) {
					t.Fatalf("ASCII %d/%d differs", a, b)
				}
			}
		}
		if calls != 0 {
			t.Fatalf("sent %d ASCII runs through the full pipeline", calls)
		}
		for _, text := range []string{"books\tlisted\r\n公園", "Cafe\t\u0301 in June", "京都 sale\x7f 7", "cafe\u0301\n₤", "catalogue Ａ\tＢ", "notes\xffMonday\tnoon"} {
			if got := normalizeSegmented(text, tt.table, measured); got != tt.full(text) {
				t.Fatalf("mixed text differs for %q", text)
			}
		}
		if calls == 0 {
			t.Fatal("mixed run did not exercise the full pipeline")
		}
	}
}
