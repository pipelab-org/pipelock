// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"fmt"
	"strings"
	"testing"
)

func denseBody(shape string, size int) string {
	unit := "Please summarize the changes in this document and explain how the implementation handles additional requests. "
	if shape == "code" {
		unit = "func calculateTotal(values []int) int { total := 0; for _, value := range values { total += value }; return total }\n"
	}
	if shape == "json" {
		row := `{"role":"user","content":"` + unit + `"},`
		rows := strings.Repeat(row, (size-2)/len(row))
		return "[" + rows[:len(rows)-1] + strings.Repeat(" ", size-len(rows)-1) + "]"
	}
	return strings.Repeat(unit, size/len(unit)+1)[:size]
}

func BenchmarkDenseBodyDLP(b *testing.B) {
	s := MustNew(benchConfig())
	b.Cleanup(s.Close)
	for _, shape := range []string{"prose", "code", "json"} {
		for _, kib := range []int{1, 4, 16, 64} {
			b.Run(fmt.Sprintf("%s/%dKiB", shape, kib), func(b *testing.B) {
				text := denseBody(shape, kib*1024)
				b.SetBytes(int64(len(text)))
				ctx := b.Context()
				for b.Loop() {
					if result := s.ScanTextForDLP(ctx, text); !result.Clean {
						b.Fatalf("unexpected verdict: %+v", result)
					}
				}
			})
		}
	}
}
