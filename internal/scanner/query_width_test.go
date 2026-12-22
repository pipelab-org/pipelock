// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func BenchmarkQueryWidth(b *testing.B) {
	for _, n := range []int{0, 1, 3, 6, 12, 20} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			value := func(i int) string { return fmt.Sprintf("value%d-token", i) }
			b.Helper()
			s := MustNew(benchConfig())
			b.Cleanup(s.Close)

			var q strings.Builder
			for i := range n {
				if i > 0 {
					q.WriteByte('&')
				}
				fmt.Fprintf(&q, "field%d=%s", i, value(i))
			}
			target := "https://example.com/api" + strings.Repeat("?", min(n, 1)) + q.String()
			b.ResetTimer()
			for b.Loop() {
				if result := s.Scan(context.Background(), target); !result.Allowed {
					b.Fatalf("benchmark URL was refused: %s", result.Reason)
				}
			}
		})
	}
}
