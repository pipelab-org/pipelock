// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"fmt"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// BenchmarkWebSocketCrossMessage measures the comparisons between adjacent
// JSON messages after frame parsing and before forwarding.
func BenchmarkWebSocketCrossMessage(b *testing.B) {
	cfg := config.Defaults()
	for _, direction := range []string{"upload", "download"} {
		for _, size := range []int{128, 1024, 8192} {
			b.Run(fmt.Sprintf("%s/%d", direction, size), func(b *testing.B) {
				sc := scanner.MustNew(cfg)
				b.Cleanup(sc.Close)
				log := audit.NewNop()
				relay := wsRelay{
					cfg: cfg, scanner: sc, scanText: true,
					proxy:     &Proxy{metrics: metrics.New(), logger: log},
					targetURL: "wss://api.vendor.example/stream",
				}
				const prefix = `{"text":"`
				const suffix = `"}`
				text := strings.Repeat("ordinary status update ", size/20+1)
				msg := []byte(prefix + text[:size-len(prefix)-len(suffix)] + suffix)
				ctx, advance, release := scanner.WithStreamSharedDecodes(b.Context())
				defer release()
				upstream := newUpstreamCrossMessage(relay.crossMessageFieldLimit())
				tail := updateWSCrossMessageTail(nil, msg)
				b.SetBytes(int64(size))
				b.ReportAllocs()
				for b.Loop() {
					advance()
					if direction == "upload" {
						if halt, _ := relay.decideClientCrossMessageTextViewsSlot(ctx, log, "ws:fixed", tail, msg, tail, msg); halt {
							b.Fatal("upload halted")
						}
					} else if upstream.enforce(ctx, &relay, log, msg) {
						b.Fatal("download halted")
					}
				}
			})
		}
	}
}
