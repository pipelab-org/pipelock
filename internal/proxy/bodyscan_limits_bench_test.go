// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"runtime/debug"
	"strings"
	"sync"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// BenchmarkRequestDecodeLimits exercises a complete body at the default cap.
// Inputs are synthetic and contain no protected values. A refusal is a valid
// result: this benchmark measures the work needed to reach that decision.
func BenchmarkRequestDecodeLimits(b *testing.B) {
	for _, kind := range []string{"distinct", "nested", "nested_percent", "nested_html", "nested_qp", "base64", "hex", "percent", "mixed", "nested_mixed"} {
		for _, concurrent := range []int{1, 3} {
			b.Run(fmt.Sprintf("%s/%d", kind, concurrent), func(b *testing.B) {
				const size = 5 << 20
				var runs strings.Builder
				for i := uint32(0); runs.Len() < size; i++ {
					part := fmt.Sprintf("ordinary report item %08d; status reviewed!", i)
					switch kind {
					case "distinct":
						raw := [8]byte{0x28, 0xb5, 0x2f, 0xfd}
						binary.LittleEndian.PutUint32(raw[4:], i)
						part = base64.StdEncoding.EncodeToString(raw[:]) + " "
					case "nested":
						part = `\u0041`
						for range 64 {
							part = strings.ReplaceAll(part, `\`, `\u005c`)
						}
						part += "!"
					case "nested_percent":
						part = "%" + strings.Repeat("25", 64) + "41!"
					case "nested_html":
						part = "&" + strings.Repeat("amp;", 64) + "quot;!"
					case "nested_qp":
						part = "=" + strings.Repeat("3D", 64) + "41!"
					case "base64":
						part = strings.Repeat("YWJj", 4096)
					case "hex":
						part = strings.Repeat("616263", 4096)
					case "percent":
						part = strings.Repeat("%61%62%63", 4096)
					case "nested_mixed":
						part = `%2525252541!\u005cu005cu005cu0041!&amp;amp;amp;amp;quot;!=3D3D3D3D41!+ACs-ACs-ACs-AGE-!`
					case "mixed":
						part = base64.StdEncoding.EncodeToString([]byte(part)) + "!" + hex.EncodeToString([]byte(part)) + `!%2561!\u005cu0041!&amp;amp;quot;!`
					}
					runs.WriteString(part)
				}
				body := []byte(runs.String()[:size])
				cfg := testScannerConfig()
				cfg.DLP.ScanEnv = false
				sc := scanner.MustNew(cfg)
				b.Cleanup(sc.Close)
				// Match admission and garbage-collection pressure in each fresh process.
				const memoryLimit = 1536 << 20
				previous := processRequests.Swap(newRequestScans(memoryLimit, 0))
				oldLimit := debug.SetMemoryLimit(memoryLimit)
				b.Cleanup(func() { processRequests.Store(previous); debug.SetMemoryLimit(oldLimit) })
				b.SetBytes(int64(len(body) * concurrent))
				b.ReportAllocs()
				b.ResetTimer()
				for b.Loop() {
					results := make([]BodyScanResult, concurrent)
					var workers sync.WaitGroup
					for i := range concurrent {
						workers.Go(func() {
							_, results[i] = scanRequestBody(b.Context(), BodyScanRequest{
								Body: bytes.NewReader(body), ContentType: "text/plain", MaxBytes: size,
								Scanner: sc, Action: config.ActionBlock,
							})
						})
					}
					workers.Wait()
					var refused, limits, timedOut int
					for _, result := range results {
						if !result.Clean {
							refused++
						}
						if scanner.HasInspectionLimit(result.DLPMatches) {
							limits++
						}
						if result.ScanError == "request body scan ran out of time" {
							timedOut++
						}
					}
					b.ReportMetric(float64(refused), "refused")
					b.ReportMetric(float64(limits), "decode_limits")
					b.ReportMetric(float64(timedOut), "scan_timeouts")
				}
			})
		}
	}
}
