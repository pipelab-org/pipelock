// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner_test

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"strconv"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/configtest"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/testrand"
)

// agentBodyWords is ordinary status prose. Varied word order keeps the corpus
// from collapsing into one repeated span, which the scan's reuse would hide.
var agentBodyWords = strings.Fields(`the service returns a summary of each build and records when
the queue drains so an operator can review status later while workers continue reading
documents from storage and report progress to the dashboard every few minutes after
which old entries expire unless someone extends their retention window for an audit
version table column value header footer index page section figure export import
because results differ between regions we compare latency across several zones before
choosing where traffic should move next during planned maintenance or upgrades`)

func agentBodyProse(rng *rand.Rand, n int) string {
	var b strings.Builder
	for b.Len() < n {
		for range 8 + rng.IntN(10) {
			b.WriteString(agentBodyWords[rng.IntN(len(agentBodyWords))])
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "%d. ", rng.IntN(1000))
	}
	return b.String()[:n]
}

// agentBody returns deterministic benign text of about n bytes.
func agentBody(shape string, n int) string {
	rng := testrand.New(uint64(n&0xfffff), 7)
	if n < 16 {
		return "ok"[:n]
	}
	var b strings.Builder
	switch shape {
	case "json":
		b.WriteString(`{"items":[`)
		for i := 0; b.Len() < n; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, `{"id":%d,"title":"Report %d","url":"https://api.vendor.example/v2/items/%d?page=%d","size":%d,"active":%v,"summary":%q}`,
				i, rng.IntN(9000), i, rng.IntN(9), rng.IntN(5000), i%2 == 0, agentBodyProse(rng, 160))
		}
		b.WriteString(`]}`)
	case "text":
		return agentBodyProse(rng, n)
	case "html":
		b.WriteString("<!doctype html><html><head><title>Status</title></head><body>")
		for i := 0; b.Len() < n; i++ {
			fmt.Fprintf(&b, "<div class=\"row item-%d\"><h2>Section %d</h2><p>%s</p><a href=\"/docs/page-%d\">Details</a></div>\n",
				rng.IntN(40), i, agentBodyProse(rng, 180), rng.IntN(800))
		}
		b.WriteString("</body></html>")
	case "chat":
		messages := []map[string]any{{"role": "system", "content": "Summarize the reports."}}
		for i, size := 0, 0; size < n; i++ {
			content := agentBodyProse(rng, 700)
			if i%2 == 1 {
				content = fmt.Sprintf("Read(\"internal/report/render_%d.go\")\nfunc render%d(rows []Row) string {\n\treturn fmt.Sprintf(\"%%d rows\", len(rows))\n}\n%s", i, i, content)
			}
			size += len(content)
			messages = append(messages, map[string]any{"role": []string{"user", "assistant"}[i%2], "content": content})
		}
		raw, err := json.Marshal(map[string]any{"model": "chat", "messages": messages, "max_tokens": 1024})
		if err != nil {
			panic(err)
		}
		return string(raw)
	}
	return b.String()
}

var agentBodySizes = []struct {
	name string
	n    int
}{{"2B", 2}, {"4KiB", 4 << 10}, {"64KiB", 64 << 10}, {"300KB", 300_000}}

func agentBodyScanner(b *testing.B) *scanner.Scanner {
	b.Helper()
	cfg := configtest.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	sc := scanner.MustNew(cfg)
	b.Cleanup(sc.Close)
	return sc
}

// BenchmarkAgentResponseBody scans benign response bodies. The suppression
// target changes on every call so the verdict cache never answers.
func BenchmarkAgentResponseBody(b *testing.B) {
	sc := agentBodyScanner(b)
	target := 0
	for _, shape := range []string{"json", "text", "html"} {
		for _, size := range agentBodySizes {
			body := []byte(agentBody(shape, size.n))
			b.Run(shape+"/"+size.name, func(b *testing.B) {
				b.SetBytes(int64(len(body)))
				b.ReportAllocs()
				for b.Loop() {
					target++
					if r := sc.ScanResponseBodyWithSuppress(context.Background(), body, "t"+strconv.Itoa(target), nil); !r.Clean || r.Failed() {
						b.Fatalf("benign body refused: %+v", r)
					}
				}
			})
		}
	}
}

// BenchmarkAgentRequestBody scans a benign multi-turn chat body for DLP and
// injection, the two whole-body scans of an agent's model call.
func BenchmarkAgentRequestBody(b *testing.B) {
	sc := agentBodyScanner(b)
	for _, size := range agentBodySizes {
		body := agentBody("chat", size.n)
		b.Run("dlp/"+size.name, func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			for b.Loop() {
				if r := sc.ScanRequestBodyTextForDLP(context.Background(), body); !r.Clean || r.Incomplete {
					b.Fatalf("benign body refused: %+v", r)
				}
			}
		})
		b.Run("injection/"+size.name, func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			for b.Loop() {
				if r := sc.ScanResponse(context.Background(), body); !r.Clean || r.Failed() {
					b.Fatalf("benign body refused: %+v", r)
				}
			}
		})
	}
}
