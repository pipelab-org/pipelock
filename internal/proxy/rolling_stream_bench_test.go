// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/mcp"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func benignRollingMessages(language string, count int) []string {
	generator := newNovelStreamText()
	if language == "Japanese" {
		generator.dictionary = strings.Fields("朝日 川辺 山道 公園 青空 白雲 湖畔 木漏れ日 草原 静かな 水面 小雨 海岸 花壇 野原 夕暮れ")
	}
	messages := make([]string, 2, count+2)
	for i := range messages {
		var seed strings.Builder
		for seed.Len() < 33<<10 {
			seed.WriteString(generator.next(24))
		}
		messages[i] = seed.String()
	}
	for range count {
		messages = append(messages, generator.next(24))
	}
	return messages
}

func benignRollingScanner(t testing.TB) (*config.Config, *scanner.Scanner) {
	t.Helper()
	cfg := config.Defaults()
	cfg.A2AScanning.Enabled = true
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	return cfg, sc
}

func scanBenignRollingCorpus(ctx context.Context, cfg *config.Config, sc *scanner.Scanner, name string, messages []string, destination io.Writer) error {
	if name == "WebSocket" {
		log := audit.NewNop()
		relay := &wsRelay{cfg: cfg, scanner: sc, proxy: &Proxy{metrics: metrics.New(), logger: log}, scanText: true, targetURL: "https://api.vendor.example"}
		state := newUpstreamCrossMessage(config.DefaultWebSocketCrossMessageFieldLimit)
		for i, message := range messages {
			payload := []byte(message)
			if payload, blocked := relay.enforceUpstreamTextPayload(ctx, log, payload, true); blocked || state.enforce(ctx, relay, log, payload) {
				return fmt.Errorf("benign WebSocket message %d blocked", i)
			} else if _, err := destination.Write(payload); err != nil {
				return err
			}
		}
		return nil
	}
	wire := benignRollingSSEWire(name, messages)
	if name == "A2A" {
		return mcp.ScanA2AStream(ctx, strings.NewReader(wire), destination, nil, sc, &cfg.A2AScanning)
	}
	options := &config.GenericSSEScanning{Enabled: true, Action: config.ActionBlock}
	return mcp.ScanGenericSSEStream(ctx, strings.NewReader(wire), destination, nil, sc, options)
}

func benignRollingSSEWire(name string, messages []string) string {
	var out strings.Builder
	for _, message := range messages {
		out.WriteString("data: ")
		if name == "A2A" {
			out.WriteString(`["`)
			out.WriteString(message)
			out.WriteString(`"]`)
		} else {
			out.WriteString(message)
		}
		out.WriteString("\n\n")
	}
	return out.String()
}

func TestBenignLongRollingStreamParityWebSocket(t *testing.T) {
	checkBenignLongRollingStream(t, "WebSocket")
}

func TestBenignLongRollingStreamParitySSE(t *testing.T) { checkBenignLongRollingStream(t, "SSE") }

func TestBenignLongRollingStreamParityA2A(t *testing.T) { checkBenignLongRollingStream(t, "A2A") }

func checkBenignLongRollingStream(t *testing.T, transport string) {
	t.Helper()
	for _, language := range []string{"ASCII", "Japanese"} {
		t.Run(language, func(t *testing.T) {
			messages := benignRollingMessages(language, 128)
			cfg, sc := benignRollingScanner(t)
			var got bytes.Buffer
			if err := scanBenignRollingCorpus(t.Context(), cfg, sc, transport, messages, &got); err != nil {
				t.Fatal(err)
			}
			want := strings.Join(messages, "")
			if transport != "WebSocket" {
				want = benignRollingSSEWire(transport, messages)
			}
			if got.String() != want {
				t.Fatalf("delivery differs: got %d bytes, want %d", got.Len(), len(want))
			}
		})
	}
}

func BenchmarkBenignLongRollingStream(b *testing.B) {
	for _, language := range []string{"ASCII", "Japanese"} {
		messages := benignRollingMessages(language, 128)
		for _, transport := range []string{"WebSocket", "SSE", "A2A"} {
			b.Run(language+"/"+transport, func(b *testing.B) {
				cfg, sc := benignRollingScanner(b)
				b.ReportAllocs()
				for b.Loop() {
					if err := scanBenignRollingCorpus(b.Context(), cfg, sc, transport, messages, io.Discard); err != nil {
						b.Fatal(err)
					}
				}
				b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*len(messages)), "ns/message")
			})
		}
	}
}
