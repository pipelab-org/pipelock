// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"fmt"
	"io"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// replyTokens returns varied model output, one short token per event.
func replyTokens(n int) []string {
	words := strings.Fields(`the service returns a summary of each build and records when the queue
drains so an operator can review status later while workers continue reading documents from storage
and report progress to the dashboard every few minutes after which old entries expire unless someone
extends their retention window for an audit because results differ between regions we compare latency
across several zones before choosing where traffic should move next during planned maintenance`)
	rnd := rand.New(rand.NewSource(31)) // #nosec G404 -- deterministic benchmark corpus.
	tokens := make([]string, n)
	for i := range tokens {
		switch {
		case i%41 == 40:
			tokens[i] = ".\n\n"
		case i%17 == 16:
			tokens[i] = fmt.Sprintf(" %d,", rnd.Intn(1000))
		case i%53 == 52:
			tokens[i] = " `render_table(rows)`"
		default:
			tokens[i] = " " + words[rnd.Intn(len(words))]
		}
	}
	return tokens
}

// eventClock serves one event per Read and records when its bytes came out.
type eventClock struct {
	events [][]byte
	next   int
	last   []byte
	sent   []time.Time
	delay  []time.Duration
	out    int
	prev   byte
}

func (c *eventClock) Read(p []byte) (int, error) {
	if len(c.last) == 0 {
		if c.next == len(c.events) {
			return 0, io.EOF
		}
		c.last = c.events[c.next]
		c.sent = append(c.sent, time.Now())
		c.next++
	}
	n := copy(p, c.last)
	c.last = c.last[n:]
	return n, nil
}

func (c *eventClock) Write(p []byte) (int, error) {
	for _, b := range p {
		if b == '\n' && c.prev == '\n' {
			c.out++
		}
		c.prev = b
	}
	for len(c.delay) < min(c.out, len(c.sent)) {
		c.delay = append(c.delay, time.Since(c.sent[len(c.delay)]))
	}
	return len(p), nil
}

// BenchmarkSSEReply1500 streams one 1,500-token reply per iteration and
// reports the first event's delay and the median and worst later delay.
func BenchmarkSSEReply1500(b *testing.B) {
	for _, shape := range []struct{ name, event, payload string }{
		{name: "chat", payload: `{"id":"c1","object":"chat.completion.chunk","model":"m","choices":[{"index":0,"delta":{"content":%q},"finish_reason":null}]}`},
		{name: "content_blocks", event: "content_block_delta", payload: `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":%q}}`},
	} {
		var events [][]byte
		size := 0
		for _, token := range replyTokens(1500) {
			event := "data: " + fmt.Sprintf(shape.payload, token) + "\n\n"
			if shape.event != "" {
				event = "event: " + shape.event + "\n" + event
			}
			events = append(events, []byte(event))
			size += len(event)
		}
		events = append(events, []byte("data: [DONE]\n\n"))
		b.Run(shape.name, func(b *testing.B) {
			cfg := config.Defaults()
			cfg.DLP.ScanEnv = false
			cfg.Internal = nil
			sc := scanner.MustNew(cfg)
			defer sc.Close()
			streamCfg := &config.GenericSSEScanning{Enabled: true, Action: config.ActionBlock}
			var first, median, worst time.Duration
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				clock := &eventClock{events: events}
				if err := ScanGenericSSEStream(b.Context(), clock, clock, nil, sc, streamCfg); err != nil {
					b.Fatal(err)
				}
				if len(clock.delay) < 1500 {
					b.Fatalf("only %d events were delivered", len(clock.delay))
				}
				rest := slices.Clone(clock.delay[1:])
				slices.Sort(rest)
				first += clock.delay[0]
				median += rest[len(rest)/2]
				worst += rest[len(rest)-1]
			}
			n := float64(b.N) * float64(time.Microsecond)
			b.ReportMetric(float64(first)/n, "first-µs")
			b.ReportMetric(float64(median)/n, "p50-µs")
			b.ReportMetric(float64(worst)/n, "max-µs")
		})
	}
}
