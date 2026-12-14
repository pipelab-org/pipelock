// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// TestWSProxy_ClientTailBudgetFailsClosed verifies that a connection whose
// retained tails exceed the connection budget closes before forwarding the
// next client text message, which could not be joined with its full window.
func TestWSProxy_ClientTailBudgetFailsClosed(t *testing.T) {
	backendAddr, backendCleanup := wsEchoServer(t)
	defer backendCleanup()
	proxyAddr, proxyCleanup := setupWSProxy(t, nil)
	defer proxyCleanup()
	conn := dialWS(t, proxyAddr, backendAddr)
	defer func() { _ = conn.Close() }()

	const limit = 64
	forwarded := 0
	for ; forwarded < limit; forwarded++ {
		msg := fmt.Sprintf(`{"note%d":"%s"}`, forwarded, strings.Repeat(" ", 60000))
		if err := wsutil.WriteClientMessage(conn, ws.OpText, []byte(msg)); err != nil {
			break
		}
		if _, _, err := wsutil.ReadServerData(conn); err != nil {
			requireWSClosed(t, err)
			break
		}
	}
	// Each round retains the padded field in both directions, so the 2 MiB
	// budget lasts well past the first messages and ends before the limit.
	if forwarded < 8 || forwarded == limit {
		t.Fatalf("connection closed after %d padded messages, want a tail budget close within %d", forwarded, limit)
	}
}

// TestWSUpstreamTailBudgetMarksInspectionIncomplete verifies the server
// direction under warn: content the budget cannot hold is still delivered,
// and the relay is marked incompletely inspected.
func TestWSUpstreamTailBudgetMarksInspectionIncomplete(t *testing.T) {
	cfg := config.Defaults()
	cfg.ResponseScanning.Action = config.ActionWarn
	cfg.AdaptiveEnforcement.Enabled = true
	cfg.ApplyDefaults()
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	rec := &interceptMockRecorder{}
	log := audit.NewNop()
	relay := &wsRelay{rec: rec, cfg: cfg, scanner: sc, proxy: &Proxy{metrics: metrics.New(), logger: log}, scanText: true, targetURL: "https://api.vendor.example"}
	state := newUpstreamCrossMessage(config.DefaultWebSocketCrossMessageFieldLimit)

	for i := 0; i < 64 && !relay.upstreamIncomplete; i++ {
		msg := fmt.Sprintf(`{"note%d":"%s"}`, i, strings.Repeat(" ", 60000))
		if state.enforce(t.Context(), relay, log, []byte(msg)) {
			t.Fatalf("padded message %d was blocked", i)
		}
	}
	if !relay.upstreamIncomplete || !state.reportedLoss {
		t.Fatal("spent tail budget did not mark the relay incompletely inspected")
	}
	if used, limit := relay.crossMessageTailBudget().Used(), relay.crossMessageTailBudget().Limit(); used < limit/2 {
		t.Fatalf("budget charged %d of %d bytes when the loss was reported", used, limit)
	}

	// A warning is logged once, but the session can escalate on the same connection.
	relay.clientConn = &receiptFrameConn{input: bytes.NewReader(nil)}
	relay.upstreamConn = &receiptFrameConn{input: bytes.NewReader(nil)}
	rec.level = 1
	if relay.upstreamCrossMessageAction() != config.ActionBlock || state.fields.TailLost() == nil {
		t.Fatalf("action=%v field=%v raw=%v", relay.upstreamCrossMessageAction(), state.fields.TailLost(), state.lost)
	}
	if !state.enforce(t.Context(), relay, log, []byte(`{"note":"done"}`)) {
		t.Fatal("earlier tail warning suppressed the elevated session's block")
	}
}

// TestWSUpstreamTailBudgetBlockClosesIncomplete verifies the server
// direction under block: once the budget is spent the next server message
// closes the relay, as every other incomplete cross-message inspection does.
func TestWSUpstreamTailBudgetBlockClosesIncomplete(t *testing.T) {
	cfg := config.Defaults()
	cfg.ResponseScanning.Action = config.ActionBlock
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	p := newTestProxyWithConfig(t, cfg)
	client := &receiptFrameConn{input: bytes.NewReader(nil)}
	upstream := &receiptFrameConn{input: bytes.NewReader(nil)}
	relay := &wsRelay{proxy: p, cfg: cfg, scanner: sc, scanText: true, clientConn: client, upstreamConn: upstream, targetURL: "wss://api.vendor.example/chat"}
	state := newUpstreamCrossMessage(config.DefaultWebSocketCrossMessageFieldLimit)

	closedAt := -1
	for i := 0; i < 64; i++ {
		msg := fmt.Sprintf(`{"note%d":"%s"}`, i, strings.Repeat(" ", 60000))
		if state.enforce(t.Context(), relay, p.logger, []byte(msg)) {
			closedAt = i
			break
		}
	}
	if closedAt < 8 {
		t.Fatalf("relay closed at message %d, want a tail budget close after the budget is spent", closedAt)
	}
	if relay.upstreamIncomplete || state.reportedLoss {
		t.Fatal("block forwarded the stream as incompletely inspected instead of closing")
	}
	if used, limit := relay.crossMessageTailBudget().Used(), relay.crossMessageTailBudget().Limit(); used < limit/2 {
		t.Fatalf("closed with %d of %d budget bytes charged", used, limit)
	}
	if got := closeFrameText(t, upstream.output.Bytes()); got != "cross-message inspection incomplete" {
		t.Fatalf("upstream close = %q", got)
	}
	if client.output.Len() == 0 {
		t.Fatal("client received no close frame")
	}
}
