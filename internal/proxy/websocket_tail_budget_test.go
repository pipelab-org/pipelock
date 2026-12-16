// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// TestWSProxy_ClientTailBudgetFailsClosed isolates client-to-server tail-budget
// enforcement (with no upstream relay) and verifies both text and control frames
// fail closed with the client-direction budget-close reason.
func TestWSProxy_ClientTailBudgetFailsClosed(t *testing.T) {
	newClientRelay := func(t *testing.T, input []byte) (*wsRelay, *receiptFrameConn, *receiptFrameConn, string) {
		t.Helper()
		cfg := config.Defaults()
		cfg.ResponseScanning.Enabled = false
		sc := scanner.MustNew(cfg)
		t.Cleanup(sc.Close)
		logDir := t.TempDir()
		logPath := filepath.Join(logDir, "audit.jsonl")
		logger, err := audit.New("json", "file", logPath, true, true)
		if err != nil {
			t.Fatalf("audit.New: %v", err)
		}
		t.Cleanup(func() { logger.Close() })
		p := newTestProxyWithConfig(t, cfg)
		p.logger = logger
		client := &receiptFrameConn{input: bytes.NewReader(input)}
		upstream := &receiptFrameConn{input: bytes.NewReader(nil)}
		relay := &wsRelay{
			proxy:        p,
			cfg:          cfg,
			scanner:      sc,
			maxMsg:       1 << 20,
			scanText:     true,
			clientConn:   client,
			upstreamConn: upstream,
			targetURL:    "wss://api.vendor.example/chat",
		}
		return relay, client, upstream, logDir
	}

	readAuditLog := func(t *testing.T, logDir string) string {
		t.Helper()
		f, err := os.OpenInRoot(logDir, "audit.jsonl")
		if err != nil {
			t.Fatalf("open audit log: %v", err)
		}
		defer func() { _ = f.Close() }()
		rawLog, err := io.ReadAll(f)
		if err != nil {
			t.Fatalf("read audit log: %v", err)
		}
		return string(rawLog)
	}

	lastCloseFrameText := func(t *testing.T, wire []byte) string {
		t.Helper()
		r := bytes.NewReader(wire)
		for r.Len() > 0 {
			frame, err := ws.ReadFrame(r)
			if err != nil {
				t.Fatalf("read upstream frame: %v", err)
			}
			frame = ws.UnmaskFrameInPlace(frame)
			if frame.Header.OpCode == ws.OpClose {
				if len(frame.Payload) < 2 {
					return ""
				}
				return string(frame.Payload[2:])
			}
		}
		t.Fatal("upstream received no close frame")
		return ""
	}

	t.Run("text_messages", func(t *testing.T) {
		const limit = 64
		var wire bytes.Buffer
		for i := range limit {
			msg := fmt.Sprintf(`{"note%d":"%s"}`, i, strings.Repeat(" ", 60000))
			if err := wsutil.WriteClientMessage(&wire, ws.OpText, []byte(msg)); err != nil {
				t.Fatalf("write client frame %d: %v", i, err)
			}
		}
		relay, client, upstream, logDir := newClientRelay(t, wire.Bytes())
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		_, textFrames, _, blocked := relay.clientToUpstream(ctx, cancel, 5*time.Second)
		if !blocked {
			t.Fatal("client relay did not block after exceeding tail budget")
		}
		if textFrames < 8 || textFrames >= limit {
			t.Fatalf("forwarded %d text frames, want >= 8 and < %d before budget close", textFrames, limit)
		}
		if got := lastCloseFrameText(t, upstream.output.Bytes()); got != "cross-message inspection incomplete" {
			t.Fatalf("upstream close = %q, want cross-message inspection incomplete", got)
		}
		if client.output.Len() == 0 {
			t.Fatal("client received no close frame")
		}
		logText := readAuditLog(t, logDir)
		if !strings.Contains(logText, audit.DirectionClientToServer) || !strings.Contains(logText, crossMessageTailBudgetReason) {
			t.Fatalf("audit log missing client-direction budget-close reason: %s", logText)
		}
	})

	t.Run("control_payload", func(t *testing.T) {
		var wire bytes.Buffer
		// One padded text frame pushes the pre-charged budget over its limit,
		// then a non-empty Ping control frame must fail closed on tailLost.
		padMsg := fmt.Sprintf(`{"note0":"%s"}`, strings.Repeat(" ", 8192))
		if err := wsutil.WriteClientMessage(&wire, ws.OpText, []byte(padMsg)); err != nil {
			t.Fatalf("write text frame: %v", err)
		}
		if err := wsutil.WriteClientMessage(&wire, ws.OpPing, []byte("ping-after-loss")); err != nil {
			t.Fatalf("write ping frame: %v", err)
		}
		relay, client, upstream, logDir := newClientRelay(t, wire.Bytes())
		budget := relay.crossMessageTailBudget()
		if !budget.Adjust(budget.Limit() - 1024) {
			t.Fatal("could not pre-charge tail budget")
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		_, textFrames, _, blocked := relay.clientToUpstream(ctx, cancel, 5*time.Second)
		if !blocked {
			t.Fatal("client control payload after tail budget loss was not blocked")
		}
		if textFrames != 1 {
			t.Fatalf("processed %d text frames, want 1 before control payload close", textFrames)
		}
		if got := lastCloseFrameText(t, upstream.output.Bytes()); got != "cross-message inspection incomplete" {
			t.Fatalf("upstream close = %q, want cross-message inspection incomplete", got)
		}
		if client.output.Len() == 0 {
			t.Fatal("client received no close frame")
		}
		logText := readAuditLog(t, logDir)
		if !strings.Contains(logText, audit.DirectionClientToServer) || !strings.Contains(logText, crossMessageTailBudgetReason) {
			t.Fatalf("audit log missing client-direction budget-close reason for control frame: %s", logText)
		}
	})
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

	// Tail loss on the raw extended tail must stay sticky across a subsequent
	// small retention that fits in the remaining budget, so later escalation
	// still fails closed even when field tails never lost history.
	t.Run("extended_loss_stays_sticky", func(t *testing.T) {
		rec2 := &interceptMockRecorder{}
		relay2 := &wsRelay{
			rec:          rec2,
			cfg:          cfg,
			scanner:      sc,
			proxy:        &Proxy{metrics: metrics.New(), logger: log},
			scanText:     true,
			targetURL:    "https://api.vendor.example",
			clientConn:   &receiptFrameConn{input: bytes.NewReader(nil)},
			upstreamConn: &receiptFrameConn{input: bytes.NewReader(nil)},
		}
		budget := relay2.crossMessageTailBudget()
		// Leave room for ~5 KB (enough for a small later message, not 60 KB).
		if !budget.Adjust(budget.Limit() - 6000) {
			t.Fatal("could not pre-charge budget")
		}
		state2 := newUpstreamCrossMessage(config.DefaultWebSocketCrossMessageFieldLimit)
		// Plain non-JSON messages exercise state2.extended without touching field tails.
		if state2.enforce(t.Context(), relay2, log, []byte("canarybegin"+strings.Repeat(" ", 4990))) {
			t.Fatal("first message blocked in warn mode")
		}
		if state2.enforce(t.Context(), relay2, log, []byte(strings.Repeat(" ", 60000))) {
			t.Fatal("budget-overflow message blocked in warn mode")
		}
		if !state2.lost || state2.fields.TailLost() != nil {
			t.Fatalf("expected raw extended loss only: lost=%v fieldLost=%v", state2.lost, state2.fields.TailLost())
		}
		// A tiny message fits in the remaining budget and must NOT clear state2.lost.
		if state2.enforce(t.Context(), relay2, log, []byte(" ")) {
			t.Fatal("small follow-up message blocked in warn mode")
		}
		if !state2.lost {
			t.Fatal("small subsequent retention cleared sticky tail loss")
		}
		rec2.level = 1
		if !state2.enforce(t.Context(), relay2, log, []byte("canaryend")) {
			t.Fatal("escalated session failed to block after sticky extended tail loss")
		}
	})
}

// TestWSUpstreamTailBudgetBlockClosesIncomplete verifies the server
// direction under every non-warn action (block, strip, ask, and adaptive
// escalation to a non-warn action): once the budget is spent the next server
// message closes the relay, matching enforceUpstreamCrossMessageViewsWithRolling.
func TestWSUpstreamTailBudgetBlockClosesIncomplete(t *testing.T) {
	for _, action := range []string{config.ActionBlock, config.ActionStrip, config.ActionAsk} {
		t.Run(action, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.ResponseScanning.Action = action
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
				t.Fatalf("%s: relay closed at message %d, want a tail budget close after the budget is spent", action, closedAt)
			}
			if relay.upstreamIncomplete || state.reportedLoss {
				t.Fatalf("%s: forwarded the stream as incompletely inspected instead of closing", action)
			}
			if used, limit := relay.crossMessageTailBudget().Used(), relay.crossMessageTailBudget().Limit(); used < limit/2 {
				t.Fatalf("%s: closed with %d of %d budget bytes charged", action, used, limit)
			}
			if got := closeFrameText(t, upstream.output.Bytes()); got != "cross-message inspection incomplete" {
				t.Fatalf("%s: upstream close = %q", action, got)
			}
			if client.output.Len() == 0 {
				t.Fatalf("%s: client received no close frame", action)
			}
		})
	}

	t.Run("escalated_strip_closes", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.ResponseScanning.Action = config.ActionStrip
		cfg.AdaptiveEnforcement.Enabled = true
		cfg.ApplyDefaults()
		sc := scanner.MustNew(cfg)
		t.Cleanup(sc.Close)
		rec := &interceptMockRecorder{level: 1}
		log := audit.NewNop()
		client := &receiptFrameConn{input: bytes.NewReader(nil)}
		upstream := &receiptFrameConn{input: bytes.NewReader(nil)}
		relay := &wsRelay{
			rec: rec, cfg: cfg, scanner: sc,
			proxy:      &Proxy{metrics: metrics.New(), logger: log},
			scanText:   true,
			clientConn: client, upstreamConn: upstream,
			targetURL: "wss://api.vendor.example/chat",
		}
		if got := relay.upstreamCrossMessageAction(); got != config.ActionStrip {
			t.Fatalf("escalated action = %q, want %q", got, config.ActionStrip)
		}
		state := newUpstreamCrossMessage(config.DefaultWebSocketCrossMessageFieldLimit)

		closedAt := -1
		for i := 0; i < 64; i++ {
			msg := fmt.Sprintf(`{"note%d":"%s"}`, i, strings.Repeat(" ", 60000))
			if state.enforce(t.Context(), relay, log, []byte(msg)) {
				closedAt = i
				break
			}
		}
		if closedAt < 8 {
			t.Fatalf("escalated strip session closed at message %d, want tail budget close", closedAt)
		}
		if relay.upstreamIncomplete || state.reportedLoss {
			t.Fatal("escalated strip session forwarded instead of closing on tail budget loss")
		}
		if got := closeFrameText(t, upstream.output.Bytes()); got != "cross-message inspection incomplete" {
			t.Fatalf("upstream close = %q", got)
		}
	})
}
