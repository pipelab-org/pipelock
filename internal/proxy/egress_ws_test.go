// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

type egressCheckCounts struct {
	Started    int `json:"checks_started"`
	Finished   int `json:"checks_finished"`
	Findings   int `json:"findings"`
	Incomplete int `json:"incomplete"`
}

func egressCheckSnapshot(t *testing.T, m *metrics.Metrics) egressCheckCounts {
	t.Helper()
	w := httptest.NewRecorder()
	m.StatsHandler()(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/stats", nil))
	var stats struct {
		Collection egressCheckCounts `json:"egress_collection"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &stats); err != nil {
		t.Fatal(err)
	}
	return stats.Collection
}

func TestEgressWebSocketChecks(t *testing.T) {
	const sample = "SYNTHETIC_EGRESS_SAMPLE"
	cfg := testScannerConfig()
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
		Name: "WebSocket sample", Regex: sample, Severity: config.SeverityHigh,
	})
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.Action = config.ActionBlock
	cfg.WebSocketProxy.Enabled = true
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	m := metrics.New()
	log := audit.NewNop()
	p := &Proxy{metrics: m, logger: log}
	r := &wsRelay{
		proxy: p, scanner: sc, cfg: cfg, scanText: true, maxMsg: 1024,
		hostname: "api.vendor.example", targetURL: "wss://api.vendor.example/events",
	}
	check := func(count, findings, incomplete int) {
		t.Helper()
		c := egressCheckSnapshot(t, m)
		if c.Started != count || c.Finished != count || c.Findings != findings || c.Incomplete != incomplete {
			t.Fatalf("collection %+v, want %d paired checks, %d findings and %d incomplete", c, count, findings, incomplete)
		}
	}
	headers := http.Header{"User-Agent": {sample}}
	_, _, _, _, pattern, _ := p.dlpScanWSHeaders(t.Context(), headers, sc, cfg, r.targetURL, audit.LogContext{})
	if pattern == "" {
		t.Fatal("expected synthetic header finding")
	}
	check(1, 1, 0)
	_, body := r.scanClientMessageBody(t.Context(), []byte(sample))
	if len(body.DLPMatches) == 0 {
		t.Fatal("expected synthetic body finding")
	}
	check(2, 2, 0)
	var tail []byte
	if r.enforceClientControlPayload(t.Context(), log, []byte("hello"), &tail) {
		t.Fatal("unexpected control refusal")
	}
	check(3, 2, 0)
	if r.scanClientText(t.Context(), log, []byte("ordinary")) {
		t.Fatal("unexpected text refusal")
	}
	check(4, 2, 0)
	if r.scanClientNumberText(t.Context(), log, []byte("42"), []byte("42")) {
		t.Fatal("unexpected numeric refusal")
	}
	check(5, 2, 0)
	if r.scanClientCrossMessageText(t.Context(), log, []byte("hello "), []byte("there")) {
		t.Fatal("unexpected cross-message refusal")
	}
	check(8, 2, 0)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, _, _, _, _, err := p.dlpScanWSHeaders(ctx, http.Header{"User-Agent": {"ordinary"}}, sc, cfg, r.targetURL, audit.LogContext{})
	if !errors.Is(err, scanner.ErrTextDLPIncomplete) {
		t.Fatalf("canceled header scan: %v", err)
	}
	check(9, 2, 1)
}

func TestEgressWebSocketRelay(t *testing.T) {
	const sample = "SYNTHETIC_FRAME_SAMPLE"
	backend, stopBackend := wsEchoServer(t)
	defer stopBackend()
	addr, p, stopProxy := setupWSProxyDefaultWithProxy(t, func(cfg *config.Config) {
		cfg.DLP.ScanEnv = false
		cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
			Name: "Synthetic frame", Regex: sample, Severity: config.SeverityHigh,
		})
		cfg.RequestBodyScanning.Enabled = false
	})
	defer stopProxy()
	conn := dialWS(t, addr, backend)
	defer func() { _ = conn.Close() }()
	before := egressCheckSnapshot(t, p.metrics)
	if before.Started == 0 || before.Findings != 0 {
		t.Fatalf("unexpected handshake counts %+v", before)
	}
	if err := wsutil.WriteClientMessage(conn, ws.OpText, []byte(sample)); err != nil {
		t.Fatal(err)
	}
	requireWSCloseCode(t, conn, ws.StatusPolicyViolation)
	after := egressCheckSnapshot(t, p.metrics)
	if after.Finished <= before.Finished || after.Findings != 1 {
		t.Fatalf("unexpected frame counts %+v", after)
	}
}
