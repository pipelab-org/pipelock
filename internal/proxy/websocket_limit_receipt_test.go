// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// The audit record names the inspection limit, but the signed receipt keeps the
// pattern it has always carried for this refusal.
func TestWebSocketInspectionLimitKeepsReceiptPattern(t *testing.T) {
	for _, tc := range []struct {
		name   string
		body   bool
		prefix string
	}{
		{"body", true, "request body contains secret: "},
		{"text", false, "DLP match: "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			backendAddr, closeBackend := wsEchoServer(t)
			defer closeBackend()

			rph := newReceiptProxyHelper(t)
			proxyAddr, cleanup := setupWSProxyWithReceipts(t, rph, func(cfg *config.Config) {
				cfg.RequestBodyScanning.Enabled = tc.body
				cfg.RequestBodyScanning.Action = config.ActionBlock
			})
			defer cleanup()

			conn, err := dialWSConn(proxyAddr, backendAddr)
			if err != nil {
				t.Fatalf("dialWSConn: %v", err)
			}
			defer func() { _ = conn.Close() }()
			if err := wsutil.WriteClientMessage(conn, ws.OpText, []byte("[1e10001]")); err != nil {
				t.Fatalf("write: %v", err)
			}
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			if _, _, err := wsutil.ReadServerData(conn); err == nil {
				t.Fatal("expected the message to be refused")
			}
			waitForReceiptOrTimeout(t, rph.dir)

			got := rph.requireReceipt(t, audit.ScannerDLP).ActionRecord
			want := tc.prefix + scanner.UninspectableJSONNumberPattern
			if got.Verdict != config.ActionBlock || got.Pattern != want {
				t.Errorf("receipt verdict=%q pattern=%q, want block %q", got.Verdict, got.Pattern, want)
			}
		})
	}
}

// The logged reason selects the operator hint, so it keeps the compression
// cause whether or not request body scanning handles the message.
func TestWebSocketInspectionLimitKeepsCompressionCause(t *testing.T) {
	var packed bytes.Buffer
	zw := gzip.NewWriter(&packed)
	if _, err := zw.Write(bytes.Repeat([]byte(" "), 9<<20)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	body := `["` + base64.StdEncoding.EncodeToString(packed.Bytes()) + `"]`

	for _, enabled := range []bool{true, false} {
		got := refuseTuned(t, "websocket", body, nil, func(cfg *config.Config) {
			cfg.RequestBodyScanning.Enabled = enabled
		})
		for _, want := range []string{
			scanner.RequestBodyInspectionLimitPrefix + scanner.UninspectableEncodedContentPattern +
				"; compressed content exceeds the inspection limit",
			"Reduce the total expanded size",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("body scanning %t: missing %q in %s", enabled, want, got)
			}
		}
	}
}
