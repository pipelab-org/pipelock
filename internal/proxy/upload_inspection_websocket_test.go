// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func TestUploadInspectionWebSocketIncompleteObservation(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	enforce := true
	cfg.Enforce = &enforce
	cfg.RequestBodyScanning.Action = config.ActionWarn
	cfg.AdaptiveEnforcement.Enabled = false
	var log bytes.Buffer
	logger, err := audit.NewWithStream("json", "stdout", "", true, true, &log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(logger.Close)
	m := metrics.New()
	reason := "RAR upload not fully read: no reader; " + scanner.IncompleteFileGovernedSuffix
	relay := &wsRelay{
		clientConn:   discardConn{},
		upstreamConn: discardConn{},
		proxy:        &Proxy{logger: logger, metrics: m},
		cfg:          cfg,
		metricAgent:  "upload-test",
		hostname:     "upload.vendor.example",
		targetURL:    "wss://upload.vendor.example/socket",
	}
	blocked := relay.handleClientMessageBodyResult(logger, []byte("Rar!"), BodyScanResult{
		Clean:                    false,
		Action:                   config.ActionWarn,
		Reason:                   reason,
		FileInspectionIncomplete: reason,
	})
	if strings.Contains(log.String(), "mitre_technique") || strings.Contains(log.String(), "block_class") {
		t.Error("incomplete file warning classified as a threat or a block")
	}
	if blocked || bodyDLPHits(t, m, config.ActionWarn) != 1 || !strings.Contains(log.String(), `"event":"body_dlp"`) || strings.Contains(log.String(), "suppress") {
		t.Fatalf("blocked=%t count=%v log=%s", blocked, bodyDLPHits(t, m, config.ActionWarn), log.String())
	}
}

func TestUploadInspectionWebSocketFileHoldClose(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	enforce := true
	cfg.Enforce = &enforce
	cfg.RequestBodyScanning.Action = config.ActionBlock
	cfg.AdaptiveEnforcement.Enabled = false
	client, clientPeer := net.Pipe()
	upstream, upstreamPeer := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = clientPeer.Close()
		_ = upstream.Close()
		_ = upstreamPeer.Close()
	})
	go func() { _, _ = io.Copy(io.Discard, upstreamPeer) }()
	relay := &wsRelay{
		clientConn:   client,
		upstreamConn: upstream,
		proxy:        &Proxy{logger: audit.NewNop(), metrics: metrics.New()},
		cfg:          cfg,
		hostname:     "upload.vendor.example",
		targetURL:    "wss://upload.vendor.example/socket",
	}
	reason := "RAR upload not fully read: no reader; " + scanner.IncompleteFileGovernedSuffix
	type frame struct {
		payload string
		err     error
	}
	frames := make(chan frame, 1)
	go func() {
		hdr, err := ws.ReadHeader(clientPeer)
		if err != nil {
			frames <- frame{err: err}
			return
		}
		payload := make([]byte, hdr.Length)
		if _, err = io.ReadFull(clientPeer, payload); err != nil {
			frames <- frame{err: err}
			return
		}
		frames <- frame{payload: string(payload)}
	}()
	blocked := relay.handleClientMessageBodyResult(audit.NewNop(), []byte("Rar!"), BodyScanResult{
		Clean:                    false,
		Action:                   config.ActionBlock,
		Reason:                   reason,
		FileInspectionIncomplete: reason,
		FileInspectionBlock:      true,
	})
	got := <-frames
	if !blocked || got.err != nil || !strings.Contains(got.payload, `"block_reason":"parse_error"`) || strings.Contains(got.payload, "dlp_match") {
		t.Fatalf("blocked=%t err=%v payload=%s", blocked, got.err, got.payload)
	}
	credential := "request body contains secret: AWS Access Key"
	client2, clientPeer2 := net.Pipe()
	upstream2, upstreamPeer2 := net.Pipe()
	t.Cleanup(func() {
		_ = client2.Close()
		_ = clientPeer2.Close()
		_ = upstream2.Close()
		_ = upstreamPeer2.Close()
	})
	go func() { _, _ = io.Copy(io.Discard, upstreamPeer2) }()
	relay.clientConn = client2
	relay.upstreamConn = upstream2
	frames = make(chan frame, 1)
	go func() {
		hdr, err := ws.ReadHeader(clientPeer2)
		if err != nil {
			frames <- frame{err: err}
			return
		}
		payload := make([]byte, hdr.Length)
		if _, err = io.ReadFull(clientPeer2, payload); err != nil {
			frames <- frame{err: err}
			return
		}
		frames <- frame{payload: string(payload)}
	}()
	blocked = relay.handleClientMessageBodyResult(audit.NewNop(), []byte("Rar!"), BodyScanResult{
		Clean:                    false,
		Action:                   config.ActionBlock,
		Reason:                   credential,
		FileInspectionIncomplete: reason,
		FileInspectionBlock:      true,
		DLPMatches:               []scanner.TextDLPMatch{{PatternName: "AWS Access Key", Severity: config.SeverityCritical}},
	})
	got = <-frames
	if !blocked || got.err != nil || !strings.Contains(got.payload, `"block_reason":"dlp_match"`) || strings.Contains(got.payload, "parse_error") {
		t.Fatalf("credential close blocked=%t err=%v payload=%s", blocked, got.err, got.payload)
	}
}

// WebSocket messages consume the same body scanner. This checks that boundary
// directly; the HTTP tests separately prove actual upstream delivery/withhold.
func TestUploadInspectionWebSocketBodyParity(t *testing.T) {
	for _, tc := range []struct {
		name, file, action string
		audit, clean, held bool
	}{
		{"clean", "clean.odt", config.ActionBlock, false, true, false},
		{"credential", "libreoffice-seeded.docx", config.ActionBlock, false, false, true},
		// WebSocket client frames follow the HTTP unread-upload policy: block
		// with enforce withholds; warn or audit delivers with a finding that
		// names the unread format. Neither reports the content as inspected.
		{"RAR block", "", config.ActionBlock, false, false, true},
		{"RAR warn", "", config.ActionWarn, false, false, false},
		{"RAR audit", "", config.ActionBlock, true, false, false},
		{"zstd block", "zstd", config.ActionBlock, false, false, true},
		{"zstd warn", "zstd", config.ActionWarn, false, false, false},
		{"gzip credential warn", "gzip", config.ActionWarn, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Internal = nil
			cfg.RequestBodyScanning.Action = tc.action
			cfg.RequestBodyScanning.ContentEntropyEnabled = false
			enforce := !tc.audit
			cfg.Enforce = &enforce
			sc := scanner.MustNew(cfg)
			defer sc.Close()
			data := []byte("Rar!\x1a\x07\x01\x00")
			switch tc.file {
			case "zstd":
				data = []byte("\x28\xb5\x2f\xfd") // RFC 8878 frame magic, no reader.
			case "gzip":
				// Readable compression keeps full inspection under warn.
				data = gzipUpload(t, strings.Repeat("General reference notes. ", 32)+"AK"+"IA"+"Q9W8E7R6T5Y4U3I2")
			case "":
			default:
				var err error
				data, err = os.ReadFile(filepath.Clean(filepath.Join("..", "fileinspect", "testdata", tc.file)))
				if err != nil {
					t.Fatal(err)
				}
			}
			msg := []byte(`{"contentBytes":"` + base64.StdEncoding.EncodeToString(data) + `"}`)
			relay := &wsRelay{cfg: cfg, maxMsg: cfg.RequestBodyScanning.MaxBodyBytes, scanner: sc, hostname: "upload.vendor.example", path: "/socket", targetURL: "wss://upload.vendor.example/socket"}
			original, result := relay.scanClientMessageBody(t.Context(), msg)
			failClosed := isFailClosedBodyResult(result, original)
			held := failClosed || shouldHardBlockBodyCriticalDLP(result, relay.hostname, cfg) || (result.Action == config.ActionBlock && cfg.EnforceEnabled())
			// A fail-closed scan returns no body to forward; any other result
			// leaves the client's message unchanged.
			if result.Clean != tc.clean || held != tc.held || !failClosed && !bytes.Equal(original, msg) {
				t.Fatalf("clean=%t held=%t reason=%s", result.Clean, held, result.Reason)
			}
			if format, _, unread := strings.Cut(tc.name, " "); unread && (format == "RAR" || format == "zstd") {
				// Delivered or withheld, the finding names the unread format.
				if !strings.Contains(result.FileInspectionIncomplete, format) || !strings.Contains(result.Reason, format) {
					t.Fatalf("unread %s not reported: incomplete=%q reason=%q", format, result.FileInspectionIncomplete, result.Reason)
				}
			}
			if tc.file == "gzip" && len(result.DLPMatches) == 0 {
				t.Fatalf("credential inside readable gzip not found: %+v", result)
			}
		})
	}
}

// Live WebSocket client frames run both body scanning and text-DLP scanning.
// The text-DLP pass must share the same unread-upload policy so warn and audit
// modes deliver unreadable frames with a finding instead of hard-blocking them.
func TestUploadInspectionWebSocketLiveRelayPolicy(t *testing.T) {
	zstdData := []byte("\x28\xb5\x2f\xfd")
	rarData := []byte("Rar!\x1a\x07\x01\x00")
	gzipSecret := gzipUpload(t, strings.Repeat("General reference notes. ", 32)+"AK"+"IA"+"Q9W8E7R6T5Y4U3I2")
	gzipLarge := gzipUpload(t, strings.Repeat(" ", 2*1024*1024))
	for _, tc := range []struct {
		name        string
		data        []byte
		bodyEnabled bool
		action      string
		audit       bool
		wantDeliver bool
		wantFormat  string
	}{
		{"zstd block", zstdData, true, config.ActionBlock, false, false, "zstd"},
		{"zstd warn", zstdData, true, config.ActionWarn, false, true, "zstd"},
		{"zstd audit", zstdData, true, config.ActionBlock, true, true, "zstd"},
		{"RAR warn", rarData, true, config.ActionWarn, false, true, "RAR"},
		{"zstd body-disabled block", zstdData, false, config.ActionBlock, false, false, "zstd"},
		{"zstd body-disabled warn", zstdData, false, config.ActionWarn, false, true, "zstd"},
		{"gzip credential warn", gzipSecret, true, config.ActionWarn, false, false, ""},
		{"gzip over-limit warn", gzipLarge, true, config.ActionWarn, false, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			backend, closeBackend := wsEchoServer(t)
			defer closeBackend()
			cfg := testScannerConfig()
			cfg.WebSocketProxy.Enabled = true
			cfg.WebSocketProxy.IdleTimeoutSeconds = 5
			cfg.RequestBodyScanning.Enabled = tc.bodyEnabled
			cfg.RequestBodyScanning.Action = tc.action
			cfg.RequestBodyScanning.MaxBodyBytes = 1 << 20
			cfg.RequestBodyScanning.ContentEntropyEnabled = false
			cfg.Enforce = ptrBool(!tc.audit)
			cfg.AdaptiveEnforcement.Enabled = false
			var logMu sync.Mutex
			var logBuf bytes.Buffer
			logWriter := &lockedTestWriter{mu: &logMu, buf: &logBuf}
			logger, err := audit.NewWithStream("json", "stdout", "", true, true, logWriter)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(logger.Close)
			p := newTestProxyWithConfig(t, cfg)
			p.logger = logger
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				p.Handler().ServeHTTP(w, req.WithContext(ctx))
			}))
			defer server.Close()
			conn, err := dialWSConn(strings.TrimPrefix(server.URL, "http://"), backend)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			msg := []byte(`{"contentBytes":"` + base64.StdEncoding.EncodeToString(tc.data) + `"}`)
			if err := wsutil.WriteClientText(conn, msg); err != nil {
				t.Fatal(err)
			}
			got, _, err := wsutil.ReadServerData(conn)
			if tc.wantDeliver {
				if err != nil || !bytes.Equal(got, msg) {
					t.Fatalf("expected delivery under %s, got err=%v body=%q log=%s", tc.name, err, got, logWriter.String())
				}
				if tc.wantFormat != "" && !strings.Contains(logWriter.String(), tc.wantFormat) {
					t.Fatalf("delivered unread %s was not logged: %s", tc.wantFormat, logWriter.String())
				}
				return
			}
			if err == nil {
				t.Fatalf("expected withhold under %s, but frame was echoed back: %q", tc.name, got)
			}
			var closed wsutil.ClosedError
			if !errors.As(err, &closed) || closed.Code != ws.StatusPolicyViolation {
				t.Fatalf("expected StatusPolicyViolation close under %s, got err=%v", tc.name, err)
			}
			if tc.wantFormat != "" && !strings.Contains(logWriter.String(), tc.wantFormat) {
				t.Fatalf("withheld unread %s was not logged: %s", tc.wantFormat, logWriter.String())
			}
		})
	}
}

type lockedTestWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w *lockedTestWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (w *lockedTestWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}
