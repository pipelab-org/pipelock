// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"image"
	"image/color/palette"
	"image/gif"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/mcp/transport"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

// mcpAnswer sends one tool call through the named MCP transport and returns
// what the client reads when the server answers with line.
func mcpAnswer(t *testing.T, surface, line string, opts MCPProxyOpts) string {
	t.Helper()
	if surface == transportMCPStdio {
		var out, log bytes.Buffer
		if _, err := ForwardScanned(transport.NewStdioReader(strings.NewReader(line+"\n")), transport.NewStdioWriter(&out), &log, nil, opts); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	if surface == "websocket" {
		sent := make(chan struct{})
		srv := wsRespondServer(t, []byte(line), sent)
		defer srv.Close()
		stdin, input := io.Pipe()
		var stdout, stderr lockedHTTPBuffer
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- RunWSProxy(ctx, stdin, &stdout, &stderr, wsURL(srv), opts) }()
		_, _ = io.WriteString(input, jsonToolsCallEcho+"\n")
		waitForResponse(t, sent)
		testwait.For(t, 5*time.Second, func() bool { return stdout.contains(`"id":1`) }, "WebSocket response")
		_ = input.Close()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		return stdout.String()
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method != http.MethodPost:
			w.WriteHeader(http.StatusMethodNotAllowed)
		case strings.HasSuffix(surface, "SSE"):
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: "+line+"\n\n")
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, line)
		}
	}))
	defer srv.Close()
	if strings.HasPrefix(surface, "bridge") {
		var stdout, stderr bytes.Buffer
		if err := RunHTTPProxy(t.Context(), strings.NewReader(jsonToolsCallEcho+"\n"), &stdout, &stderr, srv.URL, nil, opts); err != nil {
			t.Fatal(err)
		}
		return stdout.String()
	}
	baseURL, _ := startListenerProxyWithOpts(t, srv.URL, opts)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, baseURL+"/", strings.NewReader(jsonToolsCallEcho))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func TestWebPAndGIFMetadataRemovedOnEveryMCPTransport(t *testing.T) {
	const marker = "synthetic image metadata"
	webp := append([]byte("RIFF\x24\x00\x00\x00WEBPVP8 \x18\x00\x00\x00\x00\x00\x00\x9d\x01\x2a\x01\x00\x01\x00"), make([]byte, 14)...)
	dirtyWebP := append(bytes.Clone(webp), "XMP \x18\x00\x00\x00"+marker...)
	dirtyWebP[4] += 32
	var encoded bytes.Buffer
	if err := gif.Encode(&encoded, image.NewPaletted(image.Rect(0, 0, 2, 2), palette.Plan9), nil); err != nil {
		t.Fatal(err)
	}
	last := encoded.Len() - 1
	dirtyGIF := append(bytes.Clone(encoded.Bytes()[:last]), "\x21\xfe\x18"+marker+"\x00\x3b"...)

	answer := func(mediaType string, data []byte) string {
		return fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"image","mimeType":%q,"data":%q}]}}`, mediaType, base64.StdEncoding.EncodeToString(data))
	}
	for _, surface := range []string{transportMCPStdio, "bridge JSON", "bridge SSE", "listener JSON", "listener SSE", "websocket"} {
		for mediaType, img := range map[string]struct{ clean, dirty []byte }{
			"image/webp": {webp, dirtyWebP},
			"image/gif":  {encoded.Bytes(), dirtyGIF},
		} {
			t.Run(surface+"/"+mediaType, func(t *testing.T) {
				cfg := config.Defaults()
				cfg.MediaPolicy.AllowedImageTypes = []string{"image/png", "image/jpeg", "image/webp", "image/gif"}
				opts := MCPProxyOpts{Scanner: testScannerWithAction(t, config.ActionBlock), MediaPolicy: &cfg.MediaPolicy, Transport: surface}
				if got := mcpAnswer(t, surface, answer(mediaType, img.dirty), opts); !strings.Contains(got, `"`+base64.StdEncoding.EncodeToString(img.clean)+`"`) {
					t.Fatalf("cleaned image not delivered: %.300s", got)
				}
				if got := mcpAnswer(t, surface, answer(mediaType, img.dirty[:len(img.dirty)-3]), opts); !strings.Contains(got, "image parse error") || strings.Contains(got, `"result"`) {
					t.Fatalf("damaged image not refused: %.300s", got)
				}
			})
		}
	}
}
