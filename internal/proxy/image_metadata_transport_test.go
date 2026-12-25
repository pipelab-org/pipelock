// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color/palette"
	"image/gif"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

const imageMetadataMarker = "synthetic image metadata"

type metadataImage struct {
	mediaType string
	dirty     []byte // carries the marker in a metadata field
	clean     []byte // what the agent should receive
	truncated []byte // dirty, cut short
}

// metadataImages returns one image per format that has metadata removal.
func metadataImages(t *testing.T) map[string]metadataImage {
	t.Helper()
	insert := func(data []byte, at int, field string) []byte {
		return append(append(bytes.Clone(data[:at]), field...), data[at:]...)
	}
	images := map[string]metadataImage{}
	add := func(name string, clean, dirty []byte) {
		if !bytes.Contains(dirty, []byte(imageMetadataMarker)) || bytes.Contains(clean, []byte(imageMetadataMarker)) {
			t.Fatalf("%s fixture: marker is not where it should be", name)
		}
		images[name] = metadataImage{"image/" + name, dirty, clean, dirty[:len(dirty)-3]}
	}

	jpeg := buildValidJPEG(nil)
	segment := "\xff\xfe\x00" + string(rune(len(imageMetadataMarker)+2)) + imageMetadataMarker
	jpeg = bytes.Replace(jpeg, []byte("\xff\xe1\x00\x02"), nil, 1)
	add("jpeg", jpeg, insert(jpeg, 2, segment))

	png := buildMinimalValidPNG()
	chunk := buildValidPNG([]byte(imageMetadataMarker))
	const afterHeader = 33
	add("png", png, insert(png, afterHeader, string(chunk[afterHeader:afterHeader+12+len(imageMetadataMarker)])))

	webp := relabeledWebP()
	dirtyWebP := append(bytes.Clone(webp), "XMP \x18\x00\x00\x00"+imageMetadataMarker...)
	binary.LittleEndian.PutUint32(dirtyWebP[4:], uint32(len(dirtyWebP)-8)) //nolint:gosec // small fixture
	add("webp", webp, dirtyWebP)

	var encoded bytes.Buffer
	if err := gif.Encode(&encoded, image.NewPaletted(image.Rect(0, 0, 2, 2), palette.Plan9), nil); err != nil {
		t.Fatal(err)
	}
	comment := "\x21\xfe" + string(rune(len(imageMetadataMarker))) + imageMetadataMarker + "\x00"
	add("gif", encoded.Bytes(), insert(encoded.Bytes(), encoded.Len()-1, comment))
	return images
}

// requestWSImage returns the binary frame an agent receives when a WebSocket
// server sends body, or false when the proxy closes the connection instead.
func requestWSImage(t *testing.T, body []byte, configure func(*config.Config)) ([]byte, bool) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, _, _, err := ws.UpgradeHTTP(r, w)
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			_, _, _ = wsutil.ReadClientData(conn)
			_ = wsutil.WriteServerMessage(conn, ws.OpBinary, body)
			_, _, _ = wsutil.ReadClientData(conn)
		}),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	addr, cleanup := setupWSProxy(t, func(cfg *config.Config) {
		cfg.WebSocketProxy.AllowBinaryFrames = true
		configure(cfg)
	})
	t.Cleanup(cleanup)
	conn := dialWS(t, addr, ln.Addr().String())
	defer func() { _ = conn.Close() }()
	if err := wsutil.WriteClientMessage(conn, ws.OpText, []byte(testWSTrigger)); err != nil {
		t.Fatal(err)
	}
	msg, op, err := wsutil.ReadServerData(conn)
	return msg, err == nil && op == ws.OpBinary
}

// Every HTTP transport and WebSocket hands the agent the same cleaned image,
// and refuses one that is cut short or is not the declared format.
func TestImageMetadataRemovedOnEveryTransport(t *testing.T) {
	configure := func(cfg *config.Config) {
		cfg.MediaPolicy.AllowedImageTypes = []string{"image/png", "image/jpeg", "image/webp", "image/gif"}
	}
	for name, img := range metadataImages(t) {
		for _, transport := range []string{TransportFetch, TransportForward, TransportConnect, TransportReverse} {
			t.Run(name+"/"+transport, func(t *testing.T) {
				request := func(body []byte) (int, string) {
					cfg := shieldRewriteMarkerConfig()
					cfg.BrowserShield.Enabled = false
					configure(cfg)
					return requestShieldScan(t, cfg, transport, body, img.mediaType)
				}
				if status, got := request(img.dirty); status != http.StatusOK || strings.Contains(got, imageMetadataMarker) ||
					transport != TransportFetch && got != string(img.clean) {
					t.Fatalf("status = %d, body = %q", status, got)
				}
				for reason, body := range map[string][]byte{"image parse error": img.truncated, "does not match response bytes": []byte("ordinary text")} {
					if status, got := request(body); status != http.StatusForbidden || !strings.Contains(got, reason) {
						t.Fatalf("want %q, got status = %d, body = %q", reason, status, got)
					}
				}
			})
		}
		t.Run(name+"/"+TransportWS, func(t *testing.T) {
			if got, ok := requestWSImage(t, img.dirty, configure); !ok || !bytes.Equal(got, img.clean) {
				t.Fatalf("delivered = %v, frame = %q", ok, got)
			}
			if got, ok := requestWSImage(t, img.truncated, configure); ok {
				t.Fatalf("damaged image delivered: %q", got)
			}
		})
	}
}
