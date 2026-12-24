// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"hash/crc32"
	"math/rand/v2"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"path/filepath"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

const mediaUploadField = "file"

// mediaSamples returns n bytes with the statistics of compressed media.
// The seed is fixed, so every run inspects the same file.
func mediaSamples(n int, seed byte) []byte {
	out := make([]byte, n)
	_, _ = rand.NewChaCha8([32]byte{seed}).Read(out)
	return out
}

func mediaPNGChunk(kind string, data []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(data)))
	out = append(append(out, kind...), data...)
	return binary.BigEndian.AppendUint32(out, crc32.ChecksumIEEE(out[4:]))
}

func mediaPNG(n int) []byte {
	out := []byte("\x89PNG\r\n\x1a\n")
	header := binary.BigEndian.AppendUint32(nil, 640)
	header = binary.BigEndian.AppendUint32(header, 480)
	out = append(out, mediaPNGChunk("IHDR", append(header, 8, 2, 0, 0, 0))...)
	for data := mediaSamples(n, 1); len(data) > 0; {
		size := min(len(data), 8192)
		out = append(out, mediaPNGChunk("IDAT", data[:size])...)
		data = data[size:]
	}
	return append(out, mediaPNGChunk("IEND", nil)...)
}

func mediaMP4(n int) []byte {
	box := func(kind string, data []byte) []byte {
		out := binary.BigEndian.AppendUint32(nil, uint32(len(data)+8))
		return append(append(out, kind...), data...)
	}
	out := box("ftyp", []byte("isom\x00\x00\x02\x00isomiso2avc1mp41"))
	out = append(out, box("mdat", mediaSamples(n, 2))...)
	return append(out, box("moov", box("mvhd", make([]byte, 100)))...)
}

// mediaUploadConfig loads a shipped preset. Every preset adds a pattern that
// needs decoder-origin tracking, which config.Defaults does not use.
func mediaUploadConfig(t *testing.T, preset string) *config.Config {
	t.Helper()
	cfg, err := config.Load(filepath.Join("..", "..", "configs", preset))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	return cfg
}

func scanMediaUpload(t *testing.T, cfg *config.Config, name, contentType string, data []byte) BodyScanResult {
	t.Helper()
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	if err := w.SetBoundary("form-boundary-7d1"); err != nil {
		t.Fatal(err)
	}
	header := textproto.MIMEHeader{}
	header.Set("Content-Disposition", `form-data; name="`+mediaUploadField+`"; filename="`+name+`"`)
	header.Set("Content-Type", contentType)
	part, err := w.CreatePart(header)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	forwarded, result := scanRequestBody(t.Context(), BodyScanRequest{
		Body:        bytes.NewReader(body.Bytes()),
		Method:      http.MethodPost,
		ContentType: w.FormDataContentType(),
		MaxBytes:    cfg.RequestBodyScanning.MaxBodyBytes,
		Scanner:     sc,
		Host:        "files.vendor.example",
		Path:        "/upload",
		Action:      config.ActionBlock,
	})
	if result.Clean && !bytes.Equal(forwarded, body.Bytes()) {
		t.Fatal("a clean upload was not forwarded unchanged")
	}
	return result
}

func TestOrdinaryMediaUploadIsInspectedCompletely(t *testing.T) {
	for _, tt := range []struct {
		name, contentType string
		data              []byte
	}{
		{"card.png", "image/png", mediaPNG(384 << 10)},
		{"clip.mp4", "video/mp4", mediaMP4(384 << 10)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			result := scanMediaUpload(t, mediaUploadConfig(t, "balanced.yaml"), tt.name, tt.contentType, tt.data)
			if !result.Clean {
				t.Fatalf("ordinary upload refused: reason=%q scan error=%q matches=%+v", result.Reason, result.ScanError, result.DLPMatches)
			}
		})
	}
}

// Media bytes and a media label exempt nothing: a credential after enough
// ordinary samples to have filled the old replay table is still found.
func TestMediaUploadStillFindsCredentials(t *testing.T) {
	key := "AKIA" + "Q3EGRZ7NWPXK5T2M"
	for _, tt := range []struct{ name, carrier string }{
		{"plain", " " + key + " "},
		{"base64", " " + base64.StdEncoding.EncodeToString([]byte("id="+key+";")) + " "},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			data := mediaMP4(384 << 10)
			data = append(data, tt.carrier...)
			result := scanMediaUpload(t, mediaUploadConfig(t, "balanced.yaml"), "clip.mp4", "video/mp4", data)
			if result.Clean {
				t.Fatal("credential in a media upload was forwarded")
			}
			found := false
			for _, match := range result.DLPMatches {
				found = found || !match.IsInspectionLimit()
			}
			if !found {
				t.Fatalf("refused only for an inspection limit, not the credential: %+v", result.DLPMatches)
			}
		})
	}
}
