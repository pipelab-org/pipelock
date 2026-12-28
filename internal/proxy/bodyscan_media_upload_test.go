// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"math/rand/v2"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/configtest"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

const (
	mediaUploadField = "file"
	// mediaTestBytes of samples overflowed the replay table before unused
	// records were dropped.
	mediaTestBytes = 200 << 10
)

// mediaSamples returns n bytes with the statistics of compressed media.
// The seed is fixed, so every run inspects the same file.
func mediaSamples(n int, seed byte) []byte {
	out := make([]byte, n)
	_, _ = rand.NewChaCha8([32]byte{seed}).Read(out)
	return out
}

func mediaSize(data []byte) (size uint32) {
	for range data {
		size++
	}
	return size
}

func mediaPNGChunk(kind string, data []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, mediaSize(data))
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
		out := binary.BigEndian.AppendUint32(nil, 8+mediaSize(data))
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
	return configtest.EnableBuiltInLanguageRules(cfg)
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
		{"card.png", "image/png", mediaPNG(mediaTestBytes)},
		{"clip.mp4", "video/mp4", mediaMP4(mediaTestBytes)},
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
	data := mediaMP4(mediaTestBytes)
	for _, tt := range []struct {
		name, carrier string
		at            int
	}{
		{"plain in the middle", " " + key + " ", len(data) / 2},
		{"base64 at the end", " " + base64.StdEncoding.EncodeToString([]byte("id="+key+";")) + " ", len(data)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			file := slices.Concat(data[:tt.at], []byte(tt.carrier), data[tt.at:])
			result := scanMediaUpload(t, mediaUploadConfig(t, "balanced.yaml"), "clip.mp4", "video/mp4", file)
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

// Finding a credential in an uploaded photo's metadata is request scanning's
// job. It doesn't depend on the media policy, which only reads responses.
func TestImageMetadataUploadStillFindsCredentials(t *testing.T) {
	const key = "AKIA" + "Q3EGRZ7NWPXK5T2M"
	comment := []byte{0xff, 0xfe, 0, byte(len(key) + 2)}
	for _, tt := range []struct {
		name, contentType string
		data, clean       []byte
	}{
		{"exif.jpg", "image/jpeg", buildValidJPEG([]byte("Exif\x00\x00" + key)), buildValidJPEG([]byte("Exif\x00\x00camera notes"))},
		{"comment.jpg", "image/jpeg", slices.Insert(buildValidJPEG([]byte("Exif\x00\x00ok")), 2, append(comment, key...)...), buildValidJPEG([]byte("Exif\x00\x00ok"))},
		{"text.png", "image/png", buildValidPNG([]byte("Comment\x00" + key)), buildValidPNG([]byte("Comment\x00camera notes"))},
	} {
		for _, strip := range []bool{false, true} {
			t.Run(tt.name+map[bool]string{false: "/kept", true: "/removed"}[strip], func(t *testing.T) {
				cfg := mediaUploadConfig(t, "balanced.yaml")
				cfg.MediaPolicy.StripImageMetadata = &strip
				if result := scanMediaUpload(t, cfg, tt.name, tt.contentType, tt.data); result.Clean || len(result.DLPMatches) == 0 {
					t.Fatal("credential in image metadata was forwarded")
				}
				if result := scanMediaUpload(t, cfg, tt.name, tt.contentType, tt.clean); !result.Clean {
					t.Fatalf("ordinary photo refused: %q", result.Reason)
				}
			})
		}
	}
}

// A value or phrase split between a form field and the start or end of a large
// file is found through the production joins, although the file's interior is
// left out of those views.
func TestMediaUploadFindsSplitsAcrossFields(t *testing.T) {
	key := "AKIA" + "Q3EGRZ7NWPXK5T2M"
	words := strings.SplitAfterN(testInjectionPayload, " ", 3)
	first, rest := words[0]+words[1], words[2]
	// Only size and position matter here, so the file is cheap filler.
	noise := strings.Repeat("\xff", 400<<10)
	sigV4Route := []config.RequestBodySigV4CredentialRoute{{
		Host: "files.vendor.example", Path: "/upload", Methods: []string{http.MethodPost}, ContentTypes: []string{"multipart/form-data"},
		Owner: "test", Reason: "test", Expires: time.Now().UTC().AddDate(0, 0, 5).Format(time.DateOnly),
	}}
	for _, tt := range []struct {
		name          string
		before, after string
		file          string
		injection     bool
	}{
		// The joined DLP view sorts fields, so leading bytes set the order.
		{name: "key into the file", before: "\x01 " + key[:12], file: key[12:] + "\x80" + noise},
		{name: "key out of the file", file: "\x01" + noise + " " + key[:12], after: key[12:]},
		{name: "phrase into the file", before: first, file: rest + "\x80" + noise, injection: true},
		{name: "phrase out of the file", file: "\x01" + noise + "\x00 " + first, after: rest, injection: true},
	} {
		for _, routed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/sigv4 route %v", tt.name, routed), func(t *testing.T) {
				t.Parallel()
				cfg := mediaUploadConfig(t, "balanced.yaml")
				sc := scanner.MustNew(cfg)
				t.Cleanup(sc.Close)
				var body bytes.Buffer
				w := multipart.NewWriter(&body)
				write := func(name, value string) {
					if value == "" {
						return
					}
					if err := w.WriteField(name, value); err != nil {
						t.Fatal(err)
					}
				}
				// Names sort last, so none falls between the two halves.
				write("z1", tt.before)
				write("z2", tt.file)
				write("z3", tt.after)
				if err := w.Close(); err != nil {
					t.Fatal(err)
				}
				req := BodyScanRequest{
					Body: &body, Method: http.MethodPost, Scheme: "https", ContentType: w.FormDataContentType(),
					MaxBytes: cfg.RequestBodyScanning.MaxBodyBytes, Scanner: sc, Host: "files.vendor.example",
					Path: "/upload", EntropyRoutePath: "/upload", Action: config.ActionBlock,
				}
				if routed {
					req.SigV4CredentialRoutes = sigV4Route
				}
				_, result := scanRequestBody(t.Context(), req)
				found := len(result.InjectionMatches) > 0
				if !tt.injection {
					found = slices.ContainsFunc(result.DLPMatches, func(m scanner.TextDLPMatch) bool { return !m.IsInspectionLimit() })
				}
				if result.Clean || !found {
					t.Fatalf("split value not found: clean=%v dlp=%v injection=%v error=%q", result.Clean, dlpMatchNames(result.DLPMatches), responseMatchNames(result.InjectionMatches), result.ScanError)
				}
			})
		}
	}
}

// The scan that could not finish is the reason, not an entropy warning.
func TestIncompleteBodyScanReasonIgnoresEntropyWarning(t *testing.T) {
	const cause = "decoding limit reached"
	finding := &ContentEntropyFinding{Entropy: 5, Threshold: 4.5, Length: 100}
	for _, tt := range []struct {
		action string
		want   bool
	}{{config.ActionWarn, true}, {config.ActionBlock, false}} {
		t.Run(tt.action, func(t *testing.T) {
			_, result := stopIncompleteBodyScan(BodyScanResult{EntropyFinding: finding, EntropyAction: tt.action}, cause)
			if got := strings.Contains(result.Reason, cause); got != tt.want || result.Clean || result.ScanError != cause {
				t.Fatalf("result = %+v", result)
			}
		})
	}
}
