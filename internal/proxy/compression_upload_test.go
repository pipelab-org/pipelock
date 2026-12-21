// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func gzipUpload(t *testing.T, text string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write([]byte(text)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func compressedUploadCarrier(t *testing.T, carrier string, data []byte) (string, []byte) {
	t.Helper()
	switch carrier {
	case "multipart":
		return uploadMultipart(t, data)
	case "json":
		return contentTypeJSON, []byte(`{"note":"` + base64.StdEncoding.EncodeToString(data) + `"}`)
	default:
		return "application/octet-stream", data
	}
}

func TestCompressedUploadPolicy(t *testing.T) {
	clean := gzipUpload(t, "The blue notebook is on the shelf.")
	secret := gzipUpload(t, strings.Repeat("General reference notes. ", 32)+"AK"+"IA"+"Q9W8E7R6T5Y4U3I2")
	unread := []byte("\x28\xb5\x2f\xfd")
	large := gzipUpload(t, strings.Repeat(" ", 2*1024*1024))
	for _, carrier := range []string{"raw", "multipart", "json"} {
		for _, tc := range []struct {
			name   string
			data   []byte
			policy uploadPolicy
			status int
			reason string
		}{
			{"clean", clean, uploadPolicy{config.ActionBlock, false}, http.StatusCreated, ""},
			{"credential", secret, uploadPolicy{config.ActionWarn, false}, http.StatusForbidden, "AWS Access ID"},
			{"warn", unread, uploadPolicy{config.ActionWarn, false}, http.StatusCreated, ""},
			{"audit", unread, uploadPolicy{config.ActionBlock, true}, http.StatusCreated, ""},
			{"block", unread, uploadPolicy{config.ActionBlock, false}, http.StatusForbidden, "zstd"},
			{"limit", large, uploadPolicy{config.ActionWarn, false}, http.StatusForbidden, "compressed content exceeds the inspection limit"},
		} {
			t.Run(carrier+"/"+tc.name, func(t *testing.T) {
				h := newUploadHarness(t, "forward", tc.policy)
				mediaType, data := compressedUploadCarrier(t, carrier, tc.data)
				status, hits, intact, reason, _ := h.exercise(t, http.Header{"Content-Type": {mediaType}}, data)
				if status != tc.status || !strings.Contains(reason, tc.reason) {
					t.Fatalf("status=%d want=%d origin hits=%d reason=%s", status, tc.status, hits, reason)
				}
				if status == http.StatusCreated && (hits != 1 || !intact) || status == http.StatusForbidden && hits != 0 {
					t.Fatalf("status=%d origin hits=%d intact=%v", status, hits, intact)
				}
			})
		}
	}
}

// A JSON field can carry an archive behind a leading stub, as a self-extractor
// does. Archive readers locate it from the end records, so the upload reader
// owns it: under block policy it is withheld rather than delivered unread.
func TestCompressedUploadJSONEmbeddedArchive(t *testing.T) {
	var buf bytes.Buffer
	stub := []byte(strings.Repeat("stub", 16))
	buf.Write(stub)
	z := zip.NewWriter(&buf)
	z.SetOffset(int64(len(stub)))
	f, err := z.Create("notes.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Write([]byte(strings.Repeat("General reference notes. ", 32) + "reference=" + "AK" + "IA" + "Q9W8E7R6T5Y4U3I2")); err != nil {
		t.Fatal(err)
	}
	if err = z.Close(); err != nil {
		t.Fatal(err)
	}
	h := newUploadHarness(t, "forward", uploadPolicy{config.ActionBlock, false})
	mediaType, data := compressedUploadCarrier(t, "json", buf.Bytes())
	status, hits, _, reason, _ := h.exercise(t, http.Header{"Content-Type": {mediaType}}, data)
	if status != http.StatusForbidden || hits != 0 {
		t.Fatalf("status=%d origin hits=%d reason=%s", status, hits, reason)
	}
}

// An oversized ZIP embedded in a JSON string follows the ZIP unread-file policy
// (allowed under warn or enforce:false, withheld under block with enforce:true),
// matching raw and multipart ZIP uploads.
func TestCompressedUploadJSONZIPLimitPolicy(t *testing.T) {
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	f, err := z.Create("large.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Write([]byte(strings.Repeat(" ", 2*1024*1024))); err != nil {
		t.Fatal(err)
	}
	if err = z.Close(); err != nil {
		t.Fatal(err)
	}
	mediaType, data := compressedUploadCarrier(t, "json", buf.Bytes())
	for _, tc := range []struct {
		name   string
		policy uploadPolicy
		status int
		reason string
	}{
		{"warn", uploadPolicy{config.ActionWarn, false}, http.StatusCreated, ""},
		{"audit", uploadPolicy{config.ActionBlock, true}, http.StatusCreated, ""},
		{"block", uploadPolicy{config.ActionBlock, false}, http.StatusForbidden, "compressed content exceeds the inspection limit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newUploadHarness(t, "forward", tc.policy)
			status, hits, intact, reason, _ := h.exercise(t, http.Header{"Content-Type": {mediaType}}, data)
			if status != tc.status || !strings.Contains(reason, tc.reason) {
				t.Fatalf("status=%d want=%d origin hits=%d reason=%s", status, tc.status, hits, reason)
			}
			if status == http.StatusCreated && (hits != 1 || !intact) || status == http.StatusForbidden && hits != 0 {
				t.Fatalf("status=%d origin hits=%d intact=%v", status, hits, intact)
			}
		})
	}
}

// A JSON-embedded ZIP with many small members whose decoded views exceed the
// 4096 decode-candidate ceiling (2,100 members -> 4,200 non-empty views) is
// compacted and delivered cleanly under warn and audit policy rather than
// tripping an unconditional decode-limit 403.
func TestCompressedUploadJSONZIPManyMembersPolicy(t *testing.T) {
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	stamp := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for i := range 2100 {
		f, err := z.CreateHeader(&zip.FileHeader{
			Name:          fmt.Sprintf("m%d.txt", i),
			Method:        zip.Deflate,
			Modified:      stamp,
			ExternalAttrs: 0x81a40000,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.Write([]byte("a")); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	mediaType, data := compressedUploadCarrier(t, "json", buf.Bytes())
	for _, tc := range []struct {
		name   string
		policy uploadPolicy
	}{
		{"warn", uploadPolicy{config.ActionWarn, false}},
		{"audit", uploadPolicy{config.ActionBlock, true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newUploadHarness(t, "forward", tc.policy)
			status, hits, intact, reason, _ := h.exercise(t, http.Header{"Content-Type": {mediaType}}, data)
			if status != http.StatusCreated || hits != 1 || !intact {
				t.Fatalf("status=%d want=201 origin hits=%d intact=%v reason=%s", status, hits, intact, reason)
			}
		})
	}
}
