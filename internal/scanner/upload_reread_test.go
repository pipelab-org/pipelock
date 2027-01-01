// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"archive/tar"
	"bytes"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/fileinspect"
)

// A later inspection can have room for more archive entries and a smaller byte
// cap than the bytes already read. That re-read must not give those bytes back,
// or replace the earlier result with the shorter one.
func TestUploadWidenUnderSmallerCapKeepsBudget(t *testing.T) {
	const firstEntry = 2 << 20
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	if err := tw.WriteHeader(&tar.Header{Name: "first.txt", Mode: 0o644, Size: firstEntry}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(bytes.Repeat([]byte("a"), firstEntry)); err != nil {
		t.Fatal(err)
	}
	const marker = "SECOND-ENTRY-MARKER"
	if err := tw.WriteHeader(&tar.Header{Name: "second.txt", Mode: 0o644, Size: int64(len(marker))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(marker)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	file := raw.Bytes()
	limits := fileinspect.Limits{MaxBytes: maxDecodeTotalBytes, MaxDepth: responseDecodeMaxDepth}
	ctx, _ := WithHTTPUploadCompression(t.Context(), maxDecodeTotalBytes)
	parent := httpUploadCompressionFrom(ctx)
	key := uploadCompressionRead{digest: sum256String(string(file))}

	tight, _ := parent.read(ctx, key, file, limits, 1)
	if !tight.EntryLimited || tight.ReadBytes < firstEntry || containsText(tight, marker) {
		t.Fatalf("first entry should stop before the marker: limited=%v bytes=%d", tight.EntryLimited, tight.ReadBytes)
	}
	charged := maxDecodeTotalBytes - parent.remaining
	if charged != tight.ReadBytes {
		t.Fatalf("charged %d, read %d", charged, tight.ReadBytes)
	}

	narrow := tight.ReadBytes / 4
	walk := compressionWalk{ctx: ctx}
	walk.inspect(file, 0, maxDecodeTotalBytes-narrow, maxDecodeCandidates)
	if parent.remaining > maxDecodeTotalBytes-charged {
		t.Fatalf("narrower re-read refunded the upload budget to %d (charged %d)", parent.remaining, charged)
	}
	kept, _ := parent.read(ctx, key, file, limits, 1)
	if kept.ReadBytes < tight.ReadBytes {
		t.Fatalf("cached read shrank from %d to %d bytes", tight.ReadBytes, kept.ReadBytes)
	}

	// Two sections read side by side: one with few entries, one with few bytes.
	ctx, _ = WithHTTPUploadCompression(t.Context(), maxDecodeTotalBytes)
	fewEntries, bookEntries := sectionScanContext(ctx)
	fewBytes, bookBytes := sectionScanContext(ctx)
	httpUploadCompressionFrom(fewEntries).read(fewEntries, key, file, limits, 1)
	limits.MaxBytes = narrow
	httpUploadCompressionFrom(fewBytes).read(fewBytes, key, file, limits, maxDecodeCandidates)
	bookEntries()
	bookBytes()
	if got := maxDecodeTotalBytes - httpUploadCompressionFrom(ctx).remaining; got != charged {
		t.Errorf("two sections booked %d bytes, want %d", got, charged)
	}
}

func containsText(r fileinspect.Result, marker string) bool {
	for _, text := range r.Texts {
		if bytes.Contains([]byte(text), []byte(marker)) {
			return true
		}
	}
	return false
}
