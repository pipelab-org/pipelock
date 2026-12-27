// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package media

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"math"
	"testing"
)

// --- JPEG fixtures ---

// buildJPEG assembles a synthetic JPEG byte stream with SOI, a list of
// marker segments, a minimal SOS + scan data, and EOI. Each input segment
// is (marker, payload). Length bytes are added automatically and include
// the length field themselves, per JPEG spec. Bounds-checks fixture sizes
// so the []byte conversions cannot silently overflow.
func buildJPEG(segments [][2]any) []byte {
	var b bytes.Buffer
	b.WriteByte(0xFF)
	b.WriteByte(jpegSOI)
	for _, seg := range segments {
		markerInt := seg[0].(int)
		if markerInt < 0 || markerInt > 0xFF {
			panic("buildJPEG: marker out of byte range")
		}
		payload, _ := seg[1].([]byte)
		length := len(payload) + 2 // include the 2 length bytes
		if length < 0 || length > math.MaxUint16 {
			panic("buildJPEG: segment length exceeds JPEG 16-bit limit")
		}
		b.WriteByte(0xFF)
		b.WriteByte(byte(markerInt))
		b.WriteByte(byte(length >> 8))
		b.WriteByte(byte(length & 0xFF))
		b.Write(payload)
	}
	// A one-component 1x1 frame header, which a scan requires.
	b.Write([]byte{0xFF, jpegSOF0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x00, 0x11, 0x00})
	// Append a minimal SOS + trivial scan data so the parser walks the
	// full structure, then EOI.
	b.WriteByte(0xFF)
	b.WriteByte(jpegSOS)
	// SOS header: length field (2) + component count (1) + component data
	// (2) + Ss Se Ah (3) = 8 byte payload + length = 10 byte segment.
	sosHeader := []byte{0x00, 0x08, 0x01, 0x00, 0x00, 0x00, 0x3F, 0x00}
	b.Write(sosHeader)
	// Minimal scan data with one restart marker and byte-stuffing to
	// exercise the scan-walk logic.
	b.Write([]byte{0x11, 0x22, 0xFF, 0x00, 0x33, 0xFF, 0xD0, 0x44})
	b.WriteByte(0xFF)
	b.WriteByte(jpegEOI)
	return b.Bytes()
}

// --- PNG fixtures ---

// buildPNG assembles a synthetic PNG byte stream with the signature, a list
// of chunks, and a terminating IEND. Each input chunk is (type, data) and
// the helper computes the length and CRC fields.
func buildPNG(chunks [][2]any) []byte {
	var b bytes.Buffer
	b.Write(pngSignature)
	for _, ch := range chunks {
		typ := ch[0].(string)
		data, _ := ch[1].([]byte)
		n := len(data)
		if n < 0 || int64(n) > math.MaxUint32 {
			panic("buildPNG: chunk data length out of uint32 range")
		}
		lenBytes := make([]byte, 4)
		binary.BigEndian.PutUint32(lenBytes, uint32(n))
		b.Write(lenBytes)
		b.WriteString(typ)
		b.Write(data)
		crc := crc32.NewIEEE()
		_, _ = crc.Write([]byte(typ))
		_, _ = crc.Write(data)
		crcBytes := make([]byte, 4)
		binary.BigEndian.PutUint32(crcBytes, crc.Sum32())
		b.Write(crcBytes)
	}
	// Terminating IEND chunk (length 0, type IEND, CRC computed).
	b.Write([]byte{0x00, 0x00, 0x00, 0x00})
	b.WriteString("IEND")
	crc := crc32.NewIEEE()
	_, _ = crc.Write([]byte("IEND"))
	crcBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(crcBytes, crc.Sum32())
	b.Write(crcBytes)
	return b.Bytes()
}

// --- Public API tests ---

func TestStripMetadata_RoutesByContentType(t *testing.T) {
	t.Parallel()
	jpegWithExif := buildJPEG([][2]any{
		{0xE1, []byte("Exif\x00\x00payload")},
	})
	pngWithText := buildPNG([][2]any{
		{"IHDR", []byte("\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00")},
		{"tEXt", []byte("Key\x00Value")},
		{"IDAT", []byte("pixels")},
	})

	tests := []struct {
		name        string
		ct          string
		in          []byte
		wantFormat  string
		wantChanged bool
	}{
		{"jpeg lowercase", "image/jpeg", jpegWithExif, "jpeg", true},
		{"jpeg uppercase", "IMAGE/JPEG", jpegWithExif, "jpeg", true},
		{"jpeg with charset param", "image/jpeg; charset=binary", jpegWithExif, "jpeg", true},
		{"jpg alias", "image/jpg", jpegWithExif, "jpeg", true},
		{"pjpeg alias", "image/pjpeg", jpegWithExif, "jpeg", true},
		{"png", "image/png", pngWithText, "png", true},
		{"apng alias", "image/apng", pngWithText, "png", true},
		{"x-png alias", "image/x-png", pngWithText, "png", true},
		{"gif", "image/gif", plantGIF(t, gifFixture(t)), "gif", true},
		{"webp", "image/webp", plantWebP(t, imageFixture(t, webpAlpha)), "webp", true},
		{"bmp passthrough", "image/bmp", []byte{0x42, 0x4D}, "unknown", false},
		{"empty content type", "", []byte("any bytes"), "unknown", false},
		{"malformed content type", "not;a;valid;type", []byte("any bytes"), "unknown", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, err := StripMetadata(tt.ct, tt.in)
			if err != nil {
				t.Fatalf("StripMetadata(%q): %v", tt.ct, err)
			}
			if res.Format != tt.wantFormat {
				t.Errorf("Format = %q, want %q", res.Format, tt.wantFormat)
			}
			if res.Changed() != tt.wantChanged {
				t.Errorf("Changed() = %v, want %v", res.Changed(), tt.wantChanged)
			}
		})
	}
}

func TestStripMetadata_ErrorsSurface(t *testing.T) {
	t.Parallel()
	// Invalid JPEG (wrong prefix) surfaces an error because the content
	// type claims jpeg and the byte parser rejects the input.
	_, err := StripMetadata("image/jpeg", []byte{0x00, 0x01, 0x02, 0x03})
	if err == nil {
		t.Fatal("expected error for malformed jpeg")
	}
	_, err = StripMetadata("image/png", []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08})
	if err == nil {
		t.Fatal("expected error for malformed png")
	}
}

func TestStripMetadata_SignatureMismatch(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		ct      string
		data    []byte
		want    error
		notWant error
	}{
		{name: "jpeg", ct: "image/jpeg", data: []byte{0x00, 0x01}, want: ErrJPEGSignatureMismatch},
		{name: "png", ct: "image/png", data: []byte{0x00, 0x01}, want: ErrPNGSignatureMismatch},
		// Bytes that DO match the signature but stop short are truncated
		// content, not a mistyped response, so they must not be reported as a
		// mismatch. Without this case the classification branch is only tested
		// on the side that returns the new error.
		{
			name:    "png truncated matching prefix",
			ct:      "image/png",
			data:    append([]byte(nil), pngSignature[:2]...),
			want:    ErrInvalidPNG,
			notWant: ErrPNGSignatureMismatch,
		},
		{
			name:    "jpeg truncated matching prefix",
			ct:      "image/jpeg",
			data:    []byte{0xFF},
			want:    ErrInvalidJPEG,
			notWant: ErrJPEGSignatureMismatch,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := StripMetadata(tt.ct, tt.data)
			if !errors.Is(err, tt.want) {
				t.Fatalf("StripMetadata(%q) error = %v, want %v", tt.ct, err, tt.want)
			}
			if tt.notWant != nil && errors.Is(err, tt.notWant) {
				t.Fatalf("StripMetadata(%q) error = %v, must not be %v: truncated content is not a declared-type mismatch", tt.ct, err, tt.notWant)
			}
		})
	}
}

// TestCanonicalMediaType exercises parameter stripping and case folding.
func TestCanonicalMediaType(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in   string
		want string
	}{
		{"image/jpeg", "image/jpeg"},
		{"IMAGE/JPEG", "image/jpeg"},
		{"image/jpeg; charset=binary", "image/jpeg"},
		{"image/jpeg;charset=binary", "image/jpeg"},
		{"  image/png  ", "image/png"},
		{"", ""},
		{"garbage;;", "garbage"},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got := canonicalMediaType(tt.in)
			if got != tt.want {
				t.Errorf("canonicalMediaType(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func BenchmarkStripJPEG_WithMetadata(b *testing.B) {
	input := buildJPEG([][2]any{
		{int(jpegAPP0), bytes.Repeat([]byte("JFIF"), 128)},
		{0xE1, bytes.Repeat([]byte("EXIF"), 1024)},
		{0xE2, bytes.Repeat([]byte("ICC_"), 2048)},
		{0xED, bytes.Repeat([]byte("IPTC"), 256)},
	})
	b.ResetTimer()
	for b.Loop() {
		_, _ = stripJPEG(input)
	}
}

func BenchmarkStripPNG_WithMetadata(b *testing.B) {
	input := buildPNG([][2]any{
		{"IHDR", []byte("\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00")},
		{"tEXt", bytes.Repeat([]byte{'A'}, 512)},
		{"iTXt", bytes.Repeat([]byte{'B'}, 2048)},
		{"IDAT", bytes.Repeat([]byte{'C'}, 4096)},
	})
	b.ResetTimer()
	for b.Loop() {
		_, _ = stripPNG(input)
	}
}
