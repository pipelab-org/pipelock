// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package media

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
	"testing"
)

const plantedMarker = "PLANTED-MARKER!!"

// webpFile wraps chunks in a RIFF header with a correct size.
func webpFile(chunks ...[]byte) []byte {
	body := append([]byte("WEBP"), bytes.Join(chunks, nil)...)
	return append(binary.LittleEndian.AppendUint32([]byte("RIFF"), uint32(len(body))), body...) //nolint:gosec // small fixture
}

func webpRaw(name string, payload []byte) []byte { return appendWebPChunk(nil, name, payload) }

// webpParts splits a fixture into its top-level chunks.
func webpParts(tb testing.TB, data []byte) []webpChunk {
	tb.Helper()
	var parts []webpChunk
	for rest := data[webpHeaderSize:]; len(rest) > 0; {
		chunk, next, err := nextWebPChunk(rest)
		if err != nil {
			tb.Fatalf("fixture chunk: %v", err)
		}
		parts, rest = append(parts, chunk), next
	}
	return parts
}

func webpPart(tb testing.TB, data []byte, name string) []byte {
	tb.Helper()
	for _, chunk := range webpParts(tb, data) {
		if chunk.name == name {
			return chunk.payload
		}
	}
	tb.Fatalf("fixture has no %q chunk", name)
	return nil
}

// plantWebP inserts marker chunks before, between and after every chunk at both
// nesting levels, sets every reserved bit, and appends trailing bytes.
func plantWebP(tb testing.TB, data []byte) []byte {
	tb.Helper()
	marks := func() []byte {
		var b []byte
		for _, name := range []string{"ICCP", "EXIF", "XMP ", "MARK", "vp8 "} {
			b = append(b, webpRaw(name, []byte(plantedMarker+"x"))...)
			b[len(b)-1] = 'P' // pad byte
		}
		return b
	}
	var chunks [][]byte
	parts := webpParts(tb, data)
	for i, chunk := range parts {
		payload := slices.Clone(chunk.payload)
		switch chunk.name {
		case webpChunkVP8X:
			payload[0] |= ^byte(webpFlagAnimation | webpFlagAlpha)
			copy(payload[1:4], "HID")
		case webpChunkALPH:
			payload[0] |= 0xc0
		case webpChunkANMF:
			payload[15] |= ^byte(webpFrameFlags)
			payload = append(append(payload[:16:16], marks()...), append(payload[16:], marks()...)...)
		}
		if i > 0 {
			chunks = append(chunks, marks())
		}
		chunks = append(chunks, webpRaw(chunk.name, payload))
	}
	chunks = append(chunks, marks())
	return append(webpFile(chunks...), plantedMarker...)
}

func TestStripWebPRemovesPlantedData(t *testing.T) {
	for name, encoded := range map[string]string{
		"lossy": webpLossy, "alpha": webpAlpha, "lossless": webpLossless, "animated": webpAnimated,
	} {
		t.Run(name, func(t *testing.T) {
			clean := imageFixture(t, encoded)
			base, err := StripMetadata("image/webp", clean)
			if err != nil {
				t.Fatalf("clean fixture refused: %v", err)
			}
			if base.Changed() || &base.Data[0] != &clean[0] {
				t.Fatal("clean fixture was rewritten")
			}
			planted := plantWebP(t, clean)
			if !bytes.Contains(planted, []byte(plantedMarker)) {
				t.Fatal("precondition: marker not planted")
			}
			got, err := StripMetadata("image/webp", planted)
			if err != nil {
				t.Fatalf("StripMetadata: %v", err)
			}
			// Equality with the clean file proves every plant went and every
			// drawing byte stayed.
			if !bytes.Equal(got.Data, clean) {
				t.Fatal("stripped file differs from the clean original")
			}
			if !got.Changed() || got.TrailingBytesDropped != len(plantedMarker) || got.BytesRemoved != len(planted)-len(clean) {
				t.Fatalf("accounting = %+v", got)
			}
		})
	}
}

// An uncompressed alpha plane has one byte per pixel; decoders ignore the rest.
func TestStripWebPAlphaPlane(t *testing.T) {
	fixture := imageFixture(t, webpAlpha)
	file := func(alpha string) []byte {
		return webpFile(webpRaw("VP8X", webpPart(t, fixture, "VP8X")), webpRaw("ALPH", []byte(alpha)), webpRaw("VP8 ", webpPart(t, fixture, "VP8 ")))
	}
	plane := string(bytes.Repeat([]byte{0x80}, 24*16))
	got, err := StripMetadata("image/webp", file("\xd4"+plane+plantedMarker))
	if err != nil || !got.Changed() || !bytes.Equal(got.Data, file("\x14"+plane)) {
		t.Fatalf("raw alpha plane not cut to size, err = %v", err)
	}
	for name, alpha := range map[string]string{
		"short plane":           "\x00" + plane[1:],
		"unknown compression":   "\x02" + plane,
		"unknown preprocessing": "\x20" + plane,
	} {
		if _, err := StripMetadata("image/webp", file(alpha)); !errors.Is(err, ErrInvalidWebP) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestStripWebPReportsReservedBitRewrite(t *testing.T) {
	clean := imageFixture(t, webpAlpha)
	dirty := slices.Clone(clean)
	copy(dirty[21:24], "HID") // VP8X reserved bytes
	got, err := StripMetadata("image/webp", dirty)
	if err != nil || !bytes.Equal(got.Data, clean) {
		t.Fatalf("reserved bytes kept, err=%v", err)
	}
	if !got.Changed() {
		t.Fatal("Changed() is false, so callers would forward the original bytes")
	}
}

func TestStripWebPRefusesTruncation(t *testing.T) {
	for _, encoded := range []string{webpLossy, webpAlpha, webpLossless, webpAnimated} {
		data := imageFixture(t, encoded)
		for n := range data {
			if _, err := StripMetadata("image/webp", data[:n]); !errors.Is(err, ErrInvalidWebP) {
				t.Fatalf("prefix %d of %d: err = %v", n, len(data), err)
			}
		}
	}
}

func TestStripWebPRefusesMalformed(t *testing.T) {
	alpha, anim := imageFixture(t, webpAlpha), imageFixture(t, webpAnimated)
	vp8x, alph, vp8 := webpPart(t, alpha, "VP8X"), webpPart(t, alpha, "ALPH"), webpPart(t, alpha, "VP8 ")
	animVP8X, animHead, frame := webpPart(t, anim, "VP8X"), webpPart(t, anim, "ANIM"), webpPart(t, anim, "ANMF")
	vp8l := webpPart(t, imageFixture(t, webpLossless), "VP8L")

	edit := func(b []byte, at int, v ...byte) []byte {
		b = slices.Clone(b)
		copy(b[at:], v)
		return b
	}
	x := webpRaw("VP8X", vp8x)
	image := webpRaw("VP8 ", vp8)
	ax, ah, af := webpRaw("VP8X", animVP8X), webpRaw("ANIM", animHead), webpRaw("ANMF", frame)
	nested := webpRaw("ANMF", append(slices.Clone(frame), af...))
	oversized := webpFile(x, image)
	binary.LittleEndian.PutUint32(oversized[webpHeaderSize+18+4:], 0xffffffff)
	oddRIFF := append(webpFile(image), 0)
	oddRIFF[4]++

	for name, data := range map[string][]byte{
		"no chunks":                     webpFile(),
		"metadata only":                 webpFile(webpRaw("EXIF", []byte(plantedMarker))),
		"header only":                   webpFile(x),
		"chunk size overflow":           oversized,
		"odd RIFF size":                 oddRIFF,
		"RIFF size too small":           edit(webpFile(image), 4, 2, 0, 0, 0),
		"text as VP8":                   webpFile(webpRaw("VP8 ", []byte(plantedMarker))),
		"text as VP8L":                  webpFile(webpRaw("VP8L", []byte(plantedMarker))),
		"VP8 partition overrun":         webpFile(webpRaw("VP8 ", edit(vp8, 0, vp8[0]|0xe0, 0xff, 0xff))),
		"VP8 interframe":                webpFile(webpRaw("VP8 ", edit(vp8, 0, vp8[0]|1))),
		"two bitstreams":                webpFile(image, image),
		"two bitstreams, extended":      webpFile(x, image, image),
		"two alpha planes":              webpFile(x, webpRaw("ALPH", alph), webpRaw("ALPH", alph), image),
		"alpha after image":             webpFile(x, image, webpRaw("ALPH", alph)),
		"alpha without its flag":        webpFile(webpRaw("VP8X", edit(vp8x, 0, 0)), webpRaw("ALPH", alph), image),
		"frame alpha without its flag":  webpFile(webpRaw("VP8X", edit(animVP8X, 0, webpFlagAnimation)), ah, webpRaw("ANMF", append(edit(frame[:16], 6, vp8x[4:10]...), slices.Concat(webpRaw("ALPH", alph), image)...))),
		"alpha without VP8X":            webpFile(webpRaw("ALPH", alph), image),
		"empty alpha":                   webpFile(x, webpRaw("ALPH", nil), image),
		"VP8X not first":                webpFile(image, x),
		"two VP8X":                      webpFile(x, x, image),
		"short VP8X":                    webpFile(webpRaw("VP8X", vp8x[:8]), image),
		"canvas too large":              webpFile(webpRaw("VP8X", edit(animVP8X, 4, 255, 255, 255, 255, 255, 255)), ah, af),
		"canvas mismatch":               webpFile(webpRaw("VP8X", edit(vp8x, 4, 99)), image),
		"frame in still image":          webpFile(x, af, image),
		"animation without frames":      webpFile(ax, ah),
		"animation without ANIM":        webpFile(ax, af),
		"ANIM after frame":              webpFile(ax, ah, af, ah),
		"short ANIM":                    webpFile(ax, webpRaw("ANIM", animHead[:4]), af),
		"still image beside animation":  webpFile(ax, ah, af, image),
		"nested frame":                  webpFile(ax, ah, nested),
		"short frame":                   webpFile(ax, ah, webpRaw("ANMF", frame[:15])),
		"frame without image":           webpFile(ax, ah, webpRaw("ANMF", frame[:16])),
		"frame outside canvas":          webpFile(ax, ah, webpRaw("ANMF", edit(frame, 0, 200))),
		"frame size mismatch":           webpFile(ax, ah, webpRaw("ANMF", edit(frame, 6, 3))),
		"truncated chunk after picture": webpFile(x, image, []byte("EXIF")),
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := StripMetadata("image/webp", data); !errors.Is(err, ErrInvalidWebP) || IsSignatureMismatch(err) {
				t.Fatalf("got %+v, err = %v; want ErrInvalidWebP", got, err)
			}
		})
	}

	t.Run("ignored alpha beside lossless is dropped", func(t *testing.T) {
		got, err := StripMetadata("image/webp", webpFile(x, webpRaw("ALPH", []byte(plantedMarker)), webpRaw("VP8L", vp8l)))
		if err != nil || bytes.Contains(got.Data, []byte(plantedMarker)) {
			t.Fatalf("alpha kept, err = %v", err)
		}
	})
	t.Run("other format", func(t *testing.T) {
		for _, data := range [][]byte{[]byte("<html>"), []byte("GIF89a\x01\x00\x01\x00\x00\x00\x00\x3b"), []byte("RIFF\x04\x00\x00\x00WAVE")} {
			if _, err := StripMetadata("image/webp", data); !IsSignatureMismatch(err) {
				t.Fatalf("%q: err = %v, want signature mismatch", data, err)
			}
		}
	})
}

func FuzzStripWebP(f *testing.F) {
	for _, encoded := range []string{webpLossy, webpAlpha, webpLossless, webpAnimated} {
		data := imageFixture(f, encoded)
		f.Add(data)
		f.Add(plantWebP(f, data))
	}
	f.Fuzz(func(t *testing.T, data []byte) { checkStripInvariants(t, "image/webp", data) })
}

// checkStripInvariants holds for any input: no growth, and the output of a
// successful strip is already clean, so nothing removable was left behind.
func checkStripInvariants(t *testing.T, mediaType string, data []byte) {
	t.Helper()
	original := slices.Clone(data)
	got, err := StripMetadata(mediaType, data)
	if !bytes.Equal(data, original) {
		t.Fatal("input was modified")
	}
	if err != nil {
		return
	}
	if len(got.Data) > len(data) || got.BytesRemoved != len(data)-len(got.Data) || got.Changed() == bytes.Equal(got.Data, data) {
		t.Fatalf("bad accounting: %d in, %d out, %+v", len(data), len(got.Data), got)
	}
	again, err := StripMetadata(mediaType, got.Data)
	if err != nil || again.Changed() {
		t.Fatalf("output is not clean: err = %v", err)
	}
}
