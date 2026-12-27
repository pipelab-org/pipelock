// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package media

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"image"
	"image/color"
	"image/png"
	"reflect"
	"slices"
	"testing"
)

type pngPart struct{ name, payload string }

func pngFile(parts ...pngPart) []byte {
	out := slices.Clone(pngSignature)
	for _, part := range parts {
		out = appendPNGChunk(out, part.name, []byte(part.payload))
	}
	return out
}

func pngParts(data []byte) []pngPart {
	var parts []pngPart
	for rest := data[len(pngSignature):]; len(rest) >= pngChunkOverhead; {
		n := int(binary.BigEndian.Uint32(rest))
		parts = append(parts, pngPart{string(rest[4:8]), string(rest[8 : 8+n])})
		rest = rest[pngChunkOverhead+n:]
	}
	return parts
}

func u32(values ...uint32) string {
	var b []byte
	for _, v := range values {
		b = binary.BigEndian.AppendUint32(b, v)
	}
	return string(b)
}

func pngHeader(depth, colorType byte) pngPart {
	return pngPart{"IHDR", u32(24, 16) + string([]byte{depth, colorType, 0, 0, 0})}
}

func pngFixtures(tb testing.TB) map[string][]byte {
	tb.Helper()
	encode := func(img image.Image) []byte {
		var b bytes.Buffer
		if err := png.Encode(&b, img); err != nil {
			tb.Fatal(err)
		}
		return b.Bytes()
	}
	box := image.Rect(0, 0, 24, 16)
	deep, grey, grey16 := image.NewNRGBA64(box), image.NewGray(box), image.NewGray16(box)
	indexed := image.NewPaletted(box, color.Palette{color.NRGBA{R: 9, A: 40}, color.White, color.NRGBA{B: 200, A: 255}})
	for i := range deep.Pix {
		deep.Pix[i] = uint8(i * 3)
	}
	for i := range grey.Pix {
		grey.Pix[i], grey16.Pix[2*i], indexed.Pix[i] = uint8(i), uint8(i), uint8(i%3)
	}
	return map[string][]byte{
		"truecolor alpha":          encode(testImage()),
		"16 bit":                   encode(deep),
		"grey":                     encode(grey),
		"grey 16":                  encode(grey16),
		"indexed":                  encode(indexed),
		"interlaced":               imageFixture(tb, pngInterlaced),
		"animated":                 apngFixture(tb, true),
		"animated, separate still": apngFixture(tb, false),
	}
}

// apngFixture builds a three-frame animation from encoded stills. The still
// image is either the first frame or outside the animation.
func apngFixture(tb testing.TB, stillIsFrame bool) []byte {
	tb.Helper()
	still := pngParts(encodePNG(tb, testImage()))
	header, pixels := still[0], still[1].payload
	control := func(sequence, width, height, x, y uint32, ops string) pngPart {
		return pngPart{"fcTL", u32(sequence, width, height, x, y) + "\x00\x05\x00\x64" + ops}
	}
	small := pngParts(encodePNG(tb, testImage().SubImage(image.Rect(4, 4, 12, 10))))[1].payload
	parts := []pngPart{header, {"acTL", u32(3, 7)}}
	sequence := uint32(0)
	add := func(part pngPart) {
		parts = append(parts, part)
		sequence++
	}
	if stillIsFrame {
		add(control(sequence, 24, 16, 0, 0, "\x00\x00"))
		parts = append(parts, pngPart{pngIDAT, pixels})
	} else {
		parts = append(parts, pngPart{pngIDAT, pixels})
		add(control(sequence, 24, 16, 0, 0, "\x02\x00"))
		add(pngPart{"fdAT", u32(sequence) + pixels})
	}
	for range 2 {
		add(control(sequence, 8, 6, 4, 4, "\x01\x01"))
		add(pngPart{"fdAT", u32(sequence) + small[:20]})
		add(pngPart{"fdAT", u32(sequence) + small[20:]})
	}
	return pngFile(append(parts, pngPart{name: pngIEND})...)
}

func encodePNG(tb testing.TB, img image.Image) []byte {
	tb.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		tb.Fatal(err)
	}
	return b.Bytes()
}

// plantPNG puts marker text in every droppable chunk at every boundary that
// may hold one, and after IEND. Chunks that are kept only for their numbers get
// text of the right length.
func plantPNG(data []byte) []byte {
	text := []pngPart{{name: "caBX", payload: plantedMarker}, {name: "teXt", payload: plantedMarker}}
	for _, name := range []string{"tEXt", "zTXt", "iTXt", "eXIf", "iCCP", "sPLT", "hIST", "tIME", "mDCV", "prVt", "zxIf", "gAMA", "cHRM", "sRGB", "cICP", "cLLI", "sBIT", "bKGD", "pHYs"} {
		text = append(text, pngPart{name, plantedMarker})
	}
	text = append(text,
		pngPart{"gAMA", "TEXT"}, pngPart{"cHRM", plantedMarker + plantedMarker}, pngPart{"sRGB", "T"}, pngPart{"cICP", "TEXT"},
		pngPart{"cLLI", "TEXTTEXT"}, pngPart{"mDCV", plantedMarker + "TEXTTEXT"}, pngPart{"pHYs", "TEXTTEXT\x01"},
		pngPart{"sBIT", "T"}, pngPart{"sBIT", "TE"}, pngPart{"sBIT", "TEX"}, pngPart{"sBIT", "TEXT"},
		pngPart{"bKGD", "T"}, pngPart{"bKGD", "TE"}, pngPart{"bKGD", "TEXTTE"},
	)
	parts := pngParts(data)
	var out []pngPart
	for i, part := range parts {
		consecutive := part.name == pngIDAT && parts[i-1].name == pngIDAT
		if i > 0 && !consecutive {
			out = append(out, text...)
		}
		if part.name == pngIEND {
			part.payload = plantedMarker
		}
		out = append(out, part)
	}
	return append(pngFile(out...), plantedMarker...)
}

func decodePNG(tb testing.TB, data []byte) image.Image {
	tb.Helper()
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		tb.Fatalf("decode: %v", err)
	}
	return img
}

func TestStripPNGKeepsOnlyWhatDrawingNeeds(t *testing.T) {
	for name, original := range pngFixtures(t) {
		t.Run(name, func(t *testing.T) {
			clean, err := StripMetadata("image/png", original)
			if err != nil {
				t.Fatalf("fixture refused: %v", err)
			}
			if !reflect.DeepEqual(decodePNG(t, clean.Data), decodePNG(t, original)) {
				t.Fatal("pixels changed")
			}
			planted := plantPNG(original)
			got, err := StripMetadata("image/png", planted)
			if err != nil {
				t.Fatalf("StripMetadata: %v", err)
			}
			if !bytes.Equal(got.Data, clean.Data) {
				t.Fatalf("planted data left: %v", pngNames(got.Data))
			}
			if !got.Changed() || got.TrailingBytesDropped != len(plantedMarker) || got.BytesRemoved != len(planted)-len(got.Data) {
				t.Fatalf("accounting: removed %d, trailing %d", got.BytesRemoved, got.TrailingBytesDropped)
			}
		})
	}
}

func pngNames(data []byte) []string {
	var names []string
	for _, part := range pngParts(data) {
		names = append(names, part.name)
	}
	return names
}

func TestStripPNGAnimationSurvives(t *testing.T) {
	for _, stillIsFrame := range []bool{true, false} {
		data := apngFixture(t, stillIsFrame)
		got, err := StripMetadata("image/png", data)
		if err != nil || got.Changed() {
			t.Fatalf("still first = %v: animation changed, err = %v", stillIsFrame, err)
		}
	}
}

// Numeric chunks stay only while every field is in range, and in the place
// where decoders read them.
func TestStripPNGNumericChunks(t *testing.T) {
	body := []pngPart{{pngIDAT, "pixels"}, {name: pngIEND}}
	sRGBChroma := u32(31270, 32900, 64000, 33000, 30000, 60000, 15000, 6000)
	for _, tc := range []struct {
		name   string
		header pngPart
		chunk  pngPart
		keep   bool
	}{
		{"gamma", pngHeader(8, 2), pngPart{"gAMA", u32(45455)}, true},
		{"gamma zero", pngHeader(8, 2), pngPart{"gAMA", u32(0)}, false},
		{"gamma high", pngHeader(8, 2), pngPart{"gAMA", u32(pngMaxGamma + 1)}, false},
		{"gamma long", pngHeader(8, 2), pngPart{"gAMA", u32(45455, 1)}, false},
		{"chromaticity", pngHeader(8, 2), pngPart{"cHRM", sRGBChroma}, true},
		{"chromaticity high", pngHeader(8, 2), pngPart{"cHRM", sRGBChroma[:28] + u32(pngMaxChroma+1)}, false},
		{"intent", pngHeader(8, 2), pngPart{"sRGB", "\x03"}, true},
		{"intent high", pngHeader(8, 2), pngPart{"sRGB", "\x04"}, false},
		{"code points", pngHeader(8, 2), pngPart{"cICP", "\x0c\x0d\x00\x01"}, true},
		{"code points matrix", pngHeader(8, 2), pngPart{"cICP", "\x0c\x0d\x01\x01"}, false},
		{"code points primaries", pngHeader(8, 2), pngPart{"cICP", "\x20\x0d\x00\x01"}, false},
		{"code points transfer", pngHeader(8, 2), pngPart{"cICP", "\x0c\x20\x00\x01"}, false},
		{"code points range", pngHeader(8, 2), pngPart{"cICP", "\x0c\x0d\x00\x02"}, false},
		{"light level", pngHeader(8, 2), pngPart{"cLLI", u32(10_000_000, 2_500_000)}, true},
		{"light level high", pngHeader(8, 2), pngPart{"cLLI", u32(10_000_000, pngMaxLight+1)}, false},
		{"mastering display", pngHeader(8, 2), pngPart{"mDCV", string(make([]byte, 24))}, false},
		{"significant bits", pngHeader(8, 6), pngPart{"sBIT", "\x05\x06\x05\x01"}, true},
		{"significant bits grey alpha", pngHeader(16, 4), pngPart{"sBIT", "\x0c\x0c"}, true},
		{"significant bits zero", pngHeader(8, 0), pngPart{"sBIT", "\x00"}, false},
		{"significant bits high", pngHeader(8, 0), pngPart{"sBIT", "\x09"}, false},
		{"significant bits channels", pngHeader(8, 2), pngPart{"sBIT", "\x05"}, false},
		{"density", pngHeader(8, 2), pngPart{"pHYs", u32(2835, 2835) + "\x01"}, true},
		{"density high", pngHeader(8, 2), pngPart{"pHYs", u32(2835, pngMaxDensity+1) + "\x01"}, false},
		{"density unit", pngHeader(8, 2), pngPart{"pHYs", u32(2835, 2835) + "\x02"}, false},
		{"background grey", pngHeader(4, 0), pngPart{"bKGD", "\x00\x0f"}, true},
		{"background grey high", pngHeader(4, 0), pngPart{"bKGD", "\x00\x10"}, false},
		{"background color", pngHeader(8, 6), pngPart{"bKGD", "\x00a\x00b\x00c"}, true},
		{"background 16 bit", pngHeader(16, 2), pngPart{"bKGD", "abcdef"}, false},
		{"palette of truecolor", pngHeader(8, 2), pngPart{"PLTE", "abcdef"}, false},
		{"frame control without animation", pngHeader(8, 2), pngPart{"fcTL", plantedMarker}, false},
		{"frame data without animation", pngHeader(8, 2), pngPart{"fdAT", plantedMarker}, false},
		{"transparency beside alpha", pngHeader(8, 6), pngPart{"tRNS", "abcdef"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := StripMetadata("image/png", pngFile(append([]pngPart{tc.header, tc.chunk}, body...)...))
			if err != nil {
				t.Fatal(err)
			}
			if kept := slices.Contains(pngNames(got.Data), tc.chunk.name); kept != tc.keep || got.Changed() == tc.keep {
				t.Fatalf("kept = %v, changed = %v, want kept %v", kept, got.Changed(), tc.keep)
			}
			late, err := StripMetadata("image/png", pngFile(tc.header, body[0], tc.chunk, body[1]))
			if err != nil || slices.Contains(pngNames(late.Data), tc.chunk.name) {
				t.Fatalf("kept after the image data, err = %v", err)
			}
		})
	}

	palette := pngPart{"PLTE", "abcdefghi"}
	for name, tc := range map[string]struct{ in, want []pngPart }{
		"repeated":                      {[]pngPart{pngHeader(8, 2), {"gAMA", u32(1)}, {"gAMA", u32(2)}}, []pngPart{pngHeader(8, 2), {"gAMA", u32(1)}}},
		"color after palette":           {[]pngPart{pngHeader(8, 3), palette, {"gAMA", u32(1)}, {"bKGD", "\x02"}}, []pngPart{pngHeader(8, 3), palette, {"bKGD", "\x02"}}},
		"color after suggested palette": {[]pngPart{pngHeader(8, 2), palette, {"gAMA", u32(1)}}, []pngPart{pngHeader(8, 2)}},
		"background outside palette":    {[]pngPart{pngHeader(8, 3), palette, {"bKGD", "\x03"}}, []pngPart{pngHeader(8, 3), palette}},
		"unreachable palette entries":   {[]pngPart{pngHeader(1, 3), palette, {"tRNS", "xyz"}}, []pngPart{pngHeader(1, 3), {"PLTE", "abcdef"}, {"tRNS", "xy"}}},
		"transparency above depth":      {[]pngPart{pngHeader(8, 2), {"tRNS", "aabbcc"}}, []pngPart{pngHeader(8, 2), {"tRNS", "\x00a\x00b\x00c"}}},
		"endless loop count":            {[]pngPart{pngHeader(8, 2), {"acTL", u32(1) + "TEXT"}, {"fcTL", u32(0, 24, 16, 0, 0, 0) + "\x00\x00"}}, []pngPart{pngHeader(8, 2), {"acTL", u32(1, 0)}, {"fcTL", u32(0, 24, 16, 0, 0, 0) + "\x00\x00"}}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := StripMetadata("image/png", pngFile(append(tc.in, body...)...))
			if err != nil || !got.Changed() {
				t.Fatalf("changed = %v, err = %v", got != nil && got.Changed(), err)
			}
			if want := pngFile(append(tc.want, body...)...); !bytes.Equal(got.Data, want) {
				t.Fatalf("got %q\nwant %q", got.Data, want)
			}
		})
	}
}

func TestStripPNGChecksums(t *testing.T) {
	flip := func(name string) []byte {
		data := pngFile(pngHeader(8, 2), pngPart{"gAMA", u32(45455)}, pngPart{"tRNS", "\x00a\x00b\x00c"}, pngPart{pngIDAT, "pixels"}, pngPart{name: pngIEND})
		at := bytes.Index(data, []byte(name)) + 4 + map[string]int{"IHDR": 13, "gAMA": 4, "tRNS": 6, pngIDAT: 6, pngIEND: 0}[name]
		data[at] ^= 1
		return data
	}
	got, err := StripMetadata("image/png", flip("gAMA"))
	if err != nil || slices.Contains(pngNames(got.Data), "gAMA") {
		t.Fatalf("damaged optional chunk kept, err = %v", err)
	}
	// A damaged optional chunk is dropped, and must not hide a bad chunk order.
	damaged := func(parts ...pngPart) []byte {
		data := pngFile(parts...)
		data[bytes.Index(data, []byte("teXt"))+4] ^= 1
		return data
	}
	text := pngPart{"teXt", plantedMarker}
	for name, data := range map[string][]byte{
		"before the header":     damaged(text, pngHeader(8, 2), pngPart{pngIDAT, "pixels"}, pngPart{name: pngIEND}),
		"instead of the header": damaged(text, pngPart{pngIDAT, "pixels"}, pngPart{name: pngIEND}),
		"between image data":    damaged(pngHeader(8, 2), pngPart{pngIDAT, "pix"}, text, pngPart{pngIDAT, "els"}, pngPart{name: pngIEND}),
	} {
		if _, err := StripMetadata("image/png", data); !errors.Is(err, ErrInvalidPNG) {
			t.Errorf("damaged chunk %s: err = %v", name, err)
		}
	}
	for _, name := range []string{"IHDR", "tRNS", pngIDAT, pngIEND} {
		if _, err := StripMetadata("image/png", flip(name)); !errors.Is(err, ErrInvalidPNG) {
			t.Errorf("damaged %s: err = %v", name, err)
		}
	}
}

func TestStripPNGRefusesTruncation(t *testing.T) {
	for name, data := range pngFixtures(t) {
		for n := range data {
			if _, err := StripMetadata("image/png", data[:n]); !errors.Is(err, ErrInvalidPNG) {
				t.Fatalf("%s: prefix %d of %d: err = %v", name, n, len(data), err)
			}
		}
	}
}

func TestStripPNGRefusesMalformed(t *testing.T) {
	header, data, end := pngHeader(8, 2), pngPart{pngIDAT, "pixels"}, pngPart{name: pngIEND}
	indexed, palette := pngHeader(8, 3), pngPart{"PLTE", "abcdef"}
	acTL := func(frames uint32) pngPart { return pngPart{"acTL", u32(frames, 0)} }
	fcTL := func(sequence, width, height, x uint32, ops string) pngPart {
		return pngPart{"fcTL", u32(sequence, width, height, x, 0, 0) + ops}
	}
	fdAT := func(sequence uint32) pngPart { return pngPart{"fdAT", u32(sequence) + "pixels"} }
	first := fcTL(0, 24, 16, 0, "\x00\x00")
	badHeader := func(at int, v byte) pngPart {
		p := []byte(header.payload)
		p[at] = v
		return pngPart{"IHDR", string(p)}
	}
	if _, err := StripMetadata("image/png", pngFile(header, acTL(2), first, data, fcTL(1, 24, 16, 0, "\x02\x01"), fdAT(2), end)); err != nil {
		t.Fatalf("positive control refused: %v", err)
	}
	overrun := pngFile(header, data, end)
	binary.BigEndian.PutUint32(overrun[33:], 1<<20)
	huge := pngFile(header, data, end)
	binary.BigEndian.PutUint32(huge[33:], 1<<31)

	for name, file := range map[string][]byte{
		"unknown critical chunk":       pngFile(header, pngPart{"TEXT", plantedMarker}, data, end),
		"private critical chunk":       pngFile(header, pngPart{"TeXT", plantedMarker}, data, end),
		"text as chunk type":           pngFile(header, pngPart{"a b!", plantedMarker}, data, end),
		"no header":                    pngFile(data, end),
		"text before header":           pngFile(pngPart{"tEXt", plantedMarker}, header, data, end),
		"two headers":                  pngFile(header, header, data, end),
		"long header":                  pngFile(pngPart{"IHDR", header.payload + plantedMarker}, data, end),
		"zero width":                   pngFile(pngPart{"IHDR", u32(0) + header.payload[4:]}, data, end),
		"bad depth":                    pngFile(badHeader(8, 3), data, end),
		"bad color type":               pngFile(badHeader(9, 5), data, end),
		"bad compression":              pngFile(badHeader(10, 1), data, end),
		"bad filter":                   pngFile(badHeader(11, 1), data, end),
		"bad interlace":                pngFile(badHeader(12, 2), data, end),
		"no image data":                pngFile(header, end),
		"split image data":             pngFile(header, data, pngPart{"tEXt", plantedMarker}, data, end),
		"indexed without palette":      pngFile(indexed, data, end),
		"empty palette":                pngFile(indexed, pngPart{name: "PLTE"}, data, end),
		"uneven palette":               pngFile(indexed, pngPart{"PLTE", "abcd"}, data, end),
		"long palette":                 pngFile(indexed, pngPart{"PLTE", string(make([]byte, 771))}, data, end),
		"two palettes":                 pngFile(indexed, palette, palette, data, end),
		"transparency size":            pngFile(header, pngPart{"tRNS", plantedMarker}, data, end),
		"transparency grey size":       pngFile(pngHeader(8, 0), pngPart{"tRNS", "abc"}, data, end),
		"transparency before palette":  pngFile(indexed, pngPart{"tRNS", "a"}, palette, data, end),
		"transparency too long":        pngFile(indexed, palette, pngPart{"tRNS", string(make([]byte, 257))}, data, end),
		"two transparencies":           pngFile(header, pngPart{"tRNS", "aabbcc"}, pngPart{"tRNS", "aabbcc"}, data, end),
		"transparency after data":      pngFile(header, data, pngPart{"tRNS", "aabbcc"}, end),
		"long animation control":       pngFile(header, pngPart{"acTL", u32(1, 0) + plantedMarker}, first, data, end),
		"two animation controls":       pngFile(header, acTL(1), acTL(1), first, data, end),
		"no frames":                    pngFile(header, acTL(0), data, end),
		"fewer frames than promised":   pngFile(header, acTL(2), first, data, end),
		"more frames than promised":    pngFile(header, acTL(1), first, data, fcTL(1, 1, 1, 0, "\x00\x00"), fdAT(2), end),
		"frame without data":           pngFile(header, acTL(2), first, data, fcTL(1, 1, 1, 0, "\x00\x00"), end),
		"two controls for a frame":     pngFile(header, acTL(3), first, data, fcTL(1, 1, 1, 0, "\x00\x00"), fcTL(2, 1, 1, 0, "\x00\x00"), fdAT(3), end),
		"frame out of sequence":        pngFile(header, acTL(2), first, data, fcTL(2, 1, 1, 0, "\x00\x00"), fdAT(3), end),
		"frame data out of sequence":   pngFile(header, acTL(2), first, data, fcTL(1, 1, 1, 0, "\x00\x00"), fdAT(9), end),
		"frame data before still":      pngFile(header, acTL(1), first, fdAT(1), data, end),
		"frame data beside the still":  pngFile(header, acTL(1), first, data, fdAT(1), end),
		"frame data without control":   pngFile(header, acTL(1), data, fdAT(0), end),
		"short frame data":             pngFile(header, acTL(1), first, data, pngPart{"fdAT", "abc"}, end),
		"long frame control":           pngFile(header, acTL(1), pngPart{"fcTL", first.payload + plantedMarker}, data, end),
		"first frame smaller":          pngFile(header, acTL(1), fcTL(0, 1, 1, 0, "\x00\x00"), data, end),
		"frame outside canvas":         pngFile(header, acTL(2), first, data, fcTL(1, 24, 16, 1, "\x00\x00"), fdAT(2), end),
		"frame with no size":           pngFile(header, acTL(2), first, data, fcTL(1, 0, 1, 0, "\x00\x00"), fdAT(2), end),
		"frame disposal":               pngFile(header, acTL(1), fcTL(0, 24, 16, 0, "\x03\x00"), data, end),
		"frame blending":               pngFile(header, acTL(1), fcTL(0, 24, 16, 0, "\x00\x02"), data, end),
		"chunk overrun":                overrun,
		"chunk length above the limit": huge,
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := StripMetadata("image/png", file); !errors.Is(err, ErrInvalidPNG) || IsSignatureMismatch(err) {
				t.Fatalf("got %+v, err = %v; want ErrInvalidPNG", got, err)
			}
		})
	}
}

func FuzzStripPNG(f *testing.F) {
	for _, data := range pngFixtures(f) {
		f.Add(data)
		f.Add(plantPNG(data))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		checkStripInvariants(t, "image/png", data)
		checkStripInvariants(t, "image/png", repairPNGChecksums(data))
	})
}

// repairPNGChecksums lets edited chunks reach the checks behind the checksum.
func repairPNGChecksums(data []byte) []byte {
	out := slices.Clone(data)
	for i := len(pngSignature); i+pngChunkOverhead <= len(out); {
		size := int64(binary.BigEndian.Uint32(out[i:]))
		if size > int64(len(out)-i-pngChunkOverhead) {
			break
		}
		end := i + 8 + int(size)
		binary.BigEndian.PutUint32(out[end:], crc32.ChecksumIEEE(out[i+4:end]))
		i = end + 4
	}
	return out
}
