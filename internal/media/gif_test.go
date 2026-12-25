// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package media

import (
	"bytes"
	"errors"
	"image"
	"image/color"
	"image/gif"
	"reflect"
	"slices"
	"testing"
)

// gifFixture encodes three frames with per-frame delays, disposal, offsets,
// transparency, and local color tables.
func gifFixture(tb testing.TB) []byte {
	tb.Helper()
	anim := gif.GIF{LoopCount: 3, Config: image.Config{Width: 24, Height: 16}}
	for i := range 3 {
		pal := color.Palette{color.Transparent, color.RGBA{R: []uint8{0, 90, 180}[i], A: 255}, color.White, color.Black}
		frame := image.NewPaletted(image.Rect(i, i, 24-i, 16-i), pal)
		for p := range frame.Pix {
			frame.Pix[p] = uint8((p*7 + i) % 4)
		}
		anim.Image = append(anim.Image, frame)
		anim.Delay = append(anim.Delay, 5+i)
		anim.Disposal = append(anim.Disposal, []byte{gif.DisposalNone, gif.DisposalBackground, gif.DisposalPrevious}[i])
	}
	var buf bytes.Buffer
	if err := gif.EncodeAll(&buf, &anim); err != nil {
		tb.Fatalf("encode: %v", err)
	}
	return buf.Bytes()
}

func gifExt(label byte, blocks ...string) []byte {
	b := []byte{gifExtension, label}
	for _, block := range blocks {
		b = append(append(b, byte(len(block))), block...) //nolint:gosec // short fixture
	}
	return append(b, 0)
}

// gifXMP stores its packet unframed, followed by the resynchronizing trailer.
func gifXMP() []byte {
	b := append(gifExt(gifApplication, "XMP DataXMP")[:14], "<x>"+plantedMarker+"</x>\x01"...)
	for v := 0xff; v >= 0; v-- {
		b = append(b, byte(v))
	}
	return append(b, 0)
}

// gifBlocks splits a GIF after its header into whole blocks, trailer last.
func gifBlocks(tb testing.TB, data []byte) (header []byte, blocks [][]byte) {
	tb.Helper()
	i := gifHeaderSize + gifColorTableSize(data[10])
	header = data[:i]
	for data[i] != gifTrailer {
		start := i + 2
		if data[i] == gifImageDescriptor {
			start = i + gifDescriptorSize + gifColorTableSize(data[i+9]) + 1
		}
		end, err := skipGIFSubBlocks(data, start)
		if err != nil {
			tb.Fatal(err)
		}
		blocks, i = append(blocks, data[i:end]), end
	}
	return header, append(blocks, data[i:])
}

func plantGIF(tb testing.TB, data []byte) []byte {
	tb.Helper()
	marks := slices.Concat(
		gifExt(0xfe, plantedMarker, plantedMarker),
		gifExt(0x01, "\x00\x00\x00\x00\x10\x00\x10\x00\x08\x08\x01\x00", plantedMarker),
		gifExt(gifApplication, "ICCRGBG1012", plantedMarker),
		gifXMP(),
		gifExt(0x42, plantedMarker),
	)
	header, blocks := gifBlocks(tb, data)
	out := slices.Clone(header)
	for _, block := range blocks {
		block = slices.Clone(block)
		switch {
		case block[0] == gifExtension && block[1] == gifGraphicControl:
			block[3] |= gifControlReserved
		case block[0] == gifExtension && block[1] == gifApplication:
			block = append(block[:len(block)-1], append([]byte{byte(len(plantedMarker))}, plantedMarker+"\x00"...)...)
			block = append(block, gifExt(gifApplication, "NETSCAPE2.0", "\x01HI")...)
		case block[0] == gifImageDescriptor:
			block[9] |= gifDescriptorReserved
		}
		out = append(append(out, marks...), block...)
	}
	return append(out, plantedMarker...)
}

func TestStripGIFRemovesPlantedDataAndKeepsAnimation(t *testing.T) {
	clean := gifFixture(t)
	base, err := StripMetadata("image/gif", clean)
	if err != nil {
		t.Fatalf("clean fixture refused: %v", err)
	}
	if base.Changed() || &base.Data[0] != &clean[0] {
		t.Fatal("clean fixture was rewritten")
	}
	planted := plantGIF(t, clean)
	got, err := StripMetadata("image/gif", planted)
	if err != nil {
		t.Fatalf("StripMetadata: %v", err)
	}
	if !bytes.Equal(got.Data, clean) {
		t.Fatal("stripped file differs from the clean original")
	}
	if !got.Changed() || got.TrailingBytesDropped != len(plantedMarker) || got.BytesRemoved != len(planted)-len(clean) {
		t.Fatalf("accounting = %+v", got)
	}
	want, err := gif.DecodeAll(bytes.NewReader(clean))
	if err != nil {
		t.Fatal(err)
	}
	have, err := gif.DecodeAll(bytes.NewReader(got.Data))
	if err != nil {
		t.Fatalf("output does not decode: %v", err)
	}
	if len(have.Image) != 3 || !reflect.DeepEqual(have, want) {
		t.Fatal("frames, timing, disposal or loop count changed")
	}
}

func TestStripGIFKeepsLatestGraphicControl(t *testing.T) {
	header, blocks := gifBlocks(t, gifFixture(t))
	img := blocks[slices.IndexFunc(blocks, func(b []byte) bool { return b[0] == gifImageDescriptor })]
	first, last := gifExt(gifGraphicControl, "\x00\x01\x00\x00"), gifExt(gifGraphicControl, "\x00\x09\x00\x00")
	got, err := StripMetadata("image/gif", slices.Concat(header, first, last, gifExt(0xfe, plantedMarker), img, first, []byte{gifTrailer}))
	if err != nil {
		t.Fatal(err)
	}
	if want := slices.Concat(header, last, img, []byte{gifTrailer}); !bytes.Equal(got.Data, want) || got.SegmentsRemoved != 3 {
		t.Fatalf("removed %d segments, output equal = %v", got.SegmentsRemoved, bytes.Equal(got.Data, want))
	}
}

func TestStripGIFRefusesTruncation(t *testing.T) {
	data := gifFixture(t)
	for n := range data {
		if _, err := StripMetadata("image/gif", data[:n]); !errors.Is(err, ErrInvalidGIF) {
			t.Fatalf("prefix %d of %d: err = %v", n, len(data), err)
		}
	}
}

func TestStripGIFRefusesMalformed(t *testing.T) {
	header, blocks := gifBlocks(t, gifFixture(t))
	img := slices.Clone(blocks[slices.IndexFunc(blocks, func(b []byte) bool { return b[0] == gifImageDescriptor })])
	end := []byte{gifTrailer}
	badCode := slices.Clone(img)
	badCode[gifDescriptorSize+gifColorTableSize(img[9])] = 13

	for name, data := range map[string][]byte{
		"no image":             slices.Concat(header, end),
		"text between blocks":  slices.Concat(header, []byte(plantedMarker), img, end),
		"bad LZW code size":    slices.Concat(header, badCode, end),
		"short control":        slices.Concat(header, gifExt(gifGraphicControl, "\x00\x00"), img, end),
		"long control":         slices.Concat(header, gifExt(gifGraphicControl, "\x00\x00\x00\x00", "x"), img, end),
		"unterminated comment": slices.Concat(header, img, []byte{gifExtension, 0xfe, 200}, []byte(plantedMarker), end),
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := StripMetadata("image/gif", data); !errors.Is(err, ErrInvalidGIF) || IsSignatureMismatch(err) {
				t.Fatalf("got %+v, err = %v; want ErrInvalidGIF", got, err)
			}
		})
	}
	for _, data := range [][]byte{[]byte("<html>"), []byte("GIF88a\x01\x00\x01\x00\x00\x00\x00\x3b")} {
		if _, err := StripMetadata("image/gif", data); !IsSignatureMismatch(err) {
			t.Fatalf("%q: err = %v, want signature mismatch", data, err)
		}
	}
}

func FuzzStripGIF(f *testing.F) {
	data := gifFixture(f)
	f.Add(data)
	f.Add(plantGIF(f, data))
	f.Fuzz(func(t *testing.T, data []byte) { checkStripInvariants(t, "image/gif", data) })
}
