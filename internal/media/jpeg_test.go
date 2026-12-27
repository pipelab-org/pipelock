// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package media

import (
	"bytes"
	"encoding/binary"
	"errors"
	"image"
	"image/color"
	"image/jpeg"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func testImage() *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, 24, 16))
	for i := range img.Pix {
		img.Pix[i] = uint8(i * 5)
	}
	return img
}

func jpegFixtures(tb testing.TB) map[string][]byte {
	tb.Helper()
	encode := func(img image.Image) []byte {
		var b bytes.Buffer
		if err := jpeg.Encode(&b, img, nil); err != nil {
			tb.Fatal(err)
		}
		return b.Bytes()
	}
	grey := image.NewGray(image.Rect(0, 0, 24, 16))
	for i := range grey.Pix {
		grey.Pix[i] = uint8(i)
	}
	return map[string][]byte{
		"baseline":    encode(testImage()),
		"grey":        encode(grey),
		"progressive": imageFixture(tb, jpegProgressive),
		"restart":     imageFixture(tb, jpegRestart),
		"cmyk":        imageFixture(tb, jpegCMYK),
		"ycck":        imageFixture(tb, jpegYCCK),
	}
}

func jpegSegment(marker byte, payload string) []byte {
	n := len(payload) + 2
	return append(binary.BigEndian.AppendUint16([]byte{0xFF, marker}, uint16(min(size32(n), math.MaxUint16))), payload...)
}

// jpegParts splits a JPEG into SOI, whole segments with their scan data, and EOI.
func jpegParts(tb testing.TB, data []byte) [][]byte {
	tb.Helper()
	parts := [][]byte{data[:2]}
	for i := 2; ; {
		marker, next, err := nextJPEGMarker(data, i)
		if err != nil {
			tb.Fatal(err)
		}
		if marker == jpegEOI {
			return append(parts, data[i:])
		}
		end := next + int(data[next])<<8 + int(data[next+1])
		if marker == jpegSOS {
			if end, err = skipJPEGScan(data, end); err != nil {
				tb.Fatal(err)
			}
		}
		parts, i = append(parts, data[i:end]), end
	}
}

// plantJPEG puts marker text in every application segment and comment at every
// segment boundary, in the slack of the two rebuilt segments, and after EOI.
func plantJPEG(tb testing.TB, data []byte) []byte {
	tb.Helper()
	marks := []byte{0xFF, 0xFF, 0xFF, jpegTEM, 0xFF, jpegRST0 + 3}
	marks = append(marks, jpegSegment(jpegCOM, plantedMarker)...)
	for m := byte(jpegAPP0); m <= jpegAPP15; m++ {
		marks = append(marks, jpegSegment(m, plantedMarker)...)
	}
	marks = slices.Concat(marks,
		jpegSegment(0xE1, "Exif\x00\x00MM\x00*"+plantedMarker),
		jpegSegment(0xE2, "ICC_PROFILE\x00\x01\x01"+plantedMarker),
		jpegSegment(jpegAPP0, "JFXX\x00\x13"+plantedMarker),
		jpegSegment(jpegAPP0, "JFIF\x00\x01"), // too short to be a JFIF header
	)
	var out []byte
	for i, part := range jpegParts(tb, data) {
		part = slices.Clone(part)
		if len(part) > 4 && (part[1] == jpegAPP0 || part[1] == jpegAPP14) {
			if part[1] == jpegAPP0 {
				part[16], part[17] = 2, 3 // thumbnail size
			} else {
				copy(part[9:], "HIDDEN")
			}
			part = append(part, plantedMarker...)
			part[3] += byte(len(plantedMarker))
			part = append(part, part...) // and a second copy
		}
		if i > 0 {
			out = append(out, marks...)
		}
		out = append(out, part...)
	}
	return append(out, plantedMarker...)
}

func decodeJPEG(tb testing.TB, data []byte) image.Image {
	tb.Helper()
	img, err := jpeg.Decode(bytes.NewReader(data))
	if err != nil {
		tb.Fatalf("decode: %v", err)
	}
	return img
}

func TestStripJPEGKeepsOnlyWhatDrawingNeeds(t *testing.T) {
	for name, original := range jpegFixtures(t) {
		t.Run(name, func(t *testing.T) {
			clean, err := StripMetadata("image/jpeg", original)
			if err != nil {
				t.Fatalf("fixture refused: %v", err)
			}
			if !reflect.DeepEqual(decodeJPEG(t, clean.Data), decodeJPEG(t, original)) {
				t.Fatal("pixels changed")
			}
			planted := plantJPEG(t, original)
			got, err := StripMetadata("image/jpeg", planted)
			if err != nil {
				t.Fatalf("StripMetadata: %v", err)
			}
			if !bytes.Equal(got.Data, clean.Data) {
				t.Fatalf("planted data left: marker present = %v", bytes.Contains(got.Data, []byte(plantedMarker)))
			}
			if !got.Changed() || got.TrailingBytesDropped != len(plantedMarker) || got.BytesRemoved != len(planted)-len(got.Data) {
				t.Fatalf("accounting: removed %d, trailing %d", got.BytesRemoved, got.TrailingBytesDropped)
			}
			again, err := StripMetadata("image/jpeg", got.Data)
			if err != nil || again.Changed() {
				t.Fatalf("second pass changed the file, err = %v", err)
			}
		})
	}
}

// The Adobe transform decides whether four-channel data is CMYK or YCCK, so
// losing it would change every color.
func TestStripJPEGKeepsColorTransform(t *testing.T) {
	cmyk, err := StripMetadata("image/jpeg", imageFixture(t, jpegCMYK))
	if err != nil {
		t.Fatal(err)
	}
	ycck, err := StripMetadata("image/jpeg", imageFixture(t, jpegYCCK))
	if err != nil {
		t.Fatal(err)
	}
	a, b := decodeJPEG(t, cmyk.Data), decodeJPEG(t, ycck.Data)
	if a.ColorModel() != color.CMYKModel || reflect.DeepEqual(a, b) {
		t.Fatal("color transform lost")
	}
}

func TestStripJPEGNormalizesJFIFHeader(t *testing.T) {
	got := jfifHeader([]byte("JFIF\x00XYZabcd\x01\x01rgb"))
	if want := []byte("JFIF\x00\x01\x01\x00abcd\x00\x00"); !bytes.Equal(got, want) {
		t.Fatalf("header = %q, want %q", got, want)
	}
	common := []byte("JFIF\x00\x01\x02\x01\x00\x48\x00\x48\x00\x00")
	if got := jfifHeader(common); !bytes.Equal(got, common) {
		t.Fatalf("ordinary header changed to %q", got)
	}
}

func TestStripJPEGKeepsFillAndRestartInsideScan(t *testing.T) {
	scan := []byte{0x11, 0xFF, 0x00, 0x22, 0xFF, 0xFF, 0x00, 0x33, 0xFF, 0xFF, 0xD1, 0x44}
	base := buildJPEG(nil)
	parts := jpegParts(t, base)
	header := parts[2][:10]
	input := slices.Concat(parts[0], parts[1], header, scan, parts[3])
	got, err := StripMetadata("image/jpeg", input)
	if err != nil || got.Changed() {
		t.Fatalf("scan data changed, err = %v", err)
	}
}

func TestStripJPEGRefusesTruncation(t *testing.T) {
	for name, data := range jpegFixtures(t) {
		for n := range data {
			if _, err := StripMetadata("image/jpeg", data[:n]); !errors.Is(err, ErrInvalidJPEG) {
				t.Fatalf("%s: prefix %d of %d: err = %v", name, n, len(data), err)
			}
		}
	}
}

func TestStripJPEGRefusesMalformed(t *testing.T) {
	parts := jpegParts(t, buildJPEG(nil))
	soi, frame, scan, eoi := parts[0], parts[1], parts[2], parts[3]
	table := string(make([]byte, 65))
	huffman := string(append([]byte{0x00, 1}, make([]byte, 16)...))
	adobe := func(transform string) []byte {
		return jpegSegment(jpegAPP14, "Adobe\x00\x64\x00\x00\x00\x00"+transform)
	}

	if _, err := StripMetadata("image/jpeg", slices.Concat(soi, jpegSegment(jpegDQT, table), jpegSegment(jpegDHT, huffman), adobe("\x01"), adobe("\x01"), jpegSegment(jpegDRI, "\x00\x01"), jpegSegment(jpegDAC, "\x00\x10\x13\x05"), frame, scan, jpegSegment(jpegDNL, "\x00\x01"), eoi)); err != nil {
		t.Fatalf("positive control refused: %v", err)
	}
	for name, data := range map[string][]byte{
		"no scan":                      slices.Concat(soi, frame, eoi),
		"scan without frame":           slices.Concat(soi, scan, eoi),
		"two frames":                   slices.Concat(soi, frame, frame, scan, eoi),
		"second start of image":        slices.Concat(soi, soi, frame, scan, eoi),
		"text between segments":        slices.Concat(soi, []byte(plantedMarker), frame, scan, eoi),
		"text after quantization":      slices.Concat(soi, jpegSegment(jpegDQT, table+plantedMarker), frame, scan, eoi),
		"text after huffman":           slices.Concat(soi, jpegSegment(jpegDHT, huffman+plantedMarker), frame, scan, eoi),
		"huffman table too large":      slices.Concat(soi, jpegSegment(jpegDHT, "\x00\xff\xff"+string(make([]byte, 14+510))), frame, scan, eoi),
		"quantization table slot":      slices.Concat(soi, jpegSegment(jpegDQT, "\x04"+table[1:]), frame, scan, eoi),
		"text in restart interval":     slices.Concat(soi, jpegSegment(jpegDRI, "\x00\x01"+plantedMarker), frame, scan, eoi),
		"text in line count":           slices.Concat(soi, frame, scan, jpegSegment(jpegDNL, plantedMarker), eoi),
		"text in arithmetic table":     slices.Concat(soi, jpegSegment(jpegDAC, plantedMarker), frame, scan, eoi),
		"longer arithmetic text":       slices.Concat(soi, jpegSegment(jpegDAC, plantedMarker+"x"), frame, scan, eoi),
		"empty arithmetic table":       slices.Concat(soi, jpegSegment(jpegDAC, ""), frame, scan, eoi),
		"arithmetic table class":       slices.Concat(soi, jpegSegment(jpegDAC, "\x20\x05"), frame, scan, eoi),
		"arithmetic DC bounds":         slices.Concat(soi, jpegSegment(jpegDAC, "\x00\x01"), frame, scan, eoi),
		"arithmetic AC too large":      slices.Concat(soi, jpegSegment(jpegDAC, "\x10\x40"), frame, scan, eoi),
		"text after frame header":      slices.Concat(soi, jpegSegment(jpegSOF0, string(frame[4:])+plantedMarker), scan, eoi),
		"text after scan header":       slices.Concat(soi, frame, jpegSegment(jpegSOS, string(scan[4:10])+plantedMarker), scan[10:], eoi),
		"text in frame precision":      slices.Concat(soi, jpegSegment(jpegSOF0, "PLANT\x01\x01\x11\x00"), scan, eoi),
		"text in frame sampling":       slices.Concat(soi, jpegSegment(jpegSOF0, string(frame[4:10])+strings.Repeat("TXT", int(frame[9]))), scan, eoi),
		"frame without width":          slices.Concat(soi, jpegSegment(jpegSOF0, string(frame[4:7])+"\x00\x00"+string(frame[9:])), scan, eoi),
		"text in scan tables":          slices.Concat(soi, frame, jpegSegment(jpegSOS, "\x01\x01T\x00\x3f\x00"), scan[10:], eoi),
		"text in scan range":           slices.Concat(soi, frame, jpegSegment(jpegSOS, "\x01\x01\x00TXT"), scan[10:], eoi),
		"reserved marker":              slices.Concat(soi, jpegSegment(0xF0, plantedMarker), frame, scan, eoi),
		"reserved low marker":          slices.Concat(soi, jpegSegment(0x02, plantedMarker), frame, scan, eoi),
		"conflicting color transforms": slices.Concat(soi, adobe("\x00"), adobe("\x01"), frame, scan, eoi),
		"segment length below two":     slices.Concat(soi, []byte{0xFF, jpegCOM, 0, 1}, frame, scan, eoi),
		"segment overrun":              slices.Concat(soi, []byte{0xFF, jpegCOM, 0xFF, 0xFF}, frame, scan, eoi),
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := StripMetadata("image/jpeg", data); !errors.Is(err, ErrInvalidJPEG) || IsSignatureMismatch(err) {
				t.Fatalf("got %+v, err = %v; want ErrInvalidJPEG", got, err)
			}
		})
	}
}

func FuzzStripJPEG(f *testing.F) {
	for _, data := range jpegFixtures(f) {
		f.Add(data)
		f.Add(plantJPEG(f, data))
	}
	f.Fuzz(func(t *testing.T, data []byte) { checkStripInvariants(t, "image/jpeg", data) })
}

// This 24x16 RGB image was encoded with libjpeg's arithmetic coder, with
// dc_tbl_no and ac_tbl_no set to 15 and arith_ac_K[15] set to zero. Both djpeg
// and ImageMagick decode it. Arithmetic selectors have a wider range than
// Huffman selectors, and zero is a valid AC conditioning value (T.81 B.2.4.3).
func TestStripJPEGArithmeticTableRange(t *testing.T) {
	const encoded = "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0aHBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/2wBDAQkJCQwLDBgNDRgyIRwhMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjL/yQARCAAQABgDASIAAhEBAxEB/8wABg8QHwD/2gAMAwH/Av8D/wA/AP27vywqYkGX5KRGB+BTWdSAy5Pp8qh1fokDAM0WE/Rx+2cx1dn6PjSZIfrlBajdaqG9F4GCCojg4IX5CqQFm46X68ZGAuhiEuDrMSeEUdSzxXdt/BUYYqT5NcbSo+PWt+kaHqvYubN+I4wXfXUXnN0lECO5m38qVK9aeNOW+7mDTXzNI/PcIJvpxfgrDD5E7OqPG1wZ7sotYnCd/lILA5u3rPzbyJn6qghqRZa+/Vltjr4F4P/Z"
	original := imageFixture(t, encoded)
	got, err := StripMetadata("image/jpeg", original)
	if err != nil {
		t.Fatalf("encoder-produced arithmetic JPEG refused: %v", err)
	}
	if got.Changed() || !bytes.Equal(got.Data, original) {
		t.Fatal("clean arithmetic JPEG changed")
	}
	dirty := append(append(bytes.Clone(original[:2]), jpegSegment(jpegCOM, plantedMarker)...), original[2:]...)
	got, err = StripMetadata("image/jpeg", dirty)
	if err != nil || !bytes.Equal(got.Data, original) {
		t.Fatalf("arithmetic JPEG metadata removal: %v", err)
	}
	repeated := jpegSegment(jpegDAC, strings.Repeat("\x0f\x10\x1f\x00", 33))
	repeated = append(append(bytes.Clone(original[:2]), repeated...), original[2:]...)
	got, err = StripMetadata("image/jpeg", repeated)
	if err != nil || got.Changed() {
		t.Fatalf("repeated arithmetic definitions refused: %v", err)
	}
	huffman := bytes.Clone(original)
	frame := bytes.Index(huffman, []byte{0xff, 0xc9})
	if frame < 0 {
		t.Fatal("arithmetic fixture has no SOF9")
	}
	huffman[frame+1] = jpegSOF0
	if _, err = StripMetadata("image/jpeg", huffman); !errors.Is(err, ErrInvalidJPEG) {
		t.Fatalf("Huffman scan accepted arithmetic selectors: %v", err)
	}
}
