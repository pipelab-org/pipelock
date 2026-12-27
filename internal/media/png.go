// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package media

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
)

// ErrInvalidPNG is returned when a PNG datastream is truncated, or breaks a
// chunk rule that decoders need in order to draw it.
var ErrInvalidPNG = errors.New("media: invalid or truncated PNG")

// ErrPNGSignatureMismatch identifies non-empty bytes that do not start with
// the PNG signature claimed by the Content-Type header.
var ErrPNGSignatureMismatch = fmt.Errorf("%w: signature mismatch", ErrInvalidPNG)

// pngSignature is the fixed 8-byte prefix of every PNG file.
var pngSignature = []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}

// Limits on the numbers inside kept ancillary chunks. Each is far beyond any
// real image, and low enough that the leading bytes of the field stay zero, so
// a chunk that looks numeric cannot hold a run of readable text.
const (
	pngChunkOverhead = 12        // length + type + CRC
	pngMaxSide       = 1<<31 - 1 // section 11.2.1
	pngMaxGamma      = 1_000_000 // gamma 10, stored times 100000
	pngMaxChroma     = 100_000   // chromaticity 1, stored times 100000
	pngMaxDensity    = 1_000_000 // pixels per metre, about 25000 per inch
	pngMaxLight      = 100_000_000
	pngMaxPlays      = 1<<16 - 1
	pngMaxCodePoint  = 31 // ITU-T H.273 code points for primaries and transfer
)

const (
	pngGrey       = 0
	pngTruecolor  = 2
	pngIndexed    = 3
	pngGreyAlpha  = 4
	pngColorAlpha = 6

	pngIDAT = "IDAT"
	pngIEND = "IEND"
	pngPLTE = "PLTE"
)

// pngStripper holds what earlier chunks established about the image. Chunk
// rules are from the W3C PNG Specification (Third Edition), sections 5.6 and 11.
type pngStripper struct {
	width, height    uint32
	depth, colorType byte

	previous string          // type of the previous chunk
	seen     map[string]bool // ancillary chunks kept so far
	palette  int             // PLTE entries an indexed image can use
	sawPLTE  bool
	hasData  bool

	// APNG state. Frame chunks mean nothing without an acTL chunk before the
	// image data, and are dropped then.
	animated       bool
	frames         uint32 // frames promised by acTL
	controls       uint32 // fcTL chunks seen
	sequence       uint32 // next expected sequence number
	frameNeedsData bool
	frameUsesFDAT  bool // the open frame came after the default image
}

// stripPNG rebuilds a PNG from the chunks needed to draw it: IHDR, PLTE for
// indexed images, IDAT, IEND, tRNS, the APNG frame chunks, and small numeric
// color and density chunks whose length and values check out. It is an
// allowlist, so text, EXIF, ICC profiles, suggested palettes, timestamps and
// every unknown ancillary chunk are dropped, along with bytes after IEND.
//
// An unknown critical chunk is refused, because section 5.4 says an image that
// has one cannot be drawn safely without it. Compressed image data is copied
// without decoding.
func stripPNG(data []byte) (*StripResult, error) {
	if len(data) < len(pngSignature) {
		return nil, shortSignatureError(data, pngSignature, ErrPNGSignatureMismatch, ErrInvalidPNG)
	}
	if !bytes.Equal(data[:len(pngSignature)], pngSignature) {
		return nil, ErrPNGSignatureMismatch
	}
	result := &StripResult{Format: "png"}
	out := append(make([]byte, 0, len(data)), pngSignature...)
	state := pngStripper{seen: make(map[string]bool)}

	for rest := data[len(pngSignature):]; ; {
		if len(rest) < pngChunkOverhead {
			return nil, fmt.Errorf("%w: truncated before IEND", ErrInvalidPNG)
		}
		length := binary.BigEndian.Uint32(rest)
		if int64(length) > int64(len(rest)-pngChunkOverhead) {
			return nil, fmt.Errorf("%w: chunk length %d overruns input", ErrInvalidPNG, length)
		}
		end := pngChunkOverhead + int(length)
		chunk, name, payload := rest[:end], string(rest[4:8]), rest[8:end-4]
		rest = rest[end:]
		if !validPNGChunkName(name) {
			return nil, fmt.Errorf("%w: bad chunk type %q", ErrInvalidPNG, name)
		}

		if crc32.ChecksumIEEE(chunk[4:end-4]) != binary.BigEndian.Uint32(chunk[end-4:]) {
			if !pngChunkDraws(name) {
				state.previous = name // a dropped chunk still has a place in the order
				result.SegmentsRemoved++
				continue
			}
			return nil, fmt.Errorf("%w: %s chunk checksum mismatch", ErrInvalidPNG, name)
		}
		kept, err := state.filter(name, payload)
		if err != nil {
			return nil, err
		}
		if kept == nil {
			result.SegmentsRemoved++
			continue
		}
		if bytes.Equal(kept, payload) {
			out = append(out, chunk...)
		} else {
			out = appendPNGChunk(out, name, kept)
		}
		if name == pngIEND {
			result.TrailingBytesDropped = len(rest)
			return result.finish(data, out), nil
		}
	}
}

// filter returns the payload to write for a chunk, nil to drop the chunk, or an
// error when the image cannot be drawn without guessing.
func (s *pngStripper) filter(name string, payload []byte) ([]byte, error) {
	previous := s.previous
	s.previous = name
	if s.width == 0 && name != "IHDR" { // no header read yet
		return nil, fmt.Errorf("%w: first chunk is %s", ErrInvalidPNG, name)
	}
	switch name {
	case "IHDR":
		if previous != "" || !s.readHeader(payload) {
			return nil, fmt.Errorf("%w: bad or repeated IHDR", ErrInvalidPNG)
		}
		return payload, nil
	case pngPLTE:
		return s.filterPalette(payload)
	case pngIDAT:
		if s.hasData && previous != pngIDAT {
			return nil, fmt.Errorf("%w: IDAT chunks are not consecutive", ErrInvalidPNG)
		}
		if s.colorType == pngIndexed && s.palette == 0 {
			return nil, fmt.Errorf("%w: indexed image without a palette", ErrInvalidPNG)
		}
		s.hasData, s.frameNeedsData = true, false
		return payload, nil
	case pngIEND:
		if !s.hasData || s.frameNeedsData || s.animated && s.controls != s.frames {
			return nil, fmt.Errorf("%w: missing image or frame data before IEND", ErrInvalidPNG)
		}
		return []byte{}, nil
	case "tRNS":
		return s.filterTransparency(payload)
	case "acTL", "fcTL", "fdAT":
		return s.filterAnimation(name, payload)
	}
	if name[0]&0x20 == 0 {
		return nil, fmt.Errorf("%w: unknown critical chunk %q", ErrInvalidPNG, name)
	}
	if s.hasData || s.seen[name] || !s.numericChunkOK(name, payload) {
		return nil, nil
	}
	s.seen[name] = true
	return payload, nil
}

// pngChunkDraws reports whether damage to a chunk damages the picture. Decoders
// skip any other chunk whose checksum is wrong.
func pngChunkDraws(name string) bool {
	switch name {
	case "tRNS", "acTL", "fcTL", "fdAT":
		return true
	}
	return name[0]&0x20 == 0
}

func (s *pngStripper) readHeader(p []byte) bool {
	if len(p) != 13 {
		return false
	}
	s.width, s.height = binary.BigEndian.Uint32(p), binary.BigEndian.Uint32(p[4:])
	s.depth, s.colorType = p[8], p[9]
	if s.width == 0 || s.width > pngMaxSide || s.height == 0 || s.height > pngMaxSide ||
		p[10] != 0 || p[11] != 0 || p[12] > 1 {
		return false
	}
	switch s.colorType {
	case pngGrey:
		return s.depth == 1 || s.depth == 2 || s.depth == 4 || s.depth == 8 || s.depth == 16
	case pngIndexed:
		return s.depth == 1 || s.depth == 2 || s.depth == 4 || s.depth == 8
	case pngTruecolor, pngGreyAlpha, pngColorAlpha:
		return s.depth == 8 || s.depth == 16
	}
	return false
}

// filterPalette keeps the palette of an indexed image, cut to the entries its
// bit depth can address. In any other image PLTE is only a suggestion.
func (s *pngStripper) filterPalette(p []byte) ([]byte, error) {
	repeated := s.sawPLTE
	s.sawPLTE = true
	if s.colorType != pngIndexed {
		return nil, nil
	}
	if repeated || s.hasData || len(p) == 0 || len(p)%3 != 0 || len(p) > 3*256 {
		return nil, fmt.Errorf("%w: bad, repeated or misplaced palette", ErrInvalidPNG)
	}
	s.palette = min(len(p)/3, 1<<s.depth)
	return p[:3*s.palette], nil
}

// filterTransparency keeps tRNS in the exact size the color type defines.
// Decoders disagree on a malformed one, so it is refused.
func (s *pngStripper) filterTransparency(p []byte) ([]byte, error) {
	ok := !s.hasData && !s.seen["tRNS"]
	switch s.colorType {
	case pngGrey:
		ok = ok && len(p) == 2
	case pngTruecolor:
		ok = ok && len(p) == 6
	case pngIndexed:
		ok = ok && len(p) > 0 && s.palette > 0 && len(p) <= 256
	default:
		// The image has its own alpha channel, so decoders ignore the chunk.
		return nil, nil
	}
	if !ok {
		return nil, fmt.Errorf("%w: bad, repeated or misplaced tRNS", ErrInvalidPNG)
	}
	s.seen["tRNS"] = true
	if s.colorType == pngIndexed {
		return p[:min(len(p), s.palette)], nil
	}
	// Bits above the sample depth must be ignored, so clear them.
	masked := bytes.Clone(p)
	mask := uint16(1<<s.depth - 1) //nolint:gosec // depth is at most 16
	for i := 0; i < len(masked); i += 2 {
		binary.BigEndian.PutUint16(masked[i:], binary.BigEndian.Uint16(masked[i:])&mask)
	}
	return masked, nil
}

// filterAnimation checks the APNG chunks (section 11.3.6) field by field.
func (s *pngStripper) filterAnimation(name string, p []byte) ([]byte, error) {
	if name == "acTL" {
		if s.hasData {
			return nil, nil
		}
		if s.animated || len(p) != 8 {
			return nil, fmt.Errorf("%w: bad or repeated acTL", ErrInvalidPNG)
		}
		s.animated, s.frames = true, binary.BigEndian.Uint32(p)
		if s.frames == 0 {
			return nil, fmt.Errorf("%w: animation has no frames", ErrInvalidPNG)
		}
		if binary.BigEndian.Uint32(p[4:]) > pngMaxPlays {
			// More plays than anyone could watch: say "forever" instead.
			return append(bytes.Clone(p[:4]), 0, 0, 0, 0), nil
		}
		return p, nil
	}
	if !s.animated {
		return nil, nil
	}
	if len(p) < 4 || binary.BigEndian.Uint32(p) != s.sequence {
		return nil, fmt.Errorf("%w: %s out of sequence", ErrInvalidPNG, name)
	}
	s.sequence++
	if name == "fdAT" {
		if !s.frameUsesFDAT {
			return nil, fmt.Errorf("%w: fdAT outside a frame", ErrInvalidPNG)
		}
		s.frameNeedsData = false
		return p, nil
	}
	if len(p) != 26 || s.frameNeedsData || !s.frameFits(p) || p[24] > 2 || p[25] > 1 {
		return nil, fmt.Errorf("%w: bad frame control", ErrInvalidPNG)
	}
	s.controls++
	s.frameNeedsData, s.frameUsesFDAT = true, s.hasData
	return p, nil
}

func (s *pngStripper) frameFits(p []byte) bool {
	width, height := binary.BigEndian.Uint32(p[4:]), binary.BigEndian.Uint32(p[8:])
	x, y := binary.BigEndian.Uint32(p[12:]), binary.BigEndian.Uint32(p[16:])
	if !s.hasData && (width != s.width || height != s.height) {
		return false // the default image fills the canvas
	}
	return width > 0 && height > 0 &&
		uint64(x)+uint64(width) <= uint64(s.width) && uint64(y)+uint64(height) <= uint64(s.height)
}

// numericChunkOK reports whether an ancillary chunk is one of the small
// fixed-size ones worth keeping and holds only plausible numbers. mDCV is left
// out: every byte pair of its chromaticities is valid text as well.
func (s *pngStripper) numericChunkOK(name string, p []byte) bool {
	beforePalette := !s.sawPLTE
	switch name {
	case "gAMA":
		return beforePalette && pngUintsWithin(p, 1, 1, pngMaxGamma)
	case "cHRM":
		return beforePalette && pngUintsWithin(p, 8, 0, pngMaxChroma)
	case "sRGB":
		return beforePalette && len(p) == 1 && p[0] <= 3
	case "cICP":
		return beforePalette && len(p) == 4 && p[0] <= pngMaxCodePoint && p[1] <= pngMaxCodePoint && p[2] == 0 && p[3] <= 1
	case "cLLI":
		return beforePalette && pngUintsWithin(p, 2, 0, pngMaxLight)
	case "sBIT":
		return beforePalette && s.significantBitsOK(p)
	case "bKGD":
		return s.backgroundOK(p)
	case "pHYs":
		return len(p) == 9 && pngUintsWithin(p[:8], 2, 1, pngMaxDensity) && p[8] <= 1
	}
	return false
}

func (s *pngStripper) significantBitsOK(p []byte) bool {
	channels, depth := map[byte]int{pngGrey: 1, pngTruecolor: 3, pngIndexed: 3, pngGreyAlpha: 2, pngColorAlpha: 4}[s.colorType], s.depth
	if s.colorType == pngIndexed {
		depth = 8
	}
	if len(p) != channels {
		return false
	}
	for _, bits := range p {
		if bits == 0 || bits > depth {
			return false
		}
	}
	return true
}

// backgroundOK accepts a background color that uses only the low byte of each
// sample. A 16-bit color is six free bytes, and viewers may ignore the chunk.
func (s *pngStripper) backgroundOK(p []byte) bool {
	size := 2
	switch s.colorType {
	case pngIndexed:
		return s.palette > 0 && len(p) == 1 && int(p[0]) < s.palette
	case pngTruecolor, pngColorAlpha:
		size = 6
	}
	if len(p) != size || s.depth > 8 {
		return false
	}
	for i := 0; i < len(p); i += 2 {
		if binary.BigEndian.Uint16(p[i:]) > 1<<s.depth-1 {
			return false
		}
	}
	return true
}

// pngUintsWithin reports whether p is exactly count four-byte integers, each
// between low and high.
func pngUintsWithin(p []byte, count int, low, high uint32) bool {
	if len(p) != 4*count {
		return false
	}
	for i := 0; i < len(p); i += 4 {
		if v := binary.BigEndian.Uint32(p[i:]); v < low || v > high {
			return false
		}
	}
	return true
}

func validPNGChunkName(name string) bool {
	for i := range len(name) {
		if c := name[i] | 0x20; c < 'a' || c > 'z' {
			return false
		}
	}
	return true
}

func appendPNGChunk(out []byte, name string, payload []byte) []byte {
	out = binary.BigEndian.AppendUint32(out, uint32(len(payload))) //nolint:gosec // never longer than the chunk that was read
	start := len(out)
	out = append(append(out, name...), payload...)
	return binary.BigEndian.AppendUint32(out, crc32.ChecksumIEEE(out[start:]))
}
