// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package media

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

// ErrInvalidJPEG is returned when a JPEG stream is truncated, or has a segment
// that decoders would reject.
var ErrInvalidJPEG = errors.New("media: invalid or truncated JPEG")

// ErrJPEGSignatureMismatch identifies non-empty bytes that do not start with
// the JPEG SOI marker claimed by the Content-Type header.
var ErrJPEGSignatureMismatch = fmt.Errorf("%w: signature mismatch", ErrInvalidJPEG)

// JPEG marker bytes, ITU-T T.81 table B.1.
const (
	jpegTEM   = 0x01
	jpegSOF0  = 0xC0
	jpegDHT   = 0xC4
	jpegJPG   = 0xC8 // reserved
	jpegDAC   = 0xCC
	jpegSOF15 = 0xCF
	jpegRST0  = 0xD0
	jpegRST7  = 0xD7
	jpegSOI   = 0xD8
	jpegEOI   = 0xD9
	jpegSOS   = 0xDA
	jpegDQT   = 0xDB
	jpegDNL   = 0xDC
	jpegDRI   = 0xDD
	jpegAPP0  = 0xE0
	jpegAPP14 = 0xEE
	jpegAPP15 = 0xEF
	jpegCOM   = 0xFE
)

var (
	jfifIdentifier  = []byte("JFIF\x00")
	adobeIdentifier = []byte("Adobe")
)

// stripJPEG rebuilds a JPEG from the segments needed to draw it: tables, frame
// and scan headers, and entropy-coded data, which is copied without decoding.
// It is an allowlist, so comments and application segments are dropped, along
// with bytes after EOI. Two application segments change how pixels are read and
// are rebuilt from their fixed fields: the JFIF header, without its thumbnail,
// and the color transform of the Adobe segment.
//
// Every kept segment must have exactly the size its own fields call for, as
// decoders require, so nothing can sit behind a table. EXIF is dropped with the
// rest, including its orientation tag.
func stripJPEG(data []byte) (*StripResult, error) {
	if len(data) < 2 || data[0] != 0xFF || data[1] != jpegSOI {
		return nil, shortSignatureError(data, []byte{0xFF, jpegSOI}, ErrJPEGSignatureMismatch, ErrInvalidJPEG)
	}
	result := &StripResult{Format: "jpeg"}
	out := append(make([]byte, 0, len(data)), 0xFF, jpegSOI)

	var sawFrame, sawScan, sawJFIF, arithmetic bool
	var adobe []byte
	for i := 2; ; {
		marker, next, err := nextJPEGMarker(data, i)
		if err != nil {
			return nil, err
		}
		i = next
		switch {
		case marker == jpegEOI:
			if !sawScan {
				return nil, fmt.Errorf("%w: no scan before end of image", ErrInvalidJPEG)
			}
			out = append(out, 0xFF, jpegEOI)
			result.TrailingBytesDropped = len(data) - i
			return result.finish(data, out), nil
		case marker == jpegTEM || marker >= jpegRST0 && marker <= jpegRST7:
			// Markers without a segment. A restart marker belongs inside scan
			// data; here decoders skip it.
			result.SegmentsRemoved++
			continue
		}

		if i+2 > len(data) {
			return nil, fmt.Errorf("%w: truncated segment length", ErrInvalidJPEG)
		}
		end := i + int(data[i])<<8 + int(data[i+1])
		if end < i+2 || end > len(data) {
			return nil, fmt.Errorf("%w: segment %02X overruns input", ErrInvalidJPEG, marker)
		}
		payload := data[i+2 : end]
		i = end

		kept := payload
		switch {
		case marker == jpegAPP0:
			if kept = jfifHeader(payload); kept == nil || sawJFIF {
				result.SegmentsRemoved++
				continue
			}
			sawJFIF = true
		case marker == jpegAPP14 && adobeTransform(payload) != nil:
			kept = adobeTransform(payload)
			if adobe != nil {
				if !bytes.Equal(adobe, kept) {
					return nil, fmt.Errorf("%w: conflicting Adobe segments", ErrInvalidJPEG)
				}
				result.SegmentsRemoved++
				continue
			}
			adobe = kept
		case marker > jpegAPP0 && marker <= jpegAPP15 || marker == jpegCOM:
			result.SegmentsRemoved++
			continue
		case !validJPEGSegment(marker, payload, arithmetic):
			return nil, fmt.Errorf("%w: unsupported or malformed segment %02X", ErrInvalidJPEG, marker)
		case isJPEGFrame(marker):
			if sawFrame {
				return nil, fmt.Errorf("%w: more than one frame", ErrInvalidJPEG)
			}
			sawFrame = true
			arithmetic = marker >= 0xC9
		case marker == jpegSOS && !sawFrame:
			return nil, fmt.Errorf("%w: scan before frame header", ErrInvalidJPEG)
		}
		if len(kept) != len(payload) {
			result.SegmentsRemoved++
		}
		size := uint16(min(size32(len(kept)+2), math.MaxUint16)) // never longer than the segment that was read
		out = append(binary.BigEndian.AppendUint16(append(out, 0xFF, marker), size), kept...)
		if marker == jpegSOS {
			sawScan = true
			if i, err = skipJPEGScan(data, end); err != nil {
				return nil, err
			}
			out = append(out, data[end:i]...)
		}
	}
}

// nextJPEGMarker reads the marker at i, allowing fill bytes before it, and
// returns the offset after it.
func nextJPEGMarker(data []byte, i int) (marker byte, next int, err error) {
	if i >= len(data) {
		return 0, 0, fmt.Errorf("%w: no EOI marker before end of stream", ErrInvalidJPEG)
	}
	if data[i] != 0xFF {
		return 0, 0, fmt.Errorf("%w: expected 0xFF at offset %d, got 0x%02X", ErrInvalidJPEG, i, data[i])
	}
	for i < len(data) && data[i] == 0xFF {
		i++
	}
	if i >= len(data) {
		return 0, 0, fmt.Errorf("%w: truncated marker", ErrInvalidJPEG)
	}
	return data[i], i + 1, nil
}

// skipJPEGScan returns the offset of the marker that ends the entropy-coded
// data starting at i. Stuffed zero bytes and restart markers are part of the
// data, also when fill bytes precede them.
func skipJPEGScan(data []byte, i int) (int, error) {
	for {
		n := bytes.IndexByte(data[i:], 0xFF)
		if n < 0 {
			return 0, fmt.Errorf("%w: truncated scan data", ErrInvalidJPEG)
		}
		start := i + n
		for i = start; i < len(data) && data[i] == 0xFF; {
			i++
		}
		if i >= len(data) {
			return 0, fmt.Errorf("%w: truncated scan data", ErrInvalidJPEG)
		}
		if data[i] != 0 && (data[i] < jpegRST0 || data[i] > jpegRST7) {
			return start, nil
		}
		i++
	}
}

// jfifHeader returns the fixed part of a JFIF header with an empty thumbnail,
// or nil for any other APP0 segment, including the JFIF extension thumbnail.
func jfifHeader(p []byte) []byte {
	const fixed = 14
	if len(p) < fixed || !bytes.HasPrefix(p, jfifIdentifier) {
		return nil
	}
	header := bytes.Clone(p[:fixed])
	if header[5] != 1 || header[6] > 2 {
		header[5], header[6] = 1, 1 // no other version was published
	}
	if header[7] > 2 {
		header[7] = 0 // density without a unit
	}
	header[12], header[13] = 0, 0
	return header
}

// adobeTransform returns an Adobe segment that states only the color
// transform, or nil when p is not one. The version and flags describe the
// encoder, not the pixels.
func adobeTransform(p []byte) []byte {
	const fixed = 12
	if len(p) < fixed || !bytes.HasPrefix(p, adobeIdentifier) {
		return nil
	}
	return append(bytes.Clone(adobeIdentifier), 0, 100, 0, 0, 0, 0, p[fixed-1])
}

// validArithmeticConditioning checks each table selector and value against
// T.81 section B.2.4.3. Each class has sixteen tables. Repeated definitions are
// allowed, just as they are for Huffman and quantization tables.
func validArithmeticConditioning(p []byte) bool {
	if len(p) == 0 || len(p)%2 != 0 {
		return false
	}
	for ; len(p) >= 2; p = p[2:] {
		class, value := p[0]>>4, p[1]
		if class > 1 ||
			class == 0 && value&0x0F > value>>4 ||
			class == 1 && value > 63 {
			return false
		}
	}
	return true
}

func isJPEGFrame(marker byte) bool {
	return marker >= jpegSOF0 && marker <= jpegSOF15 && marker != jpegDHT && marker != jpegJPG && marker != jpegDAC
}

// validJPEGSegment reports whether marker names a segment that baseline,
// progressive, lossless or arithmetic images use, and the payload has the size
// that its fields imply (T.81 sections B.2.2 to B.2.5).
func validJPEGSegment(marker byte, p []byte, arithmetic bool) bool {
	switch marker {
	case jpegDQT:
		for len(p) > 0 {
			size := 1 + 64<<(p[0]>>4)
			if p[0]>>4 > 1 || p[0]&0x0F > 3 || len(p) < size {
				return false
			}
			p = p[size:]
		}
		return true
	case jpegDHT:
		for len(p) > 0 {
			size := 17
			if len(p) < size {
				return false
			}
			for _, n := range p[1:17] {
				size += int(n)
			}
			if p[0]>>4 > 1 || p[0]&0x0F > 3 || len(p) < size || size > 17+256 {
				return false
			}
			p = p[size:]
		}
		return true
	case jpegDAC:
		return validArithmeticConditioning(p)
	case jpegDRI, jpegDNL:
		return len(p) == 2
	case jpegSOS:
		return validJPEGScanHeader(p, arithmetic)
	}
	return isJPEGFrame(marker) && validJPEGFrameHeader(p)
}

// validJPEGFrameHeader checks a frame header against T.81 section B.2.2. The
// height may be zero, because a DNL segment can state it later.
func validJPEGFrameHeader(p []byte) bool {
	if len(p) < 6 || p[0] < 2 || p[0] > 16 || p[3] == 0 && p[4] == 0 ||
		p[5] < 1 || p[5] > 4 || len(p) != 6+3*int(p[5]) {
		return false
	}
	for c := p[6:]; len(c) >= 3; c = c[3:] {
		horizontal, vertical := c[1]>>4, c[1]&0x0F
		if horizontal < 1 || horizontal > 4 || vertical < 1 || vertical > 4 || c[2] > 3 {
			return false
		}
	}
	return true
}

// validJPEGScanHeader checks a scan header against T.81 section B.2.3.
func validJPEGScanHeader(p []byte, arithmetic bool) bool {
	if len(p) == 0 || p[0] < 1 || p[0] > 4 || len(p) != 4+2*int(p[0]) {
		return false
	}
	last := len(p) - 3
	maxTable := byte(3)
	if arithmetic {
		maxTable = 15
	}
	for c := p[1:last]; len(c) >= 2; c = c[2:] {
		if c[1]>>4 > maxTable || c[1]&0x0F > maxTable {
			return false
		}
	}
	return p[last] <= 63 && p[last+1] <= 63
}
