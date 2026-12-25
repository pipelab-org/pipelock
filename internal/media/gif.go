// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package media

import (
	"errors"
	"fmt"
)

// ErrInvalidGIF is returned when a GIF block stream is truncated or contains
// bytes that are not a GIF89a block.
var ErrInvalidGIF = errors.New("media: invalid or truncated GIF")

// ErrGIFSignatureMismatch identifies non-empty bytes that do not start with a
// GIF signature claimed by the Content-Type header.
var ErrGIFSignatureMismatch = fmt.Errorf("%w: signature mismatch", ErrInvalidGIF)

// GIF block labels and sizes, GIF89a sections 18 to 27.
const (
	gifHeaderSize      = 13 // signature + logical screen descriptor
	gifExtension       = 0x21
	gifImageDescriptor = 0x2c
	gifTrailer         = 0x3b
	gifGraphicControl  = 0xf9
	gifApplication     = 0xff

	gifDescriptorSize     = 10 // separator + 9 descriptor bytes
	gifColorTableFlag     = 0x80
	gifDescriptorReserved = 0x18
	gifControlReserved    = 0xe0
)

// stripGIF rebuilds a GIF from its screen descriptor, color tables, images,
// the graphic control that applies to each image, and one loop count. It is an
// allowlist: comments, plain text, XMP, ICC and every other extension are
// dropped, along with bytes after the trailer. Image data is copied without
// LZW decoding.
//
// Extensions are skipped by their sub-block lengths, the way decoders skip
// them. That matters for XMP, whose packet is stored without sub-block framing
// and relies on a trailer that resynchronizes such a reader.
func stripGIF(data []byte) (*StripResult, error) {
	if len(data) < gifHeaderSize {
		return nil, shortSignatureError(data, []byte("GIF8"), ErrGIFSignatureMismatch, ErrInvalidGIF)
	}
	if sig := string(data[:6]); sig != "GIF87a" && sig != "GIF89a" {
		return nil, ErrGIFSignatureMismatch
	}
	i := gifHeaderSize + gifColorTableSize(data[10])
	if i > len(data) {
		return nil, fmt.Errorf("%w: truncated global color table", ErrInvalidGIF)
	}
	result := &StripResult{Format: "gif"}
	out := append(make([]byte, 0, len(data)), data[:i]...)

	// A graphic control applies to the next image (section 23). Browsers skip
	// plain text and keep the latest control they saw, so hold it until an image
	// needs it.
	var control []byte
	images, sawLoop := 0, false
	for i < len(data) {
		switch data[i] {
		case gifTrailer:
			if images == 0 {
				return nil, fmt.Errorf("%w: no image before trailer", ErrInvalidGIF)
			}
			if control != nil {
				result.SegmentsRemoved++
			}
			out = append(out, gifTrailer)
			result.TrailingBytesDropped = len(data) - i - 1
			return result.finish(data, out), nil

		case gifImageDescriptor:
			if i+gifDescriptorSize > len(data) {
				return nil, fmt.Errorf("%w: truncated image descriptor", ErrInvalidGIF)
			}
			packed := data[i+gifDescriptorSize-1]
			codeSize := i + gifDescriptorSize + gifColorTableSize(packed)
			if codeSize >= len(data) || data[codeSize] < 2 || data[codeSize] > 8 {
				return nil, fmt.Errorf("%w: bad LZW code size or truncated image", ErrInvalidGIF)
			}
			end, err := skipGIFSubBlocks(data, codeSize+1)
			if err != nil {
				return nil, err
			}
			out = append(out, control...)
			control = nil
			start := len(out)
			out = append(out, data[i:end]...)
			out[start+gifDescriptorSize-1] &^= gifDescriptorReserved
			images++
			i = end

		case gifExtension:
			if i+2 > len(data) {
				return nil, fmt.Errorf("%w: truncated extension", ErrInvalidGIF)
			}
			end, err := skipGIFSubBlocks(data, i+2)
			if err != nil {
				return nil, err
			}
			block := data[i:end]
			i = end
			switch block[1] {
			case gifGraphicControl:
				if len(block) != 8 || block[2] != 4 {
					return nil, fmt.Errorf("%w: bad graphic control size", ErrInvalidGIF)
				}
				if control != nil {
					result.SegmentsRemoved++
				}
				control = append([]byte(nil), block...)
				control[3] &^= gifControlReserved
			case gifApplication:
				loop := gifLoopExtension(block)
				if loop == nil || sawLoop {
					result.SegmentsRemoved++
					continue
				}
				sawLoop = true
				out = append(out, loop...)
			default:
				result.SegmentsRemoved++
			}

		default:
			return nil, fmt.Errorf("%w: unexpected byte 0x%02X at offset %d", ErrInvalidGIF, data[i], i)
		}
	}
	return nil, fmt.Errorf("%w: no trailer before end of stream", ErrInvalidGIF)
}

// gifLoopExtension returns the 19-byte animation loop extension with only its
// loop count, or nil when block is some other application extension. Anything
// the original carried after the loop count is left behind.
func gifLoopExtension(block []byte) []byte {
	const (
		idEnd     = 14 // introducer, label, length 11, eleven identifier bytes
		loopBlock = 5  // length 3, sub-block ID 1, uint16 count
	)
	if len(block) < idEnd+loopBlock || block[2] != idEnd-3 || block[idEnd] != 3 || block[idEnd+1] != 1 {
		return nil
	}
	if id := string(block[3:idEnd]); id != "NETSCAPE2.0" && id != "ANIMEXTS1.0" {
		return nil
	}
	return append(append(make([]byte, 0, idEnd+loopBlock), block[:idEnd+loopBlock-1]...), 0)
}

// skipGIFSubBlocks returns the offset just past the zero-length terminator of
// the sub-block run that starts at i.
func skipGIFSubBlocks(data []byte, i int) (int, error) {
	for i < len(data) {
		size := int(data[i])
		i += 1 + size
		if size == 0 {
			return i, nil
		}
	}
	return 0, fmt.Errorf("%w: truncated sub-blocks", ErrInvalidGIF)
}

// gifColorTableSize reads a color table's byte length from a packed field.
func gifColorTableSize(packed byte) int {
	if packed&gifColorTableFlag == 0 {
		return 0
	}
	return 3 << (packed&0x07 + 1)
}
