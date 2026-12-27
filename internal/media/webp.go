// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package media

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

// ErrInvalidWebP is returned when a WebP container is truncated, ambiguous, or
// breaks a layout rule that decoders disagree about.
var ErrInvalidWebP = errors.New("media: invalid or truncated WebP")

// ErrWebPSignatureMismatch identifies non-empty bytes that do not start with
// the RIFF/WEBP signature claimed by the Content-Type header.
var ErrWebPSignatureMismatch = fmt.Errorf("%w: signature mismatch", ErrInvalidWebP)

// WebP chunk names and layout sizes, RFC 9649 sections 2.4 to 2.7.
const (
	webpHeaderSize      = 12 // "RIFF" + uint32 size + "WEBP"
	webpChunkHeaderSize = 8  // FourCC + uint32 size
	webpVP8XSize        = 10
	webpANIMSize        = 6
	webpANMFHeaderSize  = 16

	webpChunkVP8  = "VP8 "
	webpChunkVP8L = "VP8L"
	webpChunkVP8X = "VP8X"
	webpChunkALPH = "ALPH"
	webpChunkANIM = "ANIM"
	webpChunkANMF = "ANMF"

	webpFlagAnimation = 0x02
	webpFlagAlpha     = 0x10
	// webpFrameFlags keeps the blend and dispose bits of an ANMF header; the
	// six bits above them are reserved.
	webpFrameFlags = 0x03
)

// webpChunk is one RIFF chunk. payload excludes the pad byte.
type webpChunk struct {
	name    string
	payload []byte
}

// webpImage is the bitstream of one still image or animation frame, with the
// alpha plane that a lossy bitstream may carry beside it.
type webpImage struct {
	alpha         *webpChunk
	bitstream     *webpChunk
	width, height uint32
}

// stripWebP rebuilds a WebP file from the chunks needed to draw it: VP8X,
// ANIM, ANMF, ALPH, VP8 and VP8L. It is an allowlist, so EXIF, XMP, ICCP and
// every unknown chunk are dropped at both nesting levels, along with bytes
// after the RIFF size. Reserved bits and pad bytes are written as zero.
// Compressed image data is copied without decoding.
//
// A drawing chunk that is missing, repeated or out of place is refused rather
// than repaired: decoders resolve those cases differently, so no rewrite could
// be shown to preserve what the client sees.
func stripWebP(data []byte) (*StripResult, error) {
	if len(data) < webpHeaderSize {
		return nil, shortSignatureError(data, []byte("RIFF"), ErrWebPSignatureMismatch, ErrInvalidWebP)
	}
	if string(data[:4]) != "RIFF" || string(data[8:12]) != "WEBP" {
		return nil, ErrWebPSignatureMismatch
	}
	riffSize := int64(binary.LittleEndian.Uint32(data[4:8]))
	if riffSize < 4 || riffSize+webpChunkHeaderSize > int64(len(data)) {
		return nil, fmt.Errorf("%w: RIFF size %d for %d input bytes", ErrInvalidWebP, riffSize, len(data))
	}
	end := webpChunkHeaderSize + int(riffSize)

	result := &StripResult{Format: "webp", TrailingBytesDropped: len(data) - end}
	out := make([]byte, webpHeaderSize, len(data))
	copy(out, data[:webpHeaderSize])

	first, rest, err := nextWebPChunk(data[webpHeaderSize:end])
	if err != nil {
		return nil, err
	}
	if first.name == webpChunkVP8X {
		out, err = stripExtendedWebP(out, first.payload, rest, result)
	} else {
		var img webpImage
		img, err = readWebPImage(data[webpHeaderSize:end], result)
		if err == nil && img.alpha != nil {
			err = fmt.Errorf("%w: alpha chunk without VP8X", ErrInvalidWebP)
		}
		if err == nil {
			out = appendWebPImage(out, img)
		}
	}
	if err != nil {
		return nil, err
	}
	// The output never exceeds the input, whose size already fit in uint32.
	binary.LittleEndian.PutUint32(out[4:8], uint32(len(out)-webpChunkHeaderSize)) //nolint:gosec // bounded by riffSize above
	return result.finish(data, out), nil
}

// stripExtendedWebP rebuilds the chunks that follow a VP8X header.
func stripExtendedWebP(out, header, rest []byte, result *StripResult) ([]byte, error) {
	if len(header) != webpVP8XSize {
		return nil, fmt.Errorf("%w: VP8X size %d", ErrInvalidWebP, len(header))
	}
	width, height := uint24(header[4:7])+1, uint24(header[7:10])+1
	if uint64(width)*uint64(height) > 1<<32-1 {
		return nil, fmt.Errorf("%w: canvas %dx%d too large", ErrInvalidWebP, width, height)
	}
	// Clearing the ICC, EXIF and XMP flags keeps the header truthful about the
	// chunks that remain. The other bits, and the next three bytes, are reserved.
	clean := make([]byte, webpVP8XSize)
	clean[0] = header[0] & (webpFlagAnimation | webpFlagAlpha)
	copy(clean[4:], header[4:])
	out = appendWebPChunk(out, webpChunkVP8X, clean)

	if header[0]&webpFlagAnimation == 0 {
		img, err := readWebPImage(rest, result)
		if err != nil {
			return nil, err
		}
		if err := checkWebPAlphaFlag(header[0], img); err != nil {
			return nil, err
		}
		if img.width != width || img.height != height {
			return nil, fmt.Errorf("%w: image %dx%d on %dx%d canvas", ErrInvalidWebP, img.width, img.height, width, height)
		}
		return appendWebPImage(out, img), nil
	}

	sawANIM, frames := false, 0
	for len(rest) > 0 {
		var chunk webpChunk
		var err error
		if chunk, rest, err = nextWebPChunk(rest); err != nil {
			return nil, err
		}
		switch chunk.name {
		case webpChunkANIM:
			if sawANIM || frames > 0 || len(chunk.payload) != webpANIMSize {
				return nil, fmt.Errorf("%w: misplaced, repeated or missized ANIM chunk", ErrInvalidWebP)
			}
			sawANIM = true
			out = appendWebPChunk(out, webpChunkANIM, chunk.payload)
		case webpChunkANMF:
			if !sawANIM || len(chunk.payload) < webpANMFHeaderSize {
				return nil, fmt.Errorf("%w: ANMF chunk before ANIM or too short", ErrInvalidWebP)
			}
			frame := chunk.payload[:webpANMFHeaderSize]
			img, err := readWebPImage(chunk.payload[webpANMFHeaderSize:], result)
			if err != nil {
				return nil, err
			}
			if err := checkWebPAlphaFlag(header[0], img); err != nil {
				return nil, err
			}
			if img.width != uint24(frame[6:9])+1 || img.height != uint24(frame[9:12])+1 ||
				2*uint24(frame[0:3])+img.width > width || 2*uint24(frame[3:6])+img.height > height {
				return nil, fmt.Errorf("%w: frame does not match its header or canvas", ErrInvalidWebP)
			}
			body := append(make([]byte, 0, len(chunk.payload)), frame...)
			body[webpANMFHeaderSize-1] &= webpFrameFlags
			out = appendWebPChunk(out, webpChunkANMF, appendWebPImage(body, img))
			frames++
		case webpChunkVP8, webpChunkVP8L, webpChunkALPH, webpChunkVP8X:
			return nil, fmt.Errorf("%w: %q chunk outside an animation frame", ErrInvalidWebP, chunk.name)
		default:
			result.SegmentsRemoved++
		}
	}
	if frames == 0 {
		return nil, fmt.Errorf("%w: animation has no frames", ErrInvalidWebP)
	}
	return out, nil
}

// checkWebPAlphaFlag refuses an alpha chunk that the header says isn't there.
// Readers disagree on whether to draw it.
func checkWebPAlphaFlag(flags byte, img webpImage) error {
	if img.alpha != nil && flags&webpFlagAlpha == 0 {
		return fmt.Errorf("%w: alpha chunk without the alpha flag", ErrInvalidWebP)
	}
	return nil
}

// readWebPImage walks chunks that must describe exactly one image, counting
// everything that is not part of it as removed.
func readWebPImage(rest []byte, result *StripResult) (webpImage, error) {
	var img webpImage
	for len(rest) > 0 {
		var chunk webpChunk
		var err error
		if chunk, rest, err = nextWebPChunk(rest); err != nil {
			return img, err
		}
		switch chunk.name {
		case webpChunkALPH:
			if img.alpha != nil || img.bitstream != nil || len(chunk.payload) == 0 {
				return img, fmt.Errorf("%w: misplaced, repeated or empty ALPH chunk", ErrInvalidWebP)
			}
			img.alpha = &chunk
		case webpChunkVP8, webpChunkVP8L:
			if img.bitstream != nil {
				return img, fmt.Errorf("%w: more than one image bitstream", ErrInvalidWebP)
			}
			width, height, ok := webpBitstreamSize(chunk)
			if !ok {
				return img, fmt.Errorf("%w: bad %q bitstream header", ErrInvalidWebP, chunk.name)
			}
			img.bitstream, img.width, img.height = &chunk, width, height
		case webpChunkVP8X, webpChunkANMF:
			return img, fmt.Errorf("%w: %q chunk inside an image", ErrInvalidWebP, chunk.name)
		default:
			// Metadata, unknown chunks, and an ANIM chunk in a file whose
			// animation flag is clear, which readers must ignore.
			result.SegmentsRemoved++
		}
	}
	if img.bitstream == nil {
		return img, fmt.Errorf("%w: no image bitstream", ErrInvalidWebP)
	}
	if img.alpha != nil && img.bitstream.name == webpChunkVP8L {
		// Lossless images carry their own alpha, so decoders ignore this one.
		img.alpha = nil
		result.SegmentsRemoved++
	}
	if img.alpha != nil {
		plane, ok := webpAlphaPlane(img.alpha.payload, uint64(img.width)*uint64(img.height))
		if !ok {
			return img, fmt.Errorf("%w: bad ALPH chunk", ErrInvalidWebP)
		}
		img.alpha.payload = plane
	}
	return img, nil
}

// webpAlphaPlane checks an ALPH payload (section 2.7.1.2). It clears the
// reserved bits of the header byte and cuts an uncompressed plane to the one
// byte per pixel that decoders read.
func webpAlphaPlane(p []byte, pixels uint64) ([]byte, bool) {
	const (
		reserved, preprocessing, compression = 0xc0, 0x30, 0x03

		levelReduction, lossless = 0x10, 1
	)
	if p[0]&preprocessing > levelReduction || p[0]&compression > lossless {
		return nil, false
	}
	size := uint64(len(p))
	if p[0]&compression == 0 {
		if size <= pixels {
			return nil, false
		}
		size = pixels + 1
	}
	plane := bytes.Clone(p[:size])
	plane[0] &^= reserved
	return plane, true
}

// webpBitstreamSize reads the pixel dimensions from a VP8 key frame header
// (RFC 6386 section 9.1) or a VP8L header (RFC 9649 section 3.4). It reports
// false for bytes that are not such a header, so arbitrary data cannot pass as
// a bitstream merely by using its chunk name.
func webpBitstreamSize(chunk webpChunk) (width, height uint32, ok bool) {
	p := chunk.payload
	if chunk.name == webpChunkVP8L {
		if len(p) < 5 || p[0] != 0x2f || p[4]>>5 != 0 {
			return 0, 0, false
		}
		bits := binary.LittleEndian.Uint32(p[1:5])
		return bits&0x3fff + 1, bits>>14&0x3fff + 1, true
	}
	const headerSize = 10
	if len(p) < headerSize || p[0]&1 != 0 || !bytes.Equal(p[3:6], []byte{0x9d, 0x01, 0x2a}) {
		return 0, 0, false
	}
	if firstPartition := uint24(p[:3]) >> 5; int64(firstPartition) > int64(len(p)-headerSize) {
		return 0, 0, false
	}
	width = uint32(binary.LittleEndian.Uint16(p[6:8])) & 0x3fff
	height = uint32(binary.LittleEndian.Uint16(p[8:10])) & 0x3fff
	return width, height, width > 0 && height > 0
}

// nextWebPChunk splits one chunk and its pad byte off the front of data.
func nextWebPChunk(data []byte) (webpChunk, []byte, error) {
	if len(data) < webpChunkHeaderSize {
		return webpChunk{}, nil, fmt.Errorf("%w: truncated chunk header", ErrInvalidWebP)
	}
	size := int64(binary.LittleEndian.Uint32(data[4:8]))
	padded := size + size%2
	if padded > int64(len(data)-webpChunkHeaderSize) {
		return webpChunk{}, nil, fmt.Errorf("%w: chunk size %d overruns container", ErrInvalidWebP, size)
	}
	body := data[webpChunkHeaderSize:]
	return webpChunk{name: string(data[:4]), payload: body[:size]}, body[padded:], nil
}

func appendWebPImage(out []byte, img webpImage) []byte {
	if img.alpha != nil {
		out = appendWebPChunk(out, img.alpha.name, img.alpha.payload)
	}
	return appendWebPChunk(out, img.bitstream.name, img.bitstream.payload)
}

func appendWebPChunk(out []byte, name string, payload []byte) []byte {
	out = append(out, name...)
	out = binary.LittleEndian.AppendUint32(out, uint32(len(payload))) //nolint:gosec // never longer than a chunk that was read
	out = append(out, payload...)
	if len(payload)%2 != 0 {
		out = append(out, 0)
	}
	return out
}

func uint24(b []byte) uint32 {
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16
}
