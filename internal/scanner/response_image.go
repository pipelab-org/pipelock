// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/media"
)

// maxICCProfileBytes bounds a decompressed color profile. Printer profiles, the
// largest in use, are a few megabytes. The same amount bounds all the
// compressed text of one image together.
const maxICCProfileBytes = 8 << 20

var errDecompressedTextTooLarge = errors.New("decompressed text exceeds its size limit")

// IsVerifiedImageResponseBody reports whether body is one complete PNG or JPEG
// with no trailing bytes. It inspects the bytes rather than trusting MIME data.
func IsVerifiedImageResponseBody(body []byte) bool {
	return isCompletePNG(body) || isCompleteJPEG(body)
}

func responseImageMetadata(body []byte) ([]byte, bool, error) {
	switch {
	case isCompletePNG(body):
		metadata, err := pngResponseMetadata(body)
		return metadata, true, err
	case isCompleteJPEG(body):
		metadata, err := jpegResponseMetadata(body)
		return metadata, true, err
	}
	return nil, false, nil
}

// verifiedDrawingData reports whether body is a WebP or GIF that holds only
// the parts needed to draw it: metadata removal parses it and leaves it as is.
func verifiedDrawingData(body []byte) bool {
	mediaType := media.DetectType(body)
	if mediaType != "image/webp" && mediaType != "image/gif" {
		return false
	}
	stripped, err := media.StripMetadata(mediaType, body)
	return err == nil && !stripped.Changed()
}

// readableRuns returns the runs of printable text in data that are at least
// binaryResponseTextRunMinBytes long. Compressed data holds short runs by
// chance; joining and decoding those costs several times more than scanning
// prose of the same size, and finds nothing a reader would see as text.
func readableRuns(ctx context.Context, data []byte) (string, error) {
	var out strings.Builder
	start, nextCheck := 0, 0
	flush := func(end int) {
		if end-start < binaryResponseTextRunMinBytes {
			return
		}
		if out.Len() > 0 {
			out.WriteString("\n\ufffd\n")
		}
		out.Write(data[start:end])
	}
	for i := 0; i < len(data); {
		if i >= nextCheck {
			nextCheck = i + responseBodyContextCheckBytes
			if ctx != nil && ctx.Err() != nil {
				return "", ctx.Err()
			}
		}
		r, size := utf8.DecodeRune(data[i:])
		if !isPrintableResponseRune(r, size) {
			flush(i)
			start = i + size
		}
		i += size
	}
	flush(len(data))
	return out.String(), nil
}

func hasResponseImageSignature(body []byte) bool {
	return bytes.HasPrefix(body, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) ||
		bytes.HasPrefix(body, []byte{0xff, 0xd8})
}

func pngResponseMetadata(body []byte) ([]byte, error) {
	var metadata bytes.Buffer
	sawProfile, textLeft := false, maxICCProfileBytes
	for pos := 8; pos < len(body); {
		length := int(binary.BigEndian.Uint32(body[pos : pos+4]))
		chunkType := string(body[pos+4 : pos+8])
		payload := body[pos+8 : pos+8+length]

		switch chunkType {
		case "tEXt", "eXIf":
			appendImageMetadata(&metadata, payload)
		case "zTXt":
			decoded, err := decodePNGCompressedText(payload, min(len(body), textLeft))
			if err != nil {
				return nil, fmt.Errorf("PNG zTXt metadata: %w", err)
			}
			textLeft = max(0, textLeft-len(decoded))
			appendImageMetadata(&metadata, decoded)
		case "iTXt":
			decoded, err := decodePNGInternationalText(payload, min(len(body), textLeft))
			if err != nil {
				return nil, fmt.Errorf("PNG iTXt metadata: %w", err)
			}
			textLeft = max(0, textLeft-len(decoded))
			appendImageMetadata(&metadata, decoded)
		case "IHDR", "PLTE", "IDAT", "IEND", "tRNS", "acTL", "fcTL", "fdAT":
		case "iCCP":
			if sawProfile {
				return nil, errors.New("PNG has more than one iCCP chunk")
			}
			sawProfile = true
			// Decoders ignore a damaged profile, so read that one as it stands.
			// A profile too large to read in full fails the scan.
			decoded, err := decodePNGCompressedText(payload, maxICCProfileBytes)
			if errors.Is(err, errDecompressedTextTooLarge) {
				return nil, fmt.Errorf("PNG iCCP metadata: %w", err)
			}
			if err == nil {
				payload = decoded
			}
			appendReadableRuns(&metadata, payload)
		default:
			appendReadableRuns(&metadata, payload)
		}

		pos += 12 + length
	}
	return metadata.Bytes(), nil
}

func decodePNGCompressedText(payload []byte, limit int) ([]byte, error) {
	separator := bytes.IndexByte(payload, 0)
	if separator < 1 || len(payload)-separator < 3 || payload[separator+1] != 0 {
		return nil, fmt.Errorf("malformed compressed text chunk")
	}
	text, err := boundedZlibText(payload[separator+2:], limit)
	if err != nil {
		return nil, err
	}
	result := make([]byte, 0, separator+1+len(text))
	result = append(result, payload[:separator]...)
	result = append(result, '\n')
	result = append(result, text...)
	return result, nil
}

func decodePNGInternationalText(payload []byte, limit int) ([]byte, error) {
	keywordEnd := bytes.IndexByte(payload, 0)
	if keywordEnd < 1 || len(payload)-keywordEnd < 5 {
		return nil, fmt.Errorf("malformed international text chunk")
	}
	rest := payload[keywordEnd+1:]
	compressionFlag := rest[0]
	compressionMethod := rest[1]
	rest = rest[2:]
	languageEnd := bytes.IndexByte(rest, 0)
	if languageEnd < 0 {
		return nil, fmt.Errorf("missing language separator")
	}
	language := rest[:languageEnd]
	rest = rest[languageEnd+1:]
	translatedEnd := bytes.IndexByte(rest, 0)
	if translatedEnd < 0 {
		return nil, fmt.Errorf("missing translated-keyword separator")
	}
	translated := rest[:translatedEnd]
	text := rest[translatedEnd+1:]

	switch compressionFlag {
	case 0:
		if compressionMethod != 0 {
			return nil, fmt.Errorf("unsupported compression method %d", compressionMethod)
		}
	case 1:
		if compressionMethod != 0 {
			return nil, fmt.Errorf("unsupported compression method %d", compressionMethod)
		}
		decoded, err := boundedZlibText(text, limit)
		if err != nil {
			return nil, err
		}
		text = decoded
	default:
		return nil, fmt.Errorf("invalid compression flag %d", compressionFlag)
	}

	var result bytes.Buffer
	appendImageMetadata(&result, payload[:keywordEnd])
	appendImageMetadata(&result, language)
	appendImageMetadata(&result, translated)
	appendImageMetadata(&result, text)
	return result.Bytes(), nil
}

func boundedZlibText(compressed []byte, limit int) ([]byte, error) {
	reader, err := zlib.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, fmt.Errorf("invalid compressed text: %w", err)
	}
	defer func() { _ = reader.Close() }()

	decoded, err := io.ReadAll(io.LimitReader(reader, int64(limit)+1))
	if err != nil {
		return nil, fmt.Errorf("reading compressed text: %w", err)
	}
	if len(decoded) > limit {
		return nil, errDecompressedTextTooLarge
	}
	return decoded, nil
}

func jpegResponseMetadata(body []byte) ([]byte, error) {
	if len(body) < 2 || body[0] != 0xff || body[1] != 0xd8 {
		return nil, fmt.Errorf("missing JPEG start marker")
	}
	var metadata bytes.Buffer
	for pos := 2; pos < len(body); {
		if body[pos] != 0xff {
			return nil, fmt.Errorf("JPEG marker missing at offset %d", pos)
		}
		for pos < len(body) && body[pos] == 0xff {
			pos++
		}
		if pos >= len(body) {
			return nil, fmt.Errorf("truncated JPEG marker")
		}
		marker := body[pos]
		pos++
		if marker >= 0xd0 && marker <= 0xd8 || marker == 0x01 {
			continue
		}
		if marker == 0xd9 {
			return nil, fmt.Errorf("JPEG ended before scan data")
		}
		if len(body)-pos < 2 {
			return nil, fmt.Errorf("truncated JPEG segment length")
		}
		segmentLength := int(binary.BigEndian.Uint16(body[pos : pos+2]))
		if segmentLength < 2 || segmentLength > len(body)-pos {
			return nil, fmt.Errorf("invalid JPEG segment length %d", segmentLength)
		}
		segmentEnd := pos + segmentLength
		payload := body[pos+2 : segmentEnd]
		switch {
		case marker == 0xfe || marker == 0xe1 || marker == 0xe2 || marker == 0xed:
			appendImageMetadata(&metadata, payload)
		case marker >= 0xe0 && marker <= 0xef:
			appendReadableRuns(&metadata, payload)
		}
		if marker == 0xda {
			return metadata.Bytes(), nil
		}
		pos = segmentEnd
	}
	return nil, fmt.Errorf("JPEG scan marker missing")
}

// appendReadableRuns adds the text inside a mostly binary segment.
func appendReadableRuns(dst *bytes.Buffer, payload []byte) {
	runs, _ := readableRuns(context.Background(), payload)
	appendImageMetadata(dst, []byte(runs))
}

func appendImageMetadata(dst *bytes.Buffer, value []byte) {
	if len(value) == 0 {
		return
	}
	if dst.Len() > 0 {
		dst.WriteByte('\n')
	}
	_, _ = dst.Write(value)
}
