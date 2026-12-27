// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package media removes metadata from image responses flowing through pipelock
// without decoding or re-encoding them.
//
// For each supported format it parses the container and rebuilds the file from
// the parts a decoder needs to draw it. Everything else is dropped, whether or
// not this package knows what it is: EXIF, XMP, IPTC, ICC profiles, comments,
// thumbnails, private and future extensions, and bytes after the end of the
// image. Compressed pixel data is copied as is, so decoded pixels are the same.
// A color-managed viewer may show different colors once an ICC profile is gone.
//
// A file that is truncated, or that decoders could read in more than one way,
// is refused rather than repaired.
//
// What stays is what drawing needs: palettes, transparency tables, Huffman and
// quantization tables, and compressed image data. None of it is checked for
// meaning, so data hidden in unused palette entries, in slack inside compressed
// data, or in the pixels themselves is not removed.
//
// Supported formats are JPEG, PNG (with APNG), WebP and GIF. Other image types,
// such as AVIF, BMP and ICO, are returned unchanged.
package media

import (
	"bytes"
	"errors"
	"math"
	"mime"
	"strings"
)

// ErrImageTooLarge is returned for input whose length does not fit the 32-bit
// sizes that these formats use.
var ErrImageTooLarge = errors.New("media: image too large to rebuild")

// StripResult describes the outcome of a metadata-strip pass.
type StripResult struct {
	// Data is the rewritten image bytes. For formats where metadata was not
	// present or the format is unsupported, Data is the original input
	// (shared, not copied).
	Data []byte

	// SegmentsRemoved counts metadata segments/chunks elided from the
	// stream. Zero does not imply unchanged bytes; use Changed for that.
	SegmentsRemoved int

	// BytesRemoved is the total number of payload bytes removed, including any
	// TrailingBytesDropped. Useful for metrics and the exposure event payload.
	BytesRemoved int

	// TrailingBytesDropped counts bytes after the end of the image (JPEG EOI,
	// PNG IEND, GIF trailer, WebP file size) that we truncated. They aren't
	// image data and decoders ignore them, but forwarding them is risky:
	// pipelock and the agent's decoder can read the extra bytes differently, and
	// anything hidden there rides through unscanned (image bodies skip text
	// scanning). Mobile JPEGs routinely tack on this padding. Counted in
	// BytesRemoved.
	TrailingBytesDropped int

	// Format is the canonical format string ("jpeg", "png", "webp", "gif", or
	// "unknown").
	Format string

	// rewritten is set when Data differs from the input. It covers rewrites that
	// remove no whole segment, such as clearing reserved bits.
	rewritten bool
}

// Changed reports whether the output differs from the input. Consumers forward
// the rewritten Data only when Changed() is true, so every kind of rewrite has
// to count here or the original body goes out instead.
func (r *StripResult) Changed() bool {
	return r.SegmentsRemoved > 0 || r.TrailingBytesDropped > 0 || r.rewritten
}

// finish records out as the rewritten form of data, or data itself when the
// two are the same.
func (r *StripResult) finish(data, out []byte) *StripResult {
	if bytes.Equal(data, out) {
		r.Data = data
		return r
	}
	r.Data, r.BytesRemoved, r.rewritten = out, len(data)-len(out), true
	return r
}

// size32 converts a length for a chunk header. StripMetadata refuses input long
// enough to be cut here, and no rewrite is longer than its input.
func size32(n int) uint32 {
	if n < 0 || n > math.MaxInt32 {
		return math.MaxInt32
	}
	return uint32(n)
}

// shortSignatureError picks the error for an input too short to hold a header:
// a mismatch when its bytes already differ from the signature, otherwise
// truncation.
func shortSignatureError(data, signature []byte, mismatch, truncated error) error {
	n := min(len(data), len(signature))
	if !bytes.Equal(data[:n], signature[:n]) {
		return mismatch
	}
	return truncated
}

// StripMetadata routes a response body to the format-specific surgeon based
// on the Content-Type header. An unknown or unsupported type returns the
// input unchanged with Format="unknown" and no error - callers enforce
// allowed-type policy upstream.
//
// The media type string may include parameters (charset, boundary); they
// are parsed and ignored.
func StripMetadata(contentType string, data []byte) (*StripResult, error) {
	if len(data) >= math.MaxInt32 {
		return nil, ErrImageTooLarge
	}
	switch strippedFormats[canonicalMediaType(contentType)] {
	case "image/jpeg":
		return stripJPEG(data)
	case "image/png":
		return stripPNG(data)
	case "image/webp":
		return stripWebP(data)
	case "image/gif":
		return stripGIF(data)
	default:
		return &StripResult{Data: data, Format: "unknown"}, nil
	}
}

// IsSignatureMismatch reports whether err means the bytes are not the declared
// format at all, as opposed to a damaged file of that format.
func IsSignatureMismatch(err error) bool {
	return errors.Is(err, ErrJPEGSignatureMismatch) || errors.Is(err, ErrPNGSignatureMismatch) ||
		errors.Is(err, ErrWebPSignatureMismatch) || errors.Is(err, ErrGIFSignatureMismatch)
}

// canonicalMediaType parses a Content-Type header and returns the lowercase
// media type portion with parameters stripped. Returns "" on parse error.
func canonicalMediaType(contentType string) string {
	if contentType == "" {
		return ""
	}
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		// Fall back to a naive split on ';' to tolerate malformed headers.
		if idx := strings.IndexByte(contentType, ';'); idx >= 0 {
			return strings.ToLower(strings.TrimSpace(contentType[:idx]))
		}
		return strings.ToLower(strings.TrimSpace(contentType))
	}
	return strings.ToLower(mt)
}
