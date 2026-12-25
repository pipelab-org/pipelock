// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package media

import (
	"net/http"
	"strings"
)

// DescribeBytes names what a response body actually is, using the WHATWG MIME
// sniffing algorithm that net/http implements. It lets a type-mismatch block
// say what the upstream sent (for example image/webp or text/html) instead of
// only that the declared type was wrong. It returns just the media type,
// without parameters.
func DescribeBytes(body []byte) string {
	if len(body) == 0 {
		return "empty"
	}
	sniffed := http.DetectContentType(body)
	if i := strings.IndexByte(sniffed, ';'); i >= 0 {
		sniffed = sniffed[:i]
	}
	return strings.TrimSpace(sniffed)
}

// strippedFormats maps each declared type StripMetadata parses, including
// aliases in use, to the registered type of its format. A body declared as one
// of these but carrying another format fails that parse.
var strippedFormats = map[string]string{
	"image/jpeg":  "image/jpeg",
	"image/jpg":   "image/jpeg",
	"image/pjpeg": "image/jpeg",
	"image/png":   "image/png",
	"image/x-png": "image/png",
	"image/apng":  "image/png",
	"image/webp":  "image/webp",
	"image/gif":   "image/gif",
}

// StripsMetadata reports whether StripMetadata rewrites bodies of this type.
// It returns every other type unread.
func StripsMetadata(contentType string) bool {
	return strippedFormats[canonicalMediaType(contentType)] != ""
}

// sniffableRasterTypes are the formats DetectType validates by their full
// container header, not a short prefix. ICO is excluded because its
// signature is four bytes that arbitrary data can start with.
var sniffableRasterTypes = map[string]bool{"image/jpeg": true, "image/png": true, "image/gif": true, "image/webp": true, "image/bmp": true}

// StripType returns the media type to strip a body as. Some CDNs serve one
// raster format under another's Content-Type, such as WebP as PNG; browsers
// render it from the bytes, but parsing it as the declared format fails its
// signature check.
// When the declared type is one StripMetadata parses and the bytes are
// recognizably a different raster format the operator allows, the body is
// handled as the format its bytes prove. Anything else, including SVG, HTML
// and unrecognized bytes, keeps the declared type so the signature check
// still refuses it.
func StripType(declared string, body []byte, allowed func(string) bool) string {
	format := strippedFormats[canonicalMediaType(declared)]
	if format == "" {
		return declared
	}
	// DetectType checks each format's whole header, where the WHATWG sniffer
	// behind DescribeBytes accepts short prefixes such as "BM" or "GIF89a"
	// that any payload can begin with. A relabeled body is therefore treated
	// exactly like an honestly labeled one of the proven type, never looser.
	sniffed := DetectType(body)
	if sniffed == format || !sniffableRasterTypes[sniffed] || allowed == nil || !allowed(sniffed) {
		return declared
	}
	return sniffed
}

// MislabeledDisallowed reports what a body really is when it is declared as a
// type StripMetadata parses but is neither that format nor a raster format the
// operator allows (checked by full header, see StripType). StripMetadata's
// signature check refuses exactly these bodies, but only when stripping runs, so
// callers must block on this regardless of that setting; otherwise turning
// stripping off would admit ICO, audio, video, markup or any other bytes
// under the allowed label. The second result is false when the body may pass.
func MislabeledDisallowed(declared string, body []byte, allowed func(string) bool) (string, bool) {
	format := strippedFormats[canonicalMediaType(declared)]
	if format == "" || len(body) == 0 {
		return "", false
	}
	sniffed := DetectType(body)
	if sniffed == format {
		return "", false
	}
	if sniffableRasterTypes[sniffed] && allowed != nil && allowed(sniffed) {
		return "", false
	}
	if sniffed == "" {
		sniffed = DescribeBytes(body)
	}
	return sniffed, true
}
