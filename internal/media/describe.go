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

// strippedRasterTypes are the declared types StripMetadata parses by
// signature. A body declared as one of these but carrying another format
// fails that parse.
var strippedRasterTypes = map[string]bool{"image/jpeg": true, "image/jpg": true, "image/pjpeg": true, "image/png": true}

// StripsMetadata reports whether StripMetadata rewrites bodies of this type.
// It returns every other type unread.
func StripsMetadata(contentType string) bool {
	return strippedRasterTypes[canonicalMediaType(contentType)]
}

// sniffableRasterTypes are the formats DetectType validates by their full
// container header, not a short prefix. ICO is excluded because its
// signature is four bytes that arbitrary data can start with.
var sniffableRasterTypes = map[string]bool{"image/jpeg": true, "image/png": true, "image/gif": true, "image/webp": true, "image/bmp": true, "image/avif": true}

// carriesDeclared reports whether a body has the signature of its declared
// image type. known is false for a type this package can't check.
func carriesDeclared(mt string, body []byte) (ok, known bool) {
	switch mt {
	case "image/jpeg", "image/jpg", "image/pjpeg":
		return DetectType(body) == "image/jpeg", true
	case "image/png", "image/webp":
		return DetectType(body) == mt, true
	case "image/gif":
		// Decoders take the frame size when the screen size is zero, which
		// DetectType refuses for a body nobody declared to be a GIF.
		return hasGIFHeader(body), true
	case "image/avif":
		return declaresAVIF(body), true
	case "image/x-icon", "image/vnd.microsoft.icon":
		return hasIconDirectory(body), true
	default:
		return false, false
	}
}

// provenRaster reports whether a body that DetectType called sniffed may stand
// in for another declared image type. DetectType names an AVIF from a prefix;
// a whole body must also hold the box that prefix declares.
func provenRaster(sniffed string, body []byte) bool {
	return sniffableRasterTypes[sniffed] && (sniffed != "image/avif" || declaresAVIF(body))
}

// StripType returns the media type to handle a body as. Some CDNs serve one
// raster format under another's Content-Type, and favicons are often PNG
// files; browsers render them from the bytes. When the bytes are recognizably
// a different raster format the operator allows, the body is handled as the
// format its bytes prove. Anything else, including SVG, HTML and unrecognized
// bytes, keeps the declared type so MislabeledDisallowed still refuses it.
func StripType(declared string, body []byte, allowed func(string) bool) string {
	ok, known := carriesDeclared(canonicalMediaType(declared), body)
	if ok || !known {
		return declared
	}
	// DetectType checks each format's whole header, where the WHATWG sniffer
	// behind DescribeBytes accepts short prefixes such as "BM" or "GIF89a"
	// that any payload can begin with. A relabeled body is therefore treated
	// exactly like an honestly labeled one of the proven type, never looser.
	sniffed := DetectType(body)
	if !provenRaster(sniffed, body) || allowed == nil || !allowed(sniffed) {
		return declared
	}
	return sniffed
}

// MislabeledDisallowed reports what a body really is when it is declared as a
// raster type this package can check but is neither that format nor another
// raster format the operator allows (checked by full header, see StripType).
// Callers must block on this whether or not metadata removal is on; otherwise
// an allowed image label would admit audio, video, markup or any other bytes.
// The second result is false when the body may pass.
func MislabeledDisallowed(declared string, body []byte, allowed func(string) bool) (string, bool) {
	ok, known := carriesDeclared(canonicalMediaType(declared), body)
	if ok || !known || len(body) == 0 {
		return "", false
	}
	sniffed := DetectType(body)
	if provenRaster(sniffed, body) && allowed != nil && allowed(sniffed) {
		return "", false
	}
	if sniffed == "" {
		sniffed = DescribeBytes(body)
	}
	return sniffed, true
}
