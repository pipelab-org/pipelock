// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package fileinspect

import "bytes"

const (
	kindZIP      = "ZIP"
	kindGzip     = "gzip"
	kindZlib     = "zlib"
	kindBzip2    = "bzip2"
	kindTar      = "tar"
	tarBlockSize = 512 // POSIX ustar and GNU tar logical record size.
)

type signatureSearch uint8

const (
	prefixOnly signatureSearch = iota
	anywhere
	nearEnd
)

// PKWARE APPNOTE 4.3.7 and 4.3.16, 7zFormat.txt, RAR technote,
// RFC 1952 and RFC 8878, bzip2 block format, POSIX ustar and GNU tar,
// XZ file format and LZ4 frame format.
var signatures = [...]struct {
	kind, magic     string
	offset, minSize int
	search          signatureSearch
}{
	{kindZIP, "PK\x03\x04", 0, 0, anywhere},
	{kindZIP, "PK\x05\x06", 0, 0, nearEnd},
	{"7z", "7z\xbc\xaf\x27\x1c", 0, 0, anywhere},
	{"RAR", "Rar!\x1a\x07\x00", 0, 0, anywhere},
	{"RAR", "Rar!\x1a\x07\x01\x00", 0, 0, anywhere},
	{kindGzip, "\x1f\x8b\x08", 0, 10, prefixOnly},
	{kindBzip2, "\x31\x41\x59\x26\x53\x59", 4, 10, prefixOnly},
	{kindTar, "ustar\x0000", 257, tarBlockSize, prefixOnly},
	{kindTar, "ustar  \x00", 257, tarBlockSize, prefixOnly},
	{"zstd", "\x28\xb5\x2f\xfd", 0, 0, prefixOnly},
	{"xz", "\xfd\x37\x7a\x58\x5a\x00", 0, 0, prefixOnly},
	{"LZ4", "\x04\x22\x4d\x18", 0, 0, prefixOnly},
}

// prefixFirstBytes holds the first byte of every wrapper that PrefixKind can
// identify in fewer than tarBlockSize bytes.
var prefixFirstBytes = func() (first [256]bool) {
	for _, sig := range signatures {
		switch {
		case sig.offset == 0:
			first[sig.magic[0]] = true
		case sig.kind == kindBzip2:
			first['B'] = true
		}
	}
	for b := 0x08; b <= 0x78; b += 0x10 { // zlib CMF: CM 8, CINFO 0 to 7
		first[b] = true
	}
	return first
}()

// PrefixKind identifies a wrapper at the start of a decoded view. A zlib
// match is a candidate until InspectPrefix confirms it with a bounded read.
func PrefixKind(data []byte) string {
	// Most callers pass text or noise. Every signature below tarBlockSize
	// starts at offset 0 with one of a few bytes.
	if len(data) == 0 || !prefixFirstBytes[data[0]] && len(data) < tarBlockSize {
		return ""
	}
	for _, sig := range signatures {
		if len(data) < sig.minSize || !bytes.HasPrefix(data[sig.offset:], []byte(sig.magic)) {
			continue
		}
		if sig.kind == kindBzip2 && (!bytes.HasPrefix(data, []byte("BZh")) || data[3] < '1' || data[3] > '9') {
			continue
		}
		return sig.kind
	}
	if zlibHeader(data) {
		return kindZlib
	}
	return ""
}

// leadingPairs marks the first two bytes that every signature at offset zero,
// or every zlib header, can start with. bzip2's own leading magic is "BZ".
var leadingPairs = func() [1 << 16 / 64]uint64 {
	var pairs [1 << 16 / 64]uint64
	mark := func(first, second byte) {
		pair := uint(first)<<8 | uint(second)
		pairs[pair/64] |= 1 << (pair % 64)
	}
	mark('B', 'Z')
	for _, sig := range signatures {
		if sig.offset == 0 {
			mark(sig.magic[0], sig.magic[1])
		}
	}
	for pair := range 1 << 16 {
		header := []byte{byte(pair >> 8), byte(pair & 0xff)}
		if zlibHeader(header) {
			mark(header[0], header[1])
		}
	}
	return pairs
}()

// PrefixPossible reports whether PrefixKind can name a kind for some data
// that starts with these two bytes and is shorter than a tar record. False
// proves it returns "" for all such data.
func PrefixPossible(first, second byte) bool {
	pair := uint(first)<<8 | uint(second)
	return leadingPairs[pair/64]&(1<<(pair%64)) != 0
}

// RFC 1950: DEFLATE, CINFO <= 7, FDICT clear, and a valid FCHECK.
func zlibHeader(data []byte) bool {
	return len(data) >= 2 && data[0]&15 == 8 && data[0]>>4 <= 7 && data[1]&0x20 == 0 && (int(data[0])*256+int(data[1]))%31 == 0
}

// Kind additionally searches for ZIP, 7z and RAR self-extractors. APPNOTE
// 4.3.16 limits the end-record search to the fixed record and its uint16 comment.
func Kind(data []byte) string {
	prefix := PrefixKind(data)
	if prefix != "" && prefix != kindZlib {
		return prefix
	}
	if kind := embeddedKind(data, true); kind != "" {
		return kind
	}
	return prefix
}

// embeddedKind also checks the full member for end records when verifying that
// a ZIP member accepted as binary doesn't contain an embedded archive.
func embeddedKind(data []byte, boundEnd bool) string {
	for _, sig := range signatures {
		if sig.search == prefixOnly {
			continue
		}
		window := data
		if boundEnd && sig.search == nearEnd {
			window = data[max(0, len(data)-endHeaderBytes-65535):]
		}
		if bytes.Contains(window, []byte(sig.magic)) {
			return sig.kind
		}
	}
	return ""
}

func embeddedArchive(data []byte) bool {
	return embeddedKind(data, false) != ""
}
