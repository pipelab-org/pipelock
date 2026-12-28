// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package media

import (
	"bytes"
	"encoding/binary"
)

// DetectType returns a media type only when the leading bytes contain a
// structurally plausible image, audio, or video header. Sixteen bytes are enough
// for every type except an AVIF whose first brand is generic, so streaming
// callers can classify one bounded prefix.
func DetectType(body []byte) string {
	if len(body) >= 3 && bytes.Equal(body[:3], []byte{0xff, 0xd8, 0xff}) {
		return "image/jpeg"
	}
	if len(body) >= 8 && bytes.Equal(body[:8], []byte("\x89PNG\r\n\x1a\n")) {
		return "image/png"
	}
	if hasGIFHeader(body) && binary.LittleEndian.Uint16(body[6:8]) > 0 && binary.LittleEndian.Uint16(body[8:10]) > 0 {
		return "image/gif"
	}
	if len(body) >= 14 && bytes.Equal(body[:2], []byte("BM")) &&
		bytes.Equal(body[6:10], []byte{0, 0, 0, 0}) && binary.LittleEndian.Uint32(body[10:14]) >= 14 {
		return "image/bmp"
	}
	if len(body) >= 16 && bytes.Equal(body[:4], []byte("RIFF")) && bytes.Equal(body[8:12], []byte("WEBP")) &&
		(bytes.Equal(body[12:16], []byte("VP8 ")) || bytes.Equal(body[12:16], []byte("VP8L")) || bytes.Equal(body[12:16], []byte("VP8X"))) {
		return "image/webp"
	}
	if len(body) >= 4 && (bytes.Equal(body[:4], []byte{0, 0, 1, 0}) || bytes.Equal(body[:4], []byte{0, 0, 2, 0})) {
		return "image/x-icon"
	}
	if len(body) >= 12 && bytes.Equal(body[:4], []byte("FORM")) && bytes.Equal(body[8:12], []byte("AIFF")) {
		return "audio/aiff"
	}
	if validID3Header(body) {
		return "audio/mpeg"
	}
	if len(body) >= 8 && bytes.Equal(body[:8], []byte("MThd\x00\x00\x00\x06")) {
		return "audio/midi"
	}
	if len(body) >= 12 && bytes.Equal(body[:4], []byte("RIFF")) {
		switch string(body[8:12]) {
		case "AVI ":
			return "video/avi"
		case "WAVE":
			return "audio/wave"
		}
	}
	if len(body) >= 12 && binary.BigEndian.Uint32(body[:4]) >= 12 && bytes.Equal(body[4:8], []byte("ftyp")) {
		// "mif1" and "msf1" name any HEIF image or sequence, so the compatible
		// brands decide. A prefix too short to hold them stays video.
		if isAVIFBrand(body[8:12]) || (isHEIFBrand(body[8:12]) && declaresAVIF(body)) {
			return "image/avif"
		}
		return "video/mp4"
	}
	if len(body) >= 4 && bytes.Equal(body[:4], []byte{0x1a, 0x45, 0xdf, 0xa3}) {
		return "video/webm"
	}
	if len(body) >= 12 && bytes.Equal(body[:4], []byte(".snd")) && binary.BigEndian.Uint32(body[4:8]) >= 24 {
		return "audio/basic"
	}
	return ""
}

func validID3Header(body []byte) bool {
	if len(body) < 10 || !bytes.Equal(body[:3], []byte("ID3")) || body[3] < 2 || body[3] > 4 ||
		body[4] == 0xff || body[5]&0x0f != 0 {
		return false
	}
	for _, b := range body[6:10] {
		if b&0x80 != 0 {
			return false
		}
	}
	return true
}

// hasGIFHeader reports whether body starts with a GIF signature and a screen
// descriptor that leads into a color table or a block, as text after the
// signature doesn't.
func hasGIFHeader(body []byte) bool {
	return len(body) >= 14 && (bytes.HasPrefix(body, []byte("GIF87a")) || bytes.HasPrefix(body, []byte("GIF89a"))) &&
		// A global color table (the high bit, which no ASCII byte has) follows
		// the header directly, so byte 13 is a color, not a block marker.
		(body[10]&0x80 != 0 || body[13] == 0x2c || body[13] == 0x21 || body[13] == 0x3b)
}

// hasIconDirectory reports whether body is an ICO or CUR file whose directory
// fits in it and whose first image starts after the directory and inside body.
// The four-byte signature alone could lead into anything.
func hasIconDirectory(body []byte) bool {
	const header, entry = 6, 16
	if DetectType(body) != "image/x-icon" || len(body) < header+entry {
		return false
	}
	end := header + entry*int(binary.LittleEndian.Uint16(body[4:6]))
	first := uint64(binary.LittleEndian.Uint32(body[header+12 : header+entry]))
	return end > header && first >= uint64(end) && first < uint64(len(body))
}

// isHEIFBrand reports whether a brand names the container AVIF shares with
// other still image codecs, without naming the codec.
func isHEIFBrand(brand []byte) bool {
	return bytes.Equal(brand, []byte("mif1")) || bytes.Equal(brand, []byte("msf1"))
}

// isAVIFBrand reports whether an ISO base media file brand names an AVIF still
// image or image sequence. AVIF shares its container with MP4.
func isAVIFBrand(brand []byte) bool {
	return bytes.Equal(brand, []byte("avif")) || bytes.Equal(brand, []byte("avis"))
}

// declaresAVIF reports whether the leading ftyp box names an AVIF brand, either
// as its major brand or, after a generic image brand, as a compatible one. A
// video that also lists an AVIF brand stays video.
func declaresAVIF(body []byte) bool {
	if len(body) < 16 || !bytes.Equal(body[4:8], []byte("ftyp")) {
		return false
	}
	size := uint64(binary.BigEndian.Uint32(body[:4]))
	if size < 16 || size > uint64(len(body)) {
		return false
	}
	if isAVIFBrand(body[8:12]) {
		return true
	}
	// Bytes 12 to 16 are the minor version, not a brand.
	for i := 16; isHEIFBrand(body[8:12]) && uint64(i)+4 <= size; i += 4 {
		if isAVIFBrand(body[i : i+4]) {
			return true
		}
	}
	return false
}
