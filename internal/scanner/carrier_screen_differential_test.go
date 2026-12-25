// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"compress/gzip"
	"compress/zlib"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"io"
	"math/rand"
	"slices"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config/configtest"
	"github.com/luckyPipewrench/pipelock/internal/fileinspect"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// encodedRunSpansReference is the byte-at-a-time walk.
func encodedRunSpansReference(content string, minLen int) []encodedRunSpan {
	var out []encodedRunSpan
	start := -1
	for i := range len(content) {
		if isBase64DataByte(content[i]) {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			if end := attachBase64Padding(content, i); end-start >= minLen {
				out = append(out, encodedRunSpan{text: content[start:end], start: start, end: end})
			}
		}
		start = -1
	}
	if start >= 0 && len(content)-start >= minLen {
		out = append(out, encodedRunSpan{text: content[start:], start: start, end: len(content)})
	}
	return out
}

func TestVisitEncodedRunSpansMatchesReference(t *testing.T) {
	s := MustNew(configtest.Defaults())
	defer s.Close()
	rnd := rand.New(rand.NewSource(25)) // #nosec G404 -- deterministic property corpus.
	corpus := screenCorpus(t, s, rnd, 120)
	alphabet := []byte("aZ9+/-_== .\xff")
	for range 30000 {
		text := make([]byte, rnd.Intn(28))
		for i := range text {
			text[i] = alphabet[rnd.Intn(len(alphabet))]
		}
		corpus = append(corpus, string(text))
	}
	for _, text := range corpus {
		for _, minLen := range []int{0, 1, 2, 3, 4, 6, 8, 16} {
			want := encodedRunSpansReference(text, minLen)
			if got := extractEncodedRunSpans(text, minLen); !slices.Equal(got, want) {
				t.Fatalf("minLen %d on %q: %v, want %v", minLen, text, got, want)
			}
			if len(want) > 1 {
				var first []encodedRunSpan
				visitEncodedRunSpans(text, minLen, func(run encodedRunSpan) bool {
					first = append(first, run)
					return false
				})
				if !slices.Equal(first, want[:1]) {
					t.Fatalf("early stop on %q: %v", text, first)
				}
			}
		}
	}
}

// carrierNamesWrapper reports whether any codec the carrier decoders try names
// a wrapper, without the two-byte screen.
func carrierNamesWrapper(text string) (carrier, base32Carrier bool) {
	named := func(decoded []byte, err error) bool { return err == nil && fileinspect.PrefixKind(decoded) != "" }
	carrier = named(hex.DecodeString(text[:len(text)&^1]))
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		carrier = carrier || named(encoding.DecodeString(text))
	}
	for _, alphabet := range base32Alphabets {
		for _, encoding := range []*base32.Encoding{alphabet.raw, alphabet.padded} {
			base32Carrier = base32Carrier || named(encoding.DecodeString(normalize.ASCIIUpper(text)))
		}
	}
	return carrier, base32Carrier
}

func TestCompressionCarrierScreenNeverRejectsWrapper(t *testing.T) {
	rnd := rand.New(rand.NewSource(26)) // #nosec G404 -- deterministic property corpus.
	var wrappers [][]byte
	for _, magic := range []string{
		"PK\x03\x04rest", "PK\x05\x06rest", "7z\xbc\xaf\x27\x1c..", "Rar!\x1a\x07\x00", "Rar!\x1a\x07\x01\x00",
		"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff", "BZh9\x31\x41\x59\x26\x53\x59..", "\x28\xb5\x2f\xfd..", "\xfd\x37\x7a\x58\x5a\x00", "\x04\x22\x4d\x18.",
		"\x78\x9c", "\x78\x01\x01", "\x08\x1d", strings.Repeat("\x00", 257) + "ustar\x0000" + strings.Repeat("\x00", 300),
	} {
		wrappers = append(wrappers, []byte(magic))
	}
	for _, newWriter := range []func(io.Writer) io.WriteCloser{
		func(w io.Writer) io.WriteCloser { return gzip.NewWriter(w) },
		func(w io.Writer) io.WriteCloser { return zlib.NewWriter(w) },
	} {
		var b strings.Builder
		w := newWriter(&b)
		_, _ = w.Write([]byte("the queue drains before the report is written"))
		_ = w.Close()
		wrappers = append(wrappers, []byte(b.String()))
	}
	named := 0
	check := func(text string) {
		t.Helper()
		if len(text) < 3 {
			return
		}
		carrier, base32Carrier := carrierNamesWrapper(text)
		if carrier {
			named++
			if !compressionCarrierPossible(text) {
				t.Fatalf("carrier %q screened out", text)
			}
		}
		if base32Carrier && len(text) >= 4 {
			named++
			if !compressionBase32Possible(text) {
				t.Fatalf("base32 carrier %q screened out", text)
			}
		}
	}
	for _, raw := range wrappers {
		if fileinspect.PrefixKind(raw) == "" {
			t.Fatalf("fixture %q names no wrapper", raw)
		}
		for _, text := range []string{
			hex.EncodeToString(raw), strings.ToUpper(hex.EncodeToString(raw)),
			base64.StdEncoding.EncodeToString(raw), base64.RawStdEncoding.EncodeToString(raw),
			base64.URLEncoding.EncodeToString(raw), base64.RawURLEncoding.EncodeToString(raw),
			base32.StdEncoding.EncodeToString(raw), strings.ToLower(base32.StdEncoding.EncodeToString(raw)),
			base32.HexEncoding.EncodeToString(raw), strings.ToLower(base32.HexEncoding.EncodeToString(raw)),
			"\r\n" + base64.StdEncoding.EncodeToString(raw),
		} {
			check(text)
			for cut := 1; cut < min(4, len(text)); cut++ {
				check(text[:cut] + "\n" + text[cut:])
			}
		}
	}
	if named == 0 {
		t.Fatal("no wrapper was exercised")
	}
	alphabet := []byte("PKUEsDHx4Zz01789aBcCfFQ+/-_=\r\n\xff ")
	for range 200000 {
		text := make([]byte, 3+rnd.Intn(14))
		for i := range text {
			text[i] = alphabet[rnd.Intn(len(alphabet))]
		}
		check(string(text))
	}
	// Every two-byte start agrees with the full identifier.
	for pair := range 1 << 16 {
		data := []byte{byte(pair >> 8), byte(pair & 0xff)}
		if fileinspect.PrefixKind(data) != "" && !fileinspect.PrefixPossible(data[0], data[1]) {
			t.Fatalf("PrefixPossible rejects %x", data)
		}
	}
}
