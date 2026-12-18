// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/binary"
	"reflect"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

func referenceTokenDecode(out []decodedResult, s string, minPrefix int, classes decoderClass, probe *knownPrefixProbe) []decodedResult {
	if decoded := normalize.DecodeTags(s); decoded != s && decoded != "" {
		out = append(out, decodedResult{text: decoded, encoding: encodingUnicodeTags})
		if probe != nil {
			// The known-value pass compares tag views before and after DLP
			// normalization, and tag segments have their own extra roots.
			probe.unsupported = true
		}
	}
	out = appendTextEncodingViews(out, s)
	if normalize.ContainsTags(s) {
		// Retain soft line breaks when tags separate a textual carrier.
		out = appendTextEncodingViews(out, normalize.StripZeroWidth(s))
	}
	if classes&decoderHex != 0 {
		out = appendHexDecodes(out, s, minPrefix, probe)
		probe.finishCodec(decoderHex)
	}
	if classes&decoderBase64 != 0 {
		out = appendBase64Decodes(out, s, minPrefix, probe)
		probe.finishCodec(decoderBase64)
	}
	// Preserve the base32 modes and variant order. The class screen only
	// proves when neither alphabet has enough input for one decoded byte.
	if classes&decoderBase32 != 0 {
		if minPrefix != 0 {
			out = appendKnownBase32Views(out, s, minPrefix)
		} else {
			out = appendBase32Views(out, s, probe)
			probe.finishCodec(decoderBase32)
			if probe != nil {
				probe.extraHex = strippedBase32HexMayFit(s, probe.minimum)
			}
		}
	}
	if decoded := normalize.DecodeJSONUnicodeEscapes(s); decoded != s && decoded != "" {
		out = append(out, decodedResult{text: decoded, encoding: encodingJSONUnicode})
	}
	return out
}

func TestStreamPreparedDecoders(t *testing.T) {
	for _, unit := range []string{"Morning walk in the park ", "公園の朝日 ", "Monday, 08/04 12:34 A.M. +12.5 sunny ", "2026-12-11 totals = 22/40, 32/80. ", "The village market _ café & tea / lunch + dinner. "} {
		for _, n := range []int{0, 1, 15, 16, 64, 128, 255, 256, 300, 512, 700, 800, 1024, 2048, 4095, 4096, 4097, 64000} {
			text := strings.Repeat(unit, n/len(unit)+1)[:n]
			for _, k := range []int{0, 8, 24} {
				a, b := &knownPrefixProbe{minimum: 12}, &knownPrefixProbe{minimum: 12}
				want := referenceTokenDecode(nil, text, k, decoderClasses(text), a)
				got := decodeEncodingsByClassProbed(nil, text, k, decoderClasses(text), b)
				if !reflect.DeepEqual(want, got) || !reflect.DeepEqual(a, b) {
					t.Fatalf("order or counter drift at length %d", n)
				}
			}
		}
	}
}

// referenceFingerprint is the polynomial projection hash the stream arena can
// extend incrementally: h = h*B + (v+1) over each codec's symbol values, from
// zero. The +1 keeps a leading zero-valued symbol from vanishing.
func referenceFingerprint(text string) (out [5]assembledProjection) {
	for at := range len(text) {
		b := text[at]
		if decoderAlphabetClasses[b] == 0 {
			continue
		}
		for i := range reassemblyCodecs {
			v := reassemblyCodecs[i].values[b]
			if v >= 0 {
				out[i].hash = out[i].hash*1099511628211 + uint64(v) + 1
				out[i].symbols++
			}
		}
	}
	return out
}

func TestStreamPreparedIndexes(t *testing.T) {
	for _, s := range []string{strings.Repeat("one two café. "+"山道 ", 5000), "The day, the week. Notes (Dec 11). /Jan#morning"} {
		if assembledFingerprint(s) != referenceFingerprint(s) {
			t.Fatal("projection changed")
		}
		var a, b []textByteSpan
		walkEncodingSpans(s, func(i, j int) bool { a = append(a, textByteSpan{i, j}); return true })
		walkDelimitedTextSpans(s, isTextDLPEncodingDelimiter, func(i, j int) bool { b = append(b, textByteSpan{i, j}); return true })
		if !reflect.DeepEqual(a, b) {
			t.Fatal("offsets changed")
		}
	}
}

func TestStreamPreparedTokens(t *testing.T) {
	for _, n := range []int{0, 15, 16, 64, 128, 255, 256, 1000, maxReassembledTokenLen, maxReassembledTokenLen + 1} {
		for _, unit := range []string{"Tuesday, 9:30. / Garden + river _ path - green. ", "来週の公園 ", "SouthStation"} {
			s := strings.Repeat(unit, n/len(unit)+1)[:n]
			for _, known := range []bool{true, false} {
				p := prepareTokens(s, decoderAll, known)
				if (p != nil) != (n >= 16 && n <= maxReassembledTokenLen) {
					t.Fatalf("unexpected preparation at %d", n)
				}
				for k := range mixedToken + 1 {
					if !known && k == encodedTokenBase32Hex {
						continue
					}
					if p.token(s, k) != (*preparedTokens)(nil).token(s, k) {
						t.Fatalf("different token, kind %d length %d", k, n)
					}
				}
			}
			if prepareTokens(s, decoderBase64, false) != nil {
				t.Fatal("prepared a single family")
			}
		}
	}
}

func TestStreamAlphabetBlocks(t *testing.T) {
	// Compare the packed classifier to the scalar definition in each lane.
	for i := range 8 {
		for b := range 256 {
			var block [8]byte
			block[i] = byte(b)
			if noAlphabetBytes(binary.LittleEndian.Uint64(block[:])) != (b < 33 || b >= 128) {
				t.Fatalf("lane %d byte %d", i, b)
			}
			if (b < 33 || b >= 128) && decoderAlphabetClasses[b] != 0 {
				t.Fatal("alphabet changed")
			}
		}
	}

	for _, s := range []string{"木漏れ日 川辺 朝日 夕暮れ", "2026-12-11 morning report", "昼の park walk 山道 123. "} {
		var seen, want decoderClass
		count := 0
		for i := range len(s) {
			c := decoderAlphabetClasses[s[i]]
			if c != 0 {
				count++
			}
			want |= seen & c
			seen |= c
			if len(s)-i >= 8 {
				block := s[i : i+8]
				if noAlphabetBytes(binary.LittleEndian.Uint64([]byte(block))) && strings.IndexFunc(block, func(r rune) bool { return r >= '!' && r < 128 }) >= 0 {
					t.Fatal("classified printable ASCII as whitespace")
				}
			}
		}
		if decoderClasses(s) != want || !assembledEnoughSymbols(s, count) || assembledEnoughSymbols(s, count+1) {
			t.Fatal("different symbol count")
		}
	}
}

func TestStreamCardProjectionParity(t *testing.T) {
	shared := &sharedDecodes{}
	m := &decodingMemo{shared: shared, cardText: true}
	for _, unit := range []string{"garden walk ", "午後の予定 ", "Town\tDate\nRiver\rBridge ", "Cafe\u0301 "} {
		text := strings.Repeat(unit, 80)
		want := normalize.ForCardText(text)
		if m.normalizeCard(text) != want {
			t.Fatal("cold card projection changed")
		}
		shared.normalize(text)
		before := shared.store.retainedBytes
		if m.normalizeCard(text) != want || shared.store.retainedBytes != before {
			t.Fatal("card boundaries or retained budget changed")
		}
	}
}
