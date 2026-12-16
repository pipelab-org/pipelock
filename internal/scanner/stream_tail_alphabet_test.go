// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// TestStreamTailAlphabetsMatchDecoders holds each stream tail alphabet to the
// bytes that both decoder families of its encoding keep. A byte the tail
// counts but a decoder deletes would be padding that fills the retained
// window while still joining two halves of an encoded value.
func TestStreamTailAlphabetsMatchDecoders(t *testing.T) {
	cases := []struct {
		name     string
		alphabet normalize.StreamTailAlphabet
		codec    int
		token    func(byte) bool
	}{
		{"hex", normalize.StreamTailHex, 0, isHexDigitByte},
		{"base64", normalize.StreamTailBase64Std, 1, func(c byte) bool { return encodedTokenBytes[encodedTokenBase64Std][c] }},
		{"base64url", normalize.StreamTailBase64URL, 2, func(c byte) bool { return encodedTokenBytes[encodedTokenBase64URL][c] }},
		{"base32", normalize.StreamTailBase32Folded, 3, func(c byte) bool { return foldedEncodedTokenBytes[encodedTokenBase32][c] }},
		{"base32hex", normalize.StreamTailBase32HexFolded, 4, func(c byte) bool { return foldedEncodedTokenBytes[encodedTokenBase32Hex][c] }},
	}
	for _, tc := range cases {
		codec := &reassemblyCodecs[tc.codec]
		if codec.name != tc.name {
			t.Fatalf("reassembly codec %d is %q, want %q", tc.codec, codec.name, tc.name)
		}
		for c := range 256 {
			b := byte(c)
			kept := codec.values[b] >= 0 && tc.token(b)
			if got := tc.alphabet.Contains(b); got != kept {
				t.Errorf("%s: tail counts %q = %v, decoders keep it = %v", tc.name, b, got, kept)
			}
		}
	}
}
