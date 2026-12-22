// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package fileinspect

import (
	"bytes"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/testrand"
)

// prefixKindUnscreened is PrefixKind without its first-byte screen.
func prefixKindUnscreened(data []byte) string {
	for _, sig := range signatures {
		if len(data) < sig.minSize || len(data) < sig.offset || !bytes.HasPrefix(data[sig.offset:], []byte(sig.magic)) {
			continue
		}
		if sig.kind == kindBzip2 && (!bytes.HasPrefix(data, []byte("BZh")) || data[3] < '1' || data[3] > '9') {
			continue
		}
		return sig.kind
	}
	if len(data) >= 2 && data[0]&15 == 8 && data[0]>>4 <= 7 && data[1]&0x20 == 0 && (int(data[0])*256+int(data[1]))%31 == 0 {
		return kindZlib
	}
	return ""
}

func TestPrefixKindFirstByteScreen(t *testing.T) {
	check := func(data []byte) string {
		t.Helper()
		got, want := PrefixKind(data), prefixKindUnscreened(data)
		if want != "" && len(data) >= 2 && len(data) < tarBlockSize && !PrefixPossible(data[0], data[1]) {
			t.Fatalf("PrefixPossible rejects %x, which starts a %s", data[:2], want)
		}
		if got != want {
			t.Fatalf("PrefixKind(%d bytes starting %x) = %q, want %q", len(data), data[:min(len(data), 8)], got, want)
		}
		return got
	}
	check(nil)
	kinds := map[string]bool{}
	for _, sig := range signatures {
		for _, size := range []int{len(sig.magic) + sig.offset, max(sig.minSize, 16), tarBlockSize, tarBlockSize + 40} {
			data := make([]byte, max(size, sig.offset+len(sig.magic)))
			if sig.kind == kindBzip2 {
				copy(data, "BZh9")
			}
			copy(data[sig.offset:], sig.magic)
			kinds[check(data)] = true
			for cut := range min(len(data), 16) {
				check(data[:cut])
			}
		}
		if !kinds[sig.kind] {
			t.Fatalf("no sample identified as %s", sig.kind)
		}
	}
	for a := range 256 { // every two-byte zlib candidate
		for b := range 256 {
			kinds[check([]byte{byte(a & 0xff), byte(b & 0xff), 0, 0})] = true
		}
	}
	if !kinds[kindZlib] {
		t.Fatal("no zlib header identified")
	}
	if PrefixPossible('a', 'b') {
		t.Fatal("ordinary text can start a signature")
	}
	rng := testrand.New(1, 2)
	for range 20000 {
		data := make([]byte, rng.IntN(600))
		for i := range data {
			data[i] = byte(rng.Uint32() & 0xff)
		}
		check(data)
	}
}
