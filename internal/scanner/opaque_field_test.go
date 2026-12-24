// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/binary"
	"math/rand/v2"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func opaqueFieldNoise(n int) string {
	out := make([]byte, n)
	_, _ = rand.NewChaCha8([32]byte{9}).Read(out)
	// A fixed media prefix keeps the noise from starting like an archive.
	copy(out, "\x89PNG\r\n\x1a\n")
	return string(out)
}

func TestLargeOpaqueField(t *testing.T) {
	noise := opaqueFieldNoise(2 * OpaqueFieldMinBytes)
	for _, tt := range []struct {
		name, text string
		want       bool
	}{
		{"empty", "", false},
		{"small binary", noise[:OpaqueFieldMinBytes], false},
		{"large binary", noise, true},
		{"large prose", strings.Repeat("ordinary prose. ", OpaqueFieldMinBytes/8), false},
		{"large accented prose", strings.Repeat("résumé für später. ", OpaqueFieldMinBytes/8), false},
		{"archive", "PK\x03\x04" + noise, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := LargeOpaqueField(tt.text); got != tt.want {
				t.Fatalf("LargeOpaqueField = %v, want %v", got, tt.want)
			}
			if got := OpaqueFieldText(t.Context(), tt.text); (got == tt.text) == tt.want {
				t.Fatalf("OpaqueFieldText kept the whole field: %v, want %v", got == tt.text, !tt.want)
			}
		})
	}
}

// Instructions in a large binary field are found as they are in a response.
func TestLargeOpaqueFieldKeepsInjectionFindings(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)
	noise := opaqueFieldNoise(4 * OpaqueFieldMinBytes)
	half := len(noise) / 2
	var wide []byte
	for _, unit := range utf16.Encode([]rune("\ufeff" + strings.Repeat("ordinary notes. ", OpaqueFieldMinBytes/16) + testInjectionPhrase)) {
		wide = binary.LittleEndian.AppendUint16(wide, unit)
	}
	for _, tt := range []struct {
		name, text string
		clean      bool
	}{
		{"noise", noise, true},
		{"phrase between samples", noise[:half] + "\x00" + testInjectionPhrase + "\x00" + noise[half:], false},
		{"phrase at the end", noise + "\x00" + testInjectionPhrase, false},
		{"UTF-16 text", string(wide), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			result := sc.ScanRequestFieldForInjection(t.Context(), tt.text)
			if result.Failed() || result.Clean != tt.clean {
				t.Fatalf("clean=%v error=%q, want clean=%v", result.Clean, result.ScanError, tt.clean)
			}
		})
	}
}
