// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"math/rand"
	"reflect"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// The predecoded lane screen must admit exactly the lanes the streaming
// screen admits. Random encodings shift every bit phase, vary where a secret
// sits against the grammar window, and pad the text so the window edge falls
// at different offsets.
func TestDR482AssembledPredecodeRandomDifferential(t *testing.T) {
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = append(cfg.DLP.Patterns,
		config.DLPPattern{
			Name:     "Synthetic Phone Shape",
			Regex:    `(?:^|[^0-9])(?:\+?1[\s\-\.]?)?(?:\((?:[2-46-9]\d{2}|5[0-46-9]\d|55[0-46-9])\)[\s\-\.]?|(?:[2-46-9]\d{2}|5[0-46-9]\d|55[0-46-9])[\s\-\.])(?:[2-46-9]\d{2}|5[0-46-9]\d|55[0-46-9])[\s\-\.]\d{4}\b`,
			Severity: config.SeverityMedium,
		},
		config.DLPPattern{Name: "Synthetic DEA Shape", Regex: `\b[ABFMPRSX][A-Z9]\d{7}\b`, Severity: config.SeverityCritical},
		config.DLPPattern{Name: "Synthetic SSN Shape", Regex: `\b\d{3}-\d{2}-\d{4}\b`, Severity: config.SeverityHigh},
	)
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)

	secrets := []string{
		" (212) 867-5309 ", " AB1234567 ", " 123-45-6789 ", "ghp_" + strings.Repeat("Ab3dE", 7) + "wxyz1",
		"4532" + "0151" + "1283" + "0366", "Nothing sensitive here at all, ordinary words",
		"order 1234567890123 shipped", "id-0000-1111-2222-3333",
	}
	encoders := []func([]byte) string{
		base64.StdEncoding.EncodeToString, base64.RawURLEncoding.EncodeToString,
		hex.EncodeToString, base32.StdEncoding.EncodeToString,
	}
	alphabet := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	r := rand.New(rand.NewSource(482)) //nolint:gosec // deterministic test input, not security randomness
	noise := func(n int) string {
		var b strings.Builder
		for range n {
			b.WriteByte(alphabet[r.Intn(len(alphabet))])
		}
		return b.String()
	}

	var inputs []string
	for range 1500 {
		secret := secrets[r.Intn(len(secrets))]
		encoded := encoders[r.Intn(len(encoders))]([]byte(secret))
		if r.Intn(3) == 0 {
			encoded = encoders[r.Intn(len(encoders))]([]byte(encoded))
		}
		cut := r.Intn(len(encoded) + 1)
		pad := []string{"", " ", "-", ".", "/", "="}[r.Intn(6)]
		text := noise(r.Intn(160)) + pad + encoded[:cut] + pad + encoded[cut:] + pad + noise(r.Intn(80))
		if r.Intn(6) == 0 {
			text = text[:r.Intn(len(text))]
		}
		inputs = append(inputs, text)
	}

	disableAssembledPredecodeForTest = true
	want := make([]TextDLPResult, len(inputs))
	for i, in := range inputs {
		want[i] = sc.ScanTextForReceiptDLP(t.Context(), in)
	}
	disableAssembledPredecodeForTest = false

	for i, in := range inputs {
		if got := sc.ScanTextForReceiptDLP(t.Context(), in); !reflect.DeepEqual(got, want[i]) {
			t.Fatalf("input[%d] %q:\ngot  = %+v\nwant = %+v", i, in, got, want[i])
		}
	}
}
