// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"reflect"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestDR482AssembledPredecodeDifferential(t *testing.T) {
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	// Add healthcare-like finite shape rules (including [^0-9]-prefixed phone shape)
	// and a keyword-gated rule to exercise all branches of runPredecoded.
	cfg.DLP.Patterns = append(cfg.DLP.Patterns,
		config.DLPPattern{
			Name:     "Synthetic Phone Shape",
			Regex:    `(?:^|[^0-9])(?:\+?1[\s\-\.]?)?(?:\((?:[2-46-9]\d{2}|5[0-46-9]\d|55[0-46-9])\)[\s\-\.]?|(?:[2-46-9]\d{2}|5[0-46-9]\d|55[0-46-9])[\s\-\.])(?:[2-46-9]\d{2}|5[0-46-9]\d|55[0-46-9])[\s\-\.]\d{4}\b`,
			Severity: config.SeverityMedium,
		},
		config.DLPPattern{
			Name:     "Synthetic DEA Shape",
			Regex:    `\b[ABFMPRSX][A-Z9]\d{7}\b`,
			Severity: config.SeverityCritical,
		},
		config.DLPPattern{
			Name:     "Synthetic Keyword Token",
			Regex:    `\bKWTOK-[0-9]{8}\b`,
			Severity: config.SeverityHigh,
			Keywords: []string{"secretkey"},
		},
	)
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)

	ghp := "ghp_" + strings.Repeat("a", 36)
	phone := " (212) 867-5309 "
	dea := " AB1234567 "
	card := "4532" + "0151" + "1283" + "0366"
	jsonEscapedCard := `{"c":"\u0034\u0035\u0033\u0032\u0030\u0031\u0035\u0031\u0031\u0032\u0038\u0033\u0030\u0033\u0036\u0036"}`
	seed := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	invSeed := strings.ReplaceAll(seed, " ", "\u200b")

	inputs := []string{
		"pipelocktest-reader10000read_sample",
		"https://identity.examplehttps://tools.example10000mcp_http_listener",
		"deny_sample_readersha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b85510000",
		ghp,
		base64.StdEncoding.EncodeToString([]byte(ghp)),
		"x" + base64.StdEncoding.EncodeToString([]byte(phone)),
		"xx" + base64.RawURLEncoding.EncodeToString([]byte(phone)),
		"xxx" + base64.StdEncoding.EncodeToString([]byte(dea)),
		base32.StdEncoding.EncodeToString([]byte(phone)),
		hex.EncodeToString([]byte(phone)),
		card,
		"４５３２" + "０１５１" + "１２８３" + "０３６６",
		base64.StdEncoding.EncodeToString([]byte(card)),
		jsonEscapedCard,
		seed,
		strings.ReplaceAll(seed, " ", ","),
		strings.ReplaceAll(seed, " ", "-"),
		strings.ReplaceAll(seed, " ", "_"),
		strings.ReplaceAll(seed, " ", "/"),
		invSeed,
		"https://api.vendor.example/" + base64.RawURLEncoding.EncodeToString([]byte(seed)),
		"prefix secretkey KWTOK-12345678 suffix",
		"prefix KWTOK-12345678 suffix",
		string([]byte{0xff, 0xfe, 0x01, 0x02, '4', '5', '3', '2', 0x80, 'a', 'b', 'c'}),
	}

	// Reference: streaming path without WithSharedDecodes.
	disableAssembledPredecodeForTest = true
	want := make([]TextDLPResult, len(inputs))
	for i, in := range inputs {
		want[i] = sc.ScanTextForReceiptDLP(t.Context(), in)
	}
	disableAssembledPredecodeForTest = false

	// Candidate: predecoded path WITH WithSharedDecodes, twice to exercise cache hits.
	ctx, release := WithSharedDecodes(t.Context())
	defer release()
	for round := range 2 {
		for i, in := range inputs {
			got := sc.ScanTextForReceiptDLP(ctx, in)
			if !reflect.DeepEqual(got, want[i]) {
				t.Fatalf("round %d input[%d] %q:\ngot  = %+v\nwant = %+v", round, i, in, got, want[i])
			}
		}
	}
}

func TestDR482ReceiptScanCancellation(t *testing.T) {
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)

	ctx, release := WithSharedDecodes(t.Context())
	defer release()
	// Warm shared decodes on a clean input.
	sample := "pipelocktest-reader10000read_sample"
	if res := sc.ScanTextForReceiptDLP(ctx, sample); !res.Clean || res.Incomplete {
		t.Fatalf("warm scan = %+v, want clean", res)
	}
	// Canceled context must report Incomplete even when decodes are warm.
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	res := sc.ScanTextForReceiptDLP(canceled, sample)
	if !res.Incomplete || res.Clean {
		t.Fatalf("canceled scan = %+v, want Incomplete=true Clean=false", res)
	}
}
