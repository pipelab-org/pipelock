// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func base58CheckEncode78(body [78]byte) string {
	h1 := sha256.Sum256(body[:])
	h2 := sha256.Sum256(h1[:])
	raw := append(body[:], h2[:4]...)

	num := new(big.Int).SetBytes(raw)
	base := big.NewInt(58)
	rem := new(big.Int)
	var encoded []byte
	for num.Sign() > 0 {
		num.DivMod(num, base, rem)
		encoded = append(encoded, base58Alphabet[rem.Int64()])
	}
	for _, b := range raw {
		if b != 0 {
			break
		}
		encoded = append(encoded, '1')
	}
	slices.Reverse(encoded)
	return string(encoded)
}

// bip32TestVector1Master derives the published BIP-0032 Test Vector 1 master
// xprv from seed 000102030405060708090a0b0c0d0e0f and checks its SHA-256 digest
// so the test exercises an independent specification vector without embedding a
// static private-key literal in source.
func bip32TestVector1Master(t *testing.T) string {
	t.Helper()
	seed := []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}
	mac := hmac.New(sha512.New, []byte("Bitcoin seed"))
	_, _ = mac.Write(seed)
	sum := mac.Sum(nil)

	var body [78]byte
	binary.BigEndian.PutUint32(body[0:4], 0x0488ADE4)
	copy(body[13:45], sum[32:64]) // chain code
	body[45] = 0x00
	copy(body[46:78], sum[0:32]) // private key scalar
	encoded := base58CheckEncode78(body)
	digest := sha256.Sum256([]byte(encoded))
	const wantDigest = "2243ae4c730144699810edff877f309b57c9f62289420157926505582ea6d1f9"
	if got := hex.EncodeToString(digest[:]); got != wantDigest {
		t.Fatalf("BIP-0032 Test Vector 1 digest = %s, want %s", got, wantDigest)
	}
	return encoded
}

// syntheticBIP32ExtendedKey encodes a deterministic 78-byte BIP-32/49/84/SLIP-132
// payload plus its 4-byte SHA-256d Base58Check checksum at runtime so tests
// carry valid checksum fixtures without embedding static key literals.
func syntheticBIP32ExtendedKey(version uint32, keyMarker, fill byte) string {
	var body [78]byte
	binary.BigEndian.PutUint32(body[0:4], version)
	body[4] = 0x01 // depth
	for i := 5; i < 45; i++ {
		body[i] = fill + byte(i)
	}
	body[45] = keyMarker
	for i := 46; i < 78; i++ {
		body[i] = fill ^ byte(i*3+1)
	}
	return base58CheckEncode78(body)
}

func TestValidateXprv(t *testing.T) {
	t.Parallel()

	validVector1 := bip32TestVector1Master(t)
	validXprv := syntheticBIP32ExtendedKey(0x0488ADE4, 0x00, 0x11)
	validYprv := syntheticBIP32ExtendedKey(0x049D7878, 0x00, 0x22)
	validZprv := syntheticBIP32ExtendedKey(0x04B2430C, 0x00, 0x33)
	validTprv := syntheticBIP32ExtendedKey(0x04358394, 0x00, 0x44)
	validYprvSLIP := syntheticBIP32ExtendedKey(0x0295B005, 0x00, 0x55)
	validZprvSLIP := syntheticBIP32ExtendedKey(0x02AA7A99, 0x00, 0x66)

	badChecksum := validXprv[:len(validXprv)-1]
	if validXprv[len(validXprv)-1] == '1' {
		badChecksum += "2"
	} else {
		badChecksum += "1"
	}
	wrongMarker := syntheticBIP32ExtendedKey(0x0488ADE4, 0x02, 0x11)
	publicXpub := syntheticBIP32ExtendedKey(0x0488B21E, 0x02, 0x11)
	unsupportedXprvVersion := syntheticBIP32ExtendedKey(0x0488ADE5, 0x00, 0x11)
	alteredBody := ""
	for i := 4; i < len(validXprv); i++ {
		c := validXprv[i]
		if c >= 'A' && c <= 'Z' {
			alteredBody = validXprv[:i] + string(c+('a'-'A')) + validXprv[i+1:]
			break
		}
		if c >= 'a' && c <= 'z' {
			alteredBody = validXprv[:i] + string(c-('a'-'A')) + validXprv[i+1:]
			break
		}
	}
	if alteredBody == "" || alteredBody == validXprv {
		t.Fatalf("failed to flip an ASCII letter in valid xprv body: %q", validXprv)
	}

	// The default pattern's (?i) flag lets 'O' reach the validator. Raising the
	// digit before a 'z' (57) by one and writing 'O' for the 'z' is the same
	// number if 'O' counts as -1, so only the alphabet check can reject it.
	nonBase58Alias := ""
	for i := 4; i+1 < len(validXprv); i++ {
		if validXprv[i] != 'z' && validXprv[i+1] == 'z' {
			next := base58Alphabet[base58Digit[validXprv[i]]+1]
			nonBase58Alias = validXprv[:i] + string(next) + "O" + validXprv[i+2:]
			break
		}
	}
	if nonBase58Alias == "" {
		t.Fatalf("fixture has no digit followed by 'z' to alias: %q", validXprv)
	}

	tests := []struct {
		name  string
		input string
		want  bool
	}{
		{"BIP-0032 Test Vector 1 master xprv", validVector1, true},
		{"valid xprv", validXprv, true},
		{"valid yprv", validYprv, true},
		{"valid zprv", validZprv, true},
		{"valid tprv", validTprv, true},
		{"valid Yprv SLIP-132", validYprvSLIP, true},
		{"valid Zprv SLIP-132", validZprvSLIP, true},
		{"case-altered XPRV prefix", "XPRV" + validXprv[4:], true},
		{"case-altered Xprv prefix", "Xprv" + validXprv[4:], true},
		{"case-altered xPrv prefix", "xPrv" + validXprv[4:], true},
		{"case-altered YPRV prefix for yprv", "YPRV" + validYprv[4:], true},
		{"case-altered yPrv prefix for Yprv", "yPrv" + validYprvSLIP[4:], true},
		{"case-altered ZPRV prefix for zprv", "ZPRV" + validZprv[4:], true},
		{"case-altered zPrv prefix for Zprv", "zPrv" + validZprvSLIP[4:], true},
		{"case-altered TPRV prefix", "TPRV" + validTprv[4:], true},
		{"case-altered body character fails checksum", alteredBody, false},
		{"bad checksum", badChecksum, false},
		{"non-zero key marker", wrongMarker, false},
		{"unsupported version retaining xprv prefix", unsupportedXprvVersion, false},
		{"public xpub version", publicXpub, false},
		{"dummy repeated A", "xprv" + strings.Repeat("A", 107), false},
		{"dummy XPRV repeated A", "XPRV" + strings.Repeat("A", 107), false},
		{"unsupported prefix byte before prv", "aprv" + validXprv[4:], false},
		{"non-base58 body character aliasing a valid key", nonBase58Alias, false},
		{"largest base58 body decodes to unsupported version", "xprv" + strings.Repeat("z", 107), false},
		{"too short", validXprv[:110], false},
		{"too long", validXprv + "A", false},
		{"empty", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := validateXprv(tt.input); got != tt.want {
				t.Fatalf("validateXprv(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}

func TestExtendedPrivateKeyDetectionAndOverlapParity(t *testing.T) {
	t.Parallel()

	cfg := config.Defaults()
	cfg.Internal = nil
	s := MustNew(cfg)
	defer s.Close()

	validVector1 := bip32TestVector1Master(t)
	validXprv := syntheticBIP32ExtendedKey(0x0488ADE4, 0x00, 0x17)
	validZprv := syntheticBIP32ExtendedKey(0x04B2430C, 0x00, 0x29)
	validYprvSLIP := syntheticBIP32ExtendedKey(0x0295B005, 0x00, 0x3b)

	detectCases := []struct {
		name string
		text string
	}{
		{"BIP-0032 Test Vector 1 master xprv", "master=" + validVector1},
		{"plain xprv", "wallet key: " + validXprv},
		{"plain zprv", "wallet key: " + validZprv},
		{"plain SLIP-132 Yprv", "wallet key: " + validYprvSLIP},
		{"case-altered prefix XPRV", "wallet key: XPRV" + validXprv[4:]},
		{"case-altered prefix xPrv glued", "prefix" + "xPrv" + validXprv[4:] + "TrailingBase58Chars"},
		{"glued trailing base58", "prefix" + validXprv + "TrailingBase58Chars"},
		{"decoy prefix smuggling", "xprv" + strings.Repeat("A", 12) + validXprv},
		{"base64 encoded xprv", "payload=" + base64.StdEncoding.EncodeToString([]byte(validXprv))},
		{"large text with decoy and valid xprv", strings.Repeat("ordinary conversation line\n", 1500) + "xprv" + strings.Repeat("9", 18) + validXprv + "ZZZ"},
	}

	for _, tc := range detectCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := s.ScanTextForDLP(context.Background(), tc.text)
			if res.Clean || !slices.ContainsFunc(res.Matches, func(m TextDLPMatch) bool { return m.PatternName == "Extended Private Key" }) {
				t.Fatalf("expected Extended Private Key match for %s, got clean=%v matches=%+v", tc.name, res.Clean, res.Matches)
			}
		})
	}

	// Offline diff/project scan helper must also catch glued-tail and decoy-prefixed keys.
	re := regexp.MustCompile("(?i)" + config.ExtendedPrivateKeyRegex)
	for _, sample := range []string{
		validXprv + "XYZ",
		"xprv" + strings.Repeat("A", 10) + validXprv,
	} {
		if !ContextualPatternMatches(sample, re, DLPValidators[config.ValidatorXprv], false, false, nil) {
			t.Fatalf("ContextualPatternMatches missed canonical xprv in %q", sample)
		}
	}
	if ContextualPatternMatches("xprv"+strings.Repeat("A", 107), re, DLPValidators[config.ValidatorXprv], false, false, nil) {
		t.Fatal("ContextualPatternMatches matched checksum-invalid dummy xprv")
	}

	// Random base64 blobs (including explicit mixed-case lookalikes) must not false-positive.
	// Keep the full ScanTextForDLP input bounded so -race stays fast, and also
	// run the regex+validator+overlap path directly across a 4 MB base64 blob.
	makeRandomBase64 := func(rawLen int) string {
		raw := make([]byte, rawLen)
		var counter [8]byte
		var block uint64
		for off := 0; off < len(raw); off += sha256.Size {
			block++
			binary.LittleEndian.PutUint64(counter[:], block)
			sum := sha256.Sum256(counter[:])
			copy(raw[off:], sum[:])
		}
		return base64.StdEncoding.EncodeToString(raw)
	}
	blob := makeRandomBase64(64*1024) + " XPRV" + strings.Repeat("B", 107) + " xprv" + strings.Repeat("C", 107)
	res := s.ScanTextForDLP(context.Background(), blob)
	if slices.ContainsFunc(res.Findings(), func(m TextDLPMatch) bool { return m.PatternName == "Extended Private Key" }) {
		t.Fatalf("unexpected Extended Private Key false positive on random base64 blob: %+v", res.Findings())
	}
	largeBlob := makeRandomBase64(3*1024*1024) + " XPRV" + strings.Repeat("B", 107) + " xprv" + strings.Repeat("C", 107)
	if ContextualPatternMatches(largeBlob, re, DLPValidators[config.ValidatorXprv], false, false, nil) {
		t.Fatal("unexpected Extended Private Key false positive on 4 MB random base64 blob")
	}

	// Explicit (?i) prefix on a custom or overridden canonical pattern must still enable overlap retry.
	customCfg := config.Defaults()
	customCfg.Internal = nil
	customCfg.DLP.Patterns = []config.DLPPattern{
		{
			Name:      "Extended Private Key",
			Regex:     "(?i)" + config.ExtendedPrivateKeyRegex,
			Severity:  config.SeverityCritical,
			Validator: config.ValidatorXprv,
		},
	}
	customScanner := MustNew(customCfg)
	defer customScanner.Close()
	customRes := customScanner.ScanTextForDLP(context.Background(), "prefix"+validXprv+"A")
	if customRes.Clean || !slices.ContainsFunc(customRes.Matches, func(m TextDLPMatch) bool { return m.PatternName == "Extended Private Key" }) {
		t.Fatalf("explicit (?i) canonical xprv pattern missed glued key: clean=%v matches=%+v", customRes.Clean, customRes.Matches)
	}

	// Repeated checksum-failing xprv runs must finish cleanly without stalling.
	repeated := strings.Repeat("xprv", 2048)
	repRes := s.ScanTextForDLP(context.Background(), repeated)
	if slices.ContainsFunc(repRes.Findings(), func(m TextDLPMatch) bool { return m.PatternName == "Extended Private Key" }) {
		t.Fatalf("unexpected Extended Private Key match on repeated xprv run: %+v", repRes.Findings())
	}
	if ContextualPatternMatches(strings.Repeat("xprv", 32768), re, DLPValidators[config.ValidatorXprv], false, false, nil) {
		t.Fatal("unexpected Extended Private Key match on 128 KiB repeated xprv run")
	}
}

func TestVisitValidatedXprvSpans(t *testing.T) {
	t.Parallel()

	validXprv := syntheticBIP32ExtendedKey(0x0488ADE4, 0x00, 0x41)
	validZprv := syntheticBIP32ExtendedKey(0x04B2430C, 0x00, 0x52)
	upperXprv := "XPRV" + validXprv[4:]
	decoy := "xprv" + strings.Repeat("A", 107)

	text := "short xprv1234 " + decoy + " pre" + "xprv" + strings.Repeat("9", 10) + validXprv + "Tail," + upperXprv + "\n" + validZprv
	var got []string
	VisitValidatedXprvSpans(text, func(start, end int) {
		got = append(got, text[start:end])
	})
	want := []string{validXprv, upperXprv, validZprv}
	if !slices.Equal(got, want) {
		t.Fatalf("VisitValidatedXprvSpans spans = %v, want %v", got, want)
	}

	var decoyHits int
	VisitValidatedXprvSpans(decoy+" "+strings.Repeat("xprv", 40), func(int, int) {
		decoyHits++
	})
	if decoyHits != 0 {
		t.Fatalf("VisitValidatedXprvSpans reported %d hits on checksum-invalid decoys, want 0", decoyHits)
	}
}

func TestXprvDeltaCleanProofAndCanonicalPatternContract(t *testing.T) {
	t.Parallel()

	cfg := config.Defaults()
	cfg.Internal = nil
	s := MustNew(cfg)
	defer s.Close()

	var xprvPattern *compiledPattern
	var xprvDelta *dlpDeltaPattern
	for i, p := range s.dlpDelta.configured.patterns {
		if p.name == "Extended Private Key" {
			xprvPattern = p
			xprvDelta = &s.dlpDelta.configured.info[i]
			break
		}
	}
	if xprvPattern == nil || xprvDelta == nil || !xprvPattern.xprvOverlapRetry {
		t.Fatalf("expected canonical Extended Private Key pattern with xprvOverlapRetry and delta metadata")
	}

	validXprv := syntheticBIP32ExtendedKey(0x0488ADE4, 0x00, 0x73)
	decoyText := "prefix xprv" + strings.Repeat("A", 107) + " suffix"
	if !provePatternCleanOnRanges(xprvPattern, xprvDelta, decoyText, []regexpWindowRange{{start: 0, end: len(decoyText)}}, false) {
		t.Fatal("provePatternCleanOnRanges refused clean proof for checksum-invalid xprv decoy")
	}
	gluedText := "prefix " + "xprv" + strings.Repeat("9", 12) + validXprv + "XYZ suffix"
	if provePatternCleanOnRanges(xprvPattern, xprvDelta, gluedText, []regexpWindowRange{{start: 0, end: len(gluedText)}}, false) {
		t.Fatal("provePatternCleanOnRanges falsely proved clean on glued overlapping valid xprv")
	}

	re := regexp.MustCompile("(?i)" + config.ExtendedPrivateKeyRegex)
	// Nil validator stays shape-only and must not enable canonical xprv overlap retry.
	if isCanonicalXprvPattern(re, nil) || isCanonicalXprvPattern(nil, validateXprv) {
		t.Fatal("isCanonicalXprvPattern must return false when regex or validator is nil")
	}
	if !ContextualPatternMatches("xprv"+strings.Repeat("A", 107), re, nil, false, false, nil) {
		t.Fatal("ContextualPatternMatches with nil validator should still match raw regex shape")
	}
	// Non-xprv validator paired with the xprv regex must not enable xprv overlap retry.
	if isCanonicalXprvPattern(re, validateWIF) {
		t.Fatal("isCanonicalXprvPattern must return false for non-xprv validator")
	}
}

func BenchmarkValidateXprv(b *testing.B) {
	invalid := strings.Repeat("xprv", 28)[:xprvLen]
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if validateXprv(invalid) {
			b.Fatal("unexpected match")
		}
	}
}
