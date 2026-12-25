// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
	"github.com/luckyPipewrench/pipelock/internal/testrand"
)

const inertTestSecret = "Zq7Lm2Vx9Rb4" + "Tn8Wk3Hd6Yp1"

func inertTestScanner(t testing.TB, secret bool, rules ...segmentTestRule) *Scanner {
	t.Helper()
	cfg := defaultCleanProofConfig()
	for _, rule := range rules {
		cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: rule.name, Regex: rule.regex, Severity: config.SeverityHigh})
	}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	if secret {
		cfg.DLP.ScanEnv = true
		t.Setenv("INERT_VIEW_TEST_TOKEN", inertTestSecret)
		if s, err = New(cfg); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		if len(s.envSecrets) == 0 {
			t.Fatal("test secret was not loaded")
		}
	}
	if !s.getReceiptFragmentPlan().eligible {
		t.Fatal("receipt fragment plan is not eligible")
	}
	return s
}

// inertTestView draws one decoded view. Kinds cover what codecs emit for
// ordinary text, inputs near each decline condition, and encoded sensitive
// values split by noise, which the full decoder must find.
func inertTestView(rng *rand.Rand) []byte {
	size := 1 + rng.IntN(100)
	raw := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(rng.Uint32() & 0xff)
		}
		return b
	}
	pick := func(alphabet string, n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = alphabet[rng.IntN(len(alphabet))]
		}
		return b
	}
	const symbols = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_="
	noisy := func(text string, every int) []byte {
		var out []byte
		for i := range len(text) {
			out = append(out, text[i])
			if every > 0 && i%every == every-1 {
				out = append(out, pick("\x80\x91\xff\x01!~ .\xfe", 1+rng.IntN(2))...)
			}
		}
		return out
	}
	encode := func(b []byte) string {
		switch rng.IntN(7) {
		case 0:
			return hex.EncodeToString(b)
		case 1:
			return base64.StdEncoding.EncodeToString(b)
		case 2:
			return base64.RawStdEncoding.EncodeToString(b)
		case 3:
			return base64.RawURLEncoding.EncodeToString(b)
		case 4:
			return base32.StdEncoding.EncodeToString(b)
		case 5:
			return strings.ToLower(rawBase32Hex.EncodeToString(b))
		default:
			return base32.HexEncoding.EncodeToString(b)
		}
	}
	sensitive := []string{
		inertTestSecret, inertTestSecret[3:20], "AKIA" + "QZ7RNP4XWM2KTJ8L", "219-" + "09-" + "9999",
		"xapp-" + "1-A1-2-f", "?token=" + "Kd82", "4111" + "1111" + "1111" + "1111",
	}
	switch rng.IntN(12) {
	case 0, 1, 2:
		return raw(size)
	case 3: // sparse symbols in non-ASCII bytes
		b := raw(size)
		for i := range b {
			if rng.IntN(3) == 0 {
				b[i] = symbols[rng.IntN(len(symbols))]
			} else {
				b[i] |= 0x80
			}
		}
		return b
	case 4: // escapes and their near misses
		b := raw(size)
		for range 3 {
			frag := []string{"%4", "%41", "=4", "=41", "=\n", "&a", "&am", "&#6", "\\u", "\\u0041", "+", "+=", "://", ":/", "\xf3\xa0\x81\x81", "\r\n", "0x4"}[rng.IntN(17)]
			copy(b[rng.IntN(len(b)):], frag)
		}
		return b
	case 5: // valid UTF-8 among binary
		var b []byte
		for len(b) < size {
			switch rng.IntN(4) {
			case 0:
				b = utf8.AppendRune(b, rng.Int32N(0x780)+0x80)
			case 1:
				b = utf8.AppendRune(b, rng.Int32N(0x5000)+0x800)
			case 2:
				b = append(b, symbols[rng.IntN(len(symbols))])
			default:
				b = append(b, byte(rng.Uint32()&0xff))
			}
		}
		return b
	case 6: // digits near the character-code and card bounds
		b := raw(size)
		for range rng.IntN(16) {
			b[rng.IntN(len(b))] = "0123456789"[rng.IntN(10)]
		}
		return b
	case 7: // short whole tokens, padded or not
		return pick(symbols, 1+rng.IntN(7))
	case 8: // one sensitive value, one codec, split by noise
		return noisy(encode([]byte(sensitive[rng.IntN(len(sensitive))])), rng.IntN(6))
	case 9: // two codecs
		inner := noisy(encode([]byte(sensitive[rng.IntN(len(sensitive))])), rng.IntN(4))
		return noisy(encode(inner), rng.IntN(6))
	case 10: // sensitive text in binary, possibly cut or broken
		s := []byte(sensitive[rng.IntN(len(sensitive))])
		if rng.IntN(2) == 0 {
			s = noisy(string(s), 1+rng.IntN(8))
		}
		return append(append(raw(rng.IntN(20)), s[:1+rng.IntN(len(s))]...), raw(rng.IntN(20))...)
	default: // sparse '=' and base32
		b := raw(size)
		for i := range b {
			if rng.IntN(4) == 0 {
				b[i] = "ABCDEFGH234567=wxyz"[rng.IntN(19)]
			}
		}
		return b
	}
}

// TestReceiptInertViewMatchesDecoder checks the documented contract: a view the
// screen calls inert is one the real decoder and detectors also call clean, at
// no more reported work than the screen charged.
func TestReceiptInertViewMatchesDecoder(t *testing.T) {
	rounds := 6000
	if raceEnabled {
		rounds = 800
	}
	if v, err := strconv.Atoi(os.Getenv("PIPELOCK_INERT_ROUNDS")); err == nil {
		rounds = v
	}
	for _, secret := range []bool{false, true} {
		t.Run("secret="+strconv.FormatBool(secret), func(t *testing.T) {
			s := inertTestScanner(t, secret)
			plan := s.getReceiptFragmentPlan()
			knownMin := 0
			if secret {
				knownMin = min(minKnownSecretSubstringLen, s.minEnvSecretLen)
			}
			seed := uint64(20261221)
			if v, err := strconv.ParseUint(os.Getenv("PIPELOCK_INERT_SEED"), 10, 64); err == nil {
				seed = v
			}
			rng := testrand.New(seed, 1)
			scan := s.newInertViewScan(plan, secret, knownMin, s.seedEnabled)
			inertCount, dirty := 0, 0
			for range rounds {
				view := inertTestView(rng)
				inert := scan.proves(view)
				gotBytes, gotViews, assembled, clean := s.verifySingleDecodedViewClean(t.Context(), plan, string(view), encodingBase64, secret, knownMin, s.seedEnabled)
				if !clean {
					dirty++
				}
				if !inert {
					continue
				}
				inertCount++
				if !clean {
					t.Fatalf("screen called %q inert; the decoder refuses it", view)
				}
				pending := 0
				decoded, _ := decodeEncodingsFixpointMode(string(view), true, 0)
				for _, d := range append(decoded, decodedResult{text: string(view)}) {
					if assembledEnoughSymbols(d.text, s.reassemblyPlan.assembled.nestedMinimum) {
						pending++
					}
				}
				if pending > scan.pending {
					t.Fatalf("%q: %d views reach terminal reassembly, screen counted %d", view, pending, scan.pending)
				}
				if assembled != 0 || gotBytes > scan.bytes || gotViews > scan.views {
					t.Fatalf("%q: decoder work bytes=%d views=%d assembled=%d exceeds screen charge bytes=%d views=%d", view, gotBytes, gotViews, assembled, scan.bytes, scan.views)
				}
			}
			t.Logf("rounds=%d inert=%d refused by decoder=%d", rounds, inertCount, dirty)
			if inertCount < rounds/8 || dirty < rounds/20 {
				t.Fatalf("vacuous corpus: inert=%d refused=%d of %d", inertCount, dirty, rounds)
			}
		})
	}
}

// TestInertSeedRoomBoundsEveryRune backs the letter count used to skip the
// seed-phrase detector.
func TestInertSeedRoomBoundsEveryRune(t *testing.T) {
	for r := range rune(utf8.MaxRune + 1) {
		if !utf8.ValidRune(r) || r < utf8.RuneSelf && isASCIIAlphaByte(byte(r)) {
			continue
		}
		room := 0 // no other ASCII byte becomes a letter
		if r >= utf8.RuneSelf {
			room = inertRuneSeedRoom(utf8.RuneLen(r))
		}
		for _, out := range []string{normalize.ForMatching(string(r)), normalize.ForMatchingSpaced(string(r))} {
			letters := 0
			for i := range len(out) {
				if isASCIIAlphaByte(out[i]) {
					letters++
				}
			}
			if letters > room {
				t.Fatalf("%U normalizes to %d letters, more than %d", r, letters, room)
			}
		}
	}
}

// TestInertTinyRuneBound supports inertTiny: only three- and four-byte runes
// normalize to more than three characters for every two bytes.
func TestInertTinyRuneBound(t *testing.T) {
	for r := rune(utf8.RuneSelf); r < 0x800; r++ {
		if got := utf8.RuneCountInString(normalize.ForDLP("a" + string(r) + "b")); got > 2+3 {
			t.Fatalf("%U normalizes to %d characters", r, got-2)
		}
	}
}

// TestInertTinyMatchesDecoder checks every short view the screen skips against
// the decoder, over all two-byte views and the bytes that start a wrapper.
func TestInertTinyMatchesDecoder(t *testing.T) {
	for _, secret := range []bool{false, true} {
		s := inertTestScanner(t, secret)
		c := s.inertSegmentsFor("text")
		screen := s.newInertViewScan(c.plan, c.hasSecrets, c.knownMin, s.seedEnabled)
		proved := 0
		check := func(view []byte) {
			screen.reset()
			if !screen.inertTiny(view) {
				return
			}
			proved++
			size, views, assembled, clean := s.verifySingleDecodedViewClean(t.Context(), c.plan, string(view), encodingBase64, c.hasSecrets, c.knownMin, s.seedEnabled)
			if !clean || assembled != 0 || size > screen.bytes || views > screen.views {
				t.Fatalf("view %q: decoder clean=%v bytes=%d views=%d assembled=%d, screen charged bytes=%d views=%d", view, clean, size, views, assembled, screen.bytes, screen.views)
			}
		}
		step := 1
		if raceEnabled {
			step = 7
		}
		for v := 0; v < 1<<16; v += step {
			check([]byte{byte(v >> 8), byte(v & 0xff)})
		}
		rng := testrand.New(12, 5)
		starts := []string{"", "\x1f\x8b\x08", "x\x9c", "x\x01", "PK\x03\x04", "BZh9", "\x28\xb5\x2f\xfd", "\x04\x22\x4d\x18", "ew0K", "&lt;", "=3D", "%41"}
		for range 60000 / step {
			view := []byte(starts[rng.IntN(len(starts))])
			for len(view) < inertTinyBytes && rng.IntN(5) != 0 {
				view = append(view, byte(rng.Uint32()&0xff))
			}
			check(view)
		}
		if proved < 60000/step {
			t.Fatalf("only %d views proved", proved)
		}
	}
}

// TestProofsReadTheShorterDecode covers what only one of the two views shows that
// known-value recovery reads of a decode. A padded decoder leaves out the last group
// of symbols when it is incomplete. A compressed file, the hex digits of a known value
// or a text with escapes can be complete in what is left and not in the longer view.
func TestProofsReadTheShorterDecode(t *testing.T) {
	file := gzipText(strings.Repeat("each page holds up to fifty records. ", 4))
	spaced := func(text string, size int, between string) string {
		var b strings.Builder
		for i := range len(text) {
			if i > 0 && i%size == 0 {
				b.WriteString(between)
			}
			b.WriteByte(text[i])
		}
		return b.String()
	}
	std, value := base64.StdEncoding.EncodeToString, hex.EncodeToString([]byte(inertTestSecret))
	coded := std([]byte(inertTestSecret))
	views := map[string]string{
		"file":                     "a, b: " + std(file[:9]),
		"file in base32":           "a, b: " + rawBase32Standard.EncodeToString(file[:10]),
		"file in hex":              "a, b: " + hex.EncodeToString(file[:9]),
		"file after other letters": "\u00e9\u00e9\u00e9\u00e9\u00e9" + std(file[:9]),
		"file on short lines":      spaced(std(file[:12]), 3, "\n"),
		"file with a value":        "a&lt" + std(gzipText("returned "+inertTestSecret)),
		"value":                    spaced(value, 2, " "),
		"value with dashes":        spaced(value, 4, "-"),
		"value on lines":           " " + spaced(value, 8, "\r\n"),
		"value behind an escape":   "=B9" + spaced(rawBase32Hex.EncodeToString([]byte(inertTestSecret)), 1, "."),
		"value around an escape":   spaced(coded[:11], 1, ".") + ".=E9" + spaced(coded[11:], 1, "."),
	}
	wraps := map[string]func([]byte) string{
		"base64":    base64.RawStdEncoding.EncodeToString,
		"base32":    rawBase32Standard.EncodeToString,
		"base32hex": rawBase32Hex.EncodeToString,
		"twice": func(view []byte) string {
			return base64.RawURLEncoding.EncodeToString([]byte(base64.RawStdEncoding.EncodeToString(view)))
		},
	}
	filler := strings.Repeat("each page holds up to fifty records. ", 80)
	full, proofs := inertTestScanner(t, true), inertTestScanner(t, true)
	full.inertSegmentsOnce.Do(func() {}) // leaves every proof unset
	c := proofs.inertSegmentsFor("")
	c.offered.Store(largeTextPayoff)
	screen, verdicts := c.segmentScreen(), &inertVerdicts{c: c}
	for name, view := range views {
		t.Run(name, func(t *testing.T) {
			tested := 0
			for wrapped, wrap := range wraps {
				for _, behind := range []string{"A", "AB", "ABC", "ABCD", "z", "zz", "=z", "a", "abc", "a=", " z", "4", "\xab", "\x85\xab", "\x00\x85\xab"} {
					line := wrap([]byte(view + behind))
					if !c.cleanPatterns(line) || full.ScanTextForDLP(t.Context(), line).Clean {
						continue // its own spelling is refused, or nothing in it is complete
					}
					tested++
					for proof, proved := range map[string]bool{
						"segment":      screen.proves(line),
						"piece":        verdicts.proveInert(t.Context(), line),
						"whole":        verdicts.cleanWhole(t.Context(), line, true),
						"in a text":    proofs.ScanTextForDLP(t.Context(), "note "+line+" ends").Clean,
						"alone":        proofs.ScanTextForDLP(t.Context(), line).Clean,
						"in a receipt": proofs.scansClean(t.Context(), line),
						"in a long text": len(behind) == 1 && proofs.ScanTextForDLP(t.Context(), filler+line+" "+filler).Clean &&
							!full.ScanTextForDLP(t.Context(), filler+line+" "+filler).Clean,
					} {
						if proved {
							t.Errorf("%s %s: cleared %q", wrapped, proof, view+behind)
						}
					}
				}
			}
			if tested < 5 {
				t.Errorf("the scan refuses only %d of these texts", tested)
			}
		})
	}
}
