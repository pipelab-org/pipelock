// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/testrand"
)

// Values no pattern matches, so that only the canary check can report them.
var (
	canaryTestPlain     = "Zq7Rk2" + "Vw9Lm4Xc8Tb3Nd6Hy5"
	canaryTestSeparated = "ops-canary" + "_2026/Zq7R.k2Vw" + "-9Lm4:Xc8T b3Nd6"
	// Every sixteen characters of it have a letter that U+212A or U+0130 folds to.
	canaryTestFolding = "Zk7qR2iw9L" + "k4XcT8iNd3" + "Hk6y"
)

func canaryTestConfig(values ...string) *config.Config {
	cfg := defaultCleanProofConfig()
	cfg.CanaryTokens.Enabled = true
	for i, value := range values {
		cfg.CanaryTokens.Tokens = append(cfg.CanaryTokens.Tokens, config.CanaryToken{Name: "canary-" + strconv.Itoa(i), Value: value})
	}
	return cfg
}

// spellCanary writes a value, or part of one, in one of the forms the scan reads.
func spellCanary(rng *rand.Rand, value string) string {
	pick := func(items ...string) string { return items[rng.IntN(len(items))] }
	switch rng.IntN(4) { // the scan also reports sixteen characters of a value
	case 0:
		if size := 15 + rng.IntN(4); size < len(value) {
			from := rng.IntN(len(value) - size)
			value = value[from : from+size]
		}
	case 1:
		if at := rng.IntN(len(value)); rng.IntN(2) == 0 {
			value = value[:at] + pick("x", "\u00e9", "\"") + value[at:] // a near miss, or two parts
		}
	}
	if rng.IntN(3) == 0 {
		value = strings.ToUpper(value)
	}
	if rng.IntN(5) == 0 {
		value = strings.NewReplacer("k", "\u212a", "K", "\u212a", "i", "\u0130").Replace(value)
	}
	if rng.IntN(3) == 0 { // separators anywhere
		var b strings.Builder
		for _, r := range value {
			b.WriteRune(r)
			if rng.IntN(3) == 0 {
				b.WriteString(pick(".", "/", "\\", "?", "&", "=", " ", "\t", "\n", "\r", ":", ";", ", ", "-", "_", "@", "%", "+", "#", "\x01", "\u200b"))
			}
		}
		value = b.String()
	}
	for range rng.IntN(3) {
		switch rng.IntN(9) {
		case 0:
			value = base64.StdEncoding.EncodeToString([]byte(pick("", "a", "to ") + value + pick("", " b", "\x02\xff")))
		case 1:
			value = base64.RawURLEncoding.EncodeToString([]byte(value))
		case 2:
			value = base32.StdEncoding.EncodeToString([]byte(value))
		case 3:
			value = hex.EncodeToString([]byte(value))
		case 4:
			value = percentEverything(value)
		case 5:
			var b strings.Builder
			for i := range len(value) {
				_, _ = fmt.Fprintf(&b, "&#%d;", value[i])
			}
			value = b.String()
		default: // character codes, in the spellings of a number JSON allows
			if len(value) > 80 {
				continue
			}
			gap := pick(",", ", ", " ", "\n", "\x01", "\xff", " row, ", "\" \"", " num. ", ";", "\u00e9")
			var b strings.Builder
			for _, r := range value {
				format := pick("%d", "%d", "%d.0", "%de0", "+%d", "%d.")
				_, _ = fmt.Fprintf(&b, format+"%s", r, gap)
			}
			value = b.String()
		}
	}
	return value
}

func percentEverything(value string) string {
	var b strings.Builder
	for i := range len(value) {
		_, _ = fmt.Fprintf(&b, "%%%02x", value[i])
	}
	return b.String()
}

// TestCanaryProofsMatchScan holds every clean proof to the scan with canary tokens
// configured: ordinary text of each shape and size, with and without a token in it.
func TestCanaryProofsMatchScan(t *testing.T) {
	rounds, seed := largeTextRounds(t, 200)
	for name, build := range map[string]func(t *testing.T) *config.Config{
		"plain":     func(*testing.T) *config.Config { return canaryTestConfig(canaryTestPlain, canaryTestFolding) },
		"separated": func(*testing.T) *config.Config { return canaryTestConfig(canaryTestSeparated, canaryTestPlain) },
		"with known secrets": func(t *testing.T) *config.Config {
			cfg := canaryTestConfig(canaryTestSeparated, canaryTestPlain)
			cfg.DLP.SecretsFile = filepath.Join(t.TempDir(), "secrets")
			if err := os.WriteFile(cfg.DLP.SecretsFile, []byte(inertTestSecret+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			return cfg
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := build(t)
			plain, screened := buildScannerPair(t, cfg)
			rng := testrand.New(seed, 131)
			found, proved, missed, clean := 0, 0, 0, 0
			defer denseStretches(false)
			for round := range rounds {
				denseStretches(round%4 < 2)
				size := 40 + rng.IntN(400)
				if round%2 == 0 {
					size = largeTextMinBytes + rng.IntN(3000)
				}
				text := ordinaryText(rng, largeTextShapes[rng.IntN(len(largeTextShapes))], size)
				token := cfg.CanaryTokens.Tokens[rng.IntN(len(cfg.CanaryTokens.Tokens))].Value
				for range rng.IntN(3) {
					at := rng.IntN(len(text) + 1)
					text = text[:at] + spellCanary(rng, token) + text[at:]
				}
				ctx := screened.WithBodyFieldMemo(t.Context())
				opts := textDLPOptions{scanSecretLeak: true}
				want := plain.scanTextDLPViewsFull(t.Context(), text, text, opts, &assembledAllowance{})
				wantClean := reflect.DeepEqual(want, TextDLPResult{Clean: true}) || onlyRanOut(want)
				// The second proof has what the first one learned.
				half := text[:len(text)/2]
				screened.cleanAnyField(ctx, half, half, cleanTextPolicy{})
				got := screened.cleanAnyField(ctx, text, text, cleanTextPolicy{})
				large := screened.cleanLargeField(ctx, text, text, cleanTextPolicy{})
				if (got || large) && !wantClean {
					t.Fatalf("proved clean (any=%v large=%v), but the scan found %+v\n%q", got, large, want, text)
				}
				if full := screened.scanTextDLPViewsFull(t.Context(), text, text, opts, &assembledAllowance{}); !reflect.DeepEqual(full, want) {
					t.Fatalf("the full scan changed:\n got %+v\nwant %+v\n%q", full, want, text)
				}
				switch {
				case !wantClean:
					found++
				case got:
					clean, proved = clean+1, proved+1
				default:
					clean, missed = clean+1, missed+1
				}
			}
			t.Logf("found=%d clean=%d proved=%d missed=%d", found, clean, proved, missed)
			if found < rounds/6 || proved < clean/2 {
				t.Fatalf("vacuous corpus: found=%d clean=%d proved=%d", found, clean, proved)
			}
		})
	}
}

// TestCanaryScreensOfDecodes writes tokens in every form the scan reads in decoded
// text, and holds each screen to it: none may call such a decode, or an encoding of
// it, free of findings.
func TestCanaryScreensOfDecodes(t *testing.T) {
	s := newTestScannerFor(t, canaryTestConfig(canaryTestPlain, canaryTestFolding))
	codes := func(value, format, gap string) string {
		var b strings.Builder
		for _, r := range value {
			_, _ = fmt.Fprintf(&b, format+"%s", r, gap)
		}
		return b.String()
	}
	folded := strings.NewReplacer("k", "\u212a", "i", "\u0130").Replace(canaryTestFolding)
	forms := map[string]string{"plain": canaryTestPlain, "folded": folded, "part": canaryTestPlain[3:20]}
	for _, format := range []string{"%d", "%d.0", "%de0", "%dE+0"} {
		for _, gap := range []string{",", " row, ", "\xff", "\xffw\xff", "\x01w\xc3\xa9", "+", "+row+", " \" "} {
			forms[format+strconv.Quote(gap)] = codes(canaryTestPlain, format, gap)
			forms["folded "+format+strconv.Quote(gap)] = codes(folded, format, gap)
		}
	}
	c := s.inertSegmentsFor("")
	view, segment := s.newInertViewScan(c.plan, true, c.knownMin, true), c.segmentScreen()
	if segment == nil {
		t.Fatal("no segment screen with canary tokens")
	}
	filler := strings.Repeat("each page holds up to fifty records. ", 40)
	for name, form := range forms {
		for _, text := range []string{form, "\x02 " + form + "\xfe", "\xff\xfe\x03" + form} {
			if len(s.matchCanaryTokens(text, "", false, ""))+len(s.matchCanaryDecimalView(text, "")) != 0 && view.proves([]byte(text)) {
				t.Errorf("%s: the view screen proved a token clean", name)
			}
			for codec, encoded := range map[string]string{
				"base64": base64.StdEncoding.EncodeToString([]byte(text)), "hex": hex.EncodeToString([]byte(text)),
				"base32": base32.StdEncoding.EncodeToString([]byte(text)), "twice": base64.StdEncoding.EncodeToString([]byte(hex.EncodeToString([]byte(text)))),
			} {
				if len(s.scanCanaryText(encoded)) == 0 {
					continue // the scan does not read this one
				}
				if segment.proves(encoded) || segment.provesDecodes(encoded, len(encoded)) {
					t.Errorf("%s in %s: the segment screen proved a token clean", name, codec)
				}
				if long := filler + encoded + " " + filler; s.cleanAnyField(t.Context(), long, long, cleanTextPolicy{}) {
					t.Errorf("%s in %s: proved clean", name, codec)
				}
			}
		}
		if _, _, _, inert := s.verifyConcreteDecodeCandidateClean(t.Context(), c.plan, form, true, c.knownMin, true); !inert && segment.proves(form) {
			t.Errorf("%s: the segment screen proved what the decoder does not", name)
		}
		// A segment's own text is its view's. Read as form data it is another one.
		spaced := strings.ReplaceAll(form, "+", " ")
		if spaced != form && !strings.Contains(form, " ") && len(s.matchCanaryDecimalView(form, "")) == 0 && len(s.matchCanaryDecimalView(spaced, "")) != 0 && segment.proves(form) {
			t.Errorf("%s: the segment screen proved a segment that spells a token as form data clean", name)
		}
	}
}

// TestCanaryStretches covers a token that goes on over the cuts between stretches,
// in each reading the scan has.
func TestCanaryStretches(t *testing.T) {
	s := newTestScannerFor(t, canaryTestConfig(canaryTestPlain, canaryTestFolding))
	defer denseStretches(false)
	denseStretches(true)
	filler := strings.Repeat("each page holds up to fifty records. ", 40)
	codes := func(gap string) string {
		var b strings.Builder
		for i := range len(canaryTestPlain) {
			b.WriteString(strconv.Itoa(int(canaryTestPlain[i])) + gap)
		}
		return b.String()
	}
	for name, spelled := range map[string]string{
		"separators":            strings.Join(strings.Split(canaryTestPlain, ""), ", "),
		"codes":                 codes(", "),
		"codes between words":   codes(" of rows, "),
		"codes in another case": strings.ReplaceAll(codes(" "), " 90 ", " 122 "),
		"folded letters":        percentEverything(strings.NewReplacer("k", "\u212a", "i", "\u0130").Replace(strings.Join(strings.Split(canaryTestFolding, ""), "-"))),
	} {
		text := filler + spelled + " " + filler
		if s.scanTextDLPViewsFull(t.Context(), text, text, textDLPOptions{scanSecretLeak: true}, &assembledAllowance{}).Clean {
			t.Errorf("%s: the scan missed the token", name)
		}
		if s.cleanLargeField(t.Context(), text, text, cleanTextPolicy{}) {
			t.Errorf("%s: proved clean", name)
		}
	}
	var cuts stretchCuts
	if n := len(cuts.of(codes(" of rows, "))); n < 10 {
		t.Fatalf("the list lies in only %d stretches", n)
	}
}

// TestCanaryReceiptFragments splits a token over the fields of a receipt. The prover
// for those does not know canary tokens, so it must decline whatever it is given.
func TestCanaryReceiptFragments(t *testing.T) {
	s := newTestScannerFor(t, canaryTestConfig(canaryTestPlain))
	if s.ScanTextForReceiptDLP(t.Context(), canaryTestPlain).Clean {
		t.Fatal("the receipt scan missed the token")
	}
	for _, parts := range [][]string{{canaryTestPlain[:9], canaryTestPlain[9:], "read"}, {"alpha", "bravo", "read"}} {
		if s.ProveReceiptFragmentsClean(t.Context(), ReceiptFragmentProofInput{Parts: parts, MaxSize: 3}) {
			t.Fatalf("proved %q clean", parts)
		}
	}
}

// TestCanaryProofsRun checks which tokens the proofs cover. The others take the full
// scan, which is slower and right.
func TestCanaryProofsRun(t *testing.T) {
	text := strings.Repeat("each page holds up to fifty records. ", 60)
	for name, tc := range map[string]struct {
		value string
		runs  bool
	}{
		"plain":             {canaryTestPlain, true},
		"with separators":   {canaryTestSeparated, true},
		"a URL":             {"https://canary.vendor.example/" + "Zq7Rk2Vw9Lm4Xc8Tb3Nd6", true},
		"long":              {strings.Repeat(canaryTestPlain, 9), true},
		"short":             {"Zq7Rk2Vw9", false},
		"mostly separators": {"a-b-c-d-e-------------", false},
		"other scripts":     {"\u4f60\u597d" + canaryTestPlain, false},
	} {
		s := newTestScannerFor(t, canaryTestConfig(tc.value))
		if runs := s.cleanLargeField(t.Context(), text, text, cleanTextPolicy{}); runs != tc.runs {
			t.Errorf("%s: proved=%v, want %v", name, runs, tc.runs)
		}
		planted := text + tc.value + " " + text
		if s.cleanLargeField(t.Context(), planted, planted, cleanTextPolicy{}) || s.ScanTextForDLP(t.Context(), planted).Clean {
			t.Errorf("%s: missed the token", name)
		}
		// Receipts are proved by other code, which does not know the tokens.
		if s.newInertVerdicts("", true, nil) != nil {
			t.Errorf("%s: a receipt proof ran", name)
		}
	}
}

func newTestScannerFor(t *testing.T, cfg *config.Config) *Scanner {
	t.Helper()
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}
