// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"math/rand/v2"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/carddlp"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

func TestCanonBase32DecodeMatchesOrigin(t *testing.T) {
	rnd := rand.New(rand.NewPCG(1, 2)) // #nosec G404 G115 -- reproducible synthetic test corpus
	alphabets := []struct {
		name string
		set  []base32Alphabet
	}{
		{"all", base32Alphabets},
		{"std", base32Alphabets[:1]},
		{"hex", base32HexAlphabet},
	}
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567abcdefghijklmnopqrstuvwxyz0189======\r\n\xff +/-_."
	gen := func() string {
		switch rnd.IntN(4) {
		case 0:
			n := rnd.IntN(40)
			b := make([]byte, n)
			for i := range b {
				b[i] = chars[rnd.IntN(len(chars))]
			}
			return string(b)
		case 1:
			raw := make([]byte, rnd.IntN(30))
			for i := range raw {
				raw[i] = byte(rnd.IntN(256)) // #nosec G404 G115 -- reproducible synthetic test corpus
			}
			s := base32.StdEncoding.EncodeToString(raw)
			if rnd.IntN(2) == 0 {
				s = strings.TrimRight(s, "=")
			}
			if len(s) > 0 && rnd.IntN(3) == 0 {
				i := rnd.IntN(len(s))
				s = s[:i] + string(chars[rnd.IntN(len(chars))]) + s[i:]
			}
			return s
		case 2:
			raw := []byte("sk-" + "ant-api03-" + strings.Repeat("q", rnd.IntN(30)))
			s := base32.HexEncoding.EncodeToString(raw)
			return s[:rnd.IntN(len(s)+1)]
		default:
			raw := make([]byte, rnd.IntN(20))
			for i := range raw {
				raw[i] = byte('0' + rnd.IntN(10)) // #nosec G404 G115 -- reproducible synthetic test corpus
			}
			s := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
			if rnd.IntN(2) == 0 {
				s += "\xff"
			}
			if rnd.IntN(2) == 0 {
				s = strings.ReplaceAll(s, "A", "\nA")
			}
			return s
		}
	}
	for _, a := range alphabets {
		t.Run(a.name, func(t *testing.T) {
			for range parityIterations(200_000) {
				v := gen()
				for _, minPrefix := range []int{0, 1, 5, 12, 20} {
					got := appendBase32AlphabetDecodes(nil, v, minPrefix, a.set, nil)
					want := oldAppendBase32AlphabetDecodes(nil, v, minPrefix, a.set)
					if !reflect.DeepEqual(got, want) {
						t.Fatalf("value %q minPrefix %d: got %#v want %#v", v, minPrefix, got, want)
					}
				}
			}
		})
	}
}

func canonDedup(in []dlpTarget) []dlpTarget {
	seen := make(map[dlpTarget]struct{}, len(in))
	var out []dlpTarget
	for _, t := range in {
		if _, ok := seen[t]; ok {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	return out
}

func canonIsSubsequence(sub, full []dlpTarget) bool {
	j := 0
	for _, t := range full {
		if j < len(sub) && sub[j] == t {
			j++
		}
	}
	return j == len(sub)
}

func TestCanonURLDLPTargetsMatchOrigin(t *testing.T) {
	rnd := rand.New(rand.NewPCG(3, 4)) // #nosec G404 G115 -- reproducible synthetic test corpus
	secret := "gh" + "p_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"
	card := "4539" + "1488" + "0343" + "6467"
	pieces := []string{
		secret, card, "4539 1488" + " 0343 6467", hex.EncodeToString([]byte(secret)),
		base64.StdEncoding.EncodeToString([]byte(secret)), base64.RawURLEncoding.EncodeToString([]byte(card)),
		"a b", "x+y", "%41%42", "%2541", "%%", "%ZZ", "&amp;", "&#52;&#53;", "plain", "", "=", "a=b", "4539%201488%200343%206467",
		"%34%35%33%39%31%34%38%38%30%33%34%33%36%34%36%37", "s.k.-.a.n.t", "\u00e9", "\xff",
	}
	pick := func() string {
		s := pieces[rnd.IntN(len(pieces))]
		switch rnd.IntN(4) {
		case 0:
			return url.QueryEscape(s)
		case 1:
			return url.QueryEscape(url.QueryEscape(s))
		case 2:
			return strings.ReplaceAll(url.QueryEscape(s), "%20", "+")
		}
		return s
	}
	for _, minimum := range []int{0, carddlp.MinDigits} {
		t.Run("minimum", func(t *testing.T) {
			for i := range parityIterations(60_000) {
				var q []string
				for range 1 + rnd.IntN(4) {
					k, v := pick(), pick()
					switch rnd.IntN(4) {
					case 0:
						q = append(q, k)
					case 1:
						q = append(q, k+"="+v, k+"="+v)
					default:
						q = append(q, k+"="+v)
					}
				}
				raw := "https://api.example.test/" + url.PathEscape(pick()) + "?" + strings.Join(q, "&") + "#" + pick()
				parsed, err := url.Parse(raw)
				if err != nil {
					continue
				}
				newMemo := &decodingMemo{minimumDecodedBytes: minimum, reassemblyDeferred: true}
				oldMemo := &decodingMemo{minimumDecodedBytes: minimum, reassemblyDeferred: true}
				got := urlDLPTargets(parsed, newMemo)
				want := oldURLDLPTargets(parsed, oldMemo)
				if !reflect.DeepEqual(canonDedup(got), canonDedup(want)) || !canonIsSubsequence(got, want) {
					t.Fatalf("case %d %q:\n got %q\nwant %q", i, raw, got, want)
				}
				if newMemo.incomplete != oldMemo.incomplete {
					t.Fatalf("case %d %q: incomplete got %v want %v", i, raw, newMemo.incomplete, oldMemo.incomplete)
				}
				if !reflect.DeepEqual(newMemo.reassemblyViewKinds, oldMemo.reassemblyViewKinds) {
					t.Fatalf("case %d %q: view kinds got %v want %v", i, raw, newMemo.reassemblyViewKinds, oldMemo.reassemblyViewKinds)
				}
			}
		})
	}
}

func TestCanonQueryValueShortSkipPreservesTextAncestryNearBudget(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
		Name:      "Short Custom Luhn",
		Regex:     `[0-9]{10,16}`,
		Severity:  config.SeverityHigh,
		Validator: config.ValidatorLuhn,
	})
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)

	b64 := base64.RawStdEncoding.EncodeToString([]byte("411111111111"))
	inner := b64[:8] + ":" + b64[8:] // len 17 < 19, pure ASCII, no %+&\=
	outer := base64.StdEncoding.EncodeToString([]byte(inner))
	rawURL := "https://a.vendor.example/?" + inner + "=&a=" + outer[:12] + "&b=" + outer[12:]

	allowance := &assembledAllowance{used: maxDecodeTotalBytes - 10}
	memo := textDecodingMemo(nil, false, allowance, sc.reassemblyPlan.kindInsensitive)
	t.Cleanup(memo.releaseTextDecodingMemo)
	memo.reassemblyPlan = sc.reassemblyPlan
	memo.cardSource = true
	memo.receiptCards = true

	matches := sc.textURLCardMatches(t.Context(), rawURL, memo)
	if HasInspectionLimit(matches) {
		t.Fatalf("textURLCardMatches already reports an inspection limit, so finalization would prove nothing: %+v", matches)
	}
	res := finishAssembled(TextDLPResult{Clean: len(matches) == 0, Matches: matches}, memo)
	if memo.urlCardDecodes == nil {
		t.Fatal("expected urlCardDecodes to be initialized")
	}
	if kind, ok := memo.urlCardDecodes.viewKind(inner); !ok || kind != assembledTextView {
		t.Fatalf("urlCardDecodes viewKind(%q) = (%d, %v), want (%d, true)", inner, kind, ok, assembledTextView)
	}
	// Clean is false for any enforcing finding, so it cannot show the limit was
	// enforced: finalization must add the uninspectable-content refusal itself.
	if !slices.ContainsFunc(res.Matches, func(m TextDLPMatch) bool { return m.PatternName == UninspectableEncodedContentPattern }) {
		t.Fatalf("near-budget urlCardDecodes scan did not report %q: %+v", UninspectableEncodedContentPattern, res.Matches)
	}
	if res.Clean || allowance.used != maxDecodeTotalBytes {
		t.Fatalf("near-budget urlCardDecodes scan returned clean=%v used=%d, want fail-closed at %d", res.Clean, allowance.used, maxDecodeTotalBytes)
	}
}

func TestCanonStrictReceiptCardPrefilterIsNecessary(t *testing.T) {
	rnd := rand.New(rand.NewPCG(5, 6)) // #nosec G404 G115 -- reproducible synthetic test corpus
	atoms := []string{"0", "1", "4", "5", "9", "a", " ", "-", "\\", "\\u0034", "\\u", "\"", "{", "}", ",", ":", "\xff", "\xc3", "\xef\xbf\xbd", "\xed\xa0\x80", "\x80", "x", "[", "]"}
	checked := 0
	for range parityIterations(400_000) {
		var b strings.Builder
		for range rnd.IntN(28) {
			b.WriteString(atoms[rnd.IntN(len(atoms))])
		}
		text := b.String()
		got, want := mayContainStrictReceiptCardASCII(text), oldMayContainStrictReceiptCardASCII(text)
		if got && !want {
			t.Fatalf("%q: new prefilter admits where origin refused", text)
		}
		if !got && want {
			checked++
			if _, found := strictReceiptCardMatchNormalized(normalize.ForCardText(text), ""); found {
				t.Fatalf("%q: new prefilter refuses a strict card match", text)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no input exercised the narrowed prefilter")
	}
}

func TestCanonMinDigitsSkipIsNecessary(t *testing.T) {
	rnd := rand.New(rand.NewPCG(17, 18)) // #nosec G404 G115 -- reproducible synthetic test corpus
	atoms := []string{"1", "2", "9", "0", "a", " ", "-", "\xff", "\xc3", "\xef\xbf\xbd", "\uFF11", "\u0661", "\u00e9", "\u200b", "\x00", "\x7f", "\u2460", "\U0001D7CF"}
	for range parityIterations(500_000) {
		var b strings.Builder
		for range rnd.IntN(24) {
			b.WriteString(atoms[rnd.IntN(len(atoms))])
		}
		text := b.String()
		if !mayHaveMinASCIIDigitsAfterForDLP(text, carddlp.MinDigits) && hasMinimumASCIIDigits(normalize.ForDLP(text), carddlp.MinDigits) {
			t.Fatalf("%q: skip refuses a view with %d digits", text, carddlp.MinDigits)
		}
	}
}

// parityIterations thins an exhaustive random sweep under the race detector
// and -short; the plain run still covers the full count.
func parityIterations(n int) int {
	if raceEnabled || testing.Short() {
		return max(n/10, 1000)
	}
	return n
}
