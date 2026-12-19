// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package carddlp

import (
	"crypto/sha512"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/cardtest"
)

func TestCardCorroborationMonotonic(t *testing.T) {
	for _, prefix := range []string{"4019", "5191", "3712", "6011", "6229", "3528"} {
		size := 16
		if prefix == "3712" {
			size = 15
		}
		pan := cardtest.Issuer(prefix, size)
		for _, sep := range []string{"", " ", "-", ".", "\t", "\r", "\n", ","} {
			text := cardtest.Grouped(pan, sep)
			for _, label := range []string{"credit card: ", "visa ", "cvv ", `{"card":"`} {
				candidate := label + text
				if !VisitCorroborated(candidate, func(c Candidate) bool { return c.Digits == pan && Corroborated(candidate, c) }) {
					t.Fatalf("missing promotion: %q", candidate)
				}
			}
		}
	}
	pan := cardtest.Issuer("4019", 16)
	for _, context := range []string{"cardinal ", "account ", "credit ", strings.Repeat("x", 101) + " "} {
		text := context + pan
		c := Candidate{Start: len(context), End: len(text), Digits: pan}
		if Corroborated(text, c) {
			t.Fatalf("ambiguous context: %q", context)
		}
	}
	near := "visa " + strings.Repeat("界", 94) + " " + pan
	if !Corroborated(near, Candidate{Start: len(near) - len(pan), End: len(near), Digits: pan}) {
		t.Fatal("window measured bytes rather than runes")
	}
}

func TestCardReceiptStrictSplits(t *testing.T) {
	pan := cardtest.Issuer("4019", 16)
	for split := 1; split < len(pan); split++ {
		for _, sep := range []string{" ", "\t", "\r", "\n", ".", "-", "/", "_", ",", "\u200b", "\u2010", "\u2011", "\u2012", "\u2013", "\u2014", "\u2015", "\u2212", "\ufe63", "\uff0d", "\u00a0", "\u2007", "\u202f", "\u3000"} {
			for _, text := range []string{pan[:split] + sep + pan[split:], "1234" + sep + pan[:split] + sep + pan[split:] + sep + "5678", strings.Repeat("4242", 4) + sep + pan[:split] + sep + pan[split:] + sep + strings.Repeat("4242", 4)} {
				if !VisitStrict(text, func(Candidate) bool { return true }) {
					t.Fatalf("strict missed %q", text)
				}
			}
		}
	}
	for _, text := range []string{"", "123.456", strings.Repeat("4242", 4)} {
		if VisitStrict(text, func(Candidate) bool { return true }) {
			t.Fatalf("strict rejected public/clean %q", text)
		}
	}
}

func TestCardReceiptStrictPublishedFixtures(t *testing.T) {
	for pan := range publicTestPANs {
		if VisitStrict(pan, func(Candidate) bool { return true }) {
			t.Fatalf("published fixture rejected: %q", pan)
		}
	}
}

func TestCardReceiptStrictVisitorContinues(t *testing.T) {
	pan := cardtest.Issuer("4019", 16)
	if !VisitStrict(pan+" word", func(Candidate) bool { return true }) {
		t.Fatal("missed run before word")
	}
	count := 0
	if VisitStrict(pan+" word "+pan, func(Candidate) bool { count++; return false }) || count < 2 {
		t.Fatalf("visitor stopped: %d", count)
	}
}

func TestCardEnclosingKeyBeyondWindow(t *testing.T) {
	pan := cardtest.Issuer("4019", 16)
	text := strings.Repeat("x", 150) + " " + cardtest.Grouped(pan, "\t")
	if !VisitWithKey(text, "ｃａｒｄNumber", func(c Candidate) bool { return c.Digits == pan }) {
		t.Fatal("enclosing key lost past text window")
	}
	if VisitWithKey(text, "record", func(Candidate) bool { return true }) {
		t.Fatal("unrelated key promoted control join")
	}
}

func TestCardKeyTextMappedSpans(t *testing.T) {
	pan := cardtest.Issuer("4019", 16)
	source := pan[:4] + "\t" + pan[4:]
	found := false
	if VisitTextWithKey(source, "card", func(c Candidate) bool {
		if c.Start != 0 || c.End != len(source) || c.Digits != pan {
			t.Fatalf("wrong mapped span: %+v", c)
		}
		found = true
		return false
	}) || !found {
		t.Fatal("key context did not enumerate mapped span")
	}
	if VisitTextWithKey(source, "record", func(Candidate) bool { return true }) {
		t.Fatal("unrelated key joined controls")
	}
	if !VisitTextWithKey(pan, "", func(Candidate) bool { return true }) {
		t.Fatal("ordinary early-stop path lost")
	}
	folded := "４" + pan[1:4] + "\t" + pan[4:]
	if !VisitTextWithKey(folded, "card", func(c Candidate) bool { return c.Start == 0 && c.End == len(folded) && c.Digits == pan }) {
		t.Fatal("Unicode key span lost original offsets")
	}
}

func TestCardCorroboratedKeyNames(t *testing.T) {
	for _, key := range []string{"card", "CC", "card_number", "Card No", "pan", "credit_card", "cvv"} {
		if !CorroboratedKey(key) {
			t.Fatalf("payment key %q not recognized", key)
		}
	}
	for _, key := range []string{"", "note", "id", "cards", "panel", "x\":\"note"} {
		if CorroboratedKey(key) {
			t.Fatalf("non-payment key %q recognized", key)
		}
	}
}

// Each family has 200,000 deterministic samples. The bytes are synthetic,
// never credentials; keeping the seed fixed makes any false hit reproducible.
func TestCardReceiptStrictIdentifiers(t *testing.T) {
	const seed = uint64(1973)
	hits := make(map[string]int)
	for sample := range uint64(200_000) {
		var input [16]byte
		binary.BigEndian.PutUint64(input[:8], seed)
		binary.BigEndian.PutUint64(input[8:], sample)
		raw := sha512.Sum512(input[:])
		uuid := func(version byte) string {
			b := [16]byte(raw[:16])
			b[6] = b[6]&15 | version<<4
			b[8] = b[8]&63 | 128
			h := hex.EncodeToString(b[:])
			return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
		}
		const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
		var ulid [26]byte
		for i := range ulid {
			ulid[i] = alphabet[raw[i]&31]
		}
		ulid[0] = alphabet[raw[0]&7]
		values := map[string]string{
			"uuid4": uuid(4), "uuid7": uuid(7),
			"request":   fmt.Sprintf("s1-r%x-m000000", raw[:16]),
			"req-uuid":  "req-" + uuid(4),
			"session":   "proxy.run." + hex.EncodeToString(raw[:16]),
			"sha256":    hex.EncodeToString(raw[:32]),
			"sha512":    hex.EncodeToString(raw[:]),
			"base64":    base64.StdEncoding.EncodeToString(raw[:32]),
			"base64url": base64.RawURLEncoding.EncodeToString(raw[:64]),
			"base32":    base32.StdEncoding.EncodeToString(raw[:32]),
			"ulid":      string(ulid[:]),
		}
		for kind, value := range values {
			// A dash-grouped traffic card that happens to use a UUID shape is
			// the ordinary grammar, not a strict-only false hit.
			traffic := Visit(value, false, func(c Candidate) bool {
				return !c.PublicExample && !IsPublicTestPAN(c.Digits)
			})
			strict := VisitStrict(value, func(Candidate) bool { return true })
			if strict && !traffic {
				hits[kind]++
			}
		}
	}
	for kind, count := range hits {
		t.Errorf("%s: %d strict-only identifier false hits", kind, count)
	}
}

func TestCardReceiptStrictKeepsTrafficGrammar(t *testing.T) {
	pan := cardtest.Issuer("4019", 16)
	spaced := cardtest.Grouped(pan, " ")
	uuidShape := pan[:8] + "-" + pan[8:12] + "-" + pan[12:16] + "-0000-000000000000"
	for _, text := range []string{
		"ref-" + pan,
		"id:abc-" + spaced,
		"x" + pan,
		"?ref=a-" + pan,
		"req-" + pan,
		uuidShape,
		"https://api.vendor.example/ref-" + pan,
	} {
		traffic := Visit(text, false, func(c Candidate) bool {
			return !c.PublicExample && c.Digits == pan
		})
		strict := VisitStrict(text, func(c Candidate) bool { return c.Digits == pan })
		if !traffic || !strict {
			t.Errorf("traffic=%v strict=%v text=%q", traffic, strict, text)
		}
	}
	for _, text := range []string{"order_" + pan, "xx" + pan, "abc" + pan + "def"} {
		if Visit(text, false, func(c Candidate) bool { return !c.PublicExample }) || VisitStrict(text, func(Candidate) bool { return true }) {
			t.Errorf("letter-bounded tail became a card: %q", text)
		}
	}
}

func TestCardReceiptStrictIdentifierBoundaries(t *testing.T) {
	pan := cardtest.Issuer("4019", 16)
	id := "97304a31-7c5d-4f4e-2560-" + "783810564780"
	// These samples are not traffic cards. The strict extra must not invent one.
	for _, text := range []string{"11111111-1111-4111-8111-111111111111", "s1-r6da769a44d020c06aa83633d966c593c-m000000"} {
		if Visit(text, false, func(c Candidate) bool { return !c.PublicExample }) || VisitStrict(text, func(Candidate) bool { return true }) {
			t.Fatalf("identifier rejected: %q", text)
		}
		assertSeparateCard(t, text, pan)
	}
	// The last two groups of id are a dash-grouped traffic card. Receipts keep it.
	for _, text := range []string{id, "req-" + id} {
		var want string
		if !Visit(text, false, func(c Candidate) bool {
			if c.PublicExample {
				return false
			}
			want = c.Digits
			return true
		}) || want == "" || !VisitStrict(text, func(c Candidate) bool { return c.Digits == want }) {
			t.Fatalf("traffic card inside identifier dropped: %q", text)
		}
		assertSeparateCard(t, text, pan)
	}
}

func assertSeparateCard(t *testing.T, text, pan string) {
	t.Helper()
	for _, sep := range []string{" ", "\t", "\r", "\n", ":", ",", "/"} {
		for _, content := range []string{text + sep + pan, pan + sep + text} {
			if !VisitStrict(content, func(c Candidate) bool { return c.Digits == pan }) {
				t.Fatalf("identifier hid separate card: %q", content)
			}
		}
	}
}

func TestCardReceiptStrictPaymentTokens(t *testing.T) {
	pan := cardtest.Issuer("4019", 16)
	for _, prefix := range []string{"card-", "visa-", "credit-card-", "card_number_", "pan"} {
		if !VisitStrict(prefix+cardtest.Grouped(pan, "-"), func(c Candidate) bool { return c.Digits == pan }) {
			t.Errorf("payment token missed: %s", prefix)
		}
	}
}

func TestCardReceiptUUIDShape(t *testing.T) {
	for _, tc := range []struct {
		token string
		want  bool
	}{
		{"", false},
		{"111111111111411181111111111111111111", false},
		{"g1111111-1111-4111-8111-111111111111", false},
		{"ABCDEF01-2345-4678-8123-0123456789AB", true},
		{"11111111-1111-4111-8111-111111111111", true},
	} {
		if got := canonicalUUID(tc.token); got != tc.want {
			t.Errorf("UUID %q=%v want=%v", tc.token, got, tc.want)
		}
	}
}

func referencePaymentToken(token string) bool {
	first := strings.IndexFunc(token, func(r rune) bool { return r >= '0' && r <= '9' })
	if first <= 0 || !CorroboratedKey(strings.TrimRight(token[:first], "-_/")) {
		return false
	}
	for i := first; i < len(token); i++ {
		if asciiLetter(token[i]) {
			return false
		}
	}
	return true
}

func referenceStrictIdentifierSpans(text string) []identifierSpan {
	var spans []identifierSpan
	opaque := func(token string) bool {
		letters := strings.IndexFunc(token, func(r rune) bool { return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' }) >= 0
		return letters && !referencePaymentToken(token) || canonicalUUID(token)
	}
	for start := 0; start < len(text); {
		if !identifierByte(text[start]) {
			start++
			continue
		}
		end := start + 1
		for end < len(text) && identifierByte(text[end]) {
			end++
		}
		token := text[start:end]
		if !strings.Contains(token, "/") || encodedDigestToken(token) {
			if opaque(token) {
				spans = append(spans, identifierSpan{start, end})
			}
		} else {
			offset := start
			for _, part := range strings.Split(token, "/") {
				if opaque(part) {
					spans = append(spans, identifierSpan{offset, offset + len(part)})
				}
				offset += len(part) + 1
			}
		}
		start = end
	}
	return spans
}

func referenceVisitStrictNormalized(text string, yield func(Candidate) bool) bool {
	if Visit(text, false, func(c Candidate) bool {
		if c.PublicExample || IsPublicTestPAN(c.Digits) {
			return false
		}
		return yield(c)
	}) {
		return true
	}
	var run strings.Builder
	var offsets []int
	flush := func() bool {
		digits := run.String()
		if len(digits) < MinDigits {
			run.Reset()
			offsets = offsets[:0]
			return false
		}
		publicEnds := make([]int, len(digits))
		for public := range publicTestPANs {
			for offset := 0; offset < len(digits); {
				i := strings.Index(digits[offset:], public)
				if i < 0 {
					break
				}
				i += offset
				for start := i; start+MinDigits <= i+len(public); start++ {
					publicEnds[start] = max(publicEnds[start], i+len(public))
				}
				offset = i + 1
			}
		}
		for start := 0; start < len(digits); start++ {
			for size := MinDigits; size <= MaxDigits && start+size <= len(digits); size++ {
				value := digits[start : start+size]
				public := start+size <= publicEnds[start]
				if !public && ValidCardNumber(value) && !IsPublicTestPAN(value) && yield(Candidate{Start: offsets[start], End: offsets[start+size-1] + 1, Digits: value}) {
					return true
				}
			}
		}
		run.Reset()
		offsets = offsets[:0]
		return false
	}
	barriers := referenceStrictIdentifierSpans(text)
	nextBarrier := 0
	for i := 0; i < len(text); {
		if nextBarrier < len(barriers) && i == barriers[nextBarrier].start {
			if flush() {
				return true
			}
			i = barriers[nextBarrier].end
			nextBarrier++
			continue
		}
		size := 1
		switch {
		case digit(text[i]):
			run.WriteByte(text[i])
			offsets = append(offsets, i)
		case separator(text[i]) || controlSeparator(text[i]):
		default:
			var unicodeSeparator bool
			if text[i] >= utf8.RuneSelf {
				var r rune
				r, size = utf8.DecodeRuneInString(text[i:])
				unicodeSeparator = strictUnicodeSeparator(r)
			}
			if !unicodeSeparator && flush() {
				return true
			}
		}
		i += size
	}
	return flush()
}

func TestVisitStrictNormalizedReferenceParity(t *testing.T) {
	pan16 := cardtest.Issuer("4019", 16)
	pan14 := cardtest.Issuer("3019", 14)
	visaTestPAN := "4" + strings.Repeat("1", 15)
	digest32 := base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	sum64 := sha512.Sum512([]byte("strict-parity-digest"))
	digest64 := base64.RawStdEncoding.EncodeToString(sum64[:])
	letterDigestBytes := make([]byte, 32)
	for i := range letterDigestBytes {
		letterDigestBytes[i] = 0x41
	}
	letterDigest := base64.RawStdEncoding.EncodeToString(letterDigestBytes)

	corpus := []string{
		"",
		"s1-r174299982-m000042 https://api.vendor.example/v1/items/42 forward_response outcome allow",
		"card-" + cardtest.Grouped(pan16, "-"),
		"card-" + cardtest.Grouped(pan16, "-") + "a",
		"card-" + pan14 + "/suffix",
		"folder/" + cardtest.Grouped(pan16, "-"),
		cardtest.Grouped(pan16[:8], "-") + "/-abc-" + cardtest.Grouped(pan16[8:], "-"),
		cardtest.Grouped(pan16[:8], "-") + "/----/" + cardtest.Grouped(pan16[8:], "-"),
		cardtest.Grouped(pan16, "-") + "/",
		"11111111-1111-4111-8111-111111111111/" + pan16,
		"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa " + pan16,
		pan16[:8] + "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" + pan16[8:],
		digest32 + " " + pan16,
		digest64 + "/" + pan14,
		pan16[:8] + letterDigest + pan16[8:],
		cardtest.Grouped(pan16, "\u2212"),
		cardtest.Grouped(pan14, "\u00a0"),
		strings.Repeat("0", 40) + pan16 + strings.Repeat("9", 30),
		visaTestPAN + pan16,
		pan16[8:] + pan16 + pan16[:8] + "_" + pan16[8:] + pan16[8:] + " ",
		"prefix/alpha/beta/gamma/" + pan16[:8] + "\u2013" + pan16[8:],
	}

	state := 0x20261218
	nextInt := func(n int) int {
		state = (state*1103515245 + 12345) & 0x7fffffff
		return (state >> 16) % n
	}
	pieces := []string{
		"card-", "visa_", "req-", "s1-r99182-m000042", "abc", "----", "/", "+", "_", "-", " ", "\t", "\u2212", "\u00a0",
		pan16, pan14, pan16[:8], pan16[8:], visaTestPAN,
		"11111111-1111-4111-8111-111111111111", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		digest32, digest64, letterDigest, "0123", "4567", "89", "a",
	}
	for range 300 {
		var b strings.Builder
		count := 2 + nextInt(8)
		for range count {
			b.WriteString(pieces[nextInt(len(pieces))])
		}
		corpus = append(corpus, b.String())
	}

	for i, text := range corpus {
		for _, stopAfter := range []int{0, 1, 2} {
			var want, got []Candidate
			wantRet := referenceVisitStrictNormalized(text, func(c Candidate) bool {
				want = append(want, c)
				return stopAfter > 0 && len(want) >= stopAfter
			})
			gotRet := VisitStrictNormalized(text, func(c Candidate) bool {
				got = append(got, c)
				return stopAfter > 0 && len(got) >= stopAfter
			})
			if gotRet != wantRet || !reflect.DeepEqual(got, want) {
				t.Fatalf("case %d (stopAfter=%d) text=%q:\ngot  ret=%v cands=%+v\nwant ret=%v cands=%+v", i, stopAfter, text, gotRet, got, wantRet, want)
			}
		}
	}
}
