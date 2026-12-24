// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"net/url"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/testrand"
)

// cleanTextSample draws a short text in the shapes requests and receipts carry:
// structured fields, or neighbouring URLs and labels, with part of the text
// escaped. About half hold a sensitive value, some of them split.
func cleanTextSample(rng *rand.Rand) string {
	pick := func(items ...string) string { return items[rng.IntN(len(items))] }
	hexes := func(n int) string {
		var b strings.Builder
		for range n {
			b.WriteByte("0123456789abcdef"[rng.IntN(16)])
		}
		return b.String()
	}
	number := func(limit int) string { return strconv.Itoa(rng.IntN(limit)) }
	escape := func(text string) string {
		style := rng.IntN(7)
		var b strings.Builder
		for i := range len(text) {
			c := text[i]
			if rng.IntN(4) != 0 && isASCIIAlphanumeric(c) {
				b.WriteByte(c)
				continue
			}
			switch style {
			case 0:
				_, _ = fmt.Fprintf(&b, "%%%02X", c)
			case 1:
				_, _ = fmt.Fprintf(&b, "%%25%02x", c)
			case 2:
				_, _ = fmt.Fprintf(&b, "=%02X", c)
			case 3:
				_, _ = fmt.Fprintf(&b, "&#%d;", c)
			case 4:
				b.WriteString(pick("%zz", "%", "+") + string(rune(c)))
			case 5:
				b.WriteString(url.QueryEscape(string(rune(c))))
			default:
				b.WriteByte(c)
			}
		}
		return b.String()
	}
	hidden := func() string {
		text := inertSegmentText(rng)
		if at := rng.IntN(max(1, len(text)-60)); len(text) > 60 {
			text = text[at : at+60]
		}
		return text
	}
	secret := func() string {
		value := pick(
			inertTestSecret, inertTestSecret[2:21], "AKIA"+"QZ7RNP4XWM2KTJ8L", "ghp_"+strings.Repeat("aB3dE6gH9", 4),
			"219-"+"09-"+"9999", "4532"+"0151"+"1283"+"0366", "4532 "+"0151 "+"1283 "+"0366",
			"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
			"GB82"+"WEST"+"1234"+"5698"+"7654"+"32", "5HueCGU8r"+"MjxEXxiPu"+"D5BDku4Mk"+"FqeZyd4dZ"+"1jvhTVqvb"+"TLvyTJ",
		)
		if rng.IntN(2) == 0 {
			value = escape(value)
		}
		return value
	}
	piece := func() string {
		host := pick("api", "cdn", "registry", "api"+number(9)) + "." + pick("vendor.example", "vendor-"+number(99)+".example")
		if rng.IntN(5) == 0 {
			host += ":" + number(60000)
		}
		switch rng.IntN(13) {
		case 0:
			return "https://" + host
		case 1:
			return "https://" + host + "/v1/items?per_page=" + number(100) + "&page=" + number(100)
		case 2:
			return "https://" + host + "/search?q=" + pick("hello%20world", "hello+world", "a%2Fb", "caf%C3%A9", "x%zz") + "&n=" + number(5000)
		case 3:
			return "https://" + host + "/@scope/pkg-" + number(50)
		case 4:
			return "https://" + host + "/items/" + hexes(8) + "-" + hexes(4) + "-4" + hexes(3) + "-a" + hexes(3) + "-" + hexes(12)
		case 5:
			return "https://" + host + "/commits/" + hexes(40)
		case 6:
			return "https://" + host + "/x?" + pick("a", "token", "dns", "q") + "=" + hidden()
		case 7:
			return hidden()
		case 8:
			return "sha256:" + hexes(64)
		case 9:
			return "https://" + pick("user@", "user:"+hexes(6)+"@") + host + "/#" + hexes(rng.IntN(20))
		case 10:
			return escape("plain words, with punctuation; and more")
		default:
			return pick("forward_response", "allow", "anonymous", "external_read", "taint_safe_read_only_action", "GET", "outcome", "{}", "[1,2,3]", number(1<<30))
		}
	}
	pieces := make([]string, 1+rng.IntN(4))
	for i := range pieces {
		pieces[i] = piece()
	}
	if rng.IntN(3) == 0 {
		value := secret()
		at, cut := rng.IntN(len(pieces)), rng.IntN(len(value)+1)
		pieces[at] += value[:cut]
		pieces[(at+rng.IntN(2))%len(pieces)] += value[cut:]
	}
	return strings.Join(pieces, pick("", "", " ", ",", "/", "&k="))
}

// TestCleanTextMatchesScan holds the clean-text proof to the scan it replaces.
func TestCleanTextMatchesScan(t *testing.T) {
	rounds := 6000
	if raceEnabled {
		rounds = 500
	}
	if v, err := strconv.Atoi(os.Getenv("PIPELOCK_INERT_ROUNDS")); err == nil {
		rounds = v
	}
	seed := uint64(8)
	if v, err := strconv.ParseUint(os.Getenv("PIPELOCK_INERT_SEED"), 10, 64); err == nil {
		seed = v
	}
	for _, secret := range []bool{false, true} {
		plain, screened := inertTestScanner(t, secret), inertTestScanner(t, secret)
		plain.inertSegmentsOnce.Do(func() {}) // leaves the proof unset
		scans := map[cleanTextPolicy]func(context.Context, string) TextDLPResult{
			{receipt: true}: plain.ScanTextForReceiptDLP,
			{}:              plain.ScanTextForDLPQuiet,
			{inbound: true}: plain.ScanTextForDLPInbound,
		}
		rng := testrand.New(seed, 9)
		short, proved, dirty, missed := 0, 0, 0, 0
		for range rounds {
			text := cleanTextSample(rng)
			if len(text) > inertViewMaxBytes {
				continue
			}
			short++
			for policy, scan := range scans {
				verdicts := screened.newInertVerdicts(text, policy.receipt, nil)
				clean := verdicts.cleanText(t.Context(), text, policy)
				want := scan(t.Context(), text)
				if clean && !reflect.DeepEqual(want, TextDLPResult{Clean: true}) {
					t.Fatalf("policy %+v proved %q clean, but the scan found %+v", policy, text, want)
				}
				switch {
				case clean:
					proved++
				case want.Clean && len(want.InformationalMatches) == 0:
					missed++
				default:
					dirty++
				}
			}
		}
		t.Logf("secret=%v short=%d proved=%d dirty=%d missed=%d", secret, short, proved, dirty, missed)
		if proved < short/2 || dirty < short/4 {
			t.Fatalf("vacuous corpus: short=%d proved=%d dirty=%d", short, proved, dirty)
		}
	}
}

// cleanDocumentSample builds a small JSON document, or text close to one, whose
// numbers and nesting sit on both sides of the extraction budgets.
func cleanDocumentSample(rng *rand.Rand) string {
	pick := func(items ...string) string { return items[rng.IntN(len(items))] }
	number := func() string {
		text := pick("", "", "-") + pick("0", "1", "42", "4532"+"0151", "1283"+"0366", strconv.Itoa(1+rng.IntN(1<<30)))
		if rng.IntN(3) == 0 {
			text += "." + pick("0", "5", strconv.Itoa(rng.IntN(1<<30)))
		}
		if rng.IntN(3) == 0 {
			text += pick("e", "E") + pick("", "+", "-") + pick("0", "1", "9999", "10000", "10001", "010000", "010001", "99999", "123456")
		}
		return text
	}
	var value func(depth int) string
	value = func(depth int) string {
		switch n := rng.IntN(9); {
		case n < 3 || depth > 3:
			return number()
		case n == 3:
			return pick("true", "null", `""`)
		case n < 6:
			return `"` + pick("note", "row 7", number(), "4532 "+"0151 ", "1283 "+"0366", "a") + `"`
		default:
			items := make([]string, rng.IntN(5))
			for i := range items {
				items[i] = value(depth + 1)
				if n == 6 {
					items[i] = `"` + pick("a", "n", "total") + `":` + items[i]
				}
			}
			body := strings.Join(items, pick(",", ", ", ",\n"))
			if n == 6 {
				return "{" + body + "}"
			}
			return "[" + body + "]"
		}
	}
	text := value(0)
	if rng.IntN(8) == 0 {
		deep := 60 + rng.IntN(8)
		text = strings.Repeat("[", deep) + text + strings.Repeat("]", deep)
	}
	if rng.IntN(8) == 0 {
		text = text[:rng.IntN(len(text)+1)] // no longer a document
	}
	return pick("", "", " ", "\n") + text + pick("", "", " ", "x")
}

// TestCleanTextMatchesScanOnDocuments covers the refusals and card runs that
// depend on reading the text as a JSON document.
func TestCleanTextMatchesScanOnDocuments(t *testing.T) {
	rounds := 8000
	if raceEnabled {
		rounds = 800
	}
	if v, err := strconv.Atoi(os.Getenv("PIPELOCK_INERT_ROUNDS")); err == nil {
		rounds = v
	}
	seed := uint64(1)
	if v, err := strconv.ParseUint(os.Getenv("PIPELOCK_INERT_SEED"), 10, 64); err == nil {
		seed = v
	}
	plain, screened := inertTestScanner(t, false), inertTestScanner(t, false)
	plain.inertSegmentsOnce.Do(func() {}) // leaves the proof unset
	rng := testrand.New(seed, 10001)
	proved, limited := 0, 0
	for range rounds {
		text := cleanDocumentSample(rng)
		cards := text
		if rng.IntN(3) == 0 {
			cards = cleanDocumentSample(rng)
		}
		opts := textDLPOptions{typedCardView: rng.IntN(2) == 0, scanSecretLeak: rng.IntN(2) == 0}
		if !opts.typedCardView {
			cards = text
		}
		want := plain.scanTextDLPViews(t.Context(), text, cards, opts)
		policy := cleanTextPolicy{inbound: !opts.scanSecretLeak}
		if screened.newInertVerdicts(text, false, nil).cleanField(t.Context(), text, cards, policy) {
			proved++
			if !reflect.DeepEqual(want, TextDLPResult{Clean: true}) {
				t.Fatalf("proved %q with cards %q clean, but the scan found %+v", text, cards, want)
			}
		}
		for _, match := range want.Matches {
			if match.IsInspectionLimit() {
				limited++
				break
			}
		}
		if got := screened.scanTextDLPViews(t.Context(), text, cards, opts); got.Clean != want.Clean || len(got.Matches) != len(want.Matches) {
			t.Fatalf("scan of %q with cards %q changed from %+v to %+v", text, cards, want, got)
		}
	}
	t.Logf("proved=%d limited=%d", proved, limited)
	if proved < rounds/20 || limited < rounds/50 {
		t.Fatalf("vacuous corpus: proved=%d limited=%d", proved, limited)
	}
}

// TestCleanTextMatchesScanOnSeedPhrases puts seed phrases next to stray bytes and
// between unusual separators, where decoding decides which words touch.
func TestCleanTextMatchesScanOnSeedPhrases(t *testing.T) {
	rounds := 2500
	if raceEnabled {
		rounds = 250
	}
	if v, err := strconv.Atoi(os.Getenv("PIPELOCK_INERT_ROUNDS")); err == nil {
		rounds = v
	}
	seed := uint64(1)
	if v, err := strconv.ParseUint(os.Getenv("PIPELOCK_INERT_SEED"), 10, 64); err == nil {
		seed = v
	}
	plain, screened := inertTestScanner(t, false), inertTestScanner(t, false)
	plain.inertSegmentsOnce.Do(func() {}) // leaves the proof unset
	rng := testrand.New(seed, 12)
	pick := func(items ...string) string { return items[rng.IntN(len(items))] }
	strayBytes := func() string {
		return pick("", "", " ", "9", "x", "=", "\x01", "\x97", "\u00ad", "\u200b", "\u00b7", "\ufffd", "\n", ".", string([]byte{byte(rng.Uint32() & 0xff)}))
	}
	encode := func(text string, all bool) string {
		style := rng.IntN(6)
		switch {
		case style == 0 && all:
			return hex.EncodeToString([]byte(text))
		case style == 1 && all:
			return base64.StdEncoding.EncodeToString([]byte(text))
		}
		var b strings.Builder
		for i := range len(text) {
			c := text[i]
			if c >= 0x20 && c < 0x7f && c != '=' && c != '%' && c != '&' && (!all || rng.IntN(3) != 0) {
				b.WriteByte(c)
				continue
			}
			switch style {
			case 0, 1, 2, 3:
				_, _ = fmt.Fprintf(&b, "=%02X", c)
			case 4:
				_, _ = fmt.Fprintf(&b, "%%%02X", c)
			default:
				_, _ = fmt.Fprintf(&b, "&#%d;", c)
			}
		}
		return b.String()
	}
	proved, dirty := 0, 0
	for range rounds {
		separator := strayBytes()
		var phrase strings.Builder
		phrase.WriteString(strayBytes())
		for i := range 12 {
			if i > 0 {
				if rng.IntN(8) != 0 {
					phrase.WriteString(pick(" ", " ", ",", "-"))
				} else {
					phrase.WriteString(separator)
				}
			}
			phrase.WriteString([]string{"abandon", "about"}[i/11])
		}
		phrase.WriteString(strayBytes())
		text := pick("", "https://api.vendor.example/v1/items?page=", "notes ", "=41") + encode(phrase.String(), rng.IntN(2) == 0) + pick("", "&k=1", " end")
		if len(text) > inertViewMaxBytes {
			continue
		}
		for policy, scan := range map[cleanTextPolicy]func(context.Context, string) TextDLPResult{
			{receipt: true}: plain.ScanTextForReceiptDLP,
			{}:              plain.ScanTextForDLPQuiet,
			{inbound: true}: plain.ScanTextForDLPInbound,
		} {
			want := scan(t.Context(), text)
			if !want.Clean {
				dirty++
			}
			if screened.newInertVerdicts(text, policy.receipt, nil).cleanText(t.Context(), text, policy) {
				proved++
				if !reflect.DeepEqual(want, TextDLPResult{Clean: true}) {
					t.Fatalf("policy %+v proved %q clean, but the scan found %+v", policy, text, want)
				}
			}
		}
		p := newPathProof(t.Context(), screened.newInertVerdicts("", true, nil))
		first, second := rng.IntN(len(text)+1), rng.IntN(len(text)+1)
		first, second = min(first, second), max(first, second)
		var path piecePath
		for i, piece := range []string{text[:first], text[first:second], text[second:]} {
			path[i] = p.piece(piece)
		}
		if isPrintableASCIIText(text) && p.proves(path) && !plain.scansClean(t.Context(), text) {
			t.Fatalf("proved %q cut at %d and %d clean, but the scan flags it", text, first, second)
		}
		p.release()
	}
	t.Logf("proved=%d dirty=%d", proved, dirty)
	if proved < rounds/50 || dirty < rounds/2 {
		t.Fatalf("vacuous corpus: proved=%d dirty=%d", proved, dirty)
	}
}

// TestJoinedWordsAreReadAsOneText covers a text that is a single segment without its
// spaces, in which the scan finds an encoded run that no part of the text has.
func TestJoinedWordsAreReadAsOneText(t *testing.T) {
	// The header that Unix gzip writes. Go's own spells a '/', which gives the run a
	// segment to itself.
	coded := base64.StdEncoding.EncodeToString([]byte("\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\x03\x00"))
	for _, secret := range []bool{false, true} {
		full, proofs := inertTestScanner(t, secret), inertTestScanner(t, secret)
		full.inertSegmentsOnce.Do(func() {}) // leaves every proof unset
		verdicts := &inertVerdicts{c: proofs.inertSegmentsFor("")}
		tested := 0
		for at := 1; at < len(coded)-2; at++ {
			for _, between := range []string{" ", "  ", "\t", "\n"} {
				for _, text := range []string{"note ." + coded[:at] + between + coded[at:], "a." + coded[:at] + between + coded[at:] + " that", "one or two." + coded[:at] + between + coded[at:]} {
					if full.ScanTextForDLP(t.Context(), text).Clean {
						continue
					}
					tested++
					if verdicts.cleanField(t.Context(), text, text, cleanTextPolicy{}) || proofs.ScanTextForDLP(t.Context(), text).Clean || proofs.scansClean(t.Context(), text) {
						t.Errorf("secret=%v: cleared %q", secret, text)
					}
				}
			}
		}
		if tested < 50 {
			t.Errorf("the scan refuses only %d of these texts", tested)
		}
	}
}

// TestLineBreakEndsRadixPrefix covers hex digits that a text shows only before its line
// breaks are removed: "0x4\nf" reads as 04f, "0x4f" as 4f.
func TestLineBreakEndsRadixPrefix(t *testing.T) {
	coded := []byte("p ghp_" + strings.Repeat("Ab3dE6", 6))
	for range 2 {
		coded = []byte(base64.StdEncoding.EncodeToString(coded))
	}
	digits := hex.EncodeToString(coded)
	full, proofs := inertTestScanner(t, false), inertTestScanner(t, false)
	full.inertSegmentsOnce.Do(func() {}) // leaves every proof unset
	tested := 0
	for at := 0; at+2 < len(digits); at++ {
		if digits[at] != '0' {
			continue
		}
		for _, between := range []string{"|", "~", "@"} {
			pairs := func(digits string) string {
				var b strings.Builder
				for i := range len(digits) {
					if i > 0 && i%2 == 0 {
						b.WriteString(between)
					}
					b.WriteByte(digits[i])
				}
				return b.String()
			}
			for _, end := range []string{"\n", "\t"} {
				text := pairs(digits[:at]) + between + "0x" + digits[at+1:at+2] + end + pairs(digits[at+2:])
				if full.ScanTextForDLP(t.Context(), text).Clean {
					continue
				}
				tested++
				if proofs.ScanTextForDLP(t.Context(), text).Clean {
					t.Errorf("cleared %q", text)
				}
			}
		}
	}
	if tested < 20 {
		t.Errorf("the scan refuses only %d of these texts", tested)
	}
}

// inertTestArchives hold "returned " and inertTestSecret, as Unix gzip and zlib write them,
// and an empty file. Go's own streams all end in bytes that spell "//".
var inertTestArchives = []string{
	"H4sIAAAAAAAAAytKLSktyktNUYgqNPfJNQqrsAxKMgnJswjPNvZIMYssMAQAaV91eSEAAAA=",
	"eJwrSi0pLcpLTVGIKjT3yTUKq7AMSjIJybMIzzb2SDGLLDAEAL6bC3M=",
	"H4sIAAAAAAAAAwMAAAAAAAAAAAA=",
}

// strayCarrierSample draws a file or value, sometimes cut short or split, in up to three
// layers of encoding with stray bytes on both sides of each. The bytes decide which
// decoder reads how much of a layer.
func strayCarrierSample(rng *rand.Rand, value string) string {
	pick := func(items ...string) string { return items[rng.IntN(len(items))] }
	encoders := []func([]byte) string{
		base64.StdEncoding.EncodeToString, base64.RawStdEncoding.EncodeToString, base64.RawURLEncoding.EncodeToString,
		rawBase32Standard.EncodeToString, rawBase32Hex.EncodeToString, hex.EncodeToString,
	}
	stray := func() string {
		var b strings.Builder
		for range rng.IntN(6) {
			b.WriteString(pick(string([]byte{byte(rng.IntN(32) & 0xff)}), string([]byte{byte((128 + rng.IntN(128)) & 0xff)}),
				pick("A", "z", "0", "4", "+", "/", "=", "-"), pick(" ", ".", ",", ":", "&", "%"), pick("\u00e9", "&lt", "&#65;", "%41")))
		}
		return b.String()
	}
	core := []byte(value)
	if rng.IntN(3) > 0 {
		core, _ = base64.StdEncoding.DecodeString(inertTestArchives[rng.IntN(len(inertTestArchives))])
	}
	if rng.IntN(4) == 0 {
		core = core[:2+rng.IntN(len(core)-2)]
	}
	text := encoders[rng.IntN(len(encoders))](core)
	if rng.IntN(2) == 0 {
		size, between := 1+rng.IntN(12)*rng.IntN(2), pick(" ", "\n", "\r\n", "-", ".", "\t", "\u00e9")
		var b strings.Builder
		for i := range len(text) {
			if i > 0 && i%size == 0 {
				b.WriteString(between)
			}
			b.WriteByte(text[i])
		}
		text = b.String()
		if at := rng.IntN(len(text)); rng.IntN(2) == 0 {
			text = text[:at] + pick("=E9", "=20", "&#9;", "%09") + text[at:]
		}
	}
	for range rng.IntN(3) {
		text = encoders[rng.IntN(len(encoders))]([]byte(stray() + text + stray()))
	}
	text += pick("", "", "A", "==", "that", "0x4", "-A", "%41")
	switch rng.IntN(4) {
	case 0:
		return "note " + text + " ends"
	case 1:
		return "see ." + text + " the"
	case 2:
		filler := strings.Repeat("each page holds up to fifty records. ", 20)
		return filler + text + " " + filler
	}
	return text
}

// TestProofsMatchScanOfStrayCarriers compares scans with proofs and without. Scale it
// with PIPELOCK_INERT_ROUNDS and draw other samples with PIPELOCK_INERT_SEED.
func TestProofsMatchScanOfStrayCarriers(t *testing.T) {
	seed, rounds := parseInertSeedAndRounds(600, 60, 23)
	// Known values bring readings of their own, which can hide what the others miss.
	for value, secret := range map[string]bool{inertTestSecret: true, "ghp_" + strings.Repeat("Ab3dE6", 6): false} {
		rng := testrand.New(seed, 23)
		full, proofs := inertTestScanner(t, secret), inertTestScanner(t, secret)
		full.inertSegmentsOnce.Do(func() {}) // leaves every proof unset
		proofs.inertSegmentsFor("").offered.Store(largeTextPayoff)
		refused := 0
		for round := range rounds {
			text := strayCarrierSample(rng, value)
			want, got := full.ScanTextForDLP(t.Context(), text), proofs.ScanTextForDLP(t.Context(), text)
			if !want.Clean {
				refused++
			}
			if got.Clean != want.Clean || got.Incomplete != want.Incomplete || full.scansClean(t.Context(), text) != proofs.scansClean(t.Context(), text) {
				t.Fatalf("secret=%v round %d: with proofs clean=%v incomplete=%v, without clean=%v incomplete=%v: %q", secret, round, got.Clean, got.Incomplete, want.Clean, want.Incomplete, text)
			}
		}
		if refused < rounds/10 || refused > rounds*9/10 {
			t.Fatalf("vacuous corpus: secret=%v, %d of %d refused", secret, refused, rounds)
		}
	}
}
