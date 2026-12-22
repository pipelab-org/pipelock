// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/testrand"
)

// inertSegmentText draws an ordinary structured text and, for about half the
// draws, hides a sensitive value in it: plain, encoded once or twice, broken by
// separators, or split across fields.
func inertSegmentText(rng *rand.Rand) string {
	pick := func(items ...string) string { return items[rng.IntN(len(items))] }
	token := func(alphabet string, n int) string {
		var b strings.Builder
		for range n {
			b.WriteByte(alphabet[rng.IntN(len(alphabet))])
		}
		return b.String()
	}
	encode := func(text string) string {
		switch rng.IntN(6) {
		case 0:
			return hex.EncodeToString([]byte(text))
		case 1:
			return base64.StdEncoding.EncodeToString([]byte(text))
		case 2:
			return base64.RawURLEncoding.EncodeToString([]byte(text))
		case 3:
			return base32.StdEncoding.EncodeToString([]byte(text))
		case 4:
			return strings.ToLower(rawBase32Hex.EncodeToString([]byte(text)))
		default:
			return text
		}
	}
	benign := func() string {
		switch rng.IntN(9) {
		case 0:
			return "https://" + pick("api.vendor.example", "cdn.vendor.example", "10.1.2.3:8080", "docs.vendor.example") + "/v" + strconv.Itoa(rng.IntN(9)) + "/items/" + token("0123456789", 1+rng.IntN(8)) + "?page=" + strconv.Itoa(rng.IntN(99)) + "&q=" + token("abcdefghij", 6)
		case 1:
			return token("0123456789abcdef", 8) + "-" + token("0123456789abcdef", 4) + "-7" + token("0123456789abcdef", 3)
		case 2:
			return token("0123456789abcdef", 8*(1+rng.IntN(8)))
		case 3:
			return token("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", 10+rng.IntN(50))
		case 4:
			return pick("recent_taint_sources", "taint_safe_read_only_action", "session_taint_level", "external_untrusted", "Content-Type")
		case 5:
			return pick("The garden is open today.", "status=200 bytes=2 reason=complete", "naïve café", "100% sure + more", "a&b &amp; c")
		case 6:
			return "2026-12-22T02:47:15." + token("0123456789", 9) + "Z"
		case 7:
			return encode(pick("plain words only", "hello world, hello", token("abcdefghijklmnop", 20)))
		default:
			return token("0123456789", 1+rng.IntN(13))
		}
	}
	sensitive := pick(
		inertTestSecret, inertTestSecret[2:21], "AKIA"+"QZ7RNP4XWM2KTJ8L", "ghp_"+strings.Repeat("aB3dE6gH9", 4),
		"219-"+"09-"+"9999", "4532"+"0151"+"1283"+"0366", "?token="+"Kd82jfPq",
		"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
	)
	hide := func() string {
		text := encode(sensitive)
		if rng.IntN(3) == 0 {
			text = encode(text)
		}
		if rng.IntN(3) == 0 {
			every := 5 + rng.IntN(9)
			sep := pick(".", "-", " ", "_", "!", ",")
			var b strings.Builder
			for i := range len(text) {
				b.WriteByte(text[i])
				if i%every == every-1 {
					b.WriteString(sep)
				}
			}
			text = b.String()
		}
		return text
	}
	fields := make([]string, 2+rng.IntN(10))
	for i := range fields {
		fields[i] = benign()
	}
	if rng.IntN(2) == 0 {
		at := rng.IntN(len(fields))
		hidden := hide()
		switch rng.IntN(4) {
		case 0:
			fields[at] = "https://api.vendor.example/x?d=" + hidden
		case 1:
			cut := len(hidden) / 2
			fields[at] = hidden[:cut]
			fields = append(fields, hidden[cut:])
		default:
			fields[at] = hidden
		}
	}
	switch rng.IntN(3) {
	case 0:
		return strings.Join(fields, pick(" ", "\n", "", ", "))
	case 1:
		return `{"` + strings.Join(fields, `","`) + `"}`
	default:
		var b strings.Builder
		b.WriteByte('{')
		for i, f := range fields {
			if i > 0 {
				b.WriteByte(',')
			}
			_, _ = fmt.Fprintf(&b, "%q:%q", "field_"+strconv.Itoa(i), f)
		}
		b.WriteByte('}')
		return b.String()
	}
}

// TestInertSegmentsKeepEveryResult scans the same texts with the screen off and
// on, on one long-lived scanner each so that remembered verdicts are reused,
// and requires identical results from every entry point.
func TestInertSegmentsKeepEveryResult(t *testing.T) {
	rounds := 700
	if raceEnabled {
		rounds = 80
	}
	if v, err := strconv.Atoi(os.Getenv("PIPELOCK_INERT_ROUNDS")); err == nil {
		rounds = v
	}
	seed := uint64(4)
	if v, err := strconv.ParseUint(os.Getenv("PIPELOCK_INERT_SEED"), 10, 64); err == nil {
		seed = v
	}
	plain, screened := inertTestScanner(t, true), inertTestScanner(t, true)
	plain.inertSegmentsOnce.Do(func() {}) // leaves the screen unset
	if plain.inertSegmentsFor("x") != nil || screened.inertSegmentsFor("x") == nil {
		t.Fatal("the comparison needs one scanner with the screen and one without")
	}
	entries := map[string]func(*Scanner, context.Context, string) TextDLPResult{
		"receipt":  (*Scanner).ScanTextForReceiptDLP,
		"outbound": (*Scanner).ScanTextForDLP,
		"quiet":    (*Scanner).ScanTextForDLPQuiet,
		"inbound":  (*Scanner).ScanTextForDLPInbound,
		"body":     (*Scanner).ScanRequestBodyTextForDLP,
	}
	rng := testrand.New(seed, 6)
	dirty, clean := 0, 0
	for range rounds {
		text := inertSegmentText(rng)
		for name, scan := range entries {
			want, got := scan(plain, t.Context(), text), scan(screened, t.Context(), text)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("%s scan of %q changed:\n got %+v\nwant %+v", name, text, got, want)
			}
			if want.Clean {
				clean++
			} else {
				dirty++
			}
		}
	}
	t.Logf("clean=%d dirty=%d", clean, dirty)
	if clean < rounds || dirty < rounds/2 {
		t.Fatalf("vacuous corpus: clean=%d dirty=%d", clean, dirty)
	}
}

func TestInertSegmentsStayOff(t *testing.T) {
	s := inertTestScanner(t, false)
	if s.inertSegmentsFor(strings.Repeat("a", inertSegmentTextLimit)) != nil {
		t.Fatal("texts that can reach a work budget must keep exact accounting")
	}
	ctx, cancel := context.WithCancel(t.Context())
	c := s.inertSegmentsFor("text")
	// Find an ordinary segment that only the concrete proof can settle.
	rng := testrand.New(2, 3)
	segment := ""
	for range 2000 {
		var nonce [16]byte
		for i := range nonce {
			nonce[i] = byte(rng.Uint32() & 0xff)
		}
		candidate := "run-" + hex.EncodeToString(nonce[:]) + "-m000005"
		screen := s.newInertViewScan(c.plan, c.hasSecrets, c.knownMin, s.seedEnabled)
		if screen.provesCarrier(candidate) {
			continue
		}
		if _, _, _, ok := s.verifyConcreteDecodeCandidateClean(t.Context(), c.plan, candidate, c.hasSecrets, c.knownMin, s.seedEnabled); ok {
			segment = candidate
			break
		}
	}
	if segment == "" {
		t.Fatal("no segment needs the concrete proof")
	}
	cancel()
	verdicts := s.newInertVerdicts("text", false, nil)
	if verdicts.inert(ctx, segment) {
		t.Fatal("a canceled proof reported a segment inert")
	}
	if !verdicts.inert(t.Context(), segment) {
		t.Fatal("a canceled proof was remembered as a refusal")
	}
}

// TestInertVerdictsStayWithTheirMessage keeps the time a scan takes from telling
// one requester what another sent: only receipt scans may leave verdicts behind.
func TestInertVerdictsStayWithTheirMessage(t *testing.T) {
	s := inertTestScanner(t, false)
	text := "fetch https://api.vendor.example/v1/items/8f14e45fceea167a5a36dedd4bea2543?page=2"
	entries := func() int {
		cache := &s.inertSegmentsFor(text).plan.decodeCache
		held := 0
		for i := range cache.shards {
			cache.shards[i].mu.Lock()
			held += len(cache.shards[i].cur) + len(cache.shards[i].prev)
			cache.shards[i].mu.Unlock()
		}
		return held
	}
	before := entries()
	s.ScanTextForDLP(t.Context(), text)
	s.ScanTextForDLPInbound(t.Context(), text)
	s.ScanRequestBodyTextForDLP(t.Context(), text)
	s.Scan(t.Context(), "https://api.vendor.example/v1/items?alpha=one&beta=two&gamma=three")
	if after := entries(); after != before {
		t.Fatalf("ordinary scans left %d verdicts for other requesters", after-before)
	}
	if one, two := s.newInertVerdicts(text, false, nil), s.newInertVerdicts(text, false, nil); one == two {
		t.Fatal("two unrelated scans share one verdict store")
	}
	message := &sharedDecodes{}
	if first, second := s.newInertVerdicts(text, false, message), s.newInertVerdicts(text, false, message); first != second {
		t.Fatal("scans of one message did not share verdicts")
	}
	if s.newInertVerdicts(text, false, message) == s.newInertVerdicts(text, false, &sharedDecodes{}) {
		t.Fatal("two messages share verdicts")
	}
	if other := inertTestScanner(t, true); other.newInertVerdicts(text, false, message).c == s.inertSegmentsFor(text) {
		t.Fatal("a verdict store crossed scanner generations")
	}
	s.ScanTextForReceiptDLP(t.Context(), text)
	if entries() == before {
		t.Fatal("receipt scans stopped sharing verdicts; the check above is vacuous")
	}
}

// TestInertCarrierMatchesConcreteProof holds the symbol proof of a segment to
// the concrete one, including the work it charges.
func TestInertCarrierMatchesConcreteProof(t *testing.T) {
	rounds := 1500
	if raceEnabled {
		rounds = 200
	}
	for _, secret := range []bool{false, true} {
		s := inertTestScanner(t, secret)
		c := s.inertSegmentsFor("text")
		screen := s.newInertViewScan(c.plan, c.hasSecrets, c.knownMin, s.seedEnabled)
		rng := testrand.New(17, 4)
		proved, refused := 0, 0
		for range rounds {
			walkTextDLPSegments(inertSegmentText(rng), func(segment string, _ int) bool {
				size, views, assembled, clean := s.verifyConcreteDecodeCandidateClean(t.Context(), c.plan, segment, c.hasSecrets, c.knownMin, s.seedEnabled)
				if !clean {
					refused++
				}
				if !screen.provesCarrier(segment) {
					return true
				}
				proved++
				if !clean || assembled != 0 || size > screen.bytes || views > screen.views {
					t.Fatalf("segment %q: concrete proof clean=%v bytes=%d views=%d assembled=%d, screen charged bytes=%d views=%d", segment, clean, size, views, assembled, screen.bytes, screen.views)
				}
				return true
			})
		}
		t.Logf("secret=%v proved=%d refused=%d", secret, proved, refused)
		if proved < rounds || refused < rounds/20 {
			t.Fatalf("vacuous corpus: proved=%d refused=%d", proved, refused)
		}
	}
}
