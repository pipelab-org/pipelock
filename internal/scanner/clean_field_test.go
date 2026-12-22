// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/jsonnumber"
	"github.com/luckyPipewrench/pipelock/internal/testrand"
)

func cleanFieldSample(shape string, n int) (string, string) {
	unit := "The garden crew recorded the weather and checked every row before lunch. "
	prefix, suffix := "", ""
	switch shape {
	case "code":
		unit = "func next(item string) string {\r\n\treturn strings.TrimSpace(item)\n}\n"
	case "json":
		prefix, suffix = `{"title":"report","notes":"`, `"}`
	case "mixed":
		unit = "weather 42 garden report\nrecorded in row 3\tbefore lunch "
	}
	size := n - len(prefix) - len(suffix)
	text := prefix + strings.Repeat(unit, size/len(unit)+1)[:size] + suffix
	if shape == "mixed" {
		return text, strings.ReplaceAll(text, "42", jsonnumber.StringNumberBoundary+"42"+jsonnumber.NumberStringBoundary)
	}
	return text, text
}

func BenchmarkCleanField(b *testing.B) {
	s := inertTestScanner(b, false)
	for _, shape := range []string{"prose", "code", "json", "mixed"} {
		for _, n := range []int{128, 512, 1024, 2048, 3994} {
			b.Run(fmt.Sprintf("%s/%d", shape, n), func(b *testing.B) {
				text, cards := cleanFieldSample(shape, n)
				b.SetBytes(int64(n))
				for b.Loop() {
					if result := s.ScanTextForDLPQuietWithTypedCardView(b.Context(), text, cards); !result.Clean || result.Incomplete {
						b.Fatal(result)
					}
				}
			})
		}
	}
}

// TestCleanFieldMatchesScan compares with an independent scanner whose inert
// proofs are disabled. Vary projection, direction and insertion point.
func TestCleanFieldMatchesScan(t *testing.T) {
	rounds := 1000
	if raceEnabled {
		rounds = 100
	}
	if n, err := strconv.Atoi(os.Getenv("PIPELOCK_INERT_ROUNDS")); err == nil {
		rounds = n
	}
	seed, _ := strconv.ParseUint(os.Getenv("PIPELOCK_INERT_SEED"), 10, 64)
	for _, secret := range []bool{false, true} {
		plain, screened := inertTestScanner(t, secret), inertTestScanner(t, secret)
		plain.inertSegmentsOnce.Do(func() {})
		rng := testrand.New(seed, 13)
		proved, dirty := 0, 0
		for i := range rounds {
			n := 40 + rng.IntN(660)
			if i%20 == 0 {
				n = 512 + rng.IntN(inertSegmentTextLimit-512)
			}
			shape := []string{"code", "json", "prose", "mixed"}[rng.IntN(4)]
			text, cards := cleanFieldSample(shape, n)
			if i%11 == 0 {
				text = strings.Repeat(" ", n-16) + "notes " + strconv.Itoa(i)
				cards = text
			}
			if rng.IntN(2) == 0 {
				value := []string{inertTestSecret, "AKIA" + "QZ7RNP4XWM2KTJ8L", "4532" + "0151" + "1283" + "0366", strings.Repeat("abandon ", 11) + "about"}[rng.IntN(4)]
				switch rng.IntN(4) {
				case 0:
					value = base64.StdEncoding.EncodeToString([]byte(value))
				case 1:
					value = hex.EncodeToString([]byte(value))
				case 2:
					value = fmt.Sprintf("%%%02X", value[0]) + value[1:]
				}
				cut := 1 + rng.IntN(len(value)-1)
				sep := []string{"", "\n", "\r\n", "\t", jsonnumber.NumberBoundary, `","`}[rng.IntN(6)]
				insert := " " + value[:cut] + sep + value[cut:] + " "
				at := rng.IntN(len(text) + 1)
				if rng.IntN(3) != 0 {
					text = text[:at] + insert + text[at:]
				}
				if rng.IntN(3) != 0 {
					cards = cards[:at] + insert + cards[at:]
				}
			}
			opts := textDLPOptions{typedCardView: i%3 != 0, scanSecretLeak: i%2 == 0}
			policy := cleanTextPolicy{inbound: !opts.scanSecretLeak}
			clean := screened.newInertVerdicts(text, false, nil).cleanField(t.Context(), text, cards, policy)
			want := plain.scanTextDLPViews(t.Context(), text, cards, opts)
			if clean {
				proved++
				if !reflect.DeepEqual(want, TextDLPResult{Clean: true}) {
					t.Fatalf("seed=%d secret=%v i=%d unexpected result %+v", seed, secret, i, want)
				}
			}
			if !want.Clean {
				dirty++
			}
		}
		t.Logf("seed=%d secret=%v fields=%d proved=%d dirty=%d", seed, secret, rounds, proved, dirty)
		if proved == 0 || dirty == 0 {
			t.Fatal("vacuous field corpus")
		}
	}
}

func TestCleanFieldBounds(t *testing.T) {
	s := inertTestScanner(t, false)
	ctx := t.Context()
	for _, tc := range []struct {
		shape string
		n     int
	}{{"mixed", 128}, {"code", 512}, {"prose", 512}, {"json", 512}} {
		text, cards := cleanFieldSample(tc.shape, tc.n)
		if !s.newInertVerdicts(text, false, nil).cleanField(ctx, text, cards, cleanTextPolicy{}) {
			t.Errorf("declined %s/%d", tc.shape, tc.n)
		}
	}
	v := s.newInertVerdicts("note", false, nil)
	for _, cards := range []string{strings.Repeat(" ", inertSegmentTextLimit), "45320151" + jsonnumber.NumberBoundary + "12830366", strings.Repeat("[", 256) + strings.Repeat("]", 256)} {
		if v.cleanField(ctx, "note", cards, cleanTextPolicy{}) {
			t.Errorf("accepted typed run or limited input of length %d", len(cards))
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if v.cleanField(canceled, "a\nb", "a\nb", cleanTextPolicy{}) {
		t.Fatal("accepted canceled scan")
	}
}
