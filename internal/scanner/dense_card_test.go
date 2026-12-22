// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/base64"
	"reflect"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/cardtest"
	"github.com/luckyPipewrench/pipelock/internal/testrand"
)

// Corroboration is a pure pass with no decode memo or allowance. Compare
// every finding, including unexported attribution, in emission order.
func TestDenseCardParity(t *testing.T) {
	s := MustNew(benchConfig())
	defer s.Close()
	pan := cardtest.Issuer("4019", 16)
	plants := []string{"", pan, pan[:8] + "\n" + pan[8:], cardtest.Grouped(pan, "-"), `\u0034` + pan[1:], "４" + pan[1:], pan[:8] + `","` + pan[8:], base64.StdEncoding.EncodeToString([]byte(pan)), "1e15", "\xff"}
	check := func(text string) {
		t.Helper()
		got, want := s.corroboratedCardMatches(text), s.scanAllCorroboratedCards(text)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("different card evidence at length %d", len(text))
		}
	}
	for _, n := range []int{13, 14, 15, 16} {
		check(`{"card":[` + pan[:8] + "," + pan[8:n] + "]}")
		check("card " + pan[:n])
	}
	for _, n := range []int{8, 32, 1024, 4096, 16384, 65536} {
		for _, delta := range []int{-1, 0, 1} {
			for _, plant := range plants {
				check(strings.Repeat(" ", n+delta) + `{"card":["` + plant + `"]}`)
			}
		}
	}
	for seed := range uint64(4) {
		rng := testrand.New(seed, 37)
		const alphabet = "abcdef ABCDEF\t\r\n{}[],:;./#012345"
		for i := range 25000 {
			p := make([]byte, rng.IntN(96))
			for j := range p {
				p[j] = alphabet[rng.IntN(len(alphabet))]
			}
			plant := ""
			if i%2 == 0 {
				plant = plants[rng.IntN(len(plants))]
			}
			if i%3 == 0 {
				check(`{"note":"` + strings.Map(func(r rune) rune {
					if r < ' ' {
						return ' '
					}
					return r
				}, string(p)) + `","card":["` + plant + `"]}`)
			} else {
				check(string(p) + " card " + plant)
			}
		}
	}
}
