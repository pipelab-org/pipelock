// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestCharacterFieldsParity(t *testing.T) {
	root, err := exec.CommandContext(t.Context(), "go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatal(err)
	}
	source, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(root)), "src", "strings", "strings.go"))
	if err != nil {
		t.Fatal(err)
	}
	run := strings.Repeat("65,", minDecimalCodeRun)
	fixture := officialAWSExampleKey
	inputs := []string{
		string(source), "ordinary prose", "# Heading\n\n- item", `{"result":42}`, "INFO 200 ok", fixture,
		run + "identifier65," + run, run + "\xff65," + run, run + "λ65," + run, run + "word," + run,
		run + "65.0,6.5e1,+65,.65e2," + run,
		strings.Repeat("0o101,", minDecimalCodeRun), strings.Repeat("0b1000001,", minDecimalCodeRun),
	}
	for _, s := range []string{fixture, run, string(source[:min(len(source), 1024)])} {
		inputs = append(inputs, base64.StdEncoding.EncodeToString([]byte(s)), base32.StdEncoding.EncodeToString([]byte(s)), hex.EncodeToString([]byte(s)))
	}
	inputs = append(inputs, strings.Join(inputs, " "))
	rng := rand.New(rand.NewSource(819)) // #nosec G404 -- deterministic parity corpus.
	parts := []string{run, "word", "65", "-0", ".65e2", "6.5e1", "0o101", "0b1000001", "\xff", "\x00", "λ", "。", "\n", ",", " ", "_"}
	for range 500 {
		var b strings.Builder
		for range 30 {
			b.WriteString(parts[rng.Intn(len(parts))])
		}
		inputs = append(inputs, b.String())
	}
	parsers := []func(string) (rune, bool){
		parseDecimalCharacterCode,
		func(f string) (rune, bool) { return parsePrefixedCharacterCode(f, 'o', 8) },
		func(f string) (rune, bool) { return parsePrefixedCharacterCode(f, 'b', 2) },
	}
	for i, s := range inputs {
		for kind, parse := range parsers {
			want, wr := decodeCharacterCodes(s, characterCodeSeparator, parse, true)
			got, gr := decodeCharacterCodes(s, nil, parse, true)
			if got != want || !slices.Equal(gr, wr) {
				t.Fatalf("case %d parser %d differs in output or source ranges", i, kind)
			}
		}
	}
}
