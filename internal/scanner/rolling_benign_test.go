// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"reflect"
	"strings"
	"testing"
	"unicode"

	"github.com/luckyPipewrench/pipelock/internal/configtest"
)

func TestResponseSimpleFoldBenignTextParity(t *testing.T) {
	reference := func(r rune) rune {
		canonical := r
		for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
			canonical = min(canonical, next)
		}
		return canonical
	}
	for _, text := range []string{
		"朝の公園と川辺。", "Café et thé. Καφές.", "K K s ſ", "公園\uFFFD", "街角\xff散歩",
	} {
		input := strings.Repeat(text+" ", 400)
		if got, want := responseSimpleFold(input), strings.Map(reference, input); got != want {
			t.Fatalf("fold differs for %q", text)
		}
	}
}

func TestRollingResponseBenignParity(t *testing.T) {
	cfg := configtest.Defaults()
	cfg.DLP.ScanEnv = false
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)
	var rolling RollingResponse
	text := strings.Repeat("朝の公園と川辺。 Café near the garden. ", 210)
	for _, next := range []string{" Public catalog", " A walk past the lake", " 夕方の風景"} {
		text = strings.TrimPrefix(text, "朝の公園と川辺。 ") + next
		plain := sc.ScanResponse(t.Context(), text)
		reused := rolling.Scan(t.Context(), sc, text, "", nil)
		if !plain.Clean || !reflect.DeepEqual(reused, plain) {
			t.Fatalf("rolling response differs from ordinary clean assessment: got %+v, want %+v", reused, plain)
		}
	}
}
