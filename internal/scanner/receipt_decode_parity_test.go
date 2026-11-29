// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"reflect"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestReceiptCardJSONCandidateBenignInputs(t *testing.T) {
	for _, tc := range []struct {
		text string
		want bool
	}{
		{" catalog page", false},
		{" 朝の公園", false},
		{" true", false},
		{"null", false},
		{"  [1, 2, 3]", true},
		{`"year 2026"`, true},
		{"\r\n-12", true},
		{"2026 catalog", false},
		{"\t{}", true},
	} {
		if got := receiptCardJSONCandidate(tc.text); got != tc.want {
			t.Errorf("candidate %q = %v, want %v", tc.text, got, tc.want)
		}
		if _, found := strictReceiptCardMatch(tc.text, ""); found {
			t.Errorf("unexpected finding on catalog fixture %q", tc.text)
		}
	}
}

func TestReceiptSharedDecodesBenignParity(t *testing.T) {
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)
	ctx, release := WithSharedDecodes(t.Context())
	defer release()
	for _, input := range []string{
		"https://api.vendor.example/catalog?format=summary",
		"Page one is ready to review. 日本語のカタログ。",
		`{"note":"public catalog","status":"ready"}`,
	} {
		fresh := sc.ScanTextForReceiptDLP(t.Context(), input)
		for range 2 {
			reused := sc.ScanTextForReceiptDLP(ctx, input)
			if !fresh.Clean || !reflect.DeepEqual(reused, fresh) {
				t.Fatalf("shared receipt result = %+v, want ordinary result %+v", reused, fresh)
			}
		}
	}
}
