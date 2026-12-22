// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestQueryProofParity(t *testing.T) {
	cfg := benchConfig()
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: "split warning", Regex: "notice[A-Z]{12}", Severity: "high", Action: config.ActionWarn})
	fast, slow := MustNew(cfg), MustNew(cfg)
	defer fast.Close()
	defer slow.Close()
	slow.inertSegmentsOnce.Do(func() {}) // force the original enumeration
	check := func(raw string) Result {
		t.Helper()
		target := "https://api.vendor.example/api?" + raw
		want := slow.Scan(t.Context(), target)
		for range 2 {
			got := fast.Scan(t.Context(), target)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("%q: got %+v, want %+v", raw, got, want)
			}
		}
		return want
	}
	for i := range 32 {
		check(fmt.Sprintf("a=v%d-token&b=%s&c=v%d&d=stuff", i, strings.Repeat("aZ_", i%8+1), 31-i))
	}
	for _, raw := range []string{"a=value0-token&b=value1-token&c=value2-token", "a=x&b=x&c=x&d=x", "a=12&b=34&c=56", "a=one&b=%2525&c=41", "a=one&b=&c=three&d=two", "a=4111&b=1111&c=1111&d=1111", "a=%FF&b=x&c=y", "a=red&b=blue&c=green&d=yellow"} {
		check(raw)
	}
	for _, token := range []string{"notice" + strings.Repeat("Q", 12), "sk-" + "ant-api03-" + testUpperPad} {
		for _, encoded := range []string{token, base64.RawURLEncoding.EncodeToString([]byte(token)), hex.EncodeToString([]byte(token))} {
			for size := 2; size <= 4; size++ {
				var q strings.Builder
				q.WriteString("first=ordinary")
				for i := range size {
					fmt.Fprintf(&q, "&part=%s&other=ordinary", encoded[i*len(encoded)/size:(i+1)*len(encoded)/size])
				}
				result := check(q.String())
				if result.Allowed && len(result.WarnMatches) == 0 {
					t.Fatalf("missing split finding for %d pieces, length %d", size, len(encoded))
				}
			}
		}
	}
}

func TestQueryProofEligibility(t *testing.T) {
	raw := "a=value0-token&b=value1-token&c=value2-token"
	values := querySubsequenceValues(raw)
	s := MustNew(benchConfig())
	defer s.Close()
	m := &decodingMemo{scanCtx: t.Context(), urlAccounting: true}
	if !s.queryProof(raw, values, m, false) {
		t.Fatal("ordinary query declined")
	}
	for _, other := range []*Scanner{testCanaryScanner(), keywordScanner(t, []string{"account"}, 50)} {
		defer other.Close()
		if other.queryProof(raw, values, m, false) {
			t.Fatal("unsupported configuration admitted")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	m.scanCtx = ctx
	if s.queryProof(raw, values, m, false) {
		t.Fatal("cached proof after cancellation")
	}
}
