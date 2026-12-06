// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/base64"
	"sync"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// A receipt scope shares decodes across the scans of one receipt. A card URL
// must be found every time it is scanned in that scope, whatever URL tokens
// earlier scans in the scope or earlier tokens in the same text produced.
func TestURLCardSharedScopeRepeatScansKeepFindings(t *testing.T) {
	shifted := "A" + base64.RawStdEncoding.EncodeToString([]byte(" "+"4532"+"0151"+"1283"+"0366"+" "))
	for _, tc := range []struct {
		name    string
		pattern *config.DLPPattern
		query   string
	}{
		{name: "shared-query-concat", query: "a=" + shifted[:12] + "&b=" + shifted[12:]},
		{
			name:    "text-root-escape-with-shape-pattern",
			pattern: &config.DLPPattern{Name: "Review Shape Guard", Regex: `(?:^|[^0-9])[0-9]{3}-[0-9]{2}-[0-9]{4}(?:$|[^0-9])`, Severity: config.SeverityHigh},
			query:   "c=%5Cu0020&a=" + shifted[:12] + "&b=" + shifted[12:],
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Internal = nil
			cfg.DLP.ScanEnv = false
			if tc.pattern != nil {
				cfg.DLP.Patterns = append(cfg.DLP.Patterns, *tc.pattern)
			}
			s := MustNew(cfg)
			t.Cleanup(s.Close)
			tok1 := "https://a.vendor.example/?" + tc.query
			tok2 := "https://b.vendor.example/?" + tc.query
			if solo := s.ScanTextForReceiptDLP(t.Context(), tok2); solo.Clean || len(solo.Matches) == 0 {
				t.Fatalf("sanity: solo scan of %q was clean, want card finding", tok2)
			}
			ctx, release := WithSharedDecodes(t.Context())
			defer release()
			for _, text := range []string{tok1 + " " + tok2, tok2, tok1, tok2 + " " + tok1, tok2} {
				if got := s.ScanTextForReceiptDLP(ctx, text); got.Clean || len(got.Matches) == 0 {
					t.Fatalf("scan of %q under a shared scope was clean, want card finding", text)
				}
			}
		})
	}
}

// Receipt scans of one action share a scope across goroutines. Concurrent
// scans must agree with a serial scan of the same text.
func TestURLCardSharedScopeConcurrentScans(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	s := MustNew(cfg)
	t.Cleanup(s.Close)

	shifted := "A" + base64.RawStdEncoding.EncodeToString([]byte(" "+"4532"+"0151"+"1283"+"0366"+" "))
	cardURL := "https://b.vendor.example/?a=" + shifted[:12] + "&b=" + shifted[12:]
	cleanURLs := []string{
		"https://cdn.vendor.example/catalog/page-1",
		"https://cdn.vendor.example/catalog/page-2?sort=asc",
		"https://img.vendor.example/a/b/c.png",
	}
	texts := append([]string{cardURL, cleanURLs[0] + " " + cardURL}, cleanURLs...)
	want := make([]bool, len(texts))
	for i, text := range texts {
		want[i] = s.ScanTextForReceiptDLP(t.Context(), text).Clean
	}
	if want[0] || !want[2] {
		t.Fatalf("sanity: card URL clean=%v, catalog URL clean=%v", want[0], want[2])
	}

	ctx, release := WithSharedDecodes(t.Context())
	defer release()
	var wg sync.WaitGroup
	for worker := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for round := range 40 {
				i := (worker + round) % len(texts)
				if got := s.ScanTextForReceiptDLP(ctx, texts[i]).Clean; got != want[i] {
					t.Errorf("scan %q under a shared scope: clean=%v, want %v", texts[i], got, want[i])
					return
				}
			}
		}()
	}
	wg.Wait()
}
