// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// A large document with many repeated non-secret tokens must still detect an
// encoded secret placed after the repeated tokens on both the core and
// configured segment-decoding paths.
func TestSegmentDedupPreservesLateEncodedSecrets(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
		Name:     "Late Segment Marker",
		Regex:    `LATESECRET_[0-9]{8}`,
		Severity: config.SeverityHigh,
	})
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)

	filler := strings.Repeat(`"additionalProperties":"description","parameters":"properties",`, 120)
	// Build a synthetic AWS-shaped key at runtime to avoid static credential scanners.
	awsKey := "AKIA" + "IOSFODNN7EXAMPLE"
	cases := []struct {
		name        string
		secret      string
		wantPattern string
	}{
		{name: "core_dlp_after_duplicates", secret: awsKey, wantPattern: "AWS Access ID"},
		{name: "configured_dlp_after_duplicates", secret: "LATESECRET_12345678", wantPattern: "Late Segment Marker"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			encoded := base64.StdEncoding.EncodeToString([]byte(tc.secret))
			body := `{"items":[` + filler + `"` + encoded + `"]}`
			res := sc.ScanTextForDLP(t.Context(), body)
			if res.Clean || HasInspectionLimit(res.Matches) {
				t.Fatalf("unexpected scan result: clean=%v hasLimit=%v matches=%v", res.Clean, HasInspectionLimit(res.Matches), matchNames(res.Matches))
			}
			if !slices.Contains(matchNames(res.Matches), tc.wantPattern) {
				t.Fatalf("missing expected pattern %q in %v", tc.wantPattern, matchNames(res.Matches))
			}
		})
	}
}

// Per-view segment deduplication in notePositionedTextSegmentDecodeBudget must
// still register keyword edges for each distinct view (e.g. raw vs HTML-decoded).
func TestSegmentBudgetDedupPreservesCrossViewKeywordEdges(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
		Name:     "Keyword Payment Number",
		Regex:    `[0-9]{16}`,
		Keywords: []string{"payment"},
		Severity: config.SeverityHigh,
	})
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)

	body := "AKIA" + "34393239313233343536373839303132pa yment\"&para"
	res := sc.ScanTextForDLP(t.Context(), body)
	if !slices.Contains(matchNames(res.Matches), "Keyword Payment Number") {
		t.Fatalf("expected Keyword Payment Number match, got %v", matchNames(res.Matches))
	}
}

// Within a single view, repeating an identical encoded segment when the
// required keyword appears only near the second occurrence must still match.
func TestSegmentDedupPreservesWithinViewKeywordContext(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
		Name:     "Keyword Payment Number",
		Regex:    `[0-9]{16}`,
		Keywords: []string{"payment"},
		Severity: config.SeverityHigh,
	})
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)

	// Build the 16-digit synthetic value at runtime so static scanners do not flag a card literal.
	encoded := hex.EncodeToString([]byte("4111" + strings.Repeat("1", 12)))
	body := "unrelated/" + encoded + "/" + strings.Repeat("filler ", 20) + "payment/" + encoded
	res := sc.ScanTextForDLP(t.Context(), body)
	if res.Clean || !slices.Contains(matchNames(res.Matches), "Keyword Payment Number") {
		t.Fatalf("expected Keyword Payment Number match when keyword sits near second occurrence, got clean=%v matches=%v",
			res.Clean, matchNames(res.Matches))
	}
}

// Segment deduplication must invoke observeAt at most once per unique segment
// in a single walk. Without per-walk dedup, registerKeywordTransform appends a
// duplicate keyword source node on every repeated occurrence.
func TestSegmentDedupSkipsRepeatedSegmentsAtCacheCap(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
		Name:     "Keyword Marker",
		Regex:    `KWMARK_[0-9]{8}`,
		Keywords: []string{"secret"},
		Severity: config.SeverityHigh,
	})
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)

	seg := strings.Repeat("61", 20)
	const repeats = 80
	body := strings.Repeat(seg+"/", repeats)

	check := func(name string, run func(memo *decodingMemo)) {
		t.Run(name, func(t *testing.T) {
			memo := textDecodingMemo(nil, false, nil, false)
			memo.reassemblyPlan = sc.reassemblyPlan
			memo.keywordMode = true
			memo.retainedBytes = maxDecodeTotalBytes
			defer memo.releaseTextDecodingMemo()

			run(memo)
			if memo.reassemblyIncomplete {
				t.Fatal("deduped repeated segments marked scan incomplete")
			}
			if got := len(memo.keywordSources[seg]); got != 1 {
				t.Fatalf("expected exactly 1 keyword source edge for repeated segment, got %d (repeats=%d)", got, repeats)
			}
		})
	}

	check("core", func(memo *decodingMemo) {
		sc.decodeCoreDLPPositionedSegments(body, memo, nil)
	})
	check("configured", func(memo *decodingMemo) {
		sc.decodePositionedTextSegments(body, memo, textDLPAllPatterns, nil, nil)
	})
	check("budget", func(memo *decodingMemo) {
		notePositionedTextSegmentDecodeBudget([]string{body}, memo, nil)
	})
}
