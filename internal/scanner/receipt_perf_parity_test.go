// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/cardtest"
	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestReassemblyLazyProducedDedupAndMemoSync(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)

	secret := "ghp_" + strings.Repeat("aB3dE5fG", 4) + "1234"
	encoded := base64.RawStdEncoding.EncodeToString([]byte(" " + secret + " "))
	// Two copies of the same base64-encoded secret split by a separator so
	// reassembly emits from an initially empty result.Matches slice (lazy map).
	text := encoded + " ! " + encoded
	memo := textDecodingMemo(nil, false, &assembledAllowance{}, sc.reassemblyPlan.kindInsensitive)
	defer memo.releaseTextDecodingMemo()
	memo.reassemblyPlan = sc.reassemblyPlan
	memo.reassemblyPatterns = textDLPAllPatterns
	memo.reassemblyPatternLimit = textDLPAllPatterns
	memo.reassemblyPatternSelected = true
	memo.reassemblyObserve(text)

	res := finishAssembled(TextDLPResult{Clean: true}, memo)
	if res.Clean || len(res.Matches) != 1 {
		t.Fatalf("expected exactly 1 deduplicated finding from repeated reassembled secret, got %d (%+v)", len(res.Matches), res.Matches)
	}
	if len(memo.reassemblyProduced) != 1 {
		t.Fatalf("expected memo.reassemblyProduced to record the emitted identity, got %d entries", len(memo.reassemblyProduced))
	}
}

func TestReassemblyLongNonAlphabetBodyRespectsCancelStride(t *testing.T) {
	// Non-card-only plan with textDLPCardPatterns selected leaves both hasRaw
	// and shapeGroups empty, exercising the empty-partition cancel stride loop.
	plan, err := newReassemblyPlan([]*compiledPattern{{name: "NonCardMark", re: regexp.MustCompile(`MARK[0-9]{4}`)}})
	if err != nil {
		t.Fatal(err)
	}
	if plan.assembled.hasRaw[textDLPCardPatterns][0][0] || len(plan.assembled.shapeGroups[textDLPCardPatterns][0][0]) != 0 {
		t.Fatal("sanity: expected empty card partition on non-card plan")
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	memo := textDecodingMemo(nil, false, &assembledAllowance{}, plan.kindInsensitive)
	defer memo.releaseTextDecodingMemo()
	memo.scanCtx = ctx
	memo.scanStop = true
	memo.reassemblyPlan = plan
	memo.reassemblyPatterns = textDLPCardPatterns
	memo.reassemblyPatternLimit = textDLPCardPatterns
	memo.reassemblyPatternSelected = true

	// Body longer than responseBodyContextCheckBytes must stop on cancel stride
	// even when the partition has neither raw needles nor shape groups.
	body := strings.Repeat("!@#", responseBodyContextCheckBytes)
	budget := &assembledBudget{memo: memo, patterns: textDLPCardPatterns}
	res := assembledLayer(plan, body, budget, 0)
	if !res.stopped {
		t.Fatalf("expected stopped=true on canceled empty-partition scan, got %+v", res)
	}
}

func TestReassemblyShortCueAndWindowGrowth(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)

	// Short-needle credentials (Twilio SK + Discord mfa.) encoded in hex with
	// separators must still cue through reassembly under hasRaw.
	twilio := "SK" + strings.Repeat("a1b2c3d4", 4)
	discord := "mfa." + strings.Repeat("AbCdEfGh12", 8) + "1234"
	for _, tc := range []struct {
		name  string
		value string
	}{
		{"twilio-hex", hex.EncodeToString([]byte(twilio))},
		{"discord-b64", base64.RawStdEncoding.EncodeToString([]byte(discord))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Insert separators so only reassembly recovers the secret.
			var split strings.Builder
			for i := 0; i < len(tc.value); i += 4 {
				if i > 0 {
					split.WriteByte(' ')
				}
				split.WriteString(tc.value[i:min(i+4, len(tc.value))])
			}
			res := sc.ScanTextForReceiptDLP(t.Context(), split.String())
			if res.Clean || len(res.Matches) == 0 {
				t.Fatalf("reassembly missed %s (%q)", tc.name, split.String())
			}
		})
	}

	// Near-budget mandatory-literal suffix cue shorter than the full pattern
	// minimum must still admit its lane and exhaust the remaining allowance.
	markPlan, err := newReassemblyPlan([]*compiledPattern{{name: "SuffixMark", re: regexp.MustCompile(`[0-9]{4}MARK`)}})
	if err != nil {
		t.Fatal(err)
	}
	budget := &assembledBudget{used: maxDecodeTotalBytes - 5, patterns: textDLPAllPatterns}
	res := assembledLayer(markPlan, hex.EncodeToString([]byte("00MARK")), budget, 0)
	if !res.incomplete {
		t.Fatalf("expected incomplete=true when short mandatory-literal cue charges 6 bytes against 5 remaining, got %+v (used=%d)", res, budget.used)
	}
}

func TestTextURLCardCleanDedupAndKeywords(t *testing.T) {
	pan14 := cardtest.Issuer("3019", 14)

	// Without keywords: duplicate clean targets are deduplicated while a later
	// dirty URL target is still detected with exact occurrence parity.
	cfgPlain := config.Defaults()
	cfgPlain.Internal = nil
	cfgPlain.DLP.ScanEnv = false
	scPlain := MustNew(cfgPlain)
	t.Cleanup(scPlain.Close)

	cleanURL := "https://api.vendor.example/items?a=1234567&b=8901234"
	dirtyURL := "https://api.vendor.example/billing?a=" + pan14[:7] + "&b=" + pan14[7:]
	text := cleanURL + " " + cleanURL + " " + dirtyURL
	plainRes := scPlain.ScanTextForReceiptDLP(t.Context(), text)
	if plainRes.Clean || len(plainRes.Matches) == 0 {
		t.Fatalf("expected card finding after duplicate clean URLs, got %+v", plainRes)
	}

	// With a keyword-gated Luhn card pattern: identical clean targets in
	// different keyword contexts must NOT be deduplicated away before the
	// keyword-bearing URL is evaluated.
	cfgKW := config.Defaults()
	cfgKW.Internal = nil
	cfgKW.DLP.ScanEnv = false
	cfgKW.DLP.Patterns = []config.DLPPattern{{
		Name:      "Keyword Luhn Card",
		Regex:     `[0-9]{14}`,
		Validator: "luhn",
		Severity:  config.SeverityHigh,
		Keywords:  []string{"billing"},
	}}
	scKW := MustNew(cfgKW)
	t.Cleanup(scKW.Close)

	// Split the 14-digit card across query parameters so only URL query-concat
	// reconstruction produces pan14, and separate the two URLs by > 50 bytes so
	// the keyword window around the first URL cannot reach "billing".
	noKWURL := "https://api.vendor.example/items?a=" + pan14[:7] + "&b=" + pan14[7:]
	withKWURL := "https://api.vendor.example/billing?a=" + pan14[:7] + "&b=" + pan14[7:]
	if soloNoKW := scKW.ScanTextForDLP(t.Context(), noKWURL); !soloNoKW.Clean {
		t.Fatalf("sanity: URL without keyword should be clean, got %+v", soloNoKW)
	}
	pad := strings.Repeat(" ordinary", 16)
	kwRes := scKW.ScanTextForDLP(t.Context(), noKWURL+pad+" "+withKWURL)
	foundURLKW := false
	for _, m := range kwRes.Matches {
		if m.PatternName == "Keyword Luhn Card" && m.Encoded == "url" {
			foundURLKW = true
			break
		}
	}
	if !foundURLKW {
		t.Fatalf("keyword-gated URL-reconstructed Luhn card missed when same target appeared clean first: %+v", kwRes)
	}
}

func TestOrderedQueryConcatAndProseParity(t *testing.T) {
	for _, raw := range []string{
		"",
		"a=1",
		"a=hello%20world",
		"a=1&b=2&c=",
		"a=%2534&b=5678&c=9012",
		"noval&k=v",
	} {
		gotConcat, gotProse := orderedQueryConcatAndProse(raw)
		wantConcat := orderedQueryConcat(raw)
		wantProse := orderedQueryProseSource(raw)
		if gotConcat != wantConcat || gotProse != wantProse {
			t.Fatalf("orderedQueryConcatAndProse(%q) = (%q, %q), want (%q, %q)", raw, gotConcat, gotProse, wantConcat, wantProse)
		}
	}
}

func TestHasMinimumCharacterCodeFieldsUTF8Parity(t *testing.T) {
	cases := []string{
		"",
		"123",
		"65,66,67",
		"65,66,67,68,69,70,71,72",
		"65\u00a066\u00a067\u00a068\u00a069\u00a070\u00a071\u00a072",
		"65\u300066\u300067\u300068\u300069\u300070\u300071\u300072",
		"http://127.0.0.1:8080/ok?wk=000001",
	}
	for _, s := range cases {
		want := 0
		for range strings.FieldsFuncSeq(s, characterCodeSeparatorFast) {
			want++
		}
		if got := hasMinimumCharacterCodeFields(s); got != (want >= minDecimalCodeRun) {
			t.Fatalf("hasMinimumCharacterCodeFields(%q) = %v, want %v (fields=%d)", s, got, want >= minDecimalCodeRun, want)
		}
	}
}
