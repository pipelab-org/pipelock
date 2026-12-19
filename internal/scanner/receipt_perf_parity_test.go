// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"reflect"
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

func TestRawQuerySecurityPairsAndDoHParity(t *testing.T) {
	queries := []string{
		"",
		"a=1",
		"&a=1&&b=2;",
		";;k1=v1;k2;k3=a=b&",
		"k=%E2%9C%93&dns=abc",
	}
	for _, q := range queries {
		var want []rawQuerySecurityPair
		for _, pair := range strings.FieldsFunc(q, func(r rune) bool { return r == '&' || r == ';' }) {
			k, v, ok := strings.Cut(pair, "=")
			want = append(want, rawQuerySecurityPair{key: k, value: v, hasValue: ok})
		}
		got := rawQuerySecurityPairs(q)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("rawQuerySecurityPairs(%q) = %+v, want %+v", q, got, want)
		}
	}

	// Build a minimal valid DNS query message for "secret.vendor.example".
	dnsMsg := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		6, 's', 'e', 'c', 'r', 'e', 't',
		6, 'v', 'e', 'n', 'd', 'o', 'r',
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		0, 0x00, 0x01, 0x00, 0x01,
	}
	dnsParam := base64.RawURLEncoding.EncodeToString(dnsMsg)
	u, err := url.Parse("https://dns.vendor.example/dns-query?foo=1&%64%6e%73=" + dnsParam + "&bar=2")
	if err != nil {
		t.Fatal(err)
	}
	targets := urlDLPTargets(u, nil)
	foundDoH := false
	for _, tgt := range targets {
		if tgt.viewLabel == dlpViewLabel("doh") && strings.Contains(tgt.text, "secret.vendor.example") {
			foundDoH = true
			break
		}
	}
	if !foundDoH {
		t.Fatalf("urlDLPTargets missed DoH query target: %+v", targets)
	}
}

func TestBase64AndBase32BufferTiersParity(t *testing.T) {
	for _, size := range []int{24, 240, 600, 4200} {
		raw := strings.Repeat("AbCd0123", size/8+1)[:size]
		b64 := base64.StdEncoding.EncodeToString([]byte(raw))
		gotB64 := appendBase64Decodes(nil, b64, 0, nil)
		foundB64 := false
		for _, d := range gotB64 {
			if d.text == raw {
				foundB64 = true
				break
			}
		}
		if !foundB64 {
			t.Fatalf("base64 tier size=%d missed decoded payload", size)
		}

		b32 := base32.StdEncoding.EncodeToString([]byte(raw))
		gotB32 := appendBase32Views(nil, b32, nil)
		foundB32 := false
		for _, d := range gotB32 {
			if d.text == raw {
				foundB32 = true
				break
			}
		}
		if !foundB32 {
			t.Fatalf("base32 tier size=%d missed decoded payload", size)
		}
	}
}

func TestAssembledHexViewsBulkChargeParity(t *testing.T) {
	text := "prefix-" + hex.EncodeToString([]byte("0123456789abcdef")) + "-suffix"

	t.Run("fresh-vs-precharged-and-near-budget", func(t *testing.T) {
		freshBudget := &assembledBudget{}
		gotViews := assembledHexViews(text, freshBudget)

		// Compare against a budget with a pre-existing interval on phase 0 (forces fallback loop).
		preBudget := &assembledBudget{}
		preCharges := preBudget.chargesFor(text)
		preBudget.charge(preCharges, 0, 0, 0)
		preViews := assembledHexViews(text, preBudget)

		if gotViews != preViews {
			t.Fatalf("views mismatch: bulk=%q precharged=%q", gotViews, preViews)
		}
		if freshBudget.used != preBudget.used || freshBudget.incomplete || preBudget.incomplete {
			t.Fatalf("budget mismatch: bulk=(used=%d inc=%v) pre=(used=%d inc=%v)", freshBudget.used, freshBudget.incomplete, preBudget.used, preBudget.incomplete)
		}

		// Near maxDecodeTotalBytes: must still set incomplete and stop at the exact bound.
		nearBudget := &assembledBudget{used: maxDecodeTotalBytes - 3}
		nearViews := assembledHexViews(text, nearBudget)
		if !nearBudget.incomplete || nearBudget.used != maxDecodeTotalBytes || nearViews != [2]string{} {
			t.Fatalf("near-budget mismatch: used=%d inc=%v views=%q", nearBudget.used, nearBudget.incomplete, nearViews)
		}
	})
}

func TestAssembledChargesInlineSlotPromotionAndHexBacking(t *testing.T) {
	t.Run("single-source-inline-and-canonical-promotion", func(t *testing.T) {
		al := &assembledAllowance{}
		memo := textDecodingMemo(nil, false, al, false)
		defer memo.releaseTextDecodingMemo()

		b := &assembledBudget{memo: memo}
		first := "a1b2c3d4e5f6"
		c1 := b.chargesFor(first)
		if c1 == nil || b.charged != nil || b.registry != nil || b.firstCharges != c1 {
			t.Fatalf("expected inline single-source charge slot, got c1=%v charged=%v registry=%v first=%v", c1, b.charged, b.registry, b.firstCharges)
		}
		if !b.chargeHexPhases(c1, 6, 5) || b.used != 11 {
			t.Fatalf("chargeHexPhases failed: used=%d", b.used)
		}
		// Repeat call for same text stays on the inline slot without double-charging.
		if c1Again := b.chargesFor(first); c1Again != c1 || b.charged != nil {
			t.Fatalf("repeat chargesFor unexpectedly promoted: same=%v charged=%v", c1Again == c1, b.charged)
		}
		// Appending a disjoint later interval on phase 0 must not overwrite phase 1's inline backing.
		if !b.charge(c1, 0, 0, 10) || b.used != 12 {
			t.Fatalf("disjoint phase-0 charge failed: used=%d", b.used)
		}
		if len(c1.lanes[0][1]) != 1 || c1.lanes[0][1][0] != (assembledInterval{0, 5}) {
			t.Fatalf("phase-1 inline backing corrupted after phase-0 growth: %+v", c1.lanes[0][1])
		}

		// Second distinct text with identical hex projection promotes first and canonicalizes onto c1.
		sameProj := "!" + first + "!"
		c2 := b.chargesFor(sameProj)
		if c2 == nil || b.charged == nil || b.registry == nil || b.firstCharges != nil {
			t.Fatalf("expected promotion on second text: c2=%v charged=%v registry=%v first=%v", c2, b.charged, b.registry, b.firstCharges)
		}
		if c2.canonical[0] != c1 {
			t.Fatalf("expected second text to canonicalize codec 0 onto promoted first charges")
		}
		usedBefore := b.used
		if !b.chargeHexPhases(c2, 6, 5) || b.used != usedBefore {
			t.Fatalf("canonicalized second text double-charged: before=%d after=%d", usedBefore, b.used)
		}

		// Third distinct text with different projection charges independently.
		other := "00112233"
		c3 := b.chargesFor(other)
		if c3 == nil || c3.canonical[0] != nil {
			t.Fatalf("unexpected canonicalization for distinct hex projection: %+v", c3)
		}
		if !b.chargeHexPhases(c3, 4, 3) || b.used != usedBefore+7 {
			t.Fatalf("distinct third text charge mismatch: got=%d want=%d", b.used, usedBefore+7)
		}
	})

	t.Run("replay-payload-promotes-without-retaining-raw-text", func(t *testing.T) {
		al := &assembledAllowance{}
		memo := textDecodingMemo(nil, false, al, false)
		defer memo.releaseTextDecodingMemo()

		b := &assembledBudget{memo: memo}
		first := "12345678"
		c1 := b.chargesFor(first)
		if c1 == nil || !b.chargeHexPhases(c1, 4, 3) {
			t.Fatal("failed initial inline charge")
		}

		secretReplay := "deadbeef01234567"
		p := &assembledPayload{digest: sum256String(secretReplay)}
		memo.reassemblyReplayPayloads = map[assembledPayloadKey][]*assembledPayload{
			assembledPayloadFingerprint(secretReplay): {p},
		}
		cReplay := b.chargesFor(secretReplay)
		if cReplay == nil || b.firstCharges != nil {
			t.Fatalf("expected replay promotion: cReplay=%v first=%v", cReplay, b.firstCharges)
		}
		if _, leaked := b.charged[secretReplay]; leaked {
			t.Fatal("replay payload raw text leaked into charged map")
		}
		for _, entries := range b.registry.entries {
			for _, ent := range entries {
				if ent.source == secretReplay {
					t.Fatal("replay payload raw text leaked into charge registry entry")
				}
			}
		}
	})

	t.Run("cross-memo-shared-allowance-promotion", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.Internal = nil
		cfg.DLP.ScanEnv = false
		sc := MustNew(cfg)
		t.Cleanup(sc.Close)

		al := &assembledAllowance{}
		m1 := textDecodingMemo(nil, false, al, sc.reassemblyPlan.kindInsensitive)
		defer m1.releaseTextDecodingMemo()
		m2 := textDecodingMemo(nil, false, al, sc.reassemblyPlan.kindInsensitive)
		defer m2.releaseTextDecodingMemo()
		m1.reassemblyPlan = sc.reassemblyPlan
		m2.reassemblyPlan = sc.reassemblyPlan
		m1.reassemblyPatterns = textDLPAllPatterns
		m2.reassemblyPatterns = textDLPAllPatterns

		// Two views with identical hex projection (admitting nested hex via "26" -> '&'):
		// memo 1 charges inline into al.inlineCharge; memo 2 promotes and canonicalizes
		// onto memo 1's charges without double-charging.
		v1 := hex.EncodeToString([]byte("&plain-text-view"))
		v2 := "!" + v1 + "!"
		m1.reassemblyObserve(v1)
		m2.reassemblyObserve(v2)
		_ = finishAssembled(TextDLPResult{Clean: true}, m1, m2)

		alSolo := &assembledAllowance{}
		mSolo := textDecodingMemo(nil, false, alSolo, sc.reassemblyPlan.kindInsensitive)
		defer mSolo.releaseTextDecodingMemo()
		mSolo.reassemblyPlan = sc.reassemblyPlan
		mSolo.reassemblyPatterns = textDLPAllPatterns
		mSolo.reassemblyObserve(v1)
		_ = finishAssembled(TextDLPResult{Clean: true}, mSolo)

		if al.used == 0 || al.used != alSolo.used {
			t.Fatalf("cross-memo canonical promotion mismatch: shared=%d solo=%d", al.used, alSolo.used)
		}
		if al.firstCharges != nil || al.charged == nil || al.registry == nil {
			t.Fatalf("expected promoted shared allowance after two distinct memos: first=%v charged=%v reg=%v", al.firstCharges, al.charged, al.registry)
		}
	})
}

func TestAssembledLayerFlatShapeTableParity(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)

	flatPlan := sc.reassemblyPlan
	if flatPlan == nil || flatPlan.assembled == nil {
		t.Fatal("expected assembled plan")
	}
	var seenCounts [9]bool
	for set := textDLPAllPatterns; set <= textDLPCardPatterns; set++ {
		for dec := range flatPlan.assembled.shapeGroups[set] {
			for codec, c := range reassemblyCodecs {
				n := len(flatPlan.assembled.shapeGroups[set][dec][codec])
				flatLen := len(flatPlan.assembled.shapeFlatMasks[set][dec][codec])
				if n == 1 || n == 3 || n == 6 {
					wantLen := c.quantum * (1 << c.width) * n
					if flatLen != wantLen {
						t.Fatalf("expected flat table len=%d for (set=%d dec=%d codec=%d n=%d), got %d", wantLen, set, dec, codec, n, flatLen)
					}
					seenCounts[n] = true
				} else if flatLen != 0 {
					t.Fatalf("expected unused flat table to stay empty for n=%d, got len=%d", n, flatLen)
				}
			}
		}
	}
	for _, want := range []int{1, 3} {
		if !seenCounts[want] {
			t.Fatalf("sanity: default config did not exercise flat nGroups=%d (seen=%v)", want, seenCounts)
		}
	}
	// Build a 6-shape custom plan (6 shapes * 8 base32 phases = 48 lanes = 6 groups)
	// so the nGroups==6 flat-table branch is always exercised directly.
	sixPatterns := make([]*compiledPattern, 6)
	for i := range sixPatterns {
		sixPatterns[i] = &compiledPattern{
			name: "Shape" + string(rune('A'+i)),
			re:   regexp.MustCompile(`[0-9]{16}`),
		}
	}
	sixPlan, err := newReassemblyPlan(sixPatterns)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(sixPlan.assembled.shapeGroups[textDLPAllPatterns][0][3]); got != 6 {
		t.Fatalf("sanity: expected 6 base32 shape groups on sixPlan, got %d", got)
	}
	if wantFlat := reassemblyCodecs[3].quantum * (1 << reassemblyCodecs[3].width) * 6; len(sixPlan.assembled.shapeFlatMasks[textDLPAllPatterns][0][3]) != wantFlat {
		t.Fatalf("sanity: expected populated nGroups=6 flat table len=%d, got %d", wantFlat, len(sixPlan.assembled.shapeFlatMasks[textDLPAllPatterns][0][3]))
	}
	cloneWithoutFlat := func(src *reassemblyPlan) *reassemblyPlan {
		fallbackAssembled := *src.assembled
		fallbackAssembled.shapeFlatMasks = [textDLPCardPatterns + 1][2][5][]uint64{}
		return &reassemblyPlan{
			keywords:        src.keywords,
			kindInsensitive: src.kindInsensitive,
			patterns:        src.patterns,
			required:        src.required,
			assembled:       &fallbackAssembled,
		}
	}
	sixFallbackPlan := cloneWithoutFlat(sixPlan)
	sixInput := "p!" + base32.StdEncoding.EncodeToString([]byte(" 1234567890123456 ")) + "!q"
	bSixFlat := &assembledBudget{patterns: textDLPAllPatterns}
	bSixRef := &assembledBudget{patterns: textDLPAllPatterns}
	rSixFlat := assembledLayer(sixPlan, sixInput, bSixFlat, 0)
	rSixRef := assembledLayer(sixFallbackPlan, sixInput, bSixRef, 0)
	if len(rSixFlat.findings) == 0 || !reflect.DeepEqual(rSixFlat.findings, rSixRef.findings) ||
		rSixFlat.incomplete != rSixRef.incomplete || rSixFlat.stopped != rSixRef.stopped || bSixFlat.used != bSixRef.used {
		t.Fatalf("nGroups=6 parity mismatch: flat=(len=%d used=%d) ref=(len=%d used=%d)", len(rSixFlat.findings), bSixFlat.used, len(rSixRef.findings), bSixRef.used)
	}
	// Clone the default plan with shapeFlatMasks zeroed to force the default assembledShapeGroup.step path.
	fallbackPlan := cloneWithoutFlat(flatPlan)

	pan16 := cardtest.Issuer("4019", 16)
	ghToken := "ghp_" + strings.Repeat("aB3dE5fG", 4) + "1234"
	inputs := []struct {
		name string
		text string
	}{
		{"benign-url-with-slash", "http://127.0.0.1:36677/ok?wk=000106&tag=alpha-beta_gamma+delta"},
		{"hex-card", "x!" + hex.EncodeToString([]byte(" "+pan16+" ")) + "!y"},
		{"b64-token", "p!" + base64.StdEncoding.EncodeToString([]byte(" "+ghToken+" ")) + "+/q"},
		{"b64url-token", "p!" + base64.RawURLEncoding.EncodeToString([]byte(" "+ghToken+" ")) + "-_q"},
		{"b32-token", "p!" + base32.StdEncoding.EncodeToString([]byte(" "+ghToken+" ")) + "!q"},
		{"b32hex-card", "p!" + base32.HexEncoding.EncodeToString([]byte(" "+pan16+" ")) + "!q"},
	}

	for _, patSet := range []textDLPPatternSet{textDLPAllPatterns, textDLPCardPatterns} {
		for _, decoderOnly := range []bool{false, true} {
			for _, admissionOnly := range []bool{false, true} {
				for _, tc := range inputs {
					bFlat := &assembledBudget{patterns: patSet, decoderOnly: decoderOnly, admissionOnly: admissionOnly}
					bRef := &assembledBudget{patterns: patSet, decoderOnly: decoderOnly, admissionOnly: admissionOnly}
					rFlat := assembledLayer(flatPlan, tc.text, bFlat, 0)
					rRef := assembledLayer(fallbackPlan, tc.text, bRef, 0)
					if rFlat.incomplete != rRef.incomplete || rFlat.stopped != rRef.stopped ||
						bFlat.used != bRef.used || bFlat.admitted != bRef.admitted ||
						!reflect.DeepEqual(rFlat.findings, rRef.findings) {
						t.Fatalf("parity mismatch (%s set=%d decOnly=%v admOnly=%v): flat=(len=%d used=%d adm=%v inc=%v stop=%v) ref=(len=%d used=%d adm=%v inc=%v stop=%v)",
							tc.name, patSet, decoderOnly, admissionOnly,
							len(rFlat.findings), bFlat.used, bFlat.admitted, rFlat.incomplete, rFlat.stopped,
							len(rRef.findings), bRef.used, bRef.admitted, rRef.incomplete, rRef.stopped)
					}
				}
			}
		}
	}

	// Verify successful multi-chunk (>64 KiB) differential parity with a secret after the chunk boundary.
	chunkPad := strings.Repeat("!@# ", responseBodyContextCheckBytes/4+8)
	longSecret := chunkPad + "x!" + hex.EncodeToString([]byte(" "+pan16+" ")) + "!y"
	bLongFlat := &assembledBudget{patterns: textDLPAllPatterns}
	bLongRef := &assembledBudget{patterns: textDLPAllPatterns}
	rLongFlat := assembledLayer(flatPlan, longSecret, bLongFlat, 0)
	rLongRef := assembledLayer(fallbackPlan, longSecret, bLongRef, 0)
	if len(rLongFlat.findings) == 0 || !reflect.DeepEqual(rLongFlat.findings, rLongRef.findings) ||
		rLongFlat.incomplete != rLongRef.incomplete || rLongFlat.stopped != rLongRef.stopped || bLongFlat.used != bLongRef.used {
		t.Fatalf("multi-chunk flat parity mismatch: flat=(len=%d used=%d) ref=(len=%d used=%d)",
			len(rLongFlat.findings), bLongFlat.used, len(rLongRef.findings), bLongRef.used)
	}

	// Verify multi-chunk cancel stride parity against the fallback path.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	longBody := strings.Repeat("http://127.0.0.1:36677/ok?wk=000106 ", 2500)
	runCanceled := func(plan *reassemblyPlan) reassemblyResult {
		memo := textDecodingMemo(nil, false, &assembledAllowance{}, plan.kindInsensitive)
		defer memo.releaseTextDecodingMemo()
		memo.scanCtx = ctx
		memo.scanStop = true
		memo.reassemblyPlan = plan
		return assembledLayer(plan, longBody, &assembledBudget{memo: memo, patterns: textDLPAllPatterns}, 0)
	}
	rStopFlat := runCanceled(flatPlan)
	rStopRef := runCanceled(fallbackPlan)
	if !rStopFlat.stopped || rStopFlat.stopped != rStopRef.stopped || rStopFlat.incomplete != rStopRef.incomplete {
		t.Fatalf("canceled multi-chunk parity mismatch: flat=%+v ref=%+v", rStopFlat, rStopRef)
	}
}
