// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// bundledLikeTestPatterns builds a set of non-decoder-allowed custom patterns
// that create kind-sensitive reassembly plans (!reassemblyKindInsensitive) and
// push shapeGroups above 4 (exercising the nGroups 5..8 unrolled paths in
// assembledLayerWithLane).
func bundledLikeTestPatterns() []config.DLPPattern {
	return []config.DLPPattern{
		{Name: "Bundle SSN Pattern", Regex: `\b\d{3}-\d{2}-\d{4}\b`, Severity: config.SeverityHigh, Action: config.ActionBlock},
		{Name: "Bundle MRN Pattern", Regex: `\bMRN-[0-9]{7}\b`, Severity: config.SeverityHigh, Action: config.ActionBlock},
		{Name: "Bundle DEA Pattern", Regex: `\b[A-Z]{2}\d{7}\b`, Severity: config.SeverityMedium, Action: config.ActionBlock},
		{Name: "Bundle NPI Pattern", Regex: `\bNPI[0-9]{10}\b`, Severity: config.SeverityMedium, Action: config.ActionBlock},
		{Name: "Bundle MBI Pattern", Regex: `\b[1-9][A-Z][0-9][A-Z]-[A-Z0-9]{3}-[A-Z0-9]{4}\b`, Severity: config.SeverityHigh, Action: config.ActionBlock},
		{Name: "Bundle Case Pattern", Regex: `\bCASE-[0-9]{4}-[A-Z]{4}\b`, Severity: config.SeverityMedium, Action: config.ActionBlock},
		{Name: "Bundle Auth Pattern", Regex: `\bAUTH#[0-9]{6}#OK\b`, Severity: config.SeverityMedium, Action: config.ActionBlock},
		{Name: "Bundle Claim Pattern", Regex: `\bCLM:[0-9]{5}:[0-9]{5}\b`, Severity: config.SeverityMedium, Action: config.ActionBlock},
	}
}

func newBundledDeltaTestScanner(t *testing.T, withEnvSecret bool) *Scanner {
	t.Helper()
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, bundledLikeTestPatterns()...)
	if withEnvSecret {
		t.Setenv("PIPELOCK_TEST_BUNDLED_ENV_SECRET", "envtok"+"_"+"AlphaBetaGamma"+"_"+"9876543210")
		cfg.DLP.ScanEnv = true
	}
	sc := WithoutTextProofs(MustNew(cfg))
	t.Cleanup(func() { sc.Close() })
	return sc
}

// TestDLPDeltaBundledKindSensitiveParity verifies that lifting
// !reassemblyKindInsensitive in tryDLPDeltaClean, raising
// maxDLPDeltaActiveSegBytes to 4096, handling wifOverlapRetry, syncing
// __compacted_seg__ arenas, and enabling depth-1 inner arenas preserve exact
// canonical TextDLPResult parity across benign, split-secret, WIF, and
// env-secret streams.
func TestDLPDeltaBundledKindSensitiveParity(t *testing.T) {
	sc := newBundledDeltaTestScanner(t, true)
	if sc.reassemblyPlan == nil || sc.reassemblyPlan.assembled == nil {
		t.Fatal("expected assembled reassembly plan")
	}

	// Verify bundled patterns actually create a kind-sensitive plan (at least one
	// pattern disallowed on decoded binary views).
	hasDisallowed := false
	for _, allowed := range sc.reassemblyPlan.assembled.decoderAllowed {
		if !allowed {
			hasDisallowed = true
			break
		}
	}
	if !hasDisallowed {
		t.Fatal("expected bundled-like patterns to produce a kind-sensitive reassembly plan")
	}

	awsKey := "AK" + "IA" + "IOSFODNN7" + "EXAMPLE"
	wifKey := "5HueCGU8rMjx" + "EXxiPuD5BDku4MkFqe" + "Zyd4dZ1jvhTVqvbTLvyTJ"
	envSecret := "envtok" + "_" + "AlphaBetaGamma" + "_" + "9876543210"
	baseWords := strings.Fields("On Monday begin at the garden and continue to the museum because the quiet paths remain clear after sunrise near the river")

	buildChunks := func(n int, extra ...string) []string {
		chunks := make([]string, 0, n+len(extra))
		for i := range n {
			// Include punctuation and long prose tokens that create >2 KiB compacted segments.
			chunks = append(chunks, fmt.Sprintf("task_update_%03d %s %s ", i, baseWords[i%len(baseWords)], baseWords[(i+3)%len(baseWords)]))
		}
		return append(chunks, extra...)
	}

	cases := []struct {
		name      string
		chunks    []string
		wantMatch string
	}{
		{
			name:   "benign long sliding window",
			chunks: buildChunks(140),
		},
		{
			name:   "benign with near-WIF Base58 noise",
			chunks: buildChunks(90, "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyT1 ", "KwdMAjGmerYanjeui5SHS7JkmpZvVipYvB2LJGU1ZxJwYvP98611 "),
		},
		{
			name:      "split valid Bitcoin WIF across compacted seam",
			chunks:    buildChunks(90, wifKey[:18], " "+wifKey[18:36], " "+wifKey[36:]),
			wantMatch: "Bitcoin WIF Private Key",
		},
		{
			name:      "split bundled MRN pattern across seam",
			chunks:    buildChunks(90, "MRN-", "1234", "567 "),
			wantMatch: "Bundle MRN Pattern",
		},
		{
			name:      "split bundled Case pattern across seam",
			chunks:    buildChunks(90, "CASE-", "2026-", "ABCD "),
			wantMatch: "Bundle Case Pattern",
		},
		{
			name:      "split base64 AWS key across seam",
			chunks:    buildChunks(90, base64.StdEncoding.EncodeToString([]byte(awsKey))[:12], base64.StdEncoding.EncodeToString([]byte(awsKey))[12:]+" "),
			wantMatch: "AWS Access ID",
		},
		{
			name:      "split hex AWS key across seam",
			chunks:    buildChunks(90, hex.EncodeToString([]byte(awsKey))[:16], hex.EncodeToString([]byte(awsKey))[16:]+" "),
			wantMatch: "AWS Access ID",
		},
		{
			name:      "split base32 env secret across seam",
			chunks:    buildChunks(90, base32.StdEncoding.EncodeToString([]byte(envSecret))[:20], base32.StdEncoding.EncodeToString([]byte(envSecret))[20:]+" "),
			wantMatch: "Environment Variable",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, nextEvent, release := WithStreamSharedDecodes(WithInboundDirection(context.Background()))
			defer release()

			var window string
			const maxWin = 2304
			sawEviction := false
			sawWanted := false
			for i, chunk := range tc.chunks {
				nextEvent()
				window += chunk
				if len(window) > maxWin {
					window = window[len(window)-maxWin:]
					sawEviction = true
				}
				SyncStreamWindow(ctx, sc, "bundled_delta", window, "")
				got := sc.ScanTextForDLP(ctx, window)
				want := sc.ScanTextForDLP(WithInboundDirection(context.Background()), window)
				if typedCardResultKey(got) != typedCardResultKey(want) {
					t.Fatalf("step %d parity mismatch:\n got %s\nwant %s", i, typedCardResultKey(got), typedCardResultKey(want))
				}
				for _, m := range got.Findings() {
					if tc.wantMatch != "" && strings.Contains(m.PatternName, tc.wantMatch) {
						sawWanted = true
					}
				}
			}
			if !sawEviction {
				t.Fatalf("expected rolling window eviction at maxWin=%d, final len=%d", maxWin, len(window))
			}
			if tc.wantMatch != "" && !sawWanted {
				t.Fatalf("expected finding containing %q, never triggered", tc.wantMatch)
			}
		})
	}
}

// TestDLPDeltaSubstringPromotionFailsClosed verifies dlpDeltaViewPromotesSubstring
// detects when a decoded binary view reproduces an exact >= dlpMinSegmentLen
// substring of the outer text (which would otherwise change kind-sensitive
// reassembly view classification from binary to textual).
func TestDLPDeltaSubstringPromotionFailsClosed(t *testing.T) {
	t.Parallel()
	outerA := "prefix_alpha_0123456789_suffix"
	outerB := "prefix_alpha_0123456789_suffix_compacted"

	// Exact match of >= dlpMinSegmentLen promotes substring => must fail closed.
	if !dlpDeltaViewPromotesSubstring("unrelated_parent", []decodedResult{{text: "alpha_0123456789", encoding: encodingBase64}}, outerA, outerB) {
		t.Fatal("expected >= dlpMinSegmentLen decoded view matching outer substring to fail closed")
	}
	// Short decoded view (< dlpMinSegmentLen) cannot affect segment reassembly.
	if dlpDeltaViewPromotesSubstring("unrelated_parent", []decodedResult{{text: "0123456", encoding: encodingBase64}}, outerA, outerB) {
		t.Fatal("short decoded view < dlpMinSegmentLen should not trigger false fail-closed")
	}
	// View identical to parent itself is not a new substring promotion.
	if dlpDeltaViewPromotesSubstring(outerA, []decodedResult{{text: outerA, encoding: encodingBase64}}, outerA, outerB) {
		t.Fatal("view identical to parent should not trigger substring promotion")
	}
}

// TestSyncLaneInnerArenaDepthAndResetSafety verifies that depth-1 inner arenas
// never recurse to depth-2 views, reset cleanly when the outer lane resets, and
// match uncached canonical decodes on depth-2 encoded credentials.
func TestSyncLaneInnerArenaDepthAndResetSafety(t *testing.T) {
	sc := newBundledDeltaTestScanner(t, true)
	ctx, nextEvent, release := WithStreamSharedDecodes(WithInboundDirection(context.Background()))
	defer release()

	// Construct a double-base64 payload wrapped in enough prose (>2 KiB) so the
	// depth-1 decoded view is >= 1024 B and eligible for syncLaneInnerArenaHeld.
	awsKey := "AK" + "IA" + "IOSFODNN7" + "EXAMPLE"
	innerB64 := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("quiet river path ", 100) + awsKey + " end"))
	outerB64 := base64.StdEncoding.EncodeToString([]byte(innerB64))

	nextEvent()
	SyncStreamWindow(ctx, sc, "inner_depth2", outerB64, "")
	got := sc.ScanTextForDLP(ctx, outerB64)
	want := sc.ScanTextForDLP(WithInboundDirection(context.Background()), outerB64)
	if typedCardResultKey(got) != typedCardResultKey(want) {
		t.Fatalf("depth-2 secret parity mismatch:\n got %s\nwant %s", typedCardResultKey(got), typedCardResultKey(want))
	}
	if len(got.Findings()) == 0 {
		t.Fatal("expected depth-2 base64 AWS key to be detected")
	}

	// Force outer arena reset via a completely disjoint large window and verify parity.
	nextEvent()
	disjoint := strings.Repeat("completely_new_disjoint_stream_content_12345 ", 60)
	SyncStreamWindow(ctx, sc, "inner_depth2", disjoint, "")
	gotDisjoint := sc.ScanTextForDLP(ctx, disjoint)
	wantDisjoint := sc.ScanTextForDLP(WithInboundDirection(context.Background()), disjoint)
	if typedCardResultKey(gotDisjoint) != typedCardResultKey(wantDisjoint) {
		t.Fatalf("post-reset parity mismatch:\n got %s\nwant %s", typedCardResultKey(gotDisjoint), typedCardResultKey(wantDisjoint))
	}
}

// TestAssembledLayerHighGroupCountParity verifies the unrolled nGroups 5..8
// switch cases in assembledLayerWithLane match cold canonical scanning across
// patterns occupying groups 5 through 8.
func TestAssembledLayerHighGroupCountParity(t *testing.T) {
	t.Parallel()
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, bundledLikeTestPatterns()...)
	sc := WithoutTextProofs(MustNew(cfg))
	t.Cleanup(func() { sc.Close() })

	plan := sc.reassemblyPlan
	if plan == nil || plan.assembled == nil {
		t.Fatal("expected assembled plan")
	}
	maxGroups := 0
	for codec := range reassemblyCodecs {
		if n := len(plan.assembled.shapeGroups[textDLPAllPatterns][0][codec]); n > maxGroups {
			maxGroups = n
		}
	}
	if maxGroups < 5 {
		t.Fatalf("expected >= 5 shape groups to exercise nGroups 5..8 unrolling, got max=%d", maxGroups)
	}

	payloads := []struct {
		name    string
		raw     string
		wantPat string // empty: this payload is not an assembled-layer case
	}{
		{"clean", strings.Repeat("ordinary garden museum sunrise river ", 80), ""},
		// These payloads are one contiguous encoding of a bundled pattern.
		// assembledLayer is the path that recovers them; the top-level scan
		// must not be the only check.
		{"mrn_b64", base64.StdEncoding.EncodeToString([]byte("record MRN-7654321 done")), "Bundle MRN Pattern"},
		{"mbi_b64", base64.StdEncoding.EncodeToString([]byte("id 1A2B-C3D-4E5F ok")), "Bundle MBI Pattern"},
		{"case_b32", base32.StdEncoding.EncodeToString([]byte("ref CASE-2026-WXYZ end")), "Bundle Case Pattern"},
		{"claim_hex", hex.EncodeToString([]byte("ticket CLM:12345:67890 ok")), "Bundle Claim Pattern"},
	}

	for _, tc := range payloads {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := sc.ScanTextForDLP(context.Background(), tc.raw)
			b := &assembledBudget{patterns: textDLPAllPatterns}
			res := assembledLayer(plan, tc.raw, b, 0)
			if tc.wantPat == "" {
				if len(got.Findings()) > 0 || len(res.findings) > 0 {
					t.Fatalf("clean payload produced findings: dlp=%v assembled=%v", got.Findings(), res.findings)
				}
				return
			}
			if !findingNamed(got.Findings(), tc.wantPat) {
				t.Fatalf("top-level scan missed %s: %+v", tc.wantPat, got.Findings())
			}
			if !findingNamed(res.findings, tc.wantPat) {
				t.Fatalf("assembled layer missed %s: %+v", tc.wantPat, res.findings)
			}
		})
	}
}

func findingNamed(findings []TextDLPMatch, name string) bool {
	for _, m := range findings {
		if m.PatternName == name {
			return true
		}
	}
	return false
}

// TestDLPDeltaBundledCanceledFailsClosed ensures cancellation during a bundled
// stream scan always returns Incomplete=true, Clean=false.
func TestDLPDeltaBundledCanceledFailsClosed(t *testing.T) {
	sc := newBundledDeltaTestScanner(t, false)
	parent, cancel := context.WithCancel(WithInboundDirection(context.Background()))
	ctx, nextEvent, release := WithStreamSharedDecodes(parent)
	defer release()

	win := strings.Repeat("quiet paths near the museum garden ", 200)
	nextEvent()
	SyncStreamWindow(ctx, sc, "cancel_test", win, "")
	if r := sc.ScanTextForDLP(ctx, win); !r.Clean {
		t.Fatalf("expected warm scan clean, got %s", typedCardResultKey(r))
	}

	cancel()
	nextEvent()
	win2 := win[40:] + "additional trailing words near the river"
	SyncStreamWindow(ctx, sc, "cancel_test", win2, "")
	got := sc.ScanTextForDLP(ctx, win2)
	if !got.Incomplete || got.Clean {
		t.Fatalf("canceled scan must fail closed: got %s", typedCardResultKey(got))
	}
}

// TestLaneMatchAndZeroCueSuffixProtection verifies that probing a narrower
// suffix window on a shared physDecodedLane (such as a 4 KB fixed window after
// a wider rolling window) does not shrink or evict the wider window's cached
// matchState or zeroCue proof.
func TestLaneMatchAndZeroCueSuffixProtection(t *testing.T) {
	t.Parallel()
	sc := newBundledDeltaTestScanner(t, false)
	ctx, nextEvent, release := WithStreamSharedDecodes(WithInboundDirection(context.Background()))
	defer release()

	// Build a wide clean ASCII window (<= maxReassembledTokenLen) and a strict
	// suffix sharing the exact same Base64 physical lane alignment (both symbol
	// counts are multiples of 4).
	wide := strings.Repeat("QuietGardenMuseumPath ", 160) // 3520 B (3360 b64 syms)
	suffix := wide[len(wide)-1760:]                       // 1760 B (1680 b64 syms)
	nextEvent()
	SyncStreamWindow(ctx, sc, "suffix_guard", wide, suffix)

	if r := sc.ScanTextForDLP(ctx, wide); !r.Clean {
		t.Fatalf("expected wide scan clean, got %s", typedCardResultKey(r))
	}
	shared := contextDecodes(ctx, false)
	if shared == nil {
		t.Fatal("expected stream sharedDecodes")
	}

	// Capture the wide window's backing lane and its initial matchBase/zeroCue.
	shared.mu.Lock()
	var wideLane *physDecodedLane
	var wideBase, wideEnd int
	var wideGen uint64
	for _, ref := range shared.laneViews {
		if ref.lane == nil {
			continue
		}
		ref.lane.mu.Lock()
		if ref.lane.matchState != nil && ref.lane.matchEnd-ref.lane.matchBase > wideEnd-wideBase {
			wideLane = ref.lane
			wideBase = ref.lane.matchBase
			wideEnd = ref.lane.matchEnd
			wideGen = ref.lane.gen
		}
		ref.lane.mu.Unlock()
	}
	shared.mu.Unlock()
	if wideLane == nil {
		t.Fatal("expected wide scan to populate at least one physDecodedLane matchState")
	}

	// Probe the narrower suffix on the same event.
	if r := sc.ScanTextForDLP(ctx, suffix); !r.Clean {
		t.Fatalf("expected suffix scan clean, got %s", typedCardResultKey(r))
	}

	wideLane.mu.Lock()
	defer wideLane.mu.Unlock()
	if wideLane.gen != wideGen {
		t.Fatalf("lane gen changed unexpectedly: %d -> %d", wideGen, wideLane.gen)
	}
	if wideLane.matchEnd == wideEnd && wideLane.matchBase > wideBase {
		t.Fatalf("narrow suffix shrank wide matchState base from %d to %d (end=%d)", wideBase, wideLane.matchBase, wideEnd)
	}
}

// A completed known-prefix probe can return only a subset of the ordinary
// views. Neither the initial window nor an append may cache it as exhaustive.
func TestDLPDeltaKnownOnlySegmentReuse(t *testing.T) {
	const (
		seg    = "sampleSegment"
		prefix = "x "
		window = prefix + seg + " "
	)
	for _, tc := range []struct {
		name         string
		minimum      uint8
		wantComplete bool
		wantViews    int
	}{
		{"ordinary", 0, true, 1},
		{"known-only", 8, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			memo := &decodingMemo{knownPrefixMinimum: tc.minimum}
			key := decodingMemoKey{text: seg, includeURL: true, knownMinimum: tc.minimum}
			memo.retainDecode(key, []decodedResult{{text: "sample view"}}, true)
			check := func(writer string, active []dlpDeltaActiveSeg, ok bool) {
				t.Helper()
				if !ok || len(active) != 1 || active[0].text != seg {
					t.Fatalf("%s: expected one active segment, got %v, ok=%t", writer, active, ok)
				}
				a := active[0]
				if a.complete != tc.wantComplete || len(a.views) != tc.wantViews {
					t.Errorf("%s: complete=%t, saved views=%d, want reusable=%t", writer, a.complete, len(a.views), tc.wantComplete)
				}
			}
			active, ok := collectActiveSegs(window, 8, memo)
			check("initial", active, ok)
			verify := func(_ string, _ []decodedResult, run *decodedRun) bool {
				return run.complete && run.knownOnlyBranch == (tc.minimum != 0)
			}
			active, ok = replayAndVerifySegments(nil, window, 0, len(prefix), 8, nil, memo, true, false, "", "", verify)
			check("append", active, ok)
		})
	}
}
