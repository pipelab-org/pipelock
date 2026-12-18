// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func checkProofParity(t *testing.T, sc, fresh *Scanner, ctx context.Context, text string) {
	t.Helper()
	got := sc.ScanTextForDLP(ctx, text)
	want := fresh.ScanTextForDLP(WithInboundDirection(context.Background()), text)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("stream %+v, full scan %+v", got, want)
	}
}

func TestBundledSegmentProof(t *testing.T) {
	const plain = "quiet garden"
	encoded := base64.StdEncoding.EncodeToString([]byte(plain))
	prefix := strings.Repeat("note:", 110)
	for _, tc := range []struct {
		name                                       string
		warm, binaryOnly, promote, appendNew, move bool
	}{
		{name: "saved textual proof", warm: true},
		{name: "decoder only", warm: true, binaryOnly: true},
		{name: "promotion after skip", warm: true, promote: true},
		{name: "promotion after replay", promote: true},
		{name: "promotion of decoder only", warm: true, binaryOnly: true, promote: true},
		{name: "appended promotion", promote: true, appendNew: true},
		{name: "evicted and appended promotion", promote: true, move: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sc := newBundledDeltaTestScanner(t, false)
			fresh := newBundledDeltaTestScanner(t, false)
			plan := sc.reassemblyPlan
			parent := prefix + encoded + ":"
			child := parent + "end"
			drop, kept := 0, len(parent)
			if tc.promote {
				child = parent + plain
			}
			if tc.appendNew || tc.move {
				parent = prefix
				kept = len(prefix)
				if tc.move {
					parent = encoded + ":" + prefix
					drop = len(encoded) + 1
				}
				child = prefix + encoded + ":" + plain
			}
			active, ok := collectActiveSegs(parent, dlpMinSegmentLen, &decodingMemo{})
			if !ok || tc.appendNew && len(active) != 0 || !tc.appendNew && (len(active) != 1 || !active[0].complete || len(active[0].views) == 0 || active[0].views[0].text != plain) {
				t.Fatalf("unexpected active segment %+v", active)
			}
			const pats = textDLPAllPatterns
			if tc.warm {
				texts := []string{encoded}
				for _, v := range active[0].views {
					texts = append(texts, v.text)
				}
				for _, text := range texts {
					key := assembledEmptyKey{plan, text, pats, tc.binaryOnly && text == plain}
					if plan.admitsAssembledView(text) {
						t.Fatalf("unexpected cue in %q", text)
					}
					plan.emptyTerminal(key, true)
				}
			}
			memo := &decodingMemo{reassemblyPlan: plan, reassemblyPatterns: pats}
			if tc.binaryOnly && tc.promote {
				memo.reassemblySetKind(plain, assembledTextView)
			}
			next, ok := replayAndVerifySegments(sc, child, drop, kept, dlpMinSegmentLen, active, memo, true, false, child, "", func(string, []decodedResult, *decodedRun) bool {
				t.Fatal("promoted segment reached verification")
				return false
			})
			if ok == tc.promote {
				t.Fatalf("replay accepted=%t, promotion=%t", ok, tc.promote)
			}
			if !tc.promote {
				if len(next) != 1 || (next[0].emptyPlan == plan) == tc.binaryOnly {
					t.Fatalf("unexpected retained proof %+v", next)
				}
				again := &decodingMemo{reassemblyPlan: plan, reassemblyPatterns: pats}
				if _, ok := replayAndVerifySegments(sc, child+" more", 0, len(child), dlpMinSegmentLen, next, again, true, false, child, "", nil); !ok {
					t.Fatal("lost clean segment")
				}
				if kind, known := again.viewKind(encoded); !known || !kind.textual() {
					t.Fatal("lost textual ancestry")
				}
			}
			ctx, advance, release := WithStreamSharedDecodes(WithInboundDirection(context.Background()))
			defer release()
			checkProofParity(t, sc, fresh, ctx, parent)
			advance()
			checkProofParity(t, sc, fresh, ctx, child)
		})
	}
}

func TestBundledPrefixExpansion(t *testing.T) {
	const tail = "GardenMarker"
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	cases := []struct{ name, expr, sample string }{
		{"finished product", `[a-h][a-h]([ab]+)`, "aba"},
		{"active product", `[a-h][a-h][ab]`, "abb"},
		{"mixed product", `[a-h]([a-h]|xyz+)`, "axyz"},
		{"alternative sum", `([a-h][a-h]|xy)`, "xy"},
		{"plus without anchor", `.+`, "abc"},
		{"empty variable repeat", `(?:){1,2}`, ""},
		{"repeat product", `[a-h]{3}`, "abc"},
	}
	for _, tc := range cases {
		if got := reassemblyExtendedLeadingLiterals(mustParse(t, tc.expr+tail)); got != nil {
			t.Errorf("%s: expected refusal, got %q", tc.name, got)
		}
		cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: tc.name, Regex: tc.expr + tail, Severity: config.SeverityHigh, Action: config.ActionBlock})
	}
	sc, fresh := MustNew(cfg), MustNew(cfg)
	defer sc.Close()
	defer fresh.Close()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, advance, release := WithStreamSharedDecodes(WithInboundDirection(context.Background()))
			defer release()
			text := tc.sample + tail
			checkProofParity(t, sc, fresh, ctx, text[:len(text)-1])
			advance()
			got := sc.ScanTextForDLP(ctx, text)
			want := fresh.ScanTextForDLP(WithInboundDirection(context.Background()), text)
			if !reflect.DeepEqual(got, want) || !findingNamed(got.Findings(), tc.name) {
				t.Fatalf("stream %+v, full scan %+v", got, want)
			}
		})
	}
}

func TestBundledProofGroups(t *testing.T) {
	for _, count := range []int{6, 7} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Internal = nil
			cfg.DLP.ScanEnv = false
			cfg.DLP.Patterns = nil
			var raw strings.Builder
			for i := range count {
				pat := fmt.Sprintf(`\b[A-Z]{2}%d[0-9]{7}\b`, i)
				cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: fmt.Sprintf("Marker %d", i), Regex: pat, Severity: config.SeverityHigh, Action: config.ActionBlock})
				fmt.Fprintf(&raw, " XY%d%s ", i, strings.Repeat("3", 7))
			}
			sc, fresh := MustNew(cfg), MustNew(cfg)
			defer sc.Close()
			defer fresh.Close()
			const codec = 3
			plan := sc.reassemblyPlan
			if n := len(plan.assembled.shapeGroups[textDLPAllPatterns][0][codec]); n != count {
				t.Fatalf("got %d groups, want %d", n, count)
			}
			text := encodeCodecPayload(codec, raw.String(), false)
			res := assembledLayer(plan, text, &assembledBudget{patterns: textDLPAllPatterns}, 0)
			for _, pat := range cfg.DLP.Patterns {
				if !findingNamed(res.findings, pat.Name) {
					t.Errorf("missing %s in %+v", pat.Name, res.findings)
				}
			}
			ctx, advance, release := WithStreamSharedDecodes(WithInboundDirection(context.Background()))
			defer release()
			checkProofParity(t, sc, fresh, ctx, text[:len(text)/2])
			advance()
			checkProofParity(t, sc, fresh, ctx, text)
		})
	}
}

func TestBundledProofArenaLimits(t *testing.T) {
	sc, fresh := newBundledDeltaTestScanner(t, false), newBundledDeltaTestScanner(t, false)
	text := strings.Repeat("quiet garden ", 32)
	for _, stream := range []bool{false, true} {
		base := WithInboundDirection(context.Background())
		var ctx context.Context
		var release func()
		if stream {
			ctx, _, release = WithStreamSharedDecodes(base)
		} else {
			ctx, release = WithSharedDecodes(base)
		}
		defer release()
		shared := contextDecodes(ctx, false)
		shared.arenaMu.Lock()
		shared.syncArenaWindowHeld(sc, "joined", "short", "")
		shared.syncMatchingArenaHeld(sc, "aux", 1, text)
		shared.syncMatchingArenaHeld(sc, "aux", 1, strings.Repeat("z", 300))
		shared.arenaMu.Unlock()
		if len(shared.arenas) > 0 && shared.arenas["joined"] != nil {
			t.Fatal("short window allocated an arena")
		}
		if _, ok := shared.lookupArenaWindowFor(text, sc.reassemblyPlan); ok != stream {
			t.Fatalf("bound=%t stream=%t", ok, stream)
		}
		if _, ok := shared.lookupArenaWindowFor(strings.Repeat("z", 300), sc.reassemblyPlan); ok {
			t.Fatal("replaced occupied slot")
		}
		checkProofParity(t, sc, fresh, ctx, text)
		checkProofParity(t, sc, fresh, ctx, strings.Repeat("z", 300))
	}
}

func TestBundledProofLaneWindows(t *testing.T) {
	sc, fresh := newBundledDeltaTestScanner(t, false), newBundledDeltaTestScanner(t, false)
	ctx, _, release := WithStreamSharedDecodes(WithInboundDirection(context.Background()))
	defer release()
	shared := contextDecodes(ctx, false)
	plain := strings.Repeat("~", 12000)
	encoded := base64.StdEncoding.EncodeToString([]byte(plain))
	SyncStreamWindow(ctx, sc, "lane", encoded, "")
	win, ok := shared.lookupArenaWindowFor(encoded, sc.reassemblyPlan)
	if !ok {
		t.Fatal("missing encoded window")
	}
	lane := &win.arena.codecs[1].lanes[0]
	if string(lane.data) != plain {
		t.Fatal("wrong lane")
	}
	memo := &decodingMemo{shared: shared, arenaAllowed: true, reassemblyPlan: sc.reassemblyPlan, reassemblyPatternLimit: textDLPAllPatterns}
	shared.registerLaneView(plain[:256], lane, lane.gen, 1, 0, 256)
	if _, ok := shared.lookupLaneView(plain[:256]); !ok {
		t.Fatal("missing lane view")
	}
	for range 2 {
		if memo.admitsAssembledView(plain[:256], arenaWindowBinding{}, false) {
			t.Fatal("unexpected admission")
		}
	}
	key := assembledEmptyKey{sc.reassemblyPlan, plain[:256], textDLPAllPatterns, false}
	if !sc.reassemblyPlan.emptyTerminal(key, false) {
		t.Fatal("missing no-nested proof")
	}
	// Disjoint windows fill all slots. Widen the last one leftward, then
	// insert another disjoint range and check eviction of the shortest.
	for _, w := range [][2]int{{0, 160}, {2400, 2600}, {4800, 5100}, {7200, 7600}, {7100, 7600}, {9600, 10200}} {
		text := plain[w[0]:w[1]]
		got := assembledLayerWithLane(sc.reassemblyPlan, text, &assembledBudget{}, 0, lane, w[0], w[1], lane.gen)
		want := assembledLayer(fresh.reassemblyPlan, text, &assembledBudget{}, 0)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("window %v: %+v vs %+v", w, got, want)
		}
	}
	seen := map[int]int{}
	for _, e := range lane.zeroCue {
		seen[e.prevBase] = e.prevEnd
	}
	if !reflect.DeepEqual(seen, map[int]int{2400: 2600, 4800: 5100, 7100: 7600, 9600: 10200}) {
		t.Fatalf("retained windows %v", seen)
	}
	checkProofParity(t, sc, fresh, ctx, encoded)
}

func TestBundledProofCacheScope(t *testing.T) {
	sc, fresh := newBundledDeltaTestScanner(t, false), newBundledDeltaTestScanner(t, false)
	plan := sc.reassemblyPlan
	for _, n := range []int{256, emptyTerminalShardBytes + 1} {
		text := strings.Repeat("~", n)
		key := assembledEmptyKey{plan, text, textDLPAllPatterns, false}
		if plan.admitsAssembledView(text) {
			t.Fatal("expected empty view")
		}
		plan.rememberEmptyFlags(key, emptyTerminalFlagLayerClean, 0)
		if plan.emptyTerminal(key, true) {
			t.Fatal("layer-only proof treated as terminal")
		}
		entry, found := plan.emptyEntry(key)
		if found != (n <= emptyTerminalShardBytes) || found && entry.flags&emptyTerminalFlagNoNested == 0 {
			t.Fatalf("size %d, cached=%t entry=%+v", n, found, entry)
		}
		ctx, _, release := WithStreamSharedDecodes(WithInboundDirection(context.Background()))
		defer release()
		checkProofParity(t, sc, fresh, ctx, text)
	}
}

func TestBundledProofCachedCancellation(t *testing.T) {
	sc, fresh := newBundledDeltaTestScanner(t, false), newBundledDeltaTestScanner(t, false)
	text := strings.Repeat("abcdef0123456789 ", 260)
	plan := sc.reassemblyPlan
	warm := textDecodingMemo(nil, false, &assembledAllowance{}, plan.kindInsensitive)
	warm.reassemblyPlan = plan
	warm.admitsAssembledView(text, arenaWindowBinding{}, false)
	warm.releaseTextDecodingMemo()
	key := assembledEmptyKey{plan, text, textDLPAllPatterns, false}
	entry, found := plan.emptyEntry(key)
	if !found || entry.flags&emptyTerminalFlagLayerClean == 0 || entry.flags&emptyTerminalFlagNoNested != 0 {
		t.Fatalf("expected layer-only entry: %+v", entry)
	}
	ctx, cancel := context.WithCancel(WithInboundDirection(context.Background()))
	defer cancel()
	memo := textDecodingMemo(nil, false, &assembledAllowance{}, plan.kindInsensitive)
	defer memo.releaseTextDecodingMemo()
	memo.reassemblyPlan = plan
	memo.scanCtx = ctx
	memo.reassemblySetKind(text, assembledTextView)
	id, _ := memo.reassemblyRemember(text)
	cancel()
	if !memo.reassemblyInspect(id) || memo.reassemblyIncomplete || memo.assembledBytes != 0 {
		t.Fatal("cached layer missed cancellation or charged nested work")
	}
	got, want := sc.ScanTextForDLP(ctx, text), fresh.ScanTextForDLP(ctx, text)
	if !reflect.DeepEqual(got, want) || !got.Incomplete || got.Clean {
		t.Fatalf("canceled warm %+v, full %+v", got, want)
	}
}

func TestBundledProofCompactedArena(t *testing.T) {
	sc, fresh := newBundledDeltaTestScanner(t, false), newBundledDeltaTestScanner(t, false)
	ctx, _, release := WithStreamSharedDecodes(WithInboundDirection(context.Background()))
	defer release()
	shared := contextDecodes(ctx, false)
	memo := &decodingMemo{shared: shared, arenaAllowed: true, reassemblyPlan: sc.reassemblyPlan}
	seg := strings.Repeat("Garden", 50)
	text := ":" + seg + ":"
	shared.arenaMu.Lock()
	_, ok := replayAndVerifySegments(sc, text, 0, 1, dlpMinSegmentLen, nil, memo, true, true, text, "", func(_ string, views []decodedResult, run *decodedRun) bool {
		return run.complete && len(views) > 0
	})
	shared.arenaMu.Unlock()
	if !ok {
		t.Fatal("clean segment refused")
	}
	if _, bound := shared.lookupArenaWindowFor(seg, sc.reassemblyPlan); !bound {
		t.Fatal("missing compacted segment binding")
	}
	checkProofParity(t, sc, fresh, ctx, text)
}

func TestBundledProofCapturedShape(t *testing.T) {
	for _, expr := range []string{`([a-z])`, `([a-z]{2}[0-9]{8})`} {
		shape, err := newAssembledShape(0, expr)
		if expr == `([a-z])` {
			if err == nil || shape != nil {
				t.Fatal("one byte shape has no positive run bound")
			}
		} else if err != nil || !shape.matchGrammar([]byte("xy"+strings.Repeat("4", 8))) {
			t.Fatalf("lost captured match: %v", err)
		}
	}
}

func TestBundledProofSelfPrefix(t *testing.T) {
	// Repeated encoding converges from the left. A complete quartet-aligned
	// prefix decodes to a shorter prefix of the same window.
	text := "V"
	for len(text) < 2048 {
		text = base64.RawStdEncoding.EncodeToString([]byte(text))
	}
	text = text[:768]
	decoded, err := base64.StdEncoding.DecodeString(text)
	if err != nil || !strings.HasPrefix(text, string(decoded)) {
		t.Fatal("expected a self-prefix")
	}
	sc, fresh := newBundledDeltaTestScanner(t, false), newBundledDeltaTestScanner(t, false)
	ctx, advance, release := WithStreamSharedDecodes(WithInboundDirection(context.Background()))
	defer release()
	shared := contextDecodes(ctx, false)
	checkProofParity(t, sc, fresh, ctx, text[:640])
	if len(shared.dlpDelta) == 0 {
		t.Fatal("missing parent")
	}
	advance()
	memo := textDecodingMemo(shared, true, &assembledAllowance{}, sc.reassemblyPlan.kindInsensitive)
	memo.inbound = true
	memo.cardSource = true
	defer memo.releaseTextDecodingMemo()
	memo.reassemblyPlan = sc.reassemblyPlan
	memo.scanCtx = ctx
	if _, ok := sc.tryDLPDeltaClean(ctx, text, textDLPOptions{scanSecretLeak: true, mergedClasses: true}, memo); ok {
		t.Fatal("reused promoted view")
	}
	if _, known := memo.viewKind(text); !known {
		t.Fatal("refused before decoding")
	}
	checkProofParity(t, sc, fresh, ctx, text)
}

func TestBundledProofDenseRuns(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = []config.DLPPattern{{Name: "Short run", Regex: `[0-3]{3}`, Severity: config.SeverityHigh, Action: config.ActionBlock}}
	sc, fresh := MustNew(cfg), MustNew(cfg)
	defer sc.Close()
	defer fresh.Close()
	ctx, advance, release := WithStreamSharedDecodes(WithInboundDirection(context.Background()))
	defer release()
	shared := contextDecodes(ctx, false)
	// Two compatible base64 symbols followed by a break per quartet.
	unit := base64.StdEncoding.EncodeToString([]byte{'0', '0', 255})
	first := strings.Repeat(unit, phaseArenaMaxCuesPerLane-1)
	second := first + unit[:3]
	syncWindow := func(text string) {
		shared.arenaMu.Lock()
		defer shared.arenaMu.Unlock()
		shared.syncMatchingArenaHeld(sc, "dense", 1, text)
	}
	syncWindow(first)
	arena := shared.arenas["dense0"]
	if arena == nil || arena.failed {
		t.Fatal("arena refused window below cap")
	}
	advance()
	syncWindow(second)
	if !arena.failed {
		t.Fatal("expected cap refusal")
	}
	atCap := false
	for _, track := range arena.codecs[1].tracks {
		if len(track.runs) == phaseArenaMaxCuesPerLane {
			atCap = true
			break
		}
	}
	if !atCap {
		t.Fatal("arena failed before the run cap")
	}
	if _, ok := shared.lookupArenaWindowFor(second, sc.reassemblyPlan); ok {
		t.Fatal("failed arena published a binding")
	}
	checkProofParity(t, sc, fresh, ctx, second)
}
