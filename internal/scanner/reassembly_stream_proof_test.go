// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"fmt"
	"reflect"
	"runtime"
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

func TestBundledProofWindows(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  func(*testing.T)
	}{
		{"ArenaLimits", testBundledArenaLimits},
		{"LaneWindows", testBundledLaneWindows},
		{"DenseRuns", testBundledDenseRuns},
	} {
		t.Run(tc.name, tc.run)
	}
}

func TestBundledProofCache(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  func(*testing.T)
	}{
		{"Groups", testBundledGroups},
		{"CapturedShape", testBundledCapturedShape},
		{"CacheScope", testBundledCacheScope},
		{"CachedCancellation", testBundledCachedCancellation},
	} {
		t.Run(tc.name, tc.run)
	}
}

func TestBundledProofReplay(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  func(*testing.T)
	}{
		{"SegmentProof", testBundledSegmentProof},
		{"PrefixExpansion", testBundledPrefixExpansion},
		{"CompactedArena", testBundledCompactedArena},
		{"SelfPrefix", testBundledSelfPrefix},
	} {
		t.Run(tc.name, tc.run)
	}
}

func testBundledSegmentProof(t *testing.T) {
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

func testBundledPrefixExpansion(t *testing.T) {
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
	sc, fresh := WithoutTextProofs(MustNew(cfg)), WithoutTextProofs(MustNew(cfg))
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

func testBundledGroups(t *testing.T) {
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
			sc, fresh := WithoutTextProofs(MustNew(cfg)), WithoutTextProofs(MustNew(cfg))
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

func testBundledArenaLimits(t *testing.T) {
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
		shared.syncArenaWindowHeld(sc, "joined", "short", "", 0)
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

func testBundledLaneWindows(t *testing.T) {
	sc, fresh := newBundledDeltaTestScanner(t, false), newBundledDeltaTestScanner(t, false)
	ctx, _, release := WithStreamSharedDecodes(WithInboundDirection(context.Background()))
	defer release()
	shared := contextDecodes(ctx, false)
	plain := strings.Repeat("~", 9600) + "-" + strings.Repeat("~", 2399)
	encoded := base64.StdEncoding.EncodeToString([]byte(plain))
	SyncStreamWindow(ctx, sc, "lane", encoded, "")
	indexStreamWindows(ctx, t)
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
	scanWindow := func(w [2]int) {
		t.Helper()
		text := plain[w[0]:w[1]]
		got := assembledLayerWithLane(sc.reassemblyPlan, text, &assembledBudget{}, 0, lane, w[0], w[1], lane.gen)
		want := assembledLayer(fresh.reassemblyPlan, text, &assembledBudget{}, 0)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("window %v: %+v vs %+v", w, got, want)
		}
	}
	for _, w := range [][2]int{{0, 160}, {2400, 2600}, {4800, 5100}, {7200, 7600}, {7100, 7600}, {9600, 10200}} {
		scanWindow(w)
	}
	seen := map[int]int{}
	for _, e := range lane.zeroCue {
		seen[e.prevBase] = e.prevEnd
	}
	if !reflect.DeepEqual(seen, map[int]int{2400: 2600, 4800: 5100, 7100: 7600, 9600: 10200}) {
		t.Fatalf("retained windows %v", seen)
	}
	// A contained read preserves the wider proof. A cold scan replaces it.
	saved := lane.zeroCue
	scanWindow([2]int{9700, 10100})
	if lane.zeroCue != saved {
		t.Fatal("contained read replaced the wider proof")
	}
	// Only the dropped prefix contains a URL alphabet difference. The
	// overlapping read carries that conservative flag into the new proof.
	scanWindow([2]int{10000, 10400})
	for _, e := range lane.zeroCue {
		if e.prevBase == 10000 && e.prevEnd == 10400 && e.urlDiff {
			checkProofParity(t, sc, fresh, ctx, encoded)
			return
		}
	}
	t.Fatal("rightward overlap lost the saved URL alphabet flag")
}

func testBundledCacheScope(t *testing.T) {
	sc, fresh := newBundledDeltaTestScanner(t, false), newBundledDeltaTestScanner(t, false)
	plan := sc.reassemblyPlan
	for _, n := range []int{256, emptyTerminalShardBytes + 1} {
		text := strings.Repeat("~", n)
		key := assembledEmptyKey{plan, text, textDLPAllPatterns, false}
		if plan.admitsAssembledView(text) {
			t.Fatal("expected empty view")
		}
		plan.rememberEmptyFlags(key, emptyTerminalFlagLayerClean, 0)
		if plan.emptyTerminal(key, false) {
			t.Fatal("read-only lookup accepted layer-only proof")
		}
		if e, ok := plan.emptyEntry(key); n <= emptyTerminalShardBytes && (!ok || e.flags&emptyTerminalFlagLayerClean == 0 || e.flags&emptyTerminalFlagNoNested != 0) {
			t.Fatalf("read changed layer proof: %+v", e)
		}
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

// Both paths poll Done at the same byte stride. Observe the caller at
// cancellation to distinguish a cached check from a cold layer walk.
type proofCancelContext struct {
	context.Context
	cold bool
}

func (c *proofCancelContext) Done() <-chan struct{} {
	var pcs [16]uintptr
	frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs[:])])
	for {
		frame, more := frames.Next()
		if strings.HasSuffix(frame.Function, ".assembledLayerWithLane") {
			c.cold = true
		}
		if !more {
			break
		}
	}
	return c.Context.Done()
}

func testBundledCachedCancellation(t *testing.T) {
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
	probe := &proofCancelContext{Context: ctx}
	memo.scanCtx = probe
	memo.reassemblySetKind(text, assembledTextView)
	id, _ := memo.reassemblyRemember(text)
	cancel()
	if !memo.reassemblyInspect(id) || memo.reassemblyIncomplete || memo.assembledBytes != 0 {
		t.Fatal("cached layer missed cancellation or charged nested work")
	}
	if probe.cold || !memo.reassemblyBudget.stopped {
		t.Fatal("cancellation did not stop cached inspection")
	}
	got, want := sc.ScanTextForDLP(ctx, text), fresh.ScanTextForDLP(ctx, text)
	if !reflect.DeepEqual(got, want) || !got.Incomplete || got.Clean {
		t.Fatalf("canceled warm %+v, full %+v", got, want)
	}
}

func testBundledCompactedArena(t *testing.T) {
	sc, fresh := newBundledDeltaTestScanner(t, false), newBundledDeltaTestScanner(t, false)
	ctx, _, release := WithStreamSharedDecodes(WithInboundDirection(context.Background()))
	defer release()
	shared := contextDecodes(ctx, false)
	memo := &decodingMemo{shared: shared, arenaAllowed: true, reassemblyPlan: sc.reassemblyPlan}
	seg := strings.Repeat("Garden", 50)
	text := ":" + seg + ":"
	shared.arenaMu.Lock()
	verified := false
	next, ok := replayAndVerifySegments(sc, text, 0, 1, dlpMinSegmentLen, nil, memo, true, true, text, "", func(candidate string, views []decodedResult, run *decodedRun) bool {
		verified = candidate == seg && run.complete && len(views) > 0
		return verified
	})
	shared.arenaMu.Unlock()
	if !ok {
		t.Fatal("clean segment refused")
	}
	if !verified || len(next) != 1 || next[0].text != seg || next[0].lastStart != 1 {
		t.Fatalf("verified=%t retained=%d", verified, len(next))
	}
	if _, bound := shared.lookupArenaWindowFor(seg, sc.reassemblyPlan); !bound {
		t.Fatal("missing compacted segment binding")
	}
	checkProofParity(t, sc, fresh, ctx, text)
}

func testBundledCapturedShape(t *testing.T) {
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

func testBundledSelfPrefix(t *testing.T) {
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
	for _, tc := range []struct {
		name, input string
		reuse       bool
	}{
		{"self", text, false},
		{"ordinary", base64.StdEncoding.EncodeToString([]byte(strings.Repeat("quiet garden", 48))), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text := tc.input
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
			got, ok := sc.tryDLPDeltaClean(ctx, text, textDLPOptions{scanSecretLeak: true, mergedClasses: true}, memo)
			if ok != tc.reuse {
				t.Fatalf("parent reuse = %t, want %t", ok, tc.reuse)
			}
			if !ok {
				if _, known := memo.viewKind(text); !known {
					t.Fatal("missing input kind")
				}
				if _, known := memo.viewKind(string(decoded)); !known {
					t.Fatal("missing decoded self-prefix")
				}
			} else if want := fresh.ScanTextForDLP(WithInboundDirection(context.Background()), text); !reflect.DeepEqual(got, want) {
				t.Fatalf("reuse %+v, full %+v", got, want)
			}
			checkProofParity(t, sc, fresh, ctx, text)
		})
	}
}

func testBundledDenseRuns(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = []config.DLPPattern{{Name: "Short run", Regex: `[0-3]{3}`, Severity: config.SeverityHigh, Action: config.ActionBlock}}
	sc, fresh := WithoutTextProofs(MustNew(cfg)), WithoutTextProofs(MustNew(cfg))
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
	if w, ok := shared.lookupArenaWindowFor(first, sc.reassemblyPlan); !ok || !w.live() || w.arena != arena {
		t.Fatal("missing live below-cap binding")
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
