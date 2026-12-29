// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

func TestReassemblySymbolAdmission(t *testing.T) {
	p, err := newReassemblyPlan([]*compiledPattern{{name: "Marker", re: regexp.MustCompile(`ABC[0-9]{4}`)}})
	if err != nil {
		t.Fatal(err)
	}
	wire := base64.RawStdEncoding.EncodeToString([]byte("ABC1234"))
	minimum := p.assembled.nestedMinimum
	if len(wire) != minimum {
		t.Fatal("witness is not exactly at the derived bound", len(wire), minimum)
	}
	for _, tc := range []struct {
		name, input string
		want        bool
	}{
		{"below", strings.Repeat("!", maxReassembledTokenLen) + reassemblyBang(wire[:len(wire)-1]), false},
		{"at", reassemblyBang(wire), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if assembledEnoughSymbols(tc.input, minimum) != tc.want {
				t.Fatal("incorrect necessary symbol bound")
			}
			// Run the unscreened terminal independently to prove the rejected
			// input really cannot produce a finding, not merely that it skips.
			budget := &assembledBudget{}
			raw := reassemblyTerminal(p, tc.input, budget)
			if (len(raw.findings) > 0) != tc.want || raw.incomplete {
				t.Fatal("unscreened control", raw)
			}
			if !tc.want && budget.admitted {
				t.Fatal("below-bound input admitted a terminal candidate")
			}
			memo := &decodingMemo{reassemblyPlan: p, reassemblyDeferred: true}
			defer memo.releaseProjection()
			memo.reassemblyObserve(tc.input)
			if (len(memo.reassemblyPending) > 0) != tc.want {
				t.Fatal("unexpected terminal registration")
			}
			got := finishAssembled(TextDLPResult{Clean: true}, memo)
			if (len(got.Matches) > 0) != tc.want || got.Incomplete || HasInspectionLimit(got.Matches) {
				t.Fatal("screened control", got)
			}
		})
	}
	if !assembledEnoughSymbols("", 0) || !assembledEnoughSymbols("", -1) {
		t.Fatal("unknown bound refused work")
	}
}

func TestReassemblyEmptyTerminalReuse(t *testing.T) {
	p := reassemblyMarkerPlan(t)
	plain := "ordinary report about the requested service status"
	key := assembledEmptyKey{p, plain, textDLPAllPatterns, false}
	for round := range 2 {
		memo := &decodingMemo{reassemblyPlan: p, reassemblyDeferred: true}
		memo.reassemblyObserve(plain)
		if round == 1 && len(memo.reassemblyPending) != 0 {
			t.Fatal("proved empty terminal was registered again")
		}
		got := finishAssembled(TextDLPResult{Clean: true}, memo)
		memo.releaseProjection()
		if !got.Clean || len(got.Matches) != 0 || !p.emptyTerminal(key, false) {
			t.Fatal("empty proof not retained", got)
		}
	}
	for _, change := range []assembledEmptyKey{
		{p, plain + " changed", textDLPAllPatterns, false},
		{p, plain, textDLPCardPatterns, false},
		{p, plain, textDLPAllPatterns, true},
	} {
		if p.emptyTerminal(change, false) {
			t.Fatal("cache key omitted context")
		}
	}
	other := reassemblyMarkerPlan(t)
	if other.emptyTerminal(key, false) {
		t.Fatal("proof crossed compiled plans")
	}
	// The first new value with a qualifying cue must still reach the terminal,
	// on every repetition; a finding is never a reusable empty proof.
	for range 2 {
		body := reassemblyBang(base64.RawStdEncoding.EncodeToString([]byte("MARK1234")))
		memo := &decodingMemo{reassemblyPlan: p, reassemblyDeferred: true}
		memo.reassemblyObserve(body)
		got := finishAssembled(TextDLPResult{Clean: true}, memo)
		memo.releaseProjection()
		if got.Clean || len(got.Matches) == 0 || p.emptyTerminal(assembledEmptyKey{p, body, textDLPAllPatterns, false}, false) {
			t.Fatal("qualifying candidate suppressed", got)
		}
	}
}

func TestReassemblyEmptyRetentionBounds(t *testing.T) {
	p := reassemblyMarkerPlan(t)
	key := assembledEmptyKey{p, "record", textDLPAllPatterns, false}
	targetShard := emptyTerminalShardIndex(key)
	sh := &p.emptyShards[targetShard]

	oversize := assembledEmptyKey{p, strings.Repeat("a", emptyTerminalShardBytes+1), textDLPAllPatterns, false}
	p.emptyTerminal(oversize, true)
	for i := range p.emptyShards {
		if len(p.emptyShards[i].cur) != 0 {
			t.Fatal("byte retention limit ignored")
		}
	}

	var firstInShard, secondInShard assembledEmptyKey
	filled := 0
	for index := 1; filled < emptyTerminalShardCap; index++ {
		cand := assembledEmptyKey{p, fmt.Sprintf("entry-%d", index), textDLPAllPatterns, false}
		if emptyTerminalShardIndex(cand) != targetShard {
			continue
		}
		p.emptyTerminal(cand, true)
		switch filled {
		case 0:
			firstInShard = cand
		case 1:
			secondInShard = cand
		}
		filled++
	}
	if !p.emptyTerminal(firstInShard, false) {
		t.Fatal("full shard lost existing proof")
	}
	p.emptyTerminal(key, true)
	if len(sh.cur) != 1 || len(sh.prev) != emptyTerminalShardCap || !p.emptyTerminal(key, false) || !p.emptyTerminal(firstInShard, false) {
		t.Fatal("entry limit did not roll over to a new generation")
	}
	if len(sh.cur) != 1 || sh.bytes != len(key.text) {
		t.Fatal("reading the previous generation changed current retention")
	}
	largeText := strings.Repeat("b", emptyTerminalShardBytes)
	large := assembledEmptyKey{p, largeText, textDLPAllPatterns, false}
	for suffix := 0; emptyTerminalShardIndex(large) != targetShard; suffix++ {
		large.text = fmt.Sprintf("%x", suffix) + largeText[len(fmt.Sprintf("%x", suffix)):]
	}
	p.emptyTerminal(large, true)
	if !p.emptyTerminal(large, false) || p.emptyTerminal(secondInShard, false) {
		t.Fatal("byte limit did not evict the oldest generation")
	}
	body := reassemblyBang(base64.RawStdEncoding.EncodeToString([]byte("MARK1234")))
	memo := &decodingMemo{reassemblyPlan: p, reassemblyDeferred: true}
	memo.reassemblyObserve(body)
	got := finishAssembled(TextDLPResult{Clean: true}, memo)
	memo.releaseProjection()
	if got.Clean || len(got.Matches) == 0 {
		t.Fatal("full cache suppressed a finding", got)
	}
}

func TestReassemblySharedObservationPromotion(t *testing.T) {
	p := reassemblyMarkerPlan(t)
	ctx, release := WithSharedDecodes(context.Background())
	defer release()
	body := reassemblyBang(base64.RawStdEncoding.EncodeToString([]byte("MARK1234")))
	source := strings.ReplaceAll(body, "!", "&#33;")
	memo := &decodingMemo{reassemblyPlan: p, reassemblyDeferred: true, shared: sharedDecodesFrom(ctx)}
	defer memo.releaseProjection()
	memo.reassemblySetKind(source, assembledDecoderView)
	memo.decode(source, true)
	memo.decode(source, true)
	if memo.reassemblyViewKinds[body].textual() {
		t.Fatal("binary ancestry lost")
	}
	memo.reassemblySetKind(source, assembledTextView)
	memo.decode(source, true)
	if !memo.reassemblyViewKinds[body].textual() {
		t.Fatal("independent text path not promoted")
	}
}

func TestReassemblyMetadataPoolClearsPayloads(t *testing.T) {
	memo := &decodingMemo{reassemblyPlan: reassemblyMarkerPlan(t), reassemblyDeferred: true}
	memo.reassemblyObserve("ordinary service status text")
	memo.reassemblyTextRoots = map[string]bool{"ordinary service status text": true}
	storage := memo.assembledProjectionStorage
	kinds, seen, roots, pending := memo.reassemblyViewKinds, memo.reassemblySeen, memo.reassemblyTextRoots, memo.reassemblyPending
	memo.releaseProjection()
	if len(kinds) != 0 || len(seen) != 0 || len(roots) != 0 || storage == nil {
		t.Fatal("metadata retained payload keys")
	}
	for _, text := range pending {
		if text != "" {
			t.Fatal("metadata retained pending payload")
		}
	}
	if memo.reassemblyViewKinds != nil || memo.reassemblySeen != nil || memo.reassemblyPending != nil {
		t.Fatal("released metadata still owned")
	}
	memo.releaseProjection()
}

func TestReassemblyMetadataPoolDropsOversize(t *testing.T) {
	memo := &decodingMemo{reassemblyDeferred: true}
	memo.assembledStorage()
	storage := memo.assembledProjectionStorage
	memo.reassemblyViewKinds = make(map[string]assembledViewKind)
	memo.reassemblySeen = make(map[string]int)
	memo.reassemblyTextRoots = make(map[string]bool)
	for index := range maxDecodeCandidates + 1 {
		key := string(rune(index))
		memo.reassemblyViewKinds[key] = assembledInputView
		memo.reassemblySeen[key] = index
		memo.reassemblyTextRoots[key] = true
	}
	memo.reassemblyPending = make([]string, maxDecodeCandidates+1)
	memo.releaseProjection()
	if storage.kinds != nil || storage.seen != nil || storage.roots != nil || storage.pending != nil {
		t.Fatal("oversized metadata recycled")
	}
}

func TestTextDecodingMemoReuse(t *testing.T) {
	for range 2 {
		memo := textDecodingMemo(nil, false, nil, false)
		if memo.incomplete || memo.reassemblyPlan != nil || memo.keywordMode || memo.reassemblyDecodedBytes != 0 || len(memo.reassemblyViewKinds) != 0 || !memo.reassemblyDeferred {
			t.Fatal("text memo retained state across scans")
		}
		memo.incomplete = true
		memo.keywordMode = true
		memo.reassemblyDecodedBytes = maxDecodeTotalBytes
		memo.reassemblySetKind("ordinary service status", assembledDecoderView)
		memo.releaseTextDecodingMemo()
	}
}

func TestReassemblyKindPolicy(t *testing.T) {
	for _, tc := range []struct {
		name, regex string
		keywords    []string
		insensitive bool
	}{
		{"defaults", "", nil, true},
		{"literal", `MARK[0-9]{4}`, nil, true},
		{"class", `[0-9]{16}`, nil, false},
		{"keyword", `MARK[0-9]{4}`, []string{"lookup"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Internal = nil
			cfg.DLP.ScanEnv = false
			if tc.regex != "" {
				cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: "Policy record", Regex: tc.regex, Keywords: tc.keywords, Severity: config.SeverityHigh})
			}
			sc := MustNew(cfg)
			defer sc.Close()
			if sc.reassemblyPlan.kindInsensitive != tc.insensitive {
				t.Fatal("incorrect ancestry requirement")
			}
			body := reassemblyBang(base64.RawStdEncoding.EncodeToString([]byte(inspectionLimitAWSKey())))
			var expected []TextDLPMatch
			for _, insensitive := range []bool{false, tc.insensitive} {
				memo := textDecodingMemo(nil, false, nil, insensitive)
				memo.reassemblyPlan = sc.reassemblyPlan
				memo.reassemblyObserve(body)
				result := finishAssembled(TextDLPResult{Clean: true}, memo)
				if expected == nil {
					expected = result.Matches
				} else if strings.Join(matchNames(expected), ",") != strings.Join(matchNames(result.Matches), ",") {
					t.Fatal("ancestry optimization changed findings")
				}
				if result.Clean || HasInspectionLimit(result.Matches) {
					t.Fatal("credential not detected", result)
				}
				memo.releaseTextDecodingMemo()
			}
		})
	}
}

func TestReassemblyEmptyPatternScope(t *testing.T) {
	p, err := newReassemblyPlan([]*compiledPattern{{name: "Card record", re: regexp.MustCompile(`[0-9]{16}`), genericCard: true}})
	if err != nil {
		t.Fatal(err)
	}
	body := reassemblyBang(base64.RawStdEncoding.EncodeToString([]byte(strings.Repeat("1", 16))))
	first := &decodingMemo{reassemblyPlan: p, reassemblyDeferred: true, reassemblyPatterns: textDLPNonCardPatterns, reassemblyPatternLimit: textDLPNonCardPatterns}
	first.reassemblyObserve(body)
	if result := finishAssembled(TextDLPResult{Clean: true}, first); !result.Clean {
		t.Fatal("non-card scan found a card", result)
	}
	first.releaseProjection()
	for _, tc := range []struct {
		name    string
		scope   textDLPPatternSet
		pending bool
	}{
		{"separate", textDLPNonCardPatterns, false},
		{"shared", textDLPAllPatterns, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			memo := &decodingMemo{reassemblyPlan: p, reassemblyDeferred: true, reassemblyPatterns: tc.scope, reassemblyPatternLimit: tc.scope}
			defer memo.releaseProjection()
			memo.reassemblyObserve(body)
			if (len(memo.reassemblyPending) > 0) != tc.pending {
				t.Fatal("empty proof used outside its pattern scope")
			}
			result := finishAssembled(TextDLPResult{Clean: true}, memo)
			if result.Clean == tc.pending || HasInspectionLimit(result.Matches) {
				t.Fatal("shared card coverage changed", result)
			}
		})
	}
}

func TestSharedDecodedCoreNormalization(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	sc := MustNew(cfg)
	defer sc.Close()
	ctx, release := WithSharedDecodes(context.Background())
	defer release()
	shared := sharedDecodesFrom(ctx)
	plain := "ghp_" + strings.Repeat("aB3dE6", 6)
	separated := plain[:4] + "\u200b" + plain[4:]
	first := shared.matchDecoded(decodedMatchKey{scanner: sc, text: plain, encoding: encodingBase64, core: true}, nil)
	second := shared.matchDecoded(decodedMatchKey{scanner: sc, text: separated, encoding: encodingBase64, core: true}, nil)
	if len(first) == 0 || !reflect.DeepEqual(first, second) || len(shared.store.decodedMatches) != 1 {
		t.Fatal("core normalization changed findings or repeated matching")
	}
	if _, ok := (&decodingMemo{shared: shared}).cachedDecodedMatches(decodedMatchKey{scanner: sc, text: plain, encoding: encodingBase64, core: true}); ok {
		t.Fatal("normalized cache key aliased a raw-source lookup")
	}
	shared.matchDecoded(decodedMatchKey{scanner: sc, text: plain, encoding: encodingBase64}, nil)
	shared.matchDecoded(decodedMatchKey{scanner: sc, text: separated, encoding: encodingBase64}, nil)
	if len(shared.store.decodedMatches) != 3 {
		t.Fatal("configured source identity was lost")
	}
	// A text that may hold an AWS key ID keeps its own result, because the
	// characters that normalization deletes are edges of the ID.
	plain = inspectionLimitAWSKey()
	for _, text := range []string{plain, plain[:4] + "\u200b" + plain[4:]} {
		if len(shared.matchDecoded(decodedMatchKey{scanner: sc, text: text, encoding: encodingBase64, core: true}, nil)) == 0 {
			t.Fatalf("AWS key ID missed in %q", text)
		}
	}
	if len(shared.store.decodedMatches) != 5 {
		t.Fatal("texts that may hold an AWS key ID shared a result")
	}
	// The same letters without the line breaks are no key, whatever is stored.
	apart, together := "PREV\n"+plain+"\nNEXT", "PREV"+plain+"NEXT"
	for _, text := range []string{apart, together, apart, together} {
		found := len(shared.matchDecoded(decodedMatchKey{scanner: sc, text: text, encoding: encodingBase64, core: true}, nil)) > 0
		if found != (text == apart) {
			t.Fatalf("AWS key ID in %q found = %v", text, found)
		}
	}
	// One normalization maps the base letter that mark removal exposes to the
	// credential byte. The raw source and that output stay different cache keys.
	raw := plain[:4] + "\u0401" + plain[5:]
	once := normalize.ForDLP(raw)
	before := shared.matchDecoded(decodedMatchKey{scanner: sc, text: raw, encoding: encodingHex, core: true}, nil)
	after := shared.matchDecoded(decodedMatchKey{scanner: sc, text: once, encoding: encodingHex, core: true}, nil)
	if once == raw || normalize.ForDLP(once) != once {
		t.Fatalf("precomposed letter did not settle in one pass: %q", once)
	}
	if len(before) == 0 || len(after) == 0 {
		t.Fatal("precomposed letter was not matched as a credential byte", before, after)
	}
}

func TestSharedLoweredCopiesAndBounds(t *testing.T) {
	ctx, release := WithSharedDecodes(context.Background())
	shared := sharedDecodesFrom(ctx)
	text := "Text with mixed CASE and \u212a characters."
	var want dlpLoweredBytes
	want.add(text)
	first := shared.loweredFor(text)
	second := shared.loweredFor(text)
	if first != want || second != want || len(shared.loweredValues) != 1 {
		t.Fatal("shared byte summary differs")
	}
	start := make(chan struct{})
	done := make(chan dlpLoweredBytes, 2)
	large := strings.Repeat(text, 1024)
	var largeWant dlpLoweredBytes
	largeWant.add(large)
	for range 2 {
		go func() { <-start; done <- shared.loweredFor(large) }()
	}
	close(start)
	for range 2 {
		if got := <-done; got != largeWant {
			t.Fatal("concurrent summary changed")
		}
	}
	release()
	if first != want || second != want {
		t.Fatal("released cache mutated a matcher copy")
	}
	var full sharedDecodes
	full.loweredBytes = maxDecodeTotalBytes
	if got := full.loweredFor(text); got != want || len(full.loweredValues) != 0 {
		t.Fatal("cache byte limit changed computation")
	}
	full.loweredBytes = 0
	full.loweredValues = make([]dlpLoweredBytes, maxDecodeCandidates)
	if got := full.loweredFor(text); got != want || len(full.lowered) != 0 {
		t.Fatal("cache entry limit changed computation")
	}
}

func TestReassemblyReplayRegistrationKeepsRecordedKind(t *testing.T) {
	memo := &decodingMemo{reassemblyPlan: reassemblyMarkerPlan(t), reassemblyDeferred: true}
	defer memo.releaseProjection()
	source := "ordinary service status text with a parent"
	view := "ordinary service status text"
	memo.reassemblySetKind(view, assembledTextView)
	memo.replayTransformUnretained(source, view, assembledPayloadImageText)
	if memo.replayPayload(view) == nil {
		t.Fatal("replay descriptor not registered")
	}
	memo.reassemblySetKind(view, assembledDecoderView)
	if kind, known := memo.viewKind(view); !known || kind != assembledTextView {
		t.Fatalf("recorded textual kind lost on registration: kind=%d known=%v", kind, known)
	}
}

func TestReassemblyReplayRegistrationKeepsTextRoot(t *testing.T) {
	memo := &decodingMemo{reassemblyPlan: reassemblyMarkerPlan(t), reassemblyDeferred: true}
	defer memo.releaseProjection()
	view := "ordinary service status text"
	memo.reassemblyTextRoots = map[string]bool{view: true}
	memo.replayTransformUnretained("ordinary service status text with a parent", view, assembledPayloadImageText)
	if memo.replayPayload(view) == nil || !memo.isTextRoot(view) {
		t.Fatal("text root lost on registration")
	}
}
