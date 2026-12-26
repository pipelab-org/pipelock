// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/configtest"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

func TestStreamResponseWorkParity(t *testing.T) {
	sc := MustNew(configtest.Defaults())
	t.Cleanup(sc.Close)
	var roll RollingResponse
	ctx := t.Context()
	var work ResponseEvent
	for _, text := range []string{strings.Repeat(" blue sky and green gardens with morning light", 160), strings.Repeat(" 朝日 公園 青空 草原", 440)} {
		for _, s := range []string{text, text + " today", text + " tomorrow", text} {
			got := roll.ScanEvent(ctx, sc, s, "", nil, &work)
			want := sc.ScanResponseWithSuppress(t.Context(), s, "", nil)
			if !reflect.DeepEqual(got, want) {
				t.Fatal("response changed")
			}
		}
	}
}

func TestStreamResponseEventBounds(t *testing.T) {
	first, second := new(Scanner), new(Scanner)
	var work ResponseEvent
	word := strings.Repeat("garden ", 80)
	cached := work.decoded(first, word)
	if cached == nil || work.decoded(first, strings.Clone(word)) != cached || work.decoded(second, word) != nil || work.decoded(first, "short") != nil {
		t.Fatal("incorrect event reuse")
	}
	if work.decoded(first, word+"today") == cached {
		t.Fatal("different input shared a memo")
	}
	for i := 0; i < 20; i++ {
		work.decoded(first, word+strconv.Itoa(i))
	}
	if len(work.views) != 16 || work.decoded(first, word+"new") != nil || work.decoded(first, word) != cached {
		t.Fatal("entry cap changed reuse")
	}
	var large ResponseEvent
	if large.decoded(first, strings.Repeat("a", 2*normalize.StreamTailMaxBytes)) == nil || large.decoded(first, word) != nil {
		t.Fatal("byte cap not respected")
	}
}

func TestStreamResponseCanceledParity(t *testing.T) {
	sc := MustNew(configtest.Defaults())
	t.Cleanup(sc.Close)
	var roll RollingResponse
	var work ResponseEvent
	text := strings.Repeat(" morning gardens by the lake", 200)
	first := roll.ScanEvent(t.Context(), sc, text, "", nil, &work)
	if !first.Clean || first.Failed() {
		t.Fatal("ordinary prose failed")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	got := roll.ScanEvent(ctx, sc, text, "", nil, &work)
	want := sc.ScanResponseWithSuppress(ctx, text, "", nil)
	if !got.Failed() || !reflect.DeepEqual(got, want) {
		t.Fatal("cancellation result changed")
	}
}

func TestStreamResponseEventRetainsFindings(t *testing.T) {
	cfg := config.Defaults()
	cfg.ResponseScanning.Patterns = append(cfg.ResponseScanning.Patterns, config.ResponseScanPattern{Name: "catalogue", Regex: "garden catalogue"})
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)
	var work ResponseEvent
	text := strings.Repeat("morning blue sky ", 300) + "garden catalogue"
	want := sc.matchDecodedNormalized(text, ViewForMatching, nil)
	if len(want.matches) == 0 {
		t.Fatal("fixture produced no match")
	}
	calls := 0
	record := func(matches []ResponseMatch) []ResponseMatch {
		if len(matches) > 0 {
			calls++
		}
		return matches
	}
	var retained responseMatchSet
	for i := range 2 {
		pass := newResponseDecodeMemo(sc, false, record)
		pass.event = &work
		got := pass.normalized(text, ViewForMatching)
		if !reflect.DeepEqual(got, want) {
			t.Fatal("match or span changed")
		}
		if i == 0 {
			retained = got
		}
	}
	if calls != 2 || !reflect.DeepEqual(retained, want) {
		t.Fatal("lost observation or changed retained result")
	}
	if memo := work.views[text]; memo == nil || !memo.normalized[matchingPrimary].ready {
		t.Fatal("decoded view was not prepared")
	}
}

func TestStreamAdditionalViewPreparation(t *testing.T) {
	sc := MustNew(configtest.Defaults())
	t.Cleanup(sc.Close)
	sc.responseVerdicts.screen.off = true // a screened view needs no preparation
	text := strings.Repeat(" gardens rivers lights greens quietly mornings windows smaller clearly stories blues warmly roads fields clouds", 42)
	var rolling RollingResponse
	var event ResponseEvent
	got := rolling.ScanEvent(t.Context(), sc, text, "", nil, &event)
	want := sc.ScanResponseWithSuppress(t.Context(), text, "", nil)
	if !want.Clean || !reflect.DeepEqual(got, want) {
		t.Fatal("ordinary rolling response changed")
	}
	seen := 0
	err := visitAdditionalInjectionViews(t.Context(), text, injectionWalkOptions{}, func(_ int, _, v injectionDecodeView, _ injectionDecodeAlignment, _ bool, _ *responseDeltaProof) bool {
		if len(v.text) >= 256 && len(v.text) < responseMemoMinBytes {
			seen++
			m := event.views[v.text]
			if m == nil || !m.normalized[matchingPrimary].ready || m.normalized[matchingPrimary].text != normalize.ForMatching(v.text) {
				t.Error("additional view normalization was not retained")
			}
		}
		return true
	})
	if err != nil || seen == 0 {
		t.Fatalf("fixture did not exercise additional views, count %d, error %v", seen, err)
	}
}

func TestStreamLocalNormalizationProof(t *testing.T) {
	text := strings.Repeat("Clouds over the lake ", 240)
	m := newResponseMatchMemo(len(text))
	m.normalized[matchingSpaced] = responseNormalizedView{text, text, true}
	key := responseNegativeKey{regex: "garden"}
	m.views[text] = map[responseNegativeKey]struct{}{key: {}}
	if m.normalize(text, matchingSpaced) != text {
		t.Fatal("cached text changed")
	}
	if _, ok := m.deltaProof[matchingSpaced][key]; !ok {
		t.Fatal("missing local proof on cached transform")
	}
	other := newResponseMatchMemo(len(text))
	other.normalized = m.normalized
	if other.normalize(text, matchingSpaced) != text || other.deltaProof[matchingSpaced] != nil {
		t.Fatal("normalization carried another scan's proof")
	}
}

func TestStreamMatchingInteriorParity(t *testing.T) {
	seen := 0
	for _, words := range []string{"朝日 川辺 公園 静かな 水面 小雨 海岸 花壇 野原 夕暮れ ", "A walk in the sunny park "} {
		parent := strings.Repeat(words, 420)
		if normalize.ForMatching(parent) != parent || !normalize.SpacedInputUnchanged(parent) {
			t.Fatal("fixture")
		}
		for cut := 0; cut < 128; cut++ {
			for _, edge := range []string{" morning", " 小雨", " cafe\u0301", " sunny afternoon", "　朝日"} {
				text := parent[cut:] + edge
				if unchangedMatchingInterior(parent, text) {
					seen++
					if normalize.ForMatching(text) != text || normalize.ForMatchingSpaced(text) != text {
						t.Fatal("changed range")
					}
				}
			}
		}
	}
	if seen == 0 {
		t.Fatal("never reused")
	}
}

func TestStreamRollingMatchingIdentity(t *testing.T) {
	sc := MustNew(configtest.Defaults())
	t.Cleanup(sc.Close)
	var rolling RollingResponse
	paragraph := strings.Repeat("朝日 川辺 公園 静かな 水面 小雨 海岸 花壇 野原 夕暮れ ", 96)
	for _, end := range []string{"", " 朝日", " cafe\u0301", " 公園"} {
		text := paragraph + end
		got := rolling.ScanEvent(t.Context(), sc, text, "", nil, &ResponseEvent{})
		want := sc.ScanResponseWithSuppress(t.Context(), text, "", nil)
		if !reflect.DeepEqual(got, want) || rolling.parent == nil {
			t.Fatal("rolling response changed")
		}
		if stable := normalize.SpacedInputUnchanged(text) && normalize.ForMatching(text) == text; rolling.parent.stable && !stable {
			t.Fatal("a text that normalization changes counts as unchanged")
		}
	}
}
