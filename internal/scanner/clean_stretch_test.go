// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/carddlp"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
	"github.com/luckyPipewrench/pipelock/internal/seedprotect"
	"github.com/luckyPipewrench/pipelock/internal/testrand"
)

// stretchTestText is ordinary text with characters set in at random that
// normalization removes, folds, or joins to their neighbours.
func stretchTestText(rng *rand.Rand) string {
	text := ordinaryText(rng, largeTextShapes[rng.IntN(len(largeTextShapes))], 300+rng.IntN(4000))
	odd := []string{"\u0301", "\u0338", "\u200b", "\x01", "\x7f", "\t", "\n", "\r\n", "\xff", "\xc3", "\u00e9", "\uff0e", "\u2126", "\u017f", "\U0001f600", "\u00a0", "\u3000", "a, ", "x\"", "\"", "', ", "https://a.example/b,c", ".", "=", "/", "#"}
	for range rng.IntN(60) {
		at := rng.IntN(len(text) + 1)
		text = text[:at] + odd[rng.IntN(len(odd))] + text[at:]
	}
	return text
}

// stretchesOf cuts text as readStretches does.
func stretchesOf(text string) (stretches []string) {
	var cuts stretchCuts
	from := 0
	for _, end := range cuts.of(text) {
		stretches = append(stretches, text[from:end])
		from = end
	}
	return stretches
}

// TestStretchCuts checks what clean_stretch.go says about the place where a text
// may be cut, at every such place.
func TestStretchCuts(t *testing.T) {
	defer denseStretches(false)
	rng := testrand.New(17, 1)
	cuts := 0
	for round := range 3000 {
		denseStretches(round%4 != 0)
		text := stretchTestText(rng)
		stretches := stretchesOf(text)
		cuts += len(stretches) - 1
		if strings.Join(stretches, "") != text {
			t.Fatalf("the stretches of %q do not make it up", text)
		}
		joined := func(form func(string) string) string {
			var b strings.Builder
			for _, stretch := range stretches {
				b.WriteString(form(stretch))
			}
			return b.String()
		}
		for name, form := range map[string]func(string) string{
			"ForDLP": normalize.ForDLP, "ForCardText": normalize.ForCardText, "ForMatching": normalize.ForMatching,
			"dotless": removeHostnameDots,
		} {
			if joined(form) != form(text) {
				t.Fatalf("%s of %q is not that of its stretches", name, text)
			}
		}
		plain := normalize.ForDLP(text)
		if joined(func(s string) string { return compactTextDLPWhitespace(normalize.ForDLP(s)) }) != compactTextDLPWhitespace(plain) {
			t.Fatalf("the joined form of %q is not that of its stretches", text)
		}
		at := 0
		for i, stretch := range stretches[:len(stretches)-1] {
			at += len(stretch)
			last, context := text[at-1], text[at-stretchContext(text, at):at]
			if !encodingDelimiters[last] || isBase64DataByte(last) || last == '=' || isASCIIAlphanumeric(last) || receiptBase58Byte[last] {
				t.Fatalf("stretch %d of %q ends in %q, where a token may go on", i, text, last)
			}
			compact := compactTextDLPWhitespace(context)
			if end := compact[len(compact)-1]; !isASCIIAlphaByte(context[0]) || len(compact) != 2 || !encodingDelimiters[end] || isBase64DataByte(end) || end == '=' {
				t.Fatalf("context %q", context)
			}
			for _, view := range []string{text, normalize.ForCardText(text)} {
				for _, span := range carddlp.URLSpans(view) {
					if view == text && span.Start < at && span.End >= at {
						t.Fatalf("a URL crosses the end of stretch %d of %q", i, text)
					}
				}
			}
		}
		// Every segment belongs to one stretch, with the whitespace and without.
		for _, form := range []func(string) string{func(s string) string { return s }, func(s string) string { return compactTextDLPWhitespace(normalize.ForDLP(s)) }} {
			var whole, parts []string
			keep := func(list *[]string) func(string, int) bool {
				return func(piece string, _ int) bool {
					if len(piece) > 1 { // the letter of a context is one of its own
						*list = append(*list, piece)
					}
					return true
				}
			}
			walkTextDLPSegments(form(text), keep(&whole))
			from := 0
			for _, stretch := range stretches {
				walkTextDLPSegments(form(text[from-stretchContext(text, from):from+len(stretch)]), keep(&parts))
				from += len(stretch)
			}
			slices.Sort(whole)
			slices.Sort(parts)
			if !slices.Equal(slices.Compact(whole), slices.Compact(parts)) {
				t.Fatalf("the segments of %q are not those of its stretches", text)
			}
		}
	}
	if cuts < 10000 {
		t.Fatalf("only %d cuts", cuts)
	}
}

// TestStretchCutsFollowTheText checks that a passage is cut in the same places
// whatever stands before it, and that no ordinary text goes without cuts.
func TestStretchCutsFollowTheText(t *testing.T) {
	rng := testrand.New(18, 1)
	for _, shape := range []string{"json", "log", "code", "html"} {
		for range 40 {
			passage := ordinaryText(rng, shape, 12000)
			ends := func(before string) map[int]bool {
				var cuts stretchCuts
				at := map[int]bool{}
				for _, end := range cuts.of(before + passage) {
					if end -= len(before); end > 3*stretchReach {
						at[end] = true
					}
				}
				return at
			}
			first, second := ends(""), ends(ordinaryText(rng, "prose", 1+rng.IntN(3000)))
			shared := 0
			for end := range first {
				if second[end] {
					shared++
				}
			}
			if len(first) < 5 || shared < len(first)*8/10 {
				t.Fatalf("%s: %d of %d cuts shared", shape, shared, len(first))
			}
		}
	}
	// The events of a stream repeat one envelope around a few new letters.
	event := `{"id":"reply-1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":" word"}}]}`
	if got := len(stretchesOf(strings.Repeat(event, 100))); got < 50 {
		t.Fatalf("%d stretches in 100 events", got)
	}
}

// TestStretchStatesResume holds every automaton that is resumed at a cut to one
// that reads the text in one go.
func TestStretchStatesResume(t *testing.T) {
	defer denseStretches(false)
	s := inertTestScanner(t, true)
	c := s.inertSegmentsFor("")
	c.prepare()
	plan := c.plan
	rng := testrand.New(19, 1)
	hits, known, seeds := 0, 0, 0
	for round := range 2500 {
		denseStretches(round%4 != 0)
		text := plantSamples(rng, stretchTestText(rng))
		if rng.IntN(3) == 0 {
			// Spread a value over the text, as the encoded forms allow.
			value := reassemblySplit(inertTestSecret, []string{" ", "\", ", ". ", "\n"}[rng.IntN(4)])
			at := rng.IntN(len(text) + 1)
			text = text[:at] + value + text[at:]
		}
		stretches := stretchesOf(text)

		plain := normalize.ForDLP(text)
		whole, parts := plan.screen.start(), plan.screen.start()
		want := plan.screen.read(plain, &whole)
		var got []screenHit
		at := 0
		for _, stretch := range stretches {
			form := normalize.ForDLP(stretch)
			for _, hit := range plan.screen.read(form, &parts) {
				got = append(got, screenHit{at + hit.end, hit.needle})
			}
			at += len(form)
		}
		if whole != parts || !slices.Equal(got, want) || at != len(plain) {
			t.Fatalf("resumed pattern screens differ: %+v and %+v, %v and %v\n%q", parts, whole, got, want, text)
		}
		hits += len(want)

		var state knownValueState
		clean := true
		for _, stretch := range stretches {
			clean = clean && plan.secretPlan.resume(&state, stretch)
		}
		if clean != plan.secretPlan.cleanText(text) {
			t.Fatalf("resumed known-value automata say %v\n%q", clean, text)
		} else if !clean {
			known++
		}

		words, possible := 0, false
		for _, stretch := range stretches {
			var found bool
			words, found = seedprotect.Resume(stretch, s.seedMinWords, words)
			possible = possible || found
		}
		if possible != seedprotect.MayContain(text, s.seedMinWords) {
			t.Fatalf("the resumed seed check says %v\n%q", possible, text)
		} else if possible {
			seeds++
		}
	}
	if hits < 100 || known < 100 || seeds < 20 {
		t.Fatalf("vacuous: hits=%d known=%d seeds=%d", hits, known, seeds)
	}
}

// TestStreamKeepsItsStretches sends a long stream through windows as the SSE scan
// does. Most of each window must be known already, the store must stay within its
// bounds and leave with the stream, and a value must still be found wherever it
// arrives, also split over two events.
func TestStreamKeepsItsStretches(t *testing.T) {
	s := inertTestScanner(t, false)
	rng := testrand.New(20, 1)
	ctx, nextEvent, release := WithStreamSharedDecodes(WithInboundDirection(t.Context()))
	policy := cleanTextPolicy{inbound: true}
	window, fresh, total := "", 0, 0
	key := "AKIA" + "QZ7RNP4XWM2KTJ8L"
	for i := range 1500 {
		nextEvent()
		event := `{"id":"reply-1","choices":[{"index":0,"delta":{"content":" ` + largeTextWords[rng.IntN(len(largeTextWords))] + `"}}]}`
		switch i {
		case 700:
			event += key[:9]
		case 701:
			event = key[9:] + event
		}
		window += event
		window = window[max(0, len(window)-12000):]
		facts := s.largeTextFacts(ctx, policy)
		if facts == nil || !facts.stream {
			t.Fatal("the stream has no store")
		}
		before := facts.bytes
		result := s.ScanTextForDLP(ctx, window)
		if holds := strings.Contains(window, key); result.Clean == holds {
			t.Fatalf("event %d: clean=%v with the value in the window: %v", i, result.Clean, holds)
		}
		if len(window) == 12000 && facts.bytes >= before && i > 900 {
			fresh += facts.bytes - before
			total += len(window)
		}
		stored := 0
		for _, generation := range []stretchReads{facts.stretches, facts.older} {
			for text, reads := range generation {
				stored += len(reads) * (len(text.text) + largeStreamReadCost)
			}
		}
		if stored > 2*largeStreamBytes {
			t.Fatalf("event %d: %d bytes stored", i, stored)
		}
	}
	if total == 0 || fresh*4 > total {
		t.Fatalf("%d of %d bytes were read afresh", fresh, total)
	}
	other := inertTestScanner(t, false)
	if facts := other.largeTextFacts(ctx, policy); facts == nil || len(facts.stretches) != 0 {
		t.Fatal("another configuration took over what this one proved")
	}
	release()
	if s.largeTextFacts(ctx, policy) != nil {
		t.Fatal("the store outlived its stream")
	}
	again, _, done := WithStreamSharedDecodes(context.Background())
	defer done()
	if facts := s.largeTextFacts(again, policy); facts == nil || len(facts.stretches)+len(facts.older) != 0 {
		t.Fatal("a new stream starts with another one's stretches")
	}
}

// TestBoundRequesterKeepsItsStretches sends a conversation that grows with each
// request. A bound requester's later request must know most stretches already. No
// one else may, and a value must be found wherever it arrives.
func TestBoundRequesterKeepsItsStretches(t *testing.T) {
	s := inertTestScanner(t, false)
	rng := testrand.New(21, 1)
	read := func(s *Scanner, ctx context.Context, text string) (fresh int, clean bool) {
		ctx = s.WithBodyFieldMemo(ctx)
		before := s.cleanStretches.size()
		clean = s.cleanLargeField(ctx, text, text, cleanTextPolicy{})
		if facts := s.largeTextFacts(ctx, cleanTextPolicy{}); facts == nil || len(facts.stretches) == 0 {
			t.Fatal("the passes of this body share nothing")
		}
		return s.cleanStretches.size() - before, clean
	}
	agent, other := WithCleanScanScope(t.Context(), "agent one"), WithCleanScanScope(t.Context(), "agent two")
	talk := ordinaryText(rng, "json", 40000)
	first, clean := read(s, agent, talk)
	if !clean || first < 20 {
		t.Fatalf("clean=%v, %d stretches kept", clean, first)
	}
	next := talk + ordinaryText(rng, "json", 3000) // no escapes, which would make new texts of it all
	if fresh, clean := read(s, agent, next); !clean || fresh == 0 || fresh > first/3 {
		t.Fatalf("clean=%v: %d stretches were new after %d", clean, fresh, first)
	}
	if fresh, _ := read(s, agent, next); fresh != 0 {
		t.Fatalf("%d stretches of a known text were new", fresh)
	}
	if fresh, _ := read(s, other, talk); fresh != first {
		t.Fatalf("another requester kept %d stretches, not %d of its own", fresh, first)
	}
	if fresh, _ := read(s, t.Context(), talk); fresh != 0 {
		t.Fatal("a request without a bound requester left something behind")
	}
	if fresh, _ := read(inertTestScanner(t, false), agent, talk); fresh != first {
		t.Fatal("a new scanner knows stretches of the one before")
	}
	// The inbound policy checks URLs differently, so it has its own.
	inbound := s.WithBodyFieldMemo(agent)
	if facts := s.largeTextFacts(inbound, cleanTextPolicy{inbound: true}); facts.known.policy == (cleanTextPolicy{}) {
		t.Fatal("two policies share their stretches")
	}
	key := "AKIA" + "QZ7RNP4XWM2KTJ8L"
	for _, at := range []int{0, 1, len(talk) / 3, len(talk) - 1, len(talk)} {
		text := talk[:at] + " " + key + " " + talk[at:]
		if s.cleanLargeField(s.WithBodyFieldMemo(agent), text, text, cleanTextPolicy{}) {
			t.Fatalf("a value at %d of a known text was missed", at)
		}
		text = talk[:at] + key + talk[at:]
		if !s.ScanTextForDLP(t.Context(), text).Clean && s.cleanLargeField(s.WithBodyFieldMemo(agent), text, text, cleanTextPolicy{}) {
			t.Fatalf("a value without spaces around it at %d was missed", at)
		}
	}
	// What is kept holds no text.
	s.cleanStretches.mu.Lock()
	defer s.cleanStretches.mu.Unlock()
	for _, store := range s.cleanStretches.scopes {
		if len(store.current)+len(store.previous) > 2*requesterStretchLimit {
			t.Fatal("a requester's store has outgrown its bound")
		}
	}
}

// TestStretchHitsAreBounded reads texts whose long runs without a space hold a hit
// every few bytes. What outlives the text must not grow with those runs.
func TestStretchHitsAreBounded(t *testing.T) {
	s := inertTestScanner(t, false)
	words := strings.Repeat("each page holds up to fifty records, ", 20)
	textOf := func(i int) string {
		run := strings.Repeat("AKIA!", 4000) + strconv.Itoa(i)
		return words + run + " " + words + run + "z " + words
	}
	largest := func(stores ...map[cleanScanDigest]*stretchFacts) (size, kept int) {
		for _, store := range stores {
			for _, facts := range store {
				size, kept = max(size, facts.hitBytes()), kept+1
			}
		}
		return size, kept
	}
	agent := WithCleanScanScope(t.Context(), "agent")
	stream, _, release := WithStreamSharedDecodes(t.Context())
	defer release()
	dense := 0
	for i := range 12 {
		for _, ctx := range []context.Context{s.WithBodyFieldMemo(agent), stream} {
			text := textOf(i)
			if !s.cleanLargeField(ctx, text, text, cleanTextPolicy{}) {
				t.Fatal("the proof does not apply, so the case tests nothing")
			}
			facts := s.largeTextFacts(ctx, cleanTextPolicy{})
			stored := 0
			for _, reads := range facts.stretches {
				for _, read := range reads {
					dense = max(dense, read.facts.hitBytes())
					stored += read.facts.hitBytes()
				}
			}
			if facts.stream && stored > largeStreamBytes && len(facts.stretches) > 1 {
				t.Fatalf("a stream keeps %d bytes of hits", stored)
			}
		}
	}
	if dense < 16*requesterStretchHitBytes {
		t.Fatalf("no stretch has more than %d bytes of hits, so the case tests nothing", dense)
	}
	s.cleanStretches.mu.Lock()
	defer s.cleanStretches.mu.Unlock()
	kept := 0
	for _, store := range s.cleanStretches.scopes {
		size, n := largest(store.current, store.previous)
		if kept += n; size > requesterStretchHitBytes {
			t.Fatalf("a stretch of an earlier body keeps %d bytes of hits", size)
		}
	}
	if kept == 0 {
		t.Fatal("nothing was kept of ordinary stretches")
	}
}
