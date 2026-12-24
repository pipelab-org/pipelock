// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"fmt"
	"math/rand"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/cardtest"
	"github.com/luckyPipewrench/pipelock/internal/config"
)

func rescanScanner(tb testing.TB) *Scanner {
	tb.Helper()
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	sc := MustNew(cfg)
	tb.Cleanup(sc.Close)
	return sc
}

func retained(fb *FragmentBuffer) []fragment {
	fb.mu.Lock()
	defer fb.mu.Unlock()
	return fb.activeFragmentsLocked(fb.sessions[testCEEStream(testSessionA).Key()].fragments)
}

// forgetful returns the same fragments with nothing remembered about them.
func forgetful(fragments []fragment) []fragment {
	fresh := slices.Clone(fragments)
	for i := range fresh {
		fresh[i].alone = nil
	}
	return fresh
}

func rescanKey() string { return "AKI" + "A" + testAWSKeySuffix }

// A remembered request must give every later scan the same answer as scanning
// it again, whatever was appended, trimmed or split in between.
func TestFragmentRescan_SameAnswerAsScanningAgain(t *testing.T) {
	first, second := rescanScanner(t), rescanScanner(t)
	key, card := rescanKey(), cardtest.Issuer("4", 16)
	pieces := []string{
		"ordinary words about a build ",
		"first " + key + " then " + key + " ",
		"AKI", "A" + testAWSKeySuffix, key[:9], key[9:],
		"card " + card + " ", card[:8], card[8:], card[:4] + "\t" + card[4:8] + "\n", card[8:12] + "\r" + card[12:] + " ",
		"line one\nline\ttwo ",
		base64.StdEncoding.EncodeToString([]byte("note " + key + " end")),
		"\u200b" + key + "\u200b", "Ａ",
		tagEncode(key[:10]) + "x", tagEncode(key),
		strings.Repeat("filler text ", 12),
	}
	rng := rand.New(rand.NewSource(20261224)) // #nosec G404 -- reproducible sequences
	compared, reused, reported := 0, 0, 0
	for range 24 {
		fb := NewFragmentBuffer(700, 10, testWindowSecs)
		sc := first
		for step := range 12 {
			if step == 8 {
				sc = second // a reload
			}
			fb.Append(testCEEIdentity(testSessionA), []byte(pieces[rng.Intn(len(pieces))]))
			fragments := retained(fb)
			for _, f := range fragments {
				if known := f.alone.Load(); known != nil && known.scanner == sc && sameStorage(known.data, f.data) {
					reused++
				}
			}
			want := scanOneFragmentContinuity(t.Context(), sc, forgetful(fragments))
			for range 2 { // while it is being remembered, and from memory
				if got := scanOneFragmentContinuity(t.Context(), sc, fragments); !reflect.DeepEqual(got, want) {
					t.Fatalf("step %d: remembered scan reported %d matches %+v, a fresh one %d %+v", step, len(got), got, len(want), want)
				}
				compared++
			}
			if len(want) > 0 {
				reported++
			}
		}
		fb.Close()
	}
	if reused < 100 || reported < 20 {
		t.Fatalf("%d comparisons reused %d answers and reported %d times: the sequences do not test this", compared, reused, reported)
	}
}

// tagEncode writes text with Unicode tag characters, which one of the two
// readings of a stream decodes.
func tagEncode(text string) string {
	var b strings.Builder
	for _, c := range text {
		b.WriteRune(0xE0000 + c)
	}
	return b.String()
}

func TestFragmentRescan_ReadsEachRequestOnce(t *testing.T) {
	sc := rescanScanner(t)
	fb := NewFragmentBuffer(65536, 10, testWindowSecs)
	defer fb.Close()
	scan := func() []fragment {
		t.Helper()
		if got := fb.ScanForSecrets(t.Context(), testCEEStream(testSessionA), sc); len(got) != 0 {
			t.Fatalf("whole key in one request reported as split: %+v", got)
		}
		return retained(fb)
	}
	fb.Append(testCEEIdentity(testSessionA), []byte("uses "+rescanKey()+" here"))
	fb.Append(testCEEIdentity(testSessionA), []byte("ordinary words"))
	before := scan()
	known := make([]*fragmentMatches, len(before))
	for i, f := range before {
		if known[i] = f.alone.Load(); known[i] == nil || known[i].views[0] == nil {
			t.Fatalf("request %d was not remembered", i)
		}
	}
	if got := known[0].views[0]; len(got) == 0 || got[0].start != len("uses ") {
		t.Fatalf("remembered %+v, want the key after %q", got, "uses ")
	}
	if got := known[1].views[0]; len(got) != 0 {
		t.Fatalf("remembered %+v in ordinary words", got)
	}
	fb.Append(testCEEIdentity(testSessionA), []byte("more ordinary words"))
	for i, f := range scan()[:2] {
		if f.alone.Load() != known[i] {
			t.Errorf("request %d was scanned again", i)
		}
	}
}

// Everything that makes an answer incomplete, or about other bytes, keeps it
// from being used later.
func TestFragmentRescan_WhatIsNotRemembered(t *testing.T) {
	sc := rescanScanner(t)
	key := rescanKey()
	ask := func(ctx context.Context, sc *Scanner, f fragment) []fragmentMatch {
		t.Helper()
		normalized, ok := normalizeFragmentForDLP(f.data)
		if !ok {
			t.Fatal("normalization failed")
		}
		return matchesInFragment(ctx, sc, fragmentRange{end: len(normalized), normalized: normalized, fragment: f}, false)
	}
	request := func(text string) fragment {
		fb := NewFragmentBuffer(65536, 10, testWindowSecs)
		t.Cleanup(fb.Close)
		fb.Append(testCEEIdentity(testSessionA), []byte(text))
		return retained(fb)[0]
	}

	t.Run("canceled", func(t *testing.T) {
		f := request("uses " + key)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		_ = ask(ctx, sc, f)
		if f.alone.Load() != nil {
			t.Fatal("remembered a canceled scan")
		}
		if got := ask(t.Context(), sc, f); len(got) == 0 {
			t.Fatal("key not found after a canceled scan")
		}
	})
	t.Run("compressed", func(t *testing.T) {
		var packed bytes.Buffer
		w := gzip.NewWriter(&packed)
		_, _ = w.Write([]byte(strings.Repeat("ordinary text ", 20)))
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		f := request("uses " + key + " " + base64.StdEncoding.EncodeToString(packed.Bytes()))
		if got := ask(t.Context(), sc, f); len(got) == 0 {
			t.Fatal("key beside compressed data not found")
		}
		if f.alone.Load() != nil {
			t.Fatal("remembered a scan that read compressed data")
		}
	})
	t.Run("another scanner", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.Internal = nil
		cfg.DLP.ScanEnv = false
		cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: "later rule", Regex: `LATER-[A-Z]{8}`, Severity: config.SeverityHigh})
		reloaded := MustNew(cfg)
		t.Cleanup(reloaded.Close)
		f := request("code LATER-ABCDEFGH end")
		if got := ask(t.Context(), sc, f); len(got) != 0 {
			t.Fatalf("found %+v before the rule existed", got)
		}
		if got := ask(t.Context(), reloaded, f); len(got) != 1 || got[0].pattern != "later rule" {
			t.Fatalf("found %+v after the rule was added", got)
		}
	})
	t.Run("trimmed", func(t *testing.T) {
		f := request("uses " + key + " here")
		whole := ask(t.Context(), sc, f)
		f.data = f.data[3:]
		if got := ask(t.Context(), sc, f); len(got) == 0 || got[0].start != whole[0].start-3 {
			t.Fatalf("found %+v in a request that lost 3 bytes, whole request %+v", got, whole)
		}
	})
	t.Run("decoded tags", func(t *testing.T) {
		fb := NewFragmentBuffer(65536, 10, testWindowSecs)
		defer fb.Close()
		fb.Append(testCEEIdentity(testSessionA), []byte(tagEncode(key)+" and "+key))
		fb.Append(testCEEIdentity(testSessionA), []byte("ordinary words"))
		_ = fb.ScanForSecrets(t.Context(), testCEEStream(testSessionA), sc)
		f := retained(fb)[0]
		if known := f.alone.Load(); known == nil || !sameStorage(known.data, f.data) {
			t.Fatal("the decoded copy replaced what is known about the retained bytes")
		}
	})
	t.Run("too many matches", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.Internal = nil
		cfg.DLP.ScanEnv = false
		var text strings.Builder
		for i := range maxRememberedMatches + 1 {
			code := fmt.Sprintf("RULE%03d-MATCH", i)
			cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: code, Regex: code, Severity: config.SeverityHigh})
			text.WriteString(code + " ")
		}
		many := MustNew(cfg)
		t.Cleanup(many.Close)
		f := request(text.String())
		if got := ask(t.Context(), many, f); len(got) <= maxRememberedMatches {
			t.Fatalf("found %d matches, want more than %d", len(got), maxRememberedMatches)
		}
		if f.alone.Load() != nil {
			t.Fatal("remembered more matches than the limit")
		}
	})
}

// Ordinary and card text differ when a request holds line breaks or tabs, and
// so do the positions found in them.
func TestFragmentRescan_KeepsBothTextsApart(t *testing.T) {
	sc := rescanScanner(t)
	card := cardtest.Issuer("4", 16)
	fb := NewFragmentBuffer(65536, 10, testWindowSecs)
	defer fb.Close()
	fb.Append(testCEEIdentity(testSessionA), []byte("a\tb\nc "+rescanKey()+" card "+card+" end"))
	fb.Append(testCEEIdentity(testSessionA), []byte("ordinary words"))
	for range 2 {
		if got := fb.ScanForSecrets(t.Context(), testCEEStream(testSessionA), sc); len(got) != 0 {
			t.Fatalf("values inside one request reported as split: %+v", got)
		}
	}
	known := retained(fb)[0].alone.Load()
	if known == nil || known.views[0] == nil || known.views[1] == nil {
		t.Fatal("both texts should be remembered")
	}
	if reflect.DeepEqual(known.views[0], known.views[1]) {
		t.Fatal("the two texts have the same positions: the request does not test this")
	}
}

func TestFragmentRescan_Concurrent(t *testing.T) {
	sc := rescanScanner(t)
	fb := NewFragmentBuffer(2048, 10, testWindowSecs)
	defer fb.Close()
	fb.Append(testCEEIdentity(testSessionA), []byte("uses "+rescanKey()+" here"))
	var wg sync.WaitGroup
	for worker := range 4 {
		wg.Go(func() {
			for i := range 6 {
				fb.Append(testCEEIdentity(testSessionA), fmt.Appendf(nil, "words %d\t%d ", worker, i))
				if got := fb.ScanForSecrets(t.Context(), testCEEStream(testSessionA), sc); len(got) != 0 {
					t.Errorf("whole key in one request reported as split: %+v", got)
				}
			}
		})
	}
	wg.Wait()
}

// BenchmarkFragmentBuffer_AfterFinding is one more small request in a stream
// whose retained requests hold a match, which is where scanning again adds up.
func BenchmarkFragmentBuffer_AfterFinding(b *testing.B) {
	sc := rescanScanner(b)
	fill := func() *FragmentBuffer {
		fb := NewFragmentBuffer(65536, 10, testWindowSecs)
		for i := range 20 {
			fb.Append(testCEEIdentity(testSessionA), []byte(strings.Repeat(fmt.Sprintf("step %d reads the build log ", i), 30)))
		}
		fb.Append(testCEEIdentity(testSessionA), []byte("example "+rescanKey()+"\n"))
		_ = fb.ScanForSecrets(b.Context(), testCEEStream(testSessionA), sc)
		return fb
	}
	fb := fill()
	defer func() { fb.Close() }()
	b.ReportAllocs()
	n := 0
	for b.Loop() {
		if n++; n%50 == 0 {
			b.StopTimer()
			fb.Close()
			fb = fill()
			b.StartTimer()
		}
		fb.Append(testCEEIdentity(testSessionA), fmt.Appendf(nil, "next step %d\n", n))
		if got := fb.ScanForSecrets(b.Context(), testCEEStream(testSessionA), sc); len(got) != 0 {
			b.Fatalf("whole key in one request reported as split: %+v", got)
		}
	}
}
