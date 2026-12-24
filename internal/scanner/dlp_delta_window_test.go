// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/testrand"
)

// TestDLPDelta_RandomStreamWindowsMatchFullScan compares the incremental scan
// of ordinary event streams with a full scan of every window.
func TestDLPDelta_RandomStreamWindowsMatchFullScan(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	s := WithoutTextProofs(MustNew(cfg))
	t.Cleanup(s.Close)

	streams := 12
	if raceEnabled {
		streams = 3
	}
	rng := testrand.New(1, 889)
	vocabulary := []string{"queue", "report", "garden", "ready", "https://api.vendor.example/v1", "item", "42", "a+b", "50%25", "x=1", "sum:"}
	credential := "sk-ant-" + "api03-.abcdefghij.klmnopqrst.uvwxyz0123456789"
	found := 0
	for stream := range streams {
		window := 600 + rng.IntN(1800)
		words := make([]string, 3)
		for i := range words {
			words[i] = vocabulary[rng.IntN(len(vocabulary))]
		}
		pause := 2 + rng.IntN(40) // words between punctuation marks
		ctx, nextEvent, release := WithStreamSharedDecodes(context.Background())
		win := ""
		planted := 40 + rng.IntN(60)
		for step := range 120 {
			text := words[rng.IntN(len(words))] + " "
			if rng.IntN(pause) == 0 {
				text = strings.TrimSpace(text) + []string{". ", ", ", ".\\n"}[rng.IntN(3)]
			}
			if step == planted {
				text += credential
			}
			nextEvent()
			win += `{"type":"content_block_delta","delta":{"type":"text_delta","text":"` + text + `"}}`
			win = win[max(0, len(win)-window):]
			SyncStreamWindow(ctx, s, "slot", win, "")
			got := s.ScanTextForDLPWithCardView(ctx, win, win)
			if want := s.ScanTextForDLPWithCardView(context.Background(), win, win); !reflect.DeepEqual(got, want) {
				t.Fatalf("stream %d event %d: got %+v, want %+v", stream, step, got, want)
			}
			if !got.Clean {
				found++
			}
		}
		release()
	}
	if found == 0 {
		t.Fatal("no stream held a finding")
	}
}

func TestDLPDelta_MissingPrefixRecordIsNotProof(t *testing.T) {
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	s := WithoutTextProofs(MustNew(cfg))
	t.Cleanup(s.Close)
	parent := strings.Repeat("ordinary words ", 90)
	text := parent[15:] + "more words"
	for _, group := range []*dlpDeltaGroup{&s.dlpDelta.core, &s.dlpDelta.configured} {
		if _, ok := group.proveClean(text, parent, 15, len(parent)-15, nil, textDLPAllPatterns, false, false); ok {
			t.Fatal("a view without a prefix record was proved clean")
		}
		if _, ok := group.proveClean(text, parent, 15, len(parent)-15, computePrefixBits(group, parent), textDLPAllPatterns, false, false); !ok {
			t.Fatal("a recorded clean view was not proved clean")
		}
	}
}
