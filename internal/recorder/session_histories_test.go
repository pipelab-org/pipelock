// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package recorder

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/verification"
)

func TestWithSessionHistoriesMatchesSingleWalks(t *testing.T) {
	dir := t.TempDir()
	writeUnrelatedEvidence(t, dir, 200)
	want := map[string][]Entry{"empty": nil}
	for _, session := range []string{"a", "b", "a-longer"} {
		// Shards are written out of order; both walks must deliver by sequence.
		for _, seq := range []uint64{20, 0, 3} {
			writeHistoryShard(t, dir, session, seq, 2)
		}
		if err := WalkSessionHistory(dir, session, func(e Entry) error {
			want[session] = append(want[session], e)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	got := map[string][]Entry{"empty": nil}
	err := WithSessionHistories(dir, []string{"a", "b", "a-longer", "empty"}, verification.Options{}, func(walk SessionHistoryWalk) error {
		for session := range want {
			if err := walk(session, func(e Entry) error {
				got[session] = append(got[session], e)
				return nil
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil || !reflect.DeepEqual(got, want) || len(got["a"]) != 6 {
		t.Fatalf("batch walk = %v, %v; want %v", got, err, want)
	}
}

func TestWithSessionHistoriesRefusesChanges(t *testing.T) {
	shard := func(dir string, seq int) string {
		return filepath.Join(dir, fmt.Sprintf("evidence-stopped-%d.jsonl", seq))
	}
	for name, mutate := range map[string]func(t *testing.T, dir string) error{
		"append": func(t *testing.T, dir string) error {
			appendHistoryPrefixTest(t, shard(dir, 0), []byte("\n"))
			return nil
		},
		"add shard": func(t *testing.T, dir string) error {
			writeHistoryShard(t, dir, "stopped", 9, 1)
			return nil
		},
		"remove shard": func(_ *testing.T, dir string) error { return os.Remove(shard(dir, 3)) },
		"remove session": func(_ *testing.T, dir string) error {
			return errors.Join(os.Remove(shard(dir, 0)), os.Remove(shard(dir, 3)))
		},
		"replace with same size and time": func(_ *testing.T, dir string) error {
			info, err := os.Stat(shard(dir, 0))
			if err != nil {
				return err
			}
			data, err := os.ReadFile(shard(dir, 0))
			if err != nil {
				return err
			}
			return errors.Join(os.Rename(shard(dir, 0), filepath.Join(dir, "moved")), os.WriteFile(shard(dir, 0), data, 0o600),
				os.Chtimes(shard(dir, 0), info.ModTime(), info.ModTime()))
		},
	} {
		for _, verdict := range []error{nil, errors.New("verdict from mixed bytes")} {
			t.Run(fmt.Sprintf("%s/verdict=%v", name, verdict != nil), func(t *testing.T) {
				dir := t.TempDir()
				writeHistoryShard(t, dir, "stopped", 0, 2)
				writeHistoryShard(t, dir, "stopped", 3, 2)
				writeHistoryShard(t, dir, "steady", 0, 1)
				err := WithSessionHistories(dir, []string{"stopped", "steady"}, verification.Options{}, func(walk SessionHistoryWalk) error {
					if err := walk("stopped", func(Entry) error { return nil }); err != nil {
						return err
					}
					if err := mutate(t, dir); err != nil {
						t.Fatal(err)
					}
					// The change must be caught although it follows the walk.
					return errors.Join(walk("steady", func(Entry) error { return nil }), verdict)
				})
				if !errors.Is(err, ErrEvidenceChanged) {
					t.Fatalf("changed session = %v, want %v", err, ErrEvidenceChanged)
				}
			})
		}
	}
}

func TestWithSessionHistoriesIgnoresOtherWriters(t *testing.T) {
	dir := t.TempDir()
	writeHistoryShard(t, dir, "stopped", 0, 2)
	verdict := errors.New("consumer verdict")
	for _, want := range []error{nil, verdict} {
		err := WithSessionHistories(dir, []string{"stopped"}, verification.Options{}, func(walk SessionHistoryWalk) error {
			writeHistoryShard(t, dir, "live", 0, 1)
			return errors.Join(walk("stopped", func(Entry) error { return nil }), want)
		})
		if !errors.Is(err, want) || (want == nil && err != nil) {
			t.Fatalf("batch beside a live writer = %v, want %v", err, want)
		}
		if err := os.Remove(filepath.Join(dir, "evidence-live-0.jsonl")); err != nil {
			t.Fatal(err)
		}
	}
}

func TestWithSessionHistoriesFailsClosed(t *testing.T) {
	const torn = `{"v":1`
	write := func(t *testing.T, dir, name, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, dir string)
		during  func(t *testing.T, dir string)
		is      error
		text    string
	}{
		{name: "torn final shard", prepare: func(t *testing.T, dir string) { write(t, dir, "evidence-s-5.jsonl", torn) }, is: ErrTornTail},
		{name: "torn earlier shard", prepare: func(t *testing.T, dir string) {
			write(t, dir, "evidence-s-5.jsonl", torn)
			writeHistoryShard(t, dir, "s", 6, 1)
		}, text: "has a torn segment"},
		{name: "duplicate start", prepare: func(t *testing.T, dir string) {
			write(t, dir, "evidence-s-00.jsonl", "")
		}, text: "evidence-s-00.jsonl"},
		{name: "foreign entry", prepare: func(t *testing.T, dir string) {
			write(t, dir, "evidence-s-5.jsonl", string(historyLines(t, historyEntries(t, "other", 5, 1, "s"))))
		}, is: ErrEvidenceRefused},
		{name: "newer format before", prepare: func(t *testing.T, dir string) { write(t, dir, "x.receipt-v3.jsonl", "") }, is: ErrLegacyEvidenceFormat},
		{name: "newer format during", during: func(t *testing.T, dir string) { write(t, dir, "x.receipt-v3.jsonl", "") }, is: ErrLegacyEvidenceFormat},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeHistoryShard(t, dir, "s", 0, 2)
			if tc.prepare != nil {
				tc.prepare(t, dir)
			}
			err := WithSessionHistories(dir, []string{"s"}, verification.Options{}, func(walk SessionHistoryWalk) error {
				if tc.during != nil {
					tc.during(t, dir)
				}
				return walk("s", func(Entry) error { return nil })
			})
			if err == nil || (tc.is != nil && !errors.Is(err, tc.is)) || !strings.Contains(err.Error(), tc.text) {
				t.Fatalf("got %v, want %v %q", err, tc.is, tc.text)
			}
		})
	}
}

func TestWithSessionHistoriesArguments(t *testing.T) {
	dir := t.TempDir()
	writeHistoryShard(t, dir, "s", 0, 2)
	unused := func(SessionHistoryWalk) error {
		t.Error("consumer called")
		return nil
	}
	if err := WithSessionHistories(dir, []string{"s"}, verification.Options{}, nil); err == nil {
		t.Error("nil consumer accepted")
	}
	if err := WithSessionHistories(dir, []string{"../s"}, verification.Options{}, unused); err == nil {
		t.Error("path in session accepted")
	}
	if err := WithSessionHistories(filepath.Join(dir, "missing"), []string{"s"}, verification.Options{}, unused); err == nil {
		t.Error("missing directory accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	if err := WithSessionHistories(dir, []string{"s"}, verification.Options{Context: ctx}, func(walk SessionHistoryWalk) error {
		if walk("absent", func(Entry) error { return nil }) == nil {
			t.Error("walked a session outside the batch")
		}
		if walk("s", nil) == nil {
			t.Error("nil visitor accepted")
		}
		cancel()
		return walk("s", func(Entry) error { return nil })
	}); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled walk = %v", err)
	}
	if err := WithSessionHistories(dir, []string{"s"}, verification.Options{Context: ctx}, unused); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled batch = %v", err)
	}
}
