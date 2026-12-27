// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package receipt

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

type coverageGroupIndex struct {
	check func(ReceiptGroupOpen, bool) error
}

func (i coverageGroupIndex) Check(open ReceiptGroupOpen, incomplete bool) error {
	return i.check(open, incomplete)
}

func (coverageGroupIndex) Close() error { return nil }

func newCoverageGroup(t *testing.T, closed bool) (string, ReceiptGroupOpen) {
	t.Helper()
	_, key := generateTestKey(t)
	dir := t.TempDir()
	rec, err := recorder.New(recorder.Config{Enabled: true, Dir: dir, SignCheckpoints: true}, nil, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close() })
	set, err := OpenInitialReceiptShardSet(EmitterConfig{Recorder: rec, PrivKey: key, ConfigHash: testConfigHash, Principal: testPrincipal, Actor: testActor}, "proxy", 2, 0)
	if err != nil {
		t.Fatal(err)
	}
	open, _ := set.Opening()
	if closed {
		for _, emitter := range set.Emitters() {
			if err := emitter.EmitSessionClose("graceful_shutdown"); err != nil {
				t.Fatal(err)
			}
			if err := emitter.EmitTranscriptRoot(emitter.Session()); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := set.PublishClose(); err != nil {
			t.Fatal(err)
		}
	}
	return dir, open
}

func TestVerifyClosedGroupMemberBindsReadCopy(t *testing.T) {
	dir, open := newCoverageGroup(t, true)
	session := open.Shards[1].SessionID
	entries, err := recorder.ReadEntries(filepath.Join(dir, "evidence-"+session+"-0.jsonl"))
	if err != nil || len(entries) < 5 {
		t.Fatalf("group fixture: %v", err)
	}
	keys := []string{open.SignerKey}
	if err := VerifyClosedGroupMember(t.Context(), dir, entries[0], keys, nil); err == nil {
		t.Fatal("no member read")
	}
	verify := func(copyEntries []recorder.Entry, trusted []string, readErr error) error {
		return VerifyClosedGroupMember(t.Context(), dir, entries[0], trusted, func(consume func(recorder.Entry) error) error {
			for _, e := range copyEntries {
				if err := consume(e); err != nil {
					return err
				}
			}
			return readErr
		})
	}
	if err := verify(entries, keys, nil); err != nil {
		t.Fatal(err)
	}
	if err := verify(entries, keys, recorder.ErrEvidenceChanged); !errors.Is(err, recorder.ErrEvidenceChanged) {
		t.Fatalf("accepted a changed member after a valid close: %v", err)
	}

	// Keep the valid directory intact. Verification of the live files
	// alone must not authenticate a different in-memory recording.
	withWrongSession := append([]recorder.Entry(nil), entries...)
	withWrongSession[1].SessionID = open.Shards[0].SessionID
	withWrongHash := append([]recorder.Entry(nil), entries...)
	withWrongHash[1].Hash = recorder.GenesisHash
	for _, tc := range []struct {
		name    string
		entries []recorder.Entry
		keys    []string
	}{
		{"no member", nil, keys},
		{"missing gate", entries[1:], keys},
		{"wrong member", withWrongSession, keys},
		{"changed entry", withWrongHash, keys},
		{"prefix", entries[:len(entries)-1], keys},
		{"unpinned", entries, nil},
		{"wrong pin", entries, []string{strings.Repeat("0", 64)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := verify(tc.entries, tc.keys, nil); err == nil {
				t.Fatal("accepted an unverified copy")
			}
		})
	}

	noWalk := func(func(recorder.Entry) error) error {
		t.Fatal("walked selected member after group failure")
		return nil
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := VerifyClosedGroupMember(canceled, dir, entries[0], keys, noWalk); !errors.Is(err, context.Canceled) {
		t.Fatalf("group check ignored cancellation: %v", err)
	}
	// Expire partway through. The remaining shards must not be verified.
	calls := 0
	partial := verifyReceiptGroupUntil(dir, open.GroupID, keys, func() error {
		if calls++; calls == 2 {
			return context.DeadlineExceeded
		}
		return nil
	})
	if calls != 2 || partial.Verdict != GroupIncomplete || !errors.Is(partial.cause, context.DeadlineExceeded) {
		t.Fatalf("expired group check: calls=%d verdict=%s", calls, partial.Verdict)
	}

	// Change a manifest after the group verifies and before it is reread.
	for _, kind := range []string{"open", "close"} {
		for _, change := range []string{"removed", "altered"} {
			t.Run(kind+" manifest "+change, func(t *testing.T) {
				name, err := ReceiptGroupFileName(open.GroupID, kind)
				if err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(dir, name)
				saved, err := os.ReadFile(filepath.Clean(path))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := os.WriteFile(path, saved, 0o600); err != nil {
						t.Error(err)
					}
				})
				// One check per shard, one before the AEL files, one after.
				hook := &afterChecks{Context: t.Context(), at: len(open.Shards) + 2, run: func() {
					if change == "removed" {
						err = os.Remove(path)
					} else {
						err = os.WriteFile(path, append([]byte(" "), saved...), 0o600)
					}
				}}
				got := VerifyClosedGroupMember(hook, dir, entries[0], keys, noWalk)
				if err != nil || hook.calls != hook.at || !errors.Is(got, recorder.ErrEvidenceChanged) {
					t.Fatalf("change=%v checks=%d result=%v", err, hook.calls, got)
				}
			})
		}
	}
	if err := verify(entries, keys, nil); err != nil {
		t.Fatalf("restored group: %v", err)
	}

	// Only the classification may travel from another member. On a
	// group failure the verifier must not request a second member walk.
	sibling := filepath.Join(dir, "evidence-"+open.Shards[0].SessionID+"-0.jsonl")
	info, err := os.Stat(sibling)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		if err := os.Chmod(sibling, 0); err != nil {
			t.Fatal(err)
		}
		err := VerifyClosedGroupMember(t.Context(), dir, entries[0], keys, noWalk)
		if err := os.Chmod(sibling, 0o600); err != nil {
			t.Fatal(err)
		}
		if !errors.Is(err, ErrReceiptGroupUnavailable) || errors.Is(err, recorder.ErrEvidenceRefused) || strings.Contains(err.Error(), open.Shards[0].SessionID) {
			t.Fatalf("unreadable sibling: %v", err)
		}
	}
	if err := os.Truncate(sibling, info.Size()-1); err != nil {
		t.Fatal(err)
	}
	err = VerifyClosedGroupMember(t.Context(), dir, entries[0], keys, noWalk)
	var detail *recorder.TornTailError
	if !errors.Is(err, recorder.ErrTornTail) || errors.As(err, &detail) || strings.Contains(err.Error(), open.Shards[0].SessionID) {
		t.Fatal("expected the torn tail reason without the sibling's path or offset")
	}
}

// afterChecks runs a change on a chosen cancellation check.
type afterChecks struct {
	context.Context
	calls, at int
	run       func()
}

func (c *afterChecks) Err() error {
	if c.calls++; c.calls == c.at {
		c.run()
	}
	return nil
}

func TestReceiptGroupVerificationClassifiesNativeAELTail(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want ReceiptGroupVerdict
	}{
		{"own open tail", errGroupAELOpenTail, GroupIncomplete},
		{"neighbor open tail", errGroupAELNeighborOpenTail, GroupValid},
		{"other index failure", errors.New("index unavailable"), GroupInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, open := newCoverageGroup(t, true)
			result := verifyReceiptGroupWithIndex(dir, open.GroupID, []string{open.SignerKey}, coverageGroupIndex{check: func(_ ReceiptGroupOpen, incomplete bool) error {
				if incomplete {
					t.Fatal("closed group checked as incomplete")
				}
				return tc.err
			}})
			if result.Verdict != tc.want || !strings.Contains(result.Error, tc.err.Error()) {
				t.Fatalf("tail verdict=%+v, want %s and %q", result, tc.want, tc.err)
			}
		})
	}
}

func TestReceiptGroupVerificationDetectsManifestAndDirectoryChanges(t *testing.T) {
	for _, tc := range []struct {
		name, target, want string
		closed             bool
	}{
		{"closed open manifest", "open", "manifest changed", true},
		{"closed close manifest", "close", "manifest changed", true},
		{"closed directory", "extra", "directory changed", true},
		{"incomplete directory", "extra", "directory changed", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, open := newCoverageGroup(t, tc.closed)
			result := verifyReceiptGroupWithIndex(dir, open.GroupID, []string{open.SignerKey}, coverageGroupIndex{check: func(_ ReceiptGroupOpen, incomplete bool) error {
				if incomplete != !tc.closed {
					t.Fatalf("index called with incomplete=%t", incomplete)
				}
				var path string
				if tc.target == "extra" {
					path = filepath.Join(dir, "unexpected-artifact")
				} else {
					name, err := ReceiptGroupFileName(open.GroupID, tc.target)
					if err != nil {
						return err
					}
					path = filepath.Join(dir, name)
				}
				return os.WriteFile(path, []byte("changed"), 0o600)
			}})
			// Evidence that changes mid-verification yields no verdict: it is
			// incomplete and retryable, not proof of corruption.
			if result.Verdict != GroupIncomplete || !strings.Contains(result.Error, "no verdict reached") {
				t.Fatalf("changed evidence verdict=%+v, want incomplete with no verdict (%s)", result, tc.want)
			}
		})
	}
}

func TestReceiptGroupInventoryReportsOrphanArtifactsAndStopsOnVisitorFailure(t *testing.T) {
	dir := t.TempDir()
	id := strings.Repeat("a", 32)
	if err := os.Mkdir(filepath.Join(dir, "ael"), 0o750); err != nil {
		t.Fatal(err)
	}
	closeName, err := ReceiptGroupFileName(id, "close")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, closeName), []byte("orphan"), 0o600); err != nil {
		t.Fatal(err)
	}
	var visited []ReceiptGroupResult
	summary, err := VerifyReceiptGroups(dir, []string{strings.Repeat("0", 64)}, func(result ReceiptGroupResult) error {
		visited = append(visited, result)
		return nil
	})
	if err != nil || summary.Groups != 1 || summary.Invalid != 1 || len(visited) != 1 || visited[0].Verdict != GroupInvalid || !strings.Contains(visited[0].Error, "no opening manifest") {
		t.Fatalf("orphan inventory summary=%+v visited=%+v err=%v", summary, visited, err)
	}
	want := errors.New("visitor stopped")
	summary, err = VerifyReceiptGroups(dir, []string{strings.Repeat("0", 64)}, func(ReceiptGroupResult) error { return want })
	if !errors.Is(err, want) || summary.Groups != 0 {
		t.Fatalf("visitor failure summary=%+v err=%v", summary, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "receipt-group-unrecognized"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if summary, err := VerifyReceiptGroups(dir, []string{strings.Repeat("0", 64)}, nil); err == nil || !strings.Contains(err.Error(), "unknown receipt group artifact") || summary.Groups != summary.Invalid+summary.Incomplete {
		t.Fatalf("unknown artifact summary=%+v err=%v", summary, err)
	}
}

func TestReceiptGroupInventoryRejectsOrphanGateBeforeReportingSuccess(t *testing.T) {
	if summary, err := VerifyReceiptGroups(t.TempDir(), nil, nil); err != nil || summary != (ReceiptGroupInventoryResult{}) {
		t.Fatalf("empty inventory summary=%+v err=%v", summary, err)
	}
	source, open := newCoverageGroup(t, false)
	paths, err := filepath.Glob(filepath.Join(source, "evidence-"+open.Shards[0].SessionID+"-*.jsonl"))
	if err != nil || len(paths) != 1 {
		t.Fatalf("group gate files=%v err=%v", paths, err)
	}
	raw, err := os.ReadFile(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "ael"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, filepath.Base(paths[0])), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	visitorErr := errors.New("reject orphan gate report")
	summary, err := VerifyReceiptGroups(dir, []string{open.SignerKey}, func(result ReceiptGroupResult) error {
		if result.Verdict != GroupInvalid || !strings.Contains(result.Error, "no such file") {
			t.Fatalf("orphan gate result=%+v", result)
		}
		return visitorErr
	})
	if !errors.Is(err, visitorErr) || summary.Groups != 0 {
		t.Fatalf("orphan visitor failure summary=%+v err=%v", summary, err)
	}
	summary, err = VerifyReceiptGroups(dir, []string{open.SignerKey}, nil)
	if err != nil || summary.Groups != 1 || summary.Invalid != 1 {
		t.Fatalf("orphan gate summary=%+v err=%v", summary, err)
	}
}

func TestClosedGroupRechecksEvidenceLocation(t *testing.T) {
	dir, open := newCoverageGroup(t, true)
	nested := filepath.Join(dir, "archive", "nested")
	if err := os.MkdirAll(nested, 0o750); err != nil {
		t.Fatal(err)
	}
	index := coverageGroupIndex{check: func(_ ReceiptGroupOpen, _ bool) error {
		return os.WriteFile(filepath.Join(nested, "evidence-example-0.jsonl"), []byte("{}\n"), 0o600)
	}}
	got := verifyReceiptGroupWithIndex(dir, open.GroupID, []string{open.SignerKey}, index)
	if got.Verdict != GroupInvalid || !strings.Contains(got.Error, "multiple evidence locations") {
		t.Fatalf("closed group inventory missed a location created during verification: %s, %s", got.Verdict, got.Error)
	}
}

func TestLegacyReceiptGroupsScopeProfileClaims(t *testing.T) {
	dir, open := newCoverageGroup(t, true)
	const session = "proxy.run.ffffffffffffffffffffffffffffffff"
	shard := "evidence-" + session + "-0.jsonl"
	if err := os.WriteFile(filepath.Join(dir, shard), []byte("other profile\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	trusted := []string{open.SignerKey}
	excluded := map[string]bool{shard: true}
	summary, err := VerifyLegacyReceiptGroups(dir, trusted, excluded, func(row ReceiptGroupResult) error {
		if row.GroupID != open.GroupID || row.Verdict != GroupValid {
			t.Errorf("scoped inventory reported %s for group %q: %s", row.Verdict, row.GroupID, row.Error)
		}
		return nil
	})
	if err != nil || summary != (ReceiptGroupInventoryResult{Groups: 1}) {
		t.Fatalf("scoped inventory = %+v, %v", summary, err)
	}
	sessions, err := ResolveLegacyBaseSessions(dir, open.BaseSession, excluded)
	if err != nil || len(sessions) != 0 {
		t.Fatalf("legacy restart inventory retained a grouped or excluded session: %v, %v", sessions, err)
	}

	closeName, err := ReceiptGroupFileName(open.GroupID, "close")
	if err != nil {
		t.Fatal(err)
	}
	excluded[closeName] = true
	summary, err = VerifyLegacyReceiptGroups(dir, trusted, excluded, func(row ReceiptGroupResult) error {
		if row.Verdict != GroupIncomplete || row.CloseManifestSHA != "" {
			t.Errorf("excluded close was treated as evidence: %s, %s", row.Verdict, row.Error)
		}
		return nil
	})
	if err != nil || summary != (ReceiptGroupInventoryResult{Groups: 1, Incomplete: 1}) {
		t.Fatalf("inventory without a legacy close = %+v, %v", summary, err)
	}

	openName, err := ReceiptGroupFileName(open.GroupID, "open")
	if err != nil {
		t.Fatal(err)
	}
	excluded[openName] = true
	summary, err = VerifyLegacyReceiptGroups(dir, trusted, excluded, func(row ReceiptGroupResult) error {
		if row.GroupID != open.GroupID || row.Verdict != GroupInvalid || !strings.Contains(row.Error, "gated session") {
			t.Errorf("gate without a legacy opening reported %s: %s", row.Verdict, row.Error)
		}
		return nil
	})
	if err != nil || summary != (ReceiptGroupInventoryResult{Groups: uint64(len(open.Shards)), Invalid: uint64(len(open.Shards))}) {
		t.Fatalf("gates without an eligible opening = %+v, %v", summary, err)
	}
}
