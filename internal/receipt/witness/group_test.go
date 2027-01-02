// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package witness

import (
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/evidencewitness"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

func openWitnessGroup(t *testing.T, dir, seed string, key ed25519.PrivateKey, predecessor string, priorKeys ...ed25519.PublicKey) (*recorder.Recorder, *receipt.ReceiptShardSet) {
	t.Helper()
	rec, err := recorder.New(recorder.Config{Enabled: true, Dir: dir, SignCheckpoints: true, WitnessKeyPath: seed}, nil, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close() })
	opts := receipt.EmitterConfig{Recorder: rec, PrivKey: key, ConfigHash: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Principal: "example", Actor: "example"}
	for _, prior := range priorKeys {
		opts.PriorSignerKeys = append(opts.PriorSignerKeys, hex.EncodeToString(prior))
	}
	var group *receipt.ReceiptShardSet
	if predecessor == "" {
		group, err = receipt.OpenInitialReceiptShardSet(opts, "proxy", 2, 0)
	} else {
		group, err = receipt.OpenSuccessorReceiptShardSet(opts, "proxy", 2, 0, predecessor)
	}
	if err != nil {
		t.Fatal(err)
	}
	return rec, group
}

func closeWitnessGroup(t *testing.T, rec *recorder.Recorder, group *receipt.ReceiptShardSet) {
	t.Helper()
	for _, emitter := range group.Emitters() {
		if err := emitter.EmitSessionClose("graceful_shutdown"); err != nil {
			t.Fatal(err)
		}
		if err := emitter.EmitTranscriptRoot(emitter.Session()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := group.PublishClose(); err != nil {
		t.Fatal(err)
	}
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestAutomaticGroupWitness(t *testing.T) {
	seed, pin, key := automaticKeys(t)
	dir := t.TempDir()
	rec, group := openWitnessGroup(t, dir, seed, key, "")
	closeWitnessGroup(t, rec, group)
	report := VerifyDirectory(t.Context(), dir, []ed25519.PublicKey{key.Public().(ed25519.PublicKey)}, []string{pin})
	if report.ExitCode != 0 || len(report.Coverage) != 1 || report.Coverage[0].State != evidencewitness.Closed {
		t.Fatalf("closed group witness: %+v", report)
	}
}

func TestAutomaticGroupWitnessRejectsChanges(t *testing.T) {
	seed, pin, key := automaticKeys(t)
	_, wrongPin, wrongKey := automaticKeys(t)
	dir := t.TempDir()
	rec, group := openWitnessGroup(t, dir, seed, key, "")
	open, _ := group.Opening()
	closeWitnessGroup(t, rec, group)
	keys := []ed25519.PublicKey{key.Public().(ed25519.PublicKey)}
	requireFailure := func(t *testing.T, keys []ed25519.PublicKey, pin string) {
		t.Helper()
		report := VerifyDirectory(t.Context(), dir, keys, []string{pin})
		if report.ExitCode == 0 || report.Witness == "verified" {
			t.Fatalf("accepted changed group: %+v", report)
		}
	}
	t.Run("wrong receipt pin", func(t *testing.T) {
		requireFailure(t, []ed25519.PublicKey{wrongKey.Public().(ed25519.PublicKey)}, pin)
	})
	t.Run("wrong witness pin", func(t *testing.T) { requireFailure(t, keys, wrongPin) })
	packet := filepath.Join(dir, evidencewitness.Filename(evidencewitness.Group, open.GroupID))
	shard := groupShardFile(t, dir, open.Shards[0].SessionID)
	other := groupShardFile(t, dir, open.Shards[1].SessionID)
	t.Run("missing packet", func(t *testing.T) {
		replaceGroupFile(t, packet, nil)
		requireFailure(t, keys, pin)
	})
	t.Run("missing member", func(t *testing.T) {
		replaceGroupFile(t, shard, nil)
		requireFailure(t, keys, pin)
	})
	t.Run("swapped member", func(t *testing.T) {
		replaceGroupFile(t, shard, readGroupTestFile(t, other))
		requireFailure(t, keys, pin)
	})
	t.Run("extended member", func(t *testing.T) {
		data := readGroupTestFile(t, shard)
		replaceGroupFile(t, shard, append(slices.Clone(data), data...))
		requireFailure(t, keys, pin)
	})
	t.Run("stale manifest digest", func(t *testing.T) {
		replaceGroupFile(t, packet, nil)
		worker := evidencewitness.Start(dir, seed, func(err error) { t.Error(err) })
		worker.Submit(evidencewitness.Head{
			Format: evidencewitness.Group, Chain: open.GroupID, State: evidencewitness.Closed,
			Record: evidencewitness.Digest([]byte("different manifest")), Signer: evidencewitness.Digest(keys[0]),
		})
		worker.Close()
		requireFailure(t, keys, pin)
	})
	t.Run("group member cannot pass as standalone", func(t *testing.T) {
		entries, err := recorder.ReadEntries(shard)
		if err != nil {
			t.Fatal(err)
		}
		checkpoint := entries[len(entries)-1]
		head := evidencewitness.Head{
			Format: evidencewitness.Legacy, Chain: checkpoint.SessionID, Sequence: checkpoint.Sequence,
			Record: "sha256:" + checkpoint.Hash, Signer: evidencewitness.Digest(keys[0]), State: evidencewitness.Prefix,
		}
		worker := evidencewitness.Start(dir, seed, func(err error) { t.Error(err) })
		worker.Submit(head)
		worker.Close()
		report := Verify(t.Context(), []string{dir}, keys[0], []string{pin}, filepath.Join(dir, head.Filename()))
		if report.ExitCode == 0 || !strings.Contains(report.Error, "requires one consecutive standalone chain") {
			t.Fatalf("accepted grouped member as a standalone witness: %+v", report)
		}
	})
}

func TestAutomaticGroupWitnessRestart(t *testing.T) {
	for _, torn := range []bool{false, true} {
		name := "clean"
		if torn {
			name = "torn"
		}
		t.Run(name, func(t *testing.T) {
			seed, pin, key := automaticKeys(t)
			nextSeed, nextPin, nextKey := automaticKeys(t)
			dir := t.TempDir()
			oldPublic := key.Public().(ed25519.PublicKey)
			keys := []ed25519.PublicKey{nextKey.Public().(ed25519.PublicKey), oldPublic}
			firstRec, first := openWitnessGroup(t, dir, seed, key, "")
			open, _ := first.Opening()
			state := evidencewitness.Closed
			if torn {
				if err := firstRec.Close(); err != nil {
					t.Fatal(err)
				}
				shard := groupShardFile(t, dir, open.Shards[0].SessionID)
				data := readGroupTestFile(t, shard)
				if err := os.WriteFile(shard, append(data, []byte(`{"partial":`)...), 0o600); err != nil {
					t.Fatal(err)
				}
				state = evidencewitness.Unsealed
			} else {
				closeWitnessGroup(t, firstRec, first)
			}
			nextRec, next := openWitnessGroup(t, dir, nextSeed, nextKey, open.GroupID, oldPublic)
			pins := []string{pin, nextPin}
			if report := VerifyDirectory(t.Context(), dir, keys, pins); report.ExitCode == 0 {
				t.Fatalf("verified an open successor: %+v", report)
			}
			closeWitnessGroup(t, nextRec, next)
			report := VerifyDirectory(t.Context(), dir, keys, pins)
			if report.ExitCode != 0 || len(report.Coverage) != 2 {
				t.Fatalf("verify restarted group: %+v", report)
			}
			for _, covered := range report.Coverage {
				if covered.Chain == open.GroupID && covered.State != state {
					t.Fatalf("predecessor status: %+v", covered)
				}
			}
			if report := VerifyDirectory(t.Context(), dir, keys[:1], pins); report.ExitCode == 0 {
				t.Fatalf("rotation accepted without the old receipt pin: %+v", report)
			}
			if torn {
				seal := filepath.Join(dir, receipt.ChainLinkFileName(open.Shards[0].SessionID))
				replaceGroupFile(t, seal, nil)
				if report := VerifyDirectory(t.Context(), dir, keys, pins); report.ExitCode == 0 {
					t.Fatalf("verified group after removing a recovery seal: %+v", report)
				}
			} else if report := VerifyDirectory(t.Context(), dir, keys, []string{nextPin}); report.ExitCode == 0 {
				t.Fatalf("rotation accepted without the old witness pin: %+v", report)
			}
		})
	}
}

func TestAutomaticGroupWitnessRecoveredGroupVerifiesIncomingTransition(t *testing.T) {
	seed, pin, key := automaticKeys(t)
	dir := t.TempDir()
	pub := key.Public().(ed25519.PublicKey)
	keys := []ed25519.PublicKey{pub}
	pins := []string{pin}

	// Build a three-group chain: G0 (closed) -> G1 (crashed/unsealed) -> G2 (closed).
	rec0, g0 := openWitnessGroup(t, dir, seed, key, "")
	open0, _ := g0.Opening()
	closeWitnessGroup(t, rec0, g0)
	g0AELDirs, err := os.ReadDir(filepath.Join(dir, "ael"))
	if err != nil {
		t.Fatal(err)
	}

	rec1, g1 := openWitnessGroup(t, dir, seed, key, open0.GroupID)
	open1, _ := g1.Opening()
	if err := rec1.Close(); err != nil {
		t.Fatal(err)
	}

	rec2, g2 := openWitnessGroup(t, dir, seed, key, open1.GroupID)
	closeWitnessGroup(t, rec2, g2)

	if report := VerifyDirectory(t.Context(), dir, keys, pins); report.ExitCode != 0 || len(report.Coverage) != 3 {
		t.Fatalf("baseline 3-group chain failed: %+v", report)
	}

	// Deleting G1's incoming transition must fail verification even though G1 is unsealed.
	g1Transition := filepath.Join(dir, "receipt-group-"+open1.GroupID+"-transition.json")
	t.Run("missing incoming transition on recovered group", func(t *testing.T) {
		replaceGroupFile(t, g1Transition, nil)
		if report := VerifyDirectory(t.Context(), dir, keys, pins); report.ExitCode == 0 {
			t.Fatalf("accepted recovered group without its incoming transition: %+v", report)
		}
	})

	// Deleting G0 completely (manifests, shards, AEL, witness) plus G1's transition
	// must fail because G1's signed opening commits to PreviousGroupID == G0.
	t.Run("deleted predecessor of recovered group", func(t *testing.T) {
		copyDir := t.TempDir()
		if err := os.CopyFS(copyDir, os.DirFS(dir)); err != nil {
			t.Fatal(err)
		}
		toRemove := []string{
			filepath.Join(copyDir, "receipt-group-"+open1.GroupID+"-transition.json"),
			filepath.Join(copyDir, "receipt-group-"+open0.GroupID+"-open.json"),
			filepath.Join(copyDir, "receipt-group-"+open0.GroupID+"-close.json"),
			filepath.Join(copyDir, evidencewitness.Filename(evidencewitness.Group, open0.GroupID)),
		}
		for _, shard := range open0.Shards {
			toRemove = append(toRemove, groupShardFile(t, copyDir, shard.SessionID))
		}
		for _, path := range toRemove {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}
		for _, entry := range g0AELDirs {
			if err := os.RemoveAll(filepath.Join(copyDir, "ael", entry.Name())); err != nil {
				t.Fatal(err)
			}
		}
		if report := VerifyDirectory(t.Context(), copyDir, keys, pins); report.ExitCode == 0 {
			t.Fatalf("accepted recovered group after deleting its predecessor group: %+v", report)
		}
	})

	// Two consecutive recovered groups (G0 crashed -> G1 crashed -> G2 closed)
	// must remain valid and preserve each group's own unsealed witness head.
	t.Run("two consecutive recovered groups stay valid", func(t *testing.T) {
		chainDir := t.TempDir()
		r0, cg0 := openWitnessGroup(t, chainDir, seed, key, "")
		o0, _ := cg0.Opening()
		if err := r0.Close(); err != nil {
			t.Fatal(err)
		}
		r1, cg1 := openWitnessGroup(t, chainDir, seed, key, o0.GroupID)
		o1, _ := cg1.Opening()
		if err := r1.Close(); err != nil {
			t.Fatal(err)
		}
		r2, cg2 := openWitnessGroup(t, chainDir, seed, key, o1.GroupID)
		closeWitnessGroup(t, r2, cg2)
		report := VerifyDirectory(t.Context(), chainDir, keys, pins)
		if report.ExitCode != 0 || len(report.Coverage) != 3 {
			t.Fatalf("two consecutive recovered groups rejected: %+v", report)
		}
	})
}

func groupShardFile(t *testing.T, dir, session string) string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dir, "evidence-"+session+"-*.jsonl"))
	if err != nil || len(paths) != 1 {
		t.Fatalf("expected one shard file: %v, %v", paths, err)
	}
	return paths[0]
}

func readGroupTestFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func replaceGroupFile(t *testing.T, path string, contents []byte) {
	t.Helper()
	original := readGroupTestFile(t, path)
	t.Cleanup(func() {
		if err := os.WriteFile(path, original, 0o600); err != nil {
			t.Error(err)
		}
	})
	if contents == nil {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	} else if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
}
