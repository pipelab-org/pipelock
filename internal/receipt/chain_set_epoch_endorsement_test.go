// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package receipt

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

func TestVerifyBaseDirsWithCrossEpochRotationEndorsement(t *testing.T) {
	pub1, priv1, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub2, priv2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	ep1 := filepath.Join(root, recorder.EpochsDirName, "000001")
	if err := os.MkdirAll(ep1, 0o750); err != nil {
		t.Fatal(err)
	}

	// Run 1 in root signed by key 1.
	rec1, err := recorder.New(recorder.Config{Enabled: true, Dir: root, SignCheckpoints: true}, nil, priv1)
	if err != nil {
		t.Fatalf("recorder.New(root): %v", err)
	}
	sess1, err := recorder.AcquireRunSession(rec1, recorder.DefaultSessionBase)
	if err != nil {
		_ = rec1.Close()
		t.Fatalf("AcquireRunSession(root): %v", err)
	}
	em1 := NewEmitter(EmitterConfig{
		Recorder:   rec1,
		PrivKey:    priv1,
		ConfigHash: strings.Repeat("a", 64),
		Principal:  "local",
		Actor:      "pipelock",
		Session:    sess1,
	})
	if err := em1.InitError(); err != nil {
		_ = rec1.Close()
		t.Fatalf("em1.InitError: %v", err)
	}
	if err := em1.EmitSessionOpen(); err != nil {
		_ = rec1.Close()
		t.Fatalf("em1.EmitSessionOpen: %v", err)
	}
	if err := em1.EmitSessionClose("shutdown"); err != nil {
		_ = rec1.Close()
		t.Fatalf("em1.EmitSessionClose: %v", err)
	}
	if err := rec1.Close(); err != nil {
		t.Fatalf("rec1.Close: %v", err)
	}

	// Run 2 in epochs/000001 signed by rotated key 2, linking back to run 1 in root.
	rec2, err := recorder.New(recorder.Config{Enabled: true, Dir: ep1, SignCheckpoints: true}, nil, priv2)
	if err != nil {
		t.Fatalf("recorder.New(ep1): %v", err)
	}
	sess2, err := recorder.AcquireRunSession(rec2, recorder.DefaultSessionBase)
	if err != nil {
		_ = rec2.Close()
		t.Fatalf("AcquireRunSession(ep1): %v", err)
	}
	em2 := NewEmitter(EmitterConfig{
		Recorder:        rec2,
		PrivKey:         priv2,
		PriorSignerKeys: []string{hex.EncodeToString(pub1)},
		ConfigHash:      strings.Repeat("a", 64),
		Principal:       "local",
		Actor:           "pipelock",
		Session:         sess2,
	})
	if err := em2.InitError(); err != nil {
		_ = rec2.Close()
		t.Fatalf("em2.InitError: %v", err)
	}
	if err := em2.EmitSessionOpen(); err != nil {
		_ = rec2.Close()
		t.Fatalf("em2.EmitSessionOpen: %v", err)
	}
	if err := em2.EmitSessionClose("shutdown"); err != nil {
		_ = rec2.Close()
		t.Fatalf("em2.EmitSessionClose: %v", err)
	}
	if err := rec2.Close(); err != nil {
		t.Fatalf("rec2.Close: %v", err)
	}

	// Build a cross-chain rotation endorsement from key 1 (root) to key 2 (ep1).
	linkPath := filepath.Join(root, ChainLinkFilePrefix+sess1+ChainLinkFileSuffix)
	linkData, err := os.ReadFile(filepath.Clean(linkPath))
	if err != nil {
		t.Fatalf("read cross-epoch link %s: %v", linkPath, err)
	}
	var link ChainLink
	if err := json.Unmarshal(linkData, &link); err != nil {
		t.Fatalf("unmarshal ChainLink: %v", err)
	}
	endorsement, err := SignRotationEndorsement(RotationEndorsement{
		SessionID:     link.PredecessorSession,
		PriorTailHash: link.PredecessorTailHash,
		PriorFinalSeq: link.PredecessorTailSeq,
		NewSignerKey:  hex.EncodeToString(pub2),
		RotatedAt:     "2026-12-25T00:00:00Z",
	}, priv1)
	if err != nil {
		t.Fatalf("SignRotationEndorsement: %v", err)
	}

	// Pin only root key 1 plus the rotation endorsement; VerifyBaseDirs must
	// re-read sess2 from ep1 (not root) and verify both chains cleanly.
	report, err := VerifyBaseDirs([]string{root, ep1}, recorder.DefaultSessionBase, BaseVerifyOptions{
		TrustedKeys:  []string{hex.EncodeToString(pub1)},
		Endorsements: []RotationEndorsement{endorsement},
	})
	if err != nil {
		t.Fatalf("VerifyBaseDirs: %v", err)
	}
	if !report.Healthy() {
		t.Fatalf("expected healthy cross-epoch endorsed report, got findings=%+v chains=%+v", report.Findings, report.Chains)
	}
	if len(report.Chains) != 2 {
		t.Fatalf("len(Chains) = %d, want 2", len(report.Chains))
	}
}

func TestContinuityBasesDirsAndDuplicateEpochDetection(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	ep1 := filepath.Join(root, recorder.EpochsDirName, "000001")
	if err := os.MkdirAll(ep1, 0o750); err != nil {
		t.Fatal(err)
	}

	emitRun := func(dir, base string) string {
		t.Helper()
		rec, err := recorder.New(recorder.Config{Enabled: true, Dir: dir, SignCheckpoints: true}, nil, priv)
		if err != nil {
			t.Fatalf("recorder.New(%s): %v", dir, err)
		}
		sess, err := recorder.AcquireRunSession(rec, base)
		if err != nil {
			_ = rec.Close()
			t.Fatalf("AcquireRunSession(%s, %s): %v", dir, base, err)
		}
		em := NewEmitter(EmitterConfig{
			Recorder:   rec,
			PrivKey:    priv,
			ConfigHash: strings.Repeat("a", 64),
			Principal:  "local",
			Actor:      "pipelock",
			Session:    sess,
		})
		if err := em.InitError(); err != nil {
			_ = rec.Close()
			t.Fatalf("InitError: %v", err)
		}
		if err := em.EmitSessionOpen(); err != nil {
			_ = rec.Close()
			t.Fatalf("EmitSessionOpen: %v", err)
		}
		if err := em.EmitSessionClose("shutdown"); err != nil {
			_ = rec.Close()
			t.Fatalf("EmitSessionClose: %v", err)
		}
		if err := rec.Close(); err != nil {
			t.Fatalf("rec.Close: %v", err)
		}
		return sess
	}

	sessRoot := emitRun(root, "proxy")
	_ = emitRun(root, "audit")
	_ = emitRun(ep1, "proxy")
	_ = emitRun(ep1, "mcp")

	// ContinuityBasesDirs returns sorted union across root and epochs.
	bases, err := ContinuityBasesDirs([]string{root, ep1})
	if err != nil {
		t.Fatalf("ContinuityBasesDirs: %v", err)
	}
	if !slices.Equal(bases, []string{"audit", "mcp", "proxy"}) {
		t.Fatalf("ContinuityBasesDirs = %v, want [audit mcp proxy]", bases)
	}

	// Duplicate chain-link file across epochs produces a FindingInvalidLink finding.
	linkName := ChainLinkFilePrefix + sessRoot + ChainLinkFileSuffix
	linkBytes, err := os.ReadFile(filepath.Clean(filepath.Join(root, linkName)))
	if err != nil {
		t.Fatalf("read root link: %v", err)
	}
	dupLinkPath := filepath.Join(ep1, linkName)
	if err := os.WriteFile(dupLinkPath, linkBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	dupLinkReport, err := VerifyBaseDirs([]string{root, ep1}, "proxy", BaseVerifyOptions{
		TrustedKeys: []string{hex.EncodeToString(pub)},
	})
	if err != nil {
		t.Fatalf("VerifyBaseDirs duplicate link: %v", err)
	}
	requireFinding(t, dupLinkReport, FindingInvalidLink, sessRoot, "duplicate link file "+linkName)
	if err := os.Remove(dupLinkPath); err != nil {
		t.Fatal(err)
	}

	// Duplicate session shard across epochs returns a listing error.
	srcShard := filepath.Join(root, "evidence-"+sessRoot+"-0.jsonl")
	shardBytes, err := os.ReadFile(filepath.Clean(srcShard))
	if err != nil {
		t.Fatalf("read root shard: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ep1, filepath.Base(srcShard)), shardBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBaseDirs([]string{root, ep1}, "proxy", BaseVerifyOptions{
		TrustedKeys: []string{hex.EncodeToString(pub)},
	}); err == nil || !strings.Contains(err.Error(), "duplicate session") {
		t.Fatalf("VerifyBaseDirs duplicate session err = %v, want duplicate session error", err)
	}
}
