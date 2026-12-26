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
