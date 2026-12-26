// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

func emitSignedEpochRun(t *testing.T, dir string, priv ed25519.PrivateKey) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	rec, err := recorder.New(recorder.Config{Enabled: true, Dir: dir, SignCheckpoints: true}, nil, priv)
	if err != nil {
		t.Fatalf("recorder.New(%s): %v", dir, err)
	}
	session, err := recorder.AcquireRunSession(rec, recorder.DefaultSessionBase)
	if err != nil {
		_ = rec.Close()
		t.Fatalf("AcquireRunSession(%s): %v", dir, err)
	}
	em := receipt.NewEmitter(receipt.EmitterConfig{
		Recorder:   rec,
		PrivKey:    priv,
		ConfigHash: strings.Repeat("a", 64),
		Principal:  "local",
		Actor:      "pipelock",
		Session:    session,
	})
	if err := em.InitError(); err != nil {
		_ = rec.Close()
		t.Fatalf("NewEmitter(%s): %v", dir, err)
	}
	if err := em.EmitSessionOpen(); err != nil {
		_ = rec.Close()
		t.Fatalf("EmitSessionOpen(%s): %v", dir, err)
	}
	if err := em.EmitSessionClose("shutdown"); err != nil {
		_ = rec.Close()
		t.Fatalf("EmitSessionClose(%s): %v", dir, err)
	}
	if err := rec.Close(); err != nil {
		t.Fatalf("rec.Close(%s): %v", dir, err)
	}
	matches, err := filepath.Glob(filepath.Join(dir, "evidence-*.jsonl"))
	if err != nil || len(matches) == 0 {
		t.Fatalf("expected evidence file in %s, got %v, %v", dir, matches, err)
	}
	return matches[0]
}

func TestVerifyReceiptAcrossEpochsAndDetectsHistoricalTamper(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyHex := hex.EncodeToString(pub)

	root := t.TempDir()
	ep1 := filepath.Join(root, recorder.EpochsDirName, "000001")
	ep2 := filepath.Join(root, recorder.EpochsDirName, "000002")

	rootFile := emitSignedEpochRun(t, root, priv)
	ep1File := emitSignedEpochRun(t, ep1, priv)
	ep2File := emitSignedEpochRun(t, ep2, priv)

	runVerify := func(extraArgs ...string) (string, error) {
		cmd := VerifyReceiptCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		args := append([]string{"--chain", root, "--key", keyHex}, extraArgs...)
		cmd.SetArgs(args)
		err := cmd.Execute()
		return out.String(), err
	}

	if out, err := runVerify(); err != nil {
		t.Fatalf("clean multi-epoch verify-receipt failed: %v\n%s", err, out)
	}
	if out, err := runVerify("--location", "epochs/000001"); err != nil {
		t.Fatalf("single epoch --location verify-receipt failed: %v\n%s", err, out)
	}

	// Tamper with each location one at a time and prove verify-receipt detects
	// damage in pre-upgrade root, sealed old epoch, and active epoch.
	for _, tc := range []struct {
		name  string
		file  string
		label string
	}{
		{name: "pre-upgrade root", file: rootFile, label: "epoch location ."},
		{name: "sealed old epoch", file: ep1File, label: "epoch location epochs/000001"},
		{name: "active epoch", file: ep2File, label: "epoch location epochs/000002"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			orig, err := os.ReadFile(tc.file)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.WriteFile(tc.file, orig, 0o600) })

			tampered := bytes.Replace(orig, []byte(`"local"`), []byte(`"evil!"`), 1)
			if bytes.Equal(tampered, orig) {
				t.Fatal("failed to mutate signed receipt payload")
			}
			if err := os.WriteFile(tc.file, tampered, 0o600); err != nil {
				t.Fatal(err)
			}
			_, err = runVerify()
			if err == nil {
				t.Fatalf("tampered %s was accepted by verify-receipt --chain", tc.name)
			}
			if !strings.Contains(err.Error(), "hash mismatch") {
				t.Fatalf("error %q did not report hash mismatch for tampered %s", err.Error(), tc.name)
			}
		})
	}
}
