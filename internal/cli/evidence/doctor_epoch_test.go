// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

func TestEvidenceDoctorDetectsTamperAcrossEpochs(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	ep1 := filepath.Join(root, recorder.EpochsDirName, "000001")
	ep2 := filepath.Join(root, recorder.EpochsDirName, "000002")
	for _, d := range []string{ep1, ep2} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}

	runDoctorChain(t, root, priv, 1)
	runDoctorChain(t, ep1, priv, 1)
	runDoctorChain(t, ep2, priv, 1)

	cleanReport, err := runEvidenceDoctor(root)
	if err != nil {
		t.Fatalf("scanEvidenceDoctor clean: %v", err)
	}
	if len(cleanReport.Findings) != 0 {
		t.Fatalf("clean multi-epoch doctor findings = %+v, want none", cleanReport.Findings)
	}

	for _, tc := range []struct {
		name string
		dir  string
	}{
		{name: "pre-upgrade root", dir: root},
		{name: "sealed old epoch", dir: ep1},
		{name: "active epoch", dir: ep2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			matches, err := filepath.Glob(filepath.Join(tc.dir, "evidence-*.jsonl"))
			if err != nil || len(matches) == 0 {
				t.Fatalf("no evidence file in %s", tc.dir)
			}
			orig, err := os.ReadFile(matches[0])
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.WriteFile(matches[0], orig, 0o600) })

			tampered := bytes.Replace(orig, []byte(`"doctor-test"`), []byte(`"tamper-test"`), 1)
			if bytes.Equal(tampered, orig) {
				t.Fatal("failed to mutate evidence line")
			}
			if err := os.WriteFile(matches[0], tampered, 0o600); err != nil {
				t.Fatal(err)
			}

			report, err := runEvidenceDoctor(root)
			if err != nil {
				t.Fatalf("scanEvidenceDoctor(%s): %v", tc.name, err)
			}
			if len(report.Findings) == 0 {
				t.Fatalf("evidence doctor missed tampered receipt in %s", tc.name)
			}
		})
	}
}

func TestEvidenceDoctorContinuityAndExpireAcrossEpochs(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	ep1 := filepath.Join(root, recorder.EpochsDirName, "000001")
	ep2 := filepath.Join(root, recorder.EpochsDirName, "000002")
	for _, d := range []string{ep1, ep2} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}

	// Sequential runs crossing root -> epochs/000001 -> epochs/000002 must form
	// one unbroken continuity lineage (3 chains, 2 linked, 0 unlinked).
	runDoctorChain(t, root, priv, 1)
	runDoctorChain(t, ep1, priv, 1)
	runDoctorChain(t, ep2, priv, 1)

	report, err := runEvidenceDoctor(root)
	if err != nil {
		t.Fatalf("runEvidenceDoctor: %v", err)
	}
	if len(report.Findings) != 0 {
		t.Fatalf("unexpected findings: %+v", report.Findings)
	}
	if len(report.Continuity) != 1 {
		t.Fatalf("continuity entries = %d, want 1 unified lineage: %+v", len(report.Continuity), report.Continuity)
	}
	c := report.Continuity[0]
	if c.Chains != 3 || c.Linked != 2 || len(c.Unlinked) != 1 {
		t.Fatalf("continuity = %d chains, %d linked, %d unlinked (%v); want 3, 2, 1 (genesis only)", c.Chains, c.Linked, len(c.Unlinked), c.Unlinked)
	}

	// Expire CLI must expire aged raw escrow sidecars in both root and epochs.
	t.Run("expire across root and epochs", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("expiry directory locking is Unix-only")
		}
		oldTime := time.Now().Add(-10 * 24 * time.Hour)
		for _, d := range []string{root, ep1} {
			sidecar := filepath.Join(d, "evidence-old-0.raw.enc")
			if err := os.WriteFile(sidecar, []byte("enc"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(sidecar, oldTime, oldTime); err != nil {
				t.Fatal(err)
			}
		}
		cmd := expireCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs([]string{"--receipt-dir", root, "--retention-days", "7"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("evidence expire failed: %v\n%s", err, out.String())
		}
		if !strings.Contains(out.String(), "expired 2 old raw escrow sidecar(s)") {
			t.Fatalf("unexpected expire output: %q", out.String())
		}
		for _, d := range []string{root, ep1} {
			if _, err := os.Stat(filepath.Join(d, "evidence-old-0.raw.enc")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("sidecar still present in %s: %v", d, err)
			}
		}
	})
}
