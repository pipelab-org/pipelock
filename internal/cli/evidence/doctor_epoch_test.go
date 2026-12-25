// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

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
