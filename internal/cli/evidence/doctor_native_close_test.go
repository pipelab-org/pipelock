// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

func TestEvidenceDoctorReportsMissingNativeClose(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	priv := doctorKey(t)
	rec, err := recorder.New(recorder.Config{Enabled: true, Dir: dir, CheckpointInterval: 1000}, nil, priv)
	if err != nil {
		t.Fatal(err)
	}
	session, err := recorder.AcquireRunSession(rec, recorder.DefaultSessionBase)
	if err != nil {
		t.Fatal(err)
	}
	emitter := receipt.NewEmitter(receipt.EmitterConfig{
		Recorder: rec, PrivKey: priv, Principal: "doctor-test", Actor: "doctor-test", Session: session,
	})
	if err := emitter.EmitSessionOpen(); err != nil {
		t.Fatal(err)
	}
	if err := emitter.EmitSessionClose("doctor native close"); err != nil {
		t.Fatal(err)
	}
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}

	closed, err := runEvidenceDoctor(dir)
	if err != nil {
		t.Fatal(err)
	}
	if hasDoctorFinding(closed, "native_close_missing") {
		t.Fatalf("complete native close reported missing: %+v", closed.Findings)
	}

	matches, err := filepath.Glob(filepath.Join(dir, "ael", "*", "recorders", "pipelock.jsonl"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("native stream: %v %v", matches, err)
	}
	raw, err := os.ReadFile(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.SplitAfter(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n"))
	if len(lines) < 2 {
		t.Fatalf("native lines = %d", len(lines))
	}
	if err := os.WriteFile(matches[0], bytes.Join(lines[:len(lines)-1], nil), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := runEvidenceDoctor(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !hasDoctorFinding(report, "native_close_missing") {
		t.Fatalf("missing native close was not reported: %+v", report.Findings)
	}
}
