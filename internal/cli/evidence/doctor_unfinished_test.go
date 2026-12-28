// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

// A killed run leaves no close. The doctor must say so without calling it
// damage, because a run that is still going looks the same.
func TestEvidenceDoctorListsRunsWithNoRecordedEnd(t *testing.T) {
	dir, priv := t.TempDir(), doctorKey(t)
	doctor := func() (string, error) {
		var out bytes.Buffer
		cmd := Cmd()
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs([]string{"doctor", dir})
		err := cmd.Execute()
		return out.String(), err
	}

	rec, err := recorder.New(recorder.Config{Enabled: true, Dir: dir, CheckpointInterval: 1000}, nil, priv)
	if err != nil {
		t.Fatal(err)
	}
	finished, err := recorder.AcquireRunSession(rec, recorder.DefaultSessionBase)
	if err != nil {
		t.Fatal(err)
	}
	emitter := receipt.NewEmitter(receipt.EmitterConfig{Recorder: rec, PrivKey: priv, Principal: "doctor-test", Actor: "doctor-test", Session: finished})
	if err := errors.Join(emitter.EmitSessionOpen(), emitter.EmitSessionClose("done"), rec.Close()); err != nil {
		t.Fatal(err)
	}
	if out, err := doctor(); err != nil || strings.Contains(out, "no recorded end") {
		t.Fatalf("a finished run: err = %v\n%s", err, out)
	}

	killed := runDoctorChain(t, dir, priv, 1)
	out, err := doctor()
	if err != nil || !strings.Contains(out, "evidence doctor: healthy") {
		t.Fatalf("a run with no close is not damage: err = %v\n%s", err, out)
	}
	if !strings.Contains(out, "runs with no recorded end: 1\n  "+killed+"\n") || strings.Contains(out, "  "+finished+"\n  note") {
		t.Fatalf("want only %s listed:\n%s", killed, out)
	}

	report := evidenceDoctorReport{Runs: map[string]bool{}}
	for i := range maxDoctorUnfinishedShown + 3 {
		report.Runs[fmt.Sprintf("run-%02d", i)] = false
	}
	var long bytes.Buffer
	printDoctorUnfinished(&long, report.Unfinished())
	if got := long.String(); !strings.Contains(got, "  and 3 more\n") || strings.Contains(got, "run-10") {
		t.Fatalf("long list:\n%s", got)
	}
}
