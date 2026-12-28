// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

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
	if !strings.Contains(out, "runs with no recorded end: 1\n  started 2") || !strings.Contains(out, ": "+killed+"\n  note: such a run") {
		t.Fatalf("want only %s listed:\n%s", killed, out)
	}
}

// Old killed runs never go away, so the newest must be listed first. Its name
// sorts last here, because run names are random.
func TestEvidenceDoctorListsNewestUnfinishedRunFirst(t *testing.T) {
	now := time.Now()
	report := evidenceDoctorReport{Runs: map[string]doctorRun{"done": {opened: now, closed: true}}}
	for i := range maxDoctorUnfinishedShown + 3 {
		report.Runs[fmt.Sprintf("run-%02d", i)] = doctorRun{opened: now.Add(time.Duration(i) * time.Minute)}
	}
	var out bytes.Buffer
	printDoctorUnfinished(&out, report)
	lines := strings.Split(out.String(), "\n")
	if !strings.HasSuffix(lines[1], ": run-12") || !strings.Contains(out.String(), "  and 3 older\n") || strings.Contains(out.String(), "run-02") || strings.Contains(out.String(), "done") {
		t.Fatalf("want the newest run first and the oldest left out:\n%s", out.String())
	}
}

// A close in a file that was not read must not be reported as missing.
func TestEvidenceDoctorSaysWhenAnEndMayBeUnread(t *testing.T) {
	report := evidenceDoctorReport{Runs: map[string]doctorRun{"split-run": {opened: time.Now()}}, ReadIncomplete: true}
	var out bytes.Buffer
	printDoctorUnfinished(&out, report)
	if !strings.Contains(out.String(), "may have ended normally") || strings.Contains(out.String(), "such a run is still going") {
		t.Fatalf("an incomplete read needs its own note:\n%s", out.String())
	}
}
