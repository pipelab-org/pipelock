// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
	if strings.Contains(out.String(), "some evidence was not read") {
		t.Fatalf("inconclusive scans without unread JSONL (such as receipt groups or continuity errors) should not claim unread files:\n%s", out.String())
	}
}

// Printed start times include an explicit UTC offset so local times stay
// unambiguous across DST changes and next to UTC timestamps in findings.
func TestEvidenceDoctorUnfinishedStartTimeIncludesOffset(t *testing.T) {
	opened := time.Date(2026, 11, 1, 5, 30, 0, 0, time.UTC)
	report := evidenceDoctorReport{Runs: map[string]doctorRun{"dst-run": {opened: opened}}}
	var out bytes.Buffer
	printDoctorUnfinished(&out, report)
	want := "  started " + opened.Local().Format("2006-01-02 15:04:05 -0700") + ": dst-run\n"
	if !strings.Contains(out.String(), want) {
		t.Fatalf("want %q in:\n%s", want, out.String())
	}
}

// On a damaged-but-conclusive scan (for example, a malformed closing shard
// skipped by scanJSONL), the note must warn that damage may have hidden a close.
func TestEvidenceDoctorDamagedNoteWarnsCloseMayBeLost(t *testing.T) {
	report := evidenceDoctorReport{
		Runs:             map[string]doctorRun{"split-run": {opened: time.Now()}},
		StructuralDamage: true,
	}
	var out bytes.Buffer
	printDoctorUnfinished(&out, report)
	if !strings.Contains(out.String(), "damage") || !strings.Contains(out.String(), "may have ended normally") {
		t.Fatalf("a damaged report must warn that damage may have hidden a close:\n%s", out.String())
	}
}

// Valid RFC 3339 timestamps before Go's zero time (year 0000) must be kept and
// ordered accurately rather than clamped to 0001-01-01.
func TestEvidenceDoctorKeepsPreZeroOpeningTimestamp(t *testing.T) {
	early := time.Date(0, 6, 15, 12, 0, 0, 0, time.UTC)
	late := time.Date(0, 8, 20, 12, 0, 0, 0, time.UTC)
	d := evidenceDoctor{runs: make(map[string]doctorRun)}
	d.noteRunEnd("older-y0", receipt.ActionRecord{
		Timestamp:      early,
		SessionControl: &receipt.SessionControl{Kind: receipt.SessionControlOpen},
	})
	d.noteRunEnd("newer-y0", receipt.ActionRecord{
		Timestamp:      late,
		SessionControl: &receipt.SessionControl{Kind: receipt.SessionControlOpen},
	})
	if got := d.runs["older-y0"].opened; !got.Equal(early) {
		t.Fatalf("noteRunEnd older-y0 opened = %v, want %v", got, early)
	}
	if got := d.runs["newer-y0"].opened; !got.Equal(late) {
		t.Fatalf("noteRunEnd newer-y0 opened = %v, want %v", got, late)
	}
	var report evidenceDoctorReport
	report.addRuns(d.runs)
	// Merging a close-only record from another location must not replace a
	// year-0000 opening with zero time.
	report.addRuns(map[string]doctorRun{"older-y0": {closed: true}, "close-only": {closed: true}})
	if got := report.Runs["older-y0"].opened; !got.Equal(early) {
		t.Fatalf("older-y0 opened = %v, want %v", got, early)
	}
	if got := report.Runs["newer-y0"].opened; !got.Equal(late) {
		t.Fatalf("newer-y0 opened = %v, want %v", got, late)
	}
	if open := report.Unfinished(); len(open) != 1 || open[0] != "newer-y0" {
		t.Fatalf("unfinished = %v, want [newer-y0]", open)
	}
}

// When the files change during the scan, nothing read from them is reported.
func TestEvidenceDoctorDropsRunsReadFromChangingFiles(t *testing.T) {
	dir := t.TempDir()
	runDoctorChain(t, dir, doctorKey(t), 1)
	location, err := recorder.ResolveEvidenceLocation(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, changed := range []bool{false, true} {
		d := evidenceDoctor{
			dir: dir, location: location, sidecarFiles: make(map[string]struct{}), nativeRuns: make(map[string]doctorNativeClaim),
			receiptRefs: make(map[string][]doctorChainRef), escrowRefs: make(map[string][]doctorEntryRef), runs: make(map[string]doctorRun),
		}
		d.scanSnapshot(func() {
			d.scanFiles()
			if changed {
				if err := os.WriteFile(filepath.Join(dir, "evidence-changing-0.jsonl"), []byte("changed\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
		})
		if want := map[bool]int{false: 1, true: 0}[changed]; len(d.runs) != want {
			t.Fatalf("changed = %v: runs = %v, want %d", changed, d.runs, want)
		}
	}
}

// One session can span locations, and they are not read in the order written.
func TestEvidenceDoctorJoinsARunAcrossLocations(t *testing.T) {
	early := time.Now()
	late := early.Add(time.Hour)
	parts := []map[string]doctorRun{
		{"ended": {closed: true}, "reopened": {opened: late}},
		{"ended": {opened: early}, "reopened": {opened: early}},
	}
	for _, order := range [][]int{{0, 1}, {1, 0}} {
		report := evidenceDoctorReport{Runs: make(map[string]doctorRun)}
		for _, i := range order {
			report.addRuns(parts[i])
		}
		if open := report.Unfinished(); len(open) != 1 || open[0] != "reopened" || !report.Runs["reopened"].opened.Equal(late) {
			t.Fatalf("order %v: unfinished = %v, runs = %v", order, open, report.Runs)
		}
	}
}
