// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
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
	last := lines[len(lines)-1]
	altered := bytes.Clone(raw)
	altered[len(lines[0])/2] ^= 1
	for _, tc := range []struct {
		name, want string
		content    []byte
		conclusive bool
	}{
		{"torn close", "native_close_missing", append(bytes.Join(lines[:len(lines)-1], nil), last[:len(last)/2]...), true},
		{"altered record", "native_run_invalid", altered, true},
	} {
		if err := os.WriteFile(matches[0], tc.content, 0o600); err != nil {
			t.Fatal(err)
		}
		report, err := runEvidenceDoctor(dir)
		if err != nil || !hasDoctorFinding(report, tc.want) || !report.Damaged() || report.Conclusive() != tc.conclusive {
			t.Fatalf("%s: %v %+v", tc.name, err, report.Findings)
		}
	}
	runDir := filepath.Dir(filepath.Dir(matches[0]))
	if err := os.RemoveAll(filepath.Join(runDir, "recorders")); err != nil {
		t.Fatal(err)
	}
	report, err = runEvidenceDoctor(dir)
	if err != nil || !hasDoctorFinding(report, "native_run_invalid") || !report.Damaged() {
		t.Fatalf("emptied native run: %v %+v", err, report.Findings)
	}
	if err := os.RemoveAll(runDir); err != nil {
		t.Fatal(err)
	}
	report, err = runEvidenceDoctor(dir)
	if err != nil || !hasDoctorFinding(report, "native_run_absent") || report.Damaged() {
		t.Fatalf("run without native evidence: %v %+v", err, report.Findings)
	}
}

// A stopped run with no native close is damage only when the writer lock can be
// probed, or is absent. An unreadable lock leaves liveness unknown.
func TestEvidenceDoctorUnprobeableWriterLock(t *testing.T) {
	t.Parallel()
	// The socket path has to fit in sockaddr_un, and t.TempDir includes the test name.
	dir, err := os.MkdirTemp("/tmp", "pl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	lock := stoppedRunWithoutNativeClose(t, dir)

	t.Run("unprobeable lock is inconclusive", func(t *testing.T) {
		// A symlink in the evidence root is refused while discovering locations,
		// before the writer probe. A socket is a regular directory entry whose
		// no-follow open fails for every user, including root.
		if err := os.Remove(lock); err != nil {
			t.Fatal(err)
		}
		ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", lock)
		if err != nil {
			if runtime.GOOS == "windows" {
				t.Skip("unix socket lock is not available here")
			}
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		defer func() { _ = ln.Close() }()
		report, err := runEvidenceDoctor(dir)
		if err != nil || report.Damaged() || report.Conclusive() || hasDoctorFinding(report, "native_close_missing") {
			t.Fatalf("unprobeable writer: err %v damaged %v conclusive %v %+v", err, report.Damaged(), report.Conclusive(), report.Findings)
		}
		if !hasDoctorFinding(report, "file_read_unavailable") {
			t.Fatalf("unprobeable writer was not left inconclusive: %+v", report.Findings)
		}
	})

	t.Run("missing lock is native close damage", func(t *testing.T) {
		if err := os.Remove(lock); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		report, err := runEvidenceDoctor(dir)
		if err != nil || !hasDoctorFinding(report, "native_close_missing") || !report.Damaged() || !report.Conclusive() {
			t.Fatalf("missing lock: err %v damaged %v conclusive %v %+v", err, report.Damaged(), report.Conclusive(), report.Findings)
		}
	})
}

func stoppedRunWithoutNativeClose(t *testing.T, dir string) (lock string) {
	t.Helper()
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
	if err := errors.Join(emitter.EmitSessionOpen(), emitter.EmitSessionClose("doctor native close"), rec.Close()); err != nil {
		t.Fatal(err)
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
	lock = filepath.Join(dir, recorder.RunWriterLockPrefix+session+recorder.RunWriterLockSuffix)
	if _, err := os.Lstat(lock); err != nil {
		t.Fatal(err)
	}
	return lock
}

// The receipt close is stored before the native close, so a run whose writer is
// still alive is neither damaged nor healthy yet.
func TestEvidenceDoctorNativeCloseStillBeingWritten(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	priv := doctorKey(t)
	rec, err := recorder.New(recorder.Config{Enabled: true, Dir: dir, CheckpointInterval: 1000}, nil, priv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close() })
	session, err := recorder.AcquireRunSession(rec, recorder.DefaultSessionBase)
	if err != nil {
		t.Fatal(err)
	}
	emitter := receipt.NewEmitter(receipt.EmitterConfig{
		Recorder: rec, PrivKey: priv, Principal: "doctor-test", Actor: "doctor-test", Session: session,
	})
	if err := errors.Join(emitter.EmitSessionOpen(), emitter.EmitSessionClose("still closing")); err != nil {
		t.Fatal(err)
	}
	matches, err := filepath.Glob(filepath.Join(dir, "ael", "*", "recorders", "pipelock.jsonl"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("native stream: %v %v", matches, err)
	}
	raw, err := os.ReadFile(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	cut := bytes.LastIndexByte(bytes.TrimSuffix(raw, []byte("\n")), '\n') + 1
	if err := os.WriteFile(matches[0], raw[:cut], 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := runEvidenceDoctor(dir)
	if err != nil || report.Damaged() || report.Conclusive() {
		t.Fatalf("live run: err %v damaged %v conclusive %v %+v", err, report.Damaged(), report.Conclusive(), report.Findings)
	}
}

// A run that opened after another run had native evidence should have its own,
// so a missing directory there is not reported as healthy.
func TestEvidenceDoctorNativeDirectoryMissingAfterEarlierRun(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	priv := doctorKey(t)
	closedRun := func() string {
		t.Helper()
		before, err := filepath.Glob(filepath.Join(dir, "ael", "*"))
		if err != nil {
			t.Fatal(err)
		}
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
		if err := errors.Join(emitter.EmitSessionOpen(), emitter.EmitSessionClose("done"), rec.Close()); err != nil {
			t.Fatal(err)
		}
		after, err := filepath.Glob(filepath.Join(dir, "ael", "*"))
		if err != nil {
			t.Fatal(err)
		}
		for _, run := range after {
			if !slices.Contains(before, run) {
				return run
			}
		}
		t.Fatal("run has no native evidence directory")
		return ""
	}
	first, second := closedRun(), closedRun()
	move := func(from, to string) {
		t.Helper()
		if err := os.Rename(from, to); err != nil {
			t.Fatal(err)
		}
	}
	aside := filepath.Join(t.TempDir(), "run")

	move(second, aside)
	report, err := runEvidenceDoctor(dir)
	if err != nil || report.Conclusive() || report.Damaged() {
		t.Fatalf("later run without native evidence: %v conclusive %v damaged %v %+v", err, report.Conclusive(), report.Damaged(), report.Findings)
	}
	move(aside, second)

	move(first, aside)
	report, err = runEvidenceDoctor(dir)
	if err != nil || !hasDoctorFinding(report, "native_run_absent") || !report.Conclusive() || report.Damaged() {
		t.Fatalf("older run without native evidence: %v %+v", err, report.Findings)
	}
}

// A crashed run has native evidence and no receipt close. That directory still
// starts native evidence, so a later closed run whose directory was removed is
// not a run from before native evidence existed.
func TestEvidenceDoctorMissingDirectoryAfterUnclosedNativeRun(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	priv := doctorKey(t)
	run := func(closeReceipt bool) string {
		t.Helper()
		before, err := filepath.Glob(filepath.Join(dir, "ael", "*"))
		if err != nil {
			t.Fatal(err)
		}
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
		err = emitter.EmitSessionOpen()
		if closeReceipt {
			err = errors.Join(err, emitter.EmitSessionClose("done"))
		}
		if err = errors.Join(err, rec.Close()); err != nil {
			t.Fatal(err)
		}
		after, err := filepath.Glob(filepath.Join(dir, "ael", "*"))
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range after {
			if !slices.Contains(before, path) {
				return path
			}
		}
		t.Fatal("run has no native evidence directory")
		return ""
	}
	run(false)
	second := run(true)
	if err := os.RemoveAll(second); err != nil {
		t.Fatal(err)
	}
	report, err := runEvidenceDoctor(dir)
	if err != nil || report.Conclusive() || report.Damaged() || hasDoctorFinding(report, "native_run_absent") {
		t.Fatalf("later closed run removed after an unclosed native run: err %v conclusive %v damaged %v %+v", err, report.Conclusive(), report.Damaged(), report.Findings)
	}
}
