// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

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
	removeRunLocks(t, dir)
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

// A close whose run nonce no longer matches its signature must not choose
// which native log is checked. Rebuilt recorder hashes keep the outer chain intact.
func TestEvidenceDoctorInconsistentSessionClose(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	session := completeDoctorRun(t, dir)
	chainSeq := alterCloseRunNonce(t, dir)
	report, err := runEvidenceDoctor(dir)
	if err != nil || !report.Damaged() || !report.Conclusive() || !hasDoctorFinding(report, "session_control_invalid") {
		t.Fatalf("inconsistent close: err %v damaged %v conclusive %v %+v", err, report.Damaged(), report.Conclusive(), report.Findings)
	}
	want := fmt.Sprintf("session %s chain_seq %d", session, chainSeq)
	for _, finding := range report.Findings {
		if finding.Kind == "session_control_invalid" && strings.Contains(finding.Message, want) {
			return
		}
	}
	t.Fatalf("finding did not name %s: %+v", want, report.Findings)
}

// A directory the doctor cannot search is an incomplete read, not damage.
func TestEvidenceDoctorUnsearchableNativeRun(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("directory search permission is not enforced here")
	}
	if os.Geteuid() == 0 {
		t.Skip("root can search a directory without the execute bit")
	}
	dir := t.TempDir()
	completeDoctorRun(t, dir)
	matches, err := filepath.Glob(filepath.Join(dir, "ael", "*", "recorders", "pipelock.jsonl"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("native stream: %v %v", matches, err)
	}
	runDir := filepath.Dir(filepath.Dir(matches[0]))
	info, err := os.Lstat(runDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(runDir, info.Mode().Perm()&^0o111); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(runDir, info.Mode().Perm()) })
	report, err := runEvidenceDoctor(dir)
	if err != nil || report.Damaged() || report.Conclusive() || hasDoctorFinding(report, "native_run_invalid") {
		t.Fatalf("unsearchable run: err %v damaged %v conclusive %v %+v", err, report.Damaged(), report.Conclusive(), report.Findings)
	}
}

func completeDoctorRun(t *testing.T, dir string) string {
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
	return session
}

func alterCloseRunNonce(t *testing.T, dir string) uint64 {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(dir, "evidence-*.jsonl"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("evidence files: %v %v", matches, err)
	}
	entries, err := recorder.ReadEntries(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	found := -1
	var chainSeq uint64
	for i := range entries {
		if entries[i].Type != "action_receipt" {
			continue
		}
		var parsed receipt.Receipt
		if err := json.Unmarshal(entries[i].RawDetail, &parsed); err != nil {
			t.Fatal(err)
		}
		ctrl := parsed.ActionRecord.SessionControl
		if ctrl == nil || ctrl.Kind != receipt.SessionControlClose || ctrl.Close == nil {
			continue
		}
		old := ctrl.Close.RunNonce
		if len(old) < 2 {
			t.Fatalf("close run nonce %q", old)
		}
		replaced := []byte(old)
		if replaced[0] == 'a' {
			replaced[0] = 'b'
		} else {
			replaced[0] = 'a'
		}
		from := []byte(`"run_nonce":"` + old + `"`)
		to := []byte(`"run_nonce":"` + string(replaced) + `"`)
		raw := bytes.ReplaceAll(entries[i].RawDetail, from, to)
		if bytes.Equal(raw, entries[i].RawDetail) {
			t.Fatalf("close run nonce was not rewritten: %s", entries[i].RawDetail)
		}
		entries[i].RawDetail = raw
		chainSeq = parsed.ActionRecord.ChainSeq
		found = i
		break
	}
	if found < 0 {
		t.Fatal("no session close receipt")
	}
	for j := found; j < len(entries); j++ {
		if j > 0 {
			entries[j].PrevHash = entries[j-1].Hash
		}
		entries[j].Hash = recorder.ComputeHash(entries[j])
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	for _, entry := range entries {
		entry.Detail = json.RawMessage(append([]byte(nil), entry.RawDetail...))
		if err := enc.Encode(entry); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.HasSuffix(buf.Bytes(), []byte("\n")) {
		t.Fatal("rewritten evidence is not newline-terminated")
	}
	if err := os.WriteFile(matches[0], buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return chainSeq
}

// A stopped run with no native close is damage only when the writer lock can be
// probed, or is absent. An unreadable lock leaves liveness unknown.
func TestEvidenceDoctorUnprobeableWriterLock(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("unix socket lock is not available here")
	}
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

// A run ID that is not one an emitter writes must not become a path, where it
// could pass for a run recorded before native evidence.
func TestEvidenceDoctorRefusesInvalidRunID(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	session := completeDoctorRun(t, dir)
	matches, err := filepath.Glob(filepath.Join(dir, "evidence-*.jsonl"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("evidence files: %v %v", matches, err)
	}
	entries, err := recorder.ReadEntries(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, entry := range entries {
		var r receipt.Receipt
		if entry.Type != "action_receipt" || json.Unmarshal(entry.RawDetail, &r) != nil || r.ActionRecord.SessionControl == nil {
			continue
		}
		for _, run := range []string{"../../gone", ".", "\x1b[2J", strings.Repeat("A", 32)} {
			altered := r.ActionRecord
			altered.RunNonce = run // only the form is wrong, not the match
			control := *altered.SessionControl
			switch {
			case control.Open != nil:
				open := *control.Open
				open.RunNonce = run
				control.Open = &open
			case control.Close != nil:
				closing := *control.Close
				closing.RunNonce = run
				control.Close = &closing
			default:
				continue
			}
			altered.SessionControl = &control
			signed, err := receipt.Sign(altered, doctorKey(t))
			if err != nil {
				t.Fatal(err)
			}
			d := &evidenceDoctor{dir: dir, nativeRuns: make(map[string]doctorNativeClaim), nativeRead: make(map[string]nativeSight)}
			d.noteNativeRun(session, signed)
			d.detectNativeRunDamage()
			if !d.structuralDamage || len(d.nativeRuns) != 0 || len(d.findings) != 1 || d.findings[0].Kind != "session_control_invalid" {
				t.Fatalf("%s run %q: damaged %v runs %v findings %+v", control.Kind, run, d.structuralDamage, d.nativeRuns, d.findings)
			}
			checked++
		}
	}
	if checked != 8 {
		t.Fatalf("checked %d altered records, want 8", checked)
	}
}

// A native log that verifies has its signed close, so a held or unprobeable
// writer lock doesn't cast doubt on it. The lock file outlives a clean run, and
// Windows can't probe it, so doubting it there would fail every healthy run.
func TestEvidenceDoctorCompleteNativeLogNeedsNoWriterProof(t *testing.T) {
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
	if err := errors.Join(emitter.EmitSessionOpen(), emitter.EmitSessionClose("held")); err != nil {
		t.Fatal(err)
	}
	report, err := runEvidenceDoctor(dir)
	if err != nil || report.Damaged() || !report.Conclusive() {
		t.Fatalf("complete log, held writer: err %v damaged %v conclusive %v %+v", err, report.Damaged(), report.Conclusive(), report.Findings)
	}
}

// A running proxy appends to its own native log during the audit. That run is
// not finished, so the audit of the others stays conclusive.
func TestEvidenceDoctorStaysConclusiveWhileProxyRuns(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	completeDoctorRun(t, dir)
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
	if err := emitter.EmitSessionOpen(); err != nil {
		t.Fatal(err)
	}
	report, err := runEvidenceDoctorSnapshot(dir, func() {
		if err := emitter.EmitHeartbeat(); err != nil {
			t.Fatal(err)
		}
	})
	if err != nil || report.Damaged() || !report.Conclusive() {
		t.Fatalf("live proxy: err %v damaged %v conclusive %v %+v", err, report.Damaged(), report.Conclusive(), report.Findings)
	}
}

// An in-place rewrite that keeps the inode, mode, size and mtime used to pass
// the metadata comparison. The change time still moves, so the audit is not
// conclusive.
func TestEvidenceDoctorSameSizeNativeRewriteWithRestoredMtimeIsInconclusive(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	completeDoctorRun(t, dir)
	report, err := runEvidenceDoctorSnapshot(dir, func() {
		rewriteSameLengthRestoredMtime(t, oneNativePath(t, dir, "recorders", "pipelock.jsonl"))
	})
	if err != nil || report.Conclusive() || report.Damaged() {
		t.Fatalf("rewritten native log: err %v conclusive %v damaged %v %+v", err, report.Conclusive(), report.Damaged(), report.Findings)
	}
}

// VerifyRun also trusts the manifest, the published key and the directories
// that contain them. A change to any of those after the read must not stay
// healthy, including a same-length rewrite with the mtime put back.
func TestEvidenceDoctorNativeLayoutChangedAfterReadIsInconclusive(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		mutate func(t *testing.T, dir string)
	}{
		{name: "manifest", mutate: func(t *testing.T, dir string) {
			rewriteSameLengthRestoredMtime(t, oneNativePath(t, dir, "manifest.json"))
		}},
		{name: "published key", mutate: func(t *testing.T, dir string) {
			rewriteSameLengthRestoredMtime(t, oneNativePath(t, dir, "keys", "*.pub"))
		}},
		{name: "keys directory", mutate: func(t *testing.T, dir string) {
			path := oneNativePath(t, dir, "keys")
			info, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			before, err := recorder.EvidenceMetadataIdentity(path, info)
			if err != nil {
				t.Fatal(err)
			}
			// Windows keeps only a read-only bit, so change the time there.
			change := func() error { return os.Chmod(path, info.Mode().Perm()^0o007) }
			if runtime.GOOS == "windows" {
				change = func() error { return os.Chtimes(path, time.Time{}, info.ModTime().Add(time.Hour)) }
			}
			if err := change(); err != nil {
				t.Fatal(err)
			}
			afterInfo, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			after, err := recorder.EvidenceMetadataIdentity(path, afterInfo)
			if err != nil || after == before || !os.SameFile(info, afterInfo) {
				t.Fatalf("directory identity did not change: %v before %s after %s", err, before, after)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			completeDoctorRun(t, dir)
			report, err := runEvidenceDoctorSnapshot(dir, func() {
				tc.mutate(t, dir)
			})
			if err != nil || report.Conclusive() || report.Damaged() {
				t.Fatalf("%s: err %v conclusive %v damaged %v %+v", tc.name, err, report.Conclusive(), report.Damaged(), report.Findings)
			}
		})
	}
}

// A stat or identity error other than absence has to leave the result
// inconclusive. Skipping it let a later successful verify read healthy with
// nothing recorded to compare.
func TestEvidenceDoctorNativeStatErrorIsNotHealthy(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("directory search permission is not enforced here")
	}
	if os.Geteuid() == 0 {
		t.Skip("root can search a directory without the execute bit")
	}
	dir := t.TempDir()
	completeDoctorRun(t, dir)
	run := oneNativePath(t, dir)
	info, err := os.Lstat(run)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(run, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(run, info.Mode().Perm()) })
	runs, err := os.ReadDir(filepath.Join(dir, "ael"))
	if err != nil || len(runs) != 1 {
		t.Fatalf("runs: %v %v", runs, err)
	}
	matches, err := filepath.Glob(filepath.Join(dir, "evidence-*.jsonl"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("evidence files: %v %v", matches, err)
	}
	entries, err := recorder.ReadEntries(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	var signer string
	for _, entry := range entries {
		if entry.Type != "action_receipt" {
			continue
		}
		var parsed receipt.Receipt
		if json.Unmarshal(entry.RawDetail, &parsed) != nil || parsed.SignerKey == "" {
			continue
		}
		signer = parsed.SignerKey
		break
	}
	if signer == "" {
		t.Fatal("no signer")
	}
	d := &evidenceDoctor{dir: dir, nativeRead: make(map[string]nativeSight)}
	d.rememberNativeConsumed(runs[0].Name(), signer)
	report := evidenceDoctorReport{ReadIncomplete: d.readIncomplete, StructuralDamage: d.structuralDamage, Findings: d.findings}
	if d.readIncomplete != true || report.Conclusive() || report.Damaged() {
		t.Fatalf("stat error: incomplete %v conclusive %v damaged %v %+v", d.readIncomplete, report.Conclusive(), report.Damaged(), d.findings)
	}
}

// The first receipt to name a run binds it. An attacker's receipt sorted
// ahead of the real session must not leave that run healthy.
func TestEvidenceDoctorAttackerFirstBindingIsNotHealthy(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	completeDoctorRun(t, dir)
	matches, err := filepath.Glob(filepath.Join(dir, "evidence-*.jsonl"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("evidence files: %v %v", matches, err)
	}
	entries, err := recorder.ReadEntries(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	var open recorder.Entry
	found := false
	for _, entry := range entries {
		if entry.Type != "action_receipt" {
			continue
		}
		var parsed receipt.Receipt
		if err := json.Unmarshal(entry.RawDetail, &parsed); err != nil {
			t.Fatal(err)
		}
		ctrl := parsed.ActionRecord.SessionControl
		if ctrl == nil || ctrl.Kind != receipt.SessionControlOpen || ctrl.Open == nil {
			continue
		}
		signed, err := receipt.Sign(parsed.ActionRecord, doctorKey(t))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := receipt.Marshal(signed)
		if err != nil {
			t.Fatal(err)
		}
		open = entry
		open.RawDetail = raw
		open.SessionID = "0"
		open.Sequence = 0
		open.PrevHash = recorder.GenesisHash
		found = true
		break
	}
	if !found {
		t.Fatal("no session open receipt")
	}
	rewriteDoctorEntries(t, filepath.Join(dir, "evidence-0-0.jsonl"), []recorder.Entry{open}, 0)
	report, err := runEvidenceDoctor(dir)
	if err != nil || !report.Damaged() || !report.Conclusive() || !hasDoctorFinding(report, "session_control_invalid") {
		t.Fatalf("attacker first: err %v damaged %v conclusive %v %+v", err, report.Damaged(), report.Conclusive(), report.Findings)
	}
}

func oneNativePath(t *testing.T, dir string, rel ...string) string {
	t.Helper()
	pattern := filepath.Join(append([]string{dir, "ael", "*"}, rel...)...)
	matches, err := filepath.Glob(pattern)
	if err != nil || len(matches) != 1 {
		t.Fatalf("native path %s: %v %v", pattern, matches, err)
	}
	return matches[0]
}

func rewriteSameLengthRestoredMtime(t *testing.T, path string) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	before, err := recorder.EvidenceMetadataIdentity(path, info)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil || len(raw) == 0 {
		t.Fatalf("read %s: %v len %d", path, err, len(raw))
	}
	raw[len(raw)/2] ^= 0x01
	if err := os.WriteFile(path, raw, info.Mode().Perm()); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	afterInfo, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	after, err := recorder.EvidenceMetadataIdentity(path, afterInfo)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(info, afterInfo) || info.Mode() != afterInfo.Mode() || info.Size() != afterInfo.Size() || !info.ModTime().Equal(afterInfo.ModTime()) {
		t.Fatalf("rewrite changed the metadata the old comparison used: mode %v/%v size %d/%d mtime %v/%v", info.Mode(), afterInfo.Mode(), info.Size(), afterInfo.Size(), info.ModTime(), afterInfo.ModTime())
	}
	if after == before {
		t.Fatal("rewrite left the metadata identity unchanged, so the doctor cannot see it")
	}
}

// Bytes appended to a native log after it verified must not stay a conclusive
// healthy result.
func TestEvidenceDoctorNativeLogChangedAfterReadIsInconclusive(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	completeDoctorRun(t, dir)
	control, err := runEvidenceDoctor(dir)
	if err != nil || control.Damaged() || !control.Conclusive() {
		t.Fatalf("control: err %v damaged %v conclusive %v %+v", err, control.Damaged(), control.Conclusive(), control.Findings)
	}
	report, err := runEvidenceDoctorSnapshot(dir, func() {
		matches, globErr := filepath.Glob(filepath.Join(dir, "ael", "*", "recorders", "pipelock.jsonl"))
		if globErr != nil || len(matches) != 1 {
			t.Fatalf("native stream: %v %v", matches, globErr)
		}
		f, openErr := os.OpenFile(matches[0], os.O_WRONLY|os.O_APPEND, 0)
		if openErr != nil {
			t.Fatal(openErr)
		}
		if _, writeErr := f.Write([]byte("x")); writeErr != nil {
			_ = f.Close()
			t.Fatal(writeErr)
		}
		if closeErr := f.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
	})
	if err != nil || report.Conclusive() || report.Damaged() {
		t.Fatalf("changed native log: err %v conclusive %v damaged %v %+v", err, report.Conclusive(), report.Damaged(), report.Findings)
	}
}

// An open or close that verifies but does not name an emitter run id must be
// damage. Skipping it leaves a missing native close unexamined and healthy.
func TestEvidenceDoctorOddSessionCloseCannotHideMissingNativeLog(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		mutate func(*receipt.Receipt)
	}{
		{name: "empty run id", mutate: func(r *receipt.Receipt) {
			r.ActionRecord.RunNonce = ""
			r.ActionRecord.SessionControl.Close.RunNonce = ""
		}},
		{name: "kind and payload disagree", mutate: func(r *receipt.Receipt) {
			ctrl := r.ActionRecord.SessionControl
			r.ActionRecord.SessionControl = &receipt.SessionControl{Kind: receipt.SessionControlOpen, Close: ctrl.Close}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			priv := doctorKey(t)
			session := doctorRunWithKey(t, dir, priv)
			stripNativeClose(t, dir)
			resignClose(t, dir, priv, tc.mutate)
			report, err := runEvidenceDoctor(dir)
			if err != nil || !report.Damaged() || !report.Conclusive() || !hasDoctorFinding(report, "session_control_invalid") {
				t.Fatalf("odd close: err %v damaged %v conclusive %v %+v", err, report.Damaged(), report.Conclusive(), report.Findings)
			}
			out, cmdErr := runDoctorCmd(t, dir)
			if cmdErr == nil || !strings.Contains(out, "evidence doctor: damaged") || strings.Contains(out, "evidence doctor: healthy") {
				t.Fatalf("odd close exit session %s: %v\n%s", session, cmdErr, out)
			}
			if !strings.Contains(out, "runs with no recorded end: 1\n  "+session+"\n") {
				t.Fatalf("an invalid close should leave %s unfinished:\n%s", session, out)
			}
		})
	}
}

// A second session claiming the same run must not move the writer probe onto
// a lock that does not exist. That made a live writer's missing close damage.
func TestEvidenceDoctorSecondSessionClaimDoesNotCondemnLiveRun(t *testing.T) {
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
	if err := errors.Join(emitter.EmitSessionOpen(), emitter.EmitSessionClose("live")); err != nil {
		t.Fatal(err)
	}
	stripNativeClose(t, dir)
	copyOpenAsOtherSession(t, dir)
	report, err := runEvidenceDoctor(dir)
	if err != nil || report.Conclusive() || hasDoctorFinding(report, "native_close_missing") || !hasDoctorFinding(report, "session_control_invalid") {
		t.Fatalf("second session: err %v conclusive %v %+v", err, report.Conclusive(), report.Findings)
	}
}

func doctorRunWithKey(t *testing.T, dir string, priv ed25519.PrivateKey) string {
	t.Helper()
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
	return session
}

func stripNativeClose(t *testing.T, dir string) {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(dir, "ael", "*", "recorders", "pipelock.jsonl"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("native stream: %v %v", matches, err)
	}
	stripNativeStreamClose(t, matches[0])
}

func stripNativeStreamClose(t *testing.T, path string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.SplitAfter(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n"))
	if len(lines) < 2 {
		t.Fatalf("native lines = %d", len(lines))
	}
	if err := os.WriteFile(path, bytes.Join(lines[:len(lines)-1], nil), 0o600); err != nil {
		t.Fatal(err)
	}
}

func resignClose(t *testing.T, dir string, priv ed25519.PrivateKey, mutate func(*receipt.Receipt)) {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(dir, "evidence-*.jsonl"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("evidence files: %v %v", matches, err)
	}
	entries, err := recorder.ReadEntries(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	found := -1
	for i := range entries {
		if entries[i].Type != "action_receipt" {
			continue
		}
		var parsed receipt.Receipt
		if err := json.Unmarshal(entries[i].RawDetail, &parsed); err != nil {
			t.Fatal(err)
		}
		ctrl := parsed.ActionRecord.SessionControl
		if ctrl == nil || ctrl.Kind != receipt.SessionControlClose || ctrl.Close == nil {
			continue
		}
		mutate(&parsed)
		signed, err := receipt.Sign(parsed.ActionRecord, priv)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := receipt.Marshal(signed)
		if err != nil {
			t.Fatal(err)
		}
		entries[i].RawDetail = raw
		found = i
		break
	}
	if found < 0 {
		t.Fatal("no session close receipt")
	}
	rewriteDoctorEntries(t, matches[0], entries, found)
}

func copyOpenAsOtherSession(t *testing.T, dir string) {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(dir, "evidence-*.jsonl"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("evidence files: %v %v", matches, err)
	}
	entries, err := recorder.ReadEntries(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	var open recorder.Entry
	found := false
	for _, entry := range entries {
		if entry.Type != "action_receipt" {
			continue
		}
		var parsed receipt.Receipt
		if err := json.Unmarshal(entry.RawDetail, &parsed); err != nil {
			t.Fatal(err)
		}
		ctrl := parsed.ActionRecord.SessionControl
		if ctrl == nil || ctrl.Kind != receipt.SessionControlOpen || ctrl.Open == nil {
			continue
		}
		open = entry
		found = true
		break
	}
	if !found {
		t.Fatal("no session open receipt")
	}
	open.SessionID = "zzz"
	open.Sequence = 0
	open.PrevHash = recorder.GenesisHash
	rewriteDoctorEntries(t, filepath.Join(dir, "evidence-zzz-0.jsonl"), []recorder.Entry{open}, 0)
}

func rewriteDoctorEntries(t *testing.T, path string, entries []recorder.Entry, from int) {
	t.Helper()
	for j := from; j < len(entries); j++ {
		if j > 0 {
			entries[j].PrevHash = entries[j-1].Hash
		}
		entries[j].Hash = recorder.ComputeHash(entries[j])
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	for _, entry := range entries {
		entry.Detail = json.RawMessage(append([]byte(nil), entry.RawDetail...))
		if err := enc.Encode(entry); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestEvidenceDoctorReportIsTerminalSafe(t *testing.T) {
	t.Parallel()
	const hostile = "run\x1b]0;owned\x07\u202e"
	cmd := &cobra.Command{}
	var out bytes.Buffer
	cmd.SetOut(&out)
	printEvidenceDoctorReport(cmd, evidenceDoctorReport{
		Findings: []evidenceDoctorFinding{{Kind: "native_run_invalid", Message: hostile}},
		Continuity: []doctorContinuity{
			{Dir: hostile, Err: hostile},
			{Dir: hostile, Base: hostile, Unlinked: []string{hostile}, Discontinuities: []string{hostile}},
		},
	})
	if strings.ContainsAny(out.String(), "\x1b\x07\u202e") {
		t.Fatalf("report can control the terminal: %q", out.String())
	}
	if !strings.Contains(out.String(), "native_run_invalid: run") {
		t.Fatalf("report lost the finding: %q", out.String())
	}
}

// A close with no surviving open can't show the run is older than native
// evidence, so its missing directory is unknown, not a healthy old run.
func TestEvidenceDoctorUndatedRunWithoutNativeEvidence(t *testing.T) {
	t.Parallel()
	const run = "0123456789abcdef0123456789abcdef"
	d := &evidenceDoctor{
		dir:        t.TempDir(),
		nativeRuns: map[string]doctorNativeClaim{run: {signer: strings.Repeat("ab", 32), session: "proxy", closed: true}},
		nativeRead: make(map[string]nativeSight),
	}
	d.detectNativeRunDamage()
	if !d.readIncomplete || d.structuralDamage || len(d.findings) != 1 || d.findings[0].Kind != "file_read_unavailable" {
		t.Fatalf("undated run: incomplete %v damaged %v %+v", d.readIncomplete, d.structuralDamage, d.findings)
	}
}

// removeRunLocks drops the lock files of stopped runs. A missing lock proves the
// writer is gone on every platform; Windows can't probe one that is present.
func removeRunLocks(t *testing.T, dir string) {
	t.Helper()
	locks, err := filepath.Glob(filepath.Join(dir, recorder.RunWriterLockPrefix+"*"+recorder.RunWriterLockSuffix))
	if err != nil || len(locks) == 0 {
		t.Fatalf("run locks: %v %v", locks, err)
	}
	for _, lock := range locks {
		if err := os.Remove(lock); err != nil {
			t.Fatal(err)
		}
	}
}

// A run ID in the right form that differs between the record and its payload
// must not choose which run is audited.
func TestEvidenceDoctorRefusesMismatchedRunID(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	session := completeDoctorRun(t, dir)
	matches, err := filepath.Glob(filepath.Join(dir, "evidence-*.jsonl"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("evidence files: %v %v", matches, err)
	}
	entries, err := recorder.ReadEntries(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		var r receipt.Receipt
		if entry.Type != "action_receipt" || json.Unmarshal(entry.RawDetail, &r) != nil || r.ActionRecord.SessionControl == nil {
			continue
		}
		r.ActionRecord.RunNonce = "0123456789abcdef0123456789abcdef"
		signed, err := receipt.Sign(r.ActionRecord, doctorKey(t))
		if err != nil {
			t.Fatal(err)
		}
		d := &evidenceDoctor{dir: dir, nativeRuns: make(map[string]doctorNativeClaim), nativeRead: make(map[string]nativeSight)}
		d.noteNativeRun(session, signed)
		if !d.structuralDamage || len(d.nativeRuns) != 0 {
			t.Fatalf("mismatched run ID accepted: runs %v findings %+v", d.nativeRuns, d.findings)
		}
		return
	}
	t.Fatal("no session control receipt")
}

func TestEvidenceDoctorBusyCorpus(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	key := doctorKey(t)
	// A closed run adds three directories under ael and also contributes
	// locks, links and native files to the format probe's entry count.
	const runs = 86
	for range runs {
		doctorRunWithKey(t, dir, key)
	}
	check := func() (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := Cmd()
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs([]string{"doctor", dir})
		err := cmd.Execute()
		return out.String(), err
	}
	if out, err := check(); err != nil || !strings.Contains(out, fmt.Sprintf("%d JSONL file(s) read", runs)) {
		t.Fatalf("busy corpus: %v %s", err, out)
	}
	removeRunLocks(t, dir)
	streams, err := filepath.Glob(filepath.Join(dir, "ael", "*", "recorders", "pipelock.jsonl"))
	if err != nil || len(streams) != runs {
		t.Fatalf("native streams: %d, %v", len(streams), err)
	}
	stripNativeStreamClose(t, streams[runs-1])
	writeDoctorEntries(t, dir, "evidence-proxy-0.jsonl", doctorEntryPlan{
		{session: "proxy", seq: 0, prev: recorder.GenesisHash},
		{session: "proxy", seq: 2},
	})
	if out, err := check(); err == nil || !strings.Contains(out, "evidence doctor: damaged") ||
		!strings.Contains(out, "\n- native_close_missing: session ") ||
		!strings.Contains(out, "\n- chain_gap: recorder session=proxy missing seq 1 before seq 2") {
		t.Fatalf("busy damaged corpus: %v %s", err, out)
	}
}

// Native checks run last, so a folder with many receipt-chain findings must
// not use up the detail limit before a missing native close is reported.
func TestEvidenceDoctorReportsBothMissingKindsPastDetailLimit(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	doctorRunWithKey(t, dir, doctorKey(t))
	removeRunLocks(t, dir)
	stripNativeClose(t, dir)
	const gaps = maxEvidenceDoctorFindings + 5
	for i := range gaps {
		session := fmt.Sprintf("gap%d", i)
		writeDoctorEntries(t, dir, "evidence-"+session+"-0.jsonl", doctorEntryPlan{
			{session: session, seq: 0, prev: recorder.GenesisHash},
			{session: session, seq: 2},
		})
	}
	var out bytes.Buffer
	cmd := Cmd()
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"doctor", dir})
	if err := cmd.Execute(); err == nil {
		t.Fatalf("damaged folder exited zero: %s", out.String())
	}
	for _, want := range []string{
		fmt.Sprintf("  chain_gap: %d\n", gaps),
		"  native_close_missing: 1\n",
		"- native_close_missing: session ",
		"output_truncated: ",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	if details := strings.Count(out.String(), "\n- chain_gap: "); details < 1 || details > maxEvidenceDoctorFindings {
		t.Errorf("chain_gap details = %d, want 1 to %d", details, maxEvidenceDoctorFindings)
	}
}
