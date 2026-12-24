// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

// A run is audited from its signed close alone when the open is gone.
func TestEvidenceDoctorAuditsRunFromCloseAlone(t *testing.T) {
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
	audit := func() *evidenceDoctor {
		d := &evidenceDoctor{dir: dir, nativeRuns: make(map[string]doctorNativeClaim), nativeRead: make(map[string]nativeSight)}
		for _, entry := range entries {
			var r receipt.Receipt
			if entry.Type != "action_receipt" || json.Unmarshal(entry.RawDetail, &r) != nil {
				continue
			}
			if ctrl := r.ActionRecord.SessionControl; ctrl != nil && ctrl.Kind == receipt.SessionControlClose {
				d.noteNativeRun(session, r)
			}
		}
		d.detectNativeRunDamage()
		return d
	}
	if d := audit(); len(d.nativeRuns) != 1 || len(d.findings) != 0 || d.readIncomplete {
		t.Fatalf("intact run: runs %v findings %+v", d.nativeRuns, d.findings)
	}
	removeRunLocks(t, dir)
	stripNativeClose(t, dir)
	if d := audit(); !d.structuralDamage || len(d.findings) != 1 || d.findings[0].Kind != "native_close_missing" {
		t.Fatalf("missing native close: findings %+v", d.findings)
	}
}

func TestNativeControlRunRefusesMixedPayloads(t *testing.T) {
	t.Parallel()
	open, closing, beat := &receipt.SessionOpen{RunNonce: "a"}, &receipt.SessionClose{RunNonce: "a"}, &receipt.SessionHeartbeat{}
	for name, ctrl := range map[string]*receipt.SessionControl{
		"none":             nil,
		"open empty":       {Kind: receipt.SessionControlOpen},
		"open with close":  {Kind: receipt.SessionControlOpen, Open: open, Close: closing},
		"open with beat":   {Kind: receipt.SessionControlOpen, Open: open, Heartbeat: beat},
		"close empty":      {Kind: receipt.SessionControlClose},
		"close with open":  {Kind: receipt.SessionControlClose, Close: closing, Open: open},
		"close with beat":  {Kind: receipt.SessionControlClose, Close: closing, Heartbeat: beat},
		"unsupported kind": {Kind: receipt.SessionControlHeartbeat, Heartbeat: beat},
	} {
		if run, err := nativeControlRun(ctrl); err == nil {
			t.Errorf("%s: accepted as run %q", name, run)
		}
	}
}

// What the doctor can't read or bound is unknown. A key that differs is damage.
func TestEvidenceDoctorNativeReadVerdicts(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		posix   bool
		change  func(t *testing.T, run string)
		damaged bool
	}{
		{name: "log over the read limit", change: func(t *testing.T, run string) {
			if err := os.Truncate(filepath.Join(run, "recorders", "pipelock.jsonl"), 1<<28+1); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "native folder blocked", posix: true, change: func(t *testing.T, run string) {
			parent := filepath.Dir(run)
			if err := os.Chmod(parent, 0o600); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(parent, 0o700) }) // #nosec G302 -- the owner needs to search the directory to remove it
		}},
		{name: "published key differs", damaged: true, change: func(t *testing.T, run string) {
			keys, err := filepath.Glob(filepath.Join(run, "keys", "*.pub"))
			if err != nil || len(keys) != 1 {
				t.Fatalf("keys: %v %v", keys, err)
			}
			if err := os.WriteFile(keys[0], []byte(base64.StdEncoding.EncodeToString(make([]byte, 32))), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if tc.posix && (runtime.GOOS == "windows" || os.Geteuid() == 0) {
				t.Skip("directory search permission is not enforced here")
			}
			dir := t.TempDir()
			completeDoctorRun(t, dir)
			removeRunLocks(t, dir)
			tc.change(t, oneNativePath(t, dir))
			report, err := runEvidenceDoctor(dir)
			if err != nil || report.Damaged() != tc.damaged || report.Conclusive() != tc.damaged {
				t.Fatalf("err %v damaged %v conclusive %v %+v", err, report.Damaged(), report.Conclusive(), report.Findings)
			}
		})
	}
}

func TestNativeStreamsUnchangedSeesFilesComeAndGo(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "manifest.json")
	d := &evidenceDoctor{dir: filepath.Dir(path), nativeRead: map[string]nativeSight{path: {absent: true}}}
	if !nativeStreamsUnchanged(d.nativeRead) {
		t.Fatal("a file that is still absent counted as a change")
	}
	if err := os.WriteFile(path, []byte(strings.Repeat("x", 8)), 0o600); err != nil {
		t.Fatal(err)
	}
	if nativeStreamsUnchanged(d.nativeRead) {
		t.Fatal("a file that appeared during the audit went unnoticed")
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := recorder.EvidenceMetadataIdentity(path, info)
	if err != nil {
		t.Fatal(err)
	}
	d.nativeRead[path] = nativeSight{identity: identity}
	if !nativeStreamsUnchanged(d.nativeRead) {
		t.Fatal("an untouched file counted as a change")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if nativeStreamsUnchanged(d.nativeRead) {
		t.Fatal("a file removed during the audit went unnoticed")
	}
}

// A record that calls itself a heartbeat but carries a close must not hide the
// close, and a real heartbeat is not a run to audit.
func TestEvidenceDoctorHeartbeatCannotHideClose(t *testing.T) {
	t.Parallel()
	beat := &receipt.SessionHeartbeat{}
	for _, tc := range []struct {
		name    string
		mutate  func(*receipt.SessionControl)
		damaged bool
	}{
		{name: "close under heartbeat kind", damaged: true, mutate: func(c *receipt.SessionControl) { c.Kind = receipt.SessionControlHeartbeat }},
		{name: "close beside a heartbeat", damaged: true, mutate: func(c *receipt.SessionControl) {
			c.Kind, c.Heartbeat = receipt.SessionControlHeartbeat, beat
		}},
		{name: "unknown kind", damaged: true, mutate: func(c *receipt.SessionControl) { c.Kind = "other" }},
		{name: "real heartbeat", mutate: func(c *receipt.SessionControl) {
			c.Kind, c.Heartbeat, c.Close = receipt.SessionControlHeartbeat, beat, nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			priv := doctorKey(t)
			session := doctorRunWithKey(t, dir, priv)
			resignClose(t, dir, priv, func(r *receipt.Receipt) { tc.mutate(r.ActionRecord.SessionControl) })
			d := &evidenceDoctor{dir: dir, nativeRuns: make(map[string]doctorNativeClaim), nativeRead: make(map[string]nativeSight)}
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
				if entry.Type == "action_receipt" && json.Unmarshal(entry.RawDetail, &r) == nil {
					d.noteNativeRun(session, r)
				}
			}
			if d.structuralDamage != tc.damaged || (len(d.findings) != 0) != tc.damaged {
				t.Fatalf("damaged %v findings %+v", d.structuralDamage, d.findings)
			}
			if tc.damaged && d.findings[0].Kind != "session_control_invalid" {
				t.Fatalf("finding %+v", d.findings[0])
			}
		})
	}
}
