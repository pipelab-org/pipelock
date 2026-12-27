// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

func TestDoctorReadLimitIsInconclusive(t *testing.T) {
	dir := t.TempDir()
	writeActualDoctorReceipt(t, dir)
	var name string
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if strings.HasSuffix(file.Name(), ".jsonl") {
			name = file.Name()
			break
		}
	}
	if name == "" {
		t.Fatal("producer wrote no shard")
	}
	path := filepath.Join(dir, name)
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(raw, bytes.Repeat([]byte("\n"), int(recorder.MaxEvidenceReadFileBytes))...), 0o600); err != nil {
		t.Fatal(err)
	}
	// Blank lines are accepted by the producer format and preserve every signed record.
	if _, err := recorder.ReadHistoryEntries(path); err != nil {
		t.Fatalf("authoritative positive control: %v", err)
	}
	report, err := runEvidenceDoctor(dir)
	if err != nil {
		t.Fatal(err)
	}
	if report.Damaged() || report.Conclusive() {
		t.Fatalf("valid oversized evidence should be inconclusive: %+v", report)
	}
	var out bytes.Buffer
	cmd := Cmd()
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	metric := filepath.Join(t.TempDir(), "health.prom")
	cmd.SetArgs([]string{"doctor", dir, "--prometheus-textfile", metric})
	if err := cmd.Execute(); err == nil || cliutil.ExitCodeOf(err) != cliutil.ExitGeneral || strings.Contains(err.Error(), "structural damage") {
		t.Fatalf("incomplete exit: %v", err)
	}
	data, err := os.ReadFile(filepath.Clean(metric))
	if err != nil || !strings.Contains(string(data), "pipelock_evidence_corpus_integrity_ok 0") {
		t.Fatalf("incomplete health metric: %s, %v", data, err)
	}
	if !strings.Contains(out.String(), "inconclusive") || strings.Contains(out.String(), "doctor: damaged") {
		t.Fatalf("verdict: %s", out.String())
	}
}

func TestDoctorIncompleteReadDoesNotInventChainDamage(t *testing.T) {
	for _, truncated := range []bool{false, true} {
		d := evidenceDoctor{readIncomplete: !truncated, scanTruncated: truncated}
		d.detectChainDamage("partial", []doctorChainRef{
			{Seq: 2, Hash: "second", PrevHash: "unread first"},
			{Seq: 4, Hash: "fourth", PrevHash: "unread third"},
		}, true)
		if d.structuralDamage || len(d.findings) != 0 {
			t.Fatalf("partial observation invented missing history: %+v", d.findings)
		}
		// A mismatch between two observed adjacent records is still real damage.
		d.detectChainDamage("observed", []doctorChainRef{
			{Seq: 2, Hash: "second"}, {Seq: 3, PrevHash: "wrong second"},
		}, true)
		if !d.structuralDamage {
			t.Fatal("incomplete read hid observed adjacent mismatch")
		}
	}
}

func TestDoctorSuppressedDamageRetainsVerdict(t *testing.T) {
	d := evidenceDoctor{readIncomplete: true}
	for range maxEvidenceDoctorFindings {
		d.addFinding("file_read_limit", "budget")
	}
	d.addFinding("prev_hash_mismatch", "observed damage")
	report := evidenceDoctorReport{Findings: d.findings, StructuralDamage: d.structuralDamage, ReadIncomplete: d.readIncomplete}
	if !report.Damaged() || report.Conclusive() {
		t.Fatalf("suppressed damage lost or partial scan certified: %+v", report)
	}
	var out bytes.Buffer
	cmd := Cmd()
	cmd.SetOut(&out)
	printEvidenceDoctorReport(cmd, report)
	if !strings.Contains(out.String(), "doctor: inconclusive") || strings.Contains(out.String(), "doctor: damaged") {
		t.Fatalf("partial audit claimed a conclusive headline: %s", out.String())
	}
}

func TestDoctorEntryLimitIsInconclusive(t *testing.T) {
	dir := t.TempDir()
	rec, err := recorder.New(recorder.Config{Enabled: true, Dir: dir, MaxEntriesPerFile: recorder.MaxEvidenceReadEntries + 2}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for range recorder.MaxEvidenceReadEntries + 1 {
		if err := rec.Record(recorder.Entry{SessionID: "doctorentries", Type: "decision", Summary: "observed", Transport: "fetch"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}
	count := 0
	if err := recorder.WalkSessionHistory(dir, "doctorentries", func(recorder.Entry) error { count++; return nil }); err != nil || count < recorder.MaxEvidenceReadEntries+1 {
		t.Fatalf("producer positive control: count=%d err=%v", count, err)
	}
	report, err := runEvidenceDoctor(dir)
	if err != nil {
		t.Fatal(err)
	}
	if report.Damaged() || report.Conclusive() || !hasDoctorFinding(report, "file_read_limit") {
		t.Fatalf("entry display budget became corruption: %+v", report)
	}
}

func TestDoctorChangedInventoryDiscardsVerdict(t *testing.T) {
	for _, initial := range []string{"healthy", "damaged", "damaged past detail limit", "empty"} {
		t.Run(initial, func(t *testing.T) {
			dir := t.TempDir()
			if initial == "healthy" {
				writeActualDoctorReceipt(t, dir)
			}
			if initial == "damaged" {
				if err := os.WriteFile(filepath.Join(dir, "evidence-proxy-0.jsonl"), []byte("not-json\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if initial == "damaged past detail limit" {
				for i := range maxEvidenceDoctorFindings + 5 {
					name := fmt.Sprintf("evidence-proxy-%d.jsonl", i)
					if err := os.WriteFile(filepath.Join(dir, name), []byte("not-json\n"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			location, err := recorder.ResolveEvidenceLocation(dir, "")
			if err != nil {
				t.Fatal(err)
			}
			d := evidenceDoctor{dir: dir, location: location, sidecarFiles: make(map[string]struct{}), receiptRefs: make(map[string][]doctorChainRef), escrowRefs: make(map[string][]doctorEntryRef)}
			d.scanSnapshot(func() {
				d.scanFiles()
				if strings.HasPrefix(initial, "damaged") && !d.structuralDamage {
					t.Fatal("stable malformed positive control")
				}
				if initial == "damaged past detail limit" && len(d.omitted) == 0 {
					t.Fatal("positive control did not populate omitted findings")
				}
				if !strings.HasPrefix(initial, "damaged") && (d.structuralDamage || d.readIncomplete) {
					t.Fatalf("producer control: %+v", d)
				}
				if err := os.WriteFile(filepath.Join(dir, "evidence-changing-0.jsonl"), []byte("changed\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			})
			report := evidenceDoctorReport{Dir: dir, FilesRead: d.filesRead, Findings: d.findings, Omitted: d.omitted, StructuralDamage: d.structuralDamage, ReadIncomplete: d.readIncomplete}
			if report.Damaged() || report.Conclusive() {
				t.Fatalf("changing evidence supported a verdict: %+v", report)
			}
			if len(report.Omitted) != 0 {
				t.Fatalf("changing evidence kept omitted counts: %+v", report.Omitted)
			}
			var out bytes.Buffer
			cmd := Cmd()
			cmd.SetOut(&out)
			printEvidenceDoctorReport(cmd, report)
			if !strings.Contains(out.String(), "doctor: inconclusive") {
				t.Fatalf("verdict output: %s", out.String())
			}
			if !strings.Contains(out.String(), "summary: 1 finding(s) across 1 kind(s)") || strings.Contains(out.String(), "output_truncated:") {
				t.Fatalf("changing evidence leaked omitted findings into summary:\n%s", out.String())
			}
		})
	}
}

func TestDoctorCorpusSnapshotIncludesDiscoveryAndContinuity(t *testing.T) {
	for _, change := range []string{"namespace", "link", "unrelated"} {
		t.Run(change, func(t *testing.T) {
			dir := t.TempDir()
			writeActualDoctorReceipt(t, dir)
			control, err := runEvidenceDoctor(dir)
			if err != nil || !control.Conclusive() || control.Damaged() {
				t.Fatalf("producer control: %+v, %v", control, err)
			}
			report, err := runEvidenceDoctorSnapshot(dir, func() {
				switch change {
				case "namespace":
					nested := filepath.Join(dir, "another")
					if err := os.Mkdir(nested, 0o750); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(nested, "evidence-new-0.jsonl"), []byte("bad\n"), 0o600); err != nil {
						t.Fatal(err)
					}
				case "link":
					if err := os.WriteFile(filepath.Join(dir, "chain-link-proxy.json"), []byte("bad\n"), 0o600); err != nil {
						t.Fatal(err)
					}
				case "unrelated":
					if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("other\n"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			if report.Damaged() || report.Conclusive() != (change == "unrelated") {
				t.Fatalf("changed corpus supported a verdict: %+v", report)
			}
		})
	}
}

func TestDoctorIncludesRootLinksBesideNestedEvidence(t *testing.T) {
	dir := t.TempDir()
	nested := filepath.Join(dir, "writer")
	if err := os.Mkdir(nested, 0o750); err != nil {
		t.Fatal(err)
	}
	writeActualDoctorReceipt(t, nested)
	control, err := runEvidenceDoctor(dir)
	if err != nil || !control.Conclusive() || control.Damaged() {
		t.Fatalf("producer control: %+v %v", control, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "chain-link-proxy.json"), []byte("not-json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := runEvidenceDoctor(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Damaged() {
		t.Fatalf("root continuity artifact ignored: %+v", report)
	}
}

// A live recorder appends to its active shard while the doctor runs. That
// growth must not void the audit; any other change still must.
func TestDoctorInventoryAcceptsOnlyActiveShardGrowth(t *testing.T) {
	appendTo := func(t *testing.T, path string) {
		t.Helper()
		f, err := os.OpenFile(filepath.Clean(path), os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString("{}\n"); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, dir string)
		stable bool
	}{
		{"active shard grows", func(t *testing.T, dir string) { appendTo(t, filepath.Join(dir, "evidence-proxy-5.jsonl")) }, true},
		{"older shard grows", func(t *testing.T, dir string) { appendTo(t, filepath.Join(dir, "evidence-proxy-0.jsonl")) }, false},
		{"active shard truncated", func(t *testing.T, dir string) {
			if err := os.Truncate(filepath.Join(dir, "evidence-proxy-5.jsonl"), 1); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"active shard replaced", func(t *testing.T, dir string) {
			path := filepath.Join(dir, "evidence-proxy-5.jsonl")
			if err := os.WriteFile(path+".tmp", []byte("{}\n{}\n{}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(path+".tmp", path); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"active shard rewritten in place then grown", func(t *testing.T, dir string) {
			path := filepath.Join(dir, "evidence-proxy-5.jsonl")
			f, err := os.OpenFile(filepath.Clean(path), os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.WriteAt([]byte("["), 0); err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			appendTo(t, path)
		}, false},
		{"new shard", func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, "evidence-proxy-9.jsonl"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, name := range []string{"evidence-proxy-0.jsonl", "evidence-proxy-5.jsonl"} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte("{}\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			locations := []recorder.EvidenceLocation{{Root: dir, Dir: dir}}
			before, err := doctorCorpusInventory(locations)
			if err != nil {
				t.Fatal(err)
			}
			tc.change(t, dir)
			after, err := doctorCorpusInventory(locations)
			if err != nil {
				t.Fatal(err)
			}
			if got := before.stableWith(after); got != tc.stable {
				t.Fatalf("stableWith=%t, want %t", got, tc.stable)
			}
		})
	}
}

func TestDoctorLiveRecorderGrowthStaysConclusive(t *testing.T) {
	dir := t.TempDir()
	writeActualDoctorReceipt(t, dir)
	report, err := runEvidenceDoctorSnapshot(dir, func() {
		f, err := os.OpenFile(filepath.Clean(filepath.Join(dir, "evidence-proxy-0.jsonl")), os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString("\n"); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	})
	if err != nil || !report.Conclusive() || report.Damaged() || report.ReadIncomplete {
		t.Fatalf("active-shard growth voided the audit: %+v, %v", report, err)
	}
}

// The append proof is bounded by the doctor's per-file read limit. An active
// shard past it gets no growth allowance, so the hash never reads unbounded.
func TestDoctorInventoryOversizedActiveShardGetsNoGrowthAllowance(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "evidence-proxy-0.jsonl")
	if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, recorder.MaxEvidenceReadFileBytes+1); err != nil {
		t.Fatal(err)
	}
	locations := []recorder.EvidenceLocation{{Root: dir, Dir: dir}}
	before, err := doctorCorpusInventory(locations)
	if err != nil {
		t.Fatal(err)
	}
	if before[fmt.Sprintf("%q %q", "", "evidence-proxy-0.jsonl")].prefix != nil {
		t.Fatal("oversized active shard was hashed for a growth allowance")
	}
	if err := os.Truncate(path, recorder.MaxEvidenceReadFileBytes+2); err != nil {
		t.Fatal(err)
	}
	after, err := doctorCorpusInventory(locations)
	if err != nil {
		t.Fatal(err)
	}
	if before.stableWith(after) {
		t.Fatal("growth of an oversized active shard was accepted as stable")
	}
}

// A shard truncated after the inventory sized it but before the append proof
// hashed it must get no growth allowance, so a later shrink is a change.
func TestDoctorInventoryTruncationBeforeHashGetsNoGrowthAllowance(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "evidence-proxy-0.jsonl")
	if err := os.WriteFile(path, []byte("{}\n{}\n{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, 3); err != nil {
		t.Fatal(err)
	}
	sum, n, err := hashEvidencePrefix(path, recorder.MaxEvidenceReadFileBytes+1)
	if err != nil {
		t.Fatal(err)
	}
	key := fmt.Sprintf("%q %q", "", "evidence-proxy-0.jsonl")
	before := doctorInventory{key: {info: info, identity: "x", mode: info.Mode(), size: info.Size(), mtime: 1, session: "proxy", jsonl: true, path: path, prefix: sum, prefixLen: n}}
	after, err := doctorCorpusInventory([]recorder.EvidenceLocation{{Root: dir, Dir: dir}})
	if err != nil {
		t.Fatal(err)
	}
	if before.stableWith(after) {
		t.Fatal("a shard truncated before its prefix was hashed was accepted as stable")
	}
}
