// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/contract/egress"
	"github.com/luckyPipewrench/pipelock/internal/contract/egresswriter"
	"github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/egressreport"
	"github.com/luckyPipewrench/pipelock/internal/proxy"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/testreceipt"
)

func runEgressCommand(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := Cmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs(append([]string{"egress"}, args...))
	err := cmd.Execute()
	return out.String(), err
}

func egressTestSigner(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return "inline=" + hex.EncodeToString(pub)
}

func TestEgressCommandAbsentAndInvalidEvidence(t *testing.T) {
	signer := egressTestSigner(t)
	empty := t.TempDir()
	out, err := runEgressCommand(t, "--receipt-dir", empty, "--trusted-signer", signer)
	if err == nil || !strings.Contains(out, "NO EVIDENCE") || strings.Contains(out, "NO FINDINGS") {
		t.Fatalf("absent evidence: err=%v\n%s", err, out)
	}

	bad := t.TempDir()
	reports := filepath.Join(bad, egresswriter.ReportDirName)
	if err := os.MkdirAll(reports, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(reports, "x-"+egresswriter.ReportFileSuffix), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = runEgressCommand(t, "--receipt-dir", bad, "--trusted-signer", signer, "--json")
	if err == nil {
		t.Fatal("invalid evidence exited successfully")
	}
	var report egressreport.Report
	if json.Unmarshal([]byte(out), &report) != nil || report.Status != egressreport.StatusInvalid || report.Runs.Invalid != 1 {
		t.Fatalf("invalid evidence: %s", out)
	}
	if report.RunList != nil || report.Details != nil {
		t.Fatal("run IDs or rules shown without --details")
	}
}

func TestEgressDetailsDoNotPrintInvalidReportFilename(t *testing.T) {
	const marker = "synthetic-secret-marker"
	for _, args := range [][]string{
		{"--details"}, {"--details", "--json"}, {"--json"}, {},
	} {
		t.Run(strings.Join(args, "_"), func(t *testing.T) {
			dir := t.TempDir()
			signer := writeClosedEgressRun(t, dir)
			path := filepath.Join(dir, egresswriter.ReportDirName, marker+"-"+egresswriter.ReportFileSuffix)
			if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
			out, err := runEgressCommand(t, append([]string{"--receipt-dir", dir, "--trusted-signer", signer}, args...)...)
			if err == nil || strings.Contains(out, marker) {
				t.Fatalf("err=%v report exposed invalid report filename:\n%s", err, out)
			}
		})
	}
}

// Records signed by someone else are evidence this key can't vouch for, so a
// script must not see success. Ordinary unverified runs still exit zero.
func TestEgressExitCodes(t *testing.T) {
	for _, tc := range []struct {
		status, reason string
		fails          bool
	}{
		{egressreport.StatusCheckedNoFindings, "", false},
		{egressreport.StatusFindings, "", false},
		{egressreport.StatusUnverified, egresswriter.ReasonRunOpen, false},
		{egressreport.StatusUnverified, egressreport.ReasonUntrustedSigner, true},
		{egressreport.StatusInvalid, egressreport.ReasonVerifyFailed, true},
		{egressreport.StatusNoEvidence, "", true},
	} {
		r := &egressreport.Report{Status: tc.status, Runs: egressreport.RunCounts{Reasons: map[string]int{}}}
		if tc.reason != "" {
			r.Runs.Reasons[tc.reason] = 1
		}
		if err := egressVerdict(r); (err != nil) != tc.fails {
			t.Errorf("%s %s: %v", tc.status, tc.reason, err)
		}
	}
}

// A v3 stream in a subdirectory must not sit beside a legacy run that exits 0.
// The refusal walk gives up past its entry cap, and that cap must not by
// itself reject a legacy directory.
func TestEgressCommandRefusesNestedV3AndReadsPastRefusalCap(t *testing.T) {
	dir := t.TempDir()
	lock := recorder.RunWriterLockPrefix + egresswriter.SessionHTTPProxy + ".run." + strings.Repeat("ab", 16) + recorder.RunWriterLockSuffix
	if err := os.WriteFile(filepath.Join(dir, lock), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(dir, "nested-v3")
	if err := os.Mkdir(sub, 0o750); err != nil {
		t.Fatal(err)
	}
	testreceipt.V3(t, sub, false)
	out, err := runEgressCommand(t, "--receipt-dir", dir, "--trusted-signer", egressTestSigner(t))
	testreceipt.RequiresV3Refusal(t, err, "evidence egress", "the egress report")
	if out != "" {
		t.Fatalf("refused command wrote a report:\n%s", out)
	}

	// The same holds under the closing reports, however busy the recorder is.
	if err := os.MkdirAll(filepath.Join(dir, egresswriter.ReportDirName), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(sub, filepath.Join(dir, egresswriter.ReportDirName, egresswriter.RecorderDirName)); err != nil {
		t.Fatal(err)
	}
	const runs = 16*recorder.MaxEvidenceReadDirectoryEntries + 1
	writeEgressLocks(t, dir, runs)
	_, err = runEgressCommand(t, "--receipt-dir", dir, "--trusted-signer", egressTestSigner(t))
	testreceipt.RequiresV3Refusal(t, err, "evidence egress", "the egress report")

	wide := t.TempDir()
	writeEgressLocks(t, wide, runs)
	out, err = runEgressCommand(t, "--receipt-dir", wide, "--trusted-signer", egressTestSigner(t), "--json")
	var report egressreport.Report
	if err != nil || json.Unmarshal([]byte(out), &report) != nil || report.Runs.Total != runs || report.Status != egressreport.StatusUnverified {
		t.Fatalf("over refusal cap: err=%v runs=%d status=%q", err, report.Runs.Total, report.Status)
	}
}

// Pipelock adds one directory under ael for every session. A busy recorder must
// be checked in full without a warning on every report.
func TestEgressCommandChecksEverySessionDirectory(t *testing.T) {
	dir := t.TempDir()
	writeEgressLocks(t, dir, 1)
	var last string
	for i := range recorder.MaxEvidenceReadDirectoryEntries + 1 {
		last = filepath.Join(dir, aelDirName, fmt.Sprintf("%032x", i), "recorders")
		if err := os.MkdirAll(last, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	opts := egressOptions{receiptDir: dir, trustedSigners: []string{egressTestSigner(t)}}
	var warnings bytes.Buffer
	if err := runEgress(io.Discard, &warnings, opts); err != nil || warnings.Len() != 0 {
		t.Fatalf("err=%v warnings=%q", err, warnings.String())
	}
	testreceipt.V3(t, last, false)
	testreceipt.RequiresV3Refusal(t, runEgress(io.Discard, &warnings, opts), "evidence egress", "the egress report")
}

func writeEgressLocks(t *testing.T, dir string, count int) {
	t.Helper()
	for i := range count {
		name := fmt.Sprintf("%s%s.run.%032x%s", recorder.RunWriterLockPrefix, egresswriter.SessionHTTPProxy, i, recorder.RunWriterLockSuffix)
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// A v3 stream file directly in ael must still be refused when the session
// index is past the tree walk's entry cap. The cap used to return before it
// looked at any name, and files are not walked one by one.
func TestEgressCommandRefusesV3FileInBusySessionIndex(t *testing.T) {
	dir := t.TempDir()
	writeEgressLocks(t, dir, 1)
	ael := filepath.Join(dir, aelDirName)
	if err := os.MkdirAll(ael, 0o750); err != nil {
		t.Fatal(err)
	}
	for i := range 16*recorder.MaxEvidenceReadDirectoryEntries + 1 {
		if err := os.WriteFile(filepath.Join(ael, fmt.Sprintf("pad-%06d", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	testreceipt.V3(t, ael, false)
	out, err := runEgressCommand(t, "--receipt-dir", dir, "--trusted-signer", egressTestSigner(t))
	testreceipt.RequiresV3Refusal(t, err, "evidence egress", "the egress report")
	if out != "" {
		t.Fatalf("refused command wrote a report:\n%s", out)
	}
}

// ael is Pipelock's own session index. A stray file of that name is harmless. A
// link could lead anywhere, so it is neither followed nor taken as clean.
func TestEgressCommandUnusualSessionIndex(t *testing.T) {
	for _, tc := range []struct{ kind, status string }{
		{"file", egressreport.StatusCheckedNoFindings},
		{"symlink", egressreport.StatusUnverified},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			dir := t.TempDir()
			signer := writeClosedEgressRun(t, dir)
			index := filepath.Join(dir, aelDirName)
			if tc.kind == "file" {
				if err := os.WriteFile(index, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			} else {
				outside := t.TempDir()
				testreceipt.V3(t, outside, false)
				if err := os.Symlink(outside, index); err != nil {
					t.Skipf("symlinks unavailable: %v", err)
				}
			}
			out, err := runEgressCommand(t, "--receipt-dir", dir, "--trusted-signer", signer, "--json")
			var report egressreport.Report
			if err != nil || json.Unmarshal([]byte(out), &report) != nil || report.Status != tc.status {
				t.Fatalf("err=%v status=%q want %q", err, report.Status, tc.status)
			}
		})
	}
}

// A file in ael that looks like evidence but can't be read is unchecked.
func TestEgressCommandUnreadableSessionIndexFile(t *testing.T) {
	dir := t.TempDir()
	signer := writeClosedEgressRun(t, dir)
	path := filepath.Join(dir, aelDirName, "evidence-proxy-0.jsonl")
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{}\n"), 0o000); err != nil {
		t.Fatal(err)
	}
	if file, err := os.Open(filepath.Clean(path)); err == nil {
		_ = file.Close()
		t.Skip("this user can read files without permission")
	}
	out, err := runEgressCommand(t, "--receipt-dir", dir, "--trusted-signer", signer, "--json")
	var report egressreport.Report
	if err != nil || json.Unmarshal([]byte(out), &report) != nil || report.Status != egressreport.StatusUnverified {
		t.Fatalf("err=%v status=%q", err, report.Status)
	}
}

// An ael directory that can't be listed is unchecked, like any subdirectory.
func TestEgressCommandUnreadableSessionIndex(t *testing.T) {
	dir := t.TempDir()
	signer := writeClosedEgressRun(t, dir)
	index := filepath.Join(dir, aelDirName)
	if err := os.Mkdir(index, 0o000); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadDir(index); err == nil {
		t.Skip("this user can read directories without permission")
	}
	out, err := runEgressCommand(t, "--receipt-dir", dir, "--trusted-signer", signer, "--json")
	var report egressreport.Report
	if err != nil || json.Unmarshal([]byte(out), &report) != nil || report.Status != egressreport.StatusUnverified {
		t.Fatalf("err=%v status=%q", err, report.Status)
	}
}

// A symlink isn't followed, so the subdirectory holding one is unchecked at any
// depth.
func TestEgressCommandNestedSymlinkIsUnverified(t *testing.T) {
	for _, parent := range []string{"archive", filepath.Join("archive", "deep"), filepath.Join(aelDirName, "session")} {
		t.Run(parent, func(t *testing.T) {
			dir, outside := t.TempDir(), t.TempDir()
			signer := writeClosedEgressRun(t, dir)
			testreceipt.V3(t, outside, false)
			if err := os.MkdirAll(filepath.Join(dir, parent), 0o750); err != nil {
				t.Fatal(err)
			}
			status := func() string {
				t.Helper()
				out, err := runEgressCommand(t, "--receipt-dir", dir, "--trusted-signer", signer, "--json")
				var report egressreport.Report
				if err != nil || json.Unmarshal([]byte(out), &report) != nil {
					t.Fatalf("err=%v output=%s", err, out)
				}
				return report.Status
			}
			if got := status(); got != egressreport.StatusCheckedNoFindings {
				t.Fatalf("without a link: %q", got)
			}
			if err := os.Symlink(outside, filepath.Join(dir, parent, "link")); err != nil {
				t.Skipf("symlinks unavailable: %v", err)
			}
			if got := status(); got != egressreport.StatusUnverified {
				t.Fatalf("with a link: %q", got)
			}
		})
	}
}

// A file that vanishes after ael was listed leaves the check unfinished.
func TestVanishedSessionIndexFileIsUnfinished(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "evidence-proxy-0.jsonl")
	if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if finished, err := refuseListedV3(dir, entries); !finished || err != nil {
		t.Fatalf("present: finished=%v err=%v", finished, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if finished, err := refuseListedV3(dir, entries); finished || err != nil {
		t.Fatalf("vanished: finished=%v err=%v", finished, err)
	}
}

// A walk that loses a directory partway hasn't seen the rest of the tree. Only
// a tree that is gone altogether has nothing left to check.
func TestUnfinishedEgressWalk(t *testing.T) {
	present, gone := t.TempDir(), filepath.Join(t.TempDir(), "gone")
	missing := fmt.Errorf("open child: %w", os.ErrNotExist)
	for _, tc := range []struct {
		path string
		err  error
		want bool
	}{
		{present, nil, false}, {present, missing, true}, {gone, missing, false}, {present, os.ErrPermission, true}, {gone, os.ErrPermission, true},
	} {
		if got := walkUnfinished(tc.path, tc.err); got != tc.want {
			t.Errorf("%s %v: %v", filepath.Base(tc.path), tc.err, got)
		}
	}
}

// An empty directory with a subdirectory the walk could not finish must not
// report confirmed absence. Invalid evidence stays invalid.
func TestEgressCommandUncheckedSubdirectoryDoesNotConfirmAbsence(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "archive")
	if err := os.Mkdir(archive, 0o750); err != nil {
		t.Fatal(err)
	}
	writeEgressLocks(t, archive, 16*recorder.MaxEvidenceReadDirectoryEntries+1)
	var out, warnings bytes.Buffer
	err := runEgress(&out, &warnings, egressOptions{receiptDir: dir, trustedSigners: []string{egressTestSigner(t)}, json: true})
	var report egressreport.Report
	if err != nil || !strings.Contains(warnings.String(), archive) || json.Unmarshal(out.Bytes(), &report) != nil ||
		report.Status != egressreport.StatusUnverified || report.Runs.Reasons[egressreport.ReasonUncheckedDirectory] != 1 {
		t.Fatalf("err=%v warnings=%q\n%s", err, warnings.String(), out.String())
	}
	text := &bytes.Buffer{}
	if err := runEgress(text, io.Discard, egressOptions{receiptDir: dir, trustedSigners: []string{egressTestSigner(t)}}); err != nil ||
		!strings.Contains(text.String(), "UNVERIFIED") || strings.Contains(text.String(), "NO EVIDENCE") {
		t.Fatalf("text err=%v\n%s", err, text.String())
	}
}

// Evidence that couldn't be checked is unavailable, never clean, in both
// output formats.
func TestEgressCommandUncheckedSubdirectoryIsUnverified(t *testing.T) {
	dir := t.TempDir()
	signer := writeClosedEgressRun(t, dir)
	if out, err := runEgressCommand(t, "--receipt-dir", dir, "--trusted-signer", signer); err != nil || !strings.Contains(out, "NO FINDINGS RECORDED") {
		t.Fatalf("baseline: err=%v\n%s", err, out)
	}
	archive := filepath.Join(dir, "archive")
	if err := os.Mkdir(archive, 0o750); err != nil {
		t.Fatal(err)
	}
	writeEgressLocks(t, archive, 16*recorder.MaxEvidenceReadDirectoryEntries+1)
	var out, warnings bytes.Buffer
	err := runEgress(&out, &warnings, egressOptions{receiptDir: dir, trustedSigners: []string{signer}, json: true})
	var report egressreport.Report
	if err != nil || !strings.Contains(warnings.String(), archive) || json.Unmarshal(out.Bytes(), &report) != nil ||
		report.Status != egressreport.StatusUnverified || report.Runs.Reasons[egressreport.ReasonUncheckedDirectory] != 1 {
		t.Fatalf("err=%v warnings=%q\n%s", err, warnings.String(), out.String())
	}
}

// writeClosedEgressRun writes the closing report of a run with no findings and
// returns a signer flag.
func writeClosedEgressRun(t *testing.T, dir string) string {
	t.Helper()
	reg, err := proxy.HTTPProxyEgressRegistry()
	if err != nil {
		t.Fatal(err)
	}
	hash, err := egress.RegistryHash(reg)
	if err != nil {
		t.Fatal(err)
	}
	writeEgressLocks(t, dir, 1)
	start := time.Unix(1, 0).UTC()
	raw, err := json.Marshal(egresswriter.RunReport{
		RunSession: egresswriter.SessionHTTPProxy + ".run." + strings.Repeat("0", 32), RegistryHash: hash, PolicyHash: strings.Repeat("a", 64),
		Report: egresswriter.Report{Start: start, End: start.Add(time.Second), Status: egresswriter.StatusCheckedNoFindings},
	})
	if err != nil {
		t.Fatal(err)
	}
	reports := filepath.Join(dir, egresswriter.ReportDirName)
	if err := os.MkdirAll(reports, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(reports, "run-"+egresswriter.ReportFileSuffix), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return egressTestSigner(t)
}

func TestEgressCommandArguments(t *testing.T) {
	cmd := egressCmd()
	if !strings.Contains(cmd.Long, "rule, permission and exemption names\nrecorded") || strings.Contains(cmd.Long, "from your configuration") {
		t.Fatalf("egress help doesn't describe detail labels accurately:\n%s", cmd.Long)
	}
	dir, signer := t.TempDir(), egressTestSigner(t)
	for name, args := range map[string][]string{
		"no key":     {"--receipt-dir", dir},
		"no dir":     {"--trusted-signer", signer},
		"bad key":    {"--receipt-dir", dir, "--trusted-signer", "inline=zz"},
		"absent dir": {"--receipt-dir", filepath.Join(dir, "absent"), "--trusted-signer", signer},
	} {
		t.Run(name, func(t *testing.T) {
			if out, err := runEgressCommand(t, args...); err == nil {
				t.Fatalf("accepted: %s", out)
			}
		})
	}
}

func TestRenderEgress(t *testing.T) {
	r := &egressreport.Report{
		Status: egressreport.StatusUnverified,
		Totals: egressreport.Counts{Findings: 3, Unchanged: 1, Contradictions: 1},
		Destinations: []egressreport.Destination{
			{Name: "api.vendor.example", Counts: egressreport.Counts{Findings: 1, Unchanged: 1}},
			{Name: "local_process", Counts: egressreport.Counts{Findings: 1, Blocked: 1}},
			{Withheld: true, Counts: egressreport.Counts{Findings: 1, Blocked: 1}},
		},
		Runs:     egressreport.RunCounts{Total: 1, Unverified: 1, Reasons: map[string]int{egresswriter.ReasonRunOpen: 1, "\x1b[2J": 1}},
		Excluded: []egressreport.Exclusion{{Checks: 5}},
		Details:  []egressreport.Detail{{Name: "api.vendor.example", Rule: "dlp.example", Handling: "authorize", Authority: "audience.example"}},
		RunList:  []egressreport.Run{{Session: "a\x1b[2J-last-report.json", Status: "invalid", Reasons: []string{egresswriter.ReasonRunOpen}}},
	}
	out := renderEgress(r)
	for _, want := range []string{
		"UNVERIFIED", "still recording", "(local MCP server)", "(withheld: looked sensitive)",
		"WARNING: 1 finding(s)", "agent hook checks (5 kinds)", "authorize (audience.example)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Error("control characters reached the terminal")
	}
	for status, want := range map[string]string{
		egressreport.StatusUnverified:        "doesn't mean nothing was sent",
		egressreport.StatusCheckedNoFindings: "closing reports, which aren't signed",
		egressreport.StatusFindings:          "closing reports, which aren't",
	} {
		if out := renderEgress(&egressreport.Report{Status: status}); !strings.Contains(out, want) {
			t.Errorf("%s: %s", status, out)
		}
	}
}

// A code the live writer can record must read as plain words here.
func TestEgressReasonsAreExplained(t *testing.T) {
	for _, code := range []string{
		egresswriter.ReasonRunOpen, egresswriter.ReasonRecordsUnreadable, egresswriter.ReasonDecisionsIncomplete,
		egresswriter.ReasonInterrupted, egresswriter.ReasonCoverageUnavailable, egresswriter.ReasonPublishFailed,
		string(egressevidence.CoverageReasonMissingInterval), string(egressevidence.CoverageReasonCollectionDisabled),
		string(egressevidence.CoverageReasonWriterUnavailable),
		string(egressevidence.CoverageReasonReloadGap), string(egressevidence.CoverageReasonRestartGap),
		string(egressevidence.CoverageReasonNotInstrumented), string(egressevidence.CoverageReasonReaderUnavailable),
		egressreport.ReasonNoClosingReport, egressreport.ReasonNoReason, egressreport.ReasonUnknownReason, egressreport.ReasonUntrustedSigner,
		egressreport.ReasonUnknownChecks, egressreport.ReasonRecordsChanged, egressreport.ReasonRecordsTooLarge,
		egressreport.ReasonVerifyFailed, egressreport.ReasonRecordsMissing, egressreport.ReasonRecordsMismatch,
		egressreport.ReasonRecordsReused, egressreport.ReasonBadClosingReport, egressreport.ReasonUncheckedDirectory, egressreport.ReasonEvidenceUnreadable,
	} {
		if strings.HasPrefix(egressReason(code), "other reason") {
			t.Errorf("%s has no explanation", code)
		}
	}
}
