// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package egressreport

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/contract/egress"
	"github.com/luckyPipewrench/pipelock/internal/contract/egresswriter"
	"github.com/luckyPipewrench/pipelock/internal/contract/proxydecision"
	"github.com/luckyPipewrench/pipelock/internal/contract/receipt"
	ev "github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/proxy"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/testreceipt"
)

const (
	testHost   = "api.vendor.example"
	testPolicy = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

// fixtureRun writes one real HTTP proxy run through the production writer.
type fixtureRun struct {
	t       *testing.T
	dir     string
	recDir  string
	key     ed25519.PrivateKey
	run     *egresswriter.Run
	rec     *recorder.Recorder
	reg     *ev.Registry
	off     map[ev.SiteID]bool
	session string
	base    string
}

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func openRun(t *testing.T, dir string, key ed25519.PrivateKey) *fixtureRun {
	t.Helper()
	reg, err := proxy.HTTPProxyEgressRegistry()
	if err != nil {
		t.Fatal(err)
	}
	return openRunWith(t, dir, dir, key, reg, egresswriter.SessionHTTPProxy)
}

func openRunWith(t *testing.T, dir, recDir string, key ed25519.PrivateKey, reg *ev.Registry, base string) *fixtureRun {
	t.Helper()
	return openRunSharded(t, dir, recDir, key, reg, base, 0)
}

func openRunSharded(t *testing.T, dir, recDir string, key ed25519.PrivateKey, reg *ev.Registry, base string, maxEntries int) *fixtureRun {
	t.Helper()
	if err := os.MkdirAll(recDir, 0o750); err != nil {
		t.Fatal(err)
	}
	rec, err := recorder.New(recorder.Config{Enabled: true, Dir: recDir, SignCheckpoints: true, MaxEntriesPerFile: maxEntries}, nil, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close() })
	pub := key.Public().(ed25519.PublicKey)
	run, err := egresswriter.NewRun(egresswriter.WriterConfig{
		Registry: reg, Recorder: rec, Session: base, Principal: runPrincipal, Actor: runActor, PolicyHash: testPolicy,
		Signer: proxydecision.NewKeyedSigner(key), PublicKey: pub, Timeout: 10 * time.Second, MaxDecisions: 100,
		Authorize: func(ev.Decision) bool { return true },
	}, ev.HealthScope{Generation: 1, AgentID: "local", SessionID: "http_proxy", DestinationID: "http:proxy"}, false)
	if err != nil {
		t.Fatal(err)
	}
	return &fixtureRun{t: t, dir: dir, recDir: recDir, key: key, run: run, rec: rec, reg: reg, off: map[ev.SiteID]bool{}, session: run.Session(), base: base}
}

type finding struct {
	host     string
	handling ev.FindingDisposition
	planned  ev.ByteForm
	auth     ev.Authorization
	outcome  *ev.Outcome
}

func (f *fixtureRun) record(x finding) {
	f.t.Helper()
	site := f.reg.All()[0]
	d := ev.Decision{
		Version: ev.ContractVersion, ActionID: receiptcontent.NewGeneratedID().String(), DecisionID: receiptcontent.NewGeneratedID().String(),
		SiteID: site.ID, Plane: site.Plane, Transport: site.Transport, Location: site.Location, View: site.View, Boundary: site.Boundary,
		Phase: ev.PhaseIntent, DestinationKind: ev.DestinationNetwork, DestinationRef: x.host,
		PatternClass: ev.PatternConfigured, RuleID: "dlp.example", FindingDisposition: x.handling, PlannedByteForm: x.planned, Authorization: x.auth,
	}
	if x.host == "" {
		d.DestinationRedaction = &ev.DestinationRedaction{Reason: ev.DestinationClassifiedSensitive}
	}
	if d.Authorization.Kind == "" {
		d.Authorization.Kind = ev.AuthorizationNone
	}
	ticket, err := f.run.Before(f.t.Context(), d)
	if err != nil || ticket == nil {
		f.t.Fatalf("record intent: ticket=%v err=%v", ticket, err)
	}
	if x.outcome != nil {
		if err := ticket.Finish(f.t.Context(), *x.outcome); err != nil {
			f.t.Fatal(err)
		}
	}
}

func (f *fixtureRun) path() string {
	return filepath.Join(f.recDir, "evidence-"+f.session+"-0.jsonl")
}

func (f *fixtureRun) reportPath() string {
	return filepath.Join(f.dir, egresswriter.ReportDirName, f.session+"-"+egresswriter.ReportFileSuffix)
}

// closeRun seals the run with full health coverage except for sites in off.
func (f *fixtureRun) closeRun() egresswriter.RunReport {
	f.t.Helper()
	start, end := f.run.Seal()
	for _, site := range f.reg.All() {
		seg := ev.CoverageSegment{SiteID: site.ID, Start: start, End: end, State: ev.CoverageComplete}
		if f.off[site.ID] {
			seg.State, seg.Reason = ev.CoverageUnavailable, ev.CoverageReasonCollectionDisabled
		}
		if err := f.run.Observe(f.run.Scope(), seg); err != nil {
			f.t.Fatal(err)
		}
	}
	hash, err := egress.RegistryHash(f.reg)
	if err != nil {
		f.t.Fatal(err)
	}
	doc := egresswriter.RunReport{
		Scope: "http_proxy", Generation: 1, RunSession: f.session, RegistryHash: hash,
		PolicyHash: strings.TrimPrefix(testPolicy, "sha256:"), Report: f.run.Report(),
	}
	f.writeReport(doc)
	if err := f.rec.Close(); err != nil {
		f.t.Fatal(err)
	}
	return doc
}

func (f *fixtureRun) writeReport(doc egresswriter.RunReport) {
	f.t.Helper()
	raw, err := json.Marshal(doc)
	if err != nil {
		f.t.Fatal(err)
	}
	writeFile(f.t, f.reportPath(), raw)
}

func writeFile(t *testing.T, path string, raw []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func build(t *testing.T, dir string, keys ...ed25519.PrivateKey) *Report {
	t.Helper()
	opts := Options{Dir: dir, Details: true}
	for _, key := range keys {
		opts.Keys = append(opts.Keys, key.Public().(ed25519.PublicKey))
	}
	report, err := Build(opts)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func wantStatus(t *testing.T, r *Report, status string, reasons ...string) {
	t.Helper()
	if r.Status != status {
		t.Fatalf("status %q reasons %v, want %q", r.Status, r.Runs.Reasons, status)
	}
	for _, reason := range reasons {
		if r.Runs.Reasons[reason] == 0 {
			t.Fatalf("reasons %v, want %q", r.Runs.Reasons, reason)
		}
	}
	if len(reasons) == 0 && len(r.Runs.Reasons) != 0 {
		t.Fatalf("unexpected reasons %v", r.Runs.Reasons)
	}
}

func outcome(release ev.Release, form ev.ByteForm) *ev.Outcome {
	return &ev.Outcome{Release: release, ByteForm: form}
}

func sentOriginal() finding {
	return finding{host: testHost, handling: ev.FindingObserve, planned: ev.ByteFormOriginal, outcome: outcome(ev.ReleaseComplete, ev.ByteFormOriginal)}
}

func TestOutcomesByDestination(t *testing.T) {
	dir, key := t.TempDir(), newKey(t)
	f := openRun(t, dir, key)
	permit := ev.Authorization{Kind: ev.AuthorizationPermit, Ref: "audience.example", Origin: ev.PolicyOriginOperator}
	const other = "files.vendor.example"
	for _, x := range []finding{
		{testHost, ev.FindingBlock, ev.ByteFormNone, ev.Authorization{}, outcome(ev.ReleaseNone, ev.ByteFormNone)},
		{testHost, ev.FindingObserve, ev.ByteFormOriginal, ev.Authorization{}, outcome(ev.ReleaseNone, ev.ByteFormNone)},
		{testHost, ev.FindingRedact, ev.ByteFormTransformed, ev.Authorization{}, outcome(ev.ReleaseComplete, ev.ByteFormTransformed)},
		{testHost, ev.FindingObserve, ev.ByteFormTransformed, ev.Authorization{}, outcome(ev.ReleaseComplete, ev.ByteFormTransformed)},
		{testHost, ev.FindingAuthorize, ev.ByteFormOriginal, permit, outcome(ev.ReleasePartial, ev.ByteFormOriginal)},
		{testHost, ev.FindingObserve, ev.ByteFormOriginal, ev.Authorization{}, outcome(ev.ReleaseUnknown, ev.ByteFormUnknown)},
		// A redaction that left original bytes must read as sent, never redacted.
		{other, ev.FindingRedact, ev.ByteFormTransformed, ev.Authorization{}, outcome(ev.ReleaseComplete, ev.ByteFormOriginal)},
		{other, ev.FindingBlock, ev.ByteFormNone, ev.Authorization{}, outcome(ev.ReleaseComplete, ev.ByteFormOriginal)},
		{"", ev.FindingBlock, ev.ByteFormNone, ev.Authorization{}, outcome(ev.ReleaseNone, ev.ByteFormNone)},
	} {
		f.record(x)
	}
	f.closeRun()
	r := build(t, dir, key)
	// One outcome is unknown, so the run can't be verified. Its rows remain.
	wantStatus(t, r, StatusUnverified, egresswriter.ReasonDecisionsIncomplete)
	want := []Destination{
		{Name: testHost, Kind: "network", Counts: Counts{Findings: 6, Blocked: 1, NotSent: 1, Redacted: 1, Rewritten: 1, Unchanged: 1, Unknown: 1}},
		{Name: other, Kind: "network", Counts: Counts{Findings: 2, Unchanged: 2, Contradictions: 2}},
		{Kind: "network", Withheld: true, Counts: Counts{Findings: 1, Blocked: 1}},
	}
	if !slices.Equal(r.Destinations, want) {
		t.Fatalf("got  %+v\nwant %+v", r.Destinations, want)
	}
	if r.Totals.Findings != 9 || r.Totals.Contradictions != 2 {
		t.Fatalf("totals %+v", r.Totals)
	}
	sum := 0
	for _, d := range r.Details {
		sum += d.Findings
	}
	if sum != 9 {
		t.Fatalf("details cover %d findings", sum)
	}
	if len(r.Excluded) != 1 || r.Excluded[0].State != string(ev.CoverageOutOfScope) || r.Excluded[0].Checks == 0 {
		t.Fatalf("hook exclusion missing: %+v", r.Excluded)
	}
}

func TestStatusesStayDistinct(t *testing.T) {
	key := newKey(t)
	cases := []struct {
		name    string
		setup   func(*testing.T, string)
		status  string
		reasons []string
	}{
		{"no evidence", func(*testing.T, string) {}, StatusNoEvidence, nil},
		{"other receipts only", func(t *testing.T, dir string) {
			writeFile(t, filepath.Join(dir, "evidence-proxy.run."+strings.Repeat("a", 32)+"-0.jsonl"), []byte("{}\n"))
		}, StatusNoEvidence, nil},
		{"checked, nothing found", func(t *testing.T, dir string) { openRun(t, dir, key).closeRun() }, StatusCheckedNoFindings, nil},
		{"findings", func(t *testing.T, dir string) {
			f := openRun(t, dir, key)
			f.record(sentOriginal())
			f.closeRun()
		}, StatusFindings, nil},
		{"check turned off", func(t *testing.T, dir string) {
			f := openRun(t, dir, key)
			f.off[f.reg.All()[0].ID] = true
			f.closeRun()
		}, StatusUnverified, []string{string(ev.CoverageReasonCollectionDisabled)}},
		{"still recording", func(t *testing.T, dir string) { openRun(t, dir, key).record(sentOriginal()) }, StatusUnverified, []string{egresswriter.ReasonRunOpen}},
		{"ended without closing", func(t *testing.T, dir string) {
			f := openRun(t, dir, key)
			f.record(sentOriginal())
			_ = f.rec.Close()
		}, StatusUnverified, []string{ReasonNoClosingReport}},
		{"no outcome", func(t *testing.T, dir string) {
			f := openRun(t, dir, key)
			x := sentOriginal()
			x.outcome = nil
			f.record(x)
			f.closeRun()
		}, StatusUnverified, []string{egresswriter.ReasonDecisionsIncomplete}},
		{"one bad run spoils the total", func(t *testing.T, dir string) {
			openRun(t, dir, key).closeRun()
			f := openRun(t, dir, key)
			_ = f.rec.Close()
		}, StatusUnverified, []string{ReasonNoClosingReport}},
		{"report without a reason", func(t *testing.T, dir string) {
			f := openRun(t, dir, key)
			doc := f.closeRun()
			doc.Report.Status = StatusUnverified
			f.writeReport(doc)
		}, StatusUnverified, []string{ReasonNoReason}},
		{"records expired", func(t *testing.T, dir string) {
			f := openRun(t, dir, key)
			f.record(sentOriginal())
			f.closeRun()
			if err := os.Remove(f.path()); err != nil {
				t.Fatal(err)
			}
		}, StatusUnverified, []string{ReasonRecordsMissing}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			tc.setup(t, dir)
			wantStatus(t, build(t, dir, key), tc.status, tc.reasons...)
		})
	}
}

// Every way of altering a finished run must cost it its verdict and its rows.
func TestAlteredEvidenceIsRefused(t *testing.T) {
	key := newKey(t)
	lines := func(raw []byte) [][]byte { return bytes.SplitAfter(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n")) }
	cases := []struct {
		name   string
		alter  func(*testing.T, *fixtureRun, egresswriter.RunReport)
		status string
		reason string
	}{
		{"edited destination", func(t *testing.T, f *fixtureRun, _ egresswriter.RunReport) {
			writeFile(t, f.path(), bytes.ReplaceAll(readFile(t, f.path()), []byte(testHost), []byte("ap1.vendor.example")))
		}, StatusInvalid, ReasonVerifyFailed},
		{"newest records cut off", func(t *testing.T, f *fixtureRun, _ egresswriter.RunReport) {
			writeFile(t, f.path(), bytes.Join(lines(readFile(t, f.path()))[:2], nil))
		}, StatusInvalid, ReasonRecordsMismatch},
		{"oldest records cut off", func(t *testing.T, f *fixtureRun, _ egresswriter.RunReport) {
			writeFile(t, f.path(), bytes.Join(lines(readFile(t, f.path()))[2:], nil))
		}, StatusInvalid, ReasonVerifyFailed},
		{"partial last line", func(t *testing.T, f *fixtureRun, _ egresswriter.RunReport) {
			raw := readFile(t, f.path())
			writeFile(t, f.path(), raw[:len(raw)-20])
		}, StatusUnverified, ReasonEvidenceUnreadable},
		{"copied to another run", func(t *testing.T, f *fixtureRun, _ egresswriter.RunReport) {
			other := egresswriter.SessionHTTPProxy + ".run." + strings.Repeat("b", 32)
			writeFile(t, strings.Replace(f.path(), f.session, other, 1), readFile(t, f.path()))
		}, StatusInvalid, ReasonVerifyFailed},
		{"report claims clean over findings", func(t *testing.T, f *fixtureRun, doc egresswriter.RunReport) {
			doc.Report.Status, doc.Report.Observed = StatusCheckedNoFindings, egress.DecisionSummary{}
			f.writeReport(doc)
		}, StatusInvalid, ReasonRecordsMismatch},
		{"report contradicts itself", func(t *testing.T, f *fixtureRun, doc egresswriter.RunReport) {
			doc.Report.Status = StatusCheckedNoFindings
			f.writeReport(doc)
		}, StatusInvalid, ReasonBadClosingReport},
		{"unknown report status", func(t *testing.T, f *fixtureRun, doc egresswriter.RunReport) {
			doc.Report.Status = "clean"
			f.writeReport(doc)
		}, StatusInvalid, ReasonBadClosingReport},
		{"report is not JSON", func(t *testing.T, f *fixtureRun, _ egresswriter.RunReport) {
			writeFile(t, f.reportPath(), []byte("{"))
		}, StatusInvalid, ReasonBadClosingReport},
		{"report over the size limit", func(t *testing.T, f *fixtureRun, _ egresswriter.RunReport) {
			writeFile(t, f.reportPath(), append(readFile(t, f.reportPath()), bytes.Repeat([]byte(" "), maxReportBytes)...))
		}, StatusInvalid, ReasonBadClosingReport},
		{"report replaced by a link", func(t *testing.T, f *fixtureRun, _ egresswriter.RunReport) {
			moved := filepath.Join(t.TempDir(), "report.json")
			if err := os.Rename(f.reportPath(), moved); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(moved, f.reportPath()); err != nil {
				t.Skipf("symlinks unavailable: %v", err)
			}
		}, StatusInvalid, ReasonBadClosingReport},
		{"two reports for one run", func(t *testing.T, f *fixtureRun, _ egresswriter.RunReport) {
			writeFile(t, filepath.Join(filepath.Dir(f.reportPath()), "copy-"+egresswriter.ReportFileSuffix), readFile(t, f.reportPath()))
		}, StatusInvalid, ReasonBadClosingReport},
		{"report for another check list", func(t *testing.T, f *fixtureRun, doc egresswriter.RunReport) {
			doc.RegistryHash = testPolicy
			f.writeReport(doc)
		}, StatusInvalid, ReasonRecordsMismatch},
		{"report for another policy", func(t *testing.T, f *fixtureRun, doc egresswriter.RunReport) {
			doc.PolicyHash = strings.Repeat("c", 64)
			f.writeReport(doc)
		}, StatusInvalid, ReasonVerifyFailed},
		{"not a record", func(t *testing.T, f *fixtureRun, _ egresswriter.RunReport) {
			writeFile(t, f.path(), []byte("{}\n"))
		}, StatusInvalid, ReasonVerifyFailed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			f := openRun(t, dir, key)
			f.record(sentOriginal())
			f.record(sentOriginal())
			doc := f.closeRun()
			wantStatus(t, build(t, dir, key), StatusFindings)
			tc.alter(t, f, doc)
			r := build(t, dir, key)
			wantStatus(t, r, tc.status, tc.reason)
			for _, run := range r.RunList {
				if run.Status == StatusInvalid && run.Findings != 0 {
					t.Fatalf("refused run still contributes findings: %+v", run)
				}
			}
		})
	}
}

// Entry hashes aren't keyed, so a copied chain can be renamed consistently.
// Only the repeated signed record gives it away.
func TestRenamedCopyIsRefused(t *testing.T) {
	dir, key := t.TempDir(), newKey(t)
	f := openRun(t, dir, key)
	f.record(sentOriginal())
	f.closeRun()
	other := egresswriter.SessionHTTPProxy + ".run." + strings.Repeat("b", 32)
	rewriteRecords(t, f.path(), strings.Replace(f.path(), f.session, other, 1), other, func(detail []byte) []byte { return detail })
	r := build(t, dir, key)
	wantStatus(t, r, StatusInvalid, ReasonRecordsReused)
	if r.Runs.Invalid != 2 || len(r.Destinations) != 0 {
		t.Fatalf("both copies must be refused: %+v", r.Runs)
	}
}

func TestSignersAndCheckLists(t *testing.T) {
	dir, key, stranger := t.TempDir(), newKey(t), newKey(t)
	f := openRun(t, dir, key)
	f.record(sentOriginal())
	f.closeRun()

	r := build(t, dir, stranger)
	wantStatus(t, r, StatusUnverified, ReasonUntrustedSigner)
	if len(r.Destinations) != 0 {
		t.Fatal("untrusted findings were shown")
	}
	wantStatus(t, build(t, dir, stranger, key), StatusFindings)
	if _, err := Build(Options{Dir: dir}); err == nil {
		t.Fatal("built a report without a trusted key")
	}

	reg, err := ev.NewRegistry(f.reg.All()[:1])
	if err != nil {
		t.Fatal(err)
	}
	older := openRunWith(t, dir, dir, key, reg, egresswriter.SessionHTTPProxy)
	older.record(sentOriginal())
	older.closeRun()
	wantStatus(t, build(t, dir, key), StatusUnverified, ReasonUnknownChecks)
}

// A run without records has only its closing report to identify it, so that
// report must name checks this version knows before its verdict counts.
func TestEmptyRunNeedsKnownChecksAndPolicy(t *testing.T) {
	key := newKey(t)
	for name, alter := range map[string]func(*egresswriter.RunReport){
		"unknown check list": func(d *egresswriter.RunReport) { d.RegistryHash = testPolicy },
		"no check list":      func(d *egresswriter.RunReport) { d.RegistryHash = "" },
		"bad policy":         func(d *egresswriter.RunReport) { d.PolicyHash = "x" },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			f := openRun(t, dir, key)
			doc := f.closeRun()
			wantStatus(t, build(t, dir, key), StatusCheckedNoFindings)
			alter(&doc)
			f.writeReport(doc)
			wantStatus(t, build(t, dir, key), StatusUnverified, ReasonUnknownChecks)
			// A record file that holds no records identifies nothing either.
			writeFile(t, f.path(), nil)
			wantStatus(t, build(t, dir, key), StatusUnverified, ReasonUnknownChecks)
			writeFile(t, f.path(), checkpointOnly(t, f.session))
			wantStatus(t, build(t, dir, key), StatusUnverified, ReasonUnknownChecks)
		})
	}
}

// checkpointOnly returns a valid recorder file whose only entry is a checkpoint.
func checkpointOnly(t *testing.T, session string) []byte {
	t.Helper()
	detail, err := json.Marshal(recorder.CheckpointDetail{})
	if err != nil {
		t.Fatal(err)
	}
	entry := recorder.Entry{
		Version: 2, Timestamp: time.Unix(1, 0).UTC(), SessionID: session, Type: "checkpoint",
		Detail: json.RawMessage(detail), RawDetail: detail, PrevHash: recorder.GenesisHash,
	}
	entry.Hash = recorder.ComputeHash(entry)
	raw, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	return append(raw, '\n')
}

// Stopped runs are read together. One bad run in the batch must be refused on
// its own, and a live one read separately, exactly as if each were read alone.
func TestManyRunsAreJudgedSeparately(t *testing.T) {
	dir, key := t.TempDir(), newKey(t)
	var stopped []*fixtureRun
	for range 4 {
		f := openRun(t, dir, key)
		f.record(sentOriginal())
		f.closeRun()
		stopped = append(stopped, f)
	}
	live := openRun(t, dir, key)
	live.record(sentOriginal())
	bad := stopped[1]
	writeFile(t, bad.path(), bytes.ReplaceAll(readFile(t, bad.path()), []byte(testHost), []byte("ap1.vendor.example")))
	r := build(t, dir, key)
	wantStatus(t, r, StatusInvalid, ReasonVerifyFailed, egresswriter.ReasonRunOpen)
	if r.Runs.Total != 5 || r.Runs.WithFindings != 3 || r.Runs.Invalid != 1 || r.Runs.Unverified != 1 || r.Totals.Findings != 4 {
		t.Fatalf("runs %+v totals %+v", r.Runs, r.Totals)
	}
	for _, run := range r.RunList {
		if (run.Status == StatusInvalid) != (run.Session == bad.session) {
			t.Fatalf("wrong run refused: %+v", run)
		}
	}
}

func TestRunOverRecordLimitIsUnverified(t *testing.T) {
	dir, key := t.TempDir(), newKey(t)
	f := openRun(t, dir, key)
	f.record(sentOriginal()) // one intent and one outcome
	f.closeRun()
	known, err := knownRegistries()
	if err != nil {
		t.Fatal(err)
	}
	pub := key.Public().(ed25519.PublicKey)
	for limit, want := range map[int]int{2: 1, 1: 0} {
		b := builder{keys: map[string]ed25519.PublicKey{receipt.SignerKeyID(pub): pub}, known: known, maxRecords: limit}
		if err := b.readDir(dir); err != nil {
			t.Fatal(err)
		}
		run := b.runs[0]
		if run.Findings != want || slices.Contains(run.Reasons, ReasonRecordsTooLarge) != (want == 0) || run.Status != StatusUnverified {
			t.Fatalf("limit %d: %+v", limit, run)
		}
	}
}

// MCP stores its runs under egress-evidence/recorder while v3 receipts are on.
// Once the v3 stream is gone from the root, those runs must still be read, not
// reported as deleted. TestBuildRefusesReceiptV3 covers a root that holds v3.
func TestBuildReadsNestedRecorderRuns(t *testing.T) {
	dir, key := t.TempDir(), newKey(t)
	reg, err := proxy.HTTPProxyEgressRegistry()
	if err != nil {
		t.Fatal(err)
	}
	recDir := filepath.Join(dir, egresswriter.ReportDirName, egresswriter.RecorderDirName)
	f := openRunWith(t, dir, recDir, key, reg, egresswriter.SessionHTTPProxy)
	f.record(sentOriginal())
	f.closeRun()
	report := build(t, dir, key)
	wantStatus(t, report, StatusFindings)
	if report.Runs.Total != 1 || report.Runs.Reasons[ReasonRecordsMissing] != 0 {
		t.Fatalf("recorder run: total=%d reasons=%v", report.Runs.Total, report.Runs.Reasons)
	}
	if report.Totals.Findings != 1 || report.Totals.Unchanged != 1 {
		t.Fatalf("findings = %+v", report.Totals)
	}
}

func TestNoteUncheckedDoesNotConfirmAbsence(t *testing.T) {
	absent := &Report{Status: StatusNoEvidence, Runs: RunCounts{Reasons: map[string]int{}}}
	absent.NoteUnchecked(2)
	if absent.Status != StatusUnverified || absent.Runs.Reasons[ReasonUncheckedDirectory] != 2 {
		t.Fatalf("absence: status=%s reasons=%v", absent.Status, absent.Runs.Reasons)
	}
	invalid := &Report{Status: StatusInvalid, Runs: RunCounts{Reasons: map[string]int{ReasonVerifyFailed: 1}}}
	invalid.NoteUnchecked(1)
	if invalid.Status != StatusInvalid || invalid.Runs.Reasons[ReasonUncheckedDirectory] != 1 || invalid.Runs.Reasons[ReasonVerifyFailed] != 1 {
		t.Fatalf("invalid: status=%s reasons=%v", invalid.Status, invalid.Runs.Reasons)
	}
}

// A v3 directory needs the v3 verifier. Its findings must not be reported as
// absent, even beside readable egress runs.
func TestBuildRefusesReceiptV3(t *testing.T) {
	dir, key := t.TempDir(), newKey(t)
	openRun(t, dir, key).closeRun()
	wantStatus(t, build(t, dir, key), StatusCheckedNoFindings)
	testreceipt.V3(t, dir, false)
	_, err := Build(Options{Dir: dir, Keys: []ed25519.PublicKey{key.Public().(ed25519.PublicKey)}})
	if !errors.Is(err, recorder.ErrLegacyEvidenceFormat) {
		t.Fatalf("v3 directory: %v", err)
	}
}

// The check list named by a record is only trusted once its signature is.
func TestForgedCheckListIsInvalid(t *testing.T) {
	dir, key := t.TempDir(), newKey(t)
	f := openRun(t, dir, key)
	f.record(sentOriginal())
	doc := f.closeRun()
	forged := "sha256:" + strings.Repeat("d", 64)
	rewriteRecords(t, f.path(), f.path(), f.session, func(detail []byte) []byte {
		return bytes.ReplaceAll(detail, []byte(doc.RegistryHash), []byte(forged))
	})
	doc.RegistryHash = forged
	f.writeReport(doc)
	wantStatus(t, build(t, dir, key), StatusInvalid, ReasonVerifyFailed)
}

// rewriteRecords copies a run's records with edited details, repairing the
// unkeyed entry hashes the way anyone with write access could.
func rewriteRecords(t *testing.T, from, to, session string, edit func([]byte) []byte) {
	t.Helper()
	var out bytes.Buffer
	prev := recorder.GenesisHash
	for _, line := range bytes.Split(bytes.TrimSpace(readFile(t, from)), []byte("\n")) {
		entry, err := recorder.ParseEntryLine(line)
		if err != nil {
			t.Fatal(err)
		}
		if entry.Type == "checkpoint" {
			continue
		}
		entry.SessionID, entry.PrevHash = session, prev
		entry.RawDetail = edit(entry.RawDetail)
		entry.Detail = entry.RawDetail
		entry.Hash = recorder.ComputeHash(entry)
		prev = entry.Hash
		raw, err := json.Marshal(entry)
		if err != nil {
			t.Fatal(err)
		}
		out.Write(append(raw, '\n'))
	}
	writeFile(t, to, out.Bytes())
}

// A long run spans several record files. All of them count, and losing any one
// must cost the run its verdict.
func TestRunAcrossSeveralFiles(t *testing.T) {
	dir, key := t.TempDir(), newKey(t)
	reg, err := proxy.HTTPProxyEgressRegistry()
	if err != nil {
		t.Fatal(err)
	}
	f := openRunSharded(t, dir, dir, key, reg, egresswriter.SessionHTTPProxy, 3)
	for range 6 {
		f.record(sentOriginal())
	}
	f.closeRun()
	shards, err := filepath.Glob(filepath.Join(dir, "evidence-"+f.session+"-*.jsonl"))
	if err != nil || len(shards) < 3 {
		t.Fatalf("want several record files, got %d (%v)", len(shards), err)
	}
	r := build(t, dir, key)
	wantStatus(t, r, StatusFindings)
	if r.Totals.Unchanged != 6 {
		t.Fatalf("totals %+v", r.Totals)
	}
	for _, shard := range shards {
		raw := readFile(t, shard)
		hasDecision := bytes.Contains(raw, []byte("secret_egress_decision_v1"))
		if err := os.Remove(shard); err != nil {
			t.Fatal(err)
		}
		if r := build(t, dir, key); hasDecision && r.Status != StatusInvalid {
			t.Errorf("status %q after losing %s", r.Status, filepath.Base(shard))
		}
		writeFile(t, shard, raw)
	}
}

func TestReportWithoutRecorderFiles(t *testing.T) {
	dir, key := t.TempDir(), newKey(t)
	f := openRun(t, dir, key)
	f.closeRun()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			if err := os.Remove(filepath.Join(dir, entry.Name())); err != nil {
				t.Fatal(err)
			}
		}
	}
	wantStatus(t, build(t, dir, key), StatusUnverified, ReasonRecordsMissing)
}

func TestBuildRefusesUnreadableDirectory(t *testing.T) {
	opts := Options{Dir: filepath.Join(t.TempDir(), "absent"), Keys: []ed25519.PublicKey{newKey(t).Public().(ed25519.PublicKey)}}
	if _, err := Build(opts); err == nil {
		t.Fatal("absent directory produced a report")
	}
}

// Every check list the live writers can sign must be readable offline.
func TestKnownRegistriesCoverEverySurface(t *testing.T) {
	known, err := knownRegistries()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{"egress": 2, "egress-ws": 2, "egress-http": 1, "egress-mcp_stdio": 1, "egress-mcp_ws": 1, "egress-mcp_http_listener": 1, "egress-mcp_http_upstream": 1}
	if len(known) != len(want) {
		t.Fatalf("surfaces %d want %d", len(known), len(want))
	}
	for base, n := range want {
		if len(known[base]) != n {
			t.Errorf("%s: %d check lists, want %d", base, len(known[base]), n)
		}
		if surfaceOf(base+".run."+strings.Repeat("0", 32)) != base {
			t.Errorf("%s sessions are not selected", base)
		}
	}
}

// A damaged closing report is named only if Pipelock could have written it.
// Any other name in the directory is text from an unknown source.
func TestReportFileLabel(t *testing.T) {
	id := receiptcontent.NewGeneratedID().String()
	for _, name := range []string{
		egresswriter.ReportFileSuffix, egresswriter.ReportFileWebSocket, egresswriter.ReportFileHTTPProxy,
		egresswriter.ReportFileMCP(ev.TransportMCPStdio, id), egresswriter.ReportFileMCP(ev.TransportMCPHTTPListener, id),
		egresswriter.ReportFileMCP(ev.TransportMCPHTTPUpstream, id), egresswriter.ReportFileMCP(ev.TransportMCPWS, id),
	} {
		if got := reportFileLabel(name); got != name {
			t.Errorf("%s shown as %q", name, got)
		}
	}
	const marker = "synthetic-secret-marker"
	for _, name := range []string{
		marker + "-" + egresswriter.ReportFileSuffix,
		egresswriter.ReportFileMCP(ev.TransportMCPStdio, marker),
		egresswriter.ReportFileMCP(ev.TransportMCPStdio, id+marker),
		egresswriter.ReportFileMCP(ev.TransportMCPStdio, "urn:uuid:"+id),
		marker + egresswriter.ReportFileMCP(ev.TransportMCPWS, id),
	} {
		if got := reportFileLabel(name); got != "unrecognized closing report file" {
			t.Errorf("%s shown as %q", name, got)
		}
	}
}

// Closing reports aren't signed, so a reason this version doesn't know isn't
// repeated, and one this reader uses itself can't be claimed by the file.
func TestUnknownClosingReasonsAreNotRepeated(t *testing.T) {
	key := newKey(t)
	dir := t.TempDir()
	run := openRun(t, dir, key)
	run.off[run.reg.All()[0].ID] = true
	doc := run.closeRun()
	doc.Report.Reasons = append(doc.Report.Reasons, "synthetic secret marker", "another marker", ReasonUntrustedSigner)
	run.writeReport(doc)
	report := build(t, dir, key)
	want := map[string]int{string(ev.CoverageReasonCollectionDisabled): 1, ReasonUnknownReason: 1}
	if report.Status != StatusUnverified || !maps.Equal(report.Runs.Reasons, want) {
		t.Fatalf("status %q reasons %v, want %v", report.Status, report.Runs.Reasons, want)
	}
}
