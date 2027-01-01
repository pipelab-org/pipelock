//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package conductor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"iter"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/enterprise/conductor/auditbatcher"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/fleetreceipt"
	"github.com/luckyPipewrench/pipelock/internal/license"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/signedexport"
	"github.com/luckyPipewrench/pipelock/internal/testreceipt"
	"github.com/luckyPipewrench/pipelock/internal/testsignedexport"
)

func TestFleetCompareCommand(t *testing.T) {
	cmd, _, err := fleetCmd().Find([]string{"compare"})
	if err != nil || cmd.Name() != "compare" {
		t.Fatalf("fleet compare not registered: %v", err)
	}
	for _, limit := range []string{
		fmt.Sprintf("%d MiB", cliutil.MaxVerifierInputBytes>>20),
		fmt.Sprintf("%d MiB", recorder.MaxEntryLineBytes>>20),
		fmt.Sprintf("%d MiB", maxReceiptInventoryBytes>>20),
		clientHTTPTimeout.String(),
	} {
		if !strings.Contains(cmd.Long, limit) {
			t.Errorf("comparison help missing limit %q", limit)
		}
	}
	for _, flag := range []string{"report", "report-key", "recorder-dir", "recorder-key", "session", "org-id", "fleet-id", "instance-id", "license-crl-file"} {
		if cmd.Flags().Lookup(flag) == nil {
			t.Errorf("missing --%s", flag)
		}
	}
	for _, flag := range []string{"storage-dir", "server", "signing-key", "allow-unpinned", "out"} {
		if cmd.Flags().Lookup(flag) != nil {
			t.Errorf("unexpected --%s", flag)
		}
	}
}

type comparisonFixture struct {
	options      fleetCompareOptions
	statement    fleetreceipt.Statement
	recorderFile string
	data         []byte
}

func comparisonFile(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Clean(name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func writeComparisonFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func newComparisonFixture(t *testing.T, first int) comparisonFixture {
	t.Helper()
	const corpus = "../../../sdk/conformance/testdata/end-proof/"
	data := comparisonFile(t, corpus+"v2-closed.jsonl")
	var pins struct {
		Key string `json:"key"`
	}
	if err := json.Unmarshal(comparisonFile(t, corpus+"expect.json"), &pins); err != nil {
		t.Fatal(err)
	}
	entries, err := recorder.ReadEntriesFromReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	o := fleetCompareOptions{
		report: filepath.Join(dir, "report.dsse"), reportKey: filepath.Join(dir, "report.pub"),
		recorderDir: t.TempDir(), recorderKey: filepath.Join(dir, "recorder.pub"),
		orgID: "org-demo", fleetID: "fleet-demo", instanceID: "follower-demo", session: entries[0].SessionID,
	}
	path := filepath.Join(o.recorderDir, "evidence-"+o.session+"-0.jsonl")
	writeComparisonFile(t, path, data)
	writeComparisonFile(t, o.recorderKey, []byte(pins.Key))
	payload := bytes.SplitAfterN(data, []byte{'\n'}, first+1)[first]
	digest := sha256.Sum256(payload)
	const (
		start = "2026-06-13T11:00:00Z"
		at    = "2026-06-13T11:30:00Z"
		end   = "2026-06-13T12:00:00Z"
	)
	batch := fleetreceipt.SourceBatch{
		OrgID: o.orgID, FleetID: o.fleetID, InstanceID: o.instanceID, BatchID: "batch-demo",
		Chain:    &fleetreceipt.ChainIdentity{EntryVersion: 2, SessionID: o.session},
		SeqStart: entries[first].Sequence, SeqEnd: entries[len(entries)-1].Sequence, EventCount: uint64(len(entries[first:])),
		PayloadSHA256: hex.EncodeToString(digest[:]), PayloadBytes: uint64(len(payload)),
		EnvelopeHash: strings.Repeat("a", 64), SegmentTailHash: entries[len(entries)-1].Hash,
		ReceivedAt: at, EmittedAt: at, SignatureKeyIDs: []string{"audit-key"},
	}
	stmt := fleetreceipt.Statement{
		Type: fleetreceipt.StatementType, PredicateType: fleetreceipt.PredicateTypeV2,
		Subject: []fleetreceipt.Subject{{Name: "conductor-audit-batch:org-demo/fleet-demo/follower-demo/batch-demo", Digest: fleetreceipt.Digest{SHA256: batch.EnvelopeHash}}},
		Predicate: fleetreceipt.Predicate{
			SchemaVersion: fleetreceipt.SchemaVersionV2, ReportID: "report-demo", GeneratedAt: end, OrgID: o.orgID, FleetID: o.fleetID,
			ReportWindow: fleetreceipt.TimeWindow{Start: start, End: end}, VerificationLevel: fleetreceipt.VerificationLevelL1, Conductor: fleetreceipt.Conductor{ID: "conductor-demo"},
			SourceBatches: []fleetreceipt.SourceBatch{batch}, Summary: fleetreceipt.Summary{TotalActions: 3},
			Completeness: fleetreceipt.Completeness{ObservedActions: 3, MediatedActions: 3, MediatedFraction: "1", Basis: "included batches", Claim: "observed", NonClaim: "no continuity"},
			History:      &fleetreceipt.History{Continuity: fleetreceipt.ContinuityUnproven, Sessions: []fleetreceipt.ObservedChain{}, Gaps: []fleetreceipt.SequenceGap{}, Retention: fleetreceipt.RetentionCoverage{ObservationsSince: start}},
		},
	}
	return comparisonFixture{options: o, statement: stmt, recorderFile: path, data: data}
}

func (f comparisonFixture) sign(t *testing.T) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	env, err := fleetreceipt.SignStatement(f.statement, "report-key", priv)
	if err != nil {
		t.Fatal(err)
	}
	data, err := fleetreceipt.MarshalEnvelope(env)
	if err != nil {
		t.Fatal(err)
	}
	writeComparisonFile(t, f.options.report, data)
	writeComparisonFile(t, f.options.reportKey, []byte(hex.EncodeToString(pub)))
}

func (f comparisonFixture) run(t *testing.T, ctx context.Context) (comparisonResult, error) {
	t.Helper()
	var output bytes.Buffer
	cmd := fleetCompareCmd()
	cmd.SetContext(ctx)
	cmd.SetOut(&output)
	err := runFleetCompare(cmd, f.options)
	var result comparisonResult
	if err != nil && !errors.Is(err, errComparisonPartial) {
		if output.Len() != 0 {
			t.Fatal("published a verdict on invalid input")
		}
		if strings.Contains(err.Error(), f.options.recorderDir) || strings.Contains(err.Error(), f.options.session) {
			t.Fatal("diagnostic exposed a path or session")
		}
		return result, err
	}
	for _, value := range []string{f.options.session, f.options.instanceID, "report-demo", "report-key", "follower-demo", "action_record", "signature", "batch-demo"} {
		if strings.Contains(output.String(), value) {
			t.Fatalf("unexpected output field %q", value)
		}
	}
	if e := json.Unmarshal(output.Bytes(), &result); e != nil {
		t.Fatal(e)
	}
	if result.ReportEndProven || result.CrossSessionContinuityProven {
		t.Fatal("overstated report assurance")
	}
	if result.ReportBatches != result.ReportOnlyBatches+result.MatchedBatches+result.ConflictingBatches {
		t.Fatalf("report disposition mismatch: %+v", result)
	}
	var total comparisonCounts
	for _, n := range []comparisonCounts{result.Matched, result.LocalOnly, result.Uncheckpointed, result.OpeningOutsideBatch, result.Conflicting} {
		total.Entries += n.Entries
		total.Checkpoints += n.Checkpoints
		total.GroupOpenings += n.GroupOpenings
		total.Actions += n.Actions
		total.SessionActions += n.SessionActions
		total.FetchActions += n.FetchActions
		total.ProxyDecisions += n.ProxyDecisions
		total.FetchDecisions += n.FetchDecisions
	}
	if result.Recorded != total {
		t.Fatalf("local disposition mismatch: %+v", result)
	}
	return result, err
}

func TestFleetCompareExactRun(t *testing.T) {
	for _, first := range []int{0, 1} {
		t.Run(fmt.Sprint(first), func(t *testing.T) {
			f := newComparisonFixture(t, first)
			f.sign(t)
			r, err := f.run(t, t.Context())
			if err != nil || r.Status != comparisonMatched || !r.LocalEndProven || r.MatchedBatches != 1 {
				t.Fatalf("comparison: %+v, %v", r, err)
			}
			want := comparisonCounts{Entries: 8, Actions: 4, Checkpoints: 1, FetchActions: 2, SessionActions: 2, ProxyDecisions: 2, FetchDecisions: 2}
			if r.Recorded != want || r.OpeningOutsideBatch != (comparisonCounts{Entries: first, Actions: first, SessionActions: first}) || r.Matched.Entries != 8-first {
				t.Fatalf("unexpected counts: %+v", r)
			}
			if !bytes.Equal(f.data, comparisonFile(t, f.recorderFile)) {
				t.Fatal("recorder changed")
			}
		})
	}
}

func TestFleetCompareChecksTheReportCompanion(t *testing.T) {
	f := newComparisonFixture(t, 0)
	f.sign(t)
	testsignedexport.Check(t, signedexport.FleetReport, f.options.report, func(pin string) (string, error) {
		f.options.reportMLDSAPin = pin
		result, err := f.run(t, t.Context())
		if err != nil {
			if errors.Is(err, errComparisonPartial) {
				t.Error("a refused report still produced a comparison")
			}
			return "", err
		}
		if result.Status != comparisonMatched {
			t.Errorf("comparison: %+v", result)
		}
		return signedexport.Checked(pin), nil
	})

	for _, blank := range []string{"", "   "} {
		cmd := fleetCompareCmd()
		cmd.SetArgs([]string{"--" + signedexport.PinFlag + "=" + blank})
		cmd.SilenceErrors = true
		if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "--"+signedexport.PinFlag+" requires") {
			t.Errorf("blank pin %q was accepted: %v", blank, err)
		}
	}
}

func TestFleetCompareReadAndWriteFailures(t *testing.T) {
	f := newComparisonFixture(t, 1)
	f.sign(t)
	for _, role := range []string{"report", "recorder"} {
		t.Run("linked "+role+" pin", func(t *testing.T) {
			linked := f
			pin := &linked.options.reportKey
			if role == "recorder" {
				pin = &linked.options.recorderKey
			}
			path := filepath.Join(t.TempDir(), "private-alias.pub")
			if err := os.Symlink(*pin, path); err != nil {
				t.Skipf("symlinks unavailable: %v", err)
			}
			*pin = path
			_, err := linked.run(t, t.Context())
			if !errors.Is(err, recorder.ErrEvidenceRefused) || !strings.Contains(err.Error(), "--"+role+"-key") ||
				!strings.Contains(err.Error(), "symlink") || strings.Contains(err.Error(), filepath.Base(path)) {
				t.Fatalf("linked pin needs a safe, actionable refusal: %v", err)
			}
		})
	}
	t.Run("oversized pin", func(t *testing.T) {
		large := f
		large.options.reportKey = filepath.Join(t.TempDir(), "large.pub")
		writeComparisonFile(t, large.options.reportKey, bytes.Repeat([]byte{' '}, maxReceiptInventoryBytes+1))
		_, err := large.run(t, t.Context())
		if !errors.Is(err, recorder.ErrEvidenceReadLimitExceeded) || !strings.Contains(err.Error(), "--report-key") {
			t.Fatalf("expected pin size refusal: %v", err)
		}
	})
	t.Run("linked report", func(t *testing.T) {
		linked := f
		linked.options.report = filepath.Join(t.TempDir(), "alias.json")
		if err := os.Symlink(f.options.report, linked.options.report); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		if _, err := linked.run(t, t.Context()); err == nil || errors.Is(err, errComparisonPartial) {
			t.Fatalf("linked report: %v", err)
		}
	})
	t.Run("write", func(t *testing.T) {
		cmd := fleetCompareCmd()
		cmd.SetContext(t.Context())
		cmd.SetOut(failingWriter{})
		if err := runFleetCompare(cmd, f.options); err == nil || !strings.Contains(err.Error(), "write comparison") {
			t.Fatalf("output failure: %v", err)
		}
	})
	t.Run("unavailable pinned key", func(t *testing.T) {
		missing := f
		missing.options.recorderKey = filepath.Join(t.TempDir(), "missing.pub")
		if _, err := missing.run(t, t.Context()); err == nil || errors.Is(err, errComparisonPartial) {
			t.Fatalf("missing pin: %v", err)
		}
	})
	t.Run("malformed source", func(t *testing.T) {
		broken := newComparisonFixture(t, 1)
		broken.sign(t)
		// The second case ends a partial record with a newline. Neither a
		// different session nor a different directory can fix the record.
		for _, data := range [][]byte{
			[]byte("invalid line\n"),
			append(bytes.Clone(broken.data[:len(broken.data)-20]), '\n'),
		} {
			writeComparisonFile(t, broken.recorderFile, data)
			if _, err := broken.run(t, t.Context()); !errors.Is(err, recorder.ErrEvidenceRefused) ||
				errors.Is(err, recorder.ErrTornTail) || strings.Contains(err.Error(), "--session") {
				t.Fatalf("malformed source: %v", err)
			}
		}
	})
	t.Run("cancel during read", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		loc := recorder.EvidenceLocation{Root: f.options.recorderDir, Dir: f.options.recorderDir}
		walk := comparisonHistory(ctx, loc, f.options.session)
		if err := walk(func(recorder.Entry, []byte) error { return errors.New("unexpected entry") }); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled: %v", err)
		}
	})
	t.Run("symlinked copy", func(t *testing.T) {
		linked := f
		linked.options.recorderDir = t.TempDir()
		if err := os.Symlink(f.recorderFile, filepath.Join(linked.options.recorderDir, filepath.Base(f.recorderFile))); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		if _, err := linked.run(t, t.Context()); err == nil || errors.Is(err, errComparisonPartial) {
			t.Fatalf("linked copy: %v", err)
		}
		linked.options.recorderDir = filepath.Join(t.TempDir(), "root")
		if err := os.Symlink(f.options.recorderDir, linked.options.recorderDir); err != nil {
			t.Fatal(err)
		}
		if _, err := linked.run(t, t.Context()); err == nil || errors.Is(err, errComparisonPartial) {
			t.Fatalf("linked root: %v", err)
		}
	})
}

func TestFleetCompareBindsBothReads(t *testing.T) {
	f := newComparisonFixture(t, 1)
	key, err := comparisonPublicKey("--recorder-key", f.options.recorderKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := f.options.recorderDir
	history := comparisonHistory(t.Context(), recorder.EvidenceLocation{Root: dir, Dir: dir}, f.options.session)
	batches := f.statement.Predicate.SourceBatches
	for _, tc := range []struct {
		name     string
		failPass int
		want     error
	}{
		{"lookahead failed after seal", 1, context.Canceled},
		{"verification failed after seal", 2, context.Canceled},
		{"same signatures different bytes", 0, recorder.ErrEvidenceChanged},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reads int
			walk := func(visit func(recorder.Entry, []byte) error) error {
				reads++
				pass := reads
				err := history(func(entry recorder.Entry, line []byte) error {
					if tc.failPass == 0 && pass == 1 && entry.Sequence == 1 {
						// Equivalent JSON, different payload digest.
						line = bytes.Replace(line, []byte("{"), []byte("{ "), 1)
					}
					return visit(entry, line)
				})
				if err == nil && pass == tc.failPass {
					return context.Canceled
				}
				return err
			}
			var r comparisonResult
			if err := r.verifyHistory(t.Context(), walk, dir, key, batches); !errors.Is(err, tc.want) || reads != 2 {
				t.Fatalf("read %d times, got %v, want %v", reads, err, tc.want)
			}
		})
	}
	var r comparisonResult
	if err := r.verifyHistory(t.Context(), history, dir, key, batches); err != nil {
		t.Fatal(err)
	}
	if err := r.verifyHistory(t.Context(), history, dir, key, batches); !errors.Is(err, recorder.ErrEvidenceRefused) {
		t.Fatalf("accepted the same run twice: %v", err)
	}
}

// Drive just the range join with synthetic, unsigned entries.
type comparisonFixtureRun struct {
	entries []recorder.Entry
	lines   [][]byte
}

func (run comparisonFixtureRun) account(r *comparisonResult, batches []fleetreceipt.SourceBatch) error {
	walk := comparisonWalk(func(visit func(recorder.Entry, []byte) error) error {
		for i, e := range run.entries {
			if err := visit(e, run.lines[i]); err != nil {
				return err
			}
		}
		return nil
	})
	next, stop := iter.Pull2(walk.boundaries)
	defer stop()
	if _, err, ok := next(); err != nil || !ok {
		return errors.New("expected a fixture opening")
	}
	if err := r.account(walk, batches, next, func(recorder.Entry) error { return nil }); err != nil {
		return err
	}
	r.finish()
	return nil
}

func TestFleetCompareUncheckpointedTail(t *testing.T) {
	// Sequence zero was left behind on restart. Only entries after the
	// checkpoint belong to the unfinished tail.
	detail, err := json.Marshal(recorder.CheckpointDetail{FirstSeq: 1, LastSeq: 1, EntryCount: 1})
	if err != nil {
		t.Fatal(err)
	}
	run := comparisonFixtureRun{
		entries: []recorder.Entry{{}, {Sequence: 1}, {Sequence: 2, Type: "checkpoint", RawDetail: detail}, {Sequence: 3}, {Sequence: 4}},
		lines:   make([][]byte, 5),
	}
	type tailRange struct {
		First   uint64 `json:"first_seq"`
		Last    uint64 `json:"last_seq"`
		Entries int    `json:"entries"`
	}
	for _, tc := range []struct {
		name          string
		length, total int
		want          tailRange
	}{
		{"before first checkpoint", 1, 1, tailRange{0, 0, 1}},
		{"interior gap only", 3, 1, tailRange{}},
		{"gap and tail", 5, 3, tailRange{3, 4, 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			part := run
			part.entries = run.entries[:tc.length]
			var result comparisonResult
			if err := part.account(&result, nil); err != nil {
				t.Fatal(err)
			}
			data, err := json.Marshal(result)
			if err != nil {
				t.Fatal(err)
			}
			var output struct {
				Tail *tailRange `json:"uncheckpointed_tail"`
			}
			if err := json.Unmarshal(data, &output); err != nil {
				t.Fatal(err)
			}
			if (output.Tail != nil) != (tc.want.Entries != 0) || (output.Tail != nil && *output.Tail != tc.want) ||
				result.Uncheckpointed.Entries != tc.total || result.Status == comparisonMatched {
				t.Fatalf("unexpected comparison: %s", data)
			}
		})
	}
}

func TestFleetComparePositionsAndOverlaps(t *testing.T) {
	// Exercise the range join independently of the signed fixture. Five
	// two-entry spans and a tail give both lists more than one boundary.
	var run comparisonFixtureRun
	for i := 0; i < 5; i++ {
		seq := uint64(2 * i)
		detail, err := json.Marshal(recorder.CheckpointDetail{FirstSeq: seq, LastSeq: seq, EntryCount: 1})
		if err != nil {
			t.Fatal(err)
		}
		run.entries = append(run.entries, recorder.Entry{Sequence: seq}, recorder.Entry{Sequence: seq + 1, Type: "checkpoint", RawDetail: detail, Hash: fmt.Sprint(i)})
		run.lines = append(run.lines, []byte("record\n"), []byte("checkpoint\n"))
	}
	run.entries = append(run.entries, recorder.Entry{Sequence: 10})
	run.lines = append(run.lines, []byte("tail\n"))
	data := []byte("record\ncheckpoint\n")
	digest := sha256.Sum256(data)
	match := func(i int) fleetreceipt.SourceBatch {
		return fleetreceipt.SourceBatch{SeqStart: run.entries[2*i].Sequence, SeqEnd: run.entries[2*i+1].Sequence, EventCount: 2, SegmentTailHash: fmt.Sprint(i), PayloadSHA256: hex.EncodeToString(digest[:]), PayloadBytes: uint64(len(data))}
	}
	r := comparisonResult{ReportBatches: 2}
	if err := run.account(&r, []fleetreceipt.SourceBatch{match(1), match(3)}); err != nil {
		t.Fatal(err)
	}
	pos := r.LocalOnlyPosition
	if r.Recorded.Entries != 11 || r.Matched.Entries != 4 || r.MatchedBatches != 2 || r.LocalOnly.Entries != 6 || r.Uncheckpointed.Entries != 1 || pos == nil || pos.Before.Entries != 2 || pos.Between.Entries != 2 || pos.After.Entries != 2 {
		t.Fatalf("positions: %+v", r)
	}
	r = comparisonResult{ReportBatches: 4}
	if err := run.account(&r, []fleetreceipt.SourceBatch{{SeqStart: 0, SeqEnd: 0}, {SeqStart: 1, SeqEnd: 1}, {SeqStart: 2, SeqEnd: 7}, match(4)}); err != nil {
		t.Fatal(err)
	}
	if r.ConflictingBatches != 3 || r.Conflicting.Checkpoints != 4 || r.MatchedBatches != 1 || r.ReportOnlyBatches != 0 || r.Uncheckpointed.Entries != 1 || r.LocalOnlyPosition != nil {
		t.Fatalf("range counted twice: %+v", r)
	}
	// Only a signed opening may sit outside a batch. Any other leading record
	// the batch omits is a conflict, even when the remaining bytes match.
	data = []byte("checkpoint\n")
	digest = sha256.Sum256(data)
	b := match(1)
	b.SeqStart, b.EventCount, b.PayloadSHA256, b.PayloadBytes = b.SeqEnd, 1, hex.EncodeToString(digest[:]), uint64(len(data))
	r = comparisonResult{ReportBatches: 1}
	if err := run.account(&r, []fleetreceipt.SourceBatch{b}); err != nil {
		t.Fatal(err)
	}
	if r.ConflictingBatches != 1 || r.Conflicting.Entries != 2 || r.OpeningOutsideBatch.Entries != 0 || r.MatchedBatches != 0 {
		t.Fatalf("trimmed a record that is not an opening: %+v", r)
	}
	for _, detail := range []recorder.CheckpointDetail{
		{},
		{FirstSeq: 1, LastSeq: 2, EntryCount: 2}, // starts inside the previous span
		{FirstSeq: 3, LastSeq: 2},                // inverted
		{FirstSeq: 2, LastSeq: 3, EntryCount: 1}, // ends too late
		{FirstSeq: 2, LastSeq: 2, EntryCount: 2}, // wrong count
	} {
		raw, err := json.Marshal(detail)
		if err != nil {
			t.Fatal(err)
		}
		run.entries[3].RawDetail = raw
		if err := run.account(&comparisonResult{}, nil); err == nil {
			t.Fatalf("accepted incorrect checkpoint span: %+v", detail)
		}
	}
}

// Every batch can match while the run is still not accounted for. Neither
// case below has a difference, so only its own condition keeps it from a match.
func TestFleetCompareMatchedBatchesAreNotEnough(t *testing.T) {
	// A recorder cut back to a checkpoint looks the same as one that never
	// recorded more. Without a proven end the selection stays partial.
	t.Run("unproven end", func(t *testing.T) {
		f := newComparisonFixture(t, 1)
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		f.options.recorderDir = t.TempDir()
		writeComparisonFile(t, f.options.recorderKey, []byte(hex.EncodeToString(pub)))
		rec, err := recorder.New(recorder.Config{Enabled: true, Dir: f.options.recorderDir, SignCheckpoints: true}, nil, priv)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rec.Close() })
		e := receipt.NewEmitter(receipt.EmitterConfig{Recorder: rec, Session: f.options.session, PrivKey: priv, ConfigHash: "example", Principal: "example", Actor: "example"})
		if err := errors.Join(e.EmitSessionOpen(), rec.Close()); err != nil {
			t.Fatal(err)
		}
		data := comparisonFile(t, filepath.Join(f.options.recorderDir, filepath.Base(f.recorderFile)))
		written, err := recorder.ReadEntriesFromReader(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		b := &f.statement.Predicate.SourceBatches[0]
		b.SeqStart, b.SeqEnd, b.EventCount = 0, written[len(written)-1].Sequence, uint64(len(written))
		b.PayloadSHA256, b.PayloadBytes = hex.EncodeToString(sum[:]), uint64(len(data))
		b.SegmentTailHash = written[len(written)-1].Hash
		f.sign(t)
		r, err := f.run(t, t.Context())
		if !errors.Is(err, errComparisonPartial) || r.Status != comparisonPartial || r.LocalEndProven ||
			r.MatchedBatches != 1 || r.Matched.Entries != r.Recorded.Entries {
			t.Fatalf("unproven end: %+v, %v", r, err)
		}
	})
	// A proven end doesn't vouch for records that no checkpoint span holds.
	t.Run("interior records without a checkpoint", func(t *testing.T) {
		detail, err := json.Marshal(recorder.CheckpointDetail{FirstSeq: 1, LastSeq: 1, EntryCount: 1})
		if err != nil {
			t.Fatal(err)
		}
		run := comparisonFixtureRun{
			entries: []recorder.Entry{{}, {Sequence: 1}, {Sequence: 2, Type: "checkpoint", RawDetail: detail, Hash: "tail"}},
			lines:   [][]byte{[]byte("left\n"), []byte("record\n"), []byte("checkpoint\n")},
		}
		data := []byte("record\ncheckpoint\n")
		sum := sha256.Sum256(data)
		f := newComparisonFixture(t, 1)
		p := f.statement.Predicate
		b := &p.SourceBatches[0]
		b.SeqStart, b.SeqEnd, b.EventCount = 1, 2, 2
		b.PayloadSHA256, b.PayloadBytes, b.SegmentTailHash = hex.EncodeToString(sum[:]), uint64(len(data)), "tail"
		r := comparisonResult{LocalEndProven: true, ReportBatches: 1}
		err = run.account(&r, p.SourceBatches)
		if err != nil || r.Status != comparisonPartial || r.MatchedBatches != 1 || r.Uncheckpointed.Entries != 1 || r.LocalOnly.Entries != 0 {
			t.Fatalf("interior gap: %+v, %v", r, err)
		}
	})
}

// Leave each JSON value intact but change the exact payload, including
// line endings. The complete run spans two files and exceeds 8 MiB.
func TestFleetCompareLargeRotation(t *testing.T) {
	f := newComparisonFixture(t, 1)
	f.sign(t)
	lines := bytes.Split(bytes.TrimSuffix(f.data, []byte{'\n'}), []byte{'\n'})
	for i, line := range lines {
		lines[i] = append(append(bytes.Clone(line), bytes.Repeat([]byte{' '}, recorder.MaxEntryLineBytes-len(line))...), '\r', '\n')
	}
	writeComparisonFile(t, f.recorderFile, bytes.Join(lines[:4], nil))
	next := filepath.Join(f.options.recorderDir, "evidence-"+f.options.session+"-4.jsonl")
	writeComparisonFile(t, next, bytes.Join(lines[4:], nil))
	r, err := f.run(t, t.Context())
	if !errors.Is(err, errComparisonPartial) || !isComparisonConflict(r) || !r.LocalEndProven {
		t.Fatalf("expected a different payload with intact signatures: %+v, %v", r, err)
	}
	payload := bytes.Join(lines[1:], nil)
	sum := sha256.Sum256(payload)
	b := &f.statement.Predicate.SourceBatches[0]
	b.PayloadBytes, b.PayloadSHA256 = uint64(len(payload)), hex.EncodeToString(sum[:])
	f.sign(t)
	r, err = f.run(t, t.Context())
	if err != nil || r.Status != comparisonMatched || !r.LocalEndProven || r.Matched.Entries != 7 {
		t.Fatalf("large exact recording: %+v, %v", r, err)
	}
}

func TestFleetCompareRetainedRuns(t *testing.T) {
	f := newComparisonFixture(t, 1)
	f.sign(t)
	for i := range recorder.MaxEvidenceReadDirectoryEntries {
		writeComparisonFile(t, filepath.Join(f.options.recorderDir, fmt.Sprintf("writer-run-%d.lock", i)), nil)
	}
	r, err := f.run(t, t.Context())
	if err != nil || r.Status != comparisonMatched || r.MatchedBatches != 1 {
		t.Fatalf("unrelated runs changed the result: %+v, %v", r, err)
	}
}

func TestFleetCompareEmptyRotation(t *testing.T) {
	f := newComparisonFixture(t, 1)
	f.sign(t)
	// Rotation can create a shard before the first record reaches disk.
	// The five records before it have no checkpoint or signed end.
	writeComparisonFile(t, f.recorderFile, bytes.Join(bytes.SplitAfterN(f.data, []byte{'\n'}, 6)[:5], nil))
	tail := filepath.Join(f.options.recorderDir, "evidence-"+f.options.session+"-5.jsonl")
	writeComparisonFile(t, tail, nil)
	r, err := f.run(t, t.Context())
	if !errors.Is(err, errComparisonPartial) || r.Recorded.Entries != 5 || r.Uncheckpointed.Entries != 5 || r.LocalEndProven || r.MatchedBatches != 0 {
		t.Fatalf("empty trailing shard: %+v, %v", r, err)
	}
	if info, statErr := os.Stat(tail); statErr != nil || info.Size() != 0 {
		t.Fatal("comparison changed the empty file")
	}
	writeComparisonFile(t, filepath.Join(f.options.recorderDir, "evidence-"+f.options.session+"-6.jsonl"), nil)
	if _, err := f.run(t, t.Context()); err == nil || errors.Is(err, errComparisonPartial) {
		t.Fatalf("accepted a gap in rotation: %v", err)
	}
}

// Name why there is no verdict. A wrong pin or path must not look like an
// unstable copy, because recopying the evidence cannot fix either one.
func TestFleetCompareFailureReasons(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*testing.T, *fleetCompareOptions)
		want   error
	}{
		{"wrong recorder pin", func(_ *testing.T, o *fleetCompareOptions) { o.recorderKey = o.reportKey }, errComparisonRecorder},
		{"missing report", func(_ *testing.T, o *fleetCompareOptions) { o.report += "-missing" }, fs.ErrNotExist},
		{"missing recorder", func(_ *testing.T, o *fleetCompareOptions) { o.recorderDir += "-missing" }, fs.ErrNotExist},
		{"linked report", func(t *testing.T, o *fleetCompareOptions) { o.report = comparisonLink(t, o.report) }, recorder.ErrEvidenceRefused},
		{"linked recorder", func(t *testing.T, o *fleetCompareOptions) { o.recorderDir = comparisonLink(t, o.recorderDir) }, recorder.ErrEvidenceRefused},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newComparisonFixture(t, 1)
			f.sign(t)
			tc.change(t, &f.options)
			if _, err := f.run(t, t.Context()); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
	// The shared verifier reports unsigned checkpoints as an unproven end.
	// Counts here rely on signed ranges, so the comparison refuses them.
	t.Run("unsigned checkpoint in an interrupted run", func(t *testing.T) {
		f := newComparisonFixture(t, 1)
		f.sign(t)
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		writeComparisonFile(t, f.options.recorderKey, []byte(hex.EncodeToString(pub)))
		for signed, want := range map[bool]error{true: errComparisonPartial, false: errComparisonRecorder} {
			f.options.recorderDir = t.TempDir()
			rec, err := recorder.New(recorder.Config{Enabled: true, Dir: f.options.recorderDir, SignCheckpoints: signed}, nil, priv)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = rec.Close() })
			e := receipt.NewEmitter(receipt.EmitterConfig{Recorder: rec, Session: f.options.session, PrivKey: priv, ConfigHash: "example", Principal: "example", Actor: "example"})
			if err := errors.Join(e.EmitSessionOpen(), rec.Close()); err != nil {
				t.Fatal(err)
			}
			if _, err := f.run(t, t.Context()); !errors.Is(err, want) {
				t.Fatalf("signed=%v: got %v, want %v", signed, err, want)
			}
		}
	})
	// Counting parses a receipt before the shared verifier reports on the
	// run. That order must not turn the refusal into a bad copy.
	t.Run("unreadable receipt in an intact chain", func(t *testing.T) {
		f := newComparisonFixture(t, 1)
		f.sign(t)
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		writeComparisonFile(t, f.options.recorderKey, []byte(hex.EncodeToString(pub)))
		f.options.recorderDir = t.TempDir()
		rec, err := recorder.New(recorder.Config{Enabled: true, Dir: f.options.recorderDir, SignCheckpoints: true}, nil, priv)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rec.Close() })
		entry := recorder.Entry{SessionID: f.options.session, Type: "action_receipt", Transport: "fetch", Summary: "example", Detail: map[string]any{"unknown_field": "example"}}
		if err := errors.Join(rec.Record(entry), rec.Close()); err != nil {
			t.Fatal(err)
		}
		if _, err := f.run(t, t.Context()); !errors.Is(err, errComparisonRecorder) {
			t.Fatalf("got %v, want %v", err, errComparisonRecorder)
		}
	})
}

func comparisonLink(t *testing.T, target string) string {
	t.Helper()
	link := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	return link
}

func TestFleetCompareLicenseAndFlags(t *testing.T) {
	installFleetLicense(t)
	f := newComparisonFixture(t, 1)
	f.sign(t)
	o := f.options
	args := []string{
		"compare", "--report", o.report, "--report-key", o.reportKey, "--recorder-dir", o.recorderDir,
		"--recorder-key", o.recorderKey, "--org-id", o.orgID, "--fleet-id", o.fleetID, "--instance-id", o.instanceID, "--session", o.session,
	}
	for _, badCRL := range []bool{false, true} {
		cmd := fleetCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&bytes.Buffer{})
		if badCRL {
			args = append(args, "--license-crl-file", o.report)
		}
		cmd.SetArgs(args)
		err := cmd.ExecuteContext(t.Context())
		if badCRL {
			if err == nil || out.Len() != 0 {
				t.Fatalf("revocation input ignored: %v", err)
			}
			continue
		}
		var r comparisonResult
		if err != nil || json.Unmarshal(out.Bytes(), &r) != nil || r.Status != comparisonMatched {
			t.Fatalf("licensed comparison: %v", err)
		}
	}
}

func TestFleetCompareRefusesReceiptV3(t *testing.T) {
	testreceipt.EachV3(t, func(t *testing.T, dir, _ string) {
		f := newComparisonFixture(t, 1)
		f.sign(t)
		f.options.recorderDir = dir
		_, err := f.run(t, t.Context())
		testreceipt.RequiresV3Refusal(t, err, "conductor fleet compare", "fleet comparisons")
	})
}

func TestFleetCompareLicenseGate(t *testing.T) {
	t.Setenv(license.EnvLicenseKey, "")
	t.Setenv(license.EnvLicensePublicKey, "")
	t.Setenv(license.EnvLicenseCRLFile, "")
	cmd := fleetCompareCmd()
	cmd.SetArgs([]string{"--report", "missing"})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetOut(&bytes.Buffer{})
	if err := cmd.Execute(); !errors.Is(err, license.ErrFleetLicenseRequired) {
		t.Fatalf("license gate: %v", err)
	}
}

func TestFleetCompareReportDispositions(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(p *fleetreceipt.Predicate)
		check  func(comparisonResult) bool
	}{
		{"other session", func(p *fleetreceipt.Predicate) { p.SourceBatches[0].Chain.SessionID = "other-run" }, func(r comparisonResult) bool { return r.LocalOnly.Entries == 8 && r.ReportBatches == 0 }},
		{"count", func(p *fleetreceipt.Predicate) { p.SourceBatches[0].EventCount++ }, isComparisonConflict},
		{"bytes", func(p *fleetreceipt.Predicate) { p.SourceBatches[0].PayloadBytes++ }, isComparisonConflict},
		{"digest", func(p *fleetreceipt.Predicate) { p.SourceBatches[0].PayloadSHA256 = strings.Repeat("b", 64) }, isComparisonConflict},
		{"tail", func(p *fleetreceipt.Predicate) { p.SourceBatches[0].SegmentTailHash = strings.Repeat("c", 64) }, isComparisonConflict},
		{"range", func(p *fleetreceipt.Predicate) { p.SourceBatches[0].SeqEnd++ }, isComparisonConflict},
		{"report only", func(p *fleetreceipt.Predicate) { p.SourceBatches[0].SeqStart = 10; p.SourceBatches[0].SeqEnd = 16 }, func(r comparisonResult) bool { return r.ReportOnlyBatches == 1 && r.LocalOnly.Entries == 8 }},
		{"drops", func(p *fleetreceipt.Predicate) {
			p.SourceBatches[0].DroppedCount = 5
			p.Completeness.DroppedObservedActions = 5
		}, func(r comparisonResult) bool {
			return r.Status == comparisonPartial && r.DeclaredDrops == 5 && r.Matched.Entries == 7 && r.LocalOnly.Entries == 0
		}},
		{"prior report", func(p *fleetreceipt.Predicate) { p.History = nil }, func(r comparisonResult) bool { return r.Status == comparisonPartial && r.Retention.HistoryUnknown }},
		{"unknown history", func(p *fleetreceipt.Predicate) { p.History.Retention.HistoryUnknown = true }, func(r comparisonResult) bool { return r.Status == comparisonPartial && r.MatchedBatches == 1 }},
		{"pruned", func(p *fleetreceipt.Predicate) { p.History.Retention.PrunedBefore = p.ReportWindow.Start }, func(r comparisonResult) bool { return r.Status == comparisonPartial && r.Retention.PrunedBefore != "" }},
		{"exclusive end", func(p *fleetreceipt.Predicate) { p.SourceBatches[0].ReceivedAt = p.ReportWindow.End }, func(r comparisonResult) bool { return r.Status == comparisonPartial && r.OutsideWindowBatches == 1 }},
		{"before start", func(p *fleetreceipt.Predicate) { p.SourceBatches[0].ReceivedAt = "2026-06-13T10:59:59.999Z" }, func(r comparisonResult) bool { return r.Status == comparisonPartial && r.OutsideWindowBatches == 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newComparisonFixture(t, 1)
			tc.change(&f.statement.Predicate)
			f.sign(t)
			r, err := f.run(t, t.Context())
			if !errors.Is(err, errComparisonPartial) || !tc.check(r) {
				t.Fatalf("comparison: %+v, %v", r, err)
			}
		})
	}
}

func isComparisonConflict(r comparisonResult) bool {
	return r.Status == comparisonDifferences && r.ConflictingBatches == 1 && r.Conflicting.Entries == 8 && r.Matched.Entries == 0
}

func TestFleetCompareRequiresFullPayload(t *testing.T) {
	f := newComparisonFixture(t, 2)
	f.sign(t)
	r, err := f.run(t, t.Context())
	if !errors.Is(err, errComparisonPartial) || !isComparisonConflict(r) || r.OpeningOutsideBatch.Entries != 0 {
		t.Fatalf("missing action: %+v, %v", r, err)
	}
}

func TestFleetCompareShardSelection(t *testing.T) {
	f := newComparisonFixture(t, 1)
	p := &f.statement.Predicate
	b := p.SourceBatches[0]
	b.ReceivedAt = p.ReportWindow.Start
	p.SourceBatches[0] = b
	p.History.Sessions = append(p.History.Sessions, fleetreceipt.ObservedChain{InstanceID: b.InstanceID, Chain: *b.Chain, FirstReceived: b.ReceivedAt, LastReceived: b.ReceivedAt, SeqStart: b.SeqStart, SeqEnd: b.SeqEnd, RetainedBackfill: true})
	f.sign(t)
	f.options.recorderDir = t.TempDir()
	epoch := filepath.Join(f.options.recorderDir, "epochs", "000001")
	if err := os.MkdirAll(epoch, 0o750); err != nil {
		t.Fatal(err)
	}
	parts := bytes.SplitAfterN(f.data, []byte{'\n'}, 5)
	name := "evidence-" + f.options.session
	writeComparisonFile(t, filepath.Join(epoch, name+"-4.jsonl"), parts[4])
	writeComparisonFile(t, filepath.Join(epoch, name+"-0.jsonl"), bytes.Join(parts[:4], nil))
	r, err := f.run(t, t.Context())
	if err != nil || r.Status != comparisonMatched || r.OutsideWindowBatches != 0 || !r.RetainedBackfill {
		t.Fatalf("sharded: %+v, %v", r, err)
	}
	writeComparisonFile(t, filepath.Join(f.options.recorderDir, name+"-0.jsonl"), f.data)
	if _, err := f.run(t, t.Context()); err == nil || errors.Is(err, errComparisonPartial) {
		t.Fatal("accepted duplicate run across epochs")
	}
}

func TestFleetCompareUnmatchedAndInterrupted(t *testing.T) {
	t.Run("report only", func(t *testing.T) {
		f := newComparisonFixture(t, 1)
		f.sign(t)
		f.options.recorderDir = t.TempDir()
		r, err := f.run(t, t.Context())
		if !errors.Is(err, errComparisonPartial) || r.ReportOnlyBatches != 1 || r.Recorded.Entries != 0 || r.LocalEndProven {
			t.Fatalf("%+v, %v", r, err)
		}
	})
	t.Run("report only beside another run", func(t *testing.T) {
		f := newComparisonFixture(t, 1)
		f.statement.Predicate.SourceBatches[0].Chain.SessionID = "other-run"
		f.sign(t)
		f.options.session = "other-run"
		r, err := f.run(t, t.Context())
		if !errors.Is(err, errComparisonPartial) || r.Status != comparisonDifferences || r.ReportOnlyBatches != 1 || r.Recorded.Entries != 0 {
			t.Fatalf("%+v, %v", r, err)
		}
	})
	t.Run("different follower", func(t *testing.T) {
		f := newComparisonFixture(t, 1)
		f.sign(t)
		f.options.instanceID = "another-follower"
		r, err := f.run(t, t.Context())
		if !errors.Is(err, errComparisonPartial) || r.ReportBatches != 0 || r.LocalOnly.FetchActions != 2 {
			t.Fatalf("%+v, %v", r, err)
		}
	})
	t.Run("invalid session selection", func(t *testing.T) {
		f := newComparisonFixture(t, 1)
		f.sign(t)
		f.options.session = "folder/" + f.options.session
		if _, err := f.run(t, t.Context()); err == nil || errors.Is(err, errComparisonPartial) ||
			!strings.Contains(err.Error(), "--session") || !strings.Contains(err.Error(), "--recorder-dir") {
			t.Fatalf("expected selection guidance: %v", err)
		}
	})
	t.Run("interrupted within a record", func(t *testing.T) {
		f := newComparisonFixture(t, 1)
		f.sign(t)
		for _, missing := range []int{1, 20} {
			incomplete := f.data[:len(f.data)-missing]
			writeComparisonFile(t, f.recorderFile, incomplete)
			if _, err := f.run(t, t.Context()); !errors.Is(err, recorder.ErrTornTail) || !errors.Is(err, recorder.ErrEvidenceRefused) {
				t.Fatalf("missing %d bytes: %v", missing, err)
			}
			if !bytes.Equal(comparisonFile(t, f.recorderFile), incomplete) {
				t.Fatal("comparison changed an incomplete record")
			}
		}
	})
	t.Run("interrupted before checkpoint", func(t *testing.T) {
		f := newComparisonFixture(t, 1)
		f.sign(t)
		writeComparisonFile(t, f.recorderFile, bytes.Join(bytes.SplitAfterN(f.data, []byte{'\n'}, 6)[:5], nil))
		r, err := f.run(t, t.Context())
		if !errors.Is(err, errComparisonPartial) || r.LocalEndProven || r.Uncheckpointed.Entries != 5 || r.Uncheckpointed.FetchActions != 2 || r.Uncheckpointed.FetchDecisions != 2 || r.ReportOnlyBatches != 1 {
			t.Fatalf("%+v, %v", r, err)
		}
	})
}

func TestFleetCompareClosedGroupMember(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := newComparisonFixture(t, 1)
	o := &f.options
	o.recorderDir = t.TempDir()
	pin := hex.EncodeToString(pub)
	writeComparisonFile(t, o.recorderKey, []byte(pin))
	rec, err := recorder.New(recorder.Config{Enabled: true, Dir: o.recorderDir, SignCheckpoints: true}, nil, priv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close() })
	set, err := receipt.OpenInitialReceiptShardSet(receipt.EmitterConfig{
		Recorder: rec, PrivKey: priv, ConfigHash: "example", Principal: "example", Actor: "example",
	}, recorder.DefaultSessionBase, 2, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range set.Emitters() {
		if err := e.EmitDurable(receipt.EmitOpts{
			ActionID: receipt.NewActionID(), Verdict: config.ActionAllow, Transport: "fetch",
			Method: http.MethodGet, Target: "https://api.vendor.example/",
		}); err != nil {
			t.Fatal(err)
		}
		if err := e.EmitSessionClose("graceful_shutdown"); err != nil {
			t.Fatal(err)
		}
		if err := e.EmitTranscriptRoot(e.Session()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := set.PublishClose(); err != nil {
		t.Fatal(err)
	}
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}
	open, _ := set.Opening()
	if result := receipt.VerifyReceiptGroup(o.recorderDir, open.GroupID, []string{pin}); result.Verdict != receipt.GroupValid {
		t.Fatalf("group fixture: %s", result.Error)
	}
	// Select the second member. The first two entries sign the group
	// opening. The signed session_open also precedes observer attachment.
	o.session = open.Shards[1].SessionID
	// Unrelated retained writer locks must not exhaust a display limit
	// before the group verifier checks this member and its sibling.
	for i := range recorder.MaxEvidenceReadDirectoryEntries {
		writeComparisonFile(t, filepath.Join(o.recorderDir, fmt.Sprintf("writer-run-%d.lock", i)), nil)
	}
	file := func(index int) string {
		return filepath.Join(o.recorderDir, "evidence-"+open.Shards[index].SessionID+"-0.jsonl")
	}
	data := comparisonFile(t, file(1))
	entries, err := recorder.ReadEntriesFromReader(bytes.NewReader(data))
	if err != nil || len(entries) < 6 || entries[0].Type != recorder.GroupGateEntryType ||
		entries[1].Type != "checkpoint" || !isSessionOpening(entries[2]) {
		t.Fatalf("unexpected opening records: %v", err)
	}
	payload := bytes.SplitAfterN(data, []byte{'\n'}, 4)[3]
	sum := sha256.Sum256(payload)
	b := &f.statement.Predicate.SourceBatches[0]
	b.Chain.SessionID = o.session
	b.SeqStart, b.SeqEnd, b.EventCount = 3, entries[len(entries)-1].Sequence, uint64(len(entries[3:]))
	b.PayloadBytes, b.PayloadSHA256 = uint64(len(payload)), hex.EncodeToString(sum[:])
	b.SegmentTailHash = entries[len(entries)-1].Hash
	f.sign(t)
	r, err := f.run(t, t.Context())
	if !errors.Is(err, errComparisonPartial) || !r.LocalEndProven || r.MatchedBatches != 1 ||
		r.Matched.FetchActions != 1 || r.Matched.Checkpoints != 1 || r.Recorded.Checkpoints != 2 ||
		r.LocalOnly != (comparisonCounts{Entries: 2, Checkpoints: 1, GroupOpenings: 1}) ||
		r.LocalOnlyPosition == nil || r.LocalOnlyPosition.Before != r.LocalOnly ||
		r.OpeningOutsideBatch != (comparisonCounts{Entries: 1, Actions: 1, SessionActions: 1}) {
		t.Fatalf("group selection: %v, matched %d, local only %+v", err, r.MatchedBatches, r.LocalOnly)
	}
	// A familiar tail alone cannot attest the earlier records.
	b.SeqStart++
	b.EventCount--
	payload = bytes.SplitAfterN(payload, []byte{'\n'}, 2)[1]
	sum = sha256.Sum256(payload)
	b.PayloadBytes, b.PayloadSHA256 = uint64(len(payload)), hex.EncodeToString(sum[:])
	f.sign(t)
	r, err = f.run(t, t.Context())
	if !errors.Is(err, errComparisonPartial) || r.MatchedBatches != 0 || r.ConflictingBatches != 1 || r.Conflicting.FetchActions != 1 {
		t.Fatalf("counted a partial span as present: %v, %+v", err, r)
	}
	closeName, err := receipt.ReceiptGroupFileName(open.GroupID, "close")
	if err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{"sibling": file(0), "close": filepath.Join(o.recorderDir, closeName)} {
		t.Run(name, func(t *testing.T) {
			aside := filepath.Join(t.TempDir(), "held")
			if err := os.Rename(path, aside); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := os.Rename(aside, path); err != nil {
					t.Error(err)
				}
			})
			if _, err := f.run(t, t.Context()); !errors.Is(err, errComparisonGroup) {
				t.Fatalf("compared a shard without its complete signed group: %v", err)
			}
		})
	}
	// Group verification can stop before the comparison reads the
	// selected member. Keep the same diagnosis for either member.
	for _, tc := range []struct {
		name   string
		member int
		torn   bool
	}{
		{"torn selected member", 1, true},
		{"torn sibling", 0, true},
		{"malformed selected member", 1, false},
		{"malformed sibling", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := file(tc.member)
			saved := comparisonFile(t, path)
			t.Cleanup(func() { writeComparisonFile(t, path, saved) })
			if tc.torn {
				writeComparisonFile(t, path, saved[:len(saved)-1])
			} else {
				writeComparisonFile(t, path, append(bytes.Clone(saved), "invalid line\n"...))
			}
			_, err := f.run(t, t.Context())
			if !errors.Is(err, recorder.ErrEvidenceRefused) || errors.Is(err, recorder.ErrTornTail) != tc.torn {
				t.Fatalf("member refusal: %v", err)
			}
			if !tc.torn && (!errors.Is(err, errComparisonGroup) || !strings.Contains(err.Error(), "verify-receipt")) {
				t.Fatalf("missing group check: %v", err)
			}
			if strings.Contains(err.Error(), open.Shards[tc.member].SessionID) {
				t.Fatal("diagnostic exposed the damaged member")
			}
		})
	}
	t.Run("wrong group key", func(t *testing.T) {
		wrong := f
		wrong.options.recorderKey = o.reportKey
		if _, err := wrong.run(t, t.Context()); !errors.Is(err, errComparisonGroup) ||
			errors.Is(err, recorder.ErrTornTail) || !strings.Contains(err.Error(), "--recorder-key") {
			t.Fatalf("wrong group key: %v", err)
		}
	})
	t.Run("unreadable sibling", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("needs enforced file permissions")
		}
		if err := os.Chmod(file(0), 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(file(0), 0o600) })
		_, err := f.run(t, t.Context())
		if !errors.Is(err, fs.ErrPermission) || errors.Is(err, recorder.ErrEvidenceRefused) ||
			strings.Contains(err.Error(), open.Shards[0].SessionID) {
			t.Fatalf("unreadable sibling: %v", err)
		}
	})
	t.Run("group read failure after discovery", func(t *testing.T) {
		wrapped := fmt.Errorf("%w: %w", errComparisonGroup, receipt.ErrReceiptGroupUnavailable)
		err := comparisonReadError("recorder", wrapped)
		if !errors.Is(err, receipt.ErrReceiptGroupUnavailable) || errors.Is(err, recorder.ErrEvidenceRefused) {
			t.Fatalf("read failure reported as failed verification: %v", err)
		}
	})
	t.Run("malformed sibling after a valid close", func(t *testing.T) {
		if err := os.Truncate(file(0), recorder.MaxEvidenceReadFileBytes); err != nil {
			t.Fatal(err)
		}
		if _, err := f.run(t, t.Context()); err == nil || errors.Is(err, errComparisonPartial) {
			t.Fatal("accepted a malformed sibling")
		}
	})
}

// A recorder can resume one shared session after restart. Each start signs
// an opening before the audit observer attaches, and a start after a crash
// begins a new checkpoint span at that opening. Both are valid evidence.
func TestFleetCompareResumedSession(t *testing.T) {
	for _, tc := range []struct {
		name                         string
		crash                        bool
		uncheckpointed, localEntries int
	}{
		{"clean restart", false, 0, 4},
		{"crash", true, 3, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			f := newComparisonFixture(t, 1)
			o := &f.options
			o.recorderDir, o.session = t.TempDir(), "shared-session"
			writeComparisonFile(t, o.recorderKey, []byte(hex.EncodeToString(pub)))
			start := func(dir string) (*recorder.Recorder, func()) {
				rec, err := recorder.New(recorder.Config{Enabled: true, Dir: dir, SignCheckpoints: true}, nil, priv)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = rec.Close() })
				e := receipt.NewEmitter(receipt.EmitterConfig{Recorder: rec, Session: o.session, PrivKey: priv, ConfigHash: "example", Principal: "example", Actor: "example"})
				if err := e.EmitSessionOpen(); err != nil {
					t.Fatal(err)
				}
				return rec, func() {
					if err := e.Emit(receipt.EmitOpts{ActionID: receipt.NewActionID(), Verdict: "allow", Transport: "fetch", Method: http.MethodGet, Target: "https://api.vendor.example/"}); err != nil {
						t.Fatal(err)
					}
				}
			}
			first := t.TempDir()
			rec, emit := start(first)
			emit()
			emit()
			if !tc.crash {
				if err := rec.Close(); err != nil {
					t.Fatal(err)
				}
			}
			// A copy of the live recorder has no final checkpoint, as after a crash.
			name := "evidence-" + o.session + "-0.jsonl"
			writeComparisonFile(t, filepath.Join(o.recorderDir, name), comparisonFile(t, filepath.Join(first, name)))
			rec, emit = start(o.recorderDir)
			ring, err := auditbatcher.NewKeyring()
			if err != nil {
				t.Fatal(err)
			}
			queue, err := auditbatcher.Open(auditbatcher.Config{Dir: t.TempDir(), Keyring: ring})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = queue.Close() })
			producer, err := auditbatcher.NewProducer(auditbatcher.ProducerConfig{
				Queue: queue, OrgID: o.orgID, FleetID: o.fleetID, InstanceID: o.instanceID, AuditSignerKeyID: "audit-key", RecorderKeyID: "recorder-key",
				AuditSigner: priv, RecorderPublicKey: pub,
			})
			if err != nil {
				t.Fatal(err)
			}
			rec.SetObserver(producer)
			emit()
			if err := errors.Join(rec.Close(), producer.Close()); err != nil {
				t.Fatal(err)
			}
			lease, err := queue.Claim()
			if err != nil {
				t.Fatal(err)
			}
			env := lease.Batch.Envelope
			b := &f.statement.Predicate.SourceBatches[0]
			b.Chain.SessionID = o.session
			b.SeqStart, b.SeqEnd, b.EventCount = env.SeqStart, env.SeqEnd, env.EventCount
			b.PayloadSHA256, b.PayloadBytes, b.SegmentTailHash = env.PayloadSHA256, env.PayloadBytes, env.Chain.SegmentTailHash
			f.sign(t)
			r, err := f.run(t, t.Context())
			if !errors.Is(err, errComparisonPartial) {
				t.Fatalf("resumed session: %v", err)
			}
			if r.MatchedBatches != 1 || r.Matched.FetchActions != 1 || r.Recorded.FetchActions != 3 ||
				r.Conflicting.Entries != 0 || r.Uncheckpointed.FetchActions+r.LocalOnly.FetchActions != 2 ||
				r.OpeningOutsideBatch != (comparisonCounts{Entries: 1, Actions: 1, SessionActions: 1}) ||
				r.Uncheckpointed.Entries != tc.uncheckpointed || r.LocalOnly.Entries != tc.localEntries || r.LocalEndProven {
				t.Fatalf("resumed session: %+v", r)
			}
		})
	}
}

func TestFleetCompareInvalidInputs(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*testing.T, *comparisonFixture)
	}{
		{"org", func(t *testing.T, f *comparisonFixture) { f.options.orgID = "other-org" }},
		{"fleet", func(t *testing.T, f *comparisonFixture) { f.options.fleetID = "other-fleet" }},
		{"instance invalid", func(t *testing.T, f *comparisonFixture) { f.options.instanceID = "not/an/id" }},
		{"missing pin", func(t *testing.T, f *comparisonFixture) { f.options.reportKey = "" }},
		{"missing selection", func(t *testing.T, f *comparisonFixture) { f.options.session = "missing-run" }},
		{"report pin", func(t *testing.T, f *comparisonFixture) { f.options.reportKey = f.options.recorderKey }},
		{"recorder pin", func(t *testing.T, f *comparisonFixture) { f.options.recorderKey = f.options.reportKey }},
		{"invalid recorder key", func(t *testing.T, f *comparisonFixture) { f.options.recorderKey = f.recorderFile }},
		{"invalid report key", func(t *testing.T, f *comparisonFixture) { f.options.reportKey = f.recorderFile }},
		{"invalid report", func(t *testing.T, f *comparisonFixture) { f.options.report = f.recorderFile }},
		{"bad seal", func(t *testing.T, f *comparisonFixture) {
			writeComparisonFile(t, f.recorderFile, comparisonFile(t, "../../../sdk/conformance/testdata/end-proof/v2-bad-seal.jsonl"))
		}},
		{"bad order", func(t *testing.T, f *comparisonFixture) {
			writeComparisonFile(t, f.recorderFile, comparisonFile(t, "../../../sdk/conformance/testdata/end-proof/v2-tail-cut.jsonl"))
		}},
		{"torn file", func(t *testing.T, f *comparisonFixture) {
			writeComparisonFile(t, f.recorderFile, f.data[:len(f.data)-1])
		}},
		{"empty shard", func(t *testing.T, f *comparisonFixture) { writeComparisonFile(t, f.recorderFile, nil) }},
		{"unidentifiable format", func(t *testing.T, f *comparisonFixture) {
			writeComparisonFile(t, f.recorderFile, append(bytes.Repeat([]byte{' '}, recorder.MaxEntryLineBytes+1), '\n'))
		}},
		{"entry limit", func(t *testing.T, f *comparisonFixture) {
			first, _, _ := bytes.Cut(f.data, []byte{'\n'})
			line := append(bytes.Clone(first), bytes.Repeat([]byte{' '}, recorder.MaxEntryLineBytes+1-len(first))...)
			writeComparisonFile(t, f.recorderFile, append(line, '\n'))
		}},
		{"oversized trailing data", func(t *testing.T, f *comparisonFixture) {
			if err := os.Truncate(f.recorderFile, recorder.MaxEvidenceReadFileBytes+1); err != nil {
				t.Fatal(err)
			}
		}},
		{"report limit", func(t *testing.T, f *comparisonFixture) {
			if err := os.Truncate(f.options.report, cliutil.MaxVerifierInputBytes+1); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newComparisonFixture(t, 1)
			f.sign(t)
			tc.change(t, &f)
			if _, err := f.run(t, t.Context()); err == nil || errors.Is(err, errComparisonPartial) {
				t.Fatalf("wanted input refusal, got %v", err)
			} else if (tc.name == "report limit" || tc.name == "entry limit" || tc.name == "oversized trailing data") &&
				(!errors.Is(err, recorder.ErrEvidenceReadLimitExceeded) || !strings.Contains(err.Error(), "compare --help")) {
				t.Fatalf("wanted size guidance, got %v", err)
			}
		})
	}
}

func TestFleetCompareCanceled(t *testing.T) {
	f := newComparisonFixture(t, 1)
	f.sign(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := f.run(t, ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
}

func TestFleetCompareRequiresRecorderIdentity(t *testing.T) {
	for _, version := range []int{1, 3} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			f := newComparisonFixture(t, 1)
			p := &f.statement.Predicate
			if version == 1 {
				p.SchemaVersion = fleetreceipt.SchemaVersionV1
				f.statement.PredicateType = fleetreceipt.PredicateType
				p.History = nil
				p.SourceBatches[0].Chain = nil
			} else {
				p.SourceBatches[0].Chain = &fleetreceipt.ChainIdentity{EntryVersion: 3, SessionID: f.options.session, ChainKind: "proxy", WriterInstanceID: "writer"}
			}
			f.sign(t)
			if _, err := f.run(t, t.Context()); err == nil || errors.Is(err, errComparisonPartial) {
				t.Fatalf("unsupported report: %v", err)
			}
		})
	}
}
