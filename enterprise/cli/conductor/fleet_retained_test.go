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
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	core "github.com/luckyPipewrench/pipelock/enterprise/conductor"
	"github.com/luckyPipewrench/pipelock/enterprise/conductor/auditbatcher"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

func historyFixture(t *testing.T) (comparisonFixture, historyApproval, core.AuditBatchEnvelope) {
	t.Helper()
	f, a, batch, _ := historyRun(t, 0, false)
	return f, a, batch.Envelope
}

// Attach at the requested sequence. The observer can miss the signed session
// opening, but never an ordinary action in a checkpoint span.
func historyRun(t *testing.T, attachAt uint64, differentBody bool) (comparisonFixture, historyApproval, auditbatcher.Batch, ed25519.PrivateKey) {
	t.Helper()
	f := newComparisonFixture(t, 1)
	o := &f.options
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	o.recorderDir, o.session = t.TempDir(), "history-run"
	writeComparisonFile(t, o.recorderKey, []byte(hex.EncodeToString(pub)))
	dir := t.TempDir()
	ring, err := auditbatcher.NewKeyring()
	if err != nil {
		t.Fatal(err)
	}
	o.historyKeyring = filepath.Join(t.TempDir(), "keys.json")
	if err = ring.Save(o.historyKeyring); err != nil {
		t.Fatal(err)
	}
	q, err := auditbatcher.Open(auditbatcher.Config{Dir: dir, Keyring: ring})
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Add(-24 * time.Hour)
	producer, err := auditbatcher.NewProducer(auditbatcher.ProducerConfig{
		Queue: q, OrgID: o.orgID, FleetID: o.fleetID, InstanceID: o.instanceID, AuditSignerKeyID: "audit-key", RecorderKeyID: "recorder-key",
		AuditSigner: priv, RecorderPublicKey: pub, Now: func() time.Time { return at },
	})
	if err != nil {
		t.Fatal(err)
	}
	record := func(dir, target string, observer recorder.EntryObserver) {
		t.Helper()
		rec, err := recorder.New(recorder.Config{Enabled: true, Dir: dir, SignCheckpoints: true, CheckpointInterval: 2}, nil, priv)
		if err != nil {
			t.Fatal(err)
		}
		if attachAt == 0 {
			rec.SetObserver(observer)
		}
		e := receipt.NewEmitter(receipt.EmitterConfig{Recorder: rec, Session: o.session, PrivKey: priv, ConfigHash: "example", Principal: "example", Actor: "example"})
		if err = e.EmitSessionOpen(); err != nil {
			t.Fatal(err)
		}
		emit := func() {
			t.Helper()
			if err := e.Emit(receipt.EmitOpts{ActionID: receipt.NewActionID(), Verdict: "allow", Transport: "fetch", Method: http.MethodGet, Target: target}); err != nil {
				t.Fatal(err)
			}
		}
		if attachAt == 4 {
			// Sequence 2 closes the first span. Action 3 starts the next.
			emit()
			emit()
		}
		if attachAt != 0 {
			rec.SetObserver(observer)
		}
		emit()
		if err := rec.Close(); err != nil {
			t.Fatal(err)
		}
	}
	record(o.recorderDir, "https://api.vendor.example/", producer)
	if err := producer.Close(); err != nil {
		t.Fatal(err)
	}
	if differentBody {
		// Another valid signed recording under the same key, session and range.
		o.recorderDir = t.TempDir()
		record(o.recorderDir, "https://api.vendor.example/other", nil)
	}
	lease, err := q.Claim()
	if err != nil {
		t.Fatal(err)
	}
	if lease == nil || lease.Batch.Envelope.SeqStart != attachAt {
		t.Fatal("unexpected historical range")
	}
	env := lease.Batch.Envelope
	if err = env.ValidateForConductorWithPayload(time.Now(), 0, lease.Batch.Payload); !errors.Is(err, core.ErrSkewExceeded) {
		t.Fatalf("live admission: %v", err)
	}
	if err = q.Drop(lease.ID, "expired"); err != nil {
		t.Fatal(err)
	}
	if err = q.Close(); err != nil {
		t.Fatal(err)
	}
	records, err := filepath.Glob(filepath.Join(dir, "dead", "*.json"))
	if err != nil || len(records) != 1 {
		t.Fatal("expected one retained record")
	}
	data := comparisonFile(t, records[0])
	digest := sha256.Sum256(data)
	id := hex.EncodeToString(digest[:])
	archive := t.TempDir()
	o.historyApproval = filepath.Join(archive, "approval.json")
	writeComparisonFile(t, filepath.Join(archive, id+".json"), data)
	a := historyApproval{OrgID: o.orgID, FleetID: o.fleetID, InstanceID: o.instanceID, Session: o.session, SignerID: "audit-key", PublicKey: hex.EncodeToString(pub), Status: "retired", ValidFrom: at.Add(-time.Hour), ValidUntil: at.Add(time.Hour), ObservedAt: at.Add(time.Minute), Records: []string{id}}
	f.sign(t)
	return f, a, lease.Batch, priv
}

func saveApproval(t *testing.T, f comparisonFixture, a historyApproval) {
	t.Helper()
	data, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	writeComparisonFile(t, f.options.historyApproval, data)
}

func TestFleetCompareHistory(t *testing.T) {
	f, a, env := historyFixture(t)
	saveApproval(t, f, a)
	r, err := f.run(t, t.Context())
	if !errors.Is(err, errComparisonPartial) || r.MatchedBatches != 0 || r.LocalOnly.FetchActions != 1 || r.History == nil || len(r.History.Spans) != 1 || r.History.Additional.FetchActions != 1 || !r.History.Spans[0].EmittedAt.Equal(env.EmittedAt) {
		t.Fatalf("result %+v: %v", r, err)
	}
}

func TestFleetCompareHistoryDuplicate(t *testing.T) {
	f, a, e := historyFixture(t)
	a.Records = append(a.Records, a.Records[0])
	saveApproval(t, f, a)
	r, err := f.run(t, t.Context())
	if !errors.Is(err, errComparisonPartial) || r.History == nil || r.History.DuplicateCopies != 1 || r.History.Additional.FetchActions != 1 || len(r.History.Spans) != 1 {
		t.Fatalf("duplicate copy: %+v %v", r.History, err)
	}
	// Lost acknowledgement: the receiver had committed the very same batch.
	digest, err := e.CanonicalHash()
	if err != nil {
		t.Fatal(err)
	}
	b := &f.statement.Predicate.SourceBatches[0]
	b.BatchID = e.BatchID
	b.Chain.SessionID = f.options.session
	b.SeqStart, b.SeqEnd, b.EventCount = e.SeqStart, e.SeqEnd, e.EventCount
	b.PayloadSHA256, b.PayloadBytes, b.SegmentTailHash = e.PayloadSHA256, e.PayloadBytes, e.Chain.SegmentTailHash
	b.EnvelopeHash = digest
	b.EmittedAt = e.EmittedAt.UTC().Format(time.RFC3339)
	b.ReceivedAt = b.EmittedAt
	f.statement.Subject[0].Name = "conductor-audit-batch:org-demo/fleet-demo/follower-demo/" + e.BatchID
	f.statement.Subject[0].Digest.SHA256 = digest
	f.sign(t)
	r, err = f.run(t, t.Context())
	if !errors.Is(err, errComparisonPartial) || r.MatchedBatches != 1 || r.Matched.FetchActions != 1 || r.History == nil || r.History.Additional.Entries != 0 || !r.History.Spans[0].AlreadyInReport {
		t.Fatalf("lost acknowledgement: %+v %v", r, err)
	}
	b.PayloadBytes++
	f.sign(t)
	refuseHistory(t, f)
	b.PayloadBytes--
	b.BatchID = "different-batch"
	f.statement.Subject[0].Name = "conductor-audit-batch:org-demo/fleet-demo/follower-demo/different-batch"
	f.sign(t)
	checkHistoryRefusal(t, f, "history overlaps a different reported batch")
}

func checkHistoryRefusal(t *testing.T, f comparisonFixture, want string) {
	t.Helper()
	_, err := f.run(t, t.Context())
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("expected %q without verdict, got %v", want, err)
	}
}

func TestFleetCompareHistoryCheckpoint(t *testing.T) {
	t.Run("different signed contents", func(t *testing.T) {
		f, a, _, _ := historyRun(t, 0, true)
		saveApproval(t, f, a)
		checkHistoryRefusal(t, f, "history does not match the local checkpoint")
	})
	t.Run("missing action", func(t *testing.T) {
		f, a, _, _ := historyRun(t, 4, false)
		saveApproval(t, f, a)
		checkHistoryRefusal(t, f, "history omits a non-opening entry")
	})
	t.Run("opening before observer", func(t *testing.T) {
		f, a, _, _ := historyRun(t, 1, false)
		saveApproval(t, f, a)
		r, err := f.run(t, t.Context())
		if !errors.Is(err, errComparisonPartial) || r.History == nil || r.History.Additional.FetchActions != 1 || r.History.Additional.SessionActions != 0 {
			t.Fatalf("opening: %+v %v", r.History, err)
		}
	})
}

func refuseHistory(t *testing.T, f comparisonFixture) {
	t.Helper()
	if _, err := f.run(t, t.Context()); err == nil || errors.Is(err, errComparisonPartial) {
		t.Fatal("published a verdict for untrusted history")
	}
}

// Change the encrypted record while keeping the operator's scope and key fixed.
// Only the two conflict cases also present the original batch.
func TestFleetCompareHistoryEnvelope(t *testing.T) {
	f, approval, original, priv := historyRun(t, 0, false)
	ring, err := auditbatcher.LoadKeyring(f.options.historyKeyring)
	if err != nil {
		t.Fatal(err)
	}
	const outside = "batch outside approved identity or interval"
	otherID := func(e *core.AuditBatchEnvelope) { e.BatchID = "another-batch" }
	for _, tc := range []struct {
		name                            string
		change                          func(*core.AuditBatchEnvelope)
		staleSignature, includeOriginal bool
		want                            string
	}{
		{name: "valid reissue", change: otherID},
		{name: "changed after signing", change: otherID, staleSignature: true, want: "batch signer verification failed"},
		{name: "different org", change: func(e *core.AuditBatchEnvelope) { e.OrgID = "other-org" }, want: outside},
		{name: "different fleet", change: func(e *core.AuditBatchEnvelope) { e.FleetID = "other-fleet" }, want: outside},
		{name: "different instance", change: func(e *core.AuditBatchEnvelope) { e.InstanceID = "other-instance" }, want: outside},
		{name: "before enrollment", change: func(e *core.AuditBatchEnvelope) { e.EmittedAt = approval.ValidFrom.Add(-time.Second) }, want: outside},
		{name: "after custody", change: func(e *core.AuditBatchEnvelope) { e.EmittedAt = approval.ObservedAt.Add(time.Second) }, want: outside},
		{name: "different recorder", change: func(e *core.AuditBatchEnvelope) { e.Chain.FollowerRecorderPubHex = strings.Repeat("a", 64) }, want: outside},
		{name: "different checkpoint", change: func(e *core.AuditBatchEnvelope) { e.Chain.CheckpointHash = strings.Repeat("b", 64) }, want: "batch does not identify the approved recorder run"},
		{name: "reused ID", change: func(e *core.AuditBatchEnvelope) { e.EmittedAt = e.EmittedAt.Add(time.Second) }, includeOriginal: true, want: "conflicting historical batch identity"},
		{name: "reused checkpoint", change: otherID, includeOriginal: true, want: "multiple history batches for one checkpoint"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			batch := original
			tc.change(&batch.Envelope)
			if !tc.staleSignature {
				signed, err := auditbatcher.SignEnvelope(batch.Envelope, approval.SignerID, priv)
				if err != nil {
					t.Fatal(err)
				}
				batch.Envelope = signed
			}
			dir := t.TempDir()
			q, err := auditbatcher.Open(auditbatcher.Config{Dir: dir, Keyring: ring})
			if err != nil {
				t.Fatal(err)
			}
			name, err := q.Enqueue(batch)
			if err := errors.Join(err, q.Close()); err != nil {
				t.Fatal(err)
			}
			data := comparisonFile(t, filepath.Join(dir, "pending", name))
			digest := sha256.Sum256(data)
			id := hex.EncodeToString(digest[:])
			writeComparisonFile(t, filepath.Join(filepath.Dir(f.options.historyApproval), id+".json"), data)
			a := approval
			a.Records = []string{id}
			if tc.includeOriginal {
				a.Records = append(a.Records, approval.Records[0])
			}
			saveApproval(t, f, a)
			if tc.want != "" {
				checkHistoryRefusal(t, f, tc.want)
				return
			}
			r, err := f.run(t, t.Context())
			if !errors.Is(err, errComparisonPartial) || r.History == nil || r.History.Additional.FetchActions != 1 || r.MatchedBatches != 0 {
				t.Fatalf("reissued batch: %+v %v", r, err)
			}
		})
	}
}

func TestFleetCompareHistoryAuthority(t *testing.T) {
	f, a, e := historyFixture(t)
	for _, tc := range []struct {
		name   string
		change func(*historyApproval)
	}{
		{"revoked", func(h *historyApproval) { h.Status = "revoked" }},
		{"missing disposition", func(h *historyApproval) { h.Status = "" }},
		{"expired active", func(h *historyApproval) { h.Status = "active" }},
		{"early retirement", func(h *historyApproval) { h.ValidUntil = time.Now().Add(time.Hour) }},
		{"before enrollment", func(h *historyApproval) { h.ValidFrom = e.EmittedAt.Add(time.Second) }},
		{"custody after retirement", func(h *historyApproval) { h.ObservedAt = h.ValidUntil }},
		{"custody before emission", func(h *historyApproval) { h.ObservedAt = e.EmittedAt.Add(-time.Second) }},
		{"future custody", func(h *historyApproval) {
			h.Status = "active"
			h.ObservedAt = time.Now().Add(time.Hour)
			h.ValidUntil = h.ObservedAt.Add(time.Hour)
		}},
		{"wrong org", func(h *historyApproval) { h.OrgID = "another" }},
		{"wrong fleet", func(h *historyApproval) { h.FleetID = "another" }},
		{"wrong instance", func(h *historyApproval) { h.InstanceID = "another" }},
		{"wrong run", func(h *historyApproval) { h.Session = "another" }},
		{"wrong signer", func(h *historyApproval) { h.SignerID = "another" }},
		{"wrong pin", func(h *historyApproval) { h.PublicKey = strings.Repeat("a", 64) }},
		{"no files", func(h *historyApproval) { h.Records = nil }},
		{"not digest", func(h *historyApproval) { h.Records = []string{strings.Repeat("/", 64)} }},
		{"missing second copy", func(h *historyApproval) { h.Records = []string{a.Records[0], strings.Repeat("b", 64)} }},
	} {
		t.Run(tc.name, func(t *testing.T) { bad := a; tc.change(&bad); saveApproval(t, f, bad); refuseHistory(t, f) })
	}
	saveApproval(t, f, a)
	raw := comparisonFile(t, f.options.historyApproval)
	for _, prefix := range []string{`{"status":"revoked",`, `{"Status":"revoked",`, `{"revoked":true,`} {
		writeComparisonFile(t, f.options.historyApproval, append([]byte(prefix), raw[1:]...))
		refuseHistory(t, f)
	}
	a.Status = "active"
	a.ValidUntil = time.Now().Add(time.Hour)
	saveApproval(t, f, a)
	if r, err := f.run(t, t.Context()); !errors.Is(err, errComparisonPartial) || r.History == nil {
		t.Fatalf("active: %v", err)
	}
	f.options.session = "different-session"
	a.Session = f.options.session
	saveApproval(t, f, a)
	refuseHistory(t, f)
}

func TestFleetCompareHistoryDeadline(t *testing.T) {
	f, a, batch, _ := historyRun(t, 0, false)
	key, err := comparisonPublicKey("--recorder-key", f.options.recorderKey)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithDeadline(t.Context(), time.Time{})
	defer cancel()
	if _, err := a.verify(ctx, batch, key); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected verification timeout, got %v", err)
	}
}

func TestFleetCompareHistoryReadBudget(t *testing.T) {
	f, a, _ := historyFixture(t)
	dir := filepath.Dir(f.options.historyApproval)
	data := comparisonFile(t, filepath.Join(dir, a.Records[0]+".json"))
	// Pad the outer JSON with whitespace so a few authenticated reads reach
	// the exact input limit, without thousands of signature checks.
	const copies = 8
	size := int(cliutil.MaxVerifierInputBytes / copies)
	data = append(data, bytes.Repeat([]byte(" "), size-len(data))...)
	digest := sha256.Sum256(data)
	id := hex.EncodeToString(digest[:])
	writeComparisonFile(t, filepath.Join(dir, id+".json"), data)
	a.Records = slices.Repeat([]string{id}, copies)
	saveApproval(t, f, a)
	r, err := f.run(t, t.Context())
	if !errors.Is(err, errComparisonPartial) || r.History == nil || r.History.DuplicateCopies != copies-1 || r.History.Additional.FetchActions != 1 {
		t.Fatalf("at limit: %+v %v", r.History, err)
	}
	a.Records = append(a.Records, id)
	saveApproval(t, f, a)
	if _, err := f.run(t, t.Context()); !errors.Is(err, recorder.ErrEvidenceReadLimitExceeded) {
		t.Fatalf("over limit: %v", err)
	}
}

func TestFleetCompareHistoryRelativeApproval(t *testing.T) {
	f, a, _ := historyFixture(t)
	saveApproval(t, f, a)
	archive := filepath.Dir(f.options.historyApproval)
	if err := os.Mkdir(filepath.Join(archive, "child"), 0o750); err != nil {
		t.Fatal(err)
	}
	writeComparisonFile(t, filepath.Join(archive, "keys.json"), comparisonFile(t, f.options.historyKeyring))
	alias := filepath.Join(t.TempDir(), "work")
	if err := os.Symlink(archive, alias); err != nil {
		t.Skipf("directory symlinks unavailable: %v", err)
	}
	childAlias := filepath.Join(t.TempDir(), "nested")
	if err := os.Symlink(filepath.Join(archive, "child"), childAlias); err != nil {
		t.Fatal(err)
	}
	// The shell entered through a link, but the supplied path must not
	// traverse one. Parent references start at the physical directory.
	for _, tc := range []struct{ cwd, approval string }{
		{alias, "approval.json"},
		{childAlias, filepath.Join("..", "approval.json")},
	} {
		t.Run(tc.approval, func(t *testing.T) {
			t.Chdir(tc.cwd)
			t.Setenv("PWD", tc.cwd)
			local := f
			local.options.historyApproval = tc.approval
			r, err := local.run(t, t.Context())
			if !errors.Is(err, errComparisonPartial) || r.History == nil || r.History.Additional.FetchActions != 1 {
				t.Errorf("relative approval: %+v %v", r.History, err)
			}
			local.options.historyKeyring = filepath.Join(archive, "keys.json")
			checkHistoryRefusal(t, local, "keep the history keyring outside the archive")
		})
	}
	f.options.historyApproval = filepath.Join(alias, "approval.json")
	refuseHistory(t, f)
}

func TestFleetCompareHistoryFiles(t *testing.T) {
	f, a, _ := historyFixture(t)
	saveApproval(t, f, a)
	for _, field := range []*string{&f.options.historyApproval, &f.options.historyKeyring} {
		old := *field
		*field = ""
		refuseHistory(t, f)
		*field = old
	}
	old := f.options.historyKeyring
	dir := filepath.Dir(f.options.historyApproval)
	f.options.historyKeyring = filepath.Join(dir, "ring")
	writeComparisonFile(t, f.options.historyKeyring, comparisonFile(t, old))
	refuseHistory(t, f)
	ring, err := auditbatcher.NewKeyring()
	if err != nil {
		t.Fatal(err)
	}
	f.options.historyKeyring = filepath.Join(t.TempDir(), "other")
	if err = ring.Save(f.options.historyKeyring); err != nil {
		t.Fatal(err)
	}
	refuseHistory(t, f)
	f.options.historyKeyring = old
	path := filepath.Join(dir, a.Records[0]+".json")
	data := comparisonFile(t, path)
	writeComparisonFile(t, path, append(data, ' '))
	checkHistoryRefusal(t, f, "does not match the approved digest")
	writeComparisonFile(t, path, data)
	other := filepath.Join(t.TempDir(), "same")
	if err := os.Rename(path, other); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, path); err == nil {
		refuseHistory(t, f)
	}
}

func TestFleetCompareHistoryCrash(t *testing.T) {
	f, a, _ := historyFixture(t)
	saveApproval(t, f, a)
	path := filepath.Join(f.options.recorderDir, "evidence-"+f.options.session+"-0.jsonl")
	data := comparisonFile(t, path)
	last := bytes.LastIndexByte(data[:len(data)-1], '\n')
	writeComparisonFile(t, path, data[:last+1])
	refuseHistory(t, f)
	f.options.historyApproval, f.options.historyKeyring = "", ""
	r, err := f.run(t, t.Context())
	if !errors.Is(err, errComparisonPartial) || r.History != nil || r.Uncheckpointed.FetchActions != 1 || r.LocalEndProven {
		t.Fatalf("unsigned tail %+v: %v", r, err)
	}
}
