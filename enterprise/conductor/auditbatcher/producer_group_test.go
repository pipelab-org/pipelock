//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package auditbatcher

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"net/http"
	"testing"

	"github.com/luckyPipewrench/pipelock/enterprise/conductor"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

// The server opens the group before it attaches the follower. Only the
// later records reach the observer, and the shards advance independently.
func TestProducerGroupedReceiptSessions(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := recorder.New(recorder.Config{
		Enabled: true, Dir: t.TempDir(), SignCheckpoints: true, CheckpointInterval: 3,
	}, nil, priv)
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
	ring, err := NewKeyring()
	if err != nil {
		t.Fatal(err)
	}
	queue, err := Open(Config{Dir: t.TempDir(), Keyring: ring})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = queue.Close() })
	metrics := &transportMetricsRecorder{}
	p := newTestProducer(t, queue, metrics, priv)
	t.Cleanup(func() { _ = p.Close() })
	rec.SetObserver(p)
	for range 12 {
		opts := set.Admit(receipt.EmitOpts{
			ActionID: receipt.NewActionID(), Verdict: config.ActionAllow, Transport: "fetch",
			Method: http.MethodGet, Target: "https://api.vendor.example/",
		})
		if err := set.EmitDurable(opts); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(rec.Close(), p.Close()); err != nil {
		t.Fatal(err)
	}
	if len(metrics.delivery) != 0 || p.droppedAccounting().Count != 0 {
		t.Fatalf("drops with two healthy recorder sessions: %v", metrics.delivery)
	}

	tails := make(map[string]string)
	actions := make(map[string]int)
	seen := make(map[string]uint64)
	for {
		lease, err := queue.Claim()
		if errors.Is(err, ErrQueueEmpty) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b := lease.Batch
		env := b.Envelope
		if err := env.VerifySignatures(func(string) (conductor.SignatureKey, error) {
			return conductor.SignatureKey{PublicKey: pub, KeyPurpose: signing.PurposeAuditBatchSigning}, nil
		}); err != nil {
			t.Fatal(err)
		}
		if env.Chain.SessionID != "" || env.Chain.ChainKind != "" || env.Chain.WriterInstanceID != "" || env.Dropped.Count != 0 {
			t.Fatal("unexpected namespace or drops on a v2 envelope")
		}
		// Both receivers derive v2 identity from the validated payload.
		ns, err := env.PayloadNamespace(t.Context(), b.Payload)
		if err != nil || ns.EntryVersion != 2 || ns.SessionID == "" {
			t.Fatalf("unresolved receiver session: %v", err)
		}
		session := ns.SessionID
		entries, err := recorder.ReadEntriesFromReader(bytes.NewReader(b.Payload))
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) == 0 {
			t.Fatal("empty batch")
		}
		if tail, ok := tails[session]; env.Chain.PreviousSegmentTail != tail ||
			ok && (seen[session]+1 != env.SeqStart || entries[0].PrevHash != tail) {
			t.Fatal("batch does not follow its own session")
		}
		var last recorder.Entry
		for i, e := range entries {
			if e.SessionID != session || e.Sequence != env.SeqStart+uint64(i) {
				t.Fatal("mixed or discontinuous segment")
			}
			if e.Type == actionReceiptEntryType && e.Transport == "fetch" {
				actions[session]++
			}
			last = e
		}
		if last.Type != checkpointEntryType || last.Sequence != env.SeqEnd || last.Hash != env.Chain.SegmentTailHash {
			t.Fatal("batch does not end with its declared checkpoint")
		}
		seen[session], tails[session] = last.Sequence, last.Hash
		if err := queue.Ack(lease.ID); err != nil {
			t.Fatal(err)
		}
	}
	open, _ := set.Opening()
	for _, shard := range open.Shards {
		if actions[shard.SessionID] != 6 {
			t.Fatalf("delivered %d of 6 actions from one shard", actions[shard.SessionID])
		}
	}
}

// A blocked queue must leave the notice after the prior checkpoint and
// before the next entry accepted from any shard. No delivery goroutine
// runs here, so the one-slot channel stays full until the test drains it.
func TestProducerPreservesAbandonmentOrderUnderPressure(t *testing.T) {
	p := &Producer{
		entries: make(chan recorderObservation, 1),
		dropped: make(map[string]uint64),
	}
	drain := func() recorderObservation {
		t.Helper()
		select {
		case item := <-p.entries:
			return item
		default:
			t.Fatal("missing queued observation")
			return recorderObservation{}
		}
	}
	segment := checkpointSegment(0)
	p.ObserveRecorderEntry(segment[1])
	p.ObserveRetiredSession("first")
	for _, session := range []string{"first", "second", "first"} {
		p.ObserveAbandonedSpan(session)
	}
	p.ObserveRecorderEntry(segment[0])
	if got := p.droppedAccounting().Count; got != 1 {
		t.Fatalf("full channel should drop one action, got %d", got)
	}
	prior := drain()
	if prior.entry.Type != checkpointEntryType || len(prior.abandoned) != 0 {
		t.Fatal("a notice overtook the queued checkpoint")
	}
	p.ObserveRecorderEntry(segment[0])
	next := drain()
	if !next.abandoned[legacySessionKey("first")] || next.abandoned[legacySessionKey("second")] {
		t.Fatal("lost retirement or confused abandonment with retirement")
	}
	if len(next.abandoned) != 2 {
		t.Fatalf("got %d abandoned sessions, want two", len(next.abandoned))
	}
	for _, session := range []string{"first", "second"} {
		if _, ok := next.abandoned[recorderNamespaceKey(recorder.Entry{Version: 2, SessionID: session})]; !ok {
			t.Fatal("missing abandoned session")
		}
	}
	p.ObserveRecorderEntry(segment[1])
	if last := drain(); len(last.abandoned) != 0 {
		t.Fatal("delivered abandonment twice")
	}
}

func TestProducerDropWithoutActions(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	q, err := testOpen(t, Config{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	metrics := &transportMetricsRecorder{}
	p := newTestProducer(t, q, metrics, priv)
	e := checkpointSegment(0)[0]
	e.Type = "evidence_receipt"
	p.ObserveRecorderEntry(e)
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if metrics.delivery["drop:"+producerDropShutdownPartial] != 1 || p.droppedAccounting().Count != 0 {
		t.Fatalf("missing drop signal or fabricated action count: %v, %+v", metrics.delivery, p.droppedAccounting())
	}
}
