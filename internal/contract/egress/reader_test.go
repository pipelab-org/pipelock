// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/contract/receipt"
	"github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/testreceipt"
)

type readFixture struct {
	scope           ReadScope
	key             ed25519.PrivateKey
	intent, outcome egressevidence.Decision
}

func newReadFixture(t *testing.T) readFixture {
	t.Helper()
	var f readFixture
	var err error
	f.scope.PublicKey, f.key, err = ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	f.scope.Registry = registryFor(t, sampleSite())
	f.scope.PolicyHash = "sha256:" + strings.Repeat("1", 64)
	f.scope.Actor = "sample"
	f.scope.Principal = "operator"
	for name, d := range map[string]*egressevidence.Decision{"intent-block": &f.intent, "outcome-mismatch": &f.outcome} {
		b, e := os.ReadFile(filepath.Clean(filepath.Join("../../egressevidence/testdata/decision-v1", name+".json")))
		if e != nil {
			t.Fatal(e)
		}
		*d, e = egressevidence.ParseDecision(b)
		if e != nil {
			t.Fatal(e)
		}
	}
	return f
}

// Stamp independent, signed fixture bytes, including intentionally inconsistent
// cases the production builder must reject.
func (f readFixture) chain(t *testing.T, decisions ...egressevidence.Decision) (ReadScope, [][]byte) {
	t.Helper()
	digest, err := RegistryHash(f.scope.Registry)
	if err != nil {
		t.Fatal(err)
	}
	prev := receipt.GenesisHash
	var records [][]byte
	for i, d := range decisions {
		body, e := json.Marshal(receipt.PayloadSecretEgressDecisionV1Struct{RegistryHash: digest, Decision: d})
		if e != nil {
			t.Fatal(e)
		}
		const kind = receipt.PayloadSecretEgressDecisionV1
		r := receipt.EvidenceReceipt{
			RecordType: receipt.RecordTypeEvidenceV2, ReceiptVersion: 2, PayloadKind: kind,
			Canonicalization: receipt.DefaultCanonicalizationProfile(), Crit: receipt.CritForPayloadKind(kind),
			EventID: fmt.Sprintf("01990000-0000-7000-8000-%012d", 100+i), Timestamp: time.Unix(1800000000+int64(i), 0).UTC(),
			Principal: f.scope.Principal, Actor: f.scope.Actor, PolicyHash: f.scope.PolicyHash,
			ChainSeq: uint64(i), ChainPrevHash: prev, Payload: body,
		}
		preimage, e := r.SignablePreimage()
		if e != nil {
			t.Fatal(e)
		}
		r.Signature = receipt.SignatureProof{SignerKeyID: receipt.SignerKeyID(f.scope.PublicKey), KeyPurpose: "receipt-signing", Algorithm: "ed25519", Signature: "ed25519:" + hex.EncodeToString(ed25519.Sign(f.key, preimage))}
		prev, e = receipt.ReceiptHash(r)
		if e != nil {
			t.Fatal(e)
		}
		raw, e := json.Marshal(r)
		if e != nil {
			t.Fatal(e)
		}
		records = append(records, raw)
	}
	f.scope.LastHash = prev
	return f.scope, records
}

func TestReadDecisionRecords(t *testing.T) {
	f := newReadFixture(t)
	scope, rows := f.chain(t, f.intent, f.outcome)
	got, summary, err := ReadDecisionRecords(scope, append(rows, rows[0]))
	if err != nil || summary.Paired != 1 || len(got) != 1 || got[0].Outcome == nil || got[0].DecisionID != f.intent.DecisionID {
		t.Fatalf("paired: %+v, %+v, %v", got, summary, err)
	}
	scope, rows = f.chain(t, f.intent)
	if got, _, err = ReadDecisionRecords(scope, rows); err != nil || len(got) != 1 || got[0].Outcome != nil {
		t.Fatalf("intent only: %+v, %v", got, err)
	}
	scope.LastHash = strings.Repeat("0", 64)
	if got, _, err = ReadDecisionRecords(scope, rows); err == nil || got != nil {
		t.Fatalf("unverified chain returned records: %+v, %v", got, err)
	}
}

func TestReadDecisions(t *testing.T) {
	f := newReadFixture(t)
	s, rows := f.chain(t, f.intent, f.outcome)
	got, err := ReadDecisions(s, [][]byte{rows[0], rows[0], rows[1], rows[0]})
	if err != nil || got != (DecisionSummary{Decisions: 1, Paired: 1, Contradictions: 1, PairedAll: true}) {
		t.Fatalf("paired: %+v, %v", got, err)
	}
	for _, d := range []egressevidence.Decision{f.intent, f.outcome} {
		scope, one := f.chain(t, d)
		got, err = ReadDecisions(scope, one)
		if err != nil || got.PairedAll || got.Decisions != 1 || got.Incomplete != 1 {
			t.Fatalf("unpaired: %+v, %v", got, err)
		}
	}
	f.outcome.Outcome = &egressevidence.Outcome{Release: egressevidence.ReleaseUnknown, ByteForm: egressevidence.ByteFormUnknown}
	s, rows = f.chain(t, f.intent, f.outcome)
	got, err = ReadDecisions(s, rows)
	if err != nil || got.PairedAll || got.Paired != 1 || got.Incomplete != 1 || got.Contradictions != 0 {
		t.Fatalf("unknown outcome: %+v, %v", got, err)
	}
}

func TestReadDecisionsRejectsDrift(t *testing.T) {
	f := newReadFixture(t)
	s, rows := f.chain(t, f.intent, f.outcome)
	reject := func(t *testing.T, scope ReadScope, records [][]byte) {
		t.Helper()
		if got, err := ReadDecisions(scope, records); err == nil || got.PairedAll || strings.Contains(err.Error(), f.intent.RuleID) {
			t.Fatalf("untrusted batch: %+v, %v", got, err)
		}
	}
	for name, edit := range map[string]func(*ReadScope){
		"missing key":       func(v *ReadScope) { v.PublicKey = nil },
		"other key":         func(v *ReadScope) { v.PublicKey = newReadFixture(t).scope.PublicKey },
		"missing tip":       func(v *ReadScope) { v.LastHash = "" },
		"missing registry":  func(v *ReadScope) { v.Registry = nil },
		"registry mismatch": func(v *ReadScope) { site := sampleSite(); site.ID = "sample.other"; v.Registry = registryFor(t, site) },
		"registry superset": func(v *ReadScope) {
			site := sampleSite()
			site.ID = "sample.other"
			v.Registry = registryFor(t, sampleSite(), site)
		},
		"policy":     func(v *ReadScope) { v.PolicyHash = "sha256:" + strings.Repeat("a", 64) },
		"principal":  func(v *ReadScope) { v.Principal = "" },
		"actor":      func(v *ReadScope) { v.Actor = "elsewhere" },
		"delegate":   func(v *ReadScope) { v.DelegationChain = []string{"other"} },
		"generation": func(v *ReadScope) { v.ContractGeneration = 1 },
		"manifest":   func(v *ReadScope) { v.ActiveManifestHash = "other" },
		"contract":   func(v *ReadScope) { v.ContractHash = "other" },
		"selector":   func(v *ReadScope) { v.SelectorID = "other" },
	} {
		t.Run(name, func(t *testing.T) { scope := s; edit(&scope); reject(t, scope, rows) })
	}
	reject(t, s, nil)
	reject(t, s, rows[:1])
	reject(t, s, [][]byte{rows[1], rows[0]})
	reject(t, s, [][]byte{bytes.Replace(rows[0], []byte(f.intent.RuleID), []byte("other"), 1), rows[1]})
	reject(t, s, [][]byte{rows[0], rows[1], append([]byte("{\"chain_seq\":0,"), rows[0][1:]...)})
	other := f.intent
	other.RuleID = "sample.other"
	_, fork := f.chain(t, other)
	reject(t, s, [][]byte{rows[0], fork[0], rows[1]})
	for _, decisions := range [][]egressevidence.Decision{{f.intent, f.intent}, {f.outcome, f.intent}, {other, f.outcome}, {f.intent, f.outcome, f.outcome}} {
		scope, batch := f.chain(t, decisions...)
		reject(t, scope, batch)
	}
	other.SiteID = "sample.undeclared"
	scope, batch := f.chain(t, other)
	reject(t, scope, batch)
}

func TestReadDecisionsObservedRelease(t *testing.T) {
	f := newReadFixture(t)
	for _, tc := range []struct {
		release                    egressevidence.Release
		form                       egressevidence.ByteForm
		incomplete, contradictions int
	}{
		{egressevidence.ReleaseNone, egressevidence.ByteFormNone, 0, 0},
		{egressevidence.ReleasePartial, egressevidence.ByteFormUnknown, 1, 1},
		{egressevidence.ReleaseComplete, egressevidence.ByteFormOriginal, 0, 1},
	} {
		f.outcome.Outcome = &egressevidence.Outcome{Release: tc.release, ByteForm: tc.form}
		scope, raw := f.chain(t, f.intent, f.outcome)
		got, err := ReadDecisions(scope, raw)
		if err != nil || got.Incomplete != tc.incomplete || got.Contradictions != tc.contradictions {
			t.Errorf("%s: %+v %v", tc.release, got, err)
		}
	}
}

func TestReadDecisionsWriterContext(t *testing.T) {
	f := newReadFixture(t)
	s, raw := f.chain(t, f.intent, f.outcome)
	s.PolicyHash = strings.TrimPrefix(s.PolicyHash, "sha256:")
	if got, err := ReadDecisions(s, raw); err != nil || !got.PairedAll {
		t.Errorf("raw policy hash: %+v %v", got, err)
	}
	f.scope.Actor = ""
	s, raw = f.chain(t, f.intent, f.outcome)
	if _, err := ReadDecisions(s, raw); err == nil {
		t.Fatal("accepted missing actor")
	}
	f.scope.Actor = "sample"
	f.scope.Principal = " "
	s, raw = f.chain(t, f.intent, f.outcome)
	if _, err := ReadDecisions(s, raw); err == nil {
		t.Fatal("accepted blank principal")
	}
}

func TestReadDecisionsRefusesV3(t *testing.T) {
	f := newReadFixture(t)
	scope, _ := f.chain(t, f.intent, f.outcome)
	path, key := testreceipt.V3(t, t.TempDir(), false)
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	scope.PublicKey = key
	if got, err := ReadDecisions(scope, bytes.Split(bytes.TrimSpace(data), []byte("\n"))); err == nil || got != (DecisionSummary{}) {
		t.Fatal("accepted a v3 stream as decision receipts")
	}
}
