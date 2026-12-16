// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package receipt

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

const (
	v2WedgedHead = "f3dba8abdbadeab439c263bc611ef39646a18bbd8e23f673c3adc471f9bd82ac"
	v2Canary     = "v2Aa1Bb2Cc3Dd4Ee5Ff6"
)

func TestEvidenceReceiptSchemaCoversEnvelope(t *testing.T) {
	classes := evidenceReceiptProducer.Classification()
	typ := reflect.TypeOf(EvidenceReceipt{})
	seen := map[string]bool{}
	for i := 0; i < typ.NumField(); i++ {
		name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
		if name == "" || name == "-" {
			continue
		}
		seen[name] = true
		if _, ok := classes[name]; !ok {
			t.Errorf("envelope field %q is not classified", name)
		}
	}
	for path := range classes {
		root, _, _ := strings.Cut(strings.TrimSuffix(path, "[]"), ".")
		if !seen[root] {
			t.Errorf("classified path %q is not an envelope field", path)
		}
	}
}

func v2Recorder(t *testing.T) *recorder.Recorder {
	t.Helper()
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: "dlp-phi-icd-10", Regex: v2WedgedHead[:24], Severity: config.SeverityHigh})
	cfg.CanaryTokens = config.CanaryTokens{Enabled: true, Tokens: []config.CanaryToken{{Name: "v2_canary", Value: v2Canary}}}
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	rec, err := recorder.NewWithScanner(recorder.Config{Enabled: true, Dir: t.TempDir(), Redact: true}, sc, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close() })
	return rec
}

func v2Detail(t *testing.T, mutate func(m map[string]any)) []byte {
	t.Helper()
	m := map[string]any{
		"record_type": "evidence_receipt", "receipt_version": 2, "payload_kind": string(PayloadProxyDecision),
		"canonicalization": "jcs", "crit": []string{"payload"}, "event_id": receiptcontent.NewGeneratedID().String(),
		"timestamp": time.Now().UTC(), "principal": "operator", "actor": "agent",
		"signature": map[string]any{"signer_key_id": v2WedgedHead, "key_purpose": "receipt-signing", "algorithm": "ed25519", "signature": v2WedgedHead},
		"chain_seq": 7, "chain_prev_hash": v2WedgedHead, "policy_hash": "sha256:" + strings.Repeat("0", 64),
		"payload": map[string]any{"transport": "forward", "action_type": "read", "verdict": "allow", "winning_source": "policy", "target": "https://api.vendor.example/x"},
	}
	if mutate != nil {
		mutate(m)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestRecordEvidenceExcludesGeneratedFields(t *testing.T) {
	rec := v2Recorder(t)
	raw := v2Detail(t, nil)
	// Precondition: the old whole-detail preflight refuses this receipt.
	if _, err := rec.PreflightSignedReceiptDetail(json.RawMessage(raw)); err == nil {
		t.Fatal("precondition: the bundle-equivalent detector must refuse the whole signed receipt")
	}
	session := recorder.DefaultSessionBase
	for i := 0; i < 3; i++ {
		if err := recordEvidence(context.Background(), rec, session, raw, i%2 == 1); err != nil {
			t.Fatalf("v2 receipt with generated wedged head refused: %v", err)
		}
	}
}

func TestRecordEvidenceRejectsContentWithoutRedacting(t *testing.T) {
	for name, mutate := range map[string]func(map[string]any){
		"payload target": func(m map[string]any) {
			m["payload"].(map[string]any)["target"] = "https://api.vendor.example/?k=" + v2Canary
		},
		"principal":                        func(m map[string]any) { m["principal"] = v2Canary },
		"chosen event id":                  func(m map[string]any) { m["event_id"] = v2Canary },
		"unknown payload member":           func(m map[string]any) { m["payload"].(map[string]any)[v2Canary] = "x" },
		"split across principal and actor": func(m map[string]any) { m["principal"], m["actor"] = v2Canary[:10], v2Canary[10:] },
		"selector split across payload field": func(m map[string]any) {
			m["selector_id"], m["payload"].(map[string]any)["live_verdict"] = v2Canary[:8], v2Canary[8:]
		},
	} {
		t.Run(name, func(t *testing.T) {
			rec := v2Recorder(t)
			err := recordEvidence(context.Background(), rec, recorder.DefaultSessionBase, v2Detail(t, mutate), false)
			if !errors.Is(err, receiptcontent.ErrRejected) || strings.Contains(err.Error(), v2Canary) {
				t.Fatalf("err = %v, want content rejection without echo", err)
			}
			if err := recordEvidence(context.Background(), rec, recorder.DefaultSessionBase, v2Detail(t, nil), false); err != nil {
				t.Fatalf("clean receipt after rejection: %v", err)
			}
		})
	}
}

type plainRecorder struct{ entries []recorder.Entry }

func (p *plainRecorder) Record(e recorder.Entry) error { p.entries = append(p.entries, e); return nil }

func TestRecordEvidenceFallbackAndMirrorDerivation(t *testing.T) {
	p := &plainRecorder{}
	raw := v2Detail(t, nil)
	if err := recordEvidence(context.Background(), p, "s", raw, false); err != nil {
		t.Fatal(err)
	}
	if len(p.entries) != 1 || p.entries[0].Summary != "proxy_decision: read allow via policy" || p.entries[0].Transport != "forward" {
		t.Fatalf("entry = %+v", p.entries)
	}
	if err := recordEvidence(context.Background(), p, "s", raw, true); !errors.Is(err, ErrNoDurableRecorder) {
		t.Fatalf("durable on plain recorder: %v", err)
	}
	if err := recordEvidence(context.Background(), p, "s", []byte(`{`), false); err == nil {
		t.Fatal("malformed detail accepted")
	}
	shadow := v2Detail(t, func(m map[string]any) { m["payload_kind"] = string(PayloadShadowDelta) })
	if err := recordEvidence(context.Background(), p, "s", shadow, false); err != nil || p.entries[1].Summary != string(PayloadShadowDelta) {
		t.Fatalf("shadow mirror = %+v, %v", p.entries, err)
	}
}

func TestDeclaredPayloadMembersAreNotKeyCandidates(t *testing.T) {
	keys := func(detail []byte) []string {
		t.Helper()
		proj, err := evidenceReceiptProducer.Project(detail)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, a := range proj.Atoms() {
			if a.Kind == receiptcontent.AtomKey && strings.HasPrefix(a.Path, "payload.") {
				out = append(out, a.Path)
			}
		}
		return out
	}
	// Fixed member names are not caller content, so they take no slot in the
	// bounded fragment reconstruction; their values still do.
	full := v2Detail(t, func(m map[string]any) {
		p := m["payload"].(map[string]any)
		p["live_verdict"], p["policy_sources"], p["rule_id"] = "allow", []string{"policy"}, "r1"
	})
	if got := keys(full); len(got) != 0 {
		t.Fatalf("declared payload members projected as key atoms: %v", got)
	}
	// An undeclared member name is caller content and stays a key atom.
	extra := v2Detail(t, func(m map[string]any) { m["payload"].(map[string]any)["undeclared"] = "x" })
	if got := keys(extra); len(got) != 1 {
		t.Fatalf("undeclared payload member key atoms = %v, want one", got)
	}
}

// A scan taken before the receipt was final binds only to the content it
// scanned. Recording different content with that scan rescans the final
// bytes, so a clean prescan can never carry detector-positive content to disk,
// and a matching prescan is bound without a second scan.
var prescanTestStamper = NewStamper("test.prescan")

func TestPrescanNeverVouchesForDifferentContent(t *testing.T) {
	rec := v2Recorder(t)
	stamper := prescanTestStamper
	clean := v2Receipt()
	pre, err := stamper.Prescan(context.Background(), rec, clean)
	if err != nil {
		t.Fatalf("prescan of a clean receipt: %v", err)
	}
	dirty := v2Receipt()
	dirty.Principal = v2Canary
	if err := stamper.RecordPrescanned(context.Background(), rec, recorder.DefaultSessionBase, dirty, false, pre); !errors.Is(err, receiptcontent.ErrRejected) {
		t.Fatalf("different content recorded with a clean prescan: err = %v, want content rejection", err)
	}
	final := v2Receipt()
	final.ChainSeq, final.Timestamp = 7, final.Timestamp.Add(time.Second)
	if err := stamper.RecordPrescanned(context.Background(), rec, recorder.DefaultSessionBase, final, false, pre); err != nil {
		t.Fatalf("generated fields changed after the prescan: %v", err)
	}
	if _, err := stamper.Prescan(context.Background(), rec, dirty); !errors.Is(err, receiptcontent.ErrRejected) {
		t.Fatalf("prescan of detector-positive content: err = %v, want content rejection", err)
	}
	var none *Stamper
	if _, err := none.Prescan(context.Background(), rec, clean); !errors.Is(err, ErrNoStamper) {
		t.Fatalf("nil stamper prescan: %v", err)
	}
	if pre, err := stamper.Prescan(context.Background(), &plainRecorder{}, clean); err != nil || pre == nil {
		t.Fatalf("plain recorder prescan = %v, %v", pre, err)
	}
}

// countingRecorder counts content scans on a real recorder.
type countingRecorder struct {
	*recorder.Recorder
	scans int
}

func (c *countingRecorder) ScanReceiptContent(ctx context.Context, p *receiptcontent.Producer, detail []byte) (receiptcontent.Report, *recorder.ContentScan, error) {
	c.scans++
	return c.Recorder.ScanReceiptContent(ctx, p, detail)
}

// A prescan is reused when only generated fields changed, and a scan from one
// recorder is never accepted by another.
func TestPrescanReuseAndRecorderBinding(t *testing.T) {
	counting := &countingRecorder{Recorder: v2Recorder(t)}
	pre, err := prescanTestStamper.Prescan(context.Background(), counting, v2Receipt())
	if err != nil {
		t.Fatal(err)
	}
	final := v2Receipt()
	final.ChainSeq, final.Timestamp = 9, final.Timestamp.Add(time.Second)
	if err := prescanTestStamper.RecordPrescanned(context.Background(), counting, recorder.DefaultSessionBase, final, false, pre); err != nil {
		t.Fatal(err)
	}
	if counting.scans != 1 {
		t.Fatalf("content scanned %d times, want the prescan reused", counting.scans)
	}

	other := v2Recorder(t)
	foreign, err := prescanTestStamper.Prescan(context.Background(), counting, v2Receipt())
	if err != nil {
		t.Fatal(err)
	}
	err = prescanTestStamper.RecordPrescanned(context.Background(), other, recorder.DefaultSessionBase, v2Receipt(), false, foreign)
	if err == nil || !strings.Contains(err.Error(), "attestation is invalid") {
		t.Fatalf("scan from another recorder err = %v, want an attestation refusal", err)
	}
	if err := other.Close(); err != nil {
		t.Fatal(err)
	}
	if files, _ := filepath.Glob(filepath.Join(other.Dir(), "evidence-*.jsonl")); len(files) != 0 {
		t.Fatalf("refused record wrote evidence: %v", files)
	}
}

func TestDecisionProjectionKeepsVariableContent(t *testing.T) {
	detail := v2Detail(t, func(m map[string]any) {
		m["payload_kind"] = string(PayloadSecretEgressDecisionV1)
		m["payload"] = map[string]any{"decision": map[string]any{
			"phase": "intent", "transport": "future", "rule_id": "sample",
			"authorization": map[string]any{"ref": "reference", "extra": "value"},
		}}
	})
	p, err := evidenceReceiptProducer.Project(detail)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	keys := 0
	for _, a := range p.Atoms() {
		if !strings.HasPrefix(a.Path, "payload.decision") {
			continue
		}
		if a.Kind == receiptcontent.AtomKey {
			keys++
			continue
		}
		seen[a.Path] = true
		if a.Fixed != (a.Path == "payload.decision.phase") {
			t.Errorf("unexpected fixed classification for %s", a.Path)
		}
	}
	if keys != 1 {
		t.Errorf("unknown key count = %d", keys)
	}
	for _, key := range []string{"phase", "transport", "rule_id", "authorization.ref", "authorization.extra"} {
		if !seen["payload.decision."+key] {
			t.Errorf("missing content for %s", key)
		}
	}
}

func TestDecisionGeneratedIDsProvenAndUnprovenRejected(t *testing.T) {
	provenAction := receiptcontent.NewGeneratedID().String()
	provenDecision := receiptcontent.NewGeneratedID().String()
	provenDetail := v2Detail(t, func(m map[string]any) {
		m["payload_kind"] = string(PayloadSecretEgressDecisionV1)
		m["payload"] = map[string]any{"decision": map[string]any{
			"action_id":   provenAction,
			"decision_id": provenDecision,
			"transport":   "reverse",
			"rule_id":     "dlp.benignmarker",
		}}
	})
	p, err := evidenceReceiptProducer.Project(provenDetail)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range p.Atoms() {
		if a.Path == "payload.decision.action_id" || a.Path == "payload.decision.decision_id" {
			t.Fatalf("process-minted %s should be excluded as ProvenID, got atom %+v", a.Path, a)
		}
	}

	// Unproven values (including a synthetic UUIDv7 whose tail bridges with
	// fixed fields into a valid IBAN or a canary string) must stay projected
	// as unredactable identity atoms and reject.
	rec := v2Recorder(t)
	for _, tc := range []struct {
		name           string
		unprovenPath   string
		expectAtomPath bool
		mutate         func(map[string]any)
	}{
		{
			name:           "unproven canary action_id",
			unprovenPath:   "payload.decision.action_id",
			expectAtomPath: true,
			mutate: func(m map[string]any) {
				m["payload_kind"] = string(PayloadSecretEgressDecisionV1)
				m["payload"] = map[string]any{"decision": map[string]any{
					"action_id":   v2Canary,
					"decision_id": provenDecision,
					"transport":   "reverse",
					"rule_id":     "dlp.benignmarker",
				}}
			},
		},
		{
			name:           "unproven canary decision_id",
			unprovenPath:   "payload.decision.decision_id",
			expectAtomPath: true,
			mutate: func(m map[string]any) {
				m["payload_kind"] = string(PayloadSecretEgressDecisionV1)
				m["payload"] = map[string]any{"decision": map[string]any{
					"action_id":   provenAction,
					"decision_id": v2Canary,
					"transport":   "reverse",
					"rule_id":     "dlp.benignmarker",
				}}
			},
		},
		{
			name:         "unproven synthetic uuid bridging iban",
			unprovenPath: "payload.decision.decision_id",
			mutate: func(m map[string]any) {
				m["payload_kind"] = string(PayloadSecretEgressDecisionV1)
				m["payload"] = map[string]any{"decision": map[string]any{
					"action_id":   provenAction,
					"decision_id": "01a280cd-806d-796e-9c2d-de318647b6c7",
					"transport":   "reverse",
					"rule_id":     "dlp.benignmarker",
				}}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := v2Detail(t, tc.mutate)
			proj, projErr := evidenceReceiptProducer.Project(raw)
			if projErr != nil {
				t.Fatalf("Project: %v", projErr)
			}
			foundIdentity := false
			for _, a := range proj.Atoms() {
				if a.Path == tc.unprovenPath {
					if !a.Identity {
						t.Fatalf("unproven %s atom must have Identity=true, got %+v", tc.unprovenPath, a)
					}
					foundIdentity = true
				}
			}
			if !foundIdentity {
				t.Fatalf("expected unproven %s atom in projection, got %+v", tc.unprovenPath, proj.Atoms())
			}
			err := recordEvidence(context.Background(), rec, recorder.DefaultSessionBase, raw, false)
			var rej *receiptcontent.RejectionError
			if !errors.As(err, &rej) || !errors.Is(err, receiptcontent.ErrRejected) {
				t.Fatalf("err = %v, want *receiptcontent.RejectionError", err)
			}
			if tc.expectAtomPath && (rej.Path != tc.unprovenPath || !rej.Identity) {
				t.Fatalf("rejection = %+v, want Path=%q Identity=true", rej, tc.unprovenPath)
			}
		})
	}
}
