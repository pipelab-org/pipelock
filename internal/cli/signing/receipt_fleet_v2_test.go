// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/signedexport"
	"github.com/luckyPipewrench/pipelock/internal/testsignedexport"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/evidence/endproof"
	"github.com/luckyPipewrench/pipelock/internal/fleetreceipt"
)

func TestFleetReportV2VerificationRemainsFree(t *testing.T) {
	t.Setenv("PIPELOCK_LICENSE_KEY", "")
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := fleetReportStatementWithLimits([]string{fleetLimitL1NoReplay})
	s.PredicateType = fleetreceipt.PredicateTypeV2
	s.Predicate.SchemaVersion = 2
	s.Predicate.SourceBatches[0].Chain = &fleetreceipt.ChainIdentity{EntryVersion: 2, SessionID: "run-a"}
	env, err := fleetreceipt.SignStatement(s, "report-key", priv)
	if err != nil {
		t.Fatal(err)
	}
	data, err := fleetreceipt.MarshalEnvelope(env)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "fleet-v2.dsse.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	assertFleetPartial(t, verifyFleetReportWithOptions(&out, path, fleetReportVerifyOptions{trustedKeys: []string{hex.EncodeToString(pub)}}))
	if !strings.Contains(out.String(), "FLEET RECEIPT VALID PREFIX, END UNPROVEN") || !strings.Contains(out.String(), fleetLimitL1NoReplay) {
		t.Fatal("missing assurance limits")
	}
	if !strings.Contains(out.String(), "cross_session_continuity_unproven (receiver observations unavailable)") {
		t.Fatal("archived v2 must display unavailable history")
	}
	s.Predicate.History = &fleetreceipt.History{
		Continuity: fleetreceipt.ContinuityUnproven,
		Sessions:   []fleetreceipt.ObservedChain{{InstanceID: s.Predicate.SourceBatches[0].InstanceID, Chain: *s.Predicate.SourceBatches[0].Chain, FirstReceived: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Format(time.RFC3339), LastReceived: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Format(time.RFC3339), SeqStart: s.Predicate.SourceBatches[0].SeqStart, SeqEnd: s.Predicate.SourceBatches[0].SeqEnd}},
		Gaps:       []fleetreceipt.SequenceGap{}, Retention: fleetreceipt.RetentionCoverage{HistoryUnknown: true, PrunedBefore: "2026-01-01T00:00:00Z"},
	}
	env, err = fleetreceipt.SignStatement(s, "report-key", priv)
	if err != nil {
		t.Fatal(err)
	}
	data, err = fleetreceipt.MarshalEnvelope(env)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	assertFleetPartial(t, verifyFleetReportWithOptions(&out, path, fleetReportVerifyOptions{trustedKeys: []string{hex.EncodeToString(pub)}}))
	for _, fact := range []string{fleetreceipt.ContinuityUnproven, "Multiple sessions: false", "Sequence gaps:    0", "History unknown:  true", "Pruned before:    2026-01-01T00:00:00Z"} {
		if !strings.Contains(out.String(), fact) {
			t.Fatalf("missing signed history fact %q: %s", fact, out.String())
		}
	}
	wrong, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// A verified report now exits 3, so a non-nil error alone cannot show the
	// key was refused; the refusal must not be the partial verdict.
	if err := verifyFleetReportWithOptions(&out, path, fleetReportVerifyOptions{trustedKeys: []string{hex.EncodeToString(wrong)}}); err == nil || cliutil.ExitCodeOf(err) == endproof.ExitPrefix {
		t.Fatalf("wrong key accepted: %v (code %d)", err, cliutil.ExitCodeOf(err))
	}
}

func TestMLDSAFleetReportVerification(t *testing.T) {
	pub, path := writeFleetReportStatement(t, fleetReportStatementWithLimits([]string{fleetLimitL1NoReplay}))
	for _, jsonMode := range []bool{true, false} {
		name := "text"
		if jsonMode {
			name = "json"
		}
		t.Run(name, func(t *testing.T) {
			testsignedexport.Check(t, signedexport.FleetReport, path, func(pin string) (string, error) {
				cmd := VerifyReceiptCmd()
				var out bytes.Buffer
				cmd.SetOut(&out)
				args := []string{path, "--fleet-report", "--key", hex.EncodeToString(pub), "--allow-prefix"}
				if jsonMode {
					args = append(args, "--json")
				}
				if pin != "" {
					args = append(args, "--"+signedexport.PinFlag, pin)
				}
				cmd.SetArgs(args)
				err := cmd.Execute()
				if pin == "" {
					if strings.Contains(out.String(), "signatures_checked") || strings.Contains(out.String(), "Signatures checked") {
						t.Errorf("unpinned %s output reported companion verification:\n%s", name, out.String())
					}
					return out.String() + "Ed25519 only", err
				}
				return out.String(), err
			})
		})
	}
}
