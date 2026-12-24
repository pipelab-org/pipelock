// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/evidence/receiptinput"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

type savedEventReceipt struct {
	Path      string `json:"path"`
	ActionID  string `json:"action_id"`
	Verdict   string `json:"verdict"`
	SignerKey string `json:"signer_key"`
}

// saveEventReceipt writes the signed decision record behind one audit event to
// out. The record is checked against the public key saved beside the configured
// signing key before anything is written, and it must agree with the audit
// event it is offered as proof of.
func saveEventReceipt(cfg *config.Config, report explainEventReport, out string) (*savedEventReceipt, error) {
	fr := cfg.FlightRecorder
	if fr.Dir == "" || fr.SigningKeyPath == "" {
		return nil, errors.New("no signed record: this config has no flight_recorder directory and signing key")
	}
	var verdict string
	switch report.Outcome {
	case explainEventOutcomeBlocked:
		verdict = config.ActionBlock
	case explainEventOutcomeAllowed:
		verdict = config.ActionAllow
	case explainEventOutcomeWarned:
		verdict = config.ActionWarn
	case explainEventOutcomeModified:
		verdict = config.ActionStrip
	default:
		return nil, errors.New("no final audit decision to match to a signed record")
	}
	pub, err := signing.LoadPublicKey(fr.SigningKeyPath + ".pub")
	if err != nil {
		return nil, fmt.Errorf("read the recorder's public key: %w", err)
	}
	keyHex := hex.EncodeToString(pub)
	if err := receiptinput.Refuse(fr.Dir, "explain event --save-receipt", "the single-receipt export"); err != nil {
		return nil, err
	}
	found, err := findEventReceipts(fr.Dir, report)
	if err != nil {
		return nil, err
	}
	switch len(found) {
	case 0:
		return nil, fmt.Errorf("no signed record for %s in %s; the audit log entry alone is not signed", report.ID, fr.Dir)
	case 1:
	default:
		return nil, fmt.Errorf("%d signed decisions share %s, so one file cannot stand for it; review them with 'pipelock evidence view --receipt-dir %s'", len(found), report.ID, fr.Dir)
	}
	rec := found[0]
	if err := receipt.VerifyWithKey(rec, keyHex); err != nil {
		return nil, fmt.Errorf("the signed record for %s does not verify, so it was not saved: %w", report.ID, err)
	}
	if rec.ActionRecord.Verdict != verdict {
		return nil, fmt.Errorf("the signed record says %q but the audit log says %q; nothing was saved", rec.ActionRecord.Verdict, report.Outcome)
	}
	data, err := receipt.Marshal(rec)
	if err != nil {
		return nil, fmt.Errorf("encode signed record: %w", err)
	}
	clean := filepath.Clean(out)
	f, err := os.OpenFile(clean, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("--save-receipt: %w", err)
	}
	if err := finishNewFile(f, clean, append(data, '\n')); err != nil {
		return nil, fmt.Errorf("--save-receipt: %w", err)
	}
	return &savedEventReceipt{Path: clean, ActionID: rec.ActionRecord.ActionID, Verdict: rec.ActionRecord.Verdict, SignerKey: keyHex}, nil
}

// finishNewFile fills a file this run just created. On failure it removes the
// file, so a partial record is never left behind to be mistaken for proof or to
// block a retry.
func finishNewFile(f io.WriteCloser, path string, data []byte) error {
	_, err := f.Write(data)
	if err = errors.Join(err, f.Close()); err != nil {
		return errors.Join(err, os.Remove(path))
	}
	return nil
}

// findEventReceipts returns the distinct decision receipts for one audit event.
// The audit event's own action id is exact. Without one, the request id is used
// and may match several decisions, which the caller must not choose between.
func findEventReceipts(dir string, report explainEventReport) ([]receipt.Receipt, error) {
	var found []receipt.Receipt
	seen := map[string]bool{}
	err := recorder.WalkHistorySessions(filepath.Clean(dir), func(session string) error {
		receipts, err := receipt.ExtractReceiptsFromSessionDir(dir, session)
		if err != nil {
			return fmt.Errorf("read recorder session %s: %w", session, err)
		}
		for _, rec := range receipts {
			ar := rec.ActionRecord
			match := (report.requestID != "" || report.actionID != "") &&
				(report.requestID == "" || ar.RequestID == report.requestID) &&
				(report.actionID == "" || ar.ActionID == report.actionID)
			if !match || ar.DecisionPhase == receipt.DecisionPhaseOutcome || seen[ar.ActionID] {
				continue
			}
			seen[ar.ActionID] = true
			found = append(found, rec)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("search signed records: %w", err)
	}
	return found, nil
}
