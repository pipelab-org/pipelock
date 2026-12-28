// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/atomicfile"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/evidence/receiptinput"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

// extractSessionReceipts is a seam so a test can write to the recorder between
// session reads, as a running proxy does.
var extractSessionReceipts = receipt.ExtractReceiptsFromSessionDir

// evidenceReadAttempts bounds how often a read is repeated when a running proxy
// wrote to the same evidence while it was being read.
const evidenceReadAttempts = 5

type savedEventReceipt struct {
	Path      string `json:"path"`
	ActionID  string `json:"action_id"`
	Verdict   string `json:"verdict"`
	SignerKey string `json:"signer_key"`
	// UnreadSessions counts damaged recorder sessions that were passed over.
	UnreadSessions int `json:"unread_sessions,omitempty"`
}

// saveEventReceipt writes the signed decision record behind one audit event to
// out. The record is checked against the public key saved beside the configured
// signing key before anything is written, and it must agree with the audit
// event it is offered as proof of.
func saveEventReceipt(cfg *config.Config, report explainEventReport, out string) (*savedEventReceipt, error) {
	// verify-receipt reads a .jsonl file as a whole recorder chain, so the check
	// command printed for a single record under that name would fail.
	if strings.EqualFold(filepath.Ext(out), ".jsonl") {
		return nil, errors.New("--save-receipt writes one record, and verify-receipt reads a .jsonl file as a whole chain; use a name ending in .json")
	}
	if report.hook {
		return nil, errors.New("no signed record: hooks refuse tool calls without signing anything, so the audit log entry is all there is")
	}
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
	found, unread, err := findEventReceipts(fr.Dir, report)
	if err != nil {
		return nil, err
	}
	switch len(found) {
	case 0:
		// A blocked MCP response is signed under the client's request ID, and
		// its audit event names no action. Finding no match proves nothing.
		if report.mcpTransport != "" && report.actionID == "" {
			return nil, fmt.Errorf("the audit log does not say which signed action belongs to %s, so nothing was saved. A signed record may still exist. %s", report.ID, evidenceSessionHint(fr.Dir))
		}
		return nil, fmt.Errorf("no signed record for %s in %s; the audit log entry alone is not signed", report.ID, fr.Dir)
	case 1:
	default:
		return nil, fmt.Errorf("%d signed decisions share %s, so one file cannot stand for it. %s", len(found), report.ID, evidenceSessionHint(fr.Dir))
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
	if err := atomicfile.WriteNew(clean, append(data, '\n'), 0o600); err != nil {
		return nil, fmt.Errorf("--save-receipt: %w", err)
	}
	if strings.HasPrefix(clean, "-") {
		clean = "." + string(filepath.Separator) + clean // not a flag in the printed command
	}
	return &savedEventReceipt{Path: clean, ActionID: rec.ActionRecord.ActionID, Verdict: rec.ActionRecord.Verdict, SignerKey: keyHex, UnreadSessions: unread}, nil
}

// Without --session, evidence view can select an unrelated session.
func evidenceSessionHint(dir string) string {
	return fmt.Sprintf("To inspect a session, take SESSION from an evidence-SESSION-0.jsonl file name and run: pipelock evidence view --receipt-dir %s --session SESSION", cliutil.QuoteCommandArg(dir, runtime.GOOS))
}

// findEventReceipts returns the distinct decision receipts for one audit event.
// The audit event's own action id is exact. Without one, the request id is used
// and may match several decisions, which the caller must not choose between.
//
// An action id is generated per decision, so a session that is damaged or still
// being written elsewhere cannot hold a competing record. It is counted instead
// of failing the search, and only the session holding the record must stay
// unchanged while it is read. A request id can cover several decisions, so
// without an action id every session must be readable and the whole recorder
// must stay unchanged during the search.
func findEventReceipts(dir string, report explainEventReport) (found []receipt.Receipt, unread int, err error) {
	dir = filepath.Clean(dir)
	if report.actionID == "" {
		err = retryChangedEvidence(func() error {
			found = nil
			seen := map[string]bool{}
			return recorder.WalkHistorySessions(dir, func(session string) error {
				receipts, err := extractSessionReceipts(dir, session)
				if err != nil {
					return fmt.Errorf("read recorder session %s: %w", session, err)
				}
				found = appendEventReceipts(found, seen, receipts, report)
				return nil
			})
		})
		if err != nil {
			return nil, 0, fmt.Errorf("search signed records: %w", err)
		}
		return found, 0, nil
	}

	var sessions []string
	err = retryChangedEvidence(func() error {
		sessions = nil
		return recorder.WalkHistorySessions(dir, func(session string) error {
			sessions = append(sessions, session)
			return nil
		})
	})
	if err != nil {
		return nil, 0, fmt.Errorf("search signed records: %w", err)
	}
	var damaged []error
	seen := map[string]bool{}
	for _, session := range sessions {
		var receipts []receipt.Receipt
		err := retryChangedEvidence(func() (err error) {
			receipts, err = extractSessionReceipts(dir, session)
			return err
		})
		if err != nil {
			damaged = append(damaged, fmt.Errorf("read recorder session %s: %w", session, err))
			continue
		}
		found = appendEventReceipts(found, seen, receipts, report)
	}
	if len(found) == 0 && len(damaged) > 0 {
		return nil, 0, fmt.Errorf("the signed record was not found, and part of the recorder could not be read: %w", errors.Join(damaged...))
	}
	return found, len(damaged), nil
}

// MCP can issue an audit request ID after signing a refusal. In that case
// the action ID and transport link the two records. Never ignore a signed
// request ID or infer MCP from a caller-supplied method name.
func (report explainEventReport) matchesDecision(ar *receipt.ActionRecord) bool {
	if report.actionID != "" && ar.ActionID != report.actionID {
		return false
	}
	if report.requestID == "" {
		return report.actionID != ""
	}
	if ar.RequestID != "" {
		return ar.RequestID == report.requestID
	}
	if report.actionID == "" || ar.Transport != report.mcpTransport {
		return false
	}
	switch ar.Transport {
	case "mcp_stdio", "mcp_http", "mcp_http_upstream", "mcp_http_listener", "mcp_ws":
		return true
	default:
		return false
	}
}

// appendEventReceipts adds the decision receipts that match the event and have
// not been seen before.
func appendEventReceipts(found []receipt.Receipt, seen map[string]bool, receipts []receipt.Receipt, report explainEventReport) []receipt.Receipt {
	for _, rec := range receipts {
		ar := rec.ActionRecord
		if !report.matchesDecision(&ar) || ar.DecisionPhase == receipt.DecisionPhaseOutcome || seen[ar.ActionID] {
			continue
		}
		seen[ar.ActionID] = true
		found = append(found, rec)
	}
	return found
}

// retryChangedEvidence repeats a read that reached no verdict because the
// evidence changed underneath it. Any other error is final.
func retryChangedEvidence(read func() error) error {
	var err error
	for range evidenceReadAttempts {
		if err = read(); !errors.Is(err, recorder.ErrEvidenceChanged) {
			return err
		}
	}
	return fmt.Errorf("a running proxy kept writing to the recorder; try again: %w", err)
}
