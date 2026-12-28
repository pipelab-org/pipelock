// Copyright 2026 Pipelab
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/evidenceview"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

// sessionActivity is one recording and its last recorded request.
type sessionActivity struct {
	id      string
	changed time.Time // last write to any of its files
	last    time.Time // last request; zero when it holds only starts and stops
}

// latestActivity compares recorded request timestamps. File timestamps are
// useful for the no-request fallback, but can change independently of receipts.
func latestActivity(location recorder.EvidenceLocation, sessions []string) (best sessionActivity, unread, partial int, err error) {
	entries, err := recorder.ReadEvidenceLocationEntries(location)
	if err != nil {
		return best, 0, 0, fmt.Errorf("reading evidence directory: %w", err)
	}
	changed := make(map[string]time.Time, len(sessions))
	for _, entry := range entries {
		id, _, ok := recorder.ParseEvidenceFilename(entry.Name())
		if !ok || !entry.Type().IsRegular() {
			continue
		}
		info, infoErr := entry.Info()
		if errors.Is(infoErr, fs.ErrNotExist) {
			continue // rotated away since the listing
		}
		if infoErr != nil {
			return best, 0, 0, fmt.Errorf("reading evidence directory: %w", infoErr)
		}
		if info.ModTime().After(changed[id]) {
			changed[id] = info.ModTime()
		}
	}
	for _, id := range sessions {
		receipts, limited, readErr := receipt.ExtractReceiptsFromResolvedSessionDirBounded(location, id, evidenceview.DashboardReceiptReadLimit)
		if readErr != nil {
			unread++
			continue
		}
		if limited {
			partial++
		}
		candidate := sessionActivity{id: id, changed: changed[id]}
		for _, r := range receipts {
			if isRequest(r.ActionRecord) && r.ActionRecord.Timestamp.After(candidate.last) {
				candidate.last = r.ActionRecord.Timestamp
			}
		}
		if best.id == "" || candidate.last.After(best.last) ||
			(candidate.last.IsZero() && best.last.IsZero() && candidate.changed.After(best.changed)) {
			best = candidate
		}
	}
	if best.id == "" {
		return best, unread, partial, errors.New("no readable sessions found; run pipelock evidence doctor on the evidence directory")
	}
	return best, unread, partial, nil
}

// isRequest leaves out what Pipelock and its clients record on every start: the
// session's own records and the opening exchange of an MCP client. A refused
// opening is kept, because someone may be looking for it.
func isRequest(ar receipt.ActionRecord) bool {
	if ar.SessionControl != nil {
		return false
	}
	if ar.Verdict != config.ActionAllow || !strings.HasPrefix(ar.Transport, "mcp_") {
		return true
	}
	switch ar.Target {
	case "initialize", "notifications/initialized", "tools/list":
		return false
	}
	return true
}

func printSessionChoice(w io.Writer, best sessionActivity, total, unread, partial int) {
	why := "it has the most recent recorded request found, " + best.last.Local().Format("Jan _2 15:04:05")
	if best.last.IsZero() {
		why = "no request was found, and it changed last among the readable recordings"
	}
	_, _ = fmt.Fprintf(w, "pipelock: note: %d sessions found in the evidence directory; rendering only session %q: %s. For another, pass --session ID, using the ID from its evidence-ID-*.jsonl file name.\n", total, best.id, why)
	if unread > 0 || partial > 0 {
		_, _ = fmt.Fprintf(w, "pipelock: note: automatic selection is incomplete: %d session(s) could not be read and %d hit the evidence display limits. A later request may be in one of them.\n", unread, partial)
	}
	_, _ = fmt.Fprintln(w, "The multi-agent cross-agent console is available in Pipelock Pro.")
}
