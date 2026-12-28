// Copyright 2026 Pipelab
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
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

// latestActivity finds the recording a person most likely means: the one with
// the most recent request. Every start of every proxy makes a recording, so
// most hold no request at all.
//
// A recording cannot hold a request later than its last write, so older files
// are not read once a later request is known.
func latestActivity(location recorder.EvidenceLocation, sessions []string) (best sessionActivity, unread int, err error) {
	entries, err := os.ReadDir(location.Dir)
	if err != nil {
		return best, 0, fmt.Errorf("reading evidence directory: %w", err)
	}
	changed := make(map[string]time.Time, len(sessions))
	for _, entry := range entries {
		id, _, ok := recorder.ParseEvidenceFilename(entry.Name())
		if !ok {
			continue
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			if errors.Is(infoErr, os.ErrNotExist) {
				continue // rotated away since the listing
			}
			return best, 0, fmt.Errorf("reading evidence directory: %w", infoErr)
		}
		if info.ModTime().After(changed[id]) {
			changed[id] = info.ModTime()
		}
	}
	all := make([]sessionActivity, 0, len(sessions))
	for _, id := range sessions {
		all = append(all, sessionActivity{id: id, changed: changed[id]})
	}
	slices.SortStableFunc(all, func(a, b sessionActivity) int { return b.changed.Compare(a.changed) })

	pick := -1 // the newest readable recording until one with a request is found
	for i := range all {
		if pick >= 0 && !all[pick].last.IsZero() && all[pick].last.After(all[i].changed) {
			break
		}
		receipts, limited, readErr := receipt.ExtractReceiptsFromResolvedSessionDirBounded(location, all[i].id, evidenceview.DashboardReceiptReadLimit)
		if readErr != nil {
			unread++
			continue
		}
		for _, r := range receipts {
			if isRequest(r.ActionRecord) && r.ActionRecord.Timestamp.After(all[i].last) {
				all[i].last = r.ActionRecord.Timestamp
			}
		}
		if limited && !all[i].last.IsZero() && all[i].changed.After(all[i].last) {
			// Later requests may lie past the part that was read.
			all[i].last = all[i].changed
		}
		if pick < 0 || all[i].last.After(all[pick].last) {
			pick = i
		}
	}
	return all[max(pick, 0)], unread, nil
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

func printSessionChoice(w io.Writer, best sessionActivity, total, unread int) {
	why := "it has the most recent request, " + best.last.Local().Format("Jan _2 15:04:05")
	if best.last.IsZero() {
		why = "no session holds a request, and it changed last"
	}
	_, _ = fmt.Fprintf(w, "pipelock: note: %d sessions found in the evidence directory; rendering only session %q: %s. For another, pass --session ID, using the ID from its evidence-ID-*.jsonl file name.\n", total, best.id, why)
	if unread > 0 {
		_, _ = fmt.Fprintf(w, "pipelock: note: %d session(s) could not be read, so a later request may be in one of them. To check: pipelock evidence doctor DIR\n", unread)
	}
	_, _ = fmt.Fprintln(w, "The multi-agent cross-agent console is available in Pipelock Pro.")
}
