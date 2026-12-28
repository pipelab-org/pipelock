// Copyright 2026 Pipelab
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/evidenceview"
	"github.com/luckyPipewrench/pipelock/internal/httpstream"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

// sessionActivity is one recording and its last recorded request.
type sessionActivity struct {
	id      string
	changed time.Time // last write to any of its files
	last    time.Time // last request; zero when it holds only starts and stops
}

// maxSessionsCompared bounds the wait in a folder with years of recordings.
const maxSessionsCompared = 200

const transportAdmissionLayer = "mcp_transport_admission"

// sessionGaps counts the recordings that could hide a later request.
type sessionGaps struct{ unread, partial, unchecked int }

// latestActivity compares recorded request timestamps. A file timestamp can
// change independently of the receipts, so it never decides which request is
// later. It orders the reading, so that what the bound leaves out changed
// longest ago, and it settles the choice when no recording holds a request.
func latestActivity(location recorder.EvidenceLocation, sessions []string) (best sessionActivity, gaps sessionGaps, err error) {
	entries, err := recorder.ReadEvidenceLocationEntries(location)
	if err != nil {
		return best, gaps, fmt.Errorf("reading evidence directory: %w", err)
	}
	changed := make(map[string]time.Time, len(sessions))
	files := make(map[string][]string, len(sessions))
	for _, entry := range entries {
		id, _, ok := recorder.ParseEvidenceFilename(entry.Name())
		if !ok || entry.IsDir() {
			continue
		}
		files[id] = append(files[id], entry.Name())
		if !entry.Type().IsRegular() {
			continue
		}
		info, infoErr := entry.Info()
		if errors.Is(infoErr, fs.ErrNotExist) {
			continue // rotated away since the listing
		}
		if infoErr != nil {
			return best, gaps, fmt.Errorf("reading evidence directory: %w", infoErr)
		}
		if info.ModTime().After(changed[id]) {
			changed[id] = info.ModTime()
		}
	}
	sessions = slices.Clone(sessions)
	slices.SortStableFunc(sessions, func(a, b string) int { return changed[b].Compare(changed[a]) })
	for i, id := range sessions {
		if i >= maxSessionsCompared && !best.last.IsZero() {
			gaps.unchecked = len(sessions) - i
			break
		}
		receipts, limited, readErr := receipt.ExtractReceiptsFromSessionFilesBounded(location, id, files[id], evidenceview.DashboardReceiptReadLimit)
		if readErr != nil {
			gaps.unread++
			continue
		}
		if limited {
			gaps.partial++
		}
		candidate := sessionActivity{id: id, changed: changed[id], last: lastRequestTime(receipts)}
		if best.id == "" || candidate.last.After(best.last) ||
			(candidate.last.IsZero() && best.last.IsZero() && candidate.changed.After(best.changed)) {
			best = candidate
		}
	}
	if best.id == "" {
		return best, gaps, errors.New("no readable sessions found; run pipelock evidence doctor on the evidence directory")
	}
	return best, gaps, nil
}

// lastRequestTime reads receipts in chain order. A routine stream outcome
// follows its admission and shares its action ID, transport, method and target.
func lastRequestTime(receipts []receipt.Receipt) time.Time {
	type streamAction struct{ id, transport, method, target string }
	var last time.Time
	var admissions map[streamAction]struct{}
	for _, r := range receipts {
		ar := r.ActionRecord
		if strings.HasPrefix(ar.Transport, "mcp_") {
			action := streamAction{ar.ActionID, ar.Transport, ar.Method, ar.Target}
			if ar.Layer == transportAdmissionLayer && ar.Verdict == config.ActionForward && ar.ActionID != "" {
				if admissions == nil {
					admissions = make(map[streamAction]struct{})
				}
				admissions[action] = struct{}{}
			}
			if _, admitted := admissions[action]; admitted && isRoutineStreamOutcome(ar) {
				continue
			}
		}
		if isRequest(ar) && ar.Timestamp.After(last) {
			last = ar.Timestamp
		}
	}
	return last
}

func isRoutineStreamOutcome(ar receipt.ActionRecord) bool {
	if ar.Layer != "outcome" {
		return false
	}
	return (ar.Verdict == config.ActionForward && ar.Pattern == "status=completed bytes=unknown reason=stream_completed") ||
		(ar.Verdict == config.ActionWarn && ar.Pattern == "status=cancelled bytes=unknown reason="+httpstream.Cancelled)
}

// isRequest leaves out what Pipelock and its clients record on every start: the
// session's own records and the opening exchange of an MCP client. A refused
// opening is kept, because someone may be looking for it.
func isRequest(ar receipt.ActionRecord) bool {
	if ar.SessionControl != nil {
		return false
	}
	if !strings.HasPrefix(ar.Transport, "mcp_") {
		return true
	}
	if ar.Layer == transportAdmissionLayer && ar.Verdict == config.ActionForward {
		return false // a connection opened; its calls have their own receipts
	}
	switch ar.Target {
	case "initialize", "tools/list":
		return ar.Verdict != config.ActionAllow
	case "notifications/initialized":
		return ar.Verdict != config.ActionAllow && ar.Verdict != config.ActionForward
	}
	return true
}

func printSessionChoice(w io.Writer, best sessionActivity, total int, gaps sessionGaps) {
	why := "it has the most recent recorded request found, " + best.last.Local().Format("Jan _2 15:04:05")
	if best.last.IsZero() {
		why = "no request was found, and it changed last among the readable recordings"
	}
	_, _ = fmt.Fprintf(w, "pipelock: note: %d sessions found in the evidence directory; rendering only session %q: %s. For another, pass --session ID, using the ID from its evidence-ID-*.jsonl file name.\n", total, best.id, why)
	if gaps.unread > 0 || gaps.partial > 0 {
		_, _ = fmt.Fprintf(w, "pipelock: note: automatic selection is incomplete: %d session(s) could not be read and %d hit the evidence display limits. A later request may be in one of them.\n", gaps.unread, gaps.partial)
	}
	if gaps.unchecked > 0 {
		_, _ = fmt.Fprintf(w, "pipelock: note: %d session(s) whose files changed longest ago were not checked. If their files were restored or copied, a later request may be in one of them.\n", gaps.unchecked)
	}
	_, _ = fmt.Fprintln(w, "The multi-agent cross-agent console is available in Pipelock Pro.")
}
