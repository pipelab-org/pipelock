// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package recorder

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/evidencename"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
)

// IsNop reports whether this recorder is a no-op (persistence disabled, or
// nil). A nop recorder discards every Record call and owns no session; the
// zero value on a nil receiver is also nop, so callers can check this before
// dereferencing.
func (r *Recorder) IsNop() bool {
	return r == nil || r.nop
}

// AcquireSession explicitly binds this recorder to one session ID before any
// entry is written, rather than letting the first Record call decide it
// implicitly. Calling it again with the SAME session ID is a no-op (repeat
// acquisition by the same run is fine); calling it with a DIFFERENT session
// ID than the one already bound is refused, surfacing the same "one session
// per recorder" contract that Record already enforces per-entry, but at
// startup rather than at first write, so a caller can react before doing any
// work under an unintended session.
//
// It performs the recorder's normal resume: it reads any existing shards
// for sessionID and continues their sequence and hash-chain tail, exactly as
// the first Record call would have. For a fresh run session (see
// NewRunSessionID) there are never existing shards, so this always resumes
// at genesis for a run session; the resume path still matters for the
// legacy plain "<base>" session that an older binary may have written and
// that a caller wants to inspect (see the predecessor-claim logic in the
// receipt emitter, which reads other sessions' tails through the query
// path, not by acquiring them).
func (r *Recorder) AcquireSession(sessionID string) error {
	if r == nil || r.nop {
		return nil
	}
	if sessionID == "" {
		return errors.New("recorder: session_id required")
	}
	if strings.ContainsAny(sessionID, `/\`) {
		return fmt.Errorf("recorder: session_id contains path separator")
	}
	if !utf8.ValidString(sessionID) {
		return fmt.Errorf("recorder: session_id is not valid UTF-8")
	}
	if err := r.checkSessionContent(sessionID); err != nil {
		return fmt.Errorf("recorder: session_id: %w", err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return errors.New("recorder is closed")
	}
	if r.groupSessions != nil {
		return errors.New("recorder: single-session acquisition is unavailable for an acquired group")
	}
	if r.sessionID == sessionID {
		candidates, err := r.sessionResumeCandidates(sessionID)
		if err != nil {
			return err
		}
		for _, candidate := range candidates {
			if err := InspectEvidenceTail(candidate.path, nil); err != nil {
				return err
			}
		}
		return nil
	}
	if r.sessionID != "" {
		return fmt.Errorf("recorder: already bound to session %q, cannot acquire %q", r.sessionID, sessionID)
	}
	if err := r.resumeSessionLocked(sessionID); err != nil {
		return fmt.Errorf("recorder: resume chain state: %w", err)
	}
	if strings.Contains(sessionID, ".run.") {
		presence, err := acquireRunPresence(r.cfg.Dir, sessionID)
		if err != nil {
			r.sessionID = ""
			return fmt.Errorf("recorder: acquire run presence: %w", err)
		}
		r.runPresence = presence
	}
	return nil
}

// AcquireRunSession is the process-startup entry point that combines run
// session minting with recorder binding. For a nop or nil recorder it
// returns base unchanged and performs no writes and no acquisition, matching
// how every other recorder operation already treats a disabled recorder: a
// disabled recorder has no chain to fork, so there is nothing to protect and
// nothing to bind. For a real recorder it mints a fresh run session (see
// NewRunSessionID) and binds the recorder to it, so the caller receives back
// the exact session ID it must now use for every Record call.
func AcquireRunSession(r *Recorder, base string) (string, error) {
	if r.IsNop() {
		return base, nil
	}
	runSession, err := NewRunSessionID(base)
	if err != nil {
		return "", err
	}
	if err := r.AcquireSession(runSession); err != nil {
		return "", err
	}
	return runSession, nil
}

// NewRunSessionID mints a fresh, process-start-scoped recorder session ID of
// the form "<base>.run.<32 lowercase hex characters>". The suffix holds 96
// random bits, which keeps two concurrently started processes from colliding,
// and a proof of origin (see receiptcontent.NewRunSessionSuffix).
//
// Every Pipelock process that opens a recorder for evidence generates one of
// these exactly once, at startup, and never reopens it. That is the fix for
// the hash-chain fork that a shared literal session ID (historically the bare
// string "proxy") produces when multiple processes point at the same
// recorder directory: a hash chain admits exactly one predecessor per
// sequence, and two writers resuming from the same tail both claim the next
// one. A run session is unique per process start, so it is never resumed by
// a second writer and the fork cannot occur at the recorder layer. What
// happens instead is a fresh chain per run; continuity across runs is
// re-established explicitly by the predecessor-claim and chain_link
// mechanism layered on top (see the receipt emitter), not by silently
// resuming the same file.
//
// base defaults the way callers already default the literal session name
// (historically "proxy"); it must itself already satisfy
// evidencename.ValidateOperatorSessionID; a base carrying the reserved
// ".run." infix or a path separator is refused rather than silently
// stripped or double-suffixed.
func NewRunSessionID(base string) (string, error) {
	if err := evidencename.ValidateOperatorSessionID(base); err != nil {
		return "", fmt.Errorf("run session base: %w", err)
	}
	// The suffix carries this process's origin proof, so the content boundary
	// scans the operator base and never the generated suffix.
	return base + evidencename.RunInfix + receiptcontent.NewRunSessionSuffix(base), nil
}

// DurabilityFailed reports whether the bound stream's sync has failed. Such a
// stream refuses every write until the process binds a fresh run.
func (r *Recorder) DurabilityFailed() bool {
	if r == nil || r.nop {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.durableFailure != nil
}

// RecoverTornRunSession abandons a damaged run without flushing or modifying its
// evidence and binds a fresh run. Writes naming the old session are refused.
// A run is damaged when its newest shard has a torn tail or its stream's sync
// failed; in both cases nothing after the damage can be confirmed, so the
// recorder continues in a new run rather than on the old stream.
func (r *Recorder) RecoverTornRunSession(base string) (string, error) {
	if r.IsNop() {
		return "", errors.New("recorder: recovery requires an active recorder")
	}
	next, err := NewRunSessionID(base)
	if err != nil {
		return "", err
	}
	if err := r.checkSessionContent(next); err != nil {
		return "", fmt.Errorf("recorder: recovery session: %w", err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	// Serialize recovery behind any in-flight sequence-owning rotation (size
	// rotation or directory replacement) and drain pending current-file syncs
	// so a waiting writer cannot resume onto the successor run.
	for r.rotating || (r.file != nil && r.durablePending[r.fileGeneration] > 0) {
		if r.rotating {
			r.awaitRotationLocked()
			continue
		}
		r.waitDurableForCurrentFileLocked()
	}
	if r.closed {
		return "", errors.New("recorder is closed")
	}
	if r.groupSessions != nil {
		// A group's membership is signed at opening; a standalone run is not
		// a member and cannot be written. Groups recover through the group
		// successor ceremony on restart.
		return "", errors.New("recorder: single-run recovery is not available for a receipt group; restart to open a successor group")
	}
	candidates, err := r.sessionResumeCandidates(r.sessionID)
	if err != nil {
		return "", err
	}
	torn := false
	for i, candidate := range candidates {
		err := InspectEvidenceTail(candidate.path, nil)
		if errors.Is(err, ErrTornTail) {
			if i != 0 { // sessionResumeCandidates is ordered newest first.
				return "", fmt.Errorf("receipt group session has a torn segment: %s", candidate.base)
			}
			torn = true
			continue
		}
		if err != nil {
			return "", err
		}
	}
	if !torn && r.durableFailure == nil {
		return "", errors.New("recorder: recovery requires a torn or failed current run")
	}
	predecessor := r.sessionID
	predecessorFailure := r.durableFailure
	if r.file != nil {
		if r.writer != nil && r.writer.Buffered() != 0 {
			return "", errors.New("recorder: refusing recovery with pending buffered evidence")
		}
		r.releaseUnusedLocked()
		err := errors.Join(unlockEvidenceFile(r.file), r.file.Close())
		r.file = nil
		r.writer = nil
		if err != nil {
			return "", err
		}
	}
	if r.runPresence != nil {
		err := errors.Join(unlockEvidenceFile(r.runPresence), r.runPresence.Close())
		r.runPresence = nil
		if err != nil {
			return "", err
		}
	}
	presence, err := acquireRunPresence(r.cfg.Dir, next)
	if err != nil {
		return "", fmt.Errorf("recorder: acquire recovery run presence: %w", err)
	}
	// All syncs have settled, but callers may still be waiting to finish
	// their tickets. Account for this run before replacing its observer
	// queue. A late Wait must never deliver old entries after the new run.
	r.flushSettledTicketsLocked()
	if err := r.resumeSessionLocked(next); err != nil {
		_ = unlockEvidenceFile(presence)
		_ = presence.Close()
		return "", err
	}
	// A torn tail can retire a run even without a failed sync ticket.
	r.notifyRetiredSession(predecessor)
	if predecessorFailure != nil && predecessor != "" {
		if r.abandonedFailures == nil {
			r.abandonedFailures = make(map[string]error)
		}
		r.abandonedFailures[predecessor] = predecessorFailure
	}
	r.runPresence = presence
	r.fileEntryCount = 0
	r.fileSeqStart = 0
	r.recoveryPredecessor = predecessor
	if r.durableCond != nil {
		r.durableCond.Broadcast()
	}
	return next, nil
}

// A failed sync abandons a span. Only a completed run switch also lets
// the observer forget that session's chain state.
func (r *Recorder) notifyRetiredSession(session string) {
	if observer, ok := r.observer.(interface{ ObserveRetiredSession(string) }); ok {
		defer func() { _ = recover() }()
		observer.ObserveRetiredSession(session)
		return
	}
	r.notifyAbandonedSpan(session)
}

// RecoveryPredecessor is the damaged run abandoned by this recorder, if any.
func (r *Recorder) RecoveryPredecessor() string {
	if r.IsNop() {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.recoveryPredecessor
}

// AcknowledgeRecovery clears a pending recovery only after its signed claim
// was durably published. Matching both sessions prevents a stale emitter from
// acknowledging a later recovery of the same recorder.
func (r *Recorder) AcknowledgeRecovery(predecessor, successor string) {
	if r.IsNop() {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.recoveryPredecessor == predecessor && r.sessionID == successor {
		r.recoveryPredecessor = ""
	}
}
