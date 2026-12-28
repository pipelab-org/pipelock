// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package receipt

import (
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/ael"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/verification"
)

// VerifyPredecessorAEL authenticates the native run of each stopped session
// that standalone chain linking could select. Existing links and live
// writers belong to their own branches of history.
//
// A receipt whose write failed leaves a gap in its run by design, and a process
// killed while closing can leave its native run without the signed close. Those
// absences alone do not refuse the start: notice gets one line and the log stays
// on disk. A stored receipt also gets a native record, so in a closed run a
// receipt that was stored and later removed still refuses, as does other damage.
func VerifyPredecessorAEL(dir, base string, options verification.Options, notice io.Writer) error {
	candidates, err := priorChainCandidates(dir, base, "")
	if err != nil {
		return err
	}
	options = serializedProgress(options)
	// Writers must be gone before the batch is listed: a run that stops while
	// its history is read would otherwise look like changed evidence.
	candidates, unprobed, err := stoppedCandidates(dir, candidates, options, pauseBetweenProbes)
	if err != nil {
		return err
	}
	if len(unprobed) != 0 && notice != nil {
		_, _ = fmt.Fprintf(notice, "pipelock: WARNING could not tell whether %d earlier receipt log(s) have stopped (%v); they were not checked; starting anyway, the logs are left on disk. To check them: pipelock evidence doctor %q\n", len(unprobed), unprobed[0], dir)
	}
	eligible := make([]bool, len(candidates))
	err = verifyEach(len(candidates), func(i int) error {
		if err := options.Check(); err != nil {
			return err
		}
		tail, tailErr := sessionReceiptTail(candidates[i].files)
		// The existing linker skips candidates without a sound tail. A legacy
		// receipt failure alone must not become a native startup refusal.
		eligible[i] = errors.Is(tailErr, recorder.ErrTornTail) ||
			(tailErr == nil && tail != nil && VerifyInternalConsistencyOnly(*tail) == nil)
		return nil
	})
	if err != nil {
		return err
	}
	var sessions []string
	for i, candidate := range candidates {
		if eligible[i] {
			sessions = append(sessions, candidate.session)
		}
	}
	if len(sessions) == 0 {
		return nil
	}
	absent := make([]string, len(sessions))
	err = recorder.WithSessionHistories(dir, sessions, options, func(walk recorder.SessionHistoryWalk) error {
		return verifyEach(len(sessions), func(i int) error {
			if err := options.Check(); err != nil {
				return err
			}
			var err error
			if absent[i], err = verifySessionAEL(dir, sessions[i], walk, options); err != nil {
				return fmt.Errorf("verify predecessor session %q native AEL: %w", sessions[i], err)
			}
			return nil
		})
	})
	if err != nil {
		return err
	}
	incomplete, example := 0, ""
	for i, missing := range absent {
		if missing == "" {
			continue
		}
		if incomplete == 0 {
			example = sessions[i] + " " + missing
		}
		incomplete++
	}
	if incomplete != 0 && notice != nil {
		_, _ = fmt.Fprintf(notice, "pipelock: WARNING %d earlier receipt log(s) are incomplete (%s); starting anyway, the logs are left on disk. To list missing receipts: pipelock verify-receipt --chain %q. To list missing native closes: pipelock evidence doctor %q\n", incomplete, example, dir, dir)
	}
	return nil
}

// writerProbeRounds is how often one start looks at a run that seems to have a
// writer before it leaves the run alone.
const writerProbeRounds = 5

// stoppedCandidates returns the candidates no live writer holds and no run has
// continued, in order. Finding out takes a momentary exclusive lock, so when
// several tools start together one start's probe looks to another like a live
// writer, and the run would go unverified. A writer holds its lock for its
// whole life. The runs that look held are therefore probed again, all of them
// after one shared pause, which costs the same however many writers are live.
//
// A probe that still fails after the last round proves nothing about the
// writer, so the run is left out and its error returned for the caller to
// report. One missing or unreadable old lock file must not stop every later
// start, and must not hide that the run went unchecked.
func stoppedCandidates(dir string, candidates []predecessorCandidate, options verification.Options, pause func(options verification.Options, round int) error) ([]predecessorCandidate, []error, error) {
	stopped := make([]bool, len(candidates))
	probeErrs := make([]error, len(candidates))
	pending := make([]int, len(candidates))
	for i := range pending {
		pending[i] = i
	}
	for round := 0; len(pending) != 0 && round < writerProbeRounds; round++ {
		if round != 0 {
			if err := pause(options, round); err != nil {
				return nil, nil, err
			}
		}
		if err := verifyEach(len(pending), func(i int) error {
			at := pending[i]
			stopped[at], probeErrs[at] = candidates[at].available(dir)
			return options.Check()
		}); err != nil {
			return nil, nil, err
		}
		pending = slices.DeleteFunc(pending, func(i int) bool { return stopped[i] })
	}
	var found []predecessorCandidate
	var unprobed []error
	for i, candidate := range candidates {
		if stopped[i] {
			found = append(found, candidate)
		} else if probeErrs[i] != nil {
			unprobed = append(unprobed, probeErrs[i])
		}
	}
	return found, unprobed, nil
}

// pauseBetweenProbes waits 1, 2, 4 and then 8 ms, long enough for a probing
// process that lost the CPU while it held the lock to come back.
func pauseBetweenProbes(options verification.Options, round int) error {
	timer := time.NewTimer(time.Millisecond << (round - 1))
	defer timer.Stop()
	var canceled <-chan struct{}
	if options.Context != nil {
		canceled = options.Context.Done()
	}
	select {
	case <-timer.C:
	case <-canceled:
	}
	return options.Check()
}

// maxPredecessorWorkers bounds how many stopped runs one start verifies at a
// time. Each worker holds one run's verification state.
const maxPredecessorWorkers = 8

// verifyEach calls verify for every index below n, several at a time, and
// returns what calling it in order would have returned: the error of the lowest
// failing index. Indexes are handed out in order and none after a failure, so
// every index below a failing one has been tried.
func verifyEach(n int, verify func(i int) error) error {
	errs := make([]error, n)
	var next atomic.Int64
	var failed atomic.Bool
	var workers sync.WaitGroup
	for range min(n, maxPredecessorWorkers, runtime.GOMAXPROCS(0)) {
		workers.Go(func() {
			for !failed.Load() {
				i := int(next.Add(1)) - 1
				if i >= n {
					return
				}
				if errs[i] = verify(i); errs[i] != nil {
					failed.Store(true)
				}
			}
		})
	}
	workers.Wait()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// serializedProgress lets concurrent verifiers share a callback that expects
// one caller at a time.
func serializedProgress(options verification.Options) verification.Options {
	report := options.Progress
	if report == nil {
		return options
	}
	var mu sync.Mutex
	options.Progress = func(p verification.Progress) error {
		mu.Lock()
		defer mu.Unlock()
		return report(p)
	}
	return options
}

// verifySessionAEL describes what is absent from an otherwise authentic session,
// or returns "" when nothing is.
func verifySessionAEL(dir, session string, walk recorder.SessionHistoryWalk, options verification.Options) (string, error) {
	type claim struct {
		run, signer             string
		complete, receiptClosed bool
		beforeClose             uint64
	}
	var claims []claim
	whole := new(WholeRecorderWalker)
	chain := newChainKeysWalker()
	err := walk(session, func(entry recorder.Entry) error {
		if whole.EntryCount() == 0 && entry.Type == recorder.GroupGateEntryType {
			return errGroupedPredecessor
		}
		r, ok := whole.Add(entry)
		if err := whole.Err(); err != nil {
			return err
		}
		if !ok {
			if entry.Type == transcriptRootEntryType && len(claims) != 0 {
				claims[len(claims)-1].complete = true
			}
			return nil
		}
		chain.Add(r)
		control := r.ActionRecord.SessionControl
		if len(claims) != 0 && sessionOpen(control) == nil && sessionClose(control) == nil {
			claims[len(claims)-1].beforeClose++
		}
		if control == nil {
			return nil
		}
		switch control.Kind {
		case SessionControlOpen:
			// A signer rotation in a single recorder session closes the
			// old native run before persisting the new signed opening.
			if len(claims) != 0 {
				claims[len(claims)-1].complete = true
			}
			if control.Open != nil && control.Open.RunNonce != "" {
				claims = append(claims, claim{run: control.Open.RunNonce, signer: r.SignerKey, beforeClose: 1})
			}
		case SessionControlClose:
			if len(claims) != 0 {
				claims[len(claims)-1].complete = true
				claims[len(claims)-1].receiptClosed = true
			}
		}
		return nil
	})
	if errors.Is(err, errGroupedPredecessor) {
		return "", nil // The receipt group owns verification of its shards.
	}
	if err != nil && !errors.Is(err, recorder.ErrTornTail) {
		return "", err
	}
	var absent string
	gapped := false
	if len(claims) != 0 {
		// Standalone continuity already accepts an internally verified
		// predecessor signed by an older key. The v1 walk authenticates
		// the claims and their transitions before trusting any AEL signer.
		if result := chain.Result(); !result.Valid {
			missing, gapErr := missingReceipts(session, walk)
			if gapErr != nil {
				return "", fmt.Errorf("invalid predecessor receipt chain: %s: %w", result.Error, gapErr)
			}
			gapped = true
			absent = fmt.Sprintf("is missing %d receipt(s)", missing)
		}
	}
	for _, claim := range claims {
		head, err := ael.VerifyRunWithOptions(dir, claim.run, claim.signer, claim.complete, options)
		if errors.Is(err, ael.ErrNoSignedClose) && claim.receiptClosed {
			// Each persisted receipt before close requires a native record,
			// including the signed open. A failed receipt write contributes none.
			head, prefixErr := ael.VerifyRunWithOptions(dir, claim.run, claim.signer, false, options)
			if prefixErr != nil {
				return "", fmt.Errorf("run %s: %w", claim.run, prefixErr)
			}
			if head.RecordCount != claim.beforeClose {
				return "", fmt.Errorf("run %s: %w: got %d native records, want %d before close", claim.run, err, head.RecordCount, claim.beforeClose)
			}
			if absent == "" {
				absent = "has no signed native close"
			} else {
				absent += ", and has no signed native close"
			}
			continue
		}
		if err != nil {
			return "", fmt.Errorf("run %s: %w", claim.run, err)
		}
		// A failed receipt write stores no native record, so extra native
		// records mean a receipt was stored and later removed. A signer change
		// closes the native run without a receipt close, so only the count
		// decides. A run whose native log is open is not judged: a crash can
		// lose receipts from its end.
		if want := claim.beforeClose + 1; gapped && head.Closed && head.RecordCount > want {
			return "", fmt.Errorf("run %s: %w: got %d native records for %d receipts", claim.run, errReceiptRemoved, head.RecordCount, want)
		}
	}
	return absent, nil
}

var (
	errGroupedPredecessor = errors.New("receipt group owns predecessor")
	errReceiptRemoved     = errors.New("a stored receipt was removed")
)

// missingReceipts counts the receipts absent from a session whose chain did
// not verify. It succeeds only when absence is the whole problem: every receipt
// present is signed by the session's one key, positions only move forward, and
// each receipt that follows its direct predecessor still links to it.
func missingReceipts(session string, walk recorder.SessionHistoryWalk) (uint64, error) {
	var next, missing uint64
	v := chainVerifier{runNonces: make(map[string]string), closedRuns: make(map[string]bool)}
	err := walk(session, func(entry recorder.Entry) error {
		if entry.Type != recorderEntryType {
			return nil
		}
		r, err := receiptFromEntry(entry)
		if err != nil {
			return err
		}
		ar := r.ActionRecord
		seq := ar.ChainSeq
		if next == 0 {
			open := sessionOpen(ar.SessionControl)
			if seq != 0 || open == nil || open.RecorderSession != session {
				return errors.New("expected session_open for this recorder_session")
			}
		} else {
			if seq < next {
				return fmt.Errorf("seq %d: repeated position, expected %d", seq, next)
			}
			if ar.KeyTransition != nil || sessionOpen(ar.SessionControl) != nil {
				return errors.New("cannot verify a gapped chain across a session or signer change")
			}
			if ar.RunNonce == "" || ar.RunNonce != v.activeRun {
				return fmt.Errorf("seq %d: no matching active run_nonce", seq)
			}
			if seq > next {
				// The emitter consumes positions before persisting. The signed
				// close counts those positions too. Only the link across the
				// gap lacks an independently available predecessor hash.
				missing += seq - next
				v.curSeg.Count += seq - next
				v.prevHash = ar.ChainPrevHash
			}
		}
		if result, ok := v.add(*r, seq); !ok {
			return errors.New(result.Error)
		}
		next = seq + 1
		return nil
	})
	if err != nil && !errors.Is(err, recorder.ErrTornTail) {
		return 0, err
	}
	if missing == 0 {
		return 0, errors.New("no receipt is missing")
	}
	return missing, nil
}
