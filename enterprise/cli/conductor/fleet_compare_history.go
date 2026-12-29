//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package conductor

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"iter"

	clisigning "github.com/luckyPipewrench/pipelock/internal/cli/signing"
	"github.com/luckyPipewrench/pipelock/internal/evidence/receiptinput"
	"github.com/luckyPipewrench/pipelock/internal/fleetreceipt"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

// Fixed reasons for a readable copy that failed verification. A wrong pin
// must not look like an unstable or incomplete copy.
var (
	errComparisonRecorder = errors.New("signature, chain or receipt verification failed (check --recorder-key)")
	errComparisonGroup    = fmt.Errorf("%w: cannot verify the complete receipt group (inspect the original files with pipelock verify-receipt --chain DIR --group ID --key FILE, using the same --recorder-key file)", recorder.ErrEvidenceRefused)
)

// Do not echo names or errors from untrusted evidence into an operator log.
func comparisonReadError(source string, err error) error {
	if errors.Is(err, recorder.ErrLegacyEvidenceFormat) {
		return receiptinput.UnsupportedDirectory("conductor fleet compare", "fleet comparisons")
	}
	if errors.Is(err, recorder.ErrEvidenceReadLimitExceeded) {
		return fmt.Errorf("%s: %w (keep the complete copy and see pipelock conductor fleet compare --help)", source, recorder.ErrEvidenceReadLimitExceeded)
	}
	if errors.Is(err, recorder.ErrTornTail) {
		return fmt.Errorf("%s: %w: %w (missing final newline, keep the original files unchanged)", source, recorder.ErrEvidenceRefused, recorder.ErrTornTail)
	}
	// Check this before the group refusal that wraps it.
	if errors.Is(err, receipt.ErrReceiptGroupUnavailable) {
		return fmt.Errorf("%s: %w (check file access and storage, keep the complete group and try again)", source, receipt.ErrReceiptGroupUnavailable)
	}
	for _, reason := range []error{
		context.Canceled, context.DeadlineExceeded, recorder.ErrEvidenceChanged, errComparisonRecorder, errComparisonGroup,
		errHistoryOverlap, errHistoryOmission, errHistoryMismatch,
	} {
		if errors.Is(err, reason) {
			return fmt.Errorf("%s: %w", source, reason)
		}
	}
	for _, reason := range []error{recorder.ErrEvidenceRefused, fs.ErrNotExist, fs.ErrPermission} {
		if errors.Is(err, reason) {
			return fmt.Errorf("cannot read a stable, complete %s copy: %w (see pipelock conductor fleet compare --help)", source, reason)
		}
	}
	if source == "recorder" {
		return errors.New("cannot read a stable, complete recorder copy (check --recorder-dir and --session)")
	}
	return fmt.Errorf("cannot read a stable, complete %s copy", source)
}

// A checkpoint says where its span began. A crash can leave an arbitrary
// number of earlier entries outside that span. Look ahead to the checkpoint
// while streaming the exact lines through the verifier and range join. Both
// walks are bound to the same stopped inventory by WithSessionHistorySnapshot.
type comparisonWalk func(visit func(recorder.Entry, []byte) error) error

func (result *comparisonResult) readHistory(ctx context.Context, opts fleetCompareOptions, key ed25519.PublicKey, batches []fleetreceipt.SourceBatch) error {
	root, err := recorder.ResolveEvidenceRoot(opts.recorderDir)
	if err != nil {
		return comparisonReadError("recorder", err)
	}
	locations, err := recorder.ResolveVerifyLocations(root, "")
	if err != nil {
		return comparisonReadError("recorder", err)
	}
	for _, loc := range locations {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := recorder.WithSessionHistorySnapshot(loc, opts.session, func() error {
			return result.verifyHistory(ctx, comparisonHistory(ctx, loc, opts.session), loc.Dir, key, batches)
		})
		if err != nil {
			return comparisonReadError("recorder", err)
		}
	}
	return ctx.Err()
}

// Both passes must read the same bytes, including the uncheckpointed tail.
// Consistency of the directory alone cannot establish content equality.
func (walk comparisonWalk) hashing(h hash.Hash) comparisonWalk {
	return func(visit func(recorder.Entry, []byte) error) error {
		return walk(func(e recorder.Entry, line []byte) error {
			_, _ = h.Write(line)
			return visit(e, line)
		})
	}
}

func (result *comparisonResult) verifyHistory(ctx context.Context, walk comparisonWalk, dir string, key ed25519.PublicKey, batches []fleetreceipt.SourceBatch) error {
	lookahead, actual := sha256.New(), sha256.New()
	next, stop := iter.Pull2(walk.hashing(lookahead).boundaries)
	defer stop()
	first, err, found := next()
	if err != nil || !found {
		return err
	}
	// Never splice one session across two epochs.
	if result.Recorded.Entries != 0 || first.Type == "checkpoint" {
		return recorder.ErrEvidenceRefused
	}
	trusted := []string{hex.EncodeToString(key)}
	failed := errComparisonRecorder
	if first.Type == recorder.GroupGateEntryType {
		failed = errComparisonGroup
	}
	var walkErr error
	verify := func(consume func(recorder.Entry) error) error {
		walkErr = result.account(walk.hashing(actual), batches, next, func(entry recorder.Entry) error {
			if entry.Type == "checkpoint" {
				if err := recorder.VerifyCheckpoints([]recorder.Entry{entry}, key); err != nil {
					return fmt.Errorf("%w: %w", failed, err)
				}
			}
			if err := consume(entry); err != nil {
				return fmt.Errorf("%w: %w", failed, err)
			}
			return nil
		})
		return walkErr
	}
	if first.Type == recorder.GroupGateEntryType {
		err = receipt.VerifyClosedGroupMember(ctx, dir, first, trusted, verify)
		result.LocalEndProven = err == nil
	} else {
		result.LocalEndProven, err = clisigning.VerifyRecorderEndStream(trusted, verify)
	}
	if err != nil {
		if walkErr == nil {
			// The verifier refused evidence outside the entry walk.
			return fmt.Errorf("%w: %w", failed, err)
		}
		return err
	}
	if result.Recorded.Entries == 0 || !bytes.Equal(lookahead.Sum(nil), actual.Sum(nil)) {
		return recorder.ErrEvidenceChanged
	}
	return nil
}

// Yield the first entry for verifier selection, then one checkpoint at a
// time. The accounting walk checks the boundaries against its own entries.
func (walk comparisonWalk) boundaries(yield func(recorder.Entry, error) bool) {
	stopped := false
	err := walk(func(entry recorder.Entry, _ []byte) error {
		if entry.Sequence == 0 || entry.Type == "checkpoint" {
			if !yield(entry, nil) {
				stopped = true
				return context.Canceled
			}
		}
		return nil
	})
	if err != nil && !stopped {
		yield(recorder.Entry{}, err)
	}
}

func comparisonHistory(ctx context.Context, location recorder.EvidenceLocation, session string) comparisonWalk {
	return func(visit func(recorder.Entry, []byte) error) error {
		var seq uint64
		return recorder.WalkSessionHistoryFiles(location, session, func(shard recorder.SessionHistoryShard, r io.Reader) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			// Rotation may create a final empty file before the first
			// write. It contributes no evidence and cannot prove an end.
			if shard.SeqStart != seq || (seq == 0 && shard.Info.Size() == 0) {
				return recorder.ErrEvidenceRefused
			}
			scan := bufio.NewScanner(r)
			scan.Buffer(nil, recorder.MaxEntryLineBytes+len("\r\n"))
			scan.Split(comparisonLine)
			var size int64
			for scan.Scan() {
				if err := ctx.Err(); err != nil {
					return err
				}
				line := scan.Bytes()
				entry, err := recorder.ParseEntryLine(line)
				if err != nil {
					return fmt.Errorf("%w: %w", recorder.ErrEvidenceRefused, err)
				}
				if entry.Version != 2 || entry.SessionID != session || entry.Sequence != seq {
					return recorder.ErrEvidenceRefused
				}
				if err := visit(entry, line); err != nil {
					return err
				}
				seq++
				size += int64(len(line))
			}
			if err := scan.Err(); err != nil {
				return err
			}
			if size != shard.Info.Size() {
				return recorder.ErrEvidenceChanged
			}
			return nil
		})
	}
}

// Keep the line terminator. Two encodings of the same signed entry can
// have different payload digests, and a torn last record must be refused.
func comparisonLine(data []byte, atEOF bool) (int, []byte, error) {
	if end := bytes.IndexByte(data, '\n'); end >= 0 {
		if len(bytes.TrimSuffix(data[:end], []byte{'\r'})) > recorder.MaxEntryLineBytes {
			return 0, nil, recorder.ErrEvidenceReadLimitExceeded
		}
		return end + 1, data[:end+1], nil
	}
	if len(data) > recorder.MaxEntryLineBytes+1 {
		return 0, nil, recorder.ErrEvidenceReadLimitExceeded
	}
	if atEOF && len(data) != 0 {
		return 0, nil, recorder.ErrTornTail
	}
	return 0, nil, nil
}
