//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package conductor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"

	clisigning "github.com/luckyPipewrench/pipelock/internal/cli/signing"
	"github.com/luckyPipewrench/pipelock/internal/evidence/receiptinput"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

// Keep the exact JSONL bytes. Decoding and re-encoding an entry can change
// the batch digest even when the recorder's canonical chain hash is unchanged.
type comparisonRun struct {
	entries []recorder.Entry
	lines   [][]byte
	sealed  bool
}

// Do not echo names or errors from untrusted evidence into an operator log.
func comparisonReadError(source string, err error) error {
	if errors.Is(err, recorder.ErrLegacyEvidenceFormat) {
		return receiptinput.UnsupportedDirectory("conductor fleet compare", "fleet comparisons")
	}
	if errors.Is(err, recorder.ErrEvidenceReadLimitExceeded) {
		return fmt.Errorf("%s: %w (keep the complete copy and see pipelock conductor fleet compare --help)", source, recorder.ErrEvidenceReadLimitExceeded)
	}
	for _, reason := range []error{context.Canceled, context.DeadlineExceeded, recorder.ErrEvidenceChanged} {
		if errors.Is(err, reason) {
			return fmt.Errorf("%s: %w", source, reason)
		}
	}
	return fmt.Errorf("cannot read a stable, complete %s copy", source)
}

// The comparison is for a stopped copy. Bound the inventory across the
// entire tree before asking the normal verifier to resolve managed epochs.
func comparisonLocations(ctx context.Context, dir string) ([]recorder.EvidenceLocation, error) {
	root, err := recorder.ResolveEvidenceRoot(dir)
	if err != nil {
		return nil, err
	}
	if err := checkComparisonInventory(ctx, root, false); err != nil {
		return nil, err
	}
	return recorder.ResolveVerifyLocations(root, "")
}

// A group verification reads other sessions, manifests and activity logs.
// Bound that entire location before running the group verifier.
func checkComparisonInventory(ctx context.Context, root string, group bool) error {
	dirs := []string{root}
	budget := recorder.MaxEvidenceReadDirectoryEntries
	remaining := recorder.MaxEvidenceReadFileBytes
	for len(dirs) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		d := dirs[0]
		dirs = dirs[1:]
		files, err := recorder.ReadLegacyDirectoryBounded(d, budget)
		if err != nil {
			return err
		}
		budget -= len(files)
		for _, f := range files {
			if f.Type()&fs.ModeSymlink != 0 {
				return recorder.ErrEvidenceRefused
			}
			if f.IsDir() {
				dirs = append(dirs, filepath.Join(d, f.Name()))
			} else if group {
				info, err := f.Info()
				if err != nil || !info.Mode().IsRegular() {
					return recorder.ErrEvidenceRefused
				}
				if info.Size() < 0 || info.Size() > remaining {
					return recorder.ErrEvidenceReadLimitExceeded
				}
				remaining -= info.Size()
			}
		}
	}
	return ctx.Err()
}

func readComparisonRun(ctx context.Context, dir, session string, key ed25519.PublicKey) (comparisonRun, error) {
	locations, err := comparisonLocations(ctx, dir)
	if err != nil {
		return comparisonRun{}, comparisonReadError("recorder", err)
	}
	var run comparisonRun
	var sessionDir string
	remaining := recorder.MaxEvidenceReadFileBytes
	for _, location := range locations {
		if err := ctx.Err(); err != nil {
			return comparisonRun{}, err
		}
		// A run must belong to a single location. Do not splice two epochs.
		alreadyFound := len(run.entries) != 0
		err := recorder.WalkSessionHistoryFiles(location, session, func(shard recorder.SessionHistoryShard, r io.Reader) error {
			if alreadyFound || shard.SeqStart != uint64(len(run.entries)) || shard.Info.Size() == 0 {
				return recorder.ErrEvidenceRefused
			}
			if shard.Info.Size() > remaining {
				return recorder.ErrEvidenceReadLimitExceeded
			}
			data, err := io.ReadAll(io.LimitReader(r, remaining+1))
			if err != nil {
				return err
			}
			if int64(len(data)) != shard.Info.Size() {
				return recorder.ErrEvidenceChanged
			}
			remaining -= int64(len(data))
			sessionDir = location.Dir
			return run.addLines(ctx, session, data)
		})
		if err != nil {
			return comparisonRun{}, comparisonReadError("recorder", err)
		}
	}
	if len(run.entries) == 0 {
		return run, nil
	}
	if err := recorder.VerifyCheckpoints(run.entries, key); err != nil {
		return comparisonRun{}, errors.New("recorder checkpoint verification failed")
	}
	trusted := []string{hex.EncodeToString(key)}
	if run.entries[0].Type == recorder.GroupGateEntryType {
		if err := checkComparisonInventory(ctx, sessionDir, true); err != nil {
			return comparisonRun{}, comparisonReadError("receipt group", err)
		}
		if err := receipt.VerifyClosedGroupMember(sessionDir, run.entries, trusted); err != nil {
			return comparisonRun{}, errors.New("cannot verify the complete receipt group and selected session together")
		}
		if err := ctx.Err(); err != nil {
			return comparisonRun{}, err
		}
		run.sealed = true
		return run, nil
	}
	// The whole-recorder verifier checks the chain, typed receipts and any
	// supplied seal. A valid prefix remains useful for an interrupted run.
	run.sealed, err = clisigning.VerifyRecorderEnd(run.entries, trusted)
	if err != nil {
		return comparisonRun{}, errors.New("recorder chain or receipt verification failed")
	}
	return run, nil
}

func (run *comparisonRun) addLines(ctx context.Context, session string, data []byte) error {
	for len(data) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		end := bytes.IndexByte(data, '\n')
		if end < 0 {
			return recorder.ErrEvidenceRefused
		}
		if len(bytes.TrimSuffix(data[:end], []byte{'\r'})) > recorder.MaxEntryLineBytes || len(run.entries) >= recorder.MaxEvidenceReadEntries {
			return recorder.ErrEvidenceReadLimitExceeded
		}
		line := data[:end+1]
		entry, err := recorder.ParseEntryLine(line)
		if err != nil {
			return err
		}
		if entry.Version != 2 || entry.SessionID != session || entry.Sequence != uint64(len(run.entries)) {
			return recorder.ErrEvidenceRefused
		}
		run.lines = append(run.lines, line)
		run.entries = append(run.entries, entry)
		data = data[end+1:]
	}
	return nil
}
