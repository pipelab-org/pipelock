// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package v3

import (
	"context"
	"errors"
	"fmt"
	"math"

	"github.com/luckyPipewrench/pipelock/internal/evidencewitness"
)

// VerifyWitnessHeads matches already authenticated witness statements against
// the staged records used by the normal verifier. A valid prefix is admissible
// even if a later stream end is unproven. A malformed or untrusted history
// cannot establish coverage.
func VerifyWitnessHeads(ctx context.Context, paths []string, opts Options, heads map[string]evidencewitness.Head) (Result, map[string]string, error) {
	matches := make(map[string]string)
	result, err := verifyPathsInspect(ctx, paths, opts, "", func(v *verification) error {
		switch v.result.Verdict {
		case "VALID", prefixVerdict:
		default:
			return nil
		}
		if v.result.TrustState != "pinned" {
			return errors.New("witness requires independently pinned receipt keys")
		}
		for id, head := range heads {
			stream := v.streams[id]
			if stream == nil || stream.summary.Tip == nil {
				matches[id] = "witness stream is absent"
				continue
			}
			why, err := v.matchWitnessHead(ctx, stream, head)
			if err != nil {
				return err
			}
			matches[id] = why
		}
		return nil
	})
	return result, matches, err
}

func (v *verification) matchWitnessHead(ctx context.Context, stream *verifiedStream, head evidencewitness.Head) (string, error) {
	s := stream.summary
	if head.Format != evidencewitness.V3 || head.Chain != s.Stream || head.Signer != s.Signer {
		return "witness identifies a different receipt stream or signer", nil
	}
	if head.Sequence > math.MaxInt64 || int64(head.Sequence) > s.Tip.Seq {
		return "receipt history ends before the witnessed position", nil
	}
	seq := int64(head.Sequence)
	if head.State == evidencewitness.Closed && (s.End != endedClosed || seq != s.Tip.Seq) ||
		head.State == evidencewitness.Unsealed && (s.End != "superseded_unsealed" || seq != s.Tip.Seq) {
		return "receipt end is different from the witnessed end", nil
	}
	found := false
	if err := v.store.walk(ctx, s.Stream, seq, func(r stagedRecord) error {
		if r.Seq == seq {
			found = r.id == head.Record
		}
		return nil
	}); err != nil {
		return "", fmt.Errorf("read staged witness position: %w", err)
	}
	if !found {
		return "receipt does not match the witnessed record", nil
	}
	return "", nil
}
