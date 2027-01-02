// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package v3

import (
	"crypto/ed25519"
	"math"
	"strconv"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/evidencewitness"
)

func TestVerifyWitnessHeadsBranches(t *testing.T) {
	dir := t.TempDir()
	opts := writerTestOptions(dir)
	opts.Heartbeat = 0
	w, err := OpenStreamWriter(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	policy := CapturePolicy(Digest([]byte("request config")))
	if err := w.WriteAction(t.Context(), writerTestHold("ok"), policy); err != nil {
		t.Fatal(err)
	}
	streamID := w.active.id
	if err := w.Close(t.Context(), nil); err != nil {
		t.Fatal(err)
	}

	pub := opts.SigningKey.Public().(ed25519.PublicKey)
	verified := verifyWritten(t, dir, pub)
	s := verified.Histories[0].Streams[0]
	tipSeq, err := strconv.ParseUint(strconv.FormatInt(s.Tip.Seq, 10), 10, 64)
	if err != nil {
		t.Fatalf("unexpected tip seq %d: %v", s.Tip.Seq, err)
	}

	// Without pinned receipt keys, verification does not produce VALID matches.
	if res, matches, err := VerifyWitnessHeads(t.Context(), []string{dir}, Options{Directory: true}, map[string]evidencewitness.Head{}); err == nil && (res.Verdict == "VALID" || len(matches) != 0) {
		t.Fatalf("unpinned = (%s, %v, %v), want error or non-VALID with empty matches", res.Verdict, matches, err)
	}

	pinnedOpts := Options{Directory: true, Keys: []ed25519.PublicKey{pub}}

	// Invalid directory verdict short-circuits cleanly without error.
	wrongKey := make(ed25519.PublicKey, ed25519.PublicKeySize)
	if res, matches, err := VerifyWitnessHeads(t.Context(), []string{dir}, Options{Directory: true, Keys: []ed25519.PublicKey{wrongKey}}, map[string]evidencewitness.Head{
		streamID: {Format: evidencewitness.V3, Chain: streamID, Signer: s.Signer, Sequence: tipSeq, Record: s.Tip.Record, State: evidencewitness.Closed},
	}); err != nil || res.Verdict == "VALID" || len(matches) != 0 {
		t.Fatalf("wrong key = (%s, %v, %v), want non-VALID with empty matches", res.Verdict, matches, err)
	}

	// Cover every matchWitnessHead mismatch branch + absent stream + valid match.
	heads := map[string]evidencewitness.Head{
		"absent-stream": {
			Format: evidencewitness.V3, Chain: "absent-stream", Signer: s.Signer, Sequence: 0, Record: s.Tip.Record, State: evidencewitness.Prefix,
		},
		streamID: {
			Format: evidencewitness.V3, Chain: streamID, Signer: s.Signer, Sequence: tipSeq, Record: s.Tip.Record, State: evidencewitness.Closed,
		},
	}
	_, matches, err := VerifyWitnessHeads(t.Context(), []string{dir}, pinnedOpts, heads)
	if err != nil {
		t.Fatalf("VerifyWitnessHeads valid+absent: %v", err)
	}
	if matches["absent-stream"] != "witness stream is absent" {
		t.Fatalf("absent-stream match = %q", matches["absent-stream"])
	}
	if matches[streamID] != "" {
		t.Fatalf("valid stream match = %q, want empty", matches[streamID])
	}

	for _, tc := range []struct {
		name string
		head evidencewitness.Head
		want string
	}{
		{
			name: "wrong signer",
			head: evidencewitness.Head{Format: evidencewitness.V3, Chain: streamID, Signer: "other", Sequence: 0, Record: s.Tip.Record, State: evidencewitness.Prefix},
			want: "witness identifies a different receipt stream or signer",
		},
		{
			name: "sequence beyond tip",
			head: evidencewitness.Head{Format: evidencewitness.V3, Chain: streamID, Signer: s.Signer, Sequence: tipSeq + 1, Record: s.Tip.Record, State: evidencewitness.Prefix},
			want: "receipt history ends before the witnessed position",
		},
		{
			name: "sequence overflow",
			head: evidencewitness.Head{Format: evidencewitness.V3, Chain: streamID, Signer: s.Signer, Sequence: math.MaxUint64, Record: s.Tip.Record, State: evidencewitness.Prefix},
			want: "receipt history ends before the witnessed position",
		},
		{
			name: "unsealed state on closed stream",
			head: evidencewitness.Head{Format: evidencewitness.V3, Chain: streamID, Signer: s.Signer, Sequence: tipSeq, Record: s.Tip.Record, State: evidencewitness.Unsealed},
			want: "receipt end is different from the witnessed end",
		},
		{
			name: "closed state before tip",
			head: evidencewitness.Head{Format: evidencewitness.V3, Chain: streamID, Signer: s.Signer, Sequence: 0, Record: s.Tip.Record, State: evidencewitness.Closed},
			want: "receipt end is different from the witnessed end",
		},
		{
			name: "mismatched record id",
			head: evidencewitness.Head{Format: evidencewitness.V3, Chain: streamID, Signer: s.Signer, Sequence: tipSeq, Record: "0000000000000000000000000000000000000000000000000000000000000000", State: evidencewitness.Closed},
			want: "receipt does not match the witnessed record",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, m, err := VerifyWitnessHeads(t.Context(), []string{dir}, pinnedOpts, map[string]evidencewitness.Head{streamID: tc.head})
			if err != nil {
				t.Fatalf("VerifyWitnessHeads(%s): %v", tc.name, err)
			}
			if m[streamID] != tc.want {
				t.Fatalf("%s: got %q, want %q", tc.name, m[streamID], tc.want)
			}
		})
	}
}
