// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package witness

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/luckyPipewrench/pipelock/internal/evidencename"
	"github.com/luckyPipewrench/pipelock/internal/receipt/v3"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

func prepare(ctx context.Context, paths []string, key ed25519.PublicKey) (statement, Report) {
	report := Report{Receipt: "not_verified", Witness: "not_checked"}
	if len(key) != ed25519.PublicKeySize || len(paths) == 0 {
		return statement{}, report.fail(inputError, report.Witness, errors.New("expected receipt files and an independently pinned Ed25519 receipt key"))
	}
	files, digests, cleanup, err := stage(ctx, paths)
	if err != nil {
		return statement{}, report.fail(inputError, report.Witness, err)
	}
	defer cleanup()
	result, err := v3.VerifyPaths(ctx, files, v3.Options{
		ExplicitV3: len(files) == 1,
		Keys:       []ed25519.PublicKey{key},
	})
	if err != nil {
		return statement{}, report.fail(inputError, report.Witness, fmt.Errorf("verify receipt history: %w", err))
	}
	report.Receipt = result.Verdict
	if result.ExitCode != 0 {
		return statement{}, report.fail(result.ExitCode, report.Witness, fmt.Errorf("receipt verification returned %s", result.Verdict))
	}
	msg, err := makeStatement(result, digests, v3.Digest(key))
	if err != nil {
		return statement{}, report.fail(unsupported, report.Witness, err)
	}
	return msg, report
}

var errWitnessStreams = errors.New("witness requires each stream to be closed and complete from sequence zero")

func makeStatement(r v3.Result, digests []string, signer string) (statement, error) {
	if r.Verdict != "VALID" || r.Integrity != "ok" || r.Completeness != "complete" ||
		r.TrustState != "pinned" || r.Trust.Mode != "pinned_keys" || len(r.Trust.Keys) != 1 ||
		r.Trust.Keys[0] != signer || len(r.Findings) != 0 || len(r.Accepted) != 0 ||
		r.Counts.Scope != "full_history" || r.Counts.Complete == nil || !*r.Counts.Complete ||
		len(r.Histories) != 1 || len(r.Histories[0].Streams) == 0 || len(r.Legacy) != 0 || r.IgnoredFiles != 0 {
		return statement{}, errors.New("witness requires one complete pinned v3 history")
	}
	history := r.Histories[0]
	// Verification lists streams by ID. The signed statement is root-first,
	// so a successor that sorts before its predecessor is still one chain.
	streams, err := orderWitnessStreams(history.Streams)
	if err != nil {
		return statement{}, err
	}
	msg := statement{Algorithm: algorithm, Files: digests, Lineage: history.Lineage, Signer: signer}
	var previous string
	for _, s := range streams {
		if s.End != "closed" || s.Previous != previous || s.Signer != signer ||
			s.Tip == nil || s.Last == nil || *s.Last != *s.Tip || s.Records != s.Tip.Seq+1 {
			return statement{}, errWitnessStreams
		}
		msg.Streams = append(msg.Streams, stream{First: 0, Head: s.Tip.Record, Last: s.Tip.Seq, Stream: s.Stream})
		previous = s.Stream
	}
	return msg, nil
}

// orderWitnessStreams returns one root-first chain. A fork, a cycle, a
// missing root, or a stream outside that chain is rejected.
func orderWitnessStreams(streams []v3.StreamResult) ([]v3.StreamResult, error) {
	index := make(map[string]v3.StreamResult, len(streams))
	next := make(map[string]string, len(streams))
	var root string
	for _, stream := range streams {
		if stream.Stream == "" {
			return nil, errWitnessStreams
		}
		if _, exists := index[stream.Stream]; exists {
			return nil, errWitnessStreams
		}
		index[stream.Stream] = stream
		if stream.Previous == "" {
			if root != "" {
				return nil, errWitnessStreams
			}
			root = stream.Stream
			continue
		}
		if _, exists := next[stream.Previous]; exists {
			return nil, errWitnessStreams
		}
		next[stream.Previous] = stream.Stream
	}
	if root == "" {
		return nil, errWitnessStreams
	}
	ordered := make([]v3.StreamResult, 0, len(streams))
	seen := make(map[string]bool, len(streams))
	for id := root; id != ""; id = next[id] {
		if seen[id] {
			return nil, errWitnessStreams
		}
		stream, ok := index[id]
		if !ok {
			return nil, errWitnessStreams
		}
		seen[id] = true
		ordered = append(ordered, stream)
	}
	if len(ordered) != len(streams) {
		return nil, errWitnessStreams
	}
	return ordered, nil
}

// v3 reads its paths more than once. Hash while copying to a private directory
// so verification and signing observe the same bytes, even if the input changes.
func stage(ctx context.Context, paths []string) (files, digests []string, cleanup func(), err error) {
	dir, err := os.MkdirTemp("", "pipelock-witness-")
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create witness snapshot directory: %w", err)
	}
	remove := func() { _ = os.RemoveAll(dir) }
	defer func() {
		if err != nil {
			remove()
		}
	}()
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("open witness snapshot directory: %w", err)
	}
	defer func() { _ = root.Close() }()
	files = make([]string, 0, len(paths))
	digests = make([]string, 0, len(paths))
	for _, path := range paths {
		name := filepath.Base(path)
		if len(paths) > 1 {
			if version, ok := evidencename.ReceiptProfileVersion(name); !ok || version != "3" {
				return nil, nil, nil, errors.New("multiple witness inputs require named v3 receipt shards")
			}
		}
		digest, err := snapshotFile(ctx, path, root, name)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("snapshot receipt file %q: %w", path, err)
		}
		files, digests = append(files, filepath.Join(dir, name)), append(digests, digest)
	}
	return files, digests, remove, nil
}

func snapshotFile(ctx context.Context, path string, root *os.Root, name string) (digest string, err error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	input, info, err := recorder.OpenEvidenceFile(resolved)
	if err != nil {
		return "", err
	}
	defer func() { _ = input.Close() }()
	output, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, output.Close()) }()
	hash := sha256.New()
	// Snapshot at most the initial size. Probe for growth separately so the
	// arithmetic also holds for the largest possible file size.
	reader := snapshotReader{ctx, input}
	if _, err := io.CopyN(io.MultiWriter(output, hash), reader, info.Size()); err != nil {
		return "", fmt.Errorf("copy receipt snapshot: %w", err)
	}
	var extra [1]byte
	if _, err := reader.Read(extra[:]); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("receipt file grew during snapshot")
		}
		return "", err
	}
	return fmt.Sprintf("sha256:%x", hash.Sum(nil)), nil
}

type snapshotReader struct {
	ctx context.Context
	r   io.Reader
}

func (r snapshotReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}
