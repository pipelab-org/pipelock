// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package ael

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/jsonscan"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/verification"
)

const (
	maxVerifyRecordBytes = 1 << 20
	maxVerifyStreamBytes = 256 << 20
)

// ErrStreamTooLarge identifies a native stream above the verification ceiling.
var ErrStreamTooLarge = errors.New("native AEL stream exceeds 256 MiB")

// VerifiedHead is the final signed native AEL record, including the close.
type VerifiedHead struct {
	FinalSeq    uint64
	FinalHash   string
	RecordCount uint64
	Closed      bool // The last record is the signed close.
}

// VerifyRun reads one native AEL run with constant memory and requires its
// manifest, published key, every signature, hash link, and terminal close.
// The caller obtains run from the signed receipt session_open, never by
// picking a directory entry.
func VerifyRun(recorderDir, run, signerHex string) (VerifiedHead, error) {
	return verifyRun(recorderDir, run, signerHex, true)
}

// VerifyPresentRun authenticates every complete record in a claimed open run.
// Only a final unterminated line may be ignored as a live torn write.
func VerifyPresentRun(recorderDir, run, signerHex string) (VerifiedHead, error) {
	return verifyRun(recorderDir, run, signerHex, false)
}

// ErrNoSignedClose means every complete record present verified, but the run was
// required to end with a signed close and does not. An unfinished final line, as
// a crash during the close leaves, counts as no close.
var ErrNoSignedClose = errors.New("native AEL run has no signed close")

// VerifyRunWithOptions preserves the complete/present run contracts while
// reporting authenticated records and checking ceremony cancellation.
func VerifyRunWithOptions(recorderDir, run, signerHex string, requireClose bool, options verification.Options) (VerifiedHead, error) {
	return verifyRunWithOptions(recorderDir, run, signerHex, requireClose, options, (*os.File).Stat)
}

func verifyRun(recorderDir, run, signerHex string, requireClose bool) (VerifiedHead, error) {
	return verifyRunWithOptions(recorderDir, run, signerHex, requireClose, verification.Options{}, (*os.File).Stat)
}

func verifyRunWithOptions(recorderDir, run, signerHex string, requireClose bool, options verification.Options, stat func(*os.File) (os.FileInfo, error)) (VerifiedHead, error) {
	if err := options.Check(); err != nil {
		return VerifiedHead{}, err
	}
	if !runIDPattern.MatchString(run) {
		return VerifiedHead{}, errors.New("invalid native AEL run nonce")
	}
	if len(signerHex) != ed25519.PublicKeySize*2 || strings.ToLower(signerHex) != signerHex {
		return VerifiedHead{}, errors.New("invalid native AEL signer")
	}
	pub, err := hex.DecodeString(signerHex)
	if err != nil {
		return VerifiedHead{}, fmt.Errorf("decode native AEL signer: %w", err)
	}
	keyDigest := sha256.Sum256(pub)
	keyID := hex.EncodeToString(keyDigest[:])
	dir := filepath.Join(filepath.Clean(recorderDir), "ael", run)
	for _, path := range []string{filepath.Join(filepath.Clean(recorderDir), "ael"), dir, filepath.Join(dir, "keys"), filepath.Join(dir, "recorders")} {
		info, err := os.Lstat(path)
		if err != nil {
			return VerifiedHead{}, fmt.Errorf("native AEL directory %q is missing or redirected: %w", path, err)
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return VerifiedHead{}, fmt.Errorf("native AEL directory %q is missing or redirected", path)
		}
	}
	if err := verifyRunManifest(dir, run, keyID, pub); err != nil {
		return VerifiedHead{}, err
	}
	path := filepath.Join(dir, "recorders", "pipelock.jsonl")
	f, before, err := openRegularAEL(path)
	if err != nil {
		return VerifiedHead{}, err
	}
	defer func() { _ = f.Close() }()
	beforeIdentity, err := captureEvidenceIdentity(path, before)
	if err != nil {
		return VerifiedHead{}, err
	}
	if before.Size() > maxVerifyStreamBytes {
		return VerifiedHead{}, ErrStreamTooLarge
	}
	r := bufio.NewReaderSize(f, maxVerifyRecordBytes)
	prev := zeroHash
	var count uint64
	var streamBytes int64
	closed := false
	for {
		if err := options.Check(); err != nil {
			return VerifiedHead{}, err
		}
		line, readErr := readBoundedAELLine(r, &streamBytes, maxVerifyStreamBytes)
		if len(line) > 0 {
			if err := options.Report(verification.Progress{Kind: "native_ael_bytes", Session: run, Bytes: int64(len(line))}); err != nil {
				return VerifiedHead{}, err
			}
		}
		if errors.Is(readErr, ErrStreamTooLarge) {
			return VerifiedHead{}, readErr
		}
		if errors.Is(readErr, bufio.ErrBufferFull) {
			return VerifiedHead{}, errors.New("native AEL record exceeds limit")
		}
		if errors.Is(readErr, io.EOF) && len(line) == 0 {
			break
		}
		if errors.Is(readErr, io.EOF) && !closed {
			break // A live or interrupted write may leave only its final line incomplete.
		}
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return VerifiedHead{}, fmt.Errorf("read native AEL stream: %w", readErr)
		}
		if readErr != nil || len(line) == 0 || line[len(line)-1] != '\n' || len(line) > maxVerifyRecordBytes {
			return VerifiedHead{}, errors.New("native AEL stream has torn or oversized line")
		}
		next, err := verifyRunRecord(line, runRecordState{pub: pub, run: run, keyID: keyID, prev: prev, count: count, closed: closed})
		if err != nil {
			return VerifiedHead{}, err
		}
		if next.count > count {
			if err := options.Report(verification.Progress{Kind: "native_ael", Session: run, Records: 1}); err != nil {
				return VerifiedHead{}, err
			}
		}
		prev, count, closed = next.prev, next.count, next.closed
	}
	after, err := stat(f)
	if err == nil && after.Size() > maxVerifyStreamBytes {
		return VerifiedHead{}, ErrStreamTooLarge
	}
	if err != nil || !os.SameFile(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) || evidenceIdentityChanged(path, beforeIdentity, after) {
		return VerifiedHead{}, fmt.Errorf("native AEL stream changed during verification: %w", recorder.ErrEvidenceChanged)
	}
	// The manifest and key vouched for the stream before it was read, so they
	// have to still say the same afterwards.
	if err := verifyRunManifest(dir, run, keyID, pub); err != nil {
		return VerifiedHead{}, err
	}
	if requireClose && (!closed || count < 2) {
		return VerifiedHead{}, ErrNoSignedClose
	}
	finalSeq := uint64(0)
	if count > 0 {
		finalSeq = count - 1
	}
	return VerifiedHead{FinalSeq: finalSeq, FinalHash: prev, RecordCount: count, Closed: closed}, nil
}

// verifyRunRecord checks one complete physical stream line and advances the
// authenticated chain head. Both offline and incremental verification use
// this routine so they enforce the same signed record contract.
type runRecordState struct {
	pub    ed25519.PublicKey
	run    string
	keyID  string
	prev   string
	count  uint64
	closed bool
}

func verifyRunRecord(line []byte, state runRecordState) (runRecordState, error) {
	trimmed := recorder.TrimEntryLine(string(bytes.TrimSuffix(line, []byte{'\n'})))
	if trimmed == "" {
		return state, nil
	}
	if state.closed {
		return runRecordState{}, errors.New("native AEL has records after close")
	}
	payload, err := verifyAELLine([]byte(trimmed), state.pub)
	if err != nil {
		return runRecordState{}, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		return runRecordState{}, err
	}
	var record struct {
		Version  int    `json:"v"`
		Type     string `json:"type"`
		Run      string `json:"run"`
		Recorder string `json:"recorder"`
		Key      string `json:"key"`
		Prev     string `json:"prev"`
		Seq      uint64 `json:"seq"`
		TS       string `json:"ts"`
		Count    uint64 `json:"count"`
		Head     string `json:"head"`
	}
	if err := json.Unmarshal(payload, &record); err != nil {
		return runRecordState{}, err
	}
	if record.Version != recordVersion || record.Run != state.run || record.Recorder != recorderID || record.Key != state.keyID || record.Prev != state.prev || record.Seq != state.count || state.count > maxSafeInt {
		return runRecordState{}, fmt.Errorf("native AEL record %d breaks run binding or chain", state.count)
	}
	stamp, err := time.Parse(time.RFC3339Nano, record.TS)
	if err != nil || record.TS != stamp.UTC().Format(time.RFC3339Nano) {
		return runRecordState{}, fmt.Errorf("native AEL record %d has invalid timestamp", state.count)
	}
	if err := verifyAELFields(record.Type, state.count, fields, record.Count, record.Head, state.prev); err != nil {
		return runRecordState{}, err
	}
	h := sha256.Sum256(payload)
	state.prev = hex.EncodeToString(h[:])
	state.count++
	state.closed = record.Type == "close"
	return state, nil
}

func readBoundedAELLine(r *bufio.Reader, total *int64, limit int64) ([]byte, error) {
	line, err := r.ReadSlice('\n')
	if int64(len(line)) > limit-*total {
		return nil, ErrStreamTooLarge
	}
	*total += int64(len(line))
	return line, err
}

func openRegularAEL(path string) (*os.File, os.FileInfo, error) {
	return recorder.OpenEvidenceFile(path)
}

// captureEvidenceIdentity records the metadata identity of info as it was
// statted. A later call can see a rewrite that put the modification time back.
func captureEvidenceIdentity(path string, info os.FileInfo) (string, error) {
	if info == nil {
		return "", errors.New("native AEL file has no metadata")
	}
	return recorder.EvidenceMetadataIdentity(path, info)
}

func evidenceIdentityChanged(path, before string, info os.FileInfo) bool {
	after, err := captureEvidenceIdentity(path, info)
	return err != nil || after != before
}

func verifyRunManifest(dir, run, keyID string, pub []byte) error {
	manifestPath := filepath.Join(dir, "manifest.json")
	mf, info, err := openRegularAEL(manifestPath)
	if err != nil {
		return err
	}
	defer func() { _ = mf.Close() }()
	if info.Size() > 4096 {
		return errors.New("native AEL manifest exceeds limit")
	}
	raw, err := io.ReadAll(io.LimitReader(mf, 4097))
	if err != nil {
		return fmt.Errorf("read native AEL manifest: %w", err)
	}
	if len(raw) > 4096 {
		return errors.New("native AEL manifest exceeds limit")
	}
	if err := jsonscan.RejectDuplicateKeys(raw); err != nil {
		return err
	}
	var got manifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&got); err != nil {
		return err
	}
	if err := dec.Decode(new(json.RawMessage)); !errors.Is(err, io.EOF) {
		return errors.New("native AEL manifest has trailing tokens")
	}
	want := manifest{Format: 1, Runs: []string{run}, Recorders: []manifestRecorder{{ID: recorderID, Run: run, Key: keyID, File: "recorders/pipelock.jsonl"}}, Coverage: "mediated-only", Custody: "same-process"}
	wantBytes, _ := json.Marshal(want)
	if !bytes.Equal(raw, wantBytes) {
		return errors.New("native AEL manifest differs from signed run layout")
	}
	keyPath := filepath.Join(dir, "keys", keyID+".pub")
	kf, keyInfo, err := openRegularAEL(keyPath)
	if err != nil {
		return err
	}
	defer func() { _ = kf.Close() }()
	if keyInfo.Size() != int64(base64.StdEncoding.EncodedLen(len(pub))) {
		return errors.New("native AEL published key length differs")
	}
	keyBytes, err := io.ReadAll(io.LimitReader(kf, 128))
	if err != nil {
		return fmt.Errorf("read native AEL published key: %w", err)
	}
	if string(keyBytes) != base64.StdEncoding.EncodeToString(pub) {
		return errors.New("native AEL published key differs from trusted signer")
	}
	return nil
}

func verifyAELLine(line []byte, pub ed25519.PublicKey) ([]byte, error) {
	parts := bytes.Split(line, []byte{'.'})
	if len(parts) != 2 {
		return nil, errors.New("invalid native AEL compact record")
	}
	payload, err := base64.RawURLEncoding.DecodeString(string(parts[0]))
	if err != nil || len(payload) > maxVerifyRecordBytes || base64.RawURLEncoding.EncodeToString(payload) != string(parts[0]) {
		return nil, errors.New("invalid native AEL payload encoding")
	}
	sig, err := base64.RawURLEncoding.DecodeString(string(parts[1]))
	if err != nil || len(sig) != ed25519.SignatureSize || base64.RawURLEncoding.EncodeToString(sig) != string(parts[1]) || !ed25519.Verify(pub, payload, sig) {
		return nil, errors.New("invalid native AEL signature")
	}
	if err := jsonscan.RejectDuplicateKeys(payload); err != nil {
		return nil, err
	}
	if err := jsonscan.RejectUnsafeNumbers(payload); err != nil {
		return nil, err
	}
	var value map[string]any
	if err := json.Unmarshal(payload, &value); err != nil {
		return nil, err
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(payload, canonical) {
		return nil, errors.New("native AEL payload is not canonical JSON")
	}
	return payload, nil
}

func verifyAELFields(kind string, seq uint64, fields map[string]json.RawMessage, count uint64, head, prev string) error {
	allowed := map[string]bool{"key": true, "prev": true, "recorder": true, "run": true, "seq": true, "ts": true, "type": true, "v": true}
	switch kind {
	case "open":
		if seq != 0 {
			return errors.New("native AEL open is not first")
		}
		allowed["hmax"], allowed["htol"] = true, true
	case "activity":
		allowed["event"] = true
	case "heartbeat":
	case "close":
		allowed["count"], allowed["head"] = true, true
		if count != seq+1 || head != prev {
			return errors.New("native AEL close head or count differs")
		}
	default:
		return errors.New("unknown native AEL record type")
	}
	if seq > 0 && kind == "open" || seq == 0 && kind != "open" {
		return errors.New("invalid native AEL lifecycle order")
	}
	if len(fields) != len(allowed) {
		return errors.New("native AEL record fields differ from type schema")
	}
	for key := range fields {
		if !allowed[key] {
			return fmt.Errorf("unexpected native AEL field %q", key)
		}
	}
	if kind == "open" {
		var hmax, htol int
		if err := json.Unmarshal(fields["hmax"], &hmax); err != nil {
			return errors.New("invalid native AEL heartbeat maximum")
		}
		if err := json.Unmarshal(fields["htol"], &htol); err != nil || hmax < 0 || htol < 0 || htol > hmax {
			return errors.New("invalid native AEL heartbeat bounds")
		}
	}
	if kind == "activity" {
		var event struct {
			Class string `json:"class"`
			Dir   string `json:"dir"`
			ID    string `json:"id"`
		}
		if err := jsonscan.RejectDuplicateKeys(fields["event"]); err != nil {
			return err
		}
		if err := json.Unmarshal(fields["event"], &event); err != nil || event.Class == "" || event.ID == "" || (event.Dir != "in" && event.Dir != "out" && event.Dir != "internal") {
			return errors.New("invalid native AEL activity")
		}
		var eventFields map[string]json.RawMessage
		if err := json.Unmarshal(fields["event"], &eventFields); err != nil || len(eventFields) != 3 {
			return errors.New("invalid native AEL activity fields")
		}
	}
	return nil
}
