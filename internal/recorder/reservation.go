// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package recorder

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
)

// ErrReservation is a refusal before admitting a required action. It is
// distinct from reaching the signed stream limit or losing an attempted write.
var ErrReservation = errors.New("cannot reserve required evidence storage")

// ReceiptOwner follows an admission through terminal and pending-reply
// splits. The final release cancels unused holds without calling back into
// the recorder under the native stream lock.
type ReceiptOwner struct{ parts atomic.Int64 }

func (o *ReceiptOwner) Retain() {
	if o != nil {
		o.parts.Add(1)
	}
}

func (o *ReceiptOwner) Release() {
	if o != nil {
		o.parts.Add(-1)
	}
}

type outcomeKey struct {
	owner  *ReceiptOwner
	action string
	family string
}

// StorageRequest is runtime bookkeeping. It never enters an evidence record.
type StorageRequest struct {
	heartbeat bool
	required  bool
	intent    bool
	outcome   bool
	key       outcomeKey
}

// RequiredHeartbeat preserves the chain position if reserving space for
// outstanding outcomes refuses this heartbeat. It creates no new hold.
func RequiredHeartbeat() StorageRequest {
	return StorageRequest{heartbeat: true}
}

// RequireStorage binds the space check to this exact scanned append.
// Single-phase decisions need a checkpoint but no later outcome.
func (s *StorageRequest) RequireStorage(owner *ReceiptOwner, action string, paired bool) {
	*s = StorageRequest{required: true, intent: paired, key: outcomeKey{owner: owner, action: action}}
}

// Required reports whether this is an admission, refused before any send.
func (s StorageRequest) Required() bool { return s.required }

// Outcome reports whether this request records an already-owed result for an
// action that was already sent.
func (s StorageRequest) Outcome() bool { return s.outcome }

// advancesAfterReservation reports whether a refusal before this record's
// own write must leave the caller's chain position unused.
func (s StorageRequest) advancesAfterReservation() bool { return s.required || s.heartbeat }

// SettleStorage spends only the matching intent's outcome allowance.
func (s *StorageRequest) SettleStorage(owner *ReceiptOwner, action string) {
	*s = StorageRequest{outcome: true, key: outcomeKey{owner: owner, action: action}}
}

type reservedSegment struct {
	*os.File
	end int64
}

type storageWindow struct {
	pending    map[outcomeKey]int
	held       int
	checkpoint bool
	end        int64
	spares     []reservedSegment
}

func (w *storageWindow) trim(n int) {
	for len(w.spares) > n {
		last := len(w.spares) - 1
		_ = w.spares[last].Close()
		w.spares = w.spares[:last]
	}
}

func (w *storageWindow) reap() {
	for k, n := range w.pending {
		if k.owner != nil && k.owner.parts.Load() == 0 {
			delete(w.pending, k)
			w.held -= n
		}
	}
}

func (w *storageWindow) consume(k outcomeKey) {
	if w.pending[k] > 0 {
		w.held--
		w.pending[k]--
		if w.pending[k] == 0 {
			delete(w.pending, k)
		}
	}
}

func (w *storageWindow) needsReservation(req StorageRequest) bool {
	return req.required || w.held != 0 || w.checkpoint
}

// reserveAppendLocked runs under the same lock and on the same descriptor
// as the append. Interleaved decisions cannot spend another action's space.
// An ordinary record leaves room for the checkpoint that closes its span.
// An early checkpoint consumes that room before a new span starts.
func (r *Recorder) reserveAppendLocked(req StorageRequest, checkpoint bool, line int64) error {
	w := &r.span.storage
	if !w.needsReservation(req) {
		return nil
	}
	w.reap()
	pending := w.held
	if req.intent {
		pending++
	}
	if req.outcome && w.pending[req.key] > 0 {
		pending--
	}
	if pending == 0 && !req.required && !w.checkpoint && w.held == 0 {
		w.trim(0)
		return nil
	}
	if err := r.ensureCheckpointBound(); err != nil {
		return err
	}
	info, err := r.file.Stat()
	if err != nil {
		return err
	}
	start := info.Size()
	after := start + line
	const maxLine = int64(MaxEntryLineBytes + 1)
	cp := int64(r.span.maxCheckpointBytes)
	if cp > maxLine {
		return ErrSerializedEntryTooLarge
	}
	// Each outstanding outcome may require a split immediately before it
	// and a closing checkpoint. Adjacent outcomes share the boundary.
	future := int64(pending) * (maxLine + cp)
	records := 2 * pending
	if !checkpoint {
		future += cp
		records++
	}
	remaining := max(0, r.cfg.MaxEntriesPerFile-r.fileEntryCount-1)
	end := after + future
	spares := 0
	if records <= remaining && end > MaxEvidenceReadFileBytes {
		// Only byte limits can rotate this window. Each rotation wastes
		// at most maxLine-1 bytes, since the next line did not fit.
		// Charge actual checkpoint bounds instead of full outcome lines.
		const usable = MaxEvidenceReadFileBytes - maxLine + 1
		spares = int((end - MaxEvidenceReadFileBytes + usable - 1) / usable)
	} else if records > remaining {
		// At rollover the order and exact sizes are unknown. Count only
		// whole worst-case lines guaranteed to fit on this and future shards.
		slots := min(remaining, int((MaxEvidenceReadFileBytes-after)/maxLine))
		perFile := min(r.cfg.MaxEntriesPerFile, int(MaxEvidenceReadFileBytes/maxLine))
		spares = (records - slots + perFile - 1) / perFile
	}
	// Count rotation follows a due checkpoint and waits for pending syncs.
	// Outcomes can land in this file past its entry limit in the meantime.
	end = min(end, MaxEvidenceReadFileBytes)
	// Allocate disposable spares first. A failed rotation reservation must
	// not leave new blocks on a segment shared with other writers.
	previous := len(w.spares)
	// Any spare may take the remaining outcomes and checkpoints after
	// rotation. None can need more than their combined worst-case size.
	// Extend existing spares before admitting another obligation.
	target := min(future, MaxEvidenceReadFileBytes)
	for i := range spares {
		if i == len(w.spares) {
			f, err := newSpare(r.cfg.Dir)
			if err != nil {
				w.trim(previous)
				return fmt.Errorf("reserve rotation: %w", err)
			}
			w.spares = append(w.spares, reservedSegment{File: f})
		}
		spare := &w.spares[i]
		if target <= spare.end {
			continue
		}
		if err := r.reserveSpace(spare.File, spare.end, target-spare.end); err != nil {
			w.trim(previous)
			return err
		}
		spare.end = target
	}
	if end > w.end {
		if err := r.reserveSpace(r.file, max(start, w.end), end-max(start, w.end)); err != nil {
			w.trim(previous)
			return err
		}
		w.end = end
	}
	w.trim(spares)
	return nil
}

func (w *storageWindow) appended(req StorageRequest, checkpoint bool) {
	if req.intent {
		if w.pending == nil {
			w.pending = make(map[outcomeKey]int)
		}
		w.pending[req.key]++
		w.held++
	}
	w.checkpoint = !checkpoint && (req.required || w.held > 0 || w.checkpoint)
	if req.outcome {
		w.consume(req.key)
	}
}

func (r *Recorder) openSegment(path string) (*os.File, error) {
	w := &r.span.storage
	w.end = 0
	flags := evidenceSegmentAccess | os.O_APPEND
	open := func() (*os.File, error) {
		return os.OpenFile(filepath.Clean(path), flags|os.O_CREATE, r.cfg.FileMode)
	}
	if len(w.spares) == 0 {
		return open()
	}
	spare := w.spares[0]
	info, err := spare.Stat()
	if err != nil {
		return nil, err
	}
	if err := linkSpare(spare.File, path); err != nil {
		// A failed earlier open can leave this name behind, and a replaced
		// directory can sit on another filesystem. Continue on an ordinary
		// file. The append reserves its space again or fails visibly.
		if !errors.Is(err, os.ErrExist) {
			w.trim(0)
		}
		return open()
	}
	w.spares = w.spares[1:]
	_ = spare.Close()
	f, err := os.OpenFile(filepath.Clean(path), flags, r.cfg.FileMode)
	if err != nil {
		return nil, err
	}
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) {
		_ = f.Close()
		return nil, errors.Join(errors.New("reserved evidence file changed"), err)
	}
	w.end = spare.end
	return f, nil
}

// releaseUnusedLocked returns blocks a closing segment never used. Another
// process can append to the same segment, so resize it only while no other
// writer holds it. A new writer waits for this lock before it appends.
func (r *Recorder) releaseUnusedLocked() {
	if r.span.storage.end == 0 {
		return
	}
	r.span.storage.end = 0
	if alone, err := tryLockEvidenceFileForExpiry(r.file); err == nil && alone {
		ReleaseFileSpace(r.file)
	}
}

// ReleaseFileSpace reports whether trimming the file to its current length
// succeeded. The caller must be the only writer and own all unused space.
func ReleaseFileSpace(f *os.File) bool {
	info, err := f.Stat()
	return err == nil && f.Truncate(info.Size()) == nil
}
