//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

// Package auditbatcher provides follower-side durable queuing primitives for
// Conductor-bound audit batches. It intentionally sits outside emit.Emitter
// because Conductor audit delivery must track retry and drop state instead of
// being fire-and-forget.
//
// Concurrency model: a Queue is SINGLE-PROCESS per directory. The mutex
// serializes access within one process; an exclusive advisory flock on a
// .lock file under the queue root (taken at Open, released at Close or on
// process death) enforces single-writer across processes on one host / local
// filesystem. This is not a distributed lock: cross-host single-writer on a
// shared RWX/network/overlay PVC is a deployment responsibility. Use a RWO
// volume, leader election, or one durable_audit_queue_dir per pod for that
// shape.
package auditbatcher

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/luckyPipewrench/pipelock/enterprise/conductor"
	"github.com/luckyPipewrench/pipelock/internal/jsonscan"
	"github.com/luckyPipewrench/pipelock/internal/securefile"
)

const (
	dirMode  = 0o750
	fileMode = 0o600

	defaultMaxPending      = 1024
	maxRecordMetadataBytes = 128 * 1024
	maxRecordReadBytes     = uint64(1<<63 - 1)
	recordVersion          = 1
	recordExt              = ".json"

	// Do not reuse a count until two ordinary worker polls have passed
	// since the directory changed. Coarse timestamps can mask a cleanup.
	deadSampleSettle = 2 * defaultTransportDelay
)

const (
	lockFileName       = ".lock"
	queueStateFileName = "queue-state.json"
)

const maxQueueStateBytes = 1024

var (
	ErrQueueEmpty    = errors.New("auditbatcher: queue empty")
	ErrQueueFull     = errors.New("auditbatcher: queue full")
	ErrCorruptRecord = errors.New("auditbatcher: corrupt record")
	ErrQueueLocked   = errors.New("auditbatcher: queue already locked by another process")
	ErrQueueClosed   = errors.New("auditbatcher: queue closed")

	errRecordSetAside = errors.New("auditbatcher: record left unfinished until restart")
	// errOnlySetAside: nothing is left to claim, but the queue is not empty.
	errOnlySetAside          = errors.New("auditbatcher: no other pending records")
	errRecordReadUnavailable = errors.New("auditbatcher: record read unavailable")
)

var errQueueEncryptionPreviouslySeen = errors.New("auditbatcher: durable audit queue previously ran encrypted; refusing plaintext open without a keyring")

type Config struct {
	Dir             string
	MaxPending      int
	MaxPayloadBytes uint64
	Keyring         *Keyring
	AllowPlaintext  bool
}

type Batch struct {
	Envelope conductor.AuditBatchEnvelope
	Payload  []byte
}

type Lease struct {
	ID    string
	Batch Batch
	// RetryCount is the number of prior delivery attempts that released this
	// record back to pending. A freshly enqueued record leases with 0. The
	// transport uses it to enforce a max-delivery-attempts ceiling before
	// dead-lettering a poison batch.
	RetryCount uint64
}

type Stats struct {
	Pending  int
	Inflight int
	Dead     int
}

type Queue struct {
	dir             string
	pendingDir      string
	inflightDir     string
	deadDir         string
	maxPending      int
	maxPayloadBytes uint64
	keyring         *Keyring
	now             func() time.Time
	writeFile       func(path string, data []byte) error
	removeFile      func(path string) error
	mu              sync.Mutex
	closed          bool
	claim           *recordMove // renamed but no lease issued yet
	uncertain       *pendingRename
	setAside        error // last record left unfinished until restart

	// Operators may clear dead/ while the queue is open. Under mu, cache
	// its count for telemetry only while the directory stays unchanged.
	// Stats always inventories the directory afresh.
	deadSample    int
	deadDirInfo   os.FileInfo
	deadCountedAt time.Time
	// Keep producer and transport samples in order without calling a
	// metrics sink under the queue's storage lock. sampleMu also guards
	// lastFullSample.
	sampleMu       sync.Mutex
	lastFullSample time.Time
	// lockFile holds the exclusive advisory lock on the queue root for the
	// Queue's lifetime. The OS releases the flock automatically when this fd is
	// closed OR when the owning process dies, so a crashed prior owner never
	// deadlocks a fresh Open.
	lockFile *os.File
}

type diskRecord struct {
	Version       int                          `json:"version"`
	EnqueuedAt    time.Time                    `json:"enqueued_at"`
	Envelope      conductor.AuditBatchEnvelope `json:"envelope"`
	Payload       []byte                       `json:"payload"`
	RetryCount    uint64                       `json:"retry_count,omitempty"`
	LastAttemptAt *time.Time                   `json:"last_attempt_at,omitempty"`
	LastError     string                       `json:"last_error,omitempty"`
	DroppedAt     *time.Time                   `json:"dropped_at,omitempty"`
	DroppedReason string                       `json:"dropped_reason,omitempty"`
}

type queueState struct {
	EncryptionSeen bool `json:"encryption_seen"`
}

func Open(cfg Config) (*Queue, error) {
	if strings.TrimSpace(cfg.Dir) == "" {
		return nil, errors.New("auditbatcher: queue dir required")
	}
	cleanDir := filepath.Clean(cfg.Dir)
	if cfg.MaxPending <= 0 {
		cfg.MaxPending = defaultMaxPending
	}
	if cfg.MaxPayloadBytes == 0 {
		cfg.MaxPayloadBytes = conductor.MaxAuditPayloadBytes
	}
	if cfg.Keyring == nil && !cfg.AllowPlaintext {
		return nil, errors.New("auditbatcher: queue encryption keyring required")
	}
	dir, pendingDir, inflightDir, deadDir, err := ensurePrivateQueueDirs(cleanDir)
	if err != nil {
		return nil, err
	}
	lockFile, err := acquireQueueLock(dir)
	if err != nil {
		return nil, err
	}
	q := &Queue{
		dir:             dir,
		pendingDir:      pendingDir,
		inflightDir:     inflightDir,
		deadDir:         deadDir,
		maxPending:      cfg.MaxPending,
		maxPayloadBytes: cfg.MaxPayloadBytes,
		keyring:         cfg.Keyring,
		now:             func() time.Time { return time.Now().UTC() },
		lockFile:        lockFile,
	}
	// Any failure after the lock is held must release it, otherwise a failed
	// Open leaves the queue dir locked until process exit.
	opened := false
	defer func() {
		if !opened {
			_ = q.releaseLock()
		}
	}()
	// Sweep .tmp-* debris from any prior crash mid-write. Live writes use
	// CreateTemp+rename; only crashes leave .tmp-* files behind, and they
	// otherwise accumulate forever (listRecordFiles correctly ignores them,
	// so they're invisible to claim but visible to df). Opening fresh is the
	// only safe time to remove them - no other writer could legitimately
	// have a .tmp-* in flight before Open returns.
	for _, dir := range []string{q.dir, q.pendingDir, q.inflightDir, q.deadDir} {
		if err := sweepStaleTempsLocked(dir); err != nil {
			return nil, err
		}
	}
	if q.keyring == nil {
		if err := q.verifyPlaintextOpenAllowedLocked(); err != nil {
			return nil, err
		}
	} else if err := q.markEncryptionSeenLocked(); err != nil {
		return nil, err
	}
	if err := q.prepareRecordsLocked(true); err != nil {
		return nil, err
	}
	if err := q.recoverInflightLocked(); err != nil {
		return nil, err
	}
	opened = true
	return q, nil
}

// Close marks the queue closed and releases the exclusive queue lock so another
// process may Open the same directory. It is safe to call multiple times.
// Subsequent queue operations fail closed with ErrQueueClosed.
func (q *Queue) Close() error {
	if q == nil {
		return errors.New("auditbatcher: nil queue")
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.closed = true
	return q.releaseLock()
}

func (q *Queue) checkOpenLocked() error {
	if q.closed {
		return ErrQueueClosed
	}
	if q.lockFile == nil {
		return ErrQueueClosed
	}
	return nil
}

func (q *Queue) Enqueue(batch Batch) (string, error) {
	if q == nil {
		return "", errors.New("auditbatcher: nil queue")
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if err := q.checkOpenLocked(); err != nil {
		return "", err
	}
	if err := validateBatch(batch, q.maxPayloadBytes); err != nil {
		return "", err
	}

	pending, err := listRecordFiles(q.pendingDir)
	if err != nil {
		return "", err
	}
	if len(pending) >= q.maxPending {
		return "", fmt.Errorf("%w: pending=%d max=%d", ErrQueueFull, len(pending), q.maxPending)
	}
	id, err := q.nextIDLocked(batch.Envelope.BatchID)
	if err != nil {
		return "", err
	}
	record := diskRecord{
		Version:    recordVersion,
		EnqueuedAt: q.now().UTC(),
		Envelope:   batch.Envelope,
		Payload:    append([]byte(nil), batch.Payload...),
	}
	data, err := marshalQueueRecord(record, q.keyring)
	if err != nil {
		return "", fmt.Errorf("auditbatcher: marshal record: %w", err)
	}
	path := filepath.Join(q.pendingDir, id)
	if err := q.writeRecordFile(path, data); err != nil {
		return "", err
	}
	return id, nil
}

func (q *Queue) Claim() (*Lease, error) {
	if q == nil {
		return nil, errors.New("auditbatcher: nil queue")
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if err := q.checkOpenLocked(); err != nil {
		return nil, err
	}

	if err := q.resolveRenameLocked(); err != nil {
		return nil, err
	}
	for {
		move := q.claim
		if move == nil {
			files, err := listRecordFiles(q.pendingDir)
			if err != nil {
				return nil, err
			}
			if len(files) == 0 {
				if q.setAside != nil {
					return nil, fmt.Errorf("%w: %w", errOnlySetAside, q.setAside)
				}
				return nil, ErrQueueEmpty
			}
			move = &recordMove{src: filepath.Join(q.pendingDir, files[0]), dst: filepath.Join(q.inflightDir, files[0])}
		}

		// Until this call returns a lease, this move still belongs to
		// the queue. Retry a failed read or directory sync on this file
		// only. Other inflight files may have active owners.
		id := filepath.Base(move.dst)
		if err := q.finishClaimLocked(move); err != nil {
			return nil, fmt.Errorf("auditbatcher: claim %s: %w", id, err)
		}
		if filepath.Dir(move.dst) == q.deadDir {
			q.claim = nil
			continue
		}
		record, err := q.readRecord(move.dst)
		if err != nil && !errors.Is(err, ErrCorruptRecord) {
			err = q.setAsideLocked(move.dst, err)
			if errors.Is(err, errRecordSetAside) {
				q.claim = nil
			}
			return nil, err
		}
		if err != nil || record.DroppedAt != nil {
			deadPath, pathErr := uniqueDeadPath(q.deadDir, id)
			if pathErr != nil {
				return nil, fmt.Errorf("auditbatcher: quarantine record %s: %w", id, errors.Join(err, pathErr))
			}
			if moveErr := q.finishClaimLocked(&recordMove{src: move.dst, dst: deadPath}); moveErr != nil {
				return nil, fmt.Errorf("auditbatcher: quarantine record %s: %w", id, errors.Join(err, moveErr))
			}
			q.claim = nil
			continue
		}
		q.claim = nil
		return &Lease{ID: id, Batch: Batch{Envelope: record.Envelope, Payload: record.Payload}, RetryCount: record.RetryCount}, nil
	}
}

func (q *Queue) finishClaimLocked(move *recordMove) error {
	err := move.finish(q)
	switch {
	case move.renamed:
		q.claim = move
	case q.uncertain != nil:
		q.uncertain.claim = true
	default:
		err = q.setAsideLocked(move.src, err)
		if errors.Is(err, errRecordSetAside) {
			q.claim = nil
		}
	}
	return err
}

func (q *Queue) Ack(id string) error {
	if q == nil {
		return errors.New("auditbatcher: nil queue")
	}
	if err := validateRecordID(id); err != nil {
		return err
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if err := q.checkOpenLocked(); err != nil {
		return err
	}
	removeErr := q.removeRecordFile(filepath.Join(q.inflightDir, id))
	return q.finishAckLocked(id, removeErr)
}

func (q *Queue) removeRecordFile(path string) error {
	if q.removeFile != nil {
		return q.removeFile(path)
	}
	return os.Remove(path)
}

func (q *Queue) finishAckLocked(id string, removeErr error) error {
	if removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
		return fmt.Errorf("auditbatcher: ack %s: %w", id, removeErr)
	}
	if err := fsyncDir(q.inflightDir); err != nil {
		return err
	}
	if removeErr != nil {
		// An earlier attempt may have removed the record. The directory
		// could also have been away and come back with the record in it.
		files, err := listRecordFiles(q.inflightDir)
		if err != nil {
			return err
		}
		if slices.Contains(files, id) {
			return fmt.Errorf("auditbatcher: ack %s: %w", id, removeErr)
		}
	}
	return nil
}

// A rename may succeed even when syncing a directory fails. Finish only
// the outstanding syncs on the next attempt. The destination may already
// have been claimed by that time.
type recordMove struct {
	src, dst string
	renamed  bool
	lost     error
}

// Storage can report an error after applying a rename. Keep one unresolved
// operation under the queue lock. Determine its outcome before the next
// claim or release can move the same file again.
type pendingRename struct {
	move     *recordMove
	original os.FileInfo
	claim    bool
}

func (q *Queue) resolveRenameLocked() error {
	u := q.uncertain
	if u == nil {
		return nil
	}
	m := u.move
	src, err := recordAt(m.src)
	if err != nil {
		return err
	}
	if src != nil && os.SameFile(u.original, src) {
		// No move. The owner will retry its ordinary destination checks.
		q.uncertain = nil
		return nil
	}
	dst, err := recordAt(m.dst)
	if err != nil {
		return err
	}
	q.uncertain = nil
	if src == nil && dst != nil && os.SameFile(u.original, dst) {
		m.renamed = true
	} else {
		// Neither name accounts for the original move. Only its owner
		// should receive the terminal error for this record.
		m.lost = fmt.Errorf("%w: cannot confirm move of %s", errRecordSetAside, filepath.Base(m.src))
		q.setAside = m.lost
	}
	if u.claim {
		q.claim = m
	}
	return nil
}

// A missing parent is a storage outage. Confirm absence of the file
// itself before deciding the outcome of an interrupted move.
func recordAt(path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) && recordAbsent(path) {
		return nil, nil
	}
	return info, err
}

func recordAbsent(path string) bool {
	files, err := listRecordFiles(filepath.Dir(path))
	return err == nil && !slices.Contains(files, filepath.Base(path))
}

func (m *recordMove) finish(q *Queue) error {
	if m.lost != nil {
		return m.lost
	}
	if !m.renamed {
		before, err := os.Lstat(m.src)
		if err != nil {
			return err
		}
		// Windows may fetch the file ID lazily. Resolve it while the
		// original name is still valid.
		if !os.SameFile(before, before) {
			return fmt.Errorf("auditbatcher: cannot identify %s", filepath.Base(m.src))
		}
		if filepath.Dir(m.dst) == q.deadDir {
			q.deadDirInfo = nil
		}
		if err := os.Rename(m.src, m.dst); err != nil {
			q.uncertain = &pendingRename{move: m, original: before}
			return err
		}
		m.renamed = true
	}
	if err := fsyncDir(filepath.Dir(m.src)); err != nil {
		return err
	}
	return fsyncDir(filepath.Dir(m.dst))
}

// Retrying cannot repair a record that is damaged or gone, and waiting on
// it would hold back every batch behind it. Leave any file in inflight/
// for the checks at the next Open, and stop reporting the queue as empty.
// All other failures, including lost access, stay with their owner to retry.
func (q *Queue) setAsideLocked(path string, err error) error {
	switch {
	case errors.Is(err, os.ErrPermission):
		return err
	case errors.Is(err, ErrCorruptRecord), errors.Is(err, ErrRecordAuthFailed), errors.Is(err, errQueueKeyUnavailable):
	case errors.Is(err, os.ErrNotExist):
		// A missing directory can return. Only a successful listing
		// shows that the record itself is gone.
		if !recordAbsent(path) {
			return err
		}
	default:
		return err
	}
	q.setAside = fmt.Errorf("%w: %s: %w", errRecordSetAside, filepath.Base(path), err)
	return q.setAside
}

func (q *Queue) moveToDeadLocked(src, dst string) error {
	return (&recordMove{src: src, dst: dst}).finish(q)
}

// Remember the intended accounting across a local write failure without
// retaining the payload. Replacement can succeed before directory sync
// fails, so a second write must apply the same values.
type leaseChange struct {
	id, reason string
	drop       bool
	at         *time.Time
	retries    uint64
	move       recordMove
}

func (q *Queue) finishLease(c *leaseChange) error {
	if q == nil {
		return errors.New("auditbatcher: nil queue")
	}
	if err := validateRecordID(c.id); err != nil {
		return err
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if err := q.checkOpenLocked(); err != nil {
		return err
	}
	if err := q.resolveRenameLocked(); err != nil {
		return err
	}
	if c.move.renamed || c.move.lost != nil {
		return c.move.finish(q)
	}
	err := q.settleLocked(c)
	if err != nil && !c.move.renamed && q.uncertain == nil {
		return q.setAsideLocked(filepath.Join(q.inflightDir, c.id), err)
	}
	return err
}

func (q *Queue) settleLocked(c *leaseChange) error {
	if c.reason != "" && c.move.src == "" {
		if err := q.annotateLocked(c); err != nil {
			return err
		}
	}
	c.move.src = filepath.Join(q.inflightDir, c.id)
	if c.drop {
		dst, err := uniqueDeadPath(q.deadDir, c.id)
		if err != nil {
			return err
		}
		c.move.dst = dst
	} else {
		c.move.dst = filepath.Join(q.pendingDir, c.id)
		if _, err := os.Stat(c.move.dst); err == nil {
			return fmt.Errorf("auditbatcher: release %s: pending target already exists", c.id)
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("auditbatcher: release %s stat target: %w", c.id, err)
		}
	}
	if err := c.move.finish(q); err != nil {
		return fmt.Errorf("auditbatcher: release inflight %s: %w", c.id, err)
	}
	return nil
}

func (q *Queue) Release(id string) error {
	return q.finishLease(&leaseChange{id: id})
}

// ReleaseWithRetry returns an inflight record to pending and durably annotates
// the retry count/reason before the rename. If the process crashes after the
// annotation but before the rename, Open's inflight recovery preserves the
// updated accounting when it moves the record back to pending.
func (q *Queue) ReleaseWithRetry(id, reason string) error {
	return q.finishLease(&leaseChange{id: id, reason: normalizeAccountingReason(reason)})
}

// Drop moves an inflight record to the dead-letter directory and durably stamps
// the terminal drop reason first. Dead records remain inspectable by operators.
func (q *Queue) Drop(id, reason string) error {
	return q.finishLease(&leaseChange{id: id, reason: normalizeAccountingReason(reason), drop: true})
}

func (q *Queue) Stats() (Stats, error) {
	if q == nil {
		return Stats{}, errors.New("auditbatcher: nil queue")
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	counts, err := q.activeLocked()
	if err != nil {
		return Stats{}, err
	}
	counts.Dead, err = q.countDeadLocked(false)
	if err != nil {
		return Stats{}, err
	}
	return counts, nil
}

func (q *Queue) activeLocked() (Stats, error) {
	if err := q.checkOpenLocked(); err != nil {
		return Stats{}, err
	}
	pending, err := listRecordFiles(q.pendingDir)
	if err != nil {
		return Stats{}, err
	}
	inflight, err := listRecordFiles(q.inflightDir)
	if err != nil {
		return Stats{}, err
	}
	return Stats{Pending: len(pending), Inflight: len(inflight)}, nil
}

func (q *Queue) recordQueue(sink MetricsSink) {
	if q == nil || sink == nil {
		return
	}
	q.sampleMu.Lock()
	defer q.sampleMu.Unlock()
	active, canSplit := sink.(interface{ RecordConductorAuditQueueActivity(pending, inflight int) })
	// Observe every lease. During a burst, inventory retained files at
	// the normal poll interval and again when the active queue empties.
	q.mu.Lock()
	stats, err := q.activeLocked()
	partial := canSplit && (stats.Pending != 0 || stats.Inflight != 0) && time.Since(q.lastFullSample) < defaultTransportDelay
	if err == nil && !partial {
		stats.Dead, err = q.countDeadLocked(true)
	}
	unresolved := q.setAside != nil
	q.mu.Unlock()
	// A missing record leaves no file to count. This fact survives a
	// later success and does not depend on a complete directory sample.
	if observer, ok := sink.(interface{ SetConductorAuditQueueUnresolved(bool) }); ok {
		observer.SetConductorAuditQueueUnresolved(unresolved)
	}
	if err != nil {
		return
	}
	if partial {
		active.RecordConductorAuditQueueActivity(stats.Pending, stats.Inflight)
		return
	}
	q.lastFullSample = time.Now()
	sink.RecordConductorAuditQueue(stats)
}

// countDeadLocked avoids walking retained dead letters on every idle poll.
// It never adjusts a cached count. A changed directory time causes a new
// count, including a cleanup that overlaps one of the queue's own moves.
func (q *Queue) countDeadLocked(allowCache bool) (int, error) {
	info, err := os.Lstat(q.deadDir)
	if err != nil {
		q.deadDirInfo = nil
		return 0, fmt.Errorf("auditbatcher: stat dead-letter directory: %w", err)
	}
	if !info.IsDir() {
		q.deadDirInfo = nil
		return 0, errors.New("auditbatcher: invalid dead-letter directory")
	}
	// Recount at least once per normal heartbeat even on filesystems
	// where metadata can stay unchanged after an external cleanup.
	if prev := q.deadDirInfo; allowCache && prev != nil &&
		time.Since(q.deadCountedAt) < defaultAppliedStateHeartbeatInterval && os.SameFile(info, prev) &&
		info.ModTime().Equal(prev.ModTime()) && info.Size() == prev.Size() {
		return q.deadSample, nil
	}
	q.deadDirInfo = nil
	// A later change can share a recent timestamp. Only reuse a count
	// taken after the directory has been quiet for the settling period.
	settled := time.Since(info.ModTime()) > deadSampleSettle
	dead, err := listRecordFiles(q.deadDir)
	if err != nil {
		return 0, err
	}
	if settled {
		q.deadCountedAt = time.Now()
		q.deadSample = len(dead)
		q.deadDirInfo = info
	}
	return len(dead), nil
}

func (q *Queue) recoverInflightLocked() error {
	files, err := listRecordFiles(q.inflightDir)
	if err != nil {
		return err
	}
	for _, id := range files {
		src := filepath.Join(q.inflightDir, id)
		dst, err := uniqueRecoveryPath(q.pendingDir, id)
		if err != nil {
			return err
		}
		if err := os.Rename(src, dst); err != nil {
			return fmt.Errorf("auditbatcher: recover inflight %s: %w", id, err)
		}
	}
	if err := fsyncDir(q.inflightDir); err != nil {
		return err
	}
	return fsyncDir(q.pendingDir)
}

// Key maintenance re-encrypts records without completing interrupted
// deliveries. Only Open recovers leases for the next worker.
func (q *Queue) migrateRecordsLocked() error {
	return q.prepareRecordsLocked(false)
}

// Verify each record before using its local accounting. In encrypted
// mode migrate legacy records and records under retained rotation keys.
// Both paths hold the exclusive queue lock. Each replacement is atomic,
// so the next Open can resume after a crash.
func (q *Queue) prepareRecordsLocked(recoverDrops bool) error {
	active := q.keyring.ActiveKeyID()
	for _, dir := range []string{q.pendingDir, q.inflightDir, q.deadDir} {
		files, err := listRecordFiles(dir)
		if err != nil {
			return err
		}
		for _, id := range files {
			path := filepath.Join(dir, id)
			record, keyID, legacy, err := readRecordWithKeyring(path, q.maxPayloadBytes, q.keyring)
			// Only the read of an already quarantined file can be left
			// unfinished. Directory, key and authentication failures still
			// prevent startup, including for files in dead/.
			if q.keepDeadLetter(dir, recoverDrops, err) {
				continue
			}
			if err != nil && (errors.Is(err, errQueueKeyUnavailable) || !errors.Is(err, ErrCorruptRecord)) {
				return fmt.Errorf("auditbatcher: read queue record %s: %w", id, err)
			}
			// A crash can leave a terminal annotation in inflight/, or in
			// pending/ after an older worker recovered it. Never reissue it.
			// Visit dead/ last so moved records are also migrated.
			if dir != q.deadDir && (err != nil || (recoverDrops && record.DroppedAt != nil)) {
				deadPath, pathErr := uniqueDeadPath(q.deadDir, id)
				if pathErr != nil {
					return fmt.Errorf("auditbatcher: quarantine queue record %s: %w", id, errors.Join(err, pathErr))
				}
				if moveErr := q.moveToDeadLocked(path, deadPath); moveErr != nil {
					return fmt.Errorf("auditbatcher: quarantine queue record %s: %w", id, errors.Join(err, moveErr))
				}
				continue
			}
			// Preserve already quarantined corrupt files for inspection.
			if err != nil || q.keyring == nil || (!legacy && keyID == active) {
				continue
			}
			data, err := encryptDiskRecord(record, q.keyring)
			if err != nil {
				return fmt.Errorf("auditbatcher: encrypt queue record %s: %w", id, err)
			}
			if err := durableWrite(path, data); err != nil {
				return fmt.Errorf("auditbatcher: migrate queue record %s: %w", id, err)
			}
		}
	}
	return nil
}

func (q *Queue) verifyPlaintextOpenAllowedLocked() error {
	seen, err := q.queueEncryptionSeenLocked()
	if err != nil {
		return err
	}
	if seen {
		return errQueueEncryptionPreviouslySeen
	}
	return nil
}

func (q *Queue) markEncryptionSeenLocked() error {
	seen, err := q.queueEncryptionSeenLocked()
	if err != nil {
		return err
	}
	if seen {
		return nil
	}
	// Defense-in-depth against accidental downgrade-after-encryption, such as a
	// config or Secret regression after the queue drains empty. This is not a
	// cryptographic guarantee: a writer on the queue volume can delete the marker.
	// Encrypted v2 records remain the strong signal when any records exist.
	data, err := json.Marshal(queueState{EncryptionSeen: true})
	if err != nil {
		return fmt.Errorf("auditbatcher: marshal queue state: %w", err)
	}
	if err := durableWrite(q.queueStatePath(), append(data, '\n')); err != nil {
		return fmt.Errorf("auditbatcher: write queue state: %w", err)
	}
	return nil
}

func (q *Queue) queueEncryptionSeenLocked() (bool, error) {
	data, err := securefile.Read(q.queueStatePath(), securefile.Options{
		MaxBytes:      maxQueueStateBytes,
		RejectSymlink: true,
		OwnedState:    true,
	})
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("auditbatcher: read queue state: %w", err)
	}
	var state queueState
	if err := jsonscan.RejectNonCanonicalFields(data, &state); err != nil {
		return false, fmt.Errorf("auditbatcher: decode queue state: %w", err)
	}
	if err := json.Unmarshal(data, &state); err != nil {
		return false, fmt.Errorf("auditbatcher: decode queue state: %w", err)
	}
	return state.EncryptionSeen, nil
}

func (q *Queue) queueStatePath() string {
	return filepath.Join(q.dir, queueStateFileName)
}

// uniqueRecoveryPath finds a free filename in pendingDir for a recovered
// inflight record. The plain id is tried first; if taken, recovery suffixes
// are appended after the full original id so recovered records keep the same
// timestamp prefix and do not sort behind newer queue entries.
func uniqueRecoveryPath(pendingDir, id string) (string, error) {
	return uniqueRecoverySuffixPath(pendingDir, id)
}

// uniqueDeadPath finds a free filename in deadDir for a quarantined corrupt
// record. It preserves any existing dead-letter evidence with the same id.
func uniqueDeadPath(deadDir, id string) (string, error) {
	return uniquePrefixedPath(deadDir, id, "dead", "dead-letter")
}

func uniquePrefixedPath(dir, id, prefix, label string) (string, error) {
	candidate := filepath.Join(dir, id)
	if _, err := os.Stat(candidate); errors.Is(err, os.ErrNotExist) {
		return candidate, nil
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("auditbatcher: stat %s target: %w", label, err)
	}
	for i := 0; i < 1024; i++ {
		var name string
		if i == 0 {
			name = prefix + "-" + id
		} else {
			name = fmt.Sprintf("%s-%d-%s", prefix, i, id)
		}
		candidate = filepath.Join(dir, name)
		_, err := os.Stat(candidate)
		if errors.Is(err, os.ErrNotExist) {
			return candidate, nil
		}
		if err != nil {
			return "", fmt.Errorf("auditbatcher: stat %s target: %w", label, err)
		}
	}
	return "", fmt.Errorf("auditbatcher: too many existing %s candidates for %s", label, id)
}

func uniqueRecoverySuffixPath(dir, id string) (string, error) {
	candidate := filepath.Join(dir, id)
	if _, err := os.Stat(candidate); errors.Is(err, os.ErrNotExist) {
		return candidate, nil
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("auditbatcher: stat recovery target: %w", err)
	}
	for i := 0; i < 1024; i++ {
		var name string
		if i == 0 {
			name = id + "-recovered" + recordExt
		} else {
			name = fmt.Sprintf("%s-recovered-%d%s", id, i, recordExt)
		}
		candidate = filepath.Join(dir, name)
		_, err := os.Stat(candidate)
		if errors.Is(err, os.ErrNotExist) {
			return candidate, nil
		}
		if err != nil {
			return "", fmt.Errorf("auditbatcher: stat recovery target: %w", err)
		}
	}
	return "", fmt.Errorf("auditbatcher: too many existing recovery candidates for %s", id)
}

// sweepStaleTempsLocked removes .tmp-* files left behind by a previous
// process crash mid-durableWrite. Safe to call only at Open time, before any
// goroutine can call Enqueue and create a legitimate .tmp-* file.
func sweepStaleTempsLocked(dir string) error {
	entries, err := os.ReadDir(filepath.Clean(dir))
	if err != nil {
		return fmt.Errorf("auditbatcher: scan for stale temps in %s: %w", dir, err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasPrefix(name, ".tmp-") {
			continue
		}
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("auditbatcher: remove stale temp %s: %w", name, err)
		}
	}
	return nil
}

func (q *Queue) nextIDLocked(batchID string) (string, error) {
	random := make([]byte, 8)
	if _, err := rand.Read(random); err != nil {
		return "", fmt.Errorf("auditbatcher: random queue id: %w", err)
	}
	return fmt.Sprintf("%020d-%s-%s%s", q.now().UTC().UnixNano(), batchID, hex.EncodeToString(random), recordExt), nil
}

func validateBatch(batch Batch, maxPayloadBytes uint64) error {
	if uint64(len(batch.Payload)) > maxPayloadBytes {
		return fmt.Errorf("%w: payload=%d max=%d", conductor.ErrPayloadTooLarge, len(batch.Payload), maxPayloadBytes)
	}
	if err := batch.Envelope.Validate(); err != nil {
		return err
	}
	return batch.Envelope.ValidatePayload(batch.Payload)
}

func readRecord(path string, maxPayloadBytes uint64) (diskRecord, error) {
	record, _, _, err := readRecordWithKeyring(path, maxPayloadBytes, nil)
	return record, err
}

func (q *Queue) readRecord(path string) (diskRecord, error) {
	record, _, _, err := readRecordWithKeyring(path, q.maxPayloadBytes, q.keyring)
	return record, err
}

// An I/O or resource failure inside the secure read says nothing about
// record validity, nor does a file that vanished with its directory. As
// with a failed stat, keep the file for another read. Invalid file types,
// rejected permissions and format errors still use the quarantine path.
func recordReadError(err error) error {
	// Distinguish an OS failure here, after the initial file check. An
	// identical errno from stat or from a key lookup has a different
	// recovery path. A short list of device errors misses network volumes.
	var errno syscall.Errno
	refused := errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.ELOOP) ||
		errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.EISDIR)
	if !refused && (errors.As(err, &errno) || errors.Is(err, os.ErrNotExist)) {
		return fmt.Errorf("%w: %w", errRecordReadUnavailable, err)
	}
	return corruptRecordError(fmt.Errorf("auditbatcher: read record: %w", err))
}

// A dead letter is already out of delivery, so a failed read of one must
// not keep the follower from starting. Leave it for inspection. Key and
// authentication failures still stop startup. Key maintenance still fails
// on a record it cannot read.
func (q *Queue) keepDeadLetter(dir string, startup bool, err error) bool {
	return startup && dir == q.deadDir && errors.Is(err, errRecordReadUnavailable)
}

func readRecordWithKeyring(path string, maxPayloadBytes uint64, keyring *Keyring) (diskRecord, string, bool, error) {
	path = filepath.Clean(path)
	limit, err := recordReadLimit(maxPayloadBytes)
	if err != nil {
		return diskRecord{}, "", false, err
	}
	if keyring != nil {
		limit, err = encryptedRecordReadLimit(limit)
		if err != nil {
			return diskRecord{}, "", false, err
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		return diskRecord{}, "", false, fmt.Errorf("auditbatcher: stat record: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return diskRecord{}, "", false, corruptRecordError(fmt.Errorf("auditbatcher: record %s must not be a symlink", path))
	}
	if !info.Mode().IsRegular() {
		return diskRecord{}, "", false, corruptRecordError(fmt.Errorf("auditbatcher: record %s is not a regular file", path))
	}
	if info.Size() > limit {
		return diskRecord{}, "", false, corruptRecordError(fmt.Errorf("%w: record_bytes=%d cap=%d", conductor.ErrPayloadTooLarge, info.Size(), limit))
	}
	// OwnedState: this is Pipelock own durable audit-queue state, written by
	// durableWrite at 0600. Kubernetes fsGroup re-widens it to 0660 on every
	// mount, so a strict group-write refusal would keep a non-root follower from
	// recovering or delivering queued audit batches after restart. A refusal here
	// becomes ErrCorruptRecord and Claim moves the record to dead/, so strictness
	// costs delivery of that audit data rather than merely delaying it.
	//
	// When a keyring is configured, queue records are encrypted before
	// durableWrite under a keyring required to live outside this queue directory.
	// Group access to the widened volume can therefore expose ciphertext and
	// metadata, but not the audit payload. Plaintext compatibility mode is
	// explicit and keeps the pre-encryption v1 record format.
	data, err := securefile.Read(path, securefile.Options{
		MaxBytes:      limit,
		RejectSymlink: true,
		OwnedState:    true,
	})
	if err != nil {
		return diskRecord{}, "", false, recordReadError(err)
	}

	return decodeQueueRecord(data, maxPayloadBytes, keyring)
}

func decodeQueueRecord(data []byte, maxPayloadBytes uint64, keyring *Keyring) (diskRecord, string, bool, error) {
	record, keyID, legacy, err := decryptDiskRecord(data, keyring)
	if err != nil {
		if errors.Is(err, errQueueKeyUnavailable) || errors.Is(err, ErrRecordAuthFailed) {
			return diskRecord{}, keyID, legacy, err
		}
		return diskRecord{}, keyID, legacy, corruptRecordError(err)
	}
	if record.Version != recordVersion {
		return diskRecord{}, keyID, legacy, corruptRecordError(fmt.Errorf("auditbatcher: plaintext version=%d want=%d", record.Version, recordVersion))
	}
	if record.EnqueuedAt.IsZero() {
		return diskRecord{}, keyID, legacy, corruptRecordError(errors.New("auditbatcher: missing enqueued_at"))
	}
	batch := Batch{Envelope: record.Envelope, Payload: record.Payload}
	if err := validateBatch(batch, maxPayloadBytes); err != nil {
		return diskRecord{}, keyID, legacy, corruptRecordError(err)
	}
	return record, keyID, legacy, nil
}

// DecodeHistoryCopy authenticates one detached, encrypted record without
// opening a queue, recovering leases or altering delivery state. This proves
// storage integrity only. Callers must verify the historical signer and run.
func DecodeHistoryCopy(data []byte, ring *Keyring) (Batch, error) {
	const maxPayload = conductor.MaxAuditPayloadBytes
	plain, err := recordReadLimit(maxPayload)
	if err != nil {
		return Batch{}, err
	}
	limit, err := encryptedRecordReadLimit(plain)
	if err != nil {
		return Batch{}, err
	}
	if ring == nil || int64(len(data)) > limit {
		return Batch{}, ErrCorruptRecord
	}
	r, _, legacy, err := decodeQueueRecord(data, maxPayload, ring)
	if err != nil || legacy {
		return Batch{}, ErrCorruptRecord
	}
	return Batch{Envelope: r.Envelope, Payload: r.Payload}, nil
}

func corruptRecordError(err error) error {
	return fmt.Errorf("%w: %w", ErrCorruptRecord, err)
}

func recordReadLimit(maxPayloadBytes uint64) (int64, error) {
	if maxPayloadBytes > ((maxRecordReadBytes-maxRecordMetadataBytes)/4)*3-2 {
		return 0, fmt.Errorf("auditbatcher: max payload bytes too large: %d", maxPayloadBytes)
	}
	encodedPayloadBytes := ((maxPayloadBytes + 2) / 3) * 4
	if encodedPayloadBytes > maxRecordReadBytes-maxRecordMetadataBytes {
		return 0, fmt.Errorf("auditbatcher: max payload bytes too large: %d", maxPayloadBytes)
	}
	return uint64ToInt64(encodedPayloadBytes + maxRecordMetadataBytes)
}

func encryptedRecordReadLimit(plaintextLimit int64) (int64, error) {
	if plaintextLimit < 0 {
		return 0, fmt.Errorf("auditbatcher: encrypted record plaintext limit must not be negative: %d", plaintextLimit)
	}
	plaintextBytes := uint64(plaintextLimit)
	if plaintextBytes > maxRecordReadBytes-queueAEADOverheadBytes {
		return 0, fmt.Errorf("auditbatcher: encrypted record plaintext limit too large: %d", plaintextLimit)
	}
	ciphertextBytes := plaintextBytes + queueAEADOverheadBytes
	// encoding/json represents []byte as padded standard base64. Check before
	// multiplying so a hostile configured limit cannot wrap the calculation.
	if ciphertextBytes > ((maxRecordReadBytes-encryptedRecordMetadataBytes)/4)*3-2 {
		return 0, fmt.Errorf("auditbatcher: encrypted record ciphertext limit too large: %d", ciphertextBytes)
	}
	encodedCiphertextBytes := ((ciphertextBytes + 2) / 3) * 4
	return uint64ToInt64(encodedCiphertextBytes + encryptedRecordMetadataBytes)
}

func uint64ToInt64(value uint64) (int64, error) {
	if value > maxRecordReadBytes {
		return 0, fmt.Errorf("auditbatcher: record read limit too large: %d", value)
	}
	converted, err := strconv.ParseInt(strconv.FormatUint(value, 10), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("auditbatcher: convert record read limit: %w", err)
	}
	return converted, nil
}

func (q *Queue) annotateLocked(c *leaseChange) error {
	path := filepath.Join(q.inflightDir, c.id)
	record, err := q.readRecord(path)
	if err != nil {
		return fmt.Errorf("auditbatcher: annotate inflight %s: %w", c.id, err)
	}
	if c.at == nil {
		now := q.now().UTC()
		c.at = &now
		c.retries = record.RetryCount
		if !c.drop && c.retries < ^uint64(0) {
			c.retries++
		}
	}
	record.LastError = c.reason
	if c.drop {
		record.DroppedAt = c.at
		record.DroppedReason = c.reason
	} else {
		record.RetryCount = c.retries
		record.LastAttemptAt = c.at
	}
	data, err := marshalQueueRecord(record, q.keyring)
	if err != nil {
		return fmt.Errorf("auditbatcher: marshal annotated record %s: %w", c.id, err)
	}
	if err := q.writeRecordFile(path, data); err != nil {
		return fmt.Errorf("auditbatcher: write annotated record %s: %w", c.id, err)
	}
	return nil
}

func (q *Queue) writeRecordFile(path string, data []byte) error {
	if q.writeFile != nil {
		return q.writeFile(path, data)
	}
	return durableWrite(path, data)
}

func marshalQueueRecord(record diskRecord, keyring *Keyring) ([]byte, error) {
	if keyring == nil {
		return json.Marshal(record)
	}
	return encryptDiskRecord(record, keyring)
}

func normalizeAccountingReason(reason string) string {
	reason = strings.ToLower(strings.TrimSpace(reason))
	if reason == "" {
		return "unspecified"
	}
	var b strings.Builder
	b.Grow(len(reason))
	lastUnderscore := false
	for _, r := range reason {
		ok := r >= 'a' && r <= 'z' || r >= '0' && r <= '9'
		if ok {
			b.WriteRune(r)
			lastUnderscore = false
			continue
		}
		if (r == '_' || r == '-' || r == '.') && b.Len() > 0 {
			b.WriteRune(r)
			lastUnderscore = false
			continue
		}
		if !lastUnderscore && b.Len() > 0 {
			b.WriteByte('_')
			lastUnderscore = true
		}
	}
	normalized := strings.Trim(b.String(), "_-.")
	if normalized == "" {
		return "unspecified"
	}
	if len(normalized) > conductor.MaxDropReasonBytes {
		normalized = normalized[:conductor.MaxDropReasonBytes]
		normalized = strings.TrimRight(normalized, "_-.")
	}
	if normalized == "" {
		return "unspecified"
	}
	return normalized
}

func listRecordFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(filepath.Clean(dir))
	if err != nil {
		return nil, fmt.Errorf("auditbatcher: list %s: %w", dir, err)
	}
	files := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasSuffix(name, recordExt) {
			files = append(files, name)
		}
	}
	sort.Strings(files)
	return files, nil
}

func ensurePrivateQueueDirs(dir string) (string, string, string, string, error) {
	resolvedDir, err := ensurePrivateDir(dir)
	if err != nil {
		return "", "", "", "", err
	}
	pendingDir := filepath.Join(resolvedDir, "pending")
	inflightDir := filepath.Join(resolvedDir, "inflight")
	deadDir := filepath.Join(resolvedDir, "dead")
	for _, subdir := range []*string{&pendingDir, &inflightDir, &deadDir} {
		resolvedSubdir, err := ensurePrivateDir(*subdir)
		if err != nil {
			return "", "", "", "", err
		}
		if err := ensurePathContained(resolvedDir, resolvedSubdir); err != nil {
			return "", "", "", "", err
		}
		*subdir = resolvedSubdir
	}
	return resolvedDir, pendingDir, inflightDir, deadDir, nil
}

func ensurePrivateDir(dir string) (string, error) {
	clean := filepath.Clean(dir)
	abs, err := filepath.Abs(clean)
	if err != nil {
		return "", fmt.Errorf("auditbatcher: absolute dir %s: %w", dir, err)
	}
	if err := rejectSymlinkAncestors(abs); err != nil {
		return "", err
	}
	if err := os.MkdirAll(clean, dirMode); err != nil {
		return "", fmt.Errorf("auditbatcher: create dir %s: %w", dir, err)
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return "", fmt.Errorf("auditbatcher: stat dir %s: %w", dir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("auditbatcher: dir %s must not be a symlink", dir)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("auditbatcher: %s is not a directory", dir)
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("auditbatcher: resolve dir %s: %w", dir, err)
	}
	resolvedInfo, err := os.Lstat(resolved)
	if err != nil {
		return "", fmt.Errorf("auditbatcher: stat resolved dir %s: %w", resolved, err)
	}
	if resolvedInfo.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("auditbatcher: resolved dir %s must not be a symlink", resolved)
	}
	if !resolvedInfo.IsDir() {
		return "", fmt.Errorf("auditbatcher: resolved path %s is not a directory", resolved)
	}
	if resolvedInfo.Mode().Perm() != dirMode {
		if err := os.Chmod(resolved, dirMode); err != nil {
			return "", fmt.Errorf("auditbatcher: chmod dir %s: %w", resolved, err)
		}
	}
	return resolved, nil
}

func rejectSymlinkAncestors(abs string) error {
	dir := filepath.Dir(abs)
	parents := make([]string, 0, 8)
	for {
		parents = append(parents, dir)
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	for i := len(parents) - 1; i >= 0; i-- {
		info, err := os.Lstat(parents[i])
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			return fmt.Errorf("auditbatcher: stat dir ancestor %s: %w", parents[i], err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("auditbatcher: dir ancestor %s must not be a symlink", parents[i])
		}
		if !info.IsDir() {
			return fmt.Errorf("auditbatcher: dir ancestor %s is not a directory", parents[i])
		}
	}
	return nil
}

func ensurePathContained(root, path string) error {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return fmt.Errorf("auditbatcher: resolve queue subdir %s: %w", path, err)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("auditbatcher: queue subdir %s escapes root %s", path, root)
	}
	return nil
}

// The file is visible to readers, but a crash could still lose the rename.
var errWriteInstalled = errors.New("auditbatcher: queue file installed without directory sync")

func durableWrite(path string, data []byte) error {
	path = filepath.Clean(path)
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("auditbatcher: create temp: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("auditbatcher: write temp: %w", err)
	}
	if err := tmp.Chmod(fileMode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("auditbatcher: chmod temp: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("auditbatcher: fsync temp: %w", err)
	}
	original, err := tmp.Stat()
	if err != nil {
		_ = tmp.Close()
		return fmt.Errorf("auditbatcher: stat temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("auditbatcher: close temp: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return renameWriteError(path, original, err)
	}
	cleanup = false
	if err := fsyncDir(dir); err != nil {
		return fmt.Errorf("%w: %w", errWriteInstalled, err)
	}
	return nil
}

// A storage server can finish a rename and lose its reply. An older file
// at the same path says nothing about this write. Keep the error either way.
func renameWriteError(path string, original os.FileInfo, cause error) error {
	err := fmt.Errorf("auditbatcher: rename temp: %w", cause)
	if dst, statErr := os.Lstat(path); statErr == nil && os.SameFile(original, dst) {
		return fmt.Errorf("%w: %w", errWriteInstalled, err)
	}
	return err
}

func fsyncDir(dir string) error {
	f, err := os.Open(filepath.Clean(dir))
	if err != nil {
		return fmt.Errorf("auditbatcher: open dir for fsync %s: %w", dir, err)
	}
	defer func() { _ = f.Close() }()
	if err := f.Sync(); err != nil {
		if ignoreDirSyncError(err) {
			return nil
		}
		return fmt.Errorf("auditbatcher: fsync dir %s: %w", dir, err)
	}
	return nil
}

func validateRecordID(id string) error {
	if strings.TrimSpace(id) == "" {
		return errors.New("auditbatcher: empty queue id")
	}
	if filepath.Base(id) != id || strings.ContainsAny(id, `/\`) {
		return fmt.Errorf("auditbatcher: invalid queue id %q", id)
	}
	if !strings.HasSuffix(id, recordExt) {
		return fmt.Errorf("auditbatcher: invalid queue id extension %q", id)
	}
	return nil
}
