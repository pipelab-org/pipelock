// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package recorder

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/directorysync"
	"github.com/luckyPipewrench/pipelock/internal/escrow"
	"github.com/luckyPipewrench/pipelock/internal/evidencename"
	"github.com/luckyPipewrench/pipelock/internal/evidencewitness"
	"github.com/luckyPipewrench/pipelock/internal/jsonscan"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

var recorderCreateWritabilityProbe = os.CreateTemp

// Default values for recorder configuration.
const (
	defaultCheckpointInterval = 1000
	defaultMaxEntriesPerFile  = 10000
	checkpointType            = "checkpoint"

	// dirPermissions is the permission mode for evidence directories.
	dirPermissions = 0o750
	// filePermissions is the permission mode for evidence files.
	filePermissions = 0o600

	// escrowNameTokenBytes keeps collision retries astronomically unlikely while
	// os.O_EXCL remains the authoritative no-overwrite guard.
	escrowNameTokenBytes = 16
	// maxEscrowNameAttempts turns repeated name collisions into a recorded error
	// instead of an unbounded
	// retry loop. O_EXCL still prevents every overwrite on every attempt.
	maxEscrowNameAttempts = 16

	// Signed receipt details must never be mutated after signing. If recorder
	// DLP finds a secret in either receipt format, recording fails closed before
	// any bytes are written.
	recorderTypeReceipt         = "action_receipt"
	recorderTypeEvidenceReceipt = "evidence_receipt"

	// eventKindCheckpoint is the EventKind value stamped on checkpoint
	// entries written by the recorder. Fixed value - checkpoints are an
	// envelope concern owned by the recorder package.
	eventKindCheckpoint = "checkpoint"

	// eventKindProxyDecision is the EventKind value stamped on signed
	// decision entries written via RecordDecision. Fixed value - these are
	// signed verdict proofs and the classifier is the entry type itself.
	eventKindProxyDecision = "proxy_decision"
)

// Config configures the flight recorder.
type Config struct {
	Enabled            bool
	Dir                string
	CheckpointInterval int
	RetentionDays      int
	Redact             bool
	SignCheckpoints    bool
	WitnessKeyPath     string
	OnWitnessError     func(error)
	MaxEntriesPerFile  int
	FileMode           os.FileMode
	RawEscrow          bool
	EscrowPublicKey    string
	Metrics            MetricsSink
	// AppendLockWait bounds the wait for the directory's shared append lock. A
	// timeout loses the entry. Zero means defaultAppendLockWait.
	AppendLockWait time.Duration
}

func safeEvidenceFileMode(mode os.FileMode) bool {
	switch mode.Perm() {
	case 0o600, 0o640, 0o660:
		return mode&^os.ModePerm == 0
	default:
		return false
	}
}

// RedactFunc is the signature for DLP redaction. Matches scanner.ScanTextForDLP.
type RedactFunc func(ctx context.Context, text string) scanner.TextDLPResult

// ReceiptRedactor returns the DLP function this recorder applies to receipts,
// or nil when receipt redaction is disabled. Receipt emitters use it to
// sanitize secret-bearing fields BEFORE signing with the exact same function
// the recorder would apply AFTER signing, so the recorder's redaction pass
// becomes a no-op and signed receipts verify from the evidence file alone.
// Returning the recorder's own function (rather than re-deriving it) keeps the
// emitter and recorder in lockstep across reloads.
func (r *Recorder) ReceiptRedactor() RedactFunc {
	if r == nil || !r.cfg.Redact {
		return nil
	}
	return r.redactFn
}

// EntryObserver receives buffered entries after the writer flushes them
// to the file, and durable entries only after a successful sync. A flush
// alone does not establish durability. Recorder writes cannot depend on
// optional downstream transports.
type EntryObserver interface {
	ObserveRecorderEntry(Entry)
}

// Each session has its own observed span. The size of a checkpoint depends
// on the session name, the signer and the widths of its sequence numbers.
type checkpointSpan struct {
	storage            storageWindow
	observedBytes      int
	maxCheckpointBytes int
}

type MetricsSink interface {
	RecordFsyncError(gated bool, n int)
}

// ErrBufferedRemainder means a prior record still occupies the write buffer.
// The recorder refuses another append to preserve those bytes.
var ErrBufferedRemainder = errors.New("recorder: evidence writer buffer is not empty before record")

// ErrDurability means a durable recorder write reached the userspace flush
// stage but could not be confirmed with File.Sync.
var ErrDurability = errors.New("recorder durability confirmation failed")

type durableBatch struct {
	file           *os.File
	owner          *SessionState
	generation     uint64
	leaderAssigned bool
	syncing        bool
	done           chan struct{}
	err            error
	// inherited marks a batch failed because an earlier sync on its stream
	// failed; it was never synced and is not a new storage failure.
	inherited bool
	sequences []uint64
}

type durableReservation struct {
	batch  *durableBatch
	leader bool
}

// Recorder writes hash-chained evidence entries to JSONL files.
type Recorder struct {
	receiptScanner  *scanner.Scanner // immutable generation bound by NewWithScanner
	cfg             Config
	redactFn        RedactFunc
	contentDetector receiptcontent.Detector
	// contentCache is set only when contentDetector is a cached scanner
	// generation (NewWithScanner).
	contentCache     *receiptcontent.CachedDetector
	contentScanSlots chan struct{}
	// contentScanWait, when set by a test, runs when a receipt content scan
	// finds every slot taken and is about to wait for one.
	contentScanWait atomic.Pointer[func()]
	// contentScanHold, when set by a test, runs while a receipt content scan
	// holds its inspection slot, so a test can make scans slow.
	contentScanHold atomic.Pointer[func()]
	privKey         ed25519.PrivateKey
	escrowPub       *escrow.PublicKey
	observer        EntryObserver
	metrics         MetricsSink
	witness         *evidencewitness.Worker
	witnessSigner   string

	mu      sync.Mutex
	groupMu sync.Mutex
	// recordLockHook is a test seam for proving Record entered the ownership lock.
	recordLockHook            func()
	receiptAppendGuardForTest func(Entry) error
	groupSessions             map[string]*SessionState
	activeGroupState          *SessionState
	groupClosing              bool
	groupWrites               sync.WaitGroup
	// legacyTickets counts single-session durable tickets not yet finished.
	legacyTickets   sync.WaitGroup
	groupOrder      []string
	groupOwner      *os.File
	legacyStarted   bool
	groupFinalizing bool
	// groupFileVerifier registers flushed segments before releasing their
	// handles. The drain joins background verification under group ownership.
	// Neither callback may call back into Recorder.
	groupFileVerifier  func(session, path string, info os.FileInfo) error
	groupVerifierDrain func() error
	seq                uint64
	prevHash           string
	writer             *bufio.Writer
	file               *os.File
	runPresence        *os.File
	ceremonyLock       *os.File
	ceremonyDir        os.FileInfo
	evidenceDir        os.FileInfo
	fileEntryCount     int
	fileSeqStart       uint64
	fileGeneration     uint64
	sessionID          string
	// recoveryPredecessor survives reload staging failures until publication.
	recoveryPredecessor string

	// Checkpoint tracking
	checkpointThreshold uint64
	sinceCheckpoint     uint64
	firstSeqInSpan      uint64
	span                checkpointSpan
	checkpointByteLimit int
	closed              bool
	shutdownDone        bool
	closeOnce           sync.Once
	closeErr            error
	nop                 bool

	fileSync       func(*os.File) error
	dirSync        func(string) error
	reserveSpace   func(*os.File, int64, int64) error
	durableCond    *sync.Cond
	durableBatch   *durableBatch
	durableSyncing bool
	durablePending map[uint64]int
	// rotating is set while a size rotation inside a write waits for the old
	// file's syncs. That wait releases mu, so every path that takes a sequence
	// waits for it first (see awaitRotationLocked).
	rotating bool
	// rotationWaitHook, when set by tests, runs each time a caller starts
	// waiting for a rotation. Callers hold mu.
	rotationWaitHook func()
	// durableWaitHook, when set by tests, runs each time a caller starts
	// waiting for current-file durability syncs. Callers hold mu.
	durableWaitHook func()
	// lastFileName and lastFileSize describe the session's evidence file
	// when none is open: the file closed by the last rotation, or the file a
	// resumed session continues from. SessionWriteEnd reports them so a
	// caller can bound a read to what was written before it looked.
	lastFileName string
	lastFileSize int64
	// durableFailure is the first failed sync on the active stream. It is
	// sticky: see ErrDurabilityInherited.
	durableFailure error
	// abandonedFailures retains the durability failure of sessions abandoned by
	// RecoverTornRunSession so writers still completing maintenance for an
	// earlier run cannot lose that error after recovery resets active state.
	abandonedFailures map[string]error
	// lastDurableTicket is the most recent ticket on the active stream; the
	// next ticket finishes after it. firstUnnotifiedTicket is the oldest
	// durable ticket on the active stream that has not yet been delivered to
	// EntryObserver. Both are guarded by mu.
	lastDurableTicket     *DurableTicket
	firstUnnotifiedTicket *DurableTicket

	fsyncErrorsGated atomic.Uint64
}

// ReceiptScan binds a successful signed-receipt DLP scan to the exact JSON
// detail bytes that may be written by this recorder. Its fields are private so
// callers cannot manufacture a clean result.
type ReceiptScan struct {
	Storage  StorageRequest
	recorder *Recorder
	detail   []byte
	// outer is the mirror derived by the detail's registered producer; nil
	// for the unattested whole-detail preflight.
	outer *receiptcontent.Outer
}

// ErrOuterMismatch means an entry's unencrypted mirror fields differ from
// the ones its producer derives from the bound detail.
var ErrOuterMismatch = errors.New("recorder: entry mirror fields differ from the bound detail")

// checkBoundOuter enforces origin-or-scan for every unencrypted field of a
// bound entry. A producer-bound entry's Type, EventKind, Transport and Summary
// must equal the producer's derivation from the exact detail (that text was
// scanned in the projection), and it may carry no TraceID, which no producer
// derives. An unattested entry's mirror fields are scanned with the receipt
// detector, alone and joined. SessionID is not scanned per entry: it must
// equal a handle this recorder acquired, and acquisition validated it (see
// checkSessionContent), so a generated run suffix never reaches the detector.
func (r *Recorder) checkBoundOuter(e Entry, scan *ReceiptScan) error {
	if scan != nil && scan.outer != nil {
		o := scan.outer
		if e.Type != o.Type || e.EventKind != o.EventKind || e.Transport != o.Transport || e.Summary != o.Summary || e.TraceID != "" {
			return ErrOuterMismatch
		}
		return nil
	}
	det := r.ReceiptDetector()
	if det == nil {
		return nil
	}
	fields := []string{e.EventKind, e.Transport, e.Summary, e.TraceID}
	for _, text := range append(fields, strings.Join(fields, "")) {
		if text == "" {
			continue
		}
		result := det(context.Background(), text)
		if err := result.Err(); err != nil {
			return err
		}
		if !result.Clean {
			return &receiptcontent.RejectionError{View: receiptcontent.ViewAtom, Path: receiptcontent.OuterKey, Reason: "unattested mirror field contains sensitive data"}
		}
	}
	return nil
}

// New creates a Recorder. The redactFn is used for DLP redaction (can be nil to skip).
// privKey is used for checkpoint signing (nil = unsigned checkpoints).
// When cfg.Enabled is false, returns a no-op recorder that discards all calls.
func New(cfg Config, redactFn RedactFunc, privKey ed25519.PrivateKey) (*Recorder, error) {
	if !cfg.Enabled {
		return &Recorder{nop: true}, nil
	}
	if strings.TrimSpace(cfg.Dir) == "" {
		return &Recorder{nop: true}, nil
	}

	// Fail closed on the sign-without-a-key footgun: SignCheckpoints defaults on,
	// so a persisted recorder (Dir set) with no signing key would silently write
	// checkpoints carrying an EMPTY signature — records that VerifyCheckpoints
	// later rejects as "missing signature", and that mislead an operator who
	// believes signing is active. Refuse to construct such a recorder so the
	// signed-vs-unsigned choice is explicit. Blank Dir returned a no-op above:
	// callers that never persist (e.g. the default MCP proxy path) are
	// unaffected, and the key-load path already fails closed on a
	// set-but-unloadable key upstream, so a nil key here means no key was
	// configured at all.
	// Validate the key LENGTH, not just non-nil: ed25519.PrivateKey is a byte
	// slice, so a non-nil zero-length or truncated key would pass a bare nil
	// check and then panic (or produce an unverifiable signature) at sign time.
	if cfg.SignCheckpoints && len(privKey) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("flight recorder sign_checkpoints is enabled but no valid signing key was provided; " +
			"set flight_recorder.signing_key_path, or set flight_recorder.sign_checkpoints: false for an " +
			"unsigned hash-chained recorder")
	}

	if cfg.CheckpointInterval <= 0 {
		cfg.CheckpointInterval = defaultCheckpointInterval
	}
	if cfg.MaxEntriesPerFile <= 0 {
		cfg.MaxEntriesPerFile = defaultMaxEntriesPerFile
	}
	if cfg.FileMode == 0 {
		cfg.FileMode = filePermissions
	}
	if !safeEvidenceFileMode(cfg.FileMode) {
		return nil, fmt.Errorf("evidence file mode %04o is unsafe; use 0600, 0640, or 0660", cfg.FileMode.Perm())
	}

	if err := os.MkdirAll(filepath.Clean(cfg.Dir), dirPermissions); err != nil {
		return nil, fmt.Errorf("creating evidence directory: %w", err)
	}
	ceremonyLock, ceremonyDir, err := acquireEvidenceWriterCeremonyLock(cfg.Dir)
	if err != nil {
		return nil, err
	}
	lockTransferred := false
	defer func() {
		if !lockTransferred && ceremonyLock != nil {
			_ = releaseEvidenceWriterLock(ceremonyLock)
		}
	}()

	// Writability probe: fail closed at startup if the evidence directory
	// exists but is not writable. Without this, pipelock boots successfully
	// with a read-only recorder dir (e.g. misconfigured volume mount or
	// wrong filesystem perms) and silently drops every receipt's persistence
	// while still enforcing policy - round-3 of the pre-tag gate finding. Operators end up
	// running in a degraded, non-auditable state without a clear signal.
	probe, probeErr := recorderCreateWritabilityProbe(filepath.Clean(cfg.Dir), ".pipelock-writability-probe-*")
	if probeErr != nil {
		return nil, fmt.Errorf("evidence directory %s is not writable (receipts would not persist): %w", cfg.Dir, probeErr)
	}
	probePath := probe.Name()
	_ = probe.Close()
	_ = os.Remove(probePath)

	r := &Recorder{
		cfg:                 cfg,
		redactFn:            redactFn,
		contentDetector:     receiptcontent.Detector(redactFn),
		privKey:             privKey,
		metrics:             cfg.Metrics,
		prevHash:            GenesisHash,
		checkpointThreshold: safeUint64(cfg.CheckpointInterval, 1),
		fileSync:            func(f *os.File) error { return f.Sync() },
		dirSync:             directorysync.Sync,
		reserveSpace:        ReserveFileSpace,
		durablePending:      make(map[uint64]int),
	}
	r.durableCond = sync.NewCond(&r.mu)

	if cfg.RawEscrow {
		r.escrowPub, err = escrow.ParsePublicKey(cfg.EscrowPublicKey)
		if err != nil {
			return nil, fmt.Errorf("invalid escrow public key: %w", err)
		}
	}

	r.ceremonyLock = ceremonyLock
	r.ceremonyDir = ceremonyDir
	lockTransferred = true
	r.evidenceDir = ceremonyDir
	if r.evidenceDir == nil {
		r.evidenceDir, err = os.Stat(filepath.Clean(cfg.Dir))
		if err != nil {
			return nil, fmt.Errorf("stat evidence directory: %w", err)
		}
	}

	if cfg.SignCheckpoints && cfg.WitnessKeyPath != "" {
		r.witnessSigner = evidencewitness.Digest(privKey.Public().(ed25519.PublicKey))
		r.witness = evidencewitness.Start(cfg.Dir, cfg.WitnessKeyPath, cfg.OnWitnessError)
	}
	return r, nil
}

// SetContentScanWaitForTest installs fn to run whenever a receipt content
// scan finds every inspection slot taken and is about to wait. Passing nil
// removes it. Like SetSyncForTest it is exported for tests in other packages;
// it is not wired to config or agent input.
func (r *Recorder) SetContentScanWaitForTest(fn func()) {
	if r == nil {
		return
	}
	if fn == nil {
		r.contentScanWait.Store(nil)
		return
	}
	r.contentScanWait.Store(&fn)
}

// SetContentScanHoldForTest installs fn to run while a receipt content scan
// holds its inspection slot, before it inspects anything. A blocking fn makes
// the scan arbitrarily slow without touching the detector. Passing nil removes
// it. It is exported for tests in other packages and is not wired to config
// or agent input.
func (r *Recorder) SetContentScanHoldForTest(fn func()) {
	if r == nil {
		return
	}
	if fn == nil {
		r.contentScanHold.Store(nil)
		return
	}
	r.contentScanHold.Store(&fn)
}

// SetSyncForTest replaces the File.Sync implementation used by RecordDurable.
// Passing nil restores the production implementation. This hook is exported
// because receipt package tests need to inject recorder durability failures
// across the internal package boundary; it is not wired to config or agent
// input, and production recorders default to real File.Sync.
func (r *Recorder) SetSyncForTest(syncFn func(*os.File) error) {
	if r == nil || r.nop {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if syncFn == nil {
		r.fileSync = func(f *os.File) error { return f.Sync() }
		return
	}
	r.fileSync = syncFn
}

// SetReserveForTest replaces physical allocation, like SetSyncForTest.
func (r *Recorder) SetReserveForTest(reserve func(*os.File, int64, int64) error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reserveSpace = reserve
}

// SetReceiptAppendGuardForTest injects a failure before a signed receipt
// consumes a chain position. The guard runs under the recorder lock.
func (r *Recorder) SetReceiptAppendGuardForTest(guard func(Entry) error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.receiptAppendGuardForTest = guard
}

// FsyncErrorsGated returns the cumulative count of failed durable sync batches.
// It counts File.Sync failures, not the number of callers blocked by one batch.
// Nil and no-op recorders report zero.
func (r *Recorder) FsyncErrorsGated() uint64 {
	if r == nil || r.nop {
		return 0
	}
	return r.fsyncErrorsGated.Load()
}

// DefaultSessionBase is the one source for the historical recorder session
// name every production writer used before run sessions existed. It is now
// the BASE from which a process mints its own run session (see
// NewRunSessionID), the legacy session an older binary may have written, and
// the default --session a verifier resolves to every run chain of the base.
const DefaultSessionBase = "proxy"

// SessionID returns the session this recorder is bound to, or "" when it has
// not been bound yet (or is nil / no-op).
func (r *Recorder) SessionID() string {
	if r == nil || r.nop {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sessionID
}

// Dir returns the recorder evidence directory. Empty for nil or no-op recorders.
func (r *Recorder) Dir() string {
	if r == nil || r.nop {
		return ""
	}
	return r.cfg.Dir
}

// SigningKeyHex identifies the key used for this recorder's checkpoints.
// A group opener must match it to the opening-manifest signer.
func (r *Recorder) SigningKeyHex() string {
	if r == nil || len(r.privKey) != ed25519.PrivateKeySize {
		return ""
	}
	return hex.EncodeToString(r.privKey.Public().(ed25519.PublicKey))
}

// SetObserver installs an optional post-write observer for newly recorded
// entries. It is intended for durable audit fan-out that must see the same
// recorder v2 entries written locally.
func (r *Recorder) SetObserver(observer EntryObserver) {
	if r == nil || r.nop {
		return
	}
	// A bounded sink needs complete signed spans. Only the recorder can
	// move the checkpoint before an entry takes its place on the chain.
	var limit int
	if bounded, ok := observer.(interface{ CheckpointByteLimit() int }); ok {
		limit = bounded.CheckpointByteLimit()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.observer = observer
	r.checkpointByteLimit = limit
}

// Record writes an entry to the chain. Thread-safe. The caller provides the
// SessionID, Type, Transport, Summary, and Detail. Sequence, Timestamp,
// PrevHash, Hash, and Version are set by the recorder.
func (r *Recorder) Record(e Entry) error {
	return r.record(e, nil, nil)
}

// RecordWithReceiptScan writes a receipt after checking that its detail is
// byte-identical to a successful preflight scan. A missing scan is performed
// before taking the recorder lock.
func (r *Recorder) RecordWithReceiptScan(e Entry, scan *ReceiptScan) error {
	return r.record(e, scan, nil)
}

// RecordWithReceiptScanPreAdvance invokes advance only after the exact
// serialized recorder line has passed its deterministic size check. The
// callback runs under the recorder lock immediately before the write attempt.
func (r *Recorder) RecordWithReceiptScanPreAdvance(e Entry, scan *ReceiptScan, advance func()) error {
	return r.record(e, scan, advance)
}

func (r *Recorder) record(e Entry, scan *ReceiptScan, advance func()) error {
	if r.nop {
		if scan != nil && scan.Storage.required {
			return ErrReservation
		}
		if advance != nil {
			advance()
		}
		return nil
	}
	var err error
	scan, err = r.prepareReceiptScan(e, scan)
	if err != nil {
		return err
	}
	r.groupMu.Lock()
	if r.recordLockHook != nil {
		r.recordLockHook()
	}
	if r.groupSessions == nil {
		r.legacyStarted = true
		r.groupMu.Unlock()
		return r.recordPrepared(e, scan, advance, true)
	}
	state := r.groupSessions[e.SessionID]
	r.groupMu.Unlock()
	if state == nil {
		return errors.New("recorder: entry session is not an acquired group member")
	}
	state.writeMu.Lock()
	defer state.writeMu.Unlock()
	r.groupMu.Lock()
	defer r.groupMu.Unlock()
	if r.groupClosing {
		return errors.New("recorder: receipt group is closing")
	}
	// Closing must also drain buffered writers waiting on a prior sync.
	r.groupWrites.Add(1)
	defer r.groupWrites.Done()
	return r.withGroupSessionLocked(e.SessionID, func() error { return r.recordPrepared(e, scan, advance, false) })
}

func (r *Recorder) recordPrepared(e Entry, scan *ReceiptScan, advance func(), legacy bool) error {
	r.mu.Lock()
	if legacy {
		if r.closed {
			r.mu.Unlock()
			return errors.New("recorder is closed")
		}
		// Close sets r.closed under r.mu before waiting on legacyTickets, so
		// registering here guarantees Close drains this write through the end
		// of post-record maintenance before tearing down files and locks.
		// Registered before defer r.mu.Unlock() so LIFO unlocks r.mu first.
		r.legacyTickets.Add(1)
		defer r.legacyTickets.Done()
	}
	defer r.mu.Unlock()

	written, err := r.prepareAndWriteEntryWithScanAndAdvanceLocked(e, true, scan, advance)
	if err != nil {
		return err
	}

	// Advance chain state AFTER successful write. If ensureFile or
	// writeEntry fails, the next entry must re-link to the same prevHash
	// so the chain stays consistent with what reached disk.
	r.prevHash = written.Hash
	r.seq++

	r.sinceCheckpoint++
	r.fileEntryCount++
	if err := r.runPostRecordMaintenanceLocked(written.SessionID); err != nil {
		return err
	}

	return nil
}

// RecordDurable writes an entry and returns success only after File.Sync has
// confirmed the file generation that contains the entry.
func (r *Recorder) RecordDurable(e Entry) error {
	return r.recordDurable(e, nil, nil)
}

// RecordDurableWithReceiptScan is the durable counterpart of
// RecordWithReceiptScan. It preserves the normal batching and sync path.
func (r *Recorder) RecordDurableWithReceiptScan(e Entry, scan *ReceiptScan) error {
	return r.recordDurable(e, scan, nil)
}

// RecordDurableWithReceiptScanPreAdvance is the durable pre-advance path.
func (r *Recorder) RecordDurableWithReceiptScanPreAdvance(e Entry, scan *ReceiptScan, advance func()) error {
	return r.recordDurable(e, scan, advance)
}

func (r *Recorder) recordDurable(e Entry, scan *ReceiptScan, advance func()) error {
	ticket, err := r.AppendDurableWithReceiptScanPreAdvance(e, scan, advance)
	if err != nil {
		return err
	}
	return ticket.Wait()
}

type durableWrite struct {
	written     Entry
	generation  uint64
	reservation durableReservation
}

// prepareDurableWriteLocked appends e and reserves its sync. The first
// reservation of a batch starts that batch's sync at once, so storage confirms
// and retires the batch whether or not any caller is waiting yet. Callers hold
// r.mu.
func (r *Recorder) prepareDurableWriteLocked(e Entry, scan *ReceiptScan, advance func()) (durableWrite, error) {
	written, err := r.prepareAndWriteEntryWithScanAndAdvanceLocked(e, false, scan, advance)
	if err != nil {
		return durableWrite{}, err
	}

	r.prevHash = written.Hash
	r.seq++
	r.sinceCheckpoint++
	r.fileEntryCount++

	generation := r.fileGeneration
	reservation := r.enqueueDurabilityLocked(generation, written.Sequence)
	if reservation.leader {
		go r.runDurabilitySync(reservation.batch)
	}
	return durableWrite{written: written, generation: generation, reservation: reservation}, nil
}

func (r *Recorder) confirmDurableWrite(pending durableWrite) error {
	return r.waitDurability(pending.reservation.batch, pending.generation, pending.written.Sequence)
}

func (r *Recorder) finishDurableWrite(ticket *DurableTicket, err error) error {
	written := ticket.pending.written
	r.mu.Lock()
	r.notifyDurableTicketLocked(ticket)
	// Only run maintenance after a successful sync if this append reached
	// a threshold, the session still owns the stream and the work is due.
	// A later batch failure must not fail a confirmed below-threshold
	// ticket or suppress its observer notification.
	if err == nil && ticket.maintenanceDue && (written.SessionID == "" || r.sessionID == written.SessionID) &&
		(r.sinceCheckpoint >= r.checkpointThreshold || r.fileEntryCount >= r.cfg.MaxEntriesPerFile) {
		err = r.runPostRecordMaintenanceLocked(written.SessionID)
	}
	if r.lastDurableTicket == ticket {
		r.lastDurableTicket = nil
	}
	r.mu.Unlock()
	return err
}

func (r *Recorder) notifyDurableTicketLocked(ticket *DurableTicket) {
	if ticket.notified {
		return
	}
	ticket.notified = true
	if r.firstUnnotifiedTicket == ticket {
		r.firstUnnotifiedTicket = ticket.next
	}
	ticket.next = nil
	// Only a settled ticket reaches here. A failed sync withholds the
	// durable entry, but the buffered writes that followed it still need
	// to be accounted for. A failed stream cannot sign a checkpoint.
	if ticket.pending.reservation.batch.err == nil {
		r.notifyObserver(ticket.pending.written)
	}
	for _, entry := range ticket.following {
		r.notifyObserver(entry)
	}
	ticket.following = nil
	if ticket.pending.reservation.batch.err != nil {
		// No checkpoint can follow this sync failure. Retire buffered
		// entries in order, including any behind later inherited failures.
		r.notifyAbandonedSpan(ticket.pending.written.SessionID)
	}
}

func (r *Recorder) flushSettledTicketsLocked() {
	for r.firstUnnotifiedTicket != nil {
		ticket := r.firstUnnotifiedTicket
		if r.durablePending[ticket.pending.generation] > 0 {
			break
		}
		r.notifyDurableTicketLocked(ticket)
	}
}

// RecordDecision writes a signed decision record through the standard entry
// path so hash-chaining, redaction, and optional raw escrow semantics stay
// consistent with all other recorder evidence.
func (r *Recorder) RecordDecision(dr DecisionRecord) error {
	dr = dr.Normalize()
	if dr.Signature == "" {
		if len(r.privKey) != ed25519.PrivateKeySize {
			return errors.New("decision record requires signature or recorder private key")
		}
		signed, err := dr.Sign(r.privKey)
		if err != nil {
			return fmt.Errorf("sign decision record: %w", err)
		}
		dr = signed
	} else {
		if err := dr.Validate(); err != nil {
			return fmt.Errorf("invalid decision record: %w", err)
		}
		// Verify pre-signed records cryptographically, not just structurally.
		// Reject if no verification key is available - accepting unverified
		// signatures into the evidence chain would undermine audit integrity.
		if len(r.privKey) != ed25519.PrivateKeySize {
			return errors.New("pre-signed decision record rejected: no verification key available")
		}
		pubKey := r.privKey.Public().(ed25519.PublicKey)
		if err := dr.Verify(pubKey); err != nil {
			return fmt.Errorf("pre-signed decision record failed verification: %w", err)
		}
	}

	// Store decision detail as generic JSON map so hash computation remains
	// stable after ReadEntries unmarshals Detail into interface{}.
	data, err := json.Marshal(dr)
	if err != nil {
		return fmt.Errorf("marshal decision record: %w", err)
	}
	var detail map[string]any
	if err := json.Unmarshal(data, &detail); err != nil {
		return fmt.Errorf("unmarshal decision record detail: %w", err)
	}
	canonical, err := json.Marshal(detail)
	if err != nil {
		return fmt.Errorf("marshal decision record detail: %w", err)
	}
	outer, err := decisionRecordOuter(canonical)
	if err != nil {
		return err
	}
	// A signed record is validate-or-fail: redacting it after signing would
	// store an unverifiable wrapper while reporting success.
	scan, err := r.BindLifecycleContent(decisionRecordProducer, canonical)
	if err != nil {
		return fmt.Errorf("decision record: %w", err)
	}
	return r.record(Entry{
		SessionID: dr.SessionID,
		Type:      outer.Type,
		EventKind: outer.EventKind,
		Transport: outer.Transport,
		Summary:   outer.Summary,
		Detail:    detail,
	}, scan, nil)
}

// BindLifecycleContent validates a lifecycle or signed detail through the
// content boundary and binds the result to its exact bytes. Any finding is a
// typed rejection: lifecycle evidence is never redacted.
func (r *Recorder) BindLifecycleContent(p *receiptcontent.Producer, detail []byte) (*ReceiptScan, error) {
	if r.nop {
		return nil, nil
	}
	rep, cs, err := r.ScanReceiptContent(context.Background(), p, detail)
	if err == nil && cs == nil {
		err = rep.Err()
	}
	if err != nil {
		return nil, err
	}
	scan, err := r.BindReceiptContent(cs, p, detail)
	if err != nil {
		return nil, err
	}
	return &scan, nil
}

// prepareAndWriteEntryLocked validates, stamps, redacts, hashes, opens the
// target file, and writes one JSONL entry. The recorder mutex must be held.
func (r *Recorder) prepareAndWriteEntryLocked(e Entry, notify bool) (Entry, error) {
	return r.prepareAndWriteEntryWithScanLocked(e, notify, nil)
}

func (r *Recorder) prepareAndWriteEntryWithScanLocked(e Entry, notify bool, scan *ReceiptScan) (Entry, error) {
	return r.prepareAndWriteEntryWithScanAndAdvanceLocked(e, notify, scan, nil)
}

func (r *Recorder) prepareAndWriteEntryWithScanAndAdvanceLocked(e Entry, notify bool, scan *ReceiptScan, advance func()) (Entry, error) {
	r.awaitRotationLocked()
	if r.closed {
		return Entry{}, fmt.Errorf("recorder is closed")
	}
	// Every write path, durable or not, refuses a stream whose sync failed:
	// an entry chained onto an unconfirmed prefix could later be covered by
	// a signed checkpoint.
	if r.durableFailure != nil {
		return Entry{}, fmt.Errorf("%w: %w", ErrDurabilityInherited, r.durableFailure)
	}

	// Session ID validation: require non-empty, reject path separators
	// (defense against path traversal in filenames), and reject mismatches.
	if e.SessionID == "" {
		return Entry{}, errors.New("recorder: session_id required")
	}
	if strings.ContainsAny(e.SessionID, `/\`) {
		return Entry{}, fmt.Errorf("recorder: session_id contains path separator")
	}
	if !utf8.ValidString(e.SessionID) {
		// The session ID names the evidence file and is stored in each entry
		// as JSON, which cannot hold invalid UTF-8 byte for byte.
		return Entry{}, fmt.Errorf("recorder: session_id is not valid UTF-8")
	}
	if r.sessionID == "" {
		// An implicit first-write binding is an acquisition: the handle is
		// validated once here, and every later entry must equal it.
		if err := r.checkSessionContent(e.SessionID); err != nil {
			return Entry{}, fmt.Errorf("recorder: session_id: %w", err)
		}
		if err := r.resumeSessionLocked(e.SessionID); err != nil {
			if advance != nil {
				advance()
			}
			return Entry{}, fmt.Errorf("recorder: resume chain state: %w", err)
		}
	}
	if e.SessionID != r.sessionID {
		// The caller's value was never validated, so it is not echoed.
		return Entry{}, fmt.Errorf("recorder: session_id mismatch (expected %q)", r.sessionID)
	}

	e.Version = CurrentWriteEntryVersion
	// RawDetail is parser provenance for an entry read from disk. A caller must
	// never be able to smuggle stale or unredacted provenance bytes into a new
	// write: escrow, redaction, and hashing below all derive from Detail.
	e.RawDetail = nil
	// RawRef names an escrow sidecar and is written below only by this
	// recorder. A caller value would be unscanned, unencrypted metadata.
	e.RawRef = ""
	// Namespace fields are authenticated only by the v3 projection. Strip any
	// caller-supplied values while this binary emits v2 so unhashed metadata
	// cannot leak into the evidence file or an enterprise audit envelope.
	e.ChainKind = ""
	e.WriterInstanceID = ""
	sanitizeEntryText(&e)
	e.Sequence = r.seq
	e.Timestamp = time.Now().UTC()
	e.PrevHash = r.prevHash
	if isBoundEntryType(e.Type) {
		if err := r.checkBoundOuter(e, scan); err != nil {
			return Entry{}, err
		}
		var err error
		e.Detail, err = r.checkedReceiptDetail(e.Detail, scan)
		if err != nil {
			return Entry{}, err
		}
	}

	// Capture the original before redaction. The encrypted sidecar's name
	// includes the final sequence, which can change at a checkpoint.
	var rawJSON []byte
	if r.cfg.RawEscrow && r.escrowPub != nil {
		var err error
		rawJSON, err = json.Marshal(e.Detail)
		if err != nil {
			return Entry{}, fmt.Errorf("marshal raw escrow: %w", err)
		}
	}

	// DLP redaction: receipt emitters sanitize target/pattern before signing
	// when recorder redaction is enabled, so receipt redaction is normally a
	// no-op and on-disk receipts still verify. This pass remains fail-closed
	// for malformed or legacy receipt details that still contain DLP hits.
	// Raw escrow preserves the exact detail passed to the recorder for
	// forensic replay.
	if r.cfg.Redact && r.redactFn != nil {
		if !isBoundEntryType(e.Type) {
			e.Detail = r.redactDetail(e.Detail)
		}
	}

	var req StorageRequest
	if scan != nil {
		req = scan.Storage
		req.key.family = e.Type
	}
	var data []byte
	var err error
	if r.checkpointByteLimit > 0 && r.span.observedBytes > 0 {
		if rawJSON != nil {
			// Size the reference with a token of the same JSON width.
			e.RawRef = r.escrowName(strings.Repeat("0", hex.EncodedLen(escrowNameTokenBytes)))
		}
		// A required admission or heartbeat has not attempted its own write.
		// A failed checkpoint refuses it without consuming a receipt position.
		// Already owed results and ordinary records still leave a visible gap
		// on real storage errors, while non-outcome reservation refusals do not.
		onFailure := advance
		if req.advancesAfterReservation() {
			onFailure = nil
		}
		data, err = r.fitCheckpointSpanLocked(&e, onFailure, !req.outcome)
		if err != nil {
			return Entry{}, err
		}
	}
	if rawJSON != nil {
		// A split may have changed the sequence. Size the final name before
		// admission, but create no sidecar until storage is reserved.
		if r.span.storage.needsReservation(req) {
			e.RawRef = r.escrowName(strings.Repeat("0", hex.EncodedLen(escrowNameTokenBytes)))
		} else {
			if err := r.attachEscrow(&e, rawJSON); err != nil {
				if advance != nil {
					advance()
				}
				return Entry{}, err
			}
			rawJSON = nil
		}
		data = nil
	}
	if data == nil {
		e.Hash = ComputeHash(e)
		data, err = marshalBoundedEntry(e)
		if err != nil {
			return Entry{}, fmt.Errorf("writing entry: %w", err)
		}
	}
	if advance != nil && r.receiptAppendGuardForTest != nil {
		if err := r.receiptAppendGuardForTest(e); err != nil {
			return Entry{}, err
		}
	}
	if err := r.writeEncodedEntryLocked(data, &e, notify, advance, req, rawJSON); err != nil {
		return Entry{}, fmt.Errorf("writing entry: %w", err)
	}
	if r.checkpointByteLimit > 0 {
		r.span.observedBytes += len(data) + 1
	}
	return e, nil
}

// PreflightSignedReceiptDetail scans the serialized detail before an emitter
// advances its receipt chain. The returned opaque scan is checked at the write
// boundary so a changed detail cannot bypass DLP or invalidate its signature.
func (r *Recorder) PreflightSignedReceiptDetail(detail any) (ReceiptScan, error) {
	if r == nil {
		return ReceiptScan{}, nil
	}
	raw, err := json.Marshal(detail)
	if err != nil {
		return ReceiptScan{}, fmt.Errorf("scan signed receipt detail before recording: marshal detail: %w", err)
	}
	if r.cfg.Redact && r.redactFn != nil {
		result := r.redactFn(context.Background(), string(raw))
		if err := result.Err(); err != nil {
			return ReceiptScan{}, fmt.Errorf("scan signed receipt detail before recording: %w", err)
		}
		if !result.Clean {
			return ReceiptScan{}, errors.New("signed receipt detail contains sensitive data; refusing to record unverifiable redaction")
		}
	}
	return ReceiptScan{recorder: r, detail: raw}, nil
}

// ValidateSignedReceiptDetail checks whether a signed receipt can be persisted
// without post-signature redaction. Callers that will record should retain the
// PreflightSignedReceiptDetail result instead of scanning twice.
func (r *Recorder) ValidateSignedReceiptDetail(detail any) error {
	if r == nil || !r.cfg.Redact || r.redactFn == nil {
		return nil
	}
	_, err := r.PreflightSignedReceiptDetail(detail)
	return err
}

func (r *Recorder) prepareReceiptScan(e Entry, scan *ReceiptScan) (*ReceiptScan, error) {
	if !isBoundEntryType(e.Type) || e.Type == GroupGateEntryType {
		return nil, nil
	}
	if !r.cfg.Redact || r.redactFn == nil || scan != nil {
		return scan, nil
	}
	prepared, err := r.PreflightSignedReceiptDetail(e.Detail)
	if err != nil {
		return nil, err
	}
	return &prepared, nil
}

func (r *Recorder) checkedReceiptDetail(detail any, scan *ReceiptScan) (any, error) {
	if !r.cfg.Redact || r.redactFn == nil {
		return detail, nil
	}
	if scan == nil {
		// Internal recorder paths without a preflight still retain the
		// fail-closed boundary scan.
		prepared, err := r.PreflightSignedReceiptDetail(detail)
		if err != nil {
			return nil, err
		}
		scan = &prepared
	}
	if scan.recorder != r || scan.detail == nil {
		return nil, errors.New("signed receipt detail scan attestation is invalid")
	}
	raw, err := json.Marshal(detail)
	if err != nil {
		return nil, fmt.Errorf("marshal signed receipt detail at write boundary: %w", err)
	}
	if !bytes.Equal(raw, scan.detail) {
		return nil, errors.New("signed receipt detail changed after DLP scan")
	}
	// The boundary marshal is a fresh copy of the scanned bytes. Use it for
	// the chain hash and JSONL write so callers (including entry observers)
	// cannot mutate the private attestation for a later record attempt.
	return json.RawMessage(raw), nil
}

// checkMaintenanceSessionLocked reports whether sessionID still owns the active
// stream and is free of durability failures or terminal shutdown. Callers hold
// mu. A false return means the caller must stop maintenance and return err.
func (r *Recorder) checkMaintenanceSessionLocked(sessionID string) (bool, error) {
	if r.shutdownDone {
		return false, errors.New("recorder is closed")
	}
	if sessionID != "" && r.sessionID != sessionID {
		if prevErr := r.abandonedFailures[sessionID]; prevErr != nil {
			return false, fmt.Errorf("maintenance refused: %w: %w", ErrDurabilityInherited, prevErr)
		}
		return false, nil
	}
	if r.durableFailure != nil {
		return false, fmt.Errorf("maintenance refused: %w: %w", ErrDurabilityInherited, r.durableFailure)
	}
	return true, nil
}

// runPostRecordMaintenanceLocked applies checkpoint and rotation thresholds
// after an entry has already advanced the chain state. The recorder mutex must
// be held. Below-threshold calls on a healthy stream return immediately without
// blocking behind unrelated pending writes; any already-latched failure or
// post-wait failure on sessionID fails closed with ErrDurabilityInherited.
func (r *Recorder) runPostRecordMaintenanceLocked(sessionID string) error {
	owned, err := r.checkMaintenanceSessionLocked(sessionID)
	if !owned || err != nil {
		return err
	}
	if r.sinceCheckpoint < r.checkpointThreshold && r.fileEntryCount < r.cfg.MaxEntriesPerFile {
		return nil
	}
	// Cond.Wait releases r.mu. Another writer can complete the checkpoint or
	// rotation, or recovery can switch sessions while this caller waits, so
	// wait until rotation settles for sessionID and re-check ownership and
	// failure before reading counters.
	r.awaitMaintenanceReadyLocked(sessionID)
	owned, err = r.checkMaintenanceSessionLocked(sessionID)
	if !owned || err != nil {
		return err
	}
	if r.sinceCheckpoint >= r.checkpointThreshold {
		if err := r.checkpointLocked(); err != nil {
			return fmt.Errorf("writing checkpoint: %w", err)
		}
	}
	if r.fileEntryCount >= r.cfg.MaxEntriesPerFile {
		if err := r.rotateFile(); err != nil {
			return fmt.Errorf("rotating file: %w", err)
		}
	}
	return nil
}

func (r *Recorder) enqueueDurabilityLocked(generation, seq uint64) durableReservation {
	batch := r.durableBatch
	if batch == nil || batch.syncing || batch.generation != generation {
		batch = &durableBatch{
			file:       r.file,
			owner:      r.activeGroupState,
			generation: generation,
			done:       make(chan struct{}),
		}
		r.durableBatch = batch
	}
	// A caller joins a batch only after writeEntry has flushed its JSONL bytes
	// under r.mu. The leader also marks batch.syncing under r.mu before
	// File.Sync, so a follower in this batch necessarily wrote before the
	// leader could start syncing; once syncing is true, later entries must use
	// a new batch.
	batch.sequences = append(batch.sequences, seq)
	r.durablePending[generation]++
	if !batch.leaderAssigned {
		batch.leaderAssigned = true
		return durableReservation{batch: batch, leader: true}
	}
	return durableReservation{batch: batch}
}

func (r *Recorder) runDurabilitySync(batch *durableBatch) {
	var err error
	syncStarted := false
	defer func() {
		if recovered := recover(); recovered != nil {
			if recoveredErr, ok := recovered.(error); ok {
				err = fmt.Errorf("panic during recorder durability sync: %w", recoveredErr)
			} else {
				err = fmt.Errorf("panic during recorder durability sync: %v", recovered)
			}
		}

		r.mu.Lock()
		batch.err = err
		if err != nil && !batch.inherited {
			r.fsyncErrorsGated.Add(1)
			if r.metrics != nil {
				r.metrics.RecordFsyncError(true, len(batch.sequences))
			}
			r.setDurableFailureLocked(batch.owner, err)
		}
		if syncStarted {
			r.setDurableSyncingLocked(batch.owner, false)
		}
		if batch.owner != nil {
			if batch.owner.durableBatch == batch {
				batch.owner.durableBatch = nil
				if r.activeGroupState == batch.owner {
					r.durableBatch = nil
				}
			}
		} else if r.durableBatch == batch {
			r.durableBatch = nil
		}
		// The batch is settled for every entry in it, so its pending count is
		// retired here rather than as each caller waits: maintenance and
		// close must not depend on callers having started to wait.
		pending := r.durablePending
		if batch.owner != nil && r.activeGroupState != batch.owner {
			pending = batch.owner.durablePending
		}
		pending[batch.generation] -= len(batch.sequences)
		if pending[batch.generation] <= 0 {
			delete(pending, batch.generation)
		}
		close(batch.done)
		r.durableCond.Broadcast()
		r.mu.Unlock()
	}()

	r.mu.Lock()
	for r.durableSyncingForLocked(batch.owner) {
		r.durableCond.Wait()
	}
	batch.syncing = true
	// Keep syncStarted adjacent to durableSyncing. There must be no panicking
	// operation between these two assignments, or panic recovery could leave
	// later durable syncs waiting forever on durableSyncing.
	r.setDurableSyncingLocked(batch.owner, true)
	syncStarted = true
	if failure := r.durableFailureForLocked(batch.owner); failure != nil {
		// Do not sync: a success here would not mean the earlier, failed
		// pages of this chain reached storage.
		batch.inherited = true
		err = failure
		r.mu.Unlock()
		return
	}
	r.mu.Unlock()

	err = r.fileSync(batch.file)
}

func (r *Recorder) durableFailureForLocked(owner *SessionState) error {
	if owner != nil && r.activeGroupState != owner {
		return owner.durableFailure
	}
	return r.durableFailure
}

// setDurableFailureLocked records the stream's first sync failure. It never
// replaces an earlier one.
func (r *Recorder) setDurableFailureLocked(owner *SessionState, err error) {
	if owner != nil && r.activeGroupState != owner {
		if owner.durableFailure == nil {
			owner.durableFailure = err
		}
		return
	}
	if r.durableFailure == nil {
		r.durableFailure = err
	}
	if owner != nil {
		owner.durableFailure = r.durableFailure
	}
}

func (r *Recorder) waitDurability(batch *durableBatch, generation, seq uint64) error {
	<-batch.done

	if batch.err != nil {
		if batch.inherited {
			return fmt.Errorf("%w: file generation %d seq %d: %w", ErrDurabilityInherited, generation, seq, batch.err)
		}
		return fmt.Errorf("%w: file generation %d seq %d: %w", ErrDurability, generation, seq, batch.err)
	}
	return nil
}

func (r *Recorder) durableSyncingForLocked(owner *SessionState) bool {
	if owner != nil {
		return owner.durableSyncing
	}
	return r.durableSyncing
}

func (r *Recorder) setDurableSyncingLocked(owner *SessionState, syncing bool) {
	if owner != nil {
		owner.durableSyncing = syncing
		if r.activeGroupState != owner {
			return
		}
	}
	r.durableSyncing = syncing
}

// Close flushes and closes the recorder, writing a final checkpoint.
// Concurrent and subsequent calls wait for and return the original close result.
func (r *Recorder) Close() error {
	if r.nop {
		return nil
	}

	// A durability wait releases r.mu, so closed alone cannot tell another
	// caller that shutdown has finished. Once covers the whole operation,
	// including cleanup, without preventing durable writes from completing.
	r.closeOnce.Do(func() {
		r.groupMu.Lock()
		if r.groupSessions != nil {
			r.groupClosing = true
			r.groupMu.Unlock()
			r.groupWrites.Wait()
			// Drain group statements before releasing the writer ceremony.
			r.witness.Close()
			r.groupMu.Lock()
			defer r.groupMu.Unlock()
			r.closeErr = r.closeGroup()
		} else {
			r.legacyStarted = true
			r.groupMu.Unlock()
			// Refuse new appends first, then let outstanding tickets finish
			// (checkpoint, rotation, observer) before the stream is sealed.
			// Draining before refusing could wait forever under load.
			r.mu.Lock()
			r.closed = true
			r.mu.Unlock()
			r.legacyTickets.Wait()
			r.closeErr = r.close()
		}
	})
	return r.closeErr
}

// SubmitGroupWitness queues a statement after the receipt group writer has
// durably published the signed close or recovery transition.
func (r *Recorder) SubmitGroupWitness(groupID, manifestSHA, state string) {
	if r == nil || r.witness == nil {
		return
	}
	r.witness.Submit(evidencewitness.Head{
		Format: evidencewitness.Group, Chain: groupID, Record: "sha256:" + manifestSHA,
		Signer: r.witnessSigner, State: state,
	})
}

func (r *Recorder) close() (retErr error) {
	r.mu.Lock()

	r.closed = true
	defer func() {
		r.span.storage.trim(0)
		r.shutdownDone = true
		if r.durableCond != nil {
			r.durableCond.Broadcast()
		}
		// A new owner may publish later checkpoints under this session name.
		// Drain before releasing its presence lock, outside the recorder mutex.
		if r.witness != nil {
			r.mu.Unlock()
			r.witness.Close()
			r.mu.Lock()
		}
		defer r.mu.Unlock()
		if r.runPresence != nil {
			retErr = errors.Join(retErr, unlockEvidenceFile(r.runPresence), r.runPresence.Close())
			r.runPresence = nil
		}
		retErr = errors.Join(retErr, r.releaseEvidenceWriterCeremonyLock())
	}()

	if r.durableFailure != nil {
		// A signed checkpoint would attest entries whose sync failed. Close
		// the file without one and report why the run is incomplete.
		return errors.Join(fmt.Errorf("final checkpoint refused: %w: %w", ErrDurabilityInherited, r.durableFailure), r.closeFile())
	}
	if r.sinceCheckpoint > 0 {
		r.waitDurableForCurrentFileLocked()
		// A pending durable caller can finish the checkpoint while Cond.Wait
		// releases r.mu. Do not append an empty checkpoint at shutdown.
		if r.sinceCheckpoint > 0 {
			if err := r.checkpointLocked(); err != nil {
				// Release the file even if checkpointing failed, preserving both
				// the incomplete-chain error and any independent cleanup failure.
				return errors.Join(fmt.Errorf("final checkpoint: %w", err), r.closeFile())
			}
		}
	}

	return r.closeFile()
}

// checkpointLocked writes a signed checkpoint entry. Must be called with mu held.
func (r *Recorder) checkpointLocked() error {
	origSession := r.sessionID
	r.awaitMaintenanceReadyLocked(origSession)
	if r.shutdownDone {
		return errors.New("recorder is closed")
	}
	if origSession != "" && r.sessionID != origSession {
		if prevErr := r.abandonedFailures[origSession]; prevErr != nil {
			return fmt.Errorf("checkpoint refused: %w: %w", ErrDurabilityInherited, prevErr)
		}
		return nil
	}
	if r.durableFailure != nil {
		// A signed checkpoint would attest entries whose sync failed.
		return fmt.Errorf("checkpoint refused: %w: %w", ErrDurabilityInherited, r.durableFailure)
	}
	if r.sinceCheckpoint == 0 {
		// Another caller can finish the checkpoint while Cond.Wait releases
		// r.mu. Never append an empty checkpoint with an inverted span.
		return nil
	}
	// All pending syncs for this generation have succeeded. Deliver any
	// confirmed durable tickets that have not yet reached EntryObserver so the
	// checkpoint covering their span never arrives ahead of them.
	r.flushSettledTicketsLocked()
	cpDetail := CheckpointDetail{
		EntryCount: r.sinceCheckpoint,
		FirstSeq:   r.firstSeqInSpan,
		LastSeq:    r.seq - 1,
	}

	// Sign if we have a key - sign the hash of the chain up to this point
	if r.cfg.SignCheckpoints && r.privKey != nil {
		// Sign the previous hash (represents the chain state)
		sig := ed25519.Sign(r.privKey, []byte(r.prevHash))
		cpDetail.Signature = hex.EncodeToString(sig)
	}

	e := r.checkpointEntry(cpDetail, r.prevHash, time.Now().UTC())
	e.Hash = ComputeHash(e)

	if err := r.writeEntryBounded(e, true, nil); err != nil {
		return err
	}
	r.fileEntryCount++

	// Advance chain state AFTER successful write. If writeEntry fails,
	// prevHash/seq must remain unchanged so the next attempt links correctly.
	r.prevHash = e.Hash
	r.seq++
	r.sinceCheckpoint = 0
	r.span.observedBytes = 0
	r.firstSeqInSpan = r.seq
	if r.activeGroupState == nil {
		r.submitWitnessCheckpoint(e)
	}
	return nil
}

// WitnessRecoveredCheckpoint accepts a checkpoint from the verified complete
// prefix of a published recovery seal. The torn bytes are outside the head.
func (r *Recorder) WitnessRecoveredCheckpoint(e Entry) {
	if r.witness == nil || e.Type != checkpointType || EntryVersionHasNamespace(e.Version) {
		return
	}
	if VerifyCheckpoints([]Entry{e}, r.privKey.Public().(ed25519.PublicKey)) == nil {
		r.submitWitnessCheckpoint(e)
	}
}

func (r *Recorder) submitWitnessCheckpoint(e Entry) {
	if r.witness == nil {
		return
	}
	r.witness.Submit(evidencewitness.Head{
		Format: evidencewitness.Legacy, Chain: e.SessionID,
		Sequence: e.Sequence, Record: "sha256:" + e.Hash, Signer: r.witnessSigner,
		State: evidencewitness.Prefix,
	})
}

func (r *Recorder) checkpointEntry(detail CheckpointDetail, prev string, at time.Time) Entry {
	e := Entry{
		Version:   CurrentWriteEntryVersion,
		Sequence:  detail.LastSeq + 1,
		Timestamp: at,
		SessionID: r.sessionID,
		Type:      checkpointType,
		EventKind: eventKindCheckpoint,
		PrevHash:  prev,
		Detail:    detail,
		Summary:   fmt.Sprintf("checkpoint: %d entries [seq %d-%d]", detail.EntryCount, detail.FirstSeq, detail.LastSeq),
	}
	sanitizeEntryText(&e)
	return e
}

// Size the proposed checkpoint without signing it. Reserve all nine
// fractional digits. Hex signatures and hashes have fixed JSON width.
func (r *Recorder) checkpointLineBytes(detail CheckpointDetail, hash string) (int, error) {
	if r.cfg.SignCheckpoints && r.privKey != nil {
		detail.Signature = strings.Repeat("0", hex.EncodedLen(ed25519.SignatureSize))
	}
	e := r.checkpointEntry(detail, hash, time.Unix(0, 1).UTC())
	e.Hash = hash
	checkpoint, err := json.Marshal(e)
	if err != nil {
		return 0, fmt.Errorf("sizing checkpoint: %w", err)
	}
	return len(checkpoint) + 1, nil
}

func (r *Recorder) ensureCheckpointBound() error {
	if r.span.maxCheckpointBytes != 0 {
		return nil
	}
	n, err := r.checkpointLineBytes(CheckpointDetail{
		EntryCount: math.MaxUint64, FirstSeq: math.MaxUint64 - 1, LastSeq: math.MaxUint64 - 1,
	}, strings.Repeat("0", hex.EncodedLen(sha256.Size)))
	if err == nil {
		r.span.maxCheckpointBytes = n
	}
	return err
}

// fitCheckpointSpanLocked runs only for a nonempty observed span. Keep an
// entry that cannot fit even by itself on disk, isolated from its neighbors.
// Reuse the encoded line on the common path without escrow or a split.
func (r *Recorder) fitCheckpointSpanLocked(entry *Entry, advance func(), preserveOnReservation bool) ([]byte, error) {
	entry.Hash = ComputeHash(*entry)
	data, err := marshalBoundedEntry(*entry)
	if err != nil {
		return nil, fmt.Errorf("writing entry: %w", err)
	}
	// Measure the widest possible counters once per session. Only size a
	// specific checkpoint on the slow path near the limit. LastSeq + 1
	// is the checkpoint's own sequence number.
	if err := r.ensureCheckpointBound(); err != nil {
		return nil, err
	}
	remaining := r.checkpointByteLimit - r.span.observedBytes - len(data) - 1
	if remaining >= r.span.maxCheckpointBytes {
		return data, nil
	}
	if remaining > 0 {
		n, err := r.checkpointLineBytes(CheckpointDetail{
			EntryCount: r.sinceCheckpoint + 1, FirstSeq: r.firstSeqInSpan, LastSeq: entry.Sequence,
		}, entry.Hash)
		if err != nil {
			return nil, err
		}
		if remaining >= n {
			return data, nil
		}
	}

	// The checkpoint waits for pending syncs, which can release mu. Rebind
	// only after it flushes confirmed tickets and publishes the new tail.
	// Never repeat escrow or split a signed record.
	r.waitForGroupSpanLocked()
	err = r.checkpointLocked()
	if err == nil {
		err = r.runPostRecordMaintenanceLocked(entry.SessionID)
	}
	if err != nil {
		// The entry fits a line, so this is a storage failure. Consume the
		// emitter's position to keep the lost entry detectable. An inherited
		// sync failure already refuses the stream until a new run, and a
		// pre-write reservation refusal for a non-outcome entry attempted no
		// write and must not introduce a gap into a shared chain.
		if advance != nil && !errors.Is(err, ErrDurabilityInherited) && (!preserveOnReservation || !errors.Is(err, ErrReservation)) {
			advance()
		}
		return nil, fmt.Errorf("writing early checkpoint: %w", err)
	}
	if entry.SessionID != r.sessionID {
		return nil, errors.New("recorder: session changed during checkpoint")
	}
	entry.Sequence = r.seq
	entry.Timestamp = time.Now().UTC()
	entry.PrevHash = r.prevHash
	return nil, nil
}

// redactDetail marshals Detail to JSON, runs DLP, and if any patterns match,
// replaces the detail with a redacted wrapper that lists detected patterns.
// The raw escrow (if enabled) preserves the original for forensic replay.
func (r *Recorder) redactDetail(detail any) any {
	if detail == nil {
		return nil
	}

	raw, err := json.Marshal(detail)
	if err != nil {
		return detail
	}

	result := r.redactFn(context.Background(), string(raw))
	if result.Clean {
		return detail
	}

	if err := result.Err(); err != nil {
		return map[string]any{"redacted": true, "scan_error": err.Error(), "original_size": len(raw)}
	}

	// Build redaction markers from detected patterns
	markers := make([]string, 0, len(result.Matches))
	for _, m := range result.Matches {
		markers = append(markers, "[REDACTED:"+m.PatternName+"]")
	}

	// Replace the entire detail with a redacted wrapper.
	// ScanTextForDLP returns pattern names but not match positions,
	// so surgical replacement is not possible without duplicating
	// the scanner's regex compilation. The raw escrow preserves
	// the original detail for IR replay with the decryption key.
	return map[string]any{
		"redacted":          true,
		"detected_patterns": markers,
		"original_size":     len(raw),
	}
}

func (r *Recorder) attachEscrow(e *Entry, rawJSON []byte) error {
	path, err := r.writeEscrow(rawJSON)
	if err != nil {
		return fmt.Errorf("write raw escrow: %w", err)
	}
	e.RawRef = filepath.Base(path)
	return nil
}

// writeEscrow binds the final exclusive basename before encrypting the sidecar.
func (r *Recorder) writeEscrow(rawJSON []byte) (string, error) {
	return r.writeEscrowPayloadWithReaderAndWriter(rawJSON, rand.Reader, func(file *os.File, detail []byte, mode os.FileMode) error {
		payload, err := r.escrowPub.Seal(escrow.Binding{Kind: escrow.RecorderRaw, Ref: filepath.Base(file.Name())}, detail)
		if err != nil {
			return fmt.Errorf("encrypting raw escrow: %w", err)
		}
		return writeEscrowFile(file, payload, mode)
	})
}

func (r *Recorder) escrowName(token string) string {
	return fmt.Sprintf("evidence-%s-%d-raw-%s.raw.enc", filepath.Base(r.sessionID), r.seq, token)
}

func (r *Recorder) writeEscrowPayloadWithReaderAndWriter(
	payload []byte,
	tokenReader io.Reader,
	writeFile func(*os.File, []byte, os.FileMode) error,
) (string, error) {
	root, err := os.OpenRoot(filepath.Clean(r.cfg.Dir))
	if err != nil {
		return "", fmt.Errorf("opening evidence directory: %w", err)
	}
	defer func() { _ = root.Close() }()

	for range maxEscrowNameAttempts {
		var token [escrowNameTokenBytes]byte
		if _, err := io.ReadFull(tokenReader, token[:]); err != nil {
			return "", fmt.Errorf("generating escrow filename token: %w", err)
		}

		// filepath.Base is defense-in-depth: Record already rejects separators.
		// The token distinguishes concurrent recorders that share a session and
		// sequence. O_EXCL is still required because randomness alone never
		// proves an existing payload will be preserved.
		escrowName := r.escrowName(hex.EncodeToString(token[:]))
		escrowPath := filepath.Join(filepath.Clean(r.cfg.Dir), escrowName)
		file, openErr := root.OpenFile(escrowName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, filePermissions)
		if openErr != nil {
			if errors.Is(openErr, fs.ErrExist) {
				continue
			}
			return "", fmt.Errorf("creating escrow file: %w", openErr)
		}

		if err := writeFile(file, payload, filePermissions); err != nil {
			_ = file.Close()
			removeErr := root.Remove(escrowName)
			if removeErr != nil && !errors.Is(removeErr, fs.ErrNotExist) {
				return "", errors.Join(err, fmt.Errorf("removing incomplete escrow file: %w", removeErr))
			}
			return "", err
		}
		return escrowPath, nil
	}
	return "", fmt.Errorf("creating unique escrow filename after %d attempts: %w", maxEscrowNameAttempts, fs.ErrExist)
}

func writeEscrowFile(file *os.File, payload []byte, mode os.FileMode) error {
	if _, err := file.Write(payload); err != nil {
		_ = file.Close()
		return fmt.Errorf("writing escrow file: %w", err)
	}
	if err := file.Chmod(mode); err != nil {
		_ = file.Close()
		return fmt.Errorf("setting escrow file permissions: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("closing escrow file: %w", err)
	}
	return nil
}

func (r *Recorder) resumeSessionLocked(sessionID string) error {
	// Use local variables so r.* fields stay untouched if any I/O fails.
	resumedSeq := uint64(0)
	resumedPrevHash := GenesisHash
	resumedFirstSeqInSpan := uint64(0)
	resumedFile, resumedFileSize := "", int64(0)

	// Matches the name ensureFile writes and sessionResumeCandidates filters on.
	wantSession := filepath.Base(sessionID)

	candidates, err := r.sessionResumeCandidates(sessionID)
	if err != nil {
		return err
	}
	for _, candidate := range candidates {
		entries, readErr := readEntriesForResume(candidate.path)
		if readErr != nil {
			return fmt.Errorf("reading existing evidence file %s: %w", candidate.base, readErr)
		}
		if len(entries) == 0 {
			continue
		}
		// Directional tail reads return newest-first. Resume explicitly from the
		// first entry so a future increase to the bounded window cannot select an
		// older sequence and fork the chain.
		last := entries[0]

		if last.Hash == "" {
			return fmt.Errorf("evidence file %s: tail entry seq %d has empty hash",
				candidate.base, last.Sequence)
		}
		if computed := ComputeHash(last); computed != last.Hash {
			return fmt.Errorf("evidence file %s: tail entry seq %d hash mismatch: computed %s, stored %s", candidate.base, last.Sequence, computed, last.Hash)
		}

		// Filtering candidates by parsed filename settles which shard to read,
		// not what is inside it. A shard NAMED for this session but CONTAINING
		// another session's entries would still be adopted as this chain's
		// head, which is the same cross-session contamination the filename fix
		// closes, one layer down. A renamed, misplaced or tampered file reaches
		// exactly this path. Refuse rather than inherit a foreign tail.
		if last.SessionID != wantSession {
			return fmt.Errorf(
				"evidence file %s: tail entry seq %d belongs to session %q, not %q; refusing to adopt a foreign chain head",
				candidate.base, last.Sequence, last.SessionID, wantSession)
		}

		// Reader support may lead writer support during a rolling upgrade. Never
		// Never cross between legacy and namespaced chain families. Numeric
		// ordering is insufficient: after the writer advances to v3, appending
		// it to a v2 tail would be the inverse form of the same corruption.
		if !EntryVersionsCanShareChain(last.Version, CurrentWriteEntryVersion) {
			return fmt.Errorf(
				"evidence file %s: tail entry seq %d uses version %d, incompatible with current writer version %d; refusing to mix recorder versions",
				candidate.base, last.Sequence, last.Version, CurrentWriteEntryVersion)
		}

		// A uint64 at its maximum wraps to zero on increment, which would
		// silently restart the sequence and reuse numbers already in the
		// chain. Refuse instead; an exhausted sequence needs a new session,
		// not a wrapped one.
		if last.Sequence == math.MaxUint64 {
			return fmt.Errorf(
				"evidence file %s: sequence space exhausted at %d; refusing to wrap and reuse sequence numbers",
				candidate.base, last.Sequence)
		}

		resumedSeq = last.Sequence + 1
		resumedPrevHash = last.Hash
		resumedFirstSeqInSpan = resumedSeq
		resumedFile = candidate.base
		if info, statErr := os.Stat(candidate.path); statErr == nil {
			resumedFileSize = info.Size()
		}
		break
	}

	// Falling through to genesis is correct when this session has no entries on
	// disk. That includes empty shards left by a crash between file creation and
	// the first write. Existing entries with corrupt contents, oversized reads,
	// or empty tail hashes fail above before genesis can hide them.

	r.sessionID = sessionID
	r.seq = resumedSeq
	r.prevHash = resumedPrevHash
	// Position zero covers a session with no entries left. A witness never
	// covers less than that, so an existing one shows that history was lost.
	r.witness.Observe(evidencewitness.Head{
		Format: evidencewitness.Legacy, Chain: wantSession, Sequence: max(resumedSeq, 1) - 1,
		Record: "sha256:" + resumedPrevHash, Signer: r.witnessSigner, State: evidencewitness.Prefix,
	})
	r.sinceCheckpoint = 0
	r.span.storage.trim(0)
	r.span = checkpointSpan{}
	r.firstSeqInSpan = resumedFirstSeqInSpan
	r.lastFileName, r.lastFileSize = resumedFile, resumedFileSize
	// The stream now continues from what is on disk, as after a restart, so
	// an earlier sync failure no longer leaves an unconfirmed prefix behind it.
	r.durableFailure = nil
	r.lastDurableTicket = nil
	r.firstUnnotifiedTicket = nil
	return nil
}

// resumeCandidate is filename-derived metadata for one shard. Resume needs to
// know which shard is newest, and that is answerable from the name alone, so
// candidates carry no file contents.
type resumeCandidate struct {
	path     string
	base     string
	seqStart uint64
}

// sessionResumeCandidates returns every shard belonging to sessionID, newest
// first.
//
// Two deliberate differences from the read paths in query.go:
//
// It filters on parsed session EQUALITY, not on an "evidence-<session>-"
// prefix. Prefix matching let a shard of session "s-evil" be adopted as the
// chain head of session "s".
//
// It applies NO MaxEvidenceReadDirectoryEntries ceiling. That bound exists so a
// truncated read cannot present partial evidence as complete, which is a real
// hazard for query, verification and the dashboard, and it stays enforced
// there. Resume is different: it consumes exactly one tail entry from one file
// and does not verify the chain, so a count ceiling here bought no integrity
// and instead permanently bricked receipt emission once a directory passed the
// limit. Only filename metadata is unbounded; every content read below is still
// bounded by readEntriesForResume.
func (r *Recorder) sessionResumeCandidates(sessionID string) ([]resumeCandidate, error) {
	dir := filepath.Clean(r.cfg.Dir)
	// Match ensureFile, which writes filepath.Base(sessionID) into the name.
	wantSession := filepath.Base(sessionID)

	directory, err := os.Open(dir)
	if err != nil {
		return nil, fmt.Errorf("reading evidence directory: %w", err)
	}
	defer func() { _ = directory.Close() }()

	candidates := make([]resumeCandidate, 0)
	for {
		dirEntries, readErr := directory.ReadDir(128)
		for _, de := range dirEntries {
			if de.IsDir() {
				continue
			}
			name := de.Name()
			if !strings.HasSuffix(name, ".jsonl") {
				continue
			}
			parsedSession, seqStart, ok := ParseEvidenceFilename(name)
			if !ok || parsedSession != wantSession {
				continue
			}
			candidates = append(candidates, resumeCandidate{
				path:     filepath.Join(dir, name),
				base:     name,
				seqStart: seqStart,
			})
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return nil, fmt.Errorf("reading evidence directory: %w", readErr)
		}
	}

	// Newest first, and total so the chosen head never depends on directory
	// order. sort.Slice is not stable, so basename breaks seqStart ties.
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].seqStart != candidates[j].seqStart {
			return candidates[i].seqStart > candidates[j].seqStart
		}
		return candidates[i].base > candidates[j].base
	})

	// One shared rule, applied identically by every consumer of this directory
	// contract. See evidencename.CheckNoDuplicateSeqStart for why refusing beats
	// each scanner tie-breaking its own way.
	names := make([]string, 0, len(candidates))
	for _, c := range candidates {
		names = append(names, c.base)
	}
	if err := evidencename.CheckNoDuplicateSeqStart(names); err != nil {
		return nil, fmt.Errorf("evidence session %s: %w", wantSession, err)
	}

	return candidates, nil
}

func readEntriesForResume(path string) ([]Entry, error) {
	entries, truncated, err := ReadTailEntriesBounded(path, 1, int64(maxEntryWireLineBytes))
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 && truncated {
		return nil, fmt.Errorf("%w: no complete evidence tail entry within %d bytes", ErrEvidenceReadLimitExceeded, maxEntryWireLineBytes)
	}
	return entries, nil
}

// ensureFile opens a JSONL file if none is open.
func (r *Recorder) ensureFile(sessionID string, seqStart uint64) error {
	// Detect evidence directory disappearance mid-run BEFORE the short-
	// circuit on an already-open r.file. Linux keeps the inode alive
	// through rm -rf as long as the fd is open; previous prerelease builds
	// guards only triggered when r.file was nil, so writes kept
	// succeeding against an unlinked file and the operator saw nothing
	// (the pre-tag gate rounds 3/4/5 - especially round 5's "recreation still
	// silent" repro). Statting the configured dir on every call catches
	// the disappearance while r.file is still the stale fd.
	dir := filepath.Clean(r.cfg.Dir)
	dirInfo, statErr := os.Stat(dir)
	if statErr != nil && !os.IsNotExist(statErr) {
		// Fail-closed: a non-NotExist stat error (permission denied,
		// transient I/O failure, mount unmapped) means we cannot trust
		// the directory's state. Returning the error here prevents the
		// short-circuit below from silently continuing to write to a
		// stale fd while the underlying directory may have been replaced.
		return fmt.Errorf("stat evidence directory %s: %w", r.cfg.Dir, statErr)
	}
	dirMissing := os.IsNotExist(statErr)
	if dirMissing {
		if mkErr := os.MkdirAll(dir, dirPermissions); mkErr != nil {
			return fmt.Errorf("evidence directory %s disappeared and could not be recreated: %w", r.cfg.Dir, mkErr)
		}
		dirInfo, statErr = os.Stat(dir)
		if statErr != nil {
			return fmt.Errorf("stat recreated evidence directory %s: %w", r.cfg.Dir, statErr)
		}
		_, _ = fmt.Fprintf(os.Stderr,
			"pipelock: recorder: evidence directory %s disappeared mid-run and was recreated; prior receipts are lost\n",
			r.cfg.Dir)
	}

	dirReplaced := r.evidenceDir != nil && !os.SameFile(dirInfo, r.evidenceDir)
	if dirReplaced && r.file != nil {
		// An atomic directory swap never exposes a missing path. Close the
		// stale file while holding the rotation gate so no second writer can
		// select a duplicate sequence while closeFile waits for old syncs.
		r.rotating = true
		err := r.closeFile()
		r.rotating = false
		if r.durableCond != nil {
			r.durableCond.Broadcast()
		}
		if r.durableFailure != nil {
			return errors.Join(fmt.Errorf("closing evidence file after directory replacement: %w: %w", ErrDurabilityInherited, r.durableFailure), err)
		}
		if err != nil {
			return fmt.Errorf("closing evidence file after directory replacement: %w", err)
		}
		if r.sessionID != sessionID {
			return fmt.Errorf("recorder: session changed during directory replacement (expected %q)", sessionID)
		}
		r.fileEntryCount = 0
	}

	// This comparison is deliberately before the open-file short circuit.
	// It detects directory replacement while r.file still names an unlinked
	// inode, but reuses the stat above and cached identity metadata rather
	// than adding filesystem calls to every receipt.
	if err := r.ensureEvidenceWriterCeremonyLock(dirInfo); err != nil {
		return fmt.Errorf("refreshing recorder receipt ceremony lock: %w", err)
	}
	r.evidenceDir = dirInfo

	if r.file != nil {
		return nil
	}

	// filepath.Base as defense-in-depth: session ID is already validated
	// for path separators in Record(), but belt-and-suspenders for filenames.
	name := fmt.Sprintf("evidence-%s-%d.jsonl", filepath.Base(sessionID), seqStart)
	path := filepath.Join(filepath.Clean(r.cfg.Dir), name)

	if err := InspectEvidenceTail(path, nil); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := r.openSegment(path)
	if err != nil {
		return err
	}
	if err := lockEvidenceFileForWrite(f); err != nil {
		_ = f.Close()
		return fmt.Errorf("locking evidence file: %w", err)
	}
	if err := f.Chmod(r.cfg.FileMode); err != nil {
		_ = f.Close()
		return fmt.Errorf("setting evidence file permissions: %w", err)
	}
	// Sync on every open: a failed first sync may leave the filename behind,
	// and rotation opens the next file through this path too.
	if err := r.dirSync(dir); err != nil {
		_ = f.Close()
		return fmt.Errorf("syncing evidence directory: %w", err)
	}

	r.file = f
	r.writer = bufio.NewWriter(f)
	r.fileEntryCount = 0
	r.fileSeqStart = seqStart
	r.fileGeneration++
	if r.sinceCheckpoint == 0 {
		r.firstSeqInSpan = seqStart
	}
	return nil
}

// writeEntryBounded serializes and writes a single entry as a JSONL line,
// rotating or rejecting before Pipelock can create a shard its bounded readers
// refuse to resume, hash, or verify.
func (r *Recorder) writeEntryBounded(e Entry, notify bool, advance func()) error {
	data, err := marshalBoundedEntry(e)
	if err != nil {
		return err
	}
	return r.writeEncodedEntryLocked(data, &e, notify, advance, StorageRequest{}, nil)
}

func marshalBoundedEntry(e Entry) ([]byte, error) {
	data, err := json.Marshal(e)
	if err != nil {
		return nil, fmt.Errorf("marshaling entry: %w", err)
	}
	if len(data) > MaxEntryLineBytes {
		return nil, fmt.Errorf("%w: %w: serialized evidence entry exceeds %d-byte recorder entry limit", ErrEvidenceReadLimitExceeded, ErrSerializedEntryTooLarge, MaxEntryLineBytes)
	}
	return data, nil
}

func (r *Recorder) writeEncodedEntryLocked(data []byte, e *Entry, notify bool, advance func(), req StorageRequest, rawJSON []byte) error {
	// A deterministic reservation refusal has not attempted a signed write.
	// Preserve advance-before-persist for other storage failures and for
	// already-owed outcomes whose loss must remain visible in the chain.
	advanceOnStorageErr := func() {
		if advance != nil && !req.advancesAfterReservation() {
			advance()
			advance = nil
		}
	}
	lineBytes := int64(len(data)) + int64(len("\n"))
	if err := r.ensureFile(e.SessionID, e.Sequence); err != nil {
		advanceOnStorageErr()
		return fmt.Errorf("opening evidence file: %w", err)
	}
	unlock, err := acquireAppendLock(r.cfg.Dir, r.cfg.AppendLockWait)
	if err != nil {
		advanceOnStorageErr()
		return err
	}
	defer unlock()
	// Append checks crash shape, not whole-shard integrity: a newline-terminated
	// tail takes the bounded fast path even if a stored hash was modified.
	// Reload's ValidateEvidenceFile and offline verification enforce integrity.
	if err := InspectEvidenceTail(r.file.Name(), nil); err != nil {
		var torn *TornTailError
		if errors.As(err, &torn) {
			if sink, ok := r.metrics.(interface{ RecordEvidenceTornTail(string, int64) }); ok {
				sink.RecordEvidenceTornTail(torn.Path, torn.Offset)
			}
		}
		advanceOnStorageErr()
		return err
	}
	if err := r.ensureEntryCapacityLocked(e.SessionID, e.Sequence, lineBytes); err != nil {
		advanceOnStorageErr()
		return err
	}
	checkpoint := e.Type == checkpointType
	if err := r.reserveAppendLocked(req, checkpoint, lineBytes); err != nil {
		if req.outcome {
			advanceOnStorageErr()
		}
		return fmt.Errorf("%w: %w", ErrReservation, err)
	}
	if advance != nil {
		advance()
	}
	if rawJSON != nil {
		// Escrow failures after admission leave the same detectable gap as
		// other attempted writes. The real token and hash have fixed widths.
		if err := r.attachEscrow(e, rawJSON); err != nil {
			return err
		}
		e.Hash = ComputeHash(*e)
		encoded, err := marshalBoundedEntry(*e)
		if err != nil {
			return err
		}
		if len(encoded) != len(data) {
			return errors.New("escrow entry size changed after reservation")
		}
		data = encoded
	}
	if err := r.writeEntryData(data, *e, notify); err != nil {
		return err
	}
	r.span.storage.appended(req, checkpoint)
	return nil
}

func (r *Recorder) writeEntryData(data []byte, e Entry, notify bool) error {
	if len(data) > MaxEntryLineBytes {
		return fmt.Errorf("%w: %w: serialized evidence entry exceeds %d-byte recorder entry limit", ErrEvidenceReadLimitExceeded, ErrSerializedEntryTooLarge, MaxEntryLineBytes)
	}
	if r.writer.Buffered() != 0 {
		return ErrBufferedRemainder
	}

	// Emit the record and its terminating newline as ONE write. Concurrent
	// recorder processes append to a shared file under a shared lock, so two
	// writes leave a window in which another process can append between the
	// record and its newline, producing a physical line holding two records
	// and destroying both. Buffering hid this for records under the buffer
	// size, because the pair coalesced into a single flush; a record larger
	// than the buffer is written straight through and the newline follows
	// separately. Records are permitted up to the evidence file limit, so the
	// window is reachable in normal operation.
	line := append([]byte(nil), data...)
	line = append(line, '\n')
	if n, err := r.writer.Write(line); err != nil {
		return err
	} else if n != len(line) {
		return io.ErrShortWrite
	}
	if err := r.writer.Flush(); err != nil {
		return err
	}
	if notify {
		r.flushSettledTicketsLocked()
		// Buffered writes can finish before a prior durable append. Keep
		// the bounded span in chain order without blocking on its sync.
		if t := r.lastDurableTicket; r.checkpointByteLimit > 0 && t != nil && !t.notified {
			t.following = append(t.following, e)
		} else {
			r.notifyObserver(e)
		}
	}
	return nil
}

func (r *Recorder) ensureEntryCapacityLocked(sessionID string, seq uint64, lineBytes int64) error {
	if lineBytes > int64(MaxEntryLineBytes+len("\n")) {
		return fmt.Errorf("%w: %w: serialized evidence entry exceeds %d-byte recorder entry limit", ErrEvidenceReadLimitExceeded, ErrSerializedEntryTooLarge, MaxEntryLineBytes)
	}
	if err := r.ensureFile(sessionID, seq); err != nil {
		return fmt.Errorf("opening evidence file: %w", err)
	}
	info, err := r.file.Stat()
	if err != nil {
		return err
	}
	if info.Size()+lineBytes <= MaxEvidenceReadFileBytes {
		return nil
	}
	// The caller already holds this entry's sequence. Closing the old file
	// waits for its syncs and releases mu, so hold every other sequence-taking
	// path until the rotation is done.
	r.rotating = true
	err = r.rotateFile()
	r.rotating = false
	if r.durableCond != nil {
		r.durableCond.Broadcast()
	}
	if err != nil {
		return err
	}
	if r.sessionID != sessionID {
		return fmt.Errorf("recorder: session changed during rotation (expected %q)", sessionID)
	}
	if err := r.ensureFile(sessionID, seq); err != nil {
		return fmt.Errorf("opening evidence file: %w", err)
	}
	info, err = r.file.Stat()
	if err != nil {
		return err
	}
	if info.Size()+lineBytes > MaxEvidenceReadFileBytes {
		return fmt.Errorf("%w: evidence file %s would exceed %d bytes", ErrEvidenceReadLimitExceeded, filepath.Base(r.file.Name()), MaxEvidenceReadFileBytes)
	}
	return nil
}

func (r *Recorder) notifyObserver(e Entry) {
	if r.observer == nil {
		return
	}
	defer func() {
		_ = recover()
	}()
	r.observer.ObserveRecorderEntry(e)
}

// notifyAbandonedSpan tells an optional observer that the current v2 span
// cannot reach a checkpoint. Only entries already delivered to the observer
// belong to this notification. Calling it again on an empty span is harmless.
// As with entry notifications, callers hold mu and fan-out cannot fail a write.
func (r *Recorder) notifyAbandonedSpan(session string) {
	if observer, ok := r.observer.(interface{ ObserveAbandonedSpan(string) }); ok {
		defer func() { _ = recover() }()
		observer.ObserveAbandonedSpan(session)
	}
}

// closeFile flushes and closes the current file.
func (r *Recorder) closeFile() error {
	if r.file == nil {
		return nil
	}
	f := r.file
	r.waitDurableForCurrentFileLocked()
	if r.file != f {
		// The wait releases mu, and another caller closed this file meanwhile.
		return nil
	}
	defer func(name string) {
		r.lastFileName = filepath.Base(name)
		if info, err := os.Stat(name); err == nil {
			r.lastFileSize = info.Size()
		}
	}(r.file.Name())
	if err := r.writer.Flush(); err != nil {
		r.releaseUnusedLocked()
		_ = r.file.Close()
		r.file = nil
		r.writer = nil
		return err
	}
	r.releaseUnusedLocked()
	var verifyErr error
	if r.groupFileVerifier != nil {
		info, statErr := r.file.Stat()
		if statErr != nil {
			verifyErr = statErr
		} else {
			verifyErr = r.groupFileVerifier(r.sessionID, r.file.Name(), info)
		}
	}
	unlockErr := unlockEvidenceFile(r.file)
	err := r.file.Close()
	r.file = nil
	r.writer = nil
	if unlockErr != nil {
		return errors.Join(verifyErr, fmt.Errorf("unlocking evidence file: %w", unlockErr), err)
	}
	return errors.Join(verifyErr, err)
}

// rotateFile closes the current file so the next write opens a new one.
func (r *Recorder) rotateFile() error {
	if r.durableFailure != nil {
		return fmt.Errorf("rotation refused: %w: %w", ErrDurabilityInherited, r.durableFailure)
	}
	err := r.closeFile()
	if r.durableFailure != nil {
		return errors.Join(fmt.Errorf("rotation refused: %w: %w", ErrDurabilityInherited, r.durableFailure), err)
	}
	return err
}

// awaitRotationLocked waits while a write's size rotation waits for the old
// file's syncs. A sequence taken during that wait would be the rotating
// entry's. Callers hold mu.
func (r *Recorder) awaitRotationLocked() {
	for r.rotating && r.durableCond != nil {
		if r.rotationWaitHook != nil {
			r.rotationWaitHook()
		}
		r.durableCond.Wait()
	}
}

// awaitMaintenanceReadyLocked waits until no size rotation is in progress and
// either durability has already failed, terminal shutdown finished, session
// ownership changed away from sessionID (when non-empty), or no current-file
// durability sync is pending. Callers hold mu and must re-check ownership,
// failure state, and counters after this returns.
func (r *Recorder) awaitMaintenanceReadyLocked(sessionID string) {
	if r.durableCond == nil {
		return
	}
	for {
		if r.shutdownDone {
			return
		}
		if sessionID != "" && r.sessionID != sessionID {
			return
		}
		if r.rotating {
			if r.rotationWaitHook != nil {
				r.rotationWaitHook()
			}
			r.durableCond.Wait()
			continue
		}
		if r.durableFailure != nil || r.file == nil || r.durablePending[r.fileGeneration] <= 0 {
			return
		}
		if r.durableWaitHook != nil {
			r.durableWaitHook()
		}
		r.durableCond.Wait()
	}
}

func (r *Recorder) waitDurableForCurrentFileLocked() {
	if r.durableCond == nil || r.file == nil {
		return
	}
	for r.durablePending[r.fileGeneration] > 0 {
		if r.durableWaitHook != nil {
			r.durableWaitHook()
		}
		r.durableCond.Wait()
	}
}

// ExpireOldFiles removes age-expired raw escrow sidecars.
//
// JSONL shards are the hash-chain spine. Deleting an older shard while retaining
// a later shard preserves append continuity but breaks full-history offline
// verification and can strand external anchors that commit to the removed
// content. Until retention has a signed compaction/tombstone format, automatic
// expiry must not remove JSONL chain shards.
func (r *Recorder) ExpireOldFiles() (int, error) {
	if r.nop {
		return 0, nil
	}
	if r.cfg.RetentionDays <= 0 {
		return 0, nil
	}

	cutoff := time.Now().Add(-time.Duration(r.cfg.RetentionDays) * 24 * time.Hour)
	dir := filepath.Clean(r.cfg.Dir)
	return expireOldFilesInDir(context.Background(), dir, cutoff)
}

// ExpireHistoricalEpochs removes aged raw escrow sidecars (never .jsonl chain
// shards) across the evidence root and all earlier managed epoch directories
// when this recorder writes inside an epoch directory.
func (r *Recorder) ExpireHistoricalEpochs() (int, error) {
	return r.ExpireHistoricalEpochsIfDue(0)
}

// ExpireHistoricalEpochsIfDue sweeps historical epochs when the marker is
// absent or at least interval old. A nonpositive interval forces a sweep
// but still checks the marker. A fresh marker costs only a single Lstat.
func (r *Recorder) ExpireHistoricalEpochsIfDue(interval time.Duration) (int, error) {
	return r.ExpireHistoricalEpochsIfDueContext(context.Background(), interval)
}

// ExpireHistoricalEpochsIfDueContext behaves like ExpireHistoricalEpochsIfDue
// but stops between historical files if ctx is cancelled or its
// deadline expires, leaving the completion marker untouched so the next due
// run can finish remaining directories.
func (r *Recorder) ExpireHistoricalEpochsIfDueContext(ctx context.Context, interval time.Duration) (int, error) {
	if r.nop || r.cfg.RetentionDays <= 0 {
		return 0, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	activeDir := filepath.Clean(r.cfg.Dir)
	root, ok := EpochRootFromDir(activeDir)
	if !ok {
		return 0, nil
	}
	epochsDir := filepath.Join(root, EpochsDirName)
	due, err := checkEpochLastExpiryMarker(epochsDir, interval)
	if err != nil || !due {
		return 0, err
	}
	// A marker records completion. Use the directory lock for work in
	// progress so a process exit leaves the next startup free to retry.
	if supportsEvidenceCeremonyLock() {
		dir, openErr := OpenEvidenceDirectory(epochsDir)
		if openErr != nil {
			return 0, fmt.Errorf("opening epochs directory for expiry: %w", openErr)
		}
		defer func() { _ = dir.Close() }()
		lock, openErr := openDirectoryEvidenceLock(dir)
		if openErr != nil {
			return 0, openErr
		}
		if lock != dir {
			defer func() { _ = lock.Close() }()
		}
		locked, lockErr := tryLockEvidenceFileForExpiry(lock)
		if lockErr != nil {
			return 0, fmt.Errorf("locking epochs directory for expiry: %w", lockErr)
		}
		if !locked {
			return 0, nil
		}
		defer func() { _ = unlockEvidenceFile(lock) }()
		// A concurrent sweep may have finished since the first check.
		if due, err := checkEpochLastExpiryMarker(epochsDir, interval); err != nil || !due {
			return 0, err
		}
	}
	removed, err := ExpireOldFilesAcrossTreeContext(ctx, root, r.cfg.RetentionDays, activeDir)
	if err != nil {
		return removed, err
	}
	if err := touchEpochLastExpiryMarker(epochsDir); err != nil {
		return removed, fmt.Errorf("writing historical expiry marker: %w", err)
	}
	return removed, nil
}

// ExpireOldFilesAcrossTree removes aged raw escrow sidecars across root and
// all managed epoch directories under root/epochs, skipping skipDir if set.
func ExpireOldFilesAcrossTree(root string, retentionDays int, skipDir string) (int, error) {
	return ExpireOldFilesAcrossTreeContext(context.Background(), root, retentionDays, skipDir)
}

// ExpireOldFilesAcrossTreeContext removes aged raw escrow sidecars across root
// and all managed epoch directories under root/epochs, stopping between
// files if ctx is done.
func ExpireOldFilesAcrossTreeContext(ctx context.Context, root string, retentionDays int, skipDir string) (int, error) {
	if retentionDays <= 0 {
		return 0, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	cutoff := time.Now().Add(-time.Duration(retentionDays) * 24 * time.Hour)
	cleanRoot := filepath.Clean(root)
	cleanSkip := ""
	if skipDir != "" {
		cleanSkip = filepath.Clean(skipDir)
	}
	dirs := []string{cleanRoot}
	epochDirs, err := EpochDirs(cleanRoot)
	if err != nil {
		return 0, err
	}
	dirs = append(dirs, epochDirs...)
	removed := 0
	var expiryErrs []error
	for _, targetDir := range dirs {
		if err := ctx.Err(); err != nil {
			return removed, errors.Join(append(expiryErrs, err)...)
		}
		if cleanSkip != "" && filepath.Clean(targetDir) == cleanSkip {
			continue
		}
		n, dirErr := expireOldFilesInDir(ctx, targetDir, cutoff)
		removed += n
		if dirErr != nil {
			expiryErrs = append(expiryErrs, dirErr)
			if ctx.Err() != nil {
				break
			}
		}
	}
	return removed, errors.Join(expiryErrs...)
}

func expireOldFilesInDir(ctx context.Context, dir string, cutoff time.Time) (int, error) {
	dirEntries, err := os.ReadDir(dir)
	if err != nil {
		return 0, fmt.Errorf("reading evidence directory: %w", err)
	}

	removed := 0
	var expiryErrs []error
	for _, de := range dirEntries {
		if err := ctx.Err(); err != nil {
			return removed, errors.Join(append(expiryErrs, err)...)
		}
		if de.IsDir() {
			continue
		}
		name := de.Name()
		if !isEvidenceFile(name) {
			continue
		}
		if strings.HasSuffix(name, ".jsonl") {
			continue
		}
		info, err := de.Info()
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				expiryErrs = append(expiryErrs, fmt.Errorf("stat %s: %w", name, err))
			}
			continue
		}
		if info.ModTime().Before(cutoff) {
			path := filepath.Join(dir, name)
			// Collect the failure and keep going. Returning here let a single
			// unremovable entry, such as one planted symlink or one sidecar the
			// service cannot read, stop retention for every remaining file in
			// the directory. The result was a directory that silently stopped
			// pruning and could only be recovered by hand, which is the failure
			// this whole change set exists to prevent.
			removedFile, removeErr := removeExpiredEvidenceFile(path, cutoff)
			switch {
			case removeErr != nil:
				expiryErrs = append(expiryErrs, fmt.Errorf("%s: %w", name, removeErr))
			case removedFile:
				removed++
			}
		}
	}
	return removed, errors.Join(expiryErrs...)
}

// removeExpiredEvidenceFile deletes one aged sidecar.
//
// The handle is opened first and re-stated after locking, so the file being
// removed is confirmed to be the same aged regular file that was selected. That
// narrows the window between selection and deletion; it does not close it,
// because os.Remove unlinks by name. If another principal can rename entries in
// the evidence directory, the name can be pointed at a different inode after
// the check. The remaining defense is the directory itself: evidence
// directories are created 0o750 and owned by the service, so no other
// unprivileged principal can rename entries within them.
func removeExpiredEvidenceFile(path string, cutoff time.Time) (bool, error) {
	file, info, err := openRegularEvidenceFile(path, validateEvidenceFileAccess())
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	defer func() { _ = file.Close() }()
	locked, err := tryLockEvidenceFileForExpiry(file)
	if err != nil {
		return false, fmt.Errorf("locking evidence file for expiry: %w", err)
	}
	if !locked {
		return false, nil
	}
	after, err := file.Stat()
	if err != nil {
		return false, err
	}
	if !after.Mode().IsRegular() || !os.SameFile(info, after) || !after.ModTime().Before(cutoff) {
		return false, nil
	}
	if err := os.Remove(filepath.Clean(path)); err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// isEvidenceFile checks if a filename looks like an evidence file.
func isEvidenceFile(name string) bool {
	return strings.HasPrefix(name, "evidence-") &&
		(strings.HasSuffix(name, ".jsonl") || strings.HasSuffix(name, ".raw.enc"))
}

// EvidenceDirectoryHealth summarizes recorder file counts against bounded
// resume limits without parsing receipt contents.
type EvidenceDirectoryHealth struct {
	TotalEvidenceFiles     int
	MaxSessionFiles        int
	MaxSessionID           string
	WarningThreshold       int
	MaxFilesPerSession     int
	NearSessionFileLimit   bool
	OverSessionFileLimit   bool
	RetentionDays          int
	RetentionEnabled       bool
	RetentionEligibleFiles int
}

// EvidenceDirectoryHealthForDir returns file-count health for a recorder
// directory. retentionDays controls the eligible-old-file count for files the
// expirer is allowed to remove; zero preserves keep-forever semantics and
// reports no eligible files.
func EvidenceDirectoryHealthForDir(dir string, retentionDays int) (EvidenceDirectoryHealth, error) {
	health := EvidenceDirectoryHealth{
		WarningThreshold:   EvidenceFileWarningThreshold,
		MaxFilesPerSession: MaxEvidenceReadDirectoryEntries,
		RetentionDays:      retentionDays,
		RetentionEnabled:   retentionDays > 0,
	}
	directory, err := os.Open(filepath.Clean(dir))
	if err != nil {
		return health, fmt.Errorf("reading evidence directory: %w", err)
	}
	defer func() { _ = directory.Close() }()
	info, err := directory.Stat()
	if err != nil {
		return health, fmt.Errorf("reading evidence directory: %w", err)
	}
	dirEntries, err := directory.ReadDir(-1)
	if err != nil {
		return health, fmt.Errorf("reading evidence directory: %w", err)
	}
	// Name order decides which of two equally large sessions is reported.
	slices.SortFunc(dirEntries, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	if err := refuseReceiptDirectoryEntriesExcept(dir, dirEntries, EvidenceReadMode{}, heldShardCheck(info)); err != nil {
		return health, err
	}
	cutoff := time.Time{}
	if retentionDays > 0 {
		cutoff = time.Now().Add(-time.Duration(retentionDays) * 24 * time.Hour)
	}
	counts := make(map[string]int)
	for _, de := range dirEntries {
		if de.IsDir() {
			continue
		}
		name := de.Name()
		if !isEvidenceFile(name) {
			continue
		}
		health.TotalEvidenceFiles++
		if strings.HasSuffix(name, ".jsonl") {
			if sessionID, _, ok := ParseEvidenceFilename(name); ok {
				counts[sessionID]++
				if counts[sessionID] > health.MaxSessionFiles {
					health.MaxSessionFiles = counts[sessionID]
					health.MaxSessionID = sessionID
				}
			}
		}
		if retentionDays <= 0 {
			continue
		}
		if strings.HasSuffix(name, ".jsonl") {
			continue
		}
		info, infoErr := de.Info()
		if infoErr == nil && info.ModTime().Before(cutoff) {
			health.RetentionEligibleFiles++
		}
	}
	health.NearSessionFileLimit = health.MaxSessionFiles >= health.WarningThreshold
	health.OverSessionFileLimit = health.MaxSessionFiles > health.MaxFilesPerSession
	return health, nil
}

// ComputeFileHash computes SHA-256 of an evidence file for external verification.
func ComputeFileHash(path string) (string, error) {
	hash, err := computeEvidenceFileHashBounded(path, MaxEvidenceReadFileBytes)
	if err != nil {
		return "", fmt.Errorf("hashing file: %w", err)
	}
	return hash, nil
}

// maxCheckpointBound caps the checkpoint interval to a value that fits safely
// in uint64 on all platforms including 32-bit. Typed as uint64 to prevent
// overflow when compared against int on 32-bit architectures.
const maxCheckpointBound uint64 = 1 << 53

// safeUint64 converts a positive int to uint64, using fallback if non-positive.
func safeUint64(v, fallback int) uint64 {
	if v < 1 {
		v = fallback
	}
	uv := uint64(v) //nolint:gosec // G115: v is bounds-checked positive above
	if uv > maxCheckpointBound {
		return maxCheckpointBound
	}
	return uv
}

// FileCountVerdict renders the operator-facing sentence for an evidence
// directory's file-count health. Both the doctor and the runtime startup
// warning report the same contract, and formatting it in two places had already
// produced two different sentences pinned by two different tests. Returns an
// empty string when the count is below the warning threshold.
func (h EvidenceDirectoryHealth) FileCountVerdict() string {
	if !h.NearSessionFileLimit {
		return ""
	}
	if h.OverSessionFileLimit {
		return fmt.Sprintf(
			"evidence session %q has %d JSONL shard(s), over the %d-file evidence read cap; receipt emission is unaffected, but evidence view, serve and query refuse past this",
			h.MaxSessionID, h.MaxSessionFiles, h.MaxFilesPerSession)
	}
	return fmt.Sprintf(
		"evidence session %q has %d JSONL shard(s), near the %d-file evidence read cap; warning threshold is %d",
		h.MaxSessionID, h.MaxSessionFiles, h.MaxFilesPerSession, h.WarningThreshold)
}

// sanitizeEntryText replaces invalid UTF-8 in the entry's hashed text fields
// (SessionID is refused instead, because it also names the evidence file)
// the way encoding/json will when the entry is written. The hash covers these
// strings as raw bytes, so without this a single invalid byte makes the stored
// entry fail hash verification when it is read back.
func sanitizeEntryText(e *Entry) {
	for _, field := range []*string{&e.TraceID, &e.Type, &e.EventKind, &e.Transport, &e.Summary, &e.RawRef} {
		*field = jsonscan.ReplaceInvalidUTF8(*field)
	}
}

// NewWithScanner binds receipt redaction to one immutable detector generation.
// Arbitrary callbacks passed to New do not make this lifetime guarantee.
func NewWithScanner(cfg Config, sc *scanner.Scanner, key ed25519.PrivateKey) (*Recorder, error) {
	if cfg.Redact && sc == nil {
		return nil, errors.New("receipt redaction requires a scanner")
	}
	var rf RedactFunc
	if cfg.Redact {
		rf = sc.ScanTextForReceiptDLP
	}
	r, err := New(cfg, rf, key)
	if err != nil {
		return nil, err
	}
	r.receiptScanner = sc
	if cfg.Redact && !r.nop {
		// Content views scan many small texts per receipt; the quiet variant
		// keeps warn telemetry to the one request scan that owns it. The
		// scanner generation is immutable for this recorder's lifetime, so a
		// text it judged clean is remembered across receipts and requests.
		cached, err := receiptcontent.NewCachedDetector(sc.ScanTextForReceiptDLP, receiptcontent.DefaultCleanCacheEntries)
		if err != nil {
			_ = r.Close()
			return nil, err
		}
		cached.SetFragmentCleanProver(sc.ProveReceiptFragmentsClean)
		r.contentCache = cached
		r.contentDetector = nil
		r.contentScanSlots = make(chan struct{}, runtime.GOMAXPROCS(0))
	}
	return r, nil
}

// ReceiptContentCache returns the clean-result cache that owns this recorder's
// receipt content detector and exact clean-subsequence reuse, or nil when
// receipt redaction is disabled or the detector is not scanner-bound. The cache
// lives and dies with the recorder, so a reload that replaces the request
// scanner never changes it.
func (r *Recorder) ReceiptContentCache() *receiptcontent.CachedDetector {
	if r == nil || r.nop || !r.cfg.Redact {
		return nil
	}
	return r.contentCache
}

// ImmutableReceiptRedactor returns the recorder's redactor only when its
// detector lifetime is established, or when redaction is disabled.
func (r *Recorder) ImmutableReceiptRedactor() (RedactFunc, bool) {
	if r == nil {
		return nil, false
	}
	if !r.cfg.Redact {
		return nil, true
	}
	if r.receiptScanner == nil {
		return nil, false
	}
	return r.redactFn, true
}
