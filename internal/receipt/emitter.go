// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package receipt

import (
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
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	aelpkg "github.com/luckyPipewrench/pipelock/internal/ael"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/digestorigin"
	"github.com/luckyPipewrench/pipelock/internal/evidencename"
	"github.com/luckyPipewrench/pipelock/internal/jsonscan"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/redact"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
	"github.com/luckyPipewrench/pipelock/internal/verification"
)

// recorderEntryType is the recorder entry type for action receipts.
const (
	recorderEntryType               = "action_receipt"
	postureAvailabilityExtensionKey = "posture_proof_availability"
)

// recorderSessionID is the session ID used for all recorder entries from the emitter.
// The recorder pins to the first session ID it sees, so all entries must use the same value.
const recorderSessionID = recorder.DefaultSessionBase

// MetricsSink receives receipt-emission observability signals. The proxy's
// metrics package implements it; tests can supply a stub. A nil sink is a
// no-op so the emitter never depends on metrics being wired.
type MetricsSink interface {
	// RecordEmitFailure increments the receipt-emit-failure counter, labeled
	// by a bounded-cardinality reason string.
	RecordEmitFailure(reason string)
}

// HealthSnapshot is a nil-safe, mutex-consistent read of the live receipt
// emitter chain state for observability and self-audit consumers.
type HealthSnapshot struct {
	InitErr           bool
	ChainSeq          uint64
	PrevHash          string
	LastEmit          time.Time
	LastHeartbeat     time.Time
	HeartbeatObserved bool
	RootEmitted       bool
	RunNonce          string
}

// Emit-failure reason labels. Closed domain to keep metric cardinality bounded.
const (
	// FailReasonChainInit is the reason for failures that originate from a
	// chain that could not be initialized or resumed at construction time.
	FailReasonChainInit = "chain_init"
	// FailReasonSign is a signing failure.
	FailReasonSign = "sign"
	// FailReasonHash is a receipt-hash computation failure.
	FailReasonHash = "hash"
	// FailReasonMarshal is a receipt-marshal failure.
	FailReasonMarshal = "marshal"
	// FailReasonRecord is a recorder-write failure.
	FailReasonRecord = "record"
	// FailReasonAEL is a native AEL artifact emission failure.
	FailReasonAEL = "ael"
	// FailReasonSync is a recorder durability-sync failure.
	FailReasonSync = "sync"
	// FailReasonSealed is an emit attempt after the transcript root was emitted.
	FailReasonSealed = "sealed"
	// FailReasonContent: receipt content was refused by the content boundary
	// (a detector hit in an identity or joint view, or an exceeded bound).
	// The chain did not advance and the emitter stays healthy.
	FailReasonContent = "content"
	// FailReasonUnavailable is a required-receipt emission attempt when no
	// receipt emitter is configured. Best-effort receipt paths intentionally
	// remain silent when receipts are disabled; this reason is for fail-closed
	// require_receipts decisions only.
	FailReasonUnavailable = "unavailable"
	// FailReasonDurabilityInherited is a durable receipt refused or left
	// unconfirmed because an earlier sync on the same evidence stream failed.
	FailReasonDurabilityInherited = "durability_inherited"
)

// ErrExtensionMerge identifies a malformed or conflicting advisory extension.
// The signed action record is still valid without an extension, so callers
// that attach optional evidence can retry without it rather than drop the
// receipt altogether.
var ErrExtensionMerge = errors.New("receipt extension merge failed")

// ErrEmitterUnhealthy identifies a repeat refusal after a writer failure.
// The original error remains available through errors.Is.
var ErrEmitterUnhealthy = errors.New("receipt emitter unhealthy")

// ErrReceiptPostAdvance means the v1 chain position was consumed before its
// recorder write finished. A required group must stop admissions because the
// missing position cannot be safely retried on another shard.
var ErrReceiptPostAdvance = errors.New("receipt chain advanced before persistence failed")

// ErrReceiptNotAppended means the recorder refused the receipt before its
// chain position was consumed. Retrying on the same writer cannot duplicate it.
var ErrReceiptNotAppended = errors.New("receipt was not appended")

// Emitter produces signed action receipts and writes them to the flight recorder.
// It is safe for concurrent use - the underlying recorder handles its own locking.
type Emitter struct {
	receiptProducer        *receiptcontent.Producer
	recorder               *recorder.Recorder
	privKey                ed25519.PrivateKey
	configHash             atomic.Value // stores string; updated on hot reload
	principal              string
	actor                  string
	metrics                MetricsSink
	onReceipt              func(rcpt *Receipt)
	now                    func() time.Time
	initErr                error
	healthMu               sync.RWMutex
	healthErr              error
	beforeChainLockForTest func()
	runNonce               string
	nativeAEL              *aelpkg.Emitter
	groupBinding           *ReceiptGroupBinding

	// session is the recorder session ID this emitter records under. It
	// defaults to recorderSessionID for callers that do not set
	// EmitterConfig.Session (every production caller now sets it to a
	// process-unique run session minted by recorder.AcquireRunSession; tests
	// that construct an Emitter directly keep the historical literal
	// default). Every Record call in this file must use this field, never
	// the bare recorderSessionID constant, so a caller-supplied run session
	// is actually honored end to end.
	session string
	// priorSignerKeys is EmitterConfig.PriorSignerKeys: the different keys a
	// resumed tail may be signed by.
	priorSignerKeys []string
	// chainLink is the signed continuity link published at the first
	// receipt, or nil. Written once under chainMu.
	chainLink    *ChainLink
	recoverySeal *RecoverySeal
	// linked guards the one-time link attempt; see linkPredecessor.
	linked bool
	// notices receives operator-facing lines about cross-run linking.
	notices io.Writer

	// emissionGate lets ordinary durable receipts confirm outside chainMu
	// (read side, held until confirmed) while lifecycle records, transcript
	// roots, chain links and native AEL transitions (write side) wait until
	// every outstanding confirmation has finished. Always taken before chainMu.
	emissionGate   sync.RWMutex
	completionTail *emitCompletion
	inflightOnce   sync.Once
	inflight       chan struct{}

	// Chain state - mutex-protected, updated on each Emit.
	chainMu       sync.Mutex
	chainSeq      uint64
	chainPrevHash string
	// persistedSeq and persistedHash name the newest receipt known to be
	// written to the recorder: the resumed tail, then each receipt whose
	// record call succeeded. They differ from the chain head only after a
	// receipt's position was assigned and its write failed.
	persistedSeq  uint64
	persistedHash string
	// unconfirmedSeq names the first receipt whose write reached the file
	// but whose durable sync then failed. It is sticky like the stream
	// failure behind it: the chain can no longer be shown intact.
	unconfirmedSeq uint64
	unconfirmed    bool
	chainStart     time.Time // timestamp of first receipt
	chainEnd       time.Time // timestamp of most recent receipt
	rootEmitted    bool      // true after EmitTranscriptRoot; prevents duplicate roots
	closeEmitted   bool      // true after session_close; prevents duplicate closes
	closeErr       error     // sticky error for a written session_close whose durability confirmation failed
	openErr        error     // sticky error for a written session_open whose durability confirmation failed
	openNonce      string
	heartbeatBeat  uint64
	lastHeartbeat  time.Time

	// heartbeatSeconds is the configured heartbeat cadence (seconds) recorded
	// in the session_open record's Open.HeartbeatSeconds so a witness reading
	// the anchor learns the expected liveness interval without having to infer
	// it from observed heartbeat spacing. 0 means "not configured".
	heartbeatSeconds int

	postureBinding PostureBinding
	// postureAvailability is advisory runtime diagnosis, recorded only in the
	// unsigned top-level ext bag of session_open. It must never be used by
	// containment assessment or signature verification.
	postureAvailability string

	// pendingTransition is set by resumeChain when the on-disk tail was
	// signed by a DIFFERENT (but self-valid) key, meaning a legitimate key
	// rotation occurred. It is stamped onto the first receipt of the new
	// segment by the next Emit, then cleared. nil when there is no pending
	// segment boundary.
	pendingTransition *KeyTransition

	// hasPriorTail carries the on-disk tail observed by resumeChain for this
	// process run. SessionOpen uses it to distinguish restart-open receipts
	// from a first-chain bound genesis.
	hasPriorTail  bool
	priorTailSeq  uint64
	priorTailHash string

	sessionOpenEmitted bool
	durabilityBlocks   atomic.Uint64
}

// EmitterConfig holds the configuration for creating an Emitter.
type EmitterConfig struct {
	NativeCapacity *aelpkg.Capacity
	// StartupVerification reports and cancels successor history verification.
	// It is not retained by receipt emission or by a later startup.
	StartupVerification verification.Options
	Recorder            *recorder.Recorder
	PrivKey             ed25519.PrivateKey
	ConfigHash          string
	Principal           string
	Actor               string
	// Metrics, when non-nil, receives emit-failure observability signals.
	Metrics MetricsSink
	// OnReceipt, when non-nil, is invoked with a copy of each signed receipt
	// AFTER it has been durably recorded, in chain order (the call happens
	// under the chain mutex, so observers see receipts in the same order they
	// were written). It is an OBSERVER only: the durable JSONL evidence file
	// remains the source of truth, and a panicking or slow observer must not be
	// able to corrupt the chain. Implementations MUST NOT block (push to a
	// buffered channel and drop on overflow) and MUST NOT mutate the receipt.
	// The default (nil) is a no-op, so the batch evidence path is unchanged.
	// Used by the live playground stream to surface decisions in real time.
	OnReceipt func(rcpt *Receipt)
	// PostureBinding, when set, is copied into session_open so offline
	// containment assessment can bind a receipt chain to a signed posture
	// capsule and contained UID.
	PostureBinding PostureBinding
	// PostureAvailability is an advisory reason attached to the unsigned ext
	// bag of session_open. Unlike PostureBinding, it is not signed evidence.
	PostureAvailability string
	// HeartbeatSeconds is the configured heartbeat cadence in seconds. It is
	// recorded verbatim in the session_open record so a consumer can read the
	// expected liveness interval off the run anchor. 0 (the default) means the
	// cadence is unset / heartbeats disabled.
	HeartbeatSeconds int
	// Session is the recorder session ID this emitter records under. Every
	// production caller sets this to the SAME run session ID that
	// recorder.AcquireRunSession returned for cfg.Recorder, so every writer
	// sharing that recorder agrees on one session and the recorder's
	// one-session-per-recorder enforcement never sees a mismatch between
	// siblings. Empty defaults to the historical literal "proxy" so existing
	// direct-construction tests are unaffected.
	Session string
	// Notices receives operator-facing startup lines about cross-run chain
	// linking (for example a corrupt predecessor tail that was skipped).
	// Nil writes to os.Stderr.
	Notices io.Writer
	// PriorSignerKeys are the hex public keys this process has signed the
	// session's receipts with before this emitter, set by a reload that
	// rotates the signing key. More than one is possible: a reload whose
	// session_open was written but not confirmed leaves the new key on the
	// tail while the old emitter stays published. These are the only keys a
	// resumed tail may carry when it differs from PrivKey's: a tail signed by
	// any other key, even validly under its own embedded key, is refused.
	// Empty (every fresh start, where the session was just minted) accepts no
	// rotation.
	PriorSignerKeys []string
	// GroupBinding identifies this emitter's already published opening
	// manifest. It is nil for the legacy single-chain path.
	GroupBinding *ReceiptGroupBinding
}

// PostureBinding carries the signed posture-capsule fields that session_open
// records need for offline containment assessment.
type PostureBinding struct {
	CapsuleSHA256    string
	SignerKeyID      string
	ContainmentNonce string
	ContainedUID     string
}

// NewEmitter creates a receipt emitter. Returns nil if the recorder is nil
// or the private key is missing - callers can safely call Emit on a nil Emitter.
func NewEmitter(cfg EmitterConfig) *Emitter {
	if cfg.Recorder == nil {
		return nil
	}
	if len(cfg.PrivKey) != ed25519.PrivateKeySize {
		return nil
	}
	runNonce, nonceErr := newRunNonce()
	session := cfg.Session
	if session == "" {
		session = recorderSessionID
	}
	e := &Emitter{
		recorder:            cfg.Recorder,
		privKey:             cfg.PrivKey,
		principal:           cfg.Principal,
		actor:               cfg.Actor,
		metrics:             cfg.Metrics,
		onReceipt:           cfg.OnReceipt,
		now:                 time.Now,
		runNonce:            runNonce,
		chainPrevHash:       GenesisHash,
		postureBinding:      cfg.PostureBinding,
		postureAvailability: cfg.PostureAvailability,
		heartbeatSeconds:    cfg.HeartbeatSeconds,
		session:             session,
		priorSignerKeys:     slices.Clone(cfg.PriorSignerKeys),
	}
	e.configHash.Store(holdConfigHash(cfg.ConfigHash))
	if nonceErr != nil {
		e.initErr = fmt.Errorf("generate run nonce: %w", nonceErr)
		return e
	}
	// Retained content is refused here, at activation, rather than
	// discovered as a refusal of every later receipt.
	if err := validateRetainedContent(cfg.Recorder, cfg.Principal, cfg.Actor, cfg.ConfigHash, session); err != nil {
		e.initErr = err
		return e
	}
	base := session
	if b, ok := receiptcontent.SplitProvenRunSession(session); ok {
		base = b
	}
	e.receiptProducer = actionReceiptProducer.WithFixedValues(map[string][]string{
		"action_record.principal":                             {cfg.Principal},
		"action_record.actor":                                 {cfg.Actor},
		"action_record.session_control.open.recorder_session": {base},
	})
	if cfg.GroupBinding != nil {
		binding := *cfg.GroupBinding
		if err := validateEmitterGroupBinding(binding, session, cfg.PrivKey); err != nil {
			e.initErr = err
			return e
		}
		e.groupBinding = &binding
	}
	e.initErr = e.resumeChain()
	if e.initErr != nil {
		return e
	}
	e.notices = cfg.Notices
	if e.notices == nil {
		e.notices = os.Stderr
	}
	// Retry a pending seal for an opening already persisted by recovery.
	// Missing cross-run attestation must not block durable successor evidence.
	if e.hasPriorTail && cfg.Recorder.RecoveryPredecessor() != "" {
		e.chainMu.Lock()
		e.linkPredecessor()
		e.chainMu.Unlock()
	}
	e.nativeAEL = aelpkg.NewEmitter(cfg.Recorder, cfg.PrivKey, runNonce, cfg.HeartbeatSeconds, cfg.NativeCapacity)
	return e
}

func validateEmitterGroupBinding(binding ReceiptGroupBinding, session string, key ed25519.PrivateKey) error {
	base, ok := RunSessionBase(session)
	if !ok || !groupRunSession(base, binding.SessionID) || binding.SessionID != session ||
		!groupHex(binding.GroupID, 32) || binding.ShardIndex < 0 || binding.ShardIndex >= 32 ||
		!groupHex(binding.OpenManifestSHA256, 64) ||
		binding.SignerKey != hex.EncodeToString(key.Public().(ed25519.PublicKey)) ||
		(binding.PreviousGroupID == "") != (binding.PreviousOpenManifestSHA256 == "") {
		return errors.New("invalid receipt group binding for emitter session")
	}
	if binding.PreviousGroupID != "" &&
		(!groupHex(binding.PreviousGroupID, 32) || !groupHex(binding.PreviousOpenManifestSHA256, 64) || binding.PreviousGroupID == binding.GroupID) {
		return errors.New("invalid receipt group predecessor binding")
	}
	return nil
}

// linkPredecessor runs once, after this emitter's first receipt was recorded.
// When the emitter owns a brand-new run session, it
// publishes a signed link file continuing the most recent finished chain of
// the same base. The chain file itself never carries the link.
//
// It runs at the first receipt rather than at construction because the
// successor's evidence file only exists once something is written: a process
// that built its emitter and then failed to start would otherwise leave a
// link naming a successor that never existed, which verification reports as
// a dangling link.
//
// Link and recovery-seal failures leave the run unlinked without disabling
// emission. Pending recovery claims remain available for a later retry.
// The caller holds chainMu, including during construction; callbacks update
// chainLink and recoverySeal under that same lock.
func (e *Emitter) linkPredecessor() {
	if e.groupBinding != nil {
		return
	}
	predecessor := e.recorder.RecoveryPredecessor()
	if (predecessor == "" && (e.hasPriorTail || e.chainSeq != 1)) || e.recorder.Dir() == "" {
		return
	}
	base, ok := RunSessionBase(e.session)
	if !ok {
		return
	}
	req := linkRequest{
		dir:                  filepath.Clean(e.recorder.Dir()),
		base:                 base,
		self:                 e.session,
		privKey:              e.privKey,
		now:                  e.now(),
		notice:               e.notices,
		signerKeys:           append(slices.Clone(e.priorSignerKeys), hex.EncodeToString(e.privKey.Public().(ed25519.PublicKey))),
		onRecovery:           func(s *RecoverySeal) { e.recoverySeal = s },
		onRecoveryCheckpoint: e.recorder.WitnessRecoveredCheckpoint,
	}
	if predecessor != "" {
		seal, err := publishRecoverySeal(req, predecessor)
		if err != nil {
			_, _ = fmt.Fprintf(e.notices, "pipelock: receipt chain %s starts unlinked: recovery seal unavailable for %s: %v\n", e.session, predecessor, err)
			return
		}
		e.recoverySeal = seal
		e.recorder.AcknowledgeRecovery(predecessor, e.session)
		return
	}
	// Fresh starts can observe a predecessor signed by another operator key;
	// its self-consistency is checked here, and offline readers decide trust.
	req.signerKeys = nil
	link, err := publishPredecessorLink(req, e.observeTornTail)
	if err != nil {
		_, _ = fmt.Fprintf(e.notices, "pipelock: receipt chain %s starts unlinked: %v\n", e.session, err)
		return
	}
	e.chainLink = link
}

// ChainLink returns the continuity link this emitter published at its first
// receipt, or nil when the run is unlinked or has not emitted yet. Safe on a
// nil emitter.
func (e *Emitter) ChainLink() *ChainLink {
	if e == nil {
		return nil
	}
	e.emissionGate.Lock()
	defer e.emissionGate.Unlock()
	e.chainMu.Lock()
	defer e.chainMu.Unlock()
	if e.chainLink == nil {
		return nil
	}
	l := *e.chainLink
	return &l
}

// InitError returns the error (if any) that occurred while resuming the chain
// at construction time. A non-nil result means receipt emission is bricked for
// this emitter and Emit will return the wrapped error on every call. Callers
// should log this loudly once at startup with remediation guidance. Safe on a
// nil emitter.
func (e *Emitter) InitError() error {
	if e == nil {
		return nil
	}
	return e.initErr
}

// MarkUnhealthy bricks future emissions after a runtime receipt failure that
// makes the chain untrustworthy for required-receipt policy. Safe on nil.
func (e *Emitter) MarkUnhealthy(err error) {
	if e == nil || err == nil {
		return
	}
	e.healthMu.Lock()
	defer e.healthMu.Unlock()
	if e.healthErr == nil {
		e.healthErr = err
	}
}

// HealthError returns the first runtime health failure recorded by
// MarkUnhealthy. Safe on nil.
func (e *Emitter) HealthError() error {
	if e == nil {
		return nil
	}
	e.healthMu.RLock()
	defer e.healthMu.RUnlock()
	return e.healthErr
}

func (e *Emitter) HealthSnapshot() (HealthSnapshot, bool) {
	if e == nil {
		return HealthSnapshot{}, false
	}
	e.chainMu.Lock()
	defer e.chainMu.Unlock()
	return HealthSnapshot{
		InitErr:           e.initErr != nil,
		ChainSeq:          e.chainSeq,
		PrevHash:          e.chainPrevHash,
		LastEmit:          e.chainEnd,
		LastHeartbeat:     e.lastHeartbeat,
		HeartbeatObserved: !e.lastHeartbeat.IsZero(),
		RootEmitted:       e.rootEmitted,
		RunNonce:          e.runNonce,
	}, true
}

// TailObservation is one consistent view of a chain's head and its evidence
// file, taken under the chain lock. Receipts are written only while that lock
// is held, so the newest receipt in the first WriteEnd bytes of WriteFile (or
// in the session's earlier files) is exactly the persisted receipt.
type TailObservation struct {
	HealthSnapshot
	Session       string
	PersistedSeq  uint64
	PersistedHash string
	// Unconfirmed reports a receipt that was written but whose durable sync
	// failed; UnconfirmedSeq is its position.
	Unconfirmed    bool
	UnconfirmedSeq uint64
	WriteFile      string
	WriteEnd       int64
	WriteKnown     bool
}

// TailObservation returns the chain head and the recorder's write position
// for this emitter's session at the same instant. Nil-safe.
func (e *Emitter) TailObservation() (TailObservation, error) {
	if e == nil {
		return TailObservation{}, errors.New("receipt emitter unavailable")
	}
	e.chainMu.Lock()
	defer e.chainMu.Unlock()
	obs := TailObservation{
		HealthSnapshot: HealthSnapshot{
			InitErr:           e.initErr != nil,
			ChainSeq:          e.chainSeq,
			PrevHash:          e.chainPrevHash,
			LastEmit:          e.chainEnd,
			LastHeartbeat:     e.lastHeartbeat,
			HeartbeatObserved: !e.lastHeartbeat.IsZero(),
			RootEmitted:       e.rootEmitted,
			RunNonce:          e.runNonce,
		},
		Session:        e.session,
		PersistedSeq:   e.persistedSeq,
		PersistedHash:  e.persistedHash,
		Unconfirmed:    e.unconfirmed,
		UnconfirmedSeq: e.unconfirmedSeq,
	}
	name, end, ok, err := e.recorder.SessionWriteEnd(e.session)
	if err != nil {
		return TailObservation{}, fmt.Errorf("observe recorder write position: %w", err)
	}
	obs.WriteFile, obs.WriteEnd, obs.WriteKnown = name, end, ok
	return obs, nil
}

// ConfirmedTailObservation waits for outstanding emission confirmations before
// observing the tail. It releases the emission gate before returning; callers
// must not hold up writers while reading or publishing the observed prefix.
func (e *Emitter) ConfirmedTailObservation() (TailObservation, error) {
	if e == nil {
		return TailObservation{}, errors.New("receipt emitter unavailable")
	}
	e.emissionGate.Lock()
	defer e.emissionGate.Unlock()
	return e.TailObservation()
}

// Session returns the recorder session this emitter records under. Nil-safe.
func (e *Emitter) Session() string {
	if e == nil {
		return ""
	}
	return e.session
}

// SignerKeyHex returns the Ed25519 public key hex for receipts this emitter
// signs. It is used by reload code to distinguish a policy-only reload from a
// signer rotation without replacing a live emitter unnecessarily.
func (e *Emitter) SignerKeyHex() string {
	if e == nil || len(e.privKey) != ed25519.PrivateKeySize {
		return ""
	}
	return fmt.Sprintf("%x", e.privKey.Public().(ed25519.PublicKey))
}

// EmitOpts holds the per-decision context for emitting a receipt.
type EmitOpts struct {
	// RequireStorage reserves space for a required pre-forward decision.
	// On a buffered outcome it only marks the result as owed.
	RequireStorage bool `json:"-"`
	// A stream opening can reserve its result without signing an intent.
	// A terminal record can use the allowance for its own opening or
	// for the parent action that was refused before forwarding.
	ReserveResult          bool   `json:"-"`
	SettleResultFor        string `json:"-"`
	NativeLease            *aelpkg.Lease
	NativeTerminalLease    *aelpkg.Lease
	nativeEmitter          *Emitter
	resultOwner            *recorder.ReceiptOwner
	requiredHeartbeat      bool
	promptInjectionModeSet bool
	promptInjectionMode    string
	// ContentScanContext can cancel an ordinary action's content inspection.
	// Once the scan succeeds, the emission owns append and confirmation.
	ContentScanContext context.Context `json:"-"`
	// ShardIndex is selected once at admission and copied into later outcome,
	// failure-marker, and v2 emissions. It is runtime-only, never signed JSON.
	ShardIndex            int
	ShardSelected         bool
	ActionID              string
	ParentActionID        string
	Verdict               string
	Layer                 string
	Pattern               string
	Severity              string
	RedactionProfile      string
	RedactionReport       *redact.Report
	Shield                *ShieldSummary
	Transport             string
	Method                string
	Target                string
	RequestID             string
	Agent                 string
	SessionTaintLevel     string
	SessionContaminated   bool
	RecentTaintSources    []session.TaintSourceRef
	SessionTaskID         string
	SessionTaskLabel      string
	AuthorityKind         string
	TaintDecision         string
	TaintDecisionReason   string
	TaskOverrideApplied   bool
	ContractWinningSource string
	ContractLiveVerdict   string
	ContractPolicySources []string
	ContractRuleID        string
	ActiveManifestHash    string
	ContractHash          string
	ContractSelectorID    string
	ContractGeneration    uint64
	// Extension is an advisory JSON-object fragment placed in Receipt.Ext. It
	// remains deliberately outside the signed v1 schema and must never affect a
	// verdict; callers use it for facts the stable signed format cannot carry.
	Extension json.RawMessage
	// PolicyHash is the canonical SHA-256 policy hash for the resolved runtime
	// config snapshot that produced this decision. Both raw 64-character hex and
	// "sha256:"-labeled forms are accepted; action receipts normalize it to raw
	// hex. When non-empty it is stamped on the receipt in preference to the
	// emitter's mutable config-hash atomic, binding the receipt to the policy
	// that decided the request even if a hot reload has since advanced the live
	// policy. Callers with no request snapshot (session_open, non-proxy
	// emitters) leave it empty and fall back to the emitter's atomic.
	PolicyHash string

	DecisionPhase     string
	DeferID           string
	ResolutionPolicy  string
	ResolutionSource  string
	SessionID         string
	SessionIDOriginal string

	// MCP-specific fields
	ToolName  string
	MCPMethod string

	// SessionControl is set only for signed lifecycle control records such as
	// session_open. Ordinary action receipts leave it nil.
	SessionControl *SessionControl
}

// ErrSessionOpenAlreadyEmitted is returned when a process run tries to emit a
// second session_open. A restart gets a fresh Emitter and fresh run_nonce.
var ErrSessionOpenAlreadyEmitted = fmt.Errorf("session_open already emitted for this run")

const (
	sessionControlTransport = "receipt_session"
	sessionOpenTarget       = "pipelock://session/open"
	sessionHeartbeatTarget  = "pipelock://session/heartbeat"
	sessionCloseTarget      = "pipelock://session/close"
)

// EmitSessionOpen emits the signed session_open control receipt for this
// emitter process run. It is emitted DURABLY (fsync-confirmed before returning)
// because session_open is the run anchor that opens the chain and carries the
// posture-binding fields: the "durable evidence before mediated action"
// property must hold at least as strongly at the anchor as at the actions it
// precedes. On a durability failure the caller decides posture: under
// flight_recorder.require_receipts it fails closed (startup aborts / reload
// keeps the old config); otherwise the run continues with receipts marked
// UNVERIFIED, matching the existing session_open error handling.
func (e *Emitter) EmitSessionOpen() error {
	if e == nil {
		return nil
	}
	openNonce, err := newOpenNonce()
	if err != nil {
		e.recordFailure(FailReasonSign)
		return fmt.Errorf("generate open nonce: %w", err)
	}
	return e.EmitDurable(EmitOpts{
		ActionID:  NewActionID(),
		Verdict:   config.ActionAllow,
		Transport: sessionControlTransport,
		Target:    sessionOpenTarget,
		SessionControl: &SessionControl{
			Kind: SessionControlOpen,
			Open: &SessionOpen{
				RunNonce:             e.runNonce,
				OpenNonce:            openNonce,
				RecorderSession:      e.session,
				HeartbeatSeconds:     e.heartbeatSeconds,
				PolicyHash:           configHashString(e.configHash.Load()),
				SignerKeyEpoch:       fmt.Sprintf("%x", e.privKey.Public().(ed25519.PublicKey)),
				PostureCapsuleSHA256: e.postureBinding.CapsuleSHA256,
				PostureSignerKeyID:   e.postureBinding.SignerKeyID,
				ContainmentNonce:     e.postureBinding.ContainmentNonce,
				ContainedUID:         e.postureBinding.ContainedUID,
				GroupBinding:         e.groupBinding,
			},
		},
	})
}

// DurabilityBlocks returns the cumulative number of durable emits whose
// fsync confirmation failed and therefore blocked egress. Nil emitters report
// zero.
func (e *Emitter) DurabilityBlocks() uint64 {
	if e == nil {
		return 0
	}
	return e.durabilityBlocks.Load()
}

// EmitHeartbeat emits a best-effort signed heartbeat control receipt. The
// heartbeat snapshots the current chain head under chainMu via emitWithControl,
// before the heartbeat receipt itself advances the chain, so ChainHead and
// ChainSeqHead are a race-free pair.
//
// Heartbeats are intentionally NON-durable (emitWithControl durable=false).
// They are periodic liveness telemetry, not chain-integrity anchors: the durable
// session_open anchor and durable action receipts carry the integrity load, and
// the next heartbeat re-establishes liveness after a crash. An fsync per
// heartbeat interval would add I/O cost with no integrity benefit — losing a
// single heartbeat on crash is acceptable because the resulting gap is
// detectable in the chain and self-heals on the next beat.
func (e *Emitter) EmitHeartbeat() error {
	return e.emitHeartbeat(false)
}

// EmitRequiredHeartbeat stops admission before returning a pre-write
// reservation refusal. Existing leases can still record their outcomes.
func (e *Emitter) EmitRequiredHeartbeat() error {
	return e.emitHeartbeat(true)
}

func (e *Emitter) emitHeartbeat(required bool) error {
	if e == nil {
		return nil
	}
	return e.emitWithControl(EmitOpts{
		ActionID:          NewActionID(),
		Verdict:           config.ActionAllow,
		Transport:         sessionControlTransport,
		Target:            sessionHeartbeatTarget,
		requiredHeartbeat: required,
	}, false, func() (*SessionControl, error) {
		return &SessionControl{
			Kind:      SessionControlHeartbeat,
			Heartbeat: &SessionHeartbeat{},
		}, nil
	})
}

// Only a pre-append reservation refusal can request a drain. A write
// or sync failure must still take the runtime's immediate failure path.
func (e *Emitter) heartbeatReservationError(opts EmitOpts, err error) error {
	if opts.requiredHeartbeat && errors.Is(err, recorder.ErrReservation) && !errors.Is(err, recorder.ErrDurabilityInherited) {
		if capacity := e.NativeCapacity(); capacity != nil {
			capacity.Stop(err)
			return errors.Join(aelpkg.ErrCapacity, err)
		}
	}
	return err
}

// EmitSessionClose emits a signed session_close control receipt that seals the
// current pre-close chain tail. The compat transcript_root remains separate and
// should be emitted after this method so it anchors the chain including close.
//
// It is emitted DURABLY (fsync-confirmed before returning), mirroring
// EmitSessionOpen: session_close is the seal over the pre-close tail, so the
// "durable evidence before the chain is sealed" property must hold at least as
// strongly at the seal as at the actions it covers. The durable path composes
// with the buildControl closure — buildControl runs first under chainMu (and may
// return a nil control to no-op when the chain is empty or already
// sealed/closed), then the durable branch fsync-confirms the recorded receipt
// and surfaces recorder.ErrDurability on a confirmation failure exactly as
// EmitSessionOpen does. On such a failure the caller decides posture (fail
// closed under require_receipts, otherwise continue with the run marked
// UNVERIFIED).
func (e *Emitter) EmitSessionClose(closeReason string) error {
	if e == nil {
		return nil
	}
	return e.emitWithControl(EmitOpts{
		ActionID:  NewActionID(),
		Verdict:   config.ActionAllow,
		Transport: sessionControlTransport,
		Target:    sessionCloseTarget,
	}, true, func() (*SessionControl, error) {
		if e.closeEmitted && e.closeErr != nil {
			return nil, e.closeErr
		}
		if e.rootEmitted || e.closeEmitted || e.chainSeq == 0 {
			return nil, nil
		}
		return &SessionControl{
			Kind:  SessionControlClose,
			Close: &SessionClose{CloseReason: closeReason},
		}, nil
	})
}

// NativeCapacity returns the coordinator for this emitter's native stream.
func (e *Emitter) NativeCapacity() *aelpkg.Capacity {
	if e == nil {
		return nil
	}
	return e.nativeAEL.Capacity()
}

// ReserveNativeRecords holds the maximum encoded size of each record the
// mediated unit can owe. NewActionID returns canonical UUIDv7 text and
// ActionUnclassified is the longest valid class.
func (e *Emitter) ReserveNativeRecords(records int) (*aelpkg.Lease, error) {
	if e == nil {
		return nil, nil
	}
	return e.nativeAEL.Reserve(records, aelpkg.ActivityRecordLimit(len(ActionUnclassified), maxActionIDBytes))
}

// AdmitNative reserves native evidence space for the lifetime of a mediated
// unit. The shared stop remains in force across signed runs.
func (e *Emitter) AdmitNative(opts EmitOpts, records int) (EmitOpts, error) {
	select {
	case <-e.NativeCapacity().Stopped():
		return opts, aelpkg.ErrCapacity
	default:
	}
	if e == nil || !e.nativeAEL.Opened() || errors.Is(e.HealthError(), errEmitterRetired) {
		// An aborted replacement can leave the retired writer published.
		// Continue policy inspection so an existing denial keeps its reason.
		// Required effects still pass the receipt health gate before forwarding.
		return opts, nil
	}
	lease, err := e.ReserveNativeRecords(records)
	if err == nil || errors.Is(err, aelpkg.ErrUnavailable) {
		// A waived admission still routes warnings to the selected writer.
		opts.nativeEmitter = e
	}
	if err == nil {
		opts.NativeLease = lease
	}
	return opts, err
}

// ReserveNativeChild admits another unit on the same signed stream.
func (opts EmitOpts) ReserveNativeChild(records int) (EmitOpts, error) {
	lease, err := opts.NativeLease.Reserve(records)
	// A stream and each of its messages finish independently.
	opts.resultOwner = nil
	opts.NativeLease = lease
	opts.NativeTerminalLease = nil
	return opts, err
}

// ReserveNativeTerminal sets aside part of the admitted budget for terminal
// evidence. Supporting decisions cannot consume the terminal reservation.
func (opts EmitOpts) ReserveNativeTerminal() (EmitOpts, error) {
	// A terminal outcome, a stream close decision, and a failure marker.
	const terminalRecords = 3
	terminal, err := opts.NativeLease.Split(terminalRecords)
	if err != nil {
		opts.NativeLease.Release()
		return EmitOpts{}, err
	}
	opts.NativeTerminalLease = terminal
	return opts, nil
}

// WithResultOwner gives a single-phase admission a lifetime even when an
// embedded caller has no native lease. Paired replies can outlive the request
// and continue to use their own settlement path.
func (opts EmitOpts) WithResultOwner() EmitOpts {
	if opts.NativeLease == nil && opts.resultOwner == nil {
		opts.resultOwner = new(recorder.ReceiptOwner)
		opts.resultOwner.Retain()
	}
	return opts
}

// ReleaseNativeAdmission settles both parts of the unit's reservation.
func (opts EmitOpts) ReleaseNativeAdmission() {
	opts.NativeLease.Release()
	opts.NativeTerminalLease.Release()
	opts.resultOwner.Release()
}

// NativeTerminal routes standalone close or outcome evidence to its reserved
// slots. The returned options also keep any follow-up failure marker there.
func (opts EmitOpts) NativeTerminal() EmitOpts {
	if opts.NativeTerminalLease != nil {
		opts.NativeLease = opts.NativeTerminalLease
		opts.NativeTerminalLease = nil
	}
	return opts
}

// InheritAdmission routes a receipt to the shard and reservation for its unit.
func (opts EmitOpts) InheritAdmission(admission EmitOpts) EmitOpts {
	// A result can be reported through its stream's options. Keep the owner
	// of the message that reserved it.
	if opts.resultOwner == nil {
		opts.resultOwner = admission.resultOwner
	}
	if admission.ShardSelected {
		opts.ShardIndex = admission.ShardIndex
		opts.ShardSelected = true
	}
	if admission.NativeLease != nil {
		opts.NativeLease = admission.NativeLease
		opts.NativeTerminalLease = admission.NativeTerminalLease
		opts.nativeEmitter = admission.nativeEmitter
	}
	return opts
}

// Emit creates, signs, and records an action receipt for a proxy decision.
// The call is synchronous through the recorder mutex - same as recordDecision.
// Errors are returned but should be logged, not propagated to callers.
// Safe to call on a nil Emitter (no-op).
func (e *Emitter) Emit(opts EmitOpts) error {
	return e.emitWithControl(opts, false, nil)
}

// EmitDurable creates, signs, records, and fsync-confirms an action receipt for
// a proxy decision. Safe to call on a nil Emitter (no-op).
func (e *Emitter) EmitDurable(opts EmitOpts) error {
	return e.emitWithControl(opts, true, nil)
}

type lockedSessionControlBuilder func() (*SessionControl, error)

func (e *Emitter) emitWithControl(opts EmitOpts, durable bool, buildControl lockedSessionControlBuilder) error {
	if e == nil {
		return nil
	}
	if e.initErr != nil {
		e.recordFailure(FailReasonChainInit)
		return fmt.Errorf("resume receipt chain: %w", e.initErr)
	}
	if healthErr := e.HealthError(); healthErr != nil {
		e.recordFailure(FailReasonUnavailable)
		return fmt.Errorf("%w: %w", ErrEmitterUnhealthy, healthErr)
	}

	actionType := e.classifyAction(opts)
	sideEffect := SideEffectFromMethod(opts.Method)
	reversibility := ReversibilityFromMethod(opts.Method)

	// MCP tool calls have different classification paths
	if opts.MCPMethod != "" {
		sideEffect = sideEffectFromMCPAction(actionType)
		reversibility = ReversibilityUnknown
	}
	// PolicyHash precedence: a non-empty per-emission opts.PolicyHash is the
	// canonical policy hash of the config snapshot that actually decided this
	// request, so it wins over the emitter's mutable configHash atomic. The
	// atomic is updated on hot reload and can advance to the NEW policy while an
	// in-flight request decided under the OLD policy is still being receipted;
	// preferring the per-emission hash binds the receipt to the policy that made
	// the decision. Callers with no request snapshot (session_open, non-proxy
	// emitters) leave opts.PolicyHash empty and fall back to the atomic.
	policyHash := configHashString(e.configHash.Load())
	if opts.PolicyHash != "" {
		normalizedPolicyHash, normalizeErr := normalizeCanonicalPolicyHash(opts.PolicyHash)
		if normalizeErr != nil {
			e.recordFailure(FailReasonHash)
			return fmt.Errorf("policy hash override: %w", normalizeErr)
		}
		policyHash = normalizedPolicyHash
	}

	// Content is frozen and scanned BEFORE the chain lock: it does not depend
	// on chain state, so a slow or rejected scan never holds chainMu and a
	// content rejection never advances or poisons the chain. Lifecycle control
	// records are built under the lock and are validated there instead.
	tmpl := Receipt{Version: ReceiptVersion, ActionRecord: e.contentRecord(opts, actionType, sideEffect, reversibility, policyHash)}
	if len(bytes.TrimSpace(opts.Extension)) != 0 {
		var mergeErr error
		tmpl.Ext, mergeErr = mergeReceiptExtensions(nil, opts.Extension)
		if mergeErr != nil {
			e.recordFailure(FailReasonMarshal)
			return fmt.Errorf("%w: %w", ErrExtensionMerge, mergeErr)
		}
	}
	lifecycle := opts.SessionControl != nil || buildControl != nil
	var content *recorder.ContentScan
	if lifecycle {
		// Control records have fixed targets and use validate-or-fail scanning.
		reduceActionTargets(&tmpl.ActionRecord)
	} else {
		var scanErr error
		ctx := opts.ContentScanContext
		if ctx == nil {
			ctx = context.Background()
		}
		tmpl, content, scanErr = e.scanActionContent(ctx, tmpl)
		if scanErr != nil {
			if !IsContentScanCanceled(scanErr) {
				e.recordFailure(FailReasonContent)
			}
			return fmt.Errorf("validating receipt content: %w", scanErr)
		}
	}
	if e.beforeChainLockForTest != nil {
		e.beforeChainLockForTest()
	}

	// Lifecycle records see a chain with no unconfirmed receipts: they take
	// the gate exclusively, which waits for every ordinary emission still
	// confirming. Ordinary emissions share it until they are confirmed.
	if lifecycle {
		e.emissionGate.Lock()
		defer e.emissionGate.Unlock()
	} else {
		e.emissionGate.RLock()
		defer e.emissionGate.RUnlock()
	}
	deferred := durable && !lifecycle
	if deferred {
		release := e.acquireInflight()
		defer release()
	}

	// Chain integrity: lock covers stamp → sign → hash → append → advance.
	// The mutex must span from timestamp through append so concurrent Emit
	// calls produce monotonic timestamps in chain order. State advances before
	// recorder persistence so a failed Record leaves a detectable gap instead
	// of reusing the same prev_hash/seq and forking the chain. An ordinary
	// durable receipt confirms its durability after the lock is released; only
	// the append, never the confirmation wait, happens under it.
	e.chainMu.Lock()
	chainLocked := true
	defer func() {
		if chainLocked {
			e.chainMu.Unlock()
		}
	}()
	// Retirement can happen after the optimistic check above while this emit
	// waits for chainMu. Re-check under the chain lock so a call admitted before
	// signer rotation cannot append after the old native AEL run is closed.
	if healthErr := e.HealthError(); healthErr != nil {
		e.recordFailure(FailReasonUnavailable)
		return fmt.Errorf("%w: %w", ErrEmitterUnhealthy, healthErr)
	}
	if !lifecycle && opts.ContentScanContext != nil {
		if err := opts.ContentScanContext.Err(); err != nil {
			return fmt.Errorf("validating receipt content: %w", errors.Join(scanner.ErrTextDLPIncomplete, err))
		}
	}

	if e.rootEmitted {
		e.recordFailure(FailReasonSealed)
		return ErrChainSealed
	}
	if buildControl != nil {
		sessionControl, buildErr := buildControl()
		if buildErr != nil {
			return buildErr
		}
		if sessionControl == nil {
			return nil
		}
		opts.SessionControl = sessionControl
	}
	if e.closeEmitted {
		e.recordFailure(FailReasonSealed)
		return ErrChainSealed
	}
	sessionControl, chainPrevHash, err := e.prepareSessionControlLocked(opts.SessionControl)
	if err != nil {
		return err
	}

	// Only generated fields are added under the lock: the timestamp, the
	// chain position, the run nonce, a pending key transition and any
	// lifecycle control. The content projection of the final receipt must
	// equal the one scanned above, which BindReceiptContent re-derives.
	ar := tmpl.ActionRecord
	ar.Timestamp = e.now().UTC()
	ar.ChainPrevHash = chainPrevHash
	ar.ChainSeq = e.chainSeq
	ar.RunNonce = e.runNonce
	// pendingTransition is non-nil only on the first receipt of a new
	// segment opened by resumeChain after a legitimate key rotation. It is
	// bound into the signed record so the segment boundary is provable from
	// this receipt alone, then cleared after a successful write.
	ar.KeyTransition = e.pendingTransition
	ar.SessionControl = sessionControl

	rcpt, err := Sign(ar, e.privKey)
	if err != nil {
		e.recordFailure(FailReasonSign)
		return fmt.Errorf("signing receipt: %w", err)
	}
	rcpt.Ext = tmpl.Ext
	if isSessionOpenControl(sessionControl) && e.postureAvailability != "" {
		rcpt.Ext, err = mergePostureAvailabilityExtension(rcpt.Ext, e.postureAvailability)
		if err != nil {
			e.recordFailure(FailReasonMarshal)
			return fmt.Errorf("marshaling posture availability extension: %w", err)
		}
	}

	receiptJSON, receiptHash, err := marshalAndHash(rcpt)
	if err != nil {
		e.recordFailure(FailReasonHash)
		return fmt.Errorf("hashing receipt: %w", err)
	}

	if lifecycle {
		// Lifecycle controls are validate-or-fail: never redacted, and a
		// refusal reports no success.
		rep, cs, scanErr := e.recorder.ScanReceiptContent(context.Background(), e.contentProducer(), receiptJSON)
		if scanErr == nil && cs == nil {
			scanErr = rep.Err()
		}
		if scanErr != nil {
			e.recordFailure(FailReasonContent)
			return fmt.Errorf("validating receipt content: %w", scanErr)
		}
		content = cs
	}
	scan, err := e.recorder.BindReceiptContent(content, e.contentProducer(), receiptJSON)
	if err != nil {
		e.recordFailure(FailReasonRecord)
		return fmt.Errorf("validating signed receipt for recording: %w", err)
	}

	openControl := isSessionOpenControl(sessionControl)
	closeControl := isSessionCloseControl(sessionControl)
	native, prepareErr := e.prepareNativeAEL(ar, sessionControl, opts.NativeLease)
	if errors.Is(prepareErr, recorder.ErrReservation) || errors.Is(prepareErr, aelpkg.ErrCapacity) || errors.Is(prepareErr, aelpkg.ErrRecordTooLarge) || errors.Is(prepareErr, aelpkg.ErrInvalidLease) {
		e.recordFailure(FailReasonAEL)
		emitErr := fmt.Errorf("emitting native AEL record: %w", prepareErr)
		// A refused admission can recover. A required result is already
		// owed and this refusal leaves no gap in the signed sequence.
		if (durable || opts.RequireStorage) && opts.storageResultFor() != "" && errors.Is(prepareErr, recorder.ErrReservation) {
			e.MarkUnhealthy(emitErr)
		}
		return e.heartbeatReservationError(opts, emitErr)
	}
	defer native.Cancel()
	scan.Storage = opts.StorageRequest()
	if opts.requiredHeartbeat {
		scan.Storage = recorder.RequiredHeartbeat()
	}
	if opts.RequireStorage && durable && opts.storageResultFor() == "" {
		if prepareErr != nil {
			// The native writer itself is broken, not short of space. Stop
			// admission as an append failure would, before v1 advances.
			e.recordFailure(FailReasonAEL)
			emitErr := fmt.Errorf("preparing required native evidence: %w", prepareErr)
			e.MarkUnhealthy(emitErr)
			return emitErr
		}
		if err := native.ReserveStorage(); err != nil {
			e.recordFailure(FailReasonAEL)
			return fmt.Errorf("%w: %w", ErrReceiptNotAppended, err)
		}
	}
	appendNative := func(durable bool) error {
		if prepareErr != nil {
			return prepareErr
		}
		return native.Append(durable)
	}

	entry := recorder.Entry{
		SessionID: e.session,
		Type:      recorderEntryType,
		EventKind: string(ar.ActionType),
		// Mirror fields come from the signed record, never from opts: the
		// recorder refuses an entry whose mirror differs from the producer's
		// derivation of the exact detail.
		Transport: ar.Transport,
		Summary:   fmt.Sprintf("receipt: %s %s %s", ar.Verdict, ar.ActionType, ar.Transport),
		Detail:    json.RawMessage(receiptJSON),
	}
	advanced := false
	advance := func() {
		// The recorder calls this after the exact line passes its size
		// check, immediately before writing. Any later failure leaves a
		// detectable gap rather than reusing this receipt chain position.
		advanced = true
		e.chainPrevHash = receiptHash
		if e.chainSeq == 0 {
			e.chainStart = ar.Timestamp
		}
		e.chainEnd = ar.Timestamp
		e.chainSeq++
		e.pendingTransition = nil
	}
	var recordErr error
	var ticket *recorder.DurableTicket
	switch {
	case deferred:
		ticket, recordErr = e.recorder.AppendDurableWithReceiptScanPreAdvance(entry, &scan, advance)
	case durable:
		recordErr = e.recorder.RecordDurableWithReceiptScanPreAdvance(entry, &scan, advance)
	default:
		recordErr = e.recorder.RecordWithReceiptScanPreAdvance(entry, &scan, advance)
	}
	if ticket != nil {
		// The append succeeded, so the receipt is in the file; its sync is
		// confirmed after the lock is released.
		e.persistedSeq, e.persistedHash = ar.ChainSeq, receiptHash
		if !e.linked {
			e.linked = true
			e.linkPredecessor()
		}
		pending := deferredDurableEmission{rcpt: rcpt, ticket: ticket}
		// The AEL record is appended in the same order as its receipt; its
		// sync is reserved here and confirmed with the receipt's.
		if aelErr := appendNative(false); aelErr != nil {
			pending.aelErr = fmt.Errorf("emitting native AEL record: %w", aelErr)
		} else if e.nativeAEL != nil && e.sessionOpenEmitted {
			pending.waitAEL, aelErr = e.nativeAEL.ReserveDurability()
			if aelErr != nil {
				pending.aelErr = fmt.Errorf("emitting native AEL record: %w", aelErr)
			}
		}
		if pending.aelErr != nil {
			e.recordFailure(FailReasonAEL)
			e.MarkUnhealthy(pending.aelErr)
		}
		pending.completion = e.nextCompletionLocked()
		chainLocked = false
		e.chainMu.Unlock()
		return e.confirmDeferred(pending)
	}
	if recordErr != nil {
		if !advanced {
			if errors.Is(recordErr, recorder.ErrDurabilityInherited) {
				e.recordFailure(FailReasonDurabilityInherited)
			} else {
				e.recordFailure(FailReasonRecord)
			}
			emitErr := fmt.Errorf("recording receipt before chain advance: %w: %w", ErrReceiptNotAppended, recordErr)
			return e.heartbeatReservationError(opts, emitErr)
		}
		// A failed first write may leave no successor chain at all. Never
		// claim its predecessor; later attempts have advanced chain state
		// and cannot make this failed first position valid.
		e.linked = true
		emitErr := fmt.Errorf("recording receipt: %w", recordErr)
		// Persist failed AFTER the chain state advanced (advance-before-persist,
		// above). For the single-shot control receipts (open/close) mark the guard
		// "emitted" only when the receipt bytes actually reached disk — i.e. the
		// write succeeded but a later checkpoint/rotation/sync-confirm step failed
		// (receiptHashRecorded reads the evidence back to confirm). Then the record
		// exists and a retry must NOT duplicate it. If the bytes did NOT reach disk
		// (the write itself failed), leave the guard unset so a retry can re-emit;
		// the failed attempt left a detectable gap, and suppressing the retry would
		// instead let a transcript root seal a MISSING open/close as if present
		// (fail-open). Confirming on disk keeps this path fail-closed.
		if openControl && e.receiptHashRecorded(receiptHash) {
			e.sessionOpenEmitted = true
			e.openNonce = sessionControl.Open.OpenNonce
			if e.nativeAEL != nil {
				e.MarkUnhealthy(emitErr)
			}
			if durable && errors.Is(recordErr, recorder.ErrDurability) {
				e.openErr = emitErr
			}
		}
		if closeControl && e.receiptHashRecorded(receiptHash) {
			e.closeEmitted = true
			if durable && errors.Is(recordErr, recorder.ErrDurability) {
				e.closeErr = emitErr
			}
		}
		if durable && errors.Is(recordErr, recorder.ErrDurability) {
			e.durabilityBlocks.Add(1)
			e.recordFailure(FailReasonSync)
		} else {
			e.recordFailure(FailReasonRecord)
		}
		return fmt.Errorf("%w: %w", ErrReceiptPostAdvance, emitErr)
	}
	e.persistedSeq, e.persistedHash = ar.ChainSeq, receiptHash
	if !e.linked {
		e.linked = true
		e.linkPredecessor()
	}
	if err := appendNative(durable); err != nil {
		e.recordFailure(FailReasonAEL)
		emitErr := fmt.Errorf("emitting native AEL record: %w", err)
		// The receipt is already persisted and its chain position consumed. Do not
		// advertise lifecycle success, and quarantine the emitter so a retry cannot
		// duplicate that receipt while the paired AEL stream is unhealthy.
		e.MarkUnhealthy(emitErr)
		return emitErr
	}
	if openControl {
		e.sessionOpenEmitted = true
		e.openNonce = sessionControl.Open.OpenNonce
	}
	if closeControl {
		e.closeEmitted = true
	}
	if sessionControl != nil && sessionControl.Kind == SessionControlHeartbeat {
		e.lastHeartbeat = ar.Timestamp
	}

	// Notify the observer (if any) AFTER the receipt is recorded, so a
	// streamed decision can never appear before it exists on disk, and in
	// chain order. An ordinary receipt may follow durable receipts still
	// confirming, so it takes a completion slot behind them; a lifecycle
	// record holds the gate exclusively and has none ahead of it. A copy is
	// passed so the observer cannot mutate emitter state, and the observer is
	// contractually non-blocking (see EmitterConfig.OnReceipt).
	if !lifecycle {
		completion := e.nextCompletionLocked()
		chainLocked = false
		e.chainMu.Unlock()
		return e.finishCompletion(completion, rcpt, nil, false)
	}
	if e.onReceipt != nil {
		rc := rcpt
		e.onReceipt(&rc)
	}

	return nil
}

func mergeReceiptExtensions(existing, incoming json.RawMessage) (json.RawMessage, error) {
	fields := make(map[string]json.RawMessage)
	for label, value := range map[string]json.RawMessage{"existing": existing, "incoming": incoming} {
		if len(bytes.TrimSpace(value)) == 0 {
			continue
		}
		if err := jsonscan.RejectDuplicateKeys(value); err != nil {
			return nil, fmt.Errorf("invalid %s extension: %w", label, err)
		}
		var decoded map[string]json.RawMessage
		if err := json.Unmarshal(value, &decoded); err != nil {
			return nil, fmt.Errorf("decode %s extension: %w", label, err)
		}
		if decoded == nil {
			return nil, fmt.Errorf("%s extension must be a JSON object", label)
		}
		for key, field := range decoded {
			if _, exists := fields[key]; exists {
				return nil, fmt.Errorf("duplicate extension key %q", key)
			}
			fields[key] = field
		}
	}
	merged, err := json.Marshal(fields)
	if err != nil {
		return nil, fmt.Errorf("encode merged extensions: %w", err)
	}
	return merged, nil
}

func mergePostureAvailabilityExtension(ext json.RawMessage, value string) (json.RawMessage, error) {
	fields := make(map[string]json.RawMessage)
	if len(bytes.TrimSpace(ext)) != 0 {
		if err := jsonscan.RejectDuplicateKeys(ext); err != nil {
			return nil, fmt.Errorf("invalid existing extension: %w", err)
		}
		if err := json.Unmarshal(ext, &fields); err != nil {
			return nil, fmt.Errorf("decode existing extension: %w", err)
		}
		if fields == nil {
			return nil, errors.New("existing extension must be a JSON object")
		}
	}

	if current, ok := fields[postureAvailabilityExtensionKey]; ok {
		var currentValue string
		if err := json.Unmarshal(current, &currentValue); err != nil {
			return nil, fmt.Errorf("existing extension key %q must be a string: %w", postureAvailabilityExtensionKey, err)
		}
		if currentValue != value {
			return nil, fmt.Errorf("existing extension key %q conflicts with value %q", postureAvailabilityExtensionKey, value)
		}
		return ext, nil
	}

	encodedValue, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("encode extension value: %w", err)
	}
	fields[postureAvailabilityExtensionKey] = encodedValue
	merged, err := json.Marshal(fields)
	if err != nil {
		return nil, fmt.Errorf("encode merged extension: %w", err)
	}
	return merged, nil
}

func (e *Emitter) prepareNativeAEL(ar ActionRecord, control *SessionControl, lease *aelpkg.Lease) (*aelpkg.PreparedRecord, error) {
	if e.nativeAEL == nil {
		return nil, nil
	}
	if control != nil {
		switch control.Kind {
		case SessionControlOpen:
			return e.nativeAEL.PrepareOpen()
		case SessionControlHeartbeat:
			if !e.sessionOpenEmitted {
				return nil, nil
			}
			return e.nativeAEL.PrepareHeartbeat()
		case SessionControlClose:
			if !e.sessionOpenEmitted {
				return nil, nil
			}
			return e.nativeAEL.PrepareClose()
		}
	}
	// Receipt emitters are also used directly by compatibility tools and unit
	// callers that do not establish a process lifecycle. Native AEL is emitted
	// only for a run with an explicit open record; production runtimes always
	// open the session before mediating traffic.
	if !e.sessionOpenEmitted {
		return nil, nil
	}
	if len(ar.ActionID) > maxActionIDBytes {
		return nil, fmt.Errorf("%w: action_id exceeds %d bytes", aelpkg.ErrRecordTooLarge, maxActionIDBytes)
	}
	direction := "internal"
	switch ar.ActionType {
	case ActionRead:
		direction = "in"
	case ActionWrite, ActionDelegate, ActionSpend, ActionCommit, ActionActuate:
		direction = "out"
	}
	return e.nativeAEL.PrepareActivity(aelpkg.Activity{
		Class:     string(ar.ActionType),
		ID:        ar.ActionID,
		Direction: direction,
	}, lease)
}

// CloseNativeAEL closes this emitter's native AEL run when the proxy replaces
// the receipt emitter during a live signer rotation. The receipt chain records
// its existing key-transition boundary on the replacement emitter; AEL uses an
// explicit close/open pair because each signing key owns a separate run.
func (e *Emitter) CloseNativeAEL() error {
	if e == nil {
		return nil
	}
	e.emissionGate.Lock()
	defer e.emissionGate.Unlock()
	e.chainMu.Lock()
	defer e.chainMu.Unlock()
	if e.nativeAEL == nil || !e.nativeAEL.Opened() {
		return nil
	}
	if err := e.nativeAEL.EmitClose(); err != nil {
		e.recordFailure(FailReasonAEL)
		return fmt.Errorf("closing native AEL run: %w", err)
	}
	return nil
}

// AbortNativeAEL releases a staged native emitter that will not be published.
func (e *Emitter) AbortNativeAEL() error {
	if e == nil || e.nativeAEL == nil {
		return nil
	}
	return e.nativeAEL.Abort()
}

var errEmitterRetired = errors.New("receipt emitter retired after signer rotation")

// RetireNativeAEL atomically closes the native run and bricks this emitter so
// stale calls cannot append receipts after key rotation. An optional snapshot
// rejects retirement when the chain advanced during replacement staging.
func (e *Emitter) RetireNativeAEL(expected ...HealthSnapshot) error {
	if e == nil {
		return nil
	}
	e.emissionGate.Lock()
	defer e.emissionGate.Unlock()
	e.chainMu.Lock()
	defer e.chainMu.Unlock()
	if len(expected) != 0 && (expected[0].ChainSeq != e.chainSeq || expected[0].PrevHash != e.chainPrevHash) {
		return errors.New("receipt chain advanced during rotation staging")
	}
	if e.nativeAEL != nil && e.nativeAEL.Opened() {
		if err := e.nativeAEL.EmitCloseIfIdle(); err != nil {
			if errors.Is(err, aelpkg.ErrActiveAdmission) {
				return err
			}
			e.recordFailure(FailReasonAEL)
			closeErr := fmt.Errorf("closing native AEL run: %w", err)
			e.MarkUnhealthy(closeErr)
			return closeErr
		}
	}
	e.MarkUnhealthy(errEmitterRetired)
	return nil
}

func (e *Emitter) prepareSessionControlLocked(in *SessionControl) (*SessionControl, string, error) {
	chainPrevHash := e.chainPrevHash
	if in == nil {
		return nil, chainPrevHash, nil
	}
	if in.Kind == SessionControlHeartbeat {
		e.heartbeatBeat++
		return &SessionControl{
			Kind: SessionControlHeartbeat,
			Heartbeat: &SessionHeartbeat{
				RunNonce:         e.runNonce,
				OpenNonce:        e.openNonce,
				Beat:             e.heartbeatBeat,
				ChainHead:        e.chainPrevHash,
				ChainSeqHead:     PreviousChainSeq(e.chainSeq),
				HeartbeatTime:    e.now().UTC().Format(time.RFC3339Nano),
				FsyncErrorsGated: e.recorder.FsyncErrorsGated(),
				DurabilityBlocks: e.DurabilityBlocks(),
			},
		}, chainPrevHash, nil
	}
	if in.Kind == SessionControlClose {
		closeReason := ""
		if in.Close != nil {
			closeReason = in.Close.CloseReason
		}
		return &SessionControl{
			Kind: SessionControlClose,
			Close: &SessionClose{
				RunNonce:         e.runNonce,
				OpenNonce:        e.openNonce,
				FinalSeq:         e.chainSeq,
				RootHash:         e.chainPrevHash,
				ReceiptCount:     e.chainSeq + 1,
				CloseReason:      closeReason,
				FsyncErrorsGated: e.recorder.FsyncErrorsGated(),
				DurabilityBlocks: e.DurabilityBlocks(),
			},
		}, chainPrevHash, nil
	}
	if !isSessionOpenControl(in) {
		return cloneSessionControl(in), chainPrevHash, nil
	}
	if e.sessionOpenEmitted {
		if e.openErr != nil {
			return nil, "", e.openErr
		}
		e.recordFailure(FailReasonRecord)
		return nil, "", ErrSessionOpenAlreadyEmitted
	}

	out := cloneSessionControl(in)
	open := out.Open
	open.RunNonce = e.runNonce
	open.RecorderSession = e.session
	open.PolicyHash = configHashString(e.configHash.Load())
	open.SignerKeyEpoch = fmt.Sprintf("%x", e.privKey.Public().(ed25519.PublicKey))
	open.ChainOpenSeq = e.chainSeq

	if e.hasPriorTail {
		open.PriorChainHead = e.priorTailHash
		open.PriorChainSeq = e.priorTailSeq
		open.GenesisHash = ""
		return out, chainPrevHash, nil
	}

	if e.chainSeq == 0 && e.chainPrevHash == GenesisHash {
		open.GenesisHash = ""
		genesis := ComputeSessionOpenGenesis(*open)
		open.GenesisHash = genesis
		chainPrevHash = genesis
	}
	return out, chainPrevHash, nil
}

func isSessionOpenControl(in *SessionControl) bool {
	return in != nil && in.Kind == SessionControlOpen && in.Open != nil
}

func isSessionCloseControl(in *SessionControl) bool {
	return in != nil && in.Kind == SessionControlClose && in.Close != nil
}

func cloneSessionControl(in *SessionControl) *SessionControl {
	if in == nil {
		return nil
	}
	out := *in
	if in.Open != nil {
		open := *in.Open
		out.Open = &open
	}
	if in.Heartbeat != nil {
		heartbeat := *in.Heartbeat
		out.Heartbeat = &heartbeat
	}
	if in.Close != nil {
		closeRecord := *in.Close
		out.Close = &closeRecord
	}
	return &out
}

func (e *Emitter) receiptHashRecorded(wantHash string) bool {
	if e == nil || e.recorder == nil || wantHash == "" {
		return false
	}
	files, err := recorderFiles(e.recorder.Dir(), e.session)
	if err != nil {
		return false
	}
	for _, file := range files {
		entries, readErr := recorder.ReadHistoryEntries(file)
		if readErr != nil {
			continue
		}
		for _, entry := range entries {
			if entry.Type != recorderEntryType {
				continue
			}
			raw, rawErr := receiptBytesFromEntry(entry)
			if rawErr != nil {
				continue
			}
			hash := sha256.Sum256(raw)
			if hex.EncodeToString(hash[:]) == wantHash {
				return true
			}
		}
	}
	return false
}

// recordFailure increments the emit-failure metric for reason when a sink is
// wired. Safe with a nil sink.
func (e *Emitter) recordFailure(reason string) {
	if e == nil || e.metrics == nil {
		return
	}
	e.metrics.RecordEmitFailure(reason)
}

// UpdateConfigHash sets the config hash for new receipts. Called on hot reload.
// Safe for concurrent use with Emit - uses atomic.Value internally.
func (e *Emitter) UpdateConfigHash(hash string) {
	if e == nil {
		return
	}
	e.configHash.Store(holdConfigHash(hash))
}

// heldConfigHash is the emitter's config hash. When the hash is one this
// process computed, the emitter holds its origin for as long as it stamps
// the hash, so the hash stays excluded from receipt content however long
// the emitter outlives the Config that computed it.
type heldConfigHash struct {
	hash   string
	origin digestorigin.Digest
}

func holdConfigHash(hash string) heldConfigHash {
	origin, _ := digestorigin.Retain(strings.TrimPrefix(hash, canonicalPolicyHashLabel))
	return heldConfigHash{hash: hash, origin: origin}
}

func (e *Emitter) classifyAction(opts EmitOpts) ActionType {
	if opts.MCPMethod != "" {
		return ClassifyMCPTool(opts.ToolName, opts.MCPMethod)
	}
	if opts.Method != "" {
		return ClassifyHTTP(opts.Method)
	}
	return ActionUnclassified
}

func (e *Emitter) actorLabel(opts EmitOpts) string {
	if opts.Agent != "" {
		return opts.Agent
	}
	return e.actor
}

// sideEffectFromMCPAction maps action types to side-effect classes for MCP.
func sideEffectFromMCPAction(at ActionType) SideEffectClass {
	switch at {
	case ActionRead:
		return SideEffectExternalRead
	case ActionWrite, ActionCommit:
		return SideEffectExternalWrite
	case ActionDelegate:
		return SideEffectExternalWrite
	case ActionSpend:
		return SideEffectFinancial
	case ActionActuate:
		return SideEffectPhysical
	default:
		return SideEffectNone
	}
}

// transcriptRootEntryType is the recorder entry type for transcript roots.
const transcriptRootEntryType = "transcript_root"

// ErrRootAlreadyEmitted is returned when EmitTranscriptRoot is called more
// than once. Transcript roots are single-shot to prevent conflicting roots.
var ErrRootAlreadyEmitted = fmt.Errorf("transcript root already emitted")

// ErrChainSealed is returned when Emit is called after EmitSessionClose or
// EmitTranscriptRoot. Once a session close or transcript root is emitted,
// the chain is sealed and no more receipts can be added.
var ErrChainSealed = fmt.Errorf("chain sealed: session close or transcript root already emitted")

// EmitTranscriptRoot computes and records the transcript root for the current chain.
// Single-shot: returns ErrRootAlreadyEmitted on subsequent calls. This prevents
// an attacker from emitting multiple conflicting roots for the same session.
// Safe to call on a nil Emitter (no-op).
func (e *Emitter) EmitTranscriptRoot(sessionID string) error {
	if e == nil {
		return nil
	}
	if e.initErr != nil {
		e.recordFailure(FailReasonChainInit)
		return fmt.Errorf("resume receipt chain: %w", e.initErr)
	}

	e.emissionGate.Lock()
	defer e.emissionGate.Unlock()
	e.chainMu.Lock()
	defer e.chainMu.Unlock()

	if e.rootEmitted {
		return ErrRootAlreadyEmitted
	}

	if e.chainSeq == 0 {
		return nil // no receipts emitted
	}

	root := TranscriptRoot{
		SessionID:    sessionID,
		FinalSeq:     e.chainSeq - 1,
		RootHash:     e.chainPrevHash,
		ReceiptCount: e.chainSeq,
		StartTime:    e.chainStart,
		EndTime:      e.chainEnd,
	}

	// The root is validate-or-fail: a refusal leaves rootEmitted unset and
	// reports no seal. Generic redaction never replaces a root's detail.
	rootJSON, err := json.Marshal(root)
	if err != nil {
		return fmt.Errorf("marshal transcript root: %w", err)
	}
	scan, err := e.recorder.BindLifecycleContent(transcriptRootProducer, rootJSON)
	if err != nil {
		e.recordFailure(FailReasonContent)
		return fmt.Errorf("validating transcript root: %w", err)
	}
	outer, _ := transcriptRootOuter(rootJSON)
	if err := e.recorder.RecordWithReceiptScan(recorder.Entry{
		SessionID: e.session,
		Type:      outer.Type,
		EventKind: outer.EventKind,
		Summary:   outer.Summary,
		Detail:    json.RawMessage(rootJSON),
	}, scan); err != nil {
		return fmt.Errorf("recording transcript root: %w", err)
	}

	e.rootEmitted = true
	return nil
}

// configHashString safely extracts the hash from an atomic.Value.
// Returns empty string if the value is nil or holds no hash.
func configHashString(v any) string {
	switch h := v.(type) {
	case heldConfigHash:
		return h.hash
	case string:
		return h
	}
	return ""
}

const canonicalPolicyHashLabel = "sha256:"

func normalizeCanonicalPolicyHash(value string) (string, error) {
	if value == "" {
		return "", nil
	}
	if strings.TrimSpace(value) != value {
		return "", fmt.Errorf("must not contain leading or trailing whitespace")
	}
	value = strings.TrimPrefix(value, canonicalPolicyHashLabel)
	if len(value) != sha256.Size*2 {
		return "", fmt.Errorf("must be a %d-character SHA-256 hex digest", sha256.Size*2)
	}
	for i := range len(value) {
		c := value[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			continue
		}
		return "", fmt.Errorf("must be lowercase SHA-256 hex")
	}
	return value, nil
}

func newRunNonce() (string, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(nonce[:]), nil
}

func newOpenNonce() (string, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(nonce[:]), nil
}

func redactionSummaryFromReport(profile string, report *redact.Report) *RedactionSummary {
	if report == nil || report.TotalRedactions == 0 {
		return nil
	}
	byClass := make(map[string]int, len(report.ByClass))
	for class, count := range report.ByClass {
		if count > 0 {
			byClass[string(class)] = count
		}
	}
	return &RedactionSummary{
		Profile:         profile,
		Provider:        report.Provider,
		Parser:          report.Parser,
		TotalRedactions: report.TotalRedactions,
		ByClass:         byClass,
	}
}

func cloneShieldSummary(summary *ShieldSummary) *ShieldSummary {
	if summary == nil {
		return nil
	}
	clone := *summary
	return &clone
}

func (e *Emitter) resumeChain() error {
	if e == nil || e.recorder == nil {
		return nil
	}

	files, err := recorderFiles(e.recorder.Dir(), e.session)
	if err != nil {
		return err
	}

	var lastReceipt *Receipt
	for i := len(files) - 1; i >= 0 && lastReceipt == nil; i-- {
		entry, found, readErr := recorder.FindLastEntry(files[i], func(entry recorder.Entry) bool {
			return entry.Type == recorderEntryType
		})
		if readErr != nil {
			if errors.Is(readErr, recorder.ErrTornTail) {
				keys := append(slices.Clone(e.priorSignerKeys), fmt.Sprintf("%x", e.privKey.Public().(ed25519.PublicKey)))
				readErr = CheckSessionTail(e.recorder, e.session, keys)
			}
			return fmt.Errorf("reading existing evidence file %s: %w", filepath.Base(files[i]), readErr)
		}
		if found {
			lastReceipt, readErr = receiptFromEntry(entry)
			if readErr != nil {
				return readErr
			}
		}
	}
	if lastReceipt == nil {
		return nil
	}

	var firstReceipt *Receipt
	for _, file := range files {
		entries, _, readErr := recorder.ReadHeadEntriesBounded(
			file, recorder.MaxEvidenceReadEntries, recorder.MaxEvidenceReadFileBytes,
		)
		if readErr != nil {
			return fmt.Errorf("reading existing evidence file %s: %w", filepath.Base(file), readErr)
		}
		for _, entry := range entries {
			if entry.Type != recorderEntryType {
				continue
			}
			rcpt, unmarshalErr := receiptFromEntry(entry)
			if unmarshalErr != nil {
				return unmarshalErr
			}
			firstReceipt = rcpt
			break
		}
		if firstReceipt != nil {
			break
		}
		// chainStart is informational. If an oversized legacy prefix has no
		// receipt in the bounded head, leave it unset instead of disabling new
		// receipt emission; the fully verified tail above remains authoritative.
	}

	// Trust model for resuming an on-disk chain across a possible signing-key
	// change. Three cases, distinguished by verifying the tail BEFORE
	// trusting its chain state:
	//
	//  1. Tail signed by the CURRENT key, signature valid  -> resume the
	//     same chain segment (the common case).
	//  2. Tail signed by a DIFFERENT key, self-valid under its OWN embedded
	//     signer_key, AND that key is the one this process signed with
	//     before a signer-rotating reload (EmitterConfig.PriorSignerKeys) ->
	//     a legitimate rotation. Open a NEW segment anchored to the prior
	//     tail's hash and stamp a transition marker on the next receipt.
	//     Any other different-key tail is refused.
	//  3. Tail's OWN signature is INVALID (corrupt / tampered, regardless of
	//     key) -> FAIL CLOSED. This is the tamper case and must never be
	//     weakened into a silent reset.
	//
	// Why case 2 is safe: the prior key must be one this process held, so a
	// tail self-signed with a key an attacker chose is refused rather than
	// vouched for, and a tail with a bad signature lands in case 3. A
	// rotation reset preserves continuity two ways: the new segment's first
	// receipt carries the prior tail's hash as its ChainPrevHash plus an
	// explicit KeyTransition marker (prior signer key + prior seq + prior
	// hash), and the recorder's outer hash chain still spans every entry on
	// disk and remains the authoritative cross-segment tamper-evidence
	// layer. This mirrors the v2 proxy_decision emitter, which restarts at
	// genesis across process restarts and likewise leans on the recorder's
	// outer chain for cross-segment evidence.
	if e.privKey != nil {
		// Case 3 first: self-signature must be valid no matter the key.
		if verifyErr := VerifyInternalConsistencyOnly(*lastReceipt); verifyErr != nil {
			return fmt.Errorf("tail receipt signature invalid (seq %d): %w", lastReceipt.ActionRecord.ChainSeq, verifyErr)
		}

		currentKeyHex := fmt.Sprintf("%x", e.privKey.Public().(ed25519.PublicKey))
		if lastReceipt.SignerKey != currentKeyHex {
			// Case 2: a rotation is legitimate only when this process itself
			// signed the tail with the key it is rotating away from. A tail
			// that is merely self-consistent proves nothing about who wrote
			// it: anyone can sign a receipt with a key of their own, and
			// accepting it would have the live key vouch for that key in the
			// KeyTransition, which auto-anchor then trusts. Every run mints a
			// fresh session, so outside a signer-rotating reload an existing
			// tail under a different key has no legitimate source.
			if !slices.Contains(e.priorSignerKeys, lastReceipt.SignerKey) {
				return fmt.Errorf("refusing to resume session %q: its last receipt (seq %d) is signed by key %s, which this process did not sign with; the evidence directory may have been altered, so inspect it and restart to begin a new session",
					e.session, lastReceipt.ActionRecord.ChainSeq, lastReceipt.SignerKey)
			}
			// Open a new segment.
			hash, err := ReceiptHash(*lastReceipt)
			if err != nil {
				return fmt.Errorf("hashing prior segment tail: %w", err)
			}
			e.chainSeq = 0
			e.chainPrevHash = hash
			e.persistedSeq, e.persistedHash = lastReceipt.ActionRecord.ChainSeq, hash
			e.hasPriorTail = true
			e.priorTailSeq = lastReceipt.ActionRecord.ChainSeq
			e.priorTailHash = hash
			e.pendingTransition = &KeyTransition{
				PriorSignerKey: lastReceipt.SignerKey,
				PriorChainSeq:  lastReceipt.ActionRecord.ChainSeq,
				PriorChainHash: hash,
			}
			// Carry the prior segment's start timestamp forward only if the
			// new segment has no receipts yet (it does not). chainStart is
			// set on the first Emit of the new segment, so leave it zero.
			return nil
		}
	}

	// Case 1: same key (or no key configured) - resume the same segment.
	hash, err := ReceiptHash(*lastReceipt)
	if err != nil {
		return fmt.Errorf("hashing existing receipt chain: %w", err)
	}
	e.chainPrevHash = hash
	e.chainSeq = lastReceipt.ActionRecord.ChainSeq + 1
	e.chainEnd = lastReceipt.ActionRecord.Timestamp
	e.persistedSeq, e.persistedHash = lastReceipt.ActionRecord.ChainSeq, hash
	e.hasPriorTail = true
	e.priorTailSeq = lastReceipt.ActionRecord.ChainSeq
	e.priorTailHash = hash
	if firstReceipt != nil {
		e.chainStart = firstReceipt.ActionRecord.Timestamp
	}
	return nil
}

func receiptFromEntry(entry recorder.Entry) (*Receipt, error) {
	detailJSON, err := receiptBytesFromEntry(entry)
	if err != nil {
		return nil, err
	}
	rcpt, err := Unmarshal(detailJSON)
	if err != nil {
		return nil, fmt.Errorf("unmarshal existing receipt at seq %d: %w", entry.Sequence, err)
	}
	return &rcpt, nil
}

func receiptBytesFromEntry(entry recorder.Entry) ([]byte, error) {
	if len(entry.RawDetail) > 0 {
		return entry.RawDetail, nil
	}
	detailJSON, err := json.Marshal(entry.Detail)
	if err != nil {
		return nil, fmt.Errorf("marshal existing receipt detail at seq %d: %w", entry.Sequence, err)
	}
	return detailJSON, nil
}

func recorderFiles(dir, session string) ([]string, error) {
	return recorderFilesScoped(dir, session, nil)
}

func recorderFilesScoped(dir, session string, excluded map[string]bool) ([]string, error) {
	if dir == "" {
		return nil, nil
	}
	ix, err := indexRecorderFilesScoped(dir, excluded)
	if err != nil {
		return nil, err
	}
	return ix.files(session)
}

// evidenceIndex maps each session to its evidence shard paths, in chain order.
type evidenceIndex map[string][]string

type indexedRecorderShard struct {
	path     string
	base     string
	seqStart uint64
}

// sessions returns every session in the index, sorted.
func (ix evidenceIndex) sessions() []string {
	out := make([]string, 0, len(ix))
	for s := range ix {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// files returns session's shards, refusing duplicate shard starts.
func (ix evidenceIndex) files(session string) ([]string, error) {
	files := ix[session]
	// Same refusal the recorder applies to its resume candidates. This list
	// feeds resumeChain, which sets live chain sequence and prev-hash state, so
	// silently tie-breaking here while the recorder refuses would let the two
	// derive different chain heads from identical bytes.
	if err := evidencename.CheckNoDuplicateSeqStart(files); err != nil {
		return nil, err
	}
	return files, nil
}

// indexRecorderFiles reads dir once and groups every evidence shard by
// session. It is uncapped, like the recorder's own resume scan: the capped
// read ceiling guards query paths that would otherwise present a partial view
// as complete, while this index must see every shard to be correct at all.
func indexRecorderFiles(dir string) (evidenceIndex, error) {
	return indexRecorderFilesScoped(dir, nil)
}

func indexRecorderFilesScoped(dir string, excluded map[string]bool) (evidenceIndex, error) {
	dirEntries, err := os.ReadDir(filepath.Clean(dir))
	if err != nil {
		return nil, fmt.Errorf("reading evidence directory: %w", err)
	}
	return indexRecorderEntries(dir, dirEntries, func(name, _ string) bool { return excluded[name] }), nil
}

// indexRecorderEntries groups the evidence shards of one listing by session,
// leaving out those skip names by file name or session.
func indexRecorderEntries(dir string, dirEntries []os.DirEntry, skip func(name, session string) bool) evidenceIndex {
	// Match on parsed session EQUALITY, not on an "evidence-<session>-" prefix.
	// This scan and the recorder's own resume scan read the same directory, so
	// when they disagreed about membership the emitter could attribute another
	// session's shard to this one: for session "s", "evidence-s-evil-999.jsonl"
	// satisfies the prefix but belongs to session "s-evil". Both now go through
	// recorder.ParseEvidenceFilename so there is one definition of membership.
	bySession := make(map[string][]indexedRecorderShard)
	currentSession := ""
	var currentShards []indexedRecorderShard
	flush := func() {
		if currentSession == "" || len(currentShards) == 0 {
			return
		}
		bySession[currentSession] = append(bySession[currentSession], currentShards...)
		currentSession, currentShards = "", nil
	}
	for _, de := range dirEntries {
		if de.IsDir() {
			continue
		}
		name := de.Name()
		if !strings.HasSuffix(name, ".jsonl") {
			continue
		}
		parsedSession, seqStart, ok := recorder.ParseEvidenceFilename(name)
		if !ok || skip(name, parsedSession) {
			continue
		}
		if currentSession != "" && currentSession != parsedSession {
			flush()
		}
		currentSession = parsedSession
		currentShards = append(currentShards, indexedRecorderShard{
			path:     filepath.Join(filepath.Clean(dir), name),
			base:     name,
			seqStart: seqStart,
		})
	}
	flush()
	ix := make(evidenceIndex, len(bySession))
	for session, shards := range bySession {
		// Total order: sort.Slice is not stable, so break seqStart ties on
		// basename rather than leaving the result dependent on directory order.
		sort.Slice(shards, func(i, j int) bool {
			if shards[i].seqStart != shards[j].seqStart {
				return shards[i].seqStart < shards[j].seqStart
			}
			return shards[i].base < shards[j].base
		})
		files := make([]string, 0, len(shards))
		for _, s := range shards {
			files = append(files, s.path)
		}
		ix[session] = files
	}
	return ix
}

func isGroupSessionShards(shards []indexedRecorderShard) bool {
	for _, shard := range shards {
		if shard.seqStart != 0 {
			continue
		}
		first, seen, err := firstGroupEvidenceEntry(shard.path)
		return err == nil && seen && first.Type == recorder.GroupGateEntryType
	}
	return false
}

func (opts EmitOpts) storageResultFor() string {
	if opts.DecisionPhase == DecisionPhaseOutcome {
		return opts.ActionID
	}
	return opts.SettleResultFor
}

// SetNativeReserveForTest replaces physical allocation on the native log.
func (e *Emitter) SetNativeReserveForTest(reserve func(*os.File, int64, int64) error) {
	e.nativeAEL.SetReserveForTest(reserve)
}

// StorageRequest carries the same admission to each configured receipt
// family. The recorder scopes its accounting to the actual entry type.
func (opts EmitOpts) StorageRequest() recorder.StorageRequest {
	var req recorder.StorageRequest
	owner := opts.NativeLease.ReceiptOwner()
	if owner == nil && (opts.ReserveResult || opts.SettleResultFor != "") {
		owner = opts.resultOwner
	}
	if action := opts.storageResultFor(); action != "" {
		req.SettleStorage(owner, action)
	} else if opts.RequireStorage {
		req.RequireStorage(owner, opts.ActionID, opts.DecisionPhase == DecisionPhaseIntent || opts.ReserveResult)
	}
	return req
}
