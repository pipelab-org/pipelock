// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package egresswriter records authenticated decisions on a dedicated receipt chain.
package egresswriter

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	contractreceipt "github.com/luckyPipewrench/pipelock/internal/contract/receipt"
	contractruntime "github.com/luckyPipewrench/pipelock/internal/contract/runtime"
	"github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

var (
	// ErrWriterUnavailable covers missing dependencies and unconfirmed storage.
	ErrWriterUnavailable = errors.New("egress evidence writer unavailable")
	// ErrWriterBusy is a refusal before any signing or storage attempt.
	ErrWriterBusy = errors.New("egress evidence writer busy")
	// ErrWriterCapacity means a fresh run is needed to admit more decisions.
	ErrWriterCapacity = errors.New("egress evidence decision capacity reached")
	// ErrDecisionRejected deliberately omits input, policy, key and storage details.
	ErrDecisionRejected = errors.New("egress evidence decision rejected")
	writerStamper       = contractreceipt.NewStamper("contract.egress")
)

// WriterConfig binds one immutable effective policy to one dedicated, unbound
// recorder. Session is a base name. The caller owns recorder shutdown and
// must use a fresh writer and recorder on restart or policy replacement.
// Authorize must resolve all named policy references, origins, persistence
// requirements and destination privacy against that same policy before signing.
// Neither a syntactically valid decision nor an ordinary allow is sufficient.
type WriterConfig struct {
	Registry   *egressevidence.Registry
	Recorder   *recorder.Recorder
	Session    string
	Principal  string
	Actor      string
	PolicyHash string
	Signer     interface {
		KeyID() string
		Sign([]byte) ([]byte, error)
	}
	PublicKey    ed25519.PublicKey
	Timeout      time.Duration
	MaxDecisions int
	Authorize    func(egressevidence.Decision) bool
	// OnUnavailable, when set, runs once when an unconfirmed append disables
	// this writer. The reason is a fixed phrase with no input or storage detail.
	// It must not block or call back into the writer.
	OnUnavailable func(reason string)
}

const (
	reasonAppendTimeout     = "a record was not confirmed within the write time limit"
	reasonAppendUnconfirmed = "a record could not be signed or stored"
)

// Keep only commitments and the optional observed result. Never evict a
// decision within a run: an old retry must not acquire a new record identity.
type confirmedDecision struct {
	intent     [sha256.Size]byte
	outcome    egressevidence.Outcome
	hasOutcome bool
}

// Writer admits a single append at a time. Its lock never covers signing,
// callbacks, content scanning or disk I/O. An uncertain append disables the
// stream permanently, bounding stuck storage work to one goroutine per writer.
type Writer struct {
	cfg         WriterConfig
	stamper     *contractreceipt.Stamper
	session     string
	mu          sync.Mutex
	busy        bool
	quarantined bool
	count       uint64
	lastHash    string
	decisions   map[string]confirmedDecision
}

// NewWriter acquires a new recorder run before admitting any decision. A nop
// recorder can acknowledge without persisting bytes and must never be used.
func NewWriter(cfg WriterConfig) (*Writer, error) {
	session, err := recorder.NewRunSessionID(cfg.Session)
	if err != nil {
		return nil, ErrWriterUnavailable
	}
	return newWriter(cfg, session)
}

// newWriter binds a freshly minted run only after its caller has validated
// any additional run state. An existing chain cannot restart at genesis.
func newWriter(cfg WriterConfig, session string) (*Writer, error) {
	cfg.PolicyHash = contractreceipt.NormalizePolicyHash(cfg.PolicyHash)
	if cfg.Recorder.IsNop() || cfg.Registry == nil || cfg.Signer == nil || cfg.Authorize == nil ||
		len(cfg.PublicKey) != ed25519.PublicKeySize || cfg.Timeout <= 0 || cfg.MaxDecisions <= 0 ||
		strings.TrimSpace(cfg.Session) == "" || strings.TrimSpace(cfg.Principal) == "" || strings.TrimSpace(cfg.Actor) == "" ||
		!utf8.ValidString(cfg.Principal) || !utf8.ValidString(cfg.Actor) || contractreceipt.ValidatePolicyHash(cfg.PolicyHash) != nil {
		return nil, ErrWriterUnavailable
	}
	if len(cfg.Registry.All()) == 0 {
		return nil, ErrWriterUnavailable
	}
	cfg.PublicKey = ed25519.PublicKey(append([]byte(nil), cfg.PublicKey...))
	if cfg.Recorder.SessionID() != "" || cfg.Recorder.AcquireSession(session) != nil {
		return nil, ErrWriterUnavailable
	}
	return &Writer{
		cfg: cfg, session: session, lastHash: contractreceipt.GenesisHash,
		stamper:   writerStamper.WithRetained(cfg.Principal, cfg.Actor),
		decisions: make(map[string]confirmedDecision),
	}, nil
}

func (w *Writer) Session() string { return w.session }

// HealthError reports a terminal fault, not proof of coverage or liveness.
func (w *Writer) HealthError() error {
	if w == nil || w.session == "" {
		return ErrWriterUnavailable
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.quarantined {
		return ErrWriterUnavailable
	}
	if len(w.decisions) >= w.cfg.MaxDecisions {
		return ErrWriterCapacity
	}
	return nil
}

// Checkpoint returns a confirmed prefix for a trusted caller to authenticate
// separately. The receipt stream cannot attest to its own completeness.
func (w *Writer) Checkpoint() (session string, count uint64, lastHash string, err error) {
	if w == nil {
		return "", 0, "", ErrWriterUnavailable
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.quarantined || w.count == 0 || w.busy {
		return "", 0, "", ErrWriterUnavailable
	}
	return w.session, w.count, w.lastHash, nil
}

// Write confirms both phases durably. A nil error means the exact record was
// confirmed, including on an identical retry. The caller alone decides how a
// failure affects the protected action under the effective persistence policy.
//
// The caller's context decides only whether an append starts. Once started, the
// append is bounded by the writer's own timeout alone, so a caller that goes
// away cannot leave the record uncertain and disable the writer for others.
func (w *Writer) Write(ctx context.Context, d egressevidence.Decision) error {
	if w == nil || w.session == "" || ctx == nil || ctx.Err() != nil {
		return ErrWriterUnavailable
	}
	caller := ctx
	ctx, cancel := context.WithTimeoutCause(ctx, w.cfg.Timeout, errWriterWriteTimeout)
	defer cancel()
	if d.ValidateAt(w.cfg.Registry) != nil {
		return ErrDecisionRejected
	}
	d = copyDecision(d)
	intent := d
	intent.Phase = egressevidence.PhaseIntent
	intent.Outcome = nil
	raw, err := json.Marshal(intent)
	if err != nil {
		return ErrDecisionRejected
	}
	hash := sha256.Sum256(raw)

	var disabled string
	defer func() {
		if disabled != "" && w.cfg.OnUnavailable != nil {
			w.cfg.OnUnavailable(disabled)
		}
	}()
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.quarantined {
		return ErrWriterUnavailable
	}
	if expired(ctx) {
		// The writer's own budget ran out before the append started. Report
		// it apart from a caller cancellation so the run still interrupts.
		if ownBudgetExpired(caller, ctx, errWriterWriteTimeout) {
			return errWriterWriteTimeout
		}
		return ErrWriterUnavailable
	}
	if w.busy {
		return ErrWriterBusy
	}
	prior, ok := w.decisions[d.DecisionID]
	if !ok {
		if d.Outcome != nil {
			return ErrDecisionRejected
		}
		if len(w.decisions) >= w.cfg.MaxDecisions {
			return ErrWriterCapacity
		}
		prior.intent = hash
	} else {
		if prior.intent != hash {
			return ErrDecisionRejected
		}
		if d.Outcome == nil {
			return nil
		}
		if prior.hasOutcome {
			if prior.outcome != *d.Outcome {
				return ErrDecisionRejected
			}
			return nil
		}
		prior.hasOutcome = true
		prior.outcome = *d.Outcome
	}

	w.busy = true
	seq, prev := w.count, w.lastHash
	w.mu.Unlock()
	appendCtx, stop := context.WithTimeout(context.WithoutCancel(caller), w.cfg.Timeout)
	defer stop()
	done := make(chan writeResult, 1)
	go func() { done <- w.appendDecision(appendCtx, d, seq, prev) }()
	var result writeResult
	select {
	case result = <-done:
	case <-appendCtx.Done():
	}
	timedOut := expired(appendCtx)
	w.mu.Lock()
	w.busy = false
	if timedOut || (result.err != nil && !errors.Is(result.err, ErrDecisionRejected)) {
		w.quarantined = true
		disabled = reasonAppendUnconfirmed
		if timedOut {
			disabled = reasonAppendTimeout
		}
		return ErrWriterUnavailable
	}
	if result.err != nil {
		return result.err
	}
	w.lastHash = result.hash
	w.count++
	w.decisions[d.DecisionID] = prior
	return nil
}

// errWriterWriteTimeout is the cause of the writer's own write budget expiring.
// It satisfies errors.Is(err, ErrWriterUnavailable) so callers see one error.
var errWriterWriteTimeout = fmt.Errorf("%w: write timeout before append", ErrWriterUnavailable)

// A ready acknowledgment can race a deadline before the timer goroutine runs.
func expired(ctx context.Context) bool {
	deadline, _ := ctx.Deadline()
	return ctx.Err() != nil || !time.Now().Before(deadline)
}

func copyDecision(d egressevidence.Decision) egressevidence.Decision {
	if d.RewriteFallback != nil {
		v := *d.RewriteFallback
		d.RewriteFallback = &v
	}
	if d.DestinationRedaction != nil {
		v := *d.DestinationRedaction
		d.DestinationRedaction = &v
	}
	if d.Outcome != nil {
		v := *d.Outcome
		d.Outcome = &v
	}
	return d
}

type writeResult struct {
	hash string
	err  error
}

func (w *Writer) appendDecision(ctx context.Context, d egressevidence.Decision, seq uint64, prev string) writeResult {
	if !w.cfg.Authorize(copyDecision(d)) {
		return writeResult{err: ErrDecisionRejected}
	}
	failed := writeResult{err: ErrWriterUnavailable}
	r, err := contractruntime.BuildSecretEgressDecisionReceipt(contractruntime.SecretEgressDecisionInput{
		Decision: d, Registry: w.cfg.Registry, EventID: receiptcontent.NewGeneratedID().String(), Timestamp: time.Now().UTC(),
		Principal: w.cfg.Principal, Actor: w.cfg.Actor, PolicyHash: w.cfg.PolicyHash, ChainSeq: seq, ChainPrevHash: prev,
	})
	if err != nil {
		return failed
	}
	preimage, err := r.SignablePreimage()
	if err != nil || expired(ctx) {
		return failed
	}
	sig, err := w.cfg.Signer.Sign(preimage)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return failed
	}
	r.Signature = contractreceipt.SignatureProof{SignerKeyID: w.cfg.Signer.KeyID(), KeyPurpose: "receipt-signing", Algorithm: "ed25519", Signature: "ed25519:" + hex.EncodeToString(sig)}
	if contractreceipt.VerifyWithKey(r, w.cfg.PublicKey, contractreceipt.SignerKeyID(w.cfg.PublicKey)) != nil {
		return failed
	}
	hash, err := contractreceipt.ReceiptHash(r)
	if err != nil || expired(ctx) {
		return failed
	}
	if err := w.stamper.Record(ctx, w.cfg.Recorder, w.session, r, true); err != nil {
		// These input-specific refusals precede the append and consume no
		// chain position. Storage errors can leave an uncertain tail.
		if rejectedBeforeAppend(err) {
			return writeResult{err: ErrDecisionRejected}
		}
		return failed
	}
	return writeResult{hash: hash}
}

func rejectedBeforeAppend(err error) bool {
	return errors.Is(err, receiptcontent.ErrRejected) || errors.Is(err, recorder.ErrSerializedEntryTooLarge)
}
