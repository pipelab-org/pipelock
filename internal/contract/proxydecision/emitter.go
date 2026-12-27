// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package proxydecision emits signed EvidenceReceipt v2 proxy_decision records
// for live proxy enforcement decisions, alongside the legacy v1 ActionReceipt.
//
// It is the live emitter that BuildProxyDecisionReceipt was missing: the v2
// receipt machinery (JCS canonical preimage, detached SignatureProof, strict
// DisallowUnknownFields validation) already existed for shadow/activation
// lifecycle records, but no production code emitted the proxy_decision payload
// on the hot path. This package replicates the shadow emitter's signing
// sequence for that payload.
//
// Chain model: this emitter maintains its OWN per-receipt chain (chain_seq /
// chain_prev_hash), independent of the v1 ActionReceipt chain, both anchored at
// recorder.GenesisHash. Both chains write into the same recorder, whose outer
// hash chain spans every entry and provides the cross-record tamper-evidence;
// the per-emitter chains are the in-band sequence the verifier walks. The v1
// ActionReceipt chain is left untouched (expand-and-contract: v1 stays live).
package proxydecision

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"

	contractreceipt "github.com/luckyPipewrench/pipelock/internal/contract/receipt"
	contractruntime "github.com/luckyPipewrench/pipelock/internal/contract/runtime"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

const (
	evidenceReceiptEntryType = "evidence_receipt"
	recorderSessionID        = recorder.DefaultSessionBase
	signatureAlgorithm       = "ed25519"
	signaturePrefix          = "ed25519:"
	keyPurposeReceiptSigning = "receipt-signing"

	// Decision-source provenance labels. policy_sources / winning_source on the
	// v2 proxy_decision payload are GENERIC decision provenance, not
	// contract-only: a pure scanner block attributes to the scanner, a kill
	// switch to itself, and a contract-participated decision adds the contract
	// marker on top of the contract's own policy sources.
	SourceScanner    = "scanner"
	SourceKillSwitch = "kill_switch"
	SourceContract   = "contract"
)

// ErrSignatureSize is returned when the signer produces a non-Ed25519-sized
// signature. It is a programming/configuration error (wrong key type), never
// agent-reachable input.
var ErrSignatureSize = errors.New("proxydecision: signature size mismatch")

// Signer signs EvidenceReceipt v2 preimages. Matches the interface used by the
// shadow and activation emitters.
type Signer interface {
	KeyID() string
	Sign([]byte) ([]byte, error)
}

// Recorder is the recorder subset used by Emitter.
type Recorder interface {
	Record(recorder.Entry) error
}

// SanitizeFunc reports whether text is free of DLP matches. It is built from
// recorder.ReceiptRedactor at construction time and is nil when flight-recorder
// redaction is off, in which case targets pass through unchanged.
type SanitizeFunc func(string) bool

// SanitizeFromRedactor adapts a recorder.RedactFunc into a SanitizeFunc so the
// v2 emitter scrubs secrets with the exact function the recorder applies.
// Returns nil when rf is nil (redaction disabled), leaving targets unchanged.
// Both the startup and hot-reload construction paths use this so the v2
// emitter's sanitization stays in lockstep with the recorder.
func SanitizeFromRedactor(rf recorder.RedactFunc) SanitizeFunc {
	if rf == nil {
		return nil
	}
	return func(text string) bool { return rf(context.Background(), text).Clean }
}

// Decision is the per-call input describing one proxy enforcement decision.
// The proxy derives it from its receipt.EmitOpts; this package is transport
// agnostic and never sees agent-controlled structs directly.
type Decision struct {
	Storage recorder.StorageRequest `json:"-"`
	// ActionType labels the action class: "http_request", "mcp_tool_call",
	// or "websocket_frame".
	ActionType string
	// Transport is the surface label: "forward", "intercept", "fetch",
	// "websocket", "mcp_http", "mcp_stdio", "reverse".
	Transport string
	// Target is the RAW acted-upon target (URL / tool name / authority). It is
	// sanitized (#676) before it enters the signed payload.
	Target string
	// Verdict is the enforcement verdict the proxy applied.
	Verdict string
	// LiveVerdict surfaces a contract live/shadow divergence; omitted from the
	// wire payload when equal to Verdict.
	LiveVerdict string
	// WinningSource and PolicySources are generic decision provenance (see the
	// Source* constants). Both are required by the v2 payload validator.
	WinningSource string
	PolicySources []string
	// RuleID is the RAW matched rule / pattern label. It is sanitized before
	// signing because a scanner pattern can echo matched bytes.
	RuleID string
	// PolicyHash is Config.CanonicalPolicyHash() for the resolved runtime
	// config that produced this decision.
	PolicyHash string

	// Contract envelope fields, populated ONLY when a real resolved contract
	// existed for this request. Empty for pure scanner / kill-switch decisions,
	// in which case nothing is stamped.
	ActiveManifestHash string
	ContractHash       string
	SelectorID         string
	ContractGeneration uint64

	// SourceSpanEvidence and SpanHMACKey opt this decision into the
	// proxy_decision_with_spans payload. Callers must provide a dedicated
	// source-span HMAC key and leak-safe match values; the emitter binds each
	// span commitment to the generated envelope event_id before signing.
	SourceSpanEvidence []contractruntime.SourceSpanEvidence
	SpanHMACKey        []byte
}

// EmitterConfig configures live proxy_decision emission.
type EmitterConfig struct {
	Recorder  Recorder
	Signer    Signer
	Sanitize  SanitizeFunc
	Principal string
	Actor     string
	Clock     func() time.Time
	EventID   func() (string, error)

	// ResumeSeq / ResumePrevHash carry the chain head forward across a hot
	// reload so the v2 chain stays continuous within a process when the
	// signing key (and therefore the emitter) is rebuilt. Leave both zero for
	// a fresh chain (ResumePrevHash defaults to GenesisHash).
	ResumeSeq      uint64
	ResumePrevHash string
	// Session is the recorder session ID this emitter records under. It
	// defaults to the historical literal "proxy" when unset. Every
	// production caller sets this to the same run session ID that
	// recorder.AcquireRunSession returned for the shared recorder, so every
	// writer on that recorder agrees on one session.
	Session string
}

// Emitter signs proxy_decision receipts and records them.
type Emitter struct {
	recorder  Recorder
	signer    Signer
	sanitize  SanitizeFunc
	principal string
	actor     string
	// stamper records with principal and actor fixed (see contentStamper).
	stamper *contractreceipt.Stamper
	clock   func() time.Time
	eventID func() (string, error)
	session string

	// Durable appends share the gate until confirmation. Handoff, chain state
	// and synchronous writes need the confirmed prefix and take it exclusively.
	gate          sync.RWMutex
	mu            sync.Mutex
	chainSeq      uint64
	chainPrevHash string

	// The first failure is latched under mu. It has its own lock so a health
	// check never waits for storage while an append holds mu.
	healthMu  sync.RWMutex
	healthErr error
}

// NewEmitter returns nil when recorder or signer is missing, matching the
// legacy receipt emitter's no-op-when-disabled behavior so callers can store a
// nil pointer and call Emit unconditionally.
func NewEmitter(cfg EmitterConfig) *Emitter {
	if cfg.Recorder == nil || cfg.Signer == nil {
		return nil
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}
	eventID := cfg.EventID
	if eventID == nil {
		eventID = newEventID
	}
	prev := cfg.ResumePrevHash
	if prev == "" {
		prev = recorder.GenesisHash
	}
	session := cfg.Session
	if session == "" {
		session = recorderSessionID
	}
	return &Emitter{
		recorder:      cfg.Recorder,
		signer:        cfg.Signer,
		sanitize:      cfg.Sanitize,
		principal:     cfg.Principal,
		actor:         cfg.Actor,
		stamper:       evidenceStamper.WithRetained(cfg.Principal, cfg.Actor),
		clock:         clock,
		eventID:       eventID,
		chainSeq:      cfg.ResumeSeq,
		chainPrevHash: prev,
		session:       session,
	}
}

// newEventID mints a UUIDv7 carrying this process's origin proof, so the
// content boundary excludes it without trusting its spelling.
func newEventID() (string, error) {
	id := receiptcontent.NewGeneratedID().String()
	if id == "" {
		return "", errors.New("generate event id: system random source failed")
	}
	return id, nil
}

// ChainState returns the current chain head (next seq, prev hash). A reload
// uses it to seed the replacement emitter's EmitterConfig so the v2 chain does
// not reset to genesis mid-process. Safe on a nil receiver.
func (e *Emitter) ChainState() (seq uint64, prevHash string) {
	if e == nil {
		return 0, recorder.GenesisHash
	}
	e.gate.Lock()
	defer e.gate.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.chainSeq, e.chainPrevHash
}

// HealthError reports an uncertain write. A new emitter must not
// resume from this chain head without reconciling the recorder's on-disk log.
// It never waits for storage: the caller of an unconfirmed append gets that
// append's result itself.
func (e *Emitter) HealthError() error {
	if e == nil {
		return nil
	}
	e.healthMu.RLock()
	defer e.healthMu.RUnlock()
	return e.healthErr
}

// latchLocked records the first health failure. Callers hold mu.
func (e *Emitter) latchLocked(err error) {
	e.healthMu.Lock()
	defer e.healthMu.Unlock()
	if e.healthErr == nil {
		e.healthErr = err
	}
}

// ErrEmitterRetired marks an emitter whose chain head was handed to a successor.
var ErrEmitterRetired = errors.New("proxydecision: emitter retired")

// ErrEmitterUnhealthy marks a refusal because an earlier failure latched the
// emitter. The latched cause is wrapped alongside it, so callers can tell a
// repeat of that failure apart from a fresh one.
var ErrEmitterUnhealthy = errors.New("proxy_decision emitter unhealthy")

// evidenceStamper is this package's capability to record the v2 receipts it
// builds and signs. It never leaves the package.
var evidenceStamper = contractreceipt.NewStamper("contract.proxydecision")

// contentStamper is the stamper narrowed to this emitter's configured
// principal and actor, which every receipt it writes stamps unchanged.
func (e *Emitter) contentStamper() *contractreceipt.Stamper {
	if e.stamper != nil {
		return e.stamper
	}
	return evidenceStamper
}

// Retire atomically stops further emission and returns the final chain head,
// so a successor resumes from the last recorded receipt even when requests
// were still emitting while the successor was being built. An unhealthy
// emitter returns its health error instead of a head that cannot be trusted.
func (e *Emitter) Retire() (seq uint64, prevHash string, err error) {
	if e == nil {
		return 0, recorder.GenesisHash, nil
	}
	e.gate.Lock()
	defer e.gate.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	if healthErr := e.HealthError(); healthErr != nil {
		return 0, "", healthErr
	}
	e.latchLocked(ErrEmitterRetired)
	return e.chainSeq, e.chainPrevHash, nil
}

// ResumeAt moves an emitter that has not been published yet to a retired
// predecessor's chain head.
func (e *Emitter) ResumeAt(seq uint64, prevHash string) {
	if e == nil {
		return
	}
	e.gate.Lock()
	defer e.gate.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	e.chainSeq = seq
	e.chainPrevHash = prevHash
}

// Emit builds, signs, and records one v2 proxy_decision receipt. It is a no-op
// on a nil receiver. The chain lock orders appends.
// Only accepted appends advance the chain. A failed confirmation makes
// the appended head unusable for handoff.
func (e *Emitter) Emit(d Decision) error {
	return e.emit(d, false)
}

// EmitDurable records a decision only when the recorder confirms durable storage.
func (e *Emitter) EmitDurable(d Decision) error {
	return e.emit(d, true)
}

func (e *Emitter) emit(d Decision, durable bool) error {
	if e == nil {
		return nil
	}

	// Sanitize secret-bearing fields BEFORE signing, byte-identically to the v1
	// emitter (#676). The signed target must never carry raw secret bytes.
	target := receipt.SanitizeSignedTarget(d.Target, e.sanitize)
	ruleID := d.RuleID
	if e.sanitize != nil {
		ruleID = receipt.CleanOrRedacted(ruleID, e.sanitize)
	}

	// Configured callbacks may be stateful, so they run under e.mu; the lock
	// is released again for the content scan.
	e.mu.Lock()
	eventID, err := e.eventID()
	templateTime := e.clock().UTC()
	e.mu.Unlock()
	if err != nil {
		return fmt.Errorf("generate proxy_decision event id: %w", err)
	}

	in := contractruntime.ProxyDecisionInput{
		Decision: contractruntime.Decision{
			Verdict:       d.Verdict,
			LiveVerdict:   d.LiveVerdict,
			PolicySources: d.PolicySources,
			WinningSource: d.WinningSource,
			RuleID:        ruleID,
		},
		ActionType:    d.ActionType,
		Target:        target,
		Transport:     d.Transport,
		PolicyHash:    d.PolicyHash,
		EventID:       eventID,
		Timestamp:     templateTime,
		Principal:     e.principal,
		Actor:         e.actor,
		ChainSeq:      0,
		ChainPrevHash: recorder.GenesisHash,
	}
	// Sanitize free-form span fields BEFORE the commitment is computed, for the
	// same reason target/rule_id are scrubbed above (#676): these fields land in
	// the SIGNED spanned payload. RuleID and MatchClass are also match_hash
	// preimage inputs, so scrubbing must happen before buildReceipt computes the
	// HMAC.
	evidence := sanitizeSpanEvidence(d.SourceSpanEvidence, e.sanitize)
	stamp := contractruntime.ReceiptContext{
		ActiveManifestHash: d.ActiveManifestHash,
		ContractHash:       d.ContractHash,
		SelectorID:         d.SelectorID,
		ContractGeneration: d.ContractGeneration,
	}

	// Content does not depend on the chain position, timestamp or signature,
	// so it is scanned here, outside e.mu: a slow scan must not hold every
	// other decision behind it. The record step binds this scan to the final
	// bytes and rescans them if their content differs.
	template, err := buildReceipt(in, d.SpanHMACKey, evidence)
	if err != nil {
		return fmt.Errorf("build proxy_decision receipt: %w", err)
	}
	template = stamp.StampReceipt(template)
	template.Signature = contractreceipt.SignatureProof{
		SignerKeyID: e.signer.KeyID(),
		KeyPurpose:  keyPurposeReceiptSigning,
		Algorithm:   signatureAlgorithm,
	}
	prescan, prescanErr := e.contentStamper().Prescan(context.Background(), e.recorder, template)

	if durable {
		e.gate.RLock()
		defer e.gate.RUnlock()
	} else {
		e.gate.Lock()
		defer e.gate.Unlock()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if healthErr := e.HealthError(); healthErr != nil {
		return fmt.Errorf("%w: %w", ErrEmitterUnhealthy, healthErr)
	}
	if prescanErr != nil {
		// A content rejection is deterministic for its input and consumes no
		// chain position, so it never latches the emitter.
		return fmt.Errorf("record proxy_decision receipt: %w", prescanErr)
	}

	in.Timestamp = e.clock().UTC()
	in.ChainSeq = e.chainSeq
	in.ChainPrevHash = e.chainPrevHash
	rcpt, err := buildReceipt(in, d.SpanHMACKey, evidence)
	if err != nil {
		return fmt.Errorf("build proxy_decision receipt: %w", err)
	}

	// Stamp the contract envelope only when a real resolved contract existed.
	// For scanner / kill-switch decisions these fields are empty, so the stamp
	// is a no-op (the fields are omitempty in the wire form).
	rcpt = stamp.StampReceipt(rcpt)

	preimage, err := rcpt.SignablePreimage()
	if err != nil {
		return fmt.Errorf("build proxy_decision preimage: %w", err)
	}
	signature, err := e.signer.Sign(preimage)
	if err != nil {
		return fmt.Errorf("sign proxy_decision receipt: %w", err)
	}
	if len(signature) != ed25519.SignatureSize {
		return fmt.Errorf("%w: got %d want %d", ErrSignatureSize, len(signature), ed25519.SignatureSize)
	}
	rcpt.Signature = contractreceipt.SignatureProof{
		SignerKeyID: e.signer.KeyID(),
		KeyPurpose:  keyPurposeReceiptSigning,
		Algorithm:   signatureAlgorithm,
		Signature:   signaturePrefix + hex.EncodeToString(signature),
	}
	if err := rcpt.Validate(); err != nil {
		return fmt.Errorf("validate proxy_decision receipt: %w", err)
	}

	rcptHash, err := contractreceipt.ReceiptHash(rcpt)
	if err != nil {
		return fmt.Errorf("hash proxy_decision receipt: %w", err)
	}
	prescan.Storage = d.Storage
	ticket, recordErr := e.contentStamper().AppendPrescanned(context.Background(), e.recorder, e.session, rcpt, durable, prescan)
	if errors.Is(recordErr, contractreceipt.ErrNoDurableRecorder) {
		return errors.New("proxy_decision recorder does not support durable writes")
	}
	if err := recordErr; err != nil {
		// These refusals precede the decision write. A durable append
		// reports any later maintenance failure through ticket.Wait.
		// A buffered write can return a maintenance error after append.
		// Only an admission may be forgotten: a result refused for space
		// describes an action that was already sent.
		refused := errors.Is(err, recorder.ErrSerializedEntryTooLarge) || errors.Is(err, receiptcontent.ErrRejected) ||
			(durable && !d.Storage.Outcome() && errors.Is(err, recorder.ErrReservation))
		if !refused {
			e.latchLocked(err)
		}
		return fmt.Errorf("record proxy_decision receipt: %w", err)
	}
	e.chainPrevHash = rcptHash
	e.chainSeq++
	if ticket == nil {
		return nil
	}
	// An append that makes a checkpoint or rotation due keeps the chain lock,
	// so that work never covers a later decision of this emitter, and its
	// failure refuses this one. Others wait unlocked. They fail only by their
	// own confirmation, which needs every earlier entry confirmed, so a later
	// failure cannot turn a confirmed receipt into a refusal.
	due := ticket.MaintenanceDue()
	if !due {
		e.mu.Unlock()
	}
	waitErr := ticket.Wait()
	if !due {
		e.mu.Lock()
	}
	if waitErr != nil {
		e.latchLocked(waitErr)
		return fmt.Errorf("record proxy_decision receipt: %w", waitErr)
	}
	return nil
}

func buildReceipt(
	in contractruntime.ProxyDecisionInput,
	spanHMACKey []byte,
	evidence []contractruntime.SourceSpanEvidence,
) (contractreceipt.EvidenceReceipt, error) {
	if len(evidence) == 0 {
		return contractruntime.BuildProxyDecisionReceipt(in)
	}
	return contractruntime.BuildProxyDecisionWithSpansReceipt(in, spanHMACKey, evidence)
}

// sanitizeSpanEvidence returns a copy of evidence with every free-form
// serialized span field run through the same pre-sign sanitizer the emitter
// applies to target and rule_id (#676). This covers the expected secret-bearing
// fields (RedactedSample, RuleID) and fails safer if a future caller accidentally
// puts matched bytes into metadata such as SourceID or MatchClass. RuleID and
// MatchClass are also match_hash preimage inputs, so they are scrubbed BEFORE
// the commitment is computed, keeping the hash self-consistent. MatchValue is
// never serialized (only its keyed HMAC), so it is left intact. The caller's
// slice and spans are not mutated; a nil sanitizer leaves evidence unchanged.
func sanitizeSpanEvidence(evidence []contractruntime.SourceSpanEvidence, sanitize SanitizeFunc) []contractruntime.SourceSpanEvidence {
	if sanitize == nil || len(evidence) == 0 {
		return evidence
	}
	out := make([]contractruntime.SourceSpanEvidence, len(evidence))
	for i, item := range evidence {
		span := item.Span
		span.SourceID = receipt.CleanOrRedacted(span.SourceID, sanitize)
		span.TransformProfile = receipt.CleanOrRedacted(span.TransformProfile, sanitize)
		span.RuleID = receipt.CleanOrRedacted(span.RuleID, sanitize)
		span.Bundle = receipt.CleanOrRedacted(span.Bundle, sanitize)
		span.BundleVersion = receipt.CleanOrRedacted(span.BundleVersion, sanitize)
		span.MatchClass = receipt.CleanOrRedacted(span.MatchClass, sanitize)
		span.RedactedSample = receipt.CleanOrRedacted(span.RedactedSample, sanitize)
		item.Span = span
		out[i] = item
	}
	return out
}

// KeyedSigner wraps an Ed25519 private key as a Signer. KeyID is the
// hex-encoded public key so any verifier holding the public key can match the
// receipt's signer_key_id without an out-of-band key registry.
type KeyedSigner struct {
	keyID string
	key   ed25519.PrivateKey
}

// NewKeyedSigner builds a KeyedSigner from an Ed25519 private key.
func NewKeyedSigner(key ed25519.PrivateKey) KeyedSigner {
	var keyID string
	if pub, ok := key.Public().(ed25519.PublicKey); ok {
		keyID = hex.EncodeToString(pub)
	}
	return KeyedSigner{keyID: keyID, key: key}
}

// KeyID returns the hex-encoded public key.
func (s KeyedSigner) KeyID() string { return s.keyID }

// Sign produces an Ed25519 signature over message.
func (s KeyedSigner) Sign(message []byte) ([]byte, error) {
	if len(s.key) != ed25519.PrivateKeySize {
		return nil, errors.New("proxydecision: signer key not initialized")
	}
	return ed25519.Sign(s.key, message), nil
}
