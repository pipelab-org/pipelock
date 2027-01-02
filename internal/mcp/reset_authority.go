// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/contract"
	"github.com/luckyPipewrench/pipelock/internal/jsonscan"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

const (
	resetDelegationSchemaVersion = 1
	resetDelegationPrefix        = "pipelock-mcp-reset-delegation-v1\n"
	// resetMLDSADomain separates this ML-DSA signature from every other use.
	resetMLDSADomain         = pqsig.Domain("pipelock MCP reset delegation v1")
	resetDelegationMaxBytes  = 16 * 1024
	resetDelegationMaxTTL    = 15 * time.Minute
	resetDelegationClockSkew = time.Minute
	// maxResetConsumedNonces bounds one authority's replay ledger. When every
	// entry is live, accepting another protection-lowering reset would require
	// forgetting replay state, so the authority denies the reset instead.
	maxResetConsumedNonces = 1024
	// resetHexBytes is the byte length of BOTH the nonce and the instance ID.
	// One constant, deliberately: they are generated and validated by the same
	// helper, and two equal constants with nothing holding them equal would let
	// generation and validation drift into refusing our own instance ID.
	resetHexBytes = 16
)

var errResetPathChanged = errors.New("reset delegation path changed before removal")

// ResetKind scopes a delegation to one de-escalation.
type ResetKind string

const (
	ResetKindDrift    ResetKind = "drift"
	ResetKindAdaptive ResetKind = "adaptive"
)

func (k ResetKind) valid() bool { return k == ResetKindDrift || k == ResetKindAdaptive }

// ResetDelegation is the signed reset-control-file envelope.
type ResetDelegation struct {
	SchemaVersion     int       `json:"schema_version"`
	Purpose           string    `json:"purpose"`
	Kind              ResetKind `json:"kind"`
	Target            string    `json:"target"`
	InstanceID        string    `json:"instance_id"`
	Epoch             uint64    `json:"epoch"`
	IssuedUnix        int64     `json:"issued_unix"`
	ExpiresUnix       int64     `json:"expires_unix"`
	Nonce             string    `json:"nonce"`
	Issuer            string    `json:"issuer"`
	IssuerFingerprint string    `json:"issuer_fingerprint"`
	Signature         string    `json:"signature"`
	// SignatureMLDSA is one pqsig line over the same bytes as Signature. A proxy
	// that predates it refuses the whole delegation, so it is written only when
	// the operator signs with an ML-DSA key.
	SignatureMLDSA string `json:"signature_ml_dsa,omitempty"`
}

type resetPayload struct {
	SchemaVersion     int       `json:"schema_version"`
	Purpose           string    `json:"purpose"`
	Kind              ResetKind `json:"kind"`
	Target            string    `json:"target"`
	InstanceID        string    `json:"instance_id"`
	Epoch             uint64    `json:"epoch"`
	IssuedUnix        int64     `json:"issued_unix"`
	ExpiresUnix       int64     `json:"expires_unix"`
	Nonce             string    `json:"nonce"`
	Issuer            string    `json:"issuer"`
	IssuerFingerprint string    `json:"issuer_fingerprint"`
}

// ResetAuthorityResult is an auditable verifier outcome.
type ResetAuthorityResult string

const (
	ResetAuthorityAccepted      ResetAuthorityResult = "accepted"
	ResetAuthorityAbsent        ResetAuthorityResult = "absent"
	ResetAuthorityUnreadable    ResetAuthorityResult = "unreadable"
	ResetAuthorityMalformed     ResetAuthorityResult = "malformed"
	ResetAuthorityUnsigned      ResetAuthorityResult = "unsigned"
	ResetAuthorityWrongKey      ResetAuthorityResult = "wrong_key"
	ResetAuthorityMissingMLDSA  ResetAuthorityResult = "missing_ml_dsa_signature"
	ResetAuthorityWrongMLDSA    ResetAuthorityResult = "wrong_ml_dsa_signature"
	ResetAuthorityWrongPurpose  ResetAuthorityResult = "wrong_purpose"
	ResetAuthorityExpired       ResetAuthorityResult = "expired"
	ResetAuthorityNotYetValid   ResetAuthorityResult = "not_yet_valid"
	ResetAuthorityWrongKind     ResetAuthorityResult = "wrong_kind"
	ResetAuthorityWrongTarget   ResetAuthorityResult = "wrong_target"
	ResetAuthorityWrongInstance ResetAuthorityResult = "wrong_instance"
	ResetAuthorityWrongEpoch    ResetAuthorityResult = "wrong_epoch"
	ResetAuthorityReplayed      ResetAuthorityResult = "replayed"
	ResetAuthorityCapacity      ResetAuthorityResult = "capacity_exceeded"
	ResetAuthorityRemoveFailed  ResetAuthorityResult = "remove_failed"
	ResetAuthorityPathChanged   ResetAuthorityResult = "path_changed"
)

// ResetAuthorityDecision returns untrusted diagnostics for audit; only
// Result==accepted may change live reset state.
type ResetAuthorityDecision struct {
	Result     ResetAuthorityResult
	Delegation ResetDelegation
	// ExpectedEpoch is the epoch the proxy required. It is reported on a
	// mismatch because the delegation only carries the epoch the operator
	// supplied, and echoing a wrong value back gives them nothing to correct
	// with. The epoch advances on every accepted reset, so an operator who
	// mints a second delegation from a stale number otherwise has no way to
	// learn the current one short of restarting the proxy.
	ExpectedTarget     string
	ExpectedInstanceID string
	ExpectedEpoch      uint64
}

// ResetEpoch is the live reset generation that a delegation consumes. The
// authority reads and advances it while holding its own nonce ledger lock, and
// AdvanceEpoch must atomically advance only the expected generation.
//
// A caller must pass the one live epoch holder for its reset state. Supplying
// an already-read integer would let distinct valid delegations race past the
// same generation check.
type ResetEpoch interface {
	CurrentEpoch() uint64
	AdvanceEpoch(expected uint64) bool
}

// resetEpochBinding is implemented by reset epochs that can expose the live
// minting binding after their authority changes. It is intentionally internal:
// callers need it only to make a rejected, in-flight delegation recoverable.
type resetEpochBinding interface {
	ResetEpoch
	CurrentBinding() (target, instanceID string, epoch uint64)
}

type resetAtomicEpoch struct {
	epoch *atomic.Uint64
}

func newResetAtomicEpoch(epoch *atomic.Uint64) ResetEpoch {
	if epoch == nil {
		return nil
	}
	return resetAtomicEpoch{epoch: epoch}
}

func (e resetAtomicEpoch) CurrentEpoch() uint64 {
	return e.epoch.Load()
}

func (e resetAtomicEpoch) AdvanceEpoch(expected uint64) bool {
	return e.epoch.CompareAndSwap(expected, expected+1)
}

// ResetAuthority keeps the live target and in-process consumed-nonce ledger.
// InstanceID is random at proxy start, so pre-restart delegations never regain
// authority after restart without a same-UID durable replay ledger.
type ResetAuthority struct {
	publicKey  ed25519.PublicKey
	mldsaKey   *pqsig.PublicKey
	target     string
	instanceID string
	now        func() time.Time
	mu         sync.Mutex
	consumed   map[string]time.Time
}

// NewResetAuthority makes a verifier for one proxy process.
func NewResetAuthority(publicKey ed25519.PublicKey, target string) (*ResetAuthority, error) {
	instanceID, err := randomResetHex(resetHexBytes)
	if err != nil {
		return nil, fmt.Errorf("generate reset authority instance ID: %w", err)
	}
	return newResetAuthority(publicKey, target, instanceID, time.Now)
}

func newResetAuthority(publicKey ed25519.PublicKey, target, instanceID string, now func() time.Time) (*ResetAuthority, error) {
	if len(publicKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("reset authority public key length %d, want %d", len(publicKey), ed25519.PublicKeySize)
	}
	if err := validateResetTarget(target); err != nil {
		return nil, err
	}
	if err := validateResetHex("instance_id", instanceID); err != nil {
		return nil, err
	}
	if now == nil {
		return nil, errors.New("reset authority clock is nil")
	}
	return &ResetAuthority{
		publicKey:  append(ed25519.PublicKey(nil), publicKey...),
		target:     target,
		instanceID: instanceID,
		now:        now,
		consumed:   make(map[string]time.Time),
	}, nil
}

// RequireMLDSA makes every delegation also need an ML-DSA signature from key. A
// nil key requires none. Call it before the authority is shared.
func (a *ResetAuthority) RequireMLDSA(key *pqsig.PublicKey) *ResetAuthority {
	a.mldsaKey = key
	return a
}

func (a *ResetAuthority) Target() string {
	if a == nil {
		return ""
	}
	return a.target
}

func (a *ResetAuthority) InstanceID() string {
	if a == nil {
		return ""
	}
	return a.instanceID
}

// NewResetNonce creates the random one-shot nonce carried in a delegation.
func NewResetNonce() (string, error) { return randomResetHex(resetHexBytes) }

// ResetDelegationRequest contains the claims signed into a reset delegation.
type ResetDelegationRequest struct {
	Issuer     string
	Kind       ResetKind
	Target     string
	InstanceID string
	Epoch      uint64
	IssuedAt   time.Time
	ExpiresAt  time.Time
	Nonce      string
	// MLDSAKey adds a second signature when set.
	MLDSAKey *pqsig.PrivateKey
}

// MintResetDelegation signs a short-lived canonical delegation. The caller
// retains the private key, which never enters the MCP proxy.
func MintResetDelegation(privateKey ed25519.PrivateKey, req ResetDelegationRequest) (ResetDelegation, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return ResetDelegation{}, fmt.Errorf("reset authority private key length %d, want %d", len(privateKey), ed25519.PrivateKeySize)
	}
	if err := signing.ValidatePrivateKeyConsistency(privateKey); err != nil {
		return ResetDelegation{}, fmt.Errorf("validate reset authority private key: %w", err)
	}
	if !req.Kind.valid() {
		return ResetDelegation{}, fmt.Errorf("invalid reset delegation kind %q", req.Kind)
	}
	if err := validateResetTarget(req.Target); err != nil {
		return ResetDelegation{}, err
	}
	if err := validateResetHex("instance_id", req.InstanceID); err != nil {
		return ResetDelegation{}, err
	}
	if err := validateResetHex("nonce", req.Nonce); err != nil {
		return ResetDelegation{}, err
	}
	if err := validateResetIssuer(req.Issuer); err != nil {
		return ResetDelegation{}, err
	}
	issuedAt, expiresAt := req.IssuedAt.UTC().Truncate(time.Second), req.ExpiresAt.UTC().Truncate(time.Second)
	if !expiresAt.After(issuedAt) || expiresAt.Sub(issuedAt) > resetDelegationMaxTTL {
		return ResetDelegation{}, fmt.Errorf("reset delegation expiry must be after issue time and no more than %s later", resetDelegationMaxTTL)
	}
	pub, ok := privateKey.Public().(ed25519.PublicKey)
	if !ok {
		return ResetDelegation{}, errors.New("derive reset authority public key")
	}
	fingerprint, err := signing.Fingerprint(pub)
	if err != nil {
		return ResetDelegation{}, fmt.Errorf("fingerprint reset authority key: %w", err)
	}
	d := ResetDelegation{
		SchemaVersion: resetDelegationSchemaVersion, Purpose: signing.PurposeMCPResetAuthority.String(),
		Kind: req.Kind, Target: req.Target, InstanceID: req.InstanceID, Epoch: req.Epoch,
		IssuedUnix: issuedAt.Unix(), ExpiresUnix: expiresAt.Unix(), Nonce: req.Nonce,
		Issuer: req.Issuer, IssuerFingerprint: fingerprint,
	}
	input, err := d.signingInput()
	if err != nil {
		return ResetDelegation{}, err
	}
	d.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, input))
	if req.MLDSAKey != nil {
		if d.SignatureMLDSA, err = resetMLDSADomain.Sign(req.MLDSAKey, input); err != nil {
			return ResetDelegation{}, fmt.Errorf("sign reset delegation: %w", err)
		}
	}
	return d, nil
}

// MarshalResetDelegation emits the canonical control-file envelope.
func MarshalResetDelegation(d ResetDelegation) ([]byte, error) {
	if _, err := d.signingInput(); err != nil {
		return nil, err
	}
	if _, err := decodeResetSignature(d.Signature); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(d)
	if err != nil {
		return nil, fmt.Errorf("marshal reset delegation: %w", err)
	}
	return append(raw, '\n'), nil
}

// ConsumeFile verifies and unlinks one delegation. Ownership and mode do not
// confer authority: only the signature and live binding fields can authorize.
// The nonce check and the epoch compare-and-advance are one operation under
// the authority lock, so a delegation epoch is spendable exactly once.
func (a *ResetAuthority) ConsumeFile(path string, kind ResetKind, epoch ResetEpoch) ResetAuthorityDecision {
	if a == nil || strings.TrimSpace(path) == "" {
		return ResetAuthorityDecision{Result: ResetAuthorityAbsent}
	}
	if epoch == nil {
		return ResetAuthorityDecision{Result: ResetAuthorityUnreadable}
	}
	raw, opened, err := readResetDelegationFile(path)
	if err != nil {
		return a.rejectionDecision(resetReadResult(err), epoch)
	}
	var d ResetDelegation
	if err := contract.DecodeStrictJSON(raw, &d); err != nil {
		_ = removeResetDelegationFile(path, opened)
		return a.rejectionDecision(ResetAuthorityMalformed, epoch)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	expectedEpoch := epoch.CurrentEpoch()
	decision := ResetAuthorityDecision{
		Delegation:         d,
		ExpectedTarget:     a.target,
		ExpectedInstanceID: a.instanceID,
		ExpectedEpoch:      expectedEpoch,
	}
	now := a.now().UTC().Truncate(time.Second)
	a.purgeExpiredConsumedLocked(now)
	if result := a.verifyAt(d, kind, expectedEpoch, now); result != ResetAuthorityAccepted {
		decision.Result = result
		_ = removeResetDelegationFile(path, opened)
		return decision
	}
	if _, used := a.consumed[d.Nonce]; used {
		decision.Result = ResetAuthorityReplayed
		_ = removeResetDelegationFile(path, opened)
		return decision
	}
	if len(a.consumed) >= maxResetConsumedNonces {
		decision.Result = ResetAuthorityCapacity
		_ = removeResetDelegationFile(path, opened)
		return decision
	}
	if err := removeResetDelegationFile(path, opened); err != nil {
		decision.Result = removeResetResult(err)
		return decision
	}
	if !epoch.AdvanceEpoch(expectedEpoch) {
		decision.Result = ResetAuthorityWrongEpoch
		decision.ExpectedEpoch = epoch.CurrentEpoch()
		if binding, ok := epoch.(resetEpochBinding); ok {
			decision.ExpectedTarget, decision.ExpectedInstanceID, decision.ExpectedEpoch = binding.CurrentBinding()
		}
		return decision
	}
	a.consumed[d.Nonce] = time.Unix(d.ExpiresUnix, 0).UTC()
	decision.Result = ResetAuthorityAccepted
	return decision
}

func (a *ResetAuthority) rejectionDecision(result ResetAuthorityResult, epoch ResetEpoch) ResetAuthorityDecision {
	a.mu.Lock()
	defer a.mu.Unlock()
	return ResetAuthorityDecision{
		Result:             result,
		ExpectedTarget:     a.target,
		ExpectedInstanceID: a.instanceID,
		ExpectedEpoch:      epoch.CurrentEpoch(),
	}
}

func (a *ResetAuthority) verify(d ResetDelegation, kind ResetKind, epoch uint64) ResetAuthorityResult {
	return a.verifyAt(d, kind, epoch, a.now().UTC().Truncate(time.Second))
}

func (a *ResetAuthority) verifyAt(d ResetDelegation, kind ResetKind, epoch uint64, now time.Time) ResetAuthorityResult {
	if _, err := d.signingInput(); err != nil {
		if d.Purpose != signing.PurposeMCPResetAuthority.String() {
			return ResetAuthorityWrongPurpose
		}
		return ResetAuthorityMalformed
	}
	if d.Signature == "" {
		return ResetAuthorityUnsigned
	}
	if err := VerifyResetDelegationSignature(a.publicKey, d); err != nil {
		return ResetAuthorityWrongKey
	}
	if a.mldsaKey != nil {
		if d.SignatureMLDSA == "" {
			return ResetAuthorityMissingMLDSA
		}
		if err := VerifyResetDelegationMLDSA(a.mldsaKey, d); err != nil {
			return ResetAuthorityWrongMLDSA
		}
	}
	issued, expires := time.Unix(d.IssuedUnix, 0).UTC(), time.Unix(d.ExpiresUnix, 0).UTC()
	if issued.After(now.Add(resetDelegationClockSkew)) {
		return ResetAuthorityNotYetValid
	}
	if !expires.After(now) {
		return ResetAuthorityExpired
	}
	if !expires.After(issued) || expires.Sub(issued) > resetDelegationMaxTTL {
		return ResetAuthorityMalformed
	}
	if d.Kind != kind {
		return ResetAuthorityWrongKind
	}
	if d.Target != a.target {
		return ResetAuthorityWrongTarget
	}
	if d.InstanceID != a.instanceID {
		return ResetAuthorityWrongInstance
	}
	if d.Epoch != epoch {
		return ResetAuthorityWrongEpoch
	}
	return ResetAuthorityAccepted
}

// purgeExpiredConsumedLocked removes only nonces whose delegations have
// already expired. A replay carrying one of those nonces still fails the
// delegation expiry check before it can change reset state.
func (a *ResetAuthority) purgeExpiredConsumedLocked(now time.Time) {
	for nonce, expires := range a.consumed {
		if !expires.After(now) {
			delete(a.consumed, nonce)
		}
	}
}

// ParseResetDelegation strictly decodes one control-file envelope and validates
// its signed fields. It does not treat the result as authorized until the
// caller verifies it against the configured public key and live state.
func ParseResetDelegation(raw []byte) (ResetDelegation, error) {
	var d ResetDelegation
	if err := contract.DecodeStrictJSON(raw, &d); err != nil {
		return ResetDelegation{}, fmt.Errorf("decode reset delegation: %w", err)
	}
	if _, err := d.signingInput(); err != nil {
		return ResetDelegation{}, err
	}
	return d, nil
}

// VerifyResetDelegationSignature proves a parsed delegation came from the
// configured reset-authority key. It does not consume the nonce or evaluate
// target, epoch, or expiry.
func VerifyResetDelegationSignature(publicKey ed25519.PublicKey, d ResetDelegation) error {
	if len(publicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("reset authority public key length %d, want %d", len(publicKey), ed25519.PublicKeySize)
	}
	input, err := d.signingInput()
	if err != nil {
		return err
	}
	sig, err := decodeResetSignature(d.Signature)
	if err != nil {
		return err
	}
	if !ed25519.Verify(publicKey, input, sig) {
		return errors.New("reset delegation signature does not match configured authority key")
	}
	if err := signing.VerifyFingerprint(publicKey, d.IssuerFingerprint); err != nil {
		return fmt.Errorf("reset delegation issuer fingerprint: %w", err)
	}
	return nil
}

// VerifyResetDelegationMLDSA checks the second signature against a pinned key.
func VerifyResetDelegationMLDSA(key *pqsig.PublicKey, d ResetDelegation) error {
	input, err := d.signingInput()
	if err != nil {
		return err
	}
	if _, err := resetMLDSADomain.Verify([]*pqsig.PublicKey{key}, input, []byte(d.SignatureMLDSA), nil); err != nil {
		return fmt.Errorf("reset delegation: %w", err)
	}
	return nil
}

func (d ResetDelegation) signingInput() ([]byte, error) {
	if d.SchemaVersion != resetDelegationSchemaVersion {
		return nil, fmt.Errorf("unsupported reset delegation schema_version %d", d.SchemaVersion)
	}
	if d.Purpose != signing.PurposeMCPResetAuthority.String() {
		return nil, fmt.Errorf("reset delegation purpose %q is not %q", d.Purpose, signing.PurposeMCPResetAuthority)
	}
	if !d.Kind.valid() {
		return nil, fmt.Errorf("invalid reset delegation kind %q", d.Kind)
	}
	if err := validateResetTarget(d.Target); err != nil {
		return nil, err
	}
	if err := validateResetHex("instance_id", d.InstanceID); err != nil {
		return nil, err
	}
	if err := validateResetHex("nonce", d.Nonce); err != nil {
		return nil, err
	}
	if err := validateResetIssuer(d.Issuer); err != nil {
		return nil, err
	}
	if _, _, err := signing.ParseFingerprint(d.IssuerFingerprint); err != nil {
		return nil, fmt.Errorf("invalid reset delegation issuer fingerprint: %w", err)
	}
	raw, err := json.Marshal(resetPayload{
		SchemaVersion: d.SchemaVersion, Purpose: d.Purpose, Kind: d.Kind, Target: d.Target,
		InstanceID: d.InstanceID, Epoch: d.Epoch, IssuedUnix: d.IssuedUnix, ExpiresUnix: d.ExpiresUnix,
		Nonce: d.Nonce, Issuer: d.Issuer, IssuerFingerprint: d.IssuerFingerprint,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal reset delegation signing input: %w", err)
	}
	// Invalid UTF-8 must sign the bytes a verifier re-encodes after parsing, on
	// every Go release; see jsonscan.NormalizeReplacementEscapes.
	raw = jsonscan.NormalizeReplacementEscapes(raw)
	return append([]byte(resetDelegationPrefix), raw...), nil
}

func readResetDelegationFile(path string) ([]byte, os.FileInfo, error) {
	clean := filepath.Clean(path)
	listed, err := os.Lstat(clean)
	if err != nil {
		return nil, nil, err
	}
	if listed.Mode()&os.ModeSymlink != 0 || !listed.Mode().IsRegular() {
		return nil, nil, errors.New("reset delegation is not a regular file")
	}
	f, err := os.Open(clean) // #nosec G304 -- configured operator control path, fd checked and bounded below
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = f.Close() }()
	opened, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(listed, opened) {
		return nil, nil, errors.New("reset delegation changed before read")
	}
	if opened.Size() > resetDelegationMaxBytes {
		return nil, nil, errors.New("reset delegation exceeds size limit")
	}
	raw, err := io.ReadAll(io.LimitReader(f, resetDelegationMaxBytes+1))
	if err != nil || len(raw) > resetDelegationMaxBytes {
		return nil, nil, errors.New("reset delegation exceeds size limit")
	}
	return raw, opened, nil
}

func removeResetDelegationFile(path string, opened os.FileInfo) error {
	current, err := os.Lstat(filepath.Clean(path))
	if err != nil {
		return err
	}
	if current.Mode()&os.ModeSymlink != 0 || !current.Mode().IsRegular() || !os.SameFile(opened, current) {
		return errResetPathChanged
	}
	return os.Remove(filepath.Clean(path))
}

func resetReadResult(err error) ResetAuthorityResult {
	if errors.Is(err, os.ErrNotExist) {
		return ResetAuthorityAbsent
	}
	return ResetAuthorityUnreadable
}

func removeResetResult(err error) ResetAuthorityResult {
	if errors.Is(err, errResetPathChanged) {
		return ResetAuthorityPathChanged
	}
	return ResetAuthorityRemoveFailed
}

func decodeResetSignature(encoded string) ([]byte, error) {
	if encoded == "" {
		return nil, errors.New("reset delegation is unsigned")
	}
	sig, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errors.New("invalid reset delegation signature")
	}
	return sig, nil
}

func validateResetTarget(target string) error {
	if strings.TrimSpace(target) == "" || len(target) > 512 || strings.ContainsAny(target, "\r\n\x00") {
		return errors.New("invalid reset delegation target")
	}
	return nil
}

func validateResetIssuer(issuer string) error {
	if strings.TrimSpace(issuer) == "" || len(issuer) > 128 || strings.ContainsAny(issuer, "\r\n\x00") {
		return errors.New("invalid reset delegation issuer")
	}
	return nil
}

// validateResetHex checks one lowercase hex field against resetHexBytes. Both
// the instance ID and nonce use that shared generation and validation length.
// label identifies the refused field in the returned error.
func validateResetHex(label, value string) error {
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != resetHexBytes || strings.ToLower(value) != value {
		return fmt.Errorf("invalid reset delegation %s", label)
	}
	return nil
}

func randomResetHex(size int) (string, error) {
	raw := make([]byte, size)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

// CanonicalResetDelegationInput returns the exact Ed25519 preimage.
func CanonicalResetDelegationInput(d ResetDelegation) ([]byte, error) {
	return d.signingInput()
}
