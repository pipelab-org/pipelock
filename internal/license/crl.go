// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package license

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/pqsig"
)

const (
	CRLVersion = 1
	// MaxCRLFileBytes is the maximum size of a signed CRL envelope.
	MaxCRLFileBytes = 256 * 1024

	// DefaultCRLMaxAge bounds how old (by IssuedAt) a CRL may be and still be
	// trusted under freshness enforcement. validateCRLPayload only rejects an
	// EXPIRED CRL; an unexpired-but-stale CRL (e.g. issued 30 days ago against a
	// 7-day-issuance cadence) is a compromise-response gap, because it predates a
	// revocation the issuer has since published. 25 hours gives a daily-cadence
	// issuer a full day plus an hour of clock/distribution slack while rejecting
	// a CRL the publisher has clearly stopped refreshing.
	DefaultCRLMaxAge = 25 * time.Hour
)

var (
	// ErrCRLStale is returned when a signed, unexpired CRL is older (by
	// IssuedAt) than the configured freshness window. It is distinct from the
	// expired-CRL error so the operator can tell "the publisher stopped
	// refreshing" from "the CRL's own expiry passed".
	ErrCRLStale = errors.New("license CRL is stale")

	ErrLicenseRevoked = errors.New("license revoked")
	// ErrIntermediateRevoked is returned when an intermediate signing
	// certificate's serial appears in the CRL. Rotation revokes the prior
	// intermediate, so any token signed by it must fail closed.
	ErrIntermediateRevoked = errors.New("intermediate certificate revoked")
)

// RevokedLicense records one revoked license ID in a signed CRL.
type RevokedLicense struct {
	ID        string `json:"id"`
	Reason    string `json:"reason,omitempty"`
	RevokedAt int64  `json:"revoked_at"`
}

// RevokedIntermediate records one revoked intermediate signing certificate,
// keyed by its serial / key id. Revoking an intermediate invalidates every
// license token it signed - this is the rotation/compromise kill switch for the
// intermediate-key PKI tier.
type RevokedIntermediate struct {
	Serial    string `json:"serial"`
	Reason    string `json:"reason,omitempty"`
	RevokedAt int64  `json:"revoked_at"`
}

// CRLPayload is the signed revocation-list payload. RevokedIntermediates is an
// optional field added for the intermediate-key PKI tier; CRLs that predate it
// simply carry an empty list, and the wire version stays 1 (a pre-PKI verifier
// only does direct-root verification and never trusts an intermediate anyway).
type CRLPayload struct {
	Version  int   `json:"version"`
	IssuedAt int64 `json:"issued_at"`
	// Generation is a monotonic counter, per trust anchor, that the issuer
	// strictly increases for every newly distributed CRL. Consumers reject any
	// CRL whose generation is below the highest one they have accepted, which
	// closes the revocation-rollback gap: an attacker who can write the CRL file
	// cannot swap in an OLDER (still-unexpired) signed CRL that omits a
	// revocation to re-validate a revoked license. It is omitempty and absent/0
	// on legacy CRLs predating this field; generation 0 remains valid and is
	// treated as the lowest generation (first run).
	Generation           uint64                `json:"generation,omitempty"`
	ExpiresAt            int64                 `json:"expires_at"`
	Revoked              []RevokedLicense      `json:"revoked"`
	RevokedIntermediates []RevokedIntermediate `json:"revoked_intermediates,omitempty"`
}

// CRL is a signed license revocation list. The wire format stores the exact
// signed payload bytes as base64url JSON. Signature verification covers those
// bytes, not a re-marshaled struct.
type CRL struct {
	Payload        CRLPayload     `json:"-"`
	Signature      string         `json:"-"`
	MLDSASignature string         `json:"-"`
	SHA256         string         `json:"-"`
	payload        []byte         `json:"-"`
	index          map[string]int `json:"-"`
	intIndex       map[string]int `json:"-"`
}

type crlWire struct {
	Payload        string `json:"payload"`
	Signature      string `json:"signature"`
	MLDSASignature string `json:"mldsa_signature,omitempty"`
}

func SignCRL(payload CRLPayload, privateKey ed25519.PrivateKey) (CRL, error) {
	return signCRL(payload, privateKey, nil)
}

// SignCRLDual emits the Ed25519 and ML-DSA v2 envelope.
func SignCRLDual(payload CRLPayload, privateKey ed25519.PrivateKey, key *pqsig.PrivateKey) (CRL, error) {
	if key == nil {
		return CRL{}, pqsig.ErrNoKey
	}
	payload.Version = dualVersion
	return signCRL(payload, privateKey, key)
}

func signCRL(payload CRLPayload, privateKey ed25519.PrivateKey, key *pqsig.PrivateKey) (CRL, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return CRL{}, errors.New("invalid private key size")
	}
	if payload.Version == 0 {
		payload.Version = CRLVersion
	}
	if err := validateCRLPayload(payload, time.Now()); err != nil {
		return CRL{}, err
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return CRL{}, fmt.Errorf("marshal CRL payload: %w", err)
	}
	sig, pqSig, err := signArtifact(crlDomain, data, privateKey, artifactSigning{version: payload.Version, pq: key, sizeLimit: MaxCRLFileBytes})
	if err != nil {
		return CRL{}, err
	}
	sum := sha256.Sum256(data)
	crl := CRL{
		Payload:        payload,
		Signature:      sig,
		MLDSASignature: pqSig,
		SHA256:         hex.EncodeToString(sum[:]),
		payload:        slices.Clone(data),
	}
	crl.buildIndex()
	return crl, nil
}

func (c CRL) MarshalJSON() ([]byte, error) {
	payload := c.payload
	if len(payload) == 0 {
		var err error
		payload, err = json.Marshal(c.Payload)
		if err != nil {
			return nil, fmt.Errorf("marshal CRL payload: %w", err)
		}
	}
	return json.Marshal(crlWire{
		Payload:        base64.RawURLEncoding.EncodeToString(payload),
		Signature:      c.Signature,
		MLDSASignature: c.MLDSASignature,
	})
}

func (c *CRL) UnmarshalJSON(data []byte) error {
	var wire crlWire
	if err := decodeLicenseJSON(data, &wire); err != nil {
		return err
	}
	payload, err := decodeArtifactBase64(wire.Payload, wire.MLDSASignature)
	if err != nil {
		return fmt.Errorf("decode CRL payload: %w", err)
	}
	if err := decodeLicenseJSON(payload, &c.Payload); err != nil {
		return fmt.Errorf("parse CRL payload: %w", err)
	}
	sum := sha256.Sum256(payload)
	c.Signature = wire.Signature
	c.MLDSASignature = wire.MLDSASignature
	c.SHA256 = hex.EncodeToString(sum[:])
	c.payload = slices.Clone(payload)
	c.buildIndex()
	return nil
}

func ParseAndVerifyCRL(data []byte, publicKey ed25519.PublicKey, now time.Time, keys ...*pqsig.PublicKey) (CRL, error) {
	crl, err := ParseAndVerifyCRLSignatureOnly(data, publicKey, keys...)
	if err != nil {
		return CRL{}, err
	}
	if err := validateCRLPayload(crl.Payload, now); err != nil {
		return CRL{}, err
	}
	return crl, nil
}

// ParseAndVerifyCRLSignatureOnly verifies a CRL's Ed25519 signature and
// structural validity but does NOT enforce expiry against the current clock.
// It exists for the issuer-side high-water RECOVERY path, where the input is a
// historical, possibly-expired published CRL whose only load-bearing field is
// its monotonic generation. It must NEVER be used for a trust decision on a
// license token — use ParseAndVerifyCRL (which enforces expiry) for that.
func ParseAndVerifyCRLSignatureOnly(data []byte, publicKey ed25519.PublicKey, keys ...*pqsig.PublicKey) (CRL, error) {
	if len(publicKey) != ed25519.PublicKeySize {
		return CRL{}, errors.New("invalid public key")
	}
	if len(data) > MaxCRLFileBytes {
		return CRL{}, errors.New("license CRL exceeds maximum size")
	}
	var wire crlWire
	if err := decodeLicenseJSON(data, &wire); err != nil {
		return CRL{}, fmt.Errorf("parse license CRL: %w", err)
	}
	payload, err := decodeArtifactBase64(wire.Payload, wire.MLDSASignature)
	if err != nil {
		return CRL{}, fmt.Errorf("decode CRL payload: %w", err)
	}
	sig, err := decodeArtifactBase64(wire.Signature, wire.MLDSASignature)
	if err != nil {
		return CRL{}, fmt.Errorf("decode CRL signature: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return CRL{}, errors.New("invalid CRL signature size")
	}
	if err := verifyArtifact(crlDomain, payload, sig, wire.MLDSASignature, publicKey, keys); err != nil {
		return CRL{}, fmt.Errorf("invalid CRL signature: %w", err)
	}
	var payloadClaims CRLPayload
	if err := decodeLicenseJSON(payload, &payloadClaims); err != nil {
		return CRL{}, fmt.Errorf("parse CRL payload: %w", err)
	}
	if err := checkEnvelopeVersion(payloadClaims.Version, wire.MLDSASignature); err != nil {
		return CRL{}, err
	}
	sum := sha256.Sum256(payload)
	crl := CRL{
		Payload:        payloadClaims,
		Signature:      wire.Signature,
		MLDSASignature: wire.MLDSASignature,
		SHA256:         hex.EncodeToString(sum[:]),
		payload:        slices.Clone(payload),
	}
	crl.buildIndex()
	return crl, nil
}

// LoadCRLFile reads the same bounded envelope accepted by the verifier.
func LoadCRLFile(path string) ([]byte, error) {
	data, err := loadLicenseArtifact(path, MaxCRLFileBytes)
	if err != nil {
		return nil, fmt.Errorf("read license CRL: %w", err)
	}
	return data, nil
}

func LoadAndVerifyCRL(path string, publicKey ed25519.PublicKey, now time.Time, keys ...*pqsig.PublicKey) (CRL, error) {
	data, err := LoadCRLFile(path)
	if err != nil {
		return CRL{}, err
	}
	return ParseAndVerifyCRL(data, publicKey, now, keys...)
}

// DualSigned reports the verified payload format. Only call this on a CRL
// returned by a signature-verifying API when making a trust decision.
func (c CRL) DualSigned() bool { return c.Payload.Version == dualVersion }

func (c CRL) RevocationFor(id string) (RevokedLicense, bool) {
	if c.index != nil {
		i, ok := c.index[id]
		if !ok || i < 0 || i >= len(c.Payload.Revoked) {
			return RevokedLicense{}, false
		}
		return c.Payload.Revoked[i], true
	}
	for _, revoked := range c.Payload.Revoked {
		if revoked.ID == id {
			return revoked, true
		}
	}
	return RevokedLicense{}, false
}

func (c CRL) CheckLicense(lic License) error {
	revoked, ok := c.RevocationFor(lic.ID)
	if !ok {
		return nil
	}
	if revoked.Reason == "" {
		return fmt.Errorf("%w: %s", ErrLicenseRevoked, lic.ID)
	}
	return fmt.Errorf("%w: %s (%s)", ErrLicenseRevoked, lic.ID, revoked.Reason)
}

// RevocationForIntermediate returns the revocation record for an intermediate
// serial, if present.
func (c CRL) RevocationForIntermediate(serial string) (RevokedIntermediate, bool) {
	if c.intIndex != nil {
		i, ok := c.intIndex[serial]
		if !ok || i < 0 || i >= len(c.Payload.RevokedIntermediates) {
			return RevokedIntermediate{}, false
		}
		return c.Payload.RevokedIntermediates[i], true
	}
	for _, revoked := range c.Payload.RevokedIntermediates {
		if revoked.Serial == serial {
			return revoked, true
		}
	}
	return RevokedIntermediate{}, false
}

// CheckIntermediate returns ErrIntermediateRevoked when the given intermediate
// serial is revoked. An empty serial is treated as revoked (fail closed): an
// intermediate with no serial cannot be tracked for rotation.
func (c CRL) CheckIntermediate(serial string) error {
	if serial == "" {
		return fmt.Errorf("%w: missing serial", ErrIntermediateRevoked)
	}
	revoked, ok := c.RevocationForIntermediate(serial)
	if !ok {
		return nil
	}
	if revoked.Reason == "" {
		return fmt.Errorf("%w: %s", ErrIntermediateRevoked, serial)
	}
	return fmt.Errorf("%w: %s (%s)", ErrIntermediateRevoked, serial, revoked.Reason)
}

// CheckFreshness fails closed when the CRL's IssuedAt is older than maxAge
// relative to now. maxAge <= 0 disables the check. A CRL issued in the future
// (beyond a small skew) is also rejected: a forward-dated IssuedAt would let a
// stale CRL masquerade as fresh. The signed expiry check in validateCRLPayload
// is orthogonal — a CRL can be unexpired yet stale.
func (c CRL) CheckFreshness(now time.Time, maxAge time.Duration) error {
	if maxAge <= 0 {
		return nil
	}
	issued := c.Payload.IssuedAt
	if issued <= 0 {
		return fmt.Errorf("%w: CRL missing issued_at", ErrCRLStale)
	}
	issuedAt := time.Unix(issued, 0)
	age := now.Sub(issuedAt)
	if age > maxAge {
		return fmt.Errorf("%w: issued %s ago (max %s)", ErrCRLStale, age.Round(time.Second), maxAge)
	}
	// Guard against a forward-dated CRL beyond a generous clock-skew window.
	const maxForwardSkew = time.Hour
	if age < -maxForwardSkew {
		return fmt.Errorf("%w: issued_at is %s in the future", ErrCRLStale, (-age).Round(time.Second))
	}
	return nil
}

// VerifyWithCRL verifies a token against publicKey (expiry evaluated against the
// wall clock) and checks it against the supplied CRL. It is the wall-clock
// wrapper around verifyWithCRLAt; the intermediate chain uses verifyWithCRLAt so
// token expiry shares the injected clock with the intermediate window and CRL
// expiry/freshness.
func VerifyWithCRL(token string, publicKey ed25519.PublicKey, crl *CRL) (License, error) {
	return verifyWithCRLAt(token, publicKey, crl, time.Now())
}

// verifyWithCRLAt is the clock-aware variant. now is the instant the license
// expiry is evaluated against, threaded from the chain so every temporal check
// (token expiry, intermediate validity window, CRL expiry/freshness) pivots on
// one clock.
func verifyWithCRLAt(token string, publicKey ed25519.PublicKey, crl *CRL, now time.Time, keys ...*pqsig.PublicKey) (License, error) {
	lic, err := verifyAt(token, publicKey, now, keys...)
	if err != nil {
		return lic, err
	}
	if crl != nil {
		if err := crl.checkTokenFormat(token); err != nil {
			return License{}, err
		}
		if err := crl.CheckLicense(lic); err != nil {
			return lic, err
		}
	}
	return lic, nil
}

func (c CRL) checkTokenFormat(token string) error {
	if IsDualToken(token) && !c.DualSigned() {
		return errors.New("a v2 license requires a v2 CRL when revocation checking is configured")
	}
	return nil
}

func validateCRLPayload(payload CRLPayload, now time.Time) error {
	if payload.Version != CRLVersion && payload.Version != dualVersion {
		return fmt.Errorf("unsupported CRL version %d", payload.Version)
	}
	if payload.IssuedAt <= 0 {
		return errors.New("CRL missing issued_at")
	}
	if payload.ExpiresAt <= 0 {
		return errors.New("CRL missing expires_at")
	}
	if payload.ExpiresAt <= payload.IssuedAt {
		return errors.New("CRL expires_at must be after issued_at")
	}
	if now.Unix() > payload.ExpiresAt {
		return fmt.Errorf("license CRL expired on %s", time.Unix(payload.ExpiresAt, 0).UTC().Format(time.DateOnly))
	}
	ids := make([]string, 0, len(payload.Revoked))
	for _, revoked := range payload.Revoked {
		if revoked.ID == "" {
			return errors.New("CRL contains revoked license with empty id")
		}
		if revoked.RevokedAt <= 0 {
			return fmt.Errorf("CRL revocation %s missing revoked_at", revoked.ID)
		}
		ids = append(ids, revoked.ID)
	}
	slices.Sort(ids)
	for i := 1; i < len(ids); i++ {
		if ids[i] == ids[i-1] {
			return fmt.Errorf("CRL contains duplicate license id %s", ids[i])
		}
	}
	serials := make([]string, 0, len(payload.RevokedIntermediates))
	for _, revoked := range payload.RevokedIntermediates {
		if revoked.Serial == "" {
			return errors.New("CRL contains revoked intermediate with empty serial")
		}
		if revoked.RevokedAt <= 0 {
			return fmt.Errorf("CRL intermediate revocation %s missing revoked_at", revoked.Serial)
		}
		serials = append(serials, revoked.Serial)
	}
	slices.Sort(serials)
	for i := 1; i < len(serials); i++ {
		if serials[i] == serials[i-1] {
			return fmt.Errorf("CRL contains duplicate intermediate serial %s", serials[i])
		}
	}
	return nil
}

func (c *CRL) buildIndex() {
	c.index = make(map[string]int, len(c.Payload.Revoked))
	for i, revoked := range c.Payload.Revoked {
		c.index[revoked.ID] = i
	}
	c.intIndex = make(map[string]int, len(c.Payload.RevokedIntermediates))
	for i, revoked := range c.Payload.RevokedIntermediates {
		c.intIndex[revoked.Serial] = i
	}
}
