// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package release

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"filippo.io/mldsa"

	"github.com/luckyPipewrench/pipelock/internal/pqsig"
)

const (
	// ManifestMLDSASigFile holds detached ML-DSA-87 signatures over the exact
	// release.json bytes. It is a separate asset because installed clients
	// accept exactly one Ed25519 signature in release.json.sig.
	ManifestMLDSASigFile = "release.json.mldsa"

	ed25519KeyAlg = "ed25519"
	mldsaDomain   = pqsig.Domain("pipelock release manifest v1")

	// maxRevokedKeys caps the revocation list carried in a single release
	// manifest. Saved update state allows more so a manifest at the limit
	// cannot block a later recovery release from adding revocations.
	maxRevokedKeys = 256
)

var (
	// ErrMLDSASignature means the ML-DSA half of a dual-signed release failed.
	ErrMLDSASignature = pqsig.ErrSignature
	// ErrKeyRevoked means a key named by the release manifest is revoked.
	ErrKeyRevoked = pqsig.ErrRevoked
)

// Trust is the release trust one client applies to one release.
type Trust struct {
	// Ed25519Hex and MLDSAHex are the keys allowed to sign the release.
	Ed25519Hex, MLDSAHex string
	// RequireMLDSA is decided by the installed binary's whole keyring, never by
	// the downloaded release, so a release can't waive it. It stays
	// true when the keys allowed for this release's channel are empty.
	RequireMLDSA bool
	// Revoked key IDs never verify a release, even when a keyring lists them.
	Revoked []string
}

// Verify checks the Ed25519 signature and, when required, an ML-DSA signature
// over the same bytes. Neither can stand in for the other.
func (t Trust) Verify(data, ed25519Sig, mldsaSig []byte) (Verification, error) {
	v, err := VerifyManifest(data, ed25519Sig, t.Ed25519Hex)
	if err != nil {
		return Verification{}, err
	}
	raw, err := hex.DecodeString(v.SignerKeyHex)
	if err != nil {
		return Verification{}, fmt.Errorf("%w: %w", ErrReleaseTrustInput, err)
	}
	if id := pqsig.FormatKeyID(ed25519KeyAlg, raw); t.revokedBy(v.Manifest, id) {
		return Verification{}, fmt.Errorf("%w: %s", ErrKeyRevoked, id)
	}
	if !t.RequireMLDSA {
		return v, nil
	}
	id, err := t.verifyMLDSA(data, mldsaSig, v.Manifest)
	if err != nil {
		return Verification{}, err
	}
	v.MLDSAKeyID = id
	return v, nil
}

// revokedBy also refuses a manifest that revokes the key that signed it.
func (t Trust) revokedBy(m Manifest, id string) bool {
	return slices.Contains(t.Revoked, id) || slices.Contains(m.RevokedKeys, id)
}

func (t Trust) verifyMLDSA(data, sigFile []byte, m Manifest) (string, error) {
	keys, err := parseMLDSAKeyring(t.MLDSAHex)
	if err != nil {
		return "", err
	}
	return mldsaDomain.Verify(keys, data, sigFile, func(id string) bool { return t.revokedBy(m, id) })
}

// SignManifestMLDSA returns one line of release.json.mldsa for these exact bytes.
func SignManifestMLDSA(data []byte, key *pqsig.PrivateKey) (string, error) {
	return mldsaDomain.Sign(key, data)
}

// SigningInput is what a signer that holds the private keys elsewhere, such as a
// hardware module, needs for one manifest.
type SigningInput struct {
	// Ed25519Message is signed whole with pure Ed25519.
	Ed25519Message []byte
	// MLDSAMu is the 64-byte FIPS 204 message representative. It already covers
	// the public key, the context string and the manifest, so a signer without
	// context support still produces a standard signature.
	MLDSAMu []byte
}

// NewSigningInput computes the signing input for the manifest and ML-DSA key.
func NewSigningInput(data []byte, mldsaPublicHex string) (SigningInput, error) {
	key, err := pqsig.ParsePublicKey(mldsaPublicHex)
	if err != nil {
		return SigningInput{}, err
	}
	mu, err := mldsaDomain.Mu(key, data)
	if err != nil {
		return SigningInput{}, err
	}
	return SigningInput{Ed25519Message: append([]byte(signingDomain), data...), MLDSAMu: mu}, nil
}

// EncodeEd25519Signature checks a raw signature made elsewhere against the
// manifest's declared signer and returns the release.json.sig text.
func EncodeEd25519Signature(data, raw []byte) (string, error) {
	manifest, err := ParseManifest(data)
	if err != nil {
		return "", err
	}
	text := manifestSignaturePrefix + hex.EncodeToString(raw)
	if _, err := VerifyManifest(data, []byte(text), manifest.SignerKeyID); err != nil {
		return "", err
	}
	return text, nil
}

// EncodeMLDSASignature checks a raw signature made elsewhere and returns its
// release.json.mldsa line.
func EncodeMLDSASignature(data, raw []byte, mldsaPublicHex string) (string, error) {
	key, err := pqsig.ParsePublicKey(mldsaPublicHex)
	if err != nil {
		return "", err
	}
	return mldsaDomain.Encode(key, data, raw)
}

// PublicKeyID returns the ID that revokes a raw hex public key. The two
// supported key types have different lengths, so the length names the type.
func PublicKeyID(publicHex string) (string, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(publicHex))
	if err == nil {
		switch len(raw) {
		case ed25519.PublicKeySize:
			return pqsig.FormatKeyID(ed25519KeyAlg, raw), nil
		case mldsa.MLDSA87PublicKeySize:
			return pqsig.FormatKeyID(pqsig.Algorithm, raw), nil
		}
	}
	return "", fmt.Errorf("%w: expected a hex Ed25519 or ML-DSA-87 public key", ErrReleaseTrustInput)
}

// CheckMLDSAKeyring validates a keyring and returns its number of keys. An empty
// keyring is valid and means the binary does not require ML-DSA.
func CheckMLDSAKeyring(keyringHex string) (int, error) {
	if strings.TrimSpace(keyringHex) == "" {
		return 0, nil
	}
	keys, err := parseMLDSAKeyring(keyringHex)
	return len(keys), err
}

// CheckNotRevoked refuses a keyring that still embeds a revoked key.
func CheckNotRevoked(revoked []string, keyrings ...string) error {
	for _, keyring := range keyrings {
		for part := range strings.SplitSeq(keyring, ",") {
			if strings.TrimSpace(part) == "" {
				continue
			}
			id, err := PublicKeyID(part)
			if err != nil {
				return err
			}
			if slices.Contains(revoked, id) {
				return fmt.Errorf("%w: %s is still in a release keyring", ErrKeyRevoked, id)
			}
		}
	}
	return nil
}

// ValidateRevokedKeys accepts IDs for algorithms this build doesn't know, so a
// later release can revoke a key type introduced after this client.
func ValidateRevokedKeys(ids []string) error {
	return ValidateRevokedKeysLimit(ids, maxRevokedKeys)
}

// ValidateRevokedKeysLimit validates revoked key IDs against a caller-chosen
// upper bound.
func ValidateRevokedKeysLimit(ids []string, limit int) error {
	if limit <= 0 {
		return fmt.Errorf("invalid revoked key limit %d", limit)
	}
	if len(ids) > limit {
		return fmt.Errorf("%d revoked keys exceeds the limit of %d", len(ids), limit)
	}
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if !pqsig.ValidKeyID(id) {
			return fmt.Errorf("malformed revoked key ID %q", id)
		}
		if _, dup := seen[id]; dup {
			return fmt.Errorf("duplicate revoked key ID %q", id)
		}
		seen[id] = struct{}{}
	}
	return nil
}

func parseMLDSAKeyring(keyringHex string) ([]*pqsig.PublicKey, error) {
	if strings.TrimSpace(keyringHex) == "" {
		return nil, fmt.Errorf("%w: no ML-DSA key is trusted for this release", ErrNoReleaseKey)
	}
	keys, err := pqsig.ParseKeys(strings.Split(keyringHex, ","))
	if err != nil {
		return nil, fmt.Errorf("%w: ML-DSA release keyring: %w", ErrReleaseTrustInput, err)
	}
	return keys, nil
}
