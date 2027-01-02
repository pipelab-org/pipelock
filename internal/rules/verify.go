// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

// Trust tier constants identify how a bundle's signature was verified.
const (
	TrustTierOfficial   = "official"
	TrustTierThirdParty = "third-party"
	TrustTierUnsigned   = "unsigned"
)

// bundleFilename is the expected name of the bundle manifest file.
const bundleFilename = "bundle.yaml"

// VerifyResult holds the outcome of signature verification.
type VerifyResult struct {
	// Tier indicates trust level: official, third-party, or unsigned.
	Tier string
	// SignerFingerprint is the lowercase hex fingerprint of the key that
	// produced the valid signature.
	SignerFingerprint string
	// MLDSASignerID identifies the verified companion signer when required.
	MLDSASignerID string
}

// TrustPolicy is the pair of inputs that decides WHICH signing keys a rule bundle
// may be verified against: the operator's configured third-party keys, and whether
// the compiled-in official keyring is trusted at all.
//
// They travel together as one value because using either without the other is always
// a bug. Passing trusted keys while dropping the embedded-keyring decision silently
// re-trusts the vendor key an operator asked to remove; passing the flag without the
// keys silently empties the trust set. Separate parameters let a caller do both by
// omission, which is exactly the failure this type prevents.
type TrustPolicy struct {
	TrustedKeys       []config.TrustedKey
	TrustEmbeddedKeys bool
}

// DefaultTrustPolicy is the backward-compatible policy: the operator's keys plus the
// embedded official keyring, which is what every caller got before the keyring became
// optional.
func DefaultTrustPolicy(trustedKeys []config.TrustedKey) TrustPolicy {
	return TrustPolicy{TrustedKeys: trustedKeys, TrustEmbeddedKeys: true}
}

// VerifyBundleSignature verifies the signature on bundleDir/bundle.yaml
// against the embedded keyring and any additional trusted keys.
//
// It loads bundle.yaml and bundle.yaml.sig, then tries each key in the
// embedded keyring first (official tier), then each trusted key (third-party
// tier). It also verifies the ML-DSA companion when the matched signer requires it.
func VerifyBundleSignature(bundleDir string, trustedKeys []config.TrustedKey) (*VerifyResult, error) {
	return VerifyBundleSignatureWithPolicy(bundleDir, DefaultTrustPolicy(trustedKeys))
}

// VerifyBundleSignatureWithPolicy verifies a bundle signature with an explicit
// embedded-keyring trust policy.
func VerifyBundleSignatureWithPolicy(bundleDir string, policy TrustPolicy) (*VerifyResult, error) {
	bundlePath := filepath.Join(bundleDir, bundleFilename)
	data, err := os.ReadFile(filepath.Clean(bundlePath))
	if err != nil {
		return nil, fmt.Errorf("reading bundle: %w", err)
	}

	return verifyBundleSignatureOnDisk(data, bundlePath, policy)
}

func verifyBundleSignatureOnDisk(data []byte, bundlePath string, policy TrustPolicy) (*VerifyResult, error) {
	sig, err := signing.LoadSignature(bundlePath + signing.SigExtension)
	if err != nil {
		return nil, fmt.Errorf("loading signature: %w", err)
	}
	return VerifyBundleSignatureBytes(data, sig, func() ([]byte, error) {
		return ReadMLDSASignature(bundlePath + MLDSASignatureSuffix)
	}, policy)
}

// VerifyBundleSignatureBytes verifies the detached Ed25519 signature and reads
// the companion only when the matched signer requires it.
func VerifyBundleSignatureBytes(data, sig []byte, readCompanion func() ([]byte, error), policy TrustPolicy) (*VerifyResult, error) {
	return findSigner(data, sig, readCompanion, policy)
}

// CheckSignerPinning verifies that the current signer fingerprint matches
// the pinned fingerprint from a lock file. If allowRotation is true,
// mismatches are permitted (the caller should update the lock file).
func CheckSignerPinning(pinnedFP, currentFP string, allowRotation bool) error {
	if pinnedFP == currentFP {
		return nil
	}

	if allowRotation {
		return nil
	}

	return fmt.Errorf("signer fingerprint mismatch: pinned %q, got %q (use --allow-key-rotation to permit key changes)", pinnedFP, currentFP)
}

// VerifyIntegrity checks the integrity of a bundle directory.
//
// For signed bundles (unsigned == false): verifies the Ed25519 signature and
// any required ML-DSA companion, resolving the signer from the
// embedded keyring and trusted keys, then verifying it matches signerFP.
//
// For unsigned bundles: computes SHA-256 of bundle.yaml and compares it
// to expectedSHA256. A signer fingerprint is inconsistent with unsigned status.
//
// Returns an error on verification failure. The caller decides whether to
// skip the bundle or abort.
func VerifyIntegrity(bundleDir string, unsigned bool, signerFP, expectedSHA256 string, trustedKeys []config.TrustedKey) error {
	return VerifyIntegrityWithPolicy(bundleDir, unsigned, signerFP, expectedSHA256, DefaultTrustPolicy(trustedKeys))
}

// VerifyIntegrityWithPolicy checks bundle integrity with an explicit
// embedded-keyring trust policy.
func VerifyIntegrityWithPolicy(bundleDir string, unsigned bool, signerFP, expectedSHA256 string, policy TrustPolicy) error {
	bundlePath := filepath.Join(bundleDir, bundleFilename)

	if unsigned {
		return verifyUnsignedIntegrity(bundlePath, signerFP, expectedSHA256, policy.TrustEmbeddedKeys)
	}

	data, err := os.ReadFile(filepath.Clean(bundlePath))
	if err != nil {
		return fmt.Errorf("integrity check: reading bundle: %w", err)
	}
	return VerifyIntegrityBytesWithPolicy(data, bundleDir, false, signerFP, expectedSHA256, policy)
}

// VerifyIntegrityBytes checks integrity using pre-read bundle data, avoiding
// TOCTOU issues where the file could change between read and verify. Used by
// the loader which reads bundle.yaml once and needs to verify those exact bytes.
func VerifyIntegrityBytes(data []byte, bundleDir string, unsigned bool, signerFP, expectedSHA256 string, trustedKeys []config.TrustedKey) error {
	return VerifyIntegrityBytesWithPolicy(data, bundleDir, unsigned, signerFP, expectedSHA256, DefaultTrustPolicy(trustedKeys))
}

// VerifyIntegrityBytesWithPolicy checks integrity using pre-read bundle data
// and an explicit embedded-keyring trust policy.
func VerifyIntegrityBytesWithPolicy(data []byte, bundleDir string, unsigned bool, signerFP, expectedSHA256 string, policy TrustPolicy) error {
	if unsigned {
		return verifyUnsignedIntegrityBytes(data, signerFP, expectedSHA256, policy.TrustEmbeddedKeys)
	}

	// SHA-256 check applies to signed bundles when the lock pins a digest.
	if expectedSHA256 != "" {
		hash := sha256.Sum256(data)
		actual := hex.EncodeToString(hash[:])
		if actual != expectedSHA256 {
			return fmt.Errorf("integrity check: SHA-256 mismatch: expected %q, got %q", expectedSHA256, actual)
		}
	}

	result, err := verifyBundleSignatureOnDisk(data, filepath.Join(bundleDir, bundleFilename), policy)
	if err != nil {
		return fmt.Errorf("integrity check: %w", err)
	}

	if result.SignerFingerprint != signerFP {
		return fmt.Errorf("integrity check: signer fingerprint %q does not match expected %q", result.SignerFingerprint, signerFP)
	}

	return nil
}

// findSigner is the single key-scanning helper. It tries the embedded keyring
// (official tier) then trusted keys (third-party tier) and returns the first
// match. Both VerifyBundleSignature (disk I/O) and VerifyIntegrityBytes
// (pre-read data) delegate here so the trust path cannot drift.
func findSigner(data, sig []byte, readCompanion func() ([]byte, error), policy TrustPolicy) (*VerifyResult, error) {
	if policy.TrustEmbeddedKeys {
		for _, key := range EmbeddedKeyring() {
			if ed25519.Verify(key, data, sig) {
				keys, err := embeddedMLDSAKeys()
				if err != nil {
					return nil, err
				}
				pinned, err := configuredPin(key, policy.TrustedKeys)
				if err != nil {
					return nil, err
				}
				id, err := verifyMLDSARequirements(data, readCompanion, keys, pinned)
				if err != nil {
					return nil, err
				}
				return &VerifyResult{Tier: TrustTierOfficial, SignerFingerprint: KeyFingerprint(key), MLDSASignerID: id}, nil
			}
		}
	}
	for i, tk := range policy.TrustedKeys {
		if strings.TrimSpace(tk.Name) == "" {
			return nil, fmt.Errorf("bundle signature: trusted key %d name is empty", i)
		}
		if len(tk.PublicKey) != ed25519.PublicKeySize*2 {
			return nil, fmt.Errorf("bundle signature: trusted key %d %q public_key must be exactly 64 hex chars", i, tk.Name)
		}
		if tk.PublicKey != strings.ToLower(tk.PublicKey) {
			return nil, fmt.Errorf("bundle signature: trusted key %d %q public_key must be lowercase hex", i, tk.Name)
		}
		raw, err := hex.DecodeString(tk.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("bundle signature: trusted key %d %q public_key invalid hex: %w", i, tk.Name, err)
		}
		if len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("bundle signature: trusted key %d %q public_key must decode to 32 bytes", i, tk.Name)
		}
		key := ed25519.PublicKey(raw)
		if ed25519.Verify(key, data, sig) {
			keys, err := trustedMLDSAKeys(tk, policy.TrustedKeys[i+1:])
			if err != nil {
				return nil, err
			}
			id, err := verifyMLDSARequirements(data, readCompanion, keys)
			if err != nil {
				return nil, err
			}
			return &VerifyResult{Tier: TrustTierThirdParty, SignerFingerprint: KeyFingerprint(key), MLDSASignerID: id}, nil
		}
	}
	return nil, fmt.Errorf("bundle signature: no matching signer found")
}

// configuredPin returns the operator's ML-DSA pin for an embedded signer. A pin
// adds to what the build requires, and never disappears because the build
// already trusts the same Ed25519 key.
func configuredPin(signer ed25519.PublicKey, trusted []config.TrustedKey) ([]*pqsig.PublicKey, error) {
	for i, tk := range trusted {
		if strings.EqualFold(tk.PublicKey, hex.EncodeToString(signer)) {
			return trustedMLDSAKeys(tk, trusted[i+1:])
		}
	}
	return nil, nil
}

// trustedMLDSAKeys guards direct callers as well as config-loaded policy.
// Repeated Ed25519 keys must agree on the ML-DSA requirement.
func trustedMLDSAKeys(matched config.TrustedKey, remaining []config.TrustedKey) ([]*pqsig.PublicKey, error) {
	matchedKey, err := pqsig.ParseOptionalPublicKey(matched.MLDSAPublicKey)
	if err != nil {
		return nil, fmt.Errorf("bundle signature: trusted key %q mldsa_public_key: %w", matched.Name, err)
	}
	for _, candidate := range remaining {
		if !strings.EqualFold(candidate.PublicKey, matched.PublicKey) {
			continue
		}
		candidateKey, err := pqsig.ParseOptionalPublicKey(candidate.MLDSAPublicKey)
		if err != nil {
			return nil, fmt.Errorf("bundle signature: trusted key %q mldsa_public_key: %w", candidate.Name, err)
		}
		if !mldsaPinsEqual(matchedKey, candidateKey) {
			return nil, fmt.Errorf("bundle signature: conflicting mldsa_public_key pins for trusted key %q", matched.Name)
		}
	}
	if matchedKey == nil {
		return nil, nil
	}
	return []*pqsig.PublicKey{matchedKey}, nil
}

func mldsaPinsEqual(a, b *pqsig.PublicKey) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(b)
}

// verifyUnsignedIntegrity computes SHA-256 of the bundle file and compares
// it to the expected hash.
func verifyUnsignedIntegrity(bundlePath, signerFP, expectedSHA256 string, allowUnsigned bool) error {
	data, err := os.ReadFile(filepath.Clean(bundlePath))
	if err != nil {
		return fmt.Errorf("integrity check: reading bundle: %w", err)
	}

	return verifyUnsignedIntegrityBytes(data, signerFP, expectedSHA256, allowUnsigned)
}

func verifyUnsignedIntegrityBytes(data []byte, signerFP, expectedSHA256 string, allowUnsigned bool) error {
	if signerFP != "" {
		return fmt.Errorf("integrity check: unsigned bundle must not have a signer fingerprint")
	}
	if !allowUnsigned {
		return fmt.Errorf("integrity check: unsigned bundles are disabled when rules.trust_embedded_keys is false")
	}
	if expectedSHA256 == "" {
		return fmt.Errorf("integrity check: missing SHA-256 for unsigned bundle")
	}

	hash := sha256.Sum256(data)
	actual := hex.EncodeToString(hash[:])

	if actual != expectedSHA256 {
		return fmt.Errorf("integrity check: SHA-256 mismatch: expected %q, got %q", expectedSHA256, actual)
	}

	return nil
}
