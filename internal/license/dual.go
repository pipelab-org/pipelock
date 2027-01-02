// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package license

import (
	"crypto/ed25519"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/securefile"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

const (
	// AcceptLegacySignatures must stay true until every active v1 license
	// has expired or been reissued and all configured certificates and CRLs
	// have migrated.
	AcceptLegacySignatures              = true
	dualVersion                         = 2
	dualTokenPrefix                     = "pipelock_lic_" + "v2_"
	tokenDomain            pqsig.Domain = "pipelock-license-token-v2"
	intermediateDomain     pqsig.Domain = "pipelock-license-intermediate-v2"
	crlDomain              pqsig.Domain = "pipelock-license-crl-v2"
	exportDomain           pqsig.Domain = "pipelock-license-issuance-export-v2"

	// The pqsig signature line contains the algorithm, hex key digest and
	// padded standard base64 signature. It has no terminating newline.
	pqSignatureSize = pqsig.SignatureLineSize

	PurposeRootMLDSA             = "license-root"
	PurposeIssuerMLDSA           = "license-issuer"
	EnvLicenseMLDSAPublicKey     = "PIPELOCK_LICENSE_MLDSA_PUBLIC_KEY"
	EnvLicenseMLDSAPublicKeyFile = "PIPELOCK_LICENSE_MLDSA_PUBLIC_KEY_FILE"
)

var errLegacyLicenseDisabled = errors.New("legacy v1 license signatures are disabled")

//go:embed mldsa_keys.txt
var embeddedMLDSARoots string

// checkLicenseVersion checks the version after cryptographic verification
// of the envelope, before the decoded claims can be used.
func checkLicenseVersion(version int, allowLegacy bool) error {
	switch version {
	case 1:
		if !allowLegacy {
			return errLegacyLicenseDisabled
		}
	case dualVersion:
	default:
		return fmt.Errorf("unsupported license signature version %d", version)
	}
	return nil
}

func checkEnvelopeVersion(version int, pqSignature string) error {
	if err := checkLicenseVersion(version, AcceptLegacySignatures); err != nil {
		return err
	}
	if (version == dualVersion) != (pqSignature != "") {
		return errors.New("license signature envelope does not match its payload version")
	}
	return nil
}

func ed25519DualMessage(domain pqsig.Domain, data []byte) []byte {
	return slices.Concat([]byte(domain), []byte("\x00ed25519\x00"), data)
}

func signDual(domain pqsig.Domain, data []byte, key ed25519.PrivateKey, pq *pqsig.PrivateKey) ([]byte, string, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, "", errors.New("invalid private key size")
	}
	line, err := domain.Sign(pq, data)
	if err != nil {
		return nil, "", fmt.Errorf("sign %s: %w", domain, err)
	}
	return ed25519.Sign(key, ed25519DualMessage(domain, data)), line, nil
}

func verifyDual(domain pqsig.Domain, data, classical []byte, pq string, pub ed25519.PublicKey, keys []*pqsig.PublicKey) error {
	if len(keys) == 0 {
		return fmt.Errorf("verify %s: %w", domain, pqsig.ErrNoKey)
	}
	if slices.Contains(keys, nil) {
		return fmt.Errorf("verify %s: invalid ML-DSA license trust configuration: %w", domain, pqsig.ErrKey)
	}
	if !ed25519.Verify(pub, ed25519DualMessage(domain, data), classical) {
		return errors.New("invalid Ed25519 license signature")
	}
	if len(pq) != pqSignatureSize || strings.ContainsAny(pq, " \t\r\n") {
		return errors.New("malformed ML-DSA license signature")
	}
	if _, err := domain.Verify(keys, data, []byte(pq), nil); err != nil {
		return fmt.Errorf("verify %s: %w", domain, err)
	}
	return nil
}

// IssueDual signs the same claims as Issue, in the v2 token format.
func IssueDual(l License, key ed25519.PrivateKey, pq *pqsig.PrivateKey) (string, error) {
	payload, err := json.Marshal(l)
	if err != nil {
		return "", fmt.Errorf("marshal license: %w", err)
	}
	if base64.RawURLEncoding.EncodedLen(len(payload)+ed25519.SignatureSize+pqSignatureSize) > maxTokenBytes {
		return "", errors.New("license token exceeds maximum size")
	}
	sig, line, err := signDual(tokenDomain, payload, key, pq)
	if err != nil {
		return "", err
	}
	return dualTokenPrefix + base64.RawURLEncoding.EncodeToString(slices.Concat(payload, sig, []byte(line))), nil
}

func splitDualToken(token string) (payload, classical []byte, pq string, err error) {
	encoded := strings.TrimPrefix(token, dualTokenPrefix)
	if len(encoded) > maxTokenBytes || strings.ContainsAny(encoded, "\r\n") {
		return nil, nil, "", errors.New("invalid v2 license token size or encoding")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, nil, "", fmt.Errorf("decode v2 license: %w", err)
	}
	end := len(raw) - pqSignatureSize
	start := end - ed25519.SignatureSize
	if start <= 0 {
		return nil, nil, "", errors.New("v2 license token too short")
	}
	return raw[:start], raw[start:end], string(raw[end:]), nil
}

func parseMLDSARoots(data string) ([]*pqsig.PublicKey, error) {
	var texts []string
	for line := range strings.Lines(data) {
		line, _, _ = strings.Cut(line, "#")
		if text := strings.TrimSpace(line); text != "" {
			texts = append(texts, text)
		}
	}
	return pqsig.ParseKeys(texts)
}

func loadMLDSAPublicKeys(path string) ([]*pqsig.PublicKey, error) {
	data, err := securefile.Read(path, securefile.Options{MaxBytes: pqsig.MaxFileBytes, DisallowedPerms: securefile.DisallowGroupOrWorldWrite})
	if err != nil {
		return nil, fmt.Errorf("read ML-DSA license public keys: %w", err)
	}
	keys, err := parseMLDSARoots(string(data))
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, pqsig.ErrNoKey
	}
	return keys, nil
}

type artifactSigning struct {
	version   int
	pq        *pqsig.PrivateKey
	sizeLimit int
}

func signArtifact(domain pqsig.Domain, data []byte, key ed25519.PrivateKey, opts artifactSigning) (string, string, error) {
	if (opts.version == dualVersion) != (opts.pq != nil) {
		return "", "", errors.New("license artifact version does not match signing keys")
	}
	if opts.pq == nil {
		return base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, data)), "", nil
	}
	const envelopeOverhead = len(`{"payload":"","signature":"","mldsa_signature":""}`)
	if base64.RawURLEncoding.EncodedLen(len(data))+base64.RawURLEncoding.EncodedLen(ed25519.SignatureSize)+pqSignatureSize+envelopeOverhead > opts.sizeLimit {
		return "", "", fmt.Errorf("%s exceeds maximum encoded size", domain)
	}
	sig, line, err := signDual(domain, data, key, opts.pq)
	return base64.RawURLEncoding.EncodeToString(sig), line, err
}

func verifyArtifact(domain pqsig.Domain, data, sig []byte, pq string, key ed25519.PublicKey, keys []*pqsig.PublicKey) error {
	if pq != "" {
		return verifyDual(domain, data, sig, pq, key, keys)
	}
	if !ed25519.Verify(key, data, sig) {
		return errors.New("invalid Ed25519 signature")
	}
	return nil
}

func decodeArtifactBase64(text, pqSig string) ([]byte, error) {
	if pqSig == "" {
		return base64.RawURLEncoding.DecodeString(text)
	}
	if strings.ContainsAny(text, "\r\n") {
		return nil, errors.New("invalid v2 license artifact encoding")
	}
	return base64.RawURLEncoding.Strict().DecodeString(text)
}

// IsDualToken reports the envelope format. It does not authenticate a token.
func IsDualToken(token string) bool { return strings.HasPrefix(token, dualTokenPrefix) }

// ResolveMLDSARoots selects the ML-DSA partner of the root. An invalid source
// returns a nil entry, distinct from an absent source, so v2 can fail closed
// while v1 stays readable during migration.
func ResolveMLDSARoots(configFile string) []*pqsig.PublicKey {
	keys, err := resolveMLDSARoots(configFile)
	if err != nil {
		return []*pqsig.PublicKey{nil}
	}
	if keys == nil {
		return []*pqsig.PublicKey{}
	}
	return keys
}

func resolveMLDSARoots(configFile string) ([]*pqsig.PublicKey, error) {
	if PublicKeyHex != "" {
		if EmbeddedPublicKey() == nil {
			return nil, errors.New("invalid embedded Ed25519 license root")
		}
		return parseMLDSARoots(embeddedMLDSARoots)
	}
	if configFile != "" {
		return loadMLDSAPublicKeys(configFile)
	}
	if path := strings.TrimSpace(os.Getenv(EnvLicenseMLDSAPublicKeyFile)); path != "" {
		return loadMLDSAPublicKeys(path)
	}
	if raw := strings.TrimSpace(os.Getenv(EnvLicenseMLDSAPublicKey)); raw != "" {
		return pqsig.ParseKeys(strings.Split(raw, ","))
	}
	return nil, nil
}

// SameMLDSARoots compares materialized trust inputs for license reload.
func SameMLDSARoots(a, b []*pqsig.PublicKey) bool {
	return slices.EqualFunc(a, b, func(left, right *pqsig.PublicKey) bool {
		if left == nil || right == nil {
			return left == right
		}
		return left.Equal(right)
	})
}

// LoadMLDSAPublicKeys reads a public-key file for an explicit operator trust
// input, such as the signer of an imported issuance export.
func LoadMLDSAPublicKeys(path string) ([]*pqsig.PublicKey, error) {
	return loadMLDSAPublicKeys(path)
}

// matchingEnvironmentMLDSARoots supplies the partner to callers that already
// pinned the same embedded or environment Ed25519 root.
func matchingEnvironmentMLDSARoots(root ed25519.PublicKey) []*pqsig.PublicKey {
	if key := EmbeddedPublicKey(); key != nil {
		if key.Equal(root) {
			return ResolveMLDSARoots("")
		}
		return nil
	}
	key, err := signing.ParsePublicKey(os.Getenv(EnvLicensePublicKey))
	if err == nil && key.Equal(root) {
		return ResolveMLDSARoots("")
	}
	return nil
}

// The document paths are chosen by the operator. Resolve links first to
// preserve support for mounted certificates and CRLs, then bound the actual
// read and verify that the opened descriptor is a regular file. Retry a few
// times when an atomic rename or Secret/ConfigMap symlink swap races between
// symlink resolution and secure open so live CRL refreshes do not fail closed.
func loadLicenseArtifact(path string, limit int64) ([]byte, error) {
	const maxAttempts = 4
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			lastErr = fmt.Errorf("resolve license document path: %w", err)
			if attempt+1 < maxAttempts && errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, lastErr
		}
		data, err := securefile.Read(resolved, securefile.Options{MaxBytes: limit, RejectSymlink: true})
		if err == nil {
			return data, nil
		}
		lastErr = err
		if attempt+1 < maxAttempts && isTransientArtifactSwapError(err) {
			continue
		}
		return nil, err
	}
	return nil, lastErr
}

func isTransientArtifactSwapError(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, os.ErrNotExist) || strings.Contains(err.Error(), "changed during secure open")
}
