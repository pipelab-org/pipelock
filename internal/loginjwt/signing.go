// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package loginjwt defines the signature policy for externally issued login tokens.
package loginjwt

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"filippo.io/mldsa"
	jose "github.com/go-jose/go-jose/v4"
)

// Algorithms resolves an explicit operator allowlist. A missing list preserves
// the RS256 default. An explicitly empty list is a configuration error.
func Algorithms(configured []string) ([]jose.SignatureAlgorithm, error) {
	if configured == nil {
		return []jose.SignatureAlgorithm{jose.RS256}, nil
	}
	if len(configured) == 0 {
		return nil, errors.New("signing algorithm list must be nonempty")
	}
	allowed := make([]jose.SignatureAlgorithm, 0, len(configured))
	for _, name := range configured {
		alg := jose.SignatureAlgorithm(name)
		switch alg {
		case jose.RS256, jose.MLDSA65, jose.MLDSA87:
		default:
			return nil, fmt.Errorf("unsupported signing algorithm %q", name)
		}
		if slices.Contains(allowed, alg) {
			return nil, fmt.Errorf("duplicate signing algorithm %q", name)
		}
		allowed = append(allowed, alg)
	}
	return allowed, nil
}

// PrivateKeyFields captures JWK private-key members (RFC 7518 RSA/EC/OKP and
// RFC 9964 AKP) so verifiers refuse any key carrying private material.
type PrivateKeyFields struct {
	Priv json.RawMessage `json:"priv"`
	D    json.RawMessage `json:"d"`
	P    json.RawMessage `json:"p"`
	Q    json.RawMessage `json:"q"`
	DP   json.RawMessage `json:"dp"`
	DQ   json.RawMessage `json:"dq"`
	QI   json.RawMessage `json:"qi"`
	Oth  json.RawMessage `json:"oth"`
}

// HasPrivateMaterial reports whether any private JWK member was present.
func (f PrivateKeyFields) HasPrivateMaterial() bool {
	return f.Priv != nil || f.D != nil || f.P != nil || f.Q != nil ||
		f.DP != nil || f.DQ != nil || f.QI != nil || f.Oth != nil
}

// MLDSAKey verifies RFC 9964 JWS signatures on Go 1.26 and later. It
// implements jose.OpaqueVerifier because go-jose's native ML-DSA verifier
// requires Go 1.27.
type MLDSAKey struct {
	algorithm jose.SignatureAlgorithm
	public    *mldsa.PublicKey
}

// ParseMLDSAKey decodes the public material from an RFC 9964 AKP JWK.
// Callers check kty, use, key operations, and their operator allowlist.
func ParseMLDSAKey(algorithm jose.SignatureAlgorithm, pub string, priv json.RawMessage) (*MLDSAKey, error) {
	if priv != nil {
		return nil, errors.New("AKP JWK contains private key material")
	}
	var params mldsa.Parameters
	switch algorithm {
	case jose.MLDSA65:
		params = mldsa.MLDSA65()
	case jose.MLDSA87:
		params = mldsa.MLDSA87()
	default:
		return nil, fmt.Errorf("unsupported AKP JWK algorithm %q", algorithm)
	}
	if len(pub) != base64.RawURLEncoding.EncodedLen(params.PublicKeySize()) {
		return nil, errors.New("AKP JWK public key has the wrong length")
	}
	encoded, err := base64.RawURLEncoding.Strict().DecodeString(pub)
	if err != nil {
		return nil, fmt.Errorf("decode AKP JWK public key: %w", err)
	}
	key, err := mldsa.NewPublicKey(params, encoded)
	if err != nil {
		return nil, fmt.Errorf("parse AKP JWK public key: %w", err)
	}
	return &MLDSAKey{algorithm: algorithm, public: key}, nil
}

// VerifyPayload verifies the unmodified JWS signing input with an empty
// ML-DSA context, as specified by RFC 9964.
func (k *MLDSAKey) VerifyPayload(payload, signature []byte, algorithm jose.SignatureAlgorithm) error {
	if k.algorithm != algorithm {
		return errors.New("JWS algorithm does not match the AKP key")
	}
	return mldsa.Verify(k.public, payload, signature, nil)
}
