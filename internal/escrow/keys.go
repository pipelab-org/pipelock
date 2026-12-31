// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package escrow

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/signing"
)

// Prefix identifies the text encoding for hybrid escrow keys.
const Prefix = "mlkem1024p384:"

const (
	keySize             = 32
	p384PublicKeySize   = 97
	hybridPublicKeySize = mlkem.EncapsulationKeySize1024 + p384PublicKeySize
)

// PublicKey selects the write format. A nil key means escrow is disabled.
type PublicKey struct {
	legacy *[keySize]byte
	hybrid hpke.PublicKey
}

// IsHybrid reports whether the key selects the versioned HPKE format.
func (k *PublicKey) IsHybrid() bool {
	return k != nil && k.hybrid != nil
}

// ParsePublicKey accepts an optional legacy X25519 or prefixed hybrid key.
func ParsePublicKey(text string) (*PublicKey, error) {
	if text == "" {
		return nil, nil
	}
	raw, hybrid, err := decodeKey(text, hybridPublicKeySize)
	if err != nil {
		return nil, err
	}
	if !hybrid {
		return LegacyPublicKey((*[keySize]byte)(raw))
	}
	key, err := hpke.MLKEM1024P384().NewPublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid hybrid escrow public key: %w", err)
	}

	return &PublicKey{hybrid: key}, nil
}

// LegacyPublicKey constructs a validated key from a legacy caller's raw bytes.
func LegacyPublicKey(raw *[keySize]byte) (*PublicKey, error) {
	if raw == nil {
		return nil, nil
	}
	if err := signing.ValidateX25519PublicKey(raw[:]); err != nil {
		return nil, fmt.Errorf("invalid legacy escrow public key: %w", err)
	}
	copyKey := *raw
	return &PublicKey{legacy: &copyKey}, nil
}

// Keys holds one private key per format. Open selects exactly one by frame.
type Keys struct {
	legacy    *[keySize]byte
	legacyPub *[keySize]byte
	hybrid    hpke.PrivateKey
}

// Empty reports whether decryption was requested with any key.
func (k Keys) Empty() bool {
	return k.legacy == nil && k.hybrid == nil
}

// ParseKeys accepts up to one legacy key and one hybrid key.
func ParseKeys(texts ...string) (Keys, error) {
	var keys Keys
	for _, text := range texts {
		raw, hybrid, err := decodeKey(text, keySize)
		if err != nil {
			return Keys{}, err
		}
		if err := keys.add(raw, hybrid); err != nil {
			return Keys{}, err
		}
	}
	return keys, nil
}

// WithLegacy returns a key set with the raw private key used by older callers.
func (k Keys) WithLegacy(raw []byte) (Keys, error) {
	if err := k.add(raw, false); err != nil {
		return Keys{}, err
	}
	return k, nil
}

func (k *Keys) add(raw []byte, hybrid bool) error {
	if hybrid {
		if k.hybrid != nil {
			return errors.New("only one hybrid escrow private key can be supplied")
		}
		key, err := hpke.MLKEM1024P384().NewPrivateKey(raw)
		if err != nil {
			return fmt.Errorf("invalid hybrid escrow private key: %w", err)
		}
		k.hybrid = key
		return nil
	}
	if k.legacy != nil {
		return errors.New("only one legacy escrow private key can be supplied")
	}
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return fmt.Errorf("invalid legacy X25519 escrow private key: %w", err)
	}
	k.legacy = new([keySize]byte)
	copy(k.legacy[:], raw)
	k.legacyPub = (*[keySize]byte)(key.PublicKey().Bytes())
	return nil
}

func decodeKey(text string, hybridSize int) ([]byte, bool, error) {
	encoded, hybrid := strings.CutPrefix(text, Prefix)
	if !hybrid && strings.Contains(text, ":") {
		return nil, false, fmt.Errorf("unknown escrow key prefix, expected %q", Prefix)
	}
	size := keySize
	if hybrid {
		size = hybridSize
	}
	if len(encoded) != hex.EncodedLen(size) {
		if hybrid {
			return nil, false, fmt.Errorf("hybrid escrow key must contain %d hex characters after %s", hex.EncodedLen(size), Prefix)
		}
		return nil, false, errors.New("legacy X25519 escrow key must be 64 hex characters")
	}
	raw, err := hex.DecodeString(encoded)
	if err != nil {
		// DecodeString's error includes the offending byte of a possible secret.
		return nil, false, errors.New("escrow key contains an invalid hex character")
	}
	return raw, hybrid, nil
}

// Generate returns the hybrid public key and serialized private seed.
func Generate() (publicText, privateText string, err error) {
	key, err := hpke.MLKEM1024P384().GenerateKey()
	if err != nil {
		return "", "", fmt.Errorf("generate hybrid escrow key: %w", err)
	}
	seed, err := key.Bytes()
	if err != nil {
		return "", "", fmt.Errorf("serialize hybrid escrow private key: %w", err)
	}
	return Prefix + hex.EncodeToString(key.PublicKey().Bytes()), Prefix + hex.EncodeToString(seed), nil
}
