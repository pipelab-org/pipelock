// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"crypto/ecdh"
	"errors"
	"fmt"
)

// X25519PublicKeySize is the byte length of an X25519 public key.
const X25519PublicKeySize = 32

// ErrLowOrderX25519PublicKey reports an X25519 public key that is a low-order
// Curve25519 point (including the all-zero key) and therefore rejected by
// RFC 7748 and golang.org/x/crypto/nacl/box.
var ErrLowOrderX25519PublicKey = errors.New("low-order X25519 public key")

// x25519ProbeScalar is a fixed valid scalar used to reject low-order X25519
// public keys deterministically via crypto/ecdh. After RFC 7748 clamping, the
// shared secret is all-zero (and ECDH returns an error) if and only if the
// public key has low order.
var x25519ProbeScalar = [X25519PublicKeySize]byte{9}

// ValidateX25519PublicKey verifies that keyBytes is a 32-byte X25519 public
// key and not a low-order point (such as the all-zero key), matching the check
// performed by nacl/box.Seal and nacl/box.SealAnonymous.
func ValidateX25519PublicKey(keyBytes []byte) error {
	curve := ecdh.X25519()
	pub, err := curve.NewPublicKey(keyBytes)
	if err != nil {
		return fmt.Errorf("invalid X25519 public key: %w", err)
	}
	priv, err := curve.NewPrivateKey(x25519ProbeScalar[:])
	if err != nil {
		return fmt.Errorf("initializing X25519 validation scalar: %w", err)
	}
	if _, err := priv.ECDH(pub); err != nil {
		return fmt.Errorf("%w: %w", ErrLowOrderX25519PublicKey, err)
	}
	return nil
}
