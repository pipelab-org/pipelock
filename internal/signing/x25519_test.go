// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"testing"
)

func TestValidateX25519PublicKey(t *testing.T) {
	t.Parallel()

	t.Run("accepts generated key", func(t *testing.T) {
		t.Parallel()
		priv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		if err := ValidateX25519PublicKey(priv.PublicKey().Bytes()); err != nil {
			t.Fatalf("ValidateX25519PublicKey rejected valid key: %v", err)
		}
	})

	lowOrderHex := []struct {
		name   string
		hexKey string
	}{
		{
			name:   "all-zero",
			hexKey: "0000000000000000000000000000000000000000000000000000000000000000",
		},
		{
			name:   "point-1",
			hexKey: "0100000000000000000000000000000000000000000000000000000000000000",
		},
		{
			name:   "order-8-point",
			hexKey: "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
		},
		{
			name:   "order-8-point-2",
			hexKey: "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
		},
		{
			name:   "all-zero-bit255-alias",
			hexKey: "0000000000000000000000000000000000000000000000000000000000000080",
		},
		{
			name:   "p-minus-1",
			hexKey: "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		},
		{
			name:   "p-canonical-zero",
			hexKey: "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		},
		{
			name:   "p-plus-1",
			hexKey: "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		},
	}

	for _, tc := range lowOrderHex {
		t.Run("rejects low-order/"+tc.name, func(t *testing.T) {
			t.Parallel()
			keyBytes, err := hex.DecodeString(tc.hexKey)
			if err != nil {
				t.Fatalf("DecodeString: %v", err)
			}
			err = ValidateX25519PublicKey(keyBytes)
			if err == nil {
				t.Fatalf("ValidateX25519PublicKey(%s) = nil, want error", tc.name)
			}
			if !errors.Is(err, ErrLowOrderX25519PublicKey) {
				t.Fatalf("ValidateX25519PublicKey(%s) error = %v, want ErrLowOrderX25519PublicKey", tc.name, err)
			}
		})
	}

	for _, length := range []int{0, 16, 31, 33} {
		t.Run("rejects wrong length", func(t *testing.T) {
			t.Parallel()
			if err := ValidateX25519PublicKey(make([]byte, length)); err == nil {
				t.Fatalf("ValidateX25519PublicKey(len=%d) = nil, want error", length)
			}
		})
	}
}
