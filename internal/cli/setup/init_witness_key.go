// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/luckyPipewrench/pipelock/internal/atomicfile"
	"github.com/luckyPipewrench/pipelock/internal/evidencewitness"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
)

const initWitnessKeyName = "receipt-witness.key"

// witnessInitKeyPath puts the witness key beside the receipt signing key.
func witnessInitKeyPath(signingKeyPath string) string {
	return filepath.Join(filepath.Dir(signingKeyPath), initWitnessKeyName)
}

// rawPublicKey returns the public half of an Ed25519 private key.
func rawPublicKey(key ed25519.PrivateKey) []byte {
	return key[ed25519.PrivateKeySize-ed25519.PublicKeySize:]
}

// existingInitWitnessKey loads a witness key left by an earlier run, or returns
// nil when there is none. The same rule applies as for the receipt signing key:
// a project folder can arrive with a key somebody else knows. A key that can't
// be read is an error, never replaced, because old witnesses may depend on it.
func existingInitWitnessKey(path string, reuse bool) (*pqsig.PrivateKey, error) {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("checking existing witness key %s: %w", path, err)
	}
	key, err := pqsig.LoadKeyFile(path, evidencewitness.KeyPurpose)
	if err != nil {
		return nil, fmt.Errorf("existing witness key %s can't be used; restore it or move it aside, then rerun init: %w", path, err)
	}
	if err := checkInitSigningKeyOrigin(path, key.PublicKey().Bytes(), reuse); err != nil {
		return nil, err
	}
	return key, nil
}

// ensureInitWitnessKey creates the witness key unless existing holds one, and
// writes its public half beside it. It reports whether a new or accepted key
// could not be recorded, as ensureFlightRecorderSigningKey does.
func ensureInitWitnessKey(path string, existing *pqsig.PrivateKey, reuse bool, stderr io.Writer) (bool, error) {
	key := existing
	if key == nil {
		if _, err := pqsig.GenerateKeyFile(path, evidencewitness.KeyPurpose); err != nil {
			return false, err
		}
		var err error
		if key, err = pqsig.LoadKeyFile(path, evidencewitness.KeyPurpose); err != nil {
			return false, err
		}
	}
	unrecorded := false
	if existing == nil || reuse {
		if err := rememberInitSigningKey(key.PublicKey().Bytes()); err != nil && !initKeyInUserConfig(path) {
			unrecorded = true
			_, _ = fmt.Fprintf(stderr, "pipelock: warning: could not record the witness key (%v); a later init --force here will need --%s\n", err, reuseSigningKeyFlag)
		}
	}
	if err := atomicfile.Write(path+".pub", []byte(pqsig.EncodePublicKey(key.PublicKey())+"\n"), flightRecorderPublicKeyMode); err != nil {
		return false, fmt.Errorf("writing public witness key %s.pub: %w", path, err)
	}
	return unrecorded, nil
}
