// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/luckyPipewrench/pipelock/internal/atomicfile"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

const (
	reuseSigningKeyFlag = "reuse-signing-key"
	initSigningKeysDir  = "init-signing-keys"
)

var initUserConfigDir = os.UserConfigDir

// checkInitSigningKeyOrigin refuses a signing key that was already beside the
// config unless this account's init created it. The config may sit in a project
// folder whose contents came from someone else, and the author of a key found
// there could sign records that verify as this Pipelock's. It runs before init
// writes anything. A missing, unreadable or unparseable key is left to
// ensureFlightRecorderSigningKey, which never adopts one.
func checkInitSigningKeyOrigin(keyPath string, reuse bool) error {
	data, err := os.ReadFile(filepath.Clean(keyPath))
	if err != nil {
		return nil //nolint:nilerr // ensureFlightRecorderSigningKey reports it.
	}
	key, err := signing.DecodePrivateKey(string(data))
	if err != nil {
		return nil //nolint:nilerr // Not a key; it is replaced, not adopted.
	}
	if reuse || initKeyInUserConfig(keyPath) {
		return nil
	}
	record, err := initSigningKeyRecord(key)
	if err == nil {
		if _, err = os.Stat(record); err == nil {
			return nil
		}
	}
	refusal := fmt.Errorf("%s already holds a signing key that this account has no record of creating with pipelock init; "+
		"whoever made it could sign records that verify as this Pipelock's. If the key is yours, rerun with --%s. "+
		"Otherwise choose another --output, or move the key away and rerun", keyPath, reuseSigningKeyFlag)
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w (reading the record: %w)", refusal, err)
	}
	return refusal
}

// rememberInitSigningKey records the key's fingerprint in the user's own
// config directory, so a rerun recognizes it wherever the config lives.
func rememberInitSigningKey(keyPath string) error {
	key, err := signing.LoadPrivateKeyFile(keyPath)
	if err != nil {
		return err
	}
	record, err := initSigningKeyRecord(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(record), 0o750); err != nil {
		return err
	}
	return atomicfile.Write(record, []byte(keyPath+"\n"), 0o600)
}

// initSigningKeyRecord names the record by a hash of the public key, so it
// holds nothing secret and a moved project keeps its key.
func initSigningKeyRecord(key ed25519.PrivateKey) (string, error) {
	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok {
		return "", errors.New("signing key has no Ed25519 public key")
	}
	dir, err := initUserConfigDir()
	if err != nil {
		return "", fmt.Errorf("finding the user config directory: %w", err)
	}
	sum := sha256.Sum256(pub)
	return filepath.Join(dir, defaultConfigSubdir, initSigningKeysDir, hex.EncodeToString(sum[:])), nil
}

// initKeyInUserConfig reports whether the key is in init's default location,
// the user's own config directory. No project supplies files there, and keys
// made before records existed must keep working.
func initKeyInUserConfig(keyPath string) bool {
	dir, err := initUserConfigDir()
	if err != nil {
		return false
	}
	_, want := flightRecorderInitPaths(filepath.Join(dir, defaultConfigSubdir, "pipelock.yaml"))
	return keyPath == want
}
