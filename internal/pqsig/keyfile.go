// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package pqsig

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"

	"filippo.io/mldsa"

	"github.com/luckyPipewrench/pipelock/internal/atomicfile"
	"github.com/luckyPipewrench/pipelock/internal/jsonscan"
	"github.com/luckyPipewrench/pipelock/internal/securefile"
)

const (
	keyFileVersion  = 1
	maxKeyFileBytes = 4 << 10
)

var purposePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// privateKeyFile names its purpose so a key made for one job is refused for another.
type privateKeyFile struct {
	Version   int    `json:"version"`
	Algorithm string `json:"algorithm"`
	Purpose   string `json:"purpose"`
	Seed      string `json:"seed"`
}

// GenerateKeyFile creates a new owner-only seed file for one purpose and returns
// the public key in hex. It never replaces a file.
func GenerateKeyFile(path, purpose string) (string, error) {
	if !purposePattern.MatchString(purpose) {
		return "", fmt.Errorf("%w: invalid key purpose %q", ErrKey, purpose)
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return "", fmt.Errorf("generate ML-DSA-87 key: %w", err)
	}
	data, err := json.Marshal(privateKeyFile{keyFileVersion, Algorithm, purpose, hex.EncodeToString(key.Bytes())})
	if err != nil {
		return "", fmt.Errorf("encode ML-DSA-87 key: %w", err)
	}
	if err := atomicfile.WriteNew(path, append(data, '\n'), 0o600); err != nil {
		return "", fmt.Errorf("write ML-DSA-87 key: %w", err)
	}
	return EncodePublicKey(key.PublicKey()), nil
}

// LoadOptionalKeyFile loads a named partner key file. An empty path is the
// only way to opt out; an unreadable or wrong-purpose file is an error.
func LoadOptionalKeyFile(path, purpose string) (*PrivateKey, error) {
	if path == "" {
		return nil, nil
	}
	return LoadKeyFile(path, purpose)
}

// LoadKeyFile reads a seed file made for exactly this purpose.
func LoadKeyFile(path, purpose string) (*PrivateKey, error) {
	data, err := securefile.Read(path, securefile.Options{MaxBytes: maxKeyFileBytes, DisallowedPerms: 0o077})
	if err != nil {
		return nil, fmt.Errorf("read ML-DSA-87 key: %w", err)
	}
	var file privateKeyFile
	// JSON errors can quote their input. Never echo a seed file.
	if jsonscan.DecodeStrict(data, &file) != nil {
		return nil, fmt.Errorf("%w: malformed key file", ErrKey)
	}
	if file.Version != keyFileVersion || file.Algorithm != Algorithm {
		return nil, fmt.Errorf("%w: expected a version %d %s key file", ErrKey, keyFileVersion, Algorithm)
	}
	if file.Purpose != purpose {
		return nil, fmt.Errorf("%w: key was made for %q, not %q", ErrKey, file.Purpose, purpose)
	}
	seed, err := hex.DecodeString(file.Seed)
	if err != nil || len(seed) != mldsa.PrivateKeySize {
		return nil, fmt.Errorf("%w: malformed seed", ErrKey)
	}
	defer clear(seed)
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	if err != nil {
		return nil, fmt.Errorf("%w: load seed", ErrKey)
	}
	return key, nil
}

// LoadPublicKeyFile reads one public key in hex, as [GenerateKeyFile] returns it.
func LoadPublicKeyFile(path string) (*PublicKey, error) {
	data, err := securefile.Read(path, securefile.Options{MaxBytes: MaxFileBytes})
	if err != nil {
		return nil, fmt.Errorf("read ML-DSA-87 public key: %w", err)
	}
	return ParsePublicKey(string(data))
}
