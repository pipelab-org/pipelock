// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package witness

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"filippo.io/mldsa"

	"github.com/luckyPipewrench/pipelock/internal/evidencewitness"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

const keyPurpose = evidencewitness.KeyPurpose

var errSize = errors.New("file exceeds size limit")

// GenerateKey creates a purpose-bound ML-DSA-87 seed file and returns only the
// operator's public key pin as lowercase hexadecimal.
func GenerateKey(path string) (string, error) {
	return pqsig.GenerateKeyFile(path, keyPurpose)
}

func loadPrivateKey(path string) (*mldsa.PrivateKey, error) {
	key, err := pqsig.LoadKeyFile(path, keyPurpose)
	if err != nil {
		return nil, fmt.Errorf("witness signing key: %w", err)
	}
	return key, nil
}

func loadPublicKey(path string) (*mldsa.PublicKey, error) {
	data, err := readSmall(path)
	if err != nil {
		return nil, fmt.Errorf("read pinned witness key: %w", err)
	}
	return ParsePublicPin(string(data))
}

// ParsePublicPin parses a witness pin read independently of the receipt evidence.
func ParsePublicPin(text string) (*mldsa.PublicKey, error) {
	if len(text) > maxDocument {
		return nil, errSize
	}
	text = strings.TrimSpace(text)
	raw, err := hex.DecodeString(text)
	if err != nil || hex.EncodeToString(raw) != text || len(raw) != mldsa.MLDSA87PublicKeySize {
		return nil, errors.New("expected a lowercase hexadecimal ML-DSA-87 public key pin")
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA87(), raw)
	if err != nil {
		return nil, fmt.Errorf("decode pinned witness key: %w", err)
	}
	return pub, nil
}

func readSmall(path string) ([]byte, error) {
	f, _, err := recorder.OpenEvidenceFile(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxDocument+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxDocument {
		return nil, errSize
	}
	return data, nil
}
