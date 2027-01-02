// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	_ "embed"
	"fmt"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/securefile"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

const (
	// BundleSignatureDomain binds the signature to the rule-bundle format.
	BundleSignatureDomain pqsig.Domain = "pipelock rules bundle v1"
	// MLDSASignatureSuffix follows the names of the manifest and its Ed25519 signature.
	MLDSASignatureSuffix   = signing.SigExtension + pqsig.Extension
	MLDSASignatureFilename = bundleFilename + MLDSASignatureSuffix
)

//go:embed mldsa_keys.txt
var mldsaKeysText string

func embeddedMLDSAKeys() ([]*pqsig.PublicKey, error) {
	var pins []string
	for line := range strings.Lines(mldsaKeysText) {
		line, _, _ = strings.Cut(line, "#")
		if pin := strings.TrimSpace(line); pin != "" {
			pins = append(pins, pin)
		}
	}
	keys, err := pqsig.ParseKeys(pins)
	if err != nil {
		return nil, fmt.Errorf("invalid embedded ML-DSA keyring: %w", err)
	}
	return keys, nil
}

// ReadMLDSASignature reads a bounded regular file containing detached signatures.
func ReadMLDSASignature(path string) ([]byte, error) {
	return securefile.Read(path, securefile.Options{MaxBytes: pqsig.MaxFileBytes})
}

func verifyMLDSARequirements(data []byte, readCompanion func() ([]byte, error), keyGroups ...[]*pqsig.PublicKey) (string, error) {
	needed := false
	for _, keys := range keyGroups {
		if len(keys) != 0 {
			needed = true
			break
		}
	}
	if !needed {
		return "", nil
	}
	if readCompanion == nil {
		return "", fmt.Errorf("required %s is missing; update or reinstall the bundle", MLDSASignatureFilename)
	}
	companion, err := readCompanion()
	if err != nil {
		return "", fmt.Errorf("read required %s; update or reinstall the bundle: %w", MLDSASignatureFilename, err)
	}
	var id string
	for _, keys := range keyGroups {
		if len(keys) == 0 {
			continue
		}
		verified, err := BundleSignatureDomain.Verify(keys, data, companion, nil)
		if err != nil {
			return "", fmt.Errorf("verify required %s; update or reinstall the bundle: %w", MLDSASignatureFilename, err)
		}
		id = verified
	}
	return id, nil
}
