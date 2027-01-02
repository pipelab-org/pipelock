// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"

	"github.com/luckyPipewrench/pipelock/internal/atomicfile"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/rules"
	domsigning "github.com/luckyPipewrench/pipelock/internal/signing"
)

func signRulesBundle(path, keyPath string, agent domsigning.SigningKey) (string, error) {
	if len(agent.Ed25519) != ed25519.PrivateKeySize {
		return "", errors.New("invalid Ed25519 private key")
	}
	data, err := rules.ReadBundleFile(path)
	if err != nil {
		return "", err
	}
	if _, err := rules.ParseBundle(data); err != nil {
		return "", fmt.Errorf("parse rule bundle: %w", err)
	}
	key, err := pqsig.LoadKeyFile(keyPath, domsigning.PurposeRulesOfficialSigning.String())
	if err != nil {
		return "", fmt.Errorf("load rule-bundle signing key: %w", err)
	}
	line, err := rules.BundleSignatureDomain.Sign(key, data)
	if err != nil {
		return "", err
	}
	companionPath := path + rules.MLDSASignatureSuffix
	existing, err := rules.ReadMLDSASignature(companionPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("read companion signature: %w", err)
	}
	// The agent's own signature shares this file, and `pipelock verify` needs it.
	if own, err := agent.PartnerSignature(data); err != nil {
		return "", err
	} else if own != "" {
		if existing, err = pqsig.Append(existing, own); err != nil {
			return "", fmt.Errorf("assemble companion signature: %w", err)
		}
	}
	companion, err := pqsig.Append(existing, line)
	if err != nil {
		return "", fmt.Errorf("assemble companion signature: %w", err)
	}
	if err := atomicfile.Write(companionPath, companion, 0o600); err != nil {
		return "", fmt.Errorf("write companion signature: %w", err)
	}
	if err := domsigning.SaveSignature(ed25519.Sign(agent.Ed25519, data), path+domsigning.SigExtension); err != nil {
		return "", fmt.Errorf("write Ed25519 signature: %w", err)
	}
	return companionPath, nil
}
