// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package signedexport handles detached signatures for saved, Ed25519-signed evidence.
package signedexport

import (
	"fmt"
	"path/filepath"

	"github.com/luckyPipewrench/pipelock/internal/atomicfile"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/securefile"
)

// Kind identifies an artifact's key purpose and signature domain.
type Kind string

const (
	CoverageCert Kind = "coverage-cert-signing"
	FleetReport  Kind = "fleet-report-signing"
	Posture      Kind = "posture-capsule-signing"
	Workspace    Kind = "workspace-statement-signing"
	Install      Kind = "installation-report-signing"

	KeyFlag = "mldsa-key-file"
	PinFlag = "mldsa-public-key"
	PinHelp = "ML-DSA-87 public key in hex; require the detached .mldsa signature"
)

// ValidPurpose reports whether purpose belongs to a saved evidence format.
func ValidPurpose(purpose string) bool {
	switch Kind(purpose) {
	case CoverageCert, FleetReport, Posture, Workspace, Install:
		return true
	default:
		return false
	}
}

func (k Kind) domain() pqsig.Domain {
	return pqsig.Domain("pipelock signed export v1 " + string(k))
}

// LoadSigner returns nil for an unconfigured signer.
func (k Kind) LoadSigner(path string) (*pqsig.PrivateKey, error) {
	if path == "" {
		return nil, nil
	}
	key, err := pqsig.LoadKeyFile(path, string(k))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", k, err)
	}
	return key, nil
}

// Write signs the exact data before publishing it. Each file is published
// atomically. A reader racing a replacement can see a mismatched pair and must
// reject it. Writers should use distinct paths for exports they want to retain.
// The companion path is the cleaned export path plus the extension, the same
// path OutputPaths reports to alias checks.
func (k Kind) Write(path string, data []byte, key *pqsig.PrivateKey) error {
	path = normalizedExportPath(path)
	if key != nil {
		if err := k.writeCompanion(path, data, key); err != nil {
			return err
		}
	}
	return atomicfile.Write(path, data, 0o600)
}

func (k Kind) writeCompanion(path string, data []byte, key *pqsig.PrivateKey) error {
	line, err := k.domain().Sign(key, data)
	if err != nil {
		return err
	}
	companion, err := pqsig.Append(nil, line)
	if err != nil {
		return err
	}
	if err := atomicfile.Write(path+pqsig.Extension, companion, 0o600); err != nil {
		return fmt.Errorf("write ML-DSA companion: %w", err)
	}
	return nil
}

// OutputPaths lists files a command may overwrite for its output alias check.
// A trailing separator is cleaned before the companion extension is added, so
// the path checked here is the path Write publishes.
func OutputPaths(path string, companion bool) map[string]string {
	paths := map[string]string{"export": normalizedExportPath(path)}
	if companion {
		paths["ML-DSA companion"] = companionExportPath(path)
	}
	return paths
}

// normalizedExportPath is the path writers open. Empty stays empty so an
// optional output is still ignored by alias checks.
func normalizedExportPath(path string) string {
	if path == "" {
		return ""
	}
	return filepath.Clean(path)
}

// companionExportPath is the detached signature path for path. Callers that
// clean the export and then append the extension, and callers that append
// first, otherwise name different files.
func companionExportPath(path string) string {
	path = normalizedExportPath(path)
	if path == "" {
		return ""
	}
	return path + pqsig.Extension
}

// Verify checks the companion against bytes already read by the classical
// verifier. An absent pin does not read the companion.
func (k Kind) Verify(path string, data []byte, pin string) (string, error) {
	if pin == "" {
		return "", nil
	}
	key, err := pqsig.ParsePublicKey(pin)
	if err != nil {
		return "", fmt.Errorf("invalid ML-DSA pin: %w", err)
	}
	companion, err := securefile.Read(companionExportPath(path), securefile.Options{MaxBytes: pqsig.MaxFileBytes})
	if err != nil {
		return "", fmt.Errorf("read required ML-DSA companion: %w", err)
	}
	return k.domain().Verify([]*pqsig.PublicKey{key}, data, companion, nil)
}

// Checked names the algorithms after successful verification.
func Checked(mldsaKeyID string) string {
	if mldsaKeyID == "" {
		return "Ed25519 only"
	}
	return "Ed25519 and ML-DSA-87"
}
