// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package witness signs exact file bytes of a closed v3 receipt history with an
// independent ML-DSA key.
package witness

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"unicode/utf8"

	"filippo.io/mldsa"

	"github.com/luckyPipewrench/pipelock/internal/atomicfile"
	"github.com/luckyPipewrench/pipelock/internal/jsonscan"
)

const (
	version     = 1
	algorithm   = "ml-dsa-87"
	domain      = "pipelock/receipt-v3/witness/v1\x00"
	maxDocument = 16 << 10
)

const (
	invalid     = 1
	inputError  = 2
	unsupported = 3
)

type packet struct {
	Version   int    `json:"version"`
	Algorithm string `json:"algorithm"`
	Signature string `json:"signature"`
}

// Report separates the receipt verdict from the detached witness outcome.
// ExitCode follows the v3 verifier convention.
type Report struct {
	Receipt  string     `json:"receipt"`
	Witness  string     `json:"witness"`
	ExitCode int        `json:"exit_code"`
	Error    string     `json:"error,omitempty"`
	Coverage []Coverage `json:"coverage,omitempty"`
}

func (r Report) fail(code int, status string, err error) Report {
	r.ExitCode, r.Witness, r.Error = code, status, err.Error()
	return r
}

// Sign verifies the pinned receipt history, then publishes a new witness file.
func Sign(ctx context.Context, paths []string, receipt ed25519.PublicKey, privatePath, output string) Report {
	msg, report := prepare(ctx, paths, receipt)
	if report.ExitCode != 0 {
		return report
	}
	key, err := loadPrivateKey(privatePath)
	if err != nil {
		return report.fail(inputError, "failed", err)
	}
	sig, err := key.Sign(nil, msg.bytes(key.PublicKey()), nil)
	if err != nil {
		return report.fail(inputError, "failed", fmt.Errorf("sign witness: %w", err))
	}
	data, err := json.Marshal(packet{version, algorithm, base64.StdEncoding.EncodeToString(sig)})
	if err != nil {
		return report.fail(inputError, "failed", fmt.Errorf("encode witness: %w", err))
	}
	if err := atomicfile.WriteNew(output, append(data, '\n'), 0o600); err != nil {
		return report.fail(inputError, "failed", fmt.Errorf("write witness: %w", err))
	}
	report.Witness = "signed"
	return report
}

// Verify requires a pinned receipt verification and a valid signature under at
// least one independently supplied witness pin. The packet never selects a key.
func Verify(ctx context.Context, paths []string, receipt ed25519.PublicKey, publicPaths []string, witnessPath string) Report {
	initial := Report{Receipt: "not_verified", Witness: "not_checked"}
	if len(receipt) != ed25519.PublicKeySize || len(paths) == 0 {
		return initial.fail(inputError, initial.Witness, errors.New("expected receipt paths and an independently pinned Ed25519 receipt key"))
	}
	pins, err := loadPins(publicPaths)
	if err != nil {
		return initial.fail(inputError, "failed", err)
	}
	data, readErr := readSmall(witnessPath)
	if errors.Is(readErr, errSize) {
		return initial.fail(invalid, "failed", fmt.Errorf("read witness: %w", readErr))
	}
	if readErr == nil && headPacket(data) {
		return verifyHead(ctx, paths, receipt, pins, data)
	}
	msg, report := prepare(ctx, paths, receipt)
	if report.ExitCode != 0 {
		return report
	}
	if readErr != nil {
		return report.fail(inputError, "failed", fmt.Errorf("read witness: %w", readErr))
	}
	sig, code, err := decodeSignature(data)
	if err != nil {
		return report.fail(code, "failed", err)
	}
	return verifyClosedSignature(report, msg, pins, sig)
}

func verifyClosedSignature(report Report, msg statement, pins []*mldsa.PublicKey, sig []byte) Report {
	for _, pub := range pins {
		if mldsa.Verify(pub, msg.bytes(pub), sig, nil) == nil {
			report.Witness = "verified"
			return report
		}
	}
	return report.fail(invalid, "failed", errors.New("witness signature does not match the evidence and any pinned witness key"))
}

func decodeSignature(data []byte) ([]byte, int, error) {
	if len(data) > maxDocument {
		return nil, invalid, errSize
	}
	if !utf8.Valid(data) {
		return nil, invalid, errors.New("witness packet is not UTF-8")
	}
	var file packet
	if err := jsonscan.DecodeStrict(data, &file); err != nil {
		return nil, invalid, fmt.Errorf("decode witness: %w", err)
	}
	var required struct {
		Version   *int    `json:"version"`
		Algorithm *string `json:"algorithm"`
		Signature *string `json:"signature"`
	}
	if err := json.Unmarshal(data, &required); err != nil {
		return nil, invalid, fmt.Errorf("decode witness fields: %w", err)
	}
	if required.Version == nil || required.Algorithm == nil || required.Signature == nil ||
		file.Version == 0 || file.Algorithm == "" {
		return nil, invalid, errors.New("witness requires version, algorithm, and signature")
	}
	if file.Version != version || file.Algorithm != algorithm {
		return nil, unsupported, errors.New("unsupported witness version or algorithm")
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(file.Signature)
	if err != nil || len(sig) != mldsa.MLDSA87SignatureSize || base64.StdEncoding.EncodeToString(sig) != file.Signature {
		return nil, invalid, errors.New("expected a canonical base64 ML-DSA-87 signature")
	}
	return sig, 0, nil
}

type stream struct {
	First  int64  `json:"first"`
	Head   string `json:"head"`
	Last   int64  `json:"last"`
	Stream string `json:"stream"`
}

type statement struct {
	Algorithm string   `json:"algorithm"`
	Files     []string `json:"files"`
	Lineage   string   `json:"lineage"`
	Signer    string   `json:"signer"`
	Streams   []stream `json:"streams"`
	Witness   string   `json:"witness"`
}

func (s statement) bytes(pub *mldsa.PublicKey) []byte {
	s.Witness = fmt.Sprintf("%s:%x", algorithm, sha256.Sum256(pub.Bytes()))
	// The statement contains only integers, strings and slices of plain structs.
	body, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}
	return append([]byte(domain), body...)
}
