// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package evidencewitness publishes detached statements about durable receipt
// positions. The receipt writers supply positions and the receipt readers verify them.
package evidencewitness

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/jsonscan"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
)

const (
	KeyPurpose     = "receipt-witness-signing"
	PacketKind     = "receipt-head-witness"
	Version        = 2
	GroupVersion   = 3
	MaxPacketBytes = 16 << 10

	Legacy = "legacy"
	V3     = "v3"
	Group  = "group"

	Prefix   = "prefix"
	Closed   = "closed"
	Unsealed = "unsealed"

	domain      pqsig.Domain = "pipelock/receipt-head-witness/v2"
	groupDomain pqsig.Domain = "pipelock/receipt-head-witness/v3"
)

const digestPrefix = "sha256:"

// ErrUnsupported identifies an unrecognized witness version or receipt format.
var ErrUnsupported = errors.New("unsupported head witness")

// Head covers sequences zero through Sequence, inclusive, in one chain.
// For a group, Sequence is zero and Record commits to the signed artifact
// that names the exact positions of all members.
type Head struct {
	Format   string `json:"format"`
	Chain    string `json:"chain"`
	Sequence uint64 `json:"sequence"`
	Record   string `json:"record"`
	Signer   string `json:"signer"`
	State    string `json:"state"`
}

type packet struct {
	Kind      string `json:"kind"`
	Version   int    `json:"version"`
	Head      Head   `json:"head"`
	Signature string `json:"signature"`
}

// Digest returns the standard SHA-256 digest for the Ed25519 key pin.
func Digest(value []byte) string {
	return fmt.Sprintf("%s%x", digestPrefix, sha256.Sum256(value))
}

func (h Head) Filename() string {
	return Filename(h.Format, h.Chain)
}

func (h Head) statement() ([]byte, error) {
	if h.Chain == "" || !utf8.ValidString(h.Chain) || !validDigest(h.Record) || !validDigest(h.Signer) {
		return nil, errors.New("invalid witness chain, record or signer")
	}
	switch h.Format {
	case Legacy:
		if h.Sequence == 0 || h.State != Prefix {
			return nil, errors.New("legacy witness requires a signed checkpoint prefix")
		}
	case V3:
		switch h.State {
		case Prefix, Unsealed, Closed:
		default:
			return nil, errors.New("invalid v3 witness state")
		}
	case Group:
		id, err := hex.DecodeString(h.Chain)
		if err != nil || len(id) != 16 || hex.EncodeToString(id) != h.Chain ||
			h.Sequence != 0 || (h.State != Closed && h.State != Unsealed) {
			return nil, errors.New("invalid receipt group witness statement")
		}
	default:
		return nil, fmt.Errorf("%w format %q", ErrUnsupported, h.Format)
	}
	return json.Marshal(h)
}

func (h Head) profile() (int, pqsig.Domain) {
	if h.Format == Group {
		return GroupVersion, groupDomain
	}
	return Version, domain
}

func validDigest(raw string) bool {
	value, ok := strings.CutPrefix(raw, digestPrefix)
	decoded, err := hex.DecodeString(value)
	return ok && err == nil && len(decoded) == sha256.Size && hex.EncodeToString(decoded) == value
}

func sign(head Head, key *pqsig.PrivateKey) ([]byte, error) {
	statement, err := head.statement()
	if err != nil {
		return nil, err
	}
	version, signingDomain := head.profile()
	signature, err := signingDomain.Sign(key, statement)
	if err != nil {
		return nil, err
	}
	return json.Marshal(packet{Kind: PacketKind, Version: version, Head: head, Signature: signature})
}

// Verify checks the statement against independent witness pins. Callers must
// still verify the named chain and match its position against the returned head.
func Verify(data []byte, pins []*pqsig.PublicKey) (Head, error) {
	file, err := decode(data)
	if err != nil {
		return Head{}, err
	}
	_, signingDomain := file.Head.profile()
	statement, err := file.Head.statement()
	if err != nil {
		return Head{}, err
	}
	if err := pqsig.ValidateLine(file.Signature); err != nil {
		return Head{}, fmt.Errorf("verify head witness: %w", err)
	}
	if _, err := signingDomain.Verify(pins, statement, []byte(file.Signature), nil); err != nil {
		return Head{}, fmt.Errorf("verify head witness: %w", err)
	}
	return file.Head, nil
}

// InspectV3 parses an untrusted v3 head for a staged receipt position lookup.
// The caller must still verify the packet against independent witness pins.
func InspectV3(data []byte) (Head, error) {
	file, err := decode(data)
	if err != nil {
		return Head{}, err
	}
	if file.Head.Format != V3 {
		return Head{}, fmt.Errorf("%w format %q", ErrUnsupported, file.Head.Format)
	}
	if _, err := file.Head.statement(); err != nil {
		return Head{}, err
	}
	if err := pqsig.ValidateLine(file.Signature); err != nil {
		return Head{}, fmt.Errorf("inspect head witness: %w", err)
	}
	return file.Head, nil
}

// decode reads a packet without checking its statement or signature.
func decode(data []byte) (packet, error) {
	if len(data) > MaxPacketBytes {
		return packet{}, errors.New("head witness exceeds size limit")
	}
	if !utf8.Valid(data) {
		return packet{}, errors.New("head witness is not UTF-8")
	}
	var file packet
	if err := jsonscan.DecodeStrict(data, &file); err != nil {
		return packet{}, fmt.Errorf("decode head witness: %w", err)
	}
	var required struct {
		Kind    *string         `json:"kind"`
		Version json.RawMessage `json:"version"`
		Head    *struct {
			Format   *string `json:"format"`
			Chain    *string `json:"chain"`
			Sequence *uint64 `json:"sequence"`
			Record   *string `json:"record"`
			Signer   *string `json:"signer"`
			State    *string `json:"state"`
		} `json:"head"`
		Signature *string `json:"signature"`
	}
	if err := json.Unmarshal(data, &required); err != nil {
		return packet{}, fmt.Errorf("decode head witness fields: %w", err)
	}
	trimmedVersion := bytes.TrimSpace(required.Version)
	if required.Kind == nil || len(trimmedVersion) == 0 || bytes.Equal(trimmedVersion, []byte("null")) || bytes.Equal(trimmedVersion, []byte("-0")) {
		return packet{}, errors.New("head witness requires kind and canonical integer version")
	}
	if version, _ := file.Head.profile(); file.Kind != PacketKind || file.Version != version {
		return packet{}, fmt.Errorf("%w kind or version", ErrUnsupported)
	}
	if required.Head == nil || required.Signature == nil ||
		required.Head.Format == nil || required.Head.Chain == nil ||
		required.Head.Sequence == nil || required.Head.Record == nil ||
		required.Head.Signer == nil || required.Head.State == nil {
		return packet{}, errors.New("head witness requires all head and signature fields")
	}
	return file, nil
}
