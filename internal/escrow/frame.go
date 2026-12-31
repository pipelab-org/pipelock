// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package escrow seals and opens flight-recorder and capture sidecars.
package escrow

import (
	"bytes"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/nacl/box"
)

const (
	magic         = "pipelock-escrow-encrypted-frame\x80"
	versionOffset = len(magic)
	suiteOffset   = versionOffset + 1
	kindOffset    = suiteOffset + 1
	lengthOffset  = kindOffset + 1
	headerSize    = lengthOffset + 8

	version = 1
	suite   = 1 // HPKE base mode: MLKEM1024-P384, HKDF-SHA384, AES-256-GCM.
	encSize = mlkem.CiphertextSize1024 + p384PublicKeySize
	tagSize = 16
)

// Format and key errors distinguish an unsupported frame from a missing key.
var (
	ErrVersion           = errors.New("unsupported hybrid escrow frame version")
	ErrSuite             = errors.New("unsupported hybrid escrow suite")
	ErrKind              = errors.New("escrow record kind does not match")
	ErrTruncated         = errors.New("truncated escrow sidecar")
	ErrTrailing          = errors.New("trailing bytes after hybrid escrow frame")
	ErrHybridKeyRequired = errors.New("hybrid sidecar requires an " + Prefix + " escrow private key")
	ErrLegacyKeyRequired = errors.New("legacy sidecar requires a 64-hex X25519 escrow private key")
	ErrAuthentication    = errors.New("escrow sidecar authentication failed")
)

// Kind distinguishes the two sidecar consumers.
type Kind byte

const (
	RecorderRaw    Kind = 1
	CapturePayload Kind = 2
)

// Binding is the expected context from the evidence record. Ref is the raw
// basename or payload_ref. Session is the capture entry's stored session ID.
type Binding struct {
	Kind    Kind
	Session string
	Ref     string
}

func (b Binding) info(header []byte) ([]byte, error) {
	if b.Ref == "" || (b.Kind == CapturePayload && b.Session == "") {
		return nil, errors.New("missing escrow record identity")
	}
	if b.Kind == RecorderRaw && b.Session != "" {
		return nil, errors.New("raw recorder escrow binding must not include a session ID")
	}
	info := append([]byte(nil), header...)
	info = binary.BigEndian.AppendUint64(info, uint64(len(b.Session)))
	info = append(info, b.Session...)
	return append(info, b.Ref...), nil
}

// Seal encrypts a sidecar in the format selected by the public key.
func (k *PublicKey) Seal(b Binding, plaintext []byte) ([]byte, error) {
	if k == nil || (k.hybrid == nil && k.legacy == nil) {
		return nil, errors.New("escrow public key is not configured")
	}
	if b.Kind != RecorderRaw && b.Kind != CapturePayload {
		return nil, ErrKind
	}
	if !k.IsHybrid() {
		return k.sealLegacy(b.Kind, plaintext)
	}
	header := append([]byte(magic), version, suite, byte(b.Kind))
	header = binary.BigEndian.AppendUint64(header, uint64(len(plaintext))+encSize+tagSize)
	info, err := b.info(header)
	if err != nil {
		return nil, err
	}
	sealed, err := hpke.Seal(k.hybrid, hpke.HKDFSHA384(), hpke.AES256GCM(), info, plaintext)
	if err != nil {
		return nil, fmt.Errorf("seal hybrid escrow: %w", err)
	}
	if uint64(len(sealed)) != binary.BigEndian.Uint64(header[lengthOffset:]) {
		return nil, errors.New("unexpected HPKE output size for hybrid escrow suite 1")
	}
	return append(header, sealed...), nil
}

func (k *PublicKey) sealLegacy(kind Kind, plaintext []byte) ([]byte, error) {
	if kind == CapturePayload {
		sealed, err := box.SealAnonymous(nil, plaintext, k.legacy, rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("seal legacy capture escrow: %w", err)
		}
		return sealed, nil
	}
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate legacy raw escrow ephemeral key: %w", err)
	}
	var nonce [24]byte
	rand.Read(nonce[:])
	frame := append(pub[:], nonce[:]...)
	return box.Seal(frame, plaintext, &nonce, k.legacy, priv), nil
}

// Open dispatches on the stored format before selecting the matching key.
func (k Keys) Open(b Binding, frame []byte) ([]byte, error) {
	if b.Kind != RecorderRaw && b.Kind != CapturePayload {
		return nil, ErrKind
	}
	// Both legacy writers emit a canonical X25519 public key first. Its
	// final byte always has the high bit clear, even for old sidecars.
	if len(frame) >= len(magic) && frame[len(magic)-1]&0x80 != 0 {
		return k.openHybrid(b, frame)
	}
	if len(frame) < len(magic) && bytes.HasPrefix([]byte(magic), frame) {
		return nil, ErrTruncated
	}
	return k.openLegacy(b.Kind, frame)
}

func (k Keys) openHybrid(b Binding, frame []byte) ([]byte, error) {
	if len(frame) < headerSize {
		return nil, ErrTruncated
	}
	if !bytes.HasPrefix(frame, []byte(magic)) {
		return nil, errors.New("invalid hybrid escrow frame marker")
	}
	if frame[versionOffset] != version {
		return nil, fmt.Errorf("%w: %d", ErrVersion, frame[versionOffset])
	}
	if frame[suiteOffset] != suite {
		return nil, fmt.Errorf("%w: %d", ErrSuite, frame[suiteOffset])
	}
	if Kind(frame[kindOffset]) != b.Kind {
		return nil, ErrKind
	}
	body := frame[headerSize:]
	want := binary.BigEndian.Uint64(frame[lengthOffset:headerSize])
	if uint64(len(body)) > want {
		return nil, ErrTrailing
	}
	if want < encSize+tagSize || uint64(len(body)) < want {
		return nil, ErrTruncated
	}
	if k.hybrid == nil {
		return nil, ErrHybridKeyRequired
	}
	info, err := b.info(frame[:headerSize])
	if err != nil {
		return nil, err
	}
	plaintext, err := hpke.Open(k.hybrid, hpke.HKDFSHA384(), hpke.AES256GCM(), info, body)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAuthentication, err)
	}
	return plaintext, nil
}

func (k Keys) openLegacy(kind Kind, frame []byte) ([]byte, error) {
	if k.legacy == nil {
		return nil, ErrLegacyKeyRequired
	}
	var plaintext []byte
	var ok bool
	if kind == CapturePayload {
		if len(frame) < box.AnonymousOverhead {
			return nil, ErrTruncated
		}
		plaintext, ok = box.OpenAnonymous(nil, frame, k.legacyPub, k.legacy)
	} else {
		var nonce [24]byte
		offset := keySize + len(nonce)
		if len(frame) < offset+box.Overhead {
			return nil, ErrTruncated
		}
		eph := (*[keySize]byte)(frame[:keySize])
		copy(nonce[:], frame[keySize:offset])
		plaintext, ok = box.Open(nil, frame[offset:], &nonce, eph, k.legacy)
	}
	if !ok {
		return nil, ErrAuthentication
	}
	return plaintext, nil
}
