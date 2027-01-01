// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package escrow

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/nacl/box"
)

func TestHybridFrame(t *testing.T) {
	publicText, privateText, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	public, err := ParsePublicKey(publicText)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := ParseKeys(privateText, strings.Repeat("05", 32))
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := ParseKeys(strings.Repeat("05", 32))
	if err != nil {
		t.Fatal(err)
	}
	hybrid, err := ParseKeys(privateText)
	if err != nil {
		t.Fatal(err)
	}
	message := bytes.Repeat([]byte("payload"), 1<<17)
	binding := Binding{Kind: CapturePayload, Session: "session", Ref: "000001.payload.enc"}
	frame, err := public.Seal(binding, message)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := keys.Open(binding, frame); err != nil || !bytes.Equal(got, message) {
		t.Fatalf("large payload round trip: %d bytes, %v", len(got), err)
	}

	wrongHybrid, err := ParseKeys(Prefix + strings.Repeat("35", 32))
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name    string
		keys    Keys
		binding Binding
		frame   []byte
		want    error
	}{
		{"wrong ref", keys, Binding{Kind: CapturePayload, Session: binding.Session, Ref: "000002.payload.enc"}, frame, ErrAuthentication},
		{"wrong session", keys, Binding{Kind: CapturePayload, Session: "other", Ref: binding.Ref}, frame, ErrAuthentication},
		{"wrong kind", keys, Binding{Kind: RecorderRaw, Ref: binding.Ref}, frame, ErrKind},
		{"wrong hybrid key", wrongHybrid, binding, frame, ErrAuthentication},
		{"no hybrid key", legacy, binding, frame, ErrHybridKeyRequired},
		{"no legacy key", hybrid, binding, make([]byte, 72), ErrLegacyKeyRequired},
		{"truncated header", hybrid, binding, frame[:12], ErrTruncated},
		{"truncated body", hybrid, binding, frame[:len(frame)-1], ErrTruncated},
		{"trailing data", hybrid, binding, append(bytes.Clone(frame), 0), ErrTrailing},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.keys.Open(tc.binding, tc.frame); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
	for i := range headerSize {
		t.Run(fmt.Sprintf("header byte %d", i), func(t *testing.T) {
			tampered := bytes.Clone(frame)
			tampered[i] ^= 1
			if _, err := keys.Open(binding, tampered); err == nil {
				t.Fatal("opened corrupted header")
			}
		})
	}
	for _, tc := range []struct {
		name   string
		offset int
		want   error
	}{
		{"version", versionOffset, ErrVersion},
		{"suite", suiteOffset, ErrSuite},
		{"ciphertext", headerSize + encSize, ErrAuthentication},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tampered := bytes.Clone(frame)
			tampered[tc.offset] ^= 1
			if _, err := keys.Open(binding, tampered); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestKeys(t *testing.T) {
	if key, err := ParsePublicKey(""); err != nil || key != nil {
		t.Fatalf("omitted public key = %v, %v", key, err)
	}
	if key, err := LegacyPublicKey(nil); err != nil || key != nil {
		t.Fatalf("omitted legacy key = %v, %v", key, err)
	}

	for _, tc := range []struct {
		name string
		text string
	}{
		{"legacy short", "ff"},
		{"legacy bad hex", strings.Repeat("zz", 32)},
		{"unknown prefix", "future:00"},
		{"hybrid short", Prefix + "00"},
		{"hybrid bad hex", Prefix + strings.Repeat("zz", 32)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParsePublicKey(tc.text); err == nil {
				t.Fatal("accepted invalid public key")
			}
			if _, err := ParseKeys(tc.text); err == nil {
				t.Fatal("accepted invalid private key")
			}
		})
	}
	if _, err := ParseKeys(strings.Repeat("05", 32), strings.Repeat("06", 32)); err == nil {
		t.Fatal("accepted duplicate legacy keys")
	}
	if _, err := ParseKeys(Prefix+strings.Repeat("05", 32), Prefix+strings.Repeat("06", 32)); err == nil {
		t.Fatal("accepted duplicate hybrid keys")
	}
	if _, err := ParsePublicKey(hex.EncodeToString(make([]byte, 32))); err == nil {
		t.Fatal("accepted low-order legacy key")
	}
}

func TestFrozenEscrowFixtures(t *testing.T) {
	// A deliberately public synthetic seed used only for these test vectors.
	seed := strings.Repeat("42", 32)
	keys, err := ParseKeys(seed, Prefix+seed)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		binding Binding
	}{
		{"legacy-raw", Binding{Kind: RecorderRaw, Ref: "fixture.raw.enc"}},
		{"legacy-payload", Binding{Kind: CapturePayload, Session: "fixture-session", Ref: "fixture.payload.enc"}},
		{"hybrid-v1", Binding{Kind: RecorderRaw, Ref: "fixture.raw.enc"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			encoded, err := os.ReadFile(filepath.Join("testdata", tc.name+".hex"))
			if err != nil {
				t.Fatal(err)
			}
			frame, err := hex.DecodeString(strings.TrimSpace(string(encoded)))
			if err != nil {
				t.Fatal(err)
			}
			const message = "synthetic escrow fixture\n"
			if got, err := keys.Open(tc.binding, frame); err != nil || string(got) != message {
				t.Fatalf("open frozen frame = %q, %v", got, err)
			}
		})
	}
}

func TestLegacyEscrowSeal(t *testing.T) {
	recipient, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := ParsePublicKey(hex.EncodeToString(recipient.PublicKey().Bytes()))
	if err != nil || public.IsHybrid() {
		t.Fatalf("legacy public key: %v", err)
	}
	keys := Keys{}
	if !keys.Empty() {
		t.Fatal("zero key set is not empty")
	}
	if _, err := keys.WithLegacy([]byte("short")); err == nil {
		t.Fatal("accepted a short legacy key")
	}
	keys, err = keys.WithLegacy(recipient.Bytes())
	if err != nil || keys.Empty() {
		t.Fatalf("legacy private key: %v", err)
	}
	for _, tc := range []struct {
		name     string
		kind     Kind
		overhead int
	}{
		{"raw", RecorderRaw, 32 + 24 + box.Overhead},
		{"capture", CapturePayload, box.AnonymousOverhead},
	} {
		t.Run(tc.name, func(t *testing.T) {
			message := []byte("legacy plaintext")
			binding := Binding{Kind: tc.kind}
			sealed, err := public.Seal(binding, message)
			if err != nil || len(sealed) != len(message)+tc.overhead {
				t.Fatalf("legacy layout: %d bytes, %v", len(sealed), err)
			}
			if got, err := keys.Open(binding, sealed); err != nil || !bytes.Equal(got, message) {
				t.Fatalf("legacy open: %q, %v", got, err)
			}
			if _, err := keys.Open(binding, sealed[:tc.overhead-1]); !errors.Is(err, ErrTruncated) {
				t.Fatalf("short legacy frame: %v", err)
			}
			sealed[len(sealed)-1] ^= 1
			if _, err := keys.Open(binding, sealed); !errors.Is(err, ErrAuthentication) {
				t.Fatalf("modified legacy frame: %v", err)
			}
		})
	}
}

func TestEscrowRejectsMissingContext(t *testing.T) {
	publicText, privateText, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	public, err := ParsePublicKey(publicText)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := ParseKeys(privateText)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		binding Binding
		key     *PublicKey
	}{
		{"missing key", Binding{Kind: RecorderRaw, Ref: "file"}, nil},
		{"zero key", Binding{Kind: RecorderRaw, Ref: "file"}, &PublicKey{}},
		{"missing kind", Binding{Ref: "file"}, public},
		{"missing reference", Binding{Kind: RecorderRaw}, public},
		{"raw with session", Binding{Kind: RecorderRaw, Session: "s", Ref: "file"}, public},
		{"missing session", Binding{Kind: CapturePayload, Ref: "file"}, public},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.key.Seal(tc.binding, nil); err == nil {
				t.Fatal("sealed without the required key or context")
			}
		})
	}
	frame, err := public.Seal(Binding{Kind: RecorderRaw, Ref: "file"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keys.Open(Binding{}, frame); !errors.Is(err, ErrKind) {
		t.Fatalf("open without kind: %v", err)
	}
	if _, err := keys.Open(Binding{Kind: RecorderRaw}, frame); err == nil {
		t.Fatal("opened without the required reference")
	}
	if _, err := keys.Open(Binding{Kind: RecorderRaw, Session: "s", Ref: "file"}, frame); err == nil {
		t.Fatal("opened raw frame with unexpected session")
	}
	if _, err := keys.Open(Binding{Kind: RecorderRaw, Ref: "file"}, frame[:headerSize-1]); !errors.Is(err, ErrTruncated) {
		t.Fatalf("open partial header: %v", err)
	}
	malformedPoint := publicText[:len(publicText)-2*p384PublicKeySize] + strings.Repeat("00", p384PublicKeySize)
	if _, err := ParsePublicKey(malformedPoint); err == nil {
		t.Fatal("accepted an invalid P-384 point")
	}
	if _, err := ParsePublicKey(Prefix + strings.Repeat("ff", hybridPublicKeySize)); err == nil {
		t.Fatal("accepted a malformed ML-KEM public component")
	}
}
