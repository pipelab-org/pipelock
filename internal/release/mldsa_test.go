// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package release

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"

	"filippo.io/mldsa"

	"github.com/luckyPipewrench/pipelock/internal/pqsig"
)

type dualSigner struct {
	ed   ed25519.PrivateKey
	pq   *mldsa.PrivateKey
	edID string
	pqID string
}

func newDualSigner(t *testing.T) dualSigner {
	t.Helper()
	_, ed, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pq, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	s := dualSigner{ed: ed, pq: pq}
	for hexKey, id := range map[string]*string{s.edHex(): &s.edID, s.pqHex(): &s.pqID} {
		if *id, err = PublicKeyID(hexKey); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func (s dualSigner) edHex() string { return hex.EncodeToString(s.ed.Public().(ed25519.PublicKey)) }
func (s dualSigner) pqHex() string { return hex.EncodeToString(s.pq.PublicKey().Bytes()) }

func (s dualSigner) manifest(t *testing.T, revoked ...string) []byte {
	t.Helper()
	m := testManifest()
	m.SignerKeyID, m.RevokedKeys = s.edHex(), revoked
	return mustManifestJSON(t, m)
}

func (s dualSigner) line(t *testing.T, data []byte) string {
	t.Helper()
	line, err := SignManifestMLDSA(data, s.pq)
	if err != nil {
		t.Fatal(err)
	}
	return line
}

func TestTrustVerifyRequiresBothSignatures(t *testing.T) {
	s, other := newDualSigner(t), newDualSigner(t)
	data := s.manifest(t)
	edSig, line := []byte(SignManifest(data, s.ed)), s.line(t, data)
	trust := Trust{Ed25519Hex: s.edHex(), MLDSAHex: s.pqHex(), RequireMLDSA: true}
	with := func(edit func(*Trust)) Trust { c := trust; edit(&c); return c }

	noContext, err := s.pq.Sign(nil, data, nil)
	if err != nil {
		t.Fatal(err)
	}
	encode := func(id string, sig []byte) string { return id + ":" + base64.StdEncoding.EncodeToString(sig) }
	future := "ml-dsa-99:" + strings.Repeat("a", 64) + ":AAAA"
	flipped := strings.Replace(line, line[len(line)-9:], "AAAAAAA==", 1)

	for _, tc := range []struct {
		name  string
		trust Trust
		data  []byte
		ed    []byte
		pq    string
		want  error
	}{
		{"both", trust, data, edSig, line, nil},
		{"extra unknown signer and future algorithm", trust, data, edSig, other.line(t, data) + "\n" + future + "\n" + line + "\n", nil},
		{"rotated keyring accepts the old signer", with(func(c *Trust) { c.MLDSAHex = other.pqHex() + "," + s.pqHex() }), data, edSig, line, nil},
		{"recovery signer alone", with(func(c *Trust) { c.MLDSAHex = s.pqHex() + "," + other.pqHex() }), data, edSig, other.line(t, data), nil},
		{"missing", trust, data, edSig, "", ErrMLDSASignature},
		{"blank", trust, data, edSig, " \n\n", ErrMLDSASignature},
		{"bad Ed25519", trust, data, []byte(SignManifest(data, other.ed)), line, ErrReleaseSignature},
		{"ML-DSA cannot replace Ed25519", trust, data, []byte(line), line, ErrReleaseSignature},
		{"Ed25519 cannot replace ML-DSA", trust, data, edSig, string(edSig), ErrMLDSASignature},
		{"untrusted signer", trust, data, edSig, other.line(t, data), ErrMLDSASignature},
		{"only a future algorithm", trust, data, edSig, future, ErrMLDSASignature},
		{"signature over other bytes", trust, data, edSig, s.line(t, append(slices.Clone(data), '\n')), ErrMLDSASignature},
		{"another purpose's context", trust, data, edSig, encode(s.pqID, noContext), ErrMLDSASignature},
		{"damaged signature", trust, data, edSig, flipped, ErrMLDSASignature},
		{"short signature", trust, data, edSig, s.pqID + ":AAAA", ErrMLDSASignature},
		{"not base64", trust, data, edSig, s.pqID + ":!", ErrMLDSASignature},
		{"empty future signature", trust, data, edSig, "ml-dsa-99:" + strings.Repeat("a", 64) + ":", ErrMLDSASignature},
		{"one signer twice", trust, data, edSig, line + "\n" + line, ErrMLDSASignature},
		{"no colon", trust, data, edSig, "junk", ErrMLDSASignature},
		{"too many", trust, data, edSig, strings.Repeat(line+"\n", 5), ErrMLDSASignature},
		{"too large", trust, data, edSig, line + "\n" + strings.Repeat("a", pqsig.MaxFileBytes), ErrMLDSASignature},
		{"required with no key for this channel", with(func(c *Trust) { c.MLDSAHex = "" }), data, edSig, line, ErrNoReleaseKey},
		{"malformed keyring", with(func(c *Trust) { c.MLDSAHex = "zz" }), data, edSig, line, ErrReleaseTrustInput},
		{"wrong key size", with(func(c *Trust) { c.MLDSAHex = s.edHex() }), data, edSig, line, ErrReleaseTrustInput},
		{"duplicate key", with(func(c *Trust) { c.MLDSAHex = s.pqHex() + "," + s.pqHex() }), data, edSig, line, ErrReleaseTrustInput},
		{"revoked Ed25519", with(func(c *Trust) { c.Revoked = []string{s.edID} }), data, edSig, line, ErrKeyRevoked},
		{"revoked ML-DSA", with(func(c *Trust) { c.Revoked = []string{s.pqID} }), data, edSig, line, ErrKeyRevoked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, err := tc.trust.Verify(tc.data, tc.ed, []byte(tc.pq))
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if err == nil && v.MLDSAKeyID == "" || err != nil && v.SignerKeyHex != "" {
				t.Fatalf("verification = %+v with err %v", v, err)
			}
		})
	}
}

func TestTrustVerifyWithoutAnMLDSAKeyringIsUnchanged(t *testing.T) {
	s := newDualSigner(t)
	data := s.manifest(t)
	v, err := Trust{Ed25519Hex: s.edHex()}.Verify(data, []byte(SignManifest(data, s.ed)), []byte("ignored"))
	if err != nil || v.SignerKeyHex != s.edHex() || v.MLDSAKeyID != "" {
		t.Fatalf("got %+v, %v", v, err)
	}
}

func TestTrustVerifyRefusesAManifestThatRevokesItsSigner(t *testing.T) {
	s, recovery := newDualSigner(t), newDualSigner(t)
	trust := Trust{Ed25519Hex: s.edHex(), MLDSAHex: s.pqHex() + "," + recovery.pqHex(), RequireMLDSA: true}
	for _, id := range []string{s.edID, s.pqID} {
		data := s.manifest(t, id)
		if _, err := trust.Verify(data, []byte(SignManifest(data, s.ed)), []byte(s.line(t, data))); !errors.Is(err, ErrKeyRevoked) {
			t.Fatalf("%s: err = %v", id, err)
		}
	}
	// The recovery key can withdraw the lost one, even with both signatures present.
	data := s.manifest(t, s.pqID)
	v, err := trust.Verify(data, []byte(SignManifest(data, s.ed)), []byte(s.line(t, data)+"\n"+recovery.line(t, data)))
	if err != nil || v.MLDSAKeyID != recovery.pqID {
		t.Fatalf("got %+v, %v", v, err)
	}
}

func TestSignManifestMLDSARefusesOtherKeys(t *testing.T) {
	small, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []*mldsa.PrivateKey{nil, small} {
		if _, err := SignManifestMLDSA([]byte("x"), key); !errors.Is(err, pqsig.ErrKey) {
			t.Fatalf("err = %v", err)
		}
	}
}

func TestRevokedKeyIDs(t *testing.T) {
	s := newDualSigner(t)
	many := make([]string, maxRevokedKeys+1)
	for i := range many {
		many[i] = "x:" + strings.Repeat("0", 60) + hex.EncodeToString([]byte{byte(i >> 8), byte(i)})
	}
	for name, tc := range map[string]struct {
		ids []string
		ok  bool
	}{
		"none":           {nil, true},
		"future type":    {[]string{"falcon-1024:" + strings.Repeat("a", 64)}, true},
		"at the limit":   {many[:maxRevokedKeys], true},
		"over the limit": {many, false},
		"uppercase":      {[]string{strings.ToUpper(s.edID)}, false},
		"raw key":        {[]string{s.edHex()}, false},
		"duplicate":      {[]string{s.edID, s.edID}, false},
	} {
		m := testManifest()
		m.RevokedKeys = tc.ids
		if err := ValidateManifest(m); (err == nil) != tc.ok || err != nil && !errors.Is(err, ErrReleaseManifest) {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
	if err := CheckNotRevoked([]string{s.pqID}, "", s.edHex(), s.edHex()+","+s.pqHex()); !errors.Is(err, ErrKeyRevoked) {
		t.Fatalf("err = %v", err)
	}
	if err := CheckNotRevoked([]string{s.pqID}, s.edHex()); err != nil {
		t.Fatal(err)
	}
	if err := CheckNotRevoked(nil, "zz"); !errors.Is(err, ErrReleaseTrustInput) {
		t.Fatalf("err = %v", err)
	}
	// A 65th lifetime revocation must be accepted in manifests and custom limits must fail closed.
	if err := ValidateRevokedKeys(many[:65]); err != nil {
		t.Fatalf("65 revoked keys rejected: %v", err)
	}
	if err := ValidateRevokedKeysLimit(many[:2], 1); err == nil {
		t.Fatal("accepted more revoked keys than caller limit")
	}
	if err := ValidateRevokedKeysLimit(nil, 0); err == nil {
		t.Fatal("accepted zero limit")
	}
}

func TestCheckMLDSAKeyring(t *testing.T) {
	s := newDualSigner(t)
	if n, err := CheckMLDSAKeyring(" "); n != 0 || err != nil {
		t.Fatalf("got %d, %v", n, err)
	}
	if n, err := CheckMLDSAKeyring(s.pqHex()); n != 1 || err != nil {
		t.Fatalf("got %d, %v", n, err)
	}
	if _, err := CheckMLDSAKeyring(s.edHex()); err == nil {
		t.Fatal("accepted an Ed25519 key")
	}
}
