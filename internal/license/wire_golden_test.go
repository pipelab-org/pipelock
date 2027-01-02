// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package license

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"
)

func TestLegacyLicenseWireGolden(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	pub := key.Public().(ed25519.PublicKey)
	now := time.Unix(1780000000, 0)
	future := time.Unix(4100000000, 0)
	claims := License{ID: "synthetic", Email: "subject@example.com", IssuedAt: now.Unix(), ExpiresAt: future.Unix(), Features: []string{FeatureAgents}}
	token, err := Issue(claims, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := SignIntermediate(IntermediatePayload{
		Serial: "synthetic-issuer", Purpose: PurposeLicenseSigning, Algorithm: AlgorithmEd25519,
		PublicKey: hex.EncodeToString(pub), NotBefore: now.Unix(), NotAfter: now.Add(time.Hour).Unix(), IssuedAt: now.Unix(),
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	crl, err := SignCRL(CRLPayload{Generation: 1, IssuedAt: now.Unix(), ExpiresAt: future.Unix()}, key)
	if err != nil {
		t.Fatal(err)
	}
	export, err := SignIssuanceExport(BuildIssuanceExportFromToken(token, claims, "[\"agents\"]", now), key)
	if err != nil {
		t.Fatal(err)
	}

	certJSON, err := json.Marshal(cert)
	if err != nil {
		t.Fatal(err)
	}
	crlJSON, err := json.Marshal(crl)
	if err != nil {
		t.Fatal(err)
	}
	exportJSON, err := json.Marshal(export)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name     string
		data     []byte
		expected string
	}{
		{"token", []byte(token), "600bca0755ecd56f66b533196c44171e553233024cdc52603dc739d8df9aba0d"},
		{"intermediate", certJSON, "89562b502521160740f04a118ee00b09ef1ebe1967ffb0b3eb2db10d5ed26959"},
		{"CRL", crlJSON, "94acfd716e9a5202b8710df2de9ab06e7f9e5faec41f3cc7da71412e739c6a26"},
		{"issuance export", exportJSON, "6ceaa30d31f2786ec5b54942e2167cb02d76bab281b8ebf97c4de2ec08f64154"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sum := sha256.Sum256(tt.data)
			if got := hex.EncodeToString(sum[:]); got != tt.expected {
				t.Fatalf("wire hash %s, want %s", got, tt.expected)
			}
		})
	}
	if _, err := Verify(token, pub); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseAndVerifyIntermediate(certJSON, pub, now); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseAndVerifyCRL(crlJSON, pub, now); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseAndVerifyIssuanceExport(exportJSON, pub); err != nil {
		t.Fatal(err)
	}
}
