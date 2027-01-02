//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package licenseservice

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"filippo.io/mldsa"
	"github.com/rs/zerolog"

	"github.com/luckyPipewrench/pipelock/internal/license"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
)

func TestDualServiceReissue(t *testing.T) {
	root, rootKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pub, issuerKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	rootPQ, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	issuerPQ, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	cert, err := license.SignIntermediateDual(license.IntermediatePayload{
		Serial: "synthetic-issuer", Purpose: license.PurposeLicenseSigning, Algorithm: license.AlgorithmEd25519,
		PublicKey: hex.EncodeToString(pub), IssuedAt: now.Unix(),
		NotBefore: now.Add(-time.Minute).Unix(), NotAfter: now.Add(2 * time.Hour).Unix(),
	}, rootKey, rootPQ, issuerPQ.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	certBytes, err := json.Marshal(cert)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		RootPublicKey:    root,
		RootMLDSA:        []*pqsig.PublicKey{rootPQ.PublicKey()},
		IntermediateCert: certBytes,
		IssuerMLDSAKey:   issuerPQ,
		CRLPrivateKey:    rootKey,
		CRLMLDSAKey:      rootPQ,
	}
	for _, tt := range []struct {
		name   string
		mutate func(*Config)
	}{
		{"missing issuer partner", func(c *Config) { c.IssuerMLDSAKey = nil }},
		{"wrong issuer partner", func(c *Config) { c.IssuerMLDSAKey = rootPQ }},
		{"missing CRL partner", func(c *Config) { c.CRLMLDSAKey = nil }},
		{"missing classical CRL partner", func(c *Config) { c.CRLPrivateKey = nil }},
		{"wrong ML-DSA CRL partner", func(c *Config) { c.CRLMLDSAKey = issuerPQ }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			bad := cfg
			tt.mutate(&bad)
			if _, err := NewWebhookHandler(&bad, nil, nil, nil, nil, issuerKey, zerolog.Nop()); err == nil {
				t.Fatal("startup accepted a mismatched signing pair")
			}
		})
	}

	db := openTestDB(t)
	handler, err := NewWebhookHandler(&cfg, db, nil, nil, nil, issuerKey, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	crl, err := handler.SignedCRL(t.Context(), now)
	if err != nil {
		t.Fatal(err)
	}
	signedCRL, err := json.Marshal(crl)
	if err != nil {
		t.Fatal(err)
	}
	verifiedCRL, err := license.ParseAndVerifyCRL(signedCRL, root, now, cfg.RootMLDSA...)
	if err != nil {
		t.Fatal(err)
	}
	expiry := now.Add(time.Hour)
	ent := &Entitlement{
		SubscriptionID: "synthetic-subscription", CustomerEmail: "subject@example.com",
		Tier: tierPro, LastLicenseTier: tierPro, LastLicenseID: "synthetic-license",
		LastLicenseIssuedAt: &now, LastLicenseExpiresAt: &expiry,
		Features: "[\"agents\",\"assess\"]",
	}
	original := license.License{
		ID: ent.LastLicenseID, Email: ent.CustomerEmail, IssuedAt: now.Unix(), ExpiresAt: expiry.Unix(),
		Tier: ent.Tier, SubscriptionID: ent.SubscriptionID, Features: []string{license.FeatureAgents, license.FeatureAssess},
	}
	legacy, err := license.Issue(original, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	newToken, err := handler.regenerateToken(ent)
	if err != nil {
		t.Fatal(err)
	}
	if !license.IsDualToken(newToken) {
		t.Fatal("reissue did not produce a v2 token")
	}
	opts := license.VerifyOptions{
		RootPub: root, RootMLDSA: cfg.RootMLDSA, Intermediate: certBytes, CRL: &verifiedCRL, Now: now,
	}
	for _, token := range []string{legacy, newToken} {
		decoded, err := license.VerifyTokenWithOptions(token, opts)
		if err != nil || !reflect.DeepEqual(original, decoded) {
			t.Fatalf("reissued claims differ: %v", err)
		}
	}
}
