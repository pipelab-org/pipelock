// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package tlsfile

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	"filippo.io/mldsa"

	"github.com/luckyPipewrench/pipelock/internal/certgen"
)

func TestPeerCAPoolReadsOnlyCertificates(t *testing.T) {
	ca, key, caPEM, err := certgen.GenerateCA("Test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("key")})
	broken := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("broken")})
	pool, err := PeerCAPool(bytes.Join([][]byte{keyPEM, broken, caPEM, []byte("trailing text")}, nil))
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := certgen.GenerateLeaf(ca, key, "control.vendor.example", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, DNSName: "control.vendor.example"}); err != nil {
		t.Fatalf("the CA in the bundle isn't trusted: %v", err)
	}
	// An empty pool would refuse every peer without saying why.
	for name, data := range map[string][]byte{"empty": nil, "text": []byte("text"), "only a key": keyPEM, "only a broken certificate": broken} {
		if _, err := PeerCAPool(data); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The rule itself doesn't need a Go that can make ML-DSA certificates.
func TestMLDSAChainRule(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	classical, _, _, err := certgen.GenerateCA("Test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pq := &x509.Certificate{PublicKey: key.PublicKey()}
	for name, tc := range map[string]struct {
		chain []*x509.Certificate
		want  bool
	}{
		"all ML-DSA":             {[]*x509.Certificate{pq, pq, pq}, true},
		"classical peer":         {[]*x509.Certificate{classical, pq}, false},
		"classical intermediate": {[]*x509.Certificate{pq, classical, pq}, false},
	} {
		if err := requireMLDSAPeerChain(tc.chain); (err == nil) != tc.want {
			t.Errorf("%s: %v", name, err)
		}
	}
}
