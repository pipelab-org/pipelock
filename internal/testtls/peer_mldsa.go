// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package testtls

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"slices"
	"testing"
	"time"

	"filippo.io/mldsa"

	"github.com/luckyPipewrench/pipelock/internal/certgen"
)

// mldsaCases trust an ML-DSA root. One classical key anywhere below it, in either
// peer's chain, has to end the connection.
func mldsaCases(t *testing.T) []peerCase {
	t.Helper()
	const pq, classical = certgen.MLDSA87, certgen.ECDSAP256
	const asServer, asClient = x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth

	root := newRoot(t, pq)
	server, client := root.issue(t, pq, asServer), root.issue(t, pq, asClient)

	// certgen makes roots that can't sign intermediates, so this one is built here.
	deep := newCA(t, nil, pq)
	pqInter, classicalInter := newCA(t, &deep, pq), newCA(t, &deep, classical)
	through := func(inter authority, keyType certgen.KeyType, usage x509.ExtKeyUsage) identity {
		return inter.issue(t, keyType, usage).sendAlso(t, inter)
	}
	deepServer, deepClient := through(pqInter, pq, asServer), through(pqInter, pq, asClient)

	return []peerCase{
		{"both ML-DSA", root, server, client, true},
		{"classical server signed by ML-DSA root", root, root.issue(t, classical, asServer), client, false},
		{"classical client signed by ML-DSA root", root, server, root.issue(t, classical, asClient), false},
		{"ML-DSA intermediates", deep, deepServer, deepClient, true},
		{"server through a classical intermediate", deep, through(classicalInter, pq, asServer), deepClient, false},
		{"client through a classical intermediate", deep, deepServer, through(classicalInter, pq, asClient), false},
		{"classical server under an ML-DSA intermediate", deep, through(pqInter, classical, asServer), deepClient, false},
		{"classical client under an ML-DSA intermediate", deep, deepServer, through(pqInter, classical, asClient), false},
	}
}

// newCA makes a root that can sign intermediates, or an intermediate of parent.
func newCA(t *testing.T, parent *authority, keyType certgen.KeyType) authority {
	t.Helper()
	var key crypto.Signer
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if keyType == certgen.MLDSA87 {
		key, err = mldsa.GenerateKey(mldsa.MLDSA87())
	}
	ok(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: t.Name() + string(keyType)},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true, MaxPathLen: 1,
	}
	issuer := authority{cert: template, key: key}
	if parent != nil {
		issuer = *parent
		template.MaxPathLen, template.MaxPathLenZero = 0, true
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer.cert, key.Public(), issuer.key)
	ok(t, err)
	cert, err := x509.ParseCertificate(der)
	ok(t, err)
	return authority{cert: cert, key: key, path: writeCA(t, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
}

// sendAlso adds an intermediate to what the peer sends, on disk and in memory.
func (id identity) sendAlso(t *testing.T, inter authority) identity {
	t.Helper()
	leaf, err := os.ReadFile(id.certPath)
	ok(t, err)
	extra := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: inter.cert.Raw})
	ok(t, os.WriteFile(id.certPath, append(leaf, extra...), 0o600))
	id.pair = tls.Certificate{
		Certificate: append(slices.Clone(id.pair.Certificate), inter.cert.Raw), PrivateKey: id.pair.PrivateKey,
	}
	return id
}
