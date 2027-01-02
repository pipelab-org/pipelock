// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package tlsfile

import (
	"crypto/x509"
	"encoding/pem"
	"errors"

	"filippo.io/mldsa"
)

// PeerCAPool builds a pinned private TLS trust store. A chain anchored at an
// ML-DSA root must use ML-DSA public keys throughout, including the TLS peer
// identity. A classical leaf signed by that root could otherwise authenticate.
func PeerCAPool(data []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	added := false
	for len(data) > 0 {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		AddPeerCA(pool, cert)
		added = true
	}
	if !added {
		return nil, errors.New("no PEM certificates")
	}
	return pool, nil
}

// AddPeerCA adds a parsed trust anchor with the same policy as PeerCAPool.
// Use it when the caller already validates the trust bundle or has a parsed CA.
func AddPeerCA(pool *x509.CertPool, cert *x509.Certificate) {
	if _, ok := cert.PublicKey.(*mldsa.PublicKey); ok {
		pool.AddCertWithConstraint(cert, requireMLDSAPeerChain)
	} else {
		pool.AddCert(cert)
	}
}

func requireMLDSAPeerChain(chain []*x509.Certificate) error {
	for _, cert := range chain {
		if _, ok := cert.PublicKey.(*mldsa.PublicKey); !ok {
			return errors.New("ML-DSA trust anchor requires ML-DSA public keys throughout the peer certificate chain")
		}
	}
	return nil
}
