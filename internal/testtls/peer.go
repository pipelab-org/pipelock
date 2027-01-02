// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package testtls checks private TLS clients and servers against classical and
// ML-DSA certificate chains.
package testtls

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/certgen"
	"github.com/luckyPipewrench/pipelock/internal/tlsfile"
)

// ServerConfig builds the TLS settings of a server that trusts the CA at caPath.
type ServerConfig func(caPath string) (*tls.Config, error)

// NewClient builds a client that trusts the CA at caPath and presents the given
// certificate.
type NewClient func(caPath, certPath, keyPath, serverURL string) (*http.Client, error)

// authority is a CA. path is set for a root that peers trust.
type authority struct {
	cert *x509.Certificate
	key  crypto.Signer
	path string
}

// identity is a certificate with its key, on disk and loaded.
type identity struct {
	certPath, keyPath string
	pair              tls.Certificate
}

// peerCase is one connection between two peers that trust the same root.
type peerCase struct {
	name           string
	trust          authority
	server, client identity
	want           bool
}

// CheckMLDSAPeerHandshakes checks a server's TLS settings.
func CheckMLDSAPeerHandshakes(t *testing.T, server ServerConfig) {
	t.Helper()
	check(t, server, referenceClient)
}

// CheckMLDSAPeerClientHandshakes checks a client.
func CheckMLDSAPeerClientHandshakes(t *testing.T, client NewClient) {
	t.Helper()
	check(t, referenceServer, client)
}

func check(t *testing.T, server ServerConfig, client NewClient) {
	t.Helper()
	// Separate subtests, so the classical one still runs where Go can't make
	// ML-DSA certificates and the other one skips.
	for name, cases := range map[string]func(*testing.T) []peerCase{
		"classical trust bundle": classicalCases, "ML-DSA trust bundle": mldsaCases,
	} {
		t.Run(name, func(t *testing.T) {
			for _, tc := range cases(t) {
				t.Run(tc.name, func(t *testing.T) { ok(t, tc.run(server, client)) })
			}
		})
	}
}

func classicalCases(t *testing.T) []peerCase {
	t.Helper()
	ca := newRoot(t, certgen.ECDSAP256)
	other := newRoot(t, certgen.ECDSAP256)
	server := ca.issue(t, "", x509.ExtKeyUsageServerAuth) // the default key type
	client := ca.issue(t, certgen.ECDSAP256, x509.ExtKeyUsageClientAuth)
	return []peerCase{
		{"both from the trusted CA", ca, server, client, true},
		{"server from another CA", ca, other.issue(t, certgen.ECDSAP256, x509.ExtKeyUsageServerAuth), client, false},
		{"client from another CA", ca, server, other.issue(t, certgen.ECDSAP256, x509.ExtKeyUsageClientAuth), false},
	}
}

// run makes one request. It returns an error when the connection was accepted or
// refused against the case.
func (tc peerCase) run(serverConfig ServerConfig, newClient NewClient) error {
	config, err := serverConfig(tc.trust.path)
	if err != nil {
		return fmt.Errorf("server settings: %w", err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "authenticated")
	}))
	server.TLS = config.Clone()
	server.TLS.Certificates = []tls.Certificate{tc.server.pair}
	server.StartTLS()
	defer server.Close()

	client, err := newClient(tc.trust.path, tc.client.certPath, tc.client.keyPath, server.URL)
	if err != nil {
		return fmt.Errorf("client: %w", err)
	}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
	if accepted := err == nil && resp.StatusCode == http.StatusOK; accepted != tc.want {
		return errors.Join(fmt.Errorf("accepted = %v, want %v", accepted, tc.want), err)
	}
	if tc.want && resp.TLS.CurveID != tls.X25519MLKEM768 {
		return fmt.Errorf("key exchange = %s, want X25519MLKEM768", resp.TLS.CurveID)
	}
	return nil
}

func referenceServer(caPath string) (*tls.Config, error) {
	pool, err := loadPool(caPath)
	return &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}, err
}

func referenceClient(caPath, certPath, keyPath, _ string) (*http.Client, error) {
	pool, err := loadPool(caPath)
	if err != nil {
		return nil, err
	}
	pair, err := tlsfile.LoadX509KeyPair(certPath, keyPath)
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: pool, Certificates: []tls.Certificate{pair},
	}}}, err
}

func loadPool(caPath string) (*x509.CertPool, error) {
	data, err := os.ReadFile(filepath.Clean(caPath))
	if err != nil {
		return nil, err
	}
	return tlsfile.PeerCAPool(data)
}

func newRoot(t *testing.T, keyType certgen.KeyType) authority {
	t.Helper()
	cert, key, data, err := certgen.GenerateCAWithKeyType("Test root", time.Hour, keyType)
	ok(t, err)
	return authority{cert: cert, key: key, path: writeCA(t, data)}
}

func writeCA(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	ok(t, os.WriteFile(path, data, 0o600))
	return path
}

func (a authority) issue(t *testing.T, keyType certgen.KeyType, usage x509.ExtKeyUsage) identity {
	t.Helper()
	leaf, err := certgen.GenerateLeafCert(a.cert, a.key, certgen.LeafOptions{
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyType: keyType,
		ExtKeyUsage: []x509.ExtKeyUsage{usage}, TTL: time.Hour,
	})
	ok(t, err)
	dir := t.TempDir()
	id := identity{certPath: filepath.Join(dir, "cert.pem"), keyPath: filepath.Join(dir, "key.pem")}
	ok(t, certgen.SaveLeaf(id.certPath, id.keyPath, leaf))
	id.pair, err = tlsfile.LoadX509KeyPair(id.certPath, id.keyPath)
	ok(t, err)
	return id
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
