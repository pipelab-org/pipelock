// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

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
	"errors"
	"go/build"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"filippo.io/mldsa"

	"github.com/luckyPipewrench/pipelock/internal/certgen"
	"github.com/luckyPipewrench/pipelock/internal/tlsfile"
)

func issueSavedLeaf(t *testing.T, ca *x509.Certificate, caKey crypto.Signer, algorithm certgen.KeyType, usage x509.ExtKeyUsage) (certPath, keyPath string, loaded tls.Certificate) {
	t.Helper()
	pair, err := certgen.GenerateLeafCert(ca, caKey, certgen.LeafOptions{
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyType: algorithm,
		ExtKeyUsage: []x509.ExtKeyUsage{usage}, TTL: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath, keyPath = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := certgen.SaveLeaf(certPath, keyPath, pair); err != nil {
		t.Fatal(err)
	}
	loaded, err = tlsfile.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath, loaded
}

func generateChainCA(t *testing.T, cn string, parent *x509.Certificate, parentKey crypto.Signer, keyType certgen.KeyType, maxPathLen int) (*x509.Certificate, crypto.Signer, []byte) {
	t.Helper()
	var key crypto.Signer
	var err error
	if keyType == certgen.MLDSA87 {
		key, err = mldsa.GenerateKey(mldsa.MLDSA87())
	} else {
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	serial.Add(serial, big.NewInt(1))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            maxPathLen,
		MaxPathLenZero:        maxPathLen == 0,
	}
	signerCert := tmpl
	signerKey := key
	if parent != nil {
		signerCert = parent
		signerKey = parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, key.Public(), signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func appendChain(leaf tls.Certificate, intermediate *x509.Certificate) tls.Certificate {
	chained := leaf
	chained.Certificate = append(slices.Clone(leaf.Certificate), intermediate.Raw)
	return chained
}

func writeCAPEM(t *testing.T, caPEM []byte) string {
	t.Helper()
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return caPath
}

func runMTLSRequest(t *testing.T, serverTLS *tls.Config, serverCert tls.Certificate, client *http.Client, wantOK bool) {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "authenticated")
	}))
	cfg := serverTLS.Clone()
	cfg.Certificates = []tls.Certificate{serverCert}
	server.TLS = cfg
	server.StartTLS()
	t.Cleanup(server.Close)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		if wantOK {
			t.Fatal(err)
		}
		return
	}
	defer func() { _ = resp.Body.Close() }()
	if !wantOK || resp.StatusCode != http.StatusOK {
		t.Fatalf("TLS result %s, want authentication %v", resp.Status, wantOK)
	}
}

// CheckMLDSAPeerHandshakes exercises the supplied private TLS listener policy.
func CheckMLDSAPeerHandshakes(t *testing.T, listener func(string) (*tls.Config, error)) {
	t.Helper()

	t.Run("classical trust bundle", func(t *testing.T) {
		ca, caKey, caPEM, err := certgen.GenerateCA("Classical test", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		caPath := writeCAPEM(t, caPEM)
		serverTLS, err := listener(caPath)
		if err != nil {
			t.Fatalf("listener(classical CA): %v", err)
		}
		roots, err := tlsfile.PeerCAPool(caPEM)
		if err != nil {
			t.Fatal(err)
		}
		_, _, serverCert := issueSavedLeaf(t, ca, caKey, certgen.ECDSAP256, x509.ExtKeyUsageServerAuth)
		_, _, clientCert := issueSavedLeaf(t, ca, caKey, certgen.ECDSAP256, x509.ExtKeyUsageClientAuth)
		transport := &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{clientCert},
		}}
		t.Cleanup(transport.CloseIdleConnections)
		runMTLSRequest(t, serverTLS, serverCert, &http.Client{Transport: transport}, true)
	})

	// A subtest skips here, so the classical half still counts on older Go.
	t.Run("ML-DSA trust bundle", func(t *testing.T) { checkMLDSAListener(t, listener) })
}

func checkMLDSAListener(t *testing.T, listener func(string) (*tls.Config, error)) {
	t.Helper()
	ca, caKey, caPEM, err := certgen.GenerateCAWithKeyType("Private test", time.Hour, certgen.MLDSA87)
	if !slices.Contains(build.Default.ReleaseTags, "go1.27") && errors.Is(err, certgen.ErrMLDSATLSUnsupported) {
		t.Skip("this Go toolchain lacks native ML-DSA X.509 and TLS support")
	}
	if err != nil {
		t.Fatal(err)
	}
	roots, err := tlsfile.PeerCAPool(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	caPath := writeCAPEM(t, caPEM)
	serverTLS, err := listener(caPath)
	if err != nil {
		t.Fatalf("listener(ML-DSA CA): %v", err)
	}

	_, _, pqServer := issueSavedLeaf(t, ca, caKey, certgen.MLDSA87, x509.ExtKeyUsageServerAuth)
	_, _, pqClient := issueSavedLeaf(t, ca, caKey, certgen.MLDSA87, x509.ExtKeyUsageClientAuth)
	_, _, classicalServer := issueSavedLeaf(t, ca, caKey, certgen.ECDSAP256, x509.ExtKeyUsageServerAuth)
	_, _, classicalClient := issueSavedLeaf(t, ca, caKey, certgen.ECDSAP256, x509.ExtKeyUsageClientAuth)

	for _, tc := range []struct {
		name           string
		server, client tls.Certificate
		want           bool
	}{
		{"both ML-DSA", pqServer, pqClient, true},
		{"classical server signed by ML-DSA root", classicalServer, pqClient, false},
		{"classical client signed by ML-DSA root", pqServer, classicalClient, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			transport := &http.Transport{TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{tc.client},
			}}
			t.Cleanup(transport.CloseIdleConnections)
			runMTLSRequest(t, serverTLS, tc.server, &http.Client{Transport: transport}, tc.want)
		})
	}

	// Verify multi-hop chains anchored at an ML-DSA root reject any classical intermediate or leaf.
	chainRoot, chainRootKey, chainRootPEM := generateChainCA(t, "ML-DSA Root", nil, nil, certgen.MLDSA87, 1)
	pqInter, pqInterKey, _ := generateChainCA(t, "ML-DSA Intermediate", chainRoot, chainRootKey, certgen.MLDSA87, 0)
	classicalInter, classicalInterKey, _ := generateChainCA(t, "ECDSA Intermediate", chainRoot, chainRootKey, certgen.ECDSAP256, 0)

	chainRoots, err := tlsfile.PeerCAPool(chainRootPEM)
	if err != nil {
		t.Fatal(err)
	}
	chainServerTLS, err := listener(writeCAPEM(t, chainRootPEM))
	if err != nil {
		t.Fatalf("listener(ML-DSA chain root): %v", err)
	}
	_, _, chainPQServerLeaf := issueSavedLeaf(t, pqInter, pqInterKey, certgen.MLDSA87, x509.ExtKeyUsageServerAuth)
	chainPQServer := appendChain(chainPQServerLeaf, pqInter)
	_, _, pqViaPQLeaf := issueSavedLeaf(t, pqInter, pqInterKey, certgen.MLDSA87, x509.ExtKeyUsageClientAuth)
	_, _, pqViaClassicalLeaf := issueSavedLeaf(t, classicalInter, classicalInterKey, certgen.MLDSA87, x509.ExtKeyUsageClientAuth)
	_, _, classicalViaPQLeaf := issueSavedLeaf(t, pqInter, pqInterKey, certgen.ECDSAP256, x509.ExtKeyUsageClientAuth)

	for _, tc := range []struct {
		name   string
		client tls.Certificate
		want   bool
	}{
		{"ML-DSA intermediate and client", appendChain(pqViaPQLeaf, pqInter), true},
		{"classical intermediate under ML-DSA root", appendChain(pqViaClassicalLeaf, classicalInter), false},
		{"classical client under ML-DSA intermediate", appendChain(classicalViaPQLeaf, pqInter), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			transport := &http.Transport{TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS13, RootCAs: chainRoots, Certificates: []tls.Certificate{tc.client},
			}}
			t.Cleanup(transport.CloseIdleConnections)
			runMTLSRequest(t, chainServerTLS, chainPQServer, &http.Client{Transport: transport}, tc.want)
		})
	}
}

// CheckMLDSAPeerClientHandshakes exercises a private TLS client builder against
// classical and ML-DSA server chains anchored at a pinned CA bundle.
func CheckMLDSAPeerClientHandshakes(t *testing.T, newClient func(caPath, clientCertPath, clientKeyPath, serverURL string) (*http.Client, error)) {
	t.Helper()

	runClientCase := func(t *testing.T, caPath, clientCertPath, clientKeyPath string, serverTLS *tls.Config, serverCert tls.Certificate, wantOK bool) {
		t.Helper()
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "authenticated")
		}))
		cfg := serverTLS.Clone()
		cfg.Certificates = []tls.Certificate{serverCert}
		server.TLS = cfg
		server.StartTLS()
		t.Cleanup(server.Close)

		client, err := newClient(caPath, clientCertPath, clientKeyPath, server.URL)
		if err != nil {
			t.Fatalf("newClient: %v", err)
		}
		if tr, ok := client.Transport.(*http.Transport); ok {
			t.Cleanup(tr.CloseIdleConnections)
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			if wantOK {
				t.Fatal(err)
			}
			return
		}
		defer func() { _ = resp.Body.Close() }()
		if !wantOK || resp.StatusCode != http.StatusOK {
			t.Fatalf("TLS result %s, want authentication %v", resp.Status, wantOK)
		}
	}

	t.Run("classical trust bundle", func(t *testing.T) {
		ca, caKey, caPEM, err := certgen.GenerateCA("Classical test", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		roots, err := tlsfile.PeerCAPool(caPEM)
		if err != nil {
			t.Fatal(err)
		}
		_, _, serverCert := issueSavedLeaf(t, ca, caKey, certgen.ECDSAP256, x509.ExtKeyUsageServerAuth)
		clientCertPath, clientKeyPath, _ := issueSavedLeaf(t, ca, caKey, certgen.ECDSAP256, x509.ExtKeyUsageClientAuth)
		runClientCase(t, writeCAPEM(t, caPEM), clientCertPath, clientKeyPath, &tls.Config{
			MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
		}, serverCert, true)
	})

	// A subtest skips here, so the classical half still counts on older Go.
	t.Run("ML-DSA trust bundle", func(t *testing.T) { checkMLDSAClient(t, runClientCase) })
}

func checkMLDSAClient(t *testing.T, runClientCase func(t *testing.T, caPath, clientCertPath, clientKeyPath string, serverTLS *tls.Config, serverCert tls.Certificate, wantOK bool)) {
	t.Helper()
	ca, caKey, caPEM, err := certgen.GenerateCAWithKeyType("Private test", time.Hour, certgen.MLDSA87)
	if !slices.Contains(build.Default.ReleaseTags, "go1.27") && errors.Is(err, certgen.ErrMLDSATLSUnsupported) {
		t.Skip("this Go toolchain lacks native ML-DSA X.509 and TLS support")
	}
	if err != nil {
		t.Fatal(err)
	}
	roots, err := tlsfile.PeerCAPool(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	caPath := writeCAPEM(t, caPEM)
	_, _, pqServer := issueSavedLeaf(t, ca, caKey, certgen.MLDSA87, x509.ExtKeyUsageServerAuth)
	_, _, classicalServer := issueSavedLeaf(t, ca, caKey, certgen.ECDSAP256, x509.ExtKeyUsageServerAuth)
	pqClientCert, pqClientKey, _ := issueSavedLeaf(t, ca, caKey, certgen.MLDSA87, x509.ExtKeyUsageClientAuth)
	serverTLS := &tls.Config{
		MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
	}

	t.Run("ML-DSA server", func(t *testing.T) {
		runClientCase(t, caPath, pqClientCert, pqClientKey, serverTLS, pqServer, true)
	})
	t.Run("classical server signed by ML-DSA root", func(t *testing.T) {
		runClientCase(t, caPath, pqClientCert, pqClientKey, serverTLS, classicalServer, false)
	})

	chainRoot, chainRootKey, chainRootPEM := generateChainCA(t, "ML-DSA Root", nil, nil, certgen.MLDSA87, 1)
	classicalInter, classicalInterKey, _ := generateChainCA(t, "ECDSA Intermediate", chainRoot, chainRootKey, certgen.ECDSAP256, 0)
	chainRoots, err := tlsfile.PeerCAPool(chainRootPEM)
	if err != nil {
		t.Fatal(err)
	}
	chainClientCert, chainClientKey, _ := issueSavedLeaf(t, chainRoot, chainRootKey, certgen.MLDSA87, x509.ExtKeyUsageClientAuth)
	_, _, serverViaClassicalInter := issueSavedLeaf(t, classicalInter, classicalInterKey, certgen.MLDSA87, x509.ExtKeyUsageServerAuth)
	t.Run("classical intermediate under ML-DSA root", func(t *testing.T) {
		runClientCase(t, writeCAPEM(t, chainRootPEM), chainClientCert, chainClientKey, &tls.Config{
			MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: chainRoots,
		}, appendChain(serverViaClassicalInter, classicalInter), false)
	})
}
