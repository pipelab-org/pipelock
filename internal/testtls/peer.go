// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package testtls

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"go/build"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/certgen"
	"github.com/luckyPipewrench/pipelock/internal/tlsfile"
)

// CheckMLDSAPeerHandshakes exercises the supplied private TLS listener policy.
func CheckMLDSAPeerHandshakes(t *testing.T, listener func(string) (*tls.Config, error)) {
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
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	issue := func(algorithm certgen.KeyType, usage x509.ExtKeyUsage) tls.Certificate {
		t.Helper()
		pair, err := certgen.GenerateLeafCert(ca, caKey, certgen.LeafOptions{
			IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyType: algorithm,
			ExtKeyUsage: []x509.ExtKeyUsage{usage}, TTL: time.Hour,
		})
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
		if err := certgen.SaveLeaf(certPath, keyPath, pair); err != nil {
			t.Fatal(err)
		}
		loaded, err := tlsfile.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			t.Fatal(err)
		}
		return loaded
	}
	pqServer := issue(certgen.MLDSA87, x509.ExtKeyUsageServerAuth)
	pqClient := issue(certgen.MLDSA87, x509.ExtKeyUsageClientAuth)
	classicalServer := issue(certgen.ECDSAP256, x509.ExtKeyUsageServerAuth)
	classicalClient := issue(certgen.ECDSAP256, x509.ExtKeyUsageClientAuth)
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
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, "authenticated")
			}))
			server.TLS = &tls.Config{
				MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{tc.server},
				ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
			}
			server.StartTLS()
			t.Cleanup(server.Close)
			transport := &http.Transport{TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{tc.client},
			}}
			t.Cleanup(transport.CloseIdleConnections)
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := transport.RoundTrip(req)
			if err != nil {
				if tc.want {
					t.Fatal(err)
				}
				return
			}
			defer func() { _ = resp.Body.Close() }()
			if !tc.want || resp.StatusCode != http.StatusOK {
				t.Fatalf("TLS result %s, want authentication %v", resp.Status, tc.want)
			}
		})
	}
}
