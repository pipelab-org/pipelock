// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package testtls

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/tlsfile"
)

func TestReferencePeersPass(t *testing.T) {
	CheckMLDSAPeerHandshakes(t, referenceServer)
	CheckMLDSAPeerClientHandshakes(t, referenceClient)
}

// The checks are worth something only if a peer with a lax or broken policy fails
// them, and only on the cases that policy gets wrong.
func TestBadPeersFail(t *testing.T) {
	anyClient := func(path string) (*tls.Config, error) {
		config, err := referenceServer(path)
		config.ClientAuth = tls.RequireAnyClientCert
		return config, err
	}
	anyServer := func(path, cert, key, url string) (*http.Client, error) {
		client, err := referenceClient(path, cert, key, url)
		client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true // #nosec G402 -- the policy under test
		return client, err
	}
	noServer := func(string) (*tls.Config, error) { return nil, os.ErrInvalid }
	noClient := func(string, string, string, string) (*http.Client, error) { return nil, os.ErrInvalid }
	wrongCA := func(string) (*tls.Config, error) { return referenceServer(newRoot(t, "").path) }
	for name, tc := range map[string]struct {
		server ServerConfig
		client NewClient
		fails  []string
	}{
		"accepts any client":  {anyClient, referenceClient, []string{"client from another CA"}},
		"accepts any server":  {referenceServer, anyServer, []string{"server from another CA"}},
		"no server settings":  {noServer, referenceClient, []string{"both from the trusted CA", "server from another CA", "client from another CA"}},
		"no client":           {referenceServer, noClient, []string{"both from the trusted CA", "server from another CA", "client from another CA"}},
		"trusts the wrong CA": {wrongCA, referenceClient, []string{"both from the trusted CA"}},
	} {
		if got := failed(classicalCases(t), tc.server, tc.client); !slices.Equal(got, tc.fails) {
			t.Errorf("%s: failed %q, want %q", name, got, tc.fails)
		}
	}
}

// A normal trust pool lets an ML-DSA root vouch for classical keys. The checks
// have to notice that on both sides.
func TestPlainTrustPoolFails(t *testing.T) {
	cases := mldsaCases(t)
	plain := func(path string) (*x509.CertPool, error) {
		data, err := os.ReadFile(filepath.Clean(path))
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(data)
		return pool, err
	}
	server := func(path string) (*tls.Config, error) {
		pool, err := plain(path)
		return &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}, err
	}
	client := func(path, cert, key, _ string) (*http.Client, error) {
		pool, err := plain(path)
		if err != nil {
			return nil, err
		}
		pair, err := tlsfile.LoadX509KeyPair(cert, key)
		return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, RootCAs: pool, Certificates: []tls.Certificate{pair},
		}}}, err
	}
	if got, want := failed(cases, server, referenceClient), []string{
		"classical client signed by ML-DSA root", "client through a classical intermediate", "classical client under an ML-DSA intermediate",
	}; !slices.Equal(got, want) {
		t.Errorf("server failed %q, want %q", got, want)
	}
	if got, want := failed(cases, referenceServer, client), []string{
		"classical server signed by ML-DSA root", "server through a classical intermediate", "classical server under an ML-DSA intermediate",
	}; !slices.Equal(got, want) {
		t.Errorf("client failed %q, want %q", got, want)
	}
}

func failed(cases []peerCase, server ServerConfig, client NewClient) (names []string) {
	for _, tc := range cases {
		if tc.run(server, client) != nil {
			names = append(names, tc.name)
		}
	}
	return names
}
