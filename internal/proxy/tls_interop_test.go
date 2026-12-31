// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/certgen"
	"github.com/luckyPipewrench/pipelock/internal/testwalk"
)

// Only the test peers constrain negotiation. Both sides of the intercepting
// proxy use their normal TLS settings with independent temporary trust roots.
func TestTLSInterceptionKeyExchange(t *testing.T) {
	hybrid := kexPeer{tls.VersionTLS13, tls.X25519MLKEM768}
	classical := kexPeer{tls.VersionTLS13, tls.X25519}
	legacy := kexPeer{tls.VersionTLS12, tls.X25519}
	for _, tc := range []struct {
		name           string
		client, origin kexPeer
	}{
		{name: "defaults"},
		{name: "hybrid_to_classical", client: hybrid, origin: classical},
		{name: "classical_to_hybrid", client: classical, origin: hybrid},
		{name: "hybrid_to_tls12", client: hybrid, origin: legacy},
		{name: "tls12_to_hybrid", client: legacy, origin: hybrid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seen := make(chan *tls.ConnectionState, 1)
			origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				seen <- r.TLS
				w.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(origin.Close)
			host, _, err := net.SplitHostPort(origin.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			ca, key, _, err := certgen.GenerateCA("Test origin", time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := certgen.GenerateLeaf(ca, key, host, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			origin.TLS = tc.origin.config()
			origin.TLS.Certificates = []tls.Certificate{*leaf}
			origin.StartTLS()

			roots := x509.NewCertPool()
			roots.AddCert(ca)
			addr, proxyRoots, stop := setupForwardProxyWithTLS(t, nil, roots)
			t.Cleanup(stop)
			clientTLS := tc.client.config()
			clientTLS.RootCAs = proxyRoots
			client := forwardProxyClient(t, addr, &http.Transport{TLSClientConfig: clientTLS})
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, origin.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusNoContent {
				t.Fatalf("intercepted GET returned %s", resp.Status)
			}
			tc.client.check(t, "client -> proxy", resp.TLS)
			select {
			case state := <-seen:
				tc.origin.check(t, "proxy -> origin", state)
			default:
				t.Fatal("response without an origin request")
			}

			// Certificate keys authenticate the servers independently of CurveID.
			if len(resp.TLS.VerifiedChains) == 0 {
				t.Fatal("client did not verify the interception certificate")
			}
			proxyCert := resp.TLS.VerifiedChains[0][0]
			originCert := origin.Certificate()
			if proxyCert.Equal(originCert) {
				t.Fatal("client received the origin certificate through CONNECT")
			}
			t.Logf("certificate public keys: proxy=%s origin=%s", proxyCert.PublicKeyAlgorithm, originCert.PublicKeyAlgorithm)
			if proxyCert.PublicKeyAlgorithm != x509.ECDSA || originCert.PublicKeyAlgorithm != x509.ECDSA {
				t.Error("expected ECDSA certificates on both connections")
			}
		})
	}
}

// Hold the origin and request constant. A fresh transport for each root pool
// prevents a previously authenticated connection from satisfying the second GET.
func TestInterceptTransportRefusesUntrustedOrigin(t *testing.T) {
	var requests atomic.Int32
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(origin.Close)
	get := func(roots *x509.CertPool) error {
		tr := newTLSInterceptTransport((&net.Dialer{}).DialContext, func(string, time.Duration) {}, roots)
		defer tr.CloseIdleConnections()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, origin.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("unexpected origin status %s", resp.Status)
		}
		return nil
	}
	trusted := x509.NewCertPool()
	trusted.AddCert(origin.Certificate())
	if err := get(trusted); err != nil {
		t.Fatalf("trusted origin: %v", err)
	}
	var unknown x509.UnknownAuthorityError
	if err := get(x509.NewCertPool()); !errors.As(err, &unknown) {
		t.Fatalf("untrusted origin: expected unknown authority, got %v", err)
	}
	if n := requests.Load(); n != 1 {
		t.Fatalf("origin received %d requests, want only the trusted request", n)
	}
}

// Go offers the hybrid post-quantum key exchange unless something narrows it.
// The tests above cover interception. This covers every other TLS connection.
func TestNoCodeNarrowsTLSKeyExchange(t *testing.T) {
	root := filepath.Join("..", "..")
	fset := token.NewFileSet()
	files := 0
	err := testwalk.WalkGoFiles(root, testwalk.Options{}, func(f testwalk.GoFile) error {
		data, err := f.Read()
		if err != nil {
			return err
		}
		files++
		parsed, err := parser.ParseFile(fset, f.Rel, data, parser.ParseComments)
		if err != nil {
			return err
		}
		for _, finding := range findTLSKeyExchangeNarrowing(parsed) {
			t.Errorf("%s %s. That can turn off the hybrid post-quantum key exchange Go uses by default", f.Rel, finding)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files == 0 {
		t.Fatal("no Go files were checked")
	}
	mod, err := os.ReadFile(filepath.Join(root, "go.mod")) // #nosec G304 -- fixed repository file
	if err != nil {
		t.Fatal(err)
	}
	if goModDisablesMLKEM(string(mod)) {
		t.Error("go.mod turns off a hybrid post-quantum key exchange")
	}
}

func findTLSKeyExchangeNarrowing(file *ast.File) []string {
	var findings []string
	for _, group := range file.Comments {
		for _, c := range group.List {
			if !strings.HasPrefix(c.Text, "//go:debug ") {
				continue
			}
			for _, setting := range []string{"tlsmlkem", "tlssecpmlkem"} {
				if strings.Contains(c.Text, setting+"=0") {
					findings = append(findings, "sets //go:debug "+setting+"=0")
				}
			}
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.Ident:
			if node.Name == "CurvePreferences" {
				findings = append(findings, "references CurvePreferences")
			}
		case *ast.BasicLit:
			if node.Kind != token.STRING {
				return true
			}
			for _, setting := range []string{"tlsmlkem", "tlssecpmlkem"} {
				if strings.Contains(node.Value, setting+"=0") {
					findings = append(findings, "sets "+setting+"=0")
				}
			}
		}
		return true
	})
	return findings
}

func goModDisablesMLKEM(mod string) bool {
	inGodebugBlock := false
	for line := range strings.Lines(mod) {
		line, _, _ = strings.Cut(line, "//")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if inGodebugBlock {
			if strings.Contains(line, ")") {
				inGodebugBlock = false
			}
			if strings.Contains(line, "tlsmlkem=0") || strings.Contains(line, "tlssecpmlkem=0") {
				return true
			}
			continue
		}
		fields := strings.Fields(line)
		if fields[0] != "godebug" {
			continue
		}
		if strings.Contains(line, "(") && !strings.Contains(line, ")") {
			inGodebugBlock = true
		}
		if strings.Contains(line, "tlsmlkem=0") || strings.Contains(line, "tlssecpmlkem=0") {
			return true
		}
	}
	return false
}

func TestNoCodeNarrowsTLSKeyExchange_Matcher(t *testing.T) {
	fset := token.NewFileSet()
	parse := func(src string) *ast.File {
		t.Helper()
		f, err := parser.ParseFile(fset, "sample.go", src, parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	// Explanatory comments and enabling settings must not false-positive.
	clean := `package p
// Leave CurvePreferences unset and do not set tlsmlkem=0 or tlssecpmlkem=0.
const note = "tlsmlkem=1"
`
	if got := findTLSKeyExchangeNarrowing(parse(clean)); len(got) != 0 {
		t.Fatalf("unexpected findings for clean source: %v", got)
	}
	for name, src := range map[string]string{
		"curve preferences field": `package p; import "crypto/tls"; var _ = tls.Config{CurvePreferences: nil}`,
		"go debug directive":      "//go:debug tlsmlkem=0\npackage p\n",
		"godebug env string":      `package p; const s = "tlssecpmlkem=0"`,
	} {
		if got := findTLSKeyExchangeNarrowing(parse(src)); len(got) == 0 {
			t.Errorf("%s: expected finding, got none", name)
		}
	}
	if goModDisablesMLKEM("// tlsmlkem=0 comment\ngodebug tlsmlkem=1\n") {
		t.Error("false positive on go.mod comment / tlsmlkem=1")
	}
	for name, mod := range map[string]string{
		"single line": "module x\ngodebug tlsmlkem=0\n",
		"block":       "module x\ngodebug (\n\ttlssecpmlkem=0\n)\n",
	} {
		if !goModDisablesMLKEM(mod) {
			t.Errorf("go.mod %s: expected match", name)
		}
	}
}

type kexPeer struct {
	version uint16
	group   tls.CurveID
}

func (p kexPeer) config() *tls.Config {
	if p.version == 0 {
		return &tls.Config{}
	}
	return &tls.Config{
		MinVersion:       p.version,
		MaxVersion:       p.version,
		CurvePreferences: []tls.CurveID{p.group},
	}
}

func (p kexPeer) check(t *testing.T, leg string, state *tls.ConnectionState) {
	t.Helper()
	if state == nil || !state.HandshakeComplete {
		t.Fatalf("%s: missing completed TLS handshake", leg)
	}
	t.Logf("%s: %s group=%s", leg, tls.VersionName(state.Version), state.CurveID)
	if p.version == 0 {
		// Traffic recorded today can be decrypted later if this falls back.
		if state.Version != tls.VersionTLS13 || state.CurveID != tls.X25519MLKEM768 {
			t.Errorf("%s: got %s group=%s, want TLS 1.3 with the hybrid post-quantum group", leg, tls.VersionName(state.Version), state.CurveID)
		}
		return
	}
	if state.Version != p.version || state.CurveID != p.group {
		t.Errorf("%s: want %s group=%s", leg, tls.VersionName(p.version), p.group)
	}
}
