// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"go/build"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/certgen"
	"github.com/luckyPipewrench/pipelock/internal/tlsfile"
)

func TestTLSInitCmd(t *testing.T) {
	dir := t.TempDir()
	cmd := TlsInitCmd()
	buf := &bytes.Buffer{}
	cmd.SetOut(buf)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"--out", dir})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("tls init: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "ca.pem")); err != nil {
		t.Error("ca.pem not created")
	}
	if _, err := os.Stat(filepath.Join(dir, "ca-key.pem")); err != nil {
		t.Error("ca-key.pem not created")
	}
	if !bytes.Contains(buf.Bytes(), []byte("CA certificate:")) {
		t.Error("output missing certificate path")
	}
}

func TestTLSInitCmd_RefusesOverwrite(t *testing.T) {
	dir := t.TempDir()

	cmd1 := TlsInitCmd()
	cmd1.SetOut(&bytes.Buffer{})
	cmd1.SetErr(&bytes.Buffer{})
	cmd1.SetArgs([]string{"--out", dir})
	if err := cmd1.Execute(); err != nil {
		t.Fatalf("first init: %v", err)
	}

	cmd2 := TlsInitCmd()
	cmd2.SetOut(&bytes.Buffer{})
	cmd2.SetErr(&bytes.Buffer{})
	cmd2.SetArgs([]string{"--out", dir})
	err := cmd2.Execute()
	if err == nil {
		t.Error("expected error on overwrite without --force")
	}
}

func TestTLSInitCmd_ForceOverwrite(t *testing.T) {
	dir := t.TempDir()

	cmd1 := TlsInitCmd()
	cmd1.SetOut(&bytes.Buffer{})
	cmd1.SetErr(&bytes.Buffer{})
	cmd1.SetArgs([]string{"--out", dir})
	if err := cmd1.Execute(); err != nil {
		t.Fatalf("first init: %v", err)
	}

	cmd2 := TlsInitCmd()
	cmd2.SetOut(&bytes.Buffer{})
	cmd2.SetErr(&bytes.Buffer{})
	cmd2.SetArgs([]string{"--out", dir, "--force"})
	if err := cmd2.Execute(); err != nil {
		t.Fatalf("tls init --force: %v", err)
	}
}

func TestTLSShowCACmd(t *testing.T) {
	dir := t.TempDir()
	initCmd := TlsInitCmd()
	initCmd.SetOut(&bytes.Buffer{})
	initCmd.SetErr(&bytes.Buffer{})
	initCmd.SetArgs([]string{"--out", dir})
	if err := initCmd.Execute(); err != nil {
		t.Fatalf("init: %v", err)
	}

	buf := &bytes.Buffer{}
	showCmd := TlsShowCACmd()
	showCmd.SetOut(buf)
	showCmd.SetErr(&bytes.Buffer{})
	showCmd.SetArgs([]string{"--cert", filepath.Join(dir, "ca.pem")})
	if err := showCmd.Execute(); err != nil {
		t.Fatalf("tls show-ca: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("BEGIN CERTIFICATE")) {
		t.Error("output does not contain PEM certificate")
	}
}

func TestTLSInstallCACmd(t *testing.T) {
	dir := t.TempDir()
	initCmd := TlsInitCmd()
	initCmd.SetOut(&bytes.Buffer{})
	initCmd.SetErr(&bytes.Buffer{})
	initCmd.SetArgs([]string{"--out", dir})
	if err := initCmd.Execute(); err != nil {
		t.Fatalf("init: %v", err)
	}

	buf := &bytes.Buffer{}
	installCmd := TlsInstallCACmd()
	installCmd.SetOut(buf)
	installCmd.SetErr(&bytes.Buffer{})
	installCmd.SetArgs([]string{"--cert", filepath.Join(dir, "ca.pem")})
	if err := installCmd.Execute(); err != nil {
		t.Fatalf("tls install-ca: %v", err)
	}
	// Should contain platform-specific instructions.
	if buf.Len() == 0 {
		t.Error("install-ca produced no output")
	}
}

func TestTLSInitCmd_InvalidValidity(t *testing.T) {
	cmd := TlsInitCmd()
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"--validity", "not-a-duration", "--out", t.TempDir()})
	err := cmd.Execute()
	if err == nil {
		t.Error("expected error for invalid validity")
	}
}

func TestTLSShowCACmd_MissingFile(t *testing.T) {
	cmd := TlsShowCACmd()
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"--cert", "/nonexistent/ca.pem"})
	err := cmd.Execute()
	if err == nil {
		t.Error("expected error for missing cert file")
	}
}

func TestTLSInitCmd_ForceOverwrite_ContentChanged(t *testing.T) {
	dir := t.TempDir()

	// First init: generate CA.
	cmd1 := TlsInitCmd()
	cmd1.SetOut(&bytes.Buffer{})
	cmd1.SetErr(&bytes.Buffer{})
	cmd1.SetArgs([]string{"--out", dir})
	if err := cmd1.Execute(); err != nil {
		t.Fatalf("first init: %v", err)
	}

	certFile := filepath.Join(dir, "ca.pem")
	origCert, err := os.ReadFile(filepath.Clean(certFile))
	if err != nil {
		t.Fatalf("read original cert: %v", err)
	}

	// Force overwrite: should succeed and produce different cert.
	buf := &bytes.Buffer{}
	cmd2 := TlsInitCmd()
	cmd2.SetOut(buf)
	cmd2.SetErr(&bytes.Buffer{})
	cmd2.SetArgs([]string{"--out", dir, "--force"})
	if err := cmd2.Execute(); err != nil {
		t.Fatalf("tls init --force: %v", err)
	}

	newCert, err := os.ReadFile(filepath.Clean(certFile))
	if err != nil {
		t.Fatalf("read new cert: %v", err)
	}

	if bytes.Equal(origCert, newCert) {
		t.Error("--force should generate a new CA, but cert content is identical")
	}

	// Verify output still contains expected messages.
	output := buf.String()
	if !bytes.Contains([]byte(output), []byte("CA certificate:")) {
		t.Error("force output missing certificate path")
	}
	if !bytes.Contains([]byte(output), []byte("CA private key:")) {
		t.Error("force output missing key path")
	}
	if !bytes.Contains([]byte(output), []byte("install-ca")) {
		t.Error("force output missing next-step hint")
	}
}

func TestTLSInstallCACmd_OutputContent(t *testing.T) {
	dir := t.TempDir()
	initCmd := TlsInitCmd()
	initCmd.SetOut(&bytes.Buffer{})
	initCmd.SetErr(&bytes.Buffer{})
	initCmd.SetArgs([]string{"--out", dir})
	if err := initCmd.Execute(); err != nil {
		t.Fatalf("init: %v", err)
	}

	buf := &bytes.Buffer{}
	installCmd := TlsInstallCACmd()
	installCmd.SetOut(buf)
	installCmd.SetErr(&bytes.Buffer{})
	installCmd.SetArgs([]string{"--cert", filepath.Join(dir, "ca.pem")})
	if err := installCmd.Execute(); err != nil {
		t.Fatalf("tls install-ca: %v", err)
	}

	output := buf.String()
	// Should contain the cert path in the platform-specific instructions.
	certPath := filepath.Join(dir, "ca.pem")
	if !bytes.Contains([]byte(output), []byte(certPath)) {
		t.Errorf("install-ca output should reference cert path %s, got: %s", certPath, output)
	}
	// Should contain platform-specific install instructions (at least one keyword).
	if !bytes.Contains([]byte(output), []byte("Installing CA certificate")) {
		t.Error("install-ca output missing platform header")
	}
}

func TestTLSInstallCACmd_MissingCert(t *testing.T) {
	installCmd := TlsInstallCACmd()
	installCmd.SetOut(&bytes.Buffer{})
	installCmd.SetErr(&bytes.Buffer{})
	installCmd.SetArgs([]string{"--cert", "/nonexistent/path/ca.pem"})
	err := installCmd.Execute()
	if err == nil {
		t.Fatal("expected error for nonexistent cert file")
	}
	if !strings.Contains(err.Error(), "not found") {
		t.Errorf("expected 'not found' in error, got: %v", err)
	}
}

func TestTLSInitCmd_DefaultPath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home) // Windows: os.UserHomeDir reads %USERPROFILE%

	cmd := TlsInitCmd()
	buf := &bytes.Buffer{}
	cmd.SetOut(buf)
	cmd.SetErr(&bytes.Buffer{})
	// No --out flag: uses DefaultKeystorePath ($HOME/.pipelock).
	cmd.SetArgs([]string{})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("tls init (default path): %v", err)
	}

	expected := filepath.Join(home, ".pipelock", "ca.pem")
	if _, err := os.Stat(expected); err != nil {
		t.Errorf("CA cert not created at default path %s: %v", expected, err)
	}
	if !bytes.Contains(buf.Bytes(), []byte(expected)) {
		t.Errorf("output should reference default cert path %s", expected)
	}
}

func TestTLSShowCACmd_DefaultPath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home) // Windows: os.UserHomeDir reads %USERPROFILE%

	// First generate a CA at the default location.
	initCmd := TlsInitCmd()
	initCmd.SetOut(&bytes.Buffer{})
	initCmd.SetErr(&bytes.Buffer{})
	initCmd.SetArgs([]string{})
	if err := initCmd.Execute(); err != nil {
		t.Fatalf("init: %v", err)
	}

	// show-ca with no --cert flag should use the default path.
	buf := &bytes.Buffer{}
	showCmd := TlsShowCACmd()
	showCmd.SetOut(buf)
	showCmd.SetErr(&bytes.Buffer{})
	showCmd.SetArgs([]string{})
	if err := showCmd.Execute(); err != nil {
		t.Fatalf("tls show-ca (default path): %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("BEGIN CERTIFICATE")) {
		t.Error("show-ca with default path should output PEM certificate")
	}
}

func TestTLSShowCACmd_DefaultPathMissing(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home) // Windows: os.UserHomeDir reads %USERPROFILE%

	// No init: default path has no CA file.
	showCmd := TlsShowCACmd()
	showCmd.SetOut(&bytes.Buffer{})
	showCmd.SetErr(&bytes.Buffer{})
	showCmd.SetArgs([]string{})
	err := showCmd.Execute()
	if err == nil {
		t.Error("expected error when CA does not exist at default path")
	}
}

func TestTLSInstallCACmd_DefaultPath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home) // Windows: os.UserHomeDir reads %USERPROFILE%

	// Generate CA at default location.
	initCmd := TlsInitCmd()
	initCmd.SetOut(&bytes.Buffer{})
	initCmd.SetErr(&bytes.Buffer{})
	initCmd.SetArgs([]string{})
	if err := initCmd.Execute(); err != nil {
		t.Fatalf("init: %v", err)
	}

	// install-ca with no --cert flag should use the default path.
	buf := &bytes.Buffer{}
	installCmd := TlsInstallCACmd()
	installCmd.SetOut(buf)
	installCmd.SetErr(&bytes.Buffer{})
	installCmd.SetArgs([]string{})
	if err := installCmd.Execute(); err != nil {
		t.Fatalf("tls install-ca (default path): %v", err)
	}
	if buf.Len() == 0 {
		t.Error("install-ca with default path should produce output")
	}
}

func TestTLSShowCACmd_VerifiesPEMContent(t *testing.T) {
	dir := t.TempDir()
	initCmd := TlsInitCmd()
	initCmd.SetOut(&bytes.Buffer{})
	initCmd.SetErr(&bytes.Buffer{})
	initCmd.SetArgs([]string{"--out", dir})
	if err := initCmd.Execute(); err != nil {
		t.Fatalf("init: %v", err)
	}

	buf := &bytes.Buffer{}
	showCmd := TlsShowCACmd()
	showCmd.SetOut(buf)
	showCmd.SetErr(&bytes.Buffer{})
	showCmd.SetArgs([]string{"--cert", filepath.Join(dir, "ca.pem")})
	if err := showCmd.Execute(); err != nil {
		t.Fatalf("tls show-ca: %v", err)
	}

	output := buf.String()
	if !bytes.Contains([]byte(output), []byte("BEGIN CERTIFICATE")) {
		t.Error("output missing BEGIN CERTIFICATE header")
	}
	if !bytes.Contains([]byte(output), []byte("END CERTIFICATE")) {
		t.Error("output missing END CERTIFICATE footer")
	}

	// Verify output matches the actual file content.
	fileData, err := os.ReadFile(filepath.Clean(filepath.Join(dir, "ca.pem")))
	if err != nil {
		t.Fatalf("read cert file: %v", err)
	}
	if output != string(fileData) {
		t.Error("show-ca output does not match cert file content")
	}
}

func TestTLSPrivateMLDSAIssuance(t *testing.T) {
	noOut := TlsCmd()
	noOut.SetArgs([]string{"init", "--key-type", "ml-dsa-87"})
	noOut.SetOut(new(bytes.Buffer))
	noOut.SetErr(new(bytes.Buffer))
	if err := noOut.Execute(); err == nil || !strings.Contains(err.Error(), "--out is required") {
		t.Fatalf("ml-dsa-87 init without --out error = %v, want --out required", err)
	}

	dir := filepath.Join(t.TempDir(), "private")
	cmd := TlsCmd()
	cmd.SetArgs([]string{"init", "--key-type", "ml-dsa-87", "--out", dir})
	cmd.SetOut(new(bytes.Buffer))
	cmd.SetErr(new(bytes.Buffer))
	err := cmd.Execute()
	if !slices.Contains(build.Default.ReleaseTags, "go1.27") {
		if !errors.Is(err, certgen.ErrMLDSATLSUnsupported) {
			t.Fatalf("expected unsupported ML-DSA TLS error, got %v", err)
		}
		if _, statErr := os.Stat(dir); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("unsupported ML-DSA changed the output directory: %v", statErr)
		}
		if !strings.Contains(err.Error(), "Go 1.27 or later") {
			t.Fatalf("unsupported toolchain error = %v", err)
		}
		issue := TlsCmd()
		issue.SetOut(new(bytes.Buffer))
		issue.SetErr(new(bytes.Buffer))
		issue.SetArgs([]string{
			"issue", "--key-type", "ml-dsa-87", "--ca", filepath.Join(dir, "ca.pem"),
			"--ca-key", filepath.Join(dir, "ca-key.pem"), "--out", dir, "--dns", "control.vendor.example", "--validity", "24h",
		})
		if err := issue.Execute(); !errors.Is(err, certgen.ErrMLDSATLSUnsupported) {
			t.Fatalf("expected unsupported ML-DSA TLS error before opening CA files, got %v", err)
		}
		if _, statErr := os.Stat(dir); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("unsupported ML-DSA leaf issuance changed the output directory: %v", statErr)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	ca, caKey := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca-key.pem")
	if _, err := tlsfile.LoadX509KeyPair(ca, caKey); err != nil {
		t.Fatal(err)
	}
	// TLS interception stays ECDSA-only and refuses an ML-DSA CA.
	if _, _, err := certgen.LoadCA(ca, caKey); err == nil {
		t.Fatal("LoadCA accepted an ML-DSA-87 CA for TLS interception")
	}
	// Re-running init without --force refuses to overwrite the existing CA.
	rerun := TlsCmd()
	rerun.SetArgs([]string{"init", "--key-type", "ml-dsa-87", "--out", dir})
	rerun.SetOut(new(bytes.Buffer))
	rerun.SetErr(new(bytes.Buffer))
	if err := rerun.Execute(); err == nil {
		t.Fatal("rerun init without --force overwrote existing ML-DSA CA")
	}
	// Issuing a classical leaf under an ML-DSA CA is refused before writing files.
	classicalOut := filepath.Join(t.TempDir(), "classical-leaf")
	classicalCmd := TlsCmd()
	classicalCmd.SetArgs([]string{"issue", "--ca", ca, "--ca-key", caKey, "--out", classicalOut, "--dns", "control.vendor.example", "--validity", "24h"})
	classicalCmd.SetOut(new(bytes.Buffer))
	classicalCmd.SetErr(new(bytes.Buffer))
	if err := classicalCmd.Execute(); err == nil || !strings.Contains(err.Error(), "--key-type ml-dsa-87") {
		t.Fatalf("classical leaf under ML-DSA CA error = %v, want --key-type ml-dsa-87 guidance", err)
	}
	if _, statErr := os.Stat(classicalOut); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("refused classical leaf created output directory: %v", statErr)
	}

	var firstLeafDir string
	for _, args := range [][]string{{"--dns", "control.vendor.example"}, {"--client-uri", "spiffe://vendor.example/follower"}} {
		out := t.TempDir()
		if firstLeafDir == "" {
			firstLeafDir = out
		}
		cmd := TlsCmd()
		cmd.SetArgs(append([]string{"issue", "--key-type", "ml-dsa-87", "--ca", ca, "--ca-key", caKey, "--out", out, "--validity", "24h"}, args...))
		cmd.SetOut(new(bytes.Buffer))
		cmd.SetErr(new(bytes.Buffer))
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		if _, err := tlsfile.LoadX509KeyPair(filepath.Join(out, "cert.pem"), filepath.Join(out, "key.pem")); err != nil {
			t.Fatal(err)
		}
	}
	// Re-issuing into an existing output directory refuses to overwrite cert.pem/key.pem.
	overwrite := TlsCmd()
	overwrite.SetArgs([]string{"issue", "--key-type", "ml-dsa-87", "--ca", ca, "--ca-key", caKey, "--out", firstLeafDir, "--dns", "control.vendor.example", "--validity", "24h"})
	overwrite.SetOut(new(bytes.Buffer))
	overwrite.SetErr(new(bytes.Buffer))
	if err := overwrite.Execute(); err == nil {
		t.Fatal("tls issue overwrote existing leaf files")
	}
	// Passing a leaf certificate as --ca is refused.
	nonCA := TlsCmd()
	nonCA.SetArgs([]string{"issue", "--key-type", "ml-dsa-87", "--ca", filepath.Join(firstLeafDir, "cert.pem"), "--ca-key", filepath.Join(firstLeafDir, "key.pem"), "--out", t.TempDir(), "--dns", "other.vendor.example", "--validity", "24h"})
	nonCA.SetOut(new(bytes.Buffer))
	nonCA.SetErr(new(bytes.Buffer))
	if err := nonCA.Execute(); err == nil || !strings.Contains(err.Error(), "certificate-signing CA") {
		t.Fatalf("non-CA --ca error = %v, want certificate-signing CA error", err)
	}
}

func TestTLSIssueRejectsInvalidDNS(t *testing.T) {
	caDir := t.TempDir()
	initCmd := TlsCmd()
	initCmd.SetArgs([]string{"init", "--out", caDir})
	initCmd.SetOut(new(bytes.Buffer))
	initCmd.SetErr(new(bytes.Buffer))
	if err := initCmd.Execute(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{" ", " control.vendor.example", "a.example,"} {
		out := filepath.Join(t.TempDir(), "leaf")
		cmd := TlsCmd()
		cmd.SetArgs([]string{"issue", "--ca", filepath.Join(caDir, "ca.pem"), "--ca-key", filepath.Join(caDir, "ca-key.pem"), "--out", out, "--dns", bad, "--validity", "24h"})
		cmd.SetOut(new(bytes.Buffer))
		cmd.SetErr(new(bytes.Buffer))
		if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "invalid --dns") {
			t.Fatalf("issue --dns %q error = %v, want invalid --dns", bad, err)
		}
		if _, statErr := os.Stat(out); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("invalid --dns %q created output dir: %v", bad, statErr)
		}
	}
}

func TestTLSIssueRejectsInvalidRequests(t *testing.T) {
	caDir := t.TempDir()
	run := func(args ...string) error {
		cmd := TlsCmd()
		cmd.SetArgs(args)
		cmd.SetOut(new(bytes.Buffer))
		cmd.SetErr(new(bytes.Buffer))
		return cmd.Execute()
	}
	if err := run("init", "--out", caDir); err != nil {
		t.Fatal(err)
	}
	root, rootKey := filepath.Join(caDir, "ca.pem"), filepath.Join(caDir, "ca-key.pem")

	signer, err := tlsfile.LoadX509KeyPair(root, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	parent, err := x509.ParseCertificate(signer.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	saveCA := func(name string, template x509.Certificate, issuer *x509.Certificate, issuerKey any) (certPath, keyPath string) {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template.SerialNumber, template.Subject = big.NewInt(7), pkix.Name{CommonName: name}
		template.KeyUsage, template.IsCA, template.BasicConstraintsValid = x509.KeyUsageCertSign, true, true
		if issuer == nil {
			issuer, issuerKey = &template, key
		}
		der, err := x509.CreateCertificate(rand.Reader, &template, issuer, key.Public(), issuerKey)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		certPath, keyPath = filepath.Join(caDir, name+".pem"), filepath.Join(caDir, name+"-key.pem")
		for path, block := range map[string]*pem.Block{certPath: {Type: "CERTIFICATE", Bytes: der}, keyPath: {Type: "EC PRIVATE KEY", Bytes: keyDER}} {
			if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return certPath, keyPath
	}
	now := time.Now()
	mid, midKey := saveCA("intermediate", x509.Certificate{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}, parent, signer.PrivateKey)
	old, oldKey := saveCA("expired", x509.Certificate{NotBefore: now.Add(-2 * time.Hour), NotAfter: now.Add(-time.Hour)}, nil, nil)
	early, earlyKey := saveCA("early", x509.Certificate{NotBefore: now.Add(time.Hour), NotAfter: now.Add(2 * time.Hour)}, nil, nil)

	window := func(left time.Duration) x509.Certificate {
		return x509.Certificate{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(left)}
	}
	short, shortKey := saveCA("short", window(time.Hour), nil, nil)
	named := window(48 * time.Hour)
	named.PermittedDNSDomains, named.PermittedDNSDomainsCritical = []string{"vendor.example"}, true
	domain, domainKey := saveCA("domain", named, nil, nil)
	limited := window(48 * time.Hour)
	limited.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	clients, clientsKey := saveCA("clients", limited, nil, nil)

	const uri = "spiffe://vendor.example/node-a"
	for _, tc := range []struct {
		name, ca, key, want string
		args                []string
	}{
		{"malformed IP", root, rootKey, "invalid --ip", []string{"--ip", "10.0.0"}},
		{"malformed SPIFFE ID", root, rootKey, "--client-uri requires", []string{"--client-uri", "https://vendor.example/node-a"}},
		{"SPIFFE ID without a path", root, rootKey, "--client-uri requires", []string{"--client-uri", "spiffe://vendor.example"}},
		{"client and server names", root, rootKey, "cannot be combined", []string{"--client-uri", uri, "--dns", "a.example"}},
		{"client name and IP", root, rootKey, "cannot be combined", []string{"--client-uri", uri, "--ip", "127.0.0.1"}},
		{"zero validity", root, rootKey, "--validity must be", []string{"--dns", "a.example", "--validity", "0s"}},
		{"negative validity", root, rootKey, "--validity must be", []string{"--dns", "a.example", "--validity", "-1h"}},
		{"unknown key type", root, rootKey, "key type", []string{"--dns", "a.example", "--key-type", "rsa"}},
		{"intermediate CA", mid, midKey, "self-signed root", []string{"--dns", "a.example"}},
		{"expired CA", old, oldKey, "--ca is valid only", []string{"--dns", "a.example"}},
		{"CA not valid yet", early, earlyKey, "--ca is valid only", []string{"--dns", "a.example"}},
		{"certificate outlives the CA", short, shortKey, "--validity runs past the CA", []string{"--dns", "a.example"}},
		{"name the CA may not issue", domain, domainKey, "--ca can't issue", []string{"--dns", "a.example"}},
		{"server from a CA for clients", clients, clientsKey, "--ca can't issue", []string{"--dns", "a.example"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "leaf")
			err := run(append([]string{"issue", "--ca", tc.ca, "--ca-key", tc.key, "--out", out, "--validity", "24h"}, tc.args...)...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
			if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a refused request left output: %v", err)
			}
		})
	}
	// The same CAs still issue what they're for.
	for _, args := range [][]string{
		{"--ca", domain, "--ca-key", domainKey, "--dns", "a.vendor.example", "--validity", "24h"},
		{"--ca", clients, "--ca-key", clientsKey, "--client-uri", uri, "--validity", "24h"},
		{"--ca", short, "--ca-key", shortKey, "--dns", "a.example", "--validity", "30m"},
	} {
		if err := run(append([]string{"issue", "--out", t.TempDir()}, args...)...); err != nil {
			t.Errorf("%q: %v", args, err)
		}
	}
}

// The default path: ordinary certificates from an ordinary CA.
func TestTLSIssueFromAClassicalCA(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		cmd := TlsCmd()
		cmd.SetArgs(args)
		cmd.SetOut(&out)
		cmd.SetErr(new(bytes.Buffer))
		err := cmd.Execute()
		return out.String(), err
	}
	if _, err := run("init", "--out", dir); err != nil {
		t.Fatal(err)
	}
	ca, caKey := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca-key.pem")
	caPEM, err := os.ReadFile(filepath.Clean(ca))
	if err != nil {
		t.Fatal(err)
	}
	roots, err := tlsfile.PeerCAPool(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(out string, args ...string) error {
		_, err := run(append([]string{"issue", "--ca", ca, "--ca-key", caKey, "--out", out, "--validity", "24h"}, args...)...)
		return err
	}
	load := func(out string) *x509.Certificate {
		t.Helper()
		pair, err := tlsfile.LoadX509KeyPair(filepath.Join(out, "cert.pem"), filepath.Join(out, "key.pem"))
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		return leaf
	}

	server := filepath.Join(dir, "server")
	if err := issue(server, "--dns", "control.vendor.example", "--ip", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	leaf := load(server)
	for _, name := range []string{"control.vendor.example", "127.0.0.1"} {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: name}); err != nil {
			t.Fatalf("server certificate for %s: %v", name, err)
		}
	}
	client := filepath.Join(dir, "client")
	if err := issue(client, "--client-uri", "spiffe://vendor.example/follower"); err != nil {
		t.Fatal(err)
	}
	leaf = load(client)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("client certificate: %v", err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots}); err == nil {
		t.Fatal("a client certificate also works for a server")
	}
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != "spiffe://vendor.example/follower" {
		t.Fatalf("client identity = %v", leaf.URIs)
	}

	before, err := os.ReadFile(filepath.Clean(filepath.Join(server, "key.pem")))
	if err != nil {
		t.Fatal(err)
	}
	if err := issue(server, "--dns", "control.vendor.example"); err == nil {
		t.Fatal("replaced an existing certificate")
	}
	if after, err := os.ReadFile(filepath.Clean(filepath.Join(server, "key.pem"))); err != nil || !bytes.Equal(before, after) {
		t.Fatalf("a refused request changed the key: %v", err)
	}

	for name, args := range map[string][]string{
		"no CA":            {"issue", "--out", filepath.Join(dir, "x"), "--validity", "24h", "--dns", "a.example"},
		"missing CA files": {"issue", "--ca", filepath.Join(dir, "none.pem"), "--ca-key", caKey, "--out", filepath.Join(dir, "x"), "--validity", "24h", "--dns", "a.example"},
		"leaf as the CA":   {"issue", "--ca", filepath.Join(server, "cert.pem"), "--ca-key", filepath.Join(server, "key.pem"), "--out", filepath.Join(dir, "x"), "--validity", "24h", "--dns", "a.example"},
		"no name":          {"issue", "--ca", ca, "--ca-key", caKey, "--out", filepath.Join(dir, "x"), "--validity", "24h"},
	} {
		if _, err := run(args...); err == nil {
			t.Errorf("%s: issued a certificate", name)
		}
		if _, err := os.Stat(filepath.Join(dir, "x")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: left output behind", name)
		}
	}
}
