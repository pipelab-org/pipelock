// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/mldsa"
	"github.com/spf13/cobra"
	"github.com/spiffe/go-spiffe/v2/spiffeid"

	"github.com/luckyPipewrench/pipelock/internal/certgen"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/tlsfile"
)

// TlsCmd returns the "tls" cobra command tree.
func TlsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "tls",
		Short: "TLS certificate management for private connections and CONNECT tunnel interception",
	}
	cmd.AddCommand(TlsInitCmd(), tlsIssueCmd())
	cmd.AddCommand(TlsInstallCACmd())
	cmd.AddCommand(TlsShowCACmd())
	return cmd
}

// TlsInitCmd returns the "tls init" cobra command.
func TlsInitCmd() *cobra.Command {
	var (
		org      string
		validity string
		outDir   string
		keyType  string
		force    bool
	)
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Generate a TLS CA certificate and private key",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dur, err := time.ParseDuration(validity)
			if err != nil {
				return fmt.Errorf("invalid validity: %w", err)
			}
			if keyType == string(certgen.MLDSA87) && outDir == "" {
				return errors.New("--out is required for a private ML-DSA-87 CA")
			}
			if outDir == "" {
				outDir, err = cliutil.ResolveKeystoreDir("")
				if err != nil {
					return fmt.Errorf("resolve default path: %w", err)
				}
			}
			certPath := filepath.Join(outDir, "ca.pem")
			keyPath := filepath.Join(outDir, "ca-key.pem")

			ca, key, _, err := certgen.GenerateCAWithKeyType(org, dur, certgen.KeyType(keyType))
			if err != nil {
				return fmt.Errorf("generate CA: %w", err)
			}

			if force {
				err = certgen.SaveCAForce(certPath, keyPath, ca, key)
			} else {
				err = certgen.SaveCA(certPath, keyPath, ca, key)
			}
			if err != nil {
				return err
			}

			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "CA certificate: %s\n", certPath)
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "CA private key: %s\n", keyPath)
			if keyType != string(certgen.MLDSA87) {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "\nNext: run 'pipelock tls install-ca' to add the CA to your system trust store.")
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&org, "org", "Pipelock", "Organization name for CA subject")
	cmd.Flags().StringVar(&validity, "validity", "87600h", "CA certificate validity period")
	cmd.Flags().StringVar(&outDir, "out", "", "Output directory (default: pipelock home, i.e. --home, PIPELOCK_HOME, or ~/.pipelock)")
	cmd.Flags().StringVar(&keyType, "key-type", string(certgen.ECDSAP256), "CA key type: ecdsa-p256 or ml-dsa-87 (private TLS only)")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite existing CA files")
	return cmd
}

// checkIssued refuses a certificate that peers trusting only this CA would reject,
// now or before it expires. A CA can limit names and uses, and signing doesn't
// check either.
func checkIssued(der []byte, ca *x509.Certificate) error {
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return fmt.Errorf("parse issued certificate: %w", err)
	}
	if leaf.NotAfter.After(ca.NotAfter) {
		return fmt.Errorf("--validity runs past the CA, which expires at %s", ca.NotAfter.Format(time.RFC3339))
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: leaf.ExtKeyUsage}); err != nil {
		return fmt.Errorf("--ca can't issue this certificate: %w", err)
	}
	return nil
}

func tlsIssueCmd() *cobra.Command {
	var caPath, caKeyPath, outDir, keyType, validity, clientURI string
	var dnsNames, ipAddresses []string
	cmd := &cobra.Command{
		Use:   "issue",
		Short: "Issue a private TLS server or SPIFFE client certificate",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if caPath == "" || caKeyPath == "" || outDir == "" {
				return errors.New("--ca, --ca-key, and --out are required")
			}
			ttl, err := time.ParseDuration(validity)
			if err != nil || ttl <= 0 {
				return errors.New("--validity must be a positive duration such as 24h")
			}
			for _, name := range dnsNames {
				if name == "" || strings.TrimSpace(name) != name || strings.ContainsAny(name, "\r\n\x00") {
					return fmt.Errorf("invalid --dns name %q", name)
				}
			}
			opts := certgen.LeafOptions{KeyType: certgen.KeyType(keyType), TTL: ttl, DNSNames: dnsNames}
			for _, address := range ipAddresses {
				ip := net.ParseIP(address)
				if ip == nil {
					return fmt.Errorf("invalid --ip address %q", address)
				}
				opts.IPAddresses = append(opts.IPAddresses, ip)
			}
			if clientURI != "" {
				id, parseErr := spiffeid.FromString(clientURI)
				if parseErr != nil || id.Path() == "" || len(dnsNames) != 0 || len(ipAddresses) != 0 {
					return errors.New("--client-uri requires a SPIFFE ID with a workload path and cannot be combined with --dns or --ip")
				}
				opts.URIs = append(opts.URIs, id.URL())
				opts.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
			}
			if err := certgen.CheckKeyType(opts.KeyType); err != nil {
				return err
			}
			ca, err := tlsfile.LoadX509KeyPair(caPath, caKeyPath)
			if err != nil {
				return fmt.Errorf("load signing CA: %w", err)
			}
			caCert, err := x509.ParseCertificate(ca.Certificate[0])
			if err != nil {
				return fmt.Errorf("parse signing CA: %w", err)
			}
			if !caCert.IsCA || caCert.KeyUsage&x509.KeyUsageCertSign == 0 {
				return errors.New("--ca must be a certificate-signing CA")
			}
			// cert.pem holds only the new certificate, so peers must trust the CA that signed it.
			if caCert.CheckSignatureFrom(caCert) != nil {
				return errors.New("--ca must be a self-signed root CA. To use an intermediate, sign with your own CA tool and put the intermediate after the certificate in cert.pem")
			}
			if now := time.Now(); now.Before(caCert.NotBefore) || now.After(caCert.NotAfter) {
				return fmt.Errorf("--ca is valid only from %s to %s", caCert.NotBefore.Format(time.RFC3339), caCert.NotAfter.Format(time.RFC3339))
			}
			if _, ok := caCert.PublicKey.(*mldsa.PublicKey); ok && opts.KeyType != certgen.MLDSA87 {
				return errors.New("signing with an ML-DSA CA requires --key-type ml-dsa-87")
			}
			leaf, err := certgen.GenerateLeafCert(caCert, ca.PrivateKey, opts)
			if err != nil {
				return err
			}
			if err := checkIssued(leaf.Certificate[0], caCert); err != nil {
				return err
			}
			certPath, keyPath := filepath.Join(outDir, "cert.pem"), filepath.Join(outDir, "key.pem")
			if err := certgen.SaveLeaf(certPath, keyPath, leaf); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "TLS certificate: %s\nTLS private key: %s\n", certPath, keyPath)
			return nil
		},
	}
	cmd.Flags().StringVar(&caPath, "ca", "", "signing CA certificate in PEM format")
	cmd.Flags().StringVar(&caKeyPath, "ca-key", "", "signing CA private key in PEM format")
	cmd.Flags().StringVar(&outDir, "out", "", "output directory for cert.pem and key.pem")
	cmd.Flags().StringVar(&keyType, "key-type", string(certgen.ECDSAP256), "leaf key type: ecdsa-p256 or ml-dsa-87")
	cmd.Flags().StringVar(&validity, "validity", "", "required certificate validity duration such as 24h")
	cmd.Flags().StringSliceVar(&dnsNames, "dns", nil, "server certificate DNS names")
	cmd.Flags().StringSliceVar(&ipAddresses, "ip", nil, "server certificate IP addresses")
	cmd.Flags().StringVar(&clientURI, "client-uri", "", "SPIFFE ID for a client-auth certificate")
	return cmd
}

// TlsInstallCACmd returns the "tls install-ca" cobra command.
func TlsInstallCACmd() *cobra.Command {
	var certPath string
	cmd := &cobra.Command{
		Use:   "install-ca",
		Short: "Install the Pipelock CA certificate in the system trust store",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if certPath == "" {
				dir, err := cliutil.ResolveKeystoreDir("")
				if err != nil {
					return err
				}
				certPath = filepath.Join(dir, "ca.pem")
			}
			certPath = filepath.Clean(certPath)
			if _, err := os.Stat(certPath); err != nil {
				return fmt.Errorf("CA cert not found at %s (run 'pipelock tls init' first): %w", certPath, err)
			}
			return certgen.InstallCA(cmd.OutOrStdout(), certPath)
		},
	}
	cmd.Flags().StringVar(&certPath, "cert", "", "Path to CA certificate (default: <pipelock home>/ca.pem, i.e. --home, PIPELOCK_HOME, or ~/.pipelock)")
	return cmd
}

// TlsShowCACmd returns the "tls show-ca" cobra command.
func TlsShowCACmd() *cobra.Command {
	var certPath string
	cmd := &cobra.Command{
		Use:   "show-ca",
		Short: "Print the Pipelock CA certificate PEM to stdout",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if certPath == "" {
				dir, err := cliutil.ResolveKeystoreDir("")
				if err != nil {
					return err
				}
				certPath = filepath.Join(dir, "ca.pem")
			}
			data, err := os.ReadFile(filepath.Clean(certPath))
			if err != nil {
				return fmt.Errorf("read CA cert: %w", err)
			}
			_, _ = fmt.Fprint(cmd.OutOrStdout(), string(data))
			return nil
		},
	}
	cmd.Flags().StringVar(&certPath, "cert", "", "Path to CA certificate (default: <pipelock home>/ca.pem, i.e. --home, PIPELOCK_HOME, or ~/.pipelock)")
	return cmd
}
