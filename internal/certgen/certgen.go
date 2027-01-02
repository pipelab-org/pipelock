// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package certgen

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"filippo.io/mldsa"
)

// serialBits is the number of random bits used for certificate serial numbers.
const serialBits = 128

// KeyType selects the signing key used by an issued certificate.
type KeyType string

const (
	ECDSAP256 KeyType = "ecdsa-p256"
	MLDSA87   KeyType = "ml-dsa-87"
)

// ErrMLDSATLSUnsupported indicates that the Go runtime lacks native ML-DSA
// certificate support. Generators return it before writing any material.
var ErrMLDSATLSUnsupported = errors.New("ML-DSA-87 certificates require a Go runtime with native ML-DSA X.509 and TLS support (Go 1.27 or later)")

// CheckKeyType checks whether this runtime can issue certificates with keyType.
func CheckKeyType(keyType KeyType) error {
	switch keyType {
	case "", ECDSAP256:
		return nil
	case MLDSA87:
		// A syntactically valid public key is sufficient to exercise the
		// native X.509 marshaler without generating a private key.
		public, err := mldsa.NewPublicKey(mldsa.MLDSA87(), make([]byte, mldsa.MLDSA87PublicKeySize))
		if err != nil {
			return fmt.Errorf("construct ML-DSA support probe: %w", err)
		}
		if _, err := x509.MarshalPKIXPublicKey(public); err != nil {
			return fmt.Errorf("%w: %w", ErrMLDSATLSUnsupported, err)
		}
		return nil
	default:
		return fmt.Errorf("unsupported certificate key type %q", keyType)
	}
}

func generateKey(keyType KeyType) (crypto.Signer, error) {
	if err := CheckKeyType(keyType); err != nil {
		return nil, err
	}
	if keyType == MLDSA87 {
		return mldsa.GenerateKey(mldsa.MLDSA87())
	}
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// GenerateCA creates a self-signed ECDSA P-256 CA certificate.
func GenerateCA(org string, validity time.Duration) (*x509.Certificate, *ecdsa.PrivateKey, []byte, error) {
	cert, key, certPEM, err := GenerateCAWithKeyType(org, validity, ECDSAP256)
	if err != nil {
		return nil, nil, nil, err
	}
	return cert, key.(*ecdsa.PrivateKey), certPEM, nil
}

// GenerateCAWithKeyType creates a self-signed CA for private TLS.
func GenerateCAWithKeyType(org string, validity time.Duration, keyType KeyType) (*x509.Certificate, crypto.Signer, []byte, error) {
	if validity <= 0 {
		return nil, nil, nil, errors.New("CA validity must be positive")
	}
	key, err := generateKey(keyType)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generate CA key: %w", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), serialBits))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generate serial: %w", err)
	}
	serial.Add(serial, big.NewInt(1)) // X.509 serials must be positive

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{org},
			CommonName:   "Pipelock CA",
		},
		NotBefore:             time.Now().Add(-1 * time.Hour), // backdate 1h for clock skew tolerance
		NotAfter:              time.Now().Add(validity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,    // CA can only sign leaf certs, not intermediates
		MaxPathLenZero:        true, // explicitly encode MaxPathLen=0 in the certificate
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create CA cert: %w", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse CA cert: %w", err)
	}

	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	return cert, key, pemBytes, nil
}

// LeafOptions describes a leaf certificate to issue from a CA. It generalizes
// GenerateLeaf so callers can mint mTLS client identities (SPIFFE URI SANs,
// client-auth EKU) in addition to plain server certs. KeyUsage is fixed to
// DigitalSignature. ExtKeyUsage defaults to server-auth and KeyType
// defaults to ECDSA P-256.
type LeafOptions struct {
	KeyType               KeyType
	CommonName            string
	DNSNames              []string
	IPAddresses           []net.IP
	URIs                  []*url.URL
	ExtKeyUsage           []x509.ExtKeyUsage
	TTL                   time.Duration
	CRLDistributionPoints []string
}

// GenerateLeaf creates a server leaf certificate for a hostname or IP, signed
// by the CA. It is a thin convenience wrapper over GenerateLeafCert preserved
// for existing callers (TLS-interception cert cache).
func GenerateLeaf(ca *x509.Certificate, caKey crypto.PrivateKey, host string, ttl time.Duration) (*tls.Certificate, error) {
	opts := LeafOptions{CommonName: host, TTL: ttl}
	if ip := net.ParseIP(host); ip != nil {
		opts.IPAddresses = []net.IP{ip}
	} else {
		opts.DNSNames = []string{host}
	}
	return GenerateLeafCert(ca, caKey, opts)
}

// GenerateLeafCert issues a leaf certificate from the CA according to opts. It
// supports SPIFFE URI SANs and arbitrary extended key usages so the same path
// mints both the Conductor server cert (server-auth, DNS/IP SAN) and follower
// mTLS client certs (client-auth, SPIFFE URI SAN). At least one SAN
// (DNS/IP/URI) must be present; a leaf with no SAN is not usable by modern TLS
// verifiers and is rejected rather than silently issued.
func GenerateLeafCert(ca *x509.Certificate, caKey crypto.PrivateKey, opts LeafOptions) (*tls.Certificate, error) {
	// Fail closed on a missing CA: x509.CreateCertificate dereferences the
	// parent certificate and signing key, so a nil CA/key would panic mid-mint
	// rather than return an error. These are public entry points (conductor
	// mTLS material, TLS-interception leaves), so guard the same way NewCertCache does.
	if ca == nil {
		return nil, errors.New("certgen: nil CA certificate")
	}
	if caKey == nil {
		return nil, errors.New("certgen: nil CA private key")
	}
	if opts.TTL <= 0 {
		return nil, errors.New("leaf certificate TTL must be positive")
	}
	if len(opts.DNSNames) == 0 && len(opts.IPAddresses) == 0 && len(opts.URIs) == 0 {
		return nil, errors.New("leaf certificate requires at least one SAN (DNS, IP, or URI)")
	}
	leafKey, err := generateKey(opts.KeyType)
	if err != nil {
		return nil, fmt.Errorf("generate leaf key: %w", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), serialBits))
	if err != nil {
		return nil, fmt.Errorf("generate serial: %w", err)
	}
	serial.Add(serial, big.NewInt(1)) // X.509 serials must be positive

	extKeyUsage := opts.ExtKeyUsage
	if len(extKeyUsage) == 0 {
		extKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}

	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: opts.CommonName},
		NotBefore:             time.Now().Add(-1 * time.Hour), // backdate 1h for clock skew tolerance
		NotAfter:              time.Now().Add(opts.TTL),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           extKeyUsage,
		DNSNames:              opts.DNSNames,
		IPAddresses:           opts.IPAddresses,
		URIs:                  opts.URIs,
		CRLDistributionPoints: opts.CRLDistributionPoints,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, ca, leafKey.Public(), caKey)
	if err != nil {
		return nil, fmt.Errorf("create leaf cert: %w", err)
	}

	return &tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  leafKey,
	}, nil
}

// SaveCA writes the CA cert and key to PEM files. Returns error if files exist.
func SaveCA(certPath, keyPath string, cert *x509.Certificate, key crypto.Signer) error {
	certPath = filepath.Clean(certPath)
	keyPath = filepath.Clean(keyPath)

	if _, err := os.Stat(certPath); err == nil {
		return fmt.Errorf("CA cert already exists at %s (use --force to overwrite)", certPath)
	}
	if _, err := os.Stat(keyPath); err == nil {
		return fmt.Errorf("CA key already exists at %s (use --force to overwrite)", keyPath)
	}
	certPEM, keyPEM, err := EncodeCA(cert, key)
	if err != nil {
		return err
	}
	return writePair(certPath, keyPath, certPEM, keyPEM, os.O_EXCL, "CA")
}

// SaveCAForce writes the CA cert and key, overwriting existing files.
func SaveCAForce(certPath, keyPath string, cert *x509.Certificate, key crypto.Signer) error {
	return writeCAFiles(filepath.Clean(certPath), filepath.Clean(keyPath), cert, key)
}

// EncodeCA returns the PEM forms of a CA certificate and its private key.
// TLS interception reads the ECDSA form through LoadCA.
func EncodeCA(cert *x509.Certificate, key crypto.Signer) (certPEM, keyPEM []byte, err error) {
	return encodePair(cert.Raw, key)
}

func encodePair(certDER []byte, key any) ([]byte, []byte, error) {
	var keyDER []byte
	var err error
	keyType := "PRIVATE KEY"
	if ecKey, ok := key.(*ecdsa.PrivateKey); ok {
		keyDER, err = x509.MarshalECPrivateKey(ecKey)
		keyType = "EC PRIVATE KEY"
	} else {
		keyDER, err = x509.MarshalPKCS8PrivateKey(key)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("marshal certificate key: %w", err)
	}
	defer clear(keyDER)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	return certPEM, pem.EncodeToMemory(&pem.Block{Type: keyType, Bytes: keyDER}), nil
}

// EncodeLeaf returns the PEM forms of a leaf certificate and its private key.
func EncodeLeaf(cert *tls.Certificate) (certPEM, keyPEM []byte, err error) {
	if cert == nil || len(cert.Certificate) != 1 {
		return nil, nil, errors.New("save leaf requires exactly one certificate")
	}
	return encodePair(cert.Certificate[0], cert.PrivateKey)
}

// SaveLeaf writes a newly issued leaf certificate and private key. Existing
// files are refused.
func SaveLeaf(certPath, keyPath string, cert *tls.Certificate) error {
	certPath, keyPath = filepath.Clean(certPath), filepath.Clean(keyPath)
	certPEM, keyPEM, err := EncodeLeaf(cert)
	if err != nil {
		return err
	}
	return writePair(certPath, keyPath, certPEM, keyPEM, os.O_EXCL, "leaf")
}

func writeCAFiles(certPath, keyPath string, cert *x509.Certificate, key crypto.Signer) error {
	certPEM, keyPEM, err := EncodeCA(cert, key)
	if err != nil {
		return err
	}
	return writePair(certPath, keyPath, certPEM, keyPEM, os.O_TRUNC, "CA")
}

func writePair(certPath, keyPath string, certPEM, keyPEM []byte, mode int, kind string) error {
	defer clear(keyPEM)
	if err := os.MkdirAll(filepath.Dir(certPath), 0o750); err != nil {
		return fmt.Errorf("create cert directory: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o750); err != nil {
		return fmt.Errorf("create key directory: %w", err)
	}

	if err := writePEM(certPath, certPEM, mode); err != nil {
		return fmt.Errorf("write %s cert: %w", kind, err)
	}

	if err := writePEM(keyPath, keyPEM, mode); err != nil {
		_ = os.Remove(certPath) // clean up cert if key write fails
		return fmt.Errorf("write %s key: %w", kind, err)
	}

	return nil
}

func writePEM(path string, data []byte, mode int) error {
	f, err := os.OpenFile(filepath.Clean(path), os.O_WRONLY|os.O_CREATE|mode, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(data)
	err = errors.Join(writeErr, f.Close())
	if err != nil && mode == os.O_EXCL {
		_ = os.Remove(path)
	}
	return err
}

// LoadCA reads a CA certificate and private key from PEM files.
func LoadCA(certPath, keyPath string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	certPEM, err := os.ReadFile(filepath.Clean(certPath))
	if err != nil {
		return nil, nil, fmt.Errorf("read CA cert: %w", err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, nil, errors.New("no PEM block in CA cert file")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse CA cert: %w", err)
	}

	keyPEM, err := os.ReadFile(filepath.Clean(keyPath))
	if err != nil {
		return nil, nil, fmt.Errorf("read CA key: %w", err)
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, nil, errors.New("no PEM block in CA key file")
	}
	key, err := parseECPrivateKeyBlock(keyBlock)
	if err != nil {
		return nil, nil, fmt.Errorf("parse CA key: %w", err)
	}

	if !cert.IsCA {
		return nil, nil, errors.New("certificate is not a CA")
	}
	if cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, nil, errors.New("CA certificate missing KeyUsageCertSign")
	}
	certPub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, nil, errors.New("CA certificate public key is not ECDSA")
	}
	if !certPub.Equal(key.Public()) {
		return nil, nil, errors.New("CA key does not match certificate")
	}

	return cert, key, nil
}

// parseECPrivateKeyBlock decodes a CA key PEM block. Pipelock writes SEC1
// (`EC PRIVATE KEY`) via MarshalECPrivateKey, but externally generated CA
// keys may arrive as PKCS8 (`PRIVATE KEY`) from tools such as openssl genpkey
// or cert-manager. Both must load. RSA / Ed25519 inside PKCS8 are rejected
// explicitly because the CA contract is ECDSA-only.
func parseECPrivateKeyBlock(block *pem.Block) (*ecdsa.PrivateKey, error) {
	switch block.Type {
	case "EC PRIVATE KEY":
		return x509.ParseECPrivateKey(block.Bytes)
	case "PRIVATE KEY":
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		key, ok := parsed.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("CA key must be ECDSA, got %T", parsed)
		}
		return key, nil
	default:
		return nil, fmt.Errorf("unsupported PEM block type %q (expected %q or %q)", block.Type, "EC PRIVATE KEY", "PRIVATE KEY")
	}
}

// InstallCA prints platform-specific instructions for installing the CA cert.
func InstallCA(w io.Writer, certPath string) error {
	return installCAForOS(w, certPath, runtime.GOOS)
}

// installCAForOS prints platform-specific CA install instructions for the given OS.
func installCAForOS(w io.Writer, certPath, goos string) error {
	switch goos {
	case "linux":
		_, _ = fmt.Fprintf(w, "Installing CA certificate on Linux...\n\n")
		_, _ = fmt.Fprintf(w, "Run one of the following (requires root):\n\n")
		_, _ = fmt.Fprintf(w, "  # Debian/Ubuntu:\n")
		_, _ = fmt.Fprintf(w, "  sudo cp %q /usr/local/share/ca-certificates/pipelock-ca.crt\n", certPath)
		_, _ = fmt.Fprintf(w, "  sudo update-ca-certificates\n\n")
		_, _ = fmt.Fprintf(w, "  # RHEL/Fedora:\n")
		_, _ = fmt.Fprintf(w, "  sudo cp %q /etc/pki/ca-trust/source/anchors/pipelock-ca.crt\n", certPath)
		_, _ = fmt.Fprintf(w, "  sudo update-ca-trust extract\n\n")
		_, _ = fmt.Fprintf(w, "For Chrome or Chromium, add the CA to the browser user's NSS database.\n")
		_, _ = fmt.Fprintf(w, "Run as that user (certutil is in libnss3-tools, nss-tools, mozilla-nss-tools or nss):\n\n")
		_, _ = fmt.Fprintf(w, "  nssdb=\"$HOME/.pki/nssdb\"\n")
		_, _ = fmt.Fprintf(w, "  if [ ! -f \"$nssdb/cert9.db\" ] && [ -f \"$HOME/.local/share/pki/nssdb/cert9.db\" ]; then\n")
		_, _ = fmt.Fprintf(w, "    nssdb=\"$HOME/.local/share/pki/nssdb\"\n")
		_, _ = fmt.Fprintf(w, "  fi\n")
		_, _ = fmt.Fprintf(w, "  mkdir -p \"$nssdb\"\n")
		_, _ = fmt.Fprintf(w, "  certutil -d \"sql:$nssdb\" -A -t C,, -n \"Pipelock CA\" -i '%s'\n\n", strings.ReplaceAll(certPath, "'", "'\\''"))
		_, _ = fmt.Fprintf(w, "Then restart the browser. pipelock contain install does this for the contained agent.\n")
	case "darwin":
		_, _ = fmt.Fprintf(w, "Installing CA certificate on macOS...\n\n")
		_, _ = fmt.Fprintf(w, "Run (requires admin password):\n\n")
		_, _ = fmt.Fprintf(w, "  sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain %q\n", certPath)
	case "windows":
		_, _ = fmt.Fprintf(w, "Installing CA certificate on Windows...\n\n")
		_, _ = fmt.Fprintf(w, "Run in elevated Command Prompt:\n\n")
		_, _ = fmt.Fprintf(w, "  certutil -addstore -f \"ROOT\" %q\n", certPath)
	default:
		_, _ = fmt.Fprintf(w, "Unsupported OS: %s\n", goos)
		_, _ = fmt.Fprintf(w, "Manually add %q to your system trust store.\n", certPath)
	}
	return nil
}

type cachedCert struct {
	cert      *tls.Certificate
	expiresAt time.Time
}

// CertCache is a bounded, TTL-based certificate cache.
type CertCache struct {
	mu            sync.RWMutex
	certs         map[string]*cachedCert
	maxSize       int
	ca            *x509.Certificate
	caKey         crypto.PrivateKey
	ttl           time.Duration
	crlURLs       []string
	crlGeneration uint64
	crlDER        []byte
	crlNextUpdate time.Time
	crlNumber     *big.Int
}

// NewCertCache creates a certificate cache that generates leaf certs on demand.
func NewCertCache(ca *x509.Certificate, caKey crypto.PrivateKey, ttl time.Duration, maxSize int) (*CertCache, error) {
	if ca == nil {
		return nil, errors.New("certgen: nil CA certificate")
	}
	if caKey == nil {
		return nil, errors.New("certgen: nil CA private key")
	}
	if maxSize <= 0 {
		return nil, fmt.Errorf("certgen: cert cache maxSize must be positive, got %d", maxSize)
	}
	return &CertCache{
		certs:   make(map[string]*cachedCert),
		maxSize: maxSize,
		ca:      ca,
		caKey:   caKey,
		ttl:     ttl,
	}, nil
}

// Get returns a cached cert or generates a new one.
func (c *CertCache) Get(host string) (*tls.Certificate, error) {
	for {
		c.mu.RLock()
		if entry, ok := c.certs[host]; ok && time.Now().Before(entry.expiresAt) {
			c.mu.RUnlock()
			return entry.cert, nil
		}
		urls := slices.Clone(c.crlURLs)
		generation := c.crlGeneration
		c.mu.RUnlock()
		opts := LeafOptions{CommonName: host, TTL: c.ttl, CRLDistributionPoints: urls}
		if ip := net.ParseIP(host); ip != nil {
			opts.IPAddresses = []net.IP{ip}
		} else {
			opts.DNSNames = []string{host}
		}
		leaf, err := GenerateLeafCert(c.ca, c.caKey, opts)
		if err != nil {
			return nil, err
		}

		c.mu.Lock()
		if generation != c.crlGeneration {
			c.mu.Unlock()
			continue
		}
		defer c.mu.Unlock()

		// Double-check after acquiring write lock.
		if entry, ok := c.certs[host]; ok && time.Now().Before(entry.expiresAt) {
			return entry.cert, nil
		}

		c.certs[host] = &cachedCert{
			cert:      leaf,
			expiresAt: time.Now().Add(c.ttl),
		}

		if len(c.certs) > c.maxSize {
			c.evictLocked()
		}

		return leaf, nil
	}
}

// Size returns the number of cached certificates.
func (c *CertCache) Size() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.certs)
}

// evictLocked removes expired entries, then evicts oldest if still over cap.
// Must be called with c.mu held for writing.
func (c *CertCache) evictLocked() {
	now := time.Now()
	for host, entry := range c.certs {
		if now.After(entry.expiresAt) {
			delete(c.certs, host)
		}
	}
	// If still over cap, evict earliest-expiring entries.
	for len(c.certs) > c.maxSize {
		var oldestHost string
		var oldestTime time.Time
		for host, entry := range c.certs {
			if oldestHost == "" || entry.expiresAt.Before(oldestTime) {
				oldestHost = host
				oldestTime = entry.expiresAt
			}
		}
		delete(c.certs, oldestHost)
	}
}

// Matches reports whether the immutable issuer and cache settings are unchanged.
func (c *CertCache) Matches(ca *x509.Certificate, ttl time.Duration, maxSize int) bool {
	return bytes.Equal(c.ca.Raw, ca.Raw) && c.ttl == ttl && c.maxSize == maxSize
}

// CAPEM returns the public issuer certificate used to sign intercepted leaves.
func (c *CertCache) CAPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.ca.Raw})
}

// CanSignCRL reports whether the issuer permits certificate revocation lists
// and carries the subject key identifier x509.CreateRevocationList requires.
func (c *CertCache) CanSignCRL() bool {
	return c.ca.KeyUsage&x509.KeyUsageCRLSign != 0 && len(c.ca.SubjectKeyId) > 0
}

// SetCRLDistributionPoints changes leaf CDPs and invalidates previously minted leaves.
// Issuers without CRL signing usage retain the previous no-CDP behavior.
func (c *CertCache) SetCRLDistributionPoints(urls []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.CanSignCRL() {
		urls = nil
	}
	if slices.Equal(c.crlURLs, urls) {
		return
	}
	c.crlURLs = slices.Clone(urls)
	c.crlGeneration++
	clear(c.certs)
}

// GenerateCRL signs an empty X.509 CRL. This is a compatibility statement for
// short-lived interception leaves, not a per-certificate revocation service.
func GenerateCRL(ca *x509.Certificate, key crypto.PrivateKey, number *big.Int, now time.Time) ([]byte, error) {
	if ca == nil {
		return nil, errors.New("certgen: nil CA certificate")
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("certgen: CRL requires a signing key")
	}
	if number == nil || number.Sign() < 0 {
		return nil, errors.New("certgen: CRL requires a nonnegative number")
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: number, ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(24 * time.Hour),
	}, ca, signer)
	if err != nil {
		return nil, fmt.Errorf("create CRL: %w", err)
	}
	return der, nil
}

// CRL returns a signed DER CRL, refreshing one hour before its 24-hour expiry.
// The number increases on refresh and starts at the current Unix nanosecond.
func (c *CertCache) CRL() ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.crlLocked(time.Now())
}

func (c *CertCache) crlLocked(now time.Time) ([]byte, error) {
	if len(c.crlDER) > 0 && now.Before(c.crlNextUpdate.Add(-time.Hour)) {
		return slices.Clone(c.crlDER), nil
	}
	number := big.NewInt(now.UnixNano())
	if c.crlNumber != nil && number.Cmp(c.crlNumber) <= 0 {
		number.Add(c.crlNumber, big.NewInt(1))
	}
	der, err := GenerateCRL(c.ca, c.caKey, number, now)
	if err != nil {
		return nil, err
	}
	c.crlDER, c.crlNumber, c.crlNextUpdate = der, number, now.Add(24*time.Hour).Truncate(time.Second)
	return slices.Clone(der), nil
}
