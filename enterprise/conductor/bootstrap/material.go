//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package bootstrap

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/mldsa"

	"github.com/luckyPipewrench/pipelock/enterprise/conductor/auditbatcher"
	"github.com/luckyPipewrench/pipelock/enterprise/conductor/controlplane"
	"github.com/luckyPipewrench/pipelock/internal/certgen"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/contract"
	"github.com/luckyPipewrench/pipelock/internal/license"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/securefile"
	"github.com/luckyPipewrench/pipelock/internal/signing"
	"github.com/luckyPipewrench/pipelock/internal/tlsfile"
)

const (
	rosterRootKeyID       = "fleet-roster-root"
	policySigningKeyID    = "conductor-policy-bundle-signing-1"
	remoteKillKeyID       = "conductor-remote-kill-1"
	remoteKillSecondKeyID = "conductor-remote-kill-2"
	rollbackKeyID         = "conductor-rollback-1"
	rollbackSecondKeyID   = "conductor-rollback-2"

	tokenRandSize = 32

	ed25519SigPrefix     = "ed25519:"
	keyFileSchemaVersion = 1
	deploymentKeyMaxSize = 16 << 10

	licenseEmail = "fleet-bootstrap@pipelock.local"
	licenseTier  = "enterprise"
)

// generateMaterial mints a fresh dev-fleet material set and writes every
// artifact to disk with locked-down permissions. It never logs private-key
// bytes. The returned materialSet carries the in-memory artifacts the live
// proof consumes so the proof path is identical for fresh and reused material.
func generateMaterial(layout Layout, opts Options, identity controlplane.FollowerIdentity) (*materialSet, error) {
	for _, dir := range []string{
		filepath.Dir(layout.CACertPath),
		filepath.Dir(layout.ConductorServerCertPath),
		layout.ConductorStorageDir,
		filepath.Dir(layout.FollowerClientCertPath),
		filepath.Dir(layout.FollowerQueueKeyring),
		layout.FollowerBundleCacheDir,
		layout.FollowerAuditQueueDir,
		layout.FollowerRecorderDir,
		filepath.Dir(layout.TrustRosterPath),
		filepath.Dir(layout.LicenseKeyPath),
	} {
		if err := os.MkdirAll(dir, dirPerm); err != nil {
			return nil, fmt.Errorf("create %s: %w", dir, err)
		}
	}

	// 1. Local CA.
	caCert, caKey, _, err := certgen.GenerateCAWithKeyType("Pipelock Dev Fleet "+identity.FleetID, opts.Validity, opts.TLSKeyType)
	if err != nil {
		return nil, fmt.Errorf("generate CA: %w", err)
	}
	if err := certgen.SaveCAForce(layout.CACertPath, layout.CAKeyPath, caCert, caKey); err != nil {
		return nil, fmt.Errorf("write CA: %w", err)
	}

	// 2. Conductor TLS server cert (server-auth, loopback SANs).
	serverCert, err := certgen.GenerateLeafCert(caCert, caKey, certgen.LeafOptions{
		KeyType:     opts.TLSKeyType,
		CommonName:  opts.ConductorID,
		DNSNames:    []string{"localhost"},
		IPAddresses: listenIPs(opts.ListenHost),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		TTL:         opts.Validity,
	})
	if err != nil {
		return nil, fmt.Errorf("generate conductor server cert: %w", err)
	}
	if err := writeCertKeyPEM(layout.ConductorServerCertPath, layout.ConductorServerKeyPath, serverCert); err != nil {
		return nil, err
	}

	// 3. Follower mTLS client cert (client-auth, SPIFFE URI SAN identity).
	spiffeURI, err := followerSPIFFEID(opts.TrustDomain, identity)
	if err != nil {
		return nil, err
	}
	clientCert, err := certgen.GenerateLeafCert(caCert, caKey, certgen.LeafOptions{
		KeyType:     opts.TLSKeyType,
		CommonName:  identity.InstanceID,
		URIs:        []*url.URL{spiffeURI},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		TTL:         opts.Validity,
	})
	if err != nil {
		return nil, fmt.Errorf("generate follower client cert: %w", err)
	}
	if err := writeCertKeyPEM(layout.FollowerClientCertPath, layout.FollowerClientKeyPath, clientCert); err != nil {
		return nil, err
	}

	// 4. Follower audit/recorder signing key (one Ed25519 key serves both, as
	//    the follower runtime does — the schemes sign disjoint byte sets).
	auditPub, auditKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate follower audit key: %w", err)
	}
	if err := writePrivateKey(layout.FollowerAuditKeyPath, auditKey); err != nil {
		return nil, err
	}
	if err := writePublicKey(layout.FollowerAuditPubPath, auditPub); err != nil {
		return nil, err
	}
	if _, err := generateBootstrapPartner(layout.FollowerAuditMLDSAKeyPath, signing.PurposeAuditBatchSigning, opts.Force); err != nil {
		return nil, err
	}
	auditPartner, err := pqsig.LoadKeyFile(layout.FollowerAuditMLDSAKeyPath, string(signing.PurposeAuditBatchSigning))
	if err != nil {
		return nil, err
	}

	queueKeyring, err := auditbatcher.NewKeyring()
	if err != nil {
		return nil, fmt.Errorf("generate follower audit queue keyring: %w", err)
	}
	if err := queueKeyring.Save(layout.FollowerQueueKeyring); err != nil {
		return nil, fmt.Errorf("write follower audit queue keyring: %w", err)
	}

	// 5. Conductor control keys + roster-root, then a signed trust roster.
	rootFingerprint, pins, err := generateTrust(layout, opts)
	if err != nil {
		return nil, err
	}

	// 6. Dev license keypair + fleet-flagged token for the spawned fleet.
	licensePubHex, err := generateLicense(layout, opts, identity)
	if err != nil {
		return nil, err
	}

	// 7. Operator bearer tokens (publisher / auditor / admin).
	tokens, err := generateOperatorTokens(layout)
	if err != nil {
		return nil, err
	}

	// 8. Follower config — written then validated through config.Load so the
	//    emitted YAML is provably loadable before we hand it to the operator.
	if err := generateFollowerConfig(layout, opts, identity, rootFingerprint, pins[rosterRootKeyID]); err != nil {
		return nil, err
	}

	return &materialSet{
		caCert:           caCert,
		serverCert:       *serverCert,
		clientCert:       *clientCert,
		auditKey:         auditKey,
		auditPartner:     auditPartner,
		rootMLDSAPin:     pins[rosterRootKeyID],
		controlMLDSAPins: pins,
		rootFingerprint:  rootFingerprint,
		licensePubHex:    licensePubHex,
		publisherToken:   tokens.publisher,
		auditorToken:     tokens.auditor,
		adminToken:       tokens.admin,
	}, nil
}

// loadMaterial reloads a previously-generated material set for the idempotent
// reuse path. It reads exactly the files generateMaterial wrote so a re-run can
// re-prove the round-trip without minting new keys (no double-issue).
func loadMaterial(layout Layout, m manifest) (*materialSet, error) {
	ca, err := loadBootstrapTLSPair(layout.CACertPath, layout.CAKeyPath, m.TLSKeyType)
	if err != nil {
		return nil, fmt.Errorf("load CA: %w", err)
	}
	if !ca.Leaf.IsCA || ca.Leaf.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, errors.New("bootstrap CA must be a certificate-signing CA")
	}
	serverCert, err := loadBootstrapTLSPair(layout.ConductorServerCertPath, layout.ConductorServerKeyPath, m.TLSKeyType)
	if err != nil {
		return nil, fmt.Errorf("load conductor server cert: %w", err)
	}
	clientCert, err := loadBootstrapTLSPair(layout.FollowerClientCertPath, layout.FollowerClientKeyPath, m.TLSKeyType)
	if err != nil {
		return nil, fmt.Errorf("load follower client cert: %w", err)
	}
	auditKey, err := signing.LoadPrivateKeyFile(layout.FollowerAuditKeyPath)
	if err != nil {
		return nil, fmt.Errorf("load follower audit key: %w", err)
	}
	if _, err := auditbatcher.LoadKeyring(layout.FollowerQueueKeyring); err != nil {
		return nil, fmt.Errorf("load follower audit queue keyring: %w", err)
	}
	rootPub, err := signing.LoadPublicKeyFile(layout.RosterRootPubPath)
	if err != nil {
		return nil, fmt.Errorf("load roster root public key: %w", err)
	}
	rootFingerprint, err := signing.Fingerprint(rootPub)
	if err != nil {
		return nil, fmt.Errorf("compute roster root fingerprint: %w", err)
	}
	roster, err := signing.LoadRosterWithMLDSA(layout.TrustRosterPath, rootFingerprint, m.RootMLDSAPublicKey)
	if err != nil {
		return nil, fmt.Errorf("load bootstrap roster: %w", err)
	}
	pins := make(map[string]string, len(roster.Body.Keys))
	for _, key := range roster.Body.Keys {
		pins[key.KeyID] = key.MLDSAPublicKeyHex
	}
	var auditPartner *pqsig.PrivateKey
	if m.RootMLDSAPublicKey != "" {
		expectedAuditPartner, err := pqsig.ParsePublicKey(m.AuditMLDSAPublicKey)
		if err != nil {
			return nil, fmt.Errorf("parse bootstrap manifest audit ML-DSA pin: %w", err)
		}
		auditPartner, err = pqsig.LoadKeyFile(layout.FollowerAuditMLDSAKeyPath, string(signing.PurposeAuditBatchSigning))
		if err != nil {
			return nil, fmt.Errorf("load bootstrap audit ML-DSA partner: %w", err)
		}
		if !auditPartner.PublicKey().Equal(expectedAuditPartner) {
			return nil, fmt.Errorf("bootstrap audit ML-DSA partner does not match the manifest pin")
		}
	}

	licensePub, err := signing.LoadPublicKeyFile(layout.LicensePubPath)
	if err != nil {
		return nil, fmt.Errorf("load license public key: %w", err)
	}
	publisher, err := readToken(layout.PublisherTokenPath)
	if err != nil {
		return nil, err
	}
	auditor, err := readToken(layout.AuditorTokenPath)
	if err != nil {
		return nil, err
	}
	admin, err := readToken(layout.AdminTokenPath)
	if err != nil {
		return nil, err
	}
	return &materialSet{
		caCert:           ca.Leaf,
		serverCert:       serverCert,
		clientCert:       clientCert,
		auditKey:         auditKey,
		auditPartner:     auditPartner,
		rootMLDSAPin:     m.RootMLDSAPublicKey,
		controlMLDSAPins: pins,
		rootFingerprint:  rootFingerprint,
		licensePubHex:    hex.EncodeToString(licensePub),
		publisherToken:   publisher,
		auditorToken:     auditor,
		adminToken:       admin,
	}, nil
}

// generateTrust mints the roster root and each control key pair, then signs
// the trust roster that the follower pins.
func generateTrust(layout Layout, opts Options) (string, map[string]string, error) {
	body := contract.KeyRoster{
		SchemaVersion:  1,
		RosterSignedBy: rosterRootKeyID,
		DataClassRoot:  string(contract.DataClassInternal),
	}
	pins := make(map[string]string)
	var rootPub ed25519.PublicKey
	var rootKey ed25519.PrivateKey
	defer func() { zeroPrivateKey(rootKey) }()
	createdAt := opts.Now().UTC().Format(time.RFC3339)
	for _, spec := range []struct {
		id      string
		purpose signing.KeyPurpose
		keyPath string
		pubPath string
	}{
		{rosterRootKeyID, signing.PurposeRosterRoot, layout.RosterRootKeyPath, layout.RosterRootPubPath},
		{policySigningKeyID, signing.PurposePolicyBundleSigning, layout.PolicySigningKeyPath, ""},
		{remoteKillKeyID, signing.PurposeRemoteKillSigning, layout.RemoteKillKeyPath, layout.RemoteKillPubPath},
		{remoteKillSecondKeyID, signing.PurposeRemoteKillSigning, layout.RemoteKillSecondKeyPath, layout.RemoteKillSecondPubPath},
		{rollbackKeyID, signing.PurposePolicyBundleRollback, layout.RollbackKeyPath, layout.RollbackPubPath},
		{rollbackSecondKeyID, signing.PurposePolicyBundleRollback, layout.RollbackSecondKeyPath, layout.RollbackSecondPubPath},
	} {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return "", nil, fmt.Errorf("generate bootstrap key %q: %w", spec.id, err)
		}
		writeErr := writeDeploymentKeyFile(spec.keyPath, spec.purpose, spec.id, pub, priv, createdAt)
		status, principal := contract.KeyStatusActive, "conductor"
		if spec.purpose == signing.PurposeRosterRoot {
			rootPub, rootKey = pub, priv
			status, principal = contract.KeyStatusRoot, "root"
		} else {
			zeroPrivateKey(priv)
		}
		if writeErr != nil {
			return "", nil, writeErr
		}
		if spec.pubPath != "" {
			if err := writePublicKey(spec.pubPath, pub); err != nil {
				return "", nil, err
			}
		}
		partner, err := generateBootstrapPartner(partnerPath(spec.keyPath), spec.purpose, opts.Force)
		if err != nil {
			return "", nil, err
		}
		pins[spec.id] = partner
		body.Keys = append(body.Keys, contract.KeyInfo{
			KeyID: spec.id, KeyPurpose: string(spec.purpose), PublicKeyHex: hex.EncodeToString(pub),
			MLDSAPublicKeyHex: partner, ValidFrom: createdAt, Status: status, Principal: principal,
		})
	}

	if err := body.Validate(); err != nil {
		return "", nil, fmt.Errorf("roster body validation: %w", err)
	}
	preimage, err := body.SignablePreimage()
	if err != nil {
		return "", nil, fmt.Errorf("roster signable preimage: %w", err)
	}
	envelope := contract.RosterEnvelope{
		Body:      body,
		Signature: ed25519SigPrefix + hex.EncodeToString(ed25519.Sign(rootKey, preimage)),
	}
	rootPartner, err := pqsig.LoadKeyFile(partnerPath(layout.RosterRootKeyPath), string(signing.PurposeRosterRoot))
	if err != nil {
		return "", nil, err
	}
	envelope.MLDSASignature, err = signing.DomainKeyRoster.Sign(rootPartner, preimage)
	if err != nil {
		return "", nil, err
	}

	data, err := json.MarshalIndent(envelope, "", "  ")
	if err != nil {
		return "", nil, fmt.Errorf("marshal roster: %w", err)
	}
	data = append(data, '\n')
	if err := writeFile(layout.TrustRosterPath, data); err != nil {
		return "", nil, err
	}
	fp, err := signing.Fingerprint(rootPub)
	if err != nil {
		return "", nil, fmt.Errorf("compute roster root fingerprint: %w", err)
	}
	return fp, pins, nil
}

func partnerPath(classicalKeyPath string) string {
	return strings.TrimSuffix(classicalKeyPath, ".key") + ".mldsa.json"
}

func generateBootstrapPartner(path string, purpose signing.KeyPurpose, replace bool) (string, error) {
	if !replace {
		return pqsig.GenerateKeyFile(path, string(purpose))
	}
	dir, err := os.MkdirTemp(filepath.Dir(path), ".partner-")
	if err != nil {
		return "", fmt.Errorf("stage replacement bootstrap partner: %w", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	staged := filepath.Join(dir, filepath.Base(path))
	pin, err := pqsig.GenerateKeyFile(staged, string(purpose))
	if err != nil {
		return "", err
	}
	if err := os.Rename(staged, path); err != nil {
		return "", fmt.Errorf("install replacement bootstrap partner: %w", err)
	}
	return pin, nil
}

// generateLicense mints a dev license keypair and a fleet-flagged token for the
// spawned fleet, then verifies the token carries the fleet feature against its
// own public key — a fail-closed self-check that the issued token is valid.
func generateLicense(layout Layout, opts Options, identity controlplane.FollowerIdentity) (string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", fmt.Errorf("generate license key: %w", err)
	}
	if err := writePrivateKey(layout.LicenseKeyPath, priv); err != nil {
		return "", err
	}
	if err := writePublicKey(layout.LicensePubPath, pub); err != nil {
		return "", err
	}
	now := opts.Now().UTC()
	lic := license.License{
		ID:        "lic_devfleet_" + identity.FleetID,
		Email:     licenseEmail,
		Org:       identity.OrgID,
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(opts.Validity).Unix(),
		Features:  []string{license.FeatureFleet},
		Tier:      licenseTier,
	}
	token, err := license.Issue(lic, priv)
	if err != nil {
		return "", fmt.Errorf("issue fleet license: %w", err)
	}
	// Self-check against the freshly generated public key directly (not
	// VerifyFleet, which prefers a build-embedded production key and would
	// reject this dev token on an official binary). Proves the issued token
	// is signature-valid and carries the fleet entitlement before we write it.
	// Self-check only; NOT a consumer trust path — require-intermediate is N/A
	// here (we verify the token against the keypair that just minted it), so this
	// deliberately uses the legacy entry point rather than VerifyTokenWithOptions.
	verified, err := license.VerifyTokenWithOptionalIntermediate(token, nil, pub, nil, now)
	if err != nil {
		return "", fmt.Errorf("generated fleet license failed self-verification: %w", err)
	}
	if !verified.HasFeature(license.FeatureFleet) {
		return "", errors.New("generated fleet license is missing the fleet feature")
	}
	if err := writeFile(layout.LicenseTokenPath, []byte(token+"\n")); err != nil {
		return "", err
	}
	return hex.EncodeToString(pub), nil
}

type operatorTokens struct {
	publisher string
	auditor   string
	admin     string
}

func generateOperatorTokens(layout Layout) (operatorTokens, error) {
	publisher, err := randomToken()
	if err != nil {
		return operatorTokens{}, err
	}
	auditor, err := randomToken()
	if err != nil {
		return operatorTokens{}, err
	}
	admin, err := randomToken()
	if err != nil {
		return operatorTokens{}, err
	}
	for path, tok := range map[string]string{
		layout.PublisherTokenPath: publisher,
		layout.AuditorTokenPath:   auditor,
		layout.AdminTokenPath:     admin,
	} {
		if err := writeFile(path, []byte(tok+"\n")); err != nil {
			return operatorTokens{}, err
		}
	}
	return operatorTokens{publisher: publisher, auditor: auditor, admin: admin}, nil
}

// generateFollowerConfig writes the follower YAML and proves it loadable by
// running it through config.Load. A config that does not validate is a
// fail-closed bootstrap error, not a file the operator discovers is broken.
func generateFollowerConfig(layout Layout, opts Options, identity controlplane.FollowerIdentity, rootFingerprint, mldsaRootPin string) error {
	yamlBody := followerConfigYAML(layout, opts, identity, rootFingerprint, mldsaRootPin)
	if err := writeFile(layout.FollowerConfigPath, []byte(yamlBody)); err != nil {
		return err
	}
	if _, err := config.Load(layout.FollowerConfigPath); err != nil {
		return fmt.Errorf("generated follower config failed validation: %w", err)
	}
	return nil
}

// --- low-level material I/O ---------------------------------------------

func loadBootstrapTLSPair(certPath, keyPath string, want certgen.KeyType) (tls.Certificate, error) {
	pair, err := tlsfile.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return tls.Certificate{}, err
	}
	// Go 1.26 can leave Leaf unset with GODEBUG=x509keypairleaf=0.
	if pair.Leaf == nil {
		pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return tls.Certificate{}, err
		}
	}
	if bootstrapTLSKeyType(pair.Leaf) != want {
		return tls.Certificate{}, fmt.Errorf("certificate key type does not match bootstrap TLS key type %q", want)
	}
	return pair, nil
}

func bootstrapTLSKeyType(cert *x509.Certificate) certgen.KeyType {
	switch key := cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if key.Curve == elliptic.P256() {
			return certgen.ECDSAP256
		}
	case *mldsa.PublicKey:
		if key.Parameters() == mldsa.MLDSA87() {
			return certgen.MLDSA87
		}
	}
	return ""
}

// checkPartialTLSKeyType preserves --force recovery from incomplete writes
// while preventing a change of algorithm if the existing CA can be read.
func checkPartialTLSKeyType(layout Layout, want certgen.KeyType) error {
	data, err := securefile.Read(layout.CACertPath, securefile.Options{MaxBytes: manifestMaxBytes, OwnedState: true})
	if err != nil {
		return nil
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	got := bootstrapTLSKeyType(cert)
	if got != "" && got != want {
		return tlsKeyTypeMismatch(got, want)
	}
	if cert.PublicKey == nil {
		return errors.New("existing bootstrap CA uses an unsupported TLS key type on this build; choose a new --dir")
	}
	return nil
}

func tlsKeyTypeMismatch(got, want certgen.KeyType) error {
	return fmt.Errorf("existing bootstrap TLS key type %q differs from --tls-key-type %q; choose a new --dir", got, want)
}

func writeCertKeyPEM(certPath, keyPath string, cert *tls.Certificate) error {
	certPEM, keyPEM, err := certgen.EncodeLeaf(cert)
	if err != nil {
		return err
	}
	defer clear(keyPEM)
	if err := writeFile(certPath, certPEM); err != nil {
		return err
	}
	return writeFile(keyPath, keyPEM)
}

func writePrivateKey(path string, key ed25519.PrivateKey) error {
	return writeFile(path, []byte(signing.EncodePrivateKey(key)))
}

type deploymentKeyFile struct {
	SchemaVersion int    `json:"schema_version"`
	Purpose       string `json:"purpose"`
	KeyID         string `json:"key_id"`
	Public        string `json:"public"`
	Private       string `json:"private"`
	CreatedAt     string `json:"created_at"`
}

func writeDeploymentKeyFile(path string, purpose signing.KeyPurpose, keyID string, pub ed25519.PublicKey, priv ed25519.PrivateKey, createdAt string) error {
	if err := purpose.Validate(); err != nil {
		return err
	}
	if strings.TrimSpace(keyID) == "" {
		return errors.New("deployment key id is empty")
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("deployment key %s public key length got %d, want %d", keyID, len(pub), ed25519.PublicKeySize)
	}
	if err := signing.ValidatePrivateKeyConsistency(priv); err != nil {
		return fmt.Errorf("deployment key %s: %w", keyID, err)
	}
	derived, ok := priv.Public().(ed25519.PublicKey)
	if !ok || !strings.EqualFold(hex.EncodeToString(derived), hex.EncodeToString(pub)) {
		return fmt.Errorf("deployment key %s private key does not match public key", keyID)
	}
	data, err := json.MarshalIndent(deploymentKeyFile{
		SchemaVersion: keyFileSchemaVersion,
		Purpose:       string(purpose),
		KeyID:         keyID,
		Public:        hex.EncodeToString(pub),
		Private:       hex.EncodeToString(priv),
		CreatedAt:     createdAt,
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal deployment key %s: %w", keyID, err)
	}
	data = append(data, '\n')
	return writeFile(path, data)
}

func loadDeploymentSigningKey(path, expectedKeyID string) (ed25519.PrivateKey, error) {
	file, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("read deployment key %s: %w", path, err)
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, deploymentKeyMaxSize+1))
	if err != nil {
		return nil, fmt.Errorf("read deployment key %s: %w", path, err)
	}
	if len(data) > deploymentKeyMaxSize {
		return nil, fmt.Errorf("deployment key %s exceeds %d bytes", path, deploymentKeyMaxSize)
	}
	var keyFile deploymentKeyFile
	if err := contract.DecodeStrictJSON(data, &keyFile); err != nil {
		return nil, fmt.Errorf("decode deployment key %s: %w", path, err)
	}
	if keyFile.SchemaVersion != keyFileSchemaVersion {
		return nil, fmt.Errorf("deployment key %s schema %d, want %d", path, keyFile.SchemaVersion, keyFileSchemaVersion)
	}
	if keyFile.KeyID != expectedKeyID {
		return nil, fmt.Errorf("deployment key %s id %q, want %q", path, keyFile.KeyID, expectedKeyID)
	}
	if signing.KeyPurpose(keyFile.Purpose) != signing.PurposeRemoteKillSigning {
		return nil, fmt.Errorf("deployment key %s purpose %q, want %q", path, keyFile.Purpose, signing.PurposeRemoteKillSigning)
	}
	pub, err := hex.DecodeString(keyFile.Public)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("deployment key %s has malformed public key", path)
	}
	private, err := hex.DecodeString(keyFile.Private)
	if err != nil || len(private) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("deployment key %s has malformed private key", path)
	}
	key := ed25519.PrivateKey(private)
	if err := signing.ValidatePrivateKeyConsistency(key); err != nil {
		zeroPrivateKey(key)
		return nil, fmt.Errorf("deployment key %s: %w", path, err)
	}
	derived, ok := key.Public().(ed25519.PublicKey)
	if !ok || !strings.EqualFold(hex.EncodeToString(derived), hex.EncodeToString(pub)) {
		zeroPrivateKey(key)
		return nil, fmt.Errorf("deployment key %s private key does not match public key", path)
	}
	return key, nil
}

func zeroPrivateKey(key ed25519.PrivateKey) {
	for i := range key {
		key[i] = 0
	}
}

func writePublicKey(path string, key ed25519.PublicKey) error {
	return writeFile(path, []byte(signing.EncodePublicKey(key)))
}

func readToken(path string) (string, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return "", fmt.Errorf("read token %s: %w", path, err)
	}
	tok := strings.TrimSpace(string(data))
	if tok == "" {
		return "", fmt.Errorf("token %s is empty", path)
	}
	return tok, nil
}

func randomToken() (string, error) {
	buf := make([]byte, tokenRandSize)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate operator token: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

func listenIPs(host string) []net.IP {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}
	}
	return nil
}
