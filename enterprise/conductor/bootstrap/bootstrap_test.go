//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package bootstrap

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"go/build"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/enterprise/conductor/auditbatcher"
	"github.com/luckyPipewrench/pipelock/internal/certgen"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

func assertDeploymentKeyFile(t *testing.T, path string, purpose signing.KeyPurpose, keyID string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatalf("read deployment key %s: %v", path, err)
	}
	var kf deploymentKeyFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&kf); err != nil {
		t.Fatalf("decode deployment key %s: %v", path, err)
	}
	if err := dec.Decode(&struct{}{}); err == nil {
		t.Fatalf("decode deployment key %s: trailing JSON after key object", path)
	}
	if kf.SchemaVersion != keyFileSchemaVersion {
		t.Fatalf("%s schema_version = %d, want %d", path, kf.SchemaVersion, keyFileSchemaVersion)
	}
	if kf.Purpose != string(purpose) {
		t.Fatalf("%s purpose = %q, want %q", path, kf.Purpose, purpose)
	}
	if kf.KeyID != keyID {
		t.Fatalf("%s key_id = %q, want %q", path, kf.KeyID, keyID)
	}
	pub, err := hex.DecodeString(kf.Public)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		t.Fatalf("%s malformed public key", path)
	}
	priv, err := hex.DecodeString(kf.Private)
	if err != nil || len(priv) != ed25519.PrivateKeySize {
		t.Fatalf("%s malformed private key", path)
	}
	privateKey := ed25519.PrivateKey(priv)
	if err := signing.ValidatePrivateKeyConsistency(privateKey); err != nil {
		t.Fatalf("%s private key consistency: %v", path, err)
	}
	derived, ok := privateKey.Public().(ed25519.PublicKey)
	if !ok || !bytes.Equal(derived, pub) {
		t.Fatalf("%s private key does not match public key", path)
	}
	if kf.CreatedAt == "" {
		t.Fatalf("%s created_at is empty", path)
	}
}

func TestLoadDeploymentSigningKeyRejectsHostileMaterial(t *testing.T) {
	t.Parallel()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	valid := deploymentKeyFile{
		SchemaVersion: keyFileSchemaVersion,
		Purpose:       string(signing.PurposeRemoteKillSigning),
		KeyID:         remoteKillKeyID,
		Public:        hex.EncodeToString(pub),
		Private:       hex.EncodeToString(priv),
		CreatedAt:     time.Now().UTC().Format(time.RFC3339),
	}
	write := func(t *testing.T, value any) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "key.json")
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	path := write(t, valid)
	loaded, err := loadDeploymentSigningKey(path, remoteKillKeyID)
	if err != nil {
		t.Fatalf("load valid deployment key: %v", err)
	}
	if !bytes.Equal(loaded, priv) {
		t.Fatal("loaded private key differs from generated key")
	}
	zeroPrivateKey(loaded)
	if !bytes.Equal(loaded, make([]byte, ed25519.PrivateKeySize)) {
		t.Fatal("zeroPrivateKey left private-key bytes behind")
	}

	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		mutate func(*deploymentKeyFile)
		want   string
	}{
		{name: "wrong schema", mutate: func(k *deploymentKeyFile) { k.SchemaVersion++ }, want: "schema"},
		{name: "wrong id", mutate: func(k *deploymentKeyFile) { k.KeyID = remoteKillSecondKeyID }, want: "want"},
		{name: "wrong purpose", mutate: func(k *deploymentKeyFile) { k.Purpose = string(signing.PurposePolicyBundleSigning) }, want: "purpose"},
		{name: "malformed public", mutate: func(k *deploymentKeyFile) { k.Public = "zz" }, want: "malformed public"},
		{name: "malformed private", mutate: func(k *deploymentKeyFile) { k.Private = "zz" }, want: "malformed private"},
		{name: "inconsistent private", mutate: func(k *deploymentKeyFile) { k.Private = strings.Repeat("00", ed25519.PrivateKeySize) }, want: "inconsistent"},
		{name: "mismatched halves", mutate: func(k *deploymentKeyFile) { k.Private = hex.EncodeToString(otherPriv) }, want: "does not match"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			keyFile := valid
			tc.mutate(&keyFile)
			_, err := loadDeploymentSigningKey(write(t, keyFile), remoteKillKeyID)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("loadDeploymentSigningKey() error = %v, want text %q", err, tc.want)
			}
		})
	}

	missing := filepath.Join(t.TempDir(), "missing.json")
	if _, err := loadDeploymentSigningKey(missing, remoteKillKeyID); err == nil || !strings.Contains(err.Error(), "read deployment key") {
		t.Fatalf("missing key error = %v", err)
	}
	unreadable := t.TempDir()
	if _, err := loadDeploymentSigningKey(unreadable, remoteKillKeyID); err == nil || !strings.Contains(err.Error(), "read deployment key") {
		t.Fatalf("unreadable key error = %v", err)
	}
	oversized := filepath.Join(t.TempDir(), "oversized.json")
	if err := os.WriteFile(oversized, bytes.Repeat([]byte(" "), deploymentKeyMaxSize+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadDeploymentSigningKey(oversized, remoteKillKeyID); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized key error = %v", err)
	}
	malformed := filepath.Join(t.TempDir(), "malformed.json")
	if err := os.WriteFile(malformed, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadDeploymentSigningKey(malformed, remoteKillKeyID); err == nil || !strings.Contains(err.Error(), "decode") {
		t.Fatalf("malformed key error = %v", err)
	}
}

func TestLoadManifestRejectsDuplicateAndOversizedJSON(t *testing.T) {
	for _, tt := range []struct {
		name string
		body []byte
		want string
	}{
		{name: "duplicate", body: []byte(`{"schema":2,"schema":1}`), want: "duplicate object key"},
		// A run of "x" is not JSON, so the decoder rejects it with or without the
		// size ceiling and the case proves nothing. Pad valid JSON with
		// insignificant whitespace so exceeding manifestMaxBytes is the only
		// reason this can fail, and match the message so a decode error cannot
		// masquerade as a size rejection.
		{
			name: "oversized valid prefix",
			body: append([]byte(`{"schema":2}`), bytes.Repeat([]byte(" "), manifestMaxBytes)...),
			want: "exceeds",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), manifestFile)
			if err := os.WriteFile(path, tt.body, 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := loadManifest(path)
			if err == nil {
				t.Fatal("loadManifest accepted hostile manifest")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("loadManifest error = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestLoadManifestAcceptsOwnedGroupWritableManifest(t *testing.T) {
	path := filepath.Join(t.TempDir(), manifestFile)
	data, err := json.Marshal(manifest{
		Schema:          manifestSchema,
		TrustDomain:     defaultTrustDomain,
		OrgID:           defaultOrgID,
		FleetID:         defaultFleetID,
		InstanceID:      defaultInstanceID,
		Environment:     defaultEnvironment,
		ConductorID:     defaultConductorID,
		ConductorURL:    "https://conductor.example",
		RootFingerprint: "root-fingerprint",
	})
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	groupWritableMode := os.FileMode(0o660)
	if err := os.Chmod(path, groupWritableMode); err != nil {
		t.Fatalf("Chmod() error = %v", err)
	}

	if _, err := loadManifest(path); err != nil {
		t.Fatalf("loadManifest(owned group-writable manifest) error = %v", err)
	}
}

// privateFleetDir returns an absolute fleet directory whose ancestors are not
// world-writable. The conductor config validator rejects world-writable
// parents, and the shared /tmp (mode 1777) trips that check, so fleet material
// in tests lives in a dot-prefixed dir under the package directory (the same
// convention internal/config and internal/cli/runtime conductor tests use).
func privateFleetDir(t *testing.T) string {
	t.Helper()
	base, err := os.MkdirTemp(".", ".bootstrap-test-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	abs, err := filepath.Abs(filepath.Join(base, "fleet"))
	if err != nil {
		t.Fatalf("Abs: %v", err)
	}
	return abs
}

// TestRun_StandsUpVerifyingFleet is the done-state proof: from a clean
// directory, Run mints the material, stands up one Conductor and one follower
// in-process, ingests a follower-signed audit batch over mTLS, queries it back,
// and verifies it offline with the existing verifier.
func TestRun_StandsUpVerifyingFleet(t *testing.T) {
	dir := privateFleetDir(t)
	var out bytes.Buffer
	res, err := Run(context.Background(), Options{Dir: dir, Out: &out})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Reused {
		t.Fatal("fresh bootstrap reported reused material")
	}
	if res.Proof == nil {
		t.Fatal("Run produced no proof")
	}
	p := res.Proof
	if p.IngestStatus != 202 {
		t.Fatalf("ingest status = %d, want 202", p.IngestStatus)
	}
	if !p.QueriedBack {
		t.Fatal("proof did not query the batch back through the auditor API")
	}
	if !p.OfflineVerified {
		t.Fatal("proof did not verify the audit batch offline")
	}
	if p.BatchID == "" || p.EnvelopeHash == "" {
		t.Fatalf("proof missing batch identifiers: %+v", p)
	}
	if p.EventCount == 0 || p.SeqEnd < p.SeqStart {
		t.Fatalf("proof has implausible sequence/count: %+v", p)
	}
	if res.RootFingerprint == "" || !strings.HasPrefix(res.RootFingerprint, "sha256:") {
		t.Fatalf("root fingerprint = %q, want sha256: prefix", res.RootFingerprint)
	}
	if len(res.LicensePubHex) != 64 {
		t.Fatalf("license pub hex len = %d, want 64", len(res.LicensePubHex))
	}

	// Every material file exists with locked-down permissions.
	wantFiles := []string{
		res.Layout.CACertPath, res.Layout.CAKeyPath,
		res.Layout.ConductorServerCertPath, res.Layout.ConductorServerKeyPath,
		res.Layout.FollowerClientCertPath, res.Layout.FollowerClientKeyPath,
		res.Layout.FollowerAuditKeyPath, res.Layout.FollowerAuditMLDSAKeyPath, res.Layout.FollowerConfigPath,
		partnerPath(res.Layout.RosterRootKeyPath), partnerPath(res.Layout.RemoteKillKeyPath), partnerPath(res.Layout.RemoteKillSecondKeyPath),
		res.Layout.TrustRosterPath, res.Layout.PolicySigningKeyPath, res.Layout.LicenseTokenPath,
		res.Layout.RemoteKillKeyPath, res.Layout.RemoteKillSecondKeyPath,
		res.Layout.PublisherTokenPath, res.Layout.AuditorTokenPath, res.Layout.AdminTokenPath,
		res.Layout.AuditBatchPath, res.Layout.ManifestPath,
	}
	for _, f := range wantFiles {
		info, statErr := os.Stat(f)
		if statErr != nil {
			t.Fatalf("expected material file %s: %v", f, statErr)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("file %s has perm %04o, want 0600", f, perm)
		}
	}
	assertDeploymentKeyFile(t, res.Layout.RosterRootKeyPath, signing.PurposeRosterRoot, rosterRootKeyID)
	assertDeploymentKeyFile(t, res.Layout.PolicySigningKeyPath, signing.PurposePolicyBundleSigning, policySigningKeyID)
	assertDeploymentKeyFile(t, res.Layout.RemoteKillKeyPath, signing.PurposeRemoteKillSigning, remoteKillKeyID)
	assertDeploymentKeyFile(t, res.Layout.RemoteKillSecondKeyPath, signing.PurposeRemoteKillSigning, remoteKillSecondKeyID)
	assertDeploymentKeyFile(t, res.Layout.RollbackKeyPath, signing.PurposePolicyBundleRollback, rollbackKeyID)
	roster, err := signing.LoadRosterWithMLDSA(res.Layout.TrustRosterPath, res.RootFingerprint, res.rootMLDSAPin)
	if err != nil {
		t.Fatalf("load bootstrap trust roster: %v", err)
	}
	firstKillKey, err := roster.ResolveKey(remoteKillKeyID, time.Now().UTC())
	if err != nil {
		t.Fatalf("resolve first remote-kill key: %v", err)
	}
	secondKillKey, err := roster.ResolveKey(remoteKillSecondKeyID, time.Now().UTC())
	if err != nil {
		t.Fatalf("resolve second remote-kill key: %v", err)
	}
	if firstKillKey.PublicKeyHex == secondKillKey.PublicKeyHex || firstKillKey.MLDSAPublicKeyHex == "" || firstKillKey.MLDSAPublicKeyHex == secondKillKey.MLDSAPublicKeyHex {
		t.Fatal("bootstrap trust roster maps both remote-kill ids to one public key")
	}

	batchData, err := os.ReadFile(res.Layout.AuditBatchPath)
	if err != nil {
		t.Fatal(err)
	}
	var batch auditbatcher.Batch
	if err := json.Unmarshal(batchData, &batch); err != nil {
		t.Fatal(err)
	}
	if len(batch.Envelope.Signatures) != 2 || batch.Envelope.Signatures[1].Algorithm != pqsig.Algorithm {
		t.Fatal("bootstrap proof did not persist a dual-signed audit batch")
	}

	// Quickstart output makes the honest claim and never prints a token value.
	q := out.String()
	for _, want := range []string{
		"verifying fleet stood up", "DEPLOYMENT-ENFORCED", "pipelock conductor serve", "pipelock run -c",
		"--publisher-org 'org-local'", "--auditor-org 'org-local'", "--admin-org 'org-local'",
		"conductor-remote-kill-1", "conductor-remote-kill-2", "pipelock conductor kill", "pipelock conductor resume",
		"--mldsa-signing-key", ",mldsa=",
		"--signing-key '" + res.Layout.RemoteKillKeyPath + "'", "--signing-key '" + res.Layout.RemoteKillSecondKeyPath + "'",
	} {
		if !strings.Contains(q, want) {
			t.Errorf("quickstart output missing %q", want)
		}
	}
}

// TestRun_IdempotentReuse proves a second run reuses existing material rather
// than double-issuing keys, and still re-proves the round-trip.
func TestRun_IdempotentReuse(t *testing.T) {
	dir := privateFleetDir(t)
	first, err := Run(context.Background(), Options{Dir: dir})
	if err != nil {
		t.Fatalf("first Run: %v", err)
	}
	caBefore, err := os.ReadFile(first.Layout.CACertPath)
	if err != nil {
		t.Fatal(err)
	}

	second, err := Run(context.Background(), Options{Dir: dir})
	if err != nil {
		t.Fatalf("second Run: %v", err)
	}
	if !second.Reused {
		t.Fatal("second Run did not reuse existing material")
	}
	if second.Proof == nil || !second.Proof.OfflineVerified {
		t.Fatal("reused run failed to re-prove the round-trip")
	}
	caAfter, err := os.ReadFile(first.Layout.CACertPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(caBefore, caAfter) {
		t.Fatal("idempotent re-run re-issued the CA (double-issue)")
	}
}

// TestRun_SkipProofGeneratesMaterialOnly covers the material-only path.
func TestRun_SkipProofGeneratesMaterialOnly(t *testing.T) {
	dir := privateFleetDir(t)
	res, err := Run(context.Background(), Options{Dir: dir, SkipProof: true})
	if err != nil {
		t.Fatalf("Run(SkipProof): %v", err)
	}
	if res.Proof != nil {
		t.Fatal("SkipProof should produce no proof")
	}
	if _, statErr := os.Stat(res.Layout.AuditBatchPath); statErr == nil {
		t.Fatal("SkipProof should not write an audit batch")
	}
	if _, statErr := os.Stat(res.Layout.ManifestPath); statErr != nil {
		t.Fatalf("SkipProof should still write the manifest: %v", statErr)
	}
}

func TestRunTLSKeyType(t *testing.T) {
	for _, tc := range []struct {
		name, other certgen.KeyType
	}{
		{certgen.ECDSAP256, certgen.MLDSA87},
		{certgen.MLDSA87, certgen.ECDSAP256},
	} {
		t.Run(string(tc.name), func(t *testing.T) {
			if !slices.Contains(build.Default.ReleaseTags, "go1.27") && tc.name == certgen.MLDSA87 {
				t.Skip("native ML-DSA TLS requires Go 1.27")
			}
			opts := Options{Dir: privateFleetDir(t), TLSKeyType: tc.name}
			first, err := Run(t.Context(), opts)
			if err != nil {
				t.Fatal(err)
			}
			m, err := loadManifest(first.Layout.ManifestPath)
			wantManifestType := tc.name
			if tc.name == certgen.ECDSAP256 {
				wantManifestType = "" // Keep the legacy ECDSA manifest format.
			}
			if err != nil || m.TLSKeyType != wantManifestType {
				t.Fatalf("manifest TLS key type = %q, error %v; want %q", m.TLSKeyType, err, wantManifestType)
			}
			reused, err := Run(t.Context(), opts)
			if err != nil || !reused.Reused || !reused.Proof.OfflineVerified {
				t.Fatalf("reuse did not complete its proof: %v", err)
			}
			caBefore, err := os.ReadFile(first.Layout.CACertPath)
			if err != nil {
				t.Fatal(err)
			}
			if certgen.CheckKeyType(tc.other) == nil {
				for _, force := range []bool{false, true} {
					wrong := Options{Dir: opts.Dir, TLSKeyType: tc.other, Force: force, SkipProof: true}
					if _, err := Run(t.Context(), wrong); err == nil || !strings.Contains(err.Error(), "differs from --tls-key-type") {
						t.Fatalf("changing TLS type with force=%t: %v", force, err)
					}
				}
			}
			caAfter, err := os.ReadFile(first.Layout.CACertPath)
			if err != nil || !bytes.Equal(caBefore, caAfter) {
				t.Fatalf("refused invocation changed CA: %v", err)
			}

			opts.Force = true
			forced, err := Run(t.Context(), opts)
			if err != nil || forced.Reused || !forced.Proof.OfflineVerified {
				t.Fatalf("forced bootstrap did not complete its proof: %v", err)
			}
			caAfter, err = os.ReadFile(forced.Layout.CACertPath)
			if err != nil || bytes.Equal(caBefore, caAfter) {
				t.Fatalf("force did not regenerate CA: %v", err)
			}
			if certgen.CheckKeyType(tc.other) == nil {
				if err := os.Remove(forced.Layout.ManifestPath); err != nil {
					t.Fatal(err)
				}
				wrong := Options{Dir: opts.Dir, TLSKeyType: tc.other, Force: true, SkipProof: true}
				if _, err := Run(t.Context(), wrong); err == nil || !strings.Contains(err.Error(), "differs from --tls-key-type") {
					t.Fatalf("changing TLS type in partial directory: %v", err)
				}
			}
		})
	}
}

func TestRunTLSKeyTypeRefusesUnsupported(t *testing.T) {
	for _, tc := range []struct {
		keyType certgen.KeyType
		want    string
	}{
		{"unknown", "unsupported certificate key type"},
		{certgen.MLDSA87, certgen.ErrMLDSATLSUnsupported.Error()},
	} {
		t.Run(string(tc.keyType), func(t *testing.T) {
			if slices.Contains(build.Default.ReleaseTags, "go1.27") && tc.keyType == certgen.MLDSA87 {
				t.Skip("native ML-DSA TLS is available")
			}
			dir := privateFleetDir(t)
			_, err := Run(t.Context(), Options{Dir: dir, TLSKeyType: tc.keyType, Force: true, SkipProof: true})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("bootstrap error = %v, want %q", err, tc.want)
			}
			if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("bootstrap wrote to its output directory: %v", err)
			}
		})
	}
}

func TestRunTLSKeyTypeRefusesMixedMaterial(t *testing.T) {
	if !slices.Contains(build.Default.ReleaseTags, "go1.27") {
		t.Skip("native ML-DSA TLS requires Go 1.27")
	}
	opts := Options{Dir: privateFleetDir(t), TLSKeyType: certgen.MLDSA87, SkipProof: true}
	res, err := Run(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := loadBootstrapTLSPair(res.Layout.CACertPath, res.Layout.CAKeyPath, opts.TLSKeyType)
	if err != nil {
		t.Fatal(err)
	}
	classicalLeaf, err := certgen.GenerateLeafCert(ca.Leaf, ca.PrivateKey, certgen.LeafOptions{
		KeyType: certgen.ECDSAP256, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, TTL: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := writeCertKeyPEM(res.Layout.ConductorServerCertPath, res.Layout.ConductorServerKeyPath, classicalLeaf); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(t.Context(), opts); err == nil || !strings.Contains(err.Error(), "load conductor server cert: certificate key type does not match") {
		t.Fatalf("reuse of mixed material: %v", err)
	}
	// The classical leaf is otherwise valid for this server and CA.
	pool := x509.NewCertPool()
	pool.AddCert(ca.Leaf)
	leaf, err := x509.ParseCertificate(classicalLeaf.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
}

func TestBootstrapPinComparisonAcceptsUppercaseHex(t *testing.T) {
	dir := privateFleetDir(t)
	opts := Options{Dir: dir, SkipProof: true}
	res, err := Run(t.Context(), opts)
	if err != nil {
		t.Fatalf("initial Run: %v", err)
	}

	m, err := loadManifest(res.Layout.ManifestPath)
	if err != nil {
		t.Fatalf("loadManifest: %v", err)
	}
	prefix, hexPart, ok := strings.Cut(m.RootFingerprint, ":")
	if !ok {
		t.Fatalf("unexpected root_fingerprint %q", m.RootFingerprint)
	}
	m.RootFingerprint = prefix + ":" + strings.ToUpper(hexPart)
	m.RootMLDSAPublicKey = strings.ToUpper(m.RootMLDSAPublicKey)
	m.AuditMLDSAPublicKey = strings.ToUpper(m.AuditMLDSAPublicKey)
	encoded, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFile(res.Layout.ManifestPath, append(encoded, '\n')); err != nil {
		t.Fatal(err)
	}

	reused, err := Run(t.Context(), opts)
	if err != nil {
		t.Fatalf("Run reuse with uppercase manifest pins: %v", err)
	}
	if !reused.Reused {
		t.Fatal("expected reused bootstrap")
	}

	upperPins := map[string]string{
		remoteKillKeyID:       strings.ToUpper(res.controlMLDSAPins[remoteKillKeyID]),
		remoteKillSecondKeyID: strings.ToUpper(res.controlMLDSAPins[remoteKillSecondKeyID]),
	}
	keys, err := loadBootstrapRemoteKillKeys(res.Layout, upperPins)
	if err != nil {
		t.Fatalf("loadBootstrapRemoteKillKeys with uppercase pins: %v", err)
	}
	for _, k := range keys {
		zeroPrivateKey(k.private)
	}

	swappedPins := map[string]string{
		remoteKillKeyID:       res.controlMLDSAPins[remoteKillSecondKeyID],
		remoteKillSecondKeyID: res.controlMLDSAPins[remoteKillKeyID],
	}
	if _, err := loadBootstrapRemoteKillKeys(res.Layout, swappedPins); err == nil || !strings.Contains(err.Error(), "does not match its roster pin") {
		t.Fatalf("swapped ML-DSA pins = %v, want mismatch rejection", err)
	}
}
