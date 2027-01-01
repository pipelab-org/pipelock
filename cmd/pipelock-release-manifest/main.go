// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// pipelock-release-manifest generates release.json for "pipelock update" and
// signs an existing manifest in offline mode. It is intentionally a small
// release-engineering tool so self-update does not depend on cosign or sigstore
// libraries at runtime.
package main

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"filippo.io/mldsa"

	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	releasetrust "github.com/luckyPipewrench/pipelock/internal/release"
)

var pipelockArchiveRE = regexp.MustCompile(`^pipelock_([^_]+)_([^_]+)_([^_]+)\.(tar\.gz|zip)$`)

const (
	maxReleaseMetadataBytes int64 = 8 << 20
	maxArchivedBinaryBytes  int64 = 512 << 20
)

// revokedKeysText is compiled in so a manifest can't be generated without it.
//
//go:embed revoked_keys.txt
var revokedKeysText string

// compiledMLDSAKeys is a variable so tests don't depend on which keys are listed.
var compiledMLDSAKeys = releasetrust.MLDSAKeyringFor

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "pipelock-release-manifest: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	return runWithInput(args, os.Stdin, stdout, stderr)
}

func runWithInput(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("pipelock-release-manifest", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dist := fs.String("dist", "dist", "GoReleaser dist directory")
	tag := fs.String("tag", "", "release tag, e.g. v3.1.0")
	commit := fs.String("commit", "", "release commit SHA")
	keyHex := fs.String("private-key-hex", "", "hex Ed25519 private key or 32-byte seed; required only with --sign-only")
	keyStdin := fs.Bool("private-key-stdin", false, "read the hex Ed25519 private key or seed from stdin for --sign-only")
	signerKeyID := fs.String("signer-key-id", firstReleaseKey(os.Getenv("RELEASE_KEYRING_HEX")), "hex Ed25519 public key expected to sign release.json")
	signOnly := fs.Bool("sign-only", false, "sign an existing release.json without regenerating it")
	manifestPath := fs.String("manifest", "", "release.json path for --sign-only; defaults to <dist>/release.json")
	genKey := fs.Bool("gen-key", false, "generate a fresh Ed25519 release-signing keypair and print private_hex + public_hex (private -> offline key safe; public -> RELEASE_KEYRING_HEX)")
	verify := fs.Bool("verify", false, "verify an existing release.json against its release.json.sig and the release keyring; exits non-zero when the signature is missing or does not verify")
	mldsaKeyringHex := fs.String("mldsa-keyring-hex", "", "hex ML-DSA-87 public keys accepted as release signers; when there are any, --verify requires release.json.mldsa as well; defaults to internal/release/mldsa_keys.txt for the release's channel")
	signMLDSA := fs.Bool("sign-mldsa", false, "add an ML-DSA-87 signature for an existing release.json to release.json.mldsa; requires --private-key-stdin")
	genMLDSAKey := fs.Bool("gen-mldsa-key", false, "generate an ML-DSA-87 release-signing keypair and print private_hex + public_hex + key_id (private -> offline key safe; public -> internal/release/mldsa_keys.txt)")
	prepareDir := fs.String("prepare-signing", "", "write ed25519-message.bin and mldsa-mu.bin for an existing release.json to this directory, for a signer that holds the keys elsewhere; requires --mldsa-public-hex")
	attachDir := fs.String("attach-signatures", "", "check ed25519-signature.bin and mldsa-signature.bin from this directory and write release.json.sig and release.json.mldsa; requires --mldsa-public-hex")
	mldsaPublicHex := fs.String("mldsa-public-hex", "", "hex ML-DSA-87 public key of the external signer")
	var oci []releasetrust.OCIArtifact
	fs.Func("oci", "registry artifact to list, as REPOSITORY@sha256:DIGEST; repeatable", func(value string) error {
		name, digest, ok := strings.Cut(value, "@")
		if !ok {
			return errors.New("expected REPOSITORY@sha256:DIGEST")
		}
		oci = append(oci, releasetrust.OCIArtifact{Name: name, Digest: digest})
		return nil
	})
	keyIDOf := fs.String("key-id-of", "", "print the ID that revokes this hex public key")
	keyringHex := fs.String("keyring-hex", os.Getenv("RELEASE_KEYRING_HEX"), "hex Ed25519 public keys accepted as release signers; defaults to RELEASE_KEYRING_HEX")
	if err := fs.Parse(args); err != nil {
		return err
	}
	keyHexSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "private-key-hex" {
			keyHexSet = true
		}
	})
	if *verify {
		return runVerify(*dist, *manifestPath, *keyringHex, *mldsaKeyringHex, stdout)
	}
	if *keyIDOf != "" {
		id, err := releasetrust.PublicKeyID(*keyIDOf)
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintln(stdout, id); err != nil {
			return fmt.Errorf("write key ID: %w", err)
		}
		return nil
	}
	if *prepareDir != "" || *attachDir != "" {
		if *prepareDir != "" && *attachDir != "" {
			return errors.New("use only one of --prepare-signing / --attach-signatures")
		}
		return runExternalSigning(*dist, *manifestPath, *mldsaPublicHex, *prepareDir, *attachDir)
	}
	if *genMLDSAKey {
		return runGenMLDSAKey(stdout, stderr)
	}
	if *signMLDSA {
		if keyHexSet || !*keyStdin {
			return errors.New("--sign-mldsa reads its key only from --private-key-stdin")
		}
		seedHex, err := signingKeyHex("", false, true, stdin)
		if err != nil {
			return err
		}
		return runSignMLDSA(*dist, *manifestPath, seedHex)
	}
	if *genKey {
		privHex, pubHex, err := generateReleaseKeypair()
		if err != nil {
			return err
		}
		// Public half is safe to display; private half is the offline signer and
		// must go ONLY to the operator's key safe, never into CI.
		_, _ = fmt.Fprintf(stderr, "WARNING: private_hex is the offline release signer. Store it ONLY in the offline key safe; put public_hex into the RELEASE_KEYRING_HEX secret.\n")
		if _, err := fmt.Fprintf(stdout, "private_hex=%s\npublic_hex=%s\n", privHex, pubHex); err != nil {
			return fmt.Errorf("write generated release keypair: %w", err)
		}
		return nil
	}
	if *signOnly {
		privateKeyHex, err := signingKeyHex(*keyHex, keyHexSet, *keyStdin, stdin)
		if err != nil {
			return err
		}
		return runSignOnly(*dist, *manifestPath, privateKeyHex)
	}
	if strings.TrimSpace(*tag) == "" {
		return errors.New("--tag is required")
	}
	if strings.TrimSpace(*commit) == "" {
		return errors.New("--commit is required")
	}
	if strings.TrimSpace(*signerKeyID) == "" {
		return errors.New("--signer-key-id or RELEASE_KEYRING_HEX is required")
	}
	if !isPublicKeyHex(*signerKeyID) {
		return errors.New("--signer-key-id must be a 32-byte Ed25519 public key encoded as 64 hex characters")
	}
	revoked, err := embeddedRevokedKeys()
	if err != nil {
		return err
	}
	if strings.TrimSpace(*mldsaKeyringHex) == "" {
		*mldsaKeyringHex = compiledMLDSAKeys(*tag)
	}
	if err := releasetrust.CheckNotRevoked(revoked, *signerKeyID, *keyringHex, *mldsaKeyringHex); err != nil {
		return err
	}
	checksumsPath := filepath.Join(*dist, "checksums.txt")
	checksums, err := readReleaseMetadata(checksumsPath)
	if err != nil {
		return fmt.Errorf("read checksums.txt: %w", err)
	}
	entries, err := parseChecksumFile(checksums)
	if err != nil {
		return err
	}
	assets, err := manifestAssets(*dist, entries)
	if err != nil {
		return err
	}
	manifest := releasetrust.Manifest{
		Schema:             "pipelock-release-v1",
		Repo:               "github.com/luckyPipewrench/pipelock",
		Tag:                *tag,
		Commit:             *commit,
		CreatedUTC:         time.Now().UTC().Format(time.RFC3339),
		ChecksumFileSHA256: sha256Hex(checksums),
		Assets:             assets,
		SignerKeyID:        strings.ToLower(strings.TrimSpace(*signerKeyID)),
		RevokedKeys:        revoked,
		OCI:                oci,
	}
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal release manifest: %w", err)
	}
	data = append(data, '\n')
	if err := releasetrust.ValidateManifest(manifest); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*dist, releasetrust.ManifestFile), data, 0o600); err != nil {
		return fmt.Errorf("write release.json: %w", err)
	}
	return nil
}

func signingKeyHex(flagValue string, flagSet, fromStdin bool, stdin io.Reader) (string, error) {
	if flagSet && fromStdin {
		return "", errors.New("--private-key-hex and --private-key-stdin are mutually exclusive")
	}
	if !fromStdin {
		return flagValue, nil
	}
	const maxPrivateKeyHexBytes = 256
	value, err := io.ReadAll(io.LimitReader(stdin, maxPrivateKeyHexBytes+1))
	if err != nil {
		return "", fmt.Errorf("read release private key from stdin: %w", err)
	}
	if len(value) > maxPrivateKeyHexBytes {
		return "", errors.New("release private key from stdin exceeds 256 bytes")
	}
	return strings.TrimSpace(string(value)), nil
}

// runVerify checks that a release manifest carries a signature that verifies
// against the release keyring.
//
// Signing happens offline, so no CI job can produce release.json.sig and no
// test before the tag can prove it exists. What CI can do is refuse to publish
// without it. `pipelock update` reads that signature to decide whether an update
// is genuine, so a release that ships the manifest and not the signature leaves
// self-update unable to verify anything, which is how v3.1.0 shipped.
//
// A missing signature file and a signature that does not verify are both
// failures here. Treating absence as "nothing to check" is the fail-open
// direction and is exactly the state this guard exists to catch.
func runVerify(dist, manifestPath, keyringHex, mldsaKeyringHex string, stdout io.Writer) error {
	if strings.TrimSpace(keyringHex) == "" {
		return errors.New("--keyring-hex or RELEASE_KEYRING_HEX is required to verify a release manifest")
	}
	if strings.TrimSpace(manifestPath) == "" {
		manifestPath = filepath.Join(dist, releasetrust.ManifestFile)
	}
	data, err := readReleaseMetadata(manifestPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", releasetrust.ManifestFile, err)
	}
	sigPath := filepath.Join(filepath.Dir(manifestPath), releasetrust.ManifestSigFile)
	sig, err := readReleaseMetadata(sigPath)
	if err != nil {
		return fmt.Errorf("read %s (sign the manifest offline with --sign-only before publishing): %w", releasetrust.ManifestSigFile, err)
	}
	revoked, err := embeddedRevokedKeys()
	if err != nil {
		return err
	}
	if strings.TrimSpace(mldsaKeyringHex) == "" {
		manifest, err := releasetrust.ParseManifest(data)
		if err != nil {
			return fmt.Errorf("verify %s: %w", releasetrust.ManifestFile, err)
		}
		mldsaKeyringHex = compiledMLDSAKeys(manifest.Tag)
	}
	trust := releasetrust.Trust{
		Ed25519Hex: keyringHex, MLDSAHex: mldsaKeyringHex,
		RequireMLDSA: strings.TrimSpace(mldsaKeyringHex) != "",
		Revoked:      revoked,
	}
	var mldsaSig []byte
	if trust.RequireMLDSA {
		mldsaPath := filepath.Join(filepath.Dir(manifestPath), releasetrust.ManifestMLDSASigFile)
		if mldsaSig, err = readReleaseMetadata(mldsaPath); err != nil {
			return fmt.Errorf("read %s (sign the manifest offline with --sign-mldsa before publishing): %w", releasetrust.ManifestMLDSASigFile, err)
		}
	}
	verification, err := trust.Verify(data, sig, mldsaSig)
	if err != nil {
		return fmt.Errorf("verify %s: %w", releasetrust.ManifestFile, err)
	}
	// A keyring that still lists a revoked key would ship it in new binaries.
	if err := releasetrust.CheckNotRevoked(revoked, keyringHex, mldsaKeyringHex); err != nil {
		return err
	}
	if err := releasetrust.CheckNotRevoked(verification.Manifest.RevokedKeys, keyringHex, mldsaKeyringHex); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(stdout, "release manifest signature verified by %s (keyring index %d)\n", verification.SignerKeyHex, verification.SignerKeyIndex); err != nil {
		return fmt.Errorf("write verification result: %w", err)
	}
	line := "release manifest ML-DSA signature not required: no ML-DSA keyring is configured"
	if verification.MLDSAKeyID != "" {
		line = "release manifest ML-DSA signature verified by " + verification.MLDSAKeyID
	}
	if _, err := fmt.Fprintln(stdout, line); err != nil {
		return fmt.Errorf("write verification result: %w", err)
	}
	return nil
}

func runGenMLDSAKey(stdout, stderr io.Writer) error {
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return fmt.Errorf("generate ML-DSA release keypair: %w", err)
	}
	public := hex.EncodeToString(key.PublicKey().Bytes())
	id, err := releasetrust.PublicKeyID(public)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stderr, "WARNING: private_hex is an offline release signer. Store it ONLY in the offline key safe; put public_hex into internal/release/mldsa_keys.txt.\n")
	if _, err := fmt.Fprintf(stdout, "private_hex=%x\npublic_hex=%s\nkey_id=%s\n", key.Bytes(), public, id); err != nil {
		return fmt.Errorf("write generated ML-DSA release keypair: %w", err)
	}
	return nil
}

// runSignMLDSA adds to an existing signature file, so an old, a new and a
// recovery key can each sign the same release during a rotation.
func runSignMLDSA(dist, manifestPath, seedHex string) error {
	seed, err := hex.DecodeString(strings.TrimSpace(seedHex))
	if err != nil {
		return errors.New("ML-DSA release private key must be hex")
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	if err != nil {
		return fmt.Errorf("ML-DSA release private key: %w", err)
	}
	if strings.TrimSpace(manifestPath) == "" {
		manifestPath = filepath.Join(dist, releasetrust.ManifestFile)
	}
	data, err := readReleaseMetadata(manifestPath)
	if err != nil {
		return fmt.Errorf("read release.json: %w", err)
	}
	manifest, err := releasetrust.ParseManifest(data)
	if err != nil {
		return err
	}
	revoked, err := embeddedRevokedKeys()
	if err != nil {
		return err
	}
	pub := hex.EncodeToString(key.PublicKey().Bytes())
	if err := releasetrust.CheckNotRevoked(revoked, pub); err != nil {
		return err
	}
	if err := releasetrust.CheckNotRevoked(manifest.RevokedKeys, pub); err != nil {
		return err
	}
	line, err := releasetrust.SignManifestMLDSA(data, key)
	if err != nil {
		return err
	}
	return addMLDSALine(manifestPath, line)
}

// runExternalSigning hands out exactly what to sign, or takes back raw
// signatures. It writes nothing unless both signatures verify.
func runExternalSigning(dist, manifestPath, mldsaPublicHex, prepareDir, attachDir string) error {
	if strings.TrimSpace(manifestPath) == "" {
		manifestPath = filepath.Join(dist, releasetrust.ManifestFile)
	}
	data, err := readReleaseMetadata(manifestPath)
	if err != nil {
		return fmt.Errorf("read release.json: %w", err)
	}
	manifest, err := releasetrust.ParseManifest(data)
	if err != nil {
		return err
	}
	revoked, err := embeddedRevokedKeys()
	if err != nil {
		return err
	}
	if err := releasetrust.CheckNotRevoked(revoked, manifest.SignerKeyID, mldsaPublicHex); err != nil {
		return err
	}
	if err := releasetrust.CheckNotRevoked(manifest.RevokedKeys, manifest.SignerKeyID, mldsaPublicHex); err != nil {
		return err
	}
	if prepareDir != "" {
		input, err := releasetrust.NewSigningInput(data, mldsaPublicHex)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(prepareDir, "ed25519-message.bin"), input.Ed25519Message, 0o600); err != nil {
			return fmt.Errorf("write Ed25519 signing input: %w", err)
		}
		if err := os.WriteFile(filepath.Join(prepareDir, "mldsa-mu.bin"), input.MLDSAMu, 0o600); err != nil {
			return fmt.Errorf("write ML-DSA signing input: %w", err)
		}
		return nil
	}
	ed25519Raw, err := readReleaseMetadata(filepath.Join(attachDir, "ed25519-signature.bin"))
	if err != nil {
		return fmt.Errorf("read Ed25519 signature: %w", err)
	}
	mldsaRaw, err := readReleaseMetadata(filepath.Join(attachDir, "mldsa-signature.bin"))
	if err != nil {
		return fmt.Errorf("read ML-DSA signature: %w", err)
	}
	sig, err := releasetrust.EncodeEd25519Signature(data, ed25519Raw)
	if err != nil {
		return err
	}
	line, err := releasetrust.EncodeMLDSASignature(data, mldsaRaw, mldsaPublicHex)
	if err != nil {
		return err
	}
	if err := addMLDSALine(manifestPath, line); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(manifestPath), releasetrust.ManifestSigFile), []byte(sig+"\n"), 0o600); err != nil {
		return fmt.Errorf("write release.json.sig: %w", err)
	}
	return nil
}

func addMLDSALine(manifestPath, line string) error {
	sigPath := filepath.Join(filepath.Dir(manifestPath), releasetrust.ManifestMLDSASigFile)
	existing, err := readReleaseMetadata(sigPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read existing %s: %w", releasetrust.ManifestMLDSASigFile, err)
	}
	out, err := pqsig.Append(existing, line)
	if err != nil {
		return err
	}
	if err := os.WriteFile(sigPath, out, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", releasetrust.ManifestMLDSASigFile, err)
	}
	return nil
}

// embeddedRevokedKeys parses and validates the compiled-in revocation list so
// verify and sign paths refuse revoked keys even when a manifest omits them.
func embeddedRevokedKeys() ([]string, error) {
	revoked := parseRevokedKeys(revokedKeysText)
	if err := releasetrust.ValidateRevokedKeys(revoked); err != nil {
		return nil, fmt.Errorf("embedded revoked_keys.txt: %w", err)
	}
	return revoked, nil
}

// parseRevokedKeys drops comments and blank lines. ValidateManifest checks the IDs.
func parseRevokedKeys(text string) []string {
	var ids []string
	for line := range strings.Lines(text) {
		line, _, _ = strings.Cut(line, "#")
		if line = strings.TrimSpace(line); line != "" {
			ids = append(ids, line)
		}
	}
	return ids
}

func runSignOnly(dist, manifestPath, keyHex string) error {
	priv, err := parsePrivateKey(keyHex)
	if err != nil {
		return err
	}
	if strings.TrimSpace(manifestPath) == "" {
		manifestPath = filepath.Join(dist, releasetrust.ManifestFile)
	}
	data, err := readReleaseMetadata(manifestPath)
	if err != nil {
		return fmt.Errorf("read release.json: %w", err)
	}
	manifest, err := releasetrust.ParseManifest(data)
	if err != nil {
		return err
	}
	pub := publicKeyHex(priv.Public().(ed25519.PublicKey))
	if !strings.EqualFold(manifest.SignerKeyID, pub) {
		return fmt.Errorf("offline signing key %s does not match release.json signer_key_id %s", pub, manifest.SignerKeyID)
	}
	revoked, err := embeddedRevokedKeys()
	if err != nil {
		return err
	}
	if err := releasetrust.CheckNotRevoked(revoked, pub); err != nil {
		return err
	}
	if err := releasetrust.CheckNotRevoked(manifest.RevokedKeys, pub); err != nil {
		return err
	}
	sig := releasetrust.SignManifest(data, priv)
	if err := os.WriteFile(filepath.Join(filepath.Dir(manifestPath), releasetrust.ManifestSigFile), []byte(sig+"\n"), 0o600); err != nil {
		return fmt.Errorf("write release.json.sig: %w", err)
	}
	return nil
}

func parsePrivateKey(value string) (ed25519.PrivateKey, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, errors.New("a private key is required for --sign-only")
	}
	raw, err := hex.DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("release private key must be hex: %w", err)
	}
	switch len(raw) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(raw), nil
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(raw), nil
	default:
		return nil, fmt.Errorf("release private key must be %d-byte seed or %d-byte private key", ed25519.SeedSize, ed25519.PrivateKeySize)
	}
}

// generateReleaseKeypair creates a fresh Ed25519 release-signing keypair and
// returns the private seed and public key as hex. The private seed feeds
// --private-key-hex for offline -sign-only; the public hex is what goes into
// the RELEASE_KEYRING_HEX build secret and becomes the manifest signer_key_id.
func generateReleaseKeypair() (privHex, pubHex string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("generate release keypair: %w", err)
	}
	return hex.EncodeToString(priv.Seed()), publicKeyHex(pub), nil
}

func firstReleaseKey(keyring string) string {
	keyring = strings.TrimSpace(keyring)
	if keyring == "" {
		return ""
	}
	parts := strings.Split(keyring, ",")
	return strings.TrimSpace(parts[0])
}

func isPublicKeyHex(value string) bool {
	raw, err := hex.DecodeString(strings.TrimSpace(value))
	return err == nil && len(raw) == ed25519.PublicKeySize
}

func parseChecksumFile(data []byte) (map[string]string, error) {
	entries := make(map[string]string)
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 2 {
			continue
		}
		if _, err := hex.DecodeString(fields[0]); err != nil || len(fields[0]) != 64 {
			return nil, fmt.Errorf("invalid checksum for %s", fields[1])
		}
		entries[fields[1]] = strings.ToLower(fields[0])
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan checksums.txt: %w", err)
	}
	return entries, nil
}

func manifestAssets(dist string, entries map[string]string) ([]releasetrust.Asset, error) {
	assets := make([]releasetrust.Asset, 0, 6)
	for name, checksum := range entries {
		match := pipelockArchiveRE.FindStringSubmatch(name)
		if match == nil {
			continue
		}
		archivePath := filepath.Join(dist, name)
		got, err := sha256FileHex(archivePath)
		if err != nil {
			return nil, fmt.Errorf("read archive %s: %w", name, err)
		}
		if got != checksum {
			return nil, fmt.Errorf("archive %s checksum mismatch: got %s want %s", name, got, checksum)
		}
		goos := match[2]
		binary, err := archivedBinarySHA256(archivePath, archiveBinaryName(goos))
		if err != nil {
			return nil, fmt.Errorf("read executable in %s: %w", name, err)
		}
		asset := releasetrust.Asset{
			Name:   name,
			SHA256: checksum,
			GOOS:   goos,
			GOARCH: match[3],
			Binary: archiveBinaryName(goos),

			BinarySHA256: binary,
		}
		assets = append(assets, asset)
	}
	if len(assets) == 0 {
		return nil, errors.New("no pipelock archives found in checksums.txt")
	}
	return assets, nil
}

// archivedBinarySHA256 hashes the one top-level executable in a release archive.
func archivedBinarySHA256(path, binary string) (string, error) {
	file, err := openReleaseInput(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	found := ""
	hash := func(r io.Reader) error {
		if found != "" {
			return fmt.Errorf("more than one %s", binary)
		}
		h := sha256.New()
		n, err := io.Copy(h, io.LimitReader(r, maxArchivedBinaryBytes+1))
		if err != nil {
			return err
		}
		if n > maxArchivedBinaryBytes {
			return fmt.Errorf("%s exceeds %d bytes", binary, maxArchivedBinaryBytes)
		}
		found = hex.EncodeToString(h.Sum(nil))
		return nil
	}
	if strings.HasSuffix(path, ".zip") {
		info, err := file.Stat()
		if err != nil {
			return "", err
		}
		zr, err := zip.NewReader(file, info.Size())
		if err != nil {
			return "", err
		}
		for _, entry := range zr.File {
			if entry.Name != binary {
				continue
			}
			r, err := entry.Open()
			if err != nil {
				return "", err
			}
			err = hash(r)
			_ = r.Close()
			if err != nil {
				return "", err
			}
		}
	} else {
		gz, err := gzip.NewReader(file)
		if err != nil {
			return "", err
		}
		for tr := tar.NewReader(gz); ; {
			header, err := tr.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return "", err
			}
			if header.Typeflag != tar.TypeReg || header.Name != binary {
				continue
			}
			if err := hash(tr); err != nil {
				return "", err
			}
		}
	}
	if found == "" {
		return "", fmt.Errorf("no %s", binary)
	}
	return found, nil
}

func readReleaseMetadata(path string) ([]byte, error) {
	file, err := openReleaseInput(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("release metadata must be a regular file")
	}
	if info.Size() > maxReleaseMetadataBytes {
		return nil, fmt.Errorf("release metadata exceeds %d bytes", maxReleaseMetadataBytes)
	}
	data, err := io.ReadAll(io.LimitReader(file, maxReleaseMetadataBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxReleaseMetadataBytes {
		return nil, fmt.Errorf("release metadata exceeds %d bytes", maxReleaseMetadataBytes)
	}
	return data, nil
}

func sha256FileHex(path string) (string, error) {
	file, err := openReleaseInput(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func openReleaseInput(path string) (*os.File, error) {
	clean := filepath.Clean(path)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return nil, err
	}
	file, err := root.Open(filepath.Base(clean))
	closeErr := root.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		_ = file.Close()
		return nil, closeErr
	}
	return file, nil
}

func archiveBinaryName(goos string) string {
	if goos == "windows" {
		return "pipelock.exe"
	}
	return "pipelock"
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func publicKeyHex(pub ed25519.PublicKey) string {
	return hex.EncodeToString(pub)
}
