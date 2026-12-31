// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/mldsa"
	"filippo.io/mldsa/mldsacrypto"

	releasetrust "github.com/luckyPipewrench/pipelock/internal/release"
)

type generatedKey struct{ private, public, id string }

// Tests start with no ML-DSA keys, whatever mldsa_keys.txt lists. One that needs
// keys sets MLDSAKeyringHex, which still goes through the real lookup.
func init() {
	lookup := compiledMLDSAKeys
	compiledMLDSAKeys = func(version string) string {
		if releasetrust.MLDSAKeyringHex == "" {
			return ""
		}
		return lookup(version)
	}
}

func genMLDSA(t *testing.T) generatedKey {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if err := run([]string{"-gen-mldsa-key"}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	var key generatedKey
	for line := range strings.Lines(stdout.String()) {
		name, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch name {
		case "private_hex":
			key.private = value
		case "public_hex":
			key.public = value
		case "key_id":
			key.id = value
		default:
			t.Fatalf("unexpected output %q", name)
		}
	}
	if len(key.private) != 64 || strings.Contains(stderr.String(), key.private) || !strings.Contains(stderr.String(), "offline") {
		t.Fatalf("private length %d, stderr %q", len(key.private), stderr.String())
	}
	return key
}

func signMLDSA(dist, private string) error {
	return runWithInput([]string{"-sign-mldsa", "-dist", dist, "-private-key-stdin"}, strings.NewReader(private+"\n"), ioDiscard{}, ioDiscard{})
}

func verifyBoth(dist, ed25519Hex, mldsaHex string) (string, error) {
	var out bytes.Buffer
	err := run([]string{"-verify", "-dist", dist, "-keyring-hex", ed25519Hex, "-mldsa-keyring-hex", mldsaHex}, &out, ioDiscard{})
	return out.String(), err
}

func TestSignAndVerifyMLDSA(t *testing.T) {
	routine, recovery := genMLDSA(t), genMLDSA(t)
	dist, ed := buildDist(t, true)

	if out, err := verifyBoth(dist, ed, ""); err != nil || !strings.Contains(out, "not required") {
		t.Fatalf("no ML-DSA keyring: %q, %v", out, err)
	}
	if _, err := verifyBoth(dist, ed, routine.public); err == nil || !strings.Contains(err.Error(), "--sign-mldsa") {
		t.Fatalf("missing signature: %v", err)
	}
	for _, key := range []generatedKey{routine, recovery, routine} {
		if err := signMLDSA(dist, key.private); err != nil {
			t.Fatal(err)
		}
	}
	for _, key := range []generatedKey{routine, recovery} {
		if out, err := verifyBoth(dist, ed, key.public); err != nil || !strings.Contains(out, key.id) {
			t.Fatalf("%s: %q, %v", key.id, out, err)
		}
	}
	if _, err := verifyBoth(dist, ed, genMLDSA(t).public); !errors.Is(err, releasetrust.ErrMLDSASignature) {
		t.Fatalf("untrusted signer: %v", err)
	}
	path := filepath.Join(dist, releasetrust.ManifestFile)
	data, err := os.ReadFile(path) // #nosec G304 -- test-owned file
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"-sign-only", "-dist", dist, "-private-key-hex", strings.Repeat("5c", 32)}, ioDiscard{}, ioDiscard{}); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyBoth(dist, ed, routine.public); !errors.Is(err, releasetrust.ErrMLDSASignature) {
		t.Fatalf("manifest changed after ML-DSA signing: %v", err)
	}
}

// The signer here uses only the prepared bytes, as a hardware module would.
func TestExternalSigner(t *testing.T) {
	dist, ed := buildDist(t, false)
	edKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x5c}, ed25519.SeedSize))
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	public := hex.EncodeToString(key.PublicKey().Bytes())
	dir := t.TempDir()
	external := func(mode, publicHex string) error {
		return run([]string{mode, dir, "-dist", dist, "-mldsa-public-hex", publicHex}, ioDiscard{}, ioDiscard{})
	}
	if err := external("-prepare-signing", public); err != nil {
		t.Fatal(err)
	}
	read := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- test-owned file
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	write := func(name string, data []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	edSig := ed25519.Sign(edKey, read("ed25519-message.bin"))
	pqSig, err := key.Sign(nil, read("mldsa-mu.bin"), mldsacrypto.MLDSAMu)
	if err != nil {
		t.Fatal(err)
	}
	for name, sigs := range map[string][2][]byte{
		"both missing":   {nil, nil},
		"bad Ed25519":    {bytes.Repeat([]byte{1}, 64), pqSig},
		"bad ML-DSA":     {edSig, bytes.Repeat([]byte{1}, len(pqSig))},
		"swapped inputs": {pqSig, edSig},
	} {
		for _, file := range []string{"ed25519-signature.bin", "mldsa-signature.bin"} {
			if err := os.Remove(filepath.Join(dir, file)); err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
		}
		if sigs[0] != nil {
			write("ed25519-signature.bin", sigs[0])
			write("mldsa-signature.bin", sigs[1])
		}
		if err := external("-attach-signatures", public); err == nil {
			t.Fatalf("%s: attached", name)
		}
		for _, file := range []string{releasetrust.ManifestSigFile, releasetrust.ManifestMLDSASigFile} {
			if _, err := os.Lstat(filepath.Join(dist, file)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("%s: wrote %s (%v)", name, file, err)
			}
		}
	}
	write("ed25519-signature.bin", edSig)
	write("mldsa-signature.bin", pqSig)
	if err := external("-attach-signatures", genMLDSA(t).public); !errors.Is(err, releasetrust.ErrMLDSASignature) {
		t.Fatalf("another key: %v", err)
	}
	if err := external("-attach-signatures", public); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyBoth(dist, ed, public); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "zz", public + "," + genMLDSA(t).public} {
		for _, mode := range []string{"-prepare-signing", "-attach-signatures"} {
			if err := external(mode, bad); err == nil {
				t.Fatalf("%s accepted %d characters of key", mode, len(bad))
			}
		}
	}
	if err := run([]string{"-prepare-signing", dir, "-attach-signatures", dir, "-dist", dist}, ioDiscard{}, ioDiscard{}); err == nil {
		t.Fatal("prepared and attached at once")
	}
}

func TestRevokedKeysStopSigningGeneratingAndVerifying(t *testing.T) {
	withdrawn, kept := genMLDSA(t), genMLDSA(t)
	original := revokedKeysText
	t.Cleanup(func() { revokedKeysText = original })
	revokedKeysText = original + withdrawn.id + "  # test\n"
	dist, ed := buildDist(t, true)

	if err := signMLDSA(dist, withdrawn.private); !errors.Is(err, releasetrust.ErrKeyRevoked) {
		t.Fatalf("sign: %v", err)
	}
	if err := signMLDSA(dist, kept.private); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyBoth(dist, ed, kept.public); err != nil {
		t.Fatal(err)
	}
	// The release verifies, but new binaries would still trust the withdrawn key.
	if _, err := verifyBoth(dist, ed, kept.public+","+withdrawn.public); !errors.Is(err, releasetrust.ErrKeyRevoked) {
		t.Fatalf("verify: %v", err)
	}
	err := run([]string{"-dist", dist, "-tag", "v3.9.9", "-commit", "c", "-signer-key-id", ed, "-mldsa-keyring-hex", withdrawn.public}, ioDiscard{}, ioDiscard{})
	if !errors.Is(err, releasetrust.ErrKeyRevoked) {
		t.Fatalf("generate: %v", err)
	}
	// --sign-only must also refuse a manifest that revokes its Ed25519 signer.
	edID, err := releasetrust.PublicKeyID(ed)
	if err != nil {
		t.Fatal(err)
	}
	revokedDist, _ := buildDist(t, false)
	manifestPath := filepath.Join(revokedDist, releasetrust.ManifestFile)
	raw, err := os.ReadFile(manifestPath) // #nosec G304 -- test-owned file
	if err != nil {
		t.Fatal(err)
	}
	patched := strings.Replace(string(raw), `"revoked_keys": [`, `"revoked_keys": [`+"\n    \""+edID+"\",", 1)
	if err := os.WriteFile(manifestPath, []byte(patched), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"-sign-only", "-dist", revokedDist, "-private-key-hex", strings.Repeat("5c", 32)}, ioDiscard{}, ioDiscard{}); !errors.Is(err, releasetrust.ErrKeyRevoked) {
		t.Fatalf("sign-only revoked Ed25519: %v", err)
	}
}

// Even if release.json omits a key from revoked_keys (for example a stale draft
// manifest or one signed by a stolen key), the compiled-in revoked_keys.txt must
// still refuse verification, keyring inclusion, and signing.
func TestEmbeddedRevokedKeysApplyWhenManifestOmitsThem(t *testing.T) {
	original := revokedKeysText
	t.Cleanup(func() { revokedKeysText = original })

	withdrawn, kept := genMLDSA(t), genMLDSA(t)
	// Generate and sign BEFORE adding the key to revoked_keys.txt so the
	// manifest's own revoked_keys list does not contain it.
	revokedKeysText = "# none\n"
	dist, ed := buildDist(t, true)
	if err := signMLDSA(dist, withdrawn.private); err != nil {
		t.Fatal(err)
	}
	if err := signMLDSA(dist, kept.private); err != nil {
		t.Fatal(err)
	}

	// Now withdraw the ML-DSA key in embedded revoked_keys.txt.
	revokedKeysText = original + withdrawn.id + "\n"
	if _, err := verifyBoth(dist, ed, withdrawn.public); !errors.Is(err, releasetrust.ErrKeyRevoked) {
		t.Fatalf("verify accepted embedded-revoked ML-DSA signer: %v", err)
	}
	if _, err := verifyBoth(dist, ed, kept.public+","+withdrawn.public); !errors.Is(err, releasetrust.ErrKeyRevoked) {
		t.Fatalf("verify accepted keyring containing embedded-revoked ML-DSA key: %v", err)
	}
	if err := signMLDSA(dist, withdrawn.private); !errors.Is(err, releasetrust.ErrKeyRevoked) {
		t.Fatalf("sign-mldsa accepted embedded-revoked key: %v", err)
	}
	if err := run([]string{"-prepare-signing", t.TempDir(), "-dist", dist, "-mldsa-public-hex", withdrawn.public}, ioDiscard{}, ioDiscard{}); !errors.Is(err, releasetrust.ErrKeyRevoked) {
		t.Fatalf("prepare-signing accepted embedded-revoked ML-DSA key: %v", err)
	}
	// A manifest signed only by kept key and verified with only kept key still succeeds.
	if _, err := verifyBoth(dist, ed, kept.public); err != nil {
		t.Fatalf("verify rejected valid non-revoked key: %v", err)
	}

	// Same for a withdrawn Ed25519 key omitted from release.json.
	edID, err := releasetrust.PublicKeyID(ed)
	if err != nil {
		t.Fatal(err)
	}
	revokedKeysText = original + edID + "\n"
	if _, err := verifyBoth(dist, ed, kept.public); !errors.Is(err, releasetrust.ErrKeyRevoked) {
		t.Fatalf("verify accepted embedded-revoked Ed25519 signer: %v", err)
	}
	if err := run([]string{"-sign-only", "-dist", dist, "-private-key-hex", strings.Repeat("5c", 32)}, ioDiscard{}, ioDiscard{}); !errors.Is(err, releasetrust.ErrKeyRevoked) {
		t.Fatalf("sign-only accepted embedded-revoked Ed25519 key: %v", err)
	}

	// A damaged embedded revoked_keys.txt must fail closed on verify and sign.
	revokedKeysText = "not-a-valid-key-id\n"
	if _, err := verifyBoth(dist, ed, kept.public); err == nil {
		t.Fatal("verify ignored malformed embedded revoked_keys.txt")
	}
	if err := signMLDSA(dist, kept.private); err == nil {
		t.Fatal("sign-mldsa ignored malformed embedded revoked_keys.txt")
	}
	if err := run([]string{"-sign-only", "-dist", dist, "-private-key-hex", strings.Repeat("5c", 32)}, ioDiscard{}, ioDiscard{}); err == nil {
		t.Fatal("sign-only ignored malformed embedded revoked_keys.txt")
	}
}

func TestCommittedRevokedKeysAreValid(t *testing.T) {
	if err := releasetrust.ValidateRevokedKeys(parseRevokedKeys(revokedKeysText)); err != nil {
		t.Fatal(err)
	}
}

func TestMLDSAToolRefusals(t *testing.T) {
	key := genMLDSA(t)
	dist, ed := buildDist(t, true)
	if err := run([]string{"-sign-mldsa", "-dist", dist, "-private-key-hex", key.private}, ioDiscard{}, ioDiscard{}); err == nil {
		t.Fatal("took a private key from the argument list")
	}
	for name, private := range map[string]string{"not hex": "zz", "wrong size": "abcd", "empty": ""} {
		if err := signMLDSA(dist, private); err == nil || private != "" && strings.Contains(err.Error(), private) {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
	if err := signMLDSA(t.TempDir(), key.private); err == nil {
		t.Fatal("signed a missing manifest")
	}
	sigPath := filepath.Join(dist, releasetrust.ManifestMLDSASigFile)
	if err := os.WriteFile(sigPath, []byte("junk\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := signMLDSA(dist, key.private); err == nil {
		t.Fatal("overwrote a signature file it couldn't read")
	}
	var out bytes.Buffer
	if err := run([]string{"-key-id-of", key.public}, &out, ioDiscard{}); err != nil || strings.TrimSpace(out.String()) != key.id {
		t.Fatalf("key ID %q, %v", out.String(), err)
	}
	if err := run([]string{"-key-id-of", "zz"}, &out, ioDiscard{}); err == nil {
		t.Fatal("named a malformed key")
	}
	for _, args := range [][]string{{"-gen-mldsa-key"}, {"-key-id-of", ed}} {
		if err := run(args, failingWriter{}, ioDiscard{}); err == nil {
			t.Fatalf("%v reported success without output", args)
		}
	}
	if err := os.WriteFile(filepath.Join(dist, releasetrust.ManifestFile), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := signMLDSA(dist, key.private); !errors.Is(err, releasetrust.ErrReleaseManifest) {
		t.Fatalf("invalid manifest: %v", err)
	}
}

// The release checks pass no ML-DSA flag, so listing keys has to be enough to
// make them require the second signature.
func TestVerifyDefaultsToTheCompiledInKeys(t *testing.T) {
	key := genMLDSA(t)
	dist, ed := buildDist(t, true)
	verify := func() error {
		return run([]string{"-verify", "-dist", dist, "-keyring-hex", ed}, ioDiscard{}, ioDiscard{})
	}
	original := releasetrust.MLDSAKeyringHex
	t.Cleanup(func() { releasetrust.MLDSAKeyringHex = original })
	releasetrust.MLDSAKeyringHex = key.public
	if err := verify(); err == nil || !strings.Contains(err.Error(), "--sign-mldsa") {
		t.Fatalf("published without the second signature: %v", err)
	}
	if err := signMLDSA(dist, key.private); err != nil {
		t.Fatal(err)
	}
	if err := verify(); err != nil {
		t.Fatal(err)
	}
}

// A blank flag is the default. Whitespace must not skip keys compiled into the
// tool, and a build that has none still verifies the Ed25519 signature only.
func TestVerifyWhitespaceFlagUsesTheCompiledKeys(t *testing.T) {
	key := genMLDSA(t)
	dist, ed := buildDist(t, true)
	verify := func(flag string) (string, error) {
		var out bytes.Buffer
		err := run([]string{"-verify", "-dist", dist, "-keyring-hex", ed, "-mldsa-keyring-hex", flag}, &out, ioDiscard{})
		return out.String(), err
	}
	for _, flag := range []string{" ", "\t"} {
		out, err := verify(flag)
		if err != nil || !strings.Contains(out, "not required") {
			t.Fatalf("flag %q with no compiled keys: %q, %v", flag, out, err)
		}
	}
	original := releasetrust.MLDSAKeyringHex
	t.Cleanup(func() { releasetrust.MLDSAKeyringHex = original })
	releasetrust.MLDSAKeyringHex = key.public
	for _, flag := range []string{"", " ", "\t"} {
		if _, err := verify(flag); err == nil || !strings.Contains(err.Error(), "--sign-mldsa") {
			t.Fatalf("flag %q published without the second signature: %v", flag, err)
		}
	}
	withdrawn := genMLDSA(t)
	revoked := revokedKeysText
	t.Cleanup(func() { revokedKeysText = revoked })
	revokedKeysText = revoked + withdrawn.id + "\n"
	releasetrust.MLDSAKeyringHex = withdrawn.public
	err := run([]string{"-dist", dist, "-tag", "v3.9.9", "-commit", "0123456789abcdef0123456789abcdef01234567", "-signer-key-id", ed, "-mldsa-keyring-hex", " "}, ioDiscard{}, ioDiscard{})
	if !errors.Is(err, releasetrust.ErrKeyRevoked) {
		t.Fatalf("whitespace flag skipped a withdrawn compiled key: %v", err)
	}
}
