// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

func newBundleMLDSATestKey(t *testing.T) (string, *pqsig.PrivateKey) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "key")
	pub, err := pqsig.GenerateKeyFile(path, "rules-official-signing")
	if err != nil {
		t.Fatal(err)
	}
	key, err := pqsig.LoadKeyFile(path, "rules-official-signing")
	if err != nil {
		t.Fatal(err)
	}
	return pub, key
}

func TestBundleMLDSAPolicy(t *testing.T) {
	edPub, edKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	first, firstKey := newBundleMLDSATestKey(t)
	second, secondKey := newBundleMLDSATestKey(t)
	data := []byte("bundle data")
	sign := func(domain pqsig.Domain, key *pqsig.PrivateKey, message []byte) []byte {
		t.Helper()
		line, err := domain.Sign(key, message)
		if err != nil {
			t.Fatal(err)
		}
		return []byte(line + "\n")
	}
	valid := sign(BundleSignatureDomain, firstKey, data)
	rotate := sign(BundleSignatureDomain, secondKey, data)
	thirdParty := func(pin string) []config.TrustedKey {
		return []config.TrustedKey{{Name: "publisher", PublicKey: hex.EncodeToString(edPub), MLDSAPublicKey: pin}}
	}
	for _, tc := range []struct {
		name, embedded, pin string
		official            bool
		companion           []byte
		wantErr, wantID     string
	}{
		{name: "legacy", official: true},
		{name: "missing", official: true, embedded: first, wantErr: "update or reinstall"},
		{name: "wrong signer", official: true, embedded: first, companion: rotate, wantErr: "ML-DSA signature verification failed"},
		{name: "wrong content", official: true, embedded: first, companion: sign(BundleSignatureDomain, firstKey, []byte("different")), wantErr: "ML-DSA signature verification failed"},
		{name: "wrong domain", official: true, embedded: first, companion: sign("other domain", firstKey, data), wantErr: "ML-DSA signature verification failed"},
		{name: "damaged key file", official: true, embedded: first + "\nbroken", companion: valid, wantErr: "embedded ML-DSA keyring"},
		{name: "rotation", official: true, embedded: first + "\n" + second, companion: rotate, wantID: pqsig.KeyID(secondKey.PublicKey())},
		{name: "operator pin on an embedded signer", official: true, pin: first, wantErr: "update or reinstall"},
		{name: "operator pin on an embedded signer, signed", official: true, pin: first, companion: valid, wantID: pqsig.KeyID(firstKey.PublicKey())},
		{name: "operator pin adds to the build's key", official: true, embedded: second, pin: first, companion: rotate, wantErr: "ML-DSA signature verification failed"},
		{name: "operator pin and the build's key", official: true, embedded: second, pin: first, companion: append(append([]byte{}, valid...), rotate...), wantID: pqsig.KeyID(firstKey.PublicKey())},
		{name: "damaged operator pin", official: true, pin: "invalid", wantErr: "mldsa_public_key"},
		{name: "third party without pin", embedded: "broken"},
		{name: "third party requires pin", pin: first, wantErr: "update or reinstall"},
		{name: "third party valid", pin: first, companion: valid, wantID: pqsig.KeyID(firstKey.PublicKey())},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oldEd, oldPQ := DefaultKeyringHex, mldsaKeysText
			t.Cleanup(func() { DefaultKeyringHex, mldsaKeysText = oldEd, oldPQ })
			DefaultKeyringHex, mldsaKeysText = hex.EncodeToString(edPub), tc.embedded
			read := false
			result, err := VerifyBundleSignatureBytes(data, ed25519.Sign(edKey, data), func() ([]byte, error) {
				read = true
				if tc.companion == nil {
					return nil, fs.ErrNotExist
				}
				return tc.companion, nil
			}, TrustPolicy{TrustEmbeddedKeys: tc.official, TrustedKeys: thirdParty(tc.pin)})
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("got %v, want error containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || result.MLDSASignerID != tc.wantID || read != (tc.wantID != "") {
				t.Fatalf("result %+v, error %v, read %t; want signer %q", result, err, read, tc.wantID)
			}
		})
	}
}

func TestInstalledOfficialBundleMLDSAIntegrity(t *testing.T) {
	pub, edKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pin, pqKey := newBundleMLDSATestKey(t)
	oldEd, oldPQ := DefaultKeyringHex, mldsaKeysText
	t.Cleanup(func() { DefaultKeyringHex, mldsaKeysText = oldEd, oldPQ })
	DefaultKeyringHex = hex.EncodeToString(pub)

	const name = "pipelock-community"
	dir := t.TempDir()
	bundleDir := filepath.Join(dir, name)
	if err := os.Mkdir(bundleDir, 0o750); err != nil {
		t.Fatal(err)
	}
	data := []byte("format_version: 1\nname: pipelock-community\nversion: 2026.01.0\nauthor: test\ndescription: test\nrules: []\n")
	bundlePath := filepath.Join(bundleDir, bundleFilename)
	if err := os.WriteFile(bundlePath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := signing.SaveSignature(ed25519.Sign(edKey, data), bundlePath+signing.SigExtension); err != nil {
		t.Fatal(err)
	}
	if err := WriteLockFile(filepath.Join(bundleDir, lockFilename), &LockFile{
		InstalledVersion: "2026.01.0", BundleSHA256: sha256Hex(data), SignerFingerprint: KeyFingerprint(pub),
	}); err != nil {
		t.Fatal(err)
	}

	line, err := BundleSignatureDomain.Sign(pqKey, data)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.Mode = config.ModeStrict
	mldsaKeysText = "# no pins"
	for _, step := range []struct {
		name, embedded, companion string
		wantIntegrityFailure      bool
	}{
		{name: "legacy startup", embedded: "# no pins"},
		{name: "requiring official pins on an old install", embedded: pin, wantIntegrityFailure: true},
		{name: "updated install", embedded: pin, companion: line},
		{name: "delete installed companion", embedded: pin, wantIntegrityFailure: true},
	} {
		t.Run(step.name, func(t *testing.T) {
			mldsaKeysText = step.embedded
			path := filepath.Join(bundleDir, MLDSASignatureFilename)
			if step.companion == "" {
				if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(path, []byte(step.companion+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			result := LoadBundles(dir, LoadOptions{})
			err := StrictIntegrityError(cfg, result)
			if step.wantIntegrityFailure {
				if !result.Degraded || len(result.Loaded) != 0 || err == nil ||
					!strings.Contains(err.Error(), MLDSASignatureFilename) || !strings.Contains(err.Error(), "update or reinstall") {
					t.Fatalf("expected strict integrity refusal and recovery guidance, got %+v, %v", result, err)
				}
				return
			}
			if err != nil || len(result.Loaded) != 1 || result.Degraded {
				t.Fatalf("expected one loaded bundle, got %+v, %v", result, err)
			}
		})
	}
}

func TestBundleMLDSARejectsUnusableInputs(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pin, _ := newBundleMLDSATestKey(t)
	legacy := config.TrustedKey{Name: "legacy", PublicKey: hex.EncodeToString(pub)}
	pinned := config.TrustedKey{Name: "pinned", PublicKey: legacy.PublicKey, MLDSAPublicKey: pin}
	invalid := config.TrustedKey{Name: "invalid", PublicKey: legacy.PublicKey, MLDSAPublicKey: "invalid"}
	data := []byte("bundle data")
	sig := ed25519.Sign(priv, data)
	for _, tc := range []struct {
		name, want string
		keys       []config.TrustedKey
		reader     func() ([]byte, error)
	}{
		{name: "no companion reader", keys: []config.TrustedKey{pinned}, want: MLDSASignatureFilename},
		{name: "malformed companion", keys: []config.TrustedKey{pinned}, reader: func() ([]byte, error) {
			return []byte("malformed companion"), nil
		}, want: "malformed signature"},
		{name: "invalid configured pin", keys: []config.TrustedKey{invalid}, want: "mldsa_public_key"},
		{name: "conflicting duplicate pin", keys: []config.TrustedKey{legacy, pinned}, want: "conflicting mldsa_public_key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if result, err := VerifyBundleSignatureBytes(data, sig, tc.reader, TrustPolicy{TrustedKeys: tc.keys}); err == nil || result != nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("result %+v, error %v, want rejection containing %q", result, err, tc.want)
			}
		})
	}
}

func TestRecoverBundleTransactionsChecksMLDSASidecar(t *testing.T) {
	for _, tc := range []struct {
		name, contents string
		wantError      bool
	}{
		{name: "exact staged sidecar", contents: "candidate companion"},
		{name: "missing", wantError: true},
		{name: "different file", contents: "different companion", wantError: true},
		{name: "oversized", contents: strings.Repeat("x", pqsig.MaxFileBytes+1), wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rulesDir := t.TempDir()
			candidate := transactionBundle("2026.02.0")
			data, lock := transactionBundleBytes(t, candidate)
			redo, err := NewBundleTransactionRedo(candidate.Name, BundleFiles{Manifest: data, MLDSASignature: []byte("candidate companion")}, candidate, lock, &FreshnessState{})
			if err != nil {
				t.Fatal(err)
			}
			record, err := WriteBundleTransactionRedo(rulesDir, redo)
			if err != nil {
				t.Fatal(err)
			}
			dest := filepath.Join(rulesDir, candidate.Name)
			writeTransactionTestBundle(t, dest, candidate)
			if tc.contents != "" {
				if err := os.WriteFile(filepath.Join(dest, MLDSASignatureFilename), []byte(tc.contents), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			err = RecoverBundleTransactions(rulesDir)
			if !tc.wantError {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), MLDSASignatureFilename) {
				t.Fatalf("recovery error = %v, want companion error", err)
			}
			if _, err := os.Stat(record); err != nil {
				t.Fatalf("redo was not preserved: %v", err)
			}
		})
	}
}

func TestBundleMLDSASingleCompanionRead(t *testing.T) {
	edPub, edKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	embeddedPub, embeddedKey := newBundleMLDSATestKey(t)
	pinPub, pinKey := newBundleMLDSATestKey(t)
	oldEd, oldPQ := DefaultKeyringHex, mldsaKeysText
	t.Cleanup(func() { DefaultKeyringHex, mldsaKeysText = oldEd, oldPQ })
	DefaultKeyringHex, mldsaKeysText = hex.EncodeToString(edPub), embeddedPub

	data := []byte("bundle data")
	sig := ed25519.Sign(edKey, data)
	embLine, err := BundleSignatureDomain.Sign(embeddedKey, data)
	if err != nil {
		t.Fatal(err)
	}
	pinLine, err := BundleSignatureDomain.Sign(pinKey, data)
	if err != nil {
		t.Fatal(err)
	}
	embCompanion := []byte(embLine + "\n")
	pinCompanion := []byte(pinLine + "\n")
	bothCompanion := append(append([]byte{}, embCompanion...), pinCompanion...)
	policy := TrustPolicy{
		TrustEmbeddedKeys: true,
		TrustedKeys:       []config.TrustedKey{{Name: "official-pin", PublicKey: hex.EncodeToString(edPub), MLDSAPublicKey: pinPub}},
	}

	t.Run("split companion responses are rejected", func(t *testing.T) {
		calls := 0
		res, err := VerifyBundleSignatureBytes(data, sig, func() ([]byte, error) {
			calls++
			if calls == 1 {
				return embCompanion, nil
			}
			return pinCompanion, nil
		}, policy)
		if err == nil || res != nil {
			t.Fatalf("split companion responses accepted (calls=%d, res=%+v)", calls, res)
		}
		if calls != 1 {
			t.Fatalf("companion read %d times, want 1", calls)
		}
	})

	t.Run("valid dual-signed companion is read once", func(t *testing.T) {
		calls := 0
		res, err := VerifyBundleSignatureBytes(data, sig, func() ([]byte, error) {
			calls++
			return bothCompanion, nil
		}, policy)
		if err != nil || res == nil || res.MLDSASignerID != pqsig.KeyID(pinKey.PublicKey()) {
			t.Fatalf("res=%+v err=%v", res, err)
		}
		if calls != 1 {
			t.Fatalf("companion read %d times, want 1", calls)
		}
	})

	t.Run("damaged operator pin fails before reading companion", func(t *testing.T) {
		calls := 0
		badPolicy := TrustPolicy{
			TrustEmbeddedKeys: true,
			TrustedKeys:       []config.TrustedKey{{Name: "official-pin", PublicKey: hex.EncodeToString(edPub), MLDSAPublicKey: "not-hex"}},
		}
		if _, err := VerifyBundleSignatureBytes(data, sig, func() ([]byte, error) {
			calls++
			return bothCompanion, nil
		}, badPolicy); err == nil {
			t.Fatal("expected invalid pin error")
		}
		if calls != 0 {
			t.Fatalf("companion read %d times before pin validation failed", calls)
		}
	})
}

func TestBundleMLDSACaseInsensitiveDuplicatePinChecks(t *testing.T) {
	edPub, edKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	edHex := hex.EncodeToString(edPub)
	pin, pinKey := newBundleMLDSATestKey(t)
	data := []byte("bundle data")
	sig := ed25519.Sign(edKey, data)
	line, err := BundleSignatureDomain.Sign(pinKey, data)
	if err != nil {
		t.Fatal(err)
	}
	companion := []byte(line + "\n")

	oldEd, oldPQ := DefaultKeyringHex, mldsaKeysText
	t.Cleanup(func() { DefaultKeyringHex, mldsaKeysText = oldEd, oldPQ })
	DefaultKeyringHex, mldsaKeysText = edHex, ""

	t.Run("official signer rejects mixed-case conflicting pin", func(t *testing.T) {
		keys := []config.TrustedKey{
			{Name: "upper-unpinned", PublicKey: strings.ToUpper(edHex)},
			{Name: "lower-pinned", PublicKey: edHex, MLDSAPublicKey: pin},
		}
		if res, err := VerifyBundleSignatureBytes(data, sig, nil, TrustPolicy{TrustEmbeddedKeys: true, TrustedKeys: keys}); err == nil || !strings.Contains(err.Error(), "conflicting mldsa_public_key") {
			t.Fatalf("res=%+v err=%v, want conflicting mldsa_public_key error", res, err)
		}
	})

	t.Run("third-party signer rejects mixed-case conflicting pin", func(t *testing.T) {
		keys := []config.TrustedKey{
			{Name: "lower-unpinned", PublicKey: edHex},
			{Name: "upper-pinned", PublicKey: strings.ToUpper(edHex), MLDSAPublicKey: pin},
		}
		if res, err := VerifyBundleSignatureBytes(data, sig, nil, TrustPolicy{TrustEmbeddedKeys: false, TrustedKeys: keys}); err == nil || !strings.Contains(err.Error(), "conflicting mldsa_public_key") {
			t.Fatalf("res=%+v err=%v, want conflicting mldsa_public_key error", res, err)
		}
	})

	t.Run("duplicate entries with same pin in different hex case agree", func(t *testing.T) {
		keys := []config.TrustedKey{
			{Name: "first", PublicKey: edHex, MLDSAPublicKey: strings.ToUpper(pin)},
			{Name: "second", PublicKey: edHex, MLDSAPublicKey: pin},
		}
		res, err := VerifyBundleSignatureBytes(data, sig, func() ([]byte, error) { return companion, nil }, TrustPolicy{TrustEmbeddedKeys: false, TrustedKeys: keys})
		if err != nil || res == nil || res.MLDSASignerID != pqsig.KeyID(pinKey.PublicKey()) {
			t.Fatalf("res=%+v err=%v, want verified signer", res, err)
		}
	})
}

func TestNonStrictDegradedMLDSAKeepsRemainingBundle(t *testing.T) {
	goodPub, goodPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	badPub, badPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pin, _ := newBundleMLDSATestKey(t)
	dir := t.TempDir()
	writeBundle := func(name string, pub ed25519.PublicKey, priv ed25519.PrivateKey) {
		t.Helper()
		bdir := filepath.Join(dir, name)
		if err := os.Mkdir(bdir, 0o750); err != nil {
			t.Fatal(err)
		}
		data := []byte("format_version: 1\nname: " + name + "\nversion: 2026.01.0\nauthor: test\ndescription: test\nrules:\n  - id: rule-one\n    type: dlp\n    status: stable\n    name: Rule One\n    description: test\n    severity: high\n    confidence: high\n    pattern:\n      regex: 'tok_[a-z0-9]{8}'\n")
		bp := filepath.Join(bdir, bundleFilename)
		if err := os.WriteFile(bp, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := signing.SaveSignature(ed25519.Sign(priv, data), bp+signing.SigExtension); err != nil {
			t.Fatal(err)
		}
		if err := WriteLockFile(filepath.Join(bdir, lockFilename), &LockFile{
			InstalledVersion: "2026.01.0", BundleSHA256: sha256Hex(data), SignerFingerprint: KeyFingerprint(pub),
		}); err != nil {
			t.Fatal(err)
		}
	}
	writeBundle("good-bundle", goodPub, goodPriv)
	writeBundle("pinned-missing", badPub, badPriv)

	cfg := config.Defaults()
	cfg.Mode = config.ModeBalanced
	result := LoadBundles(dir, LoadOptions{
		SkipEmbeddedKeys: true,
		TrustedKeys: []config.TrustedKey{
			{Name: "good", PublicKey: KeyFingerprint(goodPub)},
			{Name: "bad", PublicKey: KeyFingerprint(badPub), MLDSAPublicKey: pin},
		},
	})
	if err := StrictIntegrityError(cfg, result); err != nil {
		t.Fatalf("balanced mode should not refuse startup: %v", err)
	}
	if !result.Degraded || len(result.Errors) != 1 || result.Errors[0].Name != "pinned-missing" {
		t.Fatalf("expected degraded state for pinned-missing, got %+v", result)
	}
	if len(result.Loaded) != 1 || result.Loaded[0].Name != "good-bundle" || len(result.DLP) != 1 {
		t.Fatalf("expected remaining bundle rules to stay loaded, got %+v", result)
	}
}
