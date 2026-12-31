// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/pqsig"
)

const testSigner = "signer"

func partnerStore(t *testing.T) *Keystore {
	t.Helper()
	ks := NewKeystore(t.TempDir())
	if _, err := ks.GenerateAgent(testSigner); err != nil {
		t.Fatal(err)
	}
	return ks
}

func addPartner(t *testing.T, ks *Keystore) {
	t.Helper()
	if created, err := ks.AddPartner(testSigner); err != nil || !created {
		t.Fatalf("AddPartner = %v, %v", created, err)
	}
}

func signedFile(t *testing.T, ks *Keystore) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, []byte("content"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.SignFile(testSigner, path, ""); err != nil {
		t.Fatal(err)
	}
	return path
}

func check(t *testing.T, ks *Keystore, path string) error {
	t.Helper()
	key, err := ks.ResolveVerifyKey(testSigner)
	if err != nil {
		return err
	}
	_, err = key.LoadAndVerifyFile(path, "")
	return err
}

func TestPartnerRequiresBothSignatures(t *testing.T) {
	ks := partnerStore(t)
	path := signedFile(t, ks)
	if err := check(t, ks, path); err != nil {
		t.Fatalf("Ed25519 only: %v", err)
	}
	if _, err := os.Lstat(path + SigExtension + PartnerSigExtension); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("an agent without an ML-DSA key wrote a second signature: %v", err)
	}

	before, err := ks.LoadPublicKey(testSigner)
	if err != nil {
		t.Fatal(err)
	}
	addPartner(t, ks)
	if created, err := ks.AddPartner(testSigner); err != nil || created {
		t.Fatalf("second AddPartner = %v, %v", created, err)
	}
	if after, err := ks.LoadPublicKey(testSigner); err != nil || !after.Equal(before) {
		t.Fatalf("adding a partner changed the Ed25519 key: %v", err)
	}
	if err := check(t, ks, path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a file signed before the partner existed: %v", err)
	}
	algorithms, err := ks.SignFile(testSigner, path, "")
	if err != nil || algorithms != "ed25519 and ml-dsa-87" {
		t.Fatalf("SignFile = %q, %v", algorithms, err)
	}
	if err := check(t, ks, path); err != nil {
		t.Fatal(err)
	}

	second := path + SigExtension + PartnerSigExtension
	good, err := os.ReadFile(second) // #nosec G304 -- test-owned file
	if err != nil {
		t.Fatal(err)
	}
	other := partnerStore(t)
	addPartner(t, other)
	foreign, err := os.ReadFile(signedFile(t, other) + SigExtension + PartnerSigExtension) // #nosec G304 -- test-owned file
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"empty": nil, "another signer": foreign, "damaged": []byte(strings.Replace(string(good), string(good[80:84]), "AAAA", 1))} {
		if err := os.WriteFile(second, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := check(t, ks, path); !errors.Is(err, pqsig.ErrSignature) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if err := os.WriteFile(second, good, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+SigExtension, []byte("AAAA\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := check(t, ks, path); err == nil {
		t.Fatal("the ML-DSA signature replaced the Ed25519 one")
	}
}

func TestPartnerSurvivesARegeneratedKey(t *testing.T) {
	ks := partnerStore(t)
	addPartner(t, ks)
	old, err := ks.ResolveVerifyKey(testSigner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ks.ForceGenerateAgent(testSigner); err != nil {
		t.Fatal(err)
	}
	key, err := ks.ResolveVerifyKey(testSigner)
	if err != nil || key.Partner == nil || key.Partner.Equal(old.Partner) {
		t.Fatalf("regenerating dropped or reused the ML-DSA key: %v", err)
	}
	if err := check(t, ks, signedFile(t, ks)); err != nil {
		t.Fatal(err)
	}
}

// Creating or force-regenerating an agent with a partner publishes both keys
// together; a concurrent reader must never observe an Ed25519-only state.
func TestGenerateWithPartnerIsNeverObservedEd25519Only(t *testing.T) {
	ks := NewKeystore(t.TempDir())
	const agent = "atomic-partner"
	done := make(chan error, 1)
	go func() {
		if _, err := ks.GenerateAgentWithPartner(agent); err != nil {
			done <- err
			return
		}
		for range 15 {
			if _, err := ks.ForceGenerateAgentWithPartner(agent); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	for {
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("generate with partner: %v", err)
			}
			key, err := ks.ResolveVerifyKey(agent)
			if err != nil || key.Partner == nil {
				t.Fatalf("final ResolveVerifyKey = %+v, %v", key, err)
			}
			return
		default:
		}
		if key, err := ks.ResolveVerifyKey(agent); err == nil && key.Partner == nil {
			t.Fatal("observed Ed25519-only verify key during Generate/ForceGenerateAgentWithPartner")
		}
		if key, err := ks.LoadSigningKey(agent); err == nil && key.Partner == nil {
			t.Fatal("observed Ed25519-only signing key during Generate/ForceGenerateAgentWithPartner")
		}
	}
}

func TestTrustedPartner(t *testing.T) {
	owner, verifier := partnerStore(t), NewKeystore(t.TempDir())
	addPartner(t, owner)
	path := signedFile(t, owner)
	if err := verifier.TrustKey(testSigner, owner.PublicKeyPath(testSigner)); err != nil {
		t.Fatal(err)
	}
	second := path + SigExtension + PartnerSigExtension
	if err := os.Rename(second, second+".aside"); err != nil {
		t.Fatal(err)
	}
	if err := check(t, verifier, path); err != nil {
		t.Fatalf("a verifier that pins only Ed25519: %v", err)
	}
	if err := verifier.TrustKeys(testSigner, owner.PublicKeyPath(testSigner), owner.PartnerPublicKeyPath(testSigner)); err != nil {
		t.Fatal(err)
	}
	if err := check(t, verifier, path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pinned partner, missing signature: %v", err)
	}
	if err := os.Rename(second+".aside", second); err != nil {
		t.Fatal(err)
	}
	if err := check(t, verifier, path); err != nil {
		t.Fatal(err)
	}
	if names, err := verifier.ListTrusted(); err != nil || len(names) != 1 {
		t.Fatalf("trusted agents = %q, %v", names, err)
	}
}

// A failed command must not leave the agent trusted on one key.
func TestTrustKeysWritesNothingOnBadInput(t *testing.T) {
	owner := partnerStore(t)
	addPartner(t, owner)
	ed, pq := owner.PublicKeyPath(testSigner), owner.PartnerPublicKeyPath(testSigner)
	missing := filepath.Join(t.TempDir(), "missing")
	for name, args := range map[string][3]string{
		"bad name": {"..", ed, pq}, "no Ed25519 file": {testSigner, missing, pq}, "no ML-DSA file": {testSigner, ed, missing},
		"empty ML-DSA path": {testSigner, ed, ""}, "swapped": {testSigner, pq, ed}, "Ed25519 twice": {testSigner, ed, ed},
	} {
		verifier := NewKeystore(t.TempDir())
		if err := verifier.TrustKeys(args[0], args[1], args[2]); err == nil {
			t.Fatalf("%s accepted", name)
		}
		if names, err := verifier.ListTrusted(); err != nil || len(names) != 0 {
			t.Fatalf("%s left %q trusted, %v", name, names, err)
		}
	}
}

// Regenerating swaps the agent's directory. A reader must see one key or the
// other, never an Ed25519 key that seems to have no partner.
func TestReadingDuringRegenerationNeverDropsThePartner(t *testing.T) {
	ks := partnerStore(t)
	addPartner(t, ks)
	done := make(chan error, 1)
	go func() {
		for range 25 {
			if _, err := ks.ForceGenerateAgent(testSigner); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	reads := 0
	for {
		select {
		case err := <-done:
			if err != nil || reads == 0 {
				t.Fatalf("%d reads, regeneration: %v", reads, err)
			}
			return
		default:
		}
		if key, err := ks.ResolveVerifyKey(testSigner); err == nil {
			reads++
			if key.Partner == nil {
				t.Fatal("the ML-DSA requirement disappeared during a swap")
			}
		}
		if key, err := ks.LoadSigningKey(testSigner); err == nil && key.Partner == nil {
			t.Fatal("signed with one key during a swap")
		}
	}
}

func TestSigningWithoutAPartnerRemovesAnOldSecondSignature(t *testing.T) {
	ks := partnerStore(t)
	addPartner(t, ks)
	path := signedFile(t, ks)
	plain := partnerStore(t)
	if _, err := plain.SignFile(testSigner, path, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path + SigExtension + PartnerSigExtension); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old signature: %v", err)
	}
}

func TestDamagedPartnerIsNeverNoPartner(t *testing.T) {
	ks := partnerStore(t)
	path := signedFile(t, ks)
	addPartner(t, ks)
	if _, err := ks.SignFile(testSigner, path, ""); err != nil {
		t.Fatal(err)
	}
	public := ks.PartnerPublicKeyPath(testSigner)
	private := filepath.Join(filepath.Dir(public), partnerPrivateFile)
	for _, data := range []string{"", "zz"} {
		if err := os.WriteFile(public, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := check(t, ks, path); err == nil || !strings.Contains(err.Error(), "ML-DSA") {
			t.Fatalf("damaged public key: %v", err)
		}
		if _, err := ks.SignFile(testSigner, path, ""); err == nil {
			t.Fatal("signed with a damaged public key")
		}
		if _, err := ks.AddPartner(testSigner); err == nil {
			t.Fatal("replaced a damaged public key")
		}
	}
	other := partnerStore(t)
	addPartner(t, other)
	foreign, err := os.ReadFile(other.PartnerPublicKeyPath(testSigner))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(public, foreign, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.SignFile(testSigner, path, ""); err == nil {
		t.Fatal("signed with halves that don't match")
	}
	// An interrupted AddPartner leaves only the private half. That is damage:
	// signing and verifying must fail, and a refused sign must not delete a
	// second signature. Trying again completes the same key.
	if err := os.Remove(public); err != nil {
		t.Fatal(err)
	}
	kept := path + SigExtension + PartnerSigExtension
	before, err := os.ReadFile(filepath.Clean(kept))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ks.SignFile(testSigner, path, ""); err == nil || !strings.Contains(err.Error(), "incomplete or damaged key") {
		t.Fatalf("signed with a lone ML-DSA private half: %v", err)
	}
	if _, err := ks.ResolveVerifyKey(testSigner); err == nil || !strings.Contains(err.Error(), "incomplete or damaged key") {
		t.Fatalf("verified with a lone ML-DSA private half: %v", err)
	}
	after, err := os.ReadFile(filepath.Clean(kept))
	if err != nil || string(after) != string(before) {
		t.Fatalf("refused sign changed the second signature: %v", err)
	}
	addPartner(t, ks)
	if err := check(t, ks, signedFile(t, ks)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(private); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.SignFile(testSigner, path, ""); err == nil || !strings.Contains(err.Error(), "incomplete or damaged key") {
		t.Fatalf("missing private half: %v", err)
	}
}

func TestPartnerErrors(t *testing.T) {
	ks := partnerStore(t)
	if _, err := ks.AddPartner("nobody"); err == nil {
		t.Fatal("added a partner to no agent")
	}
	if _, err := ks.ResolveVerifyKey("nobody"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("err = %v", err)
	}
	if _, err := ks.SignFile("nobody", "x", ""); err == nil {
		t.Fatal("signed as no agent")
	}
	if _, err := ks.SignFile(testSigner, filepath.Join(t.TempDir(), "missing"), ""); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("err = %v", err)
	}
	if err := (VerifyKey{}).VerifyBytes(nil, signedFile(t, ks)+SigExtension); err == nil {
		t.Fatal("an empty key verified something")
	}
	// An empty SigningKey must return an error without touching an existing .sig.mldsa.
	addPartner(t, ks)
	signed := signedFile(t, ks)
	second := signed + SigExtension + PartnerSigExtension
	if _, err := (SigningKey{}).SignFile(signed, ""); err == nil {
		t.Fatal("empty SigningKey succeeded")
	}
	if _, err := os.Lstat(second); err != nil {
		t.Fatalf("failed SignFile removed existing ML-DSA signature: %v", err)
	}
	// A damaged own agent (missing id_ed25519.pub while id_mldsa87.pub exists) must
	// never fall through to an Ed25519-only trusted key of the same name.
	fallback := partnerStore(t)
	addPartner(t, fallback)
	other := partnerStore(t)
	if err := fallback.TrustKey(testSigner, other.PublicKeyPath(testSigner)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(fallback.PublicKeyPath(testSigner)); err != nil {
		t.Fatal(err)
	}
	if key, err := fallback.ResolveVerifyKey(testSigner); err == nil {
		t.Fatalf("damaged own agent with partner fell through to trusted key: %+v", key)
	}
	// The public half is written last. A leftover private half, with both
	// public files gone, is the same incomplete agent and must not verify
	// as the trusted Ed25519-only key.
	if err := os.Remove(fallback.PartnerPublicKeyPath(testSigner)); err != nil {
		t.Fatal(err)
	}
	if key, err := fallback.ResolveVerifyKey(testSigner); err == nil {
		t.Fatalf("leftover ML-DSA private key fell through to trusted key: %+v", key)
	}
}

func TestGenerateRefusesToOverwriteExistingMLDSAKeyWithoutForce(t *testing.T) {
	ks := partnerStore(t)
	addPartner(t, ks)
	privatePath := ks.PartnerPrivateKeyPath(testSigner)
	before, err := os.ReadFile(filepath.Clean(privatePath))
	if err != nil {
		t.Fatal(err)
	}
	// Remove only the Ed25519 private half, leaving the ML-DSA key material behind.
	edPrivPath, err := ks.PrivateKeyPath(testSigner)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(edPrivPath); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.GenerateAgent(testSigner); err == nil {
		t.Fatal("GenerateAgent overwrote existing ML-DSA key without --force")
	}
	if _, err := ks.GenerateAgentWithPartner(testSigner); err == nil {
		t.Fatal("GenerateAgentWithPartner overwrote existing ML-DSA key without --force")
	}
	after, err := os.ReadFile(filepath.Clean(privatePath))
	if err != nil || string(after) != string(before) {
		t.Fatalf("refused GenerateAgent changed existing ML-DSA key: %v", err)
	}
	if _, err := ks.ForceGenerateAgentWithPartner(testSigner); err != nil {
		t.Fatalf("ForceGenerateAgentWithPartner: %v", err)
	}
}

// A private key with no public half is damage, even when trusted_keys holds
// the matching public key. Signing and verifying must fail closed instead of
// using that trusted key.
func TestPrivateKeyOnlyDoesNotUseTrustedKey(t *testing.T) {
	ks := partnerStore(t)
	if err := ks.TrustKey(testSigner, ks.PublicKeyPath(testSigner)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(ks.PublicKeyPath(testSigner)); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.SignFile(testSigner, filepath.Join(t.TempDir(), "unused"), ""); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("SignFile = %v", err)
	}
	if key, err := ks.ResolveVerifyKey(testSigner); err == nil {
		t.Fatalf("private-only agent fell through to trusted key: %+v", key)
	}
}

// An interrupted replacement leaves the coherent pair in the backup directory
// and a partial active directory. The next read, keygen, or partner add
// recovers that pair before a missing-half error can apply.
func TestPendingBackupRecoversBeforeHalfErrors(t *testing.T) {
	plantPartial := func(t *testing.T, ks *Keystore) []byte {
		t.Helper()
		pubBefore, err := os.ReadFile(filepath.Clean(ks.PublicKeyPath(testSigner)))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(ks.agentDir(testSigner), ks.agentBackupDir(testSigner)); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(ks.agentDir(testSigner), 0o750); err != nil {
			t.Fatal(err)
		}
		partial, err := os.ReadFile(filepath.Clean(filepath.Join(ks.agentBackupDir(testSigner), publicKeyFile)))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(ks.PublicKeyPath(testSigner), partial, 0o600); err != nil {
			t.Fatal(err)
		}
		return pubBefore
	}
	assertRestored := func(t *testing.T, ks *Keystore, pubBefore []byte) {
		t.Helper()
		restored, err := os.ReadFile(filepath.Clean(ks.PublicKeyPath(testSigner)))
		if err != nil || string(restored) != string(pubBefore) {
			t.Fatalf("pending backup was not restored: %v", err)
		}
		if _, err := os.Lstat(ks.agentBackupDir(testSigner)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("backup still pending after recovery: %v", err)
		}
	}

	t.Run("read", func(t *testing.T) {
		ks := partnerStore(t)
		pubBefore := plantPartial(t, ks)
		if _, err := ks.LoadPublicKey(testSigner); err != nil {
			t.Fatalf("LoadPublicKey during pending backup: %v", err)
		}
		assertRestored(t, ks, pubBefore)
		if _, err := ks.GenerateAgent(testSigner); err == nil || !strings.Contains(err.Error(), "use --force to overwrite") {
			t.Fatalf("GenerateAgent after recovery = %v", err)
		}
	})

	t.Run("add partner", func(t *testing.T) {
		ks := partnerStore(t)
		pubBefore := plantPartial(t, ks)
		created, err := ks.AddPartner(testSigner)
		if err != nil || !created {
			t.Fatalf("AddPartner during pending backup = %v, %v", created, err)
		}
		assertRestored(t, ks, pubBefore)
		if key, err := ks.LoadSigningKey(testSigner); err != nil || key.Partner == nil {
			t.Fatalf("recovered agent has no ML-DSA partner: %v", err)
		}
	})

	t.Run("active directory absent", func(t *testing.T) {
		ks := partnerStore(t)
		pubBefore, err := os.ReadFile(filepath.Clean(ks.PublicKeyPath(testSigner)))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(ks.agentDir(testSigner), ks.agentBackupDir(testSigner)); err != nil {
			t.Fatal(err)
		}
		created, err := ks.AddPartner(testSigner)
		if err != nil || !created {
			t.Fatalf("AddPartner with only a backup = %v, %v", created, err)
		}
		assertRestored(t, ks, pubBefore)
	})

	t.Run("generate", func(t *testing.T) {
		ks := partnerStore(t)
		pubBefore := plantPartial(t, ks)
		if _, err := ks.GenerateAgentWithPartner(testSigner); err == nil || !strings.Contains(err.Error(), "use --force to overwrite") {
			t.Fatalf("GenerateAgentWithPartner during pending backup = %v", err)
		}
		assertRestored(t, ks, pubBefore)
	})

	t.Run("add partner refuses corrupt backup without creating empty agent dir", func(t *testing.T) {
		ks := partnerStore(t)
		backupDir := ks.agentBackupDir(testSigner)
		if err := os.Rename(ks.agentDir(testSigner), backupDir); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(backupDir, publicKeyFile), []byte("corrupt\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ks.AddPartner(testSigner); err == nil || !strings.Contains(err.Error(), "not a coherent key pair") {
			t.Fatalf("AddPartner with corrupt backup = %v", err)
		}
		if _, err := os.Lstat(ks.agentDir(testSigner)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("refused AddPartner left an empty agent directory: %v", err)
		}
	})
}

// groupReadableKeyMode is an intentionally over-broad mode for a private key file.
var (
	groupReadableKeyMode = os.FileMode(0o640)
	ownerDir             = os.FileMode(0o700)
)

// Damage every key file in every way. The error must name a repair, and the
// repair it names must work.
func TestDamagedKeyNamesARepairThatWorks(t *testing.T) {
	files := []string{privateKeyFile, publicKeyFile, partnerPrivateFile, partnerPublicFile}
	damage := map[string]func(t *testing.T, path, spare string){
		"missing": func(t *testing.T, path, _ string) { mustDo(t, os.Remove(path)) },
		"garbage": func(t *testing.T, path, _ string) { mustDo(t, os.WriteFile(path, []byte("{bad"), 0o600)) },
		"another key's": func(t *testing.T, path, spare string) {
			data, err := os.ReadFile(filepath.Clean(spare))
			mustDo(t, err, os.WriteFile(path, data, 0o600))
		},
		"dangling link": func(t *testing.T, path, _ string) { mustDo(t, os.Remove(path), os.Symlink(path+".gone", path)) },
		"outside link":  func(t *testing.T, path, spare string) { mustDo(t, os.Remove(path), os.Symlink(spare, path)) },
		"folder":        func(t *testing.T, path, _ string) { mustDo(t, os.Remove(path), os.Mkdir(path, 0o700)) },
	}
	do := map[string]func(k *Keystore, doc string) error{
		"sign":           func(k *Keystore, doc string) error { _, err := k.SignFile(testSigner, doc, ""); return err },
		"verify":         func(k *Keystore, _ string) error { _, err := k.ResolveVerifyKey(testSigner); return err },
		"keygen":         func(k *Keystore, _ string) error { _, err := k.GenerateAgent(testSigner); return err },
		"keygen --mldsa": func(k *Keystore, _ string) error { _, err := k.AddPartner(testSigner); return err },
	}
	for _, first := range files {
		for _, second := range append([]string{""}, files...) {
			for how, breakIt := range damage {
				for what, run := range do {
					if second != "" && (second <= first || what == "keygen") {
						continue
					}
					t.Run(strings.Join([]string{what, how, first, second}, "/"), func(t *testing.T) {
						if runtime.GOOS == "windows" && strings.HasSuffix(how, "link") {
							t.Skip("links need extra rights on Windows")
						}
						spare, k := NewKeystore(t.TempDir()), NewKeystore(t.TempDir())
						_, err := spare.GenerateAgentWithPartner(testSigner)
						mustDo(t, err)
						_, err = k.GenerateAgentWithPartner(testSigner)
						mustDo(t, err)
						// A trusted key with the same name must never stand in.
						mustDo(t, k.TrustKey(testSigner, spare.PublicKeyPath(testSigner)))
						original, err := os.ReadFile(k.PublicKeyPath(testSigner))
						mustDo(t, err)
						doc := filepath.Join(t.TempDir(), "doc")
						mustDo(t, os.WriteFile(doc, []byte("doc"), 0o600))
						for _, file := range []string{first, second} {
							if file != "" {
								breakIt(t, filepath.Join(k.agentDir(testSigner), file), filepath.Join(spare.agentDir(testSigner), file))
							}
						}

						err = run(k, doc)
						if err == nil {
							// Verifying needs no private half, keygen --mldsa can write a
							// lost public half, and signing and verifying have never
							// compared the Ed25519 halves.
							verify := what == "verify" && !strings.HasSuffix(first, ".pub") && !strings.HasSuffix(second, ".pub")
							rewrite := what == "keygen --mldsa" && how == "missing" && first == partnerPublicFile && second == ""
							edHalf := func(f string) bool { return f == "" || f == privateKeyFile || f == publicKeyFile }
							swapped := how == "another key's" && (what == "verify" || (what == "sign" && edHalf(first) && edHalf(second)))
							// Nothing on disk shows that both halves changed together.
							pair := second == first+".pub" && (how == "another key's" || (how == "missing" && first == partnerPrivateFile))
							if !verify && !rewrite && !swapped && !pair {
								t.Fatal("a damaged key was accepted")
							}
							if what == "verify" && !swapped && !pair {
								key, err := k.ResolveVerifyKey(testSigner)
								mustDo(t, err)
								if key.Partner == nil || EncodePublicKey(key.Ed25519) != string(original) {
									t.Fatal("verify used something other than the agent's own two keys")
								}
							}
							return
						}
						if errors.Is(err, os.ErrNotExist) {
							t.Fatalf("looks like an unknown agent: %v", err)
						}
						switch {
						case strings.Contains(err.Error(), "--mldsa to write it again"):
							if created, err := k.AddPartner(testSigner); err != nil || !created {
								t.Fatalf("--mldsa didn't work: %v", err)
							}
							if now, err := os.ReadFile(k.PublicKeyPath(testSigner)); err != nil || string(now) != string(original) {
								t.Fatalf("--mldsa changed the Ed25519 key: %v", err)
							}
						case strings.Contains(err.Error(), "--force can't replace it"):
							if _, err := k.ForceGenerateAgent(testSigner); err == nil {
								t.Fatal("--force would have worked")
							}
							return
						case strings.Contains(err.Error(), "--force to replace"):
							if _, err := k.ForceGenerateAgent(testSigner); err != nil {
								t.Fatalf("--force didn't work: %v", err)
							}
						default:
							t.Fatalf("no repair: %v", err)
						}
						if algs, err := k.SignFile(testSigner, doc, ""); err != nil || !strings.Contains(algs, "ml-dsa") {
							t.Fatalf("after the repair: %q, %v", algs, err)
						}
					})
				}
			}
		}
	}
}

func mustDo(t *testing.T, errs ...error) {
	t.Helper()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
}

// Mixed damage (missing ML-DSA public key plus another broken half), permission
// denials, directory/backup symlink escapes, and plain Ed25519-only repairs.
func TestDamagedKeyEdgeStatesAndRepairs(t *testing.T) {
	wrongPurposePath := filepath.Join(t.TempDir(), "other-purpose.key")
	if _, err := pqsig.GenerateKeyFile(wrongPurposePath, "posture-capsule-signing"); err != nil {
		t.Fatal(err)
	}
	wrongPurposeBytes, err := os.ReadFile(filepath.Clean(wrongPurposePath))
	if err != nil {
		t.Fatal(err)
	}

	t.Run("missing ML-DSA public half with second defect", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			needChmod  bool
			needLink   bool
			wantOwner  bool
			breakOther func(t *testing.T, k, spare *Keystore)
		}{
			{
				name: "corrupt lone ML-DSA private",
				breakOther: func(t *testing.T, k, _ *Keystore) {
					mustDo(t, os.WriteFile(k.PartnerPrivateKeyPath(testSigner), []byte("{bad"), 0o600))
				},
			},
			{
				name: "wrong purpose lone ML-DSA private",
				breakOther: func(t *testing.T, k, _ *Keystore) {
					mustDo(t, os.WriteFile(k.PartnerPrivateKeyPath(testSigner), wrongPurposeBytes, 0o600))
				},
			},
			{
				name:      "group readable lone ML-DSA private",
				needChmod: true,
				breakOther: func(t *testing.T, k, _ *Keystore) {
					mustDo(t, os.Chmod(k.PartnerPrivateKeyPath(testSigner), groupReadableKeyMode))
				},
			},
			{
				name:      "unreadable 0000 lone ML-DSA private",
				needChmod: true,
				wantOwner: true,
				breakOther: func(t *testing.T, k, _ *Keystore) {
					p := k.PartnerPrivateKeyPath(testSigner)
					mustDo(t, os.Chmod(p, 0o000))
					t.Cleanup(func() { _ = os.Chmod(p, 0o600) })
				},
			},
			{
				name:     "dangling link lone ML-DSA private",
				needLink: true,
				breakOther: func(t *testing.T, k, _ *Keystore) {
					p := k.PartnerPrivateKeyPath(testSigner)
					mustDo(t, os.Remove(p), os.Symlink(filepath.Join(t.TempDir(), "gone"), p))
				},
			},
			{
				name: "mismatched Ed25519 public half",
				breakOther: func(t *testing.T, k, spare *Keystore) {
					raw, err := os.ReadFile(filepath.Clean(spare.PublicKeyPath(testSigner)))
					mustDo(t, err, os.WriteFile(k.PublicKeyPath(testSigner), raw, 0o600))
				},
			},
			{
				name:     "escaped Ed25519 public symlink",
				needLink: true,
				breakOther: func(t *testing.T, k, spare *Keystore) {
					p := k.PublicKeyPath(testSigner)
					mustDo(t, os.Remove(p), os.Symlink(spare.PublicKeyPath(testSigner), p))
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if tc.needChmod {
					skipIfChmodCannotDeny(t)
				}
				if tc.needLink && runtime.GOOS == "windows" {
					t.Skip("links need extra rights on Windows")
				}
				spare, k := NewKeystore(t.TempDir()), NewKeystore(t.TempDir())
				_, err := spare.GenerateAgentWithPartner(testSigner)
				mustDo(t, err)
				_, err = k.GenerateAgentWithPartner(testSigner)
				mustDo(t, err)
				mustDo(t, k.TrustKey(testSigner, spare.PublicKeyPath(testSigner)))
				mustDo(t, os.Remove(k.PartnerPublicKeyPath(testSigner)))
				tc.breakOther(t, k, spare)

				doc := filepath.Join(t.TempDir(), "doc")
				mustDo(t, os.WriteFile(doc, []byte("doc"), 0o600))
				for _, call := range []struct {
					name string
					fn   func() error
				}{
					{"sign", func() error { _, err := k.SignFile(testSigner, doc, ""); return err }},
					{"verify", func() error { _, err := k.ResolveVerifyKey(testSigner); return err }},
					{"keygen", func() error { _, err := k.GenerateAgent(testSigner); return err }},
					{"keygen --mldsa", func() error { _, err := k.AddPartner(testSigner); return err }},
				} {
					err := call.fn()
					if err == nil {
						t.Fatalf("%s unexpectedly succeeded", call.name)
					}
					if errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrNoAgentKeyPair) {
						t.Fatalf("%s looks like an unknown agent: %v", call.name, err)
					}
					if strings.Contains(err.Error(), "--mldsa") {
						t.Fatalf("%s offered broken --mldsa repair: %v", call.name, err)
					}
					if tc.wantOwner {
						if !strings.Contains(err.Error(), "owns the agent's key files") {
							t.Fatalf("%s = %v, want owner permission guidance", call.name, err)
						}
					} else if !strings.Contains(err.Error(), "--force to replace") {
						t.Fatalf("%s = %v, want --force guidance", call.name, err)
					}
				}
				if !tc.wantOwner {
					if _, err := k.ForceGenerateAgent(testSigner); err != nil {
						t.Fatalf("ForceGenerateAgent: %v", err)
					}
					if algs, err := k.SignFile(testSigner, doc, ""); err != nil || !strings.Contains(algs, "ml-dsa") {
						t.Fatalf("after --force repair: %q, %v", algs, err)
					}
				}
			})
		}
	})

	t.Run("directory and backup boundary failures", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			needChmod bool
			needLink  bool
			wantOwner bool
			checkGen  bool
			setup     func(t *testing.T, k, spare *Keystore)
		}{
			{
				name:     "dangling agent dir symlink",
				needLink: true,
				checkGen: true,
				setup: func(t *testing.T, k, _ *Keystore) {
					mustDo(t, os.MkdirAll(filepath.Join(k.baseDir, agentsSubdir), dirPermission))
					mustDo(t, os.Symlink(filepath.Join(t.TempDir(), "gone"), k.agentDir(testSigner)))
				},
			},
			{
				name:     "outside empty agent dir symlink",
				needLink: true,
				checkGen: true,
				setup: func(t *testing.T, k, _ *Keystore) {
					mustDo(t, os.MkdirAll(filepath.Join(k.baseDir, agentsSubdir), dirPermission))
					mustDo(t, os.Symlink(t.TempDir(), k.agentDir(testSigner)))
				},
			},
			{
				name:     "inside empty agent dir symlink",
				needLink: true,
				checkGen: true,
				setup: func(t *testing.T, k, _ *Keystore) {
					empty := filepath.Join(k.baseDir, agentsSubdir, "empty-target")
					mustDo(t, os.MkdirAll(empty, dirPermission))
					mustDo(t, os.Symlink(empty, k.agentDir(testSigner)))
				},
			},
			{
				name:     "inside other agent dir symlink",
				needLink: true,
				checkGen: true,
				setup: func(t *testing.T, k, _ *Keystore) {
					_, err := k.GenerateAgentWithPartner("other-agent")
					mustDo(t, err)
					mustDo(t, os.Symlink(k.agentDir("other-agent"), k.agentDir(testSigner)))
				},
			},
			{
				name:     "outside agents dir symlink",
				needLink: true,
				checkGen: true,
				setup: func(t *testing.T, k, _ *Keystore) {
					mustDo(t, os.Symlink(t.TempDir(), filepath.Join(k.baseDir, agentsSubdir)))
				},
			},
			{
				name:     "inside agents dir symlink",
				needLink: true,
				checkGen: true,
				setup: func(t *testing.T, k, _ *Keystore) {
					realDir := filepath.Join(k.baseDir, "real-agents")
					mustDo(t, os.MkdirAll(realDir, dirPermission))
					mustDo(t, os.Symlink(realDir, filepath.Join(k.baseDir, agentsSubdir)))
				},
			},
			{
				name:     "dangling agents dir symlink",
				needLink: true,
				checkGen: true,
				setup: func(t *testing.T, k, _ *Keystore) {
					mustDo(t, os.Symlink(filepath.Join(t.TempDir(), "gone"), filepath.Join(k.baseDir, agentsSubdir)))
				},
			},
			{
				name:     "regular file at agent dir",
				checkGen: true,
				setup: func(t *testing.T, k, _ *Keystore) {
					mustDo(t, os.MkdirAll(filepath.Join(k.baseDir, agentsSubdir), dirPermission))
					mustDo(t, os.WriteFile(k.agentDir(testSigner), []byte("not a dir"), 0o600))
				},
			},
			{
				name:      "unsearchable 0000 agent dir",
				needChmod: true,
				wantOwner: true,
				checkGen:  true,
				setup: func(t *testing.T, k, _ *Keystore) {
					_, err := k.GenerateAgentWithPartner(testSigner)
					mustDo(t, err)
					dir := k.agentDir(testSigner)
					mustDo(t, os.Chmod(dir, 0o000))
					t.Cleanup(func() { _ = os.Chmod(dir, ownerDir) })
				},
			},
			{
				name:     "healthy active with outside backup symlink",
				needLink: true,
				setup: func(t *testing.T, k, _ *Keystore) {
					_, err := k.GenerateAgentWithPartner(testSigner)
					mustDo(t, err)
					mustDo(t, os.Symlink(t.TempDir(), k.agentBackupDir(testSigner)))
				},
			},
			{
				name:     "missing ML-DSA pub with outside backup symlink",
				needLink: true,
				setup: func(t *testing.T, k, _ *Keystore) {
					_, err := k.GenerateAgentWithPartner(testSigner)
					mustDo(t, err)
					mustDo(t, os.Remove(k.PartnerPublicKeyPath(testSigner)))
					mustDo(t, os.Symlink(t.TempDir(), k.agentBackupDir(testSigner)))
				},
			},
			{
				name:     "missing Ed25519 pub with coherent outside backup symlink",
				needLink: true,
				setup: func(t *testing.T, k, spare *Keystore) {
					_, err := k.GenerateAgentWithPartner(testSigner)
					mustDo(t, err)
					mustDo(t, os.Remove(k.PublicKeyPath(testSigner)))
					mustDo(t, os.Symlink(spare.agentDir(testSigner), k.agentBackupDir(testSigner)))
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if tc.needChmod {
					skipIfChmodCannotDeny(t)
				}
				if tc.needLink && runtime.GOOS == "windows" {
					t.Skip("links need extra rights on Windows")
				}
				spare, k := NewKeystore(t.TempDir()), NewKeystore(t.TempDir())
				_, err := spare.GenerateAgentWithPartner(testSigner)
				mustDo(t, err)
				mustDo(t, k.TrustKey(testSigner, spare.PublicKeyPath(testSigner)))
				tc.setup(t, k, spare)

				doc := filepath.Join(t.TempDir(), "doc")
				mustDo(t, os.WriteFile(doc, []byte("doc"), 0o600))
				calls := []struct {
					name string
					fn   func() error
				}{
					{"verify", func() error { _, err := k.ResolveVerifyKey(testSigner); return err }},
					{"sign", func() error { _, err := k.SignFile(testSigner, doc, ""); return err }},
					{"keygen --mldsa", func() error { _, err := k.AddPartner(testSigner); return err }},
				}
				if tc.checkGen {
					calls = append(calls, struct {
						name string
						fn   func() error
					}{"keygen", func() error { _, err := k.GenerateAgent(testSigner); return err }})
				}
				for _, call := range calls {
					err := call.fn()
					if err == nil {
						t.Fatalf("%s unexpectedly succeeded (possible trusted-key fallthrough)", call.name)
					}
					if errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrNoAgentKeyPair) {
						t.Fatalf("%s looks like an unknown agent: %v", call.name, err)
					}
					if call.name == "keygen --mldsa" && strings.Contains(tc.name, "backup") {
						// AddPartner returns recoverAgentTransaction's containment error directly.
						continue
					}
					if tc.wantOwner {
						if !strings.Contains(err.Error(), "owns the agent's key files") {
							t.Fatalf("%s = %v, want owner permission guidance", call.name, err)
						}
					} else if !strings.Contains(err.Error(), "--force can't replace it") {
						t.Fatalf("%s = %v, want '--force can't replace it'", call.name, err)
					}
				}
				if _, err := k.ForceGenerateAgent(testSigner); err == nil {
					t.Fatal("ForceGenerateAgent unexpectedly succeeded on unreplaceable boundary")
				}
			})
		}
	})

	t.Run("plain Ed25519 agent force repair does not add ML-DSA", func(t *testing.T) {
		k := partnerStore(t)
		pubPath := k.PublicKeyPath(testSigner)
		before, err := os.ReadFile(filepath.Clean(pubPath))
		mustDo(t, err)
		privPath, err := k.PrivateKeyPath(testSigner)
		mustDo(t, err, os.Remove(privPath))
		if _, err := k.GenerateAgent(testSigner); err == nil || !strings.Contains(err.Error(), "--force to replace") {
			t.Fatalf("GenerateAgent = %v", err)
		}
		if _, err := k.AddPartner(testSigner); err == nil || !strings.Contains(err.Error(), "--force to replace") {
			t.Fatalf("AddPartner = %v", err)
		}
		after, err := os.ReadFile(filepath.Clean(pubPath))
		if err != nil || string(after) != string(before) {
			t.Fatalf("refused keygen altered surviving Ed25519 pub: %v", err)
		}
		if _, err := k.ForceGenerateAgent(testSigner); err != nil {
			t.Fatalf("ForceGenerateAgent: %v", err)
		}
		if key, err := k.LoadSigningKey(testSigner); err != nil || key.Partner != nil {
			t.Fatalf("ForceGenerateAgent on plain agent = %+v, %v", key, err)
		}
	})
}

func TestConcurrentFirstKeygenNeverLooksDamaged(t *testing.T) {
	ks := NewKeystore(t.TempDir())
	for i := range 40 {
		name := "fresh-" + string(rune('a'+i%26)) + string(rune('0'+i/26))
		done := make(chan error, 1)
		go func() {
			_, err := ks.GenerateAgentWithPartner(name)
			done <- err
		}()
		for {
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("GenerateAgentWithPartner(%s): %v", name, err)
				}
				goto next
			default:
			}
			if key, err := ks.ResolveVerifyKey(name); err == nil {
				if key.Partner == nil {
					t.Fatalf("%s: observed Ed25519-only verify key during first keygen", name)
				}
			} else if !errors.Is(err, os.ErrNotExist) && !strings.Contains(err.Error(), "kept changing") {
				t.Fatalf("%s: ResolveVerifyKey returned damaged error during first keygen: %v", name, err)
			}
		}
	next:
	}
}

func TestPortableSwapNeverLooksDamagedOrUnknown(t *testing.T) {
	ks, spare := NewKeystore(t.TempDir()), NewKeystore(t.TempDir())
	_, err := spare.GenerateAgentWithPartner(testSigner)
	mustDo(t, err)
	_, err = ks.GenerateAgentWithPartner(testSigner)
	mustDo(t, err)
	mustDo(t, ks.TrustKey(testSigner, spare.PublicKeyPath(testSigner)))
	trustedPub, err := spare.LoadPublicKey(testSigner)
	mustDo(t, err)

	dir := ks.agentDir(testSigner)
	parent := filepath.Dir(dir)
	stageDir := ks.agentStageDir(testSigner)
	backupDir := ks.agentBackupDir(testSigner)
	lockPath := filepath.Join(parent, agentLockPrefix+testSigner)

	done := make(chan error, 1)
	go func() {
		for range 20 {
			err := withAgentLock(lockPath, func() error {
				if err := os.RemoveAll(stageDir); err != nil {
					return err
				}
				if err := os.Mkdir(stageDir, dirPermission); err != nil {
					return err
				}
				pub, priv, err := GenerateKeyPair()
				if err != nil {
					return err
				}
				if err := writeAgentKeyPair(stageDir, pub, priv); err != nil {
					return err
				}
				if err := writePartner(stageDir); err != nil {
					return err
				}
				return publishAgentDirectoryPortable(dir, stageDir, backupDir)
			})
			if err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	for {
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("portable swap: %v", err)
			}
			return
		default:
		}
		if key, err := ks.ResolveVerifyKey(testSigner); err == nil {
			if key.Partner == nil || key.Ed25519.Equal(trustedPub) {
				t.Fatalf("ResolveVerifyKey dropped partner or used trusted key during portable swap: %+v", key)
			}
		} else if !strings.Contains(err.Error(), "kept changing") {
			t.Fatalf("ResolveVerifyKey returned unexpected error during portable swap: %v", err)
		}
		if key, err := ks.LoadSigningKey(testSigner); err == nil {
			if key.Partner == nil {
				t.Fatal("LoadSigningKey dropped partner during portable swap")
			}
		} else if !strings.Contains(err.Error(), "kept changing") {
			t.Fatalf("LoadSigningKey returned unexpected error during portable swap: %v", err)
		}
		if _, err := ks.AddPartner(testSigner); err != nil {
			t.Fatalf("AddPartner returned unexpected error during portable swap: %v", err)
		}
	}
}
