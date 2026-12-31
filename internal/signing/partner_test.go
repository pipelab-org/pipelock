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
		if err := check(t, ks, path); !errors.Is(err, pqsig.ErrKey) {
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
	if _, err := ks.SignFile(testSigner, path, ""); err == nil || !strings.Contains(err.Error(), "incomplete key") {
		t.Fatalf("signed with a lone ML-DSA private half: %v", err)
	}
	if _, err := ks.ResolveVerifyKey(testSigner); err == nil || !strings.Contains(err.Error(), "incomplete key") {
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
	if _, err := ks.SignFile(testSigner, path, ""); err == nil || !strings.Contains(err.Error(), "incomplete key") {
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

func TestLostEd25519HalfNamesForce(t *testing.T) {
	const repair = "run pipelock keygen " + testSigner + " --force"
	ks := partnerStore(t)
	addPartner(t, ks)
	pub := ks.PublicKeyPath(testSigner)
	if err := os.Remove(pub); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.AddPartner(testSigner); err == nil || !strings.Contains(err.Error(), repair) {
		t.Fatalf("AddPartner = %v", err)
	}
	if _, err := ks.SignFile(testSigner, filepath.Join(t.TempDir(), "unused"), ""); err == nil || !strings.Contains(err.Error(), repair) {
		t.Fatalf("sign with no Ed25519 public key: %v", err)
	}
	if _, err := ks.ResolveVerifyKey(testSigner); err == nil || !strings.Contains(err.Error(), repair) {
		t.Fatalf("verify with no Ed25519 public key: %v", err)
	}
	ks = partnerStore(t)
	addPartner(t, ks)
	edPriv, err := ks.PrivateKeyPath(testSigner)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(edPriv); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.SignFile(testSigner, filepath.Join(t.TempDir(), "unused"), ""); err == nil || !strings.Contains(err.Error(), repair) {
		t.Fatalf("sign with no Ed25519 private key: %v", err)
	}
	if _, err := ks.ForceGenerateAgent(testSigner); err != nil {
		t.Fatalf("ForceGenerateAgent: %v", err)
	}
	if key, err := ks.LoadSigningKey(testSigner); err != nil || key.Partner == nil {
		t.Fatalf("keygen --force left no ML-DSA partner: %v", err)
	}
}

func TestMissingKeyHalfMatrix(t *testing.T) {
	const (
		forceRepair = "restore it from a backup, or run pipelock keygen " + testSigner + " --force to replace the agent's keys"
		mldsaRepair = "run pipelock keygen " + testSigner + " --mldsa to write it again without replacing keys"
	)

	// Missing id_mldsa87 (1 1 0 1): AddPartner and SignFile must both fail
	// closed and name backup + keygen --force, without altering existing sigs.
	t.Run("missing ML-DSA private half", func(t *testing.T) {
		ks := partnerStore(t)
		addPartner(t, ks)
		path := signedFile(t, ks)
		second := path + SigExtension + PartnerSigExtension
		sigBefore, err := os.ReadFile(filepath.Clean(second))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(ks.PartnerPrivateKeyPath(testSigner)); err != nil {
			t.Fatal(err)
		}
		if _, err := ks.AddPartner(testSigner); err == nil || !strings.Contains(err.Error(), forceRepair) {
			t.Fatalf("AddPartner = %v, want %q", err, forceRepair)
		}
		if _, err := ks.GenerateAgent(testSigner); err == nil || !strings.Contains(err.Error(), forceRepair) {
			t.Fatalf("GenerateAgent = %v, want %q", err, forceRepair)
		}
		if _, err := ks.SignFile(testSigner, path, ""); err == nil || !strings.Contains(err.Error(), forceRepair) {
			t.Fatalf("SignFile = %v, want %q", err, forceRepair)
		}
		sigAfter, err := os.ReadFile(filepath.Clean(second))
		if err != nil || string(sigAfter) != string(sigBefore) {
			t.Fatalf("refused sign altered existing ML-DSA signature: %v", err)
		}
		// Verification only needs both public keys and must keep requiring both signatures.
		if err := check(t, ks, path); err != nil {
			t.Fatalf("verify with both public keys failed: %v", err)
		}
		// Named repair restores a working dual-key agent.
		if _, err := ks.ForceGenerateAgent(testSigner); err != nil {
			t.Fatalf("ForceGenerateAgent: %v", err)
		}
		if key, err := ks.LoadSigningKey(testSigner); err != nil || key.Partner == nil {
			t.Fatalf("ForceGenerateAgent left no ML-DSA partner: %v", err)
		}
	})

	// Missing id_ed25519 on an Ed25519-only agent (0 1 0 0): GenerateAgent and
	// GenerateAgentWithPartner must refuse without --force and keep id_ed25519.pub intact.
	t.Run("missing Ed25519 private half on plain agent", func(t *testing.T) {
		ks := partnerStore(t)
		pubPath := ks.PublicKeyPath(testSigner)
		pubBefore, err := os.ReadFile(filepath.Clean(pubPath))
		if err != nil {
			t.Fatal(err)
		}
		edPriv, err := ks.PrivateKeyPath(testSigner)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(edPriv); err != nil {
			t.Fatal(err)
		}
		if _, err := ks.GenerateAgent(testSigner); err == nil || !strings.Contains(err.Error(), forceRepair) {
			t.Fatalf("GenerateAgent = %v, want %q", err, forceRepair)
		}
		if _, err := ks.GenerateAgentWithPartner(testSigner); err == nil || !strings.Contains(err.Error(), forceRepair) {
			t.Fatalf("GenerateAgentWithPartner = %v, want %q", err, forceRepair)
		}
		if _, err := ks.AddPartner(testSigner); err == nil || !strings.Contains(err.Error(), forceRepair) {
			t.Fatalf("AddPartner = %v, want %q", err, forceRepair)
		}
		pubAfter, err := os.ReadFile(filepath.Clean(pubPath))
		if err != nil || string(pubAfter) != string(pubBefore) {
			t.Fatalf("refused keygen overwrote surviving id_ed25519.pub: %v", err)
		}
		// ForceGenerateAgent replaces only the Ed25519 pair without adding an unexpected ML-DSA partner.
		if _, err := ks.ForceGenerateAgent(testSigner); err != nil {
			t.Fatalf("ForceGenerateAgent: %v", err)
		}
		if key, err := ks.LoadSigningKey(testSigner); err != nil || key.Partner != nil {
			t.Fatalf("ForceGenerateAgent on plain agent = %+v, %v", key, err)
		}
	})

	// Missing id_ed25519.pub on an Ed25519-only agent (1 0 0 0): must name
	// backup + --force and never fall through to trusted_keys.
	t.Run("missing Ed25519 public half on plain agent", func(t *testing.T) {
		ks := partnerStore(t)
		other := partnerStore(t)
		if err := ks.TrustKey(testSigner, other.PublicKeyPath(testSigner)); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(ks.PublicKeyPath(testSigner)); err != nil {
			t.Fatal(err)
		}
		if _, err := ks.SignFile(testSigner, filepath.Join(t.TempDir(), "unused"), ""); err == nil || !strings.Contains(err.Error(), forceRepair) {
			t.Fatalf("SignFile = %v, want %q", err, forceRepair)
		}
		if _, err := ks.ResolveVerifyKey(testSigner); err == nil || !strings.Contains(err.Error(), forceRepair) {
			t.Fatalf("ResolveVerifyKey = %v, want %q", err, forceRepair)
		}
		if _, err := ks.GenerateAgent(testSigner); err == nil || !strings.Contains(err.Error(), forceRepair) {
			t.Fatalf("GenerateAgent = %v, want %q", err, forceRepair)
		}
	})

	// Missing id_ed25519 and id_mldsa87.pub (0 1 1 0): verify must not suggest
	// keygen --mldsa (which fails without id_ed25519); it must name backup + --force.
	t.Run("missing Ed25519 private and ML-DSA public halves", func(t *testing.T) {
		ks := partnerStore(t)
		addPartner(t, ks)
		edPriv, err := ks.PrivateKeyPath(testSigner)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(edPriv); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(ks.PartnerPublicKeyPath(testSigner)); err != nil {
			t.Fatal(err)
		}
		if _, err := ks.ResolveVerifyKey(testSigner); err == nil || !strings.Contains(err.Error(), forceRepair) {
			t.Fatalf("ResolveVerifyKey = %v, want %q", err, forceRepair)
		}
		if _, err := ks.SignFile(testSigner, filepath.Join(t.TempDir(), "unused"), ""); err == nil || !strings.Contains(err.Error(), forceRepair) {
			t.Fatalf("SignFile = %v, want %q", err, forceRepair)
		}
		if _, err := ks.ForceGenerateAgent(testSigner); err != nil {
			t.Fatalf("ForceGenerateAgent: %v", err)
		}
		if key, err := ks.LoadSigningKey(testSigner); err != nil || key.Partner == nil {
			t.Fatalf("ForceGenerateAgent left no ML-DSA partner: %v", err)
		}
	})

	// Missing id_mldsa87.pub only (1 1 1 0): names the actual agent and states
	// keygen --mldsa rewrites the public half without replacing keys.
	t.Run("missing ML-DSA public half only", func(t *testing.T) {
		ks := partnerStore(t)
		addPartner(t, ks)
		path := signedFile(t, ks)
		if err := os.Remove(ks.PartnerPublicKeyPath(testSigner)); err != nil {
			t.Fatal(err)
		}
		if _, err := ks.SignFile(testSigner, path, ""); err == nil || !strings.Contains(err.Error(), mldsaRepair) {
			t.Fatalf("SignFile = %v, want %q", err, mldsaRepair)
		}
		if _, err := ks.ResolveVerifyKey(testSigner); err == nil || !strings.Contains(err.Error(), mldsaRepair) {
			t.Fatalf("ResolveVerifyKey = %v, want %q", err, mldsaRepair)
		}
		if _, err := ks.GenerateAgent(testSigner); err == nil || !strings.Contains(err.Error(), mldsaRepair) {
			t.Fatalf("GenerateAgent = %v, want %q", err, mldsaRepair)
		}
		if created, err := ks.AddPartner(testSigner); err != nil || !created {
			t.Fatalf("AddPartner repair = %v, %v", created, err)
		}
		if err := check(t, ks, path); err != nil {
			t.Fatalf("existing signature failed after non-destructive repair: %v", err)
		}
	})

	// Mismatched ML-DSA private key must also fail AddPartner instead of reporting
	// the agent already has a working ML-DSA key.
	t.Run("mismatched ML-DSA private half refuses AddPartner", func(t *testing.T) {
		ks := partnerStore(t)
		addPartner(t, ks)
		other := partnerStore(t)
		addPartner(t, other)
		foreignPriv, err := os.ReadFile(filepath.Clean(other.PartnerPrivateKeyPath(testSigner)))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(ks.PartnerPrivateKeyPath(testSigner), foreignPriv, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ks.AddPartner(testSigner); err == nil || !strings.Contains(err.Error(), "don't match") {
			t.Fatalf("AddPartner accepted mismatched ML-DSA private half: %v", err)
		}
	})
}

// A mismatched Ed25519 pair must not be told to run keygen --mldsa. That
// command refuses the pair and writes nothing, so the only repair that
// works is --force, and the error has to say that it replaces keys.
func TestMismatchedEd25519DoesNotOfferBrokenMLDSARepair(t *testing.T) {
	const forceRepair = "run pipelock keygen " + testSigner + " --force to replace the agent's keys"
	ks := partnerStore(t)
	addPartner(t, ks)
	other := partnerStore(t)
	foreignPub, err := os.ReadFile(filepath.Clean(other.PublicKeyPath(testSigner)))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ks.PublicKeyPath(testSigner), foreignPub, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(ks.PartnerPublicKeyPath(testSigner)); err != nil {
		t.Fatal(err)
	}
	edPriv, err := ks.PrivateKeyPath(testSigner)
	if err != nil {
		t.Fatal(err)
	}
	edBefore, err := os.ReadFile(filepath.Clean(edPriv))
	if err != nil {
		t.Fatal(err)
	}
	partnerBefore, err := os.ReadFile(filepath.Clean(ks.PartnerPrivateKeyPath(testSigner)))
	if err != nil {
		t.Fatal(err)
	}

	for _, call := range []struct {
		name string
		fn   func() error
	}{
		{"GenerateAgent", func() error { _, err := ks.GenerateAgent(testSigner); return err }},
		{"SignFile", func() error { _, err := ks.SignFile(testSigner, filepath.Join(t.TempDir(), "unused"), ""); return err }},
		{"ResolveVerifyKey", func() error { _, err := ks.ResolveVerifyKey(testSigner); return err }},
		{"AddPartner", func() error { _, err := ks.AddPartner(testSigner); return err }},
	} {
		t.Run(call.name, func(t *testing.T) {
			err := call.fn()
			if err == nil || !strings.Contains(err.Error(), forceRepair) {
				t.Fatalf("%s = %v, want %q", call.name, err, forceRepair)
			}
			if strings.Contains(err.Error(), "--mldsa") {
				t.Fatalf("%s offered keygen --mldsa, which cannot repair a mismatched Ed25519 pair: %v", call.name, err)
			}
		})
	}
	edAfter, err := os.ReadFile(filepath.Clean(edPriv))
	if err != nil || string(edAfter) != string(edBefore) {
		t.Fatalf("refused repair changed the Ed25519 private key: %v", err)
	}
	partnerAfter, err := os.ReadFile(filepath.Clean(ks.PartnerPrivateKeyPath(testSigner)))
	if err != nil || string(partnerAfter) != string(partnerBefore) {
		t.Fatalf("refused repair changed the ML-DSA private key: %v", err)
	}
	if _, err := os.Lstat(ks.PartnerPublicKeyPath(testSigner)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("refused repair wrote an ML-DSA public key: %v", err)
	}
	if _, err := ks.ForceGenerateAgent(testSigner); err != nil {
		t.Fatalf("ForceGenerateAgent: %v", err)
	}
	// A surviving ML-DSA file makes --force publish a new partner with the
	// new Ed25519 key. The command has to leave a pair that signs.
	if key, err := ks.LoadSigningKey(testSigner); err != nil || key.Partner == nil {
		t.Fatalf("ForceGenerateAgent left no usable key: %+v, %v", key, err)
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
var groupReadableKeyMode = os.FileMode(0o640)

// When id_mldsa87.pub is gone and the lone id_mldsa87 file itself cannot be
// loaded (corrupt, wrong purpose, bad permissions, or symlink), keygen --mldsa
// fails in writePartner and cannot repair the key. Callers must not promise
// --mldsa, must name backup/--force, and must not fall through to trusted_keys.
func TestDamagedLoneMLDSAPrivateDoesNotOfferBrokenMLDSARepair(t *testing.T) {
	const forceRepair = "run pipelock keygen " + testSigner + " --force to replace the agent's keys"
	wrongPurposePath := filepath.Join(t.TempDir(), "other-purpose.key")
	if _, err := pqsig.GenerateKeyFile(wrongPurposePath, "posture-capsule-signing"); err != nil {
		t.Fatal(err)
	}
	wrongPurposeBytes, err := os.ReadFile(filepath.Clean(wrongPurposePath))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		breakFn func(t *testing.T, ks *Keystore)
	}{
		{
			name: "corrupt json",
			breakFn: func(t *testing.T, ks *Keystore) {
				if err := os.WriteFile(ks.PartnerPrivateKeyPath(testSigner), []byte("{bad"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "wrong purpose",
			breakFn: func(t *testing.T, ks *Keystore) {
				if err := os.WriteFile(ks.PartnerPrivateKeyPath(testSigner), wrongPurposeBytes, 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "group readable",
			breakFn: func(t *testing.T, ks *Keystore) {
				if runtime.GOOS == "windows" {
					t.Skip("POSIX mode bits do not apply on Windows")
				}
				if err := os.Chmod(ks.PartnerPrivateKeyPath(testSigner), groupReadableKeyMode); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "dangling symlink",
			breakFn: func(t *testing.T, ks *Keystore) {
				path := ks.PartnerPrivateKeyPath(testSigner)
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join(t.TempDir(), "missing"), path); err != nil {
					t.Fatal(err)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ks := partnerStore(t)
			addPartner(t, ks)
			// Plant a trusted key of the same name to prove no fallthrough.
			other := partnerStore(t)
			if err := ks.TrustKey(testSigner, other.PublicKeyPath(testSigner)); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(ks.PartnerPublicKeyPath(testSigner)); err != nil {
				t.Fatal(err)
			}
			tc.breakFn(t, ks)

			for _, call := range []struct {
				name string
				fn   func() error
			}{
				{"GenerateAgent", func() error { _, err := ks.GenerateAgent(testSigner); return err }},
				{"SignFile", func() error { _, err := ks.SignFile(testSigner, filepath.Join(t.TempDir(), "unused"), ""); return err }},
				{"ResolveVerifyKey", func() error { _, err := ks.ResolveVerifyKey(testSigner); return err }},
			} {
				err := call.fn()
				if err == nil {
					t.Fatalf("%s unexpectedly succeeded", call.name)
				}
				if strings.Contains(err.Error(), "--mldsa") {
					t.Fatalf("%s offered broken --mldsa repair for damaged private half: %v", call.name, err)
				}
				if !strings.Contains(err.Error(), forceRepair) {
					t.Fatalf("%s = %v, want %q", call.name, err, forceRepair)
				}
			}
			addErr := func() error { _, err := ks.AddPartner(testSigner); return err }()
			if addErr == nil || errors.Is(addErr, os.ErrNotExist) || strings.Contains(addErr.Error(), "--mldsa") || !strings.Contains(addErr.Error(), forceRepair) {
				t.Fatalf("AddPartner = %v, want force repair and not os.ErrNotExist", addErr)
			}
			// Named repair (--force) restores a working dual-key agent.
			if _, err := ks.ForceGenerateAgent(testSigner); err != nil {
				t.Fatalf("ForceGenerateAgent: %v", err)
			}
			if key, err := ks.LoadSigningKey(testSigner); err != nil || key.Partner == nil {
				t.Fatalf("ForceGenerateAgent left no usable dual key: %+v, %v", key, err)
			}
		})
	}
}

// ed25519HalvesMatch must enforce keystore containment on id_ed25519.pub so a
// symlink escaping the keystore is rejected instead of offering keygen --mldsa
// (which AddPartner's loadLockedAgentPublic refuses).
func TestCheckLonePartnerPrivateRejectsEscapedEd25519PubSymlink(t *testing.T) {
	ks := partnerStore(t)
	addPartner(t, ks)
	if err := os.Remove(ks.PartnerPublicKeyPath(testSigner)); err != nil {
		t.Fatal(err)
	}
	edPub := ks.PublicKeyPath(testSigner)
	outside := filepath.Join(t.TempDir(), "outside_ed25519.pub")
	raw, err := os.ReadFile(filepath.Clean(edPub))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outside, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(edPub); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, edPub); err != nil {
		t.Fatal(err)
	}
	const forceRepair = "run pipelock keygen " + testSigner + " --force to replace the agent's keys"
	for _, call := range []struct {
		name string
		fn   func() error
	}{
		{"GenerateAgent", func() error { _, err := ks.GenerateAgent(testSigner); return err }},
		{"AddPartner", func() error { _, err := ks.AddPartner(testSigner); return err }},
	} {
		err = call.fn()
		if err == nil || errors.Is(err, os.ErrNotExist) || strings.Contains(err.Error(), "--mldsa") || !strings.Contains(err.Error(), "outside keystore") || !strings.Contains(err.Error(), forceRepair) {
			t.Fatalf("%s = %v, want outside-keystore containment and force repair", call.name, err)
		}
	}
	outsideBefore, err := os.ReadFile(filepath.Clean(outside))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ks.ForceGenerateAgent(testSigner); err != nil {
		t.Fatalf("ForceGenerateAgent: %v", err)
	}
	outsideAfter, err := os.ReadFile(filepath.Clean(outside))
	if err != nil || string(outsideAfter) != string(outsideBefore) {
		t.Fatalf("ForceGenerateAgent wrote through the escaped public key: %v", err)
	}
	if key, err := ks.LoadSigningKey(testSigner); err != nil || key.Partner == nil {
		t.Fatalf("ForceGenerateAgent left no usable dual key: %+v, %v", key, err)
	}
}

// A private ML-DSA file that cannot be read, while its public half is still
// there, must name backup or --force. keygen --mldsa cannot replace it, and
// the loader error must not match os.ErrNotExist.
func TestUnreadablePartnerPrivateWithPublicNamesForce(t *testing.T) {
	const forceRepair = "run pipelock keygen " + testSigner + " --force to replace the agent's keys"
	ks := partnerStore(t)
	addPartner(t, ks)
	other := partnerStore(t)
	if err := ks.TrustKey(testSigner, other.PublicKeyPath(testSigner)); err != nil {
		t.Fatal(err)
	}
	signed := signedFile(t, ks)
	privPath := ks.PartnerPrivateKeyPath(testSigner)
	if err := os.WriteFile(privPath, []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, call := range []struct {
		name string
		fn   func() error
	}{
		{"SignFile", func() error { _, err := ks.SignFile(testSigner, filepath.Join(t.TempDir(), "unused"), ""); return err }},
		{"AddPartner", func() error { _, err := ks.AddPartner(testSigner); return err }},
	} {
		err := call.fn()
		if err == nil || errors.Is(err, os.ErrNotExist) || strings.Contains(err.Error(), "--mldsa") || !strings.Contains(err.Error(), forceRepair) {
			t.Fatalf("%s = %v, want force repair and not os.ErrNotExist", call.name, err)
		}
	}
	after, err := os.ReadFile(filepath.Clean(privPath))
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != "{bad" {
		t.Fatalf("private key = %q, want the damaged bytes left in place", after)
	}
	key, err := ks.ResolveVerifyKey(testSigner)
	if err != nil || key.Partner == nil {
		t.Fatalf("readable public half = %+v, %v", key, err)
	}
	if _, err := key.LoadAndVerifyFile(signed, ""); err != nil {
		t.Fatalf("existing dual signature failed after the private half was damaged: %v", err)
	}
	if _, err := ks.ForceGenerateAgent(testSigner); err != nil {
		t.Fatalf("ForceGenerateAgent: %v", err)
	}
	if key, err := ks.LoadSigningKey(testSigner); err != nil || key.Partner == nil {
		t.Fatalf("ForceGenerateAgent left no usable dual key: %+v, %v", key, err)
	}
}
