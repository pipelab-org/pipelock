// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestTrustKeysConcurrentPublicationKeepsPairs(t *testing.T) {
	ownerA := partnerStore(t)
	addPartner(t, ownerA)
	ownerB := partnerStore(t)
	addPartner(t, ownerB)
	pairA, err := ownerA.ResolveVerifyKey(testSigner)
	if err != nil {
		t.Fatal(err)
	}
	pairB, err := ownerB.ResolveVerifyKey(testSigner)
	if err != nil {
		t.Fatal(err)
	}
	verifier := NewKeystore(t.TempDir())
	if err := verifier.TrustKeys(testSigner, ownerA.PublicKeyPath(testSigner), ownerA.PartnerPublicKeyPath(testSigner)); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	publishErr := make(chan error, 2)
	start := make(chan struct{})
	publish := func(ed, partner string) {
		defer wg.Done()
		<-start
		for range 30 {
			if err := verifier.TrustKeys(testSigner, ed, partner); err != nil {
				publishErr <- err
				return
			}
		}
	}
	wg.Add(2)
	go publish(ownerA.PublicKeyPath(testSigner), ownerA.PartnerPublicKeyPath(testSigner))
	go publish(ownerB.PublicKeyPath(testSigner), ownerB.PartnerPublicKeyPath(testSigner))
	close(start)

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	reads, mixed := 0, 0
	for {
		select {
		case err := <-publishErr:
			t.Fatalf("TrustKeys: %v", err)
		case <-done:
			key, err := verifier.LoadTrustedVerifyKey(testSigner)
			if err != nil {
				t.Fatal(err)
			}
			if !coherentTrustedPair(key, pairA, pairB) {
				t.Fatalf("final trusted pair matches neither publisher: ed=%x", key.Ed25519)
			}
			if mixed > 0 {
				t.Fatalf("mixed Ed25519 and ML-DSA pins in %d of %d reads", mixed, reads)
			}
			if reads == 0 {
				t.Fatal("reader never observed a trusted pair")
			}
			return
		default:
		}
		key, err := verifier.LoadTrustedVerifyKey(testSigner)
		if err != nil {
			continue
		}
		reads++
		if !coherentTrustedPair(key, pairA, pairB) {
			mixed++
		}
	}
}

func TestRecoverTrustedFilesRestoresTornPair(t *testing.T) {
	ownerA := partnerStore(t)
	addPartner(t, ownerA)
	ownerB := partnerStore(t)
	addPartner(t, ownerB)
	verifier := NewKeystore(t.TempDir())
	if err := verifier.TrustKeys(testSigner, ownerA.PublicKeyPath(testSigner), ownerA.PartnerPublicKeyPath(testSigner)); err != nil {
		t.Fatal(err)
	}
	before, err := verifier.LoadTrustedVerifyKey(testSigner)
	if err != nil {
		t.Fatal(err)
	}
	edPath := verifier.trustedKeyPath(testSigner)
	partnerPath := verifier.trustedPartnerPath(testSigner)
	if err := os.Rename(edPath, verifier.trustedBackupPath(testSigner, trustedPubSuffix)); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(partnerPath, verifier.trustedBackupPath(testSigner, trustedPartnerSuffix)); err != nil {
		t.Fatal(err)
	}
	replacement, err := os.ReadFile(ownerB.PublicKeyPath(testSigner)) // #nosec G304 -- test-owned file
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(edPath, replacement, 0o600); err != nil {
		t.Fatal(err)
	}
	after, err := verifier.LoadTrustedVerifyKey(testSigner)
	if err != nil {
		t.Fatal(err)
	}
	if !after.Ed25519.Equal(before.Ed25519) || after.Partner == nil || !after.Partner.Equal(before.Partner) {
		t.Fatal("torn publication was not restored to the previous pair")
	}
}

func TestTrustKeysFailedPublicationKeepsPreviousPair(t *testing.T) {
	ownerA := partnerStore(t)
	addPartner(t, ownerA)
	ownerB := partnerStore(t)
	addPartner(t, ownerB)
	verifier := NewKeystore(t.TempDir())
	if err := verifier.TrustKeys(testSigner, ownerA.PublicKeyPath(testSigner), ownerA.PartnerPublicKeyPath(testSigner)); err != nil {
		t.Fatal(err)
	}
	before, err := verifier.LoadTrustedVerifyKey(testSigner)
	if err != nil {
		t.Fatal(err)
	}
	verifier.writeTrustedPair = func(dir string, ed25519Public, _ []byte) error {
		if err := atomicWrite(filepath.Join(dir, publicKeyFile), ed25519Public, 0o600); err != nil {
			return err
		}
		return errors.New("second pin write failed")
	}
	err = verifier.TrustKeys(testSigner, ownerB.PublicKeyPath(testSigner), ownerB.PartnerPublicKeyPath(testSigner))
	if err == nil {
		t.Fatal("expected publication to fail")
	}
	after, err := verifier.LoadTrustedVerifyKey(testSigner)
	if err != nil {
		t.Fatal(err)
	}
	if !after.Ed25519.Equal(before.Ed25519) || after.Partner == nil || before.Partner == nil || !after.Partner.Equal(before.Partner) {
		t.Fatal("failed publication replaced the previous trusted pair")
	}
}

func coherentTrustedPair(got, a, b VerifyKey) bool {
	match := func(want VerifyKey) bool {
		if !got.Ed25519.Equal(want.Ed25519) {
			return false
		}
		if got.Partner == nil || want.Partner == nil {
			return got.Partner == want.Partner
		}
		return got.Partner.Equal(want.Partner)
	}
	return match(a) || match(b)
}

func TestInterruptedFirstTrustedPairPublicationRefusesClassicalOnly(t *testing.T) {
	owner := partnerStore(t)
	addPartner(t, owner)
	verifier := NewKeystore(t.TempDir())
	dir := filepath.Join(verifier.baseDir, trustedSubdir)
	if err := verifier.prepareTrustedDir(dir); err != nil {
		t.Fatal(err)
	}
	stage := filepath.Join(dir, agentStagePrefix+testSigner)
	if err := os.Mkdir(stage, dirPermission); err != nil {
		t.Fatal(err)
	}
	ed, err := os.ReadFile(owner.PublicKeyPath(testSigner))
	if err != nil {
		t.Fatal(err)
	}
	companion, err := os.ReadFile(owner.PartnerPublicKeyPath(testSigner))
	if err != nil {
		t.Fatal(err)
	}
	// A first publication has no backups. The Ed25519 rename landed; the
	// companion rename has not happened, and its file remains in the stage.
	if err := atomicWrite(verifier.trustedKeyPath(testSigner), ed, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := atomicWrite(filepath.Join(stage, partnerPublicFile), companion, 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := verifier.LoadTrustedVerifyKey(testSigner)
	if err == nil {
		t.Fatalf("interrupted paired trust accepted: companion present=%v", key.Partner != nil)
	}
}
