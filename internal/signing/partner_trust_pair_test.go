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

func TestInterruptedTrustedPairRollbackKeepsPreviousPair(t *testing.T) {
	owner := partnerStore(t)
	addPartner(t, owner)
	verifier := NewKeystore(t.TempDir())
	if err := verifier.TrustKeys(testSigner, owner.PublicKeyPath(testSigner), owner.PartnerPublicKeyPath(testSigner)); err != nil {
		t.Fatal(err)
	}
	want, err := verifier.LoadTrustedVerifyKey(testSigner)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(verifier.baseDir, trustedSubdir)
	stage := filepath.Join(dir, agentStagePrefix+testSigner)
	if err := os.Mkdir(stage, dirPermission); err != nil {
		t.Fatal(err)
	}
	// Stop a publication after the first new pin is installed. The remaining
	// staged pin records that publication has not completed.
	partner, err := os.ReadFile(owner.PartnerPublicKeyPath(testSigner))
	if err != nil {
		t.Fatal(err)
	}
	if err := atomicWrite(filepath.Join(stage, partnerPublicFile), partner, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, pin := range []struct{ final, backup string }{
		{verifier.trustedKeyPath(testSigner), verifier.trustedBackupPath(testSigner, trustedPubSuffix)},
		{verifier.trustedPartnerPath(testSigner), verifier.trustedBackupPath(testSigner, trustedPartnerSuffix)},
	} {
		if err := os.Rename(pin.final, pin.backup); err != nil {
			t.Fatal(err)
		}
		// Reproduce a second interruption: rollback restored the old files,
		// but has not yet removed the unfinished publication stage.
		if err := restoreTrustedFile(pin.backup, pin.final); err != nil {
			t.Fatal(err)
		}
	}
	got, err := verifier.LoadTrustedVerifyKey(testSigner)
	if err != nil {
		t.Fatalf("restarting rollback lost the previous pair: %v", err)
	}
	if !coherentTrustedPair(got, want, want) {
		t.Fatal("restarting rollback changed the previous pair")
	}
}

func TestTrustedPairRecoveryCheckpoints(t *testing.T) {
	oldOwner := partnerStore(t)
	addPartner(t, oldOwner)
	newOwner := partnerStore(t)
	addPartner(t, newOwner)
	oldPair, err := oldOwner.ResolveVerifyKey(testSigner)
	if err != nil {
		t.Fatal(err)
	}
	newPair, err := newOwner.ResolveVerifyKey(testSigner)
	if err != nil {
		t.Fatal(err)
	}
	newEd, err := os.ReadFile(newOwner.PublicKeyPath(testSigner))
	if err != nil {
		t.Fatal(err)
	}
	newPartner, err := os.ReadFile(newOwner.PartnerPublicKeyPath(testSigner))
	if err != nil {
		t.Fatal(err)
	}
	for _, previous := range []string{"absent", "classical", "paired"} {
		t.Run(previous, func(t *testing.T) {
			for _, checkpoint := range []struct {
				name              string
				publication, undo int
				commitCleanup     int
			}{
				{name: "staged"},
				{name: "first-backup", publication: 1},
				{name: "both-backups", publication: 2},
				{name: "first-pin", publication: 3},
				{name: "both-pins", publication: 4},
				{name: "restored-first", publication: 3, undo: 1},
				{name: "restored-both", publication: 3, undo: 2},
				{name: "rollback-stage-removed", publication: 3, undo: 3},
				{name: "rollback-first-backup-removed", publication: 3, undo: 4},
				{name: "rollback-both-backups-removed", publication: 3, undo: 5},
				{name: "commit-first-backup-removed", publication: 4, commitCleanup: 1},
				{name: "commit-both-backups-removed", publication: 4, commitCleanup: 2},
			} {
				t.Run(checkpoint.name, func(t *testing.T) {
					store := NewKeystore(t.TempDir())
					switch previous {
					case "paired":
						if err := store.TrustKeys(testSigner, oldOwner.PublicKeyPath(testSigner), oldOwner.PartnerPublicKeyPath(testSigner)); err != nil {
							t.Fatal(err)
						}
					case "classical":
						if err := store.TrustKey(testSigner, oldOwner.PublicKeyPath(testSigner)); err != nil {
							t.Fatal(err)
						}
					}
					dir := filepath.Join(store.baseDir, trustedSubdir)
					stage := filepath.Join(dir, agentStagePrefix+testSigner)
					if err := os.MkdirAll(stage, dirPermission); err != nil {
						t.Fatal(err)
					}
					if err := writeTrustedPairFiles(stage, newEd, newPartner); err != nil {
						t.Fatal(err)
					}
					pins := []struct{ final, backup, staged string }{
						{store.trustedKeyPath(testSigner), store.trustedBackupPath(testSigner, trustedPubSuffix), filepath.Join(stage, publicKeyFile)},
						{store.trustedPartnerPath(testSigner), store.trustedBackupPath(testSigner, trustedPartnerSuffix), filepath.Join(stage, partnerPublicFile)},
					}
					for index, pin := range pins {
						if checkpoint.publication > index {
							if err := store.moveTrustedAside(pin.final, pin.backup); err != nil {
								t.Fatal(err)
							}
						}
					}
					for index, pin := range pins {
						if checkpoint.publication > index+2 {
							if err := os.Rename(pin.staged, pin.final); err != nil {
								t.Fatal(err)
							}
						}
						if checkpoint.undo > index {
							if err := restoreTrustedFile(pin.backup, pin.final); err != nil {
								t.Fatal(err)
							}
						}
					}
					if checkpoint.undo >= 3 {
						if previous == "absent" {
							if err := removeTrustedPin(pins[0].final); err != nil {
								t.Fatal(err)
							}
						}
						if err := os.RemoveAll(stage); err != nil {
							t.Fatal(err)
						}
					}
					for index, pin := range pins {
						if checkpoint.undo >= index+4 || checkpoint.commitCleanup > index {
							if err := removeTrustedPin(pin.backup); err != nil {
								t.Fatal(err)
							}
						}
					}
					want := oldPair
					if previous == "classical" {
						want.Partner = nil
					}
					if checkpoint.publication == 4 {
						want = newPair
					}
					for range 2 {
						got, err := store.LoadTrustedVerifyKey(testSigner)
						if previous == "absent" && checkpoint.publication < 4 {
							if err == nil {
								t.Fatal("unfinished first publication became trusted")
							}
							continue
						}
						if err != nil {
							t.Fatal(err)
						}
						if !coherentTrustedPair(got, want, want) {
							t.Fatal("recovery selected a changed or mixed record")
						}
					}
				})
			}
		})
	}
}
