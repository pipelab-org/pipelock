// Copyright 2027 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// trustRecoveryPairs returns two owners' keystores and the pairs they publish.
func trustRecoveryPairs(t *testing.T) (oldOwner, newOwner *Keystore, oldPair, newPair VerifyKey) {
	t.Helper()
	owners := [2]*Keystore{partnerStore(t), partnerStore(t)}
	var pairs [2]VerifyKey
	for i, owner := range owners {
		addPartner(t, owner)
		pair, err := owner.ResolveVerifyKey(testSigner)
		if err != nil {
			t.Fatal(err)
		}
		pairs[i] = pair
	}
	return owners[0], owners[1], pairs[0], pairs[1]
}

func trustPairFrom(t *testing.T, store, owner *Keystore) {
	t.Helper()
	if err := store.TrustKeys(testSigner, owner.PublicKeyPath(testSigner), owner.PartnerPublicKeyPath(testSigner)); err != nil {
		t.Fatal(err)
	}
}

// trustPreviousRecord gives store an Ed25519-only or a paired record.
func trustPreviousRecord(t *testing.T, store, owner *Keystore, pair VerifyKey, paired bool) VerifyKey {
	t.Helper()
	if paired {
		trustPairFrom(t, store, owner)
		return pair
	}
	if err := store.TrustKey(testSigner, owner.PublicKeyPath(testSigner)); err != nil {
		t.Fatal(err)
	}
	return VerifyKey{Ed25519: pair.Ed25519}
}

func stageTrustedPair(t *testing.T, store, owner *Keystore) string {
	t.Helper()
	stage := store.trustedStageDir(testSigner)
	if err := os.Mkdir(stage, dirPermission); err != nil {
		t.Fatal(err)
	}
	ed, err := os.ReadFile(owner.PublicKeyPath(testSigner))
	if err != nil {
		t.Fatal(err)
	}
	partner, err := os.ReadFile(owner.PartnerPublicKeyPath(testSigner))
	if err != nil {
		t.Fatal(err)
	}
	if err := writeTrustedPairFiles(stage, ed, partner); err != nil {
		t.Fatal(err)
	}
	return stage
}

// Removing an unused stage takes several steps. Stopping between them must
// leave the record that was never replaced.
func TestInterruptedStageCleanupKeepsPreviousRecord(t *testing.T) {
	oldOwner, newOwner, oldPair, _ := trustRecoveryPairs(t)
	for name, paired := range map[string]bool{"classical": false, "paired": true} {
		t.Run(name, func(t *testing.T) {
			store := NewKeystore(t.TempDir())
			want := trustPreviousRecord(t, store, oldOwner, oldPair, paired)
			stageTrustedPair(t, store, newOwner)
			stopped := errors.New("stopped")
			testPauseStageRemoval = func() error { return stopped }
			t.Cleanup(func() { testPauseStageRemoval = nil })
			if _, err := store.LoadTrustedVerifyKey(testSigner); !errors.Is(err, stopped) {
				t.Fatalf("cleanup was not interrupted: %v", err)
			}
			testPauseStageRemoval = nil
			got, err := store.LoadTrustedVerifyKey(testSigner)
			if err != nil {
				t.Fatalf("resuming cleanup lost the previous record: %v", err)
			}
			if !coherentTrustedPair(got, want, want) {
				t.Fatal("resuming cleanup changed the previous record")
			}
		})
	}
}

// A record can hold only its ML-DSA pin after an operator deletes the .pub
// file. Undoing a publication over it must not leave the new Ed25519 pin there.
func TestInterruptedPublicationOverLonePartnerRemovesNewPin(t *testing.T) {
	oldOwner, newOwner, _, _ := trustRecoveryPairs(t)
	store := NewKeystore(t.TempDir())
	trustPairFrom(t, store, oldOwner)
	if err := os.Remove(store.trustedKeyPath(testSigner)); err != nil {
		t.Fatal(err)
	}
	stage := stageTrustedPair(t, store, newOwner)
	if err := store.moveTrustedAside(store.trustedPartnerPath(testSigner), store.trustedBackupPath(testSigner, trustedPartnerSuffix)); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(stage, publicKeyFile), store.trustedKeyPath(testSigner)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.LoadTrustedVerifyKey(testSigner); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("err = %v, want the unfinished Ed25519 pin gone", err)
	}
	if !keyPathPresent(store.trustedPartnerPath(testSigner)) {
		t.Fatal("rollback lost the previous ML-DSA pin")
	}
}

func skipWithoutFileModes(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("file modes do not restrict access on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root ignores file modes")
	}
}

// Backups can outlive a publication that succeeded. A pin that can't be read
// at that moment is not evidence that the publication failed.
func TestUnreadableCommittedPinDoesNotRestoreSupersededPair(t *testing.T) {
	skipWithoutFileModes(t)
	oldOwner, newOwner, _, newPair := trustRecoveryPairs(t)
	store := NewKeystore(t.TempDir())
	trustPairFrom(t, store, newOwner)
	for _, left := range []struct{ source, backup string }{
		{oldOwner.PublicKeyPath(testSigner), store.trustedBackupPath(testSigner, trustedPubSuffix)},
		{oldOwner.PartnerPublicKeyPath(testSigner), store.trustedBackupPath(testSigner, trustedPartnerSuffix)},
	} {
		data, err := os.ReadFile(left.source)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(left.backup, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, pin := range []string{store.trustedKeyPath(testSigner), store.trustedPartnerPath(testSigner)} {
		if err := os.Chmod(pin, 0); err != nil {
			t.Fatal(err)
		}
		if _, err := store.LoadTrustedVerifyKey(testSigner); err == nil {
			t.Fatalf("%s: superseded pair was trusted", filepath.Base(pin))
		}
		if err := os.Chmod(pin, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := store.LoadTrustedVerifyKey(testSigner)
	if err != nil {
		t.Fatal(err)
	}
	if !coherentTrustedPair(got, newPair, newPair) {
		t.Fatal("committed pair was replaced by the superseded one")
	}
}

// makeReadOnly removes write permission from a directory and any lock file left
// in it, so the next reader can't create one.
func makeReadOnly(t *testing.T, dir string) {
	t.Helper()
	if err := os.Remove(filepath.Join(dir, agentLockPrefix+testSigner)); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil { // #nosec G302 -- a directory needs the search bit
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(dir, dirPermission); err != nil { // #nosec G302 -- restores the directory for cleanup
			t.Error(err)
		}
	})
}

// Verification only reads, so a keystore the verifier can't write must work.
func TestReadOnlyKeystoreStillVerifies(t *testing.T) {
	skipWithoutFileModes(t)
	oldOwner, _, oldPair, _ := trustRecoveryPairs(t)
	for _, tc := range []struct {
		name           string
		paired, agents bool
	}{
		{name: "classical"},
		{name: "paired", paired: true},
		{name: "classical beside agents", agents: true},
		{name: "paired beside agents", paired: true, agents: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := NewKeystore(t.TempDir())
			want := trustPreviousRecord(t, store, oldOwner, oldPair, tc.paired)
			if tc.agents {
				agents := filepath.Join(store.baseDir, agentsSubdir)
				if err := os.Mkdir(agents, dirPermission); err != nil {
					t.Fatal(err)
				}
				makeReadOnly(t, agents)
			}
			makeReadOnly(t, filepath.Join(store.baseDir, trustedSubdir))
			got, err := store.ResolveVerifyKey(testSigner)
			if err != nil {
				t.Fatal(err)
			}
			if !coherentTrustedPair(got, want, want) {
				t.Fatal("read-only keystore returned another record")
			}
			if pub, err := store.LoadTrustedKey(testSigner); err != nil || !pub.Equal(want.Ed25519) {
				t.Fatalf("LoadTrustedKey = %x, %v", pub, err)
			}
			if _, err := store.LoadTrustedVerifyKey("unknown"); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("unknown name: %v, want not found", err)
			}
		})
	}
}

// A reader that can't take the lock can't recover either. It must refuse what
// an unfinished publication left.
func TestReadOnlyKeystoreRefusesUnfinishedPublication(t *testing.T) {
	skipWithoutFileModes(t)
	oldOwner, newOwner, _, _ := trustRecoveryPairs(t)
	for name, leave := range map[string]func(*testing.T, *Keystore){
		"stage": func(t *testing.T, store *Keystore) { stageTrustedPair(t, store, newOwner) },
		"Ed25519 backup": func(t *testing.T, store *Keystore) {
			if err := os.WriteFile(store.trustedBackupPath(testSigner, trustedPubSuffix), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"ML-DSA backup": func(t *testing.T, store *Keystore) {
			if err := os.WriteFile(store.trustedBackupPath(testSigner, trustedPartnerSuffix), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			store := NewKeystore(t.TempDir())
			if err := store.TrustKey(testSigner, oldOwner.PublicKeyPath(testSigner)); err != nil {
				t.Fatal(err)
			}
			leave(t, store)
			makeReadOnly(t, filepath.Join(store.baseDir, trustedSubdir))
			_, err := store.LoadTrustedVerifyKey(testSigner)
			if err == nil || !strings.Contains(err.Error(), "unfinished") {
				t.Fatalf("err = %v, want a refusal that names the unfinished update", err)
			}
		})
	}
}

// The publication can also start while an unlocked reader is between its looks.
func TestReadOnlyKeystoreRefusesPublicationDuringRead(t *testing.T) {
	skipWithoutFileModes(t)
	oldOwner, newOwner, _, newPair := trustRecoveryPairs(t)
	store := NewKeystore(t.TempDir())
	trustPairFrom(t, store, oldOwner)
	dir := filepath.Join(store.baseDir, trustedSubdir)
	makeReadOnly(t, dir)
	reads := 0
	got, err := store.readTrustedRecord(testSigner, func() (VerifyKey, error) {
		reads++
		key, readErr := store.loadTrustedPins(testSigner)
		if reads == 2 {
			// The whole replacement lands between the two halves of the read
			// whose result would be returned.
			if err := os.Chmod(dir, dirPermission); err != nil { // #nosec G302 -- the publisher can write here
				t.Fatal(err)
			}
			trustPairFrom(t, store, newOwner)
			makeReadOnly(t, dir)
			after, afterErr := store.loadTrustedPins(testSigner)
			if afterErr != nil {
				t.Fatal(afterErr)
			}
			key.Partner = after.Partner
		}
		return key, readErr
	})
	if err != nil {
		t.Fatal(err)
	}
	if !coherentTrustedPair(got, newPair, newPair) {
		t.Fatalf("unlocked read returned a mixed or replaced pair after %d reads", reads)
	}
}
