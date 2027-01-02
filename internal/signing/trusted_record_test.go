// Copyright 2027 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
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

func skipWithoutFileModes(t *testing.T) {
	t.Helper()
	skipIfChmodCannotDeny(t)
}

// makeReadOnly removes write permission from a directory and any lock file left
// in it, as on a read-only mount that never held one.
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

// plantEarlierLayout leaves what the two-file layout could leave after a
// publication that replaced owner's pair.
func plantEarlierLayout(t *testing.T, store, owner *Keystore) {
	t.Helper()
	ed, err := os.ReadFile(owner.PublicKeyPath(testSigner))
	mustDo(t, err)
	partner, err := os.ReadFile(owner.PartnerPublicKeyPath(testSigner))
	mustDo(t, err)
	paths := store.earlierTrustedPaths(testSigner)
	mustDo(
		t,
		os.WriteFile(paths[0], partner, 0o600),
		os.Mkdir(paths[1], dirPermission),
		os.WriteFile(filepath.Join(paths[1], partnerPublicFile), partner, 0o600),
		os.WriteFile(paths[2], ed, 0o600),
		os.WriteFile(paths[3], partner, 0o600),
	)
}

// refusedByEveryReader calls each lookup twice, since a lookup must not repair
// its way into trusting something else.
func refusedByEveryReader(t *testing.T, store *Keystore) {
	t.Helper()
	for range 2 {
		if key, err := store.LoadTrustedVerifyKey(testSigner); err == nil {
			t.Fatalf("LoadTrustedVerifyKey trusted %x", key.Ed25519)
		}
		if key, err := store.ResolveVerifyKey(testSigner); err == nil {
			t.Fatalf("ResolveVerifyKey trusted %x", key.Ed25519)
		}
		if key, err := store.LoadTrustedKey(testSigner); err == nil || key != nil {
			t.Fatalf("LoadTrustedKey = %x, %v", key, err)
		}
	}
}

func readsAs(t *testing.T, store *Keystore, want VerifyKey) {
	t.Helper()
	for range 2 {
		got, err := store.LoadTrustedVerifyKey(testSigner)
		if err != nil {
			t.Fatal(err)
		}
		if !coherentTrustedPair(got, want, want) {
			t.Fatal("the record read isn't the one published")
		}
	}
	if pub, err := store.LoadTrustedKey(testSigner); err != nil || !pub.Equal(want.Ed25519) {
		t.Fatalf("LoadTrustedKey = %x, %v", pub, err)
	}
}

// After a publication succeeds, nothing that happens to its record can bring
// back the one it replaced, even with an older pair still on disk.
func TestDamagedTrustedRecordIsRefused(t *testing.T) {
	oldOwner, newOwner, _, newPair := trustRecoveryPairs(t)
	for name, paired := range map[string]bool{"classical": false, "paired": true} {
		for _, leftovers := range []bool{false, true} {
			publish := func(t *testing.T) (*Keystore, string) {
				t.Helper()
				store := NewKeystore(t.TempDir())
				trustPairFrom(t, store, oldOwner)
				mustDo(t, os.Remove(store.trustedKeyPath(testSigner)))
				trustPreviousRecord(t, store, newOwner, newPair, paired)
				if leftovers {
					plantEarlierLayout(t, store, oldOwner)
				}
				return store, store.trustedKeyPath(testSigner)
			}
			for how, damage := range map[string]func(t *testing.T, path string){
				"malformed": func(t *testing.T, path string) { mustDo(t, os.WriteFile(path, []byte("invalid-key\n"), 0o600)) },
				"empty":     func(t *testing.T, path string) { mustDo(t, os.WriteFile(path, nil, 0o600)) },
				"missing":   func(t *testing.T, path string) { mustDo(t, os.Remove(path)) },
				"directory": func(t *testing.T, path string) { mustDo(t, os.Remove(path), os.Mkdir(path, dirPermission)) },
				"unreadable": func(t *testing.T, path string) {
					skipWithoutFileModes(t)
					mustDo(t, os.Chmod(path, 0))
				},
				"truncated": func(t *testing.T, path string) {
					info, err := os.Stat(path)
					mustDo(t, err, os.Truncate(path, info.Size()-3))
				},
			} {
				title := name + "/" + how
				if leftovers {
					title += "/older pair on disk"
				}
				t.Run(title, func(t *testing.T) {
					store, path := publish(t)
					damage(t, path)
					refusedByEveryReader(t, store)
				})
			}
		}
	}
}

// A paired record cut short anywhere must never read as Ed25519 alone.
func TestShortenedPairIsNeverEd25519Only(t *testing.T) {
	_, _, pair, _ := trustRecoveryPairs(t)
	full := encodeTrustedPair(pair.Ed25519, pair.Partner)
	path := filepath.Join(t.TempDir(), "record")
	cuts := []int{len(full)}
	for size := 0; size < len(full); size++ {
		if size < 100 || size > len(full)-4 || size%211 == 0 {
			cuts = append(cuts, size)
		}
	}
	for _, size := range cuts {
		mustDo(t, os.WriteFile(path, full[:size], 0o600))
		file, err := os.Open(filepath.Clean(path))
		mustDo(t, err)
		got, err := decodeTrustedRecord(file)
		mustDo(t, file.Close())
		if whole := size >= len(full)-1; whole != (err == nil) {
			t.Fatalf("%d of %d bytes: %v", size, len(full), err)
		}
		if err == nil && !coherentTrustedPair(got, pair, pair) {
			t.Fatalf("%d of %d bytes read as another record", size, len(full))
		}
	}
}

// Publications that land while a reader has the record open can't mix with it.
// Two of them could make an unlocked read of two files return the same wrong
// pair twice.
func TestReaderSeesOnePublication(t *testing.T) {
	oldOwner, newOwner, oldPair, newPair := trustRecoveryPairs(t)
	store := NewKeystore(t.TempDir())
	trustPairFrom(t, store, oldOwner)
	file, err := os.Open(store.trustedKeyPath(testSigner))
	mustDo(t, err)
	defer func() { _ = file.Close() }()
	half := make([]byte, 64)
	if _, err := file.Read(half); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		// Windows refuses to replace an open file, so the writer fails instead.
		if err := store.TrustKeys(testSigner, newOwner.PublicKeyPath(testSigner), newOwner.PartnerPublicKeyPath(testSigner)); err != nil {
			readsAs(t, store, oldPair)
			return
		}
	} else {
		trustPairFrom(t, store, newOwner)
		trustPairFrom(t, store, oldOwner)
		trustPairFrom(t, store, newOwner)
	}
	if _, err := file.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	got, err := decodeTrustedRecord(file)
	if err != nil {
		t.Fatal(err)
	}
	if !coherentTrustedPair(got, oldPair, oldPair) {
		t.Fatal("a publication changed a record that was being read")
	}
	readsAs(t, store, newPair)
}

// Stopping before the rename leaves only a temporary file, however often it
// happens. The previous record stands and the next publication works.
func TestInterruptedPublicationKeepsPreviousRecord(t *testing.T) {
	oldOwner, newOwner, oldPair, newPair := trustRecoveryPairs(t)
	full := encodeTrustedPair(newPair.Ed25519, newPair.Partner)
	for _, previous := range []string{"absent", "classical", "paired"} {
		t.Run(previous, func(t *testing.T) {
			store := NewKeystore(t.TempDir())
			dir := filepath.Join(store.baseDir, trustedSubdir)
			mustDo(t, os.MkdirAll(dir, dirPermission))
			var want VerifyKey
			if previous != "absent" {
				want = trustPreviousRecord(t, store, oldOwner, oldPair, previous == "paired")
			}
			for i, written := range []int{0, 40, len(full) / 2, len(full)} {
				mustDo(t, os.WriteFile(filepath.Join(dir, ".tmp-"+strings.Repeat("1", i+1)), full[:written], 0o600))
				if previous == "absent" {
					refusedByEveryReader(t, store)
				} else {
					readsAs(t, store, want)
				}
			}
			names, err := store.ListTrusted()
			if err != nil || (len(names) == 0) != (previous == "absent") {
				t.Fatalf("trusted names = %q, %v", names, err)
			}
			trustPairFrom(t, store, newOwner)
			readsAs(t, store, newPair)
		})
	}
}

func TestFailedPublicationKeepsPreviousRecord(t *testing.T) {
	skipWithoutFileModes(t)
	oldOwner, newOwner, oldPair, newPair := trustRecoveryPairs(t)
	for name, paired := range map[string]bool{"classical": false, "paired": true} {
		t.Run(name, func(t *testing.T) {
			store := NewKeystore(t.TempDir())
			want := trustPreviousRecord(t, store, oldOwner, oldPair, paired)
			dir := filepath.Join(store.baseDir, trustedSubdir)
			// The lock file exists, so the writer gets as far as the record.
			mustDo(t, os.Chmod(dir, 0o500)) // #nosec G302 -- a directory needs the search bit
			t.Cleanup(func() { _ = os.Chmod(dir, dirPermission) })
			ed, partner := newOwner.PublicKeyPath(testSigner), newOwner.PartnerPublicKeyPath(testSigner)
			for range 2 {
				if err := store.TrustKeys(testSigner, ed, partner); !errors.Is(err, os.ErrPermission) {
					t.Fatalf("TrustKeys = %v, want a permission error", err)
				}
				readsAs(t, store, want)
			}
			mustDo(t, os.Chmod(dir, dirPermission))
			trustPairFrom(t, store, newOwner)
			readsAs(t, store, newPair)
		})
	}
}

// The two-file layout could stop with an Ed25519 pin whose ML-DSA key was still
// somewhere else. That is never Ed25519-only trust.
func TestEarlierLayoutNeedsTrustingAgain(t *testing.T) {
	oldOwner, newOwner, _, newPair := trustRecoveryPairs(t)
	for i, title := range []string{"partner file", "stage", "Ed25519 backup", "ML-DSA backup"} {
		t.Run(title, func(t *testing.T) {
			store := NewKeystore(t.TempDir())
			mustDo(t, store.TrustKey(testSigner, oldOwner.PublicKeyPath(testSigner)))
			left := store.earlierTrustedPaths(testSigner)[i]
			if title == "stage" {
				mustDo(t, os.Mkdir(left, dirPermission))
			} else {
				mustDo(t, os.WriteFile(left, nil, 0o600))
			}
			refusedByEveryReader(t, store)
			if err := store.TrustKey(testSigner, newOwner.PublicKeyPath(testSigner)); err == nil || !strings.Contains(err.Error(), "--mldsa-key") {
				t.Fatalf("TrustKey = %v, want the repair", err)
			}
			refusedByEveryReader(t, store)
			trustPairFrom(t, store, newOwner)
			readsAs(t, store, newPair)
			if keyPathPresent(left) {
				t.Fatalf("%s is still there", left)
			}
		})
	}
	t.Run("a paired record doesn't depend on them", func(t *testing.T) {
		store := NewKeystore(t.TempDir())
		trustPairFrom(t, store, newOwner)
		plantEarlierLayout(t, store, oldOwner)
		readsAs(t, store, newPair)
	})
}

func TestTrustKeyKeepsTheMLDSARequirement(t *testing.T) {
	oldOwner, newOwner, oldPair, newPair := trustRecoveryPairs(t)
	store := NewKeystore(t.TempDir())
	trustPairFrom(t, store, oldOwner)
	mustDo(t, store.TrustKey(testSigner, newOwner.PublicKeyPath(testSigner)))
	readsAs(t, store, VerifyKey{Ed25519: newPair.Ed25519, Partner: oldPair.Partner})

	// A damaged record can't say whether it required ML-DSA.
	path := store.trustedKeyPath(testSigner)
	mustDo(t, os.WriteFile(path, []byte("invalid-key\n"), 0o600))
	if err := store.TrustKey(testSigner, newOwner.PublicKeyPath(testSigner)); err == nil || !strings.Contains(err.Error(), "--mldsa-key") {
		t.Fatalf("TrustKey over a damaged record = %v", err)
	}
	refusedByEveryReader(t, store)
	trustPairFrom(t, store, newOwner)
	readsAs(t, store, newPair)

	mustDo(t, os.Remove(path), store.TrustKey(testSigner, newOwner.PublicKeyPath(testSigner)))
	readsAs(t, store, VerifyKey{Ed25519: newPair.Ed25519})
}

func TestTrustedRecordRefusesGroupWrite(t *testing.T) {
	skipWithoutFileModes(t)
	owner, _, pair, _ := trustRecoveryPairs(t)
	for name, paired := range map[string]bool{"classical": false, "paired": true} {
		t.Run(name, func(t *testing.T) {
			store := NewKeystore(t.TempDir())
			want := trustPreviousRecord(t, store, owner, pair, paired)
			path := store.trustedKeyPath(testSigner)
			mustDo(t, os.Chmod(path, 0o660)) // #nosec G302 -- the mode under test
			if _, err := store.LoadTrustedVerifyKey(testSigner); err == nil || !strings.Contains(err.Error(), "insecure permissions") {
				t.Fatalf("group-writable record: got %v, want a permission error", err)
			}
			refusedByEveryReader(t, store)
			if err := store.TrustKey(testSigner, owner.PublicKeyPath(testSigner)); err == nil {
				t.Fatal("TrustKey replaced a group-writable record")
			}
			mustDo(t, os.Chmod(path, 0o644)) // #nosec G302 -- a public key may be readable
			readsAs(t, store, want)
		})
	}
}

// Verification only reads, so a keystore the verifier can't write must work,
// whether or not lock files are there.
func TestReadOnlyKeystoreStillVerifies(t *testing.T) {
	skipWithoutFileModes(t)
	oldOwner, _, oldPair, _ := trustRecoveryPairs(t)
	for name, tc := range map[string]struct{ paired, agents, lock bool }{
		"classical":                          {},
		"paired":                             {paired: true},
		"classical beside agents":            {agents: true},
		"paired beside agents":               {paired: true, agents: true},
		"classical beside agents and a lock": {agents: true, lock: true},
		"paired beside agents and a lock":    {paired: true, agents: true, lock: true},
	} {
		t.Run(name, func(t *testing.T) {
			store := NewKeystore(t.TempDir())
			want := trustPreviousRecord(t, store, oldOwner, oldPair, tc.paired)
			if tc.agents {
				agents := filepath.Join(store.baseDir, agentsSubdir)
				mustDo(t, os.Mkdir(agents, dirPermission))
				makeReadOnly(t, agents)
				if tc.lock {
					mustDo(t, os.Chmod(agents, dirPermission))
					mustDo(t, os.WriteFile(filepath.Join(agents, agentLockPrefix+testSigner), nil, 0o400))
					mustDo(t, os.Chmod(agents, 0o500)) // #nosec G302 -- a directory needs the search bit
				}
			}
			makeReadOnly(t, filepath.Join(store.baseDir, trustedSubdir))
			got, err := store.ResolveVerifyKey(testSigner)
			if err != nil {
				t.Fatal(err)
			}
			if !coherentTrustedPair(got, want, want) {
				t.Fatal("read-only keystore returned another record")
			}
			readsAs(t, store, want)
			if _, err := store.LoadTrustedVerifyKey("unknown"); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("unknown name: %v, want not found", err)
			}
			if _, err := store.ResolveVerifyKey("unknown"); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("unknown name: %v, want not found", err)
			}
		})
	}
}

// A lock file created by a reader would belong to that reader, and could stop
// the keystore's owner from publishing.
func TestReadersCreateNothing(t *testing.T) {
	owner, _, _, _ := trustRecoveryPairs(t)
	store := NewKeystore(t.TempDir())
	_, err := store.GenerateAgent("other")
	mustDo(t, err)
	trustPairFrom(t, store, owner)
	mustDo(t, os.Remove(filepath.Join(store.baseDir, trustedSubdir, agentLockPrefix+testSigner)))
	list := func() []string {
		var paths []string
		mustDo(t, filepath.WalkDir(store.baseDir, func(path string, _ os.DirEntry, err error) error {
			paths = append(paths, path)
			return err
		}))
		return paths
	}
	before := list()
	for _, name := range []string{testSigner, "other", "unknown"} {
		_, _ = store.ResolveVerifyKey(name)
		_, _ = store.LoadTrustedVerifyKey(name)
		_, _ = store.LoadTrustedKey(name)
	}
	if after := list(); !slices.Equal(before, after) {
		t.Fatalf("reading changed the keystore:\n%q\n%q", before, after)
	}
}

func TestWriterNamesAnotherUsersLock(t *testing.T) {
	skipWithoutFileModes(t)
	owner, _, pair, _ := trustRecoveryPairs(t)
	store := NewKeystore(t.TempDir())
	trustPairFrom(t, store, owner)
	lock := filepath.Join(store.baseDir, trustedSubdir, agentLockPrefix+testSigner)
	mustDo(t, os.Chmod(lock, 0))
	if err := store.TrustKey(testSigner, owner.PublicKeyPath(testSigner)); err == nil || !strings.Contains(err.Error(), lock+". Run this as that user") {
		t.Fatalf("TrustKey = %v, want the lock file and a repair", err)
	}
	readsAs(t, store, pair)
}
