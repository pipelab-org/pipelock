// Copyright 2027 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The directory rename is what publishes an agent's keys. A backup left beside a
// published key that was damaged later holds the key it replaced.
func TestDamagedAgentKeyDoesNotRestoreReplacedKey(t *testing.T) {
	files := []string{publicKeyFile, privateKeyFile}
	for how, damage := range map[string]func(t *testing.T, path string){
		"malformed": func(t *testing.T, path string) { mustDo(t, os.WriteFile(path, []byte("invalid-key\n"), 0o600)) },
		"missing":   func(t *testing.T, path string) { mustDo(t, os.Remove(path)) },
		"unreadable": func(t *testing.T, path string) {
			skipIfChmodCannotDeny(t)
			mustDo(t, os.Chmod(path, 0))
		},
		"another key's": func(t *testing.T, path string) {
			pub, priv := encodedPair(t)
			data := pub
			if filepath.Base(path) == privateKeyFile {
				data = priv
			}
			mustDo(t, os.WriteFile(path, data, 0o600))
		},
	} {
		for _, file := range files {
			t.Run(how+"/"+file, func(t *testing.T) {
				ks := NewKeystore(t.TempDir())
				_, err := ks.GenerateAgentWithPartner(testSigner)
				mustDo(t, err)
				replaced, err := ks.LoadPublicKey(testSigner)
				mustDo(t, err)
				active, backup := ks.agentDir(testSigner), ks.agentBackupDir(testSigner)
				mustDo(t, os.Rename(active, backup))
				newer := partnerStore(t)
				mustDo(t, os.CopyFS(active, os.DirFS(newer.agentDir(testSigner))))
				mustDo(t, os.Chmod(filepath.Join(active, privateKeyFile), 0o600), os.Chmod(filepath.Join(active, publicKeyFile), 0o600))
				damage(t, filepath.Join(active, file))

				for range 2 {
					if key, err := ks.ResolveVerifyKey(testSigner); err == nil {
						t.Fatalf("verified with a damaged or replaced key (replaced: %v)", key.Ed25519.Equal(replaced))
					} else if errors.Is(err, os.ErrNotExist) {
						t.Fatalf("looks like an unknown agent: %v", err)
					}
					if _, err := ks.LoadSigningKey(testSigner); err == nil {
						t.Fatal("signed with a damaged or replaced key")
					}
					if _, err := ks.GenerateAgent(testSigner); err == nil || !strings.Contains(err.Error(), "incomplete or damaged key") {
						t.Fatalf("GenerateAgent = %v", err)
					}
					if _, err := ks.AddPartner(testSigner); err == nil || !strings.Contains(err.Error(), "incomplete or damaged key") {
						t.Fatalf("AddPartner = %v", err)
					}
				}
				if !keyPairCoherentIn(backup) {
					t.Fatal("a refused read removed the backup")
				}

				// Replacing the key on purpose still works, and the partner that
				// only the backup holds still makes the new key a pair.
				if _, err := ks.ForceGenerateAgent(testSigner); err != nil {
					t.Fatalf("keygen --force: %v", err)
				}
				key, err := ks.ResolveVerifyKey(testSigner)
				if err != nil || key.Partner == nil || key.Ed25519.Equal(replaced) {
					t.Fatalf("after --force: partner %v, %v", key.Partner != nil, err)
				}
				if keyPathPresent(backup) {
					t.Fatal("--force left the replaced key's backup")
				}
			})
		}
	}
}

// An interrupted publication never renamed a new directory into place. Recovery
// restores the previous key from every state it can itself stop in.
func TestInterruptedAgentPublicationRestoresPreviousKey(t *testing.T) {
	for _, emptyDir := range []bool{false, true} {
		ks := partnerStore(t)
		addPartner(t, ks)
		want, err := ks.ResolveVerifyKey(testSigner)
		mustDo(t, err)
		mustDo(t, os.Rename(ks.agentDir(testSigner), ks.agentBackupDir(testSigner)))
		if emptyDir {
			mustDo(t, os.Mkdir(ks.agentDir(testSigner), dirPermission))
		}
		for range 2 {
			got, err := ks.ResolveVerifyKey(testSigner)
			if err != nil || !coherentTrustedPair(got, want, want) {
				t.Fatalf("empty directory %v: previous key not restored: %v", emptyDir, err)
			}
		}
	}
}

// A failed publication moves the agent's directory away and puts the same one
// back. Finding the same key before and after must not make its ML-DSA key look
// absent in between.
func TestMissingPartnerNeedsTheAgentDirectory(t *testing.T) {
	ks := partnerStore(t)
	addPartner(t, ks)
	dir, backup := ks.agentDir(testSigner), ks.agentBackupDir(testSigner)
	mustDo(t, os.Rename(dir, backup))
	public, err := ks.loadAgentPartnerPublic(testSigner)
	mustDo(t, os.Rename(backup, dir))
	if public != nil || !errors.Is(err, errConcurrentPublication) {
		t.Fatalf("partner lookup without the directory = %v, %v", public, err)
	}
	// The directory comes back between the two lookups.
	if err := ks.noLonePartner(testSigner); err == nil {
		t.Fatal("a paired agent was reported to have no partner")
	}
	plain := partnerStore(t)
	if public, err := plain.loadAgentPartnerPublic(testSigner); public != nil || err != nil {
		t.Fatalf("Ed25519-only agent = %v, %v", public, err)
	}
}

func TestCheckNoPartner(t *testing.T) {
	failed := errors.New("failed")
	for name, tc := range map[string]struct {
		files map[string]error
		want  string
	}{
		"Ed25519 only":          {files: map[string]error{publicKeyFile: nil}},
		"no keys":               {want: errConcurrentPublication.Error()},
		"lone private half":     {files: map[string]error{partnerPrivateFile: nil, publicKeyFile: nil}, want: "the ML-DSA public key is missing"},
		"public half came back": {files: map[string]error{partnerPublicFile: nil, publicKeyFile: nil}, want: errConcurrentPublication.Error()},
		"private unknown":       {files: map[string]error{partnerPrivateFile: failed}, want: "failed"},
		"public unknown":        {files: map[string]error{partnerPublicFile: failed}, want: "failed"},
		"Ed25519 unknown":       {files: map[string]error{publicKeyFile: failed}, want: "failed"},
	} {
		t.Run(name, func(t *testing.T) {
			err := checkNoPartner(func(file string) error {
				if err, ok := tc.files[file]; ok {
					return err
				}
				return os.ErrNotExist
			})
			if (err == nil) != (tc.want == "") || (err != nil && err.Error() != tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// Without a lock file no publication has started. One that starts during the
// look creates it, and the look no longer counts.
func TestAbsenceWithoutLockNoticesFirstPublication(t *testing.T) {
	ks := NewKeystore(t.TempDir())
	mustDo(t, os.Mkdir(filepath.Join(ks.baseDir, agentsSubdir), dirPermission))
	if absent, err := ks.confirmNoAgentKey(testSigner); err != nil || !absent {
		t.Fatalf("no agent = %v, %v", absent, err)
	}
	err := ks.withoutAgentPublication(testSigner, func() error {
		_, err := ks.GenerateAgentWithPartner(testSigner)
		return err
	})
	if !errors.Is(err, errConcurrentPublication) {
		t.Fatalf("err = %v, want the publication noticed", err)
	}
	if absent, err := ks.confirmNoAgentKey(testSigner); err != nil || absent {
		t.Fatalf("existing agent = %v, %v", absent, err)
	}
}

// A publisher that is stopped halfway has hidden the directory and holds the
// lock. A reader has to wait for it instead of using a trusted key.
func TestAbsenceWaitsForARunningPublication(t *testing.T) {
	ks := partnerStore(t)
	dir, stage, backup := ks.agentDir(testSigner), ks.agentStageDir(testSigner), ks.agentBackupDir(testSigner)
	lock := filepath.Join(filepath.Dir(dir), agentLockPrefix+testSigner)
	hidden, proceed, published := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		published <- withAgentLock(lock, func() error {
			pub, priv, err := GenerateKeyPair()
			if err != nil {
				return err
			}
			if err := errors.Join(os.Mkdir(stage, dirPermission), writeAgentKeyPair(stage, pub, priv)); err != nil {
				return err
			}
			calls := 0
			return publishAgentDirectoryPortableWithSync(dir, stage, backup, func(string) {
				if calls++; calls == 1 {
					close(hidden)
					<-proceed
				}
			})
		})
	}()
	<-hidden
	if keyPathPresent(dir) {
		t.Fatal("the directory is not hidden")
	}
	type result struct {
		absent bool
		err    error
	}
	looked := make(chan result, 1)
	go func() {
		absent, err := ks.confirmNoAgentKey(testSigner)
		looked <- result{absent, err}
	}()
	select {
	case got := <-looked:
		t.Fatalf("the look finished during a publication: %+v", got)
	default:
	}
	close(proceed)
	mustDo(t, <-published)
	if got := <-looked; got.absent || got.err != nil {
		t.Fatalf("look after the publication = %+v, want the new key found", got)
	}
}

func TestUnreadableLockIsNotAbsence(t *testing.T) {
	skipIfChmodCannotDeny(t)
	ks, spare := NewKeystore(t.TempDir()), partnerStore(t)
	mustDo(t, ks.TrustKey(testSigner, spare.PublicKeyPath(testSigner)))
	agents := filepath.Join(ks.baseDir, agentsSubdir)
	mustDo(t, os.Mkdir(agents, dirPermission), os.WriteFile(filepath.Join(agents, agentLockPrefix+testSigner), nil, 0))
	if _, err := ks.ResolveVerifyKey(testSigner); err == nil || !strings.Contains(err.Error(), "owns the agent's key files") {
		t.Fatalf("err = %v, want a refusal that names the owner", err)
	}
}

// A directory that can be searched but not listed still shows its files.
func TestUnlistableAgentDirectoryStillVerifies(t *testing.T) {
	skipIfChmodCannotDeny(t)
	for _, paired := range []bool{false, true} {
		ks := partnerStore(t)
		if paired {
			addPartner(t, ks)
		}
		dir := ks.agentDir(testSigner)
		mustDo(t, os.Chmod(dir, 0o100)) // #nosec G302 -- the mode under test
		t.Cleanup(func() { _ = os.Chmod(dir, ownerDir) })
		key, err := ks.ResolveVerifyKey(testSigner)
		if err != nil || (key.Partner != nil) != paired {
			t.Fatalf("paired %v: partner %v, %v", paired, key.Partner != nil, err)
		}
	}
}

// GenerateAgent and AddPartner hold the exclusive publication lock. On a
// searchable+writable but unlistable (0300) Ed25519-only directory, they must
// not re-acquire the lock shared and deadlock.
func TestUnlistableAgentDirectoryDoesNotDeadlockWriters(t *testing.T) {
	skipIfChmodCannotDeny(t)
	ks := partnerStore(t)
	dir := ks.agentDir(testSigner)
	mustDo(t, os.Chmod(dir, 0o300)) // #nosec G302 -- the mode under test
	t.Cleanup(func() { _ = os.Chmod(dir, ownerDir) })

	if _, err := ks.GenerateAgent(testSigner); err == nil || !strings.Contains(err.Error(), "keys already exist") {
		t.Fatalf("GenerateAgent on 0300 dir = %v, want keys already exist", err)
	}
	created, err := ks.AddPartner(testSigner)
	if err != nil || !created {
		t.Fatalf("AddPartner on 0300 dir = %v, %v; want created=true, nil", created, err)
	}
	key, err := ks.ResolveVerifyKey(testSigner)
	if err != nil || key.Partner == nil {
		t.Fatalf("ResolveVerifyKey after AddPartner on 0300 dir = partner:%v, %v", key.Partner != nil, err)
	}
}
