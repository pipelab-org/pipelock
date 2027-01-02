// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// A deep directory makes filepath.EvalSymlinks walk in userspace, so a rename
// of the agent directory can land between Lstat and that walk.
func keystoreInDeepTree(t *testing.T, depth int) *Keystore {
	t.Helper()
	dir := t.TempDir()
	for range depth {
		dir = filepath.Join(dir, "d")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return NewKeystore(dir)
}

func TestReadDuringDirectoryRenameDoesNotReportDamage(t *testing.T) {
	ks := keystoreInDeepTree(t, 80)
	spare := NewKeystore(t.TempDir())
	if _, err := ks.GenerateAgentWithPartner(testSigner); err != nil {
		t.Fatal(err)
	}
	if _, err := spare.GenerateAgent(testSigner); err != nil {
		t.Fatal(err)
	}
	if err := ks.TrustKey(testSigner, spare.PublicKeyPath(testSigner)); err != nil {
		t.Fatal(err)
	}
	trusted, err := spare.LoadPublicKey(testSigner)
	if err != nil {
		t.Fatal(err)
	}

	dir := ks.agentDir(testSigner)
	parent := filepath.Dir(dir)
	stageDir := ks.agentStageDir(testSigner)
	backupDir := ks.agentBackupDir(testSigner)
	lockPath := filepath.Join(parent, agentLockPrefix+testSigner)
	stop := make(chan struct{})
	swapErr := make(chan error, 1)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				swapErr <- nil
				return
			default:
			}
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
				swapErr <- err
				return
			}
		}
	}()
	var stopOnce sync.Once
	stopWriter := func() {
		stopOnce.Do(func() {
			close(stop)
			wg.Wait()
		})
	}
	defer stopWriter()

	deadline := time.Now().Add(2 * time.Second)
	var calls, stable int
	for time.Now().Before(deadline) {
		select {
		case err := <-swapErr:
			t.Fatalf("portable swap: %v", err)
		default:
		}
		calls++
		key, err := ks.ResolveVerifyKey(testSigner)
		if err != nil {
			if strings.Contains(err.Error(), "kept changing") {
				continue
			}
			t.Fatalf("ResolveVerifyKey during portable swap after %d calls: %v", calls, err)
		}
		stable++
		if key.Partner == nil || key.Ed25519.Equal(trusted) {
			t.Fatalf("dropped partner or used trusted key during swap: %+v", key)
		}
	}
	stopWriter()
	select {
	case err := <-swapErr:
		if err != nil {
			t.Fatalf("portable swap: %v", err)
		}
	default:
	}
	if stable < 1 {
		t.Fatalf("no stable read in %d calls", calls)
	}
	t.Logf("ResolveVerifyKey calls during portable swap: %d stable %d", calls, stable)
}

func TestResolveVerifyKeyDoesNotUseTrustedKeyWhileDirectoryIsRenamed(t *testing.T) {
	ks := NewKeystore(t.TempDir())
	own, err := ks.GenerateAgentWithPartner(testSigner)
	if err != nil {
		t.Fatal(err)
	}
	spare := NewKeystore(t.TempDir())
	if _, err := spare.GenerateAgent(testSigner); err != nil {
		t.Fatal(err)
	}
	if err := ks.TrustKey(testSigner, spare.PublicKeyPath(testSigner)); err != nil {
		t.Fatal(err)
	}
	trusted, err := spare.LoadPublicKey(testSigner)
	if err != nil {
		t.Fatal(err)
	}
	// Begin with no published agent. Between the first missing-key read and
	// the second directory observation, another publisher leaves a recoverable
	// backup. The reader must not use the same-name trusted key in that window.
	unpublished := filepath.Join(ks.baseDir, "unpublished")
	if err := os.Rename(ks.agentDir(testSigner), unpublished); err != nil {
		t.Fatal(err)
	}
	paused := false
	testPauseAgentAbsence = func(k *Keystore, name string) {
		paused = true
		backup := k.agentBackupDir(name)
		if _, statErr := os.Lstat(backup); statErr == nil {
			return
		}
		if renameErr := os.Rename(unpublished, backup); renameErr != nil {
			t.Errorf("move agent directory aside: %v", renameErr)
		}
	}
	t.Cleanup(func() { testPauseAgentAbsence = nil })

	key, err := ks.ResolveVerifyKey(testSigner)
	if !paused {
		t.Fatal("reader never reached the missing-key observation")
	}
	if err == nil && (key.Partner == nil || key.Ed25519.Equal(trusted) || !key.Ed25519.Equal(own)) {
		t.Fatalf("verification selected a trusted or partial key during the rename: %+v", key)
	}
	if err != nil && !strings.Contains(err.Error(), "kept changing") {
		t.Fatal(err)
	}
}

func TestKeystoreRootSymlinkStillGenerates(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("os.Symlink on Windows requires SeCreateSymbolicLinkPrivilege which non-admin shells lack")
	}
	realDir := t.TempDir()
	link := filepath.Join(t.TempDir(), "pipelock")
	if err := os.Symlink(realDir, link); err != nil {
		t.Fatal(err)
	}
	ks := NewKeystore(link)
	if _, err := ks.GenerateAgent(testSigner); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.ResolveVerifyKey(testSigner); err != nil {
		t.Fatal(err)
	}
	parent := filepath.Dir(link)
	parentLink := filepath.Join(t.TempDir(), "home")
	if err := os.Symlink(parent, parentLink); err != nil {
		t.Fatal(err)
	}
	nested := NewKeystore(filepath.Join(parentLink, filepath.Base(link), "nested"))
	if _, err := nested.GenerateAgent("bob"); err != nil {
		t.Fatalf("keystore under a symlinked parent: %v", err)
	}
}
