// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package integrity

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/signing"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func TestNamedPipeIsReportedWithoutOpening(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "a.txt", "a")
	writeFile(t, dir, "pipe", "was a file")
	m := mustGenerate(t, dir)
	remove(t, dir, "pipe")
	pipe := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Skipf("named pipe unavailable: %v", err)
	}
	writeFile(t, dir, "a.txt", "changed")

	done := make(chan struct{})
	go func() {
		defer close(done)
		violations, err := Check(dir, m)
		if err != nil {
			t.Errorf("one unsupported entry must not hide the rest: %v", err)
			return
		}
		if len(violations) != 2 {
			t.Errorf("violations = %+v", violations)
		}
		for _, v := range violations {
			if v.Type != ViolationModified || v.Unrepresentable() != (v.Path == "pipe") {
				t.Errorf("unexpected violation %+v", v)
			}
		}
		if _, err := Generate(dir, nil); !errors.Is(err, errNotRegular) {
			t.Errorf("a baseline accepted a named pipe: %v", err)
		}
		if _, err := HashFile(pipe); !errors.Is(err, errNotRegular) {
			t.Errorf("HashFile on a named pipe: %v", err)
		}
	}()
	select {
	case <-done:
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("blocked on a named pipe")
	}
}

func TestGitMonitorSocketIsIgnoredOnlyInItsPlace(t *testing.T) {
	// A short path, because socket addresses are limited to about 100 bytes.
	dir, err := os.MkdirTemp("", "in")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	fakeGitDir(t, dir, ".git")
	m := mustGenerate(t, dir)
	listen := func(rel string) {
		l, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", filepath.Join(dir, rel))
		if err != nil {
			t.Skipf("unix socket unavailable: %v", err)
		}
		t.Cleanup(func() { _ = l.Close() })
	}
	listen(".git/fsmonitor--daemon.ipc")
	wantChanges(t, dir, m)
	listen("fsmonitor--daemon.ipc")
	wantChanges(t, dir, m, "added fsmonitor--daemon.ipc")
}

func TestGitHelpersFailClosedOnNamedPipe(t *testing.T) {
	dir := t.TempDir()
	pipe := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Skipf("named pipe unavailable: %v", err)
	}
	link := filepath.Join(dir, ".git")
	if err := os.Symlink("pipe", link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if !mayHoldReplaceRef(pipe) {
			t.Error("mayHoldReplaceRef returned false for a named pipe")
		}
		if !leadsOutside(dir, pipe, 0) {
			t.Error("leadsOutside returned false for a named pipe")
		}
		if !leadsOutside(dir, link, os.ModeSymlink) {
			t.Error("leadsOutside returned false for a symlink to a named pipe")
		}
	}()
	select {
	case <-done:
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("blocked on a named pipe")
	}
}

func TestLoadVerifiedDoesNotWaitOnASignaturePipe(t *testing.T) {
	for _, partner := range []bool{false, true} {
		t.Run(fmt.Sprintf("partner=%v", partner), func(t *testing.T) {
			ks := signing.NewKeystore(t.TempDir())
			if _, err := ks.GenerateAgent("tester"); err != nil {
				t.Fatal(err)
			}
			if partner {
				if _, err := ks.AddPartner("tester"); err != nil {
					t.Fatal(err)
				}
			}
			key, err := ks.ResolveVerifyKey("tester")
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), DefaultManifestFile)
			m := &Manifest{Version: ManifestVersion, Files: map[string]FileEntry{}}
			if err := m.Save(path); err != nil {
				t.Fatal(err)
			}
			if _, err := ks.SignFile("tester", path, ""); err != nil {
				t.Fatal(err)
			}
			pipe := path + signing.SigExtension
			if partner {
				pipe += signing.PartnerSigExtension
			}
			if err := os.Remove(pipe); err != nil {
				t.Fatal(err)
			}
			if err := syscall.Mkfifo(pipe, 0o600); err != nil {
				t.Skipf("named pipe unavailable: %v", err)
			}
			done := make(chan error, 1)
			go func() { _, err := LoadVerified(path, key); done <- err }()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("a named pipe was accepted as a signature")
				}
			case <-time.After(testwait.Deadline(5 * time.Second)):
				t.Fatal("blocked on a named pipe")
			}
		})
	}
}
