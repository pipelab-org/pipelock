// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package recorder

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func TestWindowsEvidencePresence(t *testing.T) {
	for _, mode := range []string{"shared", "exclusive"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "evidence-proxy-0.jsonl")
			const data = "{}\n"
			if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
			writer, err := os.OpenFile(path, os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = writer.Close() }()
			if mode == "shared" {
				if err := lockEvidenceFileForWrite(writer); err != nil {
					t.Fatal(err)
				}
				if alone, err := tryLockEvidenceFileForExpiry(writer); err != nil || alone {
					t.Fatalf("shared-to-exclusive probe must preserve shared lock: %t, %v", alone, err)
				}
			} else if locked, err := tryLockEvidenceFileForExpiry(writer); err != nil || !locked {
				t.Fatalf("exclusive: %t, %v", locked, err)
			}
			reader, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = reader.Close() }()
			if contents, err := io.ReadAll(reader); err != nil || string(contents) != data {
				t.Fatalf("live evidence must remain readable: %q, %v", contents, err)
			}
			if locked, err := tryLockEvidenceFileForExpiry(reader); err != nil || locked {
				t.Fatalf("expiry claimed live writer: %t, %v", locked, err)
			}
			if err := unlockEvidenceFile(writer); err != nil {
				t.Fatal(err)
			}
			if locked, err := tryLockEvidenceFileForExpiry(reader); err != nil || !locked {
				t.Fatalf("expiry after writer release: %t, %v", locked, err)
			}
			if err := unlockEvidenceFile(reader); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// The same binary serves as a separate process, so the test cannot pass on
// process-local bookkeeping alone. Stdin EOF asks for an orderly release.
func TestWindowsEvidenceLockProcess(t *testing.T) {
	mode := os.Getenv("PIPELOCK_TEST_EVIDENCE_LOCK_MODE")
	if mode == "" {
		return
	}
	path := os.Getenv("PIPELOCK_TEST_EVIDENCE_LOCK_PATH")
	var f *os.File
	var err error
	switch mode {
	case "group":
		f, err = acquireGroupOwner(path)
	case "writer":
		f, _, err = acquireEvidenceWriterCeremonyLock(path)
	default:
		t.Fatal("unknown lock mode")
	}
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintln(os.Stdout, "locked")
	_, _ = io.Copy(io.Discard, os.Stdin)
	if mode == "writer" {
		err = releaseEvidenceWriterLock(f)
	} else {
		err = errors.Join(unlockEvidenceFile(f), f.Close())
	}
	if err != nil {
		t.Fatal(err)
	}
}

func TestWindowsEvidenceCrossProcess(t *testing.T) {
	for _, mode := range []string{"group", "writer"} {
		for _, crash := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/crash=%t", mode, crash), func(t *testing.T) {
				dir := t.TempDir()
				// Old Windows folders need no migration or pre-created lock file.
				if err := os.WriteFile(filepath.Join(dir, "ordinary.txt"), []byte("old folder"), 0o600); err != nil {
					t.Fatal(err)
				}
				cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestWindowsEvidenceLockProcess$")
				cmd.Env = append(os.Environ(), "PIPELOCK_TEST_EVIDENCE_LOCK_MODE="+mode, "PIPELOCK_TEST_EVIDENCE_LOCK_PATH="+dir)
				cmd.Stderr = os.Stderr
				input, err := cmd.StdinPipe()
				if err != nil {
					t.Fatal(err)
				}
				output, err := cmd.StdoutPipe()
				if err != nil {
					t.Fatal(err)
				}
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				waited := false
				t.Cleanup(func() {
					if !waited {
						_ = cmd.Process.Kill()
						_ = cmd.Wait()
					}
				})
				ready, err := bufio.NewReader(output).ReadString('\n')
				if err != nil || ready != "locked\n" {
					t.Fatalf("child handshake %q: %v", ready, err)
				}
				probe := func() error {
					if mode == "group" {
						f, err := acquireGroupOwner(dir)
						if err == nil {
							err = errors.Join(unlockEvidenceFile(f), f.Close())
						}
						return err
					}
					lock, err := AcquireEvidenceCeremonyLock(dir)
					if err == nil {
						err = lock.Close()
					}
					return err
				}
				if err := probe(); err == nil {
					t.Fatal("second process claimed live owner's lock")
				}
				if mode == "writer" {
					path := filepath.Join(dir, DirectoryLockFileName)
					if err := os.Remove(path); err == nil {
						t.Fatal("deleted held coordination file")
					}
				}
				if crash {
					if err := cmd.Process.Kill(); err != nil {
						t.Fatal(err)
					}
				} else {
					_ = input.Close()
				}
				err = cmd.Wait()
				waited = true
				if !crash && err != nil {
					t.Fatal(err)
				}
				// Windows may release a dead process's locks asynchronously.
				// Refusal remains safe; poll only for this crash-recovery test.
				deadline := time.NewTimer(testwait.Deadline(5 * time.Second))
				defer deadline.Stop()
				tick := time.NewTicker(10 * time.Millisecond)
				defer tick.Stop()
				for {
					if err = probe(); err == nil {
						break
					}
					select {
					case <-deadline.C:
						t.Fatalf("lock not released after exit: %v", err)
					case <-tick.C:
					}
				}
			})
		}
	}
}

func TestWindowsDeferredJournalWriteProtection(t *testing.T) {
	if !isWriteProtected(&os.PathError{Op: "open", Path: "journal", Err: windows.ERROR_WRITE_PROTECT}) {
		t.Fatal("write-protected media should allow read-only inspection")
	}
	if isWriteProtected(windows.ERROR_SHARING_VIOLATION) {
		t.Fatal("sharing violation is not write protection")
	}
}

func TestWindowsEvidenceExpirySharesDelete(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence-proxy-0.raw.enc")
	if err := os.WriteFile(path, []byte("escrow"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	writer, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := lockEvidenceFileForWrite(writer); err != nil {
		_ = writer.Close()
		t.Fatal(err)
	}
	removed, err := removeExpiredEvidenceFile(path, time.Now().Add(-24*time.Hour))
	if removed || err != nil {
		t.Fatalf("expiry touched live file: %t, %v", removed, err)
	}
	if err := errors.Join(unlockEvidenceFile(writer), writer.Close()); err != nil {
		t.Fatal(err)
	}
	removed, err = removeExpiredEvidenceFile(path, time.Now().Add(-24*time.Hour))
	if !removed || err != nil {
		t.Fatalf("expiry failed after writer exit: %t, %v", removed, err)
	}
}

func TestWindowsEvidenceOldFolderAndLockDiscovery(t *testing.T) {
	dir := t.TempDir()
	// This is a legacy native shard, with no Windows ceremony sidecar as in
	// folders created before platform ownership locks were implemented.
	legacy := filepath.Join(dir, "evidence-old-windows-0.jsonl")
	if err := os.WriteFile(legacy, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := New(Config{Enabled: true, Dir: dir, RetentionDays: 1}, nil, nil)
	if err != nil {
		t.Fatalf("old evidence folder refused: %v", err)
	}
	defer func() { _ = r.Close() }()
	if err := RefuseReceiptDirectory(dir); err != nil {
		t.Fatalf("directory sidecar was classified as a receipt: %v", err)
	}
	path := filepath.Join(dir, DirectoryLockFileName)
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ExpireOldFiles(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("retention removed coordination file: %v", err)
	}
	if contents, err := os.ReadFile(legacy); err != nil || string(contents) != "{}\n" {
		t.Fatalf("old evidence changed: %q, %v", contents, err)
	}
}

// A segment is opened to append. That handle must still be able to carry the
// presence lock, or no evidence is written at all.
func TestWindowsEvidenceSegmentCarriesPresence(t *testing.T) {
	dir := t.TempDir()
	rec, err := New(Config{Enabled: true, Dir: dir}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close() })
	if err := rec.Record(Entry{SessionID: "proxy", Type: "test", Summary: "live"}); err != nil {
		t.Fatalf("record on a live segment: %v", err)
	}
	shards, err := filepath.Glob(filepath.Join(dir, "evidence-proxy-*.jsonl"))
	if err != nil || len(shards) != 1 {
		t.Fatalf("shards = %v, %v", shards, err)
	}
	if gone, err := EvidenceWriterGone(shards[0]); err != nil || gone {
		t.Fatalf("live writer reported gone: %t, %v", gone, err)
	}
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}
	if gone, err := EvidenceWriterGone(shards[0]); err != nil || !gone {
		t.Fatalf("closed writer still reported live: %t, %v", gone, err)
	}
}

// Optional evidence is found missing by this error alone.
func TestWindowsEvidenceMissingFileIsNotExist(t *testing.T) {
	directory, err := OpenEvidenceDirectory(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = directory.Close() }()
	if _, _, err := openEvidenceFileIn(directory, "absent.jsonl"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file = %v, want not-exist", err)
	}
	if err := os.WriteFile(filepath.Join(directory.Name(), "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := openWindowsRelative(directory, "file", true, true, "file"); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("file in place of a directory = %v, want a visible error", err)
	}
}

// A directory in an evidence file's place is a finding. Win32 calls it access
// denied, which would read as evidence that could not be inspected.
func TestWindowsEvidenceReplacedByDirectoryIsAFinding(t *testing.T) {
	directory, err := OpenEvidenceDirectory(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = directory.Close() }()
	if err := os.Mkdir(filepath.Join(directory.Name(), "shard.jsonl"), 0o750); err != nil {
		t.Fatal(err)
	}
	if _, _, err := openEvidenceFileIn(directory, "shard.jsonl"); err == nil || IsEvidenceUnavailable(err) || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("directory in place of a file = %v, want a finding", err)
	}
}

// Another start's probe holds the lock exclusively for a moment. A writer
// waits for it; an offline ceremony still refuses at once.
func TestWindowsEvidenceWriterWaitsForProbe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "writer.lock")
	open := func() *os.File {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		return f
	}
	probe, writer, ceremony := open(), open(), open()
	if locked, err := tryLockEvidenceFileForExpiry(probe); err != nil || !locked {
		t.Fatalf("probe lock: %t, %v", locked, err)
	}
	if err := tryLockEvidenceFileForCeremonyWrite(ceremony); !errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		t.Fatalf("ceremony presence during a probe = %v, want an immediate refusal", err)
	}
	// The probe keeps its lock until Windows confirms that the writer is stuck
	// inside the call, so a lock that fails at once can never pass.
	thread := make(chan windows.Handle, 1)
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		var self windows.Handle
		process := windows.CurrentProcess()
		if err := windows.DuplicateHandle(process, windows.CurrentThread(), process, &self, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
			done <- err
			return
		}
		thread <- self
		done <- lockEvidenceFileForWrite(writer)
	}()
	var blocked windows.Handle
	select {
	case blocked = <-thread:
		defer func() { _ = windows.CloseHandle(blocked) }()
	case err := <-done:
		t.Fatalf("writer thread handle: %v", err)
	}
	cancelBlockedCall := windows.NewLazySystemDLL("kernel32.dll").NewProc("CancelSynchronousIo")
	deadline := time.Now().Add(testwait.Deadline(10 * time.Second))
	for {
		if cancelled, _, _ := cancelBlockedCall.Call(uintptr(blocked)); cancelled != 0 {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("writer did not wait for the probe: %v", err)
		case <-time.After(time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatal("writer neither waited nor returned")
		}
	}
	if err := <-done; !errors.Is(err, windows.ERROR_OPERATION_ABORTED) {
		t.Fatalf("cancelled wait = %v, want an aborted call", err)
	}

	go func() { done <- lockEvidenceFileForWrite(writer) }()
	if err := unlockEvidenceFile(probe); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("writer after the probe: %v", err)
		}
	case <-time.After(testwait.Deadline(10 * time.Second)):
		t.Fatal("writer still waiting after the probe released its lock")
	}
}

// A junction needs no privilege to create, so it stands in for the symlink that
// a standard user can't make.
func TestWindowsEvidenceLockRefusesJunction(t *testing.T) {
	target, link := t.TempDir(), filepath.Join(t.TempDir(), "junction")
	if out, err := exec.CommandContext(t.Context(), "cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v: %s", err, out)
	}
	if lock, err := AcquireEvidenceCeremonyLock(link); err == nil {
		_ = lock.Close()
		t.Fatal("ceremony lock followed a junction")
	}
	if _, err := os.Lstat(filepath.Join(target, DirectoryLockFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("refused lock still touched the junction's target: %v", err)
	}
	lock, err := AcquireEvidenceCeremonyLock(target)
	if err != nil {
		t.Fatalf("control: the real directory must lock: %v", err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
}

// A link swapped in after the first look must open as the link, so the check on
// the opened file refuses it. Comparing identities can't catch it: Go resolves
// the earlier look by path, and by then the path leads to the same target.
func TestWindowsEvidenceReadHandleDoesNotFollowLink(t *testing.T) {
	dir := t.TempDir()
	target, link := filepath.Join(dir, "target"), filepath.Join(dir, "evidence-proxy-0.jsonl")
	if err := os.WriteFile(target, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	for path, wantErr := range map[string]error{target: nil, link: ErrEvidenceRefused} {
		before, err := os.Stat(path) // resolved, as if the link had arrived later
		if err != nil {
			t.Fatal(err)
		}
		f, err := openEvidenceReadHandle(path)
		if err != nil {
			t.Fatal(err)
		}
		opened, err := f.Stat()
		if err != nil {
			t.Fatal(err)
		}
		if err := checkOpenedEvidenceFile(before, opened); !errors.Is(err, wantErr) {
			t.Errorf("%s: check = %v, want %v", filepath.Base(path), err, wantErr)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
