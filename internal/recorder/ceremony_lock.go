// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package recorder

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/luckyPipewrench/pipelock/internal/evidencename"
)

// ErrLegacyEvidenceFormat indicates that a legacy evidence path contains
// evidence claimed by the receipt-profile verifier.
var ErrLegacyEvidenceFormat = evidencename.ErrReceiptProfile

func legacyEvidenceFormatError(path string) error {
	return &fs.PathError{Op: "check evidence format", Path: path, Err: evidencename.UnsupportedReceiptProfile(true)}
}

// checkedEvidenceDirs counts, per evidence directory, the writer locks this
// process holds on a directory whose format it checked under such a lock.
//
// Switching a directory to another receipt format needs the exclusive form of
// that lock, so while a shared one is held continuously no writer can change
// the answer, and repeating the check would only reopen every retained log.
// Entries added by something that ignores the lock are outside this check,
// exactly as they are once a start has finished; offline verification reads
// every file and still refuses them.
var checkedEvidenceDirs struct {
	sync.Mutex
	held map[*os.File]os.FileInfo
}

// holdCheckedEvidenceDir credits a check of the directory at path to the locked
// directory. The check read it by path, so if another directory is there by
// now, the lock says nothing about what was read and nothing is credited.
func holdCheckedEvidenceDir(lock *os.File, dir os.FileInfo, path string) {
	if checked, err := os.Stat(filepath.Clean(path)); err != nil || !os.SameFile(checked, dir) {
		return
	}
	checkedEvidenceDirs.Lock()
	defer checkedEvidenceDirs.Unlock()
	if checkedEvidenceDirs.held == nil {
		checkedEvidenceDirs.held = make(map[*os.File]os.FileInfo)
	}
	checkedEvidenceDirs.held[lock] = dir
}

// releaseEvidenceWriterLock forgets the check before giving up the lock, so no
// caller can rely on it after an exclusive holder could have entered.
func releaseEvidenceWriterLock(lock *os.File) error {
	checkedEvidenceDirs.Lock()
	delete(checkedEvidenceDirs.held, lock)
	checkedEvidenceDirs.Unlock()
	return errors.Join(unlockEvidenceFile(lock), lock.Close())
}

func evidenceDirFormatHeld(dir os.FileInfo) bool {
	checkedEvidenceDirs.Lock()
	defer checkedEvidenceDirs.Unlock()
	for _, held := range checkedEvidenceDirs.held {
		if os.SameFile(held, dir) {
			return true
		}
	}
	return false
}

var tryAcquireEvidenceCeremonyLock = tryLockEvidenceFileForExpiry

// EvidenceCeremonyLock proves that no recorder is writing in an evidence
// directory and prevents a recorder from starting until the lock is released.
type EvidenceCeremonyLock struct {
	file *os.File
}

// AcquireEvidenceCeremonyLock takes exclusive, non-blocking ownership of an
// evidence directory for an offline receipt ceremony.
func AcquireEvidenceCeremonyLock(dir string) (*EvidenceCeremonyLock, error) {
	if !supportsEvidenceCeremonyLock() {
		return nil, errors.New("receipt ceremony locking is unsupported on this platform")
	}
	file, _, err := openEvidenceCeremonyLock(dir)
	if err != nil {
		return nil, err
	}
	locked, err := tryAcquireEvidenceCeremonyLock(file)
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("locking receipt ceremony: %w", err)
	}
	if !locked {
		_ = file.Close()
		return nil, errors.New("receipt ceremony requires a stopped recorder; evidence directory is still in use")
	}
	return &EvidenceCeremonyLock{file: file}, nil
}

// Close releases exclusive ceremony ownership.
func (l *EvidenceCeremonyLock) Close() error {
	if l == nil || l.file == nil {
		return nil
	}
	unlockErr := unlockEvidenceFile(l.file)
	closeErr := l.file.Close()
	l.file = nil
	return errors.Join(unlockErr, closeErr)
}

func acquireEvidenceWriterCeremonyLock(dir string) (*os.File, os.FileInfo, error) {
	if !supportsEvidenceCeremonyLock() {
		return nil, nil, checkLegacyEvidenceFormat(dir)
	}
	file, info, err := openEvidenceCeremonyLock(dir)
	if err != nil {
		return nil, nil, err
	}
	if err := tryLockEvidenceFileForCeremonyWrite(file); err != nil {
		_ = file.Close()
		return nil, nil, fmt.Errorf("locking recorder against receipt ceremonies: %w", err)
	}
	if err := creditOpenedEvidenceFormat(file, info, dir); err != nil {
		return nil, nil, errors.Join(err, unlockEvidenceFile(file), file.Close())
	}
	return file, info, nil
}

// creditOpenedEvidenceFormat credits a format check of the locked directory.
// The check reads that directory, not the path: a directory that takes the
// path after the lock is opened is a different directory and stays uncredited.
func creditOpenedEvidenceFormat(lock *os.File, info os.FileInfo, path string) error {
	if !evidenceDirFormatHeld(info) {
		if err := checkOpenedLegacyEvidenceFormat(lock, path); err != nil {
			return err
		}
	}
	holdCheckedEvidenceDir(lock, info, path)
	return nil
}

// checkOpenedLegacyEvidenceFormat applies checkLegacyEvidenceFormat to the
// directory lock already holds. The file is fresh from open; ReadDir consumes
// it, and nothing else lists this descriptor.
func checkOpenedLegacyEvidenceFormat(directory *os.File, path string) error {
	entries, err := directory.ReadDir(-1)
	if err != nil {
		return fmt.Errorf("checking legacy evidence directory format: %w", err)
	}
	slices.SortFunc(entries, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	asFS := make([]fs.DirEntry, len(entries))
	for i, entry := range entries {
		asFS[i] = entry
	}
	return refuseReceiptDirectoryEntriesOpened(path, asFS, EvidenceReadMode{}, nil, directory)
}

// checkLegacyEvidenceFormat refuses a legacy write into a directory that the
// receipt-profile verifier claims. It applies the claim rule of v3.ClaimsInput,
// which this package cannot import: any "*.receipt-vN.jsonl" name, and receipt
// content under a legacy candidate name. The rules live in evidencename so the
// two cannot drift; a parity test in receiptinput fails if the loops disagree.
//
// A directory that does not exist yet holds no v3 files; the caller's own open
// or create reports whether it can be used. A candidate file that cannot be read
// leaves the directory unclassified, which refuses the write rather than risk
// splitting one directory across formats.
func checkLegacyEvidenceFormat(dir string) error {
	resolved, err := filepath.EvalSymlinks(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("checking legacy evidence directory format: %w", err)
	}
	entries, err := os.ReadDir(resolved)
	if err != nil {
		return fmt.Errorf("checking legacy evidence directory format: %w", err)
	}
	return refuseReceiptDirectoryEntries(resolved, entries, EvidenceReadMode{})
}

func fileClaimsReceiptProfile(directory *os.File, name string) (bool, error) {
	file, _, err := openEvidenceFileIn(directory, name)
	if err != nil {
		return false, err
	}
	defer func() { _ = file.Close() }()
	return evidencename.ProbeReceiptContent(file)
}

// WithEvidenceWriterCeremonyLock runs one non-recorder evidence write under
// the same shared directory lock used by Recorder. An offline ceremony holding
// the exclusive lock makes this fail before fn can mutate the directory.
func WithEvidenceWriterCeremonyLock(dir string, fn func() error) (err error) {
	if fn == nil {
		return errors.New("evidence writer callback is required")
	}
	file, _, err := acquireEvidenceWriterCeremonyLock(dir)
	if err != nil {
		return err
	}
	if file == nil {
		return fn()
	}
	defer func() {
		recovered := recover()
		err = errors.Join(err, releaseEvidenceWriterLock(file))
		if recovered != nil {
			panic(recovered)
		}
	}()
	return fn()
}

func (r *Recorder) ensureEvidenceWriterCeremonyLock(dirInfo os.FileInfo) error {
	if !supportsEvidenceCeremonyLock() {
		return nil
	}
	if r.ceremonyLock != nil && r.ceremonyDir != nil &&
		dirInfo != nil && os.SameFile(dirInfo, r.ceremonyDir) {
		return nil
	}
	if err := r.releaseEvidenceWriterCeremonyLock(); err != nil {
		return fmt.Errorf("release stale receipt ceremony lock: %w", err)
	}
	lock, lockDirInfo, err := acquireEvidenceWriterCeremonyLock(r.cfg.Dir)
	if err != nil {
		return err
	}
	r.ceremonyLock = lock
	r.ceremonyDir = lockDirInfo
	return nil
}

func (r *Recorder) releaseEvidenceWriterCeremonyLock() error {
	if r.ceremonyLock == nil {
		return nil
	}
	err := releaseEvidenceWriterLock(r.ceremonyLock)
	r.ceremonyLock = nil
	r.ceremonyDir = nil
	return err
}

func openEvidenceCeremonyLock(dir string) (*os.File, os.FileInfo, error) {
	file, err := os.OpenFile(filepath.Clean(dir), os.O_RDONLY|evidenceReadNoFollowFlag, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("opening evidence directory for receipt ceremony lock: %w", err)
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, nil, fmt.Errorf("stat evidence directory for receipt ceremony lock: %w", err)
	}
	if !info.IsDir() {
		_ = file.Close()
		return nil, nil, errors.New("receipt ceremony lock target is not an evidence directory")
	}
	return file, info, nil
}
