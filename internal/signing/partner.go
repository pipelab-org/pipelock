// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/securefile"
)

const (
	// An agent's optional ML-DSA-87 partner key sits beside its Ed25519 key.
	partnerPrivateFile = "id_mldsa87"
	partnerPublicFile  = "id_mldsa87.pub"
	// A trusted agent's partner. It has no .pub extension because ListTrusted
	// reads every .pub file as an agent.
	trustedPartnerSuffix = ".mldsa87"

	partnerPurpose = "agent-file-signing"

	// PartnerSigExtension is appended to a .sig path for the ML-DSA signature.
	PartnerSigExtension = pqsig.Extension

	fileDomain = pqsig.Domain("pipelock file signature v1")
)

// VerifyKey is what the keystore trusts for one name. When it has a partner,
// both signatures are required. The keystore decides that, never the signed
// file, so deleting the second signature can't remove the check.
type VerifyKey struct {
	Ed25519 ed25519.PublicKey
	Partner *pqsig.PublicKey
}

// Algorithms names the signatures this key requires.
func (v VerifyKey) Algorithms() string {
	if v.Partner == nil {
		return "ed25519"
	}
	return "ed25519 and " + pqsig.Algorithm
}

// VerifyBytes checks data against the detached signature at sigPath and, when
// required, the one at sigPath + PartnerSigExtension.
func (v VerifyKey) VerifyBytes(data []byte, sigPath string) error {
	sig, err := LoadSignature(sigPath)
	if err != nil {
		return err
	}
	if len(v.Ed25519) != ed25519.PublicKeySize || !ed25519.Verify(v.Ed25519, data, sig) {
		return errors.New("signature verification failed")
	}
	return v.VerifyPartner(data, sigPath)
}

// VerifyPartner checks only the ML-DSA half, for a caller that has already
// checked the Ed25519 signature at sigPath. It passes when none is required.
func (v VerifyKey) VerifyPartner(data []byte, sigPath string) error {
	if v.Partner == nil {
		return nil
	}
	partnerPath := filepath.Clean(sigPath) + PartnerSigExtension
	file, err := securefile.Read(partnerPath, securefile.Options{MaxBytes: pqsig.MaxFileBytes})
	if err != nil {
		return fmt.Errorf("reading the ML-DSA signature this signer requires: %w", err)
	}
	if _, err := fileDomain.Verify([]*pqsig.PublicKey{v.Partner}, data, file, nil); err != nil {
		return fmt.Errorf("%s: %w", partnerPath, err)
	}
	return nil
}

// LoadAndVerifyFile returns the exact bytes that were verified. If sigPath is
// empty it defaults to path + SigExtension.
func (v VerifyKey) LoadAndVerifyFile(path, sigPath string) ([]byte, error) {
	if sigPath == "" {
		sigPath = path + SigExtension
	}
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("reading file to verify: %w", err)
	}
	if err := v.VerifyBytes(data, sigPath); err != nil {
		return nil, err
	}
	return data, nil
}

// ResolveVerifyKey looks up a name in the agent's own keys and then, only when
// this keystore has none for it, in the trusted keys. The partner comes from the
// same place as the Ed25519 key.
func (k *Keystore) ResolveVerifyKey(name string) (VerifyKey, error) {
	var key VerifyKey
	err := k.readAgentKey(name, func(pub ed25519.PublicKey) (err error) {
		key.Ed25519 = pub
		key.Partner, err = k.loadPartnerPublic(k.PartnerPublicKeyPath(name))
		if err != nil || key.Partner != nil {
			return err
		}
		return k.noLonePartner(name)
	})
	if errors.Is(err, os.ErrNotExist) {
		key, err = k.loadTrustedVerifyKey(name)
	}
	if err != nil {
		return VerifyKey{}, fmt.Errorf("loading public keys for agent %q: %w", name, err)
	}
	return key, nil
}

// LoadTrustedVerifyKey loads a trusted agent's public key and optional ML-DSA
// partner from trusted_keys without consulting the agent's own keys.
func (k *Keystore) LoadTrustedVerifyKey(name string) (VerifyKey, error) {
	key, err := k.loadTrustedVerifyKey(name)
	if err != nil {
		return VerifyKey{}, fmt.Errorf("loading trusted public keys for agent %q: %w", name, err)
	}
	return key, nil
}

func (k *Keystore) loadTrustedVerifyKey(name string) (VerifyKey, error) {
	return k.readTrustedRecord(name, func() (VerifyKey, error) { return k.loadTrustedPins(name) })
}

func (k *Keystore) loadTrustedPins(name string) (VerifyKey, error) {
	pub, err := k.loadTrustedEd25519(name)
	if err != nil {
		return VerifyKey{}, err
	}
	partner, err := k.loadPartnerPublic(k.trustedPartnerPath(name))
	if err != nil {
		return VerifyKey{}, err
	}
	return VerifyKey{Ed25519: pub, Partner: partner}, nil
}

// equal reports whether both keys require the same signatures.
func (v VerifyKey) equal(other VerifyKey) bool {
	if !v.Ed25519.Equal(other.Ed25519) || (v.Partner == nil) != (other.Partner == nil) {
		return false
	}
	return v.Partner == nil || v.Partner.Equal(other.Partner)
}

// errLockNotWritable marks a lock this process can't open for writing, as on a
// read-only mount or in a keystore that another user owns. Writers fail on it.
// Readers, which only need a consistent view, can check for one without it.
var errLockNotWritable = errors.New("the key lock is not writable")

func withKeystoreLock(path string, fn func() error) error {
	entered := false
	err := withAgentLock(path, func() error {
		entered = true
		return fn()
	})
	if err != nil && !entered && (errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EROFS)) {
		return fmt.Errorf("%w: %w", errLockNotWritable, err)
	}
	return err
}

// readTrustedRecord reads one trusted record under its lock. Without write
// access it can't lock or recover, so it accepts only a record that reads the
// same twice with no publication under way before, between or after. One
// publication can't fit in both reads, because it would show in between.
func (k *Keystore) readTrustedRecord(name string, read func() (VerifyKey, error)) (VerifyKey, error) {
	var key VerifyKey
	err := k.withTrustedRecord(name, func() (readErr error) {
		key, readErr = read()
		return readErr
	})
	if !errors.Is(err, errLockNotWritable) {
		return key, err
	}
	for range 3 {
		if pending, pendingErr := k.trustedPublicationPending(name); pendingErr != nil {
			return VerifyKey{}, pendingErr
		} else if pending {
			continue
		}
		first, firstErr := read()
		if pending, pendingErr := k.trustedPublicationPending(name); pendingErr != nil {
			return VerifyKey{}, pendingErr
		} else if pending {
			continue
		}
		second, secondErr := read()
		if pending, pendingErr := k.trustedPublicationPending(name); pendingErr != nil {
			return VerifyKey{}, pendingErr
		} else if pending {
			continue
		}
		if firstErr != nil && secondErr != nil {
			return VerifyKey{}, secondErr
		}
		if firstErr == nil && secondErr == nil && first.equal(second) {
			return second, nil
		}
	}
	return VerifyKey{}, fmt.Errorf("an update to the trusted keys for %q is in progress or unfinished; try again, or run pipelock trust again as a user who can write to the keystore", name)
}

// trustedPublicationPending reports anything a pair publication leaves until it
// is committed and cleaned up.
func (k *Keystore) trustedPublicationPending(name string) (bool, error) {
	for _, path := range []string{
		k.trustedStageDir(name),
		k.trustedBackupPath(name, trustedPubSuffix),
		k.trustedBackupPath(name, trustedPartnerSuffix),
	} {
		_, err := os.Lstat(path)
		if err == nil {
			return true, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	}
	return false, nil
}

// SigningKey is an agent's private key with its partner, if it has one. Callers
// sign with this instead of the Ed25519 key alone, so they can't leave one out.
type SigningKey struct {
	Ed25519 ed25519.PrivateKey
	Partner *pqsig.PrivateKey
}

// LoadSigningKey loads an agent's private keys.
func (k *Keystore) LoadSigningKey(name string) (SigningKey, error) {
	var key SigningKey
	err := k.readAgentKey(name, func(ed25519.PublicKey) error {
		var err error
		if key.Ed25519, err = k.LoadPrivateKey(name); err != nil {
			return missingHalf(err, "Ed25519 private")
		}
		key.Partner = nil
		public, err := k.loadPartnerPublic(k.PartnerPublicKeyPath(name))
		if err != nil {
			return err
		}
		if public == nil {
			return k.noLonePartner(name)
		}
		key.Partner, err = k.loadPartnerPrivate(k.PartnerPrivateKeyPath(name), public)
		return err
	})
	if err != nil {
		return SigningKey{}, fmt.Errorf("loading keys for agent %q: %w", name, err)
	}
	return key, nil
}

// testPauseAgentAbsence runs only from tests, after a missing public key was
// not yet explained by a publication and before that absence is trusted.
// It lets a test move the agent directory between those two observations.
var testPauseAgentAbsence func(*Keystore, string)

// readAgentKey reads an agent's own key and its partner as one. Regenerating a
// key swaps the whole directory, so a partner looked up during the swap could
// seem not to exist. A result counts only if the agent's Ed25519 key was there
// and the same before and after, with no swap under way.
func (k *Keystore) readAgentKey(name string, read func(ed25519.PublicKey) error) error {
	if err := ValidateAgentName(name); err != nil {
		return err
	}
	for range 3 {
		if dirErr := k.checkAgentDirs(name); dirErr != nil {
			if absentUnderfoot(dirErr) {
				continue
			}
			return k.damagedKey(name, dirErr)
		}
		before, err := k.LoadPublicKey(name)
		if err != nil {
			missing := errors.Is(err, os.ErrNotExist)
			if missing && (k.agentBackupPending(name) || errors.Is(err, errConcurrentPublication)) {
				continue
			}
			if missing {
				if testPauseAgentAbsence != nil {
					testPauseAgentAbsence(k, name)
				}
				if dirErr := k.checkAgentDirs(name); dirErr != nil {
					if absentUnderfoot(dirErr) {
						continue
					}
					return k.damagedKey(name, dirErr)
				}
				hasKey, keyErr := anyKeyFileIn(k.agentDir(name))
				if keyErr != nil {
					return k.damagedKey(name, keyErr)
				}
				if !hasKey {
					// The two looks above can straddle a directory rename. Absence
					// is decided again under the publication lock, which the
					// renamer holds for the whole swap. A symlink is still damage
					// from checkAgentDirs and never reaches this branch.
					absent, absentErr := k.confirmNoAgentKey(name)
					if errors.Is(absentErr, errConcurrentPublication) || absentUnderfoot(absentErr) {
						continue
					}
					if absentErr != nil {
						return k.damagedKey(name, absentErr)
					}
					if !absent {
						continue
					}
					return err // no such agent here, so the trusted keys may have it
				}
				if k.agentBackupPending(name) {
					continue
				}
				if _, statErr := os.Stat(k.PublicKeyPath(name)); statErr == nil {
					continue
				}
			}
			return k.damagedKey(name, missingHalf(err, "Ed25519 public"))
		}
		readErr := read(before)
		after, err := k.LoadPublicKey(name)
		if err == nil && after.Equal(before) && !k.agentBackupPending(name) {
			if readErr != nil {
				return k.damagedKey(name, readErr)
			}
			return nil
		}
	}
	return errors.New("the key kept changing while it was read; try again")
}

// ErrNoAgentKeyPair means this name has no key files and no recoverable
// backup. keygen --mldsa creates a new pair only in that case.
var ErrNoAgentKeyPair = errors.New("no key pair exists")

func noAgentKeyPair(name string) error {
	return fmt.Errorf("%w for agent %q", ErrNoAgentKeyPair, name)
}

// damagedKey reports an agent key that exists but can't be used, with a repair
// that works. Every such error goes through here. It carries text only: a wrapped
// os.ErrNotExist would look like an unknown agent, and a lookup would move on to
// a trusted key with the same name.
func (k *Keystore) damagedKey(name string, cause error) error {
	replaceErr := k.canReplaceAgent(name)
	lone, filesErr := k.checkAgentFiles(name)
	var repair string
	switch {
	case errors.Is(errors.Join(cause, replaceErr, filesErr), os.ErrPermission):
		repair = "run this as the user who owns the agent's key files"
	case replaceErr != nil:
		repair = fmt.Sprintf("restore it from a backup. keygen --force can't replace it: %s", replaceErr.Error())
	case lone && filesErr == nil:
		repair = fmt.Sprintf("run pipelock keygen %s --mldsa to write it again without replacing keys", name)
	default:
		repair = fmt.Sprintf("restore it from a backup, or run pipelock keygen %s --force to replace the agent's keys", name)
	}
	return fmt.Errorf("incomplete or damaged key for agent %q: %s; %s", name, cause.Error(), repair)
}

// checkAgentDirs verifies that existing agents/ and agents/<name> paths are
// real directories inside the keystore (catching symlinks, regular files,
// outside targets, and dangling links).
func (k *Keystore) checkAgentDirs(name string) error {
	dir := k.agentDir(name)
	for _, path := range []string{filepath.Dir(dir), dir} {
		info, err := os.Lstat(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
		// Classify the directory entry before resolving it. A symlink, including
		// one whose target is missing or stays inside the keystore, is damage.
		// A real directory that disappears during the walk is a rename, and
		// that error still carries os.ErrNotExist so readers can retry.
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("agent directory containment check: %q is a symlink", path)
		}
		if !info.IsDir() {
			return fmt.Errorf("agent path %q is not a directory", path)
		}
		if err := k.validateContainment(path); err != nil {
			return err
		}
	}
	return nil
}

// confirmNoAgentKey reports whether name has no key files of its own. It holds
// the same lock as publication, so a rename cannot hide the directory between
// the caller's earlier look and this one.
func (k *Keystore) confirmNoAgentKey(name string) (bool, error) {
	if k.agentBackupPending(name) {
		return false, errConcurrentPublication
	}
	parent := filepath.Dir(k.agentDir(name))
	info, err := os.Lstat(parent)
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("agent directory containment check: %q is not a real directory", parent)
	}
	var absent bool
	look := func() error {
		if k.agentBackupPending(name) {
			return errConcurrentPublication
		}
		if dirErr := k.checkAgentDirs(name); dirErr != nil && !absentUnderfoot(dirErr) {
			return dirErr
		}
		has, err := anyKeyFileIn(k.agentDir(name))
		if err != nil {
			return err
		}
		absent = !has
		return nil
	}
	err = withKeystoreLock(filepath.Join(parent, agentLockPrefix+name), look)
	if !errors.Is(err, errLockNotWritable) {
		return absent, err
	}
	// Without the lock, one swap could hide the directory from one look. It
	// can't hide it from two, because its backup would show in between.
	for range 2 {
		if err := look(); err != nil || !absent {
			return false, err
		}
	}
	if k.agentBackupPending(name) {
		return false, errConcurrentPublication
	}
	return true, nil
}

// absentUnderfoot reports a directory that vanished between the stat and the
// containment walk. Callers retry that. They must not report it as damage or
// as a missing agent: a wrapped os.ErrNotExist would fall through to a trusted
// key of the same name.
func absentUnderfoot(err error) bool {
	return errors.Is(err, os.ErrNotExist)
}

// canReplaceAgent makes the checks that keygen --force makes before it replaces
// an agent's keys.
func (k *Keystore) canReplaceAgent(name string) error {
	if err := k.checkAgentDirs(name); err != nil {
		return err
	}
	dir := k.agentDir(name)
	backupDir := k.agentBackupDir(name)
	if _, err := os.Stat(backupDir); err == nil {
		if err := k.validateContainment(backupDir); err != nil {
			return err
		}
		if !keyPairCoherentIn(dir) && !keyPairCoherentIn(backupDir) {
			return fmt.Errorf("the backup in %s is damaged too", backupDir)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return rejectAgentKeyPathCollisions(dir)
}

// checkAgentFiles checks everything in an agent's folder as one key. lone means
// that only the ML-DSA public half is missing, which keygen --mldsa can write
// again from the private half.
func (k *Keystore) checkAgentFiles(name string) (lone bool, err error) {
	dir := k.agentDir(name)
	load := func(file string, read func(path string) error) error {
		path := filepath.Join(dir, file)
		if err := k.validateContainment(path); err != nil {
			return err
		}
		return read(path)
	}
	var public ed25519.PublicKey
	if err := load(publicKeyFile, func(path string) (err error) { public, err = LoadPublicKeyFile(path); return err }); err != nil {
		return false, missingHalf(err, "Ed25519 public")
	}
	var private ed25519.PrivateKey
	if err := load(privateKeyFile, func(path string) (err error) { private, err = LoadPrivateKeyFile(path); return err }); err != nil {
		return false, missingHalf(err, "Ed25519 private")
	}
	if derived, ok := private.Public().(ed25519.PublicKey); !ok || !derived.Equal(public) {
		return false, errors.New("the two halves of the Ed25519 key don't match")
	}
	partner, err := k.loadPartnerPublic(k.PartnerPublicKeyPath(name))
	if err != nil {
		return false, err
	}
	if partner == nil && k.noLonePartner(name) == nil {
		return false, nil
	}
	_, err = k.loadPartnerPrivate(k.PartnerPrivateKeyPath(name), partner)
	return partner == nil && err == nil, err
}

// missingHalf names a key file that isn't there. Other errors already say what
// is wrong with it.
func missingHalf(err error, half string) error {
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("the %s key is missing", half)
	}
	return fmt.Errorf("the %s key: %w", half, err)
}

// noLonePartner returns nil when an agent without an ML-DSA public key has no
// private one either. A private half alone is an interrupted or damaged key, and
// signing or verifying with Ed25519 only would drop the second signature.
func (k *Keystore) noLonePartner(name string) error {
	_, err := os.Lstat(k.PartnerPrivateKeyPath(name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return errors.New("the ML-DSA public key is missing")
}

// loadPartnerPrivate loads an ML-DSA private key and compares it with its public
// half, unless that is nil.
func (k *Keystore) loadPartnerPrivate(path string, public *pqsig.PublicKey) (*pqsig.PrivateKey, error) {
	if err := k.validateContainment(path); err != nil {
		return nil, missingHalf(err, "ML-DSA private")
	}
	key, err := pqsig.LoadKeyFile(path, partnerPurpose)
	if err != nil {
		return nil, missingHalf(err, "ML-DSA private")
	}
	if public != nil && !public.Equal(key.PublicKey()) {
		return nil, errors.New("the two halves of the ML-DSA key don't match")
	}
	return key, nil
}

// loadPartnerPublic returns nil only when no file exists. A file that can't be
// used is an error, never "no partner".
func (k *Keystore) loadPartnerPublic(path string) (*pqsig.PublicKey, error) {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err := k.validateContainment(path); err != nil {
		return nil, fmt.Errorf("the ML-DSA public key: %w", err)
	}
	data, err := securefile.Read(path, securefile.Options{MaxBytes: pqsig.MaxFileBytes, DisallowedPerms: securefile.DisallowGroupOrWorldWrite})
	if err != nil {
		return nil, fmt.Errorf("the ML-DSA public key: %w", err)
	}
	return pqsig.ParsePublicKey(string(data))
}

// AddPartner gives an existing agent an ML-DSA-87 key without changing its
// Ed25519 key. It reports false if the agent already has one.
func (k *Keystore) AddPartner(name string) (created bool, err error) {
	if err := ValidateAgentName(name); err != nil {
		return false, err
	}
	if err := k.checkAgentDirs(name); err != nil && !absentUnderfoot(err) {
		return false, k.damagedKey(name, err)
	}
	dir := k.agentDir(name)
	// Nothing to recover or refuse. Deciding this before the lock avoids
	// creating an agent directory for a name that was never keyed. A name
	// with a partial directory or a backup is handled under the lock, after
	// recovery, so a crash leftover is not reported as a missing half.
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		if _, backupErr := os.Lstat(k.agentBackupDir(name)); errors.Is(backupErr, os.ErrNotExist) {
			if _, recheckErr := os.Lstat(dir); errors.Is(recheckErr, os.ErrNotExist) {
				return false, noAgentKeyPair(name)
			}
		}
	}
	parent := filepath.Dir(dir)
	if err := k.validateContainment(parent); err != nil {
		return false, k.damagedKey(name, err)
	}
	err = withAgentLock(filepath.Join(parent, agentLockPrefix+name), func() error {
		if err := k.checkAgentDirs(name); err != nil && !absentUnderfoot(err) {
			return k.damagedKey(name, err)
		}
		if err := k.recoverAgentTransaction(name); err != nil {
			return err
		}
		if err := k.checkAgentDirs(name); err != nil && !absentUnderfoot(err) {
			return k.damagedKey(name, err)
		}
		if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
			return noAgentKeyPair(name)
		}
		hasKey, err := anyKeyFileIn(dir)
		if err != nil {
			return k.damagedKey(name, err)
		}
		if !hasKey {
			return noAgentKeyPair(name)
		}
		if _, err := k.checkAgentFiles(name); err != nil {
			return k.damagedKey(name, err)
		}
		if keyPathPresent(k.PartnerPublicKeyPath(name)) {
			return nil
		}
		created = true
		return writePartner(dir)
	})
	return created && err == nil, err
}

func keyPathPresent(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// writePartner writes the private half first. If it stops in between, signing
// and verifying fail until AddPartner writes the public half of that same key.
func writePartner(dir string) error {
	private := filepath.Join(dir, partnerPrivateFile)
	public, err := pqsig.GenerateKeyFile(private, partnerPurpose)
	if errors.Is(err, os.ErrExist) {
		// An earlier attempt stopped before the public half was written.
		key, loadErr := pqsig.LoadKeyFile(private, partnerPurpose)
		if loadErr != nil {
			return fmt.Errorf("existing ML-DSA private key: %w", loadErr)
		}
		public, err = pqsig.EncodePublicKey(key.PublicKey()), nil
	}
	if err != nil {
		return err
	}
	if err := atomicWrite(filepath.Join(dir, partnerPublicFile), []byte(public+"\n"), 0o600); err != nil {
		return fmt.Errorf("saving ML-DSA public key: %w", err)
	}
	return nil
}

// anyKeyFileIn reports whether dir holds any part of an agent's key. Non-ENOENT
// errors (such as permission denied or not-a-directory) are returned so callers
// fail closed instead of treating an inaccessible agent directory as unknown.
func anyKeyFileIn(dir string) (bool, error) {
	for _, name := range []string{privateKeyFile, publicKeyFile, partnerPrivateFile, partnerPublicFile} {
		_, err := os.Lstat(filepath.Join(dir, name))
		if err == nil {
			return true, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	}
	return false, nil
}

// partnerExistsIn reports whether dir holds either half of an ML-DSA key.
// The public half is written last, so a private half alone is an interrupted
// setup. Either half means this name already has a local partner, and a
// missing Ed25519 public key must not fall through to a trusted key.
func partnerExistsIn(dir string) bool {
	for _, name := range []string{partnerPublicFile, partnerPrivateFile} {
		if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
			return true
		}
	}
	return false
}

// PartnerPrivateKeyPath returns the path of an agent's ML-DSA private key, so a
// command can refuse to write its output there.
func (k *Keystore) PartnerPrivateKeyPath(name string) string {
	return filepath.Join(k.agentDir(name), partnerPrivateFile)
}

// PartnerPublicKeyPath returns the path of an agent's ML-DSA public key.
func (k *Keystore) PartnerPublicKeyPath(name string) string {
	return filepath.Join(k.agentDir(name), partnerPublicFile)
}

func (k *Keystore) trustedPartnerPath(name string) string {
	return filepath.Join(k.baseDir, trustedSubdir, name+trustedPartnerSuffix)
}

// TrustKeys trusts an agent's Ed25519 key together with its ML-DSA-87 partner.
// From then on, both signatures are required from that agent. Both files are
// checked before anything is written. The two pins are published as one
// transaction: readers that can write to the keystore take the same per-name
// lock, others refuse an unfinished one, and a failed publication leaves the
// previous pair in place.
func (k *Keystore) TrustKeys(name, publicKeyPath, partnerPath string) error {
	if err := ValidateAgentName(name); err != nil {
		return err
	}
	if strings.TrimSpace(partnerPath) == "" {
		return errors.New("ML-DSA public key path is empty")
	}
	edData, err := os.ReadFile(filepath.Clean(publicKeyPath))
	if err != nil {
		return fmt.Errorf("reading public key: %w", err)
	}
	if _, err := DecodePublicKey(string(edData)); err != nil {
		return fmt.Errorf("invalid public key file: %w", err)
	}
	data, err := securefile.Read(partnerPath, securefile.Options{MaxBytes: pqsig.MaxFileBytes})
	if err != nil {
		return fmt.Errorf("reading ML-DSA public key: %w", err)
	}
	partner, err := pqsig.ParsePublicKey(string(data))
	if err != nil {
		return fmt.Errorf("invalid ML-DSA public key file: %w", err)
	}
	dir := filepath.Join(k.baseDir, trustedSubdir)
	if err := k.prepareTrustedDir(dir); err != nil {
		return err
	}
	encoded := []byte(pqsig.EncodePublicKey(partner) + "\n")
	return k.withTrustedRecord(name, func() error {
		return k.publishTrustedPair(name, edData, encoded)
	})
}

// prepareTrustedDir creates trusted_keys. A symlink is followed only when its
// target stays inside the keystore, which is the containment check TrustKey
// already used. agents/ is a separate rule and is still refused when linked.
func (k *Keystore) prepareTrustedDir(dir string) error {
	if err := os.MkdirAll(dir, dirPermission); err != nil {
		return fmt.Errorf("creating trusted keys directory: %w", err)
	}
	return k.readyTrustedDir(dir)
}

// readyTrustedDir checks an existing trusted_keys directory. Containment is
// what stops a link from publishing pins outside the keystore.
func (k *Keystore) readyTrustedDir(dir string) error {
	if err := k.validateContainment(dir); err != nil {
		return fmt.Errorf("trusted keys directory containment check: %w", err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("trusted keys directory: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("trusted keys directory %q is not a directory", dir)
	}
	return nil
}

// withTrustedRecord serializes readers and writers of one trusted name. The
// lock is the same advisory lock agent publication uses. An unfinished pair
// publication is recovered before the critical section sees the files.
func (k *Keystore) withTrustedRecord(name string, fn func() error) error {
	if err := ValidateAgentName(name); err != nil {
		return err
	}
	dir := filepath.Join(k.baseDir, trustedSubdir)
	if _, err := os.Lstat(dir); err != nil {
		return err
	}
	if err := k.readyTrustedDir(dir); err != nil {
		return err
	}
	return withKeystoreLock(filepath.Join(dir, agentLockPrefix+name), func() error {
		if err := k.recoverTrustedFiles(name); err != nil {
			return err
		}
		return fn()
	})
}

func (k *Keystore) trustedBackupPath(name, suffix string) string {
	// The extra suffix keeps the backup from ending in ".pub". ListTrusted
	// treats every such file as a trusted agent.
	return filepath.Join(k.baseDir, trustedSubdir, agentBackupPrefix+name+suffix+".bak")
}

func (k *Keystore) trustedStageDir(name string) string {
	return filepath.Join(k.baseDir, trustedSubdir, agentStagePrefix+name)
}

// testPauseStageRemoval runs only from tests, between the two removals below.
var testPauseStageRemoval func() error

// removeTrustedStage removes the ML-DSA pin first. A stage that holds only that
// pin means the new Ed25519 pin was already published, so recovery removes it.
// os.RemoveAll alone could stop in that state for a stage that published
// nothing, and recovery would then remove the previous Ed25519 pin.
func removeTrustedStage(stage string) error {
	if err := removeTrustedPin(filepath.Join(stage, partnerPublicFile)); err != nil {
		return err
	}
	syncDirectory(stage)
	if testPauseStageRemoval != nil {
		if err := testPauseStageRemoval(); err != nil {
			return err
		}
	}
	if err := os.RemoveAll(stage); err != nil {
		return fmt.Errorf("removing uncommitted trusted pair stage: %w", err)
	}
	return nil
}

func (k *Keystore) publishTrustedPair(name string, edData, partner []byte) error {
	dir := filepath.Join(k.baseDir, trustedSubdir)
	// withTrustedRecord has already recovered and removed an earlier stage.
	stage := k.trustedStageDir(name)
	if err := os.Mkdir(stage, dirPermission); err != nil {
		return fmt.Errorf("creating trusted pair stage: %w", err)
	}
	cleanupStage := true
	defer func() {
		if cleanupStage {
			_ = removeTrustedStage(stage)
		}
	}()
	if err := k.validateContainment(stage); err != nil {
		return fmt.Errorf("trusted pair stage containment check: %w", err)
	}
	write := k.writeTrustedPair
	if write == nil {
		write = writeTrustedPairFiles
	}
	if err := write(stage, edData, partner); err != nil {
		return err
	}
	// Once published files can move, preserve transaction intent if rollback
	// itself fails. A later locked reader must recover it before using pins.
	cleanupStage = false
	edPath := k.trustedKeyPath(name)
	partnerPath := k.trustedPartnerPath(name)
	// Move both published pins aside before either new pin is installed. A
	// crash then recovers the previous pair instead of one new pin beside one
	// old pin.
	if err := k.moveTrustedAside(edPath, k.trustedBackupPath(name, trustedPubSuffix)); err != nil {
		return err
	}
	if err := k.moveTrustedAside(partnerPath, k.trustedBackupPath(name, trustedPartnerSuffix)); err != nil {
		if restoreErr := k.recoverTrustedFiles(name); restoreErr != nil {
			return fmt.Errorf("saving previous trusted pair: %w", errors.Join(err, restoreErr))
		}
		return err
	}
	if err := os.Rename(filepath.Join(stage, publicKeyFile), edPath); err != nil {
		if restoreErr := k.recoverTrustedFiles(name); restoreErr != nil {
			return fmt.Errorf("publishing trusted Ed25519 key: %w", errors.Join(err, restoreErr))
		}
		return fmt.Errorf("publishing trusted Ed25519 key: %w", err)
	}
	syncDirectory(dir)
	syncDirectory(stage)
	if err := os.Rename(filepath.Join(stage, partnerPublicFile), partnerPath); err != nil {
		if restoreErr := k.recoverTrustedFiles(name); restoreErr != nil {
			return fmt.Errorf("publishing trusted ML-DSA key: %w", errors.Join(err, restoreErr))
		}
		return fmt.Errorf("publishing trusted ML-DSA key: %w", err)
	}
	syncDirectory(dir)
	syncDirectory(stage)
	// Both pins are already the new pair. Removing the backups can fail without
	// changing that; the next locked read drops a coherent pair's backups.
	_ = os.Remove(k.trustedBackupPath(name, trustedPubSuffix))
	_ = os.Remove(k.trustedBackupPath(name, trustedPartnerSuffix))
	_ = os.RemoveAll(stage)
	syncDirectory(dir)
	return nil
}

func writeTrustedPairFiles(dir string, ed25519Public, partnerPublic []byte) error {
	if err := atomicWrite(filepath.Join(dir, publicKeyFile), ed25519Public, 0o600); err != nil {
		return fmt.Errorf("saving Ed25519 public key: %w", err)
	}
	if err := atomicWrite(filepath.Join(dir, partnerPublicFile), partnerPublic, 0o600); err != nil {
		return fmt.Errorf("saving ML-DSA public key: %w", err)
	}
	return nil
}

func (k *Keystore) moveTrustedAside(path, backup string) error {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if err := k.validateContainment(path); err != nil {
		return err
	}
	if err := os.Remove(backup); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("removing stale trusted pair backup: %w", err)
	}
	if err := os.Rename(path, backup); err != nil {
		return fmt.Errorf("backing up trusted key: %w", err)
	}
	syncDirectory(filepath.Dir(path))
	return nil
}

// recoverTrustedFiles finishes or undoes a pair publication. The stage
// directory is the transaction. While it still holds a pin, the files in
// trusted_keys are not a committed pair, even when one of them parses.
// Backups hold the previous pair. A first publication has none, so an
// interrupted publish is removed instead of being read as Ed25519 alone.
func (k *Keystore) recoverTrustedFiles(name string) error {
	edPath := k.trustedKeyPath(name)
	partnerPath := k.trustedPartnerPath(name)
	edBackup := k.trustedBackupPath(name, trustedPubSuffix)
	partnerBackup := k.trustedBackupPath(name, trustedPartnerSuffix)
	stage := k.trustedStageDir(name)
	stageEd, stagePartner, err := trustedStagePins(stage)
	if err != nil {
		return err
	}
	edBackupExists, edErr := regularFileExists(edBackup)
	if edErr != nil {
		return edErr
	}
	partnerBackupExists, partnerErr := regularFileExists(partnerBackup)
	if partnerErr != nil {
		return partnerErr
	}
	pending := stageEd || stagePartner
	// The Ed25519 pin is renamed out of the stage before the partner pin. With
	// no backup of an earlier one, a final Ed25519 file belongs to that
	// unfinished publish. A stage that still holds its Ed25519 pin has not
	// replaced the previous record.
	if stagePartner && !stageEd && !edBackupExists {
		if err := removeTrustedPin(edPath); err != nil {
			return err
		}
	}
	if !edBackupExists && !partnerBackupExists {
		return removeTrustedStage(stage)
	}
	committed := false
	if !pending {
		if committed, err = trustedFilesCoherent(edPath, partnerPath); err != nil {
			return fmt.Errorf("checking the trusted pair before removing its backups: %w", err)
		}
	}
	if committed {
		if err := os.Remove(edBackup); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("removing committed trusted Ed25519 backup: %w", err)
		}
		if err := os.Remove(partnerBackup); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("removing committed trusted ML-DSA backup: %w", err)
		}
		return os.RemoveAll(stage)
	}
	if err := restoreTrustedFile(edBackup, edPath); err != nil {
		return err
	}
	if err := restoreTrustedFile(partnerBackup, partnerPath); err != nil {
		return err
	}
	// Restoration copies the backups without consuming them. Keep those
	// backups until the stage is gone, so a second interruption cannot make
	// restored pins look like a first, incomplete publication.
	if err := removeTrustedStage(stage); err != nil {
		return err
	}
	syncDirectory(filepath.Dir(stage))
	if err := removeTrustedPin(edBackup); err != nil {
		return err
	}
	if err := removeTrustedPin(partnerBackup); err != nil {
		return err
	}
	syncDirectory(filepath.Dir(stage))
	return nil
}

func trustedStagePins(stage string) (ed, partner bool, err error) {
	info, statErr := os.Lstat(stage)
	if errors.Is(statErr, os.ErrNotExist) {
		return false, false, nil
	}
	if statErr != nil {
		return false, false, statErr
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return false, false, fmt.Errorf("trusted pair stage %q is not a directory", stage)
	}
	ed, err = stagePin(stage, publicKeyFile)
	if err != nil {
		return false, false, err
	}
	partner, err = stagePin(stage, partnerPublicFile)
	return ed, partner, err
}

func stagePin(stage, name string) (bool, error) {
	_, err := os.Lstat(filepath.Join(stage, name))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func regularFileExists(path string) (bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("trusted pair backup %q is not a regular file", path)
	}
	return true, nil
}

func removeTrustedPin(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("removing partial trusted key: %w", err)
	}
	return nil
}

// trustedFilesCoherent reports whether both published pins are complete keys. A
// pin that exists but can't be read is an error, not an incomplete pair: the
// backups may be older than a publication that succeeded.
func trustedFilesCoherent(edPath, partnerPath string) (bool, error) {
	edData, err := os.ReadFile(filepath.Clean(edPath))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	partnerData, err := securefile.Read(partnerPath, securefile.Options{
		MaxBytes:        pqsig.MaxFileBytes,
		DisallowedPerms: securefile.DisallowGroupOrWorldWrite,
	})
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	_, edErr := DecodePublicKey(string(edData))
	_, partnerErr := pqsig.ParsePublicKey(string(partnerData))
	return edErr == nil && partnerErr == nil, nil
}

func restoreTrustedFile(backup, final string) error {
	if _, err := os.Lstat(backup); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	data, err := securefile.Read(backup, securefile.Options{MaxBytes: pqsig.MaxFileBytes})
	if err != nil {
		return fmt.Errorf("reading trusted key backup: %w", err)
	}
	if err := atomicWrite(final, data, 0o600); err != nil {
		return fmt.Errorf("restoring trusted key: %w", err)
	}
	return nil
}

// SignFile signs a file as an agent. See [SigningKey.SignFile].
func (k *Keystore) SignFile(name, path, sigPath string) (string, error) {
	key, err := k.LoadSigningKey(name)
	if err != nil {
		return "", err
	}
	return key.SignFile(path, sigPath)
}

// PartnerSignature returns the agent's ML-DSA signature line for data, or an
// empty string when the agent has no partner key.
func (s SigningKey) PartnerSignature(data []byte) (string, error) {
	if s.Partner == nil {
		return "", nil
	}
	return fileDomain.Sign(s.Partner, data)
}

// SignFile writes a file's detached signature, and the ML-DSA one when the agent
// has a partner key. It returns the algorithms used. If sigPath is empty it
// defaults to path + SigExtension.
func (s SigningKey) SignFile(path, sigPath string) (string, error) {
	if len(s.Ed25519) != ed25519.PrivateKeySize {
		return "", errors.New("invalid Ed25519 private key")
	}
	if sigPath == "" {
		sigPath = path + SigExtension
	}
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return "", fmt.Errorf("reading file to sign: %w", err)
	}
	partnerPath := filepath.Clean(sigPath) + PartnerSigExtension
	verify := VerifyKey{}
	if s.Partner != nil {
		line, err := s.PartnerSignature(data)
		if err != nil {
			return "", err
		}
		if err := atomicWrite(partnerPath, []byte(line+"\n"), 0o644); err != nil {
			return "", fmt.Errorf("saving ML-DSA signature: %w", err)
		}
		verify.Partner = s.Partner.PublicKey()
	} else if err := RemoveSignature(partnerPath); err != nil {
		// One left from an earlier signature covers other content.
		return "", err
	}
	if err := SaveSignature(ed25519.Sign(s.Ed25519, data), sigPath); err != nil {
		return "", fmt.Errorf("saving signature: %w", err)
	}
	return verify.Algorithms(), nil
}

// RemoveSignature removes a signature file that no longer applies.
func RemoveSignature(path string) error {
	if err := os.Remove(filepath.Clean(path)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("removing old signature: %w", err)
	}
	return nil
}
