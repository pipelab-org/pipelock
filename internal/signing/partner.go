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

// ResolveVerifyKey looks up a name like [Keystore.ResolvePublicKey] and takes the
// partner from the same place as the Ed25519 key.
func (k *Keystore) ResolveVerifyKey(name string) (VerifyKey, error) {
	var key VerifyKey
	err := k.readAgentKey(name, func(pub ed25519.PublicKey) (err error) {
		key.Ed25519 = pub
		key.Partner, err = k.loadPartnerPublic(k.PartnerPublicKeyPath(name))
		if err != nil || key.Partner != nil {
			return err
		}
		return k.checkLonePartnerPrivate(name)
	})
	if errors.Is(err, os.ErrNotExist) {
		if key.Ed25519, err = k.LoadTrustedKey(name); err == nil {
			key.Partner, err = k.loadPartnerPublic(k.trustedPartnerPath(name))
		}
	}
	if err != nil {
		return VerifyKey{}, fmt.Errorf("loading public keys for agent %q: %w", name, err)
	}
	return key, nil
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
			if errors.Is(err, os.ErrNotExist) {
				return missingKeyHalf(name, "Ed25519", "private")
			}
			return err
		}
		key.Partner = nil
		public, err := k.loadPartnerPublic(k.PartnerPublicKeyPath(name))
		if err != nil {
			return err
		}
		if public == nil {
			// A private half alone is an interrupted or damaged key. Signing
			// with Ed25519 only would drop the second signature.
			return k.checkLonePartnerPrivate(name)
		}
		if key.Partner, err = pqsig.LoadKeyFile(k.PartnerPrivateKeyPath(name), partnerPurpose); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return missingKeyHalf(name, "ML-DSA", "private")
			}
			// Text only. A wrapped os.ErrNotExist would send a lookup on to the trusted keys.
			return unreadablePartnerPrivate(name, err)
		}
		if !public.Equal(key.Partner.PublicKey()) {
			return mismatchedKeyHalf(name, "ML-DSA")
		}
		return nil
	})
	if err != nil {
		return SigningKey{}, fmt.Errorf("loading keys for agent %q: %w", name, err)
	}
	return key, nil
}

// readAgentKey reads an agent's own key and its partner as one. Regenerating a
// key swaps the whole directory, so a partner looked up during the swap could
// seem not to exist. A result counts only if the agent's Ed25519 key was there
// and the same before and after, with no swap under way.
func (k *Keystore) readAgentKey(name string, read func(ed25519.PublicKey) error) error {
	for range 3 {
		before, err := k.LoadPublicKey(name)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				if k.agentBackupPending(name) || errors.Is(err, errConcurrentPublication) {
					continue
				}
				if partnerExistsIn(k.agentDir(name)) || k.AgentExists(name) {
					return missingKeyHalf(name, "Ed25519", "public")
				}
			}
			return err
		}
		readErr := read(before)
		after, err := k.LoadPublicKey(name)
		if err == nil && after.Equal(before) && !k.agentBackupPending(name) {
			if errors.Is(readErr, os.ErrNotExist) {
				// Half a key is damage. It must not look like an unknown agent,
				// or the lookup would move on to the trusted keys.
				return fmt.Errorf("incomplete key: %s", readErr.Error())
			}
			return readErr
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

// missingKeyHalf names the repair for a lost key half that cannot be
// re-derived. Only --force writes new keys; --mldsa alone doesn't. The error
// doesn't wrap os.ErrNotExist, because a lookup would then move on to the
// trusted keys.
func missingKeyHalf(name, algorithm, half string) error {
	return fmt.Errorf("incomplete key: %s %s key for agent %q is missing; restore it from a backup, or run pipelock keygen %s --force to replace the agent's keys", algorithm, half, name, name)
}

// mismatchedKeyHalf names the repair for two halves that are not one key.
// --mldsa refuses this state, so the remedy has to be --force, which replaces
// the agent's keys.
func mismatchedKeyHalf(name, algorithm string) error {
	return fmt.Errorf("the two halves of the %s key for agent %q don't match; restore the matching half from a backup, or run pipelock keygen %s --force to replace the agent's keys", algorithm, name, name)
}

// checkLonePartnerPrivate reports a private ML-DSA key whose public half is gone.
// No public file and no private file means this agent has no partner.
func (k *Keystore) checkLonePartnerPrivate(name string) error {
	path := k.PartnerPrivateKeyPath(name)
	_, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		// Text only, so a lookup cannot treat a stat failure as a missing agent.
		return fmt.Errorf("checking ML-DSA private key: %s", err.Error())
	}
	if !k.AgentExists(name) {
		return missingKeyHalf(name, "Ed25519", "private")
	}
	// keygen --mldsa rewrites the ML-DSA public half only when the Ed25519
	// pair is one key and the ML-DSA private file itself can be loaded.
	// Otherwise the only working repair is restoring from backup or --force.
	if err := k.ed25519HalvesMatch(name); err != nil {
		return err
	}
	if err := k.unusableLonePartnerPrivate(name); err != nil {
		return err
	}
	return fmt.Errorf("incomplete key: ML-DSA private key for agent %q has no public half; run pipelock keygen %s --mldsa to write it again without replacing keys", name, name)
}

// unusableLonePartnerPrivate reports a private ML-DSA file that keygen --mldsa
// cannot turn back into a public half. No private file is not an error: the
// caller may create one. The error is plain text. writePartner's loader error
// wraps os.ErrNotExist for a dangling symlink, and a lookup would then move
// on to the trusted keys.
func (k *Keystore) unusableLonePartnerPrivate(name string) error {
	path := k.PartnerPrivateKeyPath(name)
	_, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("checking ML-DSA private key: %s", err.Error())
	}
	if err := k.validateContainment(path); err != nil {
		return fmt.Errorf("incomplete key: ML-DSA private key for agent %q has no public half and cannot be used (%s); restore it from a backup, or run pipelock keygen %s --force to replace the agent's keys", name, err.Error(), name)
	}
	if _, err := pqsig.LoadKeyFile(path, partnerPurpose); err != nil {
		return fmt.Errorf("incomplete key: ML-DSA private key for agent %q has no public half and cannot be read (%s); restore it from a backup, or run pipelock keygen %s --force to replace the agent's keys", name, err.Error(), name)
	}
	return nil
}

// unreadablePartnerPrivate names backup or --force for a private ML-DSA file
// that is present and not usable. It does not wrap err: a dangling symlink's
// loader error matches os.ErrNotExist.
func unreadablePartnerPrivate(name string, err error) error {
	return fmt.Errorf("incomplete key: ML-DSA private key for agent %q cannot be read (%s); restore it from a backup, or run pipelock keygen %s --force to replace the agent's keys", name, err.Error(), name)
}

// ed25519ContainmentError is the repair for an Ed25519 half that is not a
// contained file. keygen --mldsa cannot rewrite it. A dangling link matches
// os.ErrNotExist and must not wrap that error.
func ed25519ContainmentError(name, half string, err error) error {
	if errors.Is(err, os.ErrNotExist) {
		return missingKeyHalf(name, "Ed25519", half)
	}
	return fmt.Errorf("%s key containment check: %s; restore it from a backup, or run pipelock keygen %s --force to replace the agent's keys", half, err.Error(), name)
}

// ed25519HalvesMatch reports whether the agent's Ed25519 files are one key.
// It reads the files directly so a caller that already holds the agent lock
// does not try to take that lock again.
func (k *Keystore) ed25519HalvesMatch(name string) error {
	dir := k.agentDir(name)
	pub, err := k.loadLockedAgentPublic(dir, name)
	if err != nil {
		return err
	}
	priv, err := k.loadLockedAgentPrivate(dir, name)
	if err != nil {
		return err
	}
	derived, ok := priv.Public().(ed25519.PublicKey)
	if !ok || !derived.Equal(pub) {
		return mismatchedKeyHalf(name, "Ed25519")
	}
	return nil
}

// loadPartnerPublic returns nil only when no file exists. A file that can't be
// used is an error, never "no partner".
func (k *Keystore) loadPartnerPublic(path string) (*pqsig.PublicKey, error) {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err := k.validateContainment(path); err != nil {
		return nil, err
	}
	data, err := securefile.Read(path, securefile.Options{MaxBytes: pqsig.MaxFileBytes, DisallowedPerms: securefile.DisallowGroupOrWorldWrite})
	if err != nil {
		return nil, err
	}
	return pqsig.ParsePublicKey(string(data))
}

// AddPartner gives an existing agent an ML-DSA-87 key without changing its
// Ed25519 key. It reports false if the agent already has one.
func (k *Keystore) AddPartner(name string) (created bool, err error) {
	if err := ValidateAgentName(name); err != nil {
		return false, err
	}
	dir := k.agentDir(name)
	// Nothing to recover or refuse. Deciding this before the lock avoids
	// creating an agent directory for a name that was never keyed. A name
	// with a partial directory or a backup is handled under the lock, after
	// recovery, so a crash leftover is not reported as a missing half.
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		if _, backupErr := os.Lstat(k.agentBackupDir(name)); errors.Is(backupErr, os.ErrNotExist) {
			return false, noAgentKeyPair(name)
		}
	}
	parent := filepath.Dir(dir)
	if err := k.validateContainment(parent); err != nil {
		return false, fmt.Errorf("agents directory containment check: %w", err)
	}
	err = withAgentLock(filepath.Join(parent, agentLockPrefix+name), func() error {
		if _, statErr := os.Lstat(dir); statErr == nil {
			if err := k.validateContainment(dir); err != nil {
				return fmt.Errorf("agent directory containment check: %w", err)
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return fmt.Errorf("checking agent directory: %w", statErr)
		}
		if err := k.recoverAgentTransaction(name); err != nil {
			return err
		}
		if err := k.validateContainment(dir); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return noAgentKeyPair(name)
			}
			return fmt.Errorf("agent directory containment check: %w", err)
		}
		if !k.AgentExists(name) {
			if keyPathPresent(filepath.Join(dir, publicKeyFile)) || partnerExistsIn(dir) {
				return missingKeyHalf(name, "Ed25519", "private")
			}
			return noAgentKeyPair(name)
		}
		if err := k.ed25519HalvesMatch(name); err != nil {
			return err
		}
		partner, err := k.loadPartnerPublic(filepath.Join(dir, partnerPublicFile))
		if err != nil {
			return err
		}
		if partner != nil {
			priv, privErr := pqsig.LoadKeyFile(filepath.Join(dir, partnerPrivateFile), partnerPurpose)
			if privErr != nil {
				if errors.Is(privErr, os.ErrNotExist) {
					return missingKeyHalf(name, "ML-DSA", "private")
				}
				return unreadablePartnerPrivate(name, privErr)
			}
			if !partner.Equal(priv.PublicKey()) {
				return mismatchedKeyHalf(name, "ML-DSA")
			}
			return nil
		}
		// keygen --mldsa lands here. Refuse before writePartner, which reports
		// the loader error and does not name --force.
		if err := k.unusableLonePartnerPrivate(name); err != nil {
			return err
		}
		created = true
		return writePartner(dir)
	})
	return created && err == nil, err
}

func (k *Keystore) loadLockedAgentPublic(dir, name string) (ed25519.PublicKey, error) {
	path := filepath.Join(dir, publicKeyFile)
	if err := k.validateContainment(path); err != nil {
		return nil, ed25519ContainmentError(name, "public", err)
	}
	pub, err := LoadPublicKeyFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, missingKeyHalf(name, "Ed25519", "public")
		}
		return nil, err
	}
	return pub, nil
}

func (k *Keystore) loadLockedAgentPrivate(dir, name string) (ed25519.PrivateKey, error) {
	path := filepath.Join(dir, privateKeyFile)
	if err := k.validateContainment(path); err != nil {
		return nil, ed25519ContainmentError(name, "private", err)
	}
	priv, err := LoadPrivateKeyFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, missingKeyHalf(name, "Ed25519", "private")
		}
		return nil, err
	}
	return priv, nil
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
// checked before anything is written, and the partner is written first, so a
// failure can never leave the agent trusted on its Ed25519 key alone.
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
	if err := os.MkdirAll(dir, dirPermission); err != nil {
		return fmt.Errorf("creating trusted keys directory: %w", err)
	}
	if err := k.validateContainment(dir); err != nil {
		return fmt.Errorf("trusted keys directory containment check: %w", err)
	}
	if err := atomicWrite(k.trustedPartnerPath(name), []byte(pqsig.EncodePublicKey(partner)+"\n"), 0o600); err != nil {
		return fmt.Errorf("saving ML-DSA public key: %w", err)
	}
	return atomicWrite(k.trustedKeyPath(name), edData, 0o600)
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
