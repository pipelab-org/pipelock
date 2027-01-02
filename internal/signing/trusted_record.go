// Copyright 2027 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/secperm"
	"github.com/luckyPipewrench/pipelock/internal/securefile"
)

// trusted_keys/<name>.pub is the whole record of what is trusted for one name.
// An Ed25519-only record is the public key file as it was given. A paired record
// has its own header and holds both keys.
//
// Each publication is one durable rename of that file. Before the rename the
// previous record stands, and after it the new one does. Nothing else on disk
// describes a publication, so there is nothing to recover. A record that is
// damaged later is refused, because no older copy exists that could replace it.
const trustedPairHeader = "pipelock-trusted-pair-v1"

// An earlier layout kept the ML-DSA key in its own file and published the two
// with a stage and backups. What it left can't show which pair was current.
const (
	trustedPartnerSuffix = ".mldsa87"
	trustedBackupSuffix  = ".bak"
)

// TrustKey trusts an agent's Ed25519 key. An ML-DSA key already trusted for that
// name stays required. It reads the file once and validates the key from memory.
func (k *Keystore) TrustKey(name, pubKeyPath string) error {
	if err := ValidateAgentName(name); err != nil {
		return err
	}
	data, err := os.ReadFile(filepath.Clean(pubKeyPath))
	if err != nil {
		return fmt.Errorf("reading public key: %w", err)
	}
	pub, err := DecodePublicKey(string(data))
	if err != nil {
		return fmt.Errorf("invalid public key file: %w", err)
	}
	return k.withTrustedLock(name, func() error {
		current, err := k.currentTrustedRecord(name)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) || keyPathPresent(k.trustedKeyPath(name)) {
				// The record may have required an ML-DSA signature. Replacing it
				// with Ed25519 alone would drop that without anyone deciding to.
				return fmt.Errorf("can't tell whether %q also needs an ML-DSA signature: %w; pass its ML-DSA key with --mldsa-key, or delete what trusted_keys holds for this name first to trust Ed25519 alone", name, err)
			}
		}
		if current.Partner != nil {
			data = encodeTrustedPair(pub, current.Partner)
		}
		return atomicWrite(k.trustedKeyPath(name), data, 0o600)
	})
}

// TrustKeys trusts an agent's Ed25519 key together with its ML-DSA-87 partner.
// From then on, both signatures are required from that agent. Both files are
// checked before anything is written.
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
	pub, err := DecodePublicKey(string(edData))
	if err != nil {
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
	return k.withTrustedLock(name, func() error {
		if err := atomicWrite(k.trustedKeyPath(name), encodeTrustedPair(pub, partner), 0o600); err != nil {
			return err
		}
		// A paired record stands whether or not these are gone.
		for _, path := range k.earlierTrustedPaths(name) {
			_ = os.RemoveAll(path)
		}
		return nil
	})
}

// LoadTrustedKey loads a trusted agent's Ed25519 key. It refuses a record whose
// ML-DSA key is damaged, as LoadTrustedVerifyKey does.
func (k *Keystore) LoadTrustedKey(name string) (ed25519.PublicKey, error) {
	key, err := k.readTrustedRecord(name)
	return key.Ed25519, err
}

// withTrustedLock creates trusted_keys and serializes writers of one name. They
// need it because TrustKey keeps the ML-DSA key it finds. Readers don't: a
// rename replaces the whole record at once.
func (k *Keystore) withTrustedLock(name string, fn func() error) error {
	dir := filepath.Join(k.baseDir, trustedSubdir)
	if err := os.MkdirAll(dir, dirPermission); err != nil {
		return fmt.Errorf("creating trusted keys directory: %w", err)
	}
	// A symlink is followed only when its target stays inside the keystore.
	if err := k.validateContainment(dir); err != nil {
		return fmt.Errorf("trusted keys directory containment check: %w", err)
	}
	lock := k.trustedLockPath(name)
	entered := false
	err := withAgentLock(lock, func() error {
		entered = true
		return fn()
	})
	if !entered && errors.Is(err, os.ErrPermission) && keyPathPresent(lock) {
		return fmt.Errorf("%w; another user created %s. Run this as that user, or remove the file while no other pipelock trust command is running", err, lock)
	}
	return err
}

func (k *Keystore) trustedLockPath(name string) string {
	return filepath.Join(k.baseDir, trustedSubdir, agentLockPrefix+name)
}

// readTrustedRecord reads one trusted record. It opens the file once, so it sees
// one publication in full, and it writes nothing.
func (k *Keystore) readTrustedRecord(name string) (VerifyKey, error) {
	if err := ValidateAgentName(name); err != nil {
		return VerifyKey{}, err
	}
	if runtime.GOOS == "windows" {
		// Windows can't replace a file that is open. Holding the lock makes a
		// writer wait for this read instead of failing. A reader that can't take
		// it still reads one whole publication.
		var key VerifyKey
		entered := false
		err := withAgentReadLock(k.trustedLockPath(name), func() (err error) {
			entered = true
			key, err = k.currentTrustedRecord(name)
			return err
		})
		if entered {
			return key, err
		}
	}
	return k.currentTrustedRecord(name)
}

// currentTrustedRecord is readTrustedRecord for a caller that may already hold
// the lock.
func (k *Keystore) currentTrustedRecord(name string) (VerifyKey, error) {
	// Look before reading. TrustKeys removes these only after it has published,
	// so if they are already gone the record read next is that one or a later one.
	earlier, err := k.earlierTrustedPath(name)
	if err != nil {
		return VerifyKey{}, err
	}
	key, err := k.openTrustedRecord(name)
	if earlier != "" && key.Partner == nil {
		return VerifyKey{}, fmt.Errorf("%s was left by an earlier version, so the trusted record for %q may be missing its ML-DSA key; run pipelock trust again with --mldsa-key", earlier, name)
	}
	return key, err
}

func (k *Keystore) openTrustedRecord(name string) (VerifyKey, error) {
	path, err := k.resolveContained(k.trustedKeyPath(name))
	if err != nil {
		return VerifyKey{}, fmt.Errorf("trusted key containment check: %w", err)
	}
	file, err := securefile.OpenRegularNonblocking(path)
	if err != nil {
		return VerifyKey{}, fmt.Errorf("reading trusted key: %w", err)
	}
	defer func() { _ = file.Close() }()
	return decodeTrustedRecord(file)
}

func decodeTrustedRecord(file *os.File) (VerifyKey, error) {
	info, err := file.Stat()
	if err != nil {
		return VerifyKey{}, fmt.Errorf("reading trusted key: %w", err)
	}
	if !info.Mode().IsRegular() {
		return VerifyKey{}, fmt.Errorf("trusted key %q is not a regular file", file.Name())
	}
	if secperm.TooPermissive(info.Mode().Perm(), securefile.DisallowGroupOrWorldWrite) {
		return VerifyKey{}, fmt.Errorf("trusted key %q has insecure permissions %04o", file.Name(), info.Mode().Perm())
	}
	data, err := io.ReadAll(io.LimitReader(file, pqsig.MaxFileBytes+1))
	if err != nil {
		return VerifyKey{}, fmt.Errorf("reading trusted key: %w", err)
	}
	if len(data) > pqsig.MaxFileBytes {
		return VerifyKey{}, fmt.Errorf("trusted key %q exceeds %d bytes", file.Name(), pqsig.MaxFileBytes)
	}
	header, body, _ := strings.Cut(string(data), "\n")
	if header != trustedPairHeader {
		pub, err := DecodePublicKey(string(data))
		if err != nil {
			return VerifyKey{}, err
		}
		return VerifyKey{Ed25519: pub}, nil
	}
	edLine, partnerLine, _ := strings.Cut(body, "\n")
	pub, err := base64.StdEncoding.DecodeString(edLine)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return VerifyKey{}, fmt.Errorf("trusted key %q: the Ed25519 key is damaged", file.Name())
	}
	partner, err := pqsig.ParsePublicKey(partnerLine)
	if err != nil {
		return VerifyKey{}, fmt.Errorf("trusted key %q: the ML-DSA key: %w", file.Name(), err)
	}
	return VerifyKey{Ed25519: pub, Partner: partner}, nil
}

func encodeTrustedPair(pub ed25519.PublicKey, partner *pqsig.PublicKey) []byte {
	return []byte(trustedPairHeader + "\n" + base64.StdEncoding.EncodeToString(pub) + "\n" + pqsig.EncodePublicKey(partner) + "\n")
}

// earlierTrustedPaths lists what the earlier two-file layout could leave.
func (k *Keystore) earlierTrustedPaths(name string) []string {
	dir := filepath.Join(k.baseDir, trustedSubdir)
	return []string{
		filepath.Join(dir, name+trustedPartnerSuffix),
		filepath.Join(dir, agentStagePrefix+name),
		filepath.Join(dir, agentBackupPrefix+name+trustedPubSuffix+trustedBackupSuffix),
		filepath.Join(dir, agentBackupPrefix+name+trustedPartnerSuffix+trustedBackupSuffix),
	}
}

func (k *Keystore) earlierTrustedPath(name string) (string, error) {
	for _, path := range k.earlierTrustedPaths(name) {
		if _, err := os.Lstat(path); err == nil {
			return path, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("checking trusted keys: %w", err)
		}
	}
	return "", nil
}
