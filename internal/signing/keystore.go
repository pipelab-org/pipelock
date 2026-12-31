// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// DefaultPipelockDir is the directory name for pipelock key storage.
const DefaultPipelockDir = ".pipelock"

const (
	agentsSubdir      = "agents"
	trustedSubdir     = "trusted_keys"
	privateKeyFile    = "id_ed25519"
	publicKeyFile     = "id_ed25519.pub"
	agentLockPrefix   = ".pipelock-lock@"
	agentStagePrefix  = ".pipelock-stage@"
	agentBackupPrefix = ".pipelock-backup@"
	maxAgentNameLen   = 64
	dirPermission     = 0o750
	trustedPubSuffix  = ".pub"
)

// agentNameRe matches characters NOT allowed in agent names.
// Same rule as internal/proxy/agent.go for consistency.
var agentNameRe = regexp.MustCompile(`[^a-zA-Z0-9._-]`)

// Keystore manages Ed25519 keys on disk under a base directory.
type Keystore struct {
	baseDir        string
	writeAgentPair func(string, ed25519.PublicKey, ed25519.PrivateKey) error
}

// NewKeystore creates a Keystore rooted at baseDir.
func NewKeystore(baseDir string) *Keystore {
	return &Keystore{baseDir: baseDir}
}

// DefaultKeystorePath returns ~/.pipelock, resolving the home directory.
func DefaultKeystorePath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolving home directory: %w", err)
	}
	return filepath.Join(home, DefaultPipelockDir), nil
}

// SanitizeAgentName cleans an agent name to safe characters.
func SanitizeAgentName(name string) string {
	name = agentNameRe.ReplaceAllString(name, "_")
	if len(name) > maxAgentNameLen {
		name = name[:maxAgentNameLen]
	}
	return name
}

// ValidateAgentName checks that a name is non-empty, already clean, and not
// a path traversal attempt. Rejects names containing ".." (consecutive dots),
// which could resolve to parent directories via filepath.Join.
func ValidateAgentName(name string) error {
	if name == "" {
		return fmt.Errorf("agent name cannot be empty")
	}
	if strings.Contains(name, "..") {
		return fmt.Errorf("agent name %q contains path traversal sequence", name)
	}
	if name == "." {
		return fmt.Errorf("agent name %q is a path traversal sequence", name)
	}
	if sanitized := SanitizeAgentName(name); sanitized != name {
		return fmt.Errorf("agent name %q contains invalid characters (use %q)", name, sanitized)
	}
	return nil
}

// GenerateAgent creates a new Ed25519 key pair for an agent.
// Returns an error if keys already exist unless force is true.
func (k *Keystore) GenerateAgent(name string) (ed25519.PublicKey, error) {
	return k.generateAgent(name, false, false)
}

// GenerateAgentWithPartner creates a new Ed25519 key pair and its ML-DSA-87
// partner together in one atomic directory publication.
func (k *Keystore) GenerateAgentWithPartner(name string) (ed25519.PublicKey, error) {
	return k.generateAgent(name, false, true)
}

// ForceGenerateAgent creates a new key pair, overwriting any existing keys.
func (k *Keystore) ForceGenerateAgent(name string) (ed25519.PublicKey, error) {
	return k.generateAgent(name, true, false)
}

// ForceGenerateAgentWithPartner overwrites any existing keys with a new Ed25519
// key pair and ML-DSA-87 partner in one atomic directory publication.
func (k *Keystore) ForceGenerateAgentWithPartner(name string) (ed25519.PublicKey, error) {
	return k.generateAgent(name, true, true)
}

func (k *Keystore) generateAgent(name string, force, withPartner bool) (ed25519.PublicKey, error) {
	if err := ValidateAgentName(name); err != nil {
		return nil, err
	}

	dir := k.agentDir(name)

	// Validate containment of the agents/ parent BEFORE MkdirAll.
	// If agents/ is a symlink to an external directory, MkdirAll would
	// create the agent subdirectory outside the keystore. Check the parent
	// first to prevent any filesystem writes outside the keystore boundary.
	parent := filepath.Dir(dir)
	if err := os.MkdirAll(parent, dirPermission); err != nil {
		return nil, fmt.Errorf("creating agents directory: %w", err)
	}
	if err := k.validateContainment(parent); err != nil {
		return nil, fmt.Errorf("agents directory containment check: %w", err)
	}
	if err := os.MkdirAll(dir, dirPermission); err != nil {
		return nil, fmt.Errorf("creating agent directory: %w", err)
	}
	if err := k.validateContainment(dir); err != nil {
		return nil, fmt.Errorf("agent directory containment check: %w", err)
	}

	var pub ed25519.PublicKey
	err := withAgentLock(filepath.Join(parent, agentLockPrefix+name), func() error {
		// Recheck after acquiring the cross-process lock. The first caller may
		// have completed generation while this caller waited.
		if err := k.validateContainment(dir); err != nil {
			return fmt.Errorf("agent directory containment check: %w", err)
		}
		if err := k.recoverAgentTransaction(name); err != nil {
			return err
		}
		if err := rejectAgentKeyPathCollisions(dir); err != nil {
			return err
		}
		if !force {
			hasEdPriv := k.AgentExists(name)
			hasEdPub := keyPathPresent(filepath.Join(dir, publicKeyFile))
			hasPartnerPriv := keyPathPresent(filepath.Join(dir, partnerPrivateFile))
			hasPartnerPub := keyPathPresent(filepath.Join(dir, partnerPublicFile))
			switch {
			case hasEdPriv && hasEdPub:
				if hasPartnerPub && !hasPartnerPriv {
					return missingKeyHalf(name, "ML-DSA", "private")
				}
				if hasPartnerPriv && !hasPartnerPub {
					if err := k.checkLonePartnerPrivate(name); err != nil {
						return err
					}
				}
				return fmt.Errorf("keys already exist for agent %q (use --force to overwrite)", name)
			case hasEdPriv:
				return missingKeyHalf(name, "Ed25519", "public")
			case hasEdPub || hasPartnerPriv || hasPartnerPub:
				return missingKeyHalf(name, "Ed25519", "private")
			}
		}

		generatedPub, priv, err := GenerateKeyPair()
		if err != nil {
			return err
		}

		stageDir := k.agentStageDir(name)
		if err := os.RemoveAll(stageDir); err != nil {
			return fmt.Errorf("removing stale agent staging directory: %w", err)
		}
		if err := os.Mkdir(stageDir, dirPermission); err != nil {
			return fmt.Errorf("creating agent staging directory: %w", err)
		}
		defer func() {
			_ = os.RemoveAll(stageDir)
		}()
		if err := k.validateContainment(stageDir); err != nil {
			return fmt.Errorf("agent staging directory containment check: %w", err)
		}

		writePair := k.writeAgentPair
		if writePair == nil {
			writePair = writeAgentKeyPair
		}
		if err := writePair(stageDir, generatedPub, priv); err != nil {
			return err
		}
		// Publishing replaces the whole directory. An agent that had an ML-DSA
		// key (or requested one) gets both keys in the staged directory before
		// publication, so readers never observe an Ed25519-only state.
		if withPartner || partnerExistsIn(dir) {
			if err := writePartner(stageDir); err != nil {
				return err
			}
		}
		if err := publishAgentDirectory(dir, stageDir, k.agentBackupDir(name)); err != nil {
			return fmt.Errorf("publishing agent key pair: %w", err)
		}
		pub = generatedPub
		return nil
	})
	if err != nil {
		return nil, err
	}
	return pub, nil
}

func rejectAgentKeyPathCollisions(dir string) error {
	for _, key := range []struct {
		name  string
		label string
	}{
		{name: privateKeyFile, label: "private"},
		{name: publicKeyFile, label: "public"},
	} {
		info, err := os.Lstat(filepath.Join(dir, key.name))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return fmt.Errorf("checking %s key path: %w", key.label, err)
		}
		if info.IsDir() {
			return fmt.Errorf("saving %s key: target path is a directory", key.label)
		}
	}
	return nil
}

func writeAgentKeyPair(dir string, pub ed25519.PublicKey, priv ed25519.PrivateKey) error {
	if err := atomicWrite(filepath.Join(dir, privateKeyFile), []byte(EncodePrivateKey(priv)), 0o600); err != nil {
		return fmt.Errorf("saving private key: %w", err)
	}
	if err := atomicWrite(filepath.Join(dir, publicKeyFile), []byte(EncodePublicKey(pub)), 0o600); err != nil {
		return fmt.Errorf("saving public key: %w", err)
	}
	return nil
}

// keyPairCoherentIn reports whether dir holds a readable private key, a
// readable public key, and a public key that is the one derived from that
// private key. Recovery and the ordinary existence check both need this
// question answered, about different directories, so it takes the directory
// rather than an agent name.
func keyPairCoherentIn(dir string) bool {
	priv, err := LoadPrivateKeyFile(filepath.Join(dir, privateKeyFile))
	if err != nil {
		return false
	}
	pub, err := LoadPublicKeyFile(filepath.Join(dir, publicKeyFile))
	if err != nil {
		return false
	}
	derived, ok := priv.Public().(ed25519.PublicKey)
	return ok && bytes.Equal(derived, pub)
}

func (k *Keystore) agentKeyPairExists(name string) bool {
	return keyPairCoherentIn(k.agentDir(name))
}

func (k *Keystore) recoverAgentTransaction(name string) error {
	dir := k.agentDir(name)
	backupDir := k.agentBackupDir(name)
	if _, err := os.Stat(backupDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("checking agent backup directory: %w", err)
	}
	if err := k.validateContainment(backupDir); err != nil {
		return fmt.Errorf("agent backup directory containment check: %w", err)
	}
	if k.agentKeyPairExists(name) {
		if err := os.RemoveAll(backupDir); err != nil {
			return fmt.Errorf("removing committed agent backup: %w", err)
		}
		return nil
	}
	// Check the backup is a coherent pair BEFORE destroying anything. Recovery
	// runs when the active directory is already incomplete, so the backup is the
	// only remaining candidate; promoting one whose halves do not match would
	// install a broken identity and take the evidence of the failure with it.
	// Refusing leaves both directories in place for an operator to inspect,
	// which is recoverable, where a silent bad promotion is not.
	if !keyPairCoherentIn(backupDir) {
		return fmt.Errorf("agent backup for %q is not a coherent key pair; leaving both directories in place for inspection", name)
	}
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("removing incomplete agent directory: %w", err)
	}
	if err := os.Rename(backupDir, dir); err != nil {
		return fmt.Errorf("restoring agent backup: %w", err)
	}
	if err := k.validateContainment(dir); err != nil {
		return fmt.Errorf("restored agent directory containment check: %w", err)
	}
	return nil
}

func (k *Keystore) recoverAgentTransactionForRead(name string) error {
	backupDir := k.agentBackupDir(name)
	if _, err := os.Lstat(backupDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("checking agent backup path: %w", err)
	}
	parent := filepath.Dir(k.agentDir(name))
	if err := k.validateContainment(parent); err != nil {
		return fmt.Errorf("agents directory containment check: %w", err)
	}
	return withAgentLock(filepath.Join(parent, agentLockPrefix+name), func() error {
		return k.recoverAgentTransaction(name)
	})
}

// PrivateKeyPath returns the on-disk path of an agent's private key
// without opening it. Commands that sign and then write an output file
// use this to refuse a destination that names the key they just loaded.
func (k *Keystore) PrivateKeyPath(name string) (string, error) {
	if err := ValidateAgentName(name); err != nil {
		return "", err
	}
	return filepath.Join(k.agentDir(name), privateKeyFile), nil
}

// LoadPrivateKey loads an agent's private key from the keystore.
func (k *Keystore) LoadPrivateKey(name string) (ed25519.PrivateKey, error) {
	if err := ValidateAgentName(name); err != nil {
		return nil, err
	}
	for range 2 {
		if err := k.recoverAgentTransactionForRead(name); err != nil {
			return nil, err
		}
		path := filepath.Join(k.agentDir(name), privateKeyFile)
		if err := k.validateContainment(path); err != nil {
			if errors.Is(err, os.ErrNotExist) && k.agentBackupPending(name) {
				continue
			}
			return nil, fmt.Errorf("private key containment check: %w", err)
		}
		priv, err := LoadPrivateKeyFile(path)
		if errors.Is(err, os.ErrNotExist) && k.agentBackupPending(name) {
			continue
		}
		return priv, err
	}
	return nil, fmt.Errorf("private key unavailable during %w: %w", errConcurrentPublication, os.ErrNotExist)
}

// errConcurrentPublication marks a key that is missing only because another
// process is replacing it.
var errConcurrentPublication = errors.New("concurrent key publication")

// LoadPublicKey loads an agent's own public key from the keystore.
func (k *Keystore) LoadPublicKey(name string) (ed25519.PublicKey, error) {
	if err := ValidateAgentName(name); err != nil {
		return nil, err
	}
	for range 2 {
		if err := k.recoverAgentTransactionForRead(name); err != nil {
			return nil, err
		}
		path := filepath.Join(k.agentDir(name), publicKeyFile)
		if err := k.validateContainment(path); err != nil {
			if errors.Is(err, os.ErrNotExist) && k.agentBackupPending(name) {
				continue
			}
			return nil, fmt.Errorf("public key containment check: %w", err)
		}
		pub, err := LoadPublicKeyFile(path)
		if errors.Is(err, os.ErrNotExist) && k.agentBackupPending(name) {
			continue
		}
		return pub, err
	}
	return nil, fmt.Errorf("public key unavailable during %w: %w", errConcurrentPublication, os.ErrNotExist)
}

func (k *Keystore) agentBackupPending(name string) bool {
	_, err := os.Lstat(k.agentBackupDir(name))
	return err == nil
}

// TrustKey copies a public key file into trusted_keys/<name>.pub.
// Reads the file once, validates the key from memory, then writes.
func (k *Keystore) TrustKey(name, pubKeyPath string) error {
	if err := ValidateAgentName(name); err != nil {
		return err
	}

	data, err := os.ReadFile(filepath.Clean(pubKeyPath))
	if err != nil {
		return fmt.Errorf("reading public key: %w", err)
	}

	// Validate the key from the data we already read.
	if _, err := DecodePublicKey(string(data)); err != nil {
		return fmt.Errorf("invalid public key file: %w", err)
	}

	dir := filepath.Join(k.baseDir, trustedSubdir)
	if err := os.MkdirAll(dir, dirPermission); err != nil {
		return fmt.Errorf("creating trusted keys directory: %w", err)
	}
	if err := k.validateContainment(dir); err != nil {
		return fmt.Errorf("trusted keys directory containment check: %w", err)
	}

	dest := k.trustedKeyPath(name)
	return atomicWrite(dest, data, 0o600)
}

// LoadTrustedKey loads a trusted agent's public key.
func (k *Keystore) LoadTrustedKey(name string) (ed25519.PublicKey, error) {
	if err := ValidateAgentName(name); err != nil {
		return nil, err
	}
	path := k.trustedKeyPath(name)
	if err := k.validateContainment(path); err != nil {
		return nil, fmt.Errorf("trusted key containment check: %w", err)
	}
	return LoadPublicKeyFile(path)
}

// ResolvePublicKey looks up a public key by agent name, checking the agent's
// own keys first, then trusted keys. Only falls through to trusted keys when
// the agent's own key file is not found.
func (k *Keystore) ResolvePublicKey(name string) (ed25519.PublicKey, error) {
	if err := ValidateAgentName(name); err != nil {
		return nil, err
	}
	pub, err := k.LoadPublicKey(name)
	if err == nil {
		return pub, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("loading public key for agent %q: %w", name, err)
	}
	return k.LoadTrustedKey(name)
}

// AgentExists returns whether a private key exists for the given agent.
func (k *Keystore) AgentExists(name string) bool {
	if ValidateAgentName(name) != nil {
		return false
	}
	privPath := filepath.Join(k.agentDir(name), privateKeyFile)
	_, err := os.Stat(privPath)
	return err == nil
}

// ListAgents returns all agent names with generated keys.
func (k *Keystore) ListAgents() ([]string, error) {
	dir := filepath.Join(k.baseDir, agentsSubdir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("listing agents: %w", err)
	}

	var agents []string
	for _, e := range entries {
		if e.IsDir() && !strings.HasPrefix(e.Name(), agentStagePrefix) && !strings.HasPrefix(e.Name(), agentBackupPrefix) {
			agents = append(agents, e.Name())
		}
	}
	sort.Strings(agents)
	return agents, nil
}

// ListTrusted returns all trusted agent names.
func (k *Keystore) ListTrusted() ([]string, error) {
	dir := filepath.Join(k.baseDir, trustedSubdir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("listing trusted keys: %w", err)
	}

	var trusted []string
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() && filepath.Ext(name) == trustedPubSuffix {
			trusted = append(trusted, name[:len(name)-len(trustedPubSuffix)])
		}
	}
	sort.Strings(trusted)
	return trusted, nil
}

func (k *Keystore) agentDir(name string) string {
	return filepath.Join(k.baseDir, agentsSubdir, name)
}

func (k *Keystore) agentStageDir(name string) string {
	return filepath.Join(k.baseDir, agentsSubdir, agentStagePrefix+name)
}

func (k *Keystore) agentBackupDir(name string) string {
	return filepath.Join(k.baseDir, agentsSubdir, agentBackupPrefix+name)
}

// validateContainment resolves symlinks in path and verifies the result
// is inside the keystore base directory. Prevents symlink escape attacks
// where a malicious symlink in the agents/ directory redirects key writes
// to an attacker-controlled location outside the keystore.
func (k *Keystore) validateContainment(path string) error {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("resolving path: %w", err)
	}
	base, err := filepath.EvalSymlinks(k.baseDir)
	if err != nil {
		return fmt.Errorf("resolving base dir: %w", err)
	}
	rel, err := filepath.Rel(base, resolved)
	if err != nil || strings.HasPrefix(rel, "..") {
		return fmt.Errorf("path %q resolves outside keystore %q", path, k.baseDir)
	}
	return nil
}

func (k *Keystore) trustedKeyPath(name string) string {
	return filepath.Join(k.baseDir, trustedSubdir, name+trustedPubSuffix)
}

// PublicKeyPath returns the path to an agent's public key file.
func (k *Keystore) PublicKeyPath(name string) string {
	return filepath.Join(k.agentDir(name), publicKeyFile)
}
