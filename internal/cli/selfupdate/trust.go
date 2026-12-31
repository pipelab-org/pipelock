// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package selfupdate

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"filippo.io/mldsa"

	"github.com/luckyPipewrench/pipelock/internal/atomicfile"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/jsonscan"
	releasetrust "github.com/luckyPipewrench/pipelock/internal/release"
	"github.com/luckyPipewrench/pipelock/internal/rules"
)

const (
	trustSuffix = ".pipelock-trust.json"
	trustSchema = "pipelock-update-trust-v1"

	// maxSavedRevokedKeys exceeds the per-manifest revocation limit so a single
	// manifest at the limit cannot fill the saved state and block a recovery
	// release. 512 max-length key IDs still fit within maxTrustBytes (64 KiB).
	maxSavedRevokedKeys = 512

	// Fits maxSavedRevokedKeys max-length key IDs plus schema and version.
	maxTrustBytes = 64 << 10

	// Readable by everyone because --check needs no write access. The contents
	// are public key IDs and a version number.
	trustPerm = 0o644
)

var (
	// ErrTrustState is returned when the saved update trust can't be read. The
	// update stops: ignoring the file could bring back a revoked key.
	ErrTrustState = errors.New("saved update trust is unusable")
	// ErrOlderThanAccepted is returned when the offered release is older than
	// one this install already accepted.
	ErrOlderThanAccepted = errors.New("offered release is older than one this install already accepted")
)

// trustState is what this install learned from verified releases. It sits beside
// the binary, so whoever can change it can already replace the binary. Neither
// field can add trust: a missing file leaves the keys built into the binary.
type trustState struct {
	Schema string `json:"schema"`
	// HighestVersion survives a rollback, so a rolled-back install isn't
	// offered a release older than the one it came from.
	HighestVersion string `json:"highest_version,omitempty"`
	// RevokedKeys survives a rollback to a binary that still embeds the key.
	RevokedKeys []string `json:"revoked_keys,omitempty"`
}

func (o *Options) trustPath() string { return o.TargetPath + trustSuffix }

// requiresMLDSA reports whether the installed binary was built to require both
// release signatures. Any non-blank value counts, so a malformed keyring is
// refused later and never read as "not required".
func (o *Options) requiresMLDSA() bool { return strings.TrimSpace(o.ReleaseMLDSAKeyringHex) != "" }

// loadTrust reads the saved state. A binary without an ML-DSA keyring neither
// reads nor writes it, so its behavior is unchanged.
func (o *Options) loadTrust() (state trustState, found bool, err error) {
	if !o.requiresMLDSA() {
		return trustState{}, false, nil
	}
	path := o.trustPath()
	fail := func(err error) (trustState, bool, error) {
		return trustState{}, false, fmt.Errorf("%w: %s: %w; nothing was changed. "+
			"Restore the file, or delete it to trust only the keys built into this binary", ErrTrustState, path, err)
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return trustState{Schema: trustSchema}, false, nil
	}
	if err != nil {
		return fail(err)
	}
	if !info.Mode().IsRegular() {
		return fail(errors.New("not a regular file"))
	}
	f, err := os.Open(path) // #nosec G304 -- fixed name beside the update target
	if err != nil {
		return fail(err)
	}
	defer func() { _ = f.Close() }()
	finfo, err := f.Stat()
	if err != nil {
		return fail(err)
	}
	if !finfo.Mode().IsRegular() || !os.SameFile(info, finfo) {
		return fail(errors.New("file changed while opening"))
	}
	data, err := io.ReadAll(io.LimitReader(f, maxTrustBytes+1))
	if err != nil {
		return fail(err)
	}
	if len(data) > maxTrustBytes {
		return fail(fmt.Errorf("exceeds %d bytes", maxTrustBytes))
	}
	if err := jsonscan.RejectNonCanonicalFields(data, &state); err != nil {
		return fail(err)
	}
	if err := json.Unmarshal(data, &state); err != nil {
		return fail(err)
	}
	if state.Schema != trustSchema {
		return fail(fmt.Errorf("unsupported schema %q", state.Schema))
	}
	if state.HighestVersion != "" && !isComparableReleaseTag(state.HighestVersion) {
		return fail(fmt.Errorf("invalid version %q", state.HighestVersion))
	}
	if err := releasetrust.ValidateRevokedKeysLimit(state.RevokedKeys, maxSavedRevokedKeys); err != nil {
		return fail(err)
	}
	return state, true, nil
}

// learnTrust merges newly verified facts into the saved state and writes it
// durably. It only ever raises the version and adds revocations. The caller
// holds no lock: on Unix a concurrent update could overwrite this one's entry,
// and the next release repeats the full revocation list.
func (o *Options) learnTrust(version string, revoked []string) error {
	if !o.requiresMLDSA() {
		return nil
	}
	state, _, err := o.loadTrust()
	if err != nil {
		return err
	}
	before := state.HighestVersion
	state.HighestVersion = newerTag(state.HighestVersion, version)
	changed := state.HighestVersion != before
	for _, id := range revoked {
		if !slices.Contains(state.RevokedKeys, id) {
			state.RevokedKeys = append(state.RevokedKeys, id)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	if err := releasetrust.ValidateRevokedKeysLimit(state.RevokedKeys, maxSavedRevokedKeys); err != nil {
		return fmt.Errorf("%w: %s: %w. Restore the file, or delete it to trust only the keys built into this binary", ErrTrustState, o.trustPath(), err)
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding update trust: %w", err)
	}
	if err := atomicfile.Write(o.trustPath(), append(data, '\n'), trustPerm); err != nil {
		return fmt.Errorf("saving update trust %s: %w", o.trustPath(), err)
	}
	return nil
}

// isComparableReleaseTag reports whether tag is a valid product release tag
// that rules.CompareReleaseVersions can order. Dev and git-describe builds
// match IsProductReleaseTag syntactically but have no place in the release
// order and must never become the floor.
func isComparableReleaseTag(tag string) bool {
	if !cliutil.IsProductReleaseTag(tag) {
		return false
	}
	_, ok := rules.CompareReleaseVersions(tag, tag)
	return ok
}

// newerTag returns the newer of two release tags. A source build has no place in
// the release order and never becomes the floor.
func newerTag(have, candidate string) string {
	candidate = "v" + versionTag(candidate)
	if !isComparableReleaseTag(candidate) {
		return have
	}
	if have == "" {
		return candidate
	}
	if order, ok := rules.CompareReleaseVersions(have, candidate); ok && order < 0 {
		return candidate
	}
	return have
}

// checkFloor refuses an automatically chosen release older than one already
// accepted. A release the operator names with --version is their decision and
// still needs both signatures.
func (o *Options) checkFloor(state trustState, tag string) error {
	if o.TargetVersion != "" || state.HighestVersion == "" {
		return nil
	}
	order, ok := rules.CompareReleaseVersions(tag, state.HighestVersion)
	if ok && order >= 0 {
		return nil
	}
	return fmt.Errorf("%w: offered %s, already accepted %s; nothing was changed. "+
		"To install it anyway, run the same command with --version %s", ErrOlderThanAccepted, tag, state.HighestVersion, tag)
}

// trustFor is the trust this binary applies to one release.
func (o *Options) trustFor(tag string, state trustState) releasetrust.Trust {
	return releasetrust.Trust{
		Ed25519Hex:   o.channelKeys(o.ReleaseKeyringHex, ed25519.PublicKeySize, tag),
		MLDSAHex:     o.channelKeys(o.ReleaseMLDSAKeyringHex, mldsa.MLDSA87PublicKeySize, tag),
		RequireMLDSA: o.requiresMLDSA(),
		Revoked:      state.RevokedKeys,
	}
}

// channelKeys returns the embedded keys allowed to sign tag. A Preview build's
// keyring is its Preview key followed by the Stable keys (scripts/preview-sign.sh
// enforces that). The Preview key may sign only Previews: whoever holds it must
// not be able to hand a Preview user something labelled as a Stable release.
func (o *Options) channelKeys(keyringHex string, keySize int, tag string) string {
	if !cliutil.IsPreviewVersion(o.CurrentVersion) || cliutil.IsPreviewVersion(tag) {
		return keyringHex
	}
	// Validate the whole ML-DSA keyring before stripping the Preview entry, so
	// a malformed or duplicate embedded keyring (such as Preview==Stable) is
	// never masked on Stable updates.
	if keySize == mldsa.MLDSA87PublicKeySize {
		if _, err := releasetrust.CheckMLDSAKeyring(keyringHex); err != nil {
			return keyringHex
		}
	}
	first, stable, _ := strings.Cut(keyringHex, ",")
	if raw, err := hex.DecodeString(strings.TrimSpace(first)); err != nil || len(raw) != keySize {
		return keyringHex
	}
	// A repeated Preview key must not come back as a Stable one.
	keys := strings.Split(stable, ",")
	keys = slices.DeleteFunc(keys, func(k string) bool { return strings.EqualFold(strings.TrimSpace(k), strings.TrimSpace(first)) })
	return strings.Join(keys, ",")
}

// revocationsFrom returns the revocations a verified release may teach. Preview
// releases teach none: their key is held online, and whoever stole it could
// otherwise lock Preview users out of Stable for good.
func revocationsFrom(m releasetrust.Manifest) []string {
	if cliutil.IsPreviewVersion(m.Tag) {
		return nil
	}
	return m.RevokedKeys
}
