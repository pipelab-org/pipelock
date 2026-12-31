// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package selfupdate

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"filippo.io/mldsa"

	releasetrust "github.com/luckyPipewrench/pipelock/internal/release"
	"github.com/luckyPipewrench/pipelock/internal/rules"
)

// firstVersionWithUpdate is the earliest release that ships the "update"
// subcommand. Any target version strictly older than this lacks the rollback
// command, so the operator needs a manual recovery path printed.
const firstVersionWithUpdate = "v2.8.0"

// versionTag strips only a leading "v" and surrounding whitespace, PRESERVING
// any pre-release/build suffix. Use this for asset-name resolution and the
// extracted-binary version check, where "v2.8.0-rc1" must stay "2.8.0-rc1"
// (GoReleaser keeps the suffix in the archive name and the binary reports it).
func versionTag(v string) string {
	return strings.TrimPrefix(strings.TrimSpace(v), "v")
}

// bareVersion additionally strips the pre-release/build suffix, leaving only the
// X.Y.Z core for semver COMPARISON. "v2.7.0" -> "2.7.0", "2.7.0-rc1" -> "2.7.0".
// Never use it for asset names or version-token matching (see versionTag).
func bareVersion(v string) string {
	v = versionTag(v)
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v = v[:i]
	}
	return v
}

// parseSemver parses "X.Y.Z" into three ints. Returns ok=false if not parseable
// (e.g. a "0.0.0-dev.unknown" dev build's core still parses, but "unknown" does not).
func parseSemver(v string) (major, minor, patch int, ok bool) {
	parts := strings.Split(bareVersion(v), ".")
	if len(parts) != 3 {
		return 0, 0, 0, false
	}
	var err error
	if major, err = strconv.Atoi(parts[0]); err != nil {
		return 0, 0, 0, false
	}
	if minor, err = strconv.Atoi(parts[1]); err != nil {
		return 0, 0, 0, false
	}
	if patch, err = strconv.Atoi(parts[2]); err != nil {
		return 0, 0, 0, false
	}
	return major, minor, patch, true
}

// isNewer reports whether latest is a newer release than current. If current is
// not parseable semver (dev build), ANY parseable latest counts as newer so a
// dev build can always move to a real release. Within one X.Y.Z a prerelease is
// older than its release, so 3.9.1-preview.1 moves to 3.9.1. A source build of
// that X.Y.Z has no place in that order and stays where it is.
func isNewer(current, latest string) bool {
	cMaj, cMin, cPatch, cOK := parseSemver(current)
	lMaj, lMin, lPatch, lOK := parseSemver(latest)
	if !lOK {
		return false // can't reason about a non-semver target
	}
	if !cOK {
		return true // dev/unknown current -> any real release is "newer"
	}
	switch {
	case lMaj != cMaj:
		return lMaj > cMaj
	case lMin != cMin:
		return lMin > cMin
	case lPatch != cPatch:
		return lPatch > cPatch
	default:
		order, ok := rules.CompareReleaseVersions(current, latest)
		return ok && order < 0
	}
}

// lacksUpdateCommand reports whether the given release version predates the
// "update" subcommand. When true, "pipelock update --rollback" will not be
// available from the downgraded binary.
func lacksUpdateCommand(version string) bool {
	// Compare X.Y.Z only: a prerelease of the first such release has the command.
	return isNewer(bareVersion(version), firstVersionWithUpdate)
}

// Check resolves the latest (or pinned) release and reports status WITHOUT
// making any changes. Used by --check.
func (o *Options) Check(ctx context.Context) (*Status, error) {
	if err := o.fillDefaults(); err != nil {
		return nil, err
	}
	state, err := o.loadTrust()
	if err != nil {
		return nil, err
	}
	rel, err := o.fetchRelease(ctx)
	if err != nil {
		return nil, err
	}
	st := &Status{
		CurrentVersion:  o.CurrentVersion,
		LatestVersion:   rel.TagName,
		TargetPath:      o.TargetPath,
		UpdateAvailable: isNewer(o.CurrentVersion, rel.TagName),
	}
	if st.UpdateAvailable {
		if err := o.checkFloor(state, rel.TagName); err != nil {
			st.UpdateAvailable = false
			return st, err
		}
	}
	return st, nil
}

// Run performs the full verified update: resolve release -> verify the native
// Ed25519 release manifest -> optionally verify legacy cosign material ->
// download archive -> checksum match -> extract -> back up -> platform replace.
// Verification failures leave the installed binary untouched. Replacement errors
// report whether the original is intact, restored, or needs manual recovery.
//
// The cobra layer is responsible for any interactive confirmation before
// calling Run; Run itself always proceeds (it is the "yes" path).
func (o *Options) Run(ctx context.Context) (*Status, error) {
	if err := o.fillDefaults(); err != nil {
		return nil, err
	}
	state, err := o.loadTrust()
	if err != nil {
		return nil, err
	}
	rel, err := o.fetchRelease(ctx)
	if err != nil {
		return nil, err
	}

	st := &Status{
		CurrentVersion:  o.CurrentVersion,
		LatestVersion:   rel.TagName,
		TargetPath:      o.TargetPath,
		UpdateAvailable: isNewer(o.CurrentVersion, rel.TagName),
	}

	// Nothing to do unless pinned to a specific version or genuinely newer.
	if !st.UpdateAvailable && o.TargetVersion == "" {
		return st, ErrUpToDate
	}
	if err := o.checkFloor(state, rel.TagName); err != nil {
		st.UpdateAvailable = false
		return st, err
	}

	if o.confirmedVersion != "" && rel.TagName != o.confirmedVersion {
		return st, fmt.Errorf("you confirmed %s, but %s is available now; run the update again", o.confirmedVersion, rel.TagName)
	}

	// Writability gate FIRST — never start a destructive flow we can't finish.
	if err := checkWritable(o.TargetPath); err != nil {
		return st, err
	}

	assetVer := versionTag(rel.TagName)
	isZip := o.GOOS == "windows"
	asset := assetName(assetVer, o.GOOS, o.GOARCH)
	st.Asset = asset

	// Resolve all asset URLs up front; an unsupported os/arch is an early abort.
	archiveURL, err := assetURL(rel, asset)
	if err != nil {
		return st, fmt.Errorf("%w: %s/%s (looked for %s)", ErrUnsupportedPlatform, o.GOOS, o.GOARCH, asset)
	}
	sumsURL, err := assetURL(rel, checksumsFile)
	if err != nil {
		return st, fmt.Errorf("resolving checksums asset: %w", err)
	}
	manifestURL, err := assetURL(rel, releasetrust.ManifestFile)
	if err != nil {
		return st, fmt.Errorf("%w: resolving release manifest: %w", ErrSignatureVerify, err)
	}
	manifestSigURL, err := assetURL(rel, releasetrust.ManifestSigFile)
	if err != nil {
		return st, fmt.Errorf("%w: resolving release manifest signature: %w", ErrSignatureVerify, err)
	}

	var manifestMLDSAURL string
	if o.requiresMLDSA() {
		if manifestMLDSAURL, err = assetURL(rel, releasetrust.ManifestMLDSASigFile); err != nil {
			return st, fmt.Errorf("%w: %s doesn't carry the ML-DSA signature this build requires. "+
				"To go back to a release from before both signatures were required, use --rollback or install it manually: %w",
				ErrSignatureVerify, rel.TagName, err)
		}
	}

	// Stage checksums + signature material in the target directory's tempdir so
	// cosign can read them by path and the extracted binary lands on the same FS.
	dir := filepath.Dir(o.TargetPath)

	// --- 1. release.json native authenticity (mandatory fail-closed) ---
	manifestData, err := o.httpGet(ctx, manifestURL)
	if err != nil {
		return st, fmt.Errorf("%w: downloading %s: %w", ErrSignatureVerify, releasetrust.ManifestFile, err)
	}
	manifestSig, err := o.httpGet(ctx, manifestSigURL)
	if err != nil {
		return st, fmt.Errorf("%w: downloading %s: %w", ErrSignatureVerify, releasetrust.ManifestSigFile, err)
	}
	var manifestMLDSASig []byte
	if o.requiresMLDSA() {
		if manifestMLDSASig, err = o.httpGet(ctx, manifestMLDSAURL); err != nil {
			return st, fmt.Errorf("%w: downloading %s: %w", ErrSignatureVerify, releasetrust.ManifestMLDSASigFile, err)
		}
	}
	verification, err := o.trustFor(rel.TagName, state).Verify(manifestData, manifestSig, manifestMLDSASig)
	if err != nil {
		if errors.Is(err, releasetrust.ErrNoReleaseKey) && strings.TrimSpace(o.ReleaseKeyringHex) == "" {
			err = fmt.Errorf("%w: this binary has no embedded release verification keys; "+
				"install an official release, or update manually after verifying the release archive "+
				"(https://github.com/pipelab-org/pipelock#quick-start)", err)
		}
		return st, fmt.Errorf("%w: native release manifest: %w", ErrSignatureVerify, err)
	}
	if verification.Manifest.Tag != rel.TagName {
		return st, fmt.Errorf("%w: release metadata tag %q does not match manifest tag %q", ErrSignatureVerify, rel.TagName, verification.Manifest.Tag)
	}
	// Save withdrawals as soon as the release proves them. They hold even if a
	// later step fails, and a rollback can't lose what was never written.
	if err := o.saveRevocations(verification.Manifest, manifestData, manifestSig, manifestMLDSASig); err != nil {
		if errors.Is(err, ErrOlderThanAccepted) {
			st.UpdateAvailable = false
		}
		return st, err
	}
	assetMeta, err := releasetrust.FindAsset(verification.Manifest, asset, o.GOOS, o.GOARCH, archiveBinaryName(o.GOOS))
	if err != nil {
		return st, fmt.Errorf("%w: %w", ErrSignatureVerify, err)
	}

	// --- 2. checksums.txt integrity, anchored by the signed manifest ---
	sums, err := o.httpGet(ctx, sumsURL)
	if err != nil {
		return st, fmt.Errorf("downloading %s: %w", checksumsFile, err)
	}
	if got := sha256Hex(sums); got != verification.Manifest.ChecksumFileSHA256 {
		return st, fmt.Errorf("%w: %s got %s want %s", ErrSignatureVerify, checksumsFile, got, verification.Manifest.ChecksumFileSHA256)
	}

	// --- 3. optional cosign verification for external auditors ---
	if err := o.stageAndVerifySignature(ctx, rel, dir, sums); err != nil {
		return st, err // ErrSignatureVerify -> fail-closed, no changes
	}
	st.SignatureSkipped = false
	st.SignatureVerified = true
	st.MLDSAVerified = verification.MLDSAKeyID != ""

	// --- 4. download archive + exact checksum match ---
	archive, err := o.httpGet(ctx, archiveURL)
	if err != nil {
		return st, fmt.Errorf("downloading %s: %w", asset, err)
	}
	wantSum, ok := parseChecksums(sums)[asset]
	if !ok {
		return st, fmt.Errorf("%w: %s has no entry in %s", ErrChecksumMismatch, asset, checksumsFile)
	}
	gotArchiveSum := sha256Hex(archive)
	if gotArchiveSum != wantSum {
		return st, fmt.Errorf("%w: %s got %s want %s", ErrChecksumMismatch, asset, gotArchiveSum, wantSum)
	}
	if gotArchiveSum != assetMeta.SHA256 {
		return st, fmt.Errorf("%w: %s got %s want manifest %s", ErrChecksumMismatch, asset, gotArchiveSum, assetMeta.SHA256)
	}

	// --- 5. extract the pipelock binary into the target dir (atomic-rename ready) ---
	tmpPath, err := extractBinary(archive, isZip, dir, archiveBinaryName(o.GOOS))
	if err != nil {
		return st, err
	}
	// The replacement helper owns restoration if installation fails.

	// --- 6. back up current + platform replacement ---
	// Hold the replacement lock across the last trust check, the binary swap and
	// the floor write, so another update can't change the trust in between.
	unlock, err := acquireReplacementLock(o.TargetPath)
	if err != nil {
		_ = removeQuiet(tmpPath)
		return st, err
	}
	defer unlock()

	backup, err := installBinaryLocked(o.TargetPath, tmpPath, func() error {
		// Another update may have finished during the download. Its newer version
		// or withdrawn keys apply to this one too.
		if err := o.reverifyUnderLock(rel.TagName, manifestData, manifestSig, manifestMLDSASig); err != nil {
			return err
		}
		// Save the running version first. An interrupted --version downgrade must
		// not leave an older binary that has forgotten it.
		return o.learnTrust(newerTag("", o.CurrentVersion), nil)
	})
	if err != nil {
		_ = removeQuiet(tmpPath)
		if errors.Is(err, ErrOlderThanAccepted) {
			st.UpdateAvailable = false
		}
		return st, err
	}
	st.BackupPath = backup
	st.Applied = true
	// Only an installed release raises the floor. A failure here is worth a
	// warning, not a report that the update failed.
	if err := o.learnTrust(newerTag("", rel.TagName), revocationsFrom(verification.Manifest)); err != nil {
		_, _ = fmt.Fprintf(o.Stderr, "warning: %s is installed, but its version wasn't saved for use after a rollback: %v\n", rel.TagName, err)
	}

	// Warn when the installed version predates the "update" command. The
	// downgraded binary has no "pipelock update --rollback" so the operator
	// needs the manual recovery path printed before they lose this binary.
	if lacksUpdateCommand(rel.TagName) {
		_, _ = fmt.Fprintf(o.Stderr,
			"\nWARNING: %s predates the 'update' command.\n"+
				"'pipelock update --rollback' will NOT be available from the downgraded binary.\n"+
				"To restore manually, run:\n  mv %s %s\n",
			rel.TagName, shellQuote(st.BackupPath), shellQuote(o.TargetPath))
	}

	return st, nil
}

// reverifyUnderLock reloads the saved trust under the replacement lock and
// confirms the release still clears both the version floor and any newly
// withdrawn keys before trust or the binary changes.
func (o *Options) reverifyUnderLock(tag string, manifestData, manifestSig, manifestMLDSASig []byte) error {
	current, err := o.loadTrust()
	if err != nil {
		return err
	}
	if err := o.checkFloor(current, tag); err != nil {
		return err
	}
	if _, err := o.trustFor(tag, current).Verify(manifestData, manifestSig, manifestMLDSASig); err != nil {
		return fmt.Errorf("%w: native release manifest: %w", ErrSignatureVerify, err)
	}
	return nil
}

// saveRevocations records the keys a verified release withdraws.
func (o *Options) saveRevocations(m releasetrust.Manifest, manifestData, manifestSig, manifestMLDSASig []byte) error {
	revoked := revocationsFrom(m)
	if len(revoked) == 0 || !o.requiresMLDSA() {
		return nil
	}
	unlock, err := acquireReplacementLock(o.TargetPath)
	if err != nil {
		return err
	}
	defer unlock()
	if err := o.reverifyUnderLock(m.Tag, manifestData, manifestSig, manifestMLDSASig); err != nil {
		return err
	}
	return o.learnTrust("", revoked)
}

// shellQuote single-quotes a path so the printed manual-recovery command is
// safe to paste verbatim even when the path contains spaces or shell
// metacharacters. Embedded single quotes are escaped by closing the quoted
// string, adding an escaped quote, and reopening the quoted string.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// Rollback restores the previous binary from <target>.bak.
func (o *Options) Rollback(_ context.Context) (*Status, error) {
	if err := o.fillDefaults(); err != nil {
		return nil, err
	}
	st := &Status{
		CurrentVersion: o.CurrentVersion,
		TargetPath:     o.TargetPath,
	}
	if err := checkWritable(o.TargetPath); err != nil {
		return st, err
	}
	unlock, err := acquireReplacementLock(o.TargetPath)
	if err != nil {
		return st, err
	}
	defer unlock()
	backup, err := rollbackLocked(o.TargetPath)
	if err != nil {
		return st, err
	}
	st.BackupPath = backup
	st.Applied = true
	// Rollback is the recovery path, so trouble with the record never blocks it.
	if err := o.learnTrust(o.CurrentVersion, nil); err != nil {
		_, _ = fmt.Fprintf(o.Stderr, "warning: rolling back without a saved record of this version: %v\n", err)
	}
	if o.requiresMLDSA() && !o.targetHoldsMLDSAKey() {
		_, _ = fmt.Fprintln(o.Stderr, "warning: the restored binary may be from before both release signatures were required. "+
			"If so, its next update checks only the Ed25519 signature.")
	}
	return st, nil
}

// targetHoldsMLDSAKey reports whether the installed file contains one of this
// build's ML-DSA keys. A build that requires both signatures carries its keys as
// plain text, and the saved record can't tell which build a backup holds.
// Only a full public key counts. The damaged-key sentinel is the word "invalid",
// and that word also appears in an ordinary binary that has no ML-DSA key.
func (o *Options) targetHoldsMLDSAKey() bool {
	data, err := os.ReadFile(o.TargetPath)
	if err != nil {
		return false
	}
	for key := range strings.SplitSeq(o.ReleaseMLDSAKeyringHex, ",") {
		key = strings.TrimSpace(key)
		if !mldsaPublicKeyText(key) {
			continue
		}
		if bytes.Contains(data, []byte(key)) {
			return true
		}
	}
	return false
}

func mldsaPublicKeyText(key string) bool {
	if len(key) != hex.EncodedLen(mldsa.MLDSA87PublicKeySize) {
		return false
	}
	_, err := hex.DecodeString(key)
	return err == nil
}

// stageAndVerifySignature writes checksums.txt (+ .sig + .pem if present) into
// a private temp dir under dir, then runs cosign verification when cosign is
// available. Native release.json verification is mandatory and happens before
// this helper, so cosign absence is no longer a checksum-only bypass.
func (o *Options) stageAndVerifySignature(ctx context.Context, rel *release, dir string, sums []byte) error {
	if !o.CosignAvailable() {
		return nil
	}
	stageDir, err := os.MkdirTemp(dir, ".pipelock-verify-*")
	if err != nil {
		return fmt.Errorf("creating verification temp dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(stageDir) }()

	if err := writeFileQuiet(filepath.Join(stageDir, checksumsFile), sums); err != nil {
		return fmt.Errorf("staging %s: %w", checksumsFile, err)
	}

	// Best-effort fetch of signature + certificate. If they're missing from the
	// release AND cosign is present, verification will fail closed below.
	if sigURL, e := assetURL(rel, checksumsSig); e == nil {
		if sig, ge := o.httpGet(ctx, sigURL); ge == nil {
			_ = writeFileQuiet(filepath.Join(stageDir, checksumsSig), sig)
		}
	}
	if pemURL, e := assetURL(rel, checksumsPEM); e == nil {
		if pem, ge := o.httpGet(ctx, pemURL); ge == nil {
			_ = writeFileQuiet(filepath.Join(stageDir, checksumsPEM), pem)
		}
	}

	if err := o.verifyPublisherSignature(ctx, stageDir, rel.TagName); err != nil {
		return err
	}
	return nil
}
