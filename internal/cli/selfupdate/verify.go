// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package selfupdate

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
)

// parseChecksums maps filename -> sha256 hex from a GoReleaser checksums.txt.
// Each line is "<hex>  <filename>". Lines that don't parse are skipped.
func parseChecksums(data []byte) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		out[fields[1]] = strings.ToLower(fields[0])
	}
	return out
}

// verifyPublisherSignature checks checksums.txt against its keyless cosign
// signature. This is an optional secondary ecosystem check; native release.json
// verification is the mandatory publisher-authentication path. If cosign is
// present and rejects the signature, the updater still fails closed.
//
// The certificate must name one of the release workflow's exact identities for
// this tag: the current repository or its organization home after the move.
// Each is tried as an exact match; the signature is accepted only if one of
// them verifies, and the error reports every rejection.
func (o *Options) verifyPublisherSignature(ctx context.Context, dir, tagName string) error {
	var rejections []string
	for _, identity := range releaseWorkflowIdentities(tagName) {
		// #nosec G204 -- all args are fixed consts or paths we constructed in our temp dir.
		out, runErr := o.RunCommand(ctx, cosignBinary,
			"verify-blob",
			"--certificate", filepath.Join(dir, checksumsPEM),
			"--signature", filepath.Join(dir, checksumsSig),
			"--certificate-identity", identity,
			"--certificate-oidc-issuer", oidcIssuer,
			filepath.Join(dir, checksumsFile),
		)
		if runErr == nil {
			return nil
		}
		if ctx.Err() != nil {
			return fmt.Errorf("%w: cosign verify-blob: %w", ErrSignatureVerify, ctx.Err())
		}
		rejections = append(rejections, fmt.Sprintf("%s: %s: %s", identity, runErr.Error(), strings.TrimSpace(string(out))))
	}
	return fmt.Errorf("%w: cosign verify-blob rejected every release identity: %s", ErrSignatureVerify, strings.Join(rejections, "; "))
}

// releaseWorkflowIdentities lists the exact signer identities accepted for tag.
// A Preview and a release never accept each other's workflow.
func releaseWorkflowIdentities(tagName string) []string {
	if cliutil.IsPreviewVersion(tagName) {
		return []string{previewWorkflowIdentity}
	}
	return []string{
		fmt.Sprintf(releaseWorkflowIdentity, tagName),
		fmt.Sprintf(orgReleaseWorkflowIdentity, tagName),
	}
}

// sha256Hex returns the lowercase hex SHA256 of data.
func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func archiveBinaryName(goos string) string {
	if goos == "windows" {
		return binaryName + ".exe"
	}
	return binaryName
}

// extractBinary pulls the single expected binary out of a release
// archive (tar.gz or zip) into a temp file in dir. It rejects path-traversal
// and absolute-path entries (zip-slip / tar "..") and only ever writes the
// expected binary name. Returns the temp file path; caller is responsible for
// removing it on any later failure.
func extractBinary(archive []byte, isZip bool, dir, expectedBinary string) (string, error) {
	pattern := ".pipelock-update-*"
	if strings.HasSuffix(expectedBinary, ".exe") {
		pattern += ".exe"
	}
	tmp, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", fmt.Errorf("creating temp file in %q: %w", dir, err)
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}

	var writeErr error
	if isZip {
		writeErr = extractZip(archive, tmp, expectedBinary)
	} else {
		writeErr = extractTarGz(archive, tmp, expectedBinary)
	}
	if writeErr != nil {
		cleanup()
		return "", writeErr
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("closing temp file: %w", err)
	}
	// Executable bit is required for a binary — deliberate 0o600-rule exception.
	if err := os.Chmod(tmpPath, extractedBinaryPerm); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("setting executable bit: %w", err)
	}
	return tmpPath, nil
}

// safeEntryName validates an archive entry name and returns its base name. It
// rejects absolute paths and any entry containing a ".." traversal segment.
func safeEntryName(name string) (string, error) {
	if strings.Contains(name, "\x00") || strings.Contains(name, ":") {
		return "", fmt.Errorf("%w: invalid path %q", ErrUnsafeArchive, name)
	}
	clean := path.Clean(strings.ReplaceAll(name, `\`, "/"))
	if path.IsAbs(clean) || strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("%w: absolute path %q", ErrUnsafeArchive, name)
	}
	for _, seg := range strings.Split(clean, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: traversal in %q", ErrUnsafeArchive, name)
		}
	}
	return path.Base(clean), nil
}

// extractTarGz writes the entry whose base name equals expectedBinary into w.
func extractTarGz(archive []byte, w io.Writer, expectedBinary string) error {
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return fmt.Errorf("opening gzip stream: %w", err)
	}
	defer func() { _ = gz.Close() }()

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("reading tar entry: %w", err)
		}
		base, err := safeEntryName(hdr.Name)
		if err != nil {
			return err
		}
		if hdr.Typeflag != tar.TypeReg || base != expectedBinary {
			continue
		}
		if hdr.Size > maxDownloadBytes {
			return fmt.Errorf("extracting %q: %w", expectedBinary, ErrBinaryTooLarge)
		}
		if err := copyBounded(w, tr); err != nil {
			return fmt.Errorf("extracting %q: %w", expectedBinary, err)
		}
		return nil
	}
	return fmt.Errorf("%w: %s not found in archive", ErrAssetNotFound, expectedBinary)
}

// extractZip writes the entry whose base name equals expectedBinary into w.
func extractZip(archive []byte, w io.Writer, expectedBinary string) error {
	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return fmt.Errorf("opening zip archive: %w", err)
	}
	for _, f := range zr.File {
		base, err := safeEntryName(f.Name)
		if err != nil {
			return err
		}
		if f.FileInfo().IsDir() || base != expectedBinary {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return fmt.Errorf("opening %q in zip: %w", expectedBinary, err)
		}
		copyErr := copyBounded(w, rc)
		_ = rc.Close()
		if copyErr != nil {
			return fmt.Errorf("extracting %q: %w", expectedBinary, copyErr)
		}
		return nil
	}
	return fmt.Errorf("%w: %s not found in archive", ErrAssetNotFound, expectedBinary)
}

func copyBounded(w io.Writer, r io.Reader) error {
	n, err := io.Copy(w, io.LimitReader(r, maxDownloadBytes+1))
	if err != nil {
		return err
	}
	if n > maxDownloadBytes {
		return ErrBinaryTooLarge
	}
	return nil
}

// checkWritable confirms the target directory can accept the temp+rename update
// path BEFORE any destructive step. Returns ErrNotWritable otherwise so the
// caller can abort cleanly with a privileged-path message.
func checkWritable(target string) error {
	dir := filepath.Dir(target)
	// Directory must be writable for the atomic temp+rename.
	probe, err := os.CreateTemp(dir, ".pipelock-write-probe-*")
	if err != nil {
		return fmt.Errorf("%w: directory %q: %s", ErrNotWritable, dir, err.Error())
	}
	_ = probe.Close()
	_ = os.Remove(probe.Name())
	return nil
}

// installBinary saves the current binary to <target>.bak, replacing the previous
// backup, then installs the verified candidate through the platform replacement
// helper. That helper owns restoration; copying over a running image on failure
// would itself fail on Windows and misreport an intact original as lost.
func installBinary(target, tmpPath string) (backupPath string, err error) {
	backupPath = target + backupSuffix
	unlock, err := acquireReplacementLock(target)
	if err != nil {
		return backupPath, err
	}
	defer unlock()

	if err := checkReplacementReady(target); err != nil {
		return backupPath, err
	}

	// Back up the current binary by copying its bytes (the original keeps its
	// inode; copy preserves the running process's mapping on Linux).
	if err := copyFile(target, backupPath); err != nil {
		return "", fmt.Errorf("backing up current binary: %w", err)
	}

	if err := replaceBinary(tmpPath, target); err != nil {
		return backupPath, fmt.Errorf("installing new binary (backup at %s): %w", backupPath, err)
	}
	return backupPath, nil
}

// rollback restores <target>.bak over the target binary. Returns ErrNoBackup if
// no backup exists.
func rollback(target string) (backupPath string, err error) {
	backupPath = target + backupSuffix
	unlock, err := acquireReplacementLock(target)
	if err != nil {
		return backupPath, err
	}
	defer unlock()
	if _, statErr := os.Stat(backupPath); statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return backupPath, ErrNoBackup
		}
		return backupPath, fmt.Errorf("checking backup %q: %w", backupPath, statErr)
	}
	// Stage the restored bytes into a temp file in the target dir, then replace.
	dir := filepath.Dir(target)
	tmp, err := os.CreateTemp(dir, ".pipelock-rollback-*")
	if err != nil {
		return backupPath, fmt.Errorf("creating temp file: %w", err)
	}
	tmpPath := tmp.Name()
	_ = tmp.Close()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := copyFile(backupPath, tmpPath); err != nil {
		_ = os.Remove(tmpPath)
		return backupPath, fmt.Errorf("staging backup: %w", err)
	}
	if err := restoreBinary(tmpPath, target); err != nil {
		_ = os.Remove(tmpPath)
		return backupPath, fmt.Errorf("restoring backup: %w", err)
	}
	return backupPath, nil
}

// copyFile copies src to dst with the executable binary perm. dst is written
// via a temp + rename in dst's directory so a partial copy never leaves a
// corrupt file. perm is fixed at extractedBinaryPerm (0o755) because both
// callers copy executables.
func copyFile(src, dst string) error {
	const perm = extractedBinaryPerm
	in, err := os.Open(src) // #nosec G304 -- src is a path we control (target binary or our temp file)
	if err != nil {
		return fmt.Errorf("opening %q: %w", src, err)
	}
	defer func() { _ = in.Close() }()

	tmp, err := os.CreateTemp(filepath.Dir(dst), ".pipelock-copy-*")
	if err != nil {
		return fmt.Errorf("creating temp file: %w", err)
	}
	tmpPath := tmp.Name()
	if err := copyBounded(tmp, in); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("copying bytes: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("closing temp file: %w", err)
	}
	if err := os.Chmod(tmpPath, perm); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("setting permissions: %w", err)
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("renaming into place: %w", err)
	}
	return nil
}

// keyringFor returns the embedded keys allowed to sign tag. A Preview build's
// keyring is its Preview key followed by the Stable keys (scripts/preview-sign.sh
// enforces that). The Preview key may sign only Previews: whoever holds it must
// not be able to hand a Preview user something labelled as a Stable release.
func (o *Options) keyringFor(tag string) string {
	if !cliutil.IsPreviewVersion(o.CurrentVersion) || cliutil.IsPreviewVersion(tag) {
		return o.ReleaseKeyringHex
	}
	first, stable, _ := strings.Cut(o.ReleaseKeyringHex, ",")
	if raw, err := hex.DecodeString(strings.TrimSpace(first)); err != nil || len(raw) != ed25519.PublicKeySize {
		return o.ReleaseKeyringHex
	}
	return stable
}
