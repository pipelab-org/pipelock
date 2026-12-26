// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package recorder

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/directorysync"
	"github.com/luckyPipewrench/pipelock/internal/evidencename"
)

const (
	// EpochsDirName is the subdirectory under flight_recorder.dir that holds
	// bounded legacy evidence epochs once a directory rotates.
	EpochsDirName = "epochs"

	// epochCurrentFileName is a small regular file inside epochs/ holding the
	// current active epoch number (e.g. "000001\n") so startup selects the
	// active epoch in O(1) without scanning all historical epoch directories.
	epochCurrentFileName = "current"

	// epochLastExpiryFileName records the last completed historical-epoch
	// retention sweep under epochs/ so startup automatic expiry runs when due
	// (including in short-lived MCP sessions) without scanning all historical
	// epochs on every start.
	epochLastExpiryFileName = ".last-expiry"

	// epochV3SwitchedFileName records that the evidence root has committed a
	// v3 receipt stream, allowing ResolveActiveEpochDir to refuse legacy
	// restarts in O(1) without enumerating O(N_root) historical flat shards.
	epochV3SwitchedFileName = ".v3-switched"

	// DefaultEpochMaxShards bounds how many legacy evidence shard files live in
	// one active directory before new runs roll into the next epoch directory.
	// Keeping each active directory small bounds startup format probing,
	// directory listing, and predecessor verification to O(1) in total history.
	DefaultEpochMaxShards = 64
)

func formatEpochNumber(n uint64) string {
	return fmt.Sprintf("%06d", n)
}

func parseEpochNumber(name string) (uint64, bool) {
	if len(name) < 6 {
		return 0, false
	}
	for i := 0; i < len(name); i++ {
		if name[i] < '0' || name[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(name, 10, 64)
	if err != nil || n == 0 {
		return 0, false
	}
	if formatEpochNumber(n) != name {
		return 0, false
	}
	return n, true
}

// IsEpochLocationID reports whether a DiscoverEvidenceLocations ID names one
// managed epoch directory under EpochsDirName (for example "epochs/000001").
func IsEpochLocationID(id string) bool {
	rest, ok := strings.CutPrefix(id, EpochsDirName+"/")
	if !ok || strings.Contains(rest, "/") {
		return false
	}
	_, valid := parseEpochNumber(rest)
	return valid
}

// IsEpochManagedLocations reports whether a set of discovered evidence
// locations under one root consists solely of managed epoch directories (and
// optionally pre-upgrade legacy files directly in the root, ID == "").
func IsEpochManagedLocations(locations []EvidenceLocation) bool {
	hasEpoch := false
	for _, loc := range locations {
		if loc.ID == "" {
			continue
		}
		if !IsEpochLocationID(loc.ID) {
			return false
		}
		hasEpoch = true
	}
	return hasEpoch
}

// ResolveVerifyLocations resolves the evidence locations to verify under root.
// When locationID is non-empty, or when root holds zero or one location, this
// behaves identically to ResolveEvidenceLocation. When locationID is empty and
// root holds multiple locations that are all managed epoch directories (plus
// optional pre-upgrade root files), it returns all of them in deterministic
// order so whole-root verification covers every historical epoch. Arbitrary
// non-epoch multi-location trees are still refused as ambiguous.
func ResolveVerifyLocations(root, locationID string, modes ...EvidenceReadMode) ([]EvidenceLocation, error) {
	if locationID != "" {
		loc, err := ResolveEvidenceLocation(root, locationID, modes...)
		if err != nil {
			return nil, err
		}
		return []EvidenceLocation{loc}, nil
	}
	locations, err := DiscoverEvidenceLocations(root, modes...)
	if err != nil {
		return nil, err
	}
	if len(locations) == 0 {
		cleanRoot, absErr := absEvidenceRoot(root)
		if absErr != nil {
			return nil, fmt.Errorf("resolve evidence root: %w", absErr)
		}
		return []EvidenceLocation{{Root: cleanRoot, Dir: cleanRoot, ReadMode: evidenceReadMode(modes)}}, nil
	}
	if len(locations) == 1 || IsEpochManagedLocations(locations) {
		return locations, nil
	}
	ids := make([]string, 0, len(locations))
	for _, location := range locations {
		if location.ID == "" {
			ids = append(ids, ".")
			continue
		}
		ids = append(ids, location.ID)
	}
	return nil, fmt.Errorf("multiple evidence locations found (%s); select one location", strings.Join(ids, ", "))
}

// EpochRootFromDir returns the parent evidence root when dir is a managed
// epoch directory (<root>/epochs/<NNNNNN>).
func EpochRootFromDir(dir string) (string, bool) {
	clean := filepath.Clean(dir)
	name := filepath.Base(clean)
	if _, ok := parseEpochNumber(name); !ok {
		return "", false
	}
	parent := filepath.Dir(clean)
	if filepath.Base(parent) != EpochsDirName {
		return "", false
	}
	root := filepath.Dir(parent)
	if root == parent {
		return "", false
	}
	return root, true
}

// PreviousEpochDir returns the immediately preceding evidence directory for a
// managed epoch directory: <root> for epochs/000001, or <root>/epochs/<N-1>
// for epochs/<N> when N > 1.
func PreviousEpochDir(dir string) (string, bool) {
	clean := filepath.Clean(dir)
	n, ok := parseEpochNumber(filepath.Base(clean))
	if !ok {
		return "", false
	}
	parent := filepath.Dir(clean)
	if filepath.Base(parent) != EpochsDirName {
		return "", false
	}
	root := filepath.Dir(parent)
	if root == parent {
		return "", false
	}
	if n == 1 {
		return root, true
	}
	return filepath.Join(parent, formatEpochNumber(n-1)), true
}

// EpochDirs returns all valid managed epoch directories under root/epochs in
// ascending order, refusing symlinks inside root/epochs. If root/epochs does
// not exist, it returns nil, nil.
func EpochDirs(root string) ([]string, error) {
	cleanRoot := filepath.Clean(root)
	epochsDir := filepath.Join(cleanRoot, EpochsDirName)
	info, err := os.Lstat(epochsDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if info.Mode()&fs.ModeSymlink != 0 || !info.IsDir() {
		return nil, fmt.Errorf("%w: %s must be a directory", ErrEvidenceRefused, epochsDir)
	}
	dirFile, err := OpenEvidenceDirectory(epochsDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dirFile.Close() }()
	entries, err := dirFile.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	type numbered struct {
		n    uint64
		path string
	}
	var found []numbered
	for _, entry := range entries {
		if entry.Type()&fs.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: symlink %s in epochs directory", ErrEvidenceRefused, filepath.Join(epochsDir, entry.Name()))
		}
		if !entry.IsDir() {
			continue
		}
		if n, valid := parseEpochNumber(entry.Name()); valid {
			found = append(found, numbered{n: n, path: filepath.Join(epochsDir, entry.Name())})
		}
	}
	// Insertion/sort by epoch number (epochs count is small).
	for i := 1; i < len(found); i++ {
		for j := i; j > 0 && found[j].n < found[j-1].n; j-- {
			found[j], found[j-1] = found[j-1], found[j]
		}
	}
	out := make([]string, len(found))
	for i, item := range found {
		out[i] = item.path
	}
	return out, nil
}

func isEvidenceShardName(name string) bool {
	_, _, ok := evidencename.Parse(name)
	return ok
}

func createEpochDirIfAbsent(path string) error {
	err := os.Mkdir(path, dirPermissions)
	if err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	info, statErr := os.Lstat(path)
	if statErr != nil {
		return statErr
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("%w: symlink at %s", ErrEvidenceRefused, path)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: non-directory at %s", ErrEvidenceRefused, path)
	}
	return nil
}

// ResolveActiveEpochDir returns the directory a new legacy single-chain
// recorder should write into under root.
//
// Directories holding fewer than maxShards legacy evidence shards (and without
// an existing epochs/ subdirectory) stay flat at root so small deployments and
// existing fixtures keep identical paths. Once root reaches maxShards shards,
// or once root/epochs/ exists, new runs atomically roll into sequential
// subdirectories root/epochs/000001, root/epochs/000002, ... each bounded to
// maxShards shards. Existing files in root and earlier epochs are never moved
// or deleted.
//
// If root is claimed by a newer receipt profile (a *.receipt-vN.jsonl name or
// non-shard ceremony log content), ResolveActiveEpochDir returns
// ErrLegacyEvidenceFormat without creating epochs/.
func ResolveActiveEpochDir(root string, maxShards int) (string, error) {
	if strings.TrimSpace(root) == "" {
		return "", nil
	}
	if maxShards <= 0 {
		maxShards = DefaultEpochMaxShards
	}
	cleanRoot := filepath.Clean(root)
	if err := os.MkdirAll(cleanRoot, dirPermissions); err != nil {
		return "", fmt.Errorf("creating evidence directory: %w", err)
	}
	resolvedRoot, err := ResolveEvidenceRoot(cleanRoot)
	if err != nil {
		return "", err
	}
	rootInfo, err := validateEvidenceRootComponents(resolvedRoot)
	if err != nil {
		return "", err
	}
	if !rootInfo.IsDir() {
		return "", fmt.Errorf("evidence root %q is not a directory", root)
	}

	// Fast O(1) path once root is already epoch-managed: root is a frozen
	// historical location (epoch 0), so avoid enumerating O(N_root) historical
	// flat shards on every startup. Verifiers and doctor still inspect root.
	epochsDir := filepath.Join(resolvedRoot, EpochsDirName)
	if epochsInfo, statErr := os.Lstat(epochsDir); statErr == nil {
		if epochsInfo.Mode()&fs.ModeSymlink != 0 || !epochsInfo.IsDir() {
			return "", fmt.Errorf("%w: %s must be a directory", ErrEvidenceRefused, epochsDir)
		}
		if err := checkEpochV3SwitchedMarker(epochsDir); err != nil {
			return "", err
		}
		return resolveActiveInEpochsDir(epochsDir, maxShards)
	} else if !errors.Is(statErr, fs.ErrNotExist) {
		return "", fmt.Errorf("checking evidence epochs directory: %w", statErr)
	}

	rootFile, err := OpenEvidenceDirectory(resolvedRoot)
	if err != nil {
		return "", fmt.Errorf("opening evidence directory: %w", err)
	}
	defer func() { _ = rootFile.Close() }()

	rootEntries, err := rootFile.ReadDir(-1)
	if err != nil {
		return "", fmt.Errorf("reading evidence directory: %w", err)
	}
	// Check every filename in root for receipt-profile claims and probe any
	// non-shard legacy candidates (ceremony logs, receipt-group files) without
	// reopening O(N) historical legacy shards directly in root.
	if err := refuseReceiptDirectoryEntriesOpened(resolvedRoot, rootEntries, EvidenceReadMode{}, isEvidenceShardName, rootFile); err != nil {
		return "", err
	}

	shardCount := 0
	for _, entry := range rootEntries {
		name := entry.Name()
		if name == EpochsDirName {
			if entry.Type()&fs.ModeSymlink != 0 || !entry.IsDir() {
				return "", fmt.Errorf("%w: %s must be a directory", ErrEvidenceRefused, epochsDir)
			}
			return resolveActiveInEpochsDir(epochsDir, maxShards)
		}
		if !entry.IsDir() && entry.Type().IsRegular() && isEvidenceShardName(name) {
			shardCount++
		}
	}

	if shardCount < maxShards {
		return resolvedRoot, nil
	}
	if err := createEpochDirIfAbsent(epochsDir); err != nil {
		return "", fmt.Errorf("creating evidence epochs directory: %w", err)
	}
	_ = directorysync.Sync(resolvedRoot)

	return resolveActiveInEpochsDir(epochsDir, maxShards)
}

func readEpochCurrentHint(epochsDir string) (uint64, bool, error) {
	hintPath := filepath.Join(epochsDir, epochCurrentFileName)
	// A missing, oversized or concurrently replaced hint can be rebuilt.
	// A symlink or non-regular entry must never be replaced during recovery.
	data, err := ReadEvidenceFileBounded(hintPath, 64)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, ErrEvidenceReadLimitExceeded) || errors.Is(err, ErrEvidenceChanged) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("reading epoch hint %s: %w", hintPath, err)
	}
	n, ok := parseEpochNumber(strings.TrimSpace(string(data)))
	return n, ok, nil
}

func writeEpochCurrentHint(epochsDir string, epoch uint64) error {
	return writeEpochAtomicFile(epochsDir, epochCurrentFileName, ".current-*.tmp", formatEpochNumber(epoch)+"\n")
}

func writeEpochAtomicFile(epochsDir, targetName, tmpPattern, content string) error {
	tmp, err := os.CreateTemp(epochsDir, tmpPattern)
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(filePermissions); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, filepath.Join(epochsDir, targetName)); err != nil {
		return err
	}
	ok = true
	return nil
}

func checkEpochLastExpiryMarker(epochsDir string, interval time.Duration) (due bool, err error) {
	markerPath := filepath.Join(epochsDir, epochLastExpiryFileName)
	info, statErr := os.Lstat(markerPath)
	if errors.Is(statErr, fs.ErrNotExist) {
		return true, nil
	}
	if statErr != nil {
		return false, fmt.Errorf("checking epoch expiry marker %s: %w", markerPath, statErr)
	}
	if info.Mode()&fs.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false, fmt.Errorf("%w: non-regular epoch expiry marker %s", ErrEvidenceRefused, markerPath)
	}
	if interval <= 0 {
		return true, nil
	}
	age := time.Since(info.ModTime())
	if age >= 0 && age < interval {
		return false, nil
	}
	return true, nil
}

func touchEpochLastExpiryMarker(epochsDir string) error {
	return writeEpochAtomicFile(epochsDir, epochLastExpiryFileName, ".last-expiry-*.tmp", time.Now().UTC().Format(time.RFC3339Nano)+"\n")
}

// MarkEpochsV3Switched records an O(1) durable marker inside root/epochs/
// before a v3 receipt stream is committed in root so future legacy restarts
// refuse without scanning O(N_root) historical flat shards. No-op when root
// has no epochs/. Returns created=true if this call created the marker.
func MarkEpochsV3Switched(root string) (bool, error) {
	if strings.TrimSpace(root) == "" {
		return false, nil
	}
	epochsDir := filepath.Join(filepath.Clean(root), EpochsDirName)
	info, err := os.Lstat(epochsDir)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("checking epochs directory for v3 marker: %w", err)
	}
	if info.Mode()&fs.ModeSymlink != 0 || !info.IsDir() {
		return false, fmt.Errorf("%w: %s must be a directory", ErrEvidenceRefused, epochsDir)
	}
	markerPath := filepath.Join(epochsDir, epochV3SwitchedFileName)
	if mInfo, mErr := os.Lstat(markerPath); mErr == nil {
		if mInfo.Mode()&fs.ModeSymlink != 0 || !mInfo.Mode().IsRegular() {
			return false, fmt.Errorf("%w: non-regular v3 marker %s", ErrEvidenceRefused, markerPath)
		}
		return false, nil
	} else if !errors.Is(mErr, fs.ErrNotExist) {
		return false, fmt.Errorf("checking v3 marker %s: %w", markerPath, mErr)
	}
	if err := writeEpochAtomicFile(epochsDir, epochV3SwitchedFileName, ".v3-switched-*.tmp", "v3\n"); err != nil {
		return false, err
	}
	if err := directorysync.Sync(epochsDir); err != nil {
		return true, fmt.Errorf("sync epochs directory for v3 marker: %w", err)
	}
	return true, nil
}

// ClearEpochsV3Switched removes the v3 marker if an opening commit aborted
// cleanly before any v3 stream file was written.
func ClearEpochsV3Switched(root string) {
	if strings.TrimSpace(root) == "" {
		return
	}
	markerPath := filepath.Join(filepath.Clean(root), EpochsDirName, epochV3SwitchedFileName)
	_ = os.Remove(markerPath)
}

func checkEpochV3SwitchedMarker(epochsDir string) error {
	markerPath := filepath.Join(epochsDir, epochV3SwitchedFileName)
	info, err := os.Lstat(markerPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("checking v3 marker %s: %w", markerPath, err)
	}
	if info.Mode()&fs.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("%w: non-regular v3 marker %s", ErrEvidenceRefused, markerPath)
	}
	return fmt.Errorf("%w: directory switched to receipt-v3 (%s)", ErrLegacyEvidenceFormat, markerPath)
}

func probeEpochDir(epochsDir string, epoch uint64) (exists bool, err error) {
	p := filepath.Join(epochsDir, formatEpochNumber(epoch))
	info, statErr := os.Lstat(p)
	if errors.Is(statErr, fs.ErrNotExist) {
		return false, nil
	}
	if statErr != nil {
		return false, statErr
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return false, fmt.Errorf("%w: symlink %s in epochs directory", ErrEvidenceRefused, p)
	}
	if !info.IsDir() {
		return false, fmt.Errorf("%w: non-directory %s in epochs directory", ErrEvidenceRefused, p)
	}
	return true, nil
}

func resolveActiveInEpochsDir(epochsDir string, maxShards int) (string, error) {
	maxEpoch, hasHint, err := readEpochCurrentHint(epochsDir)
	if err != nil {
		return "", err
	}
	if hasHint {
		exists, probeErr := probeEpochDir(epochsDir, maxEpoch)
		if probeErr != nil {
			return "", probeErr
		}
		if !exists {
			hasHint = false
		}
	}
	if hasHint {
		// Advance past any newer epoch created by a concurrent writer before
		// it updated the hint file.
		advanced := false
		for {
			nextExists, probeErr := probeEpochDir(epochsDir, maxEpoch+1)
			if probeErr != nil {
				return "", probeErr
			}
			if !nextExists {
				break
			}
			maxEpoch++
			advanced = true
		}
		if advanced {
			_ = writeEpochCurrentHint(epochsDir, maxEpoch)
		}
	} else {
		scanned, scanErr := scanMaxEpochInDir(epochsDir)
		if scanErr != nil {
			return "", scanErr
		}
		maxEpoch = scanned
	}

	if maxEpoch == 0 {
		first := filepath.Join(epochsDir, formatEpochNumber(1))
		if err := createEpochDirIfAbsent(first); err != nil {
			return "", fmt.Errorf("creating initial evidence epoch: %w", err)
		}
		_ = writeEpochCurrentHint(epochsDir, 1)
		_ = directorysync.Sync(epochsDir)
		return first, nil
	}

	if !hasHint {
		_ = writeEpochCurrentHint(epochsDir, maxEpoch)
	}

	latestDir := filepath.Join(epochsDir, formatEpochNumber(maxEpoch))
	latestFile, err := OpenEvidenceDirectory(latestDir)
	if err != nil {
		return "", fmt.Errorf("opening active evidence epoch: %w", err)
	}
	latestEntries, readErr := latestFile.ReadDir(-1)
	_ = latestFile.Close()
	if readErr != nil {
		return "", fmt.Errorf("reading active evidence epoch: %w", readErr)
	}

	shardCount := 0
	for _, entry := range latestEntries {
		if !entry.IsDir() && entry.Type().IsRegular() && isEvidenceShardName(entry.Name()) {
			shardCount++
		}
	}
	if shardCount < maxShards {
		return latestDir, nil
	}

	nextEpoch := maxEpoch + 1
	nextDir := filepath.Join(epochsDir, formatEpochNumber(nextEpoch))
	if err := createEpochDirIfAbsent(nextDir); err != nil {
		return "", fmt.Errorf("creating next evidence epoch: %w", err)
	}
	_ = writeEpochCurrentHint(epochsDir, nextEpoch)
	_ = directorysync.Sync(epochsDir)
	return nextDir, nil
}

func scanMaxEpochInDir(epochsDir string) (uint64, error) {
	dirFile, err := OpenEvidenceDirectory(epochsDir)
	if err != nil {
		return 0, fmt.Errorf("opening evidence epochs directory: %w", err)
	}
	defer func() { _ = dirFile.Close() }()

	entries, err := dirFile.ReadDir(-1)
	if err != nil {
		return 0, fmt.Errorf("reading evidence epochs directory: %w", err)
	}

	var maxEpoch uint64
	for _, entry := range entries {
		if entry.Type()&fs.ModeSymlink != 0 {
			return 0, fmt.Errorf("%w: symlink %s in epochs directory", ErrEvidenceRefused, filepath.Join(epochsDir, entry.Name()))
		}
		if !entry.IsDir() {
			continue
		}
		if n, ok := parseEpochNumber(entry.Name()); ok && n > maxEpoch {
			maxEpoch = n
		}
	}
	return maxEpoch, nil
}
