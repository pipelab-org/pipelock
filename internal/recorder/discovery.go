// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package recorder

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/evidencename"
)

var (
	compactStageDirPattern   = regexp.MustCompile(`^\.pipelock-evidence-compact-[[:alnum:]]{6,12}$`)
	compactArchiveDirPattern = regexp.MustCompile(`^\.pipelock-evidence-archive-[0-9]{8}T[0-9]{6}\.[0-9]{9}Z$`)
)

// EvidenceLocation identifies an evidence-file directory below an
// operator-supplied evidence root. ID is empty for the legacy flat layout and
// otherwise is a slash-separated path relative to the root.
type EvidenceLocation struct {
	Root string
	ID   string
	Dir  string
	// ExcludedNames are immediate files claimed by another evidence profile
	// in this verification. The authoritative history walkers skip them.
	ExcludedNames map[string]bool
	// ReadMode is carried to later directory inventories of this location.
	ReadMode EvidenceReadMode
}

// EvidenceReadMode determines whether a legacy inventory can omit known
// receipt-profile files that another verifier will check separately.
//
// The mode is a struct so that no constant or literal outside this package can
// stand in for it: a numeric type would let DiscoverEvidenceLocations(dir, 1)
// opt in without naming MixedReceiptProfiles.
type EvidenceReadMode struct{ mixed, witnesses bool }

// MixedReceiptProfiles is reserved for callers that independently handle
// receipt profiles in the same directory. It never relaxes a legacy decoder.
var MixedReceiptProfiles = EvidenceReadMode{mixed: true}

// DiscoverWitnessLocations finds directories containing receipt chains or
// automatic witness sidecars, using the same secure traversal as other readers.
func DiscoverWitnessLocations(root string) ([]EvidenceLocation, error) {
	return DiscoverEvidenceLocations(root, EvidenceReadMode{mixed: true, witnesses: true})
}

func (mode EvidenceReadMode) allowsMixedReceiptProfiles() bool {
	return mode.mixed
}

func evidenceReadMode(modes []EvidenceReadMode) EvidenceReadMode {
	for _, mode := range modes {
		if mode.mixed {
			return mode
		}
	}
	return EvidenceReadMode{}
}

func refuseReceiptDirectoryEntries(dir string, entries []fs.DirEntry, mode EvidenceReadMode) error {
	return refuseReceiptDirectoryEntriesExcept(dir, entries, mode, nil)
}

// refuseReceiptDirectoryEntriesExcept checks every name, and the content of
// each legacy candidate that settled does not vouch for. A nil settled vouches
// for nothing.
func refuseReceiptDirectoryEntriesExcept(dir string, entries []fs.DirEntry, mode EvidenceReadMode, settled func(name string) bool) error {
	return refuseReceiptDirectoryEntriesOpened(dir, entries, mode, settled, nil)
}

// refuseReceiptDirectoryEntriesOpened is refuseReceiptDirectoryEntriesExcept
// using an already-open directory. A nil directory is opened from dir. The
// caller keeps a directory it passed in.
func refuseReceiptDirectoryEntriesOpened(dir string, entries []fs.DirEntry, mode EvidenceReadMode, settled func(name string) bool, already *os.File) error {
	if !mode.allowsMixedReceiptProfiles() {
		if name := evidencename.ReceiptProfileEntry(entries); name != "" {
			return legacyEvidenceFormatError(filepath.Join(dir, name))
		}
		directory := already
		for _, entry := range entries {
			if entry.IsDir() || !entry.Type().IsRegular() || !evidencename.IsLegacyReceiptCandidate(entry.Name()) {
				continue
			}
			if settled != nil && settled(entry.Name()) {
				continue
			}
			path := filepath.Join(dir, entry.Name())
			if directory == nil {
				opened, err := OpenEvidenceDirectory(dir)
				if err != nil {
					return &fs.PathError{Op: "probe evidence format", Path: path, Err: err}
				}
				defer func() { _ = opened.Close() }()
				directory = opened
			}
			claimed, err := fileClaimsReceiptProfile(directory, entry.Name())
			if err != nil {
				return &fs.PathError{Op: "probe evidence format", Path: path, Err: err}
			}
			if claimed {
				return legacyEvidenceFormatError(path)
			}
		}
	}
	return nil
}

// RefuseReceiptDirectory refuses receipt-profile filenames in one immediate
// evidence location using the same secured directory open as other readers.
func RefuseReceiptDirectory(dir string, modes ...EvidenceReadMode) error {
	if evidenceReadMode(modes).allowsMixedReceiptProfiles() {
		return nil
	}
	handle, err := OpenEvidenceDirectory(dir)
	if err != nil {
		return err
	}
	defer func() { _ = handle.Close() }()
	return refuseRemainingReceiptNames(handle, dir)
}

// ReadLegacyDirectoryBounded inventories and checks a directory once.
// maxEntries must be positive; exceeding it leaves the inventory unclassified.
func ReadLegacyDirectoryBounded(dir string, maxEntries int) ([]fs.DirEntry, error) {
	handle, err := OpenEvidenceDirectory(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = handle.Close() }()
	var all []fs.DirEntry
	for {
		remaining := maxEntries - len(all)
		batchSize := min(sessionHistoryDirBatch, remaining)
		if batchSize < 1 {
			batchSize = 1
		}
		entries, readErr := handle.ReadDir(batchSize)
		if len(entries) > remaining {
			return nil, fmt.Errorf("%w: evidence directory exceeds %d entries", ErrEvidenceReadLimitExceeded, maxEntries)
		}
		all = append(all, entries...)
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return nil, readErr
		}
	}
	if err := refuseReceiptDirectoryEntries(dir, all, EvidenceReadMode{}); err != nil {
		return nil, err
	}
	return all, nil
}

// The inventory may retain only a bounded prefix. Check the remaining names
// in batches so a profile outside the returned entries still claims the directory.
func refuseRemainingReceiptNames(handle *os.File, dir string) error {
	for {
		entries, readErr := handle.ReadDir(sessionHistoryDirBatch)
		if err := refuseReceiptDirectoryEntries(dir, entries, EvidenceReadMode{}); err != nil {
			return err
		}
		if errors.Is(readErr, io.EOF) {
			return nil
		}
		if readErr != nil {
			return readErr
		}
	}
}

// DiscoverEvidenceLocations finds evidence-file directories under root without
// following symlinks. Each location holds its immediate evidence files. Any
// unreadable path or symlink fails closed so missing evidence cannot look
// absent.
func DiscoverEvidenceLocations(root string, modes ...EvidenceReadMode) ([]EvidenceLocation, error) {
	return discoverEvidenceLocations(root, nil, nil, modes...)
}

// ResolveEvidenceRoot checks the operator's walked path before returning
// its absolute, normalized path. Open the result with the secure read helpers.
func ResolveEvidenceRoot(root string) (string, error) {
	if err := refuseSymlinkInWalkedRootPath(root); err != nil {
		return "", err
	}
	cleanRoot, err := absEvidenceRoot(root)
	if err != nil {
		return "", fmt.Errorf("resolve evidence root: %w", err)
	}
	return cleanRoot, nil
}

// discoverEvidenceLocations anchors traversal to an opened root. The optional
// hooks let tests replace the pathname around the final root open.
func discoverEvidenceLocations(root string, beforeRootOpen, afterRootOpen func(), modes ...EvidenceReadMode) ([]EvidenceLocation, error) {
	return discoverEvidenceLocationsReusing(root, false, beforeRootOpen, afterRootOpen, modes...)
}

// heldShardCheck returns a predicate for shard names when this process holds
// an admitted writer lock, or nil otherwise. Pass the identity of the listed
// directory so the check applies only to shards directly in that directory.
//
// Ceremony logs and receipt-group files are not shards, so whoever lists them
// still probes them.
func heldShardCheck(directory os.FileInfo) func(name string) bool {
	if !evidenceDirFormatHeld(directory) {
		return nil
	}
	return func(name string) bool {
		_, _, ok := evidencename.Parse(name)
		return ok
	}
}

// discoverEvidenceLocationsReusing can reuse a held format check for the
// shards directly in root. It searches every directory below as usual.
func discoverEvidenceLocationsReusing(root string, reuseHeldCheck bool, beforeRootOpen, afterRootOpen func(), modes ...EvidenceReadMode) ([]EvidenceLocation, error) {
	cleanRoot, err := ResolveEvidenceRoot(root)
	if err != nil {
		return nil, err
	}
	initialInfo, err := validateEvidenceRootComponents(cleanRoot)
	if err != nil {
		return nil, err
	}
	if !initialInfo.IsDir() {
		return nil, fmt.Errorf("evidence root %q is not a directory", root)
	}
	// Pin every component before opening the root by pathname. A replaced
	// ancestor can otherwise redirect OpenRoot after the pathname checks.
	secureRoot, err := openEvidenceLocationDirectory(EvidenceLocation{Root: cleanRoot, Dir: cleanRoot})
	if err != nil {
		return nil, fmt.Errorf("open evidence root securely: %w", err)
	}
	defer func() { _ = secureRoot.Close() }()
	secureInfo, err := secureRoot.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat securely opened evidence root: %w", err)
	}
	if beforeRootOpen != nil {
		beforeRootOpen()
	}
	rootHandle, err := os.OpenRoot(cleanRoot)
	if err != nil {
		return nil, fmt.Errorf("open evidence root: %w", err)
	}
	defer func() { _ = rootHandle.Close() }()
	if afterRootOpen != nil {
		afterRootOpen()
	}
	info, err := validateEvidenceRootComponents(cleanRoot)
	if err != nil {
		return nil, err
	}
	rootedInfo, err := rootHandle.Stat(".")
	if err != nil {
		return nil, fmt.Errorf("stat opened evidence root: %w", err)
	}
	if !os.SameFile(secureInfo, rootedInfo) || !os.SameFile(info, rootedInfo) {
		return nil, fmt.Errorf("evidence root changed while opening: %q", root)
	}

	mode := evidenceReadMode(modes)
	locations := make([]EvidenceLocation, 0)
	rootFS := rootHandle.FS()
	// Each directory is listed and each entry inspected once: startup runs this
	// over a folder that holds one directory tree per retained run.
	var visit func(relPath string) error
	visit = func(relPath string) error {
		absoluteDir := filepath.Join(cleanRoot, filepath.FromSlash(relPath))
		var settled func(name string) bool
		if reuseHeldCheck && relPath == "." {
			settled = heldShardCheck(rootedInfo)
		}
		subdirectories, hasEvidence, readErr := inspectEvidenceDirectory(rootFS, relPath, absoluteDir, mode, settled)
		if readErr != nil {
			return fmt.Errorf("read evidence directory %q: %w", relPath, readErr)
		}
		if hasEvidence {
			id := relPath
			if relPath == "." {
				id = ""
			}
			locations = append(locations, EvidenceLocation{Root: cleanRoot, ID: id, Dir: absoluteDir, ReadMode: mode})
		}
		// A directory containing evidence is a location, not a chain boundary.
		// Descendants can hold independent evidence files and must be discovered
		// so a reader never mistakes a partial traversal for complete evidence.
		for _, name := range subdirectories {
			if err := visit(path.Join(relPath, name)); err != nil {
				return err
			}
		}
		return nil
	}
	if err := visit("."); err != nil {
		return nil, err
	}
	sort.Slice(locations, func(i, j int) bool { return locations[i].ID < locations[j].ID })
	return locations, nil
}

func isReservedEvidenceCeremonyDir(name string) bool {
	return compactStageDirPattern.MatchString(name) || compactArchiveDirPattern.MatchString(name)
}

// isPlainRelative reports whether root is resolved from the working directory:
// relative, with no volume and no leading separator.
func isPlainRelative(root string) bool {
	return !filepath.IsAbs(root) && filepath.VolumeName(root) == "" &&
		(root == "" || !os.IsPathSeparator(root[0]))
}

// physicalWorkingDir returns the working directory with symlinks resolved.
// os.Getwd returns the shell's logical $PWD when it names the current
// directory, but the kernel resolves a relative path from the physical
// directory, so a relative root is judged from there. A shell that reached
// its directory through a symlink redirects nothing the operator typed.
func physicalWorkingDir() (string, error) {
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(wd)
}

// absEvidenceRoot returns the absolute, cleaned evidence root. A relative root
// is joined to the physical working directory. Cleaning is lexical, so callers
// run refuseSymlinkInWalkedRootPath first: once no walked component is a
// symlink or a non-directory before "..", the lexical path is the one the
// operating system opens.
func absEvidenceRoot(root string) (string, error) {
	if !isPlainRelative(root) {
		return filepath.Abs(filepath.Clean(root))
	}
	wd, err := physicalWorkingDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(wd, root), nil
}

// refuseSymlinkInWalkedRootPath applies the no-symlink root rule to the path
// the operating system walks, before any lexical cleaning. filepath.Clean
// turns "link/../ev" into "ev", so validating only the cleaned path never
// sees the symlink the open would follow, and the verifier reads a different
// directory from the one the operator's path names.
func refuseSymlinkInWalkedRootPath(root string) error {
	raw := root
	if isPlainRelative(raw) {
		wd, err := physicalWorkingDir()
		if err != nil {
			return fmt.Errorf("resolve evidence root: %w", err)
		}
		raw = wd + string(filepath.Separator) + raw
	} else if volume := filepath.VolumeName(raw); !filepath.IsAbs(raw) && len(volume) == 2 && volume[1] == ':' {
		// A Windows drive-relative path uses that drive's working directory,
		// which can differ from the process working directory.
		driveWD, err := filepath.Abs(volume + ".")
		if err != nil {
			return fmt.Errorf("resolve evidence root: %w", err)
		}
		raw = driveWD + string(filepath.Separator) + raw[len(volume):]
	} else if len(raw) > 0 && os.IsPathSeparator(raw[0]) && !filepath.IsAbs(raw) {
		// A Windows path rooted at a separator uses the current volume's root.
		// Resolve only that root; cleaning the full path would hide link/...
		volumeRoot, err := filepath.Abs(string(filepath.Separator))
		if err != nil {
			return fmt.Errorf("resolve evidence root: %w", err)
		}
		raw = volumeRoot + raw[1:]
	} else if !filepath.IsAbs(raw) {
		wd, err := os.Getwd()
		if err != nil {
			return fmt.Errorf("resolve evidence root: %w", err)
		}
		raw = wd + string(filepath.Separator) + raw
	}
	volume := filepath.VolumeName(raw)
	current := volume + string(filepath.Separator)
	for _, component := range strings.FieldsFunc(raw[len(volume):], func(r rune) bool {
		return r == filepath.Separator || r == '/'
	}) {
		switch component {
		case ".":
			continue
		case "..":
			// Every component walked so far was checked and is not a
			// symlink, so the lexical parent is the physical parent. The
			// operating system can climb out of a directory only: "file/.."
			// fails with ENOTDIR, so it must not verify here either.
			info, err := os.Lstat(current)
			if err != nil {
				return fmt.Errorf("stat evidence root component %q: %w", current, err)
			}
			if !info.IsDir() {
				return fmt.Errorf("evidence root component %q is not a directory", current)
			}
			current = filepath.Dir(current)
			continue
		}
		current = filepath.Join(current, component)
		info, err := os.Lstat(current)
		if err != nil {
			return fmt.Errorf("stat evidence root component %q: %w", current, err)
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%w: refuse symlink in evidence root path: %q", ErrEvidenceRefused, current)
		}
	}
	return nil
}

// validateEvidenceRootComponents checks from the filesystem root down so a
// symlinked ancestor is rejected before any descendant under its target is
// inspected.
func validateEvidenceRootComponents(cleanRoot string) (fs.FileInfo, error) {
	components := make([]string, 0)
	for component := cleanRoot; ; component = filepath.Dir(component) {
		components = append(components, component)
		if parent := filepath.Dir(component); parent == component {
			break
		}
	}

	var rootInfo fs.FileInfo
	for i := len(components) - 1; i >= 0; i-- {
		component := components[i]
		info, err := os.Lstat(component)
		if err != nil {
			return nil, fmt.Errorf("stat evidence root component %q: %w", component, err)
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: refuse symlink in evidence root path: %q", ErrEvidenceRefused, component)
		}
		if component == cleanRoot {
			rootInfo = info
		}
	}
	return rootInfo, nil
}

// inspectEvidenceDirectory reports whether dir directly holds evidence files
// and names the subdirectories to descend into. Every entry is inspected, so a
// symlink or unreadable entry anywhere in the directory is refused.
func inspectEvidenceDirectory(rootFS fs.FS, dir, absoluteDir string, mode EvidenceReadMode, settled func(name string) bool) (subdirectories []string, hasEvidence bool, err error) {
	entries, err := fs.ReadDir(rootFS, dir)
	if err != nil {
		return nil, false, err
	}
	if err := refuseReceiptDirectoryEntriesExcept(absoluteDir, entries, mode, settled); err != nil {
		return nil, false, err
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.Type()&fs.ModeSymlink != 0 {
			return nil, false, fmt.Errorf("%w: refuse symlink in evidence directory: %q", ErrEvidenceRefused, path.Join(dir, name))
		}
		if entry.IsDir() {
			if !isReservedEvidenceCeremonyDir(name) {
				subdirectories = append(subdirectories, name)
			}
			continue
		}
		_, _, shard := ParseEvidenceFilename(name)
		witnessEvidence := mode.witnesses && (evidencename.ClaimsReceiptName(name) ||
			evidencename.IsReceiptHeadWitness(name) || evidencename.IsReceiptGroupArtifact(name))
		if shard || isEvidenceRawSidecar(name) || witnessEvidence {
			hasEvidence = true
		}
	}
	return subdirectories, hasEvidence, nil
}

func isEvidenceRawSidecar(name string) bool {
	if !strings.HasSuffix(name, ".raw.enc") {
		return false
	}
	base := strings.TrimSuffix(name, ".raw.enc") + ".jsonl"
	_, _, ok := ParseEvidenceFilename(base)
	return ok
}

// ResolveEvidenceLocation returns the evidence-file location a reader may
// consume. An empty locationID preserves legacy behavior when exactly one
// location exists. It refuses an ambiguous root rather than silently choosing
// a location.
func ResolveEvidenceLocation(root, locationID string, modes ...EvidenceReadMode) (EvidenceLocation, error) {
	return resolveEvidenceLocationReusing(root, locationID, false, modes...)
}

func resolveEvidenceLocationReusing(root, locationID string, reuseHeldCheck bool, modes ...EvidenceReadMode) (EvidenceLocation, error) {
	locations, err := discoverEvidenceLocationsReusing(root, reuseHeldCheck, nil, nil, modes...)
	if err != nil {
		return EvidenceLocation{}, err
	}
	if locationID != "" {
		cleanID, cleanErr := cleanEvidenceLocationID(locationID)
		if cleanErr != nil {
			return EvidenceLocation{}, cleanErr
		}
		for _, location := range locations {
			if location.ID == cleanID {
				return location, nil
			}
		}
		return EvidenceLocation{}, fmt.Errorf("evidence location %q not found", locationID)
	}
	if len(locations) == 0 {
		cleanRoot, absErr := absEvidenceRoot(root)
		if absErr != nil {
			return EvidenceLocation{}, fmt.Errorf("resolve evidence root: %w", absErr)
		}
		return EvidenceLocation{Root: cleanRoot, Dir: cleanRoot, ReadMode: evidenceReadMode(modes)}, nil
	}
	if len(locations) == 1 {
		return locations[0], nil
	}
	ids := make([]string, 0, len(locations))
	for _, location := range locations {
		if location.ID == "" {
			ids = append(ids, ".")
			continue
		}
		ids = append(ids, location.ID)
	}
	return EvidenceLocation{}, fmt.Errorf("multiple evidence locations found (%s); select one location", strings.Join(ids, ", "))
}

func cleanEvidenceLocationID(locationID string) (string, error) {
	if filepath.IsAbs(locationID) {
		return "", errors.New("evidence location must be relative to the evidence root")
	}
	if locationID == "." {
		return "", nil
	}
	clean := filepath.Clean(locationID)
	if clean == "." || clean == "" || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", errors.New("evidence location must name a descendant directory")
	}
	return filepath.ToSlash(clean), nil
}
