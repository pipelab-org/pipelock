// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package integrity

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/gitlayout"
	"github.com/luckyPipewrench/pipelock/internal/securefile"
)

const (
	gitDirName = ".git"
	// maxGitPointerBytes bounds the read of a ".git" pointer file. The pointer
	// is hashed in full like any file; this read only decides where it leads.
	maxGitPointerBytes = 8 << 10
)

// isGitDirectory reports whether the directory at relPath is a Git directory:
// one named ".git", or a submodule or linked-worktree directory inside gitDir,
// the Git directory that encloses it. The name alone is not enough. A ".git"
// directory without Git's layout is an ordinary directory, recorded in full.
func isGitDirectory(absPath, relPath, gitDir string) bool {
	if path.Base(relPath) == gitDirName {
		return isRegular(absPath, "HEAD") && isDirectory(absPath, "objects")
	}
	if gitDir == "" {
		return false
	}
	sub := strings.TrimPrefix(relPath, gitDir+"/")
	if id, ok := strings.CutPrefix(sub, "worktrees/"); ok {
		return !strings.Contains(id, "/") && isRegular(absPath, "HEAD") && isRegular(absPath, "commondir")
	}
	return strings.HasPrefix(sub, "modules/") && isRegular(absPath, "HEAD") && isDirectory(absPath, "objects")
}

func isRegular(dir, name string) bool {
	info, err := os.Lstat(filepath.Join(dir, name))
	return err == nil && info.Mode().IsRegular()
}

// isDirectory follows a link, because some tools share one object store by
// linking it. The link itself is still recorded.
func isDirectory(dir, name string) bool {
	info, err := os.Stat(filepath.Join(dir, name))
	return err == nil && info.IsDir()
}

// changingGitData reports whether the entry at absPath, whose path inside its
// Git directory is sub, is data ordinary Git use rewrites, which a stored
// baseline cannot track. It is narrower than gitlayout.Volatile: replacement
// refs change which objects Git reads, and rr-cache holds conflict resolutions
// Git applies to later merges, so both stay checked.
func changingGitData(absPath, sub string, mode fs.FileMode) bool {
	if ref, ok := strings.CutPrefix(sub, "refs/"); ok {
		namespace, _, _ := strings.Cut(ref, "/")
		return !mayBeReplaceDir(namespace) && (mode.IsDir() || mode.IsRegular())
	}
	switch {
	case sub == "refs", sub == "rr-cache", strings.HasPrefix(sub, "rr-cache/"):
		return false
	case sub == "packed-refs":
		return mode.IsRegular() && !mayHoldReplaceRef(absPath)
	case sub == "shallow":
		return mode.IsRegular()
	case sub == "fsmonitor--daemon.ipc":
		return mode.Type() == fs.ModeSocket
	}
	return gitlayout.Volatile(sub, mode)
}

// mayBeReplaceDir reports whether a file system could open name as "replace".
// Some ignore letter case, and some ignore certain non-ASCII characters.
func mayBeReplaceDir(name string) bool {
	return strings.EqualFold(name, "replace") ||
		strings.IndexFunc(name, func(r rune) bool { return r >= utf8.RuneSelf }) >= 0
}

// openVerifiedRegular opens path without following a final link or blocking on
// a named pipe or device, then verifies that the open descriptor still refers
// to the same regular file that Lstat observed.
func openVerifiedRegular(path string) (*os.File, fs.FileInfo, error) {
	path = filepath.Clean(path)
	before, err := os.Lstat(path)
	if err != nil {
		return nil, nil, fmt.Errorf("stat file: %w", err)
	}
	if !before.Mode().IsRegular() {
		return nil, nil, errNotRegular
	}
	f, err := securefile.OpenRegularNonblocking(path)
	if err != nil {
		return nil, nil, fmt.Errorf("opening file: %w", err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("stat file: %w", err)
	}
	if !info.Mode().IsRegular() || !os.SameFile(before, info) {
		_ = f.Close()
		return nil, nil, fmt.Errorf("file changed while it was opened: %w", errNotRegular)
	}
	return f, info, nil
}

// mayHoldReplaceRef reports whether the packed-refs file at path mentions a
// replacement ref, or cannot be read. It looks for the ref prefix anywhere, so
// it does not depend on how Git separates fields.
func mayHoldReplaceRef(path string) bool {
	f, _, err := openVerifiedRegular(path)
	if err != nil {
		return true
	}
	defer func() { _ = f.Close() }()

	prefix := []byte("refs/replace/")
	buf := make([]byte, 64<<10)
	kept := 0
	for {
		n, err := f.Read(buf[kept:])
		seen := buf[:kept+n]
		if bytes.Contains(seen, prefix) {
			return true
		}
		if err != nil {
			return !errors.Is(err, io.EOF)
		}
		// Keep enough to match a prefix split between two reads.
		kept = copy(buf, seen[max(0, len(seen)-len(prefix)+1):])
	}
}

// enclosingGitDir returns the nearest directory in gitDirs that contains relPath.
func enclosingGitDir(relPath string, gitDirs map[string]struct{}) string {
	for dir := path.Dir(relPath); dir != "."; dir = path.Dir(dir) {
		if _, ok := gitDirs[dir]; ok {
			return dir
		}
	}
	return ""
}

// leadsOutside reports whether the ".git" file or link at absPath leads to a
// Git directory this walk does not see, because it is outside root or cannot be
// found.
func leadsOutside(root, absPath string, mode fs.FileMode) bool {
	pointerFile := absPath
	if mode&fs.ModeSymlink != 0 {
		resolved, err := filepath.EvalSymlinks(absPath)
		if err != nil || !isUnderRoot(root, resolved) {
			return true
		}
		info, err := os.Lstat(resolved)
		if err != nil {
			return true
		}
		if info.IsDir() {
			return false
		}
		if !info.Mode().IsRegular() {
			return true
		}
		pointerFile = resolved
	} else if !mode.IsRegular() {
		return true
	}
	return gitPointerLeadsOutside(root, absPath, pointerFile)
}

func gitPointerLeadsOutside(root, gitEntryPath, pointerFile string) bool {
	f, _, err := openVerifiedRegular(pointerFile)
	if err != nil {
		return true
	}
	data, err := io.ReadAll(io.LimitReader(f, maxGitPointerBytes))
	_ = f.Close()
	if err != nil || len(data) == maxGitPointerBytes {
		return true
	}
	pointer, ok := bytes.CutPrefix(data, []byte("gitdir: "))
	if !ok {
		return false
	}
	target := strings.TrimRight(string(pointer), "\r\n")
	if target == "" {
		return true
	}
	if !filepath.IsAbs(target) {
		// Not filepath.Join: it drops "link/.." before the link is
		// resolved, and Git resolves the link first. Relative targets are
		// resolved against the ".git" entry's directory, even when ".git"
		// is a link to a pointer file elsewhere in the workspace.
		target = filepath.Dir(gitEntryPath) + string(filepath.Separator) + target
	}
	resolved, err := filepath.EvalSymlinks(target)
	if err != nil {
		return true
	}
	return !isUnderRoot(root, resolved)
}

func isUnderRoot(root, resolved string) bool {
	rel, err := filepath.Rel(root, resolved)
	return err == nil && filepath.IsLocal(rel)
}
