// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// File-valued tools use the same names and presentation aliases as the shipped
// rules. Their arguments can contain filename whitespace; shell arguments must
// keep their command parsing rather than acquiring cleaned command spellings.
var pathValueToolName = regexp.MustCompile(`(?i)^(?:` + builtinToolNameAliasPrefix + `)?(?:` +
	fileReadToolPattern + `|` + fileWriteToolPattern + `|` + fileMoveToolPattern + `|` +
	fileCopyToolPattern + `|` + fileLinkToolPattern + `|` + filePatchToolPattern + `|` +
	fileDeleteToolPattern + `|` + fileMetadataToolPattern + `)$`)

// Tool policy matches the path text a caller submits. A filesystem backend
// acts on the file that text resolves to, and the two differ whenever a link is
// involved:
//
//   - a submitted name is a symlink, or sits under a symlinked directory, that
//     resolves to a protected file;
//   - a protected name is itself a symlink, possibly not yet pointing at an
//     existing file, to a location the caller may name directly, as a dotfile
//     manager arranges a home directory;
//   - a submitted name is a hard link to a protected file;
//   - a relative name is resolved by the writer against its own directory, not
//     against Pipelock's.
//
// When the process that performs the operation shares Pipelock's filesystem, as
// a local stdio MCP server or an agent hook does, the policy also matches the
// resolved path and the protected spelling of any well-known protected location
// it reaches. The resolved strings are added to the submitted ones, never
// substituted for them, so a path that cannot be resolved is matched exactly as
// before. Resolution happens at decision time: a link created or swapped between
// the decision and the operation is not seen. Kernel file-access controls (the
// sandbox workspace) remain the boundary for that. Shell command text is not
// resolved; it is matched as text.

const (
	// localPathMaxLen skips values longer than the platform path limit; no
	// filesystem call can name them.
	localPathMaxLen = 4096
	// localPathMaxHops bounds symlink following, matching the Linux kernel's
	// own limit on nested links (MAXSYMLINKS).
	localPathMaxHops = 40
)

// There is deliberately no per-call cap on how many values are resolved. A cap
// is a bypass: padding a call with that many real paths would leave the value
// that matters unresolved. The work is bounded by the size of the message.

// localProtectedHomePaths and localProtectedSystemPaths are the concrete
// locations named by the built-in protected path patterns (shell profiles,
// credentials, persistence directories, audit namespaces). A target that
// reaches one of them, or lies under one of the directories, is also matched
// under the protected spelling. Keep this list in step with
// shellProfilePathPattern, sensitiveFilePathPattern, persistencePathPattern and
// auditLogPathPattern, credentialWritePathPattern and agentControlPathPattern.
var (
	localProtectedHomePaths = []string{
		".bashrc", ".bash_profile", ".profile", ".zshrc", ".zprofile", ".zshenv", ".bash_logout",
		".ssh", ".ssh/authorized_keys", ".ssh/config", ".ssh/rc", ".aws/credentials", ".aws/config", ".netrc", ".env", ".kube/config", ".docker/config.json",
		".config/systemd/user", "Library/LaunchAgents",
		".claude/settings.json", ".claude/settings.local.json", ".claude/hooks", ".mcp.json", ".cursor/mcp.json", ".gemini/settings.json", ".codex/config.toml", ".config/opencode", ".envrc", ".git/hooks",
	}
	// localProtectedZshFiles are the zsh startup files shellProfilePathPattern
	// names, looked up under ZDOTDIR when it relocates them.
	localProtectedZshFiles    = []string{".zshrc", ".zprofile", ".zshenv"}
	localProtectedSystemPaths = []string{
		"/etc/profile", "/etc/shadow", "/etc/crontab",
		"/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/cron.weekly", "/etc/cron.monthly",
		"/var/spool/cron", "/etc/init.d", "/etc/systemd", "/lib/systemd", "/usr/lib/systemd",
		"/Library/LaunchDaemons", "/Library/LaunchAgents",
		"/var/log", "/var/lib/pipelock",
	}
)

// localPathIdentity resolves submitted path values against the local
// filesystem. Build one with newLocalPathIdentity.
type localPathIdentity struct {
	// homes are the home directories whose protected locations are matched: the
	// one the environment names and the one the account database records.
	homes []string
	// zdotdir is where zsh reads its startup files when ZDOTDIR is set.
	zdotdir string
	// claudeDirs includes the inherited profile and any recorded at setup.
	claudeDirs []string
	// bases are the directories a relative value may be resolved against:
	// Pipelock's own working directory and each directory the writer is known
	// to resolve relative names in.
	bases []string
}

// EnableLocalPathIdentity makes the policy also match what submitted paths
// resolve to on this host. Relative values are resolved against the working
// directory and each of bases. Call it only where the process performing the
// operation shares Pipelock's filesystem view, before the Config is shared. It
// is a no-op on a nil Config.
func (pc *Config) EnableLocalPathIdentity(bases ...string) {
	if pc == nil {
		return
	}
	cwd, _ := os.Getwd()
	pc.localPaths = newLocalPathIdentity(CredentialHomes(nil), append([]string{cwd}, bases...)...)
	pc.AddClaudeConfigDir(os.Getenv("CLAUDE_CONFIG_DIR"))
	if zdotdir := os.Getenv("ZDOTDIR"); filepath.IsAbs(zdotdir) {
		pc.localPaths.zdotdir = filepath.Clean(zdotdir)
	}
}

// AddClaudeConfigDir includes a hook's installation directory in local
// control-file checks. Call before sharing the policy.
func (pc *Config) AddClaudeConfigDir(dir string) {
	if pc == nil || pc.localPaths == nil || !filepath.IsAbs(dir) {
		return
	}
	dir = filepath.Clean(dir)
	if !slices.Contains(pc.localPaths.claudeDirs, dir) {
		pc.localPaths.claudeDirs = append(pc.localPaths.claudeDirs, dir)
	}
}

// AddLocalPathBases adds directories a relative value may be resolved against.
// It is a no-op unless local path identity is enabled. Call it before the
// Config is shared.
func (pc *Config) AddLocalPathBases(bases ...string) {
	if pc == nil || pc.localPaths == nil {
		return
	}
	pc.localPaths.addBases(bases...)
}

func newLocalPathIdentity(homes []string, bases ...string) *localPathIdentity {
	l := &localPathIdentity{}
	for _, home := range homes {
		if filepath.IsAbs(home) {
			if home = filepath.Clean(home); !slices.Contains(l.homes, home) {
				l.homes = append(l.homes, home)
			}
		}
	}
	l.addBases(bases...)
	return l
}

// accountHomeDir returns the home directory the operating system records for
// the user this process runs as. It is a variable so tests can supply one.
var accountHomeDir = func() (string, error) {
	u, err := user.Current()
	if err != nil {
		return "", err
	}
	return u.HomeDir, nil
}

// CredentialHomes returns every distinct absolute home directory whose
// protected locations must be guarded: the one named by the environment and the
// one the account database records for the current user. $HOME is set by
// whoever launched the process, so on its own it can point away from the real
// home. A value that is not absolute names no location and is ignored. None is
// returned when neither source yields a usable directory. account supplies the
// account database's answer; nil uses the operating system's.
func CredentialHomes(account func() (string, error)) []string {
	if account == nil {
		account = accountHomeDir
	}
	var homes []string
	add := func(home string) {
		if home == "" || !filepath.IsAbs(home) {
			return
		}
		home = filepath.Clean(home)
		if !slices.Contains(homes, home) {
			homes = append(homes, home)
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		add(home)
	}
	if home, err := account(); err == nil {
		add(home)
	}
	return homes
}

func (l *localPathIdentity) addBases(bases ...string) {
	for _, base := range bases {
		if !filepath.IsAbs(base) {
			continue
		}
		base = filepath.Clean(base)
		duplicate := false
		for _, existing := range l.bases {
			if existing == base {
				duplicate = true
				break
			}
		}
		if !duplicate {
			l.bases = append(l.bases, base)
		}
	}
}

// localProtectedCandidate is one protected location, the location it resolves
// to (which may not exist yet), and its identity when it does exist.
type localProtectedCandidate struct {
	path   string
	target string
	info   os.FileInfo
}

// expand returns values plus, for each value that names a local path, the
// resolved paths and the protected spelling of any protected location they
// reach. It returns values unchanged when nothing new is found.
func (l *localPathIdentity) expand(values []string) []string {
	out, _ := l.expandNoted(values, true)
	return out
}

// expandNoted is expand plus the operator-facing notes for every protected
// directory whose hard-link walk was inconclusive, so a block caused by the
// fail-closed rule can say so instead of showing only the rule it matched.
func (l *localPathIdentity) expandNoted(values []string, pathValues bool) ([]string, []string) {
	values = withPathSpellings(values, pathValues)
	if l == nil || len(values) == 0 {
		return values, nil
	}
	var extra []string
	var candidates []localProtectedCandidate
	candidatesLoaded := false
	// One walk of each protected directory serves every value in this call.
	links := newHardLinkIndexes()
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		seen[value] = struct{}{}
	}
	add := func(s string) {
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		extra = append(extra, s)
	}
	// Resolve the profile on each decision. A new hooks tree or settings
	// file has no identity yet, but its parent directory already does.
	profiles := l.claudeDirs
	for _, dir := range l.claudeDirs {
		if resolved, ok := resolveLocalPath(dir); ok && !slices.Contains(profiles, resolved) {
			profiles = append(slices.Clip(profiles), resolved)
		}
	}
	addClaudeAlias := func(name string) {
		for _, dir := range profiles {
			rel := claudeProfileRelative(dir, name)
			// Match the built-in rule's case folding even before the file
			// exists. Keep the original spelling for configured rules.
			first, _, _ := strings.Cut(rel, "/")
			if strings.EqualFold(rel, "settings.json") || strings.EqualFold(rel, "settings.local.json") || strings.EqualFold(first, "hooks") {
				add(".claude/" + rel)
			}
		}
	}
	profileBase := func(name string) bool {
		for _, dir := range profiles {
			rel := claudeProfileRelative(dir, name)
			first, _, _ := strings.Cut(rel, "/")
			if rel == "." || strings.EqualFold(first, "hooks") {
				return true
			}
		}
		return false
	}
	loadCandidates := func() []localProtectedCandidate {
		if !candidatesLoaded {
			candidates = l.protectedCandidates()
			candidatesLoaded = true
		}
		return candidates
	}
	// A base that is itself a protected location, or lies under one, makes any
	// bare name a protected path, including one the call is about to create.
	var protectedBases map[string]bool
	baseIsProtected := func(base string) bool {
		if protectedBases == nil {
			protectedBases = make(map[string]bool, len(l.bases))
			for _, b := range l.bases {
				resolved, ok := resolveLocalPath(b)
				protectedBases[b] = profileBase(b) ||
					ok && (profileBase(resolved) || len(protectedAliases(resolved, loadCandidates(), links)) > 0)
			}
		}
		return protectedBases[base]
	}
	for _, value := range values {
		for _, path := range l.paths(value, baseIsProtected) {
			if len(profiles) != 0 {
				addClaudeAlias(filepath.Clean(path))
			}
			for _, resolved := range resolveLocalPathViews(path) {
				addClaudeAlias(resolved)
				add(resolved)
				for _, alias := range protectedAliases(resolved, loadCandidates(), links) {
					add(alias)
					addClaudeAlias(alias)
				}
			}
		}
	}
	if len(extra) == 0 {
		return values, links.notes
	}
	out := append([]string(nil), values...)
	return append(out, extra...), links.notes
}

// resolvesToPlainFile reports whether value names at least one existing local
// file, and every candidate path it may name (both raw and lexically cleaned)
// either does not exist or is a regular file (not a symlink) with no other hard
// link. Any inspection error other than fs.ErrNotExist (such as EACCES or
// ELOOP) fails closed. So does a spelling some readers expand into a different
// path. It is false on a nil receiver.
func (l *localPathIdentity) resolvesToPlainFile(value string) bool {
	if l == nil {
		return false
	}
	found := false
	for _, spelling := range withPathSpellings([]string{value}, true) {
		paths := l.paths(spelling, func(string) bool { return false })
		if len(paths) > 0 && readersMayExpand(spelling) {
			return false
		}
		if strings.HasPrefix(spelling, "~/") {
			// A reader that does not expand ~ opens a directory of that name.
			for _, base := range l.bases {
				paths = append(paths, base+string(filepath.Separator)+spelling)
			}
		}
		for _, path := range paths {
			candidates := []string{path}
			if cleaned := filepath.Clean(path); cleaned != path {
				candidates = append(candidates, cleaned)
			}
			for _, candidate := range candidates {
				linfo, err := os.Lstat(candidate)
				if errors.Is(err, fs.ErrNotExist) {
					continue
				}
				if err != nil || !linfo.Mode().IsRegular() || linkCountKnown && mayHaveOtherLinks(linfo) {
					return false
				}
				info, err := os.Stat(candidate)
				if err != nil || !info.Mode().IsRegular() || linkCountKnown && mayHaveOtherLinks(info) {
					return false
				}
				found = true
			}
		}
	}
	return found
}

// readersMayExpand reports whether a reader could turn path into the name of a
// file other than the literal one: a glob, brace, variable or percent escape,
// or another user's home. A leading ~/ is not included because both of its
// readings can be checked.
func readersMayExpand(path string) bool {
	return strings.ContainsAny(path, "*?[{$%`") ||
		strings.HasPrefix(path, "~") && !strings.HasPrefix(path, "~/")
}

// claudeProfileRelative takes clean absolute paths. A new file may not
// exist yet, so check the profile directory itself for a case variant.
// Different directories named Profile and PROFILE must stay distinct.
func claudeProfileRelative(dir, name string) string {
	if rel, err := filepath.Rel(dir, name); err == nil && filepath.IsLocal(rel) {
		return filepath.ToSlash(rel)
	}
	prefix, rest := name, "."
	for i, c := range name {
		if c == filepath.Separator && strings.EqualFold(dir, name[:i]) {
			prefix, rest = name[:i], name[i+1:]
			break
		}
	}
	if !strings.EqualFold(dir, prefix) {
		return ""
	}
	a, err := os.Stat(dir)
	if err != nil {
		return ""
	}
	b, err := os.Stat(prefix)
	if err != nil || !os.SameFile(a, b) {
		return ""
	}
	return filepath.ToSlash(rest)
}

// paths returns the absolute spellings value may name, or none when it is not
// shaped like a filesystem path (command text, URLs, multi-line content). The
// spellings are not cleaned: `..` after a symlinked directory means something
// different to the kernel than to a lexical cleaner, and both are resolved.
func (l *localPathIdentity) paths(value string, baseIsProtected func(string) bool) []string {
	if value == "" || len(value) > localPathMaxLen || strings.ContainsAny(value, "\x00\n\r") ||
		normalize.HasHierarchicalScheme(value) {
		return nil
	}
	switch {
	case value == "~" || strings.HasPrefix(value, "~/"):
		out := make([]string, 0, len(l.homes))
		for _, home := range l.homes {
			out = append(out, home+value[1:])
		}
		return out
	case filepath.IsAbs(value):
		return []string{value}
	}
	// A bare word is far more often content than a file name, so it counts only
	// where it does not report fs.ErrNotExist, or where its base is itself a
	// protected location and any name there is protected. Non-ErrNotExist errors
	// (such as EACCES) remain in the candidate list so callers can fail closed.
	// A relative value with a separator counts under every base, so a new file
	// under a linked directory is still resolved.
	bare := !strings.ContainsAny(value, "/"+string(filepath.Separator))
	var out []string
	for _, base := range l.bases {
		joined := base + string(filepath.Separator) + value
		if bare {
			if _, err := os.Lstat(joined); errors.Is(err, fs.ErrNotExist) && !baseIsProtected(base) {
				continue
			}
		}
		out = append(out, joined)
	}
	return out
}

// resolveLocalPathViews resolves path the way the kernel does, following each
// link before any `..` after it, and the way a writer that cleans the path text
// first does. Both are returned when they differ.
func resolveLocalPathViews(path string) []string {
	var out []string
	if kernel, ok := resolveLocalPath(path); ok {
		out = append(out, kernel)
	}
	if lexical, ok := resolveLocalPath(filepath.Clean(path)); ok && (len(out) == 0 || lexical != out[0]) {
		out = append(out, lexical)
	}
	return out
}

// resolveLocalPath resolves an absolute path one component at a time, the way
// the kernel does for open: each symlink is followed where it appears, so a
// later `..` climbs from the link's target rather than from the link's text.
// A dangling final link is followed to its target. A final component that does
// not exist resolves in its (resolved) parent directory, because a write creates
// it there. It returns false when no location can be established: a missing or
// non-directory intermediate component, a link loop, or a relative path.
//
// filepath.EvalSymlinks is not used because it cleans `..` lexically before
// following links, which is exactly the disagreement this function exists to
// resolve.
func resolveLocalPath(path string) (string, bool) {
	if !filepath.IsAbs(path) {
		return "", false
	}
	current, rest := splitVolumeRoot(path)
	hops := 0
	for len(rest) > 0 {
		component := rest[0]
		rest = rest[1:]
		switch component {
		case "", ".":
			continue
		case "..":
			// current is already free of links, so its lexical parent is the
			// kernel's parent.
			current = filepath.Dir(current)
			continue
		}
		next := filepath.Join(current, component)
		info, err := os.Lstat(next)
		if err != nil {
			if os.IsNotExist(err) && !hasRealComponent(rest) {
				return next, true
			}
			return "", false
		}
		if info.Mode()&os.ModeSymlink != 0 {
			hops++
			if hops > localPathMaxHops {
				return "", false
			}
			target, err := os.Readlink(next)
			if err != nil {
				return "", false
			}
			var targetRest []string
			current, targetRest = linkTargetStart(current, target)
			rest = append(targetRest, rest...)
			continue
		}
		if hasRealComponent(rest) && !info.IsDir() {
			return "", false
		}
		current = next
	}
	return current, true
}

// linkTargetStart returns the directory a symlink target is walked from and
// the target's components. An absolute target starts at its own root. A
// Windows target rooted at a separator but carrying no drive (`\Users\x`) is
// not absolute to filepath.IsAbs, yet names the root of the link's own drive,
// so it starts there. Any other target is relative to the link's directory.
func linkTargetStart(linkDir, target string) (string, []string) {
	target = filepath.FromSlash(target)
	sep := string(filepath.Separator)
	switch {
	case filepath.IsAbs(target):
		return splitVolumeRoot(target)
	case strings.HasPrefix(target, sep):
		return filepath.VolumeName(linkDir) + sep, strings.Split(target, sep)
	default:
		return linkDir, strings.Split(target, sep)
	}
}

// splitVolumeRoot returns the root of an absolute path, including a Windows
// drive letter or UNC share, and the components that follow it. Forward
// slashes are accepted as separators, as Windows itself accepts them.
func splitVolumeRoot(path string) (root string, components []string) {
	path = filepath.FromSlash(path)
	volume := filepath.VolumeName(path)
	sep := string(filepath.Separator)
	return volume + sep, strings.Split(path[len(volume):], sep)
}

// hasRealComponent reports whether components still name something to walk
// into, ignoring empty and `.` components left by repeated or trailing
// separators.
func hasRealComponent(components []string) bool {
	for _, component := range components {
		if component != "" && component != "." {
			return true
		}
	}
	return false
}

// protectedCandidates resolves every protected location. A protected name that
// is a symlink records where it points even when that target does not exist
// yet, since a write there creates the file the protected name exposes.
func (l *localPathIdentity) protectedCandidates() []localProtectedCandidate {
	paths := make([]string, 0, len(l.homes)*len(localProtectedHomePaths)+len(localProtectedZshFiles)+len(localProtectedSystemPaths))
	for _, home := range l.homes {
		for _, rel := range localProtectedHomePaths {
			paths = append(paths, filepath.Join(home, rel))
		}
	}
	for _, dir := range l.claudeDirs {
		for _, name := range []string{"settings.json", "settings.local.json", "hooks"} {
			paths = append(paths, filepath.Join(dir, name))
		}
	}
	if l.zdotdir != "" {
		for _, name := range localProtectedZshFiles {
			paths = append(paths, filepath.Join(l.zdotdir, name))
		}
	}
	paths = append(paths, localProtectedSystemPaths...)
	candidates := make([]localProtectedCandidate, 0, len(paths))
	for _, path := range paths {
		candidate := localProtectedCandidate{path: path}
		if info, err := os.Stat(path); err == nil {
			candidate.info = info
		}
		if _, err := os.Lstat(path); err == nil {
			if target, ok := resolveLocalPath(path); ok {
				candidate.target = target
			}
		}
		if candidate.info == nil && candidate.target == "" {
			continue
		}
		candidates = append(candidates, candidate)
	}
	return candidates
}

// protectedAliases returns the protected spelling of resolved when it is, or
// lies under, the location a protected name resolves to, or when it is a hard
// link to a protected file. links caches the walk of each protected directory
// for the caller's lifetime; nil walks afresh.
func protectedAliases(resolved string, candidates []localProtectedCandidate, links *hardLinkIndexes) []string {
	if len(candidates) == 0 {
		return nil
	}
	if links == nil {
		links = newHardLinkIndexes()
	}
	var aliases []string
	var info os.FileInfo
	statDone := false
	for _, candidate := range candidates {
		if candidate.target != "" {
			if resolved == candidate.target {
				aliases = append(aliases, candidate.path)
				continue
			}
			if rest, ok := strings.CutPrefix(resolved, candidate.target+string(filepath.Separator)); ok {
				aliases = append(aliases, candidate.path+string(filepath.Separator)+rest)
				continue
			}
		}
		if candidate.info == nil {
			continue
		}
		if !statDone {
			info, _ = os.Stat(resolved)
			statDone = true
		}
		if info == nil {
			continue
		}
		if candidate.info.IsDir() {
			// A hard link to a file anywhere inside a protected directory tree
			// is the same file under another name. Only a regular file with
			// another link can be one, so everything else skips the scan.
			if info.Mode().IsRegular() && mayHaveOtherLinks(info) {
				aliases = append(aliases, links.aliases(candidate.path, resolved, info, candidate.info)...)
			}
			continue
		}
		if os.SameFile(info, candidate.info) {
			aliases = append(aliases, candidate.path)
		}
	}
	return aliases
}

// localPathMaxDirEntries bounds how many entries are examined across the whole
// walk of one protected directory. A tree with more entries than this is
// treated as holding the file, never as not holding it. It is a variable so
// tests can reach the bound without creating thousands of files.
var localPathMaxDirEntries = 8192

// differentDevice is a variable so tests can place a fixture on another
// filesystem, which they cannot create without root.
var differentDevice = onDifferentDevice

// entryInfo reads an entry's metadata. It is a variable so tests can make it
// fail.
var entryInfo = func(entry fs.DirEntry) (fs.FileInfo, error) { return entry.Info() }

// hardLinkDirRead is called once for each directory the walk opens. It is a
// variable so tests can count reads.
var hardLinkDirRead = func(string) {}

// fileKey identifies a file by device and inode where the platform exposes
// them.
type fileKey struct{ dev, ino uint64 }

type indexedFile struct {
	info os.FileInfo
	path string
}

// hardLinkIndex is the result of one walk of a protected directory tree: every
// regular file in it, or the fact that the answer is unknown.
type hardLinkIndex struct {
	known     bool
	remaining int
	byKey     map[fileKey][]string
	// unkeyed holds files whose identity the platform does not expose as a key;
	// all holds every file, for a target that has no key either.
	unkeyed []indexedFile
	all     []indexedFile
	// cause says why the answer is unknown; it is empty when known.
	cause string
}

// hardLinkIndexes caches one hardLinkIndex per protected directory and device
// for the lifetime of a policy decision, so each directory is walked at most
// once however many path values the call carries.
type hardLinkIndexes struct {
	byDir map[hardLinkIndexKey]*hardLinkIndex
	// notes holds one operator-facing line per protected directory whose walk
	// was inconclusive and made a file match as a possible hard link.
	notes []string
}

// Causes of an inconclusive hard-link walk.
const (
	hardLinkCauseUnlistable = "could not be listed"
	hardLinkCauseBound      = "holds more entries than the walk examines"
)

type hardLinkIndexKey struct {
	dir string
	dev uint64
}

func newHardLinkIndexes() *hardLinkIndexes {
	return &hardLinkIndexes{byDir: make(map[hardLinkIndexKey]*hardLinkIndex)}
}

// aliases returns the protected spelling of resolved when it is the same file
// (device and inode) as an entry anywhere under dir, or when that cannot be
// established.
//
// A hard link cannot cross filesystems, so a file on another device than dir
// is not held by it and the directory is not read. Otherwise the tree under dir
// is walked once, without following symlinks and skipping subtrees on another
// device, examining at most localPathMaxDirEntries entries in total. It fails
// closed: a directory on the same device that cannot be read, or more entries
// than the bound, yields a protected spelling for file, because the answer is
// unknown. Who owns the file or the directory does not change that: a user can
// own a directory they cannot list, and root can link a user's file into one.
// A directory that does not exist holds no link.
func (h *hardLinkIndexes) aliases(dir, resolved string, info, dirInfo os.FileInfo) []string {
	if dirInfo != nil && differentDevice(info, dirInfo) {
		return nil
	}
	dir = filepath.Clean(dir)
	key := hardLinkIndexKey{dir: dir}
	if id, ok := fileID(dirInfo); ok {
		key.dev = id.dev
	}
	idx, ok := h.byDir[key]
	if !ok {
		idx = &hardLinkIndex{remaining: localPathMaxDirEntries, byKey: make(map[fileKey][]string)}
		idx.known = idx.walk(dir, dirInfo)
		h.byDir[key] = idx
	}
	if !idx.known {
		h.noteInconclusive(dir, idx.cause)
		return unknownHardLinkAliases(dir, resolved)
	}
	return idx.lookup(info)
}

// noteInconclusive records, once per directory, that a file could not be ruled
// out as a hard link into dir.
func (h *hardLinkIndexes) noteInconclusive(dir, cause string) {
	note := fmt.Sprintf("a file with more than one link could not be ruled out as a hard link into protected directory %s because that directory %s; "+
		"check that Pipelock can list it, or that the file has only one link (stat -c %%h FILE)", dir, cause)
	if slices.Contains(h.notes, note) {
		return
	}
	h.notes = append(h.notes, note)
}

func (x *hardLinkIndex) lookup(target os.FileInfo) []string {
	if id, ok := fileID(target); ok {
		out := slices.Clone(x.byKey[id])
		for _, f := range x.unkeyed {
			if os.SameFile(target, f.info) {
				out = append(out, f.path)
			}
		}
		return out
	}
	var out []string
	for _, f := range x.all {
		if os.SameFile(target, f.info) {
			out = append(out, f.path)
		}
	}
	return out
}

func (x *hardLinkIndex) record(path string, info os.FileInfo) {
	f := indexedFile{info: info, path: path}
	x.all = append(x.all, f)
	if id, ok := fileID(info); ok {
		x.byKey[id] = append(x.byKey[id], path)
		return
	}
	x.unkeyed = append(x.unkeyed, f)
}

// walk indexes dir and the directories below it. It returns false when the
// answer is unknown.
func (x *hardLinkIndex) walk(dir string, dirInfo os.FileInfo) bool {
	hardLinkDirRead(dir)
	f, err := os.Open(filepath.Clean(dir))
	if err != nil {
		if os.IsNotExist(err) {
			return true
		}
		x.cause = hardLinkCauseUnlistable
		return false
	}
	entries, err := f.ReadDir(x.remaining + 1)
	_ = f.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		x.cause = hardLinkCauseUnlistable
		return false
	}
	if len(entries) > x.remaining {
		x.cause = hardLinkCauseBound
		return false
	}
	x.remaining -= len(entries)
	for _, entry := range entries {
		switch {
		case entry.Type().IsRegular():
			info, err := entryInfo(entry)
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					continue // removed since the listing
				}
				x.cause = hardLinkCauseUnlistable
				return false
			}
			x.record(filepath.Join(dir, entry.Name()), info)
		case entry.IsDir():
			info, err := entryInfo(entry)
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					continue
				}
				x.cause = hardLinkCauseUnlistable
				return false
			}
			if dirInfo != nil && differentDevice(dirInfo, info) {
				continue
			}
			if !x.walk(filepath.Join(dir, entry.Name()), dirInfo) {
				return false
			}
		}
	}
	return true
}

// unknownHardLinkAliases is the fail-closed spelling for a file that may be a
// hard link into dir: the file's own name under dir, plus, for an SSH
// directory, a private key name and the authorized-keys name, since only
// those names are protected there.
func unknownHardLinkAliases(dir, resolved string) []string {
	aliases := []string{filepath.Join(dir, filepath.Base(resolved))}
	if filepath.Base(dir) == ".ssh" {
		// A rule may name either protected kind on its own, so the unknown
		// file stands for both.
		aliases = append(aliases, filepath.Join(dir, "id_rsa"), filepath.Join(dir, "authorized_keys"))
	}
	return aliases
}

// withPatchPrefixStripped adds the form of each git-style `a/` or `b/` patch
// target that an applier writes after stripping that component (`-p1`), so the
// resolver looks up the file the patch actually changes. Unprefixed targets
// pass through unchanged.
func withPatchPrefixStripped(targets []string) []string {
	out := targets
	for _, target := range targets {
		for _, prefix := range []string{"a/", "b/"} {
			if rest, ok := strings.CutPrefix(target, prefix); ok && rest != "" {
				if len(out) == len(targets) {
					out = append([]string(nil), targets...)
				}
				out = append(out, rest)
			}
		}
	}
	return out
}

// withPathSpellings adds the spellings a file backend acts on when they differ
// from the submitted text and need no access to the backend's filesystem: the
// path of a file URI, percent-decoded as URI readers decode it (a malformed
// escape is kept verbatim while every valid escape around it is decoded, with
// one further bounded decode when a doubly-encoded escape remains), and the
// lexically cleaned form of a path that carries a parent segment or a
// backslash separator, which many servers compute before opening the file and
// which needs no intermediate directory to exist. A backslash counts as a
// separator for the cleaned form. It runs with or without local path identity,
// so a remote upstream gets the same view. File URI views also include WHATWG
// input preprocessing. Spaces and tabs in literal paths are kept as filename
// characters. The added strings join the submitted ones; nothing is replaced.
func withPathSpellings(values []string, pathValues bool) []string {
	var extra []string
	seen := make(map[string]struct{}, len(values))
	for _, v := range values {
		seen[v] = struct{}{}
	}
	add := func(s string) {
		if s == "" {
			return
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		extra = append(extra, s)
	}
	// addPath adds a path's cleaned views, and when it still carries a percent
	// escape, one further bounded decode so a doubly-encoded segment resolves
	// the way a decoding reader would see it.
	addPath := func(p string) {
		add(p)
		addCleaned(p, add)
		if windowsLooking(p) || !interiorBlank(p) {
			if w, ok := windowsNameForm(p); ok {
				add(w)
			}
		}
		if d, ok := decodeOnce(p); ok {
			add(d)
			addCleaned(d, add)
		}
	}
	for _, v := range values {
		if v == "" || len(v) > localPathMaxLen {
			continue
		}
		uri := normalize.URLInput(v)
		if isFileURI(uri) {
			// Retain both readers' meanings: literal whitespace may be part of
			// a filename for net/url, while a WHATWG reader preprocesses it.
			for _, spelling := range []string{v, uri} {
				if p, ok := fileURIPath(spelling); ok {
					addPath(p)
				} else if raw, ok := fileURIRemainder(spelling); ok {
					// URL file readers exclude literal query/fragment delimiters;
					// escaped delimiters remain filename bytes after decoding.
					if i := strings.IndexAny(raw, "?#"); i >= 0 {
						raw = raw[:i]
					}
					// Lenient readers keep malformed escapes and decode valid
					// escapes around them before resolving parent segments.
					addCleaned(raw, add)
					decoded := normalize.PercentUnescapePartial(raw)
					addPath(decoded)
					// With no base URL, WHATWG file state roots an opaque
					// spelling such as file:etc/shadow at the filesystem root.
					// Keep the relative reading too for other file URI readers.
					if !strings.HasPrefix(decoded, "/") && !strings.HasPrefix(decoded, `\`) {
						addPath("/" + decoded)
					}
				}
			}
			continue
		}
		if strings.ContainsAny(v, "\x00\n\r") || normalize.HasHierarchicalScheme(v) ||
			(!pathValues && strings.ContainsAny(v, " \t")) {
			continue
		}
		if hasParentSegment(v) || strings.Contains(v, `\`) {
			addCleaned(v, add)
		}
		if windowsLooking(v) || pathValues && !interiorBlank(v) {
			if w, ok := windowsNameForm(v); ok {
				add(w)
			}
		}
	}
	if len(extra) == 0 {
		return values
	}
	return append(append([]string(nil), values...), extra...)
}

// addCleaned adds the lexically cleaned form of p. A backend that treats a
// backslash as a separator cleans a different path than path.Clean, which
// only knows the slash, so when p has a backslash the form with each backslash
// read as a slash is cleaned and added as well.
func addCleaned(p string, add func(string)) {
	add(path.Clean(p))
	if strings.Contains(p, `\`) {
		add(path.Clean(strings.ReplaceAll(p, `\`, "/")))
	}
}

// windowsLooking reports a value spelled like a Windows path: it holds a
// backslash, starts with a drive ("C:"), or has a ":" after a name, as a
// stream suffix does. Other values keep their own spellings only, so command
// text and ordinary words are not read as Windows names.
func windowsLooking(v string) bool {
	if strings.Contains(v, `\`) {
		return true
	}
	if len(v) >= 2 && v[1] == ':' && (v[0]|0x20 >= 'a' && v[0]|0x20 <= 'z') {
		return true
	}
	j := strings.IndexByte(v, ':')
	return j > 0 && v[j-1] != '/'
}

// interiorBlank reports a value with a blank inside a path part, before
// other text, as command text has ("rm -rf /tmp/x"). Such a value is not read
// as a Windows name; a blank only at the end of a part (".git /hooks") is.
func interiorBlank(v string) bool {
	for _, part := range strings.Split(strings.ReplaceAll(v, `\`, "/"), "/") {
		if strings.ContainsAny(strings.TrimRight(part, ". "), " \t") {
			return true
		}
	}
	return false
}

// windowsNameForm returns p as Windows resolves its names: each part loses a
// ":stream" suffix and trailing dots and spaces, so ".envrc.", ".envrc::$DATA"
// and ".claude. \settings.json" name ".envrc" and ".claude/settings.json".
// A drive part such as "C:" and the "." and ".." parts are kept. ok is false
// when no part changes.
func windowsNameForm(p string) (string, bool) {
	parts := strings.Split(strings.ReplaceAll(p, `\`, "/"), "/")
	changed := false
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			continue
		}
		drive := ""
		if i == 0 && len(part) >= 2 && part[1] == ':' && (part[0]|0x20 >= 'a' && part[0]|0x20 <= 'z') {
			// A drive, absolute ("C:") or drive-relative ("C:.claude"): only
			// the name after it is resolved.
			drive, part = part[:2], part[2:]
			if part == "" {
				continue
			}
		}
		name := part
		if j := strings.IndexByte(name, ':'); j > 0 {
			name = name[:j]
		}
		name = strings.TrimRight(name, ". ")
		if name == "" {
			continue
		}
		if drive != "" {
			// A drive-relative name ("C:.claude") is relative to that
			// drive's current directory: read it without the drive.
			parts[i] = name
			changed = true
			continue
		}
		if name == part {
			continue
		}
		parts[i] = name
		changed = true
	}
	if !changed {
		return "", false
	}
	return path.Clean(strings.Join(parts, "/")), true
}

// decodeOnce returns one further percent-decode of p, but only when p still
// holds a percent escape and the decode changes it, so a doubly-encoded path a
// reader decodes a second time is matched without an unbounded decode loop. A
// malformed escape is kept verbatim and every valid escape is still decoded,
// as a lenient reader does, so one bad escape cannot hide a valid one.
func decodeOnce(p string) (string, bool) {
	if !strings.Contains(p, "%") {
		return "", false
	}
	d := normalize.PercentUnescapePartial(p)
	if d == p {
		return "", false
	}
	return d, true
}

// isFileURI reports whether v begins with the file: scheme.
func isFileURI(v string) bool {
	return len(v) >= len("file:") && strings.EqualFold(v[:len("file:")], "file:")
}

// fileURIPath returns the decoded path of a file URI.
func fileURIPath(v string) (string, bool) {
	if !isFileURI(v) {
		return "", false
	}
	u, err := url.Parse(v)
	if err != nil || u.Path == "" {
		return "", false
	}
	return u.Path, true
}

// fileURIRemainder strips the file: scheme and any // authority from a file
// URI whose path url.Parse could not extract, returning the best-effort raw
// path so later cleaning still sees a parent segment or backslash left in it.
// The authority ends at the first slash or backslash, as in the WHATWG URL
// file host state, so a backslash-separated path after "//" keeps its view.
func fileURIRemainder(v string) (string, bool) {
	if !isFileURI(v) {
		return "", false
	}
	if _, ok := fileURIPath(v); ok {
		return "", false
	}
	rest := v[len("file:"):]
	if strings.HasPrefix(rest, "//") {
		rest = rest[2:]
		if i := strings.IndexAny(rest, `/\`); i >= 0 {
			rest = rest[i:]
		} else {
			rest = ""
		}
	}
	if rest == "" {
		return "", false
	}
	return rest, true
}

// hasParentSegment reports whether v has a ".." path segment.
func hasParentSegment(v string) bool {
	for _, seg := range strings.FieldsFunc(v, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return true
		}
	}
	return false
}
