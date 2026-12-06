// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// Command write targets are the files a shell command creates, modifies,
// moves, removes or links, read from the command's own grammar instead of
// from patterns over its text. A rule with arg_source: command_write_targets
// matches its arg_pattern against these paths only, so a protected name that
// a command merely reads, or prints, is not a write, and a protected name that
// a command writes is found whatever the order of its options.
//
// Each utility is read the way its published interface defines its operands:
//
//   - shell grammar, redirections, here-documents, command and process
//     substitution, arithmetic, parameter expansions, and `sh -c` scripts:
//     parsed with mvdan.cc/sh/v3/syntax (LangBash);
//   - cp, mv, install, ln, link, rm, mkdir, touch, truncate, chmod, chown,
//     tee, dd, sort -o, sed -i: GNU coreutils and sed manuals, including the
//     -t/--target-directory and -T forms and option words after operands
//     (GNU getopt argument permutation);
//   - git: git-config(1) for core.hooksPath, git(1) for -C, -c and
//     --config-env, git-mv(1), git-rm(1), git-clone(1), git-checkout(1),
//     git-restore(1), git-apply(1), git-reset(1), git-stash(1) and
//     git-worktree(1);
//   - curl(1) -o/--output and --output-dir, wget(1) -O/-o/-a/-P, tar(1)
//     -C/--directory with extraction and -f with creation, unzip(1) -d,
//     rsync(1) and scp(1) destinations.
//
// A path a command certainly writes is a definite target. A path handed to a
// program whose effect the text cannot show (an interpreter, an editor, an
// unrecognized command) is a possible target: a rule that matches only a
// possible target reports an incomplete check
// (mcp_tool_policy.on_incomplete_check) instead of passing. Known read-only
// utilities name no target.

// maxCommandWriteDepth bounds nested scripts: sh -c, eval, command and
// process substitution. Deeper text is read as possible targets.
const maxCommandWriteDepth = 6

// maxCommandWriteTargets bounds the targets one call collects. A call that
// would collect more is reported as overflowing, and every command target
// rule it does not match definitely reports an incomplete check.
const maxCommandWriteTargets = 4096

// maxCommandBraceExpansions bounds the number of words expanded from a single
// shell word via brace expansion. Exceeding the bound marks the walk partial.
const maxCommandBraceExpansions = 64

// commandWriteTargetSet is the result of reading command text.
type commandWriteTargetSet struct {
	// definite are paths a command writes new content to, creates, or
	// exposes under another name through a link.
	definite []string
	// changed are paths a command removes, moves away, or changes the mode,
	// owner or attributes of. They are matched only by
	// arg_source: command_change_targets.
	changed []string
	// joins are destination paths formed from a source's base name inside
	// a destination directory, kept with that source: copying a protected
	// file into a directory duplicates content already trusted there.
	joins    []cwJoin
	possible []string
	// overflow reports that targets were dropped at maxCommandWriteTargets.
	overflow bool
	// partial reports that some reading was approximate: a dynamically
	// resolved target or command, or a value past a bound that is still
	// listed as a possible target. It never decides a verdict on its own; a
	// command whose script or written files the text does not show sets
	// opaqueTargets as well (see cwWalker.unseen).
	partial bool
	// opaqueTargets reports a command that writes files not named on the
	// command line (such as `patch -p1 < diff`, `git apply`, `git stash`,
	// `source`/`.`, or an unquoted glob on a write target), or runs a script
	// the text does not show (a shell reading standard input the text does
	// not supply, text the parser cannot read), so command-target rules
	// report an incomplete check even when no protected path appears in
	// possible.
	opaqueTargets bool
}

// commandIncompleteKind describes why a command-target rule check could not
// rule out a match.
type commandIncompleteKind uint8

const (
	commandIncompleteNone commandIncompleteKind = iota
	commandIncompletePossiblePath
	commandIncompletePartial
	commandIncompleteOverflow
)

// extractCommandWriteTargets reads each value as shell text. When gitTool is
// set the values are one git argument list, as the git tool runs them.
func extractCommandWriteTargets(values []string, gitTool bool) commandWriteTargetSet {
	w := &cwWalker{}
	if gitTool {
		var words []cwWordVal
		for _, v := range values {
			// A git tool value may hold the whole argument list as one
			// string or one argument per value.
			words = append(words, w.parseGitWords(v, 0)...)
		}
		if len(words) == 0 || cwCommandName(words[0].val) != "git" {
			words = append([]cwWordVal{{val: "git"}}, words...)
		}
		w.gitWords(words, 0)
	} else {
		for _, v := range values {
			w.cwd = ""
			w.script(v, 0)
		}
	}
	return commandWriteTargetSet{
		definite:      w.definite,
		changed:       w.changed,
		joins:         w.joins,
		possible:      w.possible,
		partial:       w.partial,
		overflow:      w.overflow,
		opaqueTargets: w.opaqueTargets,
	}
}

// cwWordVal is one resolved shell word. dynamic reports that the word came
// from an unresolvable parameter expansion, command substitution, arithmetic
// expression, or unquoted glob pattern. glob reports an unquoted glob
// metacharacter (*, ?, [...], or extglob). procSubst reports a process
// substitution pipe (<(...) or >(...)).
type cwWordVal struct {
	val       string
	dynamic   bool
	glob      bool
	procSubst bool
	// possibleVals carries statically observed candidate values (e.g. from a
	// ${x:-default} fallback or a prior variable assignment) so they can still
	// be surfaced as possible targets when this dynamic word reaches a writer.
	possibleVals []string
	// opaque marks a word holding text the shell computes from a source
	// this reader does not reduce to literal text: a command substitution
	// it does not reduce exactly (see echoPrintfOutput), an arithmetic
	// expansion, a process substitution joined to other text, or a variable
	// the text assigned such a value. A variable only the environment holds
	// is dynamic but not opaque. A command that writes an opaque word writes
	// a file the text does not show.
	opaque bool
	// split marks an opaque word whose opaque text is outside quotes: bash
	// splits its result into words and expands patterns in it, so the word
	// may stand for several words, options among them.
	split bool
	// escNext and tickNext mark a word whose last character came from a
	// letter brace sequence as \ or `, which bash reads again after brace
	// expansion: \ quotes the character after it (and is removed at the end
	// of the word), and ` opens a command substitution. The next part of the
	// word resolves them (see resolvePending).
	escNext, tickNext bool
}

func cwWordStrings(words []cwWordVal) []string {
	out := make([]string, len(words))
	for i, w := range words {
		out[i] = w.val
	}
	return out
}

func cwAnyDynamic(words []cwWordVal) bool {
	for _, w := range words {
		if w.dynamic && !w.procSubst {
			return true
		}
	}
	return false
}

func cwAnyOpaque(words []cwWordVal) bool {
	for _, w := range words {
		if w.opaque {
			return true
		}
	}
	return false
}

// cwMayBeOption reports an opaque word bash may expand into an option, or
// into several words: one it splits, or one whose first character comes
// from the expansion or is a dash. A word that starts with literal text
// other than a dash and is not split is one word that is not an option.
func cwMayBeOption(wv cwWordVal) bool {
	return wv.split || wv.val == "" || wv.val[0] == '-' || strings.IndexByte("$`<>", wv.val[0]) >= 0
}

// cwOpaqueValue reports that value, an option value read from the words'
// text, comes from an opaque word: the word itself, or its end after an
// attached option name (-D$(...), --chdir=$(...)).
func cwOpaqueValue(words []cwWordVal, value string) bool {
	if value == "" {
		return false
	}
	for _, w := range words {
		if w.opaque && strings.HasSuffix(w.val, value) {
			return true
		}
	}
	return false
}

// cwOpaqueDir is the directory a command moved to through an opaque word
// (cd "$(...)"): a relative path a command then writes is under a directory
// the text does not show. It starts with a NUL byte, which no path holds.
const cwOpaqueDir = "\x00"

// cwParseView is one preprocessing view fed to mvdan.cc/sh/v3/syntax.
// sentinel, when non-zero, is a Private Use Area rune substituted for '\r'
// before parsing and restored to '\r' when extracting literal word text.
type cwParseView struct {
	src      string
	sentinel rune
}

// pickCRSentinel chooses a Private Use Area rune absent from s.
func pickCRSentinel(s string) rune {
	for r := rune(0xE000); r <= 0xF8FF; r++ {
		if !strings.ContainsRune(s, r) {
			return r
		}
	}
	return 0
}

// bashParseViews returns the shell parser views for s. When s has no carriage
// return, a single zero-copy view is returned.
//
// mvdan.cc/sh/v3/syntax normalizes CRLF (\r\n -> \n), collapses \\\r\n into a
// line continuation, and skips bare \r as whitespace. On Linux, GNU bash does
// NOT treat \\\r\n as a continuation (the backslash escapes \r and \n ends the
// command) and keeps \r as an ordinary byte, while CRLF-stripping shells
// (e.g. bash with igncr / Git Bash) strip \r before \n in here-documents, and
// PTYs with ICRNL map bare \r to \n (a command separator). Returning the
// applicable views keeps every environment covered without letting \\\r\n
// collapse into a fake continuation.
func bashParseViews(s string) []cwParseView {
	if !strings.ContainsRune(s, '\r') {
		return []cwParseView{{src: s}}
	}
	sentinel := pickCRSentinel(s)
	if sentinel == 0 {
		// Unreachable for realistic inputs; fall back to direct parse.
		return []cwParseView{{src: s}}
	}
	sentStr := string(sentinel)
	var views []cwParseView
	add := func(v cwParseView) {
		for _, existing := range views {
			if existing.src == v.src && existing.sentinel == v.sentinel {
				return
			}
		}
		views = append(views, v)
	}

	// View 1: Linux bash faithful — protect every \r so mvdan neither collapses
	// \\\r\n into a continuation nor strips \r inside words/heredocs nor splits
	// on bare \r.
	add(cwParseView{
		src:      strings.ReplaceAll(s, "\r", sentStr),
		sentinel: sentinel,
	})

	// View 2: CRLF-without-continuation (when \r\n is present) — strip \r from
	// \r\n EXCEPT when preceded by an odd number of backslashes (so \\\r\n stays
	// a command boundary, while EOF\r\n terminates <<EOF on CRLF shells).
	hasCRLF := strings.Contains(s, "\r\n")
	if hasCRLF {
		var b strings.Builder
		b.Grow(len(s))
		for i := 0; i < len(s); i++ {
			if s[i] == '\r' && i+1 < len(s) && s[i+1] == '\n' {
				if trailingBackslashes(s, i)%2 == 1 {
					b.WriteRune(sentinel)
				}
				continue
			}
			if s[i] == '\r' {
				b.WriteRune(sentinel)
				continue
			}
			b.WriteByte(s[i])
		}
		add(cwParseView{src: b.String(), sentinel: sentinel})
	}

	// View 3: Bare CR as command separator (PTY ICRNL / terminal tools) — when
	// s contains a \r not followed by \n, treat bare \r as \n.
	hasBareCR := false
	for i := 0; i < len(s); i++ {
		if s[i] == '\r' && (i+1 >= len(s) || s[i+1] != '\n') {
			hasBareCR = true
			break
		}
	}
	if hasBareCR {
		var b strings.Builder
		b.Grow(len(s))
		for i := 0; i < len(s); i++ {
			if s[i] == '\r' {
				if i+1 < len(s) && s[i+1] == '\n' {
					if trailingBackslashes(s, i)%2 == 1 {
						b.WriteRune(sentinel)
					}
					continue
				}
				b.WriteByte('\n')
				continue
			}
			b.WriteByte(s[i])
		}
		add(cwParseView{src: b.String(), sentinel: sentinel})
	}

	return views
}

func trailingBackslashes(s string, pos int) int {
	n := 0
	for i := pos - 1; i >= 0 && s[i] == '\\'; i-- {
		n++
	}
	return n
}

func restoreCR(s string, sentinel rune) string {
	if sentinel == 0 || !strings.ContainsRune(s, sentinel) {
		return s
	}
	return strings.ReplaceAll(s, string(sentinel), "\r")
}

// cwWalker collects targets across the commands of one call.
type cwWalker struct {
	overflow      bool
	definite      []string
	changed       []string
	joins         []cwJoin
	possible      []string
	partial       bool
	opaqueTargets bool
	// cwd is the directory a cd earlier in the same text moved to, when the
	// text names it. Relative targets are added both as written and under it.
	cwd string
	// sentinel is the active parse view's CR placeholder rune (0 if none).
	sentinel rune
	// funcs and aliases track user-defined functions and aliases in the script
	// so invoking one that shadows a read-only utility is not treated as safe.
	funcs       map[string]bool
	aliases     map[string]bool
	aliasBodies map[string]string
	// vars tracks statically visible scalar variable assignments so dynamic
	// references to those variables can still surface candidate targets.
	vars map[string][]string
	// stdin is the text a heredoc or here-string feeds the command being
	// walked, nil when its standard input is a pipe, a file or inherited.
	stdin *cwStdin
	// stdinUnknown reports that the command's standard input was
	// redirected from a file or descriptor whose contents the text does
	// not show.
	stdinUnknown bool
	// pipedDynamic reports that the words piped into the command being
	// walked hold expansions, so the text it reads is not those words.
	pipedDynamic bool
	// homeOverflow reports a HOME assigned more values than the walker
	// keeps, so home-relative targets cannot be resolved.
	homeOverflow bool
	// curPipe is the previous pipeline stage's words piping into the
	// command being walked. A script that command runs (sh -c, eval, an
	// alias or function body) inherits it as its standard input.
	curPipe []cwWordVal
	// funcBodies holds the bodies of functions the text defines, so a call
	// is read with the call's own standard input.
	funcBodies map[string]*syntax.Stmt
	// funcCalls counts function bodies read at their calls, bounded by
	// maxCommandFuncCalls.
	funcCalls int
	// opaqueVars names variables the text assigns an opaque value (see
	// cwWordVal.opaque); "@" stands for the positional parameters. A use of
	// one is opaque wherever it appears.
	opaqueVars map[string]bool
	// ifsSet reports text that assigns IFS: the words an unquoted expansion
	// splits into are then not the ones this reader would split.
	ifsSet bool
}

// taint records name as holding an opaque value.
func (w *cwWalker) taint(name string) {
	if name == "" {
		return
	}
	if w.opaqueVars == nil {
		w.opaqueVars = make(map[string]bool)
	}
	w.opaqueVars[name] = true
}

// withPositionalTaint runs fn with the positional parameters read as opaque
// when tainted is set: a script or function body given opaque arguments.
func (w *cwWalker) withPositionalTaint(tainted bool, fn func()) {
	if !tainted || w.opaqueVars["@"] {
		fn()
		return
	}
	w.taint("@")
	defer delete(w.opaqueVars, "@")
	fn()
}

// cwScope is the shell state a subshell copies and does not hand back: the
// directory, functions and aliases it defines.
type cwScope struct {
	cwd         string
	funcs       map[string]bool
	funcBodies  map[string]*syntax.Stmt
	aliases     map[string]bool
	aliasBodies map[string]string
}

// enterSubshell saves the state a subshell environment (( ), a pipeline
// stage, a command or process substitution, an asynchronous command or a
// coprocess) does not pass back to the shell that started it.
func (w *cwWalker) enterSubshell() cwScope {
	return cwScope{
		cwd:         w.cwd,
		funcs:       maps.Clone(w.funcs),
		funcBodies:  maps.Clone(w.funcBodies),
		aliases:     maps.Clone(w.aliases),
		aliasBodies: maps.Clone(w.aliasBodies),
	}
}

func (w *cwWalker) leaveSubshell(s cwScope) {
	w.cwd = s.cwd
	w.funcs, w.funcBodies = s.funcs, s.funcBodies
	w.aliases, w.aliasBodies = s.aliases, s.aliasBodies
}

// maxCommandFuncCalls bounds the function bodies read at their calls in one
// call's text. A call past the bound runs a body that is not read.
const maxCommandFuncCalls = 64

// unseen records a command that runs a script, or writes files, from a
// source the text does not show: every command-target rule without a
// definite match reports an incomplete check.
func (w *cwWalker) unseen() {
	w.partial = true
	w.opaqueTargets = true
}

// cwStdin is the text a statement feeds a command's standard input.
type cwStdin struct {
	text string
	// dynamic reports text holding expansions (parameters, command
	// substitutions) that stay in their source form, so the words a
	// reader takes from it as data are not the words the shell passes.
	dynamic bool
}

func (w *cwWalker) restore(s string) string {
	return restoreCR(s, w.sentinel)
}

func (w *cwWalker) full() bool {
	if len(w.definite)+len(w.changed)+len(w.joins)+len(w.possible) >= maxCommandWriteTargets {
		w.partial, w.overflow = true, true
		return true
	}
	return false
}

func isWindowsAbs(p string) bool {
	return len(p) >= 2 && p[1] == ':' && ((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z'))
}

func hasNonASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	return false
}

// foldedWordSpellings returns confusable-normalized variants of a single
// already-parsed word (command name or path target). Running folding per word
// after shell parsing catches homoglyph command/path spellings without ever
// synthesizing quote boundaries, command separators, or redirections.
func foldedWordSpellings(word string) []string {
	if !hasNonASCII(word) {
		return nil
	}
	candidates := []string{
		normalize.ForMatching(policyPreNormalize.Replace(word)),
		normalize.ForMatching(word),
		normalize.ForPolicy(policyPreNormalize.Replace(word)),
	}
	var out []string
	for _, c := range candidates {
		if c == "" || c == word || containsString(out, c) {
			continue
		}
		out = append(out, c)
	}
	return out
}

func (w *cwWalker) addSingle(list *[]string, target string, tree bool) {
	if target == "" || w.full() {
		return
	}
	if strings.HasPrefix(target, cwOpaqueDir) {
		// The directory a command moved to through an opaque word,
		// written as a whole.
		if list != &w.possible {
			w.unseen()
		}
		return
	}
	// A trailing separator does not change the file a command writes; the
	// tree spelling below is the only one that keeps it.
	if t := strings.TrimRight(target, "/"); t != "" {
		target = t
	}
	spellings := []string{target}
	if c := path.Clean(target); c != target {
		spellings = append(spellings, c)
	}
	if w.cwd != "" && !path.IsAbs(target) && !strings.HasPrefix(target, "~") && !strings.HasPrefix(target, "$") && !isWindowsAbs(target) {
		if strings.HasPrefix(w.cwd, cwOpaqueDir) {
			// A relative write under a directory the text does not show.
			if list != &w.possible {
				w.unseen()
			}
		} else {
			spellings = append(spellings, path.Join(w.cwd, target))
		}
	}
	spellings = append(spellings, w.varPrefixSpellings(spellings)...)
	for _, sp := range spellings {
		*list = append(*list, sp)
		if tree && sp != "/" {
			*list = append(*list, sp+"/")
		}
	}
}

// varPrefixSpellings returns the spellings of targets that start with a
// variable the text assigned, or one with a known default location:
// ~ and $HOME through each assigned HOME, $XDG_CONFIG_HOME through its
// assigned values and ~/.config, and any other $NAME through its assigned
// values. Past the HOME value cap, a home-relative target names a file the
// text cannot show.
func (w *cwWalker) varPrefixSpellings(targets []string) []string {
	var out []string
	for _, t := range targets {
		if w.homeOverflow && (strings.HasPrefix(t, "~") || strings.HasPrefix(t, "$HOME") || strings.HasPrefix(t, "${HOME")) {
			w.unseen()
		}
		name, rest, ok := leadingVarRef(t)
		if !ok {
			continue
		}
		values := w.vars[name]
		if name == "XDG_CONFIG_HOME" {
			values = append(slices.Clip(values), "~/.config")
		}
		for _, v := range values {
			// The value and the rest join as written: $HOME.claude with
			// HOME=/work/ reads /work/.claude.
			sp := v + rest
			out = append(out, sp)
			if c := path.Clean(sp); c != sp {
				out = append(out, c)
			}
			if name != "HOME" {
				// A default or assigned value may itself be home-relative.
				if hn, hrest, hok := leadingVarRef(sp); hok && hn == "HOME" {
					if w.homeOverflow {
						w.unseen()
					}
					for _, home := range w.vars["HOME"] {
						out = append(out, home+hrest, path.Clean(home+hrest))
					}
				}
			}
		}
	}
	return out
}

// leadingVarRef splits a target that starts with ~ (followed by / or the
// end), $NAME or ${NAME} into the variable name (HOME for ~) and the rest,
// which may continue the name's value directly ($HOME.claude).
func leadingVarRef(t string) (name, rest string, ok bool) {
	switch {
	case strings.HasPrefix(t, "~"):
		name, rest = "HOME", t[1:]
	case strings.HasPrefix(t, "${"):
		end := strings.IndexByte(t, '}')
		if end < 0 {
			return "", "", false
		}
		name, rest = t[2:end], t[end+1:]
	case strings.HasPrefix(t, "$"):
		end := 1
		for end < len(t) && (t[end] == '_' || t[end] >= 'A' && t[end] <= 'Z' || t[end] >= 'a' && t[end] <= 'z' || end > 1 && t[end] >= '0' && t[end] <= '9') {
			end++
		}
		name, rest = t[1:end], t[end:]
	default:
		return "", "", false
	}
	if name == "" || t[0] == '~' && rest != "" && rest[0] != '/' {
		return "", "", false
	}
	return name, rest, true
}

func (w *cwWalker) addTo(list *[]string, target string, tree bool) {
	if target == "" || w.full() {
		return
	}
	w.addSingle(list, target, tree)
	if strings.ContainsRune(target, '\\') {
		if slashed := strings.ReplaceAll(target, "\\", "/"); slashed != target {
			w.addSingle(list, slashed, tree)
		}
	}
	if hasNonASCII(target) {
		for _, folded := range foldedWordSpellings(target) {
			w.addSingle(list, folded, tree)
			if strings.ContainsRune(folded, '\\') {
				if slashed := strings.ReplaceAll(folded, "\\", "/"); slashed != folded {
					w.addSingle(list, slashed, tree)
				}
			}
		}
	}
}

func (w *cwWalker) write(target string)    { w.addTo(&w.definite, target, false) }
func (w *cwWalker) possibly(target string) { w.addTo(&w.possible, target, false) }

// writeTree adds a target the command replaces or removes as a whole, so a
// protected path inside it is also affected: each spelling is added again
// with a trailing separator, which the directory alternatives of a protected
// path pattern match.
func (w *cwWalker) writeTree(target string) { w.addTo(&w.definite, target, true) }

// change adds a target the command removes, moves away or changes the
// metadata of, as a whole tree.
func (w *cwWalker) change(target string) { w.addTo(&w.changed, target, true) }

// cwJoin is a file placed in a destination directory under its source's
// base name. explicit reports that the destination is certainly a directory.
type cwJoin struct {
	target, source string
	explicit       bool
}

// explicitDir reports a destination spelled as a directory: a trailing
// separator, ".", "..", "~", or a trailing "/." or "/..".
func explicitDir(dest string) bool {
	if strings.ContainsRune(dest, '\\') {
		dest = strings.ReplaceAll(dest, "\\", "/")
	}
	switch {
	case strings.HasSuffix(dest, "/"), dest == ".", dest == "..", dest == "~",
		strings.HasSuffix(dest, "/."), strings.HasSuffix(dest, "/.."):
		return true
	}
	return false
}

// join records source placed under its base name in dir. A destination not
// known to be a directory whose name extends the source's name, such as
// .bashrc.bak for .bashrc, is the copy itself, not a directory.
func (w *cwWalker) join(dir, source string, explicit bool) {
	if dir == "" || source == "" || w.full() {
		return
	}
	explicit = explicit || explicitDir(dir)
	normDir := strings.ReplaceAll(dir, "\\", "/")
	normSrc := strings.ReplaceAll(source, "\\", "/")
	base, destBase := path.Base(normSrc), path.Base(normDir)
	if !explicit && destBase != base && strings.HasPrefix(destBase, base) {
		return
	}
	var targets []string
	w.addTo(&targets, path.Join(normDir, base), false)
	for _, t := range targets {
		w.joins = append(w.joins, cwJoin{target: t, source: normSrc, explicit: explicit})
	}
}

// possiblyTree is writeTree for a possible target.
func (w *cwWalker) possiblyTree(target string) { w.addTo(&w.possible, target, true) }

// unreadable adds the path-like words of text that could not be read as
// shell commands as possible targets. The commands in it are not seen, so
// the check is incomplete for every rule they could write under.
func (w *cwWalker) unreadable(text string) {
	w.unseen()
	for _, f := range strings.FieldsFunc(text, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '\'' || r == '"' || r == ';' || r == '|' || r == '&' || r == '<' || r == '>' || r == '(' || r == ')' || r == '`' || r == '=' || r == ','
	}) {
		w.possibly(f)
	}
}

// maxRecordedVarValues bounds the values kept per variable name.
const maxRecordedVarValues = 8

func (w *cwWalker) recordVar(name, val string) {
	if name == "" || val == "" {
		return
	}
	if w.vars == nil {
		w.vars = make(map[string][]string)
	}
	if containsString(w.vars[name], val) {
		return
	}
	if len(w.vars[name]) >= maxRecordedVarValues {
		// A value past the cap is not followed where the variable is used;
		// read it as a possible target instead of dropping it.
		w.partial = true
		if name == "HOME" {
			w.homeOverflow = true
		}
		w.possibly(val)
		w.scriptWords(val)
		return
	}
	w.vars[name] = append(w.vars[name], val)
}

// noteHomeAssignment records HOME=value given as a command prefix, an env
// argument or a sudo-style assignment word: a shell the command starts
// expands ~ and $HOME through it.
func (w *cwWalker) noteHomeAssignment(word string) {
	if name, val, ok := strings.Cut(word, "="); ok && name == "HOME" {
		w.recordVar("HOME", val)
	}
}

// recordDynamicWord reads a word holding an expansion where a command writes
// or runs it. The word is a possible target as written, with each value the
// text assigned it, so a protected value the text shows reports an
// incomplete check. A value only the environment holds is not the text's to
// show, as with the directory a command inherits. A glob, or a brace
// expansion this reader does not expand, stands for files the text does not
// name: those are not seen.
func (w *cwWalker) recordDynamicWord(wv cwWordVal) {
	if !wv.dynamic || wv.procSubst {
		return
	}
	w.partial = true
	if wv.glob {
		w.unseen()
	}
	w.possibly(wv.val)
	for _, pv := range wv.possibleVals {
		w.possibly(pv)
		if strings.ContainsAny(pv, " '\"(),;=") {
			w.scriptWords(pv)
		}
	}
}

// recordDynamicWrite reads a dynamic word a command writes, or one that may
// become a write operand or an option naming one, as recordDynamicWord does.
// An opaque word is a file the text does not show: no spelling of it can
// match a rule, so every rule without a definite match is incomplete.
func (w *cwWalker) recordDynamicWrite(wv cwWordVal) {
	if wv.opaque {
		w.unseen()
	}
	w.recordDynamicWord(wv)
}

// markOpaqueArgs reads the opaque words of a command that writes only
// through an option (sort -o, less -o, find -fprint): an opaque word may be
// that option or its value. Other dynamic words keep their reading.
func (w *cwWalker) markOpaqueArgs(argVals []cwWordVal) {
	for _, a := range argVals {
		if a.opaque {
			w.recordDynamicWrite(a)
		}
	}
}

// markOpaqueOptionWords is markOpaqueArgs for words that may be an option
// (see cwMayBeOption): a command whose operands it only reads.
func (w *cwWalker) markOpaqueOptionWords(argVals []cwWordVal) {
	for _, a := range argVals {
		if a.opaque && cwMayBeOption(a) {
			w.recordDynamicWrite(a)
		}
	}
}

func (w *cwWalker) parseGitWords(s string, depth int) []cwWordVal {
	if depth > maxCommandWriteDepth {
		w.unreadable(s)
		return nil
	}
	p := syntax.NewParser(syntax.Variant(syntax.LangBash))
	f, err := p.Parse(strings.NewReader(s), "")
	if err != nil {
		w.unreadable(s)
		return nil
	}
	var out []cwWordVal
	for _, stmt := range f.Stmts {
		w.walkRedirs(stmt.Redirs, depth)
		if ce, ok := stmt.Cmd.(*syntax.CallExpr); ok {
			for _, a := range ce.Assigns {
				if a.Name != nil && a.Value != nil {
					vals := w.resolveWord(a.Value, depth)
					op := "="
					if a.Append {
						op = "+="
					}
					for _, v := range vals {
						out = append(out, cwWordVal{
							val:          a.Name.Value + op + v.val,
							dynamic:      v.dynamic,
							opaque:       v.opaque,
							split:        v.split,
							possibleVals: v.possibleVals,
						})
					}
				}
			}
			for _, arg := range ce.Args {
				out = append(out, w.resolveWord(arg, depth)...)
			}
		} else if stmt.Cmd != nil {
			w.walkCommand(stmt.Cmd, nil, depth)
		}
	}
	return out
}

func (w *cwWalker) script(s string, depth int) {
	if depth > maxCommandWriteDepth {
		w.unreadable(s)
		return
	}
	views := bashParseViews(s)
	savedCwd := w.cwd
	savedSentinel := w.sentinel
	// The script's commands read the standard input of the command that
	// runs it: the pipe into that command, when there is one.
	pipe := w.curPipe
	defer func() {
		w.sentinel = savedSentinel
	}()
	for i, view := range views {
		if i > 0 {
			w.cwd = savedCwd
		}
		w.sentinel = view.sentinel
		// Walk each statement as soon as it parses, so the commands before a
		// syntax error keep their definite targets: a broken tail must not
		// turn a readable write into an incomplete check.
		var err error
		for st, perr := range syntax.NewParser(syntax.Variant(syntax.LangBash)).StmtsSeq(strings.NewReader(view.src)) {
			if perr != nil {
				err = perr
				break
			}
			w.walkStmt(st, pipe, depth)
		}
		if err != nil {
			// Work around mvdan.cc/sh/v3/syntax failing on unquoted `$\<LF>(`
			// (which bash joins into `$(...)` before command substitution).
			if strings.Contains(view.src, "$\\\n") {
				joined := strings.ReplaceAll(view.src, "$\\\n", "$")
				if f2, err2 := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(joined), ""); err2 == nil {
					w.cwd = savedCwd
					w.walkStmts(f2.Stmts, pipe, depth)
					continue
				}
			}
			// Anything the parser rejects fails closed: its commands are
			// not seen. A lone word cannot run a command that writes.
			if loneWord(s) {
				w.partial = true
				w.possibly(s)
				continue
			}
			w.unreadable(s)
		}
	}
}

// loneWord reports text that every reading takes as one word: no blank,
// line break, quote, expansion, redirection or command separator. bash
// rejects it as a script or runs one command with no operands, and an argv
// element holds it literally, so it names no target but itself.
func loneWord(s string) bool {
	return s != "" && !strings.ContainsAny(s, " \t\n\r\v\f;&|<>$`'\"\\")
}

// walkStmts walks a list of statements that share one standard input:
// pipedFrom is the pipe into them, nil when there is none.
func (w *cwWalker) walkStmts(stmts []*syntax.Stmt, pipedFrom []cwWordVal, depth int) {
	for _, stmt := range stmts {
		w.walkStmt(stmt, pipedFrom, depth)
	}
}

func (w *cwWalker) walkStmt(stmt *syntax.Stmt, pipedFrom []cwWordVal, depth int) {
	if stmt == nil {
		return
	}
	if depth > maxCommandWriteDepth {
		w.unreadable(printSyntaxNode(stmt))
		return
	}
	if stmt.Background || stmt.Coprocess {
		// An asynchronous command runs in a subshell environment.
		scope := w.enterSubshell()
		defer w.leaveSubshell(scope)
	}
	w.walkRedirs(stmt.Redirs, depth)
	if stmt.Cmd == nil {
		return
	}
	savedStdin, savedUnknown := w.stdin, w.stdinUnknown
	if in, ok, keepPipe := w.stdinOf(stmt.Redirs, depth); ok {
		// The statement's own redirection replaces a pipe into it: bash
		// connects the pipeline first, then applies the redirections. A
		// source the text cannot resolve may be the pipe itself, so the
		// pipe is still read along with the unknown input.
		w.stdin, w.stdinUnknown = in, in == nil
		if !keepPipe {
			pipedFrom = nil
		}
	}
	defer func() { w.stdin, w.stdinUnknown = savedStdin, savedUnknown }()
	w.walkCommand(stmt.Cmd, pipedFrom, depth)
}

// stdinOf reports the standard input redirs give a command: the text of a
// heredoc or here-string, or nil for a file or descriptor the text does not
// show. ok is false when redirs leave standard input unchanged. keepPipe
// reports a file or descriptor that may be the standard input the command
// already has (a word the text cannot resolve), so a pipe into the command
// may still be what it reads.
func (w *cwWalker) stdinOf(redirs []*syntax.Redirect, depth int) (in *cwStdin, ok, keepPipe bool) {
	for _, r := range redirs {
		if r.N != nil && r.N.Value != "0" {
			continue
		}
		switch r.Op {
		case syntax.Hdoc, syntax.DashHdoc, syntax.WordHdoc:
		default:
			if r.N == nil && r.Op != syntax.RdrIn && r.Op != syntax.RdrInOut && r.Op != syntax.DplIn {
				// Output redirections without a descriptor leave
				// standard input alone.
				continue
			}
			// <file, <>file, <&N, and 0>file, 0>&N and the like.
			switch source, static := redirWordStatic(r.Word); {
			case !static:
				in, ok, keepPipe = nil, true, true
			case stdinSelfName(source, r.Op):
				// The command's own standard input: no change.
			case stdinEmptyName(source, r.Op):
				// A closed descriptor or the null device: no input.
				in, ok, keepPipe = &cwStdin{}, true, false
			default:
				in, ok, keepPipe = nil, true, false
			}
			continue
		}
		keepPipe = false
		switch r.Op {
		case syntax.Hdoc, syntax.DashHdoc:
			in, ok = nil, true
			if r.Hdoc != nil {
				text, dyn := w.heredocText(r.Hdoc, heredocDelimQuoted(r.Word), depth)
				in = &cwStdin{text: text, dynamic: dyn}
			}
		case syntax.WordHdoc:
			in, ok = nil, true
			if r.Word != nil {
				text, dyn := w.heredocText(r.Word, false, depth)
				in = &cwStdin{text: text + "\n", dynamic: dyn}
			}
		}
	}
	return in, ok, keepPipe
}

// redirWordStatic returns the text of a redirection word made only of
// literal and quoted text.
func redirWordStatic(word *syntax.Word) (string, bool) {
	if word == nil {
		return "", false
	}
	var b strings.Builder
	for _, part := range word.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			if strings.ContainsAny(p.Value, "\\*?[") {
				return "", false
			}
			b.WriteString(p.Value)
		case *syntax.SglQuoted:
			if p.Dollar {
				return "", false
			}
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			for _, dp := range p.Parts {
				lit, isLit := dp.(*syntax.Lit)
				if !isLit || strings.Contains(lit.Value, "\\") {
					return "", false
				}
				b.WriteString(lit.Value)
			}
		default:
			return "", false
		}
	}
	return b.String(), true
}

// stdinSelfName reports a redirection source that is the command's current
// standard input: descriptor 0, or a file name for it.
func stdinSelfName(source string, op syntax.RedirOperator) bool {
	if op == syntax.DplIn || op == syntax.DplOut {
		return source == "0"
	}
	switch path.Clean(source) {
	case "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0":
		return true
	}
	return false
}

// stdinEmptyName reports a redirection source that gives the command no
// input: a closed descriptor (<&-) or the null device.
func stdinEmptyName(source string, op syntax.RedirOperator) bool {
	if op == syntax.DplIn || op == syntax.DplOut {
		return source == "-"
	}
	return path.Clean(source) == "/dev/null"
}

// heredocDelimQuoted reports a heredoc delimiter with any quoting, which
// keeps the body literal.
func heredocDelimQuoted(delim *syntax.Word) bool {
	if delim == nil {
		return false
	}
	for _, part := range delim.Parts {
		lit, isLit := part.(*syntax.Lit)
		if !isLit || strings.Contains(lit.Value, "\\") {
			return true
		}
	}
	return false
}

// heredocText is the text a heredoc body or here-string word hands a
// command's standard input. A command substitution that only prints literal
// text (echo, printf) is replaced by that text, as the shell expands it, and
// $HOME stays as written: a shell reading the text expands it to the same
// value. Other expansions stay in their source form, so a shell reading the
// text as a script sees them as the dynamic words they are.
//
// dynamic reports a part kept in source form: an expansion the shell
// performs before the command reads the text, whose result the text does not
// show.
func (w *cwWalker) heredocText(word *syntax.Word, literal bool, depth int) (text string, dynamic bool) {
	var b strings.Builder
	expansion := func(part syntax.WordPart) {
		switch p := part.(type) {
		case *syntax.CmdSubst:
			if lit, ok := w.resolveSimpleCmdSubst(p, depth); ok {
				b.WriteString(lit)
				return
			}
		case *syntax.ParamExp:
			if isSimpleParam(p, "HOME") {
				b.WriteString(printSyntaxNode(p))
				return
			}
		}
		b.WriteString(printSyntaxNode(part))
		dynamic = true
	}
	for _, part := range word.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			if literal {
				b.WriteString(p.Value)
			} else {
				b.WriteString(unescapeHeredocLit(p.Value))
			}
		case *syntax.SglQuoted:
			if p.Dollar {
				b.WriteString(decodeANSIC(p.Value))
			} else {
				b.WriteString(p.Value)
			}
		case *syntax.DblQuoted:
			for _, dp := range p.Parts {
				if lit, isLit := dp.(*syntax.Lit); isLit {
					b.WriteString(unescapeDoubleQuotedLit(lit.Value))
				} else {
					expansion(dp)
				}
			}
		default:
			expansion(part)
		}
	}
	return w.restore(b.String()), dynamic
}

// unescapeHeredocLit applies the backslash removal bash performs in an
// unquoted heredoc body: before $, `, \ and newline only.
func unescapeHeredocLit(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			switch s[i+1] {
			case '$', '`', '\\':
				b.WriteByte(s[i+1])
				i++
				continue
			case '\n':
				i++
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func (w *cwWalker) walkRedirs(redirs []*syntax.Redirect, depth int) {
	for _, r := range redirs {
		switch r.Op {
		case syntax.Hdoc, syntax.DashHdoc:
			// Delimiter word is not a file target; walk the body for
			// substitutions (mvdan keeps quoted heredoc bodies as Lit).
			if r.Hdoc != nil {
				w.walkWordSubsts(r.Hdoc, depth)
			}
		case syntax.WordHdoc:
			// Here-string data is not a file target; walk for substitutions.
			if r.Word != nil {
				w.walkWordSubsts(r.Word, depth)
			}
		case syntax.RdrOut, syntax.AppOut, syntax.RdrClob, syntax.AppClob,
			syntax.RdrAll, syntax.RdrAllClob, syntax.AppAll, syntax.AppAllClob,
			syntax.RdrInOut:
			if r.Word == nil {
				continue
			}
			for _, target := range w.resolveWord(r.Word, depth) {
				if target.procSubst {
					// Redirecting into >(...) feeds the process substitution
					// pipe, whose inner commands were already walked.
					continue
				}
				if target.dynamic {
					w.recordDynamicWrite(target)
					continue
				}
				w.write(target.val)
			}
		case syntax.DplOut:
			if r.Word == nil {
				continue
			}
			for _, target := range w.resolveWord(r.Word, depth) {
				if target.procSubst {
					continue
				}
				if target.dynamic {
					w.recordDynamicWrite(target)
					continue
				}
				// >&n duplicates a descriptor; >&word writes a file in bash.
				if !isAllDigits(target.val) && target.val != "-" {
					w.write(target.val)
				}
			}
		default:
			// Input redirections (<, <&): walk for nested substitutions only.
			if r.Word != nil {
				w.walkWordSubsts(r.Word, depth)
			}
		}
	}
}

func (w *cwWalker) walkCommand(cmd syntax.Command, pipedFrom []cwWordVal, depth int) {
	switch c := cmd.(type) {
	case *syntax.CallExpr:
		w.walkCallExpr(c, pipedFrom, depth)
	case *syntax.BinaryCmd:
		w.walkBinaryCmd(c, pipedFrom, depth)
	// A compound command's body shares the command's standard input, so a
	// pipe into the compound command reaches every command in its body.
	case *syntax.Block:
		w.walkStmts(c.Stmts, pipedFrom, depth)
	case *syntax.Subshell:
		scope := w.enterSubshell()
		w.walkStmts(c.Stmts, pipedFrom, depth)
		w.leaveSubshell(scope)
	case *syntax.IfClause:
		w.walkIfClause(c, pipedFrom, depth)
	case *syntax.WhileClause:
		w.walkStmts(c.Cond, pipedFrom, depth)
		saved := w.cwd
		w.walkStmts(c.Do, pipedFrom, depth)
		w.cwd = saved
	case *syntax.ForClause:
		w.walkForClause(c, pipedFrom, depth)
	case *syntax.CaseClause:
		w.walkCaseClause(c, pipedFrom, depth)
	case *syntax.FuncDecl:
		w.walkFuncDecl(c, depth)
	case *syntax.ArithmCmd:
		w.walkArithm(c.X, depth)
	case *syntax.TestClause:
		w.walkTestExpr(c.X, depth)
	case *syntax.DeclClause:
		w.walkDeclClause(c, depth)
	case *syntax.LetClause:
		for _, expr := range c.Exprs {
			w.walkArithm(expr, depth)
		}
	case *syntax.TimeClause:
		w.walkTimeClause(c, pipedFrom, depth)
	case *syntax.CoprocClause:
		if c.Name != nil {
			w.walkWordSubsts(c.Name, depth)
		}
		if c.Stmt != nil {
			scope := w.enterSubshell()
			w.walkStmt(c.Stmt, nil, depth)
			w.leaveSubshell(scope)
		}
	default:
		// A command form this reader does not walk.
		w.unreadable(printSyntaxNode(cmd))
	}
}

func (w *cwWalker) walkCallExpr(ce *syntax.CallExpr, pipedFrom []cwWordVal, depth int) {
	isCommand := len(ce.Args) > 0
	for _, a := range ce.Assigns {
		w.walkAssign(a, isCommand, depth)
	}
	if !isCommand {
		return
	}
	var words []cwWordVal
	for _, arg := range ce.Args {
		words = append(words, w.resolveWord(arg, depth)...)
	}
	if len(words) == 0 {
		return
	}
	w.commandWordsWithPipe(words, pipedFrom, depth)
}

func (w *cwWalker) walkAssign(a *syntax.Assign, perCommand bool, depth int) {
	if a == nil {
		return
	}
	if a.Index != nil {
		w.walkArithm(a.Index, depth)
	}
	var vals []cwWordVal
	if a.Value != nil {
		vals = w.resolveWord(a.Value, depth)
	}
	if a.Array != nil {
		for _, elem := range a.Array.Elems {
			if elem.Index != nil {
				w.walkArithm(elem.Index, depth)
			}
			if elem.Value != nil {
				vals = append(vals, w.resolveWord(elem.Value, depth)...)
			}
		}
	}
	name := ""
	if a.Name != nil {
		name = a.Name.Value
	}
	if name == "IFS" {
		w.ifsSet = true
	}
	hookEnv := name == "PROMPT_COMMAND" || name == "BASH_ENV" || name == "ENV"
	if hookEnv {
		// A shell runs this command, or sources this file, at a time the
		// text does not show.
		w.unseen()
	}
	for _, v := range vals {
		if perCommand || hookEnv {
			// A variable set for one command can carry options or files
			// the command reads from its environment (LESS=-o.envrc,
			// RIPGREP_CONFIG_PATH, GIT_CONFIG_GLOBAL), so the paths in
			// its value are possible targets.
			w.possibly(v.val)
			w.scriptWords(v.val)
			if v.dynamic {
				w.recordDynamicWord(v)
			}
		}
		if !perCommand && name != "" && !v.dynamic && v.val != "" {
			w.recordVar(name, v.val)
		}
		if v.opaque {
			// The variable holds text the text does not show, here and,
			// set for one command, in the shells that command starts.
			w.taint(name)
		}
		if name == "HOME" && (perCommand || v.dynamic) {
			// A HOME set for one command reaches the shells it starts, and
			// one set at run time keeps its written form; home-relative
			// targets read through both.
			w.recordVar(name, v.val)
			for _, pv := range v.possibleVals {
				w.recordVar(name, pv)
			}
		}
	}
}

func (w *cwWalker) walkBinaryCmd(bc *syntax.BinaryCmd, pipedFrom []cwWordVal, depth int) {
	switch bc.Op {
	case syntax.Pipe, syntax.PipeAll:
		// Pipeline stages run in subshells: cd, functions and aliases
		// inside a stage do not leak.
		scope := w.enterSubshell()
		var stageWords []cwWordVal
		if bc.X != nil {
			if ce, ok := bc.X.Cmd.(*syntax.CallExpr); ok && len(ce.Args) > 0 {
				w.walkRedirs(bc.X.Redirs, depth)
				for _, a := range ce.Assigns {
					w.walkAssign(a, true, depth)
				}
				for _, arg := range ce.Args {
					stageWords = append(stageWords, w.resolveWord(arg, depth)...)
				}
				savedStdin, savedUnknown := w.stdin, w.stdinUnknown
				stagePiped := pipedFrom
				if in, ok, keepPipe := w.stdinOf(bc.X.Redirs, depth); ok {
					w.stdin, w.stdinUnknown = in, in == nil
					if !keepPipe {
						stagePiped = nil
					}
				}
				w.commandWordsWithPipe(stageWords, stagePiped, depth)
				if w.stdin != nil && catPassesStdin(stageWords) {
					// cat with a heredoc or here-string passes its text on
					// unchanged.
					stageWords = []cwWordVal{{val: cwRawTextStage}, {val: w.stdin.text, dynamic: w.stdin.dynamic}}
				}
				w.stdin, w.stdinUnknown = savedStdin, savedUnknown
			} else {
				w.walkStmt(bc.X, pipedFrom, depth)
				stageWords = w.stageOutput(bc.X)
			}
		}
		w.leaveSubshell(scope)
		scope = w.enterSubshell()
		// The next stage reads the pipe, not the statement's standard input.
		savedStdin, savedUnknown := w.stdin, w.stdinUnknown
		w.stdin, w.stdinUnknown = nil, false
		w.walkStmt(bc.Y, stageWords, depth)
		w.stdin, w.stdinUnknown = savedStdin, savedUnknown
		w.leaveSubshell(scope)
	case syntax.OrStmt:
		saved := w.cwd
		w.walkStmt(bc.X, pipedFrom, depth)
		// The right-hand side of || runs only if the left failed.
		w.cwd = saved
		w.walkStmt(bc.Y, pipedFrom, depth)
		w.cwd = saved
	default:
		// Both sides of && share the standard input the list has.
		w.walkStmt(bc.X, pipedFrom, depth)
		w.walkStmt(bc.Y, pipedFrom, depth)
	}
}

// stageOutput is what a pipeline stage that is not a simple command writes
// to the pipe: the words of the one simple command a group or subshell
// holds, read like a simple stage's words. Any other output is not shown by
// the text: nil, so a command that reads the pipe as a script or as
// operands reports what it reads as unseen.
func (w *cwWalker) stageOutput(stmt *syntax.Stmt) []cwWordVal {
	for stmt != nil && len(stmt.Redirs) == 0 {
		var inner []*syntax.Stmt
		switch c := stmt.Cmd.(type) {
		case *syntax.Block:
			inner = c.Stmts
		case *syntax.Subshell:
			inner = c.Stmts
		case *syntax.CallExpr:
			if len(c.Assigns) > 0 || len(c.Args) == 0 {
				break
			}
			var words []cwWordVal
			for _, arg := range c.Args {
				words = append(words, w.resolveWordQuiet(arg)...)
			}
			if len(words) > 0 {
				return words
			}
		}
		if len(inner) != 1 {
			break
		}
		stmt = inner[0]
	}
	return nil
}

// resolveWordQuiet resolves a word whose substitutions were already walked,
// without recording their targets a second time.
func (w *cwWalker) resolveWordQuiet(word *syntax.Word) []cwWordVal {
	probe := &cwWalker{sentinel: w.sentinel, vars: w.vars, funcs: w.funcs, aliases: w.aliases, opaqueVars: w.opaqueVars, ifsSet: w.ifsSet}
	return probe.resolveWord(word, maxCommandWriteDepth)
}

func (w *cwWalker) walkIfClause(ic *syntax.IfClause, pipedFrom []cwWordVal, depth int) {
	for cur := ic; cur != nil; cur = cur.Else {
		w.walkStmts(cur.Cond, pipedFrom, depth)
		saved := w.cwd
		w.walkStmts(cur.Then, pipedFrom, depth)
		w.cwd = saved
	}
}

func (w *cwWalker) walkForClause(fc *syntax.ForClause, pipedFrom []cwWordVal, depth int) {
	switch loop := fc.Loop.(type) {
	case *syntax.WordIter:
		varName := ""
		if loop.Name != nil {
			varName = loop.Name.Value
		}
		for _, item := range loop.Items {
			for _, v := range w.resolveWord(item, depth) {
				if varName != "" && !v.dynamic && v.val != "" {
					w.recordVar(varName, v.val)
				}
				if v.opaque {
					w.taint(varName)
				}
			}
		}
		if loop.Items == nil && !loop.InPos.IsValid() && w.opaqueVars["@"] {
			// for name; do ... reads the positional parameters.
			w.taint(varName)
		}
	case *syntax.CStyleLoop:
		w.walkArithm(loop.Init, depth)
		w.walkArithm(loop.Cond, depth)
		w.walkArithm(loop.Post, depth)
	}
	saved := w.cwd
	w.walkStmts(fc.Do, pipedFrom, depth)
	w.cwd = saved
}

func (w *cwWalker) walkCaseClause(cc *syntax.CaseClause, pipedFrom []cwWordVal, depth int) {
	if cc.Word != nil {
		w.walkWordSubsts(cc.Word, depth)
	}
	for _, item := range cc.Items {
		for _, pat := range item.Patterns {
			w.walkWordSubsts(pat, depth)
		}
		saved := w.cwd
		w.walkStmts(item.Stmts, pipedFrom, depth)
		w.cwd = saved
	}
}

func (w *cwWalker) walkFuncDecl(fd *syntax.FuncDecl, depth int) {
	if st, ok := funcDeclAsList(fd); ok {
		w.walkStmt(st, nil, depth)
		return
	}
	if w.funcs == nil {
		w.funcs = make(map[string]bool)
	}
	if fd.Name != nil {
		w.funcs[fd.Name.Value] = true
		w.funcs[cwCommandName(fd.Name.Value)] = true
		if w.funcBodies == nil {
			w.funcBodies = make(map[string]*syntax.Stmt)
		}
		w.funcBodies[fd.Name.Value] = fd.Body
		w.funcBodies[cwCommandName(fd.Name.Value)] = fd.Body
	}
	if fd.Body != nil {
		saved := w.cwd
		w.walkStmt(fd.Body, nil, depth)
		w.cwd = saved
	}
}

// funcDeclAsList rewrites a definition the parser read with a pipeline or
// list as its body. bash ends a function definition at its compound command,
// so `f() { ...; } | g` is a pipeline whose first stage defines f in a
// subshell, and `f() { ...; } && g` defines f and then runs g. The rewritten
// statement is that list with the definition as its first command.
func funcDeclAsList(fd *syntax.FuncDecl) (*syntax.Stmt, bool) {
	if fd.Body == nil {
		return nil, false
	}
	if _, ok := fd.Body.Cmd.(*syntax.BinaryCmd); !ok {
		return nil, false
	}
	var rebuild func(s *syntax.Stmt) *syntax.Stmt
	rebuild = func(s *syntax.Stmt) *syntax.Stmt {
		if bc, ok := s.Cmd.(*syntax.BinaryCmd); ok {
			list := *bc
			list.X = rebuild(bc.X)
			st := *s
			st.Cmd = &list
			return &st
		}
		def := *fd
		def.Body = s
		return &syntax.Stmt{Cmd: &def}
	}
	return rebuild(fd.Body), true
}

func (w *cwWalker) walkDeclClause(dc *syntax.DeclClause, depth int) {
	for _, a := range dc.Assigns {
		w.walkAssign(a, true, depth)
	}
	for _, a := range dc.Args {
		w.walkAssign(a, false, depth)
	}
}

func (w *cwWalker) walkTimeClause(tc *syntax.TimeClause, pipedFrom []cwWordVal, depth int) {
	if tc.Stmt == nil {
		return
	}
	// Bash treats `time` as a reserved word, so `time -o .envrc true` parses
	// as TimeClause{Stmt: CallExpr{"-o", ".envrc", "true"}}. Handle external
	// time options (-o/--output, -f/--format) before falling through to the
	// timed statement.
	if ce, ok := tc.Stmt.Cmd.(*syntax.CallExpr); ok && len(ce.Args) > 0 && len(ce.Assigns) == 0 {
		first := ce.Args[0].Lit()
		if strings.HasPrefix(first, "-") {
			w.walkRedirs(tc.Stmt.Redirs, depth)
			words := []cwWordVal{{val: "time"}}
			for _, arg := range ce.Args {
				words = append(words, w.resolveWord(arg, depth)...)
			}
			w.commandWordsWithPipe(words, pipedFrom, depth)
			return
		}
	}
	w.walkStmt(tc.Stmt, pipedFrom, depth)
}

func (w *cwWalker) walkArithm(expr syntax.ArithmExpr, depth int) {
	if expr == nil {
		return
	}
	switch e := expr.(type) {
	case *syntax.BinaryArithm:
		w.walkArithm(e.X, depth)
		w.walkArithm(e.Y, depth)
	case *syntax.UnaryArithm:
		w.walkArithm(e.X, depth)
	case *syntax.ParenArithm:
		w.walkArithm(e.X, depth)
	case *syntax.Word:
		w.walkWordSubsts(e, depth)
	}
}

func (w *cwWalker) walkTestExpr(expr syntax.TestExpr, depth int) {
	if expr == nil {
		return
	}
	switch e := expr.(type) {
	case *syntax.BinaryTest:
		w.walkTestExpr(e.X, depth)
		w.walkTestExpr(e.Y, depth)
	case *syntax.UnaryTest:
		w.walkTestExpr(e.X, depth)
	case *syntax.ParenTest:
		w.walkTestExpr(e.X, depth)
	case *syntax.Word:
		w.walkWordSubsts(e, depth)
	}
}

// walkWordSubsts walks nested command/process substitutions and parameter or
// arithmetic expansions inside word in the current w.cwd without resolving
// word into command arguments.
func (w *cwWalker) walkWordSubsts(word *syntax.Word, depth int) {
	if word == nil {
		return
	}
	if reword := w.reparseSplitDollarParts(word.Parts, true); reword != nil {
		for _, part := range reword.Parts {
			w.walkWordPartSubsts(part, depth)
		}
		return
	}
	for _, part := range word.Parts {
		w.walkWordPartSubsts(part, depth)
	}
}

// hasSplitDollarContinuation reports when mvdan split a `$` and the following
// token across a `\<LF>` continuation into adjacent Lit nodes (a divergence
// from bash, which strips `\<LF>` before recognizing `$(...)`, `${...}`, `$@`).
func hasSplitDollarContinuation(parts []syntax.WordPart) bool {
	for i := 0; i+1 < len(parts); i++ {
		l1, ok1 := parts[i].(*syntax.Lit)
		l2, ok2 := parts[i+1].(*syntax.Lit)
		if !ok1 || !ok2 {
			continue
		}
		if l1.End().Line() < l2.Pos().Line() && endsWithUnescapedDollar(l1.Value) {
			return true
		}
	}
	return false
}

func endsWithUnescapedDollar(s string) bool {
	if !strings.HasSuffix(s, "$") {
		return false
	}
	return trailingBackslashes(s, len(s)-1)%2 == 0
}

// reparseSplitDollarParts rejoins parts where mvdan split `$\<LF>` and
// reparses them as a double-quoted word (or heredoc document) so bash's
// `$(...)`, `${...}`, and `$@` expansions are recovered cleanly.
func (w *cwWalker) reparseSplitDollarParts(parts []syntax.WordPart, asDocument bool) *syntax.Word {
	if !hasSplitDollarContinuation(parts) {
		return nil
	}
	var b strings.Builder
	for _, part := range parts {
		switch p := part.(type) {
		case *syntax.Lit:
			b.WriteString(p.Value)
		default:
			b.WriteString(printSyntaxNode(part))
		}
	}
	p := syntax.NewParser(syntax.Variant(syntax.LangBash))
	if asDocument {
		word, err := p.Document(strings.NewReader(b.String()))
		if err != nil {
			return nil
		}
		return word
	}
	f, err := p.Parse(strings.NewReader(`"`+b.String()+`"`), "")
	if err != nil || len(f.Stmts) != 1 {
		return nil
	}
	ce, ok := f.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok || len(ce.Args) != 1 {
		return nil
	}
	return ce.Args[0]
}

func (w *cwWalker) walkWordPartSubsts(part syntax.WordPart, depth int) {
	switch p := part.(type) {
	case *syntax.DblQuoted:
		for _, inner := range p.Parts {
			w.walkWordPartSubsts(inner, depth)
		}
	case *syntax.CmdSubst:
		w.walkCmdSubst(p, depth)
	case *syntax.ProcSubst:
		w.walkProcSubst(p, depth)
	case *syntax.ParamExp:
		w.walkParamExpNested(p, depth)
	case *syntax.ArithmExp:
		w.walkArithm(p.X, depth)
	case *syntax.BraceExp:
		for _, elem := range p.Elems {
			w.walkWordSubsts(elem, depth)
		}
	}
}

func (w *cwWalker) walkCmdSubst(cs *syntax.CmdSubst, depth int) {
	if depth >= maxCommandWriteDepth {
		w.unreadable(printSyntaxNode(cs))
		return
	}
	scope := w.enterSubshell()
	w.walkStmts(cs.Stmts, nil, depth+1)
	w.leaveSubshell(scope)
}

func (w *cwWalker) walkProcSubst(ps *syntax.ProcSubst, depth int) {
	if depth >= maxCommandWriteDepth {
		w.unreadable(printSyntaxNode(ps))
		return
	}
	scope := w.enterSubshell()
	w.walkStmts(ps.Stmts, nil, depth+1)
	w.leaveSubshell(scope)
}

func (w *cwWalker) walkParamExpNested(pe *syntax.ParamExp, depth int) {
	if pe == nil {
		return
	}
	if pe.Index != nil {
		w.walkArithm(pe.Index, depth)
	}
	if pe.Slice != nil {
		w.walkArithm(pe.Slice.Offset, depth)
		w.walkArithm(pe.Slice.Length, depth)
	}
	if pe.Repl != nil {
		w.walkWordSubsts(pe.Repl.Orig, depth)
		w.walkWordSubsts(pe.Repl.With, depth)
	}
	if pe.Exp != nil {
		w.walkWordSubsts(pe.Exp.Word, depth)
	}
}

func printSyntaxNode(n syntax.Node) string {
	var b strings.Builder
	_ = syntax.NewPrinter().Print(&b, n)
	return b.String()
}

// settlePending reads words whose letter sequence left a \ or ` before a
// part this reader has already unquoted, or before an expansion. Bash scans
// the expanded text again, so the \ can expose a quote or expansion the
// text quoted, and the ` opens a command substitution: commands may run
// that the text does not show, wherever the word is used, and the word
// stands for files the text does not name.
func (w *cwWalker) settlePending(words []cwWordVal) {
	for i := range words {
		if words[i].escNext || words[i].tickNext {
			w.unseen()
			words[i].dynamic, words[i].glob = true, true
			words[i].escNext, words[i].tickNext = false, false
		}
	}
}

// braceEscapeExact reports literal text a letter sequence's \ can quote
// without exposing anything: its first character is plain, or the text's
// own \ quotes a character that is not $, `, a quote, \ or a line break,
// so the pair only keeps that \ in the word.
func braceEscapeExact(raw string) bool {
	if !strings.HasPrefix(raw, `\`) {
		return true
	}
	return len(raw) >= 2 && !strings.ContainsRune("$`'\"\\\n", rune(raw[1]))
}

// resolveWord walks all nested substitutions in word at the current w.cwd and
// resolves word into one or more shell words (splitting on unquoted $IFS and
// expanding bounded unquoted brace expressions).
func (w *cwWalker) resolveWord(word *syntax.Word, depth int) []cwWordVal {
	return w.resolveWordIn(word, depth, true)
}

// resolveWordIn resolves word. whole reports a complete shell word; a brace
// alternative is not, so a \ or ` a letter sequence leaves at its end is
// resolved by what follows in the enclosing word, which this call does not
// see: the word is then marked as one the text does not show.
func (w *cwWalker) resolveWordIn(word *syntax.Word, depth int, whole bool) []cwWordVal {
	if word == nil {
		return nil
	}
	// Expand unquoted brace expressions into BraceExp AST nodes (mutates our
	// owned AST node; quoted strings are left untouched by SplitBraces).
	syntax.SplitBraces(word)

	// We accumulate a list of output words; an unquoted $IFS starts a new
	// group of words.
	var groups [][]cwWordVal
	cur := []cwWordVal{{}}
	hasCur := false

	appendLiteral := func(text string, dyn bool, extra []string) {
		hasCur = true
		for i := range cur {
			cur[i].val += text
			if dyn {
				cur[i].dynamic = true
			}
			if len(extra) > 0 {
				cur[i].possibleVals = append(cur[i].possibleVals, extra...)
			}
		}
	}

	flushGroup := func() {
		if hasCur {
			if !whole {
				// The end of a brace alternative is not the end of the
				// word: what follows it is not seen here.
				w.settlePending(cur)
			}
			for i := range cur {
				// At the end of the word bash removes a lone \ and keeps a
				// lone ` as text.
				cur[i].escNext, cur[i].tickNext = false, false
			}
			groups = append(groups, cur)
			cur = []cwWordVal{{}}
			hasCur = false
		}
	}

	// markOpaque marks the current words as holding opaque text outside
	// quotes.
	markOpaque := func() {
		for i := range cur {
			cur[i].dynamic, cur[i].opaque, cur[i].split = true, true, true
		}
	}

	// appendExpanded appends the result of an unquoted expansion whose text
	// is known: bash splits it on blanks (IFS unset or default) and expands
	// each field as a pattern.
	appendExpanded := func(text string) {
		if text != "" && isIFSBlank(text[0]) {
			flushGroup()
		}
		fields := strings.FieldsFunc(text, func(r rune) bool { return r == ' ' || r == '\t' || r == '\n' })
		for k, f := range fields {
			if k > 0 {
				flushGroup()
			}
			appendLiteral(f, false, nil)
			if strings.ContainsAny(f, "*?[") {
				for i := range cur {
					cur[i].dynamic, cur[i].glob = true, true
				}
			}
		}
		if len(fields) > 0 && isIFSBlank(text[len(text)-1]) {
			flushGroup()
		}
	}

	for _, part := range word.Parts {
		if _, isLit := part.(*syntax.Lit); !isLit {
			w.settlePending(cur)
		}
		switch p := part.(type) {
		case *syntax.Lit:
			hasCur = true
			plain, plainGlob := unescapeUnquotedLit(p.Value)
			for i := range cur {
				val, isGlob := plain, plainGlob
				switch {
				case cur[i].escNext && braceEscapeExact(p.Value):
					// The sequence's \ quotes the first character of this
					// text, as bash's quote removal reads them together; the
					// rest of the text keeps its own escapes.
					val, isGlob = unescapeUnquotedLit(`\` + p.Value)
					cur[i].escNext = false
				case cur[i].escNext || cur[i].tickNext:
					// A \ that escapes this text's own \, exposing the
					// character that one quoted, or a ` that opens a command
					// substitution in this text.
					w.settlePending(cur[i : i+1])
				}
				cur[i].val += w.restore(val)
				if isGlob {
					cur[i].dynamic, cur[i].glob = true, true
				}
			}
		case *syntax.SglQuoted:
			val := p.Value
			if p.Dollar {
				val = decodeANSIC(val)
			}
			val = w.restore(val)
			appendLiteral(val, false, nil)
		case *syntax.DblQuoted:
			hasCur = true
			w.resolveDblQuoted(p, &cur, depth)
		case *syntax.ParamExp:
			w.walkParamExpNested(p, depth)
			if isSimpleParam(p, "IFS") {
				// Unquoted $IFS / ${IFS} acts as a word separator.
				flushGroup()
				continue
			}
			text, dyn, extra, opaque := w.evalParamExp(p)
			appendLiteral(text, dyn, extra)
			if opaque {
				markOpaque()
			}
		case *syntax.CmdSubst:
			if lit, ok := w.resolveSimpleCmdSubst(p, depth); ok && !w.ifsSet {
				appendExpanded(lit)
			} else {
				w.walkCmdSubst(p, depth)
				appendLiteral(w.restore(printSyntaxNode(p)), true, nil)
				markOpaque()
			}
		case *syntax.ProcSubst:
			w.walkProcSubst(p, depth)
			hasCur = true
			for i := range cur {
				cur[i].val += w.restore(printSyntaxNode(p))
				cur[i].dynamic = true
				if len(word.Parts) == 1 {
					// The word is the pipe itself; its commands were read.
					cur[i].procSubst = true
				} else {
					// A pipe's /dev/fd name joined to other text names a
					// path the text does not show.
					cur[i].opaque = true
				}
			}
		case *syntax.ArithmExp:
			w.walkArithm(p.X, depth)
			appendLiteral(w.restore(printSyntaxNode(p)), true, nil)
			markOpaque()
		case *syntax.ExtGlob:
			appendLiteral(w.restore(printSyntaxNode(p)), true, nil)
			for i := range cur {
				cur[i].glob = true
			}
		case *syntax.BraceExp:
			hasCur = true
			cur = w.expandBracePart(cur, p, depth)
		default:
			appendLiteral(w.restore(printSyntaxNode(p)), true, nil)
			markOpaque()
		}
	}
	flushGroup()

	var out []cwWordVal
	for _, g := range groups {
		out = append(out, g...)
	}
	// A word consisting solely of "$@" or "$*" with no surrounding literal text
	// expands to unknown positional arguments; mark it dynamic so it fails closed
	// if passed as a target or command.
	if len(out) == 1 && out[0].val == "" && wordHasOnlyPositionalParam(word) {
		out[0].dynamic = true
	}
	return out
}

func wordHasOnlyPositionalParam(word *syntax.Word) bool {
	if len(word.Parts) != 1 {
		return false
	}
	switch p := word.Parts[0].(type) {
	case *syntax.ParamExp:
		return isSimpleParam(p, "@") || isSimpleParam(p, "*")
	case *syntax.DblQuoted:
		if len(p.Parts) == 1 {
			if pe, ok := p.Parts[0].(*syntax.ParamExp); ok {
				return isSimpleParam(pe, "@") || isSimpleParam(pe, "*")
			}
		}
	}
	return false
}

func (w *cwWalker) resolveDblQuoted(dq *syntax.DblQuoted, cur *[]cwWordVal, depth int) {
	parts := dq.Parts
	if reword := w.reparseSplitDollarParts(parts, false); reword != nil && len(reword.Parts) == 1 {
		if rdq, ok := reword.Parts[0].(*syntax.DblQuoted); ok {
			parts = rdq.Parts
		}
	}
	appendTo := func(text string, dyn bool, extra []string) {
		for i := range *cur {
			(*cur)[i].val += text
			if dyn {
				(*cur)[i].dynamic = true
			}
			if len(extra) > 0 {
				(*cur)[i].possibleVals = append((*cur)[i].possibleVals, extra...)
			}
		}
	}
	// markOpaque marks the words as holding opaque text inside quotes: one
	// word, not split.
	markOpaque := func() {
		for i := range *cur {
			(*cur)[i].dynamic, (*cur)[i].opaque = true, true
		}
	}
	for _, part := range parts {
		switch p := part.(type) {
		case *syntax.Lit:
			appendTo(w.restore(unescapeDoubleQuotedLit(p.Value)), false, nil)
		case *syntax.ParamExp:
			w.walkParamExpNested(p, depth)
			text, dyn, extra, opaque := w.evalParamExp(p)
			appendTo(text, dyn, extra)
			if opaque {
				markOpaque()
			}
		case *syntax.CmdSubst:
			if lit, ok := w.resolveSimpleCmdSubst(p, depth); ok {
				appendTo(lit, false, nil)
			} else {
				w.walkCmdSubst(p, depth)
				appendTo(w.restore(printSyntaxNode(p)), true, nil)
				markOpaque()
			}
		case *syntax.ArithmExp:
			w.walkArithm(p.X, depth)
			appendTo(w.restore(printSyntaxNode(p)), true, nil)
			markOpaque()
		default:
			w.walkWordPartSubsts(p, depth)
			appendTo(w.restore(printSyntaxNode(p)), true, nil)
			markOpaque()
		}
	}
}

func (w *cwWalker) expandBracePart(cur []cwWordVal, be *syntax.BraceExp, depth int) []cwWordVal {
	var alts []cwWordVal
	if be.Sequence {
		seq, ok := expandBraceSequence(be.Elems)
		if !ok {
			// A sequence past maxCommandBraceExpansions (or one this
			// reader does not expand) names files the text does not show.
			w.partial = true
			for i := range cur {
				cur[i].val += w.restore(printSyntaxNode(be))
				cur[i].dynamic = true
				cur[i].glob = true
			}
			return cur
		}
		for _, s := range seq {
			switch s {
			case `\`:
				// Removed by quote removal, quoting what follows it.
				alts = append(alts, cwWordVal{escNext: true})
			case "`":
				alts = append(alts, cwWordVal{val: s, tickNext: true})
			case "[", "]":
				// Read again as a pattern bracket: the word may glob.
				alts = append(alts, cwWordVal{val: s, dynamic: true, glob: true})
			default:
				alts = append(alts, cwWordVal{val: s})
			}
		}
	} else {
		for _, elem := range be.Elems {
			resolved := w.resolveWordIn(elem, depth, false)
			if len(resolved) == 0 {
				alts = append(alts, cwWordVal{})
			} else {
				alts = append(alts, resolved...)
			}
		}
	}
	if len(cur)*len(alts) > maxCommandBraceExpansions {
		// Past the bound the alternatives are not read, so the word stands
		// for files the text does not show, as an unquoted glob does: a
		// write to it reports an incomplete check instead of only its prefix.
		w.partial = true
		for i := range cur {
			cur[i].dynamic = true
			cur[i].glob = true
		}
		return cur
	}
	next := make([]cwWordVal, 0, len(cur)*len(alts))
	for _, base := range cur {
		for _, alt := range alts {
			combined := cwWordVal{
				val:       base.val + alt.val,
				dynamic:   base.dynamic || alt.dynamic,
				glob:      base.glob || alt.glob,
				procSubst: base.procSubst || alt.procSubst,
				opaque:    base.opaque || alt.opaque,
				split:     base.split || alt.split,
				escNext:   alt.escNext,
				tickNext:  alt.tickNext,
			}
			if len(base.possibleVals) > 0 || len(alt.possibleVals) > 0 {
				combined.possibleVals = append(append([]string(nil), base.possibleVals...), alt.possibleVals...)
			}
			next = append(next, combined)
		}
	}
	return next
}

// expandBraceSequence expands a {x..y[..incr]} sequence the way bash does
// (bash(1), Brace Expansion; braces.c): integers count by the step's
// magnitude, a step of 0 counts by 1, and when either end is written with
// a leading zero (0N or -0N) every term is zero-padded to the longer end's
// width, a minus sign counting toward it. Two single ASCII letters count
// through the ASCII table, so {A..z} also yields [ \ ] ^ _ and `. ok is false
// for any other form, or one past maxCommandBraceExpansions terms.
func expandBraceSequence(elems []*syntax.Word) ([]string, bool) {
	if len(elems) < 2 || len(elems) > 3 {
		return nil, false
	}
	startStr, endStr := elems[0].Lit(), elems[1].Lit()
	if startStr == "" || endStr == "" {
		return nil, false
	}
	step := 1
	if len(elems) == 3 {
		s, err := strconv.Atoi(elems[2].Lit())
		// math.MinInt negates to itself, so its magnitude cannot be taken;
		// bash leaves that sequence unexpanded.
		if err != nil || s == math.MinInt {
			return nil, false
		}
		if s < 0 {
			s = -s
		}
		if s > 0 {
			step = s
		}
	}
	if a, errA := strconv.Atoi(startStr); errA == nil {
		if b, errB := strconv.Atoi(endStr); errB == nil {
			width := braceZeroWidth(startStr, endStr)
			dir := step
			if a > b {
				dir = -step
			}
			var out []string
			for x := a; ; x += dir {
				if width > 0 {
					out = append(out, fmt.Sprintf("%0*d", width, x))
				} else {
					out = append(out, strconv.Itoa(x))
				}
				if len(out) > maxCommandBraceExpansions {
					return nil, false
				}
				// A next value past the integer range is also past b.
				next := x + dir
				if (dir > 0 && (next < x || next > b)) || (dir < 0 && (next > x || next < b)) {
					break
				}
			}
			return out, true
		}
	}
	if len(startStr) == 1 && len(endStr) == 1 && isASCIILetter(startStr[0]) && isASCIILetter(endStr[0]) {
		a, b := startStr[0], endStr[0]
		// A letter range spans at most 'z'-'A', and bash yields only the
		// start value once the step exceeds the range, so clamping the step
		// before narrowing it to a rune keeps the expansion exact.
		lstep := min(step, int('z'-'A')+1)
		rdir := rune(lstep)
		if a > b {
			rdir = -rdir
		}
		var out []string
		for x := rune(a); ; x += rdir {
			out = append(out, string(x))
			if len(out) > maxCommandBraceExpansions {
				return nil, false
			}
			if (rdir > 0 && x+rdir > rune(b)) || (rdir < 0 && x+rdir < rune(b)) {
				break
			}
		}
		return out, true
	}
	return nil, false
}

// braceZeroWidth is the width bash pads an integer sequence's terms to: the
// longer end's length when either end is written 0N or -0N, else 0.
func braceZeroWidth(start, end string) int {
	padded := func(s string) bool {
		return len(s) > 1 && s[0] == '0' || len(s) > 2 && s[0] == '-' && s[1] == '0'
	}
	if !padded(start) && !padded(end) {
		return 0
	}
	return max(len(start), len(end))
}

func isASCIILetter(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isSimpleParam(pe *syntax.ParamExp, name string) bool {
	return pe != nil &&
		pe.Param != nil && pe.Param.Value == name &&
		!pe.Excl && !pe.Length && !pe.Width && !pe.IsSet &&
		pe.Index == nil && pe.Slice == nil && pe.Repl == nil && pe.Exp == nil && pe.Names == 0 && pe.NestedParam == nil
}

func isHomeSlash(pe *syntax.ParamExp) bool {
	if pe == nil || pe.Param == nil || pe.Param.Value != "HOME" || pe.Slice == nil {
		return false
	}
	off, ok1 := pe.Slice.Offset.(*syntax.Word)
	ln, ok2 := pe.Slice.Length.(*syntax.Word)
	return ok1 && ok2 && off.Lit() == "0" && ln.Lit() == "1"
}

// evalParamExp reads a parameter expansion. opaque reports a value the text
// assigned from an opaque source, or an opaque word inside the expansion
// (${x:-$(cmd)}): see cwWordVal.opaque.
func (w *cwWalker) evalParamExp(pe *syntax.ParamExp) (text string, dynamic bool, extra []string, opaque bool) {
	switch {
	case isSimpleParam(pe, "HOME"):
		return "$HOME", false, nil, w.opaqueVars["HOME"]
	case isHomeSlash(pe):
		return "/", false, nil, false
	case isSimpleParam(pe, "@") || isSimpleParam(pe, "*"):
		if known := w.vars["@"]; len(known) > 0 || w.opaqueVars["@"] {
			// Positional parameters the text set with `set --`, or that
			// a script or function was given.
			return w.restore(printSyntaxNode(pe)), true, known, w.opaqueVars["@"]
		}
		// Empty positional parameter (e.g. "r$@m" -> "rm"). A standalone "$@"
		// word is still marked dynamic by resolveWord.
		return "", false, nil, false
	}
	if pe.Param != nil {
		name := pe.Param.Value
		opaque = w.opaqueVars[name] || (isAllDigits(name) || name == "@" || name == "*") && w.opaqueVars["@"]
	}
	if pe.Exp != nil && w.wordOpaque(pe.Exp.Word) {
		opaque = true
		if pe.Param != nil && (pe.Exp.Op == syntax.AssignUnset || pe.Exp.Op == syntax.AssignUnsetOrNull) {
			// ${x:=$(cmd)} assigns x the opaque text.
			w.taint(pe.Param.Value)
		}
	}
	if pe.Repl != nil && (w.wordOpaque(pe.Repl.Orig) || w.wordOpaque(pe.Repl.With)) {
		opaque = true
	}
	if pe.Param != nil {
		if known := w.vars[pe.Param.Value]; len(known) > 0 {
			extra = append(extra, known...)
		}
		if isAllDigits(pe.Param.Value) {
			// shift and set inside functions move values between positions,
			// so any value set assigned may reach any $N.
			extra = append(extra, w.vars["@"]...)
		}
	}
	if pe.Exp != nil && pe.Exp.Word != nil {
		// Surface static fallback text (e.g. ${TARGET:-.envrc}) as a possible
		// target without walking substitutions twice (already walked in
		// walkParamExpNested).
		if lit := staticWordText(pe.Exp.Word, w.sentinel); lit != "" {
			extra = append(extra, lit)
		}
	}
	return w.restore(printSyntaxNode(pe)), true, extra, opaque
}

// wordOpaque reports a word holding an opaque part (see cwWordVal.opaque):
// a command substitution not reduced exactly, an arithmetic expansion, a
// process substitution, or a parameter expansion that is opaque.
func (w *cwWalker) wordOpaque(word *syntax.Word) bool {
	if word == nil {
		return false
	}
	var visit func(parts []syntax.WordPart) bool
	visit = func(parts []syntax.WordPart) bool {
		for _, part := range parts {
			switch p := part.(type) {
			case *syntax.CmdSubst:
				if _, ok := w.resolveSimpleCmdSubst(p, 0); !ok {
					return true
				}
			case *syntax.ArithmExp, *syntax.ProcSubst:
				return true
			case *syntax.ParamExp:
				if _, _, _, opaque := w.evalParamExp(p); opaque {
					return true
				}
			case *syntax.DblQuoted:
				if visit(p.Parts) {
					return true
				}
			}
		}
		return false
	}
	return visit(word.Parts)
}

// isIFSBlank reports a character the default IFS splits words on.
func isIFSBlank(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n'
}

// staticWordText extracts literal text from word if it contains only literal
// and quoted literal parts (no substitutions).
func staticWordText(word *syntax.Word, sentinel rune) string {
	if word == nil {
		return ""
	}
	var b strings.Builder
	for _, part := range word.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			v, _ := unescapeUnquotedLit(p.Value)
			b.WriteString(restoreCR(v, sentinel))
		case *syntax.SglQuoted:
			v := p.Value
			if p.Dollar {
				v = decodeANSIC(v)
			}
			b.WriteString(restoreCR(v, sentinel))
		case *syntax.DblQuoted:
			for _, dp := range p.Parts {
				lit, ok := dp.(*syntax.Lit)
				if !ok {
					return ""
				}
				b.WriteString(restoreCR(unescapeDoubleQuotedLit(lit.Value), sentinel))
			}
		default:
			return ""
		}
	}
	return b.String()
}

// resolveSimpleCmdSubst resolves a substitution that runs only bash's echo
// or printf builtin with static words, such as $(echo cp) or
// $(printf '\056envrc'), to the text the shell substitutes: the command's
// exact output (see echoPrintfOutput) without its trailing newlines. ok is
// false for every other substitution: its text is not shown.
func (w *cwWalker) resolveSimpleCmdSubst(cs *syntax.CmdSubst, depth int) (string, bool) {
	if depth >= maxCommandWriteDepth || len(cs.Stmts) != 1 {
		return "", false
	}
	stmt := cs.Stmts[0]
	if len(stmt.Redirs) > 0 || stmt.Negated || stmt.Background {
		return "", false
	}
	ce, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(ce.Assigns) > 0 || len(ce.Args) == 0 {
		return "", false
	}
	// Only resolve when every word is purely static (no nested dynamic parts
	// or substitutions that need full walking).
	args := make([]string, 0, len(ce.Args))
	for _, word := range ce.Args {
		if !isPurelyStaticWord(word) || unquotedExpands(word) {
			return "", false
		}
		args = append(args, staticWordText(word, w.sentinel))
	}
	// A function or alias of the same name runs instead of the builtin.
	name := strings.TrimPrefix(args[0], `\`)
	if w.funcs[name] || w.aliases[name] {
		return "", false
	}
	out, ok := echoPrintfOutput(args)
	if !ok {
		return "", false
	}
	return strings.TrimRight(out, "\n"), true
}

// unquotedExpands reports unquoted literal text bash expands further: a
// pattern character (*, ?, [) or a brace, which may name other words.
func unquotedExpands(word *syntax.Word) bool {
	for _, part := range word.Parts {
		if lit, ok := part.(*syntax.Lit); ok {
			if _, glob := unescapeUnquotedLit(lit.Value); glob || strings.ContainsAny(lit.Value, "{[") {
				return true
			}
		}
	}
	return false
}

func isPurelyStaticWord(word *syntax.Word) bool {
	if word == nil {
		return false
	}
	for _, part := range word.Parts {
		switch p := part.(type) {
		case *syntax.Lit, *syntax.SglQuoted:
		case *syntax.DblQuoted:
			for _, dp := range p.Parts {
				if _, ok := dp.(*syntax.Lit); !ok {
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}

// unescapeUnquotedLit decodes bash backslash escapes in an unquoted *syntax.Lit
// and reports whether an unescaped glob metacharacter (*, ?, or [...]) appears.
func unescapeUnquotedLit(s string) (val string, hasGlob bool) {
	var b strings.Builder
	b.Grow(len(s))
	sawOpenBracket := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && i+1 < len(s) {
			i++
			b.WriteByte(s[i])
			continue
		}
		switch c {
		case '*', '?':
			hasGlob = true
		case '[':
			sawOpenBracket = true
		case ']':
			if sawOpenBracket {
				hasGlob = true
			}
		}
		b.WriteByte(c)
	}
	return b.String(), hasGlob
}

// unescapeDoubleQuotedLit decodes bash backslash escapes inside double quotes:
// only $, `, ", and \ are unescaped; other backslashes stay literal.
func unescapeDoubleQuotedLit(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && strings.IndexByte("$`\"\\", s[i+1]) >= 0 {
			i++
			b.WriteByte(s[i])
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// decodeANSIC decodes bash $'...' ANSI-C escape sequences.
func decodeANSIC(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\\' || i+1 >= len(s) {
			b.WriteByte(c)
			continue
		}
		i++
		switch s[i] {
		case 'a':
			b.WriteByte('\a')
		case 'b':
			b.WriteByte('\b')
		case 'e', 'E':
			b.WriteByte(0x1b)
		case 'f':
			b.WriteByte('\f')
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'v':
			b.WriteByte('\v')
		case '\'', '"', '\\', '?':
			b.WriteByte(s[i])
		case 'x':
			end := i + 1
			for end < len(s) && end < i+3 && isHexDigit(s[end]) {
				end++
			}
			if end > i+1 {
				if v, err := strconv.ParseUint(s[i+1:end], 16, 8); err == nil {
					b.WriteByte(byte(v))
					i = end - 1
					continue
				}
			}
			b.WriteString(`\x`)
		case 'u', 'U':
			maxDigits := 4
			if s[i] == 'U' {
				maxDigits = 8
			}
			end := i + 1
			for end < len(s) && end < i+1+maxDigits && isHexDigit(s[end]) {
				end++
			}
			if end > i+1 {
				if v, err := strconv.ParseInt(s[i+1:end], 16, 32); err == nil && v >= 0 && v <= 0x10FFFF {
					b.WriteRune(rune(v))
					i = end - 1
					continue
				}
			}
			b.WriteByte('\\')
			b.WriteByte(s[i])
		case '0', '1', '2', '3', '4', '5', '6', '7':
			end := i
			for end < len(s) && end < i+3 && s[end] >= '0' && s[end] <= '7' {
				end++
			}
			if v, err := strconv.ParseUint(s[i:end], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i = end - 1
			}
		default:
			b.WriteByte('\\')
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// cwCommandName is the utility a command word runs: its base name, without a
// leading backslash that suppresses alias expansion, in lower case.
func cwCommandName(word string) string {
	// Lower case: a case-insensitive file system runs CP as cp.
	return strings.ToLower(path.Base(strings.TrimPrefix(word, `\`)))
}

func isAssignment(word string) bool {
	eq := strings.IndexByte(word, '=')
	if eq <= 0 {
		return false
	}
	name := strings.TrimSuffix(word[:eq], "+")
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c != '_' && (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (i == 0 || c < '0' || c > '9') {
			return false
		}
	}
	return name != ""
}

// command reads one simple command's words from synthetic/unwrapped slices.
func (w *cwWalker) command(words []string, depth int) {
	wrapped := make([]cwWordVal, len(words))
	for i, s := range words {
		wrapped[i] = cwWordVal{val: s}
	}
	w.commandWordsWithPipe(wrapped, nil, depth)
}

func (w *cwWalker) commandWordsWithPipe(wordVals, pipedFrom []cwWordVal, depth int) {
	if depth > maxCommandWriteDepth {
		w.unreadable(strings.Join(cwWordStrings(wordVals), " "))
		return
	}
	savedCwd := w.cwd
	keepCwd := false
	defer func() {
		if !keepCwd {
			w.cwd = savedCwd
		}
	}()

	savedPipedDynamic, savedPipe := w.pipedDynamic, w.curPipe
	w.pipedDynamic = cwAnyDynamic(pipedFrom)
	w.curPipe = pipedFrom
	defer func() { w.pipedDynamic, w.curPipe = savedPipedDynamic, savedPipe }()
	for len(wordVals) > 0 {
		if isAssignment(wordVals[0].val) {
			w.noteHomeAssignment(wordVals[0].val)
			varName, value, _ := strings.Cut(wordVals[0].val, "=")
			w.possibly(value)
			w.scriptWords(value)
			if wordVals[0].dynamic {
				w.recordDynamicWord(wordVals[0])
			}
			if wordVals[0].opaque {
				w.taint(strings.TrimSuffix(varName, "+"))
			}
			wordVals = wordVals[1:]
			continue
		}
		// Dynamic command name cannot be statically dispatched: fail closed.
		if wordVals[0].dynamic {
			w.dynamicCommand(wordVals)
			return
		}
		// Check alias/function shadowing before unwrapping wrappers.
		rawBase := path.Base(strings.TrimPrefix(wordVals[0].val, `\`))
		name := cwCommandName(wordVals[0].val)
		if !strings.HasPrefix(wordVals[0].val, `\`) && !strings.ContainsRune(wordVals[0].val, '/') {
			if body, ok := w.aliasBodies[rawBase]; ok {
				if cwAnyOpaque(wordVals[1:]) {
					// The alias text is read again with the arguments as
					// literal words, so an opaque argument would read as
					// its own spelling: the command it reaches may write it.
					w.unseen()
				}
				restStrs := cwWordStrings(wordVals[1:])
				if body != "" && depth < maxCommandWriteDepth {
					expanded := body
					if len(restStrs) > 0 {
						expanded += " " + strings.Join(quoteArgsForRescan(restStrs), " ")
					}
					w.script(expanded, depth+1)
				}
				w.unknownWords(wordVals[1:])
				return
			}
			if w.funcs[rawBase] || w.funcs[name] {
				// The body reads the call's arguments as $1, $@ and the like.
				w.withPositionalTaint(cwAnyOpaque(wordVals[1:]), func() {
					w.callFunc(rawBase, name, pipedFrom, depth)
				})
				w.unknownWords(wordVals[1:])
				return
			}
		}

		next, done := w.unwrapWords(wordVals, pipedFrom, depth)
		if done {
			return
		}
		if next == nil {
			break
		}
		wordVals = next
	}
	if len(wordVals) == 0 {
		return
	}
	if wordVals[0].dynamic {
		w.dynamicCommand(wordVals)
		return
	}

	name := cwCommandName(wordVals[0].val)
	argVals := wordVals[1:]
	args := cwWordStrings(argVals)

	if strings.ContainsAny(name, "\r\n") {
		// The basename is not a known utility; its operands may still be targets.
		w.unknownWords(argVals)
		return
	}

	// Dispatch folded confusable spellings of non-ASCII command names (e.g.
	// Cyrillic "сp" -> "cp", "mв" -> "mv") in addition to the raw name.
	if hasNonASCII(name) {
		dispatched := false
		for _, folded := range foldedWordSpellings(name) {
			fn := strings.ToLower(folded)
			if fn != name && isKnownNonReadOnlyCommand(fn) {
				foldedWords := append([]cwWordVal{{val: fn}}, argVals...)
				w.commandWordsWithPipe(foldedWords, pipedFrom, depth+1)
				dispatched = true
			}
		}
		if dispatched {
			return
		}
	}

	if w.dispatchCommand(name, wordVals, argVals, args, depth, &keepCwd) {
		return
	}
	w.unknownWords(argVals)
}

// dynamicCommand reads a command whose name is dynamic. A name only the
// environment holds runs a program the text does not show, as an unknown
// command does: its words are possible targets. An opaque name may be any
// command, a writer among them: split into words it is a whole command the
// text does not show, and given an opaque argument it may write that
// argument.
func (w *cwWalker) dynamicCommand(wordVals []cwWordVal) {
	if wordVals[0].opaque && (wordVals[0].split || cwAnyOpaque(wordVals[1:])) {
		w.unseen()
	}
	w.recordDynamicWord(wordVals[0])
	w.unknownWords(wordVals[1:])
}

// callFunc reads the body of a function the text defined at a call to it,
// with the call's standard input: a pipe into the call, or the heredoc or
// file the statement redirects, reaches the commands in the body. The
// definition was already read once without them. A call past
// maxCommandFuncCalls or the depth bound runs a body that is not read.
func (w *cwWalker) callFunc(rawBase, name string, pipedFrom []cwWordVal, depth int) {
	body := w.funcBodies[rawBase]
	if body == nil {
		body = w.funcBodies[name]
	}
	if body == nil || w.funcCalls >= maxCommandFuncCalls || depth >= maxCommandWriteDepth {
		w.unseen()
		return
	}
	w.funcCalls++
	saved := w.cwd
	w.walkStmt(body, pipedFrom, depth+1)
	w.cwd = saved
}

func quoteArgsForRescan(args []string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		if q, err := syntax.Quote(a, syntax.LangBash); err == nil {
			out[i] = q
		} else {
			out[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
	}
	return out
}

// setPositionalArgs returns the words `set` assigns to the positional
// parameters: those after --, or from the first word that is not an option.
func setPositionalArgs(args []cwWordVal) []cwWordVal {
	for i := 0; i < len(args); i++ {
		a := args[i].val
		switch {
		case a == "--" || a == "-":
			return args[i+1:]
		case len(a) > 1 && (a[0] == '-' || a[0] == '+'):
			if strings.ContainsRune(a[1:], 'o') {
				i++
			}
		default:
			return args[i:]
		}
	}
	return nil
}

func isKnownNonReadOnlyCommand(name string) bool {
	switch name {
	case "cp", "mv", "install", "ln", "link", "rm", "rmdir", "unlink", "shred", "mkfifo", "mknod",
		"touch", "truncate", "chattr", "setfacl", "chmod", "chown", "chgrp", "tee", "sponge", "dd",
		"sed", "perl", "ruby", "awk", "gawk", "mawk", "nawk", "yq", "sort", "uniq", "patch",
		"rsync", "scp", "curl", "wget", "tar", "bsdtar", "gtar", "unzip", "git", "less", "more",
		"tree", "iconv", "base64", "base32", "basenc", "xxd", "history", "ed", "ex",
		"sudo", "doas", "env", "sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "fish", "eval",
		"xargs", "flock", "strace", "ltrace", "watch", "su", "runuser", "timeout", "time", "nice", "ip":
		return true
	}
	return false
}

func (w *cwWalker) dispatchCommand(name string, wordVals, argVals []cwWordVal, args []string, depth int, keepCwd *bool) bool {
	switch name {
	case "set":
		// set -- a b (or set a b) assigns the positional parameters that
		// $@, $* and $1... later read.
		positional := setPositionalArgs(argVals)
		for i, v := range positional {
			w.recordVar("@", v.val)
			w.recordVar(strconv.Itoa(i+1), v.val)
			if v.dynamic {
				w.recordDynamicWord(v)
			}
			if v.opaque {
				w.taint("@")
			}
		}
		if len(positional) > maxRecordedVarValues {
			// Values past the record cap are not followed through $@ and
			// $N; read every one as a possible target instead.
			w.partial = true
			for _, v := range positional {
				w.possibly(v.val)
			}
		}
		return true
	case "cd", "pushd":
		if cwAnyOpaque(argVals) {
			// A directory the text computes and does not show: a relative
			// path written under it is a file the text does not show.
			w.partial = true
			w.cwd = cwOpaqueDir
		} else if cwAnyDynamic(argVals) {
			// Dynamic directory change means subsequent relative paths are
			// relative to a directory the text does not show, as they are
			// to the directory the call inherits. The written names are
			// still read as targets.
			w.partial = true
			w.cwd = ""
		} else {
			w.changeDir(args)
		}
		*keepCwd = true
		return true
	case "alias":
		w.handleAlias(argVals, depth)
		return true
	case "source", ".":
		// Shell sourcing executes commands from the named file that the command
		// text does not show; never treat it as read-only.
		w.unseen()
		w.unknownWords(argVals)
		return true
	case "cp", "mv", "install", "ln", "link":
		w.copyLike(name, args)
		w.markDynamicWriterArgs(argVals)
		return true
	case "mkdir":
		// An empty directory holds no content; a later write into it is
		// read on its own.
		return true
	case "rm", "rmdir", "unlink", "shred", "mkfifo", "mknod", "touch", "truncate", "chattr", "setfacl":
		w.allOperands(name, args)
		w.markDynamicWriterArgs(argVals)
		return true
	case "chmod", "chown", "chgrp":
		w.modeLike(name, args)
		w.markDynamicWriterArgs(argVals)
		return true
	case "tee", "sponge":
		w.operandsAfterOptions(args, "", nil)
		w.markDynamicWriterArgs(argVals)
		return true
	case "dd":
		for i, a := range args {
			if v, ok := strings.CutPrefix(a, "of="); ok {
				if argVals[i].dynamic {
					w.recordDynamicWrite(argVals[i])
				} else {
					w.write(v)
				}
			} else if argVals[i].dynamic {
				// Dynamic operand could expand to of=...
				w.recordDynamicWrite(argVals[i])
			}
		}
		return true
	case "sed":
		w.sed(args)
		w.markDynamicWriterArgs(argVals)
		return true
	case "perl", "ruby":
		w.perlLike(args)
		w.markDynamicWriterArgs(argVals)
		return true
	case "awk", "gawk", "mawk", "nawk":
		w.awk(args)
		w.markDynamicWriterArgs(argVals)
		return true
	case "yq":
		w.yq(args)
		w.markDynamicWriterArgs(argVals)
		return true
	case "sort":
		w.optionTarget(args, "o", []string{"output"}, "kSTt", []string{"key", "field-separator", "temporary-directory", "buffer-size", "parallel", "batch-size", "compress-program", "files0-from", "random-source", "sort"})
		if cwAnyDynamic(argVals) && hasOption(mustReadOptions(args, "okSTt", []string{"output", "key", "field-separator", "temporary-directory", "buffer-size", "parallel", "batch-size", "compress-program", "files0-from", "random-source", "sort"}), "o", "output") {
			w.markDynamicWriterArgs(argVals)
		}
		w.markOpaqueArgs(argVals)
		return true
	case "uniq":
		ops := plainOperands(args, "fsw", []string{"skip-fields", "skip-chars", "check-chars"})
		if len(ops) >= 2 {
			w.write(ops[1])
			w.markDynamicWriterArgs(argVals)
		}
		// An opaque word may be or split into the output operand.
		w.markOpaqueArgs(argVals)
		return true
	case "patch":
		w.patch(args)
		w.markDynamicWriterArgs(argVals)
		return true
	case "rsync", "scp":
		w.remoteCopy(name, args)
		w.markDynamicWriterArgs(argVals)
		return true
	case "curl":
		w.curl(args)
		if cwAnyDynamic(argVals) {
			w.markDynamicDownloadArgs(argVals, curlOptionTable)
		}
		return true
	case "wget":
		w.wget(args)
		if cwAnyDynamic(argVals) {
			w.markDynamicDownloadArgs(argVals, wgetOptionTable)
		}
		return true
	case "tar", "bsdtar", "gtar":
		w.tar(args)
		if cwAnyDynamic(argVals) {
			w.markDynamicWriterArgs(argVals)
		}
		return true
	case "unzip":
		w.unzip(args)
		if cwAnyDynamic(argVals) {
			w.markDynamicWriterArgs(argVals)
		}
		return true
	case "git":
		w.gitWords(wordVals, depth)
		return true
	case "less", "more":
		w.optionTarget(args, "o", []string{"log-file", "LOG-FILE"}, "OxbhjpPtTyz#", []string{"pattern", "tag", "tag-file", "tabs", "shift", "window", "prompt", "rscroll", "lesskey-file", "lesskey-src"})
		w.optionTarget(args, "O", nil, "oxbhjpPtTyz#", nil)
		w.markOpaqueArgs(argVals)
		return true
	case "tree":
		w.optionTarget(args, "o", nil, "LPIH", []string{"filelimit", "timefmt", "charset", "sort", "fromfile"})
		w.markOpaqueArgs(argVals)
		return true
	case "iconv":
		w.optionTarget(args, "o", []string{"output"}, "ft", []string{"from-code", "to-code"})
		w.markOpaqueArgs(argVals)
		return true
	case "base64", "base32", "basenc":
		w.optionTarget(args, "o", []string{"output"}, "iwb", []string{"input", "wrap", "break"})
		w.markOpaqueArgs(argVals)
		return true
	case "xxd":
		w.xxd(args)
		if cwAnyDynamic(argVals) {
			w.markDynamicWriterArgs(argVals)
		}
		return true
	case "history":
		w.markOpaqueArgs(argVals)
		for _, a := range args {
			if strings.HasPrefix(a, "-") && strings.ContainsAny(a, "wa") {
				if ops := plainOperands(args, "d", nil); len(ops) > 0 {
					w.write(ops[0])
				} else {
					w.write("~/.bash_history")
				}
				break
			}
		}
		return true
	case "rg", "ag", "ack", "bat", "batcat", "file", "tput", "hostname", "date", "kill", "ps", "pgrep", "lsof", "ss", "netstat", "ip", "ifconfig", "dig", "host", "nslookup", "ping", "uptime", "free", "top", "htop", "whereis", "hash", "clear", "pr", "exa", "eza", "lsd":
		// Readers with a few options that run a command or write a file
		// (rg --pre / --hostname-bin, ag/ack/bat --pager, bat
		// --generate-config-file and cache, file -C). Readers without an
		// audited option table treat any option as potentially effectful.
		if readerOnlyArgs(name, args) && !cwAnyDynamic(argVals) {
			return true
		}
		w.unknownWords(argVals)
		return true
	case "ed", "ex":
		w.operandsAfterOptions(args, "", nil)
		w.markDynamicWriterArgs(argVals)
		return true
	case "vi", "vim", "nvim", "nano", "emacs", "code", "python", "python2", "python3", "node", "nodejs", "deno", "bun", "php", "lua", "osascript", "pwsh", "make", "npm", "npx", "pnpm", "yarn", "go", "cargo", "docker", "podman", "kubectl", "ssh", "crontab", "systemctl", "launchctl":
		w.unknownWords(argVals)
		if literals, ok := pipedLiteralWords(cwWordStrings(w.curPipe)); ok {
			// A program piped in by echo or printf: the paths it names are
			// possible targets, as with python -c.
			for _, lit := range literals {
				w.scriptWords(lit)
			}
		} else if w.stdin != nil {
			// A program read from a heredoc or here-string.
			w.scriptWords(w.stdin.text)
		}
		return true
	case "printf":
		w.printfAssign(argVals)
		return true
	default:
		if readOnlyUtilities[name] {
			if name == "find" {
				w.find(args, depth)
				w.findOpaqueArgs(argVals)
			}
			return true
		}
		return false
	}
}

// printfAssign reads printf -v NAME, which assigns its output to NAME
// instead of printing it: NAME holds the exact output (see
// echoPrintfOutput), or is opaque.
func (w *cwWalker) printfAssign(argVals []cwWordVal) {
	if len(argVals) == 0 || argVals[0].dynamic {
		if len(argVals) > 0 && argVals[0].opaque {
			// The option word itself is not shown: it may be -v.
			w.unseen()
		}
		return
	}
	var name string
	rest := argVals[1:]
	switch a := argVals[0].val; {
	case a == "-v" && len(argVals) > 1:
		name, rest = argVals[1].val, argVals[2:]
	case strings.HasPrefix(a, "-v") && len(a) > 2:
		name = a[2:]
	default:
		return
	}
	words := append([]string{"printf"}, cwWordStrings(rest)...)
	if out, ok := echoPrintfOutput(words); ok && !cwAnyDynamic(rest) {
		w.recordVar(name, out)
		return
	}
	w.taint(name)
}

// findValuePredicates are find tests whose value is a name, pattern, type,
// size or time: an opaque value cannot add an action that writes.
var findValuePredicates = map[string]bool{
	"-name": true, "-iname": true, "-path": true, "-ipath": true, "-wholename": true, "-iwholename": true,
	"-regex": true, "-iregex": true, "-lname": true, "-ilname": true, "-type": true, "-xtype": true,
	"-newer": true, "-anewer": true, "-cnewer": true, "-user": true, "-group": true, "-perm": true,
	"-size": true, "-mtime": true, "-mmin": true, "-atime": true, "-amin": true, "-ctime": true,
	"-cmin": true, "-maxdepth": true, "-mindepth": true, "-samefile": true, "-inum": true, "-links": true,
}

// findOpaqueArgs reads find's opaque words: one may be an action that
// deletes, prints to a file or runs a command (-delete, -fprint, -exec), or
// split into one. The value of a test is one word that only narrows the
// files find visits.
func (w *cwWalker) findOpaqueArgs(argVals []cwWordVal) {
	for i, a := range argVals {
		if !a.opaque {
			continue
		}
		if i > 0 && !a.split && findValuePredicates[argVals[i-1].val] && !argVals[i-1].dynamic {
			continue
		}
		w.recordDynamicWrite(a)
	}
}

func (w *cwWalker) markDynamicWriterArgs(argVals []cwWordVal) {
	for _, a := range argVals {
		if a.dynamic && !a.procSubst {
			w.recordDynamicWrite(a)
		}
	}
}

func mustReadOptions(args []string, shortValues string, longValues []string) []cwOption {
	opts, _ := readOptions(args, shortValues, longValues)
	return opts
}

func (w *cwWalker) handleAlias(argVals []cwWordVal, depth int) {
	if w.aliases == nil {
		w.aliases = make(map[string]bool)
	}
	if w.aliasBodies == nil {
		w.aliasBodies = make(map[string]string)
	}
	for _, av := range argVals {
		if av.dynamic {
			// An alias body the text does not show runs where the alias
			// is used.
			w.recordDynamicWrite(av)
			continue
		}
		a := av.val
		if a == "-p" || a == "--" {
			continue
		}
		k, v, ok := strings.Cut(a, "=")
		if !ok {
			continue
		}
		w.aliases[k] = true
		w.aliases[cwCommandName(k)] = true
		w.aliasBodies[k] = v
		if v != "" {
			saved := w.cwd
			w.script(v, depth+1)
			w.cwd = saved
		}
	}
}

// readOnlyUtilities name no file they write. Output redirections still do.
var readOnlyUtilities = func() map[string]bool {
	m := make(map[string]bool)
	// Only utilities with no option that writes a file or runs a command.
	// Readers that have such an option (less -o, tree -o, xxd -r, iconv -o,
	// base64 -o, rg --pre/--hostname-bin, history -w, file -C) have their own
	// handlers. `source`, `.`, and `alias` are intentionally excluded.
	for _, n := range strings.Fields(`cat head tail grep egrep fgrep ls stat wc diff cmp comm
		sha1sum sha224sum sha256sum sha384sum sha512sum md5sum b2sum cksum sum shasum jq test [ readlink realpath basename dirname du df
		od hexdump strings nl cut tr column fold rev tac paste join fmt expand unexpand echo printf true false : pwd type which
		whoami id uname printenv sleep wait popd export unset local declare typeset readonly set shift read
		exit return jobs unalias getconf locale seq yes find`) {
		m[n] = true
	}
	return m
}()

// readerEffectOptions are the options of mostly-reading utilities that run
// a command or write a file.
var readerEffectOptions = map[string][]string{
	"rg":     {"--pre", "--hostname-bin"},
	"ag":     {"--pager"},
	"ack":    {"--pager", "--create-ackrc"},
	"bat":    {"--pager", "--generate-config-file", "--config-file"},
	"batcat": {"--pager", "--generate-config-file", "--config-file"},
	"file":   {"-C", "--compile"},
}

// readerOnlyArgs reports that a mostly-reading utility was given none of
// its options that run a command or write a file. Utilities without an
// audited table entry treat any option as potentially effectful.
func readerOnlyArgs(name string, args []string) bool {
	effects, hasTable := readerEffectOptions[name]
	if !hasTable {
		for _, a := range args {
			if a == "--" {
				return true
			}
			if strings.HasPrefix(a, "-") && len(a) > 1 {
				return false
			}
		}
		return true
	}
	for i, a := range args {
		if a == "--" {
			return true
		}
		if (name == "bat" || name == "batcat") && i == 0 && a == "cache" {
			return false
		}
		if strings.HasPrefix(a, "--") && len(a) > 2 {
			optName, _, _ := strings.Cut(a[2:], "=")
			if optName != "" {
				for _, e := range effects {
					if strings.HasPrefix(e, "--") && strings.HasPrefix(e[2:], optName) {
						return false
					}
				}
			}
			continue
		}
		for _, e := range effects {
			if a == e || strings.HasPrefix(a, e+"=") {
				return false
			}
			// A short effect letter inside a cluster (file -bC).
			if len(e) == 2 && strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], rune(e[1])) {
				return false
			}
		}
	}
	return true
}

// xxdTakesNextArg matches Vim's xxd.c option parsing: single or double dashes
// are stripped, single-letter valued options (-c, -g, -l, -s, -n, -o, -R) take
// the next word when written alone, and long names (cols, groupsize, len,
// seek, name, offset) match by strncmp prefix.
func xxdTakesNextArg(a string) bool {
	if !strings.HasPrefix(a, "-") || a == "-" || a == "--" {
		return false
	}
	pp := strings.TrimPrefix(a, "-")
	pp = strings.TrimPrefix(pp, "-")
	switch pp {
	case "c", "g", "l", "s", "n", "o", "R":
		return true
	}
	for _, prefix := range []string{"cols", "groupsize", "len", "seek", "name", "offset"} {
		if strings.HasPrefix(pp, prefix) {
			return true
		}
	}
	return false
}

// xxd writes its second operand; with -r it converts a dump back to bytes,
// and without an output operand it writes standard output.
func (w *cwWalker) xxd(args []string) {
	var ops []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			ops = append(ops, args[i+1:]...)
			i = len(args)
		case xxdTakesNextArg(a):
			i++
		case strings.HasPrefix(a, "-") && a != "-":
		default:
			// xxd stops option parsing at the first non-option operand.
			ops = append(ops, args[i:]...)
			i = len(args)
		}
	}
	if len(ops) >= 2 {
		w.write(ops[1])
	}
}

// readLeadingOptions reads options before the first non-option operand (or
// `--`), returning the parsed leading options and the remaining words.
func readLeadingOptions(args []string, shortValues string, longValues []string) (opts []cwOption, rest []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return opts, args[i+1:]
		case strings.HasPrefix(a, "--"):
			name, value, hasValue := strings.Cut(a[2:], "=")
			if full, ok := resolveLong(name, longValues); ok {
				name = full
				if !hasValue && i+1 < len(args) {
					value = args[i+1]
					i++
				}
			}
			opts = append(opts, cwOption{name: name, value: value, long: true})
		case strings.HasPrefix(a, "-") && len(a) > 1:
			for j := 1; j < len(a); j++ {
				c := a[j]
				if strings.IndexByte(shortValues, c) >= 0 {
					value := a[j+1:]
					if value == "" && i+1 < len(args) {
						value = args[i+1]
						i++
					}
					opts = append(opts, cwOption{name: string(c), value: value})
					break
				}
				opts = append(opts, cwOption{name: string(c)})
			}
		case isAssignment(a):
		default:
			return opts, args[i:]
		}
	}
	return opts, nil
}

// pipedLiteralWords extracts literal text values emitted by `echo` or `printf`
// in the preceding pipeline stage.
// catPassesStdin reports a cat stage with no file operands, which copies its
// standard input to the pipe unchanged.
func catPassesStdin(words []cwWordVal) bool {
	if len(words) == 0 || words[0].dynamic || cwCommandName(words[0].val) != "cat" {
		return false
	}
	for _, a := range words[1:] {
		if a.dynamic || !strings.HasPrefix(a.val, "-") {
			return false
		}
	}
	return true
}

// cwRawTextStage names a pipeline stage that passes text on unchanged (cat
// reading a heredoc or here-string): its one word is that text.
const cwRawTextStage = "\x00text"

// pipedLiteralWords returns the text a pipeline stage writes to the pipe:
// the exact output of echo or printf (see echoPrintfOutput), or the text a
// cat stage passes on. ok is false for any other stage, and for output this
// reader does not reproduce exactly.
func pipedLiteralWords(prev []string) ([]string, bool) {
	for len(prev) > 0 && isAssignment(prev[0]) {
		prev = prev[1:]
	}
	if len(prev) == 0 {
		return nil, false
	}
	if prev[0] == cwRawTextStage {
		return prev[1:], true
	}
	out, ok := echoPrintfOutput(prev)
	if !ok {
		return nil, false
	}
	return []string{out}, true
}

// unwrapWords reads a command that runs the rest of its words as another
// command, returning those words. done reports that the command was read in
// full (a nested script). nil, false means wordVals[0] is not a wrapper.
func (w *cwWalker) unwrapWords(wordVals, pipedFrom []cwWordVal, depth int) (next []cwWordVal, done bool) {
	name := cwCommandName(wordVals[0].val)
	argVals := wordVals[1:]
	args := cwWordStrings(argVals)
	// Wrappers such as sudo and env take NAME=value words that set HOME for
	// the command they run; their option readers skip those words.
	for _, a := range args {
		if isAssignment(a) {
			w.noteHomeAssignment(a)
		}
	}
	sliceFrom := func(rest []string) []cwWordVal {
		if len(rest) == 0 {
			return nil
		}
		// Preserve dynamic flags for suffix slices of argVals when rest is a
		// suffix of args.
		offset := len(args) - len(rest)
		if offset >= 0 && offset <= len(argVals) && slices.Equal(args[offset:], rest) {
			return argVals[offset:]
		}
		out := make([]cwWordVal, len(rest))
		for i, s := range rest {
			out[i] = cwWordVal{val: s}
		}
		return out
	}

	switch name {
	case "sudo", "doas":
		opts, rest := readLeadingOptions(args, "ugChpDrtUTR", []string{"user", "group", "host", "prompt", "chdir", "chroot", "role", "type", "other-user", "close-from", "command-timeout"})
		editMode := false
		for _, o := range opts {
			switch o.name {
			case "D", "chdir":
				if cwOpaqueValue(argVals, o.value) {
					w.cwd = cwOpaqueDir
				} else {
					w.cwd = joinDir(w.cwd, o.value)
				}
			case "e", "edit":
				editMode = true
			}
		}
		if editMode {
			for _, op := range rest {
				w.write(op)
			}
			w.markDynamicWriterArgs(argVals)
			return nil, true
		}
		return sliceFrom(rest), false
	case "env":
		rest, fin := w.env(args, argVals, depth)
		if fin {
			w.markDynamicWriterArgs(argVals)
			return nil, true
		}
		return sliceFrom(rest), false
	case "nohup", "setsid", "builtin", "unbuffer", "chronic", "nocache", "catchsegv":
		return sliceFrom(skipOptions(args, "", nil)), false
	case "command":
		opts, rest := readLeadingOptions(args, "", nil)
		if hasOption(opts, "v", "V") {
			return nil, true
		}
		return sliceFrom(rest), false
	case "exec":
		return sliceFrom(skipOptions(args, "a", nil)), false
	case "nice":
		return sliceFrom(skipOptions(args, "n", []string{"adjustment"})), false
	case "ionice":
		return sliceFrom(skipOptions(args, "cnpPu", []string{"class", "classdata", "pid", "pgid", "uid"})), false
	case "stdbuf":
		return sliceFrom(skipOptions(args, "ioe", []string{"input", "output", "error"})), false
	case "timeout":
		rest := skipOptions(args, "sk", []string{"signal", "kill-after"})
		if len(rest) > 0 {
			rest = rest[1:] // duration
		}
		return sliceFrom(rest), false
	case "time":
		opts, rest := readLeadingOptions(args, "fo", []string{"format", "output"})
		for _, o := range opts {
			if o.name == "o" || o.name == "output" {
				w.write(o.value)
				if cwOpaqueValue(argVals, o.value) {
					w.unseen()
				}
			}
		}
		return sliceFrom(rest), false
	case "ip":
		return w.unwrapIP(argVals, args)
	case "xargs":
		input, inputDynamic := cwWordStrings(pipedFrom), w.pipedDynamic
		if len(input) == 0 && w.stdin != nil {
			// A heredoc or here-string supplies xargs its input.
			input, inputDynamic = []string{"printf", "%s", w.stdin.text}, w.stdin.dynamic
		}
		rest, fin := w.xargs(args, input, inputDynamic, depth)
		if fin {
			w.markDynamicWriterArgs(argVals)
			return nil, true
		}
		return sliceFrom(rest), false
	case "flock":
		rest, fin := w.flock(args, depth)
		if fin {
			w.markDynamicWriterArgs(argVals)
			return nil, true
		}
		return sliceFrom(rest), false
	case "strace", "ltrace":
		opts, rest := readLeadingOptions(args, "oepPsSuEIabX", []string{"output"})
		for _, o := range opts {
			if o.name == "o" || o.name == "output" {
				w.write(o.value)
				if cwOpaqueValue(argVals, o.value) {
					w.unseen()
				}
			}
		}
		return sliceFrom(rest), false
	case "busybox":
		return argVals, false
	case "watch":
		opts, rest := readLeadingOptions(args, "nqs", []string{"interval", "equexit", "shotsdir"})
		for _, o := range opts {
			if o.name == "s" || o.name == "shotsdir" {
				w.writeTree(o.value)
			}
		}
		if cwAnyDynamic(argVals) {
			w.markDynamicWriterArgs(argVals)
		}
		w.script(strings.Join(rest, " "), depth+1)
		return nil, true
	case "eval":
		if cwAnyDynamic(argVals) {
			// The script eval runs holds expansions: its commands are not
			// the text's words. Values the text assigned are still read.
			w.unseen()
			w.markDynamicWriterArgs(argVals)
			for _, av := range argVals {
				for _, pv := range av.possibleVals {
					w.script(pv, depth+1)
				}
			}
		}
		w.script(strings.Join(args, " "), depth+1)
		return nil, true
	case "su", "runuser":
		rest, fin := w.suLike(args, depth)
		if fin {
			w.markDynamicWriterArgs(argVals)
			return nil, true
		}
		return sliceFrom(rest), false
	case "sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "fish":
		if script, extra, scriptIdx, ok := shellScriptArg(args); ok {
			if scriptIdx >= 0 && scriptIdx < len(argVals) && argVals[scriptIdx].dynamic {
				// The script holds expansions: its commands are not the
				// text's words. Values the text assigned are still read.
				w.unseen()
				w.recordDynamicWord(argVals[scriptIdx])
				for _, pv := range argVals[scriptIdx].possibleVals {
					w.script(pv, depth+1)
				}
			}
			// The script reads the words after it as $0, $1 and $@.
			w.withPositionalTaint(scriptIdx >= 0 && scriptIdx < len(argVals) && cwAnyOpaque(argVals[scriptIdx+1:]), func() {
				w.script(script, depth+1)
			})
			if len(extra) > 0 {
				// Positional arguments ($0, $1, ...) passed to sh -c may
				// name targets referenced as "$1" inside the script.
				w.unknown(extra)
			}
			return nil, true
		}
		if shellInfoOnly(args) {
			return nil, true
		}
		if shellReadsStdin(args) {
			w.shellStdinScript(pipedFrom, depth)
			w.unknownWords(argVals)
			return nil, true
		}
		if ops := plainOperands(args, "oO", []string{"rcfile", "init-file"}); len(ops) > 0 && shellScriptOperandUnseen(ops[0], argVals) {
			// A script operand that is a process substitution or another
			// descriptor, or a word the text cannot resolve.
			w.unseen()
		}
		// A shell given a script file runs a program, as ./script does: the
		// paths it is handed are possible targets.
		w.partial = true
		w.unknownWords(argVals)
		return nil, true
	}
	return nil, false
}

// shellStdinScript reads the script a shell takes from its standard input:
// the pipe into it, or the heredoc or here-string its statement gives it. A
// redirection on the shell itself replaces the pipe (see walkStmt), so
// pipedFrom is empty then, unless its source is a word the text cannot
// resolve: the shell may read that instead. Standard input the text does not
// supply (a file, a descriptor, a stage whose output is not shown, or the
// input the call inherits) is a script that is not seen.
func (w *cwWalker) shellStdinScript(pipedFrom []cwWordVal, depth int) {
	switch {
	case len(pipedFrom) > 0:
		if w.stdinUnknown {
			w.unseen()
		}
		literals, ok := pipedLiteralWords(cwWordStrings(pipedFrom))
		if !ok || w.pipedDynamic {
			// A stage whose output the text does not show, or echo and
			// printf words holding expansions.
			w.unseen()
		}
		if !ok {
			w.unknown(cwWordStrings(pipedFrom))
			return
		}
		for _, lit := range literals {
			w.scriptNoPipe(lit, depth+1)
		}
	case w.stdin != nil:
		// A heredoc or here-string: its text, with expansions the reader
		// could not resolve reported as unseen.
		if w.stdin.dynamic {
			w.unseen()
		}
		w.scriptNoPipe(w.stdin.text, depth+1)
	default:
		w.unseen()
	}
}

// scriptNoPipe reads text a shell takes as its script from standard input.
// The commands in it share that input, which then holds only the rest of
// the script, so they are read without a pipe or heredoc text: a command
// that reads standard input reads text that is not shown.
func (w *cwWalker) scriptNoPipe(s string, depth int) {
	savedPipe, savedStdin, savedUnknown := w.curPipe, w.stdin, w.stdinUnknown
	w.curPipe, w.stdin, w.stdinUnknown = nil, nil, false
	w.script(s, depth)
	w.curPipe, w.stdin, w.stdinUnknown = savedPipe, savedStdin, savedUnknown
}

// shellInfoOnly reports a shell invocation that prints information and runs
// no script: --version or --help among the leading long options, which bash
// reads before any single-character option. The word after --rcfile or
// --init-file is that option's file, not an option.
func shellInfoOnly(args []string) bool {
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--version", a == "--help":
			return true
		case a == "--rcfile", a == "--init-file":
			i++
		case a == "--" || !strings.HasPrefix(a, "--"):
			return false
		}
	}
	return false
}

// shellScriptOperandUnseen reports a shell script operand whose text the
// command does not show: a process substitution, a descriptor path, or a
// word holding expansions.
func shellScriptOperandUnseen(op string, argVals []cwWordVal) bool {
	for _, av := range argVals {
		if av.val == op && (av.procSubst || av.dynamic) {
			return true
		}
	}
	switch {
	case strings.HasPrefix(op, "/dev/fd/"), strings.HasPrefix(op, "/proc/self/fd/"), strings.HasPrefix(op, "/proc/"):
		return true
	}
	return false
}

// unwrapIP unwraps `ip [opts] netns exec <ns> <cmd...>` and
// `ip [opts] -all netns exec <cmd...>`.
func (w *cwWalker) unwrapIP(argVals []cwWordVal, args []string) ([]cwWordVal, bool) {
	allNS := false
	i := 0
	for i < len(args) {
		a := args[i]
		if !strings.HasPrefix(a, "-") || a == "-" {
			break
		}
		if a == "--" {
			i++
			break
		}
		opt := strings.TrimLeft(a, "-")
		switch opt {
		case "a", "all":
			allNS = true
			i++
		case "n", "netns", "b", "batch", "f", "family", "rc", "rcvbuf", "l", "loops":
			i += 2
		default:
			i++
		}
	}
	if i+1 < len(args) && strings.HasPrefix("netns", args[i]) && len(args[i]) >= 3 &&
		strings.HasPrefix("exec", args[i+1]) && len(args[i+1]) >= 1 {
		cmdStart := i + 2
		if !allNS {
			cmdStart++ // skip namespace name
		}
		if cmdStart < len(argVals) {
			return argVals[cmdStart:], false
		}
	}
	return nil, false
}

// xargs reads the command xargs runs with the words of its input.
// inputDynamic reports input holding expansions, whose words the text does
// not show.
func (w *cwWalker) xargs(args, pipedFrom []string, inputDynamic bool, depth int) ([]string, bool) {
	opts, rest := readLeadingOptions(args, "ILnPsdEa", []string{"max-lines", "max-args", "max-procs", "max-chars", "delimiter", "arg-file", "process-slot-var"})
	if len(rest) == 0 {
		return rest, false
	}
	// Bare read-only utilities (e.g. `find ... | xargs grep pat`) do not write
	// their piped operands.
	targetName := cwCommandName(rest[0])
	if readOnlyUtilities[targetName] && targetName != "find" {
		return rest, false
	}
	argFile := false
	for _, o := range opts {
		argFile = argFile || o.name == "a" || o.name == "arg-file"
	}
	if len(pipedFrom) == 0 || argFile {
		// Operands read from an argument file, or from a file, descriptor
		// or inherited standard input the text does not show: the
		// command's targets are unknown.
		w.unseen()
		return rest, false
	}
	if inputDynamic || w.stdinUnknown {
		// Input words that are expansions, or a pipe that a redirection
		// the text cannot resolve may replace: the operands are unknown.
		// The literal words below are still read.
		w.unseen()
	}
	repl := ""
	for _, o := range opts {
		switch o.name {
		case "I":
			repl = o.value
		case "i", "replace":
			if o.value != "" {
				repl = o.value
			} else {
				repl = "{}"
			}
		}
	}
	if literals, ok := pipedLiteralWords(pipedFrom); ok {
		delimited := false
		for _, o := range opts {
			delimited = delimited || o.name == "0" || o.name == "null" || o.name == "d" || o.name == "delimiter"
		}
		var inputs []string
		for _, lit := range literals {
			if !delimited && strings.ContainsAny(lit, `'"\`) {
				// xargs removes quotes and backslashes from its input
				// words, so the words it passes are not these.
				w.unseen()
			}
			inputs = append(inputs, strings.Fields(lit)...)
		}
		if len(inputs) > 0 {
			if repl != "" {
				for _, inp := range inputs {
					substituted := make([]string, len(rest))
					for i, tok := range rest {
						substituted[i] = strings.ReplaceAll(tok, repl, inp)
					}
					w.command(substituted, depth+1)
				}
				return nil, true
			}
			combined := make([]string, 0, len(rest)+len(inputs))
			combined = append(combined, rest...)
			combined = append(combined, inputs...)
			return combined, false
		}
		// Empty input: the command runs without operands.
		return rest, false
	}
	if inputs, ok := findPipeOperands(pipedFrom); ok {
		// find prints the paths it visits: they are read the way find
		// -exec reads {}, as its starting points and name predicates.
		if repl != "" {
			for _, inp := range inputs {
				substituted := make([]string, len(rest))
				for i, tok := range rest {
					substituted[i] = strings.ReplaceAll(tok, repl, inp)
				}
				w.command(substituted, depth+1)
			}
			return nil, true
		}
		return append(slices.Clip(rest), inputs...), false
	}
	// A stage whose output the text does not show supplies the operands.
	w.unseen()
	w.unknown(pipedFrom)
	return rest, false
}

// findPipeOperands returns the paths a find stage piped into xargs prints,
// read as find -exec reads {}: its starting points (. when it names none)
// and name predicates. ok is false for a find whose output is not only the
// paths it visits (-printf, -ls, -exec and the like).
func findPipeOperands(producer []string) ([]string, bool) {
	if len(producer) == 0 || cwCommandName(producer[0]) != "find" {
		return nil, false
	}
	args := producer[1:]
	// The paths find prints lie in the trees under its starting points, which
	// the command is handed; a test such as -regex or -name '*.txt' only
	// narrows them, as -type does.
	for _, a := range args {
		switch a {
		case "-printf", "-fprintf", "-ls", "-fls", "-fprint", "-fprint0",
			"-exec", "-execdir", "-ok", "-okdir":
			return nil, false
		}
	}
	operands := findStartPaths(args)
	if len(operands) == 0 {
		operands = []string{"."}
	}
	return append(operands, findNamePredicates(args)...), true
}

func (w *cwWalker) flock(args []string, depth int) ([]string, bool) {
	opts, rest := readLeadingOptions(args, "wEc", []string{"timeout", "wait", "conflict-exit-code", "command", "start", "length"})
	for _, o := range opts {
		if o.name == "c" || o.name == "command" {
			w.script(o.value, depth+1)
			return nil, true
		}
	}
	if len(rest) == 0 {
		return nil, true
	}
	// The first operand is a lock file (created if absent) or a numeric fd.
	if !isAllDigits(rest[0]) {
		w.write(rest[0])
	}
	rest = rest[1:]
	if len(rest) == 0 {
		return nil, true
	}
	// `flock lockfile -c 'cmd'` places -c after the lock file operand.
	afterOpts, afterRest := readLeadingOptions(rest, "c", []string{"command"})
	for _, o := range afterOpts {
		if o.name == "c" || o.name == "command" {
			w.script(o.value, depth+1)
			return nil, true
		}
	}
	return afterRest, false
}

func (w *cwWalker) suLike(args []string, depth int) ([]string, bool) {
	const shortVals = "scugGw"
	longVals := []string{"shell", "command", "session-command", "user", "group", "supp-group", "whitelist-environment"}
	var extra []string
	userSeen := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			if i+1 < len(args) {
				return args[i+1:], false
			}
			return nil, true
		case a == "-":
			// Login shell shorthand (`su - user -c ...`).
		case strings.HasPrefix(a, "--"):
			name, value, hasValue := strings.Cut(a[2:], "=")
			if full, ok := resolveLong(name, longVals); ok {
				if !hasValue && i+1 < len(args) {
					value = args[i+1]
					i++
				}
				if full == "command" || full == "session-command" {
					w.script(value, depth+1)
					return nil, true
				}
			}
		case strings.HasPrefix(a, "-") && len(a) > 1:
			for j := 1; j < len(a); j++ {
				c := a[j]
				if strings.IndexByte(shortVals, c) >= 0 {
					value := a[j+1:]
					if value == "" && i+1 < len(args) {
						value = args[i+1]
						i++
					}
					if c == 'c' {
						w.script(value, depth+1)
						return nil, true
					}
					break
				}
			}
		default:
			if !userSeen {
				userSeen = true
			} else {
				extra = append(extra, a)
			}
		}
	}
	if len(extra) > 0 {
		w.unknown(extra)
	}
	return nil, true
}

// shellScriptArg returns the command string of sh -c and its relatives: the
// first operand after an option word that contains c, along with any trailing
// positional arguments passed to that script and the index of the script arg.
// shellReadsStdin reports a shell invocation without -c that reads its
// script from standard input: no script operand, -s, or a script operand
// naming standard input.
func shellReadsStdin(args []string) bool {
	ops := plainOperands(args, "oO", []string{"rcfile", "init-file"})
	if len(ops) == 0 {
		return true
	}
	switch ops[0] {
	case "-", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0":
		return true
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" || len(a) < 2 || a[0] != '-' && a[0] != '+' {
			return false
		}
		if strings.HasPrefix(a, "--") {
			if a == "--rcfile" || a == "--init-file" {
				i++
			}
			continue
		}
		if a[0] == '-' && strings.ContainsRune(a[1:], 's') {
			return true
		}
		if strings.ContainsAny(a[1:], "oO") {
			i++
		}
	}
	return false
}

func shellScriptArg(args []string) (script string, extra []string, scriptIdx int, ok bool) {
	cflag := false
	endOpts := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !endOpts {
			if a == "--" {
				endOpts = true
				continue
			}
			if a == "--command" && i+1 < len(args) {
				return args[i+1], args[i+2:], i + 1, true
			}
			if v, cut := strings.CutPrefix(a, "--command="); cut {
				return v, args[i+1:], i, true
			}
			if a == "--rcfile" || a == "--init-file" {
				i++
				continue
			}
			if strings.HasPrefix(a, "--") {
				// Long shell flags such as --norc, --noprofile, --login, --posix,
				// --rcfile=FILE take no separate word.
				continue
			}
			if (strings.HasPrefix(a, "-") || strings.HasPrefix(a, "+")) && len(a) > 1 {
				needsVal := false
				for j := 1; j < len(a); j++ {
					switch a[j] {
					case 'c':
						if a[0] == '-' {
							cflag = true
						}
					case 'o', 'O':
						needsVal = true
					}
				}
				if needsVal {
					i++
				}
				continue
			}
		}
		if cflag {
			return a, args[i+1:], i, true
		}
		return "", nil, -1, false
	}
	return "", nil, -1, false
}

func (w *cwWalker) env(args []string, argVals []cwWordVal, depth int) ([]string, bool) {
	chdir := func(dir string) {
		if cwOpaqueValue(argVals, dir) {
			w.cwd = cwOpaqueDir
		} else {
			w.cwd = joinDir(w.cwd, dir)
		}
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return args[i+1:], false
		case a == "--split-string":
			if i+1 < len(args) {
				w.script(strings.Join(args[i+1:], " "), depth+1)
			}
			return nil, true
		case strings.HasPrefix(a, "--split-string="):
			w.script(strings.Join(append([]string{strings.TrimPrefix(a, "--split-string=")}, args[i+1:]...), " "), depth+1)
			return nil, true
		case a == "--chdir":
			if i+1 < len(args) {
				chdir(args[i+1])
				i++
			}
		case strings.HasPrefix(a, "--chdir="):
			chdir(strings.TrimPrefix(a, "--chdir="))
		case a == "--unset":
			i++
		case strings.HasPrefix(a, "--"):
		case strings.HasPrefix(a, "-") && len(a) > 1:
		cluster:
			for j := 1; j < len(a); j++ {
				switch a[j] {
				case 'S':
					rest := args[i+1:]
					if j+1 < len(a) {
						rest = append([]string{a[j+1:]}, rest...)
					}
					if len(rest) > 0 {
						w.script(strings.Join(rest, " "), depth+1)
					}
					return nil, true
				case 'C':
					dir := a[j+1:]
					if dir == "" && i+1 < len(args) {
						i++
						dir = args[i]
					}
					chdir(dir)
					break cluster
				case 'u':
					if j == len(a)-1 && i+1 < len(args) {
						i++
					}
					break cluster
				}
			}
		case isAssignment(a):
			w.noteHomeAssignment(a)
		default:
			return args[i:], false
		}
	}
	return nil, true
}

func joinDir(cwd, dir string) string {
	if dir == "" || dir == "-" {
		return ""
	}
	if path.IsAbs(dir) || strings.HasPrefix(dir, "~") || strings.HasPrefix(dir, "$") || isWindowsAbs(dir) || cwd == "" {
		return dir
	}
	return path.Join(cwd, dir)
}

func (w *cwWalker) changeDir(args []string) {
	ops := plainOperands(args, "", nil)
	if len(ops) == 0 {
		// cd with no operand changes to HOME.
		w.cwd = "~"
		return
	}
	w.cwd = joinDir(w.cwd, ops[0])
}

// cwOption is one option read from a command's words.
type cwOption struct {
	name  string // short letter or long name without dashes
	value string
	long  bool
}

// readOptions splits words into options and operands the way GNU getopt
// reads them: options may follow operands, "--" ends options, a short
// letter in shortValues takes the rest of its word or the next word, and a
// long name in longValues takes "=value" or the next word. A long option
// may be abbreviated to a prefix of one name in longValues; other long
// options are read as flags or with their "=value".
func readOptions(args []string, shortValues string, longValues []string) (opts []cwOption, operands []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return opts, append(operands, args[i+1:]...)
		case strings.HasPrefix(a, "--"):
			name, value, hasValue := strings.Cut(a[2:], "=")
			if full, ok := resolveLong(name, longValues); ok {
				name = full
				if !hasValue && i+1 < len(args) {
					value = args[i+1]
					i++
				}
			}
			opts = append(opts, cwOption{name: name, value: value, long: true})
		case strings.HasPrefix(a, "-") && len(a) > 1:
			for j := 1; j < len(a); j++ {
				c := a[j]
				if strings.IndexByte(shortValues, c) >= 0 {
					value := a[j+1:]
					if value == "" && i+1 < len(args) {
						value = args[i+1]
						i++
					}
					opts = append(opts, cwOption{name: string(c), value: value})
					break
				}
				opts = append(opts, cwOption{name: string(c)})
			}
		default:
			operands = append(operands, a)
		}
	}
	return opts, operands
}

// resolveLong returns the name in names that long names exactly or
// abbreviates uniquely.
func resolveLong(long string, names []string) (string, bool) {
	match := ""
	for _, n := range names {
		if n == long {
			return n, true
		}
		if long != "" && strings.HasPrefix(n, long) {
			if match != "" {
				return "", false
			}
			match = n
		}
	}
	return match, match != ""
}

func plainOperands(args []string, shortValues string, longValues []string) []string {
	_, ops := readOptions(args, shortValues, longValues)
	return ops
}

// skipOptions returns the words after a wrapper's own leading options.
func skipOptions(args []string, shortValues string, longValues []string) []string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return args[i+1:]
		case strings.HasPrefix(a, "--"):
			name, _, hasValue := strings.Cut(a[2:], "=")
			if _, ok := resolveLong(name, longValues); ok && !hasValue {
				i++
			}
		case strings.HasPrefix(a, "-") && len(a) > 1:
			for j := 1; j < len(a); j++ {
				if strings.IndexByte(shortValues, a[j]) >= 0 {
					if j == len(a)-1 {
						i++
					}
					break
				}
			}
		case isAssignment(a):
		default:
			return args[i:]
		}
	}
	return nil
}

func hasOption(opts []cwOption, names ...string) bool {
	for _, o := range opts {
		for _, n := range names {
			if o.name == n {
				return true
			}
		}
	}
	return false
}

// copyLike reads cp, mv, install, ln and link. The destination is the
// -t/--target-directory value or the last operand; a file copied into a
// directory keeps its own name there, so each source's base name under the
// destination is a target too. mv removes its sources, and a link exposes
// its source under a new name, so those sources are targets as whole trees.
func (w *cwWalker) copyLike(name string, args []string) {
	shortValues := "tS"
	longValues := []string{"target-directory", "suffix"}
	switch name {
	case "install":
		shortValues = "tSmog"
		longValues = append(longValues, "mode", "owner", "group", "strip-program")
	case "cp":
		longValues = append(longValues, "sparse", "no-preserve")
	}
	opts, ops := readOptions(args, shortValues, longValues)
	linkMode := name == "ln" || name == "link"
	targetDir, hasTargetDir := "", false
	noTargetDir := false
	treeFlag := false
	boolLongs := []string{"no-target-directory", "link", "symbolic-link", "recursive", "archive", "directory"}
	for _, o := range opts {
		oname := o.name
		if o.long {
			if full, ok := resolveLong(oname, boolLongs); ok {
				oname = full
			}
		}
		switch {
		case oname == "t" || oname == "target-directory":
			targetDir, hasTargetDir = o.value, true
		case oname == "T" || oname == "no-target-directory":
			noTargetDir = true
		case name == "cp" && (oname == "s" || oname == "l" || oname == "link" || oname == "symbolic-link"):
			linkMode = true
		case oname == "r" || oname == "R" || oname == "a" || oname == "recursive" || oname == "archive":
			treeFlag = true
		case name == "install" && (oname == "d" || oname == "directory"):
			for _, op := range ops {
				w.write(op)
			}
			return
		}
	}
	// A destination that does not exist yet becomes the moved, linked or
	// recursively copied tree itself.
	treeDest := name == "mv" || linkMode || treeFlag
	writeDest := w.write
	if treeDest {
		writeDest = w.writeTree
	}
	var sources []string
	switch {
	case hasTargetDir:
		w.write(targetDir)
		sources = ops
		for _, src := range sources {
			w.join(targetDir, src, true)
		}
	case len(ops) >= 2:
		dest := ops[len(ops)-1]
		sources = ops[:len(ops)-1]
		writeDest(dest)
		if !noTargetDir {
			for _, src := range sources {
				w.join(dest, src, len(sources) > 1)
			}
		}
	case len(ops) == 1 && linkMode:
		// ln with one operand links it into the working directory.
		sources = ops
		w.write(path.Base(strings.ReplaceAll(ops[0], "\\", "/")))
	}
	for _, src := range sources {
		switch {
		case linkMode:
			// A link exposes its source under the new name; a later
			// write through the link changes the source.
			w.writeTree(src)
		case name == "mv":
			w.change(src)
		}
	}
}

func (w *cwWalker) allOperands(name string, args []string) {
	shortValues, longValues := "", []string(nil)
	switch name {
	case "mkfifo", "mknod":
		shortValues, longValues = "m", []string{"mode"}
	case "touch":
		shortValues, longValues = "drt", []string{"date", "reference", "time"}
	case "truncate":
		shortValues, longValues = "sr", []string{"size", "reference"}
	case "shred":
		shortValues, longValues = "ns", []string{"iterations", "size", "random-source"}
	case "setfacl":
		shortValues, longValues = "mMxX", []string{"modify", "modify-file", "remove", "remove-file", "set", "set-file"}
	}
	for _, op := range plainOperands(args, shortValues, longValues) {
		switch name {
		case "rm", "rmdir", "unlink", "shred", "chattr", "setfacl":
			w.change(op)
		default:
			w.write(op)
		}
	}
}

// modeLike reads chmod, chown and chgrp: the first operand is the mode or
// owner unless --reference names a file to copy it from.
func (w *cwWalker) modeLike(name string, args []string) {
	opts, ops := readOptions(args, "", []string{"reference", "from"})
	if name == "chmod" {
		// A symbolic mode starting with `-` (such as -x, -w, or -r,u+w) reads
		// as an option word to readOptions.
		_, ops = readOptions(args, "", []string{"reference"})
		var kept []string
		for _, a := range args {
			if a == "--" {
				break
			}
			if strings.HasPrefix(a, "-") && len(a) > 1 && strings.Trim(a[1:], "rwxXstugoa,+=-") == "" {
				kept = append(kept, a)
			}
		}
		if len(kept) > 0 {
			ops = append([]string{kept[0]}, ops...)
		}
	}
	if !hasOption(opts, "reference") && len(ops) > 0 {
		ops = ops[1:]
	}
	for _, op := range ops {
		w.change(op)
	}
}

func (w *cwWalker) operandsAfterOptions(args []string, shortValues string, longValues []string) {
	for _, op := range plainOperands(args, shortValues, longValues) {
		w.write(op)
	}
}

// optionTarget adds the value of an output option as a target.
func (w *cwWalker) optionTarget(args []string, short string, long []string, otherShortValues string, otherLong []string) {
	opts, _ := readOptions(args, short+otherShortValues, append(append([]string(nil), long...), otherLong...))
	for _, o := range opts {
		if o.name == short || containsString(long, o.name) {
			w.write(o.value)
		}
	}
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// sed edits its file operands when -i or --in-place is given. The script is
// the first operand unless -e or -f supplied it.
func (w *cwWalker) sed(args []string) {
	inPlace, scripted := false, false
	var ops, scripts, scriptFiles []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			ops = append(ops, args[i+1:]...)
			i = len(args)
		case strings.HasPrefix(a, "--"):
			name, _, hasValue := strings.Cut(a[2:], "=")
			full, _ := resolveLong(name, []string{"in-place", "expression", "file", "line-length", "debug", "follow-symlinks", "null-data", "zero-terminated", "posix", "quiet", "silent", "regexp-extended", "sandbox", "separate", "unbuffered", "help", "version"})
			switch full {
			case "in-place":
				inPlace = true
			case "expression", "file":
				scripted = true
				value := ""
				if hasValue {
					_, value, _ = strings.Cut(a, "=")
				} else if i+1 < len(args) {
					i++
					value = args[i]
				}
				if full == "file" {
					scriptFiles = append(scriptFiles, value)
				} else {
					scripts = append(scripts, value)
				}
			case "line-length":
				if !hasValue {
					i++
				}
			}
		case strings.HasPrefix(a, "-") && len(a) > 1:
		cluster:
			for j := 1; j < len(a); j++ {
				switch a[j] {
				case 'i':
					inPlace = true
					break cluster // the rest is the backup suffix
				case 'e', 'f':
					scripted = true
					value := a[j+1:]
					if value == "" && i+1 < len(args) {
						i++
						value = args[i]
					}
					if a[j] == 'f' {
						scriptFiles = append(scriptFiles, value)
					} else {
						scripts = append(scripts, value)
					}
					break cluster
				case 'l':
					if j == len(a)-1 {
						i++
					}
					break cluster
				}
			}
		default:
			ops = append(ops, a)
		}
	}
	if !scripted && len(ops) > 0 {
		scripts = append(scripts, ops[0])
		ops = ops[1:]
	}
	for _, script := range scripts {
		w.sedScript(script)
	}
	for _, f := range scriptFiles {
		texts, ok := w.programFrom(f)
		for _, text := range texts {
			w.sedScript(text)
		}
		if !ok {
			// A script file may hold w or e commands the text does not
			// show; like any program file, the paths it is handed are
			// possible targets.
			w.partial = true
			for _, op := range ops {
				w.possibly(op)
			}
		}
	}
	if !inPlace {
		return
	}
	for _, op := range ops {
		w.write(op)
	}
}

// sedScript scans a sed script for w/W commands, s/.../.../w flags (with any
// delimiter and flag order), and GNU sed e commands / s/.../.../e flags.
func (w *cwWalker) sedScript(script string) {
	execSeen := false
	readFilename := func(pos int) int {
		start := pos
		for pos < len(script) && script[pos] != '\n' && script[pos] != ';' && script[pos] != '}' {
			pos++
		}
		if f := strings.TrimSpace(script[start:pos]); f != "" && f != "/dev/stdout" && f != "/dev/stderr" {
			w.write(f)
		}
		return pos
	}
	skipDelimited := func(pos int, delim byte) int {
		inClass := false
		for pos < len(script) {
			c := script[pos]
			if c == '\\' && pos+1 < len(script) {
				pos += 2
				continue
			}
			if c == '[' && !inClass {
				inClass = true
			} else if c == ']' && inClass {
				inClass = false
			} else if c == delim && !inClass {
				return pos + 1
			}
			pos++
		}
		return pos
	}
	for i := 0; i < len(script); {
		c := script[i]
		// Skip whitespace, separators, addresses, and negation.
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ';' || c == '{' || c == '}' || c == '!' || c == ',' || c == '+' || c == '~' || c == '$' || (c >= '0' && c <= '9') {
			i++
			continue
		}
		if c == '#' {
			for i < len(script) && script[i] != '\n' {
				i++
			}
			continue
		}
		if c == '/' {
			i = skipDelimited(i+1, '/')
			for i < len(script) && (script[i] == 'I' || script[i] == 'M') {
				i++
			}
			continue
		}
		if c == '\\' && i+1 < len(script) {
			delim := script[i+1]
			i = skipDelimited(i+2, delim)
			for i < len(script) && (script[i] == 'I' || script[i] == 'M') {
				i++
			}
			continue
		}
		switch c {
		case 's', 'y':
			cmd := c
			i++
			if i >= len(script) || script[i] == '\n' {
				continue
			}
			delim := script[i]
			i = skipDelimited(i+1, delim)
			i = skipDelimited(i, delim)
			if cmd == 's' {
				for i < len(script) && script[i] != '\n' && script[i] != ';' && script[i] != '}' {
					switch script[i] {
					case 'w', 'W':
						i = readFilename(i + 1)
					case 'e':
						execSeen = true
						i++
					default:
						i++
					}
				}
			}
		case 'w', 'W':
			i = readFilename(i + 1)
		case 'e':
			if i+1 == len(script) || script[i+1] == ' ' || script[i+1] == '\t' || script[i+1] == '\n' || script[i+1] == ';' || script[i+1] == '}' {
				execSeen = true
			}
			for i < len(script) && script[i] != '\n' && script[i] != ';' && script[i] != '}' {
				i++
			}
		case 'a', 'i', 'c', 'r', 'R', 'b', 't', 'T', ':':
			for i < len(script) && script[i] != '\n' {
				i++
			}
		default:
			i++
		}
	}
	if execSeen {
		w.scriptWords(script)
	}
}

// perlLike reads perl and ruby: -i edits the file operands in place; other
// scripts may write any file, so their operands are possible targets.
func (w *cwWalker) perlLike(args []string) {
	inPlace, scripted := false, false
	var ops []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			ops = append(ops, args[i+1:]...)
			i = len(args)
		case strings.HasPrefix(a, "-") && len(a) > 1 && !strings.HasPrefix(a, "--"):
		cluster:
			for j := 1; j < len(a); j++ {
				switch a[j] {
				case 'i':
					inPlace = true
					break cluster
				case 'e', 'E':
					scripted = true
					if j == len(a)-1 && i+1 < len(args) {
						w.scriptWords(args[i+1])
						i++
					} else {
						w.scriptWords(a[j+1:])
					}
					break cluster
				case 'I', 'M', 'm', 'x', 'C', 'r':
					break cluster
				}
			}
		case strings.HasPrefix(a, "--"):
		default:
			ops = append(ops, a)
		}
	}
	if !scripted && len(ops) > 0 {
		w.possibly(ops[0])
		ops = ops[1:]
	}
	for _, op := range ops {
		if inPlace {
			w.write(op)
		} else {
			w.possibly(op)
		}
	}
}

// programFrom reads the program a command takes from the file named f. A
// program read from standard input is the echo or printf text piped in, or
// the heredoc text; ok is true when that text is all of it. A program read
// from standard input the text does not supply, or from a process
// substitution or other descriptor, is not seen. A program in a named file
// is a program file, as ./script is: ok is false and nothing is reported
// here.
func (w *cwWalker) programFrom(f string) (texts []string, ok bool) {
	switch f {
	case "-", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0":
		if len(w.curPipe) > 0 {
			lits, lok := pipedLiteralWords(cwWordStrings(w.curPipe))
			if lok && !w.pipedDynamic && !w.stdinUnknown {
				return lits, true
			}
			w.unseen()
			return lits, false
		}
		if w.stdin != nil {
			if w.stdin.dynamic {
				w.unseen()
			}
			return []string{w.stdin.text}, !w.stdin.dynamic
		}
		w.unseen()
		return nil, false
	}
	if strings.HasPrefix(f, "<(") || strings.HasPrefix(f, "/dev/fd/") || strings.HasPrefix(f, "/proc/") {
		w.unseen()
	}
	return nil, false
}

// scriptWords adds the path-like words of an interpreter's script text as
// possible targets.
func (w *cwWalker) scriptWords(text string) {
	for _, f := range strings.FieldsFunc(text, func(r rune) bool {
		return !strings.ContainsRune("./~_-${}\\", r) && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9')
	}) {
		if strings.ContainsAny(f, "./\\") {
			w.possibly(f)
		}
	}
}

// awk edits its files with -i inplace (gawk); a script that redirects
// output or runs a command may write files named in the script, in -v
// assignments, or in its operands.
func (w *cwWalker) awk(args []string) {
	opts, ops := readOptions(args, "fvFiEel", []string{"file", "assign", "field-separator", "include", "load", "exec", "source"})
	inPlace, scripted, mayWrite := false, false, false
	var assigned []string
	for _, o := range opts {
		switch o.name {
		case "i", "include":
			base := path.Base(o.value)
			if base == "inplace" || base == "inplace.awk" {
				inPlace = true
			}
		case "v", "assign":
			if _, val, ok := strings.Cut(o.value, "="); ok && val != "" {
				assigned = append(assigned, val)
			}
		case "f", "file", "E", "exec":
			scripted = true
			mayWrite = true
			texts, _ := w.programFrom(o.value)
			for _, text := range texts {
				w.scriptWords(text)
			}
		case "e", "source":
			scripted = true
			if strings.ContainsAny(o.value, ">|") || strings.Contains(o.value, "system") {
				mayWrite = true
				w.scriptWords(o.value)
			}
		}
	}
	if !scripted && len(ops) > 0 {
		if strings.ContainsAny(ops[0], ">|") || strings.Contains(ops[0], "system") {
			mayWrite = true
			w.scriptWords(ops[0])
		}
		ops = ops[1:]
	}
	if inPlace {
		for _, op := range ops {
			w.write(op)
		}
		return
	}
	if mayWrite {
		for _, v := range assigned {
			w.possibly(v)
		}
		for _, op := range ops {
			w.possibly(op)
		}
	}
}

func (w *cwWalker) yq(args []string) {
	opts, ops := readOptions(args, "oIpe", []string{"output-format", "indent", "input-format", "expression", "front-matter"})
	if !hasOption(opts, "i", "inplace", "in-place") {
		return
	}
	if len(ops) > 0 && !hasOption(opts, "e", "expression") {
		ops = ops[1:]
	}
	for _, op := range ops {
		w.write(op)
	}
}

// patch writes the file it is given as its first operand, -o, or inside -d.
// Without an explicit target file or -o/--output, patch reads its target names
// from the diff on input and reports a partial check.
func (w *cwWalker) patch(args []string) {
	opts, ops := readOptions(args, "oipdDrBYzVgF", []string{"output", "input", "strip", "directory", "ifdef", "reject-file", "prefix", "basename-prefix", "suffix", "version-control", "get", "fuzz"})
	hasDir := false
	hasOutput := false
	for _, o := range opts {
		switch o.name {
		case "o", "output", "r", "reject-file":
			hasOutput = hasOutput || o.name == "o" || o.name == "output"
			w.write(o.value)
		case "d", "directory":
			hasDir = true
			w.cwd = joinDir(w.cwd, o.value)
			w.writeTree(o.value)
		}
	}
	if len(ops) > 0 {
		w.write(ops[0])
	} else {
		if !hasDir && w.cwd != "" {
			w.writeTree(w.cwd)
		}
		// Without -o, the patched file names come from the patch on input.
		if !hasOutput {
			w.unseen()
		}
	}
}

// remoteCopy reads rsync and scp: the last operand is the destination unless
// it names a remote host.
func (w *cwWalker) remoteCopy(name string, args []string) {
	shortValues, longValues := "Be@TfM", []string{"rsh", "exclude", "include", "filter", "files-from", "exclude-from", "include-from", "log-file", "backup-dir", "suffix", "temp-dir", "partial-dir", "compare-dest", "copy-dest", "link-dest", "chmod", "chown", "password-file", "port", "out-format", "max-size", "min-size", "timeout", "contimeout", "rsync-path", "bwlimit", "only-write-batch", "write-batch", "read-batch", "usermap", "groupmap", "info", "debug", "protocol", "iconv", "sockopts", "skip-compress", "max-delete", "block-size", "checksum-choice", "compress-choice", "compress-level", "modify-window", "outbuf", "stop-after", "stop-at", "address", "remote-option", "copy-as"}
	if name == "scp" {
		shortValues, longValues = "cDFiJloPS", nil
	}
	opts, ops := readOptions(args, shortValues, longValues)
	removeSource := false
	for _, o := range opts {
		switch {
		case o.name == "log-file" || o.name == "only-write-batch" || o.name == "write-batch":
			w.write(o.value)
		case o.name == "backup-dir":
			w.writeTree(o.value)
		case o.long && strings.HasPrefix("remove-source-files", o.name) && len(o.name) >= 7:
			removeSource = true
		}
	}
	if len(ops) < 2 {
		return
	}
	dest := ops[len(ops)-1]
	if isRemoteSpec(dest) {
		return
	}
	w.writeTree(dest)
	for _, src := range ops[:len(ops)-1] {
		if !strings.HasSuffix(src, "/") {
			w.join(dest, src, len(ops) > 2)
		}
	}
	if removeSource {
		for _, src := range ops[:len(ops)-1] {
			w.change(src)
		}
	}
}

// isRemoteSpec reports an rsync or scp operand naming another host:
// host:path, user@host:path or rsync://. Windows drive letters (C:\...) are
// local paths, not remote specs.
func isRemoteSpec(s string) bool {
	if isWindowsAbs(s) {
		return false
	}
	if strings.Contains(s, "://") {
		return true
	}
	colon := strings.IndexByte(s, ':')
	slash := strings.IndexByte(s, '/')
	return colon > 0 && (slash < 0 || colon < slash)
}

// urlDownloadBasename extracts the local filename curl -O or wget derives
// from a URL's path component.
func urlDownloadBasename(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Path == "" || strings.HasSuffix(u.Path, "/") {
		return ""
	}
	base := path.Base(u.Path)
	if base == "" || base == "." || base == "/" {
		return ""
	}
	return base
}

func joinOutputPath(dir, target string) string {
	if dir == "" || path.IsAbs(target) || strings.HasPrefix(target, "~") || strings.HasPrefix(target, "$") || isWindowsAbs(target) {
		return target
	}
	return path.Join(dir, target)
}

// curl writes -o/--output files, -O/--remote-name files, files under
// --output-dir, and the files named by --dump-header, --cookie-jar, --trace
// and --stderr.
func (w *cwWalker) curl(args []string) {
	opts, ops := readOptions(args, "AbcCdDeEFHKmoPQrtTuUwxXyYz", []string{"output", "output-dir", "dump-header", "cookie-jar", "trace", "trace-ascii", "stderr", "etag-save", "hsts", "alt-svc", "data", "data-binary", "data-raw", "data-urlencode", "header", "user-agent", "referer", "url", "user", "request", "proxy", "config", "cookie", "form", "upload-file", "write-out", "max-time", "connect-timeout", "range", "continue-at", "cert", "key", "cacert", "resolve", "connect-to", "time-cond", "telnet-option", "quote", "proxy-user", "speed-limit", "speed-time", "ftp-port"})
	outputDir := ""
	remoteName := false
	var outputFiles, urls []string
	for _, o := range opts {
		switch o.name {
		case "o", "output":
			if o.value != "-" {
				outputFiles = append(outputFiles, o.value)
			}
		case "D", "dump-header", "c", "cookie-jar", "trace", "trace-ascii", "stderr", "etag-save", "hsts", "alt-svc":
			if o.value != "-" {
				w.write(o.value)
			}
		case "output-dir":
			outputDir = o.value
		case "O", "remote-name", "remote-name-all":
			remoteName = true
		case "url":
			urls = append(urls, o.value)
		case "K", "config":
			// A config file holds options, such as output, that the text
			// does not show.
			w.unseen()
		}
	}
	if outputDir != "" {
		w.writeTree(outputDir)
	}
	for _, f := range outputFiles {
		w.write(joinOutputPath(outputDir, f))
	}
	if remoteName {
		urls = append(urls, ops...)
		for _, raw := range urls {
			if base := urlDownloadBasename(raw); base != "" {
				w.write(joinOutputPath(outputDir, base))
			}
		}
	}
}

// cwOptionTable describes a download utility's options for reading its
// dynamic words.
type cwOptionTable struct {
	shortValues string
	longValues  []string
	// safeShort and safeLong are value options whose value is data the
	// utility sends or a file it reads (a header, a user agent, form data):
	// an opaque value there that bash does not split names no file it
	// writes.
	safeShort string
	safeLong  []string
	// operandsWritten reports options under which the utility writes each
	// operand's base name.
	operandsWritten func(opts []cwOption) bool
}

var curlOptionTable = cwOptionTable{
	shortValues: "AbcCdDeEFHKmoPQrtTuUwxXyYz",
	longValues:  []string{"output", "output-dir", "dump-header", "cookie-jar", "trace", "trace-ascii", "stderr", "etag-save", "hsts", "alt-svc", "data", "data-binary", "data-raw", "data-urlencode", "header", "user-agent", "referer", "url", "user", "request", "proxy", "config", "cookie", "form", "upload-file", "write-out", "max-time", "connect-timeout", "range", "continue-at", "cert", "key", "cacert", "resolve", "connect-to", "time-cond", "telnet-option", "quote", "proxy-user", "speed-limit", "speed-time", "ftp-port"},
	safeShort:   "AbCdeEFHmPQrtTuUxXyYz",
	safeLong:    []string{"data", "data-binary", "data-raw", "data-urlencode", "header", "user-agent", "referer", "user", "request", "proxy", "cookie", "form", "upload-file", "max-time", "connect-timeout", "range", "continue-at", "cert", "key", "cacert", "resolve", "connect-to", "time-cond", "telnet-option", "quote", "proxy-user", "speed-limit", "speed-time", "ftp-port"},
	operandsWritten: func(opts []cwOption) bool {
		return hasOption(opts, "O", "remote-name", "remote-name-all")
	},
}

var wgetOptionTable = cwOptionTable{
	shortValues: "OoaPetTwQiBUlARDIX",
	longValues:  []string{"output-document", "output-file", "append-output", "directory-prefix", "execute", "tries", "timeout", "wait", "quota", "input-file", "base", "user-agent", "level", "accept", "reject", "domains", "include-directories", "exclude-directories", "header", "post-data", "post-file", "body-data", "body-file", "method", "save-cookies", "load-cookies", "user", "password", "referer", "warc-file"},
	safeShort:   "tTwQBUlARDIX",
	safeLong:    []string{"tries", "timeout", "wait", "quota", "base", "user-agent", "level", "accept", "reject", "domains", "include-directories", "exclude-directories", "header", "post-data", "post-file", "body-data", "body-file", "method", "load-cookies", "user", "password", "referer"},
	operandsWritten: func(opts []cwOption) bool {
		return !hasOption(opts, "O", "output-document", "spider")
	},
}

// markDynamicDownloadArgs reads the dynamic words of curl or wget. Each is a
// possible target, as with any writer. An opaque word is a write the text
// does not show unless it is one word that is the value of a safe option
// (curl -H "Authorization: Bearer $(cmd)"), or one operand that starts with
// literal text other than a dash while operands are not written (curl
// "https://host/$(cmd)").
func (w *cwWalker) markDynamicDownloadArgs(argVals []cwWordVal, t cwOptionTable) {
	const (
		roleOperand = iota
		roleSafe
		roleUnsafe
	)
	role := make([]int, len(argVals))
	for i := 0; i < len(argVals); i++ {
		a := argVals[i].val
		switch {
		case a == "--":
			i = len(argVals)
		case strings.HasPrefix(a, "--"):
			name, _, hasEq := strings.Cut(a[2:], "=")
			full, ok := resolveLong(name, t.longValues)
			role[i] = roleUnsafe
			if !ok {
				continue
			}
			safe := roleUnsafe
			if containsString(t.safeLong, full) {
				safe = roleSafe
			}
			if hasEq {
				role[i] = safe
			} else if i+1 < len(argVals) {
				i++
				role[i] = safe
			}
		case strings.HasPrefix(a, "-") && len(a) > 1:
			role[i] = roleUnsafe
			for j := 1; j < len(a); j++ {
				c := a[j]
				if strings.IndexByte(t.shortValues, c) < 0 {
					continue
				}
				safe := roleUnsafe
				if strings.IndexByte(t.safeShort, c) >= 0 {
					safe = roleSafe
				}
				if j+1 < len(a) {
					role[i] = safe
				} else if i+1 < len(argVals) {
					i++
					role[i] = safe
				}
				break
			}
		}
	}
	written := t.operandsWritten(mustReadOptions(cwWordStrings(argVals), t.shortValues, t.longValues))
	for i, av := range argVals {
		if !av.dynamic || av.procSubst {
			continue
		}
		w.recordDynamicWord(av)
		if !av.opaque {
			continue
		}
		switch {
		case av.split, role[i] == roleUnsafe:
			w.unseen()
		case role[i] == roleOperand && (written || cwMayBeOption(av)):
			w.unseen()
		}
	}
}

func (w *cwWalker) wget(args []string) {
	opts, ops := readOptions(args, "OoaPetTwQiBUlARDIX", []string{"output-document", "output-file", "append-output", "directory-prefix", "execute", "tries", "timeout", "wait", "quota", "input-file", "base", "user-agent", "level", "accept", "reject", "domains", "include-directories", "exclude-directories", "header", "post-data", "post-file", "body-data", "body-file", "method", "save-cookies", "load-cookies", "user", "password", "referer", "warc-file"})
	dirPrefix := ""
	hasOutputDoc, spider := false, false
	for _, o := range opts {
		switch o.name {
		case "O", "output-document":
			hasOutputDoc = true
			if o.value != "-" {
				w.write(o.value)
			}
		case "o", "output-file", "a", "append-output", "save-cookies":
			if o.value != "-" {
				w.write(o.value)
			}
		case "P", "directory-prefix":
			dirPrefix = o.value
			w.writeTree(o.value)
		case "spider":
			spider = true
		case "e", "execute", "i", "input-file":
			// A wgetrc command (output_document=FILE) or a list of URLs
			// whose files the text does not show.
			w.unseen()
		}
	}
	if !hasOutputDoc && !spider {
		for _, raw := range ops {
			if base := urlDownloadBasename(raw); base != "" {
				w.write(joinOutputPath(dirPrefix, base))
			}
		}
	}
}

// tar writes into -C/--directory (or cwd) when it extracts, and writes the -f
// archive when it creates or appends. The first word may be an old-style
// letter bundle without a dash, whose value letters take the following
// words in order.
func (w *cwWalker) tar(args []string) {
	const valueLetters = "fCTXbgKNVIHFL"
	longValues := []string{"file", "directory", "files-from", "exclude-from", "blocking-factor", "listed-incremental", "starting-file", "newer", "label", "use-compress-program", "format", "exclude", "transform", "owner", "group", "mode", "mtime", "to-command", "info-script", "new-volume-script", "volno-file", "index-file", "checkpoint-action", "suffix", "tape-length"}
	var bundleOpts []cwOption
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		letters := args[0]
		rest := args[1:]
		for i := 0; i < len(letters); i++ {
			o := cwOption{name: string(letters[i])}
			if strings.IndexByte(valueLetters, letters[i]) >= 0 && len(rest) > 0 {
				o.value = rest[0]
				rest = rest[1:]
			}
			bundleOpts = append(bundleOpts, o)
		}
		args = rest
	}
	opts, ops := readOptions(args, valueLetters, longValues)
	opts = append(bundleOpts, opts...)
	modeLongs := []string{"extract", "get", "create", "append", "update", "catenate", "concatenate", "delete", "list", "diff", "compare", "to-stdout"}
	extract, create, toStdout := false, false, false
	extractDir := ""
	for _, o := range opts {
		oname := o.name
		if o.long {
			if full, ok := resolveLong(oname, modeLongs); ok {
				oname = full
			}
		}
		switch oname {
		case "x", "extract", "get":
			extract = true
		case "c", "create", "r", "append", "u", "update", "A", "catenate", "concatenate", "delete":
			create = true
		case "O", "to-stdout":
			toStdout = true
		case "C", "directory":
			extractDir = o.value
		case "to-command", "F", "info-script", "new-volume-script", "I", "use-compress-program":
			w.unknown([]string{o.value})
		}
	}
	for _, o := range opts {
		switch o.name {
		case "C", "directory":
			if extract && !toStdout {
				w.writeTree(o.value)
			}
		case "f", "file":
			if create && o.value != "-" {
				w.write(o.value)
			}
		}
	}
	if extract && !toStdout {
		if extractDir == "" && w.cwd != "" {
			w.writeTree(w.cwd)
		}
		for _, member := range ops {
			w.write(joinOutputPath(extractDir, member))
		}
	}
}

// unzip writes into -d (or cwd) unless listing/testing/writing to stdout.
func (w *cwWalker) unzip(args []string) {
	listOrStdout := false
	destDir := ""
	var ops []string
	exclusions := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-x" {
			exclusions = true
			continue
		}
		if a == "-d" {
			if i+1 < len(args) {
				i++
				destDir = args[i]
			}
			continue
		}
		if strings.HasPrefix(a, "-d") && len(a) > 2 {
			destDir = a[2:]
			continue
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			if strings.ContainsAny(a[1:], "lZtpcv") {
				listOrStdout = true
			}
			continue
		}
		if !exclusions {
			ops = append(ops, a)
		}
	}
	if listOrStdout {
		return
	}
	if destDir != "" {
		w.writeTree(destDir)
	} else if w.cwd != "" {
		w.writeTree(w.cwd)
	}
	// ops[0] is the archive; subsequent operands select members to extract.
	if len(ops) > 1 {
		for _, member := range ops[1:] {
			w.write(joinOutputPath(destDir, member))
		}
	}
}

// findStartPaths returns the starting paths before find's first expression
// predicate, skipping leading -H/-L/-P/-O/-D flags.
func findStartPaths(args []string) []string {
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "-H" || a == "-L" || a == "-P" || strings.HasPrefix(a, "-O") {
			i++
			continue
		}
		if a == "-D" && i+1 < len(args) {
			i += 2
			continue
		}
		break
	}
	var paths []string
	for ; i < len(args); i++ {
		p := args[i]
		if strings.HasPrefix(p, "-") || p == "(" || p == "!" {
			break
		}
		paths = append(paths, p)
	}
	return paths
}

// findNamePredicates extracts literal or path-shaped targets named by
// -name/-iname/-path/-ipath/-wholename/-iwholename predicates.
func findNamePredicates(args []string) []string {
	var preds []string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename":
			if i+1 < len(args) {
				preds = append(preds, args[i+1])
				i++
			}
		}
	}
	return preds
}

// find writes only through actions that delete or print to a file, or that
// run a command.
func (w *cwWalker) find(args []string, depth int) {
	starts := findStartPaths(args)
	preds := findNamePredicates(args)
	for i, a := range args {
		switch a {
		case "-delete":
			for _, p := range starts {
				w.change(p)
			}
			for _, p := range preds {
				w.change(p)
			}
		case "-fprint", "-fprint0", "-fprintf", "-fls":
			if i+1 < len(args) {
				w.write(args[i+1])
			}
		case "-exec", "-execdir", "-ok", "-okdir":
			end := i + 1
			for end < len(args) && args[end] != ";" && args[end] != "+" && args[end] != `\;` {
				end++
			}
			execCmd := args[i+1 : end]
			w.command(execCmd, depth+1)
			// {} stands for every file find visits under its start paths or
			// matching predicates.
			hasPlaceholder := false
			for _, tok := range execCmd {
				if strings.Contains(tok, "{}") {
					hasPlaceholder = true
					break
				}
			}
			if hasPlaceholder {
				for _, pred := range preds {
					substituted := make([]string, len(execCmd))
					for k, tok := range execCmd {
						substituted[k] = strings.ReplaceAll(tok, "{}", pred)
					}
					w.command(substituted, depth+1)
				}
			}
			for _, p := range starts {
				w.possiblyTree(p)
			}
		}
	}
}

func (w *cwWalker) unknownWords(words []cwWordVal) {
	for _, wv := range words {
		if wv.dynamic && !wv.procSubst {
			w.recordDynamicWord(wv)
		}
	}
	w.unknown(cwWordStrings(words))
}

// unknown treats every operand and option value of a command whose effect
// the text cannot show as a possible target.
func (w *cwWalker) unknown(args []string) {
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			if _, v, ok := strings.Cut(a, "="); ok {
				w.possibly(v)
				if strings.ContainsAny(v, " '\"(),;=") {
					w.scriptWords(v)
				}
			}
			continue
		}
		w.possibly(a)
		if strings.ContainsAny(a, " '\"(),;=") {
			// Inline program text, such as python -c or node -e: the
			// paths it names are possible targets.
			w.scriptWords(a)
		}
	}
}

// gitHooksTarget is the path a core.hooksPath change replaces: Git runs hooks
// from the configured directory instead of .git/hooks.
const gitHooksTarget = ".git/hooks/"

func isDangerousGitConfigKey(key string) bool {
	lk := strings.ToLower(strings.TrimSpace(key))
	if strings.HasPrefix(lk, "alias.") {
		return true
	}
	switch lk {
	case "core.pager", "core.sshcommand", "core.fsmonitor", "core.editor",
		"core.askpass", "credential.helper", "diff.external", "sequence.editor",
		"gpg.program":
		return true
	}
	return false
}

// gitWords reads git's global options, including -C, -c and --config-env, and
// dispatches subcommands. Subcommands that can write files or run configured
// helpers (checkout, restore, apply, reset, stash, worktree, and any unknown
// subcommand/alias) are never silently treated as harmless.
func (w *cwWalker) gitWords(wordVals []cwWordVal, depth int) {
	if len(wordVals) <= 1 {
		return
	}
	argVals := wordVals[1:]
	args := cwWordStrings(argVals)
	dangerousConfig := false
	i := 0
	for ; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-C" && i+1 < len(args):
			switch {
			case argVals[i+1].opaque:
				w.cwd = cwOpaqueDir
			case argVals[i+1].dynamic:
				w.recordDynamicWord(argVals[i+1])
			default:
				w.cwd = joinDir(w.cwd, args[i+1])
			}
			i++
		case strings.HasPrefix(a, "-C") && len(a) > 2:
			if argVals[i].opaque {
				w.cwd = cwOpaqueDir
			} else {
				w.cwd = joinDir(w.cwd, a[2:])
			}
		case (a == "-c" || a == "--config-env") && i+1 < len(args):
			kv := args[i+1]
			if w.handleGitConfigOverride(kv, depth) || argVals[i+1].opaque {
				// An opaque setting may run a command (core.pager,
				// alias.*) the text does not show.
				dangerousConfig = true
			}
			if argVals[i+1].opaque {
				w.unseen()
			}
			i++
		case strings.HasPrefix(a, "-c") && len(a) > 2:
			if w.handleGitConfigOverride(a[2:], depth) || argVals[i].opaque {
				dangerousConfig = true
			}
			if argVals[i].opaque {
				w.unseen()
			}
		case strings.HasPrefix(a, "--config-env="):
			if w.handleGitConfigOverride(strings.TrimPrefix(a, "--config-env="), depth) || argVals[i].opaque {
				dangerousConfig = true
			}
			if argVals[i].opaque {
				w.unseen()
			}
		case (a == "--git-dir" || a == "--work-tree" || a == "--namespace" || a == "--super-prefix" || a == "--attr-source") && i+1 < len(args):
			i++
		case a == "--exec-path" && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-"):
			i++
		case strings.HasPrefix(a, "-"):
		default:
			goto sub
		}
	}
	return
sub:
	sub, rest := args[i], args[i+1:]
	restVals := argVals[i+1:]
	if dangerousConfig {
		w.unknownWords(restVals)
	}
	if argVals[i].opaque {
		// A subcommand or global option the text does not show.
		w.unseen()
	}
	switch sub {
	case "config":
		w.gitConfig(rest)
		if cwAnyDynamic(restVals) {
			w.markDynamicWriterArgs(restVals)
		}
	case "mv":
		_, ops := readOptions(rest, "", nil)
		if len(ops) >= 2 {
			dest := ops[len(ops)-1]
			w.writeTree(dest)
			for _, src := range ops[:len(ops)-1] {
				w.change(src)
				w.join(dest, src, len(ops) > 2)
			}
		}
		w.markDynamicWriterArgs(restVals)
	case "rm":
		_, ops := readOptions(rest, "", []string{"pathspec-from-file"})
		for _, op := range ops {
			w.change(op)
		}
		w.markDynamicWriterArgs(restVals)
	case "clone", "init":
		opts, ops := readOptions(rest, "obcuj", []string{"origin", "branch", "config", "upload-pack", "reference", "reference-if-able", "separate-git-dir", "depth", "shallow-since", "shallow-exclude", "template", "jobs", "server-option", "filter", "bundle-uri", "ref-format", "object-format", "initial-branch"})
		if sub == "clone" {
			for _, o := range opts {
				if o.name == "c" || o.name == "config" {
					if key, _, ok := strings.Cut(o.value, "="); ok && strings.EqualFold(strings.TrimSpace(key), "core.hooksPath") {
						w.write(gitHooksTarget)
					}
					w.handleGitConfigOverride(o.value, depth)
				}
			}
		}
		want := 2
		if sub == "init" {
			want = 1
		}
		if len(ops) >= want {
			w.writeTree(ops[want-1])
		}
		w.markDynamicWriterArgs(restVals)
	case "diff", "show", "log", "whatchanged", "range-diff", "diff-tree", "diff-index", "diff-files":
		// Commands that take the diff options write --output's file.
		opts, _ := readOptions(rest, "", []string{"output"})
		for _, o := range opts {
			if o.name == "output" {
				w.write(o.value)
			}
		}
		// An opaque word may be --output or its value.
		w.markOpaqueOptionWords(restVals)
	case "archive":
		opts, _ := readOptions(rest, "o", []string{"output", "format", "prefix", "remote", "exec"})
		for _, o := range opts {
			if o.name == "o" || o.name == "output" {
				w.write(o.value)
			}
		}
		w.markDynamicWriterArgs(restVals)
	case "format-patch":
		opts, _ := readOptions(rest, "o", []string{"output-directory"})
		for _, o := range opts {
			if o.name == "o" || o.name == "output-directory" {
				w.writeTree(o.value)
			}
		}
		w.markDynamicWriterArgs(restVals)
	case "checkout":
		w.gitCheckout(rest)
		w.markDynamicWriterArgs(restVals)
	case "restore":
		w.gitRestore(rest)
		w.markDynamicWriterArgs(restVals)
	case "apply":
		w.gitApply(rest)
		w.markDynamicWriterArgs(restVals)
	case "reset":
		w.unknownWords(restVals)
	case "stash":
		w.gitStash(rest, restVals)
	case "worktree":
		w.gitWorktree(rest, restVals)
	case "status", "rev-parse", "rev-list", "ls-files", "ls-tree", "ls-remote",
		"cat-file", "describe", "shortlog", "blame", "annotate", "grep", "reflog",
		"for-each-ref", "name-rev", "merge-base", "check-ignore", "check-attr",
		"var", "help", "version", "count-objects", "verify-commit", "verify-tag",
		"symbolic-ref", "show-ref", "show-branch", "cherry",
		"commit", "add", "push", "fetch", "branch", "tag", "remote":
		// Read-only or non-working-tree-writing git subcommands.
	default:
		// Unknown subcommands (including user-defined aliases and git-*
		// binaries on PATH) are never treated as harmless.
		w.unknownWords(restVals)
	}
}

func (w *cwWalker) handleGitConfigOverride(kv string, depth int) bool {
	key, val, hasEq := strings.Cut(kv, "=")
	if !isDangerousGitConfigKey(key) {
		return false
	}
	if !hasEq || val == "" {
		w.possibly(kv)
		return true
	}
	lk := strings.ToLower(strings.TrimSpace(key))
	if strings.HasPrefix(lk, "alias.") {
		if shellBody, ok := strings.CutPrefix(strings.TrimSpace(val), "!"); ok {
			saved := w.cwd
			w.script(shellBody, depth+1)
			w.cwd = saved
		} else {
			w.unknown([]string{val})
		}
		return true
	}
	// core.pager, core.sshCommand, core.fsmonitor, etc. execute via shell.
	saved := w.cwd
	w.script(val, depth+1)
	w.cwd = saved
	w.unknown([]string{val})
	return true
}

func (w *cwWalker) gitCheckout(args []string) {
	// Operands after `--` are pathspecs definitely restored into the working
	// tree. Operands before `--` may be a branch/ref or a pathspec, so treat
	// them as possible tree targets.
	dashDash := -1
	for i, a := range args {
		if a == "--" {
			dashDash = i
			break
		}
	}
	if dashDash >= 0 {
		for _, op := range args[dashDash+1:] {
			w.writeTree(op)
		}
		w.unknown(args[:dashDash])
		return
	}
	_, ops := readOptions(args, "bBU", []string{"orphan", "conflict", "pathspec-from-file"})
	for _, op := range ops {
		w.possiblyTree(op)
	}
}

func (w *cwWalker) gitRestore(args []string) {
	opts, ops := readOptions(args, "s", []string{"source", "conflict", "pathspec-from-file"})
	staged := hasOption(opts, "S", "staged")
	worktree := hasOption(opts, "W", "worktree")
	if staged && !worktree {
		// --staged alone modifies the index, not working-tree files.
		return
	}
	for _, op := range ops {
		w.writeTree(op)
	}
}

func (w *cwWalker) gitApply(args []string) {
	opts, _ := readOptions(args, "pC", []string{"directory", "whitespace", "include", "exclude", "unsafe-paths"})
	for _, o := range opts {
		if o.name == "directory" {
			w.writeTree(o.value)
		}
	}
	if hasOption(opts, "check", "stat", "numstat", "summary") {
		return
	}
	if w.cwd != "" {
		w.writeTree(w.cwd)
	}
	// git apply modifies files named inside the patch stream, not in argv.
	w.unseen()
	w.unknown(args)
}

func (w *cwWalker) gitStash(args []string, argVals []cwWordVal) {
	if len(args) > 0 && (args[0] == "list" || args[0] == "show") {
		return
	}
	// Bare `git stash`, `pop`, `apply`, `drop`, `push`, `branch`, etc. can
	// modify working-tree files not named on the command line.
	w.unseen()
	w.unknownWords(argVals)
}

func (w *cwWalker) gitWorktree(args []string, argVals []cwWordVal) {
	if len(args) == 0 {
		w.unknownWords(argVals)
		return
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "list":
		return
	case "add":
		_, ops := readOptions(rest, "bB", []string{"reason"})
		if len(ops) > 0 {
			w.writeTree(ops[0])
		}
		w.unknown(rest)
	case "remove":
		_, ops := readOptions(rest, "", nil)
		for _, op := range ops {
			w.change(op)
		}
	case "move":
		_, ops := readOptions(rest, "", nil)
		if len(ops) >= 2 {
			w.change(ops[0])
			w.writeTree(ops[1])
		} else {
			w.unknown(rest)
		}
	default:
		w.unknownWords(argVals)
	}
}

// gitConfig reports a write when the command sets core.hooksPath: a key
// followed by a value, in the legacy form or with the set subcommand, or when
// it writes a key/value into an explicit -f/--file target.
// Reading, listing and unsetting the key do not redirect hooks to a new
// directory.
func (w *cwWalker) gitConfig(args []string) {
	opts, ops := readOptions(args, "f", []string{"file", "blob", "type", "default", "comment", "value"})
	configFile := ""
	for _, o := range opts {
		switch o.name {
		case "get", "get-all", "get-regexp", "get-urlmatch", "list", "l", "unset", "unset-all", "rename-section", "remove-section", "edit", "e", "get-color", "get-colorbool":
			return
		case "f", "file":
			configFile = o.value
		}
	}
	if len(ops) > 0 {
		switch ops[0] {
		case "set":
			ops = ops[1:]
		case "get", "list", "unset", "rename-section", "remove-section", "edit":
			return
		}
	}
	if len(ops) >= 2 {
		if configFile != "" {
			w.write(configFile)
		}
		if strings.EqualFold(ops[0], "core.hooksPath") {
			w.write(gitHooksTarget)
		}
	}
}

// shellCommandKeys name the argument a shell tool runs; shellMetadataKeys are
// the other fields of the published shell tool schemas, which the tool does
// not run (Claude Code Bash: command, description, timeout,
// run_in_background, dangerouslyDisableSandbox).
var (
	shellCommandKeys  = map[string]bool{"command": true, "cmd": true, "script": true}
	shellMetadataKeys = map[string]bool{"description": true, "timeout": true, "timeout_ms": true, "run_in_background": true, "dangerouslydisablesandbox": true}
)

// shellCommandStrings returns the command strings of a flat shell tool
// argument object whose every other field is known metadata, so prose in a
// description is not read as commands. Any other shape (an unknown field, a
// non-string or null command, a repeated key a server might read differently)
// returns false and every string value is read.
func shellCommandStrings(raw json.RawMessage) ([]string, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, false
	}
	seen := make(map[string]bool)
	var cmds []string
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		key, ok := tok.(string)
		if !ok {
			return nil, false
		}
		lk := strings.ToLower(key)
		if seen[lk] {
			return nil, false
		}
		seen[lk] = true
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, false
		}
		switch {
		case shellCommandKeys[lk]:
			var cmd *string
			if err := json.Unmarshal(value, &cmd); err != nil || cmd == nil {
				return nil, false
			}
			cmds = append(cmds, *cmd)
		case shellMetadataKeys[lk]:
		default:
			return nil, false
		}
	}
	return cmds, len(cmds) > 0
}

// commandTargetMatch holds one call's command write targets with their local
// path spellings, read once for every rule that uses them.
type commandTargetMatch struct {
	definite, changed, possible []string
	joins                       []cwJoin
	overflow                    bool
	opaqueTargets               bool
}

// commandWriteTargets parses each submitted shell string with
// mvdan.cc/sh/v3/syntax and collects its write/change/possible targets with
// local path expansion.
func (pc *Config) commandWriteTargets(argStrings []string, gitTool bool) (commandTargetMatch, []string) {
	var all commandWriteTargetSet
	collect := func(set commandWriteTargetSet) {
		all.definite = append(all.definite, set.definite...)
		all.changed = append(all.changed, set.changed...)
		all.joins = append(all.joins, set.joins...)
		all.possible = append(all.possible, set.possible...)
		all.overflow = all.overflow || set.overflow
		all.partial = all.partial || set.partial
		all.opaqueTargets = all.opaqueTargets || set.opaqueTargets
	}
	for _, t := range argStrings {
		collect(extractCommandWriteTargets([]string{t}, gitTool))
	}
	if gitTool && len(argStrings) > 1 {
		collect(extractCommandWriteTargets(argStrings, true))
	}
	var notes []string
	expand := func(values []string) []string {
		out, n := pc.localPaths.expandNoted(values, true)
		notes = appendUniqueNotes(notes, n)
		return out
	}
	m := commandTargetMatch{
		definite:      expand(all.definite),
		changed:       expand(all.changed),
		possible:      expand(all.possible),
		overflow:      all.overflow,
		opaqueTargets: all.opaqueTargets,
	}
	for _, j := range all.joins {
		for _, t := range expand([]string{j.target}) {
			m.joins = append(m.joins, cwJoin{target: t, source: j.source, explicit: j.explicit})
		}
	}
	return m, notes
}

// match reports whether pattern matches a target of the rule's source, or
// failing that why the check could not rule out a match.
//
// A file joined into a destination under its own base name is a definite
// target when only the destination's path makes it protected (cp payload
// .claude). When the source's own name is protected, the copy may be a
// backup of a trusted file (cp ~/.bashrc /tmp/backup) or a staged file put
// in place (cp /tmp/x/.bashrc ~/); the text cannot tell them apart, so the
// join is a possible target and reports an incomplete check.
//
// Targets dropped at the collection bound or unfinished/dynamic commands leave
// every rule without a definite match incomplete.
func (m commandTargetMatch) match(pattern *regexp.Regexp, changes bool) (matched bool, incomplete commandIncompleteKind) {
	if anyMatch(pattern, m.definite) || changes && anyMatch(pattern, m.changed) {
		return true, commandIncompleteNone
	}
	possiblePath := anyMatch(pattern, m.possible)
	for _, j := range m.joins {
		if !pattern.MatchString(j.target) {
			continue
		}
		if !pattern.MatchString(j.source) && !pattern.MatchString(path.Clean(j.source)) {
			return true, commandIncompleteNone
		}
		possiblePath = true
	}
	if possiblePath {
		return false, commandIncompletePossiblePath
	}
	if m.overflow {
		return false, commandIncompleteOverflow
	}
	if m.opaqueTargets {
		return false, commandIncompletePartial
	}
	return false, commandIncompleteNone
}

func anyMatch(pattern *regexp.Regexp, values []string) bool {
	for _, v := range values {
		if pattern.MatchString(v) {
			return true
		}
	}
	return false
}

// withoutRules returns the names in rules that are not in drop, in order.
func withoutRules(rules, drop []string) []string {
	var out []string
	for _, r := range rules {
		if !containsString(drop, r) {
			out = append(out, r)
		}
	}
	return out
}
