// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"bytes"
	"encoding/json"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"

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
//   - shell redirections, here-documents, command and process substitution,
//     and `sh -c` scripts: POSIX Shell Command Language 2.3, 2.6.3, 2.7, and
//     the Bash Reference Manual 3.5.6 (process substitution) and 3.6
//     (`&>`, `>|`, `<>`);
//   - cp, mv, install, ln, link, rm, mkdir, touch, truncate, chmod, chown,
//     tee, dd, sort -o, sed -i: GNU coreutils and sed manuals, including the
//     -t/--target-directory and -T forms and option words after operands
//     (GNU getopt argument permutation);
//   - git: git-config(1) for core.hooksPath, git(1) for -C, -c and
//     --config-env, git-mv(1), git-rm(1) and git-clone(1);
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
	// partial reports that the text exceeded a bound or could not be read
	// as shell text (an open quote or substitution). Every path-like word
	// of the unread text is then a possible target.
	partial bool
}

// extractCommandWriteTargets reads each value as shell text. When gitTool is
// set the values are one git argument list, as the git tool runs them.
func extractCommandWriteTargets(values []string, gitTool bool) commandWriteTargetSet {
	w := &cwWalker{}
	if gitTool {
		var words []string
		for _, v := range values {
			// A git tool value may hold the whole argument list as one
			// string or one argument per value.
			cmds, _, ok := lexShellCommands(v)
			if !ok {
				w.unreadable(v)
			}
			for _, c := range cmds {
				words = append(words, c.words...)
			}
		}
		if len(words) == 0 || cwCommandName(words[0]) != "git" {
			words = append([]string{"git"}, words...)
		}
		w.git(words, 0)
	} else {
		for _, v := range values {
			w.cwd = ""
			w.script(v, 0)
		}
	}
	return commandWriteTargetSet{definite: w.definite, changed: w.changed, joins: w.joins, possible: w.possible, partial: w.partial, overflow: w.overflow}
}

type cwRedirect struct {
	op, target string
}

type cwHeredoc struct {
	delim     string
	stripTabs bool
	quoted    bool
}

// cwCommand is one simple command: its words with quotes removed and its
// redirections. fromPipe reports that the command receives standard input
// from the immediately preceding simple command via `|`.
type cwCommand struct {
	words    []string
	redirs   []cwRedirect
	fromPipe bool
}

// lexShellCommands splits shell text into simple commands, the scripts
// nested in substitutions, and whether every quote and substitution closed.
// Here-document bodies are data and are skipped, except that unquoted
// here-documents still run embedded command substitutions. A comment runs to
// the end of its line.
func lexShellCommands(s string) (cmds []cwCommand, nested []string, ok bool) {
	l := &cwLexer{s: s}
	l.run()
	return l.cmds, l.nested, !l.open
}

type cwLexer struct {
	s        string
	i        int
	cmds     []cwCommand
	cur      cwCommand
	word     strings.Builder
	inWord   bool
	quoted   bool
	pending  string // redirection operator waiting for its target word
	heredocs []cwHeredoc
	nested   []string
	open     bool
}

func (l *cwLexer) endWord() {
	if !l.inWord {
		return
	}
	v := l.word.String()
	quoted := l.quoted
	l.word.Reset()
	l.inWord, l.quoted = false, false
	if l.pending != "" {
		op := l.pending
		l.pending = ""
		switch op {
		case "<<", "<<-":
			l.heredocs = append(l.heredocs, cwHeredoc{delim: v, stripTabs: op == "<<-", quoted: quoted})
		default:
			l.cur.redirs = append(l.cur.redirs, cwRedirect{op: op, target: v})
		}
		return
	}
	l.cur.words = append(l.cur.words, v)
}

func (l *cwLexer) endCommand(nextFromPipe bool) {
	l.endWord()
	if len(l.cur.words) > 0 || len(l.cur.redirs) > 0 {
		l.cmds = append(l.cmds, l.cur)
	}
	l.cur = cwCommand{fromPipe: nextFromPipe}
}

// skipHeredocs skips the bodies of pending here-documents, which start on
// the line after the operator. l.i is at the newline that ends that line.
// Unquoted here-documents still expand $(...) and `...` command substitutions.
func (l *cwLexer) skipHeredocs() {
	for _, hd := range l.heredocs {
		var body strings.Builder
		for l.i < len(l.s) {
			start := l.i + 1
			end := strings.IndexByte(l.s[start:], '\n')
			var line string
			if end < 0 {
				line = l.s[start:]
				l.i = len(l.s)
			} else {
				line = l.s[start : start+end]
				l.i = start + end
			}
			trimmed := strings.TrimSuffix(line, "\r")
			if hd.stripTabs {
				trimmed = strings.TrimLeft(trimmed, "\t")
			}
			if trimmed == hd.delim {
				break
			}
			if !hd.quoted {
				body.WriteString(line)
				body.WriteByte('\n')
			}
		}
		if !hd.quoted && body.Len() > 0 {
			l.scanHeredocSubstitutions(body.String())
		}
	}
	l.heredocs = nil
}

// scanHeredocSubstitutions extracts $(...) and `...` command substitutions
// from an unquoted here-document body (POSIX 2.7.4).
func (l *cwLexer) scanHeredocSubstitutions(body string) {
	sub := &cwLexer{s: body}
	for sub.i = 0; sub.i < len(body); sub.i++ {
		switch body[sub.i] {
		case '\\':
			sub.i++
		case '$', '`':
			sub.substitution()
		}
	}
	l.nested = append(l.nested, sub.nested...)
	l.open = l.open || sub.open
}

// balanced returns the end of a parenthesized group whose opening paren is
// at open, reading quotes inside it, and false if it never closes.
func (l *cwLexer) balanced(open int) (int, bool) {
	depth := 0
	var quote byte
	ansiC := false
	for j := open; j < len(l.s); j++ {
		c := l.s[j]
		switch {
		case quote == '\'':
			if ansiC && c == '\\' {
				j++
			} else if c == '\'' {
				quote = 0
				ansiC = false
			}
		case quote == '"':
			switch c {
			case '\\':
				j++
			case '"':
				quote = 0
			}
		case c == '\\':
			j++
		case c == '$' && j+1 < len(l.s) && l.s[j+1] == '\'':
			quote = '\''
			ansiC = true
			j++
		case c == '\'' || c == '"':
			quote = c
		case c == '(':
			depth++
		case c == ')':
			depth--
			if depth == 0 {
				return j, true
			}
		}
	}
	return len(l.s), false
}

// ansiCQuoted reads $'...' starting at the opening single quote (l.i is at `'`).
func (l *cwLexer) ansiCQuoted() {
	s := l.s
	for l.i++; l.i < len(s); l.i++ {
		c := s[l.i]
		if c == '\'' {
			return
		}
		if c != '\\' || l.i+1 >= len(s) {
			l.word.WriteByte(c)
			continue
		}
		l.i++
		switch s[l.i] {
		case 'n':
			l.word.WriteByte('\n')
		case 'r':
			l.word.WriteByte('\r')
		case 't':
			l.word.WriteByte('\t')
		case '\'', '"', '\\':
			l.word.WriteByte(s[l.i])
		case 'x':
			end := l.i + 1
			for end < len(s) && end < l.i+3 && isHexDigit(s[end]) {
				end++
			}
			if end > l.i+1 {
				if v, err := strconv.ParseUint(s[l.i+1:end], 16, 8); err == nil {
					l.word.WriteByte(byte(v))
					l.i = end - 1
					continue
				}
			}
			l.word.WriteString(`\x`)
		case '0', '1', '2', '3', '4', '5', '6', '7':
			end := l.i
			for end < len(s) && end < l.i+3 && s[end] >= '0' && s[end] <= '7' {
				end++
			}
			if v, err := strconv.ParseUint(s[l.i:end], 8, 8); err == nil {
				l.word.WriteByte(byte(v))
				l.i = end - 1
			}
		default:
			l.word.WriteByte(s[l.i])
		}
	}
	l.open = true
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// substitution reads $(...), $((...)), ${...} or `...` at l.i inside a word
// and appends its text to the word. Command text is kept as nested script.
func (l *cwLexer) substitution() bool {
	s := l.s
	switch {
	case strings.HasPrefix(s[l.i:], "$(("):
		end, ok := l.balanced(l.i + 1)
		l.word.WriteString(s[l.i:min(end+1, len(s))])
		l.i = end
		l.open = l.open || !ok
		return true
	case strings.HasPrefix(s[l.i:], "$("):
		end, ok := l.balanced(l.i + 1)
		l.nested = append(l.nested, s[l.i+2:min(end, len(s))])
		l.word.WriteString(s[l.i:min(end+1, len(s))])
		l.i = end
		l.open = l.open || !ok
		return true
	case strings.HasPrefix(s[l.i:], "${"):
		end := strings.IndexByte(s[l.i:], '}')
		if end < 0 {
			l.word.WriteString(s[l.i:])
			l.i = len(s)
			l.open = true
			return true
		}
		l.word.WriteString(s[l.i : l.i+end+1])
		l.i += end
		return true
	case s[l.i] == '`':
		j := l.i + 1
		for j < len(s) && s[j] != '`' {
			if s[j] == '\\' {
				j++
			}
			j++
		}
		if j >= len(s) {
			l.nested = append(l.nested, s[l.i+1:])
			l.word.WriteString(s[l.i:])
			l.i = len(s)
			l.open = true
			return true
		}
		l.nested = append(l.nested, s[l.i+1:j])
		l.word.WriteString(s[l.i : j+1])
		l.i = j
		return true
	}
	return false
}

func (l *cwLexer) startWord() {
	l.inWord = true
}

// redirection reads a redirection operator at l.i. A word of digits just
// before it, written without a space, is the descriptor number.
func (l *cwLexer) redirection() {
	s := l.s
	if l.inWord && !l.quoted && isAllDigits(l.word.String()) {
		l.word.Reset()
		l.inWord = false
	} else {
		l.endWord()
	}
	ops := []string{"&>>", "<<<", "<<-", ">>", ">|", ">&", "&>", "<<", "<>", "<&", ">", "<"}
	for _, op := range ops {
		if strings.HasPrefix(s[l.i:], op) {
			l.i += len(op) - 1
			l.pending = op
			return
		}
	}
}

func (l *cwLexer) run() {
	s := l.s
	for ; l.i < len(s); l.i++ {
		c := s[l.i]
		switch {
		case c == ' ' || c == '\t' || c == '\r':
			l.endWord()
		case c == '\n':
			l.endCommand(false)
			if len(l.heredocs) > 0 {
				l.skipHeredocs()
			}
		case c == '#' && !l.inWord:
			for l.i+1 < len(s) && s[l.i+1] != '\n' {
				l.i++
			}
		case (c == '<' || c == '>') && l.i+1 < len(s) && s[l.i+1] == '(' && !l.inWord:
			// Process substitution: the command inside runs with its
			// own redirections; the word names a pipe.
			end, ok := l.balanced(l.i + 1)
			l.nested = append(l.nested, s[l.i+2:min(end, len(s))])
			l.startWord()
			l.word.WriteString(s[l.i:min(end+1, len(s))])
			l.i = end
			l.open = l.open || !ok
		case c == '&' && l.i+1 < len(s) && s[l.i+1] == '>':
			l.redirection()
		case c == '<' || c == '>':
			l.redirection()
		case c == '|':
			if l.pending != "" {
				l.pending = ""
			}
			if l.i+1 < len(s) && s[l.i+1] == '|' {
				l.i++
				l.endCommand(false)
			} else {
				if l.i+1 < len(s) && s[l.i+1] == '&' {
					l.i++
				}
				l.endCommand(true)
			}
		case c == ';' || c == '&' || c == '(' || c == ')':
			if l.pending != "" {
				// An operator cannot be a redirection target.
				l.pending = ""
			}
			l.endCommand(false)
		case c == '$' && l.i+1 < len(s) && s[l.i+1] == '\'':
			l.startWord()
			l.quoted = true
			l.i++
			l.ansiCQuoted()
		case c == '\'':
			l.startWord()
			l.quoted = true
			end := strings.IndexByte(s[l.i+1:], '\'')
			if end < 0 {
				l.word.WriteString(s[l.i+1:])
				l.i = len(s)
				l.open = true
				break
			}
			l.word.WriteString(s[l.i+1 : l.i+1+end])
			l.i += end + 1
		case c == '"':
			l.startWord()
			l.quoted = true
			l.doubleQuoted()
		case c == '\\':
			// Bash deletes only a backslash followed by LF. A backslash,
			// CR, LF is not a continuation: the backslash escapes the CR
			// into the word and the LF starts the next command.
			if l.i+1 < len(s) && s[l.i+1] == '\n' {
				l.i++
				break
			}
			l.startWord()
			l.quoted = true
			if l.i+1 < len(s) {
				l.i++
				l.word.WriteByte(s[l.i])
			}
		case c == '$' || c == '`':
			l.startWord()
			if !l.substitution() {
				l.word.WriteByte(c)
			}
		default:
			l.startWord()
			l.word.WriteByte(c)
		}
	}
	l.endCommand(false)
}

func (l *cwLexer) doubleQuoted() {
	s := l.s
	for l.i++; l.i < len(s); l.i++ {
		c := s[l.i]
		switch {
		case c == '"':
			return
		case c == '\\' && l.i+1 < len(s) && strings.IndexByte("$`\"\\\n", s[l.i+1]) >= 0:
			l.i++
			if s[l.i] != '\n' {
				l.word.WriteByte(s[l.i])
			}
		case c == '$' || c == '`':
			if !l.substitution() {
				l.word.WriteByte(c)
			}
		default:
			l.word.WriteByte(c)
		}
	}
	l.open = true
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

// cwWalker collects targets across the commands of one call.
type cwWalker struct {
	overflow bool
	definite []string
	changed  []string
	joins    []cwJoin
	possible []string
	partial  bool
	// cwd is the directory a cd earlier in the same text moved to, when the
	// text names it. Relative targets are added both as written and under it.
	cwd string
}

func (w *cwWalker) full() bool {
	if len(w.definite)+len(w.changed)+len(w.joins)+len(w.possible) >= maxCommandWriteTargets {
		w.partial, w.overflow = true, true
		return true
	}
	return false
}

func (w *cwWalker) addTo(list *[]string, target string, tree bool) {
	if target == "" || w.full() {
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
	if w.cwd != "" && !path.IsAbs(target) && !strings.HasPrefix(target, "~") && !strings.HasPrefix(target, "$") {
		spellings = append(spellings, path.Join(w.cwd, target))
	}
	for _, sp := range spellings {
		*list = append(*list, sp)
		if tree && sp != "/" {
			*list = append(*list, sp+"/")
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
	base, destBase := path.Base(source), path.Base(dir)
	if !explicit && destBase != base && strings.HasPrefix(destBase, base) {
		return
	}
	var targets []string
	w.addTo(&targets, path.Join(dir, base), false)
	for _, t := range targets {
		w.joins = append(w.joins, cwJoin{target: t, source: source, explicit: explicit})
	}
}

// possiblyTree is writeTree for a possible target.
func (w *cwWalker) possiblyTree(target string) { w.addTo(&w.possible, target, true) }

// unreadable adds the path-like words of text that could not be read as
// shell commands as possible targets.
func (w *cwWalker) unreadable(text string) {
	w.partial = true
	for _, f := range strings.FieldsFunc(text, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\'' || r == '"' || r == ';' || r == '|' || r == '&' || r == '<' || r == '>' || r == '(' || r == ')' || r == '`' || r == '=' || r == ','
	}) {
		w.possibly(f)
	}
}

func (w *cwWalker) script(s string, depth int) {
	if depth > maxCommandWriteDepth {
		w.unreadable(s)
		return
	}
	cmds, nested, ok := lexShellCommands(s)
	if !ok {
		// Keep the commands read so far and treat the whole text's words
		// as possible targets.
		w.unreadable(s)
	}
	for idx, c := range cmds {
		for _, r := range c.redirs {
			switch r.op {
			case ">", ">>", ">|", "&>", "&>>", "<>":
				w.write(r.target)
			case ">&":
				// >&n duplicates a descriptor; >&word writes a file.
				if !isAllDigits(r.target) && r.target != "-" {
					w.write(r.target)
				}
			}
		}
		var pipedFrom []string
		if c.fromPipe && idx > 0 {
			pipedFrom = cmds[idx-1].words
		}
		w.commandWithPipe(c.words, pipedFrom, depth)
	}
	for _, n := range nested {
		saved := w.cwd
		w.script(n, depth+1)
		w.cwd = saved
	}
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

var shellKeywords = map[string]bool{
	"!": true, "{": true, "}": true, "if": true, "then": true, "else": true, "elif": true, "fi": true,
	"do": true, "done": true, "while": true, "until": true, "[[": true, "]]": true,
}

// command reads one simple command's words.
func (w *cwWalker) command(words []string, depth int) {
	w.commandWithPipe(words, nil, depth)
}

func (w *cwWalker) commandWithPipe(words, pipedFrom []string, depth int) {
	if depth > maxCommandWriteDepth {
		w.unreadable(strings.Join(words, " "))
		return
	}
	savedCwd := w.cwd
	keepCwd := false
	defer func() {
		if !keepCwd {
			w.cwd = savedCwd
		}
	}()
	for len(words) > 0 {
		if isAssignment(words[0]) {
			// A variable set for one command can carry options or files
			// the command reads from its environment (LESS=-o.envrc,
			// RIPGREP_CONFIG_PATH, GIT_CONFIG_GLOBAL), so the paths in
			// its value are possible targets.
			_, value, _ := strings.Cut(words[0], "=")
			w.possibly(value)
			w.scriptWords(value)
			words = words[1:]
			continue
		}
		if shellKeywords[words[0]] {
			words = words[1:]
			continue
		}
		next, done := w.unwrap(words, pipedFrom, depth)
		if done {
			return
		}
		if next == nil {
			break
		}
		words = next
	}
	if len(words) == 0 {
		return
	}
	name := cwCommandName(words[0])
	args := words[1:]
	if strings.ContainsAny(words[0], "\r\n") {
		// Bash does not remove an unquoted backslash plus CR LF. Inside
		// double quotes it removes a backslash plus LF, not a backslash
		// plus CR LF. A carriage return or newline that remains in the
		// command word is part of the name, so path.Base must not call
		// those letters rm or cp, and the shell finds no such command.
		return
	}
	switch name {
	case "for", "case", "esac", "in", "select":
		// Loop and case words hold data, not commands; the commands in
		// their bodies are separate simple commands.
		return
	case "function":
		// `function name { cmd ...; }` keeps `{` inside the same simple
		// command; continue reading from the body after `{`.
		for i, a := range args {
			if a == "{" && i+1 < len(args) {
				w.commandWithPipe(args[i+1:], nil, depth+1)
				return
			}
		}
		return
	case "cd", "pushd":
		w.changeDir(args)
		keepCwd = true
	case "cp", "mv", "install", "ln", "link":
		w.copyLike(name, args)
	case "mkdir":
		// An empty directory holds no content; a later write into it is
		// read on its own.
	case "rm", "rmdir", "unlink", "shred", "mkfifo", "mknod", "touch", "truncate", "chattr", "setfacl":
		w.allOperands(name, args)
	case "chmod", "chown", "chgrp":
		w.modeLike(name, args)
	case "tee", "sponge":
		w.operandsAfterOptions(args, "", nil, false)
	case "dd":
		for _, a := range args {
			if v, ok := strings.CutPrefix(a, "of="); ok {
				w.write(v)
			}
		}
	case "sed":
		w.sed(args)
	case "perl", "ruby":
		w.perlLike(args)
	case "awk", "gawk", "mawk", "nawk":
		w.awk(args)
	case "yq":
		w.yq(args)
	case "sort":
		w.optionTarget(args, "o", []string{"output"}, "kSTt", []string{"key", "field-separator", "temporary-directory", "buffer-size", "parallel", "batch-size", "compress-program", "files0-from", "random-source", "sort"})
	case "uniq":
		ops := plainOperands(args, "fsw", []string{"skip-fields", "skip-chars", "check-chars"})
		if len(ops) >= 2 {
			w.write(ops[1])
		}
	case "patch":
		w.patch(args)
	case "rsync", "scp":
		w.remoteCopy(name, args)
	case "curl":
		w.curl(args)
	case "wget":
		w.wget(args)
	case "tar", "bsdtar", "gtar":
		w.tar(args)
	case "unzip":
		w.unzip(args)
	case "git":
		w.git(words, depth)
	case "less", "more":
		w.optionTarget(args, "o", []string{"log-file", "LOG-FILE"}, "OxbhjpPtTyz#", []string{"pattern", "tag", "tag-file", "tabs", "shift", "window", "prompt", "rscroll", "lesskey-file", "lesskey-src"})
		w.optionTarget(args, "O", nil, "oxbhjpPtTyz#", nil)
	case "tree":
		w.optionTarget(args, "o", nil, "LPIH", []string{"filelimit", "timefmt", "charset", "sort", "fromfile"})
	case "iconv":
		w.optionTarget(args, "o", []string{"output"}, "ft", []string{"from-code", "to-code"})
	case "base64", "base32", "basenc":
		w.optionTarget(args, "o", []string{"output"}, "iwb", []string{"input", "wrap", "break"})
	case "xxd":
		w.xxd(args)
	case "history":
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
	case "rg", "ag", "ack", "bat", "batcat", "file", "tput", "hostname", "date", "kill", "ps", "pgrep", "lsof", "ss", "netstat", "ip", "ifconfig", "dig", "host", "nslookup", "ping", "uptime", "free", "top", "htop", "whereis", "hash", "clear", "pr", "exa", "eza", "lsd":
		// Readers with a few options that run a command or write a file
		// (rg --pre, ag/ack/bat --pager, bat --generate-config-file and
		// its cache subcommand, file -C). With one of those, a protected
		// path given to the utility is a possible target.
		if readerOnlyArgs(name, args) {
			return
		}
		w.unknown(args)
	case "ed", "ex":
		w.operandsAfterOptions(args, "", nil, false)
	case "vi", "vim", "nvim", "nano", "emacs", "code", "python", "python2", "python3", "node", "nodejs", "deno", "bun", "php", "lua", "osascript", "pwsh", "make", "npm", "npx", "pnpm", "yarn", "go", "cargo", "docker", "podman", "kubectl", "ssh", "crontab", "systemctl", "launchctl":
		w.unknown(args)
	default:
		if readOnlyUtilities[name] {
			if name == "find" {
				w.find(args, depth)
			}
			return
		}
		w.unknown(args)
	}
}

// readOnlyUtilities name no file they write. Output redirections still do.
var readOnlyUtilities = func() map[string]bool {
	m := make(map[string]bool)
	// Only utilities with no option that writes a file or runs a command.
	// Readers that have such an option (less -o, tree -o, xxd -r, iconv -o,
	// base64 -o, rg --pre, history -w, file -C) have their own handlers.
	for _, n := range strings.Fields(`cat head tail grep egrep fgrep ls stat wc diff cmp comm
		sha1sum sha224sum sha256sum sha384sum sha512sum md5sum b2sum cksum sum shasum jq test [ readlink realpath basename dirname du df
		od hexdump strings nl cut tr column fold rev tac paste join fmt expand unexpand echo printf true false : pwd type which
		whoami id uname printenv sleep wait popd source . export unset local declare typeset readonly set shift read
		exit return jobs alias unalias getconf locale seq yes find`) {
		m[n] = true
	}
	return m
}()

// readerEffectOptions are the options of mostly-reading utilities that run
// a command or write a file.
var readerEffectOptions = map[string][]string{
	"rg":     {"--pre"},
	"ag":     {"--pager"},
	"ack":    {"--pager", "--create-ackrc"},
	"bat":    {"--pager", "--generate-config-file", "--config-file"},
	"batcat": {"--pager", "--generate-config-file", "--config-file"},
	"file":   {"-C", "--compile"},
}

// readerOnlyArgs reports that a mostly-reading utility was given none of
// its options that run a command or write a file.
func readerOnlyArgs(name string, args []string) bool {
	effects := readerEffectOptions[name]
	for i, a := range args {
		if a == "--" {
			return true
		}
		if (name == "bat" || name == "batcat") && i == 0 && a == "cache" {
			return false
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

// xxd writes its second operand; with -r it converts a dump back to bytes,
// and without an output operand it writes standard output.
func (w *cwWalker) xxd(args []string) {
	// xxd spells long options with one dash (-cols 8, -len 16), and these
	// letters and names take a value in the next word unless attached.
	valued := map[string]bool{
		"-c": true, "-g": true, "-l": true, "-s": true, "-n": true, "-o": true,
		"-cols": true, "-groupsize": true, "-len": true, "-seek": true, "-name": true, "-offset": true,
	}
	var ops []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			ops = append(ops, args[i+1:]...)
			i = len(args)
		case valued[a]:
			i++
		case strings.HasPrefix(a, "-") && a != "-":
		default:
			ops = append(ops, a)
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
func pipedLiteralWords(prev []string) ([]string, bool) {
	for len(prev) > 0 && (shellKeywords[prev[0]] || isAssignment(prev[0])) {
		prev = prev[1:]
	}
	if len(prev) == 0 {
		return nil, false
	}
	switch cwCommandName(prev[0]) {
	case "echo":
		args := prev[1:]
		for len(args) > 0 && strings.HasPrefix(args[0], "-") && len(args[0]) > 1 && strings.Trim(args[0][1:], "neE") == "" {
			args = args[1:]
		}
		return args, true
	case "printf":
		args := prev[1:]
		if len(args) > 0 && args[0] == "--" {
			args = args[1:]
		}
		if len(args) >= 2 && strings.Contains(args[0], "%") {
			return args[1:], true
		}
		return args, true
	}
	return nil, false
}

// unwrap reads a command that runs the rest of its words as another command,
// returning those words. done reports that the command was read in full
// (a nested script). nil, false means words[0] is not a wrapper.
func (w *cwWalker) unwrap(words, pipedFrom []string, depth int) (next []string, done bool) {
	name := cwCommandName(words[0])
	args := words[1:]
	switch name {
	case "sudo", "doas":
		opts, rest := readLeadingOptions(args, "ugChpDrtUTR", []string{"user", "group", "host", "prompt", "chdir", "chroot", "role", "type", "other-user", "close-from", "command-timeout"})
		editMode := false
		for _, o := range opts {
			switch o.name {
			case "D", "chdir":
				w.cwd = joinDir(w.cwd, o.value)
			case "e", "edit":
				editMode = true
			}
		}
		if editMode {
			for _, op := range rest {
				w.write(op)
			}
			return nil, true
		}
		return rest, false
	case "env":
		return w.env(args, depth)
	case "nohup", "setsid", "builtin", "unbuffer", "chronic", "nocache", "catchsegv":
		return skipOptions(args, "", nil), false
	case "coproc":
		// `coproc [NAME] { cmd ...; }` or `coproc cmd ...`.
		for i, a := range args {
			if a == "{" && i+1 < len(args) {
				return args[i+1:], false
			}
		}
		return args, false
	case "command":
		opts, rest := readLeadingOptions(args, "", nil)
		if hasOption(opts, "v", "V") {
			return nil, true
		}
		return rest, false
	case "exec":
		return skipOptions(args, "a", nil), false
	case "nice":
		return skipOptions(args, "n", []string{"adjustment"}), false
	case "ionice":
		return skipOptions(args, "cnpPu", []string{"class", "classdata", "pid", "pgid", "uid"}), false
	case "stdbuf":
		return skipOptions(args, "ioe", []string{"input", "output", "error"}), false
	case "timeout":
		rest := skipOptions(args, "sk", []string{"signal", "kill-after"})
		if len(rest) > 0 {
			rest = rest[1:] // duration
		}
		return rest, false
	case "time":
		opts, rest := readLeadingOptions(args, "fo", []string{"format", "output"})
		for _, o := range opts {
			if o.name == "o" || o.name == "output" {
				w.write(o.value)
			}
		}
		return rest, false
	case "xargs":
		return w.xargs(args, pipedFrom, depth)
	case "flock":
		return w.flock(args, depth)
	case "strace", "ltrace":
		opts, rest := readLeadingOptions(args, "oepPsSuEIabX", []string{"output"})
		for _, o := range opts {
			if o.name == "o" || o.name == "output" {
				w.write(o.value)
			}
		}
		return rest, false
	case "busybox":
		return args, false
	case "watch":
		opts, rest := readLeadingOptions(args, "nqs", []string{"interval", "equexit", "shotsdir"})
		for _, o := range opts {
			if o.name == "s" || o.name == "shotsdir" {
				w.writeTree(o.value)
			}
		}
		w.script(strings.Join(rest, " "), depth+1)
		return nil, true
	case "eval":
		w.script(strings.Join(args, " "), depth+1)
		return nil, true
	case "su", "runuser":
		return w.suLike(args, depth)
	case "sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "fish":
		if script, extra, ok := shellScriptArg(args); ok {
			w.script(script, depth+1)
			if len(extra) > 0 {
				// Positional arguments ($0, $1, ...) passed to sh -c may
				// name targets referenced as "$1" inside the script.
				w.unknown(extra)
			}
			return nil, true
		}
		if len(pipedFrom) > 0 && len(plainOperands(args, "oO", []string{"rcfile", "init-file"})) == 0 {
			// Commands piped into a shell's standard input.
			if literals, ok := pipedLiteralWords(pipedFrom); ok {
				for _, lit := range literals {
					w.script(lit, depth+1)
				}
			} else {
				w.unknown(pipedFrom)
			}
			return nil, true
		}
		// A shell given a script file runs commands the text does not
		// show.
		w.unknown(args)
		return nil, true
	}
	return nil, false
}

func (w *cwWalker) xargs(args, pipedFrom []string, depth int) ([]string, bool) {
	opts, rest := readLeadingOptions(args, "ILnPsdEa", []string{"max-lines", "max-args", "max-procs", "max-chars", "delimiter", "arg-file", "process-slot-var"})
	if len(rest) == 0 || len(pipedFrom) == 0 {
		return rest, false
	}
	// Bare read-only utilities (e.g. `find ... | xargs grep pat`) do not write
	// their piped operands.
	targetName := cwCommandName(rest[0])
	if readOnlyUtilities[targetName] && targetName != "find" {
		return rest, false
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
		var inputs []string
		for _, lit := range literals {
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
	}
	w.unknown(pipedFrom)
	return rest, false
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
// positional arguments passed to that script.
func shellScriptArg(args []string) (script string, extra []string, ok bool) {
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
				return args[i+1], args[i+2:], true
			}
			if v, cut := strings.CutPrefix(a, "--command="); cut {
				return v, args[i+1:], true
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
			return a, args[i+1:], true
		}
		return "", nil, false
	}
	return "", nil, false
}

func (w *cwWalker) env(args []string, depth int) ([]string, bool) {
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
				w.cwd = joinDir(w.cwd, args[i+1])
				i++
			}
		case strings.HasPrefix(a, "--chdir="):
			w.cwd = joinDir(w.cwd, strings.TrimPrefix(a, "--chdir="))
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
					w.cwd = joinDir(w.cwd, dir)
					break cluster
				case 'u':
					if j == len(a)-1 && i+1 < len(args) {
						i++
					}
					break cluster
				}
			}
		case isAssignment(a):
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
	if path.IsAbs(dir) || strings.HasPrefix(dir, "~") || strings.HasPrefix(dir, "$") || cwd == "" {
		return dir
	}
	return path.Join(cwd, dir)
}

func (w *cwWalker) changeDir(args []string) {
	ops := plainOperands(args, "", nil)
	if len(ops) == 0 {
		w.cwd = ""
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
		w.write(path.Base(ops[0]))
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

func (w *cwWalker) operandsAfterOptions(args []string, shortValues string, longValues []string, tree bool) {
	for _, op := range plainOperands(args, shortValues, longValues) {
		if tree {
			w.writeTree(op)
		} else {
			w.write(op)
		}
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
	inPlace, scripted, scriptFile := false, false, false
	var ops, scripts []string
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
					scriptFile = true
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
						scriptFile = true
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
	if scriptFile {
		// A script file may hold w or e commands the text does not show.
		for _, op := range ops {
			w.possibly(op)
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

// scriptWords adds the path-like words of an interpreter's script text as
// possible targets.
func (w *cwWalker) scriptWords(text string) {
	for _, f := range strings.FieldsFunc(text, func(r rune) bool {
		return !strings.ContainsRune("./~_-${}", r) && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9')
	}) {
		if strings.ContainsAny(f, "./") {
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
func (w *cwWalker) patch(args []string) {
	opts, ops := readOptions(args, "oipdDrBYzVgF", []string{"output", "input", "strip", "directory", "ifdef", "reject-file", "prefix", "basename-prefix", "suffix", "version-control", "get", "fuzz"})
	hasDir := false
	for _, o := range opts {
		switch o.name {
		case "o", "output", "r", "reject-file":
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
		// The file names come from the patch on input.
		w.partial = true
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
// host:path, user@host:path or rsync://.
func isRemoteSpec(s string) bool {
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
	if dir == "" || path.IsAbs(target) || strings.HasPrefix(target, "~") || strings.HasPrefix(target, "$") {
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

// unknown treats every operand and option value of a command whose effect
// the text cannot show as a possible target.
func (w *cwWalker) unknown(args []string) {
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			if _, v, ok := strings.Cut(a, "="); ok {
				w.possibly(v)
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

// git reads git's global options, including -c and --config-env settings of
// core.hooksPath, and the subcommands that write files: config (when it sets
// core.hooksPath or writes via -f), mv, rm, clone, init, and output-writing
// subcommands (diff/show/log/archive/format-patch).
func (w *cwWalker) git(words []string, depth int) {
	args := words[1:]
	i := 0
	for ; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-C" && i+1 < len(args):
			w.cwd = joinDir(w.cwd, args[i+1])
			i++
		case strings.HasPrefix(a, "-C") && len(a) > 2:
			w.cwd = joinDir(w.cwd, a[2:])
		case (a == "-c" || a == "--config-env") && i+1 < len(args):
			// A setting for one run changes no file; the Git Hook
			// Bypass rule reports a one-run core.hooksPath.
			i++
		case a == "--git-dir" || a == "--work-tree" || a == "--namespace" || a == "--super-prefix" || a == "--exec-path" && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-"):
			i++
		case strings.HasPrefix(a, "-"):
		default:
			goto sub
		}
	}
	return
sub:
	sub, rest := args[i], args[i+1:]
	switch sub {
	case "config":
		w.gitConfig(rest)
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
	case "rm":
		_, ops := readOptions(rest, "", []string{"pathspec-from-file"})
		for _, op := range ops {
			w.change(op)
		}
	case "clone", "init":
		opts, ops := readOptions(rest, "obcuj", []string{"origin", "branch", "config", "upload-pack", "reference", "reference-if-able", "separate-git-dir", "depth", "shallow-since", "shallow-exclude", "template", "jobs", "server-option", "filter", "bundle-uri", "ref-format", "object-format", "initial-branch"})
		if sub == "clone" {
			for _, o := range opts {
				if o.name == "c" || o.name == "config" {
					if key, _, ok := strings.Cut(o.value, "="); ok && strings.EqualFold(strings.TrimSpace(key), "core.hooksPath") {
						w.write(gitHooksTarget)
					}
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
	case "diff", "show", "log":
		opts, _ := readOptions(rest, "", []string{"output"})
		for _, o := range opts {
			if o.name == "output" {
				w.write(o.value)
			}
		}
	case "archive":
		opts, _ := readOptions(rest, "o", []string{"output", "format", "prefix", "remote", "exec"})
		for _, o := range opts {
			if o.name == "o" || o.name == "output" {
				w.write(o.value)
			}
		}
	case "format-patch":
		opts, _ := readOptions(rest, "o", []string{"output-directory"})
		for _, o := range opts {
			if o.name == "o" || o.name == "output-directory" {
				w.writeTree(o.value)
			}
		}
	}
	_ = depth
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
// non-string command, a repeated key a server might read differently)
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
			var cmd string
			if err := json.Unmarshal(value, &cmd); err != nil {
				return nil, false
			}
			cmds = append(cmds, cmd)
		case shellMetadataKeys[lk]:
		default:
			return nil, false
		}
	}
	return cmds, len(cmds) > 0
}

// quotePreservingRewrites expands unquoted shell constructions in s while
// leaving quoted, ANSI-C, and backslash-escaped text quoted. The extra
// spellings are the policy and baseline confusable views: one ForMatching
// pass maps Cyrillic в to v, and the policy pre-normalizer maps it to b.
// Quotes are not stripped; the shell lexer decodes ANSI-C and backslash
// escapes when these spellings are read.
func quotePreservingRewrites(s string) []string {
	bases := []string{
		s,
		normalize.ForMatching(policyPreNormalize.Replace(s)),
		normalize.ForMatching(s),
		normalize.ForPolicy(policyPreNormalize.Replace(s)),
	}
	seen := map[string]bool{s: true}
	var out []string
	for _, base := range bases {
		expanded := quotePreservingExpand(base)
		if expanded == "" || seen[expanded] {
			continue
		}
		seen[expanded] = true
		out = append(out, expanded)
	}
	return out
}

// expandUnquotedShell applies the unquoted half of argument normalization:
// printf/echo substitutions, empty positional parameters, ${HOME:0:1} as /,
// brace lists, and $IFS as a blank. It does not decode escapes or remove quotes.
func expandUnquotedShell(s string) string {
	s = backtickCmdSubRe.ReplaceAllString(s, "$1")
	s = simpleCmdSubRe.ReplaceAllString(s, "$1")
	s = shellPositionalRe.ReplaceAllString(s, "")
	s = shellHomeSlashRe.ReplaceAllString(s, "/")
	s = expandBraces(s)
	return shellExpansionRe.ReplaceAllString(s, " ")
}

// quotePreservingExpand copies single quotes and ANSI-C quotes verbatim,
// including the quotes, and expands only the unquoted spans between them.
// A backslash followed by LF in an unquoted span is the line continuation
// the shell lexer deletes, so it is joined before $IFS and the other
// unquoted expansions. A backslash, CR, LF is not: bash escapes the CR and
// the LF starts the next command. A backslash and the
// byte after it otherwise stay together, so \" does not open a quote.
// Double quotes keep their quote characters. Inside them, continuations,
// printf/echo substitutions, empty positionals and ${HOME:0:1} are resolved,
// because those change the word the shell runs. $IFS and braces are not:
// double quotes suppress the split. Nested substitutions are skipped while
// finding the closing quote, so a quote they contain does not end the region.
func quotePreservingExpand(s string) string {
	var b, raw strings.Builder
	flush := func() {
		if raw.Len() == 0 {
			return
		}
		b.WriteString(expandUnquotedShell(raw.String()))
		raw.Reset()
	}
	for i := 0; i < len(s); {
		if n := unquotedContinuationLen(s, i); n > 0 {
			i += n
			continue
		}
		if s[i] == '\\' && i+1 < len(s) {
			raw.WriteByte('\\')
			raw.WriteByte(s[i+1])
			i += 2
			continue
		}
		if s[i] == '$' && i+1 < len(s) && s[i+1] == '\'' {
			flush()
			end := endANSIQuoted(s, i+1)
			b.WriteString(s[i:end])
			i = end
			continue
		}
		if s[i] == '\'' || s[i] == '"' {
			flush()
			end := endQuotedRegion(s, i)
			region := s[i:end]
			if s[i] == '"' {
				region = expandDoubleQuoted(region)
			}
			b.WriteString(region)
			i = end
			continue
		}
		raw.WriteByte(s[i])
		i++
	}
	flush()
	return b.String()
}

// unquotedContinuationLen is the length of a backslash-newline the shell
// lexer deletes before it reads an unquoted word. Only a backslash followed
// by LF counts. A backslash, CR, LF does not: bash keeps the CR in the word.
// Zero means s[i] is not that continuation.
func unquotedContinuationLen(s string, i int) int {
	if i >= len(s) || s[i] != '\\' || i+1 >= len(s) || s[i+1] != '\n' {
		return 0
	}
	return 2
}

// expandDoubleQuoted resolves the expansions a double-quoted word still
// performs, and leaves the quote characters in place so the shell lexer
// does not treat the word as syntax. Line continuations match the lexer:
// a backslash-newline is removed, and a backslash that is itself escaped
// does not start one. printf/echo substitutions, $@ and ${HOME:0:1} are
// applied. $IFS and brace lists are not, because the quotes suppress them.
func expandDoubleQuoted(region string) string {
	region = joinDoubleQuotedContinuations(region)
	region = backtickCmdSubRe.ReplaceAllString(region, "$1")
	region = simpleCmdSubRe.ReplaceAllString(region, "$1")
	region = shellPositionalRe.ReplaceAllString(region, "")
	return shellHomeSlashRe.ReplaceAllString(region, "/")
}

// joinDoubleQuotedContinuations removes a backslash-newline inside a double
// quoted region, which the shell lexer deletes rather than writing into the
// word. An escaped backslash is kept, so \\<newline> stays a backslash and
// a newline. A backslash plus CR LF is not a continuation inside quotes
// either: bash removes only a backslash followed by LF.
func joinDoubleQuotedContinuations(s string) string {
	if !strings.Contains(s, "\\\n") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && strings.IndexByte("$`\"\\\n", s[i+1]) >= 0 {
			if s[i+1] == '\n' {
				i++
				continue
			}
			b.WriteByte('\\')
			b.WriteByte(s[i+1])
			i++
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// endQuotedRegion returns the index just past a single- or double-quoted
// region that starts at open. An unclosed quote runs to the end of s.
func endQuotedRegion(s string, open int) int {
	if s[open] == '\'' {
		j := strings.IndexByte(s[open+1:], '\'')
		if j < 0 {
			return len(s)
		}
		return open + j + 2
	}
	for j := open + 1; j < len(s); j++ {
		switch s[j] {
		case '"':
			return j + 1
		case '\\':
			if j+1 < len(s) && strings.IndexByte("$`\"\\\n", s[j+1]) >= 0 {
				j++
			}
		case '$', '`':
			if next := skipQuotedSubstitution(s, j); next > j {
				j = next - 1
			}
		}
	}
	return len(s)
}

// endANSIQuoted returns the index just past an ANSI-C quote whose opening
// single quote is at quote. A backslash escapes the next byte, including a
// quote, matching the shell lexer.
func endANSIQuoted(s string, quote int) int {
	for j := quote + 1; j < len(s); j++ {
		if s[j] == '\\' && j+1 < len(s) {
			j++
			continue
		}
		if s[j] == '\'' {
			return j + 1
		}
	}
	return len(s)
}

// skipQuotedSubstitution returns the index just past a $(...), ${...} or
// backtick substitution starting at i, or i when s[i] is not one. The
// parenthesis scan is the shell lexer's, so quotes inside the substitution
// do not end the surrounding double-quoted region.
func skipQuotedSubstitution(s string, i int) int {
	switch {
	case strings.HasPrefix(s[i:], "$(("), strings.HasPrefix(s[i:], "$("):
		end, ok := (&cwLexer{s: s}).balanced(i + 1)
		if !ok {
			return len(s)
		}
		return end + 1
	case strings.HasPrefix(s[i:], "${"):
		end := strings.IndexByte(s[i:], '}')
		if end < 0 {
			return len(s)
		}
		return i + end + 1
	case i < len(s) && s[i] == '`':
		for j := i + 1; j < len(s); j++ {
			if s[j] == '\\' && j+1 < len(s) {
				j++
				continue
			}
			if s[j] == '`' {
				return j + 1
			}
		}
		return len(s)
	default:
		return i
	}
}

// normalizationMayRewrite reports text with a construct the argument views
// resolve differently from a plain shell reading.
func normalizationMayRewrite(s string) bool {
	if strings.ContainsAny(s, "$\\{`") {
		return true
	}
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	return false
}

// commandTargetMatch holds one call's command write targets with their local
// path spellings, read once for every rule that uses them.
type commandTargetMatch struct {
	definite, changed, possible []string
	joins                       []cwJoin
	overflow                    bool
}

// commandWriteTargets reads the targets of the submitted values. A spelling
// normalization ($IFS, braces, command substitutions, look-alike characters)
// is expanded without stripping quotes and read again, so quoted data stays
// data. Double quotes still run command substitutions, empty positionals and
// ${HOME:0:1}, which change the word the shell executes. Re-reading a
// quote-stripped view turned a commit message such as
// "explain > .claude/settings.json" into a redirection as soon as any other
// expansion made that view eligible.
func (pc *Config) commandWriteTargets(argStrings []string, gitTool bool) (commandTargetMatch, []string) {
	texts := append([]string(nil), argStrings...)
	for _, s := range argStrings {
		if !normalizationMayRewrite(s) {
			continue
		}
		for _, expanded := range quotePreservingRewrites(s) {
			if expanded != "" && !containsString(texts, expanded) {
				texts = append(texts, expanded)
			}
		}
	}
	var all commandWriteTargetSet
	collect := func(set commandWriteTargetSet) {
		all.definite = append(all.definite, set.definite...)
		all.changed = append(all.changed, set.changed...)
		all.joins = append(all.joins, set.joins...)
		all.possible = append(all.possible, set.possible...)
		all.overflow = all.overflow || set.overflow
	}
	for _, t := range texts {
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
	m := commandTargetMatch{definite: expand(all.definite), changed: expand(all.changed), possible: expand(all.possible), overflow: all.overflow}
	for _, j := range all.joins {
		for _, t := range expand([]string{j.target}) {
			m.joins = append(m.joins, cwJoin{target: t, source: j.source, explicit: j.explicit})
		}
	}
	return m, notes
}

// match reports whether pattern matches a target of the rule's source, or
// failing that whether it matches a possible target.
//
// A file joined into a destination under its own base name is a definite
// target when only the destination's path makes it protected (cp payload
// .claude). When the source's own name is protected, the copy may be a
// backup of a trusted file (cp ~/.bashrc /tmp/backup) or a staged file put
// in place (cp /tmp/x/.bashrc ~/); the text cannot tell them apart, so the
// join is a possible target and reports an incomplete check.
//
// Targets dropped at the collection bound leave every rule without a
// definite match incomplete.
func (m commandTargetMatch) match(pattern *regexp.Regexp, changes bool) (matched, possible bool) {
	if anyMatch(pattern, m.definite) || changes && anyMatch(pattern, m.changed) {
		return true, false
	}
	possible = m.overflow || anyMatch(pattern, m.possible)
	for _, j := range m.joins {
		if !pattern.MatchString(j.target) {
			continue
		}
		if !pattern.MatchString(j.source) && !pattern.MatchString(path.Clean(j.source)) {
			return true, false
		}
		possible = true
	}
	return false, possible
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
