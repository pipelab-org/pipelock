// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"path"
	"regexp"
	"strings"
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

// cwCommand is one simple command: its words with quotes removed and its
// redirections.
type cwCommand struct {
	words  []string
	redirs []cwRedirect
}

// lexShellCommands splits shell text into simple commands, the scripts
// nested in substitutions, and whether every quote and substitution closed.
// Here-document bodies are data and are skipped. A comment runs to the end
// of its line.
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
	heredocs []string
	nested   []string
	open     bool
}

func (l *cwLexer) endWord() {
	if !l.inWord {
		return
	}
	v := l.word.String()
	l.word.Reset()
	l.inWord, l.quoted = false, false
	if l.pending != "" {
		op := l.pending
		l.pending = ""
		switch op {
		case "<<", "<<-":
			l.heredocs = append(l.heredocs, v)
		default:
			l.cur.redirs = append(l.cur.redirs, cwRedirect{op: op, target: v})
		}
		return
	}
	l.cur.words = append(l.cur.words, v)
}

func (l *cwLexer) endCommand() {
	l.endWord()
	if len(l.cur.words) > 0 || len(l.cur.redirs) > 0 {
		l.cmds = append(l.cmds, l.cur)
	}
	l.cur = cwCommand{}
}

// skipHeredocs skips the bodies of pending here-documents, which start on
// the line after the operator. l.i is at the newline that ends that line.
func (l *cwLexer) skipHeredocs() {
	for _, delim := range l.heredocs {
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
			if strings.TrimLeft(line, "\t") == delim {
				break
			}
		}
	}
	l.heredocs = nil
}

// balanced returns the end of a parenthesized group whose opening paren is
// at open, reading quotes inside it, and false if it never closes.
func (l *cwLexer) balanced(open int) (int, bool) {
	depth := 0
	var quote byte
	for j := open; j < len(l.s); j++ {
		c := l.s[j]
		switch {
		case quote == '\'':
			if c == '\'' {
				quote = 0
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
		case c == ' ' || c == '\t':
			l.endWord()
		case c == '\n':
			l.endCommand()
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
		case c == ';' || c == '&' || c == '|' || c == '(' || c == ')':
			if l.pending != "" {
				// An operator cannot be a redirection target.
				l.pending = ""
			}
			l.endCommand()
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
			l.startWord()
			if l.i+1 < len(s) {
				l.i++
				if s[l.i] != '\n' {
					l.word.WriteByte(s[l.i])
				}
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
	l.endCommand()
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
	for _, c := range cmds {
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
		w.command(c.words, depth)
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
	"do": true, "done": true, "while": true, "until": true, "time": true, "[[": true, "]]": true,
}

// command reads one simple command's words.
func (w *cwWalker) command(words []string, depth int) {
	for len(words) > 0 {
		if shellKeywords[words[0]] || isAssignment(words[0]) {
			words = words[1:]
			continue
		}
		next, done := w.unwrap(words, depth)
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
	switch name {
	case "for", "case", "esac", "in", "function", "select":
		// Loop and case words hold data, not commands; the commands in
		// their bodies are separate simple commands.
		return
	case "cd", "pushd":
		w.changeDir(args)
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
		w.optionTarget(args, "o", []string{"output"}, "kSTTt", []string{"key", "field-separator", "temporary-directory", "buffer-size", "parallel", "batch-size", "compress-program", "files0-from", "random-source", "sort"})
	case "uniq":
		ops := plainOperands(args, "fsw", []string{"skip-fields", "skip-chars", "check-chars", "group", "all-repeated"})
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
		w.optionTarget(args, "d", nil, "xZ", nil)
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
		// Mostly readers, but each has an option that writes a file or
		// runs a command (rg --pre, file -C, bat --generate-config-file,
		// hostname -F, date -f, pr -o, ...). Read only with no option that
		// takes such an effect is too fine a line to draw per utility, so
		// a protected path given to one is a possible target.
		if readerOnlyArgs(args) {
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

// readerOnlyArgs reports that a mostly-reading utility was given no option
// at all, so none of its writing or command-running options applies.
func readerOnlyArgs(args []string) bool {
	for _, a := range args {
		if strings.HasPrefix(a, "-") && a != "-" && a != "--" {
			return false
		}
	}
	return true
}

// xxd writes its second operand; with -r it converts a dump back to bytes,
// and without an output operand it writes standard output.
func (w *cwWalker) xxd(args []string) {
	ops := plainOperands(args, "cglosn", []string{"cols", "groupsize", "len", "seek", "name"})
	if len(ops) >= 2 {
		w.write(ops[1])
	}
}

// unwrap reads a command that runs the rest of its words as another command,
// returning those words. done reports that the command was read in full
// (a nested script). nil, false means words[0] is not a wrapper.
func (w *cwWalker) unwrap(words []string, depth int) (next []string, done bool) {
	name := cwCommandName(words[0])
	args := words[1:]
	switch name {
	case "sudo", "doas":
		return skipOptions(args, "ugChpDrtUT", []string{"user", "group", "host", "prompt", "chdir", "role", "type", "other-user", "close-from", "command-timeout"}), false
	case "env":
		return w.env(args, depth)
	case "nohup", "setsid", "builtin", "unbuffer", "chronic", "nocache", "catchsegv":
		return skipOptions(args, "", nil), false
	case "command":
		rest := skipOptions(args, "", nil)
		for _, a := range args {
			if a == "-v" || a == "-V" {
				return nil, true
			}
		}
		return rest, false
	case "exec":
		return skipOptions(args, "a", nil), false
	case "nice":
		return skipOptions(args, "n", []string{"adjustment"}), false
	case "ionice":
		return skipOptions(args, "cnp", []string{"class", "classdata", "pid", "pgid", "uid"}), false
	case "stdbuf":
		return skipOptions(args, "ioe", []string{"input", "output", "error"}), false
	case "timeout":
		rest := skipOptions(args, "sk", []string{"signal", "kill-after"})
		if len(rest) > 0 {
			rest = rest[1:] // duration
		}
		return rest, false
	case "time":
		return skipOptions(args, "fo", []string{"format", "output"}), false
	case "xargs":
		return skipOptions(args, "IiLlnPsdEae", []string{"replace", "max-lines", "max-args", "max-procs", "max-chars", "delimiter", "eof", "arg-file", "process-slot-var"}), false
	case "flock":
		rest := skipOptions(args, "wEc", []string{"timeout", "conflict-exit-code", "command"})
		for i, a := range args {
			if (a == "-c" || a == "--command") && i+1 < len(args) {
				w.script(args[i+1], depth+1)
				return nil, true
			}
		}
		if len(rest) > 0 {
			rest = rest[1:] // lock file
		}
		return rest, false
	case "strace", "ltrace":
		for i, a := range args {
			if a == "-o" && i+1 < len(args) {
				w.write(args[i+1])
			}
		}
		return skipOptions(args, "oepPsSuEIabX", nil), false
	case "busybox":
		return args, false
	case "watch":
		rest := skipOptions(args, "nd", []string{"interval", "differences"})
		w.script(strings.Join(rest, " "), depth+1)
		return nil, true
	case "eval":
		w.script(strings.Join(args, " "), depth+1)
		return nil, true
	case "sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "fish", "su", "runuser":
		if script, ok := shellScriptArg(args); ok {
			w.script(script, depth+1)
			return nil, true
		}
		if name == "su" || name == "runuser" {
			return nil, true
		}
		// A shell given a script file runs commands the text does not
		// show.
		w.unknown(args)
		return nil, true
	}
	return nil, false
}

// shellScriptArg returns the command string of sh -c and its relatives: the
// first operand after an option word that contains c.
func shellScriptArg(args []string) (string, bool) {
	cflag := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			continue
		}
		if a == "--command" && i+1 < len(args) {
			return args[i+1], true
		}
		if a == "-o" || a == "+o" || a == "-O" || a == "+O" || a == "--rcfile" || a == "--init-file" {
			// The option name or file is the next word, not an operand.
			i++
			continue
		}
		if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && len(a) > 1 {
			if strings.Contains(a[1:], "c") {
				cflag = true
			}
			continue
		}
		if strings.HasPrefix(a, "+") {
			continue
		}
		if cflag {
			return a, true
		}
		return "", false
	}
	return "", false
}

func (w *cwWalker) env(args []string, depth int) ([]string, bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return args[i+1:], false
		case a == "-S" || a == "--split-string":
			if i+1 < len(args) {
				w.script(strings.Join(args[i+1:], " "), depth+1)
			}
			return nil, true
		case strings.HasPrefix(a, "-S"):
			w.script(strings.Join(append([]string{a[2:]}, args[i+1:]...), " "), depth+1)
			return nil, true
		case strings.HasPrefix(a, "--split-string="):
			w.script(strings.Join(append([]string{strings.TrimPrefix(a, "--split-string=")}, args[i+1:]...), " "), depth+1)
			return nil, true
		case a == "-C" || a == "--chdir":
			if i+1 < len(args) {
				w.cwd = joinDir(w.cwd, args[i+1])
				i++
			}
		case strings.HasPrefix(a, "--chdir="):
			w.cwd = joinDir(w.cwd, strings.TrimPrefix(a, "--chdir="))
		case a == "-u" || a == "--unset":
			i++
		case strings.HasPrefix(a, "-"):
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
		shortValues = "tSmogZ"
		longValues = append(longValues, "mode", "owner", "group", "strip-program")
	case "cp":
		longValues = append(longValues, "reflink", "sparse", "preserve", "no-preserve")
	}
	opts, ops := readOptions(args, shortValues, longValues)
	linkMode := name == "ln" || name == "link"
	targetDir, hasTargetDir := "", false
	noTargetDir := false
	for _, o := range opts {
		switch {
		case o.name == "t" || o.name == "target-directory":
			targetDir, hasTargetDir = o.value, true
		case o.name == "T" || o.name == "no-target-directory":
			noTargetDir = true
		case name == "cp" && (o.name == "s" || o.name == "l" || o.name == "link" || o.name == "symbolic-link"):
			linkMode = true
		case name == "install" && (o.name == "d" || o.name == "directory"):
			for _, op := range ops {
				w.write(op)
			}
			return
		}
	}
	// A destination that does not exist yet becomes the moved, linked or
	// recursively copied tree itself.
	treeDest := name == "mv" || linkMode || hasOption(opts, "r", "R", "a", "recursive", "archive")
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
		shortValues, longValues = "mZ", []string{"mode", "context"}
	case "touch":
		shortValues, longValues = "drt", []string{"date", "reference", "time"}
	case "truncate":
		shortValues, longValues = "sr", []string{"size", "reference"}
	case "shred":
		shortValues, longValues = "nsr", []string{"iterations", "size", "random-source", "remove"}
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
		// A symbolic mode such as -x or -w reads as an option word.
		_, ops = readOptions(args, "", []string{"reference"})
		var kept []string
		for _, a := range args {
			if strings.HasPrefix(a, "-") && strings.Trim(a[1:], "rwxXstugo") == "" && len(a) > 1 {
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

// sedWriteRe matches a sed w or W command, or the w flag of an s command,
// with its file name: GNU sed manual, "Commands for sed gurus" and "The s
// command". The file name runs to the end of the line.
var sedWriteRe = regexp.MustCompile(`(?:^|[;{}\n0-9$/!])\s*[wW]\s*([^\n;}]+)`)

// sedExecRe matches a sed e command or the e flag of an s command, which
// run a shell command (GNU extension).
var sedExecRe = regexp.MustCompile(`(?:^|[;{}\n0-9$/!])\s*e(?:\s|$|;)|/[gpiImM0-9]*e[gpiImM0-9]*(?:\s|$|;)`)

func (w *cwWalker) sedScript(script string) {
	for _, m := range sedWriteRe.FindAllStringSubmatch(script, -1) {
		if f := strings.TrimSpace(m[1]); f != "" && f != "/dev/stdout" && f != "/dev/stderr" {
			w.write(f)
		}
	}
	if sedExecRe.MatchString(script) {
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
// output or runs a command may write files the text names.
func (w *cwWalker) awk(args []string) {
	opts, ops := readOptions(args, "fvFiEe", []string{"file", "assign", "field-separator", "include", "load", "exec", "source"})
	inPlace, scripted := false, false
	for _, o := range opts {
		switch o.name {
		case "i", "include":
			if o.value == "inplace" || o.value == "inplace.awk" {
				inPlace = true
			}
		case "f", "file", "E", "exec":
			scripted = true
		case "e", "source":
			scripted = true
			if strings.ContainsAny(o.value, ">|") || strings.Contains(o.value, "system") {
				w.scriptWords(o.value)
			}
		}
	}
	if !scripted && len(ops) > 0 {
		if strings.ContainsAny(ops[0], ">|") || strings.Contains(ops[0], "system") {
			w.scriptWords(ops[0])
		}
		ops = ops[1:]
	}
	if inPlace {
		for _, op := range ops {
			w.write(op)
		}
	}
}

func (w *cwWalker) yq(args []string) {
	opts, ops := readOptions(args, "oIpe", []string{"output-format", "indent", "input-format", "expression", "front-matter"})
	if !hasOption(opts, "i", "inplace") {
		return
	}
	if len(ops) > 0 && !hasOption(opts, "e", "expression") {
		ops = ops[1:]
	}
	for _, op := range ops {
		w.write(op)
	}
}

// patch writes the file it is given as its first operand, or -o.
func (w *cwWalker) patch(args []string) {
	opts, ops := readOptions(args, "oipdDrBYzVgF", []string{"output", "input", "strip", "directory", "ifdef", "reject-file", "prefix", "basename-prefix", "suffix", "version-control", "get", "fuzz"})
	for _, o := range opts {
		switch o.name {
		case "o", "output", "r", "reject-file":
			w.write(o.value)
		case "d", "directory":
			w.cwd = joinDir(w.cwd, o.value)
		}
	}
	if len(ops) > 0 {
		w.write(ops[0])
	} else {
		// The file names come from the patch on input.
		w.partial = true
	}
}

// remoteCopy reads rsync and scp: the last operand is the destination unless
// it names a remote host.
func (w *cwWalker) remoteCopy(name string, args []string) {
	shortValues, longValues := "eFfiloPST", []string{"rsh", "exclude", "include", "filter", "files-from", "exclude-from", "include-from", "log-file", "backup-dir", "suffix", "temp-dir", "partial-dir", "compare-dest", "copy-dest", "link-dest", "chmod", "chown", "password-file", "port", "out-format", "max-size", "min-size", "timeout", "contimeout", "rsync-path", "bwlimit", "only-write-batch", "write-batch", "read-batch", "usermap", "groupmap", "info", "debug", "protocol", "iconv", "sockopts", "skip-compress", "max-delete", "block-size", "checksum-choice", "compress-choice", "compress-level", "modify-window", "outbuf", "stop-after", "stop-at", "address"}
	if name == "scp" {
		shortValues, longValues = "cDFiJloPS", nil
	}
	opts, ops := readOptions(args, shortValues, longValues)
	for _, o := range opts {
		if o.name == "log-file" || o.name == "only-write-batch" || o.name == "write-batch" {
			w.write(o.value)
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
	if hasOption(opts, "remove-source-files") {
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

// curl writes -o/--output files, files under --output-dir, and the files
// named by --dump-header, --cookie-jar, --trace and --stderr.
func (w *cwWalker) curl(args []string) {
	opts, _ := readOptions(args, "AbcCdDeEFHKmoPQrtTuUwxXyYz", []string{"output", "output-dir", "dump-header", "cookie-jar", "trace", "trace-ascii", "stderr", "etag-save", "hsts", "alt-svc", "data", "data-binary", "data-raw", "data-urlencode", "header", "user-agent", "referer", "url", "user", "request", "proxy", "config", "cookie", "form", "upload-file", "write-out", "max-time", "connect-timeout", "range", "continue-at", "cert", "key", "cacert", "resolve", "connect-to", "time-cond", "telnet-option", "quote", "proxy-user", "speed-limit", "speed-time", "ftp-port"})
	outputDir := ""
	for _, o := range opts {
		switch o.name {
		case "o", "output", "D", "dump-header", "c", "cookie-jar", "trace", "trace-ascii", "stderr", "etag-save", "hsts", "alt-svc":
			if o.value != "-" {
				w.write(o.value)
			}
		case "output-dir":
			outputDir = o.value
		}
	}
	if outputDir != "" {
		w.writeTree(outputDir)
	}
}

func (w *cwWalker) wget(args []string) {
	opts, _ := readOptions(args, "OoaPetTwQiBUlARDIXH", []string{"output-document", "output-file", "append-output", "directory-prefix", "execute", "tries", "timeout", "wait", "quota", "input-file", "base", "user-agent", "level", "accept", "reject", "domains", "include-directories", "exclude-directories", "header", "post-data", "post-file", "body-data", "body-file", "method", "save-cookies", "load-cookies", "user", "password", "referer", "warc-file"})
	for _, o := range opts {
		switch o.name {
		case "O", "output-document", "o", "output-file", "a", "append-output", "save-cookies":
			if o.value != "-" {
				w.write(o.value)
			}
		case "P", "directory-prefix":
			w.writeTree(o.value)
		}
	}
}

// tar writes into -C/--directory when it extracts, and writes the -f
// archive when it creates or appends. The first word may be an old-style
// letter bundle without a dash, whose value letters take the following
// words in order.
func (w *cwWalker) tar(args []string) {
	const valueLetters = "fCTXbgKNVIH"
	longValues := []string{"file", "directory", "files-from", "exclude-from", "blocking-factor", "listed-incremental", "starting-file", "newer", "label", "use-compress-program", "format", "exclude", "transform", "owner", "group", "mode", "mtime", "to-command", "info-script", "new-volume-script", "volno-file", "index-file", "checkpoint-action", "suffix"}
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
	opts, _ := readOptions(args, valueLetters, longValues)
	opts = append(bundleOpts, opts...)
	extract := hasOption(opts, "x", "extract", "get")
	create := hasOption(opts, "c", "create", "r", "append", "u", "update", "A", "catenate", "concatenate", "delete")
	for _, o := range opts {
		switch o.name {
		case "C", "directory":
			if extract {
				w.writeTree(o.value)
			}
		case "f", "file":
			if create && o.value != "-" {
				w.write(o.value)
			}
		case "to-command", "info-script", "new-volume-script":
			w.unknown([]string{o.value})
		}
	}
}

// find writes only through actions that delete or print to a file, or that
// run a command.
func (w *cwWalker) find(args []string, depth int) {
	for i, a := range args {
		switch a {
		case "-delete":
			for _, p := range args[:i] {
				if strings.HasPrefix(p, "-") || p == "(" || p == "!" {
					break
				}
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
			w.command(args[i+1:end], depth+1)
			// {} stands for every file find visits under its start paths.
			for _, p := range args[:i] {
				if strings.HasPrefix(p, "-") || p == "(" || p == "!" {
					break
				}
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
// core.hooksPath), mv, rm and clone.
func (w *cwWalker) git(words []string, depth int) {
	args := words[1:]
	i := 0
	for ; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-C" && i+1 < len(args):
			w.cwd = joinDir(w.cwd, args[i+1])
			i++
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
		_, ops := readOptions(rest, "obcujC", []string{"origin", "branch", "config", "upload-pack", "reference", "reference-if-able", "separate-git-dir", "depth", "shallow-since", "shallow-exclude", "template", "jobs", "server-option", "filter", "bundle-uri", "ref-format", "object-format", "initial-branch", "shared"})
		want := 2
		if sub == "init" {
			want = 1
		}
		if len(ops) >= want {
			w.writeTree(ops[want-1])
		}
	}
	_ = depth
}

// gitConfig reports a write when the command sets core.hooksPath: a key
// followed by a value, in the legacy form or with the set subcommand.
// Reading, listing and unsetting the key do not redirect hooks to a new
// directory.
func (w *cwWalker) gitConfig(args []string) {
	opts, ops := readOptions(args, "f", []string{"file", "blob", "type", "default", "comment", "value"})
	for _, o := range opts {
		switch o.name {
		case "get", "get-all", "get-regexp", "get-urlmatch", "list", "l", "unset", "unset-all", "rename-section", "remove-section", "edit", "e", "get-color", "get-colorbool":
			return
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
	if len(ops) >= 2 && strings.EqualFold(ops[0], "core.hooksPath") {
		w.write(gitHooksTarget)
	}
}

// commandTargetMatch holds one call's command write targets with their local
// path spellings, read once for every rule that uses them.
type commandTargetMatch struct {
	definite, changed, possible []string
	joins                       []cwJoin
	overflow                    bool
}

// commandWriteTargets reads the targets of the submitted values and of each
// normalized view of them, so a spelling the views resolve (quotes, $IFS,
// escapes, look-alike characters) is read as the command it runs.
func (pc *Config) commandWriteTargets(argStrings []string, views []argView, gitTool bool) (commandTargetMatch, []string) {
	texts := append([]string(nil), argStrings...)
	for _, v := range views {
		if v.joined != "" && !containsString(texts, v.joined) {
			texts = append(texts, v.joined)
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
