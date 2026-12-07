// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// A word in a write position is read as exact only when every part of it is
// text this reader knows without running anything:
//
//  1. literal text: unquoted text with no unquoted pattern character, single
//     quotes, $'...' quotes, double-quoted literal text, a leading ~ or ~/;
//  2. a small literal comma brace ({a,b,c}: at most maxExactBraceAlternatives
//     alternatives, each pure literal, no nesting, no sequence);
//  3. a simple parameter expansion ($NAME or ${NAME}) that is either
//     (a) an environment variable the text never assigns, double-quoted and
//     the first part of the word (or $HOME and ~, which may be unquoted and
//     need only be followed by literal text), whose value is unknown and
//     stays the documented limit, or
//     (b) a variable the text sets once, to literal text, before using it (see
//     cwVarInfo), which is replaced by that value.
//
// Everything else (command and process substitution, arithmetic, parameter
// operators, positional parameters, unquoted variables, variables the text
// changes, patterns, brace sequences) is not exact. A command that writes a
// word that is not exact reports an incomplete check (cwWalker.unseen).

// cwShellValueVars are variables the shell itself sets or recomputes: their
// value is neither what the text assigns nor a stable environment value, so a
// word that uses one is never exact.
var cwShellValueVars = map[string]bool{
	"RANDOM": true, "SRANDOM": true, "SECONDS": true, "LINENO": true, "BASHPID": true,
	"EPOCHSECONDS": true, "EPOCHREALTIME": true, "HISTCMD": true, "BASH_COMMAND": true,
	"BASH_SUBSHELL": true, "PIPESTATUS": true, "FUNCNAME": true, "BASH_ARGV0": true,
	"BASH_ARGV": true, "BASH_ARGC": true, "BASH_SOURCE": true, "BASH_LINENO": true,
	"BASH_EXECUTION_STRING": true, "PPID": true, "UID": true, "EUID": true, "GROUPS": true,
	"DIRSTACK": true, "COPROC": true, "OLDPWD": true,
}

// maxExactBraceAlternatives bounds the alternatives of one literal brace.
const maxExactBraceAlternatives = 16

// maxCommandBraceExpansions bounds the words a word's literal braces expand
// to. A word past the bound is not exact.
const maxCommandBraceExpansions = 64

// cwLitVar is a variable set once to literal text by a statement certain to
// run before later statements.
type cwLitVar struct {
	val string
	off uint
}

// cwVarInfo records how the text of one script assigns variables. It is read
// before the script's commands are walked, so a use is classified by every
// assignment in the text, not only the ones before it.
type cwVarInfo struct {
	// count is how many times each name is assigned or changed by any
	// mechanism: an assignment (plain, +=, array, element), a prefix
	// assignment, declare/export/local/readonly/typeset, for and select,
	// read, mapfile, readarray, printf -v, getopts, let and (( )),
	// ${NAME:=x}, unset.
	count map[string]int
	// lit holds the names that are candidates for rule 3(b): assigned by a
	// standalone assignment command that is a top-level statement or the
	// leftmost command of a top-level && chain, to literal text.
	lit map[string]cwLitVar
	// nonLit marks names assigned as arrays, elements or with +=.
	nonLit map[string]bool
	// traps are the action words of the trap commands the scan found.
	traps []*syntax.Word
	// off3b disables rule 3(b) for the whole text: eval, source, namerefs,
	// unset, aliases or an assignment this reader cannot attribute to a name.
	off3b bool
	// cur is the offset of the statement being walked in this script's text.
	// frozen counts nested walks of other text (a trap body) in the same
	// variable context, which keep the offset of the statement that holds
	// them.
	cur    uint
	frozen int
}

// noVarInfo is the reading of a text with no assignments.
var noVarInfo = &cwVarInfo{}

func (vi *cwVarInfo) assigned(name string) int {
	if vi == nil || name == "" {
		return 0
	}
	return vi.count[name]
}

func (vi *cwVarInfo) add(name string) {
	if name == "" {
		return
	}
	if vi.count == nil {
		vi.count = make(map[string]int)
	}
	vi.count[name]++
}

func (vi *cwVarInfo) markNonLit(name string) {
	if vi.nonLit == nil {
		vi.nonLit = make(map[string]bool)
	}
	vi.nonLit[name] = true
}

// literalValue returns the value of name when rule 3(b) applies at the
// statement offset off.
func (vi *cwVarInfo) literalValue(name string, off uint) (string, bool) {
	if vi == nil || vi.off3b || vi.count[name] != 1 || vi.nonLit[name] || name == "HOME" {
		return "", false
	}
	lv, ok := vi.lit[name]
	if !ok || lv.off >= off {
		return "", false
	}
	if strings.HasPrefix(lv.val, "~") && vi.assigned("HOME") > 0 {
		// The shell expanded ~ with whatever HOME held at the assignment.
		return "", false
	}
	return lv.val, true
}

// analyzeVars reads the assignments in stmts. parent, when set, is the
// variable context of the script that started this one: a variable it assigns
// reaches the shells that script starts, in the environment, with a value this
// reader does not follow.
func analyzeVars(stmts []*syntax.Stmt, parent *cwVarInfo) *cwVarInfo {
	vi := &cwVarInfo{}
	if parent != nil {
		// A variable the enclosing text assigns reaches the script in the
		// environment with a value this reader does not follow.
		for name, n := range parent.count {
			vi.count = mapSet(vi.count, name, n)
		}
	}
	vi.scan(&syntax.File{Stmts: stmts})
	for _, st := range stmts {
		vi.candidates(st)
	}
	// A trap body runs in this shell, so its assignments count. Its text is
	// read once the variables set to literal text are known, because the
	// action may be built from them.
	for len(vi.traps) > 0 {
		action := vi.traps[0]
		vi.traps = vi.traps[1:]
		vi.scanTrap(action)
	}
	return vi
}

func mapSet(m map[string]int, k string, v int) map[string]int {
	if m == nil {
		m = make(map[string]int)
	}
	m[k] = v
	return m
}

// scan counts every assignment and flags every mechanism that disables rule
// 3(b) in node, including nested scripts the text hands to trap.
func (vi *cwVarInfo) scan(node syntax.Node) {
	syntax.Walk(node, func(n syntax.Node) bool {
		switch x := n.(type) {
		case *syntax.Assign:
			if x.Name != nil {
				vi.add(x.Name.Value)
				if x.Append || x.Array != nil || x.Index != nil {
					vi.markNonLit(x.Name.Value)
				}
			}
		case *syntax.DeclClause:
			vi.declClause(x)
		case *syntax.ForClause:
			if x.Select {
				vi.add("REPLY")
			}
			if wi, ok := x.Loop.(*syntax.WordIter); ok {
				if wi.Name != nil {
					vi.add(wi.Name.Value)
				}
				for _, nm := range wi.Names {
					vi.add(nm.Value)
				}
			}
		case *syntax.CoprocClause:
			if x.Name != nil {
				if name, ok := literalText(x.Name); ok {
					vi.add(name)
				} else {
					vi.off3b = true
				}
			}
		case *syntax.ParamExp:
			if x.Exp != nil && x.Param != nil && (x.Exp.Op == syntax.AssignUnset || x.Exp.Op == syntax.AssignUnsetOrNull) {
				vi.add(x.Param.Value)
			}
		case *syntax.BinaryArithm:
			if x.Op == syntax.Assgn || x.Op >= syntax.AddAssgn && x.Op <= syntax.PowAssgn {
				vi.arithTarget(x.X)
			}
		case *syntax.UnaryArithm:
			if x.Op == syntax.Inc || x.Op == syntax.Dec {
				vi.arithTarget(x.X)
			}
		case *syntax.LetClause:
			for _, e := range x.Exprs {
				text := printSyntaxNode(e)
				if strings.ContainsAny(text, "$`") {
					vi.off3b = true
				}
				for _, id := range identifiers(text) {
					vi.add(id)
				}
			}
		case *syntax.BinaryTest:
			if x.Op == syntax.TsReMatch {
				vi.add("BASH_REMATCH")
			}
		case *syntax.CallExpr:
			vi.callExpr(x)
		}
		return true
	})
}

// arithTarget counts the names an arithmetic assignment may set.
func (vi *cwVarInfo) arithTarget(x syntax.ArithmExpr) {
	text := printSyntaxNode(x)
	if strings.ContainsAny(text, "$`") {
		vi.off3b = true
	}
	for _, id := range identifiers(text) {
		vi.add(id)
	}
}

// identifiers returns the identifier-shaped tokens of text.
func identifiers(text string) []string {
	var out []string
	start := -1
	for i := 0; i <= len(text); i++ {
		var c byte
		if i < len(text) {
			c = text[i]
		}
		isID := c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || start >= 0 && c >= '0' && c <= '9'
		switch {
		case isID && start < 0:
			start = i
		case !isID && start >= 0:
			out = append(out, text[start:i])
			start = -1
		}
	}
	return out
}

func (vi *cwVarInfo) declClause(dc *syntax.DeclClause) {
	if dc.Variant != nil && dc.Variant.Value == "nameref" {
		vi.off3b = true
	}
	for _, a := range dc.Args {
		if a.Name != nil {
			continue // counted as an assignment
		}
		// An option word, or a word the parser could not read as a name.
		text, ok := literalText(a.Value)
		switch {
		case !ok:
			vi.off3b = true
		case len(text) > 1 && (text[0] == '-' || text[0] == '+') && strings.ContainsRune(text[1:], 'n') &&
			(dc.Variant == nil || dc.Variant.Value != "export"):
			// -n makes a nameref, except for export, where it un-exports.
			vi.off3b = true
		case !strings.HasPrefix(text, "-") && !strings.HasPrefix(text, "+"):
			vi.add(text)
		}
	}
}

// builtinName returns the builtin or command a simple command's words run,
// looking through `command` and `builtin`, with the words after it. known is
// false when that word is not literal text and holds no slash (a variable
// could name any builtin).
func builtinName(args []*syntax.Word) (name string, rest []*syntax.Word, known bool) {
	for len(args) > 0 {
		lit, ok := literalText(args[0])
		if !ok {
			return "", nil, wordHasLiteralSlash(args[0])
		}
		name = lit
		if name != "command" && name != "builtin" {
			return name, args[1:], true
		}
		args = args[1:]
		for len(args) > 0 {
			if o, ok := literalText(args[0]); ok && strings.HasPrefix(o, "-") {
				args = args[1:]
				continue
			}
			break
		}
	}
	return "", nil, true
}

func wordHasLiteralSlash(w *syntax.Word) bool {
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			if strings.Contains(p.Value, "/") {
				return true
			}
		case *syntax.SglQuoted:
			if strings.Contains(p.Value, "/") {
				return true
			}
		case *syntax.DblQuoted:
			for _, dp := range p.Parts {
				if l, ok := dp.(*syntax.Lit); ok && strings.Contains(l.Value, "/") {
					return true
				}
			}
		}
	}
	return false
}

func (vi *cwVarInfo) callExpr(ce *syntax.CallExpr) {
	for _, a := range ce.Args {
		// env F=x cmd, sudo HOME=x cmd: the command run, and any script it
		// starts, sees a value the text sets. Counting every NAME= word is
		// stricter than needed for arguments that only look like one
		// (make CC=gcc), never looser.
		if name, ok := assignmentWordName(a); ok {
			vi.add(name)
		}
	}
	if len(ce.Args) > 0 {
		// A wrapper that sets the environment for the command it runs reads
		// any word as NAME=value after quote removal; a word whose text is
		// not shown may set any name.
		if w0, ok := literalText(ce.Args[0]); ok && cwEnvSettingWrappers[w0] {
			for _, a := range ce.Args[1:] {
				if _, lit := literalText(a); !lit {
					if _, named := assignmentWordName(a); !named {
						vi.off3b = true
					}
				}
			}
		}
	}
	if len(ce.Args) == 0 {
		return
	}
	name, rest, known := builtinName(ce.Args)
	if !known {
		vi.off3b = true
		return
	}
	// names reads each literal word as a variable name; a word that is not
	// literal may be any name.
	names := func(skipOpts bool) {
		for _, a := range rest {
			text, ok := literalText(a)
			switch {
			case !ok:
				vi.off3b = true
			case skipOpts && strings.HasPrefix(text, "-"):
			default:
				vi.add(strings.TrimLeft(strings.SplitN(text, "=", 2)[0], "-"))
			}
		}
	}
	switch name {
	case "cd", "pushd", "popd":
		// The shell sets PWD and OLDPWD when it changes directory.
		vi.add("PWD")
		vi.add("OLDPWD")
	case "select":
		vi.add("REPLY")
	}
	switch name {
	case "eval", "source", ".", "alias":
		vi.off3b = true
	case "unset":
		vi.off3b = true
		names(true)
	case "read", "mapfile", "readarray", "getopts":
		// Without a name, read sets REPLY and mapfile sets MAPFILE; getopts
		// also sets OPTARG and OPTIND.
		switch name {
		case "read":
			vi.add("REPLY")
		case "mapfile", "readarray":
			vi.add("MAPFILE")
		case "getopts":
			vi.add("OPTARG")
			vi.add("OPTIND")
		}
		names(true)
	case "declare", "typeset", "local", "export", "readonly":
		for _, a := range rest {
			text, ok := literalText(a)
			switch {
			case !ok:
				vi.off3b = true
			case strings.HasPrefix(text, "-") || strings.HasPrefix(text, "+"):
				if strings.ContainsRune(text[1:], 'n') && name != "export" {
					vi.off3b = true
				}
			default:
				vi.add(strings.SplitN(text, "=", 2)[0])
			}
		}
	case "wait":
		for _, a := range rest {
			if text, ok := literalText(a); ok && strings.HasPrefix(text, "-") && strings.ContainsRune(text, 'p') {
				names(true)
				break
			}
		}
	case "printf":
		if len(rest) == 0 {
			return
		}
		first, ok := literalText(rest[0])
		switch {
		case !ok:
			vi.off3b = true
		case first == "-v" && len(rest) > 1:
			if nm, ok := literalText(rest[1]); ok {
				vi.add(nm)
			} else {
				vi.off3b = true
			}
		case strings.HasPrefix(first, "-v") && len(first) > 2:
			vi.add(first[2:])
		}
	case "trap":
		if action, ok := trapAction(rest); ok {
			vi.traps = append(vi.traps, action)
		}
	}
}

// scanTrap reads the body a trap action runs, in this variable context. An
// action made of literal text and variables set once to literal text is read
// with their values; any other action may run anything.
func (vi *cwVarInfo) scanTrap(action *syntax.Word) {
	text, ok := vi.actionText(action)
	if !ok {
		vi.off3b = true
		return
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(text), "")
	if err != nil {
		vi.off3b = true
		return
	}
	vi.scan(f)
}

// actionText is the text of a word made of literal text and variables set
// once to literal text.
func (vi *cwVarInfo) actionText(word *syntax.Word) (string, bool) {
	var b strings.Builder
	param := func(pe *syntax.ParamExp) bool {
		name, simple := simpleParamName(pe)
		if !simple || vi.nonLit[name] || name == "HOME" {
			return false
		}
		lv, ok := vi.lit[name]
		if !ok {
			return false
		}
		b.WriteString(lv.val)
		return true
	}
	for _, part := range word.Parts {
		switch p := part.(type) {
		case *syntax.ParamExp:
			if !param(p) {
				return "", false
			}
		case *syntax.DblQuoted:
			for _, dp := range p.Parts {
				switch dpp := dp.(type) {
				case *syntax.Lit:
					b.WriteString(unescapeDoubleQuotedLit(dpp.Value))
				case *syntax.ParamExp:
					if !param(dpp) {
						return "", false
					}
				default:
					return "", false
				}
			}
		default:
			text, ok := literalText(&syntax.Word{Parts: []syntax.WordPart{part}})
			if !ok {
				return "", false
			}
			b.WriteString(text)
		}
	}
	return b.String(), true
}

// trapAction returns the action word of trap's operands: the first operand
// after its options when a signal follows it. ok is false for the forms that
// only list or reset traps.
func trapAction(words []*syntax.Word) (*syntax.Word, bool) {
	var ops []*syntax.Word
	for _, w := range words {
		if text, ok := literalText(w); ok && len(ops) == 0 && strings.HasPrefix(text, "-") && text != "-" {
			continue
		}
		ops = append(ops, w)
	}
	if len(ops) < 2 {
		return nil, false
	}
	return ops[0], true
}

// candidates records the variables stmt sets once to literal text before the
// statements after it: a standalone assignment command that is a top-level
// statement or the leftmost command of a top-level && chain.
func (vi *cwVarInfo) candidates(st *syntax.Stmt) {
	if st == nil || st.Background || st.Coprocess || st.Negated {
		return
	}
	cur := st
	for {
		bc, ok := cur.Cmd.(*syntax.BinaryCmd)
		if !ok || bc.Op != syntax.AndStmt || bc.X == nil {
			break
		}
		cur = bc.X
	}
	ce, ok := cur.Cmd.(*syntax.CallExpr)
	if !ok || len(ce.Args) > 0 || cur.Background || cur.Negated {
		return
	}
	for _, a := range ce.Assigns {
		if a.Name == nil || a.Append || a.Array != nil || a.Index != nil {
			continue
		}
		val := ""
		if a.Value != nil {
			v, ok := literalText(a.Value)
			if !ok || strings.ContainsAny(v, "{}") || strings.Contains(v, ":~") {
				continue
			}
			if tilde, _, _ := strings.Cut(v, "/"); strings.HasPrefix(v, "~") && tilde != "~" {
				// ~user, ~+ and ~- name directories the text does not show.
				continue
			}
			val = v
		}
		if vi.lit == nil {
			vi.lit = make(map[string]cwLitVar)
		}
		vi.lit[a.Name.Value] = cwLitVar{val: val, off: a.Pos().Offset()}
	}
}

// literalText returns the text of a word made only of unquoted text without
// pattern characters, single quotes, $'...' and double-quoted literal text.
// Escapes are decoded; a leading ~ is kept as written.
func literalText(word *syntax.Word) (string, bool) {
	if word == nil || hasSplitDollarContinuation(word.Parts) {
		return "", false
	}
	var b strings.Builder
	for _, part := range word.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			s, glob := unescapeUnquotedLit(p.Value)
			if glob {
				return "", false
			}
			b.WriteString(s)
		case *syntax.SglQuoted:
			if p.Dollar {
				b.WriteString(decodeANSIC(p.Value))
			} else {
				b.WriteString(p.Value)
			}
		case *syntax.DblQuoted:
			if hasSplitDollarContinuation(p.Parts) {
				return "", false
			}
			for _, dp := range p.Parts {
				lit, ok := dp.(*syntax.Lit)
				if !ok {
					return "", false
				}
				b.WriteString(unescapeDoubleQuotedLit(lit.Value))
			}
		default:
			return "", false
		}
	}
	return b.String(), true
}

// simpleParamName returns the name of a $NAME or ${NAME} expansion with no
// operator, subscript, indirection, length or slice, when NAME is an
// identifier. Positional and special parameters are not.
func simpleParamName(pe *syntax.ParamExp) (string, bool) {
	if pe == nil || pe.Param == nil || pe.Flags != nil || pe.Excl || pe.Length || pe.Width || pe.IsSet ||
		pe.NestedParam != nil || pe.Index != nil || len(pe.Subscripts) > 0 || pe.Slice != nil ||
		pe.Repl != nil || pe.Names != 0 || pe.Exp != nil || len(pe.Modifiers) > 0 {
		return "", false
	}
	name := pe.Param.Value
	if name == "" || name == "_" {
		return "", false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c != '_' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (i == 0 || c < '0' || c > '9') {
			return "", false
		}
	}
	return name, true
}

// exactWord reads word as exact text (see the rules at the top of this file).
// vals are the words it expands to: one, unless it holds literal braces.
// dynamic reports a value only the environment holds (an environment variable
// the text does not assign); it is read as written, as a possible target.
// ok is false for a word that is not exact.
func (w *cwWalker) exactWord(word *syntax.Word) (vals []string, dynamic, ok bool) {
	if word == nil {
		return nil, false, false
	}
	syntax.SplitBraces(word)
	if hasSplitDollarContinuation(word.Parts) {
		return nil, false, false
	}
	vi := w.vi
	if vi == nil {
		vi = noVarInfo
	}
	vals = []string{""}
	appendAll := func(text string) {
		for i := range vals {
			vals[i] += text
		}
	}
	// param reads one expansion. first reports that nothing precedes it in
	// the word; quoted that it sits in double quotes.
	param := func(pe *syntax.ParamExp, first, quoted bool) bool {
		name, simple := simpleParamName(pe)
		if !simple || cwShellValueVars[name] || vi.off3b {
			// With eval, source, a nameref or an assignment to a name the
			// text does not show, any variable may hold a value the text
			// sets out of sight, HOME among them.
			return false
		}
		switch n := vi.assigned(name); {
		case n == 0 && name == "HOME":
			// $HOME is the user's home wherever it sits in the word, as
			// long as no unknown value came before it.
			if dynamic || !quoted && vi.count["IFS"] > 0 {
				return false
			}
			appendAll("$HOME")
			return true
		case n == 0:
			if !first || !quoted {
				return false
			}
			dynamic = true
			appendAll(printSyntaxNode(pe))
			return true
		}
		val, lit := vi.literalValue(name, vi.cur)
		if !lit {
			return false
		}
		if !quoted && (val == "" || strings.ContainsAny(val, " \t\n*?[") || vi.count["IFS"] > 0) {
			return false
		}
		appendAll(val)
		return true
	}
	for i, part := range word.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			s, glob := unescapeUnquotedLit(p.Value)
			if glob {
				return nil, false, false
			}
			if i == 0 && strings.HasPrefix(p.Value, "~") {
				// Only ~ and ~/...: another user's home, ~+ and ~- are not
				// known. An assigned HOME changes what ~ is.
				if tilde, _, _ := strings.Cut(p.Value, "/"); tilde != "~" || vi.assigned("HOME") > 0 || vi.off3b {
					return nil, false, false
				}
			}
			if i == 0 && assignmentTildeUnknown(p.Value, vi) {
				// Bash also expands a tilde after = and : in a word shaped
				// like an assignment (dd of=~/x, PATH=a:~/b).
				return nil, false, false
			}
			appendAll(s)
		case *syntax.SglQuoted:
			if p.Dollar {
				appendAll(decodeANSIC(p.Value))
			} else {
				appendAll(p.Value)
			}
		case *syntax.DblQuoted:
			if hasSplitDollarContinuation(p.Parts) {
				return nil, false, false
			}
			for j, dp := range p.Parts {
				switch dpp := dp.(type) {
				case *syntax.Lit:
					appendAll(unescapeDoubleQuotedLit(dpp.Value))
				case *syntax.ParamExp:
					if !param(dpp, i == 0 && j == 0, true) {
						return nil, false, false
					}
				default:
					return nil, false, false
				}
			}
		case *syntax.ParamExp:
			if !param(p, i == 0, false) {
				return nil, false, false
			}
		case *syntax.BraceExp:
			alts, lit := literalBrace(p)
			if !lit || len(vals)*len(alts) > maxCommandBraceExpansions {
				return nil, false, false
			}
			if i == 0 {
				// Bash expands a tilde that starts a word after brace
				// expansion, so {~,x} is ~ and x.
				for _, alt := range alts {
					if tilde, _, _ := strings.Cut(alt, "/"); strings.HasPrefix(alt, "~") && (tilde != "~" || vi.assigned("HOME") > 0 || vi.off3b) {
						return nil, false, false
					}
				}
			}
			next := make([]string, 0, len(vals)*len(alts))
			for _, base := range vals {
				for _, alt := range alts {
					next = append(next, base+alt)
				}
			}
			vals = next
		default:
			return nil, false, false
		}
	}
	return vals, dynamic, true
}

// literalBrace expands a small comma brace whose alternatives are pure
// literal text.
func literalBrace(be *syntax.BraceExp) ([]string, bool) {
	if be.Sequence || len(be.Elems) > maxExactBraceAlternatives {
		return nil, false
	}
	alts := make([]string, 0, len(be.Elems))
	for _, elem := range be.Elems {
		text, ok := literalText(elem)
		if !ok {
			return nil, false
		}
		alts = append(alts, text)
	}
	return alts, true
}

// resolveWord reads a word of a command into the words it expands to. An
// exact word is its text. Any other word is one word marked opaque: the text
// does not show what it stands for, so a command that writes it reports an
// incomplete check. The substitutions inside it are walked for the commands
// they run.
func (w *cwWalker) resolveWord(word *syntax.Word, depth int) []cwWordVal {
	if word == nil {
		return nil
	}
	if vals, dynamic, ok := w.exactWord(word); ok {
		out := make([]cwWordVal, len(vals))
		for i, v := range vals {
			out[i] = cwWordVal{val: w.restore(v), dynamic: dynamic}
		}
		return out
	}
	w.walkWordSubsts(word, depth)
	// {A..z} passes through \ and `, which bash reads again after brace
	// expansion: it can quote text or open a command substitution the text
	// wrote as plain. A sequence may sit inside another brace, so every brace
	// in the word is checked.
	syntax.Walk(word, func(n syntax.Node) bool {
		if be, ok := n.(*syntax.BraceExp); ok && crossCaseLetterSequence(be) {
			w.unseen()
			return false
		}
		return true
	})
	wv := cwWordVal{val: w.restore(inexactText(word)), dynamic: true, inexact: true, opaque: computedWord(word)}
	if len(word.Parts) == 1 {
		if _, ok := word.Parts[0].(*syntax.ProcSubst); ok {
			// The word is the pipe itself; its commands were read.
			wv.inexact, wv.opaque, wv.procSubst = false, false, true
			return []cwWordVal{wv}
		}
	}
	for _, part := range word.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			if _, glob := unescapeUnquotedLit(p.Value); glob {
				wv.glob, wv.split = true, true
			}
		case *syntax.ExtGlob:
			wv.glob, wv.split = true, true
		case *syntax.BraceExp:
			wv.split = true
		case *syntax.ParamExp, *syntax.CmdSubst, *syntax.ArithmExp:
			wv.split = true
		}
	}
	return []cwWordVal{wv}
}

// inexactText is the text of a word that is not exact, as written inside its
// quotes: literal text decoded, expansions in their source form.
func inexactText(word *syntax.Word) string {
	var b strings.Builder
	for _, part := range word.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			s, _ := unescapeUnquotedLit(p.Value)
			b.WriteString(s)
		case *syntax.SglQuoted:
			if p.Dollar {
				b.WriteString(decodeANSIC(p.Value))
			} else {
				b.WriteString(p.Value)
			}
		case *syntax.DblQuoted:
			for _, dp := range p.Parts {
				if lit, ok := dp.(*syntax.Lit); ok {
					b.WriteString(unescapeDoubleQuotedLit(lit.Value))
				} else {
					b.WriteString(printSyntaxNode(dp))
				}
			}
		default:
			b.WriteString(printSyntaxNode(part))
		}
	}
	return b.String()
}

// crossCaseLetterSequence reports a letter brace sequence between an upper
// and a lower case letter, whose terms include \ and `.
func crossCaseLetterSequence(be *syntax.BraceExp) bool {
	if !be.Sequence || len(be.Elems) < 2 {
		return false
	}
	a, b := be.Elems[0].Lit(), be.Elems[1].Lit()
	if len(a) != 1 || len(b) != 1 {
		return false
	}
	upper := func(c byte) bool { return c >= 'A' && c <= 'Z' }
	lower := func(c byte) bool { return c >= 'a' && c <= 'z' }
	return upper(a[0]) && lower(b[0]) || lower(a[0]) && upper(b[0])
}

// computedWord reports a word the shell computes by running a command or
// evaluating arithmetic: it holds a command substitution, an arithmetic
// expansion or a process substitution, or an expansion whose operand does.
func computedWord(word *syntax.Word) bool {
	computed := false
	syntax.Walk(word, func(n syntax.Node) bool {
		switch n.(type) {
		case *syntax.CmdSubst, *syntax.ArithmExp, *syntax.ProcSubst:
			computed = true
		}
		return !computed
	})
	return computed
}

// isShellIdentifier reports a Bash variable name: a letter or underscore
// followed by letters, digits and underscores.
func isShellIdentifier(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '_' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (i == 0 || c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// cwEnvSettingWrappers run a command with NAME=value words added to its
// environment.
var cwEnvSettingWrappers = map[string]bool{"env": true, "sudo": true, "doas": true, "run0": true}

// assignmentWordName returns NAME for a word that reads as NAME=value after
// quote removal, when the text up to = is shown.
func assignmentWordName(word *syntax.Word) (string, bool) {
	var b strings.Builder
	for _, part := range word.Parts {
		text, ok := literalText(&syntax.Word{Parts: []syntax.WordPart{part}})
		if !ok {
			break
		}
		b.WriteString(text)
		if strings.Contains(text, "=") {
			break
		}
	}
	name, _, found := strings.Cut(b.String(), "=")
	if !found || !isShellIdentifier(name) {
		return "", false
	}
	return name, true
}

// assignmentTildeUnknown reports a word shaped like an assignment (NAME=...)
// whose unquoted text has a tilde after = or : that is not exactly ~ or ~/,
// or any such tilde once HOME may have changed.
func assignmentTildeUnknown(lit string, vi *cwVarInfo) bool {
	name, rest, found := strings.Cut(lit, "=")
	if !found || !isShellIdentifier(name) {
		return false
	}
	for i := 0; i < len(rest); i++ {
		if rest[i] != '~' || (i > 0 && rest[i-1] != ':') {
			continue
		}
		end := strings.IndexAny(rest[i:], "/:")
		tilde := rest[i:]
		if end >= 0 {
			tilde = rest[i : i+end]
		}
		if tilde != "~" || vi.assigned("HOME") > 0 || vi.off3b {
			return true
		}
	}
	return false
}
