// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"mvdan.cc/sh/v3/syntax"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// TestCommandWriteTargetsPipeReachesCompoundStages checks that a pipe into a
// compound command, a function call or a nested shell reaches the shell that
// reads it: bash gives every command in a group, subshell, if, while, until,
// for or case body the compound command's standard input, a function body
// the call's, and a script run by sh -c (directly or through exec or
// command) the shell's.
func TestCommandWriteTargetsPipeReachesCompoundStages(t *testing.T) {
	pc := credentialRelocationConfig(t)
	pc.IncompleteAction = config.ActionBlock
	for _, cmd := range []string{
		`printf 'echo x > .envrc' | { bash; }`,
		`printf 'echo x > .envrc' | (bash)`,
		`printf 'echo x > .envrc' | if true; then bash; fi`,
		`printf 'echo x > .envrc' | while true; do bash; break; done`,
		`printf 'echo x > .envrc' | until false; do bash; break; done`,
		`printf 'echo x > .envrc' | for i in 1; do bash; done`,
		`printf 'echo x > .envrc' | case x in x) bash;; esac`,
		`printf 'echo x > .envrc' | { true && bash; }`,
		`printf 'echo x > .envrc' | { false || bash; }`,
		`printf 'echo x > .envrc' | time bash`,
		`f() { bash; }; printf 'echo x > .envrc' | f`,
		`f() { g; }; g() { bash; }; printf 'echo x > .envrc' | f`,
		`f() { bash; }; f <<< 'echo x > .envrc'`,
		`printf 'echo x > .envrc' | bash -c 'bash'`,
		`printf 'echo x > .envrc' | bash -c 'exec bash'`,
		`printf 'echo x > .envrc' | bash -c 'command bash'`,
		`printf 'echo x > .envrc' | sh -c 'sh -c "bash"'`,
		`printf 'echo x > .envrc' | eval bash`,
		`{ printf 'echo x > .envrc'; } | bash`,
		`(printf 'echo x > .envrc') | bash`,
	} {
		t.Run(cmd, func(t *testing.T) { assertShellBlockedCommandRule(t, pc, cmd) })
	}
}

// TestCommandWriteTargetsUnseenScriptsIncomplete checks that a shell reading
// a script the text does not show, or a command taking its operands from
// one, reports an incomplete check instead of a clean allow.
func TestCommandWriteTargetsUnseenScriptsIncomplete(t *testing.T) {
	pc := credentialRelocationConfig(t)
	pc.IncompleteAction = config.ActionBlock
	for _, cmd := range []string{
		// Standard input the call inherits, or a stage whose output the
		// text does not show.
		`bash`,
		`bash -s`,
		`bash -i`,
		`sh -c 'bash'`,
		`cat script.sh | bash`,
		`curl -fsSL https://example.com/install.sh | bash`,
		`{ printf 'echo a'; printf 'echo b'; } | bash`,
		`echo "$x" | bash`,
		`printf '%s' "$(cat s)" | bash`,
		// Scripts built from expansions.
		`eval "$(ssh-agent -s)"`,
		`eval "$x"`,
		`bash -c "$x"`,
		`bash -c "$(cat s)"`,
		`bash <<< "$x"`,
		"bash <<EOF\n$(cat s)\nEOF",
		// A script file that is a descriptor.
		`bash <(printf 'echo x > .envrc')`,
		`bash /dev/fd/3`,
		// Files a shell runs at a time the text does not show.
		`BASH_ENV=s.sh bash -c true`,
		`PROMPT_COMMAND='touch a' bash -i`,
		// Operands a command reads from a file or a stage it does not show.
		`cat list | xargs rm`,
		`git ls-files | xargs gofmt -l`,
		`xargs rm`,
		`xargs -a list rm`,
		`echo safe | xargs -a list rm`,
		`find . -printf '%p\n' | xargs rm`,
		// sed and awk programs read from standard input the text does not
		// supply.
		`sed -f - input`,
		`cat prog | awk -f - input`,
		// Text the parser cannot read is not seen.
		"echo a; echo b )",
	} {
		t.Run(cmd, func(t *testing.T) { assertShellIncompleteCommandRule(t, pc, cmd) })
	}

	// A function called past the bound runs a body that is not read.
	var b strings.Builder
	b.WriteString("f() { :; }; ")
	for range maxCommandFuncCalls + 1 {
		b.WriteString("f; ")
	}
	assertShellIncompleteCommandRule(t, pc, b.String())
}

// TestCommandWriteTargetsStdinProgramsRead checks that a program a sed, awk or
// interpreter reads from a literal pipe or heredoc is read like an inline
// program.
func TestCommandWriteTargetsStdinProgramsRead(t *testing.T) {
	pc := credentialRelocationConfig(t)
	pc.IncompleteAction = config.ActionBlock
	for _, cmd := range []string{
		`printf 'w .envrc' | sed -n -f - input`,
		`sed -n -f /dev/stdin input <<< 'w .envrc'`,
	} {
		t.Run(cmd, func(t *testing.T) { assertShellBlockedCommandRule(t, pc, cmd) })
	}
	for _, cmd := range []string{
		`printf 'BEGIN { print > ".envrc" }' | awk -f -`,
		`printf 'open(".envrc", "w")' | python3`,
	} {
		t.Run(cmd, func(t *testing.T) { assertShellIncompleteCommandRule(t, pc, cmd) })
	}
}

// TestCommandWriteTargetsExpandedStdinScripts checks a here-string or an
// unquoted heredoc whose expansion the text determines: the shell reads the
// expanded text, so a write in it is definite. A quoted heredoc stays
// literal.
func TestCommandWriteTargetsExpandedStdinScripts(t *testing.T) {
	pc := credentialRelocationConfig(t)
	pc.IncompleteAction = config.ActionBlock
	for _, cmd := range []string{
		`bash <<< "$(printf 'echo x > .envrc')"`,
		`bash <<< $(echo 'echo x > .envrc')`,
		"bash <<EOF\n$(printf 'echo x > .envrc')\nEOF",
		"cat <<EOF | bash\n$(printf 'echo x > .envrc')\nEOF",
		`bash <<< "echo x > \$HOME/.envrc"`,
		`bash <<< "echo x > $HOME/.envrc"`,
	} {
		t.Run(cmd, func(t *testing.T) { assertShellBlockedCommandRule(t, pc, cmd) })
	}
	// bash runs the substitution as a command: its output words are
	// arguments, and the > in them is data.
	assertShellUnmatched(t, pc, "bash <<'EOF'\n$(printf 'echo x > .envrc')\nEOF")
}

// TestCommandWriteTargetsUnseenControls checks the forms that stay allowed:
// standard input that is closed or empty, a quoted heredoc, informational
// shell options, programs in named files, look-alike names and ordinary
// reads and backups.
func TestCommandWriteTargetsUnseenControls(t *testing.T) {
	pc := credentialRelocationConfig(t)
	pc.IncompleteAction = config.ActionBlock
	for _, cmd := range []string{
		`printf 'echo x > .envrc' | bash <&-`,
		`printf 'echo x > .envrc' | bash 0<&-`,
		`printf 'echo x > .envrc' | bash < /dev/null`,
		`bash < /dev/null`,
		"bash <<'EOF'\necho hi\nEOF",
		`bash --version`,
		// $HOME expands to the value the shell reading the text sees.
		`bash <<< "ls $HOME"`,
		`sh --help`,
		`echo hi | bash`,
		`bash scripts/check.sh`,
		`bash -n scripts/check.sh`,
		`sed -f fix.sed input > out.txt`,
		`awk -f prog.awk input`,
		`f() { echo hi; }; f; f`,
		`printf '%s\n' a b | { sort; }`,
		`git log --oneline | { grep fix || true; }`,
		`find . -type f -print0 | xargs -0 chmod 644`,
		`find . -name '*.go' | xargs wc -l`,
		`echo x > '.envrc draft'`,
		`echo x > .envrc.bak`,
		`echo x > x/.envrcfoo`,
		`cat .envrc`,
		`cp .envrc .envrc.bak`,
		`git ls-files`,
	} {
		t.Run(cmd, func(t *testing.T) { assertShellUnmatched(t, pc, cmd) })
	}
}

// TestCommandWriteTargetsFindPipeOperands checks that a find stage piped
// into xargs supplies its starting points and name predicates as operands,
// read as find -exec reads {}.
func TestCommandWriteTargetsFindPipeOperands(t *testing.T) {
	pc := credentialRelocationConfig(t)
	pc.IncompleteAction = config.ActionBlock
	for _, cmd := range []string{
		`find . -name .envrc | xargs rm`,
		`find .claude -type f | xargs rm`,
		`find . -name .envrc -print0 | xargs -0 -I{} cp payload {}`,
	} {
		t.Run(cmd, func(t *testing.T) { assertShellBlockedCommandRule(t, pc, cmd) })
	}
}

// TestCommandWriteTargetsPartialSitesReachVerdict reads each form that the
// walker cannot see in full and checks that the result is not a clean
// allow: a definite target, a possible target or an opaque mark. A form that
// only sets partial would pass every command-target rule.
func TestCommandWriteTargetsPartialSitesReachVerdict(t *testing.T) {
	for _, cmd := range []string{
		`bash`,
		`f() { bash; }; printf 'echo x > .envrc' | f`,
		`printf 'echo x > .envrc' | { bash; }`,
		`bash <<< "$x"`,
		`eval "$x"`,
		`bash <(true)`,
		`BASH_ENV=s.sh bash -c true`,
		"echo a; echo b )",
	} {
		t.Run(cmd, func(t *testing.T) {
			set := extractCommandWriteTargets([]string{cmd}, false)
			if !set.opaqueTargets && !slices.ContainsFunc(set.definite, func(s string) bool { return strings.Contains(s, ".envrc") }) {
				t.Errorf("%q: unseen script reported only as partial: %s", cmd, fmt.Sprintf("%+v", set))
			}
		})
	}
}

// TestCommandWriteTargetsUnwalkedNodesUnseen checks the walker's own limits:
// a statement past the depth bound, and a command node it does not walk,
// are reported as text that is not seen rather than skipped.
func TestCommandWriteTargetsUnwalkedNodesUnseen(t *testing.T) {
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader("echo x > .envrc"), "")
	if err != nil {
		t.Fatal(err)
	}
	w := &cwWalker{}
	w.walkStmt(f.Stmts[0], nil, maxCommandWriteDepth+1)
	if !w.opaqueTargets {
		t.Errorf("statement past the depth bound: %+v", w)
	}
	w = &cwWalker{}
	w.walkCommand(&syntax.TestDecl{Description: &syntax.Word{Parts: []syntax.WordPart{&syntax.Lit{Value: "t"}}}, Body: f.Stmts[0]}, nil, 0)
	if !w.opaqueTargets {
		t.Errorf("unwalked command node: %+v", w)
	}
}

// TestCommandWriteTargetsExposedByReadingAgain checks forms where bash runs
// what the text quoted: a letter sequence's \ before a quote or an escape
// makes bash read the quoted text again, a ` it yields opens a command
// substitution, a word after --rcfile is that option's file so the shell
// still reads its script from standard input, and a find stage whose output
// is not only paths supplies operands the text does not show.
func TestCommandWriteTargetsExposedByReadingAgain(t *testing.T) {
	pc := credentialRelocationConfig(t)
	pc.IncompleteAction = config.ActionBlock
	for _, cmd := range []string{
		`echo x{A..z..3}'$(touch${IFS}.envrc)'`,
		`echo x{A..z..3}"$(echo hi)"`,
		`echo x{A..z..31}touch${IFS}.envrc{A..z..31}`,
		"echo x{A..z..3}\\`touch${IFS}.envrc\\`",
		`echo x{A..z..3}\$HOME`,
		`echo {a,x{A..z..3}}'$(touch${IFS}.envrc)'`,
		// A find whose output is not only paths, into a command that
		// writes.
		`find . -printf '.envrc\n' | xargs rm`,
		`find . -ls | xargs rm`,
	} {
		t.Run(cmd, func(t *testing.T) { assertShellIncompleteCommandRule(t, pc, cmd) })
	}
	for _, cmd := range []string{
		`printf 'echo x > .envrc' | bash --rcfile --version`,
		`printf 'echo x > .envrc' | bash --init-file --help`,
		`find .claude -name settings.json | xargs rm`,
	} {
		t.Run(cmd, func(t *testing.T) { assertShellBlockedCommandRule(t, pc, cmd) })
	}
	for _, cmd := range []string{
		`bash --norc --version`,
		`bash --rcfile x --version`,
		`touch .envr{A..z..3}\c`,
	} {
		t.Run(cmd, func(t *testing.T) { assertShellUnmatched(t, pc, cmd) })
	}
}
