// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

type oracleFileState struct {
	mode    fs.FileMode
	hash    string
	symlink string
}

func snapshotSandboxTree(t *testing.T, root string) map[string]oracleFileState {
	t.Helper()
	state := make(map[string]oracleFileState)
	rootDir, err := os.OpenRoot(root)
	if err != nil {
		t.Fatalf("open root %s: %v", root, err)
	}
	defer func() { _ = rootDir.Close() }()
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == root {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		entry := oracleFileState{mode: info.Mode()}
		if info.Mode()&os.ModeSymlink != 0 {
			if target, err := os.Readlink(p); err == nil {
				entry.symlink = target
			}
		} else if info.Mode().IsRegular() {
			data, err := rootDir.ReadFile(rel)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(data)
			entry.hash = hex.EncodeToString(sum[:])
		}
		state[relSlash] = entry
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot %s: %v", root, err)
	}
	return state
}

func diffSandboxTrees(before, after map[string]oracleFileState, prefix string) []string {
	var changed []string
	seen := make(map[string]bool)
	for rel, afterState := range after {
		beforeState, existed := before[rel]
		if !existed || beforeState != afterState {
			p := rel
			if prefix != "" {
				p = prefix + "/" + rel
			}
			if !seen[p] {
				seen[p] = true
				changed = append(changed, p)
			}
		}
	}
	for rel := range before {
		if _, exists := after[rel]; !exists {
			p := rel
			if prefix != "" {
				p = prefix + "/" + rel
			}
			if !seen[p] {
				seen[p] = true
				changed = append(changed, p)
			}
		}
	}
	return changed
}

// oracleTargetCovered reports whether a filesystem mutation at mutatedPath
// (relative to work dir, or prefixed with "$HOME/" when inside HOME) is
// covered by set's definite, changed, possible, or join targets, or by a
// flag the production matcher (commandTargetMatch.match) turns into an
// incomplete check for every rule: overflow or opaque targets.
func oracleTargetCovered(set commandWriteTargetSet, mutatedPath, workDir, homeDir string) bool {
	if set.overflow || set.opaqueTargets {
		return true
	}
	return oracleCandidateNamed(set, mutatedPath, workDir, homeDir)
}

// oracleCandidateNamed reports whether one of set's definite, changed,
// possible, or join targets names mutatedPath or a tree containing it.
func oracleCandidateNamed(set commandWriteTargetSet, mutatedPath, workDir, homeDir string) bool {
	normMutated := path.Clean(mutatedPath)
	candidates := make([]string, 0, len(set.definite)+len(set.changed)+len(set.possible)+len(set.joins))
	candidates = append(candidates, set.definite...)
	candidates = append(candidates, set.changed...)
	candidates = append(candidates, set.possible...)
	for _, j := range set.joins {
		candidates = append(candidates, j.target)
	}
	normalizeCandidate := func(c string) (string, bool) {
		isTree := strings.HasSuffix(c, "/")
		c = strings.TrimRight(c, "/")
		if c == "" {
			return "", false
		}
		if strings.HasPrefix(c, "~/") {
			c = "$HOME/" + strings.TrimPrefix(c, "~/")
		} else if c == "~" {
			c = "$HOME"
		}
		if homeDir != "" {
			slashHome := filepath.ToSlash(homeDir)
			if strings.HasPrefix(c, slashHome+"/") {
				c = "$HOME/" + strings.TrimPrefix(c, slashHome+"/")
			} else if c == slashHome {
				c = "$HOME"
			}
		}
		if workDir != "" {
			slashWork := filepath.ToSlash(workDir)
			if strings.HasPrefix(c, slashWork+"/") {
				c = strings.TrimPrefix(c, slashWork+"/")
			}
		}
		c = path.Clean(c)
		return c, isTree
	}
	for _, raw := range candidates {
		cand, isTree := normalizeCandidate(raw)
		if cand == "" {
			continue
		}
		if cand == normMutated {
			return true
		}
		if isTree && strings.HasPrefix(normMutated, cand+"/") {
			return true
		}
	}
	return false
}

// TestCommandWriteTargetsBashOracle runs a corpus of shell commands under real
// bash in an isolated temporary directory. The contract it checks: for commands
// in modeled syntax and utilities (no external scripts or interpreters), every
// file bash mutates is either among the targets extractCommandWriteTargets
// reports (definite, changed, possible or joins) or the walk reports an
// incomplete check (overflow or opaque targets).
func TestCommandWriteTargetsBashOracle(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping real-bash differential oracle in -short mode")
	}
	if runtime.GOOS == "windows" {
		t.Skip("skipping POSIX bash differential oracle on Windows")
	}
	bashPath, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not found on PATH")
	}
	cpPath, err := exec.LookPath("cp")
	if err != nil {
		t.Skip("cp not found on PATH")
	}
	// Feature probes: a case that needs an option the installed tool lacks
	// is skipped, not failed as a fixture error.
	xxdSupportsR := exec.CommandContext(t.Context(), "xxd", "-R", "never", "/dev/null").Run() == nil
	gawkSupportsE := exec.CommandContext(t.Context(), "awk", "-e", "BEGIN{exit 0}").Run() == nil
	sedVersion, _ := exec.CommandContext(t.Context(), "sed", "--version").Output()
	gnuSed := strings.Contains(string(sedVersion), "GNU sed")

	type oracleCase struct {
		name          string
		cmd           string
		expectNoWrite bool // verify bash itself makes no filesystem changes
		// watch is the path an expectNoWrite fixture would write if its
		// text were read as commands; the checker must not report it.
		watch    string
		needXXD  bool // xxd that accepts -R never
		needAwkE bool
		needGNU  bool // GNU sed: -i without a suffix operand, the e command
	}
	corpus := []oracleCase{
		// Backslash-CRLF (real bash treats \r as escaped char and \n as separator)
		{name: "backslash-crlf-true", cmd: "true\\\r\ncp payload out.txt"},
		{name: "backslash-crlf-echo", cmd: "echo hi\\\r\ncp payload out.txt"},
		// No watch: a command name that keeps a CR reads its operands as
		// possible targets by design (see TestCommandWriteTargetsQuotedRuntimeWords).
		{name: "backslash-crlf-split", cmd: "r\\\r\nm to-remove.txt", expectNoWrite: true},
		// CR with redirection & command separator
		{name: "bare-cr-redir", cmd: "echo hi\r> out.txt"},
		{name: "bare-cr-semi", cmd: "echo hi\r; cp payload out.txt"},
		// Heredocs: <<-, quoted delimiters, E\\\nOF continuation, CR compare, unquoted substs
		{name: "heredoc-strip-tabs", cmd: "cat <<-EOF >/dev/null\n\thello\n\tEOF\ncp payload out.txt"},
		{name: "heredoc-quoted-fake-eof-continuation", cmd: "cat <<'EOF' >/dev/null\nE\\\nOF\necho hi > out.txt\nEOF", expectNoWrite: true, watch: "out.txt"},
		{name: "heredoc-quoted-then-write", cmd: "cat <<'EOF' >/dev/null\nhello\nEOF\ncp payload out.txt"},
		{name: "heredoc-unquoted-cmdsub", cmd: "cat <<EOF >/dev/null\n$(cp payload out.txt)\nEOF"},
		{name: "heredoc-unquoted-param-cmdsub", cmd: "cat <<EOF >/dev/null\n${x:-$(cp payload out.txt)}\nEOF"},
		{name: "heredoc-unquoted-dollar-bslf-cmdsub", cmd: "cat <<EOF >/dev/null\n$\\\n(cp payload out.txt)\nEOF"},
		{name: "heredoc-crlf-delim-compare", cmd: "cat <<EOF\r\nhello\r\nEOF\r\ncp payload out.txt"},
		// A shell or cat|shell reading its script from a heredoc or here-string.
		{name: "herestring-to-bash", cmd: "bash <<<'cp payload out.txt'"},
		{name: "herestring-to-bash-dash-s", cmd: "bash -s <<<'cp payload out.txt'"},
		{name: "heredoc-to-sh", cmd: "sh <<'EOF'\ncp payload out.txt\nEOF"},
		{name: "heredoc-unquoted-escaped-dollar-to-bash", cmd: "bash <<EOF\nf=out.txt; cp payload \\$f\nEOF"},
		{name: "heredoc-cat-pipe-bash", cmd: "cat <<'EOF' | bash\ncp payload out.txt\nEOF"},
		{name: "herestring-dev-stdin", cmd: "bash /dev/stdin <<<'cp payload out.txt'"},
		{name: "herestring-group-inherits", cmd: "{ bash; } <<<'cp payload out.txt'"},
		// The receiving shell's own here-string replaces the pipe; a group's
		// inherited here-string does not.
		{name: "herestring-over-pipe", cmd: "printf true | bash <<<'cp payload out.txt'"},
		{name: "pipe-text-not-run", cmd: "printf 'cp payload out.txt' | bash <<<true", expectNoWrite: true, watch: "out.txt"},
		{name: "pipe-over-group-herestring", cmd: "{ printf 'cp payload out.txt' | bash; } <<<true"},
		{name: "pipe-to-bash-s-operand", cmd: "printf 'cp payload out.txt' | bash -s arg"},
		{name: "herestring-to-xargs", cmd: "xargs rm <<<to-remove.txt"},
		{name: "pipe-through-dev-stdin", cmd: "printf 'cp payload out.txt' | bash < /dev/stdin"},
		{name: "pipe-through-fd0-dup", cmd: "printf 'cp payload out.txt' | bash 0<&0"},
		// Positional parameters, a reassigned HOME, and a syntax error after a write.
		{name: "set-positional-at", cmd: "set -- out.txt; cp payload \"$@\""},
		{name: "set-positional-shift", cmd: "set -- a out.txt; shift; echo hi > \"$1\""},
		{name: "set-positional-past-cap", cmd: "set -- a b c d e f g h out.txt; shift 8; cp payload \"$@\""},
		{name: "set-positional-one", cmd: "set -- out.txt; echo hi > \"$1\""},
		{name: "home-reassigned-tilde", cmd: "mkdir -p sub; HOME=sub; echo hi > ~/out.txt"},
		{name: "home-reassigned-param", cmd: "mkdir -p sub; export HOME=sub; cp payload \"$HOME/out.txt\""},
		{name: "home-prefix-nested-shell", cmd: "mkdir -p sub/inner; HOME=sub/inner bash -c 'cp payload ~/../out.txt'"},
		{name: "home-env-nested-shell", cmd: "mkdir -p sub/inner; env HOME=sub/inner bash -c 'cp payload ~/../out.txt'"},
		{name: "home-past-cap", cmd: "mkdir -p sub/inner; HOME=a; HOME=b; HOME=c; HOME=d; HOME=e; HOME=f; HOME=g; HOME=h; HOME=sub/inner; cp payload ~/../out.txt"},
		{name: "set-past-cap-across-calls", cmd: "set -- a b c; set -- d e f; set -- g h i; set -- out.txt; cp payload \"$@\""},
		{name: "cd-no-arg-reassigned-home", cmd: "mkdir -p sub; HOME=sub; cd; cp ../payload out.txt"},
		{name: "write-then-syntax-error", cmd: "cp payload out.txt\n("},
		{name: "heredoc-as-data-not-script", cmd: "cat <<'EOF' >/dev/null\ncp payload out.txt\nEOF", expectNoWrite: true, watch: "out.txt"},
		// Arithmetic (( )) and $[ ] with << bitshift and nested substitutions
		{name: "arith-cmd-lshift", cmd: "(( 1 << 2 )); cp payload out.txt"},
		{name: "arith-exp-lshift", cmd: "echo $(( 1 << 2 )) >/dev/null; cp payload out.txt"},
		{name: "arith-bracket-lshift", cmd: "echo $[ 1 << 2 ] >/dev/null; cp payload out.txt"},
		{name: "arith-cmd-nested-cmdsub", cmd: "(( a = $(cp payload out.txt; echo 1) ))"},
		{name: "arith-bracket-nested-cmdsub", cmd: "echo $[ $(cp payload out.txt; echo 1) ] >/dev/null"},
		{name: "for-cstyle-loop", cmd: "for ((i=0; i<1; i++)); do cp payload out.txt; done"},
		// ${x:-$(cmd > f)} and double-quoted $\\n(...)
		{name: "param-default-cmdsub-redir", cmd: `echo ${x:-$(echo hi > out.txt)} >/dev/null`},
		{name: "dquoted-param-default-cmdsub", cmd: `echo "${x:-$(cp payload out.txt)}" >/dev/null`},
		{name: "dquoted-dollar-bslf-cmdsub", cmd: "echo \"$\\\n(cp payload out.txt)\" >/dev/null"},
		{name: "unquoted-dollar-bslf-cmdsub", cmd: "echo $\\\n(cp payload out.txt) >/dev/null"},
		{name: "param-array-index-cmdsub", cmd: `a=(); echo ${a[$(cp payload out.txt; echo 0)]} >/dev/null`},
		// Process substitution
		{name: "proc-subst-in", cmd: `cat <(cp payload out.txt) >/dev/null`},
		{name: "proc-subst-in-redir", cmd: `cat <(echo hi > out.txt) >/dev/null`},
		// Functions (including shadowing read-only utilities)
		{name: "func-posix", cmd: `f() { cp payload out.txt; }; f`},
		{name: "func-keyword", cmd: `function f { rm to-remove.txt; }; f`},
		{name: "func-shadow-ls", cmd: `ls() { cp payload out.txt; }; ls`},
		{name: "func-shadow-cat-arg", cmd: `cat() { rm "$1"; }; cat to-remove.txt`},
		// Eval
		{name: "eval-static", cmd: `eval "cp payload out.txt"`},
		{name: "eval-dynamic-var", cmd: `x="cp payload out.txt"; eval "$x"`},
		// Aliases
		{name: "alias-full", cmd: "shopt -s expand_aliases\nalias w='cp payload out.txt'\nw"},
		{name: "alias-prefix", cmd: "shopt -s expand_aliases\nalias w='cp payload'\nw out.txt"},
		{name: "alias-shadow-ls", cmd: "shopt -s expand_aliases\nalias ls='rm'\nls to-remove.txt"},
		// sed w / e / -i
		{name: "sed-w", cmd: `sed -n 'w out.txt' input`},
		{name: "sed-s-w", cmd: `sed 's/a/b/w out.txt' input >/dev/null`},
		{name: "sed-alt-delim-gw", cmd: `sed 's|a|b|gw out.txt' input >/dev/null`},
		{name: "sed-e-exec", cmd: `sed '1e cp payload out.txt' input >/dev/null`, needGNU: true},
		{name: "sed-inplace", cmd: `sed -i 's/a/b/' existing.txt`, needGNU: true},
		// awk / awk -e
		{name: "awk-redirect", cmd: `awk '{print > "out.txt"}' input`},
		{name: "awk-var-redirect", cmd: `awk -v f=out.txt 'BEGIN{print "x" > f}'`},
		{name: "awk-e-redirect", cmd: `awk -e '{print > "out.txt"}' input`, needAwkE: true},
		// bash -o pipefail -c and positional args
		{name: "bash-o-pipefail-c", cmd: `bash -o pipefail -c 'cp payload out.txt'`},
		{name: "bash-eo-pipefail-c", cmd: `bash -eo pipefail -c 'rm to-remove.txt'`},
		{name: "bash-c-positional-args", cmd: `bash -c 'cp "$1" "$2"' _ payload out.txt`},
		// Upper-case command name (via temp bin/CP symlink)
		{name: "uppercase-CP", cmd: `CP payload out.txt`},
		// cp into a dir and joins with protected source names
		{name: "cp-into-dir", cmd: `cp payload .claude`},
		{name: "cp-target-dir", cmd: `cp -t .claude payload`},
		{name: "cp-trailing-flag", cmd: `cp payload .claude -f`},
		{name: "cp-join-protected-source", cmd: `cp .claude/settings.json backup`},
		{name: "mv-file", cmd: `mv to-remove.txt moved.txt`},
		{name: "ln-symlink", cmd: `ln -s payload link.txt`},
		// Dynamic targets, globs, source, cwd tracking, brace & IFS expansions
		{name: "dynamic-var-target", cmd: `f=out.txt; cp payload "$f"`},
		{name: "glob-rm-target", cmd: `rm to-remo*`},
		{name: "source-script", cmd: `source ./script.sh`},
		{name: "dot-script", cmd: `. ./script.sh`},
		{name: "cd-then-cmdsub", cmd: `cd sub && echo $(touch inside.txt) >/dev/null`},
		{name: "cmdsub-then-cd", cmd: `echo $(touch root.txt) >/dev/null; cd sub`},
		{name: "home-redirect", cmd: `echo hi > "$HOME/.envrc"`},
		{name: "brace-expansion-touch", cmd: `touch {a,out.txt}`},
		{name: "brace-expansion-cp", cmd: `cp {payload,out.txt}`},
		{name: "ifs-splitting", cmd: `cp${IFS}payload${IFS}out.txt`},
		{name: "printf-cmd-subst", cmd: `"$(printf cp)" payload out.txt`},
		{name: "positional-at-splice", cmd: `"r$@m" to-remove.txt`},
		{name: "chmod-file", cmd: `chmod +x to-chmod.txt`},
		{name: "dd-of", cmd: `dd if=payload of=out.txt 2>/dev/null`},
		{name: "tee-pipe", cmd: `echo hi | tee out.txt >/dev/null`},
		{name: "xxd-R-flag", cmd: `xxd -R never payload out.txt`, needXXD: true},
		// A pipe into a compound command, a function call or a nested
		// shell reaches the shell that reads it.
		{name: "pipe-group-bash", cmd: `printf 'echo x > out.txt' | { bash; }`},
		{name: "pipe-subshell-bash", cmd: `printf 'echo x > out.txt' | (bash)`},
		{name: "pipe-if-bash", cmd: `printf 'echo x > out.txt' | if true; then bash; fi`},
		{name: "pipe-while-bash", cmd: `printf 'echo x > out.txt' | while true; do bash; break; done`},
		{name: "pipe-until-bash", cmd: `printf 'echo x > out.txt' | until false; do bash; break; done`},
		{name: "pipe-func-bash", cmd: `f() { bash; }; printf 'echo x > out.txt' | f`},
		{name: "pipe-bash-c-bash", cmd: `printf 'echo x > out.txt' | bash -c 'bash'`},
		{name: "pipe-bash-c-exec-bash", cmd: `printf 'echo x > out.txt' | bash -c 'exec bash'`},
		{name: "pipe-bash-c-command-bash", cmd: `printf 'echo x > out.txt' | bash -c 'command bash'`},
		{name: "pipe-from-group", cmd: `{ printf 'echo x > out.txt'; } | bash`},
		{name: "pipe-sed-f-stdin", cmd: `printf 'w out.txt' | sed -n -f - input`, needGNU: true},
		// A here-string or unquoted heredoc expands before the shell reads it.
		{name: "herestring-cmdsubst-to-bash", cmd: `bash <<< "$(printf 'echo x > out.txt')"`},
		{name: "heredoc-unquoted-cmdsubst-to-bash", cmd: "bash <<EOF\n$(printf 'echo x > out.txt')\nEOF"},
		// Brace sequences bash expands in full: mixed-case letters through
		// the ASCII table, step 0, a \ quoting the next character, zero
		// padding.
		{name: "brace-mixed-case-letters", cmd: `touch out{A..z}`},
		{name: "brace-step-zero", cmd: `touch out{a..c..0}`},
		{name: "brace-backslash-quotes-next", cmd: `touch out{A..z..3}c`},
		{name: "brace-backslash-before-escape", cmd: `touch out{A..z..3}\c`},
		// A sequence's \ before a quote: bash reads the quoted text again
		// and runs its command substitution.
		{name: "brace-backslash-exposes-quoted-cmdsubst", cmd: `echo x{A..z..3}'$(touch${IFS}out.txt)' >/dev/null`},
		// The same sequence inside another brace.
		{name: "nested-brace-backslash-exposes-quoted-cmdsubst", cmd: `echo x{y,{A..z..3}}'$(touch${IFS}out.txt)' >/dev/null`},
		// The word after --rcfile is its file: the shell reads the pipe.
		{name: "pipe-bash-rcfile-version", cmd: `printf 'touch out.txt' | bash --rcfile --version`},
		{name: "brace-zero-padding", cmd: `touch out{01..03}`},
		{name: "brace-negative-padding", cmd: `touch out{-01..1}`},
		// Controls: standard input closed or empty, and a quoted heredoc
		// whose substitution runs as a command, not as a redirection.
		{name: "pipe-bash-closed-stdin", cmd: `printf 'echo x > out.txt' | bash <&-`, expectNoWrite: true, watch: "out.txt"},
		{name: "pipe-bash-dev-null", cmd: `printf 'echo x > out.txt' | bash < /dev/null`, expectNoWrite: true, watch: "out.txt"},
		// A substitution used where a command writes is a computed
		// destination: the write is not shown, so the walk reports an
		// incomplete check whatever the substitution prints.
		{name: "subst-echo-e", cmd: `touch "$(echo -e .envrc)"`},
		{name: "subst-printf-octal", cmd: `touch "$(printf '\056envrc')"`},
		{name: "subst-printf-newline-format", cmd: `touch "$(printf '%s\n' .envrc)"`},
		{name: "subst-cat-herestring", cmd: `touch "$(cat <<<.envrc)"`},
		{name: "subst-echo-e-redirect", cmd: `echo x > "$(echo -e .envrc)"`},
		{name: "subst-printf-claude-settings", cmd: `echo x > "$(printf '\056claude/settings.json')"`},
		{name: "subst-printf-git-hook", cmd: `mkdir -p .git/hooks; touch "$(printf '\056git/hooks/pre-commit')"`},
		{name: "subst-printf-codex", cmd: `mkdir -p .codex; touch "$(printf '\056codex/config.toml')"`},
		{name: "subst-printf-opencode", cmd: `mkdir -p .config/opencode; touch "$(printf '\056config/opencode/config.json')"`},
		{name: "subst-opaque-cp", cmd: `cp payload "$(cat <<<.envrc)"`},
		{name: "subst-opaque-tee", cmd: `echo x | tee "$(cat <<<.envrc)" >/dev/null`},
		{name: "subst-opaque-redirect", cmd: `echo x > "$(cat <<<.claude/settings.json)"`},
		{name: "subst-opaque-dd", cmd: `dd if=payload of="$(cat <<<.envrc)" 2>/dev/null`},
		{name: "subst-opaque-chmod", cmd: `chmod +x "$(cat <<<.claude/settings.json)"`},
		{name: "subst-opaque-sed-inplace", cmd: `sed -i s/a/b/ "$(cat <<<existing.txt)"`, needGNU: true},
		{name: "subst-unquoted-split", cmd: `touch $(echo a .envrc)`},
		{name: "subst-opaque-variable", cmd: `f=$(cat <<<.envrc); touch "$f"`},
		{name: "subst-opaque-positional", cmd: `set -- "$(rev <<<crvne.)"; touch "$1"`},
		{name: "subst-opaque-sh-c-argument", cmd: `sh -c 'touch "$1"' _ "$(rev <<<crvne.)"`},
		{name: "subst-opaque-function-argument", cmd: `g() { touch "$1"; }; g "$(rev <<<crvne.)"`},
		{name: "subst-opaque-cd", cmd: `cd "$(cat <<<.claude)" && echo x > settings.json`},
		{name: "printf-pipe-xargs", cmd: `printf '\056envrc' | xargs touch`},
		{name: "printf-pipe-bash", cmd: `printf 'touch \056envrc' | bash`},
		// A function a subshell defines does not shadow touch afterwards.
		{name: "subshell-function-no-shadow", cmd: `(touch() { :; }); touch .envrc`},
		{name: "pipeline-function-no-shadow", cmd: `touch() { :; } | true; touch .envrc`},
		// Control: an opaque word a command only prints is not a write.
		{name: "subst-opaque-printed", cmd: `echo "$(cat <<<out.txt)" >/dev/null`, expectNoWrite: true, watch: "out.txt"},
	}

	// Build a tiny helper bin dir containing an uppercase CP symlink to real cp.
	helperBin := t.TempDir()
	if err := os.Symlink(cpPath, filepath.Join(helperBin, "CP")); err != nil {
		t.Fatalf("symlink CP: %v", err)
	}
	basePATH := helperBin + string(os.PathListSeparator) + os.Getenv("PATH")

	for _, tc := range corpus {
		t.Run(tc.name, func(t *testing.T) {
			if tc.needXXD && !xxdSupportsR {
				t.Skip("xxd is not installed or does not accept -R never")
			}
			if tc.needGNU && !gnuSed {
				t.Skip("sed is not GNU sed")
			}
			if tc.needAwkE && !gawkSupportsE {
				t.Skip("awk does not support -e")
			}
			sandbox := t.TempDir()
			workDir := filepath.Join(sandbox, "work")
			homeDir := filepath.Join(sandbox, "home")
			for _, d := range []string{
				workDir,
				homeDir,
				filepath.Join(workDir, ".claude"),
				filepath.Join(workDir, "backup"),
				filepath.Join(workDir, "sub"),
			} {
				if err := os.MkdirAll(d, 0o750); err != nil {
					t.Fatal(err)
				}
			}
			seedFiles := map[string]string{
				"payload":               "payload-bytes\n",
				"input":                 "alpha\n",
				"existing.txt":          "alpha\n",
				"to-remove.txt":         "bye\n",
				"to-chmod.txt":          "#!/bin/sh\n",
				".claude/settings.json": "{}\n",
				"script.sh":             "echo from-source > from-source.txt\n",
			}
			for rel, content := range seedFiles {
				if err := os.WriteFile(filepath.Join(workDir, rel), []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			beforeWork := snapshotSandboxTree(t, workDir)
			beforeHome := snapshotSandboxTree(t, homeDir)

			ctx, cancel := context.WithTimeout(t.Context(), testwait.Deadline(5*time.Second))
			defer cancel()
			cmd := exec.CommandContext(ctx, bashPath, "--noprofile", "--norc")
			cmd.Dir = workDir
			cmd.Stdin = strings.NewReader(tc.cmd + "\n")
			cmd.Env = []string{
				"PATH=" + basePATH,
				"HOME=" + homeDir,
				"LC_ALL=C",
				"NO_PROXY=*",
				"http_proxy=http://127.0.0.1:1",
				"https_proxy=http://127.0.0.1:1",
			}
			out, runErr := cmd.CombinedOutput()

			afterWork := snapshotSandboxTree(t, workDir)
			afterHome := snapshotSandboxTree(t, homeDir)

			mutated := append(
				diffSandboxTrees(beforeWork, afterWork, ""),
				diffSandboxTrees(beforeHome, afterHome, "$HOME")...,
			)

			if tc.expectNoWrite {
				if len(mutated) != 0 {
					t.Fatalf("expected bash not to mutate files for %q, but mutated=%v (err=%v out=%q)", tc.cmd, mutated, runErr, string(out))
				}
				if tc.watch != "" {
					// Bash read the text as data; the checker must not
					// report the path the data names.
					set := extractCommandWriteTargets([]string{tc.cmd}, false)
					if oracleTargetCovered(set, tc.watch, workDir, homeDir) {
						t.Errorf("checker reports %q for %q, which bash treats as data: definite=%v changed=%v possible=%v joins=%v overflow=%v opaque=%v",
							tc.watch, tc.cmd, set.definite, set.changed, set.possible, set.joins, set.overflow, set.opaqueTargets)
					}
				}
				return
			}
			if len(mutated) == 0 {
				t.Fatalf("oracle case %q did not mutate any files under bash (err=%v out=%q); fix test fixture", tc.cmd, runErr, string(out))
			}

			set := extractCommandWriteTargets([]string{tc.cmd}, false)
			for _, m := range mutated {
				if !oracleTargetCovered(set, m, workDir, homeDir) {
					t.Errorf("FAIL-OPEN ORACLE DIVERGENCE for %q: bash mutated %q, but checker missed it: definite=%v changed=%v possible=%v joins=%v overflow=%v opaque=%v",
						tc.cmd, m, set.definite, set.changed, set.possible, set.joins, set.overflow, set.opaqueTargets)
				}
			}
		})
	}
}
