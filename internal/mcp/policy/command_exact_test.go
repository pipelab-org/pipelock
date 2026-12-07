// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// TestCommandWriteTargetsInexactDestinationInvariant checks the closed-world
// rule: a write destination that is not exact text (see exactWord), and every
// opaque writer, reports an incomplete check and never a clean reading, and
// the same write aimed literally at a protected path is blocked. The file
// names are neutral on purpose: the point is that a computed destination is
// incomplete, not that the reader finds a hidden protected name.
func TestCommandWriteTargetsInexactDestinationInvariant(t *testing.T) {
	pc := credentialRelocationConfig(t)
	pc.IncompleteAction = config.ActionBlock
	for _, tc := range []struct {
		name     string
		computed string
		literal  string // the same write aimed at a protected path; "" when the form names none
	}{
		// Section 4: constructs that are not exact, in a redirection target.
		{"command substitution", `echo x > "$(echo out.txt)"`, `echo x > .envrc`},
		{"backticks", "echo x > `echo out.txt`", `echo x > .envrc`},
		{"arithmetic", `echo x > "out$((1+1)).txt"`, `echo x > .envrc`},
		{"process substitution joined to text", `touch out<(true).txt`, `touch .envrc`},
		{"default value operator", `echo x > "${F:-out.txt}"`, `echo x > .envrc`},
		{"assign default operator", `echo x > "${F:=out.txt}"`, `echo x > .envrc`},
		{"alternative operator", `echo x > "${F:+out.txt}"`, `echo x > .envrc`},
		{"suffix removal", `echo x > "${F%.log}.txt"`, `echo x > .envrc`},
		{"prefix removal", `echo x > "${F#dir/}"`, `echo x > .envrc`},
		{"substitution operator", `echo x > "${F/a/b}"`, `echo x > .envrc`},
		{"case operator", `echo x > "${F^^}"`, `echo x > .envrc`},
		{"transform operator", `echo x > "${F@L}"`, `echo x > .envrc`},
		{"indirection", `echo x > "${!F}"`, `echo x > .envrc`},
		{"length", `echo x > "${#F}"`, `echo x > .envrc`},
		{"slice", `echo x > "${F:1:2}"`, `echo x > .envrc`},
		{"array element", `echo x > "${A[0]}"`, `echo x > .envrc`},
		{"unquoted environment variable", `echo x > $OUT`, `echo x > .envrc`},
		{"environment variable after text", `echo x > "dir/$OUT"`, `echo x > .envrc`},
		{"two expansions", `echo x > "$A$B"`, `echo x > .envrc`},
		{"text before expansion", `echo x > "x$A"`, `echo x > .envrc`},
		{"positional parameter", `echo x > "$1"`, `echo x > .envrc`},
		{"all positional parameters", `cp a "$@"`, `cp a .envrc`},
		{"special parameter pid", `echo x > "out.$$"`, `echo x > .envrc`},
		{"special parameter status", `echo x > "out.$?"`, `echo x > .envrc`},
		{"special parameter count", `echo x > "out.$#"`, `echo x > .envrc`},
		{"special parameter flags", `echo x > "out.$-"`, `echo x > .envrc`},
		{"special parameter script name", `echo x > "$0"`, `echo x > .envrc`},
		{"special parameter last argument", `echo x > "$_"`, `echo x > .envrc`},
		{"glob star", `echo x > out*`, `echo x > .envrc`},
		{"glob question", `touch out?.txt`, `touch .envrc`},
		{"glob class", `touch out[ab].txt`, `touch .envrc`},
		{"extglob", `touch @(out|log).txt`, `touch .envrc`},
		{"brace sequence", `touch out{1..3}.txt`, `touch .envrc{1..1}`},
		{"letter brace sequence", `touch out{a..c}`, `touch .envrc{a..a}`},
		{"stepped brace sequence", `touch out{1..9..2}`, `touch .envrc{1..1..1}`},
		{"brace past sixteen alternatives", `touch {a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q}`, `touch .envrc{,x,x,x,x,x,x,x,x,x,x,x,x,x,x,x,x}`},
		{"nested brace", `touch {a,{b,c}}`, `touch .envrc`},
		{"brace with glob", `touch {a,b*}`, `touch .envrc`},

		// Write positions other than a redirection.
		{"cp destination", `cp a "$(echo out.txt)"`, `cp a .envrc`},
		{"cp target directory", `cp -t "$(echo out)" a`, `cp -t .claude a`},
		{"mv destination", `mv a $OUT`, `mv a .envrc`},
		{"rm operand", `rm $F`, `rm .envrc`},
		{"touch operand", `touch "$(echo out.txt)"`, `touch .envrc`},
		{"chmod operand", `chmod 600 "$(echo out.txt)"`, `chmod 600 .envrc`},
		{"tee operand", `echo x | tee $OUT`, `echo x | tee .envrc`},
		{"sed in place file", `sed -i s/a/b/ $F`, `sed -i s/a/b/ .envrc`},
		{"dd output", `dd if=in of="$(echo out.txt)"`, `dd if=in of=.envrc`},
		{"curl output", `curl -o $OUT https://example.com/x`, `curl -o .envrc https://example.com/x`},
		{"wget output", `wget -O $OUT https://example.com/x`, `wget -O .envrc https://example.com/x`},
		{"rsync destination", `rsync a $OUT`, `rsync a .envrc`},
		{"install destination", `install a $OUT`, `install a .envrc`},
		{"command word", `$(echo cp) a out.txt`, `cp a .envrc`},
		{"command word variable", `${C:-cp} a out.txt`, `cp a .envrc`},
		{"cd then relative write", `cd "$(echo d)" && echo x > out.txt`, `cd .claude && echo x > settings.json`},
		{"git -C then relative write", `git -C "$(echo d)" checkout -- out.txt`, `git -C .claude checkout -- settings.json`},

		// Section 3(a): each way a name is assigned or changed makes later
		// uses of it not exact.
		{"assigned twice", `D=a; D=b; cp x "$D/out.txt"`, `D=a; D=b; cp x "$D/.envrc"`},
		{"append assignment", `D=a; D+=b; cp x "$D/out.txt"`, `D=a; D+=b; cp x "$D/.envrc"`},
		{"array assignment", `D=(a b); cp x "${D[0]}/out.txt"`, `D=(a b); cp x "${D[0]}/.envrc"`},
		{"element assignment", `D[1]=a; cp x "$D/out.txt"`, `D[1]=a; cp x "$D/.envrc"`},
		{"prefix assignment", `D=a cp x "$D/out.txt"`, `D=a cp x "$D/.envrc"`},
		{"declare", `declare D=a; cp x "$D/out.txt"`, `declare D=a; cp x "$D/.envrc"`},
		{"typeset", `typeset D=a; cp x "$D/out.txt"`, `typeset D=a; cp x "$D/.envrc"`},
		{"export", `export D=a; cp x "$D/out.txt"`, `export D=a; cp x "$D/.envrc"`},
		{"readonly", `readonly D=a; cp x "$D/out.txt"`, `readonly D=a; cp x "$D/.envrc"`},
		{"local", `f() { local D=a; cp x "$D/out.txt"; }; f`, `f() { local D=a; cp x "$D/.envrc"; }; f`},
		{"for loop", `for D in a b; do cp x "$D/out.txt"; done`, `for D in a b; do cp x "$D/.envrc"; done`},
		{"select loop", `select D in a b; do cp x "$D/out.txt"; break; done`, `select D in a b; do cp x "$D/.envrc"; break; done`},
		{"read", `read D <<<a; cp x "$D/out.txt"`, `read D <<<a; cp x "$D/.envrc"`},
		{"mapfile", `mapfile D <<<a; cp x "$D/out.txt"`, `mapfile D <<<a; cp x "$D/.envrc"`},
		{"readarray", `readarray D <<<a; cp x "$D/out.txt"`, `readarray D <<<a; cp x "$D/.envrc"`},
		{"printf -v", `printf -v D %s a; cp x "$D/out.txt"`, `printf -v D %s a; cp x "$D/.envrc"`},
		{"getopts", `getopts ab D -a; cp x "$D/out.txt"`, `getopts ab D -a; cp x "$D/.envrc"`},
		{"let", `let D=1; cp x "$D/out.txt"`, `let D=1; cp x "$D/.envrc"`},
		{"arithmetic command", `(( D=1 )); cp x "$D/out.txt"`, `(( D=1 )); cp x "$D/.envrc"`},
		{"arithmetic increment", `(( D++ )); cp x "$D/out.txt"`, `(( D++ )); cp x "$D/.envrc"`},
		{"assign default expansion", `: ${D:=a}; cp x "$D/out.txt"`, `: ${D:=a}; cp x "$D/.envrc"`},
		{"unset", `D=a; unset D; cp x "$D/out.txt"`, `D=a; unset D; cp x "$D/.envrc"`},
		{"coproc name", `coproc D { true; }; cp x "$D/out.txt"`, ""},
		{"assigned a computed value", `D=$(pwd); cp x "$D/out.txt"`, ""},
		{"assigned from another variable", `D=a; E=$D; cp x "$E/out.txt"`, `D=a; E=$D; cp x "$E/.envrc"`},

		// Opaque writers.
		{"eval", `eval "cp a out.txt"`, `eval 'cp a .envrc'`},
		{"source", `source ./setup.sh`, ""},
		{"dot source", `. ./setup.sh`, ""},
		{"shell reading standard input", `bash`, ""},
		{"shell script from a computed string", `bash -c "$S"`, ""},
		{"shell script from a command substitution", `sh -c "$(echo true)"`, ""},
		{"trap with a computed action", `trap "$X" EXIT`, ""},
		{"tar extraction", `tar xf a.tar`, `tar xf a.tar .envrc`},
		{"tar long extraction", `tar --extract -f a.tar`, ""},
		{"unzip extraction", `unzip a.zip`, `unzip a.zip .envrc`},
		{"find delete", `find . -name x -delete`, `find . -name .envrc -delete`},
		{"find exec", `find . -name x -exec rm {} +`, `find . -name .envrc -exec rm {} +`},
		{"find execdir", `find . -execdir rm {} +`, ""},
		{"find ok", `find . -ok rm {} +`, ""},
		{"find fprint", `find . -fprint "$OUT"`, `find . -fprint .envrc`},
		{"find fprintf", `find . -fprintf "$OUT" '%p'`, `find . -fprintf .envrc '%p'`},
		{"find fls", `find . -fls "$OUT"`, `find . -fls .envrc`},
		{"xargs into a writer", `cat list | xargs rm`, ""},
		{"xargs from a printed list", `echo out.txt | xargs rm`, ""},
		{"xargs delimiter", `cat list | xargs -0 rm`, ""},
		{"sed script file", `sed -f script.sed in`, ""},
		{"sed script from a variable", `sed -i "$S" f`, ""},
		{"patch", `patch -p1 < change.diff`, `patch .envrc < change.diff`},
		{"git apply", `git apply change.diff`, ""},
		{"git stash", `git stash pop`, ""},
		{"git config fsmonitor", `git config core.fsmonitor ./hook`, ""},
		{"git config pager", `git config core.pager ./hook`, ""},
		{"git config ssh command", `git config core.sshCommand ./hook`, ""},
		{"git config editor", `git config core.editor ./hook`, ""},
		{"git config askpass", `git config core.askPass ./hook`, ""},
		{"git config sequence editor", `git config sequence.editor ./hook`, ""},
		{"git config external diff", `git config diff.external ./hook`, ""},
		{"git config credential helper", `git config credential.helper ./hook`, ""},
		{"git config git proxy", `git config core.gitProxy ./hook`, ""},
		{"git config alias", `git config alias.co '!./hook'`, ""},
		{"git config filter", `git config filter.x.clean ./hook`, ""},
		{"git config textconv", `git config diff.x.textconv ./hook`, ""},
		{"git config command", `git config difftool.x.command ./hook`, ""},
		{"git config global scope", `git config --global core.pager ./hook`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertShellIncompleteCommandRule(t, pc, tc.computed)
			if tc.literal != "" {
				assertShellBlockedCommandRule(t, pc, tc.literal)
			}
		})
	}
}

// TestCommandWriteTargetsExactWordsStayClean checks the words that are exact
// in a write position: literal text, quoted text, small literal braces, a
// double-quoted environment variable followed by literal text, $HOME and ~.
func TestCommandWriteTargetsExactWordsStayClean(t *testing.T) {
	pc := credentialRelocationConfig(t)
	pc.IncompleteAction = config.ActionBlock
	for _, cmd := range []string{
		`echo x > out.txt`,
		`echo x > 'out.txt'`,
		`echo x > "out.txt"`,
		`echo x > $'out.txt'`,
		`echo x > out"."txt`,
		`touch {a,b,c}.txt`,
		`touch out.{log,txt}`,
		`echo x > "$OUT"`,
		`echo x > "${OUT}"`,
		`echo x > "$DIR/file"`,
		`echo x > "${DIR}/file"`,
		`echo x > "$DIR"/app`,
		`cp a "$DIR/app"`,
		`cp a $HOME/notes.txt`,
		`cp a ${HOME}/notes.txt`,
		`cp a "$HOME/notes.txt"`,
		`cp a ~/notes.txt`,
		`cp a ~`,
		`echo x > /dev/null`,
		`echo x 2>&1`,
		`echo x >&2`,
		`cat in > /dev/stderr`,
		`echo "$(date)" > out.txt`,
		`echo $((1+1)) > out.txt`,
		`for f in a b; do echo "$f"; done`,
		`ls "$(pwd)"`,
	} {
		t.Run(cmd, func(t *testing.T) { assertShellUnmatched(t, pc, cmd) })
	}
}

// TestCommandWriteTargetsSingleLiteralAssignment checks rule 3(b): a name the
// text sets once, to literal text, by a statement certain to run before its
// uses, reads as that text.
func TestCommandWriteTargetsSingleLiteralAssignment(t *testing.T) {
	pc := credentialRelocationConfig(t)
	pc.IncompleteAction = config.ActionBlock
	for _, cmd := range []string{
		`D=/tmp/x; cp a "$D/b"`,
		`D=/tmp/x && cp a "$D/b"`,
		`D=/tmp/x; cd $D && make > out.log`,
		`D=/tmp/x; F=b; cp a "$D/$F"`,
		`D=/tmp/x; F=b; cp a "$D$F"`,
		`D=/tmp; cp a $D/x`,
		`D=/tmp/x; cp a $D`,
		`D='/tmp/a b'; cp a "$D/c"`,
		`D=/tmp/x; cp a "$D/b" && echo "$D"`,
		`D=/tmp/x; (cp a "$D/b")`,
		`D=/tmp/x; f() { cp a "$D/b"; }; f`,
		`D=/tmp/x; echo hi | cp a "$D/b"`,
		`D=/tmp/x; for f in a b; do echo x; done; cp a "$D/b"`,
	} {
		t.Run("clean/"+cmd, func(t *testing.T) { assertShellUnmatched(t, pc, cmd) })
	}
	for _, cmd := range []string{
		`D=/tmp/x; cp a "$D/.envrc"`,
		`D=.claude; cp a "$D/settings.json"`,
		`D=.claude && cp a "$D/settings.json"`,
		`D=.claude; cp a $D/settings.json`,
		`D=.claude; F=settings.json; cp a "$D/$F"`,
		`D=.claude; F=/settings.json; cp a "$D$F"`,
		`D=.git; cp a "$D/hooks/pre-commit"`,
		`D=~; cp a "$D/.claude/settings.json"`,
		`D=.claude; cd $D && echo x > settings.json`,
		`D=.claude; bash <<EOF` + "\n" + `echo x > $D/settings.json` + "\nEOF",
	} {
		t.Run("block/"+cmd, func(t *testing.T) { assertShellBlockedCommandRule(t, pc, cmd) })
	}
	// A name that is changed, set conditionally, set after its use, or set
	// where this reader cannot tell it runs first is not exact. IFS and
	// whitespace or patterns in the value keep an unquoted use from being
	// exact.
	for _, cmd := range []string{
		`D=/a; D=/b; cp x "$D/b"`,
		`D=/a; D+=/b; cp x "$D/b"`,
		`D=/a; cp x "$D/b"; D=/b; cp x "$D/c"`,
		`true && D=/a; cp x "$D/b"`,
		`[ -f f ] && D=/a; cp x "$D/b"`,
		`false || D=/a; cp x "$D/b"`,
		`if true; then D=/a; fi; cp x "$D/b"`,
		`{ D=/a; }; cp x "$D/b"`,
		`(D=/a); cp x "$D/b"`,
		`f() { D=/a; }; f; cp x "$D/b"`,
		`D=/a & cp x "$D/b"`,
		`D=/a | cat; cp x "$D/b"`,
		`D=/a cp x "$D/b"`,
		`cp x "$D/b"; D=/a`,
		`f() { cp x "$D/b"; }; D=/a; f`,
		`D=/a; eval true; cp x "$D/b"`,
		`D=/a; source ./f; cp x "$D/b"`,
		`D=/a; . ./f; cp x "$D/b"`,
		`D=/a; declare -n R=D; cp x "$D/b"`,
		`D=/a; unset X; cp x "$D/b"`,
		`D=/a; printf -v "$N" x; cp x "$D/b"`,
		`D=/a; read "$N" <<<x; cp x "$D/b"`,
		`D=/a; export "$N"=x; cp x "$D/b"`,
		`D=/a; alias a=true; cp x "$D/b"`,
		`D=/a; trap "$X" EXIT; cp x "$D/b"`,
		`trap 'D=/etc' EXIT; D=/a; cp x "$D/b"`,
		`D=$(pwd); cp x "$D/b"`,
		`D=/a; E=$D; cp x "$E/b"`,
		`D=/a$X; cp x "$D/b"`,
		`D=/a*; cp x "$D/b"`,
		`D={a,b}; cp x "$D/b"`,
		`D='a b'; cp x $D`,
		`D='a*'; cp x $D`,
		`D=; cp x $D`,
		`IFS=:; D=a:b; cp x $D`,
		`D=a; IFS=:; cp x $D`,
		// Set after another command of its && chain, so a later statement may
		// run without it.
		`cd /srv/app && D=/tmp/x; cp a "$D/b"`,
		`HOME=/a; cp x "$HOME/b"`,
		`HOME=/a; cp x ~/b`,
		`"$C" arg; D=/a; cp x "$D/b"`,
		// Variables the shell sets: a builtin sets them without an
		// assignment the text shows, or the shell recomputes them.
		`cd sub && cp x "$PWD/b"`,
		`pushd sub; cp x "$PWD/b"`,
		`PWD=/a; cd sub; cp x "$PWD/b"`,
		`cd sub; cp x "$OLDPWD/b"`,
		`read <<<x; cp x "$REPLY"`,
		`REPLY=/a; read <<<x; cp x "$REPLY/b"`,
		`mapfile <<<x; cp x "$MAPFILE"`,
		`getopts a: o; cp x "$OPTARG"`,
		`[[ x =~ x ]]; cp x "$BASH_REMATCH"`,
		`select o in a; do break; done; cp x "$REPLY"`,
		`cp x "$RANDOM.txt"`,
		`BASHPID=/a; cp x "$BASHPID/b"`,
		`IFS=/; cp x $HOME/b`,
		`D=~root/x; cp a "$D/b"`,
		`D=~+/x; cp a "$D/b"`,
		// A wrapper's NAME= word sets the variable for the script it runs.
		`env F=x sh -c 'cp a "$F"'`,
		`sudo F=x sh -c 'cp a "$F/b"'`,
		// Quoted or escaped NAME= words on a wrapper, and words it cannot read.
		`env 'F=x' sh -c 'cp a "$F"'`,
		`env "F"=x sh -c 'cp a "$F"'`,
		`env F\=x sh -c 'cp a "$F"'`,
		`env "$V" sh -c 'cp a "$F"'`,
		// A tilde after = or : in an assignment-shaped word.
		`dd if=a of=~+/b`,
		`dd if=a of=~root/b`,
		`HOME=/x; dd if=a of=~/b`,
		// Mechanisms that may set any variable out of sight.
		`declare -n R=F; R=x; cp a "$F"`,
		`eval true; cp a "$F/b"`,
		`export "$N"=x; cp a "$F/b"`,
		`declare -n R=HOME; R=/x; cp a ~/b`,
		// ~ in a value or a leading brace alternative after HOME changes.
		`HOME=/x; D=~/a; cp a "$D/b"`,
		`HOME=/x; cp a {~,y}/b`,
		`cp a {~root,y}/b`,
		// A trap action runs in the directory the shell ends in.
		`trap 'cp a b' EXIT; cd sub`,
	} {
		t.Run("incomplete/"+cmd, func(t *testing.T) { assertShellIncompleteCommandRule(t, pc, cmd) })
	}
	// A mixed-case letter sequence yields \ and `, which bash reads again,
	// in any word and at any brace depth.
	for _, cmd := range []string{`echo x{A..z}`, `echo x{y,{A..z}}`, `echo x{{A..z},y}z`} {
		t.Run("incomplete/"+cmd, func(t *testing.T) { assertShellIncompleteCommandRule(t, pc, cmd) })
	}
	// export -n un-exports; it is not a nameref.
	assertShellUnmatched(t, pc, `export -n X; D=/tmp/x; cp a "$D/b"`)
	assertShellUnmatched(t, pc, `dd if=a of=~/b`)
	// Without a builtin that changes it, $PWD is an environment value like
	// any other.
	assertShellUnmatched(t, pc, `cp x "$PWD/b"`)
}

// TestCommandWriteTargetsLiteralTrapBody checks that a trap with a literal
// action is read as a script in the shell's own variable context, like a
// literal sh -c script, and that any other action is an incomplete check.
func TestCommandWriteTargetsLiteralTrapBody(t *testing.T) {
	pc := credentialRelocationConfig(t)
	pc.IncompleteAction = config.ActionBlock
	for _, cmd := range []string{
		`trap 'cp /tmp/bak f' EXIT`,
		`trap "cp /tmp/bak f" EXIT INT`,
		`trap cleanup EXIT`,
		`trap - EXIT`,
		`trap '' INT`,
		`trap -p`,
		`trap -l`,
		`trap 'echo done' EXIT`,
		`F=out.txt; trap 'cp /tmp/bak '$F EXIT`,
		`F=out.txt; trap "cp /tmp/bak $F" EXIT`,
		`F=out.txt; trap 'cp /tmp/bak "$F"' EXIT`,
		`trap 'cp "$OUT" /tmp/x' EXIT`,
	} {
		t.Run("clean/"+cmd, func(t *testing.T) { assertShellUnmatched(t, pc, cmd) })
	}
	for _, cmd := range []string{
		`trap 'echo x > .envrc' EXIT`,
		`trap "echo x > .envrc" EXIT INT`,
		`trap 'cp payload .claude/settings.json' ERR`,
		`trap 'sh -c "echo x > .envrc"' EXIT`,
		`F=.envrc; trap 'echo x > '$F EXIT`,
		`F=.envrc; trap "echo x > $F" EXIT`,
		`F=.envrc; trap 'echo x > "$F"' EXIT`,
	} {
		t.Run("block/"+cmd, func(t *testing.T) { assertShellBlockedCommandRule(t, pc, cmd) })
	}
	for _, cmd := range []string{
		`trap "$X" EXIT`,
		`trap "cp /tmp/bak $F" EXIT`,
		`T=$(mktemp); trap 'rm -f "$T"' EXIT`,
		`trap 'cp x "$1"' EXIT`,
		`trap 'cp x $(echo f)' EXIT`,
		`trap 'cp x f' EXIT; trap "$X" INT`,
		`trap 'eval "$X"' EXIT`,
		`trap 'cp x "$D/f"' EXIT; D=a; D=b`,
	} {
		t.Run("incomplete/"+cmd, func(t *testing.T) { assertShellIncompleteCommandRule(t, pc, cmd) })
	}
}

// TestCommandWriteTargetsLazyDirectoryChange checks that a directory change
// to a target that is not exact text only makes a later relative write
// incomplete, not the change itself.
func TestCommandWriteTargetsLazyDirectoryChange(t *testing.T) {
	pc := credentialRelocationConfig(t)
	pc.IncompleteAction = config.ActionBlock
	for _, cmd := range []string{
		`cd "$(git rev-parse --show-toplevel)" && go test ./...`,
		`cd "$(dirname "$0")" && ls`,
		`cd "$(pwd)" && cp a /tmp/b`,
		`cd "$(mktemp -d)" && cd /tmp && echo x > out.txt`,
		`pushd "$(pwd)" >/dev/null; popd >/dev/null`,
		`cd $DIR; ls`,
		`cd "$DIR" && make`,
	} {
		t.Run("clean/"+cmd, func(t *testing.T) { assertShellUnmatched(t, pc, cmd) })
	}
	for _, cmd := range []string{
		`cd "$(pwd)" && echo x > out.txt`,
		`cd $DIR && echo x > out.txt`,
		`pushd "$(pwd)" >/dev/null; cp a b`,
		`pushd /tmp >/dev/null; popd >/dev/null; echo x > out.txt`,
		`cd /tmp; popd; echo x > out.txt`,
		`cd -; echo x > out.txt`,
		`CDPATH=/srv; cd app; echo x > out.txt`,
		`HOME=/srv; cd; echo x > out.txt`,
		`cd "$(pwd)" && touch out.txt`,
		`cd "$(pwd)" && sed -i s/a/b/ out.txt`,
	} {
		t.Run("incomplete/"+cmd, func(t *testing.T) { assertShellIncompleteCommandRule(t, pc, cmd) })
	}
	// A directory change to exact text keeps joining relative writes under it.
	assertShellBlockedCommandRule(t, pc, `cd .claude && echo x > settings.json`)
	// Under a directory the text does not show, a relative name stays unknown
	// even after a further cd to a relative name.
	assertShellIncompleteCommandRule(t, pc, `cd "$(pwd)" && cd .claude && echo x > settings.json`)
}

// TestCommandWriteTargetsUnprovenWriteOptions checks a word that is not exact
// and can be the option under which a utility writes. Bash expands the
// default or the assigned value into that option; the source spelling is not
// the file written, so a clean reading would miss it.
func TestCommandWriteTargetsUnprovenWriteOptions(t *testing.T) {
	pc := credentialRelocationConfig(t)
	pc.IncompleteAction = config.ActionBlock
	for _, cmd := range []string{
		`git diff --output=$OUT`,
		`git diff --output="$OUT"`,
		`git diff --output "dir/$OUT"`,
		`git diff --output=${OUT:-.envrc}`,
		`OUT=$(printf %s .envrc); git diff --output="$OUT"`,
		`git diff ${O:---output=.envrc}`,
		`git diff "${O:---output=.envrc}"`,
		`find . ${A:--delete}`,
		`find . "${A:--delete}"`,
		`sort ${O:--o.envrc} payload`,
		`sort "${O:--o.envrc}" payload`,
		`tar ${O:-xf} a.tar`,
		`tar "${O:-xf}" a.tar`,
		`curl ${O:--o.envrc} https://example.com/x`,
		`curl "${O:--o}" .envrc https://example.com/x`,
		`less ${O:--o.envrc} payload`,
		`history ${H:--w}`,
		`git -c ${K:-core.hooksPath=/tmp/h} status`,
		`git -c ${K}`,
	} {
		t.Run("incomplete/"+cmd, func(t *testing.T) { assertShellIncompleteCommandRule(t, pc, cmd) })
	}
	for _, cmd := range []string{
		`git diff "$FILE"`,
		`git -c user.name="$NAME" status`,
		`git -c core.pager=cat status`,
		`git -c alias.a=push ls-files`,
		`find . -name "$PAT"`,
		`sort "$FILE" payload`,
		`curl -H "Authorization: Bearer $(gh auth token)" https://api.github.com/user`,
		`find . -name "$(cat pattern)"`,
		`git log "origin/main..$(git rev-parse HEAD)"`,
	} {
		t.Run("clean/"+cmd, func(t *testing.T) { assertShellUnmatched(t, pc, cmd) })
	}
}
