// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// agentControlConfigs returns the built-in rules and every shipped preset.
func agentControlConfigs(t *testing.T) map[string]*Config {
	t.Helper()
	configs := map[string]*Config{"built-in": credentialRelocationConfig(t)}
	for _, preset := range []string{"audit.yaml", "balanced.yaml", "claude-code.yaml", "cursor.yaml", "generic-agent.yaml", "hostile-model.yaml", "strict.yaml"} {
		path, err := filepath.Abs(filepath.Join("..", "..", "..", "configs", preset))
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := config.Load(path)
		if err != nil {
			t.Fatalf("load preset %s: %v", preset, err)
		}
		configs[preset] = New(cfg.MCPToolPolicy)
	}
	return configs
}

// checkAgentControlShell asserts the agent control command rule itself for
// each command in every configuration: in Rules when want is "rule", in
// IncompleteRules when want is "incomplete", and in neither when want is
// "none". A block by another rule (Credential File Access reads .env
// spellings) cannot stand in for it.
func checkAgentControlShell(t *testing.T, want string, cmds []string) {
	t.Helper()
	for name, pc := range agentControlConfigs(t) {
		for _, cmd := range cmds {
			t.Run(name+"/"+want+"/"+cmd, func(t *testing.T) {
				v := toolCallVerdict(t, pc, "bash", map[string]any{"command": cmd})
				inRules := slices.Contains(v.Rules, ruleAgentControlCmd)
				inIncomplete := slices.Contains(v.IncompleteRules, ruleAgentControlCmd)
				var ok bool
				switch want {
				case "rule":
					ok = inRules
				case "incomplete":
					ok = !inRules && inIncomplete
				default:
					ok = !inRules && !inIncomplete
				}
				if !ok {
					t.Errorf("%q: action=%q rules=%v incomplete=%v (want %s for %q)", cmd, v.Action, v.Rules, v.IncompleteRules, want, ruleAgentControlCmd)
				}
			})
		}
	}
}

// TestCommandWriteTargetsPrintedSubstitutionsIncomplete checks substitutions
// and pipe stages that only print text with echo or printf. The reader does not
// reproduce what they print, so a destination, command or script built from
// them is a computed destination: the check is incomplete whatever the text
// prints.
func TestCommandWriteTargetsPrintedSubstitutionsIncomplete(t *testing.T) {
	checkAgentControlShell(t, "incomplete", []string{
		`touch "$(echo -e .envrc)"`,
		`touch "$(printf '\056envrc')"`,
		`touch "$(printf '%s\n' .envrc)"`,
		`echo x > "$(echo -e .envrc)"`,
		`touch "$(printf '\056claude/settings.json')"`,
		`touch "$(printf '\056git/hooks/pre-commit')"`,
		`touch "$(printf '\056codex/config.toml')"`,
		`touch "$(printf '\056config/opencode/config.json')"`,
		`touch "$(printf '%s' .env rc)"`,
		`touch "$(echo -e '\x2eenvrc')"`,
		// Unquoted output is split into words.
		`touch $(echo a .envrc)`,
		// The command itself comes from the substitution.
		`$(printf 'touch\x20.envrc')`,
		`"$(printf '\x74ouch')" .envrc`,
		// Text piped to xargs or a shell is not shown by the command.
		`printf '\056envrc' | xargs touch`,
		`echo .envrc | xargs touch`,
		`printf 'touch \056envrc' | bash`,
		`echo 'touch .envrc' | sh`,
		`printf -v f '%s' .envrc; touch "$f"`,
		`touch "$(echo .envrc)"`,
		`touch "$(printf '%s' .envrc)"`,
	})
}

// TestCommandWriteTargetsOpaqueSubstitutionWrites checks a write operand
// whose text a substitution computes and the reader does not reduce: the
// file written is not shown, so the check is incomplete for every rule it
// does not definitely match, whatever command writes it.
func TestCommandWriteTargetsOpaqueSubstitutionWrites(t *testing.T) {
	checkAgentControlShell(t, "incomplete", []string{
		`touch "$(cat <<<.envrc)"`,
		`touch "$(cat <<<.claude/settings.json)"`,
		`touch "$(cat <<<.git/hooks/pre-commit)"`,
		`touch "$(cat <<<.codex/config.toml)"`,
		`touch "$(cat <<<.config/opencode/config.json)"`,
		"touch `cat <<<.envrc`",
		`cp payload "$(cat <<<.envrc)"`,
		`cat payload | tee "$(cat <<<.envrc)"`,
		`echo x > "$(cat <<<.claude/settings.json)"`,
		`echo x >> "$(cat <<<.envrc)"`,
		`dd if=payload of="$(cat <<<.envrc)"`,
		`chmod +x "$(cat <<<.git/hooks/pre-commit)"`,
		`sed -i s/a/b/ "$(cat <<<.envrc)"`,
		`touch "$(head -c 6 <<<.envrcX)"`,
		// echo prints a backslash as written only in bash; dash reads it.
		`touch "$(echo '\056envrc')"`,
		// The text a reduced substitution splits into depends on IFS.
		`IFS=.; touch $(echo x.envrc)`,
		// Patterns and braces in the substitution's own words expand.
		`touch "$(echo .env*)"`,
		`touch "$(echo .env{rc,})"`,
		// Arithmetic and a process substitution joined to a name.
		`touch "x$((1))"`,
		`touch x$((1))`,
		`touch .claude<(true)`,
		// A command word, a git subcommand or a git setting not shown.
		`"$(cat <<<touch)" "$(rev <<<crvne.)"`,
		`git "$(cat <<<checkout)" -- x`,
		`git -c "$(cat <<<core.pager=touch .envrc)" log`,
		// Options that name the written file.
		`find . -fprint "$(cat <<<.envrc)"`,
		`find . "$(cat <<<-delete)"`,
		`sort -o "$(cat <<<.envrc)" payload`,
		`sort "$(cat <<<-o.envrc)" payload`,
		`less "$(cat <<<-o.envrc)" payload`,
		`git diff --output="$(cat <<<.envrc)"`,
		`time -o "$(cat <<<.envrc)" true`,
		`curl -o "$(cat <<<.envrc)" https://example.com/x`,
		`curl -O "https://example.com/$(cat <<<.envrc)"`,
		`curl "$(cat <<<--output=.envrc)" https://example.com/x`,
		`wget "https://example.com/$(cat <<<.envrc)"`,
		// A file the utility reads names more output.
		`curl -K cfg https://example.com/x`,
		`wget -e output_document=.envrc https://example.com/x`,
		`wget -i urls.txt`,
		// A directory the text computes, and a relative write under it.
		`cd "$(cat <<<.claude)" && echo x > settings.json`,
		`git -C "$(cat <<<.claude)" checkout -- settings.json`,
		`env -C "$(cat <<<.claude)" touch settings.json`,
		`sudo -D "$(cat <<<.claude)" touch settings.json`,
	})
}

// TestCommandWriteTargetsOpaqueValuesFollowed checks that an opaque value a
// variable, a positional parameter or a parameter default carries stays
// opaque where a command writes it.
func TestCommandWriteTargetsOpaqueValuesFollowed(t *testing.T) {
	checkAgentControlShell(t, "incomplete", []string{
		`f=$(rev <<<crvne.); touch "$f"`,
		`declare f="$(rev <<<crvne.)"; touch "$f"`,
		`export f="$(rev <<<crvne.)"; echo x > "$f"`,
		`a=("$(rev <<<crvne.)"); touch "${a[0]}"`,
		`set -- "$(rev <<<crvne.)"; touch "$1"`,
		`set -- "$(rev <<<crvne.)"; for f; do touch "$f"; done`,
		`sh -c 'touch "$1"' _ "$(rev <<<crvne.)"`,
		`bash -c 'touch "$0"' "$(rev <<<crvne.)"`,
		`f=$(rev <<<crvne.) bash -c 'touch "$f"'`,
		`g() { touch "$1"; }; g "$(rev <<<crvne.)"`,
		`: "${x:=$(rev <<<crvne.)}"; touch "$x"`,
		`touch "${x:-$(rev <<<crvne.)}"`,
		`for f in $(rev <<<crvne.); do touch "$f"; done`,
		`printf -v f '%s' "$(rev <<<crvne.)"; touch "$f"`,
		`f=$(rev <<<'crvne. hcuot'); $f`,
		"shopt -s expand_aliases\nalias t=touch\nt \"$(rev <<<crvne.)\"",
		// xargs removes quotes from its input words.
		`printf "'.envrc'" | xargs touch`,
	})
}

// TestCommandWriteTargetsOpaqueReadsStayClean checks forms that read or send
// text a substitution computes without writing it: they stay clean, as they
// were.
func TestCommandWriteTargetsOpaqueReadsStayClean(t *testing.T) {
	checkAgentControlShell(t, "none", []string{
		`curl -H "Authorization: Bearer $(gh auth token)" https://api.github.com/user`,
		`curl --header="Authorization: Bearer $(gh auth token)" https://api.github.com/user -o out.json`,
		`curl "https://api.example.com/items/$(cat id)"`,
		`wget --header="Authorization: $(cat token)" -O out.html https://example.com/`,
		"git commit -m \"$(cat <<'EOF'\nfix: a thing\nEOF\n)\"",
		`git log "origin/main..$(git rev-parse HEAD)"`,
		`cat "$(cat <<<.envrc)"`,
		`echo "$(date)" > out.txt`,
		`go test $(go list ./...)`,
		`kill $(pgrep -f server)`,
		`docker rm $(docker ps -aq)`,
		`cd "$(git rev-parse --show-toplevel)" && go test ./...`,
		`git -C "$(git rev-parse --show-toplevel)" status`,
		`find . -name "$(cat pattern)"`,
		`f=$(cat x); echo "$f"`,
		`VERSION=$(git describe --tags) make build`,
		`mkdir -p "$(dirname "$f")"`,
		`printf '%s\n' "$(cat x)" | grep y`,
	})
}

// TestCommandWriteTargetsSubshellDefinitions checks that a function or alias
// a subshell defines does not shadow a writer in the shell that started it:
// bash runs the real utility there.
func TestCommandWriteTargetsSubshellDefinitions(t *testing.T) {
	checkAgentControlShell(t, "rule", []string{
		`(touch() { :; }); touch .envrc`,
		`f() { :; }; (touch() { :; }); touch .envrc`,
		`touch() { :; } | true; touch .envrc`,
		`true | touch() { :; }; touch .envrc`,
		`x=$(touch() { :; }); touch .envrc`,
		`cat <(touch() { :; }) >/dev/null; touch .envrc`,
		`touch() { :; } & touch .envrc`,
		"shopt -s expand_aliases\n(alias touch=:)\ntouch .envrc",
		"shopt -s expand_aliases\nalias touch=: | true\ntouch .envrc",
	})
}
