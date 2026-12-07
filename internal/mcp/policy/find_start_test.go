// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// findStartRows are finds whose own arguments name . or PATH, which the
// shell does not run, and words outside those arguments that may change
// what find runs.
var findStartRows = []verdictRow{
	// Allowed: the words are find's starting points and tests.
	{"dot", "find . -type f -perm 0777 -print0 | xargs -0 chmod 644", "", ""},
	{"dot, one test", "find . -perm 0777 -print0 | xargs -0 chmod 644", "", ""},
	{"starting point naming path", "find ./mypath -perm 0777 -print0 | xargs -0 chmod 644", "", ""},
	{"dot and a dir", "find . /srv -perm 0777 -print0 | xargs -0 chmod 644", "", ""},
	{"name local", "find . -name local -perm 0777 -print0 | xargs -0 chmod 644", "", ""},
	{"wholename test", "find . -wholename ./a/path -perm 1 -print0 | xargs -0 chmod 644", "", ""},
	{"ipath test", "find /srv -ipath '*PATH*' -perm 0777 -print0 | xargs -0 chmod 644", "", ""},
	{"name find", "find . -name find -perm 0777 -print0 | xargs -0 chmod 644", "", ""},
	{"after another command", "cd /srv && find . -perm 0777 | xargs chmod 644", incompletePairCheckRule, rulePermissions},

	// Still checked: the word is outside find's arguments.
	{"dot sourced first", ". ./x; find . -perm 777 | xargs chmod -R", incompletePairCheckRule, rulePermissions},
	{"dot sourced after a find", "find . -perm 1; . ./x; find . -perm 777 | xargs chmod -R", incompletePairCheckRule, rulePermissions},
	{"PATH after env", "env PATH=/tmp find . -perm 777 | xargs chmod -R", incompletePairCheckRule, rulePermissions},
	{"PATH after a find", "find . -perm 1 && PATH=/tmp find . -perm 777 | xargs chmod -R", incompletePairCheckRule, rulePermissions},
	{"eval after command", "command eval x; find . -perm 777 | xargs chmod -R", incompletePairCheckRule, rulePermissions},
	{"source after a pipe", "find . -perm 1 | source ./x; find . -perm 777 | xargs chmod -R", incompletePairCheckRule, rulePermissions},
	{"find not first", "env find . -perm 777 | xargs chmod -R", incompletePairCheckRule, rulePermissions},
	{"starting point printed", "find . 777 -type f | xargs chmod -R", incompletePairCheckRule, rulePermissions},
	{"find as an argument", "find . -name a; cat find -perm 0777 -name -R | xargs chmod 777", incompletePairCheckRule, rulePermissions},

	// & or | joined to a word still starts a command there.
	{"& ends a find", "find . -name a& find . -perm 0777 | xargs chmod 644", incompletePairCheckRule, rulePermissions},
	{"word after &", "find . -perm 1&x; find . -perm 777 | xargs chmod -R", incompletePairCheckRule, rulePermissions},
	{"word after |", "find . -perm 1|x; find . -perm 777 | xargs chmod -R", incompletePairCheckRule, rulePermissions},
	{"word after & in a later find", "find . -perm 777 -name a&x | xargs chmod -R", incompletePairCheckRule, rulePermissions},

	// A , before find's expression is one more starting point.
	{"comma in the expression", "find . -type f , -perm 0777 | xargs chmod 644", incompletePairCheckRule, rulePermissions},
	{"comma before a starting point", "find . , 777 -type f | xargs chmod -R", incompletePairCheckRule, rulePermissions},
	{"comma first", "find , 777 -type f | xargs chmod -R", incompletePairCheckRule, rulePermissions},

	// A lone - before find's expression is one more starting point.
	{"lone dash as a test's value", "find . -name - -perm 0777 | xargs chmod 644", incompletePairCheckRule, rulePermissions},
	{"lone dash before a starting point", "find . - 777 | xargs chmod -R", incompletePairCheckRule, rulePermissions},
	{"lone dash first", "find - 777 | xargs chmod -R", incompletePairCheckRule, rulePermissions},
	{"lone dash after an option", "find -L - 777 | xargs chmod -R", incompletePairCheckRule, rulePermissions},
	{"double dash first", "find -- 777 | xargs chmod -R", incompletePairCheckRule, rulePermissions},

	// A word that starts with - and has a glob character may expand to a
	// lone -, so it is not where the expression starts either.
	{"star word before a starting point", "find . -* 777 | xargs chmod -R", incompletePairCheckRule, rulePermissions},
	{"question word before a starting point", "find . -? 777 | xargs chmod -R", incompletePairCheckRule, rulePermissions},
	{"bracket word before a starting point", "find . -[a] 777 | xargs chmod -R", incompletePairCheckRule, rulePermissions},
	{"star word first", "find -* 777 | xargs chmod -R", incompletePairCheckRule, rulePermissions},
	{"star word after an option", "find -L -* 777 | xargs chmod -R", incompletePairCheckRule, rulePermissions},
	{"star word inside a dash word", "find . -a*b 777 | xargs chmod -R", incompletePairCheckRule, rulePermissions},
	{"star word as a test's value", "find . -name -* -perm 0777 | xargs chmod 644", incompletePairCheckRule, rulePermissions},
	{"star word after the expression started", "find . -name x -* 777 | xargs chmod -R", incompletePairCheckRule, rulePermissions},
	{"glob in a plain test value", "find . -name '*.x' -perm 0777 | xargs chmod 644", incompletePairCheckRule, rulePermissions},

	// A comment, a here-document or a line break in quotes keeps every
	// find word in the check.
	{"two lines", "find . -name x\nfind . -perm 0777 | xargs chmod 644", incompletePairCheckRule, rulePermissions},
	{"comment after find", "find . -perm 777 | xargs chmod -R # note", incompletePairCheckRule, rulePermissions},
	{"comment line before find", "# note\nfind . -perm 777 | xargs chmod -R", incompletePairCheckRule, rulePermissions},
	{"here-document before find", "cat <<E\nx\nE\nfind . -perm 777 | xargs chmod -R", incompletePairCheckRule, rulePermissions},
	{"line break in quotes", "find . -name 'a\nb' -perm 777 | xargs chmod -R", incompletePairCheckRule, rulePermissions},

	// A find that is not where a command starts is a word like any other:
	// read sets PATH here, which changes the find that runs next.
	{"read into PATH", "read find PATH < p; find . -perm 0777 | xargs chmod 644", incompletePairCheckRule, rulePermissions},
	{"read into another name", "read find x < p; find . -perm 0777 | xargs chmod 644", incompletePairCheckRule, rulePermissions},
}

// TestDefaultRules_FindStartingPoints checks findStartRows with the default
// rules.
func TestDefaultRules_FindStartingPoints(t *testing.T) {
	runVerdictRows(t, findStartRows)
}

// TestStrictPreset_FindStartingPoints checks findStartRows as a tools/call
// request under configs/strict.yaml: allowed rows pass, and checked rows are
// blocked as incomplete.
func TestStrictPreset_FindStartingPoints(t *testing.T) {
	runPresetFindRows(t, "strict.yaml")
}

// TestHostileModelPreset_FindStartingPoints checks findStartRows the same way
// under configs/hostile-model.yaml.
func TestHostileModelPreset_FindStartingPoints(t *testing.T) {
	runPresetFindRows(t, "hostile-model.yaml")
}

func runPresetFindRows(t *testing.T, preset string) {
	t.Helper()
	path, err := filepath.Abs(filepath.Join("..", "..", "..", "configs", preset))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	pc := New(cfg.MCPToolPolicy)
	if pc == nil {
		t.Fatalf("%s tool policy is disabled", preset)
	}
	for _, tt := range findStartRows {
		t.Run(tt.name, func(t *testing.T) {
			line, err := json.Marshal(map[string]any{
				"jsonrpc": "2.0", "id": 1, "method": "tools/call",
				"params": map[string]any{"name": "run_command", "arguments": map[string]string{"command": tt.cmd}},
			})
			if err != nil {
				t.Fatal(err)
			}
			v := pc.CheckRequest(line)
			if tt.want == "" {
				if v = withoutCommandIncomplete(v); v.Matched || len(v.IncompleteRules) > 0 {
					t.Fatalf("verdict %q %v %v, want none", v.Action, v.Rules, v.IncompleteRules)
				}
				return
			}
			if !slices.Contains(v.Rules, incompletePairCheckRule) || v.Action != config.ActionBlock ||
				!slices.Contains(v.IncompleteRules, tt.inc) {
				t.Fatalf("verdict %q %v %v, want block for %s", v.Action, v.Rules, v.IncompleteRules, tt.inc)
			}
		})
	}
}

// TestFindPathsOnly_StartingPoints checks the words kept when . or PATH is
// one of find's arguments, and when it is not.
func TestFindPathsOnly_StartingPoints(t *testing.T) {
	tests := []struct {
		cmd, want string
	}{
		{"find . -perm 1 | xargs chmod", "find . | xargs chmod"},
		{"find ./mypath -path ./mypath/x -perm 1", "find ./mypath"},
		{"find . -name local -name set ; ls", "find . ; ls"},
		{"find . -perm 1 ; . x ; find . -perm 1", "find . -perm 1 ; . x ; find . -perm 1"},
		{"env PATH=/x find . -perm 1", "env PATH=/x find . -perm 1"},
		{"ls -path ; find . -perm 1", "ls -path ; find . -perm 1"},
		{"find . -perm 1 -ls;source x", "find . -perm 1 -ls;source x"},
		{"find . -name a& find . -perm 1", "find . & find ."},
		{"find . -perm 1&x ; find . -perm 1", "find . -perm 1&x ; find . -perm 1"},
		{"find . -perm 1|x ; find . -perm 1", "find . -perm 1|x ; find . -perm 1"},
		{"find . -name 'a;b' -perm 1", "find . -name 'a;b' -perm 1"},
		{"find . , 777 -type f", "find . , 777"},
		{"find . -type f , -perm 1", "find ."},
		{"find . - 777 -type f", "find . - 777"},
		{"find . -name - -perm 1", "find ."},
		{"find . -* 777 -type f", "find . -* 777"},
		{"find . -? 777 -type f", "find . -? 777"},
		{"find . -[a] 777 -type f", "find . -[a] 777"},
		{"find -L -* 777 -type f", "find -* 777"},
		{"find . -name -* -perm 1", "find ."},
		{"find . -* -perm 1 -name 777", "find . -*"},
	}
	for _, tt := range tests {
		t.Run(tt.cmd, func(t *testing.T) {
			got := findPathsOnly([][]string{strings.Fields(tt.cmd)})
			if want := [][]string{strings.Fields(tt.want)}; !slices.EqualFunc(got, want, slices.Equal[[]string]) {
				t.Fatalf("findPathsOnly(%q) = %q, want %q", tt.cmd, got, want)
			}
		})
	}
}

// TestSplitCommands_Plain checks which strings have their quotes read the way
// the shell reads them.
func TestSplitCommands_Plain(t *testing.T) {
	tests := []struct {
		cmd   string
		plain bool
	}{
		{"find . -perm 1", true},
		{"find . -name 'a b'; ls", true},
		{"echo a#b", true},
		{"echo '#'", true},
		{"echo \"a # b\"", true},
		{"ls\nfind .", true},
		{"ls # note", false},
		{"#note\nls", false},
		{"ls;#note", false},
		{"ls&#note", false},
		{"cat <<E\nx\nE", false},
		{"cat <<<x", false},
		{"echo 'a\nb'", false},
	}
	for _, tt := range tests {
		t.Run(tt.cmd, func(t *testing.T) {
			segs, plain := splitCommands([]string{tt.cmd})
			if segs == nil {
				t.Fatalf("splitCommands(%q) did not split", tt.cmd)
			}
			if plain != tt.plain {
				t.Fatalf("splitCommands(%q) plain = %v, want %v", tt.cmd, plain, tt.plain)
			}
		})
	}
}
