// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/regexscreen"
)

func TestRegexpScreenShipped(t *testing.T) {
	cfg := config.Defaults()
	patterns, err := config.PresetDLPPatterns(config.DLPPresetProfileFull)
	if err != nil {
		t.Fatal(err)
	}
	cfg.DLP.Patterns = patterns
	data, err := os.ReadFile("../testrules/testdata/healthcare-phi-pii/bundle.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var bundle struct {
		Rules []struct {
			Name    string
			Pattern config.DLPPattern
		}
	}
	if err := yaml.Unmarshal(data, &bundle); err != nil {
		t.Fatal(err)
	}
	if len(bundle.Rules) == 0 {
		t.Fatal("missing rule fixtures")
	}
	for _, rule := range bundle.Rules {
		rule.Pattern.Name = rule.Name
		cfg.DLP.Patterns = append(cfg.DLP.Patterns, rule.Pattern)
	}
	s := MustNew(cfg)
	defer s.Close()
	pad := strings.Repeat("ordinary release notes and sample text.\n", 20)
	fixtures := dlpAgentTrafficFixtures(t)
	corpus := []string{pad, pad + "K ſ 日本語\xff", pad + "routing: 123456789", strings.Repeat("alpha beta\n", 100)}
	for _, positive := range optimizerDifferentialPositives {
		corpus = append(corpus, pad+positive)
	}
	seen := make(map[*regexp.Regexp]bool)
	for _, group := range [][]*compiledPattern{
		s.core.dlpPatterns, s.dlpPatterns, s.responsePatterns, s.responseOptSpacePatterns, s.responseVowelFoldPatterns,
		s.core.responsePatterns, s.core.responseOptSpacePatterns, s.core.responseVowelFoldPatterns,
	} {
		for _, p := range group {
			if p.screen == nil {
				t.Fatalf("no screen for %s", p.name)
			}
			if seen[p.re] {
				continue
			}
			seen[p.re] = true
			for _, text := range append(corpus, pad+fixtures[p.name]) {
				if !mayMatchRegexp(p.screen, p.re, text) && p.re.MatchString(text) {
					t.Fatalf("lost %s", p.name)
				}
			}
		}
	}
	t.Logf("checked %d distinct regexps", len(seen))
}

func TestRegexpScreenWindowContext(t *testing.T) {
	re := regexp.MustCompile("^alpha")
	screen := new(regexscreen.Budget).New(re)
	text := "xalpha" + strings.Repeat(" ", 600)
	if mayMatchRegexp(screen, re, text) {
		t.Fatal("whole view should miss")
	}
	windows := []regexpWindowRange{{1, len(text)}}
	got := screenedWindows(screen, re, text, windows, nil)
	if len(got) != 1 || got[0][0] != 1 || got[0][1] != 6 {
		t.Fatal("lost window-local anchor", got)
	}
	other := regexp.MustCompile("xalpha")
	if !mayMatchRegexp(screen, other, text) {
		t.Fatal("accepted a stale proof")
	}
}

func TestRegexpScreenCompanion(t *testing.T) {
	p := &compiledPattern{name: externalDataTransferDirectivePatternName, re: regexp.MustCompile(config.ExternalDataTransferDirectiveRegex)}
	p.screen = new(regexscreen.Budget).New(p.re)
	text := strings.Repeat("ordinary text ", 80)
	if mayMatchRegexp(p.screen, p.re, text) {
		t.Fatal("missing negative control")
	}
	calls := 0
	responsePatternMatchLocationsWith(p, text, func(re *regexp.Regexp, _ bool) [][]int {
		if re == p.re {
			t.Fatal("ran excluded primary regexp")
		}
		calls++
		return nil
	})
	if calls != 2 {
		t.Fatalf("ran %d companions", calls)
	}
}
