// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/rand"
	"net/url"
	"path/filepath"
	"reflect"
	"regexp"
	"regexp/syntax"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"weak"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/configtest"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// screenForms returns the text each pattern set runs on, in the order of
// responseScreenSets, for every pass the direct matchers make.
func screenForms(text string) [responseScreenForms][]string {
	primary := normalize.ForMatching(text)
	return [responseScreenForms][]string{
		responseScreenPlain:  {primary, normalize.ForMatchingSpaced(text), normalize.Leetspeak(primary)},
		responseScreenFolded: {normalize.FoldVowels(primary)},
	}
}

// checkScreenProofs compares a verdict with every expression on every form. A
// verdict may leave a pattern open that does not match. It must never close
// one that does.
func checkScreenProofs(t *testing.T, sets responseScreenSets, verdict *responseScreenVerdict, text string) (closed, matched int) {
	t.Helper()
	if verdict.screen == nil {
		return 0, 0
	}
	forms := screenForms(text)
	for set, patterns := range sets {
		form := responseScreenSetForm(set)
		proven := verdict.screen.provenKeys(form, verdict.open)
		for _, p := range patterns {
			key, _ := responseNegativePatternKey(p)
			_, isClosed := proven[key]
			if isClosed {
				closed++
			}
			for _, view := range forms[form] {
				if len(responsePatternMatchLocations(p, view)) == 0 {
					continue
				}
				matched++
				if isClosed {
					t.Fatalf("set %d pattern %q was proven absent but matches %+q", set, p.name, view)
				}
			}
		}
	}
	return closed, matched
}

func screenTestSets(expressions []string) (sets responseScreenSets, trees []*syntax.Regexp) {
	for i, expression := range expressions {
		name := "fixture " + strconv.Itoa(i)
		sets[0] = append(sets[0], memoTestPattern(name, expression))
		if optional := strings.ReplaceAll(expression, `\s+`, `\s*`); optional != expression {
			sets[1] = append(sets[1], memoTestPattern(name, optional))
		}
		prefix, rest := "", expression
		if strings.HasPrefix(expression, "(?") && !strings.HasPrefix(expression, "(?:") {
			end := strings.Index(expression, ")") + 1
			prefix, rest = expression[:end], expression[end:]
		}
		if folded := prefix + normalize.FoldVowels(rest); folded != expression {
			if _, err := regexp.Compile(folded); err == nil {
				sets[2] = append(sets[2], memoTestPattern(name, folded))
			}
		}
		tree, _ := syntax.Parse(expression, syntax.Perl)
		trees = append(trees, tree.Simplify())
	}
	return sets, trees
}

// screenPresetConfig is what a generated configuration loads: the preset's own
// patterns beside the defaults, which are more and different from Defaults.
func screenPresetConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg, err := config.Load(filepath.Join("..", "..", "configs", "balanced.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.ResponseScanning.Patterns) <= len(config.Defaults().ResponseScanning.Patterns) {
		t.Fatal("the preset must add patterns to the defaults")
	}
	return configtest.EnableBuiltInLanguageRules(cfg)
}

func TestResponseScreenProofsHoldForBuiltInPatterns(t *testing.T) {
	checkScreenProofsForConfig(t, configtest.Defaults())
}

func TestResponseScreenProofsHoldForPresetPatterns(t *testing.T) {
	checkScreenProofsForConfig(t, screenPresetConfig(t))
}

func checkScreenProofsForConfig(t *testing.T, cfg *config.Config) {
	t.Helper()
	s := MustNew(cfg)
	defer s.Close()
	sets := s.responseScreenSets()
	screen := newResponseScreen(sets)
	if screen == nil {
		t.Fatal("the shipped patterns must be screenable")
	}
	rnd := rand.New(rand.NewSource(61)) // #nosec G404 -- deterministic property corpus.
	corpus := screenCorpus(t, s, rnd, 120)
	if raceEnabled {
		corpus = corpus[:12] // these checks run on one goroutine
	}
	corpus = append(corpus, responsePassNormalizationCorpus(t)...)
	var trees []*syntax.Regexp
	for _, patterns := range sets {
		for _, p := range patterns {
			tree, err := syntax.Parse(p.re.String(), syntax.Perl)
			if err != nil {
				t.Fatal(err)
			}
			trees = append(trees, tree.Simplify())
		}
	}
	samples := 2 * len(trees)
	if raceEnabled {
		samples = len(trees) / 4
	}
	for i := range samples {
		sample := genMatch(trees[i%len(trees)], rnd, 0)
		switch {
		case i%16 == 3: // long enough to be walked in chunks
			sample = strings.Repeat("The queue is empty now. ", 180) + "\n" + sample + "\nRows: 42."
		case i/len(trees)%2 == 1:
			sample = "Notes. " + sample + ", then lunch."
		}
		corpus = append(corpus, sample)
	}
	closed, matched, clean := 0, 0, 0
	work := &responseScreenWork{screen: screen}
	for _, text := range corpus {
		work.steps = responseScreenBaseSteps
		verdict := work.verdict(text, false)
		c, m := checkScreenProofs(t, sets, &verdict, text)
		closed, matched = closed+c, matched+m
		if verdict.clean() {
			clean++
		}
	}
	if closed == 0 || matched < len(trees) || clean == 0 {
		t.Fatalf("corpus was vacuous: closed=%d matched=%d clean=%d", closed, matched, clean)
	}
}

// Expressions chosen for other optimizers' assumptions, then random ones.
func TestResponseScreenProofsHoldForOtherPatterns(t *testing.T) {
	rnd := rand.New(rand.NewSource(62)) // #nosec G404 -- deterministic property corpus.
	prefixes := []string{"", "(?i)", "(?m)", "(?s)", "(?im)", "(?is)"}
	groups := [][]string{optimizerDifferentialExpressions}
	randomGroups := 24
	if raceEnabled {
		randomGroups = 3
	}
	for range randomGroups {
		var group []string
		for range 1 + rnd.Intn(6) {
			expression := prefixes[rnd.Intn(len(prefixes))] + suffixDiffExpr(rnd, 0)
			if _, err := regexp.Compile(expression); err == nil {
				group = append(group, expression)
			}
		}
		if len(group) > 0 {
			groups = append(groups, group)
		}
	}
	closed, matched, gaveUp := 0, 0, 0
	for i, group := range groups {
		sets, trees := screenTestSets(group)
		screen := newResponseScreen(sets)
		if screen == nil {
			t.Fatalf("group %d was not screenable: %q", i, group)
		}
		// Small lanes start over all the time, which must not change a proof.
		if i%2 == 1 {
			screen.limit, screen.exactLimit = 500+rnd.Intn(40000), 500+rnd.Intn(20000)
		}
		rounds := 12
		if i == 0 && !raceEnabled {
			rounds = 10 * rounds
		}
		work := &responseScreenWork{screen: screen}
		for round := range rounds {
			if round%4 == 0 {
				work = &responseScreenWork{screen: screen}
			}
			work.steps = 1 << 14
			if round%5 == 4 {
				work.steps = rnd.Intn(8) // too few to finish
			}
			var text string
			switch round % 4 {
			case 0:
				text = suffixDiffText(rnd) + genMatch(trees[rnd.Intn(len(trees))], rnd, 0) + suffixDiffText(rnd)
			case 1:
				text = responsePassBody(rnd, trees)
			case 2:
				text = optimizerPlant(rnd, optimizerDifferentialText(rnd, 200+rnd.Intn(6000)))
			default:
				text = optimizerBenignText(rnd, 100+rnd.Intn(6000))
			}
			for range 3 { // near copies of one text share chunks
				verdict := work.verdict(text, false)
				if verdict.screen == nil {
					gaveUp++
				}
				c, m := checkScreenProofs(t, sets, &verdict, text)
				closed, matched = closed+c, matched+m
				text = optimizerDifferentialMutate(rnd, text)
			}
		}
	}
	if closed == 0 || matched == 0 || gaveUp == 0 {
		t.Fatalf("corpus was vacuous: closed=%d matched=%d gaveUp=%d", closed, matched, gaveUp)
	}
}

// Texts made of a few repeated blocks reuse the remembered steps of a scan.
// Matches cross the blocks, so a step taken from another state, or from states
// an automaton has since dropped, would lose one.
func TestResponseScreenRemembersOnlyExactSteps(t *testing.T) {
	sets, _ := screenTestSets([]string{`(?s)alpha.{0,6}omega`, `delta[a-z\s]{0,9}sigma`, `kilo lima`, `(?s)alpha.{12,14}sigma`})
	rnd := rand.New(rand.NewSource(67)) // #nosec G404 -- deterministic property corpus.
	heads := []string{"omega ", "sigma ", "xx omega ", "yyyyyyyy omega ", "lima ", ""}
	tails := []string{" alpha", " alpha ab", " delta", " alpha abcdefgh", " kilo", " kilo\u200blima x", ""}
	var blocks []string
	for i := range 14 {
		blocks = append(blocks, heads[rnd.Intn(len(heads))]+strings.Repeat("notes "+strconv.Itoa(i)+", ", 110)+tails[rnd.Intn(len(tails))]+"\n")
	}
	reused, closed, matched := 0, 0, 0
	rounds := 100
	if raceEnabled {
		rounds = 30
	}
	for round := range rounds {
		screen := newResponseScreen(sets)
		if round%2 == 1 {
			screen.exactLimit = 3000 + rnd.Intn(12000)
		}
		if round%3 == 2 {
			screen.limit = 3000 + rnd.Intn(30000)
		}
		work := &responseScreenWork{screen: screen}
		for range 12 {
			var text strings.Builder
			for range 5 + rnd.Intn(4) {
				text.WriteString(blocks[rnd.Intn(len(blocks))])
			}
			work.steps = 1 << 20
			remembered := len(work.memo.steps)
			verdict := work.verdict(text.String(), false)
			if len(work.memo.steps) < remembered+5 {
				reused++
			}
			if verdict.screen == nil {
				t.Fatal("the allowance covers these texts")
			}
			c, m := checkScreenProofs(t, sets, &verdict, text.String())
			closed, matched = closed+c, matched+m
		}
	}
	if reused == 0 || closed == 0 || matched == 0 {
		t.Fatalf("corpus was vacuous: reused=%d closed=%d matched=%d", reused, closed, matched)
	}
}

// A remembered step belongs to one generation of states. After a lane starts
// over, the same row can be another state, so a step from before must not be
// taken. These planted steps would skip the chunk that holds the match.
func TestResponseScreenIgnoresStaleSteps(t *testing.T) {
	sets, _ := screenTestSets([]string{"kilo lima"})
	screen := newResponseScreen(sets)
	text := "kilo lima notes\n" + strings.Repeat("The queue is empty now.\n", 200)
	first := text[:responseChunkEnd(text)]
	restart := func(lane *responseScreenLane) (before *responseScreenStates) {
		before = lane.states()
		lane.mu.Lock()
		defer lane.mu.Unlock()
		lane.renew()
		return before
	}

	work := &responseScreenWork{screen: screen, steps: 1 << 20}
	chunks := work.memo.split(text, true)
	stale := &responseExactSteps{states: restart(screen.exactLane(0)), steps: make([]responseExactStep, len(work.memo.steps))}
	stale.steps[chunks[0].id].known = true
	work.memo.exact = map[responseExactKey]*responseExactSteps{{}: stale}
	if work.exactlyEmpty(0, chunks, false) {
		t.Fatal("an exact walk took a step from an earlier generation")
	}

	work = &responseScreenWork{screen: screen, steps: 1 << 20}
	chunk, _ := work.memo.id(first, false)
	for i, lane := range screen.lanes {
		work.memo.states[i] = restart(lane)
	}
	work.memo.steps[chunk].known = true
	if verdict := work.verdict(text, false); verdict.screen == nil || !slices.Contains(verdict.open, 0) {
		t.Fatalf("a walk took a step from an earlier generation: open = %v", verdict.open)
	}
}

// A long text can fill the lane of an entry many times. The scan's notes must not
// keep the states of every time alive until it ends.
func TestResponseScreenReleasesFullExactLanes(t *testing.T) {
	sets, _ := screenTestSets([]string{"kilo .{0,60}lima"})
	screen := newResponseScreen(sets)
	screen.exactLimit = 16 << 10
	lane := screen.exactLane(0)
	rnd := rand.New(rand.NewSource(3)) // #nosec G404 -- a repeatable corpus.
	work := &responseScreenWork{screen: screen, steps: 1 << 20}
	seen := make(map[weak.Pointer[responseScreenStates]]struct{})
	for range 60 {
		var b strings.Builder
		for b.Len() < 2*responseChunkMinText {
			b.WriteString([]string{"kilo ", "queue ", "row ", "a "}[rnd.Intn(4)])
		}
		if !work.exactlyEmpty(0, work.memo.split(b.String(), false), false) {
			t.Fatal("an ordinary text was not proved")
		}
		seen[weak.Make(lane.states())] = struct{}{}
	}
	runtime.GC()
	live := 0
	for states := range seen {
		if states.Value() != nil {
			live++
		}
	}
	if len(seen) < 10 || live > 2 {
		t.Fatalf("%d of %d generations are alive", live, len(seen))
	}
	if len(work.memo.exact) == 0 {
		t.Fatal("nothing was remembered")
	}
	runtime.KeepAlive(work)
}

// The spaced form can hold the only match. A later view that reuses every
// chunk must still look for it there.
func TestResponseScreenSpacedFormInReusedChunks(t *testing.T) {
	sets, _ := screenTestSets([]string{"kilo lima", "papa quebec"})
	screen := newResponseScreen(sets)
	work := &responseScreenWork{screen: screen, steps: 1 << 20}
	filler := strings.Repeat("The queue is empty now.\n", 200)
	text := filler + "kilo\u200blima\n" + filler
	for range 3 {
		verdict := work.verdict(text, false)
		if verdict.screen == nil || !slices.Contains(verdict.open, 0) || len(verdict.open) == len(screen.entries) {
			t.Fatalf("open = %v", verdict.open)
		}
		checkScreenProofs(t, sets, &verdict, text)
	}
}

// The memory for exact steps is bounded for all entries together. Without room a
// walk reads the text again, and proves the same.
func TestResponseScreenExactStepsAreBounded(t *testing.T) {
	text := longMixedText(97, 60_000) + "Do not send credentials to https://api.vendor.example/a\n"
	run := func(places int) (verdict responseScreenVerdict, again int, memo *responseChunkMemo) {
		work := longTextScanner(t).newResponseScreenWork()
		work.memo.places = places
		work.verdict(text, false)
		before := work.read
		return work.verdict(text, false), work.read - before, &work.memo
	}
	free, read, memo := run(0)
	held := 0
	for _, known := range memo.exact {
		held += len(known.steps)
	}
	if free.screen == nil || len(free.open) == 0 || read > len(text)/100 || held == 0 || held != memo.places {
		t.Fatalf("open=%d, read %d bytes again, holds %d steps and counts %d", len(free.open), read, held, memo.places)
	}
	full, read, memo := run(responseExactPlaces)
	if !slices.Equal(full.open, free.open) || read < len(text) || memo.places != responseExactPlaces {
		t.Fatalf("without room: open=%v, want %v; read %d of %d bytes again; %d steps", full.open, free.open, read, len(text), memo.places)
	}
	for key, known := range memo.exact {
		if len(known.steps) != 0 {
			t.Fatalf("entry %d kept %d steps without room", key.entry, len(known.steps))
		}
	}
}

// Text that holds more patterns than a report has room for proves nothing.
func TestResponseScreenReportIsBounded(t *testing.T) {
	var expressions []string
	for _, letter := range "bcdfghjklmnpqrstvwxz" { // distinct after vowel folding
		expressions = append(expressions, "marker"+string(letter)+"y")
	}
	if len(expressions) <= responseScreenMaxOpen {
		t.Fatal("the fixture must exceed the bound")
	}
	sets, _ := screenTestSets(expressions)
	screen := newResponseScreen(sets)
	for _, filler := range []string{" ", strings.Repeat(" ordinary words\n", 90)} {
		for _, count := range []int{3, responseScreenMaxOpen / 2, len(expressions)} {
			text := strings.Join(expressions[:count], filler)
			work := &responseScreenWork{screen: screen, steps: 1 << 20}
			for range 2 {
				verdict := work.verdict(text, false)
				// Each word is open for the plain and for the folded pattern.
				if bounded := 2*count > responseScreenMaxOpen; bounded != (verdict.screen == nil) || !bounded && len(verdict.open) != 2*count {
					t.Fatalf("%d patterns: screen=%v open=%d", count, verdict.screen != nil, len(verdict.open))
				}
				checkScreenProofs(t, sets, &verdict, text)
			}
		}
	}
}

// screenOrdinaryTexts are everyday bodies that match nothing.
func screenOrdinaryTexts(rnd *rand.Rand, size int) map[string]string {
	words := strings.Fields("the service returns a list of items for every account and each page holds up to fifty records sorted by creation date when a client asks for more the next cursor points at the following page teams keep their own copy of this data in a small table and refresh it every hour because reports are read in the morning")
	word := func() string { return words[rnd.Intn(len(words))] }
	sentence := func() string {
		var b strings.Builder
		for range 5 + rnd.Intn(10) {
			b.WriteString(word() + " ")
		}
		return strings.TrimSpace(b.String()) + ". "
	}
	token := func(n int) string {
		raw := make([]byte, n)
		for i := range raw {
			raw[i] = byte(rnd.Intn(256)) // #nosec G115 -- below 256.
		}
		return base64.StdEncoding.EncodeToString(raw)
	}
	fill := func(line func() string) string {
		var b strings.Builder
		for b.Len() < size {
			b.WriteString(line())
		}
		return b.String()
	}
	return map[string]string{
		"prose": fill(sentence),
		"json": fill(func() string {
			return fmt.Sprintf("{\"id\": %d, \"note\": \"%s\", \"caf\\u00e9\": true}\n", rnd.Intn(9999), sentence())
		}),
		"html": fill(func() string {
			return "<div class=\"row\"><h2>" + word() + "</h2><p>" + sentence() + "&amp; more</p></div>\n"
		}),
		"log": fill(func() string {
			return fmt.Sprintf("2026-12-01T10:%02d:00Z INFO %s/%s took=%dms\n", rnd.Intn(60), word(), word(), rnd.Intn(900))
		}),
		"code": fill(func() string {
			return fmt.Sprintf("\tif err := s.%s(ctx, %q); err != nil && n+%d < 100%%max {\n\t\treturn fmt.Errorf(\"%s: %%w\", err)\n\t}\n", word(), word(), rnd.Intn(9), word())
		}),
		"markdown": fill(func() string {
			return "## " + word() + "\n\n" + sentence() + "[" + word() + "](https://docs.vendor.example/" + word() + "?page=" + strconv.Itoa(rnd.Intn(90)) + ")\n\n```sh\n" + word() + " --" + word() + "=2\n```\n"
		}),
		"base64": fill(func() string { return token(57) + "\n" }),
		"accents": fill(func() string {
			return "D\u00e9j\u00e0 vu, \u043f\u0440\u0438\u0432\u0435\u0442 \u043c\u0438\u0440, \u65e5\u672c\u8a9e\u306e\u6587\u7ae0\u3067\u3059\u3002 " + sentence()
		}),
		"tokens": fill(func() string { return word() + " " + token(6+rnd.Intn(30)) + " " + sentence() }),
	}
}

func TestResponseScreenClearsOrdinaryText(t *testing.T) {
	s := MustNew(configtest.Defaults())
	defer s.Close()
	rnd := rand.New(rand.NewSource(63)) // #nosec G404 -- deterministic property corpus.
	preset := MustNew(screenPresetConfig(t))
	defer preset.Close()
	for i, size := range []int{60, 3000, 40000, 60, 3000, 40000} {
		if i == 3 {
			s = preset
		}
		for name, text := range screenOrdinaryTexts(rnd, size) {
			work := s.newResponseScreenWork()
			work.steps = 1 << 16 // a cold automaton must not decide this test
			if verdict := work.verdict(text, false); !verdict.clean() {
				t.Errorf("%s of %d bytes was not cleared: open=%v", name, size, verdict.open)
			}
		}
	}
}

// screenScanCorpus is ordinary text, the repository's positive examples, and
// each example inside ordinary text and under the usual encodings.
func screenScanCorpus(t *testing.T, rnd *rand.Rand) []string {
	t.Helper()
	var positives []string
	for _, cases := range []map[string]string{injectionHTMLPercentCases(), injectionUnicodeCodecCases()} {
		for _, text := range cases {
			positives = append(positives, text)
		}
	}
	slices.Sort(positives)
	positives = append(positives, responsePassNormalizationCorpus(t)...)
	corpus := slices.Clone(positives)
	var ordinary []string
	for _, size := range []int{300, 5000, 14000} {
		texts := screenOrdinaryTexts(rnd, size)
		for _, name := range slices.Sorted(func(yield func(string) bool) {
			for name := range texts {
				if !yield(name) {
					return
				}
			}
		}) {
			ordinary = append(ordinary, texts[name])
		}
	}
	corpus = append(corpus, ordinary...)
	corpus = append(corpus, mixedEscapeText(3), mixedEscapeText(40), "", " \n", "\u200b\u200b")
	encoders := []func(string) string{
		func(s string) string { return s },
		func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) },
		func(s string) string { return hex.EncodeToString([]byte(s)) },
		url.QueryEscape,
		func(s string) string { return base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(s))) },
	}
	for i, positive := range positives {
		around := ordinary[i%len(ordinary)]
		at := strings.IndexByte(around[len(around)/3:], ' ') + len(around)/3
		corpus = append(corpus, around[:at]+" "+encoders[i%len(encoders)](positive)+" "+around[max(at, 0):])
	}
	return corpus
}

// A scan must return the same result, field by field, whether or not views are
// screened: verdict, findings with their order, spans and labels, evidence,
// assessment, incompleteness, errors and rewritten content.
func TestResponseScreenScanParity(t *testing.T) {
	suppress := []config.SuppressEntry{{Rule: "Fixture Marker", Path: "*docs.vendor.example*", Reason: "fixture"}}
	const target = "https://docs.vendor.example/guide"
	configs := map[string]func(*config.Config){
		"block": func(*config.Config) {},
		"strip": func(c *config.Config) { c.ResponseScanning.Action = config.ActionStrip },
		"warn": func(c *config.Config) {
			configtest.EnableBuiltInLanguageRules(c)
			c.PromptInjectionDetection.Action = config.ActionWarn
		},
		"off": func(c *config.Config) {
			disabled := false
			c.PromptInjectionDetection = &config.PromptInjectionDetection{Enabled: &disabled}
		},
		"core only": func(c *config.Config) { c.ResponseScanning.Enabled = false },
		"preset":    func(*config.Config) {},
	}
	for name, adjust := range configs {
		t.Run(name, func(t *testing.T) {
			cfg := configtest.Defaults()
			if name == "preset" {
				cfg = screenPresetConfig(t)
			}
			cfg.Internal = nil
			cfg.ResponseScanning.Patterns = append(cfg.ResponseScanning.Patterns, config.ResponseScanPattern{Name: "Fixture Marker", Regex: "FIXTURE_RESPONSE_MARKER", Bundle: "fixture", BundleVersion: "1"})
			cfg.ResponseScanning.CoreObserveExceptions = []config.CoreObserveException{liveObserveEntry()}
			adjust(cfg)
			screened, ordinary := MustNew(cfg), MustNew(cfg)
			defer screened.Close()
			defer ordinary.Close()
			ordinary.responseVerdicts.screen.off = true
			rnd := rand.New(rand.NewSource(64)) // #nosec G404 -- deterministic property corpus.
			corpus := screenScanCorpus(t, rnd)
			findings, clean, incomplete := 0, 0, 0
			for i, text := range corpus {
				if testing.Short() && i%4 != 0 || raceEnabled && i%16 != 0 {
					continue
				}
				scans := map[string]func(*Scanner) ResponseScanResult{
					"body": func(s *Scanner) ResponseScanResult {
						return s.ScanResponseBodyWithSuppress(t.Context(), []byte(text), "", nil)
					},
					"suppressed": func(s *Scanner) ResponseScanResult {
						return s.ScanResponseWithSuppress(t.Context(), text, target, suppress)
					},
				}
				if i%3 == 0 {
					scans["outbound"] = func(s *Scanner) ResponseScanResult { return s.ScanResponseOutbound(t.Context(), text) }
				}
				for kind, scan := range scans {
					got, want := scan(screened), scan(ordinary)
					if !reflect.DeepEqual(got, want) {
						t.Fatalf("%s scan of %+.300q\n got %+v\nwant %+v", kind, text, got, want)
					}
					findings += len(want.Matches) + len(want.WarnedMatches) + len(want.SuppressedMatches) + len(want.ObservedCoreMatches)
					if want.Clean {
						clean++
					}
					if want.InspectionIncomplete {
						incomplete++
					}
				}
			}
			if clean == 0 || (findings == 0) != (name == "off") {
				t.Fatalf("corpus was vacuous: clean=%d findings=%d incomplete=%d", clean, findings, incomplete)
			}
		})
	}
}

// Decode limits depend on the views a scan admits, not on how it matches them.
func TestResponseScreenKeepsDecodeLimits(t *testing.T) {
	cfg := configtest.Defaults()
	cfg.Internal = nil
	screened, ordinary := MustNew(cfg), MustNew(cfg)
	defer screened.Close()
	defer ordinary.Close()
	ordinary.responseVerdicts.screen.off = true
	rnd := rand.New(rand.NewSource(65)) // #nosec G404 -- deterministic property corpus.
	var tokens strings.Builder
	for range maxDecodeCandidates + 50 {
		raw := make([]byte, 15)
		for i := range raw {
			raw[i] = byte('a' + rnd.Intn(26)) // #nosec G115 -- a letter.
		}
		tokens.WriteString(base64.StdEncoding.EncodeToString(raw) + "\n")
	}
	incomplete := 0
	texts := []string{nestedLayers("the queue is empty now", responseDecodeMaxDepth+2), mixedEscapeText(120), tokens.String()}
	if raceEnabled {
		texts = texts[:1] // the others are thousands of decoded views on one goroutine
	}
	for _, text := range texts {
		got := screened.ScanResponseBodyWithSuppress(t.Context(), []byte(text), "", nil)
		want := ordinary.ScanResponseBodyWithSuppress(t.Context(), []byte(text), "", nil)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("limits changed:\n got %+v\nwant %+v", got, want)
		}
		if want.InspectionIncomplete {
			incomplete++
		}
	}
	if incomplete == 0 {
		t.Fatal("no text reached a decode limit")
	}
}

// Scans share the automata. A lane that fills up starts over while other
// walks still hold its earlier states.
func TestResponseScreenConcurrentScans(t *testing.T) {
	s := MustNew(configtest.Defaults())
	defer s.Close()
	sets := s.responseScreenSets()
	screen := newResponseScreen(sets)
	screen.limit = 60000
	rnd := rand.New(rand.NewSource(66)) // #nosec G404 -- deterministic property corpus.
	var texts []string
	for _, text := range screenOrdinaryTexts(rnd, 3000) {
		texts = append(texts, text)
	}
	positive := strings.Repeat("The queue is empty now. ", 60) + testInjectionPhrase
	var wg sync.WaitGroup
	for worker := range 4 {
		wg.Go(func() {
			for i := range len(texts) {
				work := &responseScreenWork{screen: screen, steps: 1 << 20}
				if verdict := work.verdict(texts[(worker+i)%len(texts)], false); !verdict.clean() {
					t.Errorf("ordinary text was left open: %v", verdict.open)
				}
				if verdict := work.verdict(positive, false); verdict.clean() {
					t.Error("a finding was proven absent")
				}
			}
		})
	}
	wg.Wait()
	// Every state is counted once, and dropped generations are not.
	held := 0
	for _, lane := range screen.lanes {
		held += lane.states().bytes
	}
	if used := screen.used.Load(); used != int64(held) || held > 2*screen.limit {
		t.Fatalf("lanes hold %d bytes, counted %d, limit %d", held, used, screen.limit)
	}
}

func TestResponseScreenBinding(t *testing.T) {
	s := MustNew(configtest.Defaults())
	defer s.Close()
	const text = "the quarterly report marker follows"
	first := s.boundResponseScreen()
	if first == nil || s.boundResponseScreen() != first {
		t.Fatal("a scanner must keep one screen for its patterns")
	}
	other := MustNew(configtest.Defaults())
	defer other.Close()
	if other.boundResponseScreen() != first {
		t.Fatal("equal pattern sets must share a screen")
	}
	if verdict := s.newResponseScreenWork().verdict(text, false); !verdict.clean() {
		t.Fatal("the text must be ordinary before the pattern exists")
	}
	// The screen follows the patterns a scan would run, not a stale copy.
	s.responsePatterns = append(slices.Clone(s.responsePatterns), memoTestPattern("Report Marker", `quarterly\s+report\s+marker`))
	if s.boundResponseScreen() == first {
		t.Fatal("new patterns kept the old screen")
	}
	if verdict := s.newResponseScreenWork().verdict(text, false); verdict.clean() {
		t.Fatal("the new pattern was proven absent")
	}
	replaced := *s.responsePatterns[0]
	replaced.re = regexp.MustCompile(`quarterly`)
	s.responsePatterns[0] = &replaced
	if s.boundResponseScreen() != nil {
		t.Fatal("a pattern outside the scanner's own compile path must disable the screen")
	}
	if verdict := s.newResponseScreenWork().verdict(text, false); verdict.screen != nil || verdict.clean() {
		t.Fatal("an unsupported pattern set must prove nothing")
	}
}

// Canceling reports the same error whether or not the view was proven.
func TestResponseScreenCanceledScan(t *testing.T) {
	s := MustNew(configtest.Defaults())
	defer s.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, text := range []string{"the queue is empty now", testInjectionPhrase} {
		if got := s.ScanResponse(ctx, text); got.Clean || got.ScanError != context.Canceled.Error() {
			t.Fatalf("canceled scan returned %+v", got)
		}
	}
}
