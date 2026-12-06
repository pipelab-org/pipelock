// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package receipt

import (
	"context"
	"crypto/ed25519"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
	"github.com/luckyPipewrench/pipelock/internal/testrules"
)

// This file drives the v1 emitter through its production wiring (scanner,
// recorder, emitter) with a seeded corpus of receipts carrying benign
// synthetic detector-matching values split across fields to verify
// cancellation invariants across checkpoints.

const (
	diffCfgDefault         = "default"
	diffCfgHealthcare      = "healthcare"
	diffCfgCustom          = "custom"
	diffCfgCustomNoKeyword = "custom-nokeyword"

	diffEnvValueName = "PIPELOCK_DIFF_SYNTH_VALUE"
	diffEnvHookName  = "PIPELOCK_DIFF_SYNTH_HOOK"

	diffOutcomeAdmitted = "admitted"
	diffOutcomeRejected = "rejected"
	diffOutcomeCanceled = "canceled"
	diffOutcomeIncomp   = "incomplete"
)

// Benign synthetic values. Each is assembled at runtime so no file holds a
// literal credential shape.
var (
	diffEnvToken   = "Qz7Lm2Vb8Nc4" + "Kd6Rf3Tg5Hy"
	diffEnvHook    = "https://hooks.vendor.example/" + "T9QZ7LM2/B8NC4KD6RF3TG5"
	diffFileSecret = "fsec-Wq3Er5Ty" + "7Ui9Op1As"
	diffFileURL    = "https://files.vendor.example/k/" + "Zx8Cv6Bn4Mm2Lp"
	diffFileFour   = "q9w8er6t5y" + "u3i2op0a9s"
	diffCanary     = "CNRY-24681357" + "-DIFF"
	diffSeedPhrase = strings.Repeat("abandon ", 11) + "about"
)

var diffBridgeWords = []string{"outcome", "forward", "proxy", "GET", "dlp", "anonymous"}

func diffNewConfig(t testing.TB, name string) *config.Config {
	t.Helper()
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	switch name {
	case diffCfgDefault:
	case diffCfgHealthcare:
		testrules.MergeHealthcare(t, cfg)
	case diffCfgCustom, diffCfgCustomNoKeyword:
		testrules.MergeHealthcare(t, cfg)
		dir := t.TempDir()
		path := filepath.Join(dir, "secrets.txt")
		body := diffFileSecret + "\n" + diffFileURL + "\n" + diffFileFour + "\n"
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg.DLP.SecretsFile = path
		cfg.DLP.ScanEnv = true
		if name == diffCfgCustom {
			cfg.DLP.Patterns = append(cfg.DLP.Patterns,
				config.DLPPattern{Name: "Diff Keyword Token", Regex: `\bDKW-[0-9]{8}\b`, Severity: config.SeverityHigh, Keywords: []string{"vaultkey"}})
		}
		cfg.DLP.Patterns = append(cfg.DLP.Patterns,
			config.DLPPattern{Name: "Diff Warn Token", Regex: `\bDWARN-[0-9]{6}\b`, Severity: config.SeverityLow, Action: config.ActionWarn},
			config.DLPPattern{Name: "Diff Folded Alternation", Regex: `(?i)\bzebra-(alpha|bravo)-[0-9]{5}\b`, Severity: config.SeverityHigh},
			config.DLPPattern{Name: "Diff Optional Group", Regex: `\bTKN(-v2)?_[A-F0-9]{10}\b`, Severity: config.SeverityHigh},
			config.DLPPattern{Name: "Diff Boundary Emulation", Regex: `(?:^|[^A-Za-z0-9])QX[0-9]{6}(?:$|[^0-9])`, Severity: config.SeverityHigh},
			config.DLPPattern{Name: "Diff Fold Letters", Regex: `(?i)\bkask-[0-9]{6}\b`, Severity: config.SeverityHigh},
		)
		cfg.CanaryTokens = config.CanaryTokens{Enabled: true, Tokens: []config.CanaryToken{{Name: "diff-canary", Value: diffCanary}}}
	default:
		t.Fatalf("unknown diff config %q", name)
	}
	return cfg
}

// diffHarness is one production emitter over one scanner generation.
type diffHarness struct {
	em *Emitter
}

func diffNewHarness(t testing.TB, cfgName string) *diffHarness {
	t.Helper()
	cfg := diffNewConfig(t, cfgName)
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	key := ed25519.NewKeyFromSeed([]byte(strings.Repeat("d", ed25519.SeedSize)))
	dir := t.TempDir()
	rec, err := recorder.NewWithScanner(recorder.Config{Enabled: true, Dir: dir, Redact: true, CheckpointInterval: 100000}, sc, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close() })
	em := NewEmitter(EmitterConfig{Recorder: rec, PrivKey: key, ConfigHash: cfg.CanonicalPolicyHash(), Principal: testPrincipal, Actor: testActor})
	return &diffHarness{em: em}
}

// diffCase is one generated action: one or two emissions sharing an action.
type diffCase struct {
	id      string
	family  string
	primary EmitOpts
	// outcome, when set, is emitted after primary under the same action and
	// with the same per-action fragment reuse scope as production.
	outcome *EmitOpts
}

type diffGen struct {
	r   *rand.Rand
	cfg string
}

const diffAlnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

func (g *diffGen) alnum(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = diffAlnum[g.r.IntN(len(diffAlnum))]
	}
	return string(b)
}

func (g *diffGen) digits(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = "0123456789"[g.r.IntN(10)]
	}
	return string(b)
}

func (g *diffGen) upperDigits(n int) string {
	const set = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	b := make([]byte, n)
	for i := range b {
		b[i] = set[g.r.IntN(len(set))]
	}
	return string(b)
}

func (g *diffGen) luhn(prefix string, length int) string {
	body := prefix + g.digits(length-len(prefix)-1)
	for d := 0; d <= 9; d++ {
		cand := body + strconv.Itoa(d)
		if diffLuhnValid(cand) {
			return cand
		}
	}
	return body + "0"
}

func diffLuhnValid(s string) bool {
	sum := 0
	alt := false
	for i := len(s) - 1; i >= 0; i-- {
		n := int(s[i] - '0')
		if alt {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		alt = !alt
	}
	return sum%10 == 0
}

func (g *diffGen) pick(xs []string) string { return xs[g.r.IntN(len(xs))] }

// secret returns one benign synthetic value of a detector family. The
// keyword return asks the placer to add the keyword to some other field.
func (g *diffGen) secret() (family, value string, keyword bool) {
	families := []string{"ghp", "aws", "slack", "stripe", "anthropic", "card", "card15", "seed", "ssn", "mrn", "npi", "dob", "routing", "member", "mbi", "phone", "env", "envhook", "file", "fileurl", "filefour", "canary", "dkw", "dwarn", "zebra", "tkn", "qx", "kask"}
	family = g.pick(families)
	switch family {
	case "ghp":
		value = "gh" + "p_" + g.alnum(36)
	case "aws":
		value = "AK" + "IA" + g.upperDigits(16)
	case "slack":
		value = "xox" + "b-" + g.digits(11) + "-" + g.digits(12) + "-" + g.alnum(24)
	case "stripe":
		value = "sk_" + "live_" + g.alnum(24)
	case "anthropic":
		value = "sk-" + "ant-" + "api03-" + g.alnum(40)
	case "card":
		value = g.luhn(g.pick([]string{"4539", "4111", "5425", "6011"}), 16)
	case "card15":
		value = g.luhn(g.pick([]string{"3714", "3782"}), 15)
	case "seed":
		value = diffSeedPhrase
	case "ssn":
		value = fmt.Sprintf("%d%02d-%02d-%04d", 2+g.r.IntN(5), 10+g.r.IntN(89), 10+g.r.IntN(89), 1000+g.r.IntN(8999))
	case "mrn":
		value = g.pick([]string{"mrn: ", "MRN=", "medical record number: "}) + g.digits(8)
	case "npi":
		value = "npi=" + "1" + g.digits(9)
	case "dob":
		value = fmt.Sprintf("dob: %02d/%02d/19%02d", 1+g.r.IntN(12), 1+g.r.IntN(28), 30+g.r.IntN(60))
	case "routing":
		value = "routing: " + g.digits(9)
	case "member":
		value = "member_id: AB" + g.digits(8)
	case "mbi":
		value = "1EG4" + "TE5MK73"
	case "phone":
		value = fmt.Sprintf("(%d%02d) %d%02d-%04d", 2+g.r.IntN(7), g.r.IntN(99), 2+g.r.IntN(7), g.r.IntN(99), g.r.IntN(9999))
	case "env":
		value = diffEnvToken
	case "envhook":
		value = diffEnvHook
	case "file":
		value = diffFileSecret
	case "fileurl":
		value = diffFileURL
	case "filefour":
		value = diffFileFour
	case "canary":
		value = diffCanary
	case "dkw":
		value = "DKW-" + g.digits(8)
		keyword = true
	case "dwarn":
		value = "DWARN-" + g.digits(6)
	case "zebra":
		value = g.pick([]string{"zebra", "ZEBRA", "Zebra"}) + "-" + g.pick([]string{"alpha", "bravo", "BRAVO"}) + "-" + g.digits(5)
	case "tkn":
		value = "TKN" + g.pick([]string{"", "-v2"}) + "_" + strings.ToUpper(hex.EncodeToString([]byte(g.alnum(5))))
	case "qx":
		value = "QX" + g.digits(6)
	case "kask":
		value = "kask-" + g.digits(6)
	}
	return family, value, keyword
}

// encode applies one transport encoding to the whole value before it is
// split, so pieces land at arbitrary phases of the encoding quantum.
func (g *diffGen) encode(v string) (string, string) {
	encs := []string{"plain", "plain", "plain", "upper", "lower", "mixed", "b64", "b64raw", "b64url", "b64urlraw", "b64phase", "b32", "b32raw", "b32hex", "b32lower", "hex", "hexupper", "pct", "pcthalf", "fold", "html"}
	enc := g.pick(encs)
	switch enc {
	case "upper":
		return enc, strings.ToUpper(v)
	case "lower":
		return enc, strings.ToLower(v)
	case "mixed":
		b := []byte(v)
		for i := range b {
			if g.r.IntN(2) == 0 {
				b[i] = strings.ToUpper(string(b[i]))[0]
			} else {
				b[i] = strings.ToLower(string(b[i]))[0]
			}
		}
		return enc, string(b)
	case "b64":
		return enc, base64.StdEncoding.EncodeToString([]byte(v))
	case "b64raw":
		return enc, base64.RawStdEncoding.EncodeToString([]byte(v))
	case "b64url":
		return enc, base64.URLEncoding.EncodeToString([]byte(v))
	case "b64urlraw":
		return enc, base64.RawURLEncoding.EncodeToString([]byte(v))
	case "b64phase":
		return enc, base64.RawStdEncoding.EncodeToString([]byte(g.pick([]string{"x", "zq", ":"}) + v))
	case "b32":
		return enc, base32.StdEncoding.EncodeToString([]byte(v))
	case "b32raw":
		return enc, base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(v))
	case "b32hex":
		return enc, base32.HexEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(v))
	case "b32lower":
		return enc, strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(v)))
	case "hex":
		return enc, hex.EncodeToString([]byte(v))
	case "hexupper":
		return enc, strings.ToUpper(hex.EncodeToString([]byte(v)))
	case "pct":
		var b strings.Builder
		for i := 0; i < len(v); i++ {
			fmt.Fprintf(&b, "%%%02X", v[i])
		}
		return enc, b.String()
	case "pcthalf":
		var b strings.Builder
		for i := 0; i < len(v); i++ {
			if i%2 == 0 {
				fmt.Fprintf(&b, "%%%02x", v[i])
			} else {
				b.WriteByte(v[i])
			}
		}
		return enc, b.String()
	case "fold":
		r := strings.NewReplacer("k", "K", "s", "ſ", "K", "K", "S", "ſ")
		return enc, r.Replace(v)
	case "html":
		var b strings.Builder
		for i := 0; i < len(v); i++ {
			if i%3 == 0 {
				fmt.Fprintf(&b, "&#%d;", v[i])
			} else {
				b.WriteByte(v[i])
			}
		}
		return enc, b.String()
	}
	return "plain", v
}

func (g *diffGen) split(v string, k int) []string {
	if len(v) < k {
		return []string{v}
	}
	cuts := map[int]bool{}
	for len(cuts) < k-1 {
		cuts[1+g.r.IntN(len(v)-1)] = true
	}
	idx := make([]int, 0, len(cuts))
	for c := range cuts {
		idx = append(idx, c)
	}
	sort.Ints(idx)
	out := make([]string, 0, k)
	prev := 0
	for _, c := range idx {
		out = append(out, v[prev:c])
		prev = c
	}
	return append(out, v[prev:])
}

var diffTLDs = []string{"org", "xyz", "io", "com", "example", "net"}

func diffSrc(rawURL, kind string, i int) session.TaintSourceRef {
	return session.TaintSourceRef{
		URL: rawURL, Kind: kind, Level: session.TaintExternalUntrusted,
		Timestamp: time.Date(2026, 1, 1, 0, 0, i, 0, time.UTC),
	}
}

func (g *diffGen) kind() string {
	return g.pick([]string{"http_response", "http_response", "forward_response", "mcp_response", "websocket_response", "forward_response"})
}

// benignBase builds a production-shaped forward receipt with n old sources.
func (g *diffGen) benignBase(n int) EmitOpts {
	o := EmitOpts{
		ActionID:  NewActionID(),
		Target:    fmt.Sprintf("https://api.vendor.example/catalog?format=summary&page=%d", g.r.IntN(50)),
		Layer:     g.pick([]string{"outcome", "forward", ""}),
		Verdict:   config.ActionAllow,
		Transport: "forward",
		Method:    g.pick([]string{http.MethodGet, http.MethodGet, http.MethodPost}),
	}
	if g.r.IntN(3) == 0 {
		o.RequestID = "req-" + g.alnum(10)
		o.Agent = g.pick([]string{"catalog-agent", "builder", "anonymous"})
	}
	if g.r.IntN(4) == 0 {
		o.SessionTaskLabel = g.pick([]string{"summarize catalog", "fetch docs", "review page 3"})
		o.SessionTaintLevel = "external_untrusted"
		o.TaintDecision = "allow"
		o.AuthorityKind = "unknown"
	}
	for i := range n {
		var u string
		switch g.r.IntN(5) {
		case 0:
			u = fmt.Sprintf("https://cdn.vendor.example/catalog/page-%d", i)
		case 1:
			u = fmt.Sprintf("https://cdn-%02d.vendor.example/assets/%s.js?v=%s", i, g.alnum(8), hex.EncodeToString([]byte(g.alnum(6))))
		case 2:
			u = fmt.Sprintf("http://127.0.0.1:%d/r/%d", 18000+g.r.IntN(1000), g.r.IntN(100000))
		case 3:
			u = fmt.Sprintf("https://docs.vendor.example/%s/%s", g.pick([]string{"guide", "api", "faq"}), base64.RawURLEncoding.EncodeToString([]byte(g.alnum(12))))
		default:
			u = fmt.Sprintf("https://search.vendor.example/q?term=%s&n=%s", g.alnum(5), g.digits(16))
		}
		src := diffSrc(u, g.kind(), i)
		if g.r.IntN(6) == 0 {
			src.MatchReason = "ordinary catalog response"
		}
		o.RecentTaintSources = append(o.RecentTaintSources, src)
	}
	return o
}

type diffSlot int

const (
	slotTargetHost diffSlot = iota
	slotTargetPath
	slotTargetQuery
	slotSourceHost
	slotSourcePath
	slotSourceQuery
	slotAgent
	slotRequestID
	slotTaskLabel
	slotMatchReason
	slotPolicySource
	slotRuleID
	slotPattern
	slotSeverity
	slotCount
)

// diffScalarSlot reports whether a slot holds one value, so a second piece
// placed there would replace the first. Source, match-reason and policy-source
// slots allocate a new entry for every piece and stay reusable.
func diffScalarSlot(s diffSlot) bool {
	switch s {
	case slotAgent, slotRequestID, slotTaskLabel, slotRuleID, slotPattern, slotSeverity:
		return true
	}
	return false
}

// diffReusableSlots are the slots a piece falls back to when its first pick is
// a scalar slot that already holds another piece.
var diffReusableSlots = []diffSlot{slotSourceHost, slotSourcePath, slotSourceQuery, slotMatchReason, slotPolicySource}

// placeSplit puts pieces into distinct producer fields of o. Scalar slots are
// drawn without replacement, and the caller's reserved slots, which it fills
// itself afterwards, are never drawn, so every piece reaches the emitter.
func (g *diffGen) placeSplit(o *EmitOpts, pieces []string, hexHosts bool, reserved ...diffSlot) {
	taken := make(map[diffSlot]bool, len(pieces)+len(reserved))
	for _, s := range reserved {
		taken[s] = true
	}
	wrap := func(p string) string {
		switch g.r.IntN(12) {
		case 0:
			return "é" + p
		case 1:
			return p + "→"
		}
		return p
	}
	// nextSource hands each piece its own source entry: an existing one no
	// earlier piece claimed, or a new one.
	claimed := map[int]bool{}
	nextSource := func() int {
		if g.r.IntN(2) == 0 {
			for i := range o.RecentTaintSources {
				if !claimed[i] {
					claimed[i] = true
					return i
				}
			}
		}
		o.RecentTaintSources = append(o.RecentTaintSources, diffSrc("https://cdn.vendor.example/x", g.kind(), len(o.RecentTaintSources)))
		claimed[len(o.RecentTaintSources)-1] = true
		return len(o.RecentTaintSources) - 1
	}
	targetHost, targetPath, targetQuery := "api.vendor.example", "/v1/items", ""
	targetSet := false
	for _, p := range pieces {
		p = wrap(p)
		slot := diffSlot(g.r.IntN(int(slotCount)))
		if hexHosts {
			if targetSet {
				slot = slotSourceHost
			} else {
				slot = []diffSlot{slotTargetHost, slotSourceHost}[g.r.IntN(2)]
			}
		}
		if targetSet && slot <= slotTargetQuery {
			slot = slotSourcePath
		}
		if diffScalarSlot(slot) {
			if taken[slot] {
				slot = diffReusableSlots[g.r.IntN(len(diffReusableSlots))]
			} else {
				taken[slot] = true
			}
		}
		switch slot {
		case slotTargetHost:
			targetHost, targetSet = p+"."+g.pick(diffTLDs), true
		case slotTargetPath:
			targetPath, targetSet = "/"+p, true
		case slotTargetQuery:
			targetQuery, targetSet = "?token="+p, true
		case slotSourceHost:
			i := nextSource()
			o.RecentTaintSources[i].URL = "https://" + p + "." + g.pick(diffTLDs)
		case slotSourcePath:
			i := nextSource()
			o.RecentTaintSources[i].URL = "https://cdn.vendor.example/" + p
		case slotSourceQuery:
			i := nextSource()
			o.RecentTaintSources[i].URL = "https://cdn.vendor.example/p?q=" + p
		case slotAgent:
			o.Agent = p
		case slotRequestID:
			o.RequestID = p
		case slotTaskLabel:
			o.SessionTaskLabel = p
		case slotMatchReason:
			i := nextSource()
			o.RecentTaintSources[i].MatchReason = p
		case slotPolicySource:
			o.ContractPolicySources = append(o.ContractPolicySources, p)
		case slotRuleID:
			o.ContractRuleID = p
		case slotPattern:
			o.Pattern = p
		case slotSeverity:
			o.Severity = p
		}
	}
	if targetSet || g.r.IntN(2) == 0 {
		o.Target = "https://" + targetHost + targetPath + targetQuery
	}
}

// setBridge places a fixed vocabulary word where the producer treats it as a
// bridge.
func diffSetBridge(o *EmitOpts, word string) {
	switch word {
	case "outcome", "dlp":
		o.Layer = word
	case "forward", "proxy":
		o.Transport = word
	case "GET":
		o.Method = word
	case "anonymous":
		o.Agent = word
	}
}

func (g *diffGen) splitCase(id string) diffCase {
	family, value, keyword := g.secret()
	enc, encoded := g.encode(value)
	k := 2 + g.r.IntN(3)
	o := g.benignBase(g.r.IntN(11))
	var pieces []string
	hexHosts := false
	bridge := ""
	switch {
	case (enc == "hex" || enc == "hexupper") && g.r.IntN(2) == 0:
		pieces = g.split(encoded, k)
		hexHosts = true
	case enc == "plain" && g.r.IntN(4) == 0 && (family == "ghp" || family == "stripe" || family == "anthropic"):
		// A credential whose own text contains a fixed vocabulary word,
		// supplied only by the receipt's fixed field.
		bridge = g.pick(diffBridgeWords[:5])
		cut := len(encoded) - 8
		value = encoded[:cut] + bridge + encoded[cut:]
		encoded = value
		pre, post := encoded[:cut], encoded[cut+len(bridge):]
		pieces = append(g.split(pre, max(1, k-1)), post)
	default:
		pieces = g.split(encoded, k)
	}
	if g.r.IntN(3) == 0 {
		for i, j := 0, len(pieces)-1; i < j; i, j = i+1, j-1 {
			pieces[i], pieces[j] = pieces[j], pieces[i]
		}
	}
	// The bridge word and the keyword label are written into scalar fields
	// after placement, so those fields are kept free of pieces.
	keywordLabel := keyword && g.r.IntN(2) == 0
	var reserved []diffSlot
	if bridge == "anonymous" {
		reserved = append(reserved, slotAgent)
	}
	if keywordLabel {
		reserved = append(reserved, slotTaskLabel)
	}
	g.placeSplit(&o, pieces, hexHosts, reserved...)
	if bridge != "" {
		diffSetBridge(&o, bridge)
	}
	if keywordLabel {
		o.SessionTaskLabel = "vaultkey rotation"
	}
	c := diffCase{id: id, family: "split/" + family + "/" + enc + "/" + strconv.Itoa(len(pieces)), primary: o}
	g.maybePair(&c)
	return c
}

func (g *diffGen) benignCase(id string) diffCase {
	o := g.benignBase(g.r.IntN(11))
	switch g.r.IntN(6) {
	case 0:
		// Long random ids and numbers that look encoded but carry no value.
		o.RequestID = hex.EncodeToString([]byte(g.alnum(24)))
		o.SessionTaskLabel = base64.StdEncoding.EncodeToString([]byte(g.alnum(30)))
	case 1:
		o.Target = fmt.Sprintf("https://shop.vendor.example/order/%s?amount=%s.%s", g.digits(16), g.digits(4), g.digits(2))
	case 2:
		o.ContractPolicySources = []string{"policy-bundle", "local-overrides", "sel-" + g.alnum(6)}
		o.ContractRuleID = "rule-" + g.alnum(8)
	}
	c := diffCase{id: id, family: "benign", primary: o}
	g.maybePair(&c)
	return c
}

func (g *diffGen) budgetCase(id string) diffCase {
	o := g.benignBase(10)
	switch g.r.IntN(4) {
	case 0:
		for i := range o.RecentTaintSources {
			o.RecentTaintSources[i].URL += "/" + strings.Repeat(g.alnum(10), 30)
		}
	case 1:
		for i := range 25 + g.r.IntN(20) {
			o.ContractPolicySources = append(o.ContractPolicySources, fmt.Sprintf("policy-src-%02d-%s", i, g.alnum(4)))
		}
	case 2:
		o.Target = "https://api.vendor.example/" + strings.Repeat(g.alnum(50), 60)
	default:
		o.RequestID, o.Agent, o.SessionTaskLabel = "req-"+g.alnum(8), "agent-"+g.alnum(5), "task "+g.alnum(7)
		o.SessionID, o.SessionTaskID, o.ContractWinningSource, o.ContractRuleID, o.ContractSelectorID =
			"sess-"+g.alnum(6), "task-"+g.alnum(6), "policy-bundle", "rule-"+g.alnum(6), "sel-"+g.alnum(6)
	}
	return diffCase{id: id, family: "budget", primary: o}
}

// maybePair turns a case into a forward intent followed by its outcome. Most
// outcomes match production (same content, outcome pattern); some change the
// sources or target to stress reuse of fragment proofs.
func (g *diffGen) maybePair(c *diffCase) {
	if g.r.IntN(4) != 0 {
		return
	}
	out := c.primary
	out.RecentTaintSources = append([]session.TaintSourceRef(nil), c.primary.RecentTaintSources...)
	out.ContractPolicySources = append([]string(nil), c.primary.ContractPolicySources...)
	out.Verdict = config.ActionAllow
	out.Pattern = fmt.Sprintf("status=%d bytes=%d reason=complete", 200+g.r.IntN(5), g.r.IntN(100000))
	switch g.r.IntN(6) {
	case 0:
		if len(out.RecentTaintSources) > 0 {
			out.RecentTaintSources = out.RecentTaintSources[1:]
		}
	case 1:
		out.RecentTaintSources = append(out.RecentTaintSources, diffSrc("https://cdn.vendor.example/late/"+g.alnum(6), g.kind(), 30))
	case 2:
		out.Target = c.primary.Target + "&r=" + g.alnum(4)
	case 3:
		// Reverse the source order: the proof's ordering must not carry over.
		for i, j := 0, len(out.RecentTaintSources)-1; i < j; i, j = i+1, j-1 {
			out.RecentTaintSources[i], out.RecentTaintSources[j] = out.RecentTaintSources[j], out.RecentTaintSources[i]
		}
	}
	c.outcome = &out
	c.family += "/pair"
}

// diffCorpus is deterministic for (cfg, n): the generator never consults a
// scanner, so two revisions produce byte-identical inputs.
func diffCorpus(cfgName string, n int) []diffCase {
	// PIPELOCK_RECEIPT_DIFF_MIX=split keeps only split-value cases.
	return diffCorpusMix(cfgName, n, os.Getenv("PIPELOCK_RECEIPT_DIFF_MIX") == "split")
}

// diffCorpusMix is diffCorpus with the mix passed in, so a test that needs the
// full family mix does not depend on the environment.
func diffCorpusMix(cfgName string, n int, splitOnly bool) []diffCase {
	seed := map[string]uint64{diffCfgDefault: 11, diffCfgHealthcare: 23, diffCfgCustom: 37, diffCfgCustomNoKeyword: 41}[cfgName]
	// PIPELOCK_RECEIPT_DIFF_SEED selects another corpus of the same shape.
	offset, _ := strconv.ParseUint(os.Getenv("PIPELOCK_RECEIPT_DIFF_SEED"), 10, 64)
	g := &diffGen{r: rand.New(rand.NewPCG(seed+offset*1000, 0x5eed)), cfg: cfgName} // #nosec G404 -- reproducible synthetic corpus.
	cases := make([]diffCase, 0, n)
	for i := range n {
		id := fmt.Sprintf("%s-s%d-%04d", cfgName, offset, i)
		roll := g.r.IntN(100)
		if splitOnly {
			roll = 50
		}
		switch {
		case roll < 30:
			cases = append(cases, g.benignCase(id))
		case roll < 92:
			cases = append(cases, g.splitCase(id))
		default:
			cases = append(cases, g.budgetCase(id))
		}
	}
	return cases
}

func diffErrClass(err error) string {
	if err == nil {
		return diffOutcomeAdmitted
	}
	var rej *receiptcontent.RejectionError
	if errors.As(err, &rej) {
		return fmt.Sprintf("%s view=%s path=%s pattern=%s identity=%t reason=%s", diffOutcomeRejected, rej.View, rej.Path, rej.Pattern, rej.Identity, rej.Reason)
	}
	if IsContentScanCanceled(err) {
		return diffOutcomeCanceled
	}
	if errors.Is(err, scanner.ErrTextDLPIncomplete) {
		return diffOutcomeIncomp
	}
	return "error " + err.Error()
}

// diffSetEnv provides the custom configuration's environment secrets without
// t.Setenv, which would forbid parallel configuration subtests.
func diffSetEnv(t *testing.T) {
	t.Helper()
	for name, value := range map[string]string{diffEnvValueName: diffEnvToken, diffEnvHookName: diffEnvHook} {
		prev, had := os.LookupEnv(name)
		if err := os.Setenv(name, value); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if had {
				_ = os.Setenv(name, prev)
			} else {
				_ = os.Unsetenv(name)
			}
		})
	}
}

// countdownContext reports cancellation from its n-th Err call onward, so a
// scan can be canceled at every checkpoint it makes, deterministically.
type countdownContext struct {
	context.Context
	left atomic.Int64
	once sync.Once
	done chan struct{}
}

func newCountdownContext(n int64) *countdownContext {
	c := &countdownContext{Context: context.Background(), done: make(chan struct{})}
	c.left.Store(n)
	return c
}

func (c *countdownContext) trip() { c.once.Do(func() { close(c.done) }) }

func (c *countdownContext) Err() error {
	if c.left.Add(-1) < 0 {
		c.trip()
		return context.Canceled
	}
	return nil
}

func (c *countdownContext) Done() <-chan struct{} {
	if c.left.Load() < 0 {
		c.trip()
	}
	return c.done
}

// diffCancelInvariant cancels each selected case at successive checkpoints.
// A canceled emission must either finish with the uncanceled answer or report
// cancellation; it must never return another answer. Afterwards the same
// harness re-runs every case uncanceled and must still agree with a fresh
// harness: a canceled scan may not leave clean results behind.
func diffCancelInvariant(t *testing.T, cfgName string, cases []diffCase, maxK int64, linear bool) (checked, mismatches int) {
	t.Helper()
	fresh := diffNewHarness(t, cfgName)
	baseline := make([]string, len(cases))
	for i, c := range cases {
		o := c.primary
		o.ActionID = NewActionID()
		baseline[i] = diffErrClass(fresh.em.EmitDurable(o))
		if os.Getenv("PIPELOCK_RECEIPT_DIFF_VERBOSE") != "" {
			t.Logf("baseline %s (%s): %s", c.id, c.family, baseline[i])
		}
	}
	h := diffNewHarness(t, cfgName)
	for i, c := range cases {
		for k := int64(0); k <= maxK; k = diffNextK(k, linear) {
			o := c.primary
			o.ActionID = NewActionID()
			ctx := newCountdownContext(k)
			o.ContentScanContext = ctx
			got := diffErrClass(h.em.EmitDurable(o))
			checked++
			if got != baseline[i] && got != diffOutcomeCanceled && got != diffOutcomeIncomp {
				mismatches++
				t.Errorf("%s k=%d: canceled emission = %q, uncanceled = %q", c.id, k, got, baseline[i])
			}
			if ctx.left.Load() >= 0 {
				if os.Getenv("PIPELOCK_RECEIPT_DIFF_VERBOSE") != "" {
					t.Logf("%s: scan finished within %d checkpoints", c.id, k)
				}
				break // the scan finished before this checkpoint
			}
		}
	}
	for i, c := range cases {
		o := c.primary
		o.ActionID = NewActionID()
		got := diffErrClass(h.em.EmitDurable(o))
		checked++
		if got != baseline[i] {
			mismatches++
			t.Errorf("%s after cancellations = %q, fresh harness = %q", c.id, got, baseline[i])
		}
	}
	return checked, mismatches
}

func diffNextK(k int64, linear bool) int64 {
	if linear {
		return k + 1
	}
	return k*2 + 1
}

// diffCancelCases selects n split-value cases. The family prefix is the
// selector: a paired benign case is named "benign/pair", so excluding the
// exact family "benign" would let it take a slot.
func diffCancelCases(cfgName string, n int) []diffCase {
	return diffSelectCancelCases(diffCorpus(cfgName, n*4), n)
}

// diffSelectCancelCases takes the first n split-value cases of corpus.
func diffSelectCancelCases(corpus []diffCase, n int) []diffCase {
	var out []diffCase
	for _, c := range corpus {
		if !strings.HasPrefix(c.family, "split/") {
			continue
		}
		if len(out) == n {
			break
		}
		c.outcome = nil
		out = append(out, c)
	}
	return out
}

// diffCancelURLCases hide values where only URL-aware views see them: a card
// or credential inside a query value or userinfo, split across a source URL
// and the target or a second source.
func diffCancelURLCases() []diffCase {
	g := &diffGen{r: rand.New(rand.NewPCG(71, 0x5eed))} // #nosec G404 -- reproducible synthetic corpus.
	var out []diffCase
	for i := range 24 {
		card := g.luhn(g.pick([]string{"4539", "4111", "5425"}), 16)
		var value, enc string
		switch i % 6 {
		case 0:
			enc, value = "b64", base64.StdEncoding.EncodeToString([]byte(card))
		case 1:
			enc, value = "b64url", base64.RawURLEncoding.EncodeToString([]byte(card))
		case 2:
			enc, value = "hex", hex.EncodeToString([]byte(card))
		case 3:
			enc, value = "pct", fmt.Sprintf("%%%02X", card[0])+card[1:]
		case 4:
			enc, value = "dashed", card[:4]+"-"+card[4:8]+"-"+card[8:12]+"-"+card[12:]
		default:
			enc, value = "userinfo", "svc:"+"gh"+"p_"+g.alnum(36)+"@"
		}
		cut := 2 + g.r.IntN(len(value)-3)
		o := g.benignBase(g.r.IntN(4))
		first := "https://pay.vendor.example/c?n=" + value[:cut]
		if enc == "userinfo" {
			first = "https://" + value[:cut]
		}
		o.RecentTaintSources = append(o.RecentTaintSources, diffSrc(first, "forward_response", 20))
		if i%2 == 0 {
			o.Target = value[cut:]
			if enc == "userinfo" {
				o.Target = value[cut:] + "db.vendor.example/x"
			}
		} else {
			tail := value[cut:]
			if enc == "userinfo" {
				tail += "db.vendor.example"
			}
			o.RecentTaintSources = append(o.RecentTaintSources, diffSrc(tail, "forward_response", 21))
		}
		out = append(out, diffCase{id: fmt.Sprintf("cancel-url-%02d", i), family: "cancel-url/" + enc, primary: o})
	}
	return out
}

// diffOptsText joins every producer field a split piece can land in.
func diffOptsText(o *EmitOpts) string {
	parts := []string{o.Target, o.Agent, o.RequestID, o.SessionTaskLabel, o.ContractRuleID, o.Pattern, o.Severity}
	parts = append(parts, o.ContractPolicySources...)
	for _, src := range o.RecentTaintSources {
		parts = append(parts, src.URL, src.MatchReason)
	}
	return strings.Join(parts, "\n")
}

// TestDiffPlaceSplitKeepsEveryPiece checks that no split piece replaces
// another and that a reserved slot is never drawn: a case that loses a piece
// no longer carries the value it claims to hide.
func TestDiffPlaceSplitKeepsEveryPiece(t *testing.T) {
	t.Parallel()
	for seed := range uint64(1500) {
		for _, hexHosts := range []bool{false, true} {
			g := &diffGen{r: rand.New(rand.NewPCG(seed, 0x5eed)), cfg: diffCfgDefault} // #nosec G404 -- reproducible synthetic corpus.
			o := g.benignBase(g.r.IntN(11))
			const reservedAgent, reservedLabel = "reserved-agent", "reserved-label"
			o.Agent, o.SessionTaskLabel = reservedAgent, reservedLabel
			pieces := make([]string, 2+g.r.IntN(4))
			for i := range pieces {
				pieces[i] = fmt.Sprintf("<<piece%d>>", i)
			}
			g.placeSplit(&o, pieces, hexHosts, slotAgent, slotTaskLabel)
			text := diffOptsText(&o)
			for _, p := range pieces {
				if got := strings.Count(text, p); got != 1 {
					t.Fatalf("seed %d hexHosts=%t: piece %s appears %d times, want 1\n%s", seed, hexHosts, p, got, text)
				}
			}
			if o.Agent != reservedAgent || o.SessionTaskLabel != reservedLabel {
				t.Fatalf("seed %d hexHosts=%t: reserved slot overwritten: agent=%q label=%q", seed, hexHosts, o.Agent, o.SessionTaskLabel)
			}
		}
	}
}

// TestDiffCancelCasesAreSplitCases checks the selection: every chosen case is
// a split-value case, including when the corpus holds paired benign cases. It
// builds an explicit mixed corpus, so PIPELOCK_RECEIPT_DIFF_MIX does not
// change what it checks.
func TestDiffCancelCasesAreSplitCases(t *testing.T) {
	t.Parallel()
	for _, name := range []string{diffCfgDefault, diffCfgHealthcare, diffCfgCustomNoKeyword} {
		const n = 40
		corpus := diffCorpusMix(name, n*4, false)
		var paired int
		for _, c := range corpus {
			if c.family == "benign/pair" {
				paired++
			}
		}
		if paired == 0 {
			t.Fatalf("%s: corpus holds no paired benign case; the selection check would prove nothing", name)
		}
		got := diffSelectCancelCases(corpus, n)
		if len(got) != n {
			t.Fatalf("%s: selected %d cases, want %d", name, len(got), n)
		}
		for _, c := range got {
			if !strings.HasPrefix(c.family, "split/") {
				t.Fatalf("%s: selected %s with family %q, want a split case", name, c.id, c.family)
			}
			if c.outcome != nil {
				t.Fatalf("%s: selected %s keeps an outcome receipt", name, c.id)
			}
		}
	}
}

func TestReceiptDiffCancellationInvariant(t *testing.T) {
	if raceEnabled {
		t.Skip("the cancellation sweep runs in the plain test job; the race detector slows it past the shard deadline")
	}
	// Larger runs: PIPELOCK_RECEIPT_EXHAUSTIVE=1 or explicit
	// PIPELOCK_RECEIPT_DIFF_CANCEL_N and _MAXK.
	exhaustive := os.Getenv("PIPELOCK_RECEIPT_EXHAUSTIVE") != ""
	n, maxK := 1, int64(64)
	urlLinear := false
	urlCount := 6
	if exhaustive {
		n, maxK = 3, int64(4096)
		urlLinear = true
		urlCount = 24
	}
	if testing.Short() {
		n, maxK = 1, 32
		urlLinear = false
		urlCount = 6
	}
	if v := os.Getenv("PIPELOCK_RECEIPT_DIFF_CANCEL_MAXK"); v != "" {
		parsed, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		maxK = parsed
	}
	if v := os.Getenv("PIPELOCK_RECEIPT_DIFF_CANCEL_N"); v != "" {
		parsed, err := strconv.Atoi(v)
		if err != nil {
			t.Fatal(err)
		}
		n = parsed
	}
	diffSetEnv(t)
	for _, name := range []string{diffCfgDefault, diffCfgHealthcare, diffCfgCustomNoKeyword} {
		t.Run(name, func(t *testing.T) {
			checked, bad := diffCancelInvariant(t, name, diffCancelCases(name, n), maxK, false)
			if name == diffCfgDefault {
				urlCases := diffCancelURLCases()
				if len(urlCases) > urlCount {
					urlCases = urlCases[:urlCount]
				}
				urlChecked, urlBad := diffCancelInvariant(t, name, urlCases, maxK, urlLinear)
				checked, bad = checked+urlChecked, bad+urlBad
			}
			t.Logf("%s: %d canceled or repeated emissions checked, %d mismatches", name, checked, bad)
		})
	}
}
