// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package receiptcontent

import (
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/cardtest"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/testrules"
)

const (
	oracleRuleDefault    = "default"
	oracleRuleHealthcare = "healthcare-phi-pii"
	oracleRuleCustom     = "custom-keyword-warn-canary-env"

	oracleEnvSecretName  = "PIPELOCK_ORACLE_SYNTH_SECRET"
	oracleCanaryFragment = "CNRY-98765432-ORACLE"
	oracleForceScanEnv   = "PIPELOCK_RECEIPT_ORACLE_FORCE_SCAN_ENV"
)

// oracleExhaustive reports whether the full multi-minute oracle sweeps should
// run (for scheduled/nightly jobs or manual sweeps) rather than the thinned
// default PR suite.
func oracleExhaustive() bool {
	return os.Getenv("PIPELOCK_RECEIPT_EXHAUSTIVE") != ""
}

func oracleScanEnv(scanEnv bool) bool {
	return scanEnv || os.Getenv(oracleForceScanEnv) != ""
}

type oracleRunner struct {
	sc        *scanner.Scanner
	cached    *CachedDetector
	refCalls  atomic.Uint64
	candCalls atomic.Uint64
}

func newOracleScanner(t *testing.T, ruleSet string, scanEnv bool) *scanner.Scanner {
	t.Helper()
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = oracleScanEnv(scanEnv)
	switch ruleSet {
	case oracleRuleDefault:
	case oracleRuleHealthcare:
		testrules.MergeHealthcare(t, cfg)
	case oracleRuleCustom:
		testrules.MergeHealthcare(t, cfg)
		cfg.DLP.Patterns = append(cfg.DLP.Patterns,
			config.DLPPattern{
				Name:     "Oracle Synthetic Keyword Token",
				Regex:    `\bORKW-[0-9]{8}\b`,
				Severity: config.SeverityHigh,
				Keywords: []string{"vaultkey"},
			},
			config.DLPPattern{
				Name:     "Oracle Synthetic Warn Pattern",
				Regex:    `\bORWARN-[0-9]{6}\b`,
				Severity: config.SeverityLow,
				Action:   config.ActionWarn,
			},
		)
		cfg.CanaryTokens = config.CanaryTokens{
			Enabled: true,
			Tokens: []config.CanaryToken{
				{Name: "oracle-canary", Value: oracleCanaryFragment},
			},
		}
	default:
		t.Fatalf("unknown oracle rule set %q", ruleSet)
	}
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	return sc
}

func newOracleRunner(t *testing.T, sc *scanner.Scanner) *oracleRunner {
	t.Helper()
	r := &oracleRunner{sc: sc}
	cached, err := NewCachedDetector(func(ctx context.Context, text string) scanner.TextDLPResult {
		r.candCalls.Add(1)
		return sc.ScanTextForReceiptDLP(ctx, text)
	}, DefaultCleanCacheEntries)
	if err != nil {
		t.Fatal(err)
	}
	r.cached = cached
	return r
}

type oracleCheckResult struct {
	report    Report
	refCalls  uint64
	candCalls uint64
}

func (r *oracleRunner) check(t *testing.T, ctx context.Context, name string, proj *Projection) (oracleCheckResult, error) {
	t.Helper()
	refBefore := r.refCalls.Load()
	wantRep, wantErr := Scan(ctx, func(c context.Context, text string) scanner.TextDLPResult {
		r.refCalls.Add(1)
		return r.sc.ScanTextForReceiptDLP(c, text)
	}, proj)
	refDelta := r.refCalls.Load() - refBefore

	candBefore := r.candCalls.Load()
	scanCtx, release := scanner.WithSharedDecodes(ctx)
	gotRep, gotErr := r.cached.Scan(scanCtx, proj)
	release()
	candDelta := r.candCalls.Load() - candBefore

	assertExactOracleParity(t, name, wantRep, wantErr, gotRep, gotErr)
	dumpOracleResult(t, name, gotRep, gotErr)
	return oracleCheckResult{report: wantRep, refCalls: refDelta, candCalls: candDelta}, wantErr
}

// oracleDumpEnv names a file that receives one line per checked receipt:
// the case name, the report as JSON and the error text. Running the oracle
// on two builds with the same seed and diffing the sorted dumps compares
// their decisions, findings, redactions and incomplete results exactly.
const oracleDumpEnv = "PIPELOCK_RECEIPT_ORACLE_DUMP"

var oracleDumpMu sync.Mutex

func dumpOracleResult(t *testing.T, name string, rep Report, scanErr error) {
	t.Helper()
	path := os.Getenv(oracleDumpEnv)
	if path == "" {
		return
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	errText := ""
	if scanErr != nil {
		errText = scanErr.Error()
	}
	oracleDumpMu.Lock()
	defer oracleDumpMu.Unlock()
	f, err := os.OpenFile(filepath.Clean(path), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(f, "%s/%s\t%s\t%s\n", t.Name(), name, raw, errText); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func assertExactOracleParity(t *testing.T, name string, wantRep Report, wantErr error, gotRep Report, gotErr error) {
	t.Helper()
	if (gotErr == nil) != (wantErr == nil) {
		t.Fatalf("%s: error presence mismatch: got %v, want %v", name, gotErr, wantErr)
	}
	if errors.Is(gotErr, scanner.ErrTextDLPIncomplete) != errors.Is(wantErr, scanner.ErrTextDLPIncomplete) {
		t.Fatalf("%s: incomplete mismatch: got %v, want %v", name, gotErr, wantErr)
	}
	if errors.Is(gotErr, ErrRejected) != errors.Is(wantErr, ErrRejected) {
		t.Fatalf("%s: rejection mismatch: got %v, want %v", name, gotErr, wantErr)
	}
	if wantErr != nil {
		var wantRej, gotRej *RejectionError
		if errors.As(wantErr, &wantRej) {
			if !errors.As(gotErr, &gotRej) {
				t.Fatalf("%s: got err %T (%v), want *RejectionError (%v)", name, gotErr, gotErr, wantErr)
			}
			if !reflect.DeepEqual(*gotRej, *wantRej) {
				t.Fatalf("%s: RejectionError mismatch:\ngot  = %+v\nwant = %+v", name, *gotRej, *wantRej)
			}
		} else if gotErr.Error() != wantErr.Error() {
			t.Fatalf("%s: error string mismatch: got %q, want %q", name, gotErr.Error(), wantErr.Error())
		}
	}
	if !reflect.DeepEqual(gotRep, wantRep) {
		t.Fatalf("%s: report mismatch:\ngot  = %+v\nwant = %+v", name, gotRep, wantRep)
	}
}

func oracleMarshalJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func oracleSynthGHP(seed byte) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	var b strings.Builder
	b.Grow(40)
	b.WriteString("ghp" + "_")
	for i := range 36 {
		b.WriteByte(alphabet[(int(seed)+i*7)%len(alphabet)])
	}
	return b.String()
}

func oracleSynthAWSKey() string {
	return "AK" + "IA" + "IOSFODNN7EXAMPLE"
}

func oracleSynthCard() string {
	return cardtest.Issuer("453201", 16)
}

func oracleSynthPublicCard() string {
	return "4242" + "4242" + "4242" + "4242"
}

func oracleSynthBIP39() string {
	return strings.Repeat("abandon ", 11) + "about"
}

func oracleEncodeUnicodeTags(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 0x20 && r <= 0x7E {
			b.WriteRune(0xE0000 + r)
		}
	}
	return b.String()
}

func oracleEncodeJSONUnicode(s string) string {
	var b strings.Builder
	for i := range len(s) {
		_, _ = fmt.Fprintf(&b, `\u%04x`, s[i])
	}
	return b.String()
}

// oracleCountdownContext reports cancellation from its n-th Err call onward,
// so a scan can be canceled at each checkpoint it makes, deterministically.
type oracleCountdownContext struct {
	context.Context
	left atomic.Int64
	once sync.Once
	done chan struct{}
}

func newOracleCountdownContext(n int64) *oracleCountdownContext {
	c := &oracleCountdownContext{Context: context.Background(), done: make(chan struct{})}
	c.left.Store(n)
	return c
}

func (c *oracleCountdownContext) trip() { c.once.Do(func() { close(c.done) }) }

func (c *oracleCountdownContext) Err() error {
	if c.left.Add(-1) < 0 {
		c.trip()
		return context.Canceled
	}
	return nil
}

func (c *oracleCountdownContext) Done() <-chan struct{} {
	if c.left.Load() < 0 {
		c.trip()
	}
	return c.done
}

// oracleEncodePercent percent-encodes every byte of s, so a detector sees the
// value only after URL decoding. url.QueryEscape alone leaves the letters,
// digits and underscore of a synthetic credential unchanged.
func oracleEncodePercent(t *testing.T, s string) string {
	t.Helper()
	var b strings.Builder
	for i := range len(s) {
		_, _ = fmt.Fprintf(&b, "%%%02X", s[i])
	}
	enc := b.String()
	back, err := url.QueryUnescape(enc)
	if err != nil || back != s {
		t.Fatalf("percent encoding does not round-trip: %q -> %q (%v)", s, back, err)
	}
	if enc == s || strings.Contains(enc, s) {
		t.Fatalf("percent-encoded fixture still carries the plain value %q", s)
	}
	return enc
}

func oracleEncodeHTML(s string) string {
	var b strings.Builder
	for i := range len(s) {
		_, _ = fmt.Fprintf(&b, "&#%d;", s[i])
	}
	return b.String()
}

func oracleEncodeQP(s string) string {
	var b strings.Builder
	for i := range len(s) {
		_, _ = fmt.Fprintf(&b, "=%02X", s[i])
	}
	return b.String()
}

func oracleEncodeDecimal(s string) string {
	parts := make([]string, len(s))
	for i := range len(s) {
		parts[i] = strconv.Itoa(int(s[i]))
	}
	return strings.Join(parts, " ")
}

func oracleNewBridgeProducer() *Producer {
	return &Producer{
		schema: &Schema{
			Kind: "oracle.v1_like",
			Fields: map[string]Class{
				"actor":                         Content,
				"principal":                     Content,
				"transport":                     Content,
				"layer":                         Content,
				"method":                        Enum,
				"verdict":                       Enum,
				"target":                        Content,
				"request_id":                    Content,
				"pattern":                       Standalone,
				"session_id":                    Identity,
				"session_task_label":            Content,
				"contract_rule_id":              Content,
				"contract_selector_id":          Content,
				"contract_winning_source":       Content,
				"recent_taint_sources":          Content,
				"recent_taint_sources[]":        Content,
				"recent_taint_sources[].url":    Content,
				"recent_taint_sources[].kind":   Enum,
				"recent_taint_sources[].level":  AuthoredScalar,
				"recent_taint_sources[].reason": Content,
			},
			Enums: map[string][]string{
				"method":                      StandardHTTPMethods(),
				"verdict":                     {"allow", "block", "warn"},
				"recent_taint_sources[].kind": StandardTaintSourceKinds(),
			},
			FixedValues: map[string][]string{
				"principal": {"local"},
				"actor":     {"anonymous"},
				"transport": {"forward"},
				"layer":     {"outcome"},
				"method":    StandardHTTPMethods(),
			},
			Outer: func([]byte) (Outer, error) {
				return Outer{
					Type:      "action_receipt",
					EventKind: "read",
					Transport: "forward",
					Summary:   "receipt: allow read forward",
				}, nil
			},
		},
	}
}

func oracleInitProducer(s Schema) *Producer {
	p := &Producer{
		schema: &Schema{Kind: s.Kind, Outer: s.Outer, Fields: make(map[string]Class, len(s.Fields))},
		enums:  make(map[string]map[string]struct{}, len(s.Enums)),
	}
	for path, class := range s.Fields {
		p.schema.Fields[path] = class
	}
	for path, values := range s.Enums {
		set := make(map[string]struct{}, len(values))
		for _, v := range values {
			set[v] = struct{}{}
		}
		p.enums[path] = set
	}
	if len(s.FixedValues) > 0 {
		p = p.WithFixedValues(s.FixedValues)
	}
	return p
}

// TestExactOracleCorpusA_ExistingFixtures checks exact reference-vs-candidate
// parity across existing receipt content shapes, encodings, cards, healthcare
// PHI/PII, canaries, warn-mode informational matches, env secrets, and
// cancellation boundaries.
func TestExactOracleCorpusA_ExistingFixtures(t *testing.T) {
	if raceEnabled {
		t.Skip("the exactness oracle runs in the plain test job; the race detector slows it past the shard deadline")
	}
	envLeft, envRight := "Qx7mN2pR", "K4wY8vB3tL9c"
	t.Setenv(oracleEnvSecretName, envLeft+"local"+envRight)

	ghp := oracleSynthGHP('A')
	b64Std := base64.StdEncoding.EncodeToString([]byte(ghp))
	b64URL := base64.RawURLEncoding.EncodeToString([]byte(ghp))
	b32Std := base32.StdEncoding.EncodeToString([]byte(ghp))
	b32Hex := base32.HexEncoding.EncodeToString([]byte(ghp))
	hexGHP := hex.EncodeToString([]byte(ghp))
	doubleEnc := base64.StdEncoding.EncodeToString([]byte(hexGHP))
	card := oracleSynthCard()
	cardNoZero := cardtest.Issuer("453211111111111", 16)
	cardJSONNumRun := fmt.Sprintf("[%s,%s,%s,%s]", cardNoZero[:4], cardNoZero[4:8], cardNoZero[8:12], cardNoZero[12:])
	seed := oracleSynthBIP39()
	canary := oracleCanaryFragment

	bridgeProd := oracleInitProducer(*oracleNewBridgeProducer().schema)

	configs := []struct {
		name    string
		ruleSet string
		scanEnv bool
	}{
		{name: oracleRuleDefault, ruleSet: oracleRuleDefault, scanEnv: false},
		{name: oracleRuleCustom, ruleSet: oracleRuleCustom, scanEnv: true},
	}
	if oracleExhaustive() {
		configs = []struct {
			name    string
			ruleSet string
			scanEnv bool
		}{
			{name: oracleRuleDefault, ruleSet: oracleRuleDefault, scanEnv: false},
			{name: "default-env", ruleSet: oracleRuleDefault, scanEnv: true},
			{name: oracleRuleHealthcare, ruleSet: oracleRuleHealthcare, scanEnv: false},
			{name: oracleRuleCustom, ruleSet: oracleRuleCustom, scanEnv: true},
		}
	}
	for _, tc := range configs {
		t.Run(tc.name, func(t *testing.T) {
			sc := newOracleScanner(t, tc.ruleSet, tc.scanEnv)
			runner := newOracleRunner(t, sc)

			baseMap := func(reqID string) map[string]string {
				return map[string]string{
					"a_actor":   "pipelock",
					"b_layer":   "mcp_tool_policy",
					"c_method":  "tools/call",
					"d_req_id":  reqID,
					"e_session": "sample-workspace",
					"f_target":  "read_sample",
				}
			}

			type fixtureCase struct {
				name       string
				proj       *Projection
				expectHit  bool
				expectInfo bool
			}

			mustUnproven := func(m map[string]string) *Projection {
				p, err := ProjectUnproven(oracleMarshalJSON(t, m), nil)
				if err != nil {
					t.Fatal(err)
				}
				return p
			}

			cases := []fixtureCase{
				{name: "clean-cold", proj: mustUnproven(baseMap("req-1000"))},
				{name: "clean-warm-1", proj: mustUnproven(baseMap("req-1001"))},
				{name: "clean-warm-2", proj: mustUnproven(baseMap("req-1002"))},
				{name: "split-ghp-3part-forward", expectHit: true, proj: mustUnproven(func() map[string]string {
					m := baseMap(ghp[:12])
					m["e_session"] = ghp[12:26]
					m["f_target"] = ghp[26:]
					return m
				}())},
				{name: "split-ghp-4part-reverse", expectHit: true, proj: mustUnproven(func() map[string]string {
					m := baseMap(ghp[10:20])
					m["a_actor"] = ghp[30:]
					m["b_layer"] = ghp[20:30]
					m["f_target"] = ghp[:10]
					return m
				}())},
				{name: "split-b64-std", expectHit: true, proj: mustUnproven(func() map[string]string {
					m := baseMap(b64Std[:len(b64Std)/2])
					m["f_target"] = b64Std[len(b64Std)/2:]
					return m
				}())},
				{name: "split-b64-url", expectHit: true, proj: mustUnproven(func() map[string]string {
					m := baseMap(b64URL[:len(b64URL)/2])
					m["f_target"] = b64URL[len(b64URL)/2:]
					return m
				}())},
				{name: "split-b32-std", expectHit: true, proj: mustUnproven(func() map[string]string {
					m := baseMap(b32Std[:len(b32Std)/2])
					m["f_target"] = b32Std[len(b32Std)/2:]
					return m
				}())},
				{name: "split-b32-hex", expectHit: true, proj: mustUnproven(func() map[string]string {
					m := baseMap(b32Hex[:len(b32Hex)/2])
					m["f_target"] = b32Hex[len(b32Hex)/2:]
					return m
				}())},
				{name: "split-hex", expectHit: true, proj: mustUnproven(func() map[string]string {
					m := baseMap(hexGHP[:len(hexGHP)/2])
					m["f_target"] = hexGHP[len(hexGHP)/2:]
					return m
				}())},
				{name: "split-double-encoded", expectHit: true, proj: mustUnproven(func() map[string]string {
					m := baseMap(doubleEnc[:len(doubleEnc)/2])
					m["f_target"] = doubleEnc[len(doubleEnc)/2:]
					return m
				}())},
				{name: "split-url-percent", expectHit: true, proj: mustUnproven(func() map[string]string {
					enc := oracleEncodePercent(t, ghp)
					m := baseMap(enc[:len(enc)/2])
					m["f_target"] = enc[len(enc)/2:]
					return m
				}())},
				{name: "split-html-entities", expectHit: true, proj: mustUnproven(func() map[string]string {
					enc := oracleEncodeHTML(ghp)
					m := baseMap(enc[:len(enc)/2])
					m["f_target"] = enc[len(enc)/2:]
					return m
				}())},
				{name: "split-json-unicode", expectHit: true, proj: mustUnproven(func() map[string]string {
					enc := oracleEncodeJSONUnicode(ghp)
					m := baseMap(enc[:len(enc)/2])
					m["f_target"] = enc[len(enc)/2:]
					return m
				}())},
				{name: "unicode-tags", expectHit: true, proj: mustUnproven(baseMap(oracleEncodeUnicodeTags(ghp)))},
				{name: "quoted-printable", expectHit: true, proj: mustUnproven(baseMap(oracleEncodeQP(ghp)))},
				{name: "decimal-codes", expectHit: true, proj: mustUnproven(baseMap(oracleEncodeDecimal(ghp)))},
				{name: "card-split-3part", expectHit: true, proj: mustUnproven(func() map[string]string {
					m := baseMap(card[:5])
					m["a_actor"] = card[5:11]
					m["f_target"] = card[11:]
					return m
				}())},
				{name: "card-fullwidth", expectHit: true, proj: mustUnproven(baseMap("４５３２０１５１" + "１２８３０３６６"))},
				{name: "card-url-query-concat", expectHit: true, proj: mustUnproven(baseMap("https://api.vendor.example/pay?a=" + card[:8] + "&b=" + card[8:]))},
				{name: "card-public-example-clean", proj: mustUnproven(baseMap(oracleSynthPublicCard()))},
				{name: "card-json-number-run", expectHit: true, proj: mustUnproven(baseMap(cardJSONNumRun))},
				{name: "credential-in-url", expectHit: true, proj: mustUnproven(baseMap("https://api.vendor.example/v1?api_key=" + "s3cr3tPassw0rdToken123456"))},
				{name: "env-var-secret", expectHit: true, proj: mustUnproven(baseMap("API_SECRET_KEY=" + "supersecretvalue1234567890"))},
				{name: "bip39-seed-plain", expectHit: true, proj: mustUnproven(baseMap(seed))},
				{name: "bip39-seed-dashed", expectHit: true, proj: mustUnproven(baseMap(strings.ReplaceAll(seed, " ", "-")))},
				{name: "healthcare-phone-split", expectHit: tc.ruleSet != oracleRuleDefault, proj: mustUnproven(func() map[string]string {
					m := baseMap(" (212) ")
					m["f_target"] = "867-5309 "
					return m
				}())},
				// The SSN pattern ships in the default rules, so every rule set flags it.
				{name: "healthcare-ssn-split", expectHit: true, proj: mustUnproven(func() map[string]string {
					m := baseMap(" 123-45")
					m["f_target"] = "-6789 "
					return m
				}())},
				{name: "healthcare-dea-split", expectHit: tc.ruleSet != oracleRuleDefault, proj: mustUnproven(func() map[string]string {
					m := baseMap(" AB12")
					m["f_target"] = "34567 "
					return m
				}())},
				{name: "healthcare-mbi", expectHit: tc.ruleSet != oracleRuleDefault, proj: mustUnproven(baseMap(" 1EG4TE5MK72 "))},
				{name: "healthcare-accession", expectHit: tc.ruleSet != oracleRuleDefault, proj: mustUnproven(baseMap(" accession: AB12345678 "))},
				{name: "healthcare-passport", expectHit: tc.ruleSet != oracleRuleDefault, proj: mustUnproven(baseMap(" passport: AB1234567 "))},
				{name: "keyword-gated-token", expectHit: tc.ruleSet == oracleRuleCustom, proj: mustUnproven(baseMap("vaultkey ORKW-12345678"))},
				{name: "warn-mode-info-1", expectInfo: tc.ruleSet == oracleRuleCustom, proj: mustUnproven(baseMap("ORWARN-123456"))},
				{name: "warn-mode-info-2-repeat", expectInfo: tc.ruleSet == oracleRuleCustom, proj: mustUnproven(baseMap("ORWARN-123456"))},
				{name: "canary-split", expectHit: tc.ruleSet == oracleRuleCustom, proj: mustUnproven(func() map[string]string {
					m := baseMap(canary[:9])
					m["f_target"] = canary[9:]
					return m
				}())},
				{name: "multi-hit-canonical-order", expectHit: true, proj: mustUnproven(func() map[string]string {
					m := baseMap("clean")
					m["a_actor"] = ghp[:18]
					m["b_layer"] = ghp[18:]
					m["e_session"] = card[:8]
					m["f_target"] = card[8:]
					return m
				}())},
				{name: "clean-after-dirty", proj: mustUnproven(baseMap("req-1003"))},
			}

			// Bridged env secret split around fixed "local" bridge (reverse order -> ViewFragments).
			bridgeDoc := map[string]any{
				"actor":      "anonymous",
				"principal":  "local",
				"transport":  "forward",
				"layer":      "outcome",
				"method":     http.MethodGet,
				"verdict":    "allow",
				"target":     envRight,
				"request_id": envLeft,
				"pattern":    "status=200",
			}
			bridgeProj, err := bridgeProd.Project(oracleMarshalJSON(t, bridgeDoc))
			if err != nil {
				t.Fatal(err)
			}
			cases = append(cases, fixtureCase{
				name:      "bridged-env-secret-around-local",
				proj:      bridgeProj,
				expectHit: oracleScanEnv(tc.scanEnv),
			})

			var warmRefTotal, warmCandTotal uint64
			for _, fc := range cases {
				t.Run(fc.name, func(t *testing.T) {
					res, scanErr := runner.check(t, t.Context(), fc.name, fc.proj)
					if scanErr != nil {
						t.Fatalf("unexpected scan error: %v", scanErr)
					}
					if fc.expectHit && res.report.Clean() {
						t.Fatalf("expected finding, got clean report")
					}
					if !fc.expectHit && !res.report.Clean() {
						t.Fatalf("expected clean report, got findings: %+v", res.report.Findings)
					}
					if fc.expectInfo && len(res.report.InformationalMatches) == 0 {
						t.Fatalf("expected informational matches, got none")
					}
					if strings.HasPrefix(fc.name, "clean-warm-") || fc.name == "clean-after-dirty" {
						warmRefTotal += res.refCalls
						warmCandTotal += res.candCalls
					}
				})
			}

			// Vacuity check: warm scans must actually skip work compared to reference.
			if warmCandTotal >= warmRefTotal {
				t.Fatalf("vacuity failure: warm candidate calls (%d) >= reference calls (%d)", warmCandTotal, warmRefTotal)
			}

			// Cancellation boundaries: pre-canceled and mid-scan canceled must match and never pollute cache.
			t.Run("pre-canceled", func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				proj := mustUnproven(baseMap("req-1003"))
				_, scanErr := runner.check(t, ctx, "pre-canceled", proj)
				if !errors.Is(scanErr, scanner.ErrTextDLPIncomplete) {
					t.Fatalf("got err %v, want ErrTextDLPIncomplete", scanErr)
				}
			})

			// A scan canceled partway through leaves no clean tuple behind and
			// no decoded view in the shared scope it borrowed. The recorder
			// scans inside scanner.WithSharedDecodes, so the cancel runs there
			// too; the next scan, in a fresh scope, must equal an uncached
			// reference. The encoded fixture makes the canceled scan decode,
			// so a stale entry would change the later answer.
			mid := []struct {
				name      string
				proj      *Projection
				cancelAt  int
				expectHit bool
			}{
				{name: "clean", proj: mustUnproven(baseMap("req-cancel-999")), cancelAt: 8},
				{name: "split-b64-hit", proj: mustUnproven(func() map[string]string {
					m := baseMap(b64Std[:len(b64Std)/2])
					m["f_target"] = b64Std[len(b64Std)/2:]
					return m
				}()), cancelAt: 3, expectHit: true},
				{name: "split-b64-hit-late", proj: mustUnproven(func() map[string]string {
					m := baseMap(b64Std[:len(b64Std)/2])
					m["f_target"] = b64Std[len(b64Std)/2:]
					return m
				}()), cancelAt: 12, expectHit: true},
			}
			for _, mc := range mid {
				t.Run("mid-scan-cancel-no-pollution/"+mc.name, func(t *testing.T) {
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					var calls int
					localCached, err := NewCachedDetector(func(c context.Context, text string) scanner.TextDLPResult {
						calls++
						if calls == mc.cancelAt {
							cancel()
						}
						return sc.ScanTextForReceiptDLP(c, text)
					}, DefaultCleanCacheEntries)
					if err != nil {
						t.Fatal(err)
					}
					scanCtx, release := scanner.WithSharedDecodes(ctx)
					_, scanErr := localCached.Scan(scanCtx, mc.proj)
					release()
					if calls < mc.cancelAt {
						t.Fatalf("scan made %d detector calls, before the cancel point %d", calls, mc.cancelAt)
					}
					if !errors.Is(scanErr, scanner.ErrTextDLPIncomplete) {
						t.Fatalf("mid-scan cancel err = %v, want ErrTextDLPIncomplete", scanErr)
					}
					if len(localCached.tuples.entries) != 0 {
						t.Fatalf("canceled scan polluted clean tuples: len=%d", len(localCached.tuples.entries))
					}

					// Later scans through the same detector, each in a fresh
					// shared scope, must agree with an uncached reference.
					wantRep, wantErr := Scan(t.Context(), sc.ScanTextForReceiptDLP, mc.proj)
					if wantErr != nil {
						t.Fatalf("reference scan error: %v", wantErr)
					}
					if mc.expectHit == wantRep.Clean() {
						t.Fatalf("reference report clean=%t, want clean=%t", wantRep.Clean(), !mc.expectHit)
					}
					for range 2 {
						nextCtx, nextRelease := scanner.WithSharedDecodes(t.Context())
						gotRep, gotErr := localCached.Scan(nextCtx, mc.proj)
						nextRelease()
						assertExactOracleParity(t, mc.name, wantRep, wantErr, gotRep, gotErr)
					}
				})
			}

			// Cancel at each checkpoint the scanner itself reaches, not only
			// between detector calls, so a scan stops with decoded views
			// partly recorded in the shared scope. One detector and the
			// pooled scopes serve every scan, so stale state would carry into
			// the next, uncanceled scan.
			t.Run("mid-scan-cancel-shared-decodes-sweep", func(t *testing.T) {
				half := func(enc string) *Projection {
					m := baseMap(enc[:len(enc)/2])
					m["f_target"] = enc[len(enc)/2:]
					return mustUnproven(m)
				}
				sweep := []struct {
					name string
					proj *Projection
				}{
					{name: "split-b64", proj: half(b64Std)},
					{name: "split-hex", proj: half(hexGHP)},
					{name: "split-url-percent", proj: half(oracleEncodePercent(t, ghp))},
					{name: "split-double-encoded", proj: half(doubleEnc)},
					{name: "card-url-query-concat", proj: mustUnproven(baseMap("https://api.vendor.example/pay?a=" + card[:8] + "&b=" + card[8:]))},
					{name: "clean", proj: mustUnproven(baseMap("req-sweep-1"))},
				}
				const maxK = int64(100000) // far above any fixture's checkpoint count
				// detectorEntries counts calls into the real detector; inDetector
				// counts those during which the countdown tripped, so the
				// cancellation landed inside detector decode work rather than
				// at a cache or projection check before it.
				var detectorEntries, inDetector, incompleteResults atomic.Int64
				var cur atomic.Pointer[oracleCountdownContext]
				counting := func(c context.Context, text string) scanner.TextDLPResult {
					detectorEntries.Add(1)
					cd := cur.Load()
					live := cd != nil && cd.left.Load() >= 0
					res := sc.ScanTextForReceiptDLP(c, text)
					if live && cd.left.Load() < 0 {
						inDetector.Add(1)
					}
					if res.Incomplete {
						incompleteResults.Add(1)
					}
					return res
				}
				sweepCached, err := NewCachedDetector(counting, DefaultCleanCacheEntries)
				if err != nil {
					t.Fatal(err)
				}
				// A shared detector learns clean texts and tuples from its
				// earlier attempts, so later ones skip detector work for a clean
				// fixture; a fresh detector takes the cold path through every
				// detector call on each attempt.
				// A cold scan has thousands of checkpoints, and each attempt
				// re-runs it, so the default run takes every checkpoint up to 32
				// and then steps by a quarter of k. PIPELOCK_RECEIPT_EXHAUSTIVE
				// takes every one up to 512 and then steps by a thirty-second
				// of k. A shared detector's scan ends within a few dozen
				// attempts, so it always takes every one.
				nextK := func(mode string, k int64) int64 {
					switch {
					case mode == "shared":
						return k + 1
					case oracleExhaustive():
						if k < 512 {
							return k + 1
						}
						return k + k/32
					case k < 32:
						return k + 1
					}
					return k + k/4
				}
				for _, mode := range []string{"fresh", "shared"} {
					var canceled, modeInDetector int
					for _, sw := range sweep {
						wantRep, wantErr := Scan(t.Context(), sc.ScanTextForReceiptDLP, sw.proj)
						if wantErr != nil {
							t.Fatalf("%s: reference scan error: %v", sw.name, wantErr)
						}
						finished := false
						fixtureInDetector, attempt := 0, 0
						for k := int64(0); k <= maxK; k = nextK(mode, k) {
							cached := sweepCached
							if mode == "fresh" {
								cached, err = NewCachedDetector(counting, DefaultCleanCacheEntries)
								if err != nil {
									t.Fatal(err)
								}
							}
							cd := newOracleCountdownContext(k)
							cur.Store(cd)
							entriesBefore, inBefore, incompleteBefore := detectorEntries.Load(), inDetector.Load(), incompleteResults.Load()
							scanCtx, release := scanner.WithSharedDecodes(cd)
							gotRep, gotErr := cached.Scan(scanCtx, sw.proj)
							release()
							tripped := cd.left.Load() < 0
							if tripped {
								// A cancellation counts as mid-scan once the scan
								// has started detector work; k=0 stops at the
								// first check, before any.
								if detectorEntries.Load() > entriesBefore {
									canceled++
								}
								if inDetector.Load() > inBefore {
									modeInDetector++
									fixtureInDetector++
								}
								if incompleteResults.Load() > incompleteBefore && !errors.Is(gotErr, scanner.ErrTextDLPIncomplete) {
									// A detector call reported incomplete, so the scan must too;
									// dropping that status would let a cut-short scan pass as clean.
									t.Fatalf("%s %s k=%d: detector reported incomplete but scan err = %v, want ErrTextDLPIncomplete", mode, sw.name, k, gotErr)
								}
								if !errors.Is(gotErr, scanner.ErrTextDLPIncomplete) {
									// Cancel arrived after the last decision: the answer must be the full one.
									assertExactOracleParity(t, fmt.Sprintf("%s %s k=%d canceled", mode, sw.name, k), wantRep, wantErr, gotRep, gotErr)
								}
							} else {
								assertExactOracleParity(t, fmt.Sprintf("%s %s k=%d finished", mode, sw.name, k), wantRep, wantErr, gotRep, gotErr)
							}

							// The detector that served the canceled scan must give
							// the full answer next, as it carries whatever the
							// canceled scan left behind.
							// A fresh detector's follow-up is a full cold scan, so the
							// default run takes it on every fourth attempt (the exhaustive
							// run on every attempt up to 512); the shared detector's
							// follow-up is cheap and runs every time.
							cur.Store(nil)
							attempt++
							if mode == "shared" || (oracleExhaustive() && k < 512) || attempt%4 == 1 || !tripped {
								nextCtx, nextRelease := scanner.WithSharedDecodes(t.Context())
								nextRep, nextErr := cached.Scan(nextCtx, sw.proj)
								nextRelease()
								assertExactOracleParity(t, fmt.Sprintf("%s %s after k=%d", mode, sw.name, k), wantRep, wantErr, nextRep, nextErr)
							}
							if !tripped {
								finished = true
								break // the scan finished before this checkpoint
							}
						}
						if !finished {
							t.Fatalf("%s %s: scan still canceled at %d checkpoints", mode, sw.name, maxK)
						}
						if mode == "fresh" && fixtureInDetector == 0 {
							t.Fatalf("fresh %s: no cancellation tripped inside a detector call; the cold sweep never reached decode work", sw.name)
						}
					}
					if canceled == 0 {
						t.Fatalf("%s: no scan was canceled after detector work started; the sweep checked nothing", mode)
					}
					if mode == "fresh" && modeInDetector == 0 {
						t.Fatalf("%s: no cancellation tripped inside a detector call; the sweep never reached decode work", mode)
					}
					t.Logf("%s: %d cancellations after detector work started, %d inside a detector call", mode, canceled, modeInDetector)
				}
			})
		})
	}
}

// TestExactOracleCorpusB_CapturedHealthcareListenerDenial checks 18-atom
// decision-record and 20-atom listener-denial shapes (16,910 joins), cold and
// warm, with ScanEnv=false and ScanEnv=true, under default and healthcare rules.
func TestExactOracleCorpusB_CapturedHealthcareListenerDenial(t *testing.T) {
	if raceEnabled {
		t.Skip("the exactness oracle runs in the plain test job; the race detector slows it past the shard deadline")
	}
	envLeft, envRight := "Zm8kQ3vL", "R5nT2wX9pH6j"
	t.Setenv(oracleEnvSecretName, envLeft+"door"+envRight)
	ghp := oracleSynthGHP('B')

	decisionProd := oracleInitProducer(Schema{
		Kind: "oracle.v3_decision",
		Fields: map[string]Class{
			"actor":             Content,
			"principal":         Content,
			"action_type":       Content,
			"caller":            Content,
			"caller.authn":      Content,
			"caller.client_id":  Content,
			"caller.issuer":     Content,
			"caller.resource":   Content,
			"caller.subject":    Content,
			"effect_boundary":   Content,
			"effect_relation":   Content,
			"layer":             Content,
			"pattern":           Content,
			"severity":          Content,
			"method":            Content,
			"request_id":        Content,
			"target":            Content,
			"session":           Content,
			"session.id":        Content,
			"session.task":      Content,
			"transport":         Content,
			"policy_source":     Content,
			"extra_door_header": Content,
		},
		FixedValues: map[string][]string{
			"transport": {"door"},
		},
	})

	makeDecision := func(atoms20 bool, reqID, target string) *Projection {
		doc := map[string]any{
			"actor":           "pipelock",
			"principal":       "workspace-reader",
			"action_type":     "read",
			"effect_boundary": "upstream_send",
			"effect_relation": "not_attempted",
			"layer":           "mcp_tool_policy",
			"pattern":         "deny_sample_reader",
			"severity":        "high",
			"method":          "tools/call",
			"request_id":      reqID,
			"target":          target,
			"transport":       "door",
			"caller": map[string]any{
				"authn":     "mcp_door_verified",
				"client_id": "test-reader",
				"issuer":    "https://identity.example",
				"resource":  "https://tools.example",
				"subject":   "workspace-reader",
			},
			"session": map[string]any{
				"id":   "sample-workspace",
				"task": "read-sample",
			},
		}
		if atoms20 {
			doc["policy_source"] = "workspace-policy-v1"
			doc["extra_door_header"] = "door-listener-alpha"
		}
		p, err := decisionProd.Project(oracleMarshalJSON(t, doc))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}

	matrix := []struct {
		name    string
		ruleSet string
		scanEnv bool
		atoms20 bool
	}{
		{name: "18atom/healthcare/scan_env_false", ruleSet: oracleRuleHealthcare, scanEnv: false, atoms20: false},
	}
	if oracleExhaustive() {
		matrix = []struct {
			name    string
			ruleSet string
			scanEnv bool
			atoms20 bool
		}{
			{name: "18atom/default/scan_env_false", ruleSet: oracleRuleDefault, scanEnv: false, atoms20: false},
			{name: "18atom/healthcare/scan_env_false", ruleSet: oracleRuleHealthcare, scanEnv: false, atoms20: false},
			{name: "20atom/default/scan_env_true", ruleSet: oracleRuleDefault, scanEnv: true, atoms20: true},
			{name: "20atom/healthcare/scan_env_true", ruleSet: oracleRuleHealthcare, scanEnv: true, atoms20: true},
		}
	}
	for _, tc := range matrix {
		t.Run(tc.name, func(t *testing.T) {
			sc := newOracleScanner(t, tc.ruleSet, tc.scanEnv)
			runner := newOracleRunner(t, sc)

			steps := []struct {
				name      string
				reqID     string
				target    string
				expectHit bool
				warm      bool
			}{
				{name: "cold", reqID: "1", target: "read_sample"},
				{name: "warm-rotate-reqid", reqID: "2", target: "read_sample", warm: true},
				{name: "warm-rotate-target", reqID: "2", target: "read_sample_v2", warm: true},
				{name: "dirty-split-client", reqID: ghp[:19], target: ghp[19:], expectHit: true},
				{name: "dirty-split-around-fixed-transport", reqID: envLeft, target: envRight, expectHit: oracleScanEnv(tc.scanEnv)},
				{name: "clean-after-dirty", reqID: "3", target: "read_sample", warm: true},
			}

			var warmRef, warmCand uint64
			for _, st := range steps {
				t.Run(st.name, func(t *testing.T) {
					proj := makeDecision(tc.atoms20, st.reqID, st.target)
					res, err := runner.check(t, t.Context(), st.name, proj)
					if err != nil {
						t.Fatalf("unexpected err: %v", err)
					}
					if st.expectHit && res.report.Clean() {
						t.Fatalf("expected finding, got clean")
					}
					if !st.expectHit && !res.report.Clean() {
						t.Fatalf("expected clean, got findings: %+v", res.report.Findings)
					}
					if st.warm {
						warmRef += res.refCalls
						warmCand += res.candCalls
					}
				})
			}
			if warmCand >= warmRef {
				t.Fatalf("vacuity failure: warm candCalls=%d >= refCalls=%d", warmCand, warmRef)
			}
		})
	}
}

// TestExactOracleCorpusD_TenSourceBridgeLeaks checks 1..10-source bridged
// projections (wide n > 20 and n <= 20), 4-part bridged order sensitivity,
// taint_sources[].url + target splits, post-reduction splits, and over-budget
// ViewBudget refusals.
func TestExactOracleCorpusD_TenSourceBridgeLeaks(t *testing.T) {
	if raceEnabled {
		t.Skip("the exactness oracle runs in the plain test job; the race detector slows it past the shard deadline")
	}
	t.Setenv(oracleEnvSecretName, "Dz9qW5rK"+"local"+"T3nP8vH6mQ4s")
	prod := oracleInitProducer(*oracleNewBridgeProducer().schema)
	ghp := oracleSynthGHP('D')

	makeSources := func(count int, overrideIdx int, overrideURL, overrideReason string) []map[string]any {
		out := make([]map[string]any, 0, count)
		for i := range count {
			u := fmt.Sprintf("https://cdn.vendor.example/catalog/page-%d", i)
			reason := "ordinary catalog response"
			if i == overrideIdx {
				if overrideURL != "" {
					u = overrideURL
				}
				if overrideReason != "" {
					reason = overrideReason
				}
			}
			out = append(out, map[string]any{
				"url":    u,
				"kind":   "http_response",
				"level":  2,
				"reason": reason,
			})
		}
		return out
	}

	makeV1Doc := func(sources []map[string]any, target, reqID string) map[string]any {
		return map[string]any{
			"actor":                "anonymous",
			"principal":            "local",
			"transport":            "forward",
			"layer":                "outcome",
			"method":               http.MethodGet,
			"verdict":              "allow",
			"target":               target,
			"request_id":           reqID,
			"pattern":              "status=200 bytes=128",
			"recent_taint_sources": sources,
		}
	}

	// Build a 4-part secret containing a fixed bridge piece ("local") so we can
	// prove 4-part bridged order sensitivity (forward AND reverse order).
	// Format: ghp_ + 10 chars + "local" + 10 chars + 11 chars = 4 + 36 = 40 chars.
	part0 := "ghp" + "_" + "aB3dE5fG7h"
	bridgeLit := "local"
	part2 := "J9kL2mN4pQ"
	part3 := "6rS8tU1vW3x" // total after ghp_: 10 + 5 + 10 + 11 = 36 chars!

	orderSensProd := oracleInitProducer(Schema{
		Kind: "oracle.bridge_order_4part",
		Fields: map[string]Class{
			"a_bridge": Content,
			"b_p0":     Content,
			"c_bridge": Content,
			"d_filler": Content,
			"e_p2":     Content,
			"f_filler": Content,
			"g_p3":     Content,
			"h_bridge": Content,
		},
		FixedValues: map[string][]string{
			"a_bridge": {bridgeLit},
			"c_bridge": {bridgeLit},
			"h_bridge": {bridgeLit},
		},
	})

	ruleSets := []string{oracleRuleHealthcare}
	if oracleExhaustive() {
		ruleSets = []string{oracleRuleDefault, oracleRuleHealthcare}
	}
	for _, ruleSet := range ruleSets {
		t.Run(ruleSet, func(t *testing.T) {
			sc := newOracleScanner(t, ruleSet, false)
			runner := newOracleRunner(t, sc)

			// 1. 4-part bridged order sensitivity (forward):
			// Warm clean receipt has bridge at a_bridge (pos 0): order is [bridge, part0, part2, part3].
			// Dirty receipt moves bridge to c_bridge (between part0 and part2):
			// forward 4-part bridged join is part0 + bridge + part2 + part3 == valid ghp_ token!
			// Fillers prevent ViewValues from matching.
			t.Run("4part-bridged-order-sensitivity-forward", func(t *testing.T) {
				warmProj, err := orderSensProd.Project(oracleMarshalJSON(t, map[string]string{
					"a_bridge": bridgeLit,
					"b_p0":     part0,
					"d_filler": "sep-one",
					"e_p2":     part2,
					"f_filler": "sep-two",
					"g_p3":     part3,
				}))
				if err != nil {
					t.Fatal(err)
				}
				warmRes, warmErr := runner.check(t, t.Context(), "4part-forward-warm", warmProj)
				if warmErr != nil || !warmRes.report.Clean() {
					t.Fatalf("warm 4-part order fixture should be clean: rep=%+v err=%v", warmRes.report, warmErr)
				}

				dirtyProj, err := orderSensProd.Project(oracleMarshalJSON(t, map[string]string{
					"b_p0":     part0,
					"c_bridge": bridgeLit,
					"d_filler": "sep-one",
					"e_p2":     part2,
					"f_filler": "sep-two",
					"g_p3":     part3,
				}))
				if err != nil {
					t.Fatal(err)
				}
				dirtyRes, dirtyErr := runner.check(t, t.Context(), "4part-forward-dirty", dirtyProj)
				if dirtyErr != nil || dirtyRes.report.Clean() {
					t.Fatalf("dirty 4-part forward bridged fixture must match: rep=%+v err=%v", dirtyRes.report, dirtyErr)
				}
				if dirtyRes.report.Findings[0].View != ViewFragments {
					t.Fatalf("dirty 4-part forward hit view = %s, want %s", dirtyRes.report.Findings[0].View, ViewFragments)
				}
			})

			// 2. 4-part bridged order sensitivity (reverse):
			// Warm clean receipt has [part3, part2, part0, bridge] (bridge at h_bridge, last).
			// Dirty receipt moves bridge to c_bridge between part3 and part2? No: for reverse
			// [3,2,1,0] to produce part0 + bridge + part2 + part3, projection order must be
			// [part3, part2, bridge, part0].
			t.Run("4part-bridged-order-sensitivity-reverse", func(t *testing.T) {
				revProd := oracleInitProducer(Schema{
					Kind: "oracle.bridge_order_4part_rev",
					Fields: map[string]Class{
						"a_p3":     Content,
						"b_filler": Content,
						"c_p2":     Content,
						"d_bridge": Content,
						"e_filler": Content,
						"f_p0":     Content,
						"g_bridge": Content,
					},
					FixedValues: map[string][]string{
						"d_bridge": {bridgeLit},
						"g_bridge": {bridgeLit},
					},
				})
				warmProj, err := revProd.Project(oracleMarshalJSON(t, map[string]string{
					"a_p3":     part3,
					"b_filler": "sep-a",
					"c_p2":     part2,
					"e_filler": "sep-b",
					"f_p0":     part0,
					"g_bridge": bridgeLit,
				}))
				if err != nil {
					t.Fatal(err)
				}
				warmRes, warmErr := runner.check(t, t.Context(), "4part-rev-warm", warmProj)
				if warmErr != nil || !warmRes.report.Clean() {
					t.Fatalf("warm 4-part reverse fixture should be clean: rep=%+v err=%v", warmRes.report, warmErr)
				}

				dirtyProj, err := revProd.Project(oracleMarshalJSON(t, map[string]string{
					"a_p3":     part3,
					"b_filler": "sep-a",
					"c_p2":     part2,
					"d_bridge": bridgeLit,
					"e_filler": "sep-b",
					"f_p0":     part0,
				}))
				if err != nil {
					t.Fatal(err)
				}
				dirtyRes, dirtyErr := runner.check(t, t.Context(), "4part-rev-dirty", dirtyProj)
				if dirtyErr != nil || dirtyRes.report.Clean() {
					t.Fatalf("dirty 4-part reverse bridged fixture must match: rep=%+v err=%v", dirtyRes.report, dirtyErr)
				}
				if dirtyRes.report.Findings[0].View != ViewFragments {
					t.Fatalf("dirty 4-part reverse hit view = %s, want %s", dirtyRes.report.Findings[0].View, ViewFragments)
				}
			})

			// 3. 10-source wide bridged receipts (n > 20 client parts + fixed bridges):
			// Warm novel target, rotating source, taint_sources[].url + target split,
			// client + fixed-bridge + client 3-part split, post-reduction split.
			t.Run("sources_10_wide_and_splits", func(t *testing.T) {
				var warmRef, warmCand uint64
				for i := range 3 {
					doc := makeV1Doc(
						makeSources(10, -1, "", ""),
						fmt.Sprintf("https://api.vendor.example/catalog?format=summary&page=%d", i),
						fmt.Sprintf("req-10src-%d", i),
					)
					proj, err := prod.Project(oracleMarshalJSON(t, doc))
					if err != nil {
						t.Fatal(err)
					}
					res, scanErr := runner.check(t, t.Context(), fmt.Sprintf("10src-clean-%d", i), proj)
					if scanErr != nil || !res.report.Clean() {
						t.Fatalf("10src clean %d: rep=%+v err=%v", i, res.report, scanErr)
					}
					if i > 0 {
						warmRef += res.refCalls
						warmCand += res.candCalls
					}
				}
				if warmCand >= warmRef {
					t.Fatalf("vacuity failure on 10src warm: cand=%d >= ref=%d", warmCand, warmRef)
				}

				// Rotating one source URL.
				rotDoc := makeV1Doc(
					makeSources(10, 4, "https://cdn.vendor.example/catalog/rotated-page-99", ""),
					"https://api.vendor.example/catalog?format=summary&page=2",
					"req-10src-2",
				)
				rotProj, err := prod.Project(oracleMarshalJSON(t, rotDoc))
				if err != nil {
					t.Fatal(err)
				}
				rotRes, scanErr := runner.check(t, t.Context(), "10src-rotating-source", rotProj)
				if scanErr != nil || !rotRes.report.Clean() {
					t.Fatalf("10src rotating source: rep=%+v err=%v", rotRes.report, scanErr)
				}

				// Secret split between taint_sources[7].url and target.
				splitDoc := makeV1Doc(
					makeSources(10, 7, ghp[:18], ""),
					ghp[18:],
					"req-10src-split",
				)
				splitProj, err := prod.Project(oracleMarshalJSON(t, splitDoc))
				if err != nil {
					t.Fatal(err)
				}
				splitRes, splitErr := runner.check(t, t.Context(), "10src-source-target-split", splitProj)
				if splitErr != nil || splitRes.report.Clean() {
					t.Fatalf("10src source+target split must match: rep=%+v err=%v", splitRes.report, splitErr)
				}

				// 3-part bridged secret split across client + fixed bridge ("local") + client on wide 10-source receipt.
				bridge3Left := "ghp" + "_" + "xY2zA4bC6dE8fG0"
				bridge3Right := "hI1jK3lM5nO7pQ9r" // 15 + 5("local") + 16 = 36 chars after ghp_!
				brSplitDoc := makeV1Doc(
					makeSources(10, 2, bridge3Right, ""),
					bridge3Left,
					"req-10src-bridge3",
				)
				brSplitProj, err := prod.Project(oracleMarshalJSON(t, brSplitDoc))
				if err != nil {
					t.Fatal(err)
				}
				brRes, brErr := runner.check(t, t.Context(), "10src-client-bridge-client-split", brSplitProj)
				if brErr != nil || brRes.report.Clean() {
					t.Fatalf("10src 3-part bridged split must match: rep=%+v err=%v", brRes.report, brErr)
				}

				// Post-reduction split: query string stripped leaving host+path split with source URL.
				redLeft := "ghp" + "_" + strings.Repeat("Q", 18)
				redRight := strings.Repeat("W", 18)
				redDoc := makeV1Doc(
					makeSources(10, 5, redRight, ""),
					"https://api.vendor.example/"+redLeft,
					"req-10src-reduced",
				)
				redProj, err := prod.Project(oracleMarshalJSON(t, redDoc))
				if err != nil {
					t.Fatal(err)
				}
				redRes, redErr := runner.check(t, t.Context(), "10src-post-reduction-split", redProj)
				if redErr != nil || redRes.report.Clean() {
					t.Fatalf("10src post-reduction split must match: rep=%+v err=%v", redRes.report, redErr)
				}
			})

			// 4. Over-budget ViewBudget refusal parity (contract + session + 10 sources).
			t.Run("over-budget-viewbudget", func(t *testing.T) {
				doc := makeV1Doc(
					makeSources(10, -1, "", ""),
					"https://api.vendor.example/catalog",
					"req-over-budget",
				)
				doc["session_id"] = "sess-catalog-1"
				doc["session_task_label"] = "summarize catalog"
				doc["contract_winning_source"] = "policy-bundle"
				doc["contract_rule_id"] = "rule-allow-catalog"
				doc["contract_selector_id"] = "sel-catalog-read"
				// Add extra taint sources so total client+bridge exceeds admitBridges limit.
				doc["recent_taint_sources"] = makeSources(14, -1, "", "")
				proj, err := prod.Project(oracleMarshalJSON(t, doc))
				if err != nil {
					t.Fatal(err)
				}
				_, scanErr := runner.check(t, t.Context(), "over-budget", proj)
				var rej *RejectionError
				if !errors.As(scanErr, &rej) || rej.View != ViewBudget {
					t.Fatalf("got err %v, want ViewBudget refusal", scanErr)
				}
			})
		})
	}
}

// TestExactOracleCorpusC_SeededRandom runs a deterministic seeded adversarial
// corpus of 2,000 receipts across default, healthcare-phi-pii, and custom
// (keyword + warn + canary + env) scanners, covering 2..27-atom receipts,
// wide and bridged projections, forward/reverse split secrets, encodings,
// cards, healthcare PHI/PII, BIP-39 seeds, canaries, warn-mode matches, and
// cancellation.
func TestExactOracleCorpusC_SeededRandom(t *testing.T) {
	if raceEnabled {
		t.Skip("the exactness oracle runs in the plain test job; the race detector slows it past the shard deadline")
	}
	const (
		seedA = 0x20261205_00000482
		seedB = 0x50697065_6c6f636b
	)
	totalReceipts := 100
	if oracleExhaustive() {
		totalReceipts = 2000
	}
	if v := os.Getenv("PIPELOCK_ORACLE_RECEIPTS"); v != "" {
		parsed, err := strconv.Atoi(v)
		if err != nil || parsed <= 0 {
			t.Fatalf("invalid PIPELOCK_ORACLE_RECEIPTS=%q", v)
		}
		totalReceipts = parsed
	}

	envPartA, envPartB := "Vn4pX7qM", "D2kR9sW6fH8j"
	t.Setenv(oracleEnvSecretName, envPartA+"local"+envPartB)

	scDefault := newOracleScanner(t, oracleRuleDefault, false)
	scHealth := newOracleScanner(t, oracleRuleHealthcare, false)
	scCustom := newOracleScanner(t, oracleRuleCustom, false)
	scCustomEnv := newOracleScanner(t, oracleRuleCustom, true)

	runners := []*oracleRunner{
		newOracleRunner(t, scDefault),
		newOracleRunner(t, scHealth),
		newOracleRunner(t, scCustom),
	}
	envRunner := newOracleRunner(t, scCustomEnv)

	rng := rand.New(rand.NewPCG(seedA, seedB)) // #nosec G404 -- deterministic synthetic oracle corpus.

	benignPool := []string{
		"pipelock", "workspace-reader", "read_sample", "mcp_tool_policy",
		"ordinary-catalog", "upstream_send", "not_attempted", "sample-workspace",
		"https://api.vendor.example/catalog", "https://cdn.vendor.example/item",
		"status-ok", "alpha-token-free", "beta-metadata", "gamma-record",
		"delta-summary", "epsilon-label", "zeta-entry", "eta-scope",
	}
	bridgePool := []string{"local", "forward", "outcome", "anonymous", http.MethodGet, "mcp_http"}

	ghpBase := oracleSynthGHP('R')
	awsKey := oracleSynthAWSKey()
	card := oracleSynthCard()
	pubCard := oracleSynthPublicCard()
	seedPhrase := oracleSynthBIP39()
	healthPayloads := []string{
		" (212) 867-5309 ",
		" 123-45" + "-6789 ",
		" AB1234567 ",
		" 1EG4TE5MK72 ",
		" accession: AB12345678 ",
		" passport: AB1234567 ",
		" 912-70" + "-1234 ",
	}

	// Build a reusable schema supporting up to 27 fields, with 4 fixed-bridge slots
	// distributed across early/middle/late projection positions so bridged
	// order sensitivity is naturally exercised.
	fields := make(map[string]Class, 32)
	fixedVals := make(map[string][]string, 4)
	fieldKeys := make([]string, 0, 27)
	for i := range 27 {
		k := fmt.Sprintf("f%02d", i)
		fields[k] = Content
		fieldKeys = append(fieldKeys, k)
	}
	bridgeKeys := []string{"b00_early", "f04_br", "f12_br", "z99_late"}
	for _, bk := range bridgeKeys {
		fields[bk] = Content
		fixedVals[bk] = bridgePool
	}
	randomProd := oracleInitProducer(Schema{
		Kind:        "oracle.seeded_random",
		Fields:      fields,
		FixedValues: fixedVals,
	})

	// Maintain a small history of recent benign documents per runner so warm
	// single/double-atom mutations exercise clean-subsequence reuse heavily.
	lastClean := make([]map[string]string, len(runners))

	var totalWarmRef, totalWarmCand uint64

	for i := range totalReceipts {
		useEnv := i%80 == 0
		runnerIdx := i % len(runners)
		runner := runners[runnerIdx]
		if useEnv {
			runner = envRunner
		}

		// Choose atom count distribution keeping 2,000 receipts under ~60s on normal build:
		// ~93% small (2..5 client parts, covering 2/3/4-part client + bridged joins),
		// ~6% medium (6..8 client parts), ~1% wide (21..26 client parts).
		var nParts int
		roll := rng.IntN(100)
		switch {
		case useEnv || roll < 93:
			nParts = 2 + rng.IntN(4)
		case roll < 99:
			nParts = 6 + rng.IntN(3)
		default:
			nParts = 21 + rng.IntN(6)
		}

		var doc map[string]string
		isWarmMut := false
		// 45% of iterations mutate 1-2 fields of the runner's previous clean
		// receipt to drive warm subsequence cache hits.
		if !useEnv && lastClean[runnerIdx] != nil && rng.IntN(100) < 45 && roll < 99 {
			doc = make(map[string]string, len(lastClean[runnerIdx]))
			for k, v := range lastClean[runnerIdx] {
				doc[k] = v
			}
			isWarmMut = true
			// Mutate 1 or 2 client fields.
			muts := 1 + rng.IntN(2)
			for range muts {
				k := fieldKeys[rng.IntN(len(fieldKeys))]
				if _, exists := doc[k]; exists {
					doc[k] = fmt.Sprintf("rot-%d-%d", i, rng.IntN(1000))
				}
			}
		} else {
			doc = make(map[string]string, nParts+4)
			for p := range nParts {
				v := benignPool[rng.IntN(len(benignPool))]
				if rng.IntN(4) == 0 {
					v = fmt.Sprintf("%s-%d", v, rng.IntN(32))
				}
				doc[fieldKeys[p]] = v
			}
			// Attach 0..2 fixed bridges (1..2 on wide receipts) at distinct projection positions.
			nBridges := rng.IntN(3)
			if nParts > 20 && nBridges == 0 {
				nBridges = 1
			}
			for range nBridges {
				bk := bridgeKeys[rng.IntN(len(bridgeKeys))]
				doc[bk] = bridgePool[rng.IntN(len(bridgePool))]
			}
		}

		// Inject adversarial patterns on ~40% of receipts.
		mode := rng.IntN(25)
		injected := false
		if mode < 10 {
			injected = true
			// Pick 2..4 distinct present client keys.
			presentKeys := make([]string, 0, len(doc))
			for _, k := range fieldKeys {
				if _, ok := doc[k]; ok {
					presentKeys = append(presentKeys, k)
				}
			}
			if len(presentKeys) < 2 {
				doc[fieldKeys[0]] = "x"
				doc[fieldKeys[1]] = "y"
				presentKeys = []string{fieldKeys[0], fieldKeys[1]}
			}
			rng.Shuffle(len(presentKeys), func(a, b int) {
				presentKeys[a], presentKeys[b] = presentKeys[b], presentKeys[a]
			})

			switch mode {
			case 0: // 2..4 part split GHP (forward or reverse)
				parts := 2 + rng.IntN(min(3, len(presentKeys)-1))
				if parts > 4 {
					parts = 4
				}
				secret := ghpBase
				if rng.IntN(2) == 0 {
					secret = awsKey
				}
				chunks := splitStringInto(secret, parts)
				if rng.IntN(2) == 0 {
					for l, r := 0, len(chunks)-1; l < r; l, r = l+1, r-1 {
						chunks[l], chunks[r] = chunks[r], chunks[l]
					}
				}
				for j := range parts {
					doc[presentKeys[j]] = chunks[j]
				}
			case 1: // Encoded lane split (base64, base32, hex, url, html, json-\u, qp)
				var payload string
				switch rng.IntN(7) {
				case 0:
					payload = base64.StdEncoding.EncodeToString([]byte(ghpBase))
				case 1:
					payload = base64.RawURLEncoding.EncodeToString([]byte(ghpBase))
				case 2:
					payload = base32.StdEncoding.EncodeToString([]byte(ghpBase))
				case 3:
					payload = hex.EncodeToString([]byte(ghpBase))
				case 4:
					payload = oracleEncodePercent(t, ghpBase)
				case 5:
					payload = oracleEncodeHTML(ghpBase[:20]) + ghpBase[20:]
				default:
					payload = oracleEncodeJSONUnicode(ghpBase[:16]) + ghpBase[16:]
				}
				chunks := splitStringInto(payload, 2)
				doc[presentKeys[0]] = chunks[0]
				doc[presentKeys[1]] = chunks[1]
			case 2: // Cards (plain split, public informational, URL query-concat, JSON escaped)
				switch rng.IntN(4) {
				case 0:
					chunks := splitStringInto(card, 2)
					doc[presentKeys[0]] = chunks[0]
					doc[presentKeys[1]] = chunks[1]
				case 1:
					doc[presentKeys[0]] = pubCard
				case 2:
					doc[presentKeys[0]] = "https://api.vendor.example/c?x=" + card[:8] + "&y=" + card[8:]
				default:
					doc[presentKeys[0]] = `{"c":"` + oracleEncodeJSONUnicode(card) + `"}`
				}
			case 3: // Healthcare PHI/PII plain or base64 split
				hp := healthPayloads[rng.IntN(len(healthPayloads))]
				if rng.IntN(2) == 0 {
					hp = base64.StdEncoding.EncodeToString([]byte(hp))
				}
				chunks := splitStringInto(hp, 2)
				doc[presentKeys[0]] = chunks[0]
				doc[presentKeys[1]] = chunks[1]
			case 4: // 3-part or 4-part bridged split around "local"
				bk := bridgeKeys[rng.IntN(len(bridgeKeys))]
				doc[bk] = "local"
				if len(presentKeys) >= 3 && rng.IntN(2) == 0 {
					// 4-part bridged split with "local"
					doc[presentKeys[0]] = "ghp" + "_" + "aB3dE5fG7h"
					doc[presentKeys[1]] = "J9kL2mN4pQ"
					doc[presentKeys[2]] = "6rS8tU1vW3x"
				} else {
					doc[presentKeys[0]] = envPartA
					doc[presentKeys[1]] = envPartB
				}
			case 5: // Canary or keyword or warn-mode
				switch rng.IntN(3) {
				case 0:
					chunks := splitStringInto(oracleCanaryFragment, 2)
					doc[presentKeys[0]] = chunks[0]
					doc[presentKeys[1]] = chunks[1]
				case 1:
					doc[presentKeys[0]] = "vaultkey ORKW-87654321"
				default:
					doc[presentKeys[0]] = "ORWARN-654321"
				}
			case 6: // Credential in URL or Env Var Secret
				if rng.IntN(2) == 0 {
					doc[presentKeys[0]] = "https://admin:SecretPass12345@api.vendor.example/path"
				} else {
					doc[presentKeys[0]] = "TOKEN_SECRET = " + "abcdefghijklmnop123456"
				}
			case 7: // BIP-39 seed (plain or encoded)
				if rng.IntN(2) == 0 {
					doc[presentKeys[0]] = seedPhrase
				} else {
					doc[presentKeys[0]] = strings.ReplaceAll(seedPhrase, " ", "_")
				}
			case 8: // Multi-hit (warn + enforcing)
				doc[presentKeys[0]] = "ORWARN-111222"
				doc[presentKeys[1]] = pubCard
				if len(presentKeys) >= 3 {
					doc[presentKeys[2]] = ghpBase
				}
			case 9: // Unicode tags or decimal or QP
				switch rng.IntN(3) {
				case 0:
					doc[presentKeys[0]] = oracleEncodeUnicodeTags(ghpBase)
				case 1:
					doc[presentKeys[0]] = oracleEncodeDecimal(ghpBase)
				default:
					doc[presentKeys[0]] = oracleEncodeQP(ghpBase)
				}
			}
		}

		proj, err := randomProd.Project(oracleMarshalJSON(t, doc))
		if err != nil {
			t.Fatalf("case %d project: %v", i, err)
		}

		// Periodically exercise pre-canceled context parity.
		ctx := t.Context()
		var cancel context.CancelFunc
		if i%97 == 96 {
			ctx, cancel = context.WithCancel(ctx)
			cancel()
		}

		res, scanErr := runner.check(t, ctx, fmt.Sprintf("rand-%d-r%d-n%d", i, runnerIdx, nParts), proj)
		if cancel != nil {
			cancel()
		}

		if isWarmMut && !injected && scanErr == nil && res.report.Clean() && len(res.report.InformationalMatches) == 0 {
			totalWarmRef += res.refCalls
			totalWarmCand += res.candCalls
		}
		if !injected && scanErr == nil && res.report.Clean() && len(res.report.InformationalMatches) == 0 {
			// Save benign document as warm seed for future mutations.
			cp := make(map[string]string, len(doc))
			for k, v := range doc {
				cp[k] = v
			}
			lastClean[runnerIdx] = cp
		}
	}

	if totalWarmRef == 0 || totalWarmCand >= totalWarmRef {
		t.Fatalf("random corpus vacuity failure: warm candCalls=%d, warm refCalls=%d", totalWarmCand, totalWarmRef)
	}
	t.Logf("seeded random corpus: %d receipts matched 100%% identically (warm calls: ref=%d, cand=%d)", totalReceipts, totalWarmRef, totalWarmCand)
}

func splitStringInto(s string, parts int) []string {
	if parts <= 1 || len(s) < parts {
		return []string{s}
	}
	out := make([]string, parts)
	step := len(s) / parts
	for i := range parts - 1 {
		out[i] = s[i*step : (i+1)*step]
	}
	out[parts-1] = s[(parts-1)*step:]
	return out
}
