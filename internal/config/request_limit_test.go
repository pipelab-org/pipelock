// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package config_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func requestLimitYAML(value string) string {
	return "fetch_proxy:\n  monitoring:\n    max_url_length: 8000\n" + value
}

func loadRequestLimit(t *testing.T, body string) (*config.Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pipelock.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return config.Load(path)
}

func TestRequestLimitLoad(t *testing.T) {
	for _, tc := range []struct {
		name, line string
		want       config.RequestLimit
		refused    bool
	}{
		{name: "omitted", want: 60},
		{name: "null", line: "    max_requests_per_minute: null\n", want: 60},
		{name: "blank", line: "    max_requests_per_minute:\n", want: 60},
		{name: "zero", line: "    max_requests_per_minute: 0\n", want: 60},
		{name: "number", line: "    max_requests_per_minute: 120\n", want: 120},
		{name: "unlimited", line: "    max_requests_per_minute: unlimited\n", want: config.NoRequestLimit},
		{name: "quoted unlimited", line: "    max_requests_per_minute: \"unlimited\"\n", want: config.NoRequestLimit},
		{name: "minus one", line: "    max_requests_per_minute: -1\n", refused: true},
		{name: "negative", line: "    max_requests_per_minute: -5\n", refused: true},
		{name: "other word", line: "    max_requests_per_minute: none\n", refused: true},
		{name: "list", line: "    max_requests_per_minute: [60]\n", refused: true},
		{name: "uppercase unlimited", line: "    max_requests_per_minute: Unlimited\n", refused: true},
		{name: "whitespace unlimited", line: "    max_requests_per_minute: \" unlimited \"\n", refused: true},
		{name: "int-tagged unlimited", line: "    max_requests_per_minute: !!int unlimited\n", refused: true},
		{name: "bool-tagged unlimited", line: "    max_requests_per_minute: !!bool unlimited\n", refused: true},
		{name: "float", line: "    max_requests_per_minute: 60.5\n", want: 60},
		{name: "float whole", line: "    max_requests_per_minute: 60.0\n", want: 60},
		{name: "exponent", line: "    max_requests_per_minute: 1e2\n", want: 100},
		{name: "negative fraction", line: "    max_requests_per_minute: -0.5\n", refused: true},
		{name: "overflow", line: "    max_requests_per_minute: 99999999999999999999999\n", refused: true},
		{name: "tilde null", line: "    max_requests_per_minute: ~\n", want: 60},
		{name: "str-tagged unlimited", line: "    max_requests_per_minute: !!str unlimited\n", want: config.NoRequestLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := loadRequestLimit(t, requestLimitYAML(tc.line))
			if tc.refused {
				if err == nil || !strings.Contains(err.Error(), "max_requests_per_minute must be a whole number") {
					t.Fatalf("error = %v, want the setting to be refused by name", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.FetchProxy.Monitoring.MaxReqPerMinute; got != tc.want {
				t.Fatalf("limit = %d, want %d", got, tc.want)
			}
		})
	}
}

// The shipped numbers are a product decision. Changing one here means changing
// it for new installs, so this test must be edited on purpose.
func TestShippedRequestLimits(t *testing.T) {
	want := map[string]config.RequestLimit{
		"strict": 30, "hostile-model": 15,
		"audit": config.NoRequestLimit, "balanced": config.NoRequestLimit,
		"claude-code": config.NoRequestLimit, "cursor": config.NoRequestLimit, "generic-agent": config.NoRequestLimit,
	}
	if got := config.Defaults().FetchProxy.Monitoring.MaxReqPerMinute; got != 60 {
		t.Errorf("limit when the setting is left out = %v, want 60", got)
	}
	for name, limit := range want {
		cfg, err := config.Load(filepath.Join("..", "..", "configs", name+".yaml"))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := cfg.FetchProxy.Monitoring.MaxReqPerMinute; got != limit {
			t.Errorf("%s limit = %v, want %v", name, got, limit)
		}
	}
}

// Turning strict mode on over a new balanced config must not leave it without a
// limit. It is refused, and the message gives a number to use.
func TestStrictModeOverNewPresetNeedsANumber(t *testing.T) {
	cfg, err := config.Load(filepath.Join("..", "..", "configs", "balanced.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Mode = config.ModeStrict
	if _, err := cfg.ValidateWithWarnings(); err == nil || !strings.Contains(err.Error(), "max_requests_per_minute to a number, such as the strict preset's 30") {
		t.Fatalf("strict mode without a limit: %v", err)
	}
	cfg.FetchProxy.Monitoring.MaxReqPerMinute = 30
	if err := cfg.ValidateRequestLimit(); err != nil {
		t.Errorf("strict mode with 30: %v", err)
	}
}

// yaml.v3 converts this positive float at the int64 boundary to a negative
// integer. Before RequestLimit, ApplyDefaults replaced that value with 60.
func TestRequestLimitPreservesPositiveFloatBoundaryDefault(t *testing.T) {
	if strconv.IntSize != 64 {
		t.Skip("the previous integer decoder refused this value on 32-bit systems")
	}
	cfg, err := loadRequestLimit(t, requestLimitYAML("    max_requests_per_minute: 9.223372036854775807e18\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.FetchProxy.Monitoring.MaxReqPerMinute; got != config.DefaultRequestLimit {
		t.Fatalf("limit = %v, want the previous default %v", got, config.DefaultRequestLimit)
	}
}

func TestRequestLimitStrictNeedsANumber(t *testing.T) {
	const strict = "mode: strict\napi_allowlist: [\"api.vendor.example\"]\n"
	if _, err := loadRequestLimit(t, strict+requestLimitYAML("    max_requests_per_minute: unlimited\n")); err == nil || !strings.Contains(err.Error(), "strict mode needs a request limit") {
		t.Fatalf("strict with unlimited: %v", err)
	}
	cfg, err := loadRequestLimit(t, strict+requestLimitYAML(""))
	if err != nil || cfg.FetchProxy.Monitoring.MaxReqPerMinute != config.DefaultRequestLimit {
		t.Fatalf("strict without the setting: limit=%v err=%v", cfg, err)
	}
	// A mode chosen after the file is read, as --mode does.
	cfg, err = loadRequestLimit(t, "api_allowlist: [\"api.vendor.example\"]\n"+requestLimitYAML("    max_requests_per_minute: unlimited\n"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Mode = config.ModeStrict
	cfg.ApplyDefaults()
	if _, err := cfg.ValidateWithWarnings(); err == nil || !strings.Contains(err.Error(), "strict mode needs a request limit") {
		t.Fatalf("mode switched to strict: %v", err)
	}
}

func TestRequestLimitSurvivesYAMLCopy(t *testing.T) {
	for _, want := range []config.RequestLimit{config.NoRequestLimit, 60, 120} {
		cfg := config.Defaults()
		cfg.FetchProxy.Monitoring.MaxReqPerMinute = want
		data, err := yaml.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		var copied config.Config
		if err := yaml.Unmarshal(data, &copied); err != nil {
			t.Fatal(err)
		}
		if got := copied.FetchProxy.Monitoring.MaxReqPerMinute; got != want {
			t.Fatalf("copied limit = %v, want %v", got, want)
		}
	}
}

func TestRequestLimitPolicyHash(t *testing.T) {
	hash := func(line string) string {
		cfg, err := loadRequestLimit(t, requestLimitYAML(line))
		if err != nil {
			t.Fatal(err)
		}
		return cfg.CanonicalPolicyHash()
	}
	base := hash("")
	if hash("    max_requests_per_minute: 0\n") != base || hash("    max_requests_per_minute: 60\n") != base {
		t.Fatal("spellings of the default limit must share one policy hash")
	}
	if hash("    max_requests_per_minute: unlimited\n") == base {
		t.Fatal("unlimited must change the policy hash")
	}
}

func TestRateLimitReloadWarnings(t *testing.T) {
	const requests, data = "fetch_proxy.monitoring.max_requests_per_minute", "fetch_proxy.monitoring.max_data_per_minute"
	profile := func(r, d int) config.AgentProfile {
		return config.AgentProfile{RateLimit: &config.AgentRateLimit{MaxRequestsPerMinute: r, MaxDataPerMinute: d}}
	}
	for _, tc := range []struct {
		name      string
		old, next func(*config.Config)
		want      []string
	}{
		{name: "unchanged"},
		{name: "lowered", next: func(c *config.Config) { c.FetchProxy.Monitoring.MaxReqPerMinute = 30 }},
		{name: "raised", next: func(c *config.Config) { c.FetchProxy.Monitoring.MaxReqPerMinute = 61 }, want: []string{requests}},
		{name: "removed", next: func(c *config.Config) { c.FetchProxy.Monitoring.MaxReqPerMinute = config.NoRequestLimit }, want: []string{requests}},
		{name: "restored", old: func(c *config.Config) { c.FetchProxy.Monitoring.MaxReqPerMinute = config.NoRequestLimit }},
		{name: "data removed", old: func(c *config.Config) { c.FetchProxy.Monitoring.MaxDataPerMinute = 512 }, want: []string{data}},
		{name: "data raised", old: func(c *config.Config) { c.FetchProxy.Monitoring.MaxDataPerMinute = 512 }, next: func(c *config.Config) { c.FetchProxy.Monitoring.MaxDataPerMinute = 513 }, want: []string{data}},
		{
			name: "profile removed", want: []string{"agents.worker.rate_limit.max_requests_per_minute"},
			old: func(c *config.Config) { c.Agents = map[string]config.AgentProfile{"worker": profile(10, 0)} },
		},
		{
			name: "profile removed by the license gate",
			old:  func(c *config.Config) { c.Agents = map[string]config.AgentProfile{"worker": profile(10, 512)} },
			next: func(c *config.Config) { c.LicenseDisabledAgents = map[string][]string{"worker": nil} },
		},
		{
			name: "profile kept after a license problem", want: []string{"agents.worker.rate_limit.max_requests_per_minute"},
			old: func(c *config.Config) { c.Agents = map[string]config.AgentProfile{"worker": profile(10, 0)} },
			next: func(c *config.Config) {
				c.Agents = map[string]config.AgentProfile{"worker": profile(20, 0)}
				c.LicenseDisabledAgents = map[string][]string{"worker": nil}
			},
		},
		{
			name: "profile sets only data", want: []string{"agents.worker.rate_limit.max_requests_per_minute"},
			next: func(c *config.Config) { c.Agents = map[string]config.AgentProfile{"worker": profile(0, 512)} },
		},
		{
			name: "fallback profile raised", want: []string{"agents._default.rate_limit.max_requests_per_minute"},
			old:  func(c *config.Config) { c.Agents = map[string]config.AgentProfile{"_default": profile(10, 0)} },
			next: func(c *config.Config) { c.Agents = map[string]config.AgentProfile{"_default": profile(20, 0)} },
		},
		{
			name: "inheriting profile is not repeated", want: []string{requests},
			old: func(c *config.Config) { c.Agents = map[string]config.AgentProfile{"worker": {}} },
			next: func(c *config.Config) {
				c.Agents = map[string]config.AgentProfile{"worker": {}}
				c.FetchProxy.Monitoring.MaxReqPerMinute = 90
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			saved := config.MergeAgentProfileFunc
			t.Cleanup(func() { config.MergeAgentProfileFunc = saved })
			config.MergeAgentProfileFunc = func(base *config.Config, _ *config.AgentProfile) (*config.Config, error) { return base, nil }
			old, next := config.Defaults(), config.Defaults()
			if tc.old != nil {
				tc.old(old)
			}
			if tc.next != nil {
				tc.next(next)
			}
			var got []string
			for _, w := range config.ValidateReload(old, next) {
				if strings.Contains(w.Field, "per_minute") {
					if w.Disposition != config.ReloadWarningDispositionAdvisory {
						t.Errorf("%s: disposition %v, want advisory", w.Field, w.Disposition)
					}
					got = append(got, w.Field)
				}
			}
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("warnings = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRequestLimitYAMLAliasesAndMergeKeys(t *testing.T) {
	// Anchor + alias for unlimited and a number, and merge key carrying monitoring.
	doc := `
fetch_proxy:
  monitoring:
    max_url_length: 8000
    max_requests_per_minute: &u unlimited
`
	cfg, err := loadRequestLimit(t, doc)
	if err != nil || cfg.FetchProxy.Monitoring.MaxReqPerMinute != config.NoRequestLimit {
		t.Fatalf("anchored unlimited: cfg=%v err=%v", cfg, err)
	}
	aliasDoc := `
fetch_proxy:
  monitoring:
    max_url_length: 8000
    blocklist:
      - &u "unlimited"
    max_requests_per_minute: *u
`
	cfg, err = loadRequestLimit(t, aliasDoc)
	if err != nil || cfg.FetchProxy.Monitoring.MaxReqPerMinute != config.NoRequestLimit {
		t.Fatalf("aliased unlimited: cfg=%v err=%v", cfg, err)
	}
	mergeDoc := `
fetch_proxy:
  monitoring:
    <<:
      max_requests_per_minute: unlimited
    max_url_length: 8000
`
	cfg, err = loadRequestLimit(t, mergeDoc)
	if err != nil || cfg.FetchProxy.Monitoring.MaxReqPerMinute != config.NoRequestLimit {
		t.Fatalf("merged unlimited: cfg=%v err=%v", cfg, err)
	}
}

func TestRequestLimitJSONRoundTripAndValidation(t *testing.T) {
	for _, tc := range []struct {
		name string
		val  config.RequestLimit
		want string
	}{
		{name: "unlimited", val: config.NoRequestLimit, want: `"unlimited"`},
		{name: "number", val: 60, want: `60`},
		{name: "zero", val: 0, want: `0`},
	} {
		t.Run("marshal/"+tc.name, func(t *testing.T) {
			raw, err := json.Marshal(tc.val)
			if err != nil {
				t.Fatal(err)
			}
			if string(raw) != tc.want {
				t.Fatalf("json.Marshal(%v) = %s, want %s", tc.val, raw, tc.want)
			}
			var decoded config.RequestLimit
			if err := json.Unmarshal(raw, &decoded); err != nil {
				t.Fatalf("json.Unmarshal(%s): %v", raw, err)
			}
			if decoded != tc.val {
				t.Fatalf("round-trip = %v, want %v", decoded, tc.val)
			}
		})
	}
	for _, bad := range []string{`-1`, `-5`, `60.5`, `"none"`, `true`, `[60]`, `99999999999999999999999`} {
		t.Run("reject/"+bad, func(t *testing.T) {
			var decoded config.RequestLimit
			if err := json.Unmarshal([]byte(bad), &decoded); err == nil {
				t.Fatalf("json.Unmarshal(%s) unexpectedly succeeded with %v", bad, decoded)
			}
		})
	}
	var nullDecoded config.RequestLimit = 60
	if err := json.Unmarshal([]byte(`null`), &nullDecoded); err != nil || nullDecoded != 0 {
		t.Fatalf("json.Unmarshal(null) = %v, err=%v, want 0", nullDecoded, err)
	}
}

func TestStrictProfileInheritingUnlimitedRefusedWithoutLicense(t *testing.T) {
	doc := `
mode: balanced
fetch_proxy:
  monitoring:
    max_requests_per_minute: unlimited
agents:
  worker:
    mode: strict
    api_allowlist: ["api.vendor.example"]
`
	if _, err := loadRequestLimit(t, doc); err == nil || !strings.Contains(err.Error(), "strict mode needs a request limit") {
		t.Fatalf("Load(strict profile inheriting unlimited without license) = %v, want refusal", err)
	}
}
