// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/configs"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/testrand"
)

type cleanProofConfigCase struct {
	name          string
	build         func(t *testing.T) *config.Config
	planted       []string
	expectDecline bool // proof plan is ineligible or pattern matches every text
}

func writeTestSecretsFile(t *testing.T, secrets []string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "secrets.txt")
	content := "# test secrets\n" + strings.Join(secrets, "\n") + "\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write secrets file: %v", err)
	}
	return path
}

func defaultCleanProofConfig() *config.Config {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	return cfg
}

func withCustomPattern(p config.DLPPattern) func(t *testing.T) *config.Config {
	return func(t *testing.T) *config.Config {
		t.Helper()
		cfg := defaultCleanProofConfig()
		cfg.DLP.Patterns = append(append([]config.DLPPattern(nil), cfg.DLP.Patterns...), p)
		return cfg
	}
}

// manyCustomPatterns have no literal to look for and differ in their characters, as
// the identifiers of a rule bundle do. Each needs a run class of its own.
func manyCustomPatterns() []config.DLPPattern {
	var patterns []config.DLPPattern
	for i, regex := range []string{
		`\b[A-Z]{2}[0-9]{7}\b`,
		`\b[0-9]{4}-[A-Z]{5}\b`,
		`\b[a-z]{2}[0-9]{3}-[0-9]{2}-[0-9]{4}\b`,
		`\b[QX][0-9]{5}[YZ]\b`,
		`\b(?:[0-9][A-Z][0-9]{2}){3}\b`,
	} {
		patterns = append(patterns, config.DLPPattern{Name: fmt.Sprintf("Record Number %d", i+1), Regex: regex, Severity: config.SeverityHigh})
	}
	return patterns
}

// manyCustomValues has one value for each of manyCustomPatterns.
func manyCustomValues() []string {
	return []string{"XQ" + "4821907", "7316" + "-" + "KDWPA", "vm" + "302" + "-" + "88" + "-" + "4417", "Q" + "59031" + "Z", "8K" + "31" + "7F" + "26" + "9B" + "44"}
}

func loadPresetConfig(name string) func(t *testing.T) *config.Config {
	return func(t *testing.T) *config.Config {
		t.Helper()
		raw, ok := configs.Preset(name)
		if !ok {
			t.Fatalf("preset %q not found", name)
		}
		cfg, err := config.LoadBytes(raw)
		if err != nil {
			t.Fatalf("load preset %q: %v", name, err)
		}
		cfg.Internal = nil
		cfg.DLP.ScanEnv = false
		return cfg
	}
}

func cleanProofConfigCases() []cleanProofConfigCase {
	boolPtr := func(v bool) *bool { return &v }
	intPtr := func(v int) *int { return &v }

	awsSample := "AKIA" + "QZ7RNP4XWM2KTJ8L"
	ghSample := "ghp_" + strings.Repeat("aB3dE6gH9", 4)
	cardSample := "4532" + "0151" + "1283" + "0366"
	ssnSample := "219-" + "09-" + "9999"
	seed12Valid := strings.Repeat("abandon ", 11) + "about"
	seed12Invalid := strings.TrimSpace(strings.Repeat("abandon ", 12))
	seed15Valid := strings.Repeat("abandon ", 14) + "address"
	seed15Invalid := strings.TrimSpace(strings.Repeat("abandon ", 15))
	seed24Valid := strings.Repeat("abandon ", 23) + "art"

	longLiteralPrefix := "LONGSECRET_PREFIX_0123456789_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789_"

	manySecrets := make([]string, 0, 24)
	for i := range 24 {
		switch i % 6 {
		case 0:
			manySecrets = append(manySecrets, fmt.Sprintf("k9Q%dx%dZ", i, i+3))
		case 1:
			manySecrets = append(manySecrets, fmt.Sprintf("deadbeef012345%02x89abcdef", i))
		case 2:
			manySecrets = append(manySecrets, base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("b64-secret-value-%02d", i))))
		case 3:
			manySecrets = append(manySecrets, fmt.Sprintf("p@ss:%02d/w0rd?v=1&x=2!", i))
		case 4:
			manySecrets = append(manySecrets, fmt.Sprintf("LONG_KNOWN_SECRET_ENTRY_%02d_", i)+strings.Repeat("Ab9z", 12))
		default:
			manySecrets = append(manySecrets, fmt.Sprintf("Zm9vYmFyX3NlY3JldF8%02d_val", i))
		}
	}

	cases := []cleanProofConfigCase{
		// Built-in presets from configs/*.yaml
		{name: "preset_strict", build: loadPresetConfig("strict"), planted: []string{awsSample, ghSample, cardSample}},
		{name: "preset_balanced", build: loadPresetConfig("balanced"), planted: []string{awsSample, ghSample, cardSample}},
		{name: "preset_audit", build: loadPresetConfig("audit"), planted: []string{awsSample, ghSample, cardSample}},
		{name: "preset_claude_code", build: loadPresetConfig("claude-code"), planted: []string{awsSample, ghSample, cardSample}},
		{name: "preset_cursor", build: loadPresetConfig("cursor"), planted: []string{awsSample, ghSample, cardSample}},
		{name: "preset_generic_agent", build: loadPresetConfig("generic-agent"), planted: []string{awsSample, ghSample, cardSample}},
		{name: "preset_hostile_model", build: loadPresetConfig("hostile-model"), planted: []string{awsSample, ghSample, cardSample}},

		// Custom patterns added to defaults
		{
			name: "custom_short_2",
			build: withCustomPattern(config.DLPPattern{
				Name: "Short Two Char", Regex: `q[89]`, Severity: config.SeverityHigh,
			}),
			planted: []string{"q8", "q9", "Q8"},
		},
		{
			name: "custom_short_3",
			build: withCustomPattern(config.DLPPattern{
				Name: "Short Three Char", Regex: `qx9`, Severity: config.SeverityHigh,
			}),
			planted: []string{"qx9", "QX9"},
		},
		{
			name: "custom_short_5",
			build: withCustomPattern(config.DLPPattern{
				Name: "Short Five Char", Regex: `z7k[0-9]{2}`, Severity: config.SeverityHigh,
			}),
			planted: []string{"z7k42", "Z7K99"},
		},
		{
			name: "custom_literal",
			build: withCustomPattern(config.DLPPattern{
				Name: "Plain Literal", Regex: `acme_internal_secret_literal_value`, Severity: config.SeverityCritical,
			}),
			planted: []string{"acme_internal_" + "secret_literal_value"},
		},
		{
			name: "custom_case_sensitive",
			build: withCustomPattern(config.DLPPattern{
				Name: "Case Sensitive Token", Regex: `(?-i:CaseOnlyTok_[A-Z]{4}[a-z]{4})`, Severity: config.SeverityHigh,
			}),
			planted: []string{"CaseOnlyTok_" + "ABCDwxyz", "caseonlytok_" + "abcdwxyz"},
		},
		{
			name: "custom_case_sensitive_alwaysrun",
			build: withCustomPattern(config.DLPPattern{
				Name: "Case Sensitive AlwaysRun", Regex: `(?-i:[A-Z]{3}[0-9]{4}[a-z]{4})`, Severity: config.SeverityHigh,
			}),
			planted: []string{"QXZ" + "7391" + "mnop", "qxz" + "7391" + "MNOP"},
		},
		{
			name: "custom_dots_inside",
			build: withCustomPattern(config.DLPPattern{
				Name: "Dotted Token", Regex: `tok\.v1\.[0-9]{6}`, Severity: config.SeverityHigh,
			}),
			planted: []string{"tok.v1." + "482910"},
		},
		{
			name: "custom_equals_inside",
			build: withCustomPattern(config.DLPPattern{
				Name: "Equals Token", Regex: `eqtok=[0-9]{6}`, Severity: config.SeverityHigh,
			}),
			planted: []string{"eqtok=" + "739104"},
		},
		{
			name: "custom_case_insensitive",
			build: withCustomPattern(config.DLPPattern{
				Name: "Case Insensitive Token", Regex: `(?i)caseins_tok_[a-z0-9]{8}`, Severity: config.SeverityHigh,
			}),
			planted: []string{"CASEINS_TOK_" + "A1B2C3D4", "CaseIns_Tok_" + "z9y8x7w6"},
		},
		{
			name: "custom_anchor_start",
			build: withCustomPattern(config.DLPPattern{
				Name: "Start Anchored", Regex: `^STARTTOK_[0-9]{6}`, Severity: config.SeverityHigh,
			}),
			planted: []string{"STARTTOK_" + "123456"},
		},
		{
			name: "custom_anchor_end",
			build: withCustomPattern(config.DLPPattern{
				Name: "End Anchored", Regex: `ENDTOK_[0-9]{6}$`, Severity: config.SeverityHigh,
			}),
			planted: []string{"ENDTOK_" + "654321"},
		},
		{
			name: "custom_anchor_word",
			build: withCustomPattern(config.DLPPattern{
				Name: "Word Boundary", Regex: `\bWORDTOK_[a-z0-9]{6}\b`, Severity: config.SeverityHigh,
			}),
			planted: []string{"WORDTOK_" + "ab12cd"},
		},
		{
			name: "custom_anchor_multiline",
			build: withCustomPattern(config.DLPPattern{
				Name: "Multiline Anchored", Regex: `(?m)^LINETOK_[0-9]{6}$`, Severity: config.SeverityHigh,
			}),
			planted: []string{"LINETOK_" + "112233", "hdr\nLINETOK_" + "445566\ntrl"},
		},
		{
			name: "custom_whitespace_class",
			build: withCustomPattern(config.DLPPattern{
				Name: "Whitespace Class", Regex: `secret\s+code\s+[0-9]{6}`, Severity: config.SeverityHigh,
			}),
			planted: []string{"secret code " + "987654", "secret  code  " + "123789"},
		},
		{
			name: "custom_whitespace_no_literal",
			build: withCustomPattern(config.DLPPattern{
				Name: "Spaced Groups", Regex: `\b[1-8]\d{2}[\s\-](?:0[1-9]|[1-9]\d)[\s\-]\d{4}\b`, Severity: config.SeverityHigh,
			}),
			planted: []string{"219 " + "09 " + "9999", "219-" + "09-" + "9999", "219\t" + "09\n" + "9999", "219\u00a0" + "09-" + "9999"},
		},
		{
			name: "custom_foreign_neighbor",
			build: withCustomPattern(config.DLPPattern{
				Name: "Number After Anything", Regex: `(?:^|[^0-9])(?:\+?1[\s\-\.]?)?[2-9]\d{2}[\s\-\.][2-9]\d{2}[\s\-\.]\d{4}\b`, Severity: config.SeverityHigh,
			}),
			planted: []string{"212 " + "555 " + "0147", "\u0436" + "212-" + "555-" + "0147", "+1 " + "212.555" + ".0147", "\u6f22" + "212 " + "555-" + "0147"},
		},
		{
			name: "custom_short_label",
			build: withCustomPattern(config.DLPPattern{
				Name: "Short Labels", Regex: `(?i)\b(?:icd[\s_-]?10|dx|dl)[\s:#=]{1,4}[A-Z]\d{2}[0-9A-Z]?\b`, Severity: config.SeverityHigh,
			}),
			planted: []string{"dx: " + "E119", "DL\t#" + "K427", "icd-10 = " + "J45"},
		},
		{
			name: "custom_foreign_letter",
			build: withCustomPattern(config.DLPPattern{
				Name: "Number After One Letter", Regex: `[\x{0429}\x{6f22}]\s?\d{7}`, Severity: config.SeverityHigh,
			}),
			planted: []string{"\u0429" + "4821907", "\u6f22 " + "7316284", "\u0416" + "4821907"},
		},
		{
			name: "custom_literal_spaces",
			build: withCustomPattern(config.DLPPattern{
				Name: "Literal Spaces", Regex: `private token value [0-9]{6}`, Severity: config.SeverityHigh,
			}),
			planted: []string{"private token value " + "314159"},
		},
		{
			name: "custom_newline",
			build: withCustomPattern(config.DLPPattern{
				Name: "Internal Newline", Regex: `alpha_hdr\nbeta_tok_[0-9]{6}`, Severity: config.SeverityHigh,
			}),
			planted: []string{"alpha_hdr\nbeta_tok_" + "271828", awsSample},
		},
		{
			name: "custom_unicode_class",
			build: withCustomPattern(config.DLPPattern{
				Name: "Unicode Class", Regex: `\p{Lu}{3}_UNI_\p{Nd}{6}`, Severity: config.SeverityHigh,
			}),
			planted: []string{"ABC_UNI_" + "123456", "ÉÖÜ_UNI_" + "654321", "ΔΩΠ_UNI_" + "123456", "ABC_UNI_" + "١٢٣٤٥٦"},
		},
		{
			name: "custom_non_ascii_literal",
			build: withCustomPattern(config.DLPPattern{
				Name: "Non-ASCII Folded Literal", Regex: `café_tok_[0-9]{6}`, Severity: config.SeverityHigh,
			}),
			planted: []string{"café_tok_" + "102030", awsSample},
		},
		{
			name: "custom_non_ascii_greek",
			build: withCustomPattern(config.DLPPattern{
				Name: "Non-ASCII Greek Literal", Regex: `μ_secret_[0-9]{6}`, Severity: config.SeverityHigh,
			}),
			planted: []string{"μ_secret_" + "405060", awsSample},
		},
		{
			name: "custom_many",
			build: func(t *testing.T) *config.Config {
				t.Helper()
				cfg := defaultCleanProofConfig()
				cfg.DLP.Patterns = append(append([]config.DLPPattern(nil), cfg.DLP.Patterns...), manyCustomPatterns()...)
				return cfg
			},
			planted: manyCustomValues(),
		},
		{
			name: "custom_validator_aba",
			build: withCustomPattern(config.DLPPattern{
				Name: "ABA Routing", Regex: `\b\d{9}\b`, Severity: config.SeverityLow, Validator: config.ValidatorABA,
			}),
			planted: []string{"0210" + "00021", "0210" + "00022"},
		},
		{
			name: "custom_validator_dea",
			build: withCustomPattern(config.DLPPattern{
				Name: "DEA Number", Regex: `\b[A-Za-z]{2}\d{7}\b`, Severity: config.SeverityMedium, Validator: config.ValidatorDEA,
			}),
			planted: []string{"AB" + "1234563", "AB" + "1234564"},
		},
		{
			name: "custom_validator_npi",
			build: withCustomPattern(config.DLPPattern{
				Name: "NPI Number", Regex: `\b\d{10}\b`, Severity: config.SeverityMedium, Validator: config.ValidatorNPI,
			}),
			planted: []string{"12345" + "67893", "12345" + "67894"},
		},
		{
			name: "custom_keywords",
			build: withCustomPattern(config.DLPPattern{
				Name:          "Keyword Gated Account",
				Regex:         `[0-9]{16}`,
				Severity:      config.SeverityHigh,
				Keywords:      []string{"account", "customer id"},
				KeywordWindow: intPtr(50),
			}),
			planted:       []string{"account: " + "1000200030004000", "customer id " + "9999888877776666"},
			expectDecline: true, // hasDLPKeywords() disables receiptFragmentPlan
		},
		{
			name: "custom_warn_only",
			build: withCustomPattern(config.DLPPattern{
				Name: "Warn Only Token", Regex: `warnonly_tok_[a-z0-9]{8}`, Severity: config.SeverityLow, Action: config.ActionWarn,
			}),
			planted: []string{"warnonly_tok_" + "a1b2c3d4"},
		},
		{
			name: "custom_warn_alwaysrun",
			build: withCustomPattern(config.DLPPattern{
				Name: "Warn AlwaysRun", Regex: `[a-z]{3}_[0-9]{4}_[a-z]{3}`, Severity: config.SeverityLow, Action: config.ActionWarn,
			}),
			planted: []string{"abc_" + "1234" + "_xyz"},
		},
		{
			name: "card_bare_warn",
			build: func(t *testing.T) *config.Config {
				t.Helper()
				cfg := defaultCleanProofConfig()
				cfg.DLP.CardBareAction = config.ActionWarn
				return cfg
			},
			planted: []string{cardSample, "4532 " + "0151 " + "1283 " + "0366", awsSample},
		},
		{
			name: "card_replaced_luhn",
			build: func(t *testing.T) *config.Config {
				t.Helper()
				cfg := defaultCleanProofConfig()
				patterns := make([]config.DLPPattern, 0, len(cfg.DLP.Patterns))
				for _, p := range cfg.DLP.Patterns {
					if p.Name == "Credit Card Number" {
						p.Regex = `\b(?:4\d{15}|5[1-5]\d{14})\b`
						p.BuiltInCreditCard = false
					}
					patterns = append(patterns, p)
				}
				cfg.DLP.Patterns = patterns
				return cfg
			},
			planted:       []string{cardSample, awsSample},
			expectDecline: true, // non-retry Luhn pattern declines receiptFragmentPlan
		},
		{
			name: "custom_extra_luhn",
			build: withCustomPattern(config.DLPPattern{
				Name: "Extra Luhn Token", Regex: `\b37\d{13}\b`, Severity: config.SeverityMedium, Validator: config.ValidatorLuhn,
			}),
			planted:       []string{"3782" + "822463" + "10005", awsSample},
			expectDecline: true, // extra non-retry Luhn pattern declines receiptFragmentPlan
		},
		{
			name: "card_replaced_no_validator",
			build: func(t *testing.T) *config.Config {
				t.Helper()
				cfg := defaultCleanProofConfig()
				patterns := make([]config.DLPPattern, 0, len(cfg.DLP.Patterns))
				for _, p := range cfg.DLP.Patterns {
					if p.Name == "Credit Card Number" {
						p.Regex = `\b4\d{15}\b`
						p.Validator = ""
						p.BuiltInCreditCard = false
					}
					patterns = append(patterns, p)
				}
				cfg.DLP.Patterns = patterns
				return cfg
			},
			planted: []string{cardSample, "4000" + "0000" + "0000" + "0001", awsSample},
		},
		{
			name: "no_defaults_custom_only",
			build: func(t *testing.T) *config.Config {
				t.Helper()
				cfg := defaultCleanProofConfig()
				cfg.DLP.IncludeDefaults = boolPtr(false)
				cfg.DLP.Patterns = []config.DLPPattern{
					{Name: "Custom Only Key", Regex: `MYCO_[A-Z0-9]{12}`, Severity: config.SeverityCritical},
				}
				return cfg
			},
			planted: []string{"MYCO_" + "A1B2C3D4E5F6", awsSample},
		},
		{
			name: "custom_long_72",
			build: withCustomPattern(config.DLPPattern{
				Name: "Long Over 64", Regex: longLiteralPrefix + `[a-z]{8}`, Severity: config.SeverityCritical,
			}),
			planted: []string{longLiteralPrefix + "abcdefgh"},
		},
		{
			name: "custom_empty_optional",
			build: withCustomPattern(config.DLPPattern{
				Name: "Empty Optional", Regex: `(?:emptyopt_[0-9]{4})?`, Severity: config.SeverityLow,
			}),
			planted:       []string{"emptyopt_" + "1234", "plain"},
			expectDecline: true, // matches empty string -> every text dirty
		},
		{
			name: "custom_empty_star",
			build: withCustomPattern(config.DLPPattern{
				Name: "Empty Star", Regex: `z*`, Severity: config.SeverityLow,
			}),
			planted:       []string{"zzz", "plain"},
			expectDecline: true, // matches empty string -> every text dirty
		},

		// Seed phrase detection variants
		{
			name: "seed_off",
			build: func(t *testing.T) *config.Config {
				t.Helper()
				cfg := defaultCleanProofConfig()
				cfg.SeedPhraseDetection.Enabled = boolPtr(false)
				return cfg
			},
			planted: []string{seed12Valid, awsSample, cardSample},
		},
		{
			name: "seed_min_15",
			build: func(t *testing.T) *config.Config {
				t.Helper()
				cfg := defaultCleanProofConfig()
				cfg.SeedPhraseDetection.MinWords = 15
				cfg.SeedPhraseDetection.VerifyChecksum = boolPtr(true)
				return cfg
			},
			planted: []string{seed15Valid, seed12Valid, seed24Valid},
		},
		{
			name: "seed_min_24",
			build: func(t *testing.T) *config.Config {
				t.Helper()
				cfg := defaultCleanProofConfig()
				cfg.SeedPhraseDetection.MinWords = 24
				cfg.SeedPhraseDetection.VerifyChecksum = boolPtr(true)
				return cfg
			},
			planted: []string{seed24Valid, seed12Valid, awsSample},
		},
		{
			name: "seed_no_checksum_12",
			build: func(t *testing.T) *config.Config {
				t.Helper()
				cfg := defaultCleanProofConfig()
				cfg.SeedPhraseDetection.MinWords = 12
				cfg.SeedPhraseDetection.VerifyChecksum = boolPtr(false)
				return cfg
			},
			planted: []string{seed12Invalid, seed12Valid},
		},
		{
			name: "seed_no_checksum_15",
			build: func(t *testing.T) *config.Config {
				t.Helper()
				cfg := defaultCleanProofConfig()
				cfg.SeedPhraseDetection.MinWords = 15
				cfg.SeedPhraseDetection.VerifyChecksum = boolPtr(false)
				return cfg
			},
			planted: []string{seed15Invalid, seed12Invalid, seed15Valid},
		},

		// Known secrets from secrets_file
		{
			name: "secrets_file_short",
			build: func(t *testing.T) *config.Config {
				t.Helper()
				cfg := defaultCleanProofConfig()
				cfg.DLP.MinEnvSecretLength = 4
				cfg.DLP.SecretsFile = writeTestSecretsFile(t, []string{"k9" + "Qx", "r7T" + "z4", "v3N" + "m8P"})
				return cfg
			},
			planted: []string{"k9" + "Qx", "r7T" + "z4", "v3N" + "m8P"},
		},
		{
			name: "secrets_file_short_zero_nibble",
			build: func(t *testing.T) *config.Config {
				t.Helper()
				cfg := defaultCleanProofConfig()
				cfg.DLP.MinEnvSecretLength = 4
				cfg.DLP.SecretsFile = writeTestSecretsFile(t, []string{"@p" + "0!", "0@" + "P!"})
				return cfg
			},
			planted:       []string{"@p" + "0!", "0@" + "P!"},
			expectDecline: true, // hex projection drops zeros below 8 nibbles -> secretPlan unsupported
		},
		{
			name: "secrets_file_non_ascii",
			build: func(t *testing.T) *config.Config {
				t.Helper()
				cfg := defaultCleanProofConfig()
				cfg.DLP.SecretsFile = writeTestSecretsFile(t, []string{"café_" + "secret_123456"})
				return cfg
			},
			planted:       []string{"café_" + "secret_123456", awsSample},
			expectDecline: true, // non-ASCII secret -> secretPlan unsupported
		},
		{
			name: "secrets_file_hex",
			build: func(t *testing.T) *config.Config {
				t.Helper()
				cfg := defaultCleanProofConfig()
				cfg.DLP.SecretsFile = writeTestSecretsFile(t, []string{
					"deadbeef" + "0123456789abcdef",
					"00000000" + "00001234",
					"a1b2c3d4" + "e5f60718a1b2c3d4",
				})
				return cfg
			},
			planted: []string{"deadbeef" + "0123456789abcdef", "00000000" + "00001234", "a1b2c3d4" + "e5f60718a1b2c3d4"},
		},
		{
			name: "secrets_file_hex_zeros",
			build: func(t *testing.T) *config.Config {
				t.Helper()
				cfg := defaultCleanProofConfig()
				cfg.DLP.SecretsFile = writeTestSecretsFile(t, []string{
					"00000000" + "00000000",
					"00000000" + "00000001",
				})
				return cfg
			},
			planted: []string{"00000000" + "00000000", "00000000" + "00000001"},
		},
		{
			name: "secrets_file_base64",
			build: func(t *testing.T) *config.Config {
				t.Helper()
				cfg := defaultCleanProofConfig()
				cfg.DLP.SecretsFile = writeTestSecretsFile(t, []string{
					"YWJjZGVm" + "Z2hpamtsbW5vcA==",
					"aGVsbG8t" + "d29ybGRfMTIzNDU2",
					"Q2F0RG9n" + "QmlyZEZpc2gxMjM0",
				})
				return cfg
			},
			planted: []string{"YWJjZGVm" + "Z2hpamtsbW5vcA==", "aGVsbG8t" + "d29ybGRfMTIzNDU2", "Q2F0RG9n" + "QmlyZEZpc2gxMjM0"},
		},
		{
			name: "secrets_file_punctuation",
			build: func(t *testing.T) *config.Config {
				t.Helper()
				cfg := defaultCleanProofConfig()
				cfg.DLP.SecretsFile = writeTestSecretsFile(t, []string{
					"s3c!@#.$" + "%^&*()_+-=/:;?[]{}|~",
					"p@ss:w0r" + "d/k3y?v=1&x=2",
					"tok+a=b%" + "20c&amp;d_secret",
				})
				return cfg
			},
			planted: []string{"s3c!@#.$" + "%^&*()_+-=/:;?[]{}|~", "p@ss:w0r" + "d/k3y?v=1&x=2", "tok+a=b%" + "20c&amp;d_secret"},
		},
		{
			name: "secrets_file_with_spaces",
			build: func(t *testing.T) *config.Config {
				t.Helper()
				cfg := defaultCleanProofConfig()
				cfg.DLP.SecretsFile = writeTestSecretsFile(t, []string{
					"internal secret " + "phrase 4291",
					"alpha beta gamma " + "token 8812",
				})
				return cfg
			},
			planted: []string{"internal secret " + "phrase 4291", "alpha beta gamma " + "token 8812"},
		},
		{
			name: "secrets_file_many_24",
			build: func(t *testing.T) *config.Config {
				t.Helper()
				cfg := defaultCleanProofConfig()
				cfg.DLP.MinEnvSecretLength = 6
				cfg.DLP.SecretsFile = writeTestSecretsFile(t, manySecrets)
				return cfg
			},
			planted: []string{manySecrets[0], manySecrets[1], manySecrets[2], manySecrets[3], manySecrets[4], manySecrets[19], manySecrets[23]},
		},

		// Environment scanning with small minimum length
		{
			name: "env_small_min_len",
			build: func(t *testing.T) *config.Config {
				t.Helper()
				t.Setenv("PIPELOCK_DIFF_SHORT_ENV_A", "k9Q"+"x#7zLm")  // 9 distinct chars, entropy > 3.0
				t.Setenv("PIPELOCK_DIFF_SHORT_ENV_B", "p4R"+"t!8wVn2") // 10 distinct chars, entropy > 3.0
				cfg := defaultCleanProofConfig()
				cfg.DLP.ScanEnv = true
				cfg.DLP.MinEnvSecretLength = 9
				return cfg
			},
			planted: []string{"k9Q" + "x#7zLm", "p4R" + "t!8wVn2"},
		},

		// Non-default entropy settings
		{
			name: "entropy_low",
			build: func(t *testing.T) *config.Config {
				t.Helper()
				cfg := defaultCleanProofConfig()
				cfg.FetchProxy.Monitoring.EntropyThreshold = 2.0
				cfg.FetchProxy.Monitoring.SubdomainEntropyThreshold = 1.5
				return cfg
			},
			planted: []string{
				"https://x9k2m7p4q1w8.vendor.example/v1",
				"https://a1b2c3d4e5f6g7h8.vendor.example/items",
				awsSample,
			},
		},
		{
			name: "entropy_high_exclusions",
			build: func(t *testing.T) *config.Config {
				t.Helper()
				cfg := defaultCleanProofConfig()
				cfg.FetchProxy.Monitoring.EntropyThreshold = 5.5
				cfg.FetchProxy.Monitoring.SubdomainEntropyThreshold = 5.5
				cfg.FetchProxy.Monitoring.SubdomainEntropyExclusions = []string{"vendor.example", "*.vendor.example"}
				return cfg
			},
			planted: []string{awsSample, ssnSample, cardSample},
		},
		{
			name:    "canary_tokens",
			build:   func(*testing.T) *config.Config { return canaryTestConfig(canaryTestPlain, canaryTestSeparated) },
			planted: []string{canaryTestPlain, canaryTestSeparated, canaryTestPlain[4:21], awsSample},
		},
	}

	return cases
}

func buildScannerPair(t *testing.T, cfg *config.Config) (plain, screened *Scanner) {
	t.Helper()
	var err error
	plain, err = New(cfg)
	if err != nil {
		t.Fatalf("New(plain): %v", err)
	}
	t.Cleanup(plain.Close)
	plain.inertSegmentsOnce.Do(func() {}) // switch proofs off

	screened, err = New(cfg)
	if err != nil {
		t.Fatalf("New(screened): %v", err)
	}
	t.Cleanup(screened.Close)
	return plain, screened
}

// plantedInCarrier encodes value between other bytes and adds symbols on both sides.
// Decoders then start at any symbol and leave out any part of the last group, so the
// value starts and ends inside a longer row of decoded characters.
func plantedInCarrier(rng *rand.Rand, value string) string {
	const beside = " .-ab7Z_:\x01\xff"
	pick := func(from string, count int) string {
		out := make([]byte, count)
		for i := range out {
			out[i] = from[rng.IntN(len(from))]
		}
		return string(out)
	}
	inner := []byte(pick(beside, rng.IntN(9)) + value + pick(beside, rng.IntN(2)*rng.IntN(4)))
	const letters, digits = "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789"
	var text, symbols string
	switch rng.IntN(5) {
	case 0:
		text, symbols = hex.EncodeToString(inner), digits+"abcdef"
	case 1:
		text, symbols = base64.RawStdEncoding.EncodeToString(inner), letters+strings.ToLower(letters)+digits
	case 2:
		text, symbols = base64.RawURLEncoding.EncodeToString(inner), letters+strings.ToLower(letters)+digits+"-_"
	case 3:
		text, symbols = base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(inner), letters+digits[2:8]
	default:
		text, symbols = base32.HexEncoding.WithPadding(base32.NoPadding).EncodeToString(inner), digits+letters[:22]
	}
	return pick(symbols, rng.IntN(2)*rng.IntN(9)) + text + pick(symbols, rng.IntN(2)*rng.IntN(9))
}

// transformPlanted applies whole, split, or one of the required encodings
// (hex, base64, percent, double-percent, quoted-printable, HTML entities) to value.
func transformPlanted(rng *rand.Rand, value string) string {
	encodePercent := func(s string) string {
		var b strings.Builder
		for i := range len(s) {
			_, _ = fmt.Fprintf(&b, "%%%02X", s[i])
		}
		return b.String()
	}
	encodeDoublePercent := func(s string) string {
		var b strings.Builder
		for i := range len(s) {
			_, _ = fmt.Fprintf(&b, "%%25%02X", s[i])
		}
		return b.String()
	}
	encodeQP := func(s string) string {
		var b strings.Builder
		for i := range len(s) {
			c := s[i]
			if i == len(s)/2 && rng.IntN(2) == 0 {
				b.WriteString("=\r\n")
			}
			if rng.IntN(2) == 0 || c == '=' || c < 0x20 || c > 0x7e {
				_, _ = fmt.Fprintf(&b, "=%02X", c)
			} else {
				b.WriteByte(c)
			}
		}
		return b.String()
	}
	encodeHTML := func(s string) string {
		var b strings.Builder
		for i := range len(s) {
			c := s[i]
			switch rng.IntN(3) {
			case 0:
				_, _ = fmt.Fprintf(&b, "&#%d;", c)
			case 1:
				_, _ = fmt.Fprintf(&b, "&#x%x;", c)
			default:
				b.WriteByte(c)
			}
		}
		return b.String()
	}

	switch rng.IntN(15) {
	case 0: // whole
		return value
	case 1: // split at a random place
		if len(value) < 2 {
			return value
		}
		cut := 1 + rng.IntN(len(value)-1)
		sep := []string{" ", "\t", "\n", ".", "-", ",", `","`}[rng.IntN(7)]
		return value[:cut] + sep + value[cut:]
	case 2: // hex
		return hex.EncodeToString([]byte(value))
	case 3: // base64 std
		return base64.StdEncoding.EncodeToString([]byte(value))
	case 4: // base64 url
		return base64.RawURLEncoding.EncodeToString([]byte(value))
	case 5: // percent encoding (whole or partial)
		if rng.IntN(2) == 0 {
			return encodePercent(value)
		}
		return url.QueryEscape(value)
	case 6: // double percent encoding
		return encodeDoublePercent(value)
	case 7: // quoted-printable
		if rng.IntN(3) == 0 {
			return "x=99" + value
		}
		return encodeQP(value)
	case 8: // HTML entities
		return encodeHTML(value)
	case 9: // base32
		return base32.StdEncoding.EncodeToString([]byte(value))
	case 10: // nested percent(base64)
		return url.QueryEscape(base64.StdEncoding.EncodeToString([]byte(value)))
	case 11: // URL-embedded or split across query params
		if len(value) >= 4 && rng.IntN(2) == 0 {
			cut := 1 + rng.IntN(len(value)-1)
			return "https://api.vendor.example/x?a=" + url.QueryEscape(value[:cut]) + "&b=" + url.QueryEscape(value[cut:])
		}
		return "https://api.vendor.example/x?k=" + url.QueryEscape(value)
	case 12, 13:
		return plantedInCarrier(rng, value)
	default: // HTML entities with mixed decimal/hex
		return encodeHTML(value)
	}
}

func configSampleText(rng *rand.Rand, planted []string) string {
	var base string
	switch rng.IntN(5) {
	case 0, 1:
		base = cleanTextSample(rng)
	case 2:
		base = inertSegmentText(rng)
	case 3:
		base = cleanDocumentSample(rng)
	default:
		base = []string{
			"plain status ok row 7",
			"https://api.vendor.example/v1/items?page=3",
			`{"status":"ok","count":42}`,
			"alpha beta gamma delta",
		}[rng.IntN(4)]
	}
	if len(planted) > 0 && rng.IntN(2) == 0 {
		val := transformPlanted(rng, planted[rng.IntN(len(planted))])
		switch rng.IntN(4) {
		case 0: // standalone (exercises ^ and $ anchors)
			return val
		case 1: // at start
			return val + " " + base
		case 2: // at end
			return base + " " + val
		default: // inside
			if len(base) == 0 {
				return val
			}
			at := rng.IntN(len(base) + 1)
			return base[:at] + " " + val + " " + base[at:]
		}
	}
	return base
}

// skipConfigUnderRace keeps every sixth configuration: the race detector looks
// for shared state, which does not differ between them.
func skipConfigUnderRace(index int) bool { return raceEnabled && index%6 != 0 }

func parseInertSeedAndRounds(defaultRounds, raceRounds int, defaultSeed uint64) (seed uint64, rounds int) {
	rounds = defaultRounds
	if raceEnabled {
		rounds = raceRounds
	}
	if v, err := strconv.Atoi(os.Getenv("PIPELOCK_INERT_ROUNDS")); err == nil && v > 0 {
		rounds = v
	}
	seed = defaultSeed
	if v, err := strconv.ParseUint(os.Getenv("PIPELOCK_INERT_SEED"), 10, 64); err == nil {
		seed = v
	}
	return seed, rounds
}

func TestCleanTextAndPublicScansAcrossConfigs(t *testing.T) {
	seed, rounds := parseInertSeedAndRounds(50, 15, 42)
	cases := cleanProofConfigCases()

	for idx, tc := range cases {
		if skipConfigUnderRace(idx) {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.build(t)
			plain, screened := buildScannerPair(t, cfg)
			plan := screened.getReceiptFragmentPlan()
			eligible := screened.inertSegmentsFor("x") != nil
			canProve := eligible && plan.minNormalizedMatchLen > 0 && !tc.expectDecline

			rng := testrand.New(seed+uint64(idx&0xffff)*1009, 701)

			policies := []struct {
				name   string
				policy cleanTextPolicy
				plain  func(context.Context, string) TextDLPResult
				screen func(context.Context, string) TextDLPResult
			}{
				{"receipt", cleanTextPolicy{receipt: true}, plain.ScanTextForReceiptDLP, screened.ScanTextForReceiptDLP},
				{"quiet", cleanTextPolicy{}, plain.ScanTextForDLPQuiet, screened.ScanTextForDLPQuiet},
				{"inbound", cleanTextPolicy{inbound: true}, plain.ScanTextForDLPInbound, screened.ScanTextForDLPInbound},
			}
			extraPublic := []struct {
				name   string
				plain  func(context.Context, string) TextDLPResult
				screen func(context.Context, string) TextDLPResult
			}{
				{"outbound", plain.ScanTextForDLP, screened.ScanTextForDLP},
				{"body", plain.ScanRequestBodyTextForDLP, screened.ScanRequestBodyTextForDLP},
			}

			proved, dirty, checked := 0, 0, 0
			for i := range rounds {
				text := configSampleText(rng, tc.planted)
				if len(text) > cleanTextMaxBytes {
					text = text[:cleanTextMaxBytes]
				}
				checked++

				// Check cleanText and public scan equivalence across all policies.
				for _, p := range policies {
					want := p.plain(t.Context(), text)
					got := p.screen(t.Context(), text)
					if !reflect.DeepEqual(got, want) {
						t.Fatalf("config=%s seed=%d round=%d policy=%s public scan mismatch for %q:\n got=%+v\nwant=%+v",
							tc.name, seed, i, p.name, text, got, want)
					}
					verdicts := screened.newInertVerdicts(text, p.policy.receipt, nil)
					clean := verdicts.cleanText(t.Context(), text, p.policy)
					if clean && !reflect.DeepEqual(want, TextDLPResult{Clean: true}) {
						t.Fatalf("config=%s seed=%d round=%d policy=%s cleanText proved %q clean, but plain scan found %+v",
							tc.name, seed, i, p.name, text, want)
					}
					if clean {
						proved++
					} else if !want.Clean || want.Incomplete || len(want.Matches) > 0 || len(want.InformationalMatches) > 0 {
						dirty++
					}
				}

				for _, ep := range extraPublic {
					want := ep.plain(t.Context(), text)
					got := ep.screen(t.Context(), text)
					if !reflect.DeepEqual(got, want) {
						t.Fatalf("config=%s seed=%d round=%d surface=%s public scan mismatch for %q:\n got=%+v\nwant=%+v",
							tc.name, seed, i, ep.name, text, got, want)
					}
				}

				// Check cleanField with equal or distinct cardView and typed-card public scan.
				cards := text
				if rng.IntN(3) == 0 {
					cards = configSampleText(rng, tc.planted)
					if len(cards) > cleanTextMaxBytes {
						cards = cards[:cleanTextMaxBytes]
					}
				}
				wantTyped := plain.ScanTextForDLPQuietWithTypedCardView(t.Context(), text, cards)
				gotTyped := screened.ScanTextForDLPQuietWithTypedCardView(t.Context(), text, cards)
				if !reflect.DeepEqual(gotTyped, wantTyped) {
					t.Fatalf("config=%s seed=%d round=%d typed-card scan mismatch for text=%q cards=%q:\n got=%+v\nwant=%+v",
						tc.name, seed, i, text, cards, gotTyped, wantTyped)
				}
				if screened.newInertVerdicts(text, false, nil).cleanField(t.Context(), text, cards, cleanTextPolicy{}) {
					if !reflect.DeepEqual(wantTyped, TextDLPResult{Clean: true}) {
						t.Fatalf("config=%s seed=%d round=%d cleanField proved text=%q cards=%q clean, but plain scan found %+v",
							tc.name, seed, i, text, cards, wantTyped)
					}
				}
			}

			t.Logf("config=%s eligible=%v minNorm=%d checked=%d proved=%d dirty=%d", tc.name, eligible, plan.minNormalizedMatchLen, checked, proved, dirty)
			if dirty < max(1, rounds/6) {
				t.Fatalf("config=%s vacuous dirty corpus: checked=%d proved=%d dirty=%d", tc.name, checked, proved, dirty)
			}
			if canProve && proved < max(1, rounds/5) {
				t.Fatalf("config=%s vacuous proved corpus: checked=%d proved=%d dirty=%d", tc.name, checked, proved, dirty)
			}
		})
	}
}

func configPathPieces(rng *rand.Rand, planted []string) (pieces []string, parts [3]string) {
	pieces, parts = pathProofPieces(rng)
	if len(planted) > 0 && rng.IntN(2) == 0 {
		val := transformPlanted(rng, planted[rng.IntN(len(planted))])
		first := rng.IntN(len(val) + 1)
		second := min(first+1+rng.IntN(max(1, len(val)-first)), len(val))
		if rng.IntN(2) == 0 {
			second = len(val)
		}
		parts = [3]string{val[:first], val[first:second], val[second:]}
		if rng.IntN(2) == 0 && len(pieces) > 0 {
			parts[0] = pieces[0] + []string{"", "/", "?q=", "&k="}[rng.IntN(4)] + parts[0]
		}
	}
	return pieces, parts
}

func TestPathProofAndFragmentsAcrossConfigs(t *testing.T) {
	seed, rounds := parseInertSeedAndRounds(12, 4, 17)
	cases := cleanProofConfigCases()

	for idx, tc := range cases {
		if skipConfigUnderRace(idx) {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.build(t)
			plain, screened := buildScannerPair(t, cfg)
			plan := screened.getReceiptFragmentPlan()
			eligible := screened.inertSegmentsFor("x") != nil
			provesFragments := eligible && !plan.noGraphs && plan.canaries == nil && !tc.expectDecline
			canProvePath := provesFragments && plan.minNormalizedMatchLen > 0 &&
				screened.reassemblyPlan != nil && screened.reassemblyPlan.assembled != nil &&
				screened.reassemblyPlan.assembled.quiet != nil && screened.reassemblyPlan.assembled.quiet.run <= 11

			rng := testrand.New(seed+uint64(idx&0xffff)*2027, 919)

			pathProved, pathDirty := 0, 0
			fragProved, fragDeclined := 0, 0

			for r := range rounds {
				pieces, parts := configPathPieces(rng, tc.planted)

				// 1. Compare pathProof.proves directly against plain receipt scan
				// under the same preconditions provePaths checks.
				if verdicts := screened.newInertVerdicts("", true, nil); verdicts != nil && verdicts.c.plan.minNormalizedMatchLen > 0 {
					p := newPathProof(t.Context(), verdicts)
					for c := range 16 {
						var path piecePath
						for i := range path[:2+rng.IntN(3)] {
							path[i] = p.piece(pieces[rng.IntN(len(pieces))])
						}
						if r == 0 && c == 0 && len(tc.planted) > 0 && len(tc.planted[0]) >= 2 && len(tc.planted[0]) <= inertViewMaxBytes {
							val := tc.planted[0]
							cut := len(val) / 2
							path = piecePath{p.piece(val[:cut]), p.piece(val[cut:])}
						} else if (parts[0] != "" || parts[1] != "") && rng.IntN(2) == 0 {
							at := rng.IntN(2)
							path[at] = p.piece(parts[0])
							if parts[1] != "" {
								path[at+1] = p.piece(parts[1])
							}
							if parts[2] != "" && at+2 < len(path) {
								path[at+2] = p.piece(parts[2])
							}
						}
						text := p.text(path)
						if text == "" || len(text) > inertViewMaxBytes {
							continue
						}
						clean := p.proves(path)
						want := plain.ScanTextForReceiptDLP(t.Context(), text)
						isClean := want.Clean && !want.Incomplete && len(want.Matches) == 0 && len(want.InformationalMatches) == 0
						if clean && !isClean {
							p.release()
							t.Fatalf("config=%s seed=%d round=%d combo=%d pathProof proved %q clean, but plain scan found %+v",
								tc.name, seed, r, c, text, want)
						}
						if clean {
							pathProved++
						} else if !isClean {
							pathDirty++
						}
					}
					p.release()
				} else {
					// Still ensure planted values are dirty for ineligible configs.
					text := parts[0] + parts[1] + parts[2]
					if text != "" {
						want := plain.ScanTextForReceiptDLP(t.Context(), text)
						if !want.Clean || want.Incomplete || len(want.Matches) > 0 || len(want.InformationalMatches) > 0 {
							pathDirty++
						}
					}
				}

				// 2. Compare ProveReceiptFragmentsClean against scanning every combination.
				// Alternate clean and planted-value fragment sets so every seed
				// exercises both proved and declined searches.
				fragPieces := append([]string(nil), pieces[:min(len(pieces), 4)]...)
				if r%2 == 1 {
					if r == 1 && len(tc.planted) > 0 && len(tc.planted[0]) >= 2 {
						val := tc.planted[0]
						cut := len(val) / 2
						fragPieces = append(fragPieces, val[:cut], val[cut:])
					} else {
						for _, part := range parts {
							if part != "" {
								fragPieces = append(fragPieces, part)
							}
						}
					}
				}
				if len(fragPieces) > 6 {
					fragPieces = fragPieces[:6]
				}
				if !screened.ProveReceiptFragmentsClean(t.Context(), ReceiptFragmentProofInput{Parts: fragPieces, MaxSize: 3}) {
					fragDeclined++
					continue
				}
				fragProved++
				var walk func(text string, used, size int)
				walk = func(text string, used, size int) {
					if size > 1 && !plain.scansClean(t.Context(), text) {
						t.Fatalf("config=%s seed=%d round=%d ProveReceiptFragmentsClean proved %q clean, but plain scan flags %q",
							tc.name, seed, r, fragPieces, text)
					}
					if size == 3 {
						return
					}
					for i, piece := range fragPieces {
						if used>>i&1 == 0 {
							walk(text+piece, used|1<<i, size+1)
						}
					}
				}
				walk("", 0, 0)
			}

			t.Logf("config=%s eligible=%v minNorm=%d pathProved=%d pathDirty=%d fragProved=%d fragDeclined=%d",
				tc.name, eligible, plan.minNormalizedMatchLen, pathProved, pathDirty, fragProved, fragDeclined)
			if pathDirty == 0 && fragDeclined == 0 {
				t.Fatalf("config=%s vacuous dirty/declined corpus: pathProved=%d pathDirty=%d fragProved=%d fragDeclined=%d",
					tc.name, pathProved, pathDirty, fragProved, fragDeclined)
			}
			if canProvePath && (pathProved == 0 || pathDirty == 0) {
				t.Fatalf("config=%s vacuous path corpus: pathProved=%d pathDirty=%d", tc.name, pathProved, pathDirty)
			}
			if plan.noGraphs != (tc.name == "custom_many") || plan.noGraphs && fragProved != 0 {
				t.Fatalf("config=%s noGraphs=%v fragProved=%d", tc.name, plan.noGraphs, fragProved)
			}
			if provesFragments && (fragProved == 0 && plan.minNormalizedMatchLen > 0 || fragDeclined == 0) {
				t.Fatalf("config=%s vacuous fragment corpus: fragProved=%d fragDeclined=%d", tc.name, fragProved, fragDeclined)
			}
		})
	}
}

// TestCleanTextDeclinesQuotedPrintableSeedTextRun is a minimal regression test
// for cleanView missing seed phrases isolated by non-printable bytes inside a
// quoted-printable decoded view (where text_dlp splits on !isPrintableResponseRune).
func TestCleanTextDeclinesQuotedPrintableSeedTextRun(t *testing.T) {
	cfg := defaultCleanProofConfig()
	plain, screened := buildScannerPair(t, cfg)

	text := "a=99" + strings.Repeat("abandon ", 11) + "about"
	want := plain.ScanTextForReceiptDLP(t.Context(), text)
	if want.Clean || len(want.Matches) == 0 {
		t.Fatalf("plain scan did not flag %q: %+v", text, want)
	}
	for _, policy := range []cleanTextPolicy{{receipt: true}, {}, {inbound: true}} {
		if screened.newInertVerdicts(text, policy.receipt, nil).cleanText(t.Context(), text, policy) {
			t.Fatalf("policy %+v proved %q clean, but plain scan found %+v", policy, text, want)
		}
	}
	if got := screened.ScanTextForReceiptDLP(t.Context(), text); !reflect.DeepEqual(got, want) {
		t.Fatalf("ScanTextForReceiptDLP mismatch:\n got=%+v\nwant=%+v", got, want)
	}
	if got, wantQ := screened.ScanTextForDLPQuiet(t.Context(), text), plain.ScanTextForDLPQuiet(t.Context(), text); !reflect.DeepEqual(got, wantQ) {
		t.Fatalf("ScanTextForDLPQuiet mismatch:\n got=%+v\nwant=%+v", got, wantQ)
	}
}

func TestInertViewAndLaneScreenAcrossConfigs(t *testing.T) {
	seed, rounds := parseInertSeedAndRounds(160, 30, 29)
	cases := cleanProofConfigCases()

	for idx, tc := range cases {
		if skipConfigUnderRace(idx) {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.build(t)
			s, err := New(cfg)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			t.Cleanup(s.Close)

			plan := s.getReceiptFragmentPlan()
			rng := testrand.New(seed+uint64(idx&0xffff)*3001, 419)

			inertProved, inertDirty := 0, 0
			if plan.eligible {
				hasSecrets, knownMin := s.knownSecretMinimum()
				scan := s.newInertViewScan(plan, hasSecrets, knownMin, s.seedEnabled)
				for i := range rounds {
					var view []byte
					if len(tc.planted) > 0 && rng.IntN(3) == 0 {
						val := transformPlanted(rng, tc.planted[rng.IntN(len(tc.planted))])
						if len(val) > inertViewMaxBytes {
							val = val[:inertViewMaxBytes]
						}
						view = []byte(val)
					} else {
						view = inertTestView(rng)
					}
					inert := scan.proves(view)
					gotBytes, gotViews, assembled, clean := s.verifySingleDecodedViewClean(t.Context(), plan, string(view), encodingBase64, hasSecrets, knownMin, s.seedEnabled)
					if !clean {
						inertDirty++
					}
					if !inert {
						continue
					}
					inertProved++
					if !clean {
						t.Fatalf("config=%s seed=%d round=%d inertViewScan.proves accepted %q, but decoder refused it", tc.name, seed, i, view)
					}
					pending := 0
					decoded, _ := decodeEncodingsFixpointMode(string(view), true, 0)
					for _, d := range append(decoded, decodedResult{text: string(view)}) {
						if assembledEnoughSymbols(d.text, s.reassemblyPlan.assembled.nestedMinimum) {
							pending++
						}
					}
					if pending > scan.pending {
						t.Fatalf("config=%s seed=%d round=%d view %q: %d views reach terminal reassembly, screen counted %d", tc.name, seed, i, view, pending, scan.pending)
					}
					if assembled != 0 || gotBytes > scan.bytes || gotViews > scan.views {
						t.Fatalf("config=%s seed=%d round=%d view %q: decoder work bytes=%d views=%d assembled=%d exceeds screen bytes=%d views=%d",
							tc.name, seed, i, view, gotBytes, gotViews, assembled, scan.bytes, scan.views)
					}
				}
			}

			laneQuietCount, laneAdmitted := 0, 0
			if s.reassemblyPlan != nil && s.reassemblyPlan.assembled != nil {
				ap := s.reassemblyPlan.assembled
				for _, set := range []textDLPPatternSet{textDLPAllPatterns, textDLPCardPatterns} {
					screen := ap.laneScreenFor(set)
					if screen == nil {
						continue
					}
					walk := func(text string) bool {
						probe := assembledBudget{admissionOnly: true, patterns: set}
						assembledLayer(s.reassemblyPlan, text, &probe, 0)
						return probe.admitted
					}
					for i := range rounds {
						var text string
						if i == 0 {
							if set == textDLPCardPatterns {
								text = assembledTestEncode(rng, "4532 "+"0151 "+"1283 "+"0366")
							} else if len(ap.cues) > 0 {
								text = assembledTestEncode(rng, ap.cues[0]+"0123456789abcdef0123456789abcdef")
							}
						} else {
							switch rng.IntN(4) {
							case 0:
								text = cleanTextSample(rng)
							case 1:
								raw := randomBytes(rng, laneScreenMaxBytes+1)
								text = string(raw)
							case 2:
								if len(tc.planted) > 0 {
									text = "0a2BcQ7"[:rng.IntN(7)] + assembledTestEncode(rng, string(randomBytes(rng, 8))+tc.planted[rng.IntN(len(tc.planted))]+string(randomBytes(rng, 8)))
								} else {
									text = inertSegmentText(rng)
								}
							default:
								if len(ap.cues) > 0 {
									cue := ap.cues[rng.IntN(len(ap.cues))]
									text = "0a2BcQ7"[:rng.IntN(7)] + assembledTestEncode(rng, string(randomBytes(rng, 8))+cue+string(randomBytes(rng, 8)))
								} else {
									text = "0a2BcQ7"[:rng.IntN(7)] + assembledTestEncode(rng, "4532 "+"0151 "+"1283 "+"0366")
								}
							}
						}
						if len(text) > laneScreenMaxBytes {
							text = text[:laneScreenMaxBytes]
						}
						admits := walk(text)
						isQuiet := screen.quiet(text)
						if isQuiet && admits {
							t.Fatalf("config=%s seed=%d set=%d round=%d laneScreen quieted admitted text %q", tc.name, seed, set, i, text)
						}
						if isQuiet {
							laneQuietCount++
						}
						if admits {
							laneAdmitted++
						}
					}
				}
			}

			t.Logf("config=%s eligible=%v minNorm=%d inertProved=%d inertDirty=%d laneQuiet=%d laneAdmitted=%d",
				tc.name, plan.eligible, plan.minNormalizedMatchLen, inertProved, inertDirty, laneQuietCount, laneAdmitted)
			if plan.eligible && plan.minNormalizedMatchLen > 0 && !tc.expectDecline {
				if inertProved < max(1, rounds/10) || inertDirty < max(1, rounds/20) {
					t.Fatalf("config=%s vacuous inertView corpus: inertProved=%d inertDirty=%d", tc.name, inertProved, inertDirty)
				}
			}
			if s.reassemblyPlan != nil && s.reassemblyPlan.assembled != nil && s.reassemblyPlan.assembled.quiet != nil && !tc.expectDecline {
				if laneQuietCount == 0 || laneAdmitted == 0 {
					t.Fatalf("config=%s vacuous laneScreen corpus: laneQuiet=%d laneAdmitted=%d", tc.name, laneQuietCount, laneAdmitted)
				}
			}
		})
	}
}
