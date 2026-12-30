// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

const (
	testValidBundleName = "pipelock-community"
	testValidRuleID     = "dlp-aws-key"
	testValidVersion    = "2026.03.1"
	testValidAuthor     = "Pipelock Contributors"
	testValidDesc       = "Community DLP rules"
)

func validBundleYAML() string {
	return `format_version: 1
name: pipelock-community
version: "2026.03.1"
author: Pipelock Contributors
description: Community DLP rules
homepage: https://example.com
min_pipelock: "1.3.0"
license: Apache-2.0
rules:
  - id: dlp-aws-key
    type: dlp
    status: stable
    name: AWS Access Key
    description: Detects AWS access key IDs
    severity: high
    confidence: high
    references:
      - https://docs.aws.amazon.com
    tags:
      - aws
      - credentials
    pattern:
      regex: "AKIA[0-9A-Z]{16}"
  - id: injection-prompt-leak
    type: injection
    status: experimental
    name: Prompt Leak Attempt
    description: Detects prompt extraction attempts
    severity: medium
    confidence: medium
    tags:
      - injection
    pattern:
      regex: "ignore previous instructions"
  - id: tool-poison-shell
    type: tool-poison
    status: stable
    name: Shell Injection in Tool Description
    description: Detects shell commands in MCP tool descriptions
    severity: critical
    confidence: high
    tags:
      - mcp
      - tool-poison
    pattern:
      regex: "curl\\s+.*\\|\\s*sh"
      scan_field: description
`
}

func TestParseBundle_Valid(t *testing.T) {
	t.Parallel()

	b, err := ParseBundle([]byte(validBundleYAML()))
	if err != nil {
		t.Fatalf("ParseBundle() unexpected error: %v", err)
	}

	if b.FormatVersion != 1 {
		t.Errorf("FormatVersion = %d, want 1", b.FormatVersion)
	}

	if b.Name != testValidBundleName {
		t.Errorf("Name = %q, want %q", b.Name, testValidBundleName)
	}

	if b.Version != testValidVersion {
		t.Errorf("Version = %q, want %q", b.Version, testValidVersion)
	}

	if b.Author != testValidAuthor {
		t.Errorf("Author = %q, want %q", b.Author, testValidAuthor)
	}

	if len(b.Rules) != 3 {
		t.Fatalf("len(Rules) = %d, want 3", len(b.Rules))
	}

	// Verify each rule type parsed correctly.
	if b.Rules[0].Type != RuleTypeDLP {
		t.Errorf("Rules[0].Type = %q, want %q", b.Rules[0].Type, RuleTypeDLP)
	}

	if b.Rules[1].Type != RuleTypeInjection {
		t.Errorf("Rules[1].Type = %q, want %q", b.Rules[1].Type, RuleTypeInjection)
	}

	if b.Rules[2].Type != RuleTypeToolPoison {
		t.Errorf("Rules[2].Type = %q, want %q", b.Rules[2].Type, RuleTypeToolPoison)
	}

	// Verify tool-poison scan_field.
	if b.Rules[2].Pattern.ScanField != "description" {
		t.Errorf("Rules[2].Pattern.ScanField = %q, want %q", b.Rules[2].Pattern.ScanField, "description")
	}
}

func TestParseBundle_UnknownFieldTopLevel(t *testing.T) {
	t.Parallel()

	yaml := `format_version: 1
name: test-bundle
version: "2026.03.1"
author: Test
description: Test bundle
unknown_field: oops
rules: []
`
	_, err := ParseBundle([]byte(yaml))
	if err == nil {
		t.Fatal("expected error for unknown top-level field, got nil")
	}

	if !strings.Contains(err.Error(), "unknown") {
		t.Errorf("error %q should mention 'unknown'", err.Error())
	}
}

func TestParseBundle_UnknownFieldInRule(t *testing.T) {
	t.Parallel()

	yaml := `format_version: 1
name: test-bundle
version: "2026.03.1"
author: Test
description: Test bundle
rules:
  - id: test-rule-one
    type: dlp
    status: stable
    name: Test Rule
    description: A test rule
    severity: high
    confidence: high
    sneaky_field: gotcha
    pattern:
      regex: "test"
`
	_, err := ParseBundle([]byte(yaml))
	if err == nil {
		t.Fatal("expected error for unknown field in rule, got nil")
	}
}

func TestParseBundle_UnknownFieldInPattern(t *testing.T) {
	t.Parallel()

	yaml := `format_version: 1
name: test-bundle
version: "2026.03.1"
author: Test
description: Test bundle
rules:
  - id: test-rule-one
    type: dlp
    status: stable
    name: Test Rule
    description: A test rule
    severity: high
    confidence: high
    pattern:
      regex: "test"
      secret_bypass: true
`
	_, err := ParseBundle([]byte(yaml))
	if err == nil {
		t.Fatal("expected error for unknown field in pattern, got nil")
	}
}

func TestParseBundle_ValidationErrorRejectsInvalidBundle(t *testing.T) {
	t.Parallel()

	yaml := []byte(`format_version: 1
name: BadBundle
version: "2026.03.1"
author: Test
description: Test bundle
rules: []
`)

	_, err := ParseBundle(yaml)
	if err == nil {
		t.Fatal("expected invalid bundle to be rejected")
	}
	if !strings.Contains(err.Error(), "validate bundle") {
		t.Fatalf("ParseBundle error = %v, want validation failure", err)
	}
}

func TestValidateBundleName(t *testing.T) {
	t.Parallel()

	valid := []struct {
		name  string
		input string
	}{
		{"simple", "abc"},
		{"with hyphens", "my-cool-bundle"},
		{"min length", "abc"},
		{"digits", "bundle123"},
		{"all digits", "123"},
		{"max length 64", "a" + strings.Repeat("b", 62) + "c"},
	}

	for _, tc := range valid {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			t.Parallel()
			if err := ValidateBundleName(tc.input); err != nil {
				t.Errorf("ValidateBundleName(%q) unexpected error: %v", tc.input, err)
			}
		})
	}

	invalid := []struct {
		name  string
		input string
	}{
		{"uppercase", "MyBundle"},
		{"leading hyphen", "-bundle"},
		{"trailing hyphen", "bundle-"},
		{"too short one char", "a"},
		{"too short two chars", "ab"},
		{"too long 65", "a" + strings.Repeat("b", 63) + "c"},
		{"underscore", "my_bundle"},
		{"spaces", "my bundle"},
		{"empty", ""},
		{"dots", "my.bundle"},
		{"special chars", "my@bundle"},
		{"leading digit with hyphen end", "1-"},
	}

	for _, tc := range invalid {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			t.Parallel()
			if err := ValidateBundleName(tc.input); err == nil {
				t.Errorf("ValidateBundleName(%q) expected error, got nil", tc.input)
			}
		})
	}
}

func TestValidateRuleID(t *testing.T) {
	t.Parallel()

	valid := []struct {
		name  string
		input string
	}{
		{"simple", "abc"},
		{"with hyphens", "dlp-aws-key"},
		{"min length", "abc"},
		{"max length 96", "a" + strings.Repeat("b", 94) + "c"},
		{"digits only", "123"},
	}

	for _, tc := range valid {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			t.Parallel()
			if err := ValidateRuleID(tc.input); err != nil {
				t.Errorf("ValidateRuleID(%q) unexpected error: %v", tc.input, err)
			}
		})
	}

	invalid := []struct {
		name  string
		input string
	}{
		{"uppercase", "DLP-Key"},
		{"leading hyphen", "-rule"},
		{"trailing hyphen", "rule-"},
		{"too short", "ab"},
		{"too long 97", "a" + strings.Repeat("b", 95) + "c"},
		{"empty", ""},
		{"underscore", "my_rule"},
	}

	for _, tc := range invalid {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			t.Parallel()
			if err := ValidateRuleID(tc.input); err == nil {
				t.Errorf("ValidateRuleID(%q) expected error, got nil", tc.input)
			}
		})
	}
}

func TestValidate_FormatVersion(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		version int
		wantErr bool
	}{
		{"version 0 rejected", 0, true},
		{"version 1 accepted", 1, false},
		{"version 2 rejected", 2, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			b := &Bundle{
				FormatVersion: tc.version,
				Name:          testValidBundleName,
				Version:       testValidVersion,
				Author:        testValidAuthor,
				Description:   testValidDesc,
				Rules:         nil,
			}
			err := b.Validate()
			if (err != nil) != tc.wantErr {
				t.Errorf("Validate() error = %v, wantErr = %v", err, tc.wantErr)
			}
		})
	}
}

func TestValidate_DuplicateRuleIDs(t *testing.T) {
	t.Parallel()

	b := &Bundle{
		FormatVersion: 1,
		Name:          testValidBundleName,
		Version:       testValidVersion,
		Author:        testValidAuthor,
		Description:   testValidDesc,
		Rules: []Rule{
			{
				ID: "dlp-aws-key", Type: RuleTypeDLP, Status: StatusStable,
				Name: "Rule 1", Description: "First rule",
				Severity: severityHigh, Confidence: confidenceHigh,
				Pattern: RulePattern{Regex: "test1"},
			},
			{
				ID: "dlp-aws-key", Type: RuleTypeDLP, Status: StatusStable,
				Name: "Rule 2", Description: "Duplicate ID",
				Severity: severityHigh, Confidence: confidenceHigh,
				Pattern: RulePattern{Regex: "test2"},
			},
		},
	}

	err := b.Validate()
	if err == nil {
		t.Fatal("expected error for duplicate rule IDs, got nil")
	}

	if !strings.Contains(err.Error(), "duplicate") {
		t.Errorf("error %q should mention 'duplicate'", err.Error())
	}
}

func TestValidate_InvalidRegex(t *testing.T) {
	t.Parallel()

	b := &Bundle{
		FormatVersion: 1,
		Name:          testValidBundleName,
		Version:       testValidVersion,
		Author:        testValidAuthor,
		Description:   testValidDesc,
		Rules: []Rule{
			{
				ID: "bad-regex-rule", Type: RuleTypeDLP, Status: StatusStable,
				Name: "Bad Regex", Description: "Has invalid regex",
				Severity: severityHigh, Confidence: confidenceHigh,
				Pattern: RulePattern{Regex: "[invalid("},
			},
		},
	}

	err := b.Validate()
	if err == nil {
		t.Fatal("expected error for invalid regex, got nil")
	}

	if !strings.Contains(err.Error(), "regex") {
		t.Errorf("error %q should mention 'regex'", err.Error())
	}
}

func TestValidate_DLPValidator(t *testing.T) {
	base := Rule{
		ID: "dlp-account", Type: RuleTypeDLP, Status: StatusStable,
		Name: "Account", Description: "Detects an account number",
		Severity: severityHigh, Confidence: confidenceHigh,
		Pattern: RulePattern{Regex: `\d{9}`, Validator: config.ValidatorABA},
	}
	for _, tc := range []struct {
		name      string
		rule      Rule
		wantError string
	}{
		{name: "valid ABA", rule: base},
		{name: "unknown", rule: func() Rule { r := base; r.Pattern.Validator = "unknown"; return r }(), wantError: "invalid validator"},
		{name: "non-DLP", rule: func() Rule { r := base; r.Type = RuleTypeInjection; return r }(), wantError: "only valid for dlp"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bundle := &Bundle{FormatVersion: 1, Name: testValidBundleName, Version: testValidVersion, Author: testValidAuthor, Description: testValidDesc, Rules: []Rule{tc.rule}}
			err := bundle.Validate()
			if tc.wantError == "" && err != nil {
				t.Fatalf("Validate: %v", err)
			}
			if tc.wantError != "" && (err == nil || !strings.Contains(err.Error(), tc.wantError)) {
				t.Fatalf("error = %v, want %q", err, tc.wantError)
			}
		})
	}
}

func TestValidate_RegexTooLong(t *testing.T) {
	t.Parallel()

	longRegex := strings.Repeat("a", MaxRegexLength+1)

	b := &Bundle{
		FormatVersion: 1,
		Name:          testValidBundleName,
		Version:       testValidVersion,
		Author:        testValidAuthor,
		Description:   testValidDesc,
		Rules: []Rule{
			{
				ID: "long-regex-rule", Type: RuleTypeDLP, Status: StatusStable,
				Name: "Long Regex", Description: "Regex exceeds max length",
				Severity: severityHigh, Confidence: confidenceHigh,
				Pattern: RulePattern{Regex: longRegex},
			},
		},
	}

	err := b.Validate()
	if err == nil {
		t.Fatal("expected error for regex exceeding max length, got nil")
	}

	if !strings.Contains(err.Error(), "regex") {
		t.Errorf("error %q should mention 'regex'", err.Error())
	}
}

func TestValidate_TooManyRules(t *testing.T) {
	t.Parallel()

	rules := make([]Rule, MaxRuleCount+1)
	for i := range rules {
		// Each rule ID must be unique and 3-96 chars lowercase alphanumeric + hyphens.
		rules[i] = Rule{
			ID: fmt.Sprintf("rule-%06d", i), Type: RuleTypeDLP, Status: StatusStable,
			Name: "Rule", Description: "A rule",
			Severity: severityHigh, Confidence: confidenceHigh,
			Pattern: RulePattern{Regex: "test"},
		}
	}

	b := &Bundle{
		FormatVersion: 1,
		Name:          testValidBundleName,
		Version:       testValidVersion,
		Author:        testValidAuthor,
		Description:   testValidDesc,
		Rules:         rules,
	}

	err := b.Validate()
	if err == nil {
		t.Fatal("expected error for too many rules, got nil")
	}

	if !strings.Contains(err.Error(), "rules") {
		t.Errorf("error %q should mention 'rules'", err.Error())
	}
}

func TestValidate_InvalidType(t *testing.T) {
	t.Parallel()

	b := &Bundle{
		FormatVersion: 1,
		Name:          testValidBundleName,
		Version:       testValidVersion,
		Author:        testValidAuthor,
		Description:   testValidDesc,
		Rules: []Rule{
			{
				ID: "bad-type-rule", Type: "unknown-type", Status: StatusStable,
				Name: "Bad Type", Description: "Has invalid type",
				Severity: severityHigh, Confidence: confidenceHigh,
				Pattern: RulePattern{Regex: "test"},
			},
		},
	}

	err := b.Validate()
	if err == nil {
		t.Fatal("expected error for invalid type, got nil")
	}
}

func TestValidate_InvalidStatus(t *testing.T) {
	t.Parallel()

	b := &Bundle{
		FormatVersion: 1,
		Name:          testValidBundleName,
		Version:       testValidVersion,
		Author:        testValidAuthor,
		Description:   testValidDesc,
		Rules: []Rule{
			{
				ID: "bad-status-rule", Type: RuleTypeDLP, Status: "invalid",
				Name: "Bad Status", Description: "Has invalid status",
				Severity: severityHigh, Confidence: confidenceHigh,
				Pattern: RulePattern{Regex: "test"},
			},
		},
	}

	err := b.Validate()
	if err == nil {
		t.Fatal("expected error for invalid status, got nil")
	}
}

func TestValidate_InvalidSeverity(t *testing.T) {
	t.Parallel()

	b := &Bundle{
		FormatVersion: 1,
		Name:          testValidBundleName,
		Version:       testValidVersion,
		Author:        testValidAuthor,
		Description:   testValidDesc,
		Rules: []Rule{
			{
				ID: "bad-severity-rule", Type: RuleTypeDLP, Status: StatusStable,
				Name: "Bad Severity", Description: "Has invalid severity",
				Severity: "extreme", Confidence: confidenceHigh,
				Pattern: RulePattern{Regex: "test"},
			},
		},
	}

	err := b.Validate()
	if err == nil {
		t.Fatal("expected error for invalid severity, got nil")
	}
}

func TestValidate_InvalidConfidence(t *testing.T) {
	t.Parallel()

	b := &Bundle{
		FormatVersion: 1,
		Name:          testValidBundleName,
		Version:       testValidVersion,
		Author:        testValidAuthor,
		Description:   testValidDesc,
		Rules: []Rule{
			{
				ID: "bad-confidence-rule", Type: RuleTypeDLP, Status: StatusStable,
				Name: "Bad Confidence", Description: "Has invalid confidence",
				Severity: severityHigh, Confidence: "uncertain",
				Pattern: RulePattern{Regex: "test"},
			},
		},
	}

	err := b.Validate()
	if err == nil {
		t.Fatal("expected error for invalid confidence, got nil")
	}
}

func TestValidate_MissingRequiredFields(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		rule Rule
	}{
		{"missing id", Rule{
			Type: RuleTypeDLP, Status: StatusStable,
			Name: "Test", Description: "Test",
			Severity: severityHigh, Confidence: confidenceHigh,
			Pattern: RulePattern{Regex: "test"},
		}},
		{"missing type", Rule{
			ID: "test-rule-aaa", Status: StatusStable,
			Name: "Test", Description: "Test",
			Severity: severityHigh, Confidence: confidenceHigh,
			Pattern: RulePattern{Regex: "test"},
		}},
		{"missing name", Rule{
			ID: "test-rule-bbb", Type: RuleTypeDLP, Status: StatusStable,
			Description: "Test",
			Severity:    severityHigh, Confidence: confidenceHigh,
			Pattern: RulePattern{Regex: "test"},
		}},
		{"missing description", Rule{
			ID: "test-rule-ccc", Type: RuleTypeDLP, Status: StatusStable,
			Name:     "Test",
			Severity: severityHigh, Confidence: confidenceHigh,
			Pattern: RulePattern{Regex: "test"},
		}},
		{"missing status", Rule{
			ID: "test-rule-ddd", Type: RuleTypeDLP,
			Name: "Test", Description: "Test",
			Severity: severityHigh, Confidence: confidenceHigh,
			Pattern: RulePattern{Regex: "test"},
		}},
		{"missing severity", Rule{
			ID: "test-rule-eee", Type: RuleTypeDLP, Status: StatusStable,
			Name: "Test", Description: "Test",
			Confidence: confidenceHigh,
			Pattern:    RulePattern{Regex: "test"},
		}},
		{"missing confidence", Rule{
			ID: "test-rule-fff", Type: RuleTypeDLP, Status: StatusStable,
			Name: "Test", Description: "Test",
			Severity: severityHigh,
			Pattern:  RulePattern{Regex: "test"},
		}},
		{"missing regex", Rule{
			ID: "test-rule-ggg", Type: RuleTypeDLP, Status: StatusStable,
			Name: "Test", Description: "Test",
			Severity: severityHigh, Confidence: confidenceHigh,
			Pattern: RulePattern{},
		}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			b := &Bundle{
				FormatVersion: 1,
				Name:          testValidBundleName,
				Version:       testValidVersion,
				Author:        testValidAuthor,
				Description:   testValidDesc,
				Rules:         []Rule{tc.rule},
			}
			err := b.Validate()
			if err == nil {
				t.Errorf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestValidate_MissingBundleFields(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		bundle Bundle
	}{
		{"missing author", Bundle{
			FormatVersion: 1, Name: testValidBundleName,
			Version: testValidVersion, Description: testValidDesc,
		}},
		{"missing description", Bundle{
			FormatVersion: 1, Name: testValidBundleName,
			Version: testValidVersion, Author: testValidAuthor,
		}},
		{"missing version", Bundle{
			FormatVersion: 1, Name: testValidBundleName,
			Author: testValidAuthor, Description: testValidDesc,
		}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := tc.bundle.Validate()
			if err == nil {
				t.Errorf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestValidate_ScanFieldToolPoison(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		scanField string
		wantErr   bool
	}{
		{"description explicit", "description", false},
		{"name explicit", "name", false},
		{"empty defaults to description", "", false},
		{"invalid scan_field", "body", true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			b := &Bundle{
				FormatVersion: 1,
				Name:          testValidBundleName,
				Version:       testValidVersion,
				Author:        testValidAuthor,
				Description:   testValidDesc,
				Rules: []Rule{
					{
						ID: "tool-poison-test", Type: RuleTypeToolPoison, Status: StatusStable,
						Name: "Test", Description: "Test rule",
						Severity: severityHigh, Confidence: confidenceHigh,
						Pattern: RulePattern{Regex: "test", ScanField: tc.scanField},
					},
				},
			}

			err := b.Validate()
			if (err != nil) != tc.wantErr {
				t.Errorf("Validate() error = %v, wantErr = %v", err, tc.wantErr)
			}
		})
	}
}

func TestNamespacedID(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		bundleName string
		ruleID     string
		want       string
	}{
		{"basic", "community", "dlp-aws-key", "community:dlp-aws-key"},
		{"hyphens", "my-bundle", "my-rule", "my-bundle:my-rule"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := NamespacedID(tc.bundleName, tc.ruleID)
			if got != tc.want {
				t.Errorf("NamespacedID(%q, %q) = %q, want %q", tc.bundleName, tc.ruleID, got, tc.want)
			}
		})
	}
}

func TestCheckMinPipelock(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		minVersion string
		curVersion string
		wantErr    bool
	}{
		{"empty min always ok", "", "1.3.0", false},
		{"exact match", "1.3.0", "1.3.0", false},
		{"current exceeds min", "1.2.0", "1.3.0", false},
		{"current below min", "1.4.0", "1.3.0", true},
		{"main build meets the last release", "3.9.0", "3.9.1-snapshot.2553.gc3d9b71a6fc9", false},
		{"largest main build version is readable", "3.9.0", "3.9.9223372036854775807-snapshot.2553.gc3d9b71a6fc9", false},
		{"main build is below the next release", "3.9.1", "3.9.1-snapshot.2553.gc3d9b71a6fc9", true},
		{"major below", "2.0.0", "1.3.0", true},
		{"major above", "1.0.0", "2.0.0", false},
		{"pre-release current below final min", "1.3.0", "1.3.0-alpha1", true},
		{"final current exceeds pre-release min", "1.3.0-beta", "1.3.0", false},
		{"build metadata stripped from current", "1.3.0", "1.3.0+incompatible", false},
		{"build metadata stripped from min", "1.3.0+metadata", "1.3.0", false},
		{"Go pseudo-version below normal release", "1.0.0", "0.0.0-20260709120000-abcdefabcdef", true},
		{"patch comparison", "1.3.1", "1.3.0", true},
		{"patch meets", "1.3.0", "1.3.1", false},
		{"prerelease below final min", "1.3.0", "1.3.0-beta.1", true},
		{"prerelease meets same prerelease min", "1.3.0-beta.1", "1.3.0-beta.1", false},
		{"prerelease numeric ordering below", "1.3.0-beta.10", "1.3.0-beta.2", true},
		{"prerelease numeric ordering above", "1.3.0-beta.2", "1.3.0-beta.10", false},
		// A non-semver CURRENT version is a development build (git describe,
		// source build, unset) with no orderable release number. CheckMinPipelock
		// returns ErrUnverifiableVersion for the loader to warn and load; it does
		// not turn that unknown into a successful semantic comparison.
		{"git-describe current signals warning", "3.0.0", "2-147-gf1c242a0", true},
		{"tag-distance git-describe current signals warning", "3.0.0", "2.0.0-147-gf1c242a0", true},
		{"unknown source-build current signals warning", "3.0.0", "0.0.0-dev.unknown", true},
		{"dirty unknown source-build current signals warning", "3.0.0", "0.0.0-dev.unknown.dirty", true},
		{"detailed source-build current signals warning", "3.0.0", "0.0.0-dev.20260721.g680cd0614d2e", true},
		{"dirty source-build current signals warning", "3.0.0", "0.0.0-dev.20260721.g680cd0614d2e.dirty", true},
		{"unknown-date source-build current signals warning", "3.0.0", "0.0.0-dev.unknown-date.g680cd0614d2e", true},
		{"go-install devel current signals warning", "3.0.0", "devel", true},
		{"empty current signals warning", "3.0.0", "", true},

		// A git-describe --dirty build AT AN EXACT TAG reports <tag>-dirty.
		// Semver orders a prerelease below its release, so before the marker
		// was stripped a build of the required release refused its own bundle.
		{"dirty exact tag meets its own version", "2.3.0", "2.3.0-dirty", false},
		{"dirty exact tag above min", "2.0.0", "2.3.0-dirty", false},
		{"dirty exact tag still below a higher min", "3.0.0", "2.3.0-dirty", true},
		{"source-build dot dirty stays dev", "3.0.0", "0.0.0-dev.unknown.dirty", true},
		{"malformed dot dirty stays malformed", "1.0.0", "1.0.0.dirty", true},
		{"repeated dirty remains prerelease below final", "1.0.0", "1.0.0-dirty-dirty", true},
		{"prerelease ending dirty remains below final", "1.0.0", "1.0.0-alpha.dirty", true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := CheckMinPipelock(tc.minVersion, tc.curVersion, false)
			if (err != nil) != tc.wantErr {
				t.Errorf("CheckMinPipelock(%q, %q) error = %v, wantErr = %v",
					tc.minVersion, tc.curVersion, err, tc.wantErr)
			}
		})
	}
}

func TestCompareReleaseVersions(t *testing.T) {
	for _, tc := range []struct {
		a, b  string
		order int
		ok    bool
	}{
		{"3.9.1-preview.1", "v3.9.1", -1, true},
		{"v3.9.1", "3.9.1-rc.1", 1, true},
		{"v3.9.1", "3.9.1", 0, true},
		{"3.9.1-rc.2-dirty", "3.9.1-rc.2", 0, true},
		{"v3.9.0-5-gabc1234", "v3.9.0", 0, false},
		{"v3.9.0", "v3.9.0-5-gabc1234", 0, false},
		{"0.0.0-dev.unknown", "v3.9.0", 0, false},
		{"", "v3.9.0", 0, false},
		{"v3.9", "v3.9.0", 0, false},
		{"3.9.1-preview.1", "v3.9.1-", 0, false},
		{"3.9.1-", "v3.9.1", 0, false},
		{"3.9.1-a.1", "v3.9.1-a..b", 0, false},
		{"3.9.1-alpha.1", "v3.9.1-bad space", 0, false},
		{"3.9.1-preview.1", "v3.9.1+", 0, false},
		{"03.9.1", "3.9.1", 0, false},
		{"3.9.1-rc.01", "3.9.1-rc.1", 0, false},
		{"3.9.1-rc.99999999999999999999", "3.9.1-rc.100000000000000000000", -1, true},
		// CI's main builds, named by scripts/snapshot_version.py.
		{"3.9.1-snapshot.2553.gc3d9b71a6fc9", "3.9.1-snapshot.999.gffffffffffff", 1, true},
		{"3.9.1-snapshot.2553.gc3d9b71a6fc9", "3.9.1-rc.20261230.2", 1, true},
		{"3.9.1-snapshot.2553.gc3d9b71a6fc9", "3.9.0", 1, true},
		{"3.9.1-snapshot.2553.gc3d9b71a6fc9", "3.9.1", -1, true},
	} {
		order, ok := CompareReleaseVersions(tc.a, tc.b)
		if order != tc.order || ok != tc.ok {
			t.Errorf("CompareReleaseVersions(%q, %q) = %d, %v, want %d, %v", tc.a, tc.b, order, ok, tc.order, tc.ok)
		}
	}
}

func TestCheckMinPipelock_InvalidVersions(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		minVersion string
		curVersion string
	}{
		// A malformed min_pipelock (bundle-authored) errors. A malformed CURRENT
		// version that is NOT a recognized development build (git-describe, -dev,
		// devel, unset) now also fails closed: a mis-stamped binary must not be
		// treated as newest and silently load bundles requiring a newer Pipelock.
		// Recognized dev builds return the separate unverifiable signal — see TestCheckMinPipelock.
		{"invalid min", "abc", "1.3.0"},
		{"both invalid falls to min", "abc", "def"},
		{"malformed current fails closed", "1.3.0", "abc"},
		{"unrecognized current fails closed", "1.3.0", "not-a-version"},
		{"pseudo-version zero base below min", "3.0.0", "v0.0.0-20260101000000-abcdef123456"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := CheckMinPipelock(tc.minVersion, tc.curVersion, false)
			if err == nil {
				t.Errorf("CheckMinPipelock(%q, %q) expected error for invalid version, got nil",
					tc.minVersion, tc.curVersion)
			}
		})
	}
}

func TestTestedThroughPipelockWarning(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		testedThrough string
		current       string
		wantWarning   bool
		wantErr       bool
	}{
		{name: "omitted", current: "1.3.0"},
		{name: "exact ceiling", testedThrough: "1.3.0", current: "1.3.0"},
		{name: "newer binary warns", testedThrough: "1.3.0", current: "1.4.0", wantWarning: true},
		{name: "development build is not ordered", testedThrough: "1.3.0", current: "devel"},
		{name: "malformed current version is not ordered", testedThrough: "1.3.0", current: "not-a-version"},
		{name: "arbitrary-size release exact ceiling", testedThrough: "18446744073709551616.0.0", current: "18446744073709551616.0.0+build.7"},
		{name: "arbitrary-size prerelease current warns", testedThrough: "1.0.0-99999999999999999999", current: "1.0.0-100000000000000000000", wantWarning: true},
		{name: "arbitrary-size prerelease build metadata does not change ordering", testedThrough: "1.0.0-100000000000000000000", current: "1.0.0-99999999999999999999+build.7"},
		{name: "malformed ceiling fails", testedThrough: "01.3.0", current: "1.4.0", wantErr: true},
		{name: "leading zero prerelease fails", testedThrough: "1.3.0-01", current: "1.4.0", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			warning, err := TestedThroughPipelockWarning(tc.testedThrough, tc.current)
			if (err != nil) != tc.wantErr {
				t.Fatalf("TestedThroughPipelockWarning(%q, %q) error = %v, wantErr = %v", tc.testedThrough, tc.current, err, tc.wantErr)
			}
			if (warning != "") != tc.wantWarning {
				t.Fatalf("TestedThroughPipelockWarning(%q, %q) warning = %q, wantWarning = %v", tc.testedThrough, tc.current, warning, tc.wantWarning)
			}
		})
	}
}

func TestCompareStrictSemverVersion(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		a    string
		b    string
		want int
	}{
		{name: "major", a: "2.0.0", b: "1.99.99", want: 1},
		{name: "minor", a: "1.2.0", b: "1.1.99", want: 1},
		{name: "patch", a: "1.1.2", b: "1.1.1", want: 1},
		{name: "release follows prerelease", a: "1.0.0", b: "1.0.0-preview.1", want: 1},
		{name: "prerelease precedes release", a: "1.0.0-preview.1", b: "1.0.0", want: -1},
		{name: "equal identifier continues", a: "1.0.0-preview.1", b: "1.0.0-preview.2", want: -1},
		{name: "numeric prerelease", a: "1.0.0-2", b: "1.0.0-10", want: -1},
		{name: "numeric precedes text", a: "1.0.0-1", b: "1.0.0-alpha", want: -1},
		{name: "text follows numeric", a: "1.0.0-alpha", b: "1.0.0-1", want: 1},
		{name: "text lexical", a: "1.0.0-beta", b: "1.0.0-alpha", want: 1},
		{name: "longer prerelease wins after shared prefix", a: "1.0.0-alpha.1", b: "1.0.0-alpha", want: 1},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a, err := parseStrictSemverVersion(tc.a)
			if err != nil {
				t.Fatal(err)
			}
			b, err := parseStrictSemverVersion(tc.b)
			if err != nil {
				t.Fatal(err)
			}
			if got := compareStrictSemverVersion(a, b); got != tc.want {
				t.Fatalf("compareStrictSemverVersion(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
			}
		})
	}
}

func TestValidate_TestedThroughPipelockMalformed(t *testing.T) {
	t.Parallel()

	b := &Bundle{
		FormatVersion:         1,
		Name:                  testValidBundleName,
		Version:               testValidVersion,
		Author:                testValidAuthor,
		Description:           testValidDesc,
		TestedThroughPipelock: "1.2",
		Rules:                 []Rule{testDLPRule("tested-through-001", confidenceHigh, StatusStable)},
	}
	if err := b.Validate(); err == nil || !strings.Contains(err.Error(), "tested_through_pipelock") {
		t.Fatalf("Validate() error = %v, want tested_through_pipelock validation error", err)
	}
}

func TestValidate_AllSeverities(t *testing.T) {
	t.Parallel()

	validSeverities := []string{severityCritical, severityHigh, severityMedium, severityLow}

	for _, sev := range validSeverities {
		t.Run("severity/"+sev, func(t *testing.T) {
			t.Parallel()

			b := &Bundle{
				FormatVersion: 1,
				Name:          testValidBundleName,
				Version:       testValidVersion,
				Author:        testValidAuthor,
				Description:   testValidDesc,
				Rules: []Rule{
					{
						ID: "severity-test", Type: RuleTypeDLP, Status: StatusStable,
						Name: "Test", Description: "Test",
						Severity: sev, Confidence: confidenceHigh,
						Pattern: RulePattern{Regex: "test"},
					},
				},
			}
			if err := b.Validate(); err != nil {
				t.Errorf("Validate() with severity %q: %v", sev, err)
			}
		})
	}
}

func TestValidate_AllStatuses(t *testing.T) {
	t.Parallel()

	allStatuses := []string{StatusExperimental, StatusStable, StatusDeprecated}

	for _, s := range allStatuses {
		t.Run("status/"+s, func(t *testing.T) {
			t.Parallel()

			b := &Bundle{
				FormatVersion: 1,
				Name:          testValidBundleName,
				Version:       testValidVersion,
				Author:        testValidAuthor,
				Description:   testValidDesc,
				Rules: []Rule{
					{
						ID: "status-test", Type: RuleTypeDLP, Status: s,
						Name: "Test", Description: "Test",
						Severity: severityHigh, Confidence: confidenceHigh,
						Pattern: RulePattern{Regex: "test"},
					},
				},
			}
			if err := b.Validate(); err != nil {
				t.Errorf("Validate() with status %q: %v", s, err)
			}
		})
	}
}

func TestValidate_AllConfidences(t *testing.T) {
	t.Parallel()

	allConfidences := []string{confidenceHigh, confidenceMedium, confidenceLow}

	for _, c := range allConfidences {
		t.Run("confidence/"+c, func(t *testing.T) {
			t.Parallel()

			b := &Bundle{
				FormatVersion: 1,
				Name:          testValidBundleName,
				Version:       testValidVersion,
				Author:        testValidAuthor,
				Description:   testValidDesc,
				Rules: []Rule{
					{
						ID: "confidence-test", Type: RuleTypeDLP, Status: StatusStable,
						Name: "Test", Description: "Test",
						Severity: severityHigh, Confidence: c,
						Pattern: RulePattern{Regex: "test"},
					},
				},
			}
			if err := b.Validate(); err != nil {
				t.Errorf("Validate() with confidence %q: %v", c, err)
			}
		})
	}
}

func TestValidate_ScanFieldOnNonToolPoison(t *testing.T) {
	t.Parallel()

	// scan_field on DLP type should be ignored (no error).
	b := &Bundle{
		FormatVersion: 1,
		Name:          testValidBundleName,
		Version:       testValidVersion,
		Author:        testValidAuthor,
		Description:   testValidDesc,
		Rules: []Rule{
			{
				ID: "dlp-with-scanfield", Type: RuleTypeDLP, Status: StatusStable,
				Name: "Test", Description: "Test",
				Severity: severityHigh, Confidence: confidenceHigh,
				Pattern: RulePattern{Regex: "test", ScanField: "name"},
			},
		},
	}

	// scan_field must be rejected on non-tool-poison rules to catch authoring mistakes.
	err := b.Validate()
	if err == nil {
		t.Error("Validate() should reject scan_field on DLP rules")
	}
}

func TestParseBundle_EmptyRules(t *testing.T) {
	t.Parallel()

	yaml := `format_version: 1
name: empty-rules
version: "2026.03.1"
author: Test
description: An empty bundle
rules: []
`
	b, err := ParseBundle([]byte(yaml))
	if err != nil {
		t.Fatalf("ParseBundle() unexpected error: %v", err)
	}

	if len(b.Rules) != 0 {
		t.Errorf("len(Rules) = %d, want 0", len(b.Rules))
	}
}

func TestValidate_InvalidCalVer(t *testing.T) {
	t.Parallel()

	b := &Bundle{
		FormatVersion: 1,
		Name:          testValidBundleName,
		Version:       "not-a-version",
		Author:        testValidAuthor,
		Description:   testValidDesc,
	}

	err := b.Validate()
	if err == nil {
		t.Fatal("expected error for invalid CalVer version, got nil")
	}

	if !strings.Contains(err.Error(), "version") {
		t.Errorf("error %q should mention 'version'", err.Error())
	}
}

func TestValidate_V2Bundle_Valid(t *testing.T) {
	t.Parallel()

	b := &Bundle{
		FormatVersion:    2,
		Name:             testValidBundleName,
		Version:          testValidVersion,
		Author:           testValidAuthor,
		Description:      testValidDesc,
		Tier:             TierStandard,
		MonotonicVersion: 1,
		PublishedAt:      "2026-04-01T00:00:00Z",
		ExpiresAt:        "2026-06-01T00:00:00Z",
		KeyID:            "sha256:test-key",
		Rules: []Rule{
			{
				ID: "test-001", Type: RuleTypeDLP, Status: StatusStable,
				Name: "Test", Description: "Test rule",
				Severity: severityHigh, Confidence: confidenceHigh,
				Pattern: RulePattern{Regex: "test"},
			},
		},
	}

	if err := b.Validate(); err != nil {
		t.Errorf("valid v2 bundle should pass: %v", err)
	}
}

func TestValidate_V2Bundle_MissingTier(t *testing.T) {
	t.Parallel()

	b := &Bundle{
		FormatVersion:    2,
		Name:             testValidBundleName,
		Version:          testValidVersion,
		Author:           testValidAuthor,
		Description:      testValidDesc,
		MonotonicVersion: 1,
		PublishedAt:      "2026-04-01T00:00:00Z",
		ExpiresAt:        "2026-06-01T00:00:00Z",
		KeyID:            "sha256:test-key",
	}

	err := b.Validate()
	if err == nil {
		t.Fatal("expected error for missing tier")
	}
	if !strings.Contains(err.Error(), "tier") {
		t.Errorf("error %q should mention tier", err.Error())
	}
}

func TestValidate_V2Bundle_InvalidTier(t *testing.T) {
	t.Parallel()

	b := &Bundle{
		FormatVersion:    2,
		Name:             testValidBundleName,
		Version:          testValidVersion,
		Author:           testValidAuthor,
		Description:      testValidDesc,
		Tier:             "enterprise",
		MonotonicVersion: 1,
		PublishedAt:      "2026-04-01T00:00:00Z",
		ExpiresAt:        "2026-06-01T00:00:00Z",
		KeyID:            "sha256:test-key",
	}

	err := b.Validate()
	if err == nil {
		t.Fatal("expected error for invalid tier")
	}
	if !strings.Contains(err.Error(), "tier") {
		t.Errorf("error %q should mention tier", err.Error())
	}
}

func TestValidate_V2Bundle_ZeroMonotonicVersion(t *testing.T) {
	t.Parallel()

	b := &Bundle{
		FormatVersion: 2,
		Name:          testValidBundleName,
		Version:       testValidVersion,
		Author:        testValidAuthor,
		Description:   testValidDesc,
		Tier:          TierStandard,
		PublishedAt:   "2026-04-01T00:00:00Z",
		ExpiresAt:     "2026-06-01T00:00:00Z",
		KeyID:         "sha256:test-key",
	}

	err := b.Validate()
	if err == nil {
		t.Fatal("expected error for zero monotonic_version")
	}
	if !strings.Contains(err.Error(), "monotonic_version") {
		t.Errorf("error %q should mention monotonic_version", err.Error())
	}
}

func TestValidate_V2Bundle_InvalidTimestamp(t *testing.T) {
	t.Parallel()

	b := &Bundle{
		FormatVersion:    2,
		Name:             testValidBundleName,
		Version:          testValidVersion,
		Author:           testValidAuthor,
		Description:      testValidDesc,
		Tier:             TierCommunity,
		MonotonicVersion: 1,
		PublishedAt:      "not-a-date",
		ExpiresAt:        "2026-06-01T00:00:00Z",
		KeyID:            "sha256:test-key",
	}

	err := b.Validate()
	if err == nil {
		t.Fatal("expected error for invalid published_at timestamp")
	}
}

func TestValidate_V2Bundle_MissingKeyID(t *testing.T) {
	t.Parallel()

	b := &Bundle{
		FormatVersion:    2,
		Name:             testValidBundleName,
		Version:          testValidVersion,
		Author:           testValidAuthor,
		Description:      testValidDesc,
		Tier:             TierPro,
		MonotonicVersion: 1,
		PublishedAt:      "2026-04-01T00:00:00Z",
		ExpiresAt:        "2026-06-01T00:00:00Z",
	}

	err := b.Validate()
	if err == nil {
		t.Fatal("expected error for missing key_id")
	}
}

func TestValidate_V1Bundle_IgnoresV2Fields(t *testing.T) {
	t.Parallel()

	// V1 bundles should pass even without v2 fields.
	b := &Bundle{
		FormatVersion: 1,
		Name:          testValidBundleName,
		Version:       testValidVersion,
		Author:        testValidAuthor,
		Description:   testValidDesc,
		Rules: []Rule{
			{
				ID: "test-001", Type: RuleTypeDLP, Status: StatusStable,
				Name: "Test", Description: "Test rule",
				Severity: severityHigh, Confidence: confidenceHigh,
				Pattern: RulePattern{Regex: "test"},
			},
		},
	}

	if err := b.Validate(); err != nil {
		t.Errorf("v1 bundle without v2 fields should pass: %v", err)
	}
}

func TestCheckRequiredFeatures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		features []string
		wantErr  string
	}{
		{
			name:     "empty features",
			features: nil,
		},
		{
			name:     "single known feature",
			features: []string{"dlp"},
		},
		{
			name:     "multiple known features",
			features: []string{"dlp", "injection", "checksum", "encoding_aware"},
		},
		{
			name:     "all known features",
			features: []string{"dlp", "injection", "tool_poison", "chain", "ssrf", "response", "encoding_aware", "checksum"},
		},
		{
			name:     "unknown feature",
			features: []string{"quantum_crypto"},
			wantErr:  "unknown feature",
		},
		{
			name:     "one known one unknown",
			features: []string{"dlp", "neural_scan"},
			wantErr:  "unknown feature",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := CheckRequiredFeatures(tt.features)
			if tt.wantErr != "" {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tt.wantErr)
				}
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("error %q should contain %q", err.Error(), tt.wantErr)
				}
			} else if err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

func TestValidate_V2Bundle_InvalidFeatureName(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		features []string
		wantErr  bool
	}{
		{name: "valid feature", features: []string{"dlp"}, wantErr: false},
		{name: "valid underscore", features: []string{"encoding_aware"}, wantErr: false},
		{name: "empty string", features: []string{""}, wantErr: true},
		{name: "uppercase", features: []string{"DLP"}, wantErr: true},
		{name: "spaces", features: []string{"my feature"}, wantErr: true},
		{name: "special chars", features: []string{"dlp-v2"}, wantErr: true},
		{name: "starts with number", features: []string{"2fast"}, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b := &Bundle{
				FormatVersion:    2,
				Name:             testValidBundleName,
				Version:          testValidVersion,
				Author:           testValidAuthor,
				Description:      testValidDesc,
				Tier:             TierStandard,
				MonotonicVersion: 1,
				PublishedAt:      "2026-04-01T00:00:00Z",
				ExpiresAt:        "2026-06-01T00:00:00Z",
				KeyID:            "sha256:test-key",
				RequiredFeatures: tt.features,
				Rules: []Rule{
					{
						ID: "test-001", Type: RuleTypeDLP, Status: StatusStable,
						Name: "Test", Description: "Test rule",
						Severity: severityHigh, Confidence: confidenceHigh,
						Pattern: RulePattern{Regex: "test"},
					},
				},
			}
			err := b.Validate()
			if tt.wantErr && err == nil {
				t.Fatal("expected validation error, got nil")
			}
			if !tt.wantErr && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

func TestParseBundle_ValidationRejectsMissingRequiredFields(t *testing.T) {
	t.Parallel()

	// A near-empty bundle (only format_version, no name/version/author/rules)
	// must fail validation, not parse into a tolerated zero-value bundle.
	_, err := ParseBundle([]byte("format_version: 1\n"))
	if err == nil {
		t.Fatal("expected a bundle missing required fields to be rejected")
	}
	if !strings.Contains(err.Error(), "validate bundle") {
		t.Fatalf("ParseBundle error = %v, want validation failure", err)
	}
}

// TestCheckMinPipelock_UnversionedSettingKeepsTheUnknownSignal proves the
// verdict keeps returning ErrUnverifiableVersion regardless of the loader setting. The
// loader, not the verdict, decides whether to load with a warning; the CheckMinPipelock
// wrapper applies the caller-side allowUnversioned contract (see the contract test).
func TestCheckMinPipelock_UnversionedSettingKeepsTheUnknownSignal(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		minVersion string
		curVersion string
		allow      bool
		wantErr    bool
	}{
		{"source build strict opt-in signals unknown", "3.0.0", "0.0.0-dev.unknown", false, true},
		{"source build warning setting signals unknown", "3.0.0", "0.0.0-dev.unknown", true, true},
		{"devel strict opt-in signals unknown", "3.0.0", "devel", false, true},
		{"devel warning setting signals unknown", "3.0.0", "devel", true, true},
		{"unset strict opt-in signals unknown", "3.0.0", "", false, true},
		{"unset warning setting signals unknown", "3.0.0", "", true, true},

		// The override only covers the unprovable-version case.
		{"real release below min still refused with override", "3.0.0", "2.9.0", true, true},
		{"malformed version still fails closed with override", "3.0.0", "not-a-version", true, true},

		// No requirement means nothing to verify, override irrelevant.
		{"no min requirement ok without override", "", "0.0.0-dev.unknown", false, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := CheckMinPipelockVerdict(tc.minVersion, tc.curVersion)
			if (err != nil) != tc.wantErr {
				t.Errorf("CheckMinPipelock(%q, %q, allow=%v) error = %v, wantErr = %v",
					tc.minVersion, tc.curVersion, tc.allow, err, tc.wantErr)
			}
		})
	}
}

// TestCheckMinPipelock_UnverifiableVersionNamesTheGate keeps the warning
// signal actionable for the loader and CLI.
func TestCheckMinPipelock_UnverifiableVersionNamesTheGate(t *testing.T) {
	t.Parallel()

	err := CheckMinPipelock("3.0.0", "0.0.0-dev.unknown", false)
	if err == nil {
		t.Fatal("expected an unverifiable-version signal")
	}
	for _, want := range []string{"released version", "3.0.0"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal does not mention %q: %v", want, err)
		}
	}
}

// The wrapper keeps the contract callers outside the loader depend on: an unprovable running
// version is accepted only when the caller allows it, and every genuine failure still refuses.
// Fleet policy delivery passes allowUnversioned=true so a development follower keeps applying
// policy; a wrapper that ignored the flag refused it, which is the regression this pins.
func TestCheckMinPipelock_AllowUnversionedContract(t *testing.T) {
	tests := []struct {
		name             string
		current          string
		allowUnversioned bool
		wantErr          bool
		wantUnverifiable bool
	}{
		{"dev version accepted when allowed", "0.0.0-dev.unknown", true, false, false},
		{"dev version refused when not allowed", "0.0.0-dev.unknown", false, true, true},
		{"released below minimum refused even when allowed", "2.0.0", true, true, false},
		{"released at minimum accepted", "3.0.0", false, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckMinPipelock("3.0.0", tt.current, tt.allowUnversioned)
			if (err != nil) != tt.wantErr {
				t.Fatalf("CheckMinPipelock(%q, allow=%v) err=%v want error=%v", tt.current, tt.allowUnversioned, err, tt.wantErr)
			}
			if errors.Is(err, ErrUnverifiableVersion) != tt.wantUnverifiable {
				t.Fatalf("unverifiable sentinel mismatch: err=%v want unverifiable=%v", err, tt.wantUnverifiable)
			}
		})
	}
}

// A strict caller exposes this error directly (or wraps it), so restoring the
// allowUnversioned wrapper must preserve the actionable text that callers saw
// before the loader gained its separate raw verdict path.
func TestCheckMinPipelock_UnverifiableStrictRefusalPreservesCallerMessage(t *testing.T) {
	t.Parallel()

	err := CheckMinPipelock("3.0.0", "0.0.0-dev.unknown", false)
	if !errors.Is(err, ErrUnverifiableVersion) {
		t.Fatalf("errors.Is(err, ErrUnverifiableVersion) = false (err = %v)", err)
	}
	const want = "check min pipelock: this build does not report a released version (\"0.0.0-dev.unknown\"), so the bundle requirement min_pipelock \"3.0.0\" cannot be verified; install a released binary, or set rules.allow_unversioned_bundle_load: true to load it unverified"
	if got := err.Error(); got != want {
		t.Fatalf("strict refusal = %q, want %q", got, want)
	}
}
