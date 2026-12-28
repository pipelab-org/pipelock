// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestTaintFormFieldsYAML(t *testing.T) {
	const action = "scope: action, action_match: 'publish:post:https://api.vendor.example/token'"
	expiry := ", expires_at: '" + time.Now().UTC().Add(24*time.Hour).Format(time.RFC3339) + "'}]\n"
	for _, tc := range []struct {
		name    string
		entry   string
		wantErr string
	}{
		{"valid", action + ", form_fields: {grant_type: [refresh_token], client_id: [worker]}", ""},
		{"omitted", action, ""},
		{"quoted scalar strings", action + ", form_fields: {grant_type: [refresh_token], '123': ['123', 'true', 'null']}", ""},
		{"aliased string", action + ", form_fields: {grant_type: [&grant refresh_token], other: [*grant]}", ""},
		{"explicit false after_hostile", action + ", form_fields: {grant_type: [refresh_token]}, after_hostile: false", ""},
		{"null", action + ", form_fields: null", "form_fields must be a nonempty mapping"},
		{"empty", action + ", form_fields: {}", "form_fields must not be empty"},
		{"source scope", "scope: source, source_match: api.vendor.example, form_fields: {grant_type: [refresh_token]}", "form_fields requires scope=action"},
		{"no action", "scope: action, form_fields: {grant_type: [refresh_token]}", "action_match is required"},
		{"blank action", "scope: action, action_match: ' ', form_fields: {grant_type: [refresh_token]}", "action_match"},
		{"mcp action", "scope: action, action_match: 'mcp:write_file', form_fields: {grant_type: [refresh_token]}", "cannot be used with MCP action_match"},
		{"empty key", action + ", form_fields: {'': [value]}", "without surrounding whitespace"},
		{"space key", action + ", form_fields: {' ': [value]}", "without surrounding whitespace"},
		{"padded key", action + ", form_fields: {' key': [value]}", "without surrounding whitespace"},
		{"control in key", action + ", form_fields: {\"a\\tb\": [value]}", "control characters"},
		{"reserved method field", action + ", form_fields: {_method: [value]}", "reserved for method overrides"},
		{"reserved method alias", action + ", form_fields: {.method: [value]}", "reserved for method overrides"},
		{"reserved bracketed method alias", action + ", form_fields: {'[_method]': [value]}", "reserved for method overrides"},
		{"colliding bracket aliases", action + ", form_fields: {field: [one], 'field]': [two]}", "aliases configured field"},
		{"colliding field aliases", action + ", form_fields: {field_name: [one], field.name: [two]}", "aliases configured field"},
		{"colliding space append aliases", action + ", form_fields: {'grant[ ]': [one], 'grant[0]': [two]}", "aliases configured field"},
		{"colliding qs suffix bracket aliases", action + ", form_fields: {'grant[type]': [one], '[grant]suffix[type]': [two]}", "aliases configured field"},
		{"colliding qs nested-open bracket aliases", action + ", form_fields: {'grant[type]': [one], '[grant]suffix[[type]]': [two]}", "aliases configured field"},
		{"distinct nested field names", action + ", form_fields: {grant_type: [refresh_token], 'fields[name]': [one], 'fields[color]': [two]}", ""},
		{"case alias", action + ", form_fields: {key: [one], KEY: [two]}", "conflicts case-insensitively"},
		{"unicode case alias", action + ", form_fields: {key: [one], Key: [two]}", "conflicts case-insensitively"},
		{"no values", action + ", form_fields: {key: []}", "at least one allowed value"},
		{"null value list", action + ", form_fields: {key: null}", "at least one allowed value"},
		{"empty value", action + ", form_fields: {key: ['']}", "must not be empty"},
		{"null among values", action + ", form_fields: {key: [one, null]}", "must be a string"},
		{"numeric value", action + ", form_fields: {key: [123]}", "must be a string"},
		{"boolean value", action + ", form_fields: {key: [true]}", "must be a string"},
		{"numeric key", action + ", form_fields: {123: [one]}", "keys must be strings"},
		{"duplicate value", action + ", form_fields: {key: [one, one]}", "duplicates an earlier value"},
		{"graphql", action + ", form_fields: {key: [one]}, graphql: {operation_types: [query]}", "form_fields cannot be combined with graphql or json_fields"},
		{"json fields", action + ", form_fields: {key: [one]}, json_fields: {key: [one]}", "form_fields cannot be combined with graphql or json_fields"},
		{"after hostile", action + ", form_fields: {key: [one]}, after_hostile: true", "after_hostile cannot be combined with graphql, json_fields, or form_fields"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := LoadBytes([]byte("taint:\n  trust_overrides: [{" + tc.entry + expiry))
			if tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				override := cfg.Taint.TrustOverrides[0]
				if tc.name == "omitted" {
					if override.FormFields != nil || override.HasHTTPBodyConstraints() {
						t.Fatal("omitted form_fields added a body constraint")
					}
				} else if !override.HasHTTPBodyConstraints() || !slices.Equal(override.FormFields["grant_type"], []string{"refresh_token"}) {
					t.Fatalf("form_fields not loaded as a body constraint: %+v", override.FormFields)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("LoadBytes error = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestTaintFormFieldsCloneAndCanonicalPolicyHash(t *testing.T) {
	cfg := &Config{Taint: TaintConfig{Enabled: true, TrustOverrides: []TaintTrustOverride{{
		Scope: "action", ActionMatch: "publish:post:https://api.vendor.example/message",
		JSONFields: map[string][]string{"channel": {"ops"}}, ExpiresAt: time.Unix(1800000000, 0).UTC(),
	}}}}
	// Captured before form_fields; rebaselined for effective media defaults.
	const legacyHash = "a1c0d48cf1955e75c7bb0b2639377cc86d83025f45f50fd3e81875b35b4b8c07"
	if got := cfg.CanonicalPolicyHash(); got != legacyHash {
		t.Fatalf("canonical hash with form_fields omitted = %s, want %s", got, legacyHash)
	}

	base := cfg.Clone()
	base.Taint.TrustOverrides[0].JSONFields = nil
	form := base.Clone()
	original := map[string][]string{"grant_type": {"refresh_token", "client_credentials"}, "client_id": {"worker"}}
	form.Taint.TrustOverrides[0].FormFields = original
	reordered := form.Clone()
	reordered.Taint.TrustOverrides[0].FormFields = map[string][]string{
		"client_id": {"worker"}, "grant_type": {"client_credentials", "refresh_token"},
	}
	hash := form.CanonicalPolicyHash()
	if hash == base.CanonicalPolicyHash() || hash != reordered.CanonicalPolicyHash() {
		t.Fatal("form policy hash must include form_fields and ignore key and value order")
	}
	if original["grant_type"][0] != "refresh_token" {
		t.Fatal("computing the canonical hash reordered the live allowed values")
	}

	clone := form.Clone()
	cloneFields := clone.Taint.TrustOverrides[0].FormFields
	cloneFields["grant_type"][0] = "authorization_code"
	if clone.CanonicalPolicyHash() == hash {
		t.Fatal("changing an allowed value must change the canonical policy hash")
	}
	delete(cloneFields, "client_id")
	if original["grant_type"][0] != "refresh_token" || !slices.Equal(original["client_id"], []string{"worker"}) {
		t.Fatalf("Clone aliased the map or its values: %v", original)
	}
}

func TestTaintFormFieldsReloadWarnings(t *testing.T) {
	base := Defaults()
	base.Taint.TrustOverrides = []TaintTrustOverride{{
		Scope: "action", ActionMatch: "publish:post:https://api.vendor.example/token",
		ExpiresAt: time.Unix(1800000000, 0).UTC(),
		FormFields: map[string][]string{
			"grant_type": {"refresh_token", "client_credentials"}, "client_id": {"worker"},
		},
	}}
	toJSON := func(o *TaintTrustOverride) {
		o.JSONFields = o.FormFields
		o.FormFields = nil
	}
	toGraphQL := func(o *TaintTrustOverride) {
		o.GraphQL = &TaintTrustOverrideGraphQL{OperationTypes: []string{"query"}}
		o.FormFields = nil
	}
	for _, tc := range []struct {
		name string
		edit func(*TaintTrustOverride)
		want string
	}{
		{"reorder values", func(o *TaintTrustOverride) { slices.Reverse(o.FormFields["grant_type"]) }, ""},
		{"remove a value", func(o *TaintTrustOverride) { o.FormFields["grant_type"] = []string{"refresh_token"} }, ""},
		{"add a required field", func(o *TaintTrustOverride) { o.FormFields["scope"] = []string{"read"} }, ""},
		{"shorten expiry", func(o *TaintTrustOverride) { o.ExpiresAt = o.ExpiresAt.Add(-time.Hour) }, ""},
		{"remove a required field", func(o *TaintTrustOverride) { delete(o.FormFields, "client_id") }, "form_fields=grant_type"},
		{"remove the predicate", func(o *TaintTrustOverride) { o.FormFields = nil }, "action=publish:post:https://api.vendor.example/token"},
		{"add a value", func(o *TaintTrustOverride) {
			o.FormFields["grant_type"] = append(o.FormFields["grant_type"], "authorization_code")
		}, "form_fields=client_id,grant_type"},
		{"switch to json", toJSON, "json_fields=client_id,grant_type"},
		{"switch to graphql", toGraphQL, "graphql=query"},
		{"extend expiry", func(o *TaintTrustOverride) { o.ExpiresAt = o.ExpiresAt.Add(time.Hour) }, "form_fields=client_id,grant_type expires_at="},
	} {
		t.Run(tc.name, func(t *testing.T) {
			updated := base.Clone()
			tc.edit(&updated.Taint.TrustOverrides[0])
			assertTaintFormFieldsReloadWarning(t, base, updated, tc.want)
		})
	}
	for _, edit := range []func(*TaintTrustOverride){toJSON, toGraphQL} {
		previous := base.Clone()
		edit(&previous.Taint.TrustOverrides[0])
		assertTaintFormFieldsReloadWarning(t, previous, base, "form_fields=client_id,grant_type")
	}
}

func assertTaintFormFieldsReloadWarning(t *testing.T, old, updated *Config, want string) {
	t.Helper()
	warnings := ValidateReload(old, updated)
	for _, warning := range warnings {
		if warning.Field == "taint.trust_overrides" {
			if want == "" || !strings.Contains(warning.Message, want) {
				t.Fatalf("unexpected taint reload warning: %s", warning.Message)
			}
			return
		}
	}
	if want != "" {
		t.Fatalf("missing taint reload warning containing %q: %v", want, warnings)
	}
}
