// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"strings"
	"testing"
)

const callerSelectorDoorYAML = `mcp_door:
  enabled: true
  mode: jwt
  issuer: https://issuer.example
  audience: https://resource.example/mcp
  jwks_file: /keys.json
  enrollments:
    - {subject: first, client_id: client-one}
    - {subject: second, client_id: client-two}
`

const callerSelectorPolicyYAML = `mcp_tool_policy:
  enabled: true
  action: block
  rules:
    - name: selected
      tool_pattern: '^restricted$'
%s`

const callerSelectorValidYAML = "      callers: [{subject: first, client_id: client-one}]\n"

func TestToolPolicyCallerSelectorConfig(t *testing.T) {
	for _, tc := range []struct {
		name, selector, want         string
		doorDisabled, policyDisabled bool
	}{
		{name: "callers", selector: callerSelectorValidYAML},
		{name: "except_callers", selector: strings.Replace(callerSelectorValidYAML, "callers:", "except_callers:", 1)},
		{name: "both", selector: callerSelectorValidYAML + "      except_callers: []\n", want: "mutually exclusive"},
		{name: "null callers", selector: "      callers: null\n", want: "nonempty list"},
		{name: "null pair", selector: "      callers: [{subject: first, client_id: client-one}, null]\n", want: "requires subject/client_id pairs"},
		{name: "empty callers", selector: "      callers: []\n", want: "nonempty list"},
		{name: "empty exceptions", selector: "      except_callers: []\n", want: "nonempty list"},
		{name: "empty subject", selector: "      callers: [{subject: '', client_id: client-one}]\n", want: "invalid subject"},
		{name: "invalid subject", selector: "      callers: [{subject: ' first', client_id: client-one}]\n", want: "invalid subject"},
		{name: "empty client", selector: "      callers: [{subject: first, client_id: ''}]\n", want: "invalid client_id"},
		{name: "invalid client", selector: "      callers: [{subject: first, client_id: 'client-one '}]\n", want: "invalid client_id"},
		{name: "duplicates", selector: "      callers: [{subject: first, client_id: client-one}, {subject: first, client_id: client-one}]\n", want: "duplicate subject/client_id pair"},
		{name: "unenrolled exact pair", selector: "      except_callers: [{subject: first, client_id: client-two}]\n", want: "not enrolled"},
		{name: "door disabled", selector: callerSelectorValidYAML, doorDisabled: true, want: "caller selectors require mcp_door"},
		{name: "policy disabled", selector: "      callers: []\n", policyDisabled: true, want: "nonempty list"},
		{name: "unknown selector field", selector: "      callers: [{subject: first, client_id: client-one, extra: true}]\n", want: "field extra"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := fmt.Sprintf(callerSelectorPolicyYAML, tc.selector)
			if tc.policyDisabled {
				doc = strings.Replace(doc, "enabled: true", "enabled: false", 1)
			}
			door := callerSelectorDoorYAML
			if tc.doorDisabled {
				door = strings.Replace(door, "enabled: true", "enabled: false", 1)
			}
			doc += door
			_, err := LoadBytes([]byte(doc))
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("LoadBytes error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestToolPolicyCallerSelectorContexts(t *testing.T) {
	rules := fmt.Sprintf(callerSelectorPolicyYAML, callerSelectorValidYAML)
	profile := "agents:\n  fixture:\n    " + strings.ReplaceAll(strings.TrimRight(rules, "\n"), "\n", "\n    ") + "\n"
	for _, tc := range []struct {
		name, want string
		load       func(*testing.T) error
	}{
		{"bundle load", "conductor policy bundle", func(t *testing.T) error {
			_, err := LoadPolicyBundleBytes([]byte(rules + callerSelectorDoorYAML))
			return err
		}},
		{"bundle merge", "conductor policy bundle", func(t *testing.T) error {
			return PreserveConductorBundleLocalRuntimeState(Defaults(), Defaults(), rules)
		}},
		{"same-name bundle merge", "conductor policy bundle", func(t *testing.T) error {
			local, candidate := Defaults(), Defaults()
			local.MCPToolPolicy.Rules = []ToolPolicyRule{{Name: "selected", ToolPattern: "^restricted$"}}
			err := PreserveConductorBundleLocalRuntimeState(candidate, local, rules)
			if len(candidate.MCPToolPolicy.Rules) != 0 {
				t.Fatalf("refused bundle changed candidate tool policy: %+v", candidate.MCPToolPolicy.Rules)
			}
			return err
		}},
		{"agent profile", "agents.fixture.mcp_tool_policy", func(t *testing.T) error {
			_, err := LoadBytes([]byte(callerSelectorDoorYAML + profile))
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.load(t)
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "caller selectors") {
				t.Fatalf("error = %v, want %q and caller selectors", err, tc.want)
			}
		})
	}
}

func TestToolPolicyCallerSelectorCloneAndHash(t *testing.T) {
	for _, key := range []string{"callers", "except_callers"} {
		t.Run(key, func(t *testing.T) {
			doc := fmt.Sprintf(callerSelectorPolicyYAML, strings.Replace(callerSelectorValidYAML, "callers", key, 1)) + callerSelectorDoorYAML
			cfg, err := LoadBytes([]byte(doc))
			if err != nil {
				t.Fatal(err)
			}
			clone := cfg.Clone()
			original := cfg.CanonicalPolicyHash()
			if clone.CanonicalPolicyHash() != original {
				t.Fatal("clone changed the policy hash")
			}
			clone = cfg.Clone()
			rule := &clone.MCPToolPolicy.Rules[0]
			pairs := rule.Callers
			if key == "except_callers" {
				pairs = rule.ExceptCallers
			}
			pairs[0] = clone.MCPDoor.Enrollments[1]
			if clone.CanonicalPolicyHash() == original {
				t.Fatal("policy hash did not change when the selector changed")
			}
			// Inspect the source directly: its cached hash would mask an alias.
			rule = &cfg.MCPToolPolicy.Rules[0]
			pairs = rule.Callers
			if key == "except_callers" {
				pairs = rule.ExceptCallers
			}
			if pairs[0] != cfg.MCPDoor.Enrollments[0] {
				t.Fatal("clone changed the source selector")
			}
		})
	}
}

func TestToolPolicyCallerSelectorDescription(t *testing.T) {
	pair := MCPDoorEnrollment{Subject: "first\u202e", ClientID: "client-one"}
	for _, tc := range []struct {
		name string
		rule ToolPolicyRule
	}{
		{"callers", ToolPolicyRule{Callers: []MCPDoorEnrollment{pair, {Subject: "second", ClientID: "client-two"}}}},
		{"except_callers", ToolPolicyRule{ExceptCallers: []MCPDoorEnrollment{pair}}},
		{"omitted", ToolPolicyRule{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.rule.CallerSelectorDescription()
			if tc.name == "omitted" {
				if got != "" {
					t.Fatalf("legacy rule reported a selector: %s", got)
				}
				return
			}
			for _, part := range []string{tc.name, `subject: "first\u202e"`, pair.ClientID, "depends on the verified door caller"} {
				if !strings.Contains(got, part) {
					t.Fatalf("selector description skipped %q: %s", part, got)
				}
			}
		})
	}
}

func TestToolPolicyCallerSelectorYAMLAlias(t *testing.T) {
	doc := strings.Replace(callerSelectorDoorYAML, "enrollments:", "enrollments: &enrolled", 1) +
		fmt.Sprintf(callerSelectorPolicyYAML, "      except_callers: *enrolled\n")
	cfg, err := LoadBytes([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.MCPToolPolicy.Rules[0].ExceptCallers) != len(cfg.MCPDoor.Enrollments) {
		t.Fatal("selector alias lost enrolled pairs")
	}
}
