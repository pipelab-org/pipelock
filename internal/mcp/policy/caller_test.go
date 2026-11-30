// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"slices"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/mcp/door"
)

func TestVerifiedCallerPolicy(t *testing.T) {
	const (
		callerOne  = "caller-one"
		first      = "client-one"
		callerTwo  = "caller-two"
		second     = "client-two"
		callers    = "callers"
		exceptions = "except_callers"
		restricted = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"restricted","arguments":{"mode":"write"}}}`
		safe       = `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"restricted","arguments":{"mode":"read"}}}`
		other      = `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"other"}}`
		a2a        = `{"jsonrpc":"2.0","id":4,"method":"message/send","params":{"mode":"write"}}`
	)
	a := &door.Identity{Subject: callerOne, ClientID: first}
	b := &door.Identity{Subject: callerTwo, ClientID: second}
	for _, tc := range []struct {
		name, selector, request string
		caller                  *door.Identity
		want                    []string
	}{
		{"callers match", callers, restricted, a, []string{"selected"}},
		{"callers second pair", callers, restricted, b, []string{"selected"}},
		{"callers subject case", callers, restricted, &door.Identity{Subject: "Caller-one", ClientID: first}, nil},
		{"callers client case", callers, restricted, &door.Identity{Subject: callerOne, ClientID: "Client-one"}, nil},
		{"callers whitespace", callers, restricted, &door.Identity{Subject: callerOne, ClientID: "client-one "}, nil},
		{"callers lookalike", callers, restricted, &door.Identity{Subject: "cаller-one", ClientID: first}, nil},
		{"callers swapped", callers, restricted, &door.Identity{Subject: callerOne, ClientID: second}, nil},
		{"callers absent", callers, restricted, nil, nil},
		{"callers still checks args", callers, safe, a, nil},
		{"except skips exact pair", exceptions, restricted, a, nil},
		{"except matches swapped pair", exceptions, restricted, &door.Identity{Subject: callerOne, ClientID: second}, []string{"selected"}},
		{"except matches absent caller", exceptions, restricted, nil, []string{"selected"}},
		{"legacy without caller", "", restricted, nil, []string{"selected"}},
		{"legacy with caller", "", restricted, a, []string{"selected"}},
		{"a2a match", callers, a2a, a, []string{"selected"}},
		{"a2a exempt", exceptions, a2a, a, nil},
		{"batch", callers, "[" + other + "," + restricted + "," + safe + "]", a, []string{"selected"}},
		{"batch without caller", callers, "[" + other + "," + restricted + "]", nil, nil},
		{"batch verified exception", exceptions, "[" + other + "," + restricted + "]", a, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := "name: selected\ntool_pattern: '^(restricted|message/send)$'\narg_pattern: '^write$'\n"
			if tc.selector != "" {
				raw += tc.selector + ": [{subject: caller-one, client_id: client-one}, {subject: caller-two, client_id: client-two}]\n"
			}
			var rule config.ToolPolicyRule
			if err := yaml.Unmarshal([]byte(raw), &rule); err != nil {
				t.Fatal(err)
			}
			pc := New(config.MCPToolPolicy{Enabled: true, Action: config.ActionBlock, Rules: []config.ToolPolicyRule{rule}})
			var got Verdict
			if tc.caller == nil {
				got = pc.CheckRequest([]byte(tc.request))
			} else {
				got = pc.CheckDoorRequest([]byte(tc.request), tc.caller)
			}
			if got.Matched != (len(tc.want) != 0) || !slices.Equal(got.Rules, tc.want) || (got.Matched && got.Action != config.ActionBlock) {
				t.Fatalf("verdict = %+v, want rules %q", got, tc.want)
			}
		})
	}
}

func TestVerifiedCallerPolicyRedirect(t *testing.T) {
	pair := config.MCPDoorEnrollment{Subject: "caller-one", ClientID: "client-one"}
	const (
		redirectRule    = "reroute"
		redirectProfile = "internal-handler"
		toolName        = "restricted"
		line            = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"restricted"}}`
	)
	for _, tc := range []struct {
		name        string
		caller      *door.Identity
		wantProfile string
	}{
		{"matching tuple", &door.Identity{Subject: pair.Subject, ClientID: pair.ClientID}, redirectProfile},
		{"other tuple", &door.Identity{Subject: pair.Subject, ClientID: "client-two"}, ""},
		{"missing on door", nil, redirectProfile},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pc := New(config.MCPToolPolicy{Enabled: true, Action: config.ActionBlock, Rules: []config.ToolPolicyRule{
				{Name: redirectRule, ToolPattern: "^" + toolName + "$", Action: config.ActionRedirect, RedirectProfile: redirectProfile, Callers: []config.MCPDoorEnrollment{pair}},
			}})
			got := pc.CheckDoorRequest([]byte(line), tc.caller)
			if got.RedirectProfile != tc.wantProfile || got.Matched != (tc.wantProfile != "") ||
				(got.Matched && (got.Action != config.ActionRedirect || !slices.Equal(got.Rules, []string{redirectRule}))) {
				t.Fatalf("verdict = %+v, want redirect profile %q", got, tc.wantProfile)
			}
			if pc.CheckToolCallWithArgs(toolName, nil, nil).Matched || pc.CheckToolCallJSON(toolName, nil, nil, nil).Matched {
				t.Fatal("a direct tool call without a verified identity matched a callers rule")
			}
		})
	}
}

func TestVerifiedCallerPolicyExceptionIsPerRule(t *testing.T) {
	pair := config.MCPDoorEnrollment{Subject: "caller-one", ClientID: "client-one"}
	pc := New(config.MCPToolPolicy{Enabled: true, Action: config.ActionBlock, Rules: []config.ToolPolicyRule{
		{Name: "conditional", ToolPattern: "^restricted$", ExceptCallers: []config.MCPDoorEnrollment{pair}},
		{Name: "unconditional", ToolPattern: "^restricted$"},
	}})
	for _, tc := range []struct {
		name     string
		identity *door.Identity
		rules    []string
	}{
		{"exempted only from conditional rule", &door.Identity{Subject: pair.Subject, ClientID: pair.ClientID}, []string{"unconditional"}},
		{"missing door identity", nil, []string{"conditional", "unconditional"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := pc.CheckDoorRequest([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"restricted"}}`), tc.identity)
			if got.Action != config.ActionBlock || !slices.Equal(got.Rules, tc.rules) {
				t.Fatalf("verdict = %+v, want block by %v", got, tc.rules)
			}
		})
	}
}

func TestVerifiedCallerPolicyNotes(t *testing.T) {
	pc := New(config.MCPToolPolicy{Enabled: true, Action: config.ActionBlock, Rules: []config.ToolPolicyRule{
		{Name: "export restriction", ToolPattern: "^export_report$", Callers: []config.MCPDoorEnrollment{{Subject: "enrolled", ClientID: "fixture-client"}}},
		{Name: "unconditional", ToolPattern: ".*"},
	}})
	for _, tc := range []struct {
		name, tool string
		cfg        *Config
		want       int
	}{
		{"all selectors", "", pc, 1},
		{"matching normalized tool", "еxport_report", pc, 1},
		{"unrelated tool", "other", pc, 0},
		{"disabled policy", "export_report", nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.cfg.CallerSelectorNotes(tc.tool); len(got) != tc.want {
				t.Fatalf("notes = %q, want %d", got, tc.want)
			}
		})
	}
}
