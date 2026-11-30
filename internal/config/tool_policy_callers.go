// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// UnmarshalYAML keeps an explicitly null selector distinct from an omitted
// selector. Use the outer decoder so strict field checking still applies.
func (r *ToolPolicyRule) UnmarshalYAML(decode func(any) error) error {
	type rule ToolPolicyRule
	if err := decode((*rule)(r)); err != nil {
		return err
	}
	var fields map[string]yaml.Node
	if err := decode(&fields); err != nil {
		return err
	}

	for _, selector := range []struct {
		name  string
		pairs *[]MCPDoorEnrollment
	}{
		{"callers", &r.Callers},
		{"except_callers", &r.ExceptCallers},
	} {
		node, present := fields[selector.name]
		if !present {
			continue
		}
		if *selector.pairs == nil {
			*selector.pairs = []MCPDoorEnrollment{}
		}
		if node.Kind == yaml.AliasNode {
			node = *node.Alias
		}
		if node.Kind == yaml.SequenceNode && len(node.Content) != len(*selector.pairs) {
			return fmt.Errorf("mcp_tool_policy rule %q: %s requires subject/client_id pairs", r.Name, selector.name)
		}
	}
	return nil
}

func (c *Config) validateToolPolicyCallerSelectors() error {
	if err := c.validateAgentToolPolicyCallerSelectors(); err != nil {
		return err
	}
	for _, rule := range c.MCPToolPolicy.Rules {
		if err := rule.validateCallerSelectors(c.MCPDoor); err != nil {
			return fmt.Errorf("mcp_tool_policy rule %q: %w", rule.Name, err)
		}
	}
	return nil
}

func (r ToolPolicyRule) validateCallerSelectors(door MCPDoor) error {
	if r.Callers == nil && r.ExceptCallers == nil {
		return nil
	}
	if !door.Enabled {
		return fmt.Errorf("caller selectors require mcp_door.enabled")
	}
	if r.Callers != nil && r.ExceptCallers != nil {
		return fmt.Errorf("callers and except_callers are mutually exclusive")
	}
	field, pairs := "callers", r.Callers
	if pairs == nil {
		field, pairs = "except_callers", r.ExceptCallers
	}
	if len(pairs) == 0 {
		return fmt.Errorf("%s must be a nonempty list", field)
	}
	seen := make(map[MCPDoorEnrollment]struct{}, len(pairs))
	for i, pair := range pairs {
		if !mcpDoorIdentifier(pair.Subject) {
			return fmt.Errorf("%s[%d] has an invalid subject", field, i)
		}
		if !mcpDoorIdentifier(pair.ClientID) {
			return fmt.Errorf("%s[%d] has an invalid client_id", field, i)
		}
		if _, duplicate := seen[pair]; duplicate {
			return fmt.Errorf("%s[%d] has a duplicate subject/client_id pair", field, i)
		}
		seen[pair] = struct{}{}
		if !slices.Contains(door.Enrollments, pair) {
			return fmt.Errorf("%s[%d] is not enrolled in mcp_door.enrollments", field, i)
		}
	}
	return nil
}

// CallerSelectorDescription describes a selector for diagnostic output.
func (r ToolPolicyRule) CallerSelectorDescription() string {
	field, pairs := "callers", r.Callers
	if pairs == nil {
		field, pairs = "except_callers", r.ExceptCallers
	}
	if len(pairs) == 0 {
		return ""
	}
	var description strings.Builder
	_, _ = fmt.Fprintf(&description, "Tool policy rule %+q, %s: [", r.Name, field)
	for i, pair := range pairs {
		if i > 0 {
			description.WriteString(", ")
		}
		_, _ = fmt.Fprintf(&description, "{subject: %+q, client_id: %+q}", pair.Subject, pair.ClientID)
	}
	description.WriteString("]. The door outcome depends on the verified door caller.")
	return description.String()
}

// ValidateNoCallerSelectors rejects door selectors in scopes where they cannot
// be honored, including disabled policy sections.
func (p MCPToolPolicy) ValidateNoCallerSelectors(path string) error {
	for _, rule := range p.Rules {
		if rule.Callers != nil || rule.ExceptCallers != nil {
			return fmt.Errorf("%s rule %q: caller selectors are not supported", path, rule.Name)
		}
	}
	return nil
}

func (c *Config) validateAgentToolPolicyCallerSelectors() error {
	for name, profile := range c.Agents {
		if profile.MCPToolPolicy != nil {
			if err := profile.MCPToolPolicy.ValidateNoCallerSelectors("agents." + name + ".mcp_tool_policy"); err != nil {
				return err
			}
		}
	}
	return nil
}
