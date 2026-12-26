// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package config

import "fmt"

// PromptInjectionDetection asks for, limits or turns off wording detection.
// It does not control DLP, destinations, structural checks, or tool drift.
//
// The built-in rules run only when this section asks for them: enabled is true,
// or an action is set without enabled. A missing or empty section leaves them
// off and leaves the operator's own rules on. enabled: false turns off both.
type PromptInjectionDetection struct {
	Enabled *bool `yaml:"enabled"`
	// Action is an enforcement cap. Empty/block preserves each surface's
	// existing action; warn retains findings without enforcing them.
	Action string `yaml:"action"`
}

// BuiltInLanguageRulesRequested reports whether the config asks for the
// wording rules compiled into Pipelock.
func (c *Config) BuiltInLanguageRulesRequested() bool {
	if c == nil || c.PromptInjectionDetection == nil {
		return false
	}
	p := c.PromptInjectionDetection
	if p.Enabled != nil {
		return *p.Enabled
	}
	return p.Action != ""
}

// OperatorLanguageMode returns the policy for wording rules the operator
// supplied: allow when the section is off, warn for observation only, and
// block for the existing per-surface enforcement policy.
func (c *Config) OperatorLanguageMode() string {
	if c != nil && c.PromptInjectionDetection != nil {
		p := c.PromptInjectionDetection
		if p.Enabled != nil && !*p.Enabled {
			return ActionAllow
		}
		if p.Action == ActionWarn {
			return ActionWarn
		}
	}
	return ActionBlock
}

// BuiltInLanguageMode returns the policy for the wording rules compiled into
// Pipelock. It is allow unless the config asks for them.
func (c *Config) BuiltInLanguageMode() string {
	if !c.BuiltInLanguageRulesRequested() {
		return ActionAllow
	}
	return c.OperatorLanguageMode()
}

// PromptInjectionMode returns the policy for text matching as a whole. It is
// allow when no wording rule can run, so text that nothing checked is never
// reported as checked.
func (c *Config) PromptInjectionMode() string {
	if c == nil {
		return ActionBlock
	}
	if !c.BuiltInLanguageRulesRequested() && (!c.ResponseScanning.Enabled || len(c.ResponseScanning.Patterns) == 0) {
		return ActionAllow
	}
	return c.OperatorLanguageMode()
}

// InactiveLanguageRules names the shipped wording rules this config carries
// that don't run because it doesn't ask for the built-in rules.
func (c *Config) InactiveLanguageRules() []string {
	if c == nil {
		return nil
	}
	var names []string
	for _, p := range c.inactiveLanguageRules {
		names = append(names, p.Name)
	}
	return names
}

// CopyLanguageRuleStateFrom keeps the record of shipped wording rules that
// are present but not running. A profile merge round-trips through YAML,
// which cannot see that unexported record.
func (c *Config) CopyLanguageRuleStateFrom(src *Config) {
	if src == nil {
		c.inactiveLanguageRules = nil
		return
	}
	c.inactiveLanguageRules = cloneResponseScanPatterns(src.inactiveLanguageRules)
}

const (
	builtInLanguageRemovalNotice = "Pipelock's built-in prompt-injection wording rules are on because prompt_injection_detection asks for them. They match known phrases and don't stop prompt injection in general. The next feature release removes them. To keep matching a phrase in text, add it as your own rule under response_scanning.patterns, with a name of your own and response_scanning.enabled: true."
	languageIndependentControls  = "DLP and destination controls still apply to traffic leaving the machine through Pipelock; tool policy, drift, contracts, action limits and the kill switch remain active where configured."
)

// PromptInjectionNotice tells the operator about a wording policy that isn't
// the plain default: built-in rules that will be removed, warn-only or
// disabled detection, or shipped rules in the config that no longer run.
func (c *Config) PromptInjectionNotice() string {
	if c.BuiltInLanguageRulesRequested() {
		if c.OperatorLanguageMode() == ActionWarn {
			return builtInLanguageRemovalNotice + " Wording matches, including matches of your own rules, are logged without blocking, stripping or producing injection-driven taint or adaptive score. " + languageIndependentControls
		}
		return builtInLanguageRemovalNotice
	}
	if c.OperatorLanguageMode() == ActionAllow {
		notice := "Prompt-injection wording detection is disabled, including Browser Shield hidden-trap word stripping."
		if len(c.ResponseScanning.Patterns) > 0 {
			notice += " Your own rules under response_scanning.patterns and rules from installed bundles are off too. To run your own rules and those from other publishers' bundles without the built-in ones, remove prompt_injection_detection and keep response_scanning on."
		}
		if n := len(c.InactiveLanguageRules()); n > 0 {
			notice += fmt.Sprintf(" %d rule(s) under response_scanning.patterns match rules an earlier Pipelock release or preset wrote. They don't run either, and you can delete them.", n)
		}
		return notice + " " + languageIndependentControls
	}
	if n := len(c.InactiveLanguageRules()); n > 0 {
		notice := fmt.Sprintf("%d built-in prompt-injection wording rule(s) listed under response_scanning.patterns no longer run. They match ones an earlier Pipelock release or preset wrote. You can delete them. Other rules there aren't affected. To turn the built-in rules on until the next feature release removes them, set prompt_injection_detection.enabled: true.", n)
		if !c.ResponseScanning.Enabled {
			notice += " While response_scanning.enabled is false, only the core ones among them read web pages."
		}
		return notice
	}
	return ""
}

func clonePromptInjectionDetection(p *PromptInjectionDetection) *PromptInjectionDetection {
	if p == nil {
		return nil
	}
	clone := *p
	if p.Enabled != nil {
		enabled := *p.Enabled
		clone.Enabled = &enabled
	}
	return &clone
}

func (c *Config) validatePromptInjectionDetection() error {
	if c.PromptInjectionDetection == nil {
		return nil
	}
	switch c.PromptInjectionDetection.Action {
	case "", ActionBlock, ActionWarn:
		return nil
	default:
		return fmt.Errorf("invalid prompt_injection_detection.action %q: must be block or warn", c.PromptInjectionDetection.Action)
	}
}
