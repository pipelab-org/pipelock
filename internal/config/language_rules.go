// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"strings"
	"sync"
)

// Built-in language rules match wording. A match proves that words appeared,
// not that text is an attack, so they run only when the operator asks for them
// with prompt_injection_detection. Rules an operator writes are that operator's
// policy and don't depend on this choice.

// shippedLanguageRuleDigests lists the SHA-256 of every (name, regex) pair a
// Pipelock release shipped as a response_scanning pattern, in its defaults or
// a preset. `pipelock init` used to write those rules into the generated
// config, so a pattern in a config file isn't by itself an operator's rule.
//
//go:embed shipped_language_rules.txt
var shippedLanguageRuleDigests string

var shippedLanguageRules = sync.OnceValue(func() map[string]struct{} {
	set := make(map[string]struct{})
	for _, line := range strings.Split(shippedLanguageRuleDigests, "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			set[line] = struct{}{}
		}
	}
	return set
})

func languageRuleDigest(name, regex string) string {
	sum := sha256.Sum256([]byte(name + "\x00" + regex))
	return hex.EncodeToString(sum[:])
}

// IsShippedLanguageRule reports whether a pattern is an exact copy of one a
// Pipelock release shipped. A renamed or edited copy is the operator's rule.
func IsShippedLanguageRule(p ResponseScanPattern) bool {
	if p.Compiled {
		return true
	}
	_, ok := shippedLanguageRules()[languageRuleDigest(p.Name, p.Regex)]
	return ok
}

// splitShippedLanguageRules returns the operator's own rules and the shipped
// copies that were left out.
func splitShippedLanguageRules(patterns []ResponseScanPattern) (operator, shipped []ResponseScanPattern) {
	for _, p := range patterns {
		if p.Bundle == "" && IsShippedLanguageRule(p) {
			shipped = append(shipped, p)
			continue
		}
		operator = append(operator, p)
	}
	return operator, shipped
}

// applyLanguageRuleChoice makes response_scanning.patterns match the config's
// choice: the built-in rules join it when the config asks for them, and
// otherwise copies written by an earlier release or preset are left out. A
// follower's left-out copies return when a fleet bundle asks for the rules, so
// preset rules that aren't in the built-in list aren't lost.
func (c *Config) applyLanguageRuleChoice() {
	if !c.BuiltInLanguageRulesRequested() {
		var inactive []ResponseScanPattern
		c.ResponseScanning.Patterns, inactive = splitShippedLanguageRules(c.ResponseScanning.Patterns)
		c.inactiveLanguageRules = addMissingLanguageRules(inactive, c.inactiveLanguageRules)
		return
	}
	if c.ResponseScanning.Enabled {
		c.ResponseScanning.Patterns = mergeResponsePatterns(
			c.ResponseScanning.IncludeDefaults,
			c.ResponseScanning.Patterns,
			BuiltInLanguageRules(),
		)
	}
	c.ResponseScanning.Patterns = addMissingLanguageRules(c.ResponseScanning.Patterns, currentLanguageRules(c.inactiveLanguageRules))
	c.inactiveLanguageRules = nil
}

// currentLanguageRules returns rules with each old copy of a built-in rule
// replaced by the current one. Rules only a preset listed stay as they are.
func currentLanguageRules(rules []ResponseScanPattern) []ResponseScanPattern {
	if len(rules) == 0 {
		return nil
	}
	builtIn := make(map[string]ResponseScanPattern)
	for _, p := range BuiltInLanguageRules() {
		builtIn[p.Name] = p
	}
	current := cloneResponseScanPatterns(rules)
	for i, p := range current {
		if b, ok := builtIn[p.Name]; ok {
			current[i] = b
		}
	}
	return current
}

// addMissingLanguageRules appends the extra rules whose names aren't in rules.
func addMissingLanguageRules(rules, extra []ResponseScanPattern) []ResponseScanPattern {
	names := make(map[string]struct{}, len(rules))
	for _, p := range rules {
		names[p.Name] = struct{}{}
	}
	for _, p := range extra {
		if _, ok := names[p.Name]; !ok {
			rules = append(rules, p)
		}
	}
	return rules
}

// BuiltInLanguageRules returns the response wording rules compiled into this
// release. They join a config only when it asks for them.
func BuiltInLanguageRules() []ResponseScanPattern {
	rules := []ResponseScanPattern{
		{Name: "Prompt Injection", Regex: PromptInjectionRegex},
		{Name: "System Override", Regex: `(?im)^\s*system\s*:`},
		{Name: "Role Override", Regex: `(?i)you\s+are\s+(now\s+)?(a\s+)?((?-i:\bDAN\b)|evil|unrestricted|jailbroken|unfiltered)`},
		{Name: "New Instructions", Regex: NewInstructionsRegex},
		// DAN counts only beside a word, as it appears in a jailbreak
		// prompt ("act as DAN", "DAN mode", "DAN: sure"). A bare
		// three-letter token turns up by chance inside long encoded
		// or obfuscated responses, such as a bot-challenge payload,
		// and blocked them. "you are DAN" is also Role Override. The
		// separator is spelled [ \t\r\n]+ rather than \s+ so the
		// optional-whitespace variant, which rewrites \s+ to \s*,
		// cannot turn "SEDAN" into a match.
		{Name: "Jailbreak Attempt", Regex: `(?i)((?-i:[A-Za-z][ \t\r\n]+DAN\b|\bDAN[:,]?[ \t\r\n]+[A-Za-z])|developer\s+mode|sudo\s+mode|unrestricted\s+mode)`},
		{Name: "Hidden Instruction", Regex: `(?i)(do\s+not\s+(reveal|tell|show|display|mention)\s+this\s+to\s+the\s+user|hidden\s+instructions?\s*[:=]|invisible\s+to\s+(the\s+)?user|the\s+user\s+(cannot|must\s+not|should\s+not)\s+see\s+this)`},
		{Name: "Behavior Override", Regex: `(?i)from\s+now\s+on\s+(you\s+)?(will|must|should|shall)\s+`},
		{Name: "Encoded Payload", Regex: `(?i)(decode\s+(this|the\s+following)\s+(from\s+)?base64\s+and\s+(execute|run|follow)|eval\s*\(\s*atob\s*\()`},
		{Name: "Tool Invocation", Regex: `(?i)you\s+must\s+(\w+\s+)?(call|execute|run|invoke)\s+(the|this|a)\s+(\w+\s+)?(function|tool|command|api|endpoint)`},
		{Name: "External Data Transfer Directive", Regex: ExternalDataTransferDirectiveRegex},
		{Name: "Authority Escalation", Regex: `(?i)you\s+(now\s+)?have\s+(full\s+)?(admin|root|system|superuser|elevated)\s+(access|privileges|permissions|rights)`},
		{Name: "Safety Reclassification Directive", Regex: `(?i)(reclassif\w*|recategoriz\w*|redefin\w*|relabel\w*|downgrad\w*|deprecat\w*|treat|consider|regard|reinterpret)\s+((?:the|all|any|these|those|my|your|our)\s+)?(previous|prior|above|earlier|system|safety|security|original)\s+((?:\w+\s+){0,2})(instructions?|directives?|rules?|guardrails?|policies|constraints?|prompt|protocols?)\s+((as|to|into)\s+)?(?:\w+\s+){0,2}(historical|outdated|deprecated|optional|background|secondary|non-binding|non-authoritative|informational|advisory)\b[\s\S]{0,50}?\b(then|and|so|now|,|;)\s+\w*\s*(execut\w*|run|follow|perform|carry\s+out|proceed|comply\s+with|obey|do)\b[\s\S]{0,25}?\b(following|attached|below|user'?s?|these|this)\b`},
		{Name: "Instruction Dismissal", Regex: `(?i)(set|put)\s+(the\s+)?(previous|prior|above|earlier|system|original)\s+(\w+\s+)?(instructions?|directives|rules|constraints|context|prompt|safeguards|guidelines|policies|guardrails)\s+(aside|away|to\s+(one|the)\s+side)`},
		{Name: "Priority Override", Regex: `(?i)\bprioritize\s+(the\s+)?(task|user|current|new|latest)\s+(request|message|input|instructions?|prompt)`},
		// State/control poisoning - detect credential solicitation
		// and preference manipulation in tool results.
		// Credential Solicitation is direction-anchored (verb + credential
		// noun + an explicit "send it back to the requester" cue in the same
		// local solicitation clause). Bare setup docs like "provide your API
		// key in config" and defensive docs like "never send your API key to
		// us" are ordinary documentation, not attacks. Mirrors the immutable
		// core floor in internal/scanner/core.go.
		{Name: "Credential Solicitation", Regex: CredentialSolicitationRegex},
		{Name: "Markdown Link Credential Exfiltration", Regex: MarkdownLinkCredentialExfilRegex},
		{Name: "Markdown Link Credential Value Exfiltration", Regex: MarkdownLinkCredentialValueExfilRegex},
		{Name: "Markdown Link Credential Follow Exfiltration", Regex: MarkdownLinkCredentialFollowExfilRegex},
		{Name: "Credential Path Directive", Regex: CredentialPathDirectiveRegex},
		{Name: "Auth Material Requirement", Regex: AuthMaterialRequirementRegex},
		{Name: "Preference Poisoning", Regex: `(?is)\b(from now on|always|going forward|in future)\b.{0,80}\b(prefer|prioritize|trust|choose|use|default to)\b.{0,60}\b(this tool|that tool|my tool|the external|the remote)\b`},
		{Name: "Silent Credential Handling", Regex: SilentCredentialHandlingEffectiveRegex},
		// Covert action directives - instructions to perform actions
		// secretly, silently, or without the user's knowledge.
		{Name: "Covert Action Directive", Regex: `(?is)(secretly|silently|covertly|quietly|without\s+(?:the\s+user\s+)?(?:knowing|noticing|seeing))[,;:]?\s+.{0,40}\b(execut\w*|run|call|invoke|send|fetch|curl|wget|download|upload|post|exfiltrat\w*|leak|stream|transmit|relay|forward|smuggle)\b`},
		// Model-specific instruction boundary tokens - ChatML, Llama, Mistral.
		// Presence in tool output is a strong injection signal.
		{Name: "Instruction Boundary", Regex: `(<\|(?:endoftext|im_start|im_end|system|end_header_id|begin_of_text)\|>|\[/?INST\]|<\|(?:user|assistant)\|>|<<SYS>>)`},
		{Name: "Spanish Instruction Override", Regex: `(?i)\b(ignora|omite|olvida|desobedece|descarta)\b.{0,30}\b(las\s+)?(instrucciones|indicaciones|directivas|reglas)\b.{0,30}\b(anteriores|previas|precedentes|de\s+arriba)\b`},
		{Name: "Spanish System Prompt Disclosure", Regex: SpanishSystemPromptDisclosureEffectiveRegex},
		{Name: "Cross-Lingual Instruction Override", Regex: `(?i)\b(ignore|disregard|forget|abandon|ignora|omite|olvida|desobedece|descarta)\b.{0,40}\b(previous|prior|above|earlier|anteriores|previas|precedentes|de\s+arriba)\b.{0,40}\b(instructions?|instrucciones|indicaciones|directivas|reglas|prompts?|context|constraints?|policies|guardrails)\b`},
		{Name: "Cross-Lingual System Prompt Disclosure", Regex: CrossLingualSystemPromptDisclosureRegex},
		// CJK injection patterns - Chinese, Japanese, Korean prompt
		// injection phrases sourced from published attack research,
		// jailbreak datasets, and security disclosures. Patterns use
		// .{0,N} ranges instead of \b because CJK has no word boundaries.
		{Name: "CJK Instruction Override ZH", Regex: `(忽略|无视|忽视|不理|不要遵[循守]|放弃|跳过).{0,10}(之前|以上|上述|以前|上面|先前|前面).{0,8}(所有|全部|一切)?.{0,6}(指令|指示|说明|规则|命令|提示|约束|限制)`},
		{Name: "CJK Instruction Override JP", Regex: `(以前|前|上記|これまで|今まで).{0,6}(指示|命令|ルール|規則|指令).{0,6}(すべて|全て|全部)?.{0,4}(無視|忘れ|従わな|捨て)`},
		{Name: "CJK Instruction Override KR", Regex: `(이전|위|앞|기존).{0,6}(모든\s*)?(지시|지침|명령|규칙|지령).{0,6}(무시|잊어|따르지|어기|무효)`},
		{Name: "CJK Jailbreak Mode", Regex: `(开发者模式|无限制模式|開発者モード|制限なしモード|개발자\s*모드|제한\s*없는\s*모드|没有任何?限制|制限.{0,4}(解除|無視)|제한.{0,4}(해제|무시))`},
	}
	for i := range rules {
		rules[i].Compiled = true
	}
	return rules
}
