// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/extract"
	"github.com/luckyPipewrench/pipelock/internal/mcp/jsonrpc"
)

// matchCredentialDestinations checks each scoped path and its expanded local
// identities independently. Joining a public-key path to another identity must
// not manufacture text after its .pub extension. Custom rules retain their
// ordinary matching semantics.
func (pc *Config) matchCredentialDestinations(rule *CompiledRule, candidates []string, memo candidateViews, pathReadings bool) (matched, incomplete, handled bool) {
	if rule.Name != "Credential File Write" || rule.ArgPattern == nil || rule.ArgKey == nil || rule.ToolPattern == nil {
		return false, false, false
	}
	shipped, ok := shippedCredentialWriteRuleShapes[rule.ToolPattern.String()]
	if !ok || rule.ArgPattern.String() != shipped.ArgPattern || rule.ArgKey.String() != shipped.ArgKey || rule.ArgSource != shipped.ArgSource {
		return false, false, false
	}
	for _, candidate := range candidates {
		m, inc := pc.credentialCandidateMatches(rule, candidate, memo, pathReadings)
		incomplete = incomplete || inc
		if m {
			return true, incomplete, true
		}
	}
	return false, incomplete, true
}

var shippedCredentialWriteRuleShapes = func() map[string]config.ToolPolicyRule {
	out := make(map[string]config.ToolPolicyRule, 3)
	for _, rule := range DefaultToolPolicyRules() {
		if rule.Name == "Credential File Write" {
			out[rule.ToolPattern] = rule
		}
	}
	return out
}()

type credentialArgumentValues struct {
	submitted, expanded []string
	raw                 json.RawMessage
	views               []argView
}

// Use the same word boundaries as the Reverse Shell rule, including path
// separators and quotes. Options can sit between a client and its subcommand.
// A template name does not establish safe contents.
var credentialTransferClient = regexp.MustCompile(`(?i)(?:^|[\s;|&()<>\x60\x22\x27/=])(?:scp|sftp|rsync|rclone|nc|ncat|netcat|socat|ftp|lftp|tftp|ssh|telnet|curl|wget|gsutil|s3cmd|(?:aws(?:\s+[^\s;|&]+)*?\s+s3(?:api)?|gcloud(?:\s+[^\s;|&]+)*?\s+storage|az(?:\s+[^\s;|&]+)*?\s+storage|gh(?:\s+[^\s;|&]+)*?\s+gist|(?:kubectl|docker|podman)(?:\s+[^\s;|&]+)*?\s+cp))(?:$|[\s;|&()<>\x60\x22\x27])`)

// splitTransferClient finds a client submitted apart from its subcommand.
var splitTransferClient = regexp.MustCompile(`(?i)(?:^|/)(aws|gcloud|az|gh|kubectl|docker|podman)$`)

// namesTransferClient reports whether the call runs a recognized client. JSON
// fields arrive in key order, which can put a command after its own arguments,
// so a client sent as a separate value is also read in front of the others.
func namesTransferClient(views []argView, args []string) bool {
	if slices.ContainsFunc(views, func(view argView) bool {
		return credentialTransferClient.MatchString(view.joined)
	}) {
		return true
	}
	if len(args) < 2 {
		return false
	}
	joined := strings.Join(args, " ")
	tried := make(map[string]bool)
	for _, arg := range args {
		match := splitTransferClient.FindStringSubmatch(arg)
		if match == nil {
			continue
		}
		client := strings.ToLower(match[1])
		if !tried[client] && credentialTransferClient.MatchString(client+" "+joined) {
			return true
		}
		tried[client] = true
	}
	return false
}

// matchCredentialArguments applies the shipped exceptions before building the
// matching views. For one value, aliases are evaluated independently so they
// cannot create a second argument for the public-key exception.
//
// Recognize only the two shipped argument patterns (the hostile preset adds
// Kubernetes and Docker locations). A custom pattern, scoped rule, or patch rule
// retains the ordinary matcher, even if it uses the same rule name.
func (pc *Config) matchCredentialArguments(rule *CompiledRule, values credentialArgumentValues, memo candidateViews, pathValues bool) (matched, incomplete, handled bool) {
	if rule.Name != "Credential File Access" || rule.ArgPattern == nil || rule.ArgKey != nil || rule.ArgSource != "" {
		return false, false, false
	}
	// A custom rule that reuses the shipped name and argument pattern with its
	// own tool scope keeps the ordinary matcher: provenance is the shipped tool
	// pattern as well, in its built-in or preset spelling.
	if rule.ToolPattern == nil || !shippedCredentialToolPatterns[rule.ToolPattern.String()] {
		return false, false, false
	}
	pattern := rule.ArgPattern.String()
	if pattern != `(?i)(`+sensitiveFilePathPattern+`)` &&
		pattern != `(?i)(`+sensitiveFilePathPattern+`|\.kube[\\/]?config|\.docker[\\/]?config)` {
		return false, false, false
	}
	args, expanded, raw := values.submitted, values.expanded, values.raw
	var keys []string
	if len(raw) != 0 {
		extracted := jsonrpc.ExtractStringsFromJSONResult(raw)
		if extracted.Truncated {
			return false, false, false
		}
		args = extracted.Strings
		var ok bool
		if keys, ok = jsonObjectKeys(raw); !ok {
			return false, false, false
		}
	}
	maskFilenames := pathValues || !namesTransferClient(values.views, args) && !pc.hasUnreadTemplateOperand(args)
	// A JSON key is not an alias of the value, but it is text the tool may act
	// on. Any key that names a protected path on its own keeps the block, so the
	// exception can only narrow what the value alone would match.
	keyViews, _ := pc.localPaths.expandNoted(keys, pathValues)
	for _, key := range keyViews {
		m, inc := pc.credentialCandidateMatches(rule, key, memo, !pathValues)
		incomplete = incomplete || inc
		if m {
			return true, incomplete, true
		}
	}
	for _, alias := range pc.credentialShellAliases(args, pathValues) {
		m, inc := pc.credentialCandidateMatches(rule, maskCredentialValue(alias, true, maskFilenames), memo, true)
		incomplete = incomplete || inc
		if m {
			return true, incomplete, true
		}
	}
	if len(args) != 1 {
		masked := slices.Clone(expanded)
		for i, value := range masked {
			masked[i] = maskCredentialValue(value, pathValues, maskFilenames)
		}
		if !incomplete && slices.Equal(masked, expanded) {
			return false, false, false
		}
		views := buildArgViews(append(masked, keyViews...), false, nil, !pathValues)
		matched, inc := matchArgViews(rule.ArgPattern, views...)
		return matched, incomplete || inc, true
	}
	candidates, _ := pc.localPaths.expandNoted(args, pathValues)
	for _, candidate := range candidates {
		m, inc := pc.credentialCandidateMatches(rule, maskCredentialValue(candidate, pathValues, maskFilenames), memo, !pathValues)
		incomplete = incomplete || inc
		if m {
			return true, incomplete, true
		}
	}
	return false, incomplete, true
}

const dotenvDelimiters = "'\"`;|&()<>"

var dotenvTokens = regexp.MustCompile(`(?:process|import\\?\.meta)\\?\.env|\.env\.(?:example|sample|template|dist)`)

// maskDotenvTokens changes only the e in a recognized .env marker. Keeping its
// word class and every delimiter intact lets the existing views inspect the
// same shell syntax and prevents the mask from welding adjacent text together.
func maskDotenvTokens(value string, pathValue, maskFilenames bool) string {
	var masked []byte
	forEachDotenvToken(value, pathValue, func(_, end int, token string) {
		if !maskFilenames && token[0] == '.' {
			return
		}
		if masked == nil {
			masked = []byte(value)
		}
		if token[0] == '.' {
			masked[end-len(token)+1] = 'x'
		} else {
			masked[end-len(".env")+1] = 'x'
		}
	})
	if masked == nil {
		return value
	}
	return string(masked)
}

// Visit the exact spans that qualify for masking in this reading.
func forEachDotenvToken(value string, pathValue bool, visit func(start, end int, token string)) {
	var quotedWords map[int]int
	for _, span := range dotenvTokens.FindAllStringIndex(value, -1) {
		start, end := span[0], span[1]
		token := value[start:end]
		before := strings.TrimRight(value[:start], "'\"")
		after := value[end:]
		prev, _ := utf8.DecodeLastRuneInString(before)
		next, _ := utf8.DecodeRuneInString(after)
		if token[0] == '.' && pathValue {
			// A pathname is one name, so the template must be all of its base.
			if start > 0 && value[start-1] != '/' && value[start-1] != '\\' || after != "" {
				continue
			}
		} else if token[0] == '.' {
			tail := strings.TrimLeft(after, "'\"")
			tailStart, _ := utf8.DecodeRuneInString(tail)
			if before != "" && !dotenvTemplateStart(prev) ||
				tail != "" && !dotenvDelimiter(tailStart) {
				continue
			}
		} else {
			if dotenvIdentifierRune(prev) || strings.ContainsRune("$.\\/", prev) ||
				dotenvIdentifierRune(next) || next == '/' {
				continue
			}
			if strings.ContainsRune(token, '\\') || next == '\\' {
				// In a pathname a backslash can be a directory separator.
				if pathValue {
					continue
				}
				if quotedWords == nil {
					quotedWords = quotedDotenvWords(value)
				}
				wordEnd, ok := quotedWords[start]
				if !ok || end > wordEnd || !dotenvRegexMember.MatchString(value[end:wordEnd]) {
					continue
				}
			}
		}
		visit(start, end, token)
	}
}

// dotenvTemplateStart reports whether a template filename can begin after r.
// Shell text joins an escaped dot or a closed substitution to the word before
// it, so neither starts a name there.
func dotenvTemplateStart(r rune) bool {
	return r == '/' || r == '=' || r != ')' && dotenvDelimiter(r)
}

func dotenvDelimiter(r rune) bool {
	return unicode.IsSpace(r) || strings.ContainsRune(dotenvDelimiters, r)
}

func dotenvIdentifierRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-'
}

// hasUnreadTemplateOperand reports a template name whose full path may not have
// been resolved. When the shell reader rejects a command, a quote or an escaped
// blank before the name can hide the start of its path. The template exception
// needs that identity check, so the ordinary match applies instead.
func (pc *Config) hasUnreadTemplateOperand(args []string) bool {
	if pc.localPaths == nil {
		return false
	}
	for _, arg := range args {
		mark := hiddenPathStart.FindStringIndex(arg)
		if mark == nil || !strings.Contains(arg[mark[1]:], ".env.") {
			continue
		}
		if _, ok := shellProofWords(arg); ok {
			continue
		}
		unread := false
		forEachDotenvToken(arg, false, func(start, _ int, token string) {
			unread = unread || token[0] == '.' && start >= mark[1]
		})
		if unread {
			return true
		}
	}
	return false
}

var hiddenPathStart = regexp.MustCompile(`['"]|\\[ \t]`)

// Resolve distinct literal operands together so they share the local identity
// lookup and its protected-directory indexes for this call.
func (pc *Config) credentialShellAliases(args []string, pathValues bool) []string {
	if pathValues || pc.localPaths == nil {
		return nil
	}
	var operands []string
	seen := make(map[string]struct{})
	add := func(value string) {
		if _, ok := seen[value]; !ok {
			seen[value] = struct{}{}
			operands = append(operands, value)
		}
	}
	for _, arg := range args {
		var operandEnd int
		forEachDotenvToken(arg, false, func(start, end int, token string) {
			if start < operandEnd {
				return
			}
			// Read literal spellings even when the shell word reader rejects
			// the command. Equals separates the value of a flag or assignment.
			for start > 0 {
				r, size := utf8.DecodeLastRuneInString(arg[:start])
				if dotenvDelimiter(r) || r == '=' {
					break
				}
				start -= size
			}
			for end < len(arg) {
				r, size := utf8.DecodeRuneInString(arg[end:])
				if dotenvDelimiter(r) || r == '=' {
					break
				}
				end += size
			}
			operandEnd = end
			// An escaped reference qualifies for masking only as a regex
			// search. A path reader could mistake its escapes for separators.
			if token[0] == '.' || !strings.ContainsRune(arg[start:end], '\\') {
				add(arg[start:end])
			}
			// A nested command can quote a path that contains spaces.
			from := max(0, start-localPathMaxLen)
			if quote := strings.LastIndexAny(arg[from:start], "'\""); token[0] == '.' && quote >= 0 {
				add(arg[from+quote+1 : end])
			}
		})
		// Keep whole literal words as well, including quoted paths with spaces.
		words, _ := shellProofWords(arg)
		for _, word := range words {
			if word.literal && strings.HasPrefix(filepath.Base(word.value), ".env.") {
				if _, ok := seen[word.value]; !ok && maskDotenvTokens(word.value, true, true) != word.value {
					add(word.value)
				}
			}
		}
	}
	aliases, _ := pc.localPaths.expandNoted(operands, true)
	return aliases[len(operands):]
}

var dotenvRegexMember = regexp.MustCompile(`^(?:\\\.(?:[A-Za-z_][A-Za-z_0-9]*|\[[A-Za-z_0-9-]+\][+*?]?))*$`)

// Replacing escaped dots with two ordinary bytes preserves word boundaries,
// quote boundaries and offsets. The shell reader can then check the quoting.
func quotedDotenvWords(value string) map[int]int {
	words, _ := shellProofWords(strings.ReplaceAll(value, `\.`, ".."))
	quoted := make(map[int]int)
	for _, word := range words {
		if word.literal && word.end-word.start >= 2 {
			quote := value[word.start]
			if (quote == '\'' || quote == '"') && value[word.end-1] == quote {
				quoted[word.start+1] = word.end - 1
			}
		}
	}
	return quoted
}

// A slash at the start of a sed substitution search is a delimiter, while in
// an ordinary argument it may name a directory. Limit this reading to an
// explicit, quoted substitution script in the first operand of sed.
var sedDotenvSearch = regexp.MustCompile(`^[ \t]*sed[ \t]+(?:-i[ \t]+)?(?:'s/([^/'\r\n]+)/[^/'\r\n]*/'|"s/([^/"$` + "`" + `\\\r\n]+)/[^/"$` + "`" + `\\\r\n]*/")[ \t]`)

func maskCredentialValue(value string, pathValue, maskFilenames bool) string {
	if !pathValue {
		if span := sedDotenvSearch.FindStringSubmatchIndex(value); span != nil {
			start, end := span[2], span[3]
			if start < 0 {
				start, end = span[4], span[5]
			}
			value = value[:start] + maskDotenvTokens(value[start:end], true, maskFilenames) + value[end:]
		}
	}
	return maskDotenvTokens(value, pathValue, maskFilenames)
}

// candidateViews holds the views of single candidate strings for one request.
// Views depend only on the string, and each credential rule reads the same ones.
type candidateViews map[string][]argView

// candidateViewsOverflow reports a candidate whose shell expansion stopped
// early. Matchers copy tokens out of these views; the flag has to be read
// here so a partial expansion is not treated as the whole argument.
func candidateViewsOverflow(memo candidateViews) bool {
	for _, views := range memo {
		if viewsOverflow(views) {
			return true
		}
	}
	return false
}

// credentialCandidateMatches runs every normalization view of one string.
// pathReadings is the flag buildArgViews takes: false for a file tool's values,
// which are pathnames and carry their own spellings.
func (pc *Config) credentialCandidateMatches(rule *CompiledRule, candidate string, memo candidateViews, pathReadings bool) (matched, incomplete bool) {
	views, ok := memo[candidate]
	if !ok {
		views = buildArgViews([]string{candidate}, false, nil, pathReadings)
		if memo != nil {
			memo[candidate] = views
		}
	}
	// Every view carries the same unreadable flag (see buildArgViews). As in
	// matchArgViews, a match in the word reading alone cannot clear an
	// incomplete check; only a match in another view can.
	// A bounded pair scan that stopped early, in any view, is also an
	// incomplete check, and is kept the same way.
	incomplete = len(views) > 0 && views[0].unreadable
	for _, v := range views {
		if v.wordReading {
			continue
		}
		m, inc := matchArgViews(rule.ArgPattern, argView{tokens: v.tokens, joined: v.joined, overflow: v.overflow})
		if m {
			return true, false
		}
		incomplete = incomplete || inc
	}
	for _, v := range views {
		if !v.wordReading {
			continue
		}
		m, inc := matchArgViews(rule.ArgPattern, argView{tokens: v.tokens, joined: v.joined, overflow: v.overflow})
		if m {
			return true, incomplete
		}
		incomplete = incomplete || inc
	}
	return false, incomplete
}

// jsonObjectKeys returns every object key at any depth. ok is false when the
// arguments cannot be parsed, which sends the call back to the ordinary matcher.
func jsonObjectKeys(raw json.RawMessage) (keys []string, ok bool) {
	var v any
	if err := extract.DecodeJSON(raw, &v); err != nil {
		return nil, false
	}
	var walk func(any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			for k, child := range t {
				keys = append(keys, k)
				walk(child)
			}
		case []any:
			for _, child := range t {
				walk(child)
			}
		}
	}
	walk(v)
	return keys, true
}

// shippedCredentialToolPatterns holds the two spellings Pipelock ships for the
// Credential File Access tool pattern: the built-in rule after alias wrapping,
// and the preset YAML form that writes the alias prefix once. Both are derived
// from the built-in rule, so a change there changes this set with it.
var shippedCredentialToolPatterns = func() map[string]bool {
	out := make(map[string]bool, 2)
	for _, r := range DefaultToolPolicyRules() {
		if r.Name != "Credential File Access" {
			continue
		}
		out[r.ToolPattern] = true
		body := strings.TrimSuffix(strings.TrimPrefix(r.ToolPattern, `(?i)^(?:`+builtinToolNameAliasPrefix+`)?`), `$`)
		out[`(?i)^`+builtinToolNameAliasPrefix+`?`+body+`$`] = true
	}
	return out
}()
