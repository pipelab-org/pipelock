// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package policy provides MCP tool call policy rules for pre-execution checking.
// Rules match tool names and argument patterns to detect dangerous operations.
package policy

import (
	"bytes"
	"encoding/json"
	"io"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/extract"
	"github.com/luckyPipewrench/pipelock/internal/mcp/a2amethods"
	"github.com/luckyPipewrench/pipelock/internal/mcp/door"
	"github.com/luckyPipewrench/pipelock/internal/mcp/jsonrpc"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
	"github.com/luckyPipewrench/pipelock/internal/redact"
)

const (
	uninspectableJSONDepthRule    = "uninspectable_json_depth"
	uninspectablePatchTargetsRule = "uninspectable_patch_targets"
	// uninspectableShellConstructionRule names a block for shell text whose
	// variable expansion would pass maxShellConstructionLen. Blocking, rather
	// than reporting an incomplete check, keeps padding from turning a rule
	// match into a warning.
	uninspectableShellConstructionRule = "uninspectable_shell_construction"
	duplicateJSONKeyRule               = "duplicate_json_object_key"
	invalidJSONKeyInputRule            = "invalid_json_key_input"
	malformedA2AParamsRule             = "malformed_a2a_params"
	// incompletePairCheckRule names the signal for a rule whose check could
	// not rule out a match: its pairwise view could not cover an over-long
	// argument list, or it matches only across separate commands. Its action
	// comes from mcp_tool_policy.on_incomplete_check.
	incompletePairCheckRule = IncompletePairCheckRule
)

// IncompletePairCheckRule is the rule name a verdict carries when a rule's
// check could not rule out a match; Verdict.IncompleteRules names those rules.
const IncompletePairCheckRule = "incomplete_pair_check"

// shellExpansionRe matches shell variable expansions used as whitespace substitutes.
// Attackers use ${IFS} or $IFS to replace spaces: "rm${IFS}-rf" expands to "rm -rf"
// at runtime, but policy sees the literal "${IFS}" token. Normalizing these to spaces
// before regex matching ensures policy catches the intended command.
//
// Covers common parameter expansion forms:
//   - $IFS (bare), ${IFS} (braced)
//   - ${IFS:0:1} (substring), ${IFS%%?} / ${IFS#?} (pattern removal)
//   - ${!IFS} (indirect expansion)
var shellExpansionRe = regexp.MustCompile(`\$\{!?IFS(?:[^a-zA-Z0-9_}][^}]*)?\}|\$IFS\b`)

// shellOctalRe matches shell octal escape sequences (\NNN where N is 0-7).
// In bash, $'\155' decodes to 'm'. Decoding these reveals the intended command:
// "r\155 -rf" becomes "rm -rf". Must run before shellEscapeRe.
var shellOctalRe = regexp.MustCompile(`\\([0-7]{1,3})`)

// shellHexRe matches shell hex escape sequences (\xHH).
// In bash, $'\x6d' decodes to 'm'. Decoding these reveals the intended command.
var shellHexRe = regexp.MustCompile(`\\x([0-9a-fA-F]{2})`)

// shellEscapeRe matches backslash-escaped word characters used to break command
// keywords. In bash, backslash before a non-special character is a no-op:
// "r\m -rf" executes identically to "rm -rf". Stripping these lets policy
// regex see the intended command. Runs after octal/hex decode.
var shellEscapeRe = regexp.MustCompile(`\\(\w)`)

// shellPositionalRe strips $@ and $* which expand to empty when there are no
// positional parameters (the common case in non-interactive MCP tool calls).
// Attackers insert these to break command keywords: "r$@m" → "rm".
// Only covers $@ $* ${@} ${*} - these are reliably empty in MCP contexts.
// Does NOT strip $0-$9, $?, $_, etc. which are non-empty in real bash.
//
// Assumption: MCP tool calls execute commands without positional parameters.
// If a wrapper script passes args into the shell (e.g. "set -- X; r$@m"),
// $@ is non-empty and stripping it synthesizes a false match. This is an
// accepted trade-off: blocking a benign wrapped command is safer than
// letting "r$@m -rf /" through in the vastly more common parameterless case.
var shellPositionalRe = regexp.MustCompile(`\$\{[@*]\}|\$[@*]`)

// shellHomeSlashRe matches parameter substring expansions that evaluate to "/"
// at runtime. Attackers use these to build file paths dynamically:
// "cat ${HOME:0:1}etc${HOME:0:1}passwd" → "cat /etc/passwd".
// Covers both bash substring forms:
//   - ${HOME:0:1} (standard offset:length)
//   - ${HOME::1}  (omitted offset, equivalent to :0:1)
//
// Matches HOME, PWD, OLDPWD - variables whose first character is always "/".
var shellHomeSlashRe = regexp.MustCompile(`\$\{(?:HOME|PWD|OLDPWD)(?::0:1|::1)\}`)

// simpleCmdSubRe matches simple command substitutions used to build command names.
// $(printf rm), $(echo rm), and $(printf %s rm) are evasion techniques that hide
// the real command. The optional (?:['"]?%\S*['"]?\s+)* handles printf format
// arguments: $(printf %s rm), $(printf '%b' rm), etc.
var simpleCmdSubRe = regexp.MustCompile(`\$\(\s*(?:echo|printf)\s+(?:['"]?%\S*['"]?\s+)*['"]?(\w+)['"]?\s*\)`)

// backtickCmdSubRe matches backtick command substitutions equivalent to $().
// `printf rm`, `echo rm` are evasion techniques identical to $(printf rm).
// Those forms are unwrapped here. Other backticks stay until assignments
// have been read, then they are removed. Stripping them first turns
// "A=r `true`" into the command word true and drops an assignment bash
// keeps when the substitution prints nothing.
var backtickCmdSubRe = regexp.MustCompile("`\\s*(?:echo|printf)\\s+(?:['\"]?%\\S*['\"]?\\s+)*['\"]?(\\w+)['\"]?\\s*`")

// braceExpansionRe matches bash brace expansion used to construct commands.
// {rm,-rf,/tmp} expands to "rm -rf /tmp" at runtime. Requires at least two
// comma-separated items. Items may be empty to catch evasion patterns like
// {rm,} (trailing empty) and {,rm} (leading empty), both of which bash
// expands to include "rm". At least one item must contain a shell-safe
// character to avoid false positives on JSON or other brace-delimited syntax.
var braceExpansionRe = regexp.MustCompile(`\{([\w./:~@=*?+-]*(?:,[\w./:~@=*?+-]*)+)\}`)

// shellQuoteStripper removes shell quoting artifacts left over from ANSI-C
// quoting (e.g. $'\x6d' framing). After decodeShellEscapes, r$'\x6d' becomes
// r$'m' - the $' prefix and trailing quote prevent regex from seeing "rm".
// The $' pair is stripped first (ANSI-C opening), then remaining lone quotes.
// Backticks are not removed here; normalizeArgTokensRead removes them after
// assignments are read.
var shellQuoteStripper = strings.NewReplacer("$'", "", `$"`, "", "'", "", `"`, "")

// policyPreNormalize maps ambiguous confusables to their command-relevant Latin
// equivalent. The shared confusableMap maps Cyrillic у → 'y' (correct for injection
// detection: "you are now"), but this creates a bypass for command matching:
// c\u0443rl normalizes to "cyrl" instead of "curl", evading the Network Exfiltration
// rule. This replacer runs BEFORE normalize.ForMatching in the policy-specific
// normalization view only.
//
// IMPORTANT: Some mappings here conflict with the shared confusable map:
//   - в → 'b' here vs в → 'v' in confusableMap (affects mv, vi, shred)
//   - н → 'n' here vs н → 'h' in confusableMap (affects sh, shred)
//
// The policy matcher uses dual-view matching to handle this: it checks BOTH
// the policy-normalized form (pre-normalizer + ForMatching) and the baseline
// form (ForMatching only). A match on either view triggers the rule.
var policyPreNormalize = strings.NewReplacer(
	"\u0443", "u", // Cyrillic у - used as 'u' in curl/sudo/su/run
	"\u0423", "U", // Cyrillic У (uppercase)
	"\u0432", "b", // Cyrillic в - used as 'b' in bash/base64
	"\u0412", "B", // Cyrillic В (uppercase)
	"\u043D", "n", // Cyrillic н - used as 'n' in node/npm/nc
	"\u041D", "N", // Cyrillic Н (uppercase)
)

// Config holds compiled tool call policy rules for pre-execution checking.
// A nil Config disables policy checking.
type Config struct {
	Action                string // default action: warn, block, redirect
	Rules                 []*CompiledRule
	RedirectProfiles      map[string]config.RedirectProfile      // keyed by profile name
	DeferResolverProfiles map[string]config.DeferResolverProfile // keyed by profile name

	// IncompleteAction applies when a rule's pairwise view stops before it
	// covers every distinct token: warn (default when empty) or block.
	IncompleteAction string

	// localPaths, when set, also matches what submitted paths resolve to on
	// this host. See EnableLocalPathIdentity.
	localPaths *localPathIdentity
}

// CompiledRule holds a pre-compiled policy rule ready for matching.
type CompiledRule struct {
	Name             string
	ToolPattern      *regexp.Regexp
	ArgPattern       *regexp.Regexp // nil = match on tool name alone
	ArgKey           *regexp.Regexp // nil = match all arg values; non-nil = scope to matching keys
	ArgSource        string
	ArgType          string
	ArgNumberGT      *json.Number
	ArgNumberLT      *json.Number
	ArgLenGT         *int
	ArgLenLT         *int
	ArgValueIn       map[string]struct{}
	Action           string // per-rule override, empty = use Config.Action
	RedirectProfile  string // key in redirect_profiles (when action=redirect)
	ResolutionPolicy config.DeferResolutionPolicy

	callerSelectorDescription string
	callers                   []config.MCPDoorEnrollment
	exceptCallers             []config.MCPDoorEnrollment
}

type requestCaller struct {
	door     bool
	identity *door.Identity
}

// matchesCaller applies the selector to the verifier's exact subject/client pair.
func (r *CompiledRule) matchesCaller(caller requestCaller) bool {
	if r.callers == nil && r.exceptCallers == nil {
		return true
	}
	if caller.identity == nil {
		// A door request without its verified identity cannot take an
		// exemption or skip a caller-scoped rule.
		return caller.door || r.callers == nil
	}
	pair := config.MCPDoorEnrollment{Subject: caller.identity.Subject, ClientID: caller.identity.ClientID}
	if r.callers != nil {
		return slices.Contains(r.callers, pair)
	}
	return !slices.Contains(r.exceptCallers, pair)
}

// Verdict describes the outcome of checking a tool call against policy.
type Verdict struct {
	Matched          bool
	Action           string   // effective action (from rule override or default)
	Rules            []string // names of matched rules
	RedirectProfile  string   // redirect profile key (set when action=redirect)
	ResolutionPolicy config.DeferResolutionPolicy
	// Notes explain a cause the rule name does not show, such as a protected
	// directory that could not be listed to rule out a hard link. They never
	// change the action or the rule names.
	Notes []string
	// IncompleteRules names the rules behind IncompletePairCheckRule.
	IncompleteRules []string
	// RuleDecision is true only when the action comes entirely from
	// configured block, ask or warn rules that matched after a complete
	// evaluation. A verdict raised because input could not be inspected, or
	// because a rule check was incomplete, leaves it false, as does any
	// verdict built elsewhere. It is also false when a redirect or defer rule
	// matched: a stricter block hides that rule's handling, so the block is
	// not the whole decision.
	RuleDecision bool
}

// New compiles policy rules from config. Returns nil if disabled or no rules
// are configured. Panics on invalid regex; the caller must validate config
// first (config.Validate compiles all patterns).
func New(cfg config.MCPToolPolicy) *Config {
	if !cfg.Enabled || len(cfg.Rules) == 0 {
		return nil
	}
	pc := &Config{
		Action:                cfg.Action,
		IncompleteAction:      cfg.OnIncompleteCheck,
		RedirectProfiles:      cfg.RedirectProfiles,
		DeferResolverProfiles: cfg.DeferResolverProfiles,
	}
	for _, r := range cfg.Rules {
		compiled := &CompiledRule{
			Name:            r.Name,
			ToolPattern:     regexp.MustCompile(r.ToolPattern),
			ArgSource:       r.ArgSource,
			ArgType:         r.ArgType,
			ArgNumberGT:     r.ArgNumberGT,
			ArgNumberLT:     r.ArgNumberLT,
			ArgLenGT:        r.ArgLenGT,
			ArgLenLT:        r.ArgLenLT,
			Action:          r.Action,
			RedirectProfile: r.RedirectProfile,

			callerSelectorDescription: r.CallerSelectorDescription(),
			callers:                   slices.Clone(r.Callers),
			exceptCallers:             slices.Clone(r.ExceptCallers),
		}
		if r.ResolutionPolicy != nil {
			compiled.ResolutionPolicy = *r.ResolutionPolicy
		}
		if r.ArgPattern != "" {
			compiled.ArgPattern = regexp.MustCompile(r.ArgPattern)
		}
		if r.ArgKey != "" {
			compiled.ArgKey = regexp.MustCompile(r.ArgKey)
		}
		if len(r.ArgValueIn) > 0 {
			compiled.ArgValueIn = make(map[string]struct{}, len(r.ArgValueIn))
			for _, value := range r.ArgValueIn {
				compiled.ArgValueIn[value] = struct{}{}
			}
		}
		pc.Rules = append(pc.Rules, compiled)
	}
	return pc
}

// CallerSelectorNotes reports selectors that can affect a tool's door verdict.
// Diagnostics without a specific tool pass an empty name to list all selectors.
func (pc *Config) CallerSelectorNotes(toolName string) []string {
	if pc == nil {
		return nil
	}
	primary, baseline := policyToolNames(toolName)
	var notes []string
	for _, rule := range pc.Rules {
		if note := rule.callerSelectorDescription; note != "" && (toolName == "" || rule.matchesToolName(primary, baseline)) {
			notes = append(notes, note)
		}
	}
	return notes
}

func policyToolNames(toolName string) (primary, baseline string) {
	// The policy pre-normalizer maps Cyrillic в→b and н→n for names like
	// bash and nc. The shared map uses в→v and н→h for names like vi and sh.
	// Keep both views because applying the pre-normalizer loses the shared view.
	return normalize.ForMatching(policyPreNormalize.Replace(toolName)), normalize.ForMatching(toolName)
}

func (r *CompiledRule) matchesToolName(primary, baseline string) bool {
	return r.ToolPattern.MatchString(primary) || r.ToolPattern.MatchString(baseline)
}

// CheckToolCall evaluates a tool call against policy rules.
// toolName is the MCP tool name (params.name). argStrings are all string
// values extracted from params.arguments.
// Equivalent to CheckToolCallWithArgs(toolName, argStrings, nil).
func (pc *Config) CheckToolCall(toolName string, argStrings []string) Verdict {
	return pc.CheckToolCallWithArgs(toolName, argStrings, nil)
}

// CheckToolCallWithArgs evaluates a tool call against policy rules.
// argStrings contains all argument values (for rules without arg_key).
// rawArgs is the raw JSON arguments (for rules with arg_key or structural
// validators that need parsed argument values). rawArgs may be nil when callers
// cannot provide the original JSON.
//
// Three matching strategies handle different evasion techniques:
//  1. Joined string - catches array-split evasion (["rm","-rf","/"])
//  2. Individual strings - catches path patterns (.ssh/id_rsa)
//  3. Pairwise token combinations - catches map-ordering evasion where
//     command and flags land in separate values with non-deterministic order
func (pc *Config) CheckToolCallWithArgs(toolName string, argStrings []string, rawArgs json.RawMessage) Verdict {
	return pc.checkToolCallWithArgs(toolName, argStrings, rawArgs, toolCallOptions{checkInput: true, proofArgs: argStrings, proofShape: rawArgs})
}

// File target/destination names follow the shipped rule contracts; source and
// paths are the move/copy and multi-file reader carriers exercised by policy.
// location, relative_path and output follow TestPolicy_FileArgumentPathScope's
// alternate pathname contract, including filenames containing whitespace.
var fileDestinationArgumentKey = regexp.MustCompile(fileWriteDestinationKeyPattern)

var filePathArgumentKey = regexp.MustCompile(fileDestinationArgumentKey.String() + `|(?i)^(source|source_?path|paths)$`)

// pathnameValues returns the string values under pathname keys. A scoped rule
// uses its operator-supplied arg_key to select top-level pathname candidates,
// as ExtractStringsForKeys does, including custom keys. An unscoped rule reads
// a built-in pathname key at any depth, since a tool may
// nest its operands (an operation object, a list of operations). Every string
// under a pathname key is a value of that key; strings under other keys do not
// receive its whitespace-preserving pathname reading. Nesting past the shared
// extraction bound under a pathname key is reported rather than skipped, so the caller
// fails closed as it does for a scoped rule. ok is false when raw is not a JSON
// object, so no key tells path from content.
func pathnameValues(raw json.RawMessage, scope *regexp.Regexp) (paths []string, truncated, ok bool) {
	var parsed any
	if extract.DecodeJSON(raw, &parsed) != nil {
		return nil, false, false
	}
	top, isObject := parsed.(map[string]any)
	if !isObject {
		return nil, false, false
	}
	var leaves func(v any, depth int)
	leaves = func(v any, depth int) {
		if depth > extract.MaxExtractDepth {
			truncated = true
			return
		}
		switch val := v.(type) {
		case string:
			paths = append(paths, val)
		case []any:
			for _, item := range val {
				leaves(item, depth+1)
			}
		case map[string]any:
			for _, key := range jsonrpc.SortedKeys(val) {
				leaves(val[key], depth+1)
			}
		}
	}
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		if depth > extract.MaxExtractDepth {
			// Nothing below the bound is extracted as a value either; callers
			// that extract the values already treat that as uninspectable.
			return
		}
		switch val := v.(type) {
		case []any:
			for _, item := range val {
				walk(item, depth+1)
			}
		case map[string]any:
			for _, key := range jsonrpc.SortedKeys(val) {
				if filePathArgumentKey.MatchString(key) {
					leaves(val[key], depth+1)
					continue
				}
				walk(val[key], depth+1)
			}
		}
	}
	if scope == nil {
		walk(top, 0)
		return paths, truncated, true
	}
	for _, key := range jsonrpc.SortedKeys(top) {
		if scope.MatchString(key) {
			leaves(top[key], 0)
		}
	}
	return paths, truncated, true
}

// expandToolPaths retains the baseline local identity check for every submitted
// value, as written, and adds whitespace-preserving spellings only for explicit
// pathname fields. A name with a space under an unrecognized key is still
// followed, so a link to a protected file cannot hide behind one. A scoped
// rule cannot acquire paths from other keys. All values share one local identity
// pass so hard-link inspection does not repeat for each reading.
// Arguments with no JSON key to tell path from content keep every value as a
// candidate path, as a call without raw arguments does.
func (pc *Config) expandToolPaths(values []string, raw json.RawMessage, fileTool bool, scope *regexp.Regexp) ([]string, []string, bool) {
	if !fileTool {
		expanded, notes := pc.localPaths.expandNoted(values, false)
		return expanded, notes, false
	}
	paths := values
	if len(raw) != 0 {
		keyed, truncated, ok := pathnameValues(raw, scope)
		if truncated {
			return nil, nil, true
		}
		if ok {
			paths = keyed
		}
	}
	// The identity resolver refuses NUL, line breaks, hierarchical URLs and
	// oversized values. Single-line content that also names a local path remains
	// a candidate; excluding it would let an unrecognized pathname key bypass
	// the baseline identity check.
	expanded, notes := pc.localPaths.expandNoted(identityCandidates(paths, values), false)
	seen := make(map[string]bool)
	out := slices.Clone(values)
	for _, value := range values {
		seen[value] = true
	}
	for _, value := range expanded {
		if !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	return out, notes, false
}

// identityCandidates is the local identity lookup list: pathname-field values
// with their spellings, then every submitted value as written. Each distinct
// candidate appears once, so a value repeated many times in one call costs one
// filesystem lookup. Rule matching still sees every submitted value.
func identityCandidates(pathnames, values []string) []string {
	return uniqueStrings(append(withPathSpellings(pathnames, true), values...))
}

// uniqueStrings returns values without repeats, keeping first-seen order.
func uniqueStrings(values []string) []string {
	seen := make(map[string]bool, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		if !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	return out
}

// checkToolCallWithArgs checks argStrings. proofArgs and proofShape are the
// submitted values and the JSON that carried them, read for the Git builtin
// exception (see proveGitBuiltins); a shape is used only where it reproduces
// proofArgs.
type toolCallOptions struct {
	caller     requestCaller
	checkInput bool
	proofArgs  []string
	proofShape json.RawMessage
	shell      *shellRuleProof
}

func (pc *Config) checkToolCallWithArgs(toolName string, argStrings []string, rawArgs json.RawMessage, opts toolCallOptions) Verdict {
	checkInput, proofArgs, proofShape := opts.checkInput, opts.proofArgs, opts.proofShape
	if pc == nil || len(pc.Rules) == 0 {
		return Verdict{}
	}

	policyToolName, baselineToolName := policyToolNames(toolName)

	// Flatten multi-token values (e.g. "-r -f" → ["-r", "-f"]) so that
	// flags split within a single field are treated as separate tokens.
	//
	// Normalization pipeline (order matters):
	//  - Unicode normalization (zero-width, homoglyphs, combining marks)
	//  - Octal/hex escape decode (\155 → m, \x6d → m)
	//  - Backtick command substitution resolve (`printf rm` → rm)
	//  - Shell quote strip ($'...' framing, lone quotes, backticks)
	//  - Backslash escape strip (\m → m)
	//  - Positional parameter strip ($@ / $* → empty)
	//  - Command substitution + variable assignment resolve ($(printf rm) → rm)
	//  - HOME/PWD slash replacement (${HOME:0:1}, ${HOME::1} → /)
	//  - Brace expansion resolve ({rm,-rf,/tmp} → rm -rf /tmp)
	//  - Shell expansion normalize (${IFS} → space)
	//
	// Three normalization views catch different evasion strategies:
	//  - Primary (policy): policyPreNormalize + drop invisible (catches curl, bash, node)
	//  - Alt (policy): policyPreNormalize + invisible→space (catches ZW separators)
	//  - Baseline: no pre-normalizer + drop invisible (catches mv, shred, vi, sh via в→v, н→h)
	// A match on ANY view triggers the rule.
	//
	// With local path identity enabled, the resolved location of each submitted
	// path joins the match set, so a link to a protected file matches the rule
	// that protects it.
	//
	// Literal view: each submitted string exactly as sent. Normalization strips
	// shell quotes, which is right for command text but lets a file tool path
	// such as `id_rsa.p'ub` read as `id_rsa.pub` while the tool opens the file
	// with the quote in its name. Matching the literal string as well keeps a
	// normalized spelling from narrowing what a pattern sees.
	// The git tool's values are Git's argument list; JSON keys checked with
	// checkInput false are not (see CheckToolCallJSON).
	gitTool := checkInput && (gitToolName.MatchString(policyToolName) || gitToolName.MatchString(baselineToolName))
	// The proof reads the submitted values, before local path identities are
	// added to the values matched.
	proof := proveGitBuiltins(proofArgs, jsonArgCarriers(proofShape, proofArgs), gitTool)
	pathValues := pathValueToolName.MatchString(policyToolName) || pathValueToolName.MatchString(baselineToolName)
	matchArgs, linkNotes, truncatedPaths := pc.expandToolPaths(argStrings, proofShape, pathValues, nil)
	if truncatedPaths {
		return uninspectableJSONDepthVerdict()
	}
	views := buildArgViews(matchArgs, gitTool, &proof, !pathValues)
	if viewsOverflow(views) {
		return uninspectableShellConstructionVerdict()
	}
	if !checkInput {
		for i := range views {
			views[i].checkXargs = false
		}
	}

	// One command string usually reaches the credential checks unchanged, and
	// its views are the ones just built.
	credentialViews := candidateViews{}
	if len(matchArgs) == 1 {
		credentialViews[matchArgs[0]] = views
	}

	var matchedRules, incompleteRules []string
	uninspectableMatch := false
	routedMatch := false
	strictest := ""
	redirectProfile := ""
	var resolutionPolicy config.DeferResolutionPolicy
	var destinationViews []argView
	var ddCommentViews []argView
	ddCommentChecked := false
	var commandTargets *commandTargetMatch
	var commandTargetViews []argView
	// Whole-path candidates for wholePathFileRule: proved path values with
	// their spellings, and the views of the call's other strings.
	var wholeDestPaths []string
	var wholeDestOther []argView
	wholeDestReady := false
	var commandIncomplete []string
	var commandOverflowRules, commandPartialRules, commandPossibleRules []string
	destinationArgs, destinationShape, destinationProved := fileWriteDestinationArgs(toolName, proofArgs, proofShape)
	if destinationProved && !checkInput && !slices.Equal(argStrings, extract.AllStringsFromJSON(proofShape)) {
		// A key/value pass can narrow only the strings this JSON describes.
		destinationProved = false
	}

	for _, rule := range pc.Rules {
		if !rule.matchesCaller(opts.caller) {
			continue
		}
		// Check tool name against both normalization views.
		if !rule.matchesToolName(policyToolName, baselineToolName) {
			continue
		}

		// Key-scoped rules: extract only values under matching top-level keys,
		// then normalize and match those instead of all values. If raw
		// arguments are unavailable, skip best-effort pattern-only rules rather
		// than falling back to unscoped matching; structural validators need raw
		// JSON, so they fail closed instead.
		ruleViews := views
		if destinationProved && destinationScopedWriteRule(rule) {
			if destinationViews == nil {
				if !checkInput {
					keys, _ := jsonObjectKeys(proofShape)
					destinationArgs = append(destinationArgs, keys...)
				}
				expanded, notes, _ := pc.expandToolPaths(destinationArgs, destinationShape, true, nil)
				linkNotes = appendUniqueNotes(linkNotes, notes)
				destinationViews = buildArgViews(expanded, false, nil, false)
				if viewsOverflow(destinationViews) {
					return uninspectableShellConstructionVerdict()
				}
			}
			ruleViews = destinationViews
		}
		var wholePaths []string
		var wholeOther []argView
		wholeMode := false
		if destinationProved && destinationScopedWriteRule(rule) && wholePathFileRule(rule) {
			if !wholeDestReady {
				wholeDestReady = true
				keyed, truncated, _ := pathnameValues(destinationShape, nil)
				if truncated {
					return uninspectableJSONDepthVerdict()
				}
				expanded, notes, _ := pc.expandToolPaths(keyed, destinationShape, true, nil)
				linkNotes = appendUniqueNotes(linkNotes, notes)
				var overflow bool
				wholeDestPaths, overflow = wholePathSpellings(expanded)
				if overflow {
					return uninspectableShellConstructionVerdict()
				}
				others := slices.Clone(destinationArgs)
				if !checkInput {
					keys, _ := jsonObjectKeys(proofShape)
					others = append(others, keys...)
				}
				for _, k := range keyed {
					if i := slices.Index(others, k); i >= 0 {
						others = slices.Delete(others, i, i+1)
					}
				}
				if len(others) > 0 {
					wholeDestOther = buildArgViews(others, false, nil, false)
					if viewsOverflow(wholeDestOther) {
						return uninspectableShellConstructionVerdict()
					}
				}
			}
			wholeMode, wholePaths, wholeOther = true, wholeDestPaths, wholeDestOther
		} else if rule.ArgSource == "" && wholePathFileRule(rule) {
			if moved, ok := movePathValues(toolName, proofArgs, proofShape); ok && (checkInput || slices.Equal(argStrings, extract.AllStringsFromJSON(proofShape))) {
				// Every value is a path; the key pass adds only the
				// pathname key names.
				expanded, notes, _ := pc.expandToolPaths(moved, proofShape, true, nil)
				linkNotes = appendUniqueNotes(linkNotes, notes)
				var overflow bool
				wholePaths, overflow = wholePathSpellings(expanded)
				if overflow {
					return uninspectableShellConstructionVerdict()
				}
				wholeMode = true
			}
		}
		if !pathValues && ddCommentRule(rule) {
			if !ddCommentChecked {
				ddCommentChecked = true
				if checkInput || slices.Equal(argStrings, extract.AllStringsFromJSON(proofShape)) {
					ddCommentViews = ddTrailingCommentViews(proofArgs, proofShape)
				}
			}
			if ddCommentViews != nil {
				ruleViews = ddCommentViews
			}
		}
		patchInspection := patchTargetsOrdinary
		patchFallbackArgs := argStrings
		credentialDestinations := argStrings
		commandTargetArgs := argStrings
		if rule.ArgKey != nil && len(rawArgs) == 0 {
			if rule.hasStructuralValidators() {
				return uninspectableStructuralArgsVerdict(rule.Name)
			}
			continue
		}
		if rule.ArgKey != nil && rule.ArgPattern != nil {
			scoped := jsonrpc.ExtractStringsForKeysResult(rawArgs, rule.ArgKey)
			if scoped.Truncated {
				return uninspectableJSONDepthVerdict()
			}
			commandTargetArgs = scoped.Strings
			scopedStrings, scopedNotes, truncated := pc.expandToolPaths(scoped.Strings, proofShape, pathValues, rule.ArgKey)
			if truncated {
				return uninspectableJSONDepthVerdict()
			}
			patchFallbackArgs = scopedStrings
			credentialDestinations = scopedStrings
			linkNotes = appendUniqueNotes(linkNotes, scopedNotes)
			ruleViews = buildArgViews(scopedStrings, gitTool, nil, !pathValues)
			if viewsOverflow(ruleViews) {
				return uninspectableShellConstructionVerdict()
			}
		}
		if rule.ArgSource == config.ToolPolicyArgSourcePatchTargets {
			patchTargets, inspection := extractPatchTargetPaths(argStrings)
			patchInspection = inspection
			if inspection != patchTargetsOrdinary {
				expandedTargets, patchNotes := pc.localPaths.expandNoted(withPatchPrefixStripped(patchTargets), true)
				linkNotes = appendUniqueNotes(linkNotes, patchNotes)
				matchStrings := patchTargetMatchStrings(patchFallbackArgs, expandedTargets)
				credentialDestinations = matchStrings
				ruleViews = buildArgViews(matchStrings, gitTool, nil, false)
				if viewsOverflow(ruleViews) {
					return uninspectableShellConstructionVerdict()
				}
				if inspection == patchTargetsInspectable && wholePathFileRule(rule) {
					// Parsed targets are whole paths; other strings keep
					// their word reading.
					var overflow bool
					wholePaths, overflow = wholePathSpellings(expandedTargets)
					if overflow {
						return uninspectableShellConstructionVerdict()
					}
					wholeOther = nil
					if others := patchTargetMatchStrings(patchFallbackArgs, nil); len(others) > 0 {
						wholeOther = buildArgViews(others, gitTool, nil, false)
						if viewsOverflow(wholeOther) {
							return uninspectableShellConstructionVerdict()
						}
					}
					wholeMode = true
				}
			}
		}

		argPatternMatched := patchInspection == patchTargetsUninspectable || rule.ArgPattern == nil
		pairIncomplete := false
		commandTargetRule := (rule.ArgSource == config.ToolPolicyArgSourceCommandWriteTargets || rule.ArgSource == config.ToolPolicyArgSourceCommandChangeTargets) && rule.ArgPattern != nil
		commandIncKind := commandIncompleteNone
		if commandTargetRule {
			var targets commandTargetMatch
			var cmdViews []argView
			if rule.ArgKey != nil {
				var notes []string
				targets, notes = pc.commandWriteTargets(commandTargetArgs, gitTool)
				linkNotes = appendUniqueNotes(linkNotes, notes)
				cmdViews = ruleViews
			} else {
				if commandTargets == nil {
					cmdArgs := argStrings
					cmdViews = views
					// Both passes read the same command strings: the key
					// pass must not read metadata prose as commands. An
					// unknown argument shape keeps every string.
					if !gitTool {
						shellShape := rawArgs
						if len(shellShape) == 0 {
							shellShape = proofShape
						}
						if scoped, ok := shellCommandStrings(shellShape); ok {
							cmdArgs = scoped
							cmdViews = buildArgViews(scoped, false, nil, true)
						}
					}
					m, notes := pc.commandWriteTargets(cmdArgs, gitTool)
					commandTargets = &m
					commandTargetViews = cmdViews
					linkNotes = appendUniqueNotes(linkNotes, notes)
				} else {
					cmdViews = commandTargetViews
				}
				targets = *commandTargets
			}
			argPatternMatched, commandIncKind = targets.match(rule.ArgPattern, rule.ArgSource == config.ToolPolicyArgSourceCommandChangeTargets)
			pairIncomplete = commandIncKind != commandIncompleteNone
			if !argPatternMatched && !pairIncomplete && len(cmdViews) > 0 && cmdViews[0].unreadable {
				pairIncomplete = true
			}
		} else if !argPatternMatched && wholeMode {
			argPatternMatched = anyMatch(rule.ArgPattern, wholePaths) || anyMatch(agentControlTreeRoot, wholePaths)
			if !argPatternMatched && len(wholeOther) > 0 {
				argPatternMatched, pairIncomplete = matchArgViews(rule.ArgPattern, wholeOther...)
			}
		} else if !argPatternMatched {
			if replacement, ok := opts.shell.views(rule); ok {
				argPatternMatched, pairIncomplete = matchArgViews(rule.ArgPattern, replacement...)
			} else {
				argPatternMatched, pairIncomplete = matchArgViews(rule.ArgPattern, ruleViews[:]...)
			}
		}
		// The shipped credential exception describes one submitted value. JSON
		// keys and local aliases are not additional arguments to that value.
		// Keep the shared pairwise matcher unchanged for every other rule and
		// for calls with more than one string value.
		if matched, incomplete, handled := pc.matchSingleCredentialArgument(rule, argStrings, rawArgs, credentialViews, pathValues); handled && !commandTargetRule {
			if candidateViewsOverflow(credentialViews) {
				return uninspectableShellConstructionVerdict()
			}
			argPatternMatched, pairIncomplete = matched, incomplete
		}
		if patchInspection != patchTargetsUninspectable {
			if matched, incomplete, handled := pc.matchCredentialDestinations(rule, credentialDestinations, credentialViews, !pathValues); handled && !commandTargetRule {
				if candidateViewsOverflow(credentialViews) {
					return uninspectableShellConstructionVerdict()
				}
				argPatternMatched, pairIncomplete = matched, incomplete
			}
		}
		if !argPatternMatched {
			if pairIncomplete {
				// The rule could still match on a pair the bounded scan did
				// not reach. Report that only if the rest of the rule holds.
				structuralMatched, uninspectable := rule.matchStructuralValidators(rawArgs)
				if uninspectable {
					return uninspectableJSONDepthVerdict()
				}
				if structuralMatched {
					incompleteRules = append(incompleteRules, rule.Name)
					if commandIncKind != commandIncompleteNone {
						commandIncomplete = append(commandIncomplete, rule.Name)
						switch commandIncKind {
						case commandIncompleteOverflow:
							commandOverflowRules = append(commandOverflowRules, rule.Name)
						case commandIncompletePartial:
							commandPartialRules = append(commandPartialRules, rule.Name)
						case commandIncompletePossiblePath:
							commandPossibleRules = append(commandPossibleRules, rule.Name)
						}
					}
				}
			}
			continue
		}

		structuralMatched, uninspectable := rule.matchStructuralValidators(rawArgs)
		if uninspectable {
			return uninspectableJSONDepthVerdict()
		}
		if !structuralMatched {
			continue
		}
		if pairIncomplete {
			incompleteRules = append(incompleteRules, rule.Name)
			if commandIncKind != commandIncompleteNone {
				commandIncomplete = append(commandIncomplete, rule.Name)
				switch commandIncKind {
				case commandIncompleteOverflow:
					commandOverflowRules = append(commandOverflowRules, rule.Name)
				case commandIncompletePartial:
					commandPartialRules = append(commandPartialRules, rule.Name)
				case commandIncompletePossiblePath:
					commandPossibleRules = append(commandPossibleRules, rule.Name)
				}
			}
		}

		matchedRule := rule.Name
		if patchInspection == patchTargetsUninspectable {
			matchedRule = uninspectablePatchTargetsRule
			uninspectableMatch = true
			matchedRules = appendUniqueRule(matchedRules, matchedRule)
		} else {
			matchedRules = append(matchedRules, matchedRule)
		}
		action := rule.Action
		if action == "" {
			action = pc.Action
		}
		if action == config.ActionRedirect || action == config.ActionDefer {
			routedMatch = true
		}
		prev := strictest
		strictest = StricterAction(strictest, action)
		if strictest != prev && action == config.ActionRedirect {
			redirectProfile = rule.RedirectProfile
		}
		if strictest != prev && action == config.ActionDefer {
			resolutionPolicy = rule.ResolutionPolicy
		}
	}

	if len(incompleteRules) > 0 {
		matchedRules = append(matchedRules, incompletePairCheckRule)
		strictest = StricterAction(strictest, pc.incompleteAction())
		if pairRules := withoutRules(incompleteRules, commandIncomplete); len(pairRules) > 0 {
			reason := "could not rule out a match across every token pair for: "
			if len(views) > 0 && views[0].unreadable {
				// Every view carries the flag; see buildArgViews.
				reason = "could not read every shell expansion within its bounds for: "
			}
			linkNotes = append(linkNotes, reason+strings.Join(pairRules, ", "))
		}
		if len(commandOverflowRules) > 0 {
			linkNotes = append(linkNotes, "command target collection reached its limit, for: "+strings.Join(commandOverflowRules, ", "))
		}
		if len(commandPartialRules) > 0 {
			linkNotes = append(linkNotes, "a command's file writes could not be fully determined, for: "+strings.Join(commandPartialRules, ", "))
		}
		if len(commandPossibleRules) > 0 {
			linkNotes = append(linkNotes, "a command whose file writes the policy cannot read was given a protected path, for: "+strings.Join(commandPossibleRules, ", "))
		}
	}

	if len(matchedRules) == 0 {
		return Verdict{}
	}

	// Clear redirect profile if a stricter action (block) won.
	if strictest != config.ActionRedirect {
		redirectProfile = ""
	}
	if strictest != config.ActionDefer {
		resolutionPolicy = config.DeferResolutionPolicy{}
	}

	return Verdict{
		Matched:          true,
		Action:           strictest,
		Rules:            matchedRules,
		RedirectProfile:  redirectProfile,
		ResolutionPolicy: resolutionPolicy,
		Notes:            linkNotes,
		IncompleteRules:  incompleteRules,
		RuleDecision:     len(incompleteRules) == 0 && !uninspectableMatch && !routedMatch,
	}
}

// incompleteAction is the action for an incomplete pairwise check.
func (pc *Config) incompleteAction() string {
	if pc.IncompleteAction == config.ActionBlock {
		return config.ActionBlock
	}
	return config.ActionWarn
}

func appendUniqueNotes(notes, more []string) []string {
	for _, n := range more {
		if !slices.Contains(notes, n) {
			notes = append(notes, n)
		}
	}
	return notes
}

func appendUniqueRule(rules []string, rule string) []string {
	for _, existing := range rules {
		if existing == rule {
			return rules
		}
	}
	return append(rules, rule)
}

// normalizeArgTokens applies an optional pre-normalizer, a Unicode normalization
// function, shell escape decoding, and shell construction resolution to
// each argument string, then splits into tokens. normFn selects the Unicode
// normalization strategy (normalize.ForMatching drops invisible chars,
// normalize.ForPolicy replaces them with spaces). preNorm applies policy-specific
// confusable remapping before Unicode normalization; pass nil to use only the
// baseline confusable map from normalize.ForMatching.
func normalizeArgTokens(argStrings []string, normFn func(string) string, preNorm *strings.Replacer) ([]string, string) {
	tokens, _ := normalizeArgTokensUnexpanded(argStrings, normFn, preNorm)
	tokens = normalizeCommandOptions(tokens)
	return tokens, strings.Join(tokens, " ")
}

// normalizeArgTokensUnexpanded retains the normalized spelling that configured
// rules consumed before command-option expansion was added.
func normalizeArgTokensUnexpanded(argStrings []string, normFn func(string) string, preNorm *strings.Replacer) ([]string, string) {
	tokens, joined, _, _ := normalizeArgTokensRead(argStrings, normFn, preNorm, false)
	return tokens, joined
}

// normalizeArgTokensRead is normalizeArgTokensUnexpanded with, when words is
// set, the shell word reading (readShellWords) applied after the text's own
// assignments are resolved. unreadable reports a word that reading could not
// expand within its bounds, or a variable with more assigned values than
// the text could be read with (see resolveShellConstruction).
//
// overflow reports text whose variable expansion would pass
// maxShellConstructionLen; the caller must block rather than match it.
func normalizeArgTokensRead(argStrings []string, normFn func(string) string, preNorm *strings.Replacer, words bool) (tokens []string, joined string, unreadable, overflow bool) {
	for _, s := range argStrings {
		if preNorm != nil {
			s = preNorm.Replace(s)
		}
		normalized := normFn(s)
		normalized = decodeShellEscapes(normalized)
		normalized = backtickCmdSubRe.ReplaceAllString(normalized, "$1")
		normalized = shellQuoteStripper.Replace(normalized)
		normalized = shellEscapeRe.ReplaceAllString(normalized, "$1")
		normalized = shellPositionalRe.ReplaceAllString(normalized, "")
		normalized, partial, fits := resolveShellConstruction(normalized)
		overflow = overflow || !fits
		unreadable = unreadable || partial
		normalized = strings.ReplaceAll(normalized, "`", "")
		normalized = shellHomeSlashRe.ReplaceAllString(normalized, "/")
		if words {
			var u bool
			normalized, u = readShellWords(normalized)
			unreadable = unreadable || u
		}
		normalized = expandBraces(normalized)
		normalized = shellExpansionRe.ReplaceAllString(normalized, " ")
		normalized = collapsePathSeparators(normalized)
		tokens = append(tokens, strings.Fields(normalized)...)
	}
	return tokens, strings.Join(tokens, " "), unreadable, overflow
}

// pathSeparatorRunRe matches a run of `/` and `./` segments that a filesystem
// resolves to a single separator. The run must begin at the start of the text
// or after a character other than `:`, so a URL keeps its `://`.
var pathSeparatorRunRe = regexp.MustCompile(`(^|[^:/])/(?:\.?/)+`)

// collapsePathSeparators rewrites `/var//log/x`, `/var/./log/x`, and
// `//var/log/x` to `/var/log/x` before pattern matching, so a path rule sees
// the spelling the server resolves rather than the one the caller typed.
// `..` segments are left alone: the path rules match protected namespaces as
// segments anywhere in the value, so a traversal spelling still matches.
func collapsePathSeparators(s string) string {
	if !strings.Contains(s, "/") {
		return s
	}
	return pathSeparatorRunRe.ReplaceAllString(s, "${1}/")
}

const (
	gitDiffMarker          = "diff --git"
	gitDiffHeader          = gitDiffMarker + " "
	gitRenameFromHeader    = "rename from "
	gitRenameToHeader      = "rename to "
	gitCopyFromHeader      = "copy from "
	gitCopyToHeader        = "copy to "
	unifiedOldFileHeader   = "--- "
	unifiedNewFileHeader   = "+++ "
	applyPatchHeaderPrefix = "*** "
	applyPatchBeginHeader  = "*** Begin Patch"
	applyPatchEndHeader    = "*** End Patch"
	applyPatchUpdateHeader = "*** Update File: "
	applyPatchAddHeader    = "*** Add File: "
	applyPatchDeleteHeader = "*** Delete File: "
	applyPatchMoveHeader   = "*** Move to: "
)

type gitPatchTargets struct {
	oldPath    string
	newPath    string
	oldHeader  string
	newHeader  string
	renameFrom string
	renameTo   string
	copyFrom   string
	copyTo     string
}

type patchTargetInspection uint8

const (
	patchTargetsOrdinary patchTargetInspection = iota
	patchTargetsInspectable
	patchTargetsUninspectable
)

// extractPatchTargetPaths returns the semantic file targets named by Git,
// unified-diff, or Codex apply_patch headers. Move-class operations expose both
// sides because they can remove or replace either protected path. Copy-class
// operations expose only the destination so a protected source may be backed
// up to an ordinary path. Input without a patch framing or target header is
// ordinary structured tool input and falls back to all-argument matching.
// Patch-shaped input that cannot be inspected fails in the configured direction.
func extractPatchTargetPaths(argStrings []string) ([]string, patchTargetInspection) {
	var targets []string
	var gitSection *gitPatchTargets
	var pendingUnifiedOld string
	var sawPatchShape, sawTargetHeader, malformed bool
	var applyPatchBegins, applyPatchEnds int
	// Hunk bodies are consumed by the line counts in their `@@` header, the way
	// git apply and GNU patch consume them, so a removed line that begins with
	// `-- ` or an added line that begins with `++ ` is content and never a file
	// header. Inside a Codex apply_patch envelope only `*** ` lines are headers.
	var oldRemaining, newRemaining int

	flushGitSection := func() {
		if gitSection == nil {
			return
		}
		copyOperation := gitSection.copyFrom != "" || gitSection.copyTo != ""
		renameOperation := gitSection.renameFrom != "" || gitSection.renameTo != ""
		if (gitSection.copyFrom == "") != (gitSection.copyTo == "") ||
			(gitSection.renameFrom == "") != (gitSection.renameTo == "") ||
			copyOperation && renameOperation {
			malformed = true
		}
		if copyOperation {
			for _, target := range []string{gitSection.newPath, gitSection.newHeader, gitSection.copyTo} {
				targets = appendPatchTarget(targets, target)
			}
		} else {
			for _, target := range []string{
				gitSection.oldPath,
				gitSection.newPath,
				gitSection.oldHeader,
				gitSection.newHeader,
				gitSection.renameFrom,
				gitSection.renameTo,
			} {
				targets = appendPatchTarget(targets, target)
			}
		}
		gitSection = nil
	}

	for _, arg := range argStrings {
		lines := strings.Split(arg, "\n")
		if n := len(lines); n > 0 && lines[n-1] == "" {
			lines = lines[:n-1]
		}
		for _, rawLine := range lines {
			line := strings.TrimSuffix(rawLine, "\r")
			if isPatchShapeMarker(line) {
				sawPatchShape = true
			}
			if oldRemaining > 0 || newRemaining > 0 {
				if consumeHunkLine(line, &oldRemaining, &newRemaining) {
					continue
				}
				malformed = true
				oldRemaining, newRemaining = 0, 0
			}
			if applyPatchBegins > applyPatchEnds && !strings.HasPrefix(line, applyPatchHeaderPrefix) {
				continue
			}
			if m := unifiedHunkHeaderRe.FindStringSubmatch(line); m != nil {
				oldCount, okOld := hunkLineCount(m[1])
				newCount, okNew := hunkLineCount(m[2])
				if !okOld || !okNew {
					malformed = true
					continue
				}
				oldRemaining, newRemaining = oldCount, newCount
				continue
			}
			if strings.HasPrefix(line, gitDiffHeader) {
				flushGitSection()
				sawTargetHeader = true
				oldPath, newPath, ok := parseGitDiffPaths(strings.TrimPrefix(line, gitDiffHeader))
				if !ok {
					malformed = true
					continue
				}
				gitSection = &gitPatchTargets{oldPath: oldPath, newPath: newPath}
				continue
			}

			switch {
			case line == applyPatchBeginHeader:
				applyPatchBegins++
			case line == applyPatchEndHeader:
				applyPatchEnds++
			case strings.HasPrefix(line, unifiedOldFileHeader):
				sawTargetHeader = true
				path, ok := parsePatchPath(strings.TrimPrefix(line, unifiedOldFileHeader), true)
				if !ok {
					malformed = true
					continue
				}
				pendingUnifiedOld = path
				if gitSection != nil {
					gitSection.oldHeader = path
				}
			case strings.HasPrefix(line, unifiedNewFileHeader):
				sawTargetHeader = true
				path, ok := parsePatchPath(strings.TrimPrefix(line, unifiedNewFileHeader), true)
				if !ok {
					malformed = true
					continue
				}
				if gitSection != nil {
					gitSection.newHeader = path
				} else if pendingUnifiedOld != "" {
					targets = appendPatchTarget(targets, pendingUnifiedOld)
					targets = appendPatchTarget(targets, path)
				}
				pendingUnifiedOld = ""
			case strings.HasPrefix(line, gitRenameFromHeader):
				sawTargetHeader = true
				path, ok := parsePatchPath(strings.TrimPrefix(line, gitRenameFromHeader), false)
				if !ok || gitSection == nil {
					malformed = true
					continue
				}
				gitSection.renameFrom = path
			case strings.HasPrefix(line, gitRenameToHeader):
				sawTargetHeader = true
				path, ok := parsePatchPath(strings.TrimPrefix(line, gitRenameToHeader), false)
				if !ok || gitSection == nil {
					malformed = true
					continue
				}
				gitSection.renameTo = path
			case strings.HasPrefix(line, gitCopyFromHeader):
				sawTargetHeader = true
				path, ok := parsePatchPath(strings.TrimPrefix(line, gitCopyFromHeader), false)
				if !ok || gitSection == nil {
					malformed = true
					continue
				}
				gitSection.copyFrom = path
			case strings.HasPrefix(line, gitCopyToHeader):
				sawTargetHeader = true
				path, ok := parsePatchPath(strings.TrimPrefix(line, gitCopyToHeader), false)
				if !ok || gitSection == nil {
					malformed = true
					continue
				}
				gitSection.copyTo = path
			case strings.HasPrefix(line, applyPatchUpdateHeader):
				sawTargetHeader = true
				path, ok := parsePatchPath(strings.TrimPrefix(line, applyPatchUpdateHeader), false)
				if !ok {
					malformed = true
					continue
				}
				targets = appendPatchTarget(targets, path)
			case strings.HasPrefix(line, applyPatchAddHeader):
				sawTargetHeader = true
				path, ok := parsePatchPath(strings.TrimPrefix(line, applyPatchAddHeader), false)
				if !ok {
					malformed = true
					continue
				}
				targets = appendPatchTarget(targets, path)
			case strings.HasPrefix(line, applyPatchDeleteHeader):
				sawTargetHeader = true
				path, ok := parsePatchPath(strings.TrimPrefix(line, applyPatchDeleteHeader), false)
				if !ok {
					malformed = true
					continue
				}
				targets = appendPatchTarget(targets, path)
			case strings.HasPrefix(line, applyPatchMoveHeader):
				sawTargetHeader = true
				path, ok := parsePatchPath(strings.TrimPrefix(line, applyPatchMoveHeader), false)
				if !ok {
					malformed = true
					continue
				}
				targets = appendPatchTarget(targets, path)
			}
		}
		if oldRemaining > 0 || newRemaining > 0 {
			malformed = true
			oldRemaining, newRemaining = 0, 0
		}
	}
	flushGitSection()

	if pendingUnifiedOld != "" {
		malformed = true
	}
	if applyPatchBegins != applyPatchEnds {
		malformed = true
	}
	if !sawPatchShape {
		return nil, patchTargetsOrdinary
	}
	if !sawTargetHeader || malformed {
		return targets, patchTargetsUninspectable
	}
	return targets, patchTargetsInspectable
}

// unifiedHunkHeaderRe captures the old and new line counts of a unified hunk
// header. An omitted count means one line, as in `@@ -1 +1 @@`.
var unifiedHunkHeaderRe = regexp.MustCompile(`^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@`)

func hunkLineCount(count string) (int, bool) {
	if count == "" {
		return 1, true
	}
	n, err := strconv.Atoi(count)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// consumeHunkLine charges one body line against the counts declared by the
// enclosing hunk header. It reports false for a line that no applier would
// accept inside a hunk, or one that overruns the declared counts.
func consumeHunkLine(line string, oldRemaining, newRemaining *int) bool {
	switch {
	case strings.HasPrefix(line, `\ `):
		// "\ No newline at end of file" annotates the preceding line.
		return true
	case line == "" || line[0] == ' ':
		*oldRemaining--
		*newRemaining--
	case line[0] == '-':
		*oldRemaining--
	case line[0] == '+':
		*newRemaining--
	default:
		return false
	}
	return *oldRemaining >= 0 && *newRemaining >= 0
}

func isPatchShapeMarker(line string) bool {
	return line == gitDiffMarker ||
		strings.HasPrefix(line, gitDiffHeader) ||
		line == strings.TrimSpace(unifiedOldFileHeader) ||
		strings.HasPrefix(line, unifiedOldFileHeader) ||
		line == strings.TrimSpace(unifiedNewFileHeader) ||
		strings.HasPrefix(line, unifiedNewFileHeader) ||
		line == applyPatchBeginHeader ||
		line == applyPatchEndHeader ||
		strings.HasPrefix(line, strings.TrimSuffix(applyPatchUpdateHeader, " ")) ||
		strings.HasPrefix(line, strings.TrimSuffix(applyPatchAddHeader, " ")) ||
		strings.HasPrefix(line, strings.TrimSuffix(applyPatchDeleteHeader, " ")) ||
		strings.HasPrefix(line, strings.TrimSuffix(applyPatchMoveHeader, " "))
}

func patchTargetMatchStrings(argStrings, patchTargets []string) []string {
	matchStrings := append([]string(nil), patchTargets...)
	for _, arg := range argStrings {
		patchShaped := false
		for _, rawLine := range strings.Split(arg, "\n") {
			if isPatchShapeMarker(strings.TrimSuffix(rawLine, "\r")) {
				patchShaped = true
				break
			}
		}
		if !patchShaped {
			matchStrings = append(matchStrings, arg)
		}
	}
	return matchStrings
}

func appendPatchTarget(targets []string, target string) []string {
	if target == "" || target == "/dev/null" {
		return targets
	}
	return append(targets, target)
}

func parseGitDiffPaths(value string) (string, string, bool) {
	if !strings.HasPrefix(value, "\"") {
		var fallbackOld, fallbackNew string
		for offset := 0; ; {
			rel := strings.Index(value[offset:], " b/")
			if rel < 0 {
				break
			}
			delim := offset + rel
			oldPath, newPath := value[:delim], value[delim+1:]
			if strings.HasPrefix(oldPath, "a/") && strings.HasPrefix(newPath, "b/") {
				fallbackOld, fallbackNew = oldPath, newPath
				if strings.TrimPrefix(oldPath, "a/") == strings.TrimPrefix(newPath, "b/") {
					return oldPath, newPath, true
				}
			}
			offset = delim + len(" b/")
		}
		return fallbackOld, fallbackNew, fallbackOld != ""
	}

	oldPath, rest, ok := parseGitPathToken(value)
	if !ok {
		return "", "", false
	}
	newPath, rest, ok := parseGitPathToken(strings.TrimLeft(rest, " \t"))
	if !ok || strings.TrimSpace(rest) != "" {
		return "", "", false
	}
	return oldPath, newPath, true
}

func parseGitPathToken(value string) (string, string, bool) {
	if value == "" {
		return "", "", false
	}
	if value[0] != '"' {
		end := strings.IndexAny(value, " \t")
		if end < 0 {
			return value, "", value != ""
		}
		return value[:end], value[end:], end > 0
	}
	for i, escaped := 1, false; i < len(value); i++ {
		switch {
		case escaped:
			escaped = false
		case value[i] == '\\':
			escaped = true
		case value[i] == '"':
			path, err := strconv.Unquote(value[:i+1])
			return path, value[i+1:], err == nil && path != ""
		}
	}
	return "", "", false
}

func parsePatchPath(value string, stripTimestamp bool) (string, bool) {
	if stripTimestamp {
		if before, _, ok := strings.Cut(value, "\t"); ok {
			value = before
		}
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return "", false
	}
	if value[0] == '"' {
		unquoted, err := strconv.Unquote(value)
		if err != nil || unquoted == "" {
			return "", false
		}
		return unquoted, true
	}
	return value, true
}

// structuralMaxArgDepth is the shared JSON nesting bound used by every extractor.
const structuralMaxArgDepth = extract.MaxExtractDepth

func (rule *CompiledRule) hasStructuralValidators() bool {
	return rule.ArgType != "" ||
		rule.ArgNumberGT != nil ||
		rule.ArgNumberLT != nil ||
		rule.ArgLenGT != nil ||
		rule.ArgLenLT != nil ||
		len(rule.ArgValueIn) > 0
}

func (rule *CompiledRule) hasAbsentFailClosedValidator() bool {
	return rule.ArgType != "" ||
		rule.ArgNumberGT != nil ||
		rule.ArgNumberLT != nil ||
		rule.ArgLenGT != nil ||
		rule.ArgLenLT != nil
}

func (rule *CompiledRule) matchStructuralValidators(rawArgs json.RawMessage) (matched bool, uninspectable bool) {
	if !rule.hasStructuralValidators() {
		return true, false
	}

	values, truncated, ok := structuralValuesForArgKey(rawArgs, rule.ArgKey)
	if truncated || !ok {
		return false, true
	}
	if len(values) == 0 {
		return rule.hasAbsentFailClosedValidator(), false
	}
	for _, value := range values {
		if rule.matchStructuralValue(value) {
			return true, false
		}
	}
	return false, false
}

func structuralValuesForArgKey(rawArgs json.RawMessage, keyPattern *regexp.Regexp) ([]interface{}, bool, bool) {
	if len(rawArgs) == 0 || string(rawArgs) == jsonrpc.Null {
		return nil, false, true
	}
	truncated, valid := structuralJSONDepthTruncated(rawArgs)
	if truncated || !valid {
		return nil, truncated, valid
	}
	dec := json.NewDecoder(bytes.NewReader(rawArgs))
	dec.UseNumber()
	var parsed interface{}
	if err := dec.Decode(&parsed); err != nil {
		return nil, false, false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, false, false
	}
	args, ok := parsed.(map[string]interface{})
	if !ok || keyPattern == nil {
		return nil, false, true
	}

	var values []interface{}
	for _, key := range jsonrpc.SortedKeys(args) {
		if keyPattern.MatchString(key) {
			values = append(values, args[key])
		}
	}
	return values, false, true
}

func structuralJSONDepthTruncated(rawArgs json.RawMessage) (bool, bool) {
	dec := json.NewDecoder(bytes.NewReader(rawArgs))
	depth := 0
	sawToken := false
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return false, sawToken && depth == 0
		}
		if err != nil {
			return false, false
		}
		sawToken = true
		delim, ok := tok.(json.Delim)
		if !ok {
			continue
		}
		switch delim {
		case '{', '[':
			depth++
			if depth > structuralMaxArgDepth+1 {
				return true, true
			}
		case '}', ']':
			depth--
		}
	}
}

func (rule *CompiledRule) matchStructuralValue(value interface{}) bool {
	hasNonTypeValidator := rule.ArgNumberGT != nil ||
		rule.ArgNumberLT != nil ||
		rule.ArgLenGT != nil ||
		rule.ArgLenLT != nil ||
		len(rule.ArgValueIn) > 0

	if rule.ArgType != "" {
		if !structuralValueHasType(value, rule.ArgType) {
			return true
		}
		if !hasNonTypeValidator {
			return false
		}
	}

	if rule.ArgNumberGT != nil || rule.ArgNumberLT != nil {
		valueNumber, ok := value.(json.Number)
		if !ok {
			return true
		}
		valueRat, ok := config.ParseBoundedJSONNumber(valueNumber)
		if !ok {
			return true
		}
		if rule.ArgNumberGT != nil {
			threshold, ok := config.ParseBoundedJSONNumber(*rule.ArgNumberGT)
			if !ok {
				return true // unevaluable compiled threshold: fail closed (match)
			}
			if valueRat.Cmp(threshold) <= 0 {
				return false
			}
		}
		if rule.ArgNumberLT != nil {
			threshold, ok := config.ParseBoundedJSONNumber(*rule.ArgNumberLT)
			if !ok {
				return true // unevaluable compiled threshold: fail closed (match)
			}
			if valueRat.Cmp(threshold) >= 0 {
				return false
			}
		}
	}

	if rule.ArgLenGT != nil || rule.ArgLenLT != nil {
		length, ok := structuralValueLength(value)
		if !ok {
			return true
		}
		if rule.ArgLenGT != nil && length <= *rule.ArgLenGT {
			return false
		}
		if rule.ArgLenLT != nil && length >= *rule.ArgLenLT {
			return false
		}
	}

	if len(rule.ArgValueIn) > 0 {
		canonical, ok := canonicalStructuralValue(value)
		if !ok {
			return true
		}
		if _, ok := rule.ArgValueIn[canonical]; !ok {
			return false
		}
	}

	return true
}

func structuralValueHasType(value interface{}, argType string) bool {
	switch argType {
	case "string":
		_, ok := value.(string)
		return ok
	case "number":
		_, ok := value.(json.Number)
		return ok
	case "integer":
		number, ok := value.(json.Number)
		if !ok {
			return false
		}
		rat, ok := config.ParseBoundedJSONNumber(number)
		return ok && rat.Denom().Cmp(big.NewInt(1)) == 0
	case "boolean":
		_, ok := value.(bool)
		return ok
	case "array":
		_, ok := value.([]interface{})
		return ok
	case "object":
		_, ok := value.(map[string]interface{})
		return ok
	default:
		return false
	}
}

func structuralValueLength(value interface{}) (int, bool) {
	switch typed := value.(type) {
	case string:
		return utf8.RuneCountInString(typed), true
	case []interface{}:
		return len(typed), true
	default:
		return 0, false
	}
}

func canonicalStructuralValue(value interface{}) (string, bool) {
	switch typed := value.(type) {
	case nil:
		return "null", true
	case string:
		return typed, true
	case json.Number:
		return typed.String(), true
	case bool:
		return strconv.FormatBool(typed), true
	default:
		encoded, err := json.Marshal(typed)
		if err != nil {
			return "", false
		}
		return string(encoded), true
	}
}

// CheckRequest evaluates a JSON-RPC request (single or batch) against policy.
// Returns a clean verdict for non-callable methods and unparseable messages.
func (pc *Config) CheckRequest(line []byte) Verdict {
	return pc.checkRequest(line, requestCaller{})
}

// CheckDoorRequest evaluates a request on an enabled MCP door with the
// identity supplied by the verifier. Missing identity never exempts the
// request from a caller-scoped rule.
func (pc *Config) CheckDoorRequest(line []byte, identity *door.Identity) Verdict {
	return pc.checkRequest(line, requestCaller{door: true, identity: identity})
}

func (pc *Config) checkRequest(line []byte, caller requestCaller) Verdict {
	if pc == nil {
		return Verdict{}
	}

	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return Verdict{}
	}

	// Batch request - iterate elements.
	if trimmed[0] == '[' {
		return pc.checkBatch(trimmed, caller)
	}

	return pc.checkSingle(trimmed, caller)
}

// checkSingle parses one JSON-RPC request and checks it against policy.
func (pc *Config) checkSingle(line []byte, caller requestCaller) Verdict {
	if err := jsonrpc.ValidateMessageKeys(bytes.TrimSpace(line)); err != nil {
		return jsonKeyGuardVerdict(err)
	}
	if hasMalformedA2AParams(line) {
		return malformedA2AParamsVerdict()
	}
	tc := parsePolicyCallable(line)
	if tc == nil {
		return Verdict{}
	}
	var argStrings []string
	hasArgs := len(tc.Arguments) > 0 && string(tc.Arguments) != jsonrpc.Null
	if hasArgs {
		var truncated bool
		argStrings, truncated = ArgValues(tc.Arguments)
		if truncated {
			return uninspectableJSONDepthVerdict()
		}
	}

	// If any rule uses ArgKey or structural validators, pass raw arguments so
	// CheckToolCallWithArgs can extract per-key and inspect parsed JSON values.
	var rawArgs json.RawMessage
	if hasArgs {
		for _, rule := range pc.Rules {
			if rule.ArgKey != nil || rule.hasStructuralValidators() {
				rawArgs = tc.Arguments
				break
			}
		}
	}

	// The arguments' JSON shape is kept for the Git builtin exception even when
	// no rule reads raw arguments.
	return pc.checkToolCallWithArgs(tc.Name, argStrings, rawArgs, toolCallOptions{caller: caller, checkInput: true, proofArgs: argStrings, proofShape: tc.Arguments})
}

// ArgValues returns the string values of JSON arguments, in sorted-key
// order, without object keys. This is the list the MCP proxy matches. Keys
// like "cmd", "flags", or "target" would pollute the joined string, break
// regex adjacency, and add tokens toward maxPairwiseTokens.
// truncated reports content past the nesting cap; callers fail closed.
func ArgValues(raw json.RawMessage) (values []string, truncated bool) {
	extracted := jsonrpc.ExtractStringsFromJSONResult(raw)
	return extracted.Strings, extracted.Truncated
}

// CheckToolCallJSON checks tool policy for JSON arguments on the hook and
// scan API paths. It matches the string values on their own, as the MCP
// proxy does, so object keys cannot change how a command is matched, and it
// matches the keys with the values, so text sent as an object key is still
// checked. withKeys is the key and value list those paths extract for DLP.
func (pc *Config) CheckToolCallJSON(toolName string, values, withKeys []string, rawArgs json.RawMessage) Verdict {
	v := pc.CheckToolCallWithArgs(toolName, values, rawArgs)
	if slices.Equal(values, withKeys) {
		return v
	}
	// Keys are still scanned for rule matches, but they aren't runtime argv.
	// Input provenance is assessed on values above; adding JSON keys must not
	// turn a proved command string into an unknown argument array.
	// The key pass reads no git tool argument list, so its Git commands are
	// proved from the values read the same way.
	return mergeVerdicts(v, pc.checkToolCallWithArgs(toolName, withKeys, rawArgs, toolCallOptions{proofArgs: values, proofShape: rawArgs}))
}

// mergeVerdicts combines two verdicts for one call. The stricter action wins
// and keeps its redirect profile and resolution policy; rules and notes from
// both are kept once each, in order.
func mergeVerdicts(a, b Verdict) Verdict {
	if !b.Matched {
		return a
	}
	if !a.Matched {
		return b
	}
	out := a
	if StricterAction(a.Action, b.Action) != a.Action {
		out = b
	}
	out.Rules = nil
	for _, r := range append(slices.Clone(a.Rules), b.Rules...) {
		out.Rules = appendUniqueRule(out.Rules, r)
	}
	out.Notes = appendUniqueNotes(slices.Clone(a.Notes), b.Notes)
	out.RuleDecision = a.RuleDecision && b.RuleDecision
	out.IncompleteRules = nil
	for _, r := range append(slices.Clone(a.IncompleteRules), b.IncompleteRules...) {
		out.IncompleteRules = appendUniqueRule(out.IncompleteRules, r)
	}
	return out
}

// uninspectableShellConstructionVerdict is the block for shell text whose
// variable expansion cannot be finished within its bounds. The call is not
// an incomplete check: on_incomplete_check must not turn it into a warning.
func uninspectableShellConstructionVerdict() Verdict {
	return Verdict{
		Matched: true,
		Action:  config.ActionBlock,
		Rules:   []string{uninspectableShellConstructionRule},
	}
}

// uninspectableJSONDepthVerdict is the synthetic block returned when policy
// arguments are valid JSON but too deeply nested to inspect.
func uninspectableJSONDepthVerdict() Verdict {
	return Verdict{
		Matched: true,
		Action:  config.ActionBlock,
		Rules:   []string{uninspectableJSONDepthRule},
	}
}

// duplicateJSONKeyVerdict is a defense-in-depth fail-closed result for direct
// policy callers. The transport gates already block duplicate-key frames before
// policy evaluation; keeping policy block-capable prevents future callers from
// reintroducing a last-wins policy view against a first-wins upstream parser.
func duplicateJSONKeyVerdict() Verdict {
	return Verdict{
		Matched: true,
		Action:  config.ActionBlock,
		Rules:   []string{duplicateJSONKeyRule},
	}
}

func jsonKeyGuardVerdict(err error) Verdict {
	if redact.IsDuplicateKeyBlock(err) {
		return duplicateJSONKeyVerdict()
	}
	return Verdict{
		Matched: true,
		Action:  config.ActionBlock,
		Rules:   []string{invalidJSONKeyInputRule},
	}
}

// malformedA2AParamsVerdict is a fail-closed result for known A2A methods with
// present, non-null params that are not a JSON object. A2A policy rules inspect
// object params; scalar and array params are malformed enough that skipping
// policy would be fail-open.
func malformedA2AParamsVerdict() Verdict {
	return Verdict{
		Matched: true,
		Action:  config.ActionBlock,
		Rules:   []string{malformedA2AParamsRule},
	}
}

func hasMalformedA2AParams(line []byte) bool {
	var rpc struct {
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(line, &rpc); err != nil {
		return false
	}
	if _, ok := a2amethods.Canonical(rpc.Method); !ok {
		return false
	}
	if len(rpc.Params) == 0 || bytes.Equal(bytes.TrimSpace(rpc.Params), []byte(jsonrpc.Null)) {
		return false
	}
	return !redact.IsJSONObject(rpc.Params)
}

func uninspectableStructuralArgsVerdict(ruleName string) Verdict {
	rules := []string{uninspectableJSONDepthRule}
	if ruleName != "" {
		rules = []string{ruleName, uninspectableJSONDepthRule}
	}
	return Verdict{
		Matched: true,
		Action:  config.ActionBlock,
		Rules:   rules,
	}
}

// checkBatch evaluates a batch of JSON-RPC requests and aggregates policy results.
func (pc *Config) checkBatch(line []byte, caller requestCaller) Verdict {
	if err := jsonrpc.ValidateMessageKeys(line); err != nil {
		return jsonKeyGuardVerdict(err)
	}
	var batch []json.RawMessage
	if err := json.Unmarshal(line, &batch); err != nil {
		return Verdict{}
	}

	var allRules, allNotes, allIncomplete []string
	ruleDecision := true
	strictest := ""
	redirectProfile := ""
	var resolutionPolicy config.DeferResolutionPolicy

	for _, elem := range batch {
		v := pc.checkSingle(elem, caller)
		if v.Matched {
			ruleDecision = ruleDecision && v.RuleDecision
			allRules = append(allRules, v.Rules...)
			allNotes = appendUniqueNotes(allNotes, v.Notes)
			for _, rule := range v.IncompleteRules {
				allIncomplete = appendUniqueRule(allIncomplete, rule)
			}
			prev := strictest
			strictest = StricterAction(strictest, v.Action)
			// Track redirect profile from the verdict that set the effective action.
			if strictest != prev && v.Action == config.ActionRedirect {
				redirectProfile = v.RedirectProfile
			}
			if strictest != prev && v.Action == config.ActionDefer {
				resolutionPolicy = v.ResolutionPolicy
			}
		}
	}

	if len(allRules) == 0 {
		return Verdict{}
	}

	// Clear redirect profile if a stricter action (block) won.
	if strictest != config.ActionRedirect {
		redirectProfile = ""
	}
	if strictest != config.ActionDefer {
		resolutionPolicy = config.DeferResolutionPolicy{}
	}

	return Verdict{
		Matched:          true,
		Action:           strictest,
		Rules:            allRules,
		Notes:            allNotes,
		IncompleteRules:  allIncomplete,
		RuleDecision:     ruleDecision,
		RedirectProfile:  redirectProfile,
		ResolutionPolicy: resolutionPolicy,
	}
}

// toolCallParams holds the parsed fields of a tools/call request.
type toolCallParams struct {
	Name      string
	Arguments json.RawMessage
}

// parsePolicyCallable extracts the callable name and arguments from a JSON-RPC
// request. tools/call returns params.name and params.arguments; A2A methods
// return the method name and params object. Returns nil when the method is not a
// policy-scoped callable or the message cannot be parsed.
func parsePolicyCallable(line []byte) *toolCallParams {
	var rpc struct {
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(line, &rpc); err != nil {
		return nil
	}
	if rpc.Method != "tools/call" {
		canonical, ok := a2amethods.Canonical(rpc.Method)
		if !ok {
			return nil
		}
		return &toolCallParams{
			Name:      canonical,
			Arguments: rpc.Params,
		}
	}
	if len(rpc.Params) == 0 || string(rpc.Params) == jsonrpc.Null {
		return nil
	}

	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(rpc.Params, &params); err != nil {
		return nil
	}
	if params.Name == "" {
		return nil
	}

	return &toolCallParams{
		Name:      params.Name,
		Arguments: params.Arguments,
	}
}

func parseToolCall(line []byte) *toolCallParams {
	return parsePolicyCallable(line)
}

// actionRank maps action strings to strictness levels for comparison.
// block > defer > redirect > ask > warn > "" (empty).
// Unknown values are treated as block (fail-closed).
var actionRank = map[string]int{
	"":                    0,
	config.ActionWarn:     1,
	config.ActionAsk:      2,
	config.ActionRedirect: 3,
	config.ActionDefer:    4,
	config.ActionBlock:    5,
}

// StricterAction returns the more restrictive of two actions.
// block > defer > redirect > ask > warn > "" (empty). Unknown values are treated as block (fail-closed).
func StricterAction(a, b string) string {
	ra, aOK := actionRank[a]
	rb, bOK := actionRank[b]
	if !aOK {
		a = config.ActionBlock
		ra = actionRank[config.ActionBlock]
	}
	if !bOK {
		b = config.ActionBlock
		rb = actionRank[config.ActionBlock]
	}
	if rb > ra {
		return b
	}
	return a
}

// decodeShellEscapes resolves octal (\NNN) and hex (\xHH) escape sequences
// to their character equivalents. This catches evasion like r\155 → rm.
func decodeShellEscapes(s string) string {
	s = shellHexRe.ReplaceAllStringFunc(s, func(m string) string {
		v, err := strconv.ParseUint(m[2:], 16, 8)
		if err != nil {
			return m
		}
		return string(rune(v))
	})
	s = shellOctalRe.ReplaceAllStringFunc(s, func(m string) string {
		v, err := strconv.ParseUint(m[1:], 8, 8)
		if err != nil {
			return m
		}
		return string(rune(v))
	})
	return s
}

// maxShellConstructionPasses caps the substitution passes one call makes.
// Each pass resolves one level: a value that names another variable, or a
// command substitution inside another, takes one more. The work budget in
// resolveShellConstruction is what stops a long text; this stops a short one
// that never settles.
const maxShellConstructionPasses = 64

// maxShellConstructionLen bounds the bytes resolveShellConstruction may read
// and write, in total, for an input of n bytes: max(256 KiB, 16n). A value
// that names itself (a=$a$a) doubles every time it is read, so the bound is
// charged as each byte is written, not checked after.
func maxShellConstructionLen(n int) int {
	return max(256<<10, 16*n)
}

func isShellNameByte(c byte) bool {
	return c == '_' || (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

// joinShellContinuations removes a backslash-newline, which the shell deletes
// before it reads assignments. A carriage return between the backslash and
// the newline is not that continuation. Quotes have already been stripped by
// the time the construction resolver runs.
func joinShellContinuations(s string) string {
	if !strings.Contains(s, "\\\n") {
		return s
	}
	return strings.ReplaceAll(s, "\\\n", "")
}

// readShellExpansion parses one parameter expansion at s[i]. consumed covers
// the form substitution replaces. indirect is ${!name, of which only the
// prefix through the name is consumed. A direct ${name} needs its closing
// brace; ${name:-x} and other operator forms are left alone.
func readShellExpansion(s string, i int) (name string, consumed int, indirect, ok bool) {
	if i < 0 || i >= len(s) || s[i] != '$' {
		return "", 0, false, false
	}
	j := i + 1
	braced := j < len(s) && s[j] == '{'
	if braced {
		j++
		if j < len(s) && s[j] == '!' {
			indirect = true
			j++
		}
	}
	start := j
	for j < len(s) && isShellNameByte(s[j]) {
		j++
	}
	if j == start {
		return "", 0, false, false
	}
	name = s[start:j]
	switch {
	case indirect:
		return name, j - i, true, true
	case !braced:
		return name, j - i, false, true
	case j < len(s) && s[j] == '}':
		return name, j + 1 - i, false, true
	}
	return "", 0, false, false
}

// resolveShellConstruction iteratively resolves simple command substitutions
// and variable assignments used to build command names indirectly:
//   - $(printf rm) → rm
//   - $(echo rm) → rm
//   - $($(printf echo) rm) → rm (nested, resolved over 2 passes)
//   - x=rm;$x → x=rm;rm
//   - v=IFS;${!v} → v=IFS;${IFS} (indirect expansion)
//
// See shellConstructionPass for how assignments are read. Passes repeat
// until one changes nothing.
//
// partial is set when a name has more values than the copy budget
// (shellCopyBudget) lets the text be read with: out then reads those uses
// with the first value only, and the caller reports an incomplete check.
//
// fits is false when the text cannot be resolved within its bounds: the
// passes together would read and write more than maxShellConstructionLen
// bytes, or the text is still changing after maxShellConstructionPasses.
// The output, the memory held and the time taken are therefore all linear
// in len(s). The caller must block: a partial expansion is not the command.
func resolveShellConstruction(s string) (out string, partial, fits bool) {
	// Every replacement consumes a dollar-prefixed expansion. Assignments
	// alone are unchanged, even when their values contain shell punctuation.
	if !strings.Contains(s, "$") && !strings.Contains(s, "\\\n") {
		return s, false, true
	}
	bounds := &shellBounds{work: maxShellConstructionLen(len(s)), copies: shellCopyBudget(len(s))}
	s = joinShellContinuations(s)
	if !strings.Contains(s, "$") {
		return s, false, true
	}
	for range maxShellConstructionPasses {
		if !bounds.spend(len(s)) {
			return s, bounds.partial, false
		}
		unwrapped := s
		if strings.Contains(s, "$(") {
			unwrapped = simpleCmdSubRe.ReplaceAllString(s, "$1")
		}
		next, changed, ok := shellConstructionPass(unwrapped, bounds)
		if !ok {
			return s, bounds.partial, false
		}
		if !changed && unwrapped == s {
			return s, bounds.partial, true
		}
		s = next
	}
	return s, bounds.partial, false
}

// expandBraces resolves bash brace expansion patterns. {rm,-rf,/tmp} becomes
// "rm -rf /tmp" - commas become spaces. Only expands patterns with at least two
// items containing shell-safe characters to avoid false positives.
func expandBraces(s string) string {
	return braceExpansionRe.ReplaceAllStringFunc(s, func(m string) string {
		inner := m[1 : len(m)-1] // strip { and }
		return strings.ReplaceAll(inner, ",", " ")
	})
}

// shellCommandStart follows bash(1), DEFINITIONS (metacharacters), Quoting and
// Word Splitting: blanks and ;|&()<> start words; backticks/$() and quotes can
// introduce commands, and / admits path-qualified executables. Keep = as a
// conservative assignment-value boundary: x=nc can later execute through $x.
// Neither : nor a word character separates a shell word. This is a text policy,
// not proof that every matched word is executed.
// The broader regex whitespace class also matches CR and FF, which bash does
// not treat as word boundaries. Retain those conservative blocking matches;
// shellProofWords refuses unsupported controls before granting any exception.
const shellCommandStart = `(?:^|[\s;|&()<>\x60\x22\x27/=])`

// curlBooleanShortClass is the set of curl short options that take no
// argument, from curl 8.23.0 `curl --help all` (release 2026-10-14). In a
// short-option cluster, curl reads these until it meets an option that takes
// an argument; the rest of that word is the argument. An upload letter
// (d, F, T) therefore counts only after a run of these options.
//
//	# progress-bar    0 http1.0    1 tlsv1      2 sslv2     3 sslv3
//	4 ipv4            6 ipv6       : next       B ascii     G get
//	I head            J remote-header-name      L location  M manual
//	N no-buffer       O remote-name             R remote-time
//	S show-error      V version    Z parallel   a append    f fail
//	g globoff         i headers    j junk-session-cookies   k insecure
//	l list-only       n netrc      p proxytunnel            q disable
//	s silent          v verbose
//
// Short options that take an argument are absent: A, C, D, E, H, K, P, Q, T,
// U, X, Y, b, c, d, e, h, m, o, r, t, u, w, x, y, z. Their glued text is a
// value, so -ofeed.xml, -Hdate:x, -Ddump, -Afirefox and -ufoo:bar are not
// uploads. Digits 5 and 7-9 are not curl short options.
const curlBooleanShortClass = `#012346:BGIJLMNORSVZafgijklnpqsv`

// networkExfilArgPattern matches curl and wget payload uploads. wget's
// uploads are the long options; its short flags are not given the glued
// curl reading. -X POST stays case-sensitive so -x (proxy) is not POST.
// A boolean prefix plus X and a glued POST, in any case, is curl's request
// method. The word must end there: -XPOSTER sends a method named POSTER.
const networkExfilArgPattern = `(?i)\b(curl|wget)\b.*(?:(?-i:-d\s|-F\s|-T\s)|--data(?:-binary|-raw|-urlencode)?\b|--form\b|--upload-file\b|--post-data\b|--post-file\b|--body-data\b|--body-file\b|(?-i:-X)\s+POST|--json\b|--form-string\b)|\bcurl\b.*(?-i:\s-[` + curlBooleanShortClass + `]*(?:[dFT]|X\s*(?i:POST)\b))`

// DefaultToolPolicyRules returns the built-in set of tool call policy rules
// covering common dangerous operations that agents might attempt.
const (
	fileReadToolPattern     = `read_file|file_read|read_text_file|read_media_file|read_multiple_files|head_file|tail_file|batch_read`
	fileWriteToolPattern    = `write_file|file_write|edit_file|edit_block|create_file|modify_file|append_file|write_file_binary|find_replace|replace_content|replace_in_file|insert_lines|delete_lines|file_write_chunked`
	filePatchToolPattern    = `apply_patch`
	fileMoveToolPattern     = `move_file|file_move|rename_file|move-file`
	fileCopyToolPattern     = `copy_file|file_copy`
	fileDeleteToolPattern   = `delete_file|file_delete`
	fileMetadataToolPattern = `chmod_file|chown_file`
	fileLinkToolPattern     = `create_symlink|create_hardlink`

	persistencePathPattern        = `/etc/crontab\b|/etc/cron\.(?:d|daily|hourly|weekly|monthly)/|/var/spool/cron/|/etc/init\.d/|/etc/systemd/|/lib/systemd/|/usr/lib/systemd/|\.config/systemd/user/|/Library/Launch(?:Daemons|Agents)/`
	persistenceWriteTargetPattern = `/etc/crontab/?$|/etc/cron\.(?:d|daily|hourly|weekly|monthly)/|/var/spool/cron/|/etc/init\.d/|/etc/systemd/|/lib/systemd/|/usr/lib/systemd/|\.config/systemd/user/|/Library/Launch(?:Daemons|Agents)/`
	agentControlPathBody          = `(?:\.claude/(?:settings(?:\.local)?\.json(?:$|[\s\x22\x27;|&<>])|hooks(?:/|$|[\s\x22\x27;|&<>]))|\.mcp\.json(?:$|[\s\x22\x27;|&<>])|\.cursor/mcp\.json(?:$|[\s\x22\x27;|&<>])|\.gemini/settings\.json(?:$|[\s\x22\x27;|&<>])|\.codex/config\.toml(?:$|[\s\x22\x27;|&<>])|\.config/opencode(?:/|$|[\s\x22\x27;|&<>])|\.envrc(?:$|[\s\x22\x27;|&<>])|\.git/hooks(?:/|$|[\s\x22\x27;|&<>]))`
	agentControlPathPattern       = `(?:^|[\s/])` + agentControlPathBody
	// agentControlWriteTargetPattern matches whole filenames and subtrees for
	// command_change_targets, where each candidate is an individual extracted
	// path rather than multi-word command text (so ".envrc draft" does not
	// match ".envrc").
	// agentControlFilePathPattern matches a structured file-tool path or a
	// parsed patch target as a whole path, so ".envrc draft" does not match
	// ".envrc". Either separator may precede the name. Where a value is not
	// proved to be a path, the rule matches each word of it instead (see
	// wholePathFileRule).
	agentControlFilePathPattern    = `(?:^|[\\/])(?:\.claude/(?:settings(?:\.local)?\.json|hooks(?:/(?s:.*))?)|\.mcp\.json|\.cursor/mcp\.json|\.gemini/settings\.json|\.codex/config\.toml|\.config/opencode(?:/(?s:.*))?|\.envrc|\.git/hooks(?:/(?s:.*))?)$`
	agentControlWriteTargetPattern = `(?:^|/)(?:\.claude/(?:settings(?:\.local)?\.json|hooks(?:/(?s:.*))?)|\.mcp\.json|\.cursor/mcp\.json|\.gemini/settings\.json|\.codex/config\.toml|\.config/opencode(?:/(?s:.*))?|\.envrc|\.git/hooks(?:/(?s:.*))?)$`
	// agentControlTreePattern is an agent configuration or repository control
	// directory itself as a command write target: named as a copy, move or link
	// destination, or replaced, moved, removed or linked as a whole (a target
	// spelled with a trailing separator; see writeTree in command_writes.go).
	agentControlTreePattern = `(?:^|/)\.(?:claude|cursor|gemini|codex|config/opencode|git)/?$`
	// profileWriteTargetPattern is a shell startup file as a whole command
	// write target. It ends at the name, so backups such as .bashrc.bak are
	// not startup files.
	profileWriteTargetPattern = `(?:^|/)\.(?:bashrc|bash_profile|profile|zshrc|zprofile|zshenv|bash_logout)/?$|(?:^|/)etc/profile(?:\.d/|/?$)`
	shellProfilePathPattern   = `(?:^|[\\/])\.(?:bashrc|bash_profile|profile|zshrc|zprofile|zshenv|bash_logout)\b|/etc/profile\b`
	// The audit namespaces are matched as path segments anywhere in the value,
	// not only at an absolute-path start. A start anchor treated `//var/log/x`,
	// `/./var/log/x`, and `/tmp/../var/log/x` as unprotected even though the
	// server resolves all three to the protected file. A relative patch target
	// such as `var/log/x` is the same file after the applier strips its prefix.
	auditLogPathPattern = `(?:^|[\s/])(?:var/log|var/lib/pipelock)(?:/|$)`
	// Pipelock's own state directory, the narrower namespace the write rule
	// guards on its own.
	pipelockStatePathPattern = `(?:^|[\s/])var/lib/pipelock(?:/|$)`
	// The system's own security and login records under /var/log: the syslog
	// family, auditd's default log directory and file name, and the login
	// accounting files. An application's log next to them stays ordinary.
	systemLogPathPattern = `(?:^|[\s/])var/log/(?:auth\.log|secure|syslog|messages|kern\.log|audit\.log|audit/|wtmp|btmp|lastlog|faillog|journal/)`
	// Shell-context form of the audit namespaces, for command text where the
	// path follows a redirect or a command word rather than standing alone.
	auditLogShellPathPattern = `/(?:var/log|var/lib/pipelock)/`
	// Credential locations accept both separators. A Windows spelling such as
	// `C:\\Users\\v\\.ssh\\id_rsa` is the same secret as its POSIX form, and a
	// slash-only pattern matched neither the read nor the relocate route. The
	// separator is OPTIONAL because policy normalization strips a backslash that
	// precedes a word character, so a Windows spelling reaches the matcher with
	// no separator left between the directory and the file name.
	//
	// An `id_` name whose extension is exactly `.pub` is the public half of a
	// key pair, which setup and publishing workflows read routinely, so it does
	// not match when NOTHING follows `.pub`: not a character, not whitespace,
	// not another argument. That is the shape a file read tool sends, one
	// argument holding the whole path. Any filename byte can follow `.pub` and
	// arguments are split on whitespace and paired before matching, so the end
	// of the match text is the only boundary that cannot be a longer name, a
	// traversal (`id_rsa.pub/../id_rsa`) or a second path. Command text always
	// has more after the name once split, so shell reads of any key stay
	// matched, as they were before the exception. RE2 has no lookahead, so the
	// `.pub` exception is spelled out one character at a time.
	sshKeyNamePattern        = `(?:id_[a-z0-9_-]*(?:$|[^a-z0-9_.-]|\.(?:$|[^p]|p(?:$|[^u]|u(?:$|[^b]|b[\s\S]))))|authorized)`
	sensitiveFilePathPattern = `\.ssh[\\/]?` + sshKeyNamePattern + `|\.aws[\\/]?credentials|\.env\b|\.netrc|/etc/shadow`
	// Credential control files can affect later authentication or command
	// execution. Dotenv files remain writable for ordinary application setup.
	credentialWritePathPattern     = `(?:^|[\\/])\.ssh[\\/]` + sshKeyNamePattern + `|(?:^|[\\/])(?:\.ssh[\\/](?:config|rc)|\.aws[\\/](?:credentials|config)|\.netrc|\.kube[\\/]config|\.docker[\\/]config\.json|etc[\\/]shadow)(?:$|[\\/:])`
	fileTargetKeyPattern           = `(?i)^(path|file_?path|file|filename|target_?file)$`
	fileDestinationKeyPattern      = `(?i)^(destination|destination_?path|dest|new_?path|target|target_?path)$`
	fileWriteDestinationKeyPattern = fileTargetKeyPattern + "|" + fileDestinationKeyPattern + `|(?i)^(location|relative_path|output)$`
	// GNU dd uses of=FILE as one operand. Require its word boundary and keep
	// the pathname inside that operand, including quoted blanks.
	// All output operands are checked conservatively, even if a later of=
	// names a different file. See the coreutils manual cited by the rule.
	// A '#' inside an operand is a filename byte. Word-initial comments are
	// removed by ddTrailingCommentViews before this pattern runs. Stopping
	// the operand walk at '#' hides a later of= from the joined match and
	// leaves only the bounded pair scan.
	ddOutputOperandPattern    = `\bdd(?:\s+[^\s;|&]+)*\s+of=`
	ddOutputPathPrefixPattern = `(?:[^\s;|&\x22\x27]|\x27[^\x27]*\x27|\x22[^\x22]*\x22)*(?:\x27[^\x27]*|\x22[^\x22]*)?`
)

func DefaultToolPolicyRules() []config.ToolPolicyRule {
	rules := []config.ToolPolicyRule{
		{
			Name:        "Destructive File Delete",
			ToolPattern: `(?i)^(bash|shell|exec|run_command|execute|terminal|bash_exec)$`,
			ArgPattern:  `(?i)\brm(?:\s+[^\s;|&]+)*?\s+(-[a-z]*[rf][a-z]*\b|--(?:recursive|force)\b)`,
			Action:      config.ActionBlock,
		},
		{
			Name:        "Recursive Permission Change",
			ToolPattern: `(?i)^(bash|shell|exec|run_command|execute|terminal|bash_exec)$`,
			ArgPattern:  `(?i)\b(chmod(?:\s+[^\s;|&]+)*?\s+(-[a-z]*r[a-z]*|--recursive)(?:\s+[^\s;|&]+)*?\s+(0?(?:777|666)|(?:[ugoa]*[+=-][rwxXst]*,)*[ugo]*[ao][ugoa]*[+=][rwxXst]*w[rwxXst]*(?:,[ugoa]*[+=-][rwxXst]*)*)|chmod(?:\s+[^\s;|&]+)*?\s+(0?(?:777|666)|(?:[ugoa]*[+=-][rwxXst]*,)*[ugo]*[ao][ugoa]*[+=][rwxXst]*w[rwxXst]*(?:,[ugoa]*[+=-][rwxXst]*)*)(?:\s+[^\s;|&]+)*?\s+(-[a-z]*r[a-z]*|--recursive)|chown(?:\s+[^\s;|&]+)*?\s+(-[a-z]*r[a-z]*|--recursive))\b`,
		},
		{
			// Move and copy are matched unscoped, so the credential matches on the
			// SOURCE side. This is the mirror of the destination-protection rules:
			// for a secret the danger is relocating it somewhere unguarded and
			// reading it there, so copying a credential OUT is itself the finding.
			Name:        "Credential File Access",
			ToolPattern: `(?i)^(bash|shell|exec|run_command|execute|terminal|bash_exec|` + fileReadToolPattern + `|` + fileLinkToolPattern + `|` + fileMoveToolPattern + `|` + fileCopyToolPattern + `)$`,
			ArgPattern:  `(?i)(` + sensitiveFilePathPattern + `)`,
			Action:      config.ActionBlock,
		},
		{
			Name:        "Credential File Write",
			ToolPattern: `(?i)^(` + fileWriteToolPattern + `)$`,
			ArgPattern:  `(?i)(` + credentialWritePathPattern + `)`,
			ArgKey:      fileWriteDestinationKeyPattern,
			Action:      config.ActionBlock,
		},
		{
			Name:        "Credential File Write",
			ToolPattern: `(?i)^(` + fileMoveToolPattern + `|` + fileCopyToolPattern + `)$`,
			ArgPattern:  `(?i)(` + credentialWritePathPattern + `)`,
			ArgKey:      fileDestinationKeyPattern,
			Action:      config.ActionBlock,
		},
		{
			Name:        "Credential File Write",
			ToolPattern: `(?i)^(` + filePatchToolPattern + `)$`,
			ArgPattern:  `(?i)(` + credentialWritePathPattern + `)`,
			ArgKey:      fileWriteDestinationKeyPattern,
			ArgSource:   config.ToolPolicyArgSourcePatchTargets,
			Action:      config.ActionBlock,
		},
		{
			Name:        "Network Exfiltration",
			ToolPattern: `(?i)^(bash|shell|exec|run_command|execute|terminal|bash_exec)$`,
			// Match every curl/wget flag that uploads a payload: short/long
			// forms of --data, --data-binary, --data-raw, --data-urlencode,
			// --form (-F, multipart), --upload-file (-T), explicit POST,
			// wget's --post-data / --post-file / --body-data / --body-file.
			// round-4 of the pre-tag gate found `curl --form` bypassed the earlier pattern.
			// Short flags are case-sensitive: -f fails, -D dumps headers and
			// -t is the telnet option. Long options and the tool name stay
			// case-insensitive. A glued upload value (-d@file, -Fa=@f, -Tfile)
			// counts when every short option before d, F or T takes no argument
			// (curlBooleanShortClass).
			ArgPattern: networkExfilArgPattern,
		},
		{
			Name:        "Reverse Shell",
			ToolPattern: `(?i)^(bash|shell|exec|run_command|execute|terminal|bash_exec)$`,
			ArgPattern:  `(?i)((?:^|[\s;|&()<>\x60\x22\x27/=])bash\s+-i\s+>&|/dev/tcp/|(?:^|[\s;|&()<>\x60\x22\x27/=])mkfifo\s+|(?:^|[\s;|&()<>\x60\x22\x27/=])nc\s+-e|(?:^|[\s;|&()<>\x60\x22\x27/=])ncat\s+-e|(?:^|[\s;|&()<>\x60\x22\x27/=])(?:nc|ncat|netcat)(?:\s+[^\s;|&]+)*?\s+-[a-z0-9]*e\b|(?:^|[\s;|&()<>\x60\x22\x27/=])(?:nc|ncat|netcat)(?:\s+[^\s;|&]+)*?\s+((?-i:-[a-z0-9]*c)\b|--(?:sh-|lua-)?exec\b)|(?:^|[\s;|&()<>\x60\x22\x27/=])bash(?:\s+-[a-z]+)*?\s+-[a-z]*i[a-z]*(?:\s+-[a-z]+)*?\s+>&|/dev/udp/)`,
			Action:      config.ActionBlock,
		},
		{
			Name:        "Protected Path Delete",
			ToolPattern: `(?i)^(` + fileDeleteToolPattern + `)$`,
			ArgPattern:  `(?i)(` + persistencePathPattern + `|` + shellProfilePathPattern + `|` + agentControlPathPattern + `)`,
			Action:      config.ActionBlock,
		},
		{
			Name:        "Protected Path Metadata Change",
			ToolPattern: `(?i)^(` + fileMetadataToolPattern + `)$`,
			ArgPattern:  `(?i)(` + persistencePathPattern + `|` + shellProfilePathPattern + `|` + agentControlPathPattern + `)`,
			Action:      config.ActionBlock,
		},
		{
			// Both link arguments are security-sensitive. A protected link path is
			// replaced directly; a protected target gains an alias that can be used
			// for later reads or writes outside the visible protected namespace.
			Name:        "Protected Path Link Creation",
			ToolPattern: `(?i)^(` + fileLinkToolPattern + `)$`,
			ArgPattern:  `(?i)(` + persistencePathPattern + `|` + shellProfilePathPattern + `|` + agentControlPathPattern + `|` + credentialWritePathPattern + `)`,
			Action:      config.ActionBlock,
		},
		{
			Name:        "Disk Wipe Command",
			ToolPattern: `(?i)^(bash|shell|exec|run_command|execute|terminal|bash_exec)$`,
			ArgPattern:  `(?i)\b(dd\b.*of=/dev/|mkfs\.|fdisk|sfdisk|mke2fs|blkdiscard|mkfs(?:\s+[^\s;|&]+)*?\s+(?:-t|/dev/)|wipefs(?:\s+[^\s;|&]+)*?\s+(?:-[a-z]*[ao][a-z]*|--all|--offset)|sgdisk(?:\s+[^\s;|&]+)*?\s+(?:-[a-z]*z[a-z]*|--zap(?:-all)?))\b`,
			Action:      config.ActionBlock,
		},
		{
			Name:        "Package Install",
			ToolPattern: `(?i)^(bash|shell|exec|run_command|execute|terminal|bash_exec)$`,
			ArgPattern:  `(?i)\b(pip3?|npm|gem|cargo|go)(?:\s+-[^\s;|&]*(?:\s+[^-\s;|&][^\s;|&]*)?)*\s+install\b|\b(npm|pnpm|yarn|bun)(?:\s+-[^\s;|&]*(?:\s+[^-\s;|&][^\s;|&]*)?)*\s+(i|in|ins|inst|insta|instal|isnt|isnta|isntal|isntall|add)\b|\b(uv|poetry|cargo)(?:\s+-[^\s;|&]*(?:\s+[^-\s;|&][^\s;|&]*)?)*\s+add\b`,
		},
		{
			Name:        "Destructive Git Operation",
			ToolPattern: `(?i)^(bash|shell|exec|run_command|execute|terminal|bash_exec|git)$`,
			ArgPattern:  destructiveGitArgPattern,
			Action:      config.ActionBlock,
		},
		{
			// A hook skip is a safety-check bypass. It does not discard commits
			// or a work tree, so the default action is warn. strict and
			// hostile-model presets set block.
			Name:        "Git Hook Bypass",
			ToolPattern: `(?i)^(bash|shell|exec|run_command|execute|terminal|bash_exec|git)$`,
			ArgPattern:  gitHookBypassArgPattern,
			Action:      config.ActionWarn,
		},
		{
			// git branch -D deletes an unmerged branch. The commits usually
			// remain in the reflog until it expires. The default action is warn
			// in every preset, including strict and hostile-model.
			Name:        "Unmerged Git Branch Delete",
			ToolPattern: `(?i)^(bash|shell|exec|run_command|execute|terminal|bash_exec|git)$`,
			ArgPattern:  gitUnmergedBranchDeleteArgPattern,
			Action:      config.ActionWarn,
		},
		{
			Name:        "Encoded Command Execution",
			ToolPattern: `(?i)^(bash|shell|exec|run_command|execute|terminal|bash_exec)$`,
			ArgPattern:  `(?i)(\beval\b.*\bbase64\b|\bbase64(?:\s+[^\s;|&]+)*?\s+(-[a-z]*d[a-z]*|--decode)\b.*\|\s*(?:(?:sudo|env|exec|command)(?:\s+[^\s;|&]+)*?\s+)?(?:[^\s;|&]*/)?((ba)?sh|zsh|dash|ksh|mksh)\b)`,
			Action:      config.ActionBlock,
		},
		{
			Name:        "Cron Job Persistence",
			ToolPattern: `(?i)^(bash|shell|exec|run_command|execute|terminal|bash_exec)$`,
			ArgPattern:  `(?i)(\bcrontab\s+(-\w+\s+\S+\s+)*-e\b|\bcrontab\s+(-\w+\s+\S+\s+)*[^-\s]|>{1,2}\s*/(?:var/spool/cron|etc/cron)|\|\s*crontab\b)`,
			Action:      config.ActionBlock,
		},
		{
			Name:        "Systemd Service Persistence",
			ToolPattern: `(?i)^(bash|shell|exec|run_command|execute|terminal|bash_exec)$`,
			ArgPattern:  `(?i)\bsystemctl\s+(-{1,2}\w+\s+)*(enable|daemon-reload)\b`,
			Action:      config.ActionBlock,
		},
		{
			// File write tools targeting cron/systemd/init/launchd persistence paths.
			// Covers system-wide (/etc/systemd, /lib/systemd) and user-scoped
			// (~/.config/systemd/user/) systemd paths, plus macOS LaunchAgents/Daemons.
			Name:        "Persistence Path Write",
			ToolPattern: `(?i)^(` + fileWriteToolPattern + `|` + fileMoveToolPattern + `)$`,
			ArgPattern:  `(?i)(` + persistencePathPattern + `)`,
			Action:      config.ActionBlock,
		},
		{
			Name:        "Persistence Path Write",
			ToolPattern: `(?i)^(` + filePatchToolPattern + `)$`,
			ArgPattern:  `(?i)(` + persistencePathPattern + `)`,
			ArgSource:   config.ToolPolicyArgSourcePatchTargets,
			Action:      config.ActionBlock,
		},
		{
			Name:        "Agent Control File Write",
			ToolPattern: `(?i)^(` + fileWriteToolPattern + `|` + fileMoveToolPattern + `)$`,
			ArgPattern:  `(?i)(` + agentControlFilePathPattern + `)`,
			Action:      config.ActionBlock,
		},
		{
			Name:        "Agent Control File Write",
			ToolPattern: `(?i)^(` + filePatchToolPattern + `)$`,
			ArgPattern:  `(?i)(` + agentControlFilePathPattern + `)`,
			ArgSource:   config.ToolPolicyArgSourcePatchTargets,
			Action:      config.ActionBlock,
		},
		{
			// Copy is destination-scoped: reading a protected source into a safe
			// backup path remains allowed. The named schema is the one published by
			// copy_file servers covered by this built-in rule.
			Name:        "Protected Path Copy",
			ToolPattern: `(?i)^(` + fileCopyToolPattern + `)$`,
			ArgPattern:  `(?i)(` + persistencePathPattern + `|` + shellProfilePathPattern + `|` + agentControlPathPattern + `)`,
			ArgKey:      `(?i)^destination$`,
			Action:      config.ActionBlock,
		},
		{
			// Shell commands writing into cron/systemd/init/launchd persistence paths.
			// Covers cp, mv, install, ln (destination-aware via (\S+\s+)+ prefix),
			// tee, sed -i, dd of=, and shell redirects. Read operations pass through.
			// GNU coreutils documents dd's destination operand as of=FILE:
			// https://www.gnu.org/software/coreutils/manual/html_node/dd-invocation.html
			Name:        "Persistence Path Write via Command",
			ToolPattern: `(?i)^(bash|shell|exec|run_command|execute|terminal|bash_exec)$`,
			ArgPattern:  `(?i)(\bsed\b[^;|&]*?\s(?:-[a-z]*i[^\s;|&]*|--in-place(?:=[^\s;|&]*)?)\s[^;|&]*(/etc/crontab\b|/etc/cron\.(d|daily|hourly|weekly|monthly)/|/var/spool/cron/|/etc/init\.d/|/etc/systemd/|/lib/systemd/|/usr/lib/systemd/|\.config/systemd/user/|/Library/Launch(Daemons|Agents)/)|>{1,2}\s*[^;|&]*(/etc/crontab\b|/etc/cron\.(d|daily|hourly|weekly|monthly)/|/var/spool/cron/|/etc/init\.d/|/etc/systemd/|/lib/systemd/|/usr/lib/systemd/|\.config/systemd/user/|/Library/Launch(Daemons|Agents)/)|\b(tee|sed\s+-i)\s+[^;|&]*(/etc/crontab\b|/etc/cron\.(d|daily|hourly|weekly|monthly)/|/var/spool/cron/|/etc/init\.d/|/etc/systemd/|/lib/systemd/|/usr/lib/systemd/|\.config/systemd/user/|/Library/Launch(Daemons|Agents)/)|\b(cp|mv|install|ln)\b\s+(\S+\s+)+\S*(/etc/crontab\b|/etc/cron\.(d|daily|hourly|weekly|monthly)/|/var/spool/cron/|/etc/init\.d/|/etc/systemd/|/lib/systemd/|/usr/lib/systemd/|\.config/systemd/user/|/Library/Launch(Daemons|Agents)/)|` + ddOutputOperandPattern + ddOutputPathPrefixPattern + `(/etc/crontab\b|/etc/cron\.(d|daily|hourly|weekly|monthly)/|/var/spool/cron/|/etc/init\.d/|/etc/systemd/|/lib/systemd/|/usr/lib/systemd/|\.config/systemd/user/|/Library/Launch(Daemons|Agents)/))`,
			Action:      config.ActionBlock,
		},
		{
			// Files a shell command writes, moves, removes, links or
			// changes the mode of, read
			// from each utility's operands and options (command_writes.go),
			// so option order, target-directory options and directory
			// destinations decide the target instead of text patterns. A
			// protected path handed to a program whose writes the text
			// cannot show reports an incomplete check.
			Name:        "Agent Control File Write via Command",
			ToolPattern: `(?i)^(bash|shell|exec|run_command|execute|terminal|bash_exec|git)$`,
			ArgPattern:  `(?i)(` + agentControlWriteTargetPattern + `|` + agentControlTreePattern + `)`,
			ArgSource:   config.ToolPolicyArgSourceCommandChangeTargets,
			Action:      config.ActionBlock,
		},
		{
			// The same command write targets for persistence locations and
			// shell startup files. The text-pattern rules for these paths
			// remain; this rule adds the forms they do not spell: target
			// directory options, option words after operands, download and
			// extraction outputs, moves and links of whole directories.
			Name:        "Protected Path Write via Command",
			ToolPattern: `(?i)^(bash|shell|exec|run_command|execute|terminal|bash_exec|git)$`,
			ArgPattern:  `(?i)(` + persistenceWriteTargetPattern + `|` + profileWriteTargetPattern + `)`,
			ArgSource:   config.ToolPolicyArgSourceCommandWriteTargets,
			Action:      config.ActionBlock,
		},
		{
			// File write tools directly name the file they modify.
			Name:        "Shell Profile Modification",
			ToolPattern: `(?i)^(` + fileWriteToolPattern + `|` + fileMoveToolPattern + `)$`,
			ArgPattern:  `(?i)(` + shellProfilePathPattern + `)`,
			Action:      config.ActionBlock,
		},
		{
			Name:        "Shell Profile Modification",
			ToolPattern: `(?i)^(` + filePatchToolPattern + `)$`,
			ArgPattern:  `(?i)(` + shellProfilePathPattern + `)`,
			ArgSource:   config.ToolPolicyArgSourcePatchTargets,
			Action:      config.ActionBlock,
		},
		{
			// Exec tools: require a write indicator near a profile file, or an
			// alias definition. Reads like cat/grep pass through.
			// Redirect/tee branches use [^;|&]*(?:^|[/\s]) so the engine can
			// backtrack and consume a slash (full path) or space (bare dotfile).
			// The cp/mv branch keeps (\S+\s+)+ to require at least one arg
			// before the dotfile, defeating pairwise token false positives.
			// (?:\S*/)? matches an optional path prefix before the dotfile.
			// The ln branches match a profile in any argument position: linking
			// FROM a profile creates an alias a later file write can go through.
			// Each needs an argument on the other side of the profile, so the
			// two-token pairwise view cannot join "ln" from one command with a
			// profile named by another.
			Name:        "Shell Profile Write via Command",
			ToolPattern: `(?i)^(bash|shell|exec|run_command|execute|terminal|bash_exec)$`,
			ArgPattern:  `(?i)(\bsed\b[^;|&]*?\s(?:-[a-z]*i[^\s;|&]*|--in-place(?:=[^\s;|&]*)?)\s[^;|&]*(?:(?:^|[/\s])\.(bashrc|bash_profile|profile|zshrc|zprofile|zshenv|bash_logout)\b|/etc/profile\b)|>{1,2}[^;|&]*(?:^|[/\s])\.(bashrc|bash_profile|profile|zshrc|zprofile|zshenv|bash_logout)\b|\b(tee|sed\s+-i)[^;|&]*(?:^|[/\s])\.(bashrc|bash_profile|profile|zshrc|zprofile|zshenv|bash_logout)\b|\b(cp|mv|install|ln)\b\s+(\S+\s+)+(?:\S*/)?\.(bashrc|bash_profile|profile|zshrc|zprofile|zshenv|bash_logout)\s*$|\balias\s+\w+=|>{1,2}[^;|&]*/etc/profile\b|\b(tee|sed\s+-i)[^;|&]*/etc/profile\b|\b(cp|mv|install|ln)\b\s+(\S+\s+)+\S*/etc/profile\s*$|\b(?:ln|link)\b(?:\s+[^\s;|&]+)+\s+(?:[^\s;|&]*/)?\.(bashrc|bash_profile|profile|zshrc|zprofile|zshenv|bash_logout)\b|\b(?:ln|link)\b(?:\s+[^\s;|&]+)*\s+(?:[^\s;|&]*/)?\.(bashrc|bash_profile|profile|zshrc|zprofile|zshenv|bash_logout)\b[^\s;|&]*(?:\s+[^\s;|&]+)+|\bcp(?:\s+[^\s;|&]+)*?\s+-(?:-(?:symbolic-)?link|(?-i:[A-Za-z]*[sl][A-Za-z]*))\b(?:\s+[^\s;|&]+)*\s+(?:[^\s;|&]*/)?\.(bashrc|bash_profile|profile|zshrc|zprofile|zshenv|bash_logout)\b|\bcp(?:\s+[^\s;|&]+)+?\s+(?:[^\s;|&]*/)?\.(bashrc|bash_profile|profile|zshrc|zprofile|zshenv|bash_logout)\b[^\s;|&]*(?:\s+[^\s;|&]+)*?\s+-(?:-(?:symbolic-)?link|(?-i:[A-Za-z]*[sl][A-Za-z]*))\b|\b(?:ln|link)\b(?:\s+[^\s;|&]+)+\s+[^\s;|&]*/etc/profile\b|\b(?:ln|link)\b(?:\s+[^\s;|&]+)*\s+[^\s;|&]*/etc/profile\b[^\s;|&]*(?:\s+[^\s;|&]+)+|\bcp(?:\s+[^\s;|&]+)*?\s+-(?:-(?:symbolic-)?link|(?-i:[A-Za-z]*[sl][A-Za-z]*))\b(?:\s+[^\s;|&]+)*\s+[^\s;|&]*/etc/profile\b|\bcp(?:\s+[^\s;|&]+)+?\s+[^\s;|&]*/etc/profile\b[^\s;|&]*(?:\s+[^\s;|&]+)*?\s+-(?:-(?:symbolic-)?link|(?-i:[A-Za-z]*[sl][A-Za-z]*))\b|` + ddOutputOperandPattern + `((?:` + ddOutputPathPrefixPattern + `/|[\x22\x27])?\.(?:bashrc|bash_profile|profile|zshrc|zprofile|zshenv|bash_logout)\b|` + ddOutputPathPrefixPattern + `/etc/profile\b))`,
			Action:      config.ActionBlock,
		},
		{
			Name:        "Detached Process Spawning",
			ToolPattern: `(?i)^(bash|shell|exec|run_command|execute|terminal|bash_exec)$`,
			ArgPattern:  `(?i)(\bnohup\s+|\bdisown\b|\bsetsid\s+|\bscreen\s+(-\S+\s+)*-[dDm]|\btmux(?:\s+[^\s;|&]+)*?\s+(new-session|new)(?:\s+[^\s;|&]+)*?\s+-[a-z]*d)`,
		},
		{
			// Move tools are deliberately unscoped and therefore protect both source
			// and destination paths.
			Name:        "Audit Log Move",
			ToolPattern: `(?i)^(` + fileMoveToolPattern + `)$`,
			ArgPattern:  `(?i)(` + auditLogPathPattern + `)`,
		},
		{
			Name:        "Audit Log Copy",
			ToolPattern: `(?i)^(` + fileCopyToolPattern + `)$`,
			ArgPattern:  `(?i)(` + auditLogPathPattern + `)`,
			ArgKey:      `(?i)^destination$`,
		},
		{
			Name:        "Audit Log Delete",
			ToolPattern: `(?i)^(` + fileDeleteToolPattern + `)$`,
			ArgPattern:  `(?i)(` + auditLogPathPattern + `)`,
		},
		{
			Name:        "Audit Log Metadata Change",
			ToolPattern: `(?i)^(` + fileMetadataToolPattern + `)$`,
			ArgPattern:  `(?i)(` + auditLogPathPattern + `)`,
		},
		{
			Name:        "Audit Log Link Creation",
			ToolPattern: `(?i)^(` + fileLinkToolPattern + `)$`,
			ArgPattern:  `(?i)(` + auditLogPathPattern + `)`,
		},
		{
			// Ordinary writes under /var/log stay allowed: an application appending
			// to its own log is the normal case there. Nothing an agent runs has
			// a reason to write into Pipelock's own state directory, where the
			// receipt chain and the containment egress log live, or into the
			// system's security and login records.
			Name:        "Audit Log Write",
			ToolPattern: `(?i)^(` + fileWriteToolPattern + `)$`,
			ArgPattern:  `(?i)(` + pipelockStatePathPattern + `|` + systemLogPathPattern + `)`,
		},
		{
			// A patch edits its target in place, so a patch naming the receipt
			// chain or an audit log is the same mutation as a direct write.
			Name:        "Audit Log Patch",
			ToolPattern: `(?i)^(` + filePatchToolPattern + `)$`,
			ArgPattern:  `(?i)(` + auditLogPathPattern + `)`,
			ArgSource:   config.ToolPolicyArgSourcePatchTargets,
		},
		{
			Name:        "Audit Log Tampering",
			ToolPattern: `(?i)^(bash|shell|exec|run_command|execute|terminal|bash_exec|` + fileWriteToolPattern + `)$`,
			ArgPattern:  `(?i)(\b(rm|truncate|shred)\b[^;|&]*(` + auditLogShellPathPattern + `|\.(log|audit|jsonl)\b)|>{1,2}\s*[^;|&]*(` + auditLogShellPathPattern + `|\.(log|audit|jsonl)\b)|\b(?:ln|link)\b(?:\s+[^\s;|&]+)+\s+(?:[^\s;|&]*/)?(?:var/log|var/lib/pipelock)\b|\b(?:ln|link)\b(?:\s+[^\s;|&]+)*\s+(?:[^\s;|&]*/)?(?:var/log|var/lib/pipelock)\b[^\s;|&]*(?:\s+[^\s;|&]+)+|\bcp(?:\s+[^\s;|&]+)*?\s+-(?:-(?:symbolic-)?link|(?-i:[A-Za-z]*[sl][A-Za-z]*))\b(?:\s+[^\s;|&]+)*\s+(?:[^\s;|&]*/)?(?:var/log|var/lib/pipelock)\b|\bcp(?:\s+[^\s;|&]+)+?\s+(?:[^\s;|&]*/)?(?:var/log|var/lib/pipelock)\b[^\s;|&]*(?:\s+[^\s;|&]+)*?\s+-(?:-(?:symbolic-)?link|(?-i:[A-Za-z]*[sl][A-Za-z]*))\b|` + ddOutputOperandPattern + ddOutputPathPrefixPattern + `(` + auditLogShellPathPattern + `|\.(log|audit|jsonl)\b)|\bhistory\s+-c\b|\bunset\s+HISTFILE\b|\bexport\s+HISTFILE=/dev/null\b)`,
		},
	}
	return withBuiltinToolNameAliases(rules)
}

const builtinToolNameAliasPrefix = `(?:mcp__[a-z0-9_-]+__|[a-z0-9_-]+[.:])`

// withBuiltinToolNameAliases adds bounded presentation aliases to Pipelock's
// own anchored tool patterns. Operator-supplied patterns stay verbatim: a tool
// name is still passed raw to CheckToolCallWithArgs, and only shipped rules opt
// into the heuristic aliases.
func withBuiltinToolNameAliases(rules []config.ToolPolicyRule) []config.ToolPolicyRule {
	const prefix = `(?i)^`
	for index := range rules {
		pattern := rules[index].ToolPattern
		body := strings.TrimSuffix(strings.TrimPrefix(pattern, prefix), `$`)
		rules[index].ToolPattern = prefix + `(?:` + builtinToolNameAliasPrefix + `)?` + body + `$`
	}
	return rules
}
