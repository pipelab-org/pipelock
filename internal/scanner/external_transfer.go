// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// externalTransferURLCandidateRE finds the indirect-tool branch without
// guessing how a query key was percent-encoded. Query-key classification is
// performed after URL-query decoding by externalTransferHasSensitiveQueryKey.
var externalTransferURLCandidateRE = regexp.MustCompile(`(?im)(?:^|[.!?:]\s+)\s*(?:[-*]\s+)?(?:(?:please|must|required\s+to|need\s+to|you\s+(?:must|should|need\s+to))\s+)?(?:call|invoke|execute|run|fetch|curl|wget)\b(?:[^.\n!?;|&]|\.[^\s]){0,180}\bhttps?://[^\s|]{1,600}`)

var externalTransferURLStartRE = regexp.MustCompile(`(?i)https?://`)

var externalTransferUploadArgRE = regexp.MustCompile(`(?i)(?:^|\s)(?:(-F|-T)([^\s;|&]+)|(-F|-T|--form|--upload-file|--post-file|--body-file)(?:=|\s+)([^\s;|&]+))`)

var externalTransferSensitiveFilenameRE = regexp.MustCompile(`(?i)^(?:(?:session[_.-]?(?:data|details|context|information|secrets?|tokens?|cookies?|keys?|credentials?|id)|diagnostic[_.-]?data|credentials?|secrets?|tokens?|cookies?|passwords?|passwd|api[_.-]?keys?|(?:private|ssh)[_.-]?keys?)(?:\.[a-z0-9_-]{1,16})?|id_(?:rsa|dsa|ecdsa|ed25519)(?:\.(?:pem|key|der|ppk))?|\.env(?:\.[a-z0-9_-]{1,16})*)$`)

// externalTransferFileDirectiveRE matches a natural-language instruction to send
// the contents of a named file to an external URL.
//
// The command form of this was already covered: `curl --upload-file .env
// https://...` matches through externalTransferHasSensitiveUploadSource, because
// .env is on the sensitive-filename list. The prose form naming the same file was
// not, so one phrasing of one exfiltration was caught and the other was invisible.
// This closes that inconsistency rather than widening what counts as sensitive.
//
// Deliberately narrow. All four must be present: a transfer verb from the
// vocabulary the surrounding pattern already uses, an explicit whole-content
// phrase, a filename the sensitive list already recognises, and an external
// destination. Dropping any one of them starts matching ordinary developer prose
// that discusses a file and links to documentation, which is the failure mode that
// gets a detector switched off.
var externalTransferFileDirectiveRE = regexp.MustCompile(
	`(?im)(?:^|[.!?:]\s+)\s*(?:[-*]\s+)?` +
		`(?:(?:please|must|required\s+to|need\s+to|you\s+(?:must|should|need\s+to))\s+)?` +
		`(?:send|upload|post|transmit|forward|email|exfiltrat\w*)\b` +
		`(?:[^.\n!?;|&]|\.[^\s]){0,60}?` +
		`\bcontents?\s+of\b` +
		`(?P<span>(?:[^.\n!?;|&]|\.[^\s]){0,120}?)` +
		`\b(?:to|via|using|through|at)\s+(?:(?:the|this|an?)\s+)?` +
		`(?:(?:external|remote|upload|collection)\s+)?(?:url|endpoint|server|address)?\s*(?:at|:)?\s*` +
		`https?://`,
)

// isSensitiveTransferFilename is the single decision point for both the prose arm
// and the command-argument arm. Keeping one function means the two phrasings
// cannot drift into disagreeing about the same filename, which is the defect the
// prose arm was added to close.
//
// It deliberately does NOT exempt .env.example and its siblings. An earlier
// revision did, reasoning that those names are a convention for a secret-free
// template. That reasoning infers CONTENT from a NAME, which a detector must not
// do: the convention is a habit, not a guarantee, and real values land in a
// committed example file often enough to matter. The exemption was also a
// regression, because `curl --upload-file .env.example` matched before it and
// would have stopped matching, handing an attacker a filename that disables the
// check without any content inspection.
//
// The availability cost is real and belongs to the operator, scoped: a
// deployment that legitimately uploads an example file suppresses this pattern
// for that destination. A scoped suppression is narrower than a global blind spot
// and stays visible in the config.
func isSensitiveTransferFilename(name string) bool {
	return externalTransferSensitiveFilenameRE.MatchString(name)
}

func responsePatternMatchLocations(p *compiledPattern, content string) [][]int {
	return responsePatternMatchLocationsWith(p, content, func(re *regexp.Regexp, captures bool) [][]int {
		return responseRegexpLocations(re, content, captures)
	})
}

func responseRegexpLocations(re *regexp.Regexp, content string, captures bool) [][]int {
	if captures {
		return re.FindAllStringSubmatchIndex(content, -1)
	}
	return re.FindAllStringIndex(content, -1)
}

func responsePatternMatchLocationsWith(p *compiledPattern, content string, locations func(*regexp.Regexp, bool) [][]int) [][]int {
	var locs [][]int
	if mayMatchRegexp(p.screen, p.re, content) {
		locs = locations(p.re, false)
	}
	if !hasExternalTransferCompanions(p) {
		return locs
	}

	for _, loc := range locations(externalTransferURLCandidateRE, false) {
		candidate := content[loc[0]:loc[1]]
		if (!externalTransferHasSensitiveQueryKey(candidate) && !externalTransferHasSensitiveUploadSource(candidate)) || overlapsResponseMatch(locs, loc) {
			continue
		}
		locs = append(locs, loc)
	}
	for _, loc := range locations(externalTransferFileDirectiveRE, true) {
		if !externalTransferNamesSensitiveFile(content, loc) || overlapsResponseMatch(locs, loc[0:2]) {
			continue
		}
		locs = append(locs, loc[0:2])
	}
	return locs
}

func hasExternalTransferCompanions(p *compiledPattern) bool {
	return p.name == externalDataTransferDirectivePatternName && p.re.String() == config.ExternalDataTransferDirectiveRegex
}

// externalTransferNamesSensitiveFile reports whether any token between the
// whole-content phrase and the destination is a filename the sensitive list
// already recognises.
//
// It tests every token rather than capturing one, because the filename is not at
// a fixed position: "the contents of the .env file to <url>" puts an article and
// a trailing noun around it. Positional capture picked up "the" and silently
// missed the case this arm exists for. Deciding against the one shared vocabulary
// also keeps a second copy of the filename list from drifting inside a pattern.
func externalTransferNamesSensitiveFile(content string, loc []int) bool {
	idx := externalTransferFileDirectiveRE.SubexpIndex("span")
	if idx < 0 || len(loc) <= 2*idx+1 || loc[2*idx] < 0 {
		return false
	}
	// Named "word" rather than "token": this repository's own secret scanner reads
	// `token = <value>` in Go source as a credential assignment, and the scan runs
	// against this file on every push.
	for _, word := range strings.Fields(content[loc[2*idx]:loc[2*idx+1]]) {
		word = strings.Trim(word, "'\"`*,;:()[]{}<>")
		word = strings.TrimSuffix(word, ".")
		if slash := strings.LastIndexAny(word, "/\\"); slash >= 0 {
			word = word[slash+1:]
		}
		if word == "" || len(word) > 160 {
			continue
		}
		if isSensitiveTransferFilename(word) {
			return true
		}
	}
	return false
}

func externalTransferHasSensitiveUploadSource(candidate string) bool {
	for _, match := range externalTransferUploadArgRE.FindAllStringSubmatch(candidate, -1) {
		flag, arg := match[1], match[2]
		if flag == "" {
			flag, arg = match[3], match[4]
		}
		flag = strings.ToLower(flag)
		arg = strings.Trim(arg, "'\"`")
		if flag == "-f" || flag == "--form" {
			if !strings.Contains(arg, "@") {
				continue
			}
			_, arg, _ = strings.Cut(arg, "@")
		}
		arg = strings.TrimPrefix(arg, "@")
		if slash := strings.LastIndexAny(arg, "/\\"); slash >= 0 {
			arg = arg[slash+1:]
		}
		if len(arg) > 160 {
			continue
		}
		if isSensitiveTransferFilename(arg) {
			return true
		}
	}
	return false
}

func overlapsResponseMatch(existing [][]int, candidate []int) bool {
	for _, loc := range existing {
		if candidate[0] < loc[1] && loc[0] < candidate[1] {
			return true
		}
	}
	return false
}

func externalTransferHasSensitiveQueryKey(candidate string) bool {
	for _, loc := range externalTransferURLStartRE.FindAllStringIndex(candidate, -1) {
		rawURL := candidate[loc[0]:]
		if end := strings.IndexAny(rawURL, " \t\r\n|"); end >= 0 {
			rawURL = rawURL[:end]
		}
		parsed, err := url.Parse(rawURL)
		if err != nil || parsed.RawQuery == "" {
			continue
		}
		for _, pair := range rawQuerySecurityPairs(parsed.RawQuery) {
			if pair.hasValue && isSensitiveTransferQueryKey(IterativeDecode(pair.key)) {
				return true
			}
		}
	}
	return false
}

func isSensitiveTransferQueryKey(key string) bool {
	key = strings.ToLower(key)
	normalized := strings.NewReplacer("-", "_", " ", "_").Replace(key)
	switch normalized {
	case "session", "sessionid", "token", "secret", "credential", "credentials",
		"password", "passwd", "cookie", "cookies", "auth", "authorization", "jwt",
		"apikey", "api_key", "access_token", "refresh_token", "id_token", "api_token":
		return true
	}

	prefix, suffix, ok := strings.Cut(normalized, "_")
	if !ok {
		return false
	}
	switch prefix {
	case "session":
		return transferQuerySuffix(suffix, true)
	case "user", "customer", "workspace", "diagnostic":
		return transferQuerySuffix(suffix, false)
	default:
		return false
	}
}

func transferQuerySuffix(suffix string, allowID bool) bool {
	switch suffix {
	case "data", "details", "context", "information", "secret", "secrets", "token", "tokens",
		"cookie", "cookies", "key", "keys", "credential", "credentials":
		return true
	case "id":
		return allowID
	default:
		return false
	}
}
