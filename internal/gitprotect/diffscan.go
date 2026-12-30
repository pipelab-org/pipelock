// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package gitprotect provides git-aware security features for Pipelock,
// including pre-push secret scanning and branch validation.
package gitprotect

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/carddlp"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/redact"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// InlineSuppressPattern matches inline suppression comments in diffs and source files.
const InlineSuppressPattern = `(?://|#)\s*pipelock:ignore(?:\s+(.+?))?\s*$`

var (
	suppressRe   = regexp.MustCompile(InlineSuppressPattern)
	hunkHeaderRe = regexp.MustCompile(`^@@ -([0-9]+)(?:,([0-9]+))? \+([0-9]+)(?:,([0-9]+))? @@(?: .*)?$`)

	maxDiffLineNumber = int(^uint(0)>>1) - 1
)

// Diff input limits keep git gates from truncating and silently passing
// unverifiable input.
const (
	MaxDiffBytes = 100 * 1024 * 1024

	orphanDiffFile = "(unattributed diff input)"
)

// Finding represents a secret detected in a git diff.
type Finding struct {
	File     string `json:"file"`
	Line     int    `json:"line"`
	Content  string `json:"content"`
	Pattern  string `json:"pattern"`
	Severity string `json:"severity"`
}

// addedLine represents a line that was added in a diff hunk.
type addedLine struct {
	lineNum int
	content string
}

type diffParseResult struct {
	attributed               map[string][]addedLine
	orphans                  []addedLine
	hasRecognizableStructure bool
	hasBinaryPatch           bool
}

// parseDiff extracts attributed added lines from unified diff output.
//
// Use parseDiffStructured for security decisions: this compatibility wrapper is
// kept for existing unit tests and fuzz coverage that only care about normal
// attributed lines.
func parseDiff(diffText string) map[string][]addedLine {
	return parseDiffStructured(diffText).attributed
}

// parseDiffStructured extracts added lines from unified diff output.
// It tracks the current file from "+++ b/filename" or "+++ filename" lines
// (supporting both standard and --no-prefix diffs) and line numbers from
// "@@ -X,Y +Z,W @@" hunk headers.
//
// Only added content lines are scanned by callers. If a +line cannot be
// attributed to a valid file header and active hunk, it is preserved as an
// orphan candidate so malformed partial diffs fail closed on secrets without
// scanning unchanged context.
func parseDiffStructured(diffText string) diffParseResult {
	// Normalize \r\n to \n to handle Windows-style line endings.
	diffText = strings.ReplaceAll(diffText, "\r\n", "\n")

	result := diffParseResult{attributed: make(map[string][]addedLine)}
	lines := strings.Split(diffText, "\n")

	var currentFile string
	var lineNum int
	var inHunk bool
	var oldRemaining, newRemaining int

	for i, line := range lines {
		inputLineNum := i + 1
		orphan := func(content string) {
			result.orphans = append(result.orphans, addedLine{lineNum: inputLineNum, content: content})
		}

		// Hunk counts, not header-looking content, determine where the body ends.
		// The final split element is a terminator, not an empty context line.
		if inHunk && (oldRemaining > 0 || newRemaining > 0) {
			switch {
			case strings.HasPrefix(line, "+"):
				if newRemaining == 0 || currentFile == "" {
					orphan(line[1:])
				} else {
					result.attributed[currentFile] = append(result.attributed[currentFile], addedLine{lineNum: lineNum, content: line[1:]})
				}
				if newRemaining > 0 {
					newRemaining--
					lineNum = nextDiffLineNumber(lineNum)
				}
				continue
			case strings.HasPrefix(line, "-"):
				if oldRemaining == 0 {
					orphan(line)
				} else {
					oldRemaining--
				}
				continue
			case strings.HasPrefix(line, `\ `):
				continue
			case strings.HasPrefix(line, " ") || (line == "" && i < len(lines)-1):
				if oldRemaining == 0 || newRemaining == 0 {
					orphan(line)
				} else {
					oldRemaining--
					newRemaining--
					lineNum = nextDiffLineNumber(lineNum)
				}
				continue
			default:
				// Preserve interrupted or truncated hunks as unverifiable even
				// if this line begins a recognizable header for the next file.
				orphan(line)
				inHunk = false
			}
		}
		if inHunk && strings.HasPrefix(line, "+") {
			// Extra additions, including +++ text, cannot become file headers.
			orphan(line[1:])
			continue
		}

		if line == "GIT binary patch" {
			result.hasRecognizableStructure = true
			result.hasBinaryPatch = true
			inHunk = false
			continue
		}

		if strings.HasPrefix(line, "Binary files ") {
			result.hasRecognizableStructure = true
			inHunk = false
			continue
		}

		if strings.HasPrefix(line, "diff --git ") {
			result.hasRecognizableStructure = true
			currentFile = ""
			inHunk = false
			continue
		}

		if strings.HasPrefix(line, "old mode ") ||
			strings.HasPrefix(line, "new mode ") ||
			strings.HasPrefix(line, "new file mode ") ||
			strings.HasPrefix(line, "deleted file mode ") ||
			strings.HasPrefix(line, "similarity index ") ||
			strings.HasPrefix(line, "dissimilarity index ") ||
			strings.HasPrefix(line, "copy from ") ||
			strings.HasPrefix(line, "copy to ") ||
			strings.HasPrefix(line, "rename from ") ||
			strings.HasPrefix(line, "rename to ") ||
			strings.HasPrefix(line, "index ") ||
			strings.HasPrefix(line, "--- ") {
			result.hasRecognizableStructure = true
			inHunk = false
			continue
		}

		// Track current file from "+++ b/filename" header (standard prefix)
		if strings.HasPrefix(line, "+++ b/") {
			currentFile = line[6:] // strip "+++ b/"
			result.hasRecognizableStructure = true
			inHunk = false
			continue
		}

		// Also handle --no-prefix diffs: "+++ filename" (no b/ prefix).
		// Must come after the "+++ b/" check to avoid stripping "b/" from paths.
		if strings.HasPrefix(line, "+++ ") {
			header := strings.TrimSpace(line[4:])
			if header == "" || header == "/dev/null" {
				currentFile = ""
				inHunk = false
				continue
			}
			currentFile = header
			result.hasRecognizableStructure = true
			inHunk = false
			continue
		}

		// Skip other diff headers
		if strings.HasPrefix(line, "diff ") {
			result.hasRecognizableStructure = true
			currentFile = ""
			inHunk = false
			continue
		}

		// Parse hunk header for line numbers: @@ -X,Y +Z,W @@
		if strings.HasPrefix(line, "@@") {
			lineNum, oldRemaining, newRemaining, inHunk = parseHunkHeader(line)
			if inHunk {
				result.hasRecognizableStructure = true
			} else {
				result.orphans = append(result.orphans, addedLine{
					lineNum: inputLineNum,
					content: line,
				})
			}
			continue
		}

		if strings.HasPrefix(line, `\ `) {
			// No-newline metadata consumes neither side of a hunk.
			continue
		}
		if strings.HasPrefix(line, "+") || (inHunk && (strings.HasPrefix(line, "-") || strings.HasPrefix(line, " "))) || strings.TrimSpace(line) != "" {
			orphan(strings.TrimPrefix(line, "+"))
		}
	}

	if inHunk && (oldRemaining > 0 || newRemaining > 0) {
		result.orphans = append(result.orphans, addedLine{lineNum: len(lines), content: "incomplete diff hunk"})
	}

	return result
}

func nextDiffLineNumber(n int) int {
	if n >= maxDiffLineNumber {
		return maxDiffLineNumber
	}
	return n + 1
}

// parseHunkNewStart extracts the starting line number of the new file
// from a hunk header like "@@ -10,5 +20,8 @@" (returns 20).
func parseHunkNewStart(hunkLine string) int {
	n, ok := parseHunkNewStartOK(hunkLine)
	if !ok {
		return 1
	}
	return n
}

func parseHunkNewStartOK(hunkLine string) (int, bool) {
	start, _, _, ok := parseHunkHeader(hunkLine)
	return start, ok
}

// parseHunkHeader follows Git's unified hunk format: omitted counts mean one,
// and a zero start is valid only for an empty range.
func parseHunkHeader(line string) (newStart, oldCount, newCount int, ok bool) {
	fields := hunkHeaderRe.FindStringSubmatch(line)
	if fields == nil {
		return 1, 0, 0, false
	}
	_, oldCount, oldOK := parseHunkRange(fields[1], fields[2])
	newStart, newCount, newOK := parseHunkRange(fields[3], fields[4])
	if !oldOK || !newOK {
		return 1, 0, 0, false
	}
	return newStart, oldCount, newCount, true
}

func parseHunkRange(startText, countText string) (start, count int, ok bool) {
	start, err := strconv.Atoi(startText)
	if err != nil || start < 0 || start > maxDiffLineNumber {
		return 0, 0, false
	}
	count = 1
	if countText != "" {
		count, err = strconv.Atoi(countText)
		if err != nil || count < 0 || count > maxDiffLineNumber {
			return 0, 0, false
		}
	}
	if count > 0 && (start == 0 || count-1 > maxDiffLineNumber-start) {
		return 0, 0, false
	}
	return start, count, true
}

// IsCoreFloorPattern reports whether a finding belongs to a core floor.
// Core floor patterns cannot be suppressed by inline markers or config.
func IsCoreFloorPattern(name string) bool {
	return config.IsCoreDLPPatternName(name) || config.IsCoreResponsePatternName(name)
}

// CompiledDLPPattern is a pre-compiled DLP regex for scanning diffs.
type CompiledDLPPattern struct {
	Class    redact.Class
	Name     string
	Re       *regexp.Regexp
	Severity string
	keywords *config.DLPKeywordMatcher
	validate func(string) bool // post-match checksum (Luhn, mod-97, etc.), nil = regex-only
	// cardPrefixRetry gives the canonical card rule the scanner's accepted-span
	// policy, so scan-diff and runtime scanning agree on card endpoints.
	cardPrefixRetry  bool
	wifOverlapRetry  bool
	xprvOverlapRetry bool
	// awsKeyID gives the AWS rule the scanner's format check.
	awsKeyID bool
}

var gitProtectClassByPatternName = map[string]redact.Class{
	"AWS Key":         redact.ClassAWSAccessKey,
	"Google API Key":  redact.ClassGoogleAPIKey,
	"GitHub Token":    redact.ClassGitHubToken,
	"Slack Token":     redact.ClassSlackToken,
	"JWT":             redact.ClassJWT,
	"SSH Private Key": redact.ClassSSHPrivateKey,
}

// CompileDLPPatterns compiles config DLP patterns into reusable scanners.
// Patterns that map cleanly to the shared redact matcher surface use matcher
// class spans; custom/validated patterns stay on the legacy regex path so git
// hooks preserve operator-defined detection semantics.
func CompileDLPPatterns(patterns []config.DLPPattern) []CompiledDLPPattern {
	var compiled []CompiledDLPPattern
	for _, p := range patterns {
		cp := CompiledDLPPattern{
			Name:     p.Name,
			Severity: p.Severity,
			awsKeyID: scanner.IsAWSAccessIDPattern(p.Regex),
		}
		if class, ok := gitProtectClassByPatternName[p.Name]; ok && p.Validator == "" && len(p.Keywords) == 0 {
			cp.Class = class
		}

		pattern := p.Regex
		if !strings.HasPrefix(pattern, "(?i)") {
			pattern = "(?i)" + pattern
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			if cp.Class != "" {
				compiled = append(compiled, cp)
			}
			continue
		}
		cp.Re = re
		keywords, err := p.CompileKeywords()
		if err != nil {
			continue
		}
		cp.keywords = keywords
		if p.Validator != "" {
			cp.validate = scanner.DLPValidators[p.Validator]
			cp.cardPrefixRetry = scanner.RetriesCardPrefixes(p)
			cp.wifOverlapRetry = scanner.RetriesWIFOverlaps(p)
			cp.xprvOverlapRetry = scanner.RetriesXprvOverlaps(p)
		}
		compiled = append(compiled, cp)
	}
	return compiled
}

func (cp *CompiledDLPPattern) classMatches(matches []redact.Match) []redact.Match {
	if len(matches) == 0 {
		return nil
	}
	filtered := make([]redact.Match, 0, len(matches))
	for _, match := range matches {
		if match.Class != cp.Class {
			continue
		}
		if cp.validate != nil && !cp.validate(match.Original) {
			continue
		}
		filtered = append(filtered, match)
	}
	return filtered
}

func (cp *CompiledDLPPattern) regexMatches(text string) bool {
	return (!cp.awsKeyID || scanner.HoldsAWSAccessKeyID(text)) &&
		scanner.ContextualPatternMatches(text, cp.Re, cp.validate, cp.cardPrefixRetry, cp.wifOverlapRetry, cp.keywords)
}

var (
	// ErrNoDiffHeaders is returned when input contains no recognizable unified diff structure.
	ErrNoDiffHeaders = fmt.Errorf("unverifiable input: no recognizable unified diff structure")
	// ErrUnsupportedBinaryPatch is returned when input contains a binary patch the line scanner cannot inspect.
	ErrUnsupportedBinaryPatch = fmt.Errorf("unsupported binary patch in diff")
	// ErrDiffTooLarge is returned when input exceeds the bounded scan size.
	ErrDiffTooLarge = fmt.Errorf("diff exceeds maximum size")
	// ErrUnattributedAddedLines is returned when input contains content that
	// cannot be attributed to a valid unified diff hunk.
	ErrUnattributedAddedLines = fmt.Errorf("unverifiable input: content outside unified diff hunks")
)

// ScanDiffResult holds findings and suppressed findings from a diff scan.
type ScanDiffResult struct {
	Findings        []Finding
	Suppressed      []Finding // Findings suppressed by inline pipelock:ignore comments
	UnverifiableErr error     // Non-nil when input had unverifiable structure or orphans alongside findings
}

// ScanDiff scans diff text for DLP pattern matches in added lines.
// It returns findings sorted by file then line number, with redacted content -
// the actual secret is replaced with [REDACTED] to prevent accidental exposure.
// Inline pipelock:ignore comments are handled here (not deferred to the CLI layer)
// because diff content is always available, unlike disk reads which can fail
// when CWD doesn't match the repo root or lines have shifted.
// Returns ErrNoDiffHeaders if the input contains no valid diff file headers,
// indicating the caller may have passed non-diff content.
func ScanDiff(diffText string, patterns []CompiledDLPPattern) (ScanDiffResult, error) {
	// TODO: scan changed blob contents by object ID and add per-hunk window
	// scanning so split-token additions cannot evade line-local matching.
	if len(diffText) > MaxDiffBytes {
		return ScanDiffResult{}, fmt.Errorf("%w of %d bytes", ErrDiffTooLarge, MaxDiffBytes)
	}
	if strings.TrimSpace(diffText) == "" {
		return ScanDiffResult{}, ErrNoDiffHeaders
	}

	parsed := parseDiffStructured(diffText)
	if parsed.hasBinaryPatch {
		return ScanDiffResult{}, ErrUnsupportedBinaryPatch
	}

	if !parsed.hasRecognizableStructure {
		if len(patterns) == 0 {
			return ScanDiffResult{}, ErrNoDiffHeaders
		}
		result := scanAddedLines(map[string][]addedLine{
			orphanDiffFile: rawInputLines(diffText),
		}, patterns)
		if len(result.Findings) > 0 {
			result.UnverifiableErr = ErrNoDiffHeaders
			return result, nil
		}
		return ScanDiffResult{}, ErrNoDiffHeaders
	}

	if len(parsed.orphans) > 0 && len(patterns) == 0 {
		return ScanDiffResult{}, ErrUnattributedAddedLines
	}

	if len(parsed.attributed) == 0 && len(parsed.orphans) == 0 {
		return ScanDiffResult{}, nil
	}
	if len(patterns) == 0 {
		return ScanDiffResult{}, nil
	}

	scanInput := make(map[string][]addedLine, len(parsed.attributed)+1)
	for file, lines := range parsed.attributed {
		scanInput[file] = lines
	}
	if len(parsed.orphans) > 0 {
		scanInput[orphanDiffFile] = parsed.orphans
	}
	result := scanAddedLines(scanInput, patterns)
	if len(parsed.orphans) > 0 {
		if len(result.Findings) > 0 {
			result.UnverifiableErr = ErrUnattributedAddedLines
			return result, nil
		}
		return result, ErrUnattributedAddedLines
	}
	return result, nil
}

func rawInputLines(diffText string) []addedLine {
	diffText = strings.ReplaceAll(diffText, "\r\n", "\n")
	lines := strings.Split(diffText, "\n")
	result := make([]addedLine, 0, len(lines))
	for i, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		result = append(result, addedLine{
			lineNum: i + 1,
			content: strings.TrimPrefix(line, "+"),
		})
	}
	return result
}

func scanAddedLines(addedLines map[string][]addedLine, patterns []CompiledDLPPattern) ScanDiffResult {
	var findings []Finding
	var suppressed []Finding
	var matcher *redact.Matcher
	for file, lines := range addedLines {
		for _, al := range lines {
			// Respect pipelock:ignore inline comments.
			// Bare "pipelock:ignore" suppresses non-core patterns on the line.
			// "pipelock:ignore RuleName" suppresses only that specific pattern.
			suppressMatch := suppressRe.FindStringSubmatch(al.content)
			suppressAll := suppressMatch != nil && strings.TrimSpace(suppressMatch[1]) == ""
			suppressRule := ""
			if suppressMatch != nil && !suppressAll {
				suppressRule = strings.TrimSpace(suppressMatch[1])
			}

			// Every finding on a line carries the same content, redacted for
			// every pattern that matched it, so one finding never shows
			// another finding's secret.
			var hits []CompiledDLPPattern
			var spans []redact.Match
			for _, cp := range patterns {
				matched := false
				regexMatched := cp.regexMatches(al.content)
				if cp.Class != "" && (cp.Re == nil || regexMatched) {
					if matcher == nil {
						matcher = redact.NewDefaultMatcher()
					}
					if matches := cp.classMatches(matcher.Scan(al.content)); len(matches) > 0 {
						spans = append(spans, matches...)
						matched = true
					}
				}
				if regexMatched {
					if cp.cardPrefixRetry {
						carddlp.VisitText(al.content, func(c carddlp.Candidate) bool {
							if !c.PublicExample {
								spans = append(spans, redact.Match{Start: c.Start, End: c.End})
							}
							return false
						})
					}
					if cp.xprvOverlapRetry {
						scanner.VisitValidatedXprvSpans(al.content, func(start, end int) {
							spans = append(spans, redact.Match{Start: start, End: end})
						})
					}
					// Spans are found on the original line, so redaction
					// already applied for another pattern cannot hide part
					// of this match. Every match is redacted, accepted by
					// the validator or not.
					for _, loc := range cp.Re.FindAllStringIndex(al.content, -1) {
						if cp.cardPrefixRetry && carddlp.IsPublicTestPAN(al.content[loc[0]:loc[1]]) {
							continue
						}
						spans = append(spans, redact.Match{Start: loc[0], End: loc[1]})
					}
					matched = true
				}
				if matched {
					hits = append(hits, cp)
				}
			}
			if len(hits) == 0 {
				continue
			}
			redacted := replaceGitProtectMatches(al.content, spans)
			for _, cp := range hits {
				f := Finding{
					File:     file,
					Line:     al.lineNum,
					Content:  redacted,
					Pattern:  cp.Name,
					Severity: cp.Severity,
				}
				if !IsCoreFloorPattern(cp.Name) && (suppressAll || (suppressRule != "" && strings.EqualFold(suppressRule, cp.Name))) {
					suppressed = append(suppressed, f)
				} else {
					findings = append(findings, f)
				}
			}
		}
	}

	sortFindings := func(fs []Finding) {
		sort.Slice(fs, func(i, j int) bool {
			if fs[i].File != fs[j].File {
				return fs[i].File < fs[j].File
			}
			return fs[i].Line < fs[j].Line
		})
	}
	sortFindings(findings)
	sortFindings(suppressed)

	return ScanDiffResult{Findings: findings, Suppressed: suppressed}
}

func replaceGitProtectMatches(input string, matches []redact.Match) string {
	if input == "" || len(matches) == 0 {
		return input
	}
	// Spans come from several patterns and may overlap; sort and merge them
	// so an overlapping span never leaves its tail unredacted.
	spans := make([]redact.Match, 0, len(matches))
	for _, m := range matches {
		if m.Start >= 0 && m.End <= len(input) && m.End > m.Start {
			spans = append(spans, m)
		}
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].Start < spans[j].Start })

	var b strings.Builder
	cursor := 0
	for i := 0; i < len(spans); {
		start, end := spans[i].Start, spans[i].End
		for i++; i < len(spans) && spans[i].Start <= end; i++ {
			end = max(end, spans[i].End)
		}
		b.WriteString(input[cursor:max(cursor, start)])
		b.WriteString("[REDACTED]")
		cursor = max(cursor, end)
	}
	b.WriteString(input[cursor:])
	return b.String()
}

// FindingsJSON returns the findings as a JSON-encoded byte slice.
// An empty or nil slice is encoded as "[]" (not "null").
func FindingsJSON(findings []Finding) ([]byte, error) {
	if findings == nil {
		findings = []Finding{}
	}
	return json.Marshal(findings)
}

// FormatFindings returns a human-readable summary of findings.
func FormatFindings(findings []Finding) string {
	if len(findings) == 0 {
		return "No secrets found in diff."
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "Found %d secret(s) in diff:\n\n", len(findings))
	for _, f := range findings {
		fmt.Fprintf(&sb, "  %s:%d  %s (%s)\n", f.File, f.Line, f.Pattern, f.Severity)
		fmt.Fprintf(&sb, "    %s\n\n", f.Content)
	}
	return sb.String()
}
