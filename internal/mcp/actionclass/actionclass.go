// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package actionclass is the shared source of truth for MCP tool-name
// publication and write heuristics used by both runtime taint classification
// and config hot-reload downgrade detection.
package actionclass

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// Pinned upstream MCP publication tools (exact canonicalized operation names).
// Sources verified against pinned upstream commits and official documentation:
//   - GitHub (github/github-mcp-server @ 0f01201313c2858dd127010aa04262747054463c,
//     modelcontextprotocol/servers-archived/src/github @ 9be4674d1ddf8c469e6461a27a337eeb65f76c2e,
//     and edit_issue_comment from community GitHub MCP servers)
//   - GitLab (https://docs.gitlab.com/user/duo_agent_platform/agents/tools/ and
//     modelcontextprotocol/servers-archived/src/gitlab @ 9be4674d1ddf8c469e6461a27a337eeb65f76c2e)
//   - Slack (modelcontextprotocol/servers-archived/src/slack @ 9be4674d1ddf8c469e6461a27a337eeb65f76c2e)
//   - Jira (TarasKhust/jira-mcp-server @ 841960772dfcc8004d0e8a88466c8e9b69814647 and
//     sooperset/mcp-atlassian @ 29518e3a438c1f92ad71bd78e7f02bdd0d3ee06c)
//
// Generic workspace tool names (write_file, edit_file, delete_file,
// create_or_update_file) are intentionally omitted so local stdio coding servers
// stay ActionClassWrite; on remote/external MCP servers they promote to publish
// via ClassificationOptions.ExternalMCPServer.
var pinnedPublicationTools = map[string]struct{}{
	// GitHub
	"add_issue_comment":                           {},
	"update_issue_comment":                        {},
	"edit_issue_comment":                          {},
	"add_comment_to_pending_review":               {},
	"add_reply_to_pull_request_comment":           {},
	"create_gist":                                 {},
	"update_gist":                                 {},
	"create_release":                              {},
	"update_release":                              {},
	"issue_write":                                 {},
	"sub_issue_write":                             {},
	"label_write":                                 {},
	"projects_write":                              {},
	"custom_properties_write":                     {},
	"create_issue":                                {},
	"update_issue":                                {},
	"create_pull_request":                         {},
	"update_pull_request":                         {},
	"update_pull_request_branch":                  {},
	"create_pull_request_review":                  {},
	"merge_pull_request":                          {},
	"push_files":                                  {},
	"assign_copilot_to_issue":                     {},
	"assign_copilot_to_issue_with_intent":         {},
	"create_pull_request_with_copilot":            {},
	"request_copilot_review":                      {},
	"create_repository":                           {},
	"create_repository_ruleset":                   {},
	"fork_repository":                             {},
	"delete_repository":                           {},
	"star_repository":                             {},
	"unstar_repository":                           {},
	"update_code_scanning_alert":                  {},
	"update_dependabot_alert":                     {},
	"update_secret_scanning_alert":                {},
	"dismiss_notification":                        {},
	"manage_notification_subscription":            {},
	"manage_repository_notification_subscription": {},
	"mark_all_notifications_read":                 {},
	// GitLab
	"create_issue_note":                   {},
	"create_merge_request_note":           {},
	"create_merge_request_diff_note":      {},
	"create_work_item_note":               {},
	"reply_to_discussion":                 {},
	"set_discussion_resolved":             {},
	"submit_mr_review":                    {},
	"add_merge_request_reviewers":         {},
	"post_sast_fp_analysis_to_gitlab":     {},
	"create_merge_request":                {},
	"update_merge_request":                {},
	"create_epic":                         {},
	"update_epic":                         {},
	"create_work_item":                    {},
	"update_work_item":                    {},
	"attach_security_scan_profile":        {},
	"confirm_vulnerability":               {},
	"dismiss_vulnerability":               {},
	"revert_to_detected_vulnerability":    {},
	"update_vulnerability_severity":       {},
	"create_vulnerability_issue":          {},
	"link_vulnerability_to_issue":         {},
	"link_vulnerability_to_merge_request": {},
	// Slack
	"slack_post_message":    {},
	"slack_reply_to_thread": {},
	"slack_add_reaction":    {},
	// Jira
	"add_comment":           {},
	"edit_comment":          {},
	"jira_add_comment":      {},
	"jira_edit_comment":     {},
	"create_ticket":         {},
	"assign_ticket":         {},
	"update_ticket_fields":  {},
	"batch_create_issues":   {},
	"create_issue_link":     {},
	"remove_issue_link":     {},
	"add_worklog":           {},
	"update_worklog":        {},
	"delete_worklog":        {},
	"upload_attachment":     {},
	"jira_create_issue":     {},
	"jira_update_issue":     {},
	"jira_transition_issue": {},
	// Jira: TarasKhust/jira-mcp-server remaining mutations.
	"create_version":      {},
	"delete_all_comments": {},
	"delete_attachment":   {},
	"delete_comment":      {},
	"delete_issue":        {},
	"update_status":       {},
	// Jira and Confluence: every write-tagged tool in sooperset/mcp-atlassian.
	"jira_add_watcher":                     {},
	"jira_remove_watcher":                  {},
	"jira_batch_create_issues":             {},
	"jira_assign_issue":                    {},
	"jira_delete_issue":                    {},
	"jira_move_issue":                      {},
	"jira_add_worklog":                     {},
	"jira_link_to_epic":                    {},
	"jira_create_issue_link":               {},
	"jira_create_remote_issue_link":        {},
	"jira_remove_issue_link":               {},
	"jira_create_sprint":                   {},
	"jira_update_sprint":                   {},
	"jira_add_issues_to_sprint":            {},
	"jira_move_issues_to_backlog":          {},
	"jira_create_customer_request":         {},
	"jira_create_version":                  {},
	"jira_batch_create_versions":           {},
	"jira_update_version":                  {},
	"jira_update_proforma_form_answers":    {},
	"confluence_add_label":                 {},
	"confluence_create_page":               {},
	"confluence_update_page":               {},
	"confluence_update_page_section":       {},
	"confluence_delete_page":               {},
	"confluence_move_page":                 {},
	"confluence_add_comment":               {},
	"confluence_reply_to_comment":          {},
	"confluence_add_inline_comment":        {},
	"confluence_upload_attachment":         {},
	"confluence_upload_attachments":        {},
	"confluence_delete_attachment":         {},
	"confluence_create_page_from_template": {},
	"confluence_set_page_restrictions":     {},
	"confluence_copy_page":                 {},
}

// OperationName returns the canonical operation portion of an MCP tool name,
// stripping any recognized server namespace prefix.
func OperationName(name string) string {
	if alias, ok := normalize.MCPToolNameAlias(name); ok {
		return alias
	}
	return name
}

// SplitWords splits a tool name or argument key into lowercase words across
// punctuation and camelCase boundaries.
func SplitWords(key string) []string {
	var words []string
	var word []rune
	flush := func() {
		if len(word) == 0 {
			return
		}
		words = append(words, strings.ToLower(string(word)))
		word = word[:0]
	}
	var previous rune
	for _, current := range key {
		if !unicode.IsLetter(current) && !unicode.IsDigit(current) {
			flush()
			previous = 0
			continue
		}
		if len(word) > 0 && unicode.IsUpper(current) && (unicode.IsLower(previous) || unicode.IsDigit(previous)) {
			flush()
		}
		word = append(word, current)
		previous = current
	}
	flush()
	return words
}

// NameHasWord reports whether a tool-name token starts or ends with one of
// words. Tokens split on punctuation, camelCase and acronym boundaries
// ("BASHCommand" is "bash" + "command"). Matching at either end of a token
// keeps conservative evidence for inflected or concatenated spellings
// ("executeCode", "runcommand", "shellexec", "mybash") while dropping
// interior coincidences ("run" inside "prune").
func NameHasWord(name string, words ...string) bool {
	for _, token := range toolNameTokens(name) {
		for _, word := range words {
			if strings.HasPrefix(token, word) || strings.HasSuffix(token, word) {
				return true
			}
		}
	}
	return false
}

// toolNameTokens lowercases name and splits it on non-alphanumerics, on a
// lower-or-digit to upper transition, and before the last capital of an
// acronym run that is followed by lowercase ("HTTPServer" is "http" +
// "server").
func toolNameTokens(name string) []string {
	runes := []rune(name)
	var tokens []string
	var word []rune
	flush := func() {
		if len(word) > 0 {
			tokens = append(tokens, strings.ToLower(string(word)))
			word = word[:0]
		}
	}
	for i, current := range runes {
		if !unicode.IsLetter(current) && !unicode.IsDigit(current) {
			flush()
			continue
		}
		if len(word) > 0 && unicode.IsUpper(current) {
			previous := word[len(word)-1]
			nextIsLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(previous) || unicode.IsDigit(previous) || (unicode.IsUpper(previous) && nextIsLower) {
				flush()
			}
		}
		word = append(word, current)
	}
	flush()
	return tokens
}

// PublishNeedleMatches reports whether needle is publish-name evidence in name.
// Every needle except "put" keeps a substring match so concatenated spellings
// (postcomment, xpostx, getReQuest) stay publish evidence. "put" matches a
// whole word, a prefix or suffix (putobject, input, output), a match that
// crosses a camelCase split (getPuT), or an interior hit inside the documented
// input/output carriers (getinputschema). An unrelated interior, such as
// "put" inside "compute", is not evidence.
func PublishNeedleMatches(name, needle string) bool {
	if needle != "put" {
		return strings.Contains(strings.ToLower(name), needle)
	}
	return putNeedleMatches(name)
}

func putNeedleMatches(name string) bool {
	const needle = "put"
	if !strings.Contains(strings.ToLower(name), needle) {
		return false
	}
	spans := toolNameWordSpans(name)
	for start := 0; start+len(needle) <= len(name); start++ {
		if !strings.EqualFold(name[start:start+len(needle)], needle) {
			continue
		}
		if putOccurrenceCounts(spans, start, start+len(needle)) {
			return true
		}
	}
	return false
}

func putOccurrenceCounts(spans []toolNameWordSpan, start, end int) bool {
	for _, span := range spans {
		if span.start <= start && end <= span.end {
			if span.start < start && end < span.end {
				return strings.Contains(span.word, "input") || strings.Contains(span.word, "output")
			}
			return true
		}
	}
	return true
}

type toolNameWordSpan struct {
	start int
	end   int
	word  string
}

func toolNameWordSpans(key string) []toolNameWordSpan {
	var spans []toolNameWordSpan
	var word []rune
	wordStart := 0
	flush := func(end int) {
		if len(word) == 0 {
			return
		}
		spans = append(spans, toolNameWordSpan{
			start: wordStart,
			end:   end,
			word:  strings.ToLower(string(word)),
		})
		word = word[:0]
	}
	var previous rune
	byteIdx := 0
	for _, current := range key {
		size := utf8.RuneLen(current)
		if size < 1 {
			size = 1
		}
		if !unicode.IsLetter(current) && !unicode.IsDigit(current) {
			flush(byteIdx)
			previous = 0
			byteIdx += size
			continue
		}
		if len(word) > 0 && unicode.IsUpper(current) && (unicode.IsLower(previous) || unicode.IsDigit(previous)) {
			flush(byteIdx)
			wordStart = byteIdx
		}
		if len(word) == 0 {
			wordStart = byteIdx
		}
		word = append(word, current)
		previous = current
		byteIdx += size
	}
	flush(byteIdx)
	return spans
}

// IsPinnedPublicationTool reports whether name matches a pinned upstream SaaS
// MCP publication tool.
func IsPinnedPublicationTool(name string) bool {
	canonical := strings.Join(SplitWords(OperationName(name)), "_")
	_, ok := pinnedPublicationTools[canonical]
	return ok
}

// PublishedMethods returns the exact top-level "method" values that classify
// name as a publication action for pinned method-dispatching MCP tools, or nil
// if name is not one of those dispatchers.
func PublishedMethods(name string) []string {
	switch strings.Join(SplitWords(OperationName(name)), "_") {
	case "discussion_comment_write":
		return []string{"add", "reply", "update"}
	case "pull_request_review_write":
		return []string{"create", "submit_pending", "delete_pending", "resolve_thread", "unresolve_thread"}
	default:
		return nil
	}
}

// LooksLikeWriteName reports whether name carries built-in write-tool name
// evidence (matching the runtime taint classifier).
func LooksLikeWriteName(name string) bool {
	lower := strings.ToLower(name)
	for _, token := range []string{"write", "edit", "update", "create", "delete", "remove", "rename", "move", "patch"} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

// HasPublishNameEvidence reports conservatively whether name alone can trigger
// built-in publication classification (pinned registry, method dispatcher, or
// publish-name heuristic). Callers that need to guard against security
// downgrades (such as adding a "write" pin on hot reload) use this fail-closed
// check.
func HasPublishNameEvidence(name string) bool {
	if IsPinnedPublicationTool(name) || len(PublishedMethods(name)) > 0 {
		return true
	}
	for _, token := range []string{"http", "request", "post", "put", "patch", "publish", "send", "webhook"} {
		if PublishNeedleMatches(name, token) {
			return true
		}
	}
	return slices.Contains(SplitWords(OperationName(name)), "upload")
}

// FallbackAtLeastWrite reports whether removing an explicit "write" pin for
// name is guaranteed to fall back to built-in write or publish classification
// (never dropping to read or unknown).
func FallbackAtLeastWrite(name string) bool {
	return IsPinnedPublicationTool(name) || len(PublishedMethods(name)) > 0 || LooksLikeWriteName(name)
}
