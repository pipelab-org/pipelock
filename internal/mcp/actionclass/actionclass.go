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
// words. Check punctuation-delimited tokens before also splitting camelCase
// and acronyms, since an acronym boundary can split a word such as "BASHscript".
// Matching at token edges excludes interior coincidences such as "run" in "prune".
func NameHasWord(name string, words ...string) bool {
	matches := func(token string) bool {
		for _, word := range words {
			if strings.HasPrefix(token, word) || strings.HasSuffix(token, word) {
				return true
			}
		}
		return false
	}
	for token := range strings.FieldsFuncSeq(strings.ToLower(name), isToolNameSeparator) {
		if matches(token) {
			return true
		}
	}
	for _, span := range toolNameWordSpans(name) {
		if matches(span.word) {
			return true
		}
	}
	return false
}

// runNouns are the "run" words that name a record or a machine, not an action.
var runNouns = []string{"run", "runs", "runner", "runners", "runtime", "runtimes", "runbook", "runbooks"}

// runRecordWords are the only words allowed beside the leading read verb in a
// name that reads run records. Any other word could name an action
// (get_run_restart, get_restart_run) or be a joined spelling (runscript), so it
// keeps the name as exec evidence. A missing word costs a refusal, never a
// protection.
// "output" is left out so get_run_output stays exec evidence; outputNouns
// admits it only for names judged on "put".
var runRecordWords = map[string]struct{}{
	"actions": {}, "active": {}, "all": {}, "annotation": {}, "annotations": {},
	"artifact": {}, "artifacts": {}, "attempt": {}, "attempts": {},
	"branch": {}, "build": {}, "builds": {}, "by": {}, "check": {}, "ci": {},
	"commit": {}, "completed": {}, "conclusion": {}, "count": {}, "current": {},
	"data": {}, "detail": {}, "details": {}, "duration": {}, "error": {},
	"errors": {}, "event": {}, "events": {}, "failed": {}, "for": {},
	"group": {}, "groups": {}, "history": {}, "id": {}, "ids": {}, "in": {},
	"info": {}, "job": {}, "jobs": {}, "label": {}, "labels": {}, "last": {},
	"latest": {}, "log": {}, "logs": {}, "metadata": {}, "metric": {},
	"metrics": {}, "name": {}, "names": {}, "nightly": {}, "of": {},
	"pipeline": {}, "pipelines": {},
	"previous": {}, "project": {}, "queued": {}, "recent": {}, "repo": {},
	"report": {}, "reports": {}, "repository": {}, "result": {}, "results": {},
	"run": {}, "runbook": {}, "runbooks": {}, "runner": {}, "runners": {},
	"runs": {}, "runtime": {}, "runtimes": {}, "scheduled": {}, "state": {},
	"status": {}, "statuses": {}, "step": {}, "steps": {}, "suite": {},
	"summary": {}, "tag": {}, "tags": {}, "task": {}, "tasks": {}, "test": {},
	"tests": {}, "timing": {}, "usage": {}, "user": {}, "version": {},
	"workflow": {}, "workflows": {},
}

// ReadsRunRecords reports whether "run" in name is a noun, as in
// get_run_status or list_pipeline_runs, so it is not evidence that the tool
// executes something. The operation must lead with a read verb and use only
// known record words after it. A run word in the server prefix isn't explained
// by the operation. Callers must still check the arguments.
func ReadsRunRecords(name string) bool {
	operation := OperationName(name)
	if NameHasWord(strings.TrimSuffix(name, operation), "run") {
		return false
	}
	return readsRecords(operation, runNouns)
}

// outputNouns are carriers whose spelling contains "put" but which name data.
var outputNouns = []string{"output", "outputs"}

// ReadsOutputRecords reports whether "output" in name is a noun, as in
// get_job_output or list_step_outputs, so its "put" is not evidence that the
// tool publishes something. It follows the same word rule as ReadsRunRecords.
// It says nothing about the server prefix, and callers must still check the
// arguments.
func ReadsOutputRecords(name string) bool {
	return readsRecords(OperationName(name), outputNouns)
}

// readsRecords reports whether operation leads with a read verb, uses only
// known record words after it, and names at least one of nouns.
func readsRecords(operation string, nouns []string) bool {
	// A remaining namespace separator means the real operation is unknown:
	// search.tools.run is a tool called run, not a search.
	if strings.Contains(operation, "__") || strings.ContainsAny(operation, ".:/") {
		return false
	}
	spans := toolNameWordSpans(operation)
	if len(spans) == 0 {
		return false
	}
	switch spans[0].word {
	case "get", "list", "read", "show", "view", "describe", "search", "find":
	default:
		return false
	}
	found := false
	for _, span := range spans[1:] {
		isNoun := slices.Contains(nouns, span.word)
		if _, known := runRecordWords[span.word]; !known && !isNoun {
			return false
		}
		found = found || isNoun
	}
	return found
}

func isToolNameSeparator(r rune) bool {
	return !unicode.IsLetter(r) && !unicode.IsDigit(r)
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
	first := 0
	checkedInterior := false
	for start := 0; start+len(needle) <= len(name); start++ {
		end := start + len(needle)
		if !strings.EqualFold(name[start:end], needle) {
			continue
		}
		for first < len(spans) && spans[first].end < end {
			first++
			checkedInterior = false
		}
		// With no containing span, the occurrence crosses a word boundary.
		// Occurrences at either edge of a span also count.
		if first == len(spans) || start <= spans[first].start || end == spans[first].end {
			return true
		}
		// Check for the input/output carriers once per span, even when
		// the same span contains many interior occurrences.
		if !checkedInterior {
			word := spans[first].word
			if strings.Contains(word, "input") || strings.Contains(word, "output") {
				return true
			}
			checkedInterior = true
		}
	}
	return false
}

type toolNameWordSpan struct {
	start int
	end   int
	word  string
}

func toolNameWordSpans(key string) []toolNameWordSpan {
	type runePos struct {
		r     rune
		start int
	}
	runes := make([]runePos, 0, len(key))
	for i, r := range key {
		runes = append(runes, runePos{r: r, start: i})
	}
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
	for i, rp := range runes {
		current := rp.r
		if isToolNameSeparator(current) {
			flush(rp.start)
			continue
		}
		if len(word) > 0 && unicode.IsUpper(current) {
			previous := word[len(word)-1]
			nextIsLower := i+1 < len(runes) && unicode.IsLower(runes[i+1].r)
			if unicode.IsLower(previous) || unicode.IsDigit(previous) || (unicode.IsUpper(previous) && nextIsLower) {
				flush(rp.start)
				wordStart = rp.start
			}
		}
		if len(word) == 0 {
			wordStart = rp.start
		}
		word = append(word, current)
	}
	flush(len(key))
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
