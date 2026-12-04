// Copyright 2026 The Pipelock Authors
// SPDX-License-Identifier: Apache-2.0

package session_test

import (
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/session"
)

func TestPublicationToolClasses(t *testing.T) {
	cases := []struct {
		name string
		want session.ActionClass
	}{
		{"add_issue_comment", session.ActionClassPublish},
		{"create_issue_comment", session.ActionClassPublish},
		{"add_comment", session.ActionClassPublish},
		{"create_review_comment", session.ActionClassPublish},
		{"add_pull_request_review_comment", session.ActionClassPublish},
		{"create_pull_request_review_comment", session.ActionClassPublish},
		{"update_issue_comment", session.ActionClassPublish},
		{"edit_issue_comment", session.ActionClassPublish},
		{"edit_comment", session.ActionClassPublish},
		{"edit_message", session.ActionClassPublish},
		{"edit_release", session.ActionClassPublish},
		{"edit_file", session.ActionClassWrite},
		{"update_messages", session.ActionClassPublish},
		{"update_releases", session.ActionClassPublish},
		{"update_gists", session.ActionClassPublish},
		{"update_issue_notes", session.ActionClassPublish},
		{"list_messages", session.ActionClassRead},
		{"delete_releases", session.ActionClassWrite},
		{"jira_add_comment", session.ActionClassPublish},
		{"create_release", session.ActionClassPublish},
		{"publish_release", session.ActionClassPublish},
		{"create_gist", session.ActionClassPublish},
		{"create_issue_note", session.ActionClassPublish},
		{"create_merge_request_note", session.ActionClassPublish},
		{"create_merge_request_diff_note", session.ActionClassPublish},
		{"slack_reply_to_thread", session.ActionClassPublish},
		{"reply_to_discussion", session.ActionClassPublish},
		{"post_message", session.ActionClassPublish},
		{"send_message", session.ActionClassPublish},
		{"list_issue_comments", session.ActionClassRead},
		{"get_release", session.ActionClassRead},
		{"search_gists", session.ActionClassRead},
		{"delete_local_cache", session.ActionClassWrite},
		{"bulk_delete_issues", session.ActionClassWrite},
		{"Grep", session.ActionClassUnknown},
		{"TaskStop", session.ActionClassUnknown},
		{"Agent", session.ActionClassUnknown},
		{"Skill", session.ActionClassUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _, _ := session.ClassifyMCPToolCall(tc.name, `{"owner":"o","repo":"r","body":"x"}`, nil, nil)
			if got != tc.want {
				t.Errorf("class = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestPublicationCommentAfterUntrusted(t *testing.T) {
	class, sensitivity, _ := session.ClassifyMCPToolCall("add_issue_comment", `{"owner":"o","repo":"r","body":"x"}`, nil, nil)
	got := (session.PolicyMatrix{Profile: "balanced"}).Evaluate(session.TaintExternalUntrusted, class, sensitivity, session.AuthorityUnknown)
	if got.Decision != session.PolicyAsk {
		t.Errorf("decision = %v (%s), want ask", got.Decision, got.Reason)
	}
}

func TestPublicationToolEffectPrecedence(t *testing.T) {
	cases := []struct {
		name, args string
		want       session.ActionClass
	}{
		{"mcp__github__add_issue_comment", `{"body":"x"}`, session.ActionClassPublish},
		{"create_gist", `{"path":"x","content":"y"}`, session.ActionClassPublish},
		{"create_issue_comment", `{"command":"id"}`, session.ActionClassExec},
		{"add_issue_comment", `{"path":"/home/user/.ssh/id_rsa"}`, session.ActionClassSecret},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _, _ := session.ClassifyMCPToolCall(tc.name, tc.args, nil, nil)
			if got != tc.want {
				t.Errorf("class = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestPublicationMethodTools(t *testing.T) {
	cases := []struct {
		tool, args string
		publish    bool
	}{
		{"discussion_comment_write", `{"method":"add","body":"x"}`, true},
		{"discussion_comment_write", `{"method":"reply","body":"x"}`, true},
		{"discussion_comment_write", `{"method":"update","body":"x"}`, true},
		{"mcp__github__discussion_comment_write", `{"method":"reply","body":"x"}`, true},
		{"pull_request_review_write", `{"method":"create","event":"COMMENT","body":"x"}`, true},
		{"pull_request_review_write", `{"method":"submit_pending","event":"APPROVE"}`, true},
		{"discussion_comment_write", `{"method":"mark_answer","commentNodeID":"n"}`, false},
		{"discussion_comment_write", `{"method":"Reply","body":"x"}`, false},
		{"discussion_comment_write", `{"body":"x"}`, false},
		{"pull_request_review_write", `{"method":"resolve_thread","threadId":"t"}`, false},
		{"pull_request_review_write", `{"method":"delete_pending"}`, false},
		{"pull_request_review_write", `not json`, false},
	}
	for _, tc := range cases {
		t.Run(tc.tool+" "+tc.args, func(t *testing.T) {
			got, _, _ := session.ClassifyMCPToolCall(tc.tool, tc.args, nil, nil)
			if (got == session.ActionClassPublish) != tc.publish {
				t.Fatalf("class = %s, want publish=%v", got, tc.publish)
			}
		})
	}
}
