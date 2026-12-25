// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"strings"
	"testing"
)

// A refusal the agent will meet in ordinary work has to say why and what to do.
func TestHookRefusalsSayWhatToDoNext(t *testing.T) {
	const wantFile, wantDelete = "ask them to make it", "ask the user to run this command"

	for _, tc := range []struct{ name, payload, want string }{
		{"write", `{"hook_event_name":"PreToolUse","tool_name":"Write","tool_input":{"file_path":"/work/.mcp.json","content":"{}"}}`, wantFile},
		{"edit", `{"hook_event_name":"PreToolUse","tool_name":"Edit","tool_input":{"file_path":"/work/.mcp.json","old_string":"a","new_string":"b"}}`, wantFile},
		{"delete", `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"rm -rf build"}}`, wantDelete},
	} {
		t.Run("claude "+tc.name, func(t *testing.T) {
			out := runClaudeHookForEvent(t, tc.payload).HookSpecificOutput
			if out.PermissionDecision != decisionDeny || !strings.Contains(out.PermissionDecisionReason, tc.want) {
				t.Errorf("decision=%q reason=%q", out.PermissionDecision, out.PermissionDecisionReason)
			}
		})
	}

	cursor := runCursorHookPayload(t, map[string]string{
		"hook_event_name": "beforeShellExecution", "command": "rm -rf build", "cwd": "/work",
		"conversation_id": "abc", "generation_id": "def",
	})
	if cursor.Permission != decisionDeny || !strings.Contains(cursor.UserMessage, wantDelete) || !strings.Contains(cursor.AgentMessage, wantDelete) {
		t.Errorf("cursor: permission=%q user=%q agent=%q", cursor.Permission, cursor.UserMessage, cursor.AgentMessage)
	}

	// The reason belongs to the rule that blocked, not to every refusal.
	other := runClaudeHookForEvent(t, `{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"file_path":"/work/.ssh/id_ed25519"}}`).HookSpecificOutput
	if other.PermissionDecision != decisionDeny || strings.Contains(other.PermissionDecisionReason, "the user") {
		t.Errorf("unrelated refusal: decision=%q reason=%q", other.PermissionDecision, other.PermissionDecisionReason)
	}
}
