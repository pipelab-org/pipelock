// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package actionclass

import (
	"strings"
	"testing"
	"time"
)

func TestPublishNeedleWholePutWord(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		put  bool
		word bool
	}{
		{name: "compute_metrics", put: false},
		{name: "computeMetrics", put: false},
		{name: "COMPUTEMetrics", put: false},
		{name: "MCPComputeItem", put: false},
		{name: "dispute", put: false},
		{name: "DISPUTEData", put: false},
		{name: "put_file", put: true},
		{name: "putobject", put: true},
		{name: "s3PutObject", put: true},
		{name: "getPutObject", put: true},
		{name: "AWSPutitem", put: true},
		{name: "APIPUTObject", put: true},
		{name: "MCPPutfile", put: true},
		{name: "getPUTObject", put: true},
		{name: "get_input", put: true},
		{name: "getinputschema", put: true},
		{name: "readoutput", put: true},
		{name: "getPuT", put: true},
		{name: "prune_cache", put: false, word: false},
		{name: "pruneCache", put: false, word: false},
		{name: "BASHscript", word: true},
		{name: "server.EXECscript", word: true},
		{name: "RUNscript_tool", word: true},
		{name: "run_shell", word: true},
		{name: "runShell", word: true},
		{name: "shell.run", word: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := PublishNeedleMatches(tc.name, "put"); got != tc.put {
				t.Fatalf("PublishNeedleMatches put = %v, want %v", got, tc.put)
			}
			if got := NameHasWord(tc.name, "bash", "shell", "exec", "command", "terminal", "run"); got != tc.word {
				t.Fatalf("NameHasWord shell = %v, want %v", got, tc.word)
			}
		})
	}
	if !PublishNeedleMatches("postcomment", "post") {
		t.Fatal("concatenated post lost substring evidence")
	}
	if HasPublishNameEvidence("compute_metrics") {
		t.Fatal("compute_metrics has publish evidence from an interior put")
	}
}

func TestPublishNeedleLongToolName(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		token string
		tail  string
		want  bool
	}{
		{name: "interior occurrences", token: "compute_"},
		{name: "trailing publish word", token: "compute_", tail: "put_file", want: true},
		{name: "single long word", token: "compute"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name := strings.Repeat(tc.token, 1<<17) + tc.tail
			start := time.Now()
			got := PublishNeedleMatches(name, "put")
			if elapsed := time.Since(start); elapsed > time.Second {
				t.Errorf("publish classification took %v, want at most 1s", elapsed)
			}
			if got != tc.want {
				t.Errorf("PublishNeedleMatches = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestHasPublishNameEvidenceAndFallbackAtLeastWrite(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name                 string
		wantPublishEvidence  bool
		wantFallbackAtLeastW bool
	}{
		{"add_comment", true, true},
		{"github:add_comment", true, true},
		{"mcp__github__create_issue", true, true},
		{"create_release", true, true},
		{"update_release", true, true},
		{"pull_request_review_write", true, true},
		{"discussion_comment_write", true, true},
		{"post_message", true, false},
		{"upload_artifact", true, false},
		{"write_file", false, true},
		{"custom_tool", false, false},
		{"read_notes", false, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := HasPublishNameEvidence(tc.name); got != tc.wantPublishEvidence {
				t.Errorf("HasPublishNameEvidence(%q) = %v, want %v", tc.name, got, tc.wantPublishEvidence)
			}
			if got := FallbackAtLeastWrite(tc.name); got != tc.wantFallbackAtLeastW {
				t.Errorf("FallbackAtLeastWrite(%q) = %v, want %v", tc.name, got, tc.wantFallbackAtLeastW)
			}
		})
	}
}

func TestReadsOutputRecords(t *testing.T) {
	t.Parallel()

	for name, want := range map[string]bool{
		"get_job_output":          true,
		"getBuildOutput":          true,
		"list_step_outputs":       true,
		"mcp__ci__get_job_output": true,
		"ci.read_test_output":     true,

		"":                       false,
		"get_job_status":         false,
		"output":                 false,
		"set_output":             false,
		"send_job_output":        false,
		"get_output_and_put":     false,
		"get_put_output":         false,
		"get_output_webhook":     false,
		"get_job_putoutput":      false,
		"getJobPUTOutput":        false,
		"get_command_output":     false,
		"tools.put.get.output":   false,
		"get_job_output__delete": false,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := ReadsOutputRecords(name); got != want {
				t.Fatalf("ReadsOutputRecords(%q) = %t, want %t", name, got, want)
			}
		})
	}
}

func TestReadsRunRecords(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		want bool
	}{
		{"get_run_status", true},
		{"getRunStatus", true},
		{"list-pipeline-runs", true},
		{"mcp__ci__get_workflow_run", true},
		{"ci.search_runs", true},
		{"list_runners", true},
		{"get_runtime_info", true},
		{"describe_runbook", true},
		// No run word, so there is nothing to explain.
		{"", false},
		{"get_status", false},
		// The operation does not lead with a read verb.
		{"run", false},
		{"run_report", false},
		{"runGetStatus", false},
		{"workflow_run", false},
		{"run_and_get_status", false},
		// A joining word can introduce a second operation.
		{"get_and_run", false},
		{"get_script_then_run", false},
		{"read_or_run", false},
		{"find_to_run", false},
		{"get_run_and_rerun", false},
		// Joined spellings are not one of the known nouns.
		{"get_runcommand", false},
		{"get_rerun", false},
		{"get_run_and_runscript", false},
		{"list_runs_runscript", false},
		// A run word in the server prefix is not explained by the operation.
		{"mcp__run__get_run_status", false},
		{"runner.get_run_status", false},
		// The operation is unclear when a namespace separator remains.
		{"search__run", false},
		{"search.tools.run", false},
		{"view:app:run", false},
		// An acronym split must not hide a joined spelling.
		{"get_run_RUNscript", false},
		{"getRunRUNscript", false},
		{"getRUNscriptRun", false},
		// An interior coincidence is not a run word.
		{"list_check_runs", true},
		{"get_latest_build_run", true},
		{"list_runs_for_workflow", true},
		{"listWorkflowRunArtifacts", true},
		// An unknown word on either side of "run" could be an action.
		{"get_restart_run", false},
		{"list_trigger_run", false},
		{"read_script_run", false},
		{"get_code_run", false},
		{"get_prune_run_history", false},
		{"get_run_restart", false},
		{"get_run_script", false},
		{"get_run_prune_history", false},
		// Exec and persist words count in camelCase too.
		{"getRunEval", false},
		{"getCmdRun", false},
		{"listSpawnRuns", false},
		{"getCrontabRuns", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := ReadsRunRecords(tc.name); got != tc.want {
				t.Fatalf("ReadsRunRecords(%q) = %t, want %t", tc.name, got, tc.want)
			}
		})
	}
}
