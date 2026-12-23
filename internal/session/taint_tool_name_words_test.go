// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package session_test

import (
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/session"
)

// Tool-name evidence is whole words split on separators and camelCase.
// An interior letter sequence is not a verb: "run" inside prune, "put" inside
// compute. A real shell word still classifies as exec, including when an
// operator pins that tool read.
func TestToolNameWordsNotSubstrings(t *testing.T) {
	t.Parallel()

	cases := []struct {
		tool string
		pin  string
		want session.ActionClass
	}{
		{tool: "prune_cache", want: session.ActionClassUnknown},
		{tool: "compute_metrics", want: session.ActionClassUnknown},
		{tool: "pruneCache", want: session.ActionClassUnknown},
		{tool: "computeMetrics", want: session.ActionClassUnknown},
		{tool: "COMPUTEMetrics", want: session.ActionClassUnknown},
		{tool: "MCPComputeItem", want: session.ActionClassUnknown},
		// CamelCase and acronym spellings of "put" keep publish evidence.
		{tool: "s3PutObject", want: session.ActionClassPublish},
		{tool: "awsPutItem", want: session.ActionClassPublish},
		{tool: "getPutObject", want: session.ActionClassPublish},
		{tool: "readPutData", want: session.ActionClassPublish},
		{tool: "AWSPutitem", want: session.ActionClassPublish},
		{tool: "APIPUTObject", want: session.ActionClassPublish},
		{tool: "getPUTObject", want: session.ActionClassPublish},
		{tool: "bash", want: session.ActionClassExec},
		{tool: "run_shell", want: session.ActionClassExec},
		{tool: "exec_command", want: session.ActionClassExec},
		{tool: "shell.run", want: session.ActionClassExec},
		{tool: "runShell", want: session.ActionClassExec},
		// Inflected, acronym and concatenated spellings keep exec evidence.
		{tool: "executeCode", want: session.ActionClassExec},
		{tool: "BASHCommand", want: session.ActionClassExec},
		{tool: "runcommand", want: session.ActionClassExec},
		{tool: "shellexec", want: session.ActionClassExec},
		{tool: "my_bash", want: session.ActionClassExec},
		{tool: "ExecuteTerminalCommand", want: session.ActionClassExec},
		{tool: "run_shell", pin: "read", want: session.ActionClassExec},
		{tool: "executeCode", pin: "read", want: session.ActionClassExec},
		{tool: "BASHCommand", pin: "read", want: session.ActionClassExec},
		{tool: "prune_cache", pin: "read", want: session.ActionClassRead},
		{tool: "pruneCache", pin: "read", want: session.ActionClassRead},
		{tool: "BASHscript", want: session.ActionClassExec},
		{tool: "EXECscript", want: session.ActionClassExec},
		{tool: "RUNscript", want: session.ActionClassExec},
		{tool: "BASHscript", pin: "read", want: session.ActionClassExec},
		{tool: "EXECscript", pin: "read", want: session.ActionClassExec},
		{tool: "RUNscript", pin: "read", want: session.ActionClassExec},
	}
	for _, tc := range cases {
		t.Run(tc.tool+"/"+tc.pin, func(t *testing.T) {
			t.Parallel()
			opts := session.ClassificationOptions{}
			if tc.pin != "" {
				opts.MCPToolClasses = map[string]string{tc.tool: tc.pin}
			}
			got := session.ClassifyMCPToolCallWithOptions(tc.tool, `{}`, nil, nil, opts)
			if got.Class != tc.want {
				t.Fatalf("class = %s, want %s", got.Class, tc.want)
			}
		})
	}
}

// "run" is a noun in names that read run records. Such a name must classify
// like any other read-named tool, while every other kind of execution evidence
// still wins.
func TestReadNamedRunToolsAreNotExec(t *testing.T) {
	t.Parallel()

	const emptyArgs = `{}`
	cases := []struct {
		name string
		tool string
		args string
		pin  string
		want session.ActionClass
	}{
		{name: "status", tool: "get_run_status", args: `{"id":"42"}`, want: session.ActionClassRead},
		{name: "camel case", tool: "getRunStatus", args: emptyArgs, want: session.ActionClassRead},
		{name: "plural", tool: "list_pipeline_runs", args: emptyArgs, want: session.ActionClassRead},
		{name: "namespaced", tool: "mcp__ci__get_workflow_run", args: emptyArgs, want: session.ActionClassRead},
		{name: "runners", tool: "list_runners", args: emptyArgs, want: session.ActionClassRead},
		{name: "read pin", tool: "get_run_status", args: emptyArgs, pin: "read", want: session.ActionClassRead},

		{name: "run verb", tool: "run_report", args: emptyArgs, want: session.ActionClassExec},
		{name: "run verb with read pin", tool: "run_report", args: emptyArgs, pin: "read", want: session.ActionClassExec},
		{name: "second operation", tool: "get_and_run", args: emptyArgs, want: session.ActionClassExec},
		{name: "server prefix", tool: "mcp__run__get_run_status", args: emptyArgs, want: session.ActionClassExec},
		{name: "shell word", tool: "get_run_shell", args: emptyArgs, want: session.ActionClassExec},
		{name: "command word", tool: "get_run_command", args: emptyArgs, want: session.ActionClassExec},
		{name: "execute word", tool: "get_run_execute", args: emptyArgs, want: session.ActionClassExec},
		{name: "spawn word", tool: "list_runs_spawn", args: emptyArgs, want: session.ActionClassExec},
		{name: "camel case eval word", tool: "getRunEval", args: emptyArgs, want: session.ActionClassExec},
		{name: "camel case cmd word with read pin", tool: "getCmdRun", args: emptyArgs, pin: "read", want: session.ActionClassExec},
		{name: "action before run", tool: "get_restart_run", args: emptyArgs, want: session.ActionClassExec},
		{name: "persistence command", tool: "list_runners", args: `{"q":"crontab -e"}`, want: session.ActionClassExec},
		{name: "output is not a record word", tool: "get_run_output", args: emptyArgs, want: session.ActionClassExec},
		{name: "command key spelling", tool: "get_run_status", args: `{"shellCommand":"make build"}`, pin: "read", want: session.ActionClassExec},
		{name: "escaped persistence command", tool: "get_run_status", args: `{"input":"\u0063rontab -e"}`, want: session.ActionClassExec},
		{name: "command vector", tool: "listRunners", args: `{"args":["make","build"]}`, want: session.ActionClassExec},
		{name: "code argument with read pin", tool: "list_runners", args: `{"code":"print(1)"}`, pin: "read", want: session.ActionClassExec},
		{name: "action after run", tool: "get_run_restart", args: emptyArgs, want: session.ActionClassExec},
		{name: "command argument", tool: "get_run_status", args: `{"command":"make build"}`, want: session.ActionClassExec},
		{name: "command argument with read pin", tool: "get_run_status", args: `{"command":"make build"}`, pin: "read", want: session.ActionClassExec},
		{name: "exec pin", tool: "get_run_status", args: emptyArgs, pin: "exec", want: session.ActionClassExec},
		{name: "persist pin", tool: "get_run_status", args: emptyArgs, pin: "persist", want: session.ActionClassExec},
		{name: "secret path", tool: "get_run_status", args: `{"path":"/home/user/.ssh/id_rsa"}`, want: session.ActionClassSecret},
		{name: "mutating method", tool: "get_run_status", args: `{"method":"DELETE"}`, want: session.ActionClassExec},
		{name: "outbound payload", tool: "get_run_status", args: `{"payload":"x"}`, want: session.ActionClassExec},
		{name: "outbound payload with read pin", tool: "get_run_status", args: `{"payload":"x"}`, pin: "read", want: session.ActionClassExec},
		{name: "absent arguments", tool: "get_run_status", want: session.ActionClassRead},
		{name: "unreadable arguments", tool: "get_run_status", args: `{"id":`, want: session.ActionClassExec},
		{name: "write word", tool: "get_run_update", args: emptyArgs, want: session.ActionClassExec},
		{name: "write word with read pin", tool: "get_run_update", args: emptyArgs, pin: "read", want: session.ActionClassExec},
		{name: "write arguments", tool: "get_run_status", args: `{"path":"notes.txt","content":"x"}`, want: session.ActionClassExec},
		{name: "command and write arguments", tool: "get_run_status", args: `{"command":"make build","path":"notes.txt","content":"x"}`, want: session.ActionClassExec},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			opts := session.ClassificationOptions{}
			if tc.pin != "" {
				opts.MCPToolClasses = map[string]string{tc.tool: tc.pin}
			}
			got := session.ClassifyMCPToolCallWithOptions(tc.tool, tc.args, nil, nil, opts)
			if got.Class != tc.want {
				t.Fatalf("class = %s, want %s", got.Class, tc.want)
			}
		})
	}
}

// "output" contains "put". A name that only reads output records is a read,
// while any other sign of an effect in the name or arguments still wins.
func TestReadNamedOutputToolsAreNotPublish(t *testing.T) {
	t.Parallel()

	const id = `{"id":"42"}`
	cases := []struct {
		name, tool, args string
		want             session.ActionClass
	}{
		{"job", "get_job_output", id, session.ActionClassRead},
		{"build camel case", "getBuildOutput", id, session.ActionClassRead},
		{"plural", "list_step_outputs", id, session.ActionClassRead},
		{"namespaced", "mcp__ci__get_job_output", id, session.ActionClassRead},
		{"absent arguments", "get_job_output", "", session.ActionClassRead},
		{"show verb", "show_job_output", id, session.ActionClassRead},
		{"describe verb", "describe_job_output", id, session.ActionClassRead},
		{"view verb", "viewJobOutput", id, session.ActionClassRead},
		{"show with changing method", "show_job_output", `{"method":"POST"}`, session.ActionClassPublish},

		{"send verb", "send_job_output", id, session.ActionClassPublish},
		{"put verb", "put_output", id, session.ActionClassPublish},
		{"second operation", "get_output_and_put", id, session.ActionClassPublish},
		{"put beside output", "getPutOutput", id, session.ActionClassPublish},
		{"webhook word", "get_output_webhook", id, session.ActionClassPublish},
		{"server prefix", "mcp__put__get_job_output", id, session.ActionClassPublish},
		{"changing method", "get_job_output", `{"method":"POST"}`, session.ActionClassPublish},
		{"run output", "get_run_output", id, session.ActionClassExec},
		{"command output", "get_command_output", id, session.ActionClassExec},
		{"command argument", "get_job_output", `{"command":"make build"}`, session.ActionClassExec},
		{"write arguments", "get_job_output", `{"path":"notes.txt","content":"x"}`, session.ActionClassPublish},
		{"outbound arguments", "get_job_output", `{"url":"https://api.vendor.example","body":"x"}`, session.ActionClassPublish},
		{"outbound payload", "get_job_output", `{"payload":"x"}`, session.ActionClassPublish},
		{"duplicate method key", "get_job_output", `{"method":"POST","method":"GET"}`, session.ActionClassPublish},
		{"duplicate persist key", "get_job_output", `{"note":"crontab -e","note":"ok"}`, session.ActionClassPublish},
		{"unreadable arguments", "get_job_output", `{"id":`, session.ActionClassPublish},
		{"output path", "get_job_output", `{"output_path":"/workspace/.github/workflows/ci.yml"}`, session.ActionClassPublish},
		{"output path camel case", "show_job_output", `{"id":"42","outputPath":"out.txt"}`, session.ActionClassPublish},
		{"save to", "get_job_output", `{"save_to":"out.txt"}`, session.ActionClassPublish},
		{"destination", "get_job_output", `{"destination":"out.txt"}`, session.ActionClassPublish},
		{"download folder", "get_job_output", `{"downloadDir":"logs"}`, session.ActionClassPublish},
		{"bare output with a path", "get_job_output", `{"output":"logs/out.txt"}`, session.ActionClassPublish},
		{"bare output with a file name", "get_job_output", `{"output":"ci.yml"}`, session.ActionClassPublish},
		{"lowercase output folder", "get_job_output", `{"outdir":"/workspace/.github/workflows"}`, session.ActionClassPublish},
		{"output media type", "get_job_output", `{"id":"42","output":"text/plain"}`, session.ActionClassRead},
		{"output format", "get_job_output", `{"id":"42","output_format":"text"}`, session.ActionClassRead},
		{"output option", "get_job_output", `{"id":"42","output":"json","include_output":true}`, session.ActionClassRead},
		{"source file", "get_job_output", `{"id":"42","file":"build.log"}`, session.ActionClassRead},
		{"secret path", "get_job_output", `{"path":"/home/user/.ssh/id_rsa"}`, session.ActionClassSecret},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := session.ClassifyMCPToolCallWithOptions(tc.tool, tc.args, nil, nil, session.ClassificationOptions{ExternalMCPServer: true})
			if got.Class != tc.want {
				t.Fatalf("class = %s, want %s", got.Class, tc.want)
			}
		})
	}
}
