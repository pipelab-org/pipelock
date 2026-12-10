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
