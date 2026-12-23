// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package actionclass

import (
	"fmt"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/extract"
)

func TestHasEffectArguments(t *testing.T) {
	t.Parallel()

	tests := map[string]bool{
		``:                              false,
		`{}`:                            false,
		`{"id":"42","status":"failed"}`: false,
		`{"id":1e400}`:                  false,
		`{"path":"logs/1.txt"}`:         false,
		`{"content":"x"}`:               false,
		`{"owner":"a","repo":"b","run_id":7,"per_page":30,"status":"failed","description":"x"}`: false,
		`{"httpMethod":"DELETE"}`:           true,
		`{"filePath":"a","newContent":"b"}`: true,
		`{"method":"GET"}`:                  false,
		`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"x","arguments":{"id":"42"}}}`: false,
		`{"id":`:                              true,
		`{"path":"a","content":"b"}`:          true,
		`{"file":{"path":"a"},"text":"b"}`:    true,
		`{"method":" delete "}`:               true,
		`{"steps":[{"CMD":"make"}]}`:          true,
		`{"\u0063ode":"print(1)"}`:            true,
		`{"method":"POST","method":"GET"}`:    true,
		`{"note":"marker","note":"harmless"}`: true,
	}
	spellings := []string{
		"shellCommand", "command_line", "commandLine", "commandline", "commands", "bash_cmd", "script_path",
		"kwargs", "sourceCode", "webhook_url", "formData", "requestBody", "upload-url",
	}
	for _, keys := range [][]string{ExecArgumentKeys, OutboundArgumentKeys, runEffectKeyWords, spellings} {
		for _, key := range keys {
			tests[fmt.Sprintf(`{"params":{"arguments":{%q:"x"}}}`, key)] = true
		}
	}
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE", "QUERY"} {
		tests[fmt.Sprintf(`{"method":%q}`, method)] = true
	}
	for _, key := range []string{
		"outdir", "downloaddir", "destdir", "destpath", "targetdir", "exportpath", "writepath", "output_files", "output_directories", "outputdirectories", "destinations", "dest",
		"output_to", "copy_to", "dump_to", "saveTo", "save_as", "saveas", "output_location", "outputUrl", "local_output_path", "localOUTPUTPath", "localoutputpath", "dest_uri", "save_url", "export_url", "copy_url", "dump_uri", "storeUrl", "exporturl", "output_target_url", "outputs_target_url", "export_target_url", "copy_target_url", "saveDownloadUrl",
	} {
		tests[fmt.Sprintf(`{%q:"x"}`, key)] = true
	}
	for value, want := range map[string]bool{
		`"result.txt"`: true, `"result"`: true, `"logs/out.txt"`: true, `"text/out.txt"`: true, `{"path":"x"}`: true, `["json","ci.yml"]`: true,
		`"JSON"`: false, `"text/plain"`: false, `"application/json"`: false, `["stdout","stderr"]`: false, `true`: false, `5`: false, `null`: false, `""`: false, `{}`: false,
		`"pretty"`: false, `"wide"`: false, `"-"`: false, `{"format":"json"}`: false, `{"file":"json"}`: true, `{"paths":["json"]}`: true, `{"directories":["logs"]}`: true, `{"format":"ci.yml"}`: true,
	} {
		tests[`{"id":"42","output":`+value+`}`] = want
	}
	for _, key := range []string{"output_format", "include_output", "from", "to", "url", "file", "target", "outcome", "exported", "store", "checkout_path", "checkoutdir", "oldest_file", "restore_path", "download_url", "target_url", "downloadurl", "datastorePath", "timeoutfile"} {
		tests[fmt.Sprintf(`{%q:"x"}`, key)] = false
	}
	nested := func(depth int) string {
		return strings.Repeat(`{"output":`, depth) + `"json"` + strings.Repeat("}", depth)
	}
	tests[nested(5)] = false
	tests[nested(extract.MaxExtractDepth+5)] = true
	isMarker := func(text string) bool { return text == "marker" }
	tests[`{"input":["\u006darker"]}`] = true
	tests[`{"\u006darker":1}`] = true
	for args, want := range tests {
		t.Run(args, func(t *testing.T) {
			t.Parallel()
			if got := HasEffectArguments(args, isMarker); got != want {
				t.Fatalf("HasEffectArguments(%s) = %t, want %t", args, got, want)
			}
		})
	}
}
