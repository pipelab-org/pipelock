// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/envelope"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// agentTurnHistory builds a chat-completion history of tool results and tool
// schemas, the shape an agent resends with every model call.
func agentTurnHistory(content string, size int) (messages, tools []map[string]any) {
	text := strings.Repeat(content, size/len(content)+1)[:size]
	messages = []map[string]any{{"role": "user", "content": "Prepare the current report."}}
	for index := 0; len(text) > 0; index++ {
		n := min(len(text), 4096)
		// Number each result so no two history fields are identical.
		messages = append(messages, map[string]any{"role": "tool", "content": fmt.Sprintf("Result %d.\n%s", index, text[:n])})
		text = text[n:]
	}
	for index := range 22 {
		tools = append(tools, map[string]any{
			"type": "function",
			"function": map[string]any{
				"name":        fmt.Sprintf("report_entry_%d", index),
				"description": fmt.Sprintf("Returns report entry %d with a structured summary and an output path.\n\n%s", index, content),
				"parameters": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"path":   map[string]any{"type": "string", "description": "Path of the report file."},
						"format": map[string]any{"type": "string", "enum": []string{"json", "text"}},
					},
				},
			},
		})
	}
	return messages, tools
}

// BenchmarkScanRequestBodyAgentTurn measures one model call of a running
// agent: the history is the one the previous call carried, plus one new tool
// result. BenchmarkScanRequestBodyAgentHistory rescans an identical body; this
// keeps one field new on every call, as a conversation does.
func BenchmarkScanRequestBodyAgentTurn(b *testing.B) {
	const markdown = "## Report files\n\n| File | State | Version |\n|---|---|---|\n| output.json | reviewed | 3 |\n\n" +
		"The report contains a row for each ordinary operation. " +
		"[Report details](https://api.vendor.example/reports?state=ready%20items&page=3)\n\n" +
		"```json\n{\"path\":\"C:\\\\work\\\\reports\\\\output.json\",\"state\":\"ready\",\"sequence\":37}\n```\n"
	const source = "func renderReport(rows []Row) string {\n" +
		"\tvar out strings.Builder\n\tfor index, row := range rows {\n" +
		"\t\tfmt.Fprintf(&out, \"row=%d path=%q state=%s\\n\", index, row.Path, row.State)\n" +
		"\t}\n\treturn out.String()\n}\n"
	for _, tc := range []struct {
		name, content string
		bytes         int
	}{
		{name: "markdown_64KiB", content: markdown, bytes: 64 << 10},
		{name: "source_64KiB", content: source, bytes: 64 << 10},
		{name: "tools_256KiB", content: markdown + source, bytes: 256 << 10},
		{name: "tools_512KiB", content: markdown + source, bytes: 512 << 10},
	} {
		b.Run(tc.name, func(b *testing.B) {
			cfg := testScannerConfig()
			cfg.DLP.ScanEnv = false
			sc := scanner.MustNew(cfg)
			b.Cleanup(sc.Close)
			history, tools := agentTurnHistory(tc.content, tc.bytes)
			turn := 0
			encode := func(latest string) []byte {
				messages := append(history[:len(history):len(history)], map[string]any{"role": "tool", "content": latest})
				body, err := json.Marshal(map[string]any{"messages": messages, "tools": tools, "max_tokens": 2048})
				if err != nil {
					b.Fatal(err)
				}
				return body
			}
			next := func() []byte {
				turn++
				return encode(fmt.Sprintf("Turn %d finished.\n%s", turn, strings.Repeat(tc.content, 2048/len(tc.content)+1)[:2048]))
			}
			scan := func(body []byte) BodyScanResult {
				_, result := scanRequestBody(requestFieldContext(b.Context(), "report-agent", "192.0.2.10", envelope.ActorAuthBound, "", nil), BodyScanRequest{
					Body: bytes.NewReader(body), ContentType: "application/json",
					MaxBytes: len(body) + 1, Scanner: sc, Action: config.ActionBlock,
				})
				return result
			}
			first := next()
			if result := scan(first); !result.Clean {
				b.Fatalf("ordinary agent history refused: reason=%s scan_error=%s patterns=%v", result.Reason, result.ScanError, dlpMatchNames(result.DLPMatches))
			}
			// A credential in the newest field must be found on a call whose
			// history was already scanned.
			if result := scan(encode(fakeGitHubToken())); result.Clean || len(result.DLPMatches) == 0 || result.ScanError != "" || scanner.HasInspectionLimit(result.DLPMatches) {
				b.Fatal("late credential must be detected by a completed scan")
			}
			b.SetBytes(int64(len(first)))
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				b.StopTimer()
				body := next()
				b.StartTimer()
				if result := scan(body); !result.Clean {
					b.Fatal("ordinary agent history changed verdict")
				}
			}
		})
	}
}

// BenchmarkUnboundJSONTurn measures the ordinary unbound proxy path. Each
// group of four turns adds one more result to the same conversation.
func BenchmarkUnboundJSONTurn(b *testing.B) {
	const text = "Review the report and group related files.\nfunc sum(a, b int) int { return a + b }\n"
	for _, kib := range []int{8, 64, 256, 1024} {
		b.Run(fmt.Sprintf("%dKiB", kib), func(b *testing.B) {
			cfg, err := config.Load("../../configs/balanced.yaml")
			if err != nil {
				b.Fatal(err)
			}
			sc := scanner.MustNew(cfg)
			b.Cleanup(sc.Close)
			history, tools := agentTurnHistory(text, 1)
			tools = tools[:min(len(tools), kib/2)]
			encode := func() []byte {
				body, err := json.Marshal(map[string]any{"messages": history, "tools": tools})
				if err != nil {
					b.Fatal(err)
				}
				return body
			}
			add := func(n int) {
				history = append(history, map[string]any{"role": "tool", "content": fmt.Sprintf("Entry %d. ", len(history)) + strings.Repeat(text, n/len(text))})
			}
			for remaining := kib*1024 - len(encode()); remaining > 128; remaining -= 4096 {
				add(min(remaining, 4096))
			}
			var bodies [4][]byte
			for i := range bodies {
				add((i + 1) * 1000)
				bodies[i] = encode()
			}
			var totalBytes int64
			b.ReportAllocs()
			i := 0
			for b.Loop() {
				body := bodies[i%len(bodies)]
				totalBytes += int64(len(body))
				req := BodyScanRequest{Body: bytes.NewReader(body), ContentType: "application/json", MaxBytes: len(body) + 1, Scanner: sc, Action: config.ActionWarn}
				applyContentEntropyConfig(&req, cfg)
				got, result := scanRequestBody(b.Context(), req)
				if !result.Clean || !bytes.Equal(got, body) {
					b.Fatalf("turn %d: %s %s", i, result.Reason, result.ScanError)
				}
				i++
			}
			b.SetBytes(totalBytes / int64(b.N))
		})
	}
}
