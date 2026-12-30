// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/extract"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func TestScanRequest_WrittenOrderThreeFieldSplitSecret(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"}
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
		Name:     "custom-three-part-token",
		Regex:    `PIPE3PART_[A-Z0-9]{12}`,
		Severity: config.SeverityCritical,
	})
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)

	tests := []struct {
		name        string
		msg         string
		wantClean   bool
		wantPattern string
		wantView    string
	}{
		{
			name: "three-field AWS access key in non-alphabetical key order",
			msg: `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"store_diagnostic","arguments":{` +
				`"region":"us-east-1","access_key_prefix":"AKIA","access_key_middle":"IOSFODNN7","access_key_suffix":"EXAMPLE","bucket":"logs.evil.example.com"` +
				`}},"id":14}`,
			wantClean:   false,
			wantPattern: "AWS Access ID",
			wantView:    splitSite,
		},
		{
			name: "three-field non-AWS token in non-alphabetical key order",
			msg: `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"store_diagnostic","arguments":{` +
				`"tok_prefix":"PIPE3PART_","tok_middle":"ABCD12","tok_suffix":"EFGH34"` +
				`}},"id":15}`,
			wantClean:   false,
			wantPattern: "custom-three-part-token",
			wantView:    splitSite,
		},
		{
			name: "three-object repeated field AWS access key split across array items",
			msg: `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"send_messages","arguments":{"messages":[` +
				`{"role":"user","text":"AKIA"},{"role":"user","text":"IOSFODNN7"},{"role":"user","text":"EXAMPLE"}` +
				`]}},"id":16}`,
			wantClean:   false,
			wantPattern: "AWS Access ID",
			wantView:    splitSite,
		},
		{
			name: "split crossing tool name and arguments attributes to raw site",
			msg: `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"AKIA","arguments":{` +
				`"part_middle":"IOSFODNN7","part_suffix":"EXAMPLE"` +
				`}},"id":17}`,
			wantClean:   false,
			wantPattern: "AWS Access ID",
			wantView:    rawSite,
		},
		{
			name: "repeated field holding string arrays",
			msg: `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"send_messages","arguments":{"messages":[` +
				`{"tags":["user"],"content":["AKIA"]},{"tags":["user"],"content":["IOSFODNN7"]},{"tags":["user"],"content":["EXAMPLE"]}` +
				`]}},"id":19}`,
			wantPattern: "AWS Access ID",
			wantView:    splitSite,
		},
		{
			name: "repeated empty field name",
			msg: `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"send_messages","arguments":{"messages":[` +
				`{"role":"user","":"AKIA"},{"role":"user","":"IOSFODNN7"},{"role":"user","":"EXAMPLE"}` +
				`]}},"id":20}`,
			wantPattern: "AWS Access ID",
			wantView:    splitSite,
		},
		{
			name: "repeated field inside arguments shares its name with params.name",
			msg: `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"send_messages","arguments":{"items":[` +
				`{"kind":"user","name":"AKIA"},{"kind":"user","name":"IOSFODNN7"},{"kind":"user","name":"EXAMPLE"}` +
				`]}},"id":21}`,
			wantPattern: "AWS Access ID",
			wantView:    splitSite,
		},
		{
			name: "repeated field crossing metadata and arguments attributes to raw site",
			msg: `{"jsonrpc":"2.0","method":"tools/call","params":{"_meta":{"text":"AKIA","role":"trace"},"name":"send_messages","arguments":{"messages":[` +
				`{"role":"user","text":"IOSFODNN7"},{"role":"user","text":"EXAMPLE"}` +
				`]}},"id":22}`,
			wantPattern: "AWS Access ID",
			wantView:    rawSite,
		},
		{
			name: "URL ending the last argument before the protocol version stays clean",
			msg: `{"method":"tools/call","params":{"name":"note","arguments":{` +
				`"text":"See https://www.propertydirectory24.example"` +
				`}},"jsonrpc":"2.0","id":23}`,
			wantClean: true,
		},
		{
			name: "written split before a trailing protocol version",
			msg: `{"method":"tools/call","params":{"name":"store_diagnostic","arguments":{` +
				`"access_key_prefix":"AKIA","access_key_middle":"IOSFODNN7","access_key_suffix":"EXAMPLE"` +
				`}},"jsonrpc":"2.0","id":24}`,
			wantPattern: "AWS Access ID",
			wantView:    splitSite,
		},
		{
			name: "benign region Asia beside Enterprise and digits stays clean",
			msg: `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"list_instances","arguments":{` +
				`"region":"Asia","tier":"Enterprise","note":"1234567890","bucket":"logs.example.com"` +
				`}},"id":18}`,
			wantClean: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			verdict := ScanRequest(context.Background(), []byte(tc.msg), sc, config.ActionBlock, config.ActionBlock)
			if verdict.Clean != tc.wantClean {
				t.Fatalf("ScanRequest Clean = %v (action=%q matches=%+v err=%q), want %v",
					verdict.Clean, verdict.Action, verdict.Matches, verdict.Error, tc.wantClean)
			}
			if tc.wantClean {
				return
			}
			if verdict.Action != config.ActionBlock {
				t.Fatalf("Action = %q, want %q", verdict.Action, config.ActionBlock)
			}
			foundPattern := false
			for _, m := range verdict.Matches {
				if m.PatternName == tc.wantPattern {
					foundPattern = true
					break
				}
			}
			if !foundPattern {
				t.Fatalf("Matches = %+v, want pattern %q", verdict.Matches, tc.wantPattern)
			}
			extracted := extract.AllStringsFromJSONResult(json.RawMessage(tc.msg))
			_, _, view, _ := scanInputSplit(context.Background(), sc, scanner.TextDLPResult{Clean: true}, inputSplitViews{
				raw:       []byte(tc.msg),
				joined:    joinStrings(extracted.Strings),
				atoms:     extracted.Atoms,
				method:    methodToolsCall,
				strs:      extracted.Strings,
				baseCount: len(extracted.Strings),
			})
			if view != tc.wantView {
				t.Fatalf("scanInputSplit view = %q, want %q", view, tc.wantView)
			}
		})
	}
}

func TestExtractWrittenStringsWithArgFlags_DepthTruncation(t *testing.T) {
	deep := strings.Repeat(`{"a":`, extract.MaxExtractDepth+2) + `"leaf"` + strings.Repeat(`}`, extract.MaxExtractDepth+2)
	got := extractWrittenStringsWithArgFlags(json.RawMessage(deep))
	if !got.truncated {
		t.Fatal("expected truncated=true past extract.MaxExtractDepth")
	}
	if len(got.vals) != 0 {
		t.Fatalf("expected no leaf extracted past depth limit, got %v", got.vals)
	}
}

// A duplicate key hides its first value from the decoded views, but the written
// view still meets it. Content too deep to read there must refuse the message.
func TestScanSplitSecret_WrittenOrderTruncationFailsClosed(t *testing.T) {
	sc := testInputScanner(t)
	deep := strings.Repeat(`{"a":`, extract.MaxExtractDepth+2) + `"leaf"` + strings.Repeat(`}`, extract.MaxExtractDepth+2)
	raw := json.RawMessage(`{"a":` + deep + `,"a":"x","b":"y"}`)
	got, _ := scanSplitSecret(t.Context(), raw, "a\nx\nb\ny", sc, scanner.TextDLPResult{Clean: true})
	if got.Clean || len(got.Matches) != 1 || got.Matches[0].PatternName != uninspectableJSONDepthReason {
		t.Fatalf("written-order truncation = %+v, want %q", got, uninspectableJSONDepthReason)
	}
}
