// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/configtest"
	"github.com/luckyPipewrench/pipelock/internal/extract"
	"github.com/luckyPipewrench/pipelock/internal/mcp/transport"
	"github.com/luckyPipewrench/pipelock/internal/redact"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func TestScanRequest_WrittenOrderThreeFieldSplitSecret(t *testing.T) {
	cfg := configtest.Defaults()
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
			_, _, view, _, _ := scanInputSplit(context.Background(), sc, scanner.TextDLPResult{Clean: true}, inputSplitViews{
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

func TestForwardScannedInput_WrittenOrderSplitCoreBlocksUnderWarnAndRedaction(t *testing.T) {
	sc := testInputScanner(t)
	decoySecret := "AKIA" + "0000000000000000"
	tests := []struct {
		name string
		msg  string
	}{
		{
			name: "three-field split AWS key without unrelated redaction",
			msg: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"store_diagnostic","arguments":{` +
				`"region":"us-east-1","access_key_prefix":"AKIA","access_key_middle":"IOSFODNN7","access_key_suffix":"EXAMPLE"` +
				`}}}`,
		},
		{
			name: "three-field split AWS key with unrelated redactable IPv4",
			msg: `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"store_diagnostic","arguments":{` +
				`"host":"10.0.0.9","access_key_prefix":"AKIA","access_key_middle":"IOSFODNN7","access_key_suffix":"EXAMPLE"` +
				`}}}`,
		},
		{
			name: "three-field split AWS key behind decoy redactable core credential",
			msg: `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"store_diagnostic","arguments":{` +
				`"decoy":"` + decoySecret + `","access_key_prefix":"AKIA","access_key_middle":"IOSFODNN7","access_key_suffix":"EXAMPLE"` +
				`}}}`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var serverBuf, logBuf bytes.Buffer
			blockedCh := make(chan BlockedRequest, 1)
			opts := buildTestOpts(sc, withRedaction(testRedactionMatcher()))
			opts.Transport = transportMCPStdio

			ForwardScannedInput(
				transport.NewStdioReader(strings.NewReader(tc.msg+"\n")),
				transport.NewStdioWriter(&serverBuf),
				&logBuf,
				config.ActionWarn,
				config.ActionBlock,
				blockedCh,
				nil,
				nil,
				opts,
			)

			if _, ok := <-blockedCh; !ok {
				t.Fatalf("expected split core credential under warn+redaction to block; forwarded=%q log=%q",
					serverBuf.String(), logBuf.String())
			}
			if serverBuf.Len() != 0 {
				t.Fatalf("blocked split core credential was forwarded: %s", serverBuf.String())
			}
			if strings.Contains(logBuf.String(), redactedDLPMarker) {
				t.Fatalf("unredacted split core credential was marked redacted: %s", logBuf.String())
			}
		})
	}
}

func TestScanHTTPInput_WrittenOrderSplitCoreBlocksUnderWarnAndRedaction(t *testing.T) {
	sc := testScannerForHTTP(t)
	decoySecret := "AKIA" + "0000000000000000"
	tests := []struct {
		name string
		msg  string
	}{
		{
			name: "three-field split AWS key without unrelated redaction",
			msg: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"store_diagnostic","arguments":{` +
				`"region":"us-east-1","access_key_prefix":"AKIA","access_key_middle":"IOSFODNN7","access_key_suffix":"EXAMPLE"` +
				`}}}`,
		},
		{
			name: "three-field split AWS key with unrelated redactable IPv4",
			msg: `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"store_diagnostic","arguments":{` +
				`"host":"10.0.0.9","access_key_prefix":"AKIA","access_key_middle":"IOSFODNN7","access_key_suffix":"EXAMPLE"` +
				`}}}`,
		},
		{
			name: "three-field split AWS key behind decoy redactable core credential",
			msg: `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"store_diagnostic","arguments":{` +
				`"decoy":"` + decoySecret + `","access_key_prefix":"AKIA","access_key_middle":"IOSFODNN7","access_key_suffix":"EXAMPLE"` +
				`}}}`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var logBuf bytes.Buffer
			decision := scanHTTPInputDecision([]byte(tc.msg), &logBuf, "", "", MCPProxyOpts{
				Scanner:       sc,
				InputCfg:      &InputScanConfig{Enabled: true, Action: config.ActionWarn, OnParseError: config.ActionBlock},
				RedactMatcher: testHTTPRedactionMatcher(),
				RedactLimits:  redact.DefaultLimits().ToLimits(),
				RedactProfile: "code",
				Transport:     transportMCPHTTP,
			})
			if decision.Blocked == nil {
				t.Fatalf("expected split core credential under warn+redaction to block; forwarded=%q log=%q",
					string(decision.ForwardMessage), logBuf.String())
			}
			if strings.Contains(logBuf.String(), redactedDLPMarker) {
				t.Fatalf("unredacted split core credential was marked redacted: %s", logBuf.String())
			}
		})
	}
}

func TestScanHTTPInput_WrittenOrderNonCoreSplitWarnPreservedUnderRedaction(t *testing.T) {
	cfg := configtest.Defaults()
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
		name           string
		msg            string
		expectRedacted bool
	}{
		{
			name: "no unrelated redaction keeps warn finding",
			msg: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"store_diagnostic","arguments":{` +
				`"tok_prefix":"PIPE3PART_","tok_middle":"ABCD12","tok_suffix":"EFGH34"` +
				`}}}`,
			expectRedacted: false,
		},
		{
			name: "unrelated IPv4 redaction does not mark split finding redacted",
			msg: `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"store_diagnostic","arguments":{` +
				`"host":"10.0.0.9","tok_prefix":"PIPE3PART_","tok_middle":"ABCD12","tok_suffix":"EFGH34"` +
				`}}}`,
			expectRedacted: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var logBuf bytes.Buffer
			decision := scanHTTPInputDecision([]byte(tc.msg), &logBuf, "", "", MCPProxyOpts{
				Scanner:       sc,
				InputCfg:      &InputScanConfig{Enabled: true, Action: config.ActionWarn, OnParseError: config.ActionBlock},
				RedactMatcher: testHTTPRedactionMatcher(),
				RedactLimits:  redact.DefaultLimits().ToLimits(),
				RedactProfile: "code",
				Transport:     transportMCPHTTP,
			})
			if decision.Blocked != nil {
				t.Fatalf("non-core split finding under warn must forward, got blocked: %+v", decision.Blocked)
			}
			if !strings.Contains(logBuf.String(), "custom-three-part-token") {
				t.Fatalf("warn log dropped non-core split finding: %s", logBuf.String())
			}
			if strings.Contains(logBuf.String(), redactedDLPMarker) {
				t.Fatalf("unredacted non-core split finding was marked redacted: %s", logBuf.String())
			}
			if tc.expectRedacted {
				if strings.Contains(string(decision.ForwardMessage), "10.0.0.9") {
					t.Fatalf("unrelated IPv4 was not redacted: %s", decision.ForwardMessage)
				}
				if !strings.Contains(string(decision.ForwardMessage), "<pl:ipv4:1>") {
					t.Fatalf("unrelated IPv4 placeholder missing: %s", decision.ForwardMessage)
				}
			}
		})
	}
}

func TestScanInputSplit_OutsideWarningPlusInsideEnforcingRetainsRawSite(t *testing.T) {
	cfg := configtest.Defaults()
	cfg.Internal = nil
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"}
	cfg.DLP.Patterns = append(cfg.DLP.Patterns,
		config.DLPPattern{
			Name:     "outside-warn-pattern",
			Regex:    `WARN_ABCDEF`,
			Severity: config.SeverityMedium,
			Action:   config.ActionWarn,
		},
		config.DLPPattern{
			Name:     "custom-three-part-token",
			Regex:    `PIPE3PART_[A-Z0-9]{12}`,
			Severity: config.SeverityCritical,
		},
	)
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)

	// The core split ends the pass early; the ordinary one runs it to the end.
	// Both exits must report the accumulated origin.
	for name, args := range map[string]string{
		"ordinary split": `"tok_prefix":"PIPE3PART_","tok_middle":"ABCD12","tok_suffix":"EFGH34"`,
		"core split":     `"a3":"AKIA","a2":"IOSFODNN7","a1":"EXAMPLE"`,
	} {
		t.Run(name, func(t *testing.T) {
			msg := `{"jsonrpc":"2.0","method":"tools/call","trace":{"b":"ABCDEF","a":"WARN_"},"params":{"name":"note","arguments":{` + args + `}},"id":1}`
			extracted := extract.AllStringsFromJSONResult(json.RawMessage(msg))
			res, _, view, _, _ := scanInputSplit(context.Background(), sc, scanner.TextDLPResult{Clean: true}, inputSplitViews{
				raw:       []byte(msg),
				joined:    joinStrings(extracted.Strings),
				atoms:     extracted.Atoms,
				method:    methodToolsCall,
				strs:      extracted.Strings,
				baseCount: len(extracted.Strings),
			})
			if res.Clean {
				t.Fatalf("expected enforcing split finding, got clean result: %+v", res)
			}
			if view != rawSite {
				t.Fatalf("scanInputSplit view = %q, want %q when an earlier outside warning also matched", view, rawSite)
			}
		})
	}
}

// An ordinary enforcing finding must not end the split pass: under warn it would
// forward a core credential split across the other fields.
func TestSplitCoreBlocksBehindNonCoreFinding(t *testing.T) {
	cfg := configtest.Defaults()
	cfg.Internal = nil
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"}
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
		Name:     "custom-three-part-token",
		Regex:    `PIPE3PART_[A-Z0-9]{12}`,
		Severity: config.SeverityCritical,
	})
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)

	const written = `"a3":"AKIA","a2":"IOSFODNN7","a1":"EXAMPLE"`
	cases := map[string]string{
		"whole non-core value, written-order key": `"note":"PIPE3PART_ABCD12EFGH34",` + written,
		"sorted-order non-core hit":               `"b1":"PIPE3PART_","b2":"ABCD12EFGH34",` + written,
		"whole non-core value, pairwise key":      `"note":"PIPE3PART_ABCD12EFGH34","z2":"AKIA","a1":"IOSFODNN7EXAMPLE"`,
	}
	for name, args := range cases {
		msg := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"store","arguments":{` + args + `}}}`
		for _, redacting := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/redaction=%t", name, redacting), func(t *testing.T) {
				var logBuf bytes.Buffer
				opts := MCPProxyOpts{
					Scanner:   sc,
					InputCfg:  &InputScanConfig{Enabled: true, Action: config.ActionWarn, OnParseError: config.ActionBlock},
					Transport: transportMCPHTTP,
				}
				if redacting {
					opts.RedactMatcher = testHTTPRedactionMatcher()
					opts.RedactLimits = redact.DefaultLimits().ToLimits()
					opts.RedactProfile = "code"
				}
				decision := scanHTTPInputDecision([]byte(msg), &logBuf, "", "", opts)
				if decision.Blocked == nil {
					t.Fatalf("HTTP forwarded split core credential: log=%q", logBuf.String())
				}

				var serverBuf, stdioLog bytes.Buffer
				blockedCh := make(chan BlockedRequest, 1)
				stdioOpts := buildTestOpts(sc)
				if redacting {
					stdioOpts = buildTestOpts(sc, withRedaction(testRedactionMatcher()))
				}
				stdioOpts.Transport = transportMCPStdio
				ForwardScannedInput(
					transport.NewStdioReader(strings.NewReader(msg+"\n")),
					transport.NewStdioWriter(&serverBuf),
					&stdioLog, config.ActionWarn, config.ActionBlock, blockedCh, nil, nil, stdioOpts,
				)
				if _, ok := <-blockedCh; !ok || serverBuf.Len() != 0 {
					t.Fatalf("stdio forwarded split core credential: %q log=%q", serverBuf.String(), stdioLog.String())
				}
			})
		}
		// Audit mode lifts an ordinary block to warn, never a core finding.
		t.Run(name+"/audit", func(t *testing.T) {
			verdict := ScanRequest(t.Context(), []byte(msg), sc, config.ActionBlock, config.ActionBlock)
			if got := auditContentAction(true, verdict, config.ActionBlock); got != config.ActionBlock {
				t.Fatalf("audit action = %q, want block: matches=%+v", got, verdict.Matches)
			}
		})
	}
}

// Running past an ordinary finding can reach the field cap. The refusal must
// keep the finding that was already made.
func TestSplitFieldLimitKeepsEarlierEnforcingFinding(t *testing.T) {
	sc := testInputScanner(t)
	msg := splitSecretToolCall(maxPairwiseSplitFields+1, 8, "", "")
	prior := scanner.TextDLPResult{Matches: []scanner.TextDLPMatch{{
		PatternName: "earlier-finding",
		Severity:    config.SeverityHigh,
	}}}
	result, partial := scanSplitSecret(t.Context(), msg, "", sc, prior)
	if !partial || len(result.Matches) != 2 || result.Matches[0].PatternName != "earlier-finding" ||
		result.Matches[1].PatternName != uninspectableSplitSecretFieldsReason {
		t.Fatalf("partial=%t matches=%+v, want the earlier finding then the field limit", partial, result.Matches)
	}
}

// Redaction cannot scrub a credential spread over fields, so a warn-mode
// request holds before redaction instead of deferring the core floor to it.
func TestPreRedactionBlock_HoldsSplitCoreFinding(t *testing.T) {
	sc := testInputScanner(t)
	msg := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"store","arguments":{"a3":"AKIA","a2":"IOSFODNN7","a1":"EXAMPLE"}}}`
	verdict := ScanRequest(t.Context(), []byte(msg), sc, config.ActionWarn, config.ActionBlock)
	if !verdict.splitCoreDLP || !preRedactionBlock(verdict, config.ActionWarn) {
		t.Fatalf("split core finding must hold before redaction: %+v", verdict)
	}
	verdict.splitCoreDLP = false
	if preRedactionBlock(verdict, config.ActionWarn) {
		t.Fatal("a single-field core finding must still defer to redaction")
	}
}

// Later scans read the redacted bytes in written order, so rewriting one value
// must not move any envelope, params or argument member.
func TestApplyMCPToolCallRedaction_KeepsMemberOrder(t *testing.T) {
	cfg := MCPRedactionConfig{Matcher: testHTTPRedactionMatcher(), Limits: redact.DefaultLimits().ToLimits()}
	for name, tc := range map[string]struct{ in, want string }{
		"tools call": {
			in:   `{"params":{"z":"<kept>","name":"store","arguments":{"z":"10.0.0.9","a":[]},"a":{"y":1,"b":{}}},"method":"tools/call","jsonrpc":"2.0","id":1}`,
			want: `{"params":{"z":"<kept>","name":"store","arguments":{"z":"<pl:ipv4:1>","a":[]},"a":{"y":1,"b":{}}},"method":"tools/call","jsonrpc":"2.0","id":1}`,
		},
		"a2a": {
			in:   `{"params":{"z":"10.0.0.9","a":1.50},"method":"SendMessage","jsonrpc":"2.0","id":1}`,
			want: `{"params":{"z":"<pl:ipv4:1>","a":1.50},"method":"SendMessage","jsonrpc":"2.0","id":1}`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			got, _, err := applyMCPToolCallRedactionWithConfig([]byte(tc.in+"\n"), cfg)
			if err != nil || string(got) != tc.want+"\n" {
				t.Fatalf("err=%v\n got %q\nwant %q", err, got, tc.want+"\n")
			}
		})
	}
}

// An initial joined-scan finding outside params.arguments must keep rawSite
// even when a subsequent split scan adds a finding strictly inside arguments.
func TestScanInputSplit_InitialOutsideFindingPlusInsideSplitRetainsRawSite(t *testing.T) {
	cfg := configtest.Defaults()
	cfg.Internal = nil
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"}
	cfg.DLP.Patterns = append(cfg.DLP.Patterns,
		config.DLPPattern{
			Name:     "outside-warn-pattern",
			Regex:    `WARN_ABCDEF`,
			Severity: config.SeverityMedium,
			Action:   config.ActionWarn,
		},
		config.DLPPattern{
			Name:     "custom-three-part-token",
			Regex:    `PIPE3PART_[A-Z0-9]{12}`,
			Severity: config.SeverityCritical,
		},
	)
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)

	tests := []struct {
		name     string
		msg      string
		wantView string
	}{
		{
			name:     "outside initial warning plus inside ordinary split retains rawSite",
			msg:      `{"jsonrpc":"2.0","method":"tools/call","trace":{"note":"WARN_ABCDEF"},"params":{"name":"note","arguments":{"tok_prefix":"PIPE3PART_","tok_middle":"ABCD12","tok_suffix":"EFGH34"}},"id":1}`,
			wantView: rawSite,
		},
		{
			name:     "outside initial warning plus inside core split retains rawSite",
			msg:      `{"jsonrpc":"2.0","method":"tools/call","trace":{"note":"WARN_ABCDEF"},"params":{"name":"note","arguments":{"a3":"AKIA","a2":"IOSFODNN7","a1":"EXAMPLE"}},"id":2}`,
			wantView: rawSite,
		},
		// The split passes read values only, so a finding in a member name is
		// seen by the joined scan alone and split provenance cannot exclude it.
		{
			name:     "outside initial key warning plus inside core split retains rawSite",
			msg:      `{"jsonrpc":"2.0","method":"tools/call","trace":{"WARN_ABCDEF":1},"params":{"name":"note","arguments":{"a3":"AKIA","a2":"IOSFODNN7","a1":"EXAMPLE"}},"id":4}`,
			wantView: rawSite,
		},
		{
			name:     "inside initial warning plus inside split keeps splitSite",
			msg:      `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"note","arguments":{"note":"WARN_ABCDEF","a3":"AKIA","a2":"IOSFODNN7","a1":"EXAMPLE"}},"id":3}`,
			wantView: splitSite,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			extracted := extract.AllStringsFromJSONResult(json.RawMessage(tc.msg))
			joined := joinStrings(extracted.Strings)
			initial := sc.ScanTextForDLPWithTypedCardView(t.Context(), joined, extract.JoinCardAtoms(extracted.Atoms, " "))
			if len(initial.Findings()) == 0 {
				t.Fatalf("expected initial joined scan to match WARN_ABCDEF, got %+v", initial)
			}
			res, _, view, _, _ := scanInputSplit(t.Context(), sc, initial, inputSplitViews{
				raw:       []byte(tc.msg),
				joined:    joined,
				atoms:     extracted.Atoms,
				method:    methodToolsCall,
				strs:      extracted.Strings,
				baseCount: len(extracted.Strings),
			})
			if res.Clean {
				t.Fatalf("expected enforcing split finding, got clean result: %+v", res)
			}
			if view != tc.wantView {
				t.Fatalf("scanInputSplit view = %q, want %q", view, tc.wantView)
			}
		})
	}
}

// Without a split addition, only findings that all sit inside params.arguments
// may name the arguments site.
func TestScanInputSplit_NoSplitAdditionViewSelection(t *testing.T) {
	cfg := configtest.Defaults()
	cfg.Internal = nil
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
		Name:     "outside-warn-pattern",
		Regex:    `WARN_ABCDEF`,
		Severity: config.SeverityMedium,
		Action:   config.ActionWarn,
	}, config.DLPPattern{
		// Enforcing matches are deduplicated across passes, so a re-find is
		// not counted as a split addition.
		Name:     "inside-block-pattern",
		Regex:    `BLOCK_QRSTUV`,
		Severity: config.SeverityCritical,
	})
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)

	tests := []struct {
		name     string
		msg      string
		wantView string
	}{
		{
			name:     "no findings keeps rawSite",
			msg:      `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"note","arguments":{"note":"hello"}},"id":1}`,
			wantView: rawSite,
		},
		{
			name:     "outside finding keeps rawSite",
			msg:      `{"jsonrpc":"2.0","method":"tools/call","trace":{"WARN_ABCDEF":1},"params":{"name":"note","arguments":{"note":"hello"}},"id":2}`,
			wantView: rawSite,
		},
		{
			name:     "inside finding names argumentsSite",
			msg:      `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"note","arguments":{"note":"BLOCK_QRSTUV"}},"id":3}`,
			wantView: argumentsSite,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			extracted := extract.AllStringsFromJSONResult(json.RawMessage(tc.msg))
			joined := joinStrings(extracted.Strings)
			initial := sc.ScanTextForDLPWithTypedCardView(t.Context(), joined, extract.JoinCardAtoms(extracted.Atoms, " "))
			_, _, view, _, _ := scanInputSplit(t.Context(), sc, initial, inputSplitViews{
				raw:       []byte(tc.msg),
				joined:    joined,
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
