// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/mcp/jsonrpc"
)

// A refusal of a malformed server message names the problem and repeats none of it.
func TestMalformedResponseRefusalsOmitServerText(t *testing.T) {
	const marker = "server-chosen-text"
	sc := testScannerWithAction(t, "block")
	scans := map[string]func([]byte) jsonrpc.ScanVerdict{
		"response": func(b []byte) jsonrpc.ScanVerdict {
			return scanResponseOpts(b, sc, ResponseScanOptions{}, true)
		},
		"tools/list": func(b []byte) jsonrpc.ScanVerdict {
			return scanToolsListNonToolFieldsContext(t.Context(), b, sc, ResponseScanOptions{})
		},
		"stream": func(b []byte) jsonrpc.ScanVerdict {
			v, _ := scanStreamResponse(b, sc, nil)
			return v
		},
		"a2a envelope": func(b []byte) jsonrpc.ScanVerdict {
			v, _ := validateA2AResponseEnvelope(b)
			return v
		},
	}
	messages := map[string]struct{ message, reason string }{
		"key twice":     {`{"jsonrpc":"2.0","id":1,"result":{"` + marker + `":1,"` + marker + `":2}}`, "duplicate JSON object key"},
		"not JSON":      {`{"jsonrpc":"2.0","id":1,"result":` + marker + `}`, "invalid JSON"},
		"wrong type":    {`{"jsonrpc":{"` + marker + `":1},"id":1,"result":{}}`, "invalid JSON"},
		"wrong version": {`{"jsonrpc":"` + marker + `","id":1,"result":{}}`, "not a JSON-RPC 2.0 response"},
		"broken batch":  {`[{"jsonrpc":"2.0","id":1,"result":{}},` + marker + `]`, "invalid JSON"},
	}
	for scan, run := range scans {
		for name, tt := range messages {
			t.Run(scan+"/"+name, func(t *testing.T) {
				if scan == "a2a envelope" && tt.message[0] == '[' {
					t.Skip("a batch is checked member by member")
				}
				v := run([]byte(tt.message))
				if v.Clean || v.Error != tt.reason {
					t.Errorf("clean %v, reason %q, want a refusal with %q", v.Clean, v.Error, tt.reason)
				}
			})
		}
	}
}

// So does a refusal of a resource request or of a signed card.
func TestMalformedResourceAndCardRefusalsOmitTheText(t *testing.T) {
	const marker = "sender-chosen-text"
	sc := testScannerWithAction(t, "block")
	params := `{"uri":"https://api.vendor.example/","` + marker + `":1,"` + marker + `":2}`
	found := scanMCPResourceURI(t.Context(), methodResourcesRead, []byte(params), sc)
	if len(found) != 1 || found[0].Allowed || found[0].Reason != "duplicate resource URI key" {
		t.Errorf("resource request: %+v, want one refusal without the key", found)
	}
	card := VerifyAgentCardSignatures([]byte(`{"signatures":[{}],"name":1} "`+marker+`"`), "https://api.vendor.example", nil)
	if card.Outcome != SigOutcomeFailed || card.Reason != "a2a: ambiguous card structure: cannot parse signed card" {
		t.Errorf("signed card: %+v, want a failure without the text", card)
	}
}
