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

func TestMalformedResourceRefusalsNameTheProblem(t *testing.T) {
	marker := "sender-chosen" + "-text"
	sc := testScannerWithAction(t, "block")
	for _, tt := range []struct {
		name, params, reason string
	}{
		{"duplicate member", `{"uri":"https://api.vendor.example/","` + marker + `":1,"` + marker + `":2}`, "resources/read params: duplicate JSON object key"},
		{"invalid syntax", `{"uri":` + marker + `}`, "resources/read params: invalid JSON"},
		{"wrong URI type", `{"uri":{"` + marker + `":1}}`, "invalid resources/read params: expected an object with a string uri"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			found := scanMCPResourceURI(t.Context(), methodResourcesRead, []byte(tt.params), sc)
			if len(found) != 1 || found[0].Allowed || found[0].Reason != tt.reason {
				t.Errorf("resource request: %+v, want one refusal with %q", found, tt.reason)
			}
		})
	}
}

func TestMalformedSignedCardRefusalOmitsServerText(t *testing.T) {
	const marker = "sender-chosen-text"
	card := VerifyAgentCardSignatures([]byte(`{"signatures":[{}],"name":1} "`+marker+`"`), "https://api.vendor.example", nil)
	if card.Outcome != SigOutcomeFailed || card.Reason != "a2a: ambiguous card structure: cannot parse signed card" {
		t.Errorf("signed card: %+v, want a failure without the text", card)
	}
}
