// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"strings"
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
	messages := map[string]string{
		"key twice":     `{"jsonrpc":"2.0","id":1,"result":{"` + marker + `":1,"` + marker + `":2}}`,
		"not JSON":      `{"jsonrpc":"2.0","id":1,"result":` + marker + `}`,
		"wrong type":    `{"jsonrpc":{"` + marker + `":1},"id":1,"result":{}}`,
		"wrong version": `{"jsonrpc":"` + marker + `","id":1,"result":{}}`,
		"broken batch":  `[{"jsonrpc":"2.0","id":1,"result":{}},` + marker + `]`,
	}
	for scan, run := range scans {
		for name, message := range messages {
			t.Run(scan+"/"+name, func(t *testing.T) {
				if scan == "a2a envelope" && message[0] == '[' {
					t.Skip("a batch is checked member by member")
				}
				v := run([]byte(message))
				if v.Clean || v.Error == "" {
					t.Fatalf("not refused: %+v", v)
				}
				if strings.Contains(v.Error, marker) {
					t.Errorf("the refusal repeats the message: %q", v.Error)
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
	if len(found) != 1 || found[0].Allowed || strings.Contains(found[0].Reason, marker) {
		t.Errorf("resource request: %+v, want one refusal without the key", found)
	}
	card := VerifyAgentCardSignatures([]byte(`{"signatures":[{}],"name":1} "`+marker+`"`), "https://api.vendor.example", nil)
	if card.Outcome != SigOutcomeFailed || strings.Contains(card.Reason, marker) {
		t.Errorf("signed card: %+v, want a failure without the text", card)
	}
}
