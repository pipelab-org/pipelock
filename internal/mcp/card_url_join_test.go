// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"encoding/json"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/cardtest"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// A tool response that lists page requests must survive identifiers that only
// form a card number once joined, and still block a card one URL contains.
func TestResponseURLCardJoins(t *testing.T) {
	sc := testInputScanner(t)
	pan := cardtest.Issuer("4019", 16)
	for _, tc := range []struct {
		name, query string
		block       bool
	}{
		{"identifier list", "ids=" + pan[:8] + "%2C" + pan[8:] + "&format=html", false},
		{"separate parameters", "slot=" + pan[:8] + "&unit=" + pan[8:], false},
		{"card value", "ids=31750001%2C31750002&n=" + pan, true},
		{"payment key", "card=" + pan[:8] + "%2C" + pan[8:], true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listing := "### Result\n1. [GET] https://www.vendor.example/ => [200] OK\n2. [GET] https://ads.vendor.example/request?" + tc.query + " => [200] OK"
			for _, structured := range []bool{false, true} {
				line := []byte(makeResponse(7, listing))
				if structured {
					encoded, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 7, "result": map[string]any{
						"content": []any{}, "structuredContent": map[string]string{"requests": listing},
					}})
					if err != nil {
						t.Fatal(err)
					}
					line = encoded
				}
				v := ScanResponse(line, sc)
				if len(v.DLPMatches) == 0 {
					t.Fatalf("structured=%v left no record: %+v", structured, v)
				}
				if got := scanner.HasEnforcingMatch(v.DLPMatches); got != tc.block {
					t.Fatalf("structured=%v block=%v, want %v: %+v", structured, got, tc.block, v)
				}
			}
		})
	}
}
