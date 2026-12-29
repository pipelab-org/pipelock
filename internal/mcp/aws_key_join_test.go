// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestAWSKeySSEJoinedViews(t *testing.T) {
	sc, cfg := defaultStreamScanner(t)
	t.Cleanup(sc.Close)
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	left, right := "HELLO7"+key[:9], key[9:]+"9WORLD"
	for name, body := range map[string]string{
		"raw":      "data: " + left + "\n\ndata: " + right + "\n\n",
		"fields":   sseStream(t, chatCompletionChunk, left, right),
		"metadata": "event: " + left + "\ndata: " + right + "\n\n",
		"id":       "id: " + left + "\ndata: " + right + "\n\n",
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			err := ScanGenericSSEStreamWithOptions(t.Context(), strings.NewReader(body), &out, nil, sc, &cfg.ResponseScanning.SSEStreaming, GenericSSEScanOptions{})
			if !errors.Is(err, ErrSSEStreamFinding) {
				t.Fatalf("split key not blocked: err=%v bytes=%d", err, out.Len())
			}
		})
	}
}

func TestAWSKeyA2AJoinedViews(t *testing.T) {
	sc, cfg := defaultStreamScanner(t)
	t.Cleanup(sc.Close)
	cfg.A2AScanning.Enabled = true
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	var out bytes.Buffer
	body := a2aStream(t, artifactUpdate, "HELLO7"+key[:9], key[9:]+"9WORLD")
	err := ScanA2AStream(t.Context(), strings.NewReader(body), &out, nil, sc, &cfg.A2AScanning)
	if !errors.Is(err, ErrA2AStreamFinding) {
		t.Fatalf("split key not blocked: err=%v bytes=%d", err, out.Len())
	}
}

func TestAWSKeySSEJoinCacheIsolation(t *testing.T) {
	sc, _ := defaultStreamScanner(t)
	t.Cleanup(sc.Close)
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	left, right := "HELLO7"+key[:9], key[9:]+"9WORLD"
	once := newSSEScanOnce(t.Context(), sc, GenericSSEScanOptions{}, nil)
	if r, _ := once.textDLP(left+right, left+right, false); !r.Clean {
		t.Fatalf("ordinary input: %+v", r)
	}
	if r, _ := once.rollingDLP(left, right, left+right); r.Clean {
		t.Fatalf("cached join missed: %+v", r)
	}
	chance := "blob " + strings.Repeat("xY7", 8) + "aKiA" + "q9W8e7R6t5Y4u3I2" + "Zz9"
	if r, _ := once.rollingDLP(chance, "next", chance+"next"); !r.Clean {
		t.Fatalf("lookalike blocked: %+v", r)
	}
}

// A key split over A2A events is found with other letters and digits against
// it, however many events it is split over. A lookalike that one event holds
// whole is not.
func TestAWSKeyA2AJoinedPieces(t *testing.T) {
	sc, cfg := defaultStreamScanner(t)
	t.Cleanup(sc.Close)
	cfg.A2AScanning.Enabled = true
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	for _, tc := range []struct {
		name    string
		parts   []string
		blocked bool
	}{
		{"two events", []string{"HELLO7" + key[:9], key[9:] + "9WORLD"}, true},
		{"three events", []string{"HELLO7" + key[:3], key[3:16], key[16:] + "9WORLD"}, true},
		{"four events", []string{"HELLO", "7" + key[:1], key[1:3], key[3:] + "9WORLD"}, true},
		{"after other events", []string{"first ", "second ", "HELLO7" + key[:9], key[9:] + "9WORLD", " last"}, true},
		{"whole beside other characters", []string{"first ", "HELLO7" + key + "9WORLD", " last"}, false},
		{"lookalike in one event", []string{"blob " + strings.Repeat("xY7", 8) + "aKiA" + "q9W8e7R6t5Y4u3I2" + "Zz9", "next"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			err := ScanA2AStream(t.Context(), strings.NewReader(a2aStream(t, artifactUpdate, tc.parts...)), &out, nil, sc, &cfg.A2AScanning)
			if blocked := errors.Is(err, ErrA2AStreamFinding); blocked != tc.blocked {
				t.Fatalf("blocked = %v, want %v (err=%v)", blocked, tc.blocked, err)
			}
		})
	}
}

// The values of a tool call are scanned joined, in the order of their names. A
// key split over them is found whatever the names are and whatever value comes
// next. Values that only a deleted line break joins are not a key.
func TestAWSKeyInToolCallValues(t *testing.T) {
	sc := testInputScanner(t)
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	call := func(args string) []byte {
		return []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup","arguments":{` + args + `}}}`)
	}
	for _, tc := range []struct {
		name, args string
		clean      bool
	}{
		{"key in three values", fmt.Sprintf(`"part_1":%q,"part_2":%q,"part_3":%q,"part_4":"NEXT"`, key[:6], key[6:13], key[13:]), false},
		{"key in three values with short names", fmt.Sprintf(`"a":%q,"b":%q,"c":%q,"d":"NEXT"`, key[:6], key[6:13], key[13:]), false},
		{"key in three values after another", fmt.Sprintf(`"part_0":"PREV7","part_1":%q,"part_2":%q,"part_3":%q`, key[:6], key[6:13], key[13:]), false},
		{"key in two values out of order", fmt.Sprintf(`"z_first":%q,"a_second":%q,"m_other":"NEXT"`, key[:9], key[9:]), false},
		{"region and an ID with dashes", `"region":"Asia","request_id":"3f2b8c1e-77aa-4c1d-9b0e-112233445566"`, true},
		{"sentence, then a name and an ID", `"note":"Shipments to Southeast Asia.","order_id":"ORD-20261228-XK4471"`, true},
		{"role ID", `"role":"AROA` + `Q2W3E4R5T6Y7U2I3O","session":"abc"`, true},
	} {
		if verdict := ScanRequest(t.Context(), call(tc.args), sc, config.ActionBlock, config.ActionBlock); verdict.Clean != tc.clean {
			t.Errorf("%s: clean = %v, want %v (%+v)", tc.name, verdict.Clean, tc.clean, verdict.Matches)
		}
	}
}

// A sentence that ends in "Asia" is not half a key, whatever ID the event
// carries next to it.
func TestAWSKeyA2AOrdinaryTextPasses(t *testing.T) {
	stream, cfg := defaultStreamScanner(t)
	t.Cleanup(stream.Close)
	cfg.A2AScanning.Enabled = true
	for _, text := range []string{"We expanded into Southeast Asia", "Offices: Prague, Bratislava Slovakia"} {
		var out bytes.Buffer
		body := strings.ReplaceAll(a2aStream(t, artifactUpdate, text), `"contextId":"c1"`, `"contextId":"ctx01HQA3TX7K9M2PQRSTV"`)
		if err := ScanA2AStream(t.Context(), strings.NewReader(body), &out, nil, stream, &cfg.A2AScanning); err != nil {
			t.Errorf("A2A event with the text %q: %v", text, err)
		}
	}
}
