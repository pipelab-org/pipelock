// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"errors"
	"strings"
	"testing"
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
