// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func TestForwardScanned_MaskDoesNotCreditAnotherOccurrence(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.ResponseScanning.Action = config.ActionBlock
	sc := scanner.MustNew(cfg)
	defer sc.Close()
	header := "ey" + "JhbGciOiJIUzI1NiJ9"
	payload := "ey" + "JpbXAiOiIxMjM0NTY3ODkwIn0"
	prefix := header + "." + payload + "." + "c2lnbm"
	tail := "F0dXJlLXZhbHVlLWhlcmUtMTIzNDU2"
	other := header + "." + payload + "." + "b3RoZXItc2lnbmF0dXJl"
	for _, text := range []string{prefix + "=" + tail, "https://b.example/?" + prefix + "=" + tail + "-" + other} {
		if v := ScanResponse([]byte(makeResponse(9, text)), sc); v.Clean {
			t.Fatal("original split value must be detected")
		}
	}
	line := makeResponse(9, "https://b.example/?"+prefix+"="+tail+"-"+other)
	var out, log bytes.Buffer
	if _, err := fwdScanned(strings.NewReader(line+"\n"), &out, &log, sc, nil); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), prefix) {
		t.Fatal("same-rule value occurrence authorized delivery of the split occurrence's parameter name")
	}
}

func TestForwardScanned_MaskRejectsUnparsedLinkAfterLabel(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.ResponseScanning.Action = config.ActionBlock
	sc := scanner.MustNew(cfg)
	defer sc.Close()
	for _, continuation := range []string{
		"//" + strings.Repeat("abcdefgh12345678", 3),
		"other://" + strings.Repeat("abcdefgh12345678", 3),
	} {
		line := makeResponse(9, "https://b.example/?token="+"abcdefgh\n\nNote: "+continuation)
		if v := ScanResponse([]byte(line), sc); v.Clean {
			t.Fatal("original continuation must be detected")
		}
		var out, log bytes.Buffer
		if _, err := fwdScanned(strings.NewReader(line+"\n"), &out, &log, sc, nil); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), `"error"`) {
			t.Fatal("long unparsed link-shaped continuation delivered")
		}
	}
}
