// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"errors"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/redact"
)

func TestRedactionBlockAttributionUsesTypedReason(t *testing.T) {
	t.Parallel()

	layer, pattern, severity := redactionBlockAttribution(errors.New("plain failure"))
	if layer != mcpReceiptLayerRedaction || pattern != string(redact.ReasonInternalError) || severity != config.SeverityHigh {
		t.Fatalf("plain err = %q %q %q", layer, pattern, severity)
	}

	layer, pattern, severity = redactionBlockAttribution(&redact.BlockError{Reason: redact.ReasonDuplicateKey})
	if layer != mcpReceiptLayerRedaction || pattern != string(redact.ReasonDuplicateKey) || severity != config.SeverityHigh {
		t.Fatalf("typed err = %q %q %q", layer, pattern, severity)
	}
}

func TestArgsDigestDoesNotEchoRawArgs(t *testing.T) {
	t.Parallel()

	secret := "AKIA" + "IOSFODNN7" + "EXAMPLE"
	got := argsDigest(`{"token":"` + secret + `"}`)
	if !strings.HasPrefix(got, "hmac-sha256:") || !strings.Contains(got, "len=") {
		t.Fatalf("digest shape = %q", got)
	}
	if strings.Contains(got, secret) {
		t.Fatalf("raw args leaked into digest: %q", got)
	}
	if strings.Contains(got, "token") {
		t.Fatalf("arg keys leaked into digest: %q", got)
	}
}
