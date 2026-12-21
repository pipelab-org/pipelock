// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestScanTextForCoreDLP(t *testing.T) {
	cfg := config.Defaults()
	cfg.DLP.Patterns = []config.DLPPattern{{
		Name:     "CustomNonCoreSecret",
		Regex:    `CUSTNONCORE[0-9]{12}`,
		Severity: config.SeverityHigh,
	}}
	sc := MustNew(cfg)
	defer sc.Close()
	key := "AKIA" + "IOSFODNN7EXAMPLE"
	reassembledKey := reassemblyBang(hex.EncodeToString([]byte(strings.Repeat("x", 5000) + key)))
	for _, text := range []string{key, base64.StdEncoding.EncodeToString([]byte(key)), reassembledKey} {
		got := sc.ScanTextForCoreDLP(t.Context(), text)
		if got.Clean || len(got.Matches) == 0 || got.Err() != nil {
			t.Fatalf("missing core finding: %+v", got)
		}
		hasAWS := false
		for _, m := range got.Matches {
			if m.PatternName == "AWS Access ID" {
				hasAWS = true
				break
			}
		}
		if !hasAWS {
			t.Fatalf("expected AWS Access ID match, got %+v", got.Matches)
		}
	}
	reassembledNonCore := reassemblyBang(hex.EncodeToString([]byte(strings.Repeat("x", 5000) + "CUSTNONCORE123456789012")))
	if got := sc.ScanTextForCoreDLP(t.Context(), reassembledNonCore); !got.Clean || len(got.Matches) != 0 {
		t.Fatalf("non-core operator pattern must not fire in core-only floor: %+v", got)
	}
	if got := sc.ScanTextForCoreDLP(t.Context(), "ordinary header value"); !got.Clean {
		t.Fatalf("clean input: %+v", got)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got := sc.ScanTextForCoreDLP(ctx, key); got.Clean || !got.Incomplete || !errors.Is(got.Err(), ErrTextDLPIncomplete) {
		t.Fatalf("cancellation must remain incomplete: %+v", got)
	}
	if got := sc.ScanTextForCoreDLP(ctx, "ordinary header value"); got.Clean || !got.Incomplete || len(got.Matches) != 0 || !errors.Is(got.Err(), ErrTextDLPIncomplete) {
		t.Fatalf("canceled clean input must fail closed as incomplete: %+v", got)
	}
}
