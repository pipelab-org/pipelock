// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestScanTextForCoreDLP(t *testing.T) {
	cfg := config.Defaults()
	cfg.DLP.Patterns = nil
	sc := MustNew(cfg)
	defer sc.Close()
	key := "AKIA" + "IOSFODNN7EXAMPLE"
	for _, text := range []string{key, base64.StdEncoding.EncodeToString([]byte(key))} {
		got := sc.ScanTextForCoreDLP(t.Context(), text)
		if got.Clean || len(got.Matches) == 0 || got.Err() != nil {
			t.Fatalf("missing core finding: %+v", got)
		}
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
