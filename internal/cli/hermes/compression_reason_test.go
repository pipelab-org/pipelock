// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package hermes

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// A hook refusal for an unreadable compressed wrapper names the format, so
// the operator sees why the content could not be inspected.
func TestDLPBlockReasonNamesUnreadableCompression(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	sc := scanner.MustNew(cfg)
	defer sc.Close()
	// RFC 8878 zstd frame magic: recognized, no reader.
	got := sc.ScanTextForDLP(t.Context(), base64.StdEncoding.EncodeToString([]byte("\x28\xb5\x2f\xfd")))
	for _, match := range got.Matches {
		if match.PatternName != scanner.UninspectableEncodedContentPattern {
			continue
		}
		if reason := dlpBlockReason("tool input", match); !strings.Contains(reason, "compressed content (zstd) cannot be inspected") {
			t.Fatalf("reason does not name the format: %q", reason)
		}
		return
	}
	t.Fatalf("no uninspectable finding: %+v", got)
}
