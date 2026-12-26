// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// A redirect header scan that stops with no finding still refuses the hop, but
// none of its block records may report a credential leaving.
func TestRedirectHeaderScanErrorIsNotExfiltration(t *testing.T) {
	for _, transport := range []string{TransportFetch, TransportForward} {
		t.Run(transport, func(t *testing.T) {
			// The cancellation checkpoint that lands in the header scan depends
			// on the scanner, so walk forward until the hop is refused there.
			for after := int32(1); after <= 64; after++ {
				cfg := config.Defaults()
				cfg.Internal = nil
				sc := scanner.MustNew(cfg)
				logger, logs := newCancelAuditLogger(t)
				p, err := New(cfg, logger, sc, metrics.New())
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				t.Cleanup(p.Close)
				redirect, original := redirectPolicyRequests(t, cfg, sc)
				base, cancel := proxyStoppedContext(redirect.Context())
				defer cancel()
				ctx := context.WithValue(&bodyScanCheckpointContext{Context: base, cancel: cancel, after: after}, ctxKeyRedirectTransport, transport)
				redirect = redirect.WithContext(ctx)
				redirect.Header.Set("X-Note", "ordinary")
				blockedErr, ok := blockedRequestErrorFrom(p.client.CheckRedirect(redirect, []*http.Request{original}))
				if !ok || blockedErr.layer != "header_dlp" {
					continue
				}
				if blockedErr.decisivePattern() != "redirect blocked: redirect headers are not allowed at destination" {
					t.Errorf("receipt pattern changed: %q", blockedErr.decisivePattern())
				}
				// The handlers log the returned refusal a second time.
				blockedErr.logAudit(logger, audit.LogContext{})
				records := 0
				for line := range strings.SplitSeq(logs.String(), "\n") {
					var entry map[string]any
					if json.Unmarshal([]byte(line), &entry) != nil || entry["event"] != string(audit.EventBlocked) {
						continue
					}
					records++
					if entry["remediation_hint"] != scanner.OperatorHintForResult(scanner.ScannerContext, "") {
						t.Errorf("unfinished header scan offers a finding remedy: %v", entry["remediation_hint"])
					}
					if entry["scanner"] != "header_dlp" || entry["block_class"] != audit.BlockClassInfrastructureError || entry["mitre_technique"] != nil {
						t.Errorf("unfinished header scan reported as a threat: %v", entry)
					}
				}
				if records != 2 {
					t.Errorf("block records = %d, want 2", records)
				}
				return
			}
			t.Fatal("no checkpoint stopped the redirect header scan")
		})
	}
}
