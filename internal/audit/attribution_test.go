// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"net/http"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/edition"
)

func TestLocalAttributionScope(t *testing.T) {
	base, err := NewHTTPLogContext(http.MethodGet, testCorrURL, testCorrClientIP, testCorrReqID, "")
	if err != nil {
		t.Fatal(err)
	}
	mcp, err := NewMCPLogContext("MCP", "get_status", "")
	if err != nil {
		t.Fatal(err)
	}
	request := edition.AgentIdentity{SelectionMethod: edition.SelectionHeader}.AttributionFor(&edition.ResolvedAgent{Name: edition.ProfileDefault})
	launch := edition.LaunchAttribution("named", &edition.ResolvedAgent{Name: "named"})
	for _, tt := range []struct {
		name  string
		write func(*Logger)
		want  edition.Attribution
	}{
		{"context wins", func(l *Logger) {
			l.LogBlocked(base.WithAttribution(request), "policy", "blocked")
		}, request},
		{"issuer allowance", func(l *Logger) {
			l.LogIssuerQueryAllow(base.WithAttribution(request), "api.vendor.example")
		}, request},
		{"issuer replay", func(l *Logger) {
			l.LogIssuerQueryReplayAllow(base.WithAttribution(request), "api.vendor.example")
		}, request},
		{"exempt response", func(l *Logger) {
			l.LogResponseScanExempt(base.WithAttribution(request), "api.vendor.example")
		}, request},
		{"unscanned response", func(l *Logger) {
			ctx := base.WithAttribution(request).WithCorrelation(CorrelationID{value: testCorrValue})
			l.LogResponseScanExemptOverCapUnscanned(ctx, "api.vendor.example", "fetch", 5, 4)
		}, request},
		{"media response", func(l *Logger) {
			l.LogMediaExposure(base.WithAttribution(request), MediaExposureInfo{
				Transport: "fetch", ContentType: "image/png", SizeBytes: 24, MetadataRemoved: 1, BytesRemoved: 4,
			})
		}, request},
		{"observed response", func(l *Logger) {
			l.LogCoreResponseObserved(base.WithAttribution(request), "marker", "fetch", CoreObserveAuthorization{Host: "api.vendor.example"})
		}, request},
		{"protocol response", func(l *Logger) {
			l.LogMCPResponseScan(mcp, config.ActionWarn, MCPResponseScanDetail{MatchCount: 1, Reason: "content finding"})
		}, launch},
		{"repeat scope", func(l *Logger) {
			l.WithAttribution(launch).LogMCPUnknownTool("get_status", config.ActionWarn)
		}, launch},
		{"cleared scope", func(l *Logger) {
			l.WithAttribution(edition.Attribution{}).LogBlocked(base, "policy", "blocked")
		}, edition.Attribution{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root, sink, buf := corrLogger(t)
			child := root.WithAttribution(launch).WithCorrelation(CorrelationID{value: testCorrValue}).With("scope", "test")
			tt.write(child)
			if root.attribution != (edition.Attribution{}) || base.attribution != (edition.Attribution{}) {
				t.Fatal("diagnostics leaked into the parent scope")
			}
			ev := sink.onlyEvent(t)
			if ev.Fields[FieldCorrelationID] != testCorrValue {
				t.Fatal("scoping diagnostics dropped the existing correlation")
			}
			method, policy, caller := tt.want.Fields()
			for key, want := range map[string]string{
				"selection_method": method, "policy_binding": policy, "caller_authentication": caller,
			} {
				if _, ok := ev.Fields[key]; ok {
					t.Errorf("exported local field %s", key)
				}
				n := strings.Count(buf.String(), `"`+key+`":`)
				if tt.want == (edition.Attribution{}) {
					if n != 0 {
						t.Errorf("unexpected local field %s", key)
					}
				} else if n != 1 || !strings.Contains(buf.String(), `"`+key+`":"`+want+`"`) {
					t.Errorf("expected exactly one %s=%s", key, want)
				}
			}
		})
	}
}
