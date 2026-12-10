// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

// An observe-only finding that the session's level upgrades to a block is a
// refusal and must reset the clean-request streak, as on TLS intercept. The
// same finding at the normal level is a delivered warning and stays neutral.
func TestObserveOnlyUpgradedRefusalResetsCleanStreak(t *testing.T) {
	for _, tc := range []struct {
		name      string
		elevate   bool
		wantClean int
	}{
		{name: "elevated_upgraded_refusal_resets", elevate: true, wantClean: 0},
		{name: "normal_delivered_warning_neutral", elevate: false, wantClean: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.SessionProfiling.Enabled = true
			cfg.AdaptiveEnforcement.Enabled = true
			cfg.ApplyDefaults()
			sm := NewSessionManager(&cfg.SessionProfiling, &cfg.AdaptiveEnforcement, nil)
			t.Cleanup(sm.Close)
			p := &Proxy{metrics: metrics.New()}
			p.sessionMgrPtr.Store(sm)
			const host = "api.vendor.example"
			scope := adaptiveScopeForHost(host)
			sess := sm.GetOrCreate("192.0.2.1")
			if tc.elevate {
				for range 50 {
					if sess.EffectiveEscalationLevel(scope) >= 1 {
						break
					}
					sess.RecordScopedSignal(scope, session.SignalBlock, cfg.AdaptiveEnforcement.EscalationThreshold)
				}
				if sess.EffectiveEscalationLevel(scope) < 1 {
					t.Fatal("setup did not elevate the scope")
				}
			}
			sess.mu.Lock()
			sess.cleanRequests = 3
			sess.mu.Unlock()
			p.recordSessionActivityWithUserAgent(sessionActivityOptions{
				ClientIP: "192.0.2.1", Hostname: host, RequestID: "observed-finding",
				Result:      scanner.Result{Allowed: false, Scanner: scanner.ScannerBlocklist, Reason: "configured destination finding"},
				ObserveOnly: true, Config: cfg, Logger: audit.NewNop(),
			})
			sess.mu.Lock()
			got := sess.cleanRequests
			sess.mu.Unlock()
			if got != tc.wantClean {
				t.Fatalf("clean streak = %d, want %d", got, tc.wantClean)
			}
		})
	}
}
