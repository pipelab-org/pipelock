// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestRecordAirlockTransition(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		from    string
		to      string
		trigger string
	}{
		{"none to soft", "none", "soft", "adaptive"},
		{"soft to hard", "soft", "hard", "manual"},
		{"hard to drain", "hard", "drain", "api"},
		{"soft to none", "soft", "none", "auto_deescalate"},
		{"empty from", "", "soft", "initial"},
		{"empty to", "soft", "", "release"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			m := New()
			const session = `pipelock_airlock_sessions{tier=%q} %d`
			hasSource := tt.from != "" && tt.from != "none"
			if hasSource {
				m.RecordAirlockTransition("none", tt.from, "seed")
				checkExportedSample(t, scrapeMetrics(t, m), fmt.Sprintf(session, tt.from, 1))
			}
			m.RecordAirlockTransition(tt.from, tt.to, tt.trigger)
			body := scrapeMetrics(t, m)
			checkExportedSample(t, body, fmt.Sprintf(`pipelock_airlock_transitions_total{from=%q,to=%q,trigger=%q} 1`, tt.from, tt.to, tt.trigger))
			if hasSource {
				checkExportedSample(t, body, fmt.Sprintf(session, tt.from, 0))
			}
			if tt.to != "" && tt.to != "none" {
				checkExportedSample(t, body, fmt.Sprintf(session, tt.to, 1))
			}
			for _, tier := range []string{"", "none"} {
				if strings.Contains(body, fmt.Sprintf(`pipelock_airlock_sessions{tier=%q}`, tier)) {
					t.Errorf("unexpected session gauge for tier %q", tier)
				}
			}
		})
	}
}

func TestRecordAirlockTransition_NilReceiver(t *testing.T) {
	t.Parallel()
	var m *Metrics
	m.RecordAirlockTransition("none", "soft", "adaptive") // no panic
}

func TestRecordAirlockDenial(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		tier        string
		transport   string
		actionClass string
	}{
		{"soft fetch read", "soft", "fetch", "read"},
		{"hard connect CONNECT", "hard", "connect", "CONNECT"},
		{"drain websocket GET", "drain", "websocket", "GET"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			m := New()
			m.RecordAirlockDenial(tt.tier, tt.transport, tt.actionClass)
			checkExportedSample(t, scrapeMetrics(t, m), fmt.Sprintf(`pipelock_airlock_denials_total{action_class=%q,tier=%q,transport=%q} 1`, tt.actionClass, tt.tier, tt.transport))
		})
	}
}

func TestRecordAirlockDenial_NilReceiver(t *testing.T) {
	t.Parallel()
	var m *Metrics
	m.RecordAirlockDenial("soft", "fetch", "block") // no panic
}

func TestRecordAirlockDrainCompleted(t *testing.T) {
	t.Parallel()
	m := New()
	m.RecordAirlockDrainCompleted()
	m.RecordAirlockDrainCompleted()
	body := scrapeMetrics(t, m)
	checkExportedSample(t, body, "pipelock_airlock_drain_completed_total 2")
	checkExportedSample(t, body, "pipelock_airlock_drain_timeout_total 0")
}

func TestRecordAirlockDrainCompleted_NilReceiver(t *testing.T) {
	t.Parallel()
	var m *Metrics
	m.RecordAirlockDrainCompleted() // no panic
}

func TestRecordAirlockDrainTimeout(t *testing.T) {
	t.Parallel()
	m := New()
	m.RecordAirlockDrainTimeout()
	m.RecordAirlockDrainTimeout()
	body := scrapeMetrics(t, m)
	checkExportedSample(t, body, "pipelock_airlock_drain_timeout_total 2")
	checkExportedSample(t, body, "pipelock_airlock_drain_completed_total 0")
}

func TestRecordAirlockDrainTimeout_NilReceiver(t *testing.T) {
	t.Parallel()
	var m *Metrics
	m.RecordAirlockDrainTimeout() // no panic
}

func TestRecordShieldRewrite(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		category  string
		transport string
	}{
		{"extension fetch", "extension_probing", "fetch"},
		{"tracking connect", "tracking_pixels", "connect"},
		{"hidden traps ws", "hidden_traps", "websocket"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			m := New()
			m.RecordShieldRewrite(tt.category, tt.transport)
			checkExportedSample(t, scrapeMetrics(t, m), fmt.Sprintf(`pipelock_shield_rewrites_total{category=%q,transport=%q} 1`, tt.category, tt.transport))
		})
	}
}

func TestRecordShieldRewrite_NilReceiver(t *testing.T) {
	t.Parallel()
	var m *Metrics
	m.RecordShieldRewrite("extension_probing", "fetch") // no panic
}

func TestRecordShieldBytesStripped(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		category string
		bytes    int
	}{
		{"zero bytes", "extension_probing", 0},
		{"small strip", "tracking_pixels", 128},
		{"large strip", "hidden_traps", 65536},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			m := New()
			m.RecordShieldBytesStripped(tt.category, tt.bytes)
			checkExportedSample(t, scrapeMetrics(t, m), fmt.Sprintf(`pipelock_shield_bytes_stripped_total{category=%q} %d`, tt.category, tt.bytes))
		})
	}
}

func TestRecordShieldBytesStripped_NilReceiver(t *testing.T) {
	t.Parallel()
	var m *Metrics
	m.RecordShieldBytesStripped("extension_probing", 42) // no panic
}

func TestRecordShieldShimInjected(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		transport string
	}{
		{"fetch", "fetch"},
		{"reverse_proxy", "reverse_proxy"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			m := New()
			m.RecordShieldShimInjected(tt.transport)
			checkExportedSample(t, scrapeMetrics(t, m), fmt.Sprintf(`pipelock_shield_shims_injected_total{transport=%q} 1`, tt.transport))
		})
	}
}

func TestRecordShieldShimInjected_NilReceiver(t *testing.T) {
	t.Parallel()
	var m *Metrics
	m.RecordShieldShimInjected("fetch") // no panic
}

func TestRecordShieldSkipped(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		reason string
	}{
		{"exempt domain", "exempt_domain"},
		{"disabled", "disabled"},
		{"unsupported content type", "unsupported_content_type"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			m := New()
			m.RecordShieldSkipped(tt.reason)
			checkExportedSample(t, scrapeMetrics(t, m), fmt.Sprintf(`pipelock_shield_skipped_total{reason=%q} 1`, tt.reason))
		})
	}
}

func TestRecordShieldSkipped_NilReceiver(t *testing.T) {
	t.Parallel()
	var m *Metrics
	m.RecordShieldSkipped("disabled") // no panic
}

func TestRecordShieldOversizeScanHead(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		transport string
	}{
		{"fetch", "fetch"},
		{"connect", "connect"},
		{"reverse", "reverse_proxy"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			m := New()
			m.RecordShieldOversizeScanHead(tt.transport)
			checkExportedSample(t, scrapeMetrics(t, m), fmt.Sprintf(`pipelock_shield_oversize_scan_head_total{transport=%q} 1`, tt.transport))
		})
	}
}

func TestRecordShieldOversizeScanHead_NilReceiver(t *testing.T) {
	t.Parallel()
	var m *Metrics
	m.RecordShieldOversizeScanHead("fetch") // no panic
}

func TestRecordShieldLatency(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		transport string
		duration  time.Duration
	}{
		{"fast fetch", "fetch", 100 * time.Microsecond},
		{"slow reverse", "reverse_proxy", 50 * time.Millisecond},
		{"zero duration", "fetch", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			m := New()
			m.RecordShieldLatency(tt.transport, tt.duration)
			body := scrapeMetrics(t, m)
			checkExportedSample(t, body, fmt.Sprintf(`pipelock_shield_latency_seconds_count{transport=%q} 1`, tt.transport))
			checkExportedSample(t, body, fmt.Sprintf(`pipelock_shield_latency_seconds_sum{transport=%q} %g`, tt.transport, tt.duration.Seconds()))
		})
	}
}

func TestRecordShieldLatency_NilReceiver(t *testing.T) {
	t.Parallel()
	var m *Metrics
	m.RecordShieldLatency("fetch", time.Millisecond) // no panic
}

func TestRecordAirlockDenial_BoundsActionClass(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"read": "read", "tools/call": "tools/call", "POST": "POST", "CONNECT": "CONNECT", "TRACE": "TRACE",
		"SAMPLE-CUSTOM": "OTHER", "": "OTHER",
	} {
		if got := normalizeAirlockAction(in); got != want {
			t.Errorf("normalizeAirlockAction(%q) = %q, want %q", in, got, want)
		}
	}
}
